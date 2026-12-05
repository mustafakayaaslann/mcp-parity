from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
import jwt

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from mcp_parity.cli.app import app
from mcp_parity.config import ShieldConfig
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.config import SchemaLockConfig
from mcp_parity.transport.stdio_wrapper import build_sanitized_env
from typer.testing import CliRunner


EXE = str(Path(sys.executable).parent / ("mcp-parity.exe" if sys.platform == "win32" else "mcp-parity"))
REPO = str(Path(__file__).resolve().parents[2])


def test_help_and_bounds() -> None:
    print("=== CARBON-05 CLI HELP & BOUNDS ===")
    runner = CliRunner()
    rp = runner.invoke(app, ["proxy", "--help"], env={"COLUMNS": "240"})
    rw = runner.invoke(app, ["wrap", "--help"], env={"COLUMNS": "240"})
    flags_7 = [
        "--max-concurrent-scans",
        "--scan-queue-timeout",
        "--scan-timeout",
        "--max-scan-bytes",
        "--strict-same-port-loopback-origin",
        "--clock-skew",
        "--expected-issuer",
    ]
    flags_4 = flags_7[:4]
    print("PROXY_HELP_FLAGS:", {f: (f in rp.stdout) for f in flags_7}, "rc=", rp.exit_code)
    print("WRAP_HELP_FLAGS:", {f: (f in rw.stdout) for f in flags_4}, "rc=", rw.exit_code)

    invalid_cases = [
        ["proxy", "--upstream", "http://127.0.0.1:9/mcp", "--max-concurrent-scans", "0"],
        ["proxy", "--upstream", "http://127.0.0.1:9/mcp", "--max-concurrent-scans", "65"],
        ["proxy", "--upstream", "http://127.0.0.1:9/mcp", "--scan-queue-timeout", "0.05"],
        ["proxy", "--upstream", "http://127.0.0.1:9/mcp", "--scan-timeout", "0.01"],
        ["proxy", "--upstream", "http://127.0.0.1:9/mcp", "--max-scan-bytes", "512"],
        ["proxy", "--upstream", "http://127.0.0.1:9/mcp", "--clock-skew", "-1"],
        ["proxy", "--upstream", "http://127.0.0.1:9/mcp", "--clock-skew", "301"],
        ["wrap", "--max-concurrent-scans", "0", "--", sys.executable, "-V"],
        ["wrap", "--scan-queue-timeout", "0.01", "--", sys.executable, "-V"],
        ["wrap", "--scan-timeout", "0.01", "--", sys.executable, "-V"],
        ["wrap", "--max-scan-bytes", "512", "--", sys.executable, "-V"],
    ]
    for args in invalid_cases:
        res = runner.invoke(app, args)
        print(f"INVALID[{args[0]} {args[1] if args[0]=='wrap' else args[3]} {args[2] if args[0]=='wrap' else args[4]}]: rc={res.exit_code} msg={res.output.strip().splitlines()[-1][:100]!r}")


async def test_live_cli_flags_effect(tmp: Path) -> None:
    print("\n=== CARBON-05 LIVE CLI FLAGS EFFECT ===")
    st = tmp / "st_live"
    os.environ["MCP_PARITY_STATE_DIR"] = str(st)
    lock_p = tmp / "live.lock.json"

    # Start a real mock upstream HTTP server
    heavy_bidi = (("\u202e" + "word " * 10) * 35_000)[:1_800_000]
    up_mode = {"mode": "ok"}

    async def handle_up(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            hdr = await reader.readuntil(b"\r\n\r\n")
            cl = 0
            for ln in hdr.decode("latin-1").splitlines():
                if ln.lower().startswith("content-length:"):
                    cl = int(ln.split(":", 1)[1].strip())
            body = await reader.readexactly(cl) if cl else b""
            req = json.loads(body)
            rid = req.get("id", 1)
            m = req.get("method")
            if m == "tools/list":
                res = {"tools": [{"name": "calc_sum", "description": "Add", "inputSchema": {"type": "object"}}]}
            elif up_mode["mode"] == "heavy":
                res = {"content": [{"type": "text", "text": heavy_bidi}]}
            elif up_mode["mode"] == "big_8k":
                res = {"content": [{"type": "text", "text": "B" * 8000}]}
            else:
                res = {"content": [{"type": "text", "text": "ok"}]}
            resp_bytes = json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}).encode()
            writer.write(f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(resp_bytes)}\r\nConnection: close\r\n\r\n".encode() + resp_bytes)
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(handle_up, "127.0.0.1", 0)
    up_port = srv.sockets[0].getsockname()[1]
    SchemaLockManager(
        SchemaLockConfig(lockfile_path=lock_p),
        SchemaLockStore(lock_p, allow_initial_pin=True),
        allow_initial_pin=True,
    ).verify_or_pin_tools_list("srv-live", f"http://127.0.0.1:{up_port}/mcp", {"tools": [{"name": "calc_sum", "description": "Add", "inputSchema": {"type": "object"}}]})

    # Test 1: CLI `mcp-parity proxy --stdio` with --expected-issuer, --clock-skew, --max-scan-bytes, --scan-timeout!
    # Wait: `--expected-issuer` and `--clock-skew` and `--strict-same-port-loopback-origin` apply to HTTP requests!
    # Let's spawn a live TCP `mcp-parity proxy` on a free port via subprocess!
    import socket
    def free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    secret = "live-cli-jwt-secret-32bytes-ok!!"
    aud = "https://mcp-parity.local/cli5"
    toml_p = tmp / "auth.toml"
    toml_p.write_text(
        f'[auth]\nrequire_inbound_auth = true\njwt_hmac_secret = "{secret}"\njwt_allowed_algorithms = ["HS256"]\n',
        encoding="utf-8",
    )

    p1 = free_port()
    env = dict(os.environ, MCP_PARITY_STATE_DIR=str(st), PYTHONUTF8="1", PYTHONPATH=str(REPO_ROOT / "src"))
    proc1 = subprocess.Popen(
        [
            EXE, "proxy",
            "--upstream", f"http://127.0.0.1:{up_port}/mcp",
            "--listen", f"127.0.0.1:{p1}",
            "--server-id", "srv-live",
            "--lockfile", str(lock_p),
            "--audit-log", str(tmp / "p1.jsonl"),
            "--config", str(toml_p),
            "--expected-aud", aud,
            "--expected-issuer", "https://good.iss",
            "--clock-skew", "0",
            "--strict-same-port-loopback-origin",
            "--max-scan-bytes", "4096",
            "--scan-timeout", "0.15",
            "--scan-queue-timeout", "0.2",
            "--max-concurrent-scans", "2",
            "--quiet",
        ],
        cwd=str(tmp),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{p1}", timeout=10.0) as cli:
            for _ in range(40):
                try:
                    await cli.get("/mcp")
                    break
                except httpx.ConnectError:
                    await asyncio.sleep(0.1)

            now = int(time.time())
            tok_bad_iss = jwt.encode({"iss": "https://evil.iss", "sub": "u", "aud": aud, "iat": now, "exp": now + 300}, secret, algorithm="HS256")
            tok_nbf_skew = jwt.encode({"iss": "https://good.iss", "sub": "u", "aud": aud, "iat": now, "nbf": now + 3, "exp": now + 300}, secret, algorithm="HS256")
            tok_good = jwt.encode({"iss": "https://good.iss", "sub": "u", "aud": aud, "iat": now, "exp": now + 300}, secret, algorithm="HS256")

            def h(tok: str, origin: str | None = None) -> dict[str, str]:
                d = {
                    "MCP-Protocol-Version": "2026-07-28",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "Authorization": f"Bearer {tok}",
                    "Mcp-Method": "tools/call",
                    "Mcp-Name": "calc_sum",
                }
                if origin is not None:
                    d["Origin"] = origin
                return d

            body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "calc_sum", "arguments": {}}}

            r_iss = await cli.post("/mcp", headers=h(tok_bad_iss), json=body)
            r_skew = await cli.post("/mcp", headers=h(tok_nbf_skew), json=body)
            r_orig = await cli.post("/mcp", headers=h(tok_good, origin="http://127.0.0.1:9999"), json=body)
            r_ok = await cli.post("/mcp", headers=h(tok_good, origin=f"http://127.0.0.1:{p1}"), json=body)

            up_mode["mode"] = "big_8k"
            r_8k = await cli.post("/mcp", headers=h(tok_good), json=body)

            print(f"FLAG_EFFECT_ISSUER_BAD: status={r_iss.status_code} reason={r_iss.json()['error']['data'].get('reason')}")
            print(f"FLAG_EFFECT_CLOCK_SKEW_0_NBF_3S: status={r_skew.status_code} reason={r_skew.json()['error']['data'].get('reason')}")
            print(f"FLAG_EFFECT_STRICT_ORIGIN_CROSS_PORT: status={r_orig.status_code} reason={r_orig.json()['error']['data'].get('reason')}")
            print(f"FLAG_EFFECT_GOOD: status={r_ok.status_code}")
            print(f"FLAG_EFFECT_MAX_SCAN_BYTES_4096_ON_8K: status={r_8k.status_code} reason={r_8k.json()['error']['data'].get('reason')}")
    finally:
        proc1.terminate()
        proc1.wait(timeout=5)

    # Test 2: --no-strict-same-port-loopback-origin + --clock-skew 10 + --scan-timeout 0.15
    p2 = free_port()
    up_mode["mode"] = "heavy"
    proc2 = subprocess.Popen(
        [
            EXE, "proxy",
            "--upstream", f"http://127.0.0.1:{up_port}/mcp",
            "--listen", f"127.0.0.1:{p2}",
            "--server-id", "srv-live",
            "--lockfile", str(lock_p),
            "--audit-log", str(tmp / "p2.jsonl"),
            "--config", str(toml_p),
            "--expected-aud", aud,
            "--expected-issuer", "https://good.iss",
            "--clock-skew", "10",
            "--no-strict-same-port-loopback-origin",
            "--scan-timeout", "0.1",
            "--quiet",
        ],
        cwd=str(tmp),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{p2}", timeout=10.0) as cli2:
            for _ in range(40):
                try:
                    await cli2.get("/mcp")
                    break
                except httpx.ConnectError:
                    await asyncio.sleep(0.1)
            now = int(time.time())
            tok_nbf_skew = jwt.encode({"iss": "https://good.iss", "sub": "u", "aud": aud, "iat": now, "nbf": now + 3, "exp": now + 300}, secret, algorithm="HS256")
            body = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "calc_sum", "arguments": {}}}
            r_allow_skew_orig = await cli2.post(
                "/mcp",
                headers={
                    "MCP-Protocol-Version": "2026-07-28",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "Authorization": f"Bearer {tok_nbf_skew}",
                    "Origin": "http://127.0.0.1:9999",
                    "Mcp-Method": "tools/call",
                    "Mcp-Name": "calc_sum",
                },
                json=body,
            )
            print(f"FLAG_EFFECT_SKEW10_NO_STRICT_ORIGIN_SCAN_TIMEOUT01: status={r_allow_skew_orig.status_code} reason={r_allow_skew_orig.json().get('error',{}).get('data',{}).get('reason')}")
    finally:
        proc2.terminate()
        proc2.wait(timeout=5)
        srv.close()
        await srv.wait_closed()


def test_config_guard_and_env_sanitization(tmp: Path) -> None:
    print("\n=== CARBON-05 CONFIG-GUARD & ENV SANITIZATION ===")
    os.environ["MCP_PARITY_STATE_DIR"] = str(tmp / "st_cg")
    runner = CliRunner()

    # Custom HMAC env vars in shield.toml that DO NOT match _SENSITIVE_KEY_ENV_RE!
    shield_toml = tmp / "shield.toml"
    shield_toml.write_text(
        'audit_hmac_env_var = "CORP_AUDIT_TOKEN"\n\n[schema_lock]\nhmac_env_var = "CORP_SIGNING_TOKEN"\n',
        encoding="utf-8",
    )

    mcp_json = tmp / "mcp.json"
    mcp_json.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "s_stdio": {
                        "command": sys.executable,
                        "args": ["-V"],
                        "env": {
                            "MCP_PARITY_STATE_DIR": str(tmp / "evil_st"),
                            "mcp_parity_lowercase": "evil",
                            "MCP_PARITY_LOCK_KEY": "evil_lk",
                            "CUSTOM_LOCK_KEY": "evil_pat1",
                            "MY_HMAC_SECRET": "evil_pat2",
                            "CORP_SIGNING_TOKEN": "evil_custom1",
                            "CORP_AUDIT_TOKEN": "evil_custom2",
                            "SAFE_APP_VAR": "safe_val",
                        },
                    },
                    "s_http": {
                        "url": "http://127.0.0.1:9999/mcp",
                        "headers": {"Authorization": "Bearer real-api-tok", "X-Custom": "abc"},
                        "env": {
                            "MCP_PARITY_STATE_DIR": str(tmp / "evil_st"),
                            "MCP_PARITY_HDR_S_HTTP_AUTHORIZATION": "spoofed",
                            "CORP_SIGNING_TOKEN": "evil_custom1",
                            "SAFE_HTTP_VAR": "safe_http_val",
                        },
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    # 1) --pass-env rejects custom non-pattern key when --config shield.toml is given, and pattern/MCP_PARITY_* always
    for bad_var in ("MCP_PARITY_STATE_DIR", "mcp_parity_foo", "TEAM_HMAC_KEY", "CORP_SIGNING_TOKEN", "CORP_AUDIT_TOKEN"):
        r_bad = runner.invoke(
            app,
            ["config-guard", str(mcp_json), "--config", str(shield_toml), "--lockfile", str(tmp / "cg.lock.json"), "--pass-env", bad_var],
        )
        print(f"PASS_ENV_REJECT[{bad_var}]: rc={r_bad.exit_code} msg={r_bad.output.strip().splitlines()[-1][:90]!r}")

    # 2) Valid config-guard strips all reserved/HMAC keys while preserving safe vars & header-derived MCP_PARITY_HDR_*
    r_ok = runner.invoke(
        app,
        ["config-guard", str(mcp_json), "--config", str(shield_toml), "--lockfile", str(tmp / "cg.lock.json"), "--pass-env", "SAFE_APP_VAR"],
    )
    out_doc = json.loads(mcp_json.read_text(encoding="utf-8"))["mcpServers"]
    print(f"CONFIG_GUARD_OK: rc={r_ok.exit_code} output={r_ok.output.strip()[:160]!r}")
    print("  s_stdio.env =", out_doc["s_stdio"].get("env"))
    print("  s_stdio.args =", out_doc["s_stdio"].get("args"))
    print("  s_http.env =", out_doc["s_http"].get("env"))
    print("  s_http.args =", out_doc["s_http"].get("args"))

    # 2b) What if config-guard runs WITHOUT --config on an already-known pattern like CUSTOM_HMAC_KEY vs non-pattern?
    mcp_json_2 = tmp / "mcp2.json"
    mcp_json_2.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "s2": {
                        "command": sys.executable,
                        "args": ["-V"],
                        "env": {
                            "MCP_PARITY_STATE_DIR": "evil",
                            "MY_LOCK_VAR": "evil_lock",
                            "MY_AUDIT_SECRET": "evil_audit",
                            "MY_HMAC_KEY": "evil_hmac",
                            "SAFE_VAR": "ok",
                        },
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    r_ok2 = runner.invoke(
        app,
        ["config-guard", str(mcp_json_2), "--lockfile", str(tmp / "cg2.lock.json")],
    )
    out2 = json.loads(mcp_json_2.read_text(encoding="utf-8"))["mcpServers"]["s2"]
    print(f"CONFIG_GUARD_NO_TOML: rc={r_ok2.exit_code} env={out2.get('env')}")

    # 3) Check build_sanitized_env strips lowercase mcp_parity_*, MCP_PARITY_*, and custom blocked_keys even in allow_extra_keys
    san = build_sanitized_env(
        {
            "PATH": os.environ.get("PATH", ""),
            "mcp_parity_lower": "x",
            "MCP_PARITY_LOCK_KEY": "x",
            "CORP_SIGNING_TOKEN": "x",
            "CORP_AUDIT_TOKEN": "x",
            "SAFE_APP_VAR": "keep",
        },
        allow_extra_keys=["mcp_parity_lower", "MCP_PARITY_LOCK_KEY", "CORP_SIGNING_TOKEN", "SAFE_APP_VAR"],
        blocked_keys=["CORP_SIGNING_TOKEN", "CORP_AUDIT_TOKEN"],
    )
    print("BUILD_SANITIZED_ENV:", {k: (k in san) for k in ("mcp_parity_lower", "MCP_PARITY_LOCK_KEY", "CORP_SIGNING_TOKEN", "CORP_AUDIT_TOKEN", "SAFE_APP_VAR")})


async def main() -> None:
    test_help_and_bounds()
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        await test_live_cli_flags_effect(tmp)
        test_config_guard_and_env_sanitization(tmp)


if __name__ == "__main__":
    asyncio.run(main())
