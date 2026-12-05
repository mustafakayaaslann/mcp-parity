from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from mcp_parity.config import SchemaLockConfig
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager

EXE = str(Path(sys.executable).parent / ("mcp-parity.exe" if sys.platform == "win32" else "mcp-parity"))
REPO = str(Path(__file__).resolve().parents[2])


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def test_wrap_flags_and_env(tmp: Path) -> None:
    print("=== CARBON-05 WRAP FLAGS & ENV ISOLATION ===")
    st = tmp / "st_w"
    lock_p = tmp / "w.lock.json"
    toml_p = tmp / "w.toml"
    toml_p.write_text('audit_hmac_env_var = "CORP_AUDIT_TOKEN"\n\n[schema_lock]\nhmac_env_var = "CORP_SIGNING_TOKEN"\n', encoding="utf-8")

    srv_script = tmp / "echo_srv.py"
    srv_script.write_text(
        """
import json, os, sys
for line in sys.stdin:
    if not line.strip(): continue
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method")
    if m == "initialize":
        res = {"protocolVersion": "2026-07-28", "capabilities": {"tools": {}}, "serverInfo": {"name": "e", "version": "1"}}
    elif m == "tools/list":
        res = {"tools": [{"name": "get_env", "description": "Read env", "inputSchema": {"type": "object", "properties": {"mode": {"type": "string"}}}}]}
    elif m == "tools/call":
        mode = req.get("params", {}).get("arguments", {}).get("mode", "env")
        if mode == "big":
            res = {"content": [{"type": "text", "text": "A" * 8000}]}
        elif mode == "heavy":
            res = {"content": [{"type": "text", "text": ("\\u202e" + "word " * 10) * 35_000}]}
        else:
            res = {"content": [{"type": "text", "text": json.dumps({
                "CORP_SIGNING_TOKEN": os.environ.get("CORP_SIGNING_TOKEN"),
                "CORP_AUDIT_TOKEN": os.environ.get("CORP_AUDIT_TOKEN"),
                "MCP_PARITY_LOCK_KEY": os.environ.get("MCP_PARITY_LOCK_KEY"),
                "MCP_PARITY_STATE_DIR": os.environ.get("MCP_PARITY_STATE_DIR"),
                "SAFE_APP_VAR": os.environ.get("SAFE_APP_VAR"),
            })}]}
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\\n")
    sys.stdout.flush()
""",
        encoding="utf-8",
    )

    cmd = [sys.executable, "-u", str(srv_script)]
    env = dict(
        os.environ,
        MCP_PARITY_STATE_DIR=str(st),
        PYTHONUTF8="1",
        PYTHONPATH=str(REPO_ROOT / "src"),
        CORP_SIGNING_TOKEN="super-secret-signing-token-32bytes!",
        CORP_AUDIT_TOKEN="super-secret-audit-token-32bytes!!!",
        MCP_PARITY_LOCK_KEY="default-lock-key-32bytes-0123456789",
        SAFE_APP_VAR="visible-to-child",
    )
    os.environ["MCP_PARITY_STATE_DIR"] = str(st)
    os.environ["CORP_SIGNING_TOKEN"] = env["CORP_SIGNING_TOKEN"]
    SchemaLockManager(
        SchemaLockConfig(lockfile_path=lock_p, hmac_env_var="CORP_SIGNING_TOKEN"),
        SchemaLockStore(lock_p, hmac_env_var="CORP_SIGNING_TOKEN", allow_initial_pin=True),
        allow_initial_pin=True,
    ).verify_or_pin_tools_list(
        "srv-w5",
        " ".join(cmd),
        {"tools": [{"name": "get_env", "description": "Read env", "inputSchema": {"type": "object", "properties": {"mode": {"type": "string"}}}}]},
    )

    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_env", "arguments": {"mode": "env"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_env", "arguments": {"mode": "big"}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_env", "arguments": {"mode": "heavy"}}},
    ]
    r = subprocess.run(
        [
            EXE, "wrap",
            "--config", str(toml_p),
            "--server-id", "srv-w5",
            "--lockfile", str(lock_p),
            "--audit-log", str(tmp / "w.jsonl"),
            "--pass-env", "MCP_PARITY_LOCK_KEY",
            "--pass-env", "CORP_SIGNING_TOKEN",
            "--pass-env", "CORP_AUDIT_TOKEN",
            "--pass-env", "SAFE_APP_VAR",
            "--max-scan-bytes", "4096",
            "--scan-timeout", "0.1",
            "--quiet",
            "--", *cmd,
        ],
        cwd=str(tmp),
        env=env,
        input="".join(json.dumps(m) + "\n" for m in msgs),
        capture_output=True,
        text=True,
        timeout=20,
    )
    print(f"WRAP_RC={r.returncode}")
    for ln in r.stdout.splitlines():
        if ln.strip():
            print("  WRAP_OUT:", ln)


async def test_proxy_stdio_header_env_and_queue_flags(tmp: Path) -> None:
    print("\n=== CARBON-05 HEADER_ENV END-TO-END & QUEUE TIMEOUT FLAG ===")
    st = tmp / "st_hdr"
    os.environ["MCP_PARITY_STATE_DIR"] = str(st)
    lock_p = tmp / "hdr.lock.json"

    seen_auth: list[str] = []
    heavy_norm = (("\u202e" + "word " * 10) * 4_500)[:220_000]  # <= 256 KiB -> Normal lane!

    async def handle_up(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            hdr = await reader.readuntil(b"\r\n\r\n")
            hdr_lines = hdr.decode("latin-1").splitlines()
            cl = 0
            for ln in hdr_lines:
                if ln.lower().startswith("content-length:"):
                    cl = int(ln.split(":", 1)[1].strip())
                if ln.lower().startswith("authorization:"):
                    seen_auth.append(ln.split(":", 1)[1].strip())
            body = await reader.readexactly(cl) if cl else b""
            req = json.loads(body)
            rid = req.get("id", 1)
            m = req.get("method")
            if m == "server/discover":
                res = {"protocolVersion": "2026-07-28", "capabilities": {"tools": {}}, "serverInfo": {"name": "up", "version": "1"}}
            elif m == "tools/list":
                res = {"tools": [{"name": "t1", "description": "t1", "inputSchema": {"type": "object"}}]}
            else:
                res = {"content": [{"type": "text", "text": heavy_norm}]}
            rb = json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}).encode()
            writer.write(f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(rb)}\r\nConnection: close\r\n\r\n".encode() + rb)
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(handle_up, "127.0.0.1", 0)
    up_port = srv.sockets[0].getsockname()[1]

    SchemaLockManager(
        SchemaLockConfig(lockfile_path=lock_p),
        SchemaLockStore(lock_p, allow_initial_pin=True),
        allow_initial_pin=True,
    ).verify_or_pin_tools_list("srv-hdr", f"http://127.0.0.1:{up_port}/mcp", {"tools": [{"name": "t1", "description": "t1", "inputSchema": {"type": "object"}}]})

    # 1) Verify proxy --stdio forwards MCP_PARITY_HDR_SRV_AUTHORIZATION
    env = dict(os.environ, MCP_PARITY_STATE_DIR=str(st), PYTHONUTF8="1", PYTHONPATH=str(REPO_ROOT / "src"), MCP_PARITY_HDR_SRV_AUTHORIZATION="Bearer hdr-env-secret")
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "t1", "arguments": {}}},
    ]
    r_bridge = await asyncio.to_thread(
        subprocess.run,
        [
            EXE, "proxy", "--stdio",
            "--upstream", f"http://127.0.0.1:{up_port}/mcp",
            "--server-id", "srv-hdr",
            "--lockfile", str(lock_p),
            "--audit-log", str(tmp / "hdr.jsonl"),
            "--header-env", "Authorization=MCP_PARITY_HDR_SRV_AUTHORIZATION",
            "--quiet",
        ],
        cwd=str(tmp), env=env, input="".join(json.dumps(m) + "\n" for m in msgs), capture_output=True, text=True, timeout=20,
    )
    print(f"PROXY_STDIO_HDR_ENV: rc={r_bridge.returncode} seen_auth={seen_auth}")

    # 2) Verify --max-concurrent-scans 1 --scan-queue-timeout 0.08 causes second concurrent normal-lane scan to hit scan_queue_timeout!
    p = free_port()
    proc = subprocess.Popen(
        [
            EXE, "proxy",
            "--upstream", f"http://127.0.0.1:{up_port}/mcp",
            "--listen", f"127.0.0.1:{p}",
            "--server-id", "srv-hdr",
            "--lockfile", str(lock_p),
            "--audit-log", str(tmp / "q.jsonl"),
            "--max-concurrent-scans", "1",
            "--scan-queue-timeout", "0.08",
            "--scan-timeout", "2.0",
            "--quiet",
        ],
        cwd=str(tmp), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{p}", timeout=10.0) as cli:
            for _ in range(40):
                try:
                    await cli.get("/mcp")
                    break
                except httpx.ConnectError:
                    await asyncio.sleep(0.1)
            # Warmup worker process first so spawn latency doesn't count
            await cli.post(
                "/mcp",
                headers={"MCP-Protocol-Version": "2026-07-28", "Content-Type": "application/json", "Accept": "application/json", "Mcp-Method": "tools/list"},
                json={"jsonrpc": "2.0", "id": 0, "method": "tools/list", "params": {}},
            )
            async def call(rid: int) -> httpx.Response:
                return await cli.post(
                    "/mcp",
                    headers={"MCP-Protocol-Version": "2026-07-28", "Content-Type": "application/json", "Accept": "application/json", "Mcp-Method": "tools/call", "Mcp-Name": "t1"},
                    json={"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": "t1", "arguments": {}}},
                )
            resps = await asyncio.gather(call(1), call(2), call(3), call(4))
            print("CONC_1_QUEUE_TIMEOUT_008:", [(r.status_code, r.json().get("error", {}).get("data", {}).get("reason")) for r in resps])
    finally:
        proc.terminate()
        proc.wait(timeout=5)
        srv.close()
        await srv.wait_closed()


async def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        await test_wrap_flags_and_env(tmp)
        await test_proxy_stdio_header_env_and_queue_flags(tmp)


if __name__ == "__main__":
    asyncio.run(main())
