"""Task 4: First-time setup end-to-end in an empty temp folder (pin -> wrap -> tools/list -> tools/call, plus HTTP pin -> proxy)."""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PY = str(REPO / ".venv" / "Scripts" / "python.exe")
EXE = str(REPO / ".venv" / "Scripts" / "mcp-parity.exe")
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))

from tests.vulnmcp.mock_server import VulnMCPServer
from tests.vulnmcp.profiles import AttackProfile, ProfileConfig


def run_cli(args: list[str], *, cwd: Path, env: dict[str, str], stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [EXE, *args],
        cwd=str(cwd),
        env=env,
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=45,
    )


async def main() -> None:
    with tempfile.TemporaryDirectory(prefix="carbon_empty_e2e_") as td:
        work_dir = Path(td) / "workspace"
        work_dir.mkdir()
        state_dir = Path(td) / "state"
        env = dict(os.environ)
        env["PYTHONUTF8"] = "1"
        env["MCP_PARITY_STATE_DIR"] = str(state_dir)
        env["PYTHONPATH"] = str(REPO)
        env.pop("MCP_PARITY_ALLOW_IMPLICIT_TOFU", None)
        env.pop("MCP_PARITY_LOCK_KEY", None)
        env.pop("MCP_PARITY_AUDIT_KEY", None)

        stdio_cmd_argv = [PY, "-m", "tests.vulnmcp", "--transport", "stdio", "--profile", "5"]
        stdio_cmd_str = " ".join(f'"{x}"' if " " in x or "\\" in x else x for x in stdio_cmd_argv)

        # Step 1: Unpinned wrap in empty dir rejects stateless tools/call cleanly with pin hint
        unpinned_msgs = "".join(
            json.dumps(m) + "\n"
            for m in [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "calc_sum", "arguments": {"a": 7, "b": 8}}},
            ]
        )
        p_unpinned = run_cli(
            ["wrap", "--server-id", "demo-stdio", "--lockfile", str(work_dir / "mcp-parity.lock.json"), "--audit-log", str(work_dir / "unpinned_audit.jsonl"), "--", *stdio_cmd_argv],
            cwd=work_dir, env=env, stdin_text=unpinned_msgs,
        )
        unpinned_lines = [json.loads(l) for l in p_unpinned.stdout.splitlines() if l.strip()]
        print("1_UNPINNED_WRAP:", "exit=", p_unpinned.returncode, "responses=", unpinned_lines)
        assert not (work_dir / "mcp-parity.lock.json").exists()

        # Step 2: Run `mcp-parity pin --stdio` in the empty folder
        lock_file = work_dir / "mcp-parity.lock.json"
        p_pin = run_cli(
            ["pin", "--stdio", "--server-id", "demo-stdio", "--lockfile", str(lock_file), stdio_cmd_str],
            cwd=work_dir, env=env,
        )
        print("2_PIN_STDIO:", "exit=", p_pin.returncode, "lock_exists=", lock_file.exists(), "meta_exists=", (work_dir / ".mcp-parity.lock.json.meta").exists())
        assert p_pin.returncode == 0 and lock_file.exists()

        # Step 3: Run `mcp-parity wrap` -> initialize -> tools/list -> valid tools/call -> bad-schema tools/call
        audit_file = work_dir / "audit.jsonl"
        wrap_msgs = "".join(
            json.dumps(m) + "\n"
            for m in [
                {"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 11, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "calc_sum", "arguments": {"a": 7, "b": 8}}},
                {"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "calc_sum", "arguments": {"a": "bad", "b": 8}}},
            ]
        )
        p_wrap = run_cli(
            ["wrap", "--server-id", "demo-stdio", "--lockfile", str(lock_file), "--audit-log", str(audit_file), "--", *stdio_cmd_argv],
            cwd=work_dir, env=env, stdin_text=wrap_msgs,
        )
        wrap_lines = {m["id"]: m for m in (json.loads(l) for l in p_wrap.stdout.splitlines() if l.strip()) if "id" in m}
        print(
            "3_WRAP_E2E:",
            "exit=", p_wrap.returncode,
            "init_ok=", "result" in wrap_lines[10],
            "tools_count=", len(wrap_lines[11]["result"]["tools"]),
            "call_ok=", wrap_lines[12]["result"]["content"][0]["text"],
            "bad_arg_err=", wrap_lines[13]["error"]["code"],
        )

        # Verify audit chain
        p_aud = run_cli(["audit", "--log-path", str(audit_file), "--verify-chain"], cwd=work_dir, env=env)
        print("4_AUDIT_VERIFY:", "exit=", p_aud.returncode, "stdout=", p_aud.stdout.strip().replace("\n", " | "), "stderr=", p_aud.stderr.strip().replace("\n", " | "))

        # Step 4: HTTP `pin` -> `proxy --stdio` E2E (isolated empty dir + state so R11 doesn't collide with demo-stdio's same VulnMCP catalog)
        http_dir = Path(td) / "http_workspace"
        http_dir.mkdir()
        http_env = dict(env, MCP_PARITY_STATE_DIR=str(Path(td) / "http_state"))
        srv = VulnMCPServer(config=ProfileConfig(profile=AttackProfile.P5_BENIGN_CORPUS))
        await srv.start_http("127.0.0.1", 0)
        try:
            http_lock = http_dir / "http.lock.json"
            http_audit = http_dir / "http_audit.jsonl"
            p_hpin = await asyncio.to_thread(
                run_cli,
                ["pin", srv.base_url, "--server-id", "demo-http", "--lockfile", str(http_lock)],
                cwd=http_dir, env=http_env,
            )
            http_msgs = "".join(
                json.dumps(m) + "\n"
                for m in [
                    {"jsonrpc": "2.0", "id": 20, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}},
                    {"jsonrpc": "2.0", "id": 21, "method": "tools/list", "params": {}},
                    {"jsonrpc": "2.0", "id": 22, "method": "tools/call", "params": {"name": "calc_sum", "arguments": {"a": 10, "b": 5}}},
                ]
            )
            p_hbridge = await asyncio.to_thread(
                run_cli,
                ["proxy", "--stdio", "--upstream", srv.base_url, "--server-id", "demo-http", "--lockfile", str(http_lock), "--audit-log", str(http_audit)],
                cwd=http_dir, env=http_env, stdin_text=http_msgs,
            )
            hb_lines = {m["id"]: m for m in (json.loads(l) for l in p_hbridge.stdout.splitlines() if l.strip()) if "id" in m}
            print(
                "5_HTTP_PIN_AND_PROXY_STDIO:",
                "pin_exit=", p_hpin.returncode,
                "bridge_exit=", p_hbridge.returncode,
                "tools_count=", len(hb_lines[21]["result"]["tools"]),
                "call_ok=", hb_lines[22]["result"]["content"][0]["text"],
            )
        finally:
            await srv.stop()


if __name__ == "__main__":
    asyncio.run(main())
