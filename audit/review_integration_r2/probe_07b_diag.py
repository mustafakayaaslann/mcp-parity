from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from mcp_parity.auth.token_guard import TokenAndAuthGuard
from mcp_parity.config import PinMode, SchemaLockConfig, ShieldConfig
from mcp_parity.engine.classifier import LexicalHeuristicScorer
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditEvent, AuditLogger
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.http_proxy import StreamableHttpProxy
from mcp_parity.transport.stdio_wrapper import StdioShieldWrapper

EXE = str(Path(sys.executable).parent / ("mcp-parity.exe" if sys.platform == "win32" else "mcp-parity"))


def mk_pipeline(cfg: ShieldConfig) -> SanitizerPipeline:
    return SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        LexicalHeuristicScorer(),
    )


def corrupt_head(log_p: Path) -> None:
    hp = Path(f"{log_p}.head")
    obj = json.loads(hp.read_text(encoding="utf-8"))
    obj["hmac_sha256"] = "0" * 64
    hp.write_text(json.dumps(obj), encoding="utf-8")


async def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)

        # 1) Diagnose S1 lockfile_missing!
        cmd_sleep = [sys.executable, "-u", "-c", "import time, sys\nfor ln in sys.stdin:\n    time.sleep(30)\ntime.sleep(30)\n"]
        st1 = tmp / "st1"
        os.environ["MCP_PARITY_STATE_DIR"] = str(st1)
        lp1 = tmp / "s1.lock.json"
        rep = SchemaLockManager(
            SchemaLockConfig(lockfile_path=lp1, pin_mode=PinMode.STRICT, allow_cross_server_same_name=True),
            SchemaLockStore(lp1, allow_initial_pin=True),
            allow_initial_pin=True,
        ).verify_or_pin_tools_list("srv-s1", " ".join(cmd_sleep), {"tools": [{"name": "echo", "description": "Echo", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}}]})
        print(f"DIAG_PIN_EXISTS={lp1.exists()} rep_verified={rep.verified}")
        cfg1 = ShieldConfig(schema_lock=SchemaLockConfig(lockfile_path=lp1, allow_cross_server_same_name=True))
        mgr1 = SchemaLockManager(cfg1.schema_lock, SchemaLockStore(lp1))
        try:
            res_chk = mgr1.verify_tool_call_allowed("srv-s1", "echo", {"text": "ok"})
            print("DIAG_MGR1_CALL:", res_chk)
        except Exception as exc:
            print("DIAG_MGR1_ERR:", repr(exc))

        # 2) Diagnose S2 real CLI wrap with enough startup wait (2.5s) AND read stdout/stderr!
        st2 = tmp / "st2"
        os.environ["MCP_PARITY_STATE_DIR"] = str(st2)
        lp2 = tmp / "s2.lock.json"
        SchemaLockManager(
            SchemaLockConfig(lockfile_path=lp2, allow_cross_server_same_name=True),
            SchemaLockStore(lp2, allow_initial_pin=True),
            allow_initial_pin=True,
        ).verify_or_pin_tools_list("srv-s2", " ".join(cmd_sleep), {"tools": [{"name": "echo", "description": "Echo", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}}]})
        log2 = tmp / "s2.jsonl"
        a2 = AuditLogger(log2)
        a2.log_event_sync(AuditEvent(server_id="srv-s2", transport="stdio", event_type="INIT", action="ALLOW"))
        a2.close()
        env_w = dict(os.environ, MCP_PARITY_STATE_DIR=str(st2), PYTHONUTF8="1", PYTHONPATH=str(REPO_ROOT / "src"))
        proc_w = subprocess.Popen(
            [EXE, "wrap", "--server-id", "srv-s2", "--lockfile", str(lp2), "--audit-log", str(log2), "--quiet", "--", *cmd_sleep],
            cwd=str(tmp), env=env_w, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert proc_w.stdin is not None and proc_w.stdout is not None and proc_w.stderr is not None
        await asyncio.sleep(2.5)
        print(f"S2_PRE_WRITE_POLL: {proc_w.poll()}")
        corrupt_head(log2)
        proc_w.stdin.write((json.dumps({"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "hello\u200b\u200b\u200bworld"}}}) + "\n").encode("utf-8"))
        proc_w.stdin.flush()
        # Keep stdin OPEN!
        t0 = time.perf_counter()
        try:
            rc_w = await asyncio.wait_for(asyncio.to_thread(proc_w.wait), timeout=6.0)
            out_w = proc_w.stdout.read().decode("utf-8", errors="replace").strip()
            err_w = proc_w.stderr.read().decode("utf-8", errors="replace").strip()
            print(f"S2_REAL_CLI_WRAP_OPEN_PIPE: dt={time.perf_counter()-t0:.2f}s rc={rc_w} out={out_w!r} err={err_w!r}")
        except TimeoutError:
            # Read whatever was written to stdout/stderr without blocking!
            proc_w.stdin.close()
            rc_w2 = proc_w.wait(timeout=3)
            out_w = proc_w.stdout.read().decode("utf-8", errors="replace").strip()
            err_w = proc_w.stderr.read().decode("utf-8", errors="replace").strip()
            print(f"S2_REAL_CLI_WRAP_OPEN_PIPE_HUNG: after_stdin_close rc={rc_w2} out={out_w!r} err={err_w!r}")


if __name__ == "__main__":
    asyncio.run(main())
