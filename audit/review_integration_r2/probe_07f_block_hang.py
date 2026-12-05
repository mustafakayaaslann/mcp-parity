from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from mcp_parity.config import PinMode, SchemaLockConfig, ShieldConfig
from mcp_parity.engine.classifier import LexicalHeuristicScorer
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditEvent, AuditLogger
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.stdio_wrapper import StdioShieldWrapper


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
    class _MemW:
        def __init__(self) -> None:
            self.buf = bytearray()
        def write(self, d: bytes) -> None: self.buf.extend(d)
        async def drain(self) -> None: return None
        def close(self) -> None: return None

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cmd = [sys.executable, "-u", "-c", "import time, sys\nfor ln in sys.stdin:\n    time.sleep(30)\n"]
        os.environ["MCP_PARITY_STATE_DIR"] = str(tmp / "st")
        lp = tmp / "l.lock.json"
        SchemaLockManager(
            SchemaLockConfig(lockfile_path=lp, pin_mode=PinMode.TOFU, allow_cross_server_same_name=True),
            SchemaLockStore(lp, allow_initial_pin=True),
            allow_initial_pin=True,
        ).verify_or_pin_tools_list("srv-b", " ".join(cmd), {"tools": [{"name": "echo", "description": "Echo", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}}]})
        log_p = tmp / "b.jsonl"
        aud = AuditLogger(log_p)
        aud.log_event_sync(AuditEvent(server_id="srv-b", transport="stdio", event_type="INIT", action="ALLOW"))
        corrupt_head(log_p)
        cfg = ShieldConfig(audit_log_path=log_p, schema_lock=SchemaLockConfig(lockfile_path=lp, allow_cross_server_same_name=True))
        cfg.sanitizer.max_scan_bytes = 4096
        w = StdioShieldWrapper(cmd, server_id="srv-b", config=cfg, schema_lock=SchemaLockManager(cfg.schema_lock, SchemaLockStore(lp)), pipeline=mk_pipeline(cfg), telemetry=RichTelemetrySink(quiet=True), audit=aud)
        in_r = asyncio.StreamReader()
        out = _MemW()
        in_r.feed_data((json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "ok"}}}) + "\n").encode())
        # Trigger PolicyViolationError (oversized > max_scan_bytes=4096) -> L1101 _audit()!
        in_r.feed_data((json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "X" * 8000}}}) + "\n").encode())
        try:
            rc = await asyncio.wait_for(w.run(client_stdin=in_r, client_stdout=out), timeout=2.5)
            print(f"S8B2_OUTBOUND_SIZE_BLOCK_DEGRADED: rc={rc} degraded={aud.audit_degraded} killed={w._killed} out={out.buf.decode()!r}")
        except TimeoutError:
            print(f"S8B2_OUTBOUND_SIZE_BLOCK_DEGRADED: HUNG >2.5s! degraded={aud.audit_degraded} killed={w._killed} pending={list(w._pending.keys())} out={out.buf.decode()!r}")
            await w.kill_switch("cleanup", _is_cleanup=True)
        finally:
            in_r.feed_eof()
            aud.close()


if __name__ == "__main__":
    asyncio.run(main())
