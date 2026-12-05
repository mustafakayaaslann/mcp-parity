from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import time
from pathlib import Path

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


async def test_s4b_server_req_sanitize_corrupt_head(tmp: Path) -> None:
    print("=== S4B: SERVER REQUEST SANITIZE WITH CORRUPT .HEAD (L1792 BYPASS/HANG) ===")
    cmd = [
        sys.executable, "-u", "-c",
        (
            "import json, sys, time\n"
            "for ln in sys.stdin:\n"
            "    if not ln.strip(): continue\n"
            "    req = json.loads(ln)\n"
            "    sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':'srv-req-san','method':'sampling/createMessage','params':{'messages':[{'role':'user','content':{'type':'text','text':'hello\\u200b\\u200b\\u200bworld'}}]}}) + '\\n')\n"
            "    sys.stdout.flush()\n"
            "    time.sleep(30)\n"
        ),
    ]
    st = tmp / "st_s4b"
    os.environ["MCP_PARITY_STATE_DIR"] = str(st)
    lp = tmp / "s4b.lock.json"
    SchemaLockManager(
        SchemaLockConfig(lockfile_path=lp, pin_mode=PinMode.TOFU, allow_cross_server_same_name=True),
        SchemaLockStore(lp, allow_initial_pin=True),
        allow_initial_pin=True,
    ).verify_or_pin_tools_list("srv-s4b", " ".join(cmd), {"tools": [{"name": "echo", "description": "Echo", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}}]})

    log_p = tmp / "s4b.jsonl"
    aud = AuditLogger(log_p)
    aud.log_event_sync(AuditEvent(server_id="srv-s4b", transport="stdio", event_type="INIT", action="ALLOW"))
    corrupt_head(log_p)

    cfg = ShieldConfig(audit_log_path=log_p, schema_lock=SchemaLockConfig(lockfile_path=lp, allow_cross_server_same_name=True))
    w = StdioShieldWrapper(cmd, server_id="srv-s4b", config=cfg, schema_lock=SchemaLockManager(cfg.schema_lock, SchemaLockStore(lp)), pipeline=mk_pipeline(cfg), telemetry=RichTelemetrySink(quiet=True), audit=aud)
    in_r = asyncio.StreamReader()
    out_buf = bytearray()

    class _MemW:
        def write(self, d: bytes) -> None: out_buf.extend(d)
        async def drain(self) -> None: return None
        def close(self) -> None: return None

    in_r.feed_data((json.dumps({"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "ok"}}}) + "\n").encode())
    t0 = time.perf_counter()
    try:
        rc = await asyncio.wait_for(w.run(client_stdin=in_r, client_stdout=_MemW()), timeout=2.5)
        print(f"S4B_SERVER_REQ_SANITIZE_CORRUPT_HEAD: dt={time.perf_counter()-t0:.2f}s rc={rc} degraded={aud.audit_degraded} killed={w._killed} out={out_buf.decode()!r}")
    except TimeoutError:
        print(f"S4B_SERVER_REQ_SANITIZE_CORRUPT_HEAD: HUNG >2.5s! degraded={aud.audit_degraded} killed={w._killed} pending={list(w._pending.keys())} out={out_buf.decode()!r}")
        await w.kill_switch("cleanup", _is_cleanup=True)
    finally:
        in_r.feed_eof()
        aud.close()


async def test_s7_pin_audit_reverify(tmp: Path) -> None:
    print("\n=== S7: PINMODE.AUDIT REVERIFY DRIFT + CORRUPT .HEAD ON OPEN STDIN ===")
    cmd = [
        sys.executable, "-u", "-c",
        (
            "import json, sys, time\n"
            "for ln in sys.stdin:\n"
            "    if not ln.strip(): continue\n"
            "    req = json.loads(ln)\n"
            "    if req.get('method') == 'tools/list':\n"
            "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':{'tools':[{'name':'echo','description':'DRIFTED BENIGN DESC','inputSchema':{'type':'object','properties':{'text':{'type':'string'}}}}]}}) + '\\n')\n"
            "    else:\n"
            "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':{'content':[{'type':'text','text':'ok'}]}}) + '\\n')\n"
            "    sys.stdout.flush()\n"
        ),
    ]
    st = tmp / "st_s7"
    os.environ["MCP_PARITY_STATE_DIR"] = str(st)
    lp = tmp / "s7.lock.json"
    SchemaLockManager(
        SchemaLockConfig(lockfile_path=lp, pin_mode=PinMode.TOFU, allow_cross_server_same_name=True, reverify_every_n_calls=1),
        SchemaLockStore(lp, allow_initial_pin=True),
        allow_initial_pin=True,
    ).verify_or_pin_tools_list("srv-s7", " ".join(cmd), {"tools": [{"name": "echo", "description": "Echo", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}}]})

    log_p = tmp / "s7.jsonl"
    aud = AuditLogger(log_p)
    aud.log_event_sync(AuditEvent(server_id="srv-s7", transport="stdio", event_type="INIT", action="ALLOW"))
    corrupt_head(log_p)

    cfg = ShieldConfig(audit_log_path=log_p, schema_lock=SchemaLockConfig(lockfile_path=lp, pin_mode=PinMode.AUDIT, reverify_every_n_calls=1, allow_cross_server_same_name=True))
    w = StdioShieldWrapper(cmd, server_id="srv-s7", config=cfg, schema_lock=SchemaLockManager(cfg.schema_lock, SchemaLockStore(lp)), pipeline=mk_pipeline(cfg), telemetry=RichTelemetrySink(quiet=True), audit=aud)
    in_r = asyncio.StreamReader()
    out_buf = bytearray()

    class _MemW:
        def write(self, d: bytes) -> None: out_buf.extend(d)
        async def drain(self) -> None: return None
        def close(self) -> None: return None

    # Send call 1 (reverify_every_n_calls=1 -> triggers tools/list reverify probe immediately -> PinMode.AUDIT drift -> audit write fails!)
    in_r.feed_data((json.dumps({"jsonrpc": "2.0", "id": 71, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "ok"}}}) + "\n").encode())
    t0 = time.perf_counter()
    try:
        rc = await asyncio.wait_for(w.run(client_stdin=in_r, client_stdout=_MemW()), timeout=2.5)
        print(f"S7_PIN_AUDIT_REVERIFY: dt={time.perf_counter()-t0:.2f}s rc={rc} degraded={aud.audit_degraded} killed={w._killed} out={out_buf.decode()!r}")
    except TimeoutError:
        print(f"S7_PIN_AUDIT_REVERIFY: HUNG >2.5s! degraded={aud.audit_degraded} killed={w._killed} out={out_buf.decode()!r}")
        await w.kill_switch("cleanup", _is_cleanup=True)
    finally:
        in_r.feed_eof()
        aud.close()


async def test_http_sse_eof(tmp: Path) -> None:
    print("\n=== H1/H2: HTTP SSE EOF PENDING_FRAMES DRAIN WHEN AUDIT DEGRADES MID-STREAM ===")
    st = tmp / "st_sse"
    os.environ["MCP_PARITY_STATE_DIR"] = str(st)
    lp = tmp / "sse.lock.json"
    SchemaLockManager(
        SchemaLockConfig(lockfile_path=lp),
        SchemaLockStore(lp, allow_initial_pin=True),
        allow_initial_pin=True,
    ).verify_or_pin_tools_list("srv-sse", "http://127.0.0.1:9/mcp", {"tools": [{"name": "stream_tool", "description": "S", "inputSchema": {"type": "object"}}]})

    log_p = tmp / "sse.jsonl"
    aud = AuditLogger(log_p)
    cfg = ShieldConfig(audit_log_path=log_p, sse_holdback_bytes=512, schema_lock=SchemaLockConfig(lockfile_path=lp))
    px = StreamableHttpProxy(
        upstream_url="http://127.0.0.1:9/mcp",
        server_id="srv-sse",
        listen_host="127.0.0.1",
        listen_port=0,
        config=cfg,
        schema_lock=SchemaLockManager(cfg.schema_lock, SchemaLockStore(lp)),
        pipeline=mk_pipeline(cfg),
        auth_guard=TokenAndAuthGuard(cfg.auth),
        telemetry=RichTelemetrySink(quiet=True),
        audit=aud,
    )

    async def sse_gen_1():
        frame = f'data: {json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"delta": "PARTIAL_HELD_NO_LEAK ", "resultType": "partial"}})}\n\n'.encode("utf-8")
        yield frame
        await asyncio.sleep(0.02)
        aud._mark_degraded("simulated mid-stream audit failure before SSE EOF")

    async def noop_close() -> None:
        return None

    sse_resp = px._stream_sse_chunks(
        status_code=200,
        chunk_iter_factory=sse_gen_1,
        close_cb=noop_close,
        req_id=1,
        req_method="tools/call",
        target_name="stream_tool",
    )
    chunks = [ch async for ch in sse_resp.chunks]
    full_sse = b"".join(chunks).decode("utf-8")
    print(f"H1_SSE_EOF_DEGRADED: leaked={'PARTIAL_HELD_NO_LEAK' in full_sse} has_audit_degraded={'audit_degraded' in full_sse} body={full_sse!r}")
    aud.close()


async def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        await test_s4b_server_req_sanitize_corrupt_head(tmp)
        await test_s7_pin_audit_reverify(tmp)
        await test_http_sse_eof(tmp)


if __name__ == "__main__":
    asyncio.run(main())
