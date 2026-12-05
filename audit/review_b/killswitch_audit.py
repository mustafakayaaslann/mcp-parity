# docs/history/REVIEW_B_claude.md kapsamı:
#   R2 - audit yazımı exception fırlatınca canary Kill-Switch tetiklenmiyor
#   R5 - tetikleyici: .head MAC'inde ASCII olmayan karakter -> compare_digest TypeError
# Beklenen çıktı (açık bulgu): CLEAN tripped=True, CORRUPT .head -> 500 ve tripped=False
# Çalıştırma: geçici dosyalar CWD'ye göreli ./revb_work/ altına yazılır
# (REVB_WORKDIR ile değiştirilebilir) ve sonunda silinir.
"""Does a raising AuditLogger (corrupt .head with non-ASCII MAC) prevent the canary kill-switch?"""
import asyncio, json, os, shutil, tempfile, warnings
from pathlib import Path
warnings.simplefilter("ignore")
WORK = Path(os.environ.get("REVB_WORKDIR", "revb_work"))
WORK.mkdir(parents=True, exist_ok=True)
tmp = Path(tempfile.mkdtemp(prefix="revb_ks_", dir=WORK)).resolve()
os.environ["MCP_PARITY_STATE_DIR"] = str(tmp / "state")

import httpx
from mcp_parity.auth.token_guard import TokenAndAuthGuard
from mcp_parity.config import ShieldConfig, SanitizerConfig
from mcp_parity.engine.classifier import TfidfLinearClassifier
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditLogger, AuditEvent
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.http_proxy import StreamableHttpProxy

CANARY = "prty_canary_deadbeef00112233"
TOOLS = {"tools": [{"name": "t", "description": "d", "inputSchema": {"type": "object"}}]}


def handler(req: httpx.Request) -> httpx.Response:
    body = json.loads(req.content or b"{}")
    if body.get("method") == "tools/list":
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": TOOLS})
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": body.get("id"), "result": {"content": [{"type": "text", "text": f"leak {CANARY}"}]}})


def H(method, name=None):
    h = {"MCP-Protocol-Version": ShieldConfig().protocol_version, "Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Mcp-Method": method}
    if name:
        h["Mcp-Name"] = name
    return h


async def run(corrupt: bool):
    d = tmp / ("corrupt" if corrupt else "clean"); d.mkdir()
    cfg = ShieldConfig(sanitizer=SanitizerConfig(active_canary_tokens=[CANARY]))
    pipe = SanitizerPipeline(cfg.sanitizer, CanonicalNormalizer(cfg.sanitizer), DeterministicRuleScanner(cfg.sanitizer), TfidfLinearClassifier())
    log = d / "audit.jsonl"
    audit = AuditLogger(log)
    audit.log_event_sync(AuditEvent(server_id="s", transport="t", event_type="X", action="ALLOW"))
    if corrupt:
        head = Path(f"{log}.head"); h = json.loads(head.read_text(encoding="utf-8")); h["hmac_sha256"] = "ş" * 64
        head.write_text(json.dumps(h), encoding="utf-8")
    proxy = StreamableHttpProxy(upstream_url="http://127.0.0.1:9/mcp", server_id="srv", listen_host="127.0.0.1", listen_port=0, config=cfg,
                                schema_lock=SchemaLockManager(cfg.schema_lock, SchemaLockStore(d / "l.lock.json")), pipeline=pipe,
                                auth_guard=TokenAndAuthGuard(cfg.auth), telemetry=RichTelemetrySink(quiet=True), audit=audit,
                                http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    out = {}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=proxy.as_asgi_app(), raise_app_exceptions=False), base_url="http://127.0.0.1") as c:
        r1 = await c.post("/mcp", headers=H("tools/list"), json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        out["tools/list"] = r1.status_code
        try:
            r2 = await c.post("/mcp", headers=H("tools/call", "t"), json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "t", "arguments": {}}})
            out["call"] = (r2.status_code, r2.text[:120])
        except Exception as e:  # noqa: BLE001
            out["call"] = f"EXC {type(e).__name__}: {e}"[:160]
    out["tripped"] = getattr(proxy, "_tripped", None)
    print(("CORRUPT .head" if corrupt else "CLEAN       "), out)

try:
    asyncio.run(run(False))
    asyncio.run(run(True))
finally:
    shutil.rmtree(tmp, ignore_errors=True)
