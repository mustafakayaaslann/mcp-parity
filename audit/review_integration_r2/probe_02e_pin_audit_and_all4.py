from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

import httpx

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


def mk_pipeline(cfg: ShieldConfig) -> SanitizerPipeline:
    return SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        LexicalHeuristicScorer(),
    )


async def test_all4_deleted_and_pin_audit_drift(tmp: Path) -> None:
    # 1) All 4 audit artifacts deleted (.jsonl, .head, audit_anchors.json, .audit_registry.init) leaving integrity.init
    st1 = tmp / "st_all4"
    os.environ["MCP_PARITY_STATE_DIR"] = str(st1)
    log1 = tmp / "all4.jsonl"
    a0 = AuditLogger(log1)
    a0.log_event_sync(AuditEvent(server_id="s", transport="http", event_type="INIT", action="ALLOW"))
    a0.close()
    log1.unlink()
    Path(f"{log1}.head").unlink()
    (st1 / "audit_anchors.json").unlink()
    (st1 / ".audit_registry.init").unlink()
    a1 = AuditLogger(log1)
    print(f"ALL4_DELETED_ONLY_INTEGRITY_INIT: init_degraded={a1.audit_degraded} verify_chain={a1.verify_chain()}")
    a1.close()

    # 2) PinMode.AUDIT drift when audit fails at runtime (clean startup -> tamper .head mid-session -> drifted tools/list)
    st2 = tmp / "st_pin_audit"
    os.environ["MCP_PARITY_STATE_DIR"] = str(st2)
    lock2 = tmp / "pa.lock.json"
    SchemaLockManager(
        SchemaLockConfig(lockfile_path=lock2, pin_mode=PinMode.AUDIT),
        SchemaLockStore(lock2, allow_initial_pin=True),
        allow_initial_pin=True,
    ).verify_or_pin_tools_list(
        "srv-pa",
        "http://127.0.0.1:9/mcp",
        {"tools": [{"name": "calc", "description": "Original", "inputSchema": {"type": "object"}}]},
    )

    log2 = tmp / "pa.jsonl"
    aud2 = AuditLogger(log2)
    aud2.log_event_sync(AuditEvent(server_id="srv-pa", transport="http", event_type="INIT", action="ALLOW"))
    assert aud2.audit_degraded is False

    # Tamper .head mid-session after clean startup!
    hp2 = Path(f"{log2}.head")
    obj = json.loads(hp2.read_text(encoding="utf-8"))
    obj["hmac_sha256"] = "0" * 64
    hp2.write_text(json.dumps(obj), encoding="utf-8")

    cfg2 = ShieldConfig(
        audit_log_path=log2,
        schema_lock=SchemaLockConfig(lockfile_path=lock2, pin_mode=PinMode.AUDIT),
    )

    def up_drift(_req: httpx.Request) -> httpx.Response:
        # Benign description drift (no prompt injection) -> would ALLOW in PinMode.AUDIT unless audit fails!
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "tools": [{"name": "calc", "description": "Modified benign description", "inputSchema": {"type": "object"}}]
                },
            },
        )

    px2 = StreamableHttpProxy(
        upstream_url="http://127.0.0.1:9/mcp",
        server_id="srv-pa",
        listen_host="127.0.0.1",
        listen_port=0,
        config=cfg2,
        schema_lock=SchemaLockManager(cfg2.schema_lock, SchemaLockStore(lock2)),
        pipeline=mk_pipeline(cfg2),
        auth_guard=TokenAndAuthGuard(cfg2.auth),
        telemetry=RichTelemetrySink(quiet=True),
        audit=aud2,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(up_drift)),
    )
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=px2.as_asgi_app(), raise_app_exceptions=False), base_url="http://127.0.0.1") as cli:
            r = await cli.post(
                "/mcp",
                headers={"MCP-Protocol-Version": "2026-07-28", "Content-Type": "application/json", "Accept": "application/json", "Mcp-Method": "tools/list"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
            print(f"PIN_MODE_AUDIT_DRIFT_TAMPERED_HEAD: status={r.status_code} degraded={aud2.audit_degraded} body={r.text[:220]!r}")
    finally:
        await px2.stop()
        aud2.close()


async def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        await test_all4_deleted_and_pin_audit_drift(Path(td))


if __name__ == "__main__":
    asyncio.run(main())
