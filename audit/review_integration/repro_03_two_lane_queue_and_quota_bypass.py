"""Seam 2c repro: Queue timeout fails closed (never ALLOW) + CARBON-03 cross-lane UTF-8 escape & single-JWT / Mcp-Session-Id bulk quota bypass."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import time
import warnings
from pathlib import Path

warnings.simplefilter("ignore")
REPO = Path(__file__).resolve().parents[2]
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))

import httpx
import jwt
from mcp_parity.auth.token_guard import TokenAndAuthGuard
from mcp_parity.config import AuthGuardConfig, SchemaLockConfig, ShieldConfig
from mcp_parity.engine.classifier import LexicalHeuristicScorer
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditLogger
from mcp_parity.telemetry.console import RichTelemetrySink
import mcp_parity.transport.base as base_mod
from mcp_parity.transport.base import (
    ScanTarget,
    _cleanup_all_coordinators_atexit,
    derive_scan_client_key,
    evaluate_json_payload_async,
)
from mcp_parity.transport.http_proxy import StreamableHttpProxy

TOOLS = {
    "tools": [
        {"name": "bulk_job", "description": "Heavy tool", "inputSchema": {"type": "object"}},
        {"name": "utf8_job", "description": "UTF-8 tool", "inputSchema": {"type": "object"}},
    ]
}


def mk_pipe(cfg: ShieldConfig) -> SanitizerPipeline:
    return SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        LexicalHeuristicScorer(),
    )


async def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        tp = Path(td)
        os.environ["MCP_PARITY_STATE_DIR"] = str(tp / "state")

        # 1) CARBON-03a: Cross-lane escape via 3-byte UTF-8 ("€" * 260_000 = 260,000 chars <= 262,144, 780,000 UTF-8 bytes > 262,144)
        cfg1 = ShieldConfig()
        coord1 = base_mod._get_loop_coordinator(asyncio.get_running_loop())
        bulk_submitted = []
        normal_submitted = []
        orig_bulk_eval = coord1.bulk_pool.execute_frame
        orig_norm_eval = coord1.pool.execute_frame
        orig_rwf = coord1.run_worker_frame
        offloaded_flags = []

        async def _spy_rwf(frame_bytes, **kwargs):
            offloaded_flags.append(callable(frame_bytes))
            return await orig_rwf(frame_bytes, **kwargs)

        async def _spy_bulk(*args, **kwargs):
            bulk_submitted.append(len(args[0]))
            return await orig_bulk_eval(*args, **kwargs)

        async def _spy_norm(*args, **kwargs):
            normal_submitted.append(len(args[0]))
            return await orig_norm_eval(*args, **kwargs)

        coord1.run_worker_frame = _spy_rwf  # type: ignore[method-assign]
        coord1.bulk_pool.execute_frame = _spy_bulk  # type: ignore[method-assign]
        coord1.pool.execute_frame = _spy_norm  # type: ignore[method-assign]
        try:
            payload_utf8 = {"content": [{"type": "text", "text": "€" * 260_000}]}
            v_utf8, _ = await evaluate_json_payload_async(
                mk_pipe(cfg1),
                payload_utf8,
                target=ScanTarget.TOOL_RESULT,
                server_id="s-utf8",
                tool_name="utf8_job",
                method="tools/call",
                config=cfg1,
            )
            print(
                "1_CARBON03a_UTF8_780KB_LANE:",
                "verdict=", v_utf8.action.value,
                "utf8_bytes=", len(("€" * 260_000).encode("utf-8")),
                "normal_lane_calls=", len(normal_submitted),
                "bulk_lane_calls=", len(bulk_submitted),
                "offloaded_serialize=", offloaded_flags,
            )
        finally:
            coord1.run_worker_frame = orig_rwf  # type: ignore[method-assign]
            coord1.bulk_pool.execute_frame = orig_bulk_eval  # type: ignore[method-assign]
            coord1.pool.execute_frame = orig_norm_eval  # type: ignore[method-assign]

        # 2) CARBON-03b: Authenticated SINGLE JWT starves legitimate Client B's bulk scan into 403 scan_queue_timeout (also confirms timeout != ALLOW!)
        secret = "carbon03-hs256-jwt-secret-32byte!"
        now = int(time.time())
        aud = "https://mcp-parity.local/api"
        jwt_att = jwt.encode({"sub": "attacker", "aud": aud, "iat": now, "exp": now + 300}, secret, algorithm="HS256")
        jwt_vic = jwt.encode({"sub": "victim", "aud": aud, "iat": now, "exp": now + 300}, secret, algorithm="HS256")

        lock2 = tp / "q2.lock.json"
        SchemaLockManager(
            SchemaLockConfig(lockfile_path=lock2),
            SchemaLockStore(lock2, allow_initial_pin=True),
            allow_initial_pin=True,
        ).verify_or_pin_tools_list("s-q2", "http://127.0.0.1:9/mcp", TOOLS)

        cfg2 = ShieldConfig(
            auth=AuthGuardConfig(
                require_inbound_auth=True,
                expected_resource_uri=aud,
                jwt_hmac_secret=secret,
                jwt_allowed_algorithms=["HS256"],
            ),
            schema_lock=SchemaLockConfig(lockfile_path=lock2),
            scan_queue_timeout_seconds=0.35,
            scan_timeout_seconds=1.5,
            max_bulk_concurrent_scans=2,
            max_per_client_bulk_scans=1,
        )
        # 1.8 MiB BiDi-heavy text takes ~1.0-1.5s to scan in bulk_pool (well above 0.35s queue timeout)
        heavy_bidi = (("\u202e" + "word " * 10) * 35_000)[:1_800_000]
        aud2 = AuditLogger(tp / "q2_audit.jsonl")
        px2 = StreamableHttpProxy(
            upstream_url="http://127.0.0.1:9/mcp",
            server_id="s-q2",
            listen_host="127.0.0.1",
            listen_port=0,
            config=cfg2,
            schema_lock=SchemaLockManager(cfg2.schema_lock, SchemaLockStore(lock2)),
            pipeline=mk_pipe(cfg2),
            auth_guard=TokenAndAuthGuard(cfg2.auth),
            telemetry=RichTelemetrySink(quiet=True),
            audit=aud2,
            http_client=httpx.AsyncClient(
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(
                        200,
                        json={
                            "jsonrpc": "2.0",
                            "id": json.loads(req.content)["id"],
                            "result": {"content": [{"type": "text", "text": heavy_bidi if json.loads(req.content)["id"] < 10 else "victim clean ok " + ("x" * 300_000)}]},
                        },
                    )
                )
            ),
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=px2.as_asgi_app(), raise_app_exceptions=False),
            base_url="http://127.0.0.1",
            timeout=10.0,
        ) as c2:
            async def _call(rid: int, auth_hdr: str):
                return await c2.post(
                    "/mcp",
                    headers={
                        "MCP-Protocol-Version": "2026-07-28",
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                        "Authorization": auth_hdr,
                        "Mcp-Method": "tools/call",
                        "Mcp-Name": "bulk_job",
                    },
                    json={"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": "bulk_job", "arguments": {}}},
                )

            att_tasks = [
                asyncio.create_task(_call(1, f"Bearer {jwt_att}")),
                asyncio.create_task(_call(2, f"bearer {jwt_att}")),
                asyncio.create_task(_call(3, f"BEARER {jwt_att}")),
            ]
            await asyncio.sleep(0.08)
            r_victim = await _call(10, f"Bearer {jwt_vic}")
            att_resps = await asyncio.gather(*att_tasks)
            print(
                "2_CARBON03b_SINGLE_JWT_DOS:",
                "attacker_statuses=", [r.status_code for r in att_resps],
                "victim_status=", r_victim.status_code,
                "victim_error=", r_victim.json().get("error"),
            )
        await px2.stop()
        aud2.close()

        # 3) CARBON-03c: Unauthenticated client keys (spoofed Mcp-Session-Id vs missing IP fallback)
        unauth_keys = [derive_scan_client_key([("mcp-session-id", f"spoof-{i}")]) for i in range(4)]
        headerless_key = derive_scan_client_key([])
        print("3_CARBON03c_CLIENT_KEYS:", "spoofed_sess=", unauth_keys, "headerless=", headerless_key)

        _cleanup_all_coordinators_atexit()


if __name__ == "__main__":
    asyncio.run(main())
