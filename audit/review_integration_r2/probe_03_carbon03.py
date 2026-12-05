from __future__ import annotations

import asyncio
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

import httpx
import jwt

import sys
REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from mcp_parity.auth.token_guard import TokenAndAuthGuard
from mcp_parity.config import AuthGuardConfig, PinMode, SchemaLockConfig, ShieldConfig
from mcp_parity.engine.classifier import LexicalHeuristicScorer
from mcp_parity.engine.models import RiskAction, ScanTarget
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditLogger
from mcp_parity.telemetry.console import RichTelemetrySink
import mcp_parity.transport.base as base_mod
from mcp_parity.transport.base import (
    derive_scan_client_key,
    evaluate_json_payload_async,
    evaluate_text_async,
)
from mcp_parity.transport.http_proxy import StreamableHttpProxy


def mk_pipeline(cfg: ShieldConfig) -> SanitizerPipeline:
    return SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        LexicalHeuristicScorer(),
    )


async def test_utf8_boundaries_and_lanes(tmp: Path) -> None:
    print("=== CARBON-03 UTF-8 BOUNDARY & TWO-LANE TESTS ===")
    os.environ["MCP_PARITY_STATE_DIR"] = str(tmp / "st_utf8")
    cfg = ShieldConfig()
    pipe = mk_pipeline(cfg)
    coord = base_mod._get_loop_coordinator(asyncio.get_running_loop())

    calls: list[tuple[str, bool]] = []
    orig_rwf = coord.run_worker_frame
    orig_norm = coord.pool.execute_frame
    orig_bulk = coord.bulk_pool.execute_frame

    lane_tag = {"offload": False}

    async def spy_rwf(frame_arg: Any, **kw: Any) -> Any:
        lane_tag["offload"] = callable(frame_arg)
        return await orig_rwf(frame_arg, **kw)

    async def spy_norm(frame: bytes, **kw: Any) -> Any:
        calls.append(("normal", lane_tag["offload"]))
        return await orig_norm(frame, **kw)

    async def spy_bulk(frame: bytes, **kw: Any) -> Any:
        calls.append(("bulk", lane_tag["offload"]))
        return await orig_bulk(frame, **kw)

    coord.run_worker_frame = spy_rwf  # type: ignore[method-assign]
    coord.pool.execute_frame = spy_norm  # type: ignore[method-assign]
    coord.bulk_pool.execute_frame = spy_bulk  # type: ignore[method-assign]

    try:
        cases = [
            ("euro_2046B", "€" * 682),           # <= 2048 B -> fast in-proc
            ("euro_2049B", "€" * 683),           # > 2048 B -> normal worker, no offload
            ("euro_131070B", "€" * 43_690),      # <= 131072 B -> normal worker, no offload
            ("euro_131073B", "€" * 43_691),      # > 131072 B -> normal worker, offload
            ("euro_262143B", "€" * 87_381),      # <= 262144 B -> normal worker, offload
            ("euro_262146B", "€" * 87_382),      # > 262144 B -> bulk worker, offload
            ("emoji_262148B", "😀" * 65_537),    # 65k chars, > 262144 B -> bulk worker, offload
        ]
        for label, s in cases:
            calls.clear()
            v = await evaluate_text_async(
                pipe, s, target=ScanTarget.TOOL_RESULT, server_id="s", tool_name="t", method="tools/call", config=cfg
            )
            print(f"TEXT[{label}] chars={len(s)} utf8={len(s.encode('utf-8'))}: action={v.action} calls={calls}")

        # JSON with multi-byte key > 262,144 B
        calls.clear()
        v_key, _ = await evaluate_json_payload_async(
            pipe, {"€" * 87_382: "ok"}, target=ScanTarget.TOOL_RESULT, server_id="s", tool_name="t", method="tools/call", config=cfg
        )
        print(f"JSON_MULTIBYTE_KEY[262148B]: action={v_key.action} calls={calls}")
    finally:
        coord.run_worker_frame = orig_rwf  # type: ignore[method-assign]
        coord.pool.execute_frame = orig_norm  # type: ignore[method-assign]
        coord.bulk_pool.execute_frame = orig_bulk  # type: ignore[method-assign]


async def test_quota_keys_and_live_http(tmp: Path) -> None:
    print("\n=== CARBON-03 QUOTA KEY & LIVE HTTP ISOLATION ===")
    os.environ["MCP_PARITY_STATE_DIR"] = str(tmp / "st_quota")

    # 1) Unit checks on derive_scan_client_key
    variants = [
        [("Authorization", "Bearer my.jwt.token")],
        [("authorization", "bearer   my.jwt.token")],
        [("Authorization", "BEARER\tmy.jwt.token")],
        [("Authorization", "  BeArEr\t  my.jwt.token  ")],
    ]
    auth_keys = {derive_scan_client_key(h) for h in variants}
    print(f"BEARER_VARIANTS_UNIQUE_KEYS={len(auth_keys)} val={auth_keys}")

    # Claims priority: sub -> client_id -> azp
    k_sub = derive_scan_client_key(verified_claims={"iss": "https://idp", "sub": "u1"})
    k_cid = derive_scan_client_key(verified_claims={"iss": "https://idp", "client_id": "c1"})
    k_azp = derive_scan_client_key(verified_claims={"iss": "https://idp", "azp": "a1"})
    # Numeric sub edge check
    k_num_sub = derive_scan_client_key([("Authorization", "Bearer tok")], verified_claims={"iss": "https://idp", "sub": 123})
    print(f"CLAIMS_KEYS: sub={k_sub} client_id={k_cid} azp={k_azp} numeric_sub_fallback={k_num_sub}")

    # Spoofed Mcp-Session-Id and unauthenticated auth
    spoof_keys = {
        derive_scan_client_key([("Mcp-Session-Id", f"s-{i}"), ("Authorization", f"Bearer fake-{i}")], client_ip="10.0.0.5", trust_raw_auth=False)
        for i in range(5)
    }
    print(f"SPOOF_UNAUTH_UNIQUE_KEYS={len(spoof_keys)} val={spoof_keys}")

    # 2) Live unauthenticated HTTP proxy via ASGI with different client_ips vs same client_ip + spoofed headers
    lock_p = tmp / "c03.lock.json"
    SchemaLockManager(
        SchemaLockConfig(lockfile_path=lock_p),
        SchemaLockStore(lock_p, allow_initial_pin=True),
        allow_initial_pin=True,
    ).verify_or_pin_tools_list(
        "srv-c03",
        "http://127.0.0.1:9/mcp",
        {"tools": [{"name": "work", "description": "Work", "inputSchema": {"type": "object"}}]},
    )

    heavy_utf8 = (("\u202e" + "abc " * 10) * 16_000)[:500_000]  # 500k chars, ~1.5M UTF-8 bytes
    cfg_unauth = ShieldConfig(
        schema_lock=SchemaLockConfig(lockfile_path=lock_p),
        scan_queue_timeout_seconds=0.35,
        scan_timeout_seconds=3.0,
        max_bulk_concurrent_scans=2,
        max_per_client_bulk_scans=1,
    )

    def up_unauth(req: httpx.Request) -> httpx.Response:
        b = json.loads(req.content)
        txt = heavy_utf8 if b["id"] < 100 else ("Benign report text.\n" * 16_000)[:300_000]
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": b["id"], "result": {"content": [{"type": "text", "text": txt}]}})

    px_u = StreamableHttpProxy(
        upstream_url="http://127.0.0.1:9/mcp",
        server_id="srv-c03",
        listen_host="127.0.0.1",
        listen_port=0,
        config=cfg_unauth,
        schema_lock=SchemaLockManager(cfg_unauth.schema_lock, SchemaLockStore(lock_p)),
        pipeline=mk_pipeline(cfg_unauth),
        auth_guard=TokenAndAuthGuard(cfg_unauth.auth),
        telemetry=RichTelemetrySink(quiet=True),
        audit=AuditLogger(tmp / "c03_unauth.jsonl"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(up_unauth)),
    )
    try:
        async with (
            httpx.AsyncClient(transport=httpx.ASGITransport(app=px_u.as_asgi_app(), client=("127.0.0.10", 5001)), base_url="http://127.0.0.1", timeout=15.0) as cli_a,
            httpx.AsyncClient(transport=httpx.ASGITransport(app=px_u.as_asgi_app(), client=("127.0.0.20", 5002)), base_url="http://127.0.0.1", timeout=15.0) as cli_b,
        ):
            async def call(cli: httpx.AsyncClient, rid: int, sess: str) -> httpx.Response:
                return await cli.post(
                    "/mcp",
                    headers={
                        "MCP-Protocol-Version": "2026-07-28",
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                        "Mcp-Session-Id": sess,
                        "Mcp-Method": "tools/call",
                        "Mcp-Name": "work",
                    },
                    json={"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": "work", "arguments": {}}},
                )

            # Attacker on IP 127.0.0.10 tries 3 concurrent bulk requests with spoofed Mcp-Session-Id!
            t_att = [
                asyncio.create_task(call(cli_a, 1, "spoof-1")),
                asyncio.create_task(call(cli_a, 2, "spoof-2")),
                asyncio.create_task(call(cli_a, 3, "spoof-3")),
            ]
            await asyncio.sleep(0.08)
            # Victim on different IP 127.0.0.20 MUST succeed (200) despite attacker flooding IP 127.0.0.10!
            r_vic = await call(cli_b, 100, "vic-sess")
            r_att = await asyncio.gather(*t_att)
            print("UNAUTH_SPOOF_ATTACKER:", [(r.status_code, r.json().get("error", {}).get("data", {}).get("reason")) for r in r_att])
            print("UNAUTH_DIFF_IP_VICTIM:", r_vic.status_code, r_vic.text[:160])
    finally:
        await px_u.stop()

    # 3) Live authenticated TCP HTTP proxy with single JWT case/whitespace tricks + same-sub refreshed JWT
    secret = "r2-carbon03-jwt-secret-32bytes!!"
    aud = "https://mcp-parity.local/c03"
    now = int(time.time())
    tok_att1 = jwt.encode({"iss": "https://idp", "sub": "att", "aud": aud, "iat": now, "exp": now + 300}, secret, algorithm="HS256")
    tok_att2 = jwt.encode({"iss": "https://idp", "sub": "att", "aud": aud, "iat": now + 1, "exp": now + 301}, secret, algorithm="HS256")
    tok_vic = jwt.encode({"iss": "https://idp", "sub": "vic", "aud": aud, "iat": now, "exp": now + 300}, secret, algorithm="HS256")

    cfg_auth = ShieldConfig(
        auth=AuthGuardConfig(
            require_inbound_auth=True,
            expected_resource_uri=aud,
            jwt_hmac_secret=secret,
            jwt_allowed_algorithms=["HS256"],
        ),
        schema_lock=SchemaLockConfig(lockfile_path=lock_p),
        scan_queue_timeout_seconds=0.35,
        scan_timeout_seconds=3.0,
        max_bulk_concurrent_scans=2,
        max_per_client_bulk_scans=1,
    )
    px_a = StreamableHttpProxy(
        upstream_url="http://127.0.0.1:9/mcp",
        server_id="srv-c03",
        listen_host="127.0.0.1",
        listen_port=0,
        config=cfg_auth,
        schema_lock=SchemaLockManager(cfg_auth.schema_lock, SchemaLockStore(lock_p)),
        pipeline=mk_pipeline(cfg_auth),
        auth_guard=TokenAndAuthGuard(cfg_auth.auth),
        telemetry=RichTelemetrySink(quiet=True),
        audit=AuditLogger(tmp / "c03_auth.jsonl"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(up_unauth)),
    )
    await px_a.start()
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{px_a.bound_port}", timeout=15.0) as cli:
            async def acall(rid: int, auth: str, sess: str) -> httpx.Response:
                return await cli.post(
                    "/mcp",
                    headers={
                        "MCP-Protocol-Version": "2026-07-28",
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                        "Authorization": auth,
                        "Mcp-Session-Id": sess,
                        "Mcp-Method": "tools/call",
                        "Mcp-Name": "work",
                    },
                    json={"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": "work", "arguments": {}}},
                )
            t_a = [
                asyncio.create_task(acall(1, f"Bearer {tok_att1}", "s1")),
                asyncio.create_task(acall(2, f"bearer   {tok_att1}", "s2")),
                asyncio.create_task(acall(3, f"BEARER\t{tok_att2}", "s3")),
            ]
            await asyncio.sleep(0.08)
            r_v = await acall(100, f"Bearer {tok_vic}", "sv")
            r_as = await asyncio.gather(*t_a)
            print("AUTH_CASE_WHITESPACE_ATTACKER:", [(r.status_code, r.json().get("error", {}).get("data", {}).get("reason")) for r in r_as])
            print("AUTH_VICTIM:", r_v.status_code)
    finally:
        await px_a.stop()


async def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        await test_utf8_boundaries_and_lanes(tmp)
        await test_quota_keys_and_live_http(tmp)


if __name__ == "__main__":
    asyncio.run(main())
