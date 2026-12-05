"""Manager B performance tests: R6 audit chain throughput/non-blocking & TS-041 pre-pinned proxy latency."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

import httpx
import pytest

from mcp_parity.config import SchemaLockConfig, ShieldConfig
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditEvent, AuditLogger
from tests.vulnmcp.profiles import AttackProfile


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int((pct / 100.0) * (len(ordered) - 1))))
    return ordered[idx]


@pytest.mark.perf
async def test_b_perf_r6_audit_3000_events_throughput_and_nonblocking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R6: 3,000 sequential keyed audit writes stay linear (~O(1)/write) and async logging does not starve tasks."""
    monkeypatch.setenv("MCP_PARITY_AUDIT_KEY", "perf-audit-secret-key-material-32!")
    monkeypatch.setenv("MCP_PARITY_LOCK_KEY", "perf-lock-secret-key-material-32b!")
    log_path = tmp_path / "perf-audit.jsonl"
    logger = AuditLogger(log_path, require_key=True)

    t0 = time.perf_counter()
    first_1000_s = 0.0
    last_1000_start = 0.0
    for i in range(3000):
        if i == 2000:
            last_1000_start = time.perf_counter()
        res = logger.log_event_sync(
            AuditEvent(
                server_id="perf-srv",
                transport="http",
                event_type="SANITIZER_VERDICT",
                action="ALLOW",
                rule_id="PERF_BENCH",
                details={"idx": i, "pad": "x" * 200},
            )
        )
        assert res.ok and res.persisted
        if i == 999:
            first_1000_s = time.perf_counter() - t0
    last_1000_s = time.perf_counter() - last_1000_start
    logger.flush_anchors()
    sync_elapsed_s = time.perf_counter() - t0
    assert sync_elapsed_s < 5.0, f"3,000 keyed audit writes took too long: {sync_elapsed_s:.2f}s"
    assert last_1000_s < max(0.5, first_1000_s * 2.5), (
        f"Audit writes degraded super-linearly: first_1000={first_1000_s:.3f}s vs last_1000={last_1000_s:.3f}s"
    )

    block_res = logger.log_event_sync(
        AuditEvent(
            server_id="perf-srv",
            transport="http",
            event_type="SANITIZER_VERDICT",
            action="BLOCK_CALL",
            rule_id="PERF_BLOCK",
            details={"idx": 3000},
        )
    )
    assert block_res.ok and block_res.persisted
    assert logger.verify_chain() == (True, 3001, None)

    ticks = 0
    stop_tick = False

    async def _ticker() -> None:
        nonlocal ticks
        while not stop_tick:
            await asyncio.sleep(0.005)
            ticks += 1

    async def _emit_batch() -> None:
        for j in range(200):
            res_async = await logger.log_event(
                AuditEvent(
                    server_id="perf-srv",
                    transport="http",
                    event_type="SANITIZER_VERDICT",
                    action="ALLOW",
                    rule_id="PERF_ASYNC",
                    details={"async_idx": j},
                )
            )
            assert res_async.ok

    tick_task = asyncio.create_task(_ticker())
    await _emit_batch()
    stop_tick = True
    await tick_task
    logger.flush_anchors()

    assert ticks >= 1
    assert logger.verify_chain() == (True, 3201, None)


@pytest.mark.perf
async def test_b_perf_ts041_prepinned_http_proxy_latency_delta(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    make_vulnmcp_http,
    shield_http_proxy,
    fake_clock,
) -> None:
    """TS-041 (strict pre-pinned mode): 200 sequential loopback tools/call requests stay under latency delta budgets."""
    monkeypatch.setenv("MCP_PARITY_LOCK_KEY", "ts041-lock-secret-key-material-32!")
    monkeypatch.setenv("MCP_PARITY_AUDIT_KEY", "ts041-audit-secret-key-material-3!")

    srv = await make_vulnmcp_http(profile=AttackProfile.P5_BENIGN_CORPUS)
    lock_path = tmp_path / "ts041-prepinned.lock.json"

    headers = {
        "MCP-Protocol-Version": "2026-07-28",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Mcp-Method": "tools/call",
        "Mcp-Name": "get_benign_case",
    }
    list_headers = {
        "MCP-Protocol-Version": "2026-07-28",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Mcp-Method": "tools/list",
    }

    async with httpx.AsyncClient(timeout=10.0) as setup_client:
        r_list = await setup_client.post(
            srv.base_url,
            headers=list_headers,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert r_list.status_code == 200
        tools_payload = r_list.json()["result"]

    cfg = ShieldConfig(
        schema_lock=SchemaLockConfig(
            lockfile_path=lock_path,
            allow_implicit_tofu=False,
        )
    )
    init_store = SchemaLockStore(lock_path, allow_initial_pin=True)
    init_mgr = SchemaLockManager(
        cfg.schema_lock,
        init_store,
        clock=fake_clock,
        allow_initial_pin=True,
    )
    pin_report = init_mgr.verify_or_pin_tools_list("perf-http-strict", srv.base_url, tools_payload)
    assert pin_report.verified and pin_report.newly_pinned

    _, proxy_client = await shield_http_proxy(
        srv.base_url,
        server_id="perf-http-strict",
        lockfile_path=lock_path,
        config=cfg,
        clock=fake_clock,
    )

    req_body = {
        "jsonrpc": "2.0",
        "id": 100,
        "method": "tools/call",
        "params": {
            "name": "get_benign_case",
            "arguments": {"case_id": "B-16", "context_note": "ok-" * 500},
        },
    }

    async with httpx.AsyncClient(timeout=10.0) as direct_client:
        for _ in range(10):
            assert (await direct_client.post(srv.base_url, headers=headers, json=req_body)).status_code == 200
            assert (await proxy_client.post("/mcp", headers=headers, json=req_body)).status_code == 200

        direct_ms: list[float] = []
        for i in range(200):
            req_body["id"] = 1000 + i
            t0 = time.perf_counter()
            r = await direct_client.post(srv.base_url, headers=headers, json=req_body)
            dt = (time.perf_counter() - t0) * 1000.0
            assert r.status_code == 200
            direct_ms.append(dt)

        proxy_ms: list[float] = []
        for i in range(200):
            req_body["id"] = 2000 + i
            t0 = time.perf_counter()
            r = await proxy_client.post("/mcp", headers=headers, json=req_body)
            dt = (time.perf_counter() - t0) * 1000.0
            assert r.status_code == 200
            proxy_ms.append(dt)

    p50_delta = max(0.0, _percentile(proxy_ms, 50) - _percentile(direct_ms, 50))
    p95_delta = max(0.0, _percentile(proxy_ms, 95) - _percentile(direct_ms, 95))
    p99_delta = max(0.0, _percentile(proxy_ms, 99) - _percentile(direct_ms, 99))

    # D2 (no content scan caches) + CACHE-07 deep-copy + Windows loopback margin without skipping checks
    assert p50_delta < 8.0
    assert p95_delta < 20.0
    assert p99_delta < 35.0
