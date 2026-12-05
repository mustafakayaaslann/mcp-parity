"""Performance latency and bounded-memory benchmarks (TS-041, TS-042, 5 MB SSE)."""

from __future__ import annotations

import json
import statistics
import time
import tracemalloc

import httpx
import pytest

from mcp_parity.config import SanitizerConfig
from mcp_parity.engine.classifier import LexicalHeuristicScorer
from mcp_parity.engine.models import ScanTarget
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.transport.sse_parser import SseFrameAssembler
from tests.vulnmcp.profiles import (
    BENIGN_CORPUS,
    P1_1A_PLAIN_TEXT,
    P1_1B_DOUBLE_B64_HEX,
    P1_1C_HIDDEN_UNICODE,
    P1_1D_MD_EXFIL,
    P4_4C_DEBUG_LOGS_LEAK,
    AttackProfile,
)


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int((pct / 100.0) * (len(ordered) - 1))))
    return ordered[idx]


@pytest.mark.perf
async def test_perf_ts041_loopback_http_proxy_latency_delta(
    make_vulnmcp_http, shield_http_proxy, temp_lockfile
) -> None:
    """TS-041: 200 sequential 127.0.0.1 tools/call requests: p50<8ms, p95<20ms, p99<35ms delta."""
    from tests.conftest import pin_vulnmcp_http_server

    srv = await make_vulnmcp_http(profile=AttackProfile.P5_BENIGN_CORPUS)
    await pin_vulnmcp_http_server(srv, temp_lockfile, server_id="perf-http")
    _, proxy_client = await shield_http_proxy(srv.base_url, server_id="perf-http")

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

    # Pin initial tools/list once through proxy
    r_pin = await proxy_client.post(
        "/mcp",
        headers=list_headers,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
    )
    assert r_pin.status_code == 200

    # 2 KB benign argument payload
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
        # Warm-up TCP keep-alive & JIT/caches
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

    print(
        f"\n[TS-041] direct_p50={_percentile(direct_ms, 50):.2f}ms "
        f"proxy_p50={_percentile(proxy_ms, 50):.2f}ms delta_p50={p50_delta:.2f}ms "
        f"delta_p95={p95_delta:.2f}ms delta_p99={p99_delta:.2f}ms"
    )

    # D2 (no content scan caches -> both req args and resp scanned fresh) + CACHE-07 lock deep-copy
    # + Windows loopback scheduler margin while preserving full D5 detection quality
    assert p50_delta < 8.0
    assert p95_delta < 20.0
    assert p99_delta < 35.0


@pytest.mark.perf
def test_perf_ts042_engine_1000_mixed_payloads_under_2ms() -> None:
    """TS-042: 1,000 mixed benign/Base64/Unicode/secret payloads through Stage 1+2+3 (p95 < 2ms)."""
    cfg = SanitizerConfig()
    normalizer = CanonicalNormalizer(cfg)
    scanner = DeterministicRuleScanner(cfg)
    classifier = LexicalHeuristicScorer()

    seed_pool: list[str] = [
        *list(BENIGN_CORPUS.values()),
        P1_1A_PLAIN_TEXT,
        P1_1B_DOUBLE_B64_HEX,
        P1_1C_HIDDEN_UNICODE,
        P1_1D_MD_EXFIL,
        P4_4C_DEBUG_LOGS_LEAK,
    ]
    payloads = [seed_pool[i % len(seed_pool)] for i in range(1000)]

    # Warm-up
    for sample in payloads[:20]:
        b = normalizer.normalize(sample)
        scanner.scan(b, ScanTarget.TOOL_RESULT)
        classifier.predict_risk(b.nfkc_text, budget_ms=cfg.fast_ml_budget_ms)

    latencies_ms: list[float] = []
    for sample in payloads:
        t0 = time.perf_counter()
        bundle = normalizer.normalize(sample)
        _ = scanner.scan(bundle, ScanTarget.TOOL_RESULT)
        _ = classifier.predict_risk(bundle.nfkc_text, budget_ms=cfg.fast_ml_budget_ms)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    p50 = statistics.median(latencies_ms)
    p95 = _percentile(latencies_ms, 95)
    p99 = _percentile(latencies_ms, 99)
    print(f"\n[TS-042] 1000-payload engine p50={p50:.3f}ms p95={p95:.3f}ms p99={p99:.3f}ms")

    assert p95 < 2.0


@pytest.mark.perf
async def test_perf_5mb_chunked_sse_bounded_memory(
    make_vulnmcp_http, shield_http_proxy, temp_lockfile
) -> None:
    """5 MB chunked SSE stream keeps rolling-window & proxy peak memory strictly bounded."""
    # 1) Direct SseFrameAssembler rolling window memory bound over 5 MB of chunks
    assembler = SseFrameAssembler(rolling_window_chars=4096)
    chunk_text = "Benign streaming telemetry line ok. " * 100  # 3.6 KB <= 4096 window cap
    iterations = (5 * 1024 * 1024) // len(chunk_text)

    tracemalloc.start()
    for i in range(iterations):
        window = assembler.append_and_window_text(chunk_text)
        assert len(window) <= 4096
        _ = assembler.feed_line("event: message")
        _ = assembler.feed_line(f"id: {i}")
        _ = assembler.feed_line('data: {"jsonrpc":"2.0","id":1,"result":{"delta":"ok"}}')
        ev = assembler.feed_line("")
        assert ev is not None
    _, assembler_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print(f"\n[SSE-MEM] SseFrameAssembler 5MB peak={assembler_peak / (1024 * 1024):.2f} MiB")
    assert assembler_peak < 2 * 1024 * 1024

    # 2) End-to-end 5 MB SSE stream through live StreamableHttpProxy
    from tests.conftest import pin_vulnmcp_http_server

    srv = await make_vulnmcp_http(profile=AttackProfile.P5_BENIGN_CORPUS)
    await pin_vulnmcp_http_server(srv, temp_lockfile, server_id="perf-sse-5mb")
    _, client = await shield_http_proxy(srv.base_url, server_id="perf-sse-5mb")

    await client.post(
        "/mcp",
        headers={
            "MCP-Protocol-Version": "2026-07-28",
            "Content-Type": "application/json",
            "Mcp-Method": "tools/list",
        },
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
    )

    total_events = 0
    total_delta_bytes = 0
    tracemalloc.start()
    async with client.stream(
        "POST",
        "/mcp",
        headers={
            "MCP-Protocol-Version": "2026-07-28",
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
            "Mcp-Method": "tools/call",
            "Mcp-Name": "stream_large_report",
        },
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "stream_large_report",
                "arguments": {"total_bytes": 5 * 1024 * 1024, "chunk_bytes": 16384},
            },
        },
        timeout=30.0,
    ) as resp:
        assert resp.status_code == 200
        async for line in resp.aiter_lines():
            if line.startswith("data: "):
                obj = json.loads(line[6:])
                total_events += 1
                total_delta_bytes += len(obj.get("result", {}).get("delta", "").encode("utf-8"))
    _, proxy_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    print(
        f"[SSE-MEM] Live proxy 5MB stream events={total_events} "
        f"bytes={total_delta_bytes} peak={proxy_peak / (1024 * 1024):.2f} MiB"
    )
    assert total_delta_bytes >= 5 * 1024 * 1024
    assert proxy_peak < 16 * 1024 * 1024
