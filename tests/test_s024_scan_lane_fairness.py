"""HTTP scan-lane starvation (0.2.4 re-measure): one identity could hold every normal-lane worker.

With 8 concurrent ~11 KB tools/call requests from one authenticated principal, another principal's
ordinary call waited 9.0 s instead of 0.6 s on 0.2.3. Now one authenticated identity runs at most
one normal-lane scan at a time; anonymous and IP-keyed scans keep the old behaviour.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from mcp_parity.transport.base import _CURRENT_SCAN_CLIENT_KEY, _LoopScanCoordinator


def _coordinator(log: list[tuple[str, str]]) -> _LoopScanCoordinator:
    coord = _LoopScanCoordinator(max_concurrent_scans=4)

    async def fake_execute(raw_frame: bytes, **_kw: Any) -> dict[str, Any]:
        name = raw_frame.decode()
        log.append(("start", name))
        await asyncio.sleep(0.05)
        log.append(("end", name))
        return {"ok": True}

    coord.pool.execute_frame = fake_execute  # type: ignore[method-assign]
    return coord


async def _scan(coord: _LoopScanCoordinator, key: str, name: str) -> None:
    token = _CURRENT_SCAN_CLIENT_KEY.set(key)
    try:
        await coord.run_worker_frame(
            name.encode(),
            max_concurrent_scans=4,
            scan_queue_timeout_seconds=5.0,
            scan_timeout_seconds=5.0,
        )
    finally:
        _CURRENT_SCAN_CLIENT_KEY.reset(token)


def _max_overlap(log: list[tuple[str, str]], prefix: str) -> int:
    running = peak = 0
    for kind, name in log:
        if name.startswith(prefix):
            running += 1 if kind == "start" else -1
            peak = max(peak, running)
    return peak


@pytest.mark.security
@pytest.mark.unit
def test_one_identity_runs_one_normal_scan_at_a_time() -> None:
    log: list[tuple[str, str]] = []

    async def main() -> None:
        coord = _coordinator(log)
        attacks = [
            asyncio.create_task(_scan(coord, "sub:alice", f"alice{i}"))
            for i in range(6)
        ]
        await asyncio.sleep(0.01)
        await _scan(coord, "sub:bob", "bob")
        bob_done = len(log)
        await asyncio.gather(*attacks)
        # Bob finished while most of alice's scans were still queued.
        assert (
            sum(
                1
                for kind, name in log[:bob_done]
                if kind == "end" and name.startswith("alice")
            )
            <= 2
        )

    asyncio.run(main())
    assert _max_overlap(log, "alice") == 1


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize("key", ["default", "ip:0123456789abcdef"])
def test_anonymous_scans_keep_parallelism(key: str) -> None:
    log: list[tuple[str, str]] = []

    async def main() -> None:
        coord = _coordinator(log)
        await asyncio.gather(*(_scan(coord, key, f"anon{i}") for i in range(4)))

    asyncio.run(main())
    assert _max_overlap(log, "anon") > 1
