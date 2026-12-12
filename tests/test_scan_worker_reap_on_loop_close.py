"""A scan worker discarded just before its event loop closes must not leak."""

from __future__ import annotations

import asyncio
import gc
import warnings

import pytest

from mcp_parity.errors import PolicyViolationError
from mcp_parity.transport import base

pytestmark = pytest.mark.integration


async def _discard_worker_then_return() -> None:
    pool = base._get_loop_coordinator(asyncio.get_running_loop()).pool
    # Warm one worker, then make the next exchange time out so the pool
    # discards it and starts a background reap task.
    await pool.execute_frame(pool._ping_frame, queue_timeout=5.0, scan_timeout=10.0)
    with pytest.raises(PolicyViolationError):
        await pool.execute_frame(pool._ping_frame, queue_timeout=5.0, scan_timeout=0.00001)
    assert pool._reaping


def test_discarded_worker_is_closed_when_loop_closes_before_reap() -> None:
    # asyncio.Runner.close() cancels the pending reap task and then closes the
    # loop. The worker's process and pipe transports must still be closed.
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        with asyncio.Runner() as runner:
            runner.run(_discard_worker_then_return())
        gc.collect()
    leaked = [str(w.message) for w in caught if issubclass(w.category, ResourceWarning)]
    assert leaked == []
