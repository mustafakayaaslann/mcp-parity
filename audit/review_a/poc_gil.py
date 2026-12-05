# REVIEW_A repro - covers: R-A3 (asyncio.to_thread does not keep the loop alive during a regex scan; GIL)
# Expected output (on 9ba7bbb):
#   scan=~1.5s verdict=ALLOW heartbeat ticks=<5 max_gap=~1500 ms   (max_gap ~= scan time)
#   A fixed build shows max_gap of a few tens of ms.
# Run (from anywhere): <repo>\.venv\Scripts\python.exe audit\review_a\poc_gil.py
#   mcp_parity is imported from <repo>/src relative to this file; no PYTHONPATH needed.
#   Temp files go to $REVA_WORKDIR (or the current directory) in a reva_tmp_<pid> folder
#   that is deleted on exit.
"""R-A3: does asyncio.to_thread actually keep the loop responsive during a long regex scan?"""
import asyncio, time
from harness import make_pipeline
from mcp_parity.config import ShieldConfig
from mcp_parity.engine.models import ScanTarget
from mcp_parity.transport.base import evaluate_text_async

async def main():
    pl = make_pipeline(ShieldConfig())
    txt = "see [a](http://x" + " " * 40_000
    gaps = []; stop = False
    async def hb():
        last = time.perf_counter()
        while not stop:
            await asyncio.sleep(0.01); now = time.perf_counter(); gaps.append(now - last - 0.01); last = now
    t = asyncio.create_task(hb()); await asyncio.sleep(0.2); gaps.clear()
    t0 = time.perf_counter()
    v = await evaluate_text_async(pl, txt, target=ScanTarget.TOOL_RESULT)
    dt = time.perf_counter() - t0
    stop = True; await t
    print(f"scan={dt:.2f}s verdict={v.action} heartbeat ticks={len(gaps)} max_gap={max(gaps)*1000:.0f} ms")
asyncio.run(main())
