# Kapsadığı bulgu: R-3 (to_thread altında event-loop duraklaması) — bkz. docs/history/REVIEW_C_claude.md
# Beklenen çıktı : 'to_thread evaluate_text: ~1000 ms -> SANITIZE; max event-loop gap = ~970 ms'
# Çalıştırma     : repo kökünden  .venv/Scripts/python.exe -X utf8 audit/review_c/r15_gil_stall.py  (PYTHONUTF8=1)
# Zamanlama değerleri makineye bağlıdır; karar/sayı değerleri referanstır.
"""Does a 256 KiB NFKC-expansion payload stall an asyncio loop even when run via asyncio.to_thread?"""
import asyncio, time
import os, sys
sys.dont_write_bytecode = True
from common import *
payload = "ﷺ" * (262_144 // 3)
async def ticker(stop, gaps):
    last = time.perf_counter()
    while not stop.is_set():
        await asyncio.sleep(0.001); now = time.perf_counter(); gaps.append(now - last); last = now
async def main():
    stop = asyncio.Event(); gaps = []
    t = asyncio.create_task(ticker(stop, gaps))
    await asyncio.sleep(0.05)
    t0 = time.perf_counter(); v = await asyncio.to_thread(P.evaluate_text, payload, target=T.TOOL_RESULT)
    el = time.perf_counter() - t0; stop.set(); await t
    print(f"to_thread evaluate_text: {el*1000:.0f} ms -> {v.action.value}; max event-loop gap = {max(gaps)*1000:.0f} ms")
asyncio.run(main())
