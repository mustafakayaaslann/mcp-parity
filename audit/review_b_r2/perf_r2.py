# docs/history/REVIEW_B_claude_r2.md kapsamı:
#   R6 - audit yazım gecikmesi: ALLOW / BLOCK / KILL için p50/p95/p99, 20 eşzamanlı üreticiyle async yük,
#        event-loop gecikmesi ve throughput. Ayrıca log dosyasının baştan yeniden okunup okunmadığını sayar.
# Kullanım: python perf_r2.py [olay_sayısı=3000]
# main ile karşılaştırma: `git archive main` ile çıkarılmış kopyanın src/ dizinini PYTHONPATH'e verip tekrar koşturun.
# Beklenen çıktı (Windows 11 / Python 3.12, ms; makineye göre değişir):
#   fix/integrity: seq ALLOW p50≈0.7 p95≈1.4 | seq BLOCK p50≈7 | seq KILL p50≈12 |
#                  async ALLOW p50≈27 p95≈77 | async BLOCK p50≈80 p95≈125 | event-loop lag p95≈2.4 |
#                  throughput ≈500 ev/s | "full-log rescans ... 0"
#   main:          tümü p50≈0.35-0.47 | event-loop lag tek tik ≈1100 ms (loop bloklu) | ≈1800 ev/s
# Geçici dosyalar CWD'ye göreli ./revb_work/ altına yazılır (REVB_WORKDIR ile değiştirilebilir) ve sonunda silinir.
"""R6 latency probe: per-event p50/p95/p99 for ALLOW and security events, plus async load + event-loop lag."""
import asyncio, os, shutil, sys, tempfile, time, warnings
from pathlib import Path

warnings.simplefilter("ignore")
try:
    import mcp_parity  # noqa: F401
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
WORK = Path(os.environ.get("REVB_WORKDIR", "revb_work"))
WORK.mkdir(parents=True, exist_ok=True)
tmp = Path(tempfile.mkdtemp(prefix="revb2_perf_", dir=WORK)).resolve()
os.environ["MCP_PARITY_STATE_DIR"] = str(tmp / "state")
from mcp_parity.telemetry.audit_log import AuditLogger, AuditEvent  # noqa: E402

N = int(sys.argv[1]) if len(sys.argv) > 1 else 3000


def pct(xs, p):
    xs = sorted(xs); return round(xs[min(len(xs) - 1, int(len(xs) * p))], 3)


def summary(label, xs):
    print(f"{label:34s} n={len(xs):5d} p50={pct(xs,.5):8.3f} p95={pct(xs,.95):8.3f} p99={pct(xs,.99):8.3f} max={round(max(xs),3):8.3f} ms", flush=True)


def ev(action, i, et="SANITIZER_VERDICT"):
    return AuditEvent(server_id="s", transport="t", event_type=et, action=action, details={"i": i, "pad": "x" * 200})


# count full-chain rescans (reads of the .jsonl in text-read mode)
rescans = {"n": 0}
orig_open = Path.open
def counting_open(self, *a, **k):
    if self.suffix == ".jsonl" and (a[:1] == ("r",) or k.get("mode") == "r"):
        rescans["n"] += 1
    return orig_open(self, *a, **k)
Path.open = counting_open

try:
    # 1) sequential ALLOW
    a = AuditLogger(tmp / "a1.jsonl")
    lat = []
    for i in range(N):
        s = time.perf_counter(); a.log_event_sync(ev("ALLOW", i)); lat.append((time.perf_counter() - s) * 1000)
    summary("seq ALLOW all", lat); summary("seq ALLOW first 100", lat[:100]); summary("seq ALLOW last 1000", lat[-1000:])
    print("   full-log rescans during ALLOW run:", rescans["n"])

    # 2) security events on a log that already holds N events
    for act in ("BLOCK", "KILL"):
        rescans["n"] = 0
        lat = []
        for i in range(200):
            s = time.perf_counter(); r = a.log_event_sync(ev(act, i, "KILL_SWITCH" if act == "KILL" else "SANITIZER_VERDICT")); lat.append((time.perf_counter() - s) * 1000)
        summary(f"seq {act} (log has >= {N})", lat); print("   ok:", getattr(r, "ok", r), "rescans:", rescans["n"])

    # 3) fresh log, single security event latency (first contact)
    b = AuditLogger(tmp / "b.jsonl")
    s = time.perf_counter(); b.log_event_sync(ev("BLOCK", 0)); print("fresh log first BLOCK ms", round((time.perf_counter() - s) * 1000, 3))

    # 4) async load: 20 producers x 100 events (every 10th is BLOCK), event-loop lag ticker
    async def load():
        c = AuditLogger(tmp / "c.jsonl")
        lag = []; stop = False
        async def ticker():
            while not stop:
                t = time.perf_counter(); await asyncio.sleep(0.001); lag.append((time.perf_counter() - t) * 1000 - 1)
        blk, alw = [], []
        async def producer(pid):
            for i in range(100):
                act = "BLOCK" if i % 10 == 0 else "ALLOW"
                s = time.perf_counter(); await c.log_event(ev(act, i)); d = (time.perf_counter() - s) * 1000
                (blk if act == "BLOCK" else alw).append(d)
        tk = asyncio.create_task(ticker())
        t0 = time.perf_counter()
        await asyncio.gather(*(producer(p) for p in range(20)))
        total = time.perf_counter() - t0
        stop = True; await tk
        summary("async ALLOW (20 concurrent)", alw); summary("async BLOCK (20 concurrent)", blk)
        summary("event-loop lag", lag)
        print("async throughput ev/s", round(2000 / total), "total_s", round(total, 2), "chain", c.verify_chain()[:2])
    asyncio.run(load())
finally:
    Path.open = orig_open
    shutil.rmtree(tmp, ignore_errors=True)
