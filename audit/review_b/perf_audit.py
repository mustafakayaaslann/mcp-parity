# docs/history/REVIEW_B_claude.md kapsamı:
#   R6 - audit yazımı olay başına ~40-50 ms (main ~0,4 ms), eşzamanlı ve event loop'u blokluyor
# Kullanım: python perf_audit.py [olay_sayısı=3000]
# Karşılaştırma için main kaynağıyla PYTHONPATH=<main>/src ayarlanıp tekrar koşturulabilir.
# Geçici dosyalar CWD'ye göreli ./revb_work/ altına yazılır (REVB_WORKDIR) ve sonunda silinir.
import os, shutil, sys, tempfile, time, warnings
from pathlib import Path
warnings.simplefilter("ignore")
WORK = Path(os.environ.get("REVB_WORKDIR", "revb_work"))
WORK.mkdir(parents=True, exist_ok=True)
tmp = Path(tempfile.mkdtemp(prefix="revb_perf_", dir=WORK)).resolve()
os.environ["MCP_PARITY_STATE_DIR"] = str(tmp / "state")
from mcp_parity.telemetry.audit_log import AuditLogger, AuditEvent
a = AuditLogger(tmp / "audit.jsonl")
N = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
marks = {}
t0 = time.perf_counter()
for i in range(1, N + 1):
    s = time.perf_counter()
    a.log_event_sync(AuditEvent(server_id="s", transport="t", event_type="SANITIZER_VERDICT", action="ALLOW", details={"i": i, "pad": "x" * 200}))
    if i in (10, 1000, 2000, N):
        marks[i] = round((time.perf_counter() - s) * 1000, 2)
print("total_s", round(time.perf_counter() - t0, 1), "per_event_ms_at", marks, "log_bytes", (tmp / "audit.jsonl").stat().st_size)
s = time.perf_counter(); print("verify", a.verify_chain()[:2], "ms", round((time.perf_counter() - s) * 1000))
shutil.rmtree(tmp, ignore_errors=True)
