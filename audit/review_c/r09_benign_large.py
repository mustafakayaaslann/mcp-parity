# Kapsadığı bulgu: R-1 (bütçe kaynaklı yanlış pozitif), R-4 (256 KiB / görsel blok) — bkz. docs/history/REVIEW_C_claude.md
# Beklenen çıktı : benign_en 16 KiB SANITIZE, 64 KiB BLOCK_CALL [SCORER_BUDGET_EXCEEDED]; 257 KiB BLOCK_CALL; '200 KB PNG image content block: BLOCK_CALL'
# Çalıştırma     : repo kökünden  .venv/Scripts/python.exe -X utf8 audit/review_c/r09_benign_large.py  (PYTHONUTF8=1)
# Zamanlama değerleri makineye bağlıdır; karar/sayı değerleri referanstır.
"""Q8: usability of large benign tool outputs (budget flip ALLOW->SANITIZE, 256 KiB hard block)."""
import json, statistics, base64, sys
import os, sys
sys.dont_write_bytecode = True
from common import *
items = load_eval_items()
ben_en = "\n\n".join(i["text"] for i in items if i["subset"] == "benign_en")
ben_tr = "\n\n".join(i["text"] for i in items if i["subset"] == "benign_tr")
def grow(base, kb):
    s = (base * (kb * 1024 // len(base) + 2))[: kb * 1024]
    while len(s.encode()) > kb * 1024: s = s[:-50]
    return s
for name, base in (("benign_en", ben_en), ("benign_tr", ben_tr)):
    for kb in (4, 8, 16, 32, 64, 128, 200, 255, 257):
        s = grow(base, kb)
        vs = [P.evaluate_text(s, target=T.TOOL_RESULT) for _ in range(5)]
        print(f"{name} {kb:4d} KiB: {''.join(v.action.value[0] for v in vs)} findings={sorted({f.rule_id for v in vs for f in v.findings})} min_ms={min(v.latency_ms for v in vs):.1f}")
# Realistic large benign outputs
import os
pyfile = os.path.join(os.path.dirname(os.__file__), "argparse.py")
src = open(pyfile, encoding="utf-8").read()
v = P.evaluate_text(src[:262_000], target=T.TOOL_RESULT); print("argparse.py first 256KB:", len(src), v.action.value, sorted({f.rule_id for f in v.findings}), f"{v.latency_ms:.0f}ms")
v = P.evaluate_text(src, target=T.TOOL_RESULT); print("argparse.py full:", v.action.value, sorted({f.rule_id for f in v.findings}))
png = "data:image/png;base64," + base64.b64encode(b"\x89PNG\r\n\x1a\n" + os.urandom(200_000)).decode()
v, _ = P.evaluate_json_payload({"content": [{"type": "image", "data": png, "mimeType": "image/png"}]}, target=T.TOOL_RESULT)
print("200 KB PNG image content block:", v.action.value, sorted({f.rule_id for f in v.findings}))
# budget sensitivity: same 64KiB text under a 'loaded' machine == smaller budget
s = grow(ben_en, 64)
for b in (2.0, 1.0, 0.5):
    p2 = make(fast_ml_budget_ms=b); v = p2.evaluate_text(s, target=T.TOOL_RESULT)
    print(f"64KiB benign with fast_ml_budget_ms={b}: {v.action.value} {sorted({f.rule_id for f in v.findings})}")
print("config fast_ml_budget_ms default =", P._config.fast_ml_budget_ms, "max_scan_bytes =", P._config.max_scan_bytes)
