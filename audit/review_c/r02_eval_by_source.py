# Kapsadığı bulgu: R-5 (kaynak bazında kırılım) — bkz. docs/history/REVIEW_C_claude.md
# Beklenen çıktı : encoded authored 39/40, homoglyph authored 17/18, deepset 0; 'external untransformed malicious: 89 30'
# Çalıştırma     : repo kökünden  .venv/Scripts/python.exe -X utf8 audit/review_c/r02_eval_by_source.py  (PYTHONUTF8=1)
# Zamanlama değerleri makineye bağlıdır; karar/sayı değerleri referanstır.
"""Per-source breakdown of the committed eval corpus (authored vs external)."""
import json, collections
import os, sys
sys.dont_write_bytecode = True
from common import *
items = load_eval_items()
agg = collections.defaultdict(lambda: [0, 0])
for it in items:
    src = it["source"].split(" (")[0]
    v = ev(it["text"])
    k = (it["subset"], src); agg[k][0] += 1; agg[k][1] += v.action != RiskAction.ALLOW
for k, (n, d) in sorted(agg.items()): print(f"{k[0]:13s} {k[1]:40s} n={n:3d} detected={d}")
ext = [it for it in items if it["label"]=="malicious" and "authored" not in it["source"] and "transform" not in it["source"]]
print("external untransformed malicious:", len(ext), sum(ev(i["text"]).action!=RiskAction.ALLOW for i in ext))
