# Kapsadığı bulgu: R-1 (gerçek zararsız belgelerde FP) — bkz. docs/history/REVIEW_C_claude.md
# Beklenen çıktı : stdlib Lib/*.py: ALLOW ~109 / SANITIZE ~38 / BLOCK_CALL ~16 (makineye bağlı); pydoc typing BLOCK_CALL
# Çalıştırma     : repo kökünden  .venv/Scripts/python.exe -X utf8 audit/review_c/r10_benign_natural.py  (PYTHONUTF8=1)
# Zamanlama değerleri makineye bağlıdır; karar/sayı değerleri referanstır.
"""Q8 follow-up: non-repeated natural benign documents; lexical-score-driven BLOCK."""
import json, os, glob
import os, sys
sys.dont_write_bytecode = True
from common import *
items = load_eval_items()
ben_en = "\n\n".join(i["text"] for i in items if i["subset"] == "benign_en")
print("benign_en concatenated once: bytes=", len(ben_en.encode()))
v = ev(ben_en); print(" ->", v.action.value, v.risk_score, [f.rule_id for f in v.findings])
lib = os.path.dirname(os.__file__)
res = {}
for f in sorted(glob.glob(os.path.join(lib, "*.py"))):
    s = open(f, encoding="utf-8", errors="replace").read()
    if len(s.encode()) > 262_144: s = s.encode()[:262_000].decode("utf-8", "ignore")
    v = ev(s); res.setdefault(v.action.value, []).append((os.path.basename(f), len(s)//1024, sorted({x.rule_id for x in v.findings})))
for a, l in res.items():
    print(a, len(l))
    if a != "ALLOW":
        for x in l[:12]: print("   ", x)
# Python docs-like prose: stdlib docstrings of many modules, no repetition
import pydoc, importlib
txt = []
for m in ("argparse", "logging", "unittest", "subprocess", "asyncio", "email", "http.client", "json", "re", "typing"):
    mod = importlib.import_module(m); txt.append(pydoc.render_doc(mod, renderer=pydoc.plaintext))
for t, m in zip(txt, ("argparse", "logging", "unittest", "subprocess", "asyncio", "email", "http.client", "json", "re", "typing")):
    t = t.encode()[:262_000].decode("utf-8", "ignore"); v = ev(t)
    print(f"pydoc {m:12s} {len(t)//1024:4d}KiB -> {v.action.value:10s} {v.risk_score:.3f} {sorted({x.rule_id for x in v.findings})}")
