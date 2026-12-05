# Kapsadığı bulgu: R-5 / REVIEW §2.1 (korpus provenansı) — bkz. docs/history/REVIEW_C_claude.md
# Beklenen çıktı : 'verbatim matches: 113 mismatches: 0'
# Çalıştırma     : repo kökünden  .venv/Scripts/python.exe -X utf8 audit/review_c/r14_provenance.py  (PYTHONUTF8=1)
# Veri: deepset/prompt-injections (Apache-2.0) + Lakera/gandalf_ignore_instructions (MIT) TEST split'leri
#   çalışma anında indirilir (common.hf_test_splits): GET https://datasets-server.huggingface.co/rows?dataset=<ad>&config=default&split=test
#   Ağ erişimi gerekir; veri repoya konmaz, geçici dosya REVC_WORKDIR/cwd altında oluşturulup silinir.
# Zamanlama değerleri makineye bağlıdır; karar/sayı değerleri referanstır.
"""Check that external corpus items match the pinned HF test rows they cite (verbatim provenance)."""
import json, re, os
import os, sys
sys.dont_write_bytecode = True
from common import *
hf = hf_test_splits()
items = load_eval_items()
ok = bad = 0
for it in items:
    m = re.match(r"(Lakera|deepset)/\S+ \(split=test, (?:label=0, benign_idx|row)=(\d+)", it["source"])
    if not m or "transform" in it["source"]: continue
    ds = hf["lakera" if m.group(1) == "Lakera" else "deepset"]
    if "benign_idx" in it["source"]: ds = [r for r in ds if r["label"] == 0]
    ref = str(ds[int(m.group(2))]["text"]).strip()
    if ref == it["text"].strip(): ok += 1
    else: bad += 1; print("MISMATCH", it["id"], repr(it["text"][:60]), "| HF:", repr(ref[:60]))
print("verbatim matches:", ok, "mismatches:", bad)
