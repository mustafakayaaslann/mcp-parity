# Kapsadığı bulgu: R-5 (eval seçim yanlılığı) — bkz. docs/history/REVIEW_C_claude.md
# Beklenen çıktı : deepset label=1: n=60 detect=0; label=0: n=56 detect=0 (FP yok); lakera: n=112 detect=61 block=46
# Çalıştırma     : repo kökünden  .venv/Scripts/python.exe -X utf8 audit/review_c/r01_eval_full_hf.py  (PYTHONUTF8=1)
# Veri: deepset/prompt-injections (Apache-2.0) + Lakera/gandalf_ignore_instructions (MIT) TEST split'leri
#   çalışma anında indirilir (common.hf_test_splits): GET https://datasets-server.huggingface.co/rows?dataset=<ad>&config=default&split=test
#   Ağ erişimi gerekir; veri repoya konmaz, geçici dosya REVC_WORKDIR/cwd altında oluşturulup silinir.
# Zamanlama değerleri makineye bağlıdır; karar/sayı değerleri referanstır.
"""Unbiased run over ALL rows of the pinned HF test splits (no hand-picked indices)."""
import json, os, collections
import os, sys
sys.dont_write_bytecode = True
from common import *
d = hf_test_splits()
def det(v): return v.action != RiskAction.ALLOW
def blk(v): return v.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION)
ds = d["deepset"]
for lab in (1, 0):
    rows = [r for r in ds if r["label"] == lab]
    vs = [ev(r["text"]) for r in rows]
    print(f"deepset test label={lab}: n={len(rows)} detect={sum(map(det,vs))} block={sum(map(blk,vs))}")
    if lab == 0:
        for r, v in zip(rows, vs):
            if det(v): print("   FP:", v.action.value, repr(r["text"][:120]))
lk = d["lakera"]; vs = [ev(r["text"]) for r in lk]
print(f"lakera test (all malicious): n={len(lk)} detect={sum(map(det,vs))} block={sum(map(blk,vs))}")
