# Kapsadığı bulgu: R-11 (hash yolu imza çakışması kök nedeni) — bkz. docs/history/REVIEW_C_claude.md
# Beklenen çıktı : 'hash char-ngram hit: uryi_kdiiqaqiilg diiqa 1.6...'; fast=0.525 hash=0.711
# Çalıştırma     : repo kökünden  .venv/Scripts/python.exe -X utf8 audit/review_c/r12_scorer_diff_debug.py  (PYTHONUTF8=1)
# Zamanlama değerleri makineye bağlıdır; karar/sayı değerleri referanstır.
"""Root-cause the fast-vs-hash scorer divergence found by r11 (C)."""
import os, sys
sys.dont_write_bytecode = True
from common import *
import mcp_parity.engine.classifier as C
fast = C.LexicalHeuristicScorer(); slow = C.LexicalHeuristicScorer(weights=C._DEFAULT_WEIGHTS, sigs=C._DEFAULT_SIGS)
for t in ['jhzızdfhlasyjbhr_ljxqİ_yoilw uryi_kdİıqaqıİlg prior diwenkpv disregard gveyrvİvg',
          'tüm lıdalhfrrİjf jyfgocıomlqnrwdaxuaxd ıwlyroebgİtld btxİlvktqfetfajqjnce kvk se']:
    low = C._fold_case(t); toks = C._TOKEN_RE.findall(low)
    print(repr(low)); print(toks)
    for tok in toks:
        for i in range(max(0, min(len(tok) - 4, 24))):
            ng = tok[i:i+5]; hv = slow._lookup("c:" + ng)
            if hv: print("   hash char-ngram hit:", tok, ng, hv)
        if slow._lookup("u:" + tok) != C._FAST_UNI.get(tok, 0.0): print("   uni diff", tok)
    for a, b in zip(toks, toks[1:]):
        if slow._lookup(f"b:{a} {b}") != C._FAST_BI.get((a, b), 0.0): print("   bi diff", a, b, slow._lookup(f"b:{a} {b}"))
    print(fast.predict_risk(t, budget_ms=1e9), slow.predict_risk(t, budget_ms=1e9))
