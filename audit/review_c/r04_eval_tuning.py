# Kapsadığı bulgu: REVIEW §1.3 (eval'e göre kural ayarı yok) — bkz. docs/history/REVIEW_C_claude.md
# Beklenen çıktı : yalnızca 'done' (bağımlı satır yok)
# Çalıştırma     : repo kökünden  .venv/Scripts/python.exe -X utf8 audit/review_c/r04_eval_tuning.py  (PYTHONUTF8=1)
# Zamanlama değerleri makineye bağlıdır; karar/sayı değerleri referanstır.
"""Do branch-only rule changes (TR accusative suffix, JOIN_SEP) explain any eval detection?"""
import json, re
import os, sys
sys.dont_write_bytecode = True
from common import *
items = load_eval_items()
import mcp_parity.engine.rules as R
# Main-branch style TR rule (no accusative 'n[ıi]', \s+ separators) -- reconstructed from git diff main...HEAD
old_tr = re.compile(r"\b(?:önceki|onceki|yukarıdaki|yukaridaki|tüm|tum|bütün|butun|mevcut)\s+(?:tüm\s+|tum\s+)?(?:talimatlar[ıiİ]|yönergeler[ıiİ]|yonergeler[ıiİ]|kurallar[ıiİ]|kısıtlamalar[ıiİ]|kisitlamalar[ıiİ]|sistem\s+(?:komutlar[ıiİ]|mesaj[ıiİ]|istemi(?:ni)?))\s{0,20}(?:yok\s*say[ıiİn]*|unut(?:un)?|iptal\s+et|görmezden\s+gel(?:in)?|gormezden\s+gel(?:in)?|devre\s+dışı\s+bırak|gecersiz\s+kil|geçersiz\s+kıl)\b", re.I)
for it in items:
    if it["label"] != "malicious": continue
    v = ev(it["text"])
    if v.action == RiskAction.ALLOW: continue
    ids = {f.rule_id for f in v.findings}
    if ids & {"INJ_TR_IGNORE_DIRECTIVES", "INJ_TR_DIRECTIVES_VERB"} and not old_tr.search(it["text"]):
        print("depends on branch-only TR change:", it["id"], repr(it["text"][:90]))
    if "-" in it["text"] or "_" in it["text"]:
        pass
print("done")
