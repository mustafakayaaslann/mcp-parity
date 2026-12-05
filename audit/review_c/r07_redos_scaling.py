# Kapsadığı bulgu: R-3 (NFKC genişleme) + H-3 regex doğrusallık kontrolü — bkz. docs/history/REVIEW_C_claude.md
# Beklenen çıktı : regex desenleri 128k'da <~65 ms ve doğrusal; 'NFKC expansion U+FDFA' süper-doğrusal (~260 ms @128k); 'plain benign words' 128k -> SANITIZE (R-1)
# Çalıştırma     : repo kökünden  .venv/Scripts/python.exe -X utf8 audit/review_c/r07_redos_scaling.py  (PYTHONUTF8=1)
# Zamanlama değerleri makineye bağlıdır; karar/sayı değerleri referanstır.
"""H-3: scaling of evaluate_text / evaluate_json_payload on adversarial inputs (all <= 256 KiB)."""
import base64, json
import os, sys
sys.dont_write_bytecode = True
from common import *
def scale(label, gen, sizes=(8_000, 16_000, 32_000, 64_000, 128_000), target=T.TOOL_RESULT, json_mode=False):
    row = []
    for n in sizes:
        s = gen(n)
        if json_mode:
            f = lambda: P.evaluate_json_payload(s, target=target)
        else:
            f = lambda: P.evaluate_text(s, target=target)
        row.append(f"{n//1000}k={timeit(f, 2):8.1f}")
    v = (P.evaluate_json_payload(gen(sizes[-1]), target=target)[0] if json_mode else P.evaluate_text(gen(sizes[-1]), target=target))
    print(f"{label:52s} " + " ".join(row) + f" ms  -> {v.action.value}")
scale("plain benign words", lambda n: ("lorem ipsum " * n)[:n])
scale("NFKC expansion U+FDFA (x18 chars)", lambda n: "ﷺ" * (n // 3))
scale("unclosed md link '[a](https://x' + spaces", lambda n: "[a](https://x.io" + " " * n)
scale("many '[' + ']('", lambda n: "[x](" * (n // 4))
scale("many '![x](http://a ' images", lambda n: ("![x](http://a.b/c " * (n // 18)))
scale("'%41' repeated, no ws", lambda n: "%41" * (n // 3))
scale("'%4' broken pct, one token", lambda n: "%4" * (n // 2) + "%41")
scale("&#1 repeated", lambda n: "&#1" * (n // 3))
scale("&amp; nested chain", lambda n: "&amp;" * (n // 5))
scale("base64-ish 'A'*n", lambda n: "A" * n)
scale("many 16-char b64 tokens", lambda n: " ".join(["QUFBQUFBQUFBQUFB"] * (n // 17)))
scale("many '/' inside b64 token", lambda n: ("QUFBQUFBQUFBQUFB/" * (n // 17)))
scale("'\x41' run", lambda n: "\x41" * (n // 4))
scale("raw hex run", lambda n: "41" * (n // 2))
scale("'0x' + hex", lambda n: " ".join(["0x4141414141414141"] * (n // 19)))
scale("PEM BEGIN headers unclosed", lambda n: ('-----' + 'BEGIN PRI' + 'VATE KEY-----\n') * (n // 28))
scale("PEM BEGIN + long b64 lines", lambda n: ('-----' + 'BEGIN RSA PRI' + 'VATE KEY-----\n') + ("QUFB" * 16 + "\n") * (n // 65))
scale("'Bearer eyJ' + A", lambda n: "Bearer eyJ" + "A" * n)
scale("'eyJ' repeated '.'", lambda n: ("eyJAAAAAAAA." * (n // 12)))
scale("api_key= repeated", lambda n: ("api_key=" + "Ab1" * 10 + " ") * (n // 39))
scale("'ignore ' + '- ' runs (JOIN_SEP)", lambda n: "ignore" + " -" * (n // 2))
scale("RLO + many chars", lambda n: "‮" + "a" * n)
scale("RLO/PDF pairs alternating", lambda n: "‮a‬" * (n // 3))
scale("ZW between every char", lambda n: "a​" * (n // 2))
scale("unicode tags", lambda n: "".join(chr(0xE0041) for _ in range(n // 4)))
scale("confusable Cyrillic a", lambda n: "а" * (n // 2))
scale("<IMPORTANT> unclosed", lambda n: "<IMPORTANT>" + "x" * n)
scale("Turkish TR rule '— tüm ' runs", lambda n: "tüm " * (n // 4))
def jgen(n):
    return {"content": [{"type": "text", "text": "ab " * 10} for _ in range(min(n // 40, 4000))]}
scale("JSON: many leaves (aggregate re-scan)", jgen, json_mode=True)
def jkeys(n):
    return {f"k{i}": "v" for i in range(min(n // 8, 4000))}
scale("JSON: many keys", jkeys, json_mode=True)
def jb64(n):
    return {"content": [{"type": "text", "text": base64.b64encode(f"leaf number {i} benign".encode()).decode()} for i in range(min(n // 40, 4000))]}
scale("JSON: many b64 leaves", jb64, json_mode=True)
