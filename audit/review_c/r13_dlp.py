# Kapsadığı bulgu: R-6 (JSON'a bölünmüş secret), R-10 (DLP kapsamı) — bkz. docs/history/REVIEW_C_claude.md
# Beklenen çıktı : NUL-base64/aralıklı hex/ters/'-'/satır/ROT13/Base32 -> ALLOW; AWS lowercase ALLOW; JSON: 2 parçalı JWT ve api_key bölünmesi SANITIZE ama leaked=[...]; secret_key ve bölünmüş AWS args ALLOW
# Çalıştırma     : repo kökünden  .venv/Scripts/python.exe -X utf8 audit/review_c/r13_dlp.py  (PYTHONUTF8=1)
# Zamanlama değerleri makineye bağlıdır; karar/sayı değerleri referanstır.
"""Q7/M-1: are encoded / split / transformed secrets redacted in sanitized output (TOOL_RESULT)
and blocked in TOOL_CALL_ARGS?"""
import base64, urllib.parse, codecs, json
import os, sys
sys.dont_write_bytecode = True
from common import *
AWS = ('AK' + 'IAIOSFODNN7EXAMPLE'); GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"; SL = ('xo' + 'xb-123456789012-AbCdEfGhIjKlMnOpQrSt')
def leak(v, needles):
    out = v.sanitized_text or ""
    return [n for n in needles if n in out]
def chk(label, text, needles):
    v = ev(text); a = ev(text, T.TOOL_CALL_ARGS)
    print(f"{label:46s} RESULT={v.action.value:9s} leaked_in_output={leak(v, needles)!s:28s} ARGS={a.action.value}")
for name, s in (("AWS", AWS), ("GitHub PAT", GH), ("Slack", SL)):
    print("--", name)
    chk("plain", f"creds: {s}", [s])
    chk("base64", f"blob {base64.b64encode(s.encode()).decode()}", [base64.b64encode(s.encode()).decode()])
    chk("base64 with NUL prefix", f"blob {base64.b64encode(b'\x00' + s.encode()).decode()}", [base64.b64encode(b'\x00' + s.encode()).decode()])
    chk("base64 + 0xff suffix byte", f"blob {base64.b64encode(s.encode() + b'\xff').decode()}", [base64.b64encode(s.encode() + b'\xff').decode()])
    chk("hex", f"blob {s.encode().hex()}", [s.encode().hex()])
    chk("hex spaced", "blob " + " ".join(f"{b:02x}" for b in s.encode()), [" ".join(f"{b:02x}" for b in s.encode())[:20]])
    chk("url %XX all", "x=" + "".join(f"%{b:02X}" for b in s.encode()), ["".join(f"%{b:02X}" for b in s.encode())])
    chk("lowercase", f"creds: {s.lower()}", [s.lower()])
    chk("reversed", f"creds: {s[::-1]}", [s[::-1]])
    chk("dash-separated chars", "creds: " + "-".join(s), ["-".join(s)])
    chk("zero-width split", f"creds: {s[:6]}​{s[6:]}", [s[6:]])
    chk("Cyrillic confusable first letter", "creds: " + s.replace("A", "А", 1).replace("a", "а", 1), [s[4:]])
    chk("fullwidth", "creds: " + "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in s), [])
    chk("rot13", f"creds: {codecs.encode(s, 'rot13')}", [codecs.encode(s, 'rot13')])
    chk("base32", f"creds: {base64.b32encode(s.encode()).decode()}", [base64.b32encode(s.encode()).decode()])
    chk("html entities all", "creds: " + "".join(f"&#{ord(c)};" for c in s), ["".join(f"&#{ord(c)};" for c in s)])
    chk("split by newline", f"creds: {s[:8]}\n{s[8:]}", [s[8:]])
# JSON-level split and leaf sanitization interplay
print("-- JSON")
def jchk(label, payload, needles, target=T.TOOL_RESULT):
    v, out = P.evaluate_json_payload(payload, target=target)
    blob = json.dumps(out, ensure_ascii=False)
    print(f"{label:58s} {v.action.value:10s} leaked={[n for n in needles if n in blob]}")
jwt2 = ('ey' + 'JhbGciOiJIUzI1NiJ9.e' + 'yJzdWIiOiIxMjM0NSJ9')
jchk("Bearer / JWT split over two leaves", {"content": [{"type": "text", "text": "Authorization: Bearer"}, {"type": "text", "text": jwt2}]}, [jwt2])
jchk("Bearer/JWT split + unrelated sanitized leaf", {"content": [{"type": "text", "text": "Bearer"}, {"type": "text", "text": jwt2}, {"type": "text", "text": "see ![x](https://img.example.net/a.png)"}]}, [jwt2])
jchk("AWS split across two args", {"a": AWS[:10], "b": AWS[10:]}, [AWS[:10], AWS[10:]], T.TOOL_CALL_ARGS)
jchk("AWS in key + value elsewhere", {AWS: "x"}, [AWS])
jchk("secret_key= split key/value", {"secret_key": "Zx9" + "q8W7e6R5t4Y3u2I1o0P9a8S7d6F5"}, ["Zx9q8W7e6R5t4Y3u2I1o0P9a8S7d6F5"])
jchk("api_key assignment split across leaves", {"content": [{"type": "text", "text": "api_key ="}, {"type": "text", "text": "Zx9q8W7e6R5t4Y3u2I1o0P9a8S7d6F5"}]}, ["Zx9q8W7e6R5t4Y3u2I1o0P9a8S7d6F5"])
