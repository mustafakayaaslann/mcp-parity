# REVIEW_A repro - covers: C-2 Host/Origin battery (control) and R-A12 (loopback Origin on any port)
# Expected output (on 9ba7bbb):
#   'ok' on all 29 lines, ending with 'unexpected: 0'.
#   R-A12 is visible as: Origin='http://localhost:3000' allowed=True
# Run (from anywhere): <repo>\.venv\Scripts\python.exe audit\review_a\poc_c2.py
#   mcp_parity is imported from <repo>/src relative to this file; no PYTHONPATH needed.
#   Writes no files.
"""C-2 Host/Origin battery against HeaderBodyValidator.validate_host_and_origin."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from mcp_parity.protocol.headers import HeaderBodyValidator as V
cases = [
 ("LOCALHOST:8787", None, [], [], True), ("127.0.0.1.", None, [], [], False), ("localhost.", None, [], [], False),
 ("127.0.0.1:8787", "null", [], [], False), ("127.0.0.1:8787", "", [], [], False), ("127.0.0.1:8787", "NULL", [], [], False),
 ("127.0.0.1:8787", "http://attacker.example", [], [], False), ("attacker.example:8787", None, [], [], False),
 ("127.0.0.1:8787", "http://localhost:3000", [], [], True), ("127.0.0.1:8787", "https://127.0.0.1:9999", [], [], True),
 ("[::1]:8787", "http://[::1]:5173", [], [], True), ("::1", None, [], [], False), ("[::ffff:127.0.0.1]:8787", None, [], [], False),
 ("ｌｏｃａｌｈｏｓｔ:8787", None, [], [], False), ("xn--localhost-1x0b", None, [], [], False), ("127.1:8787", None, [], [], False),
 ("foo.localhost:8787", None, [], [], False), ("127.0.0.1:08787", None, [], [], False), ("127.0.0.1:0", None, [], [], False),
 ("proxy.internal", "https://proxy.internal", ["proxy.internal"], [], True),
 ("proxy.internal", "http://proxy.internal", ["proxy.internal"], [], False),
 ("proxy.internal", "https://proxy.internal:9443", ["proxy.internal"], [], False),
 ("proxy.internal", "https://proxy.internal", ["proxy.internal"], ["https://app.internal"], False),
 ("127.0.0.1", "http://localhost", [], ["https://app.internal"], False),
 ("PROXY.Internal", "HTTPS://APP.INTERNAL", ["proxy.internal"], ["https://app.internal/"], True),
 ("127.0.0.1", "https://app.internal:443", [], ["https://app.internal"], True),
 ("127.0.0.1", "https://app.internal/path", [], ["https://app.internal"], False),
 ("127.0.0.1", "chrome-extension://abcdef", [], [], False),
 ("evil.corp", None, ["*.corp"], [], False),
]
bad = 0
for host, origin, ah, ao, expect in cases:
    try:
        V.validate_host_and_origin(host, origin, allowed_hosts=ah, allowed_origins=ao); ok = True
    except Exception:
        ok = False
    flag = "ok" if ok == expect else "UNEXPECTED"; bad += flag != "ok"
    print(f"{flag:10s} allowed={ok!s:5s} Host={host!r:28s} Origin={origin!r:32s} hosts={ah} origins={ao}")
print("unexpected:", bad)
