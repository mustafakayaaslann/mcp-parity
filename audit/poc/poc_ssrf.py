"""SSRF guard battery: literal hosts and resolver-returned IPs (fake resolver, no DNS traffic)."""
from mcp_parity.auth.ssrf_guard import SsrfGuard
from mcp_parity.errors import CimdSsrfError

literals = ["https://127.0.0.1/", "https://2130706433/", "https://0x7f.1/", "https://0177.0.0.1/", "https://127.1/",
            "https://0.0.0.0/", "https://[::]/", "https://[::1]/", "https://[::ffff:127.0.0.1]/", "https://[::ffff:7f00:1]/",
            "https://169.254.169.254/", "https://[fe80::1%25eth0]/", "https://localhost./", "https://foo.localhost/",
            "https://１２７.0.0.1/", "https://user@good.example/", "http://good.example/"]
for u in literals:
    try:
        SsrfGuard.validate_and_resolve_https_url(u, resolver=lambda h, p: [("x", "x", "x", "", ("93.184.216.34", p))])
        print("ALLOWED ", u)
    except CimdSsrfError as e:
        print("blocked ", u)
print("--- resolver returns:")
for ip in ["127.0.0.1", "0.0.0.0", "169.254.169.254", "::ffff:169.254.169.254", "::ffff:10.0.0.1", "64:ff9b::a9fe:a9fe",
           "2002:a9fe:a9fe::1", "fd00:ec2::254", "100.100.100.200", "::7f00:1", "192.0.0.170", "198.18.0.1", "93.184.216.34"]:
    try:
        SsrfGuard.validate_and_resolve_https_url("https://rebind.example/", resolver=lambda h, p, ip=ip: [("x", "x", "x", "", (ip, p))])
        print("ALLOWED ", ip)
    except CimdSsrfError:
        print("blocked ", ip)
hdr = 'Bearer resource_metadata="https://example.com/ok", resource_metadata="https://169.254.169.254/"'
try:
    print("two params in ONE header ->", SsrfGuard.validate_www_authenticate_header(hdr, resolver=lambda h, p: [("x", "x", "x", "", ("93.184.216.34", p))]), "(second param unchecked)")
except CimdSsrfError:
    print("two params in one header -> blocked")
