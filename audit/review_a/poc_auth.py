# REVIEW_A repro - covers: C-3 battery (control), R-A9 (unauthenticated CIMD fetch), R-A13 (iss / nbf edge cases)
# Expected output (on 9ba7bbb):
#   'ok' on every line except one expected 'UNEXPECTED':
#     UNEXPECTED accepted=False default config, VALID-looking bearer but no key configured  (R-A13, fail-closed quirk)
#     -> unauthenticated request made the proxy fetch: ['https://attacker.example/cid']   (R-A9)
#   No network: CIMD is stubbed, JWKS URL is rejected before any connection.
# Run (from anywhere): <repo>\.venv\Scripts\python.exe audit\review_a\poc_auth.py
#   mcp_parity is imported from <repo>/src relative to this file; no PYTHONPATH needed.
#   Writes no files.
"""C-3 battery against TokenAndAuthGuard (no network: JWKS/CIMD via in-process stubs)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
import asyncio, base64, json, time
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from mcp_parity.auth.token_guard import TokenAndAuthGuard
from mcp_parity.config import ShieldConfig

AUD = "https://gw.local/mcp"
priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pub_pem = priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
now = int(time.time())
good = {"aud": AUD, "exp": now + 600, "iss": "https://idp.local"}


def b64(o):
    return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")


def guard(**auth):
    cfg = ShieldConfig()
    cfg.auth.expected_resource_uri = AUD
    for k, v in auth.items():
        setattr(cfg.auth, k, v)
    return TokenAndAuthGuard(cfg.auth)


async def check(label, g, token, expect_ok, **kw):
    hdr = None if token is None else "Bearer " + token
    try:
        await g.validate_inbound_bearer_async(hdr, expected_resource_uri=AUD, **kw)
        ok = True; why = ""
    except Exception as e:
        ok = False; why = f"{type(e).__name__}:{getattr(e, 'data', {}).get('reason', '')}"
    flag = "ok" if ok == expect_ok else "UNEXPECTED"
    print(f"{flag:10s} accepted={ok!s:5s} {label} {why}")


async def main():
    g = guard(require_inbound_auth=True, jwt_public_key=pub_pem, jwt_allowed_algorithms=["RS256", "HS256"])
    await check("valid RS256", g, jwt.encode(good, priv, "RS256"), True)
    await check("missing Authorization (auth required)", g, None, False)
    await check("alg=none", g, f"{b64({'alg': 'none'})}.{b64(good)}.", False)
    await check("alg=NoNe", g, f"{b64({'alg': 'NoNe'})}.{b64(good)}.x", False)
    await check("HS256 signed with the RSA public PEM (alg confusion)", g,
                jwt.api_jws.PyJWS().encode(json.dumps(good).encode(), pub_pem.encode(), algorithm="HS256") if False else
                (lambda: (lambda h, p: h + "." + p + "." + base64.urlsafe_b64encode(__import__('hmac').new(pub_pem.encode(), (h + "." + p).encode(), 'sha256').digest()).decode().rstrip("="))(b64({"alg": "HS256", "typ": "JWT"}), b64(good)))(), False)
    await check("RS256 signed by another key", g, jwt.encode(good, other, "RS256"), False)
    await check("expired", g, jwt.encode({**good, "exp": now - 10}, priv, "RS256"), False)
    await check("no exp", g, jwt.encode({"aud": AUD}, priv, "RS256"), False)
    await check("nbf in future (+60s)", g, jwt.encode({**good, "nbf": now + 60}, priv, "RS256"), False)
    await check("nbf +4s with clock_skew=0 (5s implicit leeway)", g, jwt.encode({**good, "nbf": now + 4}, priv, "RS256"), True)
    await check("aud mismatch", g, jwt.encode({**good, "aud": "https://other/mcp"}, priv, "RS256"), False)
    await check("aud list [AUD, other]", g, jwt.encode({**good, "aud": [AUD, "x"]}, priv, "RS256"), False)
    await check("jku header injection", g, jwt.encode(good, priv, "RS256", headers={"jku": "https://evil/jwks"}), False)
    await check("kid header (static PEM, any kid)", g, jwt.encode(good, priv, "RS256", headers={"kid": "../../etc/passwd"}), True)
    await check("exp as string", g, jwt.encode({**good, "exp": str(now + 600)}, priv, "RS256"), False)
    await check("duplicate aud key in payload", g,
                b64({"alg": "RS256"}) + "." + base64.urlsafe_b64encode(('{"aud":"x","aud":"%s","exp":%d}' % (AUD, now + 600)).encode()).decode().rstrip("=") + ".AAAA", False)
    g_iss = guard(require_inbound_auth=True, jwt_public_key=pub_pem, expected_issuer=None)
    await check("no expected_issuer configured -> any iss accepted", g_iss, jwt.encode({**good, "iss": "https://evil-idp"}, priv, "RS256"), True)

    print("-- JWKS")
    try:
        guard(require_inbound_auth=True, jwks_url="https://127.0.0.1/jwks")
        gj = guard(require_inbound_auth=True, jwks_url="https://127.0.0.1/jwks")
        await check("jwks_url pointing at loopback literal", gj, jwt.encode(good, priv, "RS256"), False)
    except Exception as e:
        print("ok         jwks_url loopback rejected at construction:", type(e).__name__)

    print("-- auth disabled (default)")
    g0 = guard()
    await check("default config, no Authorization", g0, None, True)
    await check("default config, VALID-looking bearer but no key configured", g0, jwt.encode(good, priv, "RS256"), True)
    calls = []

    class StubCimd:
        async def fetch_and_validate(self, url):
            calls.append(url)
            raise RuntimeError("stub: would fetch " + url)
    g0._cimd_client = StubCimd()
    await check("default config, no bearer, Mcp-Client-Id=https://attacker.example/cid", g0, None, False,
                mcp_client_id="https://attacker.example/cid")
    print(f"           -> unauthenticated request made the proxy fetch: {calls}")

asyncio.run(main())
