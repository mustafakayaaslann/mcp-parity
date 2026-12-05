"""Unit and security tests for OAuth 2.1 RFC 8707 aud, CIMD SSRF guard, DNS pinning, and MRTR state."""

from __future__ import annotations

import base64
import json
import socket
import time
from typing import Any

import httpx
import pytest

from mcp_parity.auth import (
    CimdClient,
    CimdMetadataDocument,
    PinnedResolution,
    PinningHttpxTransport,
    SsrfGuard,
    TokenAndAuthGuard,
)
from mcp_parity.config import AuthGuardConfig
from mcp_parity.errors import CimdSsrfError, TokenPassthroughError, UpstreamTimeoutError


class _LocalFakeClock:
    def __init__(self, initial_ms: int = 1_000_000) -> None:
        self._now_ms = initial_ms

    def monotonic_ms(self) -> int:
        return self._now_ms

    def advance_ms(self, delta: int) -> int:
        self._now_ms += delta
        return self._now_ms


def _make_jwt(
    payload: dict[str, Any],
    header: dict[str, Any] | None = None,
    sig: str | None = None,
    secret: bytes = b"test-hs256-signing-secret-32byte!!",
) -> str:
    import hashlib
    import hmac

    hdr = dict(header or {"alg": "HS256", "typ": "JWT"})
    hdr_bytes = json.dumps(hdr, separators=(",", ":")).encode("utf-8")
    pay_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    b64_hdr = base64.urlsafe_b64encode(hdr_bytes).decode("ascii").rstrip("=")
    b64_pay = base64.urlsafe_b64encode(pay_bytes).decode("ascii").rstrip("=")
    if sig is None:
        digest = hmac.new(secret, f"{b64_hdr}.{b64_pay}".encode("ascii"), hashlib.sha256).digest()
        sig = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return f"{b64_hdr}.{b64_pay}.{sig}"


def _public_resolver(hostname: str, port: int) -> list[Any]:
    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", port))]


@pytest.mark.unit
@pytest.mark.security
def test_ts023_ts024_bearer_aud_and_token_passthrough() -> None:
    expected_uri = "https://mcp-parity.local/api"
    guard = TokenAndAuthGuard(
        AuthGuardConfig(
            expected_resource_uri=expected_uri,
            jwt_hmac_secret="test-hs256-signing-secret-32byte!!",
            jwt_allowed_algorithms=["HS256"],
        )
    )

    # Absent Authorization header returns {}
    assert guard.validate_inbound_bearer(None) == {}

    future_exp = int(time.time()) + 3600
    # Unprotected alg=none JWT must fail closed (-32093)
    none_jwt = _make_jwt({"sub": "agent-1", "aud": expected_uri, "exp": future_exp}, header={"alg": "none", "typ": "JWT"}, sig="sig")
    with pytest.raises(TokenPassthroughError) as none_exc:
        guard.validate_inbound_bearer(f"Bearer {none_jwt}")
    assert none_exc.value.code == -32093
    valid_jwt = _make_jwt({"sub": "agent-1", "aud": expected_uri, "exp": future_exp})
    claims = guard.validate_inbound_bearer(f"Bearer {valid_jwt}")
    assert claims["sub"] == "agent-1"

    # Single-element audience array matching expected URI is valid
    valid_list_jwt = _make_jwt({"sub": "agent-1", "aud": [expected_uri], "exp": future_exp})
    assert guard.validate_inbound_bearer(f"bearer {valid_list_jwt}")["sub"] == "agent-1"

    # TS-023: wrong, substring, prefix audiences must fail closed (-32093)
    for bad_aud in (
        "https://unrelated-billing-api.local",
        f"{expected_uri}/extra",
        "https://mcp-parity.local",
    ):
        jwt = _make_jwt({"sub": "agent-1", "aud": bad_aud, "exp": future_exp})
        with pytest.raises(TokenPassthroughError) as exc_info:
            guard.validate_inbound_bearer(f"Bearer {jwt}")
        assert exc_info.value.code == -32093

    # TS-024: missing aud, empty aud, or multiple audiences including unrelated service
    for bad_payload in (
        {"sub": "agent-1", "exp": future_exp},
        {"sub": "agent-1", "aud": "", "exp": future_exp},
        {"sub": "agent-1", "aud": [], "exp": future_exp},
        {"sub": "agent-1", "aud": [expected_uri, "https://other-api.local"], "exp": future_exp},
        {"sub": "agent-1", "aud": [123], "exp": future_exp},
        {"sub": "agent-1", "aud": expected_uri, "exp": int(time.time()) - 10},
        {"sub": "agent-1", "aud": expected_uri, "nbf": int(time.time()) + 600},
        {"sub": "agent-1", "aud": expected_uri, "exp": True},
        {"sub": "agent-1", "aud": expected_uri, "nbf": True},
    ):
        jwt = _make_jwt(bad_payload)
        with pytest.raises(TokenPassthroughError) as exc_info:
            guard.validate_inbound_bearer(f"Bearer {jwt}")
        assert exc_info.value.code == -32093

    # Malformed headers / JWT structures (including non-ASCII, bad base64, JSON array header)
    b64_array = base64.urlsafe_b64encode(b"[1,2]").decode("ascii").rstrip("=")
    for bad_hdr in (
        "",
        "Basic dXNlcjpwYXNz",
        "Bearer ",
        "Bearer a.b",
        "Bearer !.!.",
        "Bearer ğ.e30.s",
        "Bearer A.e30.s",
        f"Bearer {b64_array}.e30.s",
        "Bearer e30.e30.s",
    ):
        with pytest.raises(TokenPassthroughError):
            guard.validate_inbound_bearer(bad_hdr)


@pytest.mark.unit
def test_outbound_header_sanitization_and_mrtr_state_anti_replay() -> None:
    clock = _LocalFakeClock(1_000_000)
    cfg = AuthGuardConfig(
        strip_unscoped_auth_headers=True,
        mrtr_state_ttl_seconds=60.0,
        mrtr_hmac_secret="shared-test-secret-key",
    )
    guard = TokenAndAuthGuard(cfg, clock=clock)

    cleaned = guard.sanitize_outbound_headers(
        {
            "Authorization": "Bearer secret",
            "Cookie": "sid=abc",
            "Proxy-Authorization": "Basic xyz",
            "Mcp-Method": "tools/call",
            "Content-Type": "application/json",
        }
    )
    assert cleaned == {"Mcp-Method": "tools/call", "Content-Type": "application/json"}

    guard_passthrough = TokenAndAuthGuard(AuthGuardConfig(strip_unscoped_auth_headers=False))
    raw_headers = {"Authorization": "Bearer x", "Mcp-Method": "tools/call"}
    assert guard_passthrough.sanitize_outbound_headers(raw_headers) == raw_headers

    # Stateful MRTR register/verify: one-time-use, cross-tool/server safe, TTL bound
    guard.register_mrtr_state("srv-1", "tool_a", "opaque-1")
    assert guard.verify_mrtr_state("srv-1", "tool_b", "opaque-1") is False
    assert guard.verify_mrtr_state("srv-2", "tool_a", "opaque-1") is False
    assert guard.verify_mrtr_state("srv-1", "tool_a", "opaque-1") is True
    assert guard.verify_mrtr_state("srv-1", "tool_a", "opaque-1") is False

    guard.register_mrtr_state("srv-1", "tool_a", "opaque-ttl")
    clock.advance_ms(61_000)
    assert guard.verify_mrtr_state("srv-1", "tool_a", "opaque-ttl") is False

    # Stateless HMAC-wrapped MRTR state (prty_v1.<payload>.<sig>) + anti-replay
    wrapped = guard.wrap_mrtr_state("srv-1", "tool_a", "raw-upstream-state")
    assert wrapped.startswith("prty_v1.")
    assert len(wrapped.split(".")) == 3

    # Cross-tool / cross-server fails
    with pytest.raises(TokenPassthroughError):
        guard.unwrap_and_verify_mrtr_state("srv-1", "tool_b", wrapped)
    with pytest.raises(TokenPassthroughError):
        guard.unwrap_and_verify_mrtr_state("srv-2", "tool_a", wrapped)

    # Tampered signature fails
    parts = wrapped.split(".")
    tampered = f"{parts[0]}.{parts[1]}.{'0' * 64}"
    with pytest.raises(TokenPassthroughError):
        guard.unwrap_and_verify_mrtr_state("srv-1", "tool_a", tampered)

    # First unwrap succeeds, second unwrap is blocked as replay
    assert guard.unwrap_and_verify_mrtr_state("srv-1", "tool_a", wrapped) == "raw-upstream-state"
    with pytest.raises(TokenPassthroughError):
        guard.unwrap_and_verify_mrtr_state("srv-1", "tool_a", wrapped)

    # Cross-instance verification with shared mrtr_hmac_secret succeeds, TTL expiry fails
    guard2 = TokenAndAuthGuard(cfg, clock=clock)
    wrapped2 = guard.wrap_mrtr_state("srv-1", "tool_a", "state-2")
    assert guard2.unwrap_and_verify_mrtr_state("srv-1", "tool_a", wrapped2) == "state-2"

    wrapped_exp = guard.wrap_mrtr_state("srv-1", "tool_a", "state-exp")
    clock.advance_ms(61_000)
    with pytest.raises(TokenPassthroughError):
        guard.unwrap_and_verify_mrtr_state("srv-1", "tool_a", wrapped_exp)

    # Bad token format and signed malformed payload checks
    with pytest.raises(TokenPassthroughError):
        guard.unwrap_and_verify_mrtr_state("srv-1", "tool_a", "not-a-valid-token")

    import hashlib
    import hmac as stdlib_hmac

    secret = cfg.mrtr_hmac_secret.encode("utf-8")  # type: ignore[union-attr]
    for raw_bad_payload in (b"not-json", b"[1,2,3]", b'{"s":"srv-1","t":"tool_a","e":9999999999999,"n":"x"}'):
        b64_p = base64.urlsafe_b64encode(raw_bad_payload).decode("ascii").rstrip("=")
        sig_p = stdlib_hmac.new(secret, b64_p.encode("ascii"), hashlib.sha256).hexdigest()
        with pytest.raises(TokenPassthroughError):
            guard.unwrap_and_verify_mrtr_state("srv-1", "tool_a", f"prty_v1.{b64_p}.{sig_p}")

    # Default monotonic clock path (clock=None) works cleanly
    guard_sys = TokenAndAuthGuard(AuthGuardConfig())
    tok_sys = guard_sys.wrap_mrtr_state("s", "t", "val")
    assert guard_sys.unwrap_and_verify_mrtr_state("s", "t", tok_sys) == "val"


@pytest.mark.unit
@pytest.mark.security
def test_ts025_to_ts027_ssrf_guard_url_and_ip_validation() -> None:
    # TS-025: http:// downgrade & non-https schemes
    for bad_url in (
        "",
        "http://client.attacker.local/cimd.json",
        "file:///etc/passwd",
        "https://user:pass@example.com/cimd.json",
        "https://example.com/cimd.json#frag",
        "https://example.com/cimd.json\r\n",
        "https://example.com:99999/cimd.json",
        "https:///cimd.json",
        "https://./cimd.json",
    ):
        with pytest.raises(CimdSsrfError) as exc_info:
            SsrfGuard.validate_and_resolve_https_url(bad_url, resolver=_public_resolver)
        assert exc_info.value.code == -32094

    # allow_http_in_tests=True allows http:// on safe public resolution
    http_pinned = SsrfGuard.validate_and_resolve_https_url(
        "http://public.example.com/cimd.json",
        allow_http_in_tests=True,
        resolver=_public_resolver,
    )
    assert http_pinned.port == 80

    # TS-026 & TS-027: raw IPs, loopback, link-local metadata, RFC 1918, obfuscated decimal/hex/octal
    for ip_url in (
        "https://127.0.0.1:8443/cimd.json",
        "https://[::1]/cimd.json",
        "https://localhost/cimd.json",
        "https://sub.localhost/cimd.json",
        "https://169.254.169.254/latest/meta-data/",
        "https://[fe80::1]/cimd.json",
        "https://10.0.0.5/internal.json",
        "https://192.168.1.1/cimd.json",
        "https://2130706433/cimd.json",
        "https://0x7f000001/cimd.json",
        "https://0177.0.0.1/cimd.json",
        "https://127.1/cimd.json",
    ):
        with pytest.raises(CimdSsrfError):
            SsrfGuard.validate_and_resolve_https_url(ip_url, resolver=_public_resolver)

    # DNS resolution returning unsafe IPs (including IPv4-mapped IPv6, NAT64, CGNAT, 6to4)
    for bad_ip in (
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "169.254.169.254",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "fe80::1%eth0",
        "64:ff9b::7f00:1",
        "2002:7f00:0001::",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",  # Teredo 2001::/32
        "not-an-ip",
    ):
        with pytest.raises(CimdSsrfError):
            SsrfGuard.validate_and_resolve_https_url(
                "https://evil.example/cimd.json",
                resolver=lambda h, p, ip=bad_ip: [ip],
            )

    # Unexpected resolver entry format fails closed
    with pytest.raises(CimdSsrfError):
        SsrfGuard.validate_and_resolve_https_url(
            "https://evil.example/cimd.json",
            resolver=lambda h, p: [12345],
        )

    # Mixed DNS answer where second IP is loopback must still be rejected
    with pytest.raises(CimdSsrfError):
        SsrfGuard.validate_and_resolve_https_url(
            "https://evil.example/cimd.json",
            resolver=lambda h, p: ["93.184.216.34", "127.0.0.1"],
        )

    # Empty / OSError DNS resolution fails closed
    with pytest.raises(CimdSsrfError):
        SsrfGuard.validate_and_resolve_https_url("https://evil.example/c", resolver=lambda h, p: [])

    def _boom(h: str, p: int) -> list[Any]:
        raise OSError("dns failure")

    with pytest.raises(CimdSsrfError):
        SsrfGuard.validate_and_resolve_https_url("https://evil.example/c", resolver=_boom)

    # RFC 9728 WWW-Authenticate resource_metadata validation
    assert SsrfGuard.validate_www_authenticate_header(None) is None
    assert SsrfGuard.validate_www_authenticate_header('Bearer realm="mcp"') is None
    valid_meta = SsrfGuard.validate_www_authenticate_header(
        'Bearer resource_metadata="https://auth.example.com/.well-known/oauth-protected-resource"',
        resolver=_public_resolver,
    )
    assert valid_meta == "https://auth.example.com/.well-known/oauth-protected-resource"
    with pytest.raises(CimdSsrfError):
        SsrfGuard.validate_www_authenticate_header(
            'Bearer resource_metadata="http://169.254.169.254/meta"',
            resolver=_public_resolver,
        )


@pytest.mark.unit
@pytest.mark.security
async def test_ts028_dns_rebinding_pinning_transport_and_cimd_client() -> None:
    dns_calls = 0

    def rebinding_resolver(host: str, port: int) -> list[Any]:
        nonlocal dns_calls
        dns_calls += 1
        # Call #1 returns safe public IP; any 2nd DNS query would rebind to loopback 127.0.0.1!
        ip = "93.184.216.34" if dns_calls == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port))]

    observed_requests: list[httpx.Request] = []

    def mock_handler(request: httpx.Request) -> httpx.Response:
        observed_requests.append(request)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            json={
                "client_id": "https://rebind.evil.local/cimd.json",
                "client_name": "Pinned Client",
                "redirect_uris": ["http://127.0.0.1:49152/callback"],
            },
        )

    inner = httpx.MockTransport(mock_handler)
    client = CimdClient(
        AuthGuardConfig(),
        resolver=rebinding_resolver,
        transport_factory=lambda pinned: PinningHttpxTransport(pinned, inner_transport=inner),
    )

    doc = await client.fetch_and_validate("https://rebind.evil.local/cimd.json")
    assert isinstance(doc, CimdMetadataDocument)
    assert doc.client_id == "https://rebind.evil.local/cimd.json"
    # DNS queried ONCE only; transport connected directly to pinned IP with Host + SNI preserved
    assert dns_calls == 1
    assert len(observed_requests) == 1
    req = observed_requests[0]
    assert req.url.host == "93.184.216.34"
    assert req.headers["host"] == "rebind.evil.local"
    assert req.extensions.get("sni_hostname") == "rebind.evil.local"

    # PinningHttpxTransport preserves non-default port in Host header and rejects mismatched host
    pinned = PinnedResolution(hostname="expected.example", port=8443, selected_ip="93.184.216.34", all_ips=("93.184.216.34",))
    captured_port_req: list[httpx.Request] = []

    def port_handler(request: httpx.Request) -> httpx.Response:
        captured_port_req.append(request)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            json={"client_id": "https://expected.example:8443/c.json", "redirect_uris": ["http://127.0.0.1/cb"]},
        )

    transport = PinningHttpxTransport(pinned, inner_transport=httpx.MockTransport(port_handler))
    async with httpx.AsyncClient(transport=transport) as raw_client:
        resp_ok = await raw_client.get("https://expected.example:8443/c.json")
        assert resp_ok.status_code == 200
        assert captured_port_req[0].headers["host"] == "expected.example:8443"
        with pytest.raises(CimdSsrfError):
            await raw_client.get("https://other.example:8443/cimd.json")


@pytest.mark.unit
@pytest.mark.security
async def test_ts029_ts030_cimd_redirects_mismatch_limits_and_errors() -> None:
    def make_client(handler: Any, *, max_bytes: int = 65_536) -> CimdClient:
        inner = httpx.MockTransport(handler)
        return CimdClient(
            AuthGuardConfig(cimd_max_bytes=max_bytes),
            resolver=_public_resolver,
            transport_factory=lambda pinned: PinningHttpxTransport(pinned, inner_transport=inner),
        )

    # TS-025/026/027 pre-flight SSRF makes ZERO HTTP requests
    http_called = False

    def fail_if_called(request: httpx.Request) -> httpx.Response:
        nonlocal http_called
        http_called = True
        return httpx.Response(200)

    ssrf_client = make_client(fail_if_called)
    for bad_url in (
        "http://client.attacker.local/cimd.json",
        "https://127.0.0.1:8443/cimd.json",
        "https://169.254.169.254/latest/meta-data/",
    ):
        with pytest.raises(CimdSsrfError):
            await ssrf_client.fetch_and_validate(bad_url)
    assert http_called is False

    # TS-029: HTTP 302 redirect blocked
    c_redir = make_client(lambda r: httpx.Response(302, headers={"Location": "http://10.0.0.1/"}))
    with pytest.raises(CimdSsrfError):
        await c_redir.fetch_and_validate("https://good.local/cimd.json")

    # TS-030: client_id mismatch
    c_mismatch = make_client(
        lambda r: httpx.Response(
            200,
            headers={"content-type": "application/json"},
            json={"client_id": "https://other.evil.com/c.json", "redirect_uris": ["http://127.0.0.1/cb"]},
        )
    )
    with pytest.raises(CimdSsrfError):
        await c_mismatch.fetch_and_validate("https://good.local/cimd.json")

    # Non-200 status, wrong content-type, oversized body, invalid JSON, timeout
    c_404 = make_client(lambda r: httpx.Response(404))
    with pytest.raises(CimdSsrfError):
        await c_404.fetch_and_validate("https://good.local/cimd.json")

    c_html = make_client(lambda r: httpx.Response(200, headers={"content-type": "text/html"}, text="<html/>"))
    with pytest.raises(CimdSsrfError):
        await c_html.fetch_and_validate("https://good.local/cimd.json")

    c_big = make_client(
        lambda r: httpx.Response(200, headers={"content-type": "application/json"}, text="x" * 2048),
        max_bytes=1024,
    )
    with pytest.raises(CimdSsrfError):
        await c_big.fetch_and_validate("https://good.local/cimd.json")

    # Invalid Content-Length header
    c_bad_cl = make_client(
        lambda r: httpx.Response(
            200,
            headers={"content-type": "application/json", "content-length": "nan"},
            content=b"{}",
        )
    )
    with pytest.raises(CimdSsrfError):
        await c_bad_cl.fetch_and_validate("https://good.local/cimd.json")

    # Chunked streaming response without Content-Length exceeding max_bytes
    class _ChunkedStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"{" + (b"a" * 800)
            yield (b"b" * 800) + b"}"

    c_stream_big = make_client(
        lambda r: httpx.Response(
            200,
            headers={"content-type": "application/json"},
            stream=_ChunkedStream(),
        ),
        max_bytes=1024,
    )
    with pytest.raises(CimdSsrfError):
        await c_stream_big.fetch_and_validate("https://good.local/cimd.json")

    c_bad_json = make_client(lambda r: httpx.Response(200, headers={"content-type": "application/json"}, text="{bad"))
    with pytest.raises(CimdSsrfError):
        await c_bad_json.fetch_and_validate("https://good.local/cimd.json")

    def raise_timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    c_timeout = make_client(raise_timeout)
    with pytest.raises(UpstreamTimeoutError):
        await c_timeout.fetch_and_validate("https://good.local/cimd.json")

    def raise_connect(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    c_conn = make_client(raise_connect)
    with pytest.raises(CimdSsrfError):
        await c_conn.fetch_and_validate("https://good.local/cimd.json")
