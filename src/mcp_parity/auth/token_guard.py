"""OAuth 2.1 / PyJWT signature verification, RFC 8707 aud, JWKS/CIMD, and MRTR state binding."""

from __future__ import annotations

import base64
from collections import OrderedDict
import hashlib
import hmac
import json
import math
import re
import secrets
import sys
import time
from collections.abc import Callable, Mapping
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from jwt import PyJWK

from mcp_parity.auth.cimd_client import CimdClient
from mcp_parity.auth.ssrf_guard import (
    PinnedResolution,
    PinningHttpxTransport,
    SsrfGuard,
    SyncPinningHttpxTransport,
)
from mcp_parity.config import AuthGuardConfig, check_hmac_secret_length
from mcp_parity.errors import (
    CimdSsrfError,
    InboundAuthError,
    MrtrStateError,
    ShieldError,
    TokenPassthroughError,
    UpstreamTimeoutError,
)
from mcp_parity.protocol.jsonrpc import check_json_depth, parse_json_strict

_UNSCOPED_AUTH_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})
_ASYMMETRIC_ALGS = frozenset(
    {
        "RS256",
        "RS384",
        "RS512",
        "PS256",
        "PS384",
        "PS512",
        "ES256",
        "ES384",
        "ES512",
        "EdDSA",
    }
)
_SYMMETRIC_ALGS = frozenset({"HS256", "HS384", "HS512"})
_ALL_SUPPORTED_ALGS = _ASYMMETRIC_ALGS | _SYMMETRIC_ALGS
_RSA_ALGS = frozenset({"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"})
_EC_ALGS = frozenset({"ES256", "ES384", "ES512"})
_OKP_ALGS = frozenset({"EdDSA"})
# NIST SP 800-57 Part 1 Rev. 5 / SP 800-131A Rev. 2: at least 112 bits of
# security through 2030, i.e. RSA moduli >= 2048 bits and elliptic curves
# >= 224 bits. Ed25519 (~128-bit) and Ed448 (~224-bit) have fixed sizes that
# already meet this, so EdDSA keys need no length check.
_MIN_RSA_KEY_BITS = 2048
_MIN_EC_KEY_BITS = 224
_FORBIDDEN_JWT_HEADER_FIELDS = frozenset({"jwk", "jku", "x5u", "x5c", "crit"})
_ALLOWED_JWKS_CONTENT_TYPES = frozenset({"application/json", "application/jwk-set+json"})
_B64URL_SEGMENT_RE = re.compile(r"\A[A-Za-z0-9_-]+\Z")
_CIMD_CACHE_MAX_ENTRIES = 1024
_CIMD_NEGATIVE_CACHE_TTL_SECONDS = 15.0


def _ct_str_eq(a: str, b: str) -> bool:
    """Constant-time UTF-8 string equality check safe for arbitrary non-ASCII Unicode."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _b64url_decode_jwt_segment(segment: str) -> bytes:
    if not segment or not segment.isascii() or len(segment) % 4 == 1 or not _B64URL_SEGMENT_RE.fullmatch(segment):
        raise InboundAuthError(
            "Invalid base64url segment in token",
            data={"action": "BLOCK_CALL", "reason": "malformed_jwt"},
        )
    padded = segment + ("=" * ((4 - len(segment) % 4) % 4))
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise InboundAuthError(
            "Failed to decode base64url segment in token",
            data={"action": "BLOCK_CALL", "reason": "malformed_jwt"},
        ) from exc


def _b64url_decode_mrtr_segment(segment: str) -> bytes:
    if not segment or not segment.isascii() or len(segment) % 4 == 1 or not _B64URL_SEGMENT_RE.fullmatch(segment):
        raise MrtrStateError(
            "Invalid base64url segment in MRTR requestState",
            data={"action": "BLOCK_CALL", "reason": "invalid_mrtr_format"},
        )
    padded = segment + ("=" * ((4 - len(segment) % 4) % 4))
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise MrtrStateError(
            "Failed to decode base64url segment in MRTR requestState",
            data={"action": "BLOCK_CALL", "reason": "invalid_mrtr_format"},
        ) from exc


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _looks_like_asymmetric_key_material(secret_str: str) -> bool:
    stripped = secret_str.strip()
    if (
        "-----BEGIN " in stripped
        or "-----END " in stripped
        or stripped.startswith("ssh-rsa ")
        or stripped.startswith("ssh-ed25519 ")
        or stripped.startswith("ecdsa-sha2-")
    ):
        return True
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except Exception:
            obj = None
        if isinstance(obj, dict) and str(obj.get("kty", "")).upper() in {"RSA", "EC", "OKP"}:
            return True
    return False


def _is_compatible_asymmetric_key(key_obj: Any, alg: str) -> bool:
    if alg in _RSA_ALGS:
        return isinstance(key_obj, rsa.RSAPublicKey)
    if alg in _EC_ALGS:
        return isinstance(key_obj, ec.EllipticCurvePublicKey)
    if alg in _OKP_ALGS:
        return isinstance(key_obj, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey))
    return False


def _weak_asymmetric_key_message(key_obj: Any) -> str | None:
    """Return why ``key_obj`` is below parity's minimum key length, or ``None`` if it is long enough."""
    if isinstance(key_obj, rsa.RSAPublicKey):
        bits = key_obj.key_size
        if bits < _MIN_RSA_KEY_BITS:
            return f"RSA public key is too short ({bits} bits; minimum {_MIN_RSA_KEY_BITS} bits)"
    elif isinstance(key_obj, ec.EllipticCurvePublicKey):
        bits = key_obj.curve.key_size
        if bits < _MIN_EC_KEY_BITS:
            return (
                f"EC public key curve {key_obj.curve.name} is too short "
                f"({bits} bits; minimum {_MIN_EC_KEY_BITS} bits)"
            )
    return None


def _looks_like_url_client_id(value: str) -> bool:
    stripped = value.strip()
    lower = stripped.lower()
    return "://" in stripped or lower.startswith("http:") or lower.startswith("https:")


class TokenAndAuthGuard:
    """Enforces PyJWT signature verification, RFC 8707 aud, JWKS/CIMD SSRF guards, and MRTR binding."""

    def __init__(
        self,
        config: AuthGuardConfig,
        *,
        clock: Any | None = None,
        cimd_client: CimdClient | None = None,
        jwks_resolver: Callable[[str, int], list[Any]] | None = None,
        jwks_transport_factory: Callable[[PinnedResolution], httpx.AsyncBaseTransport] | None = None,
    ) -> None:
        raw_algs = getattr(config, "jwt_allowed_algorithms", None)
        if not raw_algs:
            raise ValueError("jwt_allowed_algorithms must not be empty")

        cleaned_algs: list[str] = []
        for alg in raw_algs:
            if not isinstance(alg, str) or not alg.strip():
                raise ValueError(f"Invalid JWT algorithm entry: {alg!r}")
            alg_name = alg.strip()
            if alg_name.lower() == "none":
                raise ValueError("JWT algorithm 'none' is forbidden")
            if alg_name not in _ALL_SUPPORTED_ALGS:
                raise ValueError(f"Unsupported JWT algorithm: {alg_name!r}")
            cleaned_algs.append(alg_name)

        if config.jwt_hmac_secret is not None:
            if not config.jwt_hmac_secret.strip():
                raise ValueError("jwt_hmac_secret must not be empty or whitespace")
            if _looks_like_asymmetric_key_material(config.jwt_hmac_secret):
                raise ValueError("jwt_hmac_secret must not contain asymmetric PEM/JWK public key material")
            if config.jwt_public_key and _ct_str_eq(config.jwt_hmac_secret.strip(), config.jwt_public_key.strip()):
                raise ValueError("jwt_hmac_secret must not match jwt_public_key")
            check_hmac_secret_length("jwt_hmac_secret", config.jwt_hmac_secret)
        # The config model enforces this too; repeat it here because
        # model_construct(), model_copy(update=...) and attribute assignment
        # skip pydantic validation.
        check_hmac_secret_length("mrtr_hmac_secret", config.mrtr_hmac_secret)

        if config.require_inbound_auth:
            if not (config.expected_resource_uri and config.expected_resource_uri.strip()):
                raise ValueError("expected_resource_uri must be set when require_inbound_auth=True")
            has_key = bool(
                (config.jwt_public_key and config.jwt_public_key.strip())
                or (config.jwt_hmac_secret and config.jwt_hmac_secret.strip())
                or (config.jwks_url and config.jwks_url.strip())
            )
            if not has_key:
                raise ValueError(
                    "At least one JWT verification key source (jwt_public_key, jwt_hmac_secret, or jwks_url) "
                    "must be configured when require_inbound_auth=True"
                )
            if not (config.expected_issuer and config.expected_issuer.strip()):
                sys.stderr.write(
                    "[mcp-parity] WARNING: Inbound auth enabled without auth.expected_issuer; "
                    "any JWT 'iss' claim will be accepted.\n"
                )
                sys.stderr.flush()
            raw_skew = getattr(config, "clock_skew_seconds", 5.0)
            skew_val = 5.0 if raw_skew is None else float(raw_skew)
            if skew_val == 0.0:
                sys.stderr.write(
                    "[mcp-parity] WARNING: Inbound auth enabled with auth.clock_skew_seconds=0.0; "
                    "minor NTP clock drift may reject newly issued tokens.\n"
                )
                sys.stderr.flush()

        self._config = config
        self._allowed_algs: frozenset[str] = frozenset(cleaned_algs)
        self._clock = clock
        self._cimd_client = cimd_client or CimdClient(config)
        self._jwks_resolver = jwks_resolver
        self._jwks_transport_factory = jwks_transport_factory
        self._jwks_cache: tuple[list[dict[str, Any]], float] | None = None
        self._cimd_verified_cache: dict[str, float] = {}
        self._cimd_negative_cache: dict[str, tuple[float, str]] = {}
        self._mrtr_states: OrderedDict[tuple[str, str, str], int] = OrderedDict()
        self._used_mrtr_nonces: OrderedDict[str, tuple[int, int]] = OrderedDict()
        self._mrtr_seq: int = 0
        self._mrtr_min_valid_seq: int = 0
        self._max_used_mrtr_nonces: int = int(getattr(config, "max_used_mrtr_nonces", 10_000) or 10_000)
        self._hmac_key: bytes = (
            config.mrtr_hmac_secret.encode("utf-8")
            if config.mrtr_hmac_secret
            else secrets.token_bytes(32)
        )

    def _now_ms(self) -> int:
        if self._clock is not None:
            return int(self._clock.monotonic_ms())
        return int(time.time() * 1000)

    def _prune_expired(self, now_ms: int) -> None:
        expired_keys = [k for k, exp in self._mrtr_states.items() if now_ms > exp]
        for k in expired_keys:
            del self._mrtr_states[k]
        expired_nonces = [n for n, entry in self._used_mrtr_nonces.items() if now_ms > entry[0]]
        for n in expired_nonces:
            del self._used_mrtr_nonces[n]

    def _parse_and_precheck_jwt(
        self, authorization_header: str
    ) -> tuple[str, str, dict[str, Any], dict[str, Any]]:
        if "\r" in authorization_header or "\n" in authorization_header or "\x00" in authorization_header:
            raise InboundAuthError(
                "Control characters in Authorization header",
                data={"action": "BLOCK_CALL", "reason": "malformed_authorization_header"},
            )

        parts = authorization_header.strip().split()
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
            raise InboundAuthError(
                "Malformed Authorization header; expected 'Bearer <jwt>'",
                data={"action": "BLOCK_CALL", "reason": "malformed_authorization_header"},
            )

        token = parts[1]
        jwt_parts = token.split(".")
        if len(jwt_parts) != 3 or not jwt_parts[0] or not jwt_parts[1]:
            raise InboundAuthError(
                "Malformed Bearer JWT structure",
                data={"action": "BLOCK_CALL", "reason": "malformed_jwt"},
            )

        hdr_bytes = _b64url_decode_jwt_segment(jwt_parts[0])
        pay_bytes = _b64url_decode_jwt_segment(jwt_parts[1])

        try:
            header_obj = parse_json_strict(hdr_bytes)
            payload_obj = parse_json_strict(pay_bytes)
        except InboundAuthError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ShieldError) as exc:
            raise InboundAuthError(
                f"Invalid JSON in Bearer JWT: {exc}",
                data={"action": "BLOCK_CALL", "reason": "invalid_jwt_json"},
            ) from exc

        if not isinstance(header_obj, dict):
            raise InboundAuthError(
                "Bearer JWT header must be a JSON object",
                data={"action": "BLOCK_CALL", "reason": "disallowed_jwt_alg"},
            )
        if not isinstance(payload_obj, dict):
            raise InboundAuthError(
                "Bearer JWT payload must be a JSON object",
                data={"action": "BLOCK_CALL", "reason": "invalid_jwt_object"},
            )

        alg = header_obj.get("alg")
        if not isinstance(alg, str) or not alg or alg.lower() == "none" or alg not in self._allowed_algs:
            raise InboundAuthError(
                "Disallowed or unsupported JWT algorithm",
                data={"action": "BLOCK_CALL", "reason": "disallowed_jwt_alg"},
            )

        if any(field in header_obj for field in _FORBIDDEN_JWT_HEADER_FIELDS):
            raise InboundAuthError(
                "Forbidden key-injection header parameter in Bearer JWT",
                data={"action": "BLOCK_CALL", "reason": "disallowed_jwt_header"},
            )

        sig_seg = jwt_parts[2]
        if not sig_seg or not sig_seg.isascii() or len(sig_seg) % 4 == 1 or not _B64URL_SEGMENT_RE.fullmatch(sig_seg):
            raise InboundAuthError(
                "Bearer JWT missing or malformed signature segment",
                data={"action": "BLOCK_CALL", "reason": "invalid_jwt_signature"},
            )

        return token, alg, header_obj, payload_obj

    def _resolve_static_asymmetric_key(self, alg: str, header_obj: dict[str, Any]) -> Any | None:
        raw_pub = self._config.jwt_public_key
        if not raw_pub or not raw_pub.strip():
            return None

        pub_str = raw_pub.strip()
        if pub_str.startswith("{"):
            try:
                jwk_dict = json.loads(pub_str)
            except Exception as exc:
                raise InboundAuthError(
                    "Invalid static JWK JSON in jwt_public_key",
                    data={"action": "BLOCK_CALL", "reason": "jwt_verification_key_mismatch"},
                ) from exc
            if not isinstance(jwk_dict, dict) or str(jwk_dict.get("kty", "")).lower() == "oct":
                raise InboundAuthError(
                    "Symmetric or invalid JWK rejected for asymmetric JWT verification",
                    data={"action": "BLOCK_CALL", "reason": "jwt_verification_key_mismatch"},
                )
            tok_kid = header_obj.get("kid")
            jwk_kid = jwk_dict.get("kid")
            if tok_kid is not None and jwk_kid is not None:
                if not isinstance(tok_kid, str) or not isinstance(jwk_kid, str) or not _ct_str_eq(tok_kid, jwk_kid):
                    if self._config.jwks_url:
                        return None
                    raise InboundAuthError(
                        "JWT kid does not match configured static JWK",
                        data={"action": "BLOCK_CALL", "reason": "unknown_jwt_kid"},
                    )
            try:
                key_obj = PyJWK.from_dict(jwk_dict).key
            except Exception as exc:
                raise InboundAuthError(
                    "Failed to parse static JWK public key",
                    data={"action": "BLOCK_CALL", "reason": "jwt_verification_key_mismatch"},
                ) from exc
        else:
            try:
                if pub_str.startswith(("ssh-rsa ", "ssh-ed25519 ", "ecdsa-sha2-")):
                    key_obj = serialization.load_ssh_public_key(pub_str.encode("utf-8"))
                else:
                    key_obj = serialization.load_pem_public_key(pub_str.encode("utf-8"))
            except Exception as exc:
                raise InboundAuthError(
                    "Failed to load static PEM public key",
                    data={"action": "BLOCK_CALL", "reason": "jwt_verification_key_mismatch"},
                ) from exc

        if not _is_compatible_asymmetric_key(key_obj, alg):
            raise InboundAuthError(
                "Configured public key family does not match JWT algorithm",
                data={"action": "BLOCK_CALL", "reason": "jwt_verification_key_mismatch"},
            )
        weak_message = _weak_asymmetric_key_message(key_obj)
        if weak_message is not None:
            raise InboundAuthError(
                f"Configured jwt_public_key rejected: {weak_message}",
                data={"action": "BLOCK_CALL", "reason": "weak_jwt_key"},
            )
        return key_obj

    @staticmethod
    def _parse_jwks_bytes(body_bytes: bytes, jwks_url: str) -> list[dict[str, Any]]:
        try:
            doc = parse_json_strict(body_bytes)
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ShieldError) as exc:
            raise CimdSsrfError(
                f"Malformed JWKS JSON document from '{jwks_url}': {exc}",
                data={"url": jwks_url},
            ) from exc

        if not isinstance(doc, dict) or not isinstance(doc.get("keys"), list):
            raise CimdSsrfError(
                f"Invalid JWKS document structure from '{jwks_url}'",
                data={"url": jwks_url},
            )
        return [item for item in doc["keys"] if isinstance(item, dict)]

    def _get_cached_jwks_keys(self) -> list[dict[str, Any]] | None:
        if self._jwks_cache is None:
            return None
        keys, fetched_at = self._jwks_cache
        if (time.monotonic() - fetched_at) < self._config.jwks_cache_ttl_seconds:
            return keys
        return None

    def _fetch_jwks_keys_sync(self, jwks_url: str) -> list[dict[str, Any]]:
        cached = self._get_cached_jwks_keys()
        if cached is not None:
            return cached

        pinned = SsrfGuard.validate_and_resolve_https_url(
            jwks_url,
            allow_http_in_tests=self._config.allow_http_cimd_in_tests,
            resolver=self._jwks_resolver,
        )
        transport = SyncPinningHttpxTransport(pinned)
        max_bytes = self._config.cimd_max_bytes

        try:
            with httpx.Client(
                transport=transport,
                follow_redirects=False,
                timeout=self._config.cimd_timeout_seconds,
            ) as client:
                with client.stream("GET", jwks_url, headers={"Accept": "application/json"}) as resp:
                    if 300 <= resp.status_code < 400:
                        raise CimdSsrfError(
                            f"HTTP redirect blocked during JWKS fetch (status {resp.status_code})",
                            data={"url": jwks_url, "status_code": resp.status_code},
                        )
                    if resp.status_code != 200:
                        raise CimdSsrfError(
                            f"JWKS fetch returned unexpected HTTP {resp.status_code}",
                            data={"url": jwks_url, "status_code": resp.status_code},
                        )

                    media_type = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                    if media_type and media_type not in _ALLOWED_JWKS_CONTENT_TYPES:
                        raise CimdSsrfError(
                            f"Invalid JWKS Content-Type '{media_type}'",
                            data={"url": jwks_url, "content_type": media_type},
                        )

                    raw_len = resp.headers.get("content-length")
                    if raw_len is not None:
                        try:
                            declared_len = int(raw_len)
                        except ValueError as exc:
                            raise CimdSsrfError(
                                "Invalid Content-Length header on JWKS response",
                                data={"url": jwks_url},
                            ) from exc
                        if declared_len > max_bytes:
                            raise CimdSsrfError(
                                f"JWKS Content-Length {declared_len} exceeds limit {max_bytes}",
                                data={"url": jwks_url, "max_bytes": max_bytes},
                            )

                    buf = bytearray()
                    for chunk in resp.iter_bytes():
                        buf.extend(chunk)
                        if len(buf) > max_bytes:
                            raise CimdSsrfError(
                                f"JWKS response body exceeds {max_bytes} bytes limit",
                                data={"url": jwks_url, "max_bytes": max_bytes},
                            )
                    body_bytes = bytes(buf)
        except httpx.TimeoutException as exc:
            raise UpstreamTimeoutError(
                f"Timed out fetching JWKS from '{jwks_url}'",
                data={"url": jwks_url},
            ) from exc
        except httpx.HTTPError as exc:
            raise CimdSsrfError(
                f"HTTP transport error fetching JWKS: {exc}",
                data={"url": jwks_url},
            ) from exc

        keys = self._parse_jwks_bytes(body_bytes, jwks_url)
        self._jwks_cache = (keys, time.monotonic())
        return keys

    async def _fetch_jwks_keys_async(self, jwks_url: str) -> list[dict[str, Any]]:
        cached = self._get_cached_jwks_keys()
        if cached is not None:
            return cached

        pinned = await SsrfGuard.validate_and_resolve_url_async(
            jwks_url,
            allow_http_in_tests=self._config.allow_http_cimd_in_tests,
            resolver=self._jwks_resolver,
        )
        transport = (
            self._jwks_transport_factory(pinned)
            if self._jwks_transport_factory is not None
            else PinningHttpxTransport(pinned)
        )
        max_bytes = self._config.cimd_max_bytes

        try:
            async with httpx.AsyncClient(
                transport=transport,
                follow_redirects=False,
                timeout=self._config.cimd_timeout_seconds,
            ) as client:
                async with client.stream("GET", jwks_url, headers={"Accept": "application/json"}) as resp:
                    if 300 <= resp.status_code < 400:
                        raise CimdSsrfError(
                            f"HTTP redirect blocked during JWKS fetch (status {resp.status_code})",
                            data={"url": jwks_url, "status_code": resp.status_code},
                        )
                    if resp.status_code != 200:
                        raise CimdSsrfError(
                            f"JWKS fetch returned unexpected HTTP {resp.status_code}",
                            data={"url": jwks_url, "status_code": resp.status_code},
                        )

                    media_type = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                    if media_type and media_type not in _ALLOWED_JWKS_CONTENT_TYPES:
                        raise CimdSsrfError(
                            f"Invalid JWKS Content-Type '{media_type}'",
                            data={"url": jwks_url, "content_type": media_type},
                        )

                    raw_len = resp.headers.get("content-length")
                    if raw_len is not None:
                        try:
                            declared_len = int(raw_len)
                        except ValueError as exc:
                            raise CimdSsrfError(
                                "Invalid Content-Length header on JWKS response",
                                data={"url": jwks_url},
                            ) from exc
                        if declared_len > max_bytes:
                            raise CimdSsrfError(
                                f"JWKS Content-Length {declared_len} exceeds limit {max_bytes}",
                                data={"url": jwks_url, "max_bytes": max_bytes},
                            )

                    buf = bytearray()
                    async for chunk in resp.aiter_bytes():
                        buf.extend(chunk)
                        if len(buf) > max_bytes:
                            raise CimdSsrfError(
                                f"JWKS response body exceeds {max_bytes} bytes limit",
                                data={"url": jwks_url, "max_bytes": max_bytes},
                            )
                    body_bytes = bytes(buf)
        except httpx.TimeoutException as exc:
            raise UpstreamTimeoutError(
                f"Timed out fetching JWKS from '{jwks_url}'",
                data={"url": jwks_url},
            ) from exc
        except httpx.HTTPError as exc:
            raise CimdSsrfError(
                f"HTTP transport error fetching JWKS: {exc}",
                data={"url": jwks_url},
            ) from exc

        keys = self._parse_jwks_bytes(body_bytes, jwks_url)
        self._jwks_cache = (keys, time.monotonic())
        return keys

    @staticmethod
    def _select_jwk_verifying_key(
        jwks_keys: list[dict[str, Any]],
        alg: str,
        header_obj: dict[str, Any],
    ) -> Any:
        token_kid = header_obj.get("kid")
        if token_kid is not None and (not isinstance(token_kid, str) or not token_kid):
            raise InboundAuthError(
                "Invalid 'kid' header in Bearer JWT",
                data={"action": "BLOCK_CALL", "reason": "unknown_jwt_kid"},
            )

        candidates: list[Any] = []
        weak_message: str | None = None
        for jwk_item in jwks_keys:
            kty = str(jwk_item.get("kty", ""))
            if not kty or kty.lower() == "oct":
                continue
            jwk_use = jwk_item.get("use")
            if jwk_use is not None and jwk_use != "sig":
                continue
            jwk_alg = jwk_item.get("alg")
            if jwk_alg is not None and jwk_alg != alg:
                continue
            if token_kid is not None:
                jwk_kid = jwk_item.get("kid")
                if not isinstance(jwk_kid, str) or not _ct_str_eq(jwk_kid, token_kid):
                    continue
            try:
                key_obj = PyJWK.from_dict(jwk_item).key
            except Exception:  # noqa: S112 - unparseable JWK is skipped; with no usable key the token is rejected below
                continue
            if _is_compatible_asymmetric_key(key_obj, alg):
                key_weakness = _weak_asymmetric_key_message(key_obj)
                if key_weakness is not None:
                    # Never verify with a short key; remember why for the error.
                    weak_message = weak_message or key_weakness
                    continue
                candidates.append(key_obj)

        if not candidates and weak_message is not None:
            raise InboundAuthError(
                f"JWKS key rejected: {weak_message}",
                data={"action": "BLOCK_CALL", "reason": "weak_jwt_key"},
            )
        if not candidates or (token_kid is None and len(candidates) != 1):
            raise InboundAuthError(
                "No matching asymmetric JWK found for Bearer JWT",
                data={"action": "BLOCK_CALL", "reason": "unknown_jwt_kid"},
            )
        return candidates[0]

    def _verify_signature_and_claims(
        self,
        token: str,
        alg: str,
        verifying_key: Any,
        *,
        expected_resource_uri: str | None,
    ) -> dict[str, Any]:
        try:
            decoded_claims = jwt.decode(
                token,
                key=verifying_key,
                algorithms=[alg],
                options={
                    "verify_signature": True,
                    "verify_aud": False,
                    "verify_iss": False,
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                },
            )
        except Exception as exc:
            raise InboundAuthError(
                "Bearer JWT signature verification failed",
                data={"action": "BLOCK_CALL", "reason": "invalid_jwt_signature"},
            ) from exc

        if not isinstance(decoded_claims, dict):
            raise InboundAuthError(
                "Bearer JWT payload must be a JSON object",
                data={"action": "BLOCK_CALL", "reason": "invalid_jwt_object"},
            )

        now_epoch = time.time()
        raw_skew = getattr(self._config, "clock_skew_seconds", 5.0)
        clock_skew = 0.0 if raw_skew is None else float(raw_skew)

        if "exp" not in decoded_claims or decoded_claims["exp"] is None:
            raise InboundAuthError(
                "Bearer JWT missing required 'exp' claim",
                data={"action": "BLOCK_CALL", "reason": "missing_exp"},
            )
        exp_val = decoded_claims["exp"]
        if (
            isinstance(exp_val, bool)
            or not isinstance(exp_val, (int, float))
            or math.isnan(exp_val)
            or math.isinf(exp_val)
        ):
            raise InboundAuthError(
                "Invalid 'exp' claim in Bearer JWT",
                data={"action": "BLOCK_CALL", "reason": "invalid_exp"},
            )
        if float(exp_val) <= now_epoch - clock_skew:
            raise InboundAuthError(
                "Bearer JWT is expired",
                data={"action": "BLOCK_CALL", "reason": "token_expired"},
            )

        if "nbf" in decoded_claims and decoded_claims["nbf"] is not None:
            nbf_val = decoded_claims["nbf"]
            if (
                isinstance(nbf_val, bool)
                or not isinstance(nbf_val, (int, float))
                or math.isnan(nbf_val)
                or math.isinf(nbf_val)
            ):
                raise InboundAuthError(
                    "Invalid 'nbf' claim in Bearer JWT",
                    data={"action": "BLOCK_CALL", "reason": "invalid_nbf"},
                )
            nbf_skew = clock_skew
            if float(nbf_val) > now_epoch + nbf_skew:
                raise InboundAuthError(
                    "Bearer JWT is not yet valid",
                    data={"action": "BLOCK_CALL", "reason": "token_not_yet_valid"},
                )

        if "iat" in decoded_claims and decoded_claims["iat"] is not None:
            iat_val = decoded_claims["iat"]
            if (
                isinstance(iat_val, bool)
                or not isinstance(iat_val, (int, float))
                or math.isnan(iat_val)
                or math.isinf(iat_val)
            ):
                raise InboundAuthError(
                    "Invalid 'iat' claim in Bearer JWT",
                    data={"action": "BLOCK_CALL", "reason": "invalid_iat"},
                )
            if float(iat_val) > now_epoch + clock_skew:
                raise InboundAuthError(
                    "Bearer JWT 'iat' claim is in the future",
                    data={"action": "BLOCK_CALL", "reason": "future_iat"},
                )

        if self._config.expected_issuer:
            raw_iss = decoded_claims.get("iss")
            if (
                not isinstance(raw_iss, str)
                or not raw_iss
                or not _ct_str_eq(raw_iss, self._config.expected_issuer)
            ):
                raise InboundAuthError(
                    "Bearer JWT issuer mismatch",
                    data={"action": "BLOCK_CALL", "reason": "iss_mismatch"},
                )

        target_uri = (
            expected_resource_uri
            if expected_resource_uri is not None
            else self._config.expected_resource_uri
        )

        if self._config.enforce_rfc8707_aud:
            if not target_uri or not target_uri.strip():
                raise InboundAuthError(
                    "RFC 8707 expected_resource_uri is not configured",
                    data={"action": "BLOCK_CALL", "reason": "missing_expected_resource_uri"},
                )

            raw_aud = decoded_claims.get("aud")
            if raw_aud is None or raw_aud == "" or raw_aud == []:
                raise InboundAuthError(
                    "Bearer JWT missing required RFC 8707 'aud' claim",
                    data={"action": "BLOCK_CALL", "reason": "missing_aud"},
                )
            if isinstance(raw_aud, str):
                audiences = [raw_aud]
            elif isinstance(raw_aud, list):
                if not all(isinstance(a, str) and a for a in raw_aud):
                    raise InboundAuthError(
                        "Bearer JWT 'aud' list contains invalid entries",
                        data={"action": "BLOCK_CALL", "reason": "invalid_aud"},
                    )
                audiences = list(raw_aud)
            else:
                raise InboundAuthError(
                    "Bearer JWT 'aud' claim has invalid type",
                    data={"action": "BLOCK_CALL", "reason": "invalid_aud"},
                )

            if len(audiences) != 1 or not _ct_str_eq(audiences[0], target_uri):
                raise InboundAuthError(
                    "RFC 8707 audience mismatch (Token Passthrough blocked)",
                    data={
                        "action": "BLOCK_CALL",
                        "reason": "aud_mismatch",
                        "expected_aud": target_uri,
                        "actual_aud": audiences,
                    },
                )

        return decoded_claims

    def validate_inbound_bearer(
        self,
        authorization_header: str | None,
        *,
        expected_resource_uri: str | None = None,
    ) -> dict[str, Any]:
        """Synchronously verify Bearer JWT signature, claims, and strict RFC 8707 aud match."""
        if authorization_header is None:
            if self._config.require_inbound_auth:
                raise InboundAuthError(
                    "Missing Authorization header",
                    data={"action": "BLOCK_CALL", "reason": "missing_authorization"},
                )
            return {}

        token, alg, header_obj, _ = self._parse_and_precheck_jwt(authorization_header)

        if alg in _SYMMETRIC_ALGS:
            if not self._config.jwt_hmac_secret:
                reason = (
                    "jwt_verification_key_mismatch"
                    if (self._config.jwt_public_key or self._config.jwks_url)
                    else "jwt_verification_not_configured"
                )
                raise InboundAuthError(
                    "Symmetric JWT verification secret is not configured",
                    data={"action": "BLOCK_CALL", "reason": reason},
                )
            verifying_key: Any = self._config.jwt_hmac_secret.encode("utf-8")
        else:
            static_key = self._resolve_static_asymmetric_key(alg, header_obj)
            if static_key is not None:
                verifying_key = static_key
            elif self._config.jwks_url and self._config.jwks_url.strip():
                jwks_keys = self._fetch_jwks_keys_sync(self._config.jwks_url.strip())
                verifying_key = self._select_jwk_verifying_key(jwks_keys, alg, header_obj)
            else:
                reason = (
                    "jwt_verification_key_mismatch"
                    if self._config.jwt_hmac_secret
                    else "jwt_verification_not_configured"
                )
                raise InboundAuthError(
                    "Asymmetric JWT verification key is not configured",
                    data={"action": "BLOCK_CALL", "reason": reason},
                )

        return self._verify_signature_and_claims(
            token,
            alg,
            verifying_key,
            expected_resource_uri=expected_resource_uri,
        )

    async def validate_inbound_bearer_async(
        self,
        authorization_header: str | None,
        *,
        expected_resource_uri: str | None = None,
        mcp_client_id: str | None = None,
        request_meta: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Asynchronously verify Bearer JWT (including async JWKS) and enforce CIMD on URL client_ids."""
        if authorization_header is None:
            if self._config.require_inbound_auth:
                raise InboundAuthError(
                    "Missing Authorization header",
                    data={"action": "BLOCK_CALL", "reason": "missing_authorization"},
                )
            claims: dict[str, Any] = {}
        else:
            token, alg, header_obj, _ = self._parse_and_precheck_jwt(authorization_header)
            if alg in _SYMMETRIC_ALGS:
                if not self._config.jwt_hmac_secret:
                    reason = (
                        "jwt_verification_key_mismatch"
                        if (self._config.jwt_public_key or self._config.jwks_url)
                        else "jwt_verification_not_configured"
                    )
                    raise InboundAuthError(
                        "Symmetric JWT verification secret is not configured",
                        data={"action": "BLOCK_CALL", "reason": reason},
                    )
                verifying_key: Any = self._config.jwt_hmac_secret.encode("utf-8")
            else:
                static_key = self._resolve_static_asymmetric_key(alg, header_obj)
                if static_key is not None:
                    verifying_key = static_key
                elif self._config.jwks_url and self._config.jwks_url.strip():
                    jwks_keys = await self._fetch_jwks_keys_async(self._config.jwks_url.strip())
                    verifying_key = self._select_jwk_verifying_key(jwks_keys, alg, header_obj)
                else:
                    reason = (
                        "jwt_verification_key_mismatch"
                        if self._config.jwt_hmac_secret
                        else "jwt_verification_not_configured"
                    )
                    raise InboundAuthError(
                        "Asymmetric JWT verification key is not configured",
                        data={"action": "BLOCK_CALL", "reason": reason},
                    )

            claims = self._verify_signature_and_claims(
                token,
                alg,
                verifying_key,
                expected_resource_uri=expected_resource_uri,
            )

        if self._config.enforce_cimd_on_url_client_id:
            claim_cid = claims.get("client_id")
            claim_azp = claims.get("azp")
            if claim_azp is not None and not isinstance(claim_azp, str):
                raise InboundAuthError(
                    "Invalid non-string azp client_id identifier",
                    data={"action": "BLOCK_CALL", "reason": "client_id_mismatch"},
                )
            cleaned_azp = claim_azp.strip() if isinstance(claim_azp, str) else ""
            meta_cid_url = (
                request_meta.get("io.modelcontextprotocol/clientMetadataUrl")
                if isinstance(request_meta, Mapping)
                else None
            )
            meta_cid = request_meta.get("client_id") if isinstance(request_meta, Mapping) else None

            raw_claim_cid = (
                claim_azp
                if (claim_cid is None or (isinstance(claim_cid, str) and not claim_cid.strip()))
                and claim_azp is not None
                else claim_cid
            )
            raw_candidates: list[Any] = [raw_claim_cid, mcp_client_id, meta_cid, meta_cid_url]
            non_empty_cids: list[str] = []
            for raw_cid in raw_candidates:
                if raw_cid is None:
                    continue
                if not isinstance(raw_cid, str):
                    raise InboundAuthError(
                        "Invalid non-string client_id identifier",
                        data={"action": "BLOCK_CALL", "reason": "client_id_mismatch"},
                    )
                cleaned = raw_cid.strip()
                if cleaned:
                    non_empty_cids.append(cleaned)

            if non_empty_cids:
                ref_cid = non_empty_cids[0]
                for other_cid in non_empty_cids[1:]:
                    if not _ct_str_eq(ref_cid, other_cid):
                        raise InboundAuthError(
                            "Client identifiers across JWT, Mcp-Client-Id header, and _meta do not match",
                            data={"action": "BLOCK_CALL", "reason": "client_id_mismatch"},
                        )

            cimd_candidates = list(non_empty_cids)
            if cleaned_azp and cleaned_azp not in cimd_candidates:
                cimd_candidates.append(cleaned_azp)

            if (authorization_header is None or not claims) and any(
                _looks_like_url_client_id(cid) for cid in cimd_candidates
            ):
                raise InboundAuthError(
                    "Authenticated Bearer JWT is required for URL-based CIMD client_id",
                    data={"action": "BLOCK_CALL", "reason": "unauthenticated_cimd_client_id"},
                )

            seen_urls: set[str] = set()
            now_mono = time.monotonic()
            ttl_sec = min(float(self._config.jwks_cache_ttl_seconds), 60.0)
            if len(self._cimd_verified_cache) >= _CIMD_CACHE_MAX_ENTRIES:
                expired_keys = [
                    k for k, exp_ts in self._cimd_verified_cache.items() if now_mono >= exp_ts
                ]
                for k in expired_keys:
                    del self._cimd_verified_cache[k]
                while len(self._cimd_verified_cache) >= _CIMD_CACHE_MAX_ENTRIES:
                    oldest_key = next(iter(self._cimd_verified_cache))
                    del self._cimd_verified_cache[oldest_key]

            for cid in cimd_candidates:
                if cid in seen_urls or not _looks_like_url_client_id(cid):
                    continue
                seen_urls.add(cid)
                now_mono = time.monotonic()
                cached_exp = self._cimd_verified_cache.get(cid)
                if cached_exp is not None and now_mono < cached_exp:
                    continue

                neg_entry = self._cimd_negative_cache.get(cid)
                if neg_entry is not None:
                    neg_exp, neg_reason = neg_entry
                    if now_mono < neg_exp:
                        raise CimdSsrfError(
                            f"CIMD validation failed (cached): {neg_reason}",
                            data={
                                "action": "BLOCK_CALL",
                                "reason": "cimd_negative_cache",
                                "url": cid,
                            },
                        )
                    del self._cimd_negative_cache[cid]

                try:
                    await self._cimd_client.fetch_and_validate(cid)
                except (
                    CimdSsrfError,
                    InboundAuthError,
                    TokenPassthroughError,
                    UpstreamTimeoutError,
                    ShieldError,
                ) as exc:
                    err_mono = time.monotonic()
                    if len(self._cimd_negative_cache) >= _CIMD_CACHE_MAX_ENTRIES:
                        expired_neg = [
                            k
                            for k, (exp_ts, _) in self._cimd_negative_cache.items()
                            if err_mono >= exp_ts
                        ]
                        for k in expired_neg:
                            del self._cimd_negative_cache[k]
                        while len(self._cimd_negative_cache) >= _CIMD_CACHE_MAX_ENTRIES:
                            oldest_neg = next(iter(self._cimd_negative_cache))
                            del self._cimd_negative_cache[oldest_neg]
                    reason_msg = getattr(exc, "message", None) or str(exc)
                    self._cimd_negative_cache[cid] = (
                        err_mono + _CIMD_NEGATIVE_CACHE_TTL_SECONDS,
                        reason_msg,
                    )
                    raise

                self._cimd_negative_cache.pop(cid, None)
                self._cimd_verified_cache[cid] = time.monotonic() + ttl_sec

        return claims

    def sanitize_outbound_headers(self, headers: Mapping[str, str]) -> dict[str, str]:
        """Strip unscoped Authorization/Cookie/Proxy-Authorization headers when enabled."""
        if not self._config.strip_unscoped_auth_headers:
            return dict(headers)
        return {
            key: value
            for key, value in headers.items()
            if key.lower() not in _UNSCOPED_AUTH_HEADERS
        }

    def register_mrtr_state(self, server_id: str, tool_name: str, request_state: str) -> None:
        """Bind an MRTR requestState token to (server_id, tool_name) with a bounded TTL."""
        now_ms = self._now_ms()
        self._prune_expired(now_ms)
        exp_ms = now_ms + int(self._config.mrtr_state_ttl_seconds * 1000)
        self._mrtr_states[(server_id, tool_name, request_state)] = exp_ms

    def verify_mrtr_state(self, server_id: str, tool_name: str, request_state: str) -> bool:
        """Verify and atomically consume a registered MRTR requestState token (one-time-use)."""
        now_ms = self._now_ms()
        self._prune_expired(now_ms)
        exp_ms = self._mrtr_states.pop((server_id, tool_name, request_state), None)
        if exp_ms is None:
            return False
        return now_ms <= exp_ms

    @staticmethod
    def canonical_principal_key(claims: Mapping[str, Any] | None) -> str | None:
        """Build normalized (iss, sub, client_id) principal binding identifier."""
        if not isinstance(claims, Mapping) or not claims:
            return None
        iss = str(claims.get("iss") or "").strip()
        sub = str(claims.get("sub") or "").strip()
        client_id = str(claims.get("client_id") or claims.get("azp") or "").strip()
        if not (iss or sub or client_id):
            return None
        return json.dumps(
            {"iss": iss, "sub": sub, "client_id": client_id},
            separators=(",", ":"),
            sort_keys=True,
        )

    def wrap_mrtr_state(
        self,
        server_id: str,
        tool_name: str,
        raw_state: str,
        *,
        session_id: str | None = None,
        principal_key: str | None = None,
    ) -> str:
        """Wrap an upstream MRTR requestState in an HMAC-SHA256 session/principal-bound anti-replay token."""
        now_ms = self._now_ms()
        self._prune_expired(now_ms)
        exp_ms = now_ms + int(self._config.mrtr_state_ttl_seconds * 1000)
        self._mrtr_seq += 1
        payload: dict[str, Any] = {
            "s": server_id,
            "t": tool_name,
            "r": raw_state,
            "e": exp_ms,
            "n": secrets.token_hex(8),
            "seq": self._mrtr_seq,
        }
        if session_id is not None:
            payload["sid"] = session_id
        if principal_key is not None:
            payload["p"] = principal_key
        payload_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        payload_b64 = _b64url_encode(payload_bytes)
        sig = hmac.new(self._hmac_key, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"prty_v1.{payload_b64}.{sig}"

    def unwrap_and_verify_mrtr_state(
        self,
        server_id: str,
        tool_name: str,
        wrapped_state: str,
        *,
        session_id: str | None = None,
        principal_key: str | None = None,
    ) -> str:
        """Verify HMAC signature, server/tool/session/principal binding, TTL, and bounded anti-replay nonce."""
        parts = wrapped_state.split(".")
        if (
            len(parts) != 3
            or parts[0] != "prty_v1"
            or not parts[1]
            or not parts[2]
            or not parts[1].isascii()
            or not parts[2].isascii()
        ):
            raise MrtrStateError(
                "Invalid MRTR requestState token format",
                data={"action": "BLOCK_CALL", "reason": "invalid_mrtr_format"},
            )
        _, payload_b64, sig = parts

        expected_sig = hmac.new(
            self._hmac_key, payload_b64.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not _ct_str_eq(sig, expected_sig):
            raise MrtrStateError(
                "MRTR requestState HMAC verification failed",
                data={"action": "BLOCK_CALL", "reason": "invalid_mrtr_hmac"},
            )

        try:
            raw_text = _b64url_decode_mrtr_segment(payload_b64).decode("utf-8")
            check_json_depth(raw_text)
            data = json.loads(raw_text)
        except MrtrStateError:
            raise
        except Exception as exc:
            raise MrtrStateError(
                "Corrupt MRTR requestState payload",
                data={"action": "BLOCK_CALL", "reason": "invalid_mrtr_format"},
            ) from exc

        if not isinstance(data, dict):
            raise MrtrStateError(
                "MRTR requestState payload must be a JSON object",
                data={"action": "BLOCK_CALL", "reason": "invalid_mrtr_format"},
            )

        s_val = data.get("s")
        t_val = data.get("t")
        if (
            not isinstance(s_val, str)
            or not isinstance(t_val, str)
            or not _ct_str_eq(s_val, server_id)
            or not _ct_str_eq(t_val, tool_name)
        ):
            raise MrtrStateError(
                "MRTR requestState cross-tool or cross-server binding mismatch",
                data={
                    "action": "BLOCK_CALL",
                    "reason": "mrtr_binding_mismatch",
                    "server_id": server_id,
                    "tool": tool_name,
                },
            )

        bound_sid = data.get("sid")
        if bound_sid is not None or session_id is not None:
            if (
                not isinstance(bound_sid, str)
                or not isinstance(session_id, str)
                or not _ct_str_eq(bound_sid, session_id)
            ):
                raise MrtrStateError(
                    "MRTR requestState cross-session binding mismatch",
                    data={
                        "action": "BLOCK_CALL",
                        "reason": "mrtr_session_mismatch",
                    },
                )

        bound_principal = data.get("p")
        if bound_principal is not None or principal_key is not None:
            if (
                not isinstance(bound_principal, str)
                or not isinstance(principal_key, str)
                or not _ct_str_eq(bound_principal, principal_key)
            ):
                raise MrtrStateError(
                    "MRTR requestState cross-principal binding mismatch",
                    data={
                        "action": "BLOCK_CALL",
                        "reason": "mrtr_principal_mismatch",
                    },
                )

        now_ms = self._now_ms()
        self._prune_expired(now_ms)
        exp_ms = data.get("e")
        if isinstance(exp_ms, bool) or not isinstance(exp_ms, int):
            raise MrtrStateError(
                "Invalid MRTR requestState expiration field",
                data={"action": "BLOCK_CALL", "reason": "invalid_mrtr_format"},
            )
        if now_ms > exp_ms:
            raise MrtrStateError(
                "MRTR requestState token expired",
                data={"action": "BLOCK_CALL", "reason": "mrtr_state_expired"},
            )

        seq_val = data.get("seq")
        if isinstance(seq_val, int) and not isinstance(seq_val, bool):
            if seq_val <= self._mrtr_min_valid_seq:
                raise MrtrStateError(
                    "MRTR requestState replay detected (retired generation)",
                    data={"action": "BLOCK_CALL", "reason": "mrtr_state_replay"},
                )

        nonce = data.get("n")
        if not isinstance(nonce, str) or not nonce:
            raise MrtrStateError(
                "Invalid MRTR requestState nonce field",
                data={"action": "BLOCK_CALL", "reason": "invalid_mrtr_format"},
            )
        if nonce in self._used_mrtr_nonces:
            raise MrtrStateError(
                "MRTR requestState replay detected",
                data={"action": "BLOCK_CALL", "reason": "mrtr_state_replay"},
            )

        raw_state = data.get("r")
        if not isinstance(raw_state, str):
            raise MrtrStateError(
                "MRTR requestState missing raw state value",
                data={"action": "BLOCK_CALL", "reason": "invalid_mrtr_format"},
            )

        tok_seq = seq_val if isinstance(seq_val, int) and not isinstance(seq_val, bool) else 0
        self._used_mrtr_nonces[nonce] = (exp_ms, tok_seq)
        while len(self._used_mrtr_nonces) > self._max_used_mrtr_nonces:
            _, (_, evicted_seq) = self._used_mrtr_nonces.popitem(last=False)
            if evicted_seq > self._mrtr_min_valid_seq:
                self._mrtr_min_valid_seq = evicted_seq
        return raw_state


__all__ = ["TokenAndAuthGuard"]
