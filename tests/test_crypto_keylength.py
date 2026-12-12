"""Minimum key lengths (OpenSSF Best Practices ``crypto_keylength``).

NIST SP 800-57 Part 1 Rev. 5 / SP 800-131A Rev. 2 require at least 112 bits of
security through 2030: RSA >= 2048 bits, elliptic curves >= 224 bits, and
symmetric/HMAC keys >= 112 bits (parity rounds this up to 16 bytes, the same
floor it already enforces for operator lockfile and audit HMAC keys).
"""

from __future__ import annotations

import asyncio
import json
import time
import warnings
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm
from pydantic import ValidationError

from mcp_parity.auth import TokenAndAuthGuard
from mcp_parity.config import AuthGuardConfig
from mcp_parity.errors import InboundAuthError

_AUD = "https://mcp-parity.local/api"


def _pem_public(private_key: Any) -> str:
    return (
        private_key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )


def _claims() -> dict[str, Any]:
    return {"sub": "agent-1", "aud": _AUD, "exp": int(time.time()) + 3600}


def _sign(private_key: Any, alg: str, *, kid: str | None = None) -> str:
    headers = {"kid": kid} if kid is not None else None
    # PyJWT may warn about the deliberately short test keys; that is expected.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return jwt.encode(_claims(), private_key, algorithm=alg, headers=headers)


def _guard_with_static_key(pem: str, algs: list[str]) -> TokenAndAuthGuard:
    return TokenAndAuthGuard(
        AuthGuardConfig(
            expected_resource_uri=_AUD,
            jwt_public_key=pem,
            jwt_allowed_algorithms=algs,
        )
    )


def _guard_with_jwks(keys: list[dict[str, Any]], algs: list[str]) -> TokenAndAuthGuard:
    guard = TokenAndAuthGuard(
        AuthGuardConfig(
            expected_resource_uri=_AUD,
            jwks_url="https://idp.example.com/.well-known/jwks.json",
            jwt_allowed_algorithms=algs,
        )
    )

    def _fake_fetch(_url: str) -> list[dict[str, Any]]:
        return keys

    async def _fake_fetch_async(_url: str) -> list[dict[str, Any]]:
        return keys

    guard._fetch_jwks_keys_sync = _fake_fetch  # type: ignore[method-assign]
    guard._fetch_jwks_keys_async = _fake_fetch_async  # type: ignore[method-assign]
    return guard


def _rsa_jwk(private_key: rsa.RSAPrivateKey, kid: str) -> dict[str, Any]:
    jwk = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return jwk


# --------------------------------------------------------------------------- RSA


@pytest.mark.unit
@pytest.mark.security
def test_static_rsa_1024_key_is_rejected_fail_closed() -> None:
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    guard = _guard_with_static_key(_pem_public(weak), ["RS256"])
    token = _sign(weak, "RS256")
    with pytest.raises(InboundAuthError) as exc_info:
        guard.validate_inbound_bearer(f"Bearer {token}")
    assert exc_info.value.data["reason"] == "weak_jwt_key"
    assert exc_info.value.data["action"] == "BLOCK_CALL"
    assert "1024" in str(exc_info.value) and "2048" in str(exc_info.value)


@pytest.mark.unit
@pytest.mark.security
def test_static_rsa_1024_key_is_rejected_on_async_path() -> None:
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    guard = _guard_with_static_key(_pem_public(weak), ["RS256"])
    token = _sign(weak, "RS256")
    with pytest.raises(InboundAuthError) as exc_info:
        asyncio.run(guard.validate_inbound_bearer_async(f"Bearer {token}"))
    assert exc_info.value.data["reason"] == "weak_jwt_key"


@pytest.mark.unit
@pytest.mark.security
def test_static_rsa_1024_jwk_is_rejected() -> None:
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    jwk = _rsa_jwk(weak, "k1")
    guard = _guard_with_static_key(json.dumps(jwk), ["RS256"])
    token = _sign(weak, "RS256", kid="k1")
    with pytest.raises(InboundAuthError) as exc_info:
        guard.validate_inbound_bearer(f"Bearer {token}")
    assert exc_info.value.data["reason"] == "weak_jwt_key"


@pytest.mark.unit
@pytest.mark.security
def test_static_rsa_2048_key_still_verifies() -> None:
    good = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    guard = _guard_with_static_key(_pem_public(good), ["RS256"])
    claims = guard.validate_inbound_bearer(f"Bearer {_sign(good, 'RS256')}")
    assert claims["sub"] == "agent-1"


@pytest.mark.unit
@pytest.mark.security
def test_jwks_rsa_1024_key_is_rejected_with_clear_reason() -> None:
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    guard = _guard_with_jwks([_rsa_jwk(weak, "weak")], ["RS256"])
    token = _sign(weak, "RS256", kid="weak")
    with pytest.raises(InboundAuthError) as exc_info:
        guard.validate_inbound_bearer(f"Bearer {token}")
    assert exc_info.value.data["reason"] == "weak_jwt_key"
    with pytest.raises(InboundAuthError) as exc_async:
        asyncio.run(guard.validate_inbound_bearer_async(f"Bearer {token}"))
    assert exc_async.value.data["reason"] == "weak_jwt_key"


@pytest.mark.unit
@pytest.mark.security
def test_jwks_weak_key_is_never_a_candidate_next_to_a_strong_one() -> None:
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    good = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    # Without a kid the selector requires exactly one candidate; the weak key
    # must not count, so the strong key is chosen and verifies.
    keys = [_rsa_jwk(weak, "weak"), _rsa_jwk(good, "good")]
    for k in keys:
        k.pop("kid")
    guard = _guard_with_jwks(keys, ["RS256"])
    claims = guard.validate_inbound_bearer(f"Bearer {_sign(good, 'RS256')}")
    assert claims["sub"] == "agent-1"
    # A token signed by the weak key never verifies.
    with pytest.raises(InboundAuthError):
        guard.validate_inbound_bearer(f"Bearer {_sign(weak, 'RS256')}")


# --------------------------------------------------------------------------- EC / EdDSA


@pytest.mark.unit
@pytest.mark.security
def test_static_ec_p192_key_is_rejected() -> None:
    weak = ec.generate_private_key(ec.SECP192R1())
    guard = _guard_with_static_key(_pem_public(weak), ["ES256"])
    # PyJWT cannot sign ES256 with a P-192 key on every version, so build the
    # token with a P-256 key: the static key must be refused before any
    # signature check happens.
    token = _sign(ec.generate_private_key(ec.SECP256R1()), "ES256")
    with pytest.raises(InboundAuthError) as exc_info:
        guard.validate_inbound_bearer(f"Bearer {token}")
    assert exc_info.value.data["reason"] == "weak_jwt_key"
    assert "192" in str(exc_info.value) and "224" in str(exc_info.value)


@pytest.mark.unit
@pytest.mark.security
def test_static_ec_p256_key_still_verifies() -> None:
    good = ec.generate_private_key(ec.SECP256R1())
    guard = _guard_with_static_key(_pem_public(good), ["ES256"])
    assert guard.validate_inbound_bearer(f"Bearer {_sign(good, 'ES256')}")["sub"] == "agent-1"


@pytest.mark.unit
@pytest.mark.security
def test_jwks_ec_p256_key_still_verifies() -> None:
    good = ec.generate_private_key(ec.SECP256R1())
    jwk = json.loads(ECAlgorithm.to_jwk(good.public_key()))
    jwk.update({"kid": "ec1", "use": "sig", "alg": "ES256"})
    guard = _guard_with_jwks([jwk], ["ES256"])
    token = _sign(good, "ES256", kid="ec1")
    assert guard.validate_inbound_bearer(f"Bearer {token}")["sub"] == "agent-1"


@pytest.mark.unit
@pytest.mark.security
def test_static_ed25519_key_still_verifies() -> None:
    good = ed25519.Ed25519PrivateKey.generate()
    guard = _guard_with_static_key(_pem_public(good), ["EdDSA"])
    assert guard.validate_inbound_bearer(f"Bearer {_sign(good, 'EdDSA')}")["sub"] == "agent-1"


# --------------------------------------------------------------------------- HMAC secrets


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize("field", ["mrtr_hmac_secret", "jwt_hmac_secret"])
def test_short_hmac_secret_is_rejected_at_config_load(field: str) -> None:
    with pytest.raises(ValidationError) as exc_info:
        AuthGuardConfig(**{field: "fifteen-bytes!!"})  # 15 bytes
    message = str(exc_info.value)
    assert field in message
    assert "15 bytes" in message and "minimum 16 bytes" in message


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize("field", ["mrtr_hmac_secret", "jwt_hmac_secret"])
def test_short_multibyte_hmac_secret_counts_utf8_bytes(field: str) -> None:
    # 8 characters, 16 UTF-8 bytes: accepted, because the key is used as UTF-8 bytes.
    cfg = AuthGuardConfig(**{field: "ğğğğğğğğ"})
    assert getattr(cfg, field) == "ğğğğğğğğ"


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize("field", ["mrtr_hmac_secret", "jwt_hmac_secret"])
def test_sixteen_byte_hmac_secret_is_accepted(field: str) -> None:
    cfg = AuthGuardConfig(**{field: "sixteen-bytes-ok"})
    assert getattr(cfg, field) == "sixteen-bytes-ok"


@pytest.mark.unit
@pytest.mark.security
def test_unset_mrtr_secret_still_uses_random_key() -> None:
    guard = TokenAndAuthGuard(AuthGuardConfig())
    assert len(guard._hmac_key) == 32


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize("field", ["mrtr_hmac_secret", "jwt_hmac_secret"])
def test_guard_rejects_short_secret_that_bypassed_validation(field: str) -> None:
    # model_construct() and attribute assignment skip pydantic validation; the
    # guard must not accept the weak key either way.
    cfg = AuthGuardConfig.model_construct(**{field: "short"})
    with pytest.raises(ValueError, match="minimum 16 bytes"):
        TokenAndAuthGuard(cfg)
    cfg2 = AuthGuardConfig()
    setattr(cfg2, field, "short")
    with pytest.raises(ValueError, match="minimum 16 bytes"):
        TokenAndAuthGuard(cfg2)
