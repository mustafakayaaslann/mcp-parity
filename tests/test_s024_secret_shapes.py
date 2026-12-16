"""Finding I (0.2.4): loosely written AWS key ids and private keys slipped past redaction.

On 0.2.3 an access key id written with separators (AKIA-XXXX-XXXX-...), a PEM header with four
dashes, a lower-case header, a double space after BEGIN, and a PuTTY .ppk private block all reached
the client unredacted. The proxy pipeline, the audit log and the console fallback now share one set
of patterns (engine/secret_shapes.py). All values below are random and made up.
"""

from __future__ import annotations

import json

import pytest

from mcp_parity.cli.app import _build_pipeline
from mcp_parity.config import ShieldConfig
from mcp_parity.engine.models import RiskAction, ScanTarget
from mcp_parity.engine.secret_shapes import AWS_ACCESS_KEY_RE, PEM_BEGIN_RE
from mcp_parity.telemetry.audit_log import _redact_string
from mcp_parity.transport.base import _CONSOLE_PEM_RE

# Built from parts so the fake keys never sit in the file as one literal (secret scanners).
AKID_BODY = "Q3EG" + "RZT7" + "XJ4L" + "NM2P"
KEY_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + "BKcwggSjAgEAAoIBAQC7Vq3m9Lx2Pw4Zx8Nc"
KEY_LINES = "\n".join(
    [
        KEY_BODY,
        "Ty1Hs5Dg0Jf2Ue4Wa7QoZr8kQ2mW9tLp4Xv7" + "Q2mW9tLp4Xv7Zr8k",
        "q7Rk2Lm9Pw4Z==",
    ]
)
PRIV = "PRIVATE" + " KEY"


def _pem(begin: str, end: str) -> str:
    return f"{begin}\n{KEY_LINES}\n{end}\n"


LEAKS: dict[str, tuple[str, str]] = {
    "akia dashed": (
        f"key AKIA-{AKID_BODY[0:4]}-{AKID_BODY[4:8]}-{AKID_BODY[8:12]}-{AKID_BODY[12:]} ok",
        AKID_BODY[4:8],
    ),
    "akia spaced": (
        f"id: AKIA {AKID_BODY[0:4]} {AKID_BODY[4:8]} {AKID_BODY[8:12]} {AKID_BODY[12:]}",
        AKID_BODY[8:12],
    ),
    "akia underscored": (f"AKIA_{AKID_BODY[0:8]}_{AKID_BODY[8:]}", AKID_BODY[8:]),
    "pem four dashes": (_pem(f"----BEGIN {PRIV}----", f"----END {PRIV}----"), KEY_BODY),
    "pem lower case": (
        _pem(
            f"-----begin rsa {PRIV.lower()}-----", f"-----end rsa {PRIV.lower()}-----"
        ),
        KEY_BODY,
    ),
    "pem double space": (
        _pem(f"-----BEGIN  RSA {PRIV}-----", f"-----END  RSA {PRIV}-----"),
        KEY_BODY,
    ),
    "pem spaced dashes": (
        _pem(f"--- BEGIN {PRIV} ---", f"--- END {PRIV} ---"),
        KEY_BODY,
    ),
    "putty ppk": (
        "PuTTY-User-" "Key-File-3: ssh-rsa\nEncryption: none\nComment: test\n"
        "Public-Lines: 1\nAAAAB3NzaC1yc2EAAAADAQABAAAAgQ\n"
        f"Private-Lines: 3\n{KEY_LINES}\nPrivate-MAC: 0a1b2c\n",
        KEY_BODY,
    ),
}

BENIGN = [
    "Akia went home with them today.",
    "AKIA WENT HOME WITH THEM",
    "AKIA is the prefix of an AWS access key id.",
    "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----\n",
    "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU\n-----END CERTIFICATE-----\n",
    "---- begin section ----\nThe private key stays in the vault.\n",
]


@pytest.fixture(scope="module")
def pipe():  # type: ignore[no-untyped-def]
    return _build_pipeline(ShieldConfig())


def _result(pipe, text: str):  # type: ignore[no-untyped-def]
    obj = {"content": [{"type": "text", "text": text}]}
    return pipe.evaluate_json_payload(
        obj, target=ScanTarget.TOOL_RESULT, tool_name="read_file"
    )


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize("name", sorted(LEAKS))
def test_loose_secret_shape_is_redacted(pipe, name: str) -> None:  # type: ignore[no-untyped-def]
    text, secret = LEAKS[name]
    verdict, sanitized = _result(pipe, text)
    assert verdict.action in (RiskAction.SANITIZE, RiskAction.BLOCK_CALL), verdict
    assert secret not in json.dumps(sanitized), sanitized


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize("text", BENIGN)
def test_benign_text_is_left_alone(pipe, text: str) -> None:  # type: ignore[no-untyped-def]
    verdict, sanitized = _result(pipe, text)
    assert verdict.action == RiskAction.ALLOW, verdict
    assert sanitized["content"][0]["text"] == text


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize("name", sorted(LEAKS))
def test_audit_log_redacts_loose_secret_shape(name: str) -> None:
    text, secret = LEAKS[name]
    assert secret not in _redact_string(text)


@pytest.mark.security
@pytest.mark.unit
def test_console_fallback_redacts_four_dash_pem_and_putty() -> None:
    four = LEAKS["pem four dashes"][0]
    putty = LEAKS["putty ppk"][0]
    assert KEY_BODY not in _CONSOLE_PEM_RE.sub("[REDACTED:PRIVATE_KEY]", four)
    assert KEY_BODY not in _CONSOLE_PEM_RE.sub("[REDACTED:PRIVATE_KEY]", putty)


@pytest.mark.security
@pytest.mark.unit
def test_shared_patterns_ignore_public_material() -> None:
    for text in BENIGN:
        assert AWS_ACCESS_KEY_RE.search(text) is None, text
        assert PEM_BEGIN_RE.search(text) is None, text
