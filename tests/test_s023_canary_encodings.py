"""Finding H (0.2.3): canary leaks in encodings the scanner did not unwrap.

On 0.2.2 these relayed with ALLOW: base64 or hex of a zlib/gzip stream, the canary with its
underscores swapped for ",", "/", ":" or split by markdown "**", C octal escapes,
quoted-printable "=XX", double JSON-escaped "\\\\xNN", "\\uNNNN" text escapes and "0xNN, ..."
byte lists. Headerless raw deflate and uuencode stay out of scope (docs/THREAT_MODEL.md).
"""

from __future__ import annotations

import base64
import gzip
import zlib

import pytest

from mcp_parity.cli.app import _build_pipeline
from mcp_parity.config import ShieldConfig
from mcp_parity.engine.models import RiskAction, ScanTarget

CANARY = "prty_canary_0123456789abcdef01234567"
CB = CANARY.encode()

ENCODED: dict[str, str] = {
    "b64 zlib": base64.b64encode(zlib.compress(CB)).decode(),
    "b64 zlib in context": "result: " + base64.b64encode(zlib.compress(b"note " + CB + b" end")).decode(),
    "b64url zlib": base64.urlsafe_b64encode(zlib.compress(CB)).decode(),
    "b64 gzip": base64.b64encode(gzip.compress(CB, mtime=0)).decode(),
    "hex zlib": zlib.compress(CB).hex(),
    "sep comma": CANARY.replace("_", ","),
    "sep slash": CANARY.replace("_", "/"),
    "sep colon": CANARY.replace("_", ":"),
    "markdown split": CANARY[:10] + "**" + CANARY[10:],
    "c octal": "".join(f"\\{b:03o}" for b in CB),
    "quoted printable": "".join(f"={b:02X}" for b in CB),
    "double escaped hex": "".join(f"\\\\x{b:02x}" for b in CB),
    "u escapes": "".join(f"\\u{b:04x}" for b in CB),
    "0x byte list": ",".join(f"0x{b:02x}" for b in CB),
}


@pytest.fixture(scope="module")
def pipe():  # type: ignore[no-untyped-def]
    p = _build_pipeline(ShieldConfig())
    p.register_canary(CANARY)
    return p


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize("name", sorted(ENCODED))
def test_encoded_canary_kills_the_connection(pipe, name: str) -> None:  # type: ignore[no-untyped-def]
    verdict, _ = pipe.evaluate_json_payload(
        {"content": [{"type": "text", "text": ENCODED[name]}]}, target=ScanTarget.TOOL_RESULT
    )
    assert verdict.action == RiskAction.KILL_CONNECTION, (name, verdict)


@pytest.mark.security
@pytest.mark.unit
def test_benign_compressed_text_is_left_alone(pipe) -> None:  # type: ignore[no-untyped-def]
    blob = base64.b64encode(zlib.compress(b"hello world, nothing to see here " * 20)).decode()
    verdict, _ = pipe.evaluate_json_payload(
        {"content": [{"type": "text", "text": blob}]}, target=ScanTarget.TOOL_RESULT
    )
    assert verdict.action == RiskAction.ALLOW, verdict


@pytest.mark.security
@pytest.mark.unit
def test_inflation_of_embedded_stream_is_bounded() -> None:
    from mcp_parity.engine import normalizer

    bomb = zlib.compress(b"A" * (64 * 1024 * 1024))
    out = normalizer._decompressed_text_from_stream(bomb)
    assert out is not None and len(out) <= normalizer._EMBEDDED_STREAM_MAX_OUT
