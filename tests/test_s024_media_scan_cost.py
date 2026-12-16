"""Finding E (0.2.4): an 8 KB PNG whose zTXt chunk inflates to 8 MiB of one byte took ~10 s.

On 0.2.3 the same inflated buffers went through UTF-8/16/32 run extraction 6-11 times, and the
short UTF-16 fragment pass checked millions of characters one by one in Python. Run extraction
is now cached per scan for buffers of 64 KiB and up, and the character check is one regex. The
verdicts must not change; the timing test only runs with -m perf.
"""

from __future__ import annotations

import base64
import struct
import time
import zlib

import pytest

from mcp_parity.cli.app import _build_pipeline
from mcp_parity.config import ShieldConfig
from mcp_parity.engine.models import RiskAction, ScanTarget
from mcp_parity.engine.normalizer import (
    _CORE_PRINTABLE_RE,
    _is_core_bmp_printable,
    embedded_stream_budget,
    extract_embedded_utf8_runs,
    extract_embedded_utf16_runs,
)

CANARY = "prty_canary_" + "5e0b7c2a9d41" + "f63a18c7e02b"


def _chunk(ctype: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + ctype
        + data
        + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)
    )


def _png_ztxt(text: bytes) -> dict[str, object]:
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"zTXt", b"Comment\x00\x00" + zlib.compress(text, 9))
        + _chunk(b"IDAT", zlib.compress(b"\x00\x00"))
        + _chunk(b"IEND", b"")
    )
    return {
        "content": [
            {
                "type": "image",
                "mimeType": "image/png",
                "data": base64.b64encode(png).decode(),
            }
        ]
    }


@pytest.fixture(scope="module")
def pipe():  # type: ignore[no-untyped-def]
    p = _build_pipeline(ShieldConfig())
    p.register_canary(CANARY)
    return p


def _verdict(pipe, payload):  # type: ignore[no-untyped-def]
    verdict, _ = pipe.evaluate_json_payload(
        payload, target=ScanTarget.TOOL_RESULT, tool_name="t"
    )
    return verdict


@pytest.mark.security
@pytest.mark.unit
def test_core_printable_regex_matches_per_char_rule() -> None:
    for cp in range(0x10000):
        ch = chr(cp)
        expected = (ch.isprintable() or ch in "\r\n\t") and _is_core_bmp_printable(ch)
        assert (_CORE_PRINTABLE_RE.fullmatch(ch) is not None) == expected, hex(cp)


@pytest.mark.security
@pytest.mark.unit
def test_cached_run_extraction_returns_same_runs() -> None:
    buf = (
        (b"\x00\x01" * 40_000)
        + b"hello world, this is text "
        + "wide text run".encode("utf-16-le")
        + b"\x00" * 40_000
    )
    plain8 = extract_embedded_utf8_runs(buf, min_run_len=8)
    plain16 = extract_embedded_utf16_runs(buf, min_run_len=8)
    with embedded_stream_budget():
        first = extract_embedded_utf8_runs(buf, min_run_len=8)
        first.append("caller mutation must not leak into the cache")
        assert extract_embedded_utf8_runs(buf, min_run_len=8) == plain8
        assert extract_embedded_utf16_runs(buf, min_run_len=8) == plain16
        assert extract_embedded_utf16_runs(buf, min_run_len=8) == plain16


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize("fill", [b"A", b"\x01\x02", b"\x01"])
def test_inflating_png_text_chunk_is_still_blocked(pipe, fill: bytes) -> None:  # type: ignore[no-untyped-def]
    verdict = _verdict(pipe, _png_ztxt(fill * (8 * 1024 * 1024 // len(fill))))
    assert verdict.action != RiskAction.ALLOW, verdict


@pytest.mark.security
@pytest.mark.unit
def test_canary_in_large_png_text_chunk_is_caught(pipe) -> None:  # type: ignore[no-untyped-def]
    verdict = _verdict(
        pipe, _png_ztxt(b"A" * 200_000 + b" " + CANARY.encode() + b" " + b"A" * 200_000)
    )
    assert verdict.action in (RiskAction.KILL_CONNECTION, RiskAction.BLOCK_CALL), (
        verdict
    )


@pytest.mark.perf
def test_all_a_png_scan_time_bound(pipe) -> None:  # type: ignore[no-untyped-def]
    payload = _png_ztxt(b"A" * (8 * 1024 * 1024))
    t0 = time.perf_counter()
    _verdict(pipe, payload)
    assert time.perf_counter() - t0 < 7.0
