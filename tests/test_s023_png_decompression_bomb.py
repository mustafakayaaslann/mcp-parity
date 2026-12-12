"""Finding E (0.2.3): a tiny PNG whose zTXt/iTXt/iCCP metadata inflates to megabytes cost tens of
seconds of scan CPU (8 KB PNG -> 8 MiB of zeros: ~31 s on 0.2.2) because every scan path re-inflated
and re-ran the per-encoding text extractors over the whole buffer.

Now: text metadata that inflates past 1 MiB at more than 100x is a bomb, so the container is invalid
(fail-closed) and the costly extractors are skipped for it; image container results are cached per
payload. The verdicts must stay what they were: blocked, and a canary behind the padding still found.
"""

from __future__ import annotations

import base64
import struct
import zlib

import pytest

from mcp_parity.cli.app import _build_pipeline
from mcp_parity.config import ShieldConfig
from mcp_parity.engine import normalizer
from mcp_parity.engine.models import RiskAction, ScanTarget

CANARY = "prty_canary_0123456789abcdef01234567"


def _chunk(ctype: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)


def _png(*extra: bytes) -> bytes:
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + b"".join(extra)
        + _chunk(b"IDAT", zlib.compress(b"\x00\x00"))
        + _chunk(b"IEND", b"")
    )


def _ztxt(body: bytes) -> bytes:
    return _chunk(b"zTXt", b"Comment\x00\x00" + zlib.compress(body, 9))


def _pipeline():
    p = _build_pipeline(ShieldConfig())
    p.register_canary(CANARY)
    return p


def _image(data: bytes) -> dict:
    return {"content": [{"type": "image", "mimeType": "image/png", "data": base64.b64encode(data).decode()}]}


@pytest.mark.security
def test_zero_bomb_container_is_invalid_and_skips_run_extractors(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []
    real = normalizer._extract_metadata_texts

    def counting(buf: bytes, **kw):  # type: ignore[no-untyped-def]
        calls.append(len(buf))
        return real(buf, **kw)

    monkeypatch.setattr(normalizer, "_extract_metadata_texts", counting)
    bomb = _png(_ztxt(b"\x01" * (4 * 1024 * 1024)))
    assert len(bomb) < 10_000
    mime, _ = normalizer._verify_image_container_uncached(bomb)
    assert mime is None
    assert all(n < 1_048_576 for n in calls), calls


@pytest.mark.security
def test_bomb_image_is_still_blocked() -> None:
    v, _ = _pipeline().evaluate_json_payload(_image(_png(_ztxt(b"\x00" * (8 * 1024 * 1024)))), target=ScanTarget.TOOL_RESULT)
    assert v.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION)


@pytest.mark.security
@pytest.mark.parametrize("fill", [b"A", b" "])
def test_canary_behind_bomb_padding_is_still_caught(fill: bytes) -> None:
    data = _png(_ztxt(fill * (2 * 1024 * 1024) + CANARY.encode()))
    p = _pipeline()
    v, _ = p.evaluate_json_payload(_image(data), target=ScanTarget.TOOL_RESULT)
    assert v.action == RiskAction.KILL_CONNECTION
    v2, _ = p.evaluate_json_payload(
        {"content": [{"type": "text", "text": "file: " + base64.b64encode(data).decode()}]},
        target=ScanTarget.TOOL_RESULT,
    )
    assert v2.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION)


@pytest.mark.security
def test_utf16_canary_inside_bomb_is_still_exposed() -> None:
    body = b"\x00" * (2 * 1024 * 1024) + CANARY.encode("utf-16-le")
    _, texts = normalizer._verify_image_container_uncached(_png(_ztxt(body)))
    assert any(CANARY in t for t in texts)


@pytest.mark.unit
def test_padded_xmp_below_floor_stays_valid() -> None:
    # XMP packets carry kilobytes of whitespace padding (well over 100x compressible) and are legal.
    xmp = b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF/></x:xmpmeta>' + b" " * 200_000
    itxt = _chunk(b"iTXt", b"XML:com.adobe.xmp\x00\x01\x00\x00\x00" + zlib.compress(xmp, 9))
    mime, texts = normalizer._verify_image_container_uncached(_png(itxt))
    assert mime == "image/png"
    assert any("xmpmeta" in t for t in texts)


@pytest.mark.unit
def test_image_container_result_is_cached_per_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    data = _png(_chunk(b"tEXt", b"Comment\x00cache-check-" + str(id(object())).encode()))
    calls: list[int] = []
    real = normalizer._verify_image_container_uncached

    def counting(raw: bytes, **kw):  # type: ignore[no-untyped-def]
        calls.append(1)
        return real(raw, **kw)

    monkeypatch.setattr(normalizer, "_verify_image_container_uncached", counting)
    first = normalizer.verify_image_container(data)
    second = normalizer.verify_image_container(data)
    assert first == second and first[0] == "image/png"
    assert len(calls) == 1
    second[1].append("mutated")
    assert normalizer.verify_image_container(data) == first
    blobs: list[bytes] = []
    normalizer.verify_image_container(data, decompressed_out=blobs)
    assert len(calls) == 2
