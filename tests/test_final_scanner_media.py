"""Final security regression tests for scanner, media containers, and transport hooks."""

from __future__ import annotations

import base64
import json
import struct
import time
import zlib
from pathlib import Path
from typing import Any

import pytest

from mcp_parity.config import (
    AuthGuardConfig,
    MissingLockfilePolicy,
    PinMode,
    SanitizerConfig,
    SchemaLockConfig,
    ShieldConfig,
)
from mcp_parity.engine import (
    CanonicalNormalizer,
    DeterministicRuleScanner,
    LexicalHeuristicScorer,
    RiskAction,
    SanitizerPipeline,
    ScanTarget,
)
from mcp_parity.errors import JsonRpcErrorCode
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager, VerificationReport
from mcp_parity.telemetry.audit_log import AuditLogger
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.base import (
    inspect_inbound_rpc_bytes,
    inspect_inbound_rpc_payload,
    verify_schema_catalog_response,
)
from mcp_parity.engine.normalizer import (
    _extract_metadata_texts,
    _png_zlib_streams_contain_canary,
    verify_image_container,
    verify_mcp_media_block,
)
from mcp_parity.engine.pipeline import (
    _MAX_PNG_ZLIB_DECOMPRESS_BYTES,
    _SPLIT_ESC_HEX_SECRET_CAND_RE,
    _SPLIT_HTML_SECRET_CAND_RE,
    _SPLIT_URL_SECRET_CAND_RE,
    _extract_png_text_chunks,
    _find_encoded_secret_spans,
    _string_contains_canary,
    _verify_mcp_media_block_fallback,
)


def _make_pipeline(scfg: SanitizerConfig | None = None) -> SanitizerPipeline:
    cfg = scfg or SanitizerConfig()
    return SanitizerPipeline(
        cfg,
        CanonicalNormalizer(cfg),
        DeterministicRuleScanner(cfg),
        LexicalHeuristicScorer(),
    )


# ---------------------------------------------------------------------------
# Commit 1 (F-05S): S3-F01 & S3-F02 O(N^2) ReDoS backtracking
# ---------------------------------------------------------------------------


def _scenario_s3_f01_b64_whitespace_redos_linear() -> dict[str, Any]:
    timings: dict[str, Any] = {}
    canary = "prty_canary_redos_0123456789abcdef"
    pipe = _make_pipeline(SanitizerConfig(active_canary_tokens=[canary]))

    # Standard and URL-safe Base64 headers followed by 24 KiB whitespace and trailing '!'
    std_evil = ("A" * 32) + (" " * 24_576) + "!"
    url_evil = ("A_-" * 12) + (" " * 24_576) + "!"

    t0 = time.perf_counter()
    assert _string_contains_canary(std_evil, [canary]) is False
    assert _string_contains_canary(url_evil, [canary]) is False
    v_std = pipe.evaluate_text(std_evil, target=ScanTarget.TOOL_RESULT)
    v_url = pipe.evaluate_text(url_evil, target=ScanTarget.TOOL_RESULT)
    elapsed = time.perf_counter() - t0

    assert v_std.action == RiskAction.ALLOW
    assert v_url.action == RiskAction.ALLOW
    timings["elapsed"] = elapsed

    # Positive control: wrapped standard & URL-safe Base64 containing canary still detected
    wrapped_std = "\n".join(
        base64.b64encode(f"hello {canary} world".encode("utf-8")).decode("ascii")[i : i + 12]
        for i in range(0, 80, 12)
    )
    wrapped_url = "\n".join(
        base64.urlsafe_b64encode(f"hello {canary} world".encode("utf-8")).decode("ascii")[i : i + 12]
        for i in range(0, 80, 12)
    )
    assert pipe.evaluate_text(wrapped_std, target=ScanTarget.TOOL_RESULT).action == RiskAction.KILL_CONNECTION
    assert pipe.evaluate_text(wrapped_url, target=ScanTarget.TOOL_RESULT).action == RiskAction.KILL_CONNECTION
    return timings


@pytest.mark.security
def test_s3_f01_b64_whitespace_redos_linear() -> None:
    """S3-F01: Whitespace-laden non-Base64 strings must not trigger O(N^2) ReDoS in canary check."""
    timings = _scenario_s3_f01_b64_whitespace_redos_linear()
    # Catastrophic-regression guard (~20x the perf-twin budget, >= 1 s) so CI still
    # fails on a real ReDoS / quadratic blow-up / hang; tight budget lives in the _perf twin.
    assert timings["elapsed"] < 5.0, f"catastrophic slowdown: elapsed={timings['elapsed']:.3f}s (CI guard < 5.0s; tight budget in _perf twin)"


@pytest.mark.security
@pytest.mark.perf
def test_s3_f01_b64_whitespace_redos_linear_perf() -> None:
    """S3-F01: Whitespace-laden non-Base64 strings must not trigger O(N^2) ReDoS in canary check."""
    timings = _scenario_s3_f01_b64_whitespace_redos_linear()
    elapsed = timings["elapsed"]
    assert elapsed < 0.25, f"Base64 whitespace check took {elapsed:.3f}s (expected <0.25s)"


def _scenario_s3_f02_split_secret_regexes_linear() -> dict[str, Any]:
    timings: dict[str, Any] = {}
    n = 24_576
    url_evil = "%" * n
    html_evil = "a&" * (n // 2)
    hex_evil = "a\\x" * (n // 3)

    t0 = time.perf_counter()
    assert list(_SPLIT_URL_SECRET_CAND_RE.finditer(url_evil)) == []
    assert list(_SPLIT_HTML_SECRET_CAND_RE.finditer(html_evil)) == []
    assert list(_SPLIT_ESC_HEX_SECRET_CAND_RE.finditer(hex_evil)) == []
    elapsed_24k = time.perf_counter() - t0
    timings["elapsed_24k"] = elapsed_24k

    # End-to-end evaluate_json_payload with co-occurring secret trigger
    pipe = _make_pipeline()
    t1 = time.perf_counter()
    v, _ = pipe.evaluate_json_payload(
        {
            "content": [
                {"type": "text", "text": "aws_secret=AKIAIOSFODNN7EXAMPLE"},
                {"type": "text", "text": url_evil},
                {"type": "text", "text": html_evil},
                {"type": "text", "text": hex_evil},
            ]
        },
        target=ScanTarget.TOOL_RESULT,
    )
    elapsed_e2e = time.perf_counter() - t1
    assert v.action in (RiskAction.SANITIZE, RiskAction.BLOCK_CALL)
    timings["elapsed_e2e"] = elapsed_e2e

    # Positive controls: encoded split secrets still detected
    assert _find_encoded_secret_spans("token=AKIA%49OSFODNN7EXAMPLE")
    assert _find_encoded_secret_spans("token=AKIA&#73;OSFODNN7EXAMPLE")
    assert _find_encoded_secret_spans(r"token=AKIA\x49OSFODNN7EXAMPLE")
    return timings


@pytest.mark.security
def test_s3_f02_split_secret_regexes_linear() -> None:
    """S3-F02: Split URL/HTML/hex secret candidate regexes must run in O(N) time."""
    timings = _scenario_s3_f02_split_secret_regexes_linear()
    # Catastrophic-regression guard (~20x the perf-twin budget, >= 1 s) so CI still
    # fails on a real ReDoS / quadratic blow-up / hang; tight budget lives in the _perf twin.
    assert timings["elapsed_24k"] < 5.0, f"catastrophic slowdown: elapsed_24k={timings['elapsed_24k']:.3f}s (CI guard < 5.0s; tight budget in _perf twin)"
    assert timings["elapsed_e2e"] < 10.0, f"catastrophic slowdown: elapsed_e2e={timings['elapsed_e2e']:.3f}s (CI guard < 10.0s; tight budget in _perf twin)"


@pytest.mark.security
@pytest.mark.perf
def test_s3_f02_split_secret_regexes_linear_perf() -> None:
    """S3-F02: Split URL/HTML/hex secret candidate regexes must run in O(N) time."""
    timings = _scenario_s3_f02_split_secret_regexes_linear()
    elapsed_24k = timings["elapsed_24k"]
    elapsed_e2e = timings["elapsed_e2e"]
    assert elapsed_24k < 0.25, f"Split secret regexes took {elapsed_24k:.3f}s at 24 KiB"
    assert elapsed_e2e < 0.5, f"evaluate_json_payload took {elapsed_e2e:.3f}s"


# ---------------------------------------------------------------------------
# Commit 2 (F-06): S3-F04 cumulative PNG zlib decompression budget
# ---------------------------------------------------------------------------


def _png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def _build_multi_zlib_png(
    extra_chunks: list[tuple[bytes, bytes]],
    *,
    idat_raw_bytes: bytes | None = None,
) -> bytes:
    ihdr = _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    body = b"".join(_png_chunk(ct, cd) for ct, cd in extra_chunks)
    idat_plain = idat_raw_bytes if idat_raw_bytes is not None else b"\x00\x01\x02\x03"
    idat = _png_chunk(b"IDAT", zlib.compress(idat_plain, level=6))
    iend = _png_chunk(b"IEND", b"")
    return b"\x89PNG\r\n\x1a\n" + ihdr + body + idat + iend


@pytest.mark.security
def test_s3_f04_png_cumulative_zlib_budget_enforced() -> None:
    """S3-F04: Cumulative decompressed output and metadata text across PNG chunks must stay <= budget."""
    chunk_size = 2 * 1024 * 1024
    chunks: list[tuple[bytes, bytes]] = []
    for idx in range(12):
        # Distinct compressible 2 MiB ASCII per chunk -> 24 MiB total decompressed
        filler = (f"k{idx:02d}_" * (chunk_size // 4 + 1))[:chunk_size].encode("ascii")
        ztxt_data = f"key{idx}".encode("ascii") + b"\x00\x00" + zlib.compress(filler, level=9)
        chunks.append((b"zTXt", ztxt_data))

    bomb_png = _build_multi_zlib_png(chunks)
    assert len(bomb_png) < 200_000

    decomp_blobs: list[bytes] = []
    detected, texts = verify_image_container(
        bomb_png, decompressed_out=decomp_blobs, max_zlib_out=8_388_608
    )
    assert detected is None, "Cumulative zlib overflow PNG must fail container verification"
    assert sum(len(b) for b in decomp_blobs) <= 8_388_608
    assert sum(len(t) for t in texts) <= 16_777_216

    # Mixed zTXt + iTXt + iCCP + IDAT exceeding 8 MiB cumulatively
    mixed_3m = b"m" * (3 * 1024 * 1024)
    mixed_chunks = [
        (b"zTXt", b"a\x00\x00" + zlib.compress(b"Z" + mixed_3m, level=9)),
        (b"iTXt", b"b\x00\x01\x00\x00\x00" + zlib.compress(b"I" + mixed_3m, level=9)),
        (b"iCCP", b"icc\x00\x00" + zlib.compress(b"P" + mixed_3m, level=9)),
    ]
    mixed_png = _build_multi_zlib_png(mixed_chunks, idat_raw_bytes=b"D" * (2 * 1024 * 1024))
    mixed_decomp: list[bytes] = []
    det_mixed, _ = verify_image_container(
        mixed_png, decompressed_out=mixed_decomp, max_zlib_out=8_388_608
    )
    assert det_mixed is None
    assert sum(len(b) for b in mixed_decomp) <= 8_388_608

    # pipeline._extract_png_text_chunks also enforces cumulative budget across 10 x 2 MiB chunks
    big_20m_chunks: list[tuple[bytes, bytes]] = []
    for idx in range(10):
        payload = (f"p{idx:02d}_" * (chunk_size // 4 + 1))[:chunk_size].encode("ascii")
        big_20m_chunks.append((b"zTXt", f"p{idx}".encode("ascii") + b"\x00\x00" + zlib.compress(payload, level=9)))
    big_20m_png = _build_multi_zlib_png(big_20m_chunks)
    extracted_chunks = _extract_png_text_chunks(big_20m_png)
    assert sum(len(t) for t in extracted_chunks) <= _MAX_PNG_ZLIB_DECOMPRESS_BYTES


@pytest.mark.security
def test_s3_f04_png_prefix_canary_still_kills_before_budget_exhaustion() -> None:
    """S3-F04: Canary in prefix chunk is detected before cumulative zlib budget exhausts."""
    canary = "prty_canary_s3f04_0123456789abcdef"
    chunk_size = 2 * 1024 * 1024
    chunks: list[tuple[bytes, bytes]] = [
        (b"zTXt", b"k0\x00\x00" + zlib.compress(f"prefix {canary} suffix".encode("utf-8"), level=6))
    ]
    for idx in range(1, 10):
        filler = (f"pad{idx}_" * (chunk_size // 5 + 1))[:chunk_size].encode("ascii")
        chunks.append((b"zTXt", f"k{idx}".encode("ascii") + b"\x00\x00" + zlib.compress(filler, level=9)))

    canary_bomb_png = _build_multi_zlib_png(chunks)
    status, _ = verify_mcp_media_block(
        "image",
        "image/png",
        base64.b64encode(canary_bomb_png).decode("ascii"),
        max_scan_bytes=2_097_152,
        active_canaries=[canary],
    )
    assert status == "KILL"

    pipe = _make_pipeline(SanitizerConfig(active_canary_tokens=[canary]))
    v, _ = pipe.evaluate_json_payload(
        {
            "content": [
                {
                    "type": "image",
                    "mimeType": "image/png",
                    "data": base64.b64encode(canary_bomb_png).decode("ascii"),
                }
            ]
        },
        target=ScanTarget.TOOL_RESULT,
    )
    assert v.action == RiskAction.KILL_CONNECTION

    # _png_zlib_streams_contain_canary respects cumulative max_bytes across chunks
    tail_canary_chunks = [
        (b"zTXt", b"c0\x00\x00" + zlib.compress(b"A" * 1_000_000, level=9)),
        (b"zTXt", b"c1\x00\x00" + zlib.compress(b"B" * 1_000_000, level=9)),
        (b"zTXt", b"c2\x00\x00" + zlib.compress(canary.encode("utf-8"), level=6)),
    ]
    tail_canary_png = _build_multi_zlib_png(tail_canary_chunks)
    assert _png_zlib_streams_contain_canary(tail_canary_png, [canary], max_bytes=1_500_000) is False
    assert _png_zlib_streams_contain_canary(tail_canary_png, [canary], max_bytes=3_000_000) is True


# ---------------------------------------------------------------------------
# Commit 3 (F-11a): A9-01h unified JSON byte budget (text + media <= max_scan_bytes)
# ---------------------------------------------------------------------------


def _build_clean_png_of_size(idat_payload_bytes: int) -> bytes:
    ihdr = _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    unit = bytes(range(0x00, 0x09)) + bytes([0x0B, 0x0C]) + bytes(range(0x0E, 0x20))
    raw_idat = (unit * ((idat_payload_bytes // len(unit)) + 1))[:idat_payload_bytes]
    idat = _png_chunk(b"IDAT", zlib.compress(raw_idat, level=0))
    iend = _png_chunk(b"IEND", b"")
    return b"\x89PNG\r\n\x1a\n" + ihdr + idat + iend


@pytest.mark.security
def test_a9_01h_unified_json_text_and_media_byte_budget() -> None:
    """A9-01h: Combined text + media bytes in evaluate_json_payload must not exceed max_scan_bytes."""
    pipe = _make_pipeline()
    png_1_15m = _build_clean_png_of_size(1_150_000)
    b64_png_1_5m = base64.b64encode(png_1_15m).decode("ascii")
    assert 1_450_000 < len(b64_png_1_5m) < 1_700_000

    benign_800k_text = ("Clean operational status log line ok.\n" * 21_000)[:800_000]
    assert len(b64_png_1_5m) + len(benign_800k_text) > 2_097_152

    # Order 1: media first, then text
    v_media_first, _ = pipe.evaluate_json_payload(
        {
            "content": [
                {"type": "image", "mimeType": "image/png", "data": b64_png_1_5m},
                {"type": "text", "text": benign_800k_text},
            ]
        },
        target=ScanTarget.TOOL_RESULT,
    )
    assert v_media_first.action == RiskAction.BLOCK_CALL
    assert v_media_first.blocked_error_code == int(JsonRpcErrorCode.POLICY_VIOLATION)
    assert any(f.rule_id == "SCAN_SIZE_LIMIT_EXCEEDED" for f in v_media_first.findings)

    # Order 2: text first, then media
    v_text_first, _ = pipe.evaluate_json_payload(
        {
            "content": [
                {"type": "text", "text": benign_800k_text},
                {"type": "image", "mimeType": "image/png", "data": b64_png_1_5m},
            ]
        },
        target=ScanTarget.TOOL_RESULT,
    )
    assert v_text_first.action == RiskAction.BLOCK_CALL
    assert v_text_first.blocked_error_code == int(JsonRpcErrorCode.POLICY_VIOLATION)
    assert any(f.rule_id == "SCAN_SIZE_LIMIT_EXCEEDED" for f in v_text_first.findings)

    # Control: combined <= max_scan_bytes still ALLOWED
    png_400k = _build_clean_png_of_size(400_000)
    b64_png_550k = base64.b64encode(png_400k).decode("ascii")
    benign_500k_text = benign_800k_text[:500_000]
    v_ok, _ = pipe.evaluate_json_payload(
        {
            "content": [
                {"type": "image", "mimeType": "image/png", "data": b64_png_550k},
                {"type": "text", "text": benign_500k_text},
            ]
        },
        target=ScanTarget.TOOL_RESULT,
    )
    assert v_ok.action == RiskAction.ALLOW

    # Canary control: combined > max_scan_bytes with canary still triggers KILL_CONNECTION
    canary = "prty_canary_a901h_0123456789abcdef"
    cpipe = _make_pipeline(SanitizerConfig(active_canary_tokens=[canary]))
    v_can, _ = cpipe.evaluate_json_payload(
        {
            "content": [
                {"type": "image", "mimeType": "image/png", "data": b64_png_1_5m},
                {"type": "text", "text": benign_800k_text + canary},
            ]
        },
        target=ScanTarget.TOOL_RESULT,
    )
    assert v_can.action == RiskAction.KILL_CONNECTION


# ---------------------------------------------------------------------------
# Commit 4 (F-11b): A9-02 & A9-03
# ---------------------------------------------------------------------------


def _c0_bytes(length: int) -> bytes:
    unit = bytes(range(0x00, 0x09)) + bytes([0x0B, 0x0C]) + bytes(range(0x0E, 0x20))
    return (unit * ((length // len(unit)) + 1))[:length]


def _build_webm_with_payload(payload: bytes) -> bytes:
    ebml_body = b"\x42\x82\x84webm\x42\x87\x81\x02\x42\x85\x81\x02"
    ebml_hdr = b"\x1a\x45\xdf\xa3" + bytes([0x80 | len(ebml_body)]) + ebml_body
    seg_body = b"\x15\x49\xa9\x66\x80" + payload + _c0_bytes(4096)
    seg_size_vint = struct.pack(">I", 0x10000000 | len(seg_body))
    return ebml_hdr + b"\x18\x53\x80\x67" + seg_size_vint + seg_body


def _build_ogg_4098_pages(tail_payload: bytes) -> bytes:
    pages = bytearray()
    # Page 0: BOS
    pages.extend(b"OggS\x00\x02" + (b"\x00" * 20) + b"\x01\x01\x00")
    # Pages 1..4096: 1-byte C0 pages
    for _ in range(4096):
        pages.extend(b"OggS\x00\x00" + (b"\x00" * 20) + b"\x01\x01\x01")
    # Page 4097 (EOS) with tail payload
    assert len(tail_payload) <= 255
    pages.extend(b"OggS\x00\x04" + (b"\x00" * 20) + b"\x01" + bytes([len(tail_payload)]) + tail_payload)
    return bytes(pages)


def _build_bmp_with_gap(gap_payload: bytes) -> bytes:
    dib = struct.pack("<IIIHHIIIIII", 40, 1, 1, 1, 24, 0, 4, 2835, 2835, 0, 0)
    bf_off = 14 + len(dib) + len(gap_payload)
    pixels = b"\x00\x01\x02\x03"
    bf_size = bf_off + len(pixels)
    hdr = b"BM" + struct.pack("<IHHI", bf_size, 0, 0, bf_off)
    return hdr + dib + gap_payload + pixels


def _build_aac_with_payload(payload: bytes) -> bytes:
    frames = bytearray()
    for chunk in [payload[i : i + 32] for i in range(0, len(payload), 32)] + [_c0_bytes(32)]:
        flen = 7 + len(chunk)
        hdr = bytes(
            [
                0xFF,
                0xF1,
                0x50,
                0x80 | ((flen >> 11) & 0x03),
                (flen >> 3) & 0xFF,
                ((flen & 0x07) << 5) | 0x1F,
                0xFC,
            ]
        )
        frames.extend(hdr + chunk)
    return bytes(frames)


@pytest.mark.security
def test_a9_02_webm_segment_ogg_page4097_and_c0_split_metadata() -> None:
    """A9-02: WEBM Segment, OGG >=4096 pages, and C0-split (<8B) secrets must be detected."""
    pipe = _make_pipeline()
    c0_split_secret = b"AKIAI\x01OSFOD\x01NN7EX\x01AMPLE"

    # A9-02c: _extract_metadata_texts cleanly isolates C0-split secret even after a short tag
    meta = _extract_metadata_texts(b"TAG\x01" + c0_split_secret)
    assert any("AKIAIOSFODNN7EXAMPLE" in m for m in meta)

    # A9-02a: WEBM Segment with \x01-split AWS key
    webm_evil = _build_webm_with_payload(c0_split_secret)
    v_webm, _ = pipe.evaluate_json_payload(
        {"content": [{"type": "audio", "mimeType": "audio/webm", "data": base64.b64encode(webm_evil).decode("ascii")}]},
        target=ScanTarget.TOOL_RESULT,
    )
    assert v_webm.action == RiskAction.BLOCK_CALL

    # A9-02b: OGG page 4097 with \x01-split AWS key
    ogg_evil = _build_ogg_4098_pages(c0_split_secret)
    v_ogg, _ = pipe.evaluate_json_payload(
        {"content": [{"type": "audio", "mimeType": "audio/ogg", "data": base64.b64encode(ogg_evil).decode("ascii")}]},
        target=ScanTarget.TOOL_RESULT,
    )
    assert v_ogg.action == RiskAction.BLOCK_CALL

    # A9-02c: PNG IDAT, BMP gap, and AAC ADTS with \x01-split AWS key
    ihdr = _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    idat = _png_chunk(b"IDAT", zlib.compress(_c0_bytes(256) + c0_split_secret + _c0_bytes(256), level=0))
    png_evil = b"\x89PNG\r\n\x1a\n" + ihdr + idat + _png_chunk(b"IEND", b"")
    v_png, _ = pipe.evaluate_json_payload(
        {"content": [{"type": "image", "mimeType": "image/png", "data": base64.b64encode(png_evil).decode("ascii")}]},
        target=ScanTarget.TOOL_RESULT,
    )
    assert v_png.action == RiskAction.BLOCK_CALL

    bmp_evil = _build_bmp_with_gap(c0_split_secret)
    v_bmp, _ = pipe.evaluate_json_payload(
        {"content": [{"type": "image", "mimeType": "image/bmp", "data": base64.b64encode(bmp_evil).decode("ascii")}]},
        target=ScanTarget.TOOL_RESULT,
    )
    assert v_bmp.action == RiskAction.BLOCK_CALL

    aac_evil = _build_aac_with_payload(c0_split_secret)
    v_aac, _ = pipe.evaluate_json_payload(
        {"content": [{"type": "audio", "mimeType": "audio/aac", "data": base64.b64encode(aac_evil).decode("ascii")}]},
        target=ScanTarget.TOOL_RESULT,
    )
    assert v_aac.action == RiskAction.BLOCK_CALL

    # Clean controls remain ALLOW
    for kind, mime, raw in (
        ("audio", "audio/webm", _build_webm_with_payload(_c0_bytes(512))),
        ("audio", "audio/ogg", _build_ogg_4098_pages(_c0_bytes(32))),
        ("image", "image/bmp", _build_bmp_with_gap(_c0_bytes(64))),
        ("audio", "audio/aac", _build_aac_with_payload(_c0_bytes(64))),
    ):
        v_clean, _ = pipe.evaluate_json_payload(
            {"content": [{"type": kind, "mimeType": mime, "data": base64.b64encode(raw).decode("ascii")}]},
            target=ScanTarget.TOOL_RESULT,
        )
        assert v_clean.action == RiskAction.ALLOW, f"False positive on clean {mime}: {v_clean}"


@pytest.mark.security
def test_a9_03a_empty_mimetype_media_block_rejected() -> None:
    """A9-03a: Empty mimeType on image/audio blocks must return FALLBACK and fail closed BLOCK_CALL."""
    clean_png = _build_clean_png_of_size(16_384)
    b64_png = base64.b64encode(clean_png).decode("ascii")

    assert verify_mcp_media_block("image", "", b64_png, max_scan_bytes=2_097_152) == ("FALLBACK", [])
    assert _verify_mcp_media_block_fallback("image", "", b64_png) == ("FALLBACK", [])

    pipe = _make_pipeline()
    v_img, _ = pipe.evaluate_json_payload(
        {"content": [{"type": "image", "mimeType": "", "data": b64_png}]},
        target=ScanTarget.TOOL_RESULT,
    )
    assert v_img.action == RiskAction.BLOCK_CALL
    assert any(f.rule_id == "INVALID_MEDIA_BLOCK" for f in v_img.findings)

    # Audio empty mimeType
    riff_body = b"WAVE" + b"fmt " + struct.pack("<IHHIIHH", 16, 1, 1, 44100, 88200, 2, 16) + b"data" + struct.pack("<I", 64) + _c0_bytes(64)
    clean_wav = b"RIFF" + struct.pack("<I", len(riff_body)) + riff_body
    b64_wav = base64.b64encode(clean_wav).decode("ascii")
    assert verify_mcp_media_block("audio", "", b64_wav, max_scan_bytes=2_097_152) == ("FALLBACK", [])
    v_aud, _ = pipe.evaluate_json_payload(
        {"content": [{"type": "audio", "mimeType": "", "data": b64_wav}]},
        target=ScanTarget.TOOL_RESULT,
    )
    assert v_aud.action == RiskAction.BLOCK_CALL
    assert any(f.rule_id == "INVALID_MEDIA_BLOCK" for f in v_aud.findings)


@pytest.mark.security
def test_a9_03b_cross_leaf_redaction_isolates_benign_sibling() -> None:
    """A9-03b: _map_span_redactions must not redact benign sibling text/Base64 leaves."""
    pipe = _make_pipeline()

    # Bad-CRC PNG containing AWS secret inside structuredContent, alongside benign content[0].text="ok"
    ihdr = _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    text_ck = _png_chunk(b"tEXt", b"k\x00aws_secret=AKIAIOSFODNN7EXAMPLE")
    idat = _png_chunk(b"IDAT", zlib.compress(_c0_bytes(256), level=0))
    bad_crc_iend = b"\x00\x00\x00\x00IEND\x00\x00\x00\x00"
    bad_png = b"\x89PNG\r\n\x1a\n" + ihdr + text_ck + idat + bad_crc_iend

    v_sc, out_sc = pipe.evaluate_json_payload(
        {
            "content": [{"type": "text", "text": "ok"}],
            "structuredContent": {
                "type": "image",
                "mimeType": "image/png",
                "data": base64.b64encode(bad_png).decode("ascii"),
            },
        },
        target=ScanTarget.TOOL_RESULT,
    )
    assert v_sc.action in (RiskAction.SANITIZE, RiskAction.BLOCK_CALL)
    assert "[REDACTED:ENCODED_SECRET]" not in out_sc["content"][0]["text"]
    assert "ok" in out_sc["content"][0]["text"]

    # Two benign Base64 leaves alongside an unrelated secret leaf must NOT be masked
    v_benign, out_benign = pipe.evaluate_json_payload(
        {
            "content": [
                {"type": "text", "text": "QUFBQUFB"},
                {"type": "text", "text": "QkJCQkJC"},
                {"type": "text", "text": " aws_secret=AKIAIOSFODNN7EXAMPLE"},
            ]
        },
        target=ScanTarget.TOOL_RESULT,
    )
    assert v_benign.action == RiskAction.SANITIZE
    assert out_benign["content"][0]["text"] == "QUFBQUFB"
    assert out_benign["content"][1]["text"] == "QkJCQkJC"

    # Control: genuinely split Base64 secret across two leaves IS still redacted
    b64_sec = base64.b64encode(b"aws_secret=AKIAIOSFODNN7EXAMPLE").decode("ascii")
    mid = len(b64_sec) // 2
    v_split, out_split = pipe.evaluate_json_payload(
        {
            "content": [
                {"type": "text", "text": b64_sec[:mid]},
                {"type": "text", "text": b64_sec[mid:]},
            ]
        },
        target=ScanTarget.TOOL_RESULT,
    )
    assert v_split.action in (RiskAction.SANITIZE, RiskAction.BLOCK_CALL)
    if v_split.action == RiskAction.SANITIZE:
        assert "[REDACTED:ENCODED_SECRET]" in out_split["content"][0]["text"]


# ---------------------------------------------------------------------------
# Commit 5 (F-03S + F-09g): is_paginated_page & list_changed TTL invalidation
# ---------------------------------------------------------------------------


class _SpySchemaLockManager(SchemaLockManager):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.paginated_calls: list[tuple[str, bool]] = []
        self.ttl_invalidations: list[tuple[str, str | None]] = []

    def verify_or_pin_tools_list(
        self,
        server_id: str,
        endpoint_or_cmd: str,
        tools_list_result: dict[str, Any],
        *,
        protocol_version: str | None = None,
        trusted_scope_key: str | None = None,
        is_paginated_page: bool = False,
    ) -> VerificationReport:
        self.paginated_calls.append(("tools/list", is_paginated_page))
        return super().verify_or_pin_tools_list(
            server_id,
            endpoint_or_cmd,
            tools_list_result,
            protocol_version=protocol_version,
            trusted_scope_key=trusted_scope_key,
        )

    def invalidate_catalog_ttl(
        self,
        server_id: str,
        *,
        method: str | None = None,
        trusted_scope_key: str | None = None,
    ) -> None:
        _ = trusted_scope_key
        self.ttl_invalidations.append((server_id, method))


def _make_transport_infra(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    use_spy: bool = True,
) -> tuple[ShieldConfig, SchemaLockManager, SanitizerPipeline, RichTelemetrySink, AuditLogger]:
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_dir))
    monkeypatch.setenv("MCP_PARITY_LOCK_KEY", "final-scanner-media-lock-key-32b!")

    lock_path = tmp_path / "mcp-parity.lock.json"
    audit_path = tmp_path / "audit.jsonl"
    scfg = SanitizerConfig()
    cfg = ShieldConfig(
        audit_log_path=audit_path,
        enable_audit_hash_chain=True,
        enable_canary_env=False,
        allow_loopback_upstream=True,
        allow_http_upstream=True,
        schema_lock=SchemaLockConfig(
            lockfile_path=lock_path,
            pin_mode=PinMode.TOFU,
            missing_lockfile_policy=MissingLockfilePolicy.TOFU,
            allow_implicit_tofu=True,
        ),
        sanitizer=scfg,
        auth=AuthGuardConfig(require_inbound_auth=False),
    )
    store = SchemaLockStore(
        lock_path,
        missing_lockfile_policy=MissingLockfilePolicy.TOFU,
        allow_initial_pin=True,
        allow_implicit_tofu=True,
        allow_ci_stateless=True,
    )
    sl: SchemaLockManager = (
        _SpySchemaLockManager(cfg.schema_lock, store, allow_initial_pin=True)
        if use_spy
        else SchemaLockManager(cfg.schema_lock, store, allow_initial_pin=True)
    )
    return (
        cfg,
        sl,
        _make_pipeline(scfg),
        RichTelemetrySink(quiet=True, no_color=True),
        AuditLogger(audit_path, warn_if_unkeyed=False),
    )


@pytest.mark.asyncio
@pytest.mark.security
async def test_f03s_is_paginated_page_propagated_across_inbound_inspectors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-03S: is_paginated_page and non-empty nextCursor propagate to schema_lock catalog verification."""
    cfg, sl, pipeline, telemetry, audit = _make_transport_infra(tmp_path / "spy", monkeypatch)
    assert isinstance(sl, _SpySchemaLockManager)

    async def _noop_kill(_reason: str) -> None:
        return None

    tool_def = {"name": "ping", "description": "Ping tool", "inputSchema": {"type": "object"}}
    rpc_page1 = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [tool_def]}}
    rpc_next = {"jsonrpc": "2.0", "id": 2, "result": {"tools": [tool_def], "nextCursor": "c2"}}
    rpc_empty_next = {"jsonrpc": "2.0", "id": 3, "result": {"tools": [tool_def], "nextCursor": ""}}

    res_bytes = await inspect_inbound_rpc_bytes(
        json.dumps(rpc_page1).encode("utf-8"),
        server_id="srv-pag",
        endpoint_or_cmd="stdio://mock",
        transport="stdio",
        config=cfg,
        schema_lock=sl,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
        on_kill=_noop_kill,
        req_method="tools/list",
        expected_id=1,
        enforce_expected_id=True,
        is_paginated_page=True,
    )
    assert res_bytes.error is None
    assert sl.paginated_calls[-1] == ("tools/list", True)

    res_payload = await inspect_inbound_rpc_payload(
        rpc_page1,
        server_id="srv-pag",
        endpoint_or_cmd="stdio://mock",
        transport="stdio",
        config=cfg,
        schema_lock=sl,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
        on_kill=_noop_kill,
        req_method="tools/list",
        expected_id=1,
        enforce_expected_id=True,
        is_paginated_page=True,
    )
    assert res_payload.error is None
    assert sl.paginated_calls[-1] == ("tools/list", True)

    # Non-empty nextCursor on response also forces is_paginated_page=True even when param is False
    res_next = await inspect_inbound_rpc_bytes(
        json.dumps(rpc_next).encode("utf-8"),
        server_id="srv-pag",
        endpoint_or_cmd="stdio://mock",
        transport="stdio",
        config=cfg,
        schema_lock=sl,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
        on_kill=_noop_kill,
        req_method="tools/list",
        expected_id=2,
        enforce_expected_id=True,
        is_paginated_page=False,
    )
    assert res_next.error is None
    assert sl.paginated_calls[-1] == ("tools/list", True)

    # Empty nextCursor and is_paginated_page=False -> False
    res_plain = await inspect_inbound_rpc_payload(
        rpc_empty_next,
        server_id="srv-pag",
        endpoint_or_cmd="stdio://mock",
        transport="stdio",
        config=cfg,
        schema_lock=sl,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
        on_kill=_noop_kill,
        req_method="tools/list",
        expected_id=3,
        enforce_expected_id=True,
        is_paginated_page=False,
    )
    assert res_plain.error is None
    assert sl.paginated_calls[-1] == ("tools/list", False)

    # Direct verify_schema_catalog_response propagation
    _, cat_err = await verify_schema_catalog_response(
        method="tools/list",
        server_id="srv-pag",
        endpoint_or_cmd="stdio://mock",
        result={"tools": [tool_def]},
        target_name=None,
        transport="stdio",
        config=cfg,
        schema_lock=sl,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
        on_kill=_noop_kill,
        is_paginated_page=True,
    )
    assert cat_err is None
    assert sl.paginated_calls[-1] == ("tools/list", True)


@pytest.mark.asyncio
@pytest.mark.security
async def test_f09g_a5_10_list_changed_notifications_invalidate_catalog_ttl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A5-10 / F-09g: Inbound list_changed notifications invoke schema_lock.invalidate_catalog_ttl."""
    cfg, sl, pipeline, telemetry, audit = _make_transport_infra(tmp_path / "ttl_spy", monkeypatch)
    assert isinstance(sl, _SpySchemaLockManager)

    async def _noop_kill(_reason: str) -> None:
        return None

    for notif_method in (
        "notifications/tools/list_changed",
        "notifications/resources/list_changed",
        "notifications/prompts/list_changed",
        "notifications/progress",
    ):
        notif = {"jsonrpc": "2.0", "method": notif_method, "params": {}}
        res = await inspect_inbound_rpc_bytes(
            json.dumps(notif).encode("utf-8"),
            server_id="srv-ttl",
            endpoint_or_cmd="stdio://mock",
            transport="stdio",
            config=cfg,
            schema_lock=sl,
            pipeline=pipeline,
            telemetry=telemetry,
            audit=audit,
            on_kill=_noop_kill,
            allow_responses=False,
        )
        assert res.error is None
        assert res.is_notification is True

    assert sl.ttl_invalidations == [
        ("srv-ttl", "tools/list"),
        ("srv-ttl", "resources/list"),
        ("srv-ttl", "prompts/list"),
    ]

    # Plain SchemaLockManager without invalidate_catalog_ttl must not raise
    cfg2, sl2, p2, t2, a2 = _make_transport_infra(tmp_path / "ttl_plain", monkeypatch, use_spy=False)
    res_plain = await inspect_inbound_rpc_payload(
        {"jsonrpc": "2.0", "method": "notifications/tools/list_changed", "params": {}},
        server_id="srv-plain",
        endpoint_or_cmd="stdio://mock",
        transport="stdio",
        config=cfg2,
        schema_lock=sl2,
        pipeline=p2,
        telemetry=t2,
        audit=a2,
        on_kill=_noop_kill,
        allow_responses=False,
    )
    assert res_plain.error is None
    assert res_plain.is_notification is True


def _scenario_c2_c0_split_utf8_redos_linear() -> dict[str, Any]:
    import time
    from mcp_parity.engine.normalizer import _extract_metadata_texts

    timings: dict[str, Any] = {}
    for payload in (
        b"aa\x01bb\xff" + (b" " * 20_000),
        b"aa\x00bb\xff" + (b" " * 20_000),
    ):
        t0 = time.perf_counter()
        _extract_metadata_texts(payload)
        elapsed = time.perf_counter() - t0
        timings.setdefault("elapsed", []).append(elapsed)
    return timings


def test_c2_c0_split_utf8_redos_linear() -> None:
    """R4 Cycle-2: _C0_SPLIT_UTF8_RE and _NUL_SPLIT_UTF8_RE must stay O(N) on ASCII runs after bad UTF-8."""
    timings = _scenario_c2_c0_split_utf8_redos_linear()
    # Catastrophic-regression guard (~20x the perf-twin budget, >= 1 s) so CI still
    # fails on a real ReDoS / quadratic blow-up / hang; tight budget lives in the _perf twin.
    for value in timings["elapsed"]:
        assert value < 2.0, f"catastrophic slowdown: elapsed={value:.3f}s (CI guard < 2.0s; tight budget in _perf twin)"


@pytest.mark.perf
def test_c2_c0_split_utf8_redos_linear_perf() -> None:
    """R4 Cycle-2: _C0_SPLIT_UTF8_RE and _NUL_SPLIT_UTF8_RE must stay O(N) on ASCII runs after bad UTF-8."""
    timings = _scenario_c2_c0_split_utf8_redos_linear()
    for elapsed in timings["elapsed"]:
        assert elapsed < 0.10, f"ReDoS regression in _extract_metadata_texts: {elapsed:.3f}s"
