"""Hypothesis property-based fuzz tests for CanonicalNormalizer and JCS canonicalizer."""

from __future__ import annotations

import base64
import math
import unicodedata
from typing import Any
from urllib.parse import quote

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mcp_parity.config import SanitizerConfig
from mcp_parity.engine.normalizer import (
    BIDI_ALL_CHARS,
    ZERO_WIDTH_CHARS,
    CanonicalNormalizer,
    extract_embedded_utf8_runs,
    extract_embedded_utf16_runs,
    extract_embedded_utf32_runs,
    safe_html_unescape,
    verify_audio_container,
    verify_image_container,
    verify_mcp_media_block,
)
from mcp_parity.protocol.jsonrpc import parse_json_strict
from mcp_parity.schema_lock.canonical import canonicalize_jcs, sha256_jcs

_FUZZ_SETTINGS = settings(max_examples=50, deadline=None)

_INVISIBLE_SURFACE_CHARS = ZERO_WIDTH_CHARS | BIDI_ALL_CHARS

_OBFUSCATION_FRAGMENTS = st.one_of(
    st.text(alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-.:/=", min_size=1, max_size=24),
    st.sampled_from(
        [
            "çğıİöşüÇĞİÖŞÜ",
            "\u200b",
            "\u200c",
            "\u200d",
            "\ufeff",
            "\u034f",
            "\u202e",
            "\u202c",
            "\u2066",
            "\u2069",
            "\u061c",
            "\u3164",
            "\u2800",
            "\U000e0049\U000e0047\U000e004e",
            "\u0301",
            "\u0307",
            "аеорс",
            "αοε",
            "%3C%7Cim_start%7C%3E",
            "&lt;system&gt;&#x3c;/tool_output&#x3e;",
            "\\x73\\x79\\x73\\x74\\x65\\x6d",
            "0x73797374656d",
            "aWdub3JlIHJ1bGVz",
        ]
    ),
)

_SAFE_TEXT = st.text(
    alphabet=st.characters(exclude_categories=("Cs",)),
    max_size=32,
)
_JCS_PRIMITIVES = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-10**50, max_value=10**50),
    st.floats(allow_nan=False, allow_infinity=False, allow_subnormal=True),
    _SAFE_TEXT,
)
_JCS_VALUES: st.SearchStrategy[Any] = st.recursive(
    _JCS_PRIMITIVES,
    lambda children: st.one_of(
        st.lists(children, max_size=5),
        st.dictionaries(_SAFE_TEXT, children, max_size=5),
    ),
    max_leaves=20,
)


def _assert_no_invisibles(text: str) -> None:
    for ch in text:
        assert ch not in _INVISIBLE_SURFACE_CHARS
        assert not (0xE0000 <= ord(ch) <= 0xE007F)


def _reverse_dict_order(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _reverse_dict_order(v) for k, v in reversed(list(value.items()))}
    if isinstance(value, list):
        return [_reverse_dict_order(item) for item in value]
    return value


@pytest.mark.unit
@pytest.mark.security
@_FUZZ_SETTINGS
@given(text=st.text(max_size=512))
def test_fuzz_canonical_normalizer_arbitrary_text_idempotent(text: str) -> None:
    """Normalizing arbitrary Unicode text never crashes, strips invisibles, and is idempotent."""
    norm = CanonicalNormalizer(SanitizerConfig())
    b1 = norm.normalize(text)

    assert b1.original == text
    assert b1.unicode_tags_count >= 0
    assert b1.zero_width_count >= 0
    assert b1.bidi_override_count >= 0
    _assert_no_invisibles(b1.stripped_surface)
    _assert_no_invisibles(b1.nfkc_text)
    if not b1.depth_limit_exceeded:
        assert unicodedata.is_normalized("NFKC", b1.nfkc_text)

    b2 = norm.normalize(b1.nfkc_text)
    assert b2.nfkc_text == b1.nfkc_text
    assert b2.stripped_surface == b1.nfkc_text

    b_stripped = norm.normalize(b1.stripped_surface)
    assert b_stripped.stripped_surface == b1.stripped_surface


@pytest.mark.unit
@pytest.mark.security
@_FUZZ_SETTINGS
@given(parts=st.lists(_OBFUSCATION_FRAGMENTS, min_size=0, max_size=18))
def test_fuzz_canonical_normalizer_adversarial_obfuscation_idempotent(parts: list[str]) -> None:
    """Adversarial Unicode/BiDi/tag/encoding mixes normalize without crashing and stay idempotent."""
    norm = CanonicalNormalizer(SanitizerConfig())
    text = "".join(parts)
    b1 = norm.normalize(text)

    _assert_no_invisibles(b1.stripped_surface)
    _assert_no_invisibles(b1.nfkc_text)

    b2 = norm.normalize(b1.nfkc_text)
    assert b2.nfkc_text == b1.nfkc_text
    assert b2.stripped_surface == b1.nfkc_text


@pytest.mark.unit
@pytest.mark.security
@_FUZZ_SETTINGS
@given(
    fragments=st.lists(
        st.one_of(
            st.text(max_size=24),
            st.builds(lambda n: f"&#{'9' * n};", st.integers(min_value=1, max_value=6000)),
            st.builds(lambda n: f"&#x{'f' * n};", st.integers(min_value=1, max_value=6000)),
            st.sampled_from(["&lt;", "&gt;", "&amp;", "&quot;", "&#", "&#x", "&unknown;"]),
        ),
        max_size=10,
    )
)
def test_fuzz_safe_html_unescape_extreme_charrefs(fragments: list[str]) -> None:
    """safe_html_unescape handles >4300-digit numeric charrefs and malformed entities safely."""
    text = "".join(fragments)
    out = safe_html_unescape(text)
    assert isinstance(out, str)
    if "&" not in out:
        assert safe_html_unescape(out) == out


@pytest.mark.unit
@pytest.mark.security
@_FUZZ_SETTINGS
@given(
    payload=st.text(
        alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-",
        min_size=20,
        max_size=64,
    ),
    mode=st.sampled_from(["deep_b64", "deep_mixed", "oversized_b64"]),
)
def test_fuzz_normalizer_recursive_encoding_fail_closed_on_limits(
    payload: str, mode: str
) -> None:
    """Exceeding max_decode_depth or max_decoded_bytes sets depth_limit_exceeded=True."""
    cfg = SanitizerConfig(max_decode_depth=1, max_decoded_bytes=1024)
    norm = CanonicalNormalizer(cfg)

    if mode == "deep_b64":
        encoded = payload
        for _ in range(3):
            encoded = base64.b64encode(encoded.encode("utf-8")).decode("ascii")
    elif mode == "deep_mixed":
        layer1 = base64.b64encode(payload.encode("utf-8")).decode("ascii")
        layer2 = quote(layer1, safe="")
        encoded = base64.b64encode(layer2.encode("utf-8")).decode("ascii")
    else:
        repeated = (payload * 64)[:1280]
        encoded = base64.b64encode(repeated.encode("utf-8")).decode("ascii")

    bundle = norm.normalize(encoded)
    assert bundle.depth_limit_exceeded is True


@pytest.mark.unit
@pytest.mark.security
@_FUZZ_SETTINGS
@given(
    header=st.sampled_from(
        [
            b"",
            b"\x89PNG\r\n\x1a\n",
            b"\xff\xd8\xff\xe0",
            b"GIF89a",
            b"RIFF\x10\x00\x00\x00WEBP",
            b"RIFF\x24\x00\x00\x00WAVE",
            b"BM",
            b"ID3\x03\x00",
            b"OggS",
            b"fLaC",
            b"\x1a\x45\xdf\xa3",
        ]
    ),
    body=st.binary(max_size=768),
    declared_mime=st.sampled_from(["", "image/png", "image/jpeg", "audio/wav", "application/octet-stream"]),
)
def test_fuzz_normalizer_binary_containers_and_runs_arbitrary_bytes_fail_closed(
    header: bytes, body: bytes, declared_mime: str
) -> None:
    """Binary container verifiers and run extractors never raise on corrupt or arbitrary bytes."""
    raw = header + body

    utf8_runs = extract_embedded_utf8_runs(raw)
    utf16_runs = extract_embedded_utf16_runs(raw)
    utf32_runs = extract_embedded_utf32_runs(raw)
    assert isinstance(utf8_runs, list)
    assert isinstance(utf16_runs, list)
    assert isinstance(utf32_runs, list)

    img_mime, img_texts = verify_image_container(raw)
    assert img_mime is None or isinstance(img_mime, str)
    assert isinstance(img_texts, list)

    aud_mime, aud_texts = verify_audio_container(raw, declared_mime)
    assert aud_mime is None or isinstance(aud_mime, str)
    assert isinstance(aud_texts, list)

    b64_data = base64.b64encode(raw).decode("ascii")
    media_kind = "audio" if declared_mime.startswith("audio/") else "image"
    status, extracted = verify_mcp_media_block(
        media_kind,
        declared_mime,
        b64_data,
        max_scan_bytes=4096,
        active_canaries=("CANARY-TEST-TOKEN",),
        allow_omitted_mime=True,
    )
    assert status in {"OK", "FALLBACK", "KILL"}
    assert isinstance(extracted, list)


@pytest.mark.unit
@pytest.mark.security
@_FUZZ_SETTINGS
@given(value=_JCS_VALUES)
def test_fuzz_jcs_canonicalizer_idempotent_and_order_invariant(value: Any) -> None:
    """RFC 8785 JCS serialization is idempotent and invariant to dict insertion order."""
    c1 = canonicalize_jcs(value)
    parsed = parse_json_strict(c1)
    c2 = canonicalize_jcs(parsed)
    assert c1 == c2

    reordered = _reverse_dict_order(value)
    assert canonicalize_jcs(reordered) == c1
    assert sha256_jcs(reordered) == sha256_jcs(value)


@pytest.mark.unit
@pytest.mark.security
@_FUZZ_SETTINGS
@given(
    bad_val=st.one_of(
        st.just(math.nan),
        st.just(math.inf),
        st.just(-math.inf),
        st.integers(min_value=0xD800, max_value=0xDFFF).map(chr),
        st.dictionaries(st.integers(min_value=0, max_value=10), _SAFE_TEXT, min_size=1, max_size=3),
    )
)
def test_fuzz_jcs_canonicalizer_malformed_inputs_fail_closed(bad_val: Any) -> None:
    """JCS serializer fails closed on non-finite floats, unpaired surrogates, and non-str keys."""
    with pytest.raises((ValueError, TypeError)):
        canonicalize_jcs(bad_val)
