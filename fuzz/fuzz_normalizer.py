#!/usr/bin/env python3
"""Atheris fuzz target: Stage 1 CanonicalNormalizer and safe_html_unescape.

Same surface as tests/test_fuzz_normalizer.py, driven by coverage-guided libFuzzer
instead of Hypothesis. Pure in-memory: no network, no file I/O.

Run locally (Linux, Python 3.12/3.13):
    python fuzz/fuzz_normalizer.py -max_total_time=60
"""

from __future__ import annotations

import sys
import unicodedata

import atheris

with atheris.instrument_imports():
    from mcp_parity.config import SanitizerConfig
    from mcp_parity.engine.normalizer import (
        BIDI_ALL_CHARS,
        ZERO_WIDTH_CHARS,
        CanonicalNormalizer,
        safe_html_unescape,
    )

_INVISIBLE = ZERO_WIDTH_CHARS | BIDI_ALL_CHARS
_NORMALIZER = CanonicalNormalizer(SanitizerConfig())
# Tight limits reach the fail-closed decode-depth / decoded-bytes branches.
_TIGHT_NORMALIZER = CanonicalNormalizer(
    SanitizerConfig(max_decode_depth=1, max_decoded_bytes=1024)
)


def _assert_no_invisibles(text: str) -> None:
    for ch in text:
        assert ch not in _INVISIBLE, f"invisible char U+{ord(ch):04X} survived"
        assert not (0xE0000 <= ord(ch) <= 0xE007F), "Unicode tag char survived"


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    use_tight = fdp.ConsumeBool()
    text = fdp.ConsumeUnicodeNoSurrogates(fdp.remaining_bytes())

    norm = _TIGHT_NORMALIZER if use_tight else _NORMALIZER
    b1 = norm.normalize(text)
    assert b1.original == text
    assert b1.unicode_tags_count >= 0
    assert b1.zero_width_count >= 0
    assert b1.bidi_override_count >= 0
    _assert_no_invisibles(b1.stripped_surface)
    _assert_no_invisibles(b1.nfkc_text)
    if not b1.depth_limit_exceeded:
        assert unicodedata.is_normalized("NFKC", b1.nfkc_text)

    if not use_tight:
        # Idempotence of the canonical view, as asserted by the Hypothesis suite.
        b2 = norm.normalize(b1.nfkc_text)
        assert b2.nfkc_text == b1.nfkc_text, "normalize() is not idempotent"
        assert b2.stripped_surface == b1.nfkc_text

    out = safe_html_unescape(text)
    assert isinstance(out, str)
    if "&" not in out:
        assert safe_html_unescape(out) == out


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
