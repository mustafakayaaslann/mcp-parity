#!/usr/bin/env python3
"""Atheris fuzz target: binary image/audio container verification (MCP media blocks).

Covers the hand-written PNG/JPEG/GIF/WebP/BMP and WAV/MP3/OGG/FLAC/WebM framing
parsers behind verify_mcp_media_block. Pure in-memory: no network, no file I/O.

Run locally (Linux, Python 3.12/3.13):
    python fuzz/fuzz_media.py -max_total_time=60
"""

from __future__ import annotations

import base64
import sys

import atheris

with atheris.instrument_imports():
    from mcp_parity.engine.normalizer import (
        verify_audio_container,
        verify_image_container,
        verify_mcp_media_block,
    )

_IMAGE_MIMES = ("image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp", "")
_AUDIO_MIMES = ("audio/wav", "audio/mpeg", "audio/ogg", "audio/flac", "audio/webm", "")
# Small zlib budget keeps each execution fast while still reaching inflate paths.
_MAX_ZLIB_OUT = 262_144


def _check_container(result: tuple[str | None, list[str]]) -> None:
    mime, texts = result
    assert mime is None or isinstance(mime, str)
    assert isinstance(texts, list)
    assert all(isinstance(t, str) for t in texts)


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    is_image = fdp.ConsumeBool()
    mimes = _IMAGE_MIMES if is_image else _AUDIO_MIMES
    mime = mimes[fdp.ConsumeIntInRange(0, len(mimes) - 1)]
    raw = fdp.ConsumeBytes(fdp.remaining_bytes())

    _check_container(verify_image_container(raw, max_zlib_out=_MAX_ZLIB_OUT))
    _check_container(verify_audio_container(raw, mime, max_zlib_out=_MAX_ZLIB_OUT))

    verdict, texts = verify_mcp_media_block(
        "image" if is_image else "audio",
        mime,
        base64.b64encode(raw).decode("ascii"),
        max_scan_bytes=1_048_576,
        active_canaries=("CANARY-7f3a9c",),
        allow_omitted_mime=not mime,
    )
    assert verdict in ("KILL", "OK", "FALLBACK"), f"unexpected verdict {verdict!r}"
    assert isinstance(texts, list)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
