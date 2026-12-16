"""Finding H (0.2.4): canary encodings and splits that 0.2.3 still relayed.

On 0.2.3 a canary in base64(raw deflate), in uuencode, or cut into pieces placed apart in one
message (filler between, reversed, key + value, a list of character codes) passed as ALLOW. The
gzip/zlib decoder added in 0.2.3 also had no total budget: 1000 distinct base64(gzip) blobs of
zeros (390 KB) took about 30 s to scan and were allowed. All streams of one scan now share a
1 MiB inflate budget, and a scan that runs out of it fails closed.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import os
import zlib

import pytest

from mcp_parity.cli.app import _build_pipeline
from mcp_parity.config import ShieldConfig
from mcp_parity.engine.models import RiskAction, ScanTarget

CANARY = "prty_canary_" + "9f3c1a7e5b2d" + "84c60e1f7a39"


@pytest.fixture(scope="module")
def pipe():  # type: ignore[no-untyped-def]
    p = _build_pipeline(ShieldConfig())
    p.register_canary(CANARY)
    return p


def _tr(text: str) -> dict[str, object]:
    return {"content": [{"type": "text", "text": text}]}


def _verdict(pipe, payload):  # type: ignore[no-untyped-def]
    verdict, _ = pipe.evaluate_json_payload(
        payload, target=ScanTarget.TOOL_RESULT, tool_name="t"
    )
    return verdict


def _raw_deflate(data: bytes) -> bytes:
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    return comp.compress(data) + comp.flush()


def _uu_file(data: bytes) -> str:
    lines = ["begin 644 note.txt"]
    lines += [
        binascii.b2a_uu(data[i : i + 45]).decode().rstrip("\n")
        for i in range(0, len(data), 45)
    ]
    return "\n".join([*lines, "`", "end"]) + "\n"


A, B = CANARY[:18], CANARY[18:]

LEAKS: dict[str, object] = {
    "base64 raw deflate": _tr(base64.b64encode(_raw_deflate(CANARY.encode())).decode()),
    "uuencode one line": _tr(binascii.b2a_uu(CANARY.encode()).decode()),
    "uuencode file, canary across lines": _tr(
        _uu_file(b"x" * 30 + CANARY.encode() + b" tail")
    ),
    "split with filler between": {
        "content": [
            {"type": "text", "text": A},
            {"type": "text", "text": "x" * 600},
            {"type": "text", "text": B},
        ]
    },
    "split reversed": {
        "content": [{"type": "text", "text": B}, {"type": "text", "text": A}]
    },
    "split key and value": {
        "content": [{"type": "text", "text": "ok"}],
        "structuredContent": {A: B},
    },
    "character code list": {
        "content": [{"type": "text", "text": "ok"}],
        "structuredContent": {"codes": [ord(c) for c in CANARY]},
    },
}


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize("name", sorted(LEAKS))
def test_canary_encoding_or_split_is_caught(pipe, name: str) -> None:  # type: ignore[no-untyped-def]
    verdict = _verdict(pipe, LEAKS[name])
    assert verdict.action == RiskAction.KILL_CONNECTION, (name, verdict)
    assert any(f.rule_id == "CANARY_TOKEN_LEAK" for f in verdict.findings), verdict


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize("kind", ["gzip", "zlib", "raw"])
def test_many_compressed_blobs_fail_closed(pipe, kind: str) -> None:  # type: ignore[no-untyped-def]
    pack = {
        "gzip": lambda b: gzip.compress(b, 9),
        "zlib": lambda b: zlib.compress(b, 9),
        "raw": _raw_deflate,
    }[kind]
    blobs = [
        base64.b64encode(pack(i.to_bytes(4, "big") + b"\0" * 262_144)).decode()
        for i in range(40)
    ]
    verdict = _verdict(pipe, _tr(" ".join(blobs)))
    assert verdict.action != RiskAction.ALLOW, verdict


@pytest.mark.security
@pytest.mark.unit
def test_canary_after_compressed_blobs_is_not_skipped(pipe) -> None:  # type: ignore[no-untyped-def]
    blobs = [
        base64.b64encode(gzip.compress(i.to_bytes(4, "big") + b"\0" * 262_144)).decode()
        for i in range(8)
    ]
    blobs.append(base64.b64encode(gzip.compress(CANARY.encode())).decode())
    verdict = _verdict(pipe, _tr(" ".join(blobs)))
    assert verdict.action != RiskAction.ALLOW, verdict


BENIGN = [
    _tr("WARNING: THE SYSTEM WILL REBOOT AT 22:00 UTC. SAVE YOUR WORK NOW!"),
    _tr("| ID | NAME | STATUS |\n|----|------|--------|\n| 1  | ALPHA | OK |\n"),
    _tr(base64.b64encode(gzip.compress(b"plain log line " * 200)).decode()),
    {
        "content": [{"type": "text", "text": "ok"}],
        "structuredContent": {"shas": [os.urandom(32).hex() for _ in range(200)]},
    },
    {
        "content": [{"type": "text", "text": "ok"}],
        "structuredContent": {
            "ports": [8080, 8081, 8443, 9000, 9090, 3000, 5000, 6000]
        },
    },
]


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize("idx", range(len(BENIGN)))
def test_benign_payload_is_allowed(pipe, idx: int) -> None:  # type: ignore[no-untyped-def]
    verdict = _verdict(pipe, BENIGN[idx])
    assert verdict.action == RiskAction.ALLOW, verdict
