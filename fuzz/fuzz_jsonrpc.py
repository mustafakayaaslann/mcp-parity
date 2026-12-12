#!/usr/bin/env python3
"""Atheris fuzz target: strict JSON-RPC 2.0 parsing, SSE framing and JCS canonicalization.

Same surface as tests/test_fuzz_jsonrpc.py, driven by coverage-guided libFuzzer
instead of Hypothesis. Pure in-memory: no network, no file I/O.

Run locally (Linux, Python 3.12/3.13):
    python fuzz/fuzz_jsonrpc.py -max_total_time=60
"""

from __future__ import annotations

import json
import sys

import atheris

with atheris.instrument_imports():
    from mcp_parity.errors import ShieldError
    from mcp_parity.protocol.jsonrpc import (
        JsonRpcNotification,
        JsonRpcRequest,
        JsonRpcResponse,
        extract_raw_json_object,
        parse_json_strict,
        parse_jsonrpc_payload,
    )
    from mcp_parity.schema_lock.canonical import canonicalize_jcs
    from mcp_parity.transport.sse_parser import SseFrameAssembler

_ENVELOPE_TYPES = (JsonRpcRequest, JsonRpcNotification, JsonRpcResponse)
_JSON_TYPES = (dict, list, str, int, float, bool, type(None))


def _to_wire(item: object) -> dict:
    if isinstance(item, JsonRpcResponse):
        return item.to_wire_dict()
    assert isinstance(item, (JsonRpcRequest, JsonRpcNotification))
    return item.model_dump(exclude_none=True)


def _check_jsonrpc(data: bytes) -> None:
    try:
        parsed = parse_json_strict(data)
    except ShieldError:
        parsed = None
    else:
        assert isinstance(parsed, _JSON_TYPES)
        try:
            canonicalize_jcs(parsed)
        except ValueError:
            # JCS rejects non-finite floats; overflowing literals such as 1e400
            # decode to inf, and callers treat this ValueError fail-closed.
            pass

    try:
        obj = extract_raw_json_object(data)
    except ShieldError:
        pass
    else:
        assert isinstance(obj, dict)

    try:
        env = parse_jsonrpc_payload(data)
    except ShieldError:
        return
    items = env if isinstance(env, list) else [env]
    assert items, "batch must not be empty"
    assert all(isinstance(item, _ENVELOPE_TYPES) for item in items)

    # Re-serialization must reach a fixed point: wire -> parse -> wire is stable.
    # (The first pass may legitimately drop null-valued optional members.)
    wire = [_to_wire(item) for item in items]
    try:
        raw = json.dumps(wire if isinstance(env, list) else wire[0], allow_nan=False)
    except ValueError:
        return  # contains inf from an overflowing number literal; not re-encodable
    reparsed = parse_jsonrpc_payload(raw.encode("utf-8"))
    re_items = reparsed if isinstance(reparsed, list) else [reparsed]
    assert [_to_wire(item) for item in re_items] == wire, "JSON-RPC wire form is not stable"


def _check_sse(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    assembler = SseFrameAssembler(max_buffer_bytes=16_384)
    try:
        while fdp.remaining_bytes():
            chunk = fdp.ConsumeBytes(fdp.ConsumeIntInRange(1, 64))
            for event in assembler.feed_chunk(chunk):
                assert isinstance(event.data, str)
        assembler.finalize()
    except ShieldError:
        pass  # buffer limit / malformed framing fails closed


def TestOneInput(data: bytes) -> None:
    _check_jsonrpc(data)
    _check_sse(data)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
