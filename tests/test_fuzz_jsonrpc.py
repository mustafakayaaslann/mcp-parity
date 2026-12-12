"""Hypothesis property-based fuzz tests for strict JSON-RPC 2.0 parsing."""

from __future__ import annotations

import json
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mcp_parity.errors import HeaderMismatchError, JsonRpcErrorCode, ShieldError
from mcp_parity.protocol.jsonrpc import (
    JsonRpcNotification,
    JsonRpcRequest,
    JsonRpcResponse,
    extract_raw_json_object,
    parse_json_strict,
    parse_jsonrpc_payload,
)

_FUZZ_SETTINGS = settings(max_examples=50, deadline=None)

_JSON_TEXT = st.text(
    alphabet=st.characters(exclude_categories=("Cs",)),
    max_size=32,
)
_JSON_PRIMITIVES = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-10**50, max_value=10**50),
    st.floats(allow_nan=False, allow_infinity=False, allow_subnormal=True),
    _JSON_TEXT,
)
_JSON_VALUES: st.SearchStrategy[Any] = st.recursive(
    _JSON_PRIMITIVES,
    lambda children: st.one_of(
        st.lists(children, max_size=5),
        st.dictionaries(_JSON_TEXT, children, max_size=5),
    ),
    max_leaves=20,
)
_JSON_CONTAINER = st.one_of(
    st.lists(_JSON_VALUES, max_size=4),
    st.dictionaries(_JSON_TEXT, _JSON_VALUES, max_size=4),
)
_RPC_ID = st.one_of(
    st.integers(min_value=-10**18, max_value=10**18),
    st.text(alphabet=st.characters(exclude_categories=("Cs",)), min_size=0, max_size=24),
)
_RPC_METHOD = st.text(
    alphabet=st.characters(exclude_categories=("Cs",)),
    min_size=1,
    max_size=32,
)


def _container_depth(value: Any) -> int:
    if isinstance(value, dict):
        if not value:
            return 1
        return 1 + max(_container_depth(v) for v in value.values())
    if isinstance(value, list):
        if not value:
            return 1
        return 1 + max(_container_depth(v) for v in value)
    return 0


def _json_scalar_or_simple() -> st.SearchStrategy[Any]:
    return st.one_of(
        st.none(),
        st.booleans(),
        st.integers(min_value=-1000, max_value=1000),
        _JSON_TEXT,
    )


def _valid_envelope_dict() -> st.SearchStrategy[dict[str, Any]]:
    req_st = st.fixed_dictionaries(
        {
            "jsonrpc": st.just("2.0"),
            "id": _RPC_ID,
            "method": _RPC_METHOD,
        },
        optional={"params": _JSON_CONTAINER},
    )
    notif_st = st.fixed_dictionaries(
        {
            "jsonrpc": st.just("2.0"),
            "method": _RPC_METHOD,
        },
        optional={"params": _JSON_CONTAINER},
    )
    resp_result_st = st.fixed_dictionaries(
        {
            "jsonrpc": st.just("2.0"),
            "id": st.one_of(st.none(), _RPC_ID),
            "result": _JSON_VALUES,
        }
    )
    resp_error_st = st.fixed_dictionaries(
        {
            "jsonrpc": st.just("2.0"),
            "id": st.one_of(st.none(), _RPC_ID),
            "error": st.fixed_dictionaries(
                {
                    "code": st.integers(min_value=-32768, max_value=32768),
                    "message": _JSON_TEXT,
                },
                optional={"data": _JSON_VALUES},
            ),
        }
    )
    return st.one_of(req_st, notif_st, resp_result_st, resp_error_st)


@pytest.mark.unit
@pytest.mark.security
@_FUZZ_SETTINGS
@given(raw_bytes=st.binary(max_size=1024))
def test_fuzz_jsonrpc_arbitrary_bytes_never_crash_and_fail_closed(raw_bytes: bytes) -> None:
    """Arbitrary bytes either parse cleanly into expected types or fail closed with ShieldError."""
    try:
        parsed = parse_json_strict(raw_bytes)
        assert isinstance(parsed, (dict, list, str, int, float, bool, type(None)))
    except ShieldError:
        pass

    try:
        obj = extract_raw_json_object(raw_bytes)
        assert isinstance(obj, dict)
    except ShieldError:
        pass

    try:
        env = parse_jsonrpc_payload(raw_bytes)
        if isinstance(env, list):
            assert len(env) >= 1
            assert all(
                isinstance(item, (JsonRpcRequest, JsonRpcNotification, JsonRpcResponse))
                for item in env
            )
        else:
            assert isinstance(env, (JsonRpcRequest, JsonRpcNotification, JsonRpcResponse))
    except ShieldError:
        pass


@pytest.mark.unit
@pytest.mark.security
@_FUZZ_SETTINGS
@given(value=_JSON_VALUES, max_depth=st.integers(min_value=1, max_value=12))
def test_fuzz_parse_json_strict_arbitrary_json_and_depth_limit(
    value: Any, max_depth: int
) -> None:
    """Valid JSON honors max_depth fail-closed and round-trips exactly within depth budget."""
    raw = json.dumps(value, ensure_ascii=False).encode("utf-8")
    depth = _container_depth(value)
    if depth > max_depth:
        with pytest.raises(ShieldError) as exc_info:
            parse_json_strict(raw, max_depth=max_depth)
        assert exc_info.value.code == JsonRpcErrorCode.PARSE_ERROR
    else:
        parsed = parse_json_strict(raw, max_depth=max_depth)
        assert parsed == value


@pytest.mark.unit
@pytest.mark.security
@_FUZZ_SETTINGS
@given(
    dup_key=_JSON_TEXT,
    val_a=_json_scalar_or_simple(),
    val_b=_json_scalar_or_simple(),
    extra_pairs=st.lists(st.tuples(_JSON_TEXT, _json_scalar_or_simple()), max_size=3),
    at_top_level=st.booleans(),
)
def test_fuzz_jsonrpc_duplicate_keys_fail_closed(
    dup_key: str,
    val_a: Any,
    val_b: Any,
    extra_pairs: list[tuple[str, Any]],
    at_top_level: bool,
) -> None:
    """Duplicate JSON keys at top-level or nested params fail closed with HeaderMismatchError."""
    items = [(dup_key, val_a), *extra_pairs, (dup_key, val_b)]
    inner = "{" + ",".join(
        f"{json.dumps(k, ensure_ascii=False)}:{json.dumps(v, ensure_ascii=False)}"
        for k, v in items
    ) + "}"
    if at_top_level:
        raw = inner.encode("utf-8")
    else:
        raw = (
            '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":' + inner + "}"
        ).encode("utf-8")

    with pytest.raises(HeaderMismatchError):
        parse_json_strict(raw)
    with pytest.raises(ShieldError):
        parse_jsonrpc_payload(raw)


@pytest.mark.unit
@pytest.mark.security
@_FUZZ_SETTINGS
@given(
    constant=st.sampled_from(["NaN", "Infinity", "-Infinity"]),
    field_name=st.sampled_from(["id", "params", "result"]),
    prefix_key=_JSON_TEXT,
)
def test_fuzz_jsonrpc_nonfinite_constants_fail_closed(
    constant: str, field_name: str, prefix_key: str
) -> None:
    """Non-finite JSON constants (NaN/Infinity/-Infinity) fail closed with PARSE_ERROR."""
    if field_name == "id":
        raw = f'{{"jsonrpc":"2.0","id":{constant},"method":"ping"}}'.encode("utf-8")
    elif field_name == "params":
        key_json = json.dumps(prefix_key, ensure_ascii=False)
        raw = (
            f'{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{{key_json}:{constant}}}}}'
        ).encode("utf-8")
    else:
        key_json = json.dumps(prefix_key, ensure_ascii=False)
        raw = f'{{"jsonrpc":"2.0","id":1,"result":{{{key_json}:{constant}}}}}'.encode("utf-8")

    with pytest.raises(ShieldError) as exc_info:
        parse_json_strict(raw)
    assert exc_info.value.code == JsonRpcErrorCode.PARSE_ERROR

    with pytest.raises(ShieldError):
        parse_jsonrpc_payload(raw)


@pytest.mark.unit
@pytest.mark.security
@_FUZZ_SETTINGS
@given(
    malformed=st.one_of(
        st.just([]),
        st.none(),
        st.booleans(),
        st.integers(min_value=-1000, max_value=1000),
        _JSON_TEXT,
        st.fixed_dictionaries(
            {
                "jsonrpc": st.text(max_size=8).filter(lambda s: s != "2.0"),
                "id": _RPC_ID,
                "method": _RPC_METHOD,
            }
        ),
        st.fixed_dictionaries({"jsonrpc": st.just("2.0"), "id": _RPC_ID}),
        st.fixed_dictionaries(
            {
                "jsonrpc": st.just("2.0"),
                "id": st.one_of(
                    st.none(),
                    st.booleans(),
                    st.floats(allow_nan=False, allow_infinity=False),
                    st.lists(st.integers(), max_size=2),
                    st.dictionaries(_JSON_TEXT, st.integers(), max_size=2),
                ),
                "method": _RPC_METHOD,
            }
        ),
        st.fixed_dictionaries(
            {"jsonrpc": st.just("2.0"), "id": _RPC_ID, "method": st.just("")}
        ),
        st.fixed_dictionaries(
            {
                "jsonrpc": st.just("2.0"),
                "id": _RPC_ID,
                "method": _RPC_METHOD,
                "params": st.one_of(st.integers(), st.booleans(), _JSON_TEXT),
            }
        ),
        st.fixed_dictionaries(
            {
                "jsonrpc": st.just("2.0"),
                "id": _RPC_ID,
                "method": _RPC_METHOD,
                "result": _json_scalar_or_simple(),
            }
        ),
        st.fixed_dictionaries(
            {
                "jsonrpc": st.just("2.0"),
                "id": _RPC_ID,
                "result": st.integers(),
                "error": st.just({"code": -32600, "message": "err"}),
            }
        ),
        st.fixed_dictionaries(
            {
                "jsonrpc": st.just("2.0"),
                "result": st.integers(),
            }
        ),
        st.fixed_dictionaries(
            {
                "jsonrpc": st.just("2.0"),
                "id": _RPC_ID,
                "error": st.fixed_dictionaries(
                    {
                        "code": st.one_of(
                            st.booleans(),
                            st.floats(allow_nan=False, allow_infinity=False),
                            _JSON_TEXT,
                        ),
                        "message": _JSON_TEXT,
                    }
                ),
            }
        ),
        st.fixed_dictionaries(
            {
                "jsonrpc": st.just("2.0"),
                "id": _RPC_ID,
                "method": _RPC_METHOD,
                "unexpected_extra_field": st.integers(),
            }
        ),
    )
)
def test_fuzz_jsonrpc_malformed_envelopes_fail_closed(malformed: Any) -> None:
    """Malformed JSON-RPC 2.0 envelopes and batches fail closed with INVALID_REQUEST."""
    raw = json.dumps(malformed, ensure_ascii=False).encode("utf-8")
    with pytest.raises(ShieldError) as exc_info:
        parse_jsonrpc_payload(raw)
    assert exc_info.value.code == JsonRpcErrorCode.INVALID_REQUEST


@pytest.mark.unit
@_FUZZ_SETTINGS
@given(
    payload=st.one_of(
        _valid_envelope_dict(),
        st.lists(_valid_envelope_dict(), min_size=1, max_size=4),
    )
)
def test_fuzz_jsonrpc_valid_envelopes_round_trip(payload: Any) -> None:
    """Valid JSON-RPC 2.0 envelopes parse consistently and round-trip idempotently."""
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    parsed = parse_jsonrpc_payload(raw)

    if isinstance(payload, list):
        assert isinstance(parsed, list)
        assert len(parsed) == len(payload)
        wire = [
            item.to_wire_dict()
            if isinstance(item, JsonRpcResponse)
            else item.model_dump(exclude_none=True)
            for item in parsed
        ]
    else:
        assert not isinstance(parsed, list)
        wire = (
            parsed.to_wire_dict()
            if isinstance(parsed, JsonRpcResponse)
            else parsed.model_dump(exclude_none=True)
        )

    reparsed = parse_jsonrpc_payload(json.dumps(wire, ensure_ascii=False).encode("utf-8"))
    assert reparsed == parsed
