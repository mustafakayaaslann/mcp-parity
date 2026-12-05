"""Final security regression tests for protocol JSON-RPC and HTTP header validation."""

from __future__ import annotations

import base64
import json
import os
import tempfile
from pathlib import Path
from typing import Any

import pytest

from mcp_parity.errors import HeaderMismatchError, JsonRpcErrorCode, PolicyViolationError, ShieldError
from mcp_parity.protocol.headers import (
    LEGACY_PROTOCOL_VERSION,
    MODERN_PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
    HeaderBodyValidator,
    McpHttpHeaders,
    _matches_param_value,
    _parse_strict_port,
    decode_sep2243_value,
)
from mcp_parity.protocol.jsonrpc import (
    JsonRpcErrorObject,
    parse_json_strict,
    parse_jsonrpc_payload,
)


@pytest.mark.unit
@pytest.mark.security
def test_f04a_oversized_int_rejected_without_valueerror() -> None:
    """F-04a: >4300-digit integers in JSON body, Host port, and Mcp-Param-* fail closed cleanly."""
    huge_digits = "9" * 4400

    # 1. >4300-digit integer in JSON-RPC payload raises ShieldError(PARSE_ERROR, http_status=400), not ValueError
    raw_json = f'{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{"n":{huge_digits}}}}}'.encode("utf-8")
    with pytest.raises(ShieldError) as json_exc:
        parse_json_strict(raw_json)
    assert json_exc.value.code == JsonRpcErrorCode.PARSE_ERROR
    assert json_exc.value.http_status == 400

    with pytest.raises(ShieldError) as rpc_exc:
        parse_jsonrpc_payload(raw_json)
    assert rpc_exc.value.code == JsonRpcErrorCode.PARSE_ERROR
    assert rpc_exc.value.http_status == 400

    # 2. >4300-digit port in Host / Origin authority returns None / raises PolicyViolationError, not ValueError
    assert _parse_strict_port(huge_digits) is None
    assert _parse_strict_port("65536") is None
    assert _parse_strict_port("0") is None
    with pytest.raises(PolicyViolationError):
        HeaderBodyValidator.validate_host_and_origin(f"127.0.0.1:{huge_digits}", None)
    with pytest.raises(PolicyViolationError):
        HeaderBodyValidator.validate_host_and_origin("127.0.0.1:8080", f"http://127.0.0.1:{huge_digits}")

    # 3. >4300-digit integer in Mcp-Param-* returns False / raises HeaderMismatchError, not ValueError
    assert _matches_param_value(huge_digits, 1) is False
    req = parse_jsonrpc_payload(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "calc", "arguments": {"n": 1}},
            }
        ).encode("utf-8")
    )
    headers = McpHttpHeaders(
        mcp_method="tools/call",
        mcp_name="calc",
        protocol_version="2026-07-28",
        authorization=None,
        content_type="application/json",
        mcp_params={"n": huge_digits},
    )
    with pytest.raises(HeaderMismatchError):
        HeaderBodyValidator.validate_request(headers, req)


@pytest.mark.unit
@pytest.mark.security
def test_f04b_mcp_params_float_precision_and_error_code_strict_int() -> None:
    """F-04b: Mcp-Param-* avoids IEEE-754 float collision and error.code rejects bool/float/str."""
    # 1. Float precision collision (A3-04): 9007199254740992.0 must NOT match "9007199254740993"
    assert _matches_param_value("9007199254740993", 9007199254740992.0) is False
    assert _matches_param_value("9007199254740992.0", 9007199254740992.0) is True
    assert _matches_param_value("1e-5", 0.00001) is True
    assert _matches_param_value("1.5", 1.5) is True
    assert _matches_param_value("1e99999999999999999999", 1.5) is False
    assert _matches_param_value("1." + ("0" * 70), 1.0) is False
    assert _matches_param_value("true", True) is True
    assert _matches_param_value("True", True) is False
    assert _matches_param_value("25", 25) is True
    assert _matches_param_value("25.0", 25) is False

    req = parse_jsonrpc_payload(
        b'{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"op","arguments":{"x":9007199254740992.0}}}'
    )
    bad_headers = McpHttpHeaders(
        mcp_method="tools/call",
        mcp_name="op",
        protocol_version="2026-07-28",
        authorization=None,
        content_type="application/json",
        mcp_params={"x": "9007199254740993"},
    )
    with pytest.raises(HeaderMismatchError):
        HeaderBodyValidator.validate_request(bad_headers, req)

    # 2. JsonRpcErrorObject.code rejects bool, float, str (A1-Bug2)
    for bad_code in (False, True, 1.0, -32600.0, "-32600", "1"):
        with pytest.raises(ValueError):
            JsonRpcErrorObject(code=bad_code, message="err")  # type: ignore[arg-type]

    for bad_payload in (
        b'{"jsonrpc":"2.0","id":1,"error":{"code":false,"message":"x"}}',
        b'{"jsonrpc":"2.0","id":1,"error":{"code":true,"message":"x"}}',
        b'{"jsonrpc":"2.0","id":1,"error":{"code":1.0,"message":"x"}}',
        b'{"jsonrpc":"2.0","id":1,"error":{"code":"-32600","message":"x"}}',
    ):
        with pytest.raises(ShieldError) as err_exc:
            parse_jsonrpc_payload(bad_payload)
        assert err_exc.value.code == JsonRpcErrorCode.INVALID_REQUEST

    ok_obj = JsonRpcErrorObject(code=-32600, message="ok")
    assert ok_obj.code == -32600


@pytest.mark.unit
@pytest.mark.security
def test_f04c_headers_reject_c0_and_del_control_bytes() -> None:
    """F-04c: Reject all C0 (except HTAB in values) and DEL control bytes in header names/values."""
    # Every C0 byte (except HTAB 0x09 in values) and DEL (0x7F) must be rejected in header values
    forbidden_in_val = [chr(c) for c in range(0x00, 0x20) if c != 0x09] + ["\x7f"]
    for ctl in forbidden_in_val:
        with pytest.raises(HeaderMismatchError):
            HeaderBodyValidator.parse_raw_headers([("X-Test", f"val{ctl}ue")])
        with pytest.raises(HeaderMismatchError):
            HeaderBodyValidator.parse_raw_headers([("Mcp-Method", f"tools/call{ctl}")])

    # HTAB (0x09) is allowed in header values per RFC 9110, but forbidden in header names
    parsed_htab = HeaderBodyValidator.parse_raw_headers([("X-Test", "a\tb")])
    assert parsed_htab.host is None
    with pytest.raises(HeaderMismatchError):
        HeaderBodyValidator.parse_raw_headers([("X\tTest", "val")])

    # Any byte <= 0x20 or >= 0x7F in header name must be rejected
    for bad_name in (
        "X\x00-Test",
        "X\x01-Test",
        "X\x0b-Test",
        "X\x1f-Test",
        "X -Test",
        "X\x7f-Test",
        "X\x80-Test",
        "X\u00e9-Test",
    ):
        with pytest.raises(HeaderMismatchError):
            HeaderBodyValidator.parse_raw_headers([(bad_name, "value")])

    # Repro from A2 fail_open_0003 and A1 b2b_header_ctl_chars
    for bad_pairs in (
        [("Host", "127.0.0.1"), ("Content-Type", "application/json"), ("X-Test", "val\x01\x02\x7f")],
        [("X-a", "val\x01ue")],
    ):
        with pytest.raises(HeaderMismatchError):
            HeaderBodyValidator.parse_raw_headers(bad_pairs)


@pytest.mark.unit
@pytest.mark.security
def test_f12p_kill_survived_headers_mutants() -> None:
    """F-12P: Targeted tests killing A8 surviving security-critical mutants in headers.py."""
    # M061: _is_valid_session_id (empty, >128 chars, space/CTL rejected; printable 1..128 accepted)
    for bad_sid in ("", "a" * 129, "abc def", "abc\x7fdef"):
        with pytest.raises(HeaderMismatchError):
            HeaderBodyValidator.parse_raw_headers([("Mcp-Session-Id", bad_sid)])
    ok_sid = HeaderBodyValidator.parse_raw_headers([("Mcp-Session-Id", "msid_" + "a" * 48)])
    assert ok_sid.mcp_session_id == "msid_" + "a" * 48

    # M078: Origin with non-whitespace CTL <= 0x20 or non-ASCII space > 0x20
    for bad_origin in ("http://localhost\x01:8080", "http://localhost\u00a0:8080"):
        with pytest.raises(PolicyViolationError):
            HeaderBodyValidator.validate_host_and_origin("localhost:8080", bad_origin)

    # M080: allowed_origins malformed scheme or path entry must never allow Origin
    with pytest.raises(PolicyViolationError):
        HeaderBodyValidator.validate_host_and_origin(
            "localhost:80",
            "http://localhost:80",
            allowed_origins=["ftp://localhost:80", "http://localhost:80/path"],
        )

    # M088: _validate_protocol_token includes/omits exc.data['expected'] accurately
    with pytest.raises(HeaderMismatchError) as exc_exp:
        HeaderBodyValidator._validate_protocol_token(
            "2020-01-01",
            field_name="MCP-Protocol-Version",
            expected="2025-11-25",
        )
    assert exc_exp.value.data["expected"] == "2025-11-25"
    with pytest.raises(HeaderMismatchError) as exc_noexp:
        HeaderBodyValidator._validate_protocol_token(
            "2020-01-01",
            field_name="MCP-Protocol-Version",
            expected=None,
        )
    assert "expected" not in exc_noexp.value.data

    # M089: non-dict _meta['io.modelcontextprotocol/clientCapabilities'] rejected
    bad_caps_req = parse_jsonrpc_payload(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {"_meta": {"io.modelcontextprotocol/clientCapabilities": ["2025-11-25"]}},
            }
        ).encode("utf-8")
    )
    with pytest.raises(HeaderMismatchError) as exc_caps:
        HeaderBodyValidator.validate_request(
            McpHttpHeaders("tools/list", None, MODERN_PROTOCOL_VERSION, None, None),
            bad_caps_req,
        )
    assert exc_caps.value.data["reason"] == "invalid_meta_capabilities"

    # M091: nested _meta.mcp.clientCapabilities.protocolVersion mismatch rejected
    nested_caps_req = parse_jsonrpc_payload(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {"_meta": {"mcp": {"clientCapabilities": {"protocolVersion": "2025-06-18"}}}},
            }
        ).encode("utf-8")
    )
    with pytest.raises(HeaderMismatchError):
        HeaderBodyValidator.validate_request(
            McpHttpHeaders("tools/list", None, LEGACY_PROTOCOL_VERSION, None, None),
            nested_caps_req,
        )

    # M092 & M093: _validate_initialize_params(None / {}, allow_missing_version=False, expected=...)
    assert (
        HeaderBodyValidator._validate_initialize_params(
            None,
            allowed_versions=SUPPORTED_PROTOCOL_VERSIONS,
            allow_missing_version=True,
        )
        is None
    )
    with pytest.raises(HeaderMismatchError):
        HeaderBodyValidator._validate_initialize_params(
            None,
            allowed_versions=SUPPORTED_PROTOCOL_VERSIONS,
            allow_missing_version=False,
        )
    with pytest.raises(HeaderMismatchError) as exc_init_exp:
        HeaderBodyValidator._validate_initialize_params(
            {},
            allowed_versions=SUPPORTED_PROTOCOL_VERSIONS,
            allow_missing_version=False,
            expected="2025-11-25",
        )
    assert exc_init_exp.value.data["expected"] == "2025-11-25"
    with pytest.raises(HeaderMismatchError) as exc_init_noexp:
        HeaderBodyValidator._validate_initialize_params(
            {},
            allowed_versions=SUPPORTED_PROTOCOL_VERSIONS,
            allow_missing_version=False,
            expected=None,
        )
    assert "expected" not in exc_init_noexp.value.data

    # M099: initialize rejected under 2026-07-28 header, _meta, strict_2026, or bound 2026 session
    init_empty = parse_jsonrpc_payload(b'{"jsonrpc":"2.0","id":3,"method":"initialize","params":{}}')
    with pytest.raises(HeaderMismatchError) as exc_init_2026:
        HeaderBodyValidator.resolve_and_validate_request(
            McpHttpHeaders("initialize", None, MODERN_PROTOCOL_VERSION, None, "application/json"),
            init_empty,
        )
    assert exc_init_2026.value.data["reason"] == "initialize_not_allowed_in_2026"
    with pytest.raises(HeaderMismatchError):
        HeaderBodyValidator.resolve_and_validate_request(
            McpHttpHeaders("initialize", None, None, None, "application/json"),
            init_empty,
            strict_protocol_version=True,
            expected_protocol_version=MODERN_PROTOCOL_VERSION,
        )

    # M100: initialize with omitted MCP-Protocol-Version under non-strict defaults negotiates 2025-11-25
    spoken = HeaderBodyValidator.resolve_and_validate_request(
        McpHttpHeaders(None, None, None, None, "application/json"),
        init_empty,
        strict_protocol_version=False,
    )
    assert spoken == LEGACY_PROTOCOL_VERSION

    # M101: bound legacy session with omitted header but _meta.protocolVersion switch rejected
    switch_req = parse_jsonrpc_payload(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/list",
                "params": {"_meta": {"protocolVersion": "2025-06-18"}},
            }
        ).encode("utf-8")
    )
    with pytest.raises(HeaderMismatchError) as exc_switch:
        HeaderBodyValidator.resolve_and_validate_request(
            McpHttpHeaders(None, None, None, None, "application/json"),
            switch_req,
            bound_session_version=LEGACY_PROTOCOL_VERSION,
            allow_legacy_session=True,
        )
    assert exc_switch.value.data["reason"] == "mid_session_version_switch"

    # M102: notification with mismatched or empty Mcp-Method rejected in resolve_and_validate_request
    notif_env = parse_jsonrpc_payload(b'{"jsonrpc":"2.0","method":"notifications/initialized"}')
    for bad_method in ("tools/call", ""):
        with pytest.raises(HeaderMismatchError):
            HeaderBodyValidator.resolve_and_validate_request(
                McpHttpHeaders(bad_method, None, MODERN_PROTOCOL_VERSION, None, "application/json"),
                notif_env,
            )

    # M105: validate_request strict mode rejects mismatched _meta protocolVersion
    with pytest.raises(HeaderMismatchError):
        HeaderBodyValidator.validate_request(
            McpHttpHeaders("tools/list", None, MODERN_PROTOCOL_VERSION, None, None),
            switch_req,
            strict_protocol_version=True,
            expected_protocol_version=MODERN_PROTOCOL_VERSION,
        )


def _replay_headers_fuzz_sample(data: bytes) -> None:
    """Replay a cov_fuzzer headers corpus sample and assert fail-closed invariants."""
    pairs: list[tuple[str, str]] = []
    body_bytes = b"{}"
    strict = False
    allow_legacy = False
    allowed_hosts: list[str] = []
    allowed_origins: list[str] = []
    bound_port: int | None = None

    parsed_bundle: Any = None
    try:
        parsed_bundle = json.loads(data.decode("utf-8", errors="strict"))
    except Exception:
        parsed_bundle = None

    if isinstance(parsed_bundle, dict) and "headers" in parsed_bundle:
        raw_hdrs = parsed_bundle.get("headers")
        if isinstance(raw_hdrs, list):
            for item in raw_hdrs[:64]:
                if isinstance(item, (list, tuple)) and len(item) >= 2:
                    pairs.append((str(item[0]), str(item[1])))
        body_obj = parsed_bundle.get("body")
        if isinstance(body_obj, str):
            body_bytes = body_obj.encode("utf-8", errors="surrogatepass")
        else:
            try:
                body_bytes = json.dumps(body_obj).encode("utf-8")
            except Exception:
                body_bytes = b"{}"
        strict = bool(parsed_bundle.get("strict", False))
        allow_legacy = bool(parsed_bundle.get("allow_legacy", False))
        bp = parsed_bundle.get("bound_port")
        if isinstance(bp, int) and not isinstance(bp, bool):
            bound_port = bp
        ah = parsed_bundle.get("allowed_hosts")
        if isinstance(ah, list):
            allowed_hosts = [str(x) for x in ah[:8]]
        ao = parsed_bundle.get("allowed_origins")
        if isinstance(ao, list):
            allowed_origins = [str(x) for x in ao[:8]]
    else:
        txt = data[:16384].decode("utf-8", errors="replace")
        head_part, _, body_part = txt.partition("\n\n")
        for ln in head_part.splitlines()[:64]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                pairs.append((k, v))
            else:
                pairs.append((ln, ""))
        body_bytes = body_part.encode("utf-8")

    for _, v in pairs:
        try:
            decode_sep2243_value(v)
        except HeaderMismatchError:
            pass

    parsed_hdrs: McpHttpHeaders | None = None
    try:
        parsed_hdrs = HeaderBodyValidator.parse_raw_headers(pairs)
    except HeaderMismatchError:
        parsed_hdrs = None

    if parsed_hdrs is not None:
        for hn, hv in pairs:
            assert not any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in hn)
            assert not any((ord(c) < 0x20 and c != "\t") or ord(c) == 0x7F for c in hv)
        host_val = parsed_hdrs.host
        origin_val = parsed_hdrs.origin
    else:
        host_val = pairs[0][1] if pairs else None
        origin_val = pairs[1][1] if len(pairs) > 1 else None

    try:
        HeaderBodyValidator.validate_host_and_origin(
            host_val,
            origin_val,
            allowed_hosts=allowed_hosts,
            allowed_origins=allowed_origins,
            bound_port=bound_port,
        )
    except PolicyViolationError:
        pass

    if parsed_hdrs is not None:
        try:
            env = parse_jsonrpc_payload(body_bytes)
        except (ShieldError, HeaderMismatchError):
            env = None
        if env is not None:
            raw_obj: dict[str, Any] = {}
            try:
                loaded = json.loads(body_bytes.decode("utf-8", errors="replace"))
                if isinstance(loaded, dict):
                    raw_obj = loaded
            except Exception:
                raw_obj = {}
            for fn in (
                lambda: HeaderBodyValidator.validate_request(parsed_hdrs, env, strict_protocol_version=strict),
                lambda: HeaderBodyValidator.resolve_and_validate_request(
                    parsed_hdrs, env, strict_protocol_version=strict, allow_legacy_session=allow_legacy
                ),
                lambda: HeaderBodyValidator.extract_validated_stdio_protocol(
                    envelope=env, raw_obj=raw_obj, session_version=None, strict_protocol_version=strict
                ),
            ):
                try:
                    fn()
                except (HeaderMismatchError, PolicyViolationError, ShieldError):
                    pass


@pytest.mark.unit
@pytest.mark.security
def test_f12p_replay_headers_fuzz_corpus_and_counterexamples() -> None:
    """F-12P: Replay A2 headers corpus/findings and A1 protocol counterexamples."""
    # Embedded deterministic counterexamples (work even without %TEMP%\parity_final)
    embedded_samples = [
        json.dumps(
            {
                "headers": [
                    ["Host", "[::1]:8080"],
                    ["Mcp-Method", "tools/call"],
                    ["Mcp-Name", "=?base64?ZWNobw==?="],
                    ["Mcp-Param-n", "9" * 4400],
                ],
                "body": {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo", "arguments": {"n": 1}}},
            }
        ).encode("utf-8"),
        json.dumps(
            {
                "headers": [
                    ["Host", "127.0.0.1"],
                    ["Content-Type", "application/json"],
                    ["X-Test", "val\x01\x02\x7f"],
                ],
                "body": {"jsonrpc": "2.0", "method": "notifications/initialized"},
            }
        ).encode("utf-8"),
        json.dumps(
            {
                "headers": [
                    ["Host", f"127.0.0.1:{'9' * 4453}"],
                ],
                "body": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            }
        ).encode("utf-8"),
    ]
    for sample in embedded_samples:
        _replay_headers_fuzz_sample(sample)

    pf_root = Path(os.environ.get("TEMP", tempfile.gettempdir())) / "parity_final"
    headers_corpus_dir = pf_root / "corpus" / "headers"
    if headers_corpus_dir.is_dir():
        for bin_path in sorted(headers_corpus_dir.glob("*.bin")):
            _replay_headers_fuzz_sample(bin_path.read_bytes())
        findings_dir = headers_corpus_dir / "findings"
        if findings_dir.is_dir():
            for bin_path in sorted(findings_dir.glob("*.bin")):
                _replay_headers_fuzz_sample(bin_path.read_bytes())

    ce_dir = pf_root / "corpus" / "hypothesis" / "counterexamples"
    if ce_dir.is_dir():
        a2_ce = ce_dir / "a2_arbitrary_bytes_fail_closed.json"
        if a2_ce.is_file():
            raw_b64 = json.loads(a2_ce.read_text(encoding="utf-8"))["last_input"]["raw_b64"]
            with pytest.raises(ShieldError):
                parse_jsonrpc_payload(base64.b64decode(raw_b64))
        a6_ce = ce_dir / "a6_error_code_strict_int.json"
        if a6_ce.is_file():
            raw_err = json.loads(a6_ce.read_text(encoding="utf-8"))["last_input"].encode("utf-8")
            with pytest.raises(ShieldError):
                parse_jsonrpc_payload(raw_err)
        b2b_ce = ce_dir / "b2b_header_ctl_chars.json"
        if b2b_ce.is_file():
            raw_pairs = [tuple(x) for x in json.loads(b2b_ce.read_text(encoding="utf-8"))["last_input"]]
            with pytest.raises(HeaderMismatchError):
                HeaderBodyValidator.parse_raw_headers(raw_pairs)  # type: ignore[arg-type]
        d3_ce = ce_dir / "d3_inspect_inbound_rpc_bytes.json"
        if d3_ce.is_file():
            raw_b64 = json.loads(d3_ce.read_text(encoding="utf-8"))["last_input"]["raw_b64"]
            with pytest.raises(ShieldError):
                parse_jsonrpc_payload(base64.b64decode(raw_b64))


@pytest.mark.unit
@pytest.mark.security
def test_a8_kill_remaining_non_equivalent_headers_mutants() -> None:
    """A8: Kill M063, M064, M067, M083, M084, M089, M090, M092, M095, M097, M098, M100, M101, M102, M105 in headers.py."""
    from mcp_parity.protocol.headers import _parse_host_authority
    from mcp_parity.protocol.jsonrpc import JsonRpcRequest, JsonRpcResponse

    def _hdr(**kw: Any) -> McpHttpHeaders:
        defaults: dict[str, Any] = {
            "mcp_method": None,
            "mcp_name": None,
            "protocol_version": None,
            "authorization": None,
            "content_type": None,
        }
        defaults.update(kw)
        return McpHttpHeaders(**defaults)

    # M063: ideographic/whitespace char \u3000 rejected in Host authority before IDNA converts it to '.'
    assert _parse_host_authority("example\u3000com") is None

    # M064: non-colon trailing char after IPv6 literal rejected
    assert _parse_host_authority("[::1]X80") is None

    # M067: integer > 2^53 - 1 rejected in _matches_param_value
    assert _matches_param_value("9007199254740992", 9007199254740992) is False

    # M083: non-strict loopback origin port permitted when strict_loopback_origin_port=False
    HeaderBodyValidator.validate_host_and_origin(
        "127.0.0.1:8787",
        "http://127.0.0.1:3000",
        strict_loopback_origin_port=False,
    )

    # M084: mismatched Mcp-Method rejected in validate_request
    with pytest.raises(HeaderMismatchError):
        HeaderBodyValidator.validate_request(
            _hdr(mcp_method="tools/list", protocol_version=MODERN_PROTOCOL_VERSION),
            JsonRpcRequest(jsonrpc="2.0", id=1, method="ping"),
        )

    # M089: _meta=None handled cleanly
    assert HeaderBodyValidator._validate_and_extract_meta_claims({"_meta": None}) is None

    # M090: clientCapabilities dict with and without protocolVersion
    assert (
        HeaderBodyValidator._validate_and_extract_meta_claims(
            {"_meta": {"clientCapabilities": {"protocolVersion": LEGACY_PROTOCOL_VERSION}}}
        )
        == LEGACY_PROTOCOL_VERSION
    )
    assert HeaderBodyValidator._validate_and_extract_meta_claims({"_meta": {"clientCapabilities": {}}}) is None

    # M092: non-dict initialize params rejected
    with pytest.raises(HeaderMismatchError):
        HeaderBodyValidator._validate_initialize_params(
            ["bad"],
            allowed_versions=SUPPORTED_PROTOCOL_VERSIONS,
            allow_missing_version=True,
        )

    # M095: stdio strict protocol version rejects mismatched _meta protocolVersion on non-init request
    with pytest.raises(HeaderMismatchError):
        HeaderBodyValidator.extract_validated_stdio_protocol(
            envelope=JsonRpcRequest(jsonrpc="2.0", id=1, method="ping", params={"_meta": {"io.modelcontextprotocol/protocolVersion": LEGACY_PROTOCOL_VERSION}}),
            raw_obj={"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": LEGACY_PROTOCOL_VERSION}}},
            session_version=None,
            strict_protocol_version=True,
            expected_protocol_version=MODERN_PROTOCOL_VERSION,
        )

    # M097: bound_session_version takes precedence for JSON-RPC responses
    assert (
        HeaderBodyValidator.resolve_and_validate_request(
            _hdr(protocol_version=None),
            JsonRpcResponse(jsonrpc="2.0", id=1, result={}),
            bound_session_version=LEGACY_PROTOCOL_VERSION,
            allow_legacy_session=True,
        )
        == LEGACY_PROTOCOL_VERSION
    )

    # M098: strict_protocol_version rejects missing MCP-Protocol-Version on JSON-RPC response
    with pytest.raises(HeaderMismatchError):
        HeaderBodyValidator.resolve_and_validate_request(
            _hdr(protocol_version=None),
            JsonRpcResponse(jsonrpc="2.0", id=1, result={}),
            strict_protocol_version=True,
        )

    # M100: legacy initialize params.protocolVersion conflicting with legacy _meta.protocolVersion rejected when header omitted
    with pytest.raises(HeaderMismatchError):
        HeaderBodyValidator.resolve_and_validate_request(
            _hdr(protocol_version=None),
            JsonRpcRequest(
                jsonrpc="2.0",
                id=1,
                method="initialize",
                params={
                    "protocolVersion": LEGACY_PROTOCOL_VERSION,
                    "_meta": {"io.modelcontextprotocol/protocolVersion": "2025-06-18"},
                },
            ),
            allow_legacy_session=True,
        )

    # M101: header protocol_version switching from bound_session_version rejected
    with pytest.raises(HeaderMismatchError):
        HeaderBodyValidator.resolve_and_validate_request(
            _hdr(protocol_version=MODERN_PROTOCOL_VERSION),
            JsonRpcRequest(jsonrpc="2.0", id=1, method="ping"),
            bound_session_version=LEGACY_PROTOCOL_VERSION,
            allow_legacy_session=True,
        )

    # M102: strict_protocol_version missing header preserves actual=spoken_version in error data
    with pytest.raises(HeaderMismatchError) as exc102:
        HeaderBodyValidator.resolve_and_validate_request(
            _hdr(protocol_version=None),
            JsonRpcRequest(jsonrpc="2.0", id=1, method="ping"),
            strict_protocol_version=True,
            expected_protocol_version=MODERN_PROTOCOL_VERSION,
        )
    assert exc102.value.data.get("actual") == MODERN_PROTOCOL_VERSION

    # M105: validate_request rejects non-matching protocol header even with matching Mcp-Method in strict mode
    with pytest.raises(HeaderMismatchError):
        HeaderBodyValidator.validate_request(
            _hdr(protocol_version=LEGACY_PROTOCOL_VERSION, mcp_method="ping"),
            JsonRpcRequest(jsonrpc="2.0", id=1, method="ping"),
            strict_protocol_version=True,
            expected_protocol_version=MODERN_PROTOCOL_VERSION,
        )
