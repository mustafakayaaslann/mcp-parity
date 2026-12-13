"""Loopback Streamable HTTP & SSE reverse proxy with pre-flight guards, SSRF pinning, and ASGI 3.0 adapter."""

from __future__ import annotations

import asyncio
import time
import base64
import collections
import contextlib
import hashlib
import inspect
import ipaddress
import json
import re
import socket
import sys
import urllib.parse
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx

from mcp_parity import __version__
from mcp_parity.auth.ssrf_guard import PinnedResolution, PinningHttpxTransport, SsrfGuard
from mcp_parity.auth.token_guard import TokenAndAuthGuard
from mcp_parity.config import PinMode, ShieldConfig
from mcp_parity.engine.models import EngineVerdict, RiskAction, ScanTarget
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.errors import (
    CanaryLeakError,
    CimdSsrfError,
    HeaderMismatchError,
    InboundAuthError,
    JsonRpcErrorCode,
    PolicyViolationError,
    SchemaDriftError,
    SecretExposureError,
    SessionHaltedError,
    ShieldError,
    ShieldErrorAction,
    ShieldErrorReason,
    TokenPassthroughError,
    UpstreamTimeoutError,
)
from mcp_parity.protocol.headers import (
    LEGACY_HANDSHAKE_VERSIONS,
    LEGACY_PROTOCOL_VERSION,
    MODERN_PROTOCOL_VERSION,
    HeaderBodyValidator,
    McpHttpHeaders,
    is_proxy_minted_session_id,
    mint_proxy_session_id,
)
from mcp_parity.protocol.jsonrpc import (
    JsonRpcId,
    JsonRpcNotification,
    JsonRpcRequest,
    JsonRpcResponse,
    build_jsonrpc_error,
    parse_json_strict,
    parse_jsonrpc_payload,
)
from mcp_parity.schema_lock.manager import DriftItem, SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditLogger, AuditWriteResult
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.base import (
    _CURRENT_PROTOCOL_VERSION,
    _CURRENT_SCAN_CLIENT_KEY,
    STRICT_PIN_GATED_METHODS,
    TransportDirection,
    bind_prompt_get_arguments,
    build_minimal_server_policy_error,
    build_verdict_shield_error,
    check_strict_server_pin_gate,
    contains_canary_token,
    derive_scan_client_key,
    dumps_utf8_safe,
    emit_audit_event,
    evaluate_json_payload_async,
    evaluate_opaque_dlp_async,
    evaluate_text_async,
    extract_id_best_effort,
    first_rule_id,
    has_configured_canaries,
    has_scannable_strings,
    inspect_inbound_rpc_bytes,
    inspect_inbound_rpc_payload,
    is_audit_degraded_result,
    is_entry_pinned_async,
    make_audit_degraded_error,
    reset_audit_protocol_version,
    safe_render_schema_drift_diff,
    report_arg_network_hints,
    safe_render_verdict_alert,
    set_audit_protocol_version,
    shield_error_for_code,
    validate_and_scan_catalog_sync,
    verify_schema_catalog_response,
    verify_tool_call_allowed_async,
)
from mcp_parity.transport.rebinding_probe import (
    RebindingProbeReport,
    RebindingProbeResult,
    probe_upstream_rebinding,
)
from mcp_parity.transport.sse_parser import SseEvent, SseFrameAssembler

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "host",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "expect",
    }
)
_SAFE_STANDARD_CONTENT_TYPES = frozenset(
    {
        "application/json",
        "application/json; charset=utf-8",
        "text/event-stream",
        "text/event-stream; charset=utf-8",
    }
)
_SAFE_STANDARD_CACHE_CONTROLS = frozenset({"no-cache", "no-store", "no-cache, no-store"})
_STRICT_CHUNK_HEX_RE = re.compile(rb"\A[0-9a-fA-F]{1,16}\Z")
_MAX_TRAILER_BYTES = 16_384
_MAX_HTTP_CHUNKS = 65_536
_MAX_INTERIM_1XX = 4
_MAX_SESSION_VERSIONS = 4096
_MAX_UPSTREAM_SESSION_ID_LEN = 128
_MAX_CATALOG_PAGES = 64
# Upper bound on how long a POST waits for an in-flight upstream GET stream of the same session
# to be accepted (response headers received). Keeps the client's GET-before-POST order upstream
# without ever stalling a POST indefinitely behind an upstream that holds GET headers back.
_GET_STREAM_READY_WAIT_S = 1.0
# An inconclusive upstream rebinding probe (upstream down, 5xx) is retried at most this often.
_REBINDING_PROBE_RETRY_S = 30.0


@dataclass(slots=True)
class _ProxySessionRecord:
    proxy_sid: str
    protocol_version: str
    upstream_sid: str | None
    principal_key: str | None
    origin_key: str | None
    closing: bool = False
    closed_event: asyncio.Event = field(default_factory=asyncio.Event)
    last_seen: float = field(default_factory=time.monotonic)
    # One event per upstream GET (standalone SSE) request still waiting for its response headers.
    # POSTs for the session wait on these so the upstream sees the GET first (see
    # StreamableHttpProxy._wait_for_pending_get_streams).
    pending_get_opens: set[asyncio.Event] = field(default_factory=set)


def _normalize_origin_key(origin: str | None) -> str | None:
    if not origin or not origin.strip():
        return None
    raw = origin.strip()
    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not scheme or not host:
        return raw.lower()
    if ":" in host:
        try:
            host = f"[{ipaddress.IPv6Address(host).compressed}]"
        except ValueError:
            host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is None:
        port = 443 if scheme == "https" else 80
    return f"{scheme}://{host}:{port}"


def _derive_http_principal_key(
    claims: Mapping[str, Any] | None,
    authorization_header: str | None,
) -> str | None:
    key = TokenAndAuthGuard.canonical_principal_key(claims)
    if key is not None:
        return key
    if authorization_header and claims is not None:
        raw_tok = authorization_header.strip()
        if raw_tok.lower().startswith("bearer "):
            raw_tok = raw_tok[7:].strip()
        jti = str(claims.get("jti") or "").strip() if isinstance(claims, Mapping) else ""
        tok_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
        return json.dumps(
            {"anon_jwt_hash": tok_hash, "jti": jti},
            separators=(",", ":"),
            sort_keys=True,
        )
    return None


def _is_valid_relay_session_id(val: str) -> bool:
    return 1 <= len(val) <= _MAX_UPSTREAM_SESSION_ID_LEN and all(0x21 <= ord(ch) <= 0x7E for ch in val)


def _extract_validated_upstream_session_id(
    resp_hdrs_list: list[tuple[str, str]],
    *,
    allow_session_id: bool,
) -> str | None:
    sid_vals = [v.strip() for k, v in resp_hdrs_list if k.strip().lower() == "mcp-session-id"]
    if len(sid_vals) > 1:
        raise HeaderMismatchError(
            "Upstream returned duplicate Mcp-Session-Id headers",
            http_status=502,
            data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "duplicate_upstream_session_id"},
        )
    if not sid_vals:
        return None
    up_sid = sid_vals[0]
    if not allow_session_id:
        raise HeaderMismatchError(
            "Upstream returned unsolicited Mcp-Session-Id in MCP 2026-07-28",
            http_status=502,
            data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "unsolicited_upstream_session_id_in_2026"},
        )
    if not _is_valid_relay_session_id(up_sid):
        raise HeaderMismatchError(
            "Upstream returned invalid or oversized Mcp-Session-Id header",
            http_status=502,
            data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_upstream_session_id"},
        )
    return up_sid


def _extract_relay_session_headers(resp_hdrs_list: list[tuple[str, str]]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    seen_pv = False
    for k, v in resp_hdrs_list:
        lk = k.strip().lower()
        sv = v.strip()
        if lk == "mcp-protocol-version" and not seen_pv and sv and all(0x21 <= ord(ch) <= 0x7E for ch in sv):
            seen_pv = True
            out.append(("MCP-Protocol-Version", sv))
    return out


def _build_modern_meta(protocol_version: str = MODERN_PROTOCOL_VERSION) -> dict[str, Any]:
    return {
        "io.modelcontextprotocol/protocolVersion": protocol_version,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "mcp-parity", "version": __version__},
    }


def _encode_sep2243_param_header_value(arg_val: Any) -> str | None:
    if isinstance(arg_val, bool):
        return "true" if arg_val else "false"
    if isinstance(arg_val, int):
        return str(arg_val)
    if isinstance(arg_val, float):
        return str(arg_val)
    if isinstance(arg_val, str):
        needs_b64 = (
            not arg_val
            or not arg_val.isascii()
            or arg_val != arg_val.strip()
            or arg_val.startswith("=?base64?")
            or any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in arg_val)
        )
        if not needs_b64:
            return arg_val
        b64 = base64.b64encode(arg_val.encode("utf-8")).decode("ascii")
        return f"=?base64?{b64}?="
    return None


def _sync_outbound_mcp_param_headers(
    outbound_headers: dict[str, str], sanitized_arguments: Any
) -> None:
    if not isinstance(sanitized_arguments, Mapping):
        return
    lower_args = {str(k).lower(): v for k, v in sanitized_arguments.items()}
    for hk in list(outbound_headers.keys()):
        if not hk.lower().startswith("mcp-param-"):
            continue
        pk = hk.lower()[len("mcp-param-") :]
        if pk not in lower_args:
            del outbound_headers[hk]
            continue
        encoded = _encode_sep2243_param_header_value(lower_args[pk])
        if encoded is None:
            del outbound_headers[hk]
        else:
            outbound_headers[hk] = encoded

_HTTP_REASONS = {
    200: "OK",
    202: "Accepted",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    413: "Payload Too Large",
    429: "Too Many Requests",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
    504: "Gateway Timeout",
}


class _UpstreamResponseTooLargeError(Exception):
    """Raised internally when an upstream HTTP response exceeds config.max_response_bytes."""


class _KillSwitchAbortedError(Exception):
    """Raised internally when the Kill-Switch trips while awaiting upstream I/O."""


class _SessionClosedAbortedError(Exception):
    """Raised internally when a bound MCP session is closed while streaming SSE."""


def _optional_kw_subset(fn: Callable[..., Any], candidates: dict[str, Any]) -> dict[str, Any]:
    if not candidates:
        return {}
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return {}
    return {k: v for k, v in candidates.items() if k in params}


async def _collect_paginated_catalog_pages(
    fetch_page: Callable[[str | None], Awaitable[dict[str, Any]]],
    *,
    method: str = "tools/list",
    max_pages: int = _MAX_CATALOG_PAGES,
) -> dict[str, Any]:
    """Fetch and merge paginated catalog responses up to max_pages with cycle/duplicate checks."""
    cursor: str | None = None
    seen_cursors: set[str] = set()
    seen_names: set[str] = set()
    seen_uris: set[str] = set()
    merged_tools: list[Any] = []
    first_page: dict[str, Any] | None = None

    for page_idx in range(max_pages):
        page_res = await fetch_page(cursor)
        if first_page is None:
            first_page = dict(page_res)

        page_tools = page_res.get("tools")
        if isinstance(page_tools, list):
            page_names: set[str] = set()
            page_uris: set[str] = set()
            for item in page_tools:
                if isinstance(item, dict):
                    item_name = item.get("name")
                    if isinstance(item_name, str):
                        if item_name in seen_names:
                            raise PolicyViolationError(
                                f"Duplicate paginated entry {item_name!r} in {method}",
                                data={
                                    "action": ShieldErrorAction.BLOCK_CALL.value,
                                    "reason": "duplicate_paginated_entry",
                                    "entry": item_name,
                                },
                            )
                        page_names.add(item_name)
                    item_uri = item.get("uri")
                    if isinstance(item_uri, str):
                        if item_uri in seen_uris:
                            raise PolicyViolationError(
                                f"Duplicate paginated URI {item_uri!r} in {method}",
                                data={
                                    "action": ShieldErrorAction.BLOCK_CALL.value,
                                    "reason": "duplicate_paginated_entry",
                                    "entry": item_uri,
                                },
                            )
                        page_uris.add(item_uri)
            seen_names.update(page_names)
            seen_uris.update(page_uris)
            merged_tools.extend(page_tools)
        elif page_idx > 0:
            raise PolicyViolationError(
                f"Malformed paginated {method} response: missing tools list on page {page_idx + 1}",
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "invalid_paginated_catalog",
                },
            )

        next_cursor = page_res.get("nextCursor")
        if next_cursor is None or next_cursor == "":
            if page_idx == 0 and isinstance(page_tools, list):
                return page_res
            out = dict(first_page)
            out.pop("nextCursor", None)
            if isinstance(page_tools, list) or merged_tools:
                out["tools"] = merged_tools
            return out

        if not isinstance(next_cursor, str):
            raise PolicyViolationError(
                f"Invalid nextCursor type in paginated {method} response",
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "invalid_next_cursor",
                },
            )
        if next_cursor in seen_cursors:
            raise PolicyViolationError(
                f"Pagination cursor cycle detected in {method} response",
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "pagination_cursor_cycle",
                    "cursor": next_cursor,
                },
            )
        seen_cursors.add(next_cursor)
        if page_idx + 1 >= max_pages:
            raise PolicyViolationError(
                f"Pagination exceeded maximum page limit ({max_pages}) in {method}",
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "pagination_max_pages_exceeded",
                    "maxPages": max_pages,
                },
            )
        cursor = next_cursor

    raise PolicyViolationError(
        f"Pagination exceeded maximum page limit ({max_pages}) in {method}",
        data={
            "action": ShieldErrorAction.BLOCK_CALL.value,
            "reason": "pagination_max_pages_exceeded",
            "maxPages": max_pages,
        },
    )


@dataclass(slots=True)
class _BufferedHttpResponse:
    status_code: int
    headers: list[tuple[str, str]]
    body: bytes


@dataclass(slots=True)
class _StreamingSseResponse:
    status_code: int
    headers: list[tuple[str, str]]
    chunks: AsyncIterator[bytes]
    upstream_session_id: str | None = None


@dataclass(slots=True)
class _PendingSseFrame:
    raw_bytes: bytes
    text_val: str
    kind: str  # "fast_delta" | "slow_content" | "other"
    parsed_obj: Any
    sse_event: SseEvent
    is_partial: bool


def _redact_text_sync(pipeline: SanitizerPipeline, text: str) -> str:
    """Normalize and redact secrets/links/tags off the event loop without Spotlighting wrapper."""
    return pipeline._redact_and_clean(pipeline._normalizer.normalize(text))


def _replace_sse_stream_text(result: dict[str, Any], new_text: str) -> dict[str, Any]:
    """Replace cumulative stream text inside a JSON-RPC result dict (content[].text, content[].resource.text, or delta)."""
    res_out = dict(result)
    placed = False
    content_val = res_out.get("content")
    if isinstance(content_val, list):
        new_content: list[Any] = []
        for item in content_val:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                item_copy = dict(item)
                if not placed:
                    item_copy["text"] = new_text
                    placed = True
                else:
                    item_copy["text"] = ""
                new_content.append(item_copy)
            elif (
                isinstance(item, dict)
                and item.get("type") == "resource"
                and isinstance(item.get("resource"), dict)
                and isinstance(item["resource"].get("text"), str)
            ):
                item_copy = dict(item)
                res_copy = dict(item["resource"])
                if not placed:
                    res_copy["text"] = new_text
                    placed = True
                else:
                    res_copy["text"] = ""
                item_copy["resource"] = res_copy
                new_content.append(item_copy)
            else:
                new_content.append(item)
        res_out["content"] = new_content
    if isinstance(res_out.get("delta"), str):
        if not placed:
            res_out["delta"] = new_text
            placed = True
        else:
            res_out["delta"] = ""
    return res_out


def _format_sse_frame(event: SseEvent) -> bytes:
    if any(ch in event.event for ch in ("\r", "\n", "\x00")):
        raise PolicyViolationError(
            "Unsafe CR/LF/NUL character in SSE event field",
            data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_sse_event"},
        )
    if event.event_id is not None and any(ch in event.event_id for ch in ("\r", "\n", "\x00")):
        raise PolicyViolationError(
            "Unsafe CR/LF/NUL character in SSE id field",
            data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_sse_id"},
        )
    lines: list[str] = [f"event: {event.event}"]
    if event.event_id is not None:
        lines.append(f"id: {event.event_id}")
    if event.retry is not None:
        lines.append(f"retry: {event.retry}")
    for data_line in event.data.split("\n"):
        if "\r" in data_line or "\x00" in data_line:
            raise PolicyViolationError(
                "Unsafe CR/NUL character in SSE data field",
                data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_sse_data"},
            )
        lines.append(f"data: {data_line}")
    wire_text = "\n".join(lines) + "\n\n"
    try:
        return wire_text.encode("utf-8")
    except UnicodeEncodeError:
        return wire_text.encode("utf-8", errors="replace")


def _extract_sse_stream_text_and_partial(result: Any) -> tuple[str | None, bool]:
    """Extract cumulative stream text (delta and/or content[].text) and partial-holdback status."""
    if not isinstance(result, dict):
        return None, False
    pieces: list[str] = []
    delta_val = result.get("delta")
    if isinstance(delta_val, str) and delta_val:
        pieces.append(delta_val)
    content_val = result.get("content")
    if isinstance(content_val, list):
        for item in content_val:
            if not isinstance(item, dict):
                continue
            if item.get("type") == "text":
                txt = item.get("text")
                if isinstance(txt, str) and txt:
                    pieces.append(txt)
            elif item.get("type") == "resource" and isinstance(item.get("resource"), dict):
                rtxt = item["resource"].get("text")
                if isinstance(rtxt, str) and rtxt:
                    pieces.append(rtxt)
    if not pieces:
        is_partial_empty = result.get("resultType") == "partial"
        return None, is_partial_empty
    has_delta = isinstance(delta_val, str) and bool(delta_val)
    is_partial = (
        (result.get("resultType") != "complete")
        if has_delta
        else (result.get("resultType") == "partial")
    )
    return "".join(pieces), is_partial


def _extract_notification_text(params: Any) -> str:
    if not isinstance(params, (dict, list, str)):
        return ""
    if isinstance(params, str):
        return params
    ignored_keys = {"progressToken", "cursor", "level", "logger", "uri", "mimeType"}
    parts: list[str] = []
    stack: list[Any] = [params]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if node:
                parts.append(node)
        elif isinstance(node, dict):
            for k, v in reversed(list(node.items())):
                if k in ignored_keys:
                    continue
                if isinstance(v, (str, dict, list)):
                    stack.append(v)
        elif isinstance(node, list):
            for item in reversed(node):
                if isinstance(item, (str, dict, list)):
                    stack.append(item)
    return "".join(parts)


_NOTIF_SECRET_PREFIX_MARKER_RE = re.compile(
    r"(?:AKIA|ASIA|ABIA|ACCA|gh[pousr]_|github_pat_|eyJ|-----|"
    r"xox[baprs]-|AIza|sk-|pk-|bearer\b|token\b|secret\b|password\b|api[_-]?key\b)",
    re.IGNORECASE,
)
_NOTIF_TAIL_TOKEN_RE = re.compile(r"([A-Za-z0-9_+/=:-]{2,})\Z")
_NOTIF_BENIGN_WORD_OR_NUM_RE = re.compile(r"\A(?:[a-z]{2,32}|[0-9]{1,6})\Z")


def _should_hold_notification_for_split_secret(notif_text: str) -> bool:
    """Hold a notification frame only when its tail could begin a split secret or token."""
    if not notif_text:
        return False
    tail = notif_text[-96:]
    if _NOTIF_SECRET_PREFIX_MARKER_RE.search(tail):
        return True
    m = _NOTIF_TAIL_TOKEN_RE.search(tail)
    if m is None:
        return False
    return _NOTIF_BENIGN_WORD_OR_NUM_RE.match(m.group(1)) is None


def _format_sse_error(err: ShieldError, req_id: JsonRpcId | None = None) -> bytes:
    return _format_sse_frame(
        SseEvent(data=dumps_utf8_safe(err.to_jsonrpc_error_dict(req_id)).decode("utf-8"))
    )


def _json_error_response(err: ShieldError, req_id: JsonRpcId | None = None) -> _BufferedHttpResponse:
    body = dumps_utf8_safe(err.to_jsonrpc_error_dict(req_id))
    return _BufferedHttpResponse(
        status_code=err.http_status,
        headers=[("Content-Type", "application/json; charset=utf-8"), ("Cache-Control", "no-store")],
        body=body,
    )


def _method_not_allowed_response(
    allow: str, reason: str, req_id: JsonRpcId | None = None
) -> _BufferedHttpResponse:
    err = ShieldError(
        "HTTP method not allowed on this MCP endpoint",
        code=JsonRpcErrorCode.INVALID_REQUEST,
        http_status=405,
        data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": reason},
    )
    body = dumps_utf8_safe(err.to_jsonrpc_error_dict(req_id))
    return _BufferedHttpResponse(
        status_code=405,
        headers=[
            ("Allow", allow),
            ("Content-Type", "application/json; charset=utf-8"),
            ("Cache-Control", "no-store"),
        ],
        body=body,
    )


def _payload_too_large_response() -> _BufferedHttpResponse:
    return _BufferedHttpResponse(
        status_code=413,
        headers=[("Content-Type", "application/json; charset=utf-8")],
        body=json.dumps(
            build_jsonrpc_error(None, int(JsonRpcErrorCode.INVALID_REQUEST), "Payload Too Large").to_wire_dict()
        ).encode("utf-8"),
    )


def _service_unavailable_response() -> _BufferedHttpResponse:
    return _BufferedHttpResponse(
        status_code=503,
        headers=[("Content-Type", "application/json; charset=utf-8"), ("Cache-Control", "no-store")],
        body=json.dumps(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": int(JsonRpcErrorCode.UPSTREAM_TIMEOUT),
                    "message": "Too many concurrent inbound connections",
                    "data": {"action": "BLOCK_CALL", "reason": "max_concurrent_connections"},
                },
            }
        ).encode("utf-8"),
    )


def _validate_inbound_auth_config(config: ShieldConfig) -> None:
    if config.auth.require_inbound_auth:
        if not (config.auth.expected_resource_uri and config.auth.expected_resource_uri.strip()):
            raise ValueError(
                "auth.expected_resource_uri must be configured when auth.require_inbound_auth=True"
            )
        has_key = bool(
            (config.auth.jwt_hmac_secret and config.auth.jwt_hmac_secret.strip())
            or (config.auth.jwt_public_key and config.auth.jwt_public_key.strip())
            or (config.auth.jwks_url and config.auth.jwks_url.strip())
        )
        if not has_key:
            raise ValueError(
                "At least one JWT verification key source (jwt_hmac_secret, jwt_public_key, or jwks_url) "
                "must be configured when auth.require_inbound_auth=True"
            )


def _format_upstream_host_header(hostname: str, port: int, scheme: str) -> str:
    default_port = 443 if scheme == "https" else 80
    fmt_host = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    return fmt_host if port == default_port else f"{fmt_host}:{port}"


async def _aread_httpx_bounded(resp: httpx.Response, max_bytes: int, timeout_s: float) -> bytes:
    raw_cl = resp.headers.get("content-length")
    if raw_cl is not None:
        cl_str = raw_cl.strip()
        if not cl_str.isascii() or not cl_str.isdigit():
            raise HeaderMismatchError("Invalid upstream Content-Length header")
        if int(cl_str) > max_bytes:
            raise _UpstreamResponseTooLargeError(f"Upstream Content-Length {cl_str} > {max_bytes}")

    buf = bytearray()

    async def _consume() -> None:
        async for chunk in resp.aiter_bytes():
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise _UpstreamResponseTooLargeError(
                    f"Upstream response body exceeded {max_bytes} bytes"
                )

    await asyncio.wait_for(_consume(), timeout=timeout_s)
    return bytes(buf)


class StreamableHttpProxy:
    """127.0.0.1 loopback Streamable HTTP & SSE reverse proxy with ASGI 3.0 compatibility."""

    def __init__(
        self,
        upstream_url: str,
        *,
        server_id: str,
        listen_host: str = "127.0.0.1",
        listen_port: int = 8787,
        config: ShieldConfig,
        schema_lock: SchemaLockManager,
        pipeline: SanitizerPipeline,
        auth_guard: TokenAndAuthGuard,
        telemetry: RichTelemetrySink,
        audit: AuditLogger,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        if listen_host not in _LOOPBACK_HOSTS:
            raise ValueError(
                f"Security boundary: StreamableHttpProxy only permits loopback listen_host, got {listen_host!r}"
            )
        _validate_inbound_auth_config(config)

        self.upstream_url = upstream_url
        self.server_id = server_id
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.config = config
        self.schema_lock = schema_lock
        self.pipeline = pipeline
        self.auth_guard = auth_guard
        self.telemetry = telemetry
        self.audit = audit

        self._http_client = http_client
        self._owns_client = http_client is None
        self._upstream_parts = urllib.parse.urlsplit(upstream_url)
        self._can_fast_pool = (
            self._owns_client
            and self._upstream_parts.scheme.lower() == "http"
            and bool(self._upstream_parts.hostname)
        )
        self._pinned_upstream: PinnedResolution | None = None
        self._pin_lock = asyncio.Lock()
        self._rebinding_report: RebindingProbeReport | None = None
        self._rebinding_last_attempt: float | None = None
        self._rebinding_lock = asyncio.Lock()
        self._upstream_pool: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []
        self._upstream_writers: set[asyncio.StreamWriter] = set()
        self._server: asyncio.AbstractServer | None = None
        self._bound_port: int = 0
        self._tripped = False
        self._kill_lock = asyncio.Lock()
        self._kill_event = asyncio.Event()
        self._probe_seq = 0
        self._active_conn_count = 0
        self._active_streams: set[httpx.Response] = set()
        self._session_streams: dict[str, set[httpx.Response]] = {}
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._active_tasks: set[asyncio.Task[Any]] = set()
        self._bg_error_post_tasks: set[asyncio.Task[Any]] = set()
        self._scoped_cache_metadata: dict[tuple[str, str], dict[str, Any]] = {}
        self._catalog_cache_metadata: dict[tuple[str, str, str, str | None], dict[str, Any]] = {}
        self._session_versions: collections.OrderedDict[str, _ProxySessionRecord] = (
            collections.OrderedDict()
        )
        self._reverify_inflight: dict[str, asyncio.Future[tuple[bool, ShieldError | None]]] = {}
        self._logged_protocol_eras: set[str] = set()
        self._auth_warning_emitted = False
        self._loop: asyncio.AbstractEventLoop | None = None
        bind_fn = getattr(self.schema_lock, "bind_transport_discovery", None)
        if callable(bind_fn):
            bind_fn(
                discover_tools_fn=self._sync_discover_tools_from_worker,
                sanitize_tools_fn=self._sanitize_tools_catalog_sync,
                endpoint_or_cmd=self.upstream_url,
                stdio=False,
            )

    @property
    def bound_port(self) -> int:
        if self._bound_port <= 0:
            raise RuntimeError("StreamableHttpProxy has not been started")
        return self._bound_port

    async def _ensure_upstream_pinned(self) -> PinnedResolution:
        if self._pinned_upstream is not None:
            return self._pinned_upstream
        async with self._pin_lock:
            if self._pinned_upstream is None:
                self._pinned_upstream = await SsrfGuard.validate_and_resolve_upstream_url_async(
                    self.upstream_url,
                    allow_loopback=self.config.allow_loopback_upstream,
                    allow_http=self.config.allow_http_upstream,
                )
            return self._pinned_upstream

    async def _resolve_upstream_for_probe(self) -> PinnedResolution | None:
        if self._pinned_upstream is not None:
            return self._pinned_upstream
        hostname = self._upstream_parts.hostname or ""
        try:
            port = self._upstream_parts.port
        except ValueError:
            return None
        if port is None:
            port = 443 if self._upstream_parts.scheme.lower() == "https" else 80
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            try:
                return await SsrfGuard.validate_and_resolve_upstream_url_async(
                    self.upstream_url,
                    allow_loopback=self.config.allow_loopback_upstream,
                    allow_http=self.config.allow_http_upstream,
                )
            except Exception:
                return None
        return PinnedResolution(hostname=hostname, port=port, selected_ip=hostname, all_ips=(hostname,))

    async def _run_upstream_rebinding_probe(self) -> RebindingProbeReport:
        parts = self._upstream_parts
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"
        pinned = await self._resolve_upstream_for_probe()
        if pinned is None:
            return RebindingProbeReport(
                RebindingProbeResult.UNKNOWN, None, self.upstream_url, "upstream address could not be resolved"
            )
        return await probe_upstream_rebinding(
            scheme=parts.scheme.lower(),
            hostname=parts.hostname or pinned.hostname,
            port=pinned.port,
            pinned_ip=pinned.selected_ip,
            path=path,
        )

    async def _record_upstream_rebinding_report(self, report: RebindingProbeReport) -> None:
        mode = self.config.upstream_rebinding_check
        details: dict[str, Any] = {**report.to_audit_details(), "mode": mode}
        if report.result is RebindingProbeResult.EXPOSED:
            sys.stderr.write(
                f"[mcp-parity] WARNING: upstream {report.target} for '{self.server_id}' accepted a request "
                "with a foreign Host and Origin header. Any web page can reach it through DNS rebinding "
                "without going through mcp-parity, which cannot protect a port it does not own. "
                + (
                    "Requests are refused (upstream_rebinding_check='block').\n"
                    if mode == "block"
                    else "Fix the upstream (Host/Origin check or auth), or set "
                    "upstream_rebinding_check='block' to refuse to proxy it.\n"
                )
            )
            sys.stderr.flush()
            await self._audit(
                event_type="UPSTREAM_REBINDING_PROBE",
                action="BLOCK_CALL" if mode == "block" else "AUDIT",
                details={**details, "reason": "upstream_dns_rebinding_exposed"},
            )
        elif report.result in (RebindingProbeResult.PROTECTED, RebindingProbeResult.REJECTED):
            await self._audit(event_type="UPSTREAM_REBINDING_PROBE", action="INFO", details=details)

    async def _check_upstream_rebinding(self) -> ShieldError | None:
        mode = self.config.upstream_rebinding_check
        if mode == "off":
            return None
        if self._rebinding_report is None:
            loop = asyncio.get_running_loop()
            last = self._rebinding_last_attempt
            if last is None or loop.time() - last >= _REBINDING_PROBE_RETRY_S:
                async with self._rebinding_lock:
                    last = self._rebinding_last_attempt
                    if self._rebinding_report is None and (
                        last is None or loop.time() - last >= _REBINDING_PROBE_RETRY_S
                    ):
                        self._rebinding_last_attempt = loop.time()
                        try:
                            report = await self._run_upstream_rebinding_probe()
                        except Exception:
                            report = RebindingProbeReport(
                                RebindingProbeResult.UNKNOWN, None, self.upstream_url, "probe failed"
                            )
                        if report.result.conclusive:
                            self._rebinding_report = report
                        with contextlib.suppress(Exception):
                            await self._record_upstream_rebinding_report(report)
        report = self._rebinding_report
        if mode == "block" and report is not None and report.result is RebindingProbeResult.EXPOSED:
            return PolicyViolationError(
                "Upstream MCP server is reachable through DNS rebinding; refusing to proxy it",
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "upstream_dns_rebinding_exposed",
                    "upstream": report.target,
                },
            )
        return None

    def _get_client(self) -> httpx.AsyncClient:
        if self._tripped:
            raise SessionHaltedError(
                f"Session permanently halted by Kill-Switch for '{self.server_id}'",
                data={"server_id": self.server_id},
            )
        if self._http_client is None:
            transport = (
                PinningHttpxTransport(self._pinned_upstream)
                if self._pinned_upstream is not None
                else None
            )
            self._http_client = httpx.AsyncClient(
                transport=transport,
                limits=httpx.Limits(max_keepalive_connections=20, max_connections=50),
                timeout=httpx.Timeout(self.config.upstream_timeout_seconds),
                follow_redirects=False,
                trust_env=False,
            )
            self._owns_client = True
        return self._http_client

    def _emit_auth_startup_check_and_warning(self) -> None:
        _validate_inbound_auth_config(self.config)
        if not self._auth_warning_emitted:
            if not self.config.auth.require_inbound_auth:
                self._auth_warning_emitted = True
                sys.stderr.write(
                    f"[mcp-parity] WARNING: StreamableHttpProxy '{self.server_id}' started in "
                    "unauthenticated mode (auth.require_inbound_auth=False).\n"
                )
                sys.stderr.flush()
            elif not (self.config.auth.expected_issuer and self.config.auth.expected_issuer.strip()):
                self._auth_warning_emitted = True
                sys.stderr.write(
                    f"[mcp-parity] WARNING: StreamableHttpProxy '{self.server_id}' has "
                    "auth.require_inbound_auth=True, but expected_issuer is not configured; "
                    "any JWT issuer ('iss') will be accepted.\n"
                )
                sys.stderr.flush()
            if self.config.auth.require_inbound_auth:
                raw_skew = getattr(self.config.auth, "clock_skew_seconds", 5.0)
                skew_val = 5.0 if raw_skew is None else float(raw_skew)
                if skew_val == 0.0:
                    self._auth_warning_emitted = True
                    sys.stderr.write(
                        f"[mcp-parity] WARNING: StreamableHttpProxy '{self.server_id}' has "
                        "auth.clock_skew_seconds=0.0; minor NTP clock drift may reject newly issued tokens.\n"
                    )
                    sys.stderr.flush()

    async def start(self) -> None:
        """Validate auth/SSRF policy, pin upstream DNS, and start the loopback TCP listener."""
        self._loop = asyncio.get_running_loop()
        self._emit_auth_startup_check_and_warning()
        await self._ensure_upstream_pinned()
        self._get_client()
        self._server = await asyncio.start_server(
            self._on_tcp_connected, host=self.listen_host, port=self.listen_port
        )
        self._bound_port = int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        """Stop listening, close active connections/streams, and close upstream clients."""
        if self._server is not None:
            self._server.close()
            for writer in list(self._active_writers):
                with contextlib.suppress(Exception):
                    writer.close()
            for task in list(self._active_tasks):
                if not task.done():
                    task.cancel()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
            self._server = None
            self._bound_port = 0

        for stream_resp in list(self._active_streams):
            with contextlib.suppress(Exception):
                await stream_resp.aclose()
        self._active_streams.clear()
        self._session_streams.clear()
        await self._cancel_and_wait_bg_error_posts()
        self._close_all_upstream_sockets()

        if self._owns_client and self._http_client is not None:
            with contextlib.suppress(Exception):
                await self._http_client.aclose()
            self._http_client = None

        flush_fn = getattr(self.audit, "flush_anchors", None)
        if callable(flush_fn):
            with contextlib.suppress(Exception):
                await asyncio.to_thread(flush_fn)

    async def aclose(self) -> None:
        """Close the proxy by delegating to stop()."""
        await self.stop()

    def _close_all_upstream_sockets(self) -> None:
        self._upstream_pool.clear()
        for uw in list(self._upstream_writers):
            with contextlib.suppress(Exception):
                uw.close()
                transport = getattr(uw, "transport", None)
                if transport is not None:
                    transport.abort()
        self._upstream_writers.clear()

    async def serve_forever(self) -> None:
        """Start (if needed) and serve HTTP requests indefinitely until cancelled."""
        if self._server is None:
            await self.start()
        if self._server is None:
            raise RuntimeError("internal invariant violated: self._server is not None")
        async with self._server:
            await self._server.serve_forever()

    def _is_strict_2026_config(self) -> bool:
        return bool(
            self.config.strict_mcp_2026_streamable_http
            or (
                self.config.strict_protocol_version
                and self.config.protocol_version >= MODERN_PROTOCOL_VERSION
            )
        )

    def _halted_error(self) -> SessionHaltedError:
        return SessionHaltedError(
            f"Session permanently halted by Kill-Switch for '{self.server_id}'",
            data={"server_id": self.server_id},
        )

    async def _purge_and_abort_session(self, rec: _ProxySessionRecord) -> None:
        self._session_versions.pop(rec.proxy_sid, None)
        rec.closing = True
        rec.closed_event.set()
        streams = self._session_streams.pop(rec.proxy_sid, None)
        if streams:
            for stream_resp in list(streams):
                with contextlib.suppress(Exception):
                    await stream_resp.aclose()

    async def _await_with_abort(
        self,
        awaitable: Any,
        *,
        timeout: float | None = None,
        abort_event: asyncio.Event | None = None,
    ) -> Any:
        if self._tripped:
            raise _KillSwitchAbortedError()
        if abort_event is not None and abort_event.is_set():
            raise _SessionClosedAbortedError()

        main_task = asyncio.ensure_future(awaitable)
        kill_task = asyncio.create_task(self._kill_event.wait())
        waiters: set[asyncio.Task[Any]] = {main_task, kill_task}
        abort_task: asyncio.Task[Any] | None = None
        if abort_event is not None:
            abort_task = asyncio.create_task(abort_event.wait())
            waiters.add(abort_task)

        try:
            done, _ = await asyncio.wait(
                waiters,
                timeout=timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if self._tripped or kill_task in done:
                if not main_task.done():
                    main_task.cancel()
                with contextlib.suppress(BaseException):
                    await main_task
                raise _KillSwitchAbortedError()
            if abort_event is not None and abort_task is not None and (abort_event.is_set() or abort_task in done):
                if not main_task.done():
                    main_task.cancel()
                with contextlib.suppress(BaseException):
                    await main_task
                raise _SessionClosedAbortedError()
            if main_task in done:
                return main_task.result()
            main_task.cancel()
            with contextlib.suppress(BaseException):
                await main_task
            raise TimeoutError("Upstream operation timed out")
        except BaseException:
            if not main_task.done():
                main_task.cancel()
            with contextlib.suppress(BaseException):
                await main_task
            raise
        finally:
            if not kill_task.done():
                kill_task.cancel()
                with contextlib.suppress(BaseException):
                    await kill_task
            if abort_task is not None and not abort_task.done():
                abort_task.cancel()
                with contextlib.suppress(BaseException):
                    await abort_task

    async def _send_get_tracking_readiness(
        self,
        client: httpx.AsyncClient,
        req: httpx.Request,
        rec: _ProxySessionRecord | None,
    ) -> httpx.Response:
        """Send an upstream GET and mark the session's GET stream as opening until headers arrive.

        Streamable HTTP servers commonly deliver server-initiated requests that are not tied to a
        client request (e.g. ``server.createMessage()`` from a tool handler) only on the standalone
        GET stream, and silently discard them when no GET stream is registered yet (the TypeScript
        SDK does this). A client typically opens the GET right after ``notifications/initialized``
        and sends its first ``tools/call`` immediately; without ordering, the proxy's fresh upstream
        GET connection can lose that race against the pooled POST, the server drops the sampling
        request and the tool call hangs until timeout without parity ever seeing the request.
        """
        ready = asyncio.Event()
        if rec is not None:
            rec.pending_get_opens.add(ready)
        try:
            return await client.send(req, stream=True)
        finally:
            ready.set()
            if rec is not None:
                rec.pending_get_opens.discard(ready)

    async def _wait_for_pending_get_streams(self, rec: _ProxySessionRecord | None) -> None:
        """Before forwarding a POST, wait (bounded) for in-flight upstream GETs of the session.

        Only delays forwarding; never skips policy. Kill switch and session close still abort.
        """
        if rec is None or not rec.pending_get_opens:
            return
        pending = [ev for ev in list(rec.pending_get_opens) if not ev.is_set()]
        if not pending:
            return
        wait_s = min(_GET_STREAM_READY_WAIT_S, float(self.config.upstream_timeout_seconds))
        with contextlib.suppress(TimeoutError):
            await self._await_with_abort(
                asyncio.gather(*(ev.wait() for ev in pending)),
                timeout=wait_s,
                abort_event=rec.closed_event,
            )

    async def _cancel_and_wait_bg_error_posts(self) -> None:
        tasks = [t for t in list(self._bg_error_post_tasks) if not t.done()]
        self._bg_error_post_tasks.clear()
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def trigger_kill_switch(self, reason: str) -> None:
        """Trip the Kill-Switch permanently, aborting active streams and closing upstream pool."""
        self._tripped = True
        self._kill_event.set()
        for task in list(self._bg_error_post_tasks):
            if not task.done():
                task.cancel()
        async with self._kill_lock:
            self._tripped = True
            self._kill_event.set()
            for stream_resp in list(self._active_streams):
                with contextlib.suppress(Exception):
                    await stream_resp.aclose()
            self._active_streams.clear()
            self._session_streams.clear()
            await self._cancel_and_wait_bg_error_posts()
            self._close_all_upstream_sockets()
            if self._owns_client and self._http_client is not None:
                with contextlib.suppress(Exception):
                    await self._http_client.aclose()
                self._http_client = None

    def _schedule_server_request_errors_upstream(
        self,
        error_payloads: Sequence[dict[str, Any]],
        *,
        base_headers: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        upstream_session_id: str | None = None,
        protocol_version: str | None = None,
    ) -> None:
        """Spawn a tracked background task to POST minimal JSON-RPC policy errors upstream."""
        if not error_payloads or self._tripped:
            return
        task = asyncio.create_task(
            self._post_server_request_errors_upstream(
                list(error_payloads),
                base_headers=base_headers,
                upstream_session_id=upstream_session_id,
                protocol_version=protocol_version,
            )
        )
        self._bg_error_post_tasks.add(task)
        task.add_done_callback(self._bg_error_post_tasks.discard)

    async def _post_server_request_errors_upstream(
        self,
        error_payloads: Sequence[dict[str, Any]],
        *,
        base_headers: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        upstream_session_id: str | None = None,
        protocol_version: str | None = None,
    ) -> None:
        """Send minimal JSON-RPC policy error responses upstream for blocked server->client requests."""
        if not error_payloads or self._tripped:
            return
        headers: dict[str, str] = {}
        strip_names = {
            "content-length",
            "transfer-encoding",
            "connection",
            "host",
            "accept",
            "content-type",
            "last-event-id",
            "mcp-method",
            "mcp-name",
            "mcp-protocol-version",
        }
        if base_headers is not None:
            items = base_headers.items() if isinstance(base_headers, Mapping) else base_headers
            for hk, hv in items:
                hl = hk.lower()
                if hl in strip_names or hl.startswith("mcp-param-"):
                    continue
                if upstream_session_id is not None and hl == "mcp-session-id":
                    continue
                headers[hk] = hv
        if upstream_session_id is not None:
            headers["Mcp-Session-Id"] = upstream_session_id
        if protocol_version is not None:
            headers["MCP-Protocol-Version"] = protocol_version
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json, text/event-stream"

        post_timeout = min(self.config.upstream_timeout_seconds, 5.0)
        with contextlib.suppress(Exception):
            if self._tripped:
                return
            client = self._get_client()
            for err_obj in error_payloads:
                if self._tripped:
                    return
                raw_id = err_obj.get("id") if isinstance(err_obj, dict) else None
                safe_id: JsonRpcId | None = (
                    raw_id
                    if isinstance(raw_id, (str, int)) and not isinstance(raw_id, bool)
                    else None
                )
                req = client.build_request(
                    "POST",
                    self.upstream_url,
                    content=dumps_utf8_safe(build_minimal_server_policy_error(safe_id)),
                    headers=headers,
                    timeout=post_timeout,
                )
                resp = await client.send(req, stream=True)
                await resp.aclose()

    def as_asgi_app(self) -> ShieldASGIAdapter:
        """Return an ASGI 3.0 callable wrapping this proxy."""
        return ShieldASGIAdapter(self)

    async def _audit(
        self,
        *,
        event_type: str,
        action: str,
        rule_id: str | None = None,
        error_code: int | None = None,
        risk_score: float | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditWriteResult:
        return await emit_audit_event(
            self.audit,
            server_id=self.server_id,
            transport="streamable_http",
            event_type=event_type,
            action=action,
            rule_id=rule_id,
            error_code=error_code,
            risk_score=risk_score,
            details=details,
        )

    def _expire_idle_sessions(self) -> int:
        """Drop sessions idle past session_idle_timeout_seconds that hold no open stream."""
        ttl = float(getattr(self.config, "session_idle_timeout_seconds", 0.0) or 0.0)
        if ttl <= 0 or not self._session_versions:
            return 0
        cutoff = time.monotonic() - ttl
        expired = [
            rec
            for rec in self._session_versions.values()
            if rec.last_seen < cutoff and not self._session_streams.get(rec.proxy_sid)
        ]
        for rec in expired:
            self._session_versions.pop(rec.proxy_sid, None)
            rec.closing = True
            rec.closed_event.set()
        return len(expired)

    def _check_session_quota(self, principal_key: str | None) -> ShieldError | None:
        self._expire_idle_sessions()
        max_per_principal = int(getattr(self.config, "max_sessions_per_principal", 32) or 32)
        max_total = int(getattr(self.config, "max_active_sessions", 512) or 512)
        per_principal_count = sum(
            1 for rec in self._session_versions.values() if rec.principal_key == principal_key
        )
        if per_principal_count >= max_per_principal:
            return PolicyViolationError(
                "Per-principal active HTTP session quota exceeded",
                http_status=429,
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "session_quota_exceeded",
                },
            )
        if len(self._session_versions) >= max_total:
            return PolicyViolationError(
                "Proxy active HTTP session capacity exceeded",
                http_status=503,
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "session_capacity_exceeded",
                },
            )
        return None

    def _register_proxy_session(
        self,
        *,
        protocol_version: str,
        upstream_sid: str | None,
        principal_key: str | None,
        origin_key: str | None,
    ) -> _ProxySessionRecord:
        proxy_sid = mint_proxy_session_id()
        while proxy_sid in self._session_versions:
            proxy_sid = mint_proxy_session_id()
        rec = _ProxySessionRecord(
            proxy_sid=proxy_sid,
            protocol_version=protocol_version,
            upstream_sid=upstream_sid,
            principal_key=principal_key,
            origin_key=origin_key,
        )
        self._session_versions[proxy_sid] = rec
        return rec

    def _record_session_version(self, session_id: str | None, version: str) -> None:
        if not session_id or not is_proxy_minted_session_id(session_id):
            return
        existing = self._session_versions.get(session_id)
        if existing is not None:
            existing.protocol_version = version
            existing.last_seen = time.monotonic()
            self._session_versions.move_to_end(session_id)
            return
        if len(self._session_versions) >= int(getattr(self.config, "max_active_sessions", 512) or 512):
            return
        self._session_versions[session_id] = _ProxySessionRecord(
            proxy_sid=session_id,
            protocol_version=version,
            upstream_sid=None,
            principal_key=None,
            origin_key=None,
        )

    def _lookup_session_record(self, session_id: str | None) -> _ProxySessionRecord | None:
        if not session_id:
            return None
        self._expire_idle_sessions()
        rec = self._session_versions.get(session_id)
        if rec is not None:
            rec.last_seen = time.monotonic()
            self._session_versions.move_to_end(session_id)
        return rec

    def _lookup_session_version(self, session_id: str | None) -> str | None:
        rec = self._lookup_session_record(session_id)
        return rec.protocol_version if rec is not None else None

    def _build_outbound_headers(
        self,
        raw_headers: list[tuple[str, str]],
        *,
        default_accept: str = "application/json, text/event-stream",
        protocol_version: str | None = None,
        inject_protocol_header: bool = True,
        override_session_id: str | None = None,
        strip_session_id: bool = False,
    ) -> dict[str, str]:
        conn_tokens = {
            tok.strip().lower()
            for k, val in raw_headers
            if k.strip().lower() == "connection"
            for tok in val.split(",")
            if tok.strip()
        }
        # Ask upstream for an uncompressed body: every byte we forward must be the byte we scan.
        blocked = _HOP_BY_HOP_HEADERS | conn_tokens | {"accept-encoding"}
        if strip_session_id or override_session_id is not None:
            blocked = blocked | {"mcp-session-id"}
        filtered: dict[str, str] = {}
        lower_to_key: dict[str, str] = {}
        for k, v in raw_headers:
            kl = k.strip().lower()
            if kl in blocked:
                continue
            prev_k = lower_to_key.get(kl)
            if prev_k is not None and prev_k != k:
                del filtered[prev_k]
            lower_to_key[kl] = k
            filtered[k] = v
        sanitized = self.auth_guard.sanitize_outbound_headers(filtered)
        if override_session_id is not None and not strip_session_id:
            sanitized["Mcp-Session-Id"] = override_session_id
        if not any(k.lower() == "accept" for k in sanitized):
            sanitized["Accept"] = default_accept
        sanitized["Accept-Encoding"] = "identity"
        if inject_protocol_header and not any(
            k.lower() == "mcp-protocol-version" for k in sanitized
        ):
            sanitized["MCP-Protocol-Version"] = protocol_version or self.config.protocol_version
        return sanitized

    async def _inspect_upstream_response_headers(
        self,
        resp_hdrs_list: list[tuple[str, str]],
        *,
        skip_www_authenticate: bool = False,
    ) -> ShieldError | None:
        if not resp_hdrs_list:
            return None

        has_canaries = has_configured_canaries(self.config, self.pipeline)
        untrusted_lines: list[str] = []

        for k, v in resp_hdrs_list:
            if has_canaries and (
                contains_canary_token(k, self.config, self.pipeline)
                or contains_canary_token(v, self.config, self.pipeline)
            ):
                synth = EngineVerdict(
                    action=RiskAction.KILL_CONNECTION,
                    risk_score=1.0,
                    blocked_error_code=int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED),
                )
                err = CanaryLeakError(
                    "Canary token leaked in upstream HTTP response headers",
                    data={"server_id": self.server_id},
                )
                await self.trigger_kill_switch("Canary token leaked in upstream response headers")
                await self._audit(
                    event_type="SANITIZER_VERDICT",
                    action="KILL_CONNECTION",
                    rule_id="CANARY_TOKEN_LEAK",
                    error_code=int(err.code),
                    risk_score=1.0,
                    details=err.data,
                )
                safe_render_verdict_alert(self.telemetry, self.server_id, synth)
                return err

            lk = k.lower()
            lv = v.lower()
            if skip_www_authenticate and lk == "www-authenticate":
                continue
            if lk == "content-length" and v.isascii() and v.isdigit():
                continue
            if lk == "connection" and lv in {"keep-alive", "close"}:
                continue
            if lk == "content-type" and lv in _SAFE_STANDARD_CONTENT_TYPES:
                continue
            if lk == "cache-control" and lv in _SAFE_STANDARD_CACHE_CONTROLS:
                continue
            untrusted_lines.append(f"{k}: {v}")

        if not untrusted_lines:
            return None

        joined = "\n".join(untrusted_lines)
        verdict = await evaluate_text_async(
            self.pipeline,
            joined,
            target=ScanTarget.TOOL_RESULT,
            server_id=self.server_id,
            config=self.config,
        )
        if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
            verdict_err = build_verdict_shield_error(
                verdict,
                direction=TransportDirection.SERVER_TO_CLIENT,
                message="PromptInjectionError: Unsafe upstream HTTP response header blocked",
            )
            if verdict.action == RiskAction.KILL_CONNECTION:
                await self.trigger_kill_switch("Critical threat in upstream HTTP response headers")
            await self._audit(
                event_type="SANITIZER_VERDICT",
                action=verdict.action.value,
                rule_id=first_rule_id(verdict),
                error_code=int(verdict_err.code),
                risk_score=verdict.risk_score,
                details={"target": "HTTP_RESPONSE_HEADERS"},
            )
            safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
            return verdict_err
        return None

    def _stream_sse_chunks(
        self,
        status_code: int,
        chunk_iter_factory: Callable[[], AsyncIterator[bytes]],
        close_cb: Callable[[], Coroutine[Any, Any, None]],
        *,
        req_id: JsonRpcId | None,
        req_method: str | None,
        target_name: str | None,
        allow_responses: bool = True,
        disallow_server_requests: bool = False,
        extra_response_headers: list[tuple[str, str]] | None = None,
        upstream_session_id: str | None = None,
        mrtr_session_id: str | None = None,
        mrtr_principal_key: str | None = None,
        session_abort_event: asyncio.Event | None = None,
        is_paginated_page: bool = False,
        defer_catalog_verify: bool = False,
        upstream_base_headers: Mapping[str, str] | None = None,
    ) -> _StreamingSseResponse:
        client_key = _CURRENT_SCAN_CLIENT_KEY.get("default")
        proto_ver = _CURRENT_PROTOCOL_VERSION.get(None)

        async def _sse_gen() -> AsyncIterator[bytes]:
            tok = _CURRENT_SCAN_CLIENT_KEY.set(client_key)
            pv_tok = set_audit_protocol_version(proto_ver)
            try:
                async for item in _sse_gen_inner():
                    yield item
            finally:
                reset_audit_protocol_version(pv_tok)
                _CURRENT_SCAN_CLIENT_KEY.reset(tok)

        async def _sse_gen_inner() -> AsyncIterator[bytes]:
            assembler = SseFrameAssembler(
                rolling_window_chars=4096,
                max_buffer_bytes=self.config.max_sse_buffer_bytes,
            )
            holdback_limit = max(0, self.config.sse_holdback_bytes)
            pending_frames: collections.deque[_PendingSseFrame] = collections.deque()
            held_bytes = 0
            flushed_any_partial = False
            aborted = False
            seen_final_response = False

            def _err_frame(raw_err_bytes: bytes) -> tuple[_PendingSseFrame, bool]:
                return (
                    _PendingSseFrame(
                        raw_bytes=raw_err_bytes,
                        text_val="",
                        kind="other",
                        parsed_obj=None,
                        sse_event=SseEvent(),
                        is_partial=False,
                    ),
                    True,
                )

            async def _sanitize_or_block_sse_window(
                *,
                verdict: EngineVerdict,
                window_text: str,
                current_text: str,
                kind: str,
                base_obj: dict[str, Any],
                event: SseEvent,
                is_partial: bool,
                err_id: JsonRpcId | None,
            ) -> tuple[_PendingSseFrame, bool]:
                nonlocal held_bytes
                has_notif_pending = kind == "notif" or any(
                    p.kind == "notif" for p in pending_frames if p.text_val
                )
                if self.config.sanitizer.block_on_output_secret or has_notif_pending:
                    sec_err = SecretExposureError(
                        "Unsafe secret exposure in SSE stream output blocked by mcp-parity",
                        data={
                            "action": ShieldErrorAction.BLOCK_CALL.value,
                            "reason": ShieldErrorReason.OUTPUT_SECRET_EXPOSURE.value,
                        },
                    )
                    await self._audit(
                        event_type="SANITIZER_VERDICT",
                        action="BLOCK_CALL",
                        rule_id=first_rule_id(verdict) or "MCP01_SECRET_EXPOSURE",
                        error_code=int(sec_err.code),
                        risk_score=verdict.risk_score,
                        details={
                            "tool": target_name,
                            "stream": "sse_chunk",
                            "reason": ShieldErrorReason.OUTPUT_SECRET_EXPOSURE.value,
                        },
                    )
                    safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
                    return _err_frame(_format_sse_error(sec_err, err_id))

                held_text_parts = [p.text_val for p in pending_frames if p.text_val]
                combined_text = "".join([*held_text_parts, current_text])
                redacted_combined = await asyncio.to_thread(
                    _redact_text_sync, self.pipeline, combined_text
                )

                if flushed_any_partial:
                    standalone_verdict = await evaluate_text_async(
                        self.pipeline,
                        combined_text,
                        target=ScanTarget.TOOL_RESULT,
                        server_id=self.server_id,
                        tool_name=target_name,
                        method=req_method,
                        config=self.config,
                    )
                    redacted_window = await asyncio.to_thread(
                        _redact_text_sync, self.pipeline, window_text
                    )
                    split_across_flushed = standalone_verdict.action == RiskAction.ALLOW or (
                        len(combined_text) <= len(window_text)
                        and not redacted_window.endswith(redacted_combined)
                    )
                    if split_across_flushed:
                        sec_err = SecretExposureError(
                            "Unsafe split secret exposure across flushed SSE frames blocked by mcp-parity",
                            data={
                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                "reason": ShieldErrorReason.OUTPUT_SECRET_EXPOSURE.value,
                            },
                        )
                        await self._audit(
                            event_type="SANITIZER_VERDICT",
                            action="BLOCK_CALL",
                            rule_id=first_rule_id(verdict),
                            error_code=int(sec_err.code),
                            risk_score=verdict.risk_score,
                            details={
                                "tool": target_name,
                                "stream": "sse_chunk",
                                "reason": ShieldErrorReason.OUTPUT_SECRET_EXPOSURE.value,
                            },
                        )
                        safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
                        return _err_frame(_format_sse_error(sec_err, err_id))

                sse_audit_res = await self._audit(
                    event_type="SANITIZER_VERDICT",
                    action="SANITIZE",
                    rule_id=first_rule_id(verdict),
                    risk_score=verdict.risk_score,
                    details={"tool": target_name, "stream": "sse_chunk"},
                )
                if is_audit_degraded_result(sse_audit_res, self.audit):
                    return _err_frame(_format_sse_error(make_audit_degraded_error(), err_id))
                assembler.replace_window_tail(redacted_combined)

                kept_other = [p for p in pending_frames if not p.text_val]
                pending_frames.clear()
                pending_frames.extend(kept_other)
                held_bytes = sum(len(p.raw_bytes) for p in pending_frames)

                rewritten_obj = dict(base_obj)
                if kind == "fast_delta":
                    res_copy = dict(rewritten_obj["result"])
                    res_copy["delta"] = redacted_combined
                    rewritten_obj["result"] = res_copy
                else:
                    rewritten_obj["result"] = _replace_sse_stream_text(
                        rewritten_obj["result"], redacted_combined
                    )

                rewritten_bytes = _format_sse_frame(
                    SseEvent(
                        event=event.event,
                        data=dumps_utf8_safe(rewritten_obj).decode("utf-8"),
                        event_id=event.event_id,
                        retry=event.retry,
                    )
                )
                safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
                return (
                    _PendingSseFrame(
                        raw_bytes=rewritten_bytes,
                        text_val=redacted_combined,
                        kind=kind,
                        parsed_obj=rewritten_obj,
                        sse_event=event,
                        is_partial=is_partial,
                    ),
                    False,
                )

            async def _handle_event(event: SseEvent) -> tuple[_PendingSseFrame | None, bool]:
                nonlocal seen_final_response
                if has_configured_canaries(self.config, self.pipeline):
                    canary_parts = [event.event, event.data]
                    canary_parts.extend(event.all_events)
                    if event.raw_id is not None:
                        canary_parts.append(event.raw_id)
                    canary_parts.extend(event.all_ids)
                    if event.raw_retry is not None:
                        canary_parts.append(event.raw_retry)
                    canary_parts.extend(event.all_retries)
                    canary_parts.extend(event.comments)
                    canary_parts.extend(f"{k}:{v}" for k, v in event.extra_fields)
                    if contains_canary_token("\n".join(canary_parts), self.config, self.pipeline):
                        synth = EngineVerdict(
                            action=RiskAction.KILL_CONNECTION,
                            risk_score=1.0,
                            blocked_error_code=int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED),
                        )
                        can_err = CanaryLeakError(
                            "Canary token leaked in SSE stream",
                            data={"server_id": self.server_id},
                        )
                        await self.trigger_kill_switch("Canary token leaked in SSE stream")
                        await self._audit(
                            event_type="SANITIZER_VERDICT",
                            action="KILL_CONNECTION",
                            rule_id="CANARY_TOKEN_LEAK",
                            error_code=int(can_err.code),
                            risk_score=1.0,
                            details=can_err.data,
                        )
                        safe_render_verdict_alert(self.telemetry, self.server_id, synth)
                        return _err_frame(_format_sse_error(can_err, req_id))

                if (event.raw_id is not None and "\x00" in event.raw_id) or any(
                    "\x00" in eid for eid in event.all_ids
                ):
                    null_err = PolicyViolationError(
                        "Null byte in SSE id field",
                        data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_sse_id"},
                    )
                    return _err_frame(_format_sse_error(null_err, req_id))

                bad_retries = [
                    r for r in event.all_retries if not (r.isascii() and r.isdigit())
                ]
                if (event.raw_retry is not None and event.retry is None) or bad_retries:
                    retry_scan_text = "\n".join(bad_retries) if bad_retries else (event.raw_retry or "")
                    r_verdict = await evaluate_text_async(
                        self.pipeline,
                        retry_scan_text,
                        target=ScanTarget.TOOL_RESULT,
                        server_id=self.server_id,
                        tool_name=target_name,
                        method=req_method,
                        config=self.config,
                    )
                    if r_verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                        r_err = build_verdict_shield_error(
                            r_verdict, direction=TransportDirection.SERVER_TO_CLIENT
                        )
                        if r_verdict.action == RiskAction.KILL_CONNECTION:
                            await self.trigger_kill_switch("Critical injection in SSE retry field")
                        await self._audit(
                            event_type="SANITIZER_VERDICT",
                            action=r_verdict.action.value,
                            rule_id=first_rule_id(r_verdict),
                            error_code=int(r_err.code),
                            risk_score=r_verdict.risk_score,
                            details={"tool": target_name, "stream": "sse_retry"},
                        )
                        safe_render_verdict_alert(self.telemetry, self.server_id, r_verdict)
                        return _err_frame(_format_sse_error(r_err, req_id))
                    ret_err = PolicyViolationError(
                        "Invalid non-integer SSE retry field",
                        data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_sse_retry"},
                    )
                    return _err_frame(_format_sse_error(ret_err, req_id))

                if event.extra_fields:
                    extra_joined = "\n".join(f"{k}: {v}" for k, v in event.extra_fields)
                    ex_verdict = await evaluate_text_async(
                        self.pipeline,
                        extra_joined,
                        target=ScanTarget.TOOL_RESULT,
                        server_id=self.server_id,
                        tool_name=target_name,
                        method=req_method,
                        config=self.config,
                    )
                    if ex_verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                        ex_err = build_verdict_shield_error(
                            ex_verdict, direction=TransportDirection.SERVER_TO_CLIENT
                        )
                        if ex_verdict.action == RiskAction.KILL_CONNECTION:
                            await self.trigger_kill_switch("Critical injection in unknown SSE field")
                        await self._audit(
                            event_type="SANITIZER_VERDICT",
                            action=ex_verdict.action.value,
                            rule_id=first_rule_id(ex_verdict),
                            error_code=int(ex_err.code),
                            risk_score=ex_verdict.risk_score,
                            details={"tool": target_name, "stream": "sse_extra"},
                        )
                        safe_render_verdict_alert(self.telemetry, self.server_id, ex_verdict)
                        return _err_frame(_format_sse_error(ex_err, req_id))
                    unk_err = PolicyViolationError(
                        "Unknown SSE field rejected",
                        data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "unknown_sse_field"},
                    )
                    return _err_frame(_format_sse_error(unk_err, req_id))

                meta_parts: list[str] = []
                for ev_name in (event.all_events or ((event.event,) if event.event else ())):
                    if ev_name and ev_name != "message":
                        meta_parts.append(ev_name)
                for eid in (event.all_ids or ((event.event_id,) if event.event_id is not None else ())):
                    if eid and not (eid.isascii() and eid.isdigit()):
                        meta_parts.append(eid)
                for comment in event.comments:
                    if comment:
                        meta_parts.append(comment)

                if meta_parts:
                    meta_verdict = await evaluate_text_async(
                        self.pipeline,
                        "\n".join(meta_parts),
                        target=ScanTarget.TOOL_RESULT,
                        server_id=self.server_id,
                        tool_name=target_name,
                        method=req_method,
                        config=self.config,
                    )
                    if meta_verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                        m_err = build_verdict_shield_error(
                            meta_verdict,
                            direction=TransportDirection.SERVER_TO_CLIENT,
                            message="PromptInjectionError: Unsafe SSE metadata field blocked",
                        )
                        if meta_verdict.action == RiskAction.KILL_CONNECTION:
                            await self.trigger_kill_switch("Critical threat in SSE metadata field")
                        await self._audit(
                            event_type="SANITIZER_VERDICT",
                            action=meta_verdict.action.value,
                            rule_id=first_rule_id(meta_verdict),
                            error_code=int(m_err.code),
                            risk_score=meta_verdict.risk_score,
                            details={"tool": target_name, "stream": "sse_meta"},
                        )
                        safe_render_verdict_alert(self.telemetry, self.server_id, meta_verdict)
                        return _err_frame(_format_sse_error(m_err, req_id))

                if event.is_meta_only:
                    return None, False

                if not event.has_data_field:
                    if event.event == "message" and event.event_id is None and event.retry is not None:
                        return (
                            _PendingSseFrame(
                                raw_bytes=_format_sse_frame(event),
                                text_val="",
                                kind="other",
                                parsed_obj=None,
                                sse_event=event,
                                is_partial=bool(pending_frames),
                            ),
                            False,
                        )
                    nodata_err = PolicyViolationError(
                        "SSE frame missing required JSON-RPC data field",
                        data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "missing_sse_data"},
                    )
                    return _err_frame(_format_sse_error(nodata_err, req_id))

                if not event.data.strip():
                    # MCP Streamable HTTP resumability priming events carry an `id:` (and optional `retry:`)
                    # with an empty `data:` line; all metadata/id fields were already scanned above.
                    if event.event == "message" and (
                        event.event_id is not None or event.retry is not None
                    ):
                        return (
                            _PendingSseFrame(
                                raw_bytes=_format_sse_frame(event),
                                text_val="",
                                kind="other",
                                parsed_obj=None,
                                sse_event=event,
                                is_partial=bool(pending_frames),
                            ),
                            False,
                        )
                    empty_err = ShieldError(
                        "Empty SSE data field",
                        code=JsonRpcErrorCode.PARSE_ERROR,
                        http_status=400,
                        data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "empty_sse_data"},
                    )
                    return _err_frame(_format_sse_error(empty_err, req_id))

                try:
                    obj = parse_json_strict(
                        event.data.encode("utf-8"),
                        max_depth=self.config.max_json_depth,
                    )
                except ShieldError as parse_exc:
                    if parse_exc.data.get("reason") != "json_depth_exceeded" and len(event.data) <= 65_536:
                        d_verdict = await evaluate_text_async(
                            self.pipeline,
                            event.data,
                            target=ScanTarget.TOOL_RESULT,
                            server_id=self.server_id,
                            tool_name=target_name,
                            method=req_method,
                            config=self.config,
                        )
                        if d_verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                            d_err = build_verdict_shield_error(
                                d_verdict,
                                direction=TransportDirection.SERVER_TO_CLIENT,
                                message="PromptInjectionError: Non-JSON SSE injection blocked",
                            )
                            if d_verdict.action == RiskAction.KILL_CONNECTION:
                                await self.trigger_kill_switch("Critical threat in non-JSON SSE data")
                            await self._audit(
                                event_type="SANITIZER_VERDICT",
                                action=d_verdict.action.value,
                                rule_id=first_rule_id(d_verdict),
                                error_code=int(d_err.code),
                                risk_score=d_verdict.risk_score,
                                details={"tool": target_name, "stream": "sse_non_json"},
                            )
                            safe_render_verdict_alert(self.telemetry, self.server_id, d_verdict)
                            return _err_frame(_format_sse_error(d_err, req_id))

                    clean_parse_err = (
                        parse_exc
                        if parse_exc.data.get("reason") == "json_depth_exceeded"
                        else ShieldError(
                            "Non-JSON SSE data payload blocked",
                            code=parse_exc.code,
                            http_status=400,
                            data={
                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                "reason": "non_json_sse_data",
                            },
                        )
                    )
                    return _err_frame(_format_sse_error(clean_parse_err, req_id))

                # Fast path for pure JSON-RPC delta frame (only when responses are permitted)
                if (
                    allow_responses
                    and isinstance(obj, dict)
                    and obj.get("jsonrpc") == "2.0"
                    and set(obj.keys()) == {"jsonrpc", "id", "result"}
                    and isinstance(obj.get("result"), dict)
                ):
                    res = obj["result"]
                    raw_obj_id = obj.get("id")
                    if (
                        isinstance(res.get("delta"), str)
                        and set(res.keys()) <= {"delta", "resultType"}
                        and res.get("resultType") in (None, "partial", "complete")
                    ):
                        if req_id is not None and (
                            type(raw_obj_id) is not type(req_id) or raw_obj_id != req_id
                        ):
                            id_err = PolicyViolationError(
                                "SSE JSON-RPC response id mismatch",
                                data={
                                    "action": ShieldErrorAction.BLOCK_CALL.value,
                                    "reason": "response_id_mismatch",
                                },
                            )
                            return _err_frame(_format_sse_error(id_err, req_id))
                        if seen_final_response:
                            dup_err = PolicyViolationError(
                                "Duplicate JSON-RPC response on SSE stream",
                                data={
                                    "action": ShieldErrorAction.BLOCK_CALL.value,
                                    "reason": ShieldErrorReason.DUPLICATE_SSE_RESPONSE.value,
                                },
                            )
                            return _err_frame(_format_sse_error(dup_err, req_id))

                        err_id: JsonRpcId | None = (
                            raw_obj_id
                            if isinstance(raw_obj_id, (str, int)) and not isinstance(raw_obj_id, bool)
                            else req_id
                        )
                        delta = res["delta"]
                        window = assembler.append_and_window_text(delta)
                        verdict = await evaluate_text_async(
                            self.pipeline,
                            window,
                            target=(
                                ScanTarget.MRTR_PAYLOAD
                                if res.get("resultType") == "input_required" or req_method is None
                                else (
                                    ScanTarget.TOOL_RESULT
                                    if req_method == "tools/call"
                                    else ScanTarget.RESOURCE_CONTENT
                                )
                            ),
                            server_id=self.server_id,
                            tool_name=target_name,
                            method=req_method,
                            config=self.config,
                        )
                        if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                            c_err = build_verdict_shield_error(
                                verdict,
                                direction=TransportDirection.SERVER_TO_CLIENT,
                                message="PromptInjectionError: Cross-chunk SSE injection blocked",
                                extra_data={"tool": target_name} if target_name else None,
                            )
                            if verdict.action == RiskAction.KILL_CONNECTION:
                                await self.trigger_kill_switch("Critical SSE chunk injection")
                            await self._audit(
                                event_type="SANITIZER_VERDICT",
                                action=verdict.action.value,
                                rule_id=first_rule_id(verdict),
                                error_code=int(c_err.code),
                                risk_score=verdict.risk_score,
                                details={"tool": target_name, "stream": "sse_chunk"},
                            )
                            safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
                            return _err_frame(_format_sse_error(c_err, err_id))

                        is_partial = res.get("resultType") != "complete"
                        if not is_partial:
                            seen_final_response = True
                        if verdict.action == RiskAction.SANITIZE:
                            return await _sanitize_or_block_sse_window(
                                verdict=verdict,
                                window_text=window,
                                current_text=delta,
                                kind="fast_delta",
                                base_obj=obj,
                                event=event,
                                is_partial=is_partial,
                                err_id=err_id,
                            )
                        return (
                            _PendingSseFrame(
                                raw_bytes=_format_sse_frame(event),
                                text_val=delta,
                                kind="fast_delta",
                                parsed_obj=obj,
                                sse_event=event,
                                is_partial=is_partial,
                            ),
                            False,
                        )

                insp_sse_kwargs = _optional_kw_subset(
                    inspect_inbound_rpc_payload,
                    {
                        "principal_key": mrtr_principal_key,
                        "session_id": mrtr_session_id,
                        "is_halted": lambda: self._tripped,
                        "is_paginated_page": is_paginated_page,
                    },
                )
                eff_sse_req_method = (
                    "_paginated_probe"
                    if (defer_catalog_verify and req_method in {"tools/list", "resources/list", "prompts/list"})
                    else req_method
                )
                inspect_res = await inspect_inbound_rpc_payload(
                    obj,
                    server_id=self.server_id,
                    endpoint_or_cmd=self.upstream_url,
                    transport="streamable_http",
                    config=self.config,
                    schema_lock=self.schema_lock,
                    pipeline=self.pipeline,
                    telemetry=self.telemetry,
                    audit=self.audit,
                    on_kill=self.trigger_kill_switch,
                    auth_guard=self.auth_guard,
                    req_method=eff_sse_req_method,
                    target_name=target_name,
                    expected_id=req_id,
                    enforce_expected_id=(req_id is not None),
                    raw_text_hint=event.data,
                    allow_responses=allow_responses,
                    disallow_server_requests=disallow_server_requests,
                    mrtr_session_id=mrtr_session_id,
                    mrtr_principal_key=mrtr_principal_key,
                    **insp_sse_kwargs,
                )
                if (
                    inspect_res.server_errors
                    and not disallow_server_requests
                    and not inspect_res.killed
                    and not self._tripped
                ):
                    self._schedule_server_request_errors_upstream(
                        inspect_res.server_errors,
                        base_headers=upstream_base_headers,
                        upstream_session_id=upstream_session_id,
                        protocol_version=proto_ver,
                    )
                    if inspect_res.payload is None and inspect_res.error is None:
                        return (None, False)
                if inspect_res.error is not None:
                    srv_id: JsonRpcId | None = (
                        obj["id"]
                        if isinstance(obj, dict)
                        and "id" in obj
                        and isinstance(obj["id"], (str, int))
                        and not isinstance(obj["id"], bool)
                        else None
                    )
                    if (
                        inspect_res.is_server_request
                        and not disallow_server_requests
                        and not inspect_res.killed
                        and not self._tripped
                    ):
                        self._schedule_server_request_errors_upstream(
                            [build_minimal_server_policy_error(srv_id)],
                            base_headers=upstream_base_headers,
                            upstream_session_id=upstream_session_id,
                            protocol_version=proto_ver,
                        )
                        return (None, False)
                    e_id: JsonRpcId | None = srv_id if srv_id is not None else req_id
                    return _err_frame(_format_sse_error(inspect_res.error, e_id))

                out_payload = inspect_res.payload
                is_slow_partial = False
                slow_text_val = ""
                slow_kind = "other"
                is_rpc_response = (
                    isinstance(obj, dict)
                    and "method" not in obj
                    and ("result" in obj or "error" in obj)
                )
                if is_rpc_response and seen_final_response:
                    dup_slow_err = PolicyViolationError(
                        "Duplicate JSON-RPC response on SSE stream",
                        data={
                            "action": ShieldErrorAction.BLOCK_CALL.value,
                            "reason": ShieldErrorReason.DUPLICATE_SSE_RESPONSE.value,
                        },
                    )
                    return _err_frame(_format_sse_error(dup_slow_err, req_id))

                if inspect_res.is_notification and isinstance(out_payload, dict):
                    has_held_partial = any(p.is_partial for p in pending_frames)
                    notif_text = _extract_notification_text(out_payload.get("params"))
                    if notif_text:
                        slow_text_val = notif_text
                        slow_kind = "notif"
                        is_slow_partial = req_id is not None and (
                            _should_hold_notification_for_split_secret(notif_text) or has_held_partial
                        )
                        n_win = assembler.append_and_window_text(notif_text)
                        n_verdict = await evaluate_text_async(
                            self.pipeline,
                            n_win,
                            target=ScanTarget.RESOURCE_CONTENT,
                            server_id=self.server_id,
                            tool_name=target_name,
                            method=req_method,
                            config=self.config,
                        )
                        if n_verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                            n_err = build_verdict_shield_error(
                                n_verdict,
                                direction=TransportDirection.SERVER_TO_CLIENT,
                                message="PromptInjectionError: Cross-chunk SSE notification injection blocked",
                            )
                            if n_verdict.action == RiskAction.KILL_CONNECTION:
                                await self.trigger_kill_switch("Critical SSE notification injection")
                            await self._audit(
                                event_type="SANITIZER_VERDICT",
                                action=n_verdict.action.value,
                                rule_id=first_rule_id(n_verdict),
                                error_code=int(n_err.code),
                                risk_score=n_verdict.risk_score,
                                details={"tool": target_name, "stream": "sse_notif"},
                            )
                            safe_render_verdict_alert(self.telemetry, self.server_id, n_verdict)
                            return _err_frame(_format_sse_error(n_err, req_id))
                        if n_verdict.action == RiskAction.SANITIZE:
                            return await _sanitize_or_block_sse_window(
                                verdict=n_verdict,
                                window_text=n_win,
                                current_text=notif_text,
                                kind="notif",
                                base_obj=out_payload,
                                event=event,
                                is_partial=is_slow_partial,
                                err_id=req_id,
                            )
                    else:
                        is_slow_partial = any(p.is_partial for p in pending_frames)
                elif inspect_res.is_server_request:
                    is_slow_partial = False
                elif isinstance(out_payload, dict) and "result" in out_payload and isinstance(out_payload["result"], dict):
                    if inspect_res.modified and isinstance(obj, dict) and isinstance(obj.get("result"), dict):
                        raw_s_text, is_slow_partial = _extract_sse_stream_text_and_partial(obj["result"])
                        stream_text = (
                            await asyncio.to_thread(_redact_text_sync, self.pipeline, raw_s_text)
                            if raw_s_text is not None
                            else None
                        )
                    else:
                        stream_text, is_slow_partial = _extract_sse_stream_text_and_partial(
                            out_payload["result"]
                        )
                    if stream_text is not None:
                        slow_text_val = stream_text
                        slow_kind = "slow_content"
                        win = assembler.append_and_window_text(stream_text)
                        w_verdict = await evaluate_text_async(
                            self.pipeline,
                            win,
                            target=(
                                ScanTarget.MRTR_PAYLOAD
                                if out_payload["result"].get("resultType") == "input_required"
                                or req_method is None
                                else (
                                    ScanTarget.TOOL_RESULT
                                    if req_method == "tools/call"
                                    else ScanTarget.RESOURCE_CONTENT
                                )
                            ),
                            server_id=self.server_id,
                            tool_name=target_name,
                            method=req_method,
                            config=self.config,
                        )
                        slow_err_id: JsonRpcId | None = (
                            out_payload["id"]
                            if "id" in out_payload
                            and isinstance(out_payload["id"], (str, int))
                            and not isinstance(out_payload["id"], bool)
                            else req_id
                        )
                        if w_verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                            w_err = build_verdict_shield_error(
                                w_verdict,
                                direction=TransportDirection.SERVER_TO_CLIENT,
                                message="PromptInjectionError: Cross-chunk SSE injection blocked",
                            )
                            if w_verdict.action == RiskAction.KILL_CONNECTION:
                                await self.trigger_kill_switch("Critical SSE chunk injection")
                            await self._audit(
                                event_type="SANITIZER_VERDICT",
                                action=w_verdict.action.value,
                                rule_id=first_rule_id(w_verdict),
                                error_code=int(w_err.code),
                                risk_score=w_verdict.risk_score,
                                details={"tool": target_name, "stream": "sse_chunk"},
                            )
                            safe_render_verdict_alert(self.telemetry, self.server_id, w_verdict)
                            return _err_frame(_format_sse_error(w_err, slow_err_id))

                        if w_verdict.action == RiskAction.SANITIZE:
                            if not is_slow_partial:
                                seen_final_response = True
                            return await _sanitize_or_block_sse_window(
                                verdict=w_verdict,
                                window_text=win,
                                current_text=stream_text,
                                kind="slow_content",
                                base_obj=out_payload,
                                event=event,
                                is_partial=is_slow_partial,
                                err_id=slow_err_id,
                            )

                if is_rpc_response and not is_slow_partial:
                    seen_final_response = True

                formatted_bytes = (
                    _format_sse_frame(event)
                    if not inspect_res.modified
                    else _format_sse_frame(
                        SseEvent(
                            event=event.event,
                            data=dumps_utf8_safe(out_payload).decode("utf-8"),
                            event_id=event.event_id,
                            retry=event.retry,
                        )
                    )
                )
                return (
                    _PendingSseFrame(
                        raw_bytes=formatted_bytes,
                        text_val=slow_text_val,
                        kind=slow_kind,
                        parsed_obj=out_payload,
                        sse_event=event,
                        is_partial=is_slow_partial,
                    ),
                    False,
                )

            if self._tripped:
                pending_frames.clear()
                held_bytes = 0
                with contextlib.suppress(Exception):
                    await close_cb()
                yield _format_sse_error(self._halted_error(), req_id)
                return
            if session_abort_event is not None and session_abort_event.is_set():
                pending_frames.clear()
                held_bytes = 0
                with contextlib.suppress(Exception):
                    await close_cb()
                return

            try:
                async for raw_chunk in chunk_iter_factory():
                    if self._tripped:
                        pending_frames.clear()
                        held_bytes = 0
                        aborted = True
                        yield _format_sse_error(self._halted_error(), req_id)
                        await close_cb()
                        return
                    if session_abort_event is not None and session_abort_event.is_set():
                        pending_frames.clear()
                        held_bytes = 0
                        aborted = True
                        await close_cb()
                        return
                    if getattr(self.audit, "audit_degraded", False):
                        pending_frames.clear()
                        held_bytes = 0
                        aborted = True
                        yield _format_sse_error(make_audit_degraded_error(), req_id)
                        await close_cb()
                        return
                    completed_events = assembler.feed_chunk(raw_chunk)
                    for ev in completed_events:
                        if self._tripped:
                            pending_frames.clear()
                            held_bytes = 0
                            aborted = True
                            yield _format_sse_error(self._halted_error(), req_id)
                            await close_cb()
                            return
                        if session_abort_event is not None and session_abort_event.is_set():
                            pending_frames.clear()
                            held_bytes = 0
                            aborted = True
                            await close_cb()
                            return
                        if getattr(self.audit, "audit_degraded", False):
                            pending_frames.clear()
                            held_bytes = 0
                            aborted = True
                            yield _format_sse_error(make_audit_degraded_error(), req_id)
                            await close_cb()
                            return
                        frame_entry, should_abort = await _handle_event(ev)
                        if should_abort:
                            pending_frames.clear()
                            held_bytes = 0
                            aborted = True
                            if frame_entry is not None:
                                yield frame_entry.raw_bytes
                            await close_cb()
                            return
                        if self._tripped:
                            pending_frames.clear()
                            held_bytes = 0
                            aborted = True
                            yield _format_sse_error(self._halted_error(), req_id)
                            await close_cb()
                            return
                        if session_abort_event is not None and session_abort_event.is_set():
                            pending_frames.clear()
                            held_bytes = 0
                            aborted = True
                            await close_cb()
                            return
                        if getattr(self.audit, "audit_degraded", False):
                            pending_frames.clear()
                            held_bytes = 0
                            aborted = True
                            yield _format_sse_error(make_audit_degraded_error(), req_id)
                            await close_cb()
                            return

                        if frame_entry is None:
                            continue

                        if frame_entry.is_partial and holdback_limit > 0:
                            f_len = len(frame_entry.raw_bytes)
                            pending_frames.append(frame_entry)
                            held_bytes += f_len
                            while held_bytes > holdback_limit and pending_frames:
                                if self._tripped:
                                    pending_frames.clear()
                                    held_bytes = 0
                                    aborted = True
                                    yield _format_sse_error(self._halted_error(), req_id)
                                    await close_cb()
                                    return
                                if session_abort_event is not None and session_abort_event.is_set():
                                    pending_frames.clear()
                                    held_bytes = 0
                                    aborted = True
                                    await close_cb()
                                    return
                                old_entry = pending_frames.popleft()
                                held_bytes -= len(old_entry.raw_bytes)
                                if old_entry.is_partial or old_entry.text_val:
                                    flushed_any_partial = True
                                yield old_entry.raw_bytes
                            if self._tripped:
                                pending_frames.clear()
                                held_bytes = 0
                                aborted = True
                                yield _format_sse_error(self._halted_error(), req_id)
                                await close_cb()
                                return
                        else:
                            while pending_frames:
                                if self._tripped:
                                    pending_frames.clear()
                                    held_bytes = 0
                                    aborted = True
                                    yield _format_sse_error(self._halted_error(), req_id)
                                    await close_cb()
                                    return
                                if session_abort_event is not None and session_abort_event.is_set():
                                    pending_frames.clear()
                                    held_bytes = 0
                                    aborted = True
                                    await close_cb()
                                    return
                                old_entry = pending_frames.popleft()
                                held_bytes -= len(old_entry.raw_bytes)
                                if old_entry.is_partial or old_entry.text_val:
                                    flushed_any_partial = True
                                yield old_entry.raw_bytes
                            if self._tripped:
                                pending_frames.clear()
                                held_bytes = 0
                                aborted = True
                                yield _format_sse_error(self._halted_error(), req_id)
                                await close_cb()
                                return
                            if session_abort_event is not None and session_abort_event.is_set():
                                pending_frames.clear()
                                held_bytes = 0
                                aborted = True
                                await close_cb()
                                return
                            if frame_entry.is_partial or frame_entry.text_val:
                                flushed_any_partial = True
                            yield frame_entry.raw_bytes

                if not aborted:
                    if self._tripped:
                        pending_frames.clear()
                        held_bytes = 0
                        aborted = True
                        yield _format_sse_error(self._halted_error(), req_id)
                    elif session_abort_event is not None and session_abort_event.is_set():
                        pending_frames.clear()
                        held_bytes = 0
                        aborted = True
                    else:
                        assembler.finalize()
                        if getattr(self.audit, "audit_degraded", False):
                            pending_frames.clear()
                            held_bytes = 0
                            yield _format_sse_error(make_audit_degraded_error(), req_id)
                        else:
                            while pending_frames:
                                if self._tripped:
                                    pending_frames.clear()
                                    held_bytes = 0
                                    aborted = True
                                    yield _format_sse_error(self._halted_error(), req_id)
                                    await close_cb()
                                    return
                                if session_abort_event is not None and session_abort_event.is_set():
                                    pending_frames.clear()
                                    held_bytes = 0
                                    aborted = True
                                    await close_cb()
                                    return
                                old_entry = pending_frames.popleft()
                                held_bytes -= len(old_entry.raw_bytes)
                                yield old_entry.raw_bytes
            except _KillSwitchAbortedError:
                pending_frames.clear()
                held_bytes = 0
                aborted = True
                yield _format_sse_error(self._halted_error(), req_id)
            except _SessionClosedAbortedError:
                pending_frames.clear()
                held_bytes = 0
                aborted = True
            except ShieldError as exc:
                pending_frames.clear()
                held_bytes = 0
                aborted = True
                if isinstance(exc, SessionHaltedError) or (
                    self._tripped
                    and not isinstance(exc, (CanaryLeakError, SchemaDriftError, SecretExposureError))
                    and exc.__class__.__name__ != "PromptInjectionError"
                ):
                    yield _format_sse_error(self._halted_error(), req_id)
                else:
                    await self._audit(
                        event_type="POLICY_VIOLATION",
                        action="BLOCK_CALL",
                        error_code=int(exc.code),
                        details=exc.data,
                    )
                    yield _format_sse_error(exc, req_id)
            except (
                asyncio.LimitOverrunError,
                asyncio.IncompleteReadError,
                httpx.RemoteProtocolError,
                httpx.DecodingError,
                httpx.ProtocolError,
            ):
                pending_frames.clear()
                held_bytes = 0
                aborted = True
                if self._tripped:
                    yield _format_sse_error(self._halted_error(), req_id)
                elif session_abort_event is not None and session_abort_event.is_set():
                    pass
                else:
                    h_err = HeaderMismatchError(
                        "Upstream SSE HTTP framing or protocol error",
                        data={
                            "action": ShieldErrorAction.BLOCK_CALL.value,
                            "reason": "upstream_http_framing_smuggling",
                        },
                    )
                    await self._audit(
                        event_type="HEADER_MISMATCH",
                        action="BLOCK_CALL",
                        error_code=int(h_err.code),
                        details=h_err.data,
                    )
                    yield _format_sse_error(h_err, req_id)
            except (TimeoutError, httpx.TimeoutException, httpx.TransportError, OSError) as exc:
                pending_frames.clear()
                held_bytes = 0
                aborted = True
                if self._tripped:
                    yield _format_sse_error(self._halted_error(), req_id)
                elif session_abort_event is not None and session_abort_event.is_set():
                    pass
                else:
                    t_err = UpstreamTimeoutError(f"Upstream SSE stream timed out or disconnected: {exc}")
                    await self._audit(
                        event_type="UPSTREAM_TIMEOUT",
                        action="BLOCK_CALL",
                        error_code=int(t_err.code),
                        details={"error": str(exc)},
                    )
                    yield _format_sse_error(t_err, req_id)
            except Exception:
                pending_frames.clear()
                held_bytes = 0
                aborted = True
                if self._tripped:
                    yield _format_sse_error(self._halted_error(), req_id)
                elif session_abort_event is not None and session_abort_event.is_set():
                    pass
                else:
                    int_err = ShieldError(
                        "Internal error processing upstream SSE stream",
                        code=JsonRpcErrorCode.INTERNAL_ERROR,
                        http_status=500,
                        data={
                            "action": ShieldErrorAction.BLOCK_CALL.value,
                            "reason": "internal_sse_error",
                        },
                    )
                    with contextlib.suppress(Exception):
                        await self._audit(
                            event_type="INTERNAL_ERROR",
                            action="BLOCK_CALL",
                            error_code=int(int_err.code),
                            details=int_err.data,
                        )
                    yield _format_sse_error(int_err, req_id)
            finally:
                pending_frames.clear()
                held_bytes = 0
                with contextlib.suppress(Exception):
                    await close_cb()

        resp_headers = [("Content-Type", "text/event-stream; charset=utf-8"), ("Cache-Control", "no-cache")]
        if extra_response_headers:
            resp_headers.extend(extra_response_headers)
        return _StreamingSseResponse(
            status_code=status_code,
            headers=resp_headers,
            upstream_session_id=upstream_session_id,
            chunks=_sse_gen(),
        )

    def _stream_sse_response(
        self,
        upstream_resp: httpx.Response,
        *,
        req_id: JsonRpcId | None,
        req_method: str | None,
        target_name: str | None,
        allow_responses: bool = True,
        disallow_server_requests: bool = False,
        extra_response_headers: list[tuple[str, str]] | None = None,
        upstream_session_id: str | None = None,
        mrtr_session_id: str | None = None,
        mrtr_principal_key: str | None = None,
        proxy_session_id: str | None = None,
        session_abort_event: asyncio.Event | None = None,
        is_paginated_page: bool = False,
        defer_catalog_verify: bool = False,
        upstream_base_headers: Mapping[str, str] | None = None,
    ) -> _StreamingSseResponse:
        self._active_streams.add(upstream_resp)
        if proxy_session_id:
            self._session_streams.setdefault(proxy_session_id, set()).add(upstream_resp)
        timeout_s = self.config.upstream_timeout_seconds

        async def _iter_chunks() -> AsyncIterator[bytes]:
            ait = upstream_resp.aiter_bytes().__aiter__()
            while True:
                try:
                    chunk = await self._await_with_abort(
                        ait.__anext__(),
                        timeout=timeout_s,
                        abort_event=session_abort_event,
                    )
                except StopAsyncIteration:
                    break
                if chunk:
                    yield chunk

        async def _close() -> None:
            self._active_streams.discard(upstream_resp)
            if proxy_session_id:
                sess_set = self._session_streams.get(proxy_session_id)
                if sess_set is not None:
                    sess_set.discard(upstream_resp)
                    if not sess_set:
                        self._session_streams.pop(proxy_session_id, None)
            with contextlib.suppress(Exception):
                await upstream_resp.aclose()

        return self._stream_sse_chunks(
            upstream_resp.status_code,
            _iter_chunks,
            _close,
            req_id=req_id,
            req_method=req_method,
            target_name=target_name,
            allow_responses=allow_responses,
            disallow_server_requests=disallow_server_requests,
            extra_response_headers=extra_response_headers,
            upstream_session_id=upstream_session_id,
            mrtr_session_id=mrtr_session_id,
            mrtr_principal_key=mrtr_principal_key,
            session_abort_event=session_abort_event,
            is_paginated_page=is_paginated_page,
            defer_catalog_verify=defer_catalog_verify,
            upstream_base_headers=upstream_base_headers,
        )

    async def _acquire_upstream_conn(
        self, pinned: PinnedResolution
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, bool]:
        if self._tripped:
            raise self._halted_error()
        while self._upstream_pool:
            reader, writer = self._upstream_pool.pop()
            if (
                not writer.is_closing()
                and not reader.at_eof()
                and not bool(getattr(reader, "_buffer", b""))
            ):
                return reader, writer, True
            self._upstream_writers.discard(writer)
            with contextlib.suppress(Exception):
                writer.close()

        try:
            reader, writer = await self._await_with_abort(
                asyncio.open_connection(pinned.selected_ip, pinned.port),
                timeout=self.config.upstream_timeout_seconds,
            )
        except _KillSwitchAbortedError:
            raise self._halted_error() from None
        if self._tripped:
            with contextlib.suppress(Exception):
                writer.close()
                transport = getattr(writer, "transport", None)
                if transport is not None:
                    transport.abort()
            raise self._halted_error()
        sock = writer.get_extra_info("socket")
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._upstream_writers.add(writer)
        return reader, writer, False

    def _release_upstream_conn(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, *, close: bool
    ) -> None:
        has_unread = reader.at_eof() or bool(getattr(reader, "_buffer", b""))
        if close or has_unread or writer.is_closing() or self._tripped or len(self._upstream_pool) >= 8:
            self._upstream_writers.discard(writer)
            with contextlib.suppress(Exception):
                writer.close()
                if self._tripped:
                    transport = getattr(writer, "transport", None)
                    if transport is not None:
                        transport.abort()
        else:
            self._upstream_pool.append((reader, writer))

    async def _read_until_eof_bounded(
        self, reader: asyncio.StreamReader, *, max_bytes: int
    ) -> bytes:
        buf = bytearray()
        while True:
            chunk = await reader.read(min(65_536, max_bytes - len(buf) + 1))
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise _UpstreamResponseTooLargeError(
                    f"Upstream EOF-delimited body exceeded {max_bytes} bytes"
                )
        return bytes(buf)

    async def _fast_http_post(
        self,
        pinned: PinnedResolution,
        outbound_headers: dict[str, str],
        outbound_bytes: bytes,
        *,
        req_id: JsonRpcId | None,
        req_method: str | None,
        target_name: str | None,
        allow_responses: bool = True,
        expect_bodyless_202: bool = False,
        disallow_server_requests: bool = False,
        allow_upstream_session_id: bool = True,
        mrtr_session_id: str | None = None,
        mrtr_principal_key: str | None = None,
        session_abort_event: asyncio.Event | None = None,
        is_paginated_page: bool = False,
        defer_catalog_verify: bool = False,
    ) -> tuple[int, list[tuple[str, str]], bytes] | _StreamingSseResponse | _BufferedHttpResponse:
        if self._tripped:
            raise self._halted_error()
        scheme = self._upstream_parts.scheme.lower()
        path = self._upstream_parts.path or "/"
        if self._upstream_parts.query:
            path = f"{path}?{self._upstream_parts.query}"
        host_hdr = _format_upstream_host_header(pinned.hostname, pinned.port, scheme)

        req_lines = [
            f"POST {path} HTTP/1.1",
            f"Host: {host_hdr}",
            f"Content-Length: {len(outbound_bytes)}",
            "Connection: keep-alive",
            *(f"{k}: {v}" for k, v in outbound_headers.items()),
        ]
        wire_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1") + outbound_bytes
        timeout_s = self.config.upstream_timeout_seconds
        max_resp = self.config.max_response_bytes

        for attempt in range(2):
            u_reader: asyncio.StreamReader | None = None
            u_writer: asyncio.StreamWriter | None = None
            reused = False
            conn_transferred = False
            try:
                try:
                    u_reader, u_writer, reused = await self._acquire_upstream_conn(pinned)
                    if self._tripped:
                        raise self._halted_error()
                    u_writer.write(wire_req)
                    await self._await_with_abort(
                        u_writer.drain(),
                        timeout=timeout_s,
                        abort_event=session_abort_event,
                    )
                except (_KillSwitchAbortedError, _SessionClosedAbortedError, SessionHaltedError):
                    raise self._halted_error() from None
                except (EOFError, ConnectionResetError, BrokenPipeError, asyncio.IncompleteReadError) as exc:
                    if self._tripped:
                        raise self._halted_error() from exc
                    if reused and attempt == 0:
                        continue
                    raise httpx.ConnectError(str(exc)) from exc
                except TimeoutError as exc:
                    if self._tripped:
                        raise self._halted_error() from exc
                    raise httpx.ReadTimeout(str(exc)) from exc
                except OSError as exc:
                    if self._tripped:
                        raise self._halted_error() from exc
                    raise httpx.ConnectError(str(exc)) from exc

                proto_version = "HTTP/1.1"
                status_code = 500
                resp_headers: list[tuple[str, str]] = []
                resp_lower: dict[str, str] = {}
                cl_values: list[str] = []
                te_values: list[str] = []
                retry_stale_pool = False

                for interim_idx in range(_MAX_INTERIM_1XX + 1):
                    try:
                        head_bytes = await self._await_with_abort(
                            u_reader.readuntil(b"\r\n\r\n"),
                            timeout=timeout_s,
                            abort_event=session_abort_event,
                        )
                    except (_KillSwitchAbortedError, _SessionClosedAbortedError):
                        raise self._halted_error() from None
                    except asyncio.LimitOverrunError as exc:
                        raise HeaderMismatchError(
                            "Upstream HTTP header section too large",
                            data={
                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                "reason": "upstream_http_framing_smuggling",
                            },
                        ) from exc
                    except asyncio.IncompleteReadError as exc:
                        if self._tripped:
                            raise self._halted_error() from exc
                        if not exc.partial and reused and attempt == 0 and interim_idx == 0:
                            retry_stale_pool = True
                            break
                        if exc.partial:
                            raise HeaderMismatchError(
                                "Truncated upstream HTTP response headers",
                                data={
                                    "action": ShieldErrorAction.BLOCK_CALL.value,
                                    "reason": "upstream_http_framing_smuggling",
                                },
                            ) from exc
                        raise httpx.ConnectError(str(exc)) from exc
                    except (EOFError, ConnectionResetError, BrokenPipeError) as exc:
                        if self._tripped:
                            raise self._halted_error() from exc
                        if reused and attempt == 0 and interim_idx == 0:
                            retry_stale_pool = True
                            break
                        raise httpx.ConnectError(str(exc)) from exc
                    except TimeoutError as exc:
                        if self._tripped:
                            raise self._halted_error() from exc
                        raise httpx.ReadTimeout(str(exc)) from exc
                    except OSError as exc:
                        if self._tripped:
                            raise self._halted_error() from exc
                        raise httpx.ConnectError(str(exc)) from exc

                    head_lines = head_bytes[:-4].decode("latin-1").split("\r\n")
                    if not head_lines or not head_lines[0]:
                        raise HeaderMismatchError(
                            "Empty upstream HTTP status line",
                            data={
                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                "reason": "upstream_http_framing_smuggling",
                            },
                        )
                    status_parts = head_lines[0].split(" ", 2)
                    if (
                        len(status_parts) < 2
                        or status_parts[0] not in ("HTTP/1.1", "HTTP/1.0")
                        or len(status_parts[1]) != 3
                        or not status_parts[1].isascii()
                        or not status_parts[1].isdigit()
                    ):
                        raise HeaderMismatchError(
                            "Malformed upstream HTTP status line",
                            data={
                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                "reason": "upstream_http_framing_smuggling",
                            },
                        )

                    proto_version = status_parts[0]
                    status_code = int(status_parts[1])
                    if status_code < 100 or status_code > 599:
                        raise HeaderMismatchError(
                            f"Invalid upstream HTTP status code: {status_code}",
                            data={
                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                "reason": "upstream_http_framing_smuggling",
                            },
                        )

                    resp_headers = []
                    resp_lower = {}
                    cl_values = []
                    te_values = []
                    for raw_hdr in head_lines[1:]:
                        if not raw_hdr:
                            continue
                        if (
                            ":" not in raw_hdr
                            or "\r" in raw_hdr
                            or "\n" in raw_hdr
                            or "\x00" in raw_hdr
                            or raw_hdr[0] in (" ", "\t")
                        ):
                            raise HeaderMismatchError(
                                "Malformed upstream HTTP response header syntax",
                                data={
                                    "action": ShieldErrorAction.BLOCK_CALL.value,
                                    "reason": "upstream_http_framing_smuggling",
                                },
                            )
                        hk, hv = raw_hdr.split(":", 1)
                        if not hk or any(ch.isspace() for ch in hk):
                            raise HeaderMismatchError(
                                "Whitespace in upstream HTTP response header name",
                                data={
                                    "action": ShieldErrorAction.BLOCK_CALL.value,
                                    "reason": "upstream_http_framing_smuggling",
                                },
                            )
                        shk, shv = hk, hv.strip()
                        lhk = shk.lower()
                        resp_headers.append((shk, shv))
                        resp_lower[lhk] = shv
                        if lhk == "content-length":
                            cl_values.append(shv)
                        elif lhk == "transfer-encoding":
                            te_values.append(shv)

                    if len(cl_values) > 1 or (cl_values and te_values) or len(te_values) > 1:
                        raise HeaderMismatchError(
                            "Conflicting or duplicate Content-Length / Transfer-Encoding in upstream response",
                            data={
                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                "reason": "upstream_http_framing_smuggling",
                            },
                        )
                    if te_values and te_values[0].strip().lower() != "chunked":
                        raise HeaderMismatchError(
                            f"Unsupported upstream Transfer-Encoding: {te_values[0]!r}",
                            data={
                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                "reason": "upstream_http_framing_smuggling",
                            },
                        )
                    if cl_values:
                        cl_chk = cl_values[0].strip()
                        if not cl_chk or not cl_chk.isascii() or not cl_chk.isdigit():
                            raise HeaderMismatchError(
                                "Invalid upstream Content-Length header",
                                data={
                                    "action": ShieldErrorAction.BLOCK_CALL.value,
                                    "reason": "upstream_http_framing_smuggling",
                                },
                            )

                    if 100 <= status_code < 200:
                        if status_code == 101 or cl_values or te_values:
                            raise HeaderMismatchError(
                                f"Disallowed or framed upstream {status_code} interim/upgrade response",
                                data={
                                    "action": ShieldErrorAction.BLOCK_CALL.value,
                                    "reason": "upstream_http_framing_smuggling",
                                },
                            )
                        if interim_idx >= _MAX_INTERIM_1XX:
                            raise HeaderMismatchError(
                                "Exceeded maximum upstream 1xx interim responses",
                                data={
                                    "action": ShieldErrorAction.BLOCK_CALL.value,
                                    "reason": "upstream_http_framing_smuggling",
                                },
                            )
                        continue
                    break

                if retry_stale_pool:
                    continue

                ctype = resp_lower.get("content-type", "").lower()
                is_chunked = "chunked" in resp_lower.get("transfer-encoding", "").lower()
                conn_tokens = {
                    tok.strip().lower()
                    for k, val in resp_headers
                    if k.lower() == "connection"
                    for tok in val.split(",")
                    if tok.strip()
                }
                close_upstream = "close" in conn_tokens or (
                    proto_version == "HTTP/1.0" and "keep-alive" not in conn_tokens
                )

                if status_code != 401 and "text/event-stream" in ctype:
                    hdr_err = await self._inspect_upstream_response_headers(resp_headers)
                    if hdr_err is not None:
                        return _json_error_response(hdr_err, req_id)
                    if expect_bodyless_202:
                        err_sse_202 = PolicyViolationError(
                            "MCP 2026-07-28 notification expects bodyless HTTP 202 Accepted; upstream returned SSE stream",
                            code=JsonRpcErrorCode.POLICY_VIOLATION,
                            http_status=403,
                            data={
                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                "reason": "expected_bodyless_202",
                                "status": status_code,
                            },
                        )
                        await self._audit(
                            event_type="POLICY_VIOLATION",
                            action="BLOCK_CALL",
                            error_code=int(err_sse_202.code),
                            details=err_sse_202.data,
                        )
                        return _json_error_response(err_sse_202, req_id)

                    sse_cl: int | None = None
                    if not is_chunked and cl_values:
                        sse_cl = int(cl_values[0].strip())
                        if sse_cl > max_resp:
                            raise _UpstreamResponseTooLargeError(
                                f"Upstream SSE Content-Length {sse_cl} > {max_resp}"
                            )

                    reader_ref, writer_ref = u_reader, u_writer
                    if self._tripped:
                        raise self._halted_error()

                    async def _iter_raw_sse() -> AsyncIterator[bytes]:
                        try:
                            if is_chunked:  # noqa: B023 - the loop exits through the return below, so captured values never change
                                while True:
                                    sz_line = await self._await_with_abort(
                                        reader_ref.readuntil(b"\r\n"),  # noqa: B023 - the loop exits through the return below, so captured values never change
                                        timeout=timeout_s,
                                        abort_event=session_abort_event,
                                    )
                                    sz_tok = sz_line[:-2].split(b";", 1)[0]
                                    if not _STRICT_CHUNK_HEX_RE.fullmatch(sz_tok):
                                        raise HeaderMismatchError("Invalid chunk-size in upstream chunked SSE")
                                    sz = int(sz_tok, 16)
                                    if sz == 0:
                                        trailer_bytes = 0
                                        while True:
                                            t_line = await self._await_with_abort(
                                                reader_ref.readuntil(b"\r\n"),  # noqa: B023 - the loop exits through the return below, so captured values never change
                                                timeout=timeout_s,
                                                abort_event=session_abort_event,
                                            )
                                            if t_line == b"\r\n":
                                                break
                                            trailer_bytes += len(t_line)
                                            if trailer_bytes > _MAX_TRAILER_BYTES or b":" not in t_line:
                                                raise HeaderMismatchError("Invalid upstream chunked trailers")
                                        break
                                    if sz > self.config.max_sse_buffer_bytes:
                                        raise PolicyViolationError(
                                            f"SSE chunk size ({sz}) exceeded max_sse_buffer_bytes",
                                            data={
                                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                                "reason": "sse_buffer_overflow",
                                            },
                                        )
                                    chunk = await self._await_with_abort(
                                        reader_ref.readexactly(sz),  # noqa: B023 - the loop exits through the return below, so captured values never change
                                        timeout=timeout_s,
                                        abort_event=session_abort_event,
                                    )
                                    crlf = await self._await_with_abort(
                                        reader_ref.readexactly(2),  # noqa: B023 - the loop exits through the return below, so captured values never change
                                        timeout=timeout_s,
                                        abort_event=session_abort_event,
                                    )
                                    if crlf != b"\r\n":
                                        raise HeaderMismatchError("Missing CRLF in upstream chunked SSE")
                                    yield chunk
                            elif sse_cl is not None:  # noqa: B023 - the loop exits through the return below, so captured values never change
                                remaining = sse_cl  # noqa: B023 - the loop exits through the return below, so captured values never change
                                while remaining > 0:
                                    raw_chunk = await self._await_with_abort(
                                        reader_ref.read(min(8192, remaining)),  # noqa: B023 - the loop exits through the return below, so captured values never change
                                        timeout=timeout_s,
                                        abort_event=session_abort_event,
                                    )
                                    if not raw_chunk:
                                        raise HeaderMismatchError(
                                            "Upstream closed connection before full Content-Length SSE body",
                                            data={
                                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                                "reason": "upstream_http_framing_smuggling",
                                            },
                                        )
                                    remaining -= len(raw_chunk)
                                    yield raw_chunk
                            else:
                                while True:
                                    raw_chunk = await self._await_with_abort(
                                        reader_ref.read(8192),  # noqa: B023 - the loop exits through the return below, so captured values never change
                                        timeout=timeout_s,
                                        abort_event=session_abort_event,
                                    )
                                    if not raw_chunk:
                                        break
                                    yield raw_chunk
                        except (asyncio.LimitOverrunError, asyncio.IncompleteReadError) as exc:
                            if self._tripped:
                                raise _KillSwitchAbortedError() from exc
                            if session_abort_event is not None and session_abort_event.is_set():
                                raise _SessionClosedAbortedError() from exc
                            raise HeaderMismatchError(
                                "Malformed, truncated, or oversized upstream SSE chunk framing",
                                data={
                                    "action": ShieldErrorAction.BLOCK_CALL.value,
                                    "reason": "upstream_http_framing_smuggling",
                                },
                            ) from exc

                    async def _close_sse() -> None:
                        if self._tripped or (session_abort_event is not None and session_abort_event.is_set()):
                            with contextlib.suppress(Exception):
                                transport = getattr(writer_ref, "transport", None)  # noqa: B023 - the loop exits through the return below, so captured values never change
                                if transport is not None:
                                    transport.abort()
                        self._release_upstream_conn(reader_ref, writer_ref, close=True)  # noqa: B023 - the loop exits through the return below, so captured values never change

                    up_sse_sid = _extract_validated_upstream_session_id(
                        resp_headers, allow_session_id=allow_upstream_session_id
                    )
                    conn_transferred = True
                    relay_hdrs = _extract_relay_session_headers(resp_headers)
                    return self._stream_sse_chunks(
                        status_code,
                        _iter_raw_sse,
                        _close_sse,
                        req_id=req_id,
                        req_method=req_method,
                        target_name=target_name,
                        allow_responses=allow_responses,
                        disallow_server_requests=disallow_server_requests,
                        extra_response_headers=relay_hdrs,
                        upstream_session_id=up_sse_sid,
                        mrtr_session_id=mrtr_session_id,
                        mrtr_principal_key=mrtr_principal_key,
                        session_abort_event=session_abort_event,
                        is_paginated_page=is_paginated_page,
                        defer_catalog_verify=defer_catalog_verify,
                        upstream_base_headers=outbound_headers,
                    )

                try:
                    if status_code in (204, 304):
                        if te_values or (cl_values and int(cl_values[0].strip()) != 0):
                            raise HeaderMismatchError(
                                f"Invalid framing headers on bodyless HTTP {status_code} response",
                                data={
                                    "action": ShieldErrorAction.BLOCK_CALL.value,
                                    "reason": "upstream_http_framing_smuggling",
                                },
                            )
                        resp_bytes = b""
                    elif is_chunked:
                        resp_bytes = await self._await_with_abort(
                            self._read_chunked_body(u_reader, max_bytes=max_resp),
                            timeout=timeout_s,
                        )
                    elif "content-length" in resp_lower:
                        cl = int(cl_values[0].strip())
                        if cl > max_resp:
                            raise _UpstreamResponseTooLargeError(
                                f"Upstream Content-Length {cl} > {max_resp}"
                            )
                        try:
                            resp_bytes = (
                                await self._await_with_abort(
                                    u_reader.readexactly(cl), timeout=timeout_s
                                )
                                if cl > 0
                                else b""
                            )
                        except asyncio.IncompleteReadError as exc:
                            if self._tripped:
                                raise self._halted_error() from exc
                            raise HeaderMismatchError(
                                "Upstream closed connection before full Content-Length body",
                                data={
                                    "action": ShieldErrorAction.BLOCK_CALL.value,
                                    "reason": "upstream_http_framing_smuggling",
                                },
                            ) from exc
                    elif close_upstream:
                        resp_bytes = await self._await_with_abort(
                            self._read_until_eof_bounded(u_reader, max_bytes=max_resp),
                            timeout=timeout_s,
                        )
                    else:
                        raise HeaderMismatchError(
                            "Upstream HTTP response missing Content-Length and Transfer-Encoding",
                            data={
                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                "reason": "upstream_http_framing_smuggling",
                            },
                        )
                except (_KillSwitchAbortedError, _SessionClosedAbortedError):
                    raise self._halted_error() from None
                except _UpstreamResponseTooLargeError:
                    raise
                except ShieldError:
                    raise
                except OverflowError as exc:
                    raise _UpstreamResponseTooLargeError(str(exc)) from exc
                except TimeoutError as exc:
                    if self._tripped:
                        raise self._halted_error() from exc
                    raise httpx.ReadTimeout(str(exc)) from exc
                except Exception as exc:
                    if self._tripped:
                        raise self._halted_error() from exc
                    raise httpx.ConnectError(str(exc)) from exc

                if self._tripped:
                    raise self._halted_error()
                if u_reader.at_eof() or bool(getattr(u_reader, "_buffer", b"")):
                    close_upstream = True
                self._release_upstream_conn(u_reader, u_writer, close=close_upstream)
                conn_transferred = True
                return status_code, resp_headers, resp_bytes
            finally:
                if not conn_transferred and u_reader is not None and u_writer is not None:
                    self._release_upstream_conn(u_reader, u_writer, close=True)

        raise httpx.ConnectError("Upstream connection failed")

    async def _send_upstream_post(
        self,
        outbound_headers: dict[str, str],
        outbound_bytes: bytes,
        *,
        req_id: JsonRpcId | None,
        req_method: str | None,
        target_name: str | None,
        allow_responses: bool = True,
        expect_bodyless_202: bool = False,
        disallow_server_requests: bool = False,
        allow_upstream_session_id: bool = True,
        mrtr_session_id: str | None = None,
        mrtr_principal_key: str | None = None,
        proxy_session_id: str | None = None,
        session_abort_event: asyncio.Event | None = None,
        is_paginated_page: bool = False,
        defer_catalog_verify: bool = False,
    ) -> tuple[int, list[tuple[str, str]], bytes] | _StreamingSseResponse | _BufferedHttpResponse:
        if self._tripped:
            raise self._halted_error()
        try:
            pinned = await self._await_with_abort(self._ensure_upstream_pinned())
        except (_KillSwitchAbortedError, _SessionClosedAbortedError):
            raise self._halted_error() from None
        if self._tripped:
            raise self._halted_error()
        if self._can_fast_pool:
            return await self._fast_http_post(
                pinned,
                outbound_headers,
                outbound_bytes,
                req_id=req_id,
                req_method=req_method,
                target_name=target_name,
                allow_responses=allow_responses,
                expect_bodyless_202=expect_bodyless_202,
                disallow_server_requests=disallow_server_requests,
                allow_upstream_session_id=allow_upstream_session_id,
                mrtr_session_id=mrtr_session_id,
                mrtr_principal_key=mrtr_principal_key,
                session_abort_event=session_abort_event,
                is_paginated_page=is_paginated_page,
                defer_catalog_verify=defer_catalog_verify,
            )

        if self._tripped:
            raise self._halted_error()
        client = self._get_client()
        req = client.build_request("POST", self.upstream_url, content=outbound_bytes, headers=outbound_headers)
        try:
            upstream_resp = await self._await_with_abort(client.send(req, stream=True))
        except (_KillSwitchAbortedError, _SessionClosedAbortedError):
            raise self._halted_error() from None
        except Exception as exc:
            if self._tripped:
                raise self._halted_error() from exc
            raise
        if self._tripped:
            with contextlib.suppress(Exception):
                await upstream_resp.aclose()
            raise self._halted_error()
        resp_hdrs_list = list(upstream_resp.headers.multi_items())
        ctype = upstream_resp.headers.get("content-type", "").lower()

        if upstream_resp.status_code != 401 and "text/event-stream" in ctype:
            try:
                up_sse_sid = _extract_validated_upstream_session_id(
                    resp_hdrs_list, allow_session_id=allow_upstream_session_id
                )
                hdr_err = await self._inspect_upstream_response_headers(resp_hdrs_list)
            except Exception:
                await upstream_resp.aclose()
                raise
            if hdr_err is not None:
                await upstream_resp.aclose()
                return _json_error_response(hdr_err, req_id)
            if self._tripped:
                await upstream_resp.aclose()
                raise self._halted_error()
            if expect_bodyless_202:
                await upstream_resp.aclose()
                err_sse_202 = PolicyViolationError(
                    "MCP 2026-07-28 notification expects bodyless HTTP 202 Accepted; upstream returned SSE stream",
                    code=JsonRpcErrorCode.POLICY_VIOLATION,
                    http_status=403,
                    data={
                        "action": ShieldErrorAction.BLOCK_CALL.value,
                        "reason": "expected_bodyless_202",
                        "status": upstream_resp.status_code,
                    },
                )
                await self._audit(
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(err_sse_202.code),
                    details=err_sse_202.data,
                )
                return _json_error_response(err_sse_202, req_id)
            relay_hdrs = _extract_relay_session_headers(resp_hdrs_list)
            return self._stream_sse_response(
                upstream_resp,
                req_id=req_id,
                req_method=req_method,
                target_name=target_name,
                allow_responses=allow_responses,
                disallow_server_requests=disallow_server_requests,
                extra_response_headers=relay_hdrs,
                upstream_session_id=up_sse_sid,
                mrtr_session_id=mrtr_session_id,
                mrtr_principal_key=mrtr_principal_key,
                proxy_session_id=proxy_session_id,
                session_abort_event=session_abort_event,
                is_paginated_page=is_paginated_page,
                defer_catalog_verify=defer_catalog_verify,
                upstream_base_headers=outbound_headers,
            )

        try:
            resp_bytes = await self._await_with_abort(
                _aread_httpx_bounded(
                    upstream_resp,
                    self.config.max_response_bytes,
                    self.config.upstream_timeout_seconds,
                )
            )
        except (_KillSwitchAbortedError, _SessionClosedAbortedError):
            raise self._halted_error() from None
        except Exception as exc:
            if self._tripped:
                raise self._halted_error() from exc
            raise
        finally:
            await upstream_resp.aclose()
        if self._tripped:
            raise self._halted_error()
        return upstream_resp.status_code, resp_hdrs_list, resp_bytes

    def _sanitize_tools_catalog_sync(
        self, server_id: str, discovered: dict[str, Any]
    ) -> dict[str, Any]:
        return validate_and_scan_catalog_sync(
            "tools/list",
            discovered,
            server_id=server_id,
            config=self.config,
            pipeline=self.pipeline,
        )

    async def _consume_bounded_sse_frames(
        self, res: _StreamingSseResponse
    ) -> tuple[list[SseEvent], bytes]:
        assembler = SseFrameAssembler(
            rolling_window_chars=4096,
            max_buffer_bytes=self.config.max_sse_buffer_bytes,
        )
        events: list[SseEvent] = []
        raw_parts: list[bytes] = []
        total_bytes = 0
        max_bytes = self.config.max_response_bytes
        try:
            async for chunk in res.chunks:
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise _UpstreamResponseTooLargeError(
                        f"Upstream SSE response exceeded max_response_bytes ({max_bytes})"
                    )
                raw_parts.append(chunk)
                events.extend(assembler.feed_chunk(chunk))
        finally:
            aclose = getattr(res.chunks, "aclose", None)
            if callable(aclose):
                with contextlib.suppress(Exception):
                    await aclose()
        fin_ev = assembler.finalize()
        if fin_ev is not None:
            events.append(fin_ev)
        return events, b"".join(raw_parts)

    async def _discover_tools_result_async(
        self, *, protocol_version: str | None = None
    ) -> dict[str, Any]:
        if self._tripped:
            raise SessionHaltedError(
                f"Session permanently halted by Kill-Switch for '{self.server_id}'",
                data={"server_id": self.server_id},
            )
        eff_proto = protocol_version or self.config.protocol_version
        probe_headers = self._build_outbound_headers(
            [], default_accept="application/json, text/event-stream", protocol_version=eff_proto
        )
        probe_headers.update(
            {
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": eff_proto,
                "Mcp-Method": "tools/list",
            }
        )

        async def _fetch_discover_page(cursor: str | None) -> dict[str, Any]:
            if self._tripped:
                raise self._halted_error()
            probe_id = f"__mcp_parity_discover_{self._probe_seq}"
            self._probe_seq += 1
            probe_params: dict[str, Any] = (
                {"_meta": _build_modern_meta(eff_proto)}
                if eff_proto >= MODERN_PROTOCOL_VERSION
                else {}
            )
            if cursor is not None:
                probe_params["cursor"] = cursor
            probe_payload = dumps_utf8_safe(
                {"jsonrpc": "2.0", "id": probe_id, "method": "tools/list", "params": probe_params}
            )
            res = await self._send_upstream_post(
                probe_headers,
                probe_payload,
                req_id=probe_id,
                req_method="tools/list",
                target_name=None,
                allow_upstream_session_id=(eff_proto < MODERN_PROTOCOL_VERSION),
                is_paginated_page=(cursor is not None),
                defer_catalog_verify=True,
            )
            if isinstance(res, _BufferedHttpResponse):
                raise PolicyViolationError(
                    "Upstream tools/list discovery failed",
                    http_status=res.status_code if res.status_code >= 400 else 403,
                    data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "discovery_blocked"},
                )
            if isinstance(res, _StreamingSseResponse):
                try:
                    probe_events, _ = await self._consume_bounded_sse_frames(res)
                except _UpstreamResponseTooLargeError as exc:
                    raise PolicyViolationError(
                        "Upstream tools/list discovery SSE response exceeded max_response_bytes",
                        code=JsonRpcErrorCode.POLICY_VIOLATION,
                        data={
                            "action": ShieldErrorAction.BLOCK_CALL.value,
                            "reason": "response_too_large",
                            "maxBytes": self.config.max_response_bytes,
                        },
                    ) from exc
                for ev in probe_events:
                    if not ev.has_data_field or not ev.data.strip():
                        continue
                    try:
                        frame_obj = parse_json_strict(
                            ev.data.encode("utf-8"),
                            max_depth=self.config.max_json_depth,
                        )
                    except ShieldError as exc:
                        raise PolicyViolationError(
                            f"Invalid JSON in tools/list SSE discovery response: {exc.message}",
                            code=exc.code,
                            http_status=exc.http_status if exc.http_status < 500 else 502,
                            data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "discovery_invalid_response"},
                        ) from exc
                    if (
                        isinstance(frame_obj, dict)
                        and frame_obj.get("id") == probe_id
                        and isinstance(frame_obj.get("result"), dict)
                    ):
                        return frame_obj["result"]
                raise PolicyViolationError(
                    "Missing valid tools/list result during discovery",
                    data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "discovery_invalid_response"},
                )
            resp_status, _, resp_body = res
            if resp_status != 200:
                raise UpstreamTimeoutError(f"Unexpected HTTP {resp_status} during tools/list discovery")
            probe_obj = parse_json_strict(resp_body, max_depth=self.config.max_json_depth)
            probe_res = probe_obj.get("result") if isinstance(probe_obj, dict) else None
            if not isinstance(probe_res, dict) or probe_obj.get("id") != probe_id:
                raise PolicyViolationError(
                    "Missing valid result object in tools/list discovery",
                    data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "discovery_invalid_response"},
                )
            return probe_res

        return await _collect_paginated_catalog_pages(_fetch_discover_page, method="tools/list")

    def _sync_discover_tools_from_worker(self, _server_id: str) -> dict[str, Any]:
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is not None and running is self._loop:
            raise PolicyViolationError(
                "Synchronous tools/list discovery cannot run inside the active transport event loop",
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "sync_discovery_on_event_loop",
                },
            )
        if self._loop is None or self._loop.is_closed():
            raise PolicyViolationError(
                "HTTP proxy event loop is not active for tools/list discovery",
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "transport_loop_inactive",
                },
            )
        fut = asyncio.run_coroutine_threadsafe(self._discover_tools_result_async(), self._loop)
        return fut.result(timeout=self.config.upstream_timeout_seconds)

    async def _run_http_reverify_probe(
        self,
        inbound_raw_headers: list[tuple[str, str]],
        *,
        protocol_version: str | None = None,
        principal_key: str | None = None,
        session_id: str | None = None,
        upstream_session_id: str | None = None,
    ) -> tuple[bool, ShieldError | None]:
        if self._tripped:
            raise self._halted_error()
        eff_proto = protocol_version or self.config.protocol_version
        if session_id is not None or upstream_session_id is not None:
            inflight_key = (
                f"{eff_proto}::p:{principal_key or ''}::s:{session_id or ''}::u:{upstream_session_id or ''}"
            )
        elif principal_key is not None:
            inflight_key = f"{eff_proto}::p:{principal_key}"
        else:
            inflight_key = eff_proto
        is_owner = False
        probe_task = self._reverify_inflight.get(inflight_key)
        if probe_task is None or probe_task.done():
            is_owner = True
            probe_task = asyncio.create_task(
                self._run_http_reverify_probe_inner(
                    inbound_raw_headers,
                    protocol_version=eff_proto,
                    principal_key=principal_key,
                    session_id=session_id,
                    upstream_session_id=upstream_session_id,
                )
            )
            self._reverify_inflight[inflight_key] = probe_task

            def _cleanup_reverify(done_task: asyncio.Future[tuple[bool, ShieldError | None]]) -> None:
                if self._reverify_inflight.get(inflight_key) is done_task:
                    self._reverify_inflight.pop(inflight_key, None)
                if not done_task.cancelled():
                    with contextlib.suppress(BaseException):
                        done_task.exception()

            probe_task.add_done_callback(_cleanup_reverify)

        res_pair = await asyncio.shield(probe_task)
        if not is_owner and self._tripped:
            return False, self._halted_error()
        return res_pair

    async def _run_http_reverify_probe_inner(
        self,
        inbound_raw_headers: list[tuple[str, str]],
        *,
        protocol_version: str | None = None,
        principal_key: str | None = None,
        session_id: str | None = None,
        upstream_session_id: str | None = None,
    ) -> tuple[bool, ShieldError | None]:
        if self._tripped:
            raise self._halted_error()
        eff_proto = protocol_version or self.config.protocol_version
        bound_sess_rec = self._lookup_session_record(session_id) if session_id is not None else None
        if bound_sess_rec is not None and (bound_sess_rec.closing or bound_sess_rec.closed_event.is_set()):
            return False, ShieldError(
                "Session is currently closing",
                code=JsonRpcErrorCode.INVALID_REQUEST,
                http_status=409,
                data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "session_closing"},
            )
        if session_id is not None and eff_proto < MODERN_PROTOCOL_VERSION and bound_sess_rec is None:
            return False, ShieldError(
                "Unknown or expired Mcp-Session-Id",
                code=JsonRpcErrorCode.INVALID_REQUEST,
                http_status=404,
                data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "unknown_session_id"},
            )
        effective_upstream_sid = (
            bound_sess_rec.upstream_sid
            if (bound_sess_rec is not None and upstream_session_id is None)
            else upstream_session_id
        )

        probe_headers = self._build_outbound_headers(
            inbound_raw_headers,
            default_accept="application/json, text/event-stream",
            protocol_version=eff_proto,
            override_session_id=effective_upstream_sid,
            strip_session_id=(effective_upstream_sid is None),
        )
        for k in [
            k
            for k in list(probe_headers)
            if k.lower() in {"mcp-method", "mcp-name", "mcp-protocol-version", "accept", "content-type"}
            or k.lower().startswith("mcp-param-")
        ]:
            del probe_headers[k]
        probe_headers.update(
            {
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": eff_proto,
            }
        )
        if eff_proto >= MODERN_PROTOCOL_VERSION:
            probe_headers["Mcp-Method"] = "tools/list"

        class _ProbeAbortError(Exception):
            def __init__(self, err: ShieldError) -> None:
                super().__init__(err.message)
                self.err = err

        async def _fetch_reverify_page(cursor: str | None) -> dict[str, Any]:
            if self._tripped:
                raise _ProbeAbortError(self._halted_error())
            probe_id = f"__mcp_parity_reverify_{self._probe_seq}"
            self._probe_seq += 1
            probe_params: dict[str, Any] = (
                {"_meta": _build_modern_meta(eff_proto)}
                if eff_proto >= MODERN_PROTOCOL_VERSION
                else {}
            )
            if cursor is not None:
                probe_params["cursor"] = cursor
            probe_payload = dumps_utf8_safe(
                {"jsonrpc": "2.0", "id": probe_id, "method": "tools/list", "params": probe_params}
            )

            try:
                res = await self._send_upstream_post(
                    probe_headers,
                    probe_payload,
                    req_id=probe_id,
                    req_method="tools/list",
                    target_name=None,
                    disallow_server_requests=(eff_proto >= MODERN_PROTOCOL_VERSION),
                    allow_upstream_session_id=(eff_proto < MODERN_PROTOCOL_VERSION),
                    proxy_session_id=session_id,
                    session_abort_event=(
                        bound_sess_rec.closed_event if bound_sess_rec is not None else None
                    ),
                    is_paginated_page=(cursor is not None),
                    defer_catalog_verify=True,
                )
            except CimdSsrfError as exc:
                raise _ProbeAbortError(exc) from exc
            except _UpstreamResponseTooLargeError as exc:
                raise _ProbeAbortError(
                    PolicyViolationError(
                        "Upstream tools/list re-verification response exceeded max_response_bytes",
                        data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "response_too_large"},
                    )
                ) from exc
            except ShieldError as exc:
                raise _ProbeAbortError(exc) from exc
            except (httpx.RemoteProtocolError, httpx.DecodingError, httpx.ProtocolError) as exc:
                if self._tripped:
                    raise _ProbeAbortError(self._halted_error()) from exc
                raise _ProbeAbortError(
                    HeaderMismatchError(
                        f"Upstream HTTP protocol error during tools/list re-verification: {exc}",
                        data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "upstream_protocol_error"},
                    )
                ) from exc
            except (httpx.TimeoutException, httpx.ConnectError, httpx.NetworkError, httpx.TransportError, httpx.HTTPError) as exc:
                if self._tripped:
                    raise _ProbeAbortError(self._halted_error()) from exc
                raise _ProbeAbortError(
                    UpstreamTimeoutError(f"Upstream timeout during re-verification: {exc}")
                ) from exc

            if self._tripped and not isinstance(res, _StreamingSseResponse):
                raise _ProbeAbortError(self._halted_error())

            if isinstance(res, _BufferedHttpResponse):
                parsed_err: ShieldError | None = None
                with contextlib.suppress(ShieldError):
                    obj = parse_json_strict(res.body, max_depth=self.config.max_json_depth)
                    if isinstance(obj, dict) and isinstance(obj.get("error"), dict):
                        err_dict = obj["error"]
                        code_val = int(err_dict.get("code", int(JsonRpcErrorCode.POLICY_VIOLATION)))
                        data_val = err_dict.get("data") if isinstance(err_dict.get("data"), dict) else None
                        parsed_err = shield_error_for_code(
                            code_val, str(err_dict.get("message", "Probe error")), data=data_val
                        )
                        if res.status_code >= 400:
                            parsed_err.http_status = res.status_code
                if parsed_err is None:
                    parsed_err = PolicyViolationError(
                        "Blocked response headers during tools/list re-verification probe",
                        http_status=res.status_code if res.status_code >= 400 else 403,
                        data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "reverify_probe_blocked"},
                    )
                raise _ProbeAbortError(parsed_err)

            if isinstance(res, _StreamingSseResponse):
                try:
                    probe_events, _ = await self._consume_bounded_sse_frames(res)
                except _UpstreamResponseTooLargeError as exc:
                    raise _ProbeAbortError(
                        PolicyViolationError(
                            "Upstream tools/list re-verification SSE response exceeded max_response_bytes",
                            code=JsonRpcErrorCode.POLICY_VIOLATION,
                            data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "response_too_large"},
                        )
                    ) from exc
                except ShieldError as frame_exc:
                    raise _ProbeAbortError(frame_exc) from frame_exc
                if self._tripped:
                    raise _ProbeAbortError(self._halted_error())

                page_result: dict[str, Any] | None = None
                probe_sse_err: ShieldError | None = None
                for ev in probe_events:
                    if not ev.has_data_field or not ev.data.strip():
                        continue
                    try:
                        frame_obj = parse_json_strict(
                            ev.data.encode("utf-8"),
                            max_depth=self.config.max_json_depth,
                        )
                    except ShieldError as exc:
                        raise _ProbeAbortError(
                            PolicyViolationError(
                                f"Invalid JSON during tools/list SSE re-verification: {exc.message}",
                                code=exc.code,
                                http_status=exc.http_status if exc.http_status < 500 else 502,
                                data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "reverify_probe_invalid_response"},
                            )
                        ) from exc
                    if not isinstance(frame_obj, dict):
                        continue
                    if isinstance(frame_obj.get("error"), dict):
                        e_obj = frame_obj["error"]
                        e_code = int(e_obj.get("code", int(JsonRpcErrorCode.POLICY_VIOLATION)))
                        e_data = e_obj.get("data") if isinstance(e_obj.get("data"), dict) else None
                        probe_sse_err = shield_error_for_code(
                            e_code, str(e_obj.get("message", "SSE probe failed")), data=e_data
                        )
                        if e_code == int(JsonRpcErrorCode.SCHEMA_DRIFT_DETECTED):
                            probe_sse_err.http_status = 409
                        break
                    if frame_obj.get("id") == probe_id and isinstance(frame_obj.get("result"), dict):
                        page_result = frame_obj["result"]

                if probe_sse_err is not None:
                    raise _ProbeAbortError(probe_sse_err)
                if self._tripped:
                    raise _ProbeAbortError(self._halted_error())
                if page_result is not None:
                    return page_result
                raise _ProbeAbortError(
                    PolicyViolationError(
                        "Missing valid tools/list result in SSE re-verification response",
                        data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "reverify_probe_invalid_response"},
                    )
                )

            resp_status, resp_hdrs, resp_body = res
            if resp_status != 200:
                hdr_err = await self._inspect_upstream_response_headers(
                    resp_hdrs, skip_www_authenticate=(resp_status == 401)
                )
                if hdr_err is not None:
                    raise _ProbeAbortError(hdr_err)
                if resp_body and has_configured_canaries(self.config, self.pipeline):
                    if contains_canary_token(
                        resp_body.decode("utf-8", errors="replace"), self.config, self.pipeline
                    ):
                        await self.trigger_kill_switch(
                            "Canary token leaked in upstream re-verification error response"
                        )
                        raise _ProbeAbortError(
                            CanaryLeakError(
                                "Canary token leaked in upstream re-verification response",
                                data={"server_id": self.server_id},
                            )
                        )
                if resp_status in (404, 410):
                    if bound_sess_rec is not None:
                        await self._purge_and_abort_session(bound_sess_rec)
                    raise _ProbeAbortError(
                        PolicyViolationError(
                            f"Upstream MCP session expired or not found during tools/list re-verification (HTTP {resp_status})",
                            http_status=404,
                            data={
                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                "reason": "upstream_session_expired",
                                "upstream_status": resp_status,
                            },
                        )
                    )
                if resp_status == 400:
                    raise _ProbeAbortError(
                        PolicyViolationError(
                            "Upstream rejected tools/list re-verification with HTTP 400 (uninitialized session or invalid protocol headers)",
                            http_status=502,
                            data={
                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                "reason": "reverify_session_rejected",
                                "upstream_status": 400,
                            },
                        )
                    )
                if resp_status in (401, 403):
                    raise _ProbeAbortError(
                        InboundAuthError(
                            f"Upstream rejected credentials during tools/list re-verification (HTTP {resp_status})",
                            http_status=resp_status,
                            data={
                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                "reason": "reverify_auth_rejected",
                                "upstream_status": resp_status,
                            },
                        )
                    )
                raise _ProbeAbortError(
                    UpstreamTimeoutError(f"Unexpected HTTP {resp_status} during tools/list re-verification")
                )

            try:
                probe_obj = parse_json_strict(resp_body, max_depth=self.config.max_json_depth)
            except Exception as exc:
                raise _ProbeAbortError(
                    PolicyViolationError(
                        f"Invalid JSON during tools/list re-verification: {exc}",
                        data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "reverify_probe_invalid_response"},
                    )
                ) from exc

            probe_res = probe_obj.get("result") if isinstance(probe_obj, dict) else None
            if not isinstance(probe_res, dict) or probe_obj.get("id") != probe_id:
                raise _ProbeAbortError(
                    PolicyViolationError(
                        "Missing or mismatched result object in tools/list re-verification",
                        data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "reverify_probe_invalid_response"},
                    )
                )
            return probe_res

        try:
            merged_probe_res = await _collect_paginated_catalog_pages(
                _fetch_reverify_page, method="tools/list"
            )
        except _ProbeAbortError as abort_exc:
            return False, abort_exc.err
        except ShieldError as exc:
            return False, exc

        cat_kwargs = _optional_kw_subset(
            verify_schema_catalog_response,
            {
                "principal_key": principal_key,
                "session_id": session_id,
                "is_halted": lambda: self._tripped,
            },
        )
        _, drift_err = await verify_schema_catalog_response(
            method="tools/list",
            server_id=self.server_id,
            endpoint_or_cmd=self.upstream_url,
            result=merged_probe_res,
            target_name=None,
            transport="streamable_http",
            config=self.config,
            schema_lock=self.schema_lock,
            pipeline=self.pipeline,
            telemetry=self.telemetry,
            audit=self.audit,
            on_kill=self.trigger_kill_switch,
            protocol_version=eff_proto,
            **cat_kwargs,
        )
        if drift_err is None and self._tripped:
            return False, self._halted_error()
        return (drift_err is None), drift_err

    async def _handle_401_response(
        self, resp_hdrs_list: list[tuple[str, str]], resp_bytes: bytes, req_id: JsonRpcId | None
    ) -> _BufferedHttpResponse:
        www_auth_values = [v for k, v in resp_hdrs_list if k.lower() == "www-authenticate"]
        try:
            await SsrfGuard.validate_www_authenticate_headers_async(
                www_auth_values,
                allow_http_in_tests=self.config.auth.allow_http_cimd_in_tests,
                timeout_seconds=self.config.auth.cimd_timeout_seconds,
            )
        except (CimdSsrfError, TimeoutError) as exc:
            err_code = (
                int(exc.code)
                if isinstance(exc, CimdSsrfError)
                else int(JsonRpcErrorCode.CIMD_SSRF_BLOCKED)
            )
            err_details = (
                {"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "www_authenticate_ssrf_blocked"}
                if isinstance(exc, TimeoutError)
                else {"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "www_authenticate_ssrf_blocked"}
            )
            await self._audit(
                event_type="AUTH_BLOCK",
                action="BLOCK_CALL",
                error_code=err_code,
                details=err_details,
            )
            safe_ssrf_err = CimdSsrfError(
                "Blocked unsafe RFC 9728 resource_metadata URL in upstream WWW-Authenticate header",
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "www_authenticate_ssrf_blocked",
                },
            )
            return _json_error_response(safe_ssrf_err, req_id)

        hdr_err = await self._inspect_upstream_response_headers(
            resp_hdrs_list, skip_www_authenticate=False
        )
        if hdr_err is not None:
            return _json_error_response(hdr_err, req_id)

        encoded_body = any(
            k.strip().lower() == "content-encoding"
            and any(tok.strip().lower() not in ("", "identity") for tok in v.split(","))
            for k, v in resp_hdrs_list
        )
        if resp_bytes and encoded_body:
            # The body is compressed, so scanning its raw bytes would inspect something the
            # client never sees. Fail closed: keep the 401 and its WWW-Authenticate challenge
            # for the OAuth flow, but drop the body we cannot inspect.
            await self._audit(
                event_type="SANITIZER_VERDICT",
                action="BLOCK_CALL",
                rule_id="HTTP_401_ENCODED_BODY",
                error_code=int(JsonRpcErrorCode.POLICY_VIOLATION),
                details={"target": "HTTP_401_BODY", "reason": "content_encoding_not_inspectable"},
            )
            resp_bytes = b""

        if resp_bytes:
            body_text = resp_bytes.decode("utf-8", errors="replace")
            if has_configured_canaries(self.config, self.pipeline) and contains_canary_token(
                body_text, self.config, self.pipeline
            ):
                synth = EngineVerdict(
                    action=RiskAction.KILL_CONNECTION,
                    risk_score=1.0,
                    blocked_error_code=int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED),
                )
                can_err = CanaryLeakError(
                    "Canary token leaked in 401 response", data={"server_id": self.server_id}
                )
                await self.trigger_kill_switch("Canary token leaked in 401 response")
                await self._audit(
                    event_type="SANITIZER_VERDICT",
                    action="KILL_CONNECTION",
                    rule_id="CANARY_TOKEN_LEAK",
                    error_code=int(can_err.code),
                    risk_score=1.0,
                    details=can_err.data,
                )
                safe_render_verdict_alert(self.telemetry, self.server_id, synth)
                return _json_error_response(can_err, req_id)
            b_verdict = await evaluate_text_async(
                self.pipeline,
                body_text,
                target=ScanTarget.TOOL_RESULT,
                server_id=self.server_id,
                config=self.config,
            )
            if b_verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                b_err = build_verdict_shield_error(
                    b_verdict, direction=TransportDirection.SERVER_TO_CLIENT
                )
                if b_verdict.action == RiskAction.KILL_CONNECTION:
                    await self.trigger_kill_switch("Critical threat in 401 response body")
                await self._audit(
                    event_type="SANITIZER_VERDICT",
                    action=b_verdict.action.value,
                    rule_id=first_rule_id(b_verdict),
                    error_code=int(b_err.code),
                    risk_score=b_verdict.risk_score,
                    details={"target": "HTTP_401_BODY"},
                )
                safe_render_verdict_alert(self.telemetry, self.server_id, b_verdict)
                return _json_error_response(b_err, req_id)

        resp_conn_tokens = {
            tok.strip().lower()
            for k, val in resp_hdrs_list
            if k.strip().lower() == "connection"
            for tok in val.split(",")
            if tok.strip()
        }
        blocked_relay = _HOP_BY_HOP_HEADERS | resp_conn_tokens | {"set-cookie", "content-encoding"}
        if not resp_bytes:
            blocked_relay = blocked_relay | {"content-type"}
        relay_hdrs = [(k, v) for k, v in resp_hdrs_list if k.strip().lower() not in blocked_relay]
        return _BufferedHttpResponse(401, relay_hdrs, resp_bytes)

    async def _finalize_initialize_session(
        self,
        *,
        result_obj: Any,
        upstream_sid: str | None,
        spoken_version: str,
        req_principal_key: str | None,
        req_origin_key: str | None,
        req_id: JsonRpcId | None,
    ) -> tuple[_ProxySessionRecord | None, _BufferedHttpResponse | None]:
        if not isinstance(result_obj, dict):
            err = HeaderMismatchError(
                "HeaderMismatchError: Upstream initialize returned non-object result",
                http_status=502,
                data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "upstream_protocol_version_mismatch"},
            )
            await self._audit(
                event_type="HEADER_MISMATCH", action="BLOCK_CALL", error_code=int(err.code), details=err.data
            )
            return None, _json_error_response(err, req_id)
        if "protocolVersion" in result_obj:
            init_res_ver = result_obj.get("protocolVersion")
            if (
                not isinstance(init_res_ver, str)
                or init_res_ver != init_res_ver.strip()
                or init_res_ver not in LEGACY_HANDSHAKE_VERSIONS
                or init_res_ver != spoken_version
            ):
                ver_drift_err = HeaderMismatchError(
                    f"HeaderMismatchError: Upstream initialize returned conflicting protocolVersion {init_res_ver!r}",
                    http_status=502,
                    data={
                        "reason": "upstream_protocol_version_mismatch",
                        "expected": spoken_version,
                        "actual": init_res_ver,
                    },
                )
                await self._audit(
                    event_type="HEADER_MISMATCH",
                    action="BLOCK_CALL",
                    error_code=int(ver_drift_err.code),
                    details=ver_drift_err.data,
                )
                return None, _json_error_response(ver_drift_err, req_id)
        elif self.config.strict_protocol_version:
            ver_missing_err = HeaderMismatchError(
                "HeaderMismatchError: Upstream initialize missing protocolVersion",
                http_status=502,
                data={"reason": "upstream_protocol_version_mismatch", "expected": spoken_version, "actual": None},
            )
            await self._audit(
                event_type="HEADER_MISMATCH",
                action="BLOCK_CALL",
                error_code=int(ver_missing_err.code),
                details=ver_missing_err.data,
            )
            return None, _json_error_response(ver_missing_err, req_id)

        quota_err = self._check_session_quota(req_principal_key)
        if quota_err is not None:
            await self._audit(
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(quota_err.code),
                details=quota_err.data,
            )
            return None, _json_error_response(quota_err, req_id)

        sess_rec = self._register_proxy_session(
            protocol_version=spoken_version,
            upstream_sid=upstream_sid,
            principal_key=req_principal_key,
            origin_key=req_origin_key,
        )
        self._logged_protocol_eras.add(spoken_version)
        await self._audit(
            event_type="PROTOCOL_SESSION",
            action="ALLOW",
            details={"method": "initialize", "protocol_version": spoken_version},
        )
        return sess_rec, None

    async def _scan_http_params_meta(
        self,
        meta: dict[str, Any],
        *,
        method: str,
        target_name: str | None,
        req_id: JsonRpcId | None,
    ) -> tuple[Any, bool, _BufferedHttpResponse | None]:
        if not meta:
            return meta, False, None
        try:
            verdict, sanitized_meta = await evaluate_json_payload_async(
                self.pipeline,
                meta,
                target=ScanTarget.TOOL_CALL_ARGS,
                server_id=self.server_id,
                tool_name=target_name or method,
                method=method,
                config=self.config,
            )
        except ShieldError as exc:
            if self._tripped:
                return meta, False, _json_error_response(self._halted_error(), req_id)
            await self._audit(
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(exc.code),
                details=exc.data,
            )
            return meta, False, _json_error_response(exc, req_id)

        if self._tripped:
            return meta, False, _json_error_response(self._halted_error(), req_id)

        if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
            meta_err = build_verdict_shield_error(
                verdict,
                direction=TransportDirection.CLIENT_TO_SERVER,
                extra_data={"tool": target_name or method, "target": "PARAMS_META"},
            )
            if verdict.action == RiskAction.KILL_CONNECTION:
                await self.trigger_kill_switch("Critical threat in outbound params._meta")
            await self._audit(
                event_type="SANITIZER_VERDICT",
                action=verdict.action.value,
                rule_id=first_rule_id(verdict),
                error_code=int(meta_err.code),
                risk_score=verdict.risk_score,
                details={"tool": target_name or method, "target": "PARAMS_META"},
            )
            safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
            return meta, False, _json_error_response(meta_err, req_id)

        if verdict.action == RiskAction.SANITIZE:
            san_audit_res = await self._audit(
                event_type="SANITIZER_VERDICT",
                action="SANITIZE",
                rule_id=first_rule_id(verdict),
                risk_score=verdict.risk_score,
                details={"tool": target_name or method, "target": "PARAMS_META"},
            )
            if is_audit_degraded_result(san_audit_res, self.audit):
                return meta, False, _json_error_response(make_audit_degraded_error(), req_id)
            safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
            return sanitized_meta, True, None
        return meta, False, None

    async def _scan_http_outbound_field(
        self,
        payload: Any,
        *,
        method: str,
        target_name: str | None,
        req_id: JsonRpcId | None,
        target_label: str,
        dlp_only: bool = False,
        escalate_sanitize_to_block: bool = False,
    ) -> tuple[Any, bool, _BufferedHttpResponse | None]:
        """Scan an arbitrary outbound HTTP JSON-RPC field with optional DLP-only or block escalation."""
        if not has_scannable_strings(payload):
            return payload, False, None
        eff_tool = target_name or method
        try:
            if dlp_only:
                verdict = await evaluate_opaque_dlp_async(
                    self.pipeline,
                    payload,
                    server_id=self.server_id,
                    tool_name=eff_tool,
                    method=method,
                    config=self.config,
                )
                sanitized_val = payload
            elif isinstance(payload, str):
                verdict = await evaluate_text_async(
                    self.pipeline,
                    payload,
                    target=ScanTarget.TOOL_CALL_ARGS,
                    server_id=self.server_id,
                    tool_name=eff_tool,
                    method=method,
                    config=self.config,
                )
                sanitized_val = (
                    verdict.sanitized_text if verdict.sanitized_text is not None else payload
                )
            else:
                verdict, sanitized_val = await evaluate_json_payload_async(
                    self.pipeline,
                    payload,
                    target=ScanTarget.TOOL_CALL_ARGS,
                    server_id=self.server_id,
                    tool_name=eff_tool,
                    method=method,
                    config=self.config,
                )
        except ShieldError as exc:
            if self._tripped:
                return payload, False, _json_error_response(self._halted_error(), req_id)
            await self._audit(
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(exc.code),
                details=exc.data,
            )
            return payload, False, _json_error_response(exc, req_id)

        if self._tripped:
            return payload, False, _json_error_response(self._halted_error(), req_id)

        if escalate_sanitize_to_block and verdict.action == RiskAction.SANITIZE:
            verdict = EngineVerdict(
                action=RiskAction.BLOCK_CALL,
                risk_score=max(self.config.sanitizer.block_threshold, verdict.risk_score),
                findings=verdict.findings,
                sanitized_text=None,
                blocked_error_code=verdict.blocked_error_code
                or int(JsonRpcErrorCode.PROMPT_INJECTION_BLOCKED),
                latency_ms=verdict.latency_ms,
            )

        if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
            field_err = build_verdict_shield_error(
                verdict,
                direction=TransportDirection.CLIENT_TO_SERVER,
                extra_data={"tool": eff_tool, "target": target_label},
            )
            if verdict.action == RiskAction.KILL_CONNECTION:
                await self.trigger_kill_switch(f"Critical threat in outbound {target_label}")
            await self._audit(
                event_type="SANITIZER_VERDICT",
                action=verdict.action.value,
                rule_id=first_rule_id(verdict),
                error_code=int(field_err.code),
                risk_score=verdict.risk_score,
                details={"tool": eff_tool, "target": target_label},
            )
            safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
            return payload, False, _json_error_response(field_err, req_id)

        if verdict.action == RiskAction.SANITIZE:
            san_audit_res = await self._audit(
                event_type="SANITIZER_VERDICT",
                action="SANITIZE",
                rule_id=first_rule_id(verdict),
                risk_score=verdict.risk_score,
                details={"tool": eff_tool, "target": target_label},
            )
            if is_audit_degraded_result(san_audit_res, self.audit):
                return payload, False, _json_error_response(make_audit_degraded_error(), req_id)
            safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
            return sanitized_val, True, None

        return payload, False, None

    async def _scan_http_catchall_params(
        self,
        raw_params: Any,
        *,
        method: str,
        target_name: str | None,
        req_id: JsonRpcId | None,
        is_notification: bool = False,
    ) -> tuple[Any, bool, _BufferedHttpResponse | None]:
        """Scan cursors (DLP-only), URIs, opaque requestState, and remaining outbound HTTP params."""
        label = "NOTIFICATION_PARAMS" if is_notification else "OUTBOUND_PARAMS"
        if isinstance(raw_params, list):
            return await self._scan_http_outbound_field(
                raw_params,
                method=method,
                target_name=target_name,
                req_id=req_id,
                target_label=label,
            )
        if not isinstance(raw_params, dict):
            return raw_params, False, None

        handled: set[str] = {"_meta"}
        if not is_notification:
            method_handled = {
                "tools/call": {"name", "arguments", "requestState", "inputResponses"},
                "prompts/get": {"name", "arguments", "requestState", "inputResponses"},
                "completion/complete": {"ref", "argument", "context"},
                "resources/read": {"uri", "requestState", "inputResponses"},
                "subscriptions/listen": {"notifications"},
            }.get(method)
            if method_handled:
                handled.update(method_handled)

        if "cursor" not in handled and "cursor" in raw_params and raw_params["cursor"] is not None:
            handled.add("cursor")
            _, _, cur_err = await self._scan_http_outbound_field(
                raw_params["cursor"],
                method=method,
                target_name=target_name,
                req_id=req_id,
                target_label="PAGINATION_CURSOR",
                dlp_only=True,
            )
            if cur_err is not None:
                return raw_params, False, cur_err

        if (
            "requestState" not in handled
            and "requestState" in raw_params
            and raw_params["requestState"] is not None
        ):
            handled.add("requestState")
            _, _, rs_err = await self._scan_http_outbound_field(
                raw_params["requestState"],
                method=method,
                target_name=target_name,
                req_id=req_id,
                target_label="MRTR_REQUEST_STATE",
                dlp_only=True,
            )
            if rs_err is not None:
                return raw_params, False, rs_err

        if "uri" not in handled and "uri" in raw_params and raw_params["uri"] is not None:
            handled.add("uri")
            _, _, uri_err = await self._scan_http_outbound_field(
                raw_params["uri"],
                method=method,
                target_name=target_name,
                req_id=req_id,
                target_label="OUTBOUND_URI",
                escalate_sanitize_to_block=True,
            )
            if uri_err is not None:
                return raw_params, False, uri_err

        rem = {k: v for k, v in raw_params.items() if k not in handled}
        if rem:
            san_r, mod_r, rem_err = await self._scan_http_outbound_field(
                rem,
                method=method,
                target_name=target_name,
                req_id=req_id,
                target_label=label,
            )
            if rem_err is not None:
                return raw_params, False, rem_err
            if mod_r and isinstance(san_r, dict):
                new_params = {k: v for k, v in raw_params.items() if k in handled}
                new_params.update(san_r)
                return new_params, True, None

        return raw_params, False, None

    async def _scan_delete_response_body(self, del_bytes: bytes) -> _BufferedHttpResponse | None:
        if not del_bytes:
            return None
        raw_text = del_bytes.decode("utf-8", errors="replace")
        if has_configured_canaries(self.config, self.pipeline) and contains_canary_token(
            raw_text, self.config, self.pipeline
        ):
            synth = EngineVerdict(
                action=RiskAction.KILL_CONNECTION,
                risk_score=1.0,
                blocked_error_code=int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED),
            )
            can_err = CanaryLeakError(
                "Canary token leaked in upstream DELETE response",
                data={"server_id": self.server_id},
            )
            await self.trigger_kill_switch("Canary token leaked in upstream DELETE response")
            await self._audit(
                event_type="SANITIZER_VERDICT",
                action="KILL_CONNECTION",
                rule_id="CANARY_TOKEN_LEAK",
                error_code=int(can_err.code),
                risk_score=1.0,
                details=can_err.data,
            )
            safe_render_verdict_alert(self.telemetry, self.server_id, synth)
            return _json_error_response(can_err, None)

        if raw_text.strip():
            verdict = await evaluate_text_async(
                self.pipeline,
                raw_text,
                target=ScanTarget.TOOL_RESULT,
                server_id=self.server_id,
                config=self.config,
            )
            if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                verdict_err = build_verdict_shield_error(
                    verdict,
                    direction=TransportDirection.SERVER_TO_CLIENT,
                    message="PromptInjectionError: Unsafe upstream DELETE response body blocked",
                )
                if verdict.action == RiskAction.KILL_CONNECTION:
                    await self.trigger_kill_switch("Critical threat in upstream DELETE response body")
                await self._audit(
                    event_type="SANITIZER_VERDICT",
                    action=verdict.action.value,
                    rule_id=first_rule_id(verdict),
                    error_code=int(verdict_err.code),
                    risk_score=verdict.risk_score,
                    details={"target": "HTTP_DELETE_BODY"},
                )
                safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
                return _json_error_response(verdict_err, None)
        return None

    async def _dispatch_http(
        self,
        http_method: str,
        request_target: str,
        raw_headers: list[tuple[str, str]],
        body_bytes: bytes,
        *,
        client_ip: str | None = None,
    ) -> _BufferedHttpResponse | _StreamingSseResponse:
        tok = _CURRENT_SCAN_CLIENT_KEY.set(derive_scan_client_key(client_ip=client_ip))
        pv_tok = set_audit_protocol_version(None)
        try:
            return await self._dispatch_http_inner(
                http_method, request_target, raw_headers, body_bytes, client_ip=client_ip
            )
        except SchemaDriftError as exc:
            best_id = extract_id_best_effort(body_bytes)
            exc.data.setdefault("action", ShieldErrorAction.KILL_CONNECTION.value)
            exc.data.setdefault("reason", "schema_drift_detected")
            with contextlib.suppress(Exception):
                if not self._tripped:
                    await self.trigger_kill_switch(exc.message)
                await self._audit(
                    event_type="SCHEMA_DRIFT",
                    action="KILL_CONNECTION",
                    error_code=int(exc.code),
                    details=exc.data,
                )
            return _json_error_response(exc, best_id)
        except ShieldError as exc:
            best_id = extract_id_best_effort(body_bytes)
            with contextlib.suppress(Exception):
                await self._audit(
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(exc.code),
                    details=exc.data,
                )
            return _json_error_response(exc, best_id)
        except Exception:
            best_id = extract_id_best_effort(body_bytes)
            internal_err = ShieldError(
                "Internal proxy security enforcement error",
                code=JsonRpcErrorCode.INTERNAL_ERROR,
                http_status=500,
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "internal_proxy_error",
                },
            )
            with contextlib.suppress(Exception):
                await self._audit(
                    event_type="INTERNAL_ERROR",
                    action="BLOCK_CALL",
                    error_code=int(internal_err.code),
                    details=internal_err.data,
                )
            return _json_error_response(internal_err, best_id)
        finally:
            reset_audit_protocol_version(pv_tok)
            _CURRENT_SCAN_CLIENT_KEY.reset(tok)

    async def _dispatch_http_inner(
        self,
        http_method: str,
        request_target: str,
        raw_headers: list[tuple[str, str]],
        body_bytes: bytes,
        *,
        client_ip: str | None = None,
    ) -> _BufferedHttpResponse | _StreamingSseResponse:
        if self._tripped:
            return _json_error_response(
                self._halted_error(),
                extract_id_best_effort(body_bytes),
            )

        if len(body_bytes) > self.config.max_http_body_bytes:
            return _payload_too_large_response()

        try:
            parsed_headers: McpHttpHeaders = HeaderBodyValidator.parse_raw_headers(raw_headers)
        except HeaderMismatchError as exc:
            await self._audit(
                event_type="HEADER_MISMATCH", action="BLOCK_CALL", error_code=int(exc.code), details=exc.data
            )
            return _json_error_response(exc, extract_id_best_effort(body_bytes))

        try:
            HeaderBodyValidator.validate_host_and_origin(
                parsed_headers.host,
                parsed_headers.origin,
                allowed_hosts=self.config.allowed_hosts,
                allowed_origins=self.config.allowed_origins,
                bound_port=(self._bound_port or None),
                strict_loopback_origin_port=self.config.strict_same_port_loopback_origin,
            )
        except PolicyViolationError as exc:
            await self._audit(
                event_type="POLICY_VIOLATION", action="BLOCK_CALL", error_code=int(exc.code), details=exc.data
            )
            return _json_error_response(exc, extract_id_best_effort(body_bytes))

        try:
            claims = await self.auth_guard.validate_inbound_bearer_async(
                parsed_headers.authorization,
                expected_resource_uri=self.config.auth.expected_resource_uri,
                mcp_client_id=parsed_headers.mcp_client_id,
            )
        except (InboundAuthError, TokenPassthroughError, CimdSsrfError, UpstreamTimeoutError, ShieldError) as exc:
            if self._tripped and isinstance(exc, SessionHaltedError):
                return _json_error_response(self._halted_error(), extract_id_best_effort(body_bytes))
            await self._audit(
                event_type="AUTH_BLOCK", action="BLOCK_CALL", error_code=int(exc.code), details=exc.data
            )
            return _json_error_response(exc, extract_id_best_effort(body_bytes))

        if claims or (self.config.auth.require_inbound_auth and parsed_headers.authorization):
            _CURRENT_SCAN_CLIENT_KEY.set(
                derive_scan_client_key(
                    raw_headers,
                    verified_claims=claims,
                    client_ip=client_ip,
                    trust_raw_auth=bool(
                        parsed_headers.authorization
                        and (claims or self.config.auth.require_inbound_auth)
                    ),
                )
            )

        if self._tripped:
            return _json_error_response(
                self._halted_error(),
                extract_id_best_effort(body_bytes),
            )

        if getattr(self.audit, "audit_degraded", False):
            return _json_error_response(
                make_audit_degraded_error(),
                extract_id_best_effort(body_bytes),
            )

        rebinding_err = await self._check_upstream_rebinding()
        if rebinding_err is not None:
            await self._audit(
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(rebinding_err.code),
                details=rebinding_err.data,
            )
            return _json_error_response(rebinding_err, extract_id_best_effort(body_bytes))

        req_principal_key = _derive_http_principal_key(claims, parsed_headers.authorization)
        req_origin_key = _normalize_origin_key(parsed_headers.origin)
        strict_2026_cfg = self._is_strict_2026_config()

        post_envelope: Any = None
        if http_method == "POST":
            try:
                post_envelope = parse_jsonrpc_payload(body_bytes, max_depth=self.config.max_json_depth)
            except ShieldError as exc:
                await self._audit(
                    event_type="HEADER_MISMATCH",
                    action="BLOCK_CALL",
                    error_code=int(exc.code),
                    details=exc.data,
                )
                return _json_error_response(exc, extract_id_best_effort(body_bytes))

        bound_sess_rec: _ProxySessionRecord | None = None
        if parsed_headers.mcp_session_id is not None:
            is_post_init = (
                http_method == "POST"
                and isinstance(post_envelope, JsonRpcRequest)
                and post_envelope.method == "initialize"
            )
            if is_post_init:
                fix_err = HeaderMismatchError(
                    "HeaderMismatchError: Client-supplied Mcp-Session-Id is forbidden on initialize",
                    data={"header": "Mcp-Session-Id", "reason": "session_fixation_rejected"},
                )
                await self._audit(
                    event_type="HEADER_MISMATCH",
                    action="BLOCK_CALL",
                    error_code=int(fix_err.code),
                    details=fix_err.data,
                )
                return _json_error_response(fix_err, extract_id_best_effort(body_bytes))

            if not is_proxy_minted_session_id(parsed_headers.mcp_session_id):
                fmt_err = HeaderMismatchError(
                    "HeaderMismatchError: Non-conforming Mcp-Session-Id format",
                    data={"header": "Mcp-Session-Id", "reason": "invalid_session_id_format"},
                )
                await self._audit(
                    event_type="HEADER_MISMATCH",
                    action="BLOCK_CALL",
                    error_code=int(fmt_err.code),
                    details=fmt_err.data,
                )
                return _json_error_response(fmt_err, extract_id_best_effort(body_bytes))

            bound_sess_rec = self._lookup_session_record(parsed_headers.mcp_session_id)
            if bound_sess_rec is None:
                unk_err = ShieldError(
                    "Unknown or expired Mcp-Session-Id",
                    code=JsonRpcErrorCode.INVALID_REQUEST,
                    http_status=404,
                    data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "unknown_session_id"},
                )
                await self._audit(
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(unk_err.code),
                    details=unk_err.data,
                )
                return _json_error_response(unk_err, extract_id_best_effort(body_bytes))

            if bound_sess_rec.closing or bound_sess_rec.closed_event.is_set():
                cls_err = ShieldError(
                    "Session is currently closing",
                    code=JsonRpcErrorCode.INVALID_REQUEST,
                    http_status=409,
                    data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "session_closing"},
                )
                return _json_error_response(cls_err, extract_id_best_effort(body_bytes))
            if (
                bound_sess_rec.principal_key is not None or req_principal_key is not None
            ) and bound_sess_rec.principal_key != req_principal_key:
                prin_err = InboundAuthError(
                    "Session principal binding mismatch",
                    data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "session_principal_mismatch"},
                )
                await self._audit(
                    event_type="AUTH_BLOCK",
                    action="BLOCK_CALL",
                    error_code=int(prin_err.code),
                    details=prin_err.data,
                )
                return _json_error_response(prin_err, extract_id_best_effort(body_bytes))
            if bound_sess_rec.origin_key != req_origin_key:
                orig_err = PolicyViolationError(
                    "Session Origin binding mismatch",
                    data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "session_origin_mismatch"},
                )
                await self._audit(
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(orig_err.code),
                    details=orig_err.data,
                )
                return _json_error_response(orig_err, extract_id_best_effort(body_bytes))

        bound_sess_proto = bound_sess_rec.protocol_version if bound_sess_rec is not None else None
        if (
            http_method == "GET"
            and bound_sess_rec is None
            and parsed_headers.protocol_version is None
            and not self.config.strict_protocol_version
            and not strict_2026_cfg
        ):
            effective_proto = LEGACY_PROTOCOL_VERSION
        else:
            effective_proto = bound_sess_proto or parsed_headers.protocol_version or (
                LEGACY_PROTOCOL_VERSION if parsed_headers.mcp_session_id else self.config.protocol_version
            )
        strict_2026 = bool(
            (strict_2026_cfg or self.config.strict_protocol_version)
            and effective_proto >= MODERN_PROTOCOL_VERSION
        )

        if http_method == "DELETE":
            strict_delete_proto_ok = (
                parsed_headers.protocol_version == bound_sess_proto
                and bound_sess_proto == self.config.protocol_version
            ) if self.config.strict_protocol_version else (
                parsed_headers.protocol_version in (None, bound_sess_proto)
            )
            can_delete_legacy = (
                not strict_2026_cfg
                and strict_delete_proto_ok
                and bool(parsed_headers.mcp_session_id)
                and bound_sess_rec is not None
                and bound_sess_proto in LEGACY_HANDSHAKE_VERSIONS
            )
            if not can_delete_legacy:
                allow_hdr = "POST" if strict_2026 else "POST, GET"
                await self._audit(
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(JsonRpcErrorCode.INVALID_REQUEST),
                    details={"method": http_method, "reason": ShieldErrorReason.METHOD_NOT_ALLOWED.value},
                )
                return _method_not_allowed_response(
                    allow_hdr, ShieldErrorReason.METHOD_NOT_ALLOWED.value, extract_id_best_effort(body_bytes)
                )
            if bound_sess_rec is None:
                raise RuntimeError("internal invariant violated: bound_sess_rec is not None")
            set_audit_protocol_version(bound_sess_proto)
            try:
                await self._await_with_abort(self._ensure_upstream_pinned())
            except (_KillSwitchAbortedError, _SessionClosedAbortedError):
                return _json_error_response(self._halted_error(), None)
            except CimdSsrfError as exc:
                await self._audit(
                    event_type="AUTH_BLOCK", action="BLOCK_CALL", error_code=int(exc.code), details=exc.data
                )
                return _json_error_response(exc, None)
            if self._tripped:
                return _json_error_response(self._halted_error(), None)
            bound_sess_rec.closing = True
            try:
                client = self._get_client()
                outbound_del_headers = self._build_outbound_headers(
                    raw_headers,
                    protocol_version=bound_sess_proto,
                    override_session_id=bound_sess_rec.upstream_sid,
                    strip_session_id=(bound_sess_rec.upstream_sid is None),
                )
                del_req = client.build_request("DELETE", self.upstream_url, headers=outbound_del_headers)
                del_resp = await self._await_with_abort(client.send(del_req, stream=True))
            except (_KillSwitchAbortedError, _SessionClosedAbortedError, SessionHaltedError):
                bound_sess_rec.closing = False
                return _json_error_response(self._halted_error(), None)
            except CimdSsrfError as exc:
                bound_sess_rec.closing = False
                await self._audit(
                    event_type="AUTH_BLOCK", action="BLOCK_CALL", error_code=int(exc.code), details=exc.data
                )
                return _json_error_response(exc, None)
            except (httpx.TimeoutException, httpx.ConnectError, httpx.NetworkError, httpx.TransportError, httpx.HTTPError) as exc:
                bound_sess_rec.closing = False
                if self._tripped:
                    return _json_error_response(self._halted_error(), None)
                t_err = UpstreamTimeoutError(f"Upstream timeout/unreachable on DELETE: {exc}")
                await self._audit(
                    event_type="UPSTREAM_TIMEOUT",
                    action="BLOCK_CALL",
                    error_code=int(t_err.code),
                    details={"error": str(exc)},
                )
                return _json_error_response(t_err, None)

            del_hdrs_list = list(del_resp.headers.multi_items())
            upstream_closed_session = (200 <= del_resp.status_code < 300) or (del_resp.status_code == 404)
            try:
                del_bytes = await self._await_with_abort(
                    _aread_httpx_bounded(
                        del_resp, self.config.max_response_bytes, self.config.upstream_timeout_seconds
                    )
                )
                if del_resp.status_code == 401:
                    if self._tripped:
                        return _json_error_response(self._halted_error(), None)
                    return await self._handle_401_response(del_hdrs_list, del_bytes, None)
                hdr_err = await self._inspect_upstream_response_headers(del_hdrs_list)
                if hdr_err is not None:
                    return _json_error_response(hdr_err, None)
                scan_del_err = await self._scan_delete_response_body(del_bytes)
                if scan_del_err is not None:
                    return scan_del_err
                if self._tripped:
                    return _json_error_response(self._halted_error(), None)
                relay_del_hdrs = _extract_relay_session_headers(del_hdrs_list)
                out_del_hdrs = [("Content-Type", "application/json; charset=utf-8"), *relay_del_hdrs]
                return _BufferedHttpResponse(del_resp.status_code, out_del_hdrs, del_bytes)
            except (_KillSwitchAbortedError, _SessionClosedAbortedError):
                return _json_error_response(self._halted_error(), None)
            except _UpstreamResponseTooLargeError:
                return _json_error_response(
                    PolicyViolationError(
                        "Upstream DELETE response exceeded max_response_bytes",
                        data={"action": "BLOCK_CALL", "reason": "response_too_large"},
                    ),
                    None,
                )
            except ShieldError as exc:
                return _json_error_response(exc, None)
            except Exception as exc:
                if self._tripped:
                    return _json_error_response(self._halted_error(), None)
                return _json_error_response(
                    UpstreamTimeoutError(f"Error reading upstream DELETE response: {exc}"), None
                )
            finally:
                with contextlib.suppress(Exception):
                    await del_resp.aclose()
                if upstream_closed_session:
                    await self._purge_and_abort_session(bound_sess_rec)
                else:
                    bound_sess_rec.closing = False

        if http_method not in ("POST", "GET"):
            allow_hdr = "POST" if strict_2026 else "POST, GET"
            await self._audit(
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(JsonRpcErrorCode.INVALID_REQUEST),
                details={"method": http_method, "reason": ShieldErrorReason.METHOD_NOT_ALLOWED.value},
            )
            return _method_not_allowed_response(
                allow_hdr, ShieldErrorReason.METHOD_NOT_ALLOWED.value, extract_id_best_effort(body_bytes)
            )

        if http_method == "GET":
            if parsed_headers.protocol_version is not None:
                try:
                    HeaderBodyValidator._validate_protocol_token(
                        parsed_headers.protocol_version,
                        field_name="MCP-Protocol-Version",
                    )
                except HeaderMismatchError as ver_tok_err:
                    await self._audit(
                        event_type="HEADER_MISMATCH",
                        action="BLOCK_CALL",
                        error_code=int(ver_tok_err.code),
                        details=ver_tok_err.data,
                    )
                    return _json_error_response(ver_tok_err, None)
            if (
                parsed_headers.protocol_version is not None
                and bound_sess_proto is not None
                and parsed_headers.protocol_version != bound_sess_proto
            ):
                ver_err = HeaderMismatchError(
                    "HeaderMismatchError: Conflicting or disallowed MCP-Protocol-Version on GET",
                    data={
                        "header": "MCP-Protocol-Version",
                        "expected": bound_sess_proto,
                        "actual": parsed_headers.protocol_version,
                    },
                )
                await self._audit(
                    event_type="HEADER_MISMATCH",
                    action="BLOCK_CALL",
                    error_code=int(ver_err.code),
                    details=ver_err.data,
                )
                return _json_error_response(ver_err, None)
            if (
                self.config.strict_protocol_version
                and parsed_headers.protocol_version != self.config.protocol_version
            ):
                if self.config.protocol_version >= MODERN_PROTOCOL_VERSION or strict_2026:
                    set_audit_protocol_version(effective_proto)
                    await self._audit(
                        event_type="POLICY_VIOLATION",
                        action="BLOCK_CALL",
                        error_code=int(JsonRpcErrorCode.INVALID_REQUEST),
                        details={
                            "method": "GET",
                            "reason": ShieldErrorReason.GET_STREAM_REMOVED_IN_2026_07_28.value,
                        },
                    )
                    return _method_not_allowed_response(
                        "POST", ShieldErrorReason.GET_STREAM_REMOVED_IN_2026_07_28.value
                    )
                ver_err = HeaderMismatchError(
                    "HeaderMismatchError: Conflicting or disallowed MCP-Protocol-Version on GET",
                    data={
                        "header": "MCP-Protocol-Version",
                        "expected": self.config.protocol_version,
                        "actual": parsed_headers.protocol_version,
                    },
                )
                await self._audit(
                    event_type="HEADER_MISMATCH",
                    action="BLOCK_CALL",
                    error_code=int(ver_err.code),
                    details=ver_err.data,
                )
                return _json_error_response(ver_err, None)
            if strict_2026_cfg or (
                parsed_headers.protocol_version is not None
                and parsed_headers.protocol_version >= MODERN_PROTOCOL_VERSION
            ):
                set_audit_protocol_version(effective_proto)
                await self._audit(
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(JsonRpcErrorCode.INVALID_REQUEST),
                    details={
                        "method": "GET",
                        "reason": ShieldErrorReason.GET_STREAM_REMOVED_IN_2026_07_28.value,
                    },
                )
                return _method_not_allowed_response(
                    "POST", ShieldErrorReason.GET_STREAM_REMOVED_IN_2026_07_28.value
                )
            if parsed_headers.protocol_version in LEGACY_HANDSHAKE_VERSIONS and bound_sess_rec is None:
                set_audit_protocol_version(effective_proto)
                uninit_get_err = HeaderMismatchError(
                    "HeaderMismatchError: Uninitialized 2025-11-25 GET stream without session rejected",
                    data={"reason": "uninitialized_legacy_request", "method": "GET"},
                )
                await self._audit(
                    event_type="HEADER_MISMATCH",
                    action="BLOCK_CALL",
                    error_code=int(uninit_get_err.code),
                    details=uninit_get_err.data,
                )
                return _json_error_response(uninit_get_err, None)
            set_audit_protocol_version(effective_proto)
            try:
                await self._await_with_abort(self._ensure_upstream_pinned())
            except (_KillSwitchAbortedError, _SessionClosedAbortedError):
                return _json_error_response(self._halted_error(), None)
            except CimdSsrfError as exc:
                await self._audit(
                    event_type="AUTH_BLOCK", action="BLOCK_CALL", error_code=int(exc.code), details=exc.data
                )
                return _json_error_response(exc, None)
            if self._tripped:
                return _json_error_response(self._halted_error(), None)

            client = self._get_client()
            outbound_headers = self._build_outbound_headers(
                raw_headers,
                default_accept="text/event-stream",
                protocol_version=effective_proto,
                override_session_id=(bound_sess_rec.upstream_sid if bound_sess_rec is not None else None),
                strip_session_id=(bound_sess_rec is None or bound_sess_rec.upstream_sid is None),
            )
            try:
                req = client.build_request("GET", self.upstream_url, headers=outbound_headers)
                upstream_resp = await self._await_with_abort(
                    self._send_get_tracking_readiness(client, req, bound_sess_rec)
                )
            except (_KillSwitchAbortedError, _SessionClosedAbortedError):
                return _json_error_response(self._halted_error(), None)
            except CimdSsrfError as exc:
                await self._audit(
                    event_type="AUTH_BLOCK", action="BLOCK_CALL", error_code=int(exc.code), details=exc.data
                )
                return _json_error_response(exc, None)
            except (httpx.RemoteProtocolError, httpx.DecodingError, httpx.ProtocolError) as exc:
                if self._tripped:
                    return _json_error_response(self._halted_error(), None)
                p_err = HeaderMismatchError(
                    f"Upstream HTTP protocol or decoding error on GET: {exc}",
                    data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "upstream_protocol_error"},
                )
                await self._audit(
                    event_type="HEADER_MISMATCH",
                    action="BLOCK_CALL",
                    error_code=int(p_err.code),
                    details=p_err.data,
                )
                return _json_error_response(p_err, None)
            except (httpx.TimeoutException, httpx.ConnectError, httpx.NetworkError, httpx.TransportError, httpx.HTTPError) as exc:
                if self._tripped:
                    return _json_error_response(self._halted_error(), None)
                t_err = UpstreamTimeoutError(f"Upstream timeout/unreachable on GET: {exc}")
                await self._audit(
                    event_type="UPSTREAM_TIMEOUT",
                    action="BLOCK_CALL",
                    error_code=int(t_err.code),
                    details={"error": str(exc)},
                )
                return _json_error_response(t_err, None)

            if self._tripped:
                with contextlib.suppress(Exception):
                    await upstream_resp.aclose()
                return _json_error_response(self._halted_error(), None)

            resp_hdrs_list = list(upstream_resp.headers.multi_items())
            if upstream_resp.status_code == 401:
                try:
                    body_401 = await self._await_with_abort(
                        _aread_httpx_bounded(
                            upstream_resp,
                            self.config.max_response_bytes,
                            self.config.upstream_timeout_seconds,
                        )
                    )
                except (_KillSwitchAbortedError, _SessionClosedAbortedError):
                    return _json_error_response(self._halted_error(), None)
                except _UpstreamResponseTooLargeError:
                    return _json_error_response(
                        PolicyViolationError(
                            "Upstream 401 response exceeded max_response_bytes",
                            data={"action": "BLOCK_CALL", "reason": "response_too_large"},
                        ),
                        None,
                    )
                except ShieldError as exc:
                    return _json_error_response(exc, None)
                except (httpx.RemoteProtocolError, httpx.DecodingError, httpx.ProtocolError) as exc:
                    if self._tripped:
                        return _json_error_response(self._halted_error(), None)
                    p_err = HeaderMismatchError(
                        f"Upstream HTTP protocol or decoding error reading GET 401: {exc}",
                        data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "upstream_protocol_error"},
                    )
                    await self._audit(
                        event_type="HEADER_MISMATCH",
                        action="BLOCK_CALL",
                        error_code=int(p_err.code),
                        details=p_err.data,
                    )
                    return _json_error_response(p_err, None)
                except (TimeoutError, httpx.TimeoutException, httpx.TransportError, httpx.HTTPError) as exc:
                    if self._tripped:
                        return _json_error_response(self._halted_error(), None)
                    t_err = UpstreamTimeoutError(f"Upstream timeout reading GET 401: {exc}")
                    await self._audit(
                        event_type="UPSTREAM_TIMEOUT",
                        action="BLOCK_CALL",
                        error_code=int(t_err.code),
                        details={"error": str(exc)},
                    )
                    return _json_error_response(t_err, None)
                finally:
                    await upstream_resp.aclose()
                if self._tripped:
                    return _json_error_response(self._halted_error(), None)
                return await self._handle_401_response(resp_hdrs_list, body_401, None)

            try:
                up_get_sid = _extract_validated_upstream_session_id(
                    resp_hdrs_list,
                    allow_session_id=(not strict_2026 and effective_proto < MODERN_PROTOCOL_VERSION),
                )
                hdr_err = await self._inspect_upstream_response_headers(resp_hdrs_list)
            except Exception as exc:
                await upstream_resp.aclose()
                if isinstance(exc, ShieldError):
                    return _json_error_response(exc, None)
                raise
            if hdr_err is not None:
                await upstream_resp.aclose()
                return _json_error_response(hdr_err, None)
            if self._tripped:
                await upstream_resp.aclose()
                return _json_error_response(self._halted_error(), None)

            eff_up_get_sid = (
                bound_sess_rec.upstream_sid
                if (bound_sess_rec is not None and bound_sess_rec.upstream_sid)
                else up_get_sid
            )
            if "text/event-stream" in upstream_resp.headers.get("content-type", "").lower():
                return self._stream_sse_response(
                    upstream_resp,
                    req_id=None,
                    req_method=None,
                    target_name=None,
                    allow_responses=False,
                    disallow_server_requests=bool(strict_2026 or effective_proto >= MODERN_PROTOCOL_VERSION),
                    extra_response_headers=_extract_relay_session_headers(resp_hdrs_list),
                    upstream_session_id=eff_up_get_sid,
                    mrtr_session_id=f"{effective_proto}:{parsed_headers.mcp_session_id or '__stateless__'}",
                    mrtr_principal_key=req_principal_key,
                    proxy_session_id=parsed_headers.mcp_session_id,
                    session_abort_event=(bound_sess_rec.closed_event if bound_sess_rec is not None else None),
                    upstream_base_headers=outbound_headers,
                )

            try:
                raw_resp = await self._await_with_abort(
                    _aread_httpx_bounded(
                        upstream_resp,
                        self.config.max_response_bytes,
                        self.config.upstream_timeout_seconds,
                    )
                )
            except (_KillSwitchAbortedError, _SessionClosedAbortedError):
                return _json_error_response(self._halted_error(), None)
            except _UpstreamResponseTooLargeError:
                return _json_error_response(
                    PolicyViolationError(
                        "Upstream GET response exceeded max_response_bytes",
                        data={"action": "BLOCK_CALL", "reason": "response_too_large"},
                    ),
                    None,
                )
            except ShieldError as exc:
                return _json_error_response(exc, None)
            except (httpx.RemoteProtocolError, httpx.DecodingError, httpx.ProtocolError) as exc:
                if self._tripped:
                    return _json_error_response(self._halted_error(), None)
                p_err = HeaderMismatchError(
                    f"Upstream HTTP protocol or decoding error reading GET body: {exc}",
                    data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "upstream_protocol_error"},
                )
                await self._audit(
                    event_type="HEADER_MISMATCH",
                    action="BLOCK_CALL",
                    error_code=int(p_err.code),
                    details=p_err.data,
                )
                return _json_error_response(p_err, None)
            except (TimeoutError, httpx.TimeoutException, httpx.TransportError, httpx.HTTPError) as exc:
                if self._tripped:
                    return _json_error_response(self._halted_error(), None)
                t_err = UpstreamTimeoutError(f"Upstream timeout reading GET body: {exc}")
                await self._audit(
                    event_type="UPSTREAM_TIMEOUT",
                    action="BLOCK_CALL",
                    error_code=int(t_err.code),
                    details={"error": str(exc)},
                )
                return _json_error_response(t_err, None)
            finally:
                await upstream_resp.aclose()

            if self._tripped:
                return _json_error_response(self._halted_error(), None)
            return await self._inspect_get_buffered_response(
                upstream_resp.status_code,
                raw_resp,
                disallow_server_requests=bool(strict_2026 or effective_proto >= MODERN_PROTOCOL_VERSION),
                principal_key=req_principal_key,
                session_id=parsed_headers.mcp_session_id,
                protocol_version=effective_proto,
                upstream_session_id=eff_up_get_sid,
                upstream_base_headers=outbound_headers,
            )

        # POST pre-flight JSON-RPC + protocol negotiation + SEP-2243 validation BEFORE touching upstream
        allow_legacy_session = bound_sess_proto in LEGACY_HANDSHAKE_VERSIONS
        envelope = post_envelope
        try:
            spoken_version = HeaderBodyValidator.resolve_and_validate_request(
                parsed_headers,
                envelope,
                strict_protocol_version=self.config.strict_protocol_version,
                expected_protocol_version=self.config.protocol_version,
                bound_session_version=bound_sess_proto,
                allow_legacy_session=allow_legacy_session,
            )
        except ShieldError as exc:
            await self._audit(
                event_type="HEADER_MISMATCH", action="BLOCK_CALL", error_code=int(exc.code), details=exc.data
            )
            return _json_error_response(exc, extract_id_best_effort(body_bytes))

        set_audit_protocol_version(spoken_version)
        strict_2026 = bool(
            (strict_2026_cfg or self.config.strict_protocol_version)
            and spoken_version >= MODERN_PROTOCOL_VERSION
        )

        if isinstance(envelope, list):
            raise RuntimeError("internal invariant violated: not isinstance(envelope, list)")
        if isinstance(envelope, JsonRpcResponse) and spoken_version >= MODERN_PROTOCOL_VERSION:
            resp_err = ShieldError(
                "JSON-RPC responses must not be POSTed by client in MCP 2026-07-28",
                code=JsonRpcErrorCode.INVALID_REQUEST,
                http_status=400,
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": ShieldErrorReason.CLIENT_RESPONSE_NOT_ALLOWED.value,
                },
            )
            await self._audit(
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(resp_err.code),
                details=resp_err.data,
            )
            return _json_error_response(resp_err, extract_id_best_effort(body_bytes))

        req_id: JsonRpcId | None = envelope.id if isinstance(envelope, JsonRpcRequest) else None
        req_method: str | None = getattr(envelope, "method", None)
        if req_method == "initialize":
            quota_pre_err = self._check_session_quota(req_principal_key)
            if quota_pre_err is not None:
                await self._audit(
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(quota_pre_err.code),
                    details=quota_pre_err.data,
                )
                return _json_error_response(quota_pre_err, req_id)
        raw_params = getattr(envelope, "params", None)
        params = raw_params if isinstance(raw_params, dict) else {}
        is_paginated_page = (
            req_method in {"tools/list", "resources/list", "prompts/list"}
            and isinstance(params.get("cursor"), str)
            and bool(params["cursor"].strip())
        )
        request_meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else None

        if request_meta is not None and (
            "io.modelcontextprotocol/clientMetadataUrl" in request_meta
            or "client_id" in request_meta
        ):
            if self._tripped:
                return _json_error_response(self._halted_error(), req_id)
            try:
                await self.auth_guard.validate_inbound_bearer_async(
                    parsed_headers.authorization,
                    expected_resource_uri=self.config.auth.expected_resource_uri,
                    mcp_client_id=parsed_headers.mcp_client_id,
                    request_meta=request_meta,
                )
            except (InboundAuthError, TokenPassthroughError, CimdSsrfError, UpstreamTimeoutError, ShieldError) as exc:
                if self._tripped and isinstance(exc, SessionHaltedError):
                    return _json_error_response(self._halted_error(), req_id)
                await self._audit(
                    event_type="AUTH_BLOCK", action="BLOCK_CALL", error_code=int(exc.code), details=exc.data
                )
                return _json_error_response(exc, req_id)
            if self._tripped:
                return _json_error_response(self._halted_error(), req_id)

        target_name: str | None = (
            str(params.get("name", ""))
            if req_method in {"tools/call", "prompts/get"}
            else (str(params.get("uri", "")) if req_method == "resources/read" else None)
        )
        bind_prompt_get_arguments(params.get("arguments") if req_method == "prompts/get" else None)

        if isinstance(envelope, JsonRpcRequest) and req_method in STRICT_PIN_GATED_METHODS:
            gate_err = await check_strict_server_pin_gate(
                schema_lock=self.schema_lock,
                config=self.config,
                server_id=self.server_id,
                method=req_method,
                protocol_version=spoken_version,
            )
            if gate_err is not None:
                await self._audit(
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(gate_err.code),
                    details=gate_err.data,
                )
                return _json_error_response(gate_err, req_id)

        req_modified = False
        mutable_obj: dict[str, Any] | None = None

        if isinstance(envelope, JsonRpcRequest) and req_method == "tools/call":
            tool_name = str(params.get("name", ""))
            raw_arguments = params.get("arguments")
            if raw_arguments is not None and not isinstance(raw_arguments, dict):
                # A list or string would skip inputSchema validation and the TOOL_CALL_ARGS
                # scan (both ran on {}) while the original value was forwarded upstream.
                args_err = PolicyViolationError(
                    f"Tool arguments for '{tool_name}' must be a JSON object",
                    data={
                        "action": ShieldErrorAction.BLOCK_CALL.value,
                        "reason": "invalid_tool_arguments",
                        "tool": tool_name,
                    },
                )
                await self._audit(
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(args_err.code),
                    details=args_err.data,
                )
                return _json_error_response(args_err, req_id)
            arguments = raw_arguments if isinstance(raw_arguments, dict) else {}

            try:
                if (
                    self.config.schema_lock.pin_mode == PinMode.TOFU
                    and callable(getattr(self.schema_lock, "_is_implicit_tofu_enabled", None))
                    and self.schema_lock._is_implicit_tofu_enabled()
                    and getattr(self.schema_lock, "_discover_tools_fn", None)
                    is getattr(self.schema_lock, "_transport_bound_discover_fn", None)
                ):
                    pin_kwargs = _optional_kw_subset(
                        is_entry_pinned_async,
                        {
                            "principal_key": req_principal_key,
                            "session_id": parsed_headers.mcp_session_id,
                        },
                    )
                    tools_pinned_now = await is_entry_pinned_async(
                        self.schema_lock,
                        self.server_id,
                        "tools/list",
                        protocol_version=spoken_version,
                        **pin_kwargs,
                    )
                    if self._tripped:
                        return _json_error_response(self._halted_error(), req_id)
                    if not tools_pinned_now:
                        ok_pf, probe_err_pf = await self._run_http_reverify_probe(
                            raw_headers,
                            protocol_version=spoken_version,
                            principal_key=req_principal_key,
                            session_id=parsed_headers.mcp_session_id,
                            upstream_session_id=(bound_sess_rec.upstream_sid if bound_sess_rec is not None else None),
                        )
                        if not ok_pf and probe_err_pf is not None:
                            if isinstance(probe_err_pf, SchemaDriftError):
                                probe_err_pf.data.setdefault("action", ShieldErrorAction.KILL_CONNECTION.value)
                                probe_err_pf.data.setdefault("reason", "schema_drift_detected")
                                if not self._tripped:
                                    await self.trigger_kill_switch(probe_err_pf.message)
                                await self._audit(
                                    event_type="SCHEMA_DRIFT",
                                    action="KILL_CONNECTION",
                                    error_code=int(probe_err_pf.code),
                                    details=probe_err_pf.data,
                                )
                            return _json_error_response(probe_err_pf, req_id)
                        if self._tripped:
                            return _json_error_response(self._halted_error(), req_id)

                ver_kwargs = _optional_kw_subset(
                    verify_tool_call_allowed_async,
                    {
                        "principal_key": req_principal_key,
                        "session_id": parsed_headers.mcp_session_id,
                    },
                )
                allowed, needs_reverify = await verify_tool_call_allowed_async(
                    self.schema_lock,
                    self.server_id,
                    tool_name,
                    arguments,
                    cache_scope=None,
                    protocol_version=spoken_version,
                    **ver_kwargs,
                )
            except SchemaDriftError as exc:
                exc.data.setdefault("action", ShieldErrorAction.KILL_CONNECTION.value)
                exc.data.setdefault("reason", "schema_drift_detected")
                await self.trigger_kill_switch(exc.message)
                await self._audit(
                    event_type="SCHEMA_DRIFT", action="KILL_CONNECTION", error_code=int(exc.code), details=exc.data
                )
                return _json_error_response(exc, req_id)
            except PolicyViolationError as exc:
                pin_hint = exc.data.get("pin_command") if isinstance(exc.data, dict) else None
                if isinstance(pin_hint, str) and pin_hint.strip():
                    safe_render_schema_drift_diff(
                        self.telemetry,
                        self.server_id,
                        [
                            DriftItem(
                                kind="tool",
                                name=tool_name or "*",
                                field="unpinned",
                                expected_sha256=None,
                                actual_sha256=None,
                                expected_preview="pinned lockfile entry",
                                actual_preview=pin_hint,
                            )
                        ],
                    )
                await self._audit(
                    event_type="POLICY_VIOLATION", action="BLOCK_CALL", error_code=int(exc.code), details=exc.data
                )
                return _json_error_response(exc, req_id)

            if self._tripped:
                return _json_error_response(self._halted_error(), req_id)
            if not allowed:
                return _json_error_response(
                    PolicyViolationError(f"Tool call '{tool_name}' denied by schema policy", data={"tool": tool_name}),
                    req_id,
                )

            if "requestState" in params and params["requestState"] is not None:
                try:
                    unwrapped = self.auth_guard.unwrap_and_verify_mrtr_state(
                        self.server_id,
                        tool_name,
                        str(params["requestState"]),
                        session_id=f"{spoken_version}:{parsed_headers.mcp_session_id or '__stateless__'}",
                        principal_key=req_principal_key,
                    )
                    mutable_obj = envelope.model_dump(exclude_unset=True)
                    mutable_obj["params"]["requestState"] = unwrapped
                    req_modified = True
                except TokenPassthroughError as exc:
                    await self._audit(
                        event_type="AUTH_BLOCK", action="BLOCK_CALL", error_code=int(exc.code), details=exc.data
                    )
                    return _json_error_response(exc, req_id)

            if request_meta:
                san_meta, meta_mod, meta_err_resp = await self._scan_http_params_meta(
                    request_meta, method="tools/call", target_name=tool_name, req_id=req_id
                )
                if meta_err_resp is not None:
                    return meta_err_resp
                if self._tripped:
                    return _json_error_response(self._halted_error(), req_id)
                if meta_mod:
                    if mutable_obj is None:
                        mutable_obj = envelope.model_dump(exclude_unset=True)
                    mutable_obj["params"]["_meta"] = san_meta
                    req_modified = True

            try:
                verdict, sanitized_args = await evaluate_json_payload_async(
                    self.pipeline,
                    arguments,
                    target=ScanTarget.TOOL_CALL_ARGS,
                    server_id=self.server_id,
                    tool_name=tool_name,
                    method=req_method,
                    config=self.config,
                )
            except ShieldError as exc:
                if self._tripped:
                    return _json_error_response(self._halted_error(), req_id)
                await self._audit(
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(exc.code),
                    details=exc.data,
                )
                return _json_error_response(exc, req_id)

            if self._tripped:
                return _json_error_response(self._halted_error(), req_id)

            if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                arg_err = build_verdict_shield_error(
                    verdict,
                    direction=TransportDirection.CLIENT_TO_SERVER,
                    extra_data={"tool": tool_name},
                )
                if verdict.action == RiskAction.KILL_CONNECTION:
                    await self.trigger_kill_switch("Critical threat in outbound tool arguments")
                await self._audit(
                    event_type="SANITIZER_VERDICT",
                    action=verdict.action.value,
                    rule_id=first_rule_id(verdict),
                    error_code=int(arg_err.code),
                    risk_score=verdict.risk_score,
                    details={"tool": tool_name, "target": "TOOL_CALL_ARGS"},
                )
                safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
                return _json_error_response(arg_err, req_id)

            if self._tripped:
                return _json_error_response(self._halted_error(), req_id)

            if verdict.action == RiskAction.SANITIZE:
                san_audit_res = await self._audit(
                    event_type="SANITIZER_VERDICT",
                    action="SANITIZE",
                    rule_id=first_rule_id(verdict),
                    risk_score=verdict.risk_score,
                    details={"tool": tool_name, "target": "TOOL_CALL_ARGS"},
                )
                if is_audit_degraded_result(san_audit_res, self.audit):
                    return _json_error_response(make_audit_degraded_error(), req_id)
                if mutable_obj is None:
                    mutable_obj = envelope.model_dump(exclude_unset=True)
                mutable_obj["params"]["arguments"] = sanitized_args
                req_modified = True

            await report_arg_network_hints(
                self,
                tool_name=tool_name,
                arguments=sanitized_args if verdict.action == RiskAction.SANITIZE else arguments,
            )

            if self.config.sanitizer.scan_extended_outbound:
                if self.config.schema_lock.pin_mode == PinMode.AUDIT and tool_name:
                    _, _, name_err_resp = await self._scan_http_outbound_field(
                        tool_name,
                        method="tools/call",
                        target_name=tool_name,
                        req_id=req_id,
                        target_label="TOOL_CALL_NAME",
                        escalate_sanitize_to_block=True,
                    )
                    if name_err_resp is not None:
                        return name_err_resp
                if "requestState" in params and params["requestState"] is not None:
                    rs_val = (
                        mutable_obj["params"]["requestState"]
                        if mutable_obj is not None
                        else params["requestState"]
                    )
                    _, _, rs_err_resp = await self._scan_http_outbound_field(
                        rs_val,
                        method="tools/call",
                        target_name=tool_name,
                        req_id=req_id,
                        target_label="MRTR_REQUEST_STATE",
                        dlp_only=True,
                    )
                    if rs_err_resp is not None:
                        return rs_err_resp
                if "inputResponses" in params and params["inputResponses"] is not None:
                    san_ir, ir_mod, ir_err_resp = await self._scan_http_outbound_field(
                        params["inputResponses"],
                        method="tools/call",
                        target_name=tool_name,
                        req_id=req_id,
                        target_label="MRTR_INPUT_RESPONSES",
                    )
                    if ir_err_resp is not None:
                        return ir_err_resp
                    if ir_mod:
                        if mutable_obj is None:
                            mutable_obj = envelope.model_dump(exclude_unset=True)
                        mutable_obj["params"]["inputResponses"] = san_ir
                        req_modified = True

                cur_params = (
                    mutable_obj["params"]
                    if mutable_obj is not None and "params" in mutable_obj
                    else raw_params
                )
                san_cp, cp_mod, cp_err = await self._scan_http_catchall_params(
                    cur_params,
                    method="tools/call",
                    target_name=tool_name,
                    req_id=req_id,
                    is_notification=False,
                )
                if cp_err is not None:
                    return cp_err
                if cp_mod:
                    if mutable_obj is None:
                        mutable_obj = envelope.model_dump(exclude_unset=True)
                    mutable_obj["params"] = san_cp
                    req_modified = True

            if needs_reverify:
                ok, probe_err = await self._run_http_reverify_probe(
                    raw_headers,
                    protocol_version=spoken_version,
                    principal_key=req_principal_key,
                    session_id=parsed_headers.mcp_session_id,
                    upstream_session_id=(bound_sess_rec.upstream_sid if bound_sess_rec is not None else None),
                )
                if not ok and probe_err is not None:
                    if isinstance(probe_err, SchemaDriftError) and not self._tripped:
                        await self.trigger_kill_switch(probe_err.message)
                        await self._audit(
                            event_type="SCHEMA_DRIFT",
                            action="KILL_CONNECTION",
                            error_code=int(probe_err.code),
                            details=probe_err.data,
                        )
                    return _json_error_response(probe_err, req_id)
                if self._tripped:
                    return _json_error_response(self._halted_error(), req_id)

        else:
            if request_meta and req_method is not None:
                san_meta, meta_mod, meta_err_resp = await self._scan_http_params_meta(
                    request_meta, method=req_method, target_name=target_name, req_id=req_id
                )
                if meta_err_resp is not None:
                    return meta_err_resp
                if self._tripped:
                    return _json_error_response(self._halted_error(), req_id)
                if meta_mod:
                    if mutable_obj is None:
                        mutable_obj = envelope.model_dump(exclude_unset=True)
                    mutable_obj["params"]["_meta"] = san_meta
                    req_modified = True

            if (
                self.config.sanitizer.scan_extended_outbound
                and isinstance(envelope, JsonRpcRequest)
                and req_method in {"prompts/get", "completion/complete"}
            ):
                if req_method == "prompts/get":
                    if "requestState" in params and params["requestState"] is not None:
                        try:
                            unwrapped = self.auth_guard.unwrap_and_verify_mrtr_state(
                                self.server_id,
                                target_name or "prompts/get",
                                str(params["requestState"]),
                                session_id=f"{spoken_version}:{parsed_headers.mcp_session_id or '__stateless__'}",
                                principal_key=req_principal_key,
                            )
                            if mutable_obj is None:
                                mutable_obj = envelope.model_dump(exclude_unset=True)
                            mutable_obj["params"]["requestState"] = unwrapped
                            req_modified = True
                        except TokenPassthroughError as exc:
                            await self._audit(
                                event_type="AUTH_BLOCK",
                                action="BLOCK_CALL",
                                error_code=int(exc.code),
                                details=exc.data,
                            )
                            return _json_error_response(exc, req_id)

                    if "name" in params and params["name"] is not None:
                        _, _, pn_err = await self._scan_http_outbound_field(
                            params["name"],
                            method="prompts/get",
                            target_name=target_name,
                            req_id=req_id,
                            target_label="PROMPT_GET_NAME",
                            escalate_sanitize_to_block=True,
                        )
                        if pn_err is not None:
                            return pn_err

                    if "requestState" in params and params["requestState"] is not None:
                        rs_val = (
                            mutable_obj["params"]["requestState"]
                            if mutable_obj is not None
                            else params["requestState"]
                        )
                        _, _, prs_err = await self._scan_http_outbound_field(
                            rs_val,
                            method="prompts/get",
                            target_name=target_name,
                            req_id=req_id,
                            target_label="MRTR_REQUEST_STATE",
                            dlp_only=True,
                        )
                        if prs_err is not None:
                            return prs_err

                    if "arguments" in params and params["arguments"] is not None:
                        san_pa, pa_mod, pa_err = await self._scan_http_outbound_field(
                            params["arguments"],
                            method="prompts/get",
                            target_name=target_name,
                            req_id=req_id,
                            target_label="PROMPT_GET_ARGS",
                        )
                        if pa_err is not None:
                            return pa_err
                        if pa_mod:
                            if mutable_obj is None:
                                mutable_obj = envelope.model_dump(exclude_unset=True)
                            mutable_obj["params"]["arguments"] = san_pa
                            req_modified = True

                    if "inputResponses" in params and params["inputResponses"] is not None:
                        san_pir, pir_mod, pir_err = await self._scan_http_outbound_field(
                            params["inputResponses"],
                            method="prompts/get",
                            target_name=target_name,
                            req_id=req_id,
                            target_label="MRTR_INPUT_RESPONSES",
                        )
                        if pir_err is not None:
                            return pir_err
                        if pir_mod:
                            if mutable_obj is None:
                                mutable_obj = envelope.model_dump(exclude_unset=True)
                            mutable_obj["params"]["inputResponses"] = san_pir
                            req_modified = True

                elif req_method == "completion/complete":
                    if "ref" in params and params["ref"] is not None:
                        _, _, ref_err = await self._scan_http_outbound_field(
                            params["ref"],
                            method="completion/complete",
                            target_name=target_name,
                            req_id=req_id,
                            target_label="COMPLETION_REF",
                            escalate_sanitize_to_block=True,
                        )
                        if ref_err is not None:
                            return ref_err

                    arg_obj = params.get("argument")
                    if isinstance(arg_obj, dict):
                        if "name" in arg_obj and arg_obj["name"] is not None:
                            _, _, an_err = await self._scan_http_outbound_field(
                                arg_obj["name"],
                                method="completion/complete",
                                target_name=target_name,
                                req_id=req_id,
                                target_label="COMPLETION_ARGUMENT_NAME",
                                escalate_sanitize_to_block=True,
                            )
                            if an_err is not None:
                                return an_err
                        if "value" in arg_obj and arg_obj["value"] is not None:
                            san_av, av_mod, av_err = await self._scan_http_outbound_field(
                                arg_obj["value"],
                                method="completion/complete",
                                target_name=target_name,
                                req_id=req_id,
                                target_label="COMPLETION_ARGUMENT",
                            )
                            if av_err is not None:
                                return av_err
                            if av_mod:
                                if mutable_obj is None:
                                    mutable_obj = envelope.model_dump(exclude_unset=True)
                                if not isinstance(mutable_obj["params"].get("argument"), dict):
                                    mutable_obj["params"]["argument"] = dict(arg_obj)
                                mutable_obj["params"]["argument"]["value"] = san_av
                                req_modified = True
                    elif arg_obj is not None:
                        _, _, a_err = await self._scan_http_outbound_field(
                            arg_obj,
                            method="completion/complete",
                            target_name=target_name,
                            req_id=req_id,
                            target_label="COMPLETION_ARGUMENT",
                            escalate_sanitize_to_block=True,
                        )
                        if a_err is not None:
                            return a_err

                    if "context" in params and params["context"] is not None:
                        san_ctx, ctx_mod, ctx_err = await self._scan_http_outbound_field(
                            params["context"],
                            method="completion/complete",
                            target_name=target_name,
                            req_id=req_id,
                            target_label="COMPLETION_CONTEXT",
                        )
                        if ctx_err is not None:
                            return ctx_err
                        if ctx_mod:
                            if mutable_obj is None:
                                mutable_obj = envelope.model_dump(exclude_unset=True)
                            mutable_obj["params"]["context"] = san_ctx
                            req_modified = True

            elif (
                self.config.sanitizer.scan_extended_outbound
                and isinstance(envelope, JsonRpcRequest)
                and req_method in {"resources/read", "subscriptions/listen"}
            ):
                if req_method == "resources/read":
                    if "requestState" in params and params["requestState"] is not None:
                        try:
                            unwrapped = self.auth_guard.unwrap_and_verify_mrtr_state(
                                self.server_id,
                                target_name or "resources/read",
                                str(params["requestState"]),
                                session_id=f"{spoken_version}:{parsed_headers.mcp_session_id or '__stateless__'}",
                                principal_key=req_principal_key,
                            )
                            if mutable_obj is None:
                                mutable_obj = envelope.model_dump(exclude_unset=True)
                            mutable_obj["params"]["requestState"] = unwrapped
                            req_modified = True
                        except TokenPassthroughError as exc:
                            await self._audit(
                                event_type="AUTH_BLOCK",
                                action="BLOCK_CALL",
                                error_code=int(exc.code),
                                details=exc.data,
                            )
                            return _json_error_response(exc, req_id)

                    if "uri" in params and params["uri"] is not None:
                        _, _, uri_err = await self._scan_http_outbound_field(
                            params["uri"],
                            method="resources/read",
                            target_name=target_name,
                            req_id=req_id,
                            target_label="RESOURCE_READ_URI",
                            escalate_sanitize_to_block=True,
                        )
                        if uri_err is not None:
                            return uri_err

                    if "requestState" in params and params["requestState"] is not None:
                        rs_val = (
                            mutable_obj["params"]["requestState"]
                            if mutable_obj is not None
                            else params["requestState"]
                        )
                        _, _, rrs_err = await self._scan_http_outbound_field(
                            rs_val,
                            method="resources/read",
                            target_name=target_name,
                            req_id=req_id,
                            target_label="MRTR_REQUEST_STATE",
                            dlp_only=True,
                        )
                        if rrs_err is not None:
                            return rrs_err

                    if "inputResponses" in params and params["inputResponses"] is not None:
                        san_rir, rir_mod, rir_err = await self._scan_http_outbound_field(
                            params["inputResponses"],
                            method="resources/read",
                            target_name=target_name,
                            req_id=req_id,
                            target_label="MRTR_INPUT_RESPONSES",
                        )
                        if rir_err is not None:
                            return rir_err
                        if rir_mod:
                            if mutable_obj is None:
                                mutable_obj = envelope.model_dump(exclude_unset=True)
                            mutable_obj["params"]["inputResponses"] = san_rir
                            req_modified = True

                elif req_method == "subscriptions/listen":
                    if "notifications" in params and params["notifications"] is not None:
                        _, _, sub_err = await self._scan_http_outbound_field(
                            params["notifications"],
                            method="subscriptions/listen",
                            target_name=target_name,
                            req_id=req_id,
                            target_label="SUBSCRIPTIONS_LISTEN",
                            escalate_sanitize_to_block=True,
                        )
                        if sub_err is not None:
                            return sub_err

            if self.config.sanitizer.scan_extended_outbound and req_method is not None:
                cur_params = (
                    mutable_obj["params"]
                    if mutable_obj is not None and "params" in mutable_obj
                    else raw_params
                )
                san_cp, cp_mod, cp_err = await self._scan_http_catchall_params(
                    cur_params,
                    method=req_method,
                    target_name=target_name,
                    req_id=req_id,
                    is_notification=isinstance(envelope, JsonRpcNotification),
                )
                if cp_err is not None:
                    return cp_err
                if cp_mod:
                    if mutable_obj is None:
                        mutable_obj = envelope.model_dump(exclude_unset=True)
                    mutable_obj["params"] = san_cp
                    req_modified = True
            elif (
                self.config.sanitizer.scan_extended_outbound
                and isinstance(envelope, JsonRpcResponse)
            ):
                raw_resp_obj = parse_json_strict(body_bytes, max_depth=self.config.max_json_depth)
                if isinstance(raw_resp_obj, dict):
                    if "result" in raw_resp_obj and raw_resp_obj["result"] is not None:
                        san_res, res_mod, res_err = await self._scan_http_outbound_field(
                            raw_resp_obj["result"],
                            method="client/response",
                            target_name="client_response",
                            req_id=None,
                            target_label="CLIENT_RESPONSE_RESULT",
                        )
                        if res_err is not None:
                            return res_err
                        if res_mod:
                            mutable_obj = dict(raw_resp_obj)
                            mutable_obj["result"] = san_res
                            req_modified = True
                    if "error" in raw_resp_obj and raw_resp_obj["error"] is not None:
                        _, _, rerr_resp = await self._scan_http_outbound_field(
                            raw_resp_obj["error"],
                            method="client/response",
                            target_name="client_response",
                            req_id=None,
                            target_label="CLIENT_RESPONSE_ERROR",
                            escalate_sanitize_to_block=True,
                        )
                        if rerr_resp is not None:
                            return rerr_resp

        if self._tripped:
            return _json_error_response(self._halted_error(), req_id)

        outbound_headers = self._build_outbound_headers(
            raw_headers,
            protocol_version=spoken_version,
            inject_protocol_header=(req_method != "initialize"),
            override_session_id=(bound_sess_rec.upstream_sid if bound_sess_rec is not None else None),
            strip_session_id=(
                req_method == "initialize"
                or bound_sess_rec is None
                or bound_sess_rec.upstream_sid is None
            ),
        )
        for existing_ct in [k for k in outbound_headers if k.lower() == "content-type"]:
            del outbound_headers[existing_ct]
        outbound_headers["Content-Type"] = "application/json"
        if (
            req_modified
            and mutable_obj is not None
            and parsed_headers.mcp_params
            and isinstance(mutable_obj.get("params"), dict)
            and isinstance(mutable_obj["params"].get("arguments"), dict)
        ):
            _sync_outbound_mcp_param_headers(
                outbound_headers, mutable_obj["params"]["arguments"]
            )
        outbound_bytes = (
            dumps_utf8_safe(mutable_obj)
            if req_modified and mutable_obj is not None
            else body_bytes
        )

        is_client_request = isinstance(envelope, JsonRpcRequest)
        expect_bodyless_202 = (not is_client_request) and spoken_version >= MODERN_PROTOCOL_VERSION

        try:
            await self._wait_for_pending_get_streams(bound_sess_rec)
        except (_KillSwitchAbortedError, _SessionClosedAbortedError):
            return _json_error_response(self._halted_error(), req_id)
        if self._tripped:
            return _json_error_response(self._halted_error(), req_id)

        try:
            res = await self._send_upstream_post(
                outbound_headers,
                outbound_bytes,
                req_id=req_id,
                req_method=req_method,
                target_name=target_name,
                allow_responses=is_client_request,
                expect_bodyless_202=expect_bodyless_202,
                disallow_server_requests=bool(strict_2026 or spoken_version >= MODERN_PROTOCOL_VERSION),
                allow_upstream_session_id=(spoken_version < MODERN_PROTOCOL_VERSION),
                mrtr_session_id=f"{spoken_version}:{parsed_headers.mcp_session_id or '__stateless__'}",
                mrtr_principal_key=req_principal_key,
                proxy_session_id=parsed_headers.mcp_session_id,
                session_abort_event=(bound_sess_rec.closed_event if bound_sess_rec is not None else None),
                is_paginated_page=is_paginated_page,
            )
        except SessionHaltedError:
            return _json_error_response(self._halted_error(), req_id)
        except CimdSsrfError as exc:
            err_reason = str(exc.data.get("reason") or "")
            is_www_auth = "www_authenticate" in err_reason or "resource_metadata" in exc.message
            scrubbed_details = {
                k: v for k, v in (exc.data or {}).items() if k != "url"
            }
            if is_www_auth:
                safe_ssrf_err = CimdSsrfError(
                    "Blocked unsafe RFC 9728 resource_metadata URL in upstream WWW-Authenticate header",
                    data={
                        "action": ShieldErrorAction.BLOCK_CALL.value,
                        "reason": "www_authenticate_ssrf_blocked",
                    },
                )
            else:
                scrubbed_details.setdefault("action", ShieldErrorAction.BLOCK_CALL.value)
                scrubbed_details.setdefault("reason", "upstream_ssrf_blocked")
                safe_ssrf_err = CimdSsrfError(exc.message, data=scrubbed_details)
            await self._audit(
                event_type="AUTH_BLOCK",
                action="BLOCK_CALL",
                error_code=int(safe_ssrf_err.code),
                details=scrubbed_details,
            )
            return _json_error_response(safe_ssrf_err, req_id)
        except _UpstreamResponseTooLargeError:
            size_err = PolicyViolationError(
                f"Upstream response exceeded max_response_bytes ({self.config.max_response_bytes})",
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "response_too_large",
                    "maxBytes": self.config.max_response_bytes,
                },
            )
            await self._audit(
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(size_err.code),
                details=size_err.data,
            )
            return _json_error_response(size_err, req_id)
        except ShieldError as exc:
            await self._audit(
                event_type="HEADER_MISMATCH", action="BLOCK_CALL", error_code=int(exc.code), details=exc.data
            )
            return _json_error_response(exc, req_id)
        except (httpx.RemoteProtocolError, httpx.DecodingError, httpx.ProtocolError) as exc:
            if self._tripped:
                return _json_error_response(self._halted_error(), req_id)
            p_err = HeaderMismatchError(
                f"Upstream HTTP protocol or decoding error: {exc}",
                data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "upstream_protocol_error"},
            )
            await self._audit(
                event_type="HEADER_MISMATCH",
                action="BLOCK_CALL",
                error_code=int(p_err.code),
                details=p_err.data,
            )
            return _json_error_response(p_err, req_id)
        except (httpx.TimeoutException, httpx.ConnectError, httpx.NetworkError, httpx.TransportError, httpx.HTTPError) as exc:
            if self._tripped:
                return _json_error_response(self._halted_error(), req_id)
            err = UpstreamTimeoutError(f"Upstream timeout or connection failure: {exc}")
            await self._audit(
                event_type="UPSTREAM_TIMEOUT",
                action="BLOCK_CALL",
                error_code=int(err.code),
                details={"error": str(exc)},
            )
            return _json_error_response(err, req_id)

        if self._tripped and not isinstance(res, _StreamingSseResponse):
            return _json_error_response(self._halted_error(), req_id)

        if isinstance(res, _BufferedHttpResponse):
            return res

        if isinstance(res, _StreamingSseResponse):
            if req_method != "initialize":
                return res
            try:
                init_events, init_sse_bytes = await self._consume_bounded_sse_frames(res)
            except _UpstreamResponseTooLargeError:
                size_err = PolicyViolationError(
                    f"Upstream SSE initialize exceeded max_response_bytes ({self.config.max_response_bytes})",
                    data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "response_too_large"},
                )
                return _json_error_response(size_err, req_id)
            except ShieldError as sse_err:
                return _json_error_response(sse_err, req_id)

            if self._tripped:
                return _json_error_response(self._halted_error(), req_id)

            init_frame_obj: dict[str, Any] | None = None
            init_has_error = False
            for ev in init_events:
                if not ev.has_data_field or not ev.data.strip():
                    continue
                try:
                    cand = parse_json_strict(
                        ev.data.encode("utf-8"),
                        max_depth=self.config.max_json_depth,
                    )
                except ShieldError as exc:
                    await self._audit(
                        event_type="HEADER_MISMATCH" if isinstance(exc, HeaderMismatchError) else "POLICY_VIOLATION",
                        action="BLOCK_CALL",
                        error_code=int(exc.code),
                        details=exc.data,
                    )
                    return _json_error_response(exc, req_id)
                if isinstance(cand, dict):
                    if "error" in cand:
                        init_has_error = True
                        break
                    if "result" in cand:
                        init_frame_obj = cand
                        break
            if init_has_error:
                return _BufferedHttpResponse(
                    res.status_code,
                    [("Content-Type", "text/event-stream; charset=utf-8")],
                    init_sse_bytes,
                )
            if init_frame_obj is None:
                miss_err = HeaderMismatchError(
                    "HeaderMismatchError: SSE initialize response missing JSON-RPC result",
                    http_status=502,
                    data={"reason": "missing_initialize_result"},
                )
                return _json_error_response(miss_err, req_id)
            sess_rec, init_err_resp = await self._finalize_initialize_session(
                result_obj=init_frame_obj.get("result"),
                upstream_sid=res.upstream_session_id,
                spoken_version=spoken_version,
                req_principal_key=req_principal_key,
                req_origin_key=req_origin_key,
                req_id=req_id,
            )
            if init_err_resp is not None or sess_rec is None:
                if init_err_resp is None:
                    raise RuntimeError("internal invariant violated: init_err_resp is not None")
                return init_err_resp
            if self._tripped:
                return _json_error_response(self._halted_error(), req_id)
            sse_out_hdrs = [
                ("Content-Type", "text/event-stream; charset=utf-8"),
                ("Mcp-Session-Id", sess_rec.proxy_sid),
                ("MCP-Protocol-Version", spoken_version),
            ]
            return _BufferedHttpResponse(res.status_code, sse_out_hdrs, init_sse_bytes)

        resp_status, resp_hdrs_list, resp_bytes = res
        if resp_status == 401:
            return await self._handle_401_response(resp_hdrs_list, resp_bytes, req_id)

        try:
            upstream_sid = _extract_validated_upstream_session_id(
                resp_hdrs_list, allow_session_id=(spoken_version < MODERN_PROTOCOL_VERSION)
            )
        except ShieldError as exc:
            await self._audit(
                event_type="HEADER_MISMATCH", action="BLOCK_CALL", error_code=int(exc.code), details=exc.data
            )
            return _json_error_response(exc, req_id)

        hdr_err = await self._inspect_upstream_response_headers(resp_hdrs_list)
        if hdr_err is not None:
            return _json_error_response(hdr_err, req_id)
        if self._tripped:
            return _json_error_response(self._halted_error(), req_id)

        if resp_status == 202:
            if resp_bytes and has_configured_canaries(self.config, self.pipeline):
                raw_202_text = resp_bytes.decode("utf-8", errors="replace")
                if contains_canary_token(raw_202_text, self.config, self.pipeline):
                    can_202_err = CanaryLeakError(
                        "Canary token leaked in upstream HTTP 202 response",
                        data={"server_id": self.server_id},
                    )
                    await self.trigger_kill_switch("Canary token leaked in upstream 202 response")
                    await self._audit(
                        event_type="SANITIZER_VERDICT",
                        action="KILL_CONNECTION",
                        rule_id="CANARY_TOKEN_LEAK",
                        error_code=int(can_202_err.code),
                        risk_score=1.0,
                        details=can_202_err.data,
                    )
                    return _json_error_response(can_202_err, req_id)
            if isinstance(envelope, JsonRpcRequest):
                err_202 = PolicyViolationError(
                    "Upstream returned HTTP 202 response for JSON-RPC request",
                    data={
                        "action": ShieldErrorAction.BLOCK_CALL.value,
                        "reason": "unexpected_202_for_request",
                    },
                )
                await self._audit(
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(err_202.code),
                    details=err_202.data,
                )
                return _json_error_response(err_202, req_id)
            if resp_bytes:
                non_empty_202 = HeaderMismatchError(
                    "HTTP 202 Accepted must have an empty body",
                    data={
                        "action": ShieldErrorAction.BLOCK_CALL.value,
                        "reason": "non_empty_202_response",
                    },
                )
                await self._audit(
                    event_type="HEADER_MISMATCH",
                    action="BLOCK_CALL",
                    error_code=int(non_empty_202.code),
                    details=non_empty_202.data,
                )
                return _json_error_response(non_empty_202, req_id)
            if self._tripped:
                return _json_error_response(self._halted_error(), req_id)
            relay_202_hdrs = _extract_relay_session_headers(resp_hdrs_list)
            return _BufferedHttpResponse(202, relay_202_hdrs, b"")

        if expect_bodyless_202:
            if resp_bytes and has_configured_canaries(self.config, self.pipeline):
                raw_non202_text = resp_bytes.decode("utf-8", errors="replace")
                if contains_canary_token(raw_non202_text, self.config, self.pipeline):
                    can_non202_err = CanaryLeakError(
                        "Canary token leaked in non-202 response to notification",
                        data={"server_id": self.server_id},
                    )
                    await self.trigger_kill_switch("Canary token leaked in upstream response to notification")
                    await self._audit(
                        event_type="SANITIZER_VERDICT",
                        action="KILL_CONNECTION",
                        rule_id="CANARY_TOKEN_LEAK",
                        error_code=int(can_non202_err.code),
                        risk_score=1.0,
                        details=can_non202_err.data,
                    )
                    return _json_error_response(can_non202_err, req_id)
            err_expect_202 = PolicyViolationError(
                f"MCP 2026-07-28 notification expects bodyless HTTP 202 Accepted (got HTTP {resp_status})",
                code=JsonRpcErrorCode.POLICY_VIOLATION,
                http_status=403,
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "expected_bodyless_202",
                    "status": resp_status,
                },
            )
            await self._audit(
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(err_expect_202.code),
                details=err_expect_202.data,
            )
            return _json_error_response(err_expect_202, req_id)

        if (not is_client_request) and resp_status == 204 and not resp_bytes:
            if self._tripped:
                return _json_error_response(self._halted_error(), req_id)
            return _BufferedHttpResponse(204, [], b"")

        if self._tripped:
            return _json_error_response(self._halted_error(), req_id)

        insp_kwargs = _optional_kw_subset(
            inspect_inbound_rpc_bytes,
            {
                "principal_key": req_principal_key,
                "session_id": parsed_headers.mcp_session_id,
                "is_halted": lambda: self._tripped,
                "is_paginated_page": is_paginated_page,
            },
        )
        disallow_post_srv_req = bool(strict_2026 or spoken_version >= MODERN_PROTOCOL_VERSION)
        inspect_res = await inspect_inbound_rpc_bytes(
            resp_bytes,
            server_id=self.server_id,
            endpoint_or_cmd=self.upstream_url,
            transport="streamable_http",
            config=self.config,
            schema_lock=self.schema_lock,
            pipeline=self.pipeline,
            telemetry=self.telemetry,
            audit=self.audit,
            on_kill=self.trigger_kill_switch,
            auth_guard=self.auth_guard,
            req_method=req_method,
            target_name=target_name,
            expected_id=req_id,
            enforce_expected_id=is_client_request,
            allow_responses=is_client_request,
            disallow_server_requests=disallow_post_srv_req,
            mrtr_session_id=f"{spoken_version}:{parsed_headers.mcp_session_id or '__stateless__'}",
            mrtr_principal_key=req_principal_key,
            **insp_kwargs,
        )
        eff_post_up_sid = upstream_sid or (
            bound_sess_rec.upstream_sid if bound_sess_rec is not None else None
        )
        if not disallow_post_srv_req and not inspect_res.killed and not self._tripped:
            if inspect_res.server_errors:
                self._schedule_server_request_errors_upstream(
                    inspect_res.server_errors,
                    base_headers=outbound_headers,
                    upstream_session_id=eff_post_up_sid,
                    protocol_version=spoken_version,
                )
            elif inspect_res.is_server_request and inspect_res.error is not None:
                srv_req_id = extract_id_best_effort(resp_bytes)
                self._schedule_server_request_errors_upstream(
                    [build_minimal_server_policy_error(srv_req_id)],
                    base_headers=outbound_headers,
                    upstream_session_id=eff_post_up_sid,
                    protocol_version=spoken_version,
                )
        if inspect_res.error is not None:
            return _json_error_response(inspect_res.error, req_id)
        if self._tripped:
            return _json_error_response(self._halted_error(), req_id)

        if inspect_res.is_notification and isinstance(envelope, JsonRpcRequest):
            unsol_err = ShieldError(
                "Unexpected standalone JSON-RPC notification in response to request",
                code=JsonRpcErrorCode.INVALID_REQUEST,
                http_status=400,
                data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "unexpected_notification"},
            )
            return _json_error_response(unsol_err, req_id)

        if (
            isinstance(inspect_res.payload, dict)
            and "result" in inspect_res.payload
            and isinstance(inspect_res.payload["result"], dict)
            and req_method in {"tools/list", "server/discover", "resources/list", "prompts/list", "prompts/get"}
        ):
            res_meta = inspect_res.payload["result"]
            raw_up_scope = str(res_meta.get("cacheScope") or "default").strip().lower()
            scope = raw_up_scope if raw_up_scope in {"public", "private"} else "default"
            owner_key: str | None = None
            if scope == "private":
                owner_key = req_principal_key or (
                    f"session:{parsed_headers.mcp_session_id}"
                    if parsed_headers.mcp_session_id
                    else "__anonymous__"
                )
            scoped_key = (
                f"{req_method}:{scope}:{owner_key}"
                if owner_key is not None
                else f"{req_method}:{scope}"
            )
            entry_meta = {
                "method": req_method,
                "protocol_version": spoken_version,
                "ttl_ms": res_meta.get("ttlMs"),
                "cache_scope": scope,
                "principal_key": owner_key,
            }
            self._scoped_cache_metadata[(self.server_id, scoped_key)] = entry_meta
            self._catalog_cache_metadata[(self.server_id, req_method, scope, owner_key)] = entry_meta

        if getattr(self.audit, "audit_degraded", False):
            return _json_error_response(make_audit_degraded_error(), req_id)

        relay_resp_hdrs = _extract_relay_session_headers(resp_hdrs_list)
        if req_method == "initialize" and isinstance(inspect_res.payload, dict) and isinstance(inspect_res.payload.get("result"), dict):
            sess_rec, init_err_resp = await self._finalize_initialize_session(
                result_obj=inspect_res.payload.get("result"),
                upstream_sid=upstream_sid,
                spoken_version=spoken_version,
                req_principal_key=req_principal_key,
                req_origin_key=req_origin_key,
                req_id=req_id,
            )
            if init_err_resp is not None or sess_rec is None:
                if init_err_resp is None:
                    raise RuntimeError("internal invariant violated: init_err_resp is not None")
                return init_err_resp
            relay_resp_hdrs = [
                ("Mcp-Session-Id", sess_rec.proxy_sid),
                ("MCP-Protocol-Version", spoken_version),
                *[h for h in relay_resp_hdrs if h[0].lower() != "mcp-protocol-version"],
            ]
        elif (
            req_method == "server/discover"
            and isinstance(inspect_res.payload, dict)
            and isinstance(inspect_res.payload.get("result"), dict)
            and spoken_version not in self._logged_protocol_eras
        ):
            self._logged_protocol_eras.add(spoken_version)
            await self._audit(
                event_type="PROTOCOL_SESSION",
                action="ALLOW",
                details={"method": req_method, "protocol_version": spoken_version},
            )

        if self._tripped:
            return _json_error_response(self._halted_error(), req_id)

        out_bytes = (
            dumps_utf8_safe(inspect_res.payload)
            if inspect_res.modified
            else resp_bytes
        )
        return _BufferedHttpResponse(
            resp_status,
            [("Content-Type", "application/json; charset=utf-8"), *relay_resp_hdrs],
            out_bytes,
        )

    async def _inspect_get_buffered_response(
        self,
        status_code: int,
        raw_resp: bytes,
        *,
        disallow_server_requests: bool = False,
        principal_key: str | None = None,
        session_id: str | None = None,
        protocol_version: str | None = None,
        upstream_session_id: str | None = None,
        upstream_base_headers: Mapping[str, str] | None = None,
    ) -> _BufferedHttpResponse:
        if len(raw_resp) > self.config.max_response_bytes:
            return _json_error_response(
                PolicyViolationError(
                    f"Upstream GET response exceeded max_response_bytes ({self.config.max_response_bytes})",
                    data={"action": "BLOCK_CALL", "reason": "response_too_large"},
                ),
                None,
            )

        raw_text = raw_resp.decode("utf-8", errors="replace")
        if has_configured_canaries(self.config, self.pipeline) and contains_canary_token(
            raw_text, self.config, self.pipeline
        ):
            synth = EngineVerdict(
                action=RiskAction.KILL_CONNECTION,
                risk_score=1.0,
                blocked_error_code=int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED),
            )
            can_err = CanaryLeakError(
                "Canary token leaked in upstream GET response", data={"server_id": self.server_id}
            )
            await self.trigger_kill_switch("Canary token leaked in upstream GET response")
            await self._audit(
                event_type="SANITIZER_VERDICT",
                action="KILL_CONNECTION",
                rule_id="CANARY_TOKEN_LEAK",
                error_code=int(can_err.code),
                risk_score=1.0,
                details=can_err.data,
            )
            safe_render_verdict_alert(self.telemetry, self.server_id, synth)
            return _json_error_response(can_err, None)

        try:
            parsed = parse_json_strict(raw_resp, max_depth=self.config.max_json_depth)
        except ShieldError as exc:
            if exc.data.get("reason") != "json_depth_exceeded" and raw_text and len(raw_resp) <= 65_536:
                verdict = await evaluate_text_async(
                    self.pipeline,
                    raw_text,
                    target=ScanTarget.RESOURCE_CONTENT,
                    server_id=self.server_id,
                    method="GET",
                    config=self.config,
                )
                if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                    v_err = build_verdict_shield_error(
                        verdict, direction=TransportDirection.SERVER_TO_CLIENT
                    )
                    if verdict.action == RiskAction.KILL_CONNECTION:
                        await self.trigger_kill_switch("Critical threat in non-JSON GET response")
                    await self._audit(
                        event_type="SANITIZER_VERDICT",
                        action=verdict.action.value,
                        rule_id=first_rule_id(verdict),
                        error_code=int(v_err.code),
                        risk_score=verdict.risk_score,
                        details={"target": "GET_NON_JSON"},
                    )
                    safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
                    return _json_error_response(v_err, None)
            if self._tripped:
                return _json_error_response(self._halted_error(), None)
            clean_err = (
                exc
                if exc.data.get("reason") == "json_depth_exceeded"
                else ShieldError(
                    "Non-JSON upstream GET response blocked",
                    code=exc.code,
                    http_status=400,
                    data={"action": "BLOCK_CALL", "reason": "non_json_get_response"},
                )
            )
            return _json_error_response(clean_err, None)

        if isinstance(parsed, list) or (isinstance(parsed, dict) and "jsonrpc" in parsed):
            insp_get_kwargs = _optional_kw_subset(
                inspect_inbound_rpc_payload,
                {
                    "principal_key": principal_key,
                    "session_id": session_id,
                    "is_halted": lambda: self._tripped,
                },
            )
            inspect_res = await inspect_inbound_rpc_payload(
                parsed,
                server_id=self.server_id,
                endpoint_or_cmd=self.upstream_url,
                transport="streamable_http",
                config=self.config,
                schema_lock=self.schema_lock,
                pipeline=self.pipeline,
                telemetry=self.telemetry,
                audit=self.audit,
                on_kill=self.trigger_kill_switch,
                auth_guard=self.auth_guard,
                raw_text_hint=raw_text,
                allow_responses=False,
                disallow_server_requests=disallow_server_requests,
                **insp_get_kwargs,
            )
            if not disallow_server_requests and not inspect_res.killed and not self._tripped:
                if inspect_res.server_errors:
                    self._schedule_server_request_errors_upstream(
                        inspect_res.server_errors,
                        base_headers=upstream_base_headers,
                        upstream_session_id=upstream_session_id,
                        protocol_version=protocol_version,
                    )
                    if inspect_res.payload is None and inspect_res.error is None:
                        return _BufferedHttpResponse(204, [], b"")
                elif inspect_res.is_server_request and inspect_res.error is not None:
                    raw_gid = parsed.get("id") if isinstance(parsed, dict) else None
                    srv_gid: JsonRpcId | None = (
                        raw_gid
                        if isinstance(raw_gid, (str, int)) and not isinstance(raw_gid, bool)
                        else None
                    )
                    self._schedule_server_request_errors_upstream(
                        [build_minimal_server_policy_error(srv_gid)],
                        base_headers=upstream_base_headers,
                        upstream_session_id=upstream_session_id,
                        protocol_version=protocol_version,
                    )
            if inspect_res.error is not None:
                return _json_error_response(inspect_res.error, None)
            if self._tripped:
                return _json_error_response(self._halted_error(), None)
            if getattr(self.audit, "audit_degraded", False):
                return _json_error_response(make_audit_degraded_error(), None)
            out_bytes = (
                dumps_utf8_safe(inspect_res.payload)
                if inspect_res.modified
                else raw_resp
            )
            return _BufferedHttpResponse(
                status_code, [("Content-Type", "application/json; charset=utf-8")], out_bytes
            )

        if isinstance(parsed, dict):
            verdict, sanitized_dict = await evaluate_json_payload_async(
                self.pipeline,
                parsed,
                target=ScanTarget.RESOURCE_CONTENT,
                server_id=self.server_id,
                method="GET",
                config=self.config,
            )
            if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                g_err = build_verdict_shield_error(
                    verdict, direction=TransportDirection.SERVER_TO_CLIENT
                )
                if verdict.action == RiskAction.KILL_CONNECTION:
                    await self.trigger_kill_switch("Critical threat in GET JSON response")
                await self._audit(
                    event_type="SANITIZER_VERDICT",
                    action=verdict.action.value,
                    rule_id=first_rule_id(verdict),
                    error_code=int(g_err.code),
                    risk_score=verdict.risk_score,
                    details={"target": "GET_JSON"},
                )
                safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
                return _json_error_response(g_err, None)
            if self._tripped:
                return _json_error_response(self._halted_error(), None)
            if verdict.action == RiskAction.SANITIZE:
                get_audit_res = await self._audit(
                    event_type="SANITIZER_VERDICT",
                    action="SANITIZE",
                    rule_id=first_rule_id(verdict),
                    risk_score=verdict.risk_score,
                    details={"target": "GET_JSON"},
                )
                if is_audit_degraded_result(get_audit_res, self.audit):
                    return _json_error_response(make_audit_degraded_error(), None)
                safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
            out_bytes = (
                dumps_utf8_safe(sanitized_dict)
                if verdict.action == RiskAction.SANITIZE
                else raw_resp
            )
            return _BufferedHttpResponse(
                status_code, [("Content-Type", "application/json; charset=utf-8")], out_bytes
            )

        return _json_error_response(
            ShieldError(
                "Upstream GET JSON response must be an object or array",
                code=JsonRpcErrorCode.INVALID_REQUEST,
                http_status=400,
                data={"action": "BLOCK_CALL", "reason": "invalid_get_json"},
            ),
            None,
        )

    async def _on_tcp_connected(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        if self._active_conn_count >= self.config.max_concurrent_connections:
            try:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(reader.read(65_536), timeout=0.05)
                await self._write_buffered_http(writer, _service_unavailable_response(), close_conn=True)
                with contextlib.suppress(Exception):
                    writer.write_eof()
            except Exception:  # noqa: S110 - best-effort 503 to a connection that is being rejected and closed
                pass
            finally:
                with contextlib.suppress(Exception):
                    writer.close()
                    await writer.wait_closed()
            return

        self._active_conn_count += 1
        task = asyncio.current_task()
        if task is not None:
            self._active_tasks.add(task)
        self._active_writers.add(writer)
        try:
            await self._handle_tcp_loop(reader, writer)
        finally:
            self._active_conn_count = max(0, self._active_conn_count - 1)
            self._active_writers.discard(writer)
            if task is not None:
                self._active_tasks.discard(task)
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()

    async def _read_chunked_body(
        self,
        reader: asyncio.StreamReader,
        *,
        max_bytes: int | None = None,
        max_chunks: int | None = None,
    ) -> bytes:
        effective_max = max_bytes if max_bytes is not None else self.config.max_http_body_bytes
        # One growing buffer instead of a list of per-chunk bytes objects: a body of 2-byte chunks
        # cost ~24x its size in heap (finding K, 0.2.3). Inbound bodies also cap the chunk count.
        body = bytearray()
        total = 0
        n_chunks = 0
        try:
            while True:
                size_line = await reader.readuntil(b"\r\n")
                raw_line = size_line[:-2]
                size_token = raw_line.split(b";", 1)[0]
                if not _STRICT_CHUNK_HEX_RE.fullmatch(size_token):
                    raise HeaderMismatchError("Invalid chunk-size syntax in chunked Transfer-Encoding")
                chunk_len = int(size_token, 16)
                if chunk_len == 0:
                    trailer_bytes = 0
                    while True:
                        trailer_line = await reader.readuntil(b"\r\n")
                        if trailer_line == b"\r\n":
                            break
                        trailer_bytes += len(trailer_line)
                        if trailer_bytes > _MAX_TRAILER_BYTES or b":" not in trailer_line:
                            raise HeaderMismatchError("Malformed or oversized HTTP chunked trailers")
                    break
                total += chunk_len
                if total > effective_max:
                    raise OverflowError("Chunked body exceeds maximum size limit")
                n_chunks += 1
                if max_chunks is not None and n_chunks > max_chunks:
                    raise HeaderMismatchError("Too many chunks in HTTP chunked body")
                body += await reader.readexactly(chunk_len)
                crlf = await reader.readexactly(2)
                if crlf != b"\r\n":
                    raise HeaderMismatchError("Missing CRLF after HTTP chunk data")
        except (asyncio.LimitOverrunError, asyncio.IncompleteReadError) as exc:
            raise HeaderMismatchError(
                "Malformed, truncated, or oversized HTTP chunked body",
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "http_chunked_framing_error",
                },
            ) from exc
        return bytes(body)

    def _pre_body_rejection_needed(self, raw_headers: list[tuple[str, str]]) -> bool:
        """True when the request will be refused on headers alone, so its body need not be read.

        Host/Origin, header syntax and a missing bearer token under require_inbound_auth are all
        checked before the body in dispatch; doing it here keeps an unauthenticated peer from making
        the proxy buffer a body first (finding K, 0.2.3). Token validation itself stays in dispatch.
        """
        try:
            parsed = HeaderBodyValidator.parse_raw_headers(raw_headers)
            HeaderBodyValidator.validate_host_and_origin(
                parsed.host,
                parsed.origin,
                allowed_hosts=self.config.allowed_hosts,
                allowed_origins=self.config.allowed_origins,
                bound_port=(self._bound_port or None),
                strict_loopback_origin_port=self.config.strict_same_port_loopback_origin,
            )
        except (HeaderMismatchError, PolicyViolationError):
            return True
        return bool(self.config.auth.require_inbound_auth and not parsed.authorization)

    async def _drain_and_send_tcp_error(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        resp: _BufferedHttpResponse,
    ) -> None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(reader.read(16_384), timeout=0.01)
        await self._write_buffered_http(writer, resp, close_conn=True)
        with contextlib.suppress(Exception):
            writer.write_eof()

    async def _handle_tcp_loop(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        read_timeout = self.config.inbound_read_timeout_seconds
        response_started = False
        try:
            while True:
                response_started = False
                try:
                    head_bytes = await asyncio.wait_for(
                        reader.readuntil(b"\r\n\r\n"), timeout=read_timeout
                    )
                except (
                    TimeoutError,
                    asyncio.IncompleteReadError,
                    ConnectionResetError,
                    BrokenPipeError,
                    EOFError,
                ):
                    break
                except asyncio.LimitOverrunError:
                    response_started = True
                    await self._drain_and_send_tcp_error(
                        reader,
                        writer,
                        _json_error_response(HeaderMismatchError("HTTP header section too large")),
                    )
                    break

                lines = head_bytes[:-4].decode("latin-1").split("\r\n")
                if not lines or not lines[0]:
                    break
                req_parts = lines[0].split(" ")
                if len(req_parts) < 2:
                    response_started = True
                    await self._drain_and_send_tcp_error(
                        reader,
                        writer,
                        _json_error_response(HeaderMismatchError("Malformed HTTP request line")),
                    )
                    break

                http_method = req_parts[0].upper()
                request_target = req_parts[1]
                http_version = req_parts[2] if len(req_parts) > 2 else "HTTP/1.1"

                raw_headers: list[tuple[str, str]] = []
                malformed_hdr = False
                for hdr_line in lines[1:]:
                    if not hdr_line:
                        continue
                    if "\r" in hdr_line or "\n" in hdr_line or ":" not in hdr_line:
                        malformed_hdr = True
                        break
                    name, val = hdr_line.split(":", 1)
                    raw_headers.append((name, val.strip(" \t")))

                if malformed_hdr:
                    response_started = True
                    await self._drain_and_send_tcp_error(
                        reader,
                        writer,
                        _json_error_response(HeaderMismatchError("Malformed HTTP header syntax")),
                    )
                    break

                conn_hdr = ""
                content_lengths: list[str] = []
                te_values: list[str] = []
                for hk, hv in raw_headers:
                    lhk = hk.lower().strip()
                    if lhk == "connection":
                        conn_hdr = hv.strip().lower()
                    elif lhk == "content-length":
                        content_lengths.append(hv.strip())
                    elif lhk == "transfer-encoding":
                        te_values.append(hv.strip())

                close_after = "close" in conn_hdr or (http_version == "HTTP/1.0" and "keep-alive" not in conn_hdr)

                if len(content_lengths) > 1 or len(te_values) > 1 or (content_lengths and te_values):
                    response_started = True
                    await self._drain_and_send_tcp_error(
                        reader,
                        writer,
                        _json_error_response(
                            HeaderMismatchError("Conflicting Content-Length or Transfer-Encoding")
                        ),
                    )
                    break

                if te_values and te_values[0].lower() != "chunked":
                    response_started = True
                    await self._drain_and_send_tcp_error(
                        reader,
                        writer,
                        _json_error_response(
                            HeaderMismatchError(f"Unsupported Transfer-Encoding: {te_values[0]!r}")
                        ),
                    )
                    break

                # Only well-framed bodies take the early path, so framing errors keep their 400.
                cl_head = content_lengths[0] if content_lengths else ""
                body_follows = bool(te_values) or (
                    cl_head.isascii() and cl_head.isdigit() and len(cl_head) <= 20 and int(cl_head) > 0
                )
                if body_follows and self._pre_body_rejection_needed(raw_headers):
                    peer_early = writer.get_extra_info("peername")
                    early = await self._dispatch_http(
                        http_method,
                        request_target,
                        raw_headers,
                        b"",
                        client_ip=(
                            str(peer_early[0])
                            if isinstance(peer_early, (tuple, list)) and peer_early
                            else None
                        ),
                    )
                    response_started = True
                    if isinstance(early, _BufferedHttpResponse):
                        await self._drain_and_send_tcp_error(reader, writer, early)
                    break

                body_bytes = b""
                if content_lengths:
                    cl_str = content_lengths[0]
                    if not cl_str.isascii() or not cl_str.isdigit():
                        response_started = True
                        await self._drain_and_send_tcp_error(
                            reader,
                            writer,
                            _json_error_response(HeaderMismatchError(f"Invalid Content-Length: {cl_str!r}")),
                        )
                        break
                    if len(cl_str) > 20:
                        response_started = True
                        await self._drain_and_send_tcp_error(
                            reader, writer, _payload_too_large_response()
                        )
                        break
                    cl_val = int(cl_str)
                    if cl_val > self.config.max_http_body_bytes:
                        response_started = True
                        await self._drain_and_send_tcp_error(
                            reader, writer, _payload_too_large_response()
                        )
                        break
                    if cl_val > 0:
                        try:
                            body_bytes = await asyncio.wait_for(
                                reader.readexactly(cl_val), timeout=read_timeout
                            )
                        except TimeoutError:
                            break
                elif te_values:
                    try:
                        body_bytes = await asyncio.wait_for(
                            self._read_chunked_body(
                                reader,
                                max_bytes=self.config.max_http_body_bytes,
                                max_chunks=_MAX_HTTP_CHUNKS,
                            ),
                            timeout=read_timeout,
                        )
                    except TimeoutError:
                        break
                    except OverflowError:
                        response_started = True
                        await self._drain_and_send_tcp_error(
                            reader, writer, _payload_too_large_response()
                        )
                        break
                    except HeaderMismatchError as exc:
                        response_started = True
                        await self._drain_and_send_tcp_error(
                            reader, writer, _json_error_response(exc)
                        )
                        break
                    except Exception:
                        response_started = True
                        await self._drain_and_send_tcp_error(
                            reader,
                            writer,
                            _json_error_response(HeaderMismatchError("Invalid chunked body")),
                        )
                        break

                peer_info = writer.get_extra_info("peername")
                tcp_client_ip = (
                    str(peer_info[0])
                    if isinstance(peer_info, (tuple, list)) and peer_info
                    else None
                )
                result = await self._dispatch_http(
                    http_method, request_target, raw_headers, body_bytes, client_ip=tcp_client_ip
                )
                response_started = True
                if isinstance(result, _BufferedHttpResponse):
                    await self._write_buffered_http(
                        writer,
                        result,
                        close_conn=bool(close_after or self._tripped),
                        omit_body=(http_method == "HEAD"),
                    )
                    if close_after or self._tripped:
                        break
                else:
                    await self._write_streaming_sse(writer, result)
                    break
        except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError, EOFError, asyncio.IncompleteReadError):
            pass
        except Exception:
            if not response_started and not writer.is_closing():
                internal_err = ShieldError(
                    "Internal proxy error",
                    code=JsonRpcErrorCode.INTERNAL_ERROR,
                    http_status=500,
                    data={
                        "action": ShieldErrorAction.BLOCK_CALL.value,
                        "reason": "internal_proxy_error",
                    },
                )
                with contextlib.suppress(Exception):
                    await self._write_buffered_http(
                        writer, _json_error_response(internal_err, None), close_conn=True
                    )
                    writer.write_eof()

    @staticmethod
    async def _write_buffered_http(
        writer: asyncio.StreamWriter,
        resp: _BufferedHttpResponse,
        *,
        close_conn: bool,
        omit_body: bool = False,
    ) -> None:
        reason = _HTTP_REASONS.get(resp.status_code, "OK")
        hdr_lines = [f"HTTP/1.1 {resp.status_code} {reason}"]
        for k, v in resp.headers:
            if k.lower() not in {"content-length", "connection", "transfer-encoding"}:
                hdr_lines.append(f"{k}: {v}")
        hdr_lines.append(f"Content-Length: {len(resp.body)}")
        hdr_lines.append(f"Connection: {'close' if close_conn else 'keep-alive'}")
        head_bytes = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1")
        writer.write(head_bytes if omit_body else (head_bytes + resp.body))
        await writer.drain()

    @staticmethod
    async def _write_streaming_sse(writer: asyncio.StreamWriter, resp: _StreamingSseResponse) -> None:
        try:
            hdr_lines = [f"HTTP/1.1 {resp.status_code} OK"]
            for k, v in resp.headers:
                if k.lower() not in {"content-length", "connection", "transfer-encoding"}:
                    hdr_lines.append(f"{k}: {v}")
            hdr_lines.append("Connection: close")
            writer.write(("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1"))
            await writer.drain()
            async for chunk in resp.chunks:
                writer.write(chunk)
                await writer.drain()
        finally:
            aclose = getattr(resp.chunks, "aclose", None)
            if callable(aclose):
                with contextlib.suppress(Exception):
                    await aclose()


class ShieldASGIAdapter:
    """ASGI 3.0 adapter exposing StreamableHttpProxy for Starlette/Uvicorn or httpx.ASGITransport."""

    def __init__(self, proxy: StreamableHttpProxy) -> None:
        self._proxy = proxy

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Coroutine[Any, Any, dict[str, Any]]],
        send: Callable[[dict[str, Any]], Coroutine[Any, Any, None]],
    ) -> None:
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            while True:
                msg = await receive()
                if msg["type"] == "lifespan.startup":
                    self._proxy._emit_auth_startup_check_and_warning()
                    await send({"type": "lifespan.startup.complete"})
                elif msg["type"] == "lifespan.shutdown":
                    await self._proxy.stop()
                    await send({"type": "lifespan.shutdown.complete"})
                    return
            return

        if scope_type != "http":
            return

        http_method = str(scope.get("method", "POST")).upper()
        path = str(scope.get("path", "/mcp"))
        qs = scope.get("query_string", b"")
        target = f"{path}?{qs.decode('latin-1')}" if qs else path
        raw_headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in scope.get("headers", [])]

        chunks: list[bytes] = []
        total = 0
        max_body = self._proxy.config.max_http_body_bytes
        while True:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                return
            chunk = msg.get("body", b"")
            if chunk:
                total += len(chunk)
                if total > max_body:
                    too_large = _payload_too_large_response()
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 413,
                            "headers": [(b"content-type", b"application/json")],
                        }
                    )
                    await send({"type": "http.response.body", "body": too_large.body, "more_body": False})
                    return
                chunks.append(chunk)
            if not msg.get("more_body", False):
                break

        asgi_client_info = scope.get("client")
        asgi_client_ip = (
            str(asgi_client_info[0])
            if isinstance(asgi_client_info, (tuple, list)) and asgi_client_info
            else None
        )
        result = await self._proxy._dispatch_http(
            http_method, target, raw_headers, b"".join(chunks), client_ip=asgi_client_ip
        )
        asgi_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in result.headers]
        if isinstance(result, _BufferedHttpResponse):
            await send({"type": "http.response.start", "status": result.status_code, "headers": asgi_headers})
            await send(
                {
                    "type": "http.response.body",
                    "body": b"" if http_method == "HEAD" else result.body,
                    "more_body": False,
                }
            )
        else:
            try:
                await send({"type": "http.response.start", "status": result.status_code, "headers": asgi_headers})
                async for sse_chunk in result.chunks:
                    await send({"type": "http.response.body", "body": sse_chunk, "more_body": True})
                await send({"type": "http.response.body", "body": b"", "more_body": False})
            finally:
                aclose = getattr(result.chunks, "aclose", None)
                if callable(aclose):
                    with contextlib.suppress(Exception):
                        await aclose()


__all__ = ["ShieldASGIAdapter", "StreamableHttpProxy"]
