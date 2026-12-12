"""HTTP routing header parsing, SEP-2243 decoding, Host/Origin allowlist, and smuggling guard."""

from __future__ import annotations

import base64
import decimal
import ipaddress
import math
import re
import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from mcp_parity.errors import HeaderMismatchError, PolicyViolationError
from mcp_parity.protocol.jsonrpc import (
    JsonRpcEnvelope,
    JsonRpcNotification,
    JsonRpcRequest,
    JsonRpcResponse,
)

_EMPTY_NAME_METHODS = frozenset(
    {
        "server/discover",
        "tools/list",
        "resources/list",
        "prompts/list",
        "initialize",
    }
)
_NAME_TARGET_METHODS = frozenset({"tools/call", "prompts/get"})
_URI_TARGET_METHODS = frozenset({"resources/read"})
_PROTOCOL_VERSION_META_KEY = "io.modelcontextprotocol/protocolVersion"
_CLIENT_CAPS_META_KEY = "io.modelcontextprotocol/clientCapabilities"

MODERN_PROTOCOL_VERSION = "2026-07-28"
LEGACY_PROTOCOL_VERSION = "2025-11-25"
LEGACY_2025_06_PROTOCOL_VERSION = "2025-06-18"
LEGACY_HANDSHAKE_VERSIONS = frozenset({LEGACY_PROTOCOL_VERSION, LEGACY_2025_06_PROTOCOL_VERSION})
SUPPORTED_PROTOCOL_VERSIONS = frozenset({MODERN_PROTOCOL_VERSION, *LEGACY_HANDSHAKE_VERSIONS})

_DEFAULT_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_SAFE_JSON_INT = (1 << 53) - 1
_STRICT_INT_RE = re.compile(r"\A-?(?:0|[1-9][0-9]*)\Z")
_STRICT_FLOAT_RE = re.compile(r"\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\Z")
_VALID_HOST_CHARS_RE = re.compile(r"\A[a-z0-9._-]+\Z")


@dataclass(frozen=True, slots=True)
class McpHttpHeaders:
    """Validated MCP Streamable HTTP headers extracted from a request."""

    mcp_method: str | None
    mcp_name: str | None
    protocol_version: str | None
    authorization: str | None
    content_type: str | None
    mcp_params: dict[str, str] = field(default_factory=dict)
    host: str | None = None
    origin: str | None = None
    mcp_client_id: str | None = None
    mcp_session_id: str | None = None
    last_event_id: str | None = None


_PROXY_SESSION_ID_PREFIX = "msid_"
_PROXY_SESSION_ID_RE = re.compile(r"\Amsid_[0-9a-f]{48}\Z")
_MAX_SESSION_ID_LEN = 128


def _is_valid_session_id(value: str) -> bool:
    return 1 <= len(value) <= _MAX_SESSION_ID_LEN and all(0x21 <= ord(ch) <= 0x7E for ch in value)


def mint_proxy_session_id() -> str:
    """Mint a fixed-format >=128-bit (192-bit hex) server-only Mcp-Session-Id token."""
    return f"{_PROXY_SESSION_ID_PREFIX}{secrets.token_hex(24)}"


def is_proxy_minted_session_id(value: str) -> bool:
    """Return True iff value strictly matches the fixed proxy-minted session token format."""
    return isinstance(value, str) and bool(_PROXY_SESSION_ID_RE.match(value))


def _contains_ctl_or_newline(value: str) -> bool:
    return any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in value)


def decode_sep2243_value(raw_val: str) -> str:
    """Decode case-sensitive SEP-2243 =?base64?...?= header token strictly as UTF-8."""
    if raw_val.startswith("=?base64?") and raw_val.endswith("?="):
        inner = raw_val[9:-2]
        if not inner or not inner.isascii():
            raise HeaderMismatchError(
                "HeaderMismatchError: Empty or non-ASCII SEP-2243 base64 header value",
                data={"reason": "invalid_sep2243_base64", "value": raw_val},
            )
        try:
            decoded = base64.b64decode(inner.encode("ascii"), validate=True)
        except Exception as exc:
            raise HeaderMismatchError(
                "HeaderMismatchError: Malformed SEP-2243 base64 header value",
                data={"reason": "invalid_sep2243_base64", "value": raw_val},
            ) from exc

        if not decoded or base64.b64encode(decoded).decode("ascii") != inner:
            raise HeaderMismatchError(
                "HeaderMismatchError: Non-canonical SEP-2243 base64 padding",
                data={"reason": "invalid_sep2243_base64", "value": raw_val},
            )

        try:
            return decoded.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise HeaderMismatchError(
                "HeaderMismatchError: Invalid UTF-8 in SEP-2243 base64 header value",
                data={"reason": "invalid_sep2243_base64", "value": raw_val},
            ) from exc

    return raw_val


def _parse_strict_port(port_str: str) -> int | None:
    if (
        not port_str
        or len(port_str) > 5
        or not port_str.isascii()
        or not port_str.isdigit()
        or port_str.startswith("0")
    ):
        return None
    port = int(port_str)
    if port < 1 or port > 65535:
        return None
    return port


def _parse_host_authority(raw_authority: str) -> tuple[str, int | None] | None:
    """Parse HTTP Host/authority into normalized (lowercase_host_or_ipv6, port_or_None)."""
    if not isinstance(raw_authority, str) or not raw_authority:
        return None
    if any(ch.isspace() or ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw_authority):
        return None
    if any(ch in raw_authority for ch in ("@", "/", "\\", "?", "#")):
        return None

    if "[" in raw_authority or "]" in raw_authority:
        if not raw_authority.startswith("[") or "]" not in raw_authority:
            return None
        close_idx = raw_authority.index("]")
        ipv6_str = raw_authority[1:close_idx]
        rest = raw_authority[close_idx + 1 :]
        if not ipv6_str or "[" in ipv6_str or "]" in rest or "%" in ipv6_str:
            return None
        try:
            norm_ipv6 = str(ipaddress.IPv6Address(ipv6_str))
        except ValueError:
            return None
        if not rest:
            return norm_ipv6, None
        if not rest.startswith(":"):
            return None
        port = _parse_strict_port(rest[1:])
        if port is None:
            return None
        return norm_ipv6, port

    if ":" in raw_authority:
        host_part, port_str = raw_authority.split(":", 1)
        port = _parse_strict_port(port_str)
        if port is None:
            return None
    else:
        host_part = raw_authority
        port = None

    if (
        not host_part
        or host_part.startswith(".")
        or host_part.endswith(".")
        or ".." in host_part
    ):
        return None

    if not host_part.isascii():
        try:
            norm_host = host_part.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
        if norm_host in _DEFAULT_LOOPBACK_HOSTS:
            return None
    else:
        norm_host = host_part.lower()

    if not _VALID_HOST_CHARS_RE.fullmatch(norm_host):
        return None

    return norm_host, port


def _matches_host_allowlist(
    host: str,
    port: int | None,
    allowed_entries: list[tuple[str, int | None]],
    *,
    allow_default_loopback: bool = True,
    effective_port: int | None = None,
) -> bool:
    if allow_default_loopback and host in _DEFAULT_LOOPBACK_HOSTS:
        return True
    match_port = effective_port if effective_port is not None else port
    for allowed_host, allowed_port in allowed_entries:
        if host == allowed_host and (allowed_port is None or match_port == allowed_port):
            return True
    return False


def _matches_param_value(param_val: str, arg_val: Any) -> bool:
    if isinstance(arg_val, bool):
        if arg_val is True:
            return param_val == "true"
        return param_val == "false"

    if isinstance(arg_val, int):
        if not (-_MAX_SAFE_JSON_INT <= arg_val <= _MAX_SAFE_JSON_INT):
            return False
        if len(param_val) > 20 or not _STRICT_INT_RE.fullmatch(param_val):
            return False
        return int(param_val) == arg_val

    if isinstance(arg_val, float):
        if not math.isfinite(arg_val):
            return False
        if len(param_val) > 64 or not _STRICT_FLOAT_RE.fullmatch(param_val):
            return False
        try:
            expected_dec = decimal.Decimal(str(arg_val))
            actual_dec = decimal.Decimal(param_val)
        except decimal.InvalidOperation:
            return False
        if not expected_dec.is_finite() or not actual_dec.is_finite():
            return False
        return expected_dec == actual_dec

    if isinstance(arg_val, str):
        return decode_sep2243_value(param_val) == arg_val

    return False


class HeaderBodyValidator:
    """Validates Mcp-Method / Mcp-Name / Mcp-Param-* alignment, Host/Origin, and smuggling."""

    @staticmethod
    def parse_raw_headers(raw_header_pairs: list[tuple[str, str]]) -> McpHttpHeaders:
        """Parse raw (name, value) header pairs while rejecting smuggling anomalies."""
        mcp_method: str | None = None
        mcp_name: str | None = None
        protocol_version: str | None = None
        authorization: str | None = None
        content_type: str | None = None
        host: str | None = None
        origin: str | None = None
        mcp_client_id: str | None = None
        mcp_session_id: str | None = None
        last_event_id: str | None = None
        mcp_params: dict[str, str] = {}

        seen_content_lengths: list[str] = []
        has_transfer_encoding = False
        seen_mcp_method = False
        seen_mcp_name = False
        seen_protocol_version = False
        seen_authorization = False
        seen_host = False
        seen_origin = False
        seen_mcp_client_id = False
        seen_mcp_session_id = False

        for raw_name, raw_value in raw_header_pairs:
            if (
                not raw_name
                or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in raw_name)
                or _contains_ctl_or_newline(raw_value)
            ):
                raise HeaderMismatchError(
                    "HeaderMismatchError: Invalid control characters or empty HTTP header name",
                    data={"header": raw_name},
                )
            # RFC 9112: whitespace inside/around header field-name (obs-fold / space before colon) is smuggling
            if any(ch.isspace() for ch in raw_name):
                raise HeaderMismatchError(
                    f"HeaderMismatchError: Whitespace in HTTP header name {raw_name!r}",
                    data={"header": raw_name},
                )

            lname = raw_name.lower()
            val = raw_value.strip()

            if lname == "content-length":
                if not val.isascii() or not val.isdigit():
                    raise HeaderMismatchError(
                        f"HeaderMismatchError: Invalid Content-Length header {val!r}",
                        data={"header": "Content-Length", "value": val},
                    )
                if seen_content_lengths:
                    raise HeaderMismatchError(
                        "HeaderMismatchError: Multiple Content-Length headers are forbidden",
                        data={"header": "Content-Length"},
                    )
                seen_content_lengths.append(val)
            elif lname == "transfer-encoding":
                if has_transfer_encoding:
                    raise HeaderMismatchError(
                        "HeaderMismatchError: Duplicate Transfer-Encoding header",
                        data={"header": "Transfer-Encoding"},
                    )
                if val.lower() != "chunked":
                    raise HeaderMismatchError(
                        f"HeaderMismatchError: Unsupported Transfer-Encoding header {val!r}",
                        data={"header": "Transfer-Encoding", "value": val},
                    )
                has_transfer_encoding = True
            elif lname == "host":
                if seen_host:
                    raise HeaderMismatchError(
                        "HeaderMismatchError: Duplicate Host header",
                        data={"header": "Host"},
                    )
                seen_host = True
                host = val
            elif lname == "origin":
                if seen_origin:
                    raise HeaderMismatchError(
                        "HeaderMismatchError: Duplicate Origin header",
                        data={"header": "Origin"},
                    )
                seen_origin = True
                origin = val
            elif lname == "mcp-client-id":
                if seen_mcp_client_id:
                    raise HeaderMismatchError(
                        "HeaderMismatchError: Duplicate Mcp-Client-Id header",
                        data={"header": "Mcp-Client-Id"},
                    )
                seen_mcp_client_id = True
                mcp_client_id = val
            elif lname == "mcp-session-id":
                if seen_mcp_session_id:
                    raise HeaderMismatchError(
                        "HeaderMismatchError: Duplicate Mcp-Session-Id header",
                        data={"header": "Mcp-Session-Id"},
                    )
                if not _is_valid_session_id(val):
                    raise HeaderMismatchError(
                        "HeaderMismatchError: Invalid or empty Mcp-Session-Id header",
                        data={"header": "Mcp-Session-Id"},
                    )
                seen_mcp_session_id = True
                mcp_session_id = val
            elif lname == "last-event-id":
                last_event_id = val
            elif lname == "mcp-method":
                if seen_mcp_method:
                    raise HeaderMismatchError(
                        "HeaderMismatchError: Duplicate Mcp-Method header",
                        data={"header": "Mcp-Method"},
                    )
                seen_mcp_method = True
                mcp_method = val
            elif lname == "mcp-name":
                if seen_mcp_name:
                    raise HeaderMismatchError(
                        "HeaderMismatchError: Duplicate Mcp-Name header",
                        data={"header": "Mcp-Name"},
                    )
                seen_mcp_name = True
                mcp_name = val
            elif lname == "mcp-protocol-version":
                if seen_protocol_version:
                    raise HeaderMismatchError(
                        "HeaderMismatchError: Duplicate MCP-Protocol-Version header",
                        data={"header": "MCP-Protocol-Version"},
                    )
                if raw_value != val:
                    raise HeaderMismatchError(
                        "HeaderMismatchError: Leading or trailing whitespace in MCP-Protocol-Version header",
                        data={"header": "MCP-Protocol-Version", "reason": "invalid_protocol_version_whitespace"},
                    )
                seen_protocol_version = True
                protocol_version = val
            elif lname == "authorization":
                if seen_authorization:
                    raise HeaderMismatchError(
                        "HeaderMismatchError: Duplicate Authorization header",
                        data={"header": "Authorization"},
                    )
                seen_authorization = True
                authorization = val
            elif lname == "content-type":
                content_type = val
            elif lname.startswith("mcp-param-"):
                param_key = lname[len("mcp-param-") :]
                if not param_key or param_key in mcp_params:
                    raise HeaderMismatchError(
                        f"HeaderMismatchError: Invalid or duplicate Mcp-Param header {raw_name!r}",
                        data={"header": raw_name},
                    )
                mcp_params[param_key] = val

        if seen_content_lengths and has_transfer_encoding:
            raise HeaderMismatchError(
                "HeaderMismatchError: Both Content-Length and Transfer-Encoding present",
                data={"headers": ["Content-Length", "Transfer-Encoding"]},
            )

        return McpHttpHeaders(
            mcp_method=mcp_method,
            mcp_name=mcp_name,
            protocol_version=protocol_version,
            authorization=authorization,
            content_type=content_type,
            mcp_params=mcp_params,
            host=host,
            origin=origin,
            mcp_client_id=mcp_client_id,
            mcp_session_id=mcp_session_id,
            last_event_id=last_event_id,
        )

    @staticmethod
    def validate_host_and_origin(
        host_header: str | None,
        origin_header: str | None,
        *,
        allowed_hosts: Sequence[str] = (),
        allowed_origins: Sequence[str] = (),
        bound_port: int | None = None,
        strict_loopback_origin_port: bool = True,
    ) -> None:
        """Validate HTTP Host and Origin headers against loopback and configured allowlists."""
        parsed_allowed_hosts: list[tuple[str, int | None]] = []
        for raw_entry in allowed_hosts:
            if isinstance(raw_entry, str):
                parsed_entry = _parse_host_authority(raw_entry.strip())
                if parsed_entry is not None:
                    parsed_allowed_hosts.append(parsed_entry)

        parsed_host = _parse_host_authority(host_header) if host_header is not None else None
        if parsed_host is None or not _matches_host_allowlist(
            parsed_host[0], parsed_host[1], parsed_allowed_hosts
        ):
            raise PolicyViolationError(
                "Disallowed HTTP Host header",
                data={
                    "action": "BLOCK_CALL",
                    "reason": "disallowed_host",
                    "host": host_header,
                },
            )

        if origin_header is None:
            return

        if (
            not isinstance(origin_header, str)
            or not origin_header
            or origin_header.strip().lower() == "null"
            or any(ch.isspace() or ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in origin_header)
            or any(ch in origin_header for ch in ("@", "?", "#", "\\"))
            or "://" not in origin_header
        ):
            raise PolicyViolationError(
                "Disallowed HTTP Origin header",
                data={
                    "action": "BLOCK_CALL",
                    "reason": "disallowed_origin",
                    "origin": origin_header,
                },
            )

        raw_scheme, _, authority_and_path = origin_header.partition("://")
        scheme = raw_scheme.lower()
        if scheme not in ("http", "https") or "/" in authority_and_path:
            raise PolicyViolationError(
                "Disallowed HTTP Origin header",
                data={
                    "action": "BLOCK_CALL",
                    "reason": "disallowed_origin",
                    "origin": origin_header,
                },
            )

        parsed_orig = _parse_host_authority(authority_and_path)
        if parsed_orig is None:
            raise PolicyViolationError(
                "Disallowed HTTP Origin header",
                data={
                    "action": "BLOCK_CALL",
                    "reason": "disallowed_origin",
                    "origin": origin_header,
                },
            )

        orig_host, orig_port = parsed_orig
        orig_effective_port = orig_port if orig_port is not None else (80 if scheme == "http" else 443)

        has_explicit_allowed_origins = any(
            isinstance(raw_allowed_origin, str) and raw_allowed_origin.strip()
            for raw_allowed_origin in allowed_origins
        )
        origin_allowed = False
        for raw_allowed_origin in allowed_origins:
            if not isinstance(raw_allowed_origin, str):
                continue
            cleaned_origin = raw_allowed_origin.strip()
            if cleaned_origin.endswith("/") and cleaned_origin.count("/") == 3:
                cleaned_origin = cleaned_origin[:-1]
            if "://" not in cleaned_origin:
                continue
            cfg_scheme_raw, _, cfg_auth = cleaned_origin.partition("://")
            cfg_scheme = cfg_scheme_raw.lower()
            if cfg_scheme not in ("http", "https") or "/" in cfg_auth:
                continue
            parsed_cfg_orig = _parse_host_authority(cfg_auth)
            if parsed_cfg_orig is None:
                continue
            cfg_host, cfg_port = parsed_cfg_orig
            cfg_effective_port = (
                cfg_port if cfg_port is not None else (80 if cfg_scheme == "http" else 443)
            )
            if (
                scheme == cfg_scheme
                and orig_host == cfg_host
                and orig_effective_port == cfg_effective_port
            ):
                origin_allowed = True
                break

        if not origin_allowed and not has_explicit_allowed_origins:
            is_loopback_origin = orig_host in _DEFAULT_LOOPBACK_HOSTS
            if is_loopback_origin:
                effective_bound_port = (
                    bound_port
                    if bound_port is not None
                    else (parsed_host[1] if parsed_host[0] in _DEFAULT_LOOPBACK_HOSTS else None)
                )
                if strict_loopback_origin_port:
                    expected_port = effective_bound_port if effective_bound_port is not None else 80
                    if scheme == "http" and orig_effective_port == expected_port:
                        origin_allowed = True
                else:
                    origin_allowed = True
            elif scheme == "https":
                for allowed_host, allowed_port in parsed_allowed_hosts:
                    expected_https_port = allowed_port if allowed_port is not None else 443
                    if orig_host == allowed_host and orig_effective_port == expected_https_port:
                        origin_allowed = True
                        break

        if not origin_allowed:
            raise PolicyViolationError(
                "Disallowed HTTP Origin header",
                data={
                    "action": "BLOCK_CALL",
                    "reason": "disallowed_origin",
                    "origin": origin_header,
                },
            )

    @staticmethod
    def _validate_sep2243_body_alignment(
        headers: McpHttpHeaders,
        envelope: JsonRpcRequest,
        *,
        require_headers: bool = True,
    ) -> None:
        params = envelope.params
        if require_headers and not headers.mcp_method:
            raise HeaderMismatchError(
                "HeaderMismatchError: Missing or empty Mcp-Method header",
                data={"header": "Mcp-Method", "expected": envelope.method, "actual": headers.mcp_method},
            )
        if headers.mcp_method is not None and headers.mcp_method != envelope.method:
            raise HeaderMismatchError(
                f"HeaderMismatchError: Mcp-Method '{headers.mcp_method}' does not match "
                f"JSON-RPC body method '{envelope.method}'",
                data={
                    "header": "Mcp-Method",
                    "expected": envelope.method,
                    "actual": headers.mcp_method,
                },
            )

        body_method = envelope.method
        if body_method in _EMPTY_NAME_METHODS:
            if headers.mcp_name:
                raise HeaderMismatchError(
                    f"HeaderMismatchError: Mcp-Name must be omitted or empty for '{body_method}'",
                    data={"header": "Mcp-Name", "method": body_method, "actual": headers.mcp_name},
                )
        elif body_method in _NAME_TARGET_METHODS:
            expected_name = params.get("name") if isinstance(params, dict) else None
            if not isinstance(expected_name, str) or not expected_name:
                raise HeaderMismatchError(
                    f"HeaderMismatchError: Missing params.name for '{body_method}'",
                    data={"method": body_method},
                )
            if require_headers and not headers.mcp_name:
                raise HeaderMismatchError(
                    f"HeaderMismatchError: Mcp-Name '{headers.mcp_name}' does not match "
                    f"params.name '{expected_name}'",
                    data={
                        "header": "Mcp-Name",
                        "expected": expected_name,
                        "actual": headers.mcp_name,
                    },
                )
            if headers.mcp_name is not None:
                if not headers.mcp_name:
                    raise HeaderMismatchError(
                        f"HeaderMismatchError: Mcp-Name '{headers.mcp_name}' does not match "
                        f"params.name '{expected_name}'",
                        data={
                            "header": "Mcp-Name",
                            "expected": expected_name,
                            "actual": headers.mcp_name,
                        },
                    )
                decoded_mcp_name = decode_sep2243_value(headers.mcp_name)
                if decoded_mcp_name != expected_name:
                    raise HeaderMismatchError(
                        f"HeaderMismatchError: Mcp-Name '{headers.mcp_name}' does not match "
                        f"params.name '{expected_name}'",
                        data={
                            "header": "Mcp-Name",
                            "expected": expected_name,
                            "actual": headers.mcp_name,
                        },
                    )
        elif body_method in _URI_TARGET_METHODS:
            expected_uri = params.get("uri") if isinstance(params, dict) else None
            if not isinstance(expected_uri, str) or not expected_uri:
                raise HeaderMismatchError(
                    "HeaderMismatchError: Missing params.uri for 'resources/read'",
                    data={"method": body_method},
                )
            if require_headers and not headers.mcp_name:
                raise HeaderMismatchError(
                    f"HeaderMismatchError: Mcp-Name '{headers.mcp_name}' does not match "
                    f"params.uri '{expected_uri}'",
                    data={
                        "header": "Mcp-Name",
                        "expected": expected_uri,
                        "actual": headers.mcp_name,
                    },
                )
            if headers.mcp_name is not None:
                if not headers.mcp_name:
                    raise HeaderMismatchError(
                        f"HeaderMismatchError: Mcp-Name '{headers.mcp_name}' does not match "
                        f"params.uri '{expected_uri}'",
                        data={
                            "header": "Mcp-Name",
                            "expected": expected_uri,
                            "actual": headers.mcp_name,
                        },
                    )
                decoded_mcp_name = decode_sep2243_value(headers.mcp_name)
                if decoded_mcp_name != expected_uri:
                    raise HeaderMismatchError(
                        f"HeaderMismatchError: Mcp-Name '{headers.mcp_name}' does not match "
                        f"params.uri '{expected_uri}'",
                        data={
                            "header": "Mcp-Name",
                            "expected": expected_uri,
                            "actual": headers.mcp_name,
                        },
                    )
        else:
            if headers.mcp_name:
                decoded_mcp_name = decode_sep2243_value(headers.mcp_name)
                target_val = None
                if isinstance(params, dict):
                    if "uri" in params:
                        target_val = params.get("uri")
                    elif "name" in params:
                        target_val = params.get("name")
                if not isinstance(target_val, str) or decoded_mcp_name != target_val:
                    raise HeaderMismatchError(
                        f"HeaderMismatchError: Mcp-Name '{headers.mcp_name}' does not match body target",
                        data={"header": "Mcp-Name", "expected": target_val, "actual": headers.mcp_name},
                    )

        if headers.mcp_params:
            arguments = params.get("arguments") if isinstance(params, dict) else None
            if not isinstance(arguments, dict):
                raise HeaderMismatchError(
                    "HeaderMismatchError: Mcp-Param-* headers require dict params.arguments",
                    data={"header": "Mcp-Param-*"},
                )
            lower_args: dict[str, Any] = {}
            for arg_key, arg_val in arguments.items():
                lkey = str(arg_key).lower()
                if lkey in lower_args:
                    raise HeaderMismatchError(
                        f"HeaderMismatchError: Ambiguous case-colliding argument key {arg_key!r}",
                        data={"argument": arg_key},
                    )
                lower_args[lkey] = arg_val

            for param_key, param_val in headers.mcp_params.items():
                lparam = param_key.lower()
                if lparam not in lower_args:
                    raise HeaderMismatchError(
                        f"HeaderMismatchError: Mcp-Param-{param_key} not present in params.arguments",
                        data={"header": f"Mcp-Param-{param_key}", "actual": param_val},
                    )
                arg_val = lower_args[lparam]
                if not _matches_param_value(param_val, arg_val):
                    raise HeaderMismatchError(
                        f"HeaderMismatchError: Mcp-Param-{param_key} '{param_val}' does not match "
                        "argument value",
                        data={
                            "header": f"Mcp-Param-{param_key}",
                            "expected": None if isinstance(arg_val, (dict, list)) else str(arg_val),
                            "actual": param_val,
                        },
                    )

    @staticmethod
    def _validate_protocol_token(
        raw_val: Any,
        *,
        field_name: str,
        allowed: frozenset[str] = SUPPORTED_PROTOCOL_VERSIONS,
        expected: Any = None,
    ) -> str:
        if (
            not isinstance(raw_val, str)
            or not raw_val
            or raw_val != raw_val.strip()
            or any(ch.isspace() for ch in raw_val)
        ):
            err_data: dict[str, Any] = {
                "reason": "invalid_protocol_version",
                "field": field_name,
                "actual": raw_val,
            }
            if expected is not None:
                err_data["expected"] = expected
            raise HeaderMismatchError(
                f"HeaderMismatchError: Invalid {field_name} format or whitespace",
                data=err_data,
            )
        if raw_val not in allowed:
            err_data_unsup: dict[str, Any] = {
                "reason": "unsupported_protocol_version",
                "field": field_name,
                "actual": raw_val,
            }
            if expected is not None:
                err_data_unsup["expected"] = expected
            raise HeaderMismatchError(
                f"HeaderMismatchError: Unsupported {field_name} '{raw_val}'",
                data=err_data_unsup,
            )
        return raw_val

    @staticmethod
    def _validate_and_extract_meta_claims(
        params: Any,
        *,
        header_version: str | None = None,
        init_version: str | None = None,
    ) -> str | None:
        if not isinstance(params, dict) or "_meta" not in params:
            return None
        meta = params.get("_meta")
        if meta is not None and not isinstance(meta, dict):
            raise HeaderMismatchError(
                "HeaderMismatchError: Invalid _meta type in params",
                data={"reason": "invalid_meta_envelope"},
            )
        if not isinstance(meta, dict):
            return None

        candidates: list[tuple[str, str]] = []

        if _CLIENT_CAPS_META_KEY in meta:
            caps_val = meta[_CLIENT_CAPS_META_KEY]
            if not isinstance(caps_val, dict):
                raise HeaderMismatchError(
                    "HeaderMismatchError: Invalid _meta clientCapabilities type",
                    data={"metaKey": _CLIENT_CAPS_META_KEY, "reason": "invalid_meta_capabilities"},
                )
            if "protocolVersion" in caps_val:
                candidates.append(
                    (
                        f"{_CLIENT_CAPS_META_KEY}.protocolVersion",
                        HeaderBodyValidator._validate_protocol_token(
                            caps_val["protocolVersion"],
                            field_name=f"_meta['{_CLIENT_CAPS_META_KEY}'].protocolVersion",
                        ),
                    )
                )

        if "clientCapabilities" in meta and meta["clientCapabilities"] is not None:
            if not isinstance(meta["clientCapabilities"], dict):
                raise HeaderMismatchError(
                    "HeaderMismatchError: Invalid _meta.clientCapabilities type",
                    data={"metaKey": "clientCapabilities", "reason": "invalid_meta_capabilities"},
                )
            if "protocolVersion" in meta["clientCapabilities"]:
                candidates.append(
                    (
                        "clientCapabilities.protocolVersion",
                        HeaderBodyValidator._validate_protocol_token(
                            meta["clientCapabilities"]["protocolVersion"],
                            field_name="_meta.clientCapabilities.protocolVersion",
                        ),
                    )
                )

        if _PROTOCOL_VERSION_META_KEY in meta:
            candidates.append(
                (
                    _PROTOCOL_VERSION_META_KEY,
                    HeaderBodyValidator._validate_protocol_token(
                        meta[_PROTOCOL_VERSION_META_KEY],
                        field_name=f"_meta['{_PROTOCOL_VERSION_META_KEY}']",
                    ),
                )
            )

        if "protocolVersion" in meta:
            candidates.append(
                (
                    "_meta.protocolVersion",
                    HeaderBodyValidator._validate_protocol_token(
                        meta["protocolVersion"],
                        field_name="_meta.protocolVersion",
                    ),
                )
            )

        if "mcp" in meta and meta["mcp"] is not None:
            mcp_meta = meta["mcp"]
            if not isinstance(mcp_meta, dict):
                raise HeaderMismatchError(
                    "HeaderMismatchError: Invalid _meta.mcp type",
                    data={"metaKey": "mcp", "reason": "invalid_meta_mcp_envelope"},
                )
            if "protocolVersion" in mcp_meta:
                candidates.append(
                    (
                        "_meta.mcp.protocolVersion",
                        HeaderBodyValidator._validate_protocol_token(
                            mcp_meta["protocolVersion"],
                            field_name="_meta.mcp.protocolVersion",
                        ),
                    )
                )
            if "clientCapabilities" in mcp_meta and mcp_meta["clientCapabilities"] is not None:
                if not isinstance(mcp_meta["clientCapabilities"], dict):
                    raise HeaderMismatchError(
                        "HeaderMismatchError: Invalid _meta.mcp.clientCapabilities type",
                        data={"metaKey": "mcp.clientCapabilities", "reason": "invalid_meta_capabilities"},
                    )
                if "protocolVersion" in mcp_meta["clientCapabilities"]:
                    candidates.append(
                        (
                            "_meta.mcp.clientCapabilities.protocolVersion",
                            HeaderBodyValidator._validate_protocol_token(
                                mcp_meta["clientCapabilities"]["protocolVersion"],
                                field_name="_meta.mcp.clientCapabilities.protocolVersion",
                            ),
                        )
                    )

        unique_versions = {ver for _, ver in candidates}
        if len(unique_versions) > 1:
            raise HeaderMismatchError(
                "HeaderMismatchError: Conflicting protocolVersion values in params._meta",
                data={
                    "reason": "protocol_version_contradiction",
                    "versions": {k: v for k, v in candidates},
                },
            )

        meta_version = candidates[0][1] if candidates else None
        if meta_version is not None and header_version is not None and header_version != meta_version:
            raise HeaderMismatchError(
                f"HeaderMismatchError: MCP-Protocol-Version '{header_version}' "
                f"does not match _meta protocolVersion '{meta_version}'",
                data={
                    "header": "MCP-Protocol-Version",
                    "reason": "header_body_version_mismatch",
                    "headerVersion": header_version,
                    "metaVersion": meta_version,
                },
            )
        if meta_version is not None and init_version is not None and init_version != meta_version:
            raise HeaderMismatchError(
                f"HeaderMismatchError: initialize protocolVersion '{init_version}' conflicts with "
                f"_meta protocolVersion '{meta_version}'",
                data={
                    "reason": "protocol_version_contradiction",
                    "expected": init_version,
                    "actual": meta_version,
                },
            )
        return meta_version

    @staticmethod
    def _validate_initialize_params(
        params: Any,
        *,
        allowed_versions: frozenset[str],
        allow_missing_version: bool,
        expected: Any = None,
    ) -> str | None:
        if params is not None and not isinstance(params, dict):
            raise HeaderMismatchError(
                "HeaderMismatchError: initialize params must be an object",
                data={"reason": "invalid_initialize_params"},
            )
        if not isinstance(params, dict):
            if not allow_missing_version:
                err_data: dict[str, Any] = {"reason": "invalid_initialize_protocol_version"}
                if expected is not None:
                    err_data["expected"] = expected
                raise HeaderMismatchError(
                    "HeaderMismatchError: initialize missing protocolVersion",
                    data=err_data,
                )
            return None
        if "capabilities" in params and params["capabilities"] is not None and not isinstance(params["capabilities"], dict):
            raise HeaderMismatchError(
                "HeaderMismatchError: initialize capabilities must be an object",
                data={"reason": "invalid_initialize_capabilities"},
            )
        if "clientInfo" in params and params["clientInfo"] is not None and not isinstance(params["clientInfo"], dict):
            raise HeaderMismatchError(
                "HeaderMismatchError: initialize clientInfo must be an object",
                data={"reason": "invalid_initialize_client_info"},
            )
        if "protocolVersion" in params:
            return HeaderBodyValidator._validate_protocol_token(
                params["protocolVersion"],
                field_name="initialize.params.protocolVersion",
                allowed=allowed_versions,
                expected=expected,
            )
        if not allow_missing_version:
            err_data_miss: dict[str, Any] = {"reason": "invalid_initialize_protocol_version"}
            if expected is not None:
                err_data_miss["expected"] = expected
            raise HeaderMismatchError(
                "HeaderMismatchError: initialize missing protocolVersion",
                data=err_data_miss,
            )
        return None

    @staticmethod
    def extract_validated_stdio_protocol(
        *,
        envelope: JsonRpcEnvelope | list[JsonRpcEnvelope],
        raw_obj: dict[str, Any],
        session_version: str | None,
        strict_protocol_version: bool = False,
        expected_protocol_version: str = MODERN_PROTOCOL_VERSION,
        handshake_completed: bool = True,
        require_init_before_tools_call: bool = False,
    ) -> str | None:
        """Validate stdio/bridge JSON-RPC protocol claims uniformly (no whitespace normalization)."""
        if isinstance(envelope, list):
            raise HeaderMismatchError(
                "HeaderMismatchError: Batch JSON-RPC arrays are not supported",
                data={"reason": "batch_not_allowed", "batchSize": len(envelope)},
            )
        if isinstance(envelope, JsonRpcResponse):
            return None

        params = raw_obj.get("params") if isinstance(raw_obj.get("params"), dict) else None
        meta_ver = HeaderBodyValidator._validate_and_extract_meta_claims(params)

        declared: str | None = None
        is_init = isinstance(envelope, JsonRpcRequest) and envelope.method == "initialize"
        is_discover = isinstance(envelope, JsonRpcRequest) and envelope.method == "server/discover"
        if is_init:
            if session_version == MODERN_PROTOCOL_VERSION:
                raise HeaderMismatchError(
                    "HeaderMismatchError: 'initialize' is not valid after 2026-07-28 negotiation",
                    data={"reason": "protocol_version_switch", "expected": MODERN_PROTOCOL_VERSION},
                )
            init_ver = HeaderBodyValidator._validate_initialize_params(
                raw_obj.get("params"),
                allowed_versions=(
                    frozenset({expected_protocol_version})
                    if strict_protocol_version
                    else SUPPORTED_PROTOCOL_VERSIONS
                ),
                allow_missing_version=not strict_protocol_version,
                expected=(
                    expected_protocol_version
                    if strict_protocol_version
                    else list(SUPPORTED_PROTOCOL_VERSIONS)
                ),
            )
            if init_ver is not None and meta_ver is not None and init_ver != meta_ver:
                raise HeaderMismatchError(
                    f"HeaderMismatchError: initialize protocolVersion '{init_ver}' conflicts with "
                    f"_meta protocolVersion '{meta_ver}'",
                    data={
                        "reason": "protocol_version_contradiction",
                        "expected": init_ver,
                        "actual": meta_ver,
                    },
                )
            declared = init_ver if init_ver is not None else meta_ver
        elif is_discover:
            if meta_ver is not None and meta_ver != MODERN_PROTOCOL_VERSION:
                raise HeaderMismatchError(
                    f"HeaderMismatchError: 'server/discover' conflicts with _meta protocolVersion '{meta_ver}'",
                    data={
                        "reason": "protocol_version_contradiction",
                        "expected": MODERN_PROTOCOL_VERSION,
                        "actual": meta_ver,
                    },
                )
            declared = MODERN_PROTOCOL_VERSION
        else:
            declared = meta_ver

        if strict_protocol_version:
            if (is_init and declared != expected_protocol_version) or (
                declared is not None and declared != expected_protocol_version
            ):
                raise HeaderMismatchError(
                    f"HeaderMismatchError: Strict protocol version mode requires '{expected_protocol_version}' "
                    f"(got '{declared}')",
                    data={
                        "reason": "unsupported_protocol_version",
                        "expected": expected_protocol_version,
                        "actual": declared,
                    },
                )
            if (
                require_init_before_tools_call
                and isinstance(envelope, JsonRpcRequest)
                and envelope.method == "tools/call"
                and not handshake_completed
            ):
                raise HeaderMismatchError(
                    "HeaderMismatchError: tools/call before completed initialize/server/discover rejected in strict mode",
                    data={
                        "reason": "uninitialized_strict_session",
                        "method": envelope.method,
                    },
                )
        elif declared is not None and declared not in SUPPORTED_PROTOCOL_VERSIONS:
            raise HeaderMismatchError(
                f"HeaderMismatchError: Unsupported protocol version '{declared}'",
                data={
                    "reason": "unsupported_protocol_version",
                    "expected": list(SUPPORTED_PROTOCOL_VERSIONS),
                    "actual": declared,
                },
            )

        if session_version is not None and declared is not None and declared != session_version:
            raise HeaderMismatchError(
                f"HeaderMismatchError: Mid-session protocol version switch rejected "
                f"(session='{session_version}', request='{declared}')",
                data={
                    "reason": "protocol_version_switch",
                    "expected": session_version,
                    "actual": declared,
                },
            )
        return declared

    @staticmethod
    def resolve_and_validate_request(
        headers: McpHttpHeaders,
        envelope: JsonRpcEnvelope | list[JsonRpcEnvelope],
        *,
        strict_protocol_version: bool = False,
        expected_protocol_version: str = MODERN_PROTOCOL_VERSION,
        bound_session_version: str | None = None,
        allow_legacy_session: bool = False,
    ) -> str:
        """Negotiate, cross-check, and validate dual-protocol (2026-07-28 / 2025-11-25) HTTP requests."""
        if isinstance(envelope, list):
            raise HeaderMismatchError(
                "HeaderMismatchError: JSON-RPC batch arrays are not permitted on Streamable HTTP",
                data={"reason": "batch_not_allowed", "batchSize": len(envelope)},
            )

        if headers.protocol_version is not None:
            HeaderBodyValidator._validate_protocol_token(
                headers.protocol_version,
                field_name="MCP-Protocol-Version",
            )

        if isinstance(envelope, JsonRpcResponse):
            if headers.mcp_method:
                raise HeaderMismatchError(
                    "HeaderMismatchError: Mcp-Method must not be set on JSON-RPC response payload",
                    data={"header": "Mcp-Method", "actual": headers.mcp_method},
                )
            if headers.mcp_name:
                raise HeaderMismatchError(
                    "HeaderMismatchError: Mcp-Name must not be set on JSON-RPC response payload",
                    data={"header": "Mcp-Name", "actual": headers.mcp_name},
                )
            if headers.mcp_params:
                raise HeaderMismatchError(
                    "HeaderMismatchError: Mcp-Param-* must not be set on JSON-RPC response payload",
                    data={"header": "Mcp-Param-*"},
                )
            spoken_version = (
                bound_session_version
                or headers.protocol_version
                or (LEGACY_PROTOCOL_VERSION if headers.mcp_session_id else expected_protocol_version)
            )
            if headers.mcp_session_id is not None and (
                headers.protocol_version == MODERN_PROTOCOL_VERSION
                or (strict_protocol_version and expected_protocol_version >= MODERN_PROTOCOL_VERSION)
            ):
                raise HeaderMismatchError(
                    "HeaderMismatchError: Mcp-Session-Id is not permitted on MCP 2026-07-28",
                    data={"header": "Mcp-Session-Id", "reason": "session_id_not_allowed_in_2026"},
                )
            if bound_session_version is not None and headers.protocol_version is not None:
                if headers.protocol_version != bound_session_version:
                    raise HeaderMismatchError(
                        "HeaderMismatchError: Mid-session protocol version switch rejected",
                        data={
                            "reason": "mid_session_version_switch",
                            "expected": bound_session_version,
                            "actual": headers.protocol_version,
                        },
                    )
            if strict_protocol_version and (
                headers.protocol_version != expected_protocol_version
                or spoken_version != expected_protocol_version
            ):
                raise HeaderMismatchError(
                    "HeaderMismatchError: Missing or mismatched MCP-Protocol-Version",
                    data={
                        "header": "MCP-Protocol-Version",
                        "expected": expected_protocol_version,
                        "actual": headers.protocol_version or spoken_version,
                    },
                )
            if spoken_version < MODERN_PROTOCOL_VERSION and not allow_legacy_session:
                raise HeaderMismatchError(
                    "HeaderMismatchError: Uninitialized 2025-11-25 response without session rejected",
                    data={"reason": "uninitialized_legacy_request", "envelopeType": "response"},
                )
            return spoken_version

        params = envelope.params
        meta_version = HeaderBodyValidator._validate_and_extract_meta_claims(
            params,
            header_version=headers.protocol_version,
        )

        strict_2026 = bool(
            strict_protocol_version and expected_protocol_version >= MODERN_PROTOCOL_VERSION
        )
        init_version: str | None = None
        if isinstance(envelope, JsonRpcRequest) and envelope.method == "initialize":
            if (
                headers.protocol_version == MODERN_PROTOCOL_VERSION
                or meta_version == MODERN_PROTOCOL_VERSION
                or strict_2026
                or bound_session_version == MODERN_PROTOCOL_VERSION
            ):
                raise HeaderMismatchError(
                    "HeaderMismatchError: 'initialize' handshake is not valid under MCP 2026-07-28",
                    data={"reason": "initialize_not_allowed_in_2026", "method": "initialize"},
                )
            raw_init_ver = HeaderBodyValidator._validate_initialize_params(
                params,
                allowed_versions=LEGACY_HANDSHAKE_VERSIONS,
                allow_missing_version=True,
            )
            if raw_init_ver is not None:
                if headers.protocol_version is not None and headers.protocol_version != raw_init_ver:
                    raise HeaderMismatchError(
                        f"HeaderMismatchError: MCP-Protocol-Version '{headers.protocol_version}' "
                        f"does not match initialize.protocolVersion '{raw_init_ver}'",
                        data={
                            "reason": "header_body_version_mismatch",
                            "headerVersion": headers.protocol_version,
                            "initVersion": raw_init_ver,
                        },
                    )
                if meta_version is not None and meta_version != raw_init_ver:
                    raise HeaderMismatchError(
                        f"HeaderMismatchError: initialize protocolVersion '{raw_init_ver}' conflicts with "
                        f"_meta protocolVersion '{meta_version}'",
                        data={
                            "reason": "protocol_version_contradiction",
                            "expected": raw_init_ver,
                            "actual": meta_version,
                        },
                    )
                init_version = raw_init_ver
            else:
                init_version = headers.protocol_version or LEGACY_PROTOCOL_VERSION

        if headers.mcp_session_id is not None and (
            headers.protocol_version == MODERN_PROTOCOL_VERSION
            or meta_version == MODERN_PROTOCOL_VERSION
            or strict_2026
        ):
            raise HeaderMismatchError(
                "HeaderMismatchError: Mcp-Session-Id is not permitted on MCP 2026-07-28",
                data={"header": "Mcp-Session-Id", "reason": "session_id_not_allowed_in_2026"},
            )

        if bound_session_version is not None:
            if headers.protocol_version is not None and headers.protocol_version != bound_session_version:
                raise HeaderMismatchError(
                    f"HeaderMismatchError: Mid-session version switch from '{bound_session_version}' "
                    f"to '{headers.protocol_version}' rejected",
                    data={
                        "reason": "mid_session_version_switch",
                        "expected": bound_session_version,
                        "actual": headers.protocol_version,
                    },
                )
            if meta_version is not None and meta_version != bound_session_version:
                raise HeaderMismatchError(
                    f"HeaderMismatchError: Mid-session _meta version switch from '{bound_session_version}' "
                    f"to '{meta_version}' rejected",
                    data={
                        "reason": "mid_session_version_switch",
                        "expected": bound_session_version,
                        "actual": meta_version,
                    },
                )
            spoken_version = bound_session_version
        elif meta_version is not None:
            spoken_version = meta_version
        elif headers.protocol_version is not None:
            spoken_version = headers.protocol_version
        elif init_version is not None:
            spoken_version = init_version
        else:
            spoken_version = expected_protocol_version

        if strict_protocol_version:
            if headers.protocol_version != expected_protocol_version or spoken_version != expected_protocol_version:
                raise HeaderMismatchError(
                    f"HeaderMismatchError: Expected MCP-Protocol-Version '{expected_protocol_version}'",
                    data={
                        "header": "MCP-Protocol-Version",
                        "expected": expected_protocol_version,
                        "actual": headers.protocol_version or spoken_version,
                    },
                )

        if isinstance(envelope, JsonRpcNotification):
            if headers.mcp_method is not None and (
                not headers.mcp_method or headers.mcp_method != envelope.method
            ):
                raise HeaderMismatchError(
                    f"HeaderMismatchError: Mcp-Method '{headers.mcp_method}' does not match "
                    f"notification method '{envelope.method}'",
                    data={
                        "header": "Mcp-Method",
                        "expected": envelope.method,
                        "actual": headers.mcp_method,
                    },
                )
            if headers.mcp_name:
                raise HeaderMismatchError(
                    "HeaderMismatchError: Mcp-Name must be empty for notifications",
                    data={"header": "Mcp-Name", "actual": headers.mcp_name},
                )
            if headers.mcp_params:
                raise HeaderMismatchError(
                    "HeaderMismatchError: Mcp-Param-* is not allowed on notifications",
                    data={"header": "Mcp-Param-*"},
                )
            if spoken_version < MODERN_PROTOCOL_VERSION and not allow_legacy_session:
                raise HeaderMismatchError(
                    "HeaderMismatchError: Uninitialized 2025-11-25 notification without session rejected",
                    data={"reason": "uninitialized_legacy_request", "method": envelope.method},
                )
            return spoken_version

        if not isinstance(envelope, JsonRpcRequest):
            raise RuntimeError("internal invariant violated: isinstance(envelope, JsonRpcRequest)")
        if spoken_version >= MODERN_PROTOCOL_VERSION:
            HeaderBodyValidator._validate_sep2243_body_alignment(
                headers, envelope, require_headers=True
            )
            return spoken_version

        # 2025-11-25 rules
        if envelope.method == "server/discover":
            raise HeaderMismatchError(
                "HeaderMismatchError: 'server/discover' is not valid in MCP 2025-11-25 session",
                data={"reason": "mid_session_version_switch", "method": envelope.method},
            )
        if headers.mcp_method is not None or headers.mcp_name is not None or headers.mcp_params:
            HeaderBodyValidator._validate_sep2243_body_alignment(
                headers, envelope, require_headers=True
            )
        if envelope.method != "initialize" and not allow_legacy_session:
            raise HeaderMismatchError(
                "HeaderMismatchError: Uninitialized 2025-11-25 request without session rejected",
                data={"reason": "uninitialized_legacy_request", "method": envelope.method},
            )
        return spoken_version

    @staticmethod
    def validate_request(
        headers: McpHttpHeaders,
        envelope: JsonRpcEnvelope | list[JsonRpcEnvelope],
        *,
        strict_protocol_version: bool = False,
        expected_protocol_version: str = "2026-07-28",
    ) -> None:
        """Validate HTTP header-body alignment; raise HeaderMismatchError (-32020) on mismatch."""
        if isinstance(envelope, list):
            raise HeaderMismatchError(
                "HeaderMismatchError: JSON-RPC batch arrays are not permitted on Streamable HTTP",
                data={"reason": "batch_not_allowed", "batchSize": len(envelope)},
            )

        if headers.protocol_version is not None:
            HeaderBodyValidator._validate_protocol_token(
                headers.protocol_version,
                field_name="MCP-Protocol-Version",
            )

        if isinstance(envelope, JsonRpcResponse):
            if headers.mcp_method:
                raise HeaderMismatchError(
                    "HeaderMismatchError: Mcp-Method must not be set on JSON-RPC response payload",
                    data={"header": "Mcp-Method", "actual": headers.mcp_method},
                )
            if headers.mcp_name:
                raise HeaderMismatchError(
                    "HeaderMismatchError: Mcp-Name must not be set on JSON-RPC response payload",
                    data={"header": "Mcp-Name", "actual": headers.mcp_name},
                )
            if headers.mcp_params:
                raise HeaderMismatchError(
                    "HeaderMismatchError: Mcp-Param-* must not be set on JSON-RPC response payload",
                    data={"header": "Mcp-Param-*"},
                )
            if strict_protocol_version and headers.protocol_version != expected_protocol_version:
                raise HeaderMismatchError(
                    "HeaderMismatchError: Missing or mismatched MCP-Protocol-Version",
                    data={
                        "header": "MCP-Protocol-Version",
                        "expected": expected_protocol_version,
                        "actual": headers.protocol_version,
                    },
                )
            return

        # Validate _meta protocolVersion consistency and strict types for Requests and Notifications
        params = envelope.params
        meta_version = HeaderBodyValidator._validate_and_extract_meta_claims(
            params,
            header_version=headers.protocol_version,
        )

        if strict_protocol_version:
            if headers.protocol_version != expected_protocol_version:
                raise HeaderMismatchError(
                    f"HeaderMismatchError: Expected MCP-Protocol-Version '{expected_protocol_version}'",
                    data={
                        "header": "MCP-Protocol-Version",
                        "expected": expected_protocol_version,
                        "actual": headers.protocol_version,
                    },
                )
            if meta_version is not None and meta_version != expected_protocol_version:
                raise HeaderMismatchError(
                    f"HeaderMismatchError: _meta protocolVersion '{meta_version}' != '{expected_protocol_version}'",
                    data={"expected": expected_protocol_version, "metaVersion": meta_version},
                )

        if isinstance(envelope, JsonRpcNotification):
            if headers.mcp_method is not None:
                if not headers.mcp_method or headers.mcp_method != envelope.method:
                    raise HeaderMismatchError(
                        f"HeaderMismatchError: Mcp-Method '{headers.mcp_method}' does not match "
                        f"notification method '{envelope.method}'",
                        data={
                            "header": "Mcp-Method",
                            "expected": envelope.method,
                            "actual": headers.mcp_method,
                        },
                    )
            if headers.mcp_name:
                raise HeaderMismatchError(
                    "HeaderMismatchError: Mcp-Name must be empty for notifications",
                    data={"header": "Mcp-Name", "actual": headers.mcp_name},
                )
            if headers.mcp_params:
                raise HeaderMismatchError(
                    "HeaderMismatchError: Mcp-Param-* is not allowed on notifications",
                    data={"header": "Mcp-Param-*"},
                )
            return

        # JsonRpcRequest
        if not isinstance(envelope, JsonRpcRequest):
            raise RuntimeError("internal invariant violated: isinstance(envelope, JsonRpcRequest)")
        HeaderBodyValidator._validate_sep2243_body_alignment(
            headers, envelope, require_headers=True
        )


__all__ = [
    "LEGACY_2025_06_PROTOCOL_VERSION",
    "LEGACY_HANDSHAKE_VERSIONS",
    "LEGACY_PROTOCOL_VERSION",
    "MODERN_PROTOCOL_VERSION",
    "SUPPORTED_PROTOCOL_VERSIONS",
    "HeaderBodyValidator",
    "McpHttpHeaders",
    "decode_sep2243_value",
    "is_proxy_minted_session_id",
    "mint_proxy_session_id",
]
