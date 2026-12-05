"""Strict JSON-RPC 2.0 parsing and envelope models with duplicate-key and depth defenses."""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from mcp_parity.errors import HeaderMismatchError, JsonRpcErrorCode, ShieldError

JsonRpcId = str | int
DEFAULT_MAX_JSON_DEPTH = 64


def _validate_non_null_id(value: Any) -> JsonRpcId:
    if value is None or isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError("JSON-RPC Request id must be a string or integer (not null or bool)")
    return value


def _validate_nullable_id(value: Any) -> JsonRpcId | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError("JSON-RPC Response id must be a string, integer, or null")
    return value


class JsonRpcErrorObject(BaseModel):
    """JSON-RPC 2.0 error object."""

    model_config = ConfigDict(extra="allow")

    code: int
    message: str
    data: Any | None = None

    @field_validator("code", mode="before")
    @classmethod
    def _check_code(cls, value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("JSON-RPC error.code must be an integer (not bool or float)")
        return value


class JsonRpcRequest(BaseModel):
    """JSON-RPC 2.0 Request envelope (requires non-null string/int id)."""

    model_config = ConfigDict(extra="forbid")

    jsonrpc: Literal["2.0"] = "2.0"
    id: JsonRpcId
    method: str = Field(min_length=1)
    params: dict[str, Any] | list[Any] | None = None

    @field_validator("id", mode="before")
    @classmethod
    def _check_id(cls, value: Any) -> JsonRpcId:
        return _validate_non_null_id(value)


class JsonRpcNotification(BaseModel):
    """JSON-RPC 2.0 Notification envelope (no id field)."""

    model_config = ConfigDict(extra="forbid")

    jsonrpc: Literal["2.0"] = "2.0"
    method: str = Field(min_length=1)
    params: dict[str, Any] | list[Any] | None = None


class JsonRpcResponse(BaseModel):
    """JSON-RPC 2.0 Response envelope (result or error)."""

    model_config = ConfigDict(extra="forbid")

    jsonrpc: Literal["2.0"] = "2.0"
    id: JsonRpcId | None = None
    result: Any | None = None
    error: JsonRpcErrorObject | None = None

    @field_validator("id", mode="before")
    @classmethod
    def _check_id(cls, value: Any) -> JsonRpcId | None:
        return _validate_nullable_id(value)

    @model_validator(mode="after")
    def _check_result_xor_error(self) -> "JsonRpcResponse":
        if self.error is not None and self.result is not None:
            raise ValueError("JSON-RPC Response cannot contain both 'result' and 'error'")
        return self

    def to_wire_dict(self) -> dict[str, Any]:
        """Serialize as a spec-compliant JSON-RPC 2.0 response dictionary."""
        out: dict[str, Any] = {
            "jsonrpc": self.jsonrpc,
            "id": self.id,
        }
        if self.error is not None:
            out["error"] = self.error.model_dump(exclude_none=True)
        else:
            out["result"] = self.result
        return out


JsonRpcEnvelope = JsonRpcRequest | JsonRpcNotification | JsonRpcResponse


def check_json_depth(text: str, max_depth: int = DEFAULT_MAX_JSON_DEPTH) -> None:
    """Enforce maximum JSON container nesting depth in O(N) without recursion."""
    if text.count("[") + text.count("{") <= max_depth:
        return

    in_string = False
    escaped = False
    depth = 0

    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"':
            in_string = True
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise ShieldError(
                    f"JSON nesting depth exceeded maximum limit ({max_depth})",
                    code=JsonRpcErrorCode.PARSE_ERROR,
                    http_status=400,
                    data={
                        "action": "BLOCK_CALL",
                        "reason": "json_depth_exceeded",
                        "maxDepth": max_depth,
                    },
                )
        elif ch == "}" or ch == "]":
            if depth > 0:
                depth -= 1


def _reject_nonfinite_constant(token: str) -> Any:
    """Reject non-standard NaN, Infinity, and -Infinity JSON tokens fail-closed."""
    raise ShieldError(
        f"Non-finite JSON constant is forbidden: {token}",
        code=JsonRpcErrorCode.PARSE_ERROR,
        http_status=400,
        data={
            "action": "BLOCK_CALL",
            "reason": "nonfinite_json_constant",
            "constant": token,
        },
    )


def _reject_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Fail-closed JSON object_pairs_hook rejecting any duplicate keys at any nesting depth."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise HeaderMismatchError(
                f"Duplicate JSON key detected: {key!r}",
                data={"duplicateKey": key},
            )
        obj[key] = value
    return obj


def parse_json_strict(
    raw_bytes: bytes,
    *,
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
) -> Any:
    """Decode UTF-8 JSON bytes enforcing depth limit, no non-finite constants, and no duplicate keys."""
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ShieldError(
            f"Invalid UTF-8 encoding in JSON-RPC payload: {exc}",
            code=JsonRpcErrorCode.PARSE_ERROR,
            http_status=400,
        ) from exc

    check_json_depth(text, max_depth)

    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys_hook,
            parse_constant=_reject_nonfinite_constant,
        )
    except HeaderMismatchError:
        raise
    except ShieldError:
        raise
    except RecursionError as exc:
        raise ShieldError(
            f"JSON nesting depth exceeded maximum limit ({max_depth})",
            code=JsonRpcErrorCode.PARSE_ERROR,
            http_status=400,
            data={
                "action": "BLOCK_CALL",
                "reason": "json_depth_exceeded",
                "maxDepth": max_depth,
            },
        ) from exc
    except (json.JSONDecodeError, ValueError) as exc:
        detail = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        raise ShieldError(
            f"Malformed JSON payload: {detail}",
            code=JsonRpcErrorCode.PARSE_ERROR,
            http_status=400,
        ) from exc


def extract_raw_json_object(
    raw_bytes: bytes,
    *,
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
) -> dict[str, Any]:
    """Parse raw bytes into a strict JSON object dict, rejecting non-objects and duplicate keys."""
    parsed = parse_json_strict(raw_bytes, max_depth=max_depth)
    if not isinstance(parsed, dict):
        raise ShieldError(
            "Expected a JSON object at top level",
            code=JsonRpcErrorCode.INVALID_REQUEST,
            http_status=400,
        )
    return parsed


def _validate_single_envelope(obj: Any) -> JsonRpcEnvelope:
    if not isinstance(obj, dict):
        raise ShieldError(
            "JSON-RPC envelope element must be a JSON object",
            code=JsonRpcErrorCode.INVALID_REQUEST,
            http_status=400,
        )
    if obj.get("jsonrpc") != "2.0":
        raise ShieldError(
            "JSON-RPC payload must specify jsonrpc='2.0'",
            code=JsonRpcErrorCode.INVALID_REQUEST,
            http_status=400,
        )

    has_method = "method" in obj
    has_id = "id" in obj
    has_result = "result" in obj
    has_error = "error" in obj

    try:
        if has_method:
            if has_result or has_error:
                raise ShieldError(
                    "JSON-RPC Request/Notification cannot contain 'result' or 'error'",
                    code=JsonRpcErrorCode.INVALID_REQUEST,
                    http_status=400,
                )
            if has_id:
                return JsonRpcRequest.model_validate(obj)
            return JsonRpcNotification.model_validate(obj)

        if has_result and has_error:
            raise ShieldError(
                "JSON-RPC Response cannot contain both 'result' and 'error'",
                code=JsonRpcErrorCode.INVALID_REQUEST,
                http_status=400,
            )
        if not (has_result or has_error) or not has_id:
            raise ShieldError(
                "Malformed JSON-RPC object: missing 'method' or 'result'/'error' with 'id'",
                code=JsonRpcErrorCode.INVALID_REQUEST,
                http_status=400,
            )
        return JsonRpcResponse.model_validate(obj)
    except ValidationError as exc:
        raise ShieldError(
            f"Invalid JSON-RPC 2.0 envelope: {exc}",
            code=JsonRpcErrorCode.INVALID_REQUEST,
            http_status=400,
        ) from exc


def parse_jsonrpc_payload(
    raw_bytes: bytes,
    *,
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
) -> JsonRpcEnvelope | list[JsonRpcEnvelope]:
    """Parse raw UTF-8 JSON-RPC bytes strictly, rejecting deep JSON, duplicate keys, and bad envelopes."""
    parsed = parse_json_strict(raw_bytes, max_depth=max_depth)
    if isinstance(parsed, list):
        if not parsed:
            raise ShieldError(
                "Empty JSON-RPC batch array is invalid",
                code=JsonRpcErrorCode.INVALID_REQUEST,
                http_status=400,
            )
        return [_validate_single_envelope(item) for item in parsed]
    if isinstance(parsed, dict):
        return _validate_single_envelope(parsed)
    raise ShieldError(
        "JSON-RPC payload must be a JSON object or non-empty array",
        code=JsonRpcErrorCode.INVALID_REQUEST,
        http_status=400,
    )


def build_jsonrpc_error(
    req_id: JsonRpcId | None,
    code: int,
    message: str,
    data: dict[str, Any] | None = None,
) -> JsonRpcResponse:
    """Construct a JSON-RPC 2.0 error response envelope."""
    return JsonRpcResponse(
        jsonrpc="2.0",
        id=req_id,
        error=JsonRpcErrorObject(code=int(code), message=message, data=data),
    )


__all__ = [
    "DEFAULT_MAX_JSON_DEPTH",
    "JsonRpcEnvelope",
    "JsonRpcErrorObject",
    "JsonRpcId",
    "JsonRpcNotification",
    "JsonRpcRequest",
    "JsonRpcResponse",
    "build_jsonrpc_error",
    "check_json_depth",
    "extract_raw_json_object",
    "parse_json_strict",
    "parse_jsonrpc_payload",
]
