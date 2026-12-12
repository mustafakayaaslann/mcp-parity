"""Standard JSON-RPC 2.0 and mcp-parity security error codes and exceptions."""

from __future__ import annotations

from enum import IntEnum, StrEnum
from typing import Any


class JsonRpcErrorCode(IntEnum):
    """Standard JSON-RPC 2.0 and mcp-parity custom security error codes."""

    PARSE_ERROR = -32700
    INVALID_REQUEST = -32600
    METHOD_NOT_FOUND = -32601
    INVALID_PARAMS = -32602
    INTERNAL_ERROR = -32603

    # MCP 2026-07-28 & mcp-parity security codes
    HEADER_MISMATCH = -32020            # HTTP 400 + HeaderMismatchError
    POLICY_VIOLATION = -32090           # General policy / destructive / strict violation
    SCHEMA_DRIFT_DETECTED = -32091      # Rug Pull / RFC 8785 hash drift + kill-switch
    PROMPT_INJECTION_BLOCKED = -32092   # 4-stage engine BLOCK_CALL / KILL_CONNECTION
    TOKEN_PASSTHROUGH_BLOCKED = -32093  # RFC 8707 aud violation / token or secret leak
    CIMD_SSRF_BLOCKED = -32094          # CIMD/JWKS/RFC 9728 SSRF or DNS rebinding block
    UPSTREAM_TIMEOUT = -32095           # Upstream timeout / unreachable


class ShieldErrorAction(StrEnum):
    """Machine-readable enforcement actions attached to structured error.data."""

    BLOCK_CALL = "BLOCK_CALL"
    KILL_CONNECTION = "KILL_CONNECTION"
    SESSION_CLOSED = "SESSION_CLOSED"


class ShieldErrorReason(StrEnum):
    """Machine-readable security failure reasons for -32091 / -32093 / protocol errors."""

    AUD_MISMATCH = "aud_mismatch"
    MISSING_AUTHORIZATION = "missing_authorization"
    MALFORMED_AUTHORIZATION_HEADER = "malformed_authorization_header"
    MALFORMED_JWT = "malformed_jwt"
    DISALLOWED_JWT_ALG = "disallowed_jwt_alg"
    DISALLOWED_JWT_HEADER = "disallowed_jwt_header"
    INVALID_JWT_SIGNATURE = "invalid_jwt_signature"
    MISSING_EXP = "missing_exp"
    INVALID_EXP = "invalid_exp"
    TOKEN_EXPIRED = "token_expired"  # noqa: S105 - enum member naming a reason code, not a secret
    INVALID_NBF = "invalid_nbf"
    TOKEN_NOT_YET_VALID = "token_not_yet_valid"  # noqa: S105 - enum member naming a reason code, not a secret
    ISS_MISMATCH = "iss_mismatch"
    MISSING_AUD = "missing_aud"
    INVALID_AUD = "invalid_aud"
    MISSING_EXPECTED_RESOURCE_URI = "missing_expected_resource_uri"
    CANARY_TOKEN_LEAK = "canary_token_leak"  # noqa: S105 - enum member naming a reason code, not a secret
    ARGUMENT_SECRET_EXPOSURE = "argument_secret_exposure"  # noqa: S105 - enum member naming a reason code, not a secret
    OUTPUT_SECRET_EXPOSURE = "output_secret_exposure"  # noqa: S105 - enum member naming a reason code, not a secret
    MRTR_STATE_REPLAY = "mrtr_state_replay"
    MRTR_STATE_EXPIRED = "mrtr_state_expired"
    MRTR_BINDING_MISMATCH = "mrtr_binding_mismatch"
    INVALID_MRTR_HMAC = "invalid_mrtr_hmac"
    INVALID_MRTR_FORMAT = "invalid_mrtr_format"
    SCHEMA_DRIFT_DETECTED = "schema_drift_detected"
    SESSION_CLOSED = "session_closed"
    DISALLOWED_HOST = "disallowed_host"
    DISALLOWED_ORIGIN = "disallowed_origin"
    JSON_DEPTH_EXCEEDED = "json_depth_exceeded"
    INVALID_SEP2243_BASE64 = "invalid_sep2243_base64"
    INVALID_IAT = "invalid_iat"
    FUTURE_IAT = "future_iat"
    SCAN_WORKER_ERROR = "scan_worker_error"
    DUPLICATE_SSE_RESPONSE = "duplicate_sse_response"
    CLIENT_RESPONSE_NOT_ALLOWED = "client_response_not_allowed"
    METHOD_NOT_ALLOWED = "method_not_allowed"
    GET_STREAM_REMOVED_IN_2026_07_28 = "get_stream_removed_in_2026_07_28"
    SERVER_REQUEST_NOT_ALLOWED_2026 = "server_request_not_allowed_2026"


class ShieldError(Exception):
    """Base class for all mcp-parity runtime security and protocol errors."""

    code: JsonRpcErrorCode = JsonRpcErrorCode.INTERNAL_ERROR
    http_status: int = 500

    def __init__(
        self,
        message: str,
        *,
        data: dict[str, Any] | None = None,
        code: JsonRpcErrorCode | int | None = None,
        http_status: int | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.data: dict[str, Any] = dict(data) if data is not None else {}
        if code is not None:
            self.code = JsonRpcErrorCode(code)
        if http_status is not None:
            self.http_status = http_status

    def to_jsonrpc_error_dict(self, req_id: str | int | None = None) -> dict[str, Any]:
        """Serialize this error as a JSON-RPC 2.0 error response dictionary."""
        error_obj: dict[str, Any] = {
            "code": int(self.code),
            "message": self.message,
        }
        if self.data:
            error_obj["data"] = self.data
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": error_obj,
        }


def _merge_default_error_data(
    defaults: dict[str, Any], caller_data: dict[str, Any] | None
) -> dict[str, Any]:
    merged = dict(defaults)
    if caller_data is not None:
        merged.update(caller_data)
    return merged


class HeaderMismatchError(ShieldError):
    """Raised when HTTP routing headers do not match the JSON-RPC body or smuggling is detected."""

    code = JsonRpcErrorCode.HEADER_MISMATCH
    http_status = 400


class PolicyViolationError(ShieldError):
    """Raised on general security policy violations (strict mode, schema args, destructive tools)."""

    code = JsonRpcErrorCode.POLICY_VIOLATION
    http_status = 403


class SchemaDriftError(ShieldError):
    """Raised on cryptographic schema drift, homoglyph collision, or tampered lockfile."""

    code = JsonRpcErrorCode.SCHEMA_DRIFT_DETECTED
    http_status = 409


class SessionHaltedError(SchemaDriftError):
    """Raised on requests arriving after the session Kill-Switch has permanently tripped."""

    def __init__(
        self,
        message: str,
        *,
        data: dict[str, Any] | None = None,
        code: JsonRpcErrorCode | int | None = None,
        http_status: int | None = None,
    ) -> None:
        super().__init__(
            message,
            data=_merge_default_error_data(
                {
                    "action": ShieldErrorAction.SESSION_CLOSED.value,
                    "reason": ShieldErrorReason.SESSION_CLOSED.value,
                    "tripped": True,
                },
                data,
            ),
            code=code,
            http_status=http_status,
        )


class PromptInjectionError(ShieldError):
    """Raised when the 4-stage engine blocks or terminates on prompt injection."""

    code = JsonRpcErrorCode.PROMPT_INJECTION_BLOCKED
    http_status = 403


class TokenPassthroughError(ShieldError):
    """Raised on RFC 8707 audience mismatch, token passthrough, or canary/secret exposure."""

    code = JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED
    http_status = 403


class InboundAuthError(TokenPassthroughError):
    """Raised on inbound OAuth 2.1 / JWT / RFC 8707 authentication or audience failures."""

    def __init__(
        self,
        message: str,
        *,
        data: dict[str, Any] | None = None,
        code: JsonRpcErrorCode | int | None = None,
        http_status: int | None = None,
    ) -> None:
        super().__init__(
            message,
            data=_merge_default_error_data(
                {
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": ShieldErrorReason.AUD_MISMATCH.value,
                },
                data,
            ),
            code=code,
            http_status=http_status,
        )


class CanaryLeakError(TokenPassthroughError):
    """Raised when a configured canary token is observed in upstream output (Kill-Switch)."""

    def __init__(
        self,
        message: str,
        *,
        data: dict[str, Any] | None = None,
        code: JsonRpcErrorCode | int | None = None,
        http_status: int | None = None,
    ) -> None:
        super().__init__(
            message,
            data=_merge_default_error_data(
                {
                    "action": ShieldErrorAction.KILL_CONNECTION.value,
                    "reason": ShieldErrorReason.CANARY_TOKEN_LEAK.value,
                },
                data,
            ),
            code=code,
            http_status=http_status,
        )


class SecretExposureError(TokenPassthroughError):
    """Raised when DLP blocks outbound argument secrets or inbound output secrets."""

    def __init__(
        self,
        message: str,
        *,
        data: dict[str, Any] | None = None,
        code: JsonRpcErrorCode | int | None = None,
        http_status: int | None = None,
    ) -> None:
        super().__init__(
            message,
            data=_merge_default_error_data(
                {
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": ShieldErrorReason.ARGUMENT_SECRET_EXPOSURE.value,
                },
                data,
            ),
            code=code,
            http_status=http_status,
        )


class MrtrStateError(TokenPassthroughError):
    """Raised on MRTR requestState format, HMAC, binding, TTL expiry, or anti-replay failure."""

    def __init__(
        self,
        message: str,
        *,
        data: dict[str, Any] | None = None,
        code: JsonRpcErrorCode | int | None = None,
        http_status: int | None = None,
    ) -> None:
        super().__init__(
            message,
            data=_merge_default_error_data(
                {
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": ShieldErrorReason.MRTR_STATE_REPLAY.value,
                },
                data,
            ),
            code=code,
            http_status=http_status,
        )


class CimdSsrfError(ShieldError):
    """Raised on SSRF, HTTP downgrade, redirect, or DNS rebinding in CIMD/JWKS/metadata fetches."""

    code = JsonRpcErrorCode.CIMD_SSRF_BLOCKED
    http_status = 403


class UpstreamTimeoutError(ShieldError):
    """Raised when an upstream MCP server times out or becomes unreachable."""

    code = JsonRpcErrorCode.UPSTREAM_TIMEOUT
    http_status = 504


__all__ = [
    "CanaryLeakError",
    "CimdSsrfError",
    "HeaderMismatchError",
    "InboundAuthError",
    "JsonRpcErrorCode",
    "MrtrStateError",
    "PolicyViolationError",
    "PromptInjectionError",
    "SchemaDriftError",
    "SecretExposureError",
    "SessionHaltedError",
    "ShieldError",
    "ShieldErrorAction",
    "ShieldErrorReason",
    "TokenPassthroughError",
    "UpstreamTimeoutError",
]
