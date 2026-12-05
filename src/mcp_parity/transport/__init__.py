"""Transport layer exports (stdio wrapper, Streamable HTTP proxy, SSE assembler, shared helpers)."""

from __future__ import annotations

from mcp_parity.transport.base import (
    BatchItemContext,
    InboundInspectResult,
    InterceptContext,
    KillSwitchProtocol,
    ProxyInterceptorProtocol,
    TransportDirection,
    build_verdict_shield_error,
    contains_canary_token,
    emit_audit_event,
    evaluate_json_payload_async,
    evaluate_text_async,
    extract_id_best_effort,
    has_configured_canaries,
    inspect_inbound_rpc_bytes,
    inspect_inbound_rpc_payload,
    safe_console_print,
    safe_render_schema_drift_diff,
    safe_render_verdict_alert,
    sanitize_console_text,
    shield_error_for_code,
    verify_schema_catalog_response,
)
from mcp_parity.transport.http_proxy import ShieldASGIAdapter, StreamableHttpProxy
from mcp_parity.transport.sse_parser import SseEvent, SseFrameAssembler
from mcp_parity.transport.stdio_wrapper import StdioShieldWrapper, build_sanitized_env

__all__ = [
    "BatchItemContext",
    "InboundInspectResult",
    "InterceptContext",
    "KillSwitchProtocol",
    "ProxyInterceptorProtocol",
    "ShieldASGIAdapter",
    "SseEvent",
    "SseFrameAssembler",
    "StdioShieldWrapper",
    "StreamableHttpProxy",
    "TransportDirection",
    "build_sanitized_env",
    "build_verdict_shield_error",
    "contains_canary_token",
    "emit_audit_event",
    "evaluate_json_payload_async",
    "evaluate_text_async",
    "extract_id_best_effort",
    "has_configured_canaries",
    "inspect_inbound_rpc_bytes",
    "inspect_inbound_rpc_payload",
    "safe_console_print",
    "safe_render_schema_drift_diff",
    "safe_render_verdict_alert",
    "sanitize_console_text",
    "shield_error_for_code",
    "verify_schema_catalog_response",
]
