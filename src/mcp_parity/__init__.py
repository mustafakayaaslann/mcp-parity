"""mcp-parity: Defensive Runtime Proxy, Cryptographic Schema Pinning & Sanitizer for MCP 2026-07-28."""

from __future__ import annotations

from mcp_parity.config import (
    AuthGuardConfig,
    PinMode,
    SanitizerConfig,
    SchemaLockConfig,
    ShieldConfig,
)
from mcp_parity.errors import (
    CimdSsrfError,
    HeaderMismatchError,
    JsonRpcErrorCode,
    PolicyViolationError,
    PromptInjectionError,
    SchemaDriftError,
    ShieldError,
    TokenPassthroughError,
    UpstreamTimeoutError,
)

__version__ = "0.1.2"

__all__ = [
    "__version__",
    "AuthGuardConfig",
    "CimdSsrfError",
    "HeaderMismatchError",
    "JsonRpcErrorCode",
    "PinMode",
    "PolicyViolationError",
    "PromptInjectionError",
    "SanitizerConfig",
    "SchemaDriftError",
    "SchemaLockConfig",
    "ShieldConfig",
    "ShieldError",
    "TokenPassthroughError",
    "UpstreamTimeoutError",
]
