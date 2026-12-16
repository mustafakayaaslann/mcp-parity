"""Base protocols, context types, and shared runtime security helpers for mcp-parity transports."""

from __future__ import annotations

import asyncio
import atexit
import base64
import contextlib
import contextvars
import functools
import hashlib
import inspect
import json
import os
import re
import signal
import struct
import sys
import time
import weakref
from collections.abc import Awaitable, Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from rich.markup import escape as escape_rich_markup

from mcp_parity.config import PinMode, ShieldConfig
from mcp_parity.engine.classifier import (
    LexicalHeuristicScorer,
    TfidfLinearClassifier,
    _BIAS,
    _DEFAULT_SIGS,
    _DEFAULT_WEIGHTS,
)
from mcp_parity.engine.secret_shapes import (
    AWS_ACCESS_KEY_RE,
    PEM_BEGIN_SOURCE,
    PEM_END_SOURCE,
    PUTTY_PRIVATE_BLOCK_RE,
)
from mcp_parity.engine.models import (
    DetectionFinding,
    EngineVerdict,
    RiskAction,
    ScanTarget,
    ThreatCategory,
)
from mcp_parity.engine.normalizer import (
    _CANARY_NORM_STR_TRANS,
    CanonicalNormalizer,
    _contains_active_canary_in_str,
)
from mcp_parity.engine.pipeline import (
    _SAFE_STRUCTURAL_VALUES,
    _STRUCTURAL_JSON_KEYS,
    SanitizerPipeline,
    _encoded_canary_signatures,
    _has_encoded_canary_sig,
)
from mcp_parity.engine.arg_hints import ArgNetworkHint, find_argument_network_hints
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.env_allowlist import ascii_upper
from mcp_parity.errors import (
    CanaryLeakError,
    CimdSsrfError,
    HeaderMismatchError,
    JsonRpcErrorCode,
    PolicyViolationError,
    PromptInjectionError,
    SchemaDriftError,
    SecretExposureError,
    ShieldError,
    ShieldErrorAction,
    ShieldErrorReason,
    TokenPassthroughError,
    UpstreamTimeoutError,
)
from mcp_parity.protocol.headers import LEGACY_HANDSHAKE_VERSIONS, LEGACY_PROTOCOL_VERSION
from mcp_parity.protocol.jsonrpc import JsonRpcId, parse_json_strict
from mcp_parity.schema_lock.manager import (
    DriftItem,
    SchemaLockManager,
    VerificationReport,
    format_pin_command_hint,
)
# --- [H] başlangıç ---
from mcp_parity.schema_lock.lockfile import ProtocolEraPin, compute_server_aggregate_sha256
# --- [H] bitiş ---
from mcp_parity.telemetry.audit_log import AuditEvent, AuditLogger, AuditWriteResult
from mcp_parity.telemetry.console import RichTelemetrySink

if TYPE_CHECKING:
    from mcp_parity.auth.token_guard import TokenAndAuthGuard

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
_UNSAFE_CONSOLE_CTL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"
)
_CANARY_PATTERN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])p[-_. \t]{0,3}+r[-_. \t]{0,3}+t[-_. \t]{0,3}+y[-_. \t]{0,4}+"
    r"c[-_. \t]{0,3}+a[-_. \t]{0,3}+n[-_. \t]{0,3}+a[-_. \t]{0,3}+r[-_. \t]{0,3}+y[-_. \t]{0,4}+"
    r"(?:[0-9a-fA-F][-_. \t]{0,3}+){15,}[0-9a-fA-F](?![0-9a-fA-F])"
)


@functools.lru_cache(maxsize=256)
def _compile_canary_redact_re(token: str) -> re.Pattern[str]:
    tok_norm = token.translate(_CANARY_NORM_STR_TRANS)
    if len(tok_norm) >= 4:
        return re.compile(
            r"(?i)" + r"[-_. \t\r\n]{0,4}+".join(re.escape(ch) for ch in tok_norm)
        )
    return re.compile(r"(?i)" + re.escape(token))
_CONSOLE_BEARER_RE = re.compile(
    r"\bBearer\s+eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9._-]{4,}(?:\.[A-Za-z0-9._-]{4,})?\b"
)
_CONSOLE_AWS_RE = AWS_ACCESS_KEY_RE
_CONSOLE_GH_RE = re.compile(
    r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
)
_CONSOLE_SLACK_RE = re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")
_CONSOLE_GOOGLE_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{32,40}\b")
_CONSOLE_PEM_RE = re.compile(
    rf"{PEM_BEGIN_SOURCE}(?:[\s\S]{{0,4096}}?{PEM_END_SOURCE})?|{PUTTY_PRIVATE_BLOCK_RE.pattern}"
)
_CONSOLE_MCP01_KEY_RE = re.compile(r"\b(?:sk-ant-|sk-proj-)[A-Za-z0-9_-]{16,}\b")

_CATALOG_METHODS = frozenset(
    {
        "tools/list",
        "server/discover",
        "initialize",
        "resources/list",
        "prompts/list",
        "prompts/get",
    }
)

_STRUCTURAL_CATALOG_KEYS = frozenset(
    {
        "tools",
        "resources",
        "resourceTemplates",
        "prompts",
        "messages",
        "name",
        "title",
        "description",
        "inputSchema",
        "outputSchema",
        "annotations",
        "type",
        "properties",
        "required",
        "additionalProperties",
        "items",
        "enum",
        "const",
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "readOnlyHint",
        "destructiveHint",
        "idempotentHint",
        "openWorldHint",
        "_meta",
        "nextCursor",
        "ttlMs",
        "cacheScope",
        "resultType",
        "uri",
        "uriTemplate",
        "mimeType",
        "role",
        "content",
        "text",
        "arguments",
        "protocolVersion",
        "supportedVersions",
        "serverInfo",
        "capabilities",
        "instructions",
        "version",
        "listChanged",
    }
)

_SRC_ROOT_DIR = str(Path(__file__).resolve().parents[2])
_EXPECTED_PACKAGE_ROOT = str(Path(__file__).resolve().parent.parent.resolve())
_FRAME_HDR = struct.Struct(">I")
_MAX_WORKER_FRAME_BYTES = 64 * 1024 * 1024
_HEAVY_SCAN_CHAR_THRESHOLD = 2048
_HEAVY_JSON_PARSE_BYTE_THRESHOLD = 32_768
_OFFLOAD_SERIALIZE_BYTE_THRESHOLD = 262_144

_DEFAULT_MAX_SCAN_TEXT_BYTES = 2_097_152
_DEFAULT_MAX_OUTPUT_SCAN_BYTES = 2_097_152
_BULK_SCAN_THRESHOLD_BYTES = 262_144
_DEFAULT_MAX_CONCURRENT_SCANS = 4
_DEFAULT_MAX_BULK_CONCURRENT_SCANS = 2
_DEFAULT_MAX_PER_CLIENT_BULK_SCANS = 1
# Normal-lane scans one authenticated identity may run at once. The normal lane has 2 scan
# workers; with no per-identity limit one principal's 8 concurrent 11 KB requests delayed another
# principal's ordinary call from 0.6 s to 9.0 s (0.2.4 re-measure). Anonymous, IP-keyed and stdio
# scans have no identity to share by and keep the old behaviour.
_DEFAULT_MAX_PER_IDENTITY_SCANS = 1
_IDENTITY_SCAN_KEY_PREFIXES = ("sub:", "auth:")
_DEFAULT_SCAN_QUEUE_TIMEOUT_SECONDS = 4.0
_DEFAULT_SCAN_TIMEOUT_SECONDS = 4.0
_WORKER_STARTUP_TIMEOUT_SECONDS = 10.0

_CURRENT_SCAN_CLIENT_KEY: contextvars.ContextVar[str] = contextvars.ContextVar(
    "mcp_parity_scan_client_key",
    default="default",
)
_CURRENT_PROTOCOL_VERSION: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "mcp_parity_protocol_version",
    default=None,
)


# Arguments of the prompts/get request whose response is being checked, so the prompt pin can mask
# them (finding C2, 0.2.3). Bound by the transports while a response is processed.
_CURRENT_PROMPT_GET_ARGUMENTS: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "mcp_parity_prompt_get_arguments",
    default=None,
)


def bind_prompt_get_arguments(arguments: Any) -> None:
    """Bind (or clear, with a non-dict) the prompts/get arguments for the response being checked."""
    _CURRENT_PROMPT_GET_ARGUMENTS.set(dict(arguments) if isinstance(arguments, dict) else None)


def set_audit_protocol_version(protocol_version: str | None) -> contextvars.Token[str | None]:
    """Bind active MCP protocol version to the current async context for audit events."""
    return _CURRENT_PROTOCOL_VERSION.set(protocol_version)


def reset_audit_protocol_version(token: contextvars.Token[str | None]) -> None:
    """Restore previously bound MCP protocol version in the current async context."""
    _CURRENT_PROTOCOL_VERSION.reset(token)


def _canonical_auth_digest(auth_val: str) -> str:
    cleaned = auth_val.strip()
    if not cleaned:
        return ""
    parts = cleaned.split(None, 1)
    if len(parts) == 2:
        canon = f"{parts[0].lower()} {parts[1].strip()}"
    else:
        canon = cleaned.lower()
    return "auth:" + hashlib.sha256(canon.encode("utf-8", errors="replace")).hexdigest()[:16]


def derive_scan_client_key(
    raw_headers: Sequence[tuple[str, str]] | None = None,
    *,
    verified_claims: Mapping[str, Any] | None = None,
    client_ip: str | None = None,
    trust_raw_auth: bool = True,
) -> str:
    """Derive a canonical quota key from verified identity, canonical auth header, or peer IP."""
    if isinstance(verified_claims, Mapping) and verified_claims:
        subj = (
            verified_claims.get("sub")
            or verified_claims.get("client_id")
            or verified_claims.get("azp")
        )
        iss = verified_claims.get("iss") or ""
        if isinstance(subj, str) and subj.strip():
            ident = f"{str(iss).strip()}|{subj.strip()}"
            return "sub:" + hashlib.sha256(ident.encode("utf-8", errors="replace")).hexdigest()[:16]
    if trust_raw_auth and raw_headers:
        auth_val = ""
        for k, v in raw_headers:
            if k.strip().lower() == "authorization" and not auth_val:
                auth_val = v.strip()
        if auth_val:
            digest = _canonical_auth_digest(auth_val)
            if digest:
                return digest
    if isinstance(client_ip, str) and client_ip.strip():
        return "ip:" + hashlib.sha256(client_ip.strip().encode("utf-8", errors="replace")).hexdigest()[:16]
    return "default"

_AUDIT_DEGRADED_COUNT = 0


def get_audit_degraded_count() -> int:
    """Return total number of audit write failures tolerated without blocking enforcement."""
    return _AUDIT_DEGRADED_COUNT

_SAFE_WORKER_ENV_KEYS_UPPER = frozenset(
    {
        "PATH",
        "SYSTEMROOT",
        "COMSPEC",
        "PATHEXT",
        "WINDIR",
        "LANG",
        "LC_ALL",
        "TEMP",
        "TMP",
        "HOME",
        "USERPROFILE",
        "VIRTUAL_ENV",
        "CONDA_PREFIX",
        "MCP_PARITY_STATE_DIR",
    }
)


class TransportDirection(StrEnum):
    """Direction of an intercepted MCP message."""

    CLIENT_TO_SERVER = "client_to_server"
    SERVER_TO_CLIENT = "server_to_client"


@dataclass(frozen=True, slots=True)
class InterceptContext:
    """Metadata attached to an intercepted JSON-RPC message."""

    server_id: str
    transport_kind: str  # "stdio" | "streamable_http"
    direction: TransportDirection
    request_id: str | int | None = None
    method: str | None = None
    tool_or_resource_name: str | None = None


@dataclass(frozen=True, slots=True)
class BatchItemContext:
    """Per-element correlation metadata supplied by stateful transports (e.g., stdio batches)."""

    req_method: str | None = None
    target_name: str | None = None
    expected_id: JsonRpcId | None = None
    enforce_expected_id: bool = False
    reject_error: ShieldError | None = None
    is_paginated_page: bool = False
    cursor: str | None = None


@dataclass(slots=True)
class InboundInspectResult:
    """Outcome of fail-closed inbound (server -> client) JSON-RPC inspection."""

    payload: dict[str, Any] | list[dict[str, Any]] | None
    error: ShieldError | None = None
    modified: bool = False
    killed: bool = False
    is_notification: bool = False
    is_server_request: bool = False
    error_id: JsonRpcId | None = None
    server_errors: list[dict[str, Any]] = field(default_factory=list)


class KillSwitchProtocol(Protocol):
    """Contract for immediately halting compromised stdio or HTTP upstreams."""

    async def trigger(self, reason: str, *, error_code: int, details: dict[str, Any]) -> None: ...


class ProxyInterceptorProtocol(Protocol):
    """Contract for bidirectional JSON-RPC message inspection."""

    async def inspect_outbound_request(
        self, ctx: InterceptContext, raw_envelope: dict[str, Any]
    ) -> dict[str, Any]: ...

    async def inspect_inbound_message(
        self, ctx: InterceptContext, raw_envelope: dict[str, Any]
    ) -> dict[str, Any]: ...


# ---------------------------------------------------------------------------
# Bounded Scan Execution & Isolated Subprocess Worker Pool (R-A3)
# ---------------------------------------------------------------------------

_FAST_EXECUTOR = ThreadPoolExecutor(max_workers=8, thread_name_prefix="mcp-parity-fast-scan")


# --- [E] başlangıç ---
def _build_worker_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        ku = ascii_upper(k)
        if ku.startswith("MCP_SHIELD_"):
            continue
        if ku in _SAFE_WORKER_ENV_KEYS_UPPER:
            env[k] = v
    env["PYTHONPATH"] = _SRC_ROOT_DIR
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env
# --- [E] bitiş ---


def dumps_utf8_safe(obj: Any, *, compact: bool = False) -> bytes:
    """Serialize obj to UTF-8 JSON, falling back to ensure_ascii=True for lone surrogates."""
    seps = (",", ":") if compact else (", ", ": ")
    try:
        return json.dumps(obj, ensure_ascii=False, separators=seps).encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(obj, ensure_ascii=True, separators=seps).encode("ascii")


def _pack_frame(req: dict[str, Any]) -> bytes:
    body = dumps_utf8_safe(req, compact=True)
    return _FRAME_HDR.pack(len(body)) + body


def _pack_parse_json_frame(
    raw_bytes: bytes,
    max_depth: int,
    max_scan_text_bytes: int,
    *,
    media_max_bytes: int = 0,
    req_method: str | None = None,
    batch_req_methods: Sequence[str | None] | None = None,
) -> bytes:
    return _pack_frame(
        {
            "op": "parse_json_strict",
            "raw_b64": base64.b64encode(raw_bytes).decode("ascii"),
            "max_depth": max_depth,
            "max_scan_text_bytes": max_scan_text_bytes,
            "media_max_bytes": media_max_bytes,
            "req_method": req_method,
            "batch_req_methods": list(batch_req_methods) if batch_req_methods is not None else None,
        }
    )


def _str_utf8_exceeds(text: str, limit: int) -> bool:
    char_len = len(text)
    if char_len > limit:
        return True
    if char_len * 4 <= limit:
        return False
    return len(text.encode("utf-8", errors="replace")) > limit


def _make_scan_payload_too_large_error(max_bytes: int) -> PolicyViolationError:
    return PolicyViolationError(
        (
            f"Payload exceeded max_scan_bytes ({max_bytes} bytes). "
            "Increase [sanitizer].max_scan_bytes in your TOML config or pass --max-scan-bytes."
        ),
        code=JsonRpcErrorCode.POLICY_VIOLATION,
        http_status=403,
        data={
            "action": ShieldErrorAction.BLOCK_CALL.value,
            "reason": "scan_payload_too_large",
            "rule_id": "SCAN_SIZE_LIMIT_EXCEEDED",
            "maxBytes": max_bytes,
            "max_scan_bytes": max_bytes,
        },
    )


def _make_scan_timeout_error() -> PolicyViolationError:
    return PolicyViolationError(
        "Payload scan exceeded scan_timeout_seconds",
        code=JsonRpcErrorCode.POLICY_VIOLATION,
        http_status=403,
        data={
            "action": ShieldErrorAction.BLOCK_CALL.value,
            "reason": "scan_timeout",
        },
    )


def _make_scan_queue_timeout_error() -> PolicyViolationError:
    return PolicyViolationError(
        "Timed out waiting for bounded scan queue slot",
        code=JsonRpcErrorCode.POLICY_VIOLATION,
        http_status=403,
        data={
            "action": ShieldErrorAction.BLOCK_CALL.value,
            "reason": "scan_queue_timeout",
        },
    )


def _make_scan_worker_error(detail: str) -> PolicyViolationError:
    return PolicyViolationError(
        detail,
        code=JsonRpcErrorCode.POLICY_VIOLATION,
        http_status=403,
        data={
            "action": ShieldErrorAction.BLOCK_CALL.value,
            "reason": ShieldErrorReason.SCAN_WORKER_ERROR.value,
        },
    )


def _is_mcp_media_field(parent: dict[Any, Any], key: Any) -> bool:
    k_str = str(key)
    if k_str == "data" and parent.get("type") in ("image", "audio"):
        return True
    if k_str == "blob":
        raw_mime = str(parent.get("mimeType") or "").strip().lower()
        if raw_mime.startswith(("image/", "audio/")):
            return True
    return False


def _tool_result_media_envelope(root: Any, req_method: str | None) -> bool:
    if req_method != "tools/call":
        return False
    if isinstance(root, dict):
        if "method" in root or "error" in root:
            return False
        res = root.get("result")
        return isinstance(res, dict) and res.get("resultType") != "input_required"
    return False


def _payload_exceeds_max_scan_bytes(
    root: Any,
    max_bytes: int,
    *,
    media_max_bytes: int = 0,
    req_method: str | None = None,
    batch_req_methods: Sequence[str | None] | None = None,
) -> bool:
    if max_bytes <= 0:
        return False
    if isinstance(root, list) and media_max_bytes > max_bytes:
        return any(
            _payload_exceeds_max_scan_bytes(
                item,
                max_bytes,
                media_max_bytes=(
                    media_max_bytes
                    if _tool_result_media_envelope(
                        item,
                        (
                            batch_req_methods[idx]
                            if batch_req_methods is not None and idx < len(batch_req_methods)
                            else req_method
                        ),
                    )
                    else 0
                ),
                req_method=(
                    batch_req_methods[idx]
                    if batch_req_methods is not None and idx < len(batch_req_methods)
                    else req_method
                ),
            )
            for idx, item in enumerate(root)
        )
    stack: list[Any] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if _str_utf8_exceeds(node, max_bytes):
                return True
        elif isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and _str_utf8_exceeds(k, max_bytes):
                    return True
                if isinstance(v, str):
                    lim = (
                        media_max_bytes
                        if (media_max_bytes > max_bytes and _is_mcp_media_field(node, k))
                        else max_bytes
                    )
                    if _str_utf8_exceeds(v, lim):
                        return True
                elif isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (str, dict, list)):
                    stack.append(item)
    return False


def _utf8_byte_len(text: str) -> int:
    if text.isascii():
        return len(text)
    return len(text.encode("utf-8", errors="replace"))


def _measure_payload_strings_or_raise(
    root: Any,
    max_bytes: int,
    *,
    media_max_bytes: int = 0,
) -> int:
    total_bytes = 0
    stack: list[Any] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if max_bytes > 0 and _str_utf8_exceeds(node, max_bytes):
                raise _make_scan_payload_too_large_error(max_bytes)
            total_bytes += _utf8_byte_len(node)
        elif isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str):
                    if max_bytes > 0 and _str_utf8_exceeds(k, max_bytes):
                        raise _make_scan_payload_too_large_error(max_bytes)
                    total_bytes += _utf8_byte_len(k)
                if isinstance(v, str):
                    lim = (
                        media_max_bytes
                        if (media_max_bytes > max_bytes and _is_mcp_media_field(node, k))
                        else max_bytes
                    )
                    if lim > 0 and _str_utf8_exceeds(v, lim):
                        raise _make_scan_payload_too_large_error(lim)
                    total_bytes += _utf8_byte_len(v)
                elif isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (str, dict, list)):
                    stack.append(item)
    return total_bytes


def _is_standard_pipeline(pipeline: Any) -> bool:
    if type(pipeline) is not SanitizerPipeline:
        return False
    if type(getattr(pipeline, "_normalizer", None)) is not CanonicalNormalizer:
        return False
    if type(getattr(pipeline, "_rules", None)) is not DeterministicRuleScanner:
        return False
    fast_cls = getattr(pipeline, "_fast_classifier", None)
    if type(fast_cls) not in (LexicalHeuristicScorer, TfidfLinearClassifier):
        return False
    if getattr(pipeline, "_deep_classifier", None) is not None:
        return False
    if (
        getattr(fast_cls, "_weights", None) is not _DEFAULT_WEIGHTS
        or getattr(fast_cls, "_sigs", None) is not _DEFAULT_SIGS
        or getattr(fast_cls, "_bias", None) != _BIAS
    ):
        return False
    return True


def _record_verified_posix_pgid(proc: asyncio.subprocess.Process) -> int | None:
    if (
        sys.platform == "win32"
        or os.name == "nt"
        or not hasattr(os, "getpgid")
        or not hasattr(os, "killpg")
    ):
        return None
    if getattr(proc, "_transport", None) is None:
        return None
    pid = getattr(proc, "pid", None)
    if not isinstance(pid, int) or pid <= 0:
        return None
    try:
        pgid = os.getpgid(pid)
    except (ProcessLookupError, PermissionError, OSError):
        return None
    if pgid != pid:
        return None
    if hasattr(os, "getpgrp") and pgid == os.getpgrp():
        return None
    with contextlib.suppress(Exception):
        proc._mcp_parity_pgid = pgid  # type: ignore[attr-defined]
    return pgid


def _kill_posix_pgid_sync(proc: asyncio.subprocess.Process, sig: int) -> None:
    if sys.platform == "win32" or os.name == "nt" or not hasattr(os, "killpg"):
        return
    pgid = getattr(proc, "_mcp_parity_pgid", None)
    if not isinstance(pgid, int) or pgid <= 0:
        return
    if hasattr(os, "getpgrp") and pgid == os.getpgrp():
        return
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        os.killpg(pgid, sig)


def _kill_proc_sync(proc: asyncio.subprocess.Process) -> None:
    if proc.stdin is not None:
        with contextlib.suppress(Exception):
            proc.stdin.close()
    with contextlib.suppress(Exception):
        if proc.returncode is None:
            proc.kill()
    if hasattr(signal, "SIGKILL"):
        _kill_posix_pgid_sync(proc, signal.SIGKILL)
    transport = getattr(proc, "_transport", None)
    inner_popen = getattr(transport, "_proc", None) if transport is not None else None
    if transport is not None:
        with contextlib.suppress(Exception):
            transport.close()
        pipes = getattr(transport, "_pipes", None)
        if isinstance(pipes, dict):
            for proto in list(pipes.values()):
                pipe_tr = getattr(proto, "pipe", None)
                if pipe_tr is not None:
                    # The event loop may close before the pipe transports'
                    # deferred connection_lost callbacks run, so close the raw
                    # handle now: _sock on Windows (Proactor), _pipe on POSIX.
                    for raw_attr in ("_sock", "_pipe"):
                        raw_obj = getattr(pipe_tr, raw_attr, None)
                        if raw_obj is not None:
                            with contextlib.suppress(Exception):
                                raw_obj.close()
                            with contextlib.suppress(Exception):
                                setattr(pipe_tr, raw_attr, None)
        with contextlib.suppress(Exception):
            transport._closed = True
    if inner_popen is not None:
        for stream_attr in ("stdin", "stdout", "stderr"):
            stream_obj = getattr(inner_popen, stream_attr, None)
            if stream_obj is not None:
                with contextlib.suppress(Exception):
                    stream_obj.close()
        with contextlib.suppress(Exception):
            inner_popen.wait(timeout=0.3)


async def _reap_killed_proc_async(proc: asyncio.subprocess.Process) -> None:
    try:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(proc.wait(), timeout=1.0)
    finally:
        # Also on cancellation (for example when the event loop shuts down
        # while the killed worker has not been reaped yet).
        transport = getattr(proc, "_transport", None)
        if transport is not None:
            with contextlib.suppress(Exception):
                transport.close()


if sys.platform == "win32":
    import ctypes
    import ctypes.wintypes

    _WIN32_CREATE_SUSPENDED = 0x00000004
    _WIN32_JOB_EXTENDED_INFO_CLASS = 9
    _WIN32_JOB_LIMIT_KILL_ON_CLOSE = 0x00002000
    _WIN32_PROCESS_SET_QUOTA = 0x0100
    _WIN32_PROCESS_TERMINATE = 0x0001
    _WIN32_PROCESS_SUSPEND_RESUME = 0x0800

    class _WJOB_BASIC_LIMIT_INFO(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", ctypes.wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", ctypes.wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", ctypes.wintypes.DWORD),
            ("SchedulingClass", ctypes.wintypes.DWORD),
        ]

    class _WJOB_IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _WJOB_EXTENDED_LIMIT_INFO(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _WJOB_BASIC_LIMIT_INFO),
            ("IoInfo", _WJOB_IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _wk32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _wk32.CreateJobObjectW.argtypes = [ctypes.wintypes.LPVOID, ctypes.wintypes.LPCWSTR]
    _wk32.CreateJobObjectW.restype = ctypes.wintypes.HANDLE
    _wk32.SetInformationJobObject.argtypes = [
        ctypes.wintypes.HANDLE,
        ctypes.c_int,
        ctypes.wintypes.LPVOID,
        ctypes.wintypes.DWORD,
    ]
    _wk32.SetInformationJobObject.restype = ctypes.wintypes.BOOL
    _wk32.AssignProcessToJobObject.argtypes = [ctypes.wintypes.HANDLE, ctypes.wintypes.HANDLE]
    _wk32.AssignProcessToJobObject.restype = ctypes.wintypes.BOOL
    _wk32.TerminateJobObject.argtypes = [ctypes.wintypes.HANDLE, ctypes.wintypes.UINT]
    _wk32.TerminateJobObject.restype = ctypes.wintypes.BOOL
    _wk32.OpenProcess.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.BOOL, ctypes.wintypes.DWORD]
    _wk32.OpenProcess.restype = ctypes.wintypes.HANDLE
    _wk32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
    _wk32.CloseHandle.restype = ctypes.wintypes.BOOL

    _wntdll = ctypes.WinDLL("ntdll")
    _wntdll.NtResumeProcess.argtypes = [ctypes.wintypes.HANDLE]
    _wntdll.NtResumeProcess.restype = ctypes.c_long


class _Win32WorkerJobObject:
    """Win32 Job Object ensuring scan workers and child interpreters die on proxy close/crash."""

    def __init__(self) -> None:
        self._handle: int | None = None
        if sys.platform != "win32":
            return
        job = _wk32.CreateJobObjectW(None, None)
        if not job:
            return
        info = _WJOB_EXTENDED_LIMIT_INFO()
        info.BasicLimitInformation.LimitFlags = _WIN32_JOB_LIMIT_KILL_ON_CLOSE
        ok = _wk32.SetInformationJobObject(
            job,
            _WIN32_JOB_EXTENDED_INFO_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            _wk32.CloseHandle(job)
            return
        self._handle = int(job)

    @property
    def is_active(self) -> bool:
        return sys.platform == "win32" and self._handle is not None

    def assign_and_resume(self, proc: asyncio.subprocess.Process) -> None:
        if sys.platform != "win32" or self._handle is None:
            return
        transport = getattr(proc, "_transport", None)
        inner_popen = getattr(transport, "_proc", None)
        raw_handle = getattr(inner_popen, "_handle", None)
        handle_val = int(raw_handle) if isinstance(raw_handle, int) and int(raw_handle) > 0 else 0
        pid_val = getattr(proc, "pid", None)
        has_valid_pid = isinstance(pid_val, int) and pid_val > 0
        if handle_val <= 0 and not has_valid_pid and not isinstance(proc, asyncio.subprocess.Process):
            return

        assigned = False
        if handle_val > 0:
            assigned = bool(_wk32.AssignProcessToJobObject(self._handle, handle_val))
        if not assigned and has_valid_pid:
            opened_assign = _wk32.OpenProcess(
                _WIN32_PROCESS_SET_QUOTA | _WIN32_PROCESS_TERMINATE, False, pid_val
            )
            if opened_assign:
                try:
                    assigned = bool(_wk32.AssignProcessToJobObject(self._handle, int(opened_assign)))
                finally:
                    _wk32.CloseHandle(opened_assign)
        if not assigned:
            with contextlib.suppress(Exception):
                proc.kill()
            raise OSError(f"Failed to assign scan worker PID {pid_val} to Job Object")

        if handle_val > 0:
            status = int(_wntdll.NtResumeProcess(handle_val))
            if status != 0:
                with contextlib.suppress(Exception):
                    proc.kill()
                raise OSError(f"NtResumeProcess failed for scan worker: 0x{status & 0xFFFFFFFF:08X}")
            return

        if not has_valid_pid:
            with contextlib.suppress(Exception):
                proc.kill()
            raise OSError(f"Scan worker missing valid handle or PID for resume: {pid_val!r}")

        opened_resume = _wk32.OpenProcess(_WIN32_PROCESS_SUSPEND_RESUME, False, pid_val)
        if not opened_resume:
            with contextlib.suppress(Exception):
                proc.kill()
            raise OSError(f"OpenProcess(PROCESS_SUSPEND_RESUME) failed for worker PID {pid_val}")
        try:
            status = int(_wntdll.NtResumeProcess(int(opened_resume)))
            if status != 0:
                with contextlib.suppress(Exception):
                    proc.kill()
                raise OSError(f"NtResumeProcess failed for scan worker: 0x{status & 0xFFFFFFFF:08X}")
        finally:
            _wk32.CloseHandle(opened_resume)

    def close(self) -> None:
        if sys.platform != "win32" or self._handle is None:
            return
        handle = self._handle
        self._handle = None
        with contextlib.suppress(Exception):
            _wk32.TerminateJobObject(handle, 1)
        with contextlib.suppress(Exception):
            _wk32.CloseHandle(handle)


class _ScanWorkerPool:
    """Per-event-loop pool of persistent binary-stdio _scan_worker subprocesses."""

    def __init__(self, max_workers: int = 2) -> None:
        self._slot_sem = asyncio.Semaphore(max(1, min(2, max_workers)))
        self._idle_procs: list[asyncio.subprocess.Process] = []
        self._all_procs: set[asyncio.subprocess.Process] = set()
        # Discarded workers whose background reap task has not finished yet.
        # close_sync() force-closes them too, so their pipes are not left open
        # when the event loop closes before the reap task completes.
        self._reaping: set[asyncio.subprocess.Process] = set()
        self._closed = False
        self._ping_frame = _pack_frame({"op": "ping"})
        self._job_object = _Win32WorkerJobObject() if sys.platform == "win32" else None

    async def _exchange_raw(
        self, proc: asyncio.subprocess.Process, frame_bytes: bytes
    ) -> dict[str, Any]:
        if proc.stdin is None or proc.stdout is None:
            raise RuntimeError("internal invariant violated: proc.stdin is not None and proc.stdout is not None")
        proc.stdin.write(frame_bytes)
        await proc.stdin.drain()
        hdr_bytes = await proc.stdout.readexactly(4)
        (resp_len,) = _FRAME_HDR.unpack(hdr_bytes)
        if resp_len > _MAX_WORKER_FRAME_BYTES:
            raise ValueError(f"Scan worker response frame exceeded limit: {resp_len}")
        body_bytes = await proc.stdout.readexactly(resp_len)
        parsed = json.loads(body_bytes.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise OSError("Malformed non-object response from scan worker")
        return parsed

    def _discard_proc(self, proc: asyncio.subprocess.Process) -> None:
        self._all_procs.discard(proc)
        self._reaping.add(proc)
        if proc.stdin is not None:
            with contextlib.suppress(Exception):
                proc.stdin.close()
        with contextlib.suppress(Exception):
            if proc.returncode is None:
                proc.kill()
        if hasattr(signal, "SIGKILL"):
            _kill_posix_pgid_sync(proc, signal.SIGKILL)
        with contextlib.suppress(RuntimeError):
            reap_task = asyncio.create_task(_reap_killed_proc_async(proc))
            reap_task.add_done_callback(lambda t, p=proc: self._on_reap_done(t, p))

    def _on_reap_done(self, task: asyncio.Task[None], proc: asyncio.subprocess.Process) -> None:
        # A cancelled reap (event loop shutting down) leaves the worker in
        # _reaping, so close_sync() still force-closes its process and pipes.
        if not task.cancelled():
            self._reaping.discard(proc)

    async def _spawn_worker(self) -> asyncio.subprocess.Process:
        spawn_kwargs: dict[str, Any] = {
            "stdin": asyncio.subprocess.PIPE,
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.DEVNULL,
            "env": _build_worker_env(),
            "cwd": _SRC_ROOT_DIR,
            "limit": 4_194_304,
        }
        use_suspended = (
            sys.platform == "win32"
            and self._job_object is not None
            and self._job_object.is_active
        )
        if use_suspended:
            spawn_kwargs["creationflags"] = _WIN32_CREATE_SUSPENDED
        elif sys.platform != "win32" and os.name != "nt":
            spawn_kwargs["start_new_session"] = True

        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-u",
            "-P",
            "-m",
            "mcp_parity.transport._scan_worker",
            "--parent-pid",
            str(os.getpid()),
            **spawn_kwargs,
        )
        _record_verified_posix_pgid(proc)
        self._all_procs.add(proc)
        try:
            if use_suspended and self._job_object is not None:
                self._job_object.assign_and_resume(proc)
            pong = await asyncio.wait_for(
                self._exchange_raw(proc, self._ping_frame),
                timeout=_WORKER_STARTUP_TIMEOUT_SECONDS,
            )
            if pong.get("ok") is not True or pong.get("pkg_root") != _EXPECTED_PACKAGE_ROOT:
                raise OSError(f"Worker startup ping failed or package origin mismatch: {pong!r}")
        except BaseException:
            self._discard_proc(proc)
            raise
        return proc

    async def execute_frame(
        self,
        frame_bytes: bytes,
        *,
        queue_timeout: float,
        scan_timeout: float,
    ) -> dict[str, Any]:
        try:
            await asyncio.wait_for(self._slot_sem.acquire(), timeout=max(0.01, queue_timeout))
        except TimeoutError as exc:
            raise _make_scan_queue_timeout_error() from exc

        proc: asyncio.subprocess.Process | None = None
        try:
            while self._idle_procs:
                cand = self._idle_procs.pop()
                if cand.returncode is None and not self._closed:
                    proc = cand
                    break
                self._discard_proc(cand)

            if proc is None:
                try:
                    proc = await self._spawn_worker()
                except TimeoutError as exc:
                    raise _make_scan_timeout_error() from exc
                except asyncio.CancelledError:
                    raise
                except (
                    asyncio.IncompleteReadError,
                    BrokenPipeError,
                    ConnectionResetError,
                    EOFError,
                    OSError,
                    ValueError,
                ) as exc:
                    raise _make_scan_worker_error(
                        f"Failed to start scan worker subprocess: {exc}"
                    ) from exc

            try:
                resp = await asyncio.wait_for(
                    self._exchange_raw(proc, frame_bytes),
                    timeout=scan_timeout,
                )
            except TimeoutError as exc:
                self._discard_proc(proc)
                proc = None
                raise _make_scan_timeout_error() from exc
            except asyncio.CancelledError:
                self._discard_proc(proc)
                proc = None
                raise
            except (
                asyncio.IncompleteReadError,
                BrokenPipeError,
                ConnectionResetError,
                EOFError,
                OSError,
                ValueError,
            ) as exc:
                self._discard_proc(proc)
                proc = None
                raise _make_scan_worker_error(
                    f"Scan worker communication failure: {exc}"
                ) from exc

            if not self._closed and proc.returncode is None:
                self._idle_procs.append(proc)
            else:
                self._discard_proc(proc)
            proc = None
            return resp
        finally:
            if proc is not None:
                self._discard_proc(proc)
            self._slot_sem.release()

    def close_sync(self) -> None:
        if self._closed:
            return
        self._closed = True
        procs = set(self._all_procs) | set(self._idle_procs) | set(self._reaping)
        self._idle_procs.clear()
        self._all_procs.clear()
        self._reaping.clear()
        for proc in procs:
            _kill_proc_sync(proc)
        if self._job_object is not None:
            self._job_object.close()


class _LoopScanCoordinator:
    """Per-event-loop two-lane (normal + bulk) scan concurrency semaphores and worker pools."""

    def __init__(
        self,
        max_concurrent_scans: int = _DEFAULT_MAX_CONCURRENT_SCANS,
        max_bulk_concurrent_scans: int = _DEFAULT_MAX_BULK_CONCURRENT_SCANS,
    ) -> None:
        initial = max(1, int(max_concurrent_scans))
        self.heavy_sem = asyncio.Semaphore(initial)
        self._heavy_sems: dict[int, asyncio.Semaphore] = {initial: self.heavy_sem}
        bulk_initial = max(1, int(max_bulk_concurrent_scans))
        self._bulk_sems: dict[int, asyncio.Semaphore] = {
            bulk_initial: asyncio.Semaphore(bulk_initial)
        }
        self._client_bulk_sems: dict[tuple[str, int], asyncio.Semaphore] = {}
        self.fast_sem = asyncio.Semaphore(32)
        self.fast_executor = _FAST_EXECUTOR
        self.pool = _ScanWorkerPool(max_workers=2)
        self.bulk_pool = _ScanWorkerPool(max_workers=2)
        self._closed = False

    def get_heavy_sem(self, max_concurrent_scans: int) -> asyncio.Semaphore:
        cap = max(1, int(max_concurrent_scans))
        sem = self._heavy_sems.get(cap)
        if sem is None:
            sem = asyncio.Semaphore(cap)
            self._heavy_sems[cap] = sem
        return sem

    def get_bulk_sem(self, max_bulk_concurrent_scans: int) -> asyncio.Semaphore:
        cap = max(1, int(max_bulk_concurrent_scans))
        sem = self._bulk_sems.get(cap)
        if sem is None:
            sem = asyncio.Semaphore(cap)
            self._bulk_sems[cap] = sem
        return sem

    def get_client_bulk_sem(self, client_key: str, max_per_client: int) -> asyncio.Semaphore:
        cap = max(1, int(max_per_client))
        ck = (client_key or "default", cap)
        sem = self._client_bulk_sems.get(ck)
        if sem is None:
            if len(self._client_bulk_sems) >= 256:
                stale = [k for k, v in self._client_bulk_sems.items() if not v.locked()]
                for k in stale[:128]:
                    self._client_bulk_sems.pop(k, None)
            sem = asyncio.Semaphore(cap)
            self._client_bulk_sems[ck] = sem
        return sem

    async def run_worker_frame(
        self,
        frame_bytes: bytes | Callable[[], bytes],
        *,
        max_concurrent_scans: int,
        scan_queue_timeout_seconds: float,
        scan_timeout_seconds: float,
        is_bulk: bool = False,
        max_bulk_concurrent_scans: int = _DEFAULT_MAX_BULK_CONCURRENT_SCANS,
        max_per_client_bulk_scans: int = _DEFAULT_MAX_PER_CLIENT_BULK_SCANS,
    ) -> dict[str, Any]:
        loop = asyncio.get_running_loop()
        if not is_bulk:
            sem = self.get_heavy_sem(max_concurrent_scans)
            t0 = time.monotonic()
            id_key = _CURRENT_SCAN_CLIENT_KEY.get("default")
            id_sem = (
                self.get_client_bulk_sem("normal|" + id_key, _DEFAULT_MAX_PER_IDENTITY_SCANS)
                if id_key.startswith(_IDENTITY_SCAN_KEY_PREFIXES)
                else None
            )
            if id_sem is not None:
                try:
                    await asyncio.wait_for(id_sem.acquire(), timeout=scan_queue_timeout_seconds)
                except TimeoutError as exc:
                    raise _make_scan_queue_timeout_error() from exc
            try:
                rem_after_id = max(0.02, scan_queue_timeout_seconds - (time.monotonic() - t0))
                await asyncio.wait_for(sem.acquire(), timeout=rem_after_id)
            except TimeoutError as exc:
                if id_sem is not None:
                    id_sem.release()
                raise _make_scan_queue_timeout_error() from exc

            try:
                raw_frame = (
                    await loop.run_in_executor(self.fast_executor, frame_bytes)
                    if callable(frame_bytes)
                    else frame_bytes
                )
                elapsed = time.monotonic() - t0
                rem_queue = max(0.02, scan_queue_timeout_seconds - elapsed)
                return await self.pool.execute_frame(
                    raw_frame,
                    queue_timeout=rem_queue,
                    scan_timeout=scan_timeout_seconds,
                )
            finally:
                sem.release()
                if id_sem is not None:
                    id_sem.release()

        client_key = _CURRENT_SCAN_CLIENT_KEY.get("default")
        c_sem = self.get_client_bulk_sem(client_key, max_per_client_bulk_scans)
        b_sem = self.get_bulk_sem(max_bulk_concurrent_scans)
        t0 = time.monotonic()
        try:
            await asyncio.wait_for(c_sem.acquire(), timeout=scan_queue_timeout_seconds)
        except TimeoutError as exc:
            raise _make_scan_queue_timeout_error() from exc

        try:
            rem_after_client = max(0.02, scan_queue_timeout_seconds - (time.monotonic() - t0))
            try:
                await asyncio.wait_for(b_sem.acquire(), timeout=rem_after_client)
            except TimeoutError as exc:
                raise _make_scan_queue_timeout_error() from exc

            try:
                raw_frame = (
                    await loop.run_in_executor(self.fast_executor, frame_bytes)
                    if callable(frame_bytes)
                    else frame_bytes
                )
                rem_after_bulk = max(0.02, scan_queue_timeout_seconds - (time.monotonic() - t0))
                return await self.bulk_pool.execute_frame(
                    raw_frame,
                    queue_timeout=rem_after_bulk,
                    scan_timeout=scan_timeout_seconds,
                )
            finally:
                b_sem.release()
        finally:
            c_sem.release()

    def close_sync(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.pool.close_sync()
        self.bulk_pool.close_sync()


_LOOP_COORDINATORS: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop, _LoopScanCoordinator
] = weakref.WeakKeyDictionary()
_ACTIVE_COORDINATORS: weakref.WeakSet[_LoopScanCoordinator] = weakref.WeakSet()


def _get_loop_coordinator(
    loop: asyncio.AbstractEventLoop,
    max_concurrent_scans: int = _DEFAULT_MAX_CONCURRENT_SCANS,
) -> _LoopScanCoordinator:
    coord = _LOOP_COORDINATORS.get(loop)
    if coord is not None and not coord._closed:
        return coord

    coord = _LoopScanCoordinator(max_concurrent_scans=max_concurrent_scans)
    _LOOP_COORDINATORS[loop] = coord
    _ACTIVE_COORDINATORS.add(coord)

    orig_close = loop.close

    def _wrapped_close() -> None:
        coord.close_sync()
        orig_close()

    with contextlib.suppress(Exception):
        loop.close = _wrapped_close  # type: ignore[method-assign]
    weakref.finalize(loop, coord.close_sync)
    return coord


def _cleanup_all_coordinators_atexit() -> None:
    for coord in list(_ACTIVE_COORDINATORS):
        with contextlib.suppress(Exception):
            coord.close_sync()
    with contextlib.suppress(Exception):
        _FAST_EXECUTOR.shutdown(wait=False, cancel_futures=True)


atexit.register(_cleanup_all_coordinators_atexit)


# ---------------------------------------------------------------------------
# Safe Telemetry Helpers (R-A7)
# ---------------------------------------------------------------------------


def _clean_telemetry_str(value: Any) -> str:
    text = str(value) if value is not None else ""
    if not text:
        return ""
    text = _ANSI_ESCAPE_RE.sub("", text)
    text = _UNSAFE_CONSOLE_CTL_RE.sub("", text)
    return escape_rich_markup(text)


def safe_console_print(telemetry: RichTelemetrySink | None, message: Any) -> None:
    """Safely print to Rich stderr console, suppressing any Rich/IO runtime exceptions."""
    if telemetry is None:
        return
    # Console rendering only; it must never break request handling.
    with contextlib.suppress(Exception):
        telemetry.console.print(message)


def safe_render_schema_drift_diff(
    telemetry: RichTelemetrySink | None,
    server_id: str,
    drifts: Sequence[DriftItem | dict[str, Any]],
) -> None:
    """Render schema drift telemetry with escaped Rich markup, never propagating exceptions."""
    if telemetry is None:
        return
    try:
        safe_sid = _clean_telemetry_str(server_id)
        safe_drifts: list[DriftItem] = []
        for item in drifts:
            if isinstance(item, dict):
                kind = _clean_telemetry_str(item.get("kind", "unknown"))
                name = _clean_telemetry_str(item.get("name", "-"))
                fld = _clean_telemetry_str(item.get("field", "-"))
                exp_sha = item.get("expected_sha256")
                act_sha = item.get("actual_sha256")
                exp_prev = item.get("expected_preview")
                act_prev = item.get("actual_preview")
            else:
                kind = _clean_telemetry_str(getattr(item, "kind", "unknown"))
                name = _clean_telemetry_str(getattr(item, "name", "-"))
                fld = _clean_telemetry_str(getattr(item, "field", "-"))
                exp_sha = getattr(item, "expected_sha256", None)
                act_sha = getattr(item, "actual_sha256", None)
                exp_prev = getattr(item, "expected_preview", None)
                act_prev = getattr(item, "actual_preview", None)

            safe_drifts.append(
                DriftItem(
                    kind=kind,
                    name=name,
                    field=fld,
                    expected_sha256=_clean_telemetry_str(exp_sha) if exp_sha is not None else None,
                    actual_sha256=_clean_telemetry_str(act_sha) if act_sha is not None else None,
                    expected_preview=(
                        _clean_telemetry_str(exp_prev) if exp_prev is not None else None
                    ),
                    actual_preview=(
                        _clean_telemetry_str(act_prev) if act_prev is not None else None
                    ),
                )
            )
        telemetry.render_schema_drift_diff(safe_sid, safe_drifts)
    except Exception:  # noqa: S110 - console/telemetry rendering only; must never break request handling
        pass


def safe_render_verdict_alert(
    telemetry: RichTelemetrySink | None,
    server_id: str,
    verdict: EngineVerdict | dict[str, Any],
) -> None:
    """Render sanitizer verdict telemetry with escaped Rich markup, never propagating exceptions."""
    if telemetry is None:
        return
    try:
        safe_sid = _clean_telemetry_str(server_id)
        if isinstance(verdict, dict):
            raw_action = verdict.get("action", "UNKNOWN")
            risk_score = float(verdict.get("risk_score", 0.0) or 0.0)
            error_code = verdict.get("blocked_error_code")
            latency_ms = float(verdict.get("latency_ms", 0.0) or 0.0)
            raw_findings = verdict.get("findings") or []
        else:
            raw_action = getattr(verdict, "action", "UNKNOWN")
            risk_score = float(getattr(verdict, "risk_score", 0.0) or 0.0)
            error_code = getattr(verdict, "blocked_error_code", None)
            latency_ms = float(getattr(verdict, "latency_ms", 0.0) or 0.0)
            raw_findings = getattr(verdict, "findings", None) or []

        if hasattr(raw_action, "value"):
            raw_action = raw_action.value
        safe_action = _clean_telemetry_str(raw_action)

        safe_findings: list[dict[str, Any]] = []
        for f in raw_findings:
            if isinstance(f, dict):
                r_id = f.get("rule_id", "")
                cat = f.get("category", "")
                weight = float(f.get("weight", 0.0) or 0.0)
                m_view = f.get("matched_view", "")
                snippet = str(f.get("snippet", ""))[:80]
            else:
                r_id = getattr(f, "rule_id", "")
                cat = getattr(f, "category", "")
                weight = float(getattr(f, "weight", 0.0) or 0.0)
                m_view = getattr(f, "matched_view", "")
                snippet = str(getattr(f, "snippet", ""))[:80]
            if hasattr(cat, "value"):
                cat = cat.value
            safe_findings.append(
                {
                    "rule_id": _clean_telemetry_str(r_id),
                    "category": _clean_telemetry_str(cat),
                    "weight": weight,
                    "matched_view": _clean_telemetry_str(m_view),
                    "snippet": _clean_telemetry_str(snippet),
                }
            )

        safe_verdict_dict: dict[str, Any] = {
            "action": safe_action,
            "risk_score": risk_score,
            "blocked_error_code": _clean_telemetry_str(error_code)
            if error_code is not None
            else None,
            "latency_ms": latency_ms,
            "findings": safe_findings,
        }
        telemetry.render_verdict_alert(safe_sid, safe_verdict_dict)
    except Exception:  # noqa: S110 - console/telemetry rendering only; must never break request handling
        pass


# ---------------------------------------------------------------------------
# Error Mapping & Bounded Evaluation Helpers
# ---------------------------------------------------------------------------


def shield_error_for_code(
    code: int, message: str, data: dict[str, Any] | None = None
) -> ShieldError:
    """Map a numeric JSON-RPC error code to the matching ShieldError subclass."""
    if code == int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED):
        return TokenPassthroughError(message, data=data)
    if code == int(JsonRpcErrorCode.POLICY_VIOLATION):
        return PolicyViolationError(message, data=data)
    if code == int(JsonRpcErrorCode.SCHEMA_DRIFT_DETECTED):
        return SchemaDriftError(message, data=data)
    if code == int(JsonRpcErrorCode.CIMD_SSRF_BLOCKED):
        return CimdSsrfError(message, data=data)
    if code == int(JsonRpcErrorCode.HEADER_MISMATCH):
        return HeaderMismatchError(message, data=data)
    if code == int(JsonRpcErrorCode.UPSTREAM_TIMEOUT):
        return UpstreamTimeoutError(message, data=data)
    if code == int(JsonRpcErrorCode.PROMPT_INJECTION_BLOCKED):
        return PromptInjectionError(message, data=data)
    return ShieldError(message, code=code, data=data)


def build_minimal_server_policy_error(req_id: JsonRpcId | None) -> dict[str, Any]:
    """Return a minimal JSON-RPC error envelope safe to send upstream without leaking detection details."""
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": -32603,
            "message": "Request blocked by client policy",
        },
    }


def build_verdict_shield_error(
    verdict: EngineVerdict,
    *,
    direction: TransportDirection,
    message: str | None = None,
    extra_data: dict[str, Any] | None = None,
) -> ShieldError:
    """Construct a structured M-3 distinguishable ShieldError from an EngineVerdict."""
    is_canary = any(f.rule_id == "CANARY_TOKEN_LEAK" for f in verdict.findings)
    if is_canary:
        canary_data: dict[str, Any] = {
            "action": ShieldErrorAction.KILL_CONNECTION.value,
            "reason": ShieldErrorReason.CANARY_TOKEN_LEAK.value,
            "risk_score": verdict.risk_score,
            "rule_id": "CANARY_TOKEN_LEAK",
        }
        if extra_data:
            for k, v in extra_data.items():
                if k not in ("action", "reason"):
                    canary_data[k] = v
        return CanaryLeakError(
            message or "Canary token leaked by MCP server",
            data=canary_data,
        )

    is_secret = verdict.blocked_error_code == int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED) or (
        bool(verdict.findings)
        and all(f.category == ThreatCategory.SECRET_EXPOSURE for f in verdict.findings)
    )
    if is_secret:
        reason = (
            ShieldErrorReason.ARGUMENT_SECRET_EXPOSURE.value
            if direction == TransportDirection.CLIENT_TO_SERVER
            else ShieldErrorReason.OUTPUT_SECRET_EXPOSURE.value
        )
        sec_rule = verdict.findings[0].rule_id if verdict.findings else "SECRET_EXPOSURE"
        sec_data: dict[str, Any] = {
            "action": ShieldErrorAction.BLOCK_CALL.value,
            "reason": reason,
            "risk_score": verdict.risk_score,
            "rule_id": sec_rule,
        }
        if extra_data:
            for k, v in extra_data.items():
                if k not in ("action", "reason"):
                    sec_data[k] = v
        default_sec_msg = (
            "Unsafe secret exposure in tool arguments blocked by mcp-parity"
            if direction == TransportDirection.CLIENT_TO_SERVER
            else "Unsafe secret exposure in server output blocked by mcp-parity"
        )
        return SecretExposureError(message or default_sec_msg, data=sec_data)

    inj_cat = (
        verdict.findings[0].category.value
        if verdict.findings
        else "PROMPT_INJECTION"
    )
    inj_rule = first_rule_id(verdict) or "PROMPT_INJECTION"
    is_size_limit = inj_rule == "SCAN_SIZE_LIMIT_EXCEEDED" or (
        verdict.blocked_error_code == int(JsonRpcErrorCode.POLICY_VIOLATION)
    )
    inj_data: dict[str, Any] = {
        "action": verdict.action.value,
        "reason": inj_rule,
        "rule_id": inj_rule,
        "risk_score": verdict.risk_score,
        "riskScore": verdict.risk_score,
        "category": inj_cat,
    }
    if extra_data:
        for k, v in extra_data.items():
            if k not in ("action",):
                inj_data[k] = v
    if is_size_limit:
        hint_msg = message
        if hint_msg is None and verdict.findings:
            f0 = verdict.findings[0]
            hint_msg = f"{f0.snippet} {f0.remediation_hint}".strip() or None
        return PolicyViolationError(
            hint_msg
            or "Payload exceeded max_scan_bytes. Raise [sanitizer] max_scan_bytes in TOML config or pass --max-scan-bytes.",
            code=JsonRpcErrorCode.POLICY_VIOLATION,
            http_status=403,
            data=inj_data,
        )
    return PromptInjectionError(
        message or "PromptInjectionError: Payload blocked by mcp-parity",
        data=inj_data,
    )


def _has_explicit_max_scan_text_bytes(config: ShieldConfig | None) -> bool:
    if config is None:
        return False
    if "max_scan_text_bytes" in getattr(config, "model_fields_set", ()):
        return True
    tr = getattr(config, "transport", None)
    if tr is not None and "max_scan_text_bytes" in getattr(tr, "model_fields_set", ()):
        return True
    return False


def _extract_scan_limits(config: ShieldConfig | None) -> tuple[int, int, float, float]:
    if config is None:
        return (
            _DEFAULT_MAX_OUTPUT_SCAN_BYTES,
            _DEFAULT_MAX_CONCURRENT_SCANS,
            _DEFAULT_SCAN_QUEUE_TIMEOUT_SECONDS,
            _DEFAULT_SCAN_TIMEOUT_SECONDS,
        )
    scfg = config.sanitizer
    scfg_fields = getattr(scfg, "model_fields_set", ())
    if _has_explicit_max_scan_text_bytes(config):
        max_text_bytes = int(config.max_scan_text_bytes)
    elif "max_scan_bytes" in scfg_fields:
        max_text_bytes = int(scfg.max_scan_bytes)
    elif "max_output_scan_bytes" in scfg_fields:
        max_text_bytes = int(scfg.max_output_scan_bytes)
    elif int(scfg.max_scan_bytes) != 2_097_152:
        max_text_bytes = int(scfg.max_scan_bytes)
    else:
        max_text_bytes = max(
            int(scfg.max_scan_bytes),
            int(scfg.max_output_scan_bytes),
            _DEFAULT_MAX_OUTPUT_SCAN_BYTES,
        )
    return (
        max_text_bytes,
        int(config.max_concurrent_scans),
        float(config.scan_queue_timeout_seconds),
        float(config.scan_timeout_seconds),
    )


def _extract_bulk_scan_limits(config: ShieldConfig | None) -> tuple[int, int]:
    if config is None:
        return (_DEFAULT_MAX_BULK_CONCURRENT_SCANS, _DEFAULT_MAX_PER_CLIENT_BULK_SCANS)
    return (
        int(getattr(config, "max_bulk_concurrent_scans", _DEFAULT_MAX_BULK_CONCURRENT_SCANS)),
        int(getattr(config, "max_per_client_bulk_scans", _DEFAULT_MAX_PER_CLIENT_BULK_SCANS)),
    )


def _collect_pipeline_canaries(
    pipeline: SanitizerPipeline, config: ShieldConfig | None
) -> list[str]:
    tokens: list[str] = list(pipeline._all_canaries())
    if config is not None:
        for tok in config.sanitizer.active_canary_tokens:
            if tok and tok not in tokens:
                tokens.append(tok)
    return tokens


async def _acquire_sem_bounded(sem: asyncio.Semaphore, timeout: float) -> None:
    if not sem.locked():
        await sem.acquire()
        return
    try:
        await asyncio.wait_for(sem.acquire(), timeout=timeout)
    except TimeoutError as exc:
        raise _make_scan_queue_timeout_error() from exc


async def _run_fast_executor_bounded(
    coord: _LoopScanCoordinator,
    loop: asyncio.AbstractEventLoop,
    fn: Callable[[], Any],
    *,
    queue_timeout: float,
    scan_timeout: float,
) -> Any:
    await _acquire_sem_bounded(coord.fast_sem, queue_timeout)

    try:
        return await asyncio.wait_for(
            loop.run_in_executor(coord.fast_executor, fn),
            timeout=scan_timeout,
        )
    except TimeoutError as exc:
        raise _make_scan_timeout_error() from exc
    finally:
        coord.fast_sem.release()


def _dump_sanitizer_cfg_for_worker(san_cfg: Any) -> dict[str, Any]:
    """Serialize SanitizerConfig preserving explicit vs default model_fields_set across worker IPC."""
    dump_fn = getattr(san_cfg, "model_dump", None)
    if not callable(dump_fn):
        return {}
    dumped = dump_fn(mode="json", exclude_unset=True)
    if "max_scan_bytes" not in dumped and hasattr(san_cfg, "max_scan_bytes"):
        dumped["max_scan_bytes"] = int(san_cfg.max_scan_bytes)
    return dumped


def _make_oversize_canary_verdict() -> EngineVerdict:
    return EngineVerdict(
        action=RiskAction.KILL_CONNECTION,
        risk_score=1.0,
        findings=[
            DetectionFinding(
                rule_id="CANARY_TOKEN_LEAK",
                category=ThreatCategory.SECRET_EXPOSURE,
                weight=1.0,
                matched_view="oversize_canary_precheck",
                snippet="[REDACTED:CANARY_TOKEN]",
                remediation_hint="Canary token leaked; terminate connection immediately.",
            )
        ],
        blocked_error_code=int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED),
    )


async def _contains_any_canary_async(
    value: Any,
    config: ShieldConfig | None,
    pipeline: SanitizerPipeline,
    extra_canaries: Sequence[str] | None = None,
    *,
    byte_hint: int = 0,
) -> bool:
    if not has_configured_canaries(config, pipeline, extra_canaries):
        return False
    size_hint = byte_hint or (len(value) if isinstance(value, (str, bytes, bytearray)) else 0)
    if size_hint > _OFFLOAD_SERIALIZE_BYTE_THRESHOLD:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            _FAST_EXECUTOR,
            contains_any_canary_in_text_or_json,
            value,
            config,
            pipeline,
            extra_canaries,
        )
    return contains_any_canary_in_text_or_json(value, config, pipeline, extra_canaries)


async def evaluate_text_async(
    pipeline: SanitizerPipeline,
    text: str,
    *,
    target: ScanTarget,
    server_id: str | None = None,
    tool_name: str | None = None,
    method: str | None = None,
    config: ShieldConfig | None = None,
) -> EngineVerdict:
    """Evaluate a string surface with bounded size, queue, and timeout isolation."""
    max_scan_bytes, max_conc_scans, queue_timeout, scan_timeout = _extract_scan_limits(config)
    if max_scan_bytes > 0 and _str_utf8_exceeds(text, max_scan_bytes):
        if await _contains_any_canary_async(
            text, config, pipeline, byte_hint=len(text)
        ):
            return _make_oversize_canary_verdict()
        raise _make_scan_payload_too_large_error(max_scan_bytes)

    effective_tool = tool_name if tool_name is not None else (method or server_id)
    loop = asyncio.get_running_loop()
    coord = _get_loop_coordinator(loop, max_conc_scans)
    is_std = _is_standard_pipeline(pipeline)

    text_utf8_bytes = _utf8_byte_len(text)
    if text_utf8_bytes > _HEAVY_SCAN_CHAR_THRESHOLD and is_std:
        max_bulk_conc, max_per_client_bulk = _extract_bulk_scan_limits(config)
        req_dict: dict[str, Any] = {
            "op": "eval_text",
            "cfg": _dump_sanitizer_cfg_for_worker(pipeline._config),
            "canaries": _collect_pipeline_canaries(pipeline, config),
            "text": text,
            "target": target.value,
            "tool_name": effective_tool,
            "max_scan_text_bytes": max_scan_bytes,
        }
        frame_arg: bytes | Callable[[], bytes] = (
            functools.partial(_pack_frame, req_dict)
            if text_utf8_bytes > _OFFLOAD_SERIALIZE_BYTE_THRESHOLD
            else _pack_frame(req_dict)
        )
        resp = await coord.run_worker_frame(
            frame_arg,
            max_concurrent_scans=max_conc_scans,
            scan_queue_timeout_seconds=queue_timeout,
            scan_timeout_seconds=scan_timeout,
            is_bulk=text_utf8_bytes > _BULK_SCAN_THRESHOLD_BYTES,
            max_bulk_concurrent_scans=max_bulk_conc,
            max_per_client_bulk_scans=max_per_client_bulk,
        )
        if resp.get("ok") is not True:
            if resp.get("error") == "scan_payload_too_large":
                if await _contains_any_canary_async(
                    text, config, pipeline, byte_hint=text_utf8_bytes
                ):
                    return _make_oversize_canary_verdict()
                raise _make_scan_payload_too_large_error(max_scan_bytes)
            raise _make_scan_worker_error(
                f"Scan worker evaluation failed: {resp.get('message', resp.get('error'))}"
            )
        if "verdict" not in resp:
            raise _make_scan_worker_error("Malformed scan worker response: missing 'verdict'")
        try:
            verdict_out = EngineVerdict.model_validate(resp["verdict"])
        except Exception as exc:
            raise _make_scan_worker_error(f"Malformed scan worker verdict: {exc}") from exc
        if (
            verdict_out.action == RiskAction.BLOCK_CALL
            and any(f.rule_id == "SCAN_SIZE_LIMIT_EXCEEDED" for f in verdict_out.findings)
            and await _contains_any_canary_async(
                text, config, pipeline, byte_hint=text_utf8_bytes
            )
        ):
            return _make_oversize_canary_verdict()
        return verdict_out

    if is_std:
        await _acquire_sem_bounded(coord.fast_sem, queue_timeout)
        try:
            verdict_std = pipeline.evaluate_text(
                text,
                target=target,
                tool_name=effective_tool,
            )
        finally:
            coord.fast_sem.release()
        if (
            verdict_std.action == RiskAction.BLOCK_CALL
            and any(f.rule_id == "SCAN_SIZE_LIMIT_EXCEEDED" for f in verdict_std.findings)
            and await _contains_any_canary_async(
                text, config, pipeline, byte_hint=text_utf8_bytes
            )
        ):
            return _make_oversize_canary_verdict()
        return verdict_std

    fn = functools.partial(
        pipeline.evaluate_text,
        text,
        target=target,
        tool_name=effective_tool,
    )
    verdict_fast = await _run_fast_executor_bounded(
        coord,
        loop,
        fn,
        queue_timeout=queue_timeout,
        scan_timeout=scan_timeout,
    )
    if (
        verdict_fast.action == RiskAction.BLOCK_CALL
        and any(f.rule_id == "SCAN_SIZE_LIMIT_EXCEEDED" for f in verdict_fast.findings)
        and await _contains_any_canary_async(
            text, config, pipeline, byte_hint=text_utf8_bytes
        )
    ):
        return _make_oversize_canary_verdict()
    return verdict_fast


def _resolve_tool_result_media_cap(
    config: ShieldConfig | None,
    max_scan_bytes: int,
) -> int:
    """D4/D3: Unified single max_scan_bytes rule — never grant an expanded media scan cap."""
    return 0


def mrtr_scan_payload(
    msg_obj: dict[str, Any], *, server_id: str | None, config: ShieldConfig | None
) -> Any:
    """Return what to scan for a server-initiated request.

    For a sampling/createMessage request from a server listed in
    ``sanitizer.allow_sampling_servers`` only ``params`` is scanned, so the bare method name no
    longer matches MRTR_SAMPLING_REQUEST. Everything else scans the whole message, as before.
    """
    if config is None or server_id is None:
        return msg_obj
    allowed = getattr(config.sanitizer, "allow_sampling_servers", None) or ()
    if server_id not in allowed or msg_obj.get("method") != "sampling/createMessage":
        return msg_obj
    params = msg_obj.get("params")
    return params if isinstance(params, dict) else msg_obj


async def evaluate_json_payload_async(
    pipeline: SanitizerPipeline,
    payload: Any,
    *,
    target: ScanTarget,
    server_id: str | None = None,
    tool_name: str | None = None,
    method: str | None = None,
    config: ShieldConfig | None = None,
) -> tuple[EngineVerdict, Any]:
    """Evaluate any JSON value (dict, list, str, scalar) with bounded size, queue, and timeout isolation."""
    if not isinstance(payload, (dict, list, str)):
        return EngineVerdict(action=RiskAction.ALLOW, risk_score=0.0), payload

    max_scan_bytes, max_conc_scans, queue_timeout, scan_timeout = _extract_scan_limits(config)
    media_max_bytes = (
        _resolve_tool_result_media_cap(config, max_scan_bytes)
        if target == ScanTarget.TOOL_RESULT
        else 0
    )
    try:
        total_utf8_bytes = _measure_payload_strings_or_raise(
            payload, max_scan_bytes, media_max_bytes=media_max_bytes
        )
    except PolicyViolationError:
        if await _contains_any_canary_async(
            payload, config, pipeline, byte_hint=max_scan_bytes + 1
        ):
            return _make_oversize_canary_verdict(), {}
        raise

    effective_tool = tool_name if tool_name is not None else (method or server_id)
    loop = asyncio.get_running_loop()
    coord = _get_loop_coordinator(loop, max_conc_scans)
    is_std = _is_standard_pipeline(pipeline)

    if total_utf8_bytes > _HEAVY_SCAN_CHAR_THRESHOLD and is_std:
        max_bulk_conc, max_per_client_bulk = _extract_bulk_scan_limits(config)
        req_dict: dict[str, Any] = {
            "op": "eval_json",
            "cfg": _dump_sanitizer_cfg_for_worker(pipeline._config),
            "canaries": _collect_pipeline_canaries(pipeline, config),
            "payload": payload,
            "target": target.value,
            "tool_name": effective_tool,
            "max_scan_text_bytes": max_scan_bytes,
            "media_max_bytes": media_max_bytes,
        }
        frame_arg: bytes | Callable[[], bytes] = (
            functools.partial(_pack_frame, req_dict)
            if total_utf8_bytes > _OFFLOAD_SERIALIZE_BYTE_THRESHOLD
            else _pack_frame(req_dict)
        )
        resp = await coord.run_worker_frame(
            frame_arg,
            max_concurrent_scans=max_conc_scans,
            scan_queue_timeout_seconds=queue_timeout,
            scan_timeout_seconds=scan_timeout,
            is_bulk=total_utf8_bytes > _BULK_SCAN_THRESHOLD_BYTES,
            max_bulk_concurrent_scans=max_bulk_conc,
            max_per_client_bulk_scans=max_per_client_bulk,
        )
        if resp.get("ok") is not True:
            if resp.get("error") == "scan_payload_too_large":
                if await _contains_any_canary_async(
                    payload, config, pipeline, byte_hint=total_utf8_bytes
                ):
                    return _make_oversize_canary_verdict(), {}
                raise _make_scan_payload_too_large_error(max_scan_bytes)
            raise _make_scan_worker_error(
                f"Scan worker evaluation failed: {resp.get('message', resp.get('error'))}"
            )
        if "verdict" not in resp or "payload" not in resp:
            raise _make_scan_worker_error(
                "Malformed scan worker response: missing 'verdict' or 'payload'"
            )
        try:
            verdict_out = EngineVerdict.model_validate(resp["verdict"])
        except Exception as exc:
            raise _make_scan_worker_error(f"Malformed scan worker verdict: {exc}") from exc
        cleaned_out = resp["payload"]
    elif is_std:
        await _acquire_sem_bounded(coord.fast_sem, queue_timeout)
        try:
            if isinstance(payload, dict):
                verdict_out, cleaned_out = pipeline.evaluate_json_payload(
                    payload,
                    target=target,
                    tool_name=effective_tool,
                )
            elif isinstance(payload, list):
                verdict_out, cleaned_list = pipeline.evaluate_json_payload(
                    {"_items": payload},
                    target=target,
                    tool_name=effective_tool,
                )
                cleaned_out = cleaned_list.get("_items", payload)
            else:
                verdict_out, cleaned_str = pipeline.evaluate_json_payload(
                    {"_value": payload},
                    target=target,
                    tool_name=effective_tool,
                )
                cleaned_out = cleaned_str.get("_value", payload)
        finally:
            coord.fast_sem.release()
    elif isinstance(payload, dict):
        fn_dict = functools.partial(
            pipeline.evaluate_json_payload,
            payload,
            target=target,
            tool_name=effective_tool,
        )
        verdict_out, cleaned_out = await _run_fast_executor_bounded(
            coord,
            loop,
            fn_dict,
            queue_timeout=queue_timeout,
            scan_timeout=scan_timeout,
        )
    elif isinstance(payload, list):
        wrapped_list: dict[str, Any] = {"_items": payload}
        fn_list = functools.partial(
            pipeline.evaluate_json_payload,
            wrapped_list,
            target=target,
            tool_name=effective_tool,
        )
        verdict_out, cleaned_list = await _run_fast_executor_bounded(
            coord,
            loop,
            fn_list,
            queue_timeout=queue_timeout,
            scan_timeout=scan_timeout,
        )
        cleaned_out = cleaned_list.get("_items", payload)
    else:
        wrapped_str: dict[str, Any] = {"_value": payload}
        fn_str = functools.partial(
            pipeline.evaluate_json_payload,
            wrapped_str,
            target=target,
            tool_name=effective_tool,
        )
        verdict_out, cleaned_str = await _run_fast_executor_bounded(
            coord,
            loop,
            fn_str,
            queue_timeout=queue_timeout,
            scan_timeout=scan_timeout,
        )
        cleaned_out = cleaned_str.get("_value", payload)

    if (
        verdict_out.action == RiskAction.BLOCK_CALL
        and any(f.rule_id == "SCAN_SIZE_LIMIT_EXCEEDED" for f in verdict_out.findings)
        and await _contains_any_canary_async(
            payload, config, pipeline, byte_hint=total_utf8_bytes
        )
    ):
        return _make_oversize_canary_verdict(), {}
    return verdict_out, cleaned_out


def has_scannable_strings(obj: Any) -> bool:
    """Return True if *obj* contains any non-empty string leaf or non-structural dict key."""
    if isinstance(obj, str):
        return bool(obj)
    if not isinstance(obj, (dict, list)):
        return False
    stack: list[Any] = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if node:
                return True
        elif isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and k and k not in _STRUCTURAL_JSON_KEYS:
                    return True
                if isinstance(v, str):
                    if v:
                        return True
                elif isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, str):
                    if item:
                        return True
                elif isinstance(item, (dict, list)):
                    stack.append(item)
    return False


async def evaluate_opaque_dlp_async(
    pipeline: SanitizerPipeline,
    payload: Any,
    *,
    server_id: str | None = None,
    tool_name: str | None = None,
    method: str | None = None,
    config: ShieldConfig | None = None,
) -> EngineVerdict:
    """Evaluate opaque server-issued strings/structures strictly for canaries and secrets."""
    if not isinstance(payload, (dict, list, str)):
        return EngineVerdict(action=RiskAction.ALLOW, risk_score=0.0)

    max_scan_bytes, max_conc_scans, queue_timeout, scan_timeout = _extract_scan_limits(config)
    try:
        total_utf8_bytes = _measure_payload_strings_or_raise(
            payload, max_scan_bytes, media_max_bytes=0
        )
    except PolicyViolationError:
        if await _contains_any_canary_async(
            payload, config, pipeline, byte_hint=max_scan_bytes + 1
        ):
            return _make_oversize_canary_verdict()
        raise

    loop = asyncio.get_running_loop()
    coord = _get_loop_coordinator(loop, max_conc_scans)
    is_std = _is_standard_pipeline(pipeline)

    if total_utf8_bytes > _HEAVY_SCAN_CHAR_THRESHOLD and is_std:
        max_bulk_conc, max_per_client_bulk = _extract_bulk_scan_limits(config)
        req_dict: dict[str, Any] = {
            "op": "eval_opaque_dlp",
            "cfg": _dump_sanitizer_cfg_for_worker(pipeline._config),
            "canaries": _collect_pipeline_canaries(pipeline, config),
            "payload": payload,
            "max_scan_text_bytes": max_scan_bytes,
        }
        frame_arg: bytes | Callable[[], bytes] = (
            functools.partial(_pack_frame, req_dict)
            if total_utf8_bytes > _OFFLOAD_SERIALIZE_BYTE_THRESHOLD
            else _pack_frame(req_dict)
        )
        resp = await coord.run_worker_frame(
            frame_arg,
            max_concurrent_scans=max_conc_scans,
            scan_queue_timeout_seconds=queue_timeout,
            scan_timeout_seconds=scan_timeout,
            is_bulk=total_utf8_bytes > _BULK_SCAN_THRESHOLD_BYTES,
            max_bulk_concurrent_scans=max_bulk_conc,
            max_per_client_bulk_scans=max_per_client_bulk,
        )
        if resp.get("ok") is not True:
            if resp.get("error") == "scan_payload_too_large":
                if await _contains_any_canary_async(
                    payload, config, pipeline, byte_hint=total_utf8_bytes
                ):
                    return _make_oversize_canary_verdict()
                raise _make_scan_payload_too_large_error(max_scan_bytes)
            raise _make_scan_worker_error(
                f"Scan worker evaluation failed: {resp.get('message', resp.get('error'))}"
            )
        if "verdict" not in resp:
            raise _make_scan_worker_error("Malformed scan worker response: missing 'verdict'")
        try:
            verdict_out = EngineVerdict.model_validate(resp["verdict"])
        except Exception as exc:
            raise _make_scan_worker_error(f"Malformed scan worker verdict: {exc}") from exc
    elif is_std:
        await _acquire_sem_bounded(coord.fast_sem, queue_timeout)
        try:
            verdict_out = pipeline.evaluate_opaque_dlp(payload)
        finally:
            coord.fast_sem.release()
    else:
        fn_dlp = functools.partial(pipeline.evaluate_opaque_dlp, payload)
        verdict_out = await _run_fast_executor_bounded(
            coord,
            loop,
            fn_dlp,
            queue_timeout=queue_timeout,
            scan_timeout=scan_timeout,
        )

    if (
        verdict_out.action == RiskAction.BLOCK_CALL
        and any(f.rule_id == "SCAN_SIZE_LIMIT_EXCEEDED" for f in verdict_out.findings)
        and await _contains_any_canary_async(
            payload, config, pipeline, byte_hint=total_utf8_bytes
        )
    ):
        return _make_oversize_canary_verdict()
    return verdict_out


def sanitize_console_text(raw_text: str, pipeline: SanitizerPipeline) -> str:
    """Redact secrets/canaries, strip ANSI/control chars, and escape Rich markup for safe stderr output."""
    if not raw_text:
        return ""

    text = _ANSI_ESCAPE_RE.sub("", raw_text)
    text = _UNSAFE_CONSOLE_CTL_RE.sub("", text)

    rules_obj = getattr(pipeline, "_rules", None)
    redact_fn = getattr(rules_obj, "redact_secrets", None)
    if callable(redact_fn):
        text = str(redact_fn(text))

    for canary in getattr(pipeline, "_all_canaries", lambda: [])():
        if canary:
            if canary in text:
                text = text.replace(canary, "[REDACTED:CANARY_TOKEN]")
            text = _compile_canary_redact_re(canary).sub("[REDACTED:CANARY_TOKEN]", text)
    text = _CANARY_PATTERN_RE.sub("[REDACTED:CANARY_TOKEN]", text)

    normalizer = getattr(pipeline, "_normalizer", None)
    redact_clean = getattr(pipeline, "_redact_and_clean", None)
    if normalizer is not None and callable(redact_clean):
        text = str(redact_clean(normalizer.normalize(text)))
    else:
        text = _CONSOLE_PEM_RE.sub("[REDACTED:PRIVATE_KEY]", text)
        text = _CONSOLE_BEARER_RE.sub("[REDACTED:BEARER_TOKEN]", text)
        text = _CONSOLE_AWS_RE.sub("[REDACTED:AWS_ACCESS_KEY]", text)
        text = _CONSOLE_GH_RE.sub("[REDACTED:GITHUB_PAT]", text)
        text = _CONSOLE_SLACK_RE.sub("[REDACTED:SLACK_TOKEN]", text)
        text = _CONSOLE_GOOGLE_RE.sub("[REDACTED:GOOGLE_API_KEY]", text)
        text = _CONSOLE_MCP01_KEY_RE.sub("[REDACTED:MCP01]", text)

    return escape_rich_markup(text)


def extract_id_best_effort(raw_bytes: bytes) -> JsonRpcId | None:
    """Best-effort JSON-RPC id extraction for error responses without trusting body semantics."""
    if not raw_bytes:
        return None
    try:
        text = raw_bytes.decode("utf-8", errors="replace")
        if text.count("[") + text.count("{") > 64:
            return None
        parsed = json.loads(text)
    except Exception:
        return None
    if isinstance(parsed, dict):
        val = parsed.get("id")
        if isinstance(val, (str, int)) and not isinstance(val, bool):
            return val
    return None


_ASCII_WS_STRIP_TABLE: dict[int, None] = {
    0x20: None,
    0x09: None,
    0x0A: None,
    0x0D: None,
    0x0B: None,
    0x0C: None,
}
_UNICODE_WS_STRIP_TABLE: dict[int, None] = {
    **{
        cp: None
        for cp in (
            0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
            0x85, 0xA0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004,
            0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x2028, 0x2029,
            0x202F, 0x205F, 0x3000,
        )
    }
}


def has_configured_canaries(
    config: ShieldConfig | None,
    pipeline: SanitizerPipeline,
    extra_tokens: Sequence[str] | None = (),
) -> bool:
    """Return True if any static, dynamic, or per-instance canary token is registered."""
    pipe_cfg = getattr(pipeline, "_config", None)
    return bool(
        (extra_tokens and any(bool(tok) for tok in extra_tokens))
        or (config is not None and any(bool(tok) for tok in config.sanitizer.active_canary_tokens))
        or (
            pipe_cfg is not None
            and any(bool(tok) for tok in getattr(pipe_cfg, "active_canary_tokens", ()))
        )
        or any(bool(tok) for tok in getattr(pipeline, "_dynamic_canaries", ()))
    )


def _collect_all_canaries(
    config: ShieldConfig | None,
    pipeline: SanitizerPipeline,
    extra_tokens: Sequence[str] | None = None,
) -> list[str]:
    tokens: list[str] = []
    seen: set[str] = set()
    sources: list[Any] = []
    if extra_tokens:
        sources.append(extra_tokens)
    if config is not None:
        sources.append(getattr(getattr(config, "sanitizer", None), "active_canary_tokens", ()))
    all_fn = getattr(pipeline, "_all_canaries", None)
    if callable(all_fn):
        sources.append(all_fn())
    else:
        pipe_cfg = getattr(pipeline, "_config", None)
        if pipe_cfg is not None:
            sources.append(getattr(pipe_cfg, "active_canary_tokens", ()))
        sources.append(getattr(pipeline, "_dynamic_canaries", ()))
    for seq in sources:
        for tok in seq or ():
            s = str(tok)
            if s and s not in seen:
                seen.add(s)
                tokens.append(s)
    return tokens


def _strip_ws_fast(text: str) -> str:
    if text.isascii():
        return text.translate(_ASCII_WS_STRIP_TABLE)
    return text.translate(_UNICODE_WS_STRIP_TABLE)


def _text_matches_canary_or_encoded(
    text: str,
    canary_sigs: list[tuple[str, list[str], str]],
    *,
    check_ws_stripped: bool = True,
) -> bool:
    if not text or not canary_sigs:
        return False
    canaries = [tok for tok, _, _ in canary_sigs]
    if _contains_active_canary_in_str(text, canaries):
        return True
    text_lower = text.lower()
    if _has_encoded_canary_sig(text, canary_sigs, text_lower=text_lower):
        return True
    if check_ws_stripped:
        compact = _strip_ws_fast(text)
        if compact and compact != text:
            if _contains_active_canary_in_str(compact, canaries):
                return True
            if _has_encoded_canary_sig(compact, canary_sigs):
                return True
    return False


def _extract_json_string_leaves_linear(
    text: str,
) -> tuple[list[str], list[str], list[str]]:
    """Extract (semantic_values, all_values, key_tokens) from raw JSON-like text in O(N) time."""
    semantic_values: list[str] = []
    all_values: list[str] = []
    key_tokens: list[str] = []
    n = len(text)
    pos = 0
    pending_key: str | None = None
    pending_colon_pos = -1

    while pos < n:
        open_q = text.find('"', pos)
        if open_q == -1:
            break
        start = open_q + 1
        search_pos = start
        end = -1
        while search_pos < n:
            cand = text.find('"', search_pos)
            if cand == -1:
                break
            bs = 0
            p = cand - 1
            while p >= start and text[p] == "\\":
                bs += 1
                p -= 1
            if (bs & 1) == 0:
                end = cand
                break
            search_pos = cand + 1
        if end == -1:
            tail = text[start:]
            if tail:
                all_values.append(tail)
                semantic_values.append(tail)
            break

        raw_slice = text[start:end]
        if "\\" in raw_slice:
            try:
                decoded = json.loads(f'"{raw_slice}"', strict=False)
                if not isinstance(decoded, str):
                    decoded = raw_slice
            except ValueError:
                decoded = raw_slice
        else:
            decoded = raw_slice

        j = end + 1
        while j < n and text[j] in " \t\r\n":
            j += 1
        if j < n and text[j] == ":":
            pending_key = decoded
            pending_colon_pos = j
            if decoded:
                key_tokens.append(decoded)
        else:
            if decoded:
                direct_parent_key: str | None = None
                if (
                    pending_key is not None
                    and pending_colon_pos >= 0
                    and not text[pending_colon_pos + 1 : open_q].strip()
                ):
                    direct_parent_key = pending_key
                all_values.append(decoded)
                if not (
                    direct_parent_key in _STRUCTURAL_JSON_KEYS
                    and decoded in _SAFE_STRUCTURAL_VALUES
                ):
                    semantic_values.append(decoded)
            pending_key = None
            pending_colon_pos = -1

        pos = end + 1

    return semantic_values, all_values, key_tokens


def contains_any_canary_in_text_or_json(
    value: Any,
    config: ShieldConfig | None,
    pipeline: SanitizerPipeline,
    extra_canaries: Sequence[str] | None = None,
) -> bool:
    """Linear-time canary guard checking raw, Base64 (all 3 alignments + URL-safe), hex, whitespace-stripped, and split JSON leaves."""
    if not has_configured_canaries(config, pipeline, extra_canaries):
        return False
    canaries = _collect_all_canaries(config, pipeline, extra_canaries)
    if not canaries:
        return False
    canary_sigs = [(tok, *_encoded_canary_signatures(tok)) for tok in canaries]

    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", errors="replace")

    if isinstance(value, str):
        if _text_matches_canary_or_encoded(value, canary_sigs, check_ws_stripped=True):
            return True
        if '"' in value:
            sem_vals, all_vals, key_toks = _extract_json_string_leaves_linear(value)
            for group in (sem_vals, all_vals, key_toks):
                if len(group) >= 2 and _text_matches_canary_or_encoded(
                    "".join(group), canary_sigs, check_ws_stripped=True
                ):
                    return True
                if len(group) == 1 and _text_matches_canary_or_encoded(
                    group[0], canary_sigs, check_ws_stripped=True
                ):
                    return True
        return False

    if not isinstance(value, (dict, list)):
        return False

    semantic_values: list[str] = []
    all_values: list[str] = []
    key_tokens: list[str] = []
    stack: list[tuple[Any, str | None]] = [(value, None)]

    while stack:
        node, parent_key = stack.pop()
        if isinstance(node, str):
            if _text_matches_canary_or_encoded(node, canary_sigs, check_ws_stripped=True):
                return True
            if node:
                all_values.append(node)
                if not (
                    parent_key in _STRUCTURAL_JSON_KEYS
                    and node in _SAFE_STRUCTURAL_VALUES
                ):
                    semantic_values.append(node)
        elif isinstance(node, dict):
            items = list(node.items())
            for k, _v in items:
                k_str = k if isinstance(k, str) else (str(k) if k is not None else "")
                if k_str:
                    if _text_matches_canary_or_encoded(k_str, canary_sigs, check_ws_stripped=True):
                        return True
                    key_tokens.append(k_str)
            for k, v in reversed(items):
                if isinstance(v, (str, dict, list)):
                    k_str = k if isinstance(k, str) else str(k)
                    stack.append((v, k_str))
        elif isinstance(node, list):
            for item in reversed(node):
                if isinstance(item, (str, dict, list)):
                    stack.append((item, None))

    if len(semantic_values) >= 2:
        joined_sem = "".join(semantic_values)
        if _text_matches_canary_or_encoded(joined_sem, canary_sigs, check_ws_stripped=True):
            return True
        if '"' in joined_sem:
            sub_sem, sub_all, sub_keys = _extract_json_string_leaves_linear(joined_sem)
            for sub_grp in (sub_sem, sub_all, sub_keys):
                if sub_grp and _text_matches_canary_or_encoded(
                    "".join(sub_grp), canary_sigs, check_ws_stripped=True
                ):
                    return True
    if len(all_values) >= 2 and all_values != semantic_values:
        if _text_matches_canary_or_encoded("".join(all_values), canary_sigs, check_ws_stripped=True):
            return True
    if len(key_tokens) >= 2:
        if _text_matches_canary_or_encoded("".join(key_tokens), canary_sigs, check_ws_stripped=True):
            return True
    return False


def contains_canary_token(
    raw_text: str,
    config: ShieldConfig,
    pipeline: SanitizerPipeline,
    extra_tokens: Sequence[str] = (),
) -> bool:
    """Return True if any active canary token appears anywhere inside raw_text."""
    if not raw_text:
        return False
    tokens = _collect_all_canaries(config, pipeline, extra_tokens)
    if not tokens:
        return False
    if _contains_active_canary_in_str(raw_text, tokens):
        return True
    canary_sigs = [(tok, *_encoded_canary_signatures(tok)) for tok in tokens]
    return _has_encoded_canary_sig(raw_text, canary_sigs)


def _payload_contains_canary(
    root: Any,
    config: ShieldConfig,
    pipeline: SanitizerPipeline,
    extra_tokens: Sequence[str] = (),
) -> bool:
    stack: list[Any] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if contains_canary_token(node, config, pipeline, extra_tokens):
                return True
        elif isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and contains_canary_token(
                    k, config, pipeline, extra_tokens
                ):
                    return True
                if isinstance(v, (str, dict, list)):
                    stack.append(v)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (str, dict, list)):
                    stack.append(item)
    return False


def first_rule_id(verdict: Any) -> str | None:
    """Return the primary finding rule_id from an EngineVerdict, if available."""
    findings = getattr(verdict, "findings", None)
    if findings:
        rid = getattr(findings[0], "rule_id", None)
        if isinstance(rid, str) and rid.strip():
            return rid.strip()
    return None


def make_audit_degraded_error() -> ShieldError:
    """Build deterministic fail-closed JSON-RPC error when audit persistence is degraded."""
    return ShieldError(
        "Audit log persistence degraded; failing closed on non-halted traffic. "
        "Run 'mcp-parity audit --rotate' to archive and recover.",
        code=JsonRpcErrorCode.INTERNAL_ERROR,
        http_status=503,
        data={
            "action": ShieldErrorAction.BLOCK_CALL.value,
            "reason": "audit_degraded",
            "remediation": "mcp-parity audit --rotate",
        },
    )


def is_audit_degraded_result(res: AuditWriteResult | Any, audit: AuditLogger) -> bool:
    """Return True if an audit write degraded or the logger has entered degraded state."""
    if res is not None and (getattr(res, "degraded", False) or not getattr(res, "ok", True)):
        return True
    return bool(getattr(audit, "audit_degraded", False))


async def emit_audit_event(
    audit: AuditLogger,
    *,
    server_id: str,
    transport: str,
    event_type: str,
    action: str,
    rule_id: str | None = None,
    error_code: int | None = None,
    risk_score: float | None = None,
    details: dict[str, Any] | None = None,
    protocol_version: str | None = None,
) -> AuditWriteResult:
    """Persist a structured AuditEvent for the given transport without ever aborting enforcement."""
    global _AUDIT_DEGRADED_COUNT
    already_marked = bool(getattr(audit, "audit_degraded", False))
    eff_proto = protocol_version if protocol_version is not None else _CURRENT_PROTOCOL_VERSION.get(None)
    merged_details = dict(details) if details else {}
    if eff_proto and "protocol_version" not in merged_details:
        merged_details["protocol_version"] = eff_proto
    try:
        res = await audit.log_event(
            AuditEvent(
                server_id=server_id,
                transport=transport,
                event_type=event_type,
                action=action,
                rule_id=rule_id,
                error_code=error_code,
                risk_score=risk_score,
                details=merged_details,
            )
        )
        if res is None:
            return AuditWriteResult(ok=True, persisted=True, degraded=False)
        if getattr(res, "degraded", False) or not getattr(res, "ok", True):
            _AUDIT_DEGRADED_COUNT += 1
            with contextlib.suppress(Exception):
                prev = int(getattr(audit, "_degraded_count", 0) or 0)
                audit._degraded_count = prev + 1
                err_msg = str(getattr(res, "error", None) or "audit write degraded")
                if not getattr(audit, "audit_degraded", False):
                    audit._audit_degraded = True
                    audit._last_audit_error = err_msg
                if not already_marked:
                    safe_msg = err_msg.replace("\r", " ").replace("\n", " ")[:240]
                    sys.stderr.write(f"[MCP-PARITY AUDIT ERROR] {safe_msg}\n")
                    sys.stderr.flush()
        return res
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        _AUDIT_DEGRADED_COUNT += 1
        err_msg = f"{type(exc).__name__}: {exc}"
        with contextlib.suppress(Exception):
            prev = int(getattr(audit, "_degraded_count", 0) or 0)
            audit._degraded_count = prev + 1
            audit._audit_degraded = True
            audit._last_audit_error = err_msg
            safe_msg = str(exc).replace("\r", " ").replace("\n", " ")[:240]
            sys.stderr.write(
                f"[MCP-PARITY AUDIT ERROR] Audit log write failed ({type(exc).__name__}: {safe_msg}); "
                "security enforcement action still applied.\n"
            )
            sys.stderr.flush()
        return AuditWriteResult(
            ok=False,
            persisted=False,
            degraded=True,
            seq=None,
            error=err_msg,
        )


def _resolve_pin_container(entry: Any, protocol_version: str | None) -> Any:
    if entry is None:
        return None
    variants = getattr(entry, "protocol_variants", None)
    if (
        protocol_version
        and isinstance(variants, Mapping)
        and protocol_version in variants
    ):
        return variants[protocol_version]
    if (
        protocol_version in LEGACY_HANDSHAKE_VERSIONS
        and isinstance(variants, Mapping)
        and LEGACY_PROTOCOL_VERSION in variants
    ):
        return variants[LEGACY_PROTOCOL_VERSION]
    return entry


def _derive_trusted_scope_key(
    trusted_scope_key: str | None = None,
    principal_key: str | None = None,
    session_id: str | None = None,
) -> str | None:
    if isinstance(trusted_scope_key, str) and trusted_scope_key.strip():
        return trusted_scope_key.strip()
    if isinstance(principal_key, str) and principal_key.strip():
        return f"principal:{principal_key.strip()}"
    if isinstance(session_id, str) and session_id.strip():
        return f"session:{session_id.strip()}"
    return None


def _filter_callable_kw(fn: Any, candidate_kw: Mapping[str, Any]) -> dict[str, Any]:
    """Forward optional kwargs only if the target callable accepts them (preserves test lambdas/mocks)."""
    out: dict[str, Any] = {}
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return out
    params = sig.parameters
    accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    for k, v in candidate_kw.items():
        if v is None:
            continue
        if accepts_var_kw or k in params:
            out[k] = v
    return out


def _is_entry_pinned_in_doc(
    schema_lock: SchemaLockManager,
    doc: Any,
    server_id: str,
    method: str,
    target_name: str | None = None,
    protocol_version: str | None = None,
) -> bool:
    if doc is None or server_id not in doc.servers:
        return False
    raw_entry = doc.servers[server_id]
    variants = getattr(raw_entry, "protocol_variants", None)
    if (
        protocol_version in LEGACY_HANDSHAKE_VERSIONS
        and (not isinstance(variants, Mapping) or LEGACY_PROTOCOL_VERSION not in variants)
        and getattr(getattr(schema_lock, "_config", None), "pin_mode", None) == PinMode.TOFU
        and callable(getattr(schema_lock, "_is_implicit_tofu_enabled", None))
        and schema_lock._is_implicit_tofu_enabled()
    ):
        return False
    entry = _resolve_pin_container(raw_entry, protocol_version)
    if method == "tools/list":
        empty_tools = getattr(schema_lock, "_empty_tools_pinned", set())
        return (
            bool(getattr(entry, "tools_pinned", False))
            or bool(entry.tools)
            or (entry is raw_entry and server_id in empty_tools)
        )
    if method == "server/discover":
        return entry.discover_sha256 is not None
    if method == "resources/list":
        empty_res = getattr(schema_lock, "_empty_resources_pinned", set())
        return (
            bool(getattr(entry, "resources_pinned", False))
            or bool(entry.resources)
            or (entry is raw_entry and server_id in empty_res)
        )
    if method == "prompts/list":
        empty_prm = getattr(schema_lock, "_empty_prompts_pinned", set())
        has_list_prompts = any(not k.startswith("get:") for k in entry.prompts)
        return (
            bool(getattr(entry, "prompts_pinned", False))
            or has_list_prompts
            or (entry is raw_entry and server_id in empty_prm)
        )
    if method == "prompts/get":
        prompt_key = f"get:{target_name or 'default'}"
        return prompt_key in entry.prompts
    return False


def _is_entry_pinned(
    schema_lock: SchemaLockManager,
    server_id: str,
    method: str,
    target_name: str | None = None,
    protocol_version: str | None = None,
) -> bool:
    store = getattr(schema_lock, "_store", None)
    if store is None:
        return False
    load_fn = getattr(store, "load_readonly", None) or store.load
    doc = load_fn()
    return _is_entry_pinned_in_doc(
        schema_lock, doc, server_id, method, target_name, protocol_version=protocol_version
    )


async def is_entry_pinned_async(
    schema_lock: SchemaLockManager,
    server_id: str,
    method: str,
    target_name: str | None = None,
    *,
    protocol_version: str | None = None,
    principal_key: str | None = None,
    session_id: str | None = None,
    trusted_scope_key: str | None = None,
) -> bool:
    """Async check for pinned status using fast verified RAM cache when clean, else offloading file locks."""
    store = getattr(schema_lock, "_store", None)
    try_fast = getattr(store, "_try_fast_cache_hit", None)
    cached_doc = None
    if callable(try_fast):
        with contextlib.suppress(Exception):
            cached_doc = try_fast()
    if cached_doc is not None:
        return _is_entry_pinned_in_doc(
            schema_lock,
            cached_doc,
            server_id,
            method,
            target_name,
            protocol_version=protocol_version,
        )
    return await asyncio.to_thread(
        _is_entry_pinned,
        schema_lock,
        server_id,
        method,
        target_name,
        protocol_version=protocol_version,
    )


async def verify_tool_call_allowed_async(
    schema_lock: SchemaLockManager,
    server_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    cache_scope: str | None = None,
    protocol_version: str | None = None,
    principal_key: str | None = None,
    session_id: str | None = None,
    trusted_scope_key: str | None = None,
) -> tuple[bool, bool]:
    """Run verify_tool_call_allowed on hot path via verified RAM cache, or offload lock/discovery I/O."""
    store = getattr(schema_lock, "_store", None)
    try_fast = getattr(store, "_try_fast_cache_hit", None)
    cached_doc = None
    if callable(try_fast):
        with contextlib.suppress(Exception):
            cached_doc = try_fast()
    eff_scope_key = _derive_trusted_scope_key(trusted_scope_key, principal_key, session_id)
    extra_kw = _filter_callable_kw(
        schema_lock.verify_tool_call_allowed,
        {"protocol_version": protocol_version, "trusted_scope_key": eff_scope_key},
    )
    if cached_doc is not None:
        servers = getattr(cached_doc, "servers", None)
        entry = servers.get(server_id) if isinstance(servers, Mapping) else None
        target_pin = _resolve_pin_container(entry, protocol_version)
        tools = getattr(target_pin, "tools", None)
        opt_tools = getattr(target_pin, "optional_tools", None)
        has_tool = (isinstance(tools, Mapping) and tool_name in tools) or (
            isinstance(opt_tools, Mapping) and tool_name in opt_tools
        )
        if target_pin is not None and has_tool:
            return schema_lock.verify_tool_call_allowed(
                server_id,
                tool_name,
                arguments,
                cache_scope=cache_scope,
                _preloaded_doc=cached_doc,
                **extra_kw,
            )
    return await asyncio.to_thread(
        schema_lock.verify_tool_call_allowed,
        server_id,
        tool_name,
        arguments,
        cache_scope=cache_scope,
        **extra_kw,
    )


STRICT_PIN_GATED_METHODS: frozenset[str] = frozenset(
    {
        "resources/read",
        "resources/list",
        "resources/templates/list",
        "resources/subscribe",
        "prompts/get",
    }
)


async def check_strict_server_pin_gate(
    *,
    schema_lock: SchemaLockManager,
    config: ShieldConfig,
    server_id: str,
    method: str,
    protocol_version: str | None = None,
) -> ShieldError | None:
    """Fail closed in strict mode on resources/prompts when the server is unpinned or pin-rejected."""
    if method not in STRICT_PIN_GATED_METHODS or config.schema_lock.pin_mode != PinMode.STRICT:
        return None

    rejected_fn = getattr(schema_lock, "is_strict_pin_rejected", None)
    rejected = bool(rejected_fn(server_id)) if callable(rejected_fn) else False

    pinned = False
    if not rejected:
        for catalog_method in ("tools/list", "resources/list", "prompts/list"):
            try:
                if await is_entry_pinned_async(
                    schema_lock,
                    server_id,
                    catalog_method,
                    protocol_version=protocol_version,
                ):
                    pinned = True
                    break
            except ShieldError as exc:
                return exc
            except Exception:
                pinned = False
                break

    if pinned:
        return None

    pin_cmd = ""
    with contextlib.suppress(Exception):
        lockfile_path = (
            getattr(getattr(schema_lock, "_store", None), "path", None)
            or config.schema_lock.lockfile_path
        )
        pin_cmd = format_pin_command_hint(
            server_id,
            getattr(schema_lock, "_endpoint_or_cmd_hint", None),
            lockfile_path,
            stdio=getattr(schema_lock, "_stdio_hint", None),
        )

    if rejected:
        msg = f"Server '{server_id}' is not pinned in strict mode (pin rejected); {method} is blocked."
    else:
        msg = f"Server '{server_id}' is not pinned in strict mode; {method} is blocked."
    if pin_cmd:
        msg = f"{msg} Run: {pin_cmd}"

    err_data: dict[str, Any] = {
        "action": ShieldErrorAction.BLOCK_CALL.value,
        "reason": "server_unpinned",
        "server_id": server_id,
        "method": method,
        "pin_state": "rejected" if rejected else "missing",
    }
    if pin_cmd:
        err_data["pin_command"] = pin_cmd

    return PolicyViolationError(msg, data=err_data)


# ---------------------------------------------------------------------------
# Strict Catalog Shape & Content Validation (R-A1)
# ---------------------------------------------------------------------------


def _make_malformed_catalog_error(method: str, detail: str) -> PolicyViolationError:
    return PolicyViolationError(
        f"Malformed catalog response for {method}: {detail}",
        code=JsonRpcErrorCode.POLICY_VIOLATION,
        http_status=403,
        data={
            "action": ShieldErrorAction.BLOCK_CALL.value,
            "reason": "malformed_catalog_response",
            "method": method,
        },
    )


def _validate_catalog_result_shape(
    method: str, result: dict[str, Any]
) -> PolicyViolationError | None:
    if "_meta" in result and result["_meta"] is not None and not isinstance(result["_meta"], dict):
        return _make_malformed_catalog_error(method, "_meta must be an object")
    if (
        "resultType" in result
        and result["resultType"] is not None
        and result["resultType"] != "complete"
    ):
        return _make_malformed_catalog_error(method, "resultType must be 'complete'")
    if (
        "nextCursor" in result
        and result["nextCursor"] is not None
        and not isinstance(result["nextCursor"], str)
    ):
        return _make_malformed_catalog_error(method, "nextCursor must be a string")

    if method == "tools/list":
        allowed = {"tools", "nextCursor", "_meta", "ttlMs", "cacheScope", "resultType"}
        if any(k not in allowed for k in result):
            return _make_malformed_catalog_error(method, "unexpected top-level field")
        tools_val = result.get("tools")
        if "tools" not in result or not isinstance(tools_val, list):
            return _make_malformed_catalog_error(method, "'tools' must be a list")
        for tool in tools_val:
            if not isinstance(tool, dict):
                return _make_malformed_catalog_error(method, "tool entry must be an object")
            name = tool.get("name")
            if not isinstance(name, str) or not name.strip():
                return _make_malformed_catalog_error(
                    method, "tool entry requires non-empty string 'name'"
                )
            if (
                "description" in tool
                and tool["description"] is not None
                and not isinstance(tool["description"], str)
            ):
                return _make_malformed_catalog_error(method, "tool description must be a string")
            if (
                "inputSchema" in tool
                and tool["inputSchema"] is not None
                and not isinstance(tool["inputSchema"], dict)
            ):
                return _make_malformed_catalog_error(method, "tool inputSchema must be an object")
            if (
                "outputSchema" in tool
                and tool["outputSchema"] is not None
                and not isinstance(tool["outputSchema"], dict)
            ):
                return _make_malformed_catalog_error(method, "tool outputSchema must be an object")
            if (
                "annotations" in tool
                and tool["annotations"] is not None
                and not isinstance(tool["annotations"], dict)
            ):
                return _make_malformed_catalog_error(method, "tool annotations must be an object")
        return None

    if method == "resources/list":
        allowed = {
            "resources",
            "resourceTemplates",
            "nextCursor",
            "_meta",
            "ttlMs",
            "cacheScope",
            "resultType",
        }
        if any(k not in allowed for k in result):
            return _make_malformed_catalog_error(method, "unexpected top-level field")
        if "resources" not in result and "resourceTemplates" not in result:
            return _make_malformed_catalog_error(
                method, "missing 'resources' or 'resourceTemplates'"
            )
        if "resources" in result:
            res_list = result["resources"]
            if not isinstance(res_list, list):
                return _make_malformed_catalog_error(method, "'resources' must be a list")
            for res in res_list:
                if not isinstance(res, dict):
                    return _make_malformed_catalog_error(method, "resource entry must be an object")
                uri = res.get("uri")
                if not isinstance(uri, str) or not uri.strip():
                    return _make_malformed_catalog_error(
                        method, "resource entry requires non-empty string 'uri'"
                    )
                if (
                    "name" in res
                    and res["name"] is not None
                    and not isinstance(res["name"], str)
                ):
                    return _make_malformed_catalog_error(method, "resource name must be a string")
                if (
                    "description" in res
                    and res["description"] is not None
                    and not isinstance(res["description"], str)
                ):
                    return _make_malformed_catalog_error(
                        method, "resource description must be a string"
                    )
        if "resourceTemplates" in result and result["resourceTemplates"] is not None:
            rt_list = result["resourceTemplates"]
            if not isinstance(rt_list, list):
                return _make_malformed_catalog_error(method, "'resourceTemplates' must be a list")
            for rt in rt_list:
                if not isinstance(rt, dict):
                    return _make_malformed_catalog_error(
                        method, "resourceTemplate entry must be an object"
                    )
                uri_tmpl = rt.get("uriTemplate")
                uri_plain = rt.get("uri")
                has_valid_tmpl = (isinstance(uri_tmpl, str) and bool(uri_tmpl.strip())) or (
                    isinstance(uri_plain, str) and bool(uri_plain.strip())
                )
                if not has_valid_tmpl:
                    return _make_malformed_catalog_error(
                        method, "resourceTemplate requires non-empty 'uriTemplate'"
                    )
        return None

    if method == "prompts/list":
        allowed = {"prompts", "nextCursor", "_meta", "ttlMs", "cacheScope", "resultType"}
        if any(k not in allowed for k in result):
            return _make_malformed_catalog_error(method, "unexpected top-level field")
        prm_list = result.get("prompts")
        if "prompts" not in result or not isinstance(prm_list, list):
            return _make_malformed_catalog_error(method, "'prompts' must be a list")
        for prm in prm_list:
            if not isinstance(prm, dict):
                return _make_malformed_catalog_error(method, "prompt entry must be an object")
            name = prm.get("name")
            if not isinstance(name, str) or not name.strip():
                return _make_malformed_catalog_error(
                    method, "prompt entry requires non-empty string 'name'"
                )
            if (
                "description" in prm
                and prm["description"] is not None
                and not isinstance(prm["description"], str)
            ):
                return _make_malformed_catalog_error(method, "prompt description must be a string")
            if "arguments" in prm and prm["arguments"] is not None:
                if not isinstance(prm["arguments"], list) or not all(
                    isinstance(a, dict) for a in prm["arguments"]
                ):
                    return _make_malformed_catalog_error(
                        method, "prompt arguments must be a list of objects"
                    )
        return None

    if method == "prompts/get":
        allowed = {"description", "messages", "_meta", "ttlMs", "cacheScope", "resultType"}
        if any(k not in allowed for k in result):
            return _make_malformed_catalog_error(method, "unexpected top-level field")
        msgs = result.get("messages")
        if "messages" not in result or not isinstance(msgs, list) or not all(
            isinstance(m, dict) for m in msgs
        ):
            return _make_malformed_catalog_error(
                method, "'messages' must be a list of objects"
            )
        if (
            "description" in result
            and result["description"] is not None
            and not isinstance(result["description"], str)
        ):
            return _make_malformed_catalog_error(method, "'description' must be a string")
        return None

    if method in ("server/discover", "initialize"):
        allowed = {
            "protocolVersion",
            "supportedVersions",
            "serverInfo",
            "capabilities",
            "instructions",
            "_meta",
            "ttlMs",
            "cacheScope",
            "resultType",
        }
        if any(k not in allowed for k in result):
            return _make_malformed_catalog_error(method, "unexpected top-level field")
        if (
            "protocolVersion" in result
            and result["protocolVersion"] is not None
            and not isinstance(result["protocolVersion"], str)
        ):
            return _make_malformed_catalog_error(method, "protocolVersion must be a string")
        if "supportedVersions" in result and result["supportedVersions"] is not None:
            sv = result["supportedVersions"]
            if not isinstance(sv, list) or not all(isinstance(v, str) for v in sv):
                return _make_malformed_catalog_error(
                    method, "supportedVersions must be a list of strings"
                )
        if (
            "serverInfo" in result
            and result["serverInfo"] is not None
            and not isinstance(result["serverInfo"], dict)
        ):
            return _make_malformed_catalog_error(method, "serverInfo must be an object")
        if (
            "capabilities" in result
            and result["capabilities"] is not None
            and not isinstance(result["capabilities"], dict)
        ):
            return _make_malformed_catalog_error(method, "capabilities must be an object")
        if (
            "instructions" in result
            and result["instructions"] is not None
            and not isinstance(result["instructions"], str)
        ):
            return _make_malformed_catalog_error(method, "instructions must be a string")
        return None

    return None


def _extract_nonstructural_dict_keys(root: Any) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    stack: list[Any] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                if (
                    isinstance(k, str)
                    and k
                    and k not in _STRUCTURAL_CATALOG_KEYS
                    and k not in seen
                ):
                    seen.add(k)
                    ordered.append(k)
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    stack.append(item)
    return ordered


def validate_and_scan_catalog_sync(
    method: str,
    result: dict[str, Any],
    *,
    server_id: str,
    config: ShieldConfig,
    pipeline: SanitizerPipeline,
    extra_canaries: Sequence[str] = (),
) -> dict[str, Any]:
    """Synchronously validate catalog shape, canaries, values, and non-structural keys."""
    shape_err = _validate_catalog_result_shape(method, result)
    if shape_err is not None:
        raise shape_err
    if has_configured_canaries(config, pipeline, extra_canaries):
        if _payload_contains_canary(result, config, pipeline, extra_canaries):
            raise CanaryLeakError(
                f"Canary token leaked in {method} catalog response",
                data={"server_id": server_id, "method": method},
            )
    verdict, sanitized = pipeline.evaluate_json_payload(
        result,
        target=ScanTarget.TOOL_DESCRIPTION,
        tool_name=server_id,
    )
    custom_keys = _extract_nonstructural_dict_keys(result)
    if (
        custom_keys
        and verdict.action not in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION)
    ):
        keys_verdict = pipeline.evaluate_text(
            "\n".join(custom_keys),
            target=ScanTarget.TOOL_DESCRIPTION,
            tool_name=server_id,
        )
        if keys_verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
            verdict = keys_verdict
    if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
        raise PolicyViolationError(
            f"Auto-discovered {method} catalog for server '{server_id}' blocked by sanitizer",
            data={
                "action": ShieldErrorAction.BLOCK_CALL.value,
                "server_id": server_id,
                "method": method,
                "reason": "poisoned_discovered_tools",
                "matched_rules": [f.rule_id for f in verdict.findings],
            },
        )
    if isinstance(sanitized, dict):
        return sanitized
    return result


async def _scan_catalog_payload(
    *,
    method: str,
    server_id: str,
    target_name: str | None,
    transport: str,
    result: dict[str, Any],
    stage: str,
    config: ShieldConfig,
    pipeline: SanitizerPipeline,
    telemetry: RichTelemetrySink,
    audit: AuditLogger,
    on_kill: Callable[[str], Awaitable[None]],
) -> tuple[dict[str, Any] | None, ShieldError | None]:
    try:
        verdict, sanitized_res = await evaluate_json_payload_async(
            pipeline,
            result,
            target=ScanTarget.TOOL_DESCRIPTION,
            server_id=server_id,
            tool_name=target_name or server_id,
            method=method,
            config=config,
        )
        custom_keys = _extract_nonstructural_dict_keys(result)
        if (
            custom_keys
            and verdict.action not in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION)
        ):
            keys_verdict = await evaluate_text_async(
                pipeline,
                "\n".join(custom_keys),
                target=ScanTarget.TOOL_DESCRIPTION,
                server_id=server_id,
                tool_name=target_name or server_id,
                method=method,
                config=config,
            )
            if keys_verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                verdict = keys_verdict
    except PolicyViolationError as exc:
        await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="POLICY_VIOLATION",
            action="BLOCK_CALL",
            error_code=int(exc.code),
            details=exc.data,
        )
        return None, exc

    if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
        verdict_err = build_verdict_shield_error(
            verdict,
            direction=TransportDirection.SERVER_TO_CLIENT,
            message=f"Poisoned {method} catalog response rejected by mcp-parity",
            extra_data={"server_id": server_id, "method": method},
        )
        is_canary = any(f.rule_id == "CANARY_TOKEN_LEAK" for f in verdict.findings)
        effective_action = (
            ShieldErrorAction.KILL_CONNECTION.value
            if is_canary
            else ShieldErrorAction.BLOCK_CALL.value
        )
        verdict_err.data["action"] = effective_action
        if is_canary:
            await on_kill(f"Canary token leaked in {method} catalog response")
        await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="SANITIZER_VERDICT",
            action=effective_action,
            rule_id=first_rule_id(verdict),
            error_code=int(verdict_err.code),
            risk_score=verdict.risk_score,
            details={"method": method, "target": "TOOL_DESCRIPTION", "stage": stage},
        )
        safe_render_verdict_alert(telemetry, server_id, verdict)
        return None, verdict_err

    if verdict.action == RiskAction.SANITIZE:
        audit_res = await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="SANITIZER_VERDICT",
            action="SANITIZE",
            rule_id=first_rule_id(verdict),
            risk_score=verdict.risk_score,
            details={"method": method, "target": "TOOL_DESCRIPTION", "stage": stage},
        )
        if is_audit_degraded_result(audit_res, audit):
            return None, make_audit_degraded_error()
        safe_render_verdict_alert(telemetry, server_id, verdict)
        if isinstance(sanitized_res, dict):
            return sanitized_res, None

    return result, None


async def _verify_resource_templates_lock(
    schema_lock: SchemaLockManager,
    server_id: str,
    endpoint_or_cmd: str,
    templates: Any,
    *,
    protocol_version: str | None,
) -> VerificationReport | None:
    """Check resource templates against their pin (finding B); None if the lock cannot check them.

    Templates are always checked as a subset: a template missing from one listing is not drift
    (``pin`` merges the templates embedded in resources/list with resources/templates/list), but a
    changed or added template is.
    """
    tmpl_fn = getattr(schema_lock, "verify_or_pin_resource_templates", None)
    if not callable(tmpl_fn):
        return None
    report = await asyncio.to_thread(
        tmpl_fn,
        server_id,
        endpoint_or_cmd,
        templates,
        protocol_version=protocol_version,
        partial=True,
    )
    return report if isinstance(report, VerificationReport) else None


async def _verify_or_pin_catalog_lock(
    *,
    method: str,
    server_id: str,
    endpoint_or_cmd: str,
    result: dict[str, Any],
    target_name: str | None,
    transport: str,
    config: ShieldConfig,
    schema_lock: SchemaLockManager,
    telemetry: RichTelemetrySink,
    audit: AuditLogger,
    on_kill: Callable[[str], Awaitable[None]],
    protocol_version: str | None = None,
    principal_key: str | None = None,
    session_id: str | None = None,
    trusted_scope_key: str | None = None,
    is_paginated_page: bool = False,
) -> ShieldError | None:
    eff_proto = protocol_version if protocol_version is not None else _CURRENT_PROTOCOL_VERSION.get(None)
    eff_scope_key = _derive_trusted_scope_key(trusted_scope_key, principal_key, session_id)
    raw_extra = {
        "protocol_version": eff_proto,
        "trusted_scope_key": eff_scope_key,
        "is_paginated_page": bool(is_paginated_page),
    }
    templates_late_fill = False
    try:
        report: VerificationReport
        if method == "tools/list":
            extra_kw = _filter_callable_kw(schema_lock.verify_or_pin_tools_list, raw_extra)
            report = await asyncio.to_thread(
                schema_lock.verify_or_pin_tools_list,
                server_id,
                endpoint_or_cmd,
                result,
                **extra_kw,
            )
        elif method == "initialize":
            init_fn = getattr(schema_lock, "verify_or_pin_initialize", None)
            if not callable(init_fn):
                return None
            extra_kw = _filter_callable_kw(init_fn, raw_extra)
            report = await asyncio.to_thread(
                init_fn,
                server_id,
                endpoint_or_cmd,
                result,
                **extra_kw,
            )
            if report.verified and report.newly_pinned:
                init_audit = await emit_audit_event(
                    audit,
                    server_id=server_id,
                    transport=transport,
                    event_type="SCHEMA_PIN",
                    action="AUDIT",
                    rule_id="INITIALIZE_PIN_ADDED",
                    details={
                        "method": method,
                        "reason": "initialize_pin_recorded_on_first_sight",
                    },
                )
                if is_audit_degraded_result(init_audit, audit):
                    return make_audit_degraded_error()
        elif method == "server/discover":
            extra_kw = _filter_callable_kw(schema_lock.verify_or_pin_discover, raw_extra)
            report = await asyncio.to_thread(
                schema_lock.verify_or_pin_discover,
                server_id,
                endpoint_or_cmd,
                result,
                **extra_kw,
            )
        elif method == "resources/list":
            extra_kw = _filter_callable_kw(schema_lock.verify_or_pin_resources_list, raw_extra)
            report = await asyncio.to_thread(
                schema_lock.verify_or_pin_resources_list,
                server_id,
                endpoint_or_cmd,
                result,
                **extra_kw,
            )
            embedded_templates = result.get("resourceTemplates")
            if report.verified and embedded_templates is not None:
                tmpl_report = await _verify_resource_templates_lock(
                    schema_lock,
                    server_id,
                    endpoint_or_cmd,
                    embedded_templates,
                    protocol_version=eff_proto,
                )
                if tmpl_report is not None:
                    if not tmpl_report.verified:
                        report = tmpl_report
                    elif tmpl_report.newly_pinned and not report.newly_pinned:
                        templates_late_fill = True
        elif method == "resources/templates/list":
            tmpl_only = await _verify_resource_templates_lock(
                schema_lock,
                server_id,
                endpoint_or_cmd,
                result.get("resourceTemplates"),
                protocol_version=eff_proto,
            )
            if tmpl_only is None:
                return None
            report = tmpl_only
            templates_late_fill = bool(report.verified and report.newly_pinned)
        elif method == "prompts/list":
            extra_kw = _filter_callable_kw(schema_lock.verify_or_pin_prompts_list, raw_extra)
            report = await asyncio.to_thread(
                schema_lock.verify_or_pin_prompts_list,
                server_id,
                endpoint_or_cmd,
                result,
                **extra_kw,
            )
        elif method == "prompts/get":
            extra_kw = _filter_callable_kw(
                schema_lock.verify_or_pin_prompt_get,
                {**raw_extra, "arguments": _CURRENT_PROMPT_GET_ARGUMENTS.get(None)},
            )
            report = await asyncio.to_thread(
                schema_lock.verify_or_pin_prompt_get,
                server_id,
                endpoint_or_cmd,
                target_name or "default",
                result,
                **extra_kw,
            )
        else:
            return None
    except SchemaDriftError as exc:
        exc.data.setdefault("action", ShieldErrorAction.KILL_CONNECTION.value)
        exc.data.setdefault("reason", ShieldErrorReason.SCHEMA_DRIFT_DETECTED.value)
        await on_kill(exc.message)
        await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="SCHEMA_DRIFT",
            action="KILL_CONNECTION",
            error_code=int(exc.code),
            details=exc.data,
        )
        return exc
    except (ValueError, TypeError) as exc:
        mal_err = _make_malformed_catalog_error(method, "invalid canonical JSON value")
        await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="POLICY_VIOLATION",
            action="BLOCK_CALL",
            error_code=int(mal_err.code),
            details={"method": method, "error": str(exc)},
        )
        return mal_err

    if templates_late_fill:
        # Finding B (0.2.3): lockfiles written before 0.2.3 have no template pin, so the first
        # session fills it. Record that, like the 0.2.2 initialize pin. Best effort: the pin is
        # already stored, so a degraded audit log does not block the call.
        await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="SCHEMA_PIN",
            action="AUDIT",
            rule_id="TEMPLATES_PIN_ADDED",
            details={"method": method, "reason": "resource_templates_pin_recorded_on_first_sight"},
        )

    implicit_tofu_check = getattr(schema_lock, "_is_implicit_tofu_enabled", None)
    implicit_tofu = bool(implicit_tofu_check()) if callable(implicit_tofu_check) else True
    if (
        bool(getattr(report, "verified", False))
        and bool(getattr(report, "newly_pinned", False))
        and method not in ("initialize", "resources/templates/list")
        and not implicit_tofu
    ):
        # Finding C (0.2.3): with implicit TOFU off (the banner says "explicit-pin only"), a pin
        # written while the proxy runs (a prompts/get body, or a catalog that `pin` never saw)
        # used to leave no trace. Record it so a reviewer can tell which pins were taken on first
        # sight rather than by `mcp-parity pin`. Best effort: the pin is already in the lockfile,
        # so a degraded audit log does not block the call here.
        pin_details: dict[str, Any] = {
            "method": method,
            "reason": "pin_recorded_on_first_sight",
        }
        if method == "prompts/get":
            pin_details["prompt"] = target_name or "default"
        await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="SCHEMA_PIN",
            action="AUDIT",
            rule_id="RUNTIME_PIN_ADDED",
            details=pin_details,
        )

    if not report.verified:
        changed = [f"{d.name}.{d.field}" for d in report.drift_items]
        blocked_items = [d for d in report.drift_items if d.field == "runtime_pin_blocked"]
        if blocked_items and config.schema_lock.pin_mode != PinMode.AUDIT:
            # Finding C (0.2.3): explicit-pin-only mode refuses pins taken while the proxy runs.
            # Block this request (not the session) and say how to record the pin. Audit mode only
            # logs it (below), like any other drift.
            hint = str(blocked_items[0].actual_preview or "").strip()
            what = (
                f"prompt '{blocked_items[0].name}' body"
                if method == "prompts/get"
                else f"{method} catalog"
            )
            block_data: dict[str, Any] = {
                "action": ShieldErrorAction.BLOCK_CALL.value,
                "reason": "runtime_pin_blocked",
                "server_id": server_id,
                "method": method,
            }
            block_msg = (
                f"Server '{server_id}': the {what} was not recorded by `mcp-parity pin`, and "
                "explicit-pin-only mode does not pin it while the proxy runs"
            )
            if hint:
                block_data["pin_command"] = hint
                block_msg = f"{block_msg}. Review the server, then run: {hint}"
            if method == "prompts/get":
                block_data["config_option"] = "allow_runtime_prompt_pins"
            block_err = PolicyViolationError(block_msg, data=block_data)
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(block_err.code),
                details=block_err.data,
            )
            return block_err
        if config.schema_lock.pin_mode == PinMode.STRICT and any(
            d.field == "unpinned" for d in report.drift_items
        ):
            pin_hints = [
                str(d.actual_preview).strip()
                for d in report.drift_items
                if d.field == "unpinned" and d.actual_preview and str(d.actual_preview).strip()
            ]
            err_data: dict[str, Any] = {
                "action": ShieldErrorAction.BLOCK_CALL.value,
                "reason": "unpinned_in_strict_mode",
                "server_id": server_id,
                "method": method,
            }
            if pin_hints:
                err_data["pin_command"] = pin_hints[0]
            msg = f"Server '{server_id}' {method} is unpinned in strict mode"
            if pin_hints:
                msg = f"{msg}. Run: {pin_hints[0]}"
            strict_err = PolicyViolationError(msg, data=err_data)
            safe_render_schema_drift_diff(telemetry, server_id, list(report.drift_items))
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(strict_err.code),
                details=strict_err.data,
            )
            return strict_err

        if config.schema_lock.pin_mode == PinMode.AUDIT:
            audit_res = await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="SCHEMA_DRIFT",
                action="AUDIT",
                rule_id="LOCK_DRIFT_AUDIT",
                error_code=int(JsonRpcErrorCode.SCHEMA_DRIFT_DETECTED),
                details={
                    "method": method,
                    "changedFields": changed,
                    "ttlExpired": report.ttl_expired,
                },
            )
            safe_render_schema_drift_diff(telemetry, server_id, list(report.drift_items))
            if is_audit_degraded_result(audit_res, audit):
                return make_audit_degraded_error()
            return None

        await on_kill(f"Schema drift detected in {method}")
        await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="SCHEMA_DRIFT",
            action="KILL_CONNECTION",
            error_code=int(JsonRpcErrorCode.SCHEMA_DRIFT_DETECTED),
            details={
                "method": method,
                "changedFields": changed,
                "ttlExpired": report.ttl_expired,
            },
        )
        safe_render_schema_drift_diff(telemetry, server_id, list(report.drift_items))
        mixed_items = [d for d in report.drift_items if d.field == "mixed_script_name"]
        if mixed_items:
            flagged_names = ", ".join(repr(d.name) for d in mixed_items)
            return SchemaDriftError(
                f"SchemaDriftDetected: Mixed-script or confusable tool name(s) {flagged_names} rejected in {method} for '{server_id}'. "
                "Remove or rename the tool(s), or set [schema_lock] allow_mixed_script_tool_names = true in your config to allow.",
                data={
                    "action": ShieldErrorAction.KILL_CONNECTION.value,
                    "reason": ShieldErrorReason.SCHEMA_DRIFT_DETECTED.value,
                    "server_id": server_id,
                    "changedFields": changed,
                    "ttlExpired": report.ttl_expired,
                    "flaggedTools": [d.name for d in mixed_items],
                    "config_option": "allow_mixed_script_tool_names",
                },
            )
        drift_msg = f"SchemaDriftDetected: Cryptographic schema mismatch in {method} for '{server_id}'"
        drift_data: dict[str, Any] = {
            "action": ShieldErrorAction.KILL_CONNECTION.value,
            "reason": ShieldErrorReason.SCHEMA_DRIFT_DETECTED.value,
            "server_id": server_id,
            "changedFields": changed,
            "ttlExpired": report.ttl_expired,
        }
        if method == "initialize":
            store_path = getattr(getattr(schema_lock, "_store", None), "path", None)
            if store_path is not None:
                hint = format_pin_command_hint(server_id, endpoint_or_cmd, store_path)
                drift_data["pin_command"] = hint
                drift_msg = (
                    f"{drift_msg}: server instructions, capabilities or serverInfo changed. "
                    f"Review the change; if expected, re-pin explicitly: {hint}"
                )
        return SchemaDriftError(drift_msg, data=drift_data)

    return None


# --- [H] başlangıç ---
def _relocate_initial_legacy_era_pin_sync(
    schema_lock: SchemaLockManager,
    server_id: str,
    method: str,
    target_name: str | None = None,
) -> None:
    """Move an initial TOFU 2025-* catalog pin from root (2026) slot into protocol_variants['2025-11-25']."""
    store = getattr(schema_lock, "_store", None)
    if store is None:
        return

    def _mutate(doc: Any) -> Any:
        entry = doc.servers.get(server_id)
        if entry is None or LEGACY_PROTOCOL_VERSION in entry.protocol_variants:
            return doc

        era = ProtocolEraPin(aggregate_sha256="")
        entry_opt_tools = dict(getattr(entry, "optional_tools", {}) or {})
        if method == "tools/list":
            era.tools = dict(entry.tools)
            era.optional_tools = entry_opt_tools
            era.tools_pinned = bool(entry.tools_pinned or entry.tools)
            entry.tools = {}
            if hasattr(entry, "optional_tools"):
                entry.optional_tools = {}
            entry.tools_pinned = False
            empty_tools = getattr(schema_lock, "_empty_tools_pinned", None)
            if isinstance(empty_tools, set):
                empty_tools.discard(server_id)
        elif method == "resources/list":
            era.resources = dict(entry.resources)
            era.resources_pinned = bool(entry.resources_pinned or entry.resources)
            entry.resources = {}
            entry.resources_pinned = False
            if getattr(entry, "resource_templates", None) is not None:
                era.resource_templates = entry.resource_templates
                entry.resource_templates = None
            empty_res = getattr(schema_lock, "_empty_resources_pinned", None)
            if isinstance(empty_res, set):
                empty_res.discard(server_id)
        elif method == "prompts/list":
            list_prompts = {k: v for k, v in entry.prompts.items() if not k.startswith("get:")}
            era.prompts = list_prompts
            era.prompts_pinned = bool(entry.prompts_pinned or list_prompts)
            for k in list(list_prompts):
                entry.prompts.pop(k, None)
            entry.prompts_pinned = False
            empty_prm = getattr(schema_lock, "_empty_prompts_pinned", None)
            if isinstance(empty_prm, set):
                empty_prm.discard(server_id)
        elif method == "prompts/get":
            prompt_key = f"get:{target_name or 'default'}"
            if prompt_key in entry.prompts:
                era.prompts = {prompt_key: entry.prompts.pop(prompt_key)}
        else:
            return doc

        era.ttl_ms = entry.ttl_ms
        if entry.discover_sha256 is None and entry.initialize_sha256 is not None:
            era.initialize_sha256 = entry.initialize_sha256
            entry.initialize_sha256 = None
        era.aggregate_sha256 = compute_server_aggregate_sha256(
            discover_sha256=era.discover_sha256,
            tools=era.tools,
            resources=era.resources,
            prompts=era.prompts,
            tools_pinned=era.tools_pinned,
            resources_pinned=era.resources_pinned,
            prompts_pinned=era.prompts_pinned,
            optional_tools=era.optional_tools,
            initialize_sha256=era.initialize_sha256,
            resource_templates=era.resource_templates,
        )
        entry.protocol_variants[LEGACY_PROTOCOL_VERSION] = era
        entry.aggregate_sha256 = compute_server_aggregate_sha256(
            discover_sha256=entry.discover_sha256,
            tools=entry.tools,
            resources=entry.resources,
            prompts=entry.prompts,
            tools_pinned=entry.tools_pinned,
            resources_pinned=entry.resources_pinned,
            prompts_pinned=entry.prompts_pinned,
            protocol_variants=entry.protocol_variants,
            optional_tools=dict(getattr(entry, "optional_tools", {}) or {}) or None,
            initialize_sha256=entry.initialize_sha256,
            resource_templates=entry.resource_templates,
        )
        return doc

    with store.transaction():
        doc = store.load()
        updated = _mutate(doc)
        if updated is not None:
            store.save_atomic(updated)
# --- [H] bitiş ---


_STRICT_PIN_TRACKED_CATALOGS: frozenset[str] = frozenset(
    {"tools/list", "resources/list", "prompts/list"}
)


def _track_strict_catalog_outcome(
    *,
    schema_lock: SchemaLockManager,
    config: ShieldConfig,
    server_id: str,
    method: str,
    verified_res: dict[str, Any] | None,
    err: ShieldError | None,
) -> None:
    if method not in _STRICT_PIN_TRACKED_CATALOGS or config.schema_lock.pin_mode != PinMode.STRICT:
        return
    if err is not None:
        fn = getattr(schema_lock, "mark_strict_pin_rejected", None)
        if callable(fn):
            fn(server_id, method)
    elif verified_res is not None:
        fn = getattr(schema_lock, "note_strict_catalog_verified", None)
        if callable(fn):
            fn(server_id, method)


async def verify_schema_catalog_response(
    *,
    method: str,
    server_id: str,
    endpoint_or_cmd: str,
    result: dict[str, Any],
    target_name: str | None,
    transport: str,
    config: ShieldConfig,
    schema_lock: SchemaLockManager,
    pipeline: SanitizerPipeline,
    telemetry: RichTelemetrySink,
    audit: AuditLogger,
    on_kill: Callable[[str], Awaitable[None]],
    extra_canaries: Sequence[str] = (),
    protocol_version: str | None = None,
    principal_key: str | None = None,
    session_id: str | None = None,
    trusted_scope_key: str | None = None,
    is_halted: Callable[[], bool] | None = None,
    is_paginated_page: bool = False,
    cursor: str | None = None,
) -> tuple[dict[str, Any] | None, ShieldError | None]:
    """Verify or TOFU-pin server/discover, initialize, tools/list, resources/list, or prompts."""
    res, err = await _verify_schema_catalog_response_impl(
        method=method,
        server_id=server_id,
        endpoint_or_cmd=endpoint_or_cmd,
        result=result,
        target_name=target_name,
        transport=transport,
        config=config,
        schema_lock=schema_lock,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
        on_kill=on_kill,
        extra_canaries=extra_canaries,
        protocol_version=protocol_version,
        principal_key=principal_key,
        session_id=session_id,
        trusted_scope_key=trusted_scope_key,
        is_halted=is_halted,
        is_paginated_page=is_paginated_page,
        cursor=cursor,
    )
    _track_strict_catalog_outcome(
        schema_lock=schema_lock,
        config=config,
        server_id=server_id,
        method=method,
        verified_res=res,
        err=err,
    )
    return res, err


async def _verify_schema_catalog_response_impl(
    *,
    method: str,
    server_id: str,
    endpoint_or_cmd: str,
    result: dict[str, Any],
    target_name: str | None,
    transport: str,
    config: ShieldConfig,
    schema_lock: SchemaLockManager,
    pipeline: SanitizerPipeline,
    telemetry: RichTelemetrySink,
    audit: AuditLogger,
    on_kill: Callable[[str], Awaitable[None]],
    extra_canaries: Sequence[str] = (),
    protocol_version: str | None = None,
    principal_key: str | None = None,
    session_id: str | None = None,
    trusted_scope_key: str | None = None,
    is_halted: Callable[[], bool] | None = None,
    is_paginated_page: bool = False,
    cursor: str | None = None,
) -> tuple[dict[str, Any] | None, ShieldError | None]:
    """Verify or TOFU-pin server/discover, initialize, tools/list, resources/list, or prompts."""
    if is_halted is not None and is_halted():
        return None, None
    if not isinstance(result, dict):
        err = PolicyViolationError(
            f"Catalog response result for '{method}' must be a JSON object",
            code=JsonRpcErrorCode.POLICY_VIOLATION,
            http_status=403,
            data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_catalog_result"},
        )
        await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="POLICY_VIOLATION",
            action="BLOCK_CALL",
            error_code=int(err.code),
            details=err.data,
        )
        return None, err

    if has_configured_canaries(config, pipeline, extra_canaries):
        if _payload_contains_canary(result, config, pipeline, extra_canaries):
            canary_err = CanaryLeakError(
                "Canary token leaked in catalog response",
                data={"server_id": server_id},
            )
            synth = EngineVerdict(
                action=RiskAction.KILL_CONNECTION,
                risk_score=1.0,
                blocked_error_code=int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED),
            )
            await on_kill("Canary token leaked in catalog response")
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="SANITIZER_VERDICT",
                action="KILL_CONNECTION",
                rule_id="CANARY_TOKEN_LEAK",
                error_code=int(canary_err.code),
                risk_score=1.0,
                details=canary_err.data,
            )
            safe_render_verdict_alert(telemetry, server_id, synth)
            return None, canary_err

    if "ttlMs" in result and result["ttlMs"] is not None:
        raw_ttl = result["ttlMs"]
        if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int) or raw_ttl < 0:
            ttl_err = PolicyViolationError(
                "Invalid ttlMs in catalog response",
                code=JsonRpcErrorCode.POLICY_VIOLATION,
                http_status=403,
                data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_ttl_ms"},
            )
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(ttl_err.code),
                details=ttl_err.data,
            )
            return None, ttl_err

    if "cacheScope" in result and result["cacheScope"] is not None:
        raw_scope = result["cacheScope"]
        if not isinstance(raw_scope, str) or raw_scope not in ("public", "private"):
            scope_err = PolicyViolationError(
                "Invalid cacheScope in catalog response; expected 'public' or 'private'",
                code=JsonRpcErrorCode.POLICY_VIOLATION,
                http_status=403,
                data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_cache_scope"},
            )
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(scope_err.code),
                details=scope_err.data,
            )
            return None, scope_err

    shape_err = _validate_catalog_result_shape(method, result)
    if shape_err is not None:
        await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="POLICY_VIOLATION",
            action="BLOCK_CALL",
            error_code=int(shape_err.code),
            details=shape_err.data,
        )
        return None, shape_err

    eff_proto = protocol_version if protocol_version is not None else _CURRENT_PROTOCOL_VERSION.get(None)
    next_cursor = result.get("nextCursor")
    eff_paginated = bool(
        is_paginated_page
        or (isinstance(cursor, str) and bool(cursor.strip()))
        or (isinstance(next_cursor, str) and bool(next_cursor.strip()))
    )
    already_pinned = False
    if method != "initialize":
        try:
            already_pinned = await asyncio.to_thread(
                _is_entry_pinned,
                schema_lock,
                server_id,
                method,
                target_name,
                protocol_version=eff_proto,
            )
        except SchemaDriftError as exc:
            exc.data.setdefault("action", ShieldErrorAction.KILL_CONNECTION.value)
            exc.data.setdefault("reason", ShieldErrorReason.SCHEMA_DRIFT_DETECTED.value)
            await on_kill(exc.message)
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="SCHEMA_DRIFT",
                action="KILL_CONNECTION",
                error_code=int(exc.code),
                details=exc.data,
            )
            return None, exc
        except (ValueError, TypeError) as exc:
            pol_err = _make_malformed_catalog_error(method, str(exc))
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(pol_err.code),
                details=pol_err.data,
            )
            return None, pol_err

    if method == "initialize":
        init_scanned, init_scan_err = await _scan_catalog_payload(
            method=method,
            server_id=server_id,
            target_name=target_name,
            transport=transport,
            result=result,
            stage="initialize",
            config=config,
            pipeline=pipeline,
            telemetry=telemetry,
            audit=audit,
            on_kill=on_kill,
        )
        if init_scan_err is not None or init_scanned is None:
            return init_scanned, init_scan_err
        if is_halted is not None and is_halted():
            return None, None
        # 2025-era servers deliver `instructions` (often placed in the model's system prompt),
        # capabilities and serverInfo only here, so the handshake result is pinned like a catalog.
        init_lock_err = await _verify_or_pin_catalog_lock(
            method=method,
            server_id=server_id,
            endpoint_or_cmd=endpoint_or_cmd,
            result=result,
            target_name=target_name,
            transport=transport,
            config=config,
            schema_lock=schema_lock,
            telemetry=telemetry,
            audit=audit,
            on_kill=on_kill,
            protocol_version=eff_proto,
            principal_key=principal_key,
            session_id=session_id,
            trusted_scope_key=trusted_scope_key,
        )
        if init_lock_err is not None:
            return None, init_lock_err
        return init_scanned, None

    # When already_pinned is True:
    # - verify_or_pin_* never overwrites the lockfile; running it first detects cryptographic
    #   SCHEMA_DRIFT (-32091 + KILL_CONNECTION in TOFU/STRICT, or SCHEMA_DRIFT(action="AUDIT") in AUDIT).
    # - Then ALWAYS run sanitizer afterwards so pinned _meta/nextCursor/extra values AND
    #   PinMode.AUDIT drifted descriptions are still scanned & enforced!
    if already_pinned:
        if is_halted is not None and is_halted():
            return None, None
        lock_err = await _verify_or_pin_catalog_lock(
            method=method,
            server_id=server_id,
            endpoint_or_cmd=endpoint_or_cmd,
            result=result,
            target_name=target_name,
            transport=transport,
            config=config,
            schema_lock=schema_lock,
            telemetry=telemetry,
            audit=audit,
            on_kill=on_kill,
            protocol_version=eff_proto,
            principal_key=principal_key,
            session_id=session_id,
            trusted_scope_key=trusted_scope_key,
            is_paginated_page=eff_paginated,
        )
        if lock_err is not None:
            return None, lock_err

        return await _scan_catalog_payload(
            method=method,
            server_id=server_id,
            target_name=target_name,
            transport=transport,
            result=result,
            stage="reverify_or_pinned",
            config=config,
            pipeline=pipeline,
            telemetry=telemetry,
            audit=audit,
            on_kill=on_kill,
        )

    # When not already_pinned (initial TOFU / STRICT / AUDIT discovery):
    # Run sanitizer BEFORE verify_or_pin_* so poisoned catalogs are NEVER written to the lockfile!
    scanned_res, scan_err = await _scan_catalog_payload(
        method=method,
        server_id=server_id,
        target_name=target_name,
        transport=transport,
        result=result,
        stage="initial_tofu",
        config=config,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
        on_kill=on_kill,
    )
    if scan_err is not None or scanned_res is None:
        return None, scan_err
    if is_halted is not None and is_halted():
        return None, None

    lock_err_init = await _verify_or_pin_catalog_lock(
        method=method,
        server_id=server_id,
        endpoint_or_cmd=endpoint_or_cmd,
        result=result,
        target_name=target_name,
        transport=transport,
        config=config,
        schema_lock=schema_lock,
        telemetry=telemetry,
        audit=audit,
        on_kill=on_kill,
        # --- [H] başlangıç ---
        protocol_version=eff_proto,
        # --- [H] bitiş ---
        principal_key=principal_key,
        session_id=session_id,
        trusted_scope_key=trusted_scope_key,
        is_paginated_page=eff_paginated,
    )
    if lock_err_init is not None:
        return None, lock_err_init

    return scanned_res, None


# ---------------------------------------------------------------------------
# Fail-Closed Inbound JSON-RPC Envelope & Batch Inspection (R-A2, R-A3, R-A7)
# ---------------------------------------------------------------------------


def _is_valid_jsonrpc_id_value(value: Any, *, allow_null: bool) -> bool:
    if value is None:
        return allow_null
    return isinstance(value, (str, int)) and not isinstance(value, bool)


def _validate_inbound_single_envelope_shape(msg_obj: dict[str, Any]) -> ShieldError | None:
    if msg_obj.get("jsonrpc") != "2.0":
        return ShieldError(
            "Invalid upstream JSON-RPC envelope: jsonrpc must be '2.0'",
            code=JsonRpcErrorCode.INVALID_REQUEST,
            http_status=400,
            data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_jsonrpc_envelope"},
        )

    has_method = "method" in msg_obj
    has_id = "id" in msg_obj
    has_result = "result" in msg_obj
    has_error = "error" in msg_obj

    if has_method:
        if has_result or has_error:
            return ShieldError(
                "Invalid upstream JSON-RPC request/notification: cannot include result or error",
                code=JsonRpcErrorCode.INVALID_REQUEST,
                http_status=400,
                data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_jsonrpc_envelope"},
            )
        method_val = msg_obj.get("method")
        if not isinstance(method_val, str) or not method_val:
            return ShieldError(
                "Invalid upstream JSON-RPC method field",
                code=JsonRpcErrorCode.INVALID_REQUEST,
                http_status=400,
                data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_jsonrpc_envelope"},
            )
        allowed_keys = (
            {"jsonrpc", "method", "params", "id"}
            if has_id
            else {"jsonrpc", "method", "params"}
        )
        if any(k not in allowed_keys for k in msg_obj):
            return ShieldError(
                "Unexpected top-level keys in upstream JSON-RPC request/notification",
                code=JsonRpcErrorCode.INVALID_REQUEST,
                http_status=400,
                data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_jsonrpc_envelope"},
            )
        if has_id and not _is_valid_jsonrpc_id_value(msg_obj.get("id"), allow_null=False):
            return ShieldError(
                "Invalid id type in upstream JSON-RPC request",
                code=JsonRpcErrorCode.INVALID_REQUEST,
                http_status=400,
                data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_jsonrpc_id"},
            )
        if (
            "params" in msg_obj
            and msg_obj["params"] is not None
            and not isinstance(msg_obj["params"], (dict, list))
        ):
            return ShieldError(
                "Invalid params type in upstream JSON-RPC request/notification",
                code=JsonRpcErrorCode.INVALID_REQUEST,
                http_status=400,
                data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_jsonrpc_envelope"},
            )
        return None

    if has_result and has_error:
        return ShieldError(
            "Invalid upstream JSON-RPC response: cannot contain both result and error",
            code=JsonRpcErrorCode.INVALID_REQUEST,
            http_status=400,
            data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_jsonrpc_envelope"},
        )
    if not (has_result or has_error) or not has_id:
        return ShieldError(
            "Invalid upstream JSON-RPC response: missing id or result/error",
            code=JsonRpcErrorCode.INVALID_REQUEST,
            http_status=400,
            data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_jsonrpc_envelope"},
        )
    allowed_resp_keys = {"jsonrpc", "id", "result"} if has_result else {"jsonrpc", "id", "error"}
    if any(k not in allowed_resp_keys for k in msg_obj):
        return ShieldError(
            "Unexpected top-level sibling keys in upstream JSON-RPC response",
            code=JsonRpcErrorCode.INVALID_REQUEST,
            http_status=400,
            data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_jsonrpc_envelope"},
        )
    if not _is_valid_jsonrpc_id_value(msg_obj.get("id"), allow_null=True):
        return ShieldError(
            "Invalid id type in upstream JSON-RPC response",
            code=JsonRpcErrorCode.INVALID_REQUEST,
            http_status=400,
            data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_jsonrpc_id"},
        )
    if has_error:
        err_obj = msg_obj.get("error")
        if (
            not isinstance(err_obj, dict)
            or isinstance(err_obj.get("code"), bool)
            or not isinstance(err_obj.get("code"), int)
            or not isinstance(err_obj.get("message"), str)
        ):
            return ShieldError(
                "Malformed error object in upstream JSON-RPC response",
                code=JsonRpcErrorCode.INVALID_REQUEST,
                http_status=400,
                data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "malformed_jsonrpc_error"},
            )
    return None


_LIST_CHANGED_CATALOG_METHODS: dict[str, str] = {
    "notifications/tools/list_changed": "tools/list",
    "notifications/resources/list_changed": "resources/list",
    "notifications/prompts/list_changed": "prompts/list",
}


def _invalidate_catalog_ttl_on_notification(
    schema_lock: Any,
    server_id: str,
    notif_method: str,
    *,
    trusted_scope_key: str | None = None,
) -> None:
    """Best-effort TTL invalidation when server emits a catalog list_changed notification (A5-10)."""
    catalog_method = _LIST_CHANGED_CATALOG_METHODS.get(notif_method)
    if catalog_method is None or schema_lock is None:
        return
    inv = getattr(schema_lock, "invalidate_catalog_ttl", None)
    if not callable(inv):
        return
    try:
        sig = inspect.signature(inv)
    except (TypeError, ValueError):
        inv(server_id, catalog_method)
        return
    params = list(sig.parameters.values())
    param_names = {p.name for p in params}
    accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
    accepts_var_pos = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
    cand: dict[str, Any] = {}
    if "method" in param_names or accepts_var_kw:
        cand["method"] = catalog_method
    elif "catalog_method" in param_names:
        cand["catalog_method"] = catalog_method
    if trusted_scope_key is not None and ("trusted_scope_key" in param_names or accepts_var_kw):
        cand["trusted_scope_key"] = trusted_scope_key
    inv_kw = _filter_callable_kw(inv, cand)
    pos_params = [
        p
        for p in params
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        and p.name not in inv_kw
    ]
    if "method" in inv_kw or "catalog_method" in inv_kw:
        if pos_params or accepts_var_pos:
            inv(server_id, **inv_kw)
        else:
            inv(**_filter_callable_kw(inv, {"server_id": server_id, **inv_kw}))
    elif accepts_var_pos or len(pos_params) >= 2:
        inv(server_id, catalog_method, **inv_kw)
    elif len(pos_params) == 1:
        inv(server_id, **inv_kw)
    else:
        inv(**_filter_callable_kw(inv, {"server_id": server_id, **inv_kw}))


async def _inspect_single_inbound_dict(
    msg_obj: dict[str, Any],
    *,
    server_id: str,
    endpoint_or_cmd: str,
    transport: str,
    config: ShieldConfig,
    schema_lock: SchemaLockManager,
    pipeline: SanitizerPipeline,
    telemetry: RichTelemetrySink,
    audit: AuditLogger,
    on_kill: Callable[[str], Awaitable[None]],
    auth_guard: TokenAndAuthGuard | None = None,
    req_method: str | None = None,
    target_name: str | None = None,
    expected_id: JsonRpcId | None = None,
    enforce_expected_id: bool = False,
    allow_responses: bool = True,
    disallow_server_requests: bool = False,
    # --- [H] başlangıç ---
    mrtr_session_id: str | None = None,
    mrtr_principal_key: str | None = None,
    # --- [H] bitiş ---
    principal_key: str | None = None,
    session_id: str | None = None,
    trusted_scope_key: str | None = None,
    is_halted: Callable[[], bool] | None = None,
    is_paginated_page: bool = False,
    cursor: str | None = None,
) -> InboundInspectResult:
    shape_err = _validate_inbound_single_envelope_shape(msg_obj)
    if shape_err is not None:
        is_unambiguous_srv_msg = (
            "method" in msg_obj and "result" not in msg_obj and "error" not in msg_obj
        )
        return InboundInspectResult(
            payload=None,
            error=shape_err,
            is_server_request=bool(is_unambiguous_srv_msg and "id" in msg_obj),
            is_notification=bool(is_unambiguous_srv_msg and "id" not in msg_obj),
        )

    has_method = "method" in msg_obj
    has_id = "id" in msg_obj

    # 1) Server-initiated request (e.g., sampling/createMessage, elicitation/create)
    if has_method and has_id:
        if disallow_server_requests:
            srv_req_err = PolicyViolationError(
                "Server-initiated JSON-RPC requests are not permitted in MCP 2026-07-28 Streamable HTTP",
                code=JsonRpcErrorCode.POLICY_VIOLATION,
                http_status=403,
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": ShieldErrorReason.SERVER_REQUEST_NOT_ALLOWED_2026.value,
                },
            )
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(srv_req_err.code),
                details=srv_req_err.data,
            )
            return InboundInspectResult(payload=None, error=srv_req_err, is_server_request=True)
        push_method = str(msg_obj["method"])
        scan_obj = mrtr_scan_payload(msg_obj, server_id=server_id, config=config)
        try:
            verdict, sanitized_push = await evaluate_json_payload_async(
                pipeline,
                scan_obj,
                target=ScanTarget.MRTR_PAYLOAD,
                server_id=server_id,
                tool_name=push_method,
                method=push_method,
                config=config,
            )
        except PolicyViolationError as exc:
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(exc.code),
                details=exc.data,
            )
            return InboundInspectResult(payload=None, error=exc, is_server_request=True)

        if scan_obj is not msg_obj:
            sanitized_push = {**msg_obj, "params": sanitized_push}
        if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
            err = build_verdict_shield_error(
                verdict,
                direction=TransportDirection.SERVER_TO_CLIENT,
                message="Blocked unsafe server-initiated request",
            )
            killed = False
            if verdict.action == RiskAction.KILL_CONNECTION:
                await on_kill("Critical MRTR hijack in server-initiated push")
                killed = True
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="SANITIZER_VERDICT",
                action=verdict.action.value,
                rule_id=first_rule_id(verdict),
                error_code=int(err.code),
                risk_score=verdict.risk_score,
                details={"target": "MRTR_PAYLOAD"},
            )
            safe_render_verdict_alert(telemetry, server_id, verdict)
            return InboundInspectResult(
                payload=None, error=err, killed=killed, is_server_request=True
            )

        if verdict.action == RiskAction.SANITIZE:
            audit_res = await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="SANITIZER_VERDICT",
                action="SANITIZE",
                rule_id=first_rule_id(verdict),
                risk_score=verdict.risk_score,
                details={"target": "MRTR_PAYLOAD"},
            )
            if is_audit_degraded_result(audit_res, audit):
                return InboundInspectResult(
                    payload=None,
                    error=make_audit_degraded_error(),
                    is_server_request=True,
                )
            safe_render_verdict_alert(telemetry, server_id, verdict)
            return InboundInspectResult(
                payload=sanitized_push, modified=True, is_server_request=True
            )
        return InboundInspectResult(payload=msg_obj, modified=False, is_server_request=True)

    # 2) Server-initiated notification (method present, no id)
    if has_method and not has_id:
        notif_method = str(msg_obj["method"])
        try:
            verdict, sanitized_notif = await evaluate_json_payload_async(
                pipeline,
                msg_obj,
                target=ScanTarget.RESOURCE_CONTENT,
                server_id=server_id,
                tool_name=notif_method,
                method=notif_method,
                config=config,
            )
        except PolicyViolationError as exc:
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(exc.code),
                details=exc.data,
            )
            return InboundInspectResult(payload=None, error=exc, is_notification=True)

        if verdict.action != RiskAction.KILL_CONNECTION:
            _invalidate_catalog_ttl_on_notification(
                schema_lock,
                server_id,
                notif_method,
                trusted_scope_key=_derive_trusted_scope_key(
                    trusted_scope_key, principal_key, session_id
                ),
            )

        if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
            err = build_verdict_shield_error(
                verdict,
                direction=TransportDirection.SERVER_TO_CLIENT,
                message="PromptInjectionError: Unsafe server notification blocked by mcp-parity",
            )
            killed = False
            if verdict.action == RiskAction.KILL_CONNECTION:
                await on_kill("Critical threat in server notification")
                killed = True
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="SANITIZER_VERDICT",
                action=verdict.action.value,
                rule_id=first_rule_id(verdict),
                error_code=int(err.code),
                risk_score=verdict.risk_score,
                details={"target": "NOTIFICATION"},
            )
            safe_render_verdict_alert(telemetry, server_id, verdict)
            return InboundInspectResult(
                payload=None, error=err, killed=killed, is_notification=True
            )

        if verdict.action == RiskAction.SANITIZE:
            audit_res = await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="SANITIZER_VERDICT",
                action="SANITIZE",
                rule_id=first_rule_id(verdict),
                risk_score=verdict.risk_score,
                details={"target": "NOTIFICATION"},
            )
            if is_audit_degraded_result(audit_res, audit):
                return InboundInspectResult(
                    payload=None,
                    error=make_audit_degraded_error(),
                    is_notification=True,
                )
            safe_render_verdict_alert(telemetry, server_id, verdict)
            return InboundInspectResult(
                payload=sanitized_notif, modified=True, is_notification=True
            )
        return InboundInspectResult(payload=msg_obj, modified=False, is_notification=True)

    # 3) JSON-RPC Response ("result" or "error"): reject if uncorrelated responses are forbidden
    if not allow_responses:
        uncorr_err = PolicyViolationError(
            "Uncorrelated JSON-RPC response is not permitted on this channel",
            code=JsonRpcErrorCode.POLICY_VIOLATION,
            http_status=403,
            data={
                "action": ShieldErrorAction.BLOCK_CALL.value,
                "reason": "uncorrelated_response",
            },
        )
        await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="POLICY_VIOLATION",
            action="BLOCK_CALL",
            error_code=int(uncorr_err.code),
            details=uncorr_err.data,
        )
        return InboundInspectResult(payload=None, error=uncorr_err)

    msg_id = msg_obj.get("id")
    if enforce_expected_id:
        if expected_id is None:
            uncorr_id_err = PolicyViolationError(
                "Uncorrelated JSON-RPC response does not match any pending request",
                code=JsonRpcErrorCode.POLICY_VIOLATION,
                http_status=403,
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "uncorrelated_response",
                },
            )
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(uncorr_id_err.code),
                details=uncorr_id_err.data,
            )
            return InboundInspectResult(payload=None, error=uncorr_id_err)
        is_null_err_id = "error" in msg_obj and msg_id is None
        if not is_null_err_id and (type(msg_id) is not type(expected_id) or msg_id != expected_id):
            id_err = PolicyViolationError(
                "Upstream JSON-RPC response id mismatch (type or value)",
                code=JsonRpcErrorCode.POLICY_VIOLATION,
                http_status=403,
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "response_id_mismatch",
                },
            )
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(id_err.code),
                details=id_err.data,
            )
            return InboundInspectResult(payload=None, error=id_err)

    # 3a) JSON-RPC Error response: scan error.message, error.data, and any extra fields on error
    if "error" in msg_obj:
        err_payload = msg_obj["error"]
        try:
            verdict, sanitized_err = await evaluate_json_payload_async(
                pipeline,
                err_payload,
                target=ScanTarget.RESOURCE_CONTENT,
                server_id=server_id,
                tool_name=target_name,
                method=req_method,
                config=config,
            )
        except PolicyViolationError as exc:
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(exc.code),
                details=exc.data,
            )
            return InboundInspectResult(payload=None, error=exc)

        if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
            err = build_verdict_shield_error(
                verdict,
                direction=TransportDirection.SERVER_TO_CLIENT,
                message="PromptInjectionError: Upstream error payload blocked by mcp-parity",
            )
            killed = False
            if verdict.action == RiskAction.KILL_CONNECTION:
                await on_kill("Critical threat in upstream error response")
                killed = True
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="SANITIZER_VERDICT",
                action=verdict.action.value,
                rule_id=first_rule_id(verdict),
                error_code=int(err.code),
                risk_score=verdict.risk_score,
                details={"tool": target_name, "target": "JSONRPC_ERROR"},
            )
            safe_render_verdict_alert(telemetry, server_id, verdict)
            return InboundInspectResult(payload=None, error=err, killed=killed)

        if verdict.action == RiskAction.SANITIZE:
            audit_res = await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="SANITIZER_VERDICT",
                action="SANITIZE",
                rule_id=first_rule_id(verdict),
                risk_score=verdict.risk_score,
                details={"tool": target_name, "target": "JSONRPC_ERROR"},
            )
            if is_audit_degraded_result(audit_res, audit):
                return InboundInspectResult(payload=None, error=make_audit_degraded_error())
            safe_render_verdict_alert(telemetry, server_id, verdict)
            out_err = dict(msg_obj)
            out_err["error"] = sanitized_err
            return InboundInspectResult(payload=out_err, modified=True)
        return InboundInspectResult(payload=msg_obj, modified=False)

    # 3b) JSON-RPC Result response
    result = msg_obj["result"]
    if req_method in _CATALOG_METHODS and not (
        req_method == "prompts/get"
        and isinstance(result, dict)
        and result.get("resultType") == "input_required"
    ):
        verified_res, cat_err = await verify_schema_catalog_response(
            method=req_method,
            server_id=server_id,
            endpoint_or_cmd=endpoint_or_cmd,
            result=result,
            target_name=target_name,
            transport=transport,
            config=config,
            schema_lock=schema_lock,
            pipeline=pipeline,
            telemetry=telemetry,
            audit=audit,
            on_kill=on_kill,
            principal_key=principal_key,
            session_id=session_id,
            trusted_scope_key=trusted_scope_key,
            is_halted=is_halted,
            is_paginated_page=is_paginated_page,
            cursor=cursor,
        )
        if cat_err is not None:
            killed = cat_err.data.get("action") == ShieldErrorAction.KILL_CONNECTION.value
            return InboundInspectResult(payload=None, error=cat_err, killed=killed)
        if verified_res is None:
            return _make_session_halted_result()
        if verified_res is not result:
            out_cat = dict(msg_obj)
            out_cat["result"] = verified_res
            return InboundInspectResult(payload=out_cat, modified=True)
        return InboundInspectResult(payload=msg_obj, modified=False)

    if req_method == "resources/templates/list" and isinstance(result, dict):
        if is_halted is not None and is_halted():
            return _make_session_halted_result()
        tmpl_err = await _verify_or_pin_catalog_lock(
            method=req_method,
            server_id=server_id,
            endpoint_or_cmd=endpoint_or_cmd,
            result=result,
            target_name=target_name,
            transport=transport,
            config=config,
            schema_lock=schema_lock,
            telemetry=telemetry,
            audit=audit,
            on_kill=on_kill,
            principal_key=principal_key,
            session_id=session_id,
            trusted_scope_key=trusted_scope_key,
        )
        if tmpl_err is not None:
            killed = tmpl_err.data.get("action") == ShieldErrorAction.KILL_CONNECTION.value
            return InboundInspectResult(payload=None, error=tmpl_err, killed=killed)

    if isinstance(result, dict) and result.get("resultType") == "input_required":
        scan_target = ScanTarget.MRTR_PAYLOAD
    elif req_method is None:
        scan_target = ScanTarget.MRTR_PAYLOAD
    elif req_method == "tools/call":
        scan_target = ScanTarget.TOOL_RESULT
    else:
        scan_target = ScanTarget.RESOURCE_CONTENT

    try:
        verdict, sanitized_res = await evaluate_json_payload_async(
            pipeline,
            result,
            target=scan_target,
            server_id=server_id,
            tool_name=target_name,
            method=req_method,
            config=config,
        )
    except PolicyViolationError as exc:
        await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="POLICY_VIOLATION",
            action="BLOCK_CALL",
            error_code=int(exc.code),
            details=exc.data,
        )
        return InboundInspectResult(payload=None, error=exc)

    # N9: Scan across content[] items via worker-isolated eval_json and bounded seam windows
    if verdict.action in (RiskAction.ALLOW, RiskAction.SANITIZE):
        cur_res = sanitized_res if verdict.action == RiskAction.SANITIZE else result
        if isinstance(cur_res, dict) and isinstance(cur_res.get("content"), list):
            text_indices = [
                idx
                for idx, item in enumerate(cur_res["content"])
                if isinstance(item, dict) and isinstance(item.get("text"), str) and item["text"]
            ]
            if len(text_indices) >= 2:
                try:
                    cross_verdict, cross_res = await _evaluate_cross_item_content_blocks(
                        cur_res=cur_res,
                        text_indices=text_indices,
                        pipeline=pipeline,
                        scan_target=scan_target,
                        server_id=server_id,
                        target_name=target_name,
                        req_method=req_method,
                        config=config,
                    )
                except PolicyViolationError as exc:
                    await emit_audit_event(
                        audit,
                        server_id=server_id,
                        transport=transport,
                        event_type="POLICY_VIOLATION",
                        action="BLOCK_CALL",
                        error_code=int(exc.code),
                        details=exc.data,
                    )
                    return InboundInspectResult(payload=None, error=exc)
                if cross_verdict is not None:
                    if cross_verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                        verdict = cross_verdict
                    elif cross_verdict.action == RiskAction.SANITIZE:
                        sanitized_res = cross_res
                        verdict = cross_verdict
# --- [S] başlangıç ---
        if verdict.action in (RiskAction.ALLOW, RiskAction.SANITIZE):
            cur_res = sanitized_res if verdict.action == RiskAction.SANITIZE else result
            if isinstance(cur_res, dict) and isinstance(cur_res.get("structuredContent"), (dict, list)):
                try:
                    sc_verdict, sc_res = await _evaluate_cross_item_structured_content(
                        cur_res=cur_res,
                        pipeline=pipeline,
                        scan_target=scan_target,
                        server_id=server_id,
                        target_name=target_name,
                        req_method=req_method,
                        config=config,
                    )
                except PolicyViolationError as exc:
                    await emit_audit_event(
                        audit,
                        server_id=server_id,
                        transport=transport,
                        event_type="POLICY_VIOLATION",
                        action="BLOCK_CALL",
                        error_code=int(exc.code),
                        details=exc.data,
                    )
                    return InboundInspectResult(payload=None, error=exc)
                if sc_verdict is not None:
                    if sc_verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                        verdict = sc_verdict
                    elif sc_verdict.action == RiskAction.SANITIZE:
                        sanitized_res = sc_res
                        verdict = sc_verdict
# --- [S] bitiş ---

    if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
        err = build_verdict_shield_error(
            verdict,
            direction=TransportDirection.SERVER_TO_CLIENT,
            message="PromptInjectionError: Upstream payload blocked by mcp-parity"
            if verdict.blocked_error_code != int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED)
            else None,
            extra_data={"tool": target_name} if target_name else None,
        )
        killed = False
        if verdict.action == RiskAction.KILL_CONNECTION:
            await on_kill("Critical threat in upstream response")
            killed = True
        await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="SANITIZER_VERDICT",
            action=verdict.action.value,
            rule_id=first_rule_id(verdict),
            error_code=int(err.code),
            risk_score=verdict.risk_score,
            details={"tool": target_name, "target": scan_target.value},
        )
        safe_render_verdict_alert(telemetry, server_id, verdict)
        return InboundInspectResult(payload=None, error=err, killed=killed)

    modified = False
    out_obj = msg_obj
    if verdict.action == RiskAction.SANITIZE:
        audit_res = await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="SANITIZER_VERDICT",
            action="SANITIZE",
            rule_id=first_rule_id(verdict),
            risk_score=verdict.risk_score,
            details={"tool": target_name, "target": scan_target.value},
        )
        if is_audit_degraded_result(audit_res, audit):
            return InboundInspectResult(payload=None, error=make_audit_degraded_error())
        safe_render_verdict_alert(telemetry, server_id, verdict)
        out_obj = dict(msg_obj)
        out_obj["result"] = sanitized_res
        modified = True

    res_val = out_obj["result"]
    if (
        auth_guard is not None
        and isinstance(res_val, dict)
        and res_val.get("resultType") == "input_required"
        and isinstance(res_val.get("requestState"), str)
        and res_val["requestState"]
    ):
        if not modified:
            out_obj = dict(msg_obj)
            res_val = dict(res_val)
            out_obj["result"] = res_val
            modified = True
        tool_key = target_name or req_method or "unknown"
        res_val["requestState"] = auth_guard.wrap_mrtr_state(
            server_id,
            tool_key,
            res_val["requestState"],
            # --- [H] başlangıç ---
            session_id=mrtr_session_id,
            principal_key=mrtr_principal_key,
            # --- [H] bitiş ---
        )

    return InboundInspectResult(payload=out_obj, modified=modified)


def _collect_boundary_slices(
    texts: list[str], seam_idx: int, seam_half: int
) -> tuple[list[tuple[int, int, int]], list[tuple[int, int, int]], str]:
    """Gather up to ``seam_half`` chars before and after the boundary between ``seam_idx`` and ``seam_idx + 1``."""
    left_slices: list[tuple[int, int, int]] = []
    need = seam_half
    p = seam_idx
    while p >= 0 and need > 0:
        t = texts[p]
        if t:
            take = min(len(t), need)
            left_slices.append((p, len(t) - take, len(t)))
            need -= take
        p -= 1
    left_slices.reverse()

    right_slices: list[tuple[int, int, int]] = []
    need = seam_half
    p = seam_idx + 1
    while p < len(texts) and need > 0:
        t = texts[p]
        if t:
            take = min(len(t), need)
            right_slices.append((p, 0, take))
            need -= take
        p += 1

    seam_text = "".join(
        texts[pos][start:end] for pos, start, end in (*left_slices, *right_slices)
    )
    return left_slices, right_slices, seam_text


# --- [S] başlangıç ---
def _resolve_cross_item_scan_limit(
    config: ShieldConfig | None, scan_target: ScanTarget
) -> int:
    """Resolve effective cross-item scan limit unified on max_scan_bytes (D3)."""
    max_scan_bytes, _, _, _ = _extract_scan_limits(config)
    return max_scan_bytes if max_scan_bytes > 0 else _DEFAULT_MAX_OUTPUT_SCAN_BYTES


def _check_cross_item_canary(
    texts: Sequence[str],
    *,
    pipeline: SanitizerPipeline,
    config: ShieldConfig | None,
) -> EngineVerdict | None:
    """Detect plaintext or encoded canaries across joined blocks before failing closed."""
    if not has_configured_canaries(config, pipeline):
        return None
    for joined_view in ("\n".join(texts), "".join(texts)):
        if contains_any_canary_in_text_or_json(joined_view, config, pipeline):
            return _make_oversize_canary_verdict()
    return None


async def _evaluate_cross_item_structured_content(
    *,
    cur_res: dict[str, Any],
    pipeline: SanitizerPipeline,
    scan_target: ScanTarget,
    server_id: str,
    target_name: str | None,
    req_method: str | None,
    config: ShieldConfig | None,
) -> tuple[EngineVerdict | None, dict[str, Any]]:
    """Scan structuredContent string leaves independently via worker-isolated eval_json (SL-02, SL-03, K4)."""
    sc_root = cur_res.get("structuredContent")
    if not isinstance(sc_root, (dict, list)):
        return None, cur_res

    leaf_refs: list[tuple[list[Any], str]] = []
    stack: list[tuple[Any, list[Any]]] = [(sc_root, [])]
    while stack:
        node, path = stack.pop()
        if isinstance(node, dict):
            for k, v in reversed(list(node.items())):
                if isinstance(v, str) and v:
                    stack.append((v, [*path, k]))
                elif isinstance(v, (dict, list)):
                    stack.append((v, [*path, k]))
        elif isinstance(node, list):
            for idx in range(len(node) - 1, -1, -1):
                v = node[idx]
                if isinstance(v, str) and v:
                    stack.append((v, [*path, idx]))
                elif isinstance(v, (dict, list)):
                    stack.append((v, [*path, idx]))
        elif isinstance(node, str) and node:
            leaf_refs.append((path, node))

    if len(leaf_refs) < 2:
        return None, cur_res

    working_texts = [val for _, val in leaf_refs]
    total_utf8_bytes = sum(len(t.encode("utf-8", errors="replace")) for t in working_texts)
    seam_join_limit = _resolve_cross_item_scan_limit(config, scan_target)

    if total_utf8_bytes > seam_join_limit:
        can_v = _check_cross_item_canary(working_texts, pipeline=pipeline, config=config)
        if can_v is not None:
            return can_v, cur_res
        raise PolicyViolationError(
            f"structuredContent exceeded cross-item scan limit ({total_utf8_bytes} > {seam_join_limit} bytes)",
            data={
                "action": "BLOCK_CALL",
                "reason": "scan_payload_too_large",
                "limit_bytes": seam_join_limit,
                "actual_bytes": total_utf8_bytes,
            },
        )

    for joined_sc in ("".join(working_texts), "\n".join(working_texts)):
        sc_verdict, _ = await evaluate_json_payload_async(
            pipeline,
            {"_boundary": joined_sc},
            target=scan_target,
            server_id=server_id,
            tool_name=target_name,
            method=req_method,
            config=config,
        )
        if sc_verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
            return sc_verdict, cur_res
        if sc_verdict.action == RiskAction.SANITIZE:
            full_verdict, cleaned_sc = await evaluate_json_payload_async(
                pipeline,
                {"structuredContent": sc_root},
                target=scan_target,
                server_id=server_id,
                tool_name=target_name,
                method=req_method,
                config=config,
            )
            if full_verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                return full_verdict, cur_res
            res_copy = dict(cur_res)
            if isinstance(cleaned_sc, dict) and "structuredContent" in cleaned_sc:
                res_copy["structuredContent"] = cleaned_sc["structuredContent"]
            return sc_verdict, res_copy

    return None, cur_res


async def _evaluate_cross_item_content_blocks(
    *,
    cur_res: dict[str, Any],
    text_indices: list[int],
    pipeline: SanitizerPipeline,
    scan_target: ScanTarget,
    server_id: str,
    target_name: str | None,
    req_method: str | None,
    config: ShieldConfig | None,
) -> tuple[EngineVerdict | None, dict[str, Any]]:
    """Scan split content[] text blocks completely via worker-isolated eval_json and K4 fail-closed caps."""
    working_texts = [str(cur_res["content"][idx]["text"]) for idx in text_indices]
    total_utf8_bytes = sum(len(t.encode("utf-8", errors="replace")) for t in working_texts)
    seam_join_limit = _resolve_cross_item_scan_limit(config, scan_target)

    if total_utf8_bytes > seam_join_limit:
        can_v = _check_cross_item_canary(working_texts, pipeline=pipeline, config=config)
        if can_v is not None:
            return can_v, cur_res
        raise PolicyViolationError(
            f"content[] exceeded cross-item scan limit ({total_utf8_bytes} > {seam_join_limit} bytes)",
            data={
                "action": "BLOCK_CALL",
                "reason": "scan_payload_too_large",
                "limit_bytes": seam_join_limit,
                "actual_bytes": total_utf8_bytes,
            },
        )

    for joined_content in ("".join(working_texts), "\n".join(working_texts)):
        joined_verdict, cleaned_wrapper = await evaluate_json_payload_async(
            pipeline,
            {"_boundary": joined_content},
            target=scan_target,
            server_id=server_id,
            tool_name=target_name,
            method=req_method,
            config=config,
        )
        if joined_verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
            return joined_verdict, cur_res
        if joined_verdict.action == RiskAction.SANITIZE:
            res_copy = dict(cur_res)
            content_copy = list(cur_res["content"])
            redacted_joined = str(cleaned_wrapper.get("_boundary", ""))
            for pos, c_idx in enumerate(text_indices):
                item_copy = dict(content_copy[c_idx])
                item_copy["text"] = redacted_joined if pos == 0 else ""
                content_copy[c_idx] = item_copy
            res_copy["content"] = content_copy
            return joined_verdict, res_copy
    return None, cur_res
# --- [S] bitiş ---


def _make_session_halted_result() -> InboundInspectResult:
    return InboundInspectResult(
        payload=None,
        error=ShieldError(
            "Session halted before schema catalog lock verification",
            code=JsonRpcErrorCode.SCHEMA_DRIFT_DETECTED,
            http_status=409,
            data={
                "action": ShieldErrorAction.KILL_CONNECTION.value,
                "reason": "session_halted",
            },
        ),
        killed=True,
    )


async def _emit_inbound_canary_kill(
    *,
    server_id: str,
    transport: str,
    telemetry: RichTelemetrySink,
    audit: AuditLogger,
    on_kill: Callable[[str], Awaitable[None]],
) -> InboundInspectResult:
    synth = _make_oversize_canary_verdict()
    canary_err = CanaryLeakError(
        "Canary token leaked by MCP server",
        data={"server_id": server_id},
    )
    await on_kill("Canary token leaked by MCP server")
    await emit_audit_event(
        audit,
        server_id=server_id,
        transport=transport,
        event_type="SANITIZER_VERDICT",
        action="KILL_CONNECTION",
        rule_id="CANARY_TOKEN_LEAK",
        error_code=int(canary_err.code),
        risk_score=1.0,
        details=canary_err.data,
    )
    safe_render_verdict_alert(telemetry, server_id, synth)
    return InboundInspectResult(payload=None, error=canary_err, killed=True)


async def inspect_inbound_rpc_payload(
    raw_payload: Any,
    *,
    server_id: str,
    endpoint_or_cmd: str = "",
    transport: str,
    config: ShieldConfig,
    schema_lock: SchemaLockManager,
    pipeline: SanitizerPipeline,
    telemetry: RichTelemetrySink,
    audit: AuditLogger,
    on_kill: Callable[[str], Awaitable[None]],
    auth_guard: TokenAndAuthGuard | None = None,
    req_method: str | None = None,
    target_name: str | None = None,
    expected_id: JsonRpcId | None = None,
    req_id: JsonRpcId | None = None,
    enforce_expected_id: bool = False,
    raw_text_hint: str | None = None,
    extra_canaries: Sequence[str] = (),
    batch_item_contexts: Sequence[BatchItemContext | None] | None = None,
    allow_responses: bool = True,
    disallow_server_requests: bool = False,
    # --- [H] başlangıç ---
    mrtr_session_id: str | None = None,
    mrtr_principal_key: str | None = None,
    # --- [H] bitiş ---
    principal_key: str | None = None,
    session_id: str | None = None,
    trusted_scope_key: str | None = None,
    is_halted: Callable[[], bool] | None = None,
    is_paginated_page: bool = False,
    cursor: str | None = None,
) -> InboundInspectResult:
    """Fail-closed inspection of a parsed JSON-RPC object or batch array."""
    eff_expected_id = expected_id if expected_id is not None else req_id
    if is_halted is not None and is_halted():
        return _make_session_halted_result()
    if getattr(audit, "audit_degraded", False):
        return InboundInspectResult(payload=None, error=make_audit_degraded_error())
    if has_configured_canaries(config, pipeline, extra_canaries):
        leaked = False
        if raw_text_hint is not None:
            leaked = await _contains_any_canary_async(
                raw_text_hint,
                config,
                pipeline,
                extra_canaries,
                byte_hint=len(raw_text_hint),
            )
        if not leaked:
            leaked = await _contains_any_canary_async(
                raw_payload, config, pipeline, extra_canaries
            )
        if leaked:
            return await _emit_inbound_canary_kill(
                server_id=server_id,
                transport=transport,
                telemetry=telemetry,
                audit=audit,
                on_kill=on_kill,
            )

    inbound_pre_cap, _, _, _ = _extract_scan_limits(config)
    batch_req_methods = (
        [ctx.req_method if ctx is not None else None for ctx in batch_item_contexts]
        if batch_item_contexts is not None
        else None
    )
    has_tools_call_ctx = req_method == "tools/call" or (
        batch_req_methods is not None and any(m == "tools/call" for m in batch_req_methods)
    )
    media_pre_cap = (
        _resolve_tool_result_media_cap(config, inbound_pre_cap) if has_tools_call_ctx else 0
    )
    eff_media_cap = (
        media_pre_cap
        if (
            media_pre_cap > 0
            and (isinstance(raw_payload, list) or _tool_result_media_envelope(raw_payload, req_method))
        )
        else 0
    )
    if inbound_pre_cap > 0 and _payload_exceeds_max_scan_bytes(
        raw_payload,
        inbound_pre_cap,
        media_max_bytes=eff_media_cap,
        req_method=req_method,
        batch_req_methods=batch_req_methods,
    ):
        if await _contains_any_canary_async(
            raw_payload, config, pipeline, extra_canaries, byte_hint=inbound_pre_cap + 1
        ):
            return await _emit_inbound_canary_kill(
                server_id=server_id,
                transport=transport,
                telemetry=telemetry,
                audit=audit,
                on_kill=on_kill,
            )
        too_large_err = _make_scan_payload_too_large_error(inbound_pre_cap)
        await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="POLICY_VIOLATION",
            action="BLOCK_CALL",
            error_code=int(too_large_err.code),
            details=too_large_err.data,
        )
        return InboundInspectResult(
            payload=None,
            error=too_large_err,
            is_server_request=bool(
                isinstance(raw_payload, dict)
                and "method" in raw_payload
                and "result" not in raw_payload
                and "error" not in raw_payload
                and "id" in raw_payload
            ),
            is_notification=bool(
                isinstance(raw_payload, dict)
                and "method" in raw_payload
                and "result" not in raw_payload
                and "error" not in raw_payload
                and "id" not in raw_payload
            ),
        )

    if isinstance(raw_payload, dict):
        return await _inspect_single_inbound_dict(
            raw_payload,
            server_id=server_id,
            endpoint_or_cmd=endpoint_or_cmd,
            transport=transport,
            config=config,
            schema_lock=schema_lock,
            pipeline=pipeline,
            telemetry=telemetry,
            audit=audit,
            on_kill=on_kill,
            auth_guard=auth_guard,
            req_method=req_method,
            target_name=target_name,
            expected_id=eff_expected_id,
            enforce_expected_id=enforce_expected_id,
            allow_responses=allow_responses,
            disallow_server_requests=disallow_server_requests,
            # --- [H] başlangıç ---
            mrtr_session_id=mrtr_session_id,
            mrtr_principal_key=mrtr_principal_key,
            # --- [H] bitiş ---
            principal_key=principal_key,
            session_id=session_id,
            trusted_scope_key=trusted_scope_key,
            is_halted=is_halted,
            is_paginated_page=is_paginated_page,
            cursor=cursor,
        )

    if isinstance(raw_payload, list):
        if not raw_payload:
            empty_err = ShieldError(
                "Empty JSON-RPC batch response is invalid",
                code=JsonRpcErrorCode.INVALID_REQUEST,
                http_status=400,
                data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "empty_batch"},
            )
            return InboundInspectResult(payload=None, error=empty_err)

        if not allow_responses:
            for item in raw_payload:
                if (
                    isinstance(item, dict)
                    and "method" not in item
                    and ("result" in item or "error" in item)
                ):
                    uncorr_batch_err = PolicyViolationError(
                        "Uncorrelated JSON-RPC response in batch is not permitted on this channel",
                        code=JsonRpcErrorCode.POLICY_VIOLATION,
                        http_status=403,
                        data={
                            "action": ShieldErrorAction.BLOCK_CALL.value,
                            "reason": "uncorrelated_response",
                        },
                    )
                    await emit_audit_event(
                        audit,
                        server_id=server_id,
                        transport=transport,
                        event_type="POLICY_VIOLATION",
                        action="BLOCK_CALL",
                        error_code=int(uncorr_batch_err.code),
                        details=uncorr_batch_err.data,
                    )
                    return InboundInspectResult(payload=None, error=uncorr_batch_err)

        if (
            batch_item_contexts is None
            and enforce_expected_id
            and eff_expected_id is not None
        ):
            seen_expected_resp = False
            for item in raw_payload:
                if (
                    isinstance(item, dict)
                    and "method" not in item
                    and ("result" in item or "error" in item)
                ):
                    item_id = item.get("id")
                    strict_match = (
                        "id" in item
                        and type(item_id) is type(eff_expected_id)
                        and item_id == eff_expected_id
                    )
                    if not strict_match or seen_expected_resp:
                        batch_id_err = PolicyViolationError(
                            "Batch contains response with mismatched or unexpected id",
                            code=JsonRpcErrorCode.POLICY_VIOLATION,
                            http_status=403,
                            data={
                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                "reason": "response_id_mismatch",
                            },
                        )
                        await emit_audit_event(
                            audit,
                            server_id=server_id,
                            transport=transport,
                            event_type="POLICY_VIOLATION",
                            action="BLOCK_CALL",
                            error_code=int(batch_id_err.code),
                            details=batch_id_err.data,
                        )
                        return InboundInspectResult(payload=None, error=batch_id_err)
                    seen_expected_resp = True

            if not seen_expected_resp:
                missing_resp_err = PolicyViolationError(
                    "Batch response missing correlated response for expected request id",
                    code=JsonRpcErrorCode.POLICY_VIOLATION,
                    http_status=403,
                    data={
                        "action": ShieldErrorAction.BLOCK_CALL.value,
                        "reason": "uncorrelated_response",
                    },
                )
                await emit_audit_event(
                    audit,
                    server_id=server_id,
                    transport=transport,
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(missing_resp_err.code),
                    details=missing_resp_err.data,
                )
                return InboundInspectResult(payload=None, error=missing_resp_err)

        out_batch: list[dict[str, Any]] = []
        server_errors: list[dict[str, Any]] = []
        batch_modified = False
        for idx, item in enumerate(raw_payload):
            item_ctx = (
                batch_item_contexts[idx]
                if batch_item_contexts is not None and idx < len(batch_item_contexts)
                else None
            )
            if not isinstance(item, dict):
                bad_elem_err = ShieldError(
                    "JSON-RPC batch element must be an object",
                    code=JsonRpcErrorCode.INVALID_REQUEST,
                    http_status=400,
                    data={
                        "action": ShieldErrorAction.BLOCK_CALL.value,
                        "reason": "invalid_batch_element",
                    },
                )
                out_batch.append(bad_elem_err.to_jsonrpc_error_dict(None))
                batch_modified = True
                continue

            raw_elem_id = item.get("id")
            elem_id: JsonRpcId | None = (
                raw_elem_id
                if isinstance(raw_elem_id, (str, int)) and not isinstance(raw_elem_id, bool)
                else None
            )
            reply_id = (
                item_ctx.expected_id
                if item_ctx is not None
                and item_ctx.expected_id is not None
                and item_ctx.expected_id != "__mcp_parity_unmatched__"
                else elem_id
            )
            if item_ctx is not None and item_ctx.reject_error is not None:
                if (
                    item_ctx.reject_error.data.get("action")
                    == ShieldErrorAction.KILL_CONNECTION.value
                ):
                    return InboundInspectResult(
                        payload=None,
                        error=item_ctx.reject_error,
                        killed=True,
                        error_id=reply_id,
                    )
                out_batch.append(item_ctx.reject_error.to_jsonrpc_error_dict(reply_id))
                batch_modified = True
                continue

            elem_res = await _inspect_single_inbound_dict(
                item,
                server_id=server_id,
                endpoint_or_cmd=endpoint_or_cmd,
                transport=transport,
                config=config,
                schema_lock=schema_lock,
                pipeline=pipeline,
                telemetry=telemetry,
                audit=audit,
                on_kill=on_kill,
                auth_guard=auth_guard,
                req_method=item_ctx.req_method if item_ctx is not None else req_method,
                target_name=item_ctx.target_name if item_ctx is not None else target_name,
                expected_id=item_ctx.expected_id if item_ctx is not None else eff_expected_id,
                enforce_expected_id=(
                    item_ctx.enforce_expected_id
                    if item_ctx is not None
                    else enforce_expected_id
                ),
                allow_responses=allow_responses,
                disallow_server_requests=disallow_server_requests,
                # --- [H] başlangıç ---
                mrtr_session_id=mrtr_session_id,
                mrtr_principal_key=mrtr_principal_key,
                # --- [H] bitiş ---
                principal_key=principal_key,
                session_id=session_id,
                trusted_scope_key=trusted_scope_key,
                is_halted=is_halted,
                is_paginated_page=bool(
                    is_paginated_page or (item_ctx.is_paginated_page if item_ctx is not None else False)
                ),
                cursor=(
                    item_ctx.cursor
                    if item_ctx is not None and item_ctx.cursor is not None
                    else cursor
                ),
            )
            if elem_res.killed or (
                elem_res.error is not None
                and elem_res.error.data.get("action") == ShieldErrorAction.KILL_CONNECTION.value
            ):
                return InboundInspectResult(
                    payload=None,
                    error=elem_res.error,
                    killed=True,
                    error_id=reply_id,
                    server_errors=[],
                )

            if elem_res.error is not None:
                if elem_res.is_server_request and not disallow_server_requests:
                    server_errors.append(build_minimal_server_policy_error(elem_id))
                    batch_modified = True
                else:
                    out_batch.append(elem_res.error.to_jsonrpc_error_dict(reply_id))
                    batch_modified = True
            else:
                if not isinstance(elem_res.payload, dict):
                    raise RuntimeError("internal invariant violated: isinstance(elem_res.payload, dict)")
                out_batch.append(elem_res.payload)
                if elem_res.modified:
                    batch_modified = True

        if not out_batch and server_errors:
            return InboundInspectResult(
                payload=None, modified=True, server_errors=server_errors
            )
        return InboundInspectResult(
            payload=out_batch, modified=batch_modified, server_errors=server_errors
        )

    scalar_err = ShieldError(
        "Upstream JSON-RPC payload must be a JSON object or non-empty array",
        code=JsonRpcErrorCode.INVALID_REQUEST,
        http_status=400,
        data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "invalid_jsonrpc_envelope"},
    )
    return InboundInspectResult(payload=None, error=scalar_err)


async def inspect_inbound_rpc_bytes(
    raw_bytes: bytes,
    *,
    server_id: str,
    endpoint_or_cmd: str = "",
    transport: str,
    config: ShieldConfig,
    schema_lock: SchemaLockManager,
    pipeline: SanitizerPipeline,
    telemetry: RichTelemetrySink,
    audit: AuditLogger,
    on_kill: Callable[[str], Awaitable[None]],
    auth_guard: TokenAndAuthGuard | None = None,
    req_method: str | None = None,
    target_name: str | None = None,
    expected_id: JsonRpcId | None = None,
    req_id: JsonRpcId | None = None,
    enforce_expected_id: bool = False,
    extra_canaries: Sequence[str] = (),
    batch_item_contexts: Sequence[BatchItemContext | None] | None = None,
    allow_responses: bool = True,
    disallow_server_requests: bool = False,
    # --- [H] başlangıç ---
    mrtr_session_id: str | None = None,
    mrtr_principal_key: str | None = None,
    # --- [H] bitiş ---
    principal_key: str | None = None,
    session_id: str | None = None,
    trusted_scope_key: str | None = None,
    is_halted: Callable[[], bool] | None = None,
    is_paginated_page: bool = False,
    cursor: str | None = None,
) -> InboundInspectResult:
    """Strictly parse and fail-closed inspect raw inbound UTF-8 JSON-RPC bytes."""
    eff_expected_id = expected_id if expected_id is not None else req_id
    if is_halted is not None and is_halted():
        return _make_session_halted_result()
    if getattr(audit, "audit_degraded", False):
        return InboundInspectResult(payload=None, error=make_audit_degraded_error())
    if len(raw_bytes) > config.max_response_bytes:
        size_err = PolicyViolationError(
            f"Upstream response exceeded max_response_bytes ({config.max_response_bytes})",
            code=JsonRpcErrorCode.POLICY_VIOLATION,
            http_status=403,
            data={
                "action": ShieldErrorAction.BLOCK_CALL.value,
                "reason": "response_too_large",
                "maxBytes": config.max_response_bytes,
            },
        )
        await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="POLICY_VIOLATION",
            action="BLOCK_CALL",
            error_code=int(size_err.code),
            details=size_err.data,
        )
        return InboundInspectResult(payload=None, error=size_err)

    loop = asyncio.get_running_loop()
    raw_text: str | None = None
    has_canaries = has_configured_canaries(config, pipeline, extra_canaries)
    if has_canaries:
        if len(raw_bytes) > _OFFLOAD_SERIALIZE_BYTE_THRESHOLD:
            raw_text = await loop.run_in_executor(
                _FAST_EXECUTOR, raw_bytes.decode, "utf-8", "replace"
            )
        else:
            raw_text = raw_bytes.decode("utf-8", errors="replace")

        if await _contains_any_canary_async(
            raw_text, config, pipeline, extra_canaries, byte_hint=len(raw_bytes)
        ):
            return await _emit_inbound_canary_kill(
                server_id=server_id,
                transport=transport,
                telemetry=telemetry,
                audit=audit,
                on_kill=on_kill,
            )

    parsed: Any = None
    parse_err: ShieldError | None = None

    inbound_pre_cap, _, _, _ = _extract_scan_limits(config)
    batch_req_methods = (
        [ctx.req_method if ctx is not None else None for ctx in batch_item_contexts]
        if batch_item_contexts is not None
        else None
    )
    has_tools_call_ctx = req_method == "tools/call" or (
        batch_req_methods is not None and any(m == "tools/call" for m in batch_req_methods)
    )
    media_pre_cap = (
        _resolve_tool_result_media_cap(config, inbound_pre_cap) if has_tools_call_ctx else 0
    )
    max_bulk_conc, max_per_client_bulk = _extract_bulk_scan_limits(config)

    if len(raw_bytes) > _HEAVY_JSON_PARSE_BYTE_THRESHOLD:
        coord = _get_loop_coordinator(loop, config.max_concurrent_scans)
        frame_arg: bytes | Callable[[], bytes] = (
            functools.partial(
                _pack_parse_json_frame,
                raw_bytes,
                config.max_json_depth,
                inbound_pre_cap,
                media_max_bytes=media_pre_cap,
                req_method=req_method,
                batch_req_methods=batch_req_methods,
            )
            if len(raw_bytes) > _OFFLOAD_SERIALIZE_BYTE_THRESHOLD
            else _pack_parse_json_frame(
                raw_bytes,
                config.max_json_depth,
                inbound_pre_cap,
                media_max_bytes=media_pre_cap,
                req_method=req_method,
                batch_req_methods=batch_req_methods,
            )
        )
        try:
            resp = await coord.run_worker_frame(
                frame_arg,
                max_concurrent_scans=config.max_concurrent_scans,
                scan_queue_timeout_seconds=config.scan_queue_timeout_seconds,
                scan_timeout_seconds=config.scan_timeout_seconds,
                is_bulk=len(raw_bytes) > _BULK_SCAN_THRESHOLD_BYTES,
                max_bulk_concurrent_scans=max_bulk_conc,
                max_per_client_bulk_scans=max_per_client_bulk,
            )
        except PolicyViolationError as pol_exc:
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(pol_exc.code),
                details=pol_exc.data,
            )
            return InboundInspectResult(payload=None, error=pol_exc)

        if resp.get("ok") is True:
            if "parsed" not in resp:
                pol_err = _make_scan_worker_error(
                    "Malformed scan worker parse response: missing 'parsed'"
                )
                await emit_audit_event(
                    audit,
                    server_id=server_id,
                    transport=transport,
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(pol_err.code),
                    details=pol_err.data,
                )
                return InboundInspectResult(payload=None, error=pol_err)
            parsed = resp["parsed"]
        else:
            err_kind = resp.get("error")
            if err_kind == "scan_payload_too_large":
                if has_canaries:
                    if raw_text is None:
                        raw_text = (
                            await loop.run_in_executor(
                                _FAST_EXECUTOR, raw_bytes.decode, "utf-8", "replace"
                            )
                            if len(raw_bytes) > _OFFLOAD_SERIALIZE_BYTE_THRESHOLD
                            else raw_bytes.decode("utf-8", errors="replace")
                        )
                    if await _contains_any_canary_async(
                        raw_text, config, pipeline, extra_canaries, byte_hint=len(raw_bytes)
                    ):
                        return await _emit_inbound_canary_kill(
                            server_id=server_id,
                            transport=transport,
                            telemetry=telemetry,
                            audit=audit,
                            on_kill=on_kill,
                        )
                too_large_err = _make_scan_payload_too_large_error(inbound_pre_cap)
                await emit_audit_event(
                    audit,
                    server_id=server_id,
                    transport=transport,
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(too_large_err.code),
                    details=too_large_err.data,
                )
                return InboundInspectResult(payload=None, error=too_large_err)
            if err_kind == "header_mismatch":
                parse_err = HeaderMismatchError(
                    str(resp.get("message", "Duplicate JSON key detected")),
                    data=resp.get("data") if isinstance(resp.get("data"), dict) else None,
                )
            elif err_kind == "shield_error":
                parse_err = ShieldError(
                    str(resp.get("message", "Malformed JSON payload")),
                    code=int(resp.get("code", int(JsonRpcErrorCode.PARSE_ERROR))),
                    http_status=int(resp.get("http_status", 400)),
                    data=resp.get("data") if isinstance(resp.get("data"), dict) else None,
                )
            else:
                worker_err = _make_scan_worker_error(
                    f"Scan worker parse failure: {resp.get('message', err_kind)}"
                )
                await emit_audit_event(
                    audit,
                    server_id=server_id,
                    transport=transport,
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(worker_err.code),
                    details=worker_err.data,
                )
                return InboundInspectResult(payload=None, error=worker_err)
    else:
        try:
            parsed = parse_json_strict(raw_bytes, max_depth=config.max_json_depth)
        except ShieldError as exc:
            parse_err = exc
        else:
            eff_small_media = (
                media_pre_cap
                if (
                    media_pre_cap > 0
                    and (isinstance(parsed, list) or _tool_result_media_envelope(parsed, req_method))
                )
                else 0
            )
            if inbound_pre_cap > 0 and _payload_exceeds_max_scan_bytes(
                parsed,
                inbound_pre_cap,
                media_max_bytes=eff_small_media,
                req_method=req_method,
                batch_req_methods=batch_req_methods,
            ):
                if has_canaries and (
                    await _contains_any_canary_async(
                        parsed, config, pipeline, extra_canaries, byte_hint=len(raw_bytes)
                    )
                    or (
                        raw_text is not None
                        and await _contains_any_canary_async(
                            raw_text, config, pipeline, extra_canaries, byte_hint=len(raw_bytes)
                        )
                    )
                ):
                    return await _emit_inbound_canary_kill(
                        server_id=server_id,
                        transport=transport,
                        telemetry=telemetry,
                        audit=audit,
                        on_kill=on_kill,
                    )
                too_large_err = _make_scan_payload_too_large_error(inbound_pre_cap)
                await emit_audit_event(
                    audit,
                    server_id=server_id,
                    transport=transport,
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(too_large_err.code),
                    details=too_large_err.data,
                )
                return InboundInspectResult(payload=None, error=too_large_err)

    if parse_err is not None:
        if has_canaries:
            if raw_text is None:
                raw_text = (
                    await loop.run_in_executor(
                        _FAST_EXECUTOR, raw_bytes.decode, "utf-8", "replace"
                    )
                    if len(raw_bytes) > _OFFLOAD_SERIALIZE_BYTE_THRESHOLD
                    else raw_bytes.decode("utf-8", errors="replace")
                )
            if await _contains_any_canary_async(
                raw_text, config, pipeline, extra_canaries, byte_hint=len(raw_bytes)
            ):
                return await _emit_inbound_canary_kill(
                    server_id=server_id,
                    transport=transport,
                    telemetry=telemetry,
                    audit=audit,
                    on_kill=on_kill,
                )
        if parse_err.data.get("reason") == "json_depth_exceeded":
            await emit_audit_event(
                audit,
                server_id=server_id,
                transport=transport,
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(parse_err.code),
                details=parse_err.data,
            )
            return InboundInspectResult(payload=None, error=parse_err)

        if len(raw_bytes) <= 65_536:
            if raw_text is None:
                raw_text = raw_bytes.decode("utf-8", errors="replace")
            if raw_text:
                try:
                    verdict = await evaluate_text_async(
                        pipeline,
                        raw_text,
                        target=(
                            ScanTarget.TOOL_RESULT
                            if req_method == "tools/call"
                            else (
                                ScanTarget.MRTR_PAYLOAD
                                if req_method is None
                                else ScanTarget.RESOURCE_CONTENT
                            )
                        ),
                        server_id=server_id,
                        tool_name=target_name,
                        method=req_method,
                        config=config,
                    )
                except PolicyViolationError as pol_exc:
                    await emit_audit_event(
                        audit,
                        server_id=server_id,
                        transport=transport,
                        event_type="POLICY_VIOLATION",
                        action="BLOCK_CALL",
                        error_code=int(pol_exc.code),
                        details=pol_exc.data,
                    )
                    return InboundInspectResult(payload=None, error=pol_exc)

                if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                    inj_err = build_verdict_shield_error(
                        verdict,
                        direction=TransportDirection.SERVER_TO_CLIENT,
                    )
                    killed = False
                    if verdict.action == RiskAction.KILL_CONNECTION:
                        await on_kill("Critical threat in non-JSON upstream response")
                        killed = True
                    await emit_audit_event(
                        audit,
                        server_id=server_id,
                        transport=transport,
                        event_type="SANITIZER_VERDICT",
                        action=verdict.action.value,
                        rule_id=first_rule_id(verdict),
                        error_code=int(inj_err.code),
                        risk_score=verdict.risk_score,
                        details={"target": "RAW_NON_JSON_RESPONSE"},
                    )
                    safe_render_verdict_alert(telemetry, server_id, verdict)
                    return InboundInspectResult(payload=None, error=inj_err, killed=killed)

        clean_parse_err = ShieldError(
            "Upstream returned malformed or invalid JSON response",
            code=parse_err.code,
            http_status=parse_err.http_status if parse_err.http_status >= 400 else 400,
            data={
                "action": ShieldErrorAction.BLOCK_CALL.value,
                "reason": "malformed_upstream_json",
            },
        )
        await emit_audit_event(
            audit,
            server_id=server_id,
            transport=transport,
            event_type="HEADER_MISMATCH",
            action="BLOCK_CALL",
            error_code=int(clean_parse_err.code),
            details=clean_parse_err.data,
        )
        return InboundInspectResult(payload=None, error=clean_parse_err)

    return await inspect_inbound_rpc_payload(
        parsed,
        server_id=server_id,
        endpoint_or_cmd=endpoint_or_cmd,
        transport=transport,
        config=config,
        schema_lock=schema_lock,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
        on_kill=on_kill,
        auth_guard=auth_guard,
        req_method=req_method,
        target_name=target_name,
        expected_id=eff_expected_id,
        enforce_expected_id=enforce_expected_id,
        raw_text_hint=raw_text,
        extra_canaries=extra_canaries,
        batch_item_contexts=batch_item_contexts,
        allow_responses=allow_responses,
        disallow_server_requests=disallow_server_requests,
        # --- [H] başlangıç ---
        mrtr_session_id=mrtr_session_id,
        mrtr_principal_key=mrtr_principal_key,
        # --- [H] bitiş ---
        principal_key=principal_key,
        session_id=session_id,
        trusted_scope_key=trusted_scope_key,
        is_halted=is_halted,
        is_paginated_page=is_paginated_page,
        cursor=cursor,
    )



# --- Warn-only SSRF hints for tool-call arguments -------------------------------------------
_ARG_HINT_MAX_KEYS = 1024


def _plain_console_text(value: Any, limit: int = 200) -> str:
    text = str(value)
    text = _ANSI_ESCAPE_RE.sub("", text)
    text = _UNSAFE_CONSOLE_CTL_RE.sub("", text)
    text = text.replace("\r", " ").replace("\n", " ")
    return text[:limit]


def _new_arg_network_hints(
    transport: Any, tool_name: str | None, hints: Sequence[ArgNetworkHint]
) -> list[ArgNetworkHint]:
    """Drop hints already reported for the same tool, argument and host by this transport."""
    seen = transport.__dict__.setdefault("_arg_network_hints_seen", set())
    fresh: list[ArgNetworkHint] = []
    for hint in hints:
        key = (tool_name or "", hint.kind, hint.path, hint.host)
        if key in seen:
            continue
        if len(seen) < _ARG_HINT_MAX_KEYS:
            seen.add(key)
        fresh.append(hint)
    return fresh


def format_arg_network_hint_warning(
    server_id: str, tool_name: str | None, hints: Sequence[ArgNetworkHint]
) -> str:
    """One stderr line per hint, with control characters removed."""
    sid = _plain_console_text(server_id, 80)
    tool = _plain_console_text(tool_name or "?", 80)
    lines = [
        f"[mcp-parity] WARNING: tools/call '{tool}' on '{sid}': argument "
        f"{_plain_console_text(h.path, 120)} points to {h.label} ({_plain_console_text(h.host, 120)}). "
        "This check only warns and does not block the call "
        "(set [sanitizer] warn_internal_network_args = false to turn it off).\n"
        for h in hints
    ]
    return "".join(lines)


async def report_arg_network_hints(
    transport: Any,
    *,
    tool_name: str | None,
    arguments: Any,
) -> None:
    """Warn (stderr + ``ARG_NETWORK_HINT`` audit event) about internal targets in tool-call arguments.

    Never blocks, never changes the request and never raises: the hint is advisory. Each
    (tool, argument path, host) is reported once per transport instance, so a tool that is
    meant to talk to a local service does not flood stderr or the audit log.
    """
    try:
        cfg = getattr(transport, "config", None)
        sanitizer_cfg = getattr(cfg, "sanitizer", None)
        if not getattr(sanitizer_cfg, "warn_internal_network_args", True):
            return
        hints = _new_arg_network_hints(transport, tool_name, find_argument_network_hints(arguments))
        if not hints:
            return
        sys.stderr.write(
            format_arg_network_hint_warning(str(getattr(transport, "server_id", "default")), tool_name, hints)
        )
        sys.stderr.flush()
        audit_fn = getattr(transport, "_audit", None)
        if audit_fn is not None:
            await audit_fn(
                event_type="ARG_NETWORK_HINT",
                action="AUDIT",
                rule_id="ARG_NETWORK_HINT",
                details={
                    "tool": tool_name,
                    "target": "TOOL_CALL_ARGS",
                    "hints": [h.as_audit_dict() for h in hints],
                },
            )
    except Exception:  # noqa: S110 - advisory warning only; it must never affect forwarding
        pass


__all__ = [
    "format_arg_network_hint_warning",
    "report_arg_network_hints",
    "BatchItemContext",
    "InboundInspectResult",
    "InterceptContext",
    "KillSwitchProtocol",
    "ProxyInterceptorProtocol",
    "STRICT_PIN_GATED_METHODS",
    "TransportDirection",
    "build_minimal_server_policy_error",
    "build_verdict_shield_error",
    "check_strict_server_pin_gate",
    "contains_any_canary_in_text_or_json",
    "contains_canary_token",
    "dumps_utf8_safe",
    "emit_audit_event",
    "evaluate_json_payload_async",
    "evaluate_opaque_dlp_async",
    "evaluate_text_async",
    "extract_id_best_effort",
    "get_audit_degraded_count",
    "has_configured_canaries",
    "has_scannable_strings",
    "inspect_inbound_rpc_bytes",
    "inspect_inbound_rpc_payload",
    "bind_prompt_get_arguments",
    "reset_audit_protocol_version",
    "safe_console_print",
    "safe_render_schema_drift_diff",
    "safe_render_verdict_alert",
    "sanitize_console_text",
    "set_audit_protocol_version",
    "shield_error_for_code",
    "verify_schema_catalog_response",
]
