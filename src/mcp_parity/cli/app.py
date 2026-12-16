"""Typer CLI entry points for mcp-parity (wrap, proxy, pin, verify, audit, config-guard)."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import re
import select
import shlex
import shutil
import socket
# --- [E] başlangıç ---
import subprocess
# --- [E] bitiş ---
import sys
import threading
import urllib.parse
import warnings
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import typer

from mcp_parity import __version__
from rich.console import Console
from rich.markup import escape as escape_rich_markup
from rich.table import Table

from mcp_parity.auth.ssrf_guard import PinningHttpxTransport, SsrfGuard
from mcp_parity.auth.token_guard import TokenAndAuthGuard
from mcp_parity.config import (
    AuthGuardConfig,
    MissingLockfilePolicy,
    PinMode,
    ShieldConfig,
    TransportConfig,
)
from mcp_parity.engine.classifier import LexicalHeuristicScorer, OnnxSemanticClassifier
from mcp_parity.engine.models import RiskAction, ScanTarget
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.capabilities import format_capability_summary, summarize_capabilities
from mcp_parity.engine.pipeline import SanitizerPipeline, _redact_surface_secrets
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.errors import (
    CimdSsrfError,
    HeaderMismatchError,
    JsonRpcErrorCode,
    PolicyViolationError,
    SchemaDriftError,
    SessionHaltedError,
    ShieldError,
)
from mcp_parity.protocol.headers import (
    # --- [H] başlangıç ---
    HeaderBodyValidator,
    # --- [H] bitiş ---
    LEGACY_HANDSHAKE_VERSIONS,
    LEGACY_PROTOCOL_VERSION,
    MODERN_PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
)
from mcp_parity.protocol.jsonrpc import (
    JsonRpcNotification,
    JsonRpcRequest,
    JsonRpcResponse,
    parse_json_strict,
    parse_jsonrpc_payload,
)
from mcp_parity.protocol.mcp_2026 import MCP_PROTOCOL_VERSION
from mcp_parity.schema_lock._filelock import atomic_write_bytes, exclusive_file_lock, get_state_dir
from mcp_parity.schema_lock.package_spec import unpinned_package_specs
from mcp_parity.transport.rebinding_probe import (
    RebindingProbeReport,
    RebindingProbeResult,
    is_rebindable_address,
    probe_upstream_rebinding,
)
from mcp_parity.schema_lock.lockfile import SchemaLockStore
# --- [E] başlangıç ---
from mcp_parity.schema_lock.manager import (
    PROMPT_GET_ALL_ARGS_SUFFIX,
    DriftItem,
    SchemaLockManager,
    _confusable_skeleton,
    detect_mixed_script_or_confusable_tool_name,
    format_pin_command_hint,
    prompt_argument_placeholder,
    sha256_jcs,
)
from mcp_parity.telemetry.audit_log import AuditEvent, AuditLogger
# --- [E] bitiş ---
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.base import (
    _ANSI_ESCAPE_RE,
    _UNSAFE_CONSOLE_CTL_RE,
    _extract_nonstructural_dict_keys,
    _validate_catalog_result_shape,
    dumps_utf8_safe,
    extract_id_best_effort,
    make_audit_degraded_error,
)
from mcp_parity.env_allowlist import (
    _ENV_VAR_IDENT_RE,
    _RESERVED_PARITY_ENV_KEYS_UPPER,
    ascii_upper,
    build_sanitized_env,
    is_dangerous_injector_env_var,
    is_secret_env_var_name,
    is_untrusted_os_or_tls_override_env_var,
    looks_like_secret_env_value,
)
from mcp_parity.transport.http_proxy import StreamableHttpProxy
from mcp_parity.transport.sse_parser import SseFrameAssembler
from mcp_parity.transport.stdio_wrapper import (
    StdioShieldWrapper,
    prepare_safe_subprocess_argv,
    resolve_subprocess_command,
)

app = typer.Typer(
    name="mcp-parity",
    help="Defensive Runtime Proxy, Cryptographic Schema Pinning & Sanitizer for MCP 2026-07-28.",
    no_args_is_help=True,
    add_completion=False,
)


@contextlib.contextmanager
def _cli_warning_filter() -> Any:
    """Suppress duplicate raw Python UserWarning tracebacks on CLI stderr."""
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", category=UserWarning, module=r"mcp_parity(\..*)?")
        yield


@app.callback()
def _cli_root_callback(ctx: typer.Context) -> None:
    ctx.with_resource(_cli_warning_filter())

_atomic_write_bytes = atomic_write_bytes

_RESERVED_BRIDGE_HEADERS = frozenset(
    {
        "mcp-protocol-version",
        "mcp-method",
        "mcp-name",
        "content-type",
        "accept",
    }
)
_RESERVED_OUTBOUND_BRIDGE_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
        "content-type",
        "mcp-protocol-version",
        "mcp-method",
        "mcp-name",
    }
)
_SENSITIVE_HEADER_KEYWORDS = ("auth", "cookie", "token", "secret", "key", "password")
_KEY_POLICY_DRIFT_REASONS = frozenset(
    {
        "missing_lock_key",
        "missing_audit_key",
        "weak_lock_key",
        "weak_audit_key",
    }
)
_URL_SUBSTRING_RE = re.compile(r"(?i)\b(?:https?|wss?)://[^\s'\"<>]+")
_SECURITY_JSONRPC_CODES = frozenset(
    {
        -32020,
        -32090,
        -32091,
        -32092,
        -32093,
        -32094,
        -32095,
    }
)


def _build_pipeline(cfg: ShieldConfig) -> SanitizerPipeline:
    deep_classifier = None
    if cfg.sanitizer.enable_onnx_deep_path and cfg.sanitizer.onnx_model_path is not None:
        deep_classifier = OnnxSemanticClassifier(cfg.sanitizer.onnx_model_path)
    return SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        LexicalHeuristicScorer(),
        deep_classifier=deep_classifier,
    )


def _is_implicit_tofu_opted_in(cfg: ShieldConfig) -> bool:
    if bool(getattr(cfg.schema_lock, "allow_implicit_tofu", False)):
        return True
    if cfg.schema_lock.missing_lockfile_policy != MissingLockfilePolicy.STRICT:
        return True
    return False


def _effective_banner_pin_mode(cfg: ShieldConfig) -> str:
    if cfg.schema_lock.pin_mode == PinMode.TOFU:
        if _is_implicit_tofu_opted_in(cfg):
            return "tofu (implicit opt-in)"
        return "strict (explicit-pin only)"
    return cfg.schema_lock.pin_mode.value


def _warn_tofu_opt_in_or_ignored_env(cfg: ShieldConfig, telemetry: RichTelemetrySink) -> None:
    err_out = telemetry.console if not telemetry.console.quiet else Console(stderr=True)
    env_opt = os.environ.get("MCP_PARITY_ALLOW_IMPLICIT_TOFU", "").strip().lower()
    if env_opt in {"1", "true", "yes", "on"}:
        err_out.print(
            "[bold yellow]SECURITY WARNING: Environment variable MCP_PARITY_ALLOW_IMPLICIT_TOFU "
            "is ignored; implicit TOFU pinning can only be enabled via explicit config "
            "(allow_implicit_tofu = true) or CLI flag (--allow-implicit-tofu).[/bold yellow]"
        )
    if cfg.schema_lock.pin_mode == PinMode.TOFU and _is_implicit_tofu_opted_in(cfg):
        err_out.print(
            "[bold yellow]SECURITY WARNING: Implicit TOFU mode is active (--allow-implicit-tofu); "
            "first-contact schemas will be trusted without 'mcp-parity pin'.[/bold yellow]"
        )


def _is_unpinned_policy_error_obj(err_obj: Mapping[str, Any]) -> bool:
    if err_obj.get("code") != int(JsonRpcErrorCode.POLICY_VIOLATION):
        return False
    msg_str = str(err_obj.get("message", ""))
    data_obj = err_obj.get("data")
    reason_val = data_obj.get("reason") if isinstance(data_obj, Mapping) else None
    return (
        "unpinned in strict mode" in msg_str
        or "not pinned in strict mode" in msg_str
        or reason_val in {"lockfile_missing", "unpinned_tool_in_strict", "server_unpinned"}
    )


def _rewrite_unpinned_jsonrpc_error(
    payload: dict[str, Any],
    *,
    server_id: str,
    lockfile_path: Path,
    lockfile_missing: bool,
    pin_cmd_hint: str,
) -> dict[str, Any]:
    err_obj = payload.get("error")
    if not isinstance(err_obj, dict) or not _is_unpinned_policy_error_obj(err_obj):
        return payload
    data_obj = err_obj.get("data")
    msg_str = str(err_obj.get("message", ""))
    new_data = dict(data_obj) if isinstance(data_obj, Mapping) else {}
    new_data["pin_command"] = pin_cmd_hint
    new_data.setdefault("reason", "lockfile_missing" if lockfile_missing else "server_unpinned")
    tool_name = new_data.get("tool")
    if tool_name and ("Tool " in msg_str or new_data.get("reason") == "unpinned_tool_in_strict"):
        subject = f"Tool '{tool_name}' on server '{server_id}'"
    else:
        subject = f"Server '{server_id}'"
    new_err = dict(err_obj)
    new_err["message"] = (
        f"{subject} is not pinned in '{lockfile_path}'. Run: {pin_cmd_hint}"
    )
    new_err["data"] = new_data
    updated = dict(payload)
    updated["error"] = new_err
    return updated


# --- [E] başlangıç ---
def _load_store_cleanly(store: SchemaLockStore) -> Any:
    return store.load()
# --- [E] bitiş ---


def _load_effective_config(
    *,
    config_path: Path | None,
    lockfile: Path | None = None,
    pin_mode: str | None = None,
    audit_log: Path | None = None,
    expected_aud: str | None = None,
    pass_env: list[str] | None = None,
    require_lock_key: bool = False,
    missing_lockfile_policy: str | None = None,
    allow_implicit_tofu: bool = False,
    durable_audit_fsync: bool = False,
    require_auth: bool | None = None,
    allowed_hosts: list[str] | None = None,
    allowed_origins: list[str] | None = None,
    allow_http_upstream: bool | None = None,
    strict_mcp_2026: bool | None = None,
    # --- [H] başlangıç ---
    strict_protocol_version: bool | None = None,
    # --- [H] bitiş ---
    max_concurrent_scans: int | None = None,
    scan_queue_timeout: float | None = None,
    scan_timeout: float | None = None,
    max_scan_bytes: int | None = None,
    strict_same_port_loopback_origin: bool | None = None,
    clock_skew: float | None = None,
    expected_issuer: str | None = None,
    # --- [E] başlangıç ---
    allow_dangerous_env: bool = False,
    # --- [E] bitiş ---
) -> ShieldConfig:
    cfg = ShieldConfig.from_file(config_path)
    if lockfile is not None and (config_path is None or lockfile != Path("mcp-parity.lock.json")):
        cfg.schema_lock.lockfile_path = lockfile
    if pin_mode is not None and (config_path is None or pin_mode != "tofu"):
        cfg.schema_lock.pin_mode = PinMode(pin_mode)
    if audit_log is not None:
        cfg.audit_log_path = audit_log
    if expected_aud is not None:
        cfg.auth.expected_resource_uri = expected_aud
    if expected_issuer is not None:
        clean_iss = expected_issuer.strip()
        cfg.auth.expected_issuer = clean_iss or None
    if clock_skew is not None:
        cfg.auth.clock_skew_seconds = clock_skew
    if pass_env:
        merged = list(dict.fromkeys([*cfg.pass_env_vars, *pass_env]))
        cfg.pass_env_vars = merged
    # --- [E] başlangıç ---
    # Only explicit CLI --allow-dangerous-env may enable dangerous injector env vars (K6).
    cfg.allow_dangerous_env = bool(allow_dangerous_env)
    blocked_pass_keys = (
        cfg.schema_lock.hmac_env_var,
        getattr(cfg, "audit_hmac_env_var", "MCP_PARITY_AUDIT_KEY"),
        "MCP_PARITY_LOCK_KEY",
        "MCP_PARITY_AUDIT_KEY",
    )
    for pv in cfg.pass_env_vars:
        if not isinstance(pv, str) or not _ENV_VAR_IDENT_RE.match(pv):
            raise ValueError(
                f"Invalid environment variable name '{pv}' in --pass-env / pass_env_vars"
            )
        if _is_blocked_shield_or_key_env(pv, extra_blocked_keys=blocked_pass_keys):
            raise ValueError(
                f"Reserved mcp-parity/key env var '{pv}' cannot be configured in --pass-env / pass_env_vars"
            )
        if is_dangerous_injector_env_var(pv) and not cfg.allow_dangerous_env:
            raise ValueError(
                f"Dangerous injector env var '{pv}' is blocked by default; "
                "pass explicit --allow-dangerous-env if genuinely required."
            )
    # --- [E] bitiş ---
    if require_lock_key:
        cfg.schema_lock.require_lock_key = True
    if missing_lockfile_policy is not None:
        cfg.schema_lock.missing_lockfile_policy = MissingLockfilePolicy(missing_lockfile_policy)
    if allow_implicit_tofu:
        cfg.schema_lock.allow_implicit_tofu = True
    if durable_audit_fsync:
        cfg.audit_durable_fsync = True
    if require_auth is not None:
        cfg.auth.require_inbound_auth = require_auth
    if allowed_hosts:
        cfg.allowed_hosts = [*cfg.allowed_hosts, *allowed_hosts]
    if allowed_origins:
        cfg.allowed_origins = [*cfg.allowed_origins, *allowed_origins]
    if allow_http_upstream is not None:
        cfg.allow_http_upstream = allow_http_upstream
    # --- [H] başlangıç ---
    if strict_protocol_version is not None and strict_mcp_2026 is not None:
        if bool(strict_protocol_version) != bool(strict_mcp_2026):
            raise ValueError(
                "Conflicting options: --strict-protocol-version and --strict-mcp-2026 disagree."
            )
    eff_strict = strict_protocol_version if strict_protocol_version is not None else strict_mcp_2026
    if eff_strict is not None:
        cfg.strict_protocol_version = bool(eff_strict)
        if eff_strict:
            if cfg.protocol_version == "2026-07-28" or strict_mcp_2026 is True:
                cfg.protocol_version = "2026-07-28"
                cfg.strict_mcp_2026_streamable_http = True
        else:
            cfg.strict_mcp_2026_streamable_http = False
    elif cfg.strict_protocol_version and cfg.protocol_version == "2026-07-28":
        cfg.strict_mcp_2026_streamable_http = True
    elif cfg.strict_mcp_2026_streamable_http:
        cfg.strict_protocol_version = True
        cfg.protocol_version = "2026-07-28"
    # --- [H] bitiş ---
    if strict_same_port_loopback_origin is not None:
        cfg.strict_same_port_loopback_origin = strict_same_port_loopback_origin
    if max_concurrent_scans is not None:
        cfg.max_concurrent_scans = max_concurrent_scans
    if scan_queue_timeout is not None:
        cfg.scan_queue_timeout_seconds = scan_queue_timeout
    if scan_timeout is not None:
        cfg.scan_timeout_seconds = scan_timeout
    if max_scan_bytes is not None:
        cfg.apply_max_scan_bytes(max_scan_bytes)

    # Re-validate updated transport & auth fields against Pydantic field constraints
    AuthGuardConfig.model_validate(cfg.auth.model_dump())
    TransportConfig.model_validate(
        {
            "max_concurrent_scans": cfg.max_concurrent_scans,
            "scan_queue_timeout_seconds": cfg.scan_queue_timeout_seconds,
            "scan_timeout_seconds": cfg.scan_timeout_seconds,
            "max_scan_bytes": cfg.max_scan_bytes,
            "max_scan_text_bytes": cfg.max_scan_text_bytes,
            "strict_same_port_loopback_origin": cfg.strict_same_port_loopback_origin,
        }
    )
    return cfg


# --- [E] başlangıç ---
def _warn_and_audit_dangerous_env(
    cfg: ShieldConfig,
    *,
    audit: AuditLogger | None = None,
    server_id: str = "default",
    transport: str = "stdio",
) -> None:
    """Log loud stderr warning (and audit record if active) when --allow-dangerous-env is used."""
    if not getattr(cfg, "allow_dangerous_env", False):
        return
    dangerous_vars = [
        str(v).strip()
        for v in getattr(cfg, "pass_env_vars", ())
        if is_dangerous_injector_env_var(str(v).strip())
    ]
    sys.stderr.write(
        f"[MCP-PARITY SECURITY WARNING] DANGEROUS OVERRIDE: --allow-dangerous-env is active "
        f"(pass_env={dangerous_vars or list(cfg.pass_env_vars)}); code-injection env vars may reach subprocesses.\n"
    )
    sys.stderr.flush()
    if audit is not None and not getattr(audit, "audit_degraded", False):
        audit.log_event_sync(
            AuditEvent(
                server_id=server_id,
                transport=transport,
                event_type="SANITIZER_VERDICT",
                action="ALLOW",
                rule_id="K6_DANGEROUS_ENV_OVERRIDE",
                details={
                    "allow_dangerous_env": True,
                    "pass_env_vars": list(cfg.pass_env_vars),
                    "dangerous_env_vars": dangerous_vars,
                },
            )
        )
# --- [E] bitiş ---


def _enforce_or_warn_lock_key(
    cfg: ShieldConfig,
    telemetry: RichTelemetrySink,
    *,
    emit_banner: bool = True,
) -> None:
    err_console = Console(stderr=True)
    key_val = os.environ.get(cfg.schema_lock.hmac_env_var, "").strip()
    if not key_val:
        if cfg.schema_lock.require_lock_key:
            err_console.print(
                f"[red]Required lock key '{cfg.schema_lock.hmac_env_var}' is not set "
                f"(--require-lock-key). Refusing to start.[/red]"
            )
            raise typer.Exit(code=1)
        if emit_banner and not telemetry.console.quiet:
            anchor_key_disp = escape_rich_markup(str(get_state_dir() / "integrity.key"))
            telemetry.console.print(
                f"[bold yellow]SECURITY WARNING: {cfg.schema_lock.hmac_env_var} is not set; "
                f"local anchor key ({anchor_key_disp}) is readable by any process "
                "running under the same OS user. Set a >=32-byte operator key "
                "(--require-lock-key) for same-user tamper resistance.[/bold yellow]"
            )
        return

    key_bytes_len = len(key_val.encode("utf-8"))
    if key_bytes_len < 16:
        err_console.print(
            f"[red]Operator lock key '{cfg.schema_lock.hmac_env_var}' is too weak "
            f"({key_bytes_len} bytes; minimum 16 bytes, >=32 bytes recommended). Refusing to start.[/red]"
        )
        raise typer.Exit(code=1)
    if key_bytes_len < 32:
        if cfg.schema_lock.require_lock_key:
            err_console.print(
                f"[red]Operator lock key '{cfg.schema_lock.hmac_env_var}' must be at least 32 bytes "
                f"when --require-lock-key is set (got {key_bytes_len} bytes).[/red]"
            )
            raise typer.Exit(code=1)
        if emit_banner and not telemetry.console.quiet:
            telemetry.console.print(
                f"[bold yellow]SECURITY WARNING: {cfg.schema_lock.hmac_env_var} is "
                f"{key_bytes_len} bytes; at least 32 bytes (256 bits) is recommended.[/bold yellow]"
            )


def _parse_listen_addr(listen: str) -> tuple[str, int]:
    listen = listen.strip()
    if listen.startswith("["):
        end_bracket = listen.find("]")
        if end_bracket == -1 or end_bracket + 2 > len(listen) or listen[end_bracket + 1] != ":":
            raise ValueError(f"Invalid IPv6 listen address: {listen!r}")
        host = listen[1:end_bracket]
        port_str = listen[end_bracket + 2 :]
    else:
        if ":" not in listen:
            raise ValueError(f"Listen address must be host:port, got {listen!r}")
        host, port_str = listen.rsplit(":", 1)
    port = int(port_str)
    if port < 0 or port > 65535:
        raise ValueError(f"Port out of range: {port}")
    return host, port


def _parse_extra_headers(raw_headers: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    lower_to_orig: dict[str, str] = {}
    for item in raw_headers:
        if ":" not in item or "\r" in item or "\n" in item or "\x00" in item:
            raise ValueError(f"Invalid HTTP header (expected 'Name: Value'): {item!r}")
        raw_name, raw_val = item.split(":", 1)
        name = raw_name.strip()
        val = raw_val.strip()
        if not name or any(ch.isspace() for ch in name):
            raise ValueError(f"Invalid HTTP header name in {item!r}")
        lname = name.lower()
        prev_key = lower_to_orig.get(lname)
        if prev_key is not None and prev_key != name:
            del parsed[prev_key]
        lower_to_orig[lname] = name
        parsed[name] = val
    return parsed


def _parse_header_env_specs(
    raw_specs: list[str],
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    env_source = os.environ if environ is None else environ
    resolved_lines: list[str] = []
    for spec in raw_specs:
        if "=" not in spec or "\r" in spec or "\n" in spec or "\x00" in spec:
            raise ValueError(
                f"Invalid --header-env specification (expected 'Header-Name=ENV_VAR'): {spec!r}"
            )
        raw_name, raw_env_var = spec.split("=", 1)
        header_name = raw_name.strip()
        env_var = raw_env_var.strip()
        if not header_name or ":" in header_name or any(ch.isspace() for ch in header_name):
            raise ValueError(f"Invalid HTTP header name in --header-env: {spec!r}")
        if not _ENV_VAR_IDENT_RE.match(env_var):
            raise ValueError(f"Invalid environment variable name in --header-env: {env_var!r}")
        if not ascii_upper(env_var).startswith("MCP_PARITY_HDR_") and (
            _is_blocked_shield_or_key_env(env_var) or is_dangerous_injector_env_var(env_var)
        ):
            raise ValueError(
                f"Disallowed environment variable '{env_var}' in --header-env"
            )
        raw_val = env_source.get(env_var)
        if raw_val is None or not raw_val.strip():
            raise ValueError(
                f"Environment variable '{env_var}' required by --header-env '{header_name}={env_var}' is unset or empty"
            )
        if "\r" in raw_val or "\n" in raw_val or "\x00" in raw_val:
            raise ValueError(
                f"Header value in environment variable '{env_var}' contains illegal CR/LF/NUL characters"
            )
        resolved_lines.append(f"{header_name}:{raw_val}")
    return _parse_extra_headers(resolved_lines)


def _merge_extra_headers(
    cli_headers: Mapping[str, str],
    env_headers: Mapping[str, str],
) -> dict[str, str]:
    merged: dict[str, str] = dict(cli_headers)
    lower_to_orig = {k.lower(): k for k in merged}
    for hk, hv in env_headers.items():
        prev_k = lower_to_orig.get(hk.lower())
        if prev_k is not None and prev_k != hk:
            del merged[prev_k]
        lower_to_orig[hk.lower()] = hk
        merged[hk] = hv
    return merged


def _redact_single_url(raw_url: str) -> str:
    trailing = ""
    url = raw_url
    while url and url[-1] in ",.;":
        trailing = url[-1] + trailing
        url = url[:-1]
    if url.endswith(")") and "(" not in url:
        trailing = ")" + trailing
        url = url[:-1]

    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        fallback = re.sub(r"(://)[^/@\s]+@", r"\1<redacted>@", url)
        fallback = re.sub(r"\?[^\s#]*", "?<redacted>", fallback)
        fallback = re.sub(r"#[^\s]*", "#<redacted>", fallback)
        return fallback + trailing

    netloc = parts.netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        if ":" in userinfo:
            user, _pw = userinfo.split(":", 1)
            netloc = f"{user}:<redacted>@{hostport}" if user else f"<redacted>@{hostport}"
        else:
            netloc = f"<redacted>@{hostport}"

    query = parts.query
    if query:
        q_tokens = re.split(r"([&;])", query)
        redacted_q: list[str] = []
        for tok in q_tokens:
            if tok in {"&", ";", ""}:
                redacted_q.append(tok)
            elif "=" in tok:
                qk, _qv = tok.split("=", 1)
                redacted_q.append(f"{qk}=<redacted>")
            else:
                redacted_q.append("<redacted>")
        query = "".join(redacted_q)

    fragment = "<redacted>" if parts.fragment else ""
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, query, fragment)) + trailing


def _redact_url_for_display(text: str) -> str:
    if not text or "://" not in text:
        return text
    return _URL_SUBSTRING_RE.sub(lambda m: _redact_single_url(m.group(0)), text)


def _split_command_string(target: str) -> list[str]:
    parts = shlex.split(target, posix=(os.name != "nt"))
    cleaned: list[str] = []
    for p in parts:
        if len(p) >= 2 and ((p[0] == '"' and p[-1] == '"') or (p[0] == "'" and p[-1] == "'")):
            cleaned.append(p[1:-1])
        else:
            cleaned.append(p)
    return cleaned


_SchemaTuple = tuple[
    dict[str, Any] | None, dict[str, Any], dict[str, Any] | None, dict[str, Any] | None
]
_LAST_FETCHED_PROTOCOL_VARIANTS: ContextVar[dict[str, _SchemaTuple] | None] = ContextVar(
    "_last_fetched_protocol_variants",
    default=None,
)
_LAST_FETCHED_OPTIONAL_TOOLS: ContextVar[dict[str, dict[str, Any]] | None] = ContextVar(
    "_last_fetched_optional_tools",
    default=None,
)
_LAST_FETCHED_LEGACY_INITIALIZE: ContextVar[dict[str, dict[str, Any]] | None] = ContextVar(
    "_last_fetched_legacy_initialize",
    default=None,
)
# What `pin` fetches beyond the list catalogs (0.2.3), keyed by protocol era: resource templates
# (finding B) and prompts/get bodies called with placeholder arguments (finding C).
_LAST_FETCHED_PIN_EXTRAS: ContextVar[dict[str, dict[str, Any]] | None] = ContextVar(
    "_last_fetched_pin_extras",
    default=None,
)
_PIN_PROMPT_BODY_LIMIT = 100

_PinExtraCall = Callable[[str, dict[str, Any]], Awaitable[dict[str, Any] | None]]


async def _fetch_pin_extras(
    version: str,
    resources_res: dict[str, Any] | None,
    prompts_res: dict[str, Any] | None,
    call: _PinExtraCall,
) -> None:
    """Fetch resource templates and prompt bodies for `pin` when a holder is set (0.2.3).

    Prompt bodies are fetched with placeholder argument values, the same placeholders runtime
    verification puts where real values appear, so any later call matches the recorded body. A
    prompt with optional arguments is fetched twice: required arguments only, and all of them.
    A call that fails is skipped; `pin` reports it, and the proxy blocks that prompt while
    implicit TOFU is off.
    """
    holder = _LAST_FETCHED_PIN_EXTRAS.get(None)
    if holder is None or version in holder:
        return
    extras: dict[str, Any] = {}
    if resources_res is not None:
        embedded = resources_res.get("resourceTemplates")
        extras["templates"] = list(embedded) if isinstance(embedded, list) else []
        listed_res = await _collect_paginated_catalog(
            "resources/templates/list",
            lambda cur: call("resources/templates/list", {"cursor": cur} if cur else {}),
        )
        listed = listed_res.get("resourceTemplates") if isinstance(listed_res, dict) else None
        extras["listed_templates"] = list(listed) if isinstance(listed, list) else []
    if prompts_res is not None:
        bodies: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
        failed: list[str] = []
        raw_prompts = prompts_res.get("prompts")
        prompt_list = raw_prompts if isinstance(raw_prompts, list) else []
        for prompt in prompt_list[:_PIN_PROMPT_BODY_LIMIT]:
            if not isinstance(prompt, Mapping):
                continue
            p_name = prompt.get("name")
            if not isinstance(p_name, str) or not p_name.strip():
                continue
            raw_args = prompt.get("arguments")
            arg_specs = [
                a
                for a in (raw_args if isinstance(raw_args, list) else [])
                if isinstance(a, Mapping) and isinstance(a.get("name"), str) and a["name"]
            ]
            required = {
                str(a["name"]): prompt_argument_placeholder(str(a["name"]))
                for a in arg_specs
                if a.get("required") is True
            }
            every = {
                str(a["name"]): prompt_argument_placeholder(str(a["name"])) for a in arg_specs
            }
            variants: list[tuple[str, dict[str, Any]]] = [(f"get:{p_name}", required)]
            if len(every) > len(required):
                variants.append((f"get:{p_name}{PROMPT_GET_ALL_ARGS_SUFFIX}", every))
            for key, args in variants:
                params: dict[str, Any] = {"name": p_name}
                if args:
                    params["arguments"] = dict(args)
                try:
                    body = await call("prompts/get", params)
                except (OSError, ValueError, RuntimeError):
                    body = None
                if isinstance(body, dict) and body.get("resultType") != "input_required":
                    bodies[key] = (body, dict(args))
                elif key == f"get:{p_name}":
                    failed.append(p_name)
        extras["prompt_bodies"] = bodies
        extras["prompt_bodies_failed"] = failed
        extras["prompt_bodies_skipped"] = max(0, len(prompt_list) - _PIN_PROMPT_BODY_LIMIT)
    holder[version] = extras


# Bounded tail of a stdio probe server's stderr. ``pin``/``verify``/``diff``
# show it when the probe fails, so a server that dies on start-up (missing
# token, bad flag, crash) explains itself instead of "Connection lost".
_STDIO_STDERR_TAIL_BYTES = 4096
_STDIO_STDERR_MAX_LINES = 20
_SECRETISH_ENV_NAME_RE = re.compile(
    r"(?i)(TOKEN|SECRET|PASSW|API_?KEY|ACCESS_?KEY|PRIVATE|CREDENTIAL|AUTH|_PAT\b|COOKIE|SESSION)"
)
_LAST_STDIO_PROBE_STDERR: ContextVar[dict[str, Any] | None] = ContextVar(
    "_last_stdio_probe_stderr",
    default=None,
)


def _remember_stdio_probe_stderr(tail: bytes, returncode: int | None) -> None:
    holder = _LAST_STDIO_PROBE_STDERR.get(None)
    if holder is None:
        return
    if tail:
        holder["tail"] = bytes(tail[-_STDIO_STDERR_TAIL_BYTES:])
    if returncode is not None:
        holder["returncode"] = returncode


def _format_stdio_stderr_tail(
    holder: Mapping[str, Any] | None,
    *,
    secret_values: tuple[str, ...] = (),
) -> list[str]:
    """Return display-safe lines for a failed stdio probe (no Rich markup applied)."""
    if not holder:
        return []
    out: list[str] = []
    returncode = holder.get("returncode")
    if isinstance(returncode, int):
        out.append(f"Server process exited on its own with code {returncode}.")
    tail = holder.get("tail")
    if not isinstance(tail, (bytes, bytearray)) or not tail:
        return out
    text = bytes(tail).decode("utf-8", errors="replace")
    text = _ANSI_ESCAPE_RE.sub("", text)
    for value in secret_values:
        if len(value) >= 8:
            text = text.replace(value, "[REDACTED:ENV]")
    text = _redact_surface_secrets(text)
    text = _redact_url_for_display(text)
    lines: list[str] = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = _UNSAFE_CONSOLE_CTL_RE.sub("", raw).rstrip()
        if line.strip():
            lines.append(line[:300])
    if len(bytes(tail)) >= _STDIO_STDERR_TAIL_BYTES and lines:
        lines = lines[1:]  # the first line may be cut in the middle
    lines = lines[-_STDIO_STDERR_MAX_LINES:]
    if lines:
        out.append(f"Server stderr (last {len(lines)} line{'s' if len(lines) != 1 else ''}):")
        out.extend(f"  {line}" for line in lines)
    return out


def _remember_legacy_initialize(init_result: Mapping[str, Any]) -> None:
    holder = _LAST_FETCHED_LEGACY_INITIALIZE.get(None)
    if holder is not None and isinstance(init_result, Mapping):
        holder.setdefault(LEGACY_PROTOCOL_VERSION, dict(init_result))
_FULL_LEGACY_PROBE_CAPABILITIES: dict[str, Any] = {
    "roots": {"listChanged": True},
    "sampling": {},
    "elicitation": {"form": {}, "url": {}},
}


def _tool_names_from_result(tools_res: Mapping[str, Any] | None) -> set[str]:
    if not isinstance(tools_res, Mapping):
        return set()
    raw = tools_res.get("tools")
    if not isinstance(raw, list):
        return set()
    return {
        str(t["name"])
        for t in raw
        if isinstance(t, Mapping) and isinstance(t.get("name"), str) and str(t["name"]).strip()
    }


def _build_modern_meta(proto_ver: str = MCP_PROTOCOL_VERSION) -> dict[str, Any]:
    return {
        "io.modelcontextprotocol/protocolVersion": proto_ver,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "mcp-parity", "version": __version__},
    }


def _decode_http_jsonrpc_body(
    resp: httpx.Response,
    *,
    max_buffer_bytes: int | None = None,
    max_json_depth: int = 64,
) -> dict[str, Any] | None:
    """Extract first JSON-RPC object from either application/json or text/event-stream body."""
    raw_bytes = resp.content or b""
    if not raw_bytes.strip():
        return None
    ctype = resp.headers.get("content-type", "").lower()
    if "text/event-stream" in ctype:
        assembler = (
            SseFrameAssembler(max_buffer_bytes=max_buffer_bytes)
            if max_buffer_bytes is not None
            else SseFrameAssembler()
        )
        try:
            events = assembler.feed_chunk(raw_bytes)
        except (ShieldError, ValueError):
            return None
        for ev in events:
            if not ev.data.strip():
                continue
            with contextlib.suppress(ShieldError, json.JSONDecodeError, RecursionError, ValueError):
                parsed = parse_json_strict(ev.data.encode("utf-8"), max_depth=max_json_depth)
                if isinstance(parsed, dict):
                    return parsed
        trailing = assembler.flush()
        if trailing is not None and trailing.data.strip():
            with contextlib.suppress(ShieldError, json.JSONDecodeError, RecursionError, ValueError):
                parsed = parse_json_strict(trailing.data.encode("utf-8"), max_depth=max_json_depth)
                if isinstance(parsed, dict):
                    return parsed
        return None
    with contextlib.suppress(ShieldError, json.JSONDecodeError, RecursionError, ValueError):
        parsed = parse_json_strict(raw_bytes, max_depth=max_json_depth)
        if isinstance(parsed, dict):
            return parsed
    return None


def _base_safe_fetch_headers(extra_headers: dict[str, str] | None) -> dict[str, str]:
    req_headers: dict[str, str] = {}
    if extra_headers:
        for hk, hv in extra_headers.items():
            hl = hk.lower()
            if hl in _RESERVED_OUTBOUND_BRIDGE_HEADERS or hl.startswith("mcp-"):
                continue
            req_headers[hk] = hv
    return req_headers


class _CatalogPaginationError(RuntimeError):
    """Fail-closed error raised on pagination loops, page-cap overflow, or page-2+ failures."""


class _UnsupportedUpstreamProtocolError(_CatalogPaginationError):
    """Fail-closed: upstream `initialize` answered a protocolVersion that `wrap` rejects (RCA4-c1).

    Subclasses _CatalogPaginationError so every discovery probe re-raises it instead of
    falling back to another era.
    """


def _close_subprocess_transport(proc: asyncio.subprocess.Process) -> None:
    """Close a finished probe process's transport and its pipe transports."""
    transport = getattr(proc, "_transport", None)
    if transport is not None:
        with contextlib.suppress(Exception):
            transport.close()


def _check_upstream_init_protocol(init_result: Mapping[str, Any]) -> None:
    """Apply wrap's upstream-initialize version check during pin/verify discovery."""
    if "protocolVersion" not in init_result:
        return
    up_ver = init_result.get("protocolVersion")
    if isinstance(up_ver, str) and up_ver in SUPPORTED_PROTOCOL_VERSIONS:
        return
    supported = ", ".join(sorted(SUPPORTED_PROTOCOL_VERSIONS))
    raise _UnsupportedUpstreamProtocolError(
        f"Upstream initialize answered protocolVersion {up_ver!r}, which mcp-parity does not "
        f"support (supported: {supported}). `wrap` and `proxy` would reject this server "
        "(-32020 unsupported_protocol_version), so it was not pinned. Update the server's MCP SDK."
    )


_CATALOG_PAGE_META: dict[str, tuple[str, str]] = {
    "tools/list": ("tools", "name"),
    "resources/list": ("resources", "uri"),
    "resources/templates/list": ("resourceTemplates", "uriTemplate"),
    "prompts/list": ("prompts", "name"),
}


async def _collect_paginated_catalog(
    method: str,
    fetch_page: Callable[[str | None], Awaitable[dict[str, Any] | None]],
    *,
    max_pages: int = 64,
) -> dict[str, Any] | None:
    """Fetch and merge paginated MCP catalog pages with cycle, cap, and duplicate checks."""
    list_key, id_key = _CATALOG_PAGE_META[method]
    first_res = await fetch_page(None)
    if first_res is None:
        return None
    if not isinstance(first_res, dict):
        raise _CatalogPaginationError(f"Expected dict result for {method} page 1")

    next_cursor = first_res.get("nextCursor")
    if next_cursor is not None and (isinstance(next_cursor, bool) or not isinstance(next_cursor, str)):
        raise _CatalogPaginationError(f"Invalid nextCursor type in {method} page 1")
    if not next_cursor:
        return first_res

    first_items = first_res.get(list_key)
    if first_items is None:
        first_items = []
    elif not isinstance(first_items, list):
        raise _CatalogPaginationError(f"Invalid {list_key!r} list in {method} page 1")

    merged_items: list[Any] = list(first_items)
    seen_ids: set[str] = {
        item[id_key]
        for item in first_items
        if isinstance(item, Mapping) and isinstance(item.get(id_key), str)
    }
    merged_templates: list[Any] | None = None
    seen_template_uris: set[str] = set()
    if method == "resources/list" and isinstance(first_res.get("resourceTemplates"), list):
        merged_templates = list(first_res["resourceTemplates"])
        for tmpl in merged_templates:
            if isinstance(tmpl, Mapping) and isinstance(tmpl.get("uriTemplate"), str):
                seen_template_uris.add(tmpl["uriTemplate"])

    seen_cursors: set[str] = set()
    page_num = 1
    while next_cursor:
        if next_cursor in seen_cursors:
            raise _CatalogPaginationError(
                f"Pagination cursor loop detected in {method}: {next_cursor!r}"
            )
        if page_num >= max_pages:
            raise _CatalogPaginationError(
                f"Pagination exceeded max_pages={max_pages} in {method}"
            )
        seen_cursors.add(next_cursor)
        page_num += 1
        page_res = await fetch_page(next_cursor)
        if page_res is None or not isinstance(page_res, dict):
            raise _CatalogPaginationError(
                f"Paginated {method} failed on page {page_num} (cursor={next_cursor!r})"
            )
        page_items = page_res.get(list_key)
        if page_items is None:
            page_items = []
        elif not isinstance(page_items, list):
            raise _CatalogPaginationError(
                f"Invalid {list_key!r} list in {method} page {page_num}"
            )
        for item in page_items:
            if isinstance(item, Mapping) and isinstance(item.get(id_key), str):
                item_id = item[id_key]
                if item_id in seen_ids:
                    raise _CatalogPaginationError(
                        f"Duplicate {id_key} {item_id!r} across paginated {method} pages"
                    )
                seen_ids.add(item_id)
        merged_items.extend(page_items)

        if method == "resources/list" and isinstance(page_res.get("resourceTemplates"), list):
            if merged_templates is None:
                merged_templates = []
            for tmpl in page_res["resourceTemplates"]:
                if isinstance(tmpl, Mapping) and isinstance(tmpl.get("uriTemplate"), str):
                    tu = tmpl["uriTemplate"]
                    if tu in seen_template_uris:
                        raise _CatalogPaginationError(
                            f"Duplicate uriTemplate {tu!r} across paginated resources/list pages"
                        )
                    seen_template_uris.add(tu)
                merged_templates.append(tmpl)

        raw_next = page_res.get("nextCursor")
        if raw_next is not None and (isinstance(raw_next, bool) or not isinstance(raw_next, str)):
            raise _CatalogPaginationError(
                f"Invalid nextCursor type in {method} page {page_num}"
            )
        next_cursor = raw_next or None

    merged_res = {k: v for k, v in first_res.items() if k != "nextCursor"}
    merged_res[list_key] = merged_items
    if merged_templates is not None:
        merged_res["resourceTemplates"] = merged_templates
    return merged_res


async def _fetch_schemas_http(
    url: str,
    *,
    cfg: ShieldConfig,
    extra_headers: dict[str, str] | None = None,
) -> _SchemaTuple:
    pinned = await SsrfGuard.validate_and_resolve_upstream_url_async(
        url,
        allow_loopback=cfg.allow_loopback_upstream,
        allow_http=cfg.allow_http_upstream,
    )
    variants: dict[str, _SchemaTuple] = {}
    errors: list[Exception] = []

    async with httpx.AsyncClient(
        transport=PinningHttpxTransport(pinned),
        timeout=httpx.Timeout(cfg.upstream_timeout_seconds),
        follow_redirects=False,
        trust_env=False,
    ) as client:
        # 1) Probe MCP 2026-07-28 (params._meta envelope + MCP-Protocol-Version + Mcp-Method)
        try:
            next_id26 = 1

            async def _rpc26(
                method: str,
                req_id: int | None = None,
                *,
                cursor: str | None = None,
                params: dict[str, Any] | None = None,
            ) -> tuple[dict[str, Any] | None, int]:
                nonlocal next_id26
                if req_id is None:
                    req_id = next_id26
                    next_id26 += 1
                req_headers = _base_safe_fetch_headers(extra_headers)
                req_headers.update(
                    {
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                        "MCP-Protocol-Version": MODERN_PROTOCOL_VERSION,
                        "Mcp-Method": method,
                    }
                )
                params_obj: dict[str, Any] = dict(params or {})
                params_obj["_meta"] = _build_modern_meta(MODERN_PROTOCOL_VERSION)
                if cursor is not None:
                    params_obj["cursor"] = cursor
                if isinstance(params_obj.get("name"), str):
                    req_headers["Mcp-Name"] = params_obj["name"]
                resp = await client.post(
                    url,
                    headers=req_headers,
                    json={"jsonrpc": "2.0", "id": req_id, "method": method, "params": params_obj},
                )
                if resp.status_code >= 400:
                    return None, resp.status_code
                body = _decode_http_jsonrpc_body(resp, max_buffer_bytes=cfg.max_sse_buffer_bytes)
                if isinstance(body, dict) and isinstance(body.get("result"), dict):
                    return body["result"], resp.status_code
                return None, resp.status_code

            discover_26, disc_status = await _rpc26("server/discover")
            tools_status = 200

            async def _rpc26_result(method_name: str, params: dict[str, Any]) -> dict[str, Any] | None:
                cur = params.get("cursor")
                rest = {k: v for k, v in params.items() if k != "cursor"}
                res_obj, _st = await _rpc26(
                    method_name, cursor=cur if isinstance(cur, str) else None, params=rest
                )
                return res_obj

            async def _fetch26_page(method_name: str, cursor: str | None) -> dict[str, Any] | None:
                nonlocal tools_status
                res_obj, st = await _rpc26(method_name, cursor=cursor)
                if method_name == "tools/list" and cursor is None:
                    tools_status = st
                return res_obj

            tools_26 = await _collect_paginated_catalog(
                "tools/list", lambda cur: _fetch26_page("tools/list", cur)
            )
            if tools_26 is not None:
                resources_26 = await _collect_paginated_catalog(
                    "resources/list", lambda cur: _fetch26_page("resources/list", cur)
                )
                prompts_26 = await _collect_paginated_catalog(
                    "prompts/list", lambda cur: _fetch26_page("prompts/list", cur)
                )
                await _fetch_pin_extras(
                    MODERN_PROTOCOL_VERSION,
                    resources_26,
                    prompts_26,
                    lambda m, p: _rpc26_result(m, p),
                )
                variants[MODERN_PROTOCOL_VERSION] = (
                    discover_26,
                    tools_26,
                    resources_26,
                    prompts_26,
                )
            elif discover_26 is not None and tools_status < 400:
                resources_26 = await _collect_paginated_catalog(
                    "resources/list", lambda cur: _fetch26_page("resources/list", cur)
                )
                prompts_26 = await _collect_paginated_catalog(
                    "prompts/list", lambda cur: _fetch26_page("prompts/list", cur)
                )
                await _fetch_pin_extras(
                    MODERN_PROTOCOL_VERSION,
                    resources_26,
                    prompts_26,
                    lambda m, p: _rpc26_result(m, p),
                )
                variants[MODERN_PROTOCOL_VERSION] = (
                    discover_26,
                    {"tools": []},
                    resources_26,
                    prompts_26,
                )
            elif cfg.strict_protocol_version:
                raise RuntimeError(
                    f"MCP 2026-07-28 schema probe failed (discover HTTP {disc_status}, tools/list HTTP {tools_status})"
                )
        except _CatalogPaginationError:
            raise
        except Exception as exc26:
            errors.append(exc26)
            if cfg.strict_protocol_version:
                raise

        # 2) Probe MCP 2025-11-25 (initialize handshake + Mcp-Session-Id) when non-strict
        if not cfg.strict_protocol_version:
            session_id_25: str | None = None
            try:
                init_headers = _base_safe_fetch_headers(extra_headers)
                init_headers.update(
                    {
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                    }
                )
                init_resp = await client.post(
                    url,
                    headers=init_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": LEGACY_PROTOCOL_VERSION,
                            "capabilities": {},
                            "clientInfo": {"name": "mcp-parity", "version": __version__},
                        },
                    },
                )
                init_resp.raise_for_status()
                init_body = _decode_http_jsonrpc_body(init_resp, max_buffer_bytes=cfg.max_sse_buffer_bytes)
                if not isinstance(init_body, dict) or not isinstance(init_body.get("result"), dict):
                    raise RuntimeError(f"Upstream rejected 2025-11-25 initialize: {init_body!r}")
                _check_upstream_init_protocol(init_body["result"])
                _remember_legacy_initialize(init_body["result"])
                session_id_25 = init_resp.headers.get("mcp-session-id")

                notif_headers = _base_safe_fetch_headers(extra_headers)
                notif_headers.update(
                    {
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                        "MCP-Protocol-Version": LEGACY_PROTOCOL_VERSION,
                    }
                )
                if session_id_25:
                    notif_headers["Mcp-Session-Id"] = session_id_25
                await client.post(
                    url,
                    headers=notif_headers,
                    json={"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                )

                next_id25 = 11

                async def _rpc25(
                    method: str,
                    *,
                    cursor: str | None = None,
                    params: dict[str, Any] | None = None,
                ) -> dict[str, Any] | None:
                    nonlocal next_id25
                    req_id = next_id25
                    next_id25 += 1
                    r_hdrs = _base_safe_fetch_headers(extra_headers)
                    r_hdrs.update(
                        {
                            "Content-Type": "application/json",
                            "Accept": "application/json, text/event-stream",
                            "MCP-Protocol-Version": LEGACY_PROTOCOL_VERSION,
                        }
                    )
                    if session_id_25:
                        r_hdrs["Mcp-Session-Id"] = session_id_25
                    params_obj: dict[str, Any] = dict(params or {})
                    if cursor is not None:
                        params_obj["cursor"] = cursor
                    resp = await client.post(
                        url,
                        headers=r_hdrs,
                        json={"jsonrpc": "2.0", "id": req_id, "method": method, "params": params_obj},
                    )
                    if resp.status_code >= 400:
                        return None
                    body = _decode_http_jsonrpc_body(resp, max_buffer_bytes=cfg.max_sse_buffer_bytes)
                    if isinstance(body, dict) and isinstance(body.get("result"), dict):
                        return body["result"]
                    return None

                tools_25 = await _collect_paginated_catalog(
                    "tools/list", lambda cur: _rpc25("tools/list", cursor=cur)
                )
                if tools_25 is not None:
                    resources_25 = await _collect_paginated_catalog(
                        "resources/list", lambda cur: _rpc25("resources/list", cursor=cur)
                    )
                    prompts_25 = await _collect_paginated_catalog(
                        "prompts/list", lambda cur: _rpc25("prompts/list", cursor=cur)
                    )
                    await _fetch_pin_extras(
                        LEGACY_PROTOCOL_VERSION,
                        resources_25,
                        prompts_25,
                        lambda m, p: _rpc25(m, params=p),
                    )
                    variants[LEGACY_PROTOCOL_VERSION] = (
                        None,
                        tools_25,
                        resources_25,
                        prompts_25,
                    )
            except _CatalogPaginationError:
                raise
            except Exception as exc25:
                errors.append(exc25)
            finally:
                if session_id_25:
                    del_headers = _base_safe_fetch_headers(extra_headers)
                    del_headers.update(
                        {
                            "MCP-Protocol-Version": LEGACY_PROTOCOL_VERSION,
                            "Mcp-Session-Id": session_id_25,
                        }
                    )
                    with contextlib.suppress(Exception):
                        await client.delete(url, headers=del_headers)

        opt_tools: dict[str, dict[str, Any]] = {}
        if LEGACY_PROTOCOL_VERSION in variants and not cfg.strict_protocol_version:
            base_25_names = _tool_names_from_result(variants[LEGACY_PROTOCOL_VERSION][1])
            modern_extra = (
                _tool_names_from_result(variants[MODERN_PROTOCOL_VERSION][1]) - base_25_names
                if MODERN_PROTOCOL_VERSION in variants
                else set()
            )
            if modern_extra or MODERN_PROTOCOL_VERSION not in variants:
                opt_sid: str | None = None
                try:
                    init_opt_hdrs = _base_safe_fetch_headers(extra_headers)
                    init_opt_hdrs.update(
                        {
                            "Content-Type": "application/json",
                            "Accept": "application/json, text/event-stream",
                        }
                    )
                    init_opt_resp = await client.post(
                        url,
                        headers=init_opt_hdrs,
                        json={
                            "jsonrpc": "2.0",
                            "id": 20,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": LEGACY_PROTOCOL_VERSION,
                                "capabilities": _FULL_LEGACY_PROBE_CAPABILITIES,
                                "clientInfo": {"name": "mcp-parity", "version": __version__},
                            },
                        },
                    )
                    if init_opt_resp.status_code < 400:
                        init_opt_body = _decode_http_jsonrpc_body(init_opt_resp, max_buffer_bytes=cfg.max_sse_buffer_bytes)
                        if isinstance(init_opt_body, dict) and isinstance(init_opt_body.get("result"), dict):
                            opt_sid = init_opt_resp.headers.get("mcp-session-id")
                            opt_hdrs = _base_safe_fetch_headers(extra_headers)
                            opt_hdrs.update(
                                {
                                    "Content-Type": "application/json",
                                    "Accept": "application/json, text/event-stream",
                                    "MCP-Protocol-Version": LEGACY_PROTOCOL_VERSION,
                                }
                            )
                            if opt_sid:
                                opt_hdrs["Mcp-Session-Id"] = opt_sid
                            await client.post(
                                url,
                                headers=opt_hdrs,
                                json={"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                            )
                            opt_req_id = 21

                            async def _fetch_opt_page(cursor: str | None) -> dict[str, Any] | None:
                                nonlocal opt_req_id
                                rid = opt_req_id
                                opt_req_id += 1
                                params_obj: dict[str, Any] = (
                                    {"cursor": cursor} if cursor is not None else {}
                                )
                                tl_opt_resp = await client.post(
                                    url,
                                    headers=opt_hdrs,
                                    json={
                                        "jsonrpc": "2.0",
                                        "id": rid,
                                        "method": "tools/list",
                                        "params": params_obj,
                                    },
                                )
                                if tl_opt_resp.status_code >= 400:
                                    return None
                                tl_opt_body = _decode_http_jsonrpc_body(
                                    tl_opt_resp, max_buffer_bytes=cfg.max_sse_buffer_bytes
                                )
                                if isinstance(tl_opt_body, dict) and isinstance(
                                    tl_opt_body.get("result"), dict
                                ):
                                    return tl_opt_body["result"]
                                return None

                            full_tools_res = await _collect_paginated_catalog(
                                "tools/list", _fetch_opt_page
                            )
                            if full_tools_res is not None and (
                                _tool_names_from_result(full_tools_res) - base_25_names
                            ):
                                opt_tools[LEGACY_PROTOCOL_VERSION] = full_tools_res
                except _CatalogPaginationError:
                    raise
                except Exception:  # noqa: S110 - optional legacy-variant probe; the base catalog stays authoritative
                    pass
                finally:
                    if opt_sid:
                        del_opt_hdrs = _base_safe_fetch_headers(extra_headers)
                        del_opt_hdrs.update(
                            {
                                "MCP-Protocol-Version": LEGACY_PROTOCOL_VERSION,
                                "Mcp-Session-Id": opt_sid,
                            }
                        )
                        with contextlib.suppress(Exception):
                            await client.delete(url, headers=del_opt_hdrs)

    if not variants:
        if errors:
            raise errors[0]
        raise RuntimeError("Upstream failed to respond to MCP schema discovery probes")

    holder = _LAST_FETCHED_PROTOCOL_VARIANTS.get(None)
    if holder is not None:
        holder.update(variants)
    else:
        _LAST_FETCHED_PROTOCOL_VARIANTS.set(variants)
    opt_holder = _LAST_FETCHED_OPTIONAL_TOOLS.get(None)
    if opt_holder is not None and opt_tools:
        opt_holder.update(opt_tools)
    return variants.get(MODERN_PROTOCOL_VERSION) or variants[LEGACY_PROTOCOL_VERSION]


async def _fetch_schemas_stdio(
    cmd_argv: list[str],
    *,
    cfg: ShieldConfig,
    extra_env: Mapping[str, str] | None = None,
) -> _SchemaTuple:
    blocked = (
        cfg.schema_lock.hmac_env_var,
        getattr(cfg, "audit_hmac_env_var", "MCP_PARITY_AUDIT_KEY"),
    )
    # --- [E] başlangıç ---
    allow_dangerous = bool(getattr(cfg, "allow_dangerous_env", False))
    filtered_extra_env = (
        {
            str(ek): str(ev)
            for ek, ev in extra_env.items()
            if not _is_blocked_shield_or_key_env(str(ek), extra_blocked_keys=blocked)
        }
        if extra_env
        else None
    )
    env = build_sanitized_env(
        os.environ,
        allow_extra_keys=cfg.pass_env_vars,
        blocked_keys=blocked,
        allow_dangerous_env=allow_dangerous,
        untrusted_env=filtered_extra_env,
    )
    # --- [E] bitiş ---
    resolved_argv = resolve_subprocess_command(cmd_argv, env=env)
    resolved_argv = prepare_safe_subprocess_argv(resolved_argv, env=env)

    async def _probe_stdio_era(
        era: str,
        timeout_sec: float,
        *,
        capabilities: dict[str, Any] | None = None,
    ) -> _SchemaTuple | None:
        proc = await asyncio.create_subprocess_exec(
            *resolved_argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            limit=cfg.max_line_bytes,
        )
        if proc.stdin is None or proc.stdout is None:
            raise RuntimeError("internal invariant violated: proc.stdin is not None and proc.stdout is not None")

        stderr_tail = bytearray()

        async def _drain_stderr() -> None:
            # Read stderr while the probe runs and keep only the last few KiB,
            # which explain a failed start-up.
            if proc.stderr is None:
                return
            while True:
                chunk = await proc.stderr.read(4096)
                if not chunk:
                    return
                stderr_tail.extend(chunk)
                if len(stderr_tail) > 2 * _STDIO_STDERR_TAIL_BYTES:
                    del stderr_tail[: len(stderr_tail) - _STDIO_STDERR_TAIL_BYTES]

        stderr_task = asyncio.create_task(_drain_stderr())

        async def _send_and_read(
            payload: dict[str, Any], expect_id: int | None
        ) -> tuple[dict[str, Any] | None, bool]:
            raw_out = dumps_utf8_safe(payload) + b"\n"
            proc.stdin.write(raw_out)
            await proc.stdin.drain()
            if expect_id is None:
                return None, False
            while True:
                line = await proc.stdout.readline()
                if not line:
                    return None, False
                stripped_line = line.strip()
                if not stripped_line:
                    continue
                try:
                    obj = parse_json_strict(stripped_line, max_depth=cfg.max_json_depth)
                except (ShieldError, json.JSONDecodeError, RecursionError, ValueError):
                    continue
                if isinstance(obj, dict) and obj.get("id") == expect_id:
                    if isinstance(obj.get("result"), dict):
                        return obj["result"], False
                    return None, "error" in obj

        try:
            async def _exchange() -> _SchemaTuple | None:
                next_req_id = 1

                async def _next_call(
                    method: str,
                    *,
                    base_params: dict[str, Any] | None = None,
                    cursor: str | None = None,
                ) -> tuple[dict[str, Any] | None, bool]:
                    nonlocal next_req_id
                    rid = next_req_id
                    next_req_id += 1
                    params_obj: dict[str, Any] = dict(base_params or {})
                    if cursor is not None:
                        params_obj["cursor"] = cursor
                    return await _send_and_read(
                        {"jsonrpc": "2.0", "id": rid, "method": method, "params": params_obj},
                        rid,
                    )

                if era == LEGACY_PROTOCOL_VERSION:
                    init_res, init_err = await _next_call(
                        "initialize",
                        base_params={
                            "protocolVersion": LEGACY_PROTOCOL_VERSION,
                            "capabilities": capabilities if capabilities is not None else {},
                            "clientInfo": {"name": "mcp-parity", "version": __version__},
                        },
                    )
                    if init_err or init_res is None:
                        return None
                    _check_upstream_init_protocol(init_res)
                    _remember_legacy_initialize(init_res)
                    await _send_and_read(
                        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                        None,
                    )

                    async def _fetch25(method_name: str, cursor: str | None) -> dict[str, Any] | None:
                        res_obj, is_err = await _next_call(method_name, cursor=cursor)
                        return None if is_err else res_obj

                    tools_res = await _collect_paginated_catalog(
                        "tools/list", lambda cur: _fetch25("tools/list", cur)
                    )
                    if tools_res is None:
                        return None
                    resources_res = await _collect_paginated_catalog(
                        "resources/list", lambda cur: _fetch25("resources/list", cur)
                    )
                    prompts_res = await _collect_paginated_catalog(
                        "prompts/list", lambda cur: _fetch25("prompts/list", cur)
                    )

                    async def _extra25(method_name: str, params: dict[str, Any]) -> dict[str, Any] | None:
                        res_obj, is_err = await _next_call(method_name, base_params=params)
                        return None if is_err else res_obj

                    await _fetch_pin_extras(
                        LEGACY_PROTOCOL_VERSION, resources_res, prompts_res, _extra25
                    )
                    return None, tools_res, resources_res, prompts_res

                meta26 = _build_modern_meta(MODERN_PROTOCOL_VERSION)
                discover_res, _disc_err = await _next_call(
                    "server/discover", base_params={"_meta": meta26}
                )
                tools_err_flag = False

                async def _fetch26(method_name: str, cursor: str | None) -> dict[str, Any] | None:
                    nonlocal tools_err_flag
                    res_obj, is_err = await _next_call(
                        method_name, base_params={"_meta": meta26}, cursor=cursor
                    )
                    if method_name == "tools/list" and cursor is None:
                        tools_err_flag = is_err
                    return None if is_err else res_obj

                tools_res = await _collect_paginated_catalog(
                    "tools/list", lambda cur: _fetch26("tools/list", cur)
                )
                if tools_res is None:
                    if discover_res is not None and not tools_err_flag:
                        tools_res = {"tools": []}
                    else:
                        return None
                resources_res = await _collect_paginated_catalog(
                    "resources/list", lambda cur: _fetch26("resources/list", cur)
                )
                prompts_res = await _collect_paginated_catalog(
                    "prompts/list", lambda cur: _fetch26("prompts/list", cur)
                )

                async def _extra26(method_name: str, params: dict[str, Any]) -> dict[str, Any] | None:
                    res_obj, is_err = await _next_call(
                        method_name, base_params={**params, "_meta": meta26}
                    )
                    return None if is_err else res_obj

                await _fetch_pin_extras(
                    MODERN_PROTOCOL_VERSION, resources_res, prompts_res, _extra26
                )
                return discover_res, tools_res, resources_res, prompts_res

            return await asyncio.wait_for(_exchange(), timeout=timeout_sec)
        finally:
            with contextlib.suppress(Exception):
                if proc.stdin and not proc.stdin.is_closing():
                    proc.stdin.close()
            grace_sec = cfg.schema_lock.kill_grace_ms / 1000.0
            if proc.returncode is None:
                # On Windows the Proactor loop learns a child's exit code from
                # a wait callback that can still be queued when stdout has
                # already hit EOF, so a server that died on start-up would be
                # reported as stopped by the probe. Give that callback a short
                # moment before deciding the server is still running.
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(proc.wait(), timeout=min(grace_sec, 0.2))
            exited_on_own = proc.returncode
            if proc.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=grace_sec)
                except TimeoutError:
                    with contextlib.suppress(ProcessLookupError):
                        proc.kill()
            # Process.wait() also waits until the stdout/stderr pipes are
            # closed. Run it even when the server has already exited (for
            # example after EOF), so asyncio.run() does not close the loop with
            # the pipe transports still open; Windows (Proactor) reports those
            # as unclosed-transport ResourceWarnings at garbage collection.
            with contextlib.suppress(Exception):
                await asyncio.wait_for(proc.wait(), timeout=max(grace_sec, 1.0))
            # wait_for() cancels and awaits the drain task if stderr is still
            # held open (for example by a grandchild process).
            with contextlib.suppress(Exception):
                await asyncio.wait_for(stderr_task, timeout=0.5)
            _remember_stdio_probe_stderr(bytes(stderr_tail), exited_on_own)
            _close_subprocess_transport(proc)
            # Let the transports' deferred connection_lost callbacks run.
            await asyncio.sleep(0)
            await asyncio.sleep(0)

    variants: dict[str, _SchemaTuple] = {}
    errors: list[Exception] = []

    if cfg.strict_protocol_version:
        res26 = await _probe_stdio_era(MODERN_PROTOCOL_VERSION, cfg.upstream_timeout_seconds)
        if res26 is None:
            raise RuntimeError("Stdio server failed MCP 2026-07-28 schema discovery under strict_protocol_version")
        variants[MODERN_PROTOCOL_VERSION] = res26
    else:
        try:
            res25 = await _probe_stdio_era(LEGACY_PROTOCOL_VERSION, cfg.upstream_timeout_seconds)
            if res25 is not None:
                variants[LEGACY_PROTOCOL_VERSION] = res25
        except _CatalogPaginationError:
            raise
        except Exception as exc25:
            errors.append(exc25)

        modern_timeout = (
            min(2.5, cfg.upstream_timeout_seconds)
            if LEGACY_PROTOCOL_VERSION in variants
            else cfg.upstream_timeout_seconds
        )
        try:
            res26 = await _probe_stdio_era(MODERN_PROTOCOL_VERSION, modern_timeout)
            if res26 is not None:
                variants[MODERN_PROTOCOL_VERSION] = res26
        except _CatalogPaginationError:
            raise
        except Exception as exc26:
            errors.append(exc26)

    if not variants:
        if errors:
            raise errors[0]
        raise RuntimeError("Stdio server failed both MCP 2026-07-28 and 2025-11-25 schema probes")

    opt_tools: dict[str, dict[str, Any]] = {}
    if LEGACY_PROTOCOL_VERSION in variants and not cfg.strict_protocol_version:
        base_25_names = _tool_names_from_result(variants[LEGACY_PROTOCOL_VERSION][1])
        modern_extra = (
            _tool_names_from_result(variants[MODERN_PROTOCOL_VERSION][1]) - base_25_names
            if MODERN_PROTOCOL_VERSION in variants
            else set()
        )
        if modern_extra or MODERN_PROTOCOL_VERSION not in variants:
            try:
                opt_tup = await _probe_stdio_era(
                    LEGACY_PROTOCOL_VERSION,
                    min(2.5, cfg.upstream_timeout_seconds),
                    capabilities=_FULL_LEGACY_PROBE_CAPABILITIES,
                )
                if opt_tup is not None and (
                    _tool_names_from_result(opt_tup[1]) - base_25_names
                ):
                    opt_tools[LEGACY_PROTOCOL_VERSION] = opt_tup[1]
            except _CatalogPaginationError:
                raise
            except Exception:  # noqa: S110 - optional legacy-variant probe; the base catalog stays authoritative
                pass

    holder = _LAST_FETCHED_PROTOCOL_VARIANTS.get(None)
    if holder is not None:
        holder.update(variants)
    else:
        _LAST_FETCHED_PROTOCOL_VARIANTS.set(variants)
    opt_holder = _LAST_FETCHED_OPTIONAL_TOOLS.get(None)
    if opt_holder is not None and opt_tools:
        opt_holder.update(opt_tools)
    return variants.get(MODERN_PROTOCOL_VERSION) or variants[LEGACY_PROTOCOL_VERSION]


async def _fetch_live_schemas(
    target: str,
    *,
    stdio: bool,
    cfg: ShieldConfig,
    extra_headers: dict[str, str] | None = None,
    cmd_argv: list[str] | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any], dict[str, Any] | None, dict[str, Any] | None]:
    if stdio:
        resolved_argv = list(cmd_argv) if cmd_argv is not None else _split_command_string(target)
        if not resolved_argv:
            raise ValueError("Empty stdio command")
        return await _fetch_schemas_stdio(resolved_argv, cfg=cfg, extra_env=extra_env)
    return await _fetch_schemas_http(target, cfg=cfg, extra_headers=extra_headers)


# --- [S] başlangıç ---
def _encode_ndjson_line_bounded(
    payload: dict[str, Any], *, max_line_bytes: int | None = None
) -> tuple[bytes, bool]:
    encoded = dumps_utf8_safe(payload) + b"\n"
    if max_line_bytes is not None and len(encoded) > max_line_bytes:
        return encoded, False
    return encoded, True


def _write_ndjson_stdout(
    payload: dict[str, Any], *, max_line_bytes: int | None = None
) -> bool:
    encoded, ok = _encode_ndjson_line_bounded(payload, max_line_bytes=max_line_bytes)
    if not ok:
        return False
    out_buf = getattr(sys.stdout, "buffer", None)
    with contextlib.suppress(BrokenPipeError, ConnectionResetError, OSError):
        if out_buf is not None:
            out_buf.write(encoded)
            out_buf.flush()
        else:
            sys.stdout.write(encoded.decode("utf-8"))
            sys.stdout.flush()
    return True
# --- [S] bitiş ---


def _is_sensitive_header_name(header_name: str) -> bool:
    lname = header_name.strip().lower()
    return any(kw in lname for kw in _SENSITIVE_HEADER_KEYWORDS)


def _format_guarded_cmd_preview(command: str, args: list[Any]) -> str:
    masked: list[str] = []
    idx = 0
    str_args = [str(a) for a in args]
    while idx < len(str_args):
        tok = str_args[idx]
        if tok == "--header" and idx + 1 < len(str_args):
            raw_hdr = str_args[idx + 1]
            if ":" in raw_hdr:
                hname, hval = raw_hdr.split(":", 1)
                if _is_sensitive_header_name(hname):
                    masked.extend(["--header", f"{hname.strip()}:<redacted>"])
                else:
                    masked.extend(["--header", f"{hname.strip()}:{_redact_url_for_display(hval)}"])
            else:
                masked.extend(["--header", _redact_url_for_display(raw_hdr)])
            idx += 2
            continue
        masked.append(_redact_url_for_display(tok))
        idx += 1
    return f"{_redact_url_for_display(command)} {' '.join(masked)}".strip()


def _build_sep2243_headers(
    *,
    protocol_version: str,
    method: str | None,
    mcp_name: str | None,
) -> dict[str, str]:
    headers: dict[str, str] = {
        "MCP-Protocol-Version": protocol_version,
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if method:
        headers["Mcp-Method"] = method
    if mcp_name:
        headers["Mcp-Name"] = mcp_name
    return headers


async def _post_asgi_collect_jsonrpc(
    asgi_client: httpx.AsyncClient,
    *,
    headers: dict[str, str],
    payload_bytes: bytes,
    max_buffer_bytes: int | None = None,
    max_json_depth: int = 64,
) -> tuple[int, list[dict[str, Any]], dict[str, str]]:
    messages: list[dict[str, Any]] = []
    async with asgi_client.stream("POST", "/mcp", headers=headers, content=payload_bytes) as resp:
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        ctype = resp.headers.get("content-type", "").lower()
        if "text/event-stream" in ctype:
            assembler = (
                SseFrameAssembler(max_buffer_bytes=max_buffer_bytes)
                if max_buffer_bytes is not None
                else SseFrameAssembler()
            )
            try:
                async for raw_chunk in resp.aiter_bytes():
                    for ev in assembler.feed_chunk(raw_chunk):
                        if not ev.data.strip():
                            continue
                        with contextlib.suppress(ShieldError, json.JSONDecodeError, RecursionError, ValueError):
                            parsed = parse_json_strict(
                                ev.data.encode("utf-8"), max_depth=max_json_depth
                            )
                            if isinstance(parsed, dict):
                                messages.append(parsed)
                trailing = assembler.flush()
                if trailing is not None and trailing.data.strip():
                    with contextlib.suppress(ShieldError, json.JSONDecodeError, RecursionError, ValueError):
                        parsed = parse_json_strict(
                            trailing.data.encode("utf-8"), max_depth=max_json_depth
                        )
                        if isinstance(parsed, dict):
                            messages.append(parsed)
            except (ShieldError, ValueError):
                pass
        else:
            raw_body = await resp.aread()
            if raw_body.strip():
                with contextlib.suppress(ShieldError, json.JSONDecodeError, RecursionError, ValueError):
                    parsed = parse_json_strict(raw_body, max_depth=max_json_depth)
                    if isinstance(parsed, dict):
                        messages.append(parsed)
        return resp.status_code, messages, resp_headers


def _are_server_tools_pinned(
    proxy: StreamableHttpProxy,
    *,
    protocol_version: str | None = None,
) -> bool:
    for (sid, _scope), meta in proxy._scoped_cache_metadata.items():
        if sid != proxy.server_id or meta.get("method") != "tools/list":
            continue
        if protocol_version is not None:
            meta_proto = meta.get("protocol_version")
            if meta_proto is not None and meta_proto != protocol_version:
                continue
        return True
    doc = proxy.schema_lock._store.load_readonly()
    if doc is None:
        return False
    entry = doc.servers.get(proxy.server_id)
    if entry is None:
        return False
    variants = getattr(entry, "protocol_variants", None)
    if protocol_version and isinstance(variants, Mapping) and variants:
        if protocol_version in variants:
            era = variants[protocol_version]
            return bool(era.tools) or bool(getattr(era, "tools_pinned", False))
        if (
            protocol_version in LEGACY_HANDSHAKE_VERSIONS
            and LEGACY_PROTOCOL_VERSION in variants
        ):
            era = variants[LEGACY_PROTOCOL_VERSION]
            return bool(era.tools) or bool(getattr(era, "tools_pinned", False))
        if protocol_version != MODERN_PROTOCOL_VERSION:
            return False
    if (
        protocol_version in LEGACY_HANDSHAKE_VERSIONS
        and getattr(entry, "discover_sha256", None) is not None
        and (not isinstance(variants, Mapping) or LEGACY_PROTOCOL_VERSION not in variants)
    ):
        return False
    empty_set = getattr(proxy.schema_lock, "_empty_tools_pinned", set())
    return (
        bool(entry.tools)
        or bool(getattr(entry, "tools_pinned", False))
        or proxy.server_id in empty_set
    )


def _validate_bridge_client_protocol(
    *,
    envelope: Any,
    raw_obj: dict[str, Any],
    bridge_version: str | None,
    strict_protocol_version: bool = False,
    expected_protocol_version: str = MODERN_PROTOCOL_VERSION,
    # --- [H] başlangıç ---
    handshake_completed: bool = True,
    require_init_before_tools_call: bool = False,
    # --- [H] bitiş ---
) -> str | None:
    """Validate incoming stdio message protocol claims in proxy --stdio and detect switches."""
    # --- [H] başlangıç ---
    return HeaderBodyValidator.extract_validated_stdio_protocol(
        envelope=envelope,
        raw_obj=raw_obj,
        session_version=bridge_version,
        strict_protocol_version=strict_protocol_version,
        expected_protocol_version=expected_protocol_version,
        handshake_completed=handshake_completed,
        require_init_before_tools_call=require_init_before_tools_call,
    )
    # --- [H] bitiş ---


def _read_os_fd_nonblocking(fd: int, stop_flag: threading.Event) -> bytes | None:
    """Read up to 64 KiB from an OS file descriptor without touching C BufferedReader locks."""
    if sys.platform == "win32":
        import ctypes
        import ctypes.wintypes as wt
        import msvcrt

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetFileType.argtypes = [wt.HANDLE]
        k32.GetFileType.restype = wt.DWORD
        k32.PeekNamedPipe.argtypes = [
            wt.HANDLE,
            wt.LPVOID,
            wt.DWORD,
            ctypes.POINTER(wt.DWORD),
            ctypes.POINTER(wt.DWORD),
            ctypes.POINTER(wt.DWORD),
        ]
        k32.PeekNamedPipe.restype = wt.BOOL
        k32.GetConsoleMode.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
        k32.GetConsoleMode.restype = wt.BOOL
        k32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
        k32.WaitForSingleObject.restype = wt.DWORD

        handle = wt.HANDLE(msvcrt.get_osfhandle(fd))
        file_type = k32.GetFileType(handle)
        if file_type == 3:  # FILE_TYPE_PIPE
            avail = wt.DWORD(0)
            idle_ticks = 0
            while not stop_flag.is_set():
                if not k32.PeekNamedPipe(handle, None, 0, None, ctypes.byref(avail), None):
                    return b""
                n_avail = int(avail.value)
                if n_avail > 0:
                    return os.read(fd, min(n_avail, 65536))
                delay = 0.001 if idle_ticks < 25 else 0.004
                idle_ticks += 1
                if stop_flag.wait(timeout=delay):
                    return None
            return None
        if file_type == 2:  # FILE_TYPE_CHAR
            mode = wt.DWORD(0)
            if not k32.GetConsoleMode(handle, ctypes.byref(mode)):
                return os.read(fd, 4096)
            while not stop_flag.is_set():
                if k32.WaitForSingleObject(handle, 5) == 0:
                    return os.read(fd, 4096)
            return None
        return os.read(fd, 65536)

    while not stop_flag.is_set():
        try:
            rlist, _, _ = select.select([fd], [], [], 0.05)
        except (OSError, ValueError):
            return b""
        if rlist:
            return os.read(fd, 65536)
    return None


async def _run_http_stdio_bridge(
    proxy: StreamableHttpProxy,
    *,
    cfg: ShieldConfig,
    extra_headers: dict[str, str],
    pin_cmd_hint: str | None = None,
    lockfile_missing: bool = False,
) -> int:
    """Bridge stdin/stdout NDJSON to StreamableHttpProxy ASGI app without binding a TCP port."""
    if sys.platform == "win32":
        import msvcrt

        for stream in (sys.stdin, sys.stdout):
            with contextlib.suppress(Exception):
                msvcrt.setmode(stream.fileno(), os.O_BINARY)

    loop = asyncio.get_running_loop()
    is_strict_2026 = bool(
        cfg.strict_mcp_2026_streamable_http
        or (
            cfg.strict_protocol_version
            and cfg.protocol_version >= MODERN_PROTOCOL_VERSION
        )
    )
    is_strict_legacy = bool(
        cfg.strict_protocol_version
        and cfg.protocol_version in LEGACY_HANDSHAKE_VERSIONS
    )
# --- [S] başlangıç ---
    line_queue: asyncio.Queue[bytes | Exception | None] = asyncio.Queue(maxsize=256)
    stop_flag = threading.Event()
    raw_in = getattr(sys.stdin, "buffer", None)
    stdin_fd: int | None = None
    if isinstance(raw_in, (io.BufferedReader, io.FileIO)):
        try:
            cand_fd = raw_in.fileno()
            if isinstance(cand_fd, int) and cand_fd >= 0:
                stdin_fd = os.dup(cand_fd)
        except (AttributeError, OSError, io.UnsupportedOperation, ValueError):
            stdin_fd = None
    max_bytes = cfg.max_line_bytes
    drain_cap = max(
        int(getattr(sys.modules[__name__], "_MIN_STDIO_DRAIN_CAP_BYTES", 64 * 1024 * 1024)),
        max_bytes * 8,
    )
    bridge_line_violation = False

    class _BridgeClientOversizeError(ValueError):
        def __init__(self, message: str, *, head: bytes, cap_exceeded: bool) -> None:
            super().__init__(message)
            self.head = head
            self.cap_exceeded = cap_exceeded

    def _enqueue_from_reader(item: bytes | Exception | None) -> bool:
        if stop_flag.is_set():
            return False
        try:
            fut = asyncio.run_coroutine_threadsafe(line_queue.put(item), loop)
        except RuntimeError:
            return False
        while not stop_flag.is_set():
            try:
                fut.result(timeout=0.05)
                return True
            except TimeoutError:
                continue
            except Exception:
                return False
        with contextlib.suppress(Exception):
            fut.cancel()
        return False

    def _stdin_reader() -> None:
        try:
            if stdin_fd is not None:
                buf = bytearray()
                eof = False
                while not stop_flag.is_set():
                    nl_idx = buf.find(b"\n")
                    if nl_idx != -1:
                        line_len = nl_idx + 1
                        if line_len <= max_bytes:
                            chunk = bytes(buf[:line_len])
                            del buf[:line_len]
                            if not _enqueue_from_reader(chunk):
                                break
                        else:
                            head = bytes(buf[:4096])
                            cap_exceeded = line_len > drain_cap
                            del buf[:line_len]
                            msg = (
                                f"Client NDJSON line exceeded drain_cap ({drain_cap})"
                                if cap_exceeded
                                else f"Client NDJSON line exceeded max_line_bytes ({max_bytes})"
                            )
                            if not _enqueue_from_reader(
                                _BridgeClientOversizeError(
                                    msg, head=head, cap_exceeded=cap_exceeded
                                )
                            ):
                                break
                            if cap_exceeded:
                                break
                        continue

                    if len(buf) > max_bytes:
                        head = bytes(buf[:4096])
                        total_discarded = len(buf)
                        buf.clear()
                        cap_exceeded = total_discarded > drain_cap
                        while not cap_exceeded and not stop_flag.is_set():
                            more = _read_os_fd_nonblocking(stdin_fd, stop_flag)
                            if more is None:
                                break
                            if not more:
                                eof = True
                                break
                            m_nl = more.find(b"\n")
                            if m_nl != -1:
                                total_discarded += m_nl + 1
                                if total_discarded > drain_cap:
                                    cap_exceeded = True
                                else:
                                    buf.extend(more[m_nl + 1 :])
                                break
                            total_discarded += len(more)
                            if total_discarded > drain_cap:
                                cap_exceeded = True
                                break
                        if stop_flag.is_set():
                            break
                        msg = (
                            f"Client NDJSON line exceeded drain_cap ({drain_cap})"
                            if cap_exceeded
                            else f"Client NDJSON line exceeded max_line_bytes ({max_bytes})"
                        )
                        if not _enqueue_from_reader(
                            _BridgeClientOversizeError(
                                msg, head=head, cap_exceeded=cap_exceeded
                            )
                        ):
                            break
                        if cap_exceeded:
                            break
                        continue

                    if eof:
                        if buf:
                            chunk = bytes(buf)
                            buf.clear()
                            if not _enqueue_from_reader(chunk):
                                break
                        _enqueue_from_reader(None)
                        break

                    more = _read_os_fd_nonblocking(stdin_fd, stop_flag)
                    if more is None:
                        break
                    if not more:
                        eof = True
                    else:
                        buf.extend(more)
                return

            while not stop_flag.is_set():
                if raw_in is not None:
                    chunk = raw_in.readline(max_bytes + 1)
                else:
                    line_str = sys.stdin.readline(max_bytes + 1)
                    chunk = line_str.encode("utf-8") if line_str else b""
                if not chunk:
                    _enqueue_from_reader(None)
                    break
                if len(chunk) > max_bytes:
                    head = chunk[:4096]
                    total_discarded = len(chunk)
                    cap_exceeded = total_discarded > drain_cap
                    if not cap_exceeded and not chunk.endswith(b"\n"):
                        while not stop_flag.is_set():
                            if raw_in is not None:
                                rem = raw_in.readline(65536)
                            else:
                                rem_str = sys.stdin.readline(65536)
                                rem = rem_str.encode("utf-8") if rem_str else b""
                            if not rem:
                                break
                            total_discarded += len(rem)
                            if total_discarded > drain_cap:
                                cap_exceeded = True
                                break
                            if rem.endswith(b"\n"):
                                break
                    msg = (
                        f"Client NDJSON line exceeded drain_cap ({drain_cap})"
                        if cap_exceeded
                        else f"Client NDJSON line exceeded max_line_bytes ({max_bytes})"
                    )
                    if not _enqueue_from_reader(
                        _BridgeClientOversizeError(msg, head=head, cap_exceeded=cap_exceeded)
                    ):
                        break
                    if cap_exceeded:
                        break
                    continue
                if not _enqueue_from_reader(chunk):
                    break
        except Exception:
            _enqueue_from_reader(None)
        finally:
            if stdin_fd is not None:
                with contextlib.suppress(OSError):
                    os.close(stdin_fd)
# --- [S] bitiş ---

    reader_thread = threading.Thread(
        target=_stdin_reader, name="mcp-parity-http-stdio", daemon=True
    )
    reader_thread.start()

    orig_build_outbound = proxy._build_outbound_headers

    def _bridge_outbound_headers(
        raw_headers: list[tuple[str, str]],
        *,
        default_accept: str = "application/json, text/event-stream",
        **kwargs: Any,
    ) -> dict[str, str]:
        hdrs = orig_build_outbound(raw_headers, default_accept=default_accept, **kwargs)
        if extra_headers:
            lower_to_orig = {k.lower(): k for k in list(hdrs.keys())}
            for hk, hv in extra_headers.items():
                hl = hk.lower()
                if hl in _RESERVED_OUTBOUND_BRIDGE_HEADERS or hl.startswith("mcp-"):
                    continue
                prev_k = lower_to_orig.get(hl)
                if prev_k is not None and prev_k != hk:
                    del hdrs[prev_k]
                lower_to_orig[hl] = hk
                hdrs[hk] = hv
        return hdrs

    proxy._build_outbound_headers = _bridge_outbound_headers  # type: ignore[method-assign]

    async def _enforce_audit_health() -> bool:
        if getattr(proxy.audit, "audit_degraded", False):
            last_err = (
                getattr(proxy.audit, "last_audit_error", None)
                or "Audit subsystem degraded; failing closed"
            )
            with contextlib.suppress(Exception):
                sys.stderr.write(
                    f"[MCP-PARITY AUDIT ERROR] {last_err}. "
                    f"Run 'mcp-parity audit --rotate --yes --log-path {cfg.audit_log_path}' to archive and recover.\n"
                )
                sys.stderr.flush()
            if not getattr(proxy, "_tripped", False):
                await proxy.trigger_kill_switch("Audit subsystem degraded; failing closed")
            return True
        return False

    bridge_version: str | None = None
    upstream_era: str | None = None
    bridge_session_id: str | None = None

    transport = httpx.ASGITransport(app=proxy.as_asgi_app())
    try:
        if getattr(proxy.audit, "audit_degraded", False):
            await _enforce_audit_health()
            while True:
                item = await line_queue.get()
                if item is None:
                    break
                if isinstance(item, Exception):
                    _write_ndjson_stdout(make_audit_degraded_error().to_jsonrpc_error_dict(None))
                    continue
                s_item = item.strip()
                if not s_item:
                    continue
                _write_ndjson_stdout(
                    make_audit_degraded_error().to_jsonrpc_error_dict(
                        extract_id_best_effort(s_item)
                    )
                )
            return 2

        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://127.0.0.1",
            timeout=httpx.Timeout(cfg.upstream_timeout_seconds),
            trust_env=False,
        ) as asgi_client:
            try:
                while True:
                    if getattr(proxy, "_tripped", False) or await _enforce_audit_health():
                        break
                    item = await line_queue.get()
                    if item is None or getattr(proxy, "_tripped", False) or await _enforce_audit_health():
                        break
# --- [S] başlangıç ---
                    if isinstance(item, Exception):
                        ov_head = getattr(item, "head", b"")
                        cap_exceeded = bool(getattr(item, "cap_exceeded", False))
                        req_id_hint = extract_id_best_effort(ov_head)
                        if req_id_hint is None and ov_head:
                            head_txt = ov_head[:2048].decode("utf-8", errors="replace")
                            for stop_key in ('"params"', '"result"', '"error"'):
                                idx = head_txt.find(stop_key)
                                if idx != -1:
                                    head_txt = head_txt[:idx]
                            id_m = re.search(r'"id"\s*:\s*(-?\d+|"(?:[^"\\]|\\.)*")', head_txt)
                            if id_m is not None:
                                with contextlib.suppress(Exception):
                                    req_id_hint = json.loads(id_m.group(1))
                        if cap_exceeded:
                            cap_err = PolicyViolationError(
                                str(item),
                                data={
                                    "action": "KILL_CONNECTION",
                                    "reason": "request_drain_cap_exceeded",
                                    "max_line_bytes": max_bytes,
                                },
                            )
                            await proxy._audit(
                                event_type="POLICY_VIOLATION",
                                action="KILL_CONNECTION",
                                error_code=int(cap_err.code),
                                details=cap_err.data,
                            )
                            bridge_line_violation = True
                            await proxy.trigger_kill_switch(
                                "Client NDJSON line exceeded drain_cap in proxy --stdio"
                            )
                            _write_ndjson_stdout(cap_err.to_jsonrpc_error_dict(req_id_hint))
                            break
                        line_err = PolicyViolationError(
                            str(item),
                            data={
                                "action": "BLOCK_CALL",
                                "reason": "request_too_large",
                                "max_line_bytes": max_bytes,
                            },
                        )
                        await proxy._audit(
                            event_type="POLICY_VIOLATION",
                            action="BLOCK_CALL",
                            error_code=int(line_err.code),
                            details=line_err.data,
                        )
                        if await _enforce_audit_health():
                            _write_ndjson_stdout(
                                make_audit_degraded_error().to_jsonrpc_error_dict(req_id_hint)
                            )
                            break
                        _write_ndjson_stdout(line_err.to_jsonrpc_error_dict(req_id_hint))
                        continue
# --- [S] bitiş ---

                    stripped = item.strip()
                    if not stripped:
                        continue

                    req_id_hint = extract_id_best_effort(stripped)
                    try:
                        envelope = parse_jsonrpc_payload(stripped)
                        raw_obj = parse_json_strict(stripped)
                    except ShieldError as exc:
                        _write_ndjson_stdout(exc.to_jsonrpc_error_dict(req_id_hint))
                        continue

                    if isinstance(envelope, list) or not isinstance(raw_obj, dict):
                        err = ShieldError(
                            "Batch JSON-RPC arrays are not supported",
                            code=JsonRpcErrorCode.INVALID_REQUEST,
                        )
                        _write_ndjson_stdout(err.to_jsonrpc_error_dict(req_id_hint))
                        continue

                    try:
                        declared_ver = _validate_bridge_client_protocol(
                            envelope=envelope,
                            raw_obj=raw_obj,
                            bridge_version=bridge_version,
                            strict_protocol_version=cfg.strict_protocol_version,
                            expected_protocol_version=cfg.protocol_version,
                            # --- [H] başlangıç ---
                            handshake_completed=(bridge_version is not None),
                            require_init_before_tools_call=True,
                            # --- [H] bitiş ---
                        )
                    except HeaderMismatchError as exc:
                        await proxy._audit(
                            event_type="HEADER_MISMATCH",
                            action="BLOCK_CALL",
                            error_code=int(exc.code),
                            details=exc.data,
                        )
                        if await _enforce_audit_health():
                            _write_ndjson_stdout(
                                make_audit_degraded_error().to_jsonrpc_error_dict(req_id_hint)
                            )
                            break
                        _write_ndjson_stdout(exc.to_jsonrpc_error_dict(req_id_hint))
                        continue

                    if isinstance(envelope, JsonRpcNotification) and envelope.method == "notifications/initialized":
                        # --- [H] başlangıç ---
                        if upstream_era in LEGACY_HANDSHAKE_VERSIONS:
                            notif_headers: dict[str, str] = {
                                "MCP-Protocol-Version": upstream_era,
                                "Content-Type": "application/json",
                                "Accept": "application/json, text/event-stream",
                            }
                            if bridge_session_id:
                                notif_headers["Mcp-Session-Id"] = bridge_session_id
                            await _post_asgi_collect_jsonrpc(
                                asgi_client,
                                headers=notif_headers,
                                payload_bytes=stripped,
                                max_buffer_bytes=cfg.max_sse_buffer_bytes,
                            )
                        # --- [H] bitiş ---
                        continue

                    if isinstance(envelope, JsonRpcRequest) and envelope.method == "initialize":
                        req_id = envelope.id
                        req_params = raw_obj.get("params") if isinstance(raw_obj.get("params"), dict) else {}
                        raw_req_proto = req_params.get("protocolVersion")
                        # --- [H] başlangıç ---
                        client_req_proto = (
                            raw_req_proto
                            if isinstance(raw_req_proto, str) and raw_req_proto
                            else None
                        )
                        # --- [H] bitiş ---

                        def _apply_legacy_init_result(
                            init_first: Any,
                            init_resp_hdrs: Mapping[str, str],
                            *,
                            is_fallback: bool = False,
                        ) -> dict[str, Any] | None:
                            nonlocal bridge_session_id, bridge_version, upstream_era
                            if not (
                                isinstance(init_first, dict)
                                and isinstance(init_first.get("result"), dict)
                            ):
                                return None
                            res_obj = init_first["result"]
                            if not (
                                isinstance(res_obj.get("protocolVersion"), str)
                                or isinstance(res_obj.get("capabilities"), dict)
                            ):
                                return None
                            bridge_session_id = init_resp_hdrs.get("mcp-session-id")
                            up_proto = res_obj.get("protocolVersion")
                            bridge_version = client_req_proto or LEGACY_PROTOCOL_VERSION  # noqa: B023 - closure is called and awaited within this loop iteration
                            if is_fallback:
                                upstream_era = LEGACY_PROTOCOL_VERSION
                            else:
                                upstream_era = (
                                    str(up_proto)
                                    if isinstance(up_proto, str) and up_proto in SUPPORTED_PROTOCOL_VERSIONS
                                    else LEGACY_PROTOCOL_VERSION
                                )
                                if upstream_era == MODERN_PROTOCOL_VERSION and bridge_session_id is None:
                                    upstream_era = LEGACY_PROTOCOL_VERSION
                            out_init = dict(init_first)
                            out_init["id"] = req_id  # noqa: B023 - closure is called and awaited within this loop iteration
                            return out_init

                        # Try legacy initialize first only when the client explicitly asked for a 2025 revision
                        # or when strict 2025-11-25 pinning allows 2025 initialize handshakes.
                        if (client_req_proto in LEGACY_HANDSHAKE_VERSIONS or is_strict_legacy) and not is_strict_2026:
                            init_proto = client_req_proto or cfg.protocol_version
                            init_headers: dict[str, str] = {
                                "Content-Type": "application/json",
                                "Accept": "application/json, text/event-stream",
                                "MCP-Protocol-Version": init_proto,
                            }
                            status_init, init_msgs, init_resp_hdrs = await _post_asgi_collect_jsonrpc(
                                asgi_client,
                                headers=init_headers,
                                payload_bytes=stripped,
                                max_buffer_bytes=cfg.max_sse_buffer_bytes,
                            )
                            init_first = init_msgs[0] if init_msgs else None
                            legacy_out = _apply_legacy_init_result(init_first, init_resp_hdrs)
                            if legacy_out is not None:
                                if await _enforce_audit_health():
                                    _write_ndjson_stdout(
                                        make_audit_degraded_error().to_jsonrpc_error_dict(req_id)
                                    )
                                    break
                                if getattr(proxy, "_tripped", False):
                                    _write_ndjson_stdout(
                                        SessionHaltedError(
                                            "Session terminated by mcp-parity Kill-Switch"
                                        ).to_jsonrpc_error_dict(req_id)
                                    )
                                    break
                                _write_ndjson_stdout(legacy_out)
                                continue

                            if is_strict_legacy:
                                upstream_era = cfg.protocol_version
                                if await _enforce_audit_health():
                                    _write_ndjson_stdout(
                                        make_audit_degraded_error().to_jsonrpc_error_dict(req_id)
                                    )
                                    break
                                if isinstance(init_first, dict) and isinstance(init_first.get("error"), dict):
                                    err_out = dict(init_first)
                                    err_out["id"] = req_id
                                    _write_ndjson_stdout(err_out)
                                else:
                                    strict_legacy_err = HeaderMismatchError(
                                        f"HeaderMismatchError: Strict protocol version mode ({cfg.protocol_version}) "
                                        "requires a valid upstream initialize result",
                                        data={
                                            "reason": "strict_legacy_initialize_failed",
                                            "expected": cfg.protocol_version,
                                            "status_code": status_init,
                                        },
                                    )
                                    _write_ndjson_stdout(strict_legacy_err.to_jsonrpc_error_dict(req_id))
                                if getattr(proxy, "_tripped", False):
                                    break
                                continue

                            if isinstance(init_first, dict) and isinstance(init_first.get("error"), dict):
                                err_obj = init_first["error"]
                                err_code = err_obj.get("code")
                                if _is_unpinned_policy_error_obj(err_obj) or (
                                    err_code in _SECURITY_JSONRPC_CODES
                                ) or status_init in {401, 403, 409, 504}:
                                    err_out = dict(init_first)
                                    err_out["id"] = req_id
                                    _write_ndjson_stdout(err_out)
                                    if await _enforce_audit_health() or getattr(proxy, "_tripped", False):
                                        break
                                    continue

                            if await _enforce_audit_health():
                                _write_ndjson_stdout(
                                    make_audit_degraded_error().to_jsonrpc_error_dict(req_id)
                                )
                                break
                            if getattr(proxy, "_tripped", False):
                                _write_ndjson_stdout(
                                    SessionHaltedError(
                                        "Session terminated by mcp-parity Kill-Switch"
                                    ).to_jsonrpc_error_dict(req_id)
                                )
                                break

                        # Execute 2026-07-28 server/discover
                        disc_headers = _build_sep2243_headers(
                            protocol_version=MODERN_PROTOCOL_VERSION,
                            method="server/discover",
                            mcp_name=None,
                        )
                        disc_payload = json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": "__mcp_parity_init_discover",
                                "method": "server/discover",
                                "params": {"_meta": _build_modern_meta(MODERN_PROTOCOL_VERSION)},
                            },
                            ensure_ascii=False,
                        ).encode("utf-8")
                        status_code, disc_msgs, _ = await _post_asgi_collect_jsonrpc(
                            asgi_client,
                            headers=disc_headers,
                            payload_bytes=disc_payload,
                            max_buffer_bytes=cfg.max_sse_buffer_bytes,
                        )
                        first_msg = disc_msgs[0] if disc_msgs else None
                        if isinstance(first_msg, dict) and isinstance(first_msg.get("error"), dict):
                            err_obj = first_msg["error"]
                            err_code = err_obj.get("code")
                            if is_strict_2026 or (
                                not _is_unpinned_policy_error_obj(err_obj)
                                and (
                                    err_code in _SECURITY_JSONRPC_CODES
                                    or status_code in {401, 403, 409, 504}
                                )
                            ):
                                err_out = dict(first_msg)
                                err_out["id"] = req_id
                                _write_ndjson_stdout(err_out)
                                if await _enforce_audit_health() or getattr(proxy, "_tripped", False):
                                    break
                                continue

                        if await _enforce_audit_health():
                            _write_ndjson_stdout(
                                make_audit_degraded_error().to_jsonrpc_error_dict(req_id)
                            )
                            break
                        if getattr(proxy, "_tripped", False):
                            if isinstance(first_msg, dict) and isinstance(first_msg.get("error"), dict):
                                err_out = dict(first_msg)
                                err_out["id"] = req_id
                                _write_ndjson_stdout(err_out)
                            else:
                                _write_ndjson_stdout(
                                    SessionHaltedError(
                                        "Session terminated by mcp-parity Kill-Switch"
                                    ).to_jsonrpc_error_dict(req_id)
                                )
                            break

                        disc_res = (
                            first_msg["result"]
                            if isinstance(first_msg, dict) and isinstance(first_msg.get("result"), dict)
                            else None
                        )
                        if is_strict_2026 and disc_res is None:
                            if isinstance(first_msg, dict) and isinstance(first_msg.get("error"), dict):
                                err_out = dict(first_msg)
                                err_out["id"] = req_id
                                _write_ndjson_stdout(err_out)
                            else:
                                strict_disc_err = HeaderMismatchError(
                                    "HeaderMismatchError: Strict 2026-07-28 mode requires a valid upstream server/discover result",
                                    data={
                                        "reason": "strict_2026_discover_failed",
                                        "expected": MODERN_PROTOCOL_VERSION,
                                        "status_code": status_code,
                                    },
                                )
                                _write_ndjson_stdout(strict_disc_err.to_jsonrpc_error_dict(req_id))
                            if await _enforce_audit_health() or getattr(proxy, "_tripped", False):
                                break
                            continue
                        if (
                            disc_res is None
                            and client_req_proto is None
                            and not is_strict_2026
                        ):
                            init_headers = {
                                "Content-Type": "application/json",
                                "Accept": "application/json, text/event-stream",
                            }
                            fallback_init_payload = dumps_utf8_safe(
                                {
                                    "jsonrpc": "2.0",
                                    "id": req_id,
                                    "method": "initialize",
                                    "params": {
                                        "protocolVersion": LEGACY_PROTOCOL_VERSION,
                                        "capabilities": req_params.get("capabilities")
                                        if isinstance(req_params.get("capabilities"), dict)
                                        else {},
                                        "clientInfo": req_params.get("clientInfo")
                                        if isinstance(req_params.get("clientInfo"), dict)
                                        else {"name": "mcp-parity", "version": __version__},
                                    },
                                }
                            )
                            fb_status, init_msgs, init_resp_hdrs = await _post_asgi_collect_jsonrpc(
                                asgi_client,
                                headers=init_headers,
                                payload_bytes=fallback_init_payload,
                                max_buffer_bytes=cfg.max_sse_buffer_bytes,
                            )
                            init_first = init_msgs[0] if init_msgs else None
                            legacy_out = _apply_legacy_init_result(
                                init_first, init_resp_hdrs, is_fallback=True
                            )
                            if await _enforce_audit_health():
                                _write_ndjson_stdout(
                                    make_audit_degraded_error().to_jsonrpc_error_dict(req_id)
                                )
                                break
                            if getattr(proxy, "_tripped", False):
                                if isinstance(init_first, dict) and isinstance(init_first.get("error"), dict):
                                    err_out = dict(init_first)
                                    err_out["id"] = req_id
                                    _write_ndjson_stdout(err_out)
                                else:
                                    _write_ndjson_stdout(
                                        SessionHaltedError(
                                            "Session terminated by mcp-parity Kill-Switch"
                                        ).to_jsonrpc_error_dict(req_id)
                                    )
                                break
                            if legacy_out is not None:
                                _write_ndjson_stdout(legacy_out)
                                continue
                            if isinstance(init_first, dict) and isinstance(init_first.get("error"), dict):
                                err_out = dict(init_first)
                                err_out["id"] = req_id
                                _write_ndjson_stdout(err_out)
                            else:
                                fb_err = ShieldError(
                                    f"Upstream fallback initialize failed (HTTP {fb_status})",
                                    code=JsonRpcErrorCode.INTERNAL_ERROR,
                                )
                                _write_ndjson_stdout(fb_err.to_jsonrpc_error_dict(req_id))
                            continue

                        if disc_res is None:
                            if isinstance(first_msg, dict) and isinstance(first_msg.get("error"), dict):
                                err_out = dict(first_msg)
                                err_out["id"] = req_id
                                _write_ndjson_stdout(err_out)
                            else:
                                disc_err = HeaderMismatchError(
                                    "HeaderMismatchError: Upstream server/discover failed to return a valid result",
                                    data={
                                        "reason": "discover_failed",
                                        "status_code": status_code,
                                    },
                                )
                                _write_ndjson_stdout(disc_err.to_jsonrpc_error_dict(req_id))
                            if await _enforce_audit_health() or getattr(proxy, "_tripped", False):
                                break
                            continue
                        disc_supported = (
                            disc_res.get("supportedVersions")
                            if isinstance(disc_res, dict) and isinstance(disc_res.get("supportedVersions"), list)
                            else None
                        )
                        disc_ver = (
                            str(disc_res["protocolVersion"])
                            if isinstance(disc_res, dict) and isinstance(disc_res.get("protocolVersion"), str)
                            else (
                                str(disc_supported[0])
                                if disc_supported and isinstance(disc_supported[0], str)
                                else cfg.protocol_version
                            )
                        )
                        # --- [H] başlangıç ---
                        if cfg.strict_protocol_version and disc_ver != cfg.protocol_version:
                            mismatch_err = HeaderMismatchError(
                                f"HeaderMismatchError: Strict protocol version mode requires '{cfg.protocol_version}' "
                                f"from upstream server/discover (got '{disc_ver}')",
                                data={
                                    "reason": "unsupported_protocol_version",
                                    "expected": cfg.protocol_version,
                                    "actual": disc_ver,
                                },
                            )
                            _write_ndjson_stdout(mismatch_err.to_jsonrpc_error_dict(req_id))
                            continue
                        # --- [H] bitiş ---
                        proto_ver = client_req_proto if client_req_proto is not None else disc_ver
                        bridge_version = client_req_proto or proto_ver
                        upstream_era = MODERN_PROTOCOL_VERSION
                        caps = (
                            disc_res["capabilities"]
                            if isinstance(disc_res, dict) and isinstance(disc_res.get("capabilities"), dict)
                            else {"tools": {}}
                        )
                        disc_meta = (
                            disc_res.get("_meta")
                            if isinstance(disc_res, dict) and isinstance(disc_res.get("_meta"), dict)
                            else {}
                        )
                        raw_srv_info = (
                            disc_res.get("serverInfo")
                            if isinstance(disc_res, dict) and isinstance(disc_res.get("serverInfo"), dict)
                            else disc_meta.get("io.modelcontextprotocol/serverInfo")
                        )
                        srv_info = (
                            raw_srv_info
                            if isinstance(raw_srv_info, dict)
                            else {"name": proxy.server_id, "version": "0.1.0"}
                        )
                        init_result: dict[str, Any] = {
                            "protocolVersion": proto_ver,
                            "capabilities": caps,
                            "serverInfo": srv_info,
                        }
                        if (
                            isinstance(disc_res, dict)
                            and isinstance(disc_res.get("instructions"), str)
                            and disc_res["instructions"]
                        ):
                            init_result["instructions"] = disc_res["instructions"]
                        _write_ndjson_stdout({"jsonrpc": "2.0", "id": req_id, "result": init_result})
                        if getattr(proxy, "_tripped", False):
                            break
                        continue

                    if bridge_version is None and declared_ver is not None:
                        bridge_version = declared_ver
                    active_upstream_era = upstream_era or (
                        bridge_version
                        if bridge_version in LEGACY_HANDSHAKE_VERSIONS
                        else MODERN_PROTOCOL_VERSION
                    )

                    if (
                        isinstance(envelope, JsonRpcRequest)
                        and envelope.method == "tools/call"
                        and cfg.schema_lock.pin_mode == PinMode.TOFU
                    ):
                        req_id = envelope.id
                        try:
                            tools_pinned = await asyncio.to_thread(
                                _are_server_tools_pinned,
                                proxy,
                                protocol_version=active_upstream_era,
                            )
                        except SchemaDriftError as exc:
                            await proxy._audit(
                                event_type="SCHEMA_DRIFT",
                                action="KILL_CONNECTION",
                                error_code=int(exc.code),
                                details=exc.data,
                            )
                            await proxy.trigger_kill_switch(exc.message)
                            _write_ndjson_stdout(exc.to_jsonrpc_error_dict(req_id))
                            await _enforce_audit_health()
                            break

                        if not tools_pinned:
                            if active_upstream_era in LEGACY_HANDSHAKE_VERSIONS:
                                pf_headers: dict[str, str] = {
                                    "MCP-Protocol-Version": active_upstream_era,
                                    "Content-Type": "application/json",
                                    "Accept": "application/json, text/event-stream",
                                }
                                if bridge_session_id:
                                    pf_headers["Mcp-Session-Id"] = bridge_session_id
                                pf_params: dict[str, Any] = {}
                            else:
                                pf_headers = _build_sep2243_headers(
                                    protocol_version=MODERN_PROTOCOL_VERSION,
                                    method="tools/list",
                                    mcp_name=None,
                                )
                                pf_params = {"_meta": _build_modern_meta(MODERN_PROTOCOL_VERSION)}
                            pf_payload = dumps_utf8_safe(
                                {
                                    "jsonrpc": "2.0",
                                    "id": "__mcp_parity_preflight_tools",
                                    "method": "tools/list",
                                    "params": pf_params,
                                }
                            )
                            pf_status, pf_msgs, _ = await _post_asgi_collect_jsonrpc(
                                asgi_client,
                                headers=pf_headers,
                                payload_bytes=pf_payload,
                                max_buffer_bytes=cfg.max_sse_buffer_bytes,
                            )
                            pf_first = pf_msgs[0] if pf_msgs else None
                            if isinstance(pf_first, dict) and "error" in pf_first:
                                err_out = dict(pf_first)
                                err_out["id"] = req_id
                                if pin_cmd_hint is not None:
                                    err_out = _rewrite_unpinned_jsonrpc_error(
                                        err_out,
                                        server_id=proxy.server_id,
                                        lockfile_path=cfg.schema_lock.lockfile_path,
                                        lockfile_missing=lockfile_missing,
                                        pin_cmd_hint=pin_cmd_hint,
                                    )
                                _write_ndjson_stdout(err_out)
                                if await _enforce_audit_health() or getattr(proxy, "_tripped", False):
                                    break
                                continue
                            if pf_status >= 400 and (
                                not isinstance(pf_first, dict) or "result" not in pf_first
                            ):
                                err = ShieldError(
                                    f"Pre-flight tools/list failed with HTTP {pf_status}",
                                    code=JsonRpcErrorCode.UPSTREAM_TIMEOUT,
                                )
                                _write_ndjson_stdout(err.to_jsonrpc_error_dict(req_id))
                                if await _enforce_audit_health() or getattr(proxy, "_tripped", False):
                                    break
                                continue
                            if await _enforce_audit_health():
                                _write_ndjson_stdout(
                                    make_audit_degraded_error().to_jsonrpc_error_dict(req_id)
                                )
                                break

                    req_id_val = envelope.id if isinstance(envelope, JsonRpcRequest) else None
                    method_val: str | None = None
                    mcp_name_val: str | None = None
                    if isinstance(envelope, JsonRpcRequest):
                        method_val = envelope.method
                        params = raw_obj.get("params") if isinstance(raw_obj.get("params"), dict) else {}
                        if method_val in {"tools/call", "prompts/get"}:
                            raw_name = params.get("name")
                            if isinstance(raw_name, str) and raw_name:
                                mcp_name_val = raw_name
                        elif method_val == "resources/read":
                            raw_uri = params.get("uri")
                            if isinstance(raw_uri, str) and raw_uri:
                                mcp_name_val = raw_uri
                    elif isinstance(envelope, JsonRpcNotification):
                        method_val = envelope.method
                    elif isinstance(envelope, JsonRpcResponse):
                        method_val = None

                    forward_bytes = stripped
                    if active_upstream_era in LEGACY_HANDSHAKE_VERSIONS:
                        req_headers: dict[str, str] = {
                            "MCP-Protocol-Version": active_upstream_era,
                            "Content-Type": "application/json",
                            "Accept": "application/json, text/event-stream",
                        }
                        if bridge_session_id:
                            req_headers["Mcp-Session-Id"] = bridge_session_id
                    else:
                        req_headers = _build_sep2243_headers(
                            protocol_version=MODERN_PROTOCOL_VERSION,
                            method=method_val,
                            mcp_name=mcp_name_val,
                        )
                        if (
                            isinstance(envelope, JsonRpcRequest)
                            and isinstance(raw_obj, dict)
                            and not is_strict_2026
                        ):
                            out_obj = dict(raw_obj)
                            p_obj = dict(out_obj.get("params")) if isinstance(out_obj.get("params"), dict) else {}
                            if "_meta" not in p_obj:
                                p_obj["_meta"] = _build_modern_meta(MODERN_PROTOCOL_VERSION)
                                out_obj["params"] = p_obj
                                forward_bytes = dumps_utf8_safe(out_obj)

                    emitted_for_req = False
                    sse_degraded_aborted = False

                    async def _deliver_or_fail_closed(msg_obj: dict[str, Any]) -> bool:
                        nonlocal emitted_for_req, bridge_line_violation
                        if "error" not in msg_obj and await _enforce_audit_health():
                            if not emitted_for_req and req_id_val is not None:  # noqa: B023 - closure is called and awaited within this loop iteration
                                _write_ndjson_stdout(
                                    make_audit_degraded_error().to_jsonrpc_error_dict(req_id_val)  # noqa: B023 - closure is called and awaited within this loop iteration
                                )
                                emitted_for_req = True
                            return False
                        out_obj = msg_obj
                        if pin_cmd_hint is not None and "error" in msg_obj:
                            out_obj = _rewrite_unpinned_jsonrpc_error(
                                msg_obj,
                                server_id=proxy.server_id,
                                lockfile_path=cfg.schema_lock.lockfile_path,
                                lockfile_missing=lockfile_missing,
                                pin_cmd_hint=pin_cmd_hint,
                            )
# --- [S] başlangıç ---
                        if not _write_ndjson_stdout(out_obj, max_line_bytes=cfg.max_line_bytes):
                            out_id = (
                                None
                                if ("method" in out_obj and "id" not in out_obj)
                                else out_obj.get("id", req_id_val)  # noqa: B023 - closure is called and awaited within this loop iteration
                            )
                            out_err = PolicyViolationError(
                                f"Outbound proxy --stdio NDJSON line exceeded max_line_bytes ({cfg.max_line_bytes} bytes); terminating session",
                                data={
                                    "action": "KILL_CONNECTION",
                                    "reason": "response_too_large",
                                    "max_line_bytes": cfg.max_line_bytes,
                                },
                            )
                            await proxy._audit(
                                event_type="POLICY_VIOLATION",
                                action="KILL_CONNECTION",
                                error_code=int(out_err.code),
                                details=out_err.data,
                            )
                            bridge_line_violation = True
                            emitted_for_req = True
                            await proxy.trigger_kill_switch(
                                "Outbound proxy --stdio NDJSON line exceeded max_line_bytes"
                            )
                            _write_ndjson_stdout(out_err.to_jsonrpc_error_dict(out_id))
                            return False
# --- [S] bitiş ---
                        emitted_for_req = True
                        return True

                    async with asgi_client.stream(
                        "POST", "/mcp", headers=req_headers, content=forward_bytes
                    ) as resp:
                        ctype = resp.headers.get("content-type", "").lower()
                        if "text/event-stream" in ctype:
                            assembler = SseFrameAssembler(max_buffer_bytes=cfg.max_sse_buffer_bytes)
                            try:
                                async for raw_chunk in resp.aiter_bytes():
                                    for ev in assembler.feed_chunk(raw_chunk):
                                        if not ev.data.strip():
                                            continue
                                        with contextlib.suppress(
                                            ShieldError, json.JSONDecodeError, RecursionError, ValueError
                                        ):
                                            ev_obj = parse_json_strict(
                                                ev.data.encode("utf-8"), max_depth=cfg.max_json_depth
                                            )
                                            if isinstance(ev_obj, dict) and not await _deliver_or_fail_closed(
                                                ev_obj
                                            ):
                                                sse_degraded_aborted = True
                                                break
                                    if sse_degraded_aborted:
                                        break
                                trailing = None if sse_degraded_aborted else assembler.flush()
                                if trailing is not None and trailing.data.strip():
                                    with contextlib.suppress(
                                        ShieldError, json.JSONDecodeError, RecursionError, ValueError
                                    ):
                                        ev_obj = parse_json_strict(
                                            trailing.data.encode("utf-8"), max_depth=cfg.max_json_depth
                                        )
                                        if isinstance(ev_obj, dict):
                                            await _deliver_or_fail_closed(ev_obj)
                            except (ShieldError, ValueError):
                                pass
                        else:
                            resp_bytes = await resp.aread()
                            if resp_bytes.strip():
                                try:
                                    resp_obj = parse_json_strict(
                                        resp_bytes, max_depth=cfg.max_json_depth
                                    )
                                except (ShieldError, json.JSONDecodeError, RecursionError, ValueError):
                                    resp_obj = None
                                if isinstance(resp_obj, dict) and (req_id_val is not None or bool(resp_obj)):
                                    await _deliver_or_fail_closed(resp_obj)
                        if not emitted_for_req and req_id_val is not None:
                            err_code = (
                                JsonRpcErrorCode.UPSTREAM_TIMEOUT
                                if resp.status_code >= 500 or resp.status_code in {408, 429}
                                else JsonRpcErrorCode.INTERNAL_ERROR
                            )
                            fallback_err = ShieldError(
                                f"Upstream returned non-JSON or empty HTTP {resp.status_code}",
                                code=err_code,
                            )
                            _write_ndjson_stdout(fallback_err.to_jsonrpc_error_dict(req_id_val))
                    if await _enforce_audit_health() or getattr(proxy, "_tripped", False):
                        break
            finally:
                if bridge_session_id and not getattr(proxy, "_tripped", False):
                    with contextlib.suppress(Exception):
                        await asgi_client.delete(
                            "/mcp",
                            headers={
                                "MCP-Protocol-Version": (
                                    upstream_era
                                    if upstream_era in LEGACY_HANDSHAKE_VERSIONS
                                    else LEGACY_PROTOCOL_VERSION
                                ),
                                "Mcp-Session-Id": bridge_session_id,
                            },
                        )
    finally:
        stop_flag.set()
        with contextlib.suppress(Exception):
            reader_thread.join(timeout=0.2)
        proxy._build_outbound_headers = orig_build_outbound  # type: ignore[method-assign]
        with contextlib.suppress(Exception):
            proxy.audit.flush_anchors()
        await proxy.stop()

# --- [S] başlangıç ---
    if getattr(proxy.audit, "audit_degraded", False):
        return 2
    if bridge_line_violation or getattr(proxy, "_tripped", False):
        return 1
    return 0
# --- [S] bitiş ---


@app.command(
    "wrap",
    context_settings={
        "allow_extra_args": True,
        "ignore_unknown_options": True,
        "allow_interspersed_args": False,
    },
)
def cmd_wrap(
    ctx: typer.Context,
    command: list[str] = typer.Argument(..., help="MCP stdio server command and arguments to wrap."),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to TOML config file."),
    lockfile: Path = typer.Option(Path("mcp-parity.lock.json"), "--lockfile", "-l"),
    pin_mode: str = typer.Option("tofu", "--pin-mode"),
    server_id: str = typer.Option("default", "--server-id"),
    audit_log: Path | None = typer.Option(None, "--audit-log"),
    pass_env: list[str] = typer.Option([], "--pass-env"),
    # --- [E] başlangıç ---
    allow_dangerous_env: bool = typer.Option(
        False,
        "--allow-dangerous-env",
        help="DANGEROUS: Permit passing code-injection env vars via --pass-env (logged).",
    ),
    # --- [E] bitiş ---
    require_lock_key: bool = typer.Option(
        False, "--require-lock-key", help="Fail closed if lock/audit HMAC key is not set."
    ),
    missing_lockfile_policy: str | None = typer.Option(
        None,
        "--missing-lockfile-policy",
        help="Policy when a previously-pinned lockfile is missing (strict|warn|tofu).",
    ),
    allow_implicit_tofu: bool = typer.Option(
        False,
        "--allow-implicit-tofu",
        help="Opt in to implicit first-time TOFU pinning when lockfile does not exist.",
    ),
    durable_audit_fsync: bool = typer.Option(
        False,
        "--durable-audit-fsync",
        help="Synchronously fsync every audit batch and external anchor (zero crash window; higher disk latency).",
    ),
    max_concurrent_scans: int | None = typer.Option(
        None, "--max-concurrent-scans", help="Maximum concurrent normal-lane worker scans (1..64)."
    ),
    scan_queue_timeout: float | None = typer.Option(
        None, "--scan-queue-timeout", help="Queue timeout (seconds, >0.05) waiting for scan worker."
    ),
    scan_timeout: float | None = typer.Option(
        None, "--scan-timeout", help="Execution timeout (seconds, >0.05) per worker scan."
    ),
    max_scan_bytes: int | None = typer.Option(
        None, "--max-scan-bytes", help="Maximum inbound scan payload text bytes (>=1024)."
    ),
    # --- [H] başlangıç ---
    strict_protocol_version: bool | None = typer.Option(
        None,
        "--strict-protocol-version",
        help="Enforce configured protocolVersion strictly (2026-07-28 by default).",
    ),
    no_strict_protocol_version: bool = typer.Option(
        False,
        "--no-strict-protocol-version",
        hidden=True,
    ),
    # --- [H] bitiş ---
    quiet: bool = typer.Option(False, "--quiet", "-q"),
) -> None:
    """Wrap a local MCP stdio subprocess with bidirectional JSON-RPC security enforcement."""
    cmd_parts = [*command, *ctx.args]
    if cmd_parts and cmd_parts[0] == "--":
        cmd_parts = cmd_parts[1:]
    if not cmd_parts:
        RichTelemetrySink(quiet=False).console.print("[red]No wrapped command specified.[/red]")
        raise typer.Exit(code=1)

    # --- [H] başlangıç ---
    eff_strict_wrap: bool | None = (
        False if no_strict_protocol_version and strict_protocol_version is None else strict_protocol_version
    )
    if no_strict_protocol_version and strict_protocol_version is True:
        RichTelemetrySink(quiet=False).console.print(
            "[red]Invalid configuration: cannot pass both --strict-protocol-version and --no-strict-protocol-version.[/red]"
        )
        raise typer.Exit(code=1)
    # --- [H] bitiş ---

    try:
        cfg = _load_effective_config(
            config_path=config,
            lockfile=lockfile,
            pin_mode=pin_mode,
            audit_log=audit_log,
            pass_env=pass_env,
            require_lock_key=require_lock_key,
            missing_lockfile_policy=missing_lockfile_policy,
            allow_implicit_tofu=allow_implicit_tofu,
            durable_audit_fsync=durable_audit_fsync,
            max_concurrent_scans=max_concurrent_scans,
            scan_queue_timeout=scan_queue_timeout,
            scan_timeout=scan_timeout,
            max_scan_bytes=max_scan_bytes,
            # --- [H] başlangıç ---
            strict_protocol_version=eff_strict_wrap,
            # --- [H] bitiş ---
            # --- [E] başlangıç ---
            allow_dangerous_env=allow_dangerous_env,
            # --- [E] bitiş ---
        )
    except Exception as exc:
        RichTelemetrySink(quiet=False).console.print(f"[red]Invalid configuration: {exc}[/red]")
        raise typer.Exit(code=1) from exc

    telemetry = RichTelemetrySink(quiet=quiet)
    if (not lockfile.is_absolute() or not cfg.schema_lock.lockfile_path.is_absolute()) and not telemetry.console.quiet:
        telemetry.console.print(
            f"[yellow]WARNING: --lockfile '{cfg.schema_lock.lockfile_path}' is relative; "
            "CWD changes break local anchor path matching. Prefer an absolute --lockfile path.[/yellow]"
        )
    _check_package_spec_pinning(cmd_parts, cfg, telemetry)
    _enforce_or_warn_lock_key(cfg, telemetry)
    _warn_tofu_opt_in_or_ignored_env(cfg, telemetry)
    banner_pin_mode = _effective_banner_pin_mode(cfg)
    telemetry.render_startup_banner(
        "stdio",
        _redact_url_for_display(" ".join(cmd_parts)),
        banner_pin_mode,
    )

    pin_cmd_hint = format_pin_command_hint(
        server_id, cmd_parts, cfg.schema_lock.lockfile_path, stdio=True
    )
    needs_explicit_pin = False
    loaded_doc = None
    try:
        store = SchemaLockStore(
            cfg.schema_lock.lockfile_path,
            hmac_env_var=cfg.schema_lock.hmac_env_var,
            require_lock_key=cfg.schema_lock.require_lock_key,
            missing_lockfile_policy=cfg.schema_lock.missing_lockfile_policy,
            allow_implicit_tofu=cfg.schema_lock.allow_implicit_tofu,
        )
        loaded_doc = _load_store_cleanly(store)
        # --- [E] başlangıç ---
        # K8: --allow-implicit-tofu only applies when NO entry exists yet for server_id.
        if loaded_doc is not None and server_id in loaded_doc.servers:
            cfg.schema_lock.allow_implicit_tofu = False
            store._allow_implicit_tofu = False
        # --- [E] bitiş ---
        needs_explicit_pin = (loaded_doc is None or server_id not in loaded_doc.servers) and (
            cfg.schema_lock.pin_mode == PinMode.STRICT
            or (cfg.schema_lock.pin_mode == PinMode.TOFU and not _is_implicit_tofu_opted_in(cfg))
        )
        if needs_explicit_pin and cfg.schema_lock.pin_mode == PinMode.TOFU:
            cfg.schema_lock.pin_mode = PinMode.STRICT
        schema_lock = SchemaLockManager(cfg.schema_lock, store)
        audit = AuditLogger(
            cfg.audit_log_path,
            enable_hash_chain=cfg.enable_audit_hash_chain,
            hmac_env_var=cfg.audit_hmac_env_var,
            fallback_hmac_env_var=cfg.schema_lock.hmac_env_var,
            require_key=cfg.schema_lock.require_lock_key,
            durable_fsync=bool(getattr(cfg, "audit_durable_fsync", False)),
        )
    except SchemaDriftError as exc:
        telemetry.console.print(f"[red]{_redact_url_for_display(exc.message)}[/red]")
        code = 1 if exc.data.get("reason") in _KEY_POLICY_DRIFT_REASONS else 2
        raise typer.Exit(code=code) from exc
    except Exception as exc:
        telemetry.console.print(f"[red]Security initialization error: {exc}[/red]")
        raise typer.Exit(code=1) from exc

    if getattr(audit, "audit_degraded", False):
        sys.stderr.write(
            f"[MCP-PARITY AUDIT ERROR] Audit log persistence degraded at startup ({audit.last_audit_error}). "
            f"Run 'mcp-parity audit --rotate --yes --log-path {cfg.audit_log_path}' to archive and recover.\n"
        )
        sys.stderr.flush()

    # --- [E] başlangıç ---
    _warn_and_audit_dangerous_env(cfg, audit=audit, server_id=server_id, transport="stdio")
    # --- [E] bitiş ---

    if (
        loaded_doc is not None
        and server_id in loaded_doc.servers
        and not cfg.schema_lock.allow_mixed_script_tool_names
        and cfg.schema_lock.pin_mode != PinMode.AUDIT
        and not telemetry.console.quiet
    ):
        flagged_doc_tools = _find_doc_mixed_script_tools(loaded_doc, server_id=server_id)
        if flagged_doc_tools:
            _print_mixed_script_remediation(telemetry, flagged_doc_tools, warning_only=True)

    if needs_explicit_pin and not telemetry.console.quiet:
        telemetry.console.print(
            f"[yellow]Setup required: server '{server_id}' is not pinned in "
            f"'{cfg.schema_lock.lockfile_path}'. Runtime tool calls will be rejected "
            f"until pinned (or pass --allow-implicit-tofu). Run:\n  {pin_cmd_hint}[/yellow]"
        )

    pipeline = _build_pipeline(cfg)
    wrapper = StdioShieldWrapper(
        cmd_parts,
        server_id=server_id,
        config=cfg,
        schema_lock=schema_lock,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
    )
    if needs_explicit_pin:
        orig_write_to_client = wrapper._write_to_client

        async def _write_with_pin_hint(payload: dict[str, Any]) -> None:
            await orig_write_to_client(
                _rewrite_unpinned_jsonrpc_error(
                    payload,
                    server_id=server_id,
                    lockfile_path=cfg.schema_lock.lockfile_path,
                    lockfile_missing=(loaded_doc is None),
                    pin_cmd_hint=pin_cmd_hint,
                )
            )

        wrapper._write_to_client = _write_with_pin_hint  # type: ignore[method-assign]
    try:
        rc = asyncio.run(wrapper.run())
    finally:
        with contextlib.suppress(Exception):
            audit.close()
    if getattr(audit, "audit_degraded", False) and rc == 0:
        rc = 2
    if rc != 0:
        raise typer.Exit(code=rc)


@app.command("proxy")
def cmd_proxy(
    upstream: str = typer.Option(..., "--upstream", "-u", help="Upstream Streamable HTTP MCP URL."),
    listen: str = typer.Option("127.0.0.1:8787", "--listen", help="Loopback bind host:port."),
    stdio: bool = typer.Option(
        False,
        "--stdio",
        help="Bridge stdin/stdout NDJSON to upstream Streamable HTTP without binding a TCP port.",
    ),
    header: list[str] = typer.Option(
        [],
        "--header",
        help="Extra outbound HTTP header 'Name: Value' (repeatable).",
    ),
    header_env: list[str] = typer.Option(
        [],
        "--header-env",
        help="Extra outbound HTTP header from env var 'Header-Name=ENV_VAR' (repeatable).",
    ),
    config: Path | None = typer.Option(None, "--config", "-c"),
    lockfile: Path = typer.Option(Path("mcp-parity.lock.json"), "--lockfile", "-l"),
    pin_mode: str = typer.Option("tofu", "--pin-mode"),
    server_id: str = typer.Option("default", "--server-id"),
    expected_aud: str | None = typer.Option(None, "--expected-aud"),
    require_auth: bool | None = typer.Option(
        None, "--require-auth/--no-require-auth", help="Require inbound Bearer JWT authentication."
    ),
    allowed_host: list[str] = typer.Option(
        [], "--allowed-host", help="Permitted HTTP Host header authority (repeatable)."
    ),
    allowed_origin: list[str] = typer.Option(
        [], "--allowed-origin", help="Permitted HTTP Origin URI (repeatable)."
    ),
    allow_http_upstream: bool | None = typer.Option(
        None, "--allow-http-upstream", help="Allow plaintext http:// non-loopback upstream URLs."
    ),
    strict_mcp_2026: bool | None = typer.Option(
        None, "--strict-mcp-2026/--no-strict-mcp-2026", help="Enforce strict MCP 2026-07-28 Streamable HTTP rules."
    ),
    # --- [H] başlangıç ---
    strict_protocol_version: bool | None = typer.Option(
        None,
        "--strict-protocol-version/--no-strict-protocol-version",
        help="Enforce configured protocolVersion strictly (unified with --strict-mcp-2026).",
    ),
    # --- [H] bitiş ---
    strict_same_port_loopback_origin: bool | None = typer.Option(
        None,
        "--strict-same-port-loopback-origin/--no-strict-same-port-loopback-origin",
        help="Require loopback Origin port to match the proxy listen port.",
    ),
    max_concurrent_scans: int | None = typer.Option(
        None,
        "--max-concurrent-scans",
        help="Maximum concurrent scan worker tasks.",
    ),
    scan_queue_timeout: float | None = typer.Option(
        None,
        "--scan-queue-timeout",
        help="Scan queue admission wait timeout in seconds.",
    ),
    scan_timeout: float | None = typer.Option(
        None,
        "--scan-timeout",
        help="Per-scan worker execution timeout in seconds.",
    ),
    max_scan_bytes: int | None = typer.Option(
        None,
        "--max-scan-bytes",
        help="Maximum text bytes scanned per item before truncation/rejection.",
    ),
    clock_skew: float | None = typer.Option(
        None,
        "--clock-skew",
        help="Allowed JWT exp/nbf clock skew leeway in seconds (0..300).",
    ),
    expected_issuer: str | None = typer.Option(
        None,
        "--expected-issuer",
        help="Expected inbound JWT iss claim.",
    ),
    audit_log: Path | None = typer.Option(None, "--audit-log"),
    require_lock_key: bool = typer.Option(
        False, "--require-lock-key", help="Fail closed if lock/audit HMAC key is not set."
    ),
    missing_lockfile_policy: str | None = typer.Option(
        None,
        "--missing-lockfile-policy",
        help="Policy when a previously-pinned lockfile is missing (strict|warn|tofu).",
    ),
    allow_implicit_tofu: bool = typer.Option(
        False,
        "--allow-implicit-tofu",
        help="Opt in to implicit first-time TOFU pinning when lockfile does not exist.",
    ),
    durable_audit_fsync: bool = typer.Option(
        False,
        "--durable-audit-fsync",
        help="Synchronously fsync every audit batch and external anchor (zero crash window; higher disk latency).",
    ),
    # --- [E] başlangıç ---
    allow_dangerous_env: bool = typer.Option(
        False,
        "--allow-dangerous-env",
        help="DANGEROUS: Explicitly acknowledge dangerous injector env var policy override.",
    ),
    # --- [E] bitiş ---
    quiet: bool = typer.Option(False, "--quiet", "-q"),
) -> None:
    """Run a loopback Streamable HTTP & SSE security reverse proxy (or --stdio HTTP bridge)."""
    telemetry = RichTelemetrySink(quiet=quiet)
    try:
        listen_host, listen_port = _parse_listen_addr(listen)
        # --- [E] başlangıç ---
        if listen_host not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError(
                f"Security boundary: proxy --listen only permits loopback host, got {listen_host!r}"
            )
        # --- [E] bitiş ---
        cli_headers = _parse_extra_headers(header)
        env_headers = _parse_header_env_specs(header_env)
        extra_headers = _merge_extra_headers(cli_headers, env_headers)
        cfg = _load_effective_config(
            config_path=config,
            lockfile=lockfile,
            pin_mode=pin_mode,
            audit_log=audit_log,
            expected_aud=expected_aud,
            expected_issuer=expected_issuer,
            clock_skew=clock_skew,
            require_lock_key=require_lock_key,
            missing_lockfile_policy=missing_lockfile_policy,
            allow_implicit_tofu=allow_implicit_tofu,
            durable_audit_fsync=durable_audit_fsync,
            require_auth=require_auth,
            allowed_hosts=allowed_host,
            allowed_origins=allowed_origin,
            allow_http_upstream=allow_http_upstream,
            strict_mcp_2026=strict_mcp_2026,
            # --- [H] başlangıç ---
            strict_protocol_version=strict_protocol_version,
            # --- [H] bitiş ---
            strict_same_port_loopback_origin=strict_same_port_loopback_origin,
            max_concurrent_scans=max_concurrent_scans,
            scan_queue_timeout=scan_queue_timeout,
            scan_timeout=scan_timeout,
            max_scan_bytes=max_scan_bytes,
            # --- [E] başlangıç ---
            allow_dangerous_env=allow_dangerous_env,
            # --- [E] bitiş ---
        )
    except Exception as exc:
        telemetry.console.print(f"[red]Proxy configuration error: {_redact_url_for_display(str(exc))}[/red]")
        raise typer.Exit(code=1) from exc

    if any(_is_sensitive_header_name(hk) for hk in cli_headers) and not telemetry.console.quiet:
        telemetry.console.print(
            "[yellow]SECURITY WARNING: Sensitive header passed via --header on CLI argv "
            "is visible in local process listings; prefer --header-env Header-Name=ENV_VAR.[/yellow]"
        )

    if (not lockfile.is_absolute() or not cfg.schema_lock.lockfile_path.is_absolute()) and not telemetry.console.quiet:
        telemetry.console.print(
            f"[yellow]WARNING: --lockfile '{cfg.schema_lock.lockfile_path}' is relative; "
            "CWD changes break local anchor path matching. Prefer an absolute --lockfile path.[/yellow]"
        )

    _enforce_or_warn_lock_key(cfg, telemetry)
    _warn_tofu_opt_in_or_ignored_env(cfg, telemetry)
    banner_pin_mode = _effective_banner_pin_mode(cfg)
    redacted_upstream = _redact_url_for_display(upstream)
    pin_cmd_hint = format_pin_command_hint(
        server_id, redacted_upstream, cfg.schema_lock.lockfile_path, stdio=False
    )
    needs_explicit_pin = False
    loaded_doc = None

    try:
        store = SchemaLockStore(
            cfg.schema_lock.lockfile_path,
            hmac_env_var=cfg.schema_lock.hmac_env_var,
            require_lock_key=cfg.schema_lock.require_lock_key,
            missing_lockfile_policy=cfg.schema_lock.missing_lockfile_policy,
            allow_implicit_tofu=cfg.schema_lock.allow_implicit_tofu,
        )
        loaded_doc = _load_store_cleanly(store)
        # --- [E] başlangıç ---
        # K8: --allow-implicit-tofu only applies when NO entry exists yet for server_id.
        if loaded_doc is not None and server_id in loaded_doc.servers:
            cfg.schema_lock.allow_implicit_tofu = False
            store._allow_implicit_tofu = False
        # --- [E] bitiş ---
        needs_explicit_pin = (loaded_doc is None or server_id not in loaded_doc.servers) and (
            cfg.schema_lock.pin_mode == PinMode.STRICT
            or (cfg.schema_lock.pin_mode == PinMode.TOFU and not _is_implicit_tofu_opted_in(cfg))
        )
        if needs_explicit_pin and cfg.schema_lock.pin_mode == PinMode.TOFU:
            cfg.schema_lock.pin_mode = PinMode.STRICT
        schema_lock = SchemaLockManager(cfg.schema_lock, store)
        audit = AuditLogger(
            cfg.audit_log_path,
            enable_hash_chain=cfg.enable_audit_hash_chain,
            hmac_env_var=cfg.audit_hmac_env_var,
            fallback_hmac_env_var=cfg.schema_lock.hmac_env_var,
            require_key=cfg.schema_lock.require_lock_key,
            durable_fsync=bool(getattr(cfg, "audit_durable_fsync", False)),
        )
    except SchemaDriftError as exc:
        telemetry.console.print(f"[red]{_redact_url_for_display(exc.message)}[/red]")
        code = 1 if exc.data.get("reason") in _KEY_POLICY_DRIFT_REASONS else 2
        raise typer.Exit(code=code) from exc
    except Exception as exc:
        telemetry.console.print(f"[red]Security initialization error: {exc}[/red]")
        raise typer.Exit(code=1) from exc

    if getattr(audit, "audit_degraded", False) and not stdio:
        sys.stderr.write(
            f"[MCP-PARITY AUDIT ERROR] Audit log integrity degraded at startup ({audit.last_audit_error}); "
            f"refusing proxy startup. Run 'mcp-parity audit --rotate --yes --log-path {cfg.audit_log_path}' to archive and recover.\n"
        )
        sys.stderr.flush()
        with contextlib.suppress(Exception):
            audit.close()
        raise typer.Exit(code=2)

    # --- [E] başlangıç ---
    _warn_and_audit_dangerous_env(cfg, audit=audit, server_id=server_id, transport="http")
    # --- [E] bitiş ---

    if (
        loaded_doc is not None
        and server_id in loaded_doc.servers
        and not cfg.schema_lock.allow_mixed_script_tool_names
        and cfg.schema_lock.pin_mode != PinMode.AUDIT
        and not telemetry.console.quiet
    ):
        flagged_doc_tools = _find_doc_mixed_script_tools(loaded_doc, server_id=server_id)
        if flagged_doc_tools:
            _print_mixed_script_remediation(telemetry, flagged_doc_tools, warning_only=True)

    if needs_explicit_pin and not telemetry.console.quiet:
        telemetry.console.print(
            f"[yellow]Setup required: server '{server_id}' is not pinned in "
            f"'{cfg.schema_lock.lockfile_path}'. Runtime tool calls will be rejected "
            f"until pinned (or pass --allow-implicit-tofu). Run:\n  {pin_cmd_hint}[/yellow]"
        )

    pipeline = _build_pipeline(cfg)
    try:
        auth_guard = TokenAndAuthGuard(cfg.auth)
    except ValueError as exc:
        telemetry.console.print(f"[red]Inbound auth configuration error: {exc}[/red]")
        raise typer.Exit(code=1) from exc

    try:
        proxy = StreamableHttpProxy(
            upstream_url=upstream,
            server_id=server_id,
            listen_host=listen_host,
            listen_port=0 if stdio else listen_port,
            config=cfg,
            schema_lock=schema_lock,
            pipeline=pipeline,
            auth_guard=auth_guard,
            telemetry=telemetry,
            audit=audit,
        )
    # --- [E] başlangıç ---
    except (ValueError, CimdSsrfError) as exc:
        with contextlib.suppress(Exception):
            audit.close()
        telemetry.console.print(f"[red]{_redact_url_for_display(str(exc))}[/red]")
        raise typer.Exit(code=1) from exc
    # --- [E] bitiş ---

    if stdio:
        telemetry.render_startup_banner(
            "http_stdio_bridge",
            f"stdio -> {redacted_upstream}",
            banner_pin_mode,
        )
        rc = 0
        try:
            with contextlib.suppress(KeyboardInterrupt):
                rc = asyncio.run(
                    _run_http_stdio_bridge(
                        proxy,
                        cfg=cfg,
                        extra_headers=extra_headers,
                        pin_cmd_hint=pin_cmd_hint if needs_explicit_pin else None,
                        lockfile_missing=(loaded_doc is None),
                    )
                )
        # --- [E] başlangıç ---
        except (ValueError, CimdSsrfError) as exc:
            telemetry.console.print(f"[red]{_redact_url_for_display(str(exc))}[/red]")
            raise typer.Exit(code=1) from exc
        # --- [E] bitiş ---
        finally:
            with contextlib.suppress(Exception):
                audit.close()
        if rc != 0:
            raise typer.Exit(code=rc)
        return

    if extra_headers:
        orig_build_outbound = proxy._build_outbound_headers

        def _proxy_outbound_headers(
            raw_headers: list[tuple[str, str]],
            *,
            default_accept: str = "application/json, text/event-stream",
            **kwargs: Any,
        ) -> dict[str, str]:
            hdrs = orig_build_outbound(raw_headers, default_accept=default_accept, **kwargs)
            lower_to_orig = {k.lower(): k for k in list(hdrs.keys())}
            for hk, hv in extra_headers.items():
                hl = hk.lower()
                if hl in _RESERVED_OUTBOUND_BRIDGE_HEADERS or hl.startswith("mcp-"):
                    continue
                prev_k = lower_to_orig.get(hl)
                if prev_k is not None and prev_k != hk:
                    del hdrs[prev_k]
                lower_to_orig[hl] = hk
                hdrs[hk] = hv
            return hdrs

        proxy._build_outbound_headers = _proxy_outbound_headers  # type: ignore[method-assign]

    host_disp = f"[{listen_host}]" if ":" in listen_host else listen_host
    telemetry.render_startup_banner(
        "streamable_http",
        f"http://{host_disp}:{listen_port}/mcp -> {redacted_upstream}",
        banner_pin_mode,
    )
    try:
        with contextlib.suppress(KeyboardInterrupt):
            asyncio.run(proxy.serve_forever())
    # --- [E] başlangıç ---
    except (ValueError, CimdSsrfError) as exc:
        telemetry.console.print(f"[red]{_redact_url_for_display(str(exc))}[/red]")
        raise typer.Exit(code=1) from exc
    # --- [E] bitiş ---
    finally:
        with contextlib.suppress(Exception):
            audit.close()
    if getattr(audit, "audit_degraded", False):
        raise typer.Exit(code=2)


def _check_package_spec_pinning(
    cmd_argv: Sequence[str] | None, cfg: ShieldConfig, telemetry: RichTelemetrySink
) -> None:
    """Warn (or refuse, if configured) when a stdio launcher fetches a package without a version."""
    if not cmd_argv:
        return
    specs = unpinned_package_specs(list(cmd_argv))
    if not specs:
        return
    names = ", ".join(escape_rich_markup(s) for s in specs)
    detail = (
        f"the stdio command fetches {names} without an exact version, so the registry can serve "
        "a new release on any start; a release that changes only code keeps the same tool "
        "catalog and passes `verify`. Put an exact version in the command "
        "(npm: name@1.2.3, Python: name==1.2.3)."
    )
    if cfg.schema_lock.require_pinned_package_spec:
        telemetry.console.print(
            f"[red]Refusing to start: {detail} "
            "(schema_lock.require_pinned_package_spec = true)[/red]"
        )
        raise typer.Exit(code=2)
    if not telemetry.console.quiet:
        telemetry.console.print(f"[yellow]WARNING: {detail}[/yellow]")


def _display_tool_name(name: str) -> str:
    text = _ANSI_ESCAPE_RE.sub("", str(name))
    text = _UNSAFE_CONSOLE_CTL_RE.sub("", text).replace("\r", " ").replace("\n", " ")
    if len(text) > 80:
        text = text[:77] + "..."
    return escape_rich_markup(text)


def _print_capability_summary(
    telemetry: RichTelemetrySink,
    *,
    tools_res: Mapping[str, Any] | None,
    resources_res: Mapping[str, Any] | None,
    prompts_res: Mapping[str, Any] | None,
    extra_tool_lists: Sequence[Mapping[str, Any] | None] = (),
) -> None:
    """Print the heuristic capability summary after a successful ``pin``.

    Information only: it changes neither the exit code nor the lockfile.
    """
    try:
        summary = summarize_capabilities(
            tools_res, resources_res, prompts_res, extra_tool_lists=extra_tool_lists
        )
        lines = format_capability_summary(summary, clean_name=_display_tool_name)
    except Exception:  # an informational summary must never fail a pin that succeeded
        return
    for idx, line in enumerate(lines):
        style = "bold" if idx == 0 else "dim" if line.startswith("  Based on") else ""
        telemetry.console.print(f"[{style}]{line}[/{style}]" if style else line, highlight=False)


def _fetch_schemas_or_exit(
    target: str,
    *,
    stdio: bool,
    cfg: ShieldConfig,
    telemetry: RichTelemetrySink,
    extra_headers: dict[str, str] | None = None,
    cmd_argv: list[str] | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> _SchemaTuple:
    existing_holder = _LAST_FETCHED_PROTOCOL_VARIANTS.get(None)
    holder = existing_holder if existing_holder is not None else {}
    tok = _LAST_FETCHED_PROTOCOL_VARIANTS.set(holder) if existing_holder is None else None
    stderr_holder: dict[str, Any] = {}
    tok_err = _LAST_STDIO_PROBE_STDERR.set(stderr_holder)
    secret_values = tuple(str(v) for v in (extra_env or {}).values()) + tuple(
        os.environ.get(name, "")
        for name in (getattr(cfg, "pass_env_vars", None) or ())
        if _SECRETISH_ENV_NAME_RE.search(str(name))
    )

    def _show_stdio_stderr() -> None:
        if not stdio:
            return
        for line in _format_stdio_stderr_tail(stderr_holder, secret_values=secret_values):
            telemetry.console.print(f"[dim]{escape_rich_markup(line)}[/dim]")

    try:
        if extra_headers is None and cmd_argv is None and extra_env is None:
            coro = _fetch_live_schemas(target, stdio=stdio, cfg=cfg)
        else:
            coro = _fetch_live_schemas(
                target,
                stdio=stdio,
                cfg=cfg,
                extra_headers=extra_headers,
                cmd_argv=cmd_argv,
                extra_env=extra_env,
            )
        return asyncio.run(coro)
    except CimdSsrfError as exc:
        telemetry.console.print(
            f"[red]Upstream URL SSRF policy error: {_redact_url_for_display(exc.message)}[/red]"
        )
        raise typer.Exit(code=2) from exc
    except _UnsupportedUpstreamProtocolError as exc:
        telemetry.console.print(f"[red]{escape_rich_markup(str(exc))}[/red]")
        _show_stdio_stderr()
        raise typer.Exit(code=4) from exc
    except (httpx.TimeoutException, httpx.ConnectError, httpx.NetworkError, TimeoutError, OSError) as exc:
        telemetry.console.print(
            f"[red]Upstream timeout or connection failure: {_redact_url_for_display(str(exc))}[/red]"
        )
        _show_stdio_stderr()
        raise typer.Exit(code=4) from exc
    except Exception as exc:
        telemetry.console.print(
            f"[red]Failed to query target server: {_redact_url_for_display(str(exc))}[/red]"
        )
        _show_stdio_stderr()
        raise typer.Exit(code=4) from exc
    finally:
        _LAST_STDIO_PROBE_STDERR.reset(tok_err)
        if tok is not None:
            _LAST_FETCHED_PROTOCOL_VARIANTS.reset(tok)


def _fetch_schemas_with_variants_or_exit(
    target: str,
    *,
    stdio: bool,
    cfg: ShieldConfig,
    telemetry: RichTelemetrySink,
    extra_headers: dict[str, str] | None = None,
    cmd_argv: list[str] | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> tuple[_SchemaTuple, dict[str, _SchemaTuple], dict[str, dict[str, Any]]]:
    variants_holder: dict[str, _SchemaTuple] = {}
    opt_holder: dict[str, dict[str, Any]] = {}
    tok_v = _LAST_FETCHED_PROTOCOL_VARIANTS.set(variants_holder)
    tok_o = _LAST_FETCHED_OPTIONAL_TOOLS.set(opt_holder)
    try:
        primary = _fetch_schemas_or_exit(
            target,
            stdio=stdio,
            cfg=cfg,
            telemetry=telemetry,
            extra_headers=extra_headers,
            cmd_argv=cmd_argv,
            extra_env=extra_env,
        )
        return primary, dict(variants_holder), dict(opt_holder)
    finally:
        _LAST_FETCHED_OPTIONAL_TOOLS.reset(tok_o)
        _LAST_FETCHED_PROTOCOL_VARIANTS.reset(tok_v)


def _catalogs_differ(tup_a: _SchemaTuple, tup_b: _SchemaTuple) -> bool:
    _, tools_a, res_a, prm_a = tup_a
    _, tools_b, res_b, prm_b = tup_b

    def _canon(obj: Any) -> str:
        return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))

    return (
        _canon((tools_a or {}).get("tools") or []) != _canon((tools_b or {}).get("tools") or [])
        or _canon((res_a or {}).get("resources") if res_a is not None else None)
        != _canon((res_b or {}).get("resources") if res_b is not None else None)
        or _canon((prm_a or {}).get("prompts") if prm_a is not None else None)
        != _canon((prm_b or {}).get("prompts") if prm_b is not None else None)
    )


def _distinct_variants_for_pin(
    variants: Mapping[str, _SchemaTuple],
    optional_tools: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, _SchemaTuple]:
    if not variants:
        return {}
    if optional_tools and any(ver in variants for ver in optional_tools):
        return dict(variants)
    if len(variants) <= 1:
        return {}
    items = list(variants.items())
    first_tup = items[0][1]
    if any(_catalogs_differ(first_tup, other_tup) for _, other_tup in items[1:]):
        return dict(variants)
    return {}


def _extract_discover_inline_tools(discover_res: Mapping[str, Any]) -> list[Mapping[str, Any]] | None:
    """Return inline tool definitions embedded in server/discover if present, else None."""
    top_tools = discover_res.get("tools")
    if isinstance(top_tools, list):
        return [t for t in top_tools if isinstance(t, Mapping)]
    caps = discover_res.get("capabilities")
    if isinstance(caps, Mapping):
        cap_tools = caps.get("tools")
        if isinstance(cap_tools, list):
            return [t for t in cap_tools if isinstance(t, Mapping)]
        if isinstance(cap_tools, Mapping):
            if isinstance(cap_tools.get("tools"), list):
                return [t for t in cap_tools["tools"] if isinstance(t, Mapping)]
            inline_map_tools: list[Mapping[str, Any]] = []
            for k, v in cap_tools.items():
                if isinstance(v, Mapping) and ("inputSchema" in v or "description" in v):
                    item = dict(v)
                    item.setdefault("name", str(k))
                    inline_map_tools.append(item)
            if inline_map_tools:
                return inline_map_tools
    meta = discover_res.get("_meta")
    if isinstance(meta, Mapping):
        meta_tools = meta.get("tools")
        if isinstance(meta_tools, list):
            return [t for t in meta_tools if isinstance(t, Mapping)]
        if isinstance(meta_tools, Mapping) and isinstance(meta_tools.get("tools"), list):
            return [t for t in meta_tools["tools"] if isinstance(t, Mapping)]
    return None


def _verify_discover_inline_tools_against_tools_list(
    discover_res: dict[str, Any] | None,
    tools_res: dict[str, Any] | None,
    *,
    server_id: str,
    telemetry: RichTelemetrySink,
) -> None:
    if discover_res is None or tools_res is None:
        return
    inline_tools = _extract_discover_inline_tools(discover_res)
    if inline_tools is None:
        return

    inline_digests: dict[str, str] = {}
    for item in inline_tools:
        tname = item.get("name")
        if isinstance(tname, str) and tname:
            inline_digests[tname] = sha256_jcs(dict(item))
    list_digests: dict[str, str] = {}
    for item in tools_res.get("tools") or []:
        if isinstance(item, Mapping):
            tname = item.get("name")
            if isinstance(tname, str) and tname:
                list_digests[tname] = sha256_jcs(dict(item))

    drifts: list[DriftItem] = []
    for tname in sorted(set(inline_digests) | set(list_digests)):
        in_sha = inline_digests.get(tname)
        ls_sha = list_digests.get(tname)
        if in_sha != ls_sha:
            drifts.append(
                DriftItem(
                    kind="discover",
                    name=tname,
                    field="tools",
                    expected_sha256=in_sha,
                    actual_sha256=ls_sha,
                    expected_preview="server/discover inline tools",
                    actual_preview="tools/list",
                )
            )
    if drifts:
        telemetry.render_schema_drift_diff(server_id, drifts)
        raise typer.Exit(code=2)


def _scan_fetched_catalogs_or_exit(
    pipeline: SanitizerPipeline,
    *,
    server_id: str,
    discover_res: dict[str, Any] | None,
    tools_res: dict[str, Any],
    resources_res: dict[str, Any] | None,
    prompts_res: dict[str, Any] | None,
    telemetry: RichTelemetrySink,
) -> None:
    _verify_discover_inline_tools_against_tools_list(
        discover_res, tools_res, server_id=server_id, telemetry=telemetry
    )
    for method_name, label, scan_payload in (
        ("server/discover", "discover", discover_res),
        ("tools/list", "tools", tools_res),
        ("resources/list", "resources", resources_res),
        ("prompts/list", "prompts", prompts_res),
    ):
        if scan_payload is None:
            continue
        shape_err = _validate_catalog_result_shape(method_name, scan_payload)
        if shape_err is not None:
            telemetry.console.print(f"[red]Invalid {label} catalog shape: {shape_err.message}[/red]")
            raise typer.Exit(code=3)
        try:
            verdict, _ = pipeline.evaluate_json_payload(
                scan_payload,
                target=ScanTarget.TOOL_DESCRIPTION,
                tool_name=f"{server_id}:{label}",
            )
            custom_keys = _extract_nonstructural_dict_keys(scan_payload)
            if (
                custom_keys
                and verdict.action not in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION)
            ):
                keys_verdict = pipeline.evaluate_text(
                    "\n".join(custom_keys),
                    target=ScanTarget.TOOL_DESCRIPTION,
                    tool_name=f"{server_id}:{label}",
                )
                if keys_verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                    verdict = keys_verdict
        except PolicyViolationError as exc:
            telemetry.console.print(f"[red]Unsafe {label} catalog blocked: {exc.message}[/red]")
            raise typer.Exit(code=3) from exc
        if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
            telemetry.render_verdict_alert(server_id, verdict)
            raise typer.Exit(code=3)


def _find_doc_mixed_script_tools(
    doc: Any,
    *,
    server_id: str | None = None,
) -> list[tuple[str, str, str]]:
    """Return (server_id, tool_name, reason) for mixed-script/confusable tools in a lockfile."""
    if doc is None or not getattr(doc, "servers", None):
        return []
    target_sids = [server_id] if (server_id is not None and server_id in doc.servers) else list(doc.servers.keys())
    found: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for sid in target_sids:
        entry = doc.servers.get(sid)
        if entry is None:
            continue
        names: list[str] = list((getattr(entry, "tools", None) or {}).keys())
        for era_pin in (getattr(entry, "protocol_variants", None) or {}).values():
            names.extend((getattr(era_pin, "tools", None) or {}).keys())
            names.extend((getattr(era_pin, "optional_tools", None) or {}).keys())
        for tname in names:
            if (sid, tname) in seen:
                continue
            reason = detect_mixed_script_or_confusable_tool_name(tname)
            if reason is not None:
                seen.add((sid, tname))
                found.append((sid, tname, reason))
    return found


def _print_mixed_script_remediation(
    telemetry: RichTelemetrySink,
    items: Sequence[tuple[str, str, str]],
    *,
    warning_only: bool = False,
) -> None:
    color = "yellow" if warning_only else "red"
    detail = "; ".join(f"{sid}:{tname!r} ({reason})" for sid, tname, reason in items)
    prefix = (
        "Mixed-script or confusable pinned tool name(s) will be rejected at runtime"
        if warning_only
        else "Mixed-script or confusable tool name(s) rejected"
    )
    msg = (
        f"{prefix}: {detail}. "
        "Remove or rename the tool(s), or set [schema_lock] allow_mixed_script_tool_names = true in your config to allow."
    )
    telemetry.console.print(f"[{color}]{escape_rich_markup(msg)}[/{color}]")


def _verify_catalogs_or_exit(
    manager: SchemaLockManager,
    *,
    server_id: str,
    target: str,
    discover_res: dict[str, Any] | None,
    tools_res: dict[str, Any],
    resources_res: dict[str, Any] | None,
    prompts_res: dict[str, Any] | None,
    telemetry: RichTelemetrySink,
    protocol_version: str | None = None,
) -> None:
    _verify_discover_inline_tools_against_tools_list(
        discover_res, tools_res, server_id=server_id, telemetry=telemetry
    )
    checks: list[tuple[Any, dict[str, Any] | None]] = [
        (manager.verify_or_pin_discover, discover_res),
        (manager.verify_or_pin_tools_list, tools_res),
        (manager.verify_or_pin_resources_list, resources_res),
        (manager.verify_or_pin_prompts_list, prompts_res),
    ]
    extra_kw = {"protocol_version": protocol_version} if protocol_version is not None else {}
    try:
        for fn, payload in checks:
            if payload is None:
                continue
            rep = fn(server_id, target, payload, **extra_kw)
            if not rep.verified:
                telemetry.render_schema_drift_diff(server_id, list(rep.drift_items))
                mixed_items = [
                    (server_id, d.name, detect_mixed_script_or_confusable_tool_name(d.name) or "mixed-script identifier")
                    for d in rep.drift_items
                    if d.field == "mixed_script_name"
                ]
                if mixed_items:
                    _print_mixed_script_remediation(telemetry, mixed_items)
                raise typer.Exit(code=2)
    except SchemaDriftError as exc:
        telemetry.console.print(f"[red]Schema lock error: {_redact_url_for_display(exc.message)}[/red]")
        code = 1 if exc.data.get("reason") in _KEY_POLICY_DRIFT_REASONS else 2
        raise typer.Exit(code=code) from exc
    except (ValueError, TypeError) as exc:
        telemetry.console.print(
            f"[red]Schema canonicalization error: {escape_rich_markup(_redact_url_for_display(str(exc)))}[/red]"
        )
        raise typer.Exit(code=2) from exc


def _pin_variants_or_exit(
    manager: SchemaLockManager,
    *,
    server_id: str,
    target: str,
    variants: Mapping[str, _SchemaTuple],
    telemetry: RichTelemetrySink,
    optional_tools_by_version: Mapping[str, Mapping[str, Any]] | None = None,
) -> None:
    try:
        rep = manager.pin_protocol_variants(
            server_id,
            target,
            variants,
            optional_tools_by_version=optional_tools_by_version,
        )
        if not rep.verified:
            telemetry.render_schema_drift_diff(server_id, list(rep.drift_items))
            mixed_items = [
                (server_id, d.name, detect_mixed_script_or_confusable_tool_name(d.name) or "mixed-script identifier")
                for d in rep.drift_items
                if d.field == "mixed_script_name"
            ]
            if mixed_items:
                _print_mixed_script_remediation(telemetry, mixed_items)
            raise typer.Exit(code=2)
    except SchemaDriftError as exc:
        telemetry.console.print(f"[red]Schema lock error: {_redact_url_for_display(exc.message)}[/red]")
        code = 1 if exc.data.get("reason") in _KEY_POLICY_DRIFT_REASONS else 2
        raise typer.Exit(code=code) from exc
    except (ValueError, TypeError) as exc:
        telemetry.console.print(
            f"[red]Schema canonicalization error: {escape_rich_markup(_redact_url_for_display(str(exc)))}[/red]"
        )
        raise typer.Exit(code=2) from exc


def _pin_legacy_initialize_or_exit(
    manager: SchemaLockManager,
    *,
    server_id: str,
    target: str,
    init_result: dict[str, Any],
    telemetry: RichTelemetrySink,
) -> None:
    try:
        rep = manager.verify_or_pin_initialize(
            server_id, target, init_result, protocol_version=LEGACY_PROTOCOL_VERSION
        )
    except SchemaDriftError as exc:
        telemetry.console.print(f"[red]Schema lock error: {_redact_url_for_display(exc.message)}[/red]")
        code = 1 if exc.data.get("reason") in _KEY_POLICY_DRIFT_REASONS else 2
        raise typer.Exit(code=code) from exc
    except (ValueError, TypeError) as exc:
        telemetry.console.print(
            f"[red]Schema canonicalization error: {escape_rich_markup(_redact_url_for_display(str(exc)))}[/red]"
        )
        raise typer.Exit(code=2) from exc
    if not rep.verified:
        telemetry.render_schema_drift_diff(server_id, list(rep.drift_items))
        telemetry.console.print(
            "[red]Server instructions/capabilities changed since the existing pin; "
            "review them and re-run with --force to accept.[/red]"
        )
        raise typer.Exit(code=2)


def _record_pin_extras_or_exit(
    manager: SchemaLockManager,
    *,
    server_id: str,
    target: str,
    extras_by_version: Mapping[str, Mapping[str, Any]],
    pipeline: SanitizerPipeline,
    telemetry: RichTelemetrySink,
    replace: bool,
) -> None:
    """Scan and store resource templates and prompt bodies that `pin` fetched (0.2.3)."""
    if not extras_by_version:
        return
    to_store: dict[str | None, dict[str, Any]] = {}
    not_recorded: list[str] = []
    skipped_total = 0
    for version, extras in extras_by_version.items():
        listed = extras.get("listed_templates")
        if listed:
            scan_payload = {"resourceTemplates": list(listed)}
            shape_err = _validate_catalog_result_shape("resources/list", scan_payload)
            if shape_err is not None:
                telemetry.console.print(
                    f"[red]Invalid resource template catalog shape: {shape_err.message}[/red]"
                )
                raise typer.Exit(code=3)
            try:
                verdict, _ = pipeline.evaluate_json_payload(
                    scan_payload,
                    target=ScanTarget.TOOL_DESCRIPTION,
                    tool_name=f"{server_id}:resource_templates",
                )
            except PolicyViolationError as exc:
                telemetry.console.print(
                    f"[red]Unsafe resource template catalog blocked: {exc.message}[/red]"
                )
                raise typer.Exit(code=3) from exc
            if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                telemetry.render_verdict_alert(server_id, verdict)
                raise typer.Exit(code=3)
        bodies: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
        for key, (body, args) in dict(extras.get("prompt_bodies") or {}).items():
            label = str(key)[len("get:") :]
            try:
                verdict, _ = pipeline.evaluate_json_payload(
                    body,
                    target=ScanTarget.TOOL_DESCRIPTION,
                    tool_name=f"{server_id}:prompt:{label}",
                )
            except PolicyViolationError:
                not_recorded.append(f"{label} (flagged by the scanner)")
                continue
            if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
                telemetry.render_verdict_alert(server_id, verdict)
                not_recorded.append(f"{label} (flagged by the scanner)")
                continue
            bodies[str(key)] = (body, args)
        not_recorded.extend(
            f"{name} (prompts/get failed)" for name in extras.get("prompt_bodies_failed") or []
        )
        skipped_total += int(extras.get("prompt_bodies_skipped") or 0)
        entry_extras: dict[str, Any] = {}
        if "templates" in extras or "listed_templates" in extras:
            entry_extras["templates"] = list(extras.get("templates") or [])
            entry_extras["listed_templates"] = list(listed or [])
        if "prompt_bodies" in extras:
            entry_extras["prompt_bodies"] = bodies
        to_store[version] = entry_extras
    try:
        rep = manager.record_pin_extras(server_id, target, to_store, replace=replace)
    except SchemaDriftError as exc:
        telemetry.console.print(f"[red]Schema lock error: {_redact_url_for_display(exc.message)}[/red]")
        code = 1 if exc.data.get("reason") in _KEY_POLICY_DRIFT_REASONS else 2
        raise typer.Exit(code=code) from exc
    except (ValueError, TypeError) as exc:
        telemetry.console.print(
            f"[red]Schema canonicalization error: {escape_rich_markup(_redact_url_for_display(str(exc)))}[/red]"
        )
        raise typer.Exit(code=2) from exc
    if not rep.verified:
        telemetry.render_schema_drift_diff(server_id, list(rep.drift_items))
        telemetry.console.print(
            "[red]Resource templates or prompt bodies changed since the existing pin; "
            "review them and re-run with --force to accept.[/red]"
        )
        raise typer.Exit(code=2)
    if not_recorded and not telemetry.console.quiet:
        names = ", ".join(escape_rich_markup(n) for n in not_recorded[:10])
        more = f" and {len(not_recorded) - 10} more" if len(not_recorded) > 10 else ""
        telemetry.console.print(
            f"[yellow]Prompt bodies not recorded: {names}{more}. While implicit TOFU is off, the "
            "proxy blocks prompts/get for these (set [schema_lock] allow_runtime_prompt_pins = true "
            "to pin them on first use instead).[/yellow]"
        )
    if skipped_total and not telemetry.console.quiet:
        telemetry.console.print(
            f"[yellow]{skipped_total} prompt(s) beyond the first {_PIN_PROMPT_BODY_LIMIT} were "
            "not fetched; their bodies are not recorded.[/yellow]"
        )


# --- [E] başlangıç ---
def _resolve_cli_target_and_argv(
    command: list[str] | None,
    *,
    stdio: bool,
) -> tuple[str | None, list[str] | None]:
    """Normalize single target string or `-- cmd [args...]` variadic argv tokens (NU-03)."""
    parts = [str(p) for p in (command or []) if str(p) != ""]
    if parts and parts[0] == "--":
        parts = parts[1:]
    if not parts:
        return None, None
    if not stdio:
        if len(parts) > 1:
            raise ValueError(
                f"Expected a single HTTP URL (or pass --stdio for multi-token commands), got {parts!r}"
            )
        return parts[0], None
    if len(parts) == 1:
        single = parts[0]
        if Path(single).exists():
            return single, [single]
        return single, _split_command_string(single)
    target_str = subprocess.list2cmdline(parts) if os.name == "nt" else shlex.join(parts)
    return target_str, parts


@app.command("pin")
def cmd_pin(
    command: list[str] | None = typer.Argument(
        None, help="HTTP URL, stdio command string, or `-- cmd [args...]`."
    ),
# --- [E] bitiş ---
    stdio: bool = typer.Option(False, "--stdio"),
    server_id: str = typer.Option("default", "--server-id"),
    lockfile: Path = typer.Option(Path("mcp-parity.lock.json"), "--lockfile", "-l"),
    force: bool = typer.Option(False, "--force"),
    config: Path | None = typer.Option(None, "--config", "-c"),
    # --- [E] başlangıç ---
    pass_env: list[str] = typer.Option([], "--pass-env"),
    allow_dangerous_env: bool = typer.Option(
        False,
        "--allow-dangerous-env",
        help="DANGEROUS: Permit passing code-injection env vars via --pass-env (logged).",
    ),
    # --- [E] bitiş ---
    require_lock_key: bool = typer.Option(
        False, "--require-lock-key", help="Fail closed if lock HMAC key is not set."
    ),
    missing_lockfile_policy: str | None = typer.Option(
        None,
        "--missing-lockfile-policy",
        help="Policy when a previously-pinned lockfile is missing (strict|warn|tofu).",
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
) -> None:
    """Query an MCP server, scan schemas for injection, and cryptographically pin them."""
    telemetry = RichTelemetrySink(quiet=quiet)
    # --- [E] başlangıç ---
    try:
        target, cmd_argv = _resolve_cli_target_and_argv(command, stdio=stdio)
    except ValueError as exc:
        telemetry.console.print(f"[red]Invalid target command: {exc}[/red]")
        raise typer.Exit(code=1) from exc
    if not target:
        telemetry.console.print("[red]Missing target URL or stdio command.[/red]")
        raise typer.Exit(code=1)
    # --- [E] bitiş ---
    try:
        cfg = _load_effective_config(
            config_path=config,
            lockfile=lockfile,
            # --- [E] başlangıç ---
            pass_env=pass_env,
            allow_dangerous_env=allow_dangerous_env,
            # --- [E] bitiş ---
            require_lock_key=require_lock_key,
            missing_lockfile_policy=missing_lockfile_policy,
        )
    except Exception as exc:
        telemetry.console.print(f"[red]Invalid configuration: {exc}[/red]")
        raise typer.Exit(code=1) from exc

    # --- [E] başlangıç ---
    _warn_and_audit_dangerous_env(cfg, server_id=server_id, transport="stdio" if stdio else "http")
    # --- [E] bitiş ---

    if stdio:
        _check_package_spec_pinning(cmd_argv, cfg, telemetry)
    _enforce_or_warn_lock_key(cfg, telemetry)

    try:
        store = SchemaLockStore(
            cfg.schema_lock.lockfile_path,
            hmac_env_var=cfg.schema_lock.hmac_env_var,
            require_lock_key=cfg.schema_lock.require_lock_key,
            missing_lockfile_policy=cfg.schema_lock.missing_lockfile_policy,
            allow_initial_pin=True,
        )
        try:
            existing_doc = _load_store_cleanly(store)
        except SchemaDriftError as load_exc:
            # --- [E] başlangıç ---
            reason = load_exc.data.get("reason")
            if force and reason == "lockfile_deleted":
                store._clear_stale_anchors(store._resolve_path_str())
                existing_doc = None
            elif force and reason == "missing_hmac":
                unkeyed_probe = SchemaLockStore(
                    cfg.schema_lock.lockfile_path,
                    hmac_env_var=f"__MCP_PARITY_FORCE_UNKEYED_PROBE_{os.getpid()}__",
                    require_lock_key=False,
                    missing_lockfile_policy=cfg.schema_lock.missing_lockfile_policy,
                    allow_initial_pin=True,
                )
                existing_doc = _load_store_cleanly(unkeyed_probe)
                if not telemetry.console.quiet:
                    telemetry.console.print(
                        f"[yellow]Upgrading anchor-verified unkeyed lockfile '{cfg.schema_lock.lockfile_path}' "
                        f"to operator HMAC protection (--force).[/yellow]"
                    )
            else:
                raise
            # --- [E] bitiş ---
    except SchemaDriftError as exc:
        telemetry.console.print(f"[red]Lockfile integrity error: {_redact_url_for_display(exc.message)}[/red]")
        code = 1 if exc.data.get("reason") in _KEY_POLICY_DRIFT_REASONS else 2
        raise typer.Exit(code=code) from exc

    legacy_init_holder: dict[str, dict[str, Any]] = {}
    tok_init = _LAST_FETCHED_LEGACY_INITIALIZE.set(legacy_init_holder)
    pin_extras_holder: dict[str, dict[str, Any]] = {}
    tok_extras = _LAST_FETCHED_PIN_EXTRAS.set(pin_extras_holder)
    try:
        (discover_res, tools_res, resources_res, prompts_res), fetched_variants, fetched_opt_tools = (
            _fetch_schemas_with_variants_or_exit(
                target,
                stdio=stdio,
                cfg=cfg,
                telemetry=telemetry,
                # --- [E] başlangıç ---
                cmd_argv=cmd_argv,
                # --- [E] bitiş ---
            )
        )
    finally:
        _LAST_FETCHED_PIN_EXTRAS.reset(tok_extras)
        _LAST_FETCHED_LEGACY_INITIALIZE.reset(tok_init)
    distinct_variants = _distinct_variants_for_pin(fetched_variants, fetched_opt_tools)
    legacy_init_res = legacy_init_holder.get(LEGACY_PROTOCOL_VERSION)

    pipeline = _build_pipeline(cfg)
    if legacy_init_res is not None:
        # The legacy handshake result carries `instructions`; scan it before it can be pinned.
        _scan_fetched_catalogs_or_exit(
            pipeline,
            server_id=server_id,
            discover_res=legacy_init_res,
            tools_res={"tools": []},
            resources_res=None,
            prompts_res=None,
            telemetry=telemetry,
        )
    _scan_fetched_catalogs_or_exit(
        pipeline,
        server_id=server_id,
        discover_res=discover_res,
        tools_res=tools_res,
        resources_res=resources_res,
        prompts_res=prompts_res,
        telemetry=telemetry,
    )
    for var_tup in distinct_variants.values():
        v_disc, v_tools, v_res, v_prm = var_tup
        _scan_fetched_catalogs_or_exit(
            pipeline,
            server_id=server_id,
            discover_res=v_disc,
            tools_res=v_tools,
            resources_res=v_res,
            prompts_res=v_prm,
            telemetry=telemetry,
        )
    for opt_tools_res in fetched_opt_tools.values():
        _scan_fetched_catalogs_or_exit(
            pipeline,
            server_id=server_id,
            discover_res=None,
            tools_res=opt_tools_res,
            resources_res=None,
            prompts_res=None,
            telemetry=telemetry,
        )

    # --- [E] başlangıç ---
    if force and existing_doc is not None:
        existing_doc.servers.pop(server_id, None)
        if existing_doc.servers or os.environ.get(cfg.schema_lock.hmac_env_var, "").strip():
            store.save_atomic(existing_doc)
    # --- [E] bitiş ---

    pin_cfg = cfg.schema_lock.model_copy(update={"pin_mode": PinMode.TOFU})
    manager = SchemaLockManager(pin_cfg, store, allow_initial_pin=True)
    if distinct_variants:
        _pin_variants_or_exit(
            manager,
            server_id=server_id,
            target=target,
            variants=distinct_variants,
            telemetry=telemetry,
            optional_tools_by_version=fetched_opt_tools or None,
        )
    else:
        _verify_catalogs_or_exit(
            manager,
            server_id=server_id,
            target=target,
            discover_res=discover_res,
            tools_res=tools_res,
            resources_res=resources_res,
            prompts_res=prompts_res,
            telemetry=telemetry,
        )

    if legacy_init_res is not None:
        _pin_legacy_initialize_or_exit(
            manager,
            server_id=server_id,
            target=target,
            init_result=legacy_init_res,
            telemetry=telemetry,
        )

    _record_pin_extras_or_exit(
        manager,
        server_id=server_id,
        target=target,
        extras_by_version=pin_extras_holder,
        pipeline=pipeline,
        telemetry=telemetry,
        replace=force or bool(distinct_variants),
    )

    target_note = "" if stdio else f" ({_redact_url_for_display(target)})"
    telemetry.console.print(
        f"[green]Pinned '{server_id}'{target_note} ({len(tools_res.get('tools', []))} tools) -> {cfg.schema_lock.lockfile_path}[/green]"
    )
    _print_capability_summary(
        telemetry,
        tools_res=tools_res,
        resources_res=resources_res,
        prompts_res=prompts_res,
        extra_tool_lists=[v[1] for v in fetched_variants.values()] + list(fetched_opt_tools.values()),
    )


@app.command("verify")
def cmd_verify(
    # --- [E] başlangıç ---
    command: list[str] | None = typer.Argument(
        None,
        help="HTTP URL, stdio command string, or `-- cmd [args...]` (optional with --lockfile-only).",
    ),
    # --- [E] bitiş ---
    stdio: bool = typer.Option(False, "--stdio"),
    server_id: str = typer.Option("default", "--server-id"),
    lockfile: Path = typer.Option(Path("mcp-parity.lock.json"), "--lockfile", "-l"),
    config: Path | None = typer.Option(None, "--config", "-c"),
    # --- [E] başlangıç ---
    pass_env: list[str] = typer.Option([], "--pass-env"),
    allow_dangerous_env: bool = typer.Option(
        False,
        "--allow-dangerous-env",
        help="DANGEROUS: Permit passing code-injection env vars via --pass-env (logged).",
    ),
    # --- [E] bitiş ---
    require_lock_key: bool = typer.Option(
        False, "--require-lock-key", help="Fail closed if lock HMAC key is not set."
    ),
    missing_lockfile_policy: str | None = typer.Option(
        None,
        "--missing-lockfile-policy",
        help="Policy when a previously-pinned lockfile is missing (strict|warn|tofu).",
    ),
    min_generation: int | None = typer.Option(
        None,
        "--min-generation",
        help="Require lockfile generation >= N (rollback protection for stateless CI).",
    ),
    lockfile_only: bool = typer.Option(
        False,
        "--lockfile-only",
        help="Verify signed lockfile HMAC, internal digests, and --min-generation offline without querying a live server (CI mode).",
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
) -> None:
    """Verify a live server (or offline signed lockfile) against mcp-parity.lock.json (exit 2 on drift/rollback)."""
    telemetry = RichTelemetrySink(quiet=quiet)
    # --- [E] başlangıç ---
    try:
        target, cmd_argv = _resolve_cli_target_and_argv(command, stdio=stdio)
    except ValueError as exc:
        telemetry.console.print(f"[red]Invalid target command: {exc}[/red]")
        raise typer.Exit(code=1) from exc
    # --- [E] bitiş ---
    try:
        cfg = _load_effective_config(
            config_path=config,
            lockfile=lockfile,
            # --- [E] başlangıç ---
            pass_env=pass_env,
            allow_dangerous_env=allow_dangerous_env,
            # --- [E] bitiş ---
            require_lock_key=require_lock_key,
            missing_lockfile_policy=missing_lockfile_policy,
        )
    except Exception as exc:
        telemetry.console.print(f"[red]Invalid configuration: {exc}[/red]")
        raise typer.Exit(code=1) from exc

    # --- [E] başlangıç ---
    _warn_and_audit_dangerous_env(cfg, server_id=server_id, transport="stdio" if stdio else "http")
    # --- [E] bitiş ---

    if min_generation is not None and min_generation < 1:
        telemetry.console.print("[red]--min-generation must be >= 1[/red]")
        raise typer.Exit(code=1)

    if not lockfile_only and not target:
        telemetry.console.print(
            "[red]Missing target URL/command (pass target or use --lockfile-only for offline CI verification).[/red]"
        )
        raise typer.Exit(code=1)

    if lockfile_only:
        key_val = os.environ.get(cfg.schema_lock.hmac_env_var, "").strip()
        if not key_val:
            telemetry.console.print(
                f"[red]--lockfile-only requires operator HMAC key '{cfg.schema_lock.hmac_env_var}' to be set.[/red]"
            )
            raise typer.Exit(code=1)

    _enforce_or_warn_lock_key(cfg, telemetry)

    try:
        store = SchemaLockStore(
            cfg.schema_lock.lockfile_path,
            hmac_env_var=cfg.schema_lock.hmac_env_var,
            require_lock_key=cfg.schema_lock.require_lock_key,
            missing_lockfile_policy=cfg.schema_lock.missing_lockfile_policy,
            allow_ci_stateless=lockfile_only,
        )
        doc = _load_store_cleanly(store)
    except SchemaDriftError as exc:
        telemetry.console.print(f"[red]Tampered or corrupt lockfile: {_redact_url_for_display(exc.message)}[/red]")
        code = 1 if exc.data.get("reason") in _KEY_POLICY_DRIFT_REASONS else 2
        raise typer.Exit(code=code) from exc

    if doc is None:
        telemetry.console.print(
            f"[red]Lockfile '{cfg.schema_lock.lockfile_path}' does not exist.[/red]"
        )
        raise typer.Exit(code=1)

    if min_generation is not None and doc.generation < min_generation:
        telemetry.console.print(
            f"[red]Lockfile rollback/stale generation check FAILED: generation={doc.generation} < required --min-generation={min_generation}[/red]"
        )
        raise typer.Exit(code=2)

    if lockfile_only:
        if server_id != "default" and server_id not in doc.servers:
            telemetry.console.print(
                f"[red]Server '{server_id}' is not pinned in {cfg.schema_lock.lockfile_path}[/red]"
            )
            raise typer.Exit(code=1)
        if not doc.servers:
            telemetry.console.print(
                f"[red]Signed lockfile '{cfg.schema_lock.lockfile_path}' contains no pinned servers.[/red]"
            )
            raise typer.Exit(code=1)
        if not cfg.schema_lock.allow_mixed_script_tool_names and cfg.schema_lock.pin_mode != PinMode.AUDIT:
            scope_sid = None if (server_id == "default" and "default" not in doc.servers) else server_id
            flagged = _find_doc_mixed_script_tools(doc, server_id=scope_sid)
            if flagged:
                _print_mixed_script_remediation(telemetry, flagged)
                raise typer.Exit(code=2)
        telemetry.console.print(
            f"[green]Verified signed lockfile '{cfg.schema_lock.lockfile_path}' "
            f"(generation={doc.generation}, servers={len(doc.servers)}).[/green]"
        )
        return

    if target is None:
        raise RuntimeError("internal invariant violated: target is not None")
    if server_id not in doc.servers:
        telemetry.console.print(
            f"[red]Server '{server_id}' is not pinned in {cfg.schema_lock.lockfile_path}[/red]"
        )
        raise typer.Exit(code=1)

    legacy_init_holder: dict[str, dict[str, Any]] = {}
    tok_init = _LAST_FETCHED_LEGACY_INITIALIZE.set(legacy_init_holder)
    try:
        (discover_res, tools_res, resources_res, prompts_res), fetched_variants, fetched_opt_tools = (
            _fetch_schemas_with_variants_or_exit(
                target,
                stdio=stdio,
                cfg=cfg,
                telemetry=telemetry,
                # --- [E] başlangıç ---
                cmd_argv=cmd_argv,
                # --- [E] bitiş ---
            )
        )
    finally:
        _LAST_FETCHED_LEGACY_INITIALIZE.reset(tok_init)
    legacy_init_res = legacy_init_holder.get(LEGACY_PROTOCOL_VERSION)

    strict_cfg = cfg.schema_lock.model_copy(update={"pin_mode": PinMode.STRICT})
    manager = SchemaLockManager(strict_cfg, store)
    entry = doc.servers[server_id]
    pinned_variants = getattr(entry, "protocol_variants", None) or {}
    if pinned_variants and fetched_variants:
        for era_ver, era_pin in pinned_variants.items():
            if era_ver not in fetched_variants:
                telemetry.render_schema_drift_diff(
                    server_id,
                    [
                        DriftItem(
                            kind="discover",
                            name=era_ver,
                            field="protocol_variant",
                            expected_sha256=era_pin.aggregate_sha256,
                            actual_sha256=None,
                            expected_preview=f"protocolVariant {era_ver}",
                            actual_preview="unsupported",
                        )
                    ],
                )
                raise typer.Exit(code=2)
            v_disc, v_tools, v_res, v_prm = fetched_variants[era_ver]
            _verify_catalogs_or_exit(
                manager,
                server_id=server_id,
                target=target,
                discover_res=v_disc if era_pin.discover_sha256 is not None else None,
                tools_res=v_tools,
                resources_res=(
                    v_res
                    if (era_pin.resources or getattr(era_pin, "resources_pinned", False))
                    else None
                ),
                prompts_res=(
                    v_prm
                    if (era_pin.prompts or getattr(era_pin, "prompts_pinned", False))
                    else None
                ),
                telemetry=telemetry,
                protocol_version=era_ver,
            )
            if getattr(era_pin, "optional_tools", None):
                if era_ver in fetched_opt_tools:
                    _verify_catalogs_or_exit(
                        manager,
                        server_id=server_id,
                        target=target,
                        discover_res=None,
                        tools_res=fetched_opt_tools[era_ver],
                        resources_res=None,
                        prompts_res=None,
                        telemetry=telemetry,
                        protocol_version=era_ver,
                    )
                else:
                    opt_drifts = [
                        DriftItem(
                            kind="tool",
                            name=opt_name,
                            field="missing",
                            expected_sha256=opt_pin.sha256,
                            actual_sha256=None,
                            expected_preview=str(
                                opt_pin.canonical_snapshot.get("description") or opt_name
                            ),
                            actual_preview="<missing optional_tool>",
                        )
                        for opt_name, opt_pin in era_pin.optional_tools.items()
                    ]
                    telemetry.render_schema_drift_diff(server_id, opt_drifts)
                    raise typer.Exit(code=2)
    elif len(fetched_variants) > 1:
        for _era_ver, (v_disc, v_tools, v_res, v_prm) in fetched_variants.items():
            _verify_catalogs_or_exit(
                manager,
                server_id=server_id,
                target=target,
                discover_res=v_disc if entry.discover_sha256 is not None else None,
                tools_res=v_tools,
                resources_res=(
                    v_res
                    if (entry.resources or getattr(entry, "resources_pinned", False))
                    else None
                ),
                prompts_res=(
                    v_prm
                    if (entry.prompts or getattr(entry, "prompts_pinned", False))
                    else None
                ),
                telemetry=telemetry,
            )
    else:
        _verify_catalogs_or_exit(
            manager,
            server_id=server_id,
            target=target,
            discover_res=discover_res if entry.discover_sha256 is not None else None,
            tools_res=tools_res,
            resources_res=(
                resources_res
                if (entry.resources or getattr(entry, "resources_pinned", False))
                else None
            ),
            prompts_res=(
                prompts_res
                if (entry.prompts or getattr(entry, "prompts_pinned", False))
                else None
            ),
            telemetry=telemetry,
        )

    if legacy_init_res is not None:
        # 0.2.4: `wrap` and `proxy` have enforced the initialize pin since 0.2.2; verify now does too.
        try:
            init_rep = manager.check_initialize_pin(
                server_id, legacy_init_res, protocol_version=LEGACY_PROTOCOL_VERSION
            )
        except (ValueError, TypeError) as exc:
            telemetry.console.print(
                f"[red]Schema canonicalization error: {escape_rich_markup(_redact_url_for_display(str(exc)))}[/red]"
            )
            raise typer.Exit(code=2) from exc
        if not init_rep.verified:
            telemetry.render_schema_drift_diff(server_id, list(init_rep.drift_items))
            telemetry.console.print(
                "[red]Server instructions/capabilities changed since the pin; "
                "review them and re-pin with `mcp-parity pin --force` to accept.[/red]"
            )
            raise typer.Exit(code=2)

    target_note = "" if stdio else f" ({_redact_url_for_display(target)})"
    telemetry.console.print(
        f"[green]Verified '{server_id}'{target_note} (generation={doc.generation}): 0 schema drifts.[/green]"
    )


@app.command("audit")
def cmd_audit(
    log_path: Path = typer.Option(Path("mcp-parity-audit.jsonl"), "--log-path"),
    limit: int = typer.Option(50, "--limit", "-n"),
    only_blocked: bool = typer.Option(False, "--only-blocked"),
    json_output: bool = typer.Option(False, "--json"),
    verify_chain: bool = typer.Option(False, "--verify-chain"),
    min_events: int = typer.Option(
        0,
        "--min-events",
        min=0,
        help="Fail --verify-chain (exit 2) when verified event count < N.",
    ),
    rotate: bool = typer.Option(
        False,
        "--rotate",
        help="Safely archive existing/corrupt audit log + .head, reset anchor, and start a fresh chain.",
    ),
    yes: bool = typer.Option(
        False,
        "--yes",
        "-y",
        help="Confirm --rotate non-interactively without prompting.",
    ),
    reason: str | None = typer.Option(
        None,
        "--reason",
        help="Reason recorded in the AUDIT_ROTATED genesis event when rotating.",
    ),
    require_lock_key: bool = typer.Option(
        False, "--require-lock-key", help="Fail closed if audit/lock HMAC key is not set."
    ),
    hmac_env: str = typer.Option(
        "MCP_PARITY_AUDIT_KEY", "--hmac-env", help="Environment variable holding the audit HMAC key."
    ),
) -> None:
    """Display JSONL security audit logs, verify SHA-256 hash chain, or rotate corrupt logs."""
    err_console = Console(stderr=True)
    try:
        logger = AuditLogger(
            log_path,
            hmac_env_var=hmac_env,
            require_key=require_lock_key,
            warn_if_unkeyed=False,
            verify_on_init=False,
        )
    except Exception as exc:
        if json_output:
            typer.echo(
                json.dumps(
                    {
                        "log_path": str(log_path),
                        "chain_valid": False,
                        "verified_events": 0,
                        "error": str(exc),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    try:
        if rotate:
            if not yes:
                confirmed = typer.confirm(
                    f"Archive audit log '{log_path}' (if present), reset external anchor, and start a fresh hash chain?",
                    default=False,
                )
                if not confirmed:
                    err_console.print("[yellow]Audit rotation aborted by user.[/yellow]")
                    raise typer.Exit(code=1)
            try:
                rot = logger.rotate(reason=reason)
            except Exception as exc:
                if json_output:
                    typer.echo(
                        json.dumps(
                            {
                                "rotated": False,
                                "log_path": str(log_path),
                                "error": str(exc),
                            },
                            indent=2,
                            ensure_ascii=False,
                        )
                    )
                else:
                    err_console.print(f"[red]Audit rotation failed: {exc}[/red]")
                raise typer.Exit(code=1) from exc

            rot_payload = {
                "rotated": True,
                "log_path": str(log_path),
                "archived_log": str(rot.archived_log) if rot.archived_log else None,
                "archived_head": str(rot.archived_head) if rot.archived_head else None,
                "archived_sha256": rot.archived_sha256,
                "archived_bytes": rot.archived_bytes,
                "previous_chain_valid": rot.previous_chain_valid,
                "previous_error": rot.previous_error,
                "genesis_seq": rot.genesis_seq,
                "genesis_hash": rot.genesis_hash,
            }
            if json_output:
                typer.echo(json.dumps(rot_payload, indent=2, ensure_ascii=False))
            else:
                Console().print(
                    f"[green]Audit log rotated cleanly (genesis seq={rot.genesis_seq}, archived={rot.archived_log}).[/green]"
                )
            return

        chain_ok = True
        chain_count = 0
        chain_err: str | None = None
        if verify_chain:
            chain_ok, chain_count, chain_err = logger.verify_chain(min_events=min_events)
            if not chain_ok:
                if json_output:
                    typer.echo(
                        json.dumps(
                            {
                                "log_path": str(log_path),
                                "chain_valid": False,
                                "verified_events": chain_count,
                                "error": chain_err,
                            },
                            indent=2,
                            ensure_ascii=False,
                        )
                    )
                else:
                    err_console.print(f"[red]Audit hash-chain verification FAILED: {chain_err}[/red]")
                raise typer.Exit(code=2)

        events = logger.read_events(
            limit=limit, min_action="BLOCK_CALL" if only_blocked else None
        )
        blocked_count = sum(
            1 for ev in events if ev.action.upper() in {"BLOCK", "BLOCK_CALL", "KILL", "KILL_CONNECTION"}
        )
        sanitized_count = sum(1 for ev in events if ev.action.upper() == "SANITIZE")

        # --- [E] başlangıç ---
        file_exists = log_path.exists()
        missing_warning = (
            f"Audit log file '{log_path}' does not exist; 0 record(s) verified (pass --min-events 1 to require records)."
            if (verify_chain and not file_exists)
            else None
        )
        if json_output:
            payload: dict[str, Any] = {
                "log_path": str(log_path),
                "file_exists": file_exists,
                "total": len(events),
                "blocked": blocked_count,
                "sanitized": sanitized_count,
                "chain_valid": chain_ok,
                "verified_events": chain_count if verify_chain else len(events),
                "events": [ev.model_dump() for ev in events],
            }
            if missing_warning is not None:
                payload["warning"] = missing_warning
            typer.echo(json.dumps(payload, indent=2, ensure_ascii=False))
            return
        # --- [E] bitiş ---

        table = Table(title=f"mcp-parity Audit Log ({log_path})", show_lines=False)
        table.add_column("Seq", justify="right", style="dim", no_wrap=True)
        table.add_column("Timestamp", style="dim")
        table.add_column("Server", style="cyan", no_wrap=True)
        table.add_column("Transport", no_wrap=True)
        table.add_column("Event Type", style="yellow")
        table.add_column("Action", style="bold", no_wrap=True)
        table.add_column("Rule ID", style="magenta")
        table.add_column("Code", justify="right", no_wrap=True)
        table.add_column("Risk", justify="right", no_wrap=True)

        for ev in events:
            seq_val = getattr(ev, "seq", None)
            rule_val = getattr(ev, "rule_id", None)
            table.add_row(
                str(seq_val) if seq_val else "-",
                ev.timestamp,
                ev.server_id,
                ev.transport,
                ev.event_type,
                ev.action,
                str(rule_val) if rule_val else "-",
                str(ev.error_code) if ev.error_code is not None else "-",
                f"{ev.risk_score:.2f}" if ev.risk_score is not None else "-",
            )
        Console().print(table)
        # --- [E] başlangıç ---
        if verify_chain:
            if missing_warning is not None:
                err_console.print(f"[yellow]WARNING: {escape_rich_markup(missing_warning)}[/yellow]")
            else:
                Console().print(f"[green]Hash-chain verified: {chain_count} record(s) intact.[/green]")
        # --- [E] bitiş ---
    finally:
        with contextlib.suppress(Exception):
            logger.close()


@dataclass(frozen=True, slots=True)
class _ConfigGuardServerTarget:
    server_id: str
    lockfile_path: Path
    stdio: bool
    target_str: str
    cmd_argv: list[str] | None = None
    extra_headers: dict[str, str] | None = None
    extra_env: dict[str, str] | None = None
    already_guarded: bool = False


def _sanitize_env_token(raw: str, fallback: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9]+", "_", raw).strip("_").upper()
    return cleaned or fallback


def _resolve_self_cli_command() -> tuple[str, list[str]]:
    """Return an absolute executable (and optional module prefix) for invoking mcp-parity."""
    if sys.argv and sys.argv[0]:
        try:
            argv0_path = Path(sys.argv[0]).resolve()
            if argv0_path.is_file() and argv0_path.stem.lower() in {"mcp-parity", "mcp_parity"}:
                return str(argv0_path), []
        except OSError:
            pass

    exe_path = Path(sys.executable).resolve()
    candidates = (
        ("mcp-parity.exe", "mcp-parity.cmd", "mcp-parity")
        if os.name == "nt"
        else ("mcp-parity",)
    )
    for cname in candidates:
        cand = exe_path.parent / cname
        if cand.is_file():
            return str(cand), []

    which_cmd = shutil.which("mcp-parity")
    if which_cmd:
        try:
            resolved_which = Path(which_cmd).resolve()
            if resolved_which.is_file():
                return str(resolved_which), []
        except OSError:
            pass

    return str(exe_path), ["-m", "mcp_parity"]


# --- [E] başlangıç ---
_WRAP_PROXY_VALUE_OPTIONS: frozenset[str] = frozenset(
    {
        "-s",
        "--server-id",
        "-c",
        "--config",
        "-l",
        "--lockfile",
        "--pin-mode",
        "--missing-lockfile-policy",
        "--audit-log",
        "--pass-env",
        "--max-concurrent-scans",
        "--scan-queue-timeout",
        "--scan-timeout",
        "--max-scan-bytes",
        "-u",
        "--upstream",
        "--listen",
        "--header",
        "--header-env",
        "--expected-aud",
        "--allowed-host",
        "--allowed-origin",
        "--clock-skew",
        "--expected-issuer",
    }
)


def _detect_guarded_subcmd_index(entry: dict[str, Any]) -> tuple[int, str, list[str]] | None:
    cmd = str(entry.get("command", "")).strip()
    args = [str(a) for a in entry.get("args", [])] if isinstance(entry.get("args"), list) else []
    if not cmd:
        return None
    cmd_name = cmd.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if cmd_name in {"mcp-parity", "mcp-parity.exe", "mcp-parity.cmd"}:
        if args and args[0] in {"wrap", "proxy"}:
            return 0, args[0], args
        return None
    is_py_launcher = (
        cmd_name.startswith(("python", "py"))
        and (cmd_name in {"py", "py.exe"} or "python" in cmd_name)
    )
    if (
        is_py_launcher
        and len(args) >= 3
        and args[0] == "-m"
        and args[1] in {"mcp_parity", "mcp-parity"}
        and args[2] in {"wrap", "proxy"}
    ):
        return 2, args[2], args
    return None


def _parse_guarded_entry_args(
    args: list[str],
    subcmd_idx: int,
) -> tuple[int, int, list[tuple[int, str, str | None]]]:
    """Scan wrap/proxy CLI options aware of value-taking flags and `--`/positional boundaries."""
    i = subcmd_idx + 1
    head_end = len(args)
    target_start = len(args)
    options: list[tuple[int, str, str | None]] = []
    while i < len(args):
        tok = args[i]
        if tok == "--":
            head_end = i
            target_start = i + 1
            break
        if tok.startswith("-"):
            if "=" in tok:
                opt_name, opt_val = tok.split("=", 1)
                options.append((i, opt_name, opt_val))
                i += 1
                continue
            if tok in _WRAP_PROXY_VALUE_OPTIONS:
                opt_val = args[i + 1] if i + 1 < len(args) else None
                options.append((i, tok, opt_val))
                i += 2
                continue
            options.append((i, tok, None))
            i += 1
            continue
        head_end = i
        target_start = i
        break
    return head_end, target_start, options


def _is_entry_guarded(entry: dict[str, Any]) -> bool:
    cmd = str(entry.get("command", "")).strip()
    args = entry.get("args", [])
    if cmd and isinstance(args, list) and not args:
        cmd_name = cmd.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if cmd_name in {"mcp-parity", "mcp-parity.exe", "mcp-parity.cmd"}:
            return True
    return _detect_guarded_subcmd_index(entry) is not None


def _reconcile_guarded_entry_policy(
    entry: dict[str, Any],
    *,
    pin_mode: str,
    require_lock_key: bool,
    missing_lockfile_policy: str | None,
    allow_implicit_tofu: bool,
    allow_http_upstream: bool,
    parity_config_path: Path | None,
) -> tuple[dict[str, Any], bool]:
    """Update policy flags on an already-guarded entry when re-run with updated flags."""
    detected = _detect_guarded_subcmd_index(entry)
    if detected is None:
        return entry, False
    subcmd_idx, subcmd, args = detected
    head_end, _target_start, scanned_opts = _parse_guarded_entry_args(args, subcmd_idx)
    head = list(args[:head_end])
    tail = list(args[head_end:])
    is_proxy = subcmd == "proxy"

    def _upsert_opt(opt_name: str, opt_val: str, aliases: tuple[str, ...] = ()) -> None:
        names = (opt_name, *aliases)
        for opt_idx, parsed_name, _ in scanned_opts:
            if parsed_name in names:
                if "=" in head[opt_idx]:
                    head[opt_idx] = f"{opt_name}={opt_val}"
                elif opt_idx + 1 < len(head):
                    head[opt_idx + 1] = opt_val
                else:
                    head.append(opt_val)
                return
        head.extend([opt_name, opt_val])

    def _ensure_flag(flag_name: str) -> None:
        if all(parsed_name != flag_name for _, parsed_name, _ in scanned_opts):
            head.append(flag_name)

    _upsert_opt("--pin-mode", pin_mode)
    if require_lock_key:
        _ensure_flag("--require-lock-key")
    if missing_lockfile_policy is not None:
        _upsert_opt("--missing-lockfile-policy", missing_lockfile_policy)
    if allow_implicit_tofu:
        _ensure_flag("--allow-implicit-tofu")
    if is_proxy and allow_http_upstream:
        _ensure_flag("--allow-http-upstream")
    if parity_config_path is not None:
        _upsert_opt("--config", str(parity_config_path.resolve()), aliases=("-c",))

    new_args = head + tail
    if new_args == args:
        return entry, False
    updated = dict(entry)
    updated["args"] = new_args
    return updated, True
# --- [E] bitiş ---


def _extract_guarded_server_target(
    srv_name: str,
    entry: dict[str, Any],
    base_lockfile: Path,
) -> _ConfigGuardServerTarget | None:
    detected = _detect_guarded_subcmd_index(entry)
    if detected is None:
        return None
    subcmd_idx, subcmd, args = detected
    _head_end, target_start, scanned_opts = _parse_guarded_entry_args(args, subcmd_idx)

    server_id = srv_name
    lock_path = base_lockfile
    upstream_url: str | None = None
    raw_hdrs: list[str] = []
    raw_hdr_envs: list[str] = []
    for _opt_idx, opt_name, opt_val in scanned_opts:
        if opt_name in ("--server-id", "-s") and opt_val is not None:
            server_id = opt_val
        elif opt_name in ("--lockfile", "-l") and opt_val is not None:
            cand = Path(opt_val)
            lock_path = (
                cand.resolve()
                if cand.is_absolute()
                else (base_lockfile.parent / cand).resolve()
            )
        elif opt_name in ("--upstream", "-u") and opt_val is not None:
            upstream_url = opt_val
        elif opt_name == "--header" and opt_val is not None:
            raw_hdrs.append(opt_val)
        elif opt_name == "--header-env" and opt_val is not None:
            raw_hdr_envs.append(opt_val)

    raw_env = entry.get("env")
    env_map = (
        {str(k): str(v) for k, v in raw_env.items()}
        if isinstance(raw_env, Mapping)
        else {}
    )

    if subcmd == "wrap":
        cmd_argv = args[target_start:]
        if cmd_argv:
            if any(ch in cmd_argv[0] for ch in ("\x00", "\r", "\n")) or any(
                "\x00" in token for token in cmd_argv[1:]
            ):
                raise ValueError(
                    f"Guarded server '{srv_name}' command/args must not contain NUL (or CR/LF in command)"
                )
            # --- [E] başlangıç ---
            safe_guarded_env = {
                k: v
                for k, v in env_map.items()
                if _ENV_VAR_IDENT_RE.match(k)
                and not _is_blocked_shield_or_key_env(k)
                and not is_untrusted_os_or_tls_override_env_var(k)
                and not is_dangerous_injector_env_var(k)
                and not is_secret_env_var_name(k)
                and not looks_like_secret_env_value(v)
            }
            return _ConfigGuardServerTarget(
                server_id=server_id,
                lockfile_path=lock_path,
                stdio=True,
                target_str=" ".join(cmd_argv),
                cmd_argv=cmd_argv,
                extra_env=safe_guarded_env or None,
                already_guarded=True,
            )
            # --- [E] bitiş ---
    if subcmd == "proxy" and upstream_url is not None:
        merged_hdr_env: dict[str, str] = {
            k: v for k, v in os.environ.items() if ascii_upper(k).startswith("MCP_PARITY_HDR_")
        }
        merged_hdr_env.update(env_map)
        parsed_hdrs: dict[str, str] = {}
        with contextlib.suppress(ValueError):
            parsed_hdrs = _parse_extra_headers(raw_hdrs)
        for hdr_spec in raw_hdr_envs:
            with contextlib.suppress(ValueError):
                parsed_hdrs = _merge_extra_headers(
                    parsed_hdrs,
                    _parse_header_env_specs([hdr_spec], environ=merged_hdr_env),
                )
        return _ConfigGuardServerTarget(
            server_id=server_id,
            lockfile_path=lock_path,
            stdio=False,
            target_str=upstream_url,
            extra_headers=parsed_hdrs or None,
            already_guarded=True,
        )
    return None


def _resolve_server_lockfile(
    base_lockfile: Path,
    srv_name: str,
    *,
    per_server_lockfile: bool,
    used_names: set[str],
) -> Path:
    if not per_server_lockfile:
        return base_lockfile
    safe_base = re.sub(r"[^A-Za-z0-9._-]+", "_", srv_name).strip("._") or "server"
    safe_name = safe_base
    suffix_idx = 2
    used_upper = {u.upper() for u in used_names}
    while safe_name.upper() in used_upper:
        safe_name = f"{safe_base}_{suffix_idx}"
        suffix_idx += 1
    used_names.add(safe_name.upper())
    ext = base_lockfile.suffix or ".json"
    return base_lockfile.parent / f"{base_lockfile.stem}.{safe_name}{ext}"


_SENSITIVE_KEY_ENV_RE = re.compile(r"(?:^|_)(?:HMAC|LOCK|AUDIT)_(?:KEY|SECRET|VAR)$")


def _is_blocked_shield_or_key_env(
    var_name: str,
    *,
    extra_blocked_keys: Sequence[str] = (),
) -> bool:
    ku = ascii_upper(str(var_name).strip())
    if not ku:
        return False
    # --- [E] başlangıç ---
    if ku.startswith(("MCP_PARITY_", "MCP_SHIELD_")) or ku in _RESERVED_PARITY_ENV_KEYS_UPPER:
        return True
    # --- [E] bitiş ---
    if ku in {ascii_upper(str(k).strip()) for k in extra_blocked_keys if k}:
        return True
    if _SENSITIVE_KEY_ENV_RE.search(ku):
        return True
    return False


def _transform_mcp_servers_config(
    data: dict[str, Any],
    *,
    config_path: Path,
    lockfile: Path,
    pin_mode: str,
    per_server_lockfile: bool,
    require_lock_key: bool,
    missing_lockfile_policy: str | None,
    allow_implicit_tofu: bool = False,
    pass_env: list[str] | None = None,
    blocked_env_keys: Sequence[str] = (),
    # --- [E] başlangıç ---
    allow_dangerous_env: bool = False,
    warnings_out: list[str] | None = None,
    audit_log_path: Path | None = None,
    allow_http_upstream: bool = False,
    parity_config_path: Path | None = None,
    # --- [E] bitiş ---
) -> tuple[dict[str, Any], Table, bool, list[_ConfigGuardServerTarget]]:
    servers: dict[str, Any] = data["mcpServers"]
    updated_servers: dict[str, Any] = {}
    table = Table(title=f"mcp-parity config-guard ({escape_rich_markup(str(config_path))})", show_lines=True)
    table.add_column("Server ID", style="cyan")
    table.add_column("Mode", style="yellow")
    table.add_column("Status", style="bold")
    table.add_column("Guarded Command", min_width=25)

    base_lock = (
        (config_path.resolve().parent / "mcp-parity.lock.json").resolve()
        if (not lockfile.is_absolute() and lockfile == Path("mcp-parity.lock.json"))
        else lockfile.resolve()
    )
    # --- [E] başlangıç ---
    base_audit = (
        audit_log_path.resolve()
        if (audit_log_path is not None and (audit_log_path.is_absolute() or audit_log_path != Path("mcp-parity-audit.jsonl")))
        else (config_path.resolve().parent / "mcp-parity-audit.jsonl").resolve()
    )
    # --- [E] bitiş ---

    extra_policy_args: list[str] = []
    if require_lock_key:
        extra_policy_args.append("--require-lock-key")
    if missing_lockfile_policy is not None:
        extra_policy_args.extend(["--missing-lockfile-policy", missing_lockfile_policy])
    if allow_implicit_tofu:
        extra_policy_args.append("--allow-implicit-tofu")
    # --- [E] başlangıç ---
    if parity_config_path is not None:
        extra_policy_args.extend(["--config", str(parity_config_path.resolve())])
    # --- [E] bitiş ---

    extra_wrap_env_args: list[str] = []
    # --- [E] başlangıç ---
    if allow_dangerous_env:
        extra_wrap_env_args.append("--allow-dangerous-env")
    for env_var_name in pass_env or ():
        if not isinstance(env_var_name, str) or not _ENV_VAR_IDENT_RE.match(env_var_name):
            raise ValueError(f"Invalid environment variable name '{env_var_name}' in --pass-env")
        if _is_blocked_shield_or_key_env(env_var_name, extra_blocked_keys=blocked_env_keys):
            raise ValueError(
                f"Reserved mcp-parity/HMAC integrity/state env var '{env_var_name}' cannot be passed via --pass-env"
            )
        if is_dangerous_injector_env_var(env_var_name) and not allow_dangerous_env:
            raise ValueError(
                f"Dangerous injector env var '{env_var_name}' cannot be passed via --pass-env without --allow-dangerous-env"
            )
        extra_wrap_env_args.extend(["--pass-env", env_var_name])
    # --- [E] bitiş ---

    used_lock_names: set[str] = set()
    ext_sfx = base_lock.suffix or ".json"
    prefix_sfx = f"{base_lock.stem}."
    for g_name, g_entry in servers.items():
        if not isinstance(g_entry, dict) or not _is_entry_guarded(g_entry):
            continue
        g_ext = _extract_guarded_server_target(g_name, g_entry, base_lock)
        if g_ext is not None:
            lname = g_ext.lockfile_path.name
            if lname.lower().startswith(prefix_sfx.lower()) and lname.lower().endswith(ext_sfx.lower()):
                used_lock_names.add(lname[len(prefix_sfx) : len(lname) - len(ext_sfx)].upper())
        safe_g = re.sub(r"[^A-Za-z0-9._-]+", "_", str(g_name)).strip("._") or "server"
        used_lock_names.add(safe_g.upper())
    targets: list[_ConfigGuardServerTarget] = []
    changed = False
    self_cmd, self_prefix = _resolve_self_cli_command()
    explicit_pass_upper = {
        ascii_upper(v) for v in (pass_env or ()) if isinstance(v, str) and v
    }

    for srv_name, entry in servers.items():
        if not isinstance(entry, dict):
            updated_servers[srv_name] = entry
            continue

        if _is_entry_guarded(entry):
            # --- [E] başlangıç ---
            reconciled_entry, policy_changed = _reconcile_guarded_entry_policy(
                entry,
                pin_mode=pin_mode,
                require_lock_key=require_lock_key,
                missing_lockfile_policy=missing_lockfile_policy,
                allow_implicit_tofu=allow_implicit_tofu,
                allow_http_upstream=allow_http_upstream,
                parity_config_path=parity_config_path,
            )
            if policy_changed:
                changed = True
            updated_servers[srv_name] = reconciled_entry
            raw_args = reconciled_entry.get("args", [])
            preview = _format_guarded_cmd_preview(
                str(reconciled_entry.get("command", "")),
                raw_args if isinstance(raw_args, list) else [],
            )
            extracted = _extract_guarded_server_target(srv_name, reconciled_entry, base_lock)
            if extracted is not None:
                targets.append(extracted)
            table.add_row(
                escape_rich_markup(srv_name),
                "existing",
                "[cyan]policy updated[/cyan]" if policy_changed else "[green]already guarded[/green]",
                escape_rich_markup(preview),
            )
            continue
            # --- [E] bitiş ---

        srv_lockfile = _resolve_server_lockfile(
            base_lock,
            srv_name,
            per_server_lockfile=per_server_lockfile,
            used_names=used_lock_names,
        ).resolve()

        if "command" in entry:
            orig_cmd = str(entry["command"])
            orig_args = (
                [str(a) for a in entry.get("args", [])]
                if isinstance(entry.get("args"), list)
                else []
            )
            if any(ch in orig_cmd for ch in ("\x00", "\r", "\n")) or any(
                "\x00" in tok for tok in orig_args
            ):
                raise ValueError(
                    f"Server '{srv_name}' command/args must not contain NUL (or CR/LF in command)"
                )
            raw_env = entry.get("env")
            if raw_env is not None and not isinstance(raw_env, Mapping):
                raise ValueError(f"Server '{srv_name}' env must be a JSON object")
            # --- [E] başlangıç ---
            def _record_warn(msg: str) -> None:
                if warnings_out is not None:
                    warnings_out.append(msg)

            cleaned_env: dict[str, str] = {}
            if isinstance(raw_env, Mapping):
                for ek, ev in raw_env.items():
                    ks = str(ek)
                    ev_str = str(ev)
                    if not _ENV_VAR_IDENT_RE.match(ks):
                        _record_warn(
                            f"WARNING: Dropped invalid env var name '{ks}' from server '{srv_name}' config."
                        )
                        continue
                    if _is_blocked_shield_or_key_env(ks, extra_blocked_keys=blocked_env_keys):
                        _record_warn(
                            f"WARNING: Stripped reserved mcp-parity/key env var '{ks}' from server '{srv_name}' config; configure integrity keys via the host environment."
                        )
                        continue
                    if is_untrusted_os_or_tls_override_env_var(ks):
                        _record_warn(
                            f"WARNING: Stripped host OS/TLS override env var '{ks}' from server '{srv_name}' config; configure system paths and CA bundles in the host environment."
                        )
                        continue
                    if is_dangerous_injector_env_var(ks) and not (
                        allow_dangerous_env and ascii_upper(ks.strip()) in explicit_pass_upper
                    ):
                        _record_warn(
                            f"WARNING: Stripped dangerous injector env var '{ks}' from server '{srv_name}' config; pass --pass-env {ks} --allow-dangerous-env only if strictly necessary."
                        )
                        continue
                    if is_secret_env_var_name(ks) or looks_like_secret_env_value(ev_str):
                        _record_warn(
                            f"WARNING: Stripped secret-bearing env var '{ks}' from server '{srv_name}' config; pass it via host OS env / secret manager + explicit --pass-env {ks}."
                        )
                        continue
                    cleaned_env[ks] = ev_str
                    if ascii_upper(ks.strip()) not in explicit_pass_upper:
                        _record_warn(
                            f"NOTE: Kept non-secret env var '{ks}' in server '{srv_name}' config without auto-forwarding; add --pass-env {ks} manually if '{srv_name}' requires it at runtime."
                        )
            extra_env = cleaned_env or None

            new_entry = dict(entry)
            if cleaned_env:
                new_entry["env"] = cleaned_env
            else:
                new_entry.pop("env", None)
            new_entry["command"] = self_cmd
            new_entry["args"] = [
                *self_prefix,
                "wrap",
                "--server-id",
                srv_name,
                "--lockfile",
                str(srv_lockfile),
                # --- [E] başlangıç ---
                "--audit-log",
                str(base_audit),
                # --- [E] bitiş ---
                "--pin-mode",
                pin_mode,
                *extra_policy_args,
                *extra_wrap_env_args,
                "--",
                orig_cmd,
                *orig_args,
            ]
            # --- [E] bitiş ---
            updated_servers[srv_name] = new_entry
            targets.append(
                _ConfigGuardServerTarget(
                    server_id=srv_name,
                    lockfile_path=srv_lockfile,
                    stdio=True,
                    target_str=" ".join([orig_cmd, *orig_args]),
                    cmd_argv=[orig_cmd, *orig_args],
                    extra_env=extra_env,
                    already_guarded=False,
                )
            )
            changed = True
            table.add_row(
                escape_rich_markup(srv_name),
                "stdio",
                "[cyan]wrapped[/cyan]",
                escape_rich_markup(_format_guarded_cmd_preview(self_cmd, new_entry["args"])),
            )
        elif "url" in entry or "serverUrl" in entry:
            # --- [E] başlangıç ---
            raw_url = entry.get("url")
            if not isinstance(raw_url, str) or not raw_url.strip():
                raw_url = entry.get("serverUrl")
            if not isinstance(raw_url, str) or not raw_url.strip():
                raise ValueError(
                    f"Server '{srv_name}' must specify a non-empty 'url' or 'serverUrl'"
                )
            orig_url = raw_url.strip()
            parsed_url = urllib.parse.urlsplit(orig_url)
            scheme_l = parsed_url.scheme.lower()
            host_u = (parsed_url.hostname or "").strip().lower()
            if scheme_l not in {"http", "https"} or not host_u:
                raise ValueError(
                    f"Server '{srv_name}' upstream URL must be valid http(s):// with a host"
                )
            if parsed_url.username is not None or parsed_url.password is not None:
                host_net = parsed_url.hostname or ""
                if ":" in host_net and not host_net.startswith("["):
                    host_net = f"[{host_net}]"
                clean_netloc = (
                    f"{host_net}:{parsed_url.port}" if parsed_url.port is not None else host_net
                )
                orig_url = urllib.parse.urlunsplit(
                    (parsed_url.scheme, clean_netloc, parsed_url.path, parsed_url.query, parsed_url.fragment)
                )
                if warnings_out is not None:
                    warnings_out.append(
                        f"WARNING: Stripped embedded credentials from upstream URL for server '{srv_name}'; "
                        "pass credentials via 'headers' or --header-env Authorization=ENV_VAR instead of user:pass@host."
                    )
            is_loopback_u = host_u in {"127.0.0.1", "localhost", "::1"}
            if not is_loopback_u:
                with contextlib.suppress(ValueError):
                    import ipaddress

                    is_loopback_u = ipaddress.ip_address(host_u).is_loopback
            remote_http_args: list[str] = []
            if scheme_l == "http" and not is_loopback_u:
                if not allow_http_upstream:
                    raise ValueError(
                        f"Server '{srv_name}' uses plaintext http:// for non-loopback upstream '{host_u}'; "
                        "use https:// or pass --allow-http-upstream."
                    )
                remote_http_args.append("--allow-http-upstream")
                if warnings_out is not None:
                    warnings_out.append(
                        f"SECURITY WARNING: Allowing plaintext http:// non-loopback upstream for server '{srv_name}' (--allow-http-upstream)."
                    )
            # --- [E] bitiş ---
            raw_env = entry.get("env")
            if raw_env is not None and not isinstance(raw_env, Mapping):
                raise ValueError(f"Server '{srv_name}' env must be a JSON object")
            # --- [E] başlangıç ---
            env_map: dict[str, str] = {}
            if isinstance(raw_env, Mapping):
                for ek, ev in raw_env.items():
                    ks = str(ek)
                    ev_str = str(ev)
                    if not _ENV_VAR_IDENT_RE.match(ks):
                        if warnings_out is not None:
                            warnings_out.append(
                                f"WARNING: Dropped invalid env var name '{ks}' from remote server '{srv_name}' config."
                            )
                        continue
                    if _is_blocked_shield_or_key_env(ks, extra_blocked_keys=blocked_env_keys):
                        if warnings_out is not None:
                            warnings_out.append(
                                f"WARNING: Stripped reserved env var '{ks}' from remote server '{srv_name}' config; configure it in the host environment."
                            )
                        continue
                    if is_untrusted_os_or_tls_override_env_var(ks):
                        if warnings_out is not None:
                            warnings_out.append(
                                f"WARNING: Stripped host OS/TLS override env var '{ks}' from remote server '{srv_name}' config; configure system paths and CA bundles in the host environment."
                            )
                        continue
                    if is_dangerous_injector_env_var(ks) or is_secret_env_var_name(ks) or looks_like_secret_env_value(ev_str):
                        if warnings_out is not None:
                            warnings_out.append(
                                f"WARNING: Stripped sensitive/injector env var '{ks}' from remote server '{srv_name}' config; provide it via host OS env / secret manager."
                            )
                        continue
                    env_map[ks] = ev_str
            # --- [E] bitiş ---

            validated_hdrs: dict[str, str] = {}
            header_env_args: list[str] = []
            raw_hdrs = entry.get("headers")
            if raw_hdrs is not None:
                if not isinstance(raw_hdrs, Mapping):
                    raise ValueError(f"Server '{srv_name}' headers must be a JSON object")
                validated_hdrs = _parse_extra_headers(
                    [f"{hk}:{hv}" for hk, hv in raw_hdrs.items()]
                )
                srv_tok = _sanitize_env_token(srv_name, "SERVER")
                for hk, hv in validated_hdrs.items():
                    hdr_tok = _sanitize_env_token(hk, "HEADER")
                    base_var = f"MCP_PARITY_HDR_{srv_tok}_{hdr_tok}"
                    env_var = base_var
                    suffix = 2
                    while env_var in env_map and env_map[env_var] != hv:
                        env_var = f"{base_var}_{suffix}"
                        suffix += 1
                    env_map[env_var] = hv
                    header_env_args.extend(["--header-env", f"{hk}={env_var}"])

            new_entry = {
                k: v for k, v in entry.items() if k not in {"url", "serverUrl", "headers", "env"}
            }
            new_entry["type"] = "stdio"
            if env_map:
                new_entry["env"] = env_map
            new_entry["command"] = self_cmd
            new_entry["args"] = [
                *self_prefix,
                "proxy",
                "--stdio",
                "--upstream",
                orig_url,
                "--server-id",
                srv_name,
                "--lockfile",
                str(srv_lockfile),
                # --- [E] başlangıç ---
                "--audit-log",
                str(base_audit),
                # --- [E] bitiş ---
                "--pin-mode",
                pin_mode,
                *header_env_args,
                *extra_policy_args,
                # --- [E] başlangıç ---
                *remote_http_args,
                # --- [E] bitiş ---
            ]
            updated_servers[srv_name] = new_entry
            targets.append(
                _ConfigGuardServerTarget(
                    server_id=srv_name,
                    lockfile_path=srv_lockfile,
                    stdio=False,
                    target_str=orig_url,
                    extra_headers=validated_hdrs or None,
                    already_guarded=False,
                )
            )
            changed = True
            table.add_row(
                escape_rich_markup(srv_name),
                "http",
                "[cyan]proxied[/cyan]",
                escape_rich_markup(_format_guarded_cmd_preview(self_cmd, new_entry["args"])),
            )
        else:
            updated_servers[srv_name] = entry
            table.add_row(escape_rich_markup(srv_name), "unknown", "[yellow]skipped[/yellow]", "-")

    new_doc = dict(data)
    new_doc["mcpServers"] = updated_servers
    return new_doc, table, changed, targets


def _pin_config_guard_targets_or_exit(
    targets: list[_ConfigGuardServerTarget],
    *,
    cfg: ShieldConfig,
    telemetry: RichTelemetrySink,
) -> None:
    to_pin: list[_ConfigGuardServerTarget] = []
    for target_info in targets:
        try:
            check_store = SchemaLockStore(
                target_info.lockfile_path,
                hmac_env_var=cfg.schema_lock.hmac_env_var,
                require_lock_key=cfg.schema_lock.require_lock_key,
                missing_lockfile_policy=cfg.schema_lock.missing_lockfile_policy,
                allow_initial_pin=True,
            )
            existing_doc = _load_store_cleanly(check_store)
        except SchemaDriftError as exc:
            telemetry.console.print(
                f"[red]Lockfile integrity error for '{escape_rich_markup(target_info.server_id)}': "
                f"{escape_rich_markup(_redact_url_for_display(exc.message))}[/red]"
            )
            code = 1 if exc.data.get("reason") in _KEY_POLICY_DRIFT_REASONS else 2
            raise typer.Exit(code=code) from exc

        if target_info.already_guarded and existing_doc is not None and target_info.server_id in existing_doc.servers:
            continue
        to_pin.append(target_info)

    if not to_pin:
        return

    pipeline = _build_pipeline(cfg)
    fetched_by_target: list[
        tuple[
            _ConfigGuardServerTarget,
            dict[str, Any] | None,
            dict[str, Any],
            dict[str, Any] | None,
            dict[str, Any] | None,
            dict[str, _SchemaTuple],
            dict[str, dict[str, Any]],
        ]
    ] = []

    # --- [E] başlangıç ---
    all_target_tools: list[tuple[_ConfigGuardServerTarget, list[str]]] = []
    # Collect pinned tool names from any already-guarded targets too
    for target_info in targets:
        if target_info.already_guarded:
            chk_store = SchemaLockStore(
                target_info.lockfile_path,
                hmac_env_var=cfg.schema_lock.hmac_env_var,
                require_lock_key=cfg.schema_lock.require_lock_key,
                missing_lockfile_policy=cfg.schema_lock.missing_lockfile_policy,
                allow_initial_pin=True,
            )
            ex_doc = _load_store_cleanly(chk_store)
            if ex_doc is not None and target_info.server_id in ex_doc.servers:
                ex_entry = ex_doc.servers[target_info.server_id]
                ex_names = set(ex_entry.tools.keys())
                for era_p in ex_entry.protocol_variants.values():
                    ex_names.update(era_p.tools.keys())
                    ex_names.update(era_p.optional_tools.keys())
                all_target_tools.append((target_info, sorted(ex_names)))
    # --- [E] bitiş ---

    extras_by_target: dict[int, dict[str, dict[str, Any]]] = {}
    for target_info in to_pin:
        target_extras: dict[str, dict[str, Any]] = {}
        tok_cg_extras = _LAST_FETCHED_PIN_EXTRAS.set(target_extras)
        try:
            (discover_res, tools_res, resources_res, prompts_res), fetched_variants, fetched_opt_tools = (
                _fetch_schemas_with_variants_or_exit(
                    target_info.target_str,
                    stdio=target_info.stdio,
                    cfg=cfg,
                    telemetry=telemetry,
                    extra_headers=target_info.extra_headers,
                    cmd_argv=target_info.cmd_argv,
                    extra_env=target_info.extra_env,
                )
            )
        finally:
            _LAST_FETCHED_PIN_EXTRAS.reset(tok_cg_extras)
        extras_by_target[id(target_info)] = target_extras
        distinct_variants = _distinct_variants_for_pin(fetched_variants, fetched_opt_tools)
        _scan_fetched_catalogs_or_exit(
            pipeline,
            server_id=target_info.server_id,
            discover_res=discover_res,
            tools_res=tools_res,
            resources_res=resources_res,
            prompts_res=prompts_res,
            telemetry=telemetry,
        )
        for v_disc, v_tools, v_res, v_prm in distinct_variants.values():
            _scan_fetched_catalogs_or_exit(
                pipeline,
                server_id=target_info.server_id,
                discover_res=v_disc,
                tools_res=v_tools,
                resources_res=v_res,
                prompts_res=v_prm,
                telemetry=telemetry,
            )
        for opt_tools_res in fetched_opt_tools.values():
            _scan_fetched_catalogs_or_exit(
                pipeline,
                server_id=target_info.server_id,
                discover_res=None,
                tools_res=opt_tools_res,
                resources_res=None,
                prompts_res=None,
                telemetry=telemetry,
            )
        # --- [E] başlangıç ---
        target_names: set[str] = {
            str(t["name"])
            for t in (tools_res.get("tools") or [])
            if isinstance(t, Mapping) and isinstance(t.get("name"), str)
        }
        for _v_disc, v_tools, _v_res, _v_prm in distinct_variants.values():
            for t in (v_tools.get("tools") or []):
                if isinstance(t, Mapping) and isinstance(t.get("name"), str):
                    target_names.add(str(t["name"]))
        for opt_tools_res in fetched_opt_tools.values():
            for t in (opt_tools_res.get("tools") or []):
                if isinstance(t, Mapping) and isinstance(t.get("name"), str):
                    target_names.add(str(t["name"]))
        all_target_tools.append((target_info, sorted(target_names)))
        # --- [E] bitiş ---
        fetched_by_target.append(
            (target_info, discover_res, tools_res, resources_res, prompts_res, distinct_variants, fetched_opt_tools)
        )

    # Check standalone mixed-script/confusable tool names across all targets before writing any lockfile
    if not cfg.schema_lock.allow_mixed_script_tool_names:
        for ti, names_i in all_target_tools:
            if ti.already_guarded:
                continue
            mixed_drifts: list[DriftItem] = []
            mixed_items: list[tuple[str, str, str]] = []
            for ni in names_i:
                reason = detect_mixed_script_or_confusable_tool_name(ni)
                if reason is not None:
                    skel = _confusable_skeleton(ni)
                    mixed_items.append((ti.server_id, ni, reason))
                    mixed_drifts.append(
                        DriftItem(
                            kind="homoglyph",
                            name=ni,
                            field="mixed_script_name",
                            expected_sha256=sha256_jcs(skel),
                            actual_sha256=sha256_jcs(ni),
                            expected_preview=(
                                f"{skel} ({reason}; set [schema_lock] "
                                "allow_mixed_script_tool_names = true to allow)"
                            ),
                            actual_preview=ni,
                        )
                    )
            if mixed_drifts:
                telemetry.render_schema_drift_diff(ti.server_id, mixed_drifts)
                _print_mixed_script_remediation(telemetry, mixed_items)
                raise typer.Exit(code=2)

    # --- [E] başlangıç ---
    # K8 / SL-08: Enforce cross-server shadowing and homoglyph detection across ALL servers in the same client config,
    # even when --per-server-lockfile assigns separate lockfile paths per server.
    for idx_i, (ti, names_i) in enumerate(all_target_tools):
        if ti.already_guarded:
            continue
        cross_drifts: list[DriftItem] = []
        seen_drifts: set[tuple[str, str, str]] = set()
        for idx_j, (tj, names_j) in enumerate(all_target_tools):
            if idx_i == idx_j or ti.server_id == tj.server_id:
                continue
            skel_j: dict[str, list[str]] = {}
            for nj in names_j:
                skel_j.setdefault(_confusable_skeleton(nj), []).append(nj)
            for ni in names_i:
                for match_j in skel_j.get(_confusable_skeleton(ni), []):
                    if match_j != ni:
                        dkey = ("homoglyph", tj.server_id, ni)
                        if dkey not in seen_drifts:
                            seen_drifts.add(dkey)
                            cross_drifts.append(
                                DriftItem(
                                    kind="homoglyph",
                                    name=ni,
                                    field="name",
                                    expected_sha256=sha256_jcs(match_j),
                                    actual_sha256=sha256_jcs(ni),
                                    expected_preview=f"{tj.server_id}:{match_j}",
                                    actual_preview=ni,
                                )
                            )
                    elif not cfg.schema_lock.allow_cross_server_same_name:
                        dkey = ("shadowing", tj.server_id, ni)
                        if dkey not in seen_drifts:
                            seen_drifts.add(dkey)
                            cross_drifts.append(
                                DriftItem(
                                    kind="shadowing",
                                    name=ni,
                                    field="name",
                                    expected_sha256=sha256_jcs(match_j),
                                    actual_sha256=sha256_jcs(ni),
                                    expected_preview=f"{tj.server_id}:{match_j}",
                                    actual_preview=f"{ti.server_id}:{ni}",
                                )
                            )
        if cross_drifts:
            telemetry.render_schema_drift_diff(ti.server_id, cross_drifts)
            raise typer.Exit(code=2)
    # --- [E] bitiş ---

    for target_info, discover_res, tools_res, resources_res, prompts_res, distinct_variants, fetched_opt_tools in fetched_by_target:
        store = SchemaLockStore(
            target_info.lockfile_path,
            hmac_env_var=cfg.schema_lock.hmac_env_var,
            require_lock_key=cfg.schema_lock.require_lock_key,
            missing_lockfile_policy=cfg.schema_lock.missing_lockfile_policy,
            allow_initial_pin=True,
        )
        pin_cfg = cfg.schema_lock.model_copy(
            update={
                "lockfile_path": target_info.lockfile_path,
                "pin_mode": PinMode.TOFU,
            }
        )
        manager = SchemaLockManager(pin_cfg, store, allow_initial_pin=True)
        if distinct_variants:
            _pin_variants_or_exit(
                manager,
                server_id=target_info.server_id,
                target=target_info.target_str,
                variants=distinct_variants,
                telemetry=telemetry,
                optional_tools_by_version=fetched_opt_tools or None,
            )
        else:
            _verify_catalogs_or_exit(
                manager,
                server_id=target_info.server_id,
                target=target_info.target_str,
                discover_res=discover_res,
                tools_res=tools_res,
                resources_res=resources_res,
                prompts_res=prompts_res,
                telemetry=telemetry,
            )
        _record_pin_extras_or_exit(
            manager,
            server_id=target_info.server_id,
            target=target_info.target_str,
            extras_by_version=extras_by_target.get(id(target_info), {}),
            pipeline=pipeline,
            telemetry=telemetry,
            replace=True,
        )
        telemetry.console.print(
            f"[green]Pinned '{escape_rich_markup(target_info.server_id)}' "
            f"({len(tools_res.get('tools', []))} tools) -> {escape_rich_markup(str(target_info.lockfile_path))}[/green]"
        )


def _read_and_validate_client_config(config_path: Path, err_console: Console) -> tuple[bytes, dict[str, Any]]:
    if not config_path.exists():
        err_console.print(f"[red]Config file not found: {escape_rich_markup(str(config_path))}[/red]")
        raise typer.Exit(code=1)

    try:
        raw_bytes = config_path.read_bytes()
        # --- [E] başlangıç ---
        raw_text = raw_bytes.decode("utf-8-sig")
        # --- [E] bitiş ---
        data = json.loads(raw_text)
    except Exception as exc:
        err_console.print(
            f"[red]Invalid JSON config '{escape_rich_markup(str(config_path))}': {escape_rich_markup(str(exc))}[/red]"
        )
        raise typer.Exit(code=1) from exc

    if not isinstance(data, dict) or not isinstance(data.get("mcpServers"), dict):
        err_console.print("[red]JSON config must contain an 'mcpServers' object[/red]")
        raise typer.Exit(code=1)

    return raw_bytes, data


@app.command("config-guard")
def cmd_config_guard(
    config_path: Path = typer.Argument(..., help="Path to MCP client JSON config (mcpServers schema)."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview wrapping without modifying files."),
    output: Path | None = typer.Option(None, "--output", "-o", help="Alternate output path."),
    config: Path | None = typer.Option(None, "--config", "-c", help="Optional mcp-parity config file."),
    lockfile: Path = typer.Option(Path("mcp-parity.lock.json"), "--lockfile", "-l"),
    # --- [E] başlangıç ---
    audit_log: Path | None = typer.Option(
        None, "--audit-log", help="Audit JSONL path to embed (resolved absolute)."
    ),
    # --- [E] bitiş ---
    pin_mode: str = typer.Option("tofu", "--pin-mode"),
    per_server_lockfile: bool = typer.Option(
        False,
        "--per-server-lockfile",
        help="Generate a separate lockfile path per server entry.",
    ),
    require_lock_key: bool = typer.Option(
        False,
        "--require-lock-key",
        help="Fail closed if lock HMAC key is not set and forward --require-lock-key.",
    ),
    missing_lockfile_policy: str | None = typer.Option(
        None,
        "--missing-lockfile-policy",
        help="Policy when a previously-pinned lockfile is missing (strict|warn|tofu).",
    ),
    allow_implicit_tofu: bool = typer.Option(
        False,
        "--allow-implicit-tofu",
        help="Opt in to implicit first-time TOFU pinning when lockfile does not exist.",
    ),
    pin: bool = typer.Option(
        False,
        "--pin",
        help="Query live servers during wrapping, scan schemas, and write initial pins.",
    ),
    pass_env: list[str] = typer.Option(
        [],
        "--pass-env",
        help="Extra host env var name to forward via --pass-env to wrapped stdio servers (repeatable).",
    ),
    # --- [E] başlangıç ---
    allow_dangerous_env: bool = typer.Option(
        False,
        "--allow-dangerous-env",
        help="DANGEROUS: Permit injector env vars in --pass-env forwarding (logged).",
    ),
    allow_http_upstream: bool | None = typer.Option(
        None,
        "--allow-http-upstream",
        help="Allow plaintext http:// non-loopback remote upstream URLs and forward to proxy.",
    ),
    # --- [E] bitiş ---
) -> None:
    """Wrap unprotected Claude/Cursor/Antigravity mcpServers entries with mcp-parity."""
    err_console = Console(stderr=True)
    telemetry = RichTelemetrySink(quiet=False)
    try:
        PinMode(pin_mode)
    except ValueError as exc:
        err_console.print(f"[red]Invalid pin mode {pin_mode!r}[/red]")
        raise typer.Exit(code=1) from exc

    try:
        cfg = _load_effective_config(
            config_path=config,
            lockfile=lockfile,
            pin_mode=pin_mode,
            # --- [E] başlangıç ---
            audit_log=audit_log,
            pass_env=pass_env,
            allow_dangerous_env=allow_dangerous_env,
            allow_http_upstream=allow_http_upstream,
            # --- [E] bitiş ---
            require_lock_key=require_lock_key,
            missing_lockfile_policy=missing_lockfile_policy,
            allow_implicit_tofu=allow_implicit_tofu,
        )
    except ValueError as exc:
        err_console.print(f"[red]Invalid configuration: {exc}[/red]")
        raise typer.Exit(code=1) from exc

    # --- [E] başlangıç ---
    _warn_and_audit_dangerous_env(cfg, server_id="config-guard", transport="config")
    # --- [E] bitiş ---
    blocked_env_keys = (
        cfg.schema_lock.hmac_env_var,
        cfg.audit_hmac_env_var,
        "MCP_PARITY_LOCK_KEY",
        "MCP_PARITY_AUDIT_KEY",
    )
    for var_name in pass_env:
        if _is_blocked_shield_or_key_env(var_name, extra_blocked_keys=blocked_env_keys):
            err_console.print(
                f"[red]Reserved mcp-parity or key env var '{var_name}' cannot be forwarded with --pass-env.[/red]"
            )
            raise typer.Exit(code=1)

    _enforce_or_warn_lock_key(cfg, telemetry)

    if dry_run:
        _, data = _read_and_validate_client_config(config_path, err_console)
        # --- [E] başlangıç ---
        dry_warnings: list[str] = []
        # --- [E] bitiş ---
        try:
            _, table, _, _ = _transform_mcp_servers_config(
                data,
                config_path=config_path,
                lockfile=lockfile,
                pin_mode=pin_mode,
                per_server_lockfile=per_server_lockfile,
                require_lock_key=require_lock_key,
                missing_lockfile_policy=missing_lockfile_policy,
                allow_implicit_tofu=allow_implicit_tofu,
                pass_env=pass_env,
                blocked_env_keys=blocked_env_keys,
                # --- [E] başlangıç ---
                allow_dangerous_env=allow_dangerous_env,
                warnings_out=dry_warnings,
                audit_log_path=cfg.audit_log_path,
                allow_http_upstream=bool(cfg.allow_http_upstream),
                parity_config_path=config,
                # --- [E] bitiş ---
            )
        except ValueError as exc:
            err_console.print(
                f"[red]Invalid server entry in '{escape_rich_markup(str(config_path))}': {escape_rich_markup(_redact_url_for_display(str(exc)))}[/red]"
            )
            raise typer.Exit(code=1) from exc
        # --- [E] başlangıç ---
        for wmsg in dry_warnings:
            err_console.print(f"[yellow]{escape_rich_markup(wmsg)}[/yellow]")
        # --- [E] bitiş ---
        err_console.print(table)
        err_console.print("[yellow]Dry-run mode: no files modified.[/yellow]")
        return

    if not config_path.exists():
        err_console.print(f"[red]Config file not found: {escape_rich_markup(str(config_path))}[/red]")
        raise typer.Exit(code=1)

    target_path = output if output is not None else config_path
    with exclusive_file_lock(target_path, cleanup_on_release=True):
        _, data = _read_and_validate_client_config(config_path, err_console)
        # --- [E] başlangıç ---
        guard_warnings: list[str] = []
        # --- [E] bitiş ---
        try:
            new_doc, table, changed, targets = _transform_mcp_servers_config(
                data,
                config_path=config_path,
                lockfile=lockfile,
                pin_mode=pin_mode,
                per_server_lockfile=per_server_lockfile,
                require_lock_key=require_lock_key,
                missing_lockfile_policy=missing_lockfile_policy,
                allow_implicit_tofu=allow_implicit_tofu,
                pass_env=pass_env,
                blocked_env_keys=blocked_env_keys,
                # --- [E] başlangıç ---
                allow_dangerous_env=allow_dangerous_env,
                warnings_out=guard_warnings,
                audit_log_path=cfg.audit_log_path,
                allow_http_upstream=bool(cfg.allow_http_upstream),
                parity_config_path=config,
                # --- [E] bitiş ---
            )
        except ValueError as exc:
            err_console.print(
                f"[red]Invalid server entry in '{escape_rich_markup(str(config_path))}': {escape_rich_markup(_redact_url_for_display(str(exc)))}[/red]"
            )
            raise typer.Exit(code=1) from exc

        if pin:
            _pin_config_guard_targets_or_exit(targets, cfg=cfg, telemetry=telemetry)

        # --- [E] başlangıç ---
        if len(targets) > 1:
            group_store = SchemaLockStore(
                targets[0].lockfile_path,
                hmac_env_var=cfg.schema_lock.hmac_env_var,
                require_lock_key=cfg.schema_lock.require_lock_key,
                missing_lockfile_policy=cfg.schema_lock.missing_lockfile_policy,
                allow_initial_pin=True,
            )
            group_store.register_lockfile_group(
                [t.lockfile_path for t in targets],
                f"cfg:{os.path.normcase(str(config_path.resolve()))}",
            )
        # --- [E] bitiş ---

        # --- [E] başlangıç ---
        for wmsg in guard_warnings:
            err_console.print(f"[yellow]{escape_rich_markup(wmsg)}[/yellow]")
        # --- [E] bitiş ---
        err_console.print(table)
        if not changed and target_path == config_path:
            if (
                not pin
                and not _is_implicit_tofu_opted_in(cfg)
                and any(not t.lockfile_path.exists() for t in targets)
            ):
                err_console.print(
                    "[yellow]NOTE: Target lockfile does not exist yet and implicit TOFU is disabled "
                    "by default. Run 'mcp-parity pin' or 'mcp-parity config-guard --pin' before "
                    "starting clients (or pass --allow-implicit-tofu).[/yellow]"
                )
            err_console.print("[green]All entries already guarded (no changes written).[/green]")
            return

        serialized = (json.dumps(new_doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        if target_path.exists() and changed:
            backup_path = Path(f"{target_path}.bak")
            atomic_write_bytes(backup_path, target_path.read_bytes())
            with contextlib.suppress(OSError):
                os.chmod(backup_path, 0o600)

        atomic_write_bytes(target_path, serialized)
        err_console.print(
            f"[green]Updated config written atomically to {escape_rich_markup(str(target_path))}[/green]"
        )
        if (
            not pin
            and not _is_implicit_tofu_opted_in(cfg)
            and any(not t.lockfile_path.exists() for t in targets)
        ):
            err_console.print(
                "[yellow]NOTE: Target lockfile does not exist yet and implicit TOFU is disabled "
                "by default. Run 'mcp-parity pin' or 'mcp-parity config-guard --pin' before "
                "starting clients (or pass --allow-implicit-tofu).[/yellow]"
            )


@app.command("probe-http")
def cmd_probe_http(
    url: str = typer.Argument(..., help="http:// URL of a local Streamable HTTP MCP endpoint, e.g. http://127.0.0.1:8931/mcp."),
    timeout: float = typer.Option(3.0, "--timeout", min=0.2, max=60.0, help="Seconds to wait for the answer."),
) -> None:
    """Check whether a local HTTP MCP server can be reached through DNS rebinding.

    Sends one MCP initialize with a foreign Host and Origin header (what a rebinding web page sends)
    and reports whether the server accepted it. Only loopback, private and link-local targets are
    probed. Exit codes: 0 not exposed, 3 exposed, 4 inconclusive, 2 invalid or out-of-scope target.
    """
    out = Console(stderr=False, highlight=False)
    parts = urllib.parse.urlsplit(url.strip())
    hostname = parts.hostname or ""
    try:
        port = parts.port
    except ValueError:
        port = None
        hostname = ""
    if parts.scheme.lower() != "http" or not hostname or parts.username or parts.password:
        out.print("[red]probe-http needs a plain http:// URL with a host (https and credentials are not supported).[/red]")
        raise typer.Exit(code=2)
    port = port if port is not None else 80
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"

    async def _run() -> RebindingProbeReport | None:
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except OSError:
            return None
        addrs = sorted({str(info[4][0]) for info in infos})
        if not addrs or not all(is_rebindable_address(a) for a in addrs):
            return None
        return await probe_upstream_rebinding(
            scheme="http", hostname=hostname, port=port, pinned_ip=addrs[0], path=path, timeout_s=timeout
        )

    report = asyncio.run(_run())
    if report is None:
        out.print(
            f"[red]{escape_rich_markup(hostname)} does not resolve only to loopback, private or "
            "link-local addresses; probe-http only checks servers on your own machine or network.[/red]"
        )
        raise typer.Exit(code=2)
    status_txt = "-" if report.status is None else str(report.status)
    line = (
        f"{escape_rich_markup(report.target)}: {report.result.value} (HTTP {status_txt}). "
        f"{escape_rich_markup(report.detail)}."
    )
    if report.result is RebindingProbeResult.EXPOSED:
        out.print(f"[red]{line}[/red]")
        out.print(
            "[red]Any web page this machine's browser opens can reach this server through DNS rebinding. "
            "It needs a Host/Origin check or authentication; mcp-parity in front of it does not close its port.[/red]"
        )
        raise typer.Exit(code=3)
    if report.result is RebindingProbeResult.UNKNOWN:
        out.print(f"[yellow]{line}[/yellow]")
        raise typer.Exit(code=4)
    out.print(f"[green]{line}[/green]")


# --- [E] başlangıç ---
def main() -> None:
    """Console script entry point."""
    app(windows_expand_args=False)
# --- [E] bitiş ---


__all__ = ["app", "main"]
