"""Tamper-evident keyed HMAC-SHA256 hash-chained JSONL audit logger with DLP redaction.

Threat model note:
- When an explicit operator key (`MCP_PARITY_AUDIT_KEY` or `MCP_PARITY_LOCK_KEY`) is unset,
  chain and anchor MACs derive from `~/.mcp-parity/integrity.key`. That local key file,
  sidecar anchors, and local JSONL audit logs are readable and writable by any process
  running under the **same OS user** and do NOT protect against same-OS-user attackers
  who can read `integrity.key` and re-sign local state.
- Production deployments requiring tamper resistance or non-repudiation against same-OS-user
  compromise MUST configure a strong (>=32-byte) operator key held outside the compromised
  context (`--require-lock-key`) and ship audit events externally in real time (SIEM/syslog).
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
import warnings
import weakref
from collections import deque
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, UTC
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from mcp_parity.errors import SchemaDriftError
from mcp_parity.schema_lock._filelock import (
    _get_path_rlock,
    _held_locks,
    atomic_write_bytes,
    derive_domain_key,
    exclusive_file_lock,
    get_or_create_local_anchor_key,
    get_state_dir,
    has_integrity_subsystem_init,
    normalize_anchor_path,
    record_integrity_subsystem_init,
)

if os.name == "nt":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _CREATE_FILE_W = _KERNEL32.CreateFileW
    _CREATE_FILE_W.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _CREATE_FILE_W.restype = wintypes.HANDLE
    _WIN_INVALID_HANDLE = wintypes.HANDLE(-1).value
    _WIN_GENERIC_RW = 0x80000000 | 0x40000000
    _WIN_SHARE_ALL = 0x00000001 | 0x00000002 | 0x00000004
    _WIN_OPEN_EXISTING = 3
    _WIN_OPEN_ALWAYS = 4
    _WIN_FILE_ATTR_NORMAL = 0x80
else:  # pragma: no cover
    import fcntl

_DEFAULT_EXCLUSIVE_FILE_LOCK = exclusive_file_lock

_GENESIS_HASH = "0" * 64
_AUDIT_CHAIN_DOMAIN = b"mcp-parity-audit-chain-v1"
_OP_AUDIT_CHAIN_DOMAIN = b"mcp-parity-operator-audit-chain-v1"
_HEAD_MAC_DOMAIN = b"mcp-parity-head-mac-v1"
_AUDIT_ANCHOR_DOMAIN = b"mcp-parity-audit-anchor-v1"
_AUDIT_REGISTRY_SENTINEL_MSG = b"audit-registry-initialized-v1"
_ROTATE_INTENT_DOMAIN = b"mcp-parity-audit-rotate-intent-v1"

_FSYNC_ACTIONS = frozenset({"BLOCK", "BLOCK_CALL", "KILL", "KILL_CONNECTION"})
_ANCHOR_SYNC_ACTIONS = frozenset({"BLOCK", "BLOCK_CALL", "KILL", "KILL_CONNECTION"})
_ANCHOR_SYNC_INTERVAL = 250
_BACKGROUND_FLUSH_INTERVAL_SEC = 0.05
_MAX_ASYNC_BATCH_SIZE = 256

_SECRET_PREFILTER = re.compile(
    r"-----BEGIN |Bearer\s|eyJ|[Aa][Kk][Ii][Aa]|gh[pousr]_|github_pat_|xox[baprs]-|AIza|sk-"
    r"|(?i:p[-_. \t]{0,3}+r[-_. \t]{0,3}+t[-_. \t]{0,3}+y[-_. \t]{0,4}+c[-_. \t]{0,3}+a[-_. \t]{0,3}+n)"
)

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN (?:(?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PRIVATE )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----[\s\S]{0,4096}?-----END (?:(?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PRIVATE )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    (
        re.compile(
            r"-----BEGIN (?:(?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PRIVATE )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    (
        re.compile(r"\bBearer\s+eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9._-]+(?:\.[A-Za-z0-9_-]*)?"),
        "Bearer [REDACTED:BEARER_TOKEN]",
    ),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"), "Bearer [REDACTED:BEARER_TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9._-]{8,}\.[A-Za-z0-9_-]{8,}"), "[REDACTED:JWT]"),
    (re.compile(r"(?i)\bAKIA[0-9A-Z]{16}\b"), "[REDACTED:AWS_ACCESS_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[REDACTED:GITHUB_PAT]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED:GITHUB_PAT]"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "[REDACTED:SLACK_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{32,40}\b"), "[REDACTED:GOOGLE_API_KEY]"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{10,}\b"), "[REDACTED:API_KEY]"),
    (re.compile(r"\bsk-proj-[A-Za-z0-9_-]{10,}\b"), "[REDACTED:API_KEY]"),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "[REDACTED:API_KEY]"),
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9])p[-_. \t]{0,3}+r[-_. \t]{0,3}+t[-_. \t]{0,3}+y[-_. \t]{0,4}+"
            r"c[-_. \t]{0,3}+a[-_. \t]{0,3}+n[-_. \t]{0,3}+a[-_. \t]{0,3}+r[-_. \t]{0,3}+y[-_. \t]{0,4}+"
            r"(?:[0-9a-fA-F][-_. \t]{0,3}+){15,}[0-9a-fA-F](?![0-9a-fA-F])"
        ),
        "[REDACTED:CANARY_TOKEN]",
    ),
)

_SENSITIVE_DETAIL_KEYS = frozenset(
    {
        "authorization",
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "private_key",
        "access_token",
        "refresh_token",
        "client_secret",
        "canary_token",
        "bearer_token",
    }
)

_ACTION_SEVERITY: dict[str, int] = {
    "ALLOW": 0,
    "INFO": 0,
    "PINNED": 0,
    "VERIFIED": 0,
    "SANITIZE": 1,
    "BLOCK": 2,
    "BLOCK_CALL": 2,
    "KILL": 3,
    "KILL_CONNECTION": 3,
}


def _safe_compare_digest(a: Any, b: Any) -> bool:
    """Constant-time comparison that never raises TypeError on non-ASCII strings or non-str/bytes."""
    if isinstance(a, str):
        a_bytes = a.encode("utf-8", errors="surrogatepass")
    elif isinstance(a, bytes):
        a_bytes = a
    else:
        return False

    if isinstance(b, str):
        b_bytes = b.encode("utf-8", errors="surrogatepass")
    elif isinstance(b, bytes):
        b_bytes = b
    else:
        return False

    return hmac.compare_digest(a_bytes, b_bytes)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


_MAX_DETAIL_STRING_CHARS = 4096


def _utf8_safe_bounded(text: str) -> str:
    """Make a detail string UTF-8 encodable (escape lone surrogates) and bound its length.

    Detail strings can carry attacker-controlled values such as tool names. A lone surrogate
    used to raise UnicodeEncodeError while hashing/writing the entry, which degraded the
    logger for every session and dropped the triggering event; a huge value grew the log
    without limit.
    """
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        text = text.encode("utf-8", errors="backslashreplace").decode("utf-8")
    if len(text) > _MAX_DETAIL_STRING_CHARS:
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
        text = (
            f"{text[:_MAX_DETAIL_STRING_CHARS]}...[truncated {len(text)} chars sha256={digest}]"
        )
    return text


def _redact_string(text: str) -> str:
    text = _utf8_safe_bounded(text)
    if not _SECRET_PREFILTER.search(text):
        return text
    out = text
    for pattern, replacement in _SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def _redact_value(value: Any, *, key_hint: str | None = None) -> Any:
    if key_hint is not None and key_hint.lower() in _SENSITIVE_DETAIL_KEYS:
        if isinstance(value, str):
            return "[REDACTED:SECRET]"
        if isinstance(value, (dict, list, tuple)) and value:
            return "[REDACTED:SECRET]"
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, str):
        return _redact_string(value)
    if isinstance(value, dict):
        return {
            _utf8_safe_bounded(str(k)): _redact_value(v, key_hint=str(k)) for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    if isinstance(value, tuple):
        return [_redact_value(item) for item in value]
    return value


def _resolve_rule_id(event_dict: Mapping[str, Any]) -> str:
    """Resolve a deterministic non-empty rule_id for an audit event."""
    explicit = event_dict.get("rule_id")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()

    details = event_dict.get("details")
    if isinstance(details, Mapping):
        detail_rule = details.get("rule_id")
        if isinstance(detail_rule, str) and detail_rule.strip():
            return detail_rule.strip()

        detail_rules = details.get("rules")
        if isinstance(detail_rules, str) and detail_rules.strip():
            return detail_rules.strip()
        if isinstance(detail_rules, (list, tuple)):
            for item in detail_rules:
                if isinstance(item, str) and item.strip():
                    return item.strip()
                if isinstance(item, Mapping):
                    nested_rule = item.get("rule_id")
                    if isinstance(nested_rule, str) and nested_rule.strip():
                        return nested_rule.strip()

        reason = details.get("reason")
        if reason is not None and not isinstance(reason, (dict, list, tuple, bool)):
            reason_norm = re.sub(r"\s+", "_", str(reason).strip().upper())
            if reason_norm:
                return reason_norm

    ev_type = str(event_dict.get("event_type") or "AUDIT").strip() or "AUDIT"
    action = str(event_dict.get("action") or "EVENT").strip() or "EVENT"
    return f"{ev_type}:{action}"


def _compute_entry_hash(
    event_dict: Mapping[str, Any], *, hmac_key: bytes | str | None = None
) -> str:
    """Compute canonical SHA-256 (unkeyed) or HMAC-SHA256 (keyed) digest for an audit entry."""
    payload = dict(event_dict)
    payload.pop("entry_hash", None)
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    canonical_bytes = canonical.encode("utf-8")
    if hmac_key is None:
        return hashlib.sha256(canonical_bytes).hexdigest()
    key_bytes = (
        hmac_key.encode("utf-8", errors="surrogatepass")
        if isinstance(hmac_key, str)
        else bytes(hmac_key)
    )
    return hmac.new(key_bytes, canonical_bytes, hashlib.sha256).hexdigest()


def _compute_head_mac(seq: int, head_hash: str, resolved_path: str, key: bytes) -> str:
    """Compute domain-separated HMAC-SHA256 over the canonical .head sidecar anchor fields."""
    head_subkey = derive_domain_key(key, _HEAD_MAC_DOMAIN)
    canonical = json.dumps(
        {"head_hash": head_hash, "path": resolved_path, "seq": seq},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hmac.new(head_subkey, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _fsync_strict(fd: int) -> None:
    """Sync fd to disk, ignoring only non-syncable descriptor errors (EINVAL/EBADF)."""
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno in (errno.EINVAL, errno.EBADF):
            return
        raise


_WIN_RESERVED_DEVICE_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def _validate_windows_audit_path(path_value: Path | str) -> None:
    """Reject NTFS ADS, trailing dots/spaces, device namespaces, and Windows reserved device names."""
    raw = os.fspath(path_value)
    if not raw or "\x00" in raw:
        raise ValueError(f"Invalid Windows audit path: {raw!r}")
    norm_slashes = raw.replace("/", "\\")
    if norm_slashes.startswith(("\\\\.\\", "\\\\?\\")):
        raise ValueError(
            f"Windows device namespace path is not allowed for audit logs: {raw!r}"
        )

    rest = norm_slashes
    if len(norm_slashes) >= 2 and norm_slashes[0].isalpha() and norm_slashes[1] == ":":
        rest = norm_slashes[2:]
    elif norm_slashes.startswith("\\\\"):
        rest = "\\".join(p for p in norm_slashes[2:].split("\\") if p)

    if ":" in rest:
        raise ValueError(
            f"NTFS Alternate Data Stream ':' is not allowed in audit path: {raw!r}"
        )

    for seg in rest.split("\\"):
        if not seg or seg in (".", ".."):
            continue
        if seg.endswith((" ", ".")):
            raise ValueError(
                f"Windows audit path segment cannot end with space or dot: {seg!r}"
            )
        base = seg.split(".", 1)[0].rstrip(" ").upper()
        if (
            base in _WIN_RESERVED_DEVICE_NAMES
            or seg.rstrip(" ").upper() in _WIN_RESERVED_DEVICE_NAMES
        ):
            raise ValueError(
                f"Windows reserved device name is not allowed in audit path: {seg!r}"
            )


def _canonicalize_audit_path(path_value: Path | str) -> Path:
    """Validate and canonicalize an audit log path (resolving Windows 8.3 short names/parent dirs)."""
    if os.name == "nt":
        _validate_windows_audit_path(path_value)
        canonical = Path(os.path.realpath(os.fspath(path_value)))
        _validate_windows_audit_path(canonical)
        _validate_windows_audit_path(f"{canonical}.head")
        return canonical
    return Path(path_value)


def _reject_symlinked_audit_paths(path_value: Path | str) -> None:
    """Refuse an audit log (or its sidecars) that is a symbolic link.

    The default audit path is relative to the working directory, which MCP clients set to
    the open project. A repository could ship ``mcp-parity-audit.jsonl`` as a symlink to a
    file such as ``~/.bash_login``; appends would then land in that file, with some field
    values chosen by the model. Point the audit path at a regular file instead.
    """
    base = os.fspath(path_value)
    for candidate in (base, f"{base}.head", f"{base}.lock"):
        if os.path.islink(candidate):
            raise SchemaDriftError(
                f"Refusing audit log path that is a symbolic link: {candidate}",
                data={"path": candidate, "reason": "audit_path_symlink"},
            )


def _open_shared_fd(path_str: str, *, create: bool = True) -> int:
    """Open a read/write file descriptor sharing read, write, and delete access on Windows."""
    if os.name == "nt":
        disposition = _WIN_OPEN_ALWAYS if create else _WIN_OPEN_EXISTING
        handle = _CREATE_FILE_W(
            path_str,
            _WIN_GENERIC_RW,
            _WIN_SHARE_ALL,
            None,
            disposition,
            _WIN_FILE_ATTR_NORMAL,
            None,
        )
        if handle == _WIN_INVALID_HANDLE:
            raise ctypes.WinError(ctypes.get_last_error())
        return msvcrt.open_osfhandle(handle, os.O_RDWR | getattr(os, "O_BINARY", 0))
    flags = (os.O_RDWR | os.O_CREAT) if create else os.O_RDWR  # pragma: no cover
    return os.open(path_str, flags, 0o600)  # pragma: no cover


class _AuditResourceHolder:
    """Owns open file descriptors and pending flush timer without creating ref cycles to AuditLogger."""

    def __init__(self) -> None:
        self.lock_fd: int | None = None
        self.lock_path_str: str | None = None
        self.log_fd: int | None = None
        self.head_fd: int | None = None
        self.wal_fd: int | None = None
        self.wal_path_str: str | None = None
        self.wal_lock_fd: int | None = None
        self.wal_lock_path_str: str | None = None
        self.flush_timer: threading.Timer | None = None
        self.timer_lock = threading.Lock()

    def cancel_timer(self) -> None:
        with self.timer_lock:
            if self.flush_timer is not None:
                self.flush_timer.cancel()
                self.flush_timer = None

    def close_wal_fds(self) -> None:
        for attr in ("wal_fd", "wal_lock_fd"):
            fd = getattr(self, attr)
            if fd is not None:
                setattr(self, attr, None)
                with contextlib.suppress(OSError):
                    os.close(fd)
        self.wal_path_str = None
        self.wal_lock_path_str = None

    def close_data_fds(self) -> None:
        for attr in ("head_fd", "log_fd", "wal_fd"):
            fd = getattr(self, attr)
            if fd is not None:
                setattr(self, attr, None)
                with contextlib.suppress(OSError):
                    os.close(fd)
        self.wal_path_str = None

    def close_fds(self) -> None:
        self.close_data_fds()
        for attr, path_attr in (
            ("lock_fd", "lock_path_str"),
            ("wal_lock_fd", "wal_lock_path_str"),
        ):
            fd = getattr(self, attr)
            if fd is not None:
                setattr(self, attr, None)
                setattr(self, path_attr, None)
                with contextlib.suppress(OSError):
                    os.close(fd)

    def cleanup(self) -> None:
        self.cancel_timer()
        self.close_fds()


class _AsyncBatchState:
    """Per-event-loop single-writer batch queue for async log_event calls."""

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.queue: deque[tuple[AuditEvent, asyncio.Future[AuditWriteResult]]] = deque()
        self.drain_task: asyncio.Task[None] | None = None


@dataclass(frozen=True, slots=True)
class AuditWriteResult:
    """Non-raising result returned by AuditLogger.log_event_sync and AuditLogger.log_event."""

    ok: bool
    persisted: bool
    degraded: bool
    seq: int | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class AuditRotateResult:
    """Summary returned by AuditLogger.rotate() after archiving and starting a new chain."""

    archived_log: Path | None
    archived_head: Path | None
    archived_sha256: str | None
    archived_bytes: int
    previous_chain_valid: bool
    previous_error: str | None
    genesis_seq: int
    genesis_hash: str


class AuditEvent(BaseModel):
    """Structured security audit record written to JSONL."""

    model_config = ConfigDict(extra="forbid")

    seq: int = Field(default=0, ge=0)
    timestamp: str = Field(default_factory=_utc_now_iso)
    server_id: str
    transport: str
    event_type: str  # "SCHEMA_DRIFT" | "SANITIZER_VERDICT" | "HEADER_MISMATCH" | "AUTH_BLOCK"
    action: str
    rule_id: str | None = Field(default=None)
    error_code: int | None = None
    risk_score: float | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = Field(default=_GENESIS_HASH)
    entry_hash: str = Field(default="")


class AuditLogger:
    """Thread-safe and process-safe JSONL audit logger with DLP redaction and keyed HMAC chaining.

    Security boundary: without an external operator HMAC key, local `integrity.key` and audit
    files are accessible to any process running as the same OS user and do not prevent
    same-OS-user re-signing; use `--require-lock-key` (>=32 bytes) and external SIEM/syslog
    shipping for same-user non-repudiation.
    """

    def __init__(
        self,
        log_path: Path,
        *,
        enable_hash_chain: bool = True,
        hmac_key: str | bytes | None = None,
        hmac_env_var: str = "MCP_PARITY_AUDIT_KEY",
        fallback_hmac_env_var: str = "MCP_PARITY_LOCK_KEY",
        require_key: bool = False,
        warn_if_unkeyed: bool = True,
        durable_fsync: bool = False,
        verify_on_init: bool = True,
    ) -> None:
        _reject_symlinked_audit_paths(log_path)
        self.log_path = _canonicalize_audit_path(log_path)
        self._head_path = Path(f"{self.log_path}.head")
        self._log_path_str = str(self.log_path)
        self._head_path_str = str(self._head_path)
        if self.log_path.is_absolute():
            resolved = self.log_path.resolve()
            lock_file = resolved.parent / f"{resolved.name}.lock"
            self._fixed_anchor_path: str | None = os.path.normcase(str(resolved))
            self._fixed_lock_path_str: str | None = str(lock_file)
            self._fixed_lock_key: str | None = os.path.normcase(str(lock_file))
        else:
            self._fixed_anchor_path = None
            self._fixed_lock_path_str = None
            self._fixed_lock_key = None

        self.enable_hash_chain = enable_hash_chain
        self._hmac_env_var = hmac_env_var
        self._fallback_hmac_env_var = fallback_hmac_env_var
        self._require_key = require_key
        self._warn_if_unkeyed = warn_if_unkeyed
        self._durable_fsync = durable_fsync
        self._async_lock = asyncio.Lock()
        self._thread_lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._async_state_lock = threading.Lock()
        self._async_state: _AsyncBatchState | None = None

        self._res = _AuditResourceHolder()
        self._finalizer = weakref.finalize(self, _AuditResourceHolder.cleanup, self._res)
        self._last_seen_path_open: Any = None
        self._pending_fsync: bool = False
        self._pending_anchor_sync: bool = False
        self._last_anchored_seq: int = 0
        self._rotation_epoch: int = 0
        self._last_write_mono: float = 0.0
        self._pending_flush_since_mono: float = 0.0

        # Health / fail-safe degradation state (R2)
        self._audit_degraded: bool = False
        self._last_audit_error: str | None = None

        # Cached keys & state-dir tracking (R6)
        self._cached_state_env: str | None = None
        self._cached_state_dir: Path | None = None
        self._derived_key: bytes | None = None
        self._cached_ext_anchor_key: bytes | None = None

        # In-memory chain & sidecar caches guarded by _thread_lock (R6)
        self._parent_ensured: bool = False
        self._had_audit_log: bool = self.log_path.exists()
        self._chain_initialized: bool = False
        self._cached_seq: int = 0
        self._cached_hash: str = _GENESIS_HASH
        self._cached_log_size: int = 0
        self._cached_file_mtime_ns: int | None = None
        self._cached_tail_offset: int = 0
        self._cached_tail_bytes: bytes | None = None
        self._cached_head_bytes: bytes | None = None
        self._cached_corrupt: bool = False
        self._cached_anchors_state: tuple[Path, bytes, dict[str, Any]] | None = None
        self._cached_anchors_stat: tuple[Path, int, int] | None = None
        self._cached_wal_stat: tuple[Path, int, int] | None = None
        self._sentinel_verified_dir: Path | None = None
        self._sentinel_reset_allowed = False

        self._configured_key: bytes | None = self._resolve_configured_key(hmac_key)

        if self._configured_key is None:
            if self._require_key:
                raise SchemaDriftError(
                    f"Required audit HMAC key ({self._hmac_env_var} or {self._fallback_hmac_env_var}) is not set",
                    data={
                        "reason": "missing_audit_key",
                        "env_var": self._hmac_env_var,
                        "fallback_env_var": self._fallback_hmac_env_var,
                    },
                )
            if self._warn_if_unkeyed:
                anchor_key_path = self._refresh_state_dir_cache() / "integrity.key"
                warnings.warn(
                    f"SECURITY WARNING: Neither {self._hmac_env_var} nor {self._fallback_hmac_env_var} "
                    f"is set; audit chain uses local user anchor key ({anchor_key_path}), "
                    "which is readable and writable by any process running under the same OS user "
                    "and does NOT protect against same-OS-user attackers. Configure a >=32-byte "
                    "operator key and external SIEM/syslog shipping for same-user non-repudiation.",
                    UserWarning,
                    stacklevel=2,
                )

        if (
            self.enable_hash_chain
            and exclusive_file_lock is _DEFAULT_EXCLUSIVE_FILE_LOCK
        ):
            try:
                if self._configured_key is None:
                    self._get_effective_key()
                state_dir = self._refresh_state_dir_cache()
                if verify_on_init:
                    self._get_external_anchor_key(state_dir=state_dir)
                sentinel_p = state_dir / ".audit_registry.init"
                anchors_p = state_dir / "audit_anchors.json"
                if sentinel_p.exists():
                    with contextlib.suppress(OSError):
                        sentinel_p.read_bytes()
                if anchors_p.exists():
                    ak = self._get_external_anchor_key()
                    raw_a = anchors_p.read_bytes()
                    try:
                        parsed_a = self._read_external_anchors_locked(
                            anchors_p, ak, raw_bytes=raw_a
                        )
                        self._cached_anchors_state = (anchors_p, raw_a, parsed_a)
                    except Exception:
                        if verify_on_init:
                            raise
                if verify_on_init:
                    resolved_norm = os.path.normcase(self._get_resolved_anchor_path())
                    has_anchor_record = self._cached_anchors_state is not None and any(
                        os.path.normcase(k) == resolved_norm
                        for k in self._cached_anchors_state[2]
                    )
                    has_rotate_intent = self._rotate_intent_path(
                        state_dir, resolved_norm
                    ).exists()
                    wal_p = state_dir / "audit_anchors.wal"
                    has_wal = False
                    if wal_p.exists():
                        try:
                            has_wal = wal_p.stat().st_size > 0
                        except OSError:
                            has_wal = True
                    has_sentinel = sentinel_p.exists()
                    has_sub_init = has_integrity_subsystem_init("audit", state_dir=state_dir)
                    if (
                        self.log_path.exists()
                        or self._head_path.exists()
                        or has_anchor_record
                        or has_rotate_intent
                        or has_wal
                        or has_sentinel
                        or has_sub_init
                    ):
                        ok_start, _, err_start = self.verify_chain()
                        if not ok_start:
                            self._mark_degraded(
                                err_start or "Startup audit chain integrity verification failed"
                            )
            except Exception as exc:
                if verify_on_init:
                    self._mark_degraded(f"Startup audit integrity verification failed: {exc}")

    @property
    def audit_degraded(self) -> bool:
        """Return True when audit chain integrity or persistence has entered a degraded state."""
        return self._audit_degraded

    @property
    def last_audit_error(self) -> str | None:
        """Return the most recent audit persistence or integrity error message, if any."""
        return self._last_audit_error

    def check_health(self) -> tuple[bool, str | None]:
        """Return (healthy, error_message) for operator/telemetry health inspection."""
        if self._audit_degraded:
            return (False, self._last_audit_error or "Audit logger is degraded")
        return (True, None)

    def raise_if_degraded(self) -> None:
        """Raise SchemaDriftError if the audit logger has recorded any persistence/tamper error."""
        if self._audit_degraded:
            raise SchemaDriftError(
                f"Audit logger is in degraded state: {self._last_audit_error}",
                data={
                    "path": str(self.log_path),
                    "reason": "audit_degraded",
                    "error": self._last_audit_error,
                },
            )

    def _mark_degraded(self, message: str) -> None:
        self._audit_degraded = True
        self._last_audit_error = message
        with contextlib.suppress(Exception):
            sys.stderr.write(f"[MCP-PARITY AUDIT ERROR] {message}\n")
            sys.stderr.flush()

    def _get_resolved_anchor_path(self) -> str:
        if self._fixed_anchor_path is not None:
            return self._fixed_anchor_path
        return normalize_anchor_path(self.log_path)

    @contextlib.contextmanager
    def _acquire_cached_file_lock(
        self,
        lock_path_str: str,
        lock_key: str,
        *,
        fd_attr: str,
        path_attr: str,
        timeout: float = 15.0,
    ) -> Iterator[None]:
        """Acquire cross-process byte-0 OS lock on lock_path_str reusing a cached shared fd."""
        held = _held_locks()
        depth = held.get(lock_key, 0)
        if depth > 0:
            held[lock_key] = depth + 1
            try:
                yield
            finally:
                if held.get(lock_key, 1) <= 1:
                    held.pop(lock_key, None)
                else:
                    held[lock_key] -= 1
            return

        effective_timeout = max(0.1, timeout)
        deadline = time.monotonic() + effective_timeout
        path_rlock = _get_path_rlock(lock_key)
        if not path_rlock.acquire(timeout=effective_timeout):
            raise TimeoutError(f"Timed out waiting for thread file lock on '{lock_path_str}'")

        try:
            fd = getattr(self._res, fd_attr)
            if fd is not None and getattr(self._res, path_attr) == lock_path_str:
                try:
                    if os.stat(lock_path_str).st_ino != os.fstat(fd).st_ino:
                        fd = None
                except OSError:
                    fd = None
            else:
                fd = None

            if fd is None:
                old_fd = getattr(self._res, fd_attr)
                if old_fd is not None:
                    with contextlib.suppress(OSError):
                        os.close(old_fd)
                    setattr(self._res, fd_attr, None)
                    setattr(self._res, path_attr, None)
                try:
                    fd = _open_shared_fd(lock_path_str)
                except FileNotFoundError:
                    Path(lock_path_str).parent.mkdir(parents=True, exist_ok=True)
                    fd = _open_shared_fd(lock_path_str)
                setattr(self._res, fd_attr, fd)
                setattr(self._res, path_attr, lock_path_str)

            locked = False
            try:
                attempt = 0
                if os.name == "nt":
                    while True:
                        try:
                            os.lseek(fd, 0, os.SEEK_SET)
                            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                            locked = True
                            break
                        except OSError:
                            if time.monotonic() >= deadline:
                                raise TimeoutError(
                                    f"Timed out waiting for exclusive file lock on '{lock_path_str}'"
                                ) from None
                            attempt += 1
                            if attempt <= 8:
                                time.sleep(0)
                            elif attempt <= 24:
                                time.sleep(0.0005)
                            else:
                                time.sleep(0.005)
                else:  # pragma: no cover
                    while True:
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            locked = True
                            break
                        except BlockingIOError:
                            if time.monotonic() >= deadline:
                                raise TimeoutError(
                                    f"Timed out waiting for exclusive file lock on '{lock_path_str}'"
                                ) from None
                            attempt += 1
                            if attempt <= 8:
                                time.sleep(0)
                            elif attempt <= 24:
                                time.sleep(0.0005)
                            else:
                                time.sleep(0.005)

                held[lock_key] = 1
                try:
                    yield
                finally:
                    held.pop(lock_key, None)
            finally:
                if locked:
                    with contextlib.suppress(OSError):
                        if os.name == "nt":
                            os.lseek(fd, 0, os.SEEK_SET)
                            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                        else:  # pragma: no cover
                            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            path_rlock.release()

    @contextlib.contextmanager
    def _acquire_log_lock(self, timeout: float = 15.0) -> Iterator[None]:
        """Acquire cross-process byte-0 OS lock on <resolved_log>.lock reusing cached shared fd."""
        if exclusive_file_lock is not _DEFAULT_EXCLUSIVE_FILE_LOCK:
            self._res.close_fds()
            with exclusive_file_lock(self.log_path, timeout=timeout):
                yield
            return

        if self._fixed_lock_path_str is not None and self._fixed_lock_key is not None:
            lock_path_str = self._fixed_lock_path_str
            lock_key = self._fixed_lock_key
        else:
            resolved = self.log_path.resolve()
            lock_path = resolved.parent / f"{resolved.name}.lock"
            lock_path_str = str(lock_path)
            lock_key = os.path.normcase(lock_path_str)

        with self._acquire_cached_file_lock(
            lock_path_str,
            lock_key,
            fd_attr="lock_fd",
            path_attr="lock_path_str",
            timeout=timeout,
        ):
            yield

    @contextlib.contextmanager
    def _acquire_wal_lock(self, wal_path: Path, timeout: float = 15.0) -> Iterator[None]:
        """Acquire cross-process byte-0 OS lock on audit_anchors.wal."""
        if exclusive_file_lock is not _DEFAULT_EXCLUSIVE_FILE_LOCK:
            with exclusive_file_lock(wal_path, timeout=timeout):
                yield
            return

        wal_raw_str = str(wal_path)
        cached_raw = getattr(self._res, "_wal_lock_raw", None)
        if cached_raw == wal_raw_str:
            lock_path_str = self._res._wal_lock_resolved  # type: ignore[attr-defined]
            lock_key = self._res._wal_lock_key  # type: ignore[attr-defined]
        else:
            resolved_wal = wal_path.resolve()
            lock_path_str = f"{resolved_wal}.lock"
            lock_key = os.path.normcase(lock_path_str)
            self._res._wal_lock_raw = wal_raw_str  # type: ignore[attr-defined]
            self._res._wal_lock_resolved = lock_path_str  # type: ignore[attr-defined]
            self._res._wal_lock_key = lock_key  # type: ignore[attr-defined]
        with self._acquire_cached_file_lock(
            lock_path_str,
            lock_key,
            fd_attr="wal_lock_fd",
            path_attr="wal_lock_path_str",
            timeout=timeout,
        ):
            yield

    def _validate_and_derive_operator_key(self, raw_bytes: bytes, source_name: str) -> bytes:
        key_len = len(raw_bytes)
        if key_len < 16:
            raise SchemaDriftError(
                f"Audit HMAC key from '{source_name}' is too short ({key_len} bytes; minimum 16 bytes, >=32 bytes recommended)",
                data={
                    "reason": "weak_audit_key",
                    "env_var": source_name,
                    "length": key_len,
                },
            )
        if key_len < 32:
            if self._require_key:
                raise SchemaDriftError(
                    f"Audit HMAC key from '{source_name}' is shorter than required 32 bytes ({key_len} bytes)",
                    data={
                        "reason": "weak_audit_key",
                        "env_var": source_name,
                        "length": key_len,
                    },
                )
            warnings.warn(
                f"SECURITY WARNING: Audit HMAC key from '{source_name}' is {key_len} bytes; "
                "at least 32 bytes is recommended.",
                UserWarning,
                stacklevel=3,
            )
        return derive_domain_key(raw_bytes, _OP_AUDIT_CHAIN_DOMAIN)

    def _resolve_configured_key(self, explicit_key: str | bytes | None) -> bytes | None:
        if isinstance(explicit_key, bytes):
            if explicit_key:
                return self._validate_and_derive_operator_key(bytes(explicit_key), "hmac_key")
        elif isinstance(explicit_key, str):
            stripped = explicit_key.strip()
            if stripped:
                return self._validate_and_derive_operator_key(
                    stripped.encode("utf-8"), "hmac_key"
                )

        if self._hmac_env_var:
            primary = os.environ.get(self._hmac_env_var, "").strip()
            if primary:
                return self._validate_and_derive_operator_key(
                    primary.encode("utf-8"), self._hmac_env_var
                )

        if self._fallback_hmac_env_var:
            fallback = os.environ.get(self._fallback_hmac_env_var, "").strip()
            if fallback:
                return self._validate_and_derive_operator_key(
                    fallback.encode("utf-8"), self._fallback_hmac_env_var
                )

        return None

    def _refresh_state_dir_cache(self) -> Path:
        cur_env = os.environ.get("MCP_PARITY_STATE_DIR", "").strip()
        if (
            self._cached_state_dir is not None
            and cur_env == self._cached_state_env
            and get_state_dir is _ORIG_GET_STATE_DIR
        ):
            return self._cached_state_dir

        resolved_state_dir = get_state_dir()
        if os.name == "nt":
            _validate_windows_audit_path(resolved_state_dir)
            for sidecar_name in ("audit_anchors.json", "audit_anchors.wal", ".audit_registry.init"):
                _validate_windows_audit_path(resolved_state_dir / sidecar_name)
        if self._cached_state_dir != resolved_state_dir:
            self._cached_state_dir = resolved_state_dir
            self._derived_key = None
            self._cached_ext_anchor_key = None
            self._cached_anchors_state = None
            self._cached_anchors_stat = None
            self._cached_wal_stat = None
            self._sentinel_verified_dir = None
            self._res.close_wal_fds()
        self._cached_state_env = cur_env
        return resolved_state_dir

    def _get_effective_key(self) -> bytes:
        if self._configured_key is not None:
            return self._configured_key
        state_dir = self._refresh_state_dir_cache()
        if self._derived_key is None:
            root_key = get_or_create_local_anchor_key(fail_closed=True, state_dir=state_dir)
            self._derived_key = derive_domain_key(root_key, _AUDIT_CHAIN_DOMAIN)
            if self._cached_ext_anchor_key is None:
                self._cached_ext_anchor_key = derive_domain_key(root_key, _AUDIT_ANCHOR_DOMAIN)
        return self._derived_key

    def _get_external_anchor_key(self, *, state_dir: Path | None = None) -> bytes:
        target_dir = state_dir if state_dir is not None else self._refresh_state_dir_cache()
        if state_dir is not None and self._cached_state_dir != target_dir:
            self._cached_state_dir = target_dir
            self._derived_key = None
            self._cached_ext_anchor_key = None
            self._cached_anchors_state = None
            self._cached_anchors_stat = None
            self._cached_wal_stat = None
            self._sentinel_verified_dir = None
            self._res.close_wal_fds()
        if self._cached_ext_anchor_key is None:
            root_key = get_or_create_local_anchor_key(fail_closed=True, state_dir=target_dir)
            self._cached_ext_anchor_key = derive_domain_key(root_key, _AUDIT_ANCHOR_DOMAIN)
            if self._configured_key is None and self._derived_key is None:
                self._derived_key = derive_domain_key(root_key, _AUDIT_CHAIN_DOMAIN)
        return self._cached_ext_anchor_key

    @staticmethod
    def _external_anchors_path() -> Path:
        return get_state_dir() / "audit_anchors.json"

    @staticmethod
    def _external_sentinel_path() -> Path:
        return get_state_dir() / ".audit_registry.init"

    @staticmethod
    def _external_anchor_key() -> bytes:
        return derive_domain_key(
            get_or_create_local_anchor_key(fail_closed=True),
            _AUDIT_ANCHOR_DOMAIN,
        )

    @staticmethod
    def _compute_sentinel_mac(anchor_key: bytes) -> str:
        return hmac.new(anchor_key, _AUDIT_REGISTRY_SENTINEL_MSG, hashlib.sha256).hexdigest()

    def _write_head_sidecar_locked(
        self,
        *,
        seq: int,
        head_hash: str,
        key_bytes: bytes,
        sync_disk: bool = False,
        update_external_anchor: bool = True,
        sync_anchor: bool = True,
    ) -> bytes:
        resolved_path = self._get_resolved_anchor_path()
        head_mac = _compute_head_mac(seq, head_hash, resolved_path, key_bytes)
        head_doc = {
            "seq": seq,
            "head_hash": head_hash,
            "path": resolved_path,
            "hmac_sha256": head_mac,
        }
        payload = (
            json.dumps(head_doc, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
        ).encode("utf-8")
        try:
            if not self._parent_ensured:
                self._head_path.parent.mkdir(parents=True, exist_ok=True)
                self._parent_ensured = True

            if exclusive_file_lock is _DEFAULT_EXCLUSIVE_FILE_LOCK:
                hfd = self._res.head_fd
                if hfd is not None:
                    try:
                        if os.stat(self._head_path_str).st_ino != os.fstat(hfd).st_ino:
                            hfd = None
                    except OSError:
                        hfd = None
                if hfd is None:
                    if self._res.head_fd is not None:
                        with contextlib.suppress(OSError):
                            os.close(self._res.head_fd)
                        self._res.head_fd = None
                    hfd = _open_shared_fd(self._head_path_str)
                    self._res.head_fd = hfd
                os.lseek(hfd, 0, os.SEEK_SET)
                view = memoryview(payload)
                while view:
                    written = os.write(hfd, view)
                    view = view[written:]
                os.ftruncate(hfd, len(payload))
                if sync_disk:
                    _fsync_strict(hfd)
            else:
                flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
                hfd = os.open(self._head_path_str, flags, 0o600)
                try:
                    view = memoryview(payload)
                    while view:
                        written = os.write(hfd, view)
                        view = view[written:]
                    if sync_disk:
                        _fsync_strict(hfd)
                finally:
                    os.close(hfd)
        except OSError as exc:
            if self._res.head_fd is not None:
                with contextlib.suppress(OSError):
                    os.close(self._res.head_fd)
                self._res.head_fd = None
            self._cached_head_bytes = None
            self._cached_corrupt = True
            self._mark_degraded(
                f"Audit persistence failed writing .head sidecar anchor '{self._head_path}': {exc}"
            )
            raise

        if update_external_anchor:
            self._upsert_external_anchor_locked(
                seq=seq, head_hash=head_hash, resolved_path=resolved_path, sync=sync_anchor
            )
        return payload

    def _ensure_registry_sentinel_locked(
        self, state_dir: Path, sentinel_path: Path, anchor_key: bytes, *, sync: bool = True
    ) -> None:
        if self._sentinel_verified_dir == state_dir and sentinel_path.exists():
            return
        record_integrity_subsystem_init("audit", fail_closed=True, state_dir=state_dir)
        expected_mac = self._compute_sentinel_mac(anchor_key)
        if sentinel_path.exists():
            try:
                parsed = json.loads(sentinel_path.read_text(encoding="utf-8"))
            except Exception as exc:
                parsed = None
                sentinel_err = f"Corrupt external audit registry sentinel: {exc}"
            else:
                sentinel_err = "External audit anchor registry sentinel MAC mismatch"
            if isinstance(parsed, dict) and _safe_compare_digest(
                parsed.get("mac_sha256"), expected_mac
            ):
                self._sentinel_verified_dir = state_dir
                return
            if not self._sentinel_reset_allowed:
                # Fail closed: only an operator rotation (which records the previous error in its
                # AUDIT_ROTATED genesis event) may replace an unreadable or mismatched sentinel.
                raise ValueError(sentinel_err)
        sentinel_payload = (
            json.dumps(
                {"version": "1.0", "mac_sha256": expected_mac},
                sort_keys=True,
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        ).encode("utf-8")
        atomic_write_bytes(sentinel_path, sentinel_payload, sync=sync)
        with contextlib.suppress(OSError):
            os.chmod(sentinel_path, 0o600)
        self._sentinel_verified_dir = state_dir

    @staticmethod
    def _read_bytes_retry(path: Path) -> bytes:
        for attempt in range(4):
            try:
                return path.read_bytes()
            except FileNotFoundError:
                raise
            except PermissionError:
                if attempt == 3:
                    raise
                time.sleep(0.002)
        return path.read_bytes()

    def _read_external_anchors_locked(
        self, anchors_path: Path, anchor_key: bytes, *, raw_bytes: bytes | None = None
    ) -> dict[str, Any]:
        if raw_bytes is None:
            if not anchors_path.exists():
                return {}
            raw_bytes = self._read_bytes_retry(anchors_path)
        raw = raw_bytes.decode("utf-8")
        parsed = json.loads(raw)
        if not isinstance(parsed, dict) or not isinstance(parsed.get("anchors"), dict):
            raise ValueError("Malformed audit anchor registry")
        anchors = parsed["anchors"]
        stored_mac = parsed.get("mac_sha256")
        canonical = json.dumps(
            {"anchors": anchors, "version": parsed.get("version", "1.0")},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        expected_mac = hmac.new(anchor_key, canonical, hashlib.sha256).hexdigest()
        if not isinstance(stored_mac, str) or not _safe_compare_digest(stored_mac, expected_mac):
            raise ValueError("Tampered audit anchor registry MAC")
        return dict(anchors)

    @staticmethod
    def _compute_wal_mac(seq: int, head_hash: str, resolved_path: str, anchor_key: bytes) -> str:
        canonical = json.dumps(
            {"head_hash": head_hash, "path": resolved_path, "seq": seq},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return hmac.new(anchor_key, canonical, hashlib.sha256).hexdigest()

    def _ensure_wal_fd(self, wal_path: Path) -> int:
        wal_path_str = str(wal_path)
        wfd = self._res.wal_fd
        if wfd is not None and self._res.wal_path_str == wal_path_str:
            try:
                if os.stat(wal_path_str).st_ino == os.fstat(wfd).st_ino:
                    return wfd
            except OSError:
                wfd = None
        if self._res.wal_fd is not None:
            with contextlib.suppress(OSError):
                os.close(self._res.wal_fd)
            self._res.wal_fd = None
            self._res.wal_path_str = None
        try:
            wfd = _open_shared_fd(wal_path_str)
        except FileNotFoundError:
            wal_path.parent.mkdir(parents=True, exist_ok=True)
            wfd = _open_shared_fd(wal_path_str)
        self._res.wal_fd = wfd
        self._res.wal_path_str = wal_path_str
        return wfd

    @staticmethod
    def _read_all_from_fd(fd: int) -> bytes:
        os.lseek(fd, 0, os.SEEK_SET)
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)

    @staticmethod
    def _write_all_to_fd(fd: int, data: bytes) -> None:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]

    def _append_anchor_wal_locked(
        self, *, seq: int, head_hash: str, resolved_path: str, sync: bool = False
    ) -> None:
        state_dir = self._refresh_state_dir_cache()
        wal_path = state_dir / "audit_anchors.wal"
        anchor_key = self._get_external_anchor_key(state_dir=state_dir)
        mac = self._compute_wal_mac(seq, head_hash, resolved_path, anchor_key)
        line_bytes = (
            json.dumps(
                {
                    "seq": seq,
                    "head_hash": head_hash,
                    "path": resolved_path,
                    "mac_sha256": mac,
                },
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
            + "\n"
        ).encode("utf-8")
        with self._acquire_wal_lock(wal_path):
            if exclusive_file_lock is _DEFAULT_EXCLUSIVE_FILE_LOCK:
                wfd = self._ensure_wal_fd(wal_path)
                os.lseek(wfd, 0, os.SEEK_END)
                self._write_all_to_fd(wfd, line_bytes)
                if self._durable_fsync or sync:
                    _fsync_strict(wfd)
                try:
                    st_w = os.fstat(wfd)
                    self._cached_wal_stat = (wal_path, st_w.st_size, st_w.st_mtime_ns)
                except OSError:
                    self._cached_wal_stat = None
            else:
                wal_path.parent.mkdir(parents=True, exist_ok=True)
                with wal_path.open("ab") as fh:
                    fh.write(line_bytes)
                    fh.flush()
                    if self._durable_fsync or sync:
                        _fsync_strict(fh.fileno())
                    try:
                        st_w = os.fstat(fh.fileno())
                        self._cached_wal_stat = (wal_path, st_w.st_size, st_w.st_mtime_ns)
                    except OSError:
                        self._cached_wal_stat = None

    def _read_anchor_wal_locked(
        self, wal_path: Path, anchor_key: bytes
    ) -> tuple[dict[str, dict[str, Any]], int]:
        if not wal_path.exists():
            return ({}, 0)
        if exclusive_file_lock is _DEFAULT_EXCLUSIVE_FILE_LOCK:
            wfd = self._ensure_wal_fd(wal_path)
            raw_bytes = self._read_all_from_fd(wfd)
        else:
            raw_bytes = self._read_bytes_retry(wal_path)
        wal_len = len(raw_bytes)
        if wal_len == 0:
            return ({}, 0)

        by_norm: dict[str, tuple[str, dict[str, Any]]] = {}
        for raw_line in raw_bytes.decode("utf-8").splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if not isinstance(obj, dict):
                raise ValueError("Malformed audit anchor WAL record")
            rec_path = obj.get("path")
            rec_seq = obj.get("seq")
            rec_hash = obj.get("head_hash")
            rec_mac = obj.get("mac_sha256")
            if (
                not isinstance(rec_path, str)
                or not rec_path
                or isinstance(rec_seq, bool)
                or not isinstance(rec_seq, int)
                or rec_seq < 1
                or not isinstance(rec_hash, str)
                or not rec_hash
                or not isinstance(rec_mac, str)
            ):
                raise ValueError("Invalid audit anchor WAL record fields")
            expected_mac = self._compute_wal_mac(rec_seq, rec_hash, rec_path, anchor_key)
            if not _safe_compare_digest(rec_mac, expected_mac):
                raise ValueError("Tampered audit anchor WAL record MAC")
            norm_k = os.path.normcase(rec_path)
            prev_pair = by_norm.get(norm_k)
            if prev_pair is not None:
                prev_rec = prev_pair[1]
                if prev_rec["seq"] == rec_seq and prev_rec["head_hash"] != rec_hash:
                    raise ValueError("Conflicting audit anchor WAL record for equal seq")
                if rec_seq <= prev_rec["seq"]:
                    continue
            by_norm[norm_k] = (rec_path, {"seq": rec_seq, "head_hash": rec_hash})

        return ({orig_path: rec for orig_path, rec in by_norm.values()}, wal_len)

    @staticmethod
    def _merge_wal_into_anchors(
        anchors: dict[str, Any],
        wal_records: Mapping[str, Mapping[str, Any]],
        *,
        exclude_norm_path: str | None = None,
    ) -> None:
        norm_index = {os.path.normcase(k): k for k in anchors}
        for w_path, w_rec in wal_records.items():
            norm_w = os.path.normcase(w_path)
            if exclude_norm_path is not None and norm_w == exclude_norm_path:
                continue
            w_seq = w_rec.get("seq")
            w_hash = w_rec.get("head_hash")
            if not isinstance(w_seq, int):
                continue
            existing_key = norm_index.get(norm_w)
            if existing_key is None:
                anchors[w_path] = {"seq": w_seq, "head_hash": w_hash}
                norm_index[norm_w] = w_path
                continue
            existing = anchors.get(existing_key)
            if isinstance(existing, dict) and isinstance(existing.get("seq"), int):
                if w_seq > existing["seq"]:
                    anchors[existing_key] = {"seq": w_seq, "head_hash": w_hash}
                elif w_seq == existing["seq"] and existing.get("head_hash") != w_hash:
                    raise ValueError("External audit anchor WAL head mismatch")
            else:
                anchors[existing_key] = {"seq": w_seq, "head_hash": w_hash}

    def _write_signed_anchors_locked(
        self,
        *,
        state_dir: Path,
        anchors_path: Path,
        sentinel_path: Path,
        anchor_key: bytes,
        anchors: dict[str, Any],
        sync: bool,
    ) -> None:
        canonical = json.dumps(
            {"anchors": anchors, "version": "1.0"},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        mac = hmac.new(anchor_key, canonical, hashlib.sha256).hexdigest()
        payload = (
            json.dumps(
                {"version": "1.0", "anchors": anchors, "mac_sha256": mac},
                sort_keys=True,
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        ).encode("utf-8")
        atomic_write_bytes(anchors_path, payload, sync=sync)
        with contextlib.suppress(OSError):
            os.chmod(anchors_path, 0o600)
        self._cached_anchors_state = (anchors_path, payload, dict(anchors))
        try:
            st_a = os.stat(anchors_path)
            self._cached_anchors_stat = (anchors_path, st_a.st_size, st_a.st_mtime_ns)
        except OSError:
            self._cached_anchors_stat = None
        self._ensure_registry_sentinel_locked(state_dir, sentinel_path, anchor_key, sync=sync)

    def _compact_wal_and_write_anchors_locked(
        self,
        *,
        state_dir: Path,
        anchors: dict[str, Any],
        anchor_key: bytes,
        anchors_path: Path,
        sentinel_path: Path,
        sync: bool,
        exclude_norm_path: str | None = None,
        corrupt_wal_backup_stamp: str | None = None,
    ) -> None:
        wal_path = state_dir / "audit_anchors.wal"
        wal_len = 0
        if wal_path.exists():
            with self._acquire_wal_lock(wal_path):
                try:
                    wal_records, wal_len = self._read_anchor_wal_locked(wal_path, anchor_key)
                except Exception:
                    if corrupt_wal_backup_stamp is None:
                        raise
                    corrupt_wal_bak = self._unique_rotated_backup_path(
                        wal_path, corrupt_wal_backup_stamp
                    )
                    with contextlib.suppress(OSError):
                        corrupt_wal_bak.write_bytes(self._read_bytes_retry(wal_path))
                    wal_records = {}
                    wal_len = -1
            if wal_records:
                self._merge_wal_into_anchors(
                    anchors, wal_records, exclude_norm_path=exclude_norm_path
                )

        self._write_signed_anchors_locked(
            state_dir=state_dir,
            anchors_path=anchors_path,
            sentinel_path=sentinel_path,
            anchor_key=anchor_key,
            anchors=anchors,
            sync=sync,
        )

        if wal_len != 0 and wal_path.exists():
            with self._acquire_wal_lock(wal_path):
                if exclusive_file_lock is _DEFAULT_EXCLUSIVE_FILE_LOCK:
                    wfd = self._ensure_wal_fd(wal_path)
                    if wal_len < 0:
                        os.lseek(wfd, 0, os.SEEK_SET)
                        os.ftruncate(wfd, 0)
                    elif exclude_norm_path is not None:
                        cur_raw = self._read_all_from_fd(wfd)
                        kept_lines: list[bytes] = []
                        for ln in cur_raw.splitlines(keepends=True):
                            stripped = ln.strip()
                            if not stripped:
                                continue
                            keep = True
                            with contextlib.suppress(Exception):
                                parsed_ln = json.loads(stripped.decode("utf-8"))
                                if (
                                    isinstance(parsed_ln, dict)
                                    and isinstance(parsed_ln.get("path"), str)
                                    and os.path.normcase(parsed_ln["path"]) == exclude_norm_path
                                ):
                                    keep = False
                            if keep:
                                kept_lines.append(ln)
                        kept_bytes = b"".join(kept_lines)
                        os.lseek(wfd, 0, os.SEEK_SET)
                        if kept_bytes:
                            self._write_all_to_fd(wfd, kept_bytes)
                        os.ftruncate(wfd, len(kept_bytes))
                    else:
                        cur_size = os.fstat(wfd).st_size
                        if cur_size <= wal_len:
                            os.lseek(wfd, 0, os.SEEK_SET)
                            os.ftruncate(wfd, 0)
                        else:
                            os.lseek(wfd, wal_len, os.SEEK_SET)
                            rem = cur_size - wal_len
                            tail_chunks: list[bytes] = []
                            while rem > 0:
                                chunk = os.read(wfd, min(65536, rem))
                                if not chunk:
                                    break
                                tail_chunks.append(chunk)
                                rem -= len(chunk)
                            tail_bytes = b"".join(tail_chunks)
                            os.lseek(wfd, 0, os.SEEK_SET)
                            if tail_bytes:
                                self._write_all_to_fd(wfd, tail_bytes)
                            os.ftruncate(wfd, len(tail_bytes))
                else:
                    if wal_len < 0:
                        wal_path.write_bytes(b"")
                    elif exclude_norm_path is not None:
                        cur_raw = self._read_bytes_retry(wal_path)
                        kept_lines = []
                        for ln in cur_raw.splitlines(keepends=True):
                            stripped = ln.strip()
                            if not stripped:
                                continue
                            keep = True
                            with contextlib.suppress(Exception):
                                parsed_ln = json.loads(stripped.decode("utf-8"))
                                if (
                                    isinstance(parsed_ln, dict)
                                    and isinstance(parsed_ln.get("path"), str)
                                    and os.path.normcase(parsed_ln["path"]) == exclude_norm_path
                                ):
                                    keep = False
                            if keep:
                                kept_lines.append(ln)
                        wal_path.write_bytes(b"".join(kept_lines))
                    else:
                        cur_raw = self._read_bytes_retry(wal_path)
                        wal_path.write_bytes(cur_raw[wal_len:] if len(cur_raw) > wal_len else b"")
            try:
                st_w = os.stat(wal_path)
                self._cached_wal_stat = (wal_path, st_w.st_size, st_w.st_mtime_ns)
            except OSError:
                self._cached_wal_stat = None

    def _upsert_external_anchor_locked(
        self, *, seq: int, head_hash: str, resolved_path: str, sync: bool = True
    ) -> None:
        state_dir = self._refresh_state_dir_cache()
        anchors_path = state_dir / "audit_anchors.json"
        sentinel_path = state_dir / ".audit_registry.init"
        wal_path = state_dir / "audit_anchors.wal"
        anchor_key = self._get_external_anchor_key(state_dir=state_dir)
        with exclusive_file_lock(anchors_path):
            anchors: dict[str, Any] | None = None
            if self._cached_anchors_state is not None:
                c_path, c_bytes, c_dict = self._cached_anchors_state
                if c_path == anchors_path:
                    with contextlib.suppress(OSError):
                        if anchors_path.read_bytes() == c_bytes:
                            anchors = dict(c_dict)
            if anchors is None:
                try:
                    anchors = self._read_external_anchors_locked(anchors_path, anchor_key)
                except Exception as exc:
                    self._cached_anchors_state = None
                    self._mark_degraded(f"External audit anchor integrity error: {exc}")
                    return

            wal_has_data = False
            if wal_path.exists():
                with contextlib.suppress(OSError):
                    wal_has_data = wal_path.stat().st_size > 0
            existing = anchors.get(resolved_path)
            if (
                not wal_has_data
                and isinstance(existing, dict)
                and isinstance(existing.get("seq"), int)
                and existing["seq"] > seq
            ):
                return

            if not (
                isinstance(existing, dict)
                and isinstance(existing.get("seq"), int)
                and existing["seq"] > seq
            ):
                anchors[resolved_path] = {"seq": seq, "head_hash": head_hash}

            try:
                self._compact_wal_and_write_anchors_locked(
                    state_dir=state_dir,
                    anchors=anchors,
                    anchor_key=anchor_key,
                    anchors_path=anchors_path,
                    sentinel_path=sentinel_path,
                    sync=sync,
                )
            except Exception as exc:
                self._cached_anchors_state = None
                self._mark_degraded(f"External audit anchor integrity error: {exc}")

    def _sync_external_anchor_monotonic(
        self,
        *,
        state_dir: Path,
        seq: int,
        head_hash: str,
        resolved_path: str,
        anchor_key: bytes,
        expected_epoch: int,
        snap_log_ino: int | None = None,
        sync: bool = True,
    ) -> None:
        if self._rotation_epoch != expected_epoch or self._audit_degraded:
            return
        anchors_path = state_dir / "audit_anchors.json"
        sentinel_path = state_dir / ".audit_registry.init"
        try:
            with exclusive_file_lock(anchors_path):
                if self._rotation_epoch != expected_epoch or self._audit_degraded:
                    return
                if not self.log_path.exists():
                    return
                if snap_log_ino is not None:
                    try:
                        if os.stat(self._log_path_str).st_ino != snap_log_ino:
                            return
                    except OSError:
                        return
                if not self._head_path.exists():
                    if not self._has_rotate_intent():
                        self._mark_degraded(
                            f"Background .head sidecar anchor verification failed: missing '{self._head_path}'"
                        )
                    return
                try:
                    head_obj = json.loads(self._head_path.read_text(encoding="utf-8"))
                except Exception as exc:
                    if (
                        self._rotation_epoch == expected_epoch
                        and self.log_path.exists()
                        and not self._has_rotate_intent()
                    ):
                        still_same_log = True
                        if snap_log_ino is not None:
                            try:
                                still_same_log = os.stat(self._log_path_str).st_ino == snap_log_ino
                            except OSError:
                                still_same_log = False
                        if still_same_log:
                            self._mark_degraded(
                                f"Background .head sidecar anchor verification failed for '{self._head_path}': {exc}"
                            )
                    return
                if isinstance(head_obj, dict):
                    cur_head_seq = head_obj.get("seq")
                    cur_head_hash = head_obj.get("head_hash")
                    if isinstance(cur_head_seq, int) and (
                        cur_head_seq < seq
                        or (cur_head_seq == seq and cur_head_hash != head_hash)
                    ):
                        return
                try:
                    anchors = self._read_external_anchors_locked(anchors_path, anchor_key)
                except Exception as exc:
                    self._cached_anchors_state = None
                    self._mark_degraded(f"External audit anchor integrity error: {exc}")
                    return

                wal_path = state_dir / "audit_anchors.wal"
                wal_has_data = False
                if wal_path.exists():
                    with contextlib.suppress(OSError):
                        wal_has_data = wal_path.stat().st_size > 0
                existing = anchors.get(resolved_path)
                if (
                    not wal_has_data
                    and isinstance(existing, dict)
                    and isinstance(existing.get("seq"), int)
                    and existing["seq"] > seq
                ):
                    return

                if not (
                    isinstance(existing, dict)
                    and isinstance(existing.get("seq"), int)
                    and existing["seq"] > seq
                ):
                    anchors[resolved_path] = {"seq": seq, "head_hash": head_hash}

                try:
                    self._compact_wal_and_write_anchors_locked(
                        state_dir=state_dir,
                        anchors=anchors,
                        anchor_key=anchor_key,
                        anchors_path=anchors_path,
                        sentinel_path=sentinel_path,
                        sync=sync,
                    )
                except Exception as exc:
                    self._cached_anchors_state = None
                    self._mark_degraded(f"External audit anchor integrity error: {exc}")
        except Exception as exc:
            if self._rotation_epoch == expected_epoch and not self._audit_degraded:
                self._mark_degraded(f"External audit anchor integrity error: {exc}")

    def _check_external_anchor_locked(
        self,
        *,
        resolved_path: str,
        observed_seq: int,
        observed_head_hash: str | None,
        entry_hashes: Sequence[str] | None = None,
    ) -> tuple[bool, str | None]:
        try:
            state_dir = self._refresh_state_dir_cache()
            anchors_path = state_dir / "audit_anchors.json"
            sentinel_path = state_dir / ".audit_registry.init"
            wal_path = state_dir / "audit_anchors.wal"
            wal_records: dict[str, dict[str, Any]] = {}
            if wal_path.exists():
                with contextlib.suppress(OSError):
                    st_w = wal_path.stat()
                    if st_w.st_size > 0:
                        anchor_key = self._get_external_anchor_key(state_dir=state_dir)
                        try:
                            with self._acquire_wal_lock(wal_path):
                                wal_records, _ = self._read_anchor_wal_locked(wal_path, anchor_key)
                                st_w_after = os.stat(wal_path)
                                self._cached_wal_stat = (
                                    wal_path,
                                    st_w_after.st_size,
                                    st_w_after.st_mtime_ns,
                                )
                        except Exception as exc:
                            self._cached_wal_stat = None
                            return (False, f"External audit anchor WAL integrity error: {exc}")
                    else:
                        self._cached_wal_stat = (wal_path, st_w.st_size, st_w.st_mtime_ns)
            else:
                self._cached_wal_stat = None

            if not anchors_path.exists():
                if sentinel_path.exists():
                    try:
                        anchor_key = self._get_external_anchor_key(state_dir=state_dir)
                        expected_s_mac = self._compute_sentinel_mac(anchor_key)
                        parsed_s = json.loads(
                            self._read_bytes_retry(sentinel_path).decode("utf-8")
                        )
                        if isinstance(parsed_s, dict) and _safe_compare_digest(
                            parsed_s.get("mac_sha256"), expected_s_mac
                        ):
                            return (
                                False,
                                "External audit anchor registry was deleted/corrupt after initialization",
                            )
                    except Exception:  # noqa: S110 - the failure verdict is returned right below either way
                        pass
                    return (
                        False,
                        "External audit anchor registry was deleted/corrupt after initialization",
                    )
                if has_integrity_subsystem_init("audit", state_dir=state_dir):
                    return (
                        False,
                        "External audit anchor registry and sentinel were deleted after initialization",
                    )
                if not wal_records:
                    return (True, None)
                anchors = dict(wal_records)
            else:
                anchor_key = self._get_external_anchor_key(state_dir=state_dir)
                if sentinel_path.exists():
                    try:
                        expected_s_mac = self._compute_sentinel_mac(anchor_key)
                        parsed_s = json.loads(
                            self._read_bytes_retry(sentinel_path).decode("utf-8")
                        )
                        if not isinstance(parsed_s, dict) or not _safe_compare_digest(
                            parsed_s.get("mac_sha256"), expected_s_mac
                        ):
                            return (
                                False,
                                "External audit anchor registry sentinel MAC mismatch",
                            )
                    except Exception as exc:
                        return (False, f"Corrupt external audit registry sentinel: {exc}")

                try:
                    raw_anchor_bytes = self._read_bytes_retry(anchors_path)
                    anchors_loaded: dict[str, Any] | None = None
                    if self._cached_anchors_state is not None:
                        c_path, c_bytes, c_dict = self._cached_anchors_state
                        if c_path == anchors_path and c_bytes == raw_anchor_bytes:
                            anchors_loaded = dict(c_dict)
                    if anchors_loaded is None:
                        anchors_loaded = self._read_external_anchors_locked(
                            anchors_path, anchor_key, raw_bytes=raw_anchor_bytes
                        )
                        self._cached_anchors_state = (
                            anchors_path,
                            raw_anchor_bytes,
                            dict(anchors_loaded),
                        )
                    try:
                        st_a = os.stat(anchors_path)
                        self._cached_anchors_stat = (
                            anchors_path,
                            st_a.st_size,
                            st_a.st_mtime_ns,
                        )
                    except OSError:
                        self._cached_anchors_stat = None
                    anchors = dict(anchors_loaded)
                except Exception as exc:
                    self._cached_anchors_state = None
                    self._cached_anchors_stat = None
                    return (False, f"External audit anchor integrity error: {exc}")

                if wal_records:
                    try:
                        self._merge_wal_into_anchors(anchors, wal_records)
                    except Exception as exc:
                        return (False, str(exc))

            rec = anchors.get(resolved_path)
            if rec is None:
                norm_target = os.path.normcase(resolved_path)
                for k, v in anchors.items():
                    if os.path.normcase(k) == norm_target:
                        rec = v
                        break
            if rec is None:
                return (True, None)
            if not isinstance(rec, dict) or not isinstance(rec.get("seq"), int):
                return (False, "Corrupt external audit anchor record")
            anchor_seq = rec["seq"]
            anchor_hash = rec.get("head_hash")
            if observed_seq == 0:
                return (
                    False,
                    f"Audit log missing/truncated while external anchor expects >= {anchor_seq} record(s)",
                )
            if observed_seq < anchor_seq:
                return (
                    False,
                    f"Audit log rollback/truncation detected (expected >= {anchor_seq}, found {observed_seq})",
                )
            if (
                observed_seq == anchor_seq
                and isinstance(anchor_hash, str)
                and observed_head_hash is not None
                and not _safe_compare_digest(anchor_hash, observed_head_hash)
            ):
                return (False, "Audit log tail hash mismatch against external anchor")
            if (
                entry_hashes is not None
                and 1 <= anchor_seq <= len(entry_hashes)
                and isinstance(anchor_hash, str)
                and not _safe_compare_digest(anchor_hash, entry_hashes[anchor_seq - 1])
            ):
                return (False, "Audit log checkpoint hash mismatch against external anchor")
            return (True, None)
        except Exception as exc:
            return (False, f"External audit anchor integrity error: {exc}")

    def _parse_and_verify_head_mac_locked(
        self, *, key_bytes: bytes
    ) -> tuple[bool, int | None, str | None, str | None]:
        try:
            raw_text = self._head_path.read_text(encoding="utf-8")
            head_obj = json.loads(raw_text)
        except Exception as exc:
            return (False, None, None, f"Corrupt .head sidecar anchor: {exc}")

        if not isinstance(head_obj, dict):
            return (False, None, None, "Malformed .head sidecar anchor: expected JSON object")

        head_seq = head_obj.get("seq")
        head_hash = head_obj.get("head_hash")
        head_path = head_obj.get("path")
        head_mac = head_obj.get("hmac_sha256")

        if (
            not isinstance(head_seq, int)
            or isinstance(head_seq, bool)
            or head_seq < 1
            or not isinstance(head_hash, str)
            or not head_hash
            or not isinstance(head_path, str)
            or not head_path
            or not isinstance(head_mac, str)
            or not head_mac
        ):
            return (False, None, None, "Malformed .head sidecar anchor fields")

        resolved_path = self._get_resolved_anchor_path()
        if os.path.normcase(head_path) != resolved_path:
            return (False, None, None, "Sidecar .head path mismatch")

        expected_mac = _compute_head_mac(head_seq, head_hash, head_path, key_bytes)
        if not _safe_compare_digest(head_mac, expected_mac):
            return (False, None, None, "Tampered .head sidecar HMAC")

        return (True, head_seq, head_hash, None)

    def _verify_head_sidecar_locked(
        self, *, expected_seq: int, expected_head_hash: str, key_bytes: bytes
    ) -> tuple[bool, str | None]:
        ok_mac, head_seq, head_hash, err = self._parse_and_verify_head_mac_locked(
            key_bytes=key_bytes
        )
        if not ok_mac or head_seq is None or head_hash is None:
            return (False, err)

        if head_seq != expected_seq:
            return (
                False,
                f"Audit log length mismatch against .head anchor (expected {head_seq}, found {expected_seq})",
            )

        if not _safe_compare_digest(head_hash, expected_head_hash):
            return (False, "Audit log tail hash mismatch against .head anchor")

        return (True, None)

    def _count_existing_lines_locked(self) -> int:
        if not self.log_path.exists():
            return 0
        count = 0
        with self.log_path.open("r", encoding="utf-8") as fh:
            for raw_line in fh:
                if raw_line.strip():
                    count += 1
        return count

    def _refresh_log_cache_metadata_locked(
        self, *, fd: int | None = None, last_line_bytes: bytes | None = None
    ) -> None:
        try:
            st = os.fstat(fd) if fd is not None else os.stat(self._log_path_str)
        except OSError:
            self._cached_log_size = 0
            self._cached_file_mtime_ns = None
            self._cached_tail_offset = 0
            self._cached_tail_bytes = None
            return
        self._cached_log_size = st.st_size
        self._cached_file_mtime_ns = st.st_mtime_ns
        if last_line_bytes is not None:
            self._cached_tail_bytes = last_line_bytes
            self._cached_tail_offset = max(0, st.st_size - len(last_line_bytes))
            return
        if st.st_size <= 0:
            self._cached_tail_offset = 0
            self._cached_tail_bytes = b""
            return
        try:
            read_len = min(st.st_size, 65536)
            start_off = st.st_size - read_len
            if fd is not None:
                os.lseek(fd, start_off, os.SEEK_SET)
                tail_chunk = os.read(fd, read_len)
            else:
                with open(self._log_path_str, "rb") as bf:
                    bf.seek(start_off, os.SEEK_SET)
                    tail_chunk = bf.read(read_len)
            lines_raw = tail_chunk.splitlines(keepends=True)
            non_empty_idx = -1
            for idx in range(len(lines_raw) - 1, -1, -1):
                if lines_raw[idx].strip():
                    non_empty_idx = idx
                    break
            if non_empty_idx >= 0 and (start_off == 0 or non_empty_idx > 0):
                prefix_len = sum(len(x) for x in lines_raw[:non_empty_idx])
                self._cached_tail_offset = start_off + prefix_len
                self._cached_tail_bytes = b"".join(lines_raw[non_empty_idx:])
            else:
                self._cached_tail_offset = 0
                self._cached_tail_bytes = None
        except OSError:
            self._cached_tail_offset = 0
            self._cached_tail_bytes = None

    def _read_log_tail_slice_locked(self, lfd: int | None, offset: int, expected_len: int) -> bytes:
        if lfd is not None:
            os.lseek(lfd, offset, os.SEEK_SET)
            return os.read(lfd, expected_len + 64)
        with open(self._log_path_str, "rb") as bf:
            bf.seek(offset, os.SEEK_SET)
            return bf.read(expected_len + 64)

    def _resolve_chain_state_locked(
        self, key_bytes: bytes
    ) -> tuple[int, str, bool, str | None]:
        """Return (prev_seq, prev_hash, is_corrupt, corrupt_reason) for the audit log."""
        if self._audit_degraded:
            self._cached_corrupt = True
            return (
                self._cached_seq,
                self._cached_hash,
                True,
                self._last_audit_error or "Audit chain previously marked corrupt",
            )

        if (
            self._chain_initialized
            and not self._cached_corrupt
            and self._cached_head_bytes is not None
            and self._cached_file_mtime_ns is not None
            and self._cached_tail_bytes is not None
        ):
            try:
                st_log = os.stat(self._log_path_str)
                st_head = os.stat(self._head_path_str)
                lfd = self._res.log_fd
                hfd = self._res.head_fd
                if (lfd is not None and st_log.st_ino != os.fstat(lfd).st_ino) or (
                    hfd is not None and st_head.st_ino != os.fstat(hfd).st_ino
                ):
                    self._res.close_data_fds()
                    self._chain_initialized = False
                elif (
                    st_log.st_size == self._cached_log_size
                    and st_log.st_mtime_ns == self._cached_file_mtime_ns
                    and st_head.st_size == len(self._cached_head_bytes)
                ):
                    if hfd is not None:
                        os.lseek(hfd, 0, os.SEEK_SET)
                        cur_head = os.read(hfd, len(self._cached_head_bytes) + 64)
                    else:
                        cur_head = self._head_path.read_bytes()
                    if cur_head == self._cached_head_bytes:
                        disk_tail = self._read_log_tail_slice_locked(
                            lfd, self._cached_tail_offset, len(self._cached_tail_bytes)
                        )
                        if disk_tail == self._cached_tail_bytes:
                            state_dir = self._refresh_state_dir_cache()
                            anchors_path = state_dir / "audit_anchors.json"
                            wal_path = state_dir / "audit_anchors.wal"
                            need_ext_check = False
                            if self._cached_anchors_stat is not None:
                                try:
                                    st_a = os.stat(anchors_path)
                                    if (
                                        anchors_path,
                                        st_a.st_size,
                                        st_a.st_mtime_ns,
                                    ) != self._cached_anchors_stat:
                                        need_ext_check = True
                                except OSError:
                                    need_ext_check = True
                            elif anchors_path.exists():
                                need_ext_check = True
                            if not need_ext_check and wal_path.exists():
                                try:
                                    st_w = os.stat(wal_path)
                                    if st_w.st_size > 0 and (
                                        wal_path,
                                        st_w.st_size,
                                        st_w.st_mtime_ns,
                                    ) != self._cached_wal_stat:
                                        need_ext_check = True
                                except OSError:
                                    need_ext_check = True
                            if need_ext_check:
                                ok_ext, ext_err = self._check_external_anchor_locked(
                                    resolved_path=self._get_resolved_anchor_path(),
                                    observed_seq=self._cached_seq,
                                    observed_head_hash=self._cached_hash,
                                )
                                if not ok_ext:
                                    self._cached_corrupt = True
                                    return (
                                        self._cached_seq,
                                        self._cached_hash,
                                        True,
                                        ext_err or "External audit anchor check failed",
                                    )
                            return (self._cached_seq, self._cached_hash, False, None)
            except OSError:
                self._res.close_data_fds()
                self._chain_initialized = False

        resolved_path = self._get_resolved_anchor_path()
        if self.enable_hash_chain and not self._cached_corrupt and not self._audit_degraded:
            if self._has_rotate_intent():
                intent_present, rec_ok, rec_seq, rec_hash, rec_err = (
                    self._try_recover_interrupted_rotate_locked(
                        resolved_path=resolved_path
                    )
                )
                if intent_present:
                    if rec_ok:
                        return (rec_seq, rec_hash, False, None)
                    self._cached_corrupt = True
                    return (
                        0,
                        _GENESIS_HASH,
                        True,
                        rec_err or "Interrupted audit rotation recovery failed",
                    )

        if not self.log_path.exists():
            if self._head_path.exists():
                self._cached_corrupt = True
                return (
                    0,
                    _GENESIS_HASH,
                    True,
                    "Audit log file is missing/deleted while .head sidecar exists",
                )
            if self._had_audit_log:
                self._cached_corrupt = True
                return (
                    0,
                    _GENESIS_HASH,
                    True,
                    "Audit log file was deleted after initialization",
                )
            ok_ext, ext_err = self._check_external_anchor_locked(
                resolved_path=resolved_path, observed_seq=0, observed_head_hash=None
            )
            if not ok_ext:
                self._cached_corrupt = True
                return (0, _GENESIS_HASH, True, ext_err or "External audit anchor check failed")
            return (0, _GENESIS_HASH, False, None)

        try:
            ok_chain, non_empty_count, tail_hash, entry_hashes, _, chain_err = (
                self._verify_log_chain_entries_locked(
                    self.log_path, effective_key=key_bytes
                )
            )
        except Exception as exc:
            self._cached_corrupt = True
            return (0, _GENESIS_HASH, True, f"Failed to read existing audit log: {exc}")

        if not ok_chain:
            self._cached_corrupt = True
            return (
                non_empty_count,
                tail_hash,
                True,
                chain_err or "Audit hash chain verification failed",
            )

        if non_empty_count == 0:
            if self._head_path.exists():
                self._cached_corrupt = True
                return (
                    0,
                    _GENESIS_HASH,
                    True,
                    "Audit log truncated to empty while .head sidecar exists",
                )
            ok_ext, ext_err = self._check_external_anchor_locked(
                resolved_path=resolved_path, observed_seq=0, observed_head_hash=None
            )
            if not ok_ext:
                self._cached_corrupt = True
                return (0, _GENESIS_HASH, True, ext_err or "External audit anchor check failed")
            return (0, _GENESIS_HASH, False, None)

        if not self._head_path.exists():
            self._cached_corrupt = True
            return (
                non_empty_count,
                tail_hash,
                True,
                "Missing .head sidecar anchor (possible truncation/tamper)",
            )

        ok_head, head_err = self._verify_head_sidecar_locked(
            expected_seq=non_empty_count,
            expected_head_hash=tail_hash,
            key_bytes=key_bytes,
        )
        if not ok_head:
            ok_head_mac, head_seq, _, _ = self._parse_and_verify_head_mac_locked(
                key_bytes=key_bytes
            )
            if (
                ok_head_mac
                and head_seq is not None
                and head_seq < non_empty_count
                and not self._cached_corrupt
                and not self._audit_degraded
            ):
                ok_rec, rec_count, rec_err = self._verify_chain_locked(min_events=0)
                if ok_rec:
                    return (rec_count, self._cached_hash, False, None)
                self._cached_corrupt = True
                return (
                    non_empty_count,
                    tail_hash,
                    True,
                    rec_err or head_err or "Invalid .head sidecar anchor",
                )
            self._cached_corrupt = True
            return (
                non_empty_count,
                tail_hash,
                True,
                head_err or "Invalid .head sidecar anchor",
            )

        ok_ext, ext_err = self._check_external_anchor_locked(
            resolved_path=resolved_path,
            observed_seq=non_empty_count,
            observed_head_hash=tail_hash,
            entry_hashes=entry_hashes,
        )
        if not ok_ext:
            self._cached_corrupt = True
            return (
                non_empty_count,
                tail_hash,
                True,
                ext_err or "External audit anchor check failed",
            )

        if self._cached_corrupt:
            return (
                non_empty_count,
                tail_hash,
                True,
                self._last_audit_error or "Audit chain previously marked corrupt",
            )

        return (non_empty_count, tail_hash, False, None)

    def _build_prepared_event_dict(
        self,
        event: AuditEvent,
        *,
        seq: int,
        prev_hash: str,
        key_bytes: bytes | None,
    ) -> dict[str, Any]:
        if not isinstance(event, AuditEvent):
            event = AuditEvent.model_validate(event)

        redacted_details = _redact_value(event.details)
        if not isinstance(redacted_details, dict):
            redacted_details = {"value": redacted_details}

        dumped = {
            k: (_utf8_safe_bounded(v) if isinstance(v, str) else v)
            for k, v in event.model_dump().items()
        }
        dumped["details"] = redacted_details
        dumped["rule_id"] = _resolve_rule_id(dumped)
        dumped["seq"] = seq
        dumped["prev_hash"] = prev_hash
        dumped["entry_hash"] = ""
        if self.enable_hash_chain and key_bytes is not None:
            dumped["entry_hash"] = _compute_entry_hash(dumped, hmac_key=key_bytes)
        return dumped

    def _schedule_background_flush_locked(self) -> None:
        now_m = time.monotonic()
        self._last_write_mono = now_m
        if self._pending_flush_since_mono == 0.0:
            self._pending_flush_since_mono = now_m
        expected_state_dir = self._cached_state_dir
        expected_state_env = self._cached_state_env
        with self._res.timer_lock:
            if self._res.flush_timer is not None:
                return
            timer = threading.Timer(
                _BACKGROUND_FLUSH_INTERVAL_SEC,
                self._on_bg_flush_timer,
                args=(expected_state_dir, expected_state_env),
            )
            timer.daemon = True
            self._res.flush_timer = timer
            timer.start()

    def _on_bg_flush_timer(
        self, expected_state_dir: Path | None, expected_state_env: str | None
    ) -> None:
        try:
            with self._res.timer_lock:
                self._res.flush_timer = None
            if not self.enable_hash_chain or self._audit_degraded or self._cached_corrupt:
                return
            if _BACKGROUND_FLUSH_INTERVAL_SEC >= 0.030:
                now_m = time.monotonic()
                if (
                    (self._pending_fsync or self._pending_anchor_sync)
                    and (now_m - self._last_write_mono < 0.030)
                    and (self._pending_flush_since_mono > 0.0)
                    and (now_m - self._pending_flush_since_mono < 0.250)
                ):
                    with self._res.timer_lock:
                        if self._res.flush_timer is None:
                            timer = threading.Timer(
                                0.04,
                                self._on_bg_flush_timer,
                                args=(expected_state_dir, expected_state_env),
                            )
                            timer.daemon = True
                            self._res.flush_timer = timer
                            timer.start()
                    return
            self._run_background_flush(expected_state_dir, expected_state_env)
        except Exception as exc:
            if not self._audit_degraded:
                self._mark_degraded(f"Audit background flush timer failed: {exc}")

    def _run_background_flush(
        self, expected_state_dir: Path | None, expected_state_env: str | None
    ) -> None:
        with self._res.timer_lock:
            self._res.flush_timer = None
        if not self.enable_hash_chain or self._audit_degraded or self._cached_corrupt:
            return
        cur_env = os.environ.get("MCP_PARITY_STATE_DIR", "").strip()
        if expected_state_env is not None and cur_env != expected_state_env:
            return
        if not self.log_path.exists():
            return
        if expected_state_dir is not None and not expected_state_dir.exists():
            return
        snap_epoch = self._rotation_epoch
        try:
            with self._flush_lock:
                need_fsync = False
                need_anchor = False
                snap_seq = 0
                snap_hash = ""
                snap_log_ino: int | None = None
                state_dir: Path | None = None
                resolved_path = ""
                anchor_key: bytes | None = None
                log_path_str = self._log_path_str
                head_path_str = self._head_path_str
                use_shared_fsync = exclusive_file_lock is _DEFAULT_EXCLUSIVE_FILE_LOCK
                with self._thread_lock:
                    had_pending = self._pending_fsync or self._pending_anchor_sync
                    if not self.log_path.exists():
                        self._pending_fsync = False
                        self._pending_anchor_sync = False
                        self._pending_flush_since_mono = 0.0
                        self._res.close_data_fds()
                        return
                    try:
                        snap_log_ino = os.stat(log_path_str).st_ino
                    except FileNotFoundError:
                        self._pending_fsync = False
                        self._pending_anchor_sync = False
                        self._pending_flush_since_mono = 0.0
                        self._res.close_data_fds()
                        return
                    except OSError as exc:
                        self._pending_fsync = False
                        self._pending_anchor_sync = False
                        self._pending_flush_since_mono = 0.0
                        self._res.close_data_fds()
                        self._mark_degraded(f"Audit background log stat failed: {exc}")
                        return
                    if not self._head_path.exists():
                        self._pending_fsync = False
                        self._pending_anchor_sync = False
                        self._pending_flush_since_mono = 0.0
                        self._res.close_data_fds()
                        if (
                            had_pending
                            and self._rotation_epoch == snap_epoch
                            and not self._has_rotate_intent()
                        ):
                            self._mark_degraded(
                                f"Audit background flush missing .head sidecar anchor '{self._head_path}'"
                            )
                        return
                    if self._res.log_fd is not None:
                        try:
                            if os.fstat(self._res.log_fd).st_ino != snap_log_ino:
                                self._pending_fsync = False
                                self._pending_anchor_sync = False
                                self._pending_flush_since_mono = 0.0
                                self._res.close_data_fds()
                                return
                        except OSError:
                            self._pending_fsync = False
                            self._pending_anchor_sync = False
                            self._pending_flush_since_mono = 0.0
                            self._res.close_data_fds()
                            return
                    if not self._pending_fsync and not self._pending_anchor_sync:
                        self._pending_flush_since_mono = 0.0
                        return
                    need_fsync = self._pending_fsync
                    need_anchor = (
                        self._pending_anchor_sync
                        and self._cached_seq >= 1
                        and bool(self._cached_hash)
                    )
                    snap_seq = self._cached_seq
                    snap_hash = self._cached_hash
                    snap_epoch = self._rotation_epoch
                    self._pending_fsync = False
                    self._pending_anchor_sync = False
                    self._pending_flush_since_mono = 0.0
                    if need_anchor:
                        cur_env_inside = os.environ.get("MCP_PARITY_STATE_DIR", "").strip()
                        if expected_state_env is not None and cur_env_inside != expected_state_env:
                            self._pending_anchor_sync = False
                            return
                        state_dir = (
                            expected_state_dir
                            if expected_state_dir is not None
                            else self._refresh_state_dir_cache()
                        )
                        resolved_path = self._get_resolved_anchor_path()
                        anchor_key = self._get_external_anchor_key(state_dir=state_dir)
                        self._last_anchored_seq = snap_seq

                if self._rotation_epoch != snap_epoch:
                    return
                if need_fsync:
                    try:
                        if os.stat(log_path_str).st_ino != snap_log_ino:
                            return
                    except FileNotFoundError:
                        return
                    except OSError as exc:
                        self._mark_degraded(f"Audit background log stat failed: {exc}")
                        return
                    for target_str in (log_path_str, head_path_str):
                        if self._rotation_epoch != snap_epoch:
                            return
                        try:
                            if use_shared_fsync:
                                sfd = _open_shared_fd(target_str, create=False)
                            else:
                                sfd = os.open(
                                    target_str, os.O_RDWR | getattr(os, "O_BINARY", 0)
                                )
                        except FileNotFoundError as exc:
                            if (
                                self._rotation_epoch != snap_epoch
                                or not self.log_path.exists()
                                or self._has_rotate_intent()
                            ):
                                return
                            try:
                                if os.stat(log_path_str).st_ino != snap_log_ino:
                                    return
                            except OSError:
                                return
                            self._mark_degraded(
                                f"Audit background sidecar missing for '{target_str}': {exc}"
                            )
                            return
                        except OSError as exc:
                            self._mark_degraded(
                                f"Audit background open failed for '{target_str}': {exc}"
                            )
                            return
                        try:
                            _fsync_strict(sfd)
                        except OSError as exc:
                            self._mark_degraded(f"Audit background fsync failed: {exc}")
                            return
                        finally:
                            with contextlib.suppress(OSError):
                                os.close(sfd)
                if (
                    need_anchor
                    and state_dir is not None
                    and anchor_key is not None
                    and snap_seq >= 1
                    and snap_hash
                ):
                    self._sync_external_anchor_monotonic(
                        state_dir=state_dir,
                        seq=snap_seq,
                        head_hash=snap_hash,
                        resolved_path=resolved_path,
                        anchor_key=anchor_key,
                        expected_epoch=snap_epoch,
                        snap_log_ino=snap_log_ino,
                        sync=True,
                    )
        except Exception as exc:
            if self._rotation_epoch == snap_epoch and not self._audit_degraded:
                self._mark_degraded(f"Audit background anchor flush failed: {exc}")

    def flush_anchors(self) -> None:
        """Explicitly fsync pending handles and sync the external user-state audit anchor registry."""
        self._res.cancel_timer()
        if not self.enable_hash_chain:
            return
        try:
            with self._flush_lock, self._thread_lock, self._acquire_log_lock():
                if self._res.log_fd is not None:
                    _fsync_strict(self._res.log_fd)
                if self._res.head_fd is not None:
                    _fsync_strict(self._res.head_fd)
                self._pending_fsync = False
                key_bytes = self._get_effective_key()
                seq, head_hash, is_corrupt, err = self._resolve_chain_state_locked(
                    key_bytes
                )
                if is_corrupt:
                    self._mark_degraded(err or "Cannot flush anchors on corrupt audit chain")
                    return
                if seq >= 1 and head_hash:
                    self._upsert_external_anchor_locked(
                        seq=seq,
                        head_hash=head_hash,
                        resolved_path=self._get_resolved_anchor_path(),
                        sync=True,
                    )
                    self._last_anchored_seq = seq
                    self._pending_anchor_sync = False
                    self._pending_flush_since_mono = 0.0
        except Exception as exc:
            self._mark_degraded(f"Audit anchor flush failed: {exc}")

    def close(self) -> None:
        """Flush any pending anchor/fsync state (when log still exists) and release open OS handles."""
        self._res.cancel_timer()
        with self._flush_lock, self._thread_lock:
            if (
                self.enable_hash_chain
                and not self._audit_degraded
                and not self._cached_corrupt
                and (self._pending_fsync or self._pending_anchor_sync)
                and self.log_path.exists()
                and self._head_path.exists()
            ):
                try:
                    with self._acquire_log_lock():
                        if self._res.log_fd is not None:
                            _fsync_strict(self._res.log_fd)
                        if self._res.head_fd is not None:
                            _fsync_strict(self._res.head_fd)
                        if (
                            self._pending_anchor_sync
                            and self._cached_seq >= 1
                            and self._cached_hash
                        ):
                            self._upsert_external_anchor_locked(
                                seq=self._cached_seq,
                                head_hash=self._cached_hash,
                                resolved_path=self._get_resolved_anchor_path(),
                                sync=True,
                            )
                            self._last_anchored_seq = self._cached_seq
                except Exception as exc:
                    self._mark_degraded(f"Audit close flush failed: {exc}")
            self._pending_fsync = False
            self._pending_anchor_sync = False
            self._pending_flush_since_mono = 0.0
            self._res.close_fds()

    def _write_batch_locked(
        self,
        events: Sequence[AuditEvent],
        *,
        prev_seq: int,
        prev_hash: str,
        key_bytes: bytes | None,
        existing_corrupt: bool = False,
        corrupt_reason: str | None = None,
        defer_initial_anchor: bool = False,
        force_sync: bool = False,
    ) -> list[AuditWriteResult]:
        verified_fast_lfd = bool(
            self.enable_hash_chain
            and self._chain_initialized
            and not existing_corrupt
            and self._res.log_fd is not None
        )

        if Path.open is not self._last_seen_path_open:
            with self.log_path.open("a", encoding="utf-8"):
                pass
            self._last_seen_path_open = Path.open

        cur_seq = prev_seq
        cur_hash = prev_hash
        prepared_seqs: list[int] = []
        lines: list[str] = []
        any_security = False
        any_fsync = False
        for ev in events:
            cur_seq += 1
            dumped = self._build_prepared_event_dict(
                ev, seq=cur_seq, prev_hash=cur_hash, key_bytes=key_bytes
            )
            cur_hash = str(dumped["entry_hash"])
            act_upper = str(dumped["action"]).upper()
            if act_upper in _ANCHOR_SYNC_ACTIONS:
                any_security = True
            if act_upper in _FSYNC_ACTIONS:
                any_fsync = True
            prepared_seqs.append(cur_seq)
            lines.append(json.dumps(dumped, ensure_ascii=False, default=str))

        sync_log_now = force_sync or self._durable_fsync or any_fsync
        payload_bytes = ("\n".join(lines) + "\n").encode("utf-8")
        used_fd: int | None = None

        if exclusive_file_lock is _DEFAULT_EXCLUSIVE_FILE_LOCK:
            lfd = self._res.log_fd
            if lfd is not None and not verified_fast_lfd:
                try:
                    if os.stat(self._log_path_str).st_ino != os.fstat(lfd).st_ino:
                        lfd = None
                except OSError:
                    lfd = None
            if lfd is None:
                if self._res.log_fd is not None:
                    with contextlib.suppress(OSError):
                        os.close(self._res.log_fd)
                    self._res.log_fd = None
                try:
                    lfd = _open_shared_fd(self._log_path_str)
                except FileNotFoundError:
                    self.log_path.parent.mkdir(parents=True, exist_ok=True)
                    lfd = _open_shared_fd(self._log_path_str)
                self._res.log_fd = lfd
                verified_fast_lfd = False
            os.lseek(lfd, 0, os.SEEK_END)
            view = memoryview(payload_bytes)
            while view:
                written = os.write(lfd, view)
                view = view[written:]
            if sync_log_now:
                _fsync_strict(lfd)
            used_fd = lfd
        else:
            try:
                fh_ctx = self.log_path.open("ab")
            except FileNotFoundError:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                fh_ctx = self.log_path.open("ab")
            with fh_ctx as fh:
                fh.write(payload_bytes)
                fh.flush()
                if sync_log_now:
                    _fsync_strict(fh.fileno())

        self._had_audit_log = True

        if existing_corrupt:
            err_msg = corrupt_reason or "Audit hash chain or sidecar anchor is corrupt"
            self._mark_degraded(err_msg)
            return [
                AuditWriteResult(
                    ok=False,
                    persisted=True,
                    degraded=True,
                    seq=seq_item,
                    error=err_msg,
                )
                for seq_item in prepared_seqs
            ]

        if self.enable_hash_chain and key_bytes is not None:
            crossed_interval = (
                prev_seq == 0
                or (cur_seq // _ANCHOR_SYNC_INTERVAL)
                > (prev_seq // _ANCHOR_SYNC_INTERVAL)
            )
            sync_now = force_sync or self._durable_fsync
            sync_security_now = sync_now or any_fsync
            init_anchor_now = (
                prev_seq == 0
                and not sync_now
                and (not defer_initial_anchor or any_security)
            )
            head_payload = self._write_head_sidecar_locked(
                seq=cur_seq,
                head_hash=cur_hash,
                key_bytes=key_bytes,
                sync_disk=sync_security_now,
                update_external_anchor=sync_now or init_anchor_now,
                sync_anchor=sync_security_now,
            )
            self._cached_seq = cur_seq
            self._cached_hash = cur_hash
            self._cached_head_bytes = head_payload
            last_line_bytes = (lines[-1] + "\n").encode("utf-8")
            self._refresh_log_cache_metadata_locked(
                fd=used_fd, last_line_bytes=last_line_bytes
            )
            self._chain_initialized = True

            if sync_now:
                self._last_anchored_seq = cur_seq
                self._pending_fsync = False
                self._pending_anchor_sync = False
            else:
                self._pending_fsync = not sync_security_now
                if init_anchor_now:
                    self._last_anchored_seq = cur_seq
                    self._pending_anchor_sync = not sync_security_now
                elif any_security:
                    self._append_anchor_wal_locked(
                        seq=cur_seq,
                        head_hash=cur_hash,
                        resolved_path=self._get_resolved_anchor_path(),
                        sync=sync_security_now,
                    )
                    self._pending_anchor_sync = True
                elif crossed_interval:
                    self._pending_anchor_sync = True
                _ = used_fd
                if self._pending_fsync or self._pending_anchor_sync:
                    self._schedule_background_flush_locked()
        else:
            self._cached_seq = cur_seq
            self._chain_initialized = True

        if self._audit_degraded:
            return [
                AuditWriteResult(
                    ok=False,
                    persisted=True,
                    degraded=True,
                    seq=seq_item,
                    error=self._last_audit_error,
                )
                for seq_item in prepared_seqs
            ]
        return [
            AuditWriteResult(
                ok=True,
                persisted=True,
                degraded=False,
                seq=seq_item,
                error=None,
            )
            for seq_item in prepared_seqs
        ]

    def _log_events_batch_sync(
        self, events: Sequence[AuditEvent], *, defer_initial_anchor: bool = False
    ) -> list[AuditWriteResult]:
        if not events:
            return []
        try:
            with self._thread_lock:
                if not self._parent_ensured:
                    self.log_path.parent.mkdir(parents=True, exist_ok=True)
                    self._parent_ensured = True

                with self._acquire_log_lock():
                    key_bytes: bytes | None = None
                    if self.enable_hash_chain:
                        key_bytes = self._get_effective_key()
                        prev_seq, prev_hash, existing_corrupt, corrupt_reason = (
                            self._resolve_chain_state_locked(key_bytes)
                        )
                    else:
                        prev_seq = (
                            self._cached_seq
                            if self._chain_initialized and not self._cached_corrupt
                            else self._count_existing_lines_locked()
                        )
                        prev_hash = _GENESIS_HASH
                        existing_corrupt = False
                        corrupt_reason = None
                    return self._write_batch_locked(
                        events,
                        prev_seq=prev_seq,
                        prev_hash=prev_hash,
                        key_bytes=key_bytes,
                        existing_corrupt=existing_corrupt,
                        corrupt_reason=corrupt_reason,
                        defer_initial_anchor=defer_initial_anchor,
                    )
        except Exception as exc:
            if not self._audit_degraded:
                self._mark_degraded(f"Audit persistence failed: {exc}")
            return [
                AuditWriteResult(
                    ok=False,
                    persisted=False,
                    degraded=True,
                    seq=None,
                    error=str(exc),
                )
                for _ in events
            ]

    def log_event_sync(self, event: AuditEvent) -> AuditWriteResult:
        """Redact secrets, chain keyed HMAC-SHA256 hash, append event, and update .head anchor.

        Never raises uncaught runtime exceptions: degrades explicitly so enforcement gates
        (such as canary Kill-Switch or BLOCK verdicts) cannot be bypassed by audit errors.
        """
        return self._log_events_batch_sync([event])[0]

    async def _drain_async_batches(self, state: _AsyncBatchState) -> None:
        batch: list[tuple[AuditEvent, asyncio.Future[AuditWriteResult]]] = []
        try:
            while True:
                await asyncio.sleep(0)
                batch = []
                with self._async_state_lock:
                    while state.queue and len(batch) < _MAX_ASYNC_BATCH_SIZE:
                        batch.append(state.queue.popleft())
                    if not batch:
                        if state.drain_task is asyncio.current_task():
                            state.drain_task = None
                        return
                events = [item[0] for item in batch]
                try:
                    results = await asyncio.to_thread(
                        self._log_events_batch_sync, events, defer_initial_anchor=True
                    )
                except Exception as exc:
                    if not self._audit_degraded:
                        self._mark_degraded(f"Audit persistence failed: {exc}")
                    results = [
                        AuditWriteResult(
                            ok=False,
                            persisted=False,
                            degraded=True,
                            seq=None,
                            error=str(exc),
                        )
                        for _ in events
                    ]
                for (_ev, fut), res in zip(batch, results, strict=True):
                    if not fut.done():
                        fut.set_result(res)
                batch = []
        except BaseException as exc:
            is_shutdown = isinstance(
                exc, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)
            )
            if not is_shutdown and not self._audit_degraded:
                self._mark_degraded(f"Audit async persistence failed: {exc}")
            pending: list[tuple[AuditEvent, asyncio.Future[AuditWriteResult]]] = list(batch)
            with self._async_state_lock:
                while state.queue:
                    pending.append(state.queue.popleft())
                if state.drain_task is asyncio.current_task():
                    state.drain_task = None
            err_res = AuditWriteResult(
                ok=False,
                persisted=False,
                degraded=self._audit_degraded,
                seq=None,
                error=str(exc),
            )
            for _ev, fut in pending:
                if not fut.done():
                    fut.set_result(err_res)
            if isinstance(exc, asyncio.CancelledError):
                raise

    async def log_event(self, event: AuditEvent) -> AuditWriteResult:
        """Async non-blocking wrapper batching concurrent writes via a single-writer queue."""
        try:
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[AuditWriteResult] = loop.create_future()
            with self._async_state_lock:
                state = self._async_state
                if state is None or state.loop is not loop or state.loop.is_closed():
                    state = _AsyncBatchState(loop)
                    self._async_state = state
                state.queue.append((event, fut))
                if state.drain_task is None or state.drain_task.done():
                    state.drain_task = loop.create_task(self._drain_async_batches(state))
            return await fut
        except Exception as exc:
            self._mark_degraded(f"Audit persistence failed: {exc}")
            return AuditWriteResult(
                ok=False,
                persisted=False,
                degraded=True,
                seq=None,
                error=str(exc),
            )

    def read_events(self, *, limit: int = 100, min_action: str | None = None) -> list[AuditEvent]:
        """Read audit events from JSONL, optionally filtered by minimum severity action."""
        if not self.log_path.exists() or limit <= 0:
            return []

        events: list[AuditEvent] = []
        min_sev: int | None = None
        min_key = min_action.upper() if min_action is not None else None
        if min_key is not None and min_key in _ACTION_SEVERITY:
            min_sev = _ACTION_SEVERITY[min_key]

        with self._thread_lock, self._acquire_log_lock():
            if not self.log_path.exists():
                return []
            with self.log_path.open("r", encoding="utf-8") as fh:
                for raw_line in fh:
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    event = AuditEvent.model_validate_json(stripped)
                    if min_key is not None:
                        act_key = event.action.upper()
                        if min_sev is not None:
                            act_sev = _ACTION_SEVERITY.get(act_key, 1)
                            if act_sev < min_sev:
                                continue
                        elif act_key != min_key:
                            continue
                    events.append(event)

        if len(events) > limit:
            return events[-limit:]
        return events

    @staticmethod
    def _rotate_intent_path(state_dir: Path, resolved_path: str) -> Path:
        path_digest = hashlib.sha256(
            os.path.normcase(resolved_path).encode("utf-8")
        ).hexdigest()[:24]
        return state_dir / f"audit_rotate_{path_digest}.intent"

    def _has_rotate_intent(self) -> bool:
        if not self.enable_hash_chain:
            return False
        state_dir = self._refresh_state_dir_cache()
        resolved_path = self._get_resolved_anchor_path()
        return self._rotate_intent_path(state_dir, resolved_path).exists()

    @staticmethod
    def _compute_rotate_intent_mac(intent_doc: Mapping[str, Any], key: bytes) -> str:
        payload = {
            k: v
            for k, v in intent_doc.items()
            if k not in {"mac_sha256", "op_mac_sha256"}
        }
        subkey = derive_domain_key(key, _ROTATE_INTENT_DOMAIN)
        canonical = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return hmac.new(subkey, canonical, hashlib.sha256).hexdigest()

    @staticmethod
    def _build_rotation_genesis_event(
        *,
        reason: str | None,
        archived_log: Path | None,
        archived_head: Path | None,
        archived_sha256: str | None,
        archived_bytes: int,
        prev_ok: bool,
        prev_err: str | None,
    ) -> AuditEvent:
        return AuditEvent(
            server_id="mcp-parity-cli",
            transport="cli",
            event_type="AUDIT_ROTATED",
            action="INFO",
            rule_id="AUDIT_CHAIN_ROTATED",
            details={
                "reason": reason or "operator_rotation",
                "archived_log": str(archived_log) if archived_log else None,
                "archived_head": str(archived_head) if archived_head else None,
                "archived_sha256": archived_sha256,
                "archived_bytes": archived_bytes,
                "previous_chain_valid": prev_ok,
                "previous_error": prev_err,
            },
        )

    def _get_external_anchor_entry_locked(
        self, *, state_dir: Path, resolved_path: str, anchor_key: bytes
    ) -> tuple[int, str | None, bool, str | None]:
        anchors_path = state_dir / "audit_anchors.json"
        wal_path = state_dir / "audit_anchors.wal"
        anchors: dict[str, Any] = {}
        if anchors_path.exists():
            try:
                anchors = self._read_external_anchors_locked(anchors_path, anchor_key)
            except Exception as exc:
                return (0, None, False, f"External audit anchor integrity error: {exc}")
        if wal_path.exists():
            try:
                if wal_path.stat().st_size > 0:
                    with self._acquire_wal_lock(wal_path):
                        wal_records, _ = self._read_anchor_wal_locked(wal_path, anchor_key)
                    if wal_records:
                        self._merge_wal_into_anchors(anchors, wal_records)
            except Exception as exc:
                return (0, None, False, f"External audit anchor WAL integrity error: {exc}")

        rec = anchors.get(resolved_path)
        if rec is None:
            norm_target = os.path.normcase(resolved_path)
            for k, v in anchors.items():
                if os.path.normcase(k) == norm_target:
                    rec = v
                    break
        if rec is None:
            return (0, None, True, None)
        if (
            not isinstance(rec, dict)
            or isinstance(rec.get("seq"), bool)
            or not isinstance(rec.get("seq"), int)
            or rec["seq"] < 1
        ):
            return (0, None, False, "Corrupt external audit anchor record")
        head_h = rec.get("head_hash")
        return (rec["seq"], head_h if isinstance(head_h, str) else None, True, None)

    @staticmethod
    def _verify_archive_chain_for_rotate_locked(
        archive_path: Path, *, effective_key: bytes
    ) -> tuple[bool, int, str | None]:
        verified_count = 0
        expected_prev = _GENESIS_HASH
        try:
            with archive_path.open("r", encoding="utf-8") as fh:
                for raw_line in fh:
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    event = AuditEvent.model_validate(json.loads(stripped))
                    if event.seq != verified_count + 1:
                        return (False, verified_count, None)
                    if not _safe_compare_digest(event.prev_hash, expected_prev):
                        return (False, verified_count, None)
                    if not (isinstance(event.rule_id, str) and event.rule_id.strip()):
                        return (False, verified_count, None)
                    expected_entry = _compute_entry_hash(
                        event.model_dump(), hmac_key=effective_key
                    )
                    if not event.entry_hash or not _safe_compare_digest(
                        event.entry_hash, expected_entry
                    ):
                        return (False, verified_count, None)
                    expected_prev = event.entry_hash
                    verified_count += 1
        except Exception:
            return (False, verified_count, None)
        if verified_count == 0:
            return (False, 0, None)
        return (True, verified_count, expected_prev)

    @staticmethod
    def _verify_log_chain_entries_locked(
        log_path: Path, *, effective_key: bytes
    ) -> tuple[bool, int, str, list[str], AuditEvent | None, str | None]:
        """Verify monotonic seq, prev_hash chain, rule_id, and keyed HMAC on every line of log_path."""
        verified_count = 0
        expected_prev = _GENESIS_HASH
        entry_hashes: list[str] = []
        first_event: AuditEvent | None = None

        with log_path.open("r", encoding="utf-8") as fh:
            for line_no, raw_line in enumerate(fh, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    raw_obj = json.loads(stripped)
                    event = AuditEvent.model_validate(raw_obj)
                except Exception as exc:
                    return (
                        False,
                        verified_count,
                        expected_prev,
                        entry_hashes,
                        first_event,
                        f"Corrupt audit record at line {line_no}: {exc}",
                    )

                expected_seq = verified_count + 1
                if event.seq != expected_seq:
                    return (
                        False,
                        verified_count,
                        expected_prev,
                        entry_hashes,
                        first_event,
                        f"Sequence break at line {line_no}: expected seq {expected_seq}, got {event.seq}",
                    )

                if not _safe_compare_digest(event.prev_hash, expected_prev):
                    return (
                        False,
                        verified_count,
                        expected_prev,
                        entry_hashes,
                        first_event,
                        f"Hash chain break at line {line_no}: prev_hash mismatch",
                    )

                if not (isinstance(event.rule_id, str) and event.rule_id.strip()):
                    return (
                        False,
                        verified_count,
                        expected_prev,
                        entry_hashes,
                        first_event,
                        f"Missing rule_id at line {line_no}",
                    )

                expected_entry = _compute_entry_hash(
                    event.model_dump(), hmac_key=effective_key
                )
                if not event.entry_hash or not _safe_compare_digest(
                    event.entry_hash, expected_entry
                ):
                    return (
                        False,
                        verified_count,
                        expected_prev,
                        entry_hashes,
                        first_event,
                        f"Tampered entry_hash at line {line_no}",
                    )

                if first_event is None:
                    first_event = event
                expected_prev = event.entry_hash
                entry_hashes.append(event.entry_hash)
                verified_count += 1

        return (True, verified_count, expected_prev, entry_hashes, first_event, None)

    def _recover_post_genesis_rotate_locked(
        self,
        *,
        intent_path: Path,
        state_dir: Path,
        resolved_path: str,
        anchor_key: bytes,
        archived_sha256: str | None,
        expect_archived_log_none: bool,
    ) -> tuple[bool, bool, int, str, str | None] | None:
        """Verify rotated chain and durably restore .head + external anchor before unlinking intent."""
        try:
            first_ln = next(
                (
                    ln.strip()
                    for ln in self.log_path.read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ),
                "",
            )
            first_obj = json.loads(first_ln) if first_ln else {}
        except Exception:
            return None

        if not (
            isinstance(first_obj, dict)
            and first_obj.get("event_type") == "AUDIT_ROTATED"
            and isinstance(first_obj.get("details"), dict)
        ):
            return None

        details = first_obj["details"]
        if expect_archived_log_none:
            if (
                details.get("archived_log") is not None
                or details.get("archived_sha256") is not None
            ):
                return None
        elif not _safe_compare_digest(details.get("archived_sha256"), archived_sha256):
            return None

        effective_key = self._get_effective_key()
        try:
            ok_chain, verified_count, verified_hash, entry_hashes, _, chain_err = (
                self._verify_log_chain_entries_locked(
                    self.log_path, effective_key=effective_key
                )
            )
        except Exception as exc:
            return (
                True,
                False,
                0,
                _GENESIS_HASH,
                f"Failed to verify rotated audit log during recovery: {exc}",
            )

        if not ok_chain or verified_count < 1:
            return (
                True,
                False,
                0,
                _GENESIS_HASH,
                chain_err or "Rotated audit log chain verification failed during recovery",
            )

        need_head_regen = False
        head_payload: bytes | None = None
        if not self._head_path.exists():
            need_head_regen = True
        else:
            try:
                head_bytes = self._read_bytes_retry(self._head_path)
            except Exception as exc:
                return (
                    True,
                    False,
                    0,
                    _GENESIS_HASH,
                    f"Failed to read .head sidecar during rotation recovery: {exc}",
                )
            if len(head_bytes) == 0:
                need_head_regen = True
            else:
                ok_head_mac, head_seq, head_hash, head_mac_err = (
                    self._parse_and_verify_head_mac_locked(key_bytes=effective_key)
                )
                if not ok_head_mac or head_seq is None or head_hash is None:
                    return (
                        True,
                        False,
                        0,
                        _GENESIS_HASH,
                        head_mac_err or "Invalid .head sidecar anchor",
                    )
                if head_seq > verified_count:
                    return (
                        True,
                        False,
                        0,
                        _GENESIS_HASH,
                        f"Audit log length mismatch against .head anchor (expected {head_seq}, found {verified_count})",
                    )
                if head_seq == verified_count:
                    if not _safe_compare_digest(head_hash, verified_hash):
                        return (
                            True,
                            False,
                            0,
                            _GENESIS_HASH,
                            "Audit log tail hash mismatch against .head anchor",
                        )
                    head_payload = head_bytes
                else:
                    if not _safe_compare_digest(head_hash, entry_hashes[head_seq - 1]):
                        return (
                            True,
                            False,
                            0,
                            _GENESIS_HASH,
                            "Audit log prefix hash mismatch against .head anchor",
                        )
                    need_head_regen = True

        anchors_path = state_dir / "audit_anchors.json"
        norm_target = os.path.normcase(resolved_path)
        with exclusive_file_lock(anchors_path):
            ok_ext, ext_err = self._check_external_anchor_locked(
                resolved_path=resolved_path,
                observed_seq=verified_count,
                observed_head_hash=verified_hash,
                entry_hashes=entry_hashes,
            )
            if not ok_ext:
                return (
                    True,
                    False,
                    0,
                    _GENESIS_HASH,
                    ext_err or "External audit anchor check failed",
                )

            anchors_json: dict[str, Any] = {}
            if anchors_path.exists():
                try:
                    anchors_json = self._read_external_anchors_locked(
                        anchors_path, anchor_key
                    )
                except Exception as exc:
                    return (
                        True,
                        False,
                        0,
                        _GENESIS_HASH,
                        f"External audit anchor integrity error: {exc}",
                    )

            json_seq = 0
            json_hash: str | None = None
            for k, v in anchors_json.items():
                if os.path.normcase(k) == norm_target:
                    if (
                        not isinstance(v, dict)
                        or isinstance(v.get("seq"), bool)
                        or not isinstance(v.get("seq"), int)
                        or v["seq"] < 1
                    ):
                        return (
                            True,
                            False,
                            0,
                            _GENESIS_HASH,
                            "Corrupt external audit anchor record",
                        )
                    json_seq = v["seq"]
                    raw_h = v.get("head_hash")
                    json_hash = raw_h if isinstance(raw_h, str) else None
                    break

            if json_seq > verified_count:
                return (
                    True,
                    False,
                    0,
                    _GENESIS_HASH,
                    f"Audit log rollback/truncation detected (expected >= {json_seq}, found {verified_count})",
                )
            if (
                json_seq == verified_count
                and json_hash is not None
                and not _safe_compare_digest(json_hash, verified_hash)
            ):
                return (
                    True,
                    False,
                    0,
                    _GENESIS_HASH,
                    "Audit log tail hash mismatch against external anchor",
                )
            if (
                1 <= json_seq <= len(entry_hashes)
                and json_hash is not None
                and not _safe_compare_digest(json_hash, entry_hashes[json_seq - 1])
            ):
                return (
                    True,
                    False,
                    0,
                    _GENESIS_HASH,
                    "Audit log checkpoint hash mismatch against external anchor",
                )

            needs_newline = False
            try:
                with self.log_path.open("rb") as rbf:
                    rbf.seek(0, os.SEEK_END)
                    if rbf.tell() > 0:
                        rbf.seek(-1, os.SEEK_END)
                        needs_newline = rbf.read(1) != b"\n"
            except OSError:
                needs_newline = False
            if needs_newline:
                self._res.close_data_fds()
                with self.log_path.open("ab") as abf:
                    abf.write(b"\n")
                    abf.flush()
                    _fsync_strict(abf.fileno())

            if need_head_regen:
                head_payload = self._write_head_sidecar_locked(
                    seq=verified_count,
                    head_hash=verified_hash,
                    key_bytes=effective_key,
                    sync_disk=True,
                    update_external_anchor=False,
                    sync_anchor=False,
                )

            if json_seq < verified_count:
                self._upsert_external_anchor_locked(
                    seq=verified_count,
                    head_hash=verified_hash,
                    resolved_path=resolved_path,
                    sync=True,
                )
                if self._audit_degraded:
                    return (
                        True,
                        False,
                        0,
                        _GENESIS_HASH,
                        self._last_audit_error or "Failed to restore external audit anchor",
                    )

        self._cached_seq = verified_count
        self._cached_hash = verified_hash
        self._cached_head_bytes = head_payload
        self._refresh_log_cache_metadata_locked()
        self._chain_initialized = head_payload is not None
        self._had_audit_log = True
        self._last_anchored_seq = verified_count
        self._pending_fsync = False
        self._pending_anchor_sync = False

        with contextlib.suppress(OSError):
            intent_path.unlink(missing_ok=True)
        return (True, True, verified_count, verified_hash, None)

    def _try_recover_interrupted_rotate_locked(
        self, *, resolved_path: str
    ) -> tuple[bool, bool, int, str, str | None]:
        """Attempt deterministic recovery if an earlier rotate() crashed mid-flight.

        Returns (intent_present, recovered_ok, seq, head_hash, error_message).
        """
        state_dir = self._refresh_state_dir_cache()
        intent_path = self._rotate_intent_path(state_dir, resolved_path)
        if not intent_path.exists():
            return (False, False, 0, _GENESIS_HASH, None)
        if self._cached_corrupt or self._audit_degraded:
            return (
                True,
                False,
                0,
                _GENESIS_HASH,
                self._last_audit_error or "Audit chain previously marked corrupt",
            )

        try:
            anchor_key = self._get_external_anchor_key(state_dir=state_dir)
            raw_intent = self._read_bytes_retry(intent_path)
            obj = json.loads(raw_intent.decode("utf-8"))
        except Exception as exc:
            return (
                True,
                False,
                0,
                _GENESIS_HASH,
                f"Corrupt audit rotation intent: {exc}",
            )

        if not isinstance(obj, dict):
            return (True, False, 0, _GENESIS_HASH, "Malformed audit rotation intent")

        intent_path_field = obj.get("path")
        if not isinstance(intent_path_field, str) or os.path.normcase(
            intent_path_field
        ) != os.path.normcase(resolved_path):
            return (True, False, 0, _GENESIS_HASH, "Audit rotation intent path mismatch")

        stored_mac = obj.get("mac_sha256")
        expected_mac = self._compute_rotate_intent_mac(obj, anchor_key)
        if not isinstance(stored_mac, str) or not _safe_compare_digest(
            stored_mac, expected_mac
        ):
            return (True, False, 0, _GENESIS_HASH, "Tampered audit rotation intent MAC")

        op_mac = obj.get("op_mac_sha256")
        if self._configured_key is not None:
            expected_op_mac = self._compute_rotate_intent_mac(obj, self._configured_key)
            if not isinstance(op_mac, str) or not _safe_compare_digest(
                op_mac, expected_op_mac
            ):
                return (
                    True,
                    False,
                    0,
                    _GENESIS_HASH,
                    "Tampered audit rotation intent operator MAC",
                )
        elif op_mac is not None:
            return (
                True,
                False,
                0,
                _GENESIS_HASH,
                "Keyed audit rotation intent requires operator key",
            )

        archived_log_val = obj.get("archived_log")
        archived_head_val = obj.get("archived_head")
        archived_sha256 = obj.get("archived_sha256")
        archived_bytes = obj.get("archived_bytes", 0)
        stamp = str(
            obj.get("stamp") or datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        )
        prev_ok = bool(obj.get("previous_chain_valid", True))
        prev_err_raw = obj.get("previous_error")
        prev_err = str(prev_err_raw) if prev_err_raw is not None else None
        reason_raw = obj.get("reason")
        reason = str(reason_raw) if reason_raw is not None else None
        expected_ext_seq = obj.get("expected_ext_seq", 0)
        expected_ext_hash = obj.get("expected_ext_hash")
        ext_anchor_corrupt = bool(obj.get("ext_anchor_corrupt", False))

        if (
            isinstance(archived_bytes, bool)
            or not isinstance(archived_bytes, int)
            or archived_bytes < 0
            or isinstance(expected_ext_seq, bool)
            or not isinstance(expected_ext_seq, int)
            or expected_ext_seq < 0
        ):
            return (True, False, 0, _GENESIS_HASH, "Malformed audit rotation intent fields")

        archived_log: Path | None = None
        if archived_log_val is not None:
            if not isinstance(archived_log_val, str) or not isinstance(
                archived_sha256, str
            ):
                return (
                    True,
                    False,
                    0,
                    _GENESIS_HASH,
                    "Malformed archived_log metadata in audit rotation intent",
                )
            archived_log = Path(archived_log_val)
            if archived_log.exists():
                try:
                    raw_bak = self._read_bytes_retry(archived_log)
                except Exception as exc:
                    return (
                        True,
                        False,
                        0,
                        _GENESIS_HASH,
                        f"Failed to read archived audit log during rotation recovery: {exc}",
                    )
                if len(raw_bak) != archived_bytes or not _safe_compare_digest(
                    hashlib.sha256(raw_bak).hexdigest(), archived_sha256
                ):
                    return (
                        True,
                        False,
                        0,
                        _GENESIS_HASH,
                        "Archived audit log checksum mismatch during interrupted rotation recovery",
                    )
                if self.log_path.exists():
                    # Crash point after genesis write and before intent unlink: verify genesis link & restore anchors.
                    post_res = self._recover_post_genesis_rotate_locked(
                        intent_path=intent_path,
                        state_dir=state_dir,
                        resolved_path=resolved_path,
                        anchor_key=anchor_key,
                        archived_sha256=archived_sha256,
                        expect_archived_log_none=False,
                    )
                    if post_res is not None:
                        return post_res
                    return (
                        True,
                        False,
                        0,
                        _GENESIS_HASH,
                        "Conflicting active audit log and rotation intent",
                    )
            elif self.log_path.exists():
                # Crash point before log_path rename: validate bytes then complete rename.
                try:
                    raw_cur = self._read_bytes_retry(self.log_path)
                except Exception as exc:
                    return (
                        True,
                        False,
                        0,
                        _GENESIS_HASH,
                        f"Failed to read active audit log during rotation recovery: {exc}",
                    )
                if len(raw_cur) != archived_bytes or not _safe_compare_digest(
                    hashlib.sha256(raw_cur).hexdigest(), archived_sha256
                ):
                    return (
                        True,
                        False,
                        0,
                        _GENESIS_HASH,
                        "Active audit log does not match rotation intent checksum",
                    )
                self.log_path.rename(archived_log)
            else:
                return (
                    True,
                    False,
                    0,
                    _GENESIS_HASH,
                    "Missing archived audit log for interrupted rotation recovery",
                )
        else:
            if self.log_path.exists():
                post_res = self._recover_post_genesis_rotate_locked(
                    intent_path=intent_path,
                    state_dir=state_dir,
                    resolved_path=resolved_path,
                    anchor_key=anchor_key,
                    archived_sha256=None,
                    expect_archived_log_none=True,
                )
                if post_res is not None:
                    return post_res
                return (
                    True,
                    False,
                    0,
                    _GENESIS_HASH,
                    "Unexpected active audit log during rotation recovery",
                )

        archived_head: Path | None = None
        if archived_head_val is not None:
            if not isinstance(archived_head_val, str):
                return (
                    True,
                    False,
                    0,
                    _GENESIS_HASH,
                    "Malformed archived_head metadata in audit rotation intent",
                )
            archived_head = Path(archived_head_val)
            if self._head_path.exists() and not archived_head.exists():
                self._head_path.rename(archived_head)
            if not archived_head.exists():
                return (
                    True,
                    False,
                    0,
                    _GENESIS_HASH,
                    "Missing archived .head sidecar for interrupted rotation recovery",
                )
        elif self._head_path.exists():
            return (
                True,
                False,
                0,
                _GENESIS_HASH,
                "Unexpected .head sidecar during interrupted rotation recovery",
            )

        anchors_path = state_dir / "audit_anchors.json"
        sentinel_path = state_dir / ".audit_registry.init"
        norm_target = os.path.normcase(resolved_path)
        with exclusive_file_lock(anchors_path):
            if not ext_anchor_corrupt:
                cur_ext_seq, cur_ext_hash, cur_ext_ok, cur_ext_err = (
                    self._get_external_anchor_entry_locked(
                        state_dir=state_dir,
                        resolved_path=resolved_path,
                        anchor_key=anchor_key,
                    )
                )
                if not cur_ext_ok:
                    return (
                        True,
                        False,
                        0,
                        _GENESIS_HASH,
                        cur_ext_err
                        or "External audit anchor integrity error during rotation recovery",
                    )
                anchor_matches = cur_ext_seq == expected_ext_seq and (
                    (expected_ext_hash is None and cur_ext_hash is None)
                    or (
                        isinstance(expected_ext_hash, str)
                        and isinstance(cur_ext_hash, str)
                        and _safe_compare_digest(cur_ext_hash, expected_ext_hash)
                    )
                )
                already_cleared = cur_ext_seq == 0
                if not anchor_matches and not already_cleared:
                    race_ok = False
                    if prev_ok and archived_log is not None:
                        arch_ok, arch_cnt, arch_hash = (
                            self._verify_archive_chain_for_rotate_locked(
                                archived_log, effective_key=self._get_effective_key()
                            )
                        )
                        if (
                            arch_ok
                            and arch_cnt >= cur_ext_seq
                            and (
                                arch_cnt > cur_ext_seq
                                or (
                                    isinstance(cur_ext_hash, str)
                                    and arch_hash is not None
                                    and _safe_compare_digest(arch_hash, cur_ext_hash)
                                )
                            )
                        ):
                            race_ok = True
                    if not race_ok:
                        return (
                            True,
                            False,
                            0,
                            _GENESIS_HASH,
                            "External anchor mismatch against audit rotation intent",
                        )

            anchors: dict[str, Any] = {}
            if anchors_path.exists():
                try:
                    anchors = self._read_external_anchors_locked(anchors_path, anchor_key)
                except Exception:
                    corrupt_anchor_bak = self._unique_rotated_backup_path(
                        anchors_path, stamp
                    )
                    anchors_path.rename(corrupt_anchor_bak)
                    anchors = {}
            for k in list(anchors.keys()):
                if os.path.normcase(k) == norm_target:
                    del anchors[k]
            self._sentinel_verified_dir = None
            self._compact_wal_and_write_anchors_locked(
                state_dir=state_dir,
                anchors=anchors,
                anchor_key=anchor_key,
                anchors_path=anchors_path,
                sentinel_path=sentinel_path,
                sync=True,
                exclude_norm_path=norm_target,
                corrupt_wal_backup_stamp=stamp,
            )

        self._audit_degraded = False
        self._last_audit_error = None
        self._cached_corrupt = False
        self._chain_initialized = False
        self._had_audit_log = False
        self._cached_seq = 0
        self._cached_hash = _GENESIS_HASH
        self._cached_log_size = 0
        self._cached_file_mtime_ns = None
        self._cached_tail_offset = 0
        self._cached_tail_bytes = None
        self._cached_head_bytes = None
        self._cached_anchors_stat = None
        self._cached_wal_stat = None
        self._last_anchored_seq = 0
        self._pending_fsync = False
        self._pending_anchor_sync = False
        self._res.close_data_fds()

        genesis_event = self._build_rotation_genesis_event(
            reason=reason,
            archived_log=archived_log,
            archived_head=archived_head,
            archived_sha256=archived_sha256,
            archived_bytes=archived_bytes,
            prev_ok=prev_ok,
            prev_err=prev_err,
        )
        key_bytes = self._get_effective_key()
        results = self._write_batch_locked(
            [genesis_event],
            prev_seq=0,
            prev_hash=_GENESIS_HASH,
            key_bytes=key_bytes,
            force_sync=True,
        )
        gen_res = results[0]
        if not gen_res.ok:
            return (
                True,
                False,
                0,
                _GENESIS_HASH,
                gen_res.error or "Failed to write rotated genesis event",
            )
        with contextlib.suppress(OSError):
            intent_path.unlink(missing_ok=True)
        return (True, True, gen_res.seq or 1, self._cached_hash, None)

    def _verify_chain_locked(self, *, min_events: int = 0) -> tuple[bool, int, str | None]:
        verified_count = 0
        self._derived_key = None
        self._cached_ext_anchor_key = None
        resolved_path = self._get_resolved_anchor_path()

        if self.enable_hash_chain and self._has_rotate_intent():
            intent_present, rec_ok, rec_seq, _, rec_err = (
                self._try_recover_interrupted_rotate_locked(resolved_path=resolved_path)
            )
            if intent_present:
                if not rec_ok:
                    return (False, 0, rec_err)
                if rec_seq < min_events:
                    return (
                        False,
                        rec_seq,
                        f"Audit log has {rec_seq} verified event(s), fewer than required minimum {min_events}",
                    )
                return (True, rec_seq, None)

        if not self.log_path.exists():
            if self._head_path.exists():
                return (
                    False,
                    0,
                    "Audit log file is missing/deleted while .head sidecar exists",
                )
            if self._had_audit_log:
                return (False, 0, "Audit log file was deleted after initialization")
            ok_ext, ext_err = self._check_external_anchor_locked(
                resolved_path=resolved_path, observed_seq=0, observed_head_hash=None
            )
            if not ok_ext:
                return (False, 0, ext_err)
            if verified_count < min_events:
                return (
                    False,
                    0,
                    f"Audit log has 0 verified event(s), fewer than required minimum {min_events}",
                )
            return (True, 0, None)

        if not self.enable_hash_chain:
            count = 0
            with self.log_path.open("r", encoding="utf-8") as fh:
                for line_no, raw_line in enumerate(fh, start=1):
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    try:
                        raw_obj = json.loads(stripped)
                        AuditEvent.model_validate(raw_obj)
                    except Exception as exc:
                        return (
                            False,
                            count,
                            f"Corrupt audit record at line {line_no}: {exc}",
                        )
                    count += 1
            if self._head_path.exists():
                effective_key = self._get_effective_key()
                if count == 0:
                    return (
                        False,
                        0,
                        "Audit log truncated to empty while .head sidecar exists",
                    )
                ok_head, head_err = self._verify_head_sidecar_locked(
                    expected_seq=count,
                    expected_head_hash="",
                    key_bytes=effective_key,
                )
                if not ok_head:
                    return (False, count, head_err)
            if count < min_events:
                return (
                    False,
                    count,
                    f"Audit log has {count} verified event(s), fewer than required minimum {min_events}",
                )
            return (True, count, None)

        effective_key = self._get_effective_key()
        ok_chain, verified_count, expected_prev, entry_hashes, _, chain_err = (
            self._verify_log_chain_entries_locked(
                self.log_path, effective_key=effective_key
            )
        )
        if not ok_chain:
            return (False, verified_count, chain_err)

        if verified_count == 0:
            if self._head_path.exists():
                return (
                    False,
                    0,
                    "Audit log truncated to empty while .head sidecar exists",
                )
            ok_ext, ext_err = self._check_external_anchor_locked(
                resolved_path=resolved_path, observed_seq=0, observed_head_hash=None
            )
            if not ok_ext:
                return (False, 0, ext_err)
            if verified_count < min_events:
                return (
                    False,
                    0,
                    f"Audit log has 0 verified event(s), fewer than required minimum {min_events}",
                )
            return (True, 0, None)

        if not self._head_path.exists():
            return (
                False,
                verified_count,
                "Missing .head sidecar anchor (possible truncation/tamper)",
            )

        ok_head_mac, head_seq, head_hash, head_mac_err = (
            self._parse_and_verify_head_mac_locked(key_bytes=effective_key)
        )
        if not ok_head_mac or head_seq is None or head_hash is None:
            return (False, verified_count, head_mac_err)

        if head_seq > verified_count:
            return (
                False,
                verified_count,
                f"Audit log length mismatch against .head anchor (expected {head_seq}, found {verified_count})",
            )

        if head_seq == verified_count:
            if not _safe_compare_digest(head_hash, expected_prev):
                return (
                    False,
                    verified_count,
                    "Audit log tail hash mismatch against .head anchor",
                )
            ok_ext, ext_err = self._check_external_anchor_locked(
                resolved_path=resolved_path,
                observed_seq=verified_count,
                observed_head_hash=expected_prev,
                entry_hashes=entry_hashes,
            )
            if not ok_ext:
                return (False, verified_count, ext_err)
        else:
            # Mid-burst crash window: audit.jsonl has extra complete HMAC-verified entries beyond valid .head.
            if self._cached_corrupt or self._audit_degraded:
                return (
                    False,
                    verified_count,
                    self._last_audit_error or "Audit chain previously marked corrupt",
                )
            if not _safe_compare_digest(head_hash, entry_hashes[head_seq - 1]):
                return (
                    False,
                    verified_count,
                    "Audit log prefix hash mismatch against .head anchor",
                )
            ok_ext, ext_err = self._check_external_anchor_locked(
                resolved_path=resolved_path,
                observed_seq=verified_count,
                observed_head_hash=expected_prev,
                entry_hashes=entry_hashes,
            )
            if not ok_ext:
                return (False, verified_count, ext_err)

            needs_newline = False
            try:
                with self.log_path.open("rb") as rbf:
                    rbf.seek(0, os.SEEK_END)
                    if rbf.tell() > 0:
                        rbf.seek(-1, os.SEEK_END)
                        needs_newline = rbf.read(1) != b"\n"
            except OSError:
                needs_newline = False
            if needs_newline:
                with self.log_path.open("ab") as abf:
                    abf.write(b"\n")
                    abf.flush()
                    _fsync_strict(abf.fileno())
            elif exclusive_file_lock is _DEFAULT_EXCLUSIVE_FILE_LOCK:
                sfd = _open_shared_fd(self._log_path_str, create=False)
                try:
                    _fsync_strict(sfd)
                finally:
                    os.close(sfd)
            else:
                with self.log_path.open("ab") as abf:
                    _fsync_strict(abf.fileno())

            head_payload = self._write_head_sidecar_locked(
                seq=verified_count,
                head_hash=expected_prev,
                key_bytes=effective_key,
                sync_disk=True,
                update_external_anchor=True,
                sync_anchor=True,
            )
            if self._audit_degraded:
                return (
                    False,
                    verified_count,
                    self._last_audit_error or "External audit anchor check failed",
                )
            self._cached_seq = verified_count
            self._cached_hash = expected_prev
            self._cached_head_bytes = head_payload
            self._refresh_log_cache_metadata_locked()
            self._chain_initialized = True
            self._had_audit_log = True
            self._last_anchored_seq = verified_count
            self._pending_fsync = False
            self._pending_anchor_sync = False

        if verified_count < min_events:
            return (
                False,
                verified_count,
                f"Audit log has {verified_count} verified event(s), fewer than required minimum {min_events}",
            )
        return (True, verified_count, None)

    def verify_chain(self, *, min_events: int = 0) -> tuple[bool, int, str | None]:
        """Verify keyed HMAC-SHA256 hash-chain, monotonic seq, rule_id, and .head/external anchors."""
        try:
            with self._thread_lock:
                if (
                    not self.log_path.exists()
                    and not self._head_path.exists()
                    and not self._has_rotate_intent()
                ):
                    return self._verify_chain_locked(min_events=min_events)
                with self._acquire_log_lock():
                    return self._verify_chain_locked(min_events=min_events)
        except Exception as exc:
            return (False, 0, f"Audit chain verification error: {exc}")

    @staticmethod
    def _unique_rotated_backup_path(target: Path, stamp: str) -> Path:
        cand = target.parent / f"{target.name}.rotated-{stamp}.bak"
        idx = 1
        while cand.exists():
            cand = target.parent / f"{target.name}.rotated-{stamp}-{idx}.bak"
            idx += 1
        return cand

    def rotate(self, *, reason: str | None = None, force: bool = False) -> AuditRotateResult:
        """Archive existing/corrupt audit log + .head, reset external anchor, and start a fresh chain."""
        _ = force
        self._res.cancel_timer()
        archived_log: Path | None = None
        archived_head: Path | None = None
        archived_sha256: str | None = None
        archived_bytes = 0
        prev_ok = True
        prev_err: str | None = None

        with self._flush_lock, self._thread_lock:
            self._rotation_epoch += 1
            self._res.close_data_fds()
            with self._acquire_log_lock():
                stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
                intent_path: Path | None = None
                if self.enable_hash_chain:
                    state_dir_pre = self._refresh_state_dir_cache()
                    resolved_pre = self._get_resolved_anchor_path()
                    intent_path = self._rotate_intent_path(
                        state_dir_pre, resolved_pre
                    )
                    if intent_path.exists():
                        _, pre_ok, _, _, _ = (
                            self._try_recover_interrupted_rotate_locked(
                                resolved_path=resolved_pre
                            )
                        )
                        if not pre_ok and intent_path.exists():
                            corrupt_intent_bak = self._unique_rotated_backup_path(
                                intent_path, stamp
                            )
                            with contextlib.suppress(OSError):
                                intent_path.rename(corrupt_intent_bak)

                try:
                    prev_ok, _, prev_err = self._verify_chain_locked(min_events=0)
                except Exception as exc:
                    prev_ok = False
                    prev_err = str(exc)

                if self.log_path.exists():
                    raw_old = self.log_path.read_bytes()
                    archived_bytes = len(raw_old)
                    archived_sha256 = hashlib.sha256(raw_old).hexdigest()
                    archived_log = self._unique_rotated_backup_path(self.log_path, stamp)
                if self._head_path.exists():
                    archived_head = self._unique_rotated_backup_path(self._head_path, stamp)

                if self.enable_hash_chain:
                    state_dir = self._refresh_state_dir_cache()
                    anchors_path = state_dir / "audit_anchors.json"
                    sentinel_path = state_dir / ".audit_registry.init"
                    anchor_key = self._get_external_anchor_key(state_dir=state_dir)
                    resolved_path = self._get_resolved_anchor_path()
                    intent_path = self._rotate_intent_path(state_dir, resolved_path)
                    with exclusive_file_lock(anchors_path):
                        ext_seq, ext_hash, ext_ok, _ = (
                            self._get_external_anchor_entry_locked(
                                state_dir=state_dir,
                                resolved_path=resolved_path,
                                anchor_key=anchor_key,
                            )
                        )
                    intent_doc: dict[str, Any] = {
                        "version": "1.0",
                        "path": resolved_path,
                        "reason": reason or "operator_rotation",
                        "stamp": stamp,
                        "archived_log": (
                            str(archived_log) if archived_log is not None else None
                        ),
                        "archived_head": (
                            str(archived_head) if archived_head is not None else None
                        ),
                        "archived_sha256": archived_sha256,
                        "archived_bytes": archived_bytes,
                        "previous_chain_valid": prev_ok,
                        "previous_error": prev_err,
                        "expected_ext_seq": ext_seq if ext_ok else 0,
                        "expected_ext_hash": ext_hash if ext_ok else None,
                        "ext_anchor_corrupt": not ext_ok,
                    }
                    intent_doc["mac_sha256"] = self._compute_rotate_intent_mac(
                        intent_doc, anchor_key
                    )
                    if self._configured_key is not None:
                        intent_doc["op_mac_sha256"] = (
                            self._compute_rotate_intent_mac(
                                intent_doc, self._configured_key
                            )
                        )
                    intent_bytes = (
                        json.dumps(
                            intent_doc,
                            sort_keys=True,
                            indent=2,
                            ensure_ascii=False,
                        )
                        + "\n"
                    ).encode("utf-8")
                    atomic_write_bytes(intent_path, intent_bytes, sync=True)
                    with contextlib.suppress(OSError):
                        os.chmod(intent_path, 0o600)

                if archived_log is not None and self.log_path.exists():
                    self.log_path.rename(archived_log)

                if archived_head is not None and self._head_path.exists():
                    self._head_path.rename(archived_head)

                if self.enable_hash_chain:
                    with exclusive_file_lock(anchors_path):
                        anchors: dict[str, Any] = {}
                        if anchors_path.exists():
                            try:
                                anchors = self._read_external_anchors_locked(
                                    anchors_path, anchor_key
                                )
                            except Exception:
                                corrupt_anchor_bak = self._unique_rotated_backup_path(
                                    anchors_path, stamp
                                )
                                anchors_path.rename(corrupt_anchor_bak)
                                anchors = {}
                        norm_target = os.path.normcase(resolved_path)
                        for k in list(anchors.keys()):
                            if os.path.normcase(k) == norm_target:
                                del anchors[k]
                        self._sentinel_verified_dir = None
                        self._sentinel_reset_allowed = True
                        try:
                            self._compact_wal_and_write_anchors_locked(
                                state_dir=state_dir,
                                anchors=anchors,
                                anchor_key=anchor_key,
                                anchors_path=anchors_path,
                                sentinel_path=sentinel_path,
                                sync=True,
                                exclude_norm_path=norm_target,
                                corrupt_wal_backup_stamp=stamp,
                            )
                        finally:
                            self._sentinel_reset_allowed = False

                self._audit_degraded = False
                self._last_audit_error = None
                self._cached_corrupt = False
                self._chain_initialized = False
                self._had_audit_log = False
                self._cached_seq = 0
                self._cached_hash = _GENESIS_HASH
                self._cached_log_size = 0
                self._cached_file_mtime_ns = None
                self._cached_tail_offset = 0
                self._cached_tail_bytes = None
                self._cached_head_bytes = None
                self._cached_anchors_stat = None
                self._cached_wal_stat = None
                self._last_anchored_seq = 0
                self._pending_fsync = False
                self._pending_anchor_sync = False

                genesis_event = self._build_rotation_genesis_event(
                    reason=reason,
                    archived_log=archived_log,
                    archived_head=archived_head,
                    archived_sha256=archived_sha256,
                    archived_bytes=archived_bytes,
                    prev_ok=prev_ok,
                    prev_err=prev_err,
                )
                gen_key_bytes = (
                    self._get_effective_key() if self.enable_hash_chain else None
                )
                if not self._parent_ensured:
                    self.log_path.parent.mkdir(parents=True, exist_ok=True)
                    self._parent_ensured = True
                res = self._write_batch_locked(
                    [genesis_event],
                    prev_seq=0,
                    prev_hash=_GENESIS_HASH,
                    key_bytes=gen_key_bytes,
                    force_sync=True,
                )[0]
                if res.ok and intent_path is not None:
                    with contextlib.suppress(OSError):
                        intent_path.unlink(missing_ok=True)

            self._res.close_fds()

        if not res.ok:
            raise SchemaDriftError(
                f"Failed to initialize rotated audit chain: {res.error}",
                data={"path": str(self.log_path), "reason": "audit_rotate_failed"},
            )
        return AuditRotateResult(
            archived_log=archived_log,
            archived_head=archived_head,
            archived_sha256=archived_sha256,
            archived_bytes=archived_bytes,
            previous_chain_valid=prev_ok,
            previous_error=prev_err,
            genesis_seq=res.seq or 1,
            genesis_hash=self._cached_hash,
        )


_ORIG_GET_STATE_DIR = get_state_dir

__all__ = ["AuditEvent", "AuditLogger", "AuditRotateResult", "AuditWriteResult"]
