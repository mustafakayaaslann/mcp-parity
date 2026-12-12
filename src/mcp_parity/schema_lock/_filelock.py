"""Cross-platform exclusive file locking, atomic writes, and user-scoped integrity key helpers.

Security boundary note (R4):
The local anchor key stored in ``~/.mcp-parity/integrity.key`` (or ``MCP_PARITY_STATE_DIR``)
protects against unauthorized edits to workspace/project files, but is readable and forgeable
by any process running under the **same OS user**. Production deployments requiring protection
against same-OS-user tampering must set an external operator secret (e.g. ``MCP_PARITY_LOCK_KEY``
with ``--require-lock-key``) or verify lockfiles out-of-band in CI.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import re
import secrets
import sys
import threading
import time
import warnings
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from mcp_parity.errors import SchemaDriftError

if os.name == "nt":
    import msvcrt
else:  # pragma: no cover
    import fcntl

_THREAD_LOCK_STATE = threading.local()
_PATH_RLOCKS_GUARD = threading.Lock()
_PATH_RLOCKS: dict[str, threading.RLock] = {}
_FALLBACK_KEY_LOCK = threading.Lock()
_FALLBACK_KEY: bytes | None = None
_CACHED_ANCHOR_KEY: tuple[str, int, int, bytes] | None = None
_INIT_MARKER_DOMAIN = b"mcp-parity-integrity-init-v1"
_RESERVED_DOS_DEVICES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


def validate_safe_filesystem_path(target_path: Path | str) -> Path:
    """Reject Windows ADS streams, trailing dots/spaces, and reserved DOS device names."""
    raw_str = str(target_path)
    if not raw_str or not raw_str.strip() or "\x00" in raw_str:
        raise SchemaDriftError(
            f"Invalid filesystem path {raw_str!r}",
            data={"path": raw_str, "reason": "invalid_filesystem_path"},
        )
    drive, tail = os.path.splitdrive(raw_str)
    if (
        os.name != "nt"
        and not drive
        and len(raw_str) >= 2
        and raw_str[0].isalpha()
        and raw_str[1] == ":"
    ):
        drive, tail = raw_str[:2], raw_str[2:]
    if ":" in tail:
        raise SchemaDriftError(
            f"Windows alternate data stream (ADS) is not allowed in path '{raw_str}'",
            data={"path": raw_str, "reason": "invalid_windows_ads"},
        )
    for part in re.split(r"[\\/]+", tail):
        if not part or part in {".", ".."}:
            continue
        if part.endswith(".") or part.endswith(" "):
            raise SchemaDriftError(
                f"Trailing dot or space in path component {part!r} is not allowed ('{raw_str}')",
                data={"path": raw_str, "reason": "invalid_trailing_dot_or_space"},
            )
        stem = part.split(".", 1)[0].rstrip(" ").upper()
        if stem in _RESERVED_DOS_DEVICES:
            raise SchemaDriftError(
                f"Reserved DOS device name {part!r} is not allowed in path '{raw_str}'",
                data={"path": raw_str, "reason": "reserved_dos_device_name"},
            )
    return Path(raw_str)


def canonicalize_filesystem_path(target_path: Path | str) -> Path:
    """Validate and resolve a path via os.path.realpath (normalizing 8.3 names and symlinks)."""
    validated = validate_safe_filesystem_path(target_path)
    return Path(os.path.realpath(str(validated)))


def safe_compare_digest(a: Any, b: Any) -> bool:
    """Compare two str or bytes digests in constant time without raising TypeError on non-ASCII."""
    if isinstance(a, str) and isinstance(b, str):
        return hmac.compare_digest(
            a.encode("utf-8", errors="surrogatepass"),
            b.encode("utf-8", errors="surrogatepass"),
        )
    if isinstance(a, (bytes, bytearray)) and isinstance(b, (bytes, bytearray)):
        return hmac.compare_digest(bytes(a), bytes(b))
    return False


def _get_path_rlock(key: str) -> threading.RLock:
    with _PATH_RLOCKS_GUARD:
        lock = _PATH_RLOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PATH_RLOCKS[key] = lock
        return lock


def _held_locks() -> dict[str, int]:
    held = getattr(_THREAD_LOCK_STATE, "held", None)
    if held is None:
        held = {}
        _THREAD_LOCK_STATE.held = held
    return held


def normalize_anchor_path(target_path: Path) -> str:
    """Return a canonical, platform-case-normalized resolved path string for anchor registries."""
    return os.path.normcase(str(canonicalize_filesystem_path(target_path)))


@contextlib.contextmanager
def exclusive_file_lock(
    target_path: Path,
    timeout: float = 15.0,
    *,
    cleanup_on_release: bool = False,
) -> Iterator[None]:
    """Acquire a re-entrant per-thread and exclusive cross-process OS file lock for target_path."""
    resolved = canonicalize_filesystem_path(target_path)
    lock_path = resolved.parent / f"{resolved.name}.lock"
    key = os.path.normcase(str(lock_path))
    held = _held_locks()

    depth = held.get(key, 0)
    if depth > 0:
        held[key] = depth + 1
        try:
            yield
        finally:
            if held.get(key, 1) <= 1:
                held.pop(key, None)
            else:
                held[key] -= 1
        return

    effective_timeout = max(0.1, timeout)
    deadline = time.monotonic() + effective_timeout
    path_rlock = _get_path_rlock(key)
    if not path_rlock.acquire(timeout=effective_timeout):
        raise TimeoutError(f"Timed out waiting for thread file lock on '{lock_path}'")

    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_RDWR
        if os.name == "nt":
            fd = os.open(str(lock_path), flags, 0o600)
            locked = False
            try:
                while True:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(
                                f"Timed out waiting for exclusive file lock on '{lock_path}'"
                            ) from None
                        time.sleep(0.005)

                held[key] = 1
                try:
                    yield
                finally:
                    held.pop(key, None)
            finally:
                if locked:
                    with contextlib.suppress(OSError):
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                with contextlib.suppress(OSError):
                    os.close(fd)
                if cleanup_on_release or not resolved.exists():
                    with contextlib.suppress(OSError):
                        lock_path.unlink(missing_ok=True)
        else:  # pragma: no cover
            fd = -1
            locked = False
            while True:
                fd = os.open(str(lock_path), flags, 0o600)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fd_st = os.fstat(fd)
                    path_st = os.stat(str(lock_path))
                    if fd_st.st_ino == path_st.st_ino and fd_st.st_dev == path_st.st_dev:
                        locked = True
                        break
                    # Another holder unlinked lock_path before we verified inode; retry on new path.
                    with contextlib.suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    with contextlib.suppress(OSError):
                        os.close(fd)
                    fd = -1
                except BlockingIOError:
                    with contextlib.suppress(OSError):
                        os.close(fd)
                    fd = -1
                except FileNotFoundError:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    with contextlib.suppress(OSError):
                        os.close(fd)
                    fd = -1
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"Timed out waiting for exclusive file lock on '{lock_path}'"
                    )
                time.sleep(0.005)
            try:
                held[key] = 1
                try:
                    yield
                finally:
                    held.pop(key, None)
            finally:
                if locked and (cleanup_on_release or not resolved.exists()):
                    with contextlib.suppress(OSError):
                        fd_st = os.fstat(fd)
                        path_st = os.stat(str(lock_path))
                        if fd_st.st_ino == path_st.st_ino and fd_st.st_dev == path_st.st_dev:
                            lock_path.unlink(missing_ok=True)
                if locked:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
                if fd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(fd)
    finally:
        path_rlock.release()


_DEFAULT_EXCLUSIVE_FILE_LOCK = exclusive_file_lock


def atomic_write_bytes(path: Path, payload: bytes, *, sync: bool = True) -> None:
    """Atomically write bytes via sibling temp file, optional fsync, and os.replace."""
    resolved = canonicalize_filesystem_path(path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        for attempt in range(8):
            candidate = resolved.parent / f".{resolved.name}.{secrets.token_hex(6)}.tmp"
            try:
                tmp_fd = os.open(
                    str(candidate),
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0),
                    0o600,
                )
                tmp_path = candidate
                break
            except FileExistsError:
                if attempt == 7:
                    raise
        if tmp_path is None:
            raise RuntimeError("internal invariant violated: tmp_path is not None")
        with os.fdopen(tmp_fd, "wb") as tmp_fh:
            tmp_fh.write(payload)
            tmp_fh.flush()
            if sync:
                os.fsync(tmp_fh.fileno())

        # Retry briefly on transient Windows sharing violations during concurrent reads.
        for attempt in range(12):
            try:
                os.replace(tmp_path, resolved)
                break
            except PermissionError:
                if attempt == 11:
                    raise
                time.sleep(0.01 * min(attempt + 1, 10))
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def get_state_dir() -> Path:
    """Return user-scoped mcp-parity integrity state directory (honoring MCP_PARITY_STATE_DIR)."""
    override = os.environ.get("MCP_PARITY_STATE_DIR", "").strip()
    if override:
        return Path(override)
    return Path.home() / ".mcp-parity"


def get_or_create_local_anchor_key(
    *, fail_closed: bool = True, state_dir: Path | None = None
) -> bytes:
    """Return a persistent 32-byte user-scoped HMAC key for local anchor/audit integrity."""
    global _FALLBACK_KEY, _CACHED_ANCHOR_KEY
    resolved_dir = state_dir if state_dir is not None else get_state_dir()
    key_path = resolved_dir / "integrity.key"

    try:
        with exclusive_file_lock(key_path):
            if key_path.exists():
                try:
                    raw = key_path.read_text(encoding="utf-8").strip()
                    if len(raw) < 64:
                        raise ValueError("integrity key shorter than 64 hex chars")
                    key_bytes = bytes.fromhex(raw[:64])
                    if len(key_bytes) != 32:
                        raise ValueError("integrity key decoded length != 32 bytes")
                except (UnicodeDecodeError, ValueError) as exc:
                    raise SchemaDriftError(
                        f"Corrupt local integrity key file '{key_path}': {exc}. "
                        f"Fix permissions or restore/remove '{key_path}' and re-pin "
                        f"(or point MCP_PARITY_STATE_DIR to a writable directory), "
                        f"or set MCP_PARITY_LOCK_KEY (>=32 bytes).",
                        data={"path": str(key_path), "reason": "corrupt_integrity_key"},
                    ) from exc
                if fail_closed:
                    probe_path = key_path.parent / f".integrity.probe.{secrets.token_hex(8)}.tmp"
                    probe_fd = os.open(
                        str(probe_path),
                        os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_BINARY", 0),
                        0o600,
                    )
                    try:
                        os.close(probe_fd)
                    finally:
                        with contextlib.suppress(OSError):
                            probe_path.unlink(missing_ok=True)
                with contextlib.suppress(OSError):
                    st_loaded = key_path.stat()
                    norm_loaded = normalize_anchor_path(key_path)
                    with _FALLBACK_KEY_LOCK:
                        _CACHED_ANCHOR_KEY = (
                            norm_loaded,
                            st_loaded.st_mtime_ns,
                            st_loaded.st_size,
                            key_bytes,
                        )
                return key_bytes

            new_key = secrets.token_bytes(32)
            atomic_write_bytes(key_path, (new_key.hex() + "\n").encode("ascii"))
            with contextlib.suppress(OSError):
                os.chmod(key_path, 0o600)
            with contextlib.suppress(OSError):
                st_new = key_path.stat()
                norm_new = normalize_anchor_path(key_path)
                with _FALLBACK_KEY_LOCK:
                    _CACHED_ANCHOR_KEY = (
                        norm_new,
                        st_new.st_mtime_ns,
                        st_new.st_size,
                        new_key,
                    )
            return new_key
    except (OSError, TimeoutError) as exc:
        if fail_closed:
            raise SchemaDriftError(
                f"Unable to access or persist local integrity key '{key_path}': {exc}. "
                f"Fix permissions on '{resolved_dir}' and '{key_path}' "
                f"(or point MCP_PARITY_STATE_DIR to a writable directory), "
                f"or set MCP_PARITY_LOCK_KEY (>=32 bytes).",
                data={"path": str(key_path), "reason": "integrity_key_io_error"},
            ) from exc
        warn_msg = (
            f"SECURITY WARNING: Unable to persist local integrity key '{key_path}' ({exc}); "
            "using ephemeral fallback key (local integrity anchors will not persist across restarts)."
        )
        warnings.warn(warn_msg, UserWarning, stacklevel=2)
        with contextlib.suppress(OSError):
            print(f"[MCP-PARITY WARNING] {warn_msg}", file=sys.stderr)
        with _FALLBACK_KEY_LOCK:
            if _FALLBACK_KEY is None:
                _FALLBACK_KEY = secrets.token_bytes(32)
            return _FALLBACK_KEY


def derive_domain_key(root_key: bytes, domain: bytes) -> bytes:
    """Derive a domain-separated 32-byte HMAC subkey."""
    return hmac.new(root_key, domain, hashlib.sha256).digest()


def _compute_subsystem_init_mac(root_key: bytes, subsystem: str) -> str:
    init_key = derive_domain_key(root_key, _INIT_MARKER_DOMAIN)
    return hmac.new(init_key, f"init:{subsystem}".encode("ascii"), hashlib.sha256).hexdigest()


def record_integrity_subsystem_init(
    subsystem: str, *, fail_closed: bool = True, state_dir: Path | None = None
) -> None:
    """Persist an authenticated initialization marker for ``subsystem`` inside ``integrity.key``."""
    global _CACHED_ANCHOR_KEY
    resolved_dir = state_dir if state_dir is not None else get_state_dir()
    root_key = get_or_create_local_anchor_key(fail_closed=fail_closed, state_dir=resolved_dir)
    key_path = resolved_dir / "integrity.key"
    expected_mac = _compute_subsystem_init_mac(root_key, subsystem)
    prefix = f"{subsystem}_init="
    try:
        with exclusive_file_lock(key_path):
            if not key_path.exists():
                lines = [root_key.hex()]
            else:
                raw_text = key_path.read_text(encoding="utf-8")
                lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
                if not lines:
                    lines = [root_key.hex()]
                for ln in lines[1:]:
                    if ln.startswith(prefix) and safe_compare_digest(ln[len(prefix) :], expected_mac):
                        return
                lines = [lines[0], *[ln for ln in lines[1:] if not ln.startswith(prefix)]]
            lines.append(f"{prefix}{expected_mac}")
            atomic_write_bytes(
                key_path,
                ("\n".join(lines) + "\n").encode("ascii"),
                sync=False,
            )
            with contextlib.suppress(OSError):
                os.chmod(key_path, 0o600)
            with contextlib.suppress(OSError):
                st_upd = key_path.stat()
                norm_upd = normalize_anchor_path(key_path)
                with _FALLBACK_KEY_LOCK:
                    _CACHED_ANCHOR_KEY = (
                        norm_upd,
                        st_upd.st_mtime_ns,
                        st_upd.st_size,
                        root_key,
                    )
    except (OSError, TimeoutError) as exc:
        if fail_closed:
            raise SchemaDriftError(
                f"Unable to record initialization marker in '{key_path}': {exc}. "
                f"Fix permissions on '{resolved_dir}' and '{key_path}' "
                f"(or point MCP_PARITY_STATE_DIR to a writable directory), "
                f"or set MCP_PARITY_LOCK_KEY (>=32 bytes).",
                data={"path": str(key_path), "reason": "integrity_key_io_error"},
            ) from exc


def has_integrity_subsystem_init(
    subsystem: str, *, state_dir: Path | None = None
) -> bool:
    """Return True if ``integrity.key`` carries a valid MAC initialization marker for ``subsystem``."""
    resolved_dir = state_dir if state_dir is not None else get_state_dir()
    key_path = resolved_dir / "integrity.key"
    if not key_path.exists():
        return False
    prefix = f"{subsystem}_init="
    try:
        with exclusive_file_lock(key_path):
            if not key_path.exists():
                return False
            raw_text = key_path.read_text(encoding="utf-8")
            lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
            if not lines or len(lines[0]) < 64:
                return False
            root_key = bytes.fromhex(lines[0][:64])
            if len(root_key) != 32:
                return False
            expected_mac = _compute_subsystem_init_mac(root_key, subsystem)
            return any(
                ln.startswith(prefix) and safe_compare_digest(ln[len(prefix) :], expected_mac)
                for ln in lines[1:]
            )
    except (OSError, TimeoutError, UnicodeDecodeError, ValueError):
        return False


__all__ = [
    "atomic_write_bytes",
    "canonicalize_filesystem_path",
    "derive_domain_key",
    "exclusive_file_lock",
    "get_or_create_local_anchor_key",
    "get_state_dir",
    "has_integrity_subsystem_init",
    "normalize_anchor_path",
    "record_integrity_subsystem_init",
    "safe_compare_digest",
    "validate_safe_filesystem_path",
]
