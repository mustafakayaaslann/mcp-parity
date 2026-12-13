"""Windows-safe binary UTF-8 stdio JSON-RPC 2.0 wrapper with sanitized env & Kill-Switch."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import io
import json
import os
import re
import secrets
import select
import shutil
import signal
import stat
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any


from mcp_parity import __version__
from mcp_parity.config import PinMode, ShieldConfig
from mcp_parity.engine.models import EngineVerdict, RiskAction, ScanTarget
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.env_allowlist import (
    _ENV_VAR_IDENT_RE,  # noqa: F401 (re-exported; tests import it from here)
    _SAFE_OS_ENV_KEYS_UPPER,  # noqa: F401 (re-exported; tests import it from here)
    _env_get_case_insensitive,
    build_sanitized_env,
    is_dangerous_injector_env_var,
    is_secret_env_var_name,
    looks_like_secret_env_value,
)
from mcp_parity.errors import (
    CanaryLeakError,
    HeaderMismatchError,
    JsonRpcErrorCode,
    PolicyViolationError,
    SchemaDriftError,
    SessionHaltedError,
    ShieldError,
    ShieldErrorAction,
    ShieldErrorReason,
)
from mcp_parity.protocol.headers import (
    # --- [H] başlangıç ---
    HeaderBodyValidator,
    # --- [H] bitiş ---
    LEGACY_PROTOCOL_VERSION,
    MODERN_PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
)
from mcp_parity.protocol.jsonrpc import (
    JsonRpcId,
    JsonRpcNotification,
    JsonRpcRequest,
    JsonRpcResponse,
    parse_json_strict,
    parse_jsonrpc_payload,
)
from mcp_parity.schema_lock.manager import DriftItem, SchemaLockManager
# --- [E] başlangıç ---
from mcp_parity.telemetry.audit_log import AuditLogger, AuditWriteResult
# --- [E] bitiş ---
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.base import (
    BatchItemContext,
    STRICT_PIN_GATED_METHODS,
    TransportDirection,
    build_minimal_server_policy_error,
    build_verdict_shield_error,
    check_strict_server_pin_gate,
    contains_canary_token,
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
    is_audit_degraded_result,
    is_entry_pinned_async,
    make_audit_degraded_error,
    bind_prompt_get_arguments,
    reset_audit_protocol_version,
    safe_console_print,
    safe_render_schema_drift_diff,
    report_arg_network_hints,
    safe_render_verdict_alert,
    sanitize_console_text,
    set_audit_protocol_version,
    validate_and_scan_catalog_sync,
    verify_schema_catalog_response,
    verify_tool_call_allowed_async,
)

_StrictIdKey = tuple[type, JsonRpcId]


def _make_strict_id_key(value: Any) -> _StrictIdKey | None:
    if value is None or isinstance(value, bool) or not isinstance(value, (str, int)):
        return None
    return (type(value), value)


def _which_windows_with_pathext(
    prog: str,
    *,
    path_val: str | None,
    pathext_val: str,
) -> str | None:
    exts = [ext.strip() for ext in pathext_val.split(";") if ext.strip()]
    exts_normalized = [ext if ext.startswith(".") else f".{ext}" for ext in exts]
    prog_lower = prog.lower()
    has_known_ext = any(prog_lower.endswith(ext.lower()) for ext in exts_normalized)
    candidates_suffix = [""] if has_known_ext else [*exts_normalized, ""]

    has_dir = bool(os.path.dirname(prog))
    if has_dir:
        for sfx in candidates_suffix:
            cand = f"{prog}{sfx}"
            if os.path.isfile(cand):
                return cand
        return None

    search_dirs = [d for d in (path_val or "").split(os.pathsep) if d]
    for directory in search_dirs:
        clean_dir = directory.strip().strip('"')
        if not clean_dir or clean_dir in (".", ".\\", "./") or clean_dir.rstrip("/\\") == "." or os.path.normpath(clean_dir) == ".":
            continue
        for sfx in candidates_suffix:
            cand = os.path.join(clean_dir, f"{prog}{sfx}")
            if os.path.isfile(cand):
                return cand
    return None


def resolve_subprocess_command(
    command: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
) -> list[str]:
    """Resolve bare executable and Windows .cmd/.bat shim names using PATH and PATHEXT."""
    if not command:
        raise ValueError("Subprocess command must not be empty")
    parts = [str(part) for part in command]
    prog = parts[0]
    if not prog:
        raise ValueError("Executable name in subprocess command must not be empty")

    source_env: Mapping[str, str] = env if env is not None else os.environ
    if os.path.dirname(prog) and os.path.isfile(prog):
        return parts
    path_val = _env_get_case_insensitive(source_env, "PATH")

    if sys.platform == "win32":
        pathext_val = (
            _env_get_case_insensitive(source_env, "PATHEXT")
            or _env_get_case_insensitive(os.environ, "PATHEXT")
            or ".COM;.EXE;.BAT;.CMD"
        )
        resolved = _which_windows_with_pathext(
            prog, path_val=path_val, pathext_val=pathext_val
        )
    else:
        search_dirs = [
            clean_dir
            for raw_dir in (path_val or "").split(os.pathsep)
            for clean_dir in (raw_dir.strip().strip('"'),)
            if clean_dir
            and clean_dir not in (".", "./", ".\\")
            and clean_dir.rstrip("/\\") != "."
            and os.path.normpath(clean_dir) != "."
        ]
        resolved = (
            shutil.which(prog, path=os.pathsep.join(search_dirs)) if search_dirs else None
        )

    if resolved is not None:
        return [resolved, *parts[1:]]
    return parts


_BATBADBUT_EXE_FORBIDDEN = frozenset('&|<>^%!\r\n"')
_BATBADBUT_ARG_FORBIDDEN = frozenset('&|<>^%!()\r\n"')


def prepare_safe_subprocess_argv(
    resolved_argv: Sequence[str],
    env: Mapping[str, str] | None = None,
) -> list[str]:
    """Validate resolved subprocess argv and harden Windows .cmd/.bat execution."""
    del env
    if not resolved_argv:
        raise ValueError("Subprocess command must not be empty")
    parts = [str(part) for part in resolved_argv]
    if not parts[0]:
        raise ValueError("Executable name in subprocess command must not be empty")
    for idx, part in enumerate(parts):
        if "\x00" in part:
            raise ValueError(f"Subprocess argv[{idx}] contains embedded NUL byte")
    exe = parts[0]
    if not os.path.dirname(exe):
        raise FileNotFoundError(f"Executable not found on PATH: {exe}")
    if sys.platform == "win32":
        exe_stripped = exe.rstrip(" .")
        if exe_stripped != exe:
            raise ValueError(
                f"Windows executable path must not end with trailing dot or space: {exe!r}"
            )
        if exe_stripped.lower().endswith((".cmd", ".bat")):
            exe_path = Path(exe)
            base_lower = exe_path.name.lower()
            if base_lower in ("npx.cmd", "npm.cmd"):
                cli_name = "npx-cli.js" if base_lower == "npx.cmd" else "npm-cli.js"
                node_exe = exe_path.parent / "node.exe"
                cli_js = exe_path.parent / "node_modules" / "npm" / "bin" / cli_name
                if node_exe.is_file() and cli_js.is_file():
                    return [str(node_exe), str(cli_js), *parts[1:]]
            if any(ch in _BATBADBUT_EXE_FORBIDDEN for ch in exe):
                raise ValueError(
                    f"Windows batch executable path contains unsafe shell metacharacters: {exe!r}"
                )
            for idx, arg in enumerate(parts[1:], start=1):
                if any(ch in _BATBADBUT_ARG_FORBIDDEN for ch in arg):
                    raise ValueError(
                        f"Windows batch argument argv[{idx}] contains unsafe cmd.exe metacharacters"
                    )
    return parts


_INSPECT_SUPPORTS_IS_PAGINATED_PAGE = (
    "is_paginated_page" in inspect.signature(inspect_inbound_rpc_bytes).parameters
)
_BATCH_CTX_SUPPORTS_IS_PAGINATED_PAGE = (
    "is_paginated_page" in inspect.signature(BatchItemContext).parameters
)


@dataclass(frozen=True, slots=True)
class _PendingRequest:
    req_id: JsonRpcId
    method: str
    target_name: str | None = None
    # --- [H] başlangıç ---
    declared_protocol_version: str | None = None
    # --- [H] bitiş ---
    is_paginated_page: bool = False
    prompt_arguments: dict[str, Any] | None = None


def _set_windows_binary_mode(stream: Any) -> None:
    if sys.platform != "win32":
        return
    try:
        import msvcrt

        msvcrt.setmode(stream.fileno(), os.O_BINARY)
    except (AttributeError, OSError, io.UnsupportedOperation, ValueError):
        pass


if sys.platform == "win32":
    import ctypes
    import ctypes.wintypes as _wt
    import msvcrt as _msvcrt

    _FILE_TYPE_DISK = 0x0001
    _FILE_TYPE_CHAR = 0x0002
    _FILE_TYPE_PIPE = 0x0003
    _WAIT_OBJECT_0 = 0x00000000

    _JOB_OBJECT_BASIC_ACCOUNTING_INFO_CLASS = 1
    _JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS = 9
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _CREATE_SUSPENDED = 0x00000004
    _PROCESS_TERMINATE = 0x0001
    _PROCESS_SET_QUOTA = 0x0100
    _PROCESS_SUSPEND_RESUME = 0x0800

    class _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("TotalUserTime", ctypes.c_int64),
            ("TotalKernelTime", ctypes.c_int64),
            ("ThisPeriodTotalUserTime", ctypes.c_int64),
            ("ThisPeriodTotalKernelTime", ctypes.c_int64),
            ("TotalPageFaultCount", _wt.DWORD),
            ("TotalProcesses", _wt.DWORD),
            ("ActiveProcesses", _wt.DWORD),
            ("TotalTerminatedProcesses", _wt.DWORD),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", _wt.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", _wt.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", _wt.DWORD),
            ("SchedulingClass", _wt.DWORD),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _k32.GetFileType.argtypes = [_wt.HANDLE]
    _k32.GetFileType.restype = _wt.DWORD

    _k32.PeekNamedPipe.argtypes = [
        _wt.HANDLE,
        _wt.LPVOID,
        _wt.DWORD,
        ctypes.POINTER(_wt.DWORD),
        ctypes.POINTER(_wt.DWORD),
        ctypes.POINTER(_wt.DWORD),
    ]
    _k32.PeekNamedPipe.restype = _wt.BOOL

    _k32.GetConsoleMode.argtypes = [_wt.HANDLE, ctypes.POINTER(_wt.DWORD)]
    _k32.GetConsoleMode.restype = _wt.BOOL

    _k32.WaitForSingleObject.argtypes = [_wt.HANDLE, _wt.DWORD]
    _k32.WaitForSingleObject.restype = _wt.DWORD

    _k32.CreateJobObjectW.argtypes = [_wt.LPVOID, _wt.LPCWSTR]
    _k32.CreateJobObjectW.restype = _wt.HANDLE

    _k32.SetInformationJobObject.argtypes = [_wt.HANDLE, ctypes.c_int, _wt.LPVOID, _wt.DWORD]
    _k32.SetInformationJobObject.restype = _wt.BOOL

    _k32.QueryInformationJobObject.argtypes = [
        _wt.HANDLE,
        ctypes.c_int,
        _wt.LPVOID,
        _wt.DWORD,
        ctypes.POINTER(_wt.DWORD),
    ]
    _k32.QueryInformationJobObject.restype = _wt.BOOL

    _k32.AssignProcessToJobObject.argtypes = [_wt.HANDLE, _wt.HANDLE]
    _k32.AssignProcessToJobObject.restype = _wt.BOOL

    _k32.TerminateJobObject.argtypes = [_wt.HANDLE, _wt.UINT]
    _k32.TerminateJobObject.restype = _wt.BOOL

    _k32.TerminateProcess.argtypes = [_wt.HANDLE, _wt.UINT]
    _k32.TerminateProcess.restype = _wt.BOOL

    _k32.OpenProcess.argtypes = [_wt.DWORD, _wt.BOOL, _wt.DWORD]
    _k32.OpenProcess.restype = _wt.HANDLE

    _k32.CloseHandle.argtypes = [_wt.HANDLE]
    _k32.CloseHandle.restype = _wt.BOOL

    _ntdll = ctypes.WinDLL("ntdll")
    _ntdll.NtResumeProcess.argtypes = [_wt.HANDLE]
    _ntdll.NtResumeProcess.restype = ctypes.c_long


def _resume_win32_process(proc: asyncio.subprocess.Process) -> None:
    """Resume a Win32 subprocess created with CREATE_SUSPENDED after Job Object assignment."""
    if sys.platform != "win32":
        return
    transport = getattr(proc, "_transport", None)
    inner_popen = getattr(transport, "_proc", None)
    raw_handle = getattr(inner_popen, "_handle", None)
    if raw_handle is not None:
        try:
            handle_val = int(raw_handle)
        except (TypeError, ValueError):
            handle_val = 0
        if handle_val > 0:
            status = int(_ntdll.NtResumeProcess(handle_val))
            if status != 0:
                raise OSError(
                    f"NtResumeProcess failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}"
                )
            return

    if not proc.pid or proc.pid <= 0:
        raise OSError("Cannot resume suspended Win32 subprocess without handle or PID")
    opened = _k32.OpenProcess(_PROCESS_SUSPEND_RESUME, False, proc.pid)
    if not opened:
        err = ctypes.get_last_error()
        raise OSError(err, f"OpenProcess(PROCESS_SUSPEND_RESUME) failed for PID {proc.pid}")
    try:
        status = int(_ntdll.NtResumeProcess(int(opened)))
        if status != 0:
            raise OSError(
                f"NtResumeProcess failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}"
            )
    finally:
        _k32.CloseHandle(opened)


class _Win32JobObject:
    """Win32 Job Object ensuring child and grandchild trees terminate on Kill-Switch."""

    def __init__(self) -> None:
        self._handle: int | None = None
        if sys.platform != "win32":
            return
        job = _k32.CreateJobObjectW(None, None)
        if not job:
            return
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = _k32.SetInformationJobObject(
            job,
            _JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            _k32.CloseHandle(job)
            return
        self._handle = int(job)

    def _assign_pid(self, pid: int) -> bool:
        if sys.platform != "win32" or self._handle is None or pid <= 0:
            return False
        proc_handle = _k32.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, pid)
        if not proc_handle:
            return False
        try:
            return bool(_k32.AssignProcessToJobObject(self._handle, proc_handle))
        finally:
            _k32.CloseHandle(proc_handle)

    def assign_process_tree(self, proc: asyncio.subprocess.Process) -> None:
        if sys.platform != "win32" or self._handle is None:
            return
        assigned = False
        transport = getattr(proc, "_transport", None)
        inner_popen = getattr(transport, "_proc", None)
        raw_handle = getattr(inner_popen, "_handle", None)
        if isinstance(raw_handle, int) and int(raw_handle) > 0:
            with contextlib.suppress(Exception):
                assigned = bool(_k32.AssignProcessToJobObject(self._handle, int(raw_handle)))
        if not assigned and proc.pid:
            assigned = self._assign_pid(proc.pid)
        if not assigned:
            if isinstance(raw_handle, int) and int(raw_handle) > 0:
                with contextlib.suppress(Exception):
                    _k32.TerminateProcess(int(raw_handle), 1)
            with contextlib.suppress(Exception):
                proc.kill()
            raise OSError(
                f"Failed to assign subprocess PID {getattr(proc, 'pid', None)} to Win32 Job Object"
            )

    async def terminate_and_wait(self, timeout_sec: float = 1.0) -> None:
        if sys.platform != "win32" or self._handle is None:
            return
        handle = self._handle
        self._handle = None
        try:
            with contextlib.suppress(Exception):
                _k32.TerminateJobObject(handle, 1)
            acct = _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
            loops = max(1, int(timeout_sec / 0.005))
            for _ in range(loops):
                ok = _k32.QueryInformationJobObject(
                    handle,
                    _JOB_OBJECT_BASIC_ACCOUNTING_INFO_CLASS,
                    ctypes.byref(acct),
                    ctypes.sizeof(acct),
                    None,
                )
                if not ok or int(acct.ActiveProcesses) == 0:
                    break
                await asyncio.sleep(0.005)
        finally:
            with contextlib.suppress(Exception):
                _k32.CloseHandle(handle)

    def terminate_and_close(self) -> None:
        if sys.platform != "win32" or self._handle is None:
            return
        handle = self._handle
        self._handle = None
        with contextlib.suppress(Exception):
            _k32.TerminateJobObject(handle, 1)
        with contextlib.suppress(Exception):
            _k32.CloseHandle(handle)


async def _pump_win32_stdin_fd(
    dup_fd: int,
    reader: asyncio.StreamReader,
    stop_event: asyncio.Event,
) -> None:
    """Non-blocking Windows fd-0 pump avoiding sys.stdin BufferedReader locks."""
    fd_closed = False
    try:
        handle = _msvcrt.get_osfhandle(dup_fd)
        file_type = _k32.GetFileType(handle)

        if file_type == _FILE_TYPE_DISK:
            while not stop_event.is_set():
                chunk = os.read(dup_fd, 65536)
                if not chunk:
                    break
                reader.feed_data(chunk)
                await asyncio.sleep(0)
            return

        if file_type == _FILE_TYPE_CHAR:
            mode = _wt.DWORD(0)
            is_console = bool(_k32.GetConsoleMode(handle, ctypes.byref(mode)))
            if not is_console:
                chunk = os.read(dup_fd, 4096)
                if chunk:
                    reader.feed_data(chunk)
                return
            idle_ticks = 0
            while not stop_event.is_set():
                wait_rc = _k32.WaitForSingleObject(handle, 0)
                if wait_rc == _WAIT_OBJECT_0:
                    chunk = os.read(dup_fd, 4096)
                    if not chunk:
                        break
                    reader.feed_data(chunk)
                    idle_ticks = 0
                    await asyncio.sleep(0)
                    continue
                delay = 0.002 if idle_ticks < 20 else 0.005
                idle_ticks += 1
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=delay)
                    break
                except TimeoutError:
                    pass
            return

        # Default / _FILE_TYPE_PIPE: non-blocking PeekNamedPipe readiness check
        avail = _wt.DWORD(0)
        idle_ticks = 0
        burst_reads = 0
        while not stop_event.is_set():
            ok = _k32.PeekNamedPipe(handle, None, 0, None, ctypes.byref(avail), None)
            if not ok:
                break
            n_avail = int(avail.value)
            if n_avail > 0:
                chunk = os.read(dup_fd, min(n_avail, 65536))
                if not chunk:
                    break
                reader.feed_data(chunk)
                idle_ticks = 0
                burst_reads += 1
                if burst_reads >= 4:
                    burst_reads = 0
                    await asyncio.sleep(0)
                continue

            burst_reads = 0
            delay = 0.001 if idle_ticks < 25 else 0.004
            idle_ticks += 1
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=delay)
                break
            except TimeoutError:
                pass
    except asyncio.CancelledError:
        raise
    except OSError:
        pass
    finally:
        if not fd_closed:
            fd_closed = True
            with contextlib.suppress(OSError):
                os.close(dup_fd)
        with contextlib.suppress(Exception):
            if not reader.at_eof():
                reader.feed_eof()


async def _pump_posix_regular_stdin(
    dup_fd: int,
    reader: asyncio.StreamReader,
    stop_event: asyncio.Event,
) -> None:
    """Async chunked pump for POSIX regular-file stdin (unsupported by connect_read_pipe)."""
    fd_closed = False
    try:
        while not stop_event.is_set():
            chunk = os.read(dup_fd, 65536)
            if not chunk:
                break
            reader.feed_data(chunk)
            await asyncio.sleep(0)
    except asyncio.CancelledError:
        raise
    except OSError:
        pass
    finally:
        if not fd_closed:
            fd_closed = True
            with contextlib.suppress(OSError):
                os.close(dup_fd)
        with contextlib.suppress(Exception):
            if not reader.at_eof():
                reader.feed_eof()


def _sync_stdout_write(encoded: bytes) -> None:
    """Synchronous UTF-8 binary write to process stdout (executed inside _stdout_executor)."""
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(encoded)
        buf.flush()
    else:
        sys.stdout.write(encoded.decode("utf-8"))
        sys.stdout.flush()


class _DeferredTelemetryConsole:
    def __init__(self, ops: list[Callable[[], None]], real_sink: RichTelemetrySink | None) -> None:
        self._ops = ops
        self._sink = real_sink

    def print(self, *args: Any, **kwargs: Any) -> None:
        sink = self._sink
        if sink is None:
            return
        self._ops.append(lambda: sink.console.print(*args, **kwargs))


class _DeferredTelemetrySink:
    """Buffers Rich telemetry calls until after audit logging, client error flush, and Kill-Switch."""

    def __init__(self, sink: RichTelemetrySink | None) -> None:
        self._sink = sink
        self._ops: list[Callable[[], None]] = []
        self.console = _DeferredTelemetryConsole(self._ops, sink)

    def render_schema_drift_diff(self, server_id: str, drifts: Sequence[Any]) -> None:
        sink = self._sink
        if sink is None:
            return
        drifts_copy = list(drifts)
        self._ops.append(lambda: sink.render_schema_drift_diff(server_id, drifts_copy))

    def render_verdict_alert(self, server_id: str, verdict: Any) -> None:
        sink = self._sink
        if sink is None:
            return
        self._ops.append(lambda: sink.render_verdict_alert(server_id, verdict))

    def flush(self) -> None:
        ops = list(self._ops)
        self._ops.clear()
        for op in ops:
            # Deferred telemetry op, display only; one failure must not drop the rest.
            with contextlib.suppress(Exception):
                op()


class StdioShieldWrapper:
    """Bidirectional non-blocking JSON-RPC 2.0 security wrapper for stdio MCP subprocesses."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        server_id: str,
        config: ShieldConfig,
        schema_lock: SchemaLockManager,
        pipeline: SanitizerPipeline,
        telemetry: RichTelemetrySink,
        audit: AuditLogger,
    ) -> None:
        if not command:
            raise ValueError("StdioShieldWrapper requires a non-empty subprocess command")
        self._command = [str(part) for part in command]
        self.server_id = server_id
        self.config = config
        self.schema_lock = schema_lock
        self.pipeline = pipeline
        self.telemetry = telemetry
        self.audit = audit

        self._endpoint_or_cmd = " ".join(self._command)
        self._proc: asyncio.subprocess.Process | None = None
        self._job_object: _Win32JobObject | None = None
        self._posix_pgid: int | None = None
        self._received_posix_signal: int | None = None
        self._killed = False
        self._tripped = False
        self._kill_executed = False
        self._kill_switch_done = False
        self._kill_error_flushed = False
        self._kill_lock = asyncio.Lock()
        self._stdin_stop_event = asyncio.Event()
        self._external_client_stdin = False
        self._canary_token: str | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._session_protocol_version: str | None = None
        # --- [H] başlangıç ---
        self._handshake_completed: bool = False
        self._logged_protocol_eras: set[str] = set()
        # --- [H] bitiş ---
        bind_fn = getattr(self.schema_lock, "bind_transport_discovery", None)
        if callable(bind_fn):
            bind_fn(
                discover_tools_fn=self._sync_discover_tools_from_worker,
                sanitize_tools_fn=self._sanitize_tools_catalog_sync,
                endpoint_or_cmd=self._command,
                stdio=True,
            )
        self._pending: dict[_StrictIdKey, _PendingRequest] = {}
        self._pending_pin_events: dict[_StrictIdKey, asyncio.Event] = {}
        self._internal_probes: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._suppressed_ids: set[_StrictIdKey] = set()
        self._probe_seq = 0
        self._proc_stdin_lock = asyncio.Lock()
        self._client_stdout_lock = asyncio.Lock()
        self._client_stdout: asyncio.StreamWriter | None = None
        self._stdout_executor: ThreadPoolExecutor | None = None
        self._client_in_task: asyncio.Task[Any] | None = None
        self._client_in_reading: bool = False
        self._stdin_feed_task: asyncio.Task[Any] | None = None
        self._stdin_cleanup: Callable[[], None] | None = None
        self._pump_tasks: list[asyncio.Task[Any]] = []

    def _ensure_stdout_executor(self) -> ThreadPoolExecutor:
        if self._stdout_executor is None:
            self._stdout_executor = ThreadPoolExecutor(
                max_workers=1, thread_name_prefix="parity-stdio-out"
            )
        return self._stdout_executor

    def _signal_posix_pgid(self, sig: int) -> None:
        if (
            sys.platform == "win32"
            or os.name == "nt"
            or self._posix_pgid is None
            or not hasattr(os, "killpg")
        ):
            return
        if hasattr(os, "getpgrp") and self._posix_pgid == os.getpgrp():
            return
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            os.killpg(self._posix_pgid, sig)

    async def _write_to_client(
        self, payload: dict[str, Any] | list[dict[str, Any]]
    ) -> None:
        encoded = dumps_utf8_safe(payload) + b"\n"
        async with self._client_stdout_lock:
            try:
                if self._client_stdout is not None:
                    self._client_stdout.write(encoded)
                    await self._client_stdout.drain()
                else:
                    loop = asyncio.get_running_loop()
                    await loop.run_in_executor(
                        self._ensure_stdout_executor(), _sync_stdout_write, encoded
                    )
            except (BrokenPipeError, ConnectionResetError, OSError, RuntimeError):
                pass

    async def _flush_client_payload_shielded(
        self, payload: dict[str, Any] | list[dict[str, Any]]
    ) -> bool:
        """Write and flush terminal client error with a 0.5s bound so wedged pipes never block Kill-Switch."""
        was_cancelled = False
        encoded = dumps_utf8_safe(payload) + b"\n"
        started_write = False

        async def _do_write() -> None:
            nonlocal started_write
            async with self._client_stdout_lock:
                try:
                    started_write = True
                    if self._client_stdout is not None:
                        self._client_stdout.write(encoded)
                        await self._client_stdout.drain()
                    else:
                        loop = asyncio.get_running_loop()
                        await loop.run_in_executor(
                            self._ensure_stdout_executor(), _sync_stdout_write, encoded
                        )
                except (BrokenPipeError, ConnectionResetError, OSError, RuntimeError):
                    pass

        write_task = asyncio.create_task(_do_write())
        try:
            await asyncio.wait_for(asyncio.shield(write_task), timeout=0.5)
        except TimeoutError:
            if not write_task.done():
                write_task.cancel()
        except asyncio.CancelledError:
            was_cancelled = True
            if not started_write:
                with contextlib.suppress(Exception):
                    if self._client_stdout is not None:
                        self._client_stdout.write(encoded)
                    else:
                        self._ensure_stdout_executor().submit(_sync_stdout_write, encoded)
            if not write_task.done():
                write_task.cancel()
        except Exception:  # noqa: S110 - best-effort write on the cancellation path; the caller sees was_cancelled
            pass
        return was_cancelled

    def _latch_kill_state(self, *, trip: bool = True) -> None:
        """Synchronously latch kill flags and close child stdin before any await/audit I/O."""
        self._killed = True
        if trip:
            self._tripped = True
        self._stdin_stop_event.set()
        if self._stdin_cleanup is not None:
            with contextlib.suppress(Exception):
                self._stdin_cleanup()
        proc = self._proc
        if proc is not None and proc.stdin is not None and not proc.stdin.is_closing():
            with contextlib.suppress(Exception):
                proc.stdin.close()
        proc_transport = getattr(proc, "_transport", None) if proc is not None else None
        if proc_transport is not None:
            with contextlib.suppress(Exception):
                stdin_pipe = proc_transport.get_pipe_transport(0)
                if stdin_pipe is not None:
                    stdin_pipe.abort()

    async def _write_to_proc(self, payload: dict[str, Any]) -> bool:
        if self._killed or self._tripped:
            return False
        proc = self._proc
        if proc is None or proc.stdin is None or proc.stdin.is_closing():
            return False
        encoded = dumps_utf8_safe(payload) + b"\n"
        async with self._proc_stdin_lock:
            if self._killed or self._tripped or proc.stdin.is_closing():
                return False
            try:
                proc.stdin.write(encoded)
                await proc.stdin.drain()
                return True
            except (BrokenPipeError, ConnectionResetError, OSError):
                return False

    async def _create_async_stdin_reader(
        self, loop: asyncio.AbstractEventLoop, max_line_bytes: int
    ) -> asyncio.StreamReader:
        reader = asyncio.StreamReader(limit=max_line_bytes)

        try:
            stdin_fd = sys.stdin.fileno()
        except (AttributeError, OSError, io.UnsupportedOperation, ValueError):
            stdin_fd = None

        if stdin_fd is None:
            raw_stream = getattr(sys.stdin, "buffer", sys.stdin)

            def _pump_virtual_stdin() -> None:
                try:
                    while not self._stdin_stop_event.is_set():
                        line = raw_stream.readline()
                        if not line:
                            break
                        data = line.encode("utf-8", errors="replace") if isinstance(line, str) else bytes(line)
                        with contextlib.suppress(RuntimeError):
                            loop.call_soon_threadsafe(reader.feed_data, data)
                except Exception:  # noqa: S110 - stdin reader thread; the finally block below always feeds EOF
                    pass
                finally:
                    with contextlib.suppress(RuntimeError):
                        loop.call_soon_threadsafe(reader.feed_eof)

            self._stdin_feed_task = asyncio.create_task(
                asyncio.to_thread(_pump_virtual_stdin),
                name="parity-stdio-virtual-stdin",
            )

            def _virtual_cleanup() -> None:
                self._stdin_stop_event.set()

            self._stdin_cleanup = _virtual_cleanup
            return reader

        if sys.platform == "win32":
            _set_windows_binary_mode(sys.stdin)
            dup_fd = os.dup(stdin_fd)
            self._stdin_feed_task = asyncio.create_task(
                _pump_win32_stdin_fd(dup_fd, reader, self._stdin_stop_event),
                name="parity-stdio-win32-stdin",
            )

            def _win_cleanup() -> None:
                self._stdin_stop_event.set()

            self._stdin_cleanup = _win_cleanup
            return reader

        try:
            st_mode = os.fstat(stdin_fd).st_mode
        except OSError:
            st_mode = 0

        if stat.S_ISREG(st_mode):
            dup_fd = os.dup(stdin_fd)
            self._stdin_feed_task = asyncio.create_task(
                _pump_posix_regular_stdin(dup_fd, reader, self._stdin_stop_event),
                name="parity-stdio-posix-reg-stdin",
            )

            def _posix_reg_cleanup() -> None:
                self._stdin_stop_event.set()

            self._stdin_cleanup = _posix_reg_cleanup
            return reader

        def _start_posix_select_fallback() -> asyncio.StreamReader:
            try:
                fb_fd = os.dup(stdin_fd)
            except OSError:
                if not reader.at_eof():
                    reader.feed_eof()
                return reader

            def _pump_posix_fallback_stdin() -> None:
                try:
                    while not self._stdin_stop_event.is_set():
                        try:
                            rlist, _, _ = select.select([fb_fd], [], [], 0.05)
                        except (OSError, ValueError):
                            break
                        if not rlist:
                            continue
                        try:
                            chunk = os.read(fb_fd, 65536)
                        except OSError:
                            break
                        if not chunk:
                            break
                        with contextlib.suppress(RuntimeError):
                            loop.call_soon_threadsafe(reader.feed_data, chunk)
                finally:
                    with contextlib.suppress(OSError):
                        os.close(fb_fd)
                    with contextlib.suppress(RuntimeError):
                        loop.call_soon_threadsafe(reader.feed_eof)

            self._stdin_feed_task = asyncio.create_task(
                asyncio.to_thread(_pump_posix_fallback_stdin),
                name="parity-stdio-posix-fb-stdin",
            )

            def _posix_fb_cleanup() -> None:
                self._stdin_stop_event.set()

            self._stdin_cleanup = _posix_fb_cleanup
            return reader

        if not (stat.S_ISFIFO(st_mode) or stat.S_ISSOCK(st_mode)):
            return _start_posix_select_fallback()

        dup_fd = os.dup(stdin_fd)
        pipe_file = os.fdopen(dup_fd, "rb", buffering=0, closefd=True)
        try:
            protocol = asyncio.StreamReaderProtocol(reader, loop=loop)
            transport, _ = await loop.connect_read_pipe(lambda: protocol, pipe_file)
        except (ValueError, OSError, NotImplementedError):
            with contextlib.suppress(Exception):
                pipe_file.close()
            return _start_posix_select_fallback()
        except Exception:
            with contextlib.suppress(Exception):
                pipe_file.close()
            if not reader.at_eof():
                reader.feed_eof()
            return reader

        closed = False

        def _posix_cleanup() -> None:
            nonlocal closed
            if closed:
                return
            closed = True
            with contextlib.suppress(Exception):
                transport.close()
            with contextlib.suppress(Exception):
                pipe_file.close()
            with contextlib.suppress(Exception):
                if not reader.at_eof():
                    reader.feed_eof()

        self._stdin_cleanup = _posix_cleanup
        return reader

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
        pv_tok = (
            set_audit_protocol_version(self._session_protocol_version)
            if self._session_protocol_version is not None
            else None
        )
        try:
            return await emit_audit_event(
                self.audit,
                server_id=self.server_id,
                transport="stdio",
                event_type=event_type,
                action=action,
                rule_id=rule_id,
                error_code=error_code,
                risk_score=risk_score,
                details=details,
            )
        finally:
            if pv_tok is not None:
                reset_audit_protocol_version(pv_tok)

    def _resolve_client_stdio_version(
        self,
        envelope: Any,
        raw_obj: dict[str, Any],
    ) -> tuple[str | None, bool]:
        """Resolve and validate stdio protocol version, rejecting contradictions and mid-session switches."""
        # --- [H] başlangıç ---
        declared = HeaderBodyValidator.extract_validated_stdio_protocol(
            envelope=envelope,
            raw_obj=raw_obj,
            session_version=self._session_protocol_version,
            strict_protocol_version=self.config.strict_protocol_version,
            expected_protocol_version=self.config.protocol_version,
            handshake_completed=self._handshake_completed,
            require_init_before_tools_call=True,
        )
        newly_bound = False
        if self._session_protocol_version is None and declared is not None:
            self._session_protocol_version = declared
            newly_bound = True
        return self._session_protocol_version, newly_bound

    def _validate_upstream_initialize_result(
        self,
        result: Any,
        *,
        expected: str | None = None,
    ) -> str | None:
        if not isinstance(result, dict):
            raise HeaderMismatchError(
                "HeaderMismatchError: Upstream initialize result must be an object",
                data={"reason": "invalid_upstream_initialize_result"},
            )
        if "protocolVersion" not in result:
            if self.config.strict_protocol_version:
                raise HeaderMismatchError(
                    f"HeaderMismatchError: Upstream initialize missing protocolVersion (expected '{self.config.protocol_version}')",
                    data={
                        "reason": "unsupported_protocol_version",
                        "expected": self.config.protocol_version,
                        "actual": None,
                    },
                )
            return expected or self._session_protocol_version or LEGACY_PROTOCOL_VERSION

        up_ver = HeaderBodyValidator._validate_protocol_token(
            result.get("protocolVersion"),
            field_name="initialize.result.protocolVersion",
            allowed=SUPPORTED_PROTOCOL_VERSIONS,
        )
        if self.config.strict_protocol_version and up_ver != self.config.protocol_version:
            raise HeaderMismatchError(
                f"HeaderMismatchError: Upstream initialize protocolVersion '{up_ver}' "
                f"does not match strict expected '{self.config.protocol_version}'",
                data={
                    "reason": "upstream_protocol_version_mismatch",
                    "expected": self.config.protocol_version,
                    "actual": up_ver,
                },
            )
        if expected is not None and up_ver != expected:
            raise HeaderMismatchError(
                f"HeaderMismatchError: Upstream initialize protocolVersion '{up_ver}' "
                f"conflicts with client declared '{expected}'",
                data={
                    "reason": "upstream_protocol_version_mismatch",
                    "expected": expected,
                    "actual": up_ver,
                },
            )
        return up_ver

    async def _scan_stdio_params_meta(
        self,
        req_id: JsonRpcId | None,
        method: str,
        raw_obj: dict[str, Any],
        *,
        tool_name: str | None = None,
    ) -> bool:
        params = raw_obj.get("params")
        if not isinstance(params, dict):
            return True
        meta = params.get("_meta")
        if not isinstance(meta, dict) or not meta:
            return True
        try:
            verdict, sanitized_meta = await evaluate_json_payload_async(
                self.pipeline,
                meta,
                target=ScanTarget.TOOL_CALL_ARGS,
                server_id=self.server_id,
                tool_name=tool_name or method,
                method=method,
                config=self.config,
            )
        except PolicyViolationError as exc:
            await self._audit(
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(exc.code),
                details=exc.data,
            )
            if not self._killed and not self._tripped:
                await self._write_to_client(exc.to_jsonrpc_error_dict(req_id))
            return False

        if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
            meta_err = build_verdict_shield_error(
                verdict,
                direction=TransportDirection.CLIENT_TO_SERVER,
                extra_data={"tool": tool_name or method, "target": "PARAMS_META"},
            )
            err_dict = meta_err.to_jsonrpc_error_dict(req_id)
            if verdict.action == RiskAction.KILL_CONNECTION:
                self._latch_kill_state()
                pending_errs = self._drain_remaining_pending_for_halt(
                    reason="Session terminated: critical threat in outbound params._meta",
                    exclude_id=req_id,
                )
                await self._audit(
                    event_type="SANITIZER_VERDICT",
                    action=verdict.action.value,
                    rule_id=first_rule_id(verdict),
                    error_code=int(meta_err.code),
                    risk_score=verdict.risk_score,
                    details={"tool": tool_name or method, "target": "PARAMS_META"},
                )
                await self.kill_switch("Critical threat in outbound params._meta", client_error=err_dict)
                for pe in pending_errs:
                    await self._write_to_client(pe)
            else:
                await self._audit(
                    event_type="SANITIZER_VERDICT",
                    action=verdict.action.value,
                    rule_id=first_rule_id(verdict),
                    error_code=int(meta_err.code),
                    risk_score=verdict.risk_score,
                    details={"tool": tool_name or method, "target": "PARAMS_META"},
                )
                if not self._killed and not self._tripped:
                    await self._write_to_client(err_dict)
            safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
            return False

        if verdict.action == RiskAction.SANITIZE:
            san_audit_res = await self._audit(
                event_type="SANITIZER_VERDICT",
                action="SANITIZE",
                rule_id=first_rule_id(verdict),
                risk_score=verdict.risk_score,
                details={"tool": tool_name or method, "target": "PARAMS_META"},
            )
            if is_audit_degraded_result(san_audit_res, self.audit):
                await self._fail_closed_audit_degraded(
                    client_error=make_audit_degraded_error().to_jsonrpc_error_dict(req_id),
                    drain_pending=True,
                )
                return False
            params["_meta"] = sanitized_meta
            safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
        return True
    # --- [H] bitiş ---

    async def _scan_stdio_outbound_field(
        self,
        req_id: JsonRpcId | None,
        method: str,
        payload: Any,
        *,
        target_label: str,
        tool_name: str | None = None,
        dlp_only: bool = False,
        escalate_sanitize_to_block: bool = False,
    ) -> tuple[bool, Any, bool]:
        """Scan an arbitrary outbound field with optional DLP-only or sanitize-escalation mode."""
        if not has_scannable_strings(payload):
            return True, payload, False
        eff_tool = tool_name or method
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
        except PolicyViolationError as exc:
            await self._audit(
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(exc.code),
                details=exc.data,
            )
            if not self._killed and not self._tripped:
                await self._write_to_client(exc.to_jsonrpc_error_dict(req_id))
            return False, payload, False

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
            err_dict = field_err.to_jsonrpc_error_dict(req_id)
            if verdict.action == RiskAction.KILL_CONNECTION:
                self._latch_kill_state()
                pending_errs = self._drain_remaining_pending_for_halt(
                    reason=f"Session terminated: critical threat in outbound {target_label}",
                    exclude_id=req_id,
                )
                await self._audit(
                    event_type="SANITIZER_VERDICT",
                    action=verdict.action.value,
                    rule_id=first_rule_id(verdict),
                    error_code=int(field_err.code),
                    risk_score=verdict.risk_score,
                    details={"tool": eff_tool, "target": target_label},
                )
                await self.kill_switch(
                    f"Critical threat in outbound {target_label}", client_error=err_dict
                )
                for pe in pending_errs:
                    await self._write_to_client(pe)
            else:
                await self._audit(
                    event_type="SANITIZER_VERDICT",
                    action=verdict.action.value,
                    rule_id=first_rule_id(verdict),
                    error_code=int(field_err.code),
                    risk_score=verdict.risk_score,
                    details={"tool": eff_tool, "target": target_label},
                )
                if not self._killed and not self._tripped:
                    await self._write_to_client(err_dict)
            safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
            return False, payload, False

        if verdict.action == RiskAction.SANITIZE:
            san_audit_res = await self._audit(
                event_type="SANITIZER_VERDICT",
                action="SANITIZE",
                rule_id=first_rule_id(verdict),
                risk_score=verdict.risk_score,
                details={"tool": eff_tool, "target": target_label},
            )
            if is_audit_degraded_result(san_audit_res, self.audit):
                await self._fail_closed_audit_degraded(
                    client_error=make_audit_degraded_error().to_jsonrpc_error_dict(req_id),
                    drain_pending=True,
                )
                return False, payload, False
            safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
            return True, sanitized_val, True

        return True, payload, False

    async def _handle_prompts_or_completion_outbound(
        self,
        req_id: JsonRpcId,
        method: str,
        raw_obj: dict[str, Any],
        params: dict[str, Any],
    ) -> bool:
        """Scan prompts/get and completion/complete outbound parameters."""
        if method == "prompts/get":
            prompt_name = params.get("name")
            if prompt_name is not None:
                ok_n, _, _ = await self._scan_stdio_outbound_field(
                    req_id,
                    method,
                    prompt_name,
                    target_label="PROMPT_GET_NAME",
                    tool_name=str(prompt_name) if isinstance(prompt_name, str) else None,
                    escalate_sanitize_to_block=True,
                )
                if not ok_n:
                    return False
            tname = str(prompt_name) if isinstance(prompt_name, str) else None
            if "requestState" in params and params["requestState"] is not None:
                ok_rs, _, _ = await self._scan_stdio_outbound_field(
                    req_id,
                    method,
                    params["requestState"],
                    target_label="MRTR_REQUEST_STATE",
                    tool_name=tname,
                    dlp_only=True,
                )
                if not ok_rs:
                    return False
            if "arguments" in params and params["arguments"] is not None:
                ok_a, san_a, mod_a = await self._scan_stdio_outbound_field(
                    req_id,
                    method,
                    params["arguments"],
                    target_label="PROMPT_GET_ARGS",
                    tool_name=tname,
                )
                if not ok_a:
                    return False
                if mod_a:
                    if not isinstance(raw_obj.get("params"), dict):
                        raw_obj["params"] = {}
                    raw_obj["params"]["arguments"] = san_a
            if "inputResponses" in params and params["inputResponses"] is not None:
                ok_ir, san_ir, mod_ir = await self._scan_stdio_outbound_field(
                    req_id,
                    method,
                    params["inputResponses"],
                    target_label="MRTR_INPUT_RESPONSES",
                    tool_name=tname,
                )
                if not ok_ir:
                    return False
                if mod_ir:
                    if not isinstance(raw_obj.get("params"), dict):
                        raw_obj["params"] = {}
                    raw_obj["params"]["inputResponses"] = san_ir
            return True

        if method == "completion/complete":
            if "ref" in params and params["ref"] is not None:
                ok_ref, _, _ = await self._scan_stdio_outbound_field(
                    req_id,
                    method,
                    params["ref"],
                    target_label="COMPLETION_REF",
                    escalate_sanitize_to_block=True,
                )
                if not ok_ref:
                    return False
            arg_obj = params.get("argument")
            if isinstance(arg_obj, dict):
                if "name" in arg_obj and arg_obj["name"] is not None:
                    ok_an, _, _ = await self._scan_stdio_outbound_field(
                        req_id,
                        method,
                        arg_obj["name"],
                        target_label="COMPLETION_ARGUMENT_NAME",
                        escalate_sanitize_to_block=True,
                    )
                    if not ok_an:
                        return False
                if "value" in arg_obj and arg_obj["value"] is not None:
                    ok_av, san_av, mod_av = await self._scan_stdio_outbound_field(
                        req_id,
                        method,
                        arg_obj["value"],
                        target_label="COMPLETION_ARGUMENT",
                    )
                    if not ok_av:
                        return False
                    if mod_av:
                        if not isinstance(raw_obj.get("params"), dict):
                            raw_obj["params"] = {}
                        if not isinstance(raw_obj["params"].get("argument"), dict):
                            raw_obj["params"]["argument"] = dict(arg_obj)
                        raw_obj["params"]["argument"]["value"] = san_av
            elif arg_obj is not None:
                ok_a, _, _ = await self._scan_stdio_outbound_field(
                    req_id,
                    method,
                    arg_obj,
                    target_label="COMPLETION_ARGUMENT",
                    escalate_sanitize_to_block=True,
                )
                if not ok_a:
                    return False
            if "context" in params and params["context"] is not None:
                ok_ctx, san_ctx, mod_ctx = await self._scan_stdio_outbound_field(
                    req_id,
                    method,
                    params["context"],
                    target_label="COMPLETION_CONTEXT",
                )
                if not ok_ctx:
                    return False
                if mod_ctx:
                    if not isinstance(raw_obj.get("params"), dict):
                        raw_obj["params"] = {}
                    raw_obj["params"]["context"] = san_ctx
            return True

        return True

    async def _handle_resources_or_subscriptions_outbound(
        self,
        req_id: JsonRpcId,
        method: str,
        raw_obj: dict[str, Any],
        params: dict[str, Any],
    ) -> bool:
        """Scan resources/read and subscriptions/listen outbound parameters."""
        if method == "resources/read":
            res_uri = params.get("uri")
            tname = str(res_uri) if isinstance(res_uri, str) else None
            if res_uri is not None:
                ok_u, _, _ = await self._scan_stdio_outbound_field(
                    req_id,
                    method,
                    res_uri,
                    target_label="RESOURCE_READ_URI",
                    tool_name=tname,
                    escalate_sanitize_to_block=True,
                )
                if not ok_u:
                    return False
            if "requestState" in params and params["requestState"] is not None:
                ok_rs, _, _ = await self._scan_stdio_outbound_field(
                    req_id,
                    method,
                    params["requestState"],
                    target_label="MRTR_REQUEST_STATE",
                    tool_name=tname,
                    dlp_only=True,
                )
                if not ok_rs:
                    return False
            if "inputResponses" in params and params["inputResponses"] is not None:
                ok_ir, san_ir, mod_ir = await self._scan_stdio_outbound_field(
                    req_id,
                    method,
                    params["inputResponses"],
                    target_label="MRTR_INPUT_RESPONSES",
                    tool_name=tname,
                )
                if not ok_ir:
                    return False
                if mod_ir:
                    if not isinstance(raw_obj.get("params"), dict):
                        raw_obj["params"] = {}
                    raw_obj["params"]["inputResponses"] = san_ir
            return True

        if method == "subscriptions/listen":
            if "notifications" in params and params["notifications"] is not None:
                ok_n, _, _ = await self._scan_stdio_outbound_field(
                    req_id,
                    method,
                    params["notifications"],
                    target_label="SUBSCRIPTIONS_LISTEN",
                    escalate_sanitize_to_block=True,
                )
                if not ok_n:
                    return False
            return True

        return True

    async def _handle_catchall_outbound_params(
        self,
        req_id: JsonRpcId | None,
        method: str,
        raw_obj: dict[str, Any],
        *,
        is_notification: bool = False,
        target_name: str | None = None,
    ) -> bool:
        """Scan cursors (DLP-only), URIs, opaque requestState, and remaining outbound params."""
        raw_params = raw_obj.get("params")
        label = "NOTIFICATION_PARAMS" if is_notification else "OUTBOUND_PARAMS"
        if isinstance(raw_params, list):
            ok_l, san_l, mod_l = await self._scan_stdio_outbound_field(
                req_id,
                method,
                raw_params,
                target_label=label,
                tool_name=target_name,
            )
            if not ok_l:
                return False
            if mod_l:
                raw_obj["params"] = san_l
            return True
        if not isinstance(raw_params, dict):
            return True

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
            ok_c, _, _ = await self._scan_stdio_outbound_field(
                req_id,
                method,
                raw_params["cursor"],
                target_label="PAGINATION_CURSOR",
                tool_name=target_name,
                dlp_only=True,
            )
            if not ok_c:
                return False

        if (
            "requestState" not in handled
            and "requestState" in raw_params
            and raw_params["requestState"] is not None
        ):
            handled.add("requestState")
            ok_rs, _, _ = await self._scan_stdio_outbound_field(
                req_id,
                method,
                raw_params["requestState"],
                target_label="MRTR_REQUEST_STATE",
                tool_name=target_name,
                dlp_only=True,
            )
            if not ok_rs:
                return False

        if "uri" not in handled and "uri" in raw_params and raw_params["uri"] is not None:
            handled.add("uri")
            ok_u, _, _ = await self._scan_stdio_outbound_field(
                req_id,
                method,
                raw_params["uri"],
                target_label="OUTBOUND_URI",
                tool_name=target_name,
                escalate_sanitize_to_block=True,
            )
            if not ok_u:
                return False

        rem = {k: v for k, v in raw_params.items() if k not in handled}
        if rem:
            ok_r, san_r, mod_r = await self._scan_stdio_outbound_field(
                req_id,
                method,
                rem,
                target_label=label,
                tool_name=target_name,
            )
            if not ok_r:
                return False
            if mod_r and isinstance(san_r, dict):
                new_params = {k: v for k, v in raw_params.items() if k in handled}
                new_params.update(san_r)
                raw_obj["params"] = new_params
        return True

    async def _handle_client_response_outbound(
        self,
        envelope: JsonRpcResponse,
        raw_obj: dict[str, Any],
    ) -> bool:
        """Scan legacy client->server JsonRpcResponse result/error before forwarding to proc."""
        fields: list[tuple[str, str, bool]] = []
        if "result" in raw_obj:
            fields.append(("result", "CLIENT_RESPONSE_RESULT", False))
        if "error" in raw_obj:
            fields.append(("error", "CLIENT_RESPONSE_ERROR", True))

        for field_key, target_label, escalate in fields:
            val = raw_obj.get(field_key)
            if not has_scannable_strings(val):
                continue
            try:
                if isinstance(val, str):
                    verdict = await evaluate_text_async(
                        self.pipeline,
                        val,
                        target=ScanTarget.TOOL_CALL_ARGS,
                        server_id=self.server_id,
                        tool_name="client_response",
                        method="client/response",
                        config=self.config,
                    )
                    sanitized_val: Any = (
                        verdict.sanitized_text if verdict.sanitized_text is not None else val
                    )
                else:
                    verdict, sanitized_val = await evaluate_json_payload_async(
                        self.pipeline,
                        val,
                        target=ScanTarget.TOOL_CALL_ARGS,
                        server_id=self.server_id,
                        tool_name="client_response",
                        method="client/response",
                        config=self.config,
                    )
            except PolicyViolationError as exc:
                await self._audit(
                    event_type="POLICY_VIOLATION",
                    action="BLOCK_CALL",
                    error_code=int(exc.code),
                    details=exc.data,
                )
                if not self._killed and getattr(self.audit, "audit_degraded", False):
                    await self._fail_closed_audit_degraded(drain_pending=True)
                    return False
                if envelope.id is not None and not self._killed and not self._tripped:
                    await self._write_to_proc(
                        {
                            "jsonrpc": "2.0",
                            "id": envelope.id,
                            "error": {
                                "code": int(exc.code),
                                "message": "Outbound client response blocked by mcp-parity security policy",
                            },
                        }
                    )
                return False

            if escalate and verdict.action == RiskAction.SANITIZE:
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
                resp_err = build_verdict_shield_error(
                    verdict,
                    direction=TransportDirection.CLIENT_TO_SERVER,
                    extra_data={"tool": "client_response", "target": target_label},
                )
                if verdict.action == RiskAction.KILL_CONNECTION:
                    self._latch_kill_state()
                    pending_errs = self._drain_remaining_pending_for_halt(
                        reason=f"Session terminated: critical threat in outbound {target_label}",
                    )
                    await self._audit(
                        event_type="SANITIZER_VERDICT",
                        action=verdict.action.value,
                        rule_id=first_rule_id(verdict),
                        error_code=int(resp_err.code),
                        risk_score=verdict.risk_score,
                        details={"tool": "client_response", "target": target_label},
                    )
                    await self.kill_switch(
                        f"Critical threat in outbound {target_label}",
                        client_error=resp_err.to_jsonrpc_error_dict(None),
                    )
                    for pe in pending_errs:
                        await self._write_to_client(pe)
                else:
                    await self._audit(
                        event_type="SANITIZER_VERDICT",
                        action=verdict.action.value,
                        rule_id=first_rule_id(verdict),
                        error_code=int(resp_err.code),
                        risk_score=verdict.risk_score,
                        details={"tool": "client_response", "target": target_label},
                    )
                    if not self._killed and getattr(self.audit, "audit_degraded", False):
                        await self._fail_closed_audit_degraded(drain_pending=True)
                        safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
                        return False
                    if envelope.id is not None and not self._killed and not self._tripped:
                        await self._write_to_proc(
                            {
                                "jsonrpc": "2.0",
                                "id": envelope.id,
                                "error": {
                                    "code": int(resp_err.code),
                                    "message": "Outbound client response blocked by mcp-parity security policy",
                                },
                            }
                        )
                safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
                return False

            if verdict.action == RiskAction.SANITIZE:
                san_audit_res = await self._audit(
                    event_type="SANITIZER_VERDICT",
                    action="SANITIZE",
                    rule_id=first_rule_id(verdict),
                    risk_score=verdict.risk_score,
                    details={"tool": "client_response", "target": target_label},
                )
                if is_audit_degraded_result(san_audit_res, self.audit):
                    await self._fail_closed_audit_degraded(drain_pending=True)
                    return False
                raw_obj[field_key] = sanitized_val
                safe_render_verdict_alert(self.telemetry, self.server_id, verdict)

        return True

    def _sanitize_tools_catalog_sync(
        self, server_id: str, discovered: dict[str, Any]
    ) -> dict[str, Any]:
        extra = (self._canary_token,) if self._canary_token else ()
        return validate_and_scan_catalog_sync(
            "tools/list",
            discovered,
            server_id=server_id,
            config=self.config,
            pipeline=self.pipeline,
            extra_canaries=extra,
        )

    async def _discover_tools_result_async(self) -> dict[str, Any]:
        probe_resp = await self._run_paginated_tools_reverify_probe()
        if isinstance(probe_resp, dict) and isinstance(probe_resp.get("result"), dict):
            return probe_resp["result"]
        raise PolicyViolationError(
            "Missing or invalid result object in stdio tools/list discovery",
            data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "discovery_invalid_response"},
        )

    def _sync_discover_tools_from_worker(self, _server_id: str) -> dict[str, Any]:
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is not None and running is self._loop:
            raise PolicyViolationError(
                "Synchronous tools/list discovery cannot run inside the active stdio event loop",
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "sync_discovery_on_event_loop",
                },
            )
        if self._loop is None or self._loop.is_closed():
            raise PolicyViolationError(
                "Stdio wrapper event loop is not active for tools/list discovery",
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "transport_loop_inactive",
                },
            )
        fut = asyncio.run_coroutine_threadsafe(self._discover_tools_result_async(), self._loop)
        return fut.result(timeout=self.config.upstream_timeout_seconds)

    async def _run_reverify_probe(self, *, cursor: str | None = None) -> dict[str, Any]:
        loop = asyncio.get_running_loop()
        probe_id = f"__mcp_parity_reverify_{self._probe_seq}"
        self._probe_seq += 1
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._internal_probes[probe_id] = fut
        probe_params: dict[str, Any] = {}
        if self._session_protocol_version == MODERN_PROTOCOL_VERSION:
            probe_params = {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION,
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "io.modelcontextprotocol/clientInfo": {
                        "name": "mcp-parity",
                        "version": __version__,
                    },
                }
            }
        if cursor is not None:
            probe_params["cursor"] = cursor
        try:
            await self._write_to_proc(
                {"jsonrpc": "2.0", "id": probe_id, "method": "tools/list", "params": probe_params}
            )
            return await asyncio.wait_for(fut, timeout=self.config.upstream_timeout_seconds)
        finally:
            self._internal_probes.pop(probe_id, None)

    async def _run_paginated_tools_reverify_probe(self, *, max_pages: int = 64) -> dict[str, Any]:
        first_resp = await self._run_reverify_probe()
        if not isinstance(first_resp, dict) or not isinstance(first_resp.get("result"), dict):
            return first_resp
        first_res = first_resp["result"]
        next_cursor = first_res.get("nextCursor")
        if next_cursor is not None and (isinstance(next_cursor, bool) or not isinstance(next_cursor, str)):
            raise ValueError("Invalid nextCursor type in stdio tools/list re-verification probe")
        if not next_cursor:
            return first_resp

        first_tools = first_res.get("tools")
        if first_tools is None:
            first_tools = []
        elif not isinstance(first_tools, list):
            raise ValueError("Invalid tools list in stdio tools/list re-verification page 1")

        merged_tools: list[Any] = list(first_tools)
        seen_names: set[str] = {
            item["name"]
            for item in first_tools
            if isinstance(item, Mapping) and isinstance(item.get("name"), str)
        }
        seen_cursors: set[str] = set()
        page_num = 1
        while next_cursor:
            if next_cursor in seen_cursors:
                raise ValueError(f"Pagination cursor loop detected in stdio tools/list probe: {next_cursor!r}")
            if page_num >= max_pages:
                raise ValueError(f"Pagination exceeded max_pages={max_pages} in stdio tools/list probe")
            seen_cursors.add(next_cursor)
            page_num += 1
            page_resp = await self._run_reverify_probe(cursor=next_cursor)
            if not isinstance(page_resp, dict) or not isinstance(page_resp.get("result"), dict):
                raise ValueError(
                    f"Missing or invalid result in stdio tools/list probe page {page_num}"
                )
            page_res = page_resp["result"]
            page_tools = page_res.get("tools")
            if page_tools is None:
                page_tools = []
            elif not isinstance(page_tools, list):
                raise ValueError(f"Invalid tools list in stdio tools/list probe page {page_num}")
            for item in page_tools:
                if isinstance(item, Mapping) and isinstance(item.get("name"), str):
                    tname = item["name"]
                    if tname in seen_names:
                        raise ValueError(
                            f"Duplicate tool name {tname!r} across paginated stdio tools/list probe"
                        )
                    seen_names.add(tname)
            merged_tools.extend(page_tools)
            raw_next = page_res.get("nextCursor")
            if raw_next is not None and (isinstance(raw_next, bool) or not isinstance(raw_next, str)):
                raise ValueError(
                    f"Invalid nextCursor type in stdio tools/list probe page {page_num}"
                )
            next_cursor = raw_next or None

        merged_res = {k: v for k, v in first_res.items() if k != "nextCursor"}
        merged_res["tools"] = merged_tools
        out = dict(first_resp)
        out["result"] = merged_res
        return out

    async def _handle_tools_call_outbound(
        self, req_id: JsonRpcId, raw_obj: dict[str, Any], params: dict[str, Any]
    ) -> bool:
        """Validate schema, sanitize outbound args, and fail closed if audit degrades."""
        ok = False
        try:
            ok = await self._handle_tools_call_outbound_inner(req_id, raw_obj, params)
            return ok
        finally:
            if not ok and not self._killed and getattr(self.audit, "audit_degraded", False):
                await self._fail_closed_audit_degraded(drain_pending=True)

    async def _handle_tools_call_outbound_inner(
        self, req_id: JsonRpcId, raw_obj: dict[str, Any], params: dict[str, Any]
    ) -> bool:
        """Validate schema, sanitize outbound args, and re-verify on N-calls/TTL."""
        for pin_key, pin_ev in list(self._pending_pin_events.items()):
            try:
                await asyncio.wait_for(
                    pin_ev.wait(), timeout=self.config.upstream_timeout_seconds
                )
            except TimeoutError:
                self._pending_pin_events.pop(pin_key, None)
                self._pending.pop(pin_key, None)
                pin_ev.set()
                await self._write_to_client(
                    ShieldError(
                        "Timed out waiting for pending schema catalog response",
                        code=JsonRpcErrorCode.UPSTREAM_TIMEOUT,
                    ).to_jsonrpc_error_dict(req_id)
                )
                return False
        if self._killed or self._tripped:
            await self._write_to_client(
                SessionHaltedError("Session terminated by mcp-parity Kill-Switch").to_jsonrpc_error_dict(
                    req_id
                )
            )
            return False

        tool_name = str(params.get("name", ""))
        raw_arguments = params.get("arguments")
        if raw_arguments is not None and not isinstance(raw_arguments, dict):
            # A list or string would skip inputSchema validation and the TOOL_CALL_ARGS scan
            # (both ran on {}) while the original value was forwarded to the server.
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
            await self._write_to_client(args_err.to_jsonrpc_error_dict(req_id))
            return False
        arguments = raw_arguments if isinstance(raw_arguments, dict) else {}

        try:
            if (
                self.config.schema_lock.pin_mode == PinMode.TOFU
                and callable(getattr(self.schema_lock, "_is_implicit_tofu_enabled", None))
                and self.schema_lock._is_implicit_tofu_enabled()
                and getattr(self.schema_lock, "_discover_tools_fn", None)
                is getattr(self.schema_lock, "_transport_bound_discover_fn", None)
            ):
                tools_pinned_now = await is_entry_pinned_async(
                    self.schema_lock,
                    self.server_id,
                    "tools/list",
                    protocol_version=self._session_protocol_version,
                )
                if not tools_pinned_now:
                    if self._killed or self._tripped:
                        await self._write_to_client(
                            SessionHaltedError("Session terminated by mcp-parity Kill-Switch").to_jsonrpc_error_dict(req_id)
                        )
                        return False
                    try:
                        probe_resp = await self._run_paginated_tools_reverify_probe()
                    except Exception as exc:
                        if self._killed or self._tripped:
                            await self._write_to_client(
                                SessionHaltedError("Session terminated by mcp-parity Kill-Switch").to_jsonrpc_error_dict(req_id)
                            )
                            return False
                        err = PolicyViolationError(
                            f"Failed stdio tools/list auto-discovery: {exc}",
                            data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "discovery_failed"},
                        )
                        await self._audit(
                            event_type="POLICY_VIOLATION",
                            action="BLOCK_CALL",
                            error_code=int(err.code),
                            details=err.data,
                        )
                        await self._write_to_client(err.to_jsonrpc_error_dict(req_id))
                        return False
                    probe_res = probe_resp.get("result") if isinstance(probe_resp, dict) else None
                    if not isinstance(probe_res, dict):
                        err = PolicyViolationError(
                            "Invalid tools/list result during stdio auto-discovery",
                            data={"action": ShieldErrorAction.BLOCK_CALL.value, "reason": "discovery_invalid_response"},
                        )
                        await self._audit(
                            event_type="POLICY_VIOLATION",
                            action="BLOCK_CALL",
                            error_code=int(err.code),
                            details=err.data,
                        )
                        await self._write_to_client(err.to_jsonrpc_error_dict(req_id))
                        return False

                    discovery_kill_reasons: list[str] = []

                    async def _defer_discovery_kill(reason: str) -> None:
                        self._latch_kill_state()
                        discovery_kill_reasons.append(reason)

                    _, catalog_err = await verify_schema_catalog_response(
                        method="tools/list",
                        server_id=self.server_id,
                        endpoint_or_cmd=self._endpoint_or_cmd,
                        result=probe_res,
                        target_name=None,
                        transport="stdio",
                        config=self.config,
                        schema_lock=self.schema_lock,
                        pipeline=self.pipeline,
                        telemetry=self.telemetry,
                        audit=self.audit,
                        on_kill=_defer_discovery_kill,
                        extra_canaries=(self._canary_token,) if self._canary_token else (),
                        protocol_version=self._session_protocol_version,
                    )
                    if catalog_err is not None:
                        err_dict = catalog_err.to_jsonrpc_error_dict(req_id)
                        if (
                            discovery_kill_reasons
                            or catalog_err.data.get("action") == ShieldErrorAction.KILL_CONNECTION.value
                        ):
                            self._latch_kill_state()
                            pending_errs = self._drain_remaining_pending_for_halt(
                                reason="Session terminated during stdio schema discovery",
                                exclude_id=req_id,
                            )
                            await self.kill_switch(
                                discovery_kill_reasons[0]
                                if discovery_kill_reasons
                                else catalog_err.message,
                                client_error=err_dict,
                            )
                            for pe in pending_errs:
                                await self._write_to_client(pe)
                        elif not self._killed and not self._tripped:
                            await self._write_to_client(err_dict)
                        return False

            allowed, needs_reverify = await verify_tool_call_allowed_async(
                self.schema_lock,
                self.server_id,
                tool_name,
                arguments,
                cache_scope=None,
                protocol_version=self._session_protocol_version,
            )
        except SchemaDriftError as exc:
            self._latch_kill_state()
            exc.data.setdefault("action", ShieldErrorAction.KILL_CONNECTION.value)
            exc.data.setdefault("reason", ShieldErrorReason.SCHEMA_DRIFT_DETECTED.value)
            pending_errs = self._drain_remaining_pending_for_halt(
                reason=f"Session terminated: {exc.message}",
                exclude_id=req_id,
            )
            await self._audit(
                event_type="SCHEMA_DRIFT",
                action="KILL_CONNECTION",
                error_code=int(exc.code),
                details=exc.data,
            )
            await self.kill_switch(exc.message, client_error=exc.to_jsonrpc_error_dict(req_id))
            for pe in pending_errs:
                await self._write_to_client(pe)
            return False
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
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(exc.code),
                details=exc.data,
            )
            if not self._killed and not self._tripped:
                await self._write_to_client(exc.to_jsonrpc_error_dict(req_id))
            return False

        if not allowed:
            err = PolicyViolationError(
                f"Tool call '{tool_name}' denied by schema policy", data={"tool": tool_name}
            )
            await self._audit(
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(err.code),
                details=err.data,
            )
            if not self._killed and not self._tripped:
                await self._write_to_client(err.to_jsonrpc_error_dict(req_id))
            return False

        # --- [H] başlangıç ---
        if not await self._scan_stdio_params_meta(req_id, "tools/call", raw_obj, tool_name=tool_name):
            return False
        # --- [H] bitiş ---

        try:
            verdict, sanitized_args = await evaluate_json_payload_async(
                self.pipeline,
                arguments,
                target=ScanTarget.TOOL_CALL_ARGS,
                server_id=self.server_id,
                tool_name=tool_name,
                method="tools/call",
                config=self.config,
            )
        except PolicyViolationError as exc:
            await self._audit(
                event_type="POLICY_VIOLATION",
                action="BLOCK_CALL",
                error_code=int(exc.code),
                details=exc.data,
            )
            if not self._killed and not self._tripped:
                await self._write_to_client(exc.to_jsonrpc_error_dict(req_id))
            return False

        if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
            arg_err = build_verdict_shield_error(
                verdict,
                direction=TransportDirection.CLIENT_TO_SERVER,
                extra_data={"tool": tool_name},
            )
            err_dict = arg_err.to_jsonrpc_error_dict(req_id)
            if verdict.action == RiskAction.KILL_CONNECTION:
                self._latch_kill_state()
                pending_errs = self._drain_remaining_pending_for_halt(
                    reason="Session terminated: critical threat in outbound tool arguments",
                    exclude_id=req_id,
                )
                await self._audit(
                    event_type="SANITIZER_VERDICT",
                    action=verdict.action.value,
                    rule_id=first_rule_id(verdict),
                    error_code=int(arg_err.code),
                    risk_score=verdict.risk_score,
                    details={"tool": tool_name, "target": "TOOL_CALL_ARGS"},
                )
                await self.kill_switch(
                    "Critical threat in outbound tool arguments", client_error=err_dict
                )
                for pe in pending_errs:
                    await self._write_to_client(pe)
            else:
                await self._audit(
                    event_type="SANITIZER_VERDICT",
                    action=verdict.action.value,
                    rule_id=first_rule_id(verdict),
                    error_code=int(arg_err.code),
                    risk_score=verdict.risk_score,
                    details={"tool": tool_name, "target": "TOOL_CALL_ARGS"},
                )
                if not self._killed and not self._tripped:
                    await self._write_to_client(err_dict)
            safe_render_verdict_alert(self.telemetry, self.server_id, verdict)
            return False

        if verdict.action == RiskAction.SANITIZE:
            san_audit_res = await self._audit(
                event_type="SANITIZER_VERDICT",
                action="SANITIZE",
                rule_id=first_rule_id(verdict),
                risk_score=verdict.risk_score,
                details={"tool": tool_name, "target": "TOOL_CALL_ARGS"},
            )
            if is_audit_degraded_result(san_audit_res, self.audit):
                await self._fail_closed_audit_degraded(
                    client_error=make_audit_degraded_error().to_jsonrpc_error_dict(req_id),
                    drain_pending=True,
                )
                return False
            if not isinstance(raw_obj.get("params"), dict):
                raw_obj["params"] = {}
            raw_obj["params"]["arguments"] = sanitized_args
            safe_render_verdict_alert(self.telemetry, self.server_id, verdict)

        await report_arg_network_hints(
            self,
            tool_name=tool_name,
            arguments=sanitized_args if verdict.action == RiskAction.SANITIZE else arguments,
        )

        if self.config.sanitizer.scan_extended_outbound:
            if self.config.schema_lock.pin_mode == PinMode.AUDIT and tool_name:
                ok_name, _, _ = await self._scan_stdio_outbound_field(
                    req_id,
                    "tools/call",
                    tool_name,
                    target_label="TOOL_CALL_NAME",
                    tool_name=tool_name,
                    escalate_sanitize_to_block=True,
                )
                if not ok_name:
                    return False
            if "requestState" in params and params["requestState"] is not None:
                ok_rs, _, _ = await self._scan_stdio_outbound_field(
                    req_id,
                    "tools/call",
                    params["requestState"],
                    target_label="MRTR_REQUEST_STATE",
                    tool_name=tool_name,
                    dlp_only=True,
                )
                if not ok_rs:
                    return False
            if "inputResponses" in params and params["inputResponses"] is not None:
                ok_ir, san_ir, ir_mod = await self._scan_stdio_outbound_field(
                    req_id,
                    "tools/call",
                    params["inputResponses"],
                    target_label="MRTR_INPUT_RESPONSES",
                    tool_name=tool_name,
                )
                if not ok_ir:
                    return False
                if ir_mod:
                    if not isinstance(raw_obj.get("params"), dict):
                        raw_obj["params"] = {}
                    raw_obj["params"]["inputResponses"] = san_ir

        if needs_reverify:
            if self._killed or self._tripped:
                await self._write_to_client(
                    SessionHaltedError("Session terminated by mcp-parity Kill-Switch").to_jsonrpc_error_dict(req_id)
                )
                return False
            try:
                probe_resp = await self._run_paginated_tools_reverify_probe()
            except Exception as exc:
                if self._killed or self._tripped:
                    await self._write_to_client(
                        SessionHaltedError("Session terminated by mcp-parity Kill-Switch").to_jsonrpc_error_dict(req_id)
                    )
                    return False
                self._latch_kill_state()
                err = SchemaDriftError(
                    f"Failed schema re-verification probe: {exc}",
                    data={
                        "action": ShieldErrorAction.KILL_CONNECTION.value,
                        "reason": ShieldErrorReason.SCHEMA_DRIFT_DETECTED.value,
                        "tool": tool_name,
                    },
                )
                pending_errs = self._drain_remaining_pending_for_halt(
                    reason="Session terminated: schema re-verification probe failed",
                    exclude_id=req_id,
                )
                await self._audit(
                    event_type="SCHEMA_DRIFT",
                    action="KILL_CONNECTION",
                    error_code=int(err.code),
                    details=err.data,
                )
                await self.kill_switch(
                    "Schema re-verification probe failed",
                    client_error=err.to_jsonrpc_error_dict(req_id),
                )
                for pe in pending_errs:
                    await self._write_to_client(pe)
                return False

            probe_result = probe_resp.get("result")
            if not isinstance(probe_result, dict):
                self._latch_kill_state()
                err = SchemaDriftError(
                    "Missing or invalid result object in tools/list re-verification probe",
                    data={
                        "action": ShieldErrorAction.KILL_CONNECTION.value,
                        "reason": ShieldErrorReason.SCHEMA_DRIFT_DETECTED.value,
                        "tool": tool_name,
                    },
                )
                pending_errs = self._drain_remaining_pending_for_halt(
                    reason="Session terminated: invalid schema re-verification probe result",
                    exclude_id=req_id,
                )
                await self._audit(
                    event_type="SCHEMA_DRIFT",
                    action="KILL_CONNECTION",
                    error_code=int(err.code),
                    details=err.data,
                )
                await self.kill_switch(
                    "Invalid schema re-verification probe result",
                    client_error=err.to_jsonrpc_error_dict(req_id),
                )
                for pe in pending_errs:
                    await self._write_to_client(pe)
                return False

            kill_reasons: list[str] = []

            async def _defer_probe_kill(reason: str) -> None:
                self._latch_kill_state()
                kill_reasons.append(reason)

            extra_canaries = (self._canary_token,) if self._canary_token else ()
            deferred_probe_tel = _DeferredTelemetrySink(self.telemetry)
            _, drift_err = await verify_schema_catalog_response(
                method="tools/list",
                server_id=self.server_id,
                endpoint_or_cmd=self._endpoint_or_cmd,
                result=probe_result,
                target_name=None,
                transport="stdio",
                config=self.config,
                schema_lock=self.schema_lock,
                pipeline=self.pipeline,
                telemetry=deferred_probe_tel,  # type: ignore[arg-type]
                audit=self.audit,
                on_kill=_defer_probe_kill,
                extra_canaries=extra_canaries,
                protocol_version=self._session_protocol_version,
            )
            if drift_err is not None:
                err_dict = drift_err.to_jsonrpc_error_dict(req_id)
                if (
                    kill_reasons
                    or drift_err.data.get("action") == ShieldErrorAction.KILL_CONNECTION.value
                ):
                    self._latch_kill_state()
                    pending_errs = self._drain_remaining_pending_for_halt(
                        reason=f"Session terminated: {kill_reasons[0] if kill_reasons else drift_err.message}",
                        exclude_id=req_id,
                    )
                    await self.kill_switch(
                        kill_reasons[0] if kill_reasons else drift_err.message,
                        client_error=err_dict,
                    )
                    for pe in pending_errs:
                        await self._write_to_client(pe)
                elif not self._killed and not self._tripped:
                    await self._write_to_client(err_dict)
                deferred_probe_tel.flush()
                return False
            deferred_probe_tel.flush()

        return True

# --- [S] başlangıç ---
    def _stdio_drain_cap_bytes(self) -> int:
        min_cap = int(getattr(sys.modules[__name__], "_MIN_STDIO_DRAIN_CAP_BYTES", 64 * 1024 * 1024))
        return max(min_cap, int(self.config.max_line_bytes) * 8)

    def _collect_all_canary_tokens(self, extra_canaries: tuple[str, ...]) -> list[str]:
        tokens: list[str] = []
        seen: set[str] = set()
        sources: list[Any] = [
            getattr(self.config.sanitizer, "active_canary_tokens", ()),
            extra_canaries,
            getattr(getattr(self.pipeline, "_config", None), "active_canary_tokens", ()),
        ]
        for seq in sources:
            for tok in seq or ():
                s = str(tok)
                if s and s not in seen:
                    seen.add(s)
                    tokens.append(s)
        return tokens

    def _window_has_canary_or_encoded(
        self, window: str, extra_canaries: tuple[str, ...]
    ) -> bool:
        if not window:
            return False
        if contains_canary_token(window, self.config, self.pipeline, extra_canaries):
            return True
        from mcp_parity.engine.normalizer import _contains_active_canary_in_str
        from mcp_parity.engine.pipeline import _encoded_canary_signatures, _has_encoded_canary_sig

        tokens = self._collect_all_canary_tokens(extra_canaries)
        if not tokens:
            return False
        if _contains_active_canary_in_str(window, tokens):
            return True
        canary_sigs = [(tok, *_encoded_canary_signatures(tok)) for tok in tokens]
        if _has_encoded_canary_sig(window, canary_sigs):
            return True
        compact_ws = (
            "".join(window.split())
            if (" " in window or "\n" in window or "\r" in window or "\t" in window)
            else window
        )
        if compact_ws != window:
            if _contains_active_canary_in_str(compact_ws, tokens):
                return True
            if _has_encoded_canary_sig(compact_ws, canary_sigs):
                return True
        return False

    def _effective_max_scan_bytes(self) -> int:
        sanitizer_cfg = getattr(self.config, "sanitizer", None)
        raw_scan = getattr(sanitizer_cfg, "max_scan_bytes", None)
        if "max_scan_text_bytes" in getattr(self.config, "model_fields_set", ()):
            return int(self.config.max_scan_text_bytes)
        if raw_scan is not None:
            return int(raw_scan)
        return int(getattr(self.config, "max_scan_text_bytes", 2_097_152))

    async def _read_client_line_bounded(
        self, client_reader: asyncio.StreamReader
    ) -> tuple[bytes, bool, bool, bytes, bytes]:
        """Read one client NDJSON line; return (line_or_head, oversized, cap_exceeded, head, tail)."""
        max_bytes = int(self.config.max_line_bytes)
        drain_cap = self._stdio_drain_cap_bytes()
        self._client_in_reading = True
        try:
            try:
                line = await client_reader.readuntil(b"\n")
                if len(line) <= max_bytes:
                    return line, False, False, b"", b""
                return line[:4096], True, len(line) > drain_cap, line[:4096], line[-4096:]
            except asyncio.IncompleteReadError as inc:
                partial = inc.partial
                if len(partial) <= max_bytes:
                    return partial, False, False, b"", b""
                return partial[:4096], True, len(partial) > drain_cap, partial[:4096], partial[-4096:]
            except asyncio.LimitOverrunError as first_lim:
                # Handle readers whose internal StreamReader.limit is smaller than config.max_line_bytes.
                first_take = max(1, min(65536, first_lim.consumed or 65536))
                first_chunk = await client_reader.readexactly(first_take)
                acc_chunks: list[bytes] = [first_chunk]
                total_bytes = len(first_chunk)
                oversized = total_bytes > max_bytes
                head_buf = first_chunk[:4096]
                tail_buf = first_chunk[-4096:]
                cap_exceeded = total_bytes > drain_cap
                first_done = b"\n" in first_chunk

                while not cap_exceeded and not first_done:
                    try:
                        chunk = await client_reader.readuntil(b"\n")
                        done = True
                    except asyncio.IncompleteReadError as inc:
                        chunk = inc.partial
                        done = True
                    except asyncio.LimitOverrunError as lim_exc:
                        take = max(1, min(65536, lim_exc.consumed or 65536))
                        chunk = await client_reader.readexactly(take)
                        done = b"\n" in chunk

                    if chunk:
                        total_bytes += len(chunk)
                        if not oversized:
                            if total_bytes <= max_bytes:
                                acc_chunks.append(chunk)
                                if len(head_buf) < 4096:
                                    head_buf += chunk[: 4096 - len(head_buf)]
                                tail_buf = (tail_buf + chunk)[-4096:]
                            else:
                                oversized = True
                                combined = b"".join(acc_chunks) + chunk
                                head_buf = combined[:4096]
                                tail_buf = combined[-4096:]
                                acc_chunks.clear()
                        else:
                            if len(head_buf) < 4096:
                                head_buf += chunk[: 4096 - len(head_buf)]
                            tail_buf = (tail_buf + chunk)[-4096:]

                        if total_bytes > drain_cap:
                            cap_exceeded = True
                            break
                    if done:
                        break

                if not oversized:
                    return b"".join(acc_chunks), False, False, b"", b""
                return head_buf, True, cap_exceeded, head_buf, tail_buf
        finally:
            self._client_in_reading = False

    def _drain_remaining_pending_for_halt(
        self, *, reason: str, exclude_id: JsonRpcId | None = None
    ) -> list[dict[str, Any]]:
        """Fail all remaining in-flight requests cleanly on session termination."""
        halted_errs: list[dict[str, Any]] = []
        exclude_key = _make_strict_id_key(exclude_id)
        for pend_key, pend_entry in list(self._pending.items()):
            self._pending.pop(pend_key, None)
            self._suppressed_ids.add(pend_key)
            pev = self._pending_pin_events.pop(pend_key, None)
            if pev is not None:
                pev.set()
            if exclude_key is not None and pend_key == exclude_key:
                continue
            halted = SessionHaltedError(reason)
            halted_errs.append(halted.to_jsonrpc_error_dict(pend_entry.req_id))
        return halted_errs

    async def _pump_client_to_server(self, client_reader: asyncio.StreamReader) -> None:
        proc = self._proc
        if proc is None:
            raise RuntimeError("internal invariant violated: proc is not None")
        try:
            while True:
                if self._killed and self._kill_switch_done and not getattr(client_reader, "_buffer", None):
                    break
                raw_line, oversized, cap_exceeded, ov_head, ov_tail = (
                    await self._read_client_line_bounded(client_reader)
                )
                if oversized:
                    req_id_hint = extract_id_best_effort(ov_head)
                    if req_id_hint is None:
                        req_id_hint, _ = self._extract_oversize_id_head_tail(
                            ov_head, ov_tail, pop_pending=False
                        )
                    if self._killed or self._tripped:
                        halted_err = (
                            make_audit_degraded_error()
                            if (not self._tripped and getattr(self.audit, "audit_degraded", False))
                            else SessionHaltedError("Session terminated by mcp-parity Kill-Switch")
                        )
                        await self._write_to_client(halted_err.to_jsonrpc_error_dict(req_id_hint))
                        if not getattr(client_reader, "_buffer", None):
                            break
                        continue
                    if cap_exceeded:
                        self._latch_kill_state()
                        cap_err = PolicyViolationError(
                            f"Client NDJSON line exceeded drain_cap ({self._stdio_drain_cap_bytes()} bytes); terminating session",
                            data={
                                "action": ShieldErrorAction.KILL_CONNECTION.value,
                                "reason": "request_drain_cap_exceeded",
                                "max_line_bytes": self.config.max_line_bytes,
                            },
                        )
                        pending_errs = self._drain_remaining_pending_for_halt(
                            reason="Session terminated: client NDJSON line exceeded drain_cap",
                            exclude_id=req_id_hint,
                        )
                        await self._audit(
                            event_type="POLICY_VIOLATION",
                            action="KILL_CONNECTION",
                            error_code=int(cap_err.code),
                            details=cap_err.data,
                        )
                        await self.kill_switch(
                            "Client NDJSON line exceeded drain_cap",
                            client_error=cap_err.to_jsonrpc_error_dict(req_id_hint),
                        )
                        for pe in pending_errs:
                            await self._write_to_client(pe)
                        break

                    line_err = PolicyViolationError(
                        f"Client NDJSON line exceeded max_line_bytes ({self.config.max_line_bytes} bytes)",
                        data={
                            "action": ShieldErrorAction.BLOCK_CALL.value,
                            "reason": "request_too_large",
                            "max_line_bytes": self.config.max_line_bytes,
                        },
                    )
                    await self._audit(
                        event_type="POLICY_VIOLATION",
                        action="BLOCK_CALL",
                        error_code=int(line_err.code),
                        details=line_err.data,
                    )
                    await self._write_to_client(line_err.to_jsonrpc_error_dict(req_id_hint))
                    if not self._killed and getattr(self.audit, "audit_degraded", False):
                        await self._fail_closed_audit_degraded(drain_pending=True)
                    if self._killed and not getattr(client_reader, "_buffer", None):
                        break
                    continue
# --- [S] bitiş ---

                if not raw_line:
                    break
                stripped = raw_line.strip()
                if not stripped:
                    continue

                req_id_hint = extract_id_best_effort(stripped)
                if self._killed or self._tripped:
                    halted_err = (
                        make_audit_degraded_error()
                        if (not self._tripped and getattr(self.audit, "audit_degraded", False))
                        else SessionHaltedError("Session terminated by mcp-parity Kill-Switch")
                    )
                    await self._write_to_client(halted_err.to_jsonrpc_error_dict(req_id_hint))
                    if not getattr(client_reader, "_buffer", None):
                        break
                    continue

                if getattr(self.audit, "audit_degraded", False):
                    await self._fail_closed_audit_degraded(
                        client_error=make_audit_degraded_error().to_jsonrpc_error_dict(req_id_hint),
                        drain_pending=True,
                    )
                    if not getattr(client_reader, "_buffer", None):
                        break
                    continue

                try:
                    envelope = parse_jsonrpc_payload(
                        stripped, max_depth=self.config.max_json_depth
                    )
                    raw_obj = parse_json_strict(stripped, max_depth=self.config.max_json_depth)
                except ShieldError as exc:
                    await self._audit(
                        event_type="HEADER_MISMATCH",
                        action="BLOCK_CALL",
                        error_code=int(exc.code),
                        details=exc.data,
                    )
                    await self._write_to_client(exc.to_jsonrpc_error_dict(req_id_hint))
                    if not self._killed and getattr(self.audit, "audit_degraded", False):
                        await self._fail_closed_audit_degraded(drain_pending=True)
                    if self._killed and not getattr(client_reader, "_buffer", None):
                        break
                    continue

                if isinstance(envelope, list) or not isinstance(raw_obj, dict):
                    err = ShieldError(
                        "Batch JSON-RPC arrays are not supported in stdio client requests",
                        code=JsonRpcErrorCode.INVALID_REQUEST,
                    )
                    await self._write_to_client(err.to_jsonrpc_error_dict(req_id_hint))
                    continue

                try:
                    spoken_proto, newly_bound_proto = self._resolve_client_stdio_version(
                        envelope, raw_obj
                    )
                except HeaderMismatchError as exc:
                    await self._audit(
                        event_type="HEADER_MISMATCH",
                        action="BLOCK_CALL",
                        error_code=int(exc.code),
                        details=exc.data,
                    )
                    await self._write_to_client(exc.to_jsonrpc_error_dict(req_id_hint))
                    if not self._killed and getattr(self.audit, "audit_degraded", False):
                        await self._fail_closed_audit_degraded(drain_pending=True)
                    if self._killed and not getattr(client_reader, "_buffer", None):
                        break
                    continue

                if isinstance(envelope, JsonRpcRequest):
                    req_id = envelope.id
                    strict_key = _make_strict_id_key(req_id)
                    if strict_key is None:
                        raise RuntimeError("internal invariant violated: strict_key is not None")
                    method = envelope.method
                    params = raw_obj.get("params") if isinstance(raw_obj.get("params"), dict) else {}
                    target_name: str | None = None
                    if method in {"tools/call", "prompts/get"}:
                        target_name = str(params.get("name", ""))
                    elif method == "resources/read":
                        target_name = str(params.get("uri", ""))

                    if method in STRICT_PIN_GATED_METHODS:
                        gate_err = await check_strict_server_pin_gate(
                            schema_lock=self.schema_lock,
                            config=self.config,
                            server_id=self.server_id,
                            method=method,
                            protocol_version=self._session_protocol_version,
                        )
                        if gate_err is not None:
                            await self._audit(
                                event_type="POLICY_VIOLATION",
                                action="BLOCK_CALL",
                                error_code=int(gate_err.code),
                                details=gate_err.data,
                            )
                            if not self._killed and not self._tripped:
                                await self._write_to_client(gate_err.to_jsonrpc_error_dict(req_id))
                            if not self._killed and getattr(self.audit, "audit_degraded", False):
                                await self._fail_closed_audit_degraded(drain_pending=True)
                            if self._killed and not getattr(client_reader, "_buffer", None):
                                break
                            continue

                    if method == "tools/call":
                        ok = await self._handle_tools_call_outbound(req_id, raw_obj, params)
                        if not ok:
                            if self._killed and not getattr(client_reader, "_buffer", None):
                                break
                            continue
                    # --- [H] başlangıç ---
                    elif not await self._scan_stdio_params_meta(
                        req_id, method, raw_obj, tool_name=target_name
                    ):
                        if not self._killed and getattr(self.audit, "audit_degraded", False):
                            await self._fail_closed_audit_degraded(drain_pending=True)
                        if self._killed and not getattr(client_reader, "_buffer", None):
                            break
                        continue
                    elif (
                        self.config.sanitizer.scan_extended_outbound
                        and method in {"prompts/get", "completion/complete"}
                        and not await self._handle_prompts_or_completion_outbound(
                            req_id, method, raw_obj, params
                        )
                    ):
                        if not self._killed and getattr(self.audit, "audit_degraded", False):
                            await self._fail_closed_audit_degraded(drain_pending=True)
                        if self._killed and not getattr(client_reader, "_buffer", None):
                            break
                        continue
                    elif (
                        self.config.sanitizer.scan_extended_outbound
                        and method in {"resources/read", "subscriptions/listen"}
                        and not await self._handle_resources_or_subscriptions_outbound(
                            req_id, method, raw_obj, params
                        )
                    ):
                        if not self._killed and getattr(self.audit, "audit_degraded", False):
                            await self._fail_closed_audit_degraded(drain_pending=True)
                        if self._killed and not getattr(client_reader, "_buffer", None):
                            break
                        continue

                    if self.config.sanitizer.scan_extended_outbound and not await self._handle_catchall_outbound_params(
                        req_id, method, raw_obj, is_notification=False, target_name=target_name
                    ):
                        if not self._killed and getattr(self.audit, "audit_degraded", False):
                            await self._fail_closed_audit_degraded(drain_pending=True)
                        if self._killed and not getattr(client_reader, "_buffer", None):
                            break
                        continue

                    if self._killed or self._tripped:
                        halted_err = (
                            make_audit_degraded_error()
                            if (not self._tripped and getattr(self.audit, "audit_degraded", False))
                            else SessionHaltedError("Session terminated by mcp-parity Kill-Switch")
                        )
                        await self._write_to_client(halted_err.to_jsonrpc_error_dict(req_id))
                        if not getattr(client_reader, "_buffer", None):
                            break
                        continue

                    cursor_val = params.get("cursor")
                    req_is_paginated = (
                        method in {"tools/list", "resources/list", "prompts/list"}
                        and isinstance(cursor_val, str)
                        and bool(cursor_val)
                    )
                    self._suppressed_ids.discard(strict_key)
                    self._pending[strict_key] = _PendingRequest(
                        req_id=req_id,
                        method=method,
                        target_name=target_name,
                        declared_protocol_version=spoken_proto,
                        is_paginated_page=req_is_paginated,
                        prompt_arguments=(
                            dict(params["arguments"])
                            if method == "prompts/get" and isinstance(params.get("arguments"), dict)
                            else None
                        ),
                    )
                    # --- [H] bitiş ---
                    if method in {"tools/list", "server/discover"}:
                        prev_ev = self._pending_pin_events.get(strict_key)
                        if prev_ev is not None:
                            prev_ev.set()
                        self._pending_pin_events[strict_key] = asyncio.Event()
                    await self._write_to_proc(raw_obj)
                elif isinstance(envelope, (JsonRpcNotification, JsonRpcResponse)):
                    # --- [H] başlangıç ---
                    if isinstance(envelope, JsonRpcNotification) and not await self._scan_stdio_params_meta(
                        None, envelope.method, raw_obj
                    ):
                        if not self._killed and getattr(self.audit, "audit_degraded", False):
                            await self._fail_closed_audit_degraded(drain_pending=True)
                        if self._killed and not getattr(client_reader, "_buffer", None):
                            break
                        continue
                    if (
                        isinstance(envelope, JsonRpcNotification)
                        and self.config.sanitizer.scan_extended_outbound
                        and not await self._handle_catchall_outbound_params(
                            None, envelope.method, raw_obj, is_notification=True
                        )
                    ):
                        if not self._killed and getattr(self.audit, "audit_degraded", False):
                            await self._fail_closed_audit_degraded(drain_pending=True)
                        if self._killed and not getattr(client_reader, "_buffer", None):
                            break
                        continue
                    if (
                        isinstance(envelope, JsonRpcResponse)
                        and self.config.sanitizer.scan_extended_outbound
                        and not await self._handle_client_response_outbound(envelope, raw_obj)
                    ):
                        if self._killed and not getattr(client_reader, "_buffer", None):
                            break
                        continue
                    # --- [H] bitiş ---
                    if self._killed or self._tripped:
                        if not getattr(client_reader, "_buffer", None):
                            break
                        continue
                    await self._write_to_proc(raw_obj)
        except asyncio.CancelledError:
            raise
        except SchemaDriftError as exc:
            self._latch_kill_state()
            exc.data.setdefault("action", ShieldErrorAction.KILL_CONNECTION.value)
            exc.data.setdefault("reason", ShieldErrorReason.SCHEMA_DRIFT_DETECTED.value)
            pending_errs = self._drain_remaining_pending_for_halt(
                reason=f"Session terminated: {exc.message}",
            )
            await self._audit(
                event_type="SCHEMA_DRIFT",
                action="KILL_CONNECTION",
                error_code=int(exc.code),
                details=exc.data,
            )
            await self.kill_switch(
                exc.message,
                client_error=exc.to_jsonrpc_error_dict(None),
            )
            for pe in pending_errs:
                await self._write_to_client(pe)
        except Exception as exc:
            self._latch_kill_state()
            int_err = ShieldError(
                "Internal proxy security enforcement error",
                code=JsonRpcErrorCode.INTERNAL_ERROR,
                http_status=500,
                data={
                    "action": ShieldErrorAction.KILL_CONNECTION.value,
                    "reason": "internal_proxy_error",
                },
            )
            pending_errs = self._drain_remaining_pending_for_halt(
                reason="Session terminated: internal proxy error",
            )
            await self._audit(
                event_type="INTERNAL_ERROR",
                action="KILL_CONNECTION",
                error_code=int(int_err.code),
                details={"reason": "internal_proxy_error", "error": str(exc)[:300]},
            )
            await self.kill_switch(
                f"Unexpected error in stdio client->server pump: {exc}",
                client_error=int_err.to_jsonrpc_error_dict(None),
            )
            for pe in pending_errs:
                await self._write_to_client(pe)
        finally:
            if proc.stdin is not None and not proc.stdin.is_closing():
                with contextlib.suppress(Exception):
                    proc.stdin.close()

# --- [S] başlangıç ---
    def _extract_oversize_id_head_tail(
        self, head_bytes: bytes, tail_bytes: bytes, *, pop_pending: bool = True
    ) -> tuple[JsonRpcId | None, bool]:
        """Extract offending id from head+tail without letting notifications steal pending IDs (SL-05, REG-03)."""
        head_txt = head_bytes[:4096].decode("utf-8", errors="replace")
        tail_txt = tail_bytes[-4096:].decode("utf-8", errors="replace")

        has_method_head = bool(re.search(r'"method"\s*:', head_txt[:2048]))
        has_result_or_error_head = bool(re.search(r'"(?:result|error)"\s*:', head_txt[:2048]))
        id_pat = re.compile(r'"id"\s*:\s*(-?\d+|"(?:[^"\\]|\\.)*")')

        # Search head prefix before nested params/result/error first, then right-to-left in tail
        head_prefix = head_txt[:2048]
        for stop_key in ('"params"', '"result"', '"error"'):
            idx = head_prefix.find(stop_key)
            if idx != -1:
                head_prefix = head_prefix[:idx]

        head_candidates: list[JsonRpcId] = []
        tail_candidates: list[JsonRpcId] = []
        for m in id_pat.finditer(head_prefix):
            with contextlib.suppress(Exception):
                head_candidates.append(json.loads(m.group(1)))
        head_hint = extract_id_best_effort(head_bytes)
        if head_hint is not None:
            head_candidates.append(head_hint)

        tail_matches = list(id_pat.finditer(tail_txt))
        for m in reversed(tail_matches):
            with contextlib.suppress(Exception):
                tail_candidates.append(json.loads(m.group(1)))
        tail_hint = extract_id_best_effort(tail_bytes)
        if tail_hint is not None:
            tail_candidates.append(tail_hint)

        candidates = head_candidates + tail_candidates

        is_probable_notification = (
            has_method_head and not has_result_or_error_head and not candidates
        )
        if is_probable_notification:
            return None, True

        for cand in candidates:
            cand_key = _make_strict_id_key(cand)
            if cand_key is not None and cand_key in self._pending:
                if pop_pending:
                    entry = self._pending.pop(cand_key)
                    self._suppressed_ids.add(cand_key)
                    pev = self._pending_pin_events.pop(cand_key, None)
                    if pev is not None:
                        pev.set()
                    return entry.req_id, False
                return cand, False

        if candidates:
            return candidates[0], False

        if pop_pending and len(self._pending) == 1:
            only_key = next(iter(self._pending))
            entry = self._pending.pop(only_key)
            self._suppressed_ids.add(only_key)
            pev = self._pending_pin_events.pop(only_key, None)
            if pev is not None:
                pev.set()
            return entry.req_id, False
        return None, False

    def _extract_pending_id_from_truncated_head(self, raw_bytes: bytes) -> JsonRpcId | None:
        if not raw_bytes or not self._pending:
            return None
        tail = getattr(self, "_last_oversize_tail", b"")
        matched_id, _ = self._extract_oversize_id_head_tail(
            raw_bytes, tail, pop_pending=False
        )
        matched_key = _make_strict_id_key(matched_id)
        if matched_key is not None and matched_key in self._pending:
            return matched_id
        return None

    def _pop_single_or_matching_pending_for_error(
        self, raw_bytes: bytes
    ) -> JsonRpcId | None:
        tail = getattr(self, "_last_oversize_tail", b"")
        matched_id, is_notif = self._extract_oversize_id_head_tail(
            raw_bytes, tail, pop_pending=True
        )
        if is_notif:
            return None
        return matched_id

    async def _read_stdout_line_bounded(
        self,
        reader: asyncio.StreamReader,
        extra_canaries: tuple[str, ...],
    ) -> tuple[bytes, bool, bool, bytes]:
        """Read one server stdout NDJSON line; capture head+tail and scan for plaintext/encoded canaries."""
        self._last_oversize_tail = b""
        self._last_oversize_cap_exceeded = False
        self._last_oversize_clean_newline = False
        max_bytes = int(self.config.max_line_bytes)
        drain_cap = self._stdio_drain_cap_bytes()
        has_canaries = bool(self._collect_all_canary_tokens(extra_canaries))

        try:
            line = await reader.readuntil(b"\n")
            if len(line) <= max_bytes:
                return line, False, False, b""
            head = line[:4096]
            tail = line[-4096:]
            self._last_oversize_tail = tail
            self._last_oversize_clean_newline = True
            self._last_oversize_cap_exceeded = len(line) > drain_cap
            canary_hit = False
            if has_canaries:
                pos = 0
                txt = line.decode("utf-8", errors="replace")
                while pos < len(txt):
                    win = txt[max(0, pos - 2048) : pos + 65536]
                    if self._window_has_canary_or_encoded(win, extra_canaries):
                        canary_hit = True
                        break
                    pos += 65536
            return head, True, canary_hit, head
        except asyncio.IncompleteReadError as inc:
            partial = inc.partial
            if len(partial) <= max_bytes:
                return partial, False, False, b""
            self._last_oversize_tail = partial[-4096:]
            self._last_oversize_clean_newline = partial.endswith(b"\n")
            self._last_oversize_cap_exceeded = len(partial) > drain_cap
            canary_hit = False
            if has_canaries:
                canary_hit = self._window_has_canary_or_encoded(
                    partial.decode("utf-8", errors="replace"), extra_canaries
                )
            return partial[:4096], True, canary_hit, partial[:4096]
        except asyncio.LimitOverrunError:
            pass

        head_chunks: list[bytes] = []
        head_len = 0
        tail_buf = b""
        total_discarded = 0
        canary_hit = False
        tail_overlap = ""
        clean_newline = False

        while True:
            try:
                chunk = await reader.readuntil(b"\n")
                done = True
                clean_newline = True
            except asyncio.IncompleteReadError as inc:
                chunk = inc.partial
                done = True
                clean_newline = chunk.endswith(b"\n")
            except asyncio.LimitOverrunError as lim_exc:
                take = max(1, min(65536, lim_exc.consumed or 65536))
                chunk = await reader.readexactly(take)
                done = b"\n" in chunk
                if done:
                    clean_newline = True

            if chunk:
                total_discarded += len(chunk)
                if head_len < 4096:
                    take_head = chunk[: 4096 - head_len]
                    head_chunks.append(take_head)
                    head_len += len(take_head)
                tail_buf = (tail_buf + chunk)[-4096:]
                if has_canaries and not canary_hit:
                    chunk_txt = chunk.decode("utf-8", errors="replace")
                    window = tail_overlap + chunk_txt
                    if self._window_has_canary_or_encoded(window, extra_canaries):
                        canary_hit = True
                    tail_overlap = window[-2048:]
                if total_discarded > drain_cap:
                    self._last_oversize_cap_exceeded = True
                    clean_newline = False
                    break
            if done:
                break

        self._last_oversize_clean_newline = clean_newline
        self._last_oversize_tail = tail_buf
        head_bytes = b"".join(head_chunks)
        return head_bytes, True, canary_hit, head_bytes

    async def _pump_server_to_client(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            raise RuntimeError("internal invariant violated: proc is not None and proc.stdout is not None")
        extra_canaries = (self._canary_token,) if self._canary_token else ()
        safe_server_id = sanitize_console_text(self.server_id, self.pipeline)

        current_reply_id: JsonRpcId | None = None
        try:
            while not (self._killed or self._tripped):
                current_reply_id = None
                try:
                    raw_line, oversized, oversize_canary, oversize_head = (
                        await self._read_stdout_line_bounded(proc.stdout, extra_canaries)
                    )
                except ValueError as exc:
                    if self._killed or self._tripped:
                        break
                    self._latch_kill_state()
                    err_id, is_notif = self._extract_oversize_id_head_tail(b"", b"", pop_pending=True)
                    line_err = PolicyViolationError(
                        "Upstream stdio line exceeded max_line_bytes; terminating session",
                        data={
                            "action": ShieldErrorAction.KILL_CONNECTION.value,
                            "reason": "response_too_large",
                            "max_line_bytes": self.config.max_line_bytes,
                            "is_notification": is_notif,
                        },
                    )
                    pending_errs = self._drain_remaining_pending_for_halt(
                        reason="Session terminated: upstream response exceeded max_line_bytes",
                        exclude_id=err_id,
                    )
                    await self._audit(
                        event_type="POLICY_VIOLATION",
                        action="KILL_CONNECTION",
                        error_code=int(line_err.code),
                        details=line_err.data,
                    )
                    await self.kill_switch(
                        f"Upstream stdio line exceeded max_line_bytes: {exc}",
                        client_error=line_err.to_jsonrpc_error_dict(None if is_notif else err_id),
                    )
                    for pe in pending_errs:
                        await self._write_to_client(pe)
                    safe_exc = sanitize_console_text(str(exc)[:300], self.pipeline)
                    safe_console_print(
                        self.telemetry,
                        f"[red]Subprocess stdout line exceeded max_line_bytes; session terminated: {safe_exc}[/red]",
                    )
                    break

                if self._killed or self._tripped:
                    break

                if oversized:
                    tail_bytes = getattr(self, "_last_oversize_tail", b"")
                    cap_exceeded = bool(getattr(self, "_last_oversize_cap_exceeded", False))
                    clean_newline = bool(getattr(self, "_last_oversize_clean_newline", False))
                    err_id, is_notif = self._extract_oversize_id_head_tail(
                        oversize_head, tail_bytes, pop_pending=True
                    )
                    if oversize_canary:
                        self._latch_kill_state()
                        synth = EngineVerdict(
                            action=RiskAction.KILL_CONNECTION,
                            risk_score=1.0,
                            blocked_error_code=int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED),
                        )
                        canary_err = CanaryLeakError(
                            "Canary environment token leaked by MCP subprocess",
                            data={"server_id": self.server_id},
                        )
                        client_err_id = None if is_notif else err_id
                        pending_errs = self._drain_remaining_pending_for_halt(
                            reason="Session terminated: canary token leaked by subprocess",
                            exclude_id=client_err_id,
                        )
                        await self._audit(
                            event_type="SANITIZER_VERDICT",
                            action="KILL_CONNECTION",
                            rule_id="CANARY_TOKEN_LEAK",
                            error_code=int(canary_err.code),
                            risk_score=1.0,
                            details=canary_err.data,
                        )
                        await self.kill_switch(
                            "Canary token leaked by subprocess",
                            client_error=canary_err.to_jsonrpc_error_dict(client_err_id),
                        )
                        for pe in pending_errs:
                            await self._write_to_client(pe)
                        safe_render_verdict_alert(self.telemetry, self.server_id, synth)
                        break

                    # D3: Cleanly '\n'-terminated server lines within drain_cap and free of canaries
                    # return non-fatal BLOCK_CALL (-32090) with actionable max_scan_bytes guidance.
                    if not cap_exceeded and clean_newline:
                        eff_scan_bytes = self._effective_max_scan_bytes()
                        line_err = PolicyViolationError(
                            f"Upstream stdio line exceeded max_line_bytes ({self.config.max_line_bytes} bytes; "
                            f"current max_scan_bytes={eff_scan_bytes}). "
                            "Increase [sanitizer] max_scan_bytes in your config TOML or pass --max-scan-bytes.",
                            data={
                                "action": ShieldErrorAction.BLOCK_CALL.value,
                                "reason": "response_too_large",
                                "max_line_bytes": self.config.max_line_bytes,
                                "max_scan_bytes": eff_scan_bytes,
                                "is_notification": is_notif,
                            },
                        )
                        offending_err_id = None if is_notif else err_id
                        await self._audit(
                            event_type="POLICY_VIOLATION",
                            action="BLOCK_CALL",
                            error_code=int(line_err.code),
                            details=line_err.data,
                        )
                        if self._killed or self._tripped:
                            break
                        await self._write_to_client(
                            line_err.to_jsonrpc_error_dict(offending_err_id)
                        )
                        safe_console_print(
                            self.telemetry,
                            f"[yellow]Subprocess stdout line exceeded max_line_bytes ({self.config.max_line_bytes} bytes); blocked non-fatally.[/yellow]",
                        )
                        if getattr(self.audit, "audit_degraded", False):
                            await self._fail_closed_audit_degraded(drain_pending=True)
                            break
                        continue

                    # Fail-Closed KILL_CONNECTION only when drain_cap is exceeded or framing is lost.
                    self._latch_kill_state()
                    reason_str = (
                        "response_drain_cap_exceeded" if cap_exceeded else "response_framing_lost"
                    )
                    line_err = PolicyViolationError(
                        f"Upstream stdio line exceeded max_line_bytes ({self.config.max_line_bytes} bytes); terminating session",
                        data={
                            "action": ShieldErrorAction.KILL_CONNECTION.value,
                            "reason": reason_str,
                            "max_line_bytes": self.config.max_line_bytes,
                            "is_notification": is_notif,
                        },
                    )
                    offending_err_id = None if is_notif else err_id
                    pending_errs = self._drain_remaining_pending_for_halt(
                        reason=f"Session terminated: upstream stdio line exceeded max_line_bytes ({reason_str})",
                        exclude_id=offending_err_id,
                    )
                    await self._audit(
                        event_type="POLICY_VIOLATION",
                        action="KILL_CONNECTION",
                        error_code=int(line_err.code),
                        details=line_err.data,
                    )
                    await self.kill_switch(
                        f"Upstream stdio line exceeded max_line_bytes ({reason_str})",
                        client_error=line_err.to_jsonrpc_error_dict(offending_err_id),
                    )
                    for pe in pending_errs:
                        await self._write_to_client(pe)
                    safe_console_print(
                        self.telemetry,
                        f"[red]Subprocess stdout line exceeded max_line_bytes ({self.config.max_line_bytes} bytes); session terminated fail-closed.[/red]",
                    )
                    break
# --- [S] bitiş ---

                if not raw_line:
                    break
                stripped = raw_line.strip()
                if not stripped:
                    continue

                raw_text = stripped.decode("utf-8", errors="replace")

                # 1) Immediate canary check before any JSON/non-JSON branching
                if has_configured_canaries(
                    self.config, self.pipeline, extra_canaries
                ) and contains_canary_token(raw_text, self.config, self.pipeline, extra_canaries):
                    self._latch_kill_state()
                    err_id = self._pop_single_or_matching_pending_for_error(stripped)
                    if err_id is None and self._pending:
                        first_key = next(iter(self._pending))
                        err_id = self._pending.pop(first_key).req_id
                        pev = self._pending_pin_events.pop(first_key, None)
                        if pev is not None:
                            pev.set()
                    synth = EngineVerdict(
                        action=RiskAction.KILL_CONNECTION,
                        risk_score=1.0,
                        blocked_error_code=int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED),
                    )
                    canary_err = CanaryLeakError(
                        "Canary environment token leaked by MCP subprocess",
                        data={"server_id": self.server_id},
                    )
                    pending_errs = self._drain_remaining_pending_for_halt(
                        reason="Session terminated: canary token leaked by subprocess",
                        exclude_id=err_id,
                    )
                    await self._audit(
                        event_type="SANITIZER_VERDICT",
                        action="KILL_CONNECTION",
                        rule_id="CANARY_TOKEN_LEAK",
                        error_code=int(canary_err.code),
                        risk_score=1.0,
                        details=canary_err.data,
                    )
                    await self.kill_switch(
                        "Canary token leaked by subprocess",
                        client_error=canary_err.to_jsonrpc_error_dict(err_id),
                    )
                    for pe in pending_errs:
                        await self._write_to_client(pe)
                    safe_render_verdict_alert(self.telemetry, self.server_id, synth)
                    break

                # 2) Pre-parse strictly to separate non-JSON stdout debug lines from JSON-RPC frames
                parsed: Any = None
                pre_parse_fatal = False
                if len(stripped) > self.config.max_response_bytes:
                    pre_parse_fatal = True
                else:
                    try:
                        parsed = parse_json_strict(stripped, max_depth=self.config.max_json_depth)
                    except HeaderMismatchError as dup_exc:
                        err_id = self._pop_single_or_matching_pending_for_error(stripped)
                        await self._audit(
                            event_type="HEADER_MISMATCH",
                            action="BLOCK_CALL",
                            error_code=int(dup_exc.code),
                            details=dup_exc.data,
                        )
                        if self._killed or self._tripped:
                            break
                        await self._write_to_client(dup_exc.to_jsonrpc_error_dict(err_id))
                        if getattr(self.audit, "audit_degraded", False):
                            await self._fail_closed_audit_degraded(drain_pending=True)
                            break
                        continue
                    except ShieldError as parse_exc:
                        reason = parse_exc.data.get("reason")
                        if reason in {"json_depth_exceeded", "nonfinite_json_constant"}:
                            pre_parse_fatal = True
                        else:
                            safe_noise = sanitize_console_text(raw_text[:500], self.pipeline)
                            safe_console_print(
                                self.telemetry,
                                f"[yellow]Non-JSON stdout ignored from {safe_server_id}: {safe_noise}[/yellow]",
                            )
                            continue

                if pre_parse_fatal:
                    self._last_oversize_tail = stripped[-4096:]
                    err_id = self._pop_single_or_matching_pending_for_error(stripped)
                    kill_reasons_pre: list[str] = []

                    async def _defer_pre_kill(reason: str) -> None:
                        self._latch_kill_state()
                        kill_reasons_pre.append(reason)  # noqa: B023 - closure is awaited within this loop iteration

                    deferred_pre_tel = _DeferredTelemetrySink(self.telemetry)
                    pv_tok_pre = set_audit_protocol_version(self._session_protocol_version)
                    try:
                        res_pre = await inspect_inbound_rpc_bytes(
                            stripped,
                            server_id=self.server_id,
                            endpoint_or_cmd=self._endpoint_or_cmd,
                            transport="stdio",
                            config=self.config,
                            schema_lock=self.schema_lock,
                            pipeline=self.pipeline,
                            telemetry=deferred_pre_tel,  # type: ignore[arg-type]
                            audit=self.audit,
                            on_kill=_defer_pre_kill,
                            extra_canaries=extra_canaries,
                        )
                    finally:
                        reset_audit_protocol_version(pv_tok_pre)
                    if res_pre.error is None:
                        raise RuntimeError("internal invariant violated: res_pre.error is not None")
                    is_killed_pre = bool(res_pre.killed or kill_reasons_pre)
                    if not is_killed_pre and (self._killed or self._tripped):
                        deferred_pre_tel.flush()
                        break
                    err_dict_pre = res_pre.error.to_jsonrpc_error_dict(err_id)
                    if is_killed_pre:
                        pending_errs = self._drain_remaining_pending_for_halt(
                            reason=f"Session terminated: {kill_reasons_pre[0] if kill_reasons_pre else res_pre.error.message}",
                            exclude_id=err_id,
                        )
                        await self.kill_switch(
                            kill_reasons_pre[0] if kill_reasons_pre else res_pre.error.message,
                            client_error=err_dict_pre,
                        )
                        for pe in pending_errs:
                            await self._write_to_client(pe)
                        deferred_pre_tel.flush()
                        break
                    await self._write_to_client(err_dict_pre)
                    deferred_pre_tel.flush()
                    if getattr(self.audit, "audit_degraded", False):
                        await self._fail_closed_audit_degraded(drain_pending=True)
                        break
                    continue

                # 3) Internal re-verify probe routing
                if (
                    isinstance(parsed, dict)
                    and "method" not in parsed
                    and "id" in parsed
                    and isinstance(parsed["id"], str)
                    and parsed["id"] in self._internal_probes
                ):
                    fut = self._internal_probes.pop(parsed["id"])
                    if not fut.done():
                        fut.set_result(parsed)
                    continue

                # 4) Suppressed response IDs (already resolved via error)
                if isinstance(parsed, dict) and "method" not in parsed and "id" in parsed:
                    sup_key = _make_strict_id_key(parsed.get("id"))
                    if sup_key is not None and sup_key in self._suppressed_ids:
                        self._suppressed_ids.discard(sup_key)
                        continue

                # 5) Determine strict pending correlation context
                bind_prompt_get_arguments(None)
                req_method: str | None = None
                target_name: str | None = None
                expected_id: JsonRpcId | None = None
                enforce_expected_id = False
                allow_responses = True
                matched_pin_key: _StrictIdKey | None = None
                batch_pin_keys: list[_StrictIdKey] = []
                batch_item_contexts: list[BatchItemContext] | None = None
                error_reply_id: JsonRpcId | None = None
                popped_batch_req_ids: list[JsonRpcId] = []
                unsolicited_unrelated_response = False
                # --- [H] başlangıç ---
                pending_declared_proto: str | None = None
                # --- [H] bitiş ---
                req_is_paginated_page = False

                if isinstance(parsed, dict):
                    if parsed.get("jsonrpc") != "2.0" and not self._pending:
                        safe_nonrpc = sanitize_console_text(raw_text[:500], self.pipeline)
                        safe_console_print(
                            self.telemetry,
                            f"[yellow]Non-JSON-RPC line ignored from {safe_server_id}: {safe_nonrpc}[/yellow]",
                        )
                        continue

                    if "method" in parsed:
                        # Server-initiated request or notification: NEVER touch self._pending!
                        enforce_expected_id = False
                        allow_responses = False
                    elif "result" in parsed or "error" in parsed:
                        msg_id = parsed.get("id") if "id" in parsed else None
                        strict_key = _make_strict_id_key(msg_id)
                        if strict_key is not None and strict_key in self._pending:
                            pending = self._pending.pop(strict_key)
                            matched_pin_key = strict_key
                            req_method = pending.method
                            target_name = pending.target_name
                            bind_prompt_get_arguments(pending.prompt_arguments)
                            expected_id = pending.req_id
                            error_reply_id = pending.req_id
                            enforce_expected_id = True
                            allow_responses = True
                            # --- [H] başlangıç ---
                            pending_declared_proto = pending.declared_protocol_version
                            # --- [H] bitiş ---
                            req_is_paginated_page = pending.is_paginated_page
                        elif "error" in parsed and "id" in parsed and msg_id is None:
                            if len(self._pending) == 1:
                                only_key = next(iter(self._pending))
                                pending = self._pending.pop(only_key)
                                matched_pin_key = only_key
                                req_method = pending.method
                                target_name = pending.target_name
                                expected_id = pending.req_id
                                error_reply_id = pending.req_id
                                enforce_expected_id = True
                                allow_responses = True
                                req_is_paginated_page = pending.is_paginated_page
                            elif len(self._pending) >= 2:
                                # RFC/JSON-RPC 2.0: id:null error when multiple requests are in flight
                                error_reply_id = None
                                expected_id = None
                                enforce_expected_id = False
                                allow_responses = True
                            else:
                                error_reply_id = None
                                expected_id = None
                                enforce_expected_id = True
                                allow_responses = False
                                unsolicited_unrelated_response = True
                        else:
                            # L-1: Response id does NOT strictly match any pending request!
                            cand_key: _StrictIdKey | None = None
                            if msg_id is not None and not isinstance(msg_id, bool):
                                msg_id_str = str(msg_id)
                                for pk, pv in self._pending.items():
                                    if str(pv.req_id) == msg_id_str:
                                        cand_key = pk
                                        break
                            if cand_key is None and len(self._pending) == 1:
                                cand_key = next(iter(self._pending))

                            if cand_key is not None:
                                cand = self._pending.pop(cand_key)
                                self._suppressed_ids.add(cand_key)
                                matched_pin_key = cand_key
                                req_method = cand.method
                                target_name = cand.target_name
                                expected_id = cand.req_id
                                error_reply_id = cand.req_id
                                enforce_expected_id = True
                                allow_responses = True
                                req_is_paginated_page = cand.is_paginated_page
                            else:
                                expected_id = None
                                enforce_expected_id = True
                                allow_responses = False
                                unsolicited_unrelated_response = True
                    else:
                        error_reply_id = self._pop_single_or_matching_pending_for_error(stripped)
                elif isinstance(parsed, list):
                    # R-A2: Every response item in a batch must strictly match (type(id), id) in _pending
                    batch_item_contexts = []
                    matched_any_strict = False
                    single_pending_key: _StrictIdKey | None = (
                        next(iter(self._pending)) if len(self._pending) == 1 else None
                    )
                    for item in parsed:
                        if not isinstance(item, dict):
                            batch_item_contexts.append(BatchItemContext())
                            continue
                        if "method" in item:
                            batch_item_contexts.append(BatchItemContext(enforce_expected_id=False))
                            continue
                        item_id = item.get("id") if "id" in item else None
                        ik = _make_strict_id_key(item_id)
                        if (
                            ("result" in item or "error" in item)
                            and ik is not None
                            and ik in self._pending
                        ):
                            matched_any_strict = True
                            p_item = self._pending.pop(ik)
                            popped_batch_req_ids.append(p_item.req_id)
                            batch_pin_keys.append(ik)
                            if error_reply_id is None:
                                error_reply_id = p_item.req_id
                            batch_item_kwargs: dict[str, Any] = {}
                            if _BATCH_CTX_SUPPORTS_IS_PAGINATED_PAGE:
                                batch_item_kwargs["is_paginated_page"] = p_item.is_paginated_page
                            batch_item_contexts.append(
                                BatchItemContext(
                                    req_method=p_item.method,
                                    target_name=p_item.target_name,
                                    expected_id=p_item.req_id,
                                    enforce_expected_id=True,
                                    **batch_item_kwargs,
                                )
                            )
                        elif "result" in item or "error" in item:
                            reject_err = PolicyViolationError(
                                "Upstream batch response id does not match any pending request",
                                data={
                                    "action": ShieldErrorAction.BLOCK_CALL.value,
                                    "reason": "response_id_mismatch",
                                },
                            )
                            await self._audit(
                                event_type="POLICY_VIOLATION",
                                action="BLOCK_CALL",
                                error_code=int(reject_err.code),
                                details=reject_err.data,
                            )
                            if item_id is not None and not isinstance(item_id, bool):
                                item_id_str = str(item_id)
                                for pk in list(self._pending_pin_events):
                                    if str(pk[1]) == item_id_str:
                                        batch_pin_keys.append(pk)
                            batch_item_contexts.append(
                                BatchItemContext(
                                    expected_id=None,
                                    enforce_expected_id=True,
                                    reject_error=reject_err,
                                )
                            )
                        else:
                            batch_item_contexts.append(
                                BatchItemContext(expected_id=None, enforce_expected_id=True)
                            )

                    if (
                        not matched_any_strict
                        and single_pending_key is not None
                        and single_pending_key in self._pending_pin_events
                    ):
                        batch_pin_keys.append(single_pending_key)
                    if (
                        not matched_any_strict
                        and not self._pending
                        and not any(isinstance(it, dict) and "method" in it for it in parsed)
                    ):
                        allow_responses = False
                        unsolicited_unrelated_response = True
                else:
                    if not self._pending:
                        safe_scalar = sanitize_console_text(raw_text[:500], self.pipeline)
                        safe_console_print(
                            self.telemetry,
                            f"[yellow]Non-JSON-RPC line ignored from {safe_server_id}: {safe_scalar}[/yellow]",
                        )
                        continue
                    error_reply_id = self._pop_single_or_matching_pending_for_error(stripped)

                # 6) Shared fail-closed inbound inspection via base.inspect_inbound_rpc_bytes
                current_reply_id = (
                    error_reply_id
                    if error_reply_id is not None
                    else extract_id_best_effort(stripped)
                )
                kill_reasons: list[str] = []

                async def _defer_kill(reason: str) -> None:
                    self._latch_kill_state()
                    kill_reasons.append(reason)  # noqa: B023 - closure is awaited within this loop iteration

                deferred_in_tel = _DeferredTelemetrySink(self.telemetry)
                pv_tok_in = set_audit_protocol_version(self._session_protocol_version)
                extra_inspect_kwargs: dict[str, Any] = {}
                if _INSPECT_SUPPORTS_IS_PAGINATED_PAGE:
                    extra_inspect_kwargs["is_paginated_page"] = req_is_paginated_page
                try:
                    res = await inspect_inbound_rpc_bytes(
                        stripped,
                        server_id=self.server_id,
                        endpoint_or_cmd=self._endpoint_or_cmd,
                        transport="stdio",
                        config=self.config,
                        schema_lock=self.schema_lock,
                        pipeline=self.pipeline,
                        telemetry=deferred_in_tel,  # type: ignore[arg-type]
                        audit=self.audit,
                        on_kill=_defer_kill,
                        auth_guard=None,
                        req_method=req_method,
                        target_name=target_name,
                        expected_id=expected_id,
                        enforce_expected_id=enforce_expected_id,
                        allow_responses=allow_responses,
                        extra_canaries=extra_canaries,
                        batch_item_contexts=batch_item_contexts,
                        **extra_inspect_kwargs,
                    )
                finally:
                    reset_audit_protocol_version(pv_tok_in)
                    if matched_pin_key is not None:
                        pin_ev = self._pending_pin_events.pop(matched_pin_key, None)
                        if pin_ev is not None:
                            pin_ev.set()
                    for bpk in batch_pin_keys:
                        pin_ev = self._pending_pin_events.pop(bpk, None)
                        if pin_ev is not None:
                            pin_ev.set()

                is_killed = bool(res.killed or kill_reasons)
                if not is_killed and (self._killed or self._tripped):
                    deferred_in_tel.flush()
                    break

                if res.server_errors and not is_killed:
                    for srv_err in res.server_errors:
                        await self._write_to_proc(srv_err)

                # 7a) Server-initiated push request (Madde 10 isolation)
                if res.is_server_request:
                    raw_pid = parsed.get("id") if isinstance(parsed, dict) else None
                    push_id: JsonRpcId | None = (
                        raw_pid
                        if isinstance(raw_pid, (str, int)) and not isinstance(raw_pid, bool)
                        else None
                    )
                    if res.error is not None:
                        if not is_killed:
                            # BLOCK_CALL: reply minimal -32603 error ONLY upstream to proc.stdin; NEVER touch _pending!
                            await self._write_to_proc(build_minimal_server_policy_error(push_id))
                            deferred_in_tel.flush()
                            if getattr(self.audit, "audit_degraded", False):
                                await self._fail_closed_audit_degraded(drain_pending=True)
                                break
                            continue

                        client_err_id: JsonRpcId | None = (
                            push_id if _make_strict_id_key(push_id) is not None else None
                        )
                        if self._pending:
                            pend_key = next(iter(self._pending))
                            pend_entry = self._pending.pop(pend_key)
                            self._suppressed_ids.add(pend_key)
                            pev = self._pending_pin_events.pop(pend_key, None)
                            if pev is not None:
                                pev.set()
                            client_err_id = pend_entry.req_id
                        pending_errs = self._drain_remaining_pending_for_halt(
                            reason=f"Session terminated: {kill_reasons[0] if kill_reasons else res.error.message}",
                            exclude_id=client_err_id,
                        )
                        await self.kill_switch(
                            kill_reasons[0] if kill_reasons else res.error.message,
                            client_error=res.error.to_jsonrpc_error_dict(client_err_id),
                        )
                        for pe in pending_errs:
                            await self._write_to_client(pe)
                        deferred_in_tel.flush()
                        break

                    if getattr(self.audit, "audit_degraded", False):
                        await self._write_to_proc(build_minimal_server_policy_error(push_id))
                        deferred_in_tel.flush()
                        await self._fail_closed_audit_degraded(drain_pending=True)
                        break
                    if not isinstance(res.payload, dict):
                        raise RuntimeError("internal invariant violated: isinstance(res.payload, dict)")
                    if self._killed or self._tripped:
                        deferred_in_tel.flush()
                        break
                    await self._write_to_client(res.payload)
                    deferred_in_tel.flush()
                    continue

                # 7b) Server-initiated notification
                if res.is_notification:
                    if res.error is not None:
                        if is_killed:
                            notif_err_id: JsonRpcId | None = None
                            if self._pending:
                                pend_key = next(iter(self._pending))
                                pend_entry = self._pending.pop(pend_key)
                                self._suppressed_ids.add(pend_key)
                                pev = self._pending_pin_events.pop(pend_key, None)
                                if pev is not None:
                                    pev.set()
                                notif_err_id = pend_entry.req_id
                            pending_errs = self._drain_remaining_pending_for_halt(
                                reason=f"Session terminated: {kill_reasons[0] if kill_reasons else res.error.message}",
                                exclude_id=notif_err_id,
                            )
                            await self.kill_switch(
                                kill_reasons[0] if kill_reasons else res.error.message,
                                client_error=(
                                    res.error.to_jsonrpc_error_dict(notif_err_id)
                                    if notif_err_id is not None
                                    else None
                                ),
                            )
                            for pe in pending_errs:
                                await self._write_to_client(pe)
                            deferred_in_tel.flush()
                            break
                        deferred_in_tel.flush()
                        if getattr(self.audit, "audit_degraded", False):
                            await self._fail_closed_audit_degraded(drain_pending=True)
                            break
                        continue

                    if getattr(self.audit, "audit_degraded", False):
                        deferred_in_tel.flush()
                        await self._fail_closed_audit_degraded(drain_pending=True)
                        break
                    if not isinstance(res.payload, dict):
                        raise RuntimeError("internal invariant violated: isinstance(res.payload, dict)")
                    if self._killed or self._tripped:
                        deferred_in_tel.flush()
                        break
                    await self._write_to_client(res.payload)
                    deferred_in_tel.flush()
                    continue

                # 7c) Response or Batch array
                if res.error is not None:
                    # --- [H] başlangıç ---
                    if req_method == "initialize" and not self._handshake_completed:
                        self._session_protocol_version = None
                    # --- [H] bitiş ---
                    if unsolicited_unrelated_response and not is_killed:
                        deferred_in_tel.flush()
                        if getattr(self.audit, "audit_degraded", False):
                            await self._fail_closed_audit_degraded(drain_pending=True)
                            break
                        continue
                    reply_id = res.error_id if res.error_id is not None else error_reply_id
                    err_dict = res.error.to_jsonrpc_error_dict(reply_id)
                    if is_killed:
                        halt_reason = (
                            f"Session terminated: {kill_reasons[0] if kill_reasons else res.error.message}"
                        )
                        pending_errs = self._drain_remaining_pending_for_halt(
                            reason=halt_reason,
                            exclude_id=reply_id,
                        )
                        if res.error_id is None and len(popped_batch_req_ids) > 1:
                            reply_key = _make_strict_id_key(reply_id)
                            for b_rid in popped_batch_req_ids:
                                if _make_strict_id_key(b_rid) != reply_key:
                                    pending_errs.append(
                                        SessionHaltedError(halt_reason).to_jsonrpc_error_dict(b_rid)
                                    )
                        await self.kill_switch(
                            kill_reasons[0] if kill_reasons else res.error.message,
                            client_error=err_dict,
                        )
                        for pe in pending_errs:
                            await self._write_to_client(pe)
                        deferred_in_tel.flush()
                        break
                    if self._killed or self._tripped:
                        deferred_in_tel.flush()
                        break
                    if res.error_id is None and len(popped_batch_req_ids) > 1:
                        for b_rid in popped_batch_req_ids:
                            await self._write_to_client(
                                res.error.to_jsonrpc_error_dict(b_rid)
                            )
                    else:
                        await self._write_to_client(err_dict)
                    deferred_in_tel.flush()
                    if getattr(self.audit, "audit_degraded", False):
                        await self._fail_closed_audit_degraded(drain_pending=True)
                        break
                    continue

                if getattr(self.audit, "audit_degraded", False):
                    if isinstance(res.payload, list):
                        deg_payload: dict[str, Any] | list[dict[str, Any]] = [
                            item
                            if (isinstance(item, dict) and "error" in item)
                            else make_audit_degraded_error().to_jsonrpc_error_dict(
                                item.get("id") if isinstance(item, dict) else None
                            )
                            for item in res.payload
                        ]
                    else:
                        deg_payload = make_audit_degraded_error().to_jsonrpc_error_dict(
                            current_reply_id
                        )
                    deferred_in_tel.flush()
                    await self._fail_closed_audit_degraded(
                        client_error=deg_payload, drain_pending=True
                    )
                    break
                if res.payload is None and res.server_errors:
                    deferred_in_tel.flush()
                    continue
                if res.payload is None:
                    raise RuntimeError("internal invariant violated: res.payload is not None")
                # --- [H] başlangıç ---
                if req_method == "initialize" and isinstance(res.payload, dict):
                    if "error" in res.payload:
                        if not self._handshake_completed:
                            self._session_protocol_version = None
                    elif "result" in res.payload:
                        try:
                            negotiated_proto = self._validate_upstream_initialize_result(
                                res.payload.get("result"),
                                expected=pending_declared_proto or self._session_protocol_version,
                            )
                        except HeaderMismatchError as exc:
                            if not self._handshake_completed:
                                self._session_protocol_version = None
                            await self._audit(
                                event_type="HEADER_MISMATCH",
                                action="BLOCK_CALL",
                                error_code=int(exc.code),
                                details=exc.data,
                            )
                            if self._killed or self._tripped:
                                deferred_in_tel.flush()
                                break
                            await self._write_to_client(
                                exc.to_jsonrpc_error_dict(current_reply_id)
                            )
                            deferred_in_tel.flush()
                            if getattr(self.audit, "audit_degraded", False):
                                await self._fail_closed_audit_degraded(drain_pending=True)
                                break
                            continue
                        self._handshake_completed = True
                        if negotiated_proto is not None:
                            self._session_protocol_version = negotiated_proto
                            if negotiated_proto not in self._logged_protocol_eras:
                                self._logged_protocol_eras.add(negotiated_proto)
                                await self._audit(
                                    event_type="PROTOCOL_SESSION",
                                    action="ALLOW",
                                    details={"protocol_version": negotiated_proto},
                                )
                elif (
                    req_method == "server/discover"
                    and isinstance(res.payload, dict)
                    and isinstance(res.payload.get("result"), dict)
                ):
                    self._handshake_completed = True
                    disc_proto = self._session_protocol_version or MODERN_PROTOCOL_VERSION
                    if disc_proto not in self._logged_protocol_eras:
                        self._logged_protocol_eras.add(disc_proto)
                        await self._audit(
                            event_type="PROTOCOL_SESSION",
                            action="ALLOW",
                            details={"protocol_version": disc_proto},
                        )
                # --- [H] bitiş ---
                if self._killed or self._tripped:
                    deferred_in_tel.flush()
                    break
                await self._write_to_client(res.payload)
                deferred_in_tel.flush()
        except asyncio.CancelledError:
            raise
        except SchemaDriftError as exc:
            self._latch_kill_state()
            err_id = (
                current_reply_id
                if current_reply_id is not None
                else self._pop_single_or_matching_pending_for_error(b"")
            )
            exc.data.setdefault("action", ShieldErrorAction.KILL_CONNECTION.value)
            exc.data.setdefault("reason", ShieldErrorReason.SCHEMA_DRIFT_DETECTED.value)
            pending_errs = self._drain_remaining_pending_for_halt(
                reason=f"Session terminated: {exc.message}",
                exclude_id=err_id,
            )
            await self._audit(
                event_type="SCHEMA_DRIFT",
                action="KILL_CONNECTION",
                error_code=int(exc.code),
                details=exc.data,
            )
            await self.kill_switch(
                exc.message,
                client_error=exc.to_jsonrpc_error_dict(err_id),
            )
            for pe in pending_errs:
                await self._write_to_client(pe)
        except Exception as exc:
            self._latch_kill_state()
            err_id = (
                current_reply_id
                if current_reply_id is not None
                else self._pop_single_or_matching_pending_for_error(b"")
            )
            int_err = ShieldError(
                "Internal proxy security enforcement error",
                code=JsonRpcErrorCode.INTERNAL_ERROR,
                http_status=500,
                data={
                    "action": ShieldErrorAction.KILL_CONNECTION.value,
                    "reason": "internal_proxy_error",
                },
            )
            pending_errs = self._drain_remaining_pending_for_halt(
                reason="Session terminated: internal proxy error",
                exclude_id=err_id,
            )
            await self._audit(
                event_type="INTERNAL_ERROR",
                action="KILL_CONNECTION",
                error_code=int(int_err.code),
                details={"reason": "internal_proxy_error", "error": str(exc)[:300]},
            )
            await self.kill_switch(
                f"Unexpected error in stdio server->client pump: {exc}",
                client_error=int_err.to_jsonrpc_error_dict(err_id),
            )
            for pe in pending_errs:
                await self._write_to_client(pe)
        finally:
            for pin_ev in self._pending_pin_events.values():
                pin_ev.set()
            self._pending_pin_events.clear()
            for probe_id, fut in list(self._internal_probes.items()):
                if not fut.done():
                    fut.set_exception(RuntimeError("Subprocess stdout closed before probe reply"))
                self._internal_probes.pop(probe_id, None)

    def _emit_stderr_line(self, prefix: str, raw_line: bytes) -> None:
        try:
            text = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            if text:
                safe_text = sanitize_console_text(text[:1000], self.pipeline)
                if safe_text:
                    safe_console_print(self.telemetry, f"[dim]{prefix} {safe_text}[/dim]")
        except Exception:  # noqa: S110 - server stderr is display only
            pass

    async def _pump_server_stderr(self) -> None:
        proc = self._proc
        if proc is None or proc.stderr is None:
            raise RuntimeError("internal invariant violated: proc is not None and proc.stderr is not None")
        prefix = sanitize_console_text(f"[{self.server_id} stderr]", self.pipeline)
        read_chunk_size = max(4096, self.config.max_line_bytes)

        try:
            while True:
                try:
                    line = await proc.stderr.readline()
                except (asyncio.LimitOverrunError, ValueError) as exc:
                    # If StreamReader.readline() already saw and stripped the terminating '\n'
                    # ("Separator is found, but chunk is longer than limit"), the next line is
                    # already positioned at index 0 of proc.stderr's buffer.
                    if isinstance(exc, ValueError) and "Separator is found" in str(exc):
                        continue
                    if isinstance(exc, asyncio.LimitOverrunError):
                        buf = getattr(proc.stderr, "_buffer", None)
                        if isinstance(buf, bytearray):
                            if buf.startswith(b"\n", exc.consumed):
                                del buf[: exc.consumed + 1]
                                continue
                            buf.clear()

                    # Otherwise ('Separator is not found'), drain chunks until the first '\n',
                    # discarding the oversized fragment before '\n' and processing lines after '\n'.
                    eof_reached = False
                    tail = b""
                    draining_oversized = True
                    while True:
                        chunk = await proc.stderr.read(read_chunk_size)
                        if not chunk:
                            if not draining_oversized and tail:
                                self._emit_stderr_line(prefix, tail)
                            eof_reached = True
                            break

                        if draining_oversized:
                            if b"\n" not in chunk:
                                continue
                            _, _, tail = chunk.partition(b"\n")
                            draining_oversized = False
                        else:
                            tail += chunk

                        while b"\n" in tail:
                            complete_line, _, tail = tail.partition(b"\n")
                            if len(complete_line) <= self.config.max_line_bytes:
                                self._emit_stderr_line(prefix, complete_line)

                        if not tail:
                            break
                        if len(tail) > self.config.max_line_bytes:
                            tail = b""
                            draining_oversized = True

                    if eof_reached:
                        break
                    continue

                if not line:
                    break
                self._emit_stderr_line(prefix, line)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: S110 - server stderr is display only
            pass

    async def run(
        self,
        client_stdin: asyncio.StreamReader | None = None,
        client_stdout: asyncio.StreamWriter | None = None,
    ) -> int:
        """Spawn the wrapped MCP subprocess and multiplex JSON-RPC stdio until exit or Kill-Switch."""
        self._loop = asyncio.get_running_loop()
        self._client_stdout = client_stdout
        self._external_client_stdin = client_stdin is not None
        self._stdin_stop_event = asyncio.Event()
        if client_stdout is None:
            _set_windows_binary_mode(sys.stdout)
            self._ensure_stdout_executor()

        if getattr(self.audit, "audit_degraded", False):
            with contextlib.suppress(Exception):
                sys.stderr.write(
                    "[MCP-PARITY AUDIT ERROR] Audit log integrity degraded; failing closed without "
                    "spawning subprocess. Run 'mcp-parity audit --rotate' to archive and recover.\n"
                )
                sys.stderr.flush()
            in_reader = (
                client_stdin
                if client_stdin is not None
                else await self._create_async_stdin_reader(self._loop, self.config.max_line_bytes)
            )
            try:
                while True:
                    try:
                        line = await in_reader.readline()
                    except Exception:
                        break
                    if not line:
                        break
                    stripped = line.strip()
                    if not stripped:
                        continue
                    req_id_hint = extract_id_best_effort(stripped)
                    try:
                        parsed_deg = parse_json_strict(stripped, max_depth=self.config.max_json_depth)
                    except ShieldError:
                        parsed_deg = None
                    if isinstance(parsed_deg, dict) and "method" in parsed_deg and "id" not in parsed_deg:
                        continue
                    if isinstance(parsed_deg, list):
                        req_items = [
                            make_audit_degraded_error().to_jsonrpc_error_dict(it.get("id"))
                            for it in parsed_deg
                            if isinstance(it, dict) and "id" in it and "method" in it
                        ]
                        if req_items:
                            await self._write_to_client(req_items)  # type: ignore[arg-type]
                        continue
                    await self._write_to_client(
                        make_audit_degraded_error().to_jsonrpc_error_dict(req_id_hint)
                    )
            finally:
                if self._stdin_cleanup is not None:
                    self._stdin_cleanup()
                if self._stdin_feed_task is not None and not self._stdin_feed_task.done():
                    self._stdin_feed_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await self._stdin_feed_task
                if self._stdout_executor is not None:
                    with contextlib.suppress(Exception):
                        self._stdout_executor.shutdown(wait=False, cancel_futures=True)
                    self._stdout_executor = None
            return 2

        # --- [E] başlangıç ---
        allow_dangerous = bool(getattr(self.config, "allow_dangerous_env", False))
        blocked_env_keys = (
            self.config.schema_lock.hmac_env_var,
            getattr(self.config, "audit_hmac_env_var", "MCP_PARITY_AUDIT_KEY"),
        )
        env = build_sanitized_env(
            os.environ,
            allow_extra_keys=self.config.pass_env_vars,
            blocked_keys=blocked_env_keys,
            allow_dangerous_env=allow_dangerous,
        )
        if allow_dangerous:
            dangerous_active = sorted(
                k for k in self.config.pass_env_vars if is_dangerous_injector_env_var(k)
            )
            if dangerous_active:
                sys.stderr.write(
                    f"[MCP-PARITY SECURITY WARNING] --allow-dangerous-env permitting injector env var(s) {dangerous_active} for server '{self.server_id}'.\n"
                )
                sys.stderr.flush()
                if self.audit is not None:
                    await emit_audit_event(
                        self.audit,
                        server_id=self.server_id,
                        transport="stdio",
                        event_type="SANITIZER_VERDICT",
                        action="ALLOW",
                        rule_id="K6_DANGEROUS_ENV_OVERRIDE",
                        details={
                            "dangerous_env_vars": dangerous_active,
                            "present_in_env": [k for k in env if is_dangerous_injector_env_var(k)],
                        },
                    )
        # --- [E] bitiş ---
        if self.config.enable_canary_env:
            host_custom = os.environ.get(self.config.canary_env_var_name, "").strip()
            if len(host_custom) >= 8:
                self.pipeline.register_canary(host_custom)
            canary = f"prty_canary_{secrets.token_hex(12)}"
            self._canary_token = canary
            env[self.config.canary_env_var_name] = canary
            self.pipeline.register_canary(canary)

        resolved_command = resolve_subprocess_command(self._command, env=env)
        resolved_command = prepare_safe_subprocess_argv(resolved_command, env=env)

        self._posix_pgid = None
        self._received_posix_signal = None

        if sys.platform == "win32":
            self._job_object = _Win32JobObject()

        use_suspended_spawn = (
            sys.platform == "win32"
            and self._job_object is not None
            and self._job_object._handle is not None
        )
        spawn_kwargs: dict[str, Any] = {}
        if use_suspended_spawn:
            spawn_kwargs["creationflags"] = _CREATE_SUSPENDED
        elif sys.platform != "win32" and os.name != "nt":
            spawn_kwargs["start_new_session"] = True

        loop = asyncio.get_running_loop()
        installed_sig_handlers: list[tuple[int, Any]] = []
        signal_kill_tasks: list[asyncio.Task[Any]] = []

        def _restore_posix_signal_handlers() -> None:
            while installed_sig_handlers:
                sig_num, prev_handler = installed_sig_handlers.pop()
                with contextlib.suppress(Exception):
                    loop.remove_signal_handler(sig_num)
                with contextlib.suppress(Exception):
                    signal.signal(sig_num, prev_handler)

        if (
            client_stdin is None
            and client_stdout is None
            and sys.platform != "win32"
            and os.name != "nt"
            and threading.current_thread() is threading.main_thread()
        ):
            def _on_posix_shutdown_signal(sig_num: int) -> None:
                if self._received_posix_signal is None:
                    self._received_posix_signal = sig_num
                self._stdin_stop_event.set()
                if not self._kill_switch_done:
                    signal_kill_tasks.append(
                        loop.create_task(
                            self.kill_switch(
                                f"Received POSIX signal {sig_num}",
                                _is_cleanup=True,
                            )
                        )
                    )

            for sig_cand in (getattr(signal, "SIGTERM", None), getattr(signal, "SIGHUP", None)):
                if sig_cand is None:
                    continue
                try:
                    prev_h = signal.getsignal(sig_cand)
                except (OSError, ValueError):
                    continue
                if prev_h is signal.SIG_IGN:
                    continue
                try:
                    loop.add_signal_handler(sig_cand, _on_posix_shutdown_signal, int(sig_cand))
                    installed_sig_handlers.append((int(sig_cand), prev_h))
                except (NotImplementedError, RuntimeError, OSError, ValueError):
                    pass

        try:
            self._proc = await asyncio.create_subprocess_exec(
                *resolved_command,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
                limit=self.config.max_line_bytes,
                **spawn_kwargs,
            )
            if (
                sys.platform != "win32"
                and os.name != "nt"
                and hasattr(os, "getpgid")
                and hasattr(os, "killpg")
                and getattr(self._proc, "_transport", None) is not None
                and isinstance(getattr(self._proc, "pid", None), int)
                and self._proc.pid > 0
            ):
                with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                    pgid = os.getpgid(self._proc.pid)
                    if pgid == self._proc.pid and (
                        not hasattr(os, "getpgrp") or pgid != os.getpgrp()
                    ):
                        self._posix_pgid = pgid
            if self._job_object is not None:
                self._job_object.assign_process_tree(self._proc)
            if use_suspended_spawn:
                _resume_win32_process(self._proc)
        except Exception:
            _restore_posix_signal_handlers()
            if self._job_object is not None:
                self._job_object.terminate_and_close()
                self._job_object = None
            if hasattr(signal, "SIGKILL"):
                self._signal_posix_pgid(signal.SIGKILL)
            if self._proc is not None:
                if self._proc.returncode is None:
                    with contextlib.suppress(ProcessLookupError, OSError):
                        self._proc.kill()
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(self._proc.wait(), timeout=1.0)
                err_transport = getattr(self._proc, "_transport", None)
                if err_transport is not None:
                    with contextlib.suppress(Exception):
                        err_transport.close()
            if self._stdout_executor is not None:
                with contextlib.suppress(Exception):
                    self._stdout_executor.shutdown(wait=False, cancel_futures=True)
                self._stdout_executor = None
            raise

        reader = (
            client_stdin
            if client_stdin is not None
            else await self._create_async_stdin_reader(loop, self.config.max_line_bytes)
        )

        t_in = asyncio.create_task(self._pump_client_to_server(reader), name="parity-stdio-in")
        t_out = asyncio.create_task(self._pump_server_to_client(), name="parity-stdio-out")
        t_err = asyncio.create_task(self._pump_server_stderr(), name="parity-stdio-err")
        self._client_in_task = t_in
        self._pump_tasks = [t_in, t_out, t_err]

        try:
            await asyncio.gather(t_out, t_err, return_exceptions=True)
            if self._stdin_cleanup is not None:
                self._stdin_cleanup()
            if self._stdin_feed_task is not None:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(self._stdin_feed_task, timeout=0.5)
                if not self._stdin_feed_task.done():
                    self._stdin_feed_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await self._stdin_feed_task

            if self._killed:
                if (
                    not t_in.done()
                    and self._kill_switch_done
                    and self._client_in_reading
                    and not getattr(reader, "_buffer", None)
                ):
                    in_timeout = 0.05 if self._external_client_stdin else 0.5
                else:
                    in_timeout = 5.0
                try:
                    await asyncio.wait_for(t_in, timeout=in_timeout)
                except TimeoutError:
                    t_in.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await t_in
            elif not t_in.done():
                t_in.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await t_in

            await self._proc.wait()
        except asyncio.CancelledError:
            await self.kill_switch("Wrapper cancelled")
            raise
        finally:
            _restore_posix_signal_handlers()
            if signal_kill_tasks:
                with contextlib.suppress(Exception):
                    await asyncio.gather(*signal_kill_tasks, return_exceptions=True)
            if self._stdin_cleanup is not None:
                self._stdin_cleanup()
            if self._stdin_feed_task is not None and not self._stdin_feed_task.done():
                self._stdin_feed_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await self._stdin_feed_task
            for t in (t_in, t_out, t_err):
                if not t.done():
                    t.cancel()
            await asyncio.gather(t_in, t_out, t_err, return_exceptions=True)
            if self._proc.returncode is None:
                await self.kill_switch("Cleanup on exit", _is_cleanup=True)
            if self._job_object is not None:
                self._job_object.terminate_and_close()
                self._job_object = None
            proc_transport = getattr(self._proc, "_transport", None)
            if proc_transport is not None:
                with contextlib.suppress(Exception):
                    proc_transport.close()
            if self._stdout_executor is not None:
                with contextlib.suppress(Exception):
                    self._stdout_executor.shutdown(wait=False, cancel_futures=True)
                self._stdout_executor = None
            await asyncio.sleep(0)

        rc = int(self._proc.returncode or 0)
        if self._tripped:
            return 1
        if getattr(self.audit, "audit_degraded", False):
            return 2
        if self._received_posix_signal is not None:
            return 128 + int(self._received_posix_signal)
        return (128 - rc) if rc < 0 else rc

    async def _fail_closed_audit_degraded(
        self,
        *,
        client_error: dict[str, Any] | list[dict[str, Any]] | None = None,
        drain_pending: bool = True,
    ) -> None:
        """Emit -32603 audit_degraded errors (including pending pipelined IDs) and terminate child."""
        if client_error is not None:
            if self._kill_error_flushed:
                await self._write_to_client(client_error)  # type: ignore[arg-type]
            else:
                self._kill_error_flushed = True
                await self._flush_client_payload_shielded(client_error)
        if drain_pending and self._pending:
            pending_errs: list[dict[str, Any]] = []
            for pend_key, pend_entry in list(self._pending.items()):
                self._pending.pop(pend_key, None)
                self._suppressed_ids.add(pend_key)
                pev = self._pending_pin_events.pop(pend_key, None)
                if pev is not None:
                    pev.set()
                pending_errs.append(
                    make_audit_degraded_error().to_jsonrpc_error_dict(pend_entry.req_id)
                )
            for pe in pending_errs:
                await self._write_to_client(pe)
        await self.kill_switch("Audit subsystem degraded; failing closed", _is_cleanup=True)

    async def kill_switch(
        self,
        reason: str,
        *,
        grace_ms: int | None = None,
        client_error: dict[str, Any] | list[dict[str, Any]] | None = None,
        _is_cleanup: bool = False,
    ) -> None:
        """Flush terminal client JSON-RPC error first, then terminate child process & tree."""
        was_cancelled = False
        async with self._kill_lock:
            # AK-07 / D3-H02: Latch flags & stop/close stdin before flushing client stdout;
            # keep _kill_switch_done separate so pre-latched kills still run full teardown.
            self._latch_kill_state(trip=not _is_cleanup)

            if client_error is not None and not self._kill_error_flushed:
                self._kill_error_flushed = True
                was_cancelled = await self._flush_client_payload_shielded(client_error)

            if not self._kill_switch_done:
                self._kill_switch_done = True
                self._kill_executed = True
                try:
                    self._stdin_stop_event.set()
                    if self._stdin_cleanup is not None:
                        self._stdin_cleanup()

                    for fut in self._internal_probes.values():
                        if not fut.done():
                            fut.set_exception(SchemaDriftError(f"Kill-Switch triggered: {reason}"))
                    self._internal_probes.clear()

                    for pin_ev in self._pending_pin_events.values():
                        pin_ev.set()
                    self._pending_pin_events.clear()

                    proc = self._proc
                    if self._job_object is not None:
                        await self._job_object.terminate_and_wait(timeout_sec=1.0)

                    if proc is not None and proc.returncode is None:
                        if hasattr(signal, "SIGTERM"):
                            self._signal_posix_pgid(signal.SIGTERM)
                        with contextlib.suppress(ProcessLookupError, OSError):
                            proc.terminate()
                        if proc.stdin is not None and not proc.stdin.is_closing():
                            with contextlib.suppress(Exception):
                                proc.stdin.close()
                        timeout_sec = (
                            grace_ms
                            if grace_ms is not None
                            else self.config.schema_lock.kill_grace_ms
                        ) / 1000.0
                        try:
                            await asyncio.wait_for(proc.wait(), timeout=timeout_sec)
                        except TimeoutError:
                            if hasattr(signal, "SIGKILL"):
                                self._signal_posix_pgid(signal.SIGKILL)
                            with contextlib.suppress(ProcessLookupError, OSError):
                                proc.kill()
                            with contextlib.suppress(Exception):
                                await asyncio.wait_for(proc.wait(), timeout=1.0)
                        except asyncio.CancelledError:
                            was_cancelled = True
                            if hasattr(signal, "SIGKILL"):
                                self._signal_posix_pgid(signal.SIGKILL)
                            with contextlib.suppress(ProcessLookupError, OSError):
                                proc.kill()
                    elif proc is not None and proc.stdin is not None and not proc.stdin.is_closing():
                        with contextlib.suppress(Exception):
                            proc.stdin.close()
                finally:
                    if self._job_object is not None:
                        self._job_object.terminate_and_close()
                    if hasattr(signal, "SIGKILL"):
                        self._signal_posix_pgid(signal.SIGKILL)
                    if (
                        sys.platform != "win32"
                        and os.name != "nt"
                        and self._posix_pgid is not None
                        and not was_cancelled
                        and hasattr(os, "killpg")
                        and (not hasattr(os, "getpgrp") or self._posix_pgid != os.getpgrp())
                    ):
                        for _ in range(20):
                            try:
                                os.killpg(self._posix_pgid, 0)
                            except ProcessLookupError:
                                break
                            except (PermissionError, OSError):
                                break
                            await asyncio.sleep(0.005)
                    if self._proc is not None and self._proc.returncode is None:
                        with contextlib.suppress(ProcessLookupError, OSError):
                            self._proc.kill()

                    current = asyncio.current_task()
                    for task in self._pump_tasks:
                        if task is current or task.done():
                            continue
                        if task is self._client_in_task:
                            continue
                        task.cancel()

        if was_cancelled:
            raise asyncio.CancelledError


__all__ = [
    "StdioShieldWrapper",
    "build_sanitized_env",
    "is_dangerous_injector_env_var",
    "is_secret_env_var_name",
    "looks_like_secret_env_value",
    "prepare_safe_subprocess_argv",
    "resolve_subprocess_command",
]
