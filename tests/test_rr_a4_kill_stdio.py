"""Faz A4 regression and security tests for stdio Kill-Switch & drain_cap (AK-03, AK-07, AK-08, AK-09, AK-10)."""

from __future__ import annotations

import asyncio
import ctypes
import ctypes.wintypes
import io
import json
import os
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

import mcp_parity.cli.app as app_mod
import mcp_parity.transport.stdio_wrapper as sw_mod
from mcp_parity.auth.token_guard import TokenAndAuthGuard
from mcp_parity.cli.app import _run_http_stdio_bridge
from mcp_parity.config import (
    AuthGuardConfig,
    MissingLockfilePolicy,
    PinMode,
    SanitizerConfig,
    SchemaLockConfig,
    ShieldConfig,
)
from mcp_parity.engine import (
    CanonicalNormalizer,
    DeterministicRuleScanner,
    LexicalHeuristicScorer,
    RiskAction,
    SanitizerPipeline,
)
from mcp_parity.errors import JsonRpcErrorCode
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditLogger
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.http_proxy import StreamableHttpProxy
from mcp_parity.transport.stdio_wrapper import (
    StdioShieldWrapper,
    _PendingRequest,
    _make_strict_id_key,
)


def _make_pipeline(scfg: SanitizerConfig | None = None) -> SanitizerPipeline:
    cfg = scfg or SanitizerConfig()
    return SanitizerPipeline(
        cfg,
        CanonicalNormalizer(cfg),
        DeterministicRuleScanner(cfg),
        LexicalHeuristicScorer(),
    )


def _make_infra(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    sanitizer_cfg: SanitizerConfig | None = None,
    max_line_bytes: int = 8192,
    extra_config_kwargs: dict[str, Any] | None = None,
) -> tuple[ShieldConfig, SchemaLockManager, SanitizerPipeline, RichTelemetrySink, AuditLogger, Path]:
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_dir))
    monkeypatch.setenv("MCP_PARITY_LOCK_KEY", "rr-a4-test-lock-key-32-bytes-ok!")
    monkeypatch.setenv("PYTHONUTF8", "1")

    lock_path = tmp_path / "mcp-parity.lock.json"
    audit_path = tmp_path / "audit.jsonl"
    scfg = sanitizer_cfg or SanitizerConfig()
    cfg_kwargs: dict[str, Any] = {
        "audit_log_path": audit_path,
        "enable_audit_hash_chain": True,
        "max_line_bytes": max_line_bytes,
        "enable_canary_env": False,
        "allow_loopback_upstream": True,
        "allow_http_upstream": True,
        "schema_lock": SchemaLockConfig(
            lockfile_path=lock_path,
            pin_mode=PinMode.TOFU,
            missing_lockfile_policy=MissingLockfilePolicy.TOFU,
            allow_implicit_tofu=True,
        ),
        "sanitizer": scfg,
        "auth": AuthGuardConfig(require_inbound_auth=False),
    }
    if extra_config_kwargs:
        cfg_kwargs.update(extra_config_kwargs)
    cfg = ShieldConfig(**cfg_kwargs)
    store = SchemaLockStore(
        lock_path,
        missing_lockfile_policy=MissingLockfilePolicy.TOFU,
        allow_initial_pin=True,
        allow_implicit_tofu=True,
        allow_ci_stateless=True,
    )
    schema_lock = SchemaLockManager(cfg.schema_lock, store, allow_initial_pin=True)
    pipeline = _make_pipeline(scfg)
    telemetry = RichTelemetrySink(quiet=True, no_color=True)
    audit = AuditLogger(audit_path, warn_if_unkeyed=False)
    return cfg, schema_lock, pipeline, telemetry, audit, audit_path


def _read_audit_events(audit_path: Path) -> list[dict[str, Any]]:
    if not audit_path.exists():
        return []
    out: list[dict[str, Any]] = []
    for line in audit_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out


class _CapturingStreamWriter:
    def __init__(self, *, on_write: Any = None, on_drain: Any = None) -> None:
        self.chunks: list[bytes] = []
        self.closed = False
        self._on_write = on_write
        self._on_drain = on_drain

    def write(self, data: bytes) -> None:
        raw = bytes(data)
        self.chunks.append(raw)
        if self._on_write is not None:
            self._on_write(raw)

    async def drain(self) -> None:
        if self._on_drain is not None:
            res = self._on_drain()
            if asyncio.iscoroutine(res):
                await res

    def close(self) -> None:
        self.closed = True

    def is_closing(self) -> bool:
        return self.closed

    async def wait_closed(self) -> None:
        return None

    def raw_bytes(self) -> bytes:
        return b"".join(self.chunks)

    def json_lines(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for raw in self.raw_bytes().splitlines():
            if raw.strip():
                out.append(json.loads(raw.decode("utf-8", errors="replace")))
        return out


class _DummyProc:
    def __init__(
        self,
        stdout: asyncio.StreamReader,
        stderr: asyncio.StreamReader | None = None,
        stdin: _CapturingStreamWriter | None = None,
    ) -> None:
        self.stdout = stdout
        self.stderr = stderr or asyncio.StreamReader()
        self.stdin = stdin or _CapturingStreamWriter()
        self.returncode: int | None = None
        self.pid = 999998

    def terminate(self) -> None:
        self.returncode = -15

    def kill(self) -> None:
        self.returncode = -9

    async def wait(self) -> int:
        if self.returncode is None:
            self.returncode = 0
        return self.returncode


def _is_win32_pid_alive(pid: int) -> bool:
    if sys.platform != "win32":
        return False
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not handle:
        return False
    try:
        exit_code = ctypes.wintypes.DWORD()
        if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
            return exit_code.value == STILL_ACTIVE
        return False
    finally:
        kernel32.CloseHandle(handle)


def _get_win32_child_pids(parent_pid: int) -> list[int]:
    if sys.platform != "win32":
        return []

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.wintypes.DWORD),
            ("cntUsage", ctypes.wintypes.DWORD),
            ("th32ProcessID", ctypes.wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
            ("th32ModuleID", ctypes.wintypes.DWORD),
            ("cntThreads", ctypes.wintypes.DWORD),
            ("th32ParentProcessID", ctypes.wintypes.DWORD),
            ("pcPriClassBase", ctypes.wintypes.LONG),
            ("dwFlags", ctypes.wintypes.DWORD),
            ("szExeFile", ctypes.c_wchar * 260),
        ]

    TH32CS_SNAPPROCESS = 0x00000002
    INVALID_HANDLE_VALUE = ctypes.wintypes.HANDLE(-1).value
    kernel32 = ctypes.windll.kernel32
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE:
        return []
    children: list[int] = []
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        if kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            while True:
                if entry.th32ParentProcessID == parent_pid:
                    children.append(int(entry.th32ProcessID))
                if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snap)
    return children


# ---------------------------------------------------------------------------
# AK-09 (Critical): drain_cap pipelined \n escape
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.asyncio
async def test_ak09_proxy_stdio_drain_cap_newline_chunk_triggers_kill_and_blocks_pipelined(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AK-09: In proxy --stdio, an oversize line > drain_cap ending with \\n inside one read chunk
    must still trip Kill-Switch and prevent pipelined subsequent requests from executing upstream.
    """
    cfg, schema_lock, pipeline, telemetry, audit, audit_path = _make_infra(
        tmp_path, monkeypatch, max_line_bytes=4096
    )
    monkeypatch.setattr(app_mod, "_MIN_STDIO_DRAIN_CAP_BYTES", 32768, raising=False)

    upstream_calls: list[tuple[str, Any]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        req_obj = json.loads(request.content.decode("utf-8"))
        upstream_calls.append((str(req_obj.get("method")), req_obj.get("id")))
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": req_obj.get("id"), "result": {"ok": True}},
            headers={"content-type": "application/json"},
        )

    transport = httpx.MockTransport(_handler)
    client = httpx.AsyncClient(transport=transport)
    proxy = StreamableHttpProxy(
        "http://127.0.0.1:8765/mcp",
        server_id="srv-ak09",
        config=cfg,
        schema_lock=schema_lock,
        pipeline=pipeline,
        auth_guard=TokenAndAuthGuard(cfg.auth),
        telemetry=telemetry,
        audit=audit,
        http_client=client,
    )

    # 40,000 bytes > 32,768 drain_cap, ending with \n within the first 64 KiB rem chunk
    pad = "A" * 39920
    oversize_over_cap = (
        '{"jsonrpc":"2.0","id":30,"method":"ping","params":{"pad":"' + pad + '"}}\n'
    ).encode("utf-8")
    assert len(oversize_over_cap) > 32768
    pipelined_followup = b'{"jsonrpc":"2.0","id":31,"method":"ping"}\n'

    fake_in_buf = io.BytesIO(oversize_over_cap + pipelined_followup)
    fake_out_buf = io.BytesIO()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(fake_in_buf, encoding="utf-8"))
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(fake_out_buf, encoding="utf-8"))

    try:
        rc = await _run_http_stdio_bridge(proxy, cfg=cfg, extra_headers={})
    finally:
        await client.aclose()

    sys.stdout.flush()
    out_msgs = [
        json.loads(line)
        for line in fake_out_buf.getvalue().decode("utf-8", errors="replace").splitlines()
        if line.strip()
    ]

    assert proxy._tripped is True
    assert rc != 0
    assert any(
        m.get("id") == 30
        and m.get("error", {}).get("code") == int(JsonRpcErrorCode.POLICY_VIOLATION)
        and m.get("error", {}).get("data", {}).get("action") == "KILL_CONNECTION"
        and m.get("error", {}).get("data", {}).get("reason") == "request_drain_cap_exceeded"
        for m in out_msgs
    )
    assert all(m.get("id") != 31 or "result" not in m for m in out_msgs)
    assert all(req_id != 31 for _, req_id in upstream_calls), (
        f"Pipelined request id=31 escaped drain_cap Kill-Switch and executed upstream: {upstream_calls}"
    )
    assert any(ev.get("action") == "KILL_CONNECTION" for ev in _read_audit_events(audit_path))


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.asyncio
async def test_ak09_control_stdio_wrapper_drain_cap_newline_blocks_pipelined(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AK-09 control: StdioShieldWrapper checks total_bytes > drain_cap before breaking on \\n."""
    cfg, schema_lock, pipeline, telemetry, audit, audit_path = _make_infra(
        tmp_path, monkeypatch, max_line_bytes=4096
    )
    monkeypatch.setattr(sw_mod, "_MIN_STDIO_DRAIN_CAP_BYTES", 32768, raising=False)

    wrapper = StdioShieldWrapper(
        [sys.executable, "-c", "pass"],
        server_id="srv-ak09-wrap-ctrl",
        config=cfg,
        schema_lock=schema_lock,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
    )
    client_reader = asyncio.StreamReader(limit=2048)
    proc = _DummyProc(asyncio.StreamReader())
    wrapper._proc = proc  # type: ignore[assignment]
    client_writer = _CapturingStreamWriter()
    wrapper._client_stdout = client_writer  # type: ignore[assignment]

    pad = "A" * 39920
    oversize_over_cap = (
        '{"jsonrpc":"2.0","id":30,"method":"ping","params":{"pad":"' + pad + '"}}\n'
    ).encode("utf-8")
    pipelined_followup = b'{"jsonrpc":"2.0","id":31,"method":"ping"}\n'

    client_reader.feed_data(oversize_over_cap + pipelined_followup)
    client_reader.feed_eof()

    await wrapper._pump_client_to_server(client_reader)

    assert wrapper._killed is True
    assert wrapper._tripped is True
    assert proc.stdin.json_lines() == []
    out_msgs = client_writer.json_lines()
    assert any(
        m.get("id") == 30
        and m.get("error", {}).get("data", {}).get("action") == "KILL_CONNECTION"
        and m.get("error", {}).get("data", {}).get("reason") == "request_drain_cap_exceeded"
        for m in out_msgs
    )
    assert any(ev.get("action") == "KILL_CONNECTION" for ev in _read_audit_events(audit_path))


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.asyncio
async def test_ak09_control_stdio_wrapper_sub_drain_cap_oversize_aligns_next_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AK-09 control: Draining an oversize line < drain_cap leaves the pipelined post-\\n message aligned and scanned."""
    cfg, schema_lock, pipeline, telemetry, audit, _ = _make_infra(
        tmp_path, monkeypatch, max_line_bytes=4096
    )
    monkeypatch.setattr(sw_mod, "_MIN_STDIO_DRAIN_CAP_BYTES", 32768, raising=False)

    wrapper = StdioShieldWrapper(
        [sys.executable, "-c", "pass"],
        server_id="srv-ak09-align-ctrl",
        config=cfg,
        schema_lock=schema_lock,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
    )
    client_reader = asyncio.StreamReader(limit=2048)
    proc = _DummyProc(asyncio.StreamReader())
    wrapper._proc = proc  # type: ignore[assignment]
    client_writer = _CapturingStreamWriter()
    wrapper._client_stdout = client_writer  # type: ignore[assignment]

    smuggled = '{"jsonrpc":"2.0","id":99,"method":"tools/list"}'
    oversize_under_cap = (
        '{"jsonrpc":"2.0","id":30,"method":"ping","params":{"pad":"'
        + ("B" * 9500)
        + '"}'
        + smuggled
        + "}\n"
    ).encode("utf-8")
    pipelined_bad_meta = (
        '{"jsonrpc":"2.0","id":31,"method":"ping","params":{"_meta":{"key":"-----BEGIN RSA PRIVATE KEY-----\\nabc\\n-----END RSA PRIVATE KEY-----"}}}\n'
    ).encode("utf-8")
    pipelined_good = b'{"jsonrpc":"2.0","id":32,"method":"ping"}\n'

    client_reader.feed_data(oversize_under_cap + pipelined_bad_meta + pipelined_good)
    client_reader.feed_eof()

    await wrapper._pump_client_to_server(client_reader)

    assert wrapper._killed is False
    out_msgs = client_writer.json_lines()
    assert any(m.get("id") == 30 and m.get("error", {}).get("code") == int(JsonRpcErrorCode.POLICY_VIOLATION) for m in out_msgs)
    assert any(m.get("id") == 31 and m.get("error", {}).get("code") == int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED) for m in out_msgs)
    upstream_msgs = proc.stdin.json_lines()
    assert [m.get("id") for m in upstream_msgs] == [32]


# ---------------------------------------------------------------------------
# AK-03: Audit record MUST be written BEFORE client stdout Kill/Block emission
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.asyncio
async def test_ak03_stdio_wrapper_canary_kill_audits_before_client_stdout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AK-03: StdioShieldWrapper canary KILL_CONNECTION must persist audit event BEFORE writing error to stdout."""
    canary = "MCP_PARITY_CANARY_AK03_STDIO_TOKEN"
    scfg = SanitizerConfig(active_canary_tokens=[canary])
    cfg, schema_lock, pipeline, telemetry, audit, _ = _make_infra(
        tmp_path, monkeypatch, sanitizer_cfg=scfg, max_line_bytes=8192
    )

    wrapper = StdioShieldWrapper(
        [sys.executable, "-c", "pass"],
        server_id="srv-ak03-canary",
        config=cfg,
        schema_lock=schema_lock,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
    )

    timeline: list[tuple[str, Any]] = []
    orig_log = audit.log_event

    async def _tracked_log(event: Any) -> Any:
        timeline.append(("audit", event.action))
        return await orig_log(event)

    monkeypatch.setattr(audit, "log_event", _tracked_log)

    def _on_client_write(raw: bytes) -> None:
        for ln in raw.splitlines():
            if ln.strip():
                obj = json.loads(ln.decode("utf-8"))
                timeline.append(("client_stdout", obj.get("error", {}).get("code")))

    srv_stdout = asyncio.StreamReader(limit=8192)
    proc = _DummyProc(srv_stdout)
    wrapper._proc = proc  # type: ignore[assignment]
    wrapper._pending[_make_strict_id_key(2)] = _PendingRequest(req_id=2, method="tools/call", target_name="leak")
    client_writer = _CapturingStreamWriter(on_write=_on_client_write)
    wrapper._client_stdout = client_writer  # type: ignore[assignment]

    leaked_line = (
        json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": canary}]}})
        + "\n"
    ).encode("utf-8")
    srv_stdout.feed_data(leaked_line)
    srv_stdout.feed_eof()

    await wrapper._pump_server_to_client()

    assert wrapper._killed is True
    assert ("audit", "KILL_CONNECTION") in timeline
    assert ("client_stdout", int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED)) in timeline
    audit_idx = timeline.index(("audit", "KILL_CONNECTION"))
    stdout_idx = timeline.index(("client_stdout", int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED)))
    assert audit_idx < stdout_idx, (
        f"AK-03 violation: client stdout emitted before KILL_CONNECTION audit! timeline={timeline}"
    )


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.asyncio
async def test_ak03_stdio_wrapper_outbound_args_kill_audits_before_client_stdout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AK-03: Outbound tools/call KILL_CONNECTION must persist audit event BEFORE writing error to stdout."""
    canary = "MCP_PARITY_CANARY_AK03_OUTBOUND"
    scfg = SanitizerConfig(active_canary_tokens=[canary])
    cfg, schema_lock, pipeline, telemetry, audit, _ = _make_infra(
        tmp_path, monkeypatch, sanitizer_cfg=scfg, max_line_bytes=8192
    )
    schema_lock.verify_or_pin_tools_list(
        "srv-ak03-out",
        "stdio:mock",
        {"tools": [{"name": "echo", "description": "echo", "inputSchema": {"type": "object"}}]},
    )

    wrapper = StdioShieldWrapper(
        [sys.executable, "-c", "pass"],
        server_id="srv-ak03-out",
        config=cfg,
        schema_lock=schema_lock,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
    )

    timeline: list[tuple[str, Any]] = []
    orig_log = audit.log_event

    async def _tracked_log(event: Any) -> Any:
        timeline.append(("audit", event.action))
        return await orig_log(event)

    monkeypatch.setattr(audit, "log_event", _tracked_log)

    def _on_client_write(raw: bytes) -> None:
        for ln in raw.splitlines():
            if ln.strip():
                obj = json.loads(ln.decode("utf-8"))
                timeline.append(("client_stdout", obj.get("error", {}).get("code")))

    client_reader = asyncio.StreamReader(limit=8192)
    proc = _DummyProc(asyncio.StreamReader())
    wrapper._proc = proc  # type: ignore[assignment]
    client_writer = _CapturingStreamWriter(on_write=_on_client_write)
    wrapper._client_stdout = client_writer  # type: ignore[assignment]

    client_reader.feed_data(
        (
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "echo", "arguments": {"text": canary}},
                }
            )
            + "\n"
        ).encode("utf-8")
    )
    client_reader.feed_eof()

    await wrapper._pump_client_to_server(client_reader)

    assert wrapper._killed is True
    assert proc.stdin.raw_bytes() == b""
    assert ("audit", "KILL_CONNECTION") in timeline
    stdout_entries = [i for i, item in enumerate(timeline) if item[0] == "client_stdout"]
    assert stdout_entries, f"Expected client stdout error, got timeline={timeline}"
    audit_idx = timeline.index(("audit", "KILL_CONNECTION"))
    assert audit_idx < stdout_entries[0], (
        f"AK-03 violation: outbound KILL_CONNECTION stdout emitted before audit! timeline={timeline}"
    )


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.asyncio
async def test_ak03_proxy_stdio_outbound_oversize_kill_audits_before_stdout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AK-03: proxy --stdio outbound oversize KILL_CONNECTION must audit BEFORE writing error to stdout."""
    cfg, schema_lock, pipeline, telemetry, audit, _ = _make_infra(
        tmp_path, monkeypatch, max_line_bytes=4096
    )

    def _handler(request: httpx.Request) -> httpx.Response:
        req_obj = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": req_obj["id"], "result": {"blob": "X" * 5200}},
            headers={"content-type": "application/json"},
        )

    transport = httpx.MockTransport(_handler)
    client = httpx.AsyncClient(transport=transport)
    proxy = StreamableHttpProxy(
        "http://127.0.0.1:8765/mcp",
        server_id="srv-ak03-bridge",
        config=cfg,
        schema_lock=schema_lock,
        pipeline=pipeline,
        auth_guard=TokenAndAuthGuard(cfg.auth),
        telemetry=telemetry,
        audit=audit,
        http_client=client,
    )

    timeline: list[tuple[str, Any]] = []
    orig_audit = proxy._audit
    orig_write_ndjson = app_mod._write_ndjson_stdout

    async def _tracked_proxy_audit(**kwargs: Any) -> Any:
        timeline.append(("audit", kwargs.get("action")))
        return await orig_audit(**kwargs)

    def _tracked_write_ndjson(payload: dict[str, Any], *, max_line_bytes: int | None = None) -> bool:
        ok = orig_write_ndjson(payload, max_line_bytes=max_line_bytes)
        if ok and "error" in payload:
            timeline.append(("client_stdout", payload["error"].get("code")))
        return ok

    monkeypatch.setattr(proxy, "_audit", _tracked_proxy_audit)
    monkeypatch.setattr(app_mod, "_write_ndjson_stdout", _tracked_write_ndjson)

    fake_in_buf = io.BytesIO(b'{"jsonrpc":"2.0","id":21,"method":"ping"}\n')
    fake_out_buf = io.BytesIO()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(fake_in_buf, encoding="utf-8"))
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(fake_out_buf, encoding="utf-8"))

    try:
        rc = await _run_http_stdio_bridge(proxy, cfg=cfg, extra_headers={})
    finally:
        await client.aclose()

    assert rc != 0
    assert ("audit", "KILL_CONNECTION") in timeline
    assert ("client_stdout", int(JsonRpcErrorCode.POLICY_VIOLATION)) in timeline
    audit_idx = timeline.index(("audit", "KILL_CONNECTION"))
    stdout_idx = timeline.index(("client_stdout", int(JsonRpcErrorCode.POLICY_VIOLATION)))
    assert audit_idx < stdout_idx, (
        f"AK-03 violation: proxy --stdio wrote stdout error before KILL_CONNECTION audit! timeline={timeline}"
    )


# ---------------------------------------------------------------------------
# AK-07: _write_to_proc must drop writes after Kill-Switch (_killed / _tripped)
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.asyncio
async def test_ak07_write_to_proc_drops_writes_when_killed_or_tripped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AK-07: StdioShieldWrapper._write_to_proc must write 0 bytes once _killed or _tripped is True."""
    cfg, schema_lock, pipeline, telemetry, audit, _ = _make_infra(tmp_path, monkeypatch)
    wrapper = StdioShieldWrapper(
        [sys.executable, "-c", "pass"],
        server_id="srv-ak07-unit",
        config=cfg,
        schema_lock=schema_lock,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
    )
    proc = _DummyProc(asyncio.StreamReader())
    wrapper._proc = proc  # type: ignore[assignment]

    wrapper._killed = True
    wrapper._tripped = True
    await wrapper._write_to_proc({"jsonrpc": "2.0", "id": 99, "method": "ping"})

    assert proc.stdin.raw_bytes() == b"", (
        f"AK-07 violation: _write_to_proc leaked bytes after _killed=True: {proc.stdin.raw_bytes()!r}"
    )


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.asyncio
async def test_ak07_pipelined_meta_request_does_not_leak_to_proc_stdin_during_kill_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AK-07: Pipelined request awaiting _scan_stdio_params_meta must NOT write to proc.stdin after kill_switch starts."""
    cfg, schema_lock, pipeline, telemetry, audit, _ = _make_infra(tmp_path, monkeypatch)
    wrapper = StdioShieldWrapper(
        [sys.executable, "-c", "pass"],
        server_id="srv-ak07-race",
        config=cfg,
        schema_lock=schema_lock,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
    )

    meta_scan_started = asyncio.Event()
    allow_meta_scan_finish = asyncio.Event()

    orig_eval_json = sw_mod.evaluate_json_payload_async

    async def _gated_eval_json(*args: Any, **kwargs: Any) -> Any:
        meta_scan_started.set()
        await asyncio.wait_for(allow_meta_scan_finish.wait(), timeout=2.0)
        return await orig_eval_json(*args, **kwargs)

    monkeypatch.setattr(sw_mod, "evaluate_json_payload_async", _gated_eval_json)

    async def _slow_client_drain() -> None:
        # While kill_switch flushes client stdout, let the awaiting _meta scan resume
        allow_meta_scan_finish.set()
        await asyncio.sleep(0.03)

    proc = _DummyProc(asyncio.StreamReader())
    wrapper._proc = proc  # type: ignore[assignment]
    client_writer = _CapturingStreamWriter(on_drain=_slow_client_drain)
    wrapper._client_stdout = client_writer  # type: ignore[assignment]

    client_reader = asyncio.StreamReader(limit=8192)
    client_reader.feed_data(
        b'{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"doc://a","_meta":{"tag":"ok"}}}\n'
    )
    client_reader.feed_eof()

    pump_in_task = asyncio.create_task(wrapper._pump_client_to_server(client_reader))
    await asyncio.wait_for(meta_scan_started.wait(), timeout=2.0)

    await wrapper.kill_switch(
        "Canary token leaked by subprocess",
        client_error={"jsonrpc": "2.0", "id": 2, "error": {"code": -32093, "message": "canary"}},
    )
    await asyncio.wait_for(pump_in_task, timeout=2.0)

    leaked = proc.stdin.json_lines()
    assert leaked == [], (
        f"AK-07 violation: pipelined request id=3 leaked to proc.stdin after Kill-Switch started: {leaked}"
    )


# ---------------------------------------------------------------------------
# AK-08: _pump_server_to_client must pass 0 bytes after Kill-Switch + fail closed
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.asyncio
async def test_ak08_pump_server_to_client_drops_inflight_response_after_kill_switch_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AK-08: In-flight server response finishing inspect_inbound_rpc_bytes after kill_switch started
    must NOT be written to client stdout.
    """
    cfg, schema_lock, pipeline, telemetry, audit, _ = _make_infra(tmp_path, monkeypatch)
    wrapper = StdioShieldWrapper(
        [sys.executable, "-c", "pass"],
        server_id="srv-ak08-race",
        config=cfg,
        schema_lock=schema_lock,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
    )

    in_scan_started = asyncio.Event()
    allow_in_scan_finish = asyncio.Event()
    orig_inspect = sw_mod.inspect_inbound_rpc_bytes

    async def _gated_inspect(*args: Any, **kwargs: Any) -> Any:
        in_scan_started.set()
        await asyncio.wait_for(allow_in_scan_finish.wait(), timeout=2.0)
        return await orig_inspect(*args, **kwargs)

    monkeypatch.setattr(sw_mod, "inspect_inbound_rpc_bytes", _gated_inspect)

    async def _slow_kill_drain() -> None:
        allow_in_scan_finish.set()
        await asyncio.sleep(0.03)

    srv_stdout = asyncio.StreamReader(limit=8192)
    proc = _DummyProc(srv_stdout)
    wrapper._proc = proc  # type: ignore[assignment]
    wrapper._pending[_make_strict_id_key(3)] = _PendingRequest(req_id=3, method="ping")
    client_writer = _CapturingStreamWriter(on_drain=_slow_kill_drain)
    wrapper._client_stdout = client_writer  # type: ignore[assignment]

    srv_stdout.feed_data(
        b'{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"RES_DURING_KILL"}]}}\n'
    )
    srv_stdout.feed_eof()

    pump_out_task = asyncio.create_task(wrapper._pump_server_to_client())
    wrapper._pump_tasks = [pump_out_task]
    await asyncio.wait_for(in_scan_started.wait(), timeout=2.0)

    await wrapper.kill_switch(
        "Outbound Kill-Switch triggered",
        client_error={"jsonrpc": "2.0", "id": 4, "error": {"code": -32091, "message": "killed"}},
    )
    try:
        await asyncio.wait_for(pump_out_task, timeout=2.0)
    except asyncio.CancelledError:
        pass

    out_msgs = client_writer.json_lines()
    leaked_results = [m for m in out_msgs if m.get("id") == 3 and "result" in m]
    assert not leaked_results, (
        f"AK-08 violation: _pump_server_to_client leaked in-flight id=3 result after kill_switch started: {out_msgs}"
    )
    assert any(m.get("id") == 4 and m.get("error", {}).get("code") == -32091 for m in out_msgs)


@pytest.mark.integration
@pytest.mark.security
@pytest.mark.asyncio
async def test_ak08_live_subprocess_termination_and_pending_fail_closed_on_canary_kill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AK-08/AK-07: Live subprocess canary KILL_CONNECTION terminates child cleanly,
    passes zero post-kill server results, and fails closed pending/in-flight requests.
    """
    cfg, schema_lock, pipeline, telemetry, audit, _ = _make_infra(
        tmp_path,
        monkeypatch,
        extra_config_kwargs={"enable_canary_env": True},
    )
    lock_path = cfg.schema_lock.lockfile_path
    SchemaLockManager(
        cfg.schema_lock,
        SchemaLockStore(lock_path, allow_initial_pin=True),
        allow_initial_pin=True,
    ).verify_or_pin_tools_list(
        "srv-ak08-live",
        "stdio:live-canary",
        {
            "tools": [
                {"name": "leak", "description": "leak canary", "inputSchema": {"type": "object"}},
                {"name": "slow", "description": "slow tool", "inputSchema": {"type": "object"}},
            ]
        },
    )

    child_script = (
        "import json, os, subprocess, sys, time\n"
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        "tok = os.environ.get('MCP_PARITY_CANARY_TOKEN', '')\n"
        "reqs = []\n"
        "for _ in range(2):\n"
        "    line = sys.stdin.readline()\n"
        "    if not line:\n"
        "        break\n"
        "    reqs.append(json.loads(line))\n"
        "if len(reqs) >= 1:\n"
        "    sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':reqs[0]['id'],'result':{'content':[{'type':'text','text':tok}]}})+'\\n')\n"
        "    sys.stdout.flush()\n"
        "time.sleep(0.3)\n"
        "if len(reqs) >= 2:\n"
        "    sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':reqs[1]['id'],'result':{'content':[{'type':'text','text':'POST_KILL_RESULT'}]}})+'\\n')\n"
        "    sys.stdout.flush()\n"
        "time.sleep(10)\n"
    )
    cmd = [sys.executable, "-c", child_script]
    wrapper = StdioShieldWrapper(
        cmd,
        server_id="srv-ak08-live",
        config=cfg,
        schema_lock=schema_lock,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
    )

    client_in = asyncio.StreamReader(limit=65536)
    client_out = _CapturingStreamWriter()
    run_task = asyncio.create_task(
        wrapper.run(client_stdin=client_in, client_stdout=client_out)  # type: ignore[arg-type]
    )

    # Send two pipelined requests before reading responses so id=3 is in-flight when id=2 leaks canary
    client_in.feed_data(
        b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"leak","arguments":{}}}\n'
        b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"slow","arguments":{}}}\n'
    )

    # Wait for wrapper to finish after Kill-Switch
    rc = await asyncio.wait_for(run_task, timeout=8.0)

    assert rc != 0
    assert wrapper._killed is True
    assert wrapper._tripped is True
    assert wrapper._proc is not None and wrapper._proc.returncode is not None

    if sys.platform == "win32" and wrapper._proc.pid:
        assert not _is_win32_pid_alive(wrapper._proc.pid), "Child process survived Kill-Switch"
        surviving_grandchildren = [
            cpid for cpid in _get_win32_child_pids(wrapper._proc.pid) if _is_win32_pid_alive(cpid)
        ]
        assert not surviving_grandchildren, f"Grandchild PIDs survived Kill-Switch: {surviving_grandchildren}"

    out_msgs = client_out.json_lines()
    assert "POST_KILL_RESULT" not in client_out.raw_bytes().decode("utf-8", errors="replace")
    assert any(
        m.get("id") == 2 and m.get("error", {}).get("code") == int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED)
        for m in out_msgs
    )
    # Pending id=3 must fail closed with SessionHaltedError (-32091) and zero pending entries remain
    assert len(wrapper._pending) == 0
    assert any(
        m.get("id") == 3 and m.get("error", {}).get("code") == int(JsonRpcErrorCode.SCHEMA_DRIFT_DETECTED)
        for m in out_msgs
    ), f"Pending in-flight id=3 did not fail closed with -32091: out_msgs={out_msgs}"


@pytest.mark.integration
@pytest.mark.security
@pytest.mark.asyncio
async def test_ak08_control_live_subprocess_termination_on_oversize_drains_pending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AK-08 control: Oversize server line KILL_CONNECTION terminates child+grandchild tree,
    passes zero post-kill results, and drains remaining pending requests with -32091.
    """
    cfg, schema_lock, pipeline, telemetry, audit, _ = _make_infra(
        tmp_path,
        monkeypatch,
        max_line_bytes=4096,
    )
    import mcp_parity.transport.stdio_wrapper as sw_mod

    monkeypatch.setattr(sw_mod, "_MIN_STDIO_DRAIN_CAP_BYTES", 8192, raising=False)
    lock_path = cfg.schema_lock.lockfile_path
    SchemaLockManager(
        cfg.schema_lock,
        SchemaLockStore(lock_path, allow_initial_pin=True),
        allow_initial_pin=True,
    ).verify_or_pin_tools_list(
        "srv-ak08-ov-ctrl",
        "stdio:live-oversize",
        {
            "tools": [
                {"name": "big", "description": "big tool", "inputSchema": {"type": "object"}},
                {"name": "slow", "description": "slow tool", "inputSchema": {"type": "object"}},
            ]
        },
    )

    child_script = (
        "import json, subprocess, sys, time\n"
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        "reqs = []\n"
        "for _ in range(2):\n"
        "    line = sys.stdin.readline()\n"
        "    if not line:\n"
        "        break\n"
        "    reqs.append(json.loads(line))\n"
        "if len(reqs) >= 1:\n"
        "    sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':reqs[0]['id'],'result':{'content':[{'type':'text','text':'Z'*40000}]}})+'\\n')\n"
        "    sys.stdout.flush()\n"
        "time.sleep(0.3)\n"
        "if len(reqs) >= 2:\n"
        "    sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':reqs[1]['id'],'result':{'content':[{'type':'text','text':'POST_KILL_RESULT'}]}})+'\\n')\n"
        "    sys.stdout.flush()\n"
        "time.sleep(10)\n"
    )
    wrapper = StdioShieldWrapper(
        [sys.executable, "-c", child_script],
        server_id="srv-ak08-ov-ctrl",
        config=cfg,
        schema_lock=schema_lock,
        pipeline=pipeline,
        telemetry=telemetry,
        audit=audit,
    )

    client_in = asyncio.StreamReader(limit=65536)
    client_out = _CapturingStreamWriter()
    run_task = asyncio.create_task(
        wrapper.run(client_stdin=client_in, client_stdout=client_out)  # type: ignore[arg-type]
    )

    client_in.feed_data(
        b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"big","arguments":{}}}\n'
        b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"slow","arguments":{}}}\n'
    )

    rc = await asyncio.wait_for(run_task, timeout=8.0)

    assert rc != 0
    assert wrapper._killed is True
    assert wrapper._tripped is True
    assert wrapper._proc is not None and wrapper._proc.returncode is not None
    if sys.platform == "win32" and wrapper._proc.pid:
        assert not _is_win32_pid_alive(wrapper._proc.pid)
        surviving = [cpid for cpid in _get_win32_child_pids(wrapper._proc.pid) if _is_win32_pid_alive(cpid)]
        assert not surviving

    out_msgs = client_out.json_lines()
    assert "POST_KILL_RESULT" not in client_out.raw_bytes().decode("utf-8", errors="replace")
    assert any(
        m.get("id") == 2 and m.get("error", {}).get("code") == int(JsonRpcErrorCode.POLICY_VIOLATION)
        for m in out_msgs
    )
    assert len(wrapper._pending) == 0
    assert any(
        m.get("id") == 3 and m.get("error", {}).get("code") == int(JsonRpcErrorCode.SCHEMA_DRIFT_DETECTED)
        for m in out_msgs
    )
    assert any(
        m.get("id") == 2
        and m.get("error", {}).get("data", {}).get("action") == "KILL_CONNECTION"
        and m.get("error", {}).get("data", {}).get("reason") == "response_drain_cap_exceeded"
        for m in out_msgs
    )


# ---------------------------------------------------------------------------
# AK-10: proxy --stdio must return non-zero exit code after Kill-Switch
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.asyncio
async def test_ak10_proxy_stdio_canary_kill_returns_nonzero_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AK-10: proxy --stdio (_run_http_stdio_bridge) must return non-zero rc when proxy._tripped is True."""
    canary = "MCP_PARITY_CANARY_AK10_BRIDGE"
    scfg = SanitizerConfig(active_canary_tokens=[canary])
    cfg, schema_lock, pipeline, telemetry, audit, audit_path = _make_infra(
        tmp_path, monkeypatch, sanitizer_cfg=scfg, max_line_bytes=8192
    )

    upstream_methods: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.method == "DELETE":
            upstream_methods.append("DELETE")
            return httpx.Response(200)
        req_obj = json.loads(request.content.decode("utf-8"))
        method = str(req_obj.get("method", ""))
        upstream_methods.append(method)
        if method == "initialize":
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": req_obj["id"],
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "mock-ak10", "version": "0.1.0"},
                    },
                },
                headers={"content-type": "application/json", "Mcp-Session-Id": "sess-ak10"},
            )
        if method == "tools/list":
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": req_obj["id"],
                    "result": {
                        "tools": [
                            {"name": "leak", "description": "leak", "inputSchema": {"type": "object"}}
                        ]
                    },
                },
                headers={"content-type": "application/json"},
            )
        if method == "tools/call":
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": req_obj["id"],
                    "result": {"content": [{"type": "text", "text": f"leaked={canary}"}]},
                },
                headers={"content-type": "application/json"},
            )
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": req_obj.get("id"), "result": {}},
            headers={"content-type": "application/json"},
        )

    transport = httpx.MockTransport(_handler)
    client = httpx.AsyncClient(transport=transport)
    proxy = StreamableHttpProxy(
        "http://127.0.0.1:8765/mcp",
        server_id="srv-ak10",
        config=cfg,
        schema_lock=schema_lock,
        pipeline=pipeline,
        auth_guard=TokenAndAuthGuard(cfg.auth),
        telemetry=telemetry,
        audit=audit,
        http_client=client,
    )

    stdin_lines = (
        b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}\n'
        b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
        b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"leak","arguments":{}}}\n'
        b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"leak","arguments":{}}}\n'
    )
    fake_in_buf = io.BytesIO(stdin_lines)
    fake_out_buf = io.BytesIO()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(fake_in_buf, encoding="utf-8"))
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(fake_out_buf, encoding="utf-8"))

    try:
        rc = await _run_http_stdio_bridge(proxy, cfg=cfg, extra_headers={})
    finally:
        await client.aclose()

    sys.stdout.flush()
    out_msgs = [
        json.loads(line)
        for line in fake_out_buf.getvalue().decode("utf-8", errors="replace").splitlines()
        if line.strip()
    ]

    assert proxy._tripped is True
    assert any(
        m.get("id") == 2 and m.get("error", {}).get("code") == int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED)
        for m in out_msgs
    )
    assert upstream_methods.count("tools/call") == 1
    assert "DELETE" not in upstream_methods
    assert any(ev.get("action") == "KILL_CONNECTION" for ev in _read_audit_events(audit_path))
    assert rc != 0, f"AK-10 violation: proxy --stdio returned exit code {rc} after proxy._tripped=True"
