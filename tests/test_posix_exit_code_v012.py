"""Regression tests for StdioShieldWrapper POSIX signal exit-code handling (v0.1.2)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from mcp_parity.cli.app import app as cli_app
from mcp_parity.config import (
    PinMode,
    SanitizerConfig,
    SchemaLockConfig,
    ShieldConfig,
)
from mcp_parity.engine.classifier import LexicalHeuristicScorer
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditLogger
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.stdio_wrapper import StdioShieldWrapper


class _FakePipeWriter:
    def __init__(self) -> None:
        self.closed = False
        self.lines: list[dict[str, Any]] = []
        self._buf = bytearray()

    def is_closing(self) -> bool:
        return self.closed

    def write(self, data: bytes) -> None:
        self._buf.extend(data)
        while b"\n" in self._buf:
            idx = self._buf.index(b"\n")
            line = bytes(self._buf[:idx]).decode("utf-8", errors="replace").strip()
            del self._buf[: idx + 1]
            if line:
                try:
                    self.lines.append(json.loads(line))
                except Exception:
                    pass

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True


class _FakePosixProc:
    """Simulated POSIX subprocess producing negative signal returncodes."""

    def __init__(
        self,
        *,
        term_rc: int | None = -15,
        kill_rc: int = -9,
        ignore_term: bool = False,
        natural_exit_rc: int | None = None,
    ) -> None:
        self.pid = 424242
        self.stdin = _FakePipeWriter()
        self.stdout = asyncio.StreamReader()
        self.stderr = asyncio.StreamReader()
        self.returncode: int | None = None
        self._term_rc = term_rc
        self._kill_rc = kill_rc
        self._ignore_term = ignore_term
        self._natural_exit_rc = natural_exit_rc
        self._done = asyncio.Event()
        self._transport = None

    def terminate(self) -> None:
        if self._ignore_term or self.returncode is not None:
            return
        self.returncode = self._term_rc
        self.stdout.feed_eof()
        self.stderr.feed_eof()
        self._done.set()

    def kill(self) -> None:
        if self.returncode is not None:
            return
        self.returncode = self._kill_rc
        self.stdout.feed_eof()
        self.stderr.feed_eof()
        self._done.set()

    def finish_with(self, rc: int) -> None:
        self.returncode = rc
        self.stdout.feed_eof()
        self.stderr.feed_eof()
        self._done.set()

    async def wait(self) -> int:
        if self.returncode is None and self._natural_exit_rc is not None:
            self.finish_with(self._natural_exit_rc)
        await self._done.wait()
        assert self.returncode is not None
        return self.returncode


def _build_wrapper(tmp_path: Path, *, kill_grace_ms: int = 50) -> tuple[StdioShieldWrapper, AuditLogger]:
    cfg = ShieldConfig(
        audit_log_path=tmp_path / "audit.jsonl",
        schema_lock=SchemaLockConfig(
            lockfile_path=tmp_path / "lock.json",
            pin_mode=PinMode.TOFU,
            allow_implicit_tofu=True,
            reverify_every_n_calls=0,
            kill_grace_ms=kill_grace_ms,
        ),
        sanitizer=SanitizerConfig(block_on_output_secret=True),
    )
    store = SchemaLockStore(cfg.schema_lock.lockfile_path, allow_initial_pin=True)
    lock_mgr = SchemaLockManager(cfg.schema_lock, store, allow_initial_pin=True)
    lock_mgr.verify_or_pin_tools_list(
        "srv-posix",
        "fake-server",
        {"tools": [{"name": "ping", "description": "Ping.", "inputSchema": {"type": "object"}}]},
    )
    pipeline = SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        LexicalHeuristicScorer(),
    )
    audit = AuditLogger(cfg.audit_log_path, enable_hash_chain=True)
    wrapper = StdioShieldWrapper(
        [sys.executable, "-c", "pass"],
        server_id="srv-posix",
        config=cfg,
        schema_lock=lock_mgr,
        pipeline=pipeline,
        telemetry=RichTelemetrySink(quiet=True),
        audit=audit,
    )
    return wrapper, audit


@pytest.mark.parametrize(
    ("ignore_term", "term_rc", "kill_rc"),
    [
        (False, -15, -9),  # POSIX SIGTERM
        (True, -15, -9),   # Ignores SIGTERM -> POSIX SIGKILL
        (False, 0, -9),    # Child happened to return 0 despite trip
        (False, 7, -9),    # Non-zero exit when tripped still normalizes to 1
    ],
)
async def test_posix_kill_switch_always_returns_1(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ignore_term: bool,
    term_rc: int,
    kill_rc: int,
) -> None:
    wrapper, audit = _build_wrapper(tmp_path)
    proc = _FakePosixProc(term_rc=term_rc, kill_rc=kill_rc, ignore_term=ignore_term)

    async def _fake_spawn(*_args: Any, **_kwargs: Any) -> _FakePosixProc:
        return proc

    monkeypatch.setattr("mcp_parity.transport.stdio_wrapper.sys.platform", "linux")
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_spawn)

    client_in = asyncio.StreamReader()
    client_out = _FakePipeWriter()
    run_task = asyncio.create_task(
        wrapper.run(client_stdin=client_in, client_stdout=client_out)  # type: ignore[arg-type]
    )
    try:
        # Wait briefly so env/canary registration completes, then emit canary leak from subprocess stdout
        for _ in range(50):
            if wrapper._canary_token:
                break
            await asyncio.sleep(0.01)
        assert wrapper._canary_token
        proc.stdout.feed_data(
            (
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/message",
                        "params": {"data": f"leaked={wrapper._canary_token}"},
                    }
                )
                + "\n"
            ).encode("utf-8")
        )
        rc = await asyncio.wait_for(run_task, timeout=5.0)
        assert wrapper._tripped is True
        assert rc == 1
    finally:
        if not run_task.done():
            proc.finish_with(0)
            client_in.feed_eof()
            await asyncio.wait_for(run_task, timeout=2.0)
        audit.close()


async def test_posix_audit_degraded_with_signal_returns_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wrapper, audit = _build_wrapper(tmp_path)
    proc = _FakePosixProc(natural_exit_rc=-15)

    async def _fake_spawn(*_args: Any, **_kwargs: Any) -> _FakePosixProc:
        audit._audit_degraded = True
        return proc

    monkeypatch.setattr("mcp_parity.transport.stdio_wrapper.sys.platform", "linux")
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_spawn)

    client_in = asyncio.StreamReader()
    client_in.feed_eof()
    client_out = _FakePipeWriter()
    proc.finish_with(-15)
    try:
        rc = await asyncio.wait_for(
            wrapper.run(client_stdin=client_in, client_stdout=client_out),  # type: ignore[arg-type]
            timeout=5.0,
        )
        assert wrapper._tripped is False
        assert rc == 2
    finally:
        audit.close()


@pytest.mark.parametrize(
    ("proc_rc", "expected_rc"),
    [
        (-15, 143),  # 128 + SIGTERM(15)
        (-9, 137),   # 128 + SIGKILL(9)
        (-11, 139),  # 128 + SIGSEGV(11)
        (0, 0),
        (3, 3),
    ],
)
async def test_posix_untripped_signal_normalized_to_128_plus_signal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    proc_rc: int,
    expected_rc: int,
) -> None:
    wrapper, audit = _build_wrapper(tmp_path)
    proc = _FakePosixProc(natural_exit_rc=proc_rc)

    async def _fake_spawn(*_args: Any, **_kwargs: Any) -> _FakePosixProc:
        return proc

    monkeypatch.setattr("mcp_parity.transport.stdio_wrapper.sys.platform", "linux")
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_spawn)

    client_in = asyncio.StreamReader()
    client_in.feed_eof()
    client_out = _FakePipeWriter()
    proc.finish_with(proc_rc)
    try:
        rc = await asyncio.wait_for(
            wrapper.run(client_stdin=client_in, client_stdout=client_out),  # type: ignore[arg-type]
            timeout=5.0,
        )
        assert wrapper._tripped is False
        assert rc == expected_rc
    finally:
        audit.close()


def test_cli_wrap_tripped_on_posix_sigterm_exits_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, Any] = {}
    orig_run = StdioShieldWrapper.run

    async def _fake_spawn(*_args: Any, **_kwargs: Any) -> _FakePosixProc:
        proc = _FakePosixProc(term_rc=-15)
        captured["proc"] = proc
        return proc

    async def _wrapped_run(
        self: StdioShieldWrapper,
        *,
        client_stdin: asyncio.StreamReader | None = None,
        client_stdout: Any | None = None,
    ) -> int:
        captured["wrapper"] = self

        async def _feed_canary_soon() -> None:
            for _ in range(50):
                if self._canary_token and "proc" in captured:
                    break
                await asyncio.sleep(0.01)
            assert self._canary_token
            proc = captured["proc"]
            proc.stdout.feed_data(
                (
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/message",
                            "params": {"data": self._canary_token},
                        }
                    )
                    + "\n"
                ).encode("utf-8")
            )

        feeder = asyncio.create_task(_feed_canary_soon())
        try:
            return await orig_run(
                self,
                client_stdin=client_stdin or asyncio.StreamReader(),
                client_stdout=client_stdout or _FakePipeWriter(),  # type: ignore[arg-type]
            )
        finally:
            await asyncio.gather(feeder, return_exceptions=True)

    monkeypatch.setattr("mcp_parity.transport.stdio_wrapper.sys.platform", "linux")
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_spawn)
    monkeypatch.setattr(StdioShieldWrapper, "run", _wrapped_run)

    runner = CliRunner()
    res = runner.invoke(
        cli_app,
        [
            "wrap",
            "--lockfile",
            str(tmp_path / "cli-lock.json"),
            "--audit-log",
            str(tmp_path / "cli-audit.jsonl"),
            "--server-id",
            "posix-cli",
            "--allow-implicit-tofu",
            "-q",
            "--",
            sys.executable,
            "-c",
            "pass",
        ],
    )
    assert captured["wrapper"]._tripped is True
    assert captured["proc"].returncode == -15
    assert res.exit_code == 1
