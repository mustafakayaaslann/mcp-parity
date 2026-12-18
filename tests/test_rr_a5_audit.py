"""Faz A5 tests for AK-01 (synchronous os.fsync on BLOCK/KILL) and AK-02 (crash recovery vs tamper fail-closed)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_parity.telemetry.audit_log import AuditEvent, AuditLogger
import contextlib


@pytest.fixture(autouse=True)
def _isolated_audit_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_dir))
    monkeypatch.delenv("MCP_PARITY_AUDIT_KEY", raising=False)
    monkeypatch.delenv("MCP_PARITY_LOCK_KEY", raising=False)
    return state_dir


def _make_event(action: str, seq_hint: int = 0) -> AuditEvent:
    return AuditEvent(
        server_id="srv-rr-a5",
        transport="stdio",
        event_type="SANITIZER_VERDICT",
        action=action,
        rule_id=f"RR_A5_{action}",
        details={"seq_hint": seq_hint, "tool": "fetch_secret"},
    )


def _subprocess_env(state_dir: Path) -> dict[str, str]:
    repo_root = Path(__file__).resolve().parent.parent
    src_dir = str(repo_root / "src")
    env = os.environ.copy()
    env["MCP_PARITY_STATE_DIR"] = str(state_dir)
    env["PYTHONUTF8"] = "1"
    env.pop("MCP_PARITY_AUDIT_KEY", None)
    env.pop("MCP_PARITY_LOCK_KEY", None)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}" if existing_pp else src_dir
    return env


def _wait_for_marker_and_kill(proc: subprocess.Popen[str], marker: str, timeout: float = 10.0) -> None:
    assert proc.stdout is not None
    lines_seen: list[str] = []
    # Read line-by-line until the child announces it reached the exact crash window.
    # Use a small helper thread or communicate? On Windows readline() blocks unless child flushes or exits.
    # Child always flushes marker or exits quickly; guard with timer kill if needed.
    import threading

    timed_out = False

    def _watchdog() -> None:
        nonlocal timed_out
        timed_out = True
        proc.kill()

    timer = threading.Timer(timeout, _watchdog)
    timer.daemon = True
    timer.start()
    try:
        while True:
            line = proc.stdout.readline()
            if not line:
                break
            stripped = line.strip()
            lines_seen.append(stripped)
            if stripped == marker:
                break
    finally:
        timer.cancel()

    try:
        assert not timed_out, f"Timed out waiting for child marker {marker!r}; saw {lines_seen!r}"
        assert marker in lines_seen, f"Child exited before reaching {marker!r}; saw {lines_seen!r}"
    finally:
        # TerminateProcess on Windows (SIGKILL on POSIX), then close the pipes so
        # they are not left for the garbage collector (ResourceWarning).
        proc.kill()
        proc.wait(timeout=5)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                stream.close()


# ---------------------------------------------------------------------------
# AK-01: Synchronous os.fsync on BLOCK / BLOCK_CALL / KILL / KILL_CONNECTION
# ---------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize("action", ["BLOCK", "BLOCK_CALL", "KILL", "KILL_CONNECTION"])
def test_ak01_block_and_kill_sync_fsync_immediately_in_default_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    action: str,
) -> None:
    """AK-01: BLOCK/KILL events via log_event_sync must synchronously os.fsync audit log even when durable_fsync=False."""
    log_path = tmp_path / f"ak01_sync_{action.lower()}.jsonl"
    logger = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        seed_res = logger.log_event_sync(_make_event("ALLOW", seq_hint=1))
        assert seed_res.ok is True

        real_fsync = os.fsync
        synced_inodes: list[int] = []

        def _spy_fsync(fd: int) -> None:
            with contextlib.suppress(OSError):
                synced_inodes.append(os.fstat(fd).st_ino)
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _spy_fsync)

        res = logger.log_event_sync(_make_event(action, seq_hint=2))
        assert res.ok is True
        assert res.persisted is True

        log_ino = log_path.stat().st_ino
        assert log_ino in synced_inodes, (
            f"AK-01: {action} with durable_fsync=False did not synchronously os.fsync "
            f"audit.jsonl (synced_inodes={synced_inodes!r}, log_ino={log_ino})"
        )
        assert logger.verify_chain() == (True, 2, None)
    finally:
        logger.close()


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize("action", ["BLOCK", "KILL", "BLOCK_CALL", "KILL_CONNECTION"])
async def test_ak01_block_and_kill_async_fsync_immediately_in_default_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    action: str,
) -> None:
    """AK-01: BLOCK/KILL events via async log_event must synchronously os.fsync audit log before returning."""
    log_path = tmp_path / f"ak01_async_{action.lower()}.jsonl"
    logger = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        seed_res = await logger.log_event(_make_event("ALLOW", seq_hint=1))
        assert seed_res.ok is True

        real_fsync = os.fsync
        synced_inodes: list[int] = []

        def _spy_fsync(fd: int) -> None:
            with contextlib.suppress(OSError):
                synced_inodes.append(os.fstat(fd).st_ino)
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _spy_fsync)

        res = await logger.log_event(_make_event(action, seq_hint=2))
        assert res.ok is True
        assert res.persisted is True

        log_ino = log_path.stat().st_ino
        assert log_ino in synced_inodes, (
            f"AK-01: async {action} with durable_fsync=False did not synchronously os.fsync "
            f"audit.jsonl before returning (synced_inodes={synced_inodes!r}, log_ino={log_ino})"
        )
        assert logger.verify_chain() == (True, 2, None)
    finally:
        logger.close()


@pytest.mark.security
@pytest.mark.unit
def test_ak01_first_security_event_syncs_log_immediately(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AK-01: Even the very first event (seq=1) when KILL_CONNECTION must synchronously os.fsync audit.jsonl."""
    log_path = tmp_path / "ak01_first_kill.jsonl"
    logger = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        real_fsync = os.fsync
        synced_inodes: list[int] = []

        def _spy_fsync(fd: int) -> None:
            with contextlib.suppress(OSError):
                synced_inodes.append(os.fstat(fd).st_ino)
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _spy_fsync)

        res = logger.log_event_sync(_make_event("KILL_CONNECTION", seq_hint=1))
        assert res.ok is True
        log_ino = log_path.stat().st_ino
        assert log_ino in synced_inodes, (
            f"AK-01: initial KILL_CONNECTION did not synchronously os.fsync audit.jsonl "
            f"(synced_inodes={synced_inodes!r}, log_ino={log_ino})"
        )
    finally:
        logger.close()


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize("action", ["ALLOW", "SANITIZE"])
def test_ak01_control_non_security_events_remain_buffered_by_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    action: str,
) -> None:
    """Control test: ALLOW/SANITIZE (seq > 1) in default durable_fsync=False mode stay background-flushed."""
    log_path = tmp_path / f"ak01_ctrl_{action.lower()}.jsonl"
    logger = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        assert logger.log_event_sync(_make_event("ALLOW", seq_hint=1)).ok is True

        real_fsync = os.fsync
        synced_inodes: list[int] = []

        def _spy_fsync(fd: int) -> None:
            with contextlib.suppress(OSError):
                synced_inodes.append(os.fstat(fd).st_ino)
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _spy_fsync)

        res = logger.log_event_sync(_make_event(action, seq_hint=2))
        assert res.ok is True
        log_ino = log_path.stat().st_ino
        assert log_ino not in synced_inodes
    finally:
        logger.close()


# ---------------------------------------------------------------------------
# AK-02: Hard-crash (proc.kill / TerminateProcess) recovery vs fail-closed tamper
# ---------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.integration
def test_ak02_mid_burst_hard_kill_recovers_deterministically(
    tmp_path: Path,
) -> None:
    """AK-02: Subprocess killed via proc.kill() after os.write to audit.jsonl and before .head update recovers cleanly."""
    state_dir = tmp_path / "state"
    log_path = tmp_path / "ak02_burst.jsonl"
    head_path = Path(f"{log_path}.head")

    child_script = f"""
import os, sys, time
from pathlib import Path
from mcp_parity.telemetry.audit_log import AuditEvent, AuditLogger

log_path = Path({str(log_path)!r})
logger = AuditLogger(log_path, warn_if_unkeyed=False)
for idx, act in enumerate(["ALLOW", "SANITIZE", "BLOCK_CALL", "ALLOW"], start=1):
    res = logger.log_event_sync(
        AuditEvent(
            server_id="srv",
            transport="stdio",
            event_type="SANITIZER_VERDICT",
            action=act,
            rule_id=f"R_{{idx}}",
            details={{"idx": idx}},
        )
    )
    assert res.ok, res

log_ino = log_path.stat().st_ino
orig_write = os.write
armed = True

def spy_write(fd, data):
    global armed
    n = orig_write(fd, data)
    if armed:
        try:
            if os.fstat(fd).st_ino == log_ino and b'"entry_hash"' in bytes(data):
                armed = False
                sys.stdout.write("AT_BURST_CRASH_POINT\\n")
                sys.stdout.flush()
                time.sleep(30)
        except OSError:
            pass
    return n

os.write = spy_write
logger.log_event_sync(
    AuditEvent(
        server_id="srv",
        transport="stdio",
        event_type="SANITIZER_VERDICT",
        action="ALLOW",
        rule_id="R_5",
        details={{"idx": 5}},
    )
)
"""

    proc = subprocess.Popen(
        [sys.executable, "-c", child_script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace",
        env=_subprocess_env(state_dir),
    )
    _wait_for_marker_and_kill(proc, "AT_BURST_CRASH_POINT")

    # Confirm the crash window occurred: 5 lines in audit.jsonl while .head is still at seq 4.
    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 5
    head_doc = json.loads(head_path.read_text(encoding="utf-8"))
    assert head_doc["seq"] == 4

    # Next startup must recover the HMAC chain deterministically without permanent audit_degraded.
    recovered = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        assert recovered.audit_degraded is False, (
            f"AK-02: audit_degraded remained True after mid-burst hard crash: {recovered.last_audit_error}"
        )
        ok, count, err = recovered.verify_chain()
        assert ok is True, f"AK-02: verify_chain failed after mid-burst crash: {err}"
        assert err is None
        assert count in (4, 5)

        post_res = recovered.log_event_sync(_make_event("BLOCK_CALL", seq_hint=99))
        assert post_res.ok is True
        assert post_res.degraded is False
        ok2, count2, err2 = recovered.verify_chain()
        assert ok2 is True and err2 is None
        assert count2 == count + 1
    finally:
        recovered.close()


@pytest.mark.security
@pytest.mark.integration
def test_ak02_mid_rotate_hard_kill_recovers_deterministically(
    tmp_path: Path,
) -> None:
    """AK-02: Subprocess killed via proc.kill() mid-rotate() (after log/.head rename, before anchor/genesis) recovers cleanly."""
    state_dir = tmp_path / "state"
    log_path = tmp_path / "ak02_rotate.jsonl"
    head_path = Path(f"{log_path}.head")

    child_script = f"""
import os, sys, time
from pathlib import Path
from mcp_parity.telemetry.audit_log import AuditEvent, AuditLogger

log_path = Path({str(log_path)!r})
head_path = Path(f"{{log_path}}.head")
logger = AuditLogger(log_path, warn_if_unkeyed=False)
for idx, act in enumerate(["ALLOW", "BLOCK_CALL", "ALLOW"], start=1):
    res = logger.log_event_sync(
        AuditEvent(
            server_id="srv",
            transport="stdio",
            event_type="SANITIZER_VERDICT",
            action=act,
            rule_id=f"R_{{idx}}",
            details={{"idx": idx}},
        )
    )
    assert res.ok, res
logger.flush_anchors()

orig_path_rename = Path.rename
orig_path_replace = Path.replace
orig_os_replace = os.replace
triggered = False

def maybe_crash(src_path: Path) -> None:
    global triggered
    if not triggered and os.path.normcase(str(src_path)) == os.path.normcase(str(head_path)):
        triggered = True
        sys.stdout.write("AT_ROTATE_CRASH_POINT\\n")
        sys.stdout.flush()
        time.sleep(30)

def spy_path_rename(self, target):
    res = orig_path_rename(self, target)
    maybe_crash(self)
    return res

def spy_path_replace(self, target):
    res = orig_path_replace(self, target)
    maybe_crash(self)
    return res

def spy_os_replace(src, dst, *args, **kwargs):
    res = orig_os_replace(src, dst, *args, **kwargs)
    maybe_crash(Path(src))
    return res

Path.rename = spy_path_rename
Path.replace = spy_path_replace
os.replace = spy_os_replace

logger.rotate(reason="test_mid_rotate_crash")
"""

    proc = subprocess.Popen(
        [sys.executable, "-c", child_script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace",
        env=_subprocess_env(state_dir),
    )
    _wait_for_marker_and_kill(proc, "AT_ROTATE_CRASH_POINT")

    # Confirm exact mid-rotate crash state: active log & .head moved to .bak, no active log yet.
    assert not log_path.exists()
    assert not head_path.exists()
    archived = list(tmp_path.glob("ak02_rotate.jsonl.rotated-*.bak"))
    assert len(archived) == 1

    # Next startup must recover deterministically without permanent audit_degraded.
    recovered = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        assert recovered.audit_degraded is False, (
            f"AK-02: audit_degraded remained True after mid-rotate hard crash: {recovered.last_audit_error}"
        )
        ok, count, err = recovered.verify_chain()
        assert ok is True, f"AK-02: verify_chain failed after mid-rotate crash: {err}"
        assert err is None

        post_res = recovered.log_event_sync(_make_event("ALLOW", seq_hint=10))
        assert post_res.ok is True
        assert post_res.degraded is False
        ok2, count2, err2 = recovered.verify_chain()
        assert ok2 is True and err2 is None
        assert count2 == count + 1
    finally:
        recovered.close()


@pytest.mark.security
@pytest.mark.unit
def test_ak02_tamper_corrupted_tail_and_midfile_fail_closed(
    tmp_path: Path,
) -> None:
    """AK-02 guard: corrupted tail, forged extra tail, mid-file tamper, rollback, and unexplained wipe stay fail-closed."""
    log_path = tmp_path / "ak02_tamper.jsonl"
    head_path = Path(f"{log_path}.head")
    state_dir = tmp_path / "state"
    anchors_path = state_dir / "audit_anchors.json"

    logger = AuditLogger(log_path, warn_if_unkeyed=False)
    for i, act in enumerate(["ALLOW", "SANITIZE", "BLOCK_CALL", "ALLOW"], start=1):
        res = logger.log_event_sync(_make_event(act, seq_hint=i))
        assert res.ok is True
    logger.flush_anchors()
    logger.close()

    orig_log = log_path.read_bytes()
    orig_head = head_path.read_bytes()
    orig_anchors = anchors_path.read_bytes()
    orig_lines = log_path.read_text(encoding="utf-8").splitlines(True)
    assert len(orig_lines) == 4

    def _restore() -> None:
        log_path.write_bytes(orig_log)
        head_path.write_bytes(orig_head)
        anchors_path.write_bytes(orig_anchors)

    # 1) Corrupted / truncated partial JSON tail appended after valid .head=4
    log_path.write_bytes(orig_log + b'{"ts": "2026-11-28T00:00:00Z", "action": "ALLOW"')
    corrupt_tail_logger = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        assert corrupt_tail_logger.audit_degraded is True
        ok, _, _ = corrupt_tail_logger.verify_chain()
        assert ok is False, "Corrupted tail JSON must fail closed on verify_chain"
        assert log_path.read_bytes().endswith(b'"ALLOW"'), "Must not silently truncate/reset tampered tail"
    finally:
        corrupt_tail_logger.close()

    # 2) Forged/tampered extra valid-JSON tail record (seq=5, invalid entry_hash) while .head=4
    _restore()
    rec4 = json.loads(orig_lines[3])
    forged5 = dict(rec4)
    forged5["seq"] = 5
    forged5["prev_hash"] = rec4["entry_hash"]
    forged5["entry_hash"] = "f" * 64
    log_path.write_text("".join(orig_lines) + json.dumps(forged5) + "\n", encoding="utf-8")
    forged_tail_logger = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        assert forged_tail_logger.audit_degraded is True
        ok, _, _ = forged_tail_logger.verify_chain()
        assert ok is False, "Forged extra tail record with invalid HMAC must fail closed"
    finally:
        forged_tail_logger.close()

    # 3) Real mid-file tamper (line 2 action altered) must fail closed, no silent reset
    _restore()
    rec2 = json.loads(orig_lines[1])
    rec2["action"] = "ALLOW"
    tampered_lines = list(orig_lines)
    tampered_lines[1] = json.dumps(rec2) + "\n"
    log_path.write_text("".join(tampered_lines), encoding="utf-8")
    mid_tamper_logger = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        assert mid_tamper_logger.audit_degraded is True
        ok, _, _ = mid_tamper_logger.verify_chain()
        assert ok is False, "Mid-file tamper must fail closed on verify_chain"
    finally:
        mid_tamper_logger.close()

    # 4) Tail rollback/truncation (4 -> 3 lines) while .head/external anchor expects 4
    _restore()
    log_path.write_text("".join(orig_lines[:3]), encoding="utf-8")
    trunc_logger = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        assert trunc_logger.audit_degraded is True
        ok, _, _ = trunc_logger.verify_chain()
        assert ok is False, "Tail truncation/rollback must fail closed"
    finally:
        trunc_logger.close()

    # 5) Unexplained attacker deletion of log + .head (without any rotate() archive/WAL)
    _restore()
    log_path.unlink()
    head_path.unlink()
    wiped_logger = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        assert wiped_logger.audit_degraded is True
        ok, _, _ = wiped_logger.verify_chain()
        assert ok is False, "Unexplained audit log deletion must fail closed (not treated as interrupted rotate)"
    finally:
        wiped_logger.close()
