from __future__ import annotations

import errno
import json
import os
from pathlib import Path
from typing import Any

import pytest

from mcp_parity.schema_lock._filelock import normalize_anchor_path
from mcp_parity.telemetry.audit_log import AuditEvent, AuditLogger


def _make_event(action: str, *, rule_id: str = "TEST_RULE") -> AuditEvent:
    return AuditEvent(
        server_id="srv-final",
        transport="stdio",
        event_type="SANITIZER_VERDICT",
        action=action,
        rule_id=rule_id,
    )


@pytest.mark.parametrize(
    ("err_cls", "err_no", "err_msg"),
    [
        (OSError, errno.ENOSPC, "No space left on device"),
        (OSError, errno.EIO, "Input/output error"),
        (PermissionError, errno.EACCES, "Permission denied"),
        (OSError, errno.EROFS, "Read-only file system"),
    ],
)
@pytest.mark.parametrize("action", ["BLOCK_CALL", "KILL_CONNECTION"])
def test_fsync_log_error_fails_closed_sync(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    err_cls: type[OSError],
    err_no: int,
    err_msg: str,
    action: str,
) -> None:
    """F-07a: os.fsync errors on audit.jsonl during critical events must fail closed."""
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(tmp_path / "state"))
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        assert logger.log_event_sync(_make_event("ALLOW")).ok is True
        log_ino = log_path.stat().st_ino
        real_fsync = os.fsync

        def _failing_fsync(fd: int) -> None:
            try:
                if os.fstat(fd).st_ino == log_ino:
                    raise err_cls(err_no, err_msg)
            except OSError as exc:
                if exc.errno == err_no:
                    raise
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _failing_fsync)
        res = logger.log_event_sync(_make_event(action))
        assert res.ok is False
        assert res.degraded is True
        assert logger.audit_degraded is True
        assert logger.check_health()[0] is False
    finally:
        logger.close()


@pytest.mark.parametrize("target_kind", ["head", "wal"])
def test_fsync_head_and_wal_enospc_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    target_kind: str,
) -> None:
    """F-07a: os.fsync ENOSPC on .head sidecar or audit_anchors.wal must fail closed."""
    state_dir = tmp_path / "state"
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_dir))
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        assert logger.log_event_sync(_make_event("ALLOW")).ok is True
        assert logger.log_event_sync(_make_event("BLOCK_CALL")).ok is True
        target_path = Path(f"{log_path}.head") if target_kind == "head" else (state_dir / "audit_anchors.wal")
        target_ino = target_path.stat().st_ino
        real_fsync = os.fsync

        def _failing_fsync(fd: int) -> None:
            if os.fstat(fd).st_ino == target_ino:
                raise OSError(errno.ENOSPC, "No space left on device")
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _failing_fsync)
        res = logger.log_event_sync(_make_event("KILL_CONNECTION"))
        assert res.ok is False
        assert res.degraded is True
        assert logger.audit_degraded is True
    finally:
        logger.close()


def test_fsync_durable_allow_eio_fails_closed_and_bg_flush_degrades(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-07a: durable_fsync=True ALLOW (seq>=2) and background flush fsync failures must degrade."""
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(tmp_path / "state"))
    log_path = tmp_path / "durable.jsonl"
    logger = AuditLogger(log_path, warn_if_unkeyed=False, durable_fsync=True)
    try:
        assert logger.log_event_sync(_make_event("ALLOW")).ok is True
        log_ino = log_path.stat().st_ino
        real_fsync = os.fsync

        def _fail_eio(fd: int) -> None:
            if os.fstat(fd).st_ino == log_ino:
                raise OSError(errno.EIO, "Input/output error")
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _fail_eio)
        res = logger.log_event_sync(_make_event("ALLOW"))
        assert res.ok is False
        assert res.degraded is True
        assert logger.audit_degraded is True
        monkeypatch.setattr(os, "fsync", real_fsync)
    finally:
        logger.close()

    # Background flush on non-durable ALLOW must also degrade on ENOSPC
    bg_log = tmp_path / "bg.jsonl"
    bg_logger = AuditLogger(bg_log, warn_if_unkeyed=False, durable_fsync=False)
    try:
        assert bg_logger.log_event_sync(_make_event("ALLOW")).ok is True
        bg_logger._res.cancel_timer()
        bg_ino = bg_log.stat().st_ino
        real_fsync = os.fsync

        def _fail_enospc(fd: int) -> None:
            if os.fstat(fd).st_ino == bg_ino:
                raise OSError(errno.ENOSPC, "No space left on device")
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _fail_enospc)
        bg_logger._run_background_flush(bg_logger._cached_state_dir, bg_logger._cached_state_env)
        assert bg_logger.audit_degraded is True
    finally:
        bg_logger.close()


@pytest.mark.parametrize("ignored_errno", [errno.EINVAL, errno.EBADF])
def test_fsync_einval_and_ebadf_are_tolerated(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ignored_errno: int,
) -> None:
    """F-07a: non-syncable descriptor errnos (EINVAL/EBADF) remain tolerated."""
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(tmp_path / "state"))
    log_path = tmp_path / "tolerate.jsonl"
    logger = AuditLogger(log_path, warn_if_unkeyed=False, durable_fsync=True)
    try:
        assert logger.log_event_sync(_make_event("ALLOW")).ok is True
        target_inos = {log_path.stat().st_ino, Path(f"{log_path}.head").stat().st_ino}
        real_fsync = os.fsync

        def _fake_fsync(fd: int) -> None:
            if os.fstat(fd).st_ino in target_inos:
                raise OSError(ignored_errno, "Non-syncable fd")
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _fake_fsync)
        res = logger.log_event_sync(_make_event("KILL_CONNECTION"))
        assert res.ok is True
        assert res.degraded is False
        assert logger.audit_degraded is False
    finally:
        logger.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["KILL_CONNECTION", "BLOCK_CALL"])
async def test_async_seq1_critical_action_flushes_anchor_synchronously(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    action: str,
) -> None:
    """F-07a: seq=1 KILL_CONNECTION/BLOCK_CALL via async log_event writes audit_anchors.json immediately."""
    state_dir = tmp_path / "state"
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_dir))
    log_path = tmp_path / f"async_{action.lower()}.jsonl"
    logger = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        res = await logger.log_event(_make_event(action))
        assert res.ok is True
        assert res.seq == 1
        anchors_path = state_dir / "audit_anchors.json"
        assert anchors_path.exists(), "audit_anchors.json must be written synchronously for seq=1 critical events"
        anchors_doc = json.loads(anchors_path.read_text(encoding="utf-8"))
        norm_key = os.path.normcase(normalize_anchor_path(log_path))
        matched = {os.path.normcase(k): v for k, v in anchors_doc["anchors"].items()}
        assert norm_key in matched
        assert matched[norm_key]["seq"] == 1
        assert logger._pending_anchor_sync is False
    finally:
        logger.close()


@pytest.mark.asyncio
async def test_async_seq1_kill_anchor_write_failure_degrades_synchronously(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-07a: failure writing audit_anchors.json on seq=1 async KILL_CONNECTION fails closed synchronously."""
    import mcp_parity.telemetry.audit_log as audit_mod

    state_dir = tmp_path / "state"
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_dir))
    log_path = tmp_path / "async_fail.jsonl"
    logger = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        orig_atomic = audit_mod.atomic_write_bytes

        def _fail_anchors(path: Path, data: bytes, *, sync: bool = True) -> None:
            if path.name == "audit_anchors.json":
                raise OSError(errno.ENOSPC, "No space left on device")
            orig_atomic(path, data, sync=sync)

        monkeypatch.setattr(audit_mod, "atomic_write_bytes", _fail_anchors)
        res = await logger.log_event(_make_event("KILL_CONNECTION"))
        assert res.ok is False
        assert res.degraded is True
        assert logger.audit_degraded is True
    finally:
        logger.close()


def _flip_one_byte_same_size(data: bytes, target_sub: bytes) -> bytes:
    idx = data.find(target_sub)
    assert idx >= 0, f"Could not find {target_sub!r} in payload"
    pos = idx + len(target_sub) - 1
    flipped_byte = bytes([data[pos] ^ 0x01])
    return data[:pos] + flipped_byte + data[pos + 1 :]


def test_same_size_external_edit_on_last_and_first_line_detected_live(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-07b (A6-Defect2): live AuditLogger must catch same-size 1-byte flips even with forged mtime."""
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(tmp_path / "state"))
    log_path = tmp_path / "live_same_size.jsonl"
    logger = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        assert logger.log_event_sync(_make_event("ALLOW", rule_id="R_LINE1")).ok is True
        assert logger.log_event_sync(_make_event("ALLOW", rule_id="R_LINE2")).ok is True
        orig_stat = log_path.stat()
        orig_bytes = log_path.read_bytes()

        # Case 1: same-size 1-byte flip on last line, WITH mtime restored via os.utime
        tampered_tail = _flip_one_byte_same_size(orig_bytes, b"R_LINE2")
        assert len(tampered_tail) == len(orig_bytes)
        log_path.write_bytes(tampered_tail)
        os.utime(log_path, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))

        res_tail = logger.log_event_sync(_make_event("BLOCK_CALL", rule_id="R_LINE3"))
        assert res_tail.ok is False
        assert res_tail.degraded is True
        assert logger.audit_degraded is True
    finally:
        logger.close()

    # Case 2: same-size 1-byte flip on line 1 (mtime changed, size identical)
    log_path_2 = tmp_path / "live_line1_same_size.jsonl"
    logger2 = AuditLogger(log_path_2, warn_if_unkeyed=False)
    try:
        assert logger2.log_event_sync(_make_event("ALLOW", rule_id="R_FIRST")).ok is True
        assert logger2.log_event_sync(_make_event("ALLOW", rule_id="R_SECOND")).ok is True
        orig_bytes_2 = log_path_2.read_bytes()
        tampered_l1 = _flip_one_byte_same_size(orig_bytes_2, b"R_FIRST")
        assert len(tampered_l1) == len(orig_bytes_2)
        log_path_2.write_bytes(tampered_l1)

        res_l1 = logger2.log_event_sync(_make_event("BLOCK_CALL", rule_id="R_THIRD"))
        assert res_l1.ok is False
        assert res_l1.degraded is True
        assert logger2.audit_degraded is True
    finally:
        logger2.close()


def test_line1_tamper_plus_blank_line_and_live_anchor_tamper_detected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-07b (A6-Defect2): slow path verifies full chain and catches live anchor/WAL tampering."""
    state_dir = tmp_path / "state2"
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_dir))

    # Case 1: line-1 tamper + blank line (size changed)
    log_path = tmp_path / "line1_blank.jsonl"
    logger = AuditLogger(log_path, warn_if_unkeyed=False)
    try:
        assert logger.log_event_sync(_make_event("ALLOW", rule_id="R_ONE")).ok is True
        assert logger.log_event_sync(_make_event("ALLOW", rule_id="R_TWO")).ok is True
        tampered = _flip_one_byte_same_size(log_path.read_bytes(), b"R_ONE") + b"\n"
        log_path.write_bytes(tampered)
        res = logger.log_event_sync(_make_event("BLOCK_CALL"))
        assert res.ok is False
        assert res.degraded is True
        assert logger.audit_degraded is True
    finally:
        logger.close()

    # Case 2: live same-size 1-byte flip in audit_anchors.json
    state_dir_a = tmp_path / "state_anchor"
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_dir_a))
    log_a = tmp_path / "anchor_tamper.jsonl"
    logger_a = AuditLogger(log_a, warn_if_unkeyed=False)
    try:
        assert logger_a.log_event_sync(_make_event("ALLOW")).ok is True
        anchors_p = state_dir_a / "audit_anchors.json"
        assert anchors_p.exists()
        raw_a = anchors_p.read_bytes()
        tampered_a = _flip_one_byte_same_size(raw_a, b"mac_sha256")
        anchors_p.write_bytes(tampered_a)
        res_a = logger_a.log_event_sync(_make_event("BLOCK_CALL"))
        assert res_a.ok is False
        assert res_a.degraded is True
        assert logger_a.audit_degraded is True
    finally:
        logger_a.close()


@pytest.mark.parametrize(
    "bad_rel_or_abs",
    [
        "audit.jsonl:hidden_stream",
        r"sub\audit.jsonl::$DATA",
        "audit.jsonl.",
        "audit.jsonl ",
        r"trailing_dir.\audit.jsonl",
        r"trailing_dir \audit.jsonl",
        "NUL",
        "nul.jsonl",
        "CON",
        "con.log",
        "PRN",
        "AUX",
        "COM1",
        "com9.jsonl",
        "LPT1",
        "lpt9.jsonl",
        "CONIN$",
        "CONOUT$",
        r"CON\audit.jsonl",
        r"\\.\NUL",
    ],
)
def test_windows_path_hardening_rejects_ads_trailing_and_reserved_devices(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_rel_or_abs: str,
) -> None:
    """F-12A (S3-F07/F11/F12): reject ADS, trailing dots/spaces, and Windows reserved device names."""
    from mcp_parity.telemetry.audit_log import _validate_windows_audit_path

    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(tmp_path / "state"))
    if bad_rel_or_abs.startswith(r"\\"):
        candidate = bad_rel_or_abs
    else:
        candidate = str(tmp_path / bad_rel_or_abs)

    with pytest.raises(ValueError):
        _validate_windows_audit_path(candidate)

    if os.name == "nt":
        with pytest.raises(ValueError):
            AuditLogger(Path(candidate), warn_if_unkeyed=False)


def test_windows_8_3_short_path_canonicalizes_to_long_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-12A (S3-F06): 8.3 short paths and long paths resolve to identical log/head/anchor paths."""
    if os.name != "nt":
        pytest.skip("Windows 8.3 short path test only applies on Windows")
    import ctypes

    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(tmp_path / "state"))
    long_dir = tmp_path / "very_long_audit_directory_name"
    long_dir.mkdir(parents=True, exist_ok=True)
    long_log = long_dir / "mcp-parity.verylongname.audit.jsonl"

    logger_long = AuditLogger(long_log, warn_if_unkeyed=False)
    try:
        assert logger_long.log_event_sync(_make_event("BLOCK_CALL")).ok is True
    finally:
        logger_long.close()

    buf = ctypes.create_unicode_buffer(1024)
    rc = ctypes.windll.kernel32.GetShortPathNameW(str(long_log), buf, 1024)
    if rc == 0 or not buf.value:
        pytest.skip("8.3 short names disabled on this volume")
    short_log = Path(buf.value)

    logger_short = AuditLogger(short_log, warn_if_unkeyed=False)
    try:
        assert logger_short.log_path == long_log.resolve()
        assert logger_short._head_path == Path(f"{long_log.resolve()}.head")
        ok, count, err = logger_short.verify_chain(min_events=1)
        assert ok is True, f"8.3 verification failed: {err}"
        assert count == 1
    finally:
        logger_short.close()


def test_a8_kill_survived_mutants_m110_m113_m120_m140_m150(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kill A8 survived audit_log.py mutants M110, M113, M120, M140, M150."""
    import contextlib
    import mcp_parity.telemetry.audit_log as audit_mod

    # M110: _write_head_sidecar_locked(..., sync_disk=True) invokes os.fsync on .head fd
    state_m110 = tmp_path / "state_m110"
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_m110))
    log_m110 = tmp_path / "m110.jsonl"
    logger_m110 = AuditLogger(log_m110, warn_if_unkeyed=False)
    try:
        synced_inos: list[int] = []
        real_fsync = os.fsync

        def _spy_fsync(fd: int) -> None:
            with contextlib.suppress(OSError):
                synced_inos.append(os.fstat(fd).st_ino)
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _spy_fsync)
        res = logger_m110.log_event_sync(_make_event("KILL_CONNECTION"))
        assert res.ok is True
        head_ino = Path(f"{log_m110}.head").stat().st_ino
        assert head_ino in synced_inos, "M110: .head sidecar fd was not fsynced"
        monkeypatch.setattr(os, "fsync", real_fsync)
    finally:
        logger_m110.close()

    # M113: _append_anchor_wal_locked(..., sync=True) invokes os.fsync in non-default lock branch
    state_m113 = tmp_path / "state_m113"
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_m113))
    log_m113 = tmp_path / "m113.jsonl"

    @contextlib.contextmanager
    def _dummy_lock(_path: Path, timeout: float = 15.0) -> Any:
        yield

    monkeypatch.setattr(audit_mod, "exclusive_file_lock", _dummy_lock)
    logger_m113 = AuditLogger(log_m113, warn_if_unkeyed=False)
    try:
        synced_wal_inos: list[int] = []
        real_fsync = os.fsync

        def _spy_wal_fsync(fd: int) -> None:
            with contextlib.suppress(OSError):
                synced_wal_inos.append(os.fstat(fd).st_ino)
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _spy_wal_fsync)
        logger_m113._append_anchor_wal_locked(
            seq=2,
            head_hash="b" * 64,
            resolved_path=logger_m113._get_resolved_anchor_path(),
            sync=True,
        )
        wal_ino = (state_m113 / "audit_anchors.wal").stat().st_ino
        assert wal_ino in synced_wal_inos, "M113: WAL fd was not fsynced in fallback lock branch"
    finally:
        monkeypatch.undo()
        logger_m113.close()

    # M120: _parse_and_verify_head_mac_locked rejects bool/zero/non-str .head fields deterministically
    state_m120 = tmp_path / "state_m120"
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_m120))
    log_m120 = tmp_path / "m120.jsonl"
    logger_m120 = AuditLogger(log_m120, warn_if_unkeyed=False)
    try:
        assert logger_m120.log_event_sync(_make_event("ALLOW")).ok is True
        head_m120 = Path(f"{log_m120}.head")
        for bad_doc in (
            {"seq": True, "head_hash": "a" * 64, "path": str(log_m120.resolve()), "hmac_sha256": "0" * 64},
            {"seq": 0, "head_hash": "a" * 64, "path": str(log_m120.resolve()), "hmac_sha256": "0" * 64},
            {"seq": 1, "head_hash": 12345, "path": str(log_m120.resolve()), "hmac_sha256": "0" * 64},
        ):
            head_m120.write_text(json.dumps(bad_doc), encoding="utf-8")
            ok_h, _, _, err_h = logger_m120._parse_and_verify_head_mac_locked(
                key_bytes=logger_m120._get_effective_key()
            )
            assert ok_h is False
            assert err_h == "Malformed .head sidecar anchor fields"
    finally:
        logger_m120.close()

    # M140: interrupted rotate() intent with valid anchor mac_sha256 but forged op_mac_sha256 fails closed
    state_m140 = tmp_path / "state_m140"
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_m140))
    log_m140 = tmp_path / "m140.jsonl"
    op_key = "operator-secret-key-at-least-32-bytes!"
    logger_m140 = AuditLogger(log_m140, hmac_key=op_key, warn_if_unkeyed=False)
    try:
        assert logger_m140.log_event_sync(_make_event("ALLOW")).ok is True
        resolved_m140 = logger_m140._get_resolved_anchor_path()
        intent_path = logger_m140._rotate_intent_path(state_m140, resolved_m140)
        anchor_key = logger_m140._get_external_anchor_key(state_dir=state_m140)
        intent_doc: dict[str, Any] = {
            "version": "1.0",
            "path": resolved_m140,
            "reason": "forged_op_mac",
            "stamp": "20261204T000000Z",
            "archived_log": None,
            "archived_head": None,
            "archived_sha256": None,
            "archived_bytes": 0,
            "previous_chain_valid": True,
            "previous_error": None,
            "expected_ext_seq": 1,
            "expected_ext_hash": logger_m140._cached_hash,
            "ext_anchor_corrupt": False,
        }
        intent_doc["mac_sha256"] = logger_m140._compute_rotate_intent_mac(intent_doc, anchor_key)
        intent_doc["op_mac_sha256"] = "0" * 64
        intent_path.write_text(json.dumps(intent_doc), encoding="utf-8")

        ok_r, cnt_r, err_r = logger_m140.verify_chain()
        assert ok_r is False
        assert cnt_r == 0
        assert err_r is not None
        assert "Tampered audit rotation intent operator MAC" in err_r
    finally:
        logger_m140.close()

    # M150: lagging .head sidecar repair in verify_chain() sets _chain_initialized = True (no full rescan on next write)
    state_m150 = tmp_path / "state_m150"
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_m150))
    log_m150 = tmp_path / "m150.jsonl"
    head_m150 = Path(f"{log_m150}.head")
    w150 = AuditLogger(log_m150, warn_if_unkeyed=False)
    try:
        assert w150.log_event_sync(_make_event("ALLOW", rule_id="R1")).ok is True
        head_seq1_bytes = head_m150.read_bytes()
        assert w150.log_event_sync(_make_event("ALLOW", rule_id="R2")).ok is True
        assert w150.log_event_sync(_make_event("ALLOW", rule_id="R3")).ok is True
        w150.flush_anchors()
    finally:
        w150.close()

    head_m150.write_bytes(head_seq1_bytes)
    r150 = AuditLogger(log_m150, warn_if_unkeyed=False, verify_on_init=False)
    try:
        assert r150._chain_initialized is False
        ok_v, cnt_v, err_v = r150.verify_chain()
        assert ok_v is True, f"verify_chain failed: {err_v}"
        assert cnt_v == 3
        assert r150._chain_initialized is True

        rescans = {"n": 0}
        orig_open = Path.open

        def _count_r_open(self_p: Path, *args: Any, **kwargs: Any) -> Any:
            if self_p.suffix == ".jsonl" and (args[:1] == ("r",) or kwargs.get("mode") == "r"):
                rescans["n"] += 1
            return orig_open(self_p, *args, **kwargs)

        monkeypatch.setattr(Path, "open", _count_r_open)
        assert r150.log_event_sync(_make_event("ALLOW", rule_id="R4")).ok is True
        assert rescans["n"] == 0, "M150: verify_chain() did not initialize cache for O(1) subsequent writes"
    finally:
        r150.close()


def test_replay_a2_audit_log_corpus(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Replay all saved A2 audit_log corpus inputs cleanly without unhandled exceptions."""
    import contextlib
    import warnings
    from mcp_parity.telemetry.audit_log import AuditLogger

    corpus_dir = Path(os.environ.get("TEMP", str(tmp_path))) / "parity_final" / "corpus" / "audit_log"
    if not corpus_dir.is_dir():
        pytest.skip(f"A2 corpus directory not present: {corpus_dir}")

    bin_files = sorted(corpus_dir.glob("*.bin"))
    assert len(bin_files) >= 1, "Expected corpus .bin files in audit_log corpus"

    work_dir = tmp_path / "corpus_replay"
    state_dir = work_dir / "state"
    work_dir.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)
    log_path = work_dir / "audit.jsonl"
    head_path = work_dir / "audit.jsonl.head"
    anchors_path = state_dir / "audit_anchors.json"
    wal_path = state_dir / "audit_anchors.wal"
    sentinel_path = state_dir / ".audit_registry.init"
    intent_path = state_dir / f"audit_rotate_{__import__('hashlib').sha256(os.path.normcase(normalize_anchor_path(log_path)).encode('utf-8')).hexdigest()[:24]}.intent"
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_dir))

    for bf in bin_files:
        for p in (log_path, head_path, anchors_path, wal_path, sentinel_path, state_dir / "integrity.key", intent_path):
            with contextlib.suppress(OSError):
                p.unlink(missing_ok=True)

        raw = bf.read_bytes()
        bundle: dict[str, Any] | None = None
        try:
            obj = json.loads(raw.decode("utf-8", errors="strict"))
            if isinstance(obj, dict):
                bundle = obj
        except Exception:
            bundle = None

        enable_chain = True
        if bundle is not None and any(k in bundle for k in ("log", "head", "wal", "anchors", "intent")):
            enable_chain = bool(bundle.get("enable_hash_chain", True))
            ikey = bundle.get("integrity_key")
            if isinstance(ikey, str):
                (state_dir / "integrity.key").write_bytes(ikey.encode("utf-8", errors="surrogatepass"))
            for key_name, target in (
                ("log", log_path),
                ("head", head_path),
                ("anchors", anchors_path),
                ("wal", wal_path),
                ("sentinel", sentinel_path),
                ("intent", intent_path),
            ):
                val = bundle.get(key_name)
                if val is None:
                    continue
                if isinstance(val, str):
                    target.write_bytes(val.encode("utf-8", errors="surrogatepass"))
                else:
                    target.write_bytes(json.dumps(val).encode("utf-8"))
        else:
            log_path.write_bytes(raw[:32768])

        logger: AuditLogger | None = None
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                logger = AuditLogger(
                    log_path,
                    enable_hash_chain=enable_chain,
                    warn_if_unkeyed=False,
                    verify_on_init=True,
                )
                ok, count, _err = logger.verify_chain()
                assert isinstance(ok, bool)
                assert isinstance(count, int)
        finally:
            if logger is not None:
                logger.close()


def test_a8_kill_remaining_non_equivalent_audit_mutants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A8: Kill M118, M129, M134, M145, M150 in audit_log.py."""
    import hashlib
    from mcp_parity.telemetry.audit_log import (
        _GENESIS_HASH,
        _compute_entry_hash,
    )

    state_dir = tmp_path / "state"
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_dir))
    monkeypatch.setenv("MCP_PARITY_AUDIT_KEY", "a" * 32)

    # 1) M118 (audit_log.py:1749): external anchor tail hash mismatch detected
    log1 = tmp_path / "m118.jsonl"
    l1 = AuditLogger(log1, warn_if_unkeyed=False)
    try:
        assert l1.log_event_sync(_make_event("BLOCK_CALL")).ok is True
        l1_resolved = l1._get_resolved_anchor_path()
        ok_ext, err_ext = l1._check_external_anchor_locked(
            resolved_path=l1_resolved, observed_seq=1, observed_head_hash="0" * 64
        )
        assert ok_ext is False
        assert err_ext == "Audit log tail hash mismatch against external anchor"
    finally:
        l1.close()

    # 2) M129 (audit_log.py:2859): _verify_archive_chain_for_rotate_locked rejects non-1 initial seq
    arch_bad = tmp_path / "arch_seq2.jsonl"
    ev2 = _make_event("ALLOW").model_copy(update={"seq": 2, "prev_hash": _GENESIS_HASH})
    ev2 = ev2.model_copy(update={"entry_hash": _compute_entry_hash(ev2.model_dump(), hmac_key=b"a" * 32)})
    arch_bad.write_text(ev2.model_dump_json() + "\n", encoding="utf-8")
    ok_arch, cnt_arch, _ = AuditLogger._verify_archive_chain_for_rotate_locked(arch_bad, effective_key=b"a" * 32)
    assert ok_arch is False and cnt_arch == 0

    # 3) M134 (audit_log.py:3042): post-genesis rotate recovery with 0-byte .head regenerates .head
    log2 = tmp_path / "m134.jsonl"
    l2 = AuditLogger(log2, warn_if_unkeyed=False)
    try:
        gen_ev = l2._build_rotation_genesis_event(
            reason="op_rot",
            archived_log=None,
            archived_head=None,
            archived_sha256=None,
            archived_bytes=0,
            prev_ok=True,
            prev_err=None,
        )
        res2 = l2._write_batch_locked(
            [gen_ev], prev_seq=0, prev_hash=_GENESIS_HASH, key_bytes=l2._get_effective_key(), force_sync=True
        )
        assert res2[0].ok is True
        # Truncate .head to empty while writing post-genesis rotate intent
        Path(f"{log2}.head").write_bytes(b"")
        rpath2 = l2._get_resolved_anchor_path()
        akey2 = l2._get_external_anchor_key(state_dir=state_dir)
        intent2 = {
            "version": "1.0",
            "path": rpath2,
            "reason": "op_rot",
            "stamp": "20261204T000000Z",
            "archived_log": None,
            "archived_head": None,
            "archived_sha256": None,
            "archived_bytes": 0,
            "previous_chain_valid": True,
            "previous_error": None,
            "expected_ext_seq": 1,
            "expected_ext_hash": l2._cached_hash,
            "ext_anchor_corrupt": False,
        }
        intent2["mac_sha256"] = AuditLogger._compute_rotate_intent_mac(intent2, akey2)
        intent2["op_mac_sha256"] = AuditLogger._compute_rotate_intent_mac(intent2, l2._configured_key)
        AuditLogger._rotate_intent_path(state_dir, rpath2).write_text(json.dumps(intent2), encoding="utf-8")
    finally:
        l2.close()

    l2_rec = AuditLogger(log2, warn_if_unkeyed=False, verify_on_init=False)
    try:
        assert l2_rec.verify_chain() == (True, 1, None)
    finally:
        l2_rec.close()

    # 4) M145 (audit_log.py:3486): interrupted pre-genesis rotate rejects mismatched external anchor hash
    log3 = tmp_path / "m145.jsonl"
    l3 = AuditLogger(log3, warn_if_unkeyed=False)
    try:
        assert l3.log_event_sync(_make_event("BLOCK_CALL")).ok is True
        rpath3 = l3._get_resolved_anchor_path()
        akey3 = l3._get_external_anchor_key(state_dir=state_dir)
        ok_3, _, _ = l3.verify_chain()
        assert ok_3 is True
        # Archive files matching pre-genesis rotate intent with wrong expected_ext_hash
        raw3 = log3.read_bytes()
        arch3 = tmp_path / "m145.arch.jsonl"
        head3 = Path(f"{log3}.head")
        arch3_head = tmp_path / "m145.arch.head"
        log3.rename(arch3)
        head3.rename(arch3_head)
        intent3 = {
            "version": "1.0",
            "path": rpath3,
            "reason": "op_rot",
            "stamp": "20261204T000001Z",
            "archived_log": str(arch3),
            "archived_head": str(arch3_head),
            "archived_sha256": hashlib.sha256(raw3).hexdigest(),
            "archived_bytes": len(raw3),
            "previous_chain_valid": False,
            "previous_error": "synthetic",
            "expected_ext_seq": 1,
            "expected_ext_hash": "f" * 64,
            "ext_anchor_corrupt": False,
        }
        intent3["mac_sha256"] = AuditLogger._compute_rotate_intent_mac(intent3, akey3)
        intent3["op_mac_sha256"] = AuditLogger._compute_rotate_intent_mac(intent3, l3._configured_key)
        AuditLogger._rotate_intent_path(state_dir, rpath3).write_text(json.dumps(intent3), encoding="utf-8")
    finally:
        l3.close()

    l3_rec = AuditLogger(log3, warn_if_unkeyed=False, verify_on_init=False)
    try:
        ok145, cnt145, err145 = l3_rec.verify_chain()
        assert ok145 is False and cnt145 == 0
        assert err145 == "External anchor mismatch against audit rotation intent"
    finally:
        l3_rec.close()

    # 5) M150 (audit_log.py:3800): verify_chain fallback error string when _audit_degraded with _last_audit_error=None
    log4 = tmp_path / "m150.jsonl"
    l4 = AuditLogger(log4, warn_if_unkeyed=False)
    try:
        r4a = l4.log_event_sync(_make_event("BLOCK_CALL"))
        r4b = l4.log_event_sync(_make_event("BLOCK_CALL"))
        assert r4a.ok and r4b.ok
        ev1_hash = str(json.loads(log4.read_text(encoding="utf-8").splitlines()[0])["entry_hash"])
        head1 = l4._write_head_sidecar_locked(
            seq=1,
            head_hash=ev1_hash,
            key_bytes=l4._get_effective_key(),
            sync_disk=True,
            update_external_anchor=False,
        )
        assert head1
    finally:
        l4.close()

    l4_rec = AuditLogger(log4, warn_if_unkeyed=False, verify_on_init=False)
    try:
        def _degrade_none(**kwargs):  # noqa: ARG001
            l4_rec._audit_degraded = True
            l4_rec._last_audit_error = None
            return b""

        monkeypatch.setattr(l4_rec, "_write_head_sidecar_locked", _degrade_none)
        assert l4_rec.verify_chain() == (False, 2, "External audit anchor check failed")
    finally:
        l4_rec.close()
