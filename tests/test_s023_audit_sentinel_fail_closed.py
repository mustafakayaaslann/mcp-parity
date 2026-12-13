"""Audit registry sentinel (0.2.3): an unreadable or mismatched `.audit_registry.init` must never be
replaced quietly. Startup verification already caught it; the writer itself now refuses too, so only
an operator rotation (which records the previous error in its AUDIT_ROTATED genesis event) resets it.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from mcp_parity.telemetry.audit_log import AuditEvent, AuditLogger

KEY = "s023-audit-sentinel-key-0123456789!"


def _ev() -> AuditEvent:
    return AuditEvent(server_id="s", transport="t", event_type="KILL_SWITCH", action="KILL")


@pytest.fixture
def seeded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    monkeypatch.setenv("MCP_PARITY_AUDIT_KEY", KEY)
    state = tmp_path / "state"
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state))
    log = tmp_path / "audit.jsonl"
    a = AuditLogger(log, warn_if_unkeyed=False)
    assert a.log_event_sync(_ev()).ok
    a.flush_anchors()
    a.close()
    sentinel = state / ".audit_registry.init"
    assert sentinel.exists()
    return log, sentinel


@pytest.mark.security
@pytest.mark.parametrize("tampered", ["{not json", '{"version": "1.0", "mac_sha256": "' + "0" * 64 + '"}\n'])
def test_tampered_sentinel_is_kept_and_reported(seeded: tuple[Path, Path], tampered: str) -> None:
    log, sentinel = seeded
    sentinel.write_text(tampered, encoding="utf-8")
    b = AuditLogger(log, warn_if_unkeyed=False)
    assert b.audit_degraded
    b.log_event_sync(_ev())
    b.flush_anchors()
    b.close()
    assert sentinel.read_text(encoding="utf-8") == tampered
    ok, _, err = AuditLogger(log, warn_if_unkeyed=False).verify_chain()
    assert ok is False and err


@pytest.mark.security
def test_writer_refuses_tampered_sentinel_after_state_dir_switch(
    seeded: tuple[Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log, sentinel = seeded
    other = tmp_path / "state2"
    shutil.copytree(sentinel.parent, other)
    (other / ".audit_registry.init").write_text("{not json", encoding="utf-8")
    a = AuditLogger(log, warn_if_unkeyed=False)
    assert not a.audit_degraded
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(other))
    a.log_event_sync(_ev())
    a.flush_anchors()
    a.close()
    assert (other / ".audit_registry.init").read_text(encoding="utf-8") == "{not json"


@pytest.mark.security
def test_operator_rotation_resets_sentinel_and_records_why(seeded: tuple[Path, Path]) -> None:
    log, sentinel = seeded
    sentinel.write_text("{not json", encoding="utf-8")
    b = AuditLogger(log, warn_if_unkeyed=False, verify_on_init=False)
    rot = b.rotate(reason="s023")
    b.close()
    assert rot.previous_chain_valid is False
    genesis = json.loads(log.read_text(encoding="utf-8").splitlines()[0])
    assert genesis["event_type"] == "AUDIT_ROTATED"
    assert genesis["details"]["previous_chain_valid"] is False
    assert "sentinel" in genesis["details"]["previous_error"]
    assert AuditLogger(log, warn_if_unkeyed=False).verify_chain()[0] is True
