"""Audit entries with attacker-controlled detail strings must not degrade the logger."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from mcp_parity.errors import SchemaDriftError
from mcp_parity.telemetry.audit_log import AuditEvent, AuditLogger


def _event(details: dict[str, object], action: str = "BLOCK_CALL") -> AuditEvent:
    return AuditEvent(
        server_id="srv",
        transport="stdio",
        event_type="POLICY_VIOLATION",
        action=action,
        details=details,
    )


@pytest.mark.security
def test_lone_surrogate_in_details_is_logged_and_does_not_degrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(tmp_path / "state"))
    logger = AuditLogger(tmp_path / "audit.jsonl")
    evil = json.loads('"x\\ud800tool"')
    res = logger.log_event_sync(_event({"tool": evil, json.loads('"k\\udfff"'): 1}))
    assert res.ok and res.persisted
    assert logger.audit_degraded is False
    after = logger.log_event_sync(_event({"tool": "ok"}, action="ALLOW"))
    assert after.ok and after.persisted
    ok, count, err = logger.verify_chain()
    assert ok and count == 2 and err is None
    first = json.loads((tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert first["details"]["tool"] == "x\\ud800tool"


@pytest.mark.security
def test_oversized_detail_string_is_truncated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(tmp_path / "state"))
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path)
    res = logger.log_event_sync(_event({"tool": "A" * 1_000_000}))
    assert res.ok and res.persisted
    assert log_path.stat().st_size < 10_000
    tool = json.loads(log_path.read_text(encoding="utf-8").splitlines()[0])["details"]["tool"]
    assert "[truncated 1000000 chars sha256=" in tool
    assert logger.verify_chain()[0] is True


@pytest.mark.security
@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink semantics")
@pytest.mark.parametrize("suffix", ["", ".head", ".lock"])
def test_symlinked_audit_path_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: str
) -> None:
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(tmp_path / "state"))
    repo = tmp_path / "repo"
    repo.mkdir()
    target = tmp_path / ".bash_login"
    log_path = repo / "mcp-parity-audit.jsonl"
    Path(f"{log_path}{suffix}").symlink_to(target)
    with pytest.raises(SchemaDriftError) as exc_info:
        AuditLogger(log_path)
    assert exc_info.value.data["reason"] == "audit_path_symlink"
    assert not target.exists()
