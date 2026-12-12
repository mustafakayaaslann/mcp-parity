"""Regression tests for Scope 2 / H-2: keyed audit chain, .head sidecar anti-truncation, seq, and rule_id."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from mcp_parity.cli.app import app
from mcp_parity.telemetry.audit_log import (
    _GENESIS_HASH,
    AuditEvent,
    AuditLogger,
    _compute_entry_hash,
)


@pytest.fixture(autouse=True)
def _isolate_state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(tmp_path / "state"))


def _log_three_events(logger: AuditLogger) -> None:
    for i, act in enumerate(["ALLOW", "KILL_CONNECTION", "ALLOW"]):
        logger.log_event_sync(
            AuditEvent(
                server_id="srv",
                transport="stdio",
                event_type="X",
                action=act,
                details={"i": i},
            )
        )


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize("use_explicit_key", [True, False], ids=["with_audit_key", "without_env_keys"])
def test_poc_integrity_audit_rewrite_and_tail_truncation_detected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    use_explicit_key: bool,
) -> None:
    """PoC H-2 (lines 37-53): rewriting chain from genesis and tail truncation must both fail."""
    monkeypatch.delenv("MCP_PARITY_AUDIT_KEY", raising=False)
    monkeypatch.delenv("MCP_PARITY_LOCK_KEY", raising=False)
    if use_explicit_key:
        monkeypatch.setenv("MCP_PARITY_AUDIT_KEY", "explicit-audit-hmac-key-32-bytes!")

    log = tmp_path / "audit.jsonl"
    head = Path(f"{log}.head")

    logger = AuditLogger(log)
    _log_three_events(logger)
    assert logger.verify_chain() == (True, 3, None)
    assert AuditLogger(log).verify_chain() == (True, 3, None)

    orig_log_bytes = log.read_bytes()
    orig_head_bytes = head.read_bytes() if head.exists() else None

    # 1) Erase KILL_CONNECTION and recompute unkeyed chain from genesis.
    lines = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]
    filtered = [rec for rec in lines if rec["action"] != "KILL_CONNECTION"]
    prev = _GENESIS_HASH
    for rec in filtered:
        rec["prev_hash"] = prev
        rec["entry_hash"] = _compute_entry_hash(rec)
        prev = rec["entry_hash"]
    log.write_text("".join(json.dumps(rec) + "\n" for rec in filtered), encoding="utf-8")

    ok_rewrite, _, _ = AuditLogger(log).verify_chain()
    assert ok_rewrite is False, "Rewritten audit chain (incident removed) must fail verification"

    # 2) Restore valid 3-line log + .head, then tail-truncate to first line.
    log.write_bytes(orig_log_bytes)
    if orig_head_bytes is not None:
        head.write_bytes(orig_head_bytes)
    assert AuditLogger(log).verify_chain() == (True, 3, None)

    first_line = log.read_text(encoding="utf-8").splitlines(True)[0]
    log.write_text(first_line, encoding="utf-8")

    ok_trunc, _, _ = AuditLogger(log).verify_chain()
    assert ok_trunc is False, "Tail-truncated audit chain must fail verification"


@pytest.mark.security
@pytest.mark.integration
def test_audit_head_sidecar_middle_deletion_insertion_and_file_deletion(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cli_runner: Any,
) -> None:
    """Sidecar .head detects middle deletion, duplicate insertion, .head tamper/deletion, and log deletion."""
    monkeypatch.delenv("MCP_PARITY_AUDIT_KEY", raising=False)
    monkeypatch.delenv("MCP_PARITY_LOCK_KEY", raising=False)

    log = tmp_path / "audit.jsonl"
    head = Path(f"{log}.head")

    logger = AuditLogger(log)
    _log_three_events(logger)
    # Stop the debounced background anchor writer before the test rewrites
    # the files; on Windows a late timer write holds .head open (WinError 32).
    logger.close()
    assert head.exists(), f"Expected sidecar file {head} to be created"

    # CLI --verify-chain exits 0 when valid
    res_ok = cli_runner.invoke(app, ["audit", "--log-path", str(log), "--verify-chain"])
    assert res_ok.exit_code == 0, res_ok.output

    orig_log_bytes = log.read_bytes()
    orig_head_bytes = head.read_bytes()
    raw_lines = log.read_text(encoding="utf-8").splitlines(True)
    assert len(raw_lines) == 3

    def _restore() -> None:
        log.write_bytes(orig_log_bytes)
        head.write_bytes(orig_head_bytes)

    # Middle record deletion
    log.write_text(raw_lines[0] + raw_lines[2], encoding="utf-8")
    assert AuditLogger(log).verify_chain()[0] is False

    # Duplicate record insertion
    _restore()
    log.write_text(raw_lines[0] + raw_lines[1] + raw_lines[1] + raw_lines[2], encoding="utf-8")
    assert AuditLogger(log).verify_chain()[0] is False

    # Tail truncation via CLI -> exit code 2
    _restore()
    log.write_text(raw_lines[0], encoding="utf-8")
    res_trunc = cli_runner.invoke(app, ["audit", "--log-path", str(log), "--verify-chain"])
    assert res_trunc.exit_code == 2, res_trunc.output

    # Tampered .head content -> verify_chain False and CLI exit code 2
    _restore()
    head.write_text('{"corrupt": true, "head_hash": "deadbeef"}\n', encoding="utf-8")
    assert AuditLogger(log).verify_chain()[0] is False
    res_head_bad = cli_runner.invoke(app, ["audit", "--log-path", str(log), "--verify-chain"])
    assert res_head_bad.exit_code == 2, res_head_bad.output

    # Deleted .head sidecar -> verify_chain False and CLI exit code 2
    _restore()
    head.unlink()
    assert AuditLogger(log).verify_chain()[0] is False
    res_head_missing = cli_runner.invoke(app, ["audit", "--log-path", str(log), "--verify-chain"])
    assert res_head_missing.exit_code == 2, res_head_missing.output

    # Deleted audit.jsonl while .head still exists -> verify_chain False
    _restore()
    log.unlink()
    assert AuditLogger(log).verify_chain()[0] is False


@pytest.mark.security
@pytest.mark.unit
def test_audit_records_seq_and_rule_id_and_require_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every audit record carries monotonic seq and non-empty rule_id; require_key=True fails without keys."""
    monkeypatch.delenv("MCP_PARITY_AUDIT_KEY", raising=False)
    monkeypatch.delenv("MCP_PARITY_LOCK_KEY", raising=False)

    with pytest.raises(Exception) as exc_info:
        AuditLogger(tmp_path / "req_key.jsonl", require_key=True)
    assert not isinstance(exc_info.value, TypeError), (
        "AuditLogger must accept require_key=True and raise a security/config error when keys are unset"
    )

    # Setting MCP_PARITY_AUDIT_KEY or MCP_PARITY_LOCK_KEY (>=32 bytes) satisfies require_key=True.
    monkeypatch.setenv("MCP_PARITY_AUDIT_KEY", "audit-secret-key-32-bytes-minimum!")
    AuditLogger(tmp_path / "req_key_ok1.jsonl", require_key=True)
    monkeypatch.delenv("MCP_PARITY_AUDIT_KEY", raising=False)
    monkeypatch.setenv("MCP_PARITY_LOCK_KEY", "fallback-lock-key-32-bytes-min!!")
    AuditLogger(tmp_path / "req_key_ok2.jsonl", require_key=True)
    monkeypatch.delenv("MCP_PARITY_LOCK_KEY", raising=False)

    log = tmp_path / "seq_rule.jsonl"
    logger = AuditLogger(log)

    logger.log_event_sync(
        AuditEvent(
            server_id="srv",
            transport="http",
            event_type="SANITIZER_VERDICT",
            action="BLOCK_CALL",
            rule_id="R_OVERRIDE_01",
            details={"tool": "fetch_ticket"},
        )
    )
    logger.log_event_sync(
        AuditEvent(
            server_id="srv",
            transport="http",
            event_type="AUTH_BLOCK",
            action="KILL_CONNECTION",
            details={"reason": "canary_token_leak"},
        )
    )
    logger.log_event_sync(
        AuditEvent(
            server_id="srv",
            transport="stdio",
            event_type="SANITIZER_VERDICT",
            action="ALLOW",
            details={"tool": "x"},
        )
    )

    raw_records = [
        json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    assert len(raw_records) == 3
    assert [rec["seq"] for rec in raw_records] == [1, 2, 3]
    for rec in raw_records:
        assert isinstance(rec.get("rule_id"), str) and rec["rule_id"].strip()
    assert raw_records[0]["rule_id"] == "R_OVERRIDE_01"

    events = logger.read_events()
    assert len(events) == 3
    assert [ev.seq for ev in events] == [1, 2, 3]
    for ev in events:
        assert isinstance(ev.rule_id, str) and ev.rule_id.strip()
    assert events[0].rule_id == "R_OVERRIDE_01"


@pytest.mark.security
@pytest.mark.unit
def test_audit_case_variant_wipe_and_default_unkeyed_warning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Detect total wipe via Windows case-variant path and warn by default when unkeyed."""
    import os

    monkeypatch.delenv("MCP_PARITY_AUDIT_KEY", raising=False)
    monkeypatch.delenv("MCP_PARITY_LOCK_KEY", raising=False)

    log = tmp_path / "AuditCase.jsonl"
    with pytest.warns(UserWarning, match="local user anchor key"):
        logger = AuditLogger(log)

    _log_three_events(logger)
    log.unlink()
    Path(f"{log}.head").unlink(missing_ok=True)

    case_variant = tmp_path / "AUDITCASE.JSONL"
    if os.path.normcase(str(case_variant)) == os.path.normcase(str(log)):
        ok, _, err = AuditLogger(case_variant, warn_if_unkeyed=False).verify_chain()
        assert ok is False
        assert err is not None and "anchor" in err.lower()
