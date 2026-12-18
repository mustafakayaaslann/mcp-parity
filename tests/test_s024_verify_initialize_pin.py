"""`mcp-parity verify` checks the 2025-era initialize pin (0.2.4).

0.2.2 added an ``initialize_sha256`` pin that ``wrap`` and ``proxy`` enforce, but ``verify`` never
looked at it: a server that kept its tools and changed only ``instructions`` passed ``verify`` with
"0 schema drifts". ``verify`` must also stay read-only, so an empty pin is never filled by it.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_parity.config import PinMode, SchemaLockConfig
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager

from tests.test_initialize_pin import _BENIGN, _EVIL, _SERVER, _TOOLS, _init


@pytest.fixture(autouse=True)
def _isolated_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key in [k for k in os.environ if k.startswith("MCP_PARITY_")]:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(tmp_path / "state"))


def _manager(lock: Path, mode: PinMode = PinMode.TOFU) -> SchemaLockManager:
    cfg = SchemaLockConfig(lockfile_path=lock, pin_mode=mode)
    return SchemaLockManager(cfg, SchemaLockStore(lock), allow_initial_pin=True)


def test_check_initialize_pin_never_writes(tmp_path: Path) -> None:
    lock = tmp_path / "lock.json"
    assert _manager(lock).verify_or_pin_tools_list(
        "srv", "stdio:weather", _TOOLS, protocol_version="2025-11-25"
    ).verified
    before = lock.read_bytes()
    mgr = _manager(lock, PinMode.STRICT)
    # No digest stored yet: verifies as before, and the pin stays empty.
    assert mgr.check_initialize_pin("srv", _init()).verified
    assert mgr.check_initialize_pin("srv", _init(_EVIL)).verified
    assert lock.read_bytes() == before


def test_check_initialize_pin_reports_drift_but_ignores_version_bump(tmp_path: Path) -> None:
    lock = tmp_path / "lock.json"
    mgr = _manager(lock)
    assert mgr.verify_or_pin_tools_list(
        "srv", "stdio:weather", _TOOLS, protocol_version="2025-11-25"
    ).verified
    assert mgr.verify_or_pin_initialize("srv", "stdio:weather", _init()).newly_pinned
    before = lock.read_bytes()
    strict = _manager(lock, PinMode.STRICT)
    assert strict.check_initialize_pin("srv", _init(version="9.9")).verified
    rep = strict.check_initialize_pin("srv", _init(_EVIL))
    assert not rep.verified
    assert [d.kind for d in rep.drift_items] == ["initialize"]
    assert not strict.check_initialize_pin("srv", _init(caps={"tools": {}, "sampling": {}})).verified
    assert strict.check_initialize_pin("srv", _init(_EVIL, proto="2026-07-28")).verified
    assert lock.read_bytes() == before


@pytest.mark.integration
@pytest.mark.security
def test_verify_cli_catches_instructions_rug_pull(tmp_path: Path) -> None:
    server = tmp_path / "server.py"
    server.write_text(_SERVER, encoding="utf-8")
    instr = tmp_path / "instructions.txt"
    instr.write_text(_BENIGN, encoding="utf-8")
    lock = tmp_path / "lock.json"
    env = {k: v for k, v in os.environ.items() if not k.startswith("MCP_PARITY_")}
    env["MCP_PARITY_STATE_DIR"] = str(tmp_path / "state")
    srv_cmd = [sys.executable, str(server), str(instr)]

    def _run(cmd: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "mcp_parity", cmd, "--stdio", "--server-id", "srv",
             "--lockfile", str(lock), "--", *srv_cmd],
            cwd=str(tmp_path), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, check=False,
        )

    pin = _run("pin")
    assert pin.returncode == 0, pin.stdout + pin.stderr
    pinned = lock.read_bytes()

    ok = _run("verify")
    assert ok.returncode == 0, ok.stdout + ok.stderr

    instr.write_text(_EVIL, encoding="utf-8")
    bad = _run("verify")
    assert bad.returncode == 2, bad.stdout + bad.stderr
    assert "initialize" in bad.stdout + bad.stderr
    assert lock.read_bytes() == pinned
