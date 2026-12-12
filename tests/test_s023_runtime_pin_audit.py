"""Finding C (0.2.3): a pin taken while the proxy runs must leave an audit trace.

With implicit TOFU off (the banner says "strict (explicit-pin only)"), `pin` never records
prompts/get bodies, so the first prompts/get response is pinned at runtime. Before 0.2.3 that left
no audit event, so a reviewer could not tell which pins came from `mcp-parity pin`.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from mcp_parity.config import SchemaLockConfig, ShieldConfig
from mcp_parity.schema_lock import SchemaLockManager, SchemaLockStore
from mcp_parity.telemetry.audit_log import AuditLogger
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.base import _verify_or_pin_catalog_lock

pytestmark = [pytest.mark.unit, pytest.mark.security]

_PROMPTS = {"prompts": [{"name": "daily", "description": "Daily report"}]}
_TOOLS = {
    "tools": [
        {"name": "t", "description": "Safe tool.", "inputSchema": {"type": "object"}}
    ]
}
_BODY = {
    "description": "Daily report",
    "messages": [
        {"role": "user", "content": {"type": "text", "text": "Write the report."}}
    ],
}


def _explicit_pin(lock: Path) -> None:
    mgr = SchemaLockManager(
        SchemaLockConfig(lockfile_path=lock),
        SchemaLockStore(lock, allow_initial_pin=True),
        allow_initial_pin=True,
    )
    assert mgr.verify_or_pin_tools_list("srv", "cmd", _TOOLS).newly_pinned is True
    assert mgr.verify_or_pin_prompts_list("srv", "cmd", _PROMPTS).verified is True


def _run_prompt_get(tmp_path: Path, *, implicit_tofu: bool) -> list[dict[str, Any]]:
    lock = tmp_path / "lock.json"
    _explicit_pin(lock)
    schema_cfg = SchemaLockConfig(lockfile_path=lock, allow_implicit_tofu=implicit_tofu)
    cfg = ShieldConfig(audit_log_path=tmp_path / "audit.jsonl", schema_lock=schema_cfg)
    mgr = SchemaLockManager(schema_cfg, SchemaLockStore(lock))
    audit = AuditLogger(cfg.audit_log_path, enable_hash_chain=False)

    async def _noop_kill(_reason: str) -> None:
        return None

    async def _go() -> object:
        return await _verify_or_pin_catalog_lock(
            method="prompts/get",
            server_id="srv",
            endpoint_or_cmd="cmd",
            result=_BODY,
            target_name="daily",
            transport="stdio",
            config=cfg,
            schema_lock=mgr,
            telemetry=RichTelemetrySink(quiet=True),
            audit=audit,
            on_kill=_noop_kill,
        )

    try:
        assert asyncio.run(_go()) is None
    finally:
        audit.close()
    assert (
        "get:daily"
        in json.loads(lock.read_text(encoding="utf-8"))["servers"]["srv"]["prompts"]
    )
    path = cfg.audit_log_path
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_runtime_prompt_body_pin_is_audited(tmp_path: Path) -> None:
    events = _run_prompt_get(tmp_path, implicit_tofu=False)
    pins = [e for e in events if e.get("event_type") == "SCHEMA_PIN"]
    assert len(pins) == 1
    assert pins[0]["rule_id"] == "RUNTIME_PIN_ADDED"
    assert pins[0]["details"]["method"] == "prompts/get"
    assert pins[0]["details"]["prompt"] == "daily"


def test_implicit_tofu_does_not_add_the_event(tmp_path: Path) -> None:
    events = _run_prompt_get(tmp_path, implicit_tofu=True)
    assert not [e for e in events if e.get("event_type") == "SCHEMA_PIN"]
