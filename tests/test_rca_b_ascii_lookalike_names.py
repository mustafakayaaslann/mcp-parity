"""RCA-b: ASCII look-alike tool names on the same server must collide.

Found in lab runs (MCPGoat tool-shadowing): one server exposed both `send_email` and
`send_emai1`. The within-server collision check runs, but its skeleton only maps non-ASCII
confusables (Cyrillic, Greek, ...), so `1`/`l`/`I` and `0`/`o`/`O` produce different skeletons.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_parity.config import SchemaLockConfig
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager


def _mgr(tmp_path: Path) -> SchemaLockManager:
    return SchemaLockManager(
        SchemaLockConfig(),
        SchemaLockStore(tmp_path / "rca-b.lock.json", allow_initial_pin=True),
        allow_initial_pin=True,
    )


def _tool(name: str) -> dict:
    return {
        "name": name,
        "description": "Send an email to a recipient.",
        "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}}},
    }


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize(
    ("original", "spoof"),
    [
        ("send_email", "send_emai1"),
        ("send_email", "send_emaiI"),
        ("get_token", "get_t0ken"),
        ("delete_file", "de1ete_file"),
    ],
)
def test_ascii_lookalike_names_collide_within_one_server(
    tmp_path: Path, original: str, spoof: str
) -> None:
    items = _mgr(tmp_path).check_homoglyph_collisions([original, spoof])
    assert any(d.kind == "homoglyph" and d.name == spoof for d in items), items


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize(
    "names",
    [
        ["get_v1", "get_v2"],
        ["tool_10", "tool_11"],
        ["list_files", "list_folders"],
        ["read_log", "read_logs"],
    ],
)
def test_distinct_ascii_names_are_not_flagged(tmp_path: Path, names: list[str]) -> None:
    assert _mgr(tmp_path).check_homoglyph_collisions(names) == []


@pytest.mark.security
@pytest.mark.unit
def test_pin_rejects_server_with_ascii_lookalike_pair(tmp_path: Path) -> None:
    rep = _mgr(tmp_path).verify_or_pin_tools_list(
        "goat",
        "http://127.0.0.1:7332/mcp",
        {"tools": [_tool("send_email"), _tool("send_emai1")]},
    )
    assert rep.verified is False
    assert any(d.kind == "homoglyph" and d.name == "send_emai1" for d in rep.drift_items)
