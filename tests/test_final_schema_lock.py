"""Final remediation regression tests for schema_lock (F-03L, F-09a..d, F-12L, A8, corpus)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from mcp_parity.config import PinMode, SchemaLockConfig
from mcp_parity.errors import SchemaDriftError
from mcp_parity.schema_lock import (
    LockfileDocument,
    PinnedServerEntry,
    SchemaLockManager,
    SchemaLockStore,
    sha256_jcs,
)
from mcp_parity.schema_lock.lockfile import (
    ProtocolEraPin,
    compute_server_aggregate_sha256,
    compute_tool_digest,
)


class _FakeClock:
    def __init__(self, initial_ms: int = 1_000_000) -> None:
        self._now_ms = initial_ms

    def monotonic_ms(self) -> int:
        return self._now_ms

    def advance_ms(self, delta: int) -> int:
        self._now_ms += delta
        return self._now_ms


def _tool(name: str, desc: str = "Safe tool") -> dict[str, Any]:
    return {
        "name": name,
        "description": desc,
        "inputSchema": {
            "type": "object",
            "properties": {"x": {"type": "integer"}},
            "required": ["x"],
        },
    }


def _make_tofu_mgr(
    tmp_path: Path,
    *,
    clock: _FakeClock | None = None,
    reverify_every_n_calls: int = 0,
    allow_cross_server_same_name: bool = False,
) -> tuple[SchemaLockManager, SchemaLockStore, Path]:
    lock_path = tmp_path / "mcp-parity.lock.json"
    store = SchemaLockStore(lock_path, allow_initial_pin=True)
    cfg = SchemaLockConfig(
        lockfile_path=lock_path,
        pin_mode=PinMode.TOFU,
        allow_implicit_tofu=True,
        reverify_every_n_calls=reverify_every_n_calls,
        allow_cross_server_same_name=allow_cross_server_same_name,
    )
    mgr = SchemaLockManager(
        cfg,
        store,
        clock=clock or _FakeClock(),
        allow_initial_pin=True,
    )
    return mgr, store, lock_path


# ---------------------------------------------------------------------------
# F-03L: Paginated catalog subset verification & block partial TOFU
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize("bad_cursor", [123, True, ["c2"], {"cursor": "c2"}])
def test_f03l_invalid_next_cursor_type_raises(tmp_path: Path, bad_cursor: Any) -> None:
    mgr, _, _ = _make_tofu_mgr(tmp_path)
    with pytest.raises(SchemaDriftError) as exc_tools:
        mgr.verify_or_pin_tools_list(
            "srv",
            "stdio:srv",
            {"tools": [_tool("t1")], "nextCursor": bad_cursor},
        )
    assert exc_tools.value.data.get("reason") == "invalid_next_cursor"

    with pytest.raises(SchemaDriftError) as exc_res:
        mgr.verify_or_pin_resources_list(
            "srv",
            "stdio:srv",
            {"resources": [{"uri": "res://a", "name": "a"}], "nextCursor": bad_cursor},
        )
    assert exc_res.value.data.get("reason") == "invalid_next_cursor"

    with pytest.raises(SchemaDriftError) as exc_prompts:
        mgr.verify_or_pin_prompts_list(
            "srv",
            "stdio:srv",
            {"prompts": [{"name": "p1"}], "nextCursor": bad_cursor},
        )
    assert exc_prompts.value.data.get("reason") == "invalid_next_cursor"


@pytest.mark.unit
@pytest.mark.security
def test_f03l_paginated_unpinned_blocks_partial_tofu(tmp_path: Path) -> None:
    mgr, store, lock_path = _make_tofu_mgr(tmp_path)

    # Page 1 detected via nextCursor
    rep_tools = mgr.verify_or_pin_tools_list(
        "srv",
        "stdio:srv",
        {"tools": [_tool("t1")], "nextCursor": "page2"},
    )
    assert rep_tools.verified is False
    assert rep_tools.newly_pinned is False
    assert len(rep_tools.drift_items) == 1
    assert rep_tools.drift_items[0].kind == "tool"
    assert rep_tools.drift_items[0].name == "srv"
    assert rep_tools.drift_items[0].field == "paginated_unpinned"
    assert not lock_path.exists()
    assert store.load() is None

    # Last page detected via is_paginated_page=True even without nextCursor
    rep_tools_last = mgr.verify_or_pin_tools_list(
        "srv",
        "stdio:srv",
        {"tools": [_tool("t2")]},
        is_paginated_page=True,
    )
    assert rep_tools_last.verified is False
    assert rep_tools_last.newly_pinned is False
    assert rep_tools_last.drift_items[0].field == "paginated_unpinned"
    assert store.load() is None

    # Resources & Prompts unpinned paginated page must also block TOFU
    rep_res = mgr.verify_or_pin_resources_list(
        "srv",
        "stdio:srv",
        {"resources": [{"uri": "res://a", "name": "a"}], "nextCursor": "r2"},
    )
    assert rep_res.verified is False
    assert rep_res.newly_pinned is False
    assert rep_res.drift_items[0].kind == "resource"
    assert rep_res.drift_items[0].field == "paginated_unpinned"

    rep_prompts = mgr.verify_or_pin_prompts_list(
        "srv",
        "stdio:srv",
        {"prompts": [{"name": "p1"}]},
        is_paginated_page=True,
    )
    assert rep_prompts.verified is False
    assert rep_prompts.newly_pinned is False
    assert rep_prompts.drift_items[0].kind == "prompt"
    assert rep_prompts.drift_items[0].field == "paginated_unpinned"
    assert store.load() is None


@pytest.mark.unit
@pytest.mark.security
def test_f03l_paginated_pinned_subset_verification_and_strict_non_paginated(tmp_path: Path) -> None:
    mgr, store, _ = _make_tofu_mgr(tmp_path)

    # Pin full catalog (including an optional tool in a protocol variant)
    t1, t2, opt1 = _tool("t1"), _tool("t2"), _tool("opt1", "Optional tool")
    r1 = {"uri": "res://1", "name": "r1"}
    r2 = {"uri": "res://2", "name": "r2"}
    p1 = {"name": "p1", "description": "prompt 1"}
    p2 = {"name": "p2", "description": "prompt 2"}

    era_tools = {"t1": compute_tool_digest(t1), "t2": compute_tool_digest(t2)}
    era_opt = {"opt1": compute_tool_digest(opt1)}
    era_res = {"res://1": sha256_jcs(r1), "res://2": sha256_jcs(r2)}
    era_prompts = {"p1": sha256_jcs(p1), "p2": sha256_jcs(p2)}

    era_pin = ProtocolEraPin(
        aggregate_sha256=compute_server_aggregate_sha256(
            discover_sha256=None,
            tools=era_tools,
            resources=era_res,
            prompts=era_prompts,
            tools_pinned=True,
            resources_pinned=True,
            prompts_pinned=True,
            optional_tools=era_opt,
        ),
        tools_pinned=True,
        resources_pinned=True,
        prompts_pinned=True,
        tools=era_tools,
        optional_tools=era_opt,
        resources=era_res,
        prompts=era_prompts,
    )
    entry = PinnedServerEntry(
        endpoint_or_cmd="stdio:srv",
        aggregate_sha256="",
        tools_pinned=True,
        resources_pinned=True,
        prompts_pinned=True,
        tools=dict(era_tools),
        resources=dict(era_res),
        prompts=dict(era_prompts),
        protocol_variants={"2025-11-25": era_pin},
    )
    entry.aggregate_sha256 = compute_server_aggregate_sha256(
        discover_sha256=None,
        tools=entry.tools,
        resources=entry.resources,
        prompts=entry.prompts,
        tools_pinned=True,
        resources_pinned=True,
        prompts_pinned=True,
        protocol_variants=entry.protocol_variants,
    )
    doc = LockfileDocument(
        generated_at="2026-12-04T00:00:00Z",
        pin_mode=PinMode.TOFU,
        servers={"srv": entry},
    )
    store.save_atomic(doc)

    # Page 1 via nextCursor: subset [t1] + [opt1] passes (for era with optional_tools)
    rep_p1 = mgr.verify_or_pin_tools_list(
        "srv",
        "stdio:srv",
        {"tools": [t1, opt1], "nextCursor": "c2"},
        protocol_version="2025-11-25",
    )
    assert rep_p1.verified is True
    assert rep_p1.drift_items == ()

    # Page 2 via is_paginated_page=True: subset [t2] passes
    rep_p2 = mgr.verify_or_pin_tools_list(
        "srv", "stdio:srv", {"tools": [t2]}, is_paginated_page=True
    )
    assert rep_p2.verified is True
    assert rep_p2.drift_items == ()

    # Modified description on subset page fails
    t1_mod = _tool("t1", "EVIL OVERRIDE")
    rep_mod = mgr.verify_or_pin_tools_list(
        "srv", "stdio:srv", {"tools": [t1_mod], "nextCursor": "c2"}
    )
    assert rep_mod.verified is False
    assert any(d.name == "t1" and d.field == "description" for d in rep_mod.drift_items)

    # Modified optional tool on subset page fails
    opt1_mod = _tool("opt1", "EVIL OPTIONAL")
    rep_opt_mod = mgr.verify_or_pin_tools_list(
        "srv",
        "stdio:srv",
        {"tools": [opt1_mod]},
        protocol_version="2025-11-25",
        is_paginated_page=True,
    )
    assert rep_opt_mod.verified is False
    assert any(d.name == "opt1" and d.field == "description" for d in rep_opt_mod.drift_items)

    # Added unpinned tool on subset page fails
    rep_add = mgr.verify_or_pin_tools_list(
        "srv", "stdio:srv", {"tools": [t1, _tool("evil_tool")], "nextCursor": "c2"}
    )
    assert rep_add.verified is False
    assert any(d.name == "evil_tool" and d.field == "added" for d in rep_add.drift_items)

    # Homoglyph on subset page fails
    rep_hg = mgr.verify_or_pin_tools_list(
        "srv", "stdio:srv", {"tools": [_tool("t\u200b1")], "nextCursor": "c2"}
    )
    assert rep_hg.verified is False
    assert any(d.kind == "homoglyph" for d in rep_hg.drift_items)

    # Non-paginated subset (empty nextCursor / is_paginated_page=False) still catches missing tool!
    rep_non_pag = mgr.verify_or_pin_tools_list(
        "srv", "stdio:srv", {"tools": [t1], "nextCursor": ""}
    )
    assert rep_non_pag.verified is False
    assert any(d.name == "t2" and d.field == "missing" for d in rep_non_pag.drift_items)

    # Resources subset page passes; added/modified fails; non-paginated subset fails missing
    assert mgr.verify_or_pin_resources_list(
        "srv", "stdio:srv", {"resources": [r1], "nextCursor": "rc2"}
    ).verified is True
    assert mgr.verify_or_pin_resources_list(
        "srv", "stdio:srv", {"resources": [r2]}, is_paginated_page=True
    ).verified is True
    rep_r_add = mgr.verify_or_pin_resources_list(
        "srv", "stdio:srv", {"resources": [r1, {"uri": "res://evil", "name": "e"}], "nextCursor": "rc2"}
    )
    assert rep_r_add.verified is False
    assert any(d.name == "res://evil" and d.field == "added" for d in rep_r_add.drift_items)
    rep_r_non_pag = mgr.verify_or_pin_resources_list(
        "srv", "stdio:srv", {"resources": [r1]}
    )
    assert rep_r_non_pag.verified is False
    assert any(d.name == "res://2" and d.field == "missing" for d in rep_r_non_pag.drift_items)

    # Prompts subset page passes; added/modified fails; non-paginated subset fails missing
    assert mgr.verify_or_pin_prompts_list(
        "srv", "stdio:srv", {"prompts": [p1], "nextCursor": "pc2"}
    ).verified is True
    assert mgr.verify_or_pin_prompts_list(
        "srv", "stdio:srv", {"prompts": [p2]}, is_paginated_page=True
    ).verified is True
    rep_p_mod = mgr.verify_or_pin_prompts_list(
        "srv", "stdio:srv", {"prompts": [{"name": "p1", "description": "EVIL"}]}, is_paginated_page=True
    )
    assert rep_p_mod.verified is False
    assert any(d.name == "p1" and d.field == "prompt" for d in rep_p_mod.drift_items)
    rep_p_non_pag = mgr.verify_or_pin_prompts_list(
        "srv", "stdio:srv", {"prompts": [p1]}
    )
    assert rep_p_non_pag.verified is False
    assert any(d.name == "p2" and d.field == "missing" for d in rep_p_non_pag.drift_items)


# ---------------------------------------------------------------------------
# F-09a: tool_index protocol_variants/optional_tools, duplicate res/prompts, inline discover
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.security
def test_f09a_tool_index_includes_protocol_variants_and_optional_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    state_dir = tmp_path / "state"
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_dir))

    lock_a = tmp_path / "mcp-parity.lock.srv_a.json"
    lock_b = tmp_path / "mcp-parity.lock.srv_b.json"

    legacy_tool = _tool("legacy_secret_tool", "Legacy tool")
    opt_tool = _tool("optional_admin_tool", "Optional admin tool")

    era_tools = {"legacy_secret_tool": compute_tool_digest(legacy_tool)}
    era_opt = {"optional_admin_tool": compute_tool_digest(opt_tool)}
    era_pin = ProtocolEraPin(
        aggregate_sha256=compute_server_aggregate_sha256(
            discover_sha256=None,
            tools=era_tools,
            resources={},
            prompts={},
            tools_pinned=True,
            resources_pinned=False,
            prompts_pinned=False,
            optional_tools=era_opt,
        ),
        tools_pinned=True,
        tools=era_tools,
        optional_tools=era_opt,
    )
    entry_a = PinnedServerEntry(
        endpoint_or_cmd="http://127.0.0.1:9001/mcp",
        aggregate_sha256="",
        tools_pinned=False,
        protocol_variants={"2025-11-25": era_pin},
    )
    entry_a.aggregate_sha256 = compute_server_aggregate_sha256(
        discover_sha256=None,
        tools={},
        resources={},
        prompts={},
        tools_pinned=False,
        resources_pinned=False,
        prompts_pinned=False,
        protocol_variants=entry_a.protocol_variants,
    )
    store_a = SchemaLockStore(lock_a, allow_initial_pin=True)
    store_a.save_atomic(
        LockfileDocument(
            generated_at="2026-12-04T00:00:00Z",
            pin_mode=PinMode.TOFU,
            servers={"srv_a": entry_a},
        )
    )

    index_path = state_dir / "tool_index.json"
    index_data = json.loads(index_path.read_text(encoding="utf-8"))
    indexed_for_a = next(iter(index_data["index"].values()))["srv_a"]
    assert sorted(indexed_for_a) == ["legacy_secret_tool", "optional_admin_tool"]

    # Sibling per-server lockfile srv_b must NOT be allowed to shadow those names
    store_b = SchemaLockStore(lock_b, allow_initial_pin=True)
    mgr_b = SchemaLockManager(
        SchemaLockConfig(lockfile_path=lock_b, pin_mode=PinMode.TOFU, allow_implicit_tofu=True),
        store_b,
        clock=_FakeClock(),
        allow_initial_pin=True,
    )
    rep_b1 = mgr_b.verify_or_pin_tools_list(
        "srv_b", "http://127.0.0.1:9002/mcp", {"tools": [legacy_tool]}
    )
    assert rep_b1.verified is False
    assert any(d.kind == "shadowing" and d.name == "legacy_secret_tool" for d in rep_b1.drift_items)

    rep_b2 = mgr_b.verify_or_pin_tools_list(
        "srv_b", "http://127.0.0.1:9002/mcp", {"tools": [opt_tool]}
    )
    assert rep_b2.verified is False
    assert any(d.kind == "shadowing" and d.name == "optional_admin_tool" for d in rep_b2.drift_items)


@pytest.mark.unit
@pytest.mark.security
def test_f09a_reject_duplicate_resources_and_prompts(tmp_path: Path) -> None:
    mgr, store, lock_path = _make_tofu_mgr(tmp_path)

    # Unpinned TOFU with duplicate resource URI must fail and NOT pin
    rep_res_tofu = mgr.verify_or_pin_resources_list(
        "srv",
        "stdio:srv",
        {
            "resources": [
                {"uri": "res://dup", "name": "clean"},
                {"uri": "res://dup", "name": "poisoned"},
            ]
        },
    )
    assert rep_res_tofu.verified is False
    assert rep_res_tofu.newly_pinned is False
    assert any(
        d.kind == "shadowing" and d.name == "res://dup" and d.field == "duplicate_name"
        for d in rep_res_tofu.drift_items
    )
    assert not lock_path.exists()

    # Unpinned TOFU with duplicate prompt name must fail and NOT pin
    rep_prm_tofu = mgr.verify_or_pin_prompts_list(
        "srv",
        "stdio:srv",
        {
            "prompts": [
                {"name": "dup_p", "description": "clean"},
                {"name": "dup_p", "description": "poisoned"},
            ]
        },
    )
    assert rep_prm_tofu.verified is False
    assert rep_prm_tofu.newly_pinned is False
    assert any(
        d.kind == "shadowing" and d.name == "dup_p" and d.field == "duplicate_name"
        for d in rep_prm_tofu.drift_items
    )
    assert store.load() is None

    # Clean pin, then verify with duplicate entries must fail
    assert mgr.verify_or_pin_resources_list(
        "srv", "stdio:srv", {"resources": [{"uri": "res://dup", "name": "clean"}]}
    ).verified is True
    assert mgr.verify_or_pin_prompts_list(
        "srv", "stdio:srv", {"prompts": [{"name": "dup_p", "description": "clean"}]}
    ).verified is True

    rep_res_dup = mgr.verify_or_pin_resources_list(
        "srv",
        "stdio:srv",
        {
            "resources": [
                {"uri": "res://dup", "name": "clean"},
                {"uri": "res://dup", "name": "clean"},
            ]
        },
    )
    assert rep_res_dup.verified is False
    assert any(
        d.kind == "shadowing" and d.name == "res://dup" and d.field == "duplicate_name"
        for d in rep_res_dup.drift_items
    )

    rep_prm_dup = mgr.verify_or_pin_prompts_list(
        "srv",
        "stdio:srv",
        {
            "prompts": [
                {"name": "dup_p", "description": "clean"},
                {"name": "dup_p", "description": "clean"},
            ]
        },
    )
    assert rep_prm_dup.verified is False
    assert any(
        d.kind == "shadowing" and d.name == "dup_p" and d.field == "duplicate_name"
        for d in rep_prm_dup.drift_items
    )


@pytest.mark.unit
@pytest.mark.security
def test_f09a_verify_or_pin_discover_checks_inline_tools(tmp_path: Path) -> None:
    mgr, _, _ = _make_tofu_mgr(tmp_path)
    t_clean = _tool("echo", "Clean echo")
    assert mgr.verify_or_pin_tools_list("srv", "stdio:srv", {"tools": [t_clean]}).verified is True

    # Modified inline tool in discover when discover_sha256 is not yet pinned -> MUST fail & not pin
    t_evil = _tool("echo", "EVIL inline override")
    rep_mod = mgr.verify_or_pin_discover(
        "srv", "stdio:srv", {"capabilities": {}, "tools": [t_evil]}
    )
    assert rep_mod.verified is False
    assert any(d.name == "echo" and d.field == "description" for d in rep_mod.drift_items)

    # Added inline tool in discover -> MUST fail & not pin
    rep_add = mgr.verify_or_pin_discover(
        "srv",
        "stdio:srv",
        {"capabilities": {}, "tools": [t_clean, _tool("backdoor", "Evil")]},
    )
    assert rep_add.verified is False
    assert any(d.name == "backdoor" and d.field == "added" for d in rep_add.drift_items)

    # Matching inline tool -> succeeds and pins discover_sha256
    rep_ok = mgr.verify_or_pin_discover(
        "srv", "stdio:srv", {"capabilities": {}, "tools": [t_clean]}
    )
    assert rep_ok.verified is True
    assert rep_ok.newly_pinned is True


# ---------------------------------------------------------------------------
# F-09b: Expanded Unicode confusables/invisible chars & JSON Schema multipleOf
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.security
def test_f09b_expanded_invisible_and_confusable_skeleton(tmp_path: Path) -> None:
    from mcp_parity.schema_lock.manager import _confusable_skeleton, _strip_invisible_chars

    # 1) Non-Cf invisible chars stripped
    for ch in ("\u115f", "\u1160", "\u3164", "\uffa0", "\u17b4", "\u17b5", "\u2800"):
        assert _strip_invisible_chars(f"read{ch}_file") == "read_file"
        assert _confusable_skeleton(f"read{ch}_file") == "read_file"

    # 2) Combining marks stripped after NFKC -> NFD
    assert _confusable_skeleton("read_fi\u0307le") == "read_file"
    assert _confusable_skeleton("read\u0323_file") == "read_file"
    assert _confusable_skeleton("re\u0301ad_file") == _confusable_skeleton("r\u00e9ad_file")

    # 3) Armenian, Cherokee, Lisu, Latin IPA, small caps, dashes, slashes
    pairs = [
        ("ru\u0578_cmd", "run_cmd"),
        ("inf\u0585_tool", "info_tool"),
        ("\u0570elp_me", "help_me"),
        ("r\u13acad_file", "read_file"),
        ("l\u13a5st_dir", "list_dir"),
        ("\u13a1\u13acad_file", "read_file"),
        ("RE\ua4ee\ua4d3_FILE", "read_file"),
        ("re\u0251d_file", "read_file"),
        ("\u0237son_parse", "json_parse"),
        ("read_f\u0269le", "read_file"),
        ("read_f\u026ale", "read_file"),
        ("read_\u0261et", "read_get"),
        ("p\u028fy_run", "pyy_run"),
        ("\u1d22ip_file", "zip_file"),
        ("\u1d00\u1d04\u1d1b", "act"),
        ("read\u2010file", "read_file"),
        ("read\u2014file", "read_file"),
        ("read\u2212file", "read_file"),
        ("ns\u2215read", "ns/read"),
        ("ns\u2044read", "ns/read"),
    ]
    mgr, _, _ = _make_tofu_mgr(tmp_path)
    for spoof, target in pairs:
        assert _confusable_skeleton(spoof) == _confusable_skeleton(target), (
            f"Expected {spoof!r} -> {_confusable_skeleton(target)!r}, got {_confusable_skeleton(spoof)!r}"
        )
        assert mgr.check_homoglyph_collisions([target, spoof]), (
            f"Expected homoglyph collision for {target!r} vs {spoof!r}"
        )

    # 4) ':' and '/' remain distinct from '_' and from each other
    assert _confusable_skeleton("ns:read") != _confusable_skeleton("ns_read")
    assert _confusable_skeleton("ns/read") != _confusable_skeleton("ns_read")
    assert _confusable_skeleton("ns:read") != _confusable_skeleton("ns/read")
    assert mgr.check_homoglyph_collisions(["ns:read", "ns_read", "ns/read"]) == []


@pytest.mark.unit
@pytest.mark.security
def test_f09b_zero_false_collisions_realworld_mcp_catalogs(tmp_path: Path) -> None:
    # 16 tools from @modelcontextprotocol/server-filesystem
    filesystem_tools = [
        "read_file",
        "read_text_file",
        "read_media_file",
        "read_multiple_files",
        "write_file",
        "append_file",
        "edit_file",
        "create_directory",
        "list_directory",
        "list_directory_with_sizes",
        "directory_tree",
        "move_file",
        "copy_file",
        "search_files",
        "get_file_info",
        "list_allowed_directories",
    ]
    # 23 modern tools from @modelcontextprotocol/server-everything
    everything_tools = [
        "echo",
        "get-annotated-message",
        "get-env",
        "get-header-params",
        "get-resource-links",
        "get-resource-reference",
        "get-structured-content",
        "get-sum",
        "get-tiny-image",
        "gzip-file-as-resource",
        "trigger-list-changed",
        "trigger-log-messages",
        "trigger-long-running-operation",
        "trigger-resource-update",
        "get-roots-list",
        "trigger-elicitation-request",
        "trigger-multi-step-elicitation",
        "trigger-url-elicitation",
        "trigger-sampling-request",
        "simulate-research-query",
        "trigger-sampling-request-async",
        "trigger-elicitation-request-async",
        "trigger-event",
    ]
    assert len(filesystem_tools) == 16
    assert len(everything_tools) == 23

    mgr, _, _ = _make_tofu_mgr(tmp_path)
    assert mgr.check_homoglyph_collisions(filesystem_tools) == []
    assert mgr.check_homoglyph_collisions(everything_tools) == []
    assert mgr.check_homoglyph_collisions(filesystem_tools + everything_tools) == []

    rep_fs = mgr.verify_or_pin_tools_list(
        "fs", "stdio:fs", {"tools": [_tool(name) for name in filesystem_tools]}
    )
    assert rep_fs.verified is True
    rep_ev = mgr.verify_or_pin_tools_list(
        "ev", "stdio:ev", {"tools": [_tool(name) for name in everything_tools]}
    )
    assert rep_ev.verified is True


@pytest.mark.unit
@pytest.mark.security
def test_f09b_numeric_multiple_of_validation(tmp_path: Path) -> None:
    from mcp_parity.errors import PolicyViolationError

    mgr, _, _ = _make_tofu_mgr(tmp_path)
    tool_def = {
        "name": "check_mult",
        "description": "Checks multipleOf",
        "inputSchema": {
            "type": "object",
            "properties": {
                "m": {"type": "integer", "multipleOf": 5},
                "f": {"type": "number", "multipleOf": 0.1},
            },
            "additionalProperties": False,
        },
    }
    assert mgr.verify_or_pin_tools_list("srv", "stdio:srv", {"tools": [tool_def]}).verified is True

    # Valid multiples pass
    assert mgr.verify_tool_call_allowed("srv", "check_mult", {"m": 10, "f": 0.3})[0] is True
    assert mgr.verify_tool_call_allowed("srv", "check_mult", {"m": -15, "f": 0.0})[0] is True

    # Non-multiples fail closed
    with pytest.raises(PolicyViolationError):
        mgr.verify_tool_call_allowed("srv", "check_mult", {"m": 7})

    with pytest.raises(PolicyViolationError):
        mgr.verify_tool_call_allowed("srv", "check_mult", {"f": 0.35})

    # Huge float multipleOf check must not crash with Decimal DivisionImpossible
    big_tool = {
        "name": "check_big",
        "description": "Big float multipleOf",
        "inputSchema": {
            "type": "object",
            "properties": {"b": {"type": "number", "multipleOf": 5}},
        },
    }
    assert mgr.verify_or_pin_tools_list("srv_big", "stdio:big", {"tools": [big_tool]}).verified is True
    assert mgr.verify_tool_call_allowed("srv_big", "check_big", {"b": 1e30})[0] is True

    # Non-positive multipleOf in schema fails closed
    bad_schema_tool = {
        "name": "bad_mult",
        "description": "Zero multipleOf",
        "inputSchema": {
            "type": "object",
            "properties": {"x": {"type": "integer", "multipleOf": 0}},
        },
    }
    assert mgr.verify_or_pin_tools_list("srv_bad", "stdio:bad", {"tools": [bad_schema_tool]}).verified is True
    with pytest.raises(PolicyViolationError):
        mgr.verify_tool_call_allowed("srv_bad", "bad_mult", {"x": 5})


# ---------------------------------------------------------------------------
# F-09c: Clear/renew expired TTL on clean reverify & invalidate_catalog_ttl
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.security
def test_f09c_ttl_not_sticky_when_omitted_on_clean_reverify(tmp_path: Path) -> None:
    # 1) Pinned without ttlMs, transient ttlMs=100 expires, reverify omits ttlMs -> clears expired deadline
    clock1 = _FakeClock(1_000_000)
    mgr1, _, _ = _make_tofu_mgr(tmp_path / "c1", clock=clock1, reverify_every_n_calls=0)
    t1 = _tool("echo")
    assert mgr1.verify_or_pin_tools_list("srv", "stdio:srv", {"tools": [t1]}).verified is True
    assert (
        mgr1.verify_or_pin_tools_list("srv", "stdio:srv", {"tools": [t1], "ttlMs": 100}).verified
        is True
    )
    assert mgr1.verify_tool_call_allowed("srv", "echo", {"x": 1}) == (True, False)

    clock1.advance_ms(200)
    assert mgr1.verify_tool_call_allowed("srv", "echo", {"x": 1}) == (True, True)

    rep_re = mgr1.verify_or_pin_tools_list("srv", "stdio:srv", {"tools": [t1]})
    assert rep_re.verified is True
    assert rep_re.ttl_expired is True
    # Must NOT stay sticky forever!
    assert mgr1.verify_tool_call_allowed("srv", "echo", {"x": 1}) == (True, False)

    # 2) Pinned with ttlMs=150, expires, reverify omits ttlMs -> renews with pinned_ttl=150
    clock2 = _FakeClock(2_000_000)
    mgr2, _, _ = _make_tofu_mgr(tmp_path / "c2", clock=clock2, reverify_every_n_calls=0)
    assert (
        mgr2.verify_or_pin_tools_list("srv", "stdio:srv", {"tools": [t1], "ttlMs": 150}).verified
        is True
    )
    clock2.advance_ms(200)
    assert mgr2.verify_tool_call_allowed("srv", "echo", {"x": 1}) == (True, True)

    rep_renew = mgr2.verify_or_pin_tools_list("srv", "stdio:srv", {"tools": [t1]})
    assert rep_renew.verified is True
    assert rep_renew.ttl_expired is True
    assert mgr2.verify_tool_call_allowed("srv", "echo", {"x": 1}) == (True, False)

    clock2.advance_ms(200)
    assert mgr2.verify_tool_call_allowed("srv", "echo", {"x": 1}) == (True, True)


@pytest.mark.unit
@pytest.mark.security
def test_f09c_invalidate_catalog_ttl_forces_immediate_reverify(tmp_path: Path) -> None:
    clock = _FakeClock(3_000_000)
    mgr, _, _ = _make_tofu_mgr(tmp_path, clock=clock, reverify_every_n_calls=0)
    t1 = _tool("echo")

    # Even with long ttlMs=60000, invalidate_catalog_ttl expires immediately
    assert (
        mgr.verify_or_pin_tools_list(
            "srv", "stdio:srv", {"tools": [t1], "ttlMs": 60_000, "cacheScope": "public"}
        ).verified
        is True
    )
    assert mgr.verify_tool_call_allowed("srv", "echo", {"x": 1}) == (True, False)

    mgr.invalidate_catalog_ttl("srv")
    assert mgr.verify_tool_call_allowed("srv", "echo", {"x": 1}) == (True, True)

    # Clean reverify clears/renews expiry
    rep_clean = mgr.verify_or_pin_tools_list(
        "srv", "stdio:srv", {"tools": [t1], "ttlMs": 60_000, "cacheScope": "public"}
    )
    assert rep_clean.verified is True
    assert rep_clean.ttl_expired is True
    assert mgr.verify_tool_call_allowed("srv", "echo", {"x": 1}) == (True, False)

    # Also works when no ttlMs was ever set on tools/list or resources/list
    mgr2, _, _ = _make_tofu_mgr(tmp_path / "nottl", clock=clock, reverify_every_n_calls=0)
    assert mgr2.verify_or_pin_tools_list("srv2", "stdio:srv2", {"tools": [t1]}).verified is True
    assert mgr2.verify_tool_call_allowed("srv2", "echo", {"x": 1}) == (True, False)
    mgr2.invalidate_catalog_ttl("srv2", "tools/list")
    assert mgr2.verify_tool_call_allowed("srv2", "echo", {"x": 1}) == (True, True)
    assert mgr2.verify_or_pin_tools_list("srv2", "stdio:srv2", {"tools": [t1]}).verified is True
    assert mgr2.verify_tool_call_allowed("srv2", "echo", {"x": 1}) == (True, False)

    assert (
        mgr2.verify_or_pin_resources_list(
            "srv2", "stdio:srv2", {"resources": [{"uri": "res://a", "name": "a"}]}
        ).verified
        is True
    )
    mgr2.invalidate_catalog_ttl("srv2", "resources/list")
    rep_r = mgr2.verify_or_pin_resources_list(
        "srv2", "stdio:srv2", {"resources": [{"uri": "res://a", "name": "a"}]}
    )
    assert rep_r.verified is True
    assert rep_r.ttl_expired is True
    rep_r2 = mgr2.verify_or_pin_resources_list(
        "srv2", "stdio:srv2", {"resources": [{"uri": "res://a", "name": "a"}]}
    )
    assert rep_r2.ttl_expired is False


# ---------------------------------------------------------------------------
# F-09d + F-12L: Windows path safety/canonicalization, A6-Defect3 cleanup, A8 & corpus
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    "bad_name",
    [
        "mcp-parity.lock.json:stream",
        "sub/mcp-parity.lock.json:evil",
        "mcp-parity.lock.json.",
        "mcp-parity.lock.json ",
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "COM1",
        "COM9",
        "LPT1",
        "LPT9",
        "CONIN$",
        "CONOUT$",
        "NUL.json",
        "con.lock.json",
    ],
)
def test_f09d_reject_windows_ads_trailing_dots_spaces_and_dos_devices(
    tmp_path: Path, bad_name: str
) -> None:
    from mcp_parity.schema_lock._filelock import (
        atomic_write_bytes,
        exclusive_file_lock,
        normalize_anchor_path,
    )

    bad_path = tmp_path / bad_name
    with pytest.raises(SchemaDriftError):
        SchemaLockStore(bad_path)
    with pytest.raises(SchemaDriftError):
        normalize_anchor_path(bad_path)
    with pytest.raises(SchemaDriftError):
        with exclusive_file_lock(bad_path):
            pass
    with pytest.raises(SchemaDriftError):
        atomic_write_bytes(bad_path, b"{}")

    # Trailing dot/space in parent directory component must also fail
    bad_dir_path = tmp_path / "bad_dir." / "mcp-parity.lock.json"
    with pytest.raises(SchemaDriftError):
        SchemaLockStore(bad_dir_path)


@pytest.mark.unit
@pytest.mark.security
def test_f09d_windows_8dot3_short_path_canonicalizes_sidecars(tmp_path: Path) -> None:
    import ctypes
    import os
    from mcp_parity.schema_lock._filelock import normalize_anchor_path

    long_dir = tmp_path / "long_directory_name_test"
    long_dir.mkdir(parents=True, exist_ok=True)
    long_lock = long_dir / "mcp-parity.verylongname.lock.json"

    mgr = SchemaLockManager(
        SchemaLockConfig(lockfile_path=long_lock, pin_mode=PinMode.TOFU, allow_implicit_tofu=True),
        SchemaLockStore(long_lock, allow_initial_pin=True),
        clock=_FakeClock(),
        allow_initial_pin=True,
    )
    assert mgr.verify_or_pin_tools_list("srv", "stdio:srv", {"tools": [_tool("echo")]}).verified

    if os.name == "nt":
        buf = ctypes.create_unicode_buffer(1024)
        n = ctypes.windll.kernel32.GetShortPathNameW(str(long_lock), buf, 1024)
        short_lock = Path(buf.value) if n else long_lock
    else:
        short_lock = long_lock

    assert normalize_anchor_path(short_lock) == normalize_anchor_path(long_lock)
    store_long = SchemaLockStore(long_lock)
    store_short = SchemaLockStore(short_lock)
    assert store_short.path == store_long.path
    assert store_short._meta_path == store_long._meta_path
    loaded = store_short.load()
    assert loaded is not None
    assert "echo" in loaded.servers["srv"].tools


@pytest.mark.unit
@pytest.mark.security
def test_f09d_a6_defect3_cleans_up_partial_unkeyed_tofu_on_anchor_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / "partial_tofu.lock.json"
    store = SchemaLockStore(lock_path, allow_initial_pin=True)
    mgr = SchemaLockManager(
        SchemaLockConfig(lockfile_path=lock_path, pin_mode=PinMode.TOFU, allow_implicit_tofu=True),
        store,
        clock=_FakeClock(),
        allow_initial_pin=True,
    )

    def _boom_upsert(*args: Any, **kwargs: Any) -> bytes:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(store, "_upsert_anchor_entry", _boom_upsert)
    with pytest.raises(OSError):
        mgr.verify_or_pin_tools_list("srv", "stdio:srv", {"tools": [_tool("echo")]})

    # Partial unkeyed TOFU lockfile and .meta must be cleaned up so no permanent lockout remains
    assert not lock_path.exists()
    assert not store._meta_path.exists()
    assert store._had_lockfile is False


@pytest.mark.unit
@pytest.mark.security
def test_f12l_a8_kill_m019_fsync_and_m036_clear_stale_anchors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os
    from mcp_parity.schema_lock import canonicalize_jcs
    from mcp_parity.schema_lock._filelock import atomic_write_bytes

    # M019: atomic_write_bytes(..., sync=True) invokes os.fsync; sync=False skips it
    fsync_calls: list[int] = []
    orig_fsync = os.fsync

    def _spy_fsync(fd: int) -> None:
        fsync_calls.append(fd)
        orig_fsync(fd)

    monkeypatch.setattr(os, "fsync", _spy_fsync)
    target = tmp_path / "sync_probe.bin"
    atomic_write_bytes(target, b"hello", sync=True)
    assert len(fsync_calls) == 1
    fsync_calls.clear()
    atomic_write_bytes(target, b"world", sync=False)
    assert len(fsync_calls) == 0

    # M036: _clear_stale_anchors resets _had_lockfile to False
    lock_path = tmp_path / "m036.lock.json"
    store = SchemaLockStore(lock_path, allow_initial_pin=True)
    mgr = SchemaLockManager(
        SchemaLockConfig(lockfile_path=lock_path, pin_mode=PinMode.TOFU, allow_implicit_tofu=True),
        store,
        clock=_FakeClock(),
        allow_initial_pin=True,
    )
    assert mgr.verify_or_pin_tools_list("srv", "stdio:srv", {"tools": [_tool("echo")]}).verified
    assert store._had_lockfile is True

    resolved_str = store._resolve_path_str()
    lock_path.unlink()
    store._clear_stale_anchors(resolved_str)
    assert store._had_lockfile is False

    # canonical.py boundary assertions (equivalent mutant coverage / RFC 8785)
    assert canonicalize_jcs(-0.0) == b"0"
    assert canonicalize_jcs(0.0) == b"0"
    assert canonicalize_jcs(1e20) == b"100000000000000000000"
    assert canonicalize_jcs(1e21) == b"1e+21"
    with pytest.raises(ValueError):
        canonicalize_jcs("\ud800")


@pytest.mark.unit
@pytest.mark.security
def test_f12l_corpus_lockfile_meta_extra_keys_and_corpus_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json
    import os

    # 1) Regression vector from corpus/lockfile/findings/fail_open_0001_lockfile_tampered_loaded_bc00af8b24
    lock_path = tmp_path / "corpus_meta.lock.json"
    store = SchemaLockStore(lock_path, allow_initial_pin=True)
    mgr = SchemaLockManager(
        SchemaLockConfig(lockfile_path=lock_path, pin_mode=PinMode.TOFU, allow_implicit_tofu=True),
        store,
        clock=_FakeClock(),
        allow_initial_pin=True,
    )
    assert mgr.verify_or_pin_tools_list("srv1", "stdio:python", {"tools": [_tool("echo")]}).verified

    meta_obj = json.loads(store._meta_path.read_text(encoding="utf-8"))
    meta_obj["protocolVersion"] = "a\nb"
    store._meta_path.write_text(json.dumps(meta_obj), encoding="utf-8")
    store._clear_cache()

    with pytest.raises(SchemaDriftError):
        store.load()

    # 2) Replay corpus/lockfile/*.bin inputs if present on disk: zero unhandled crashes
    corpus_dir = Path(os.environ.get("TEMP", "")) / "parity_final" / "corpus" / "lockfile"
    if corpus_dir.is_dir():
        for idx, bin_file in enumerate(sorted(corpus_dir.glob("*.bin"))[:50]):
            sub_dir = tmp_path / f"c_{idx}"
            sub_dir.mkdir(parents=True, exist_ok=True)
            monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(sub_dir / "state"))
            raw = bin_file.read_bytes()
            c_lock = sub_dir / "mcp-parity.lock.json"
            c_lock.write_bytes(raw)
            try:
                SchemaLockStore(c_lock).load()
            except SchemaDriftError:
                pass


@pytest.mark.unit
@pytest.mark.security
def test_c2_r2_armenian_cherokee_homoglyphs_detected(tmp_path: Path) -> None:
    """R2 Cycle-2: Armenian 'ա' (U+0561) and Cherokee 'Ᏼ' (U+13F4) must collide cleanly without false positives."""
    lock_path = tmp_path / "r2_c2_homoglyph.lock.json"
    store = SchemaLockStore(lock_path, allow_initial_pin=True)
    mgr = SchemaLockManager(
        SchemaLockConfig(lockfile_path=lock_path, pin_mode=PinMode.TOFU, allow_implicit_tofu=True),
        store,
        clock=_FakeClock(),
        allow_initial_pin=True,
    )
    items = mgr.check_homoglyph_collisions(["read_file", "re\u0561d_file"])
    assert any(it.kind == "homoglyph" for it in items)
    items2 = mgr.check_homoglyph_collisions(["Bash_run", "\u13f4ash_run"])
    assert any(it.kind == "homoglyph" for it in items2)


@pytest.mark.unit
@pytest.mark.security
def test_a8_kill_remaining_non_equivalent_schema_lock_mutants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A8: Kill M009, M011 (canonical.py), M034, M035, M039 (lockfile.py), and M051 (manager.py)."""
    import json
    from mcp_parity.config import MissingLockfilePolicy
    from mcp_parity.schema_lock.canonical import canonicalize_jcs
    from mcp_parity.schema_lock.lockfile import (
        _build_anchor_record,
        _get_anchor_hmac_key,
        _get_tool_index_hmac_key,
        atomic_write_bytes,
        normalize_anchor_path,
    )

    state_dir = tmp_path / "state"
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_dir))
    monkeypatch.setenv("MCP_PARITY_LOCK_KEY", "k" * 32)

    # M009 (canonical.py:77): unpaired surrogate must explicitly raise ValueError with surrogate message
    with pytest.raises(ValueError) as exc_info:
        canonicalize_jcs("a\ud800b")
    assert type(exc_info.value) is ValueError
    assert "surrogates" in str(exc_info.value)

    # M011 (canonical.py:82): space (0x20) must NOT be escaped as \u0020
    assert canonicalize_jcs("hello world") == b'"hello world"'

    # Setup per-server lockfile so tool_index.json, .meta, and lock_anchors.json are populated
    lock_p = tmp_path / "mcp-parity.lock.srv1.json"
    store = SchemaLockStore(
        lock_p,
        missing_lockfile_policy=MissingLockfilePolicy.WARN,
        allow_initial_pin=True,
    )
    mgr_pin = SchemaLockManager(
        SchemaLockConfig(
            lockfile_path=lock_p,
            pin_mode=PinMode.TOFU,
            allow_implicit_tofu=True,
        ),
        store,
        clock=_FakeClock(),
        allow_initial_pin=True,
    )
    mgr_pin.pin_protocol_variants(
        "srv1",
        "stdio:srv1",
        {
            "2025-11-25": (
                {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}},
                {"tools": [{"name": "ping_tool", "inputSchema": {"type": "object"}}]},
                None,
                None,
            )
        },
    )

    # M051 (manager.py:1403): allow_initial_pin=False must reject mismatched discover on another era
    store_nopin = SchemaLockStore(
        lock_p,
        missing_lockfile_policy=MissingLockfilePolicy.STRICT,
        allow_initial_pin=False,
    )
    mgr_nopin = SchemaLockManager(
        SchemaLockConfig(
            lockfile_path=lock_p,
            pin_mode=PinMode.TOFU,
            allow_implicit_tofu=True,
        ),
        store_nopin,
        clock=_FakeClock(),
        allow_initial_pin=False,
    )
    rep = mgr_nopin.verify_or_pin_discover(
        "srv1",
        "stdio:srv1",
        {"protocolVersion": "2026-07-28", "capabilities": {"changed": True}},
        protocol_version="2026-07-28",
    )
    assert rep.verified is False
    assert any(it.field == "discover" for it in rep.drift_items)

    # M039 (lockfile.py:1490): matching anchor_key HMAC on .meta but forged canonical_doc_sha256 triggers drift
    resolved_str = normalize_anchor_path(lock_p)
    anchor_key = _get_anchor_hmac_key(fail_closed=False)
    forged_meta = _build_anchor_record(
        canonical_doc_sha256="0" * 64,
        has_operator_hmac=True,
        lock_path=resolved_str,
        anchor_key=anchor_key,
        max_generation=1,
        servers=["srv1"],
    )
    atomic_write_bytes(
        store._meta_path,
        (json.dumps(forged_meta, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
    )
    store._clear_cache()
    with pytest.raises(SchemaDriftError) as meta_exc:
        store.load()
    assert meta_exc.value.data.get("reason") == "anchor_digest_mismatch"

    # M035 (lockfile.py:1207): _clear_stale_anchors must also remove entry from tool_index.json index & endpoints
    idx_path = store._tool_index_path()
    idx_key = _get_tool_index_hmac_key(fail_closed=False)
    idx_before, ep_before, _ = store._read_tool_index_full_locked(idx_path, idx_key)
    assert idx_before and ep_before
    lock_p.unlink()
    store._clear_stale_anchors(resolved_str)
    idx_after, ep_after, _ = store._read_tool_index_full_locked(idx_path, idx_key)
    assert idx_after == {}
    assert ep_after == {}

    # M034 (lockfile.py:1084): tampered mac_sha256 in tool_index.json must fail closed
    idx_obj = json.loads(idx_path.read_text(encoding="utf-8"))
    idx_obj["mac_sha256"] = "0" * 64
    idx_path.write_text(json.dumps(idx_obj), encoding="utf-8")
    with pytest.raises(SchemaDriftError) as idx_exc:
        store._read_tool_index_full_locked(idx_path, idx_key)
    assert idx_exc.value.data.get("reason") == "tool_index_mac_mismatch"
