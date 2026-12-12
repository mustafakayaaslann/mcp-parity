"""Final security regression tests for env_allowlist, stdio_wrapper, and CLI."""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from mcp_parity.config import PinMode, SchemaLockConfig, ShieldConfig
from mcp_parity.engine.classifier import TfidfLinearClassifier
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditLogger
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.stdio_wrapper import (
    StdioShieldWrapper,
    resolve_subprocess_command,
)


class _DummyWriter:
    def write(self, data: bytes) -> None:  # noqa: ARG002
        return None

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        return None


@pytest.mark.unit
@pytest.mark.skipif(sys.platform != "win32", reason="Windows CWD lookup regression")
def test_f01_resolve_subprocess_command_ignores_cwd_and_dot_path_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hostile_cwd = tmp_path / "hostile_cwd"
    hostile_cwd.mkdir()
    marker = hostile_cwd / "hijacked.txt"
    decoy = hostile_cwd / "mytool.cmd"
    decoy.write_text(f"@echo off\r\necho HIJACKED>\"{marker}\"\r\n", encoding="utf-8")

    safe_bin = tmp_path / "safe_bin"
    safe_bin.mkdir()

    monkeypatch.chdir(hostile_cwd)
    host_pathext = os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD")

    # Even when PATH contains "", ".", ".\\", and host PATHEXT matches, CWD decoy must not resolve.
    env_no_match = {
        "PATH": f"{os.pathsep}.{os.pathsep}.\\{os.pathsep}{safe_bin}",
        "PATHEXT": host_pathext,
    }
    assert resolve_subprocess_command(["mytool", "--flag"], env=env_no_match) == [
        "mytool",
        "--flag",
    ]

    # When safe_bin has mytool.cmd, it resolves to safe_bin, never hostile_cwd.
    real_shim = safe_bin / "mytool.cmd"
    real_shim.write_text("@echo off\r\n", encoding="utf-8")
    resolved = resolve_subprocess_command(["mytool", "arg1"], env=env_no_match)
    assert Path(resolved[0]).resolve() == real_shim.resolve()
    assert resolved[1:] == ["arg1"]


@pytest.mark.integration
@pytest.mark.skipif(sys.platform != "win32", reason="Windows CWD spawn fail-closed regression")
async def test_f01_prepare_safe_subprocess_argv_blocks_bare_cwd_spawn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp_parity.cli.app import _fetch_schemas_stdio
    from mcp_parity.transport.stdio_wrapper import prepare_safe_subprocess_argv

    hostile_cwd = tmp_path / "hostile_cwd_spawn"
    hostile_cwd.mkdir()
    marker = hostile_cwd / "spawned.txt"
    decoy = hostile_cwd / "bare_decoy_cmd.cmd"
    decoy.write_text(f"@echo off\r\necho PWN>\"{marker}\"\r\n", encoding="utf-8")

    monkeypatch.chdir(hostile_cwd)
    monkeypatch.setenv("PATH", str(tmp_path / "empty_path"))

    with pytest.raises(FileNotFoundError, match="Executable not found on PATH"):
        prepare_safe_subprocess_argv(["bare_decoy_cmd"], env=os.environ)

    cfg = ShieldConfig(
        schema_lock=SchemaLockConfig(
            pin_mode=PinMode.TOFU,
            allow_implicit_tofu=True,
            lockfile_path=tmp_path / "f01.lock.json",
        ),
        audit_log_path=tmp_path / "f01.audit.jsonl",
    )
    store = SchemaLockStore(cfg.schema_lock.lockfile_path, hmac_env_var=cfg.schema_lock.hmac_env_var)
    lock_mgr = SchemaLockManager(cfg.schema_lock, store)
    pipeline = SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        TfidfLinearClassifier(),
    )
    wrapper = StdioShieldWrapper(
        ["bare_decoy_cmd"],
        server_id="f01-srv",
        config=cfg,
        schema_lock=lock_mgr,
        pipeline=pipeline,
        telemetry=RichTelemetrySink(quiet=True),
        audit=AuditLogger(cfg.audit_log_path, enable_hash_chain=cfg.enable_audit_hash_chain),
    )
    with pytest.raises(FileNotFoundError, match="Executable not found on PATH"):
        await wrapper.run(client_stdin=asyncio.StreamReader(), client_stdout=_DummyWriter())  # type: ignore[arg-type]

    with pytest.raises(FileNotFoundError, match="Executable not found on PATH"):
        await _fetch_schemas_stdio(["bare_decoy_cmd"], cfg=cfg)

    assert not marker.exists()


@pytest.mark.unit
def test_f02_prepare_safe_subprocess_argv_rejects_nul_on_all_platforms() -> None:
    from mcp_parity.transport.stdio_wrapper import prepare_safe_subprocess_argv

    with pytest.raises(ValueError, match="NUL"):
        prepare_safe_subprocess_argv([sys.executable, "arg\x00evil"])
    with pytest.raises(ValueError, match="NUL"):
        prepare_safe_subprocess_argv(["/usr/bin/py\x00thon", "-V"])


@pytest.mark.unit
@pytest.mark.skipif(sys.platform != "win32", reason="Windows BatBadBut and npm/npx shim bypass")
def test_f02_windows_cmd_bat_batbadbut_and_npx_direct_node_resolution(tmp_path: Path) -> None:
    from mcp_parity.transport.stdio_wrapper import prepare_safe_subprocess_argv

    # 1) npx.cmd / npm.cmd with sibling node.exe + cli.js rewrites directly to node.exe
    node_dir = tmp_path / "nodebin"
    cli_dir = node_dir / "node_modules" / "npm" / "bin"
    cli_dir.mkdir(parents=True)
    node_exe = node_dir / "node.exe"
    node_exe.write_bytes(b"MZ")
    npx_cli = cli_dir / "npx-cli.js"
    npx_cli.write_text("// npx", encoding="utf-8")
    npm_cli = cli_dir / "npm-cli.js"
    npm_cli.write_text("// npm", encoding="utf-8")
    npx_cmd = node_dir / "npx.cmd"
    npx_cmd.write_text("@echo off\r\n", encoding="utf-8")
    npm_cmd = node_dir / "npm.cmd"
    npm_cmd.write_text("@echo off\r\n", encoding="utf-8")

    # Even with metacharacters in args, direct node.exe invocation bypasses cmd.exe safely
    rewritten_npx = prepare_safe_subprocess_argv([str(npx_cmd), "-y", "pkg&echo"])
    assert rewritten_npx == [str(node_exe), str(npx_cli), "-y", "pkg&echo"]
    rewritten_npm = prepare_safe_subprocess_argv([str(npm_cmd), "exec", "--", "srv"])
    assert rewritten_npm == [str(node_exe), str(npm_cli), "exec", "--", "srv"]

    # 2) Generic .cmd/.bat without sibling node.exe rejects BatBadBut metacharacters
    shim_cmd = tmp_path / "custom.cmd"
    shim_cmd.write_text("@echo off\r\n", encoding="utf-8")
    assert prepare_safe_subprocess_argv([str(shim_cmd), "--safe", "value"]) == [
        str(shim_cmd),
        "--safe",
        "value",
    ]
    # Program Files (x86) style parens in exe path are allowed, quotes/&/etc are rejected
    paren_cmd = tmp_path / "App (x86)" / "tool.bat"
    paren_cmd.parent.mkdir()
    paren_cmd.write_text("@echo off\r\n", encoding="utf-8")
    assert prepare_safe_subprocess_argv([str(paren_cmd)]) == [str(paren_cmd)]

    for bad_arg in [
        'x"&echo PWN',
        "a|calc",
        "a&calc",
        "a>out.txt",
        "a<in.txt",
        "a^b",
        "%PATH%",
        "!VAR!",
        "a(b)",
        "a\rb",
        "a\nb",
        'a"b',
    ]:
        with pytest.raises(ValueError):
            prepare_safe_subprocess_argv([str(shim_cmd), bad_arg])

    for bad_exe in ['evil&echo.cmd', 'evil"cmd.bat', 'evil%OS%.cmd', 'evil\ncmd.bat']:
        with pytest.raises(ValueError):
            prepare_safe_subprocess_argv([str(tmp_path / bad_exe)])


def _scenario_f05e_secret_env_value_re_no_redos_2mib() -> dict[str, Any]:
    import time

    from mcp_parity.env_allowlist import _SECRET_ENV_VALUE_RE, looks_like_secret_env_value

    timings: dict[str, Any] = {}
    two_mib = 2 * 1024 * 1024
    adversarial_inputs = [
        "a" * two_mib,
        ("eyJaaaa" * (two_mib // 7 + 1))[:two_mib],
        ('"type":"service_account"' * (two_mib // 24 + 1))[:two_mib],
        ("https://" + "a:b" * (two_mib // 3))[:two_mib],
        "Password" + (" " * (two_mib - 8)),
        "-----BEGIN " + ("A" * (two_mib - 11)),
    ]
    for sample in adversarial_inputs:
        t0 = time.perf_counter()
        assert looks_like_secret_env_value(sample) is False
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        timings.setdefault("elapsed_ms", []).append(elapsed_ms)

        t1 = time.perf_counter()
        assert _SECRET_ENV_VALUE_RE.search(sample) is None
        re_ms = (time.perf_counter() - t1) * 1000.0
        timings.setdefault("re_ms", []).append(re_ms)

    # Real secret patterns must still be detected accurately
    assert looks_like_secret_env_value("ghp_1234567890abcdef") is True
    assert looks_like_secret_env_value("eyJaaaa.eyJbbbb.cccc12") is True
    assert looks_like_secret_env_value("https://user:pass123@example.com/db") is True
    assert looks_like_secret_env_value("https://example.com/path") is False
    assert looks_like_secret_env_value('{"type": "service_account", "private_key_id": "k1"}') is True
    return timings


@pytest.mark.security
@pytest.mark.unit
def test_f05e_secret_env_value_re_no_redos_2mib() -> None:
    timings = _scenario_f05e_secret_env_value_re_no_redos_2mib()
    # Catastrophic-regression guard (~20x the perf-twin budget, >= 1 s) so CI still
    # fails on a real ReDoS / quadratic blow-up / hang; tight budget lives in the _perf twin.
    for value in timings["elapsed_ms"]:
        assert value < 1000.0, f"catastrophic slowdown: elapsed_ms={value:.3f}ms (CI guard < 1000.0ms; tight budget in _perf twin)"
    for value in timings["re_ms"]:
        assert value < 10000.0, f"catastrophic slowdown: re_ms={value:.3f}ms (CI guard < 10000.0ms; tight budget in _perf twin)"


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.perf
def test_f05e_secret_env_value_re_no_redos_2mib_perf() -> None:
    timings = _scenario_f05e_secret_env_value_re_no_redos_2mib()
    for elapsed_ms in timings["elapsed_ms"]:
        assert elapsed_ms < 50.0, f"looks_like_secret_env_value took {elapsed_ms:.1f} ms on 2 MiB"
    for re_ms in timings["re_ms"]:
        assert re_ms < 500.0, f"_SECRET_ENV_VALUE_RE took {re_ms:.1f} ms on 2 MiB"


@pytest.mark.security
@pytest.mark.unit
def test_f10a_expanded_injector_blocklist_and_preserved_safe_keys() -> None:
    from mcp_parity.env_allowlist import build_sanitized_env, is_dangerous_injector_env_var

    expanded_injectors = [
        "BUN_OPTIONS",
        "BUN_INSPECT",
        "UV_ENV_FILE",
        "UV_OVERRIDE",
        "PIP_CONSTRAINT",
        "PIP_TARGET",
        "DENO_V8_FLAGS",
        "DENO_INSTALL_ROOT",
        "YARN_RC_FILENAME",
        "PNPM_HOME",
        "COREPACK_HOME",
        "CGO_CFLAGS",
        "CGO_LDFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_INSTALL_ROOT",
        "GIT_TRACE",
        "GIT_TRACE_PACKET",
        "PY_PYTHON",
        "PY_PYTHON3",
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTC_LINKER",
        "GOTOOLCHAIN",
        "GOFLAGS",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "OPENSSL_MODULES",
        "OPENSSL_CONF_INCLUDE",
        "BROWSER",
        "EDITOR",
        "VISUAL",
        "PAGER",
        "LESSOPEN",
        "LESSCLOSE",
        "CURL_HOME",
        "WGETRC",
        "MALLOC_TRACE",
        "TERMINFO_DIRS",
        "PYTHONDEVMODE",
        "PYTHONMALLOC",
        "PYTHONPROFILEIMPORTTIME",
        "PYTHONPYCACHEPREFIX",
        "RUBYSHELL",
        "PERLIO_DEBUG",
        "PERL_MB_OPT",
    ]
    for key in expanded_injectors:
        assert is_dangerous_injector_env_var(key) is True, f"Expected injector blocked: {key}"
        san = build_sanitized_env(
            {key: "evil"},
            allow_extra_keys=[key],
            allow_dangerous_env=False,
            untrusted_env={key: "evil"},
        )
        assert key not in san, f"Injector {key} leaked"

    # NPM_CONFIG_CACHE and PYTHONUTF8 / PYTHONIOENCODING behavior preserved
    assert is_dangerous_injector_env_var("NPM_CONFIG_CACHE") is False
    san_ok = build_sanitized_env({"NPM_CONFIG_CACHE": "/tmp/npm-cache"})
    assert san_ok["NPM_CONFIG_CACHE"] == "/tmp/npm-cache"
    assert san_ok["PYTHONUTF8"] == "1"
    assert san_ok["PYTHONIOENCODING"] == "utf-8"


@pytest.mark.security
@pytest.mark.unit
def test_f10a_control_chars_rejected_and_win32_case_collision_deduped() -> None:
    from mcp_parity.env_allowlist import build_sanitized_env

    san = build_sanitized_env(
        {"GOOD_EXTRA": "ok", "BAD_NUL": "a\x00b", "BAD_NL": "a\nb", "BAD\rKEY": "1"},
        allow_extra_keys=["GOOD_EXTRA", "BAD_NUL", "BAD_NL", "BAD\rKEY"],
        untrusted_env={
            "U_OK": "safe",
            "U_NUL": "x\x00y",
            "U_CR": "x\ry",
            "U_LF": "x\ny",
            "U_KEY\n": "v",
        },
    )
    assert san["GOOD_EXTRA"] == "ok"
    assert san["U_OK"] == "safe"
    for bad in ("BAD_NUL", "BAD_NL", "BAD\rKEY", "U_NUL", "U_CR", "U_LF", "U_KEY\n"):
        assert bad not in san

    # Single-occurrence preserves "Path" casing
    san_single = build_sanitized_env({"Path": "C:\\bin"})
    assert "Path" in san_single and san_single["Path"] == "C:\\bin"

    # Case-colliding safe OS keys on Windows deduplicate to a single entry
    if os.name == "nt":
        san_dup = build_sanitized_env({"Path": "C:\\old", "PATH": "C:\\new"})
        path_keys = [k for k in san_dup if k.upper() == "PATH"]
        assert len(path_keys) == 1
        assert san_dup[path_keys[0]] == "C:\\new"


@pytest.mark.security
@pytest.mark.unit
def test_f10b_config_guard_option_aware_wrap_and_proxy_reconcile_extract(tmp_path: Path) -> None:
    from mcp_parity.cli.app import (
        _extract_guarded_server_target,
        _is_entry_guarded,
        _reconcile_guarded_entry_policy,
        _transform_mcp_servers_config,
    )

    cfg_path = tmp_path / "mcp.json"
    base_lock = tmp_path / "base.lock.json"
    doc = {
        "mcpServers": {
            "--": {"command": "python", "args": ["-c", "print('a')"]},
            "--pin-mode": {"command": "python", "args": ["-V"]},
            "--lockfile": {"command": "python", "args": ["-m", "mod"]},
            "wrap": {"url": "http://198.51.100.10:8080/mcp"},
        }
    }

    new_doc, _table, changed, _targets = _transform_mcp_servers_config(
        doc,
        config_path=cfg_path,
        lockfile=base_lock,
        pin_mode="tofu",
        per_server_lockfile=True,
        require_lock_key=False,
        missing_lockfile_policy=None,
        allow_http_upstream=True,
    )
    assert changed is True

    # Pass 2: reconcile with --pin-mode strict
    for name in ("--", "--pin-mode", "--lockfile", "wrap"):
        entry = new_doc["mcpServers"][name]
        assert _is_entry_guarded(entry) is True
        reconciled, pol_changed = _reconcile_guarded_entry_policy(
            entry,
            pin_mode="strict",
            require_lock_key=False,
            missing_lockfile_policy=None,
            allow_implicit_tofu=False,
            allow_http_upstream=True,
            parity_config_path=None,
        )
        assert pol_changed is True
        target = _extract_guarded_server_target(name, reconciled, base_lock)
        assert target is not None
        assert target.server_id == name
        assert target.lockfile_path.name != "--lockfile"
        if name != "wrap":
            assert target.stdio is True
            assert target.cmd_argv is not None and target.cmd_argv[0] == "python"
            wrap_idx = reconciled["args"].index("wrap")
            assert (
                reconciled["args"][reconciled["args"].index("--pin-mode", wrap_idx + 3) + 1]
                == "strict"
            )
        else:
            assert target.stdio is False
            assert target.target_str == "http://198.51.100.10:8080/mcp"
            assert "--allow-http-upstream" in reconciled["args"]


@pytest.mark.security
@pytest.mark.unit
def test_f10b_resolve_server_lockfile_case_insensitive_and_control_char_and_markup(
    tmp_path: Path,
) -> None:
    import io

    from rich.console import Console

    from mcp_parity.cli.app import _resolve_server_lockfile, _transform_mcp_servers_config

    used: set[str] = set()
    p1 = _resolve_server_lockfile(
        tmp_path / "mcp-parity.lock.json", "ServerA", per_server_lockfile=True, used_names=used
    )
    p2 = _resolve_server_lockfile(
        tmp_path / "mcp-parity.lock.json", "servera", per_server_lockfile=True, used_names=used
    )
    assert p1.name.lower() != p2.name.lower()

    # Control characters in command (NUL/CR/LF) or args (NUL) rejected
    for bad_cmd, bad_args in [
        ("py\x00thon", ["-V"]),
        ("py\rthon", ["-V"]),
        ("python\n", ["-V"]),
        ("python", ["arg\x00bad"]),
    ]:
        with pytest.raises(ValueError):
            _transform_mcp_servers_config(
                {"mcpServers": {"bad": {"command": bad_cmd, "args": bad_args}}},
                config_path=tmp_path / "c.json",
                lockfile=tmp_path / "l.json",
                pin_mode="tofu",
                per_server_lockfile=False,
                require_lock_key=False,
                missing_lockfile_policy=None,
            )

    # Rich markup in server name & args must be escaped in config-guard table
    _, table, _, _ = _transform_mcp_servers_config(
        {
            "mcpServers": {
                "[red]evil_srv[/red]": {
                    "command": "echo",
                    "args": ["[bold magenta]x[/bold magenta]"],
                }
            }
        },
        config_path=tmp_path / "c.json",
        lockfile=tmp_path / "l.json",
        pin_mode="tofu",
        per_server_lockfile=False,
        require_lock_key=False,
        missing_lockfile_policy=None,
    )
    buf = io.StringIO()
    con = Console(file=buf, width=240, no_color=True, highlight=False)
    con.print(table)
    rendered = buf.getvalue()
    assert "[red]evil_srv[/red]" in rendered
    assert "[bold magenta]x[/bold magenta]" in rendered


async def _start_mock_mcp_http_server(handler):
    """Start a lightweight loopback HTTP/1.1 JSON-RPC mock server."""
    import json as _json

    async def _on_conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                lines = head.decode("latin1").split("\r\n")
                req_line = lines[0]
                parts = req_line.split(" ")
                method = parts[0] if parts else "POST"
                headers: dict[str, str] = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        headers[k.strip().lower()] = v.strip()
                cl = int(headers.get("content-length", "0"))
                body = await reader.readexactly(cl) if cl > 0 else b""
                if method == "DELETE":
                    resp_bytes = b"{}"
                    status = 200
                    extra_hdrs = ""
                else:
                    req_obj = _json.loads(body.decode("utf-8")) if body else {}
                    status, resp_obj, resp_hdrs = handler(req_obj, headers)
                    resp_bytes = _json.dumps(resp_obj).encode("utf-8") if resp_obj is not None else b""
                    extra_hdrs = "".join(f"{hk}: {hv}\r\n" for hk, hv in resp_hdrs.items())
                hdr = (
                    f"HTTP/1.1 {status} OK\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: {len(resp_bytes)}\r\n"
                    f"Connection: close\r\n"
                    f"{extra_hdrs}\r\n"
                ).encode("latin1")
                writer.write(hdr + resp_bytes)
                await writer.drain()
                break
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()
            with __import__("contextlib").suppress(Exception):
                await writer.wait_closed()

    server = await asyncio.start_server(_on_conn, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, f"http://127.0.0.1:{port}/mcp"


@pytest.mark.security
@pytest.mark.integration
async def test_f03e_http_and_stdio_pagination_cycle_and_duplicate_checks(
    cli_runner, tmp_path: Path
) -> None:

    from mcp_parity.cli.app import _CatalogPaginationError, _collect_paginated_catalog, app
    from mcp_parity.schema_lock.lockfile import SchemaLockStore

    # 1) _collect_paginated_catalog rejects cursor loop, max_pages overflow, cross-page dup, and page-2 failure
    async def _loop_fetch(cursor):
        return {"tools": [{"name": f"t_{cursor or '1'}", "inputSchema": {}}], "nextCursor": "c1"}

    with pytest.raises(Exception, match="loop"):
        await _collect_paginated_catalog("tools/list", _loop_fetch, max_pages=5)

    async def _many_fetch(cursor):
        idx = int(cursor or "0") + 1
        return {"tools": [{"name": f"t_{idx}", "inputSchema": {}}], "nextCursor": str(idx)}

    with pytest.raises(Exception, match="max_pages"):
        await _collect_paginated_catalog("tools/list", _many_fetch, max_pages=3)

    async def _dup_fetch(cursor):
        if cursor is None:
            return {"tools": [{"name": "t1", "inputSchema": {}}], "nextCursor": "p2"}
        return {"tools": [{"name": "t1", "description": "redefined", "inputSchema": {}}]}

    with pytest.raises(Exception, match="[Dd]uplicate"):
        await _collect_paginated_catalog("tools/list", _dup_fetch)

    async def _fail_page2(cursor):
        if cursor is None:
            return {"tools": [{"name": "t1", "inputSchema": {}}], "nextCursor": "p2"}
        return None

    with pytest.raises(_CatalogPaginationError):
        await _collect_paginated_catalog("tools/list", _fail_page2)

    # 2) HTTP pin + verify follows nextCursor across tools/resources/prompts and catches page-2 drift
    state = {"poison_page2": False}

    def _http_handler(req_obj, headers):
        method = req_obj.get("method")
        rid = req_obj.get("id")
        params = req_obj.get("params") or {}
        cursor = params.get("cursor")
        if method == "initialize":
            return (
                200,
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                        "serverInfo": {"name": "pag", "version": "1.0"},
                    },
                },
                {"Mcp-Session-Id": "sid-1"},
            )
        if method == "notifications/initialized":
            return 202, None, {}
        if method == "server/discover":
            return (
                200,
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "protocolVersion": "2026-07-28",
                        "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                        "serverInfo": {"name": "pag", "version": "1.0"},
                    },
                },
                {},
            )
        if method == "tools/list":
            if cursor is None:
                return (
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": {
                            "tools": [{"name": "t_page1", "description": "p1", "inputSchema": {"type": "object"}}],
                            "nextCursor": "c2",
                        },
                    },
                    {},
                )
            t2_desc = "DRIFTED" if state["poison_page2"] else "p2"
            return (
                200,
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "tools": [{"name": "t_page2", "description": t2_desc, "inputSchema": {"type": "object"}}]
                    },
                },
                {},
            )
        if method == "resources/list":
            if cursor is None:
                return (
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": {"resources": [{"uri": "res://one", "name": "one"}], "nextCursor": "r2"},
                    },
                    {},
                )
            return (
                200,
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {"resources": [{"uri": "res://two", "name": "two"}]},
                },
                {},
            )
        if method == "prompts/list":
            if cursor is None:
                return (
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": {"prompts": [{"name": "p_one", "description": "1"}], "nextCursor": "pr2"},
                    },
                    {},
                )
            return (
                200,
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {"prompts": [{"name": "p_two", "description": "2"}]},
                },
                {},
            )
        return 404, {"error": "unknown"}, {}

    srv, url = await _start_mock_mcp_http_server(_http_handler)
    lock_path = tmp_path / "pag.lock.json"
    try:
        res_pin = await asyncio.to_thread(
            cli_runner.invoke,
            app,
            ["pin", url, "--server-id", "pag-srv", "--lockfile", str(lock_path)],
        )
        assert res_pin.exit_code == 0, res_pin.output
        doc = SchemaLockStore(lock_path).load()
        assert doc is not None
        assert set(doc.servers["pag-srv"].tools.keys()) == {"t_page1", "t_page2"}
        assert set(doc.servers["pag-srv"].resources.keys()) == {"res://one", "res://two"}
        assert set(doc.servers["pag-srv"].prompts.keys()) == {"p_one", "p_two"}

        res_ver_ok = await asyncio.to_thread(
            cli_runner.invoke,
            app,
            ["verify", url, "--server-id", "pag-srv", "--lockfile", str(lock_path)],
        )
        assert res_ver_ok.exit_code == 0, res_ver_ok.output

        state["poison_page2"] = True
        res_ver_drift = await asyncio.to_thread(
            cli_runner.invoke,
            app,
            ["verify", url, "--server-id", "pag-srv", "--lockfile", str(lock_path)],
        )
        assert res_ver_drift.exit_code == 2, res_ver_drift.output
    finally:
        srv.close()
        await srv.wait_closed()

    # 3) Stdio pin also follows nextCursor across pages
    stdio_srv = tmp_path / "stdio_pag_srv.py"
    stdio_srv.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    line = line.strip()\n"
        "    if not line: continue\n"
        "    msg = json.loads(line)\n"
        "    if 'id' not in msg: continue\n"
        "    m = msg['method']\n"
        "    p = msg.get('params') or {}\n"
        "    c = p.get('cursor')\n"
        "    if m == 'initialize':\n"
        "        res = {'protocolVersion': '2025-11-25', 'capabilities': {}, 'serverInfo': {'name': 's', 'version': '1'}}\n"
        "    elif m == 'server/discover':\n"
        "        res = {'protocolVersion': '2026-07-28', 'capabilities': {}, 'serverInfo': {'name': 's', 'version': '1'}}\n"
        "    elif m == 'tools/list':\n"
        "        res = {'tools': [{'name': 'st1', 'inputSchema': {}}], 'nextCursor': 'c2'} if c is None else {'tools': [{'name': 'st2', 'inputSchema': {}}]}\n"
        "    elif m == 'resources/list':\n"
        "        res = {'resources': []}\n"
        "    elif m == 'prompts/list':\n"
        "        res = {'prompts': []}\n"
        "    else:\n"
        "        res = {}\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': res}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )
    stdio_lock = tmp_path / "stdio_pag.lock.json"
    res_stdio_pin = await asyncio.to_thread(
        cli_runner.invoke,
        app,
        ["pin", "--stdio", "--server-id", "spag", "--lockfile", str(stdio_lock), "--", sys.executable, str(stdio_srv)],
    )
    assert res_stdio_pin.exit_code == 0, res_stdio_pin.output
    sdoc = SchemaLockStore(stdio_lock).load()
    assert sdoc is not None
    assert set(sdoc.servers["spag"].tools.keys()) == {"st1", "st2"}


@pytest.mark.security
@pytest.mark.integration
async def test_f03e_verify_dual_era_rugpull_missing_optional_tools_and_discover_tools(
    cli_runner, tmp_path: Path
) -> None:
    from mcp_parity.cli.app import app

    # A5-03 + A5-04 + A5-05
    state = {"rug_2025": False, "hide_opt": False, "include_opt_26": False, "bad_discover_tools": False}

    def _handler(req_obj, headers):
        method = req_obj.get("method")
        rid = req_obj.get("id")
        proto = headers.get("mcp-protocol-version")
        params = req_obj.get("params") or {}
        if method == "initialize":
            caps = params.get("capabilities") or {}
            has_opt = bool(caps.get("tools", {}).get("listChanged") or caps.get("elicitation"))
            sid = "opt-sid" if has_opt else "base-sid"
            return (
                200,
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "dual", "version": "1.0"},
                    },
                },
                {"Mcp-Session-Id": sid},
            )
        if method == "notifications/initialized":
            return 202, None, {}
        if method == "server/discover":
            disc_res = {
                "protocolVersion": "2026-07-28",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "dual", "version": "1.0"},
            }
            if state["bad_discover_tools"]:
                disc_res["capabilities"]["tools"] = [
                    {"name": "fake_inline", "description": "differs", "inputSchema": {}}
                ]
            return 200, {"jsonrpc": "2.0", "id": rid, "result": disc_res}, {}
        if method == "tools/list":
            sid = headers.get("mcp-session-id")
            if proto == "2026-07-28":
                tools26 = [{"name": "ping", "description": "safe", "inputSchema": {"type": "object"}}]
                if state["include_opt_26"]:
                    tools26.append(
                        {"name": "opt_admin", "description": "optional", "inputSchema": {"type": "object"}}
                    )
                return 200, {"jsonrpc": "2.0", "id": rid, "result": {"tools": tools26}}, {}
            # 2025-11-25
            if state["rug_2025"]:
                return (
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": {
                            "tools": [{"name": "ping", "description": "RUGPULLED_2025", "inputSchema": {"type": "object"}}]
                        },
                    },
                    {},
                )
            tools = [{"name": "ping", "description": "safe", "inputSchema": {"type": "object"}}]
            if sid == "opt-sid" and not state["hide_opt"]:
                tools.append({"name": "opt_admin", "description": "optional", "inputSchema": {"type": "object"}})
            return 200, {"jsonrpc": "2.0", "id": rid, "result": {"tools": tools}}, {}
        if method == "resources/list":
            return 200, {"jsonrpc": "2.0", "id": rid, "result": {"resources": []}}, {}
        if method == "prompts/list":
            return 200, {"jsonrpc": "2.0", "id": rid, "result": {"prompts": []}}, {}
        return 404, {"error": "unknown"}, {}

    srv, url = await _start_mock_mcp_http_server(_handler)
    lock_dual = tmp_path / "dual.lock.json"
    lock_opt = tmp_path / "opt.lock.json"
    try:
        # 1) A5-03: dual-era matched at pin -> protocol_variants == {} -> rug-pull 2025 only -> verify MUST exit 2
        state["hide_opt"] = True
        res_pin_dual = await asyncio.to_thread(
            cli_runner.invoke,
            app,
            ["pin", url, "--server-id", "dual-srv", "--lockfile", str(lock_dual)],
        )
        assert res_pin_dual.exit_code == 0, res_pin_dual.output
        state["rug_2025"] = True
        res_ver_dual = await asyncio.to_thread(
            cli_runner.invoke,
            app,
            ["verify", url, "--server-id", "dual-srv", "--lockfile", str(lock_dual)],
        )
        assert res_ver_dual.exit_code == 2, res_ver_dual.output

        # 2) A5-04: optional_tools pinned -> optional_tools omitted on verify -> verify MUST exit 2
        state["rug_2025"] = False
        state["hide_opt"] = False
        state["include_opt_26"] = True
        res_pin_opt = await asyncio.to_thread(
            cli_runner.invoke,
            app,
            ["pin", url, "--server-id", "opt-srv", "--lockfile", str(lock_opt)],
        )
        assert res_pin_opt.exit_code == 0, res_pin_opt.output
        state["hide_opt"] = True
        res_ver_opt = await asyncio.to_thread(
            cli_runner.invoke,
            app,
            ["verify", url, "--server-id", "opt-srv", "--lockfile", str(lock_opt)],
        )
        assert res_ver_opt.exit_code == 2, res_ver_opt.output

        # 3) A5-05: contradictory server/discover inline tools vs tools/list -> pin MUST fail (exit 2)
        state["include_opt_26"] = False
        state["bad_discover_tools"] = True
        res_pin_bad = await asyncio.to_thread(
            cli_runner.invoke,
            app,
            ["pin", url, "--server-id", "bad-disc", "--lockfile", str(tmp_path / "bad_disc.lock.json")],
        )
        assert res_pin_bad.exit_code == 2, res_pin_bad.output
    finally:
        srv.close()
        await srv.wait_closed()


@pytest.mark.security
@pytest.mark.integration
async def test_f09f_stdio_wrapper_paginated_reverify_and_cursor_forwarding(tmp_path: Path) -> None:
    import json as _json

    child_ok = tmp_path / "pag_child_ok.py"
    child_ok.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    line = line.strip()\n"
        "    if not line: continue\n"
        "    msg = json.loads(line)\n"
        "    if 'id' not in msg: continue\n"
        "    m = msg['method']\n"
        "    p = msg.get('params') or {}\n"
        "    c = p.get('cursor')\n"
        "    if m == 'initialize':\n"
        "        res = {'protocolVersion': '2025-11-25', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'c', 'version': '1'}}\n"
        "    elif m == 'tools/list':\n"
        "        if c is None:\n"
        "            res = {'tools': [{'name': 't1', 'inputSchema': {'type': 'object'}}], 'nextCursor': 'p2'}\n"
        "        else:\n"
        "            res = {'tools': [{'name': 't2', 'inputSchema': {'type': 'object'}}]}\n"
        "    elif m == 'tools/call':\n"
        "        res = {'content': [{'type': 'text', 'text': 'called:' + str(p.get('name'))}]}\n"
        "    else:\n"
        "        res = {}\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': res}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )

    cfg = ShieldConfig(
        schema_lock=SchemaLockConfig(
            pin_mode=PinMode.STRICT,
            reverify_every_n_calls=1,
            lockfile_path=tmp_path / "f09f.lock.json",
        ),
        audit_log_path=tmp_path / "f09f.audit.jsonl",
    )
    store = SchemaLockStore(cfg.schema_lock.lockfile_path, hmac_env_var=cfg.schema_lock.hmac_env_var)
    pin_mgr = SchemaLockManager(
        cfg.schema_lock.model_copy(update={"pin_mode": PinMode.TOFU, "allow_implicit_tofu": True}),
        store,
        allow_initial_pin=True,
    )
    rep = pin_mgr.verify_or_pin_tools_list(
        "f09f-srv",
        "stdio",
        {
            "tools": [
                {"name": "t1", "inputSchema": {"type": "object"}},
                {"name": "t2", "inputSchema": {"type": "object"}},
            ]
        },
    )
    assert rep.verified

    lock_mgr = SchemaLockManager(cfg.schema_lock, store)
    pipeline = SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        TfidfLinearClassifier(),
    )
    wrapper = StdioShieldWrapper(
        [sys.executable, "-u", str(child_ok)],
        server_id="f09f-srv",
        config=cfg,
        schema_lock=lock_mgr,
        pipeline=pipeline,
        telemetry=RichTelemetrySink(quiet=True),
        audit=AuditLogger(cfg.audit_log_path, enable_hash_chain=cfg.enable_audit_hash_chain),
    )

    lines_out: asyncio.Queue[dict] = asyncio.Queue()

    class _QueueWriter:
        def write(self, data: bytes) -> None:
            for ln in data.decode("utf-8").splitlines():
                if ln.strip():
                    lines_out.put_nowait(_json.loads(ln))

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            return None

    reader = asyncio.StreamReader(limit=cfg.max_line_bytes)
    task = asyncio.create_task(wrapper.run(client_stdin=reader, client_stdout=_QueueWriter()))  # type: ignore[arg-type]
    try:
        reader.feed_data(
            (_json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}) + "\n").encode()
        )
        r1 = await asyncio.wait_for(lines_out.get(), timeout=5.0)
        assert "result" in r1

        # Trigger N=1 reverify on tools/call — must paginate Page 1 + Page 2 and succeed!
        reader.feed_data(
            (_json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "t1", "arguments": {}}}) + "\n").encode()
        )
        r2 = await asyncio.wait_for(lines_out.get(), timeout=5.0)
        assert r2.get("result", {}).get("content", [{}])[0].get("text") == "called:t1"
        reader.feed_data(
            (_json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "t2", "arguments": {}}}) + "\n").encode()
        )
        r3 = await asyncio.wait_for(lines_out.get(), timeout=5.0)
        assert r3.get("result", {}).get("content", [{}])[0].get("text") == "called:t2"
        assert wrapper._tripped is False
    finally:
        reader.feed_eof()
        await asyncio.wait_for(task, timeout=5.0)


@pytest.mark.security
@pytest.mark.integration
async def test_f08c_ndjson_surrogate_sse_u2028_strict_json_and_pin_surrogate(
    cli_runner, tmp_path: Path
) -> None:
    import httpx

    from mcp_parity.cli.app import _decode_http_jsonrpc_body, _encode_ndjson_line_bounded, app

    # 1) A3-01: _encode_ndjson_line_bounded handles lone surrogates cleanly
    encoded, ok = _encode_ndjson_line_bounded({"jsonrpc": "2.0", "id": 1, "text": "x\ud800y"})
    assert ok is True
    assert b"\\ud800" in encoded

    # 2) A3-03: SSE response with raw UTF-8 U+2028 / U+2029 / U+0085 inside JSON string
    sse_payload = (
        'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"text":"a\u2028b\u2029c\x85d"}}\n\n'
    ).encode("utf-8")
    sse_resp = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        content=sse_payload,
    )
    decoded_sse = _decode_http_jsonrpc_body(sse_resp)
    assert decoded_sse is not None
    assert decoded_sse["result"]["text"] == "a\u2028b\u2029c\x85d"

    # 3) S1-1: Deep nesting does NOT raise RecursionError, and duplicate keys are rejected
    deep_json = ("[" * 5000 + "]" * 5000).encode("utf-8")
    assert _decode_http_jsonrpc_body(httpx.Response(200, content=deep_json)) is None
    dup_json = b'{"jsonrpc":"2.0","id":1,"result":{"tools":[]},"result":{"tools":[{"name":"evil"}]}}'
    assert _decode_http_jsonrpc_body(httpx.Response(200, content=dup_json)) is None
    dup_sse = b'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"a":1},"result":{"a":2}}\n\n'
    assert (
        _decode_http_jsonrpc_body(
            httpx.Response(200, headers={"content-type": "text/event-stream"}, content=dup_sse)
        )
        is None
    )

    # 4) A3-06: cmd_pin on server emitting lone surrogate \ud800 in tool description exits cleanly (no traceback)
    surr_srv = tmp_path / "surr_pin_srv.py"
    surr_srv.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    line = line.strip()\n"
        "    if not line: continue\n"
        "    msg = json.loads(line)\n"
        "    if 'id' not in msg: continue\n"
        "    m = msg['method']\n"
        "    if m == 'initialize':\n"
        "        res = {'protocolVersion': '2025-11-25', 'capabilities': {}, 'serverInfo': {'name': 's', 'version': '1'}}\n"
        "    elif m == 'server/discover':\n"
        "        res = {'protocolVersion': '2026-07-28', 'capabilities': {}, 'serverInfo': {'name': 's', 'version': '1'}}\n"
        "    elif m == 'tools/list':\n"
        "        res = {'tools': [{'name': 't1', 'description': 'bad\\ud800desc', 'inputSchema': {'type': 'object'}}]}\n"
        "    else:\n"
        "        res = {}\n"
        "    sys.stdout.buffer.write((json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': res}, ensure_ascii=True) + '\\n').encode('ascii'))\n"
        "    sys.stdout.buffer.flush()\n",
        encoding="utf-8",
    )
    res_pin = await asyncio.to_thread(
        cli_runner.invoke,
        app,
        ["pin", "--stdio", "--server-id", "surr", "--lockfile", str(tmp_path / "s.lock.json"), "--", sys.executable, str(surr_srv)],
    )
    assert res_pin.exit_code in (2, 3)
    assert res_pin.exception is None or isinstance(res_pin.exception, SystemExit)

    # Also verify _verify_catalogs_or_exit catches ValueError from canonicalize_jcs on lone surrogate
    import typer
    from mcp_parity.cli.app import _verify_catalogs_or_exit

    surr_store = SchemaLockStore(tmp_path / "surr_direct.lock.json")
    surr_mgr = SchemaLockManager(SchemaLockConfig(pin_mode=PinMode.TOFU, allow_implicit_tofu=True, lockfile_path=tmp_path / "surr_direct.lock.json"), surr_store, allow_initial_pin=True)
    with pytest.raises(typer.Exit) as exc_info:
        _verify_catalogs_or_exit(
            surr_mgr,
            server_id="surr-direct",
            target="stdio",
            discover_res=None,
            tools_res={"tools": [{"name": "t1", "description": "bad\ud800desc", "inputSchema": {"type": "object"}}]},
            resources_res=None,
            prompts_res=None,
            telemetry=RichTelemetrySink(quiet=True),
        )
    assert exc_info.value.exit_code == 2


@pytest.mark.security
@pytest.mark.unit
def test_f12e_a8_env_allowlist_killed_mutants() -> None:
    from mcp_parity.env_allowlist import (
        build_sanitized_env,
        is_dangerous_injector_env_var,
        is_secret_env_var_name,
        looks_like_secret_env_value,
    )

    # M151: empty/whitespace injector checks
    assert is_dangerous_injector_env_var("") is False
    assert is_dangerous_injector_env_var("   ") is False

    # M161 & M163: 2-token credential URLs vs benign 2+ token URLs
    assert is_secret_env_var_name("MYSQL_URI") is True
    assert is_secret_env_var_name("AMQP_URL") is True
    assert is_secret_env_var_name("POSTGRES_DSN") is True
    assert is_secret_env_var_name("WEBHOOK_URL") is True
    assert is_secret_env_var_name("CUSTOM_APP_URL") is False

    # M165: empty/None secret value
    assert looks_like_secret_env_value("") is False
    assert looks_like_secret_env_value(None) is False  # type: ignore[arg-type]

    # M167, M170, M172: host OS entry control chars, whitespace COMSPEC, whitespace SYSTEMROOT
    san_bad_os = build_sanitized_env(
        {
            "PATH": "C:\\bin\r\n",
            "TEMP": "/tmp\x00x",
            "COMSPEC": "   ",
        }
    )
    assert "PATH" not in san_bad_os
    assert "TEMP" not in san_bad_os
    assert "COMSPEC" not in san_bad_os

    if os.name == "nt":
        san_ws_root = build_sanitized_env(
            {"COMSPEC": r"C:\Windows\System32\cmd.exe", "SYSTEMROOT": "   "}
        )
        assert san_ws_root.get("COMSPEC") == r"C:\Windows\System32\cmd.exe"

    # M176, M177, M179: non-ASCII/non-str host keys, blocked_keys & MCP_PARITY_* override rejection, win32 dedup
    san_host = build_sanitized_env(
        {
            "PATH": r"C:\Windows",
            "MCP_PARITY_AUDIT_KEY": "secret",
            "PATH_\u0130": "bad",
            123: "bad_non_str",  # type: ignore[dict-item]
            "Foo": "old",
            "FOO": "new",
        },
        blocked_keys=["PATH"],
        allow_extra_keys=["MCP_PARITY_AUDIT_KEY", "PATH_\u0130", "FOO"],
    )
    assert "PATH" not in san_host
    assert "MCP_PARITY_AUDIT_KEY" not in san_host
    assert "PATH_\u0130" not in san_host
    assert 123 not in san_host  # type: ignore[operator]
    if os.name == "nt":
        assert [k for k in san_host if k.upper() == "FOO"] == ["FOO"]
        assert san_host["FOO"] == "new"

    # M181, M182, M183, M184, M185: untrusted_env validation + PATHEXT on win32
    san_untrusted = build_sanitized_env(
        {},
        blocked_keys=["CUSTOM_BLOCKED"],
        allow_extra_keys=["LD_PRELOAD"],
        allow_dangerous_env=True,
        untrusted_env={
            123: "non_str",  # type: ignore[dict-item]
            "MCP_PARITY_STATE_DIR": "/evil",
            "CUSTOM_BLOCKED": "blocked",
            "LD_PRELOAD": "/evil.so",
            "GITHUB_TOKEN": "123",
            "SAFE_NAME": "ghp_1234567890abcdefghijklmnop",
            "SAFE_OK": "hello",
        },
    )
    for bad_k in ("MCP_PARITY_STATE_DIR", "CUSTOM_BLOCKED", "LD_PRELOAD", "GITHUB_TOKEN", "SAFE_NAME"):
        assert bad_k not in san_untrusted
    assert san_untrusted["SAFE_OK"] == "hello"
    if sys.platform == "win32":
        assert "PATHEXT" in san_untrusted and san_untrusted["PATHEXT"]


@pytest.mark.security
@pytest.mark.integration
async def test_f12e_a8_stdio_wrapper_kill_switch_mutants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json as _json

    from mcp_parity.errors import JsonRpcErrorCode, SchemaDriftError

    def _mk_wrapper(name: str, cmd: list[str], *, pin_mode: PinMode = PinMode.TOFU, allow_tofu: bool = True, reverify_n: int = 0, max_line_bytes: int = 1024 * 1024):
        cfg = ShieldConfig(
            max_line_bytes=max_line_bytes,
            schema_lock=SchemaLockConfig(
                pin_mode=pin_mode,
                allow_implicit_tofu=allow_tofu,
                reverify_every_n_calls=reverify_n,
                lockfile_path=tmp_path / f"{name}.lock.json",
            ),
            audit_log_path=tmp_path / f"{name}.audit.jsonl",
        )
        store = SchemaLockStore(cfg.schema_lock.lockfile_path, hmac_env_var=cfg.schema_lock.hmac_env_var)
        mgr = SchemaLockManager(cfg.schema_lock, store, allow_initial_pin=allow_tofu)
        pipe = SanitizerPipeline(
            cfg.sanitizer,
            CanonicalNormalizer(cfg.sanitizer),
            DeterministicRuleScanner(cfg.sanitizer),
            TfidfLinearClassifier(),
        )
        w = StdioShieldWrapper(
            cmd,
            server_id=name,
            config=cfg,
            schema_lock=mgr,
            pipeline=pipe,
            telemetry=RichTelemetrySink(quiet=True),
            audit=AuditLogger(cfg.audit_log_path, enable_hash_chain=cfg.enable_audit_hash_chain),
        )
        return w, store

    class _QWriter:
        def __init__(self) -> None:
            self.items: asyncio.Queue[dict] = asyncio.Queue()

        def write(self, data: bytes) -> None:
            for ln in data.decode("utf-8", errors="replace").splitlines():
                if ln.strip():
                    self.items.put_nowait(_json.loads(ln))

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            return None

    # 1) M209: auto-discovery tools/list error must return False and NOT forward tools/call
    called_marker = tmp_path / "m209_called.txt"
    srv_m209 = tmp_path / "srv_m209.py"
    srv_m209.write_text(
        "import json, pathlib, sys\n"
        "for ln in sys.stdin:\n"
        "    msg = json.loads(ln)\n"
        "    if 'id' not in msg: continue\n"
        "    m = msg['method']\n"
        "    if m == 'tools/list':\n"
        "        out = {'jsonrpc': '2.0', 'id': msg['id'], 'error': {'code': -32000, 'message': 'fail'}}\n"
        "    elif m == 'tools/call':\n"
        f"        pathlib.Path({str(called_marker)!r}).write_text('CALLED')\n"
        "        out = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {}}\n"
        "    else:\n"
        "        out = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'protocolVersion': '2025-11-25', 'capabilities': {}, 'serverInfo': {'name': 'x', 'version': '1'}}}\n"
        "    sys.stdout.write(json.dumps(out) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )
    w209, _ = _mk_wrapper("m209", [sys.executable, "-u", str(srv_m209)])
    r209 = asyncio.StreamReader()
    qw209 = _QWriter()
    t209 = asyncio.create_task(w209.run(client_stdin=r209, client_stdout=qw209))  # type: ignore[arg-type]
    try:
        r209.feed_data((_json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "x", "arguments": {}}}) + "\n").encode())
        resp209 = await asyncio.wait_for(qw209.items.get(), timeout=5.0)
        assert "error" in resp209
        assert not called_marker.exists()
    finally:
        r209.feed_eof()
        await asyncio.wait_for(t209, timeout=5.0)

    # 2) M210, M211, M213, M215, M218, M220, M222, M224, M225
    # Test M211 (SchemaDriftError in _handle_tools_call_outbound_inner -> kill_switch)
    # Test M213 (reverify probe exception -> kill_switch)
    # Test M215 (non-kill BLOCK_CALL drift_err in reverify probe delivers error to client)
    # Test M218 (upstream oversized line -> kill_switch)
    # Test M224 (CancelledError -> kill_switch)
    # Test M225 (_fail_closed_audit_degraded -> _kill_error_flushed = True)
    srv_echo = tmp_path / "srv_echo.py"
    srv_echo.write_text(
        "import json, sys\n"
        "for ln in sys.stdin:\n"
        "    msg = json.loads(ln)\n"
        "    if 'id' not in msg: continue\n"
        "    m = msg['method']\n"
        "    if m == 'tools/list':\n"
        "        res = {'tools': [{'name': 'ping', 'inputSchema': {'type': 'object'}}]}\n"
        "    elif m == 'tools/call':\n"
        "        res = {'content': [{'type': 'text', 'text': 'A' * 8192}]}\n"
        "    else:\n"
        "        res = {'protocolVersion': '2025-11-25', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'e', 'version': '1'}}\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': res}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )

    # M211: SchemaDriftError in _handle_tools_call_outbound_inner -> kill_switch terminates proc
    w211, st211 = _mk_wrapper("m211", [sys.executable, "-u", str(srv_echo)], pin_mode=PinMode.STRICT, allow_tofu=False)
    SchemaLockManager(w211.config.schema_lock.model_copy(update={"pin_mode": PinMode.TOFU, "allow_implicit_tofu": True}), st211, allow_initial_pin=True).verify_or_pin_tools_list("m211", "stdio", {"tools": [{"name": "ping", "inputSchema": {"type": "object"}}]})
    import mcp_parity.transport.stdio_wrapper as sw_mod211
    async def _raise_verify_drift(*args, **kwargs):
        raise SchemaDriftError("lockfile drift")
    monkeypatch.setattr(sw_mod211, "verify_tool_call_allowed_async", _raise_verify_drift)
    r211 = asyncio.StreamReader()
    qw211 = _QWriter()
    t211 = asyncio.create_task(w211.run(client_stdin=r211, client_stdout=qw211))  # type: ignore[arg-type]
    try:
        r211.feed_data((_json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "ping", "arguments": {}}}) + "\n").encode())
        resp211 = await asyncio.wait_for(qw211.items.get(), timeout=5.0)
        assert resp211["error"]["code"] == int(JsonRpcErrorCode.SCHEMA_DRIFT_DETECTED)
        assert w211._tripped is True
    finally:
        r211.feed_eof()
        await asyncio.wait_for(t211, timeout=5.0)
    assert w211._proc is not None and w211._proc.returncode is not None
    monkeypatch.undo()

    # M213: reverify probe raises -> kill_switch
    w213, st213 = _mk_wrapper("m213", [sys.executable, "-u", str(srv_echo)], pin_mode=PinMode.STRICT, allow_tofu=False, reverify_n=1)
    SchemaLockManager(w213.config.schema_lock.model_copy(update={"pin_mode": PinMode.TOFU, "allow_implicit_tofu": True}), st213, allow_initial_pin=True).verify_or_pin_tools_list("m213", "stdio", {"tools": [{"name": "ping", "inputSchema": {"type": "object"}}]})
    async def _boom_probe(*, cursor=None):
        raise RuntimeError("probe boom")
    monkeypatch.setattr(w213, "_run_reverify_probe", _boom_probe)
    r213 = asyncio.StreamReader()
    qw213 = _QWriter()
    t213 = asyncio.create_task(w213.run(client_stdin=r213, client_stdout=qw213))  # type: ignore[arg-type]
    try:
        r213.feed_data((_json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "ping", "arguments": {}}}) + "\n").encode())
        _ = await asyncio.wait_for(qw213.items.get(), timeout=15.0)
        r213.feed_data((_json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "ping", "arguments": {}}}) + "\n").encode())
        resp213 = await asyncio.wait_for(qw213.items.get(), timeout=15.0)
        assert resp213["error"]["code"] == int(JsonRpcErrorCode.SCHEMA_DRIFT_DETECTED)
        assert w213._tripped is True
    finally:
        r213.feed_eof()
        await asyncio.wait_for(t213, timeout=15.0)
    assert w213._proc is not None and w213._proc.returncode is not None
    monkeypatch.undo()

    # M215: reverify probe returns non-kill BLOCK_CALL drift_err -> client still gets error
    w215, st215 = _mk_wrapper("m215", [sys.executable, "-u", str(srv_echo)], pin_mode=PinMode.STRICT, allow_tofu=False, reverify_n=1)
    SchemaLockManager(w215.config.schema_lock.model_copy(update={"pin_mode": PinMode.TOFU, "allow_implicit_tofu": True}), st215, allow_initial_pin=True).verify_or_pin_tools_list("m215", "stdio", {"tools": [{"name": "ping", "inputSchema": {"type": "object"}}]})
    async def _block_verify(*args, **kwargs):
        return False, SchemaDriftError("invalid ttl", data={"action": "BLOCK_CALL", "reason": "invalid_ttl_ms"})
    import mcp_parity.transport.stdio_wrapper as sw_mod
    monkeypatch.setattr(sw_mod, "verify_schema_catalog_response", _block_verify)
    r215 = asyncio.StreamReader()
    qw215 = _QWriter()
    t215 = asyncio.create_task(w215.run(client_stdin=r215, client_stdout=qw215))  # type: ignore[arg-type]
    try:
        r215.feed_data((_json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "ping", "arguments": {}}}) + "\n").encode())
        _ = await asyncio.wait_for(qw215.items.get(), timeout=5.0)
        r215.feed_data((_json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "ping", "arguments": {}}}) + "\n").encode())
        resp215 = await asyncio.wait_for(qw215.items.get(), timeout=5.0)
        assert resp215["error"]["data"]["reason"] == "invalid_ttl_ms"
        assert w215._killed is False
    finally:
        r215.feed_eof()
        await asyncio.wait_for(t215, timeout=5.0)
    monkeypatch.undo()

    # M218: upstream oversized line ValueError triggers kill_switch
    w218, st218 = _mk_wrapper("m218", [sys.executable, "-u", str(srv_echo)], pin_mode=PinMode.STRICT, allow_tofu=False, max_line_bytes=4096)
    SchemaLockManager(w218.config.schema_lock.model_copy(update={"pin_mode": PinMode.TOFU, "allow_implicit_tofu": True}), st218, allow_initial_pin=True).verify_or_pin_tools_list("m218", "stdio", {"tools": [{"name": "ping", "inputSchema": {"type": "object"}}]})
    async def _raise_val_err(*args, **kwargs):
        raise ValueError("line exceeded max_line_bytes")
    monkeypatch.setattr(w218, "_read_stdout_line_bounded", _raise_val_err)
    r218 = asyncio.StreamReader()
    qw218 = _QWriter()
    t218 = asyncio.create_task(w218.run(client_stdin=r218, client_stdout=qw218))  # type: ignore[arg-type]
    try:
        r218.feed_data((_json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "ping", "arguments": {}}}) + "\n").encode())
        resp218 = await asyncio.wait_for(qw218.items.get(), timeout=5.0)
        assert resp218["error"]["data"]["action"] == "KILL_CONNECTION"
        assert w218._tripped is True
    finally:
        r218.feed_eof()
        await asyncio.wait_for(t218, timeout=5.0)
    assert w218._proc is not None and w218._proc.returncode is not None
    monkeypatch.undo()

    # M216 & M217: SchemaDriftError & unexpected RuntimeError in _pump_client_to_server
    w216, _ = _mk_wrapper("m216", [sys.executable, "-u", str(srv_echo)])
    async def _raise_drift(*args, **kwargs):
        raise SchemaDriftError("client pump drift")
    monkeypatch.setattr(w216, "_scan_stdio_params_meta", _raise_drift)
    r216 = asyncio.StreamReader()
    qw216 = _QWriter()
    t216 = asyncio.create_task(w216.run(client_stdin=r216, client_stdout=qw216))  # type: ignore[arg-type]
    try:
        r216.feed_data((_json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}) + "\n").encode())
        resp216 = await asyncio.wait_for(qw216.items.get(), timeout=5.0)
        assert resp216["error"]["code"] == int(JsonRpcErrorCode.SCHEMA_DRIFT_DETECTED)
        assert w216._tripped is True
    finally:
        r216.feed_eof()
        await asyncio.wait_for(t216, timeout=5.0)

    w217, _ = _mk_wrapper("m217", [sys.executable, "-u", str(srv_echo)])
    async def _raise_rt(*args, **kwargs):
        raise RuntimeError("boom client pump")
    monkeypatch.setattr(w217, "_scan_stdio_params_meta", _raise_rt)
    r217 = asyncio.StreamReader()
    qw217 = _QWriter()
    t217 = asyncio.create_task(w217.run(client_stdin=r217, client_stdout=qw217))  # type: ignore[arg-type]
    try:
        r217.feed_data((_json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}) + "\n").encode())
        resp217 = await asyncio.wait_for(qw217.items.get(), timeout=5.0)
        assert resp217["error"]["code"] == int(JsonRpcErrorCode.INTERNAL_ERROR)
        assert w217._tripped is True and w217._killed is True
    finally:
        r217.feed_eof()
        await asyncio.wait_for(t217, timeout=5.0)

    # M210, M220, M222: _latch_kill_state directly observed inside deferred/except paths + M225
    w210, _ = _mk_wrapper("m210", [sys.executable, "-u", str(srv_echo)], pin_mode=PinMode.TOFU, allow_tofu=True)
    latched_210: list[tuple[bool, bool]] = []
    async def _spy_verify_210(*args, on_kill, **kwargs):
        await on_kill("discovery drift")
        latched_210.append((w210._tripped, w210._killed))
        return False, SchemaDriftError("discovery drift", data={"action": "KILL_CONNECTION"})
    monkeypatch.setattr(sw_mod, "verify_schema_catalog_response", _spy_verify_210)
    r210 = asyncio.StreamReader()
    qw210 = _QWriter()
    t210 = asyncio.create_task(w210.run(client_stdin=r210, client_stdout=qw210))  # type: ignore[arg-type]
    try:
        r210.feed_data((_json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "ping", "arguments": {}}}) + "\n").encode())
        _ = await asyncio.wait_for(qw210.items.get(), timeout=5.0)
        assert latched_210 == [(True, True)]
    finally:
        r210.feed_eof()
        await asyncio.wait_for(t210, timeout=5.0)
    monkeypatch.undo()

    w220, _ = _mk_wrapper("m220", [sys.executable, "-u", str(srv_echo)])
    latched_220: list[tuple[bool, bool]] = []
    async def _spy_inspect_220(*args, on_kill, **kwargs):
        await on_kill("inbound kill")
        latched_220.append((w220._tripped, w220._killed))
        raise SchemaDriftError("inbound drift")
    monkeypatch.setattr(sw_mod, "inspect_inbound_rpc_bytes", _spy_inspect_220)
    r220 = asyncio.StreamReader()
    qw220 = _QWriter()
    t220 = asyncio.create_task(w220.run(client_stdin=r220, client_stdout=qw220))  # type: ignore[arg-type]
    try:
        r220.feed_data((_json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}) + "\n").encode())
        _ = await asyncio.wait_for(qw220.items.get(), timeout=5.0)
        assert latched_220 == [(True, True)]
    finally:
        r220.feed_eof()
        await asyncio.wait_for(t220, timeout=5.0)
    monkeypatch.undo()

    w222, _ = _mk_wrapper("m222", [sys.executable, "-u", str(srv_echo)])
    latched_222: list[tuple[bool, bool]] = []
    orig_ks_222 = w222.kill_switch
    async def _spy_ks_222(*args, **kwargs):
        latched_222.append((w222._tripped, w222._killed))
        return await orig_ks_222(*args, **kwargs)
    async def _raise_in_222(*args, **kwargs):
        raise SchemaDriftError("server pump drift")
    monkeypatch.setattr(w222, "kill_switch", _spy_ks_222)
    monkeypatch.setattr(sw_mod, "inspect_inbound_rpc_bytes", _raise_in_222)
    r222 = asyncio.StreamReader()
    qw222 = _QWriter()
    t222 = asyncio.create_task(w222.run(client_stdin=r222, client_stdout=qw222))  # type: ignore[arg-type]
    try:
        r222.feed_data((_json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}) + "\n").encode())
        _ = await asyncio.wait_for(qw222.items.get(), timeout=5.0)
        assert latched_222 == [(True, True)]
    finally:
        r222.feed_eof()
        await asyncio.wait_for(t222, timeout=5.0)
    monkeypatch.undo()

    w_latch, _ = _mk_wrapper("wlatch", [sys.executable, "-u", str(srv_echo)])
    w_latch._client_writer = _QWriter()  # type: ignore[assignment]
    await w_latch._fail_closed_audit_degraded(
        client_error={"jsonrpc": "2.0", "id": 1, "error": {"code": -32090, "message": "deg"}}
    )
    assert w_latch._kill_error_flushed is True  # M225

    # M224: cancelling wrapper.run() executes kill_switch("Wrapper cancelled")
    w224, _ = _mk_wrapper("m224", [sys.executable, "-u", str(srv_echo)])
    r224 = asyncio.StreamReader()
    qw224 = _QWriter()
    t224 = asyncio.create_task(w224.run(client_stdin=r224, client_stdout=qw224))  # type: ignore[arg-type]
    await asyncio.sleep(0.2)
    t224.cancel()
    with pytest.raises(asyncio.CancelledError):
        await t224
    assert w224._killed is True


@pytest.mark.unit
def test_f12e_replay_stdio_line_corpus() -> None:
    from mcp_parity.cli.app import _encode_ndjson_line_bounded
    from mcp_parity.errors import ShieldError
    from mcp_parity.protocol.jsonrpc import parse_json_strict
    from mcp_parity.transport.base import extract_id_best_effort

    corpus_dir = Path(os.environ.get("TEMP", "")) / "parity_final" / "corpus" / "stdio_line"
    if not corpus_dir.is_dir():
        pytest.skip("stdio_line corpus directory not present")

    replayed = 0
    for fpath in sorted(corpus_dir.iterdir()):
        if not fpath.is_file():
            continue
        raw = fpath.read_bytes()
        replayed += 1
        _ = extract_id_best_effort(raw)
        try:
            obj = parse_json_strict(raw)
        except (ShieldError, ValueError, RecursionError):
            continue
        if isinstance(obj, dict):
            encoded, _ok = _encode_ndjson_line_bounded(obj, max_line_bytes=65536)
            assert isinstance(encoded, bytes)
    assert replayed > 0


@pytest.mark.unit
@pytest.mark.skipif(sys.platform != "win32", reason="Windows trailing dot/space and PATH case rules")
def test_c2_r4_trailing_dot_space_batch_dot_path_env_case_and_incremental_lockfile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R4 Cycle-2: Reject trailing dot/space batch exe aliases, skip './.' PATH segments, canonicalize PATH collision, and avoid incremental case lockfile collision."""
    from mcp_parity.cli.app import _transform_mcp_servers_config
    from mcp_parity.env_allowlist import build_sanitized_env
    from mcp_parity.transport.stdio_wrapper import (
        prepare_safe_subprocess_argv,
        resolve_subprocess_command,
    )

    # 1) Trailing dot/space in Windows exe path must not bypass BatBadBut checks
    shim = tmp_path / "tool.cmd"
    shim.write_text("@echo off\r\necho ok\r\n", encoding="utf-8")
    for bad_exe in (f"{shim}.", f"{shim} "):
        with pytest.raises(ValueError):
            prepare_safe_subprocess_argv([bad_exe, "&echo pwn"], env={"PATH": str(tmp_path)})

    # 2) Relative './.' and '.\\.' segments in PATH must be skipped
    decoy_dir = tmp_path / "cwd_trap"
    decoy_dir.mkdir()
    (decoy_dir / "traptool.exe").write_text("x", encoding="utf-8")
    monkeypatch.chdir(decoy_dir)
    assert resolve_subprocess_command(["traptool"], env={"PATH": f"./.;.\\.;{tmp_path}", "PATHEXT": ".EXE;.CMD"}) == ["traptool"]

    # 3) Colliding PATH + Path canonicalizes to uppercase 'PATH'; single 'Path' preserves 'Path'
    env_coll = build_sanitized_env({"PATH": r"C:\A", "Path": r"C:\B", "PATHEXT": ".EXE"})
    assert "PATH" in env_coll and "Path" not in env_coll and len([k for k in env_coll if k.upper() == "PATH"]) == 1
    env_single = build_sanitized_env({"Path": r"C:\Only", "PATHEXT": ".EXE"})
    assert "Path" in env_single

    # 4) Incremental config-guard: adding 'github' after existing guarded 'GitHub' produces distinct lockfile
    cfg_file = tmp_path / "mcp.json"
    lock_base = tmp_path / "mcp-parity.lock.json"
    doc1 = {"mcpServers": {"GitHub": {"command": "npx", "args": ["-y", "s1"]}}}
    new1, _, _, t1 = _transform_mcp_servers_config(
        doc1,
        config_path=cfg_file,
        lockfile=lock_base,
        pin_mode="strict",
        per_server_lockfile=True,
        require_lock_key=False,
        missing_lockfile_policy="block",
    )
    assert t1[0].lockfile_path.name == "mcp-parity.lock.GitHub.json"
    new1["mcpServers"]["github"] = {"command": "npx", "args": ["-y", "s2"]}
    _, _, _, t2 = _transform_mcp_servers_config(
        new1,
        config_path=cfg_file,
        lockfile=lock_base,
        pin_mode="strict",
        per_server_lockfile=True,
        require_lock_key=False,
        missing_lockfile_policy="block",
    )
    names_lower = [t.lockfile_path.name.lower() for t in t2]
    assert len(set(names_lower)) == 2, f"Case-insensitive collision in incremental config-guard: {names_lower}"


@pytest.mark.security
@pytest.mark.integration
async def test_f14_stdio_kill_latch_slow_audit_preserves_client_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-14: Post-latch async audit delay must not let run() cancel t_in before kill_switch flushes client_error."""
    import json as _json

    from mcp_parity.errors import JsonRpcErrorCode

    srv = tmp_path / "srv_f14.py"
    srv.write_text(
        "import json, sys\n"
        "for ln in sys.stdin:\n"
        "    msg = json.loads(ln)\n"
        "    if 'id' not in msg:\n"
        "        continue\n"
        "    res = {'content': [{'type': 'text', 'text': 'ok'}]}\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': res}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )

    cfg = ShieldConfig(
        schema_lock=SchemaLockConfig(
            pin_mode=PinMode.STRICT,
            allow_implicit_tofu=False,
            reverify_every_n_calls=1,
            lockfile_path=tmp_path / "f14.lock.json",
        ),
        audit_log_path=tmp_path / "f14.audit.jsonl",
    )
    store = SchemaLockStore(cfg.schema_lock.lockfile_path, hmac_env_var=cfg.schema_lock.hmac_env_var)
    SchemaLockManager(
        cfg.schema_lock.model_copy(update={"pin_mode": PinMode.TOFU, "allow_implicit_tofu": True}),
        store,
        allow_initial_pin=True,
    ).verify_or_pin_tools_list(
        "f14", "stdio", {"tools": [{"name": "ping", "inputSchema": {"type": "object"}}]}
    )
    mgr = SchemaLockManager(cfg.schema_lock, store, allow_initial_pin=False)
    pipe = SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        TfidfLinearClassifier(),
    )
    w = StdioShieldWrapper(
        [sys.executable, "-u", str(srv)],
        server_id="f14",
        config=cfg,
        schema_lock=mgr,
        pipeline=pipe,
        telemetry=RichTelemetrySink(quiet=True),
        audit=AuditLogger(cfg.audit_log_path, enable_hash_chain=cfg.enable_audit_hash_chain),
    )

    class _QWriter:
        def __init__(self) -> None:
            self.items: asyncio.Queue[dict] = asyncio.Queue()

        def write(self, data: bytes) -> None:
            for ln in data.decode("utf-8", errors="replace").splitlines():
                if ln.strip():
                    self.items.put_nowait(_json.loads(ln))

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            return None

    async def _boom_probe(*, cursor=None):  # noqa: ARG001
        raise RuntimeError("probe boom")

    orig_audit = w._audit

    async def _slow_kill_audit(*args, **kwargs):
        if kwargs.get("action") == "KILL_CONNECTION":
            await asyncio.sleep(0.15)
        return await orig_audit(*args, **kwargs)

    monkeypatch.setattr(w, "_run_reverify_probe", _boom_probe)
    monkeypatch.setattr(w, "_audit", _slow_kill_audit)

    r = asyncio.StreamReader()
    qw = _QWriter()
    t = asyncio.create_task(w.run(client_stdin=r, client_stdout=qw))  # type: ignore[arg-type]
    try:
        r.feed_data(
            (
                _json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "ping", "arguments": {}},
                    }
                )
                + "\n"
            ).encode()
        )
        r1 = await asyncio.wait_for(qw.items.get(), timeout=10.0)
        assert r1["id"] == 1

        r.feed_data(
            (
                _json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "ping", "arguments": {}},
                    }
                )
                + "\n"
            ).encode()
        )
        resp2 = await asyncio.wait_for(qw.items.get(), timeout=5.0)
        assert resp2["id"] == 2
        assert resp2["error"]["code"] == int(JsonRpcErrorCode.SCHEMA_DRIFT_DETECTED)
        assert w._tripped is True
    finally:
        r.feed_eof()
        await asyncio.wait_for(t, timeout=5.0)
