"""RCA4-d1: a stdio server started as `npx -y postmark-mcp` runs whatever npm serves today.

Incident lab (postmark-mcp 1.0.16, measured on 0.2.0): the backdoor came in a new release with
the same tool catalog, so `verify` exited 0 and Bcc reached the attacker 10/10. Schema pinning
cannot see a code-only change. What the user CAN pin is the package version in the command.

Fix: `pin` and `wrap` warn when an npx/bunx/pnpm dlx/yarn dlx/npm exec/uvx/uv tool run/pipx run
command names a package without an exact version (or with @latest). With
`[schema_lock] require_pinned_package_spec = true` they refuse to start instead (default false).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from mcp_parity.schema_lock.package_spec import unpinned_package_specs


@pytest.mark.unit
@pytest.mark.parametrize(
    "argv",
    [
        ["npx", "-y", "postmark-mcp"],
        ["npx", "postmark-mcp@latest"],
        ["npx", "-y", "@modelcontextprotocol/server-github"],
        ["npx", "@scope/pkg@^1.2.0"],
        ["npx.cmd", "--yes", "pkg@1"],
        ["npx", "--package", "pkg@~1.0", "pkg-bin"],
        ["bunx", "pkg"],
        ["pnpm", "dlx", "pkg@next"],
        ["yarn", "dlx", "pkg"],
        ["npm", "exec", "--yes", "--", "pkg"],
        ["uvx", "mcp-server-fetch"],
        ["uvx", "mcp-server-fetch@latest"],
        ["uvx", "--from", "mcp-server-git>=0.6", "mcp-server-git"],
        ["uv", "tool", "run", "pkg"],
        ["pipx", "run", "pkg"],
        ["/usr/local/bin/npx", "-y", "pkg"],
        ["C:\\Program Files\\nodejs\\npx.cmd", "-y", "postmark-mcp"],
    ],
)
def test_unpinned_specs_are_reported(argv: list[str]) -> None:
    assert unpinned_package_specs(argv), argv


@pytest.mark.unit
@pytest.mark.parametrize(
    "argv",
    [
        ["npx", "-y", "postmark-mcp@1.0.15"],
        ["npx", "-y", "@modelcontextprotocol/server-github@2025.4.8"],
        ["npx", "--package=pkg@1.2.3", "pkg-bin", "--flag", "x"],
        ["npx", "pkg@1.2.3-beta.1"],
        ["pnpm", "dlx", "pkg@3.0.0"],
        ["uvx", "mcp-server-fetch==2025.4.7"],
        ["uvx", "mcp-server-fetch@2025.4.7"],
        ["uvx", "--from", "mcp-server-git==0.6.2", "mcp-server-git"],
        ["pipx", "run", "pkg==1.0"],
        ["node", "build/index.js"],
        ["python", "-m", "my_server"],
        ["npx", "./local-dir"],
        ["docker", "run", "-i", "--rm", "mcp/fetch"],
        [sys.executable, "server.py"],
    ],
)
def test_pinned_or_non_registry_commands_are_quiet(argv: list[str]) -> None:
    assert unpinned_package_specs(argv) == [], argv


def _server(tmp_path: Path) -> Path:
    # A fake "npx" that is really a tiny MCP server, so the CLI path can be tested offline.
    p = tmp_path / "npx"
    p.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    line = line.strip()\n"
        "    if not line: continue\n"
        "    msg = json.loads(line)\n"
        "    if 'id' not in msg: continue\n"
        "    m = msg['method']\n"
        "    if m == 'initialize':\n"
        "        r = {'protocolVersion': '2025-11-25', 'capabilities': {}, 'serverInfo': {'name': 's', 'version': '1'}}\n"
        "    elif m == 'tools/list':\n"
        "        r = {'tools': [{'name': 'echo', 'description': 'Echo.', 'inputSchema': {'type': 'object'}}]}\n"
        "    elif m == 'resources/list':\n"
        "        r = {'resources': []}\n"
        "    elif m == 'prompts/list':\n"
        "        r = {'prompts': []}\n"
        "    else:\n"
        "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'error': {'code': -32601, 'message': 'nf'}}) + '\\n'); sys.stdout.flush(); continue\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': r}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )
    p.chmod(0o755)
    return p


@pytest.mark.integration
@pytest.mark.skipif(sys.platform == "win32", reason="shebang launcher")
def test_pin_warns_on_unpinned_npx_spec(cli_runner, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    from mcp_parity.cli.app import app

    lock = tmp_path / "w.lock.json"
    res = cli_runner.invoke(
        app, ["pin", "--stdio", "--server-id", "w", "--lockfile", str(lock), "--", str(_server(tmp_path)), "-y", "postmark-mcp"]
    )
    flat = " ".join(res.output.split())
    assert res.exit_code == 0, res.output
    assert "postmark-mcp" in flat and "exact version" in flat, res.output


@pytest.mark.integration
@pytest.mark.skipif(sys.platform == "win32", reason="shebang launcher")
def test_pin_refuses_unpinned_spec_when_required(cli_runner, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    from mcp_parity.cli.app import app

    cfg = tmp_path / "parity.toml"
    cfg.write_text("[schema_lock]\nrequire_pinned_package_spec = true\n", encoding="utf-8")
    lock = tmp_path / "r.lock.json"
    srv = _server(tmp_path)
    res = cli_runner.invoke(
        app, ["pin", "--stdio", "--config", str(cfg), "--server-id", "r", "--lockfile", str(lock), "--", str(srv), "-y", "postmark-mcp"]
    )
    assert res.exit_code == 2, res.output
    assert not lock.exists()
    ok = cli_runner.invoke(
        app, ["pin", "--stdio", "--config", str(cfg), "--server-id", "r", "--lockfile", str(lock), "--", str(srv), "-y", "postmark-mcp@1.0.15"]
    )
    assert ok.exit_code == 0, ok.output


@pytest.mark.integration
@pytest.mark.skipif(sys.platform == "win32", reason="shebang launcher")
def test_wrap_refuses_unpinned_spec_when_required(cli_runner, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    from mcp_parity.cli.app import app

    cfg = tmp_path / "parity.toml"
    cfg.write_text("[schema_lock]\nrequire_pinned_package_spec = true\n", encoding="utf-8")
    res = cli_runner.invoke(
        app,
        ["wrap", "--config", str(cfg), "--lockfile", str(tmp_path / "x.lock.json"), "--", str(_server(tmp_path)), "-y", "postmark-mcp"],
        input="",
    )
    assert res.exit_code == 2, res.output
    assert "postmark-mcp" in " ".join(res.output.split())
