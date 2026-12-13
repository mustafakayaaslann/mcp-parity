"""Finding G (0.2.3): unpinned-package detection covers wrappers and repeated package options."""

from __future__ import annotations

import pytest

from mcp_parity.schema_lock.package_spec import unpinned_package_specs as unpinned

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["cmd", "/c", "npx", "-y", "postmark-mcp"], ["postmark-mcp"]),
        (["cmd.exe", "/c", "npx -y postmark-mcp"], ["postmark-mcp"]),
        (["sh", "-c", "npx -y postmark-mcp"], ["postmark-mcp"]),
        (["bash", "-lc", "uvx mcp-server-fetch"], ["mcp-server-fetch"]),
        (["env", "FOO=1", "npx", "-y", "postmark-mcp"], ["postmark-mcp"]),
        (["npx", "-y", "-p", "postmark-mcp@1.0.15", "-p", "postmark-helper", "postmark-mcp"], ["postmark-helper"]),
        (["npx", "--prefix", "/opt/mcp", "-y", "postmark-mcp"], ["postmark-mcp"]),
        (["uvx", "--with", "mcp-helper", "mcp-server-fetch==2025.4.7"], ["mcp-helper"]),
        (["uvx", "--with", "a==1.0,b", "mcp-server-fetch==2025.4.7"], ["b"]),
        (["uv", "tool", "run", "--with", "mcp-helper", "mcp-server-fetch==2025.4.7"], ["mcp-helper"]),
        (["uv", "run", "--with", "mcp-server-fetch", "mcp-server-fetch"], ["mcp-server-fetch"]),
        (["deno", "run", "-A", "npm:postmark-mcp"], ["npm:postmark-mcp"]),
        (["node", "/usr/lib/node_modules/npm/bin/npx-cli.js", "-y", "postmark-mcp"], ["postmark-mcp"]),
    ],
)
def test_unpinned_shapes_are_flagged(argv: list[str], expected: list[str]) -> None:
    assert unpinned(argv) == expected


@pytest.mark.parametrize(
    "argv",
    [
        ["cmd", "/c", "npx", "-y", "postmark-mcp@1.0.15"],
        ["sh", "-c", "npx -y postmark-mcp@1.0.15"],
        ["npx", "-y", "-p", "a@1.0.0", "-p", "b@2.0.0", "a"],
        ["uvx", "--with", "mcp-helper==1.2.3", "mcp-server-fetch==2025.4.7"],
        ["uv", "run", "server.py"],
        ["deno", "run", "-A", "npm:postmark-mcp@1.0.15"],
        ["deno", "run", "-A", "./server.ts"],
        ["node", "server.js"],
        ["python", "-m", "my_server"],
    ],
)
def test_pinned_or_local_commands_are_not_flagged(argv: list[str]) -> None:
    assert unpinned(argv) == []
