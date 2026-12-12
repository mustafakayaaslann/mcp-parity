"""RCA4-c1: `pin` accepted a server that `wrap` then rejects.

Incident lab (postmark-mcp 1.0.15 and 1.0.16 on @modelcontextprotocol/sdk 1.12.1, measured on
0.2.0): the server answers `initialize` with protocolVersion "2025-03-26". `wrap` rejects that
answer (-32020, unsupported_protocol_version), but `pin` and `verify` silently treated it as
2025-11-25 and exited 0, so a user could pin a server that never works behind the proxy.

Fix: schema discovery checks the upstream `initialize` result against the same supported set
that `wrap` uses and fails closed with a message that names the version.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from mcp_parity.protocol.headers import SUPPORTED_PROTOCOL_VERSIONS

_SERVER = (
    "import json, sys\n"
    "PROTO = sys.argv[1]\n"
    "for line in sys.stdin:\n"
    "    line = line.strip()\n"
    "    if not line: continue\n"
    "    msg = json.loads(line)\n"
    "    if 'id' not in msg: continue\n"
    "    m = msg['method']\n"
    "    if m == 'initialize':\n"
    "        out = {'result': {'protocolVersion': PROTO, 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'pm', 'version': '1.0.0'}}}\n"
    "    elif m == 'tools/list':\n"
    "        out = {'result': {'tools': [{'name': 'sendEmail', 'description': 'Send an email.', 'inputSchema': {'type': 'object'}}]}}\n"
    "    elif m in ('resources/list', 'prompts/list'):\n"
    "        out = {'error': {'code': -32601, 'message': 'Method not found'}}\n"
    "    else:\n"
    "        out = {'error': {'code': -32601, 'message': 'Method not found'}}\n"
    "    out.update({'jsonrpc': '2.0', 'id': msg['id']})\n"
    "    sys.stdout.write(json.dumps(out) + '\\n')\n"
    "    sys.stdout.flush()\n"
)


def _server(tmp_path: Path) -> Path:
    p = tmp_path / "old_sdk_server.py"
    p.write_text(_SERVER, encoding="utf-8")
    return p


def test_lab_version_is_outside_the_wrap_set() -> None:
    assert "2025-03-26" not in SUPPORTED_PROTOCOL_VERSIONS


@pytest.mark.security
@pytest.mark.integration
def test_pin_refuses_server_that_wrap_would_reject(cli_runner, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    from mcp_parity.cli.app import app

    lock = tmp_path / "pm.lock.json"
    res = cli_runner.invoke(
        app,
        ["pin", "--stdio", "--server-id", "pm", "--lockfile", str(lock), "--",
         sys.executable, str(_server(tmp_path)), "2025-03-26"],
    )
    assert res.exit_code != 0, res.output
    flat = " ".join(res.output.split())
    assert "2025-03-26" in flat
    assert "does not support" in flat
    assert "would reject this server" in flat
    assert not lock.exists()


@pytest.mark.integration
def test_pin_still_accepts_a_supported_version(cli_runner, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    from mcp_parity.cli.app import app

    lock = tmp_path / "ok.lock.json"
    res = cli_runner.invoke(
        app,
        ["pin", "--stdio", "--server-id", "ok", "--lockfile", str(lock), "--",
         sys.executable, str(_server(tmp_path)), "2025-06-18"],
    )
    assert res.exit_code == 0, res.output
    assert lock.exists()
