"""A failed stdio schema probe shows the tail of the server's stderr.

Before this change ``mcp-parity pin --stdio`` against a server that died on
start-up (for example a missing access token) printed only
"Connection lost" or "failed both ... schema probes", so the operator could
not see why.
"""

from __future__ import annotations

import asyncio
import asyncio.base_subprocess
import sys
from pathlib import Path

import pytest

from mcp_parity.cli.app import (
    _STDIO_STDERR_MAX_LINES,
    _STDIO_STDERR_TAIL_BYTES,
    _format_stdio_stderr_tail,
    app,
)

_FAKE_SECRET = "sk-ant-api03-" + "q7Zp2Lx9Vb4Nc8Rt1Wy6Hd3Kf5Jm0Gs"

_GOOD_SERVER_BODY = (
    "import json, sys\n"
    "for line in sys.stdin:\n"
    "    msg = json.loads(line)\n"
    "    if 'id' not in msg:\n"
    "        continue\n"
    "    m = msg.get('method')\n"
    "    if m == 'initialize':\n"
    "        res = {'protocolVersion': '2025-11-25', 'capabilities': {}, 'serverInfo': {'name': 's', 'version': '1'}}\n"
    "    elif m == 'server/discover':\n"
    "        res = {'protocolVersion': '2026-07-28', 'capabilities': {}, 'serverInfo': {'name': 's', 'version': '1'}}\n"
    "    elif m == 'tools/list':\n"
    "        res = {'tools': [{'name': 'echo', 'description': 'Echo text back.', 'inputSchema': {'type': 'object'}}]}\n"
    "    elif m == 'resources/list':\n"
    "        res = {'resources': []}\n"
    "    elif m == 'prompts/list':\n"
    "        res = {'prompts': []}\n"
    "    else:\n"
    "        res = {}\n"
    "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': res}) + '\\n')\n"
    "    sys.stdout.flush()\n"
)


def _write(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


def _pin(cli_runner, tmp_path: Path, server: Path, *extra: str):
    return cli_runner.invoke(
        app,
        [
            "pin",
            "--stdio",
            "--server-id",
            "srv",
            "--lockfile",
            str(tmp_path / "srv.lock.json"),
            *extra,
            "--",
            sys.executable,
            str(server),
        ],
    )


@pytest.mark.integration
def test_server_that_exits_on_start_shows_its_stderr_and_exit_code(cli_runner, tmp_path: Path) -> None:
    server = _write(
        tmp_path,
        "dies.py",
        "import sys\n"
        "sys.stderr.write('Error: SUPABASE_ACCESS_TOKEN is not set. Pass --access-token.\\n')\n"
        f"sys.stderr.write('debug token={_FAKE_SECRET}\\n')\n"
        "sys.exit(3)\n",
    )
    result = _pin(cli_runner, tmp_path, server)
    assert result.exit_code == 4, result.output
    out = " ".join(result.output.split())
    assert "SUPABASE_ACCESS_TOKEN is not set" in out
    assert "exited on its own with code 3" in out
    assert "Server stderr (last 2 lines)" in out
    assert _FAKE_SECRET not in result.output
    assert "[REDACTED" in result.output
    assert not (tmp_path / "srv.lock.json").exists()


@pytest.mark.integration
def test_exit_code_shown_when_the_loop_learns_it_late(cli_runner, tmp_path: Path, monkeypatch) -> None:
    # On Windows the Proactor loop is told about a child's exit by a wait
    # callback that can still be queued after stdout has hit EOF. Delay that
    # notification on every platform so the probe must not decide too early
    # that it stopped the server itself.
    original = asyncio.base_subprocess.BaseSubprocessTransport._process_exited

    def _late(self, returncode):
        asyncio.get_running_loop().call_later(0.05, original, self, returncode)

    monkeypatch.setattr(asyncio.base_subprocess.BaseSubprocessTransport, "_process_exited", _late)
    server = _write(
        tmp_path,
        "dies_late.py",
        "import sys\nsys.stderr.write('Error: TOKEN_X is not set.\\n')\nsys.exit(3)\n",
    )
    result = _pin(cli_runner, tmp_path, server)
    assert result.exit_code == 4, result.output
    out = " ".join(result.output.split())
    assert "exited on its own with code 3" in out
    assert "TOKEN_X is not set" in out


@pytest.mark.integration
def test_silent_hanging_server_gets_tail_after_timeout(cli_runner, tmp_path: Path) -> None:
    server = _write(
        tmp_path,
        "hangs.py",
        "import sys, time\n"
        "sys.stderr.write('waiting for network: could not reach api.example.invalid\\n')\n"
        "sys.stderr.flush()\n"
        "time.sleep(60)\n",
    )
    cfg = _write(tmp_path, "cfg.toml", "upstream_timeout_seconds = 1.0\n")
    result = _pin(cli_runner, tmp_path, server, "--config", str(cfg))
    assert result.exit_code == 4, result.output
    out = " ".join(result.output.split())
    assert "could not reach api.example.invalid" in out
    # The probe stopped the server, so no "exited on its own" line.
    assert "exited on its own" not in out


@pytest.mark.integration
def test_passed_secret_env_value_is_redacted(cli_runner, tmp_path: Path, monkeypatch) -> None:
    secret = "plainvalue-Abc123-not-a-known-format"
    monkeypatch.setenv("DEMO_ACCESS_TOKEN", secret)
    server = _write(
        tmp_path,
        "echoes.py",
        "import os, sys\n"
        "sys.stderr.write('rejected token ' + os.environ.get('DEMO_ACCESS_TOKEN', '<unset>') + '\\n')\n"
        "sys.exit(1)\n",
    )
    result = _pin(cli_runner, tmp_path, server, "--pass-env", "DEMO_ACCESS_TOKEN")
    assert result.exit_code == 4, result.output
    assert secret not in result.output
    assert "[REDACTED:ENV]" in result.output


@pytest.mark.integration
def test_chatty_stderr_does_not_stall_a_working_server(cli_runner, tmp_path: Path) -> None:
    # 1 MiB of stderr before answering. The stderr reader must keep up (and keep
    # only a bounded tail) without delaying or breaking a working probe.
    server = _write(
        tmp_path,
        "chatty.py",
        "import sys\n"
        "sys.stderr.write(('x' * 1023 + '\\n') * 1024)\n"
        "sys.stderr.flush()\n" + _GOOD_SERVER_BODY,
    )
    result = _pin(cli_runner, tmp_path, server)
    assert result.exit_code == 0, result.output
    assert "Server stderr" not in result.output
    assert (tmp_path / "srv.lock.json").exists()


@pytest.mark.unit
def test_formatter_strips_terminal_controls_and_keeps_last_lines() -> None:
    lines = [f"line {i}" for i in range(40)]
    tail = ("\x1b[31mred\x1b[0m [bold]markup[/bold]\x07\n" + "\n".join(lines) + "\n").encode()
    out = _format_stdio_stderr_tail({"tail": tail})
    assert out[0] == f"Server stderr (last {_STDIO_STDERR_MAX_LINES} lines):"
    assert out[-1] == "  line 39"
    assert len(out) == 1 + _STDIO_STDERR_MAX_LINES
    joined = "\n".join(out)
    assert "\x1b" not in joined
    assert "\x07" not in joined

    short = _format_stdio_stderr_tail({"tail": b"\x1b[31mred\x1b[0m [bold]x[/bold]\x07\r\n"})
    # Markup is left as text here; the CLI escapes it before printing.
    assert short == ["Server stderr (last 1 line):", "  red [bold]x[/bold]"]


@pytest.mark.unit
def test_formatter_drops_cut_first_line_and_handles_empty() -> None:
    assert _format_stdio_stderr_tail(None) == []
    assert _format_stdio_stderr_tail({}) == []
    assert _format_stdio_stderr_tail({"returncode": 2}) == ["Server process exited on its own with code 2."]
    tail = (b"y" * (_STDIO_STDERR_TAIL_BYTES - 10)) + b"\nlast line\n"
    out = _format_stdio_stderr_tail({"tail": tail})
    assert out == ["Server stderr (last 1 line):", "  last line"]


@pytest.mark.unit
def test_formatter_redacts_urls_and_given_values() -> None:
    tail = b"GET https://user:hunter22@api.example.com/v1?key=abcdef123456 failed\nvalue supersecretvalue\n"
    out = "\n".join(_format_stdio_stderr_tail({"tail": tail}, secret_values=("supersecretvalue", "short")))
    assert "hunter22" not in out
    assert "abcdef123456" not in out
    assert "supersecretvalue" not in out
    assert "[REDACTED:ENV]" in out
