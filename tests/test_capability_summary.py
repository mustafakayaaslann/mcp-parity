"""Heuristic capability summary printed by ``pin``.

The tool shapes below copy the names, argument names and key description
phrases of real servers pinned offline in December 2026
(@agent-infra/mcp-server-commands, @modelcontextprotocol/server-filesystem,
@playwright/mcp 0.0.87, @wonderwhy-er/desktop-commander,
@executeautomation/playwright-mcp-server, mcp-server-kubernetes).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from mcp_parity.cli.app import _display_tool_name, app
from mcp_parity.engine.capabilities import (
    Capability,
    format_capability_summary,
    summarize_capabilities,
    tool_capabilities,
)


def _tool(name: str, description: str = "", params: tuple[str, ...] = (), **annotations: bool) -> dict:
    tool: dict = {
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": {p: {"type": "string"} for p in params}},
    }
    if annotations:
        tool["annotations"] = annotations
    return tool


C = Capability

LABELLED = [
    (_tool("run_command", "Run a command on this machine", ("command", "cwd")), {C.COMMAND_EXECUTION}),
    (_tool("run_script", "Run a script", ("script", "interpreter")), {C.COMMAND_EXECUTION}),
    (_tool("start_process", "Start a new terminal process", ("command", "shell")), {C.COMMAND_EXECUTION}),
    (_tool("interact_with_process", "Send input to a running process", ("pid", "input")), {C.COMMAND_EXECUTION}),
    (_tool("exec_in_pod", "Execute a command in a Kubernetes pod", ("command", "name")), {C.COMMAND_EXECUTION}),
    (_tool("shellExec", "", ("cmd",)), {C.COMMAND_EXECUTION}),
    (_tool("write_file", "Create a new file or overwrite an existing file", ("path", "content")), {C.FILE_WRITE}),
    (_tool("edit_file", "Make line-based edits to a text file", ("path", "edits")), {C.FILE_WRITE}),
    (_tool("move_file", "Move or rename files and directories", ("source", "destination")), {C.FILE_WRITE}),
    (_tool("create_directory", "Create a new directory", ("path",)), {C.FILE_WRITE}),
    (_tool("edit_block", "Apply surgical edits to files.", ("file_path", "old_string", "new_string")), {C.FILE_WRITE}),
    (_tool("fetch", "Fetches a URL from the internet", ("url",)), {C.NETWORK_REQUEST}),
    (_tool("http_request", "", ("method",)), {C.NETWORK_REQUEST}),
    (_tool("download_page", "", ("target",)), {C.NETWORK_REQUEST}),
    (_tool("browser_navigate", "Navigate to a URL", ("url",)), {C.BROWSER_CONTROL}),
    (_tool("browser_click", "Perform click on a web page", ("element",)), {C.BROWSER_CONTROL}),
    (_tool("click", "Click an element on the page element tree (DOM)", ("selector",)), {C.BROWSER_CONTROL}),
    (
        _tool("browser_run_code_unsafe", "Run Playwright code snippet", ("code",)),
        {C.BROWSER_CONTROL, C.COMMAND_EXECUTION},
    ),
    (
        _tool("playwright_post", "Perform an HTTP POST request", ("url", "value")),
        {C.BROWSER_CONTROL, C.NETWORK_REQUEST},
    ),
    # Uploading a local file to a page reads it; it is not a file write.
    (_tool("browser_file_upload", "Upload one or multiple files", ("paths",)), {C.BROWSER_CONTROL}),
    (_tool("playwright_save_as_pdf", "Save the current page as a PDF file", ("outputPath",)), {C.BROWSER_CONTROL, C.FILE_WRITE}),
]

UNLABELLED = [
    _tool("read_file", "Read the complete contents of a file", ("path",)),
    _tool("list_directory", "Get a detailed listing of all files", ("path",)),
    _tool("create_entities", "Create multiple new entities in the knowledge graph", ("entities",)),
    _tool("delete_observations", "Delete specific observations", ("deletions",)),
    _tool("sequentialthinking", "A detailed tool for dynamic and reflective problem-solving", ("thought",)),
    _tool("get_issue", "Fetch a GitHub issue by number", ("issue_number",)),
    _tool("run_query", "Run a read-only SQL query", ("sql",)),
    _tool("echo", "Echoes back the input", ("message",)),
    _tool("search_docs", "Search the documentation", ("query",)),
]


@pytest.mark.unit
@pytest.mark.parametrize(("tool", "expected"), LABELLED, ids=[t["name"] for t, _ in LABELLED])
def test_real_world_tool_shapes_are_labelled(tool: dict, expected: set) -> None:
    assert tool_capabilities(tool) == frozenset(expected)


@pytest.mark.unit
@pytest.mark.parametrize("tool", UNLABELLED, ids=[t["name"] for t in UNLABELLED])
def test_ordinary_tools_get_no_label(tool: dict) -> None:
    assert tool_capabilities(tool) == frozenset()


@pytest.mark.unit
def test_bad_entries_are_ignored() -> None:
    assert tool_capabilities({}) == frozenset()
    assert tool_capabilities({"name": 5}) == frozenset()
    assert tool_capabilities({"name": "run_command", "inputSchema": "nope", "description": None}) == frozenset(
        {C.COMMAND_EXECUTION}
    )
    summary = summarize_capabilities({"tools": ["x", None, {"name": "run_command"}, {"name": "run_command"}]})
    assert summary.tool_count == 1


@pytest.mark.unit
def test_summary_counts_annotations_and_other_versions() -> None:
    tools_res = {
        "tools": [
            _tool("write_file", "Create a new file", ("path",), destructiveHint=True),
            _tool("save_file", "Saves a file to disk", ("path",), readOnlyHint=True),
            _tool("read_file", "Read a file", ("path",), readOnlyHint=True, destructiveHint=True),
        ]
    }
    summary = summarize_capabilities(
        tools_res,
        {"resources": [{"uri": "a"}], "resourceTemplates": [{"uriTemplate": "b/{x}"}]},
        None,
        extra_tool_lists=[{"tools": [_tool("write_file"), _tool("run_command")]}, None],
    )
    assert summary.tool_count == 4
    assert summary.other_version_tool_count == 1
    assert summary.resource_count == 1
    assert summary.resource_template_count == 1
    assert summary.prompt_count is None
    assert summary.tools_by_capability[C.FILE_WRITE] == ("save_file", "write_file")
    assert summary.tools_by_capability[C.COMMAND_EXECUTION] == ("run_command",)
    # readOnlyHint wins over destructiveHint in the spec, so read_file is not "destructive".
    assert summary.declared_destructive == ("write_file",)
    # The server's read-only claim never removes a label; the mismatch is shown.
    assert summary.declared_read_only_but_labelled == ("save_file",)

    lines = format_capability_summary(summary)
    assert lines[0] == (
        "Capability summary: 4 tools (1 only in another protocol version), 1 resources (+1 templates), "
        "prompts: not offered"
    )
    assert "  command execution (1): run_command" in lines
    assert "  file write (2): save_file, write_file" in lines
    assert any("marks 1 tool(s) as destructive: write_file" in line for line in lines)
    assert any("read-only, but" in line and "save_file" in line for line in lines)
    assert summary.as_dict()["capabilities"] == {
        "command_execution": ["run_command"],
        "file_write": ["save_file", "write_file"],
    }


@pytest.mark.unit
def test_long_lists_are_shortened_and_empty_summary_says_so() -> None:
    many = {"tools": [_tool(f"write_file_{i}") for i in range(9)]}
    lines = format_capability_summary(summarize_capabilities(many))
    assert any(line.endswith("(+3 more)") for line in lines)

    empty = format_capability_summary(summarize_capabilities({"tools": [_tool("echo")]}, {"resources": []}, {"prompts": []}))
    assert empty[0] == "Capability summary: 1 tools, 0 resources, 0 prompts"
    assert "No command execution, file write, network or browser tools recognised" in empty[1]


@pytest.mark.unit
def test_display_name_is_made_safe_for_the_console() -> None:
    assert _display_tool_name("run[bold]x[/bold]") == "run\\[bold]x\\[/bold]"
    assert _display_tool_name("a\x1b[31mb\x07\nc") == "ab c"
    assert _display_tool_name("x" * 200).endswith("...")
    assert len(_display_tool_name("x" * 200)) == 80


@pytest.mark.integration
def test_pin_prints_summary_and_keeps_exit_code(cli_runner, tmp_path: Path) -> None:
    server = tmp_path / "srv.py"
    server.write_text(
        "import json, sys\n"
        "TOOLS = [\n"
        "  {'name': 'run_command', 'description': 'Run a shell command', 'inputSchema': {'type': 'object', 'properties': {'command': {'type': 'string'}}}},\n"
        "  {'name': 'write_file', 'description': 'Write a file', 'inputSchema': {'type': 'object', 'properties': {'path': {'type': 'string'}}}, 'annotations': {'destructiveHint': True}},\n"
        "  {'name': 'echo', 'description': 'Echo text back', 'inputSchema': {'type': 'object'}},\n"
        "]\n"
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
        "        res = {'tools': TOOLS}\n"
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
    lock = tmp_path / "s.lock.json"
    result = cli_runner.invoke(
        app, ["pin", "--stdio", "--server-id", "s", "--lockfile", str(lock), "--", sys.executable, str(server)]
    )
    assert result.exit_code == 0, result.output
    out = " ".join(result.output.split())
    assert "Capability summary: 3 tools, 0 resources, 0 prompts" in out
    assert "command execution (1): run_command" in out
    assert "file write (1): write_file" in out
    assert "marks 1 tool(s) as destructive: write_file" in out
    assert lock.exists()

    quiet = cli_runner.invoke(
        app,
        ["pin", "--stdio", "--server-id", "s", "--lockfile", str(lock), "--force", "--quiet", "--", sys.executable, str(server)],
    )
    assert quiet.exit_code == 0, quiet.output
    assert "Capability summary" not in quiet.output
