"""Heuristic capability summary for a pinned MCP server catalog.

``pin`` used to report only "N tools". A server that runs arbitrary shell
commands or writes files pinned exactly like a calculator, because its
descriptions contain nothing malicious. This module labels the catalog with
coarse capabilities so the operator sees what they are trusting:

* ``command_execution``: runs shell commands, scripts or code
* ``file_write``: creates, changes, moves or deletes files or directories
* ``network_request``: fetches URLs or makes HTTP requests
* ``browser_control``: drives a web browser

The labels come from tool names, descriptions and argument names only. They
are information, not a verdict: nothing here blocks a tool or changes the
lockfile. Server-supplied annotations (``destructiveHint``, ``readOnlyHint``)
are reported as the server's claim and never suppress a label, because a
server can say anything about itself.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

__all__ = [
    "CAPABILITY_LABELS",
    "Capability",
    "CapabilitySummary",
    "format_capability_summary",
    "summarize_capabilities",
    "tool_capabilities",
]


class Capability(StrEnum):
    COMMAND_EXECUTION = "command_execution"
    FILE_WRITE = "file_write"
    NETWORK_REQUEST = "network_request"
    BROWSER_CONTROL = "browser_control"


CAPABILITY_LABELS: dict[Capability, str] = {
    Capability.COMMAND_EXECUTION: "command execution",
    Capability.FILE_WRITE: "file write",
    Capability.NETWORK_REQUEST: "network request",
    Capability.BROWSER_CONTROL: "browser control",
}

_MAX_DESCRIPTION_CHARS = 4000
_MAX_SCHEMA_PROPERTIES = 200
_MAX_TOOLS = 5000
_MAX_NAMES_SHOWN = 6

_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_TOKEN_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+")

# --- command execution -------------------------------------------------------
_CMD_NAME_TOKENS = frozenset(
    {
        "exec",
        "execute",
        "shell",
        "bash",
        "zsh",
        "terminal",
        "command",
        "commands",
        "cmd",
        "powershell",
        "pwsh",
        "subprocess",
        "spawn",
        "repl",
    }
)
_RUN_OBJECT_TOKENS = frozenset({"script", "code", "python", "process", "program"})
_RUN_VERB_TOKENS = frozenset({"run", "start", "launch", "interact", "eval"})
_CMD_PARAM_NAMES = frozenset({"command", "cmd", "shell_command", "script", "commandline", "command_line"})
_CMD_DESC_RE = re.compile(
    r"\b(?:shell|terminal|bash|powershell|system|os|cli)\s+commands?\b"
    r"|\barbitrary\s+(?:shell\s+|system\s+)?(?:commands?|code)\b"
    r"|\b(?:executes?|runs?|running|executing)\s+(?:an?\s+|the\s+)?(?:given\s+|provided\s+)?"
    r"(?:commands?|scripts?|programs?|processes|(?:python|javascript|node(?:\.js)?|bash)\s+(?:code|scripts?))\b"
)

# --- file write ----------------------------------------------------------------
_WRITE_VERB_TOKENS = frozenset(
    {
        "write",
        "edit",
        "create",
        "delete",
        "remove",
        "rm",
        "move",
        "mv",
        "rename",
        "mkdir",
        "append",
        "save",
        "overwrite",
        "patch",
        "copy",
        "cp",
        "touch",
        "unlink",
        "rmdir",
    }
)
_FILE_OBJECT_TOKENS = frozenset(
    {"file", "files", "directory", "directories", "dir", "folder", "folders", "path", "fs", "pdf"}
)
_WRITE_ONLY_NAMES = frozenset({"mkdir", "rmdir", "touch", "unlink"})
_PATH_PARAM_NAMES = frozenset(
    {
        "path",
        "paths",
        "file",
        "filename",
        "file_path",
        "filepath",
        "file_name",
        "destination",
        "dest",
        "target_path",
        "output_path",
        "outputpath",
        "save_path",
        "directory",
        "dir",
    }
)
_FILE_WRITE_DESC_RE = re.compile(
    r"\b(?:writes?|create|creates|overwrites?|deletes?|removes?|moves?|renames?|appends?|saves?|edits?|modif(?:y|ies))\s+"
    r"(?:\S+\s+){0,3}?(?:files?|director(?:y|ies)|folders?)\b"
)

# --- network request -----------------------------------------------------------
_NET_NAME_TOKENS = frozenset({"http", "https", "curl", "wget", "scrape", "crawl", "crawler", "webhook", "download"})
_NET_VERB_TOKENS = frozenset(
    {"fetch", "get", "request", "post", "put", "patch", "delete", "head", "call", "open", "load", "read", "search", "map", "extract"}
)
_URL_PARAM_NAMES = frozenset({"url", "urls", "uri", "href", "endpoint", "webhook_url", "base_url", "target_url"})
_NET_DESC_RE = re.compile(
    r"\b(?:http\s+requests?|https?\s+(?:get|post)\b|fetch(?:es)?\s+(?:\S+\s+){0,3}?(?:urls?|web\s*pages?|websites?|content\s+from)"
    r"|downloads?\s+(?:\S+\s+){0,3}?from|web\s+requests?|scrapes?|crawls?)"
)

# --- browser control -----------------------------------------------------------
_BROWSER_NAME_TOKENS = frozenset({"browser", "playwright", "puppeteer", "selenium", "chromium", "webdriver", "navigate"})
_BROWSER_ACTION_TOKENS = frozenset({"click", "hover", "screenshot", "tab", "tabs", "drag", "type", "fill", "select", "evaluate"})
_BROWSER_DESC_RE = re.compile(r"\b(?:browser|web\s*page|webpage|page\s+element|dom)\b")


def _name_tokens(name: str) -> frozenset[str]:
    spaced = _CAMEL_RE.sub(" ", name)
    return frozenset(t.lower() for t in _TOKEN_SPLIT_RE.split(spaced) if t)


def _param_names(schema: Any) -> frozenset[str]:
    if not isinstance(schema, Mapping):
        return frozenset()
    props = schema.get("properties")
    if not isinstance(props, Mapping):
        return frozenset()
    out: set[str] = set()
    for idx, key in enumerate(props):
        if idx >= _MAX_SCHEMA_PROPERTIES:
            break
        if isinstance(key, str):
            out.add(_CAMEL_RE.sub("_", key).lower())
    return frozenset(out)


def tool_capabilities(tool: Mapping[str, Any]) -> frozenset[Capability]:
    """Return the heuristic capabilities of one ``tools/list`` entry."""
    name = tool.get("name")
    if not isinstance(name, str) or not name:
        return frozenset()
    tokens = _name_tokens(name)
    raw_desc = tool.get("description")
    desc = raw_desc[:_MAX_DESCRIPTION_CHARS].lower() if isinstance(raw_desc, str) else ""
    params = _param_names(tool.get("inputSchema"))
    caps: set[Capability] = set()

    if (
        tokens & _CMD_NAME_TOKENS
        or (tokens & _RUN_VERB_TOKENS and tokens & _RUN_OBJECT_TOKENS)
        or (params & _CMD_PARAM_NAMES and _CMD_DESC_RE.search(desc))
        or (_CMD_DESC_RE.search(desc) and ("run" in tokens or "eval" in tokens))
    ):
        caps.add(Capability.COMMAND_EXECUTION)

    has_write_verb = bool(tokens & _WRITE_VERB_TOKENS)
    if (
        tokens & _WRITE_ONLY_NAMES
        or (has_write_verb and tokens & _FILE_OBJECT_TOKENS)
        or (has_write_verb and params & _PATH_PARAM_NAMES and _FILE_WRITE_DESC_RE.search(desc))
    ):
        caps.add(Capability.FILE_WRITE)

    if (
        tokens & _NET_NAME_TOKENS
        or (params & _URL_PARAM_NAMES and (tokens & _NET_VERB_TOKENS or _NET_DESC_RE.search(desc)))
        or (tokens & {"fetch"} and _NET_DESC_RE.search(desc))
    ):
        caps.add(Capability.NETWORK_REQUEST)

    if tokens & _BROWSER_NAME_TOKENS or (
        tokens & _BROWSER_ACTION_TOKENS and _BROWSER_DESC_RE.search(desc)
    ):
        caps.add(Capability.BROWSER_CONTROL)

    return frozenset(caps)


def _annotation_flag(tool: Mapping[str, Any], key: str) -> bool | None:
    ann = tool.get("annotations")
    if not isinstance(ann, Mapping):
        return None
    val = ann.get(key)
    return val if isinstance(val, bool) else None


@dataclass(frozen=True)
class CapabilitySummary:
    tool_count: int
    resource_count: int | None
    resource_template_count: int | None
    prompt_count: int | None
    tools_by_capability: dict[Capability, tuple[str, ...]] = field(default_factory=dict)
    declared_destructive: tuple[str, ...] = ()
    declared_read_only_but_labelled: tuple[str, ...] = ()
    other_version_tool_count: int = 0

    @property
    def capabilities(self) -> tuple[Capability, ...]:
        return tuple(c for c in Capability if self.tools_by_capability.get(c))

    def as_dict(self) -> dict[str, Any]:
        return {
            "tools": self.tool_count,
            "tools_only_in_other_protocol_versions": self.other_version_tool_count,
            "resources": self.resource_count,
            "resource_templates": self.resource_template_count,
            "prompts": self.prompt_count,
            "capabilities": {c.value: list(self.tools_by_capability.get(c, ())) for c in self.capabilities},
            "declared_destructive": list(self.declared_destructive),
            "declared_read_only_but_labelled": list(self.declared_read_only_but_labelled),
        }


def _list_len(result: Any, key: str) -> int | None:
    if not isinstance(result, Mapping):
        return None
    items = result.get(key)
    return len(items) if isinstance(items, list) else None


def summarize_capabilities(
    tools_res: Mapping[str, Any] | None,
    resources_res: Mapping[str, Any] | None = None,
    prompts_res: Mapping[str, Any] | None = None,
    *,
    extra_tool_lists: Iterable[Mapping[str, Any] | None] = (),
) -> CapabilitySummary:
    """Summarize a fetched catalog. ``extra_tool_lists`` adds tools seen in other
    protocol variants (deduplicated by name)."""
    tools: list[Mapping[str, Any]] = []
    seen: set[str] = set()
    primary_count = 0
    for idx_res, res in enumerate((tools_res, *tuple(extra_tool_lists))):
        items = res.get("tools") if isinstance(res, Mapping) else None
        if isinstance(items, list):
            for item in items:
                if len(tools) >= _MAX_TOOLS:
                    break
                if not isinstance(item, Mapping):
                    continue
                name = item.get("name")
                if not isinstance(name, str) or name in seen:
                    continue
                seen.add(name)
                tools.append(item)
        if idx_res == 0:
            primary_count = len(tools)

    by_cap: dict[Capability, list[str]] = {c: [] for c in Capability}
    destructive: list[str] = []
    ro_labelled: list[str] = []
    for tool in tools:
        name = str(tool["name"])
        caps = tool_capabilities(tool)
        for cap in caps:
            by_cap[cap].append(name)
        if _annotation_flag(tool, "destructiveHint") is True and _annotation_flag(tool, "readOnlyHint") is not True:
            destructive.append(name)
        if Capability.FILE_WRITE in caps and _annotation_flag(tool, "readOnlyHint") is True:
            ro_labelled.append(name)

    return CapabilitySummary(
        tool_count=len(tools),
        resource_count=_list_len(resources_res, "resources"),
        resource_template_count=_list_len(resources_res, "resourceTemplates"),
        prompt_count=_list_len(prompts_res, "prompts"),
        tools_by_capability={c: tuple(sorted(v)) for c, v in by_cap.items() if v},
        declared_destructive=tuple(sorted(destructive)),
        declared_read_only_but_labelled=tuple(sorted(ro_labelled)),
        other_version_tool_count=len(tools) - primary_count,
    )


def _names(names: Sequence[str], clean: Any) -> str:
    shown = ", ".join(clean(n) for n in names[:_MAX_NAMES_SHOWN])
    if len(names) > _MAX_NAMES_SHOWN:
        shown += f" (+{len(names) - _MAX_NAMES_SHOWN} more)"
    return shown


def format_capability_summary(
    summary: CapabilitySummary,
    *,
    clean_name: Any = None,
) -> list[str]:
    """Plain-text lines for the CLI. ``clean_name`` makes a server-supplied tool
    name safe to print (strip control characters, escape markup)."""

    def _ident(value: str) -> str:
        return value

    clean = clean_name or _ident

    def _count(n: int | None, word: str) -> str:
        if n is None:
            return f"{word}: not offered"
        return f"{n} {word}"

    head = f"Capability summary: {summary.tool_count} tools"
    if summary.other_version_tool_count:
        head += f" ({summary.other_version_tool_count} only in another protocol version)"
    head += f", {_count(summary.resource_count, 'resources')}"
    if summary.resource_template_count:
        head += f" (+{summary.resource_template_count} templates)"
    head += f", {_count(summary.prompt_count, 'prompts')}"
    lines = [head]
    caps = summary.capabilities
    if not caps:
        lines.append("  No command execution, file write, network or browser tools recognised.")
    for cap in caps:
        names = summary.tools_by_capability[cap]
        lines.append(f"  {CAPABILITY_LABELS[cap]} ({len(names)}): {_names(names, clean)}")
    if summary.declared_destructive:
        lines.append(
            f"  The server marks {len(summary.declared_destructive)} tool(s) as destructive: "
            f"{_names(summary.declared_destructive, clean)}"
        )
    if summary.declared_read_only_but_labelled:
        lines.append(
            "  The server marks these as read-only, but their names or descriptions suggest otherwise: "
            f"{_names(summary.declared_read_only_but_labelled, clean)}"
        )
    lines.append("  Based on tool names, descriptions and argument names only; information, not a verdict.")
    return lines
