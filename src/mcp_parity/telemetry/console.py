"""Stderr-only Rich console sink for live security telemetry and schema drift diffs."""

from __future__ import annotations

import difflib
import re
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

if TYPE_CHECKING:
    from mcp_parity.engine.models import EngineVerdict
    from mcp_parity.schema_lock.manager import DriftItem


def _attr_or_key(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


_UNESCAPED_LBRACKET_RE = re.compile(r"(?<!\\)\[")


def _safe_markup(value: Any) -> str:
    """Escape Rich markup brackets without double-escaping already-escaped brackets."""
    text = "" if value is None else str(value)
    return _UNESCAPED_LBRACKET_RE.sub(r"\\[", text)


def _short_hash(value: str | None) -> str:
    if not value:
        return "-"
    return f"{value[:16]}..." if len(value) > 16 else value


class RichTelemetrySink:
    """Renders Rich tables/panels strictly to sys.stderr so stdio stdout remains pure JSON-RPC."""

    def __init__(self, *, quiet: bool = False, no_color: bool = False) -> None:
        # CRITICAL: stderr=True is mandatory; sys.stdout MUST NEVER be written to.
        self.console = Console(stderr=True, no_color=no_color, quiet=quiet)

    def render_startup_banner(self, mode: str, target: str, pin_mode: str) -> None:
        """Render startup configuration banner to stderr."""
        body = Text()
        body.append("Mode: ", style="bold cyan")
        body.append(f"{mode}\n")
        body.append("Target: ", style="bold cyan")
        body.append(f"{target}\n")
        body.append("Pin Mode: ", style="bold cyan")
        body.append(pin_mode)
        self.console.print(Panel(body, title="[bold green]mcp-parity active[/bold green]", border_style="green"))

    def render_schema_drift_diff(self, server_id: str, drifts: Sequence[DriftItem | dict[str, Any]]) -> None:
        """Render changed fields and line-by-line diff previews for schema drift events to stderr."""
        if drifts and all(str(_attr_or_key(item, "field", "")) == "unpinned" for item in drifts):
            hints = [
                str(prev).strip()
                for item in drifts
                if (prev := _attr_or_key(item, "actual_preview")) is not None and str(prev).strip()
            ]
            body = Text()
            body.append(f"Server '{server_id}' is not pinned in strict mode.\n")
            if hints:
                body.append("Run the explicit pin command before wrapping:\n  ", style="yellow")
                body.append(hints[0], style="bold white")
            else:
                body.append(
                    f"Run 'mcp-parity pin --server-id {server_id} <target>' before wrapping.",
                    style="yellow",
                )
            self.console.print(
                Panel(
                    body,
                    title=f"[bold yellow]Setup Required: Server Not Pinned ({_safe_markup(server_id)})[/bold yellow]",
                    border_style="yellow",
                )
            )
            return

        table = Table(
            title=f"Schema Drift Detected: {_safe_markup(server_id)}",
            show_lines=True,
            border_style="red",
        )
        table.add_column("Kind", style="bold yellow")
        table.add_column("Name", style="bold white")
        table.add_column("Changed Field", style="cyan")
        table.add_column("Expected SHA-256", style="green")
        table.add_column("Actual SHA-256", style="red")

        diff_blocks: list[str] = []
        for item in drifts:
            kind = str(_attr_or_key(item, "kind", "unknown"))
            name = str(_attr_or_key(item, "name", "-"))
            fld = str(_attr_or_key(item, "field", "-"))
            exp_hash = _short_hash(_attr_or_key(item, "expected_sha256"))
            act_hash = _short_hash(_attr_or_key(item, "actual_sha256"))
            table.add_row(
                _safe_markup(kind),
                _safe_markup(name),
                _safe_markup(fld),
                _safe_markup(exp_hash),
                _safe_markup(act_hash),
            )

            exp_prev = _attr_or_key(item, "expected_preview")
            act_prev = _attr_or_key(item, "actual_preview")
            if exp_prev is not None or act_prev is not None:
                exp_lines = (exp_prev or "").splitlines()
                act_lines = (act_prev or "").splitlines()
                udiff = list(
                    difflib.unified_diff(
                        exp_lines,
                        act_lines,
                        fromfile=f"pinned/{name}.{fld}",
                        tofile=f"observed/{name}.{fld}",
                        lineterm="",
                    )
                )
                if udiff:
                    diff_blocks.append("\n".join(udiff))
                else:
                    diff_blocks.append(f"--- pinned/{name}.{fld}\n- {exp_prev!r}\n+ {act_prev!r}")

        self.console.print(table)
        if diff_blocks:
            diff_text = Text("\n\n".join(diff_blocks))
            self.console.print(
                Panel(
                    diff_text,
                    title=f"[bold red]Diff Preview ({_safe_markup(server_id)})[/bold red]",
                    border_style="red",
                )
            )

    def render_verdict_alert(self, server_id: str, verdict: EngineVerdict | dict[str, Any]) -> None:
        """Render a security verdict alert panel and findings table to stderr."""
        action = str(_attr_or_key(verdict, "action", "UNKNOWN"))
        if hasattr(_attr_or_key(verdict, "action"), "value"):
            action = str(_attr_or_key(verdict, "action").value)
        risk_score = float(_attr_or_key(verdict, "risk_score", 0.0) or 0.0)
        error_code = _attr_or_key(verdict, "blocked_error_code")
        latency_ms = float(_attr_or_key(verdict, "latency_ms", 0.0) or 0.0)
        findings = _attr_or_key(verdict, "findings", []) or []

        border = "red" if action in {"BLOCK_CALL", "KILL_CONNECTION"} else "yellow"
        summary = Table.grid(padding=(0, 2))
        summary.add_row("Server:", _safe_markup(server_id))
        summary.add_row("Action:", _safe_markup(action))
        summary.add_row("Risk Score:", f"{risk_score:.3f}")
        if error_code is not None:
            summary.add_row("JSON-RPC Code:", _safe_markup(error_code))
        summary.add_row("Latency:", f"{latency_ms:.2f} ms")

        self.console.print(
            Panel(
                summary,
                title=f"[bold {border}]mcp-parity Verdict: {_safe_markup(action)}[/bold {border}]",
                border_style=border,
            )
        )

        if findings:
            ftable = Table(show_header=True, border_style=border)
            ftable.add_column("Rule ID", style="bold")
            ftable.add_column("Category")
            ftable.add_column("Weight", justify="right")
            ftable.add_column("View")
            ftable.add_column("Snippet")
            for f in findings:
                cat = _attr_or_key(f, "category", "")
                if hasattr(cat, "value"):
                    cat = str(cat.value)
                ftable.add_row(
                    _safe_markup(_attr_or_key(f, "rule_id", "")),
                    _safe_markup(cat),
                    f"{float(_attr_or_key(f, 'weight', 0.0) or 0.0):.2f}",
                    _safe_markup(_attr_or_key(f, "matched_view", "")),
                    _safe_markup(str(_attr_or_key(f, "snippet", ""))[:80]),
                )
            self.console.print(ftable)


__all__ = ["RichTelemetrySink"]
