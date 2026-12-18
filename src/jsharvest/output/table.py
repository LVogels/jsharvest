"""Rich table output."""

from __future__ import annotations

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from ..models import Finding, Severity
from ..pipeline import Results

_STYLE = {Severity.HIGH: "bold red", Severity.MED: "yellow", Severity.LOW: "dim"}


def _source(f: Finding) -> str:
    first = f.sources[0]
    name = first.url.rsplit("/", 1)[-1] or first.url
    where = f"{name}:{first.line}" if first.line else name
    extra = f" +{len(f.sources) - 1}" if len(f.sources) > 1 else ""
    return escape(where + extra)


def render_table(results: Results, console: Console, limit: int = 100) -> None:
    table = Table(title=f"jsharvest: {len(results.findings)} findings", show_lines=False)
    for col in ("Score", "Type", "Method", "Value", "Source"):
        table.add_column(col, overflow="fold" if col == "Value" else "ellipsis")
    for f in results.findings[:limit]:
        style = _STYLE[f.score]
        # Values come from remote JS: escape so they cannot inject rich markup.
        table.add_row(
            f"[{style}]{f.score.value}[/]",
            f.type.value,
            f.method or "",
            escape(f.value),
            _source(f),
        )
    console.print(table)
    hidden = len(results.findings) - limit
    if hidden > 0:
        console.print(f"[dim]... {hidden} more; see findings.json (use -o DIR)[/dim]")
