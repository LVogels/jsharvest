"""report.md writer. All finding text is untrusted, so it is always rendered as inline code."""

from __future__ import annotations

import re
from datetime import UTC, datetime

from ..models import Finding, FindingType, Severity
from ..pipeline import Results

MAX_SOURCES_SHOWN = 5


def code(text: str) -> str:
    """Inline-code `text` with a fence longer than any backtick run inside it."""
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _sources(f: Finding) -> str:
    shown = [f"{s.url}:{s.line}" if s.line else s.url for s in f.sources[:MAX_SOURCES_SHOWN]]
    extra = len(f.sources) - len(shown)
    text = ", ".join(code(s) for s in shown)
    return text + (f" (+{extra} more)" if extra > 0 else "")


def to_markdown(results: Results) -> str:
    out = [
        "# jsharvest report",
        "",
        f"- Target: {code(results.target) if results.target else 'n/a (offline analysis)'}",
        f"- Generated: {datetime.now(UTC).isoformat(timespec='seconds')}",
        f"- Scripts analyzed: {results.scripts_analyzed}",
        f"- Findings: {len(results.findings)}",
        "",
        (
            "> **Secrets are UNMASKED (--raw-secrets).** "
            if results.raw_secrets
            else "> Secrets are masked. "
        )
        + "Findings are leads, not confirmed vulnerabilities; stay within the program policy.",
        "",
    ]
    for sev in (Severity.HIGH, Severity.MED, Severity.LOW):
        group = [f for f in results.findings if f.score is sev]
        if not group:
            continue
        out += [f"## {sev.value} ({len(group)})", ""]
        for ftype in FindingType:
            items = [f for f in group if f.type is ftype]
            if not items:
                continue
            out += [f"### {ftype.value} ({len(items)})", ""]
            for f in items:
                method = f"**{f.method}** " if f.method else ""
                note = f" - {f.note}" if f.note else ""
                out.append(f"- {method}{code(f.value)}{_escape_note(note)} - {_sources(f)}")
            out.append("")
    if results.out_of_scope:
        out += [f"## Out of scope (not requested) ({len(results.out_of_scope)})", ""]
        out += [f"- {code(u)}" for u in results.out_of_scope]
        out.append("")
    if results.errors:
        out += [f"## Errors ({len(results.errors)})", ""]
        out += [f"- {code(e)}" for e in results.errors]
        out.append("")
    return "\n".join(out)


def _escape_note(note: str) -> str:
    return re.sub(r"([\\`*_{}\[\]<>#|])", r"\\\1", note)
