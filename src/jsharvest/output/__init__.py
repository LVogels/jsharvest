"""Output writers: table, JSON, txt, Burp sitemap, Markdown."""

from __future__ import annotations

from pathlib import Path

from ..pipeline import Results
from ..scope import Scope
from .burp import burp_sitemap, resolve_urls
from .json_out import to_json
from .markdown import to_markdown
from .table import render_table
from .txt import endpoints_txt, urls_txt

__all__ = ["render_table", "write_all"]


def write_all(out_dir: Path, results: Results, scope: Scope | None = None) -> list[Path]:
    """Write endpoints.txt, findings.json, report.md (+ urls.txt, burp-sitemap.xml).

    The last two are only written when the URLs are resolvable.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    def put(name: str, text: str) -> None:
        path = out_dir / name
        path.write_text(text, encoding="utf-8")
        written.append(path)

    put("endpoints.txt", endpoints_txt(results.findings, scope))
    put("findings.json", to_json(results))
    put("report.md", to_markdown(results))
    resolved = resolve_urls(results.findings, results.base_urls, scope)
    if resolved:
        put("urls.txt", urls_txt(resolved))
        put("burp-sitemap.xml", burp_sitemap(resolved))
    return written
