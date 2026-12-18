"""jsharvest command line interface."""

from __future__ import annotations

import asyncio
import logging
import re
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

import typer
from rich.console import Console
from rich.logging import RichHandler

from . import __version__
from .collect import importers
from .collect.crawl import collect_scripts
from .collect.crawl import crawl as run_crawl
from .fetcher import DEFAULT_UA, Fetcher
from .models import JsSource, sanitize
from .output import render_table, write_all
from .pipeline import Results
from .pipeline import analyze as run_analyze
from .scope import Scope, ScopeError

app = typer.Typer(
    help="JavaScript recon for AUTHORIZED web testing. Read the program policy first.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()
err = Console(stderr=True)

_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")

ScopeOpt = Annotated[
    Path, typer.Option("--scope", help="Scope file (e.g. *.example.com, !blog.example.com).")
]
OutOpt = Annotated[
    Path | None,
    typer.Option("-o", "--output", help="Write endpoints.txt, findings.json, report.md here."),
]
RawOpt = Annotated[
    bool, typer.Option("--raw-secrets", help="Disable secret masking (use with care).")
]
VerboseOpt = Annotated[bool, typer.Option("-v", "--verbose", help="Log requests and refused URLs.")]


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.INFO if verbose else logging.WARNING,
        format="%(message)s",
        handlers=[RichHandler(console=err, show_path=False, markup=False)],
        force=True,
    )


def _load_scope(path: Path) -> Scope:
    try:
        return Scope.from_file(path)
    except (OSError, ScopeError) as exc:
        err.print(f"[red]scope error:[/red] {exc}")
        raise typer.Exit(2) from exc


def _parse_headers(raw: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in raw:
        name, sep, value = item.partition(":")
        name, value = name.strip(), value.strip()
        if not sep or not _HEADER_NAME_RE.match(name) or re.search(r"[\r\n]", value):
            raise typer.BadParameter(f"invalid header {item!r}; expected 'Name: value'")
        headers[name] = value
    return headers


def _warn_raw(raw: bool) -> None:
    if raw:
        err.print(
            "[yellow]warning:[/yellow] --raw-secrets: secrets will appear UNMASKED in all output."
        )


def _finish(results: Results, out: Path | None, scope: Scope | None) -> None:
    render_table(results, console)
    if out is not None:
        for path in write_all(out, results, scope):
            console.print(f"wrote {path}")
    if results.out_of_scope:
        console.print(
            f"[dim]{len(results.out_of_scope)} out-of-scope URLs were NOT requested.[/dim]"
        )


@app.callback()
def main(
    version: Annotated[bool, typer.Option("--version", is_eager=True)] = False,
) -> None:
    if version:
        console.print(f"jsharvest {__version__}")
        raise typer.Exit()


@app.command()
def crawl(
    url: Annotated[str, typer.Argument(help="Start URL; must be in scope.")],
    scope_file: ScopeOpt,
    rate: Annotated[float, typer.Option(min=0.01, help="Requests per second.")] = 5.0,
    concurrency: Annotated[int, typer.Option(min=1, help="Parallel requests.")] = 5,
    header: Annotated[
        list[str] | None, typer.Option("-H", "--header", help='e.g. "X-Bug-Bounty: handle"')
    ] = None,
    depth: Annotated[int, typer.Option(min=0, help="Link depth from the start page.")] = 1,
    sourcemaps: Annotated[bool, typer.Option("--sourcemaps/--no-sourcemaps")] = True,
    max_pages: Annotated[int, typer.Option(min=1)] = 50,
    max_scripts: Annotated[int, typer.Option(min=1)] = 300,
    cache_dir: Annotated[Path, typer.Option(help="Response cache directory.")] = Path(
        ".jsharvest-cache"
    ),
    no_cache: Annotated[bool, typer.Option("--no-cache")] = False,
    user_agent: Annotated[str, typer.Option(help="User-Agent header.")] = DEFAULT_UA,
    output: OutOpt = None,
    raw_secrets: RawOpt = False,
    verbose: VerboseOpt = False,
) -> None:
    """Crawl URL (in scope only), collect its JavaScript and analyze it."""
    _setup_logging(verbose)
    scope = _load_scope(scope_file)
    headers = _parse_headers(header or [])
    if not scope.matches(url):
        err.print(f"[red]start URL is not in scope:[/red] {url}")
        raise typer.Exit(2)
    _warn_raw(raw_secrets)

    async def run() -> tuple[Results, list[str]]:
        async with Fetcher(
            scope,
            rate=rate,
            concurrency=concurrency,
            headers=headers,
            cache_dir=None if no_cache else cache_dir,
            user_agent=user_agent,
        ) as fetcher:
            crawled = await run_crawl(
                fetcher,
                url,
                depth=depth,
                max_pages=max_pages,
                max_scripts=max_scripts,
                follow_sourcemaps=sourcemaps,
            )
            known = {
                urlsplit(u).hostname or "" for u in [url, *crawled.pages, *crawled.script_urls]
            }
            results = run_analyze(
                crawled.sources, scope=scope, raw_secrets=raw_secrets, known_hosts=known
            )
            results.errors = [sanitize(e) for e in crawled.errors]
            results.out_of_scope = [sanitize(u) for u in fetcher.out_of_scope]
            return results, crawled.errors

    results, _ = asyncio.run(run())
    results.target = url
    parts = urlsplit(url)
    results.base_urls = [f"{parts.scheme}://{parts.netloc}"]
    _finish(results, output, scope)


@app.command()
def analyze(
    folder: Annotated[Path | None, typer.Argument(help="Folder of .js/.map/.html files.")] = None,
    har: Annotated[Path | None, typer.Option(help="HAR export.")] = None,
    burp: Annotated[Path | None, typer.Option(help="Burp XML export (Save items).")] = None,
    urls: Annotated[
        Path | None, typer.Option(help="File of JS URLs to fetch (needs --scope).")
    ] = None,
    scope_file: Annotated[
        Path | None, typer.Option("--scope", help="Scope file; required with --urls.")
    ] = None,
    base_url: Annotated[
        list[str] | None, typer.Option(help="Base URL(s) to resolve paths for urls.txt / Burp.")
    ] = None,
    rate: Annotated[float, typer.Option(min=0.01)] = 5.0,
    concurrency: Annotated[int, typer.Option(min=1)] = 5,
    header: Annotated[list[str] | None, typer.Option("-H", "--header")] = None,
    sourcemaps: Annotated[bool, typer.Option("--sourcemaps/--no-sourcemaps")] = True,
    cache_dir: Annotated[Path, typer.Option()] = Path(".jsharvest-cache"),
    no_cache: Annotated[bool, typer.Option("--no-cache")] = False,
    output: OutOpt = None,
    raw_secrets: RawOpt = False,
    verbose: VerboseOpt = False,
) -> None:
    """Analyze local JS (folder, HAR, Burp XML) or a list of JS URLs. Offline except --urls."""
    _setup_logging(verbose)
    chosen = [x for x in (folder, har, burp, urls) if x is not None]
    if len(chosen) != 1:
        err.print("[red]give exactly one of: FOLDER, --har, --burp, --urls[/red]")
        raise typer.Exit(2)
    scope = _load_scope(scope_file) if scope_file else None
    if urls is not None and scope is None:
        err.print("[red]--urls fetches over the network and requires --scope[/red]")
        raise typer.Exit(2)
    for b in base_url or []:
        if urlsplit(b).scheme not in ("http", "https") or not urlsplit(b).hostname:
            raise typer.BadParameter(f"invalid --base-url {b!r}")
    _warn_raw(raw_secrets)

    out_of_scope: list[str] = []
    errors: list[str] = []
    try:
        sources: list[JsSource]
        if folder is not None:
            sources = list(importers.from_folder(folder))
        elif har is not None:
            sources = list(importers.from_har(har))
        elif burp is not None:
            sources = list(importers.from_burp_xml(burp))
        else:
            assert urls is not None and scope is not None
            headers = _parse_headers(header or [])

            async def fetch_all() -> list[JsSource]:
                async with Fetcher(
                    scope,
                    rate=rate,
                    concurrency=concurrency,
                    headers=headers,
                    cache_dir=None if no_cache else cache_dir,
                ) as fetcher:
                    srcs, errs = await collect_scripts(
                        fetcher,
                        importers.read_url_list(urls),
                        follow_sourcemaps=sourcemaps,
                        discover_rounds=0,
                    )
                    errors.extend(errs)
                    out_of_scope.extend(fetcher.out_of_scope)
                    return srcs

            sources = asyncio.run(fetch_all())
    except (OSError, ValueError, RecursionError) as exc:
        err.print(f"[red]cannot read input:[/red] {exc}")
        raise typer.Exit(2) from exc

    results = run_analyze(sources, scope=scope, raw_secrets=raw_secrets)
    results.out_of_scope = [sanitize(u) for u in out_of_scope]
    results.errors = [sanitize(e) for e in errors]
    results.base_urls = list(base_url or [])
    _finish(results, output, scope)


if __name__ == "__main__":  # pragma: no cover
    app()
