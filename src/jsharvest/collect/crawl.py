"""Crawler: pages -> <script src>, inline scripts, dynamic import hints, source maps.

All network access goes through `Fetcher.get`, which enforces scope; this module never
decides scope itself, it only reacts to `OutOfScope` / `FetchError`.
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urldefrag, urljoin, urlsplit

from selectolax.lexbor import LexborHTMLParser

from ..fetcher import Fetcher, FetchError, FetchResult, OutOfScope
from ..models import JsSource
from . import sourcemaps

log = logging.getLogger("jsharvest.crawl")

JS_TYPES = {"", "module", "text/javascript", "application/javascript", "application/x-javascript"}
SKIP_LINK_EXT = {
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "pdf", "zip", "gz", "css", "js", "mjs",
    "woff", "woff2", "ttf", "eot", "mp3", "mp4", "webm", "xml", "json", "map", "exe", "dmg",
}  # fmt: skip
# GET links that commonly change state: never follow them.
RISKY_LINK_RE = re.compile(r"logout|log-out|signout|sign-out|delete|remove|unsubscribe", re.I)

IMPORT_CALL_RE = re.compile(r"""\bimport\(\s*["'`]([^"'`\s]{1,300})["'`]\s*\)""")
JS_PATH_RE = re.compile(
    r"""["'`]((?:https?:)?[A-Za-z0-9_\-./~@%:]{1,200}\.m?js(?:\?[A-Za-z0-9_=&.\-%]{0,100})?)["'`]"""
)


@dataclass
class HtmlInfo:
    script_urls: list[str] = field(default_factory=list)
    inline_scripts: list[str] = field(default_factory=list)
    links: list[str] = field(default_factory=list)


@dataclass
class CrawlResult:
    sources: list[JsSource] = field(default_factory=list)
    pages: list[str] = field(default_factory=list)
    script_urls: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def parse_html(html: str, base_url: str) -> HtmlInfo:
    info = HtmlInfo()
    tree = LexborHTMLParser(html)
    base_tag = tree.css_first("base[href]")
    base = base_url
    if base_tag:
        try:
            base = urljoin(base_url, base_tag.attributes.get("href") or "")
        except ValueError:
            base = base_url

    def absolute(href: str | None) -> str | None:
        if not href:
            return None
        try:
            url = urldefrag(urljoin(base, href.strip()))[0]
            return url if urlsplit(url).scheme in ("http", "https") else None
        except ValueError:  # e.g. "http://[::1" - hostile or broken markup must not stop a run
            return None

    for node in tree.css("script"):
        attrs = node.attributes
        if attrs.get("src"):
            if (u := absolute(attrs["src"])) is not None:
                info.script_urls.append(u)
        elif (attrs.get("type") or "").strip().lower() in JS_TYPES:
            text = node.text()
            if text.strip():
                info.inline_scripts.append(text)
    for node in tree.css("link[href]"):
        rel = (node.attributes.get("rel") or "").lower()
        if (
            "modulepreload" in rel or ("preload" in rel and node.attributes.get("as") == "script")
        ) and (u := absolute(node.attributes.get("href"))) is not None:
            info.script_urls.append(u)
    for node in tree.css("a[href]"):
        if (u := absolute(node.attributes.get("href"))) is not None:
            info.links.append(u)
    return info


def find_import_hints(js: str, script_url: str) -> list[str]:
    """Candidate JS URLs from `import("./x.js")` and quoted `path/to/chunk.js` strings."""
    found: dict[str, None] = {}
    for m in IMPORT_CALL_RE.finditer(js):
        found[urljoin(script_url, m.group(1))] = None
    for m in JS_PATH_RE.finditer(js):
        cand = m.group(1)
        # A bare "moment.js" is a module name, not a URL: requesting it would only produce 404s.
        if "/" in cand:
            found[urljoin(script_url, cand)] = None
    return [u for u in found if urlsplit(u).scheme in ("http", "https")]


def _is_page_link(url: str, start: str) -> bool:
    try:
        a, b = urlsplit(url), urlsplit(start)
        if a.query:
            return False  # query-string GETs are the likeliest to be state-changing
        if (a.hostname or "").lower() != (b.hostname or "").lower() or a.port != b.port:
            return False
    except ValueError:
        return False
    ext = a.path.rsplit(".", 1)[-1].lower() if "." in a.path.rsplit("/", 1)[-1] else ""
    return ext not in SKIP_LINK_EXT and not RISKY_LINK_RE.search(a.path)


def _looks_html(res: FetchResult) -> bool:
    return "html" in res.content_type.lower() or res.text.lstrip()[:15].lower().startswith(
        ("<!doctype", "<html")
    )


async def crawl(
    fetcher: Fetcher,
    start_url: str,
    *,
    depth: int = 1,
    max_pages: int = 50,
    max_scripts: int = 300,
    follow_sourcemaps: bool = True,
) -> CrawlResult:
    result = CrawlResult()
    seen_pages = {urldefrag(start_url)[0]}
    script_urls: dict[str, None] = {}
    frontier = [start_url]

    for level in range(depth + 1):
        batch = frontier[: max(0, max_pages - len(result.pages))]
        if not batch:
            break
        fetched = await asyncio.gather(*(fetcher.get(u) for u in batch), return_exceptions=True)
        frontier = []
        for _url, res in zip(batch, fetched, strict=True):
            if isinstance(res, OutOfScope):
                continue
            if isinstance(res, FetchError):
                result.errors.append(str(res))
                continue
            if isinstance(res, Exception):
                result.errors.append(f"{type(res).__name__}: {res}")
                continue
            if isinstance(res, BaseException):
                raise res
            result.pages.append(res.final_url)
            if not _looks_html(res):
                continue
            info = parse_html(res.text, res.final_url)
            for i, code in enumerate(info.inline_scripts, 1):
                result.sources.append(JsSource(url=f"{res.final_url}#inline-{i}", content=code))
            script_urls.update(dict.fromkeys(info.script_urls))
            if level < depth:
                for link in info.links:
                    if link not in seen_pages and _is_page_link(link, res.final_url):
                        seen_pages.add(link)
                        frontier.append(link)

    result.script_urls = list(script_urls)
    scripts, errors = await collect_scripts(
        fetcher, result.script_urls, follow_sourcemaps=follow_sourcemaps, max_scripts=max_scripts
    )
    result.sources.extend(scripts)
    result.errors.extend(errors)
    return result


async def collect_scripts(
    fetcher: Fetcher,
    urls: list[str],
    *,
    follow_sourcemaps: bool = True,
    max_scripts: int = 300,
    discover_rounds: int = 2,
) -> tuple[list[JsSource], list[str]]:
    """Fetch scripts (and their source maps), then follow dynamic-import hints a few rounds."""
    seen: set[str] = set()
    sources: list[JsSource] = []
    errors: list[str] = []
    queue = list(dict.fromkeys(urls))

    for round_no in range(discover_rounds + 1):
        batch = [u for u in queue if u not in seen][: max(0, max_scripts - len(seen))]
        if not batch:
            break
        seen.update(batch)
        outcomes = await asyncio.gather(
            *(_fetch_script(fetcher, u, follow_sourcemaps) for u in batch), return_exceptions=True
        )
        queue = []
        for outcome in outcomes:
            if isinstance(outcome, OutOfScope):
                continue
            if isinstance(outcome, FetchError):
                errors.append(str(outcome))
                continue
            if isinstance(outcome, Exception):
                errors.append(f"{type(outcome).__name__}: {outcome}")
                continue
            if isinstance(outcome, BaseException):
                raise outcome
            script, extra = outcome
            if script is None:
                continue
            sources.append(script)
            sources.extend(extra)
            if round_no < discover_rounds:
                queue.extend(find_import_hints(script.content, script.url))
    return sources, errors


async def _fetch_script(
    fetcher: Fetcher, url: str, follow_sourcemaps: bool
) -> tuple[JsSource | None, list[JsSource]]:
    res = await fetcher.get(url)
    if _looks_html(res):  # SPA fallbacks answer 200 with index.html for unknown paths
        return None, []
    script = JsSource(url=res.final_url, content=res.text)
    extra: list[JsSource] = []
    if follow_sourcemaps:
        extra = await _fetch_map(fetcher, script)
    return script, extra


async def _fetch_map(fetcher: Fetcher, script: JsSource) -> list[JsSource]:
    ref = sourcemaps.find_sourcemap_ref(script.content)
    if not ref:
        return []
    inline = sourcemaps.decode_data_uri(ref)
    if inline is not None:
        return sourcemaps.parse_sourcemap(inline, f"{script.url}#inline-map")
    map_url = sourcemaps.resolve_map_url(ref, script.url)
    try:
        res = await fetcher.get(map_url)
    except (OutOfScope, FetchError) as exc:
        log.info("source map skipped: %s", exc)
        return []
    return sourcemaps.parse_sourcemap(res.text, res.final_url)
