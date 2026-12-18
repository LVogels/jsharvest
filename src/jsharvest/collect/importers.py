"""Offline importers: a folder of JS, a HAR export, Burp XML, or a URL list."""

from __future__ import annotations

import base64
import json
import logging
import os
import zlib
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit

from defusedxml import ElementTree

from ..models import JsSource
from . import sourcemaps
from .crawl import parse_html

log = logging.getLogger("jsharvest.importers")

MAX_FILE_BYTES = 25_000_000
JS_EXTS = {".js", ".mjs", ".cjs", ".jsx"}
HTML_EXTS = {".html", ".htm"}
SKIP_DIRS = {"node_modules", ".git", ".jsharvest-cache"}


def _is_js_mime(mime: str) -> bool:
    mime = mime.lower()
    return "javascript" in mime or "ecmascript" in mime


def _strip_query(url: str) -> str:
    """Drop query/fragment: they often carry tokens and must not reach reports."""
    parts = urlsplit(url)
    return url if not parts.scheme else parts._replace(query="", fragment="").geturl()


def _from_text(url: str, text: str, mime: str = "") -> Iterator[JsSource]:
    """Classify a response/body by URL and MIME type and yield analyzable sources."""
    url = _strip_query(url)
    path = urlsplit(url).path.lower() if "://" in url else url.lower()
    if path.endswith(".map"):
        yield from sourcemaps.parse_sourcemap(text, url)
    elif _is_js_mime(mime) or path.endswith((".js", ".mjs", ".cjs", ".jsx")):
        yield JsSource(url=url, content=text)
    elif "html" in mime.lower() or path.endswith((".html", ".htm")):
        for i, code in enumerate(
            parse_html(text, url if "://" in url else "http://local/").inline_scripts, 1
        ):
            yield JsSource(url=f"{url}#inline-{i}", content=code)


def from_folder(root: str | Path) -> Iterator[JsSource]:
    root = Path(root)
    if not root.is_dir():
        raise FileNotFoundError(f"not a directory: {root}")
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath, name)
            suffix = path.suffix.lower()
            if suffix not in JS_EXTS | HTML_EXTS and suffix != ".map":
                continue
            if (
                path.is_symlink() or not path.is_file()
            ):  # never read outside the folder the user pointed us at
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    log.warning("skipping %s: larger than %d bytes", path, MAX_FILE_BYTES)
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                log.warning("cannot read %s: %s", path, exc)
                continue
            try:
                yield from _from_text(str(path), text)
            except ValueError as exc:  # one hostile file must not discard the rest of the folder
                log.warning("skipping %s: %s", path, exc)


def from_har(path: str | Path) -> Iterator[JsSource]:
    data = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, dict) or not isinstance(data.get("log"), dict):
        raise ValueError("not a HAR file (missing 'log' object)")
    for entry in data["log"].get("entries") or []:
        if not isinstance(entry, dict):
            continue
        url = (entry.get("request") or {}).get("url", "")
        content = (entry.get("response") or {}).get("content") or {}
        text = content.get("text")
        if not text or not isinstance(text, str) or not isinstance(url, str):
            continue
        if content.get("encoding") == "base64":
            try:
                text = base64.b64decode(text).decode("utf-8", errors="replace")
            except ValueError:
                continue
        try:
            yield from _from_text(url, text, content.get("mimeType") or "")
        except ValueError as exc:
            log.warning("skipping %s: %s", url, exc)


def _decompress_limited(data: bytes, limit: int = MAX_FILE_BYTES) -> bytes:
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = dec.decompress(data, limit)
    if dec.unconsumed_tail:
        raise ValueError("decompressed body exceeds size limit")
    return out


def from_burp_xml(path: str | Path) -> Iterator[JsSource]:
    try:
        tree = ElementTree.parse(str(path))
    except ElementTree.ParseError as exc:
        raise ValueError(f"malformed Burp XML: {exc}") from exc
    for item in tree.getroot().iter("item"):
        url = (item.findtext("url") or "").strip()
        resp = item.find("response")
        if resp is None or not resp.text:
            continue
        raw = base64.b64decode(resp.text) if resp.get("base64") == "true" else resp.text.encode()
        head, sep, body = raw.partition(b"\r\n\r\n")
        if not sep:
            head, sep, body = raw.partition(b"\n\n")
        headers = head.decode("latin-1").lower()
        if "content-encoding: gzip" in headers:
            try:
                body = _decompress_limited(body)
            except (OSError, ValueError, zlib.error):
                continue
        mime = item.findtext("mimetype") or ""
        yield from _from_text(url, body.decode("utf-8", errors="replace"), mime)


def read_url_list(path: str | Path) -> list[str]:
    urls: list[str] = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and urlsplit(line).scheme in ("http", "https"):
            urls.append(line)
    return list(dict.fromkeys(urls))
