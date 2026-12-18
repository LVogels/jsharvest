"""Helpers shared by extractors."""

from __future__ import annotations

import re
from bisect import bisect_right

from ..models import Finding, FindingType

NOISE_HOSTS = {
    "w3.org",
    "www.w3.org",
    "schemas.xmlsoap.org",
    "schemas.openxmlformats.org",
    "schemas.microsoft.com",
    "json-schema.org",
    "ogp.me",
    "purl.org",
    "www.sitemaps.org",
    "reactjs.org",
    "react.dev",
    "fb.me",
    "ns.adobe.com",
    "creativecommons.org",
    "www.apache.org",
    "opensource.org",
    "xmlpull.org",
}

STATIC_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "bmp", "tif", "tiff",
    "woff", "woff2", "ttf", "eot", "otf",
    "css", "scss", "less", "map",
    "mp3", "mp4", "webm", "ogg", "wav", "mov", "avi",
    "pdf", "zip", "gz", "tgz", "js", "mjs",
}  # fmt: skip


def is_noise_host(host: str) -> bool:
    host = host.lower()
    return host in NOISE_HOSTS or any(host.endswith("." + h) for h in NOISE_HOSTS)


def has_static_extension(path: str) -> bool:
    last = path.rsplit("/", 1)[-1]
    if "." not in last:
        return False
    return last.rsplit(".", 1)[-1].lower() in STATIC_EXTENSIONS


class LineIndex:
    """Maps character offsets to 1-based line numbers."""

    def __init__(self, text: str) -> None:
        starts = [0]
        pos = text.find("\n")
        while pos != -1:
            starts.append(pos + 1)
            pos = text.find("\n", pos + 1)
        self._starts = starts

    def line(self, offset: int) -> int:
        return bisect_right(self._starts, offset)


class Collector:
    """Collects findings for one file, keeping only the first occurrence of each."""

    def __init__(self, source: str, js: str) -> None:
        self.source = source
        self.lines = LineIndex(js)
        self._seen: dict[tuple[FindingType, str, str | None, str | None], Finding] = {}

    def add(
        self,
        value: str,
        type: FindingType,
        offset: int,
        *,
        method: str | None = None,
        note: str | None = None,
        tags: tuple[str, ...] = (),
        fingerprint: str | None = None,
    ) -> None:
        key = (type, value, method, fingerprint)
        if key in self._seen:
            return
        self._seen[key] = Finding.make(
            value,
            type,
            self.source,
            self.lines.line(offset),
            method=method,
            note=note,
            tags=tags,
            fingerprint=fingerprint,
        )

    def results(self) -> list[Finding]:
        return list(self._seen.values())


_IDENT_RE = re.compile(r"[A-Za-z_$][\w$]*")


def placeholder_name(expr: str) -> str:
    """Name for a `${expr}` placeholder: the last identifier, or 'param' if it is unhelpful.

    `user.id` -> `id`, `encodeURIComponent(postId)` -> `postId`, minified `e` -> `param`.
    """
    expr = expr.strip()
    call = re.search(r"\(([^()]*)\)$", expr)
    if call:
        expr = call.group(1).strip() or expr[: call.start()]
    idents = _IDENT_RE.findall(expr)
    name = idents[-1] if idents else ""
    if len(name) < 2 or name == "arguments":
        return "param"
    return name.replace("$", "_")
