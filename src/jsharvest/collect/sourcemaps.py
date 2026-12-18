"""Source map discovery and parsing (`//# sourceMappingURL=` -> `sourcesContent`)."""

from __future__ import annotations

import base64
import binascii
import json
import logging
from typing import Any
from urllib.parse import unquote, urljoin

from ..models import JsSource

log = logging.getLogger("jsharvest.sourcemaps")

MAX_MAP_BYTES = 50_000_000
_MARKER = "sourceMappingURL="


def find_sourcemap_ref(js: str) -> str | None:
    """Return the value of the last `//# sourceMappingURL=` comment, if any."""
    idx = js.rfind(_MARKER)
    if idx == -1:
        return None
    line_start = js.rfind("\n", 0, idx) + 1
    prefix = js[line_start:idx].strip()
    if not prefix.endswith(("//#", "//@", "/*#", "/*@")):
        return None
    before = prefix[:-3].rstrip()
    if before and before[-1] not in ";})],":  # marker inside a string literal, not a comment
        return None
    rest = js[idx + len(_MARKER) :]
    end = len(rest)
    for i, ch in enumerate(rest):
        if ch.isspace() or rest.startswith("*/", i):
            end = i
            break
    ref = rest[:end].strip()
    return ref or None


def decode_data_uri(ref: str) -> str | None:
    """Decode an inline `data:application/json;base64,...` source map."""
    if not ref.startswith("data:"):
        return None
    header, _, payload = ref.partition(",")
    try:
        if ";base64" in header:
            return base64.b64decode(payload, validate=False).decode("utf-8", errors="replace")
        return unquote(payload)
    except (binascii.Error, ValueError):
        return None


def resolve_map_url(ref: str, script_url: str) -> str:
    return urljoin(script_url, ref)


def is_vendor(name: str) -> bool:
    lowered = name.replace("\\", "/").lower()
    return (
        "node_modules/" in lowered
        or "/webpack/bootstrap" in lowered
        or lowered.endswith("webpack/runtime")
    )


def parse_sourcemap(text: str, map_label: str, *, include_vendor: bool = False) -> list[JsSource]:
    """Extract `sourcesContent` entries as JsSources labelled `map_label!original/path`."""
    if text.startswith(")]}'"):
        text = text.split("\n", 1)[-1]
    try:
        data = json.loads(text)
    except ValueError:
        log.warning("source map is not valid JSON: %s", map_label)
        return []
    return list(_walk(data, map_label, include_vendor, depth=0))


def _walk(data: Any, label: str, include_vendor: bool, depth: int) -> list[JsSource]:
    if not isinstance(data, dict) or depth > 3:
        return []
    out: list[JsSource] = []
    for section in data.get("sections") or []:  # index maps
        if isinstance(section, dict):
            out.extend(_walk(section.get("map"), label, include_vendor, depth + 1))
    sources = data.get("sources") or []
    contents = data.get("sourcesContent") or []
    for name, content in zip(sources, contents, strict=False):
        if not isinstance(name, str) or not isinstance(content, str) or not content.strip():
            continue
        if not include_vendor and is_vendor(name):
            continue
        out.append(JsSource(url=f"{label}!{name}", content=content, beautify=False))
    return out
