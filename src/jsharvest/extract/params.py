"""Parameter extraction: query-string names and JSON/body keys. Names only, never values."""

from __future__ import annotations

import re

from ..models import Finding, FindingType
from ._util import Collector

_STRING_RE = re.compile(
    r"""\"(?:[^"\\\n]|\\.){1,600}\"|'(?:[^'\\\n]|\\.){1,600}'|`(?:[^`\\\n]|\\.){1,600}`"""
)
_QPARAM_RE = re.compile(r"[?&]([A-Za-z_][A-Za-z0-9_\-.\[\]]{0,60})=")
_BODY_START_RE = re.compile(r"JSON\.stringify\(\s*(?=\{)|\bparams\s*:\s*(?=\{)|\bdata\s*:\s*(?=\{)")
_NET_CONTEXT_RE = re.compile(r"axios|ajax|\.post\(|\.put\(|\.patch\(|\.request\(|fetch\(|\$http")
_IDENT_START = re.compile(r"[A-Za-z_$]")
_IDENT = re.compile(r"[A-Za-z_$][\w$-]*")
MAX_OBJECT_SCAN = 2000


def extract(js: str, source: str) -> list[Finding]:
    col = Collector(source, js)

    for m in _STRING_RE.finditer(js):
        s = m.group(0)[1:-1]
        if "=" not in s:
            continue
        looks_like_url = "?" in s and ("/" in s or s.startswith("?"))
        if not (s[0] in "?&" or looks_like_url):
            continue
        for pm in _QPARAM_RE.finditer(s):
            col.add(pm.group(1), FindingType.PARAM, m.start(), note="query", tags=("query",))

    for m in _BODY_START_RE.finditer(js):
        text = m.group(0)
        if text.startswith("data") and not _NET_CONTEXT_RE.search(
            js[max(0, m.start() - 300) : m.start()]
        ):
            continue
        kind = "body" if "JSON" in text or text.startswith("data") else "query"
        for key in object_keys(js, m.end()):
            col.add(key, FindingType.PARAM, m.start(), note=kind, tags=(kind,))
    return col.results()


def object_keys(text: str, brace_pos: int) -> list[str]:
    """Top-level keys of the object literal whose `{` is at `brace_pos`.

    A small string-aware scanner; bounded so malformed input cannot make it run away.
    """
    keys: list[str] = []
    depth = 0
    expect_key = False
    i = brace_pos
    end = min(len(text), brace_pos + MAX_OBJECT_SCAN)
    while i < end:
        c = text[i]
        if c in "\"'`":
            j = i + 1
            while j < end and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            if depth == 1 and expect_key:
                name = text[i + 1 : j]
                k = j + 1
                while k < end and text[k].isspace():
                    k += 1
                if k < end and text[k] == ":" and name and len(name) <= 60 and "\n" not in name:
                    keys.append(name)
                expect_key = False
            i = j + 1
            continue
        if c in "{[(":
            depth += 1
            if depth == 1:
                expect_key = True
        elif c in "}])":
            depth -= 1
            if depth <= 0:
                break
        elif c == "," and depth == 1:
            expect_key = True
        elif depth == 1 and expect_key and not c.isspace():
            if _IDENT_START.match(c):
                im = _IDENT.match(text, i)
                assert im is not None
                k = im.end()
                while k < end and text[k].isspace():
                    k += 1
                if k < end and text[k] in ":,}":  # `key:` or shorthand `{a, b}`
                    keys.append(im.group(0))
                expect_key = False
                i = im.end()
                continue
            expect_key = False  # spread, computed key, number...
        i += 1
    return keys
