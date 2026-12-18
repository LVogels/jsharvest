"""Endpoint extraction: quoted paths, full URLs, HTTP client calls, template literals, GraphQL."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..models import Finding, FindingType
from ._util import Collector, has_static_extension, is_noise_host, placeholder_name

HTTP_METHODS = "get|post|put|delete|patch|head|options"

# --- literals -------------------------------------------------------------------------
_DQ = r'"(?:[^"\\\n]|\\.){0,500}"'
_SQ = r"'(?:[^'\\\n]|\\.){0,500}'"
_BT = r"`(?:[^`\\]|\\.){0,500}`"
_IDENT = r"[\w$.]+(?:\[[^\]\n]{0,30}\])*(?:\((?:[^()\n]|\([^()\n]*\)){0,80}\))?"
_TOKEN = rf"(?:{_DQ}|{_SQ}|{_BT}|{_IDENT})"
_CHAIN_RE = re.compile(rf"(?<![\w$.]){_TOKEN}(?:\s*\+\s*{_TOKEN})+")
_ARG = rf"(?P<arg>{_TOKEN}(?:\s*\+\s*{_TOKEN})*)(?=\s*[,)}}])"

# --- spec patterns --------------------------------------------------------------------
# Quoted paths. Optional `?query` is tolerated (and discarded; see params.py).
QUOTED_PATH_RE = re.compile(r"""["'`](/[a-zA-Z0-9_\-/.{}:]+)(?:\?[^"'`\s]{0,500})?["'`]""")
FULL_URL_RE = re.compile(r"""https?:(?:\\?/){2}[^\s"'`<>]+""")
TEMPLATE_RE = re.compile(r"`((?:[^`\\\n]|\\.){1,400})`")

# --- calls ----------------------------------------------------------------------------
_RECV = r"[\w$]+"
CALL_PATTERNS: list[tuple[re.Pattern[str], bool, bool]] = [
    # (regex, allow_relative, method comes from group "m" if present else from options)
    (re.compile(rf"\bfetch\(\s*{_ARG}"), True, False),
    (re.compile(rf"\baxios\s*\.\s*(?P<m>{HTTP_METHODS})\s*\(\s*{_ARG}"), True, True),
    (re.compile(rf"""\.open\(\s*["'](?P<m>[A-Za-z]+)["']\s*,\s*{_ARG}"""), True, True),
    (re.compile(rf"\$\.(?P<m>get|post|put|delete|patch|getJSON)\s*\(\s*{_ARG}"), True, True),
    (re.compile(rf"\$\.ajax\s*\(\s*{_ARG}"), True, False),
    # Generic `x.get("/api/...")`: single-letter receivers are common in minified bundles, so the
    # first argument must be unmistakably a path/URL.
    (re.compile(rf"\b{_RECV}\s*\.\s*(?P<m>{HTTP_METHODS})\s*\(\s*{_ARG}"), False, True),
]
# Config-object style: axios({url, method}), axios.request({...}), $.ajax({url, type}).
OBJECT_CALL_RE = re.compile(r"(?:\baxios(?:\s*\.\s*request)?|\$\.ajax|\bjQuery\.ajax)\s*\(\s*\{")
_URL_KEY_RE = re.compile(rf"\burl\s*:\s*{_ARG}")
_METHOD_KEY_RE = re.compile(r"""\b(?:method|type)\s*:\s*["'`]([A-Za-z]+)["'`]""")
_NEXT_CALL_RE = re.compile(r"\bfetch\(|\baxios\b|\.open\(|\$\.ajax|\$\.get|\$\.post")

_TOKEN_RE = re.compile(_TOKEN)
_PLACEHOLDER_RE = re.compile(r"\$\{([^{}]*)\}")
_LEADING_PLACEHOLDER = re.compile(r"^\{[^{}/]*\}(?=/)")
_PATH_ONLY_RE = re.compile(r"^/[a-zA-Z0-9_\-/.{}:]+$")
_REL_PATH_RE = re.compile(r"^[a-zA-Z0-9_\-./{}:]+$")

_METHOD_WHITELIST = {m.upper() for m in HTTP_METHODS.split("|")}

# --- GraphQL --------------------------------------------------------------------------
GRAPHQL_OP_RE = re.compile(
    r"""(?:(?P<q>["'`]\s*)|\b)(?P<op>query|mutation|subscription)\b[ \t]*(?P<name>[A-Za-z_]\w*)?"""
    r"""[ \t]*(?:\([^)\n]{0,300}\))?[ \t]*\{"""
)
INTROSPECTION_RE = re.compile(r"\b__schema\b|IntrospectionQuery|\b__type\s*\(")


def extract(js: str, source: str) -> list[Finding]:
    col = Collector(source, js)

    for m in QUOTED_PATH_RE.finditer(js):
        if _is_concat_fragment(js, m.start(1) - 1, m.end()):
            continue  # handled below as part of the whole `"/a/" + id + "/b"` chain
        _add_path(col, m.group(1), m.start(1))

    for m in _CHAIN_RE.finditer(js):
        if re.search(r"""["'`](?:/|https?://)""", m.group(0)):
            _add_normalized(col, _normalize_arg(m.group(0)), m.start(), None, False)

    for m in FULL_URL_RE.finditer(js):
        if _is_concat_fragment(js, m.start() - 1, m.end() + 1):
            continue  # truncated head of `"https://h/a/" + id`; the chain scan reports it whole
        url = _clean_url(m.group(0))
        if url:
            _add_url(col, url, m.start())

    for m in TEMPLATE_RE.finditer(js):
        if "${" in m.group(1):
            _add_normalized(col, _normalize_template(m.group(1)), m.start(), None, True)

    for regex, allow_rel, has_method_group in CALL_PATTERNS:
        for m in regex.finditer(js):
            method = _method(m.group("m")) if has_method_group else _nearby_method(js, m.end())
            if has_method_group and m.group("m").lower() == "getjson":
                method = "GET"
            _add_normalized(col, _normalize_arg(m.group("arg")), m.start(), method, allow_rel)

    for m in OBJECT_CALL_RE.finditer(js):
        window = _call_args(js, m.end(), depth=2)
        url_m = _URL_KEY_RE.search(window)
        if url_m:
            meth = _METHOD_KEY_RE.search(window)
            method = _method(meth.group(1)) if meth else None
            _add_normalized(col, _normalize_arg(url_m.group("arg")), m.start(), method, True)

    for m in GRAPHQL_OP_RE.finditer(js):
        if not m.group("name") and not m.group("q"):
            continue  # anonymous operations are only trusted right after a quote/backtick
        value = f"{m.group('op')} {m.group('name') or '(anonymous)'}"
        col.add(value, FindingType.GRAPHQL, m.start(), note="GraphQL operation")

    hint = INTROSPECTION_RE.search(js)
    if hint:
        col.add(
            "introspection hint",
            FindingType.GRAPHQL,
            hint.start(),
            note="__schema / IntrospectionQuery referenced",
            tags=("introspection",),
        )
    return _prefer_methods(col.results())


# --- helpers --------------------------------------------------------------------------
def _is_concat_fragment(js: str, open_quote: int, end: int) -> bool:
    """True if the string literal spanning [open_quote, end) is joined to neighbours with `+`."""
    before = js[max(0, open_quote - 40) : open_quote].rstrip()
    after = js[end : end + 40].lstrip()
    return before.endswith("+") or after.startswith("+")


def _window(js: str, start: int, size: int = 400) -> str:
    window = js[start : start + size]
    nxt = _NEXT_CALL_RE.search(window)
    return window[: nxt.start()] if nxt else window


def _call_args(js: str, pos: int, depth: int = 1, limit: int = 600) -> str:
    """Text from `pos` to the end of the enclosing call (balanced brackets, string aware)."""
    end = min(len(js), pos + limit)
    i = pos
    while i < end:
        c = js[i]
        if c in "\"'`":
            i += 1
            while i < end and js[i] != c:
                i += 2 if js[i] == "\\" else 1
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth <= 0:
                return js[pos:i]
        i += 1
    return js[pos:end]


def _nearby_method(js: str, pos: int) -> str | None:
    m = _METHOD_KEY_RE.search(_call_args(js, pos))
    return _method(m.group(1)) if m else None


def _method(raw: str) -> str | None:
    up = raw.upper()
    return up if up in _METHOD_WHITELIST else None


def _clean_url(raw: str) -> str | None:
    url = raw.replace("\\/", "/").split("\\", 1)[0].rstrip(".,;)]}'")
    return _PLACEHOLDER_RE.sub(lambda m: "{" + placeholder_name(m.group(1)) + "}", url)


def _add_url(col: Collector, url: str, offset: int, method: str | None = None) -> None:
    try:
        parts = urlsplit(url)
        host = parts.hostname
        has_userinfo = "@" in parts.netloc
    except ValueError:
        return
    if not host or has_userinfo or is_noise_host(host) or not re.fullmatch(r"[a-z0-9_.\-]+", host):
        return  # also rejects `{}`-laden or non-ASCII hosts that could confuse scope checks
    # Credentials in paths/hosts are secrets.py's business, never endpoints.txt's.
    if host == "hooks.slack.com" or re.search(r"/bot\d{6,}:", parts.path):
        return
    path = parts.path
    if len(path) < 2 or has_static_extension(path):
        return
    value = f"{parts.scheme}://{parts.netloc.lower()}{path}"
    ftype = FindingType.GRAPHQL if "graphql" in path.lower() else FindingType.ENDPOINT
    col.add(value, ftype, offset, method=method)


def _add_path(col: Collector, path: str, offset: int, method: str | None = None) -> None:
    stripped = path.strip("/")
    if len(stripped) < 3 or path.startswith("//") or has_static_extension(path):
        return
    # Numbers ("/160"), bare placeholders ("/.{x}") and 1-2 char strings are code noise.
    if re.fullmatch(r"[\d/.]+|(?:[./]|\{[^{}]*\})+", path):
        return
    if any(seg in (".", "..") for seg in path.split("/")):
        return
    ftype = FindingType.GRAPHQL if "graphql" in path.lower() else FindingType.ENDPOINT
    col.add(path, ftype, offset, method=method)


def _add_normalized(
    col: Collector, value: str | None, offset: int, method: str | None, allow_relative: bool
) -> None:
    if not value:
        return
    value = value.split("?", 1)[0].split("#", 1)[0]
    value = _LEADING_PLACEHOLDER.sub("", value)
    if value.startswith(("http://", "https://")):
        _add_url(col, value, offset, method)
    elif value.startswith("/"):
        if _PATH_ONLY_RE.match(value):
            _add_path(col, value, offset, method)
    elif (
        allow_relative
        and "/" in value
        and not value.startswith("{")
        and _REL_PATH_RE.match(value)
        and not has_static_extension(value)
        and not value.startswith(("./", "../"))
    ):
        col.add(value, FindingType.ENDPOINT, offset, method=method)


def _normalize_template(inner: str) -> str:
    """`${base}/api/users/${id}` -> `{base}/api/users/{id}` (leading base removed later)."""
    return _PLACEHOLDER_RE.sub(lambda m: "{" + placeholder_name(m.group(1)) + "}", inner)


def _normalize_arg(arg: str) -> str | None:
    """Turn `"/api/u/" + id + "/p"` or a template literal into `/api/u/{id}/p`."""
    parts: list[str] = []
    for tok in _TOKEN_RE.finditer(arg):
        text = tok.group(0)
        if text[0] in "\"'`":
            inner = text[1:-1].replace("\\/", "/")
            parts.append(_normalize_template(inner) if text[0] == "`" else inner)
        else:
            parts.append("{" + placeholder_name(text) + "}")
    value = "".join(parts)
    if not value or re.fullmatch(r"(\{[^{}]*\})+", value):
        return None
    return value


def _prefer_methods(findings: list[Finding]) -> list[Finding]:
    """Drop method-less duplicates when the same value was also seen with a method."""
    with_method = {(f.type, f.value) for f in findings if f.method}
    return [f for f in findings if f.method or (f.type, f.value) not in with_method]
