"""Burp-style sitemap export (best effort `<items>` XML) built from resolved endpoints."""

from __future__ import annotations

import base64
from urllib.parse import urljoin, urlsplit
from xml.sax.saxutils import escape

from ..models import Finding, FindingType
from ..scope import Scope

_PLACEHOLDER_FILL = "1"


def resolve_urls(
    findings: list[Finding], base_urls: list[str], scope: Scope | None
) -> list[tuple[str, str]]:
    """Join endpoint paths onto base URLs. Out-of-scope results are dropped, never suggested."""
    out: dict[tuple[str, str], None] = {}
    for f in findings:
        if f.type not in (FindingType.ENDPOINT, FindingType.GRAPHQL):
            continue
        candidates: list[str]
        if f.value.startswith(("http://", "https://")):
            candidates = [f.value]
            if scope is None and urlsplit(f.value).hostname not in {
                urlsplit(b).hostname for b in base_urls
            }:
                continue  # without a scope file only the base hosts are suggested
        elif f.value.startswith("/"):
            candidates = [urljoin(b, f.value) for b in base_urls]
        else:
            continue
        for url in candidates:
            url = url.replace("{", "").replace("}", "")  # {id} -> id; scope-check what we emit
            if scope is not None and not scope.matches(url):
                continue
            out[(f.method or "GET", url)] = None
    return list(out)


def burp_sitemap(resolved: list[tuple[str, str]]) -> str:
    lines = ['<?xml version="1.0"?>', "<items>"]
    for method, url in resolved:
        concrete = url
        try:
            parts = urlsplit(concrete)
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            continue
        path = parts.path or "/"
        request = f"{method} {path} HTTP/1.1\r\nHost: {parts.netloc}\r\n\r\n"
        lines.append(
            "  <item>"
            f"<url>{escape(concrete)}</url>"
            f'<host ip="">{escape(parts.hostname or "")}</host>'
            f"<port>{port}</port><protocol>{escape(parts.scheme)}</protocol>"
            f"<method>{escape(method)}</method><path>{escape(path)}</path>"
            f'<request base64="true">{base64.b64encode(request.encode()).decode()}</request>'
            "<status></status><responselength></responselength></item>"
        )
    lines.append("</items>")
    return "\n".join(lines) + "\n"
