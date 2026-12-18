"""Severity scoring. HIGH/MED/LOW rules follow the project spec (see README)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .models import Finding, FindingType, Severity

_HIGH_SEGMENT_RE = re.compile(r"^_*(?:admin|administrator|internal|debug|actuator)_*(?:[-_.].*)?$")
_VERSION_SEGMENT_RE = re.compile(r"^v\d+$")
_OBJECT_ID_RE = re.compile(r"^(?:\{[^{}]*\}|:[A-Za-z_]\w*|\d+|[0-9a-f]{8}-[0-9a-f-]{27})$", re.I)
_UPLOAD_EXPORT_RE = re.compile(r"upload|export", re.I)


@dataclass
class ScoreContext:
    introspection_hint: bool = False  # some JS references __schema / IntrospectionQuery
    known_hosts: set[str] = field(default_factory=set)  # hosts the run already knew about


def build_context(findings: Iterable[Finding], known_hosts: Iterable[str] = ()) -> ScoreContext:
    ctx = ScoreContext(known_hosts={h.lower() for h in known_hosts})
    ctx.introspection_hint = any("introspection" in f.tags for f in findings)
    return ctx


def _segments(value: str) -> list[str]:
    path = urlsplit(value).path if "://" in value else value
    return [s.lower() for s in path.split("/") if s]


def score(f: Finding, ctx: ScoreContext) -> Severity:
    if f.type is FindingType.SECRET:
        if "public-by-design" in f.tags or "documented-example" in f.tags:
            return Severity.LOW
        return Severity.MED if "test-key" in f.tags else Severity.HIGH
    if f.type is FindingType.IP:
        return Severity.HIGH
    if f.type is FindingType.BUCKET:
        return Severity.MED
    if f.type in (FindingType.HOST, FindingType.SUBDOMAIN, FindingType.THIRD_PARTY):
        if "internal" in f.tags:
            return Severity.HIGH
        host = f.value.lower().split(":")[0]
        if f.type is FindingType.SUBDOMAIN and host not in ctx.known_hosts:
            return Severity.MED
        return Severity.LOW
    if f.type in (FindingType.ENDPOINT, FindingType.GRAPHQL):
        segs = _segments(f.value)
        is_location = f.value.startswith(("/", "http://", "https://"))
        if is_location and "graphql" in f.value.lower() and ctx.introspection_hint:
            return Severity.HIGH
        if any(_HIGH_SEGMENT_RE.match(s) for s in segs):
            return Severity.HIGH
        if any(_UPLOAD_EXPORT_RE.search(s) for s in segs):
            return Severity.MED
        for i, seg in enumerate(segs):
            if _VERSION_SEGMENT_RE.match(seg) and any(
                _OBJECT_ID_RE.match(s) for s in segs[i + 1 :]
            ):
                return Severity.MED
    return Severity.LOW


def score_all(findings: list[Finding], known_hosts: Iterable[str] = ()) -> None:
    ctx = build_context(findings, known_hosts)
    for f in findings:
        f.score = score(f, ctx)
