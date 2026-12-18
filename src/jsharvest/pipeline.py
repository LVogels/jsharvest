"""Analysis pipeline: beautify -> extract -> merge -> classify hosts -> score."""

from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import jsbeautifier

from .extract import endpoints, hosts, params, secrets
from .models import Finding, FindingType, JsSource, Source
from .scope import Scope
from .scoring import score_all

log = logging.getLogger("jsharvest.pipeline")

MAX_BEAUTIFY_BYTES = 5_000_000
MINIFIED_AVG_LINE = 200  # average chars per line above which code is treated as minified
MINIFIED_MAX_LINE = 300  # ...or any single line longer than this


@dataclass
class Results:
    findings: list[Finding] = field(default_factory=list)
    scripts_analyzed: int = 0
    out_of_scope: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    target: str | None = None
    base_urls: list[str] = field(default_factory=list)
    raw_secrets: bool = False


def beautify(js: str) -> str:
    """Unminify so reported line numbers are meaningful. Falls back to the input on failure."""
    if len(js) > MAX_BEAUTIFY_BYTES:
        return js
    longest = max((len(line) for line in js.split("\n")), default=0)
    if len(js) / (js.count("\n") + 1) <= MINIFIED_AVG_LINE and longest <= MINIFIED_MAX_LINE:
        return js  # already readable; keep original line numbers
    try:
        return jsbeautifier.beautify(js)
    except Exception:  # noqa: BLE001 - the beautifier is third-party; never let it kill a run
        log.warning("beautifier failed; analyzing raw source")
        return js


def analyze_source(src: JsSource, *, raw_secrets: bool = False) -> list[Finding]:
    js = beautify(src.content) if src.beautify else src.content
    found: list[Finding] = []
    found += [
        f
        for f in endpoints.extract(js, src.url)
        if raw_secrets or not secrets.looks_secret(f.value)
    ]
    found += params.extract(js, src.url)
    found += hosts.extract(js, src.url)
    found += secrets.extract(js, src.url, raw=raw_secrets)
    return found


def merge(findings: Iterable[Finding]) -> list[Finding]:
    """De-duplicate across files by (type, value, method), keeping every source."""
    merged: dict[tuple[FindingType, str, str | None, str | None], Finding] = {}
    for f in findings:
        existing = merged.get(f.key)
        if existing is None:
            merged[f.key] = f.model_copy(deep=True)
            continue
        known = set(existing.sources)
        existing.sources.extend(s for s in f.sources if s not in known)
        existing.tags = sorted(set(existing.tags) | set(f.tags))
    # A method-less sighting is redundant once the same value was seen with a method.
    with_method = {(f.type, f.value) for f in merged.values() if f.method}
    out: list[Finding] = []
    pending: dict[tuple[FindingType, str], list[Source]] = {}
    for f in merged.values():
        if f.method is None and (f.type, f.value) in with_method:
            pending[(f.type, f.value)] = f.sources
        else:
            out.append(f)
    for f in out:
        for s in pending.get((f.type, f.value), []):
            if s not in f.sources:
                f.sources.append(s)
    return out


def classify_hosts(findings: list[Finding], scope: Scope | None) -> None:
    """Split HOST findings into in-scope subdomains vs third parties (needs a scope)."""
    if scope is None:
        return
    for f in findings:
        if f.type is not FindingType.HOST:
            continue
        status = scope.host_status(f.value)
        if status == "in":
            f.type = FindingType.SUBDOMAIN
        else:
            f.type = FindingType.THIRD_PARTY
            if status == "excluded":
                f.tags = sorted({*f.tags, "excluded"})


_TYPE_ORDER = {t: i for i, t in enumerate(FindingType)}


def analyze(
    sources: Iterable[JsSource],
    *,
    scope: Scope | None = None,
    raw_secrets: bool = False,
    known_hosts: Iterable[str] = (),
) -> Results:
    results = Results(raw_secrets=raw_secrets)
    known = {h.lower() for h in known_hosts}
    collected: list[Finding] = []
    for src in sources:
        results.scripts_analyzed += 1
        if src.url.startswith(("http://", "https://")):
            known.add((urlsplit(src.url).hostname or "").lower())
        collected.extend(analyze_source(src, raw_secrets=raw_secrets))
    findings = merge(collected)
    classify_hosts(findings, scope)
    score_all(findings, known)
    findings.sort(key=lambda f: (f.score.rank, _TYPE_ORDER[f.type], f.value, f.method or ""))
    results.findings = findings
    return results
