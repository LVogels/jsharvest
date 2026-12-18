"""Plain-text outputs: one entry per line, ready for ffuf / httpx."""

from __future__ import annotations

from ..models import Finding, FindingType
from ..scope import Scope

ENDPOINT_TYPES = (FindingType.ENDPOINT, FindingType.GRAPHQL)


def endpoints_txt(findings: list[Finding], scope: Scope | None = None) -> str:
    """Unique endpoint paths / URLs, most interesting first. Placeholders stay as `{id}`."""
    seen: dict[str, None] = {}
    for f in findings:  # findings arrive sorted by score
        if f.type not in ENDPOINT_TYPES or "/" not in f.value:
            continue
        if (
            scope is not None
            and f.value.startswith(("http://", "https://"))
            and not scope.matches(f.value)
        ):
            continue  # never suggest out-of-scope targets for fuzzing
        seen[f.value] = None
    return "".join(f"{v}\n" for v in seen)


def urls_txt(resolved: list[tuple[str, str]]) -> str:
    """`resolved` is a list of (method, absolute_url); one unique URL per line."""
    return "".join(f"{u}\n" for u in dict.fromkeys(url for _, url in resolved))
