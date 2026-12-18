"""findings.json writer."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from .. import __version__
from ..pipeline import Results


def to_json(results: Results) -> str:
    counts: dict[str, int] = {}
    for f in results.findings:
        counts[f.score.value] = counts.get(f.score.value, 0) + 1
    doc = {
        "tool": "jsharvest",
        "version": __version__,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "target": results.target,
        "stats": {
            "scripts_analyzed": results.scripts_analyzed,
            "findings": len(results.findings),
            "by_score": counts,
        },
        "findings": [f.model_dump(mode="json") for f in results.findings],
        "out_of_scope_urls": results.out_of_scope,
        "errors": results.errors,
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
