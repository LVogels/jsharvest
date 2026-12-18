"""Core data models shared by collectors, extractors, scoring and output."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

from pydantic import BaseModel, Field, field_validator

# Everything below is untrusted (it comes from remote JavaScript). Strip control characters
# so values can never smuggle terminal escape sequences or newlines into reports.
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
MAX_VALUE_LEN = 2000


def sanitize(text: str, limit: int = MAX_VALUE_LEN) -> str:
    return _CONTROL_CHARS.sub("", text)[:limit]


class Severity(str, Enum):  # noqa: UP042 - keep str mixin for stable str()
    HIGH = "HIGH"
    MED = "MED"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        return {"HIGH": 0, "MED": 1, "LOW": 2}[self.value]


class FindingType(str, Enum):  # noqa: UP042 - keep str mixin for stable str()
    ENDPOINT = "endpoint"
    GRAPHQL = "graphql"
    PARAM = "param"
    HOST = "host"  # host seen, scope unknown
    SUBDOMAIN = "subdomain"  # in-scope host
    THIRD_PARTY = "third_party"
    BUCKET = "bucket"
    IP = "ip"
    SECRET = "secret"  # noqa: S105 - enum member name, not a password


class Source(BaseModel, frozen=True):
    url: str
    line: int | None = None  # line in the beautified source

    @field_validator("url")
    @classmethod
    def _clean_url(cls, v: str) -> str:
        return sanitize(v)


class Finding(BaseModel):
    value: str
    type: FindingType
    method: str | None = None
    score: Severity = Severity.LOW
    note: str | None = None
    tags: list[str] = Field(default_factory=list)
    # Secrets only: truncated SHA-256 of the raw value. Distinguishes different secrets that
    # mask to the same string, without revealing anything useful about the secret itself.
    fingerprint: str | None = None
    sources: list[Source] = Field(default_factory=list)

    @field_validator("value")
    @classmethod
    def _clean_value(cls, v: str) -> str:
        return sanitize(v)

    @field_validator("note")
    @classmethod
    def _clean_note(cls, v: str | None) -> str | None:
        return None if v is None else sanitize(v, 300)

    @field_validator("method")
    @classmethod
    def _clean_method(cls, v: str | None) -> str | None:
        return None if v is None else sanitize(v, 16).upper()

    @property
    def key(self) -> tuple[FindingType, str, str | None, str | None]:
        return (self.type, self.value, self.method, self.fingerprint)

    @classmethod
    def make(
        cls,
        value: str,
        type: FindingType,
        source: str,
        line: int | None = None,
        *,
        method: str | None = None,
        note: str | None = None,
        tags: tuple[str, ...] | list[str] = (),
        fingerprint: str | None = None,
    ) -> Finding:
        return cls(
            value=value,
            type=type,
            method=method,
            note=note,
            tags=list(tags),
            fingerprint=fingerprint,
            sources=[Source(url=source, line=line)],
        )


@dataclass
class JsSource:
    """A piece of JavaScript to analyze."""

    url: str  # URL, file path, or `map-url!original/path.ts` for source map content
    content: str
    beautify: bool = True  # False for already-readable code (e.g. source map originals)
