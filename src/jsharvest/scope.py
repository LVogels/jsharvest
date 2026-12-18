"""Scope handling: wildcard inclusions, exclusions, IDN and ports.

Rules (one per line, `#` starts a comment):

* ``example.com``       exact host, default ports (80/443) only
* ``*.example.com``     any subdomain at any depth, NOT the apex
* ``host:8443``         exact host on that port; ``host:*`` allows any port
* ``!rule``             exclusion; exclusions always win
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import idna

DEFAULT_PORTS = {"http": 80, "https": 443}
_HOST_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$")


class ScopeError(ValueError):
    """Raised when a scope file contains an invalid rule."""


def normalize_host(host: str) -> str:
    """Lowercase, drop a trailing dot and convert IDN labels to punycode."""
    host = host.strip().lower().rstrip(".")
    if host.isascii():
        return host
    try:  # same IDNA2008 codec httpx uses, so scope and the actual connection agree
        return idna.encode(host).decode("ascii")
    except (idna.IDNAError, UnicodeError):
        return host  # stays non-ASCII, so it can never match a rule


@dataclass(frozen=True)
class Rule:
    host: str
    wildcard: bool = False
    port: int | None = None  # None -> default ports only
    any_port: bool = False
    exclude: bool = False

    def matches_host(self, host: str) -> bool:
        if self.wildcard:
            return host.endswith("." + self.host)
        if self.exclude:  # `!blog.example.com` also excludes x.blog.example.com (fail safe)
            return host == self.host or host.endswith("." + self.host)
        return host == self.host

    def matches_port(self, port: int) -> bool:
        if self.any_port:
            return True
        if self.port is not None:
            return port == self.port
        # Exclusions without a port apply to every port (fail safe); inclusions only to 80/443.
        return True if self.exclude else port in DEFAULT_PORTS.values()


def _parse_rule(raw: str, lineno: int) -> Rule:
    text = raw.strip()
    exclude = text.startswith("!")
    if exclude:
        text = text[1:].strip()
    text = re.sub(r"^https?://", "", text, flags=re.I).split("/", 1)[0]
    port: int | None = None
    any_port = False
    if ":" in text:
        text, _, port_s = text.rpartition(":")
        if port_s == "*":
            any_port = True
        elif port_s.isdigit() and 0 < int(port_s) < 65536:
            port = int(port_s)
        else:
            raise ScopeError(f"line {lineno}: invalid port in {raw.strip()!r}")
    wildcard = text.startswith("*.")
    if wildcard:
        text = text[2:]
    if "*" in text or not text:
        raise ScopeError(
            f"line {lineno}: only a leading '*.' wildcard is supported: {raw.strip()!r}"
        )
    host = normalize_host(text)
    if not _HOST_RE.match(host):
        raise ScopeError(f"line {lineno}: invalid host {raw.strip()!r}")
    return Rule(host=host, wildcard=wildcard, port=port, any_port=any_port, exclude=exclude)


class Scope:
    def __init__(self, rules: list[Rule]) -> None:
        self.rules = rules
        self.includes = [r for r in rules if not r.exclude]
        self.excludes = [r for r in rules if r.exclude]

    @classmethod
    def parse(cls, text: str) -> Scope:
        rules: list[Rule] = []
        for lineno, line in enumerate(text.splitlines(), 1):
            line = re.sub(r"(^|\s)#.*$", "", line).strip()
            if line:
                rules.append(_parse_rule(line, lineno))
        if not any(not r.exclude for r in rules):
            raise ScopeError("scope has no inclusion rules")
        return cls(rules)

    @classmethod
    def from_file(cls, path: str | Path) -> Scope:
        return cls.parse(Path(path).read_text(encoding="utf-8"))

    def matches(self, url: str) -> bool:
        """True if the http(s) URL is in scope. Anything unparsable is out of scope."""
        try:
            parts = urlsplit(url)
            scheme = parts.scheme.lower()
            if scheme not in DEFAULT_PORTS or not parts.hostname:
                return False
            host = normalize_host(parts.hostname)
            if not _HOST_RE.match(host):
                return False
            port = parts.port or DEFAULT_PORTS[scheme]
        except ValueError:
            return False
        if any(r.matches_host(host) and r.matches_port(port) for r in self.excludes):
            return False
        return any(r.matches_host(host) and r.matches_port(port) for r in self.includes)

    def host_status(self, host: str) -> str:
        """Classify a bare host (ignoring ports): 'in', 'excluded' or 'out'."""
        host = normalize_host(host.split(":", 1)[0])
        if any(r.matches_host(host) and r.port is None and not r.any_port for r in self.excludes):
            return "excluded"
        if any(r.matches_host(host) for r in self.includes):
            return "in"
        return "out"
