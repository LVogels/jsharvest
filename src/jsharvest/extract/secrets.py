"""Secret detection. Values are MASKED by default; nothing is ever validated against a service."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass

from ..models import Finding, FindingType
from ._util import Collector

ENTROPY_THRESHOLD = 3.5
_PLACEHOLDER_RE = re.compile(
    r"example|your[_\-]?|xxxx|changeme|change[_\-]me|placeholder|sample|dummy|replace|todo|fake|"
    r"redacted|insert|\$\{|<|>|\*\*\*",
    re.I,
)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


_RUN_KEY = os.urandom(16)


def fingerprint(value: str) -> str:
    """Per-run keyed hash: lets one run tell secrets apart, but is useless as a guessing oracle."""
    return hmac.new(_RUN_KEY, value.encode(), hashlib.sha256).hexdigest()[:8]


def mask(value: str) -> str:
    """Hide short values entirely; for long ones reveal at most a short prefix (~20%)."""
    if len(value) < 16:
        return "*" * len(value)
    lead = min(4, len(value) // 5)
    return value[:lead] + "*" * min(len(value) - lead, 12)


def looks_secret(text: str) -> bool:
    """True if `text` (e.g. an endpoint path) embeds something the secret rules would flag."""
    if any(rule.regex.search(text) for rule in RULES if rule.name != "Private key block"):
        return True
    return any(
        len(seg) >= 24 and re.search(r"\d", seg) and shannon_entropy(seg) >= 4.0
        for seg in re.split(r"[/?&=:]", text)
    )


@dataclass(frozen=True)
class _Rule:
    name: str
    regex: re.Pattern[str]
    group: int = 0
    tags: tuple[str, ...] = ()
    check: Callable[[str], bool] | None = None


def _jwt_not_example(token: str) -> bool:
    try:
        payload = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (ValueError, IndexError):
        return True
    return not (isinstance(data, dict) and data.get("sub") == "1234567890")  # jwt.io sample


def _high_entropy(value: str) -> bool:
    return shannon_entropy(value) >= ENTROPY_THRESHOLD


RULES: list[_Rule] = [
    _Rule("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    _Rule(
        "AWS Secret Access Key",
        re.compile(
            r"""(?i)(?:aws|amazon)[\w.\-]{0,30}(?:secret|sk)[\w.\-]{0,20}["']?\s*[:=]\s*["']([A-Za-z0-9/+=]{40})["']"""
        ),
        group=1,
        check=_high_entropy,
    ),
    _Rule("Stripe secret key (live)", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    _Rule(
        "Stripe secret key (test)",
        re.compile(r"\b[sr]k_test_[0-9A-Za-z]{16,}\b"),
        tags=("test-key",),
    ),
    _Rule(
        "Stripe publishable key",
        re.compile(r"\bpk_(?:live|test)_[0-9A-Za-z]{16,}\b"),
        tags=("public-by-design",),
    ),
    _Rule("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}")),
    _Rule(
        "Slack webhook",
        re.compile(
            r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}"
        ),
    ),
    _Rule("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    _Rule("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    _Rule("SendGrid API key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b")),
    _Rule("Twilio API key", re.compile(r"\bSK[0-9a-f]{32}\b")),
    _Rule("Telegram bot token", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b")),
    _Rule(
        "JWT",
        re.compile(
            r"(?<![A-Za-z0-9_\-.])eyJ[A-Za-z0-9_\-]{8,2000}\.eyJ[A-Za-z0-9_\-]{8,2000}\.[A-Za-z0-9_\-]{8,2000}"
        ),
        check=_jwt_not_example,
    ),
    _Rule("Private key block", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
]

GOOGLE_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")
_FIREBASE_HINTS = ("authdomain", "firebase", "messagingsenderid", "storagebucket", "databaseurl")
_MAPS_HINTS = (
    "maps.googleapis",
    "maps/api",
    "google.maps",
    "gmaps",
    "googlemaps",
    "mapkey",
    "maps_key",
)

URL_CREDS_RE = re.compile(
    r"\bhttps?://([^/\s:@\"'`<>]{1,64}):([^/\s@\"'`<>]{3,64})@([A-Za-z0-9.\-]+)"
)
GENERIC_RE = re.compile(
    r"""(?i)["']?(?P<key>[\w.\-]{0,40}(?:api[_\-]?key|apikey|secret|token|passw(?:or)?d|pwd|"""
    r"""client[_\-]?secret|auth[_\-]?key|access[_\-]?key|private[_\-]?key)[\w.\-]{0,20})["']?"""
    r"""\s*[:=]\s*["'](?P<val>[^"'\s\\]{8,200})["']"""
)
PRIVATE_KEY_BODY_RE = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\s\S]{0,4000}?-----END")


def extract(js: str, source: str, *, raw: bool = False) -> list[Finding]:
    """Find likely secrets. With raw=False (default) values are masked."""
    col = Collector(source, js)
    shown: Callable[[str], str] = (lambda v: v) if raw else mask

    for rule in RULES:
        for m in rule.regex.finditer(js):
            secret = m.group(rule.group)
            if rule.check and not rule.check(secret):
                continue
            if rule.name == "Private key block":
                body = PRIVATE_KEY_BODY_RE.match(js, m.start())
                value = body.group(0) if (raw and body) else secret + "[masked]"
            elif rule.name == "Slack webhook":
                prefix = "https://hooks.slack.com/services/"
                value = secret if raw else prefix + mask(secret.removeprefix(prefix))
            else:
                value = shown(secret)
            tags = rule.tags + (("documented-example",) if "EXAMPLE" in secret.upper() else ())
            col.add(
                value,
                FindingType.SECRET,
                m.start(),
                note=rule.name,
                tags=tags,
                fingerprint=fingerprint(secret),
            )

    for m in GOOGLE_KEY_RE.finditer(js):
        ctx = js[max(0, m.start() - 150) : m.end() + 150].lower()
        if any(h in ctx for h in _FIREBASE_HINTS):
            name, tags = "Firebase config apiKey", ("public-by-design", "firebase")
        elif any(h in ctx for h in _MAPS_HINTS):
            name, tags = "Google Maps browser key", ("public-by-design", "google-maps")
        else:
            name, tags = "Google API key", ()
        col.add(
            shown(m.group(0)),
            FindingType.SECRET,
            m.start(),
            note=name,
            tags=tags,
            fingerprint=fingerprint(m.group(0)),
        )

    for m in URL_CREDS_RE.finditer(js):
        user, password, host = m.groups()
        if _PLACEHOLDER_RE.search(password) or "{" in password:
            continue
        value = f"{m.group(0)}" if raw else f"https://{mask(user)}:{mask(password)}@{host}"
        col.add(
            value,
            FindingType.SECRET,
            m.start(),
            note="Credentials in URL",
            fingerprint=fingerprint(password),
        )

    for m in GENERIC_RE.finditer(js):
        val = m.group("val")
        if not _generic_value_ok(val):
            continue
        col.add(
            shown(val),
            FindingType.SECRET,
            m.start(),
            note=f"Generic secret ({m.group('key')[:40]})",
            tags=("generic",),
            fingerprint=fingerprint(val),
        )
    return _drop_generic_duplicates(col.results())


def _generic_value_ok(val: str) -> bool:
    if val.startswith(("/", "http", "#", ".")) or val.endswith((".js", ".css", ".json")):
        return False
    if _PLACEHOLDER_RE.search(val):
        return False
    if len(re.findall(r"\d", val)) < 2 or not re.search(r"[A-Za-z]", val):
        return False  # identifiers like "showSecretField1" are UI strings, not keys
    return shannon_entropy(val) >= ENTROPY_THRESHOLD


def _drop_generic_duplicates(findings: list[Finding]) -> list[Finding]:
    """A generic match on a value a provider rule already reported adds nothing."""
    specific = {f.fingerprint for f in findings if "generic" not in f.tags}
    return [f for f in findings if "generic" not in f.tags or f.fingerprint not in specific]
