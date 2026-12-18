"""Host extraction: domains, IPs and cloud storage buckets referenced by URL strings."""

from __future__ import annotations

import ipaddress
import re

from ..models import Finding, FindingType
from ._util import Collector, is_noise_host

URL_HOST_RE = re.compile(
    r"""\b(?:https?|wss?):(?:\\?/){2}(?:[^\s"'`<>/\\?#@]{1,100}@)?"""
    r"""(?P<host>\[[0-9a-fA-F:.]+\]|[A-Za-z0-9_.\-]{1,253})(?::(?P<port>\d{1,5}))?"""
    r"""(?:(?:\\?/)(?P<seg>[A-Za-z0-9._\-]{1,100}))?"""
)
S3_URI_RE = re.compile(r"\bs3://([a-z0-9][a-z0-9.\-_]{2,62})")
GS_URI_RE = re.compile(r"\bgs://([a-z0-9][a-z0-9.\-_]{2,62})")
S3_ARN_RE = re.compile(r"\barn:aws:s3:::([a-z0-9][a-z0-9.\-_]{2,62})")

_S3_VHOST_RE = re.compile(
    r"^(?P<b>[a-z0-9][a-z0-9.\-_]{1,62})\.s3[.-][a-z0-9.\-]*amazonaws\.com(\.cn)?$"
)
_S3_PATH_RE = re.compile(r"^s3[.-][a-z0-9.\-]*amazonaws\.com(\.cn)?$")
_VALID_HOST_RE = re.compile(
    r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{1,59})$"
)
INTERNAL_SUFFIXES = (
    ".internal",
    ".local",
    ".lan",
    ".corp",
    ".intranet",
    ".localdomain",
    ".home.arpa",
)


def extract(js: str, source: str) -> list[Finding]:
    col = Collector(source, js)

    for m in S3_URI_RE.finditer(js):
        _bucket(col, "s3", m.group(1), m.start())
    for m in GS_URI_RE.finditer(js):
        _bucket(col, "gcs", m.group(1), m.start())
    for m in S3_ARN_RE.finditer(js):
        _bucket(col, "s3", m.group(1), m.start())

    for m in URL_HOST_RE.finditer(js):
        host = m.group("host").lower().rstrip(".")
        port = m.group("port")
        seg = m.group("seg")
        if "{" in host or "$" in host or host.startswith("."):
            continue
        if _try_bucket(col, host, seg, m.start()):
            continue
        ip = _as_ip(host)
        if ip is not None:
            if ip.is_unspecified or ip.is_multicast:
                continue
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                shown = f"{host}:{port}" if port and int(port) not in (80, 443) else host
                col.add(
                    shown,
                    FindingType.IP,
                    m.start(),
                    note="private/loopback IP",
                    tags=("private-ip",),
                )
            else:
                col.add(host, FindingType.HOST, m.start())
            continue
        if not _VALID_HOST_RE.match(host) or is_noise_host(host):
            continue
        value = f"{host}:{port}" if port and int(port) not in (80, 443) else host
        tags = ("internal",) if host.endswith(INTERNAL_SUFFIXES) else ()
        col.add(value, FindingType.HOST, m.start(), tags=tags)
    return col.results()


def _as_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


def _bucket(col: Collector, kind: str, name: str, offset: int, note: str | None = None) -> None:
    if "{" in name or "$" in name:
        return
    col.add(f"{kind}://{name}", FindingType.BUCKET, offset, note=note or f"{kind.upper()} bucket")


def _try_bucket(col: Collector, host: str, seg: str | None, offset: int) -> bool:
    m = _S3_VHOST_RE.match(host)
    if m:
        _bucket(col, "s3", m.group("b"), offset, f"S3 bucket via {host}")
        return True
    if _S3_PATH_RE.match(host):
        if seg:
            _bucket(col, "s3", seg, offset, f"S3 bucket via {host}/{seg}")
        return True  # the regional endpoint itself is not interesting
    if host in ("storage.googleapis.com", "storage.cloud.google.com"):
        if seg:
            _bucket(col, "gcs", seg, offset, f"GCS bucket via {host}/{seg}")
        return True
    if host.endswith(".storage.googleapis.com"):
        _bucket(
            col,
            "gcs",
            host.removesuffix(".storage.googleapis.com"),
            offset,
            f"GCS bucket via {host}",
        )
        return True
    if host.endswith(".blob.core.windows.net"):
        account = host.removesuffix(".blob.core.windows.net")
        name = f"{account}/{seg}" if seg else account
        col.add(f"azure://{name}", FindingType.BUCKET, offset, note=f"Azure blob via {host}")
        return True
    return False
