"""Polite, scope-enforcing HTTP fetcher.

`Fetcher.get` is the ONLY place that performs network requests. Every URL (including every
redirect hop) is checked against the scope first; anything else raises `OutOfScope` and is
logged without ever being requested.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from urllib.parse import urljoin

import httpx

from . import __version__
from .scope import Scope

log = logging.getLogger("jsharvest.fetcher")

DEFAULT_UA = f"jsharvest/{__version__} (authorized security testing)"
REDIRECT_CODES = {301, 302, 303, 307, 308}
RETRY_CODES = {429, 503}
SAFE_CHARSETS = {
    "utf-8",
    "utf8",
    "latin-1",
    "iso-8859-1",
    "cp1252",
    "windows-1252",
    "ascii",
    "utf-16",
}
TOTAL_TIMEOUT = 60.0  # wall-clock cap per request (httpx timeouts are per read)


class OutOfScope(Exception):
    """The URL does not match the scope file; no request was made."""

    def __init__(self, url: str) -> None:
        super().__init__(f"out of scope: {url}")
        self.url = url


class FetchError(Exception):
    """A request failed (network error, HTTP error status, or response too large)."""


@dataclass
class FetchResult:
    url: str
    final_url: str
    status: int
    content_type: str
    text: str
    from_cache: bool = False


class RateLimiter:
    """Spaces request starts at least 1/rate seconds apart."""

    def __init__(self, rate: float) -> None:
        if rate <= 0:
            raise ValueError("rate must be > 0")
        self._interval = 1.0 / rate
        self._next = 0.0
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        async with self._lock:
            loop = asyncio.get_running_loop()
            now = loop.time()
            delay = self._next - now
            if delay > 0:
                await asyncio.sleep(delay)
                now = loop.time()
            self._next = max(now, self._next) + self._interval


class DiskCache:
    """Cache of 200 responses keyed by URL, with a body hash to detect corruption."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def _base(self, url: str) -> Path:
        digest = hashlib.sha256(url.encode()).hexdigest()
        return self.root / digest[:2] / digest

    def load(self, url: str) -> FetchResult | None:
        base = self._base(url)
        try:
            meta = json.loads(base.with_suffix(".json").read_text(encoding="utf-8"))
            body = base.with_suffix(".body").read_bytes()
            if hashlib.sha256(body).hexdigest() != meta["sha256"]:
                return None
            return FetchResult(
                url=url,
                final_url=meta["final_url"],
                status=meta["status"],
                content_type=meta["content_type"],
                text=body.decode(meta.get("encoding", "utf-8"), errors="replace"),
                from_cache=True,
            )
        except (OSError, ValueError, KeyError, LookupError):
            return None

    def store(self, url: str, result: FetchResult, body: bytes, encoding: str) -> None:
        base = self._base(url)
        meta = {
            "url": url,
            "final_url": result.final_url,
            "status": result.status,
            "content_type": result.content_type,
            "encoding": encoding,
            "sha256": hashlib.sha256(body).hexdigest(),
        }
        try:
            base.parent.mkdir(parents=True, exist_ok=True)
            self._atomic_write(base.with_suffix(".body"), body)
            self._atomic_write(base.with_suffix(".json"), json.dumps(meta).encode())
        except OSError as exc:  # a broken cache must never break a run
            log.warning("cache write failed: %s", exc)

    @staticmethod
    def _atomic_write(path: Path, data: bytes) -> None:
        fd, tmp = tempfile.mkstemp(dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise


class Fetcher:
    def __init__(
        self,
        scope: Scope,
        *,
        rate: float = 5.0,
        concurrency: int = 5,
        headers: dict[str, str] | None = None,
        cache_dir: Path | None = None,
        timeout: float = 15.0,
        max_bytes: int = 10_000_000,
        max_redirects: int = 5,
        max_retries: int = 2,
        user_agent: str = DEFAULT_UA,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if concurrency < 1:
            raise ValueError("concurrency must be >= 1")
        self.scope = scope
        self.max_bytes = max_bytes
        self.max_redirects = max_redirects
        self.max_retries = max_retries
        self.out_of_scope: dict[str, None] = {}  # ordered set of refused URLs
        self.request_count = 0
        self._limiter = RateLimiter(rate)
        self._sem = asyncio.Semaphore(concurrency)
        self._cache = DiskCache(cache_dir) if cache_dir else None
        merged = {"User-Agent": user_agent, **(headers or {})}
        self._client = httpx.AsyncClient(
            headers=merged,
            timeout=timeout,
            follow_redirects=False,  # redirects are followed manually so each hop is scope-checked
            transport=transport,
        )

    async def __aenter__(self) -> Fetcher:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self._client.aclose()

    def check_scope(self, url: str) -> None:
        if not self.scope.matches(url):
            if url not in self.out_of_scope:
                log.info("out of scope (not requested): %s", url)
            self.out_of_scope[url] = None
            raise OutOfScope(url)

    async def get(self, url: str) -> FetchResult:
        """Fetch `url`. Raises OutOfScope (no request made) or FetchError."""
        self.check_scope(url)
        if self._cache:
            cached = self._cache.load(url)
            if cached is not None:
                self.check_scope(cached.final_url)
                return cached

        current = url
        for _ in range(self.max_redirects + 1):
            self.check_scope(current)
            status, headers, body = await self._request(current)
            location = headers.get("location")
            if status in REDIRECT_CODES and location:
                try:
                    current = urljoin(current, location)
                except ValueError as exc:
                    raise FetchError(f"bad redirect from {current}: {exc}") from exc
                continue
            if status != 200:
                raise FetchError(f"HTTP {status} for {current}")
            encoding = _charset(headers.get("content-type", "")) or "utf-8"
            try:
                text = body.decode(encoding, errors="replace")
            except (LookupError, UnicodeError):
                encoding, text = "utf-8", body.decode("utf-8", errors="replace")
            result = FetchResult(
                url=url,
                final_url=current,
                status=status,
                content_type=headers.get("content-type", ""),
                text=text,
            )
            if self._cache:
                self._cache.store(url, result, body, encoding)
                if current != url:
                    self._cache.store(current, result, body, encoding)
            return result
        raise FetchError(f"too many redirects for {url}")

    async def _request(self, url: str) -> tuple[int, httpx.Headers, bytes]:
        for attempt in range(self.max_retries + 1):
            async with self._sem:
                await self._limiter.wait()
                self.request_count += 1
                try:
                    async with asyncio.timeout(TOTAL_TIMEOUT):
                        async with self._client.stream("GET", url) as resp:
                            if resp.status_code in REDIRECT_CODES or resp.status_code >= 300:
                                if resp.status_code in RETRY_CODES and attempt < self.max_retries:
                                    delay = _retry_after(resp.headers.get("retry-after"), attempt)
                                else:
                                    return resp.status_code, resp.headers, b""
                            else:
                                body = bytearray()
                                async for chunk in resp.aiter_bytes():
                                    body.extend(chunk)
                                    if len(body) > self.max_bytes:
                                        raise FetchError(
                                            f"response too large (> {self.max_bytes} B)"
                                        )
                                return resp.status_code, resp.headers, bytes(body)
                except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
                    raise FetchError(f"{type(exc).__name__} for {url}: {exc}") from exc
            log.info("HTTP %s, backing off %.1fs: %s", "429/503", delay, url)
            await asyncio.sleep(delay)
        raise FetchError(f"retries exhausted for {url}")  # pragma: no cover


def _charset(content_type: str) -> str | None:
    for part in content_type.split(";")[1:]:
        key, _, value = part.strip().partition("=")
        if key.lower() == "charset" and value:
            charset = value.strip("\"'")
            return charset.lower() if charset.lower() in SAFE_CHARSETS else None
    return None


def _retry_after(value: str | None, attempt: int) -> float:
    try:
        if value:
            return min(float(value), 30.0)
    except ValueError:
        pass
    return min(2.0 * (attempt + 1), 30.0)
