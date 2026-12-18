import httpx
import pytest
import respx

from jsharvest.collect.crawl import crawl
from jsharvest.fetcher import Fetcher, FetchError, OutOfScope
from jsharvest.scope import Scope

SCOPE = Scope.parse("*.example.com\n!blog.example.com")
HTML = """<html><script src="/static/main.js"></script><script src="https://cdn.thirdparty.net/lib.js"></script>
<script src="https://blog.example.com/b.js"></script><script>fetch("/api/inline")</script>
<a href="/about">a</a><a href="/logout">l</a><a href="https://other.example.com/x">o</a><a href="https://evil.net/">e</a></html>"""


@pytest.fixture
def mock():
    with respx.mock(assert_all_called=False) as m:
        yield m


async def test_out_of_scope_never_requested(mock):
    mock.get("https://app.example.com/").respond(
        200, text=HTML, headers={"content-type": "text/html"}
    )
    mock.get("https://app.example.com/about").respond(
        200, text="<html></html>", headers={"content-type": "text/html"}
    )
    mock.get("https://app.example.com/static/main.js").respond(200, text='fetch("/api/v1/x")')
    async with Fetcher(SCOPE, rate=1000) as f:
        res = await crawl(f, "https://app.example.com/", depth=1)
    requested = {str(c.request.url) for c in mock.calls}
    assert requested == {
        "https://app.example.com/",
        "https://app.example.com/about",
        "https://app.example.com/static/main.js",
    }
    assert "https://cdn.thirdparty.net/lib.js" in f.out_of_scope
    assert "https://blog.example.com/b.js" in f.out_of_scope
    assert any(s.url.endswith("#inline-1") for s in res.sources)  # "/logout" never followed


async def test_redirect_to_out_of_scope_is_not_followed(mock):
    mock.get("https://app.example.com/r").respond(302, headers={"location": "https://evil.net/x"})
    evil = mock.get("https://evil.net/x").respond(200, text="x")
    async with Fetcher(SCOPE, rate=1000) as f:
        with pytest.raises(OutOfScope):
            await f.get("https://app.example.com/r")
    assert not evil.called


async def test_in_scope_redirect_followed(mock):
    mock.get("https://app.example.com/a.js").respond(301, headers={"location": "/b.js"})
    mock.get("https://app.example.com/b.js").respond(200, text="ok")
    async with Fetcher(SCOPE, rate=1000) as f:
        r = await f.get("https://app.example.com/a.js")
    assert r.final_url.endswith("/b.js") and r.text == "ok"


async def test_headers_sent_and_errors(mock):
    route = mock.get("https://app.example.com/x.js").respond(404)
    async with Fetcher(SCOPE, rate=1000, headers={"X-Bug-Bounty": "me"}) as f:
        with pytest.raises(FetchError):
            await f.get("https://app.example.com/x.js")
    assert route.calls[0].request.headers["x-bug-bounty"] == "me"


async def test_size_cap(mock):
    mock.get("https://app.example.com/big.js").respond(200, content=b"a" * 5000)
    async with Fetcher(SCOPE, rate=1000, max_bytes=1000) as f:
        with pytest.raises(FetchError, match="too large"):
            await f.get("https://app.example.com/big.js")


async def test_retry_after_429(mock, monkeypatch):
    route = mock.get("https://app.example.com/r.js")
    route.side_effect = [
        httpx.Response(429, headers={"retry-after": "0"}),
        httpx.Response(200, text="ok"),
    ]
    async with Fetcher(SCOPE, rate=1000) as f:
        assert (await f.get("https://app.example.com/r.js")).text == "ok"
    assert route.call_count == 2


async def test_cache_roundtrip_and_scope_rechecked(mock, tmp_path):
    route = mock.get("https://app.example.com/c.js").respond(
        200, text="cached!", headers={"content-type": "text/javascript; charset=utf-8"}
    )
    async with Fetcher(SCOPE, rate=1000, cache_dir=tmp_path) as f:
        await f.get("https://app.example.com/c.js")
    async with Fetcher(SCOPE, rate=1000, cache_dir=tmp_path) as f:
        r = await f.get("https://app.example.com/c.js")
    assert route.call_count == 1 and r.from_cache and r.text == "cached!"
    narrower = Scope.parse("*.example.com\n!app.example.com")
    async with Fetcher(narrower, rate=1000, cache_dir=tmp_path) as f:
        with pytest.raises(OutOfScope):
            await f.get("https://app.example.com/c.js")


async def test_corrupt_cache_is_ignored(mock, tmp_path):
    mock.get("https://app.example.com/c.js").respond(200, text="fresh")
    async with Fetcher(SCOPE, rate=1000, cache_dir=tmp_path) as f:
        await f.get("https://app.example.com/c.js")
    for body in tmp_path.rglob("*.body"):
        body.write_bytes(b"tampered")
    async with Fetcher(SCOPE, rate=1000, cache_dir=tmp_path) as f:
        assert (await f.get("https://app.example.com/c.js")).text == "fresh"


async def test_sourcemap_followed_in_scope_only(mock):
    mock.get("https://app.example.com/").respond(
        200, text='<script src="/m.js"></script>', headers={"content-type": "text/html"}
    )
    mock.get("https://app.example.com/m.js").respond(
        200, text="var a;\n//# sourceMappingURL=https://cdn.thirdparty.net/m.js.map\n"
    )
    cdn = mock.get("https://cdn.thirdparty.net/m.js.map").respond(200, text="{}")
    async with Fetcher(SCOPE, rate=1000) as f:
        await crawl(f, "https://app.example.com/", depth=0)
    assert not cdn.called and "https://cdn.thirdparty.net/m.js.map" in f.out_of_scope


async def test_sourcemap_content_extracted(mock, fx):
    mock.get("https://app.example.com/").respond(
        200, text='<script src="/bundle.min.js"></script>', headers={"content-type": "text/html"}
    )
    mock.get("https://app.example.com/bundle.min.js").respond(200, text=fx("bundle.min.js"))
    mock.get("https://app.example.com/bundle.min.js.map").respond(200, text=fx("app.js.map"))
    async with Fetcher(SCOPE, rate=1000) as f:
        res = await crawl(f, "https://app.example.com/", depth=0)
    assert any("src/api.ts" in s.url for s in res.sources)


async def test_spa_html_fallback_not_treated_as_script(mock):
    mock.get("https://app.example.com/").respond(
        200, text='<script src="/gone.js"></script>', headers={"content-type": "text/html"}
    )
    mock.get("https://app.example.com/gone.js").respond(
        200, text="<!doctype html><html></html>", headers={"content-type": "text/html"}
    )
    async with Fetcher(SCOPE, rate=1000) as f:
        res = await crawl(f, "https://app.example.com/", depth=0)
    assert res.sources == []


async def test_rate_limit_spaces_requests(mock):
    import time

    mock.get(url__regex=r"https://app\.example\.com/s\d\.js").respond(200, text="x")
    async with Fetcher(SCOPE, rate=20, concurrency=5) as f:
        t = time.perf_counter()
        for i in range(5):
            await f.get(f"https://app.example.com/s{i}.js")
    assert time.perf_counter() - t >= 0.18


async def test_malformed_urls_do_not_abort_crawl(mock):
    html = (
        '<a href="https://app.example.com:99999/">p</a><a href="http://[::1">b</a>'
        '<a href="/ok">ok</a><script src="http://[bad/x.js"></script>'
    )
    mock.get("https://app.example.com/").respond(
        200, text=html, headers={"content-type": "text/html"}
    )
    mock.get("https://app.example.com/ok").respond(
        200, text="<html></html>", headers={"content-type": "text/html"}
    )
    async with Fetcher(SCOPE, rate=1000) as f:
        res = await crawl(f, "https://app.example.com/", depth=1)
    assert "https://app.example.com/ok" in res.pages


async def test_links_followed_after_start_redirect(mock):
    mock.get("https://example.example.com/").respond(
        302, headers={"location": "https://www.example.com/"}
    )
    mock.get("https://www.example.com/").respond(
        200, text='<a href="/p2">x</a>', headers={"content-type": "text/html"}
    )
    mock.get("https://www.example.com/p2").respond(
        200, text="<html></html>", headers={"content-type": "text/html"}
    )
    async with Fetcher(SCOPE, rate=1000) as f:
        res = await crawl(f, "https://example.example.com/", depth=1)
    assert "https://www.example.com/p2" in res.pages


async def test_hostile_charset_does_not_crash(mock):
    mock.get("https://app.example.com/c.js").respond(
        200, text="ok", headers={"content-type": "text/html; charset=idna"}
    )
    async with Fetcher(SCOPE, rate=1000) as f:
        assert (await f.get("https://app.example.com/c.js")).text == "ok"
