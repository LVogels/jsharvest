import base64
import json

from jsharvest.collect import importers, sourcemaps
from jsharvest.collect.crawl import find_import_hints, parse_html


def test_find_sourcemap_ref(fx):
    assert sourcemaps.find_sourcemap_ref(fx("bundle.min.js")) == "bundle.min.js.map"
    assert sourcemaps.find_sourcemap_ref("var a='//# sourceMappingURL=x.map';") is None
    assert sourcemaps.find_sourcemap_ref("x\n/*# sourceMappingURL=a.css.map */") == "a.css.map"


def test_parse_sourcemap_skips_vendor_and_null(fx):
    srcs = sourcemaps.parse_sourcemap(fx("app.js.map"), "https://app.example.com/app.js.map")
    assert [s.url for s in srcs] == [
        "https://app.example.com/app.js.map!webpack://app/./src/api.ts"
    ]
    assert srcs[0].beautify is False
    assert "/api/v2/original/users" in srcs[0].content


def test_index_map_sections_and_xssi_prefix():
    inner = {"sources": ["a.js"], "sourcesContent": ["var a=1"]}
    text = ")]}'\n" + json.dumps({"sections": [{"map": inner}]})
    assert len(sourcemaps.parse_sourcemap(text, "m")) == 1
    assert sourcemaps.parse_sourcemap("not json", "m") == []


def test_data_uri_map():
    payload = base64.b64encode(
        json.dumps({"sources": ["a.ts"], "sourcesContent": ["x"]}).encode()
    ).decode()
    text = sourcemaps.decode_data_uri("data:application/json;charset=utf-8;base64," + payload)
    assert text and len(sourcemaps.parse_sourcemap(text, "m")) == 1


def test_parse_html():
    html = (
        '<base href="/app/"><script src="a.js"></script><script>var x=1</script>'
        '<script type="application/json">{"a":1}</script><link rel="modulepreload" href="m.js">'
        '<a href="/p#frag">p</a><a href="mailto:a@b.c">m</a><a href="javascript:void(0)">j</a>'
    )
    info = parse_html(html, "https://app.example.com/index.html")
    assert info.script_urls == [
        "https://app.example.com/app/a.js",
        "https://app.example.com/app/m.js",
    ]
    assert info.inline_scripts == ["var x=1"]
    assert info.links == ["https://app.example.com/p"]


def test_import_hints():
    js = 'import("./chunk-1.js"); x="static/js/2.abc.chunk.js"; y="moment.js"; z="https://cdn.x.com/a/b.js?v=1"'
    hints = find_import_hints(js, "https://app.example.com/static/main.js")
    assert "https://app.example.com/static/chunk-1.js" in hints
    assert "https://app.example.com/static/static/js/2.abc.chunk.js" in hints
    assert "https://cdn.x.com/a/b.js?v=1" in hints
    assert not any("moment" in h for h in hints)


def test_from_folder(tmp_path, fx):
    (tmp_path / "a.js").write_text(fx("axios_calls.js"))
    (tmp_path / "app.js.map").write_text(fx("app.js.map"))
    (tmp_path / "page.html").write_text("<script>var q=1</script>")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("nope")
    (tmp_path / "notes.txt").write_text("nope")
    outside = tmp_path.parent / "secret_outside.js"
    outside.write_text("outside")
    (tmp_path / "link.js").symlink_to(outside)
    urls = sorted(s.url.rsplit("/", 1)[-1] for s in importers.from_folder(tmp_path))
    assert urls == sorted(
        ["a.js", ["app.js.map!webpack://app/./src", "api.ts"][-1], "page.html#inline-1"]
    )


def test_from_har(tmp_path):
    har = {
        "log": {
            "entries": [
                {
                    "request": {"url": "https://app.example.com/a.js"},
                    "response": {
                        "content": {"mimeType": "application/javascript", "text": "var a=1"}
                    },
                },
                {
                    "request": {"url": "https://app.example.com/b.js"},
                    "response": {
                        "content": {
                            "mimeType": "text/javascript",
                            "encoding": "base64",
                            "text": base64.b64encode(b"var b=2").decode(),
                        }
                    },
                },
                {
                    "request": {"url": "https://app.example.com/"},
                    "response": {
                        "content": {"mimeType": "text/html", "text": "<script>var c=3</script>"}
                    },
                },
                {
                    "request": {"url": "https://app.example.com/i.png"},
                    "response": {"content": {"mimeType": "image/png"}},
                },
            ]
        }
    }
    p = tmp_path / "t.har"
    p.write_text(json.dumps(har))
    got = {s.url: s.content for s in importers.from_har(p)}
    assert got == {
        "https://app.example.com/a.js": "var a=1",
        "https://app.example.com/b.js": "var b=2",
        "https://app.example.com/#inline-1": "var c=3",
    }


def test_from_burp_xml(tmp_path):
    body = b"var z=26"
    raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n" + body
    b64 = base64.b64encode(raw).decode()
    xml = (
        '<?xml version="1.0"?><items><item><url>https://app.example.com/z.js</url>'
        "<mimetype>script</mimetype>"
        f'<response base64="true">{b64}</response></item></items>'
    )
    p = tmp_path / "burp.xml"
    p.write_text(xml)
    assert [(s.url, s.content) for s in importers.from_burp_xml(p)] == [
        ("https://app.example.com/z.js", "var z=26")
    ]


def test_burp_xml_rejects_entity_bombs(tmp_path):
    import pytest
    from defusedxml.common import DefusedXmlException

    p = tmp_path / "evil.xml"
    p.write_text(
        '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]>'
        "<items><item><url>&a;</url></item></items>"
    )
    with pytest.raises(DefusedXmlException):
        list(importers.from_burp_xml(p))


def test_read_url_list(tmp_path):
    p = tmp_path / "u.txt"
    p.write_text("# c\nhttps://a.example.com/x.js\nftp://nope\n\nhttps://a.example.com/x.js\n")
    assert importers.read_url_list(p) == ["https://a.example.com/x.js"]
