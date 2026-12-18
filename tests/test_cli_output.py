import json
from pathlib import Path

import respx
from typer.testing import CliRunner

from jsharvest.cli import app
from jsharvest.models import JsSource
from jsharvest.output.markdown import code
from jsharvest.pipeline import analyze
from jsharvest.scope import Scope

FIXTURES = Path(__file__).parent / "fixtures"
runner = CliRunner()


def test_analyze_folder_writes_outputs(tmp_path):
    out = tmp_path / "out"
    r = runner.invoke(
        app, ["analyze", str(FIXTURES), "-o", str(out), "--base-url", "https://api.example.com"]
    )
    assert r.exit_code == 0, r.output
    assert (out / "endpoints.txt").read_text().splitlines()[0]
    data = json.loads((out / "findings.json").read_text())
    assert data["stats"]["findings"] == len(data["findings"]) > 10
    assert "AKIAIOSFODNN7EXAMPLE" not in (out / "findings.json").read_text()
    assert "AKIAIOSFODNN7EXAMPLE" not in (out / "report.md").read_text()
    assert "https://api.example.com/api/v2/admin/users" in (out / "urls.txt").read_text()
    assert "<items>" in (out / "burp-sitemap.xml").read_text()


def test_raw_secrets_warns_and_unmasks(tmp_path):
    out = tmp_path / "out"
    r = runner.invoke(app, ["analyze", str(FIXTURES), "-o", str(out), "--raw-secrets"])
    assert r.exit_code == 0 and "UNMASKED" in r.output
    assert "AKIAIOSFODNN7EXAMPLE" in (out / "findings.json").read_text()


def test_analyze_needs_exactly_one_source():
    assert runner.invoke(app, ["analyze"]).exit_code == 2
    assert runner.invoke(app, ["analyze", str(FIXTURES), "--har", "x.har"]).exit_code == 2


def test_urls_mode_requires_scope(tmp_path):
    u = tmp_path / "u.txt"
    u.write_text("https://app.example.com/a.js\n")
    assert runner.invoke(app, ["analyze", "--urls", str(u)]).exit_code == 2


def test_crawl_requires_scope_and_in_scope_start(tmp_path):
    assert runner.invoke(app, ["crawl", "https://app.example.com"]).exit_code == 2
    scope = tmp_path / "scope.txt"
    scope.write_text("*.example.com\n")
    r = runner.invoke(app, ["crawl", "https://evil.net/", "--scope", str(scope)])
    assert r.exit_code == 2 and "not in scope" in r.output


def test_bad_header_rejected(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("*.example.com\n")
    r = runner.invoke(
        app, ["crawl", "https://app.example.com/", "--scope", str(scope), "-H", "nocolon"]
    )
    assert r.exit_code != 0


def test_crawl_end_to_end(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("*.example.com\n")
    out = tmp_path / "out"
    with respx.mock(assert_all_called=False) as m:
        m.get("https://app.example.com/").respond(
            200,
            text='<script src="/a.js"></script><script src="https://cdn.evil.net/x.js"></script>',
            headers={"content-type": "text/html"},
        )
        m.get("https://app.example.com/a.js").respond(
            200, text='fetch("/api/v1/users/"+id,{method:"DELETE"})'
        )
        evil = m.get("https://cdn.evil.net/x.js").respond(200, text="x")
        r = runner.invoke(
            app,
            [
                "crawl",
                "https://app.example.com/",
                "--scope",
                str(scope),
                "--rate",
                "1000",
                "--no-cache",
                "-H",
                "X-Bug-Bounty: me",
                "-o",
                str(out),
            ],
        )
    assert r.exit_code == 0, r.output
    assert not evil.called
    data = json.loads((out / "findings.json").read_text())
    assert "https://cdn.evil.net/x.js" in data["out_of_scope_urls"]
    assert any(
        f["value"] == "/api/v1/users/{id}" and f["method"] == "DELETE" for f in data["findings"]
    )


def test_markdown_code_is_injection_safe():
    assert code("a`b") == "``a`b``"
    assert code("`x`") == "`` `x` ``"


def test_table_does_not_interpret_markup():
    from io import StringIO

    from rich.console import Console

    from jsharvest.models import Finding, FindingType
    from jsharvest.output import render_table
    from jsharvest.pipeline import Results

    r = Results(findings=[Finding.make("[red]boom[/red]", FindingType.PARAM, "a.js", 1)])
    buf = StringIO()
    render_table(r, Console(file=buf, width=120, force_terminal=False))
    assert "[red]boom[/red]" in buf.getvalue()


def test_burp_and_urls_respect_scope():
    from jsharvest.output.burp import resolve_urls

    r = analyze([JsSource("a.js", 'fetch("/api/x");fetch("https://evil.net/api/y")')])
    got = resolve_urls(r.findings, ["https://app.example.com"], Scope.parse("*.example.com"))
    assert [u for _, u in got] == ["https://app.example.com/api/x"]


def test_txt_excludes_out_of_scope_and_banner_reflects_raw():
    from jsharvest.output.markdown import to_markdown
    from jsharvest.output.txt import endpoints_txt

    r = analyze(
        [JsSource("a.js", 'x="https://blog.example.com/x1";y="https://ok.example.com/y1";z="/p/q"')]
    )
    txt = endpoints_txt(r.findings, Scope.parse("*.example.com\n!blog.example.com"))
    assert "blog.example.com" not in txt and "ok.example.com/y1" in txt and "/p/q" in txt
    assert "UNMASKED" not in to_markdown(r)
    r.raw_secrets = True
    assert "UNMASKED" in to_markdown(r)


def test_bad_har_is_a_clean_error(tmp_path):
    p = tmp_path / "bad.har"
    p.write_text("[]")
    r = runner.invoke(app, ["analyze", "--har", str(p)])
    assert r.exit_code == 2 and "cannot read input" in r.output
    x = tmp_path / "bad.xml"
    x.write_text("<items>")
    assert runner.invoke(app, ["analyze", "--burp", str(x)]).exit_code == 2
