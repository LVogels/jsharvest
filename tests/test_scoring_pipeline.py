from jsharvest.models import Finding, FindingType, JsSource, Severity
from jsharvest.pipeline import analyze, merge
from jsharvest.scope import Scope


def score_of(results, value):
    return next(f.score for f in results.findings if f.value == value)


def test_scoring_rules(fx):
    srcs = [
        JsSource(f"{n}", fx(n)) for n in ("axios_calls.js", "graphql.js", "hosts.js", "secrets.js")
    ]
    scope = Scope.parse("*.example.com")
    r = analyze(srcs, scope=scope, known_hosts={"api.example.com"})
    assert score_of(r, "/api/v2/admin/users") is Severity.HIGH
    assert score_of(r, "/internal/legacy/save") is Severity.HIGH
    assert score_of(r, "/graphql") is Severity.HIGH  # introspection hint present
    assert score_of(r, "/api/v1/items/{id}") is Severity.MED
    assert score_of(r, "/api/v1/export/csv") is Severity.MED
    assert score_of(r, "/api/v1/orders") is Severity.LOW  # versioned but no object id
    assert score_of(r, "/api/health") is Severity.LOW
    assert score_of(r, "10.1.2.3:8080") is Severity.HIGH
    assert score_of(r, "db01.corp") is Severity.HIGH
    assert score_of(r, "admin.staging.example.com") is Severity.MED
    assert score_of(r, "cdn.thirdparty.net") is Severity.LOW


def test_host_classification_and_secret_scores(fx):
    r = analyze(
        [JsSource("h", fx("hosts.js")), JsSource("s", fx("secrets.js"))],
        scope=Scope.parse("*.example.com\n!admin.staging.example.com"),
    )
    types = {f.value: f.type for f in r.findings}
    assert types["realtime.example.com"] is FindingType.SUBDOMAIN
    assert types["cdn.thirdparty.net"] is FindingType.THIRD_PARTY
    excluded = next(f for f in r.findings if f.value == "admin.staging.example.com")
    assert excluded.type is FindingType.THIRD_PARTY and "excluded" in excluded.tags
    secrets = {f.note: f.score for f in r.findings if f.type is FindingType.SECRET}
    assert secrets["Slack token"] is Severity.HIGH
    assert secrets["Firebase config apiKey"] is Severity.LOW
    assert secrets["Stripe secret key (test)"] is Severity.MED


def test_graphql_without_introspection_is_low():
    r = analyze([JsSource("a", 'fetch("/graphql",{method:"POST"})')])
    assert score_of(r, "/graphql") is Severity.LOW


def test_merge_keeps_all_sources_and_prefers_methods():
    a = Finding.make("/api/x", FindingType.ENDPOINT, "a.js", 1)
    b = Finding.make("/api/x", FindingType.ENDPOINT, "b.js", 5, method="POST")
    c = Finding.make("/api/x", FindingType.ENDPOINT, "c.js", 9, method="POST")
    out = merge([a, b, c])
    assert len(out) == 1
    assert out[0].method == "POST"
    assert {s.url for s in out[0].sources} == {"a.js", "b.js", "c.js"}


def test_findings_sorted_high_first(fx):
    r = analyze([JsSource("a", fx("axios_calls.js"))])
    ranks = [f.score.rank for f in r.findings]
    assert ranks == sorted(ranks)


def test_control_chars_stripped():
    f = Finding.make("/a\x1b[31mb\nc", FindingType.ENDPOINT, "x\x07.js")
    assert "\x1b" not in f.value and "\n" not in f.value and "\x07" not in f.sources[0].url
