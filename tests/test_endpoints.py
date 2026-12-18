from jsharvest.extract import endpoints
from jsharvest.models import FindingType
from jsharvest.pipeline import beautify


def run(js: str):
    return endpoints.extract(js, "t.js")


def by_value(findings):
    return {(f.value): f for f in findings}


def test_axios_methods_and_filters(fx):
    found = by_value(run(fx("axios_calls.js")))
    assert found["/api/v2/admin/users"].method == "GET"
    assert found["/api/v1/orders"].method == "POST"
    assert found["/api/v1/items/{id}"].method == "DELETE"
    assert found["/internal/legacy/save"].method == "PUT"
    assert found["/api/v1/export/csv"].method == "POST"
    assert found["/api/v1/profile/settings"].method == "GET"
    assert found["/api/v1/login"].method == "POST"
    assert "/api/health" in found
    assert "/api/search" in found  # query string stripped
    assert "/static/img/logo.png" not in found
    assert "/assets/fonts/inter.woff2" not in found
    assert "/" not in found


def test_method_less_duplicates_dropped(fx):
    findings = run(fx("axios_calls.js"))
    assert [f for f in findings if f.value == "/api/v1/orders"] and all(
        f.method for f in findings if f.value == "/api/v1/orders"
    )


def test_template_literals_normalized(fx):
    found = by_value(run(fx("templates.js")))
    assert "/api/users/{id}" in found
    assert "/api/users/{id}/posts/{post}" in found
    assert "/api/v1/teams/{id}/members" in found
    assert "https://api.example.com/v3/accounts/{id}/billing" in found
    assert not any("base" in v for v in found)


def test_graphql_paths_and_operations(fx):
    findings = run(fx("graphql.js"))
    gql = {f.value for f in findings if f.type is FindingType.GRAPHQL}
    assert "/graphql" in gql
    assert "query GetUser" in gql
    assert "mutation UpdateEmail" in gql
    assert "introspection hint" in gql


def test_minified_bundle_after_beautify_has_real_lines(fx):
    js = beautify(fx("bundle.min.js"))
    findings = run(js)
    found = by_value(findings)
    assert found["/api/debug/vars"].method == "GET"
    assert "/api/v1/users/{param}/keys" in found or any(
        v.startswith("/api/v1/users/") for v in found
    )
    assert "https://api.example.com/v1/ping" in found
    assert found["/api/debug/vars"].sources[0].line > 1


def test_noise_urls_dropped():
    js = '''var a="http://www.w3.org/2000/svg", b="https://u:p@host.example.com/x", c="https://hooks.slack.com/services/T1/B2/c3"'''
    assert run(js) == []


def test_url_query_and_fragment_stripped():
    found = by_value(run('x="https://api.example.com/v1/items?key=AIzaSECRET#frag"'))
    assert list(found) == ["https://api.example.com/v1/items"]


def test_escaped_json_urls():
    found = by_value(run(r'x="https:\/\/api.example.com\/v1\/things"'))
    assert "https://api.example.com/v1/things" in found


def test_no_redos_on_pathological_input():
    import time

    evil = "`" * 5000 + ('"' + "a" * 400) * 300 + "fetch(" + "a+" * 5000
    t = time.perf_counter()
    run(evil)
    assert time.perf_counter() - t < 5


def test_url_last_key_keeps_method():
    f = by_value(
        run('$.ajax({type:"POST",url:"/api/ajlast"});axios.request({method:"patch",url:"/api/r"})')
    )
    assert f["/api/ajlast"].method == "POST" and f["/api/r"].method == "PATCH"


def test_method_not_taken_from_unrelated_object():
    f = by_value(
        run('fetch("/api/list").then(function(r){return r.json()}); var o={method:"DELETE"};')
    )
    assert f["/api/list"].method is None


def test_concatenated_full_url_has_no_truncated_duplicate():
    assert list(by_value(run('x="https://api.example.com/api/v1/users/"+id'))) == [
        "https://api.example.com/api/v1/users/{id}"
    ]


def test_numeric_and_placeholder_only_paths_are_noise():
    js = 'a="/160";b="/0/0";c="/SQ";d="/.{x}";e="/{id}";f="/ok/path";g="/.well-known/security"'
    assert sorted(by_value(run(js))) == ["/.well-known/security", "/ok/path"]
