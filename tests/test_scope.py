import pytest

from jsharvest.scope import Scope, ScopeError


def make(*lines: str) -> Scope:
    return Scope.parse("\n".join(lines))


def test_wildcard_matches_subdomains_not_apex():
    s = make("*.example.com")
    assert s.matches("https://app.example.com/x")
    assert s.matches("https://a.b.example.com/")
    assert not s.matches("https://example.com/")
    assert not s.matches("https://evilexample.com/")
    assert not s.matches("https://example.com.evil.net/")


def test_exact_and_exclusion_wins():
    s = make("*.example.com", "example.com", "!blog.example.com", "!*.staging.example.com")
    assert s.matches("https://example.com/")
    assert not s.matches("https://blog.example.com/")
    assert not s.matches("https://x.staging.example.com/")
    assert s.matches("https://staging.example.com/")  # the wildcard exclusion is subdomains only


def test_ports():
    s = make(
        "example.com",
        "api.example.com:8443",
        "any.example.com:*",
        "!admin.example.com:9000",
        "*.example.com",
    )
    assert s.matches("https://example.com/")
    assert s.matches("http://example.com/")
    assert not s.matches("https://example.com:8443/")  # no port rule -> default ports only
    assert s.matches("https://api.example.com:8443/")
    assert not s.matches("https://api.example.com:9999/")
    assert s.matches("https://any.example.com:31337/")
    assert not s.matches("https://admin.example.com:9000/")
    assert s.matches("https://admin.example.com/")


def test_exclusion_without_port_blocks_all_ports():
    s = make("*.example.com:*", "!blog.example.com")
    assert not s.matches("https://blog.example.com:8443/")


def test_idn_matches_punycode():
    s = make("*.bücher.example")
    assert s.matches("https://shop.xn--bcher-kva.example/")
    assert s.matches("https://shop.bücher.example/")


def test_non_http_and_garbage_out_of_scope():
    s = make("*.example.com")
    for url in (
        "ftp://a.example.com/",
        "javascript:alert(1)",
        "//a.example.com/",
        "not a url",
        "https://a.example.com:notaport/",
    ):
        assert not s.matches(url)


def test_userinfo_trick_not_in_scope():
    s = make("*.example.com")
    assert not s.matches("https://a.example.com@evil.net/")
    assert not s.matches("https://evil.net/a.example.com")


def test_trailing_dot_and_case():
    s = make("*.Example.COM")
    assert s.matches("https://APP.example.com./x")


def test_comments_blank_lines_and_scheme_prefix():
    s = make("# comment", "", "https://example.com/path  # trailing", "*.example.com")
    assert s.matches("https://example.com/")


@pytest.mark.parametrize(
    "bad", ["a*.example.com", "*.example.*", "example.com:abc", "ex ample.com", "!"]
)
def test_invalid_rules(bad):
    with pytest.raises(ScopeError):
        Scope.parse(f"*.ok.com\n{bad}")


def test_needs_inclusion():
    with pytest.raises(ScopeError):
        Scope.parse("!blog.example.com")


def test_host_status():
    s = make("*.example.com", "!blog.example.com")
    assert s.host_status("app.example.com:8443") == "in"
    assert s.host_status("blog.example.com") == "excluded"
    assert s.host_status("evil.net") == "out"


def test_idna2008_deviation_chars_cannot_alias_in_scope_host():
    s = make("boss.com", "*.boss.com")
    assert not s.matches("https://boß.com/x.js")  # httpx would connect to xn--bo-pla.com
    assert not s.matches("https://x.boß.com/")


def test_exclusion_covers_subdomains_of_excluded_host():
    s = make("*.example.com", "!blog.example.com")
    assert not s.matches("https://x.blog.example.com/")
