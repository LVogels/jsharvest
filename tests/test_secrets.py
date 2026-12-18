from jsharvest.extract import secrets
from jsharvest.extract.secrets import mask, shannon_entropy


def by_note(findings):
    return {f.note: f for f in findings}


def test_masked_by_default(fx):
    js = fx("secrets.js")
    out = secrets.extract(js, "s.js")
    notes = by_note(out)
    assert "AWS Access Key ID" in notes
    assert "AKIAIOSFODNN7EXAMPLE" not in " ".join(f.value for f in out)
    assert notes["AWS Access Key ID"].value == "AKIA" + "*" * 12
    for raw in (
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "ghp_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
        "q8Zr2LmX9vTn4KpW7sYb3Hc6",
    ):
        assert raw not in " ".join(f.model_dump_json() for f in out)


def test_raw_mode(fx):
    out = secrets.extract(fx("secrets.js"), "s.js", raw=True)
    assert "AKIAIOSFODNN7EXAMPLE" in {f.value for f in out}


def test_provider_rules(fx):
    notes = by_note(secrets.extract(fx("secrets.js"), "s.js"))
    for name in (
        "AWS Secret Access Key",
        "Stripe secret key (test)",
        "Stripe publishable key",
        "Slack token",
        "GitHub token",
    ):
        assert name in notes, name


def test_public_by_design_tags(fx):
    out = secrets.extract(fx("secrets.js"), "s.js")
    notes = {f.note: f for f in out}
    assert "public-by-design" in notes["Firebase config apiKey"].tags
    assert "public-by-design" in notes["Google Maps browser key"].tags
    assert "public-by-design" in notes["Stripe publishable key"].tags
    assert "public-by-design" not in notes["Slack token"].tags


def test_jwt_example_filtered_but_real_shape_found():
    sample = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    assert secrets.extract(f'x="{sample}"', "s.js") == []
    import base64
    import json

    header, _, sig = sample.split(".")[0], None, sample.split(".")[2]
    payload = (
        base64.urlsafe_b64encode(json.dumps({"sub": "42", "role": "admin"}).encode())
        .decode()
        .rstrip("=")
    )
    other = f"{header}.{payload}.{sig}"
    assert [f.note for f in secrets.extract(f'x="{other}"', "s.js")] == ["JWT"]


def test_generic_filters(fx):
    generic = [f for f in secrets.extract(fx("secrets.js"), "s.js") if "generic" in f.tags]
    assert len(generic) == 1  # only the random apiKey; placeholder/password/i18n filtered
    assert generic[0].value == mask("q8Zr2LmX9vTn4KpW7sYb3Hc6")


def test_url_credentials_masked():
    out = secrets.extract('u="https://admin:Sup3rS3cretPw@db.example.com/x"', "s.js")
    assert out[0].note == "Credentials in URL"
    assert "Sup3rS3cretPw" not in out[0].value


def test_private_key_header_only():
    out = secrets.extract(
        'k="-----BEGIN RSA PRIVATE KEY-----\\n'
        "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\\n"
        '-----END RSA PRIVATE KEY-----"',
        "s.js",
    )
    assert out and "MIIBOg" not in out[0].value


def test_mask_and_entropy():
    assert mask("short") == "*****"
    assert mask("abcdefghijklmnop") == "abc" + "*" * 12
    assert mask("a" * 15) == "*" * 15  # short values are fully hidden
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2


def test_documented_example_keys_are_low_and_ui_strings_ignored():
    from jsharvest.models import JsSource, Severity
    from jsharvest.pipeline import analyze

    r = analyze(
        [
            JsSource(
                "a.js",
                'k="AKIAIOSFODNN7EXAMPLE"; '
                'o={secret:"showSecretField1",apiKey:"someVeryLongCamelCaseIdentifier9"}',
            )
        ]
    )
    assert [(f.note, f.score) for f in r.findings if f.type.value == "secret"] == [
        ("AWS Access Key ID", Severity.LOW)
    ]


def test_jwt_regex_is_not_quadratic():
    import time

    t = time.perf_counter()
    secrets.extract("-eyJ" * 50000, "s.js")
    assert time.perf_counter() - t < 3


def test_token_in_path_not_emitted_as_endpoint():
    from jsharvest.models import JsSource
    from jsharvest.pipeline import analyze

    r = analyze(
        [
            JsSource(
                "a.js",
                'fetch("https://discord.example.com/api/webhooks/1234/q8Zr2LmX9vTn4KpW7sYb3Hc6dFgJ5aNe")',
            )
        ]
    )
    assert not [f for f in r.findings if f.type.value == "endpoint"]
