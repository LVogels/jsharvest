# ruff: noqa: E501
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"

# Provider-shaped fake tokens are assembled at test time so that no committed file contains a
# string that secret scanners (e.g. GitHub push protection) would flag. All values are
# documented examples or obviously fake.
_PARTS = {
    "SLACK": ("xoxb-1", "23456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"),
    "GH": ("ghp_aB", "cDeFgHiJkLmNoPqRsTuVwXyZ0123456789"),
    "STRIPE_TEST": ("sk_tes", "t_4eC39HqLyjWDarjtT1zdp7dc"),
    "STRIPE_PUB": ("pk_tes", "t_TYooMQauvdEDq54NiTphI7jx"),
    "GOOGLE_A": ("AIzaSy", "A-1234567890abcdefghijklmnopqrstu"),
    "GOOGLE_B": ("AIzaSy", "B-1234567890abcdefghijklmnopqrstu"),
}

_SECRETS_JS = '// Hand-written sample. Only documented example / obviously fake values.\nconst mapsKey = "{{GOOGLE_B}}"; // used by google.maps loader\nconst aws = { accessKeyId: "AKIAIOSFODNN7EXAMPLE", aws_secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" };\nconst stripeTest = "{{STRIPE_TEST}}";\nconst stripePub = "{{STRIPE_PUB}}";\nconst slack = "{{SLACK}}";\nconst gh = "{{GH}}";\nconst firebaseConfig = {\n  apiKey: "{{GOOGLE_A}}",\n  authDomain: "demo-app.firebaseapp.com",\n  projectId: "demo-app",\n};\nconst jwtExample = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";\nconst cfg = { apiKey: "q8Zr2LmX9vTn4KpW7sYb3Hc6", password: "changeme123", token: "YOUR_TOKEN_HERE", secret: "authenticationFailedMessage" };\n'

_APP_MAP = '{"version": 3, "file": "app.js", "mappings": "", "sources": ["webpack://app/./src/api.ts", "webpack://app/./node_modules/lodash/lodash.js", "webpack://app/./src/empty.ts"], "sourcesContent": ["export const users = () => fetch(\'/api/v2/original/users\');\\nconst k = \'{{STRIPE_TEST}}\';\\n", "var _ = \'/lodash/never\';", null]}'


def _fill(template: str) -> str:
    for name, parts in _PARTS.items():
        template = template.replace("{{" + name + "}}", "".join(parts))
    return template


@pytest.fixture(scope="session", autouse=True)
def _generated_fixtures():
    """Write the secret-bearing fixtures (git-ignored) before any test reads them."""
    (FIXTURES / "secrets.js").write_text(_fill(_SECRETS_JS), encoding="utf-8")
    (FIXTURES / "app.js.map").write_text(_fill(_APP_MAP), encoding="utf-8")


@pytest.fixture
def fx():
    def read(name: str) -> str:
        return (FIXTURES / name).read_text(encoding="utf-8")

    return read
