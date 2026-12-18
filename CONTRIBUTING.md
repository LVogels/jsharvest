# Contributing

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest -q && ruff check src tests && black --check src tests
```

Ground rules (they are guardrails, not preferences):

* **Scope is enforced in one place**: `Fetcher.get`. Never add another code path that makes
  network requests.
* Extractors are pure functions `extract(js, source) -> list[Finding]`. Keep regexes bounded
  (no nested unbounded quantifiers); add an adversarial-input test for new ones.
* Secrets are masked by default and are never validated against a real service.
* No live targets in tests: mock HTTP with `respx`. Fixtures must use documented example values
  or obviously fake data, and provider-shaped tokens are assembled in `tests/conftest.py`.
* No exploitation, fuzzing or scanning features.
