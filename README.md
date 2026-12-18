# jsharvest

[![CI](https://github.com/LVogels/jsharvest/actions/workflows/ci.yml/badge.svg)](https://github.com/LVogels/jsharvest/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

JavaScript recon for **authorized** web testing and bug bounty. `jsharvest` collects a target's
JavaScript (pages, `<script>` tags, source maps), then extracts API endpoints, paths, parameters,
interesting hostnames and possibly hardcoded secrets. Results are de-duplicated, scored and exported
in formats that chain into ffuf, Burp, httpx and nuclei.

> **Read the program policy first.** Only test targets you are authorized to test, and only
> with the rate limits and headers the program requires. jsharvest reads public JavaScript and
> reports what is in it. It does no exploitation, fuzzing or scanning, and it never validates a
> secret against the real service.

## Install

```bash
pip install git+https://github.com/LVogels/jsharvest
```

For development:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
```

## Usage

```bash
# Live: scope file is REQUIRED. Out-of-scope URLs are never requested, only logged.
jsharvest crawl https://app.example.com --scope scope.txt \
    -H "X-Bug-Bounty: yourhandle" --rate 5 --concurrency 5 --depth 1 -o out/

# Offline
jsharvest analyze ./js_folder/ -o out/
jsharvest analyze --har traffic.har -o out/
jsharvest analyze --burp items.xml -o out/
jsharvest analyze --urls urls.txt --scope scope.txt -o out/    # fetches, so scope is required
```

| Option | Meaning |
| --- | --- |
| `--scope FILE` | required for `crawl` and `analyze --urls` (see `scope.example.txt`) |
| `--rate N` | requests per second, default **5** |
| `--concurrency N` | parallel requests, default 5 |
| `-H "Name: value"` | extra header, repeatable (most programs require an identifying one) |
| `--depth N` | page crawl depth, default 1 (start page + same-host linked pages) |
| `--sourcemaps/--no-sourcemaps` | follow `//# sourceMappingURL=` (in scope only) |
| `--base-url URL` | (`analyze`) resolve paths to absolute URLs for `urls.txt` / Burp |
| `-o DIR` | write `endpoints.txt`, `findings.json`, `report.md` (+ `urls.txt`, `burp-sitemap.xml` when URLs can be resolved) |
| `--raw-secrets` | disable masking (prints a warning) |
| `--no-cache`, `--cache-dir` | control the on-disk response cache (`.jsharvest-cache/`) |

### Scope file

```
*.example.com          # any subdomain (NOT the apex)
example.com            # exact host, ports 80/443 only
example.com:8443       # exact host on one port   (example.com:* = any port)
!blog.example.com      # exclusion, always wins
```

Rules: leading `*.` wildcard only; IDN hosts are matched in punycode; anything that is not
`http(s)` is out of scope. Redirects are followed manually and **every hop** is scope-checked.

### Chaining

```bash
sed 's|^/||' out/endpoints.txt | ffuf -u https://app.example.com/FUZZ -w -   # paths
httpx -l out/urls.txt                                                         # absolute URLs
```
`{id}`-style placeholders are kept as-is in `endpoints.txt`. `burp-sitemap.xml` is a best-effort
Burp-style `<items>` file.

## What it finds

* **Endpoints**: quoted paths, full URLs, `fetch`/`axios`/`XMLHttpRequest`/`$.ajax` calls
  (with HTTP method when visible), template literals normalized to `/api/users/{id}`, GraphQL
  operations and `/graphql` paths. Query strings are stripped from endpoint values.
* **Params**: query-string names and JSON body keys (names only, never values).
* **Hosts**: in-scope subdomains (reported for scope review, **never auto-crawled**), third
  parties, S3/GCS/Azure buckets, private IPs.
* **Secrets** (masked by default): AWS, Google API, Stripe, Slack, GitHub, SendGrid, Twilio,
  Telegram, Firebase config, JWTs, private keys, credentials in URLs and generic `apiKey: "..."`
  assignments (entropy >= 3.5 + placeholder filter). Keys that are public by design (Google Maps
  browser keys, Firebase `apiKey`, Stripe publishable keys) are LOW.

### Scoring

* **HIGH**: `/admin`, `/internal`, `/debug`, `/actuator` paths; `/graphql` when introspection is
  referenced; non-public secrets; private IPs; internal-looking hostnames (`.internal`, `.corp`, ...).
* **MED**: versioned APIs (`/api/v1/...`) with object IDs; upload/export endpoints; new in-scope
  subdomains; cloud buckets; test-mode secret keys.
* **LOW**: everything else.

## Safety notes

* Fetched JavaScript is cached on disk in `.jsharvest-cache/` and may contain secrets. Keep that
  directory out of version control and delete it when the engagement ends.
* `--raw-secrets` writes unmasked values to the terminal and to `-o` files.
* Masking hides values under 16 characters completely and otherwise reveals at most a short
  (~20%) prefix. Findings carry a per-run keyed fingerprint so distinct secrets stay distinct.
* Endpoint paths that embed token-like segments are dropped (the secrets extractor reports them).
* Query strings are stripped from source URLs (HAR/Burp) and endpoint values.
* Scope exclusions also cover subdomains of the excluded host (`!blog.example.com` excludes
  `x.blog.example.com`). Custom `-H` headers go to every in-scope host the crawl touches.
* The crawler never follows links that look state-changing (`logout`, `delete`, `remove`, ...).

## Demo (local, deliberately vulnerable app)

Never demo against a real target. Use OWASP Juice Shop in Docker:

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
printf 'localhost:3000\n' > /tmp/scope.txt
jsharvest crawl http://localhost:3000 --scope /tmp/scope.txt -H "X-Bug-Bounty: demo" -o out/
```

## Development

```bash
pytest          # no live targets; HTTP is mocked with respx
ruff check . && black --check .
```

## Limitations

* Regex-based extraction: URLs assembled at runtime (e.g. Angular `HttpClient` wrappers) are only partially recovered, and some HTTP methods are unknown.
* No per-file CPU budget: extremely large or adversarial files can be slow.
* `-H` headers are sent to every in-scope host the crawl touches.
* The response cache stores raw JS (including any secrets) in `.jsharvest-cache/`.

## License

MIT. See [LICENSE](LICENSE).
