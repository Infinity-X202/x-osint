# X OSINT PRO — Technical Documentation

Version 2.0.0. Python 3.11+. Pure Python; no compiled code of its own.

## Layout

```
start.sh  install.sh  update.sh  uninstall.sh
requirements.txt            required packages
requirements-optional.txt   YARA, Pillow, keyring
requirements-dev.txt        test-only packages
x_osint.py                  compatibility shim -> xosint.cli
xosint/
  __init__.py     version and product constants
  cli.py          argparse commands; no command opens the console
  engine.py       planning, parallel execution, correlation, persistence
  classify.py     input validation and type detection
  models.py       Target, Finding, ModuleRun, Investigation, merge()
  config.py       validated settings, credential store, redaction
  db.py           SQLite: cache, history, provider state, file baselines, migrations
  net.py          HttpClient (throttle, retry, cache, size cap), Dns, ASN lookup
  log.py          JSON-lines rotating log with secret redaction
  paths.py        per-user directories, private file writes
  mailsec.py      SPF / DMARC / DKIM / MTA-STS / TLS-RPT assessment
  stix.py         STIX 2.1 bundle builder, read-only TAXII 2.1 client
  external.py     adapters for optional external programs
  reports.py      HTML, JSON, CSV, PDF, STIX export
  i18n.py         English, Italian, Roman Urdu interface strings
  providers/      optional API adapters and their state machine
  plugins/        one file per intelligence module
  ui/app.py       Rich console application
  ui/viewer.py    Textual full-screen results browser
  data/platforms.json          username platform catalog
  data/rules/*.yar             baseline YARA rules
tools/build_platform_catalog.py   rebuilds the catalog from pinned upstream commits
tests/                            see docs/TEST_RESULTS.md
```

## Execution flow

1. `classify(raw, hint)` validates the input and returns a `Target` (`email`, `username`, `phone`, `domain`, `ip`, `url`, `hash`, `file`, `cve`). Defanged indicators (`hxxp://`, `[.]`) are refanged. Invalid input raises `InputError`; nothing is sent anywhere.
2. `Engine.plan()` asks every enabled plugin for the targets it derives from the input (an email also yields its domain, a URL its host, and so on).
3. `Engine.run()` executes the plan on an asyncio loop. Each plugin runs in a worker thread (`asyncio.to_thread`) under a semaphore of `max_parallel` and a `module_timeout`. Progress events (`plan`, `start`, `progress`, `done`, `finished`) drive the live display.
4. A plugin marked `active = True` is not run unless the caller declared authorization; it yields a single *unavailable* finding instead.
5. An exception or timeout inside a plugin becomes a *failed* finding and a `ModuleRun` with the error. One module cannot take down a scan.
6. Findings are deduplicated by `merge()`, cross-module rules in `correlate()` add conclusions, and the investigation is saved to SQLite unless `store_history` is off.

## Findings

`Finding(module, title, value, status, confidence, category, source, source_url, severity, remediation, evidence, subject, sources, observed_at)`

- `status`: `confirmed`, `unverified`, `unavailable`, `failed`. *Unavailable* and *failed* always have confidence 0.
- Confidence baselines: local computation 100, authoritative 95, registry 90, third party 75, heuristic 50.
- Deduplication key: SHA-256 of `(category, title, subject, value)`. When two sources report the same thing, their names are combined and confidence becomes `1 − (1 − a)(1 − b)`, capped at 99.
- A reputation verdict of *malicious* is promoted to a confirmed conclusion only when at least two independent sources agree.

## Writing a plugin

```python
from xosint.plugins import Plugin, register

@register
class Example(Plugin):
    name = "example"
    title = "Example Module"
    description = "What it does, in one line."
    accepts = ("domain",)
    active = False            # True if it contacts the target itself

    def run(self, ctx, target):
        answer = ctx.dns.query(target.value, "TXT")
        if answer.status != "ok":
            return [self.failed("TXT lookup", answer.status, source="DNS")]
        return [self.found("TXT records", answer.records, source="DNS", category="dns")]
```

`ctx` provides `config`, `http`, `dns`, `db`, `providers`, `log`, `authorized`, `options`, `redact()` and `progress()`. Use `self.found`, `self.unavailable` and `self.failed`; never return a value you did not observe.

User plugins are loaded from `<config dir>/plugins/*.py` only when `allow_user_plugins` is true. They run with the full privileges of the program, so the setting is off by default. A plugin that fails to import is reported at startup and skipped.

## Network behaviour

- `HttpClient`: one `requests.Session`; per-host minimum interval (`rate_limit_per_host`); bounded retries with backoff on connection errors and 5xx; HTTP 429 raises `RateLimited` immediately and marks the provider; response bodies are capped; GET responses can be cached in SQLite for `cache_ttl`. System proxy variables are ignored unless `use_system_proxy` is true.
- `Dns`: system resolver first. On error or timeout (not on "no such record") the query is retried against the `dns_fallback` resolvers. Answers carry one of `ok`, `nodata`, `nxdomain`, `timeout`, `error`, so modules can tell "does not exist" from "could not ask".
- TLS certificate validation uses the system trust store plus the `certifi` bundle.
- The User-Agent identifies the tool and version; it is not disguised as a browser.

## Providers

`providers/__init__.py` defines one small adapter per service (VirusTotal, Shodan, Censys, AbuseIPDB, AlienVault OTX, GreyNoise, IPinfo, SecurityTrails, urlscan.io, abuse.ch URLhaus). `ProviderManager` resolves the key, calls the adapter, and records the state (`not configured`, `configured`, `available`, `unavailable`, `rate-limited`) in the database. urlscan.io search works without a key. A missing key produces an *unavailable* finding, never an error.

## Credentials

Lookup order: environment variable `XOSINT_KEY_<NAME>`, then the OS keyring (when `credential_backend` is `keyring`), then `credentials.json` in the configuration folder (mode 0600, written atomically, not encrypted). Every known secret is passed through `redact()` before text reaches the log, the screen, the provider-state table or a report.

## Database

SQLite in `<data dir>/x-osint.db`. The schema version is `PRAGMA user_version`; `MIGRATIONS` in `db.py` is an ordered list applied inside a transaction on open. To change the schema, append a migration; never edit an existing one. A database written by a newer version than the program is refused rather than modified.

Tables: HTTP cache, investigations (full JSON plus indexed columns), provider state, file integrity baselines.

## External programs

`external.py` runs `subfinder`, `amass` and `exiftool` when they are on the PATH: argument lists only (no shell), no standard input, a timeout, capped output. They are separate programs invoked over their command line; none of their code is included. Absent tools simply make the related source *unavailable*.

## Platform catalog

`tools/build_platform_catalog.py` merges the site lists of Sherlock and Maigret (both MIT) at pinned commits into `xosint/data/platforms.json`: 4,399 entries in 22 categories, each with URL template, detection method, category and stated limitations. Only entries that can be checked with a plain, unauthenticated GET are kept: sites that upstream marks as disabled, protected, needing activation or needing custom headers are excluded. Rebuild with:

```bash
python tools/build_platform_catalog.py --sherlock sherlock.json --maigret maigret.json \
    --sherlock-commit <sha> --maigret-commit <sha>
```

## Reports

`reports.export(investigation, formats, directory)` writes files named after the investigation ID with mode 0600. HTML is a single file with inline CSS and JavaScript and a Content-Security-Policy that forbids loading anything else; all remote data is HTML-escaped. CSV cells that begin with `=`, `+`, `-` or `@` are prefixed with an apostrophe to prevent spreadsheet formula injection. STIX output contains an `indicator` object only when a source actually flagged the target.

## Versioning

`xosint.__version__` follows semantic versioning. The database schema version and the catalog generation date are independent and shown by `doctor`.

## Running the tests

```bash
python -m unittest discover -s tests -t .                        # offline suite
XOSINT_LIVE=1 python -m unittest tests.test_live                 # real internet, reserved example targets
XOSINT_INSTALL_TEST=1 python -m unittest tests.test_install      # real clean install, needs internet
```
