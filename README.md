# X OSINT PRO — BEAST EDITION

**Created by INFINITY X BEAST** · version 2.0.0

One terminal console for open-source intelligence: give it an email, username, phone number, domain, IP, URL, hash or file, and it works out what the input is, runs every module that applies in parallel, and shows what it found — with the source, a confidence score and an honest status for every line.

![X OSINT PRO main menu](assets/demo-interface.svg)

> For authorized security research only. Checks that contact a target directly run only after you confirm that you own it or have explicit permission to assess it.

## Quick start

```bash
git clone https://github.com/Infinity-X202/x-osint.git
cd x-osint
bash start.sh
```

That is the only command you need. The first launch creates a private Python environment in `.venv`, installs the dependencies and opens the console. No root is required. You need Python 3.11 or newer; on a fresh Kali or Debian system, `sudo apt install python3 python3-venv` provides it.

## What it does

| # | Module | Input | What you get |
|---|--------|-------|--------------|
| 01 | Automatic Deep Intelligence | anything | Detects the input type and runs every module that applies |
| 02 | Email Intelligence | email | Syntax, MX, SPF, DMARC, DKIM (known selectors), MTA-STS, TLS-RPT, mail security grade |
| 03 | Username Intelligence | username | Public profile check across a catalog of 4,399 platforms, each hit re-tested with a control username |
| 04 | Global Phone Intelligence | phone | Validity, country, region, number type, original carrier, time zones, formats |
| 05 | Domain Intelligence | domain | Registration data over RDAP: registrar, dates, status, name servers |
| 06 | IP Intelligence | IPv4 / IPv6 | Address class, reverse DNS, ASN and network owner, optional reputation and exposure |
| 07 | DNS & Mail Security | domain | Records, DNSSEC, CAA, wildcard detection, mail authentication review |
| 08 | Website Security Analysis | URL | Security headers, cookies, CSP review, technology fingerprint, security.txt (non-destructive) |
| 09 | SSL Certificate Intelligence | domain | Trust, expiry, issuer, chain, hostname match, key strength, TLS versions |
| 10 | Subdomain Intelligence | domain | Passive discovery from certificate transparency and optional sources, DNS-validated |
| 11 | File Intelligence | file path | Hashes, real type vs extension, entropy, metadata, YARA matches, integrity baseline |
| 12 | Threat Indicator Analysis | IP, domain, URL, hash, CVE | Reputation from configured sources, TAXII feeds, STIX 2.1 export |

Every finding carries one of four statuses, and the tool never fills a gap with a guess:

| Status | Meaning |
|--------|---------|
| **confirmed** | Observed directly or stated by an authoritative source |
| **unverified** | A candidate or heuristic that was not independently checked |
| **unavailable** | Could not be obtained: no API key, not authorized, or not supported |
| **failed** | The query was attempted and returned an error |

![Results view](assets/demo-results.svg)

## Commands

```bash
bash start.sh                                   # interactive console
bash start.sh scan example.org                  # analyse one target
bash start.sh scan example.org --authorized     # include active checks (your own or permitted targets only)
bash start.sh scan +390212345678 --format html,pdf
bash start.sh scan suspicious.bin --type file --format json,stix
bash start.sh history                           # saved investigations
bash start.sh report XO-20261219-101500-a1b2c3 --format html,json,csv,pdf,stix
bash start.sh providers                         # API provider status
bash start.sh set-key virustotal                # store an API key (prompted, never echoed)
bash start.sh config language it                # en, it or ur (Roman Urdu)
bash start.sh catalog --search github           # search the platform catalog
bash start.sh doctor                            # system diagnostics
bash start.sh --help
```

Optional extras:

```bash
bash install.sh --optional    # YARA engine, image metadata, OS keyring
bash install.sh --global      # adds an `x-osint` command to ~/.local/bin
bash update.sh                # pull the latest version and refresh dependencies
bash uninstall.sh             # remove the environment; add --purge-data to delete your data too
```

## API keys are optional

The tool is useful with no keys at all. Adding keys for VirusTotal, Shodan, Censys, AbuseIPDB, AlienVault OTX, GreyNoise, IPinfo, SecurityTrails, urlscan.io or abuse.ch unlocks reputation, exposure and extra subdomain sources. Configure them from menu **16** or with `set-key`. Keys are never written to logs, reports or the source tree.

## Reports

HTML (self-contained, searchable, expandable evidence), JSON, CSV, PDF and STIX 2.1. Each report has an investigation ID, executive summary, findings with evidence, sources, timestamps, confidence scores, security observations and remediation advice.

## What it does not do

- It does not identify who owns a phone number and does not locate a phone. Phone data describes the number range, not the subscriber.
- It does not log in to, bypass or scrape behind the authentication of any platform.
- It does not exploit anything. Website and TLS checks are ordinary requests and handshakes.
- It has been tested on Windows under Git Bash, not yet on Kali Linux itself. See [known limitations](docs/KNOWN_LIMITATIONS.md).

## Documentation

- [User guide](docs/USER_GUIDE.md)
- [Technical documentation](docs/TECHNICAL.md)
- [Test results](docs/TEST_RESULTS.md)
- [Known limitations](docs/KNOWN_LIMITATIONS.md)
- [Third-party components and licences](THIRD_PARTY_LICENSES.md)
- [Commercial licensing assessment](docs/COMMERCIAL_LICENSING.md)

## Legal

Use this tool only on systems, accounts and data you own or are explicitly authorized to assess, and in line with the law where you are and the terms of the services you query. The authors accept no liability for misuse.
