# X OSINT PRO — Test Results

Run on 19 December 2026. Version 2.0.0.

**Test machine:** Windows 11 (build 26300), Python 3.14.4 and Python 3.11, shell scripts executed with Git Bash.
**Not tested:** Kali Linux or any other Linux system. No Linux environment was available on the test machine. The scripts are written for bash on Linux and were exercised under Git Bash, which is a close but not identical environment. Run the install test below on Kali before shipping to customers.

## Summary

| Suite | Kind | Tests | Result |
|-------|------|-------|--------|
| `tests/test_core.py` | Unit, offline | 29 | pass |
| `tests/test_modules.py` | Module logic with **simulated** network | 48 | pass |
| `tests/test_integration_local.py` | **Real** sockets, HTTP and TLS against servers on 127.0.0.1 | 14 | pass |
| `tests/test_reports.py` | Report generation, real files | 8 | pass |
| `tests/test_ui.py` | Console, viewer and command line | 24 | pass |
| `tests/test_install.py` | Script checks (3) and **real** clean install (1) | 4 | pass |
| `tests/test_live.py` | **Real** internet, reserved example targets | 5 | pass |
| **Total** | | **132** | **all pass** |

Dependency audit: `pip-audit` on `requirements.txt` plus the optional packages reported no known vulnerabilities. `yara-python` could not be included in that audit run because it has no prebuilt package for Python 3.14 on Windows.

## What each kind of test proves

### Simulated (no real network)

`test_modules.py` replaces the HTTP client and the DNS resolver with test doubles that return prepared answers. These tests prove that each module interprets answers correctly and reports errors honestly. They do **not** prove that the real services still answer in the expected format.

Covered this way: email and mail-security assessment (SPF, DMARC, DKIM, MTA-STS), RDAP parsing, DNS analysis, IP intelligence, subdomain merging and wildcard handling, username probing with the control check, threat indicator logic, TAXII matching, and **all ten API provider adapters**. No provider API key was available, so no provider adapter has been run against its real service.

### Real, local

- **HTTP client** against a local server: redirects, caching, HTTP 429 handling, retries on 503, body size cap, connection refusal, per-host rate limiting.
- **Website module** against a deliberately weak local site: missing headers, cookie flags, version disclosure, technology fingerprint, security.txt.
- **TLS module** against local TLS servers with generated certificates: self-signed, trusted, wrong hostname, expired, 1024-bit RSA key, closed port.
- **Phone module** with the example numbers shipped in the `phonenumbers` library (no real subscriber numbers).
- **File module** on generated files: hashes, type detection, disguised executable, image metadata, integrity baseline, YARA. The EICAR test string is scanned from memory because antivirus software deletes it when written to disk.
- **Database**: migrations from an empty and from an older schema, refusal of a newer schema, cache expiry, history, purge.
- **Reports**: JSON round trip, CSV formula-injection defence, HTML well-formedness and escaping of hostile input, PDF generation including a 600-finding report, STIX bundle structure.
- **Interface**: every menu entry driven with scripted keystrokes at widths of 40, 60, 80 and 120 columns, in English, Italian and Roman Urdu; invalid input; API key entry (the key must not appear on screen or in the log); settings; the Textual viewer driven with simulated key presses; every CLI command and its exit codes.

### Real, clean install

`test_install.py` with `XOSINT_INSTALL_TEST=1` copies the project into an empty folder whose path contains a space, then:

1. runs `bash start.sh --version`, which must create the environment and download the dependencies by itself;
2. runs it again and checks nothing is reinstalled;
3. runs `doctor`, a phone scan exporting all five report formats, and the offline test suite inside the new environment;
4. starts the interactive console through `start.sh` and exits it;
5. runs `install.sh --optional --global` and calls the resulting `x-osint` command from another folder;
6. runs `update.sh`;
7. runs `uninstall.sh`, checks that data is kept by default, that `--purge-data` asks first and then deletes it, and that a file named `x-osint` that the tool did not create is left alone.

This passed with a fresh Python 3.11 environment and with a fresh Python 3.14 environment.

### Real, internet

`test_live.py` with `XOSINT_LIVE=1` ran against the public internet:

| Test | Target | Result |
|------|--------|--------|
| DNS and mail security | `example.com` | pass |
| RDAP registration | `example.com` | pass |
| IP intelligence (reverse DNS, ASN) | `8.8.8.8` | pass |
| TLS and website assessment | `https://example.org/` | pass |
| Non-existent domain | a name under `.example` | pass |

`example.com` and `example.org` are reserved by IANA for documentation and testing.

## Not covered by any real test

- Anything on Kali Linux.
- Provider adapters against the real services (simulated only).
- Certificate-transparency sources (crt.sh, Cert Spotter) were used in manual runs during development but have no automated live test, because they are frequently slow or unavailable.
- Username probing against real platforms at scale. The detection rules for the 4,399 platforms come from upstream projects and have not been individually verified.
- The external tool adapters (`subfinder`, `amass`, `exiftool`): none of these programs was installed on the test machine, so the code that runs them and parses their output has never been executed.
- `yara-python`: YARA scanning was tested with `yara-x` only.
- The OS keyring backend on Linux.
- A TAXII server (simulated only).

## Bugs found by these tests and fixed before delivery

| Bug | Found by |
|-----|----------|
| The full-screen viewer crashed on start (attribute name collided with the Textual framework) | Viewer test |
| The TLS module crashed when the target was an IP address | Local TLS tests |
| An executable renamed to `.pdf` was not flagged as an extension mismatch | File module test |
| A valid certificate was reported as untrusted on systems with a sparse trust store | Manual live run |
| DNSSEC and TXT lookups failed behind resolvers that drop them | Manual live run |
| Database connection left open when a migration was refused | Database test |

## Reproducing

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -t .
XOSINT_LIVE=1 python -m unittest tests.test_live
XOSINT_INSTALL_TEST=1 python -m unittest tests.test_install
```
