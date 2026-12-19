# X OSINT PRO — User Guide

## 1. Install and start

```bash
bash start.sh
```

The first launch sets everything up in a `.venv` folder next to the program and then opens the console. Later launches start immediately. Nothing is installed system-wide and root is never needed.

Requirements: Python 3.11 or newer with the `venv` module (`sudo apt install python3 python3-venv` on Kali or Debian), and internet access for the first launch.

| Script | Purpose |
|--------|---------|
| `start.sh` | Start the program; installs on first run |
| `install.sh` | Install or repair. `--optional` adds YARA, image metadata and keyring support. `--global` adds an `x-osint` command in `~/.local/bin` |
| `update.sh` | Update the code (git checkouts) and dependencies. Your data is untouched |
| `uninstall.sh` | Remove the environment and the `x-osint` command. `--purge-data` also deletes settings, keys, history and reports |

## 2. The console

Type the number of a menu entry and press Enter. `00` exits.

- **01–12** run an analysis. You are asked for the target; option 01 detects the type for you.
- **13** browses the username platform catalog.
- **14** reopens saved investigations.
- **15** exports a saved investigation as a report.
- **16** manages API keys.
- **17** changes settings, including language and theme.
- **18** shows diagnostics: what is installed, what is configured.

### Authorization question

Modules 03 (username), 08 (website) and 09 (SSL) send requests to the target itself or to the platforms being checked. Before they run, the console asks whether you own the target or have explicit permission. If you answer no, those modules are skipped and reported as *unavailable*; passive modules still run.

### Reading results

After a scan you see a summary, any security observations with remediation advice, and the findings table. Under the table:

| Key | Action |
|-----|--------|
| Enter | Back to the menu |
| `/text` | Show only findings containing *text* |
| `s` | Filter by status |
| `d 3` | Full details and evidence of row 3 |
| `a` | Show everything, including unavailable and failed entries |
| `e` | Export this investigation |
| `v` | Open the full-screen viewer: arrow keys to move, `/` to search, `q` to close |

### Statuses and confidence

| Status | Meaning |
|--------|---------|
| confirmed | Observed directly or stated by an authoritative source |
| unverified | A candidate or heuristic that was not independently checked |
| unavailable | Could not be obtained (no key, not authorized, not supported) |
| failed | The query was attempted and errored |

Confidence is a 0–100 estimate of how reliable that kind of evidence is: 100 for local computation, 95 for authoritative sources such as DNS, 90 for registries, 75 for third-party services, 50 for heuristics. When independent sources agree, the confidence rises.

## 3. Command line

Every function is also available without the menu:

```bash
bash start.sh scan TARGET [--type TYPE] [--modules a,b] [--authorized] [--format html,json,csv,pdf,stix] [--out DIR] [--json]
bash start.sh history [--search TEXT]
bash start.sh report ID --format html,pdf
bash start.sh providers [--test NAME]
bash start.sh set-key NAME        # the key is read from a hidden prompt or from standard input
bash start.sh remove-key NAME
bash start.sh config [KEY [VALUE]]
bash start.sh catalog --search TEXT [--category NAME]
bash start.sh purge [--older-than DAYS | --cache] [--yes]
bash start.sh modules
bash start.sh doctor
```

Exit codes: 0 success, 1 unexpected error, 2 invalid input, 130 interrupted.

`--authorized` is your declaration that the target is yours or that you have permission. Without it, active modules are skipped.

## 4. API keys

Menu **16** lists every provider with its state:

| State | Meaning |
|-------|---------|
| not configured | No key stored; the provider is skipped |
| configured | A key is stored but has not been used yet |
| available | The last request succeeded |
| unavailable | The last request failed (bad key, outage) |
| rate-limited | The provider asked the tool to slow down; it is retried later |

Type a provider's number to enter a key, `t 3` to test provider 3, `r 3` to remove its key.

Where keys are kept, in order of precedence:

1. Environment variables named `XOSINT_KEY_<PROVIDER>`, for example `XOSINT_KEY_VIRUSTOTAL`. Nothing is written to disk.
2. The operating system keyring, if you set `credential_backend` to `keyring` and installed the optional packages.
3. A file in the configuration folder, readable only by your user account. This file is not encrypted; use the keyring or environment variables on shared machines.

Keys are removed from log entries, error messages and reports before anything is written.

## 5. Settings

Menu **17**, or `bash start.sh config KEY VALUE`.

| Setting | Meaning |
|---------|---------|
| `language` | `en`, `it` or `ur` (Roman Urdu). The interface is translated; finding titles stay in English so reports are identical in every language |
| `theme` | `matrix`, `neon` or `ice` |
| `animations` | Animated banner on start |
| `http_timeout`, `dns_timeout`, `module_timeout` | Time limits in seconds |
| `max_parallel` | Modules that run at the same time |
| `rate_limit_per_host` | Minimum seconds between requests to the same host |
| `cache_ttl` | How long public lookups are cached |
| `store_history` | Set to false to keep nothing about your investigations |
| `retention_days` | Automatically delete investigations older than this (0 keeps them) |
| `username_max_sites` | How many platforms a username scan checks (default 200, the most popular first) |
| `dkim_selectors` | Extra DKIM selectors to try |
| `dns_fallback` | Public resolvers used when your own resolver fails |
| `yara_rules_dir` | Folder with your own YARA rules |
| `credential_backend` | `file` or `keyring` |

## 6. Module notes

**Phone.** Results come from the public numbering plan. The carrier shown is the one the range was originally assigned to; a ported number may be with another operator. The tool cannot and does not try to identify the subscriber or locate the device.

**Username.** A hit means a public profile page exists at that address, not that it belongs to the same person. Every hit is re-tested with a random username that cannot exist; platforms that answer "found" for everything are discarded. Platforms that require a login or block automated requests are reported as unavailable.

**Email.** DKIM can only be checked for selectors the tool knows or that you add, because the protocol has no way to list them. "No DKIM record at known selectors" is therefore unverified, not a confirmed absence.

**Website and SSL.** These are ordinary requests and handshakes. Nothing is fuzzed, brute-forced or exploited.

**Subdomains.** Names come from certificate transparency logs and optional sources, then each is resolved. Names that no longer resolve are kept as unverified.

**File.** Files are read, never executed. YARA scanning needs `bash install.sh --optional`. The bundled rules are a small baseline; point `yara_rules_dir` at your own rule set for real coverage. Scanning the same file again compares it with the hash recorded the first time.

**Threat indicators.** A verdict of malicious is shown as confirmed only when at least two independent sources agree. TAXII 2.1 collections can be added with:

```bash
bash start.sh config taxii_servers '[{"name":"myfeed","api_root":"https://taxii.example/api1/","collection":"COLLECTION-ID"}]'
bash start.sh set-key taxii:myfeed      # enter user:password, or a bearer token
```

## 7. Your data

| What | Where |
|------|-------|
| Settings and stored keys | `~/.config/x-osint-pro/` |
| Database, logs, reports | `~/.local/share/x-osint-pro/` |

Set the `XOSINT_HOME` environment variable to keep everything in one folder of your choice. To remove data: `bash start.sh purge`, or `bash uninstall.sh --purge-data` for everything.

## 8. Troubleshooting

| Problem | What to do |
|---------|------------|
| "Python 3.11 or newer was not found" | `sudo apt install python3 python3-venv` |
| Installation fails | Check the internet connection and run `bash install.sh` again |
| A module shows *failed* | Open its details (`d N`) to read the error; `bash start.sh doctor` shows what is missing |
| Many DNS lookups time out | Your resolver is dropping queries; the fallback resolvers in `dns_fallback` are used automatically |
| A provider shows *rate-limited* | Wait; the free quota resets on the provider's schedule |
| PDF export fails | Run `bash install.sh` to restore the `reportlab` package |
