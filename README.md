# X OSINT v1.2

**A fast, menu-driven OSINT console for authorized security research.**

X OSINT turns public intelligence into a clean terminal workflow: email and DNS checks, domain and IP context, SSL visibility, file hashing, and local investigation history — all from one Kali-ready interface.

Created by **INFINITY X BEAST**.

![X OSINT terminal interface](assets/demo-interface.png)

---

## Why X OSINT

- **One console, fifteen modules.** Launch the tool, pick a number, get structured JSON.
- **Built for Kali and Linux.** First launch creates a local virtualenv and installs dependencies automatically.
- **Authorized by design.** Sensitive checks ask for ownership or explicit permission before they run.
- **Local-first results.** Save findings on disk, review history, and export a JSON report when you need it.
- **No root required.** Run it as a normal user after extracting the project.

Use X OSINT only on targets you own or are explicitly authorized to assess.

---

## Interface demo

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ X OSINT                                                                      │
│ CREATED BY INFINITY X BEAST                                                  │
│ Authorized security research | v1.2                                          │
└──────────────────────────────────────────────────────────────────────────────┘
 [01]  Email Intelligence
 [02]  Username Intelligence
 [03]  Global Phone Intelligence
 [04]  Domain Intelligence
 [05]  IP Intelligence
 [06]  DNS & MX Analysis
 [07]  Website Security Analysis
 [08]  SSL Certificate Intelligence
 [09]  Subdomain Intelligence
 [10]  File Metadata Analysis
 [11]  Threat Indicator Analysis
 [12]  Platform Database
 [13]  Investigation History
 [14]  Export Reports
 [15]  System Diagnostics
 [00]  Exit
X OSINT > Select module:
```

Example output from **IP Intelligence**:

```json
{
  "version": 4,
  "global": true,
  "private": false,
  "loopback": false,
  "reverse_pointer": "8.8.8.8.in-addr.arpa",
  "PTR": [
    "dns.google."
  ]
}
```

Example output from **Platform Database**:

```json
{
  "entries": 8,
  "platforms": [
    "GitHub",
    "GitLab",
    "Codeberg",
    "Dev.to",
    "Docker Hub",
    "Hugging Face",
    "PyPI",
    "npm"
  ],
  "note": "Manual links for authorized self-audit; no bulk account enumeration"
}
```

---

## Modules

| # | Module | What it does |
|---|---|---|
| 01 | Email Intelligence | Validates email syntax and inspects public MX, SPF, TXT, and DMARC records. Mailbox existence is not verified. |
| 02 | Username Intelligence | Builds manual review links for an authorized username. Links are candidates only. |
| 03 | Global Phone Intelligence | Returns numbering-plan metadata such as region, carrier label, and time zones. This is not live location or owner identity. |
| 04 | Domain Intelligence | Pulls public RDAP registration context for a domain. |
| 05 | IP Intelligence | Classifies an IP address and looks up reverse DNS for global addresses. |
| 06 | DNS & MX Analysis | Collects A, AAAA, MX, NS, TXT, CAA, SOA, DS, and DNSKEY records. |
| 07 | Website Security Analysis | Observes selected HTTPS security headers after authorization. Missing headers are observations, not confirmed vulnerabilities. |
| 08 | SSL Certificate Intelligence | Reads the TLS protocol, cipher, certificate, and remaining validity. |
| 09 | Subdomain Intelligence | Inspects A, AAAA, and CNAME records for a known subdomain. |
| 10 | File Metadata Analysis | Hashes a local file with SHA-256, SHA-512, and BLAKE2b. |
| 11 | Threat Indicator Analysis | Performs offline URL or host heuristics, such as embedded credentials or punycode. |
| 12 | Platform Database | Lists the built-in platform catalog used for manual review. |
| 13 | Investigation History | Shows locally saved module results. |
| 14 | Export Reports | Writes a timestamped JSON report of saved history. |
| 15 | System Diagnostics | Reports Python version, working directory, and dependency status. |

---

## Requirements

- Kali Linux, Debian, Ubuntu, or another Linux environment with Bash
- Python 3 with `venv`
- Internet access on first launch

Install Python tooling on Kali or Debian:

```bash
sudo apt update
sudo apt install python3 python3-venv
```

---

## Quick start

Clone the repository:

```bash
git clone https://github.com/Infinity-X202/x-osint.git
cd x-osint
```

Or extract the release ZIP, then enter the project directory.

Launch the console:

```bash
bash start.sh
```

On first launch, `start.sh` will:

1. Create a local `.venv`
2. Install dependencies from `requirements.txt`
3. Start the X OSINT menu

Then select a module number, review the JSON result, and choose whether to save it locally.

Exit the tool with:

```text
00
```

---

## Commands

Start X OSINT:

```bash
bash start.sh
```

Run the test suite after installation:

```bash
.venv/bin/python -m unittest -v
```

Run the tool directly with the project virtualenv:

```bash
.venv/bin/python x_osint.py
```

Install dependencies manually if needed:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

---

## Typical workflow

1. Start the console with `bash start.sh`.
2. Choose a module, for example `06` for DNS analysis or `08` for SSL certificate intelligence.
3. Enter the authorized target when prompted.
4. Review the JSON output in the terminal.
5. Save the result locally if you want it in history.
6. Use **Export Reports** to write a JSON file you can archive or share with your team.

History is stored in `history.jsonl`. Exported reports are saved as `report-YYYYMMDD-HHMMSS.json`.

---

## Project layout

```text
x-osint/
├── x_osint.py          # Main CLI application
├── start.sh            # Kali/Linux launcher
├── requirements.txt    # Python dependencies
├── platforms.json      # Manual username review catalog
├── test_osint.py       # Unit tests
├── TESTS.txt           # Last recorded test run
├── assets/
│   └── demo-interface.png
└── README.md
```

---

## Notes

- Username links are manual candidates. Account existence and identity are not verified.
- Phone results are numbering-plan metadata, not a live location lookup.
- Website header findings are contextual observations.
- Network tests in `TESTS.txt` use mocks, not live third-party services.
- Keep generated history and reports private if they contain investigation data.

---

## Legal

X OSINT is provided for authorized security research, education, and defensive review.

You are responsible for complying with applicable laws and for obtaining permission before assessing any system, domain, account, or network you do not own.

---

## Author

**INFINITY X BEAST**

GitHub: [Infinity-X202](https://github.com/Infinity-X202)
