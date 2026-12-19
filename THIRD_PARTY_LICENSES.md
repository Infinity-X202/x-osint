# Third-Party Components

Inventory for X OSINT PRO 2.0.0. Licences were read from each project's repository or package metadata in December 2026.

## 1. Data included in this repository

| Component | Used for | Licence | Source |
|-----------|----------|---------|--------|
| Sherlock site list | Part of `xosint/data/platforms.json` | MIT | https://github.com/sherlock-project/sherlock at commit `9b8b14b1387c9a9bcf7f27207a5ee2a0eec1ac46` |
| Maigret site list | Part of `xosint/data/platforms.json` | MIT | https://github.com/soxoj/maigret at commit `3349c6cd2270d44d70e959f388cb2fca84d97e0d` |

The catalog is a converted and merged derivative of these two lists. The MIT licence requires the copyright and permission notices to accompany copies; they are in `licenses/Sherlock-MIT.txt` and `licenses/Maigret-MIT.txt` and must stay in any distribution.

- Sherlock: Copyright (c) 2019 Sherlock Project
- Maigret: Copyright (c) 2020-2026 Soxoj

No program code from either project is included. The YARA rules in `xosint/data/rules/` were written for this project.

## 2. Python packages installed by `install.sh` (not included in this repository)

| Package | Used for | Licence |
|---------|----------|---------|
| rich | Console interface | MIT |
| textual | Full-screen results viewer | MIT |
| requests | HTTP | Apache-2.0 |
| certifi | CA bundle | MPL-2.0 |
| dnspython | DNS | ISC |
| phonenumbers | Phone numbering-plan data | Apache-2.0 |
| cryptography | Certificate parsing | Apache-2.0 or BSD-3-Clause |
| reportlab | PDF reports | BSD-3-Clause |

These bring their own dependencies (for example urllib3, idna, charset-normalizer, cffi, Pillow for reportlab). Generate the full list for a given installation with `pip-licenses` inside `.venv` before a commercial release.

Optional (`install.sh --optional`):

| Package | Used for | Licence |
|---------|----------|---------|
| yara-x | YARA scanning | BSD-3-Clause |
| yara-python | YARA scanning (fallback) | Apache-2.0 |
| Pillow | Image metadata | MIT-CMU (HPND) |
| keyring | OS credential storage | MIT |

Test-only (`requirements-dev.txt`): stix2 (BSD-3-Clause), pypdf (BSD-3-Clause), pip-audit (Apache-2.0).

## 3. External programs (never included, never installed by this project)

Used only if the operator has installed them, by running them as separate processes:

| Program | Used for | Licence |
|---------|----------|---------|
| Subfinder | Passive subdomain discovery | MIT |
| Amass | Passive subdomain discovery | Apache-2.0 |
| ExifTool | File metadata | GPL / Artistic (Perl terms) |

## 4. Projects evaluated and not used

| Project | Licence | Decision |
|---------|---------|----------|
| SpiderFoot | MIT | Not integrated; overlapping scope, large dependency surface |
| Recon-ng | GPL-3.0 | Not integrated |
| theHarvester | GPL-2.0 | Not integrated |
| DNSRecon | GPL-2.0 | Not integrated; DNS checks implemented natively |
| testssl.sh | GPL-2.0 | Not integrated; TLS checks implemented natively |
| SSLyze | AGPL-3.0 | Not integrated; incompatible with closed commercial distribution |
| WhatsMyName | CC BY-SA 4.0 | Data not used; share-alike terms and archived upstream |
| taxii2-client | BSD-3-Clause | Not used; a small read-only TAXII 2.1 client was written instead |

## 5. Standards

STIX 2.1 and TAXII 2.1 are OASIS open standards. The tool produces and reads these formats; it contains no OASIS code.

## 6. Online services

Queries to crt.sh, Cert Spotter, RDAP servers, Team Cymru, and the optional API providers are subject to each service's own terms of use, which may restrict commercial or automated use. Review them for your use case.
