# Commercial Licensing Assessment

This is a technical assessment, not legal advice. Have a lawyer confirm it before selling the product.

## Conclusion

Nothing in X OSINT PRO 2.0.0 prevents selling it under a licence of your choice, including a closed commercial one, provided the three conditions below are met.

## Conditions

1. **Choose and add a licence for the project itself.** The repository currently has none. Without a licence, the public GitHub copy grants nobody the right to use it, and buyers have no written terms. Decide between a proprietary licence (with an end-user agreement) and an open-source one, and add the file.
2. **Keep the MIT notices for the platform catalog.** `xosint/data/platforms.json` is derived from the Sherlock and Maigret site lists. Ship `licenses/Sherlock-MIT.txt`, `licenses/Maigret-MIT.txt` and `THIRD_PARTY_LICENSES.md` with every copy.
3. **Do not bundle the external programs or the GPL/AGPL tools.** The product calls Subfinder, Amass and ExifTool only if the customer installed them, as separate processes. That keeps their licences from applying to your code. Shipping ExifTool, or adding testssl.sh, SSLyze, theHarvester, Recon-ng or DNSRecon into the package, would change this assessment.

## Why the dependencies are not a problem

Every required Python package is under MIT, BSD, ISC, Apache-2.0 or MPL-2.0. All permit commercial use and closed-source products. They are downloaded from PyPI by the installer rather than redistributed by you. If you later ship a bundle that contains them (an offline installer, a Docker image, a frozen executable), you must include their licence texts; `pip-licenses --with-license-file` produces them.

- Apache-2.0 packages (requests, phonenumbers, cryptography): include the licence and any NOTICE file when redistributing.
- MPL-2.0 (certifi): file-level copyleft. It only matters if you modify certifi's own files.

## Points that need a decision from you

| Topic | Why it matters |
|-------|----------------|
| Terms of the online services | Free tiers of VirusTotal, Shodan, GreyNoise and others are generally for non-commercial or personal use. Customers using the product commercially need their own suitable plans. State this in your terms. crt.sh, Cert Spotter and RDAP servers also publish usage limits. |
| Username checking | Automated requests may be against the terms of service of some of the 4,399 platforms. The tool only makes unauthenticated requests to public pages, but the responsibility for lawful use should be placed on the customer in your terms. |
| Data protection | The product processes personal data (emails, usernames, phone numbers). A customer in the EU acts as a data controller under the GDPR. Provide an acceptable-use policy and document the privacy controls (history off, retention, purge). |
| Export and misuse | Sell with an acceptable-use policy that limits the product to authorized security research. |
| Trademarks | The product names third-party services in its interface. That is descriptive use; do not use their logos or imply endorsement. |
| Warranty | Results depend on third-party data that can be wrong or outdated. Disclaim accuracy in your terms. |

## Before the first sale

- Add the project licence and an end-user agreement.
- Test on Kali Linux (not yet done; see `docs/KNOWN_LIMITATIONS.md`).
- Test each provider adapter with a real key (not yet done).
- Generate the complete dependency licence list from a release build.
- Re-run `pip-audit` on the release build.
