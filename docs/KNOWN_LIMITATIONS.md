# X OSINT PRO — Known Limitations

## Platform and testing

- **Not tested on Kali Linux.** Development and testing were done on Windows with Git Bash. The program is pure Python and the scripts are plain bash, so it is expected to work, but that has not been demonstrated. Run `XOSINT_INSTALL_TEST=1 python -m unittest tests.test_install` on Kali before relying on it.
- Requires Python 3.11 or newer. Older versions are refused by the installer.
- The first launch needs internet access to download dependencies.
- Piped command-line output is laid out for 80 columns, so wide tables wrap. Use `--json` for machine-readable output.

## Data quality

- **Username catalog.** The 4,399 detection rules are inherited from the Sherlock and Maigret projects and were not individually verified. Sites change; some rules will be out of date. The control check removes platforms that report every name as found, but a platform that reports every name as *missing* produces silent false negatives. A hit proves that a public page exists at that address, not who owns it.
- By default a username scan checks the 200 most popular platforms. Checking all 4,399 takes a long time and many platforms will block or throttle it.
- **Phone.** Carrier data is the original allocation of the number range and ignores number portability. There is no subscriber identity, no line status and no location beyond the region the range is assigned to. These are not available from lawful public sources and the tool does not attempt to obtain them.
- **DKIM.** Selectors cannot be enumerated. The tool tries about 50 common ones plus any you configure; a domain using an uncommon selector is reported as "no key found at well-known selectors" (unverified).
- **Subdomains.** Passive only: no brute forcing and no zone-transfer attempts. Coverage depends on what certificate-transparency logs and your configured providers have seen.
- **IP geolocation** is only available with an IPinfo key, and is approximate by nature.
- **Technology fingerprinting** uses a small built-in signature set, not a full Wappalyzer-class database.
- **File type detection** uses a built-in table of magic numbers covering common formats, not libmagic.
- **YARA.** Five baseline rules are bundled. They demonstrate the feature and catch a few obvious patterns; they are not a malware detection rule set. Supply your own rules for real use.

## Providers

- All ten provider adapters were tested against simulated responses only. No API key was available during development, so none has been run against the live service. Expect to fix small response-format differences.
- The Censys adapter targets the Censys Platform v3 API with a bearer token. This was written from documentation and is the adapter most likely to need adjustment.
- Free provider tiers have low quotas. The tool reports `rate-limited` and moves on; it does not queue or retry later by itself.

## Security properties

- The credential file is protected by file permissions (0600), **not encrypted**. On Windows, POSIX permission bits are not enforced. Use the keyring backend or environment variables where this matters.
- Investigation history and reports are stored unencrypted in your home directory. Disable `store_history` or use `purge` for sensitive work.
- The authorization prompt is a declaration by the operator. The tool cannot verify that you really have permission.
- User plugins run with the full privileges of the program. Leave `allow_user_plugins` off unless you trust the files in the plugins folder.
- Requests come from your own IP address. There is no built-in anonymisation.

## Interface

- Only the interface is translated. Finding titles, evidence and reports are in English in every language.
- The Roman Urdu and Italian translations were written without review by a native-speaking tester.
- The full-screen viewer needs a real terminal; over a pipe or in a very small window use the standard table view.
- The animated banner is a short line-by-line reveal, not a continuous animation.

## Integrations evaluated but not built in

SpiderFoot, Recon-ng, theHarvester, DNSRecon, testssl.sh and SSLyze were reviewed. They are not integrated: their licences (GPL or AGPL, except SpiderFoot) or their scope made bundling inappropriate for a product intended for commercial distribution, and the relevant checks are implemented natively instead. Amass, Subfinder and ExifTool are supported as optional external programs if you install them yourself; the code that runs them has never been executed, because none was installed on the test machine.

## Project

- The repository has no licence file yet. Until the owner chooses one, nobody else has permission to use or redistribute the code. See `docs/COMMERCIAL_LICENSING.md`.
