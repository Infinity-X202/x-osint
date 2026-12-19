"""Mail security posture of a domain from public DNS: MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT."""
from __future__ import annotations

import base64
import re
from concurrent.futures import ThreadPoolExecutor

from .models import AUTHORITATIVE, CONFIRMED, HEURISTIC, UNVERIFIED, Finding

# DKIM selectors are arbitrary labels, so they cannot be enumerated. These are
# the defaults published by common mail platforms.
DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2", "dkim", "mail", "smtp",
    "key1", "key2", "mandrill", "mailjet", "sendgrid", "smtpapi", "pm", "protonmail", "protonmail2",
    "protonmail3", "zoho", "zmail", "fm1", "fm2", "fm3", "amazonses", "cm", "mxvault", "sig1", "mta",
    "20230601", "20210112", "20161025", "everlytickey1", "everlytickey2", "postmark", "krs", "hs1", "hs2",
    "mailo", "turbo-smtp", "litesrv", "dk", "email", "m1", "mg", "mx", "ses",
)
SRC = "DNS"


def _f(module, title, value, **kw) -> Finding:
    kw.setdefault("category", "mail-security")
    kw.setdefault("source", SRC)
    return Finding(module=module, title=title, value=value, **kw)


def _lookup_failed(module, title, answer) -> Finding:
    return _f(module, title, answer.error or answer.status, status="failed")


def parse_tags(record: str) -> dict:
    tags = {}
    for part in record.split(";"):
        name, sep, value = part.partition("=")
        if sep:
            tags[name.strip().lower()] = value.strip()
    return tags


def _dkim_bits(record: str) -> int | None:
    key = parse_tags(record).get("p", "")
    if not key:
        return None
    try:
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        return load_der_public_key(base64.b64decode(re.sub(r"\s+", "", key))).key_size
    except Exception:
        return None


def assess_spf(module: str, domain: str, txt) -> list[Finding]:
    if not txt.ok and not txt.absent:
        return [_lookup_failed(module, "SPF", txt)]
    records = [r for r in txt.records if r.lower().startswith("v=spf1")]
    if not records:
        return [_f(module, "SPF", "No SPF record published", severity="medium",
                   remediation=f"Publish a TXT record on {domain} such as \"v=spf1 include:<your mail provider> -all\".")]
    if len(records) > 1:
        return [_f(module, "SPF", records, severity="high", evidence={"issue": "multiple SPF records"},
                   remediation="Merge the records into one; receivers treat multiple SPF records as a permanent error.")]
    record = records[0]
    terms = record.split()[1:]
    lookups = sum(1 for t in terms if re.match(r"[+?~-]?(include:|a\b|mx\b|ptr\b|exists:)", t, re.I) or t.lower().startswith("redirect="))
    final = next((t for t in terms if re.fullmatch(r"[+?~-]?all", t, re.I)), None)
    redirect = any(t.lower().startswith("redirect=") for t in terms)
    out = [_f(module, "SPF", record, evidence={"dns_lookup_terms": lookups, "all": final})]
    if final is None and not redirect:
        out.append(_f(module, "SPF policy", "No terminating 'all' mechanism", severity="low",
                      remediation="End the record with -all (or ~all while testing) so unlisted senders are rejected."))
    elif final and final.lower() in ("+all", "all"):
        out.append(_f(module, "SPF policy", "'+all' authorizes every sender", severity="high",
                      remediation="Replace +all with -all."))
    elif final and final.lower() == "?all":
        out.append(_f(module, "SPF policy", "'?all' is neutral and offers no protection", severity="medium",
                      remediation="Use -all once all legitimate senders are listed."))
    elif final and final.lower() == "~all":
        out.append(_f(module, "SPF policy", "'~all' soft-fails unlisted senders", severity="low",
                      remediation="Move to -all once DMARC reports show legitimate mail passing."))
    if lookups > 10:
        out.append(_f(module, "SPF lookup limit", f"{lookups} DNS-lookup terms (limit is 10)", severity="medium",
                      confidence=HEURISTIC, status=UNVERIFIED, evidence={"note": "Nested includes were not expanded"},
                      remediation="Reduce include/a/mx/exists terms; exceeding 10 lookups causes SPF to fail."))
    if any(re.match(r"[+?~-]?ptr\b", t, re.I) for t in terms):
        out.append(_f(module, "SPF ptr mechanism", "The deprecated 'ptr' mechanism is used", severity="low",
                      remediation="Remove ptr; RFC 7208 advises against it."))
    return out


def assess_dmarc(module: str, dns, domain: str) -> list[Finding]:
    labels = domain.split(".")
    candidates = [".".join(labels[i:]) for i in range(0, max(1, len(labels) - 1))]
    for index, name in enumerate(candidates):
        answer = dns.query(f"_dmarc.{name}", "TXT")
        if not answer.ok and not answer.absent:
            return [_lookup_failed(module, "DMARC", answer)]
        records = [r for r in answer.records if r.lower().startswith("v=dmarc1")]
        if not records:
            continue
        tags = parse_tags(records[0])
        policy = (tags.get("sp") if index and tags.get("sp") else tags.get("p", "")).lower()
        evidence = {"policy": policy, "pct": tags.get("pct", "100"), "rua": tags.get("rua", "")}
        if index:
            evidence["inherited_from"] = name
        out = [_f(module, "DMARC", records[0], evidence=evidence)]
        if len(records) > 1:
            out.append(_f(module, "DMARC records", "Multiple DMARC records published", severity="high",
                          remediation="Keep a single DMARC record; multiple records are ignored by receivers."))
        if policy == "none":
            out.append(_f(module, "DMARC policy", "p=none only monitors; spoofed mail is still delivered", severity="low",
                          remediation="After reviewing reports, move to p=quarantine and then p=reject."))
        elif policy not in ("quarantine", "reject"):
            out.append(_f(module, "DMARC policy", f"Unrecognised policy '{policy}'", severity="medium",
                          remediation="Set p= to none, quarantine or reject."))
        if tags.get("pct", "100") != "100" and policy in ("quarantine", "reject"):
            out.append(_f(module, "DMARC coverage", f"Policy applies to {tags['pct']}% of mail", severity="low",
                          remediation="Raise pct to 100 when the rollout is complete."))
        if not tags.get("rua"):
            out.append(_f(module, "DMARC reporting", "No aggregate report address (rua)", severity="low",
                          remediation="Add rua=mailto:<address> to receive authentication reports."))
        return out
    return [_f(module, "DMARC", "No DMARC record published", severity="medium",
               remediation=f"Publish _dmarc.{domain} TXT \"v=DMARC1; p=quarantine; rua=mailto:<address>\".")]


def assess_dkim(module: str, dns, domain: str, extra: list[str] | None = None) -> list[Finding]:
    selectors = list(dict.fromkeys(list(extra or []) + list(DKIM_SELECTORS)))
    with ThreadPoolExecutor(max_workers=12) as pool:
        answers = list(pool.map(lambda s: dns.query(f"{s}._domainkey.{domain}", "TXT"), selectors))
    out, failures = [], 0
    for selector, answer in zip(selectors, answers):
        if not answer.ok:
            failures += 0 if answer.absent else 1
            continue
        record = next((r for r in answer.records if "p=" in r.lower() or "v=dkim1" in r.lower()), None)
        if record is None:
            continue
        tags = parse_tags(record)
        bits = _dkim_bits(record)
        evidence = {"selector": selector, "key_type": tags.get("k", "rsa"), "key_bits": bits}
        if tags.get("p", "") == "":
            out.append(_f(module, "DKIM key", f"{selector}: key revoked (empty p=)", evidence=evidence, subject=domain))
            continue
        out.append(_f(module, "DKIM key", f"{selector}._domainkey.{domain}", evidence=evidence, subject=domain))
        if bits and tags.get("k", "rsa").lower() == "rsa" and bits < 2048:
            out.append(_f(module, "DKIM key strength", f"{selector}: {bits}-bit RSA key",
                          severity="medium" if bits < 1024 else "low", evidence=evidence,
                          remediation="Rotate to a 2048-bit RSA or Ed25519 DKIM key."))
    if not out:
        if failures == len(selectors):
            return [_f(module, "DKIM", "All selector lookups failed", status="failed")]
        out.append(_f(module, "DKIM", f"No key found at {len(selectors)} well-known selectors", status=UNVERIFIED,
                      confidence=HEURISTIC, evidence={"note": "Selector names are arbitrary, so DKIM may still be in use "
                                                             "under a custom selector. Add yours in settings (dkim_selectors)."}))
    return out


def assess(ctx, module: str, domain: str) -> list[Finding]:
    dns = ctx.dns
    out: list[Finding] = []
    mx = dns.query(domain, "MX")
    receives_mail = True
    if mx.ok:
        hosts = sorted(mx.records, key=lambda r: int(r.split()[0]) if r.split()[0].isdigit() else 0)
        if [h.split()[-1] for h in hosts] == ["."]:
            receives_mail = False
            out.append(_f(module, "MX", "Null MX: the domain declares that it accepts no mail", category="mail"))
        else:
            out.append(_f(module, "MX", hosts, category="mail"))
    elif mx.absent:
        out.append(_f(module, "MX", "No MX records" if mx.status == "nodata" else "Domain does not exist (NXDOMAIN)",
                      category="mail", evidence={"note": "Without MX, mail falls back to the A/AAAA record if any"}))
        if mx.status == "nxdomain":
            return out
    else:
        out.append(_lookup_failed(module, "MX", mx))
    out += assess_spf(module, domain, dns.query(domain, "TXT"))
    out += assess_dmarc(module, dns, domain)
    if receives_mail:
        out += assess_dkim(module, dns, domain, list(ctx.config.dkim_selectors))
        for label, name, marker, advice in (
            ("MTA-STS", f"_mta-sts.{domain}", "v=stsv1", "Publish an MTA-STS policy to require TLS for inbound mail."),
            ("TLS reporting", f"_smtp._tls.{domain}", "v=tlsrptv1", "Publish a TLS-RPT record to receive delivery-security reports."),
        ):
            answer = dns.query(name, "TXT")
            record = next((r for r in answer.records if r.lower().startswith(marker)), None)
            if record:
                out.append(_f(module, label, record))
            elif answer.ok or answer.absent:
                out.append(_f(module, label, "Not published", remediation=advice))
            else:
                out.append(_lookup_failed(module, label, answer))
    issues = [f for f in out if f.severity in ("medium", "high") and f.status == CONFIRMED]
    grade = "A" if not issues and not any(f.severity == "low" for f in out) else "B" if not issues else \
        "C" if len(issues) == 1 and issues[0].severity == "medium" else "D" if not any(f.severity == "high" for f in issues) else "F"
    out.append(_f(module, "Mail security assessment", {"grade": grade, "medium_or_high_issues": len(issues)},
                  confidence=AUTHORITATIVE - 10, source="X OSINT PRO assessment",
                  evidence={"basis": "SPF, DMARC and DKIM findings above; A is best, F is worst"}))
    return out
