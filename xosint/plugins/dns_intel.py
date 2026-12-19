"""DNS Intelligence: records, DNSSEC, mail security and passive hosting discovery."""
from __future__ import annotations

import secrets

from .. import mailsec
from ..models import HEURISTIC, UNVERIFIED, Target
from ..net import asn_lookup
from . import Plugin, register

RECORD_TYPES = ("A", "AAAA", "CNAME", "NS", "SOA", "MX", "TXT", "CAA")


@register
class DnsIntel(Plugin):
    name = "dns"
    title = "DNS & Mail Security Analysis"
    description = "Record inventory, DNSSEC assessment, CAA, wildcard detection, mail security and hosting ASNs."
    accepts = ("domain",)

    def targets(self, target):
        if target.type == "domain":
            return [target]
        if target.type == "url" and target.meta.get("host_type") == "domain":
            return [Target("domain", target.meta["host"], meta={"skip_mail": True})]
        return []

    def run(self, ctx, target):
        domain, dns = target.value, ctx.dns
        out, addresses = [], []
        for rtype in RECORD_TYPES:
            answer = dns.query(domain, rtype)
            if answer.ok:
                out.append(self.found(f"{rtype} records", answer.records, category="dns", source="DNS"))
                if rtype in ("A", "AAAA"):
                    addresses += answer.records
            elif answer.status == "nxdomain":
                return [self.found("Domain resolution", "The name does not exist (NXDOMAIN)", category="dns", source="DNS")]
            elif not answer.absent:
                out.append(self.failed(f"{rtype} records", answer.error or answer.status, category="dns", source="DNS"))
        if not out:
            out.append(self.found("DNS records", "The name exists but publishes none of the common record types",
                                  category="dns", source="DNS"))

        # DNSSEC: a DS at the parent plus a DNSKEY in the zone means a signed delegation.
        ds, dnskey = dns.query(domain, "DS"), dns.query(domain, "DNSKEY")
        if (ds.ok or ds.absent) and (dnskey.ok or dnskey.absent):
            evidence = {"ds_records": len(ds.records), "dnskey_records": len(dnskey.records),
                        "resolver_validated": bool(dnskey.authenticated or ds.authenticated)}
            if ds.ok and dnskey.ok:
                out.append(self.found("DNSSEC", "Signed: DS published at the parent and DNSKEY present", category="dnssec",
                                      source="DNS", evidence=evidence))
            elif dnskey.ok:
                out.append(self.found("DNSSEC", "Keys published but no DS at the parent: the chain of trust is broken",
                                      category="dnssec", source="DNS", severity="medium", evidence=evidence,
                                      remediation="Publish the DS record through your registrar to complete DNSSEC."))
            elif ds.ok:
                out.append(self.found("DNSSEC", "DS at the parent but no DNSKEY in the zone: validating resolvers will fail",
                                      category="dnssec", source="DNS", severity="high", evidence=evidence,
                                      remediation="Restore the zone's DNSKEY or remove the stale DS record."))
            else:
                parent_zone = len(domain.split(".")) > 2 and not dns.query(domain, "SOA").ok
                note = "Checked at this name; a subdomain inherits signing from its parent zone" if parent_zone else ""
                out.append(self.found("DNSSEC", "Not signed", category="dnssec", source="DNS",
                                      severity="info" if parent_zone else "low", evidence={**evidence, "note": note},
                                      remediation="" if parent_zone else "Enable DNSSEC at your DNS host and publish the DS record."))
        else:
            out.append(self.failed("DNSSEC", ds.error or dnskey.error or "lookup failed", category="dnssec", source="DNS"))

        if not any(f.title == "CAA records" for f in out) and dns.query(domain, "CAA").absent:
            out.append(self.found("CAA", "No CAA record: any certificate authority may issue for this name",
                                  category="dns", source="DNS", severity="low",
                                  evidence={"note": "CAA is inherited from parent names, which were not walked"},
                                  confidence=HEURISTIC, status=UNVERIFIED,
                                  remediation="Publish CAA records naming the certificate authorities you use."))

        probe = dns.query(f"xo-{secrets.token_hex(6)}.{domain}", "A")
        if probe.ok:
            out.append(self.found("Wildcard DNS", f"Random names resolve to {', '.join(probe.records)}", category="dns",
                                  source="DNS", evidence={"impact": "Subdomain discovery results may include names that "
                                                                    "only exist through the wildcard"}))

        for ip in list(dict.fromkeys(addresses))[:6]:
            info = asn_lookup(dns, ip)
            if info:
                out.append(self.found("Hosting network", {"ip": ip, **info}, category="infrastructure",
                                      source="Team Cymru IP-to-ASN", source_url="https://www.team-cymru.com/ip-asn-mapping"))
            else:
                out.append(self.unavailable("Hosting network", f"No origin ASN found for {ip}", category="infrastructure"))
        out.append(self.unavailable("Zone transfer (AXFR)", "Not attempted: a zone transfer request is an active test "
                                    "against the nameservers and is outside passive analysis.", category="dns"))
        if not target.meta.get("skip_mail"):
            out += mailsec.assess(ctx, self.name, domain)
        return out
