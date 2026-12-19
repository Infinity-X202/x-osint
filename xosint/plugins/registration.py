"""Domain registration data over RDAP (the successor to WHOIS)."""
from __future__ import annotations

from datetime import datetime, timezone

from ..models import REGISTRY, Target
from ..net import HttpError
from . import Plugin, register

BOOTSTRAP = "https://data.iana.org/rdap/dns.json"


def rdap_server(ctx, domain: str) -> str | None:
    """Find the registry's RDAP endpoint from the IANA bootstrap file."""
    try:
        data = ctx.http.get(BOOTSTRAP, cache_ttl=86400).json()
    except HttpError:
        return None
    tld = domain.rsplit(".", 1)[-1]
    for entry in data.get("services", []):
        if len(entry) == 2 and tld in entry[0] and entry[1]:
            return entry[1][0].rstrip("/")
    return None


def entity_names(rdap: dict, role: str) -> list[str]:
    names = []
    for entity in rdap.get("entities") or []:
        if role not in (entity.get("roles") or []):
            continue
        for item in (entity.get("vcardArray") or [None, []])[1]:
            if item and item[0] == "fn" and item[-1]:
                names.append(str(item[-1]))
        if not names and entity.get("handle"):
            names.append(str(entity["handle"]))
    return names


@register
class Registration(Plugin):
    name = "registration"
    title = "Domain Intelligence"
    description = "RDAP registration: registrar, key dates, status codes, nameservers and DNSSEC delegation."
    accepts = ("domain",)

    def targets(self, target):
        if target.type == "domain":
            return [target]
        if target.type == "email":
            return [Target("domain", target.meta["domain"])]
        if target.type == "url" and target.meta.get("host_type") == "domain":
            return [Target("domain", target.meta["host"])]
        return []

    def run(self, ctx, target):
        domain = target.value
        labels = domain.split(".")
        server = rdap_server(ctx, domain)
        bases = ([server] if server else []) + ["https://rdap.org"]
        rdap, used, last_error, not_found = None, "", "no RDAP server answered", False
        # Registries only hold the registrable domain, so walk up from the full name.
        for base in bases:
            for start in range(0, max(1, len(labels) - 1)):
                name = ".".join(labels[start:])
                url = f"{base}/domain/{name}"
                try:
                    resp = ctx.http.get(url, headers={"Accept": "application/rdap+json"}, cache_ttl=ctx.config.cache_ttl)
                except HttpError as exc:
                    last_error = str(exc)
                    break
                if resp.status == 200:
                    rdap, used, domain = resp.json(), url, name
                    break
                last_error = f"HTTP {resp.status} from {base}"
                not_found = not_found or resp.status == 404
            if rdap:
                break
        if rdap is None and not_found and server:
            return [self.found("Registration data", "The registry has no record of this name (RDAP 404): it is "
                               "unregistered or not a registrable domain", confidence=REGISTRY, category="registration",
                               source="RDAP", source_url=f"{server}/domain/{domain}")]
        if rdap is None:
            if server is None:
                return [self.unavailable("Registration data", f"No RDAP service is published for .{labels[-1]} "
                                         f"(last answer: {last_error})", category="registration")]
            return [self.failed("Registration data", last_error, category="registration")]

        def f(title, value, **kw):
            return self.found(title, value, confidence=REGISTRY, category="registration", source="RDAP",
                              source_url=used, **kw)

        out = [f("Registered domain", rdap.get("ldhName", domain).lower())]
        registrar = entity_names(rdap, "registrar")
        if registrar:
            out.append(f("Registrar", registrar[0]))
        events = {e.get("eventAction"): e.get("eventDate") for e in rdap.get("events") or [] if e.get("eventDate")}
        if events:
            out.append(f("Registration dates", {k: v for k, v in events.items() if k in
                                                ("registration", "expiration", "last changed", "last update of RDAP database")}))
        expiry = events.get("expiration")
        if expiry:
            try:
                days = (datetime.fromisoformat(expiry.replace("Z", "+00:00")) - datetime.now(timezone.utc)).days
                if days < 0:
                    out.append(f("Domain expiry", f"Expired {-days} day(s) ago", severity="high",
                                 remediation="Renew the domain immediately; expired domains can be registered by others."))
                elif days < 30:
                    out.append(f("Domain expiry", f"Expires in {days} day(s)", severity="medium",
                                 remediation="Renew the domain and enable auto-renewal."))
            except ValueError:
                pass
        status = rdap.get("status") or []
        if status:
            out.append(f("Registry status", status))
            if not any("transfer prohibited" in s.lower() for s in status):
                out.append(f("Transfer lock", "No transfer lock is set", severity="low",
                             remediation="Enable the registrar transfer lock to hinder domain hijacking."))
        servers = sorted({(n.get("ldhName") or "").lower() for n in rdap.get("nameservers") or []} - {""})
        if servers:
            out.append(f("Registry nameservers", servers))
        signed = (rdap.get("secureDNS") or {}).get("delegationSigned")
        if signed is not None:
            out.append(f("DNSSEC delegation (registry)", "signed" if signed else "unsigned"))
        registrant = entity_names(rdap, "registrant")
        if registrant:
            out.append(f("Registrant", registrant[0], evidence={"note": "As published by the registry; often redacted for privacy"}))
        else:
            out.append(self.unavailable("Registrant", "Not published (redacted by the registry or registrar)",
                                        category="registration"))
        return out
