"""Subdomain Intelligence: passive discovery, normalization, de-duplication and DNS validation."""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

from .. import external
from ..models import THIRD_PARTY, UNVERIFIED
from ..net import HttpError
from . import Plugin, register

_HOST = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}")


def normalize(name: str, domain: str) -> str | None:
    """Lower-case, strip wildcards and reject anything outside the target domain."""
    name = name.strip().lower().rstrip(".")
    while name.startswith("*."):
        name = name[2:]
    if not name.endswith("." + domain) or len(name) > 253 or not _HOST.fullmatch(name):
        return None
    return name


def crtsh(ctx, domain: str) -> list[str]:
    resp = ctx.http.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
                        timeout=max(ctx.config.http_timeout, 40), cache_ttl=ctx.config.cache_ttl, max_bytes=20_000_000)
    if resp.status != 200:
        raise HttpError(f"crt.sh returned HTTP {resp.status}")
    names = []
    for row in resp.json():
        names += str(row.get("name_value", "")).split("\n") + [str(row.get("common_name", ""))]
    return names


def certspotter(ctx, domain: str) -> list[str]:
    resp = ctx.http.get("https://api.certspotter.com/v1/issuances",
                        params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
                        cache_ttl=ctx.config.cache_ttl, max_bytes=20_000_000)
    if resp.status != 200:
        raise HttpError(f"Cert Spotter returned HTTP {resp.status}")
    return [name for row in resp.json() for name in row.get("dns_names", [])]


SOURCES = (("crt.sh certificate transparency", crtsh), ("Cert Spotter certificate transparency", certspotter))
TOOLS = (("subfinder", external.subfinder), ("amass", external.amass))


@register
class SubdomainIntel(Plugin):
    name = "subdomain"
    title = "Subdomain Intelligence"
    description = "Certificate transparency, optional provider APIs and subfinder/amass, validated against live DNS."
    accepts = ("domain",)

    def run(self, ctx, target):
        domain = target.value
        names: dict[str, set] = {}
        out, answered = [], 0
        for label, fetch in SOURCES:
            try:
                found = fetch(ctx, domain)
                answered += 1
            except (HttpError, ValueError, TypeError, AttributeError) as exc:
                out.append(self.failed(f"Source: {label}", ctx.redact(exc), category="sources", source=label))
                continue
            for raw in found:
                name = normalize(raw, domain)
                if name:
                    names.setdefault(name, set()).add(label)
        for tool, run in TOOLS:
            if not external.available(tool):
                continue
            try:
                for raw in run(domain):
                    name = normalize(raw, domain)
                    if name:
                        names.setdefault(name, set()).add(tool)
                answered += 1
            except (external.ToolError, ValueError) as exc:
                out.append(self.failed(f"Source: {tool}", exc, category="sources", source=tool))
        provider_names, notes = ctx.providers.subdomains(self.name, domain)
        out += notes
        answered += len({s for sources in provider_names.values() for s in sources})
        for raw, sources in provider_names.items():
            name = normalize(raw, domain)
            if name:
                names.setdefault(name, set()).update(sources)
        missing = [t for t, _ in TOOLS if not external.available(t)]
        if missing:
            out.append(self.unavailable("Optional discovery tools", f"Not installed: {', '.join(missing)}. Install them to add "
                                        "more passive sources.", category="sources"))
        if not answered:
            out.append(self.failed("Subdomain discovery", "No passive source answered", category="subdomains"))
            return out

        wildcard = set(ctx.dns.query(f"xo-wildcard-check-7f3a91.{domain}", "A").records)
        limit = ctx.config.subdomain_validate_limit
        ordered = sorted(names)
        to_check = ordered[:limit]

        def resolve(name):
            for rtype in ("A", "AAAA"):
                answer = ctx.dns.query(name, rtype)
                if answer.ok:
                    return name, answer.records, ""
                if not answer.absent:
                    return name, [], answer.error or answer.status
            return name, [], ""

        with ThreadPoolExecutor(max_workers=20) as pool:
            done = 0
            for name, records, error in pool.map(resolve, to_check):
                done += 1
                if ctx.progress:
                    ctx.progress(self.name, done, len(to_check))
                sources = sorted(names[name])
                evidence = {"seen_in": sources}
                confidence = min(99, THIRD_PARTY + 10 * (len(sources) - 1))
                if records and wildcard and set(records) <= wildcard:
                    out.append(self.found("Subdomain", name, status=UNVERIFIED, confidence=40, category="subdomains",
                                          source=sources[0], sources=sources, evidence={**evidence, "resolves_to": records,
                                          "note": "Resolves only to the wildcard address; may not be a distinct host"}))
                elif records:
                    out.append(self.found("Subdomain", name, confidence=max(confidence, 95), category="subdomains",
                                          source=sources[0], sources=sources + ["DNS validation"],
                                          evidence={**evidence, "resolves_to": records}))
                elif error:
                    out.append(self.found("Subdomain", name, status=UNVERIFIED, confidence=confidence - 25, category="subdomains",
                                          source=sources[0], sources=sources, evidence={**evidence, "dns_error": error}))
                else:
                    out.append(self.found("Subdomain", name, status=UNVERIFIED, confidence=confidence - 35, category="subdomains",
                                          source=sources[0], sources=sources,
                                          evidence={**evidence, "note": "Seen historically but does not resolve now"}))
        for name in ordered[limit:]:
            out.append(self.found("Subdomain", name, status=UNVERIFIED, confidence=35, category="subdomains",
                                  source=sorted(names[name])[0], sources=sorted(names[name]),
                                  evidence={"note": "Not DNS-validated: above subdomain_validate_limit"}))
        live = sum(1 for f in out if f.title == "Subdomain" and f.status == "confirmed")
        out.append(self.found("Subdomain summary", {"unique_names": len(names), "resolving_now": live,
                                                    "sources_answered": answered, "wildcard_dns": bool(wildcard)},
                              category="subdomains", source="X OSINT PRO"))
        return out
