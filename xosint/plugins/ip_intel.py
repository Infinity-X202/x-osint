"""IP Intelligence for IPv4 and IPv6: class, reverse DNS, ASN, ownership, location, reputation."""
from __future__ import annotations

import ipaddress

from ..models import LOCAL, REGISTRY, Target
from ..net import HttpError, asn_lookup
from . import Plugin, register
from .registration import entity_names


@register
class IpIntel(Plugin):
    name = "ip"
    title = "IP Intelligence"
    description = "Address class, reverse DNS with forward confirmation, origin ASN, RDAP ownership, geolocation and reputation."
    accepts = ("ip",)

    def targets(self, target):
        if target.type == "ip":
            return [target]
        if target.type == "url" and target.meta.get("host_type") == "ip":
            return [Target("ip", target.meta["host"])]
        return []

    def run(self, ctx, target):
        addr = ipaddress.ip_address(target.value)
        scope = ("loopback" if addr.is_loopback else "link-local" if addr.is_link_local else "multicast" if addr.is_multicast
                 else "reserved" if addr.is_reserved else "private" if addr.is_private else "unspecified" if addr.is_unspecified
                 else "public" if addr.is_global else "special-purpose")
        out = [self.found("Address class", {"version": f"IPv{addr.version}", "scope": scope, "compressed": addr.compressed,
                                            "reverse_pointer": addr.reverse_pointer},
                          confidence=LOCAL, category="address", source="local analysis")]
        if not addr.is_global:
            out.append(self.unavailable("External intelligence", f"Not applicable: {scope} addresses are not routed on "
                                        "the public internet, so ASN, ownership, location and reputation do not exist.",
                                        category="address"))
            return out

        ptr = ctx.dns.query(addr.reverse_pointer, "PTR")
        if ptr.ok:
            names = [n.rstrip(".") for n in ptr.records]
            out.append(self.found("Reverse DNS (PTR)", names, category="dns", source="DNS"))
            rtype = "A" if addr.version == 4 else "AAAA"
            confirmed = [n for n in names[:5] if str(addr) in
                         [str(ipaddress.ip_address(r)) for r in ctx.dns.query(n, rtype).records if _is_ip(r)]]
            out.append(self.found("Forward-confirmed reverse DNS", bool(confirmed), category="dns", source="DNS",
                                  evidence={"confirmed_names": confirmed,
                                            "meaning": "The PTR name resolves back to this address"}))
        elif ptr.absent:
            out.append(self.found("Reverse DNS (PTR)", "No PTR record", category="dns", source="DNS"))
        else:
            out.append(self.failed("Reverse DNS (PTR)", ptr.error or ptr.status, category="dns", source="DNS"))

        info = asn_lookup(ctx.dns, str(addr))
        if info:
            out.append(self.found("Origin network (ASN)", {"ip": str(addr), **info}, category="infrastructure",
                                  source="Team Cymru IP-to-ASN", source_url="https://www.team-cymru.com/ip-asn-mapping"))
        else:
            out.append(self.unavailable("Origin network (ASN)", "No origin ASN returned for this address", category="infrastructure"))

        url = f"https://rdap.org/ip/{addr}"
        try:
            resp = ctx.http.get(url, headers={"Accept": "application/rdap+json"}, cache_ttl=ctx.config.cache_ttl)
            if resp.status == 200:
                rdap = resp.json()
                owner = {"network_name": rdap.get("name"), "handle": rdap.get("handle"),
                         "range": f"{rdap.get('startAddress')} - {rdap.get('endAddress')}",
                         "registration_country": rdap.get("country"), "type": rdap.get("type"),
                         "organisation": (entity_names(rdap, "registrant") or entity_names(rdap, "administrative") or [None])[0]}
                out.append(self.found("Network ownership", {k: v for k, v in owner.items() if v}, confidence=REGISTRY,
                                      category="ownership", source="RDAP", source_url=resp.url,
                                      evidence={"note": "registration_country is where the block is registered, not where it is used"}))
                abuse = entity_names(rdap, "abuse")
                if abuse:
                    out.append(self.found("Abuse contact", abuse[0], confidence=REGISTRY, category="ownership",
                                          source="RDAP", source_url=resp.url))
            else:
                out.append(self.failed("Network ownership", f"RDAP returned HTTP {resp.status}", category="ownership", source="RDAP"))
        except HttpError as exc:
            out.append(self.failed("Network ownership", exc, category="ownership", source="RDAP"))

        out += ctx.providers.query(self.name, "geolocation", "ip", str(addr))
        out += ctx.providers.query(self.name, "reputation", "ip", str(addr))
        out += ctx.providers.query(self.name, "exposure", "ip", str(addr))
        return out


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False
