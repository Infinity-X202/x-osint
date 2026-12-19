"""Threat Intelligence: IOC classification, offline heuristics, reputation, STIX pattern, TAXII match."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from .. import stix
from ..models import HEURISTIC, LOCAL, THIRD_PARTY, UNVERIFIED
from ..net import HttpError
from . import Plugin, register

SHORTENERS = {"bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at"}


@register
class ThreatIntel(Plugin):
    name = "threat"
    title = "Threat Indicator Analysis"
    description = "IOC type, URL heuristics, multi-source reputation, STIX 2.1 pattern and TAXII collection matches."
    accepts = ("ip", "domain", "url", "hash", "cve")

    def run(self, ctx, target):
        kind, value = target.type, target.value
        detail = {"type": kind}
        if kind == "hash":
            detail["algorithm"] = target.meta.get("algorithm")
        if kind == "ip":
            detail["version"] = f"IPv{ipaddress.ip_address(value).version}"
        if target.raw and target.raw.strip() != value:
            detail["submitted_as"] = target.raw.strip()[:200]
        out = [self.found("Indicator classification", detail, confidence=LOCAL, category="ioc", source="local analysis")]

        if kind == "cve":
            out.append(self.found("Reference", f"https://nvd.nist.gov/vuln/detail/{value}", confidence=LOCAL, category="ioc",
                                  source="local analysis", evidence={"note": "Link only; CVE details are not fetched"}))
            return out
        if kind == "url":
            out += self._url_heuristics(target)
        if kind == "domain" and "xn--" in value:
            out.append(self._heuristic("Internationalized name", "Punycode domain: check for look-alike characters", "low"))

        pair = stix.observable(kind, value)
        if pair:
            out.append(self.found("STIX 2.1 pattern", pair[1], confidence=LOCAL, category="ioc", source="local analysis"))

        if kind == "ip" and not ipaddress.ip_address(value).is_global:
            out.append(self.unavailable("Reputation", "Not applicable to non-public addresses", category="reputation"))
            return out
        if kind != "ip":  # the IP module already queries IP reputation; avoid duplicate provider calls
            out += ctx.providers.query(self.name, "reputation", kind, value)
        elif "ip" not in ctx.options.get("planned", ()):
            out += ctx.providers.query(self.name, "reputation", "ip", value)
        out += self._taxii(ctx, value)
        return out

    def _heuristic(self, title, value, severity="low", **evidence):
        return self.found(title, value, status=UNVERIFIED, confidence=HEURISTIC, category="heuristics", source="local analysis",
                          severity=severity, evidence={"note": "Pattern-based hint, not a reputation verdict", **evidence})

    def _url_heuristics(self, target) -> list:
        parts, host = urlsplit(target.value), target.meta["host"]
        out = []
        if target.meta.get("credentials"):
            out.append(self._heuristic("Embedded credentials", "The URL carries a user name before the host, a common way "
                                       "to disguise the real destination", "medium"))
        if target.meta.get("host_type") == "ip":
            out.append(self._heuristic("IP-literal host", "The URL points at a raw IP address instead of a domain"))
        if "xn--" in host:
            out.append(self._heuristic("Punycode host", "Internationalized host name: check for look-alike characters"))
        if target.meta.get("scheme") == "http":
            out.append(self._heuristic("Unencrypted scheme", "The URL uses plain HTTP", "info"))
        if target.meta.get("port") not in (80, 443):
            out.append(self._heuristic("Non-standard port", f"Port {target.meta.get('port')}", "info"))
        if host.count(".") >= 4:
            out.append(self._heuristic("Deep subdomain nesting", f"{host.count('.') + 1} labels in the host name"))
        if host in SHORTENERS:
            out.append(self._heuristic("URL shortener", "The final destination is hidden behind a shortening service"))
        if len(target.value) > 200:
            out.append(self._heuristic("Very long URL", f"{len(target.value)} characters", "info"))
        if re.search(r"%[0-9a-f]{2}.*%[0-9a-f]{2}.*%[0-9a-f]{2}", parts.netloc + parts.path, re.I):
            out.append(self._heuristic("Heavy percent-encoding", "The host or path is heavily encoded"))
        if not out:
            out.append(self.found("URL structure", "No suspicious structural traits found", confidence=HEURISTIC,
                                  category="heuristics", source="local analysis"))
        return out

    def _taxii(self, ctx, value: str) -> list:
        out = []
        for server in ctx.config.taxii_servers:
            if not isinstance(server, dict) or not server.get("api_root") or not server.get("collection"):
                continue
            name = str(server.get("name") or server["api_root"])
            auth = ctx.providers.creds.get(f"taxii:{server['name']}") if server.get("name") else None
            try:
                hits = stix.TaxiiClient(ctx.http, server["api_root"], server["collection"], auth).search(value)
            except (HttpError, ValueError, TypeError, AttributeError) as exc:
                out.append(self.failed(f"TAXII: {name}", ctx.redact(exc), category="reputation", source=f"TAXII {name}"))
                continue
            if hits:
                out.append(self.found(f"TAXII: {name}", [{"id": h.get("id"), "name": h.get("name"),
                                                          "types": h.get("indicator_types")} for h in hits[:20]],
                                      confidence=THIRD_PARTY, category="reputation", source=f"TAXII {name}", severity="high",
                                      evidence={"verdict": "malicious", "matches": len(hits)},
                                      remediation="The indicator is listed in a subscribed threat feed: block and investigate."))
            else:
                out.append(self.found(f"TAXII: {name}", "No matching indicator in this collection", confidence=THIRD_PARTY,
                                      category="reputation", source=f"TAXII {name}", evidence={"verdict": "clean"}))
        return out
