"""Optional third-party intelligence adapters.

Every adapter is read-only: it looks up what a provider already knows and never
submits the target for a new scan. All of them are optional; the product works
with none configured.
"""
from __future__ import annotations

import base64
from urllib.parse import quote

from ..models import CONFIRMED, FAILED, THIRD_PARTY, UNAVAILABLE, Finding
from ..net import HttpError, RateLimited


class ProviderError(Exception):
    pass


class Provider:
    name = ""
    title = ""
    signup = ""
    key_optional = False
    caps: frozenset = frozenset()      # {(capability, target_type)}
    probe: tuple = ("reputation", "ip", "8.8.8.8")  # harmless lookup used to test a key
    ttl = 3600

    def __init__(self, http, key: str | None):
        self.http = http
        self.key = key

    def _json(self, url: str, *, headers=None, params=None, method="GET", data=None):
        resp = self.http.request(method, url, headers=headers, params=params, data=data,
                                 cache_ttl=self.ttl if method == "GET" else 0)
        if resp.status in (401, 403):
            raise ProviderError(f"credential rejected (HTTP {resp.status})")
        if resp.status == 404:
            return None
        if resp.status >= 400:
            raise ProviderError(f"HTTP {resp.status}")
        return resp.json()

    def finding(self, module: str, title: str, value, *, category="reputation", verdict=None, severity="info",
                url="", remediation="", evidence=None) -> Finding:
        evidence = dict(evidence or {})
        if verdict:
            evidence["verdict"] = verdict
        return Finding(module=module, title=f"{self.title}: {title}", value=value, status=CONFIRMED,
                       confidence=THIRD_PARTY, category=category, source=self.title, source_url=url,
                       severity=severity, remediation=remediation, evidence=evidence)

    def lookup(self, module: str, cap: str, ttype: str, value: str) -> list:
        raise NotImplementedError


def _verdict_severity(verdict: str) -> str:
    return "high" if verdict == "malicious" else "info"


BLOCK = "Block the indicator at network and mail gateways and review logs for prior contact."


class VirusTotal(Provider):
    name, title, signup = "virustotal", "VirusTotal", "https://www.virustotal.com/gui/my-apikey"
    caps = frozenset({("reputation", "ip"), ("reputation", "domain"), ("reputation", "url"),
                      ("reputation", "hash"), ("subdomains", "domain")})
    API = "https://www.virustotal.com/api/v3"

    def lookup(self, module, cap, ttype, value):
        headers = {"x-apikey": self.key}
        if cap == "subdomains":
            data = self._json(f"{self.API}/domains/{quote(value)}/subdomains", headers=headers, params={"limit": 40})
            return [item["id"] for item in (data or {}).get("data", []) if isinstance(item.get("id"), str)]
        if ttype == "url":
            ident = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
            path, gui = f"urls/{ident}", f"https://www.virustotal.com/gui/url/{ident}"
        else:
            kind = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}[ttype]
            gui_kind = {"ip": "ip-address", "domain": "domain", "hash": "file"}[ttype]
            path, gui = f"{kind}/{quote(value)}", f"https://www.virustotal.com/gui/{gui_kind}/{quote(value)}"
        data = self._json(f"{self.API}/{path}", headers=headers)
        if data is None:
            return [self.finding(module, "not in dataset", "VirusTotal has no record of this indicator",
                                 verdict="unknown", url=gui)]
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats") or {}
        verdict = "malicious" if stats.get("malicious", 0) > 0 else ("clean" if stats else "unknown")
        value_out = {k: stats.get(k, 0) for k in ("malicious", "suspicious", "harmless", "undetected")}
        for extra in ("reputation", "as_owner", "country", "meaningful_name", "type_description"):
            if attrs.get(extra) not in (None, ""):
                value_out[extra] = attrs[extra]
        return [self.finding(module, "engine detections", value_out, verdict=verdict, url=gui,
                             severity=_verdict_severity(verdict), remediation=BLOCK if verdict == "malicious" else "")]


class AbuseIPDB(Provider):
    name, title, signup = "abuseipdb", "AbuseIPDB", "https://www.abuseipdb.com/account/api"
    caps = frozenset({("reputation", "ip")})

    def lookup(self, module, cap, ttype, value):
        data = self._json("https://api.abuseipdb.com/api/v2/check", headers={"Key": self.key, "Accept": "application/json"},
                          params={"ipAddress": value, "maxAgeInDays": 90})
        info = (data or {}).get("data") or {}
        score = int(info.get("abuseConfidenceScore") or 0)
        verdict = "malicious" if score >= 50 else ("clean" if score == 0 else "unknown")
        out = {"abuse_confidence_score": score, "total_reports": info.get("totalReports", 0),
               "last_reported_at": info.get("lastReportedAt"), "usage_type": info.get("usageType"),
               "isp": info.get("isp"), "country": info.get("countryCode")}
        sev = "high" if score >= 50 else ("low" if score else "info")
        return [self.finding(module, "abuse reports (90 days)", out, verdict=verdict, severity=sev,
                             url=f"https://www.abuseipdb.com/check/{value}", remediation=BLOCK if score >= 50 else "")]


class OTX(Provider):
    name, title, signup = "otx", "AlienVault OTX", "https://otx.alienvault.com/api"
    caps = frozenset({("reputation", "ip"), ("reputation", "domain"), ("reputation", "hash"), ("reputation", "url")})

    def lookup(self, module, cap, ttype, value):
        section = {"ip": "IPv6" if ":" in value else "IPv4", "domain": "domain", "hash": "file", "url": "url"}[ttype]
        data = self._json(f"https://otx.alienvault.com/api/v1/indicators/{section}/{quote(value, safe='')}/general",
                          headers={"X-OTX-API-KEY": self.key})
        pulses = ((data or {}).get("pulse_info") or {})
        count = int(pulses.get("count") or 0)
        names = [p.get("name") for p in (pulses.get("pulses") or [])[:5] if p.get("name")]
        # A pulse reference is context, not a verdict: benign infrastructure is referenced too.
        return [self.finding(module, "threat pulse references", {"pulse_count": count, "recent_pulses": names},
                             verdict="clean" if count == 0 else "unknown", severity="low" if count else "info",
                             url=f"https://otx.alienvault.com/indicator/{section.lower()}/{quote(value, safe='')}")]


class GreyNoise(Provider):
    name, title, signup = "greynoise", "GreyNoise", "https://viz.greynoise.io/account/api-key"
    caps = frozenset({("reputation", "ip")})

    def lookup(self, module, cap, ttype, value):
        data = self._json(f"https://api.greynoise.io/v3/community/{quote(value)}", headers={"key": self.key})
        if data is None:
            return [self.finding(module, "internet scanning activity", "Not observed scanning the internet",
                                 verdict="unknown", url=f"https://viz.greynoise.io/ip/{value}")]
        cls = data.get("classification") or "unknown"
        verdict = "malicious" if cls == "malicious" else ("clean" if cls == "benign" or data.get("riot") else "unknown")
        out = {"classification": cls, "noise": data.get("noise"), "riot": data.get("riot"),
               "name": data.get("name"), "last_seen": data.get("last_seen")}
        return [self.finding(module, "internet scanning activity", out, verdict=verdict, severity=_verdict_severity(verdict),
                             url=f"https://viz.greynoise.io/ip/{value}", remediation=BLOCK if verdict == "malicious" else "")]


class IPinfo(Provider):
    name, title, signup = "ipinfo", "IPinfo", "https://ipinfo.io/account/token"
    caps = frozenset({("geolocation", "ip")})
    probe = ("geolocation", "ip", "8.8.8.8")

    def lookup(self, module, cap, ttype, value):
        data = self._json(f"https://ipinfo.io/{quote(value)}/json", headers={"Authorization": f"Bearer {self.key}"}) or {}
        out = {k: data.get(k) for k in ("city", "region", "country", "loc", "org", "timezone") if data.get(k)}
        if not out:
            return [Finding(module=module, title="IPinfo: approximate network geolocation", value="No location data returned",
                            status=UNAVAILABLE, category="geolocation", source=self.title)]
        return [self.finding(module, "approximate network geolocation", out, category="geolocation",
                             url=f"https://ipinfo.io/{value}",
                             evidence={"note": "Network-level estimate of where the address is announced; "
                                               "not the location of a device or a person"})]


class Shodan(Provider):
    name, title, signup = "shodan", "Shodan", "https://account.shodan.io/"
    caps = frozenset({("exposure", "ip"), ("subdomains", "domain")})
    probe = ("exposure", "ip", "8.8.8.8")

    def lookup(self, module, cap, ttype, value):
        if cap == "subdomains":
            data = self._json(f"https://api.shodan.io/dns/domain/{quote(value)}", params={"key": self.key}) or {}
            return [f"{label}.{value}" for label in data.get("subdomains", []) if isinstance(label, str) and label]
        data = self._json(f"https://api.shodan.io/shodan/host/{quote(value)}", params={"key": self.key, "minify": "true"})
        if data is None:
            return [self.finding(module, "indexed services", "No Shodan record for this address", category="exposure")]
        out = {"ports": sorted(data.get("ports") or []), "hostnames": data.get("hostnames") or [],
               "org": data.get("org"), "os": data.get("os"), "last_update": data.get("last_update")}
        vulns = sorted(data.get("vulns") or [])
        if vulns:
            out["reported_vulnerabilities"] = vulns[:50]
        return [self.finding(module, "indexed services", out, category="exposure", severity="low" if vulns else "info",
                             url=f"https://www.shodan.io/host/{value}",
                             evidence={"note": "Banner-derived; vulnerability matches are version inferences, not confirmed"},
                             remediation="Verify each listed service is intended to be internet-facing." if out["ports"] else "")]


class Censys(Provider):
    name, title, signup = "censys", "Censys", "https://accounts.censys.io/settings/personal-access-tokens"
    caps = frozenset({("exposure", "ip")})
    probe = ("exposure", "ip", "8.8.8.8")

    def lookup(self, module, cap, ttype, value):
        data = self._json(f"https://api.platform.censys.io/v3/global/asset/host/{quote(value)}",
                          headers={"Authorization": f"Bearer {self.key}", "Accept": "application/vnd.censys.api.v3.host.v1+json"})
        resource = ((data or {}).get("result") or {}).get("resource") or {}
        if not resource:
            return [self.finding(module, "indexed services", "No Censys record for this address", category="exposure")]
        services = [{"port": s.get("port"), "protocol": s.get("protocol"), "transport": s.get("transport_protocol")}
                    for s in resource.get("services") or [] if isinstance(s, dict)]
        out = {"services": services[:100], "autonomous_system": (resource.get("autonomous_system") or {}).get("name"),
               "country": (resource.get("location") or {}).get("country")}
        return [self.finding(module, "indexed services", out, category="exposure",
                             url=f"https://platform.censys.io/hosts/{value}",
                             remediation="Verify each listed service is intended to be internet-facing." if services else "")]


class SecurityTrails(Provider):
    name, title, signup = "securitytrails", "SecurityTrails", "https://securitytrails.com/app/account/credentials"
    caps = frozenset({("subdomains", "domain")})
    probe = ("subdomains", "domain", "example.com")

    def lookup(self, module, cap, ttype, value):
        data = self._json(f"https://api.securitytrails.com/v1/domain/{quote(value)}/subdomains",
                          headers={"APIKEY": self.key}, params={"children_only": "false"}) or {}
        return [f"{label}.{value}" for label in data.get("subdomains", []) if isinstance(label, str) and label]


class URLScan(Provider):
    name, title, signup = "urlscan", "urlscan.io", "https://urlscan.io/user/profile/"
    key_optional = True  # public search works without a key at a lower quota
    caps = frozenset({("reputation", "domain"), ("subdomains", "domain")})
    probe = ("reputation", "domain", "example.com")

    def _search(self, domain: str) -> list:
        headers = {"API-Key": self.key} if self.key else None
        data = self._json("https://urlscan.io/api/v1/search/", headers=headers,
                          params={"q": f"domain:{domain}", "size": 100}) or {}
        return [r for r in data.get("results", []) if isinstance(r, dict)]

    def lookup(self, module, cap, ttype, value):
        results = self._search(value)
        if cap == "subdomains":
            return sorted({(r.get("page") or {}).get("domain", "") for r in results} - {""})
        flagged = [r for r in results if ((r.get("verdicts") or {}).get("malicious"))]
        latest = max(((r.get("task") or {}).get("time", "") for r in results), default="")
        verdict = "malicious" if flagged else ("clean" if results else "unknown")
        out = {"public_scans_sampled": len(results), "sample_limit": 100, "scans_flagged_malicious": len(flagged),
               "latest_scan": latest or None}
        return [self.finding(module, "existing public scans", out, verdict=verdict, severity=_verdict_severity(verdict),
                             url=f"https://urlscan.io/search/#domain%3A{value}", remediation=BLOCK if flagged else "")]


class AbuseCh(Provider):
    name, title, signup = "abusech", "abuse.ch URLhaus", "https://auth.abuse.ch/"
    caps = frozenset({("reputation", "ip"), ("reputation", "domain"), ("reputation", "url"), ("reputation", "hash")})

    def lookup(self, module, cap, ttype, value):
        base, headers = "https://urlhaus-api.abuse.ch/v1", {"Auth-Key": self.key}
        if ttype in ("ip", "domain"):
            data = self._json(f"{base}/host/", headers=headers, method="POST", data={"host": value})
        elif ttype == "url":
            data = self._json(f"{base}/url/", headers=headers, method="POST", data={"url": value})
        else:
            if len(value) not in (32, 64):
                return [Finding(module=module, title="abuse.ch URLhaus: malware distribution", status=UNAVAILABLE,
                                value="URLhaus payload lookup supports MD5 and SHA-256 only", category="reputation",
                                source=self.title)]
            field = "md5_hash" if len(value) == 32 else "sha256_hash"
            data = self._json(f"{base}/payload/", headers=headers, method="POST", data={field: value})
        state = (data or {}).get("query_status", "")
        if state == "ok":
            out = {"urls_tracked": data.get("url_count") or len(data.get("urls") or []) or 1,
                   "first_seen": data.get("firstseen") or data.get("date_added"),
                   "threat": data.get("threat") or data.get("signature"),
                   "listed_on_blacklists": data.get("blacklists")}
            return [self.finding(module, "malware distribution", {k: v for k, v in out.items() if v}, verdict="malicious",
                                 severity="high", remediation=BLOCK, url=data.get("urlhaus_reference") or "")]
        if state in ("no_results", ""):
            return [self.finding(module, "malware distribution", "Not listed in URLhaus", verdict="clean")]
        raise ProviderError(f"URLhaus answered: {state}")


PROVIDERS: tuple = (VirusTotal, Shodan, Censys, AbuseIPDB, OTX, GreyNoise, IPinfo, SecurityTrails, URLScan, AbuseCh)
BY_NAME = {cls.name: cls for cls in PROVIDERS}

# States shown in the API menu.
NOT_CONFIGURED, CONFIGURED, AVAILABLE, UNAVAILABLE_STATE, RATE_LIMITED = (
    "not configured", "configured", "available", "unavailable", "rate-limited")


class ProviderManager:
    def __init__(self, http, creds, db=None, config=None):
        self.http, self.creds, self.db, self.config = http, creds, db, config

    def _instance(self, cls) -> Provider | None:
        key = self.creds.get(cls.name)
        if not key and not cls.key_optional:
            return None
        return cls(self.http, key)

    def _state(self, name: str, state: str, detail: str = "") -> None:
        if self.db is not None:
            self.db.set_provider_state(name, state, self.creds.redact(detail)[:200])

    def status(self) -> list[dict]:
        stored = self.db.provider_states() if self.db is not None else {}
        rows = []
        for cls in PROVIDERS:
            has_key = bool(self.creds.get(cls.name))
            last = stored.get(cls.name, {})
            if not has_key and not cls.key_optional:
                state, detail = NOT_CONFIGURED, ""
            elif last.get("state") in (AVAILABLE, UNAVAILABLE_STATE, RATE_LIMITED):
                state, detail = last["state"], last.get("detail") or ""
            else:
                state, detail = (CONFIGURED if has_key else AVAILABLE), ("" if has_key else "keyless public quota")
            rows.append({"name": cls.name, "title": cls.title, "state": state, "detail": detail,
                         "key_source": self.creds.source(cls.name), "signup": cls.signup,
                         "capabilities": sorted({cap for cap, _ in cls.caps}), "checked_at": last.get("updated_at", "")})
        return rows

    def _call(self, cls, module: str, cap: str, ttype: str, value: str):
        """Returns (result, error_finding). Exactly one of them is set."""
        instance = self._instance(cls)
        title = f"{cls.title}: {cap}"
        try:
            result = instance.lookup(module, cap, ttype, value)
        except RateLimited as exc:
            self._state(cls.name, RATE_LIMITED, str(exc))
            return None, Finding(module=module, title=title, value="Provider rate limit reached; try again later",
                                 status=UNAVAILABLE, category=cap, source=cls.title)
        except (ProviderError, HttpError, KeyError, TypeError, ValueError, AttributeError) as exc:
            detail = self.creds.redact(f"{type(exc).__name__}: {exc}")[:200]
            self._state(cls.name, UNAVAILABLE_STATE, detail)
            return None, Finding(module=module, title=title, value=detail, status=FAILED, category=cap, source=cls.title)
        self._state(cls.name, AVAILABLE)
        return result, None

    def query(self, module: str, cap: str, ttype: str, value: str) -> list[Finding]:
        findings, missing = [], []
        for cls in PROVIDERS:
            if (cap, ttype) not in cls.caps:
                continue
            if self._instance(cls) is None:
                missing.append(cls.title)
                continue
            result, error = self._call(cls, module, cap, ttype, value)
            findings.extend(result if error is None else [error])
        if missing:
            findings.append(Finding(
                module=module, title=f"{cap.capitalize()} sources not configured", value=missing, status=UNAVAILABLE,
                category=cap, source="X OSINT PRO",
                evidence={"how": "Add a key in the API configuration menu to enable these sources"}))
        return findings

    def subdomains(self, module: str, domain: str) -> tuple[dict, list[Finding]]:
        names: dict[str, set] = {}
        notes: list[Finding] = []
        for cls in PROVIDERS:
            if ("subdomains", "domain") not in cls.caps or self._instance(cls) is None:
                continue
            result, error = self._call(cls, module, "subdomains", "domain", domain)
            if error is not None:
                notes.append(error)
                continue
            for name in result:
                names.setdefault(str(name).lower(), set()).add(cls.title)
        return names, notes

    def test(self, name: str) -> tuple[bool, str]:
        cls = BY_NAME[name]
        if self._instance(cls) is None:
            return False, NOT_CONFIGURED
        cap, ttype, value = cls.probe
        _, error = self._call(cls, "diagnostics", cap, ttype, value)
        if error is None:
            return True, AVAILABLE
        return False, f"{'rate-limited' if error.status == UNAVAILABLE else 'unavailable'}: {error.value}"
