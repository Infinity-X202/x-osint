"""Network access shared by all modules: HTTP with rate limits, retries and cache; DNS."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import dns.exception
import dns.flags
import dns.resolver
import requests


class HttpError(Exception):
    pass


class RateLimited(HttpError):
    pass


@dataclass
class Response:
    status: int
    url: str
    headers: dict = field(default_factory=dict)
    text: str = ""
    history: list = field(default_factory=list)   # [(status, url), ...] for redirects followed
    cookies: list = field(default_factory=list)   # raw Set-Cookie header values
    from_cache: bool = False
    truncated: bool = False

    def header(self, name: str, default: str = "") -> str:
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return default

    def json(self):
        try:
            return json.loads(self.text)
        except json.JSONDecodeError as exc:
            raise HttpError(f"Invalid JSON from {urlsplit(self.url).hostname}") from exc


class HttpClient:
    def __init__(self, config, cache=None, redact=str):
        self.config = config
        self.cache = cache
        self.redact = redact
        self.session = requests.Session()
        self.session.trust_env = bool(config.use_system_proxy)
        self.session.headers["User-Agent"] = config.user_agent
        self._lock = threading.Lock()
        self._next: dict[str, float] = {}
        self._intervals: dict[str, float] = {}

    def set_rate(self, host: str, interval: float) -> None:
        self._intervals[host] = interval

    def _throttle(self, host: str) -> None:
        interval = self._intervals.get(host, self.config.rate_limit_per_host)
        if interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next.get(host, 0.0))
            self._next[host] = slot + interval
        if slot > now:
            time.sleep(slot - now)

    def get(self, url: str, **kwargs) -> Response:
        return self.request("GET", url, **kwargs)

    def request(self, method: str, url: str, *, params=None, headers=None, data=None, json_body=None,
                timeout: float | None = None, allow_redirects: bool = True, cache_ttl: float = 0,
                max_bytes: int = 2_000_000, retries: int | None = None, verify: bool = True) -> Response:
        host = urlsplit(url).hostname or ""
        cache_key = None
        if cache_ttl and self.cache is not None and method == "GET":
            blob = json.dumps([url, sorted((params or {}).items()), sorted((headers or {}).items())], default=str)
            cache_key = "http:" + hashlib.sha256(blob.encode()).hexdigest()
            hit = self.cache.cache_get(cache_key)
            if hit:
                return Response(from_cache=True, **hit)
        attempts = (self.config.retries if retries is None else retries) + 1
        last: Exception | None = None
        for attempt in range(attempts):
            self._throttle(host)
            try:
                raw = self.session.request(
                    method, url, params=params, headers=headers, data=data, json=json_body,
                    timeout=timeout or self.config.http_timeout, allow_redirects=allow_redirects,
                    stream=True, verify=verify,
                )
            except requests.RequestException as exc:
                last = HttpError(self.redact(f"{type(exc).__name__}: {exc}"))
                if attempt + 1 < attempts:
                    time.sleep(0.5 * 2 ** attempt)
                continue
            with raw:
                if raw.status_code == 429:
                    wait = raw.headers.get("Retry-After", "")
                    if wait.isdigit() and int(wait) <= 5 and attempt + 1 < attempts:
                        time.sleep(int(wait))
                        continue
                    raise RateLimited(f"{host} rate limit reached (HTTP 429)")
                if raw.status_code in (502, 503, 504) and attempt + 1 < attempts:
                    last = HttpError(f"{host} returned HTTP {raw.status_code}")
                    time.sleep(0.5 * 2 ** attempt)
                    continue
                body = b""
                truncated = False
                try:
                    for chunk in raw.iter_content(65536):
                        body += chunk
                        if len(body) >= max_bytes:
                            body, truncated = body[:max_bytes], True
                            break
                except requests.RequestException as exc:
                    last = HttpError(self.redact(f"{type(exc).__name__}: {exc}"))
                    continue
                try:
                    cookies = list(raw.raw.headers.getlist("Set-Cookie"))
                except Exception:
                    cookies = [raw.headers["Set-Cookie"]] if "Set-Cookie" in raw.headers else []
                resp = Response(
                    status=raw.status_code, url=raw.url, headers=dict(raw.headers),
                    text=body.decode(raw.encoding or "utf-8", "replace"),
                    history=[(h.status_code, h.url) for h in raw.history], cookies=cookies, truncated=truncated,
                )
            if cache_key and resp.status == 200 and not truncated:
                self.cache.cache_set(cache_key, {
                    "status": resp.status, "url": resp.url, "headers": resp.headers, "text": resp.text,
                    "history": resp.history, "cookies": resp.cookies,
                }, cache_ttl)
            return resp
        raise last or HttpError("Request failed")


@dataclass
class DnsAnswer:
    status: str                      # ok | nodata | nxdomain | timeout | error
    records: list = field(default_factory=list)
    error: str = ""
    authenticated: bool = False      # AD flag: the resolver validated DNSSEC

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    @property
    def absent(self) -> bool:
        """The name or record type definitely does not exist (as opposed to a failed lookup)."""
        return self.status in ("nodata", "nxdomain")


class Dns:
    def __init__(self, timeout: float = 5.0, nameservers: list[str] | None = None, fallback: list[str] | None = None):
        self.resolver = self._make(timeout, nameservers, configure=not nameservers)
        # Home routers often drop DNSSEC and TXT queries. When the system resolver
        # errors (not when it says "no such record"), the query is retried here.
        self.fallback = self._make(timeout, list(fallback), configure=False) if fallback else None
        self._cache: dict[tuple, DnsAnswer] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _make(timeout: float, nameservers: list[str] | None, configure: bool):
        resolver = dns.resolver.Resolver(configure=configure)
        resolver.lifetime = timeout
        resolver.timeout = min(timeout, 3.0)
        if nameservers:
            resolver.nameservers = nameservers
        try:
            resolver.use_edns(0, dns.flags.DO, 1232)
            resolver.flags = dns.flags.RD | dns.flags.AD
        except Exception:
            pass
        return resolver

    @staticmethod
    def _text(rdata) -> str:
        strings = getattr(rdata, "strings", None)
        if strings is not None:
            return b"".join(strings).decode("utf-8", "replace")
        return rdata.to_text()

    def query(self, name: str, rtype: str) -> DnsAnswer:
        key = (name.lower().rstrip("."), rtype.upper())
        with self._lock:
            if key in self._cache:
                return self._cache[key]
        result = self._resolve(self.resolver, key)
        if result.status in ("timeout", "error") and self.fallback is not None:
            retry = self._resolve(self.fallback, key)
            if retry.status not in ("timeout", "error"):
                result = retry
        with self._lock:
            self._cache[key] = result
        return result

    def _resolve(self, resolver, key: tuple) -> DnsAnswer:
        try:
            answer = resolver.resolve(key[0], key[1], raise_on_no_answer=True)
            return DnsAnswer("ok", [self._text(r) for r in answer],
                             authenticated=bool(answer.response.flags & dns.flags.AD))
        except dns.resolver.NXDOMAIN:
            return DnsAnswer("nxdomain")
        except dns.resolver.NoAnswer:
            return DnsAnswer("nodata")
        except dns.exception.Timeout:
            return DnsAnswer("timeout", error="DNS query timed out")
        except Exception as exc:
            return DnsAnswer("error", error=f"{type(exc).__name__}: {exc}"[:200])


def asn_lookup(dns_client: Dns, ip: str) -> dict | None:
    """Origin ASN via Team Cymru's public DNS service. Returns None when unknown."""
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        name = ".".join(reversed(str(addr).split("."))) + ".origin.asn.cymru.com"
    else:
        name = addr.reverse_pointer.removesuffix(".ip6.arpa") + ".origin6.asn.cymru.com"
    answer = dns_client.query(name, "TXT")
    if not answer.ok or not answer.records:
        return None
    parts = [p.strip() for p in answer.records[0].split("|")]
    if len(parts) < 3 or not parts[0]:
        return None
    asn = parts[0].split()[0]
    info = {"asn": "AS" + asn, "prefix": parts[1], "registry_country": parts[2],
            "registry": parts[3] if len(parts) > 3 else "", "allocated": parts[4] if len(parts) > 4 else ""}
    named = dns_client.query(f"AS{asn}.asn.cymru.com", "TXT")
    if named.ok and named.records:
        info["name"] = named.records[0].split("|")[-1].strip()
    return info
