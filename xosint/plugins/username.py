"""Username Intelligence: checks whether a public profile page exists on catalogued platforms.

Only public, unauthenticated profile URLs are requested. Logins, CAPTCHAs, rate
limits and bot protection are never bypassed: a blocked site is reported as
unavailable. A hit proves that a public page exists under that name, never who
owns it.
"""
from __future__ import annotations

import json
import re
import secrets
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

from .. import paths
from ..models import HEURISTIC, UNVERIFIED
from ..net import HttpError, RateLimited
from . import Plugin, register

CATALOG = paths.DATA_FILES / "platforms.json"
BLOCKED = (401, 403, 405, 406, 429, 451, 503)
CONFIDENCE = {"message": 85, "status_code": 75, "response_url": 70}


@lru_cache(maxsize=1)
def load_catalog() -> dict:
    return json.loads(CATALOG.read_text(encoding="utf-8"))


def search_catalog(text: str = "", category: str = "") -> list[dict]:
    text = text.lower()
    return [s for s in load_catalog()["platforms"]
            if (not text or text in s["name"].lower() or text in s["url"].lower())
            and (not category or s["category"] == category)]


def probe(http, site: dict, username: str) -> tuple[str, str]:
    """Return (state, detail); state is found | absent | blocked | unknown | error."""
    url = (site.get("probe") or site["url"]).replace("{username}", username)
    try:
        resp = http.get(url, max_bytes=300_000, retries=0, allow_redirects=site["method"] != "response_url",
                        headers=site.get("headers"))
    except RateLimited:
        return "blocked", "rate limited (HTTP 429)"
    except HttpError as exc:
        return "error", str(exc)[:120]
    if resp.status in BLOCKED:
        return "blocked", f"HTTP {resp.status}"
    method = site["method"]
    if method == "status_code":
        if 200 <= resp.status < 300:
            return "found", f"HTTP {resp.status}"
        return ("absent", f"HTTP {resp.status}") if resp.status in (404, 410) else ("unknown", f"HTTP {resp.status}")
    if method == "response_url":
        return ("found", "HTTP 200 without redirect") if resp.status == 200 else ("absent", f"HTTP {resp.status}")
    text = resp.text
    if any(marker in text for marker in site.get("absent", [])):
        return "absent", "page shows the platform's not-found marker"
    present = site.get("present", [])
    if present:
        return ("found", "profile marker present") if any(m in text for m in present) else ("absent", "profile marker missing")
    if resp.status == 200:
        return "found", "HTTP 200 and no not-found marker"
    return ("absent", f"HTTP {resp.status}") if resp.status in (404, 410) else ("unknown", f"HTTP {resp.status}")


@register
class UsernameIntel(Plugin):
    name = "username"
    title = "Username Intelligence"
    description = "Public profile existence across the platform catalog, with a control check against false positives."
    accepts = ("username",)
    active = True

    def run(self, ctx, target):
        username = target.value
        catalog = load_catalog()
        sites = [s for s in catalog["platforms"] if not s.get("regex") or _matches(s["regex"], username)]
        skipped_format = len(catalog["platforms"]) - len(sites)
        wanted = ctx.options.get("username_sites")
        if wanted:
            wanted = {w.lower() for w in wanted}
            sites = [s for s in sites if s["name"].lower() in wanted]
        category = ctx.options.get("username_category")
        if category:
            sites = [s for s in sites if s["category"] == category]
        limit = int(ctx.options.get("username_max_sites") or ctx.config.username_max_sites)
        sites = sites[:limit]
        control = "xo" + secrets.token_hex(7)

        def check(site):
            state, detail = probe(ctx.http, site, username)
            if state == "found":
                # Control: a name that cannot exist must NOT be reported as found.
                control_state, _ = probe(ctx.http, site, control)
                if control_state == "found":
                    return site, "unreliable", "the platform also reports a random non-existent name as present"
                if control_state in ("blocked", "error"):
                    return site, "found-unchecked", detail
            return site, state, detail

        out, tally, done = [], {}, 0
        with ThreadPoolExecutor(max_workers=ctx.config.username_workers) as pool:
            for site, state, detail in pool.map(check, sites):
                done += 1
                if ctx.progress:
                    ctx.progress(self.name, done, len(sites))
                tally[state] = tally.get(state, 0) + 1
                url = site["url"].replace("{username}", username)
                evidence = {"platform": site["name"], "category": site["category"], "method": site["method"],
                            "detail": detail, "catalog_source": site["source"],
                            "note": "A public page exists under this name. Ownership and identity are not verified."}
                if state == "found":
                    out.append(self.found("Public profile found", url, confidence=CONFIDENCE[site["method"]],
                                          category="profiles", source=site["name"], source_url=url, evidence=evidence))
                elif state == "found-unchecked":
                    out.append(self.found("Possible profile", url, status=UNVERIFIED, confidence=HEURISTIC,
                                          category="profiles", source=site["name"], source_url=url,
                                          evidence={**evidence, "note": "The page answered, but the control check could "
                                                                        "not run, so a false positive is possible."}))
                elif state in ("blocked", "unreliable"):
                    out.append(self.unavailable(f"{site['name']}: not checkable", detail, category="profiles-unavailable",
                                                source=site["name"], source_url=site["main"]))
                elif state == "error":
                    out.append(self.failed(f"{site['name']}: request failed", detail, category="profiles-failed",
                                           source=site["name"]))
        out.append(self.found("Username scan summary", {
            "platforms_in_catalog": len(catalog["platforms"]), "platforms_checked": len(sites),
            "profiles_found": tally.get("found", 0), "possible": tally.get("found-unchecked", 0),
            "not_found": tally.get("absent", 0) + tally.get("unknown", 0),
            "blocked_or_unreliable": tally.get("blocked", 0) + tally.get("unreliable", 0),
            "request_errors": tally.get("error", 0), "skipped_username_format": skipped_format,
        }, category="summary", source="X OSINT PRO",
            evidence={"note": f"Checked the first {len(sites)} platforms by popularity. Raise username_max_sites to check more."}))
        return out


def _matches(pattern: str, username: str) -> bool:
    try:
        return re.search(pattern, username) is not None
    except re.error:
        return True
