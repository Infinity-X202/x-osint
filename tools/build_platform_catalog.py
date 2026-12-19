#!/usr/bin/env python3
"""Build xosint/data/platforms.json from the Sherlock and Maigret site lists (both MIT).

Usage:
    python tools/build_platform_catalog.py --sherlock data.json --maigret data.json

Download the inputs from:
    https://raw.githubusercontent.com/sherlock-project/sherlock/master/sherlock_project/resources/data.json
    https://raw.githubusercontent.com/soxoj/maigret/main/maigret/resources/data.json

Only entries that can be checked with a plain, unauthenticated GET are kept.
Entries that need custom headers, tokens, POST bodies or an activation step,
that sit behind bot protection, or that are adult sites are dropped.
"""
from __future__ import annotations

import argparse
import json
import re
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

OUT = Path(__file__).resolve().parent.parent / "xosint" / "data" / "platforms.json"
ADULT = {"porn", "erotic", "xxx", "adult", "webcam", "hentai", "sex", "nsfw"}
CATEGORIES = (  # first match wins
    ("coding", "development"), ("social", "social"), ("networking", "social"), ("messaging", "messaging"),
    ("gaming", "gaming"), ("photo", "photo-video"), ("video", "photo-video"), ("streaming", "photo-video"),
    ("music", "music"), ("art", "art-design"), ("design", "art-design"), ("blog", "blogging"), ("writing", "blogging"),
    ("news", "news"), ("finance", "finance"), ("crypto", "finance"), ("trading", "finance"), ("shopping", "shopping"),
    ("freelance", "business"), ("business", "business"), ("career", "business"), ("education", "education"),
    ("science", "education"), ("dating", "dating"), ("sport", "sports"), ("travel", "travel"), ("maps", "travel"),
    ("hacking", "security"), ("security", "security"), ("tech", "technology"), ("hobby", "hobby"),
    ("forum", "forum"), ("discussion", "forum"), ("q&a", "forum"), ("wiki", "reference"), ("review", "reference"),
)
LIMITS = {
    "status_code": "Relies on the HTTP status; sites that answer 200 for missing users are caught by the control check.",
    "message": "Relies on text markers in the page; a redesign of the site can break detection.",
    "response_url": "Relies on the site redirecting missing users; a change in redirect behaviour can break detection.",
}


def category(tags: list[str]) -> str:
    for tag, name in CATEGORIES:
        if tag in tags:
            return name
    return "general"


def valid_regex(pattern: str | None) -> str | None:
    if not pattern or len(pattern) > 200:
        return None
    try:
        re.compile(pattern)
        return pattern
    except re.error:
        return None


def key(url: str) -> str:
    parts = urlsplit(url.lower())
    return parts.netloc.removeprefix("www.") + parts.path.rstrip("/")


def usable(url: str) -> bool:
    return url.startswith("https://") and url.count("{username}") >= 1 and " " not in url


def from_sherlock(path: Path) -> list[dict]:
    out = []
    for name, site in json.loads(path.read_text(encoding="utf-8")).items():
        if not isinstance(site, dict) or site.get("isNSFW") or site.get("headers"):
            continue
        if site.get("request_method", "GET") != "GET" or site.get("request_payload"):
            continue
        method = site.get("errorType")
        if isinstance(method, list) or method not in LIMITS:
            continue
        url = site["url"].replace("{}", "{username}")
        probe = (site.get("urlProbe") or "").replace("{}", "{username}")
        if not usable(url) or (probe and not usable(probe)):
            continue
        entry = {"name": name, "url": url, "main": site["urlMain"], "method": method, "tags": [], "rank": None,
                 "source": "sherlock"}
        if probe:
            entry["probe"] = probe
        if method == "message":
            markers = site.get("errorMsg")
            entry["absent"] = [markers] if isinstance(markers, str) else list(markers or [])
            if not entry["absent"]:
                continue
        if valid_regex(site.get("regexCheck")):
            entry["regex"] = site["regexCheck"]
        out.append(entry)
    return out


def from_maigret(path: Path) -> list[dict]:
    out = []
    for name, site in json.loads(path.read_text(encoding="utf-8"))["sites"].items():
        tags = [t.lower() for t in site.get("tags", [])]
        if site.get("disabled") or site.get("protection") or site.get("activation") or site.get("headers"):
            continue
        if site.get("requestMethod") or site.get("requestPayload") or site.get("engine") or ADULT & set(tags):
            continue
        method = site.get("checkType")
        url = site.get("url", "")
        if method not in LIMITS or "{urlMain}" in url or "{urlSubpath}" in url:
            continue
        probe = site.get("urlProbe", "")
        if not usable(url) or (probe and not usable(probe)) or not site.get("urlMain"):
            continue
        entry = {"name": name, "url": url, "main": site["urlMain"], "method": method, "tags": tags,
                 "rank": site.get("alexaRank"), "source": "maigret"}
        if probe:
            entry["probe"] = probe
        if method == "message":
            entry["absent"] = [m for m in site.get("absenceStrs", []) if isinstance(m, str) and m]
            entry["present"] = [m for m in site.get("presenseStrs", []) if isinstance(m, str) and m]
            if not entry["absent"] and not entry["present"]:
                continue
        if valid_regex(site.get("regexCheck")):
            entry["regex"] = site["regexCheck"]
        out.append(entry)
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sherlock", type=Path, required=True)
    parser.add_argument("--maigret", type=Path, required=True)
    parser.add_argument("--sherlock-commit", default="")
    parser.add_argument("--maigret-commit", default="")
    args = parser.parse_args()

    maigret = from_maigret(args.maigret)
    ranks = {key(e["url"]): e for e in maigret}
    merged: dict[str, dict] = {}
    for entry in from_sherlock(args.sherlock):
        twin = ranks.get(key(entry["url"]))
        if twin:  # same site in both lists: keep Sherlock's check, borrow Maigret's tags and rank
            entry["tags"], entry["rank"] = twin["tags"], twin["rank"]
            entry["source"] = "sherlock+maigret"
        merged.setdefault(key(entry["url"]), entry)
    for entry in maigret:
        merged.setdefault(key(entry["url"]), entry)

    platforms = sorted(merged.values(), key=lambda e: (e["rank"] or 10**9, e["name"].lower()))
    for entry in platforms:
        entry["category"] = category(entry["tags"])
        entry["limitations"] = LIMITS[entry["method"]]
        entry.pop("rank")
        for field in ("absent", "present", "tags"):
            if not entry.get(field):
                entry.pop(field, None)
    catalog = {
        "meta": {
            "generated": date.today().isoformat(), "count": len(platforms),
            "verification_methods": LIMITS,
            "sources": [
                {"name": "Sherlock", "license": "MIT", "copyright": "Copyright (c) 2019 Sherlock Project",
                 "url": "https://github.com/sherlock-project/sherlock", "commit": args.sherlock_commit},
                {"name": "Maigret", "license": "MIT", "copyright": "Copyright (c) 2020-2026 Soxoj",
                 "url": "https://github.com/soxoj/maigret", "commit": args.maigret_commit},
            ],
            "note": "Detection rules are inherited from the upstream lists and are not individually re-verified. "
                    "Every positive result is re-tested at scan time with a control username.",
        },
        "platforms": platforms,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(catalog, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    by_source, by_cat = {}, {}
    for entry in platforms:
        by_source[entry["source"]] = by_source.get(entry["source"], 0) + 1
        by_cat[entry["category"]] = by_cat.get(entry["category"], 0) + 1
    print(f"Wrote {len(platforms)} platforms to {OUT}")
    print("by source:", by_source)
    print("by category:", dict(sorted(by_cat.items(), key=lambda kv: -kv[1])))


if __name__ == "__main__":
    main()
