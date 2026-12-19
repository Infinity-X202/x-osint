"""STIX 2.1 export and a minimal read-only TAXII 2.1 client."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from . import __version__
from .models import Investigation
from .net import HttpError

# Namespace fixed by the STIX 2.1 specification for deterministic SCO identifiers.
SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
IDENTITY_ID = "identity--" + str(uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/Infinity-X202/x-osint"))
HASH_NAMES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512"}
TAXII_MEDIA = "application/taxii+json;version=2.1"


def _stamp(text: str = "") -> str:
    moment = datetime.fromisoformat(text) if text else datetime.now(timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _sco_id(kind: str, contributing: dict) -> str:
    canonical = json.dumps(contributing, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"{kind}--{uuid.uuid5(SCO_NAMESPACE, canonical)}"


def _quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def observable(target_type: str, value: str, meta: dict | None = None) -> tuple[dict, str] | None:
    """Return (cyber-observable object, matching STIX pattern) for a target, or None."""
    if target_type == "ip":
        kind = "ipv6-addr" if ":" in value else "ipv4-addr"
        return ({"type": kind, "spec_version": "2.1", "id": _sco_id(kind, {"value": value}), "value": value},
                f"[{kind}:value = '{_quote(value)}']")
    if target_type == "domain":
        return ({"type": "domain-name", "spec_version": "2.1", "id": _sco_id("domain-name", {"value": value}), "value": value},
                f"[domain-name:value = '{_quote(value)}']")
    if target_type == "url":
        return ({"type": "url", "spec_version": "2.1", "id": _sco_id("url", {"value": value}), "value": value},
                f"[url:value = '{_quote(value)}']")
    if target_type == "email":
        return ({"type": "email-addr", "spec_version": "2.1", "id": _sco_id("email-addr", {"value": value}), "value": value},
                f"[email-addr:value = '{_quote(value)}']")
    if target_type == "hash":
        name = HASH_NAMES.get({32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}.get(len(value), ""))
        if not name:
            return None
        hashes = {name: value}
        return ({"type": "file", "spec_version": "2.1", "id": _sco_id("file", {"hashes": hashes}), "hashes": hashes},
                f"[file:hashes.'{name}' = '{value}']")
    return None


def bundle(inv: Investigation) -> dict:
    """STIX 2.1 bundle. An indicator is only emitted when a source actually flagged the target."""
    created = _stamp(inv.finished_at or inv.started_at)
    objects = [{
        "type": "identity", "spec_version": "2.1", "id": IDENTITY_ID, "created": created, "modified": created,
        "name": f"X OSINT PRO {__version__}", "identity_class": "system",
    }]
    refs = []
    target_type, value = inv.target_type, inv.target
    if target_type == "file":
        sha = next((f.value.get("sha256") for f in inv.findings if f.title == "Cryptographic hashes" and isinstance(f.value, dict)), None)
        target_type, value = ("hash", sha) if sha else (target_type, value)
    pair = observable(target_type, value)
    if pair:
        objects.append(pair[0])
        refs.append(pair[0]["id"])
        flagged = sorted({f.source for f in inv.findings if f.category == "reputation" and f.evidence.get("verdict") == "malicious"})
        if flagged:
            indicator_id = "indicator--" + str(uuid.uuid5(SCO_NAMESPACE, inv.id + pair[1]))
            objects.append({
                "type": "indicator", "spec_version": "2.1", "id": indicator_id, "created": created, "modified": created,
                "created_by_ref": IDENTITY_ID, "name": f"Flagged {target_type}: {value}", "pattern": pair[1],
                "pattern_type": "stix", "valid_from": created, "indicator_types": ["malicious-activity"],
                "confidence": 85 if len(flagged) > 1 else 50,
                "description": "Flagged as malicious by: " + ", ".join(flagged),
            })
            refs.append(indicator_id)
    summary = inv.summary()
    note_id = "note--" + str(uuid.uuid5(SCO_NAMESPACE, inv.id))
    objects.append({
        "type": "note", "spec_version": "2.1", "id": note_id, "created": created, "modified": created,
        "created_by_ref": IDENTITY_ID, "abstract": f"X OSINT PRO investigation {inv.id}",
        "content": " ".join(summary["text"]), "object_refs": refs or [IDENTITY_ID],
    })
    return {"type": "bundle", "id": "bundle--" + str(uuid.uuid5(SCO_NAMESPACE, "bundle" + inv.id)), "objects": objects}


class TaxiiClient:
    """Reads indicators from a TAXII 2.1 collection. Never writes to the server."""

    def __init__(self, http, api_root: str, collection: str, auth: str | None = None):
        self.http, self.api_root, self.collection = http, api_root.rstrip("/"), collection
        self.headers = {"Accept": TAXII_MEDIA}
        if auth:
            import base64
            self.headers["Authorization"] = ("Basic " + base64.b64encode(auth.encode()).decode()) if ":" in auth else f"Bearer {auth}"

    def indicators(self, limit: int = 2000, ttl: float = 3600) -> list[dict]:
        found, params = [], {"match[type]": "indicator", "limit": 500}
        while len(found) < limit:
            resp = self.http.get(f"{self.api_root}/collections/{self.collection}/objects/", headers=self.headers,
                                 params=params, cache_ttl=ttl, max_bytes=20_000_000)
            if resp.status in (401, 403):
                raise HttpError(f"TAXII server rejected the credential (HTTP {resp.status})")
            if resp.status != 200:
                raise HttpError(f"TAXII server returned HTTP {resp.status}")
            envelope = resp.json()
            found += [o for o in envelope.get("objects", []) if isinstance(o, dict) and o.get("type") == "indicator"]
            if not envelope.get("more") or not envelope.get("next"):
                break
            params = {**params, "next": envelope["next"]}
        return found[:limit]

    def search(self, value: str) -> list[dict]:
        needle = f"'{_quote(value)}'".lower()
        return [i for i in self.indicators() if needle in str(i.get("pattern", "")).lower()]
