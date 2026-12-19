"""Normalized result model shared by every module."""
from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from . import __version__

# The four states a piece of information can be in. Nothing is ever invented:
# if a query did not produce data, the finding says so.
CONFIRMED = "confirmed"      # observed directly or stated by an authoritative source
UNVERIFIED = "unverified"    # a candidate or heuristic that was not independently checked
UNAVAILABLE = "unavailable"  # not obtainable: no key, not authorized, not supported
FAILED = "failed"            # the query was attempted and errored
STATUSES = (CONFIRMED, UNVERIFIED, UNAVAILABLE, FAILED)
_RANK = {CONFIRMED: 3, UNVERIFIED: 2, UNAVAILABLE: 1, FAILED: 0}

SEVERITIES = ("info", "low", "medium", "high")

# Confidence baselines by kind of evidence (0-100).
LOCAL = 100          # computed locally from the input itself
AUTHORITATIVE = 95   # direct protocol observation: DNS answer, TLS handshake, HTTP response
REGISTRY = 90        # registry data such as RDAP
THIRD_PARTY = 75     # a statement by an external intelligence provider
HEURISTIC = 50       # pattern-based inference


def plain(value: Any, limit: int | None = None) -> str:
    """Readable one-line rendering of a finding value for tables and reports."""
    def render(item, depth=0):
        if isinstance(item, dict):
            body = "; ".join(f"{k}: {render(v, depth + 1)}" for k, v in item.items() if v is not None)
            return f"({body})" if depth else body
        if isinstance(item, (list, tuple, set)):
            return ", ".join(render(v, depth + 1) for v in item) or "none"
        if isinstance(item, bool):
            return "yes" if item else "no"
        return str(item)

    text = render(value).replace("\n", " ")
    return text if limit is None or len(text) <= limit else text[:limit - 1] + "…"


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Target:
    type: str
    value: str
    raw: str = ""
    meta: dict = field(default_factory=dict)


@dataclass
class Finding:
    module: str
    title: str
    value: Any = None
    status: str = CONFIRMED
    confidence: int = AUTHORITATIVE
    category: str = "general"
    source: str = ""
    source_url: str = ""
    severity: str = "info"
    remediation: str = ""
    evidence: dict = field(default_factory=dict)
    subject: str = ""
    sources: list = field(default_factory=list)
    observed_at: str = field(default_factory=now)

    def __post_init__(self):
        if self.status not in STATUSES:
            raise ValueError(f"Invalid status: {self.status}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"Invalid severity: {self.severity}")
        if self.status in (UNAVAILABLE, FAILED):
            self.confidence = 0
        self.confidence = max(0, min(100, int(self.confidence)))
        if self.source and self.source not in self.sources:
            self.sources.insert(0, self.source)

    def key(self) -> str:
        blob = json.dumps([self.category, self.title, self.subject, self.value], sort_keys=True, default=str).lower()
        return hashlib.sha256(blob.encode()).hexdigest()

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        names = cls.__dataclass_fields__
        return cls(**{k: v for k, v in data.items() if k in names})


def merge(findings: list[Finding]) -> list[Finding]:
    """Remove duplicates. Agreeing sources are combined and raise confidence."""
    merged: dict[str, Finding] = {}
    for item in findings:
        key = item.key()
        kept = merged.get(key)
        if kept is None:
            merged[key] = item
            continue
        new_sources = [s for s in item.sources if s not in kept.sources]
        if _RANK[item.status] > _RANK[kept.status]:
            item.sources = item.sources + [s for s in kept.sources if s not in item.sources]
            merged[key] = kept = item
        elif new_sources:
            independent = kept.status == item.status and kept.confidence and item.confidence
            kept.sources.extend(new_sources)
            if independent:
                a, b = kept.confidence / 100, item.confidence / 100
                kept.confidence = min(99, round((1 - (1 - a) * (1 - b)) * 100))
        if item.evidence and kept is not item:
            for name, value in item.evidence.items():
                kept.evidence.setdefault(name, value)
    return list(merged.values())


@dataclass
class ModuleRun:
    module: str
    target: str
    status: str = "ok"  # ok | failed | timeout | skipped
    duration_ms: int = 0
    findings: int = 0
    error: str = ""


@dataclass
class Investigation:
    target: str
    target_type: str
    id: str = ""
    authorized: bool = False
    started_at: str = field(default_factory=now)
    finished_at: str = ""
    version: str = __version__
    findings: list = field(default_factory=list)
    runs: list = field(default_factory=list)

    def __post_init__(self):
        if not self.id:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            self.id = f"XO-{stamp}-{secrets.token_hex(3)}"

    def counts(self) -> dict:
        out = {status: 0 for status in STATUSES}
        for item in self.findings:
            out[item.status] += 1
        return out

    def observations(self) -> list[Finding]:
        order = {"high": 0, "medium": 1, "low": 2}
        found = [f for f in self.findings if f.severity in order and f.status in (CONFIRMED, UNVERIFIED)]
        return sorted(found, key=lambda f: (order[f.severity], f.module, f.title))

    def summary(self) -> dict:
        obs = self.observations()
        by_sev = {s: sum(1 for f in obs if f.severity == s) for s in ("high", "medium", "low")}
        runs = {s: sum(1 for r in self.runs if r.status == s) for s in ("ok", "failed", "timeout", "skipped")}
        counts = self.counts()
        lines = [
            f"Target {self.target} was classified as '{self.target_type}' and analysed by "
            f"{len(self.runs)} module run(s): {runs['ok']} completed, {runs['failed'] + runs['timeout']} failed, "
            f"{runs['skipped']} skipped.",
            f"{counts[CONFIRMED]} finding(s) are confirmed, {counts[UNVERIFIED]} unverified, "
            f"{counts[UNAVAILABLE]} unavailable and {counts[FAILED]} failed.",
        ]
        if obs:
            lines.append(
                f"{len(obs)} security observation(s): {by_sev['high']} high, {by_sev['medium']} medium, {by_sev['low']} low."
            )
        else:
            lines.append("No security observations were raised by the modules that ran.")
        if runs["skipped"]:
            lines.append(f"{runs['skipped']} active module(s) were skipped because authorization for this target was not declared.")
        return {"counts": counts, "observations": by_sev, "runs": runs, "text": lines}

    def to_dict(self) -> dict:
        return {
            "id": self.id, "product": "X OSINT PRO - BEAST EDITION", "created_by": "INFINITY X BEAST",
            "version": self.version, "target": self.target, "target_type": self.target_type,
            "authorized": self.authorized, "started_at": self.started_at, "finished_at": self.finished_at,
            "summary": self.summary(),
            "runs": [asdict(r) for r in self.runs],
            "findings": [f.to_dict() for f in self.findings],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Investigation":
        inv = cls(target=data["target"], target_type=data["target_type"], id=data["id"],
                  authorized=bool(data.get("authorized")), started_at=data.get("started_at", ""),
                  finished_at=data.get("finished_at", ""), version=data.get("version", __version__))
        inv.findings = [Finding.from_dict(f) for f in data.get("findings", [])]
        inv.runs = [ModuleRun(**r) for r in data.get("runs", [])]
        return inv
