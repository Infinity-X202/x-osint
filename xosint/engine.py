"""Central intelligence engine: classify, plan, run in parallel, normalize, correlate, store."""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Callable

from . import paths
from .classify import classify
from .config import Config, CredentialStore
from .db import Database
from .log import event, get_logger
from .models import (CONFIRMED, FAILED, HEURISTIC, UNVERIFIED, Finding, Investigation, ModuleRun, Target,
                     merge, now)
from .net import Dns, HttpClient
from .plugins import REGISTRY, Context, Plugin, load_builtin, load_user
from .providers import ProviderManager


class Engine:
    def __init__(self, config: Config | None = None, db: Database | None = None,
                 creds: CredentialStore | None = None, http=None, dns=None, logger=None):
        self.config = config or Config()
        self.creds = creds or CredentialStore(backend=self.config.credential_backend)
        self.db = db or Database(paths.data_dir() / "x-osint.db")
        self.log = logger or get_logger(paths.data_dir(), self.creds.redact)
        self.http = http or HttpClient(self.config, cache=self.db, redact=self.creds.redact)
        self.dns = dns or Dns(self.config.dns_timeout, fallback=list(self.config.dns_fallback))
        self.providers = ProviderManager(self.http, self.creds, self.db, self.config)
        load_builtin()
        self.plugin_problems: list[str] = []
        if self.config.allow_user_plugins:
            self.plugin_problems = load_user(paths.config_dir() / "plugins")
        if self.config.retention_days:
            self.db.purge(self.config.retention_days)

    # planning ------------------------------------------------------------
    def plugins(self) -> dict[str, Plugin]:
        disabled = set(self.config.disabled_plugins)
        return {name: plugin for name, plugin in REGISTRY.items() if name not in disabled}

    def plan(self, target: Target, modules: list[str] | None = None) -> list[tuple[Plugin, Target]]:
        available = self.plugins()
        if modules:
            unknown = [m for m in modules if m not in REGISTRY]
            if unknown:
                raise ValueError(f"Unknown module(s): {', '.join(unknown)}")
        jobs, seen = [], set()
        for name, plugin in available.items():
            if modules and name not in modules:
                continue
            for sub in plugin.targets(target):
                if (name, sub.type, sub.value) not in seen:
                    seen.add((name, sub.type, sub.value))
                    jobs.append((plugin, sub))
        return jobs

    # execution -----------------------------------------------------------
    def run(self, raw: str, hint: str | None = None, modules: list[str] | None = None,
            authorized: bool = False, on_event: Callable | None = None, options: dict | None = None) -> Investigation:
        return asyncio.run(self.run_async(raw, hint, modules, authorized, on_event, options))

    async def run_async(self, raw, hint=None, modules=None, authorized=False, on_event=None, options=None) -> Investigation:
        target = classify(raw, hint)
        inv = Investigation(target=target.value, target_type=target.type, authorized=authorized)
        jobs = self.plan(target, modules)
        emit = on_event or (lambda *a: None)
        options = {**(options or {}), "planned": {plugin.name for plugin, _ in jobs}}
        ctx = Context(config=self.config, http=self.http, dns=self.dns, db=self.db, providers=self.providers,
                      log=self.log, authorized=authorized, redact=self.creds.redact, options=options,
                      progress=lambda module, done, total: emit("progress", module, done, total))
        event(self.log, "investigation.start", id=inv.id, target_type=target.type, modules=[p.name for p, _ in jobs])
        emit("plan", [(p.name, p.title, t.value) for p, t in jobs])
        limit = asyncio.Semaphore(self.config.max_parallel)
        collected: list[Finding] = []

        async def execute(plugin: Plugin, sub: Target) -> None:
            run = ModuleRun(module=plugin.name, target=sub.value)
            inv.runs.append(run)
            if plugin.active and not authorized:
                run.status = "skipped"
                run.error = "authorization not declared"
                collected.append(plugin.unavailable(
                    f"{plugin.title} skipped", "This module contacts the target directly and only runs on targets "
                    "you own or are explicitly authorized to assess.", subject=sub.value, category="authorization"))
                emit("done", plugin.name, run.status, 0)
                return
            async with limit:
                emit("start", plugin.name, sub.value)
                started = time.monotonic()
                try:
                    results = await asyncio.wait_for(asyncio.to_thread(plugin.run, ctx, sub), self.config.module_timeout)
                    for item in results:
                        item.subject = item.subject or sub.value
                    collected.extend(results)
                    run.findings = len(results)
                except asyncio.TimeoutError:
                    run.status, run.error = "timeout", f"exceeded {self.config.module_timeout:.0f}s"
                    collected.append(plugin.failed(f"{plugin.title} timed out", run.error, subject=sub.value))
                except Exception as exc:  # one broken module never aborts the investigation
                    run.status, run.error = "failed", self.creds.redact(f"{type(exc).__name__}: {exc}")[:300]
                    collected.append(plugin.failed(f"{plugin.title} failed", run.error, subject=sub.value))
                    event(self.log, "module.error", logging.ERROR, module=plugin.name, error=run.error)
                run.duration_ms = int((time.monotonic() - started) * 1000)
                emit("done", plugin.name, run.status, run.findings)

        await asyncio.gather(*(execute(plugin, sub) for plugin, sub in jobs))
        inv.findings = merge(collected)
        inv.findings.extend(correlate(inv.findings))
        inv.findings.sort(key=lambda f: (f.module, f.category, f.title))
        inv.runs.sort(key=lambda r: (r.module, r.target))
        inv.finished_at = now()
        if self.config.store_history:
            self.db.save_investigation(inv)
        event(self.log, "investigation.done", id=inv.id, findings=len(inv.findings), counts=inv.counts())
        emit("finished", inv.id)
        return inv


def correlate(findings: list[Finding]) -> list[Finding]:
    """Cross-module conclusions derived only from findings that already exist."""
    out: list[Finding] = []
    verdicts = [f for f in findings if f.category == "reputation" and f.status == CONFIRMED and "verdict" in f.evidence]
    if verdicts:
        flagged = sorted({f.source for f in verdicts if f.evidence["verdict"] == "malicious"})
        clean = sorted({f.source for f in verdicts if f.evidence["verdict"] == "clean"})
        if len(flagged) >= 2:
            out.append(Finding("correlation", "Reputation consensus", f"Flagged as malicious by {len(flagged)} independent sources",
                               status=CONFIRMED, confidence=90, category="correlation", source="X OSINT PRO correlation",
                               severity="high", evidence={"flagged_by": flagged, "clean_by": clean},
                               remediation="Treat the indicator as hostile: block it and review any systems that contacted it."))
        elif len(flagged) == 1:
            out.append(Finding("correlation", "Reputation consensus", f"Flagged by a single source ({flagged[0]}); not corroborated",
                               status=UNVERIFIED, confidence=HEURISTIC, category="correlation", source="X OSINT PRO correlation",
                               severity="medium", evidence={"flagged_by": flagged, "clean_by": clean},
                               remediation="Corroborate with another source before acting on a single detection."))
        else:
            out.append(Finding("correlation", "Reputation consensus", f"No source flagged the indicator ({len(clean)} reported it clean)",
                               status=CONFIRMED, confidence=70, category="correlation", source="X OSINT PRO correlation",
                               evidence={"clean_by": clean}))
    hosting: dict[str, set] = {}
    for f in findings:
        if f.category == "infrastructure" and f.status == CONFIRMED and isinstance(f.value, dict) and f.value.get("asn"):
            hosting.setdefault(f"{f.value['asn']} {f.value.get('name', '')}".strip(), set()).add(f.value.get("ip", ""))
    if len(hosting) > 1:
        out.append(Finding("correlation", "Hosting footprint", {k: sorted(v) for k, v in hosting.items()},
                           status=CONFIRMED, confidence=85, category="correlation", source="X OSINT PRO correlation"))
    failed = [f for f in findings if f.status == FAILED]
    if failed and len(failed) == len(findings):
        out.append(Finding("correlation", "All queries failed", "No module returned data; check network connectivity",
                           status=FAILED, category="correlation", source="X OSINT PRO correlation"))
    return out
