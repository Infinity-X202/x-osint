"""Plugin contract and registry. Every module talks to the engine through this."""
from __future__ import annotations

import importlib
import importlib.util
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..models import AUTHORITATIVE, CONFIRMED, FAILED, UNAVAILABLE, Finding, Target

BUILTIN = (
    "email_intel", "username", "phone", "registration", "dns_intel", "ip_intel",
    "web", "tls", "subdomain", "file_intel", "threat",
)


@dataclass
class Context:
    """What the engine hands to a plugin. Plugins never build their own clients."""
    config: Any
    http: Any
    dns: Any
    db: Any
    providers: Any
    log: Any
    authorized: bool = False
    redact: Callable[[Any], str] = str
    progress: Callable[[str, int, int], None] | None = None
    options: dict = field(default_factory=dict)


class Plugin:
    name = ""
    title = ""
    description = ""
    accepts: tuple = ()
    active = False  # True when the module contacts the target itself and needs authorization

    def targets(self, target: Target) -> list[Target]:
        """Which targets this plugin wants to analyse for a given primary target."""
        return [target] if target.type in self.accepts else []

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        raise NotImplementedError

    # Finding helpers keep module/source bookkeeping in one place.
    def found(self, title: str, value: Any = None, **kw) -> Finding:
        kw.setdefault("status", CONFIRMED)
        kw.setdefault("confidence", AUTHORITATIVE)
        return Finding(module=self.name, title=title, value=value, **kw)

    def unavailable(self, title: str, reason: str, **kw) -> Finding:
        return Finding(module=self.name, title=title, value=reason, status=UNAVAILABLE, **kw)

    def failed(self, title: str, error: Any, **kw) -> Finding:
        return Finding(module=self.name, title=title, value=str(error)[:300], status=FAILED, **kw)


REGISTRY: dict[str, Plugin] = {}


def register(cls):
    instance = cls()
    if not instance.name:
        raise ValueError("Plugin needs a name")
    REGISTRY[instance.name] = instance
    return cls


def load_builtin() -> dict[str, Plugin]:
    for module in BUILTIN:
        importlib.import_module(f"{__name__}.{module}")
    return REGISTRY


def load_user(directory: Path) -> list[str]:
    """Load third-party plugins from a directory. Only called when the user enabled it."""
    problems = []
    if not directory.is_dir():
        return problems
    for path in sorted(directory.glob("*.py")):
        try:
            spec = importlib.util.spec_from_file_location(f"xosint_user_{path.stem}", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        except Exception as exc:  # a broken user plugin must not take the product down
            problems.append(f"{path.name}: {type(exc).__name__}: {exc}")
    return problems
