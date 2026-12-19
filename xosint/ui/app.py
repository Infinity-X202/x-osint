"""Interactive console: banner, numbered menus, live progress, searchable results."""
from __future__ import annotations

import json
import platform
import sys
import time

from rich.align import Align
from rich.console import Console, Group
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from .. import AUTHOR, EDITION, PRODUCT, __version__, external, paths, reports
from ..classify import InputError, classify
from ..config import SCHEMA, ConfigError
from ..i18n import LANGUAGES, translator
from ..models import CONFIRMED, FAILED, UNAVAILABLE, UNVERIFIED, Investigation, plain
from ..plugins.username import load_catalog, search_catalog
from ..providers import BY_NAME, CONFIGURED

THEMES = {
    "matrix": {"accent": "bright_green", "second": "cyan", "border": "green", "dim": "grey58"},
    "neon": {"accent": "bright_magenta", "second": "bright_cyan", "border": "magenta", "dim": "grey62"},
    "ice": {"accent": "bright_cyan", "second": "bright_white", "border": "blue", "dim": "grey62"},
}
STATUS_STYLE = {CONFIRMED: "green", UNVERIFIED: "yellow", UNAVAILABLE: "grey58", FAILED: "red"}
SEVERITY_STYLE = {"high": "bold red", "medium": "dark_orange", "low": "yellow", "info": "grey58"}
BANNER = r"""
██╗  ██╗     ██████╗ ███████╗██╗███╗   ██╗████████╗    ██████╗ ██████╗  ██████╗
╚██╗██╔╝    ██╔═══██╗██╔════╝██║████╗  ██║╚══██╔══╝    ██╔══██╗██╔══██╗██╔═══██╗
 ╚███╔╝     ██║   ██║███████╗██║██╔██╗ ██║   ██║       ██████╔╝██████╔╝██║   ██║
 ██╔██╗     ██║   ██║╚════██║██║██║╚██╗██║   ██║       ██╔═══╝ ██╔══██╗██║   ██║
██╔╝ ██╗    ╚██████╔╝███████║██║██║ ╚████║   ██║       ██║     ██║  ██║╚██████╔╝
╚═╝  ╚═╝     ╚═════╝ ╚══════╝╚═╝╚═╝  ╚═══╝   ╚═╝       ╚═╝     ╚═╝  ╚═╝ ╚═════╝
""".strip("\n")

# (number, label key, target hint, modules, prompt key). hint None = classify automatically.
SCANS = [
    ("01", "m_auto", None, None, "p_auto"), ("02", "m_email", "email", ["email", "registration"], "p_email"),
    ("03", "m_username", "username", ["username"], "p_username"), ("04", "m_phone", "phone", ["phone"], "p_phone"),
    ("05", "m_domain", "domain", ["registration", "dns"], "p_domain"), ("06", "m_ip", "ip", ["ip"], "p_ip"),
    ("07", "m_dns", "domain", ["dns"], "p_domain"), ("08", "m_web", "url", ["web"], "p_web"),
    ("09", "m_tls", "domain", ["tls"], "p_domain"), ("10", "m_subdomain", "domain", ["subdomain"], "p_domain"),
    ("11", "m_file", "file", ["file"], "p_file"), ("12", "m_threat", None, ["threat"], "p_threat"),
]
TOOLS = [("13", "m_catalog"), ("14", "m_history"), ("15", "m_export"), ("16", "m_api"), ("17", "m_settings"), ("18", "m_doctor")]
EDITABLE = ("language", "theme", "animations", "http_timeout", "dns_timeout", "module_timeout", "max_parallel",
            "rate_limit_per_host", "cache_ttl", "store_history", "retention_days", "username_max_sites",
            "subdomain_validate_limit", "credential_backend", "yara_rules_dir", "dkim_selectors", "dns_fallback")


def short(value, limit: int = 64) -> str:
    return plain(value, limit)


class ConsoleApp:
    def __init__(self, engine, console: Console | None = None, animate: bool | None = None):
        self.engine = engine
        self.console = console or Console()
        self.animate = engine.config.animations if animate is None else animate
        self.reload()

    def reload(self) -> None:
        self.t = translator(self.engine.config.language)
        self.theme = THEMES.get(self.engine.config.theme, THEMES["matrix"])

    # primitives ----------------------------------------------------------
    def ask(self, label: str, password: bool = False) -> str:
        return Prompt.ask(f"[{self.theme['accent']}]{label}[/]", console=self.console, password=password).strip()

    def pause(self) -> None:
        Prompt.ask(f"[{self.theme['dim']}]{self.t('press_enter')}[/]", console=self.console, default="", show_default=False)

    def error(self, message) -> None:
        self.console.print(Text(f"{self.t('error')}: {message}", style="bold red"))

    def banner(self, animate: bool = False) -> None:
        wide = self.console.width >= 84
        art = BANNER.splitlines() if wide else ["X  O S I N T   P R O"]
        accent, second = self.theme["accent"], self.theme["second"]
        animate = animate and self.console.is_terminal
        for index, line in enumerate(art):
            self.console.print(Align.center(Text(line, style=accent if index % 2 == 0 else second)))
            if animate:
                time.sleep(0.045)
        tag = Text.assemble((f"{EDITION}", f"bold {second}"), ("  ·  ", self.theme["dim"]), (f"v{__version__}", self.theme["dim"]))
        self.console.print(Align.center(tag))
        self.console.print(Align.center(Text(f"CREATED BY {AUTHOR}", style=f"bold {accent}")))
        self.console.print(Align.center(Text(self.t("tagline"), style=self.theme["dim"])))
        self.console.print()

    def menu(self) -> None:
        def column(title, rows):
            table = Table(show_header=False, box=None, padding=(0, 1), title=Text(title, style=f"bold {self.theme['second']}"),
                          title_justify="left")
            table.add_column(style=f"bold {self.theme['accent']}", no_wrap=True)
            table.add_column()
            for number, key in rows:
                table.add_row(f"[{number}]", self.t(key))
            return table

        left = column(self.t("sec_intel"), [(n, k) for n, k, *_ in SCANS])
        right = column(self.t("sec_manage"), TOOLS + [("00", "m_exit")])
        if self.console.width >= 96:
            grid = Table.grid(padding=(0, 6))
            grid.add_row(left, right)
            body = grid
        else:  # narrow terminals: stack the two groups
            body = Group(left, Text(), right)
        self.console.print(Panel(body, border_style=self.theme["border"], padding=(1, 2)))

    # main loop -----------------------------------------------------------
    def run(self) -> int:
        try:
            if self.console.is_terminal:
                self.console.clear()
            self.banner(animate=self.animate)
            for warning in self.engine.config.warnings + self.engine.plugin_problems:
                self.error(warning)
            while True:
                self.menu()
                choice = self.ask(f"{PRODUCT} > {self.t('select')}")
                if choice in ("0", "00", "q", "exit", "quit"):
                    break
                number = choice.zfill(2)
                scan = next((s for s in SCANS if s[0] == number), None)
                try:
                    if scan:
                        self.scan(*scan[2:])
                    elif number == "13":
                        self.catalog()
                    elif number == "14":
                        self.history()
                    elif number == "15":
                        self.export_menu()
                    elif number == "16":
                        self.api()
                    elif number == "17":
                        self.settings()
                    elif number == "18":
                        self.diagnostics()
                    else:
                        self.error(self.t("invalid_choice"))
                        continue
                except (InputError, ConfigError, ValueError, RuntimeError, OSError) as exc:
                    self.error(self.engine.creds.redact(exc))
                    self.pause()
                if self.console.is_terminal:
                    self.console.clear()
                self.banner()
        except (KeyboardInterrupt, EOFError):
            self.console.print()
        self.console.print(Text(self.t("goodbye"), style=self.theme["second"]))
        return 0

    # scanning ------------------------------------------------------------
    def scan(self, hint, modules, prompt_key) -> Investigation | None:
        raw = self.ask(self.t(prompt_key))
        if not raw:
            return None
        if hint == "url" and "://" not in raw:
            raw = "https://" + raw
        target = classify(raw, hint)
        jobs = self.engine.plan(target, modules)
        if not jobs:
            raise InputError(f"No module handles a target of type '{target.type}' here")
        authorized = False
        if any(plugin.active for plugin, _ in jobs):
            authorized = Confirm.ask(f"[yellow]{self.t('authorize')}[/]", console=self.console, default=False)
            if not authorized:
                self.console.print(Text(self.t("not_authorized"), style=self.theme["dim"]))
        inv = self.execute(raw, target.type, modules, authorized)
        self.show(inv)
        self.browse(inv)
        return inv

    def execute(self, raw, hint, modules, authorized, options=None) -> Investigation:
        progress = Progress(
            SpinnerColumn(style=self.theme["accent"]), TextColumn("{task.description}"),
            BarColumn(bar_width=24, complete_style=self.theme["accent"], finished_style=self.theme["accent"]),
            TextColumn("{task.fields[state]}"), TimeElapsedColumn(), console=self.console, transient=False,
        )
        tasks: dict[str, int] = {}
        label = {"ok": self.t("done"), "failed": self.t("failed"), "timeout": self.t("timeout"), "skipped": self.t("skipped")}
        style = {"ok": "green", "failed": "red", "timeout": "red", "skipped": "grey58"}

        def on_event(kind, *args):
            if kind == "plan":
                for name, title, _ in args[0]:
                    tasks[name] = progress.add_task(title, total=None, start=False, state=f"[grey58]{self.t('queued')}[/]")
            elif kind == "start" and args[0] in tasks:
                progress.start_task(tasks[args[0]])
                progress.update(tasks[args[0]], state=f"[{self.theme['second']}]{self.t('running')}[/]")
            elif kind == "progress" and args[0] in tasks:
                progress.update(tasks[args[0]], completed=args[1], total=args[2], state=f"[{self.theme['second']}]{args[1]}/{args[2]}[/]")
            elif kind == "done" and args[0] in tasks:
                task = tasks[args[0]]
                progress.start_task(task)
                progress.update(task, total=1, completed=1,
                                state=f"[{style[args[1]]}]{label[args[1]]}[/] · {args[2]} {self.t('findings')}")
                progress.stop_task(task)

        self.console.print(Text(f"{self.t('analysing')} {short(raw, 70)}", style=f"bold {self.theme['second']}"))
        with progress:
            return self.engine.run(raw, hint=hint, modules=modules, authorized=authorized, on_event=on_event, options=options)

    # results -------------------------------------------------------------
    def show(self, inv: Investigation) -> None:
        summary = inv.summary()
        counts = summary["counts"]
        head = Text.assemble((inv.id, f"bold {self.theme['accent']}"), ("  ", ""), (inv.target, "bold"), (f"  ({inv.target_type})", self.theme["dim"]))
        chips = Text("   ").join(Text(f"{counts[s]} {s}", style=STATUS_STYLE[s]) for s in counts)
        body = Group(head, Text(), *[Text(line) for line in summary["text"]], Text(), chips)
        self.console.print(Panel(body, title=self.t("summary"), border_style=self.theme["border"], padding=(1, 2)))
        obs = inv.observations()
        if obs:
            table = Table(title=self.t("observations"), title_justify="left", border_style=self.theme["border"], expand=True)
            table.add_column(self.t("col_sev"), no_wrap=True)
            table.add_column(self.t("col_finding"), ratio=2)
            table.add_column(self.t("col_fix"), ratio=2)
            for f in obs[:40]:
                table.add_row(Text(f.severity, style=SEVERITY_STYLE[f.severity]), Text(f"{f.title}: {short(f.value, 120)}"),
                              Text(f.remediation or "-"))
            self.console.print(table)
        else:
            self.console.print(Text(self.t("no_observations"), style=self.theme["dim"]))
        if not self.engine.config.store_history:
            self.console.print(Text(self.t("history_off"), style=self.theme["dim"]))

    def findings_table(self, inv: Investigation, text: str = "", status: str = "", show_all: bool = False) -> list:
        text = text.lower()
        rows = []
        for f in inv.findings:
            if status and f.status != status:
                continue
            if not status and not show_all and not text and f.status in (UNAVAILABLE, FAILED) and len(inv.findings) > 60:
                continue
            blob = " ".join([f.module, f.category, f.title, f.subject, short(f.value, 4000), " ".join(f.sources), f.status, f.severity]).lower()
            if text and text not in blob:
                continue
            rows.append(f)
        if not rows:
            self.console.print(Text(self.t("no_match"), style=self.theme["dim"]))
            return rows
        table = Table(border_style=self.theme["border"], expand=True, show_lines=False)
        table.add_column("#", justify="right", style=self.theme["dim"], no_wrap=True)
        table.add_column(self.t("col_module"), no_wrap=True, style=self.theme["second"])
        table.add_column(self.t("col_finding"), ratio=2)
        table.add_column(self.t("col_value"), ratio=3)
        table.add_column(self.t("col_status"), no_wrap=True)
        table.add_column(self.t("col_conf"), justify="right", no_wrap=True)
        if self.console.width >= 110:
            table.add_column(self.t("col_source"), ratio=1)
        for index, f in enumerate(rows, 1):
            cells = [str(index), Text(f.module), Text(f.title, style=SEVERITY_STYLE[f.severity] if f.severity != "info" else ""),
                     Text(short(f.value, 110)), Text(f.status, style=STATUS_STYLE[f.status]), str(f.confidence or "-")]
            if self.console.width >= 110:
                cells.append(Text(short("; ".join(f.sources) or "-", 40), style=self.theme["dim"]))
            table.add_row(*cells)
        self.console.print(table)
        hidden = len(inv.findings) - len(rows)
        if hidden and not text and not status and not show_all:
            self.console.print(Text(self.t("hidden", n=hidden), style=self.theme["dim"]))
        return rows

    def browse(self, inv: Investigation) -> None:
        rows = self.findings_table(inv)
        while True:
            self.console.print(Text(self.t("browse_help"), style=self.theme["dim"]))
            command = self.ask(">")
            if not command:
                return
            if command.startswith("/"):
                rows = self.findings_table(inv, text=command[1:].strip())
            elif command == "a":
                rows = self.findings_table(inv, show_all=True)
            elif command == "s":
                wanted = self.ask(self.t("filter_status")).lower()
                rows = self.findings_table(inv, status=wanted if wanted in STATUS_STYLE else "", show_all=True)
            elif command.startswith("d") and command[1:].strip().isdigit() and 0 < int(command[1:]) <= len(rows):
                self.detail(rows[int(command[1:]) - 1])
            elif command == "e":
                self.export(inv)
            elif command == "v":
                self.viewer(inv)
            else:
                self.error(self.t("invalid_choice"))

    def detail(self, f) -> None:
        data = {"module": f.module, "category": f.category, "subject": f.subject, "status": f.status, "confidence": f.confidence,
                "severity": f.severity, "value": f.value, "evidence": f.evidence, "sources": f.sources,
                "source_url": f.source_url, "remediation": f.remediation, "observed_at": f.observed_at}
        self.console.print(Panel(Text(json.dumps(data, indent=2, ensure_ascii=False, default=str)), title=Text(f.title),
                                 border_style=self.theme["border"]))

    def viewer(self, inv: Investigation) -> None:
        try:
            from .viewer import ResultsViewer
        except ImportError:
            self.error(self.t("viewer_missing"))
            return
        ResultsViewer(inv).run()

    def export(self, inv: Investigation) -> None:
        chosen = self.ask(self.t("export_formats")) or "html,json"
        formats = [f.strip().lower() for f in chosen.split(",") if f.strip()]
        for fmt, path in reports.export(inv, formats).items():
            self.console.print(Text(f"{self.t('exported')}: {path}", style="green"))

    # workspace -----------------------------------------------------------
    def _history_table(self, search: str = "") -> list[dict]:
        rows = self.engine.db.list_investigations(50, search)
        if not rows:
            self.console.print(Text(self.t("history_empty"), style=self.theme["dim"]))
            return rows
        table = Table(title=self.t("m_history"), title_justify="left", border_style=self.theme["border"], expand=True)
        for name in ("#", "ID", "Target", "Type", "Started (UTC)"):
            table.add_column(name, no_wrap=name != "Target")
        for index, row in enumerate(rows, 1):
            table.add_row(str(index), row["id"], Text(short(row["target"], 60)), row["target_type"], row["started_at"])
        self.console.print(table)
        return rows

    def history(self) -> None:
        rows = self._history_table()
        while True:
            command = self.ask(self.t("history_pick"))
            if not command:
                return
            if command.startswith("/"):
                rows = self._history_table(command[1:].strip())
            elif command.isdigit() and 0 < int(command) <= len(rows):
                inv = self.engine.db.load_investigation(rows[int(command) - 1]["id"])
                self.show(inv)
                self.browse(inv)
                rows = self._history_table()
            else:
                self.error(self.t("invalid_choice"))

    def export_menu(self) -> None:
        rows = self._history_table()
        if not rows:
            self.pause()
            return
        command = self.ask(self.t("which_report"))
        if command.isdigit() and 0 < int(command) <= len(rows):
            self.export(self.engine.db.load_investigation(rows[int(command) - 1]["id"]))
            self.pause()

    def api(self) -> None:
        colors = {"available": "green", "configured": "cyan", "not configured": "grey58", "unavailable": "red", "rate-limited": "yellow"}
        while True:
            status = self.engine.providers.status()
            table = Table(title=self.t("m_api"), title_justify="left", border_style=self.theme["border"], expand=True)
            for name in ("#", "Provider", "State", "Key from", "Used for", "Detail"):
                table.add_column(name)
            for index, row in enumerate(status, 1):
                table.add_row(str(index), row["title"], Text(row["state"], style=colors[row["state"]]),
                              row["key_source"], ", ".join(row["capabilities"]), Text(short(row["detail"], 50)))
            self.console.print(table)
            self.console.print(Text("Keys are optional. They are never written to logs or reports. "
                                    "Environment variables XOSINT_KEY_<PROVIDER> override stored keys.", style=self.theme["dim"]))
            command = self.ask(self.t("api_help")).lower()
            if not command:
                return
            action, _, number = command.rpartition(" ") if " " in command else ("", "", command)
            if not number.isdigit() or not 0 < int(number) <= len(status):
                self.error(self.t("invalid_choice"))
                continue
            row = status[int(number) - 1]
            if action == "t":
                self.console.print(Text(self.t("api_testing", name=row["title"]), style=self.theme["dim"]))
                ok, detail = self.engine.providers.test(row["name"])
                self.console.print(Text(detail, style="green" if ok else "red"))
            elif action == "r":
                self.engine.creds.delete(row["name"])
                self.console.print(Text(self.t("api_removed"), style="green"))
            elif action == "":
                self.console.print(Text(f"Get a key: {BY_NAME[row['name']].signup}", style=self.theme["dim"]))
                key = self.ask(self.t("api_key_prompt", name=row["title"]), password=True)
                if key:
                    where = self.engine.creds.set(row["name"], key)
                    self.engine.db.set_provider_state(row["name"], CONFIGURED)
                    self.console.print(Text(self.t("api_saved", where=where), style="green"))
            else:
                self.error(self.t("invalid_choice"))

    def settings(self) -> None:
        config = self.engine.config
        while True:
            table = Table(title=self.t("m_settings"), title_justify="left", border_style=self.theme["border"])
            for name in ("#", "Setting", "Value", "Allowed"):
                table.add_column(name)
            for index, key in enumerate(EDITABLE, 1):
                spec = SCHEMA[key]
                allowed = ", ".join(spec[1]) if len(spec) == 2 and isinstance(spec[1], tuple) else \
                    f"{spec[1]} - {spec[2]}" if len(spec) == 3 else "true / false" if isinstance(spec[0], bool) else \
                    "comma separated" if isinstance(spec[0], list) else "text"
                value = config.values[key]
                table.add_row(str(index), key, Text(", ".join(value) if isinstance(value, list) else str(value)), allowed)
            self.console.print(table)
            self.console.print(Text(f"Languages: {', '.join(f'{k}={v}' for k, v in LANGUAGES.items())}", style=self.theme["dim"]))
            command = self.ask(self.t("settings_help")).lower()
            if not command:
                return
            if command == "p":
                if Confirm.ask(f"[yellow]{self.t('confirm_purge')}[/]", console=self.console, default=False):
                    self.console.print(Text(self.t("purged", n=self.engine.db.purge()), style="green"))
            elif command == "c":
                self.console.print(Text(self.t("cache_cleared", n=self.engine.db.cache_clear()), style="green"))
            elif command.isdigit() and 0 < int(command) <= len(EDITABLE):
                key = EDITABLE[int(command) - 1]
                try:
                    config.set(key, self.ask(self.t("new_value", name=key)))
                    config.save()
                    self.reload()
                    self.console.print(Text(self.t("saved"), style="green"))
                except ConfigError as exc:
                    self.error(exc)
            else:
                self.error(self.t("invalid_choice"))

    def catalog(self) -> None:
        catalog = load_catalog()
        categories: dict[str, int] = {}
        for site in catalog["platforms"]:
            categories[site["category"]] = categories.get(site["category"], 0) + 1
        table = Table(title=self.t("m_catalog"), title_justify="left", border_style=self.theme["border"])
        table.add_column("Category")
        table.add_column("Platforms", justify="right")
        for name, count in sorted(categories.items(), key=lambda kv: -kv[1]):
            table.add_row(name, str(count))
        self.console.print(table)
        self.console.print(Text(self.t("catalog_count", n=len(catalog["platforms"]), c=len(categories)), style=f"bold {self.theme['accent']}"))
        self.console.print(Text("Sources: " + "; ".join(f"{s['name']} ({s['license']})" for s in catalog["meta"]["sources"]) +
                                ". " + catalog["meta"]["note"], style=self.theme["dim"]))
        while True:
            query = self.ask(self.t("catalog_help"))
            if not query:
                return
            hits = search_catalog(query)
            result = Table(border_style=self.theme["border"], expand=True)
            for name in ("Platform", "Category", "Profile URL", "Verification", "Limitations"):
                result.add_column(name, ratio=2 if name in ("Profile URL", "Limitations") else 1)
            for site in hits[:40]:
                result.add_row(Text(site["name"]), site["category"], Text(site["url"]), site["method"], Text(site["limitations"]))
            self.console.print(result if hits else Text(self.t("no_match"), style=self.theme["dim"]))
            if len(hits) > 40:
                self.console.print(Text(f"+{len(hits) - 40}", style=self.theme["dim"]))

    def diagnostics(self) -> None:
        self.console.print(diagnostics_table(self.engine, self.theme["border"]))
        self.pause()


def diagnostics(engine) -> dict:
    def has(module):
        try:
            __import__(module)
            return True
        except Exception:
            return False

    yara = "yara-x" if has("yara_x") else "yara-python" if has("yara") else None
    return {
        "product": f"{PRODUCT} {EDITION} {__version__}", "python": sys.version.split()[0],
        "platform": f"{platform.system()} {platform.release()}",
        "config_dir": str(paths.config_dir()), "data_dir": str(paths.data_dir()),
        "database_schema": engine.db.schema_version(), "language": engine.config.language,
        "modules": sorted(engine.plugins()), "platform_catalog": load_catalog()["meta"]["count"],
        "libraries": {"phonenumbers": has("phonenumbers"), "cryptography": has("cryptography"), "reportlab (PDF)": has("reportlab"),
                      "textual (viewer)": has("textual"), "Pillow (image metadata)": has("PIL"), "yara engine": yara or False,
                      "keyring": has("keyring")},
        "external_tools": {name: info["installed"] for name, info in external.inventory().items()},
        "providers": {row["title"]: row["state"] for row in engine.providers.status()},
        "history_enabled": engine.config.store_history, "credential_backend": engine.config.credential_backend,
    }


def diagnostics_table(engine, border: str = "green") -> Table:
    table = Table(title="System Diagnostics", title_justify="left", border_style=border)
    table.add_column("Item", no_wrap=True)
    table.add_column("Value")
    for key, value in diagnostics(engine).items():
        if isinstance(value, dict):
            for name, state in value.items():
                shown = "yes" if state is True else "no" if state is False else str(state)
                style = "green" if state not in (False, "not configured", "unavailable") else "grey58"
                table.add_row(f"{key}: {name}", Text(shown, style=style))
        else:
            table.add_row(key, Text(", ".join(value) if isinstance(value, list) else str(value)))
    return table
