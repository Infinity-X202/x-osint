"""Command line entry point. With no command it opens the interactive console."""
from __future__ import annotations

import argparse
import getpass
import json
import sys

from . import EDITION, PRODUCT, __version__, reports
from .classify import TYPES, InputError
from .config import PROVIDER_KEYS, SCHEMA, ConfigError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="x-osint", description=f"{PRODUCT} - {EDITION}. Authorized security research only.")
    parser.add_argument("--version", action="version", version=f"{PRODUCT} {__version__}")
    parser.add_argument("--lang", choices=("en", "it", "ur"), help="interface language for this run")
    parser.add_argument("--no-anim", action="store_true", help="skip the startup animation")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="analyse one target and print or export the result")
    scan.add_argument("target")
    scan.add_argument("--type", choices=TYPES, help="force the target type instead of detecting it")
    scan.add_argument("--modules", help="comma separated module names (default: all that apply)")
    scan.add_argument("--authorized", action="store_true",
                      help="declare that you own the target or have explicit permission; enables active checks")
    scan.add_argument("--format", default="", help="report formats to write: html,json,csv,pdf,stix")
    scan.add_argument("--out", help="directory for reports")
    scan.add_argument("--json", action="store_true", help="print the full result as JSON to stdout")
    scan.add_argument("--max-sites", type=int, help="username module: how many platforms to check")

    history = sub.add_parser("history", help="list saved investigations")
    history.add_argument("--search", default="")
    history.add_argument("--limit", type=int, default=30)

    report = sub.add_parser("report", help="export a saved investigation")
    report.add_argument("id")
    report.add_argument("--format", default="html,json")
    report.add_argument("--out")

    providers = sub.add_parser("providers", help="show API provider status")
    providers.add_argument("--test", metavar="NAME", choices=PROVIDER_KEYS)

    set_key = sub.add_parser("set-key", help="store an API key (prompted, never echoed)")
    set_key.add_argument("name")
    remove_key = sub.add_parser("remove-key", help="delete a stored API key")
    remove_key.add_argument("name")

    config = sub.add_parser("config", help="show settings, or change one: config KEY VALUE")
    config.add_argument("key", nargs="?")
    config.add_argument("value", nargs="?")

    catalog = sub.add_parser("catalog", help="search the username platform catalog")
    catalog.add_argument("--search", default="")
    catalog.add_argument("--category", default="")

    purge = sub.add_parser("purge", help="delete saved investigations and/or the cache")
    purge.add_argument("--older-than", type=int, metavar="DAYS")
    purge.add_argument("--cache", action="store_true", help="clear cached responses only")
    purge.add_argument("--yes", action="store_true", help="do not ask for confirmation")

    sub.add_parser("modules", help="list intelligence modules")
    sub.add_parser("doctor", help="show system diagnostics")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):  # Windows consoles default to a legacy code page
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text

    from .engine import Engine

    console = Console()
    errors = Console(stderr=True)
    try:
        engine = Engine()
    except Exception as exc:
        errors.print(Text(f"Startup failed: {type(exc).__name__}: {exc}", style="bold red"))
        return 1
    if args.lang:
        engine.config.set("language", args.lang)

    try:
        if args.command is None:
            from .ui.app import ConsoleApp
            return ConsoleApp(engine, console, animate=False if args.no_anim else None).run()

        if args.command == "scan":
            modules = [m.strip() for m in args.modules.split(",") if m.strip()] if args.modules else None
            formats = [f.strip().lower() for f in args.format.split(",") if f.strip()]
            unknown = [f for f in formats if f not in reports.FORMATS]
            if unknown:
                raise InputError(f"Unknown report format(s): {', '.join(unknown)}")
            options = {"username_max_sites": args.max_sites} if args.max_sites else None
            if args.json:
                inv = engine.run(args.target, hint=args.type, modules=modules, authorized=args.authorized, options=options)
                sys.stdout.write(reports.to_json(inv) + "\n")
            else:
                from .ui.app import ConsoleApp
                app = ConsoleApp(engine, console, animate=False)
                inv = app.execute(args.target, args.type, modules, args.authorized, options)
                app.show(inv)
                app.findings_table(inv)
            for fmt, path in reports.export(inv, formats, args.out).items():
                errors.print(Text(f"{fmt} report: {path}", style="green"))
            return 0

        if args.command == "history":
            table = Table("ID", "Target", "Type", "Started (UTC)")
            for row in engine.db.list_investigations(args.limit, args.search):
                table.add_row(row["id"], Text(row["target"]), row["target_type"], row["started_at"])
            console.print(table)
            return 0

        if args.command == "report":
            inv = engine.db.load_investigation(args.id)
            if inv is None:
                raise InputError(f"No saved investigation with id {args.id}")
            for fmt, path in reports.export(inv, [f.strip().lower() for f in args.format.split(",") if f.strip()], args.out).items():
                console.print(Text(f"{fmt} report: {path}", style="green"))
            return 0

        if args.command == "providers":
            if args.test:
                ok, detail = engine.providers.test(args.test)
                console.print(Text(f"{args.test}: {detail}", style="green" if ok else "red"))
                return 0 if ok else 1
            table = Table("Provider", "Name", "State", "Key from", "Used for", "Detail")
            for row in engine.providers.status():
                table.add_row(row["title"], row["name"], row["state"], row["key_source"], ", ".join(row["capabilities"]), Text(row["detail"]))
            console.print(table)
            return 0

        if args.command in ("set-key", "remove-key"):
            if args.name not in PROVIDER_KEYS and not args.name.startswith("taxii:"):
                raise InputError(f"Unknown provider. Choose one of: {', '.join(PROVIDER_KEYS)} (or taxii:<server name>)")
            if args.command == "remove-key":
                engine.creds.delete(args.name)
                console.print("Key removed.")
                return 0
            key = getpass.getpass(f"API key for {args.name} (input hidden): ") if sys.stdin.isatty() else sys.stdin.readline()
            where = engine.creds.set(args.name, key)
            console.print(f"Key stored in: {where}")
            return 0

        if args.command == "config":
            if args.key is None:
                table = Table("Setting", "Value")
                for key in SCHEMA:
                    table.add_row(key, Text(json.dumps(engine.config.values[key])))
                console.print(table)
                console.print(Text(f"File: {engine.config.path}", style="grey58"))
                return 0
            if args.value is None:
                if args.key not in SCHEMA:
                    raise ConfigError(f"Unknown setting: {args.key}")
                console.print(Text(json.dumps(engine.config.values[args.key])))
                return 0
            value = json.loads(args.value) if args.key == "taxii_servers" else args.value
            engine.config.set(args.key, value)
            engine.config.save()
            console.print("Saved.")
            return 0

        if args.command == "catalog":
            from .plugins.username import load_catalog, search_catalog
            hits = search_catalog(args.search, args.category)
            table = Table("Platform", "Category", "Profile URL", "Verification")
            for site in hits[:100]:
                table.add_row(Text(site["name"]), site["category"], Text(site["url"]), site["method"])
            console.print(table)
            console.print(Text(f"{len(hits)} of {load_catalog()['meta']['count']} platforms match", style="grey58"))
            return 0

        if args.command == "purge":
            if args.cache:
                console.print(f"{engine.db.cache_clear()} cached response(s) deleted.")
                return 0
            scope = f"investigations older than {args.older_than} days" if args.older_than is not None else "ALL saved investigations"
            if not args.yes:
                if not sys.stdin.isatty():
                    raise InputError("Refusing to purge without --yes in a non-interactive session")
                if input(f"Delete {scope}? [y/N] ").strip().lower() not in ("y", "yes"):
                    console.print("Nothing deleted.")
                    return 0
            console.print(f"{engine.db.purge(args.older_than)} investigation(s) deleted.")
            return 0

        if args.command == "modules":
            table = Table("Module", "Title", "Inputs", "Needs authorization", "What it does")
            for name, plugin in sorted(engine.plugins().items()):
                table.add_row(name, plugin.title, ", ".join(plugin.accepts), "yes" if plugin.active else "no", plugin.description)
            console.print(table)
            return 0

        if args.command == "doctor":
            from .ui.app import diagnostics_table
            console.print(diagnostics_table(engine))
            return 0
    except (InputError, ConfigError, ValueError) as exc:
        errors.print(Text(f"Error: {engine.creds.redact(exc)}", style="bold red"))
        return 2
    except KeyboardInterrupt:
        errors.print("Interrupted.")
        return 130
    except Exception as exc:
        errors.print(Text(f"Error: {engine.creds.redact(f'{type(exc).__name__}: {exc}')}", style="bold red"))
        return 1
    return 0
