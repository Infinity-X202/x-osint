"""Interface tests: the console app driven by scripted keystrokes, the Textual viewer and the CLI."""
import asyncio
import contextlib
import io
import json
import os
import string
import unittest
from unittest import mock

from rich.console import Console

from tests.helpers import EngineCase
from tests.test_reports import HOSTILE, sample
from xosint import cli, i18n
from xosint.models import Finding
from xosint.ui.app import EDITABLE, SCANS, THEMES, TOOLS, ConsoleApp

try:
    import phonenumbers
    EXAMPLE_PHONE = phonenumbers.format_number(phonenumbers.example_number("GB"), phonenumbers.PhoneNumberFormat.E164)
except ImportError:
    EXAMPLE_PHONE = None


class ConsoleCase(EngineCase):
    def app(self, keys=(), width=120, **settings):
        """Build the app with a recording console; `keys` are the lines the operator types."""
        engine = self.engine(**settings)
        self.out = io.StringIO()
        console = Console(file=self.out, width=width, force_terminal=False, color_system=None)
        feed = iter(keys)

        def typed(*args, **kwargs):
            try:
                return next(feed)
            except StopIteration:
                raise EOFError from None  # what a closed terminal delivers

        for name in ("builtins.input", "getpass.getpass"):
            patcher = mock.patch(name, typed)
            patcher.start()
            self.addCleanup(patcher.stop)
        return ConsoleApp(engine, console, animate=False)

    @property
    def screen(self):
        return self.out.getvalue()


class MenuTests(ConsoleCase):
    def test_banner_and_menu_show_every_numbered_option(self):
        app = self.app(["0"])
        self.assertEqual(app.run(), 0)
        self.assertIn("BEAST EDITION", self.screen)
        self.assertIn("CREATED BY INFINITY X BEAST", self.screen)
        self.assertIn("██╗", self.screen)
        for number in [s[0] for s in SCANS] + [t[0] for t in TOOLS] + ["00"]:
            self.assertIn(f"[{number}]", self.screen)
        self.assertEqual(len(SCANS) + len(TOOLS), 18)
        self.assertIn("X OSINT PRO closed.", self.screen)

    def test_narrow_terminal_keeps_every_option_readable(self):
        for width in (40, 60, 80):
            app = self.app(["0"], width=width)
            app.run()
            self.assertNotIn("██╗", self.screen)  # the wide art is replaced, not wrapped into noise
            self.assertIn("X  O S I N T   P R O", self.screen)
            for label in ("Automatic Deep Intelligence", "Threat Indicator Analysis", "System Diagnostics", "Exit"):
                flat = " ".join(self.screen.replace("│", " ").split())  # labels may wrap inside the panel
                self.assertIn(label, flat, f"width {width}")
            self.assertLessEqual(max(len(line) for line in self.screen.splitlines() if " > " not in line), width)

    def test_invalid_choice_is_explained_and_loop_continues(self):
        app = self.app(["99", "banana", "", "q"])
        self.assertEqual(app.run(), 0)
        self.assertEqual(self.screen.count("That is not a menu number"), 3)

    def test_closed_input_exits_cleanly(self):
        self.assertEqual(self.app([]).run(), 0)
        self.assertIn("closed", self.screen)

    def test_languages_are_complete_and_consistent(self):
        keys = set(i18n.EN)
        for code, table in i18n.STRINGS.items():
            self.assertEqual(set(table), keys, f"{code} is missing or has extra strings")
            for key, text in table.items():
                fields = {f for _, f, _, _ in string.Formatter().parse(text) if f}
                expected = {f for _, f, _, _ in string.Formatter().parse(i18n.EN[key]) if f}
                self.assertEqual(fields, expected, f"{code}:{key}")
        self.assertEqual(set(i18n.LANGUAGES), set(i18n.STRINGS))
        self.assertTrue(all(ord(c) < 128 for text in i18n.UR.values() for c in text), "Roman Urdu must be Latin script")
        for code, word in (("it", "Esci"), ("ur", "Bahar Niklein"), ("en", "Exit")):
            app = self.app(["0"], language=code)
            app.run()
            self.assertIn(word, self.screen)
        self.assertEqual(i18n.translator("xx")("m_exit"), "Exit")

    def test_every_theme_renders(self):
        for theme in THEMES:
            app = self.app(["0"], theme=theme)
            app.run()
            self.assertIn("[01]", self.screen)


class ScanFlowTests(ConsoleCase):
    @unittest.skipUnless(EXAMPLE_PHONE, "phonenumbers not installed")
    def test_phone_scan_from_menu_search_detail_and_export(self):
        # 04 = phone; then: search, details of row 1, unknown command, export json, back, exit
        app = self.app(["4", EXAMPLE_PHONE, "/country", "d1", "zz", "e", "json,csv", "", "0"])
        with mock.patch("xosint.paths.reports_dir", return_value=self.tmp / "reports"):
            app.run()
        self.assertIn("Global Phone Intelligence", self.screen)
        self.assertIn("Summary", self.screen)
        self.assertIn("confirmed", self.screen)
        self.assertIn('"observed_at"', self.screen)  # detail panel
        self.assertIn("That is not a menu number", self.screen)
        written = sorted(p.suffix for p in (self.tmp / "reports").iterdir())
        self.assertEqual(written, [".csv", ".json"])
        saved = app.engine.db.list_investigations(10)
        self.assertEqual(len(saved), 1)
        self.assertNotIn("Do you own it", self.screen)  # a passive module must not ask for authorization

    def test_invalid_input_shows_an_error_not_a_traceback(self):
        app = self.app(["2", "not-an-email", "", "6", "999.1.1.1", "", "0"])
        app.run()
        self.assertEqual(self.screen.count("Error:"), 2)
        self.assertNotIn("Traceback", self.screen)

    def test_active_module_asks_and_is_skipped_when_declined(self):
        app = self.app(["9", "example.org", "n", "", "0"])
        app.run()
        self.assertIn("Do you own it or have explicit permission", self.screen)
        self.assertIn("Active checks will be skipped", self.screen)
        inv = app.engine.db.load_investigation(app.engine.db.list_investigations(1)[0]["id"])
        self.assertEqual([r.status for r in inv.runs], ["skipped"])
        self.assertFalse(inv.authorized)
        self.assertEqual({f.status for f in inv.findings}, {"unavailable"})

    def test_results_table_treats_remote_text_as_text(self):
        app = self.app()
        inv = sample()
        inv.findings.append(Finding("web", "Markup", "[bold red]not markup[/] [link=http://x]y[/link]", source="t"))
        app.show(inv)
        rows = app.findings_table(inv)
        self.assertEqual(len(rows), len(inv.findings))
        self.assertIn("[bold red]not markup[/]", self.screen)
        self.assertIn(HOSTILE[:20], self.screen)
        self.assertEqual(len(app.findings_table(inv, text="spf")), 1)
        self.assertEqual(len(app.findings_table(inv, status="failed")), 1)
        self.assertEqual(app.findings_table(inv, text="no-such-thing"), [])
        self.assertIn("No findings match.", self.screen)
        for finding in inv.findings:
            app.detail(finding)

    def test_long_result_sets_hide_noise_until_asked(self):
        app = self.app()
        inv = sample()
        inv.findings += [Finding("username", f"Site {i}", None, status="unavailable", source="catalog") for i in range(80)]
        shown = app.findings_table(inv)
        self.assertEqual(len(shown), 7)
        self.assertIn("82 unavailable/failed entries hidden", self.screen)
        self.assertEqual(len(app.findings_table(inv, show_all=True)), len(inv.findings))


class WorkspaceTests(ConsoleCase):
    def test_history_open_and_export_menu(self):
        app = self.app(["14", "/example", "1", "", "", "15", "1", "html", "", "0"])
        app.engine.db.save_investigation(sample())
        with mock.patch("xosint.paths.reports_dir", return_value=self.tmp / "reports"):
            app.run()
        self.assertIn("Investigation History", self.screen)
        self.assertIn("Security observations", self.screen)
        self.assertEqual([p.suffix for p in (self.tmp / "reports").iterdir()], [".html"])

    def test_empty_history(self):
        app = self.app(["14", "", "15", "", "0"])
        app.run()
        self.assertEqual(self.screen.count("No saved investigations yet."), 2)

    def test_api_menu_stores_key_without_echoing_it(self):
        secret = "sk-test-0123456789abcdef"
        app = self.app(["16", "1", secret, "", "16", "r 1", "", "16", "t 99", "x 1", "", "0"])
        first = app.engine.providers.status()[0]
        app.run()
        self.assertNotIn(secret, self.screen)
        self.assertIn("Key stored in:", self.screen)
        self.assertIn("Key removed.", self.screen)
        self.assertEqual(app.engine.creds.get(first["name"]), None)
        self.assertEqual(self.screen.count("That is not a menu number"), 2)
        for name in ("VirusTotal", "Shodan", "Censys", "AbuseIPDB", "GreyNoise", "IPinfo", "SecurityTrails", "urlscan"):
            self.assertIn(name.lower(), self.screen.lower())
        self.assertIn("not configured", self.screen)
        log = "".join(p.read_text(encoding="utf-8", errors="replace") for p in self.tmp.rglob("*.log*"))
        self.assertNotIn(secret, log)

    def test_api_key_is_kept_between_menu_visits(self):
        secret = "sk-test-0123456789abcdef"
        app = self.app(["16", "1", secret, "", "0"])
        name = app.engine.providers.status()[0]["name"]
        app.run()
        self.assertEqual(app.engine.creds.get(name), secret)
        self.assertEqual(app.engine.providers.status()[0]["state"], "configured")
        self.assertNotIn(secret, json.dumps(app.engine.providers.status()))

    def test_settings_change_language_reject_bad_value_and_clear_cache(self):
        number = str(EDITABLE.index("language") + 1)
        timeout = str(EDITABLE.index("http_timeout") + 1)
        app = self.app(["17", number, "it", timeout, "abc", timeout, "99999", "c", "p", "n", "zz", "", "0"])
        app.run()
        self.assertEqual(app.engine.config.language, "it")
        self.assertIn("Salvato.", self.screen)
        self.assertIn("Esci", self.screen)  # menu re-rendered in Italian
        self.assertEqual(self.screen.count("Errore:"), 3)  # two rejected values and one unknown command
        self.assertEqual(json.loads(app.engine.config.path.read_text(encoding="utf-8"))["language"], "it")

    def test_catalog_browser_and_diagnostics(self):
        app = self.app(["13", "github", "zzzz-no-such-platform", "", "18", "", "0"])
        app.run()
        self.assertRegex(self.screen, r"\d{4} platforms, \d+ categories")
        self.assertIn("GitHub", self.screen)
        self.assertIn("No findings match.", self.screen)
        self.assertIn("System Diagnostics", self.screen)
        self.assertIn("database_schema", self.screen)


class ViewerTests(unittest.TestCase):
    def test_keyboard_navigation_and_live_filter(self):
        try:
            from xosint.ui.viewer import ResultsViewer
            from textual.widgets import DataTable, Input, Static
        except ImportError:
            self.skipTest("textual not installed")
        inv = sample()
        inv.findings.append(Finding("web", "Markup", "[bold]x[/] [/oops]", source="t"))

        async def drive():
            app = ResultsViewer(inv)
            async with app.run_test(size=(100, 32)) as pilot:
                table = app.query_one(DataTable)
                self.assertEqual(table.row_count, len(inv.findings))
                self.assertTrue(table.has_focus)
                await pilot.press("down", "down")
                await pilot.pause()
                self.assertEqual(table.cursor_row, 2)
                self.assertIn(inv.findings[2].title, str(app.query_one("#detail", Static).render()))
                await pilot.press("slash")
                self.assertTrue(app.query_one(Input).has_focus)
                await pilot.press(*"spf")
                await pilot.pause()
                self.assertEqual(table.row_count, 1)
                self.assertEqual(app.shown[0].title, "SPF policy")
                await pilot.press(*"zzz")
                await pilot.pause()
                self.assertEqual(table.row_count, 0)
                self.assertIn("No findings match", str(app.query_one("#detail", Static).render()))
                await pilot.press("enter")
                self.assertTrue(table.has_focus)
                await pilot.press("q")
            return app.return_code

        self.assertIn(asyncio.run(drive()), (0, None))


class CliTests(EngineCase):
    def run_cli(self, *argv, stdin=""):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch("sys.stdin", io.StringIO(stdin)), mock.patch.dict(os.environ, {"COLUMNS": "200", "NO_COLOR": "1"}):
            try:
                code = cli.main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_version_and_help(self):
        code, out, _ = self.run_cli("--version")
        self.assertEqual((code, out.strip()), (0, "X OSINT PRO 2.0.0"))
        code, out, _ = self.run_cli("--help")
        self.assertEqual(code, 0)
        for command in ("scan", "history", "report", "providers", "set-key", "config", "catalog", "purge", "modules", "doctor"):
            self.assertIn(command, out)

    def test_modules_and_doctor(self):
        code, out, _ = self.run_cli("modules")
        self.assertEqual(code, 0)
        for name in ("email", "username", "phone", "registration", "dns", "ip", "web", "tls", "subdomain", "file", "threat"):
            self.assertIn(name, out)
        code, out, _ = self.run_cli("doctor")
        self.assertEqual(code, 0)
        self.assertIn("platform_catalog", out)

    @unittest.skipUnless(EXAMPLE_PHONE, "phonenumbers not installed")
    def test_scan_json_history_and_report(self):
        code, out, err = self.run_cli("scan", EXAMPLE_PHONE, "--modules", "phone", "--json", "--format", "html", "--out", str(self.tmp / "r"))
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["target_type"], "phone")
        self.assertTrue(any(f["status"] == "confirmed" for f in data["findings"]))
        self.assertTrue((self.tmp / "r" / f"{data['id']}.html").exists())
        code, out, _ = self.run_cli("history")
        self.assertIn(data["id"], out)
        code, out, _ = self.run_cli("report", data["id"], "--format", "json,csv,pdf,stix", "--out", str(self.tmp / "r2"))
        self.assertEqual(code, 0)
        self.assertEqual(len(list((self.tmp / "r2").iterdir())), 4)
        code, out, _ = self.run_cli("purge", "--yes")
        self.assertIn("1 investigation(s) deleted", out)

    def test_errors_use_exit_code_2_and_plain_messages(self):
        for argv in (("scan", "not an email", "--type", "email"), ("scan", "example.org", "--format", "docx"),
                     ("report", "XO-nope"), ("config", "nonsense", "1"), ("config", "http_timeout", "abc"),
                     ("set-key", "nosuchprovider"), ("purge",)):
            code, out, err = self.run_cli(*argv)
            self.assertEqual(code, 2, argv)
            self.assertIn("Error:", err)
            self.assertNotIn("Traceback", out + err)
        self.assertEqual(self.run_cli("scan")[0], 2)  # argparse: missing target

    def test_key_management_never_prints_the_key(self):
        secret = "vt-0123456789abcdef0123456789"
        code, out, err = self.run_cli("set-key", "virustotal", stdin=secret + "\n")
        self.assertEqual(code, 0, err)
        self.assertNotIn(secret, out + err)
        code, out, _ = self.run_cli("providers")
        self.assertIn("configured", out)
        self.assertNotIn(secret, out)
        self.assertEqual(self.run_cli("remove-key", "virustotal")[0], 0)
        _, out, _ = self.run_cli("providers")
        self.assertRegex(out, r"VirusTotal\s+│\s+virustotal\s+│\s+not\s")

    def test_config_and_catalog(self):
        self.assertEqual(self.run_cli("config", "language", "ur")[0], 0)
        self.assertEqual(self.run_cli("config", "language")[1].strip(), '"ur"')
        code, out, _ = self.run_cli("catalog", "--search", "github")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"\d+ of \d{4} platforms match")


if __name__ == "__main__":
    unittest.main()
