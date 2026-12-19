"""Installation tests.

The syntax checks always run (when bash exists). The clean-install test is REAL:
it copies the project to an empty folder, creates a fresh virtual environment,
downloads the dependencies from PyPI and runs the installed program. It needs
internet and a few minutes, so it only runs with XOSINT_INSTALL_TEST=1.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ("start.sh", "install.sh", "update.sh", "uninstall.sh")


def find_bash():
    found = shutil.which("bash")
    if os.name == "nt":  # prefer Git Bash over the WSL stub in System32
        for candidate in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files (x86)\Git\bin\bash.exe"):
            if Path(candidate).exists():
                return candidate
        if found and "system32" in found.lower():
            return None
    return found


BASH = find_bash()


@unittest.skipUnless(BASH, "bash not available")
class ScriptTests(unittest.TestCase):
    def test_scripts_parse_and_are_unix_files(self):
        for name in SCRIPTS:
            raw = (ROOT / name).read_bytes()
            self.assertTrue(raw.startswith(b"#!/usr/bin/env bash\n"), name)
            self.assertNotIn(b"\r", raw, f"{name} has Windows line endings")
            self.assertNotIn(b"sudo ", raw.replace(b"sudo apt install", b""), f"{name} must not run sudo itself")
            done = subprocess.run([BASH, "-n", name], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)

    def test_unknown_options_are_rejected(self):
        for name in ("install.sh", "uninstall.sh"):
            done = subprocess.run([BASH, name, "--nonsense"], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(done.returncode, 2)
            self.assertIn("unknown option", done.stderr)
            self.assertEqual(subprocess.run([BASH, name, "--help"], cwd=ROOT, capture_output=True).returncode, 0)

    def test_requirements_are_pinned_to_minimums_and_importable_names(self):
        lines = [l.split("#")[0].strip() for l in (ROOT / "requirements.txt").read_text().splitlines()]
        names = [l.split(">=")[0] for l in lines if l]
        self.assertEqual(sorted(names), ["certifi", "cryptography", "dnspython", "phonenumbers", "reportlab", "requests",
                                         "rich", "textual"])
        self.assertTrue(all(">=" in l for l in lines if l))


@unittest.skipUnless(BASH and os.environ.get("XOSINT_INSTALL_TEST") == "1", "set XOSINT_INSTALL_TEST=1 (needs internet)")
class CleanInstallTest(unittest.TestCase):
    def sh(self, *args, check=True, stdin=""):
        done = subprocess.run([BASH, *args], cwd=self.copy, env=self.env, capture_output=True, text=True, input=stdin,
                              encoding="utf-8", errors="replace", timeout=900)
        if check and done.returncode != 0:
            self.fail(f"{' '.join(args)} exited {done.returncode}\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}")
        return done

    def test_install_run_global_command_and_uninstall(self):
        work = Path(tempfile.mkdtemp(prefix="xosint-install-"))
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        self.copy = work / "X OSINT PRO"  # a space in the path is deliberate
        shutil.copytree(ROOT, self.copy, ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__", "*.zip", "dist"))
        home, bin_dir = work / "home", work / "bin"
        self.env = {**os.environ, "XOSINT_HOME": str(home), "XOSINT_BIN_DIR": str(bin_dir), "PYTHONPATH": "",
                    "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"]}

        # 1. first launch installs everything by itself
        first = self.sh("start.sh", "--version")
        self.assertIn("X OSINT PRO 2.0.0", first.stdout)
        self.assertIn("preparing the environment", first.stderr)
        self.assertTrue((self.copy / ".venv").is_dir())

        # 2. second launch does not reinstall
        second = self.sh("start.sh", "--version")
        self.assertNotIn("preparing the environment", second.stderr)

        # 3. the installed program works: diagnostics, an offline scan with a report, and its own test-suite
        doctor = self.sh("start.sh", "doctor")
        self.assertIn("database_schema", doctor.stdout)
        venv_python = next(p for p in (self.copy / ".venv/bin/python", self.copy / ".venv/Scripts/python.exe") if p.exists())
        number = subprocess.run([str(venv_python), "-c", "import phonenumbers as p; print(p.format_number("
                                 "p.example_number('IT'), p.PhoneNumberFormat.E164))"], capture_output=True, text=True).stdout.strip()
        self.assertTrue(number.startswith("+39"), number)
        scan = self.sh("start.sh", "scan", number, "--modules", "phone", "--format", "html,json,csv,pdf,stix",
                       "--out", str(work / "reports"))
        self.assertIn("Europe/Rome", scan.stdout)
        self.assertEqual(len(list((work / "reports").iterdir())), 5)
        self.assertTrue((home / "data").is_dir())
        suite = subprocess.run([str(venv_python), "-W", "ignore", "-m", "unittest", "tests.test_core", "tests.test_modules",
                                "tests.test_reports", "tests.test_ui", "tests.test_integration_local"],
                               cwd=self.copy, env=self.env, capture_output=True, text=True, timeout=900)
        self.assertEqual(suite.returncode, 0, suite.stderr[-4000:])

        # 4. interactive console starts from start.sh and exits on "0"
        console = self.sh("start.sh", "--no-anim", stdin="0\n")
        self.assertIn("CREATED BY INFINITY X BEAST", console.stdout)

        # 5. optional packages and the global command
        optional = self.sh("install.sh", "--optional", "--global")
        self.assertIn("optional:", optional.stdout)
        launcher = bin_dir / "x-osint"
        self.assertTrue(launcher.exists())
        outside = subprocess.run([BASH, str(launcher), "--version"], cwd=work, env=self.env, capture_output=True, text=True)
        self.assertIn("X OSINT PRO 2.0.0", outside.stdout, outside.stderr)

        # 6. update.sh outside a git checkout refreshes dependencies and says so
        update = self.sh("update.sh")
        self.assertIn("not a git checkout", update.stdout)

        # 7. uninstall keeps data by default, --purge-data removes it, and a foreign launcher is left alone
        self.sh("uninstall.sh")
        self.assertFalse((self.copy / ".venv").exists())
        self.assertFalse(launcher.exists())
        self.assertTrue(home.is_dir())
        declined = self.sh("uninstall.sh", "--purge-data", stdin="n\n")
        self.assertIn("Nothing was removed", declined.stdout)
        self.assertTrue(home.is_dir())
        launcher.write_text("#!/bin/sh\necho someone else's program\n")
        self.sh("uninstall.sh", "--purge-data", "--yes")
        self.assertFalse(home.exists())
        self.assertTrue(launcher.exists())


if __name__ == "__main__":
    unittest.main()
