"""Unit tests: classification, model, configuration, credentials, database, logging, engine."""
import json
import os
import sqlite3
import time
import unittest
from pathlib import Path

from tests.helpers import EngineCase
from xosint import __version__
from xosint.classify import InputError, classify, refang
from xosint.config import Config, ConfigError, CredentialStore
from xosint.db import MIGRATIONS, Database
from xosint.engine import correlate
from xosint.models import CONFIRMED, FAILED, UNAVAILABLE, UNVERIFIED, Finding, Investigation, merge, plain
from xosint.plugins import REGISTRY, Plugin


class ClassifyTests(unittest.TestCase):
    def test_automatic_types(self):
        cases = {
            "user@example.org": "email", "+39 06 1234 5678": "phone", "example.org": "domain", "EXAMPLE.ORG.": "domain",
            "8.8.8.8": "ip", "2001:4860:4860::8888": "ip", "[2001:db8::1]": "ip", "https://example.org/a?b=1": "url",
            "example.org/path": "url", "d41d8cd98f00b204e9800998ecf8427e": "hash", "a" * 40: "hash", "b" * 64: "hash",
            "CVE-2024-3094": "cve", "john_doe-99": "username", __file__: "file",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(classify(raw).type, expected)

    def test_normalisation(self):
        self.assertEqual(classify("EXAMPLE.org.").value, "example.org")
        self.assertEqual(classify("User@EXAMPLE.org").value, "User@example.org")
        self.assertEqual(classify("bücher.example").value, "xn--bcher-kva.example")
        self.assertEqual(classify("2001:0db8:0000::0001").value, "2001:db8::1")
        self.assertEqual(classify("A" * 64).meta["algorithm"], "sha256")
        url = classify("https://user:pw@example.org:8443/x")
        self.assertEqual((url.meta["host"], url.meta["port"], url.meta["credentials"]), ("example.org", 8443, True))

    def test_defanged_indicators(self):
        self.assertEqual(refang("hxxps://evil[.]example/a"), "https://evil.example/a")
        self.assertEqual(classify("hxxp://evil[.]example/x").type, "url")
        self.assertEqual(classify("user[at]example[.]org").type, "email")

    def test_hint_overrides_guess(self):
        self.assertEqual(classify("john.doe", "username").type, "username")
        self.assertEqual(classify("example.org", "url").value, "https://example.org")

    def test_rejects_bad_input(self):
        for raw in ("", "   ", "a..b@example.org", ".a@example.org", "x" * 5000, "bad\x00input", "!!!", "ftp://example.org/"):
            with self.subTest(raw=raw[:20]), self.assertRaises(InputError):
                classify(raw)
        for raw, hint in (("notanip", "ip"), ("12345", "phone"), ("zz", "hash"), ("nope", "file"), ("a b", "username"),
                          ("x", "nonsense"), ("-bad-.example", "domain"), ("http://exa mple.org", "url")):
            with self.subTest(raw=raw, hint=hint), self.assertRaises(InputError):
                classify(raw, hint)


class ModelTests(unittest.TestCase):
    def test_unavailable_and_failed_carry_no_confidence(self):
        self.assertEqual(Finding("m", "t", status=UNAVAILABLE, confidence=90).confidence, 0)
        self.assertEqual(Finding("m", "t", status=FAILED, confidence=90).confidence, 0)
        with self.assertRaises(ValueError):
            Finding("m", "t", status="maybe")
        with self.assertRaises(ValueError):
            Finding("m", "t", severity="critical")

    def test_merge_removes_duplicates_and_corroborates(self):
        a = Finding("subdomain", "Subdomain", "a.example.org", confidence=75, source="crt.sh", category="subdomains")
        b = Finding("subdomain", "Subdomain", "A.EXAMPLE.ORG", confidence=75, source="Cert Spotter", category="subdomains")
        c = Finding("subdomain", "Subdomain", "b.example.org", confidence=75, source="crt.sh", category="subdomains")
        merged = merge([a, b, c])
        self.assertEqual(len(merged), 2)
        first = next(f for f in merged if f.value.lower() == "a.example.org")
        self.assertEqual(first.sources, ["crt.sh", "Cert Spotter"])
        self.assertEqual(first.confidence, 94)  # 1 - 0.25 * 0.25

    def test_merge_prefers_stronger_status(self):
        weak = Finding("m", "T", "v", status=UNVERIFIED, confidence=40, source="a")
        strong = Finding("m", "T", "v", status=CONFIRMED, confidence=95, source="b")
        merged = merge([weak, strong])
        self.assertEqual((len(merged), merged[0].status, merged[0].sources), (1, CONFIRMED, ["b", "a"]))

    def test_same_source_does_not_inflate_confidence(self):
        merged = merge([Finding("m", "T", "v", confidence=75, source="a"), Finding("m", "T", "v", confidence=75, source="a")])
        self.assertEqual(merged[0].confidence, 75)

    def test_investigation_round_trip_and_summary(self):
        inv = Investigation("example.org", "domain")
        inv.findings = [Finding("dns", "A", ["1.2.3.4"]), Finding("web", "CSP", "Header not sent", severity="medium", remediation="Add it"),
                        Finding("ip", "Geo", "no key", status=UNAVAILABLE), Finding("x", "Y", "boom", status=FAILED)]
        again = Investigation.from_dict(json.loads(json.dumps(inv.to_dict())))
        self.assertEqual(again.to_dict()["findings"], inv.to_dict()["findings"])
        self.assertRegex(inv.id, r"^XO-\d{8}-\d{6}-[0-9a-f]{6}$")
        self.assertEqual(inv.summary()["counts"], {CONFIRMED: 2, UNVERIFIED: 0, UNAVAILABLE: 1, FAILED: 1})
        self.assertEqual([f.title for f in inv.observations()], ["CSP"])

    def test_plain_rendering(self):
        self.assertEqual(plain({"a": 1, "b": [1, 2], "c": None, "d": True}), "a: 1; b: 1, 2; d: yes")
        self.assertEqual(len(plain("x" * 100, 10)), 10)

    def test_correlation_needs_two_sources_for_a_malicious_verdict(self):
        def rep(source, verdict):
            return Finding("threat", f"{source} rep", verdict, category="reputation", source=source, evidence={"verdict": verdict})
        single = correlate([rep("A", "malicious"), rep("B", "clean")])
        self.assertEqual((single[0].status, single[0].severity), (UNVERIFIED, "medium"))
        double = correlate([rep("A", "malicious"), rep("B", "malicious")])
        self.assertEqual((double[0].status, double[0].severity), (CONFIRMED, "high"))
        self.assertEqual(correlate([rep("A", "clean")])[0].severity, "info")
        self.assertEqual(correlate([Finding("dns", "A", "x")]), [])


class ConfigTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.dir = Path(tempfile.mkdtemp(prefix="xosint-cfg-"))

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_validation_and_persistence(self):
        config = Config(path=self.dir / "c.json", load=False)
        config.set("language", "it")
        config.set("http_timeout", "30")
        config.set("animations", "no")
        config.set("dkim_selectors", "mysel, other")
        config.save()
        again = Config(path=self.dir / "c.json")
        self.assertEqual((again.language, again.http_timeout, again.animations, again.dkim_selectors),
                         ("it", 30.0, False, ["mysel", "other"]))
        for key, value in (("language", "fr"), ("http_timeout", "0"), ("http_timeout", "abc"), ("nope", 1), ("animations", "perhaps")):
            with self.subTest(key=key), self.assertRaises(ConfigError):
                config.set(key, value)

    def test_corrupt_or_invalid_file_falls_back_to_defaults(self):
        path = self.dir / "c.json"
        path.write_text("{not json")
        config = Config(path=path)
        self.assertEqual(config.language, "en")
        self.assertTrue(config.warnings)
        path.write_text(json.dumps({"language": "zz", "max_parallel": 4, "unknown": 1}))
        config = Config(path=path)
        self.assertEqual((config.language, config.max_parallel, len(config.warnings)), ("en", 4, 2))

    def test_credentials_are_private_and_redacted(self):
        store = CredentialStore(path=self.dir / "k.json")
        self.assertEqual(store.set("virustotal", "  SECRETKEY123456  "), "file")
        self.assertEqual(CredentialStore(path=self.dir / "k.json").get("virustotal"), "SECRETKEY123456")
        if os.name != "nt":
            self.assertEqual((self.dir / "k.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual(store.redact("GET /x?key=SECRETKEY123456 failed for SECRETKEY123456"),
                         "GET /x?key=[REDACTED] failed for [REDACTED]")
        self.assertEqual(store.redact("https://h/?token=abcdef&x=1"), "https://h/?token=[REDACTED]&x=1")
        for bad in ("", "has space", "x" * 600):
            with self.subTest(bad=bad[:10]), self.assertRaises(ConfigError):
                store.set("virustotal", bad)
        with self.assertRaises(ConfigError):
            store.set("Bad Name!", "value")
        store.delete("virustotal")
        self.assertIsNone(store.get("virustotal"))
        self.assertEqual(store.source("virustotal"), "none")

    def test_environment_variable_overrides_stored_key(self):
        store = CredentialStore(path=self.dir / "k.json")
        store.set("shodan", "stored-key-1")
        os.environ["XOSINT_KEY_SHODAN"] = "env-key-2"
        try:
            self.assertEqual((store.get("shodan"), store.source("shodan")), ("env-key-2", "environment"))
            self.assertIn("env-key-2", store.secrets())
        finally:
            del os.environ["XOSINT_KEY_SHODAN"]


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.dir = Path(tempfile.mkdtemp(prefix="xosint-db-"))
        self.db = Database(self.dir / "t.sqlite")

    def tearDown(self):
        import shutil
        self.db.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_fresh_database_is_fully_migrated(self):
        self.assertEqual(self.db.schema_version(), len(MIGRATIONS))

    def test_upgrade_from_version_one_keeps_data(self):
        path = self.dir / "old.sqlite"
        conn = sqlite3.connect(path)
        conn.executescript(MIGRATIONS[0] + "PRAGMA user_version = 1;")
        conn.execute("INSERT INTO investigations VALUES ('XO-old', 'example.org', 'domain', '2025-01-01T00:00:00+00:00', '', 0, '1.0', ?)",
                     (json.dumps({"id": "XO-old", "target": "example.org", "target_type": "domain"}),))
        conn.commit()
        conn.close()
        db = Database(path)
        try:
            self.assertEqual(db.schema_version(), len(MIGRATIONS))
            self.assertEqual(db.load_investigation("XO-old").target, "example.org")
            db.set_file_baseline("/tmp/a", "ab" * 32, 3)  # table added by migration 2
            self.assertEqual(db.file_baseline("/tmp/a")["size"], 3)
        finally:
            db.close()

    def test_newer_schema_is_refused(self):
        path = self.dir / "future.sqlite"
        conn = sqlite3.connect(path)
        conn.execute("PRAGMA user_version = 99")
        conn.close()
        with self.assertRaises(RuntimeError):
            Database(path)

    def test_cache_expiry(self):
        self.db.cache_set("k", {"a": 1}, ttl=60)
        self.assertEqual(self.db.cache_get("k"), {"a": 1})
        self.db.cache_set("gone", 1, ttl=0.01)
        time.sleep(0.05)
        self.assertIsNone(self.db.cache_get("gone"))
        self.db.cache_set("never", 1, ttl=0)
        self.assertIsNone(self.db.cache_get("never"))
        self.assertEqual(self.db.cache_clear(expired_only=True), 1)
        self.assertEqual(self.db.cache_clear(), 1)

    def test_save_search_load_purge(self):
        inv = Investigation("example.org", "domain")
        inv.findings = [Finding("dns", "A", ["1.2.3.4"])]
        old = Investigation("old.example", "domain", started_at="2020-01-01T00:00:00+00:00")
        self.db.save_investigation(inv)
        self.db.save_investigation(inv)  # saving twice must not duplicate
        self.db.save_investigation(old)
        self.assertEqual(len(self.db.list_investigations()), 2)
        self.assertEqual([r["id"] for r in self.db.list_investigations(search="old.")], [old.id])
        self.assertEqual(self.db.load_investigation(inv.id).findings[0].value, ["1.2.3.4"])
        self.assertIsNone(self.db.load_investigation("missing"))
        self.assertEqual(self.db.purge(older_than_days=365), 1)
        rows = self.db._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        self.assertEqual(rows, 1)
        self.assertEqual(self.db.purge(), 1)
        self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)


class EngineTests(EngineCase):
    def test_broken_module_does_not_stop_the_investigation(self):
        class Boom(Plugin):
            name, title, accepts = "boom", "Boom", ("phone",)

            def run(self, ctx, target):
                raise RuntimeError("kaboom with SECRETKEY123456")

        REGISTRY["boom"] = Boom()
        try:
            engine = self.engine()
            engine.creds.set("virustotal", "SECRETKEY123456")
            inv = engine.run("+14155552671")
        finally:
            del REGISTRY["boom"]
        runs = {r.module: r for r in inv.runs}
        self.assertEqual((runs["boom"].status, runs["phone"].status), ("failed", "ok"))
        failure = next(f for f in inv.findings if f.module == "boom")
        self.assertEqual(failure.status, FAILED)
        self.assertNotIn("SECRETKEY123456", json.dumps(inv.to_dict()))
        self.assertNotIn("SECRETKEY123456", (self.tmp / "x-osint.log").read_text(encoding="utf-8"))

    def test_slow_module_times_out(self):
        class Slow(Plugin):
            name, title, accepts = "slow", "Slow", ("phone",)

            def run(self, ctx, target):
                time.sleep(1.5)
                return []

        REGISTRY["slow"] = Slow()
        try:
            inv = self.engine(module_timeout=0.2).run("+14155552671")
        finally:
            del REGISTRY["slow"]
        self.assertEqual({r.module: r.status for r in inv.runs}["slow"], "timeout")

    def test_active_modules_need_authorization(self):
        engine = self.engine()
        inv = engine.run("example.org", modules=["tls", "web"])
        self.assertEqual({r.status for r in inv.runs}, {"skipped"})
        self.assertTrue(all(f.status == UNAVAILABLE for f in inv.findings))
        self.assertIn("skipped because authorization", " ".join(inv.summary()["text"]))

    def test_plan_selects_modules_by_target_type(self):
        engine = self.engine()
        plan = lambda raw: sorted(p.name for p, _ in engine.plan(classify(raw)))
        self.assertEqual(plan("a@example.org"), ["email", "registration"])
        self.assertEqual(plan("example.org"), ["dns", "registration", "subdomain", "threat", "tls", "web"])
        self.assertEqual(plan("8.8.8.8"), ["ip", "threat"])
        self.assertEqual(plan("https://example.org/x"), ["dns", "registration", "threat", "tls", "web"])
        self.assertEqual(plan("http://192.0.2.1/x"), ["ip", "threat", "web"])
        self.assertEqual(plan("+14155552671"), ["phone"])
        self.assertEqual(plan("someone"), ["username"])
        self.assertEqual(plan("a" * 64), ["threat"])
        with self.assertRaises(ValueError):
            engine.plan(classify("example.org"), ["nope"])

    def test_disabled_plugin_is_not_planned(self):
        engine = self.engine(disabled_plugins=["threat"])
        self.assertNotIn("threat", [p.name for p, _ in engine.plan(classify("8.8.8.8"))])

    def test_history_is_saved_and_can_be_disabled(self):
        engine = self.engine()
        inv = engine.run("+14155552671")
        self.assertEqual(engine.db.load_investigation(inv.id).target, "+14155552671")
        self.assertEqual(inv.version, __version__)
        private = self.engine(store_history=False)
        private.run("+14155552671")
        self.assertEqual(private.db.list_investigations(), [])

    def test_events_are_emitted_in_order(self):
        events = []
        self.engine().run("+14155552671", on_event=lambda kind, *a: events.append(kind))
        self.assertEqual(events, ["plan", "start", "done", "finished"])

    def test_log_is_structured_json(self):
        self.engine().run("+14155552671")
        lines = (self.tmp / "x-osint.log").read_text(encoding="utf-8").splitlines()
        records = [json.loads(line) for line in lines]
        self.assertEqual([r["event"] for r in records], ["investigation.start", "investigation.done"])
        self.assertTrue(all({"time", "level", "event"} <= set(r) for r in records))


if __name__ == "__main__":
    unittest.main()
