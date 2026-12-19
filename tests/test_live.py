"""REAL internet tests. Off by default; run with XOSINT_LIVE=1.

Targets are limited to infrastructure meant for this: example.com / example.org
(reserved by IANA for documentation), Google Public DNS for passive IP lookups,
and the IANA RDAP bootstrap. Each target gets a handful of ordinary requests.
"""
import os
import unittest

from tests.helpers import EngineCase, by_title, one
from xosint.config import Config
from xosint.models import CONFIRMED, FAILED
from xosint.net import Dns, HttpClient


@unittest.skipUnless(os.environ.get("XOSINT_LIVE") == "1", "set XOSINT_LIVE=1 to run tests against the real internet")
class LiveTests(EngineCase):
    def live_engine(self):
        config = Config(path=self.tmp / "live.json", load=False)
        engine = self.engine(http=HttpClient(config), dns=Dns(config.dns_timeout, fallback=list(config.dns_fallback)))
        engine.providers.http = engine.http
        return engine

    def ran_ok(self, inv, *modules):
        status = {r.module: (r.status, r.error) for r in inv.runs}
        for module in modules:
            self.assertEqual(status[module][0], "ok", status)

    def test_dns_and_mail_security_of_example_com(self):
        inv = self.live_engine().run("example.com", modules=["dns"])
        self.ran_ok(inv, "dns")
        self.assertTrue(by_title(inv.findings, "A records")[0].value)
        self.assertEqual(by_title(inv.findings, "NS records")[0].status, CONFIRMED)
        spf = [f for f in inv.findings if "SPF" in f.title]
        self.assertTrue(spf, [f.title for f in inv.findings])  # example.com publishes "v=spf1 -all"

    def test_rdap_registration_of_example_com(self):
        inv = self.live_engine().run("example.com", modules=["registration"])
        self.ran_ok(inv, "registration")
        confirmed = [f for f in inv.findings if f.status == CONFIRMED]
        self.assertTrue(confirmed, [(f.title, f.status, f.value) for f in inv.findings])

    def test_ip_intelligence_for_public_resolver(self):
        inv = self.live_engine().run("8.8.8.8", modules=["ip"])
        self.ran_ok(inv, "ip")
        text = " ".join(str(f.value) for f in inv.findings)
        self.assertIn("15169", text)  # Google's AS number, from the Team Cymru DNS service
        self.assertIn("dns.google", text)

    def test_tls_and_web_assessment_of_example_org(self):
        inv = self.live_engine().run("https://example.org/", modules=["tls", "web"], authorized=True)
        self.ran_ok(inv, "tls", "web")
        self.assertIn("Valid", one(inv.findings, "Certificate trust").value)
        self.assertEqual(one(inv.findings, "Hostname validation").severity, "info")
        self.assertEqual(one(inv.findings, "HTTP response").value["status"], 200)
        self.assertEqual([f.title for f in inv.findings if f.status == FAILED and f.module == "tls"], [])

    def test_nonexistent_domain_is_reported_honestly(self):
        inv = self.live_engine().run("this-name-does-not-exist-xosint.example", modules=["dns", "registration"])
        self.assertFalse([f for f in inv.findings if f.title == "A records" and f.status == CONFIRMED and f.value])


if __name__ == "__main__":
    unittest.main()
