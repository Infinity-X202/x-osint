"""Module tests with SIMULATED network (FakeHttp / FakeDns). Real-network tests live in test_live.py."""
import hashlib
import json
import unittest
from unittest import mock

from tests.helpers import EngineCase, FakeDns, FakeHttp, HttpError, Response, by_title, one
from xosint import mailsec, stix
from xosint.models import CONFIRMED, FAILED, UNAVAILABLE, UNVERIFIED, Target
from xosint.net import DnsAnswer, RateLimited, asn_lookup
from xosint.plugins import username as username_plugin
from xosint.plugins.file_intel import detect_type, entropy, yara_scan
from xosint.plugins.subdomain import normalize
from xosint.plugins.tls import name_matches
from xosint.plugins.web import parse_cookie
from xosint.providers import AVAILABLE, NOT_CONFIGURED, RATE_LIMITED, UNAVAILABLE_STATE

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


class PhoneTests(EngineCase):
    def test_library_example_numbers_for_every_region(self):
        import phonenumbers as pn
        engine = self.engine()
        checked = 0
        for region in sorted(pn.SUPPORTED_REGIONS):
            example = pn.example_number_for_type(region, pn.PhoneNumberType.MOBILE) or pn.example_number(region)
            if example is None:
                continue
            e164 = pn.format_number(example, pn.PhoneNumberFormat.E164)
            with self.subTest(region=region, number=e164):
                findings = engine.run(e164, hint="phone").findings
                self.assertEqual(one(findings, "Validity").value, {"valid": True, "possible": True})
                self.assertEqual(one(findings, "Formats").value["e164"], e164)
                self.assertEqual(one(findings, "Country calling code").value, f"+{example.country_code}")
                self.assertEqual(one(findings, "Region").value["iso_code"], pn.region_code_for_number(example))
                self.assertNotEqual(one(findings, "Number classification").value, "unknown")
                checked += 1
        self.assertGreater(checked, 200)

    def test_formats_and_limits_are_reported(self):
        findings = self.engine().run("+39 06 6982", hint="phone").findings  # Vatican switchboard pattern, Rome area
        formats = one(findings, "Formats").value
        self.assertEqual(set(formats), {"e164", "international", "national", "rfc3966"})
        privacy = one(findings, "Subscriber identity and live location")
        self.assertEqual(privacy.status, UNAVAILABLE)

    def test_carrier_is_never_presented_as_current(self):
        import phonenumbers as pn
        example = pn.example_number_for_type("IT", pn.PhoneNumberType.MOBILE)
        findings = self.engine().run(pn.format_number(example, pn.PhoneNumberFormat.E164)).findings
        carrier = one(findings, "Original carrier")
        self.assertIn(carrier.status, (UNVERIFIED, UNAVAILABLE))
        if carrier.status == UNVERIFIED:
            self.assertIn("ported", carrier.evidence["note"])

    def test_invalid_and_unparseable_numbers(self):
        findings = self.engine().run("+1 000 000 0000", hint="phone").findings
        self.assertFalse(one(findings, "Validity").value["valid"])
        self.assertIn("Not a valid number", one(findings, "Number classification").value)
        self.assertEqual(by_title(findings, "Time zones"), [])
        findings = self.engine().run("+999999999999999999", hint="phone").findings
        self.assertTrue(any(f.status == FAILED for f in findings) or not one(findings, "Validity").value["valid"])


class MailSecurityTests(EngineCase):
    def run_mail(self, table, **settings):
        engine = self.engine(dns=FakeDns(table), **settings)
        return engine.run("someone@example.org", modules=["email"]).findings

    def test_strong_configuration(self):
        findings = self.run_mail({
            ("example.org", "MX"): ["10 mx1.example.org.", "5 mx0.example.org."],
            ("example.org", "TXT"): ["unrelated", "v=spf1 include:_spf.example.net -all"],
            ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.org"],
            ("selector1._domainkey.example.org", "TXT"): ["v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="],
            ("_mta-sts.example.org", "TXT"): ["v=STSv1; id=1"], ("_smtp._tls.example.org", "TXT"): ["v=TLSRPTv1; rua=mailto:t@example.org"],
        })
        self.assertEqual(one(findings, "MX").value, ["5 mx0.example.org.", "10 mx1.example.org."])
        self.assertEqual(one(findings, "DKIM key").evidence["selector"], "selector1")
        self.assertEqual(one(findings, "Mail security assessment").value["grade"], "A")
        self.assertEqual(one(findings, "Email syntax").confidence, 100)
        self.assertEqual(one(findings, "Mailbox existence").status, UNAVAILABLE)
        self.assertEqual([f for f in findings if f.severity != "info"], [])

    def test_missing_spf_and_dmarc_are_flagged_with_remediation(self):
        findings = self.run_mail({("example.org", "MX"): ["10 mx.example.org."]})
        self.assertEqual((one(findings, "SPF").severity, one(findings, "DMARC").severity), ("medium", "medium"))
        self.assertTrue(one(findings, "SPF").remediation and one(findings, "DMARC").remediation)
        dkim = one(findings, "DKIM")
        self.assertEqual(dkim.status, UNVERIFIED)  # absence at known selectors proves nothing
        self.assertIn(one(findings, "Mail security assessment").value["grade"], ("D", "F"))

    def test_spf_weaknesses(self):
        cases = {"v=spf1 +all": "high", "v=spf1 ?all": "medium", "v=spf1 ~all": "low", "v=spf1 mx": "low"}
        for record, severity in cases.items():
            with self.subTest(record=record):
                policy = one(mailsec.assess_spf("email", "example.org", DnsAnswer("ok", [record])), "SPF policy")
                self.assertEqual(policy.severity, severity)
        many = "v=spf1 " + " ".join(f"include:s{i}.example.net" for i in range(11)) + " -all"
        self.assertEqual(one(mailsec.assess_spf("email", "example.org", DnsAnswer("ok", [many])), "SPF lookup limit").severity, "medium")
        double = mailsec.assess_spf("email", "example.org", DnsAnswer("ok", ["v=spf1 -all", "v=spf1 ~all"]))
        self.assertEqual(double[0].severity, "high")
        self.assertEqual(mailsec.assess_spf("email", "example.org", DnsAnswer("timeout", error="t"))[0].status, FAILED)

    def test_dmarc_policy_none_and_subdomain_inheritance(self):
        dns = FakeDns({("_dmarc.example.org", "TXT"): ["v=DMARC1; p=reject; sp=none; pct=50"]})
        own = mailsec.assess_dmarc("email", dns, "example.org")
        self.assertEqual(one(own, "DMARC coverage").severity, "low")
        self.assertEqual(one(own, "DMARC reporting").severity, "low")
        inherited = mailsec.assess_dmarc("email", dns, "mail.example.org")
        self.assertEqual(one(inherited, "DMARC").evidence["inherited_from"], "example.org")
        self.assertEqual(one(inherited, "DMARC policy").severity, "low")  # sp=none applies to the subdomain

    def test_null_mx_and_failed_lookup(self):
        findings = self.run_mail({("example.org", "MX"): ["0 ."], ("example.org", "TXT"): ["v=spf1 -all"]})
        self.assertIn("Null MX", one(findings, "MX").value)
        self.assertEqual(by_title(findings, "DKIM"), [])  # no DKIM hunt for a domain that sends no mail
        findings = self.run_mail({("example.org", "MX"): DnsAnswer("timeout", error="DNS query timed out")})
        self.assertEqual(one(findings, "MX").status, FAILED)

    def test_weak_dkim_key_and_custom_selector(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        import base64
        key = rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key()
        der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        findings = self.run_mail({("example.org", "MX"): ["1 mx.example.org."],
                                  ("corp2024._domainkey.example.org", "TXT"): [f"v=DKIM1; k=rsa; p={base64.b64encode(der).decode()}"]},
                                 dkim_selectors=["corp2024"])
        self.assertEqual(one(findings, "DKIM key").evidence["key_bits"], 1024)
        self.assertEqual(one(findings, "DKIM key strength").severity, "low")


class RegistrationTests(EngineCase):
    BOOTSTRAP = {"services": [[["org"], ["https://rdap.registry.example/"]]]}
    RDAP = {
        "ldhName": "EXAMPLE.ORG", "status": ["client transfer prohibited"],
        "events": [{"eventAction": "registration", "eventDate": "1995-08-31T04:00:00Z"},
                   {"eventAction": "expiration", "eventDate": "2999-08-30T04:00:00Z"}],
        "nameservers": [{"ldhName": "B.NS.EXAMPLE"}, {"ldhName": "a.ns.example"}],
        "secureDNS": {"delegationSigned": False},
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar"]]]}],
    }

    def test_parses_registry_record(self):
        http = FakeHttp([("data.iana.org", self.BOOTSTRAP), ("rdap.registry.example/domain/example.org", self.RDAP)])
        findings = self.engine(http=http).run("example.org", modules=["registration"]).findings
        self.assertEqual(one(findings, "Registrar").value, "Example Registrar")
        self.assertEqual(one(findings, "Registry nameservers").value, ["a.ns.example", "b.ns.example"])
        self.assertEqual(one(findings, "DNSSEC delegation (registry)").value, "unsigned")
        self.assertEqual(one(findings, "Registrant").status, UNAVAILABLE)
        self.assertEqual(one(findings, "Registrar").confidence, 90)
        self.assertEqual(by_title(findings, "Domain expiry"), [])

    def test_subdomain_walks_up_to_registered_domain_and_flags_expiry(self):
        expired = {**self.RDAP, "status": ["active"], "events": [{"eventAction": "expiration", "eventDate": "2001-01-01T00:00:00Z"}]}
        http = FakeHttp([("data.iana.org", self.BOOTSTRAP), ("/domain/a.b.example.org", Response(404, "")),
                         ("/domain/b.example.org", Response(404, "")), ("/domain/example.org", expired)])
        findings = self.engine(http=http).run("a.b.example.org", modules=["registration"]).findings
        self.assertEqual(one(findings, "Registered domain").value, "example.org")
        self.assertEqual(one(findings, "Domain expiry").severity, "high")
        self.assertEqual(one(findings, "Transfer lock").severity, "low")

    def test_unregistered_name_unknown_tld_and_outage(self):
        http = FakeHttp([("data.iana.org", self.BOOTSTRAP)])
        findings = self.engine(http=http).run("free-name.org", modules=["registration"]).findings
        self.assertIn("no record", one(findings, "Registration data").value)
        self.assertEqual(one(findings, "Registration data").status, CONFIRMED)
        findings = self.engine(http=http).run("example.zz", modules=["registration"]).findings
        self.assertEqual(one(findings, "Registration data").status, UNAVAILABLE)
        down = FakeHttp([("data.iana.org", self.BOOTSTRAP), ("/domain/", HttpError("ConnectionError: refused"))])
        findings = self.engine(http=down).run("example.org", modules=["registration"]).findings
        self.assertEqual(one(findings, "Registration data").status, FAILED)

    def test_email_target_gets_domain_registration(self):
        http = FakeHttp([("data.iana.org", self.BOOTSTRAP), ("/domain/example.org", self.RDAP)])
        inv = self.engine(http=http).run("a@example.org")
        self.assertEqual({r.module: r.target for r in inv.runs}, {"email": "a@example.org", "registration": "example.org"})


class DnsTests(EngineCase):
    CYMRU = {("4.3.2.1.origin.asn.cymru.com", "TXT"): ["64500 | 1.2.3.0/24 | ZZ | testnic | 2020-01-01"],
             ("AS64500.asn.cymru.com", "TXT"): ["64500 | ZZ | testnic | 2020-01-01 | EXAMPLE-NET, ZZ"]}

    def test_records_dnssec_and_hosting(self):
        table = {("example.org", "A"): ["1.2.3.4"], ("example.org", "NS"): ["ns1.example.org."],
                 ("example.org", "SOA"): ["ns1 admin 1 2 3 4 5"], ("example.org", "DS"): ["1 13 2 abcd"],
                 ("example.org", "DNSKEY"): ["257 3 13 key"], ("example.org", "CAA"): ['0 issue "ca.example"'],
                 ("example.org", "MX"): ["0 ."], ("example.org", "TXT"): ["v=spf1 -all"],
                 ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=reject; rua=mailto:a@example.org"], **self.CYMRU}
        findings = self.engine(dns=FakeDns(table)).run("example.org", modules=["dns"]).findings
        self.assertEqual(one(findings, "A records").value, ["1.2.3.4"])
        self.assertIn("Signed", one(findings, "DNSSEC").value)
        self.assertEqual(by_title(findings, "CAA"), [])
        hosting = one(findings, "Hosting network").value
        self.assertEqual((hosting["asn"], hosting["name"], hosting["prefix"]), ("AS64500", "EXAMPLE-NET, ZZ", "1.2.3.0/24"))
        self.assertEqual(one(findings, "Zone transfer (AXFR)").status, UNAVAILABLE)
        self.assertEqual(by_title(findings, "Wildcard DNS"), [])

    def test_dnssec_states(self):
        base = {("example.org", "A"): ["1.2.3.4"], ("example.org", "SOA"): ["x"], **self.CYMRU}
        cases = [({}, "Not signed", "low"), ({("example.org", "DNSKEY"): ["k"]}, "chain of trust is broken", "medium"),
                 ({("example.org", "DS"): ["d"]}, "validating resolvers will fail", "high")]
        for extra, text, severity in cases:
            with self.subTest(text=text):
                finding = one(self.engine(dns=FakeDns({**base, **extra})).run("example.org", modules=["dns"]).findings, "DNSSEC")
                self.assertIn(text, finding.value)
                self.assertEqual(finding.severity, severity)
        broken = {**base, ("example.org", "DS"): DnsAnswer("error", error="SERVFAIL")}
        self.assertEqual(one(self.engine(dns=FakeDns(broken)).run("example.org", modules=["dns"]).findings, "DNSSEC").status, FAILED)

    def test_nxdomain_and_wildcard(self):
        findings = self.engine(dns=FakeDns(default="nxdomain")).run("missing.example", modules=["dns"]).findings
        self.assertEqual([f.title for f in findings], ["Domain resolution"])

        class Wildcard(FakeDns):
            def query(self, name, rtype):
                if name.startswith("xo-") and rtype == "A":
                    return DnsAnswer("ok", ["9.9.9.9"])
                return super().query(name, rtype)

        findings = self.engine(dns=Wildcard({("example.org", "A"): ["1.2.3.4"], **self.CYMRU})).run("example.org", modules=["dns"]).findings
        self.assertIn("9.9.9.9", one(findings, "Wildcard DNS").value)

    def test_asn_lookup_ipv6_and_unknown(self):
        dns = FakeDns({("8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.origin6.asn.cymru.com", "TXT"):
                       ["15169 | 2001:4860::/32 | US | arin | 2005-03-14"]})
        self.assertEqual(asn_lookup(dns, "2001:4860:4860::8888")["asn"], "AS15169")
        self.assertIsNone(asn_lookup(FakeDns(), "192.0.2.1"))


class IpTests(EngineCase):
    def test_public_address_with_providers(self):
        dns = FakeDns({("4.3.2.1.in-addr.arpa", "PTR"): ["host.example.org."], ("host.example.org", "A"): ["1.2.3.4"], **DnsTests.CYMRU})
        rdap = {"name": "EXAMPLE-NET", "handle": "NET-1", "startAddress": "1.2.3.0", "endAddress": "1.2.3.255", "country": "ZZ",
                "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse Desk"]]]}]}
        http = FakeHttp([
            ("rdap.org/ip/", rdap),
            ("ipinfo.io", {"city": "Testville", "country": "ZZ", "loc": "1.0,2.0", "org": "AS64500 Example"}),
            ("abuseipdb.com", {"data": {"abuseConfidenceScore": 87, "totalReports": 40, "countryCode": "ZZ"}}),
            ("greynoise.io", {"classification": "malicious", "noise": True, "riot": False}),
            ("virustotal.com", {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 70}}}}),
            ("shodan.io", {"ports": [443, 22], "hostnames": ["host.example.org"], "vulns": ["CVE-2020-0001"]}),
        ])
        engine = self.engine(http=http, dns=dns)
        for name in ("ipinfo", "abuseipdb", "greynoise", "virustotal", "shodan"):
            engine.creds.set(name, f"key-for-{name}-000")
        inv = engine.run("1.2.3.4")
        findings = inv.findings
        self.assertEqual(one(findings, "Address class").value["scope"], "public")
        self.assertTrue(one(findings, "Forward-confirmed reverse DNS").value)
        self.assertEqual(one(findings, "Origin network (ASN)").value["asn"], "AS64500")
        self.assertEqual(one(findings, "Network ownership").value["network_name"], "EXAMPLE-NET")
        self.assertEqual(one(findings, "Abuse contact").value, "Abuse Desk")
        geo = one(findings, "IPinfo: approximate network geolocation")
        self.assertIn("not the location of a device", geo.evidence["note"])
        self.assertEqual(one(findings, "AbuseIPDB: abuse reports (90 days)").severity, "high")
        self.assertEqual(one(findings, "Shodan: indexed services").value["ports"], [22, 443])
        consensus = one(findings, "Reputation consensus")
        self.assertEqual((consensus.status, consensus.severity), (CONFIRMED, "high"))
        self.assertEqual(sorted(consensus.evidence["flagged_by"]), ["AbuseIPDB", "GreyNoise"])
        states = {row["name"]: row["state"] for row in engine.providers.status()}
        self.assertEqual((states["abuseipdb"], states["otx"], states["censys"]), (AVAILABLE, NOT_CONFIGURED, NOT_CONFIGURED))
        # reputation must be queried once per provider even though ip and threat both ran
        self.assertEqual(sum(1 for _, url, _ in http.calls if "abuseipdb" in url), 1)
        dump = json.dumps(inv.to_dict())
        self.assertNotIn("key-for-", dump)

    def test_private_and_special_addresses_skip_external_lookups(self):
        for raw, scope in (("10.1.2.3", "private"), ("127.0.0.1", "loopback"), ("fe80::1", "link-local"), ("::1", "loopback")):
            with self.subTest(raw=raw):
                http = FakeHttp()
                findings = self.engine(http=http).run(raw, modules=["ip"]).findings
                self.assertEqual(one(findings, "Address class").value["scope"], scope)
                self.assertEqual(one(findings, "External intelligence").status, UNAVAILABLE)
                self.assertEqual(http.calls, [])

    def test_without_keys_everything_is_reported_unavailable_not_invented(self):
        findings = self.engine(http=FakeHttp([("rdap.org", HttpError("Timeout"))])).run("1.2.3.4", modules=["ip"]).findings
        self.assertEqual(one(findings, "Network ownership").status, FAILED)
        self.assertEqual(one(findings, "Origin network (ASN)").status, UNAVAILABLE)
        for title in ("Geolocation sources not configured", "Reputation sources not configured", "Exposure sources not configured"):
            self.assertEqual(one(findings, title).status, UNAVAILABLE)
        self.assertEqual(one(findings, "Reverse DNS (PTR)").value, "No PTR record")


class ProviderTests(EngineCase):
    def test_rate_limit_auth_failure_and_recovery_are_tracked(self):
        state = {"mode": "limit"}

        def vt(method, url, kwargs):
            if state["mode"] == "limit":
                return RateLimited("www.virustotal.com rate limit reached (HTTP 429)")
            if state["mode"] == "auth":
                return Response(401, url)
            return {"data": {"attributes": {"last_analysis_stats": {"malicious": 3}}}}

        engine = self.engine(http=FakeHttp([("virustotal.com", vt)]))
        engine.creds.set("virustotal", "vt-secret-key-1")
        status = lambda: next(r for r in engine.providers.status() if r["name"] == "virustotal")
        self.assertEqual(status()["state"], "configured")
        result = engine.providers.query("threat", "reputation", "domain", "example.org")
        self.assertEqual((result[0].status, status()["state"]), (UNAVAILABLE, RATE_LIMITED))
        state["mode"] = "auth"
        result = engine.providers.query("threat", "reputation", "domain", "example.org")
        self.assertEqual((result[0].status, status()["state"]), (FAILED, UNAVAILABLE_STATE))
        self.assertEqual(engine.providers.test("virustotal")[0], False)
        state["mode"] = "ok"
        self.assertEqual(engine.providers.test("virustotal"), (True, AVAILABLE))
        self.assertEqual(engine.providers.test("shodan"), (False, NOT_CONFIGURED))

    def test_key_in_url_never_leaks_into_findings(self):
        def shodan(method, url, kwargs):
            return HttpError(f"ConnectionError: https://api.shodan.io/shodan/host/1.2.3.4?key={kwargs['params']['key']}")

        engine = self.engine(http=FakeHttp([("shodan.io", shodan)]))
        engine.creds.set("shodan", "shodan-secret-9999")
        result = engine.providers.query("ip", "exposure", "ip", "1.2.3.4")
        failure = next(f for f in result if f.status == FAILED)
        self.assertNotIn("shodan-secret-9999", failure.value)
        self.assertIn("[REDACTED]", failure.value)
        self.assertNotIn("shodan-secret-9999", engine.providers.status()[1]["detail"])

    def test_each_adapter_parses_its_documented_response(self):
        http = FakeHttp([
            ("otx.alienvault.com", {"pulse_info": {"count": 2, "pulses": [{"name": "Campaign X"}]}}),
            ("urlhaus-api.abuse.ch/v1/host", {"query_status": "ok", "url_count": "4", "firstseen": "2024-01-01"}),
            ("urlhaus-api.abuse.ch/v1/payload", {"query_status": "no_results"}),
            ("censys.io", {"result": {"resource": {"services": [{"port": 443, "protocol": "HTTP"}], "location": {"country": "ZZ"}}}}),
            ("securitytrails.com", {"subdomains": ["www", "mail"]}),
            ("urlscan.io", {"results": [{"page": {"domain": "www.example.org"}, "task": {"time": "2025-01-01"}, "verdicts": {"malicious": True}}]}),
            ("virustotal.com/api/v3/urls/", Response(404, "")),
            ("virustotal.com/api/v3/domains/example.org/subdomains", {"data": [{"id": "api.example.org"}]}),
        ])
        engine = self.engine(http=http)
        for name in ("otx", "abusech", "censys", "securitytrails", "virustotal"):
            engine.creds.set(name, f"{name}-key-12345")
        q = engine.providers.query
        otx = one(q("t", "reputation", "domain", "example.org"), "AlienVault OTX: threat pulse references")
        self.assertEqual((otx.value["pulse_count"], otx.evidence["verdict"]), (2, "unknown"))
        haus = one(q("t", "reputation", "ip", "1.2.3.4"), "abuse.ch URLhaus: malware distribution")
        self.assertEqual((haus.severity, haus.evidence["verdict"]), ("high", "malicious"))
        clean = one(q("t", "reputation", "hash", "a" * 64), "abuse.ch URLhaus: malware distribution")
        self.assertEqual(clean.evidence["verdict"], "clean")
        sha1 = one(q("t", "reputation", "hash", "a" * 40), "abuse.ch URLhaus: malware distribution")
        self.assertEqual(sha1.status, UNAVAILABLE)
        self.assertEqual(one(q("t", "exposure", "ip", "1.2.3.4"), "Censys: indexed services").value["services"][0]["port"], 443)
        self.assertEqual(one(q("t", "reputation", "url", "https://example.org/x"), "VirusTotal: not in dataset").evidence["verdict"], "unknown")
        scan = one(q("t", "reputation", "domain", "example.org"), "urlscan.io: existing public scans")
        self.assertEqual(scan.evidence["verdict"], "malicious")
        names, notes = engine.providers.subdomains("subdomain", "example.org")
        self.assertEqual(notes, [])
        self.assertEqual(names, {"www.example.org": {"SecurityTrails", "urlscan.io"}, "mail.example.org": {"SecurityTrails"},
                                 "api.example.org": {"VirusTotal"}})
        sent = [kw.get("headers") or {} for _, url, kw in http.calls if "virustotal" in url]
        self.assertTrue(all(h.get("x-apikey") == "virustotal-key-12345" for h in sent))


class SubdomainTests(EngineCase):
    def test_normalisation_rules(self):
        self.assertEqual(normalize("*.API.Example.org.", "example.org"), "api.example.org")
        for bad in ("example.org", "evil.com", "notexample.org", "a b.example.org", "<script>.example.org", "x" * 260 + ".example.org"):
            with self.subTest(bad=bad[:24]):
                self.assertIsNone(normalize(bad, "example.org"))

    def test_merge_dedupe_validate(self):
        http = FakeHttp([
            ("crt.sh", [{"name_value": "www.example.org\n*.dev.example.org", "common_name": "example.org"},
                        {"name_value": "WWW.example.org\nother.test"}]),
            ("certspotter", [{"dns_names": ["www.example.org", "old.example.org", "flaky.example.org"]}]),
            ("urlscan.io", {"results": []}),
        ])
        dns = FakeDns({("www.example.org", "A"): ["1.2.3.4"], ("dev.example.org", "AAAA"): ["2001:db8::1"],
                       ("flaky.example.org", "A"): DnsAnswer("timeout", error="DNS query timed out")})
        progress = []
        inv = self.engine(http=http, dns=dns).run("example.org", modules=["subdomain"],
                                                   on_event=lambda kind, *a: progress.append(a) if kind == "progress" else None)
        subs = {f.value: f for f in by_title(inv.findings, "Subdomain")}
        self.assertEqual(sorted(subs), ["dev.example.org", "flaky.example.org", "old.example.org", "www.example.org"])
        www = subs["www.example.org"]
        self.assertEqual((www.status, www.confidence), (CONFIRMED, 95))
        self.assertEqual(www.evidence["seen_in"], ["Cert Spotter certificate transparency", "crt.sh certificate transparency"])
        self.assertEqual(subs["dev.example.org"].evidence["resolves_to"], ["2001:db8::1"])
        self.assertEqual(subs["old.example.org"].status, UNVERIFIED)
        self.assertIn("dns_error", subs["flaky.example.org"].evidence)
        summary = one(inv.findings, "Subdomain summary").value
        self.assertEqual((summary["unique_names"], summary["resolving_now"]), (4, 2))
        self.assertEqual(progress[-1], ("subdomain", 4, 4))

    def test_wildcard_only_hits_are_not_confirmed(self):
        class Wildcard(FakeDns):
            def query(self, name, rtype):
                return DnsAnswer("ok", ["9.9.9.9"]) if rtype == "A" else DnsAnswer("nodata")

        http = FakeHttp([("crt.sh", [{"name_value": "ghost.example.org"}]), ("certspotter", [])])
        findings = self.engine(http=http, dns=Wildcard()).run("example.org", modules=["subdomain"]).findings
        self.assertEqual(one(findings, "Subdomain").status, UNVERIFIED)

    def test_partial_and_total_source_failure(self):
        http = FakeHttp([("crt.sh", HttpError("ReadTimeout")), ("certspotter", [{"dns_names": ["a.example.org"]}]),
                         ("urlscan.io", HttpError("down"))])
        findings = self.engine(http=http).run("example.org", modules=["subdomain"]).findings
        self.assertEqual(one(findings, "Source: crt.sh certificate transparency").status, FAILED)
        self.assertEqual(len(by_title(findings, "Subdomain")), 1)
        dead = FakeHttp([("crt.sh", HttpError("x")), ("certspotter", Response(503, "")), ("urlscan.io", HttpError("down"))])
        findings = self.engine(http=dead).run("example.org", modules=["subdomain"]).findings
        self.assertEqual(one(findings, "Subdomain discovery").status, FAILED)
        self.assertEqual(by_title(findings, "Subdomain"), [])


CATALOG = {"meta": {"count": 6}, "platforms": [
    {"name": "Real", "url": "https://real.test/{username}", "main": "https://real.test", "method": "status_code",
     "category": "social", "source": "test", "limitations": ""},
    {"name": "Soft404", "url": "https://soft.test/{username}", "main": "https://soft.test", "method": "status_code",
     "category": "forum", "source": "test", "limitations": ""},
    {"name": "Marker", "url": "https://marker.test/u/{username}", "main": "https://marker.test", "method": "message",
     "absent": ["User not found"], "category": "social", "source": "test", "limitations": ""},
    {"name": "Blocked", "url": "https://blocked.test/{username}", "main": "https://blocked.test", "method": "status_code",
     "category": "social", "source": "test", "limitations": ""},
    {"name": "Down", "url": "https://down.test/{username}", "main": "https://down.test", "method": "status_code",
     "category": "social", "source": "test", "limitations": ""},
    {"name": "DigitsOnly", "url": "https://digits.test/{username}", "main": "https://digits.test", "method": "status_code",
     "regex": "^[0-9]+$", "category": "social", "source": "test", "limitations": ""},
]}


class UsernameTests(EngineCase):
    def scan(self, username="alice", authorized=True, **kw):
        def real(method, url, kwargs):
            return Response(200 if url.endswith("/alice") else 404, url)

        def marker(method, url, kwargs):
            return Response(200, url, text="<h1>alice</h1>" if url.endswith("/alice") else "<p>User not found</p>")

        self.http = FakeHttp([("real.test", real), ("soft.test", Response(200, "", text="welcome")), ("marker.test", marker),
                              ("blocked.test", Response(403, "")), ("down.test", HttpError("ConnectionError")),
                              ("digits.test", Response(200, ""))])
        with mock.patch.object(username_plugin, "load_catalog", return_value=CATALOG):
            return self.engine(http=self.http).run(username, hint="username", authorized=authorized, **kw)

    def test_control_check_separates_real_hits_from_false_positives(self):
        inv = self.scan()
        found = {f.source: f for f in by_title(inv.findings, "Public profile found")}
        self.assertEqual(sorted(found), ["Marker", "Real"])
        self.assertEqual(found["Real"].value, "https://real.test/alice")
        self.assertIn("not verified", found["Real"].evidence["note"])
        soft = one(inv.findings, "Soft404: not checkable")
        self.assertEqual(soft.status, UNAVAILABLE)
        self.assertIn("random non-existent name", soft.value)
        self.assertEqual(one(inv.findings, "Blocked: not checkable").value, "HTTP 403")
        self.assertEqual(one(inv.findings, "Down: request failed").status, FAILED)
        summary = one(inv.findings, "Username scan summary").value
        self.assertEqual((summary["profiles_found"], summary["blocked_or_unreliable"], summary["request_errors"],
                          summary["skipped_username_format"]), (2, 2, 1, 1))
        self.assertFalse(any("digits.test" in url for _, url, _ in self.http.calls))  # regex excluded the site

    def test_absent_user_yields_no_profiles(self):
        inv = self.scan("nobody")
        self.assertEqual(by_title(inv.findings, "Public profile found"), [])
        self.assertEqual(one(inv.findings, "Username scan summary").value["not_found"], 2)

    def test_requires_authorization_and_makes_no_requests_without_it(self):
        inv = self.scan(authorized=False)
        self.assertEqual(self.http.calls, [])
        self.assertEqual(inv.runs[0].status, "skipped")

    def test_site_limit_and_filter_options(self):
        inv = self.scan(options={"username_max_sites": 1})
        self.assertEqual(one(inv.findings, "Username scan summary").value["platforms_checked"], 1)
        inv = self.scan(options={"username_category": "forum"})
        self.assertEqual(one(inv.findings, "Username scan summary").value["platforms_checked"], 1)

    def test_shipped_catalog_is_large_and_well_formed(self):
        import re
        catalog = username_plugin.load_catalog.__wrapped__()
        sites = catalog["platforms"]
        self.assertGreaterEqual(len(sites), 999)
        self.assertEqual(catalog["meta"]["count"], len(sites))
        self.assertEqual({s["license"] for s in catalog["meta"]["sources"]}, {"MIT"})
        for site in sites:
            self.assertTrue(site["url"].startswith("https://") and "{username}" in site["url"], site["name"])
            self.assertIn(site["method"], ("status_code", "message", "response_url"))
            self.assertTrue(site["category"] and site["limitations"] and site["main"])
            self.assertNotIn("headers", site)
            if site["method"] == "message":
                self.assertTrue(site.get("absent") or site.get("present"), site["name"])
            if "regex" in site:
                re.compile(site["regex"])
        self.assertEqual(len({s["url"] for s in sites}), len(sites))
        self.assertGreaterEqual(len({s["category"] for s in sites}), 15)


class FileTests(EngineCase):
    def write(self, name, data):
        path = self.tmp / name
        path.write_bytes(data)
        return str(path)

    def test_hashes_type_and_metadata(self):
        data = b"%PDF-1.7\n" + b"hello world " * 50
        inv = self.engine().run(self.write("report.pdf", data))
        hashes = one(inv.findings, "Cryptographic hashes").value
        for name in ("md5", "sha1", "sha256", "sha512", "blake2b"):
            self.assertEqual(hashes[name], hashlib.new(name, data).hexdigest())
        self.assertEqual(one(inv.findings, "Detected type").value["mime"], "application/pdf")
        self.assertEqual(one(inv.findings, "File properties").value["size_bytes"], len(data))
        self.assertEqual(by_title(inv.findings, "Extension mismatch"), [])
        self.assertEqual(one(inv.findings, "Reputation sources not configured").status, UNAVAILABLE)

    def test_disguised_executable(self):
        inv = self.engine().run(self.write("invoice.pdf", b"MZ\x90\x00" + b"\x00" * 200))
        mismatch = one(inv.findings, "Extension mismatch")
        self.assertEqual((mismatch.severity, mismatch.status), ("high", UNVERIFIED))

    def test_type_detection_table(self):
        cases = {b"\x89PNG\r\n\x1a\n": "image/png", b"\xff\xd8\xff\xe0": "image/jpeg", b"PK\x03\x04": "application/zip",
                 b"\x7fELF": "application/x-executable", b"#!/bin/sh\n": "text/x-shellscript", b"plain words": "text/plain",
                 b"<!DOCTYPE html><html>": "text/html", b"\x00\x01\x02\xfe": "application/octet-stream", b"": "inode/x-empty",
                 b"\x00" * 257 + b"ustar": "application/x-tar", b"\x00\x00\x00\x18ftypmp42": "video/mp4"}
        for head, mime in cases.items():
            with self.subTest(mime=mime):
                self.assertEqual(detect_type(head)[0], mime)
        self.assertEqual(entropy(b""), 0.0)
        self.assertEqual(entropy(b"aaaa"), 0.0)
        self.assertEqual(entropy(bytes(range(256))), 8.0)

    def test_integrity_baseline_detects_change(self):
        engine = self.engine()
        path = self.write("config.txt", b"version=1")
        self.assertIn("baseline recorded", one(engine.run(path).findings, "Integrity check").value)
        self.assertIn("Unchanged", one(engine.run(path).findings, "Integrity check").value)
        (self.tmp / "config.txt").write_bytes(b"version=2")
        changed = one(engine.run(path).findings, "Integrity check")
        self.assertEqual(changed.severity, "medium")
        self.assertEqual(changed.evidence["previous_sha256"], hashlib.sha256(b"version=1").hexdigest())

    def test_yara_matches_bundled_rules(self):
        from xosint.plugins.file_intel import rule_files
        engine_name, _, _ = yara_scan(b"", rule_files(self.engine().config))
        if engine_name is None:
            self.skipTest("no YARA engine installed")
        engine = self.engine()
        # EICAR is scanned from memory: antivirus software deletes it the moment it is written to disk.
        _, matches, errors = yara_scan(EICAR, rule_files(engine.config))
        self.assertEqual(([m["rule"] for m in matches], errors), (["XO_EICAR_Test_File"], []))
        self.assertEqual(matches[0]["severity"], "low")
        findings = engine.run(self.write("notes.txt", b"just some ordinary notes")).findings
        self.assertEqual(by_title(findings, "YARA match"), [])
        self.assertEqual(one(findings, "YARA analysis").value["matches"], 0)
        findings = engine.run(self.write("run.bat", b"powershell -nop -w hidden -enc SQBFAFgA")).findings
        self.assertEqual(one(findings, "YARA match").value, "XO_PowerShell_Encoded_Command")
        findings = engine.run(self.write("id_rsa.txt", b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc")).findings
        self.assertEqual(one(findings, "YARA match").value, "XO_Private_Key_Material")

    def test_broken_user_rule_file_is_reported_not_fatal(self):
        rules = self.tmp / "rules"
        rules.mkdir()
        (rules / "broken.yar").write_text("rule broken { condition: ")
        (rules / "good.yar").write_text('rule Custom_Marker { strings: $a = "XOSINT-CUSTOM" condition: $a }')
        engine = self.engine(yara_rules_dir=str(rules))
        findings = engine.run(self.write("sample.bin", b"....XOSINT-CUSTOM....")).findings
        if one(findings, "YARA analysis").status == UNAVAILABLE:
            self.skipTest("no YARA engine installed")
        self.assertEqual(one(findings, "YARA match").value, "Custom_Marker")
        self.assertEqual(one(findings, "YARA rule file").status, FAILED)

    def test_image_metadata(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("Pillow not installed")
        path = self.tmp / "photo.png"
        Image.new("RGB", (32, 16), "red").save(path)
        from xosint import external
        if external.available("exiftool"):
            self.skipTest("exiftool present; Pillow fallback not used")
        meta = one(self.engine().run(str(path)).findings, "Embedded metadata")
        self.assertEqual((meta.value["width"], meta.value["height"], meta.source), (32, 16, "Pillow"))

    def test_hash_reputation_uses_sha256(self):
        http = FakeHttp([("virustotal.com", {"data": {"attributes": {"last_analysis_stats": {"malicious": 55}, "type_description": "Win32 EXE"}}})])
        engine = self.engine(http=http)
        engine.creds.set("virustotal", "vt-key-abcdef")
        data = b"MZ fake malware"
        findings = engine.run(self.write("sample.exe", data)).findings
        self.assertEqual(one(findings, "VirusTotal: engine detections").severity, "high")
        self.assertIn(hashlib.sha256(data).hexdigest(), http.calls[0][1])


class ThreatTests(EngineCase):
    def test_hash_and_cve_classification(self):
        findings = self.engine().run("D41D8CD98F00B204E9800998ECF8427E").findings
        self.assertEqual(one(findings, "Indicator classification").value, {"type": "hash", "algorithm": "md5", "submitted_as": "D41D8CD98F00B204E9800998ECF8427E"})
        self.assertEqual(one(findings, "STIX 2.1 pattern").value, "[file:hashes.'MD5' = 'd41d8cd98f00b204e9800998ecf8427e']")
        findings = self.engine().run("cve-2024-3094").findings
        self.assertEqual(one(findings, "Reference").value, "https://nvd.nist.gov/vuln/detail/CVE-2024-3094")

    def test_url_heuristics_are_unverified_hints(self):
        findings = self.engine().run("hxxp://admin:pw@192.0.2.7:8080/%41%42%43/login", modules=["threat"]).findings
        titles = {f.title for f in findings if f.category == "heuristics"}
        self.assertEqual(titles, {"Embedded credentials", "IP-literal host", "Unencrypted scheme", "Non-standard port", "Heavy percent-encoding"})
        self.assertTrue(all(f.status == UNVERIFIED for f in findings if f.category == "heuristics"))
        self.assertEqual(one(findings, "Indicator classification").value["submitted_as"], "hxxp://admin:pw@192.0.2.7:8080/%41%42%43/login")
        clean = self.engine().run("https://example.org/", modules=["threat"]).findings
        self.assertEqual(one(clean, "URL structure").value, "No suspicious structural traits found")

    def test_private_ip_has_no_reputation(self):
        findings = self.engine().run("192.168.1.10", modules=["threat"]).findings
        self.assertEqual(one(findings, "Reputation").status, UNAVAILABLE)

    def test_taxii_collection_match(self):
        envelope1 = {"more": True, "next": "p2", "objects": [
            {"type": "indicator", "id": "indicator--1", "name": "Bad domain", "pattern": "[domain-name:value = 'evil.example']", "indicator_types": ["malicious-activity"]}]}
        envelope2 = {"more": False, "objects": [{"type": "indicator", "id": "indicator--2", "pattern": "[ipv4-addr:value = '203.0.113.9']"},
                                                {"type": "malware", "id": "malware--1"}]}

        def taxii(method, url, kwargs):
            return envelope2 if kwargs["params"].get("next") == "p2" else envelope1

        http = FakeHttp([("taxii.test", taxii)])
        servers = [{"name": "feed", "api_root": "https://taxii.test/api1/", "collection": "abc"}]
        engine = self.engine(http=http, taxii_servers=servers)
        engine.creds.set("taxii:feed", "user:pass")
        hit = one(engine.run("evil.example", modules=["threat"]).findings, "TAXII: feed")
        self.assertEqual((hit.severity, hit.evidence["matches"], hit.value[0]["id"]), ("high", 1, "indicator--1"))
        miss = one(engine.run("good.example", modules=["threat"]).findings, "TAXII: feed")
        self.assertEqual(miss.evidence["verdict"], "clean")
        _, url, kwargs = next(call for call in http.calls if "taxii.test" in call[1])
        self.assertEqual(kwargs["headers"]["Accept"], "application/taxii+json;version=2.1")
        self.assertTrue(kwargs["headers"]["Authorization"].startswith("Basic "))
        self.assertIn("/api1/collections/abc/objects/", url)
        down = self.engine(http=FakeHttp([("taxii.test", Response(401, ""))]), taxii_servers=servers)
        self.assertEqual(one(down.run("evil.example", modules=["threat"]).findings, "TAXII: feed").status, FAILED)

    def test_stix_bundle_is_valid_and_only_flags_when_a_source_did(self):
        engine = self.engine(http=FakeHttp([("virustotal.com", {"data": {"attributes": {"last_analysis_stats": {"malicious": 9}}}})]))
        clean_bundle = stix.bundle(engine.run("example.org", modules=["threat"]))
        self.assertEqual([o["type"] for o in clean_bundle["objects"]], ["identity", "domain-name", "note"])
        engine.creds.set("virustotal", "vt-key-abcdef")
        flagged = stix.bundle(engine.run("evil.example", modules=["threat"]))
        indicator = next(o for o in flagged["objects"] if o["type"] == "indicator")
        self.assertEqual(indicator["pattern"], "[domain-name:value = 'evil.example']")
        # Deterministic SCO id defined by the STIX 2.1 specification for this value.
        self.assertEqual(stix.observable("domain", "example.com")[0]["id"], "domain-name--bedb4899-d24b-5401-bc86-8f6b4cc18ec7")
        try:
            import stix2
        except ImportError:
            self.skipTest("stix2 library not installed; structural checks only")
        for bundle in (clean_bundle, flagged):
            parsed = stix2.parse(json.dumps(bundle), allow_custom=False)
            self.assertEqual(len(parsed.objects), len(bundle["objects"]))
        for kind, value in (("ip", "8.8.8.8"), ("ip", "2001:db8::1"), ("url", "https://example.org/a'b"), ("email", "a@example.org"), ("hash", "a" * 64)):
            obj, pattern = stix.observable(kind, value)
            stix2.parse(json.dumps(obj), allow_custom=False)
            stix2.Indicator(pattern=pattern, pattern_type="stix", valid_from="2024-01-01T00:00:00Z")


class SmallParserTests(unittest.TestCase):
    def test_cookie_parser(self):
        self.assertEqual(parse_cookie("sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"),
                         {"name": "sid", "secure": True, "httponly": True, "samesite": "lax"})
        self.assertEqual(parse_cookie("t=1"), {"name": "t", "secure": False, "httponly": False, "samesite": None})

    def test_certificate_name_matching(self):
        self.assertTrue(name_matches("www.example.org", ["example.org", "*.example.org"]))
        self.assertTrue(name_matches("EXAMPLE.org.", ["example.org"]))
        self.assertFalse(name_matches("a.b.example.org", ["*.example.org"]))
        self.assertFalse(name_matches("example.org", ["*.example.org"]))
        self.assertFalse(name_matches("evil.org", []))


if __name__ == "__main__":
    unittest.main()
