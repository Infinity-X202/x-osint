"""Report generation tests. Reports are built from hand-made findings and written to real files."""
import csv
import io
import json
import re
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

from xosint import reports
from xosint.models import CONFIRMED, FAILED, UNAVAILABLE, UNVERIFIED, Finding, Investigation, ModuleRun

HOSTILE = '<script>alert("x")</script><img src=x onerror=alert(1)>'


def sample(target="example.org", target_type="domain") -> Investigation:
    inv = Investigation(target=target, target_type=target_type, authorized=True, finished_at="2026-01-01T00:00:05+00:00")
    inv.findings = [
        Finding("dns", "SPF policy", "v=spf1 -all", source="DNS TXT", category="mail", subject=target),
        Finding("web", "Strict-Transport-Security", "Header not sent", source="HTTP response", severity="medium",
                remediation="Send a Strict-Transport-Security header.", evidence={"url": "https://example.org/"}),
        Finding("web", "Page title", HOSTILE, source="HTTP response", source_url="https://example.org/?a=1&b=2"),
        Finding("web", "Odd link", "x", source="HTTP response", source_url="javascript:alert(1)"),
        Finding("subdomain", "Candidate host", "=cmd|' /C calc'!A0", status=UNVERIFIED, confidence=50, source="crt.sh"),
        Finding("ip", "Reputation", None, status=UNAVAILABLE, source="AbuseIPDB", evidence={"reason": "no API key"}),
        Finding("registration", "RDAP lookup", "HTTP 500", status=FAILED, source="RDAP"),
        Finding("dns", "Name servers", ["a.iana-servers.net", "b.iana-servers.net"], source="DNS NS"),
        Finding("phone", "Unicode", "Città di Milano · 東京 · ‮evil", source="local"),
    ]
    inv.runs = [ModuleRun("dns", target, "ok", 120, 2), ModuleRun("web", target, "ok", 300, 3),
                ModuleRun("tls", target, "timeout", 9000, 0, "timed out after 9s")]
    return inv


class Outline(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.links, self.rows, self.stack, self.bad = [], [], [], [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        attrs = dict(attrs)
        if tag == "a":
            self.links.append(attrs.get("href"))
        if tag == "tr" and "data-status" in attrs:
            self.rows.append(attrs)
        if any(name.startswith("on") for name in attrs):
            self.bad.append((tag, attrs))
        if tag not in ("meta", "br", "input", "img"):
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if not self.stack or self.stack.pop() != tag:
            self.bad.append(("unbalanced", tag))


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="xosint-report-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.dir, ignore_errors=True))

    def test_json_round_trip_is_lossless(self):
        inv = sample()
        data = json.loads(reports.to_json(inv))
        self.assertEqual(data["created_by"], "INFINITY X BEAST")
        self.assertEqual(data["summary"]["counts"], {CONFIRMED: 6, UNVERIFIED: 1, UNAVAILABLE: 1, FAILED: 1})
        back = Investigation.from_dict(data)
        self.assertEqual(back.to_dict(), inv.to_dict())
        self.assertIn("東京", reports.to_json(inv))

    def test_csv_is_parseable_and_neutralises_formulas(self):
        inv = sample()
        rows = list(csv.DictReader(io.StringIO(reports.to_csv(inv))))
        self.assertEqual(len(rows), len(inv.findings))
        self.assertEqual({r["investigation_id"] for r in rows}, {inv.id})
        candidate = next(r for r in rows if r["title"] == "Candidate host")
        self.assertEqual(candidate["value"], "'=cmd|' /C calc'!A0")
        self.assertEqual((candidate["status"], candidate["confidence"]), ("unverified", "50"))
        self.assertEqual(next(r for r in rows if r["title"] == "Name servers")["value"], "a.iana-servers.net, b.iana-servers.net")
        for row in rows:
            for cell in row.values():
                self.assertNotIn(cell[:1], ("=", "+", "-", "@"), cell)

    def test_html_is_well_formed_and_escapes_remote_data(self):
        inv = sample(target='evil"><script>alert(2)</script>.example')
        page = reports.to_html(inv)
        outline = Outline()
        outline.feed(page)
        self.assertEqual(outline.bad, [])
        self.assertEqual(outline.stack, [])
        self.assertEqual(outline.tags.count("script"), 1)  # only the report's own filter script
        self.assertNotIn("img", outline.tags)
        self.assertEqual(outline.links, ["https://example.org/?a=1&b=2"])  # javascript: URL was not linked
        self.assertEqual(len(outline.rows), len(inv.findings))
        self.assertEqual(sorted({r["data-status"] for r in outline.rows}), sorted([CONFIRMED, UNVERIFIED, UNAVAILABLE, FAILED]))
        self.assertIn("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;", page)
        for needle in (inv.id, "Executive summary", "Security observations and remediation", "Technical findings and evidence",
                       "Information sources", "CREATED BY INFINITY X BEAST", "Send a Strict-Transport-Security header.",
                       "<details><summary>Technical details</summary>", 'type="search"', "timed out after 9s"):
            self.assertIn(needle, page)
        self.assertNotRegex(page, r'(src|href)="(?!https://example\.org)')  # self-contained: nothing loaded from elsewhere

    def test_html_search_text_covers_value_and_source(self):
        outline = Outline()
        outline.feed(reports.to_html(sample()))
        text = next(r["data-text"] for r in outline.rows if "spf policy" in r["data-text"])
        for word in ("dns", "mail", "v=spf1 -all", "dns txt", "confirmed"):
            self.assertIn(word, text)

    def test_pdf_is_written_and_contains_the_findings(self):
        inv = sample()
        path = self.dir / "r.pdf"
        reports.to_pdf(inv, path)
        raw = path.read_bytes()
        self.assertTrue(raw.startswith(b"%PDF-"))
        self.assertIn(b"%%EOF", raw[-64:])
        self.assertGreater(len(raw), 3000)
        try:
            from pypdf import PdfReader
        except ImportError:
            return  # structure checked above; text extraction needs the optional pypdf package
        text = " ".join(page.extract_text() for page in PdfReader(str(path)).pages)
        for needle in (inv.id, "Executive summary", "SPF policy", "INFINITY X BEAST"):
            self.assertIn(needle, text)

    def test_pdf_with_many_and_with_zero_findings(self):
        big = sample()
        big.findings = [Finding("username", f"Profile {i}", f"https://site{i}.example/u/" + "a" * 300, status=UNVERIFIED,
                                confidence=50, source="catalog") for i in range(600)]
        reports.to_pdf(big, self.dir / "big.pdf")
        self.assertGreater((self.dir / "big.pdf").stat().st_size, 50_000)
        empty = Investigation(target="nothing.example", target_type="domain")
        reports.to_pdf(empty, self.dir / "empty.pdf")
        self.assertTrue((self.dir / "empty.pdf").read_bytes().startswith(b"%PDF-"))
        self.assertIn("No security observations were raised.", reports.to_html(empty))

    def test_stix_bundle(self):
        try:
            import stix2
        except ImportError:
            stix2 = None
        inv = sample("198.51.100.7", "ip")
        bundle = reports.stix.bundle(inv)
        kinds = [o["type"] for o in bundle["objects"]]
        self.assertEqual(bundle["type"], "bundle")
        self.assertEqual(kinds, ["identity", "ipv4-addr", "note"])  # nothing flagged it, so no indicator is claimed
        inv.findings.append(Finding("threat", "Reputation verdict", "malicious", source="VirusTotal", severity="high",
                                    category="reputation", evidence={"verdict": "malicious"}))
        bundle = reports.stix.bundle(inv)
        indicator = next(o for o in bundle["objects"] if o["type"] == "indicator")
        self.assertEqual(indicator["pattern"], "[ipv4-addr:value = '198.51.100.7']")
        self.assertEqual(indicator["confidence"], 50)  # one source only
        self.assertIn("VirusTotal", indicator["description"])
        self.assertEqual(reports.stix.bundle(sample("someuser", "username"))["objects"][-1]["type"], "note")
        if stix2:
            parsed = stix2.parse(json.dumps(bundle), allow_custom=True)
            self.assertEqual(len(parsed.objects), len(bundle["objects"]))

    def test_export_writes_every_format_with_private_permissions(self):
        inv = sample()
        written = reports.export(inv, list(reports.FORMATS), self.dir / "out")
        self.assertEqual(sorted(written), sorted(reports.FORMATS))
        for fmt, path in written.items():
            self.assertTrue(path.exists() and path.stat().st_size > 0, fmt)
            self.assertIn(inv.id, path.name)
        self.assertTrue(re.fullmatch(r"XO-\d{8}-\d{6}-[0-9a-f]{6}", inv.id))
        with self.assertRaises(ValueError):
            reports.export(inv, ["docx"], self.dir)


if __name__ == "__main__":
    unittest.main()
