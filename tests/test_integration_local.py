"""REAL integration tests against servers started on 127.0.0.1.

Real sockets, real HTTP, real TLS handshakes, the real HttpClient - but only
against this machine, so they are safe to run anywhere and need no internet.
"""
import datetime
import http.server
import socket
import ssl
import threading
import time
import unittest

from tests.helpers import EngineCase, FakeDns, by_title, one
from xosint.config import Config
from xosint.db import Database
from xosint.models import CONFIRMED, FAILED, Target
from xosint.net import HttpClient, HttpError, RateLimited
from xosint.plugins import REGISTRY, Context, load_builtin

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False


class Handler(http.server.BaseHTTPRequestHandler):
    hits: dict = {}

    def log_message(self, *args):
        pass

    def do_GET(self):
        Handler.hits[self.path] = Handler.hits.get(self.path, 0) + 1
        count = Handler.hits[self.path]
        if self.path == "/":
            body = (b'<html><head><meta name="generator" content="WordPress 6.4.2"></head>'
                    b'<body><link href="/wp-content/themes/x/style.css"></body></html>')
            self.send_response(200)
            self.send_header("Server", "Apache/2.4.41 (Ubuntu)")
            self.send_header("X-Powered-By", "PHP/7.4.3")
            self.send_header("Set-Cookie", "session=abc123; Path=/")
            self.send_header("Set-Cookie", "prefs=dark; Path=/; HttpOnly; SameSite=Lax")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
        elif self.path == "/.well-known/security.txt":
            body = b"Contact: mailto:security@example.org\nExpires: 2999-01-01T00:00:00Z\n"
            self.send_response(200)
        elif self.path == "/limited":
            body = b"slow down"
            self.send_response(429)
            self.send_header("Retry-After", "120")
        elif self.path == "/flaky":
            body = b"recovered" if count >= 3 else b"unavailable"
            self.send_response(200 if count >= 3 else 503)
        elif self.path == "/big":
            body = b"x" * 500_000
            self.send_response(200)
        elif self.path == "/json":
            body = b'{"n": %d}' % count
            self.send_response(200)
        elif self.path == "/redirect":
            body = b""
            self.send_response(302)
            self.send_header("Location", "/json")
        else:
            body = b"missing"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def make_certificate(names, days_valid=30, start_days_ago=1, key=None, self_signed=True):
    key = key or ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    now = datetime.datetime.now(datetime.timezone.utc)
    san = []
    for name in names:
        try:
            import ipaddress
            san.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            san.append(x509.DNSName(name))
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=start_days_ago))
            .not_valid_after(now + datetime.timedelta(days=days_valid))
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return key, cert


class TlsServer:
    def __init__(self, folder, names, weak=False, **cert_options):
        key, cert = make_certificate(names, **cert_options)
        self.cert_path, key_path = folder / f"cert-{id(self)}.pem", folder / f"key-{id(self)}.pem"
        self.cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if weak:
            context.set_ciphers("ALL:@SECLEVEL=0")
        context.load_cert_chain(self.cert_path, key_path)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.context, self.running = context, True
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        self.sock.settimeout(0.2)
        while self.running:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            try:
                with self.context.wrap_socket(conn, server_side=True) as tls:
                    tls.settimeout(1)
                    try:
                        tls.recv(1)
                    except OSError:
                        pass
            except (ssl.SSLError, OSError):
                pass

    def close(self):
        self.running = False
        self.thread.join(2)
        self.sock.close()


class LocalServerCase(EngineCase):
    @classmethod
    def setUpClass(cls):
        Handler.hits = {}
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def client(self, **settings) -> HttpClient:
        config = Config(path=self.tmp / "c.json", load=False)
        config.values.update({"rate_limit_per_host": 0.0, "retries": 2, "http_timeout": 5.0, **settings})
        self.db = Database(self.tmp / "cache.sqlite")
        self.addCleanup(self.db.close)
        return HttpClient(config, cache=self.db)


class HttpClientTests(LocalServerCase):
    def test_get_redirect_and_history(self):
        resp = self.client().get(self.base + "/redirect")
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.history[0][0], 302)
        self.assertIn("n", resp.json())

    def test_cache_serves_second_request_without_network(self):
        client = self.client()
        before = Handler.hits.get("/json", 0)
        first = client.get(self.base + "/json", cache_ttl=60)
        second = client.get(self.base + "/json", cache_ttl=60)
        self.assertEqual((first.from_cache, second.from_cache), (False, True))
        self.assertEqual(first.text, second.text)
        self.assertEqual(Handler.hits["/json"], before + 1)
        third = client.get(self.base + "/json")  # no TTL requested: goes to the network
        self.assertFalse(third.from_cache)

    def test_rate_limit_is_raised_not_retried_forever(self):
        started = time.monotonic()
        with self.assertRaises(RateLimited):
            self.client().get(self.base + "/limited")
        self.assertLess(time.monotonic() - started, 3)

    def test_transient_errors_are_retried(self):
        Handler.hits.pop("/flaky", None)
        resp = self.client().get(self.base + "/flaky")
        self.assertEqual((resp.status, resp.text, Handler.hits["/flaky"]), (200, "recovered", 3))
        Handler.hits.pop("/flaky", None)
        self.assertEqual(self.client().get(self.base + "/flaky", retries=0).status, 503)

    def test_body_size_cap(self):
        resp = self.client().get(self.base + "/big", max_bytes=10_000)
        self.assertEqual((len(resp.text), resp.truncated), (10_000, True))

    def test_connection_failure_is_a_clean_error(self):
        with socket.create_server(("127.0.0.1", 0)) as closed:
            port = closed.getsockname()[1]
        with self.assertRaises(HttpError) as caught:
            self.client(retries=0).get(f"http://127.0.0.1:{port}/")
        self.assertIn("ConnectionError", str(caught.exception))

    def test_per_host_rate_limit_spaces_requests(self):
        client = self.client(rate_limit_per_host=0.25)
        started = time.monotonic()
        for _ in range(3):
            client.get(self.base + "/json")
        self.assertGreaterEqual(time.monotonic() - started, 0.45)


class WebPluginTests(LocalServerCase):
    def test_assessment_of_a_deliberately_weak_site(self):
        engine = self.engine(http=self.client())
        inv = engine.run(self.base + "/", modules=["web"], authorized=True)
        f = inv.findings
        self.assertEqual(one(f, "HTTP response").value["status"], 200)
        self.assertEqual(one(f, "HTTPS").severity, "high")
        self.assertEqual(by_title(f, "Strict-Transport-Security"), [])  # HSTS is meaningless over plain HTTP
        self.assertEqual(one(f, "X-Content-Type-Options").value, "nosniff")
        self.assertEqual(one(f, "CSP strength").severity, "low")
        self.assertEqual(one(f, "Referrer-Policy").value, "Header not sent")
        self.assertEqual(one(f, "Clickjacking protection").severity, "low")
        cookies = {c.value["name"]: c for c in by_title(f, "Cookie attributes")}
        self.assertEqual(cookies["session"].evidence["missing"], ["HttpOnly", "SameSite"])
        self.assertEqual(cookies["prefs"].evidence["missing"], [])
        self.assertEqual(one(f, "Disclosed by Server").severity, "low")
        self.assertEqual(one(f, "Disclosed by X-Powered-By").value, "PHP/7.4.3")
        self.assertEqual(one(f, "Generator meta tag").value, "WordPress 6.4.2")
        self.assertEqual(one(f, "Technologies identified").value, ["PHP", "WordPress"])
        self.assertEqual(one(f, "security.txt").value, ["mailto:security@example.org"])
        self.assertTrue(all(o.remediation for o in inv.observations()))

    def test_unreachable_site_is_a_failed_finding(self):
        with socket.create_server(("127.0.0.1", 0)) as closed:
            port = closed.getsockname()[1]
        engine = self.engine(http=self.client(retries=0))
        findings = engine.run(f"http://127.0.0.1:{port}/", modules=["web"], authorized=True).findings
        self.assertEqual(one(findings, "Page request").status, FAILED)


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class TlsPluginTests(EngineCase):
    def run_tls(self, server, host="127.0.0.1", trust=None):
        load_builtin()
        engine = self.engine(dns=FakeDns(), http_timeout=5.0)
        options = {"tls_context": trust} if trust else {}
        ctx = Context(config=engine.config, http=engine.http, dns=engine.dns, db=engine.db, providers=engine.providers,
                      log=engine.log, authorized=True, options=options)
        return REGISTRY["tls"].run(ctx, Target("domain", host, meta={"port": server.port}))

    def test_self_signed_certificate_is_untrusted_but_fully_described(self):
        server = TlsServer(self.tmp, ["127.0.0.1"])
        self.addCleanup(server.close)
        f = self.run_tls(server)
        trust = one(f, "Certificate trust")
        self.assertEqual(trust.severity, "high")
        self.assertIn("self-signed", trust.value.lower())
        self.assertEqual(one(f, "Hostname validation").severity, "info")
        self.assertTrue(one(f, "Issuer").evidence["self_issued"])
        self.assertEqual(one(f, "Public key").value, "ECDSA secp256r1 256")
        self.assertEqual(one(f, "Signature algorithm").value, "sha256")
        self.assertIn(one(f, "Certificate expiration").value["days_remaining"], (29, 30))
        self.assertEqual(one(f, "Certificate expiration").severity, "low")
        self.assertIn(one(f, "Negotiated connection").value["protocol"], ("TLSv1.2", "TLSv1.3"))
        self.assertEqual(one(f, "TLS 1.2").value, "Accepted")
        self.assertEqual(one(f, "TLS 1.3").value, "Accepted")
        for legacy in ("TLS 1.0", "TLS 1.1"):  # the server requires 1.2+, so legacy must never be "Accepted"
            self.assertNotEqual(one(f, legacy).value, "Accepted")

    def test_trusted_certificate_validates(self):
        server = TlsServer(self.tmp, ["127.0.0.1"], days_valid=400)
        self.addCleanup(server.close)
        trust = ssl.create_default_context(cafile=str(server.cert_path))
        f = self.run_tls(server, trust=trust)
        self.assertIn("Valid", one(f, "Certificate trust").value)
        self.assertEqual(one(f, "Certificate trust").severity, "info")
        self.assertEqual(one(f, "Certificate expiration").severity, "info")
        chain = by_title(f, "Certificate chain")[0]
        if chain.status == CONFIRMED:
            self.assertEqual(chain.evidence["length"], 1)

    def test_hostname_mismatch_and_expired_certificate(self):
        wrong = TlsServer(self.tmp, ["other.example"])
        self.addCleanup(wrong.close)
        f = self.run_tls(wrong)
        self.assertEqual(one(f, "Hostname validation").severity, "high")
        self.assertEqual(one(f, "Hostname validation").evidence["certificate_names"], ["other.example"])
        expired = TlsServer(self.tmp, ["127.0.0.1"], days_valid=-2, start_days_ago=30)
        self.addCleanup(expired.close)
        f = self.run_tls(expired, trust=ssl.create_default_context(cafile=str(expired.cert_path)))
        self.assertEqual(one(f, "Certificate expiration").severity, "high")
        self.assertLess(one(f, "Certificate expiration").value["days_remaining"], 0)
        self.assertIn("expired", one(f, "Certificate trust").value.lower())

    def test_weak_rsa_key_is_flagged(self):
        try:
            server = TlsServer(self.tmp, ["127.0.0.1"], weak=True,
                               key=rsa.generate_private_key(public_exponent=65537, key_size=1024))
        except ssl.SSLError as exc:
            self.skipTest(f"local OpenSSL refuses to serve a 1024-bit key: {exc}")
        self.addCleanup(server.close)
        f = self.run_tls(server)
        if by_title(f, "TLS connection"):
            self.skipTest(f"local OpenSSL refuses a 1024-bit peer key: {one(f, 'TLS connection').value}")
        self.assertEqual(one(f, "Public key").value, "RSA 1024")
        self.assertEqual(one(f, "Public key").severity, "high")

    def test_closed_port_is_a_failed_finding(self):
        with socket.create_server(("127.0.0.1", 0)) as closed:
            port = closed.getsockname()[1]

        class Dead:
            pass

        Dead.port = port
        f = self.run_tls(Dead)
        self.assertEqual([x.status for x in f], [FAILED])


if __name__ == "__main__":
    unittest.main()
