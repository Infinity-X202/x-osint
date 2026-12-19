"""SSL/TLS Intelligence: certificate validation, chain, hostname match and protocol support."""
from __future__ import annotations

import fnmatch
import hashlib
import socket
import ssl
import warnings
from datetime import datetime, timezone

from ..models import HEURISTIC, UNVERIFIED, Target
from . import Plugin, register

PROTOCOLS = (("TLS 1.0", "TLSv1", "HAS_TLSv1"), ("TLS 1.1", "TLSv1_1", "HAS_TLSv1_1"),
             ("TLS 1.2", "TLSv1_2", "HAS_TLSv1_2"), ("TLS 1.3", "TLSv1_3", "HAS_TLSv1_3"))


def _connect(host: str, port: int, timeout: float, context: ssl.SSLContext):
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        # For an IP literal the ssl module sends no SNI but still checks the certificate's IP SANs.
        return context.wrap_socket(raw, server_hostname=host)
    except Exception:
        raw.close()
        raise


def trust_store() -> ssl.SSLContext:
    """System roots plus the Mozilla bundle, so a sparse local store is not mistaken for a bad server."""
    context = ssl.create_default_context()
    try:
        import certifi
        context.load_verify_locations(certifi.where())
    except Exception:
        pass
    return context


def _chain_der(sock, verified: bool) -> list[bytes]:
    """Certificates the server presented (Python 3.13+); empty when unsupported."""
    try:
        import _ssl
        getter = sock.get_verified_chain if verified else sock.get_unverified_chain
        return [c if isinstance(c, bytes) else c.public_bytes(_ssl.ENCODING_DER) for c in getter()]
    except Exception:
        return []


def describe(der: bytes) -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa

    cert = x509.load_der_x509_certificate(der)
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        key_desc = ("RSA", key.key_size)
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_desc = (f"ECDSA {key.curve.name}", key.key_size)
    elif isinstance(key, dsa.DSAPublicKey):
        key_desc = ("DSA", key.key_size)
    else:
        key_desc = (type(key).__name__.replace("PublicKey", "").lstrip("_"), None)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = san.get_values_for_type(x509.DNSName) + [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        names = []
    algo = cert.signature_hash_algorithm
    return {
        "subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
        "not_before": cert.not_valid_before_utc.isoformat(), "not_after": cert.not_valid_after_utc.isoformat(),
        "serial": format(cert.serial_number, "x"), "signature_hash": algo.name if algo else "none",
        "key_type": key_desc[0], "key_bits": key_desc[1], "names": names,
        "sha256_fingerprint": hashlib.sha256(der).hexdigest(), "self_issued": cert.subject == cert.issuer,
    }


def name_matches(host: str, names: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for name in names:
        name = name.lower()
        if name == host:
            return True
        if name.startswith("*.") and host.count(".") == name.count(".") and fnmatch.fnmatchcase(host, name):
            return True
    return False


@register
class TlsIntel(Plugin):
    name = "tls"
    title = "SSL Certificate Intelligence"
    description = "Trust validation, expiry, issuer, presented chain, hostname match, key strength and TLS versions."
    accepts = ("domain",)
    active = True

    def targets(self, target):
        if target.type == "domain":
            return [Target("domain", target.value, meta={"port": 443})]
        if target.type == "url" and target.meta.get("scheme") == "https":
            return [Target("domain", target.meta["host"], meta={"port": target.meta.get("port", 443)})]
        return []

    def run(self, ctx, target):
        host, port = target.value, int(target.meta.get("port", 443))
        timeout = ctx.config.http_timeout
        endpoint = f"{host}:{port}"
        src = "TLS handshake"
        trust_error, verified, der, chain, negotiated = "", False, None, [], {}
        trust_context = ctx.options.get("tls_context") or trust_store()
        try:
            with _connect(host, port, timeout, trust_context) as sock:
                verified, der = True, sock.getpeercert(True)
                chain = _chain_der(sock, True)
                negotiated = {"protocol": sock.version(), "cipher": sock.cipher()[0], "bits": sock.cipher()[2]}
        except ssl.SSLCertVerificationError as exc:
            trust_error = exc.verify_message or str(exc)
            if exc.verify_code in (20, 21):  # issuer not found: usually a missing intermediate on the server
                trust_error += " (the server may not be sending its intermediate certificates, or the issuing root is not publicly trusted)"
        except (OSError, ssl.SSLError) as exc:
            return [self.failed("TLS connection", f"{type(exc).__name__}: {exc}", category="tls", source=src, subject=endpoint)]
        if der is None:
            loose = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            loose.check_hostname, loose.verify_mode = False, ssl.CERT_NONE
            try:
                with _connect(host, port, timeout, loose) as sock:
                    der = sock.getpeercert(True)
                    chain = _chain_der(sock, False)
                    negotiated = {"protocol": sock.version(), "cipher": sock.cipher()[0], "bits": sock.cipher()[2]}
            except (OSError, ssl.SSLError) as exc:
                return [self.failed("TLS connection", f"{type(exc).__name__}: {exc}", category="tls", source=src, subject=endpoint)]

        def f(title, value, **kw):
            kw.setdefault("category", "certificate")
            return self.found(title, value, source=src, subject=endpoint, **kw)

        leaf = describe(der)
        out = [f("Negotiated connection", negotiated, category="tls")]
        if verified:
            out.append(f("Certificate trust", "Valid: chains to a trusted root and matches the hostname"))
        else:
            out.append(f("Certificate trust", f"Not trusted: {trust_error}", severity="high",
                         remediation="Install a certificate from a publicly trusted CA that covers this hostname, "
                                     "including the intermediate certificates."))
        matches = name_matches(host, leaf["names"])
        out.append(f("Hostname validation", "Certificate covers this hostname" if matches else
                     "Certificate does not list this hostname", severity="info" if matches else "high",
                     evidence={"certificate_names": leaf["names"][:50]},
                     remediation="" if matches else "Reissue the certificate with this hostname in the Subject Alternative Name."))
        out.append(f("Certificate", {k: leaf[k] for k in ("subject", "issuer", "serial", "sha256_fingerprint")}))
        out.append(f("Issuer", leaf["issuer"], evidence={"self_issued": leaf["self_issued"]}))
        expires = datetime.fromisoformat(leaf["not_after"])
        days = (expires - datetime.now(timezone.utc)).days
        severity = "high" if days < 0 else "medium" if days < 15 else "low" if days < 30 else "info"
        out.append(f("Certificate expiration", {"not_before": leaf["not_before"], "not_after": leaf["not_after"],
                                                "days_remaining": days}, severity=severity,
                     remediation="Renew the certificate and automate renewal." if days < 30 else ""))
        weak_key = leaf["key_type"] in ("RSA", "DSA") and (leaf["key_bits"] or 0) < 2048
        out.append(f("Public key", f"{leaf['key_type']} {leaf['key_bits'] or ''}".strip(), severity="high" if weak_key else "info",
                     remediation="Reissue with an RSA key of at least 2048 bits or an ECDSA P-256 key." if weak_key else ""))
        weak_hash = leaf["signature_hash"] in ("md5", "sha1")
        out.append(f("Signature algorithm", leaf["signature_hash"], severity="high" if weak_hash else "info",
                     remediation="Reissue the certificate with a SHA-256 signature." if weak_hash else ""))
        if chain:
            links = []
            for item in chain:
                try:
                    info = describe(item)
                    links.append({"subject": info["subject"], "issuer": info["issuer"], "not_after": info["not_after"]})
                except Exception:
                    links.append({"subject": "unparseable certificate"})
            out.append(f("Certificate chain", links, evidence={"length": len(links), "validated": verified}))
        else:
            out.append(self.unavailable("Certificate chain", "Chain inspection needs Python 3.13 or newer", category="certificate",
                                        subject=endpoint))

        offered = {}
        for label, version, flag in PROTOCOLS:
            if not getattr(ssl, flag, False):
                out.append(self.unavailable(label, "The local OpenSSL build cannot speak this version, so it was not tested",
                                            category="tls", subject=endpoint))
                continue
            probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            probe.check_hostname, probe.verify_mode = False, ssl.CERT_NONE
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    try:
                        probe.set_ciphers("ALL:@SECLEVEL=0")
                    except ssl.SSLError:
                        pass
                    probe.minimum_version = probe.maximum_version = getattr(ssl.TLSVersion, version)
                with _connect(host, port, timeout, probe) as sock:
                    offered[label] = sock.version() == version.replace("_", ".")
            except ssl.SSLError:
                offered[label] = False
            except (OSError, ValueError) as exc:
                out.append(self.failed(label, f"{type(exc).__name__}: {exc}", category="tls", source=src, subject=endpoint))
        for label, accepted in offered.items():
            legacy = label in ("TLS 1.0", "TLS 1.1")
            if accepted:
                out.append(f(label, "Accepted", category="tls", severity="medium" if legacy else "info",
                             remediation="Disable TLS 1.0 and 1.1; they are deprecated (RFC 8996)." if legacy else ""))
            else:
                # A refusal can also come from local policy, so legacy refusals are reported as unverified.
                out.append(f(label, "Not accepted", category="tls", status=UNVERIFIED if legacy else "confirmed",
                             confidence=HEURISTIC + 30 if legacy else 90))
        if offered and not offered.get("TLS 1.2") and not offered.get("TLS 1.3"):
            out.append(f("Modern TLS support", "Neither TLS 1.2 nor TLS 1.3 was accepted", category="tls", severity="high",
                         remediation="Enable TLS 1.2 and TLS 1.3 on the server."))
        elif offered.get("TLS 1.3") is False:
            out.append(f("Modern TLS support", "TLS 1.3 is not enabled", category="tls", severity="low",
                         remediation="Enable TLS 1.3 for better performance and forward secrecy."))
        return out
