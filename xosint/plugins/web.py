"""Website Security: a non-destructive review of what a site sends to any visitor.

Only ordinary GET requests are made (the page, its plain-HTTP counterpart and
security.txt). Nothing is fuzzed, brute-forced or submitted.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..models import HEURISTIC, UNVERIFIED, Target
from ..net import HttpError
from . import Plugin, register

# (header, severity when missing, advice)
HEADERS = (
    ("Strict-Transport-Security", "medium", "Send Strict-Transport-Security: max-age=31536000; includeSubDomains."),
    ("Content-Security-Policy", "medium", "Define a Content-Security-Policy to limit script and frame sources."),
    ("X-Content-Type-Options", "low", "Send X-Content-Type-Options: nosniff."),
    ("Referrer-Policy", "low", "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter)."),
    ("Permissions-Policy", "low", "Send a Permissions-Policy that disables browser features you do not use."),
)
# (technology, where, pattern). Matched only against the response the server chose to send.
SIGNATURES = (
    ("WordPress", "body", r"/wp-(?:content|includes)/"), ("Drupal", "body", r"Drupal\.settings|/sites/default/files/"),
    ("Joomla", "body", r"/media/jui/|content=\"Joomla"), ("Shopify", "body", r"cdn\.shopify\.com"),
    ("Wix", "body", r"static\.wixstatic\.com"), ("Squarespace", "body", r"static1\.squarespace\.com"),
    ("Next.js", "body", r"/_next/static/"), ("Nuxt", "body", r"/_nuxt/"), ("Angular", "body", r"ng-version=\""),
    ("React", "body", r"data-reactroot|__REACT_DEVTOOLS"), ("jQuery", "body", r"jquery[.-][\d.]*(?:min\.)?js"),
    ("Bootstrap", "body", r"bootstrap[.-][\d.]*(?:min\.)?(?:css|js)"), ("Google Analytics", "body", r"googletagmanager\.com|google-analytics\.com"),
    ("Cloudflare", "header", r"(?im)^(?:server: cloudflare|cf-ray:)"), ("Amazon CloudFront", "header", r"(?im)^(?:x-amz-cf-id:|via: .*cloudfront)"),
    ("Fastly", "header", r"(?im)^x-served-by: cache-"), ("Akamai", "header", r"(?im)^(?:x-akamai|server: akamai)"),
    ("Vercel", "header", r"(?im)^(?:x-vercel-id:|server: vercel)"), ("Netlify", "header", r"(?im)^(?:x-nf-request-id:|server: netlify)"),
    ("GitHub Pages", "header", r"(?im)^server: github\.com"), ("PHP", "header", r"(?im)^x-powered-by: php"),
    ("ASP.NET", "header", r"(?im)^x-(?:powered-by: asp\.net|aspnet-version:)"), ("Express", "header", r"(?im)^x-powered-by: express"),
)


def parse_cookie(raw: str) -> dict:
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0]
    flags = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else True) for p in parts[1:] if p}
    return {"name": name, "secure": "secure" in flags, "httponly": "httponly" in flags,
            "samesite": str(flags.get("samesite", "")).lower() or None}


@register
class WebSecurity(Plugin):
    name = "web"
    title = "Website Security Analysis"
    description = "HTTPS enforcement, security headers, cookie attributes, exposed technologies and security.txt."
    accepts = ("domain", "url")
    active = True

    def targets(self, target):
        if target.type == "url":
            return [target]
        if target.type == "domain":
            return [Target("url", f"https://{target.value}/", meta={"scheme": "https", "host": target.value})]
        return []

    def run(self, ctx, target):
        url = target.value
        host, scheme = urlsplit(url).netloc, urlsplit(url).scheme
        try:
            resp = ctx.http.get(url, max_bytes=600_000)
        except HttpError as exc:
            return [self.failed("Page request", exc, category="http")]
        final = urlsplit(resp.url)
        out = [self.found("HTTP response", {"status": resp.status, "final_url": resp.url,
                                            "redirects": [f"{code} {u}" for code, u in resp.history]},
                          category="http", source="HTTP response", source_url=resp.url)]
        https = final.scheme == "https"
        if not https:
            out.append(self.found("HTTPS", "The page is served over unencrypted HTTP", category="transport", severity="high",
                                  source="HTTP response", remediation="Serve the site over HTTPS and redirect HTTP to it."))
        if scheme == "https" and not urlsplit(url).port:
            try:
                plain = ctx.http.get(f"http://{host}/", allow_redirects=False, max_bytes=2000, retries=0)
                location = plain.header("Location")
                if plain.status in (301, 302, 303, 307, 308) and location.lower().startswith("https://"):
                    out.append(self.found("HTTP to HTTPS redirect", f"{plain.status} to {location}", category="transport",
                                          source="HTTP response"))
                else:
                    out.append(self.found("HTTP to HTTPS redirect", f"Plain HTTP answered {plain.status} without redirecting to HTTPS",
                                          category="transport", severity="medium", source="HTTP response",
                                          remediation="Redirect every HTTP request to HTTPS with a 301."))
            except HttpError as exc:
                out.append(self.found("HTTP to HTTPS redirect", "Port 80 did not answer; only HTTPS is reachable",
                                      category="transport", source="HTTP response", evidence={"error": str(exc)[:160]}))

        for name, severity, advice in HEADERS:
            value = resp.header(name)
            if name == "Strict-Transport-Security" and not https:
                continue
            if value:
                out.append(self.found(name, value, category="headers", source="HTTP response"))
                if name == "Strict-Transport-Security":
                    age = re.search(r"max-age=(\d+)", value, re.I)
                    if not age or int(age.group(1)) < 15552000:
                        out.append(self.found("HSTS lifetime", "max-age is shorter than 180 days", category="headers",
                                              severity="low", source="HTTP response", remediation=advice))
                if name == "Content-Security-Policy" and re.search(r"'unsafe-inline'|'unsafe-eval'", value):
                    out.append(self.found("CSP strength", "Policy allows 'unsafe-inline' or 'unsafe-eval'", category="headers",
                                          severity="low", source="HTTP response",
                                          remediation="Replace unsafe-inline/unsafe-eval with nonces or hashes."))
            else:
                out.append(self.found(name, "Header not sent", category="headers", severity=severity, source="HTTP response",
                                      remediation=advice, evidence={"note": "A missing header is a hardening gap, not a confirmed vulnerability"}))
        csp = resp.header("Content-Security-Policy")
        if resp.header("X-Frame-Options") or "frame-ancestors" in csp.lower():
            out.append(self.found("Clickjacking protection", resp.header("X-Frame-Options") or "CSP frame-ancestors",
                                  category="headers", source="HTTP response"))
        else:
            out.append(self.found("Clickjacking protection", "Neither X-Frame-Options nor CSP frame-ancestors is sent",
                                  category="headers", severity="low", source="HTTP response",
                                  remediation="Send Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: SAMEORIGIN)."))

        for raw in resp.cookies:
            cookie = parse_cookie(raw)
            missing = [flag for flag, ok in (("Secure", cookie["secure"] or not https), ("HttpOnly", cookie["httponly"]),
                                             ("SameSite", bool(cookie["samesite"]))) if not ok]
            out.append(self.found("Cookie attributes", cookie, category="cookies", source="HTTP response",
                                  severity="low" if missing else "info",
                                  evidence={"missing": missing, "note": "HttpOnly is only needed for cookies scripts must not read"},
                                  remediation=f"Set {', '.join(missing)} on this cookie where its purpose allows." if missing else ""))
        if not resp.cookies:
            out.append(self.found("Cookies", "No cookies set on this response", category="cookies", source="HTTP response"))

        header_blob = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        for name in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator", "Via"):
            value = resp.header(name)
            if value:
                versioned = bool(re.search(r"\d+\.\d+", value)) and name != "Via"
                out.append(self.found(f"Disclosed by {name}", value, category="technology", source="HTTP response",
                                      severity="low" if versioned else "info",
                                      remediation="Remove version numbers from response headers." if versioned else ""))
        generator = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']{1,120})", resp.text, re.I)
        if generator:
            out.append(self.found("Generator meta tag", generator.group(1), category="technology", source="HTML"))
        techs = sorted({name for name, where, pattern in SIGNATURES
                        if re.search(pattern, header_blob if where == "header" else resp.text, 0 if where == "header" else re.I)})
        if techs:
            out.append(self.found("Technologies identified", techs, status=UNVERIFIED, confidence=HEURISTIC + 20,
                                  category="technology", source="response fingerprint",
                                  evidence={"method": "Signature match on public response headers and HTML"}))

        try:
            sec = ctx.http.get(f"{final.scheme}://{final.netloc}/.well-known/security.txt", max_bytes=20000, retries=0)
            if sec.status == 200 and re.search(r"(?im)^contact:", sec.text):
                contacts = re.findall(r"(?im)^contact:\s*(\S+)", sec.text)[:5]
                out.append(self.found("security.txt", contacts, category="disclosure", source="HTTP response", source_url=sec.url))
            else:
                out.append(self.found("security.txt", "No valid security.txt published", category="disclosure",
                                      source="HTTP response", remediation="Publish /.well-known/security.txt with a Contact field (RFC 9116)."))
        except HttpError as exc:
            out.append(self.failed("security.txt", exc, category="disclosure"))
        return out
