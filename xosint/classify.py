"""Automatic input classification and validation."""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit

from .models import Target

TYPES = ("email", "username", "phone", "domain", "ip", "url", "hash", "file", "cve")
HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?=.{{1,253}}$)(?:{_LABEL}\.)+(?:[a-z]{{2,63}}|xn--[a-z0-9-]{{1,59}})")
_USERNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_PHONE = re.compile(r"\+[\d\s().-]{6,24}")


class InputError(ValueError):
    pass


def refang(text: str) -> str:
    """Undo common IOC defanging (hxxp://, example[.]com, user[at]host)."""
    text = re.sub(r"(?i)\bh(xx|XX)p(s?)://", r"http\2://", text)
    text = re.sub(r"(?i)\bhxxp(s?)\[:\]//", r"http\1://", text)
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", ".", text, flags=re.I)
    text = re.sub(r"\[:\]", ":", text)
    text = re.sub(r"\[at\]|\[@\]|\(at\)", "@", text, flags=re.I)
    return text


def valid_domain(text: str) -> str:
    text = text.strip().rstrip(".")
    try:
        text = text.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise InputError("Invalid domain name") from None
    if not _DOMAIN.fullmatch(text):
        raise InputError("Invalid domain name")
    return text


def valid_email(text: str) -> tuple[str, str]:
    local, sep, domain = text.strip().rpartition("@")
    if not sep or not local or len(local) > 64 or len(text) > 254:
        raise InputError("Invalid email syntax")
    if local.startswith(".") or local.endswith(".") or ".." in local:
        raise InputError("Invalid email syntax")
    if not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+", local):
        raise InputError("Invalid email syntax")
    return local, valid_domain(domain)


def _url(text: str) -> Target:
    parts = urlsplit(text)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise InputError("Only http and https URLs are supported")
    host = parts.hostname
    try:
        ipaddress.ip_address(host)
        host_type = "ip"
    except ValueError:
        host = valid_domain(host)
        host_type = "domain"
    try:
        port = parts.port
    except ValueError:
        raise InputError("Invalid URL port") from None
    return Target("url", text, meta={
        "scheme": parts.scheme.lower(), "host": host, "host_type": host_type,
        "port": port or (443 if parts.scheme.lower() == "https" else 80),
        "credentials": bool(parts.username or parts.password),
    })


def _build(kind: str, text: str) -> Target:
    if kind == "url":
        return _url(text if "://" in text else "https://" + text)
    if kind == "email":
        local, domain = valid_email(text)
        return Target("email", f"{local}@{domain}", meta={"local": local, "domain": domain})
    if kind == "ip":
        addr = ipaddress.ip_address(text.strip("[]"))
        return Target("ip", str(addr), meta={"version": addr.version})
    if kind == "phone":
        if not _PHONE.fullmatch(text):
            raise InputError("Phone numbers must be in international format, starting with +")
        return Target("phone", text)
    if kind == "hash":
        value = text.lower()
        if not re.fullmatch(r"[0-9a-f]+", value) or len(value) not in HASH_LENGTHS:
            raise InputError("Unsupported hash: expected MD5, SHA-1, SHA-256 or SHA-512 in hexadecimal")
        return Target("hash", value, meta={"algorithm": HASH_LENGTHS[len(value)]})
    if kind == "domain":
        return Target("domain", valid_domain(text))
    if kind == "file":
        path = Path(text).expanduser()
        if not path.is_file():
            raise InputError("File not found or not a regular file")
        return Target("file", str(path.resolve()))
    if kind == "cve":
        if not _CVE.fullmatch(text):
            raise InputError("Invalid CVE identifier")
        return Target("cve", text.upper())
    if kind == "username":
        if not _USERNAME.fullmatch(text):
            raise InputError("Invalid username: use 1-64 letters, digits, dot, underscore or hyphen")
        return Target("username", text)
    raise InputError(f"Unknown target type: {kind}")


def classify(raw: str, hint: str | None = None) -> Target:
    """Return a validated Target. `hint` forces a type instead of guessing."""
    text = (raw or "").strip()
    if not text or len(text) > 4096 or any(ord(ch) < 32 for ch in text):
        raise InputError("Empty or malformed input")
    if hint:
        if hint not in TYPES:
            raise InputError(f"Unknown target type: {hint}")
        try:
            target = _build(hint, text if hint == "file" else refang(text))
        except ValueError as exc:
            raise InputError(str(exc)) from None
        target.raw = raw
        return target

    try:
        if Path(text).expanduser().is_file():
            target = _build("file", text)
            target.raw = raw
            return target
    except (OSError, ValueError):
        pass
    text = refang(text)
    order: list[str] = []
    if _CVE.fullmatch(text):
        order.append("cve")
    if re.match(r"(?i)https?://", text):
        order.append("url")
    if "@" in text and "://" not in text:
        order.append("email")
    order.append("ip")
    if text.startswith("+"):
        order.append("phone")
    if re.fullmatch(r"[0-9a-fA-F]+", text) and len(text) in HASH_LENGTHS:
        order.append("hash")
    if "." in text and "/" not in text:
        order.append("domain")
    if "/" in text and "." in text.split("/")[0]:
        order.append("url")
    order.append("username")
    for kind in order:
        try:
            target = _build(kind, text)
        except ValueError:
            continue
        target.raw = raw
        return target
    raise InputError("Input not recognised as an email, username, phone, domain, IP, URL, hash, file or CVE")
