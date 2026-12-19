"""Secure adapters for optional external programs (subfinder, amass, exiftool).

The programs are never bundled. When one is installed it is run as a separate
process with an argument list (no shell), a timeout and a size-capped output,
and its output is parsed into the engine's normalized model.
"""
from __future__ import annotations

import json
import shutil
import subprocess

from .classify import valid_domain

TOOLS = {
    "subfinder": {"license": "MIT", "purpose": "passive subdomain discovery", "url": "https://github.com/projectdiscovery/subfinder"},
    "amass": {"license": "Apache-2.0", "purpose": "passive subdomain discovery", "url": "https://github.com/owasp-amass/amass"},
    "exiftool": {"license": "GPL-3.0-or-later / Artistic", "purpose": "file metadata extraction", "url": "https://exiftool.org"},
}
MAX_OUTPUT = 5_000_000


class ToolError(Exception):
    pass


def available(name: str) -> str | None:
    return shutil.which(name) if name in TOOLS else None


def inventory() -> dict:
    return {name: {"installed": bool(available(name)), **meta} for name, meta in TOOLS.items()}


def _run(args: list[str], timeout: float) -> str:
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout, check=False, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise ToolError(f"{args[0]} exceeded {timeout:.0f}s") from None
    except OSError as exc:
        raise ToolError(f"{args[0]} could not be started: {exc}") from None
    if proc.returncode != 0 and not proc.stdout:
        raise ToolError(f"{args[0]} exited with code {proc.returncode}")
    return proc.stdout[:MAX_OUTPUT].decode("utf-8", "replace")


def subfinder(domain: str, timeout: float = 120) -> list[str]:
    binary = available("subfinder")
    if not binary:
        raise ToolError("subfinder is not installed")
    domain = valid_domain(domain)
    return [line.strip().lower() for line in _run([binary, "-silent", "-d", domain], timeout).splitlines() if line.strip()]


def amass(domain: str, timeout: float = 180) -> list[str]:
    binary = available("amass")
    if not binary:
        raise ToolError("amass is not installed")
    domain = valid_domain(domain)
    lines = _run([binary, "enum", "-passive", "-nocolor", "-d", domain], timeout).splitlines()
    return [line.split()[0].strip().lower() for line in lines if line.strip()]


def exiftool(path: str, timeout: float = 30) -> dict:
    binary = available("exiftool")
    if not binary:
        raise ToolError("exiftool is not installed")
    # "--" stops option parsing so a file name can never be read as a flag.
    text = _run([binary, "-json", "-n", "-charset", "utf8", "--", path], timeout)
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        raise ToolError("exiftool returned unreadable output") from None
    return data[0] if isinstance(data, list) and data and isinstance(data[0], dict) else {}
