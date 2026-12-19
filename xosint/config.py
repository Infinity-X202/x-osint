"""Validated settings and the API credential store."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from . import USER_AGENT, paths

# name: (default, minimum, maximum) for numbers, (default, choices) for enums.
SCHEMA: dict[str, tuple] = {
    "language": ("en", ("en", "it", "ur")),
    "theme": ("matrix", ("matrix", "neon", "ice")),
    "animations": (True,),
    "http_timeout": (12.0, 1.0, 120.0),
    "dns_timeout": (5.0, 1.0, 60.0),
    "module_timeout": (180.0, 5.0, 3600.0),
    "max_parallel": (8, 1, 64),
    "retries": (2, 0, 5),
    "rate_limit_per_host": (0.4, 0.0, 30.0),
    "cache_ttl": (3600, 0, 604800),
    "store_history": (True,),
    "retention_days": (0, 0, 3650),
    "username_max_sites": (200, 1, 100000),
    "username_workers": (16, 1, 64),
    "subdomain_validate_limit": (300, 0, 5000),
    "use_system_proxy": (False,),
    "credential_backend": ("file", ("file", "keyring")),
    "allow_user_plugins": (False,),
    "disabled_plugins": ([],),
    "dkim_selectors": ([],),
    "dns_fallback": (["1.1.1.1", "9.9.9.9"],),
    "yara_rules_dir": ("",),
    "taxii_servers": ([],),
    "user_agent": (USER_AGENT,),
}


class ConfigError(ValueError):
    pass


def _coerce(key: str, value: Any) -> Any:
    if key not in SCHEMA:
        raise ConfigError(f"Unknown setting: {key}")
    spec = SCHEMA[key]
    default = spec[0]
    if isinstance(default, bool):
        if isinstance(value, str):
            low = value.strip().lower()
            if low in ("1", "true", "yes", "on", "y", "si"):
                return True
            if low in ("0", "false", "no", "off", "n"):
                return False
            raise ConfigError(f"{key} must be true or false")
        return bool(value)
    if isinstance(default, (int, float)):
        try:
            number = type(default)(value)
        except (TypeError, ValueError):
            raise ConfigError(f"{key} must be a number") from None
        if not spec[1] <= number <= spec[2]:
            raise ConfigError(f"{key} must be between {spec[1]} and {spec[2]}")
        return number
    if isinstance(default, list):
        if isinstance(value, str):
            value = [item.strip() for item in value.split(",") if item.strip()]
        if not isinstance(value, list):
            raise ConfigError(f"{key} must be a list")
        return value
    value = str(value)
    if len(spec) > 1 and value not in spec[1]:
        raise ConfigError(f"{key} must be one of: {', '.join(spec[1])}")
    return value


class Config:
    def __init__(self, path: Path | None = None, load: bool = True):
        self.path = path or (paths.config_dir() / "config.json")
        self.values: dict[str, Any] = {k: (list(v[0]) if isinstance(v[0], list) else v[0]) for k, v in SCHEMA.items()}
        self.warnings: list[str] = []
        if load and self.path.exists():
            try:
                stored = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                self.warnings.append(f"Settings file unreadable, using defaults: {exc}")
                stored = {}
            for key, value in (stored.items() if isinstance(stored, dict) else []):
                try:
                    self.values[key] = _coerce(key, value)
                except ConfigError as exc:
                    self.warnings.append(str(exc))

    def __getattr__(self, key: str) -> Any:
        try:
            return self.__dict__["values"][key]
        except KeyError:
            raise AttributeError(key) from None

    def set(self, key: str, value: Any) -> None:
        self.values[key] = _coerce(key, value)

    def save(self) -> None:
        paths.write_private(self.path, json.dumps(self.values, indent=2))


PROVIDER_KEYS = (
    "virustotal", "shodan", "censys", "abuseipdb", "otx", "greynoise",
    "ipinfo", "securitytrails", "urlscan", "abusech",
)
_NAME = re.compile(r"^[a-z0-9_:.-]{1,64}$")


class CredentialStore:
    """API keys. Environment variables win, then the OS keyring or a 0600 file.

    The file backend is protected by file permissions only; it is not encrypted.
    """

    def __init__(self, path: Path | None = None, backend: str = "file"):
        self.path = path or (paths.config_dir() / "credentials.json")
        self.backend = backend
        self._file: dict[str, str] = {}
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                self._file = {k: str(v) for k, v in data.items() if isinstance(k, str)}
            except (OSError, json.JSONDecodeError):
                self._file = {}

    @staticmethod
    def env_name(name: str) -> str:
        return "XOSINT_KEY_" + re.sub(r"[^A-Z0-9]", "_", name.upper())

    def _keyring(self):
        if self.backend != "keyring":
            return None
        try:
            import keyring
            return keyring
        except Exception:
            return None

    def get(self, name: str) -> str | None:
        value = os.environ.get(self.env_name(name))
        if value:
            return value.strip()
        ring = self._keyring()
        if ring is not None:
            try:
                value = ring.get_password(paths.APP, name)
            except Exception:
                value = None
            if value:
                return value
        return self._file.get(name) or None

    def source(self, name: str) -> str:
        if os.environ.get(self.env_name(name)):
            return "environment"
        ring = self._keyring()
        if ring is not None:
            try:
                if ring.get_password(paths.APP, name):
                    return "keyring"
            except Exception:
                pass
        return "file" if self._file.get(name) else "none"

    def set(self, name: str, value: str) -> str:
        if not _NAME.match(name):
            raise ConfigError("Invalid credential name")
        value = value.strip()
        if not value or len(value) > 512 or any(ch.isspace() for ch in value):
            raise ConfigError("Credential must be a single non-empty token")
        ring = self._keyring()
        if ring is not None:
            try:
                ring.set_password(paths.APP, name, value)
                return "keyring"
            except Exception:
                pass
        self._file[name] = value
        paths.write_private(self.path, json.dumps(self._file, indent=2))
        return "file"

    def delete(self, name: str) -> None:
        ring = self._keyring()
        if ring is not None:
            try:
                ring.delete_password(paths.APP, name)
            except Exception:
                pass
        if self._file.pop(name, None) is not None:
            paths.write_private(self.path, json.dumps(self._file, indent=2))

    def secrets(self) -> list[str]:
        found = set(self._file.values())
        for key, value in os.environ.items():
            if key.startswith("XOSINT_KEY_") and value:
                found.add(value.strip())
        ring = self._keyring()
        if ring is not None:
            for name in PROVIDER_KEYS:
                try:
                    value = ring.get_password(paths.APP, name)
                except Exception:
                    value = None
                if value:
                    found.add(value)
        return sorted((s for s in found if len(s) >= 4), key=len, reverse=True)

    def redact(self, text: Any) -> str:
        text = str(text)
        for secret in self.secrets():
            text = text.replace(secret, "[REDACTED]")
        return re.sub(r"(?i)\b(key|token|apikey|api_key)=([^&\s'\"]+)", r"\1=[REDACTED]", text)
