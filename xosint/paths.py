"""Filesystem locations. Everything lives in the user's home; no root needed."""
from __future__ import annotations

import os
from pathlib import Path

APP = "x-osint-pro"
PACKAGE_DIR = Path(__file__).resolve().parent
DATA_FILES = PACKAGE_DIR / "data"


def _ensure(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def config_dir() -> Path:
    home = os.environ.get("XOSINT_HOME")
    if home:
        return _ensure(Path(home) / "config")
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return _ensure(Path(base) / APP)


def data_dir() -> Path:
    home = os.environ.get("XOSINT_HOME")
    if home:
        return _ensure(Path(home) / "data")
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return _ensure(Path(base) / APP)


def reports_dir() -> Path:
    return _ensure(data_dir() / "reports")


def write_private(path: Path, text: str) -> None:
    """Write a file readable only by the owner, replacing it atomically."""
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
