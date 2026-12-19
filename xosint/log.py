"""Structured JSON-lines logging with secret redaction."""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Callable


class JsonFormatter(logging.Formatter):
    def __init__(self, redact: Callable[[str], str]):
        super().__init__()
        self.redact = redact

    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "time": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "event": self.redact(record.getMessage()),
        }
        extra = getattr(record, "data", None)
        if isinstance(extra, dict):
            entry.update({k: self.redact(v) if isinstance(v, str) else v for k, v in extra.items()})
        if record.exc_info:
            entry["exception"] = self.redact(self.formatException(record.exc_info))
        return json.dumps(entry, default=str, ensure_ascii=False)


def get_logger(directory: Path | None, redact: Callable[[str], str] = str) -> logging.Logger:
    logger = logging.getLogger(f"xosint.{id(redact)}.{directory}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if logger.handlers:
        return logger
    if directory is None:
        logger.addHandler(logging.NullHandler())
        return logger
    handler = RotatingFileHandler(Path(directory) / "x-osint.log", maxBytes=2_000_000, backupCount=3, encoding="utf-8")
    handler.setFormatter(JsonFormatter(redact))
    logger.addHandler(handler)
    return logger


def event(logger: logging.Logger, message: str, level: int = logging.INFO, **data) -> None:
    logger.log(level, message, extra={"data": data})
