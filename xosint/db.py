"""SQLite storage: investigations, cache, provider state, file baselines."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .models import Investigation

# Ordered, append-only. PRAGMA user_version records the last one applied.
MIGRATIONS: list[str] = [
    """
    CREATE TABLE investigations (
        id TEXT PRIMARY KEY, target TEXT NOT NULL, target_type TEXT NOT NULL,
        started_at TEXT NOT NULL, finished_at TEXT, authorized INTEGER NOT NULL DEFAULT 0,
        version TEXT, document TEXT NOT NULL
    );
    CREATE TABLE findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        module TEXT, category TEXT, title TEXT, status TEXT, severity TEXT,
        confidence INTEGER, source TEXT, value TEXT
    );
    CREATE INDEX idx_findings_investigation ON findings(investigation_id);
    CREATE TABLE cache (key TEXT PRIMARY KEY, value TEXT NOT NULL, expires_at REAL NOT NULL);
    """,
    """
    CREATE TABLE provider_status (
        name TEXT PRIMARY KEY, state TEXT NOT NULL, detail TEXT, updated_at TEXT NOT NULL
    );
    CREATE TABLE file_baselines (
        path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER, seen_at TEXT NOT NULL
    );
    CREATE INDEX idx_investigations_started ON investigations(started_at);
    """,
]


class Database:
    def __init__(self, path: Path | str):
        self.path = str(path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        try:
            self.migrate()
        except Exception:
            self._conn.close()
            raise

    def schema_version(self) -> int:
        return self._conn.execute("PRAGMA user_version").fetchone()[0]

    def migrate(self) -> int:
        with self._lock:
            current = self.schema_version()
            if current > len(MIGRATIONS):
                raise RuntimeError(
                    f"Database schema {current} is newer than this version supports ({len(MIGRATIONS)}). Update X OSINT PRO."
                )
            for number in range(current, len(MIGRATIONS)):
                try:
                    self._conn.executescript("BEGIN;" + MIGRATIONS[number] + f"PRAGMA user_version = {number + 1}; COMMIT;")
                except sqlite3.Error:
                    self._conn.execute("ROLLBACK") if self._conn.in_transaction else None
                    raise
            return self.schema_version()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # cache ---------------------------------------------------------------
    def cache_get(self, key: str):
        with self._lock:
            row = self._conn.execute("SELECT value, expires_at FROM cache WHERE key = ?", (key,)).fetchone()
        if row is None or row["expires_at"] < time.time():
            return None
        return json.loads(row["value"])

    def cache_set(self, key: str, value, ttl: float) -> None:
        if ttl <= 0:
            return
        with self._lock, self._conn:
            self._conn.execute("INSERT OR REPLACE INTO cache VALUES (?, ?, ?)", (key, json.dumps(value), time.time() + ttl))

    def cache_clear(self, expired_only: bool = False) -> int:
        with self._lock, self._conn:
            if expired_only:
                cur = self._conn.execute("DELETE FROM cache WHERE expires_at < ?", (time.time(),))
            else:
                cur = self._conn.execute("DELETE FROM cache")
            return cur.rowcount

    # investigations ------------------------------------------------------
    def save_investigation(self, inv: Investigation) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM investigations WHERE id = ?", (inv.id,))
            self._conn.execute(
                "INSERT INTO investigations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (inv.id, inv.target, inv.target_type, inv.started_at, inv.finished_at, int(inv.authorized),
                 inv.version, json.dumps(inv.to_dict(), default=str)),
            )
            self._conn.executemany(
                "INSERT INTO findings (investigation_id, module, category, title, status, severity, confidence, source, value)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(inv.id, f.module, f.category, f.title, f.status, f.severity, f.confidence, f.source,
                  json.dumps(f.value, default=str)) for f in inv.findings],
            )

    def list_investigations(self, limit: int = 50, search: str = "") -> list[dict]:
        sql = "SELECT id, target, target_type, started_at, finished_at, authorized FROM investigations"
        args: tuple = ()
        if search:
            sql += " WHERE target LIKE ? OR id LIKE ?"
            args = (f"%{search}%", f"%{search}%")
        sql += " ORDER BY started_at DESC LIMIT ?"
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, args + (int(limit),))]

    def load_investigation(self, inv_id: str) -> Investigation | None:
        with self._lock:
            row = self._conn.execute("SELECT document FROM investigations WHERE id = ?", (inv_id,)).fetchone()
        return Investigation.from_dict(json.loads(row["document"])) if row else None

    def purge(self, older_than_days: int | None = None) -> int:
        with self._lock, self._conn:
            if older_than_days is None:
                cur = self._conn.execute("DELETE FROM investigations")
                self._conn.execute("DELETE FROM file_baselines")
            else:
                cutoff = (datetime.now(timezone.utc) - timedelta(days=older_than_days)).isoformat(timespec="seconds")
                cur = self._conn.execute("DELETE FROM investigations WHERE started_at < ?", (cutoff,))
            return cur.rowcount

    # provider state ------------------------------------------------------
    def set_provider_state(self, name: str, state: str, detail: str = "") -> None:
        stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._lock, self._conn:
            self._conn.execute("INSERT OR REPLACE INTO provider_status VALUES (?, ?, ?, ?)", (name, state, detail, stamp))

    def provider_states(self) -> dict[str, dict]:
        with self._lock:
            return {r["name"]: dict(r) for r in self._conn.execute("SELECT * FROM provider_status")}

    # file integrity ------------------------------------------------------
    def file_baseline(self, path: str) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM file_baselines WHERE path = ?", (path,)).fetchone()
        return dict(row) if row else None

    def set_file_baseline(self, path: str, sha256: str, size: int) -> None:
        stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._lock, self._conn:
            self._conn.execute("INSERT OR REPLACE INTO file_baselines VALUES (?, ?, ?, ?)", (path, sha256, size, stamp))
