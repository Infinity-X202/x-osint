"""Shared test doubles. Anything built on these is a SIMULATED test: no real network."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from xosint.config import Config, CredentialStore
from xosint.db import Database
from xosint.engine import Engine
from xosint.log import get_logger
from xosint.net import DnsAnswer, HttpError, Response


class FakeHttp:
    """Answers requests from a route table: [(url substring, reply), ...].

    A reply is a Response, a dict/list (sent as JSON with status 200), an
    exception to raise, or a callable(method, url, kwargs).
    """

    def __init__(self, routes=()):
        self.routes = list(routes)
        self.calls: list[tuple] = []

    def set_rate(self, host, interval):
        pass

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        for match, reply in self.routes:
            if match in url:
                if callable(reply):
                    reply = reply(method, url, kwargs)
                if isinstance(reply, Exception):
                    raise reply
                if isinstance(reply, (dict, list)):
                    return Response(200, url, text=json.dumps(reply))
                reply.url = reply.url or url
                return reply
        return Response(404, url, text="not found")


class FakeDns:
    """Answers from {(name, type): [records]}; everything else is 'no such record'."""

    def __init__(self, table=None, default="nodata"):
        self.table = {(k[0].lower(), k[1]): v for k, v in (table or {}).items()}
        self.default = default
        self.queries: list[tuple] = []

    def query(self, name, rtype):
        key = (name.lower().rstrip("."), rtype.upper())
        self.queries.append(key)
        value = self.table.get(key)
        if value is None:
            return DnsAnswer(self.default)
        if isinstance(value, DnsAnswer):
            return value
        return DnsAnswer("ok", list(value))


class EngineCase(unittest.TestCase):
    """Gives each test an isolated home directory, database and credential store."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="xosint-test-"))
        self._old_home = os.environ.get("XOSINT_HOME")
        os.environ["XOSINT_HOME"] = str(self.tmp / "home")
        for name in [k for k in os.environ if k.startswith("XOSINT_KEY_")]:
            os.environ.pop(name)
        self.engines: list[Engine] = []

    def tearDown(self):
        for engine in self.engines:
            for handler in list(engine.log.handlers):
                handler.close()
                engine.log.removeHandler(handler)
            engine.db.close()
        if self._old_home is None:
            os.environ.pop("XOSINT_HOME", None)
        else:
            os.environ["XOSINT_HOME"] = self._old_home
        shutil.rmtree(self.tmp, ignore_errors=True)

    def engine(self, http=None, dns=None, **settings) -> Engine:
        config = Config(path=self.tmp / "config.json", load=False)
        config.values.update(settings)
        config.values.setdefault("rate_limit_per_host", 0.0)
        config.values["rate_limit_per_host"] = settings.get("rate_limit_per_host", 0.0)
        creds = CredentialStore(path=self.tmp / "credentials.json")
        engine = Engine(config=config, db=Database(self.tmp / f"db-{len(self.engines)}.sqlite"), creds=creds,
                        http=http if http is not None else FakeHttp(), dns=dns if dns is not None else FakeDns(),
                        logger=get_logger(self.tmp, creds.redact))
        if http is not None and hasattr(http, "routes"):
            engine.providers.http = http
        self.engines.append(engine)
        return engine


def by_title(findings, title):
    return [f for f in findings if f.title == title]


def one(findings, title):
    matches = by_title(findings, title)
    if len(matches) != 1:
        raise AssertionError(f"expected exactly one '{title}', found {len(matches)}: {[f.title for f in findings]}")
    return matches[0]


__all__ = ["EngineCase", "FakeDns", "FakeHttp", "HttpError", "Response", "by_title", "one"]
