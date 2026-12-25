"""Odoo server logs.

The line layout and messages were checked against the source code in the
official ``odoo:19`` Docker image (``netsvc.py``, ``res_users.py``). Older
versions write the database name in the login message, so both are accepted.
Odoo always writes its times in UTC.
"""

from __future__ import annotations

import re

from log_watch.events import APP_ERROR, LOGIN_FAILED, LOGIN_OK, WEB_REQUEST, Event, Skip, clean_ip
from log_watch.parsers.times import Clock
from log_watch.parsers.web import split_request

_LINE = re.compile(
    r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3}) \d+ "
    r"(DEBUG|INFO|WARNING|ERROR|CRITICAL|RUNBOT) (\S+) ([\w.\-]+): (.*)$"
)
_COLOUR = re.compile(r"\x1b\[[0-9;]*m")
# Three numbers (or dashes) that Odoo adds at the end: queries, query time, other time.
_TIMING = re.compile(r" (?:- - -|\d+ \d+\.\d+ \d+\.\d+)(?: (?:-|r[ow](?:->rw)?))?$")
_LOGIN = re.compile(
    r"^Login (?P<result>failed|successful) for (?:db:\S+ )?login:(?P<user>.*) from (?P<ip>\S+)$"
)
_COOLDOWN = re.compile(r"^Login attempt ignored for (?P<ip>\S+) \(user (?P<user>.*)\) on ")
_REQUEST = re.compile(r'^(\S+) - - \[[^\]]*\] "(.*)" (\d{3}) \S+$')


class OdooParser:
    name = "odoo"

    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._started = False

    def parse(self, line: str) -> Event | Skip:
        plain = _COLOUR.sub("", line) if "\x1b" in line else line
        match = _LINE.match(plain)
        if not match:
            # Error details (tracebacks) follow on lines without a date.
            return Skip.IGNORED if self._started else Skip.BROKEN
        when, level, _database, logger, message = match.groups()
        ts = self._clock.iso(when + "+00:00")
        if ts is None:
            return Skip.BROKEN
        self._started = True
        message = _TIMING.sub("", message)

        if logger == "werkzeug":
            return self._request(ts, message, line)
        if logger.endswith(".res_users"):
            found = _LOGIN.match(message)
            if found:
                kind = LOGIN_FAILED if found["result"] == "failed" else LOGIN_OK
                return self._login(ts, kind, found, line)
            found = _COOLDOWN.match(message)
            if found:
                return self._login(ts, LOGIN_FAILED, found, line)
        if level in ("ERROR", "CRITICAL"):
            return Event(ts, APP_ERROR, self.name, path=logger, raw=line)
        return Skip.IGNORED

    def _login(self, ts: float, kind: str, found: re.Match[str], line: str) -> Event | Skip:
        ip = clean_ip(found["ip"])  # "n/a" for logins that did not come over the web
        if ip is None:
            return Skip.IGNORED
        return Event(ts, kind, self.name, ip, user=found["user"].strip("'\""), raw=line)

    def _request(self, ts: float, message: str, line: str) -> Event | Skip:
        found = _REQUEST.match(message)
        ip = clean_ip(found[1]) if found else None
        if not found or ip is None:
            return Skip.IGNORED
        method, path = split_request(found[2])
        return Event(
            ts, WEB_REQUEST, self.name, ip, method=method, path=path, status=int(found[3]), raw=line
        )
