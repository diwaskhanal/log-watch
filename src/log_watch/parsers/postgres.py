"""PostgreSQL server logs in the usual text format.

Works with the default ``log_line_prefix`` ('%m [%p] ') and the one that Debian
and Ubuntu use. PostgreSQL does not write the address next to a failed login.
With ``log_connections = on`` it writes the address when a connection starts,
so the two lines are joined by their process number.
"""

from __future__ import annotations

import re
from collections import OrderedDict

from log_watch.events import (
    APP_ERROR,
    LOGIN_FAILED,
    LOGIN_OK,
    SQL_ERROR,
    UNKNOWN_USER,
    Event,
    Skip,
    clean_ip,
)
from log_watch.parsers.times import Clock

_LINE = re.compile(
    r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?) (\S+) \[(\d+)\] (?:\S* )?"
    r"(DEBUG\d?|LOG|INFO|NOTICE|WARNING|ERROR|FATAL|PANIC"
    r"|DETAIL|HINT|STATEMENT|CONTEXT|QUERY|LOCATION):  (.*)$"
)
_OFFSET = re.compile(r"^[+-]\d\d(?::?\d\d)?$")
_RECEIVED = re.compile(r"^connection received: host=(\S+)(?: port=\d+)?$")
_AUTHORIZED = re.compile(r"^connection authorized: user=(.*?)(?: database=.*)?$")
_FAILED = re.compile(r'^password authentication failed for user "(.*)"$')
_NO_ROLE = re.compile(r'^role "(.*)" does not exist$')
_REFUSED = re.compile(
    r'^(?:no pg_hba\.conf entry|pg_hba\.conf rejects connection) for host "([^"]*)", '
    r'user "(.*)", database "'
)
# Mistakes in the SQL text itself. Tools that look for SQL injection cause many of these.
_BAD_SQL = re.compile(
    r"^(?:syntax error at or near |unterminated quoted (?:string|identifier) at or near "
    r"|each UNION query must have the same number of columns|UNION types .* cannot be matched)"
)
_MAX_CONNECTIONS = 10_000


class PostgresParser:
    name = "postgres"

    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._started = False
        self._addresses: OrderedDict[str, str | None] = OrderedDict()  # process -> address

    def parse(self, line: str) -> Event | Skip:
        match = _LINE.match(line)
        if not match:
            # Long statements go on over several lines, each starting with a tab.
            return Skip.IGNORED if self._started and line.startswith("\t") else Skip.BROKEN
        when, zone, process, level, message = match.groups()
        if zone in ("UTC", "GMT", "Etc/UTC"):
            when += "+00:00"
        elif _OFFSET.match(zone):
            when += zone
        ts = self._clock.iso(when)
        if ts is None:
            return Skip.BROKEN
        self._started = True
        if level == "LOG":
            return self._log(ts, process, message, line)
        if level == "FATAL":
            return self._fatal(ts, process, message, line)
        if level == "ERROR" and _BAD_SQL.match(message):
            return Event(ts, SQL_ERROR, self.name, self._addresses.get(process), raw=line)
        if level in ("ERROR", "PANIC"):
            return Event(ts, APP_ERROR, self.name, raw=line)
        return Skip.IGNORED

    def _log(self, ts: float, process: str, message: str, line: str) -> Event | Skip:
        found = _RECEIVED.match(message)
        if found:
            self._addresses[process] = clean_ip(found[1])  # None for "[local]"
            self._addresses.move_to_end(process)
            if len(self._addresses) > _MAX_CONNECTIONS:
                self._addresses.popitem(last=False)
            return Skip.IGNORED
        found = _AUTHORIZED.match(message)
        if found:
            ip = self._addresses.get(process)
            return Event(ts, LOGIN_OK, self.name, ip, user=found[1], raw=line)
        return Skip.IGNORED

    def _fatal(self, ts: float, process: str, message: str, line: str) -> Event | Skip:
        ip = self._addresses.get(process)
        for pattern, kind in ((_FAILED, LOGIN_FAILED), (_NO_ROLE, UNKNOWN_USER)):
            found = pattern.match(message)
            if found:
                return Event(ts, kind, self.name, ip, user=found[1], raw=line)
        found = _REFUSED.match(message)
        if found:
            return Event(
                ts, LOGIN_FAILED, self.name, clean_ip(found[1]) or ip, user=found[2], raw=line
            )
        return Event(ts, APP_ERROR, self.name, raw=line)
