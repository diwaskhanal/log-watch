"""nginx and Apache access logs in the "common" and "combined" formats."""

from __future__ import annotations

import re

from log_watch.events import WEB_REQUEST, Event, Skip, clean_ip
from log_watch.parsers.times import Clock

# Text in quotes that may hold \" inside. Written this way because it is much faster.
_QUOTED = r'"([^"\\]*(?:\\.[^"\\]*)*)"'
_LINE = re.compile(
    r"^(?:[^\s:]+:\d+ )?(\S+) \S+ (.*?) ?"
    r"\[(\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] "
    + _QUOTED
    + r" (\d{3}) (?:\d+|-)(?: "
    + _QUOTED
    + " "
    + _QUOTED
    + r")?(?:\s.*)?$"
)


def split_request(request: str) -> tuple[str, str]:
    """Split "GET /path HTTP/1.1". Junk requests are kept whole as the path."""
    method, _, rest = request.partition(" ")
    if not (method.isalpha() and method.isupper() and rest):
        return "-", request
    path, _, version = rest.rpartition(" ")
    if path and version.startswith("HTTP/"):
        return method, path
    return method, rest


class WebParser:
    name = "web"

    def __init__(self, clock: Clock) -> None:
        self._clock = clock

    def parse(self, line: str) -> Event | Skip:
        match = _LINE.match(line)
        if not match:
            return Skip.BROKEN
        address, user, when, request, status, referer, agent = match.groups()
        ip = clean_ip(address)
        ts = self._clock.web(when)
        if ip is None or ts is None:
            return Skip.BROKEN
        method, path = split_request(request)
        return Event(
            ts,
            WEB_REQUEST,
            self.name,
            ip,
            user=None if user in ("-", "") else user,
            method=method,
            path=path,
            status=int(status),
            agent=agent or "",
            referer=referer or "",
            raw=line,
        )
