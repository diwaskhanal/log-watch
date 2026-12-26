"""Turn log lines into events."""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

from log_watch.events import Event, Skip
from log_watch.parsers.auth import AuthParser
from log_watch.parsers.caddy import CaddyParser
from log_watch.parsers.nginx_error import NginxErrorParser
from log_watch.parsers.odoo import OdooParser
from log_watch.parsers.postgres import PostgresParser
from log_watch.parsers.times import Clock
from log_watch.parsers.web import WebParser


class Parser(Protocol):
    name: str

    def parse(self, line: str) -> Event | Skip: ...


# The order matters only for "auto": the most particular formats come first.
_PARSERS: dict[str, Callable[[Clock], Parser]] = {
    "odoo": OdooParser,
    "postgres": PostgresParser,
    "nginx-error": NginxErrorParser,
    "caddy": CaddyParser,
    "web": WebParser,
    "auth": AuthParser,
}
FORMATS = ("auto", *_PARSERS)


class AutoParser:
    """Try each format until one understands a line, then stay with that one."""

    def __init__(self, clock: Clock) -> None:
        self.name = "unknown"
        self._choices: list[Parser] = [make(clock) for make in _PARSERS.values()]
        self._chosen: Parser | None = None

    def parse(self, line: str) -> Event | Skip:
        if self._chosen is not None:
            return self._chosen.parse(line)
        for parser in self._choices:
            result = parser.parse(line)
            if result is not Skip.BROKEN:
                self._chosen = parser
                self.name = parser.name
                return result
        return Skip.BROKEN


def make_parser(name: str, clock: Clock) -> Parser:
    if name == "auto":
        return AutoParser(clock)
    if name in _PARSERS:
        return _PARSERS[name](clock)
    raise ValueError(f"unknown log format {name!r}; choose from {', '.join(FORMATS)}")
