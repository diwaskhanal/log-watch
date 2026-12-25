"""Turn log lines into events."""

from __future__ import annotations

from typing import Protocol

from log_watch.events import Event, Skip
from log_watch.parsers.auth import AuthParser
from log_watch.parsers.odoo import OdooParser
from log_watch.parsers.times import Clock
from log_watch.parsers.web import WebParser

FORMATS = ("auto", "auth", "web", "odoo")


class Parser(Protocol):
    name: str

    def parse(self, line: str) -> Event | Skip: ...


class AutoParser:
    """Try each format until one understands a line, then stay with that one."""

    def __init__(self, clock: Clock) -> None:
        self.name = "unknown"
        self._choices: list[Parser] = [OdooParser(clock), WebParser(clock), AuthParser(clock)]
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
    if name == "auth":
        return AuthParser(clock)
    if name == "web":
        return WebParser(clock)
    if name == "odoo":
        return OdooParser(clock)
    raise ValueError(f"unknown log format {name!r}; choose from {', '.join(FORMATS)}")
