"""Join the parts: lines -> events -> alerts."""

from __future__ import annotations

import gzip
import heapq
import os
import sys
import zlib
from collections.abc import Iterable, Iterator
from datetime import UTC, tzinfo
from pathlib import Path

from log_watch.engine import Alert, Engine
from log_watch.events import Event, Skip
from log_watch.output.report import InputStats
from log_watch.parsers import FORMATS, make_parser
from log_watch.parsers.times import Clock
from log_watch.reader import iter_lines, open_log
from log_watch.text import clean


class Input:
    """One log: its place, its parser and its line counts."""

    def __init__(self, spec: str, zone: tzinfo = UTC, *, live: bool = False) -> None:
        kind, sep, path = spec.partition("=")
        if not (sep and kind in FORMATS):
            kind, path = "auto", spec
        self.path = path
        if live or path == "-":
            clock = Clock(zone)
        else:
            changed = os.stat(path).st_mtime
            clock = Clock(zone, lambda: changed)
        self._parser = make_parser(kind, clock)
        self.stats = InputStats("standard input" if path == "-" else clean(Path(path).name))

    def event(self, line: str) -> Event | None:
        """Count one line and turn it into an event, if it is one."""
        stats = self.stats
        stats.lines += 1
        if not line.strip():
            stats.ignored += 1
            return None
        result = self._parser.parse(line)
        if isinstance(result, Skip):
            if result is Skip.BROKEN:
                stats.broken += 1
            else:
                stats.ignored += 1
            return None
        stats.format = self._parser.name
        stats.events += 1
        stats.first = result.ts if stats.first is None else min(stats.first, result.ts)
        stats.last = result.ts if stats.last is None else max(stats.last, result.ts)
        result.file, result.line_no = stats.file, stats.lines
        return result

    def events(self) -> Iterator[Event]:
        """All events of a finished file (or of standard input until it closes)."""
        try:
            if self.path == "-":
                yield from self._events(iter_lines(sys.stdin.buffer))
            else:
                with open_log(self.path) as stream:
                    yield from self._events(iter_lines(stream))
        except (gzip.BadGzipFile, EOFError, zlib.error, OSError) as error:
            self.stats.error = f"reading stopped early: {clean(str(error))}"

    def _events(self, lines: Iterable[str]) -> Iterator[Event]:
        for line in lines:
            event = self.event(line)
            if event is not None:
                yield event


def scan(inputs: list[Input], engine: Engine) -> Iterator[Alert]:
    """Read all logs together in time order, without loading any of them fully."""
    for event in heapq.merge(*(item.events() for item in inputs), key=lambda event: event.ts):
        yield from engine.process(event)
