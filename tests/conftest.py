from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable, Iterable

import pytest

from log_watch.engine import Alert, Engine
from log_watch.events import Event
from log_watch.rules import load_rules

T0 = 1_796_000_000.0


@pytest.fixture
def run() -> Callable[..., list[Alert]]:
    """Give events to the built-in rules and return the alerts."""

    def _run(events: Iterable[Event], **options: object) -> list[Alert]:
        engine = Engine(load_rules(), **options)  # type: ignore[arg-type]
        return [alert for event in events for alert in engine.process(event)]

    return _run


def failed(offset: float, ip: str = "203.0.113.5", user: str = "root", **more: object) -> Event:
    return Event(T0 + offset, "login_failed", "auth", ip, user=user, raw="x", **more)  # type: ignore[arg-type]


def ok(offset: float, ip: str = "203.0.113.5", user: str = "root") -> Event:
    return Event(T0 + offset, "login_ok", "auth", ip, user=user, raw="ok line")


def web(
    offset: float, path: str, status: int = 200, ip: str = "203.0.113.5", **more: object
) -> Event:
    return Event(T0 + offset, "web_request", "web", ip, path=path, status=status, raw=path, **more)  # type: ignore[arg-type]


def run_with_closed_output(*args: str, **env: str) -> int:
    """Run log-watch with nobody left to read its output, as in "log-watch ... | head"."""
    reader, writer = os.pipe()
    os.close(reader)
    try:
        return subprocess.run(
            [sys.executable, "-u", "-m", "log_watch", *args],
            stdout=writer,
            stderr=subprocess.DEVNULL,
            env=os.environ | env,
            timeout=30,
            check=False,
        ).returncode
    finally:
        os.close(writer)
