"""Caddy access logs, which are JSON with one object on each line.

The events count as "web" events, so every web rule works for Caddy too. Caddy
writes other messages to the same place; those are skipped.
"""

from __future__ import annotations

import json
from typing import Any

from log_watch.events import WEB_REQUEST, Event, Skip, clean_ip
from log_watch.parsers.times import Clock


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def _header(headers: object, name: str) -> str:
    values = headers.get(name) if isinstance(headers, dict) else None
    return _text(values[0]) if isinstance(values, list) and values else ""


class CaddyParser:
    name = "caddy"

    def __init__(self, clock: Clock) -> None:
        self._clock = clock

    def parse(self, line: str) -> Event | Skip:
        if not line.startswith("{"):
            return Skip.BROKEN
        try:
            data: Any = json.loads(line)
        except (ValueError, RecursionError):
            return Skip.BROKEN
        if not isinstance(data, dict) or not {"level", "ts", "msg"} <= data.keys():
            return Skip.BROKEN
        if not _text(data.get("logger")).startswith("http.log.access"):
            return Skip.IGNORED
        request, status = data.get("request"), data.get("status")
        ts = self._time(data["ts"])
        if ts is None or not isinstance(request, dict) or type(status) is not int:
            return Skip.BROKEN
        # client_ip knows about trusted proxies; older versions have only remote_ip.
        ip = clean_ip(_text(request.get("client_ip")) or _text(request.get("remote_ip")))
        if ip is None:
            return Skip.BROKEN
        headers = request.get("headers")
        return Event(
            ts,
            WEB_REQUEST,
            "web",
            ip,
            user=_text(data.get("user_id")) or None,
            method=_text(request.get("method")),
            path=_text(request.get("uri")),
            status=status,
            agent=_header(headers, "User-Agent"),
            referer=_header(headers, "Referer"),
            raw=line,
        )

    def _time(self, value: object) -> float | None:
        if isinstance(value, str):  # when Caddy is set to write readable times
            return self._clock.iso(value)
        if type(value) in (int, float) and 0 < value < 1e11:  # type: ignore[operator]
            return float(value)  # type: ignore[arg-type]
        return None
