"""Read the date styles used in server logs."""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, tzinfo
from functools import lru_cache

_NAMES = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
MONTHS = {name: number for number, name in enumerate(_NAMES, start=1)}


class Clock:
    """Holds what a log line does not say: its time zone, and sometimes its year.

    Old-style syslog lines have no year. We pick the latest year that does not
    put the line in the future, compared with ``now`` (for a finished file, the
    time the file was last changed).
    """

    def __init__(self, zone: tzinfo = UTC, now: Callable[[], float] = time.time) -> None:
        self.zone = zone
        self._now = now
        # Many lines share the same second, so remember recent answers.
        self.iso = lru_cache(maxsize=1024)(self._iso)
        self.web = lru_cache(maxsize=1024)(self._web)
        self._yearless = lru_cache(maxsize=1024)(self._yearless_uncached)

    def _iso(self, text: str) -> float | None:
        try:
            moment = datetime.fromisoformat(text.replace(",", "."))
        except ValueError:
            return None
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=self.zone)
        return moment.timestamp()

    def _web(self, text: str) -> float | None:
        """25/Dec/2026:10:00:00 +0000"""
        try:
            moment = datetime(
                int(text[7:11]),
                MONTHS[text[3:6]],
                int(text[0:2]),
                int(text[12:14]),
                int(text[15:17]),
                int(text[18:20]),
                tzinfo=UTC,
            )
            zone = text[21:26]
            offset = timedelta(hours=int(zone[1:3]), minutes=int(zone[3:5]))
        except (ValueError, KeyError):
            return None
        stamp = moment.timestamp()
        return stamp + offset.total_seconds() * (1 if zone[0] == "-" else -1)

    def syslog(self, month: str, day: str, clock: str) -> float | None:
        """Dec 25 10:00:00"""
        now = self._now()
        return self._yearless(month, day, clock, int(now // 3600))

    def _yearless_uncached(self, month: str, day: str, clock: str, hour: int) -> float | None:
        latest = datetime.fromtimestamp(hour * 3600, UTC) + timedelta(days=1)
        hours, minutes, seconds = clock.split(":")
        # Go back up to eight years so that 29 February always finds a leap year.
        for year in range(latest.year, latest.year - 9, -1):
            try:
                moment = datetime(
                    year,
                    MONTHS[month],
                    int(day),
                    int(hours),
                    int(minutes),
                    int(seconds),
                    tzinfo=self.zone,
                )
            except KeyError:
                return None
            except ValueError:
                continue
            if moment <= latest:
                return moment.timestamp()
        return None
