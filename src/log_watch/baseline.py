"""Remember what is normal for each account: its usual hours and networks.

Only logins that worked are remembered, so failed guesses cannot teach it
anything or fill its memory. Each log keeps its own notes for the same name.
"""

from __future__ import annotations

import ipaddress
from collections import OrderedDict
from dataclasses import dataclass, field

from log_watch.events import Event

DAY = 86400.0
MAX_NETWORKS = 50
MAX_ACCOUNTS = 20_000
_FORGET_NETWORK = 180 * DAY
_NEAR = 2  # hours before and after a usual hour that still count as usual
_ROAMING = 5  # one new network in this many logins means "always on the move"


def network(ip: str) -> str:
    """The neighbourhood of an address. Homes and phones change address inside it."""
    size = 48 if ":" in ip else 24
    return str(ipaddress.ip_network(f"{ip}/{size}", strict=False))


@dataclass(slots=True)
class Profile:
    logins: int = 0
    days: int = 0  # different days with a login
    last: float = 0.0
    hours: list[int] = field(default_factory=lambda: [0] * 24)  # UTC
    networks: dict[str, float] = field(default_factory=dict)  # network -> last used


class Baseline:
    def __init__(self) -> None:
        self.profiles: OrderedDict[tuple[str, str], Profile] = OrderedDict()
        self.changed: set[tuple[str, str]] = set()  # not saved yet

    def unusual(self, what: str, event: Event, *, logins: int, days: int) -> str:
        """Say what is unusual about a login, or "" if it is normal or too early to know."""
        profile = self.profiles.get((event.source, event.user or ""))
        if profile is None or profile.logins < logins or profile.days < days:
            return ""
        if event.ts < profile.last:
            return ""  # an old line, read a second time
        if what == "hour":
            hour = int(event.ts % DAY // 3600)
            near = sum(profile.hours[(hour + step) % 24] for step in range(-_NEAR, _NEAR + 1))
            return "" if near else f"never logged in around {hour:02}:00 UTC before"
        if event.ip is None:
            return ""
        place = network(event.ip)
        if place in profile.networks or len(profile.networks) * _ROAMING > profile.logins:
            return ""
        return f"never logged in from {place} before"

    def learn(self, event: Event) -> None:
        key = (event.source, event.user or "")
        profile = self.profiles.get(key)
        if profile is None:
            profile = self.profiles[key] = Profile()
            if len(self.profiles) > MAX_ACCOUNTS:
                old, _ = self.profiles.popitem(last=False)
                self.changed.discard(old)
        if event.ts < profile.last:
            return
        self.profiles.move_to_end(key)
        self.changed.add(key)
        profile.logins += 1
        profile.days += event.ts // DAY > profile.last // DAY
        profile.last = event.ts
        profile.hours[int(event.ts % DAY // 3600)] += 1
        if event.ip is None:
            return
        places = profile.networks
        places.pop(network(event.ip), None)
        places[network(event.ip)] = event.ts  # the newest is always at the end
        oldest = next(iter(places))
        if len(places) > MAX_NETWORKS or places[oldest] < event.ts - _FORGET_NETWORK:
            del places[oldest]
