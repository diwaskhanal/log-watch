"""The nginx error log.

Missing pages are skipped here, because the access log has them too. What is
kept: failed logins (basic auth), requests that nginx blocked, and faults.

nginx copies text chosen by visitors into these lines without marking it. So the
patterns start at the beginning of the message, and take the address from the
place where only nginx can write. A basic auth name cannot hold a colon, which
is why it cannot imitate "client: ".
"""

from __future__ import annotations

import re

from log_watch.events import APP_ERROR, LOGIN_FAILED, REQUEST_BLOCKED, Event, Skip, clean_ip
from log_watch.parsers.times import Clock

_LINE = re.compile(
    r"^(\d{4})/(\d\d)/(\d\d) (\d\d:\d\d:\d\d) "
    r"\[(debug|info|notice|warn|error|crit|alert|emerg)\] \d+#\d+: (?:\*\d+ )?(.*)$"
)
_CLIENT = r", client: (?P<ip>[^\s,]+)(?:,|$)"
_LOGIN = re.compile(
    r'^user "(?P<user>[^:]*)"(?:: password mismatch| was not found in "[^":]*")' + _CLIENT
)
_BLOCKED = re.compile(
    r"^(?:access forbidden by rule"
    r'|limiting requests, excess: [\d.]+ by zone "[^"]*"'
    r'|limiting connections by zone "[^"]*")' + _CLIENT
)
_FAULT = re.compile(
    r"^(?:no live upstreams |upstream timed out |upstream prematurely closed "
    r"|(?:connect|recv|send|writev|readv)\(\) failed \([^)]*\) while [a-z ]*upstream)"
)


class NginxErrorParser:
    name = "nginx-error"

    def __init__(self, clock: Clock) -> None:
        self._clock = clock

    def parse(self, line: str) -> Event | Skip:
        match = _LINE.match(line)
        if not match:
            return Skip.BROKEN
        year, month, day, clock, level, message = match.groups()
        ts = self._clock.iso(f"{year}-{month}-{day}T{clock}")
        if ts is None:
            return Skip.BROKEN
        for pattern, kind in ((_LOGIN, LOGIN_FAILED), (_BLOCKED, REQUEST_BLOCKED)):
            found = pattern.match(message)
            if found:
                ip = clean_ip(found["ip"])
                if ip is None:
                    return Skip.IGNORED
                user = found["user"] if kind == LOGIN_FAILED else None
                return Event(ts, kind, self.name, ip, user=user, raw=line)
        # Broken TLS greetings are "crit" for nginx, but come from any scanner.
        serious = level in ("crit", "alert", "emerg") and not message.startswith("SSL_")
        if serious or (level == "error" and _FAULT.match(message)):
            return Event(ts, APP_ERROR, self.name, raw=line)
        return Skip.IGNORED
