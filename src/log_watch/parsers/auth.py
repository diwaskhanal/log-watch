"""SSH logins from auth.log / secure, and from ``journalctl`` text output.

User names are chosen by the person connecting, and can contain spaces or text
that looks like another log message. The patterns below therefore read the
address from the END of the line, which sshd writes itself.
"""

from __future__ import annotations

import re

from log_watch.events import LOGIN_FAILED, LOGIN_OK, UNKNOWN_USER, Event, Skip, clean_ip
from log_watch.parsers.times import Clock

_REST = r" (?P<host>\S+) (?:(?P<proc>[^\s\[:]+)(?:\[\d+\])?: ?)?(?P<msg>.*)$"
_SYSLOG = re.compile(
    r"^(?P<month>[A-Z][a-z]{2}) {1,2}(?P<day>\d{1,2}) (?P<clock>\d\d:\d\d:\d\d)(?:\.\d+)?" + _REST
)
_ISO = re.compile(
    r"^(?P<iso>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)" + _REST
)
# journalctl -o short-full: "Fri 2026-12-25 10:00:00 UTC host sshd[1]: ..."
_FULL = re.compile(
    r"^[A-Z][a-z]{2} (?P<iso>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?) (?P<zone>\S+)" + _REST
)

_SSHD = {"sshd", "sshd-session", "sshd-auth"}  # newer OpenSSH splits sshd in parts
_FAILED = re.compile(
    r"^Failed (?:password|keyboard-interactive/pam) for (?:invalid user )?(?P<user>.*)"
    r" from (?P<ip>\S+) port \d+(?: ssh2)?$"
)
_ACCEPTED = re.compile(
    r"^Accepted \S+ for (?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2)?(?:: .*)?$"
)
_INVALID = re.compile(r"^Invalid user (?P<user>.*) from (?P<ip>\S+)(?: port \d+)?$")
_REPEATED = re.compile(r"^message repeated (?P<times>\d{1,6}) times: \[ ?(?P<msg>.*)\]$")
_MESSAGES = (
    ("Failed ", _FAILED, LOGIN_FAILED),
    ("Accepted ", _ACCEPTED, LOGIN_OK),
    ("Invalid user ", _INVALID, UNKNOWN_USER),
)


class AuthParser:
    name = "auth"

    def __init__(self, clock: Clock) -> None:
        self._clock = clock

    def parse(self, line: str) -> Event | Skip:
        if line.startswith("-- "):  # journalctl notes such as "-- Boot ... --"
            return Skip.IGNORED
        match = _SYSLOG.match(line)
        if match:
            ts = self._clock.syslog(match["month"], match["day"], match["clock"])
        else:
            match = _ISO.match(line)
            if match:
                ts = self._clock.iso(match["iso"])
            else:
                match = _FULL.match(line)
                if not match:
                    return Skip.BROKEN
                suffix = "+00:00" if match["zone"] in ("UTC", "GMT") else ""
                ts = self._clock.iso(match["iso"] + suffix)
        if ts is None:
            return Skip.BROKEN
        if match["proc"] not in _SSHD:
            return Skip.IGNORED
        return self._message(ts, match["msg"].rstrip(), line)

    def _message(self, ts: float, message: str, line: str) -> Event | Skip:
        count = 1
        repeated = _REPEATED.match(message)
        if repeated:
            count, message = int(repeated["times"]), repeated["msg"].rstrip()
        for start, pattern, kind in _MESSAGES:
            if message.startswith(start):
                found = pattern.match(message)
                if not found:
                    return Skip.IGNORED
                ip = clean_ip(found["ip"])
                if ip is None:
                    return Skip.IGNORED
                return Event(ts, kind, self.name, ip, user=found["user"], count=count, raw=line)
        return Skip.IGNORED
