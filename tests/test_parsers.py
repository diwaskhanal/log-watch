from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from log_watch.events import Event, Skip
from log_watch.parsers import make_parser
from log_watch.parsers.times import Clock

NOW = datetime(2026, 12, 25, 12, tzinfo=UTC).timestamp()
CLOCK = Clock(now=lambda: NOW)


def parse(name: str, line: str, clock: Clock = CLOCK) -> Event | Skip:
    return make_parser(name, clock).parse(line)


def event(name: str, line: str) -> Event:
    result = parse(name, line)
    assert isinstance(result, Event), result
    return result


def at(*parts: int) -> float:
    return datetime(*parts, tzinfo=UTC).timestamp()  # type: ignore[misc,arg-type]


FAILED = "Failed password for root from 203.0.113.5 port 22 ssh2"


@pytest.mark.parametrize(
    "start",
    [
        "Dec 25 10:00:00 host sshd[1]: ",
        "Dec 25 10:00:00.123456 host sshd[1]: ",  # journalctl -o short-precise
        "2026-12-25T10:00:00.000000+00:00 host sshd[1]: ",  # newer rsyslog
        "2026-12-25T15:45:00+0545 host sshd-session[1]: ",  # journalctl -o short-iso
        "Fri 2026-12-25 10:00:00 UTC host sshd[1]: ",  # journalctl -o short-full
    ],
)
def test_ssh_date_styles(start: str) -> None:
    result = event("auth", start + FAILED)
    assert (result.kind, result.ip, result.user) == ("login_failed", "203.0.113.5", "root")
    assert int(result.ts) == at(2026, 12, 25, 10)


@pytest.mark.parametrize(
    ("message", "kind", "user", "count"),
    [
        ("Failed password for invalid user bob from 203.0.113.5 port 1 ssh2", "login_failed", "bob", 1),
        ("Failed keyboard-interactive/pam for root from 203.0.113.5 port 1 ssh2", "login_failed", "root", 1),
        ("message repeated 4 times: [ " + FAILED + "]", "login_failed", "root", 4),
        ("Invalid user bob from 203.0.113.5 port 1", "unknown_user", "bob", 1),
        ("Invalid user  from 203.0.113.5 port 1", "unknown_user", "", 1),
        ("Accepted publickey for asha from 203.0.113.5 port 1 ssh2: ED25519 SHA256:abc", "login_ok", "asha", 1),
    ],
)  # fmt: skip
def test_ssh_messages(message: str, kind: str, user: str, count: int) -> None:
    result = event("auth", f"Dec 25 10:00:00 host sshd[1]: {message}")
    assert (result.kind, result.user, result.count) == (kind, user, count)
    assert result.ip == "203.0.113.5"


def test_user_name_cannot_fake_the_address() -> None:
    """The person connecting chooses the user name, so it may imitate a log message."""
    trick = "root from 192.0.2.1 port 22 ssh2"
    for start in ("Failed password for invalid user", "Invalid user"):
        end = " ssh2" if start.startswith("Failed") else ""
        line = f"Dec 25 10:00:00 h sshd[1]: {start} {trick} from 203.0.113.5 port 9{end}"
        assert event("auth", line).ip == "203.0.113.5"
    line = "2026-12-25 10:00:00,000 1 INFO db odoo.addons.base.models.res_users: "
    line += "Login failed for login:x from 192.0.2.1 from 203.0.113.5 - - -"
    assert event("odoo", line).ip == "203.0.113.5"


@pytest.mark.parametrize(
    "line",
    [
        "Dec 25 10:00:00 host CRON[1]: pam_unix(cron:session): session opened for user root",
        "Dec 25 10:00:00 host myapp[1]: " + FAILED,  # only sshd may report SSH logins
        "Dec 25 10:00:00 host last message repeated 2 times",
        "Dec 25 10:00:00 host sshd[1]: Failed publickey for asha from 192.0.2.1 port 1 ssh2",
        "-- Boot 0123 --",
    ],
)
def test_other_syslog_lines_are_ignored(line: str) -> None:
    assert parse("auth", line) is Skip.IGNORED


@pytest.mark.parametrize("name", ["auto", "auth", "web", "odoo"])
@pytest.mark.parametrize(
    "line", ["", "hello", "\x00\x00\x00", "Dec 99 10:00:00 h sshd[1]: x", "Dec 25", "\ufffd" * 50, "[" * 9000]
)  # fmt: skip
def test_broken_lines_do_not_stop_the_reader(name: str, line: str) -> None:
    assert parse(name, line) is Skip.BROKEN


def test_missing_year() -> None:
    assert event("auth", "Dec 25 10:00:00 h sshd[1]: " + FAILED).ts == at(2026, 12, 25, 10)
    assert event("auth", "Dec 31 10:00:00 h sshd[1]: " + FAILED).ts == at(2025, 12, 31, 10)
    assert event("auth", "Feb 29 10:00:00 h sshd[1]: " + FAILED).ts == at(2024, 2, 29, 10)


def test_time_zone_setting() -> None:
    clock = Clock(timezone(timedelta(hours=5, minutes=45)), lambda: NOW)
    result = parse("auth", "Dec 25 15:45:00 h sshd[1]: " + FAILED, clock)
    assert isinstance(result, Event) and result.ts == at(2026, 12, 25, 10)


def test_web_formats() -> None:
    common = '203.0.113.5 - - [25/Dec/2026:15:45:00 +0545] "GET /a?b=1 HTTP/1.1" 404 12'
    combined = common + ' "https://example.com/" "Browser \\"x\\" 1.0"'
    for line in (common, combined, "www.example.com:443 " + combined, combined + ' "extra" 0.01'):
        result = event("web", line)
        assert (result.ip, result.method, result.path) == ("203.0.113.5", "GET", "/a?b=1")
        assert (result.status, result.ts) == (404, at(2026, 12, 25, 10))
    assert event("web", combined).agent == 'Browser \\"x\\" 1.0'


@pytest.mark.parametrize("ip", ["::1", "2001:db8::1", "2001:db8::a:22"])
def test_web_ipv6(ip: str) -> None:
    line = f'{ip} - - [25/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-"'
    assert event("web", line).ip == ip


def test_ipv4_inside_ipv6_is_the_same_address() -> None:
    line = '::ffff:203.0.113.5 - - [25/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1'
    assert event("web", line).ip == "203.0.113.5"


def test_web_junk_request() -> None:
    line = '203.0.113.5 - - [25/Dec/2026:10:00:00 +0000] "\\x16\\x03\\x01" 400 150 "-" "-"'
    result = event("web", line)
    assert (result.method, result.path, result.status) == ("-", "\\x16\\x03\\x01", 400)


ODOO = "2026-12-25 10:00:00,123 12 {} shop {}: {}"


@pytest.mark.parametrize(
    ("message", "kind"),
    [
        ("Login failed for login:asha@example.com from 203.0.113.5 - - -", "login_failed"),
        ("Login failed for db:shop login:asha@example.com from 203.0.113.5", "login_failed"),
        ("Login successful for login:asha@example.com from 203.0.113.5 9 0.010 0.200", "login_ok"),
        ("Login attempt ignored for 203.0.113.5 (user 'asha@example.com') on shop: 6 failures "
         "since last success, last failure at 2026-12-25 09:59:59. You can configure - - -",
         "login_failed"),
    ],
)  # fmt: skip
def test_odoo_logins(message: str, kind: str) -> None:
    result = event("odoo", ODOO.format("INFO", "odoo.addons.base.models.res_users", message))
    assert (result.kind, result.user, result.ip) == (kind, "asha@example.com", "203.0.113.5")
    assert result.ts == pytest.approx(at(2026, 12, 25, 10) + 0.123)


def test_odoo_requests_with_and_without_colour() -> None:
    plain = '203.0.113.5 - - [25/Dec/2026 10:00:00] "GET /web HTTP/1.1" 404 - 12 0.003 0.010'
    coloured = plain.replace("GET /web HTTP/1.1", "\x1b[33mGET /web HTTP/1.1\x1b[0m")
    for message in (plain, coloured):
        result = event("odoo", ODOO.format("INFO", "werkzeug", message))
        assert (result.kind, result.path, result.status) == ("web_request", "/web", 404)


def test_odoo_errors_and_tracebacks() -> None:
    parser = make_parser("odoo", CLOCK)
    result = parser.parse(ODOO.format("ERROR", "odoo.http", "Exception during request handling."))
    assert isinstance(result, Event) and result.kind == "app_error"
    assert parser.parse("Traceback (most recent call last):") is Skip.IGNORED


def test_auto_finds_the_format() -> None:
    parser = make_parser("auto", CLOCK)
    assert parser.parse("rubbish") is Skip.BROKEN
    assert isinstance(parser.parse("Dec 25 10:00:00 h sshd[1]: " + FAILED), Event)
    assert parser.name == "auth"
