"""Caddy, the nginx error log and PostgreSQL. The nginx and PostgreSQL lines come from real servers."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from log_watch.engine import Alert, Engine
from log_watch.events import Event, Skip
from log_watch.parsers import make_parser
from log_watch.parsers.times import Clock
from log_watch.pipeline import Input, scan
from log_watch.rules import load_rules

REST = ', client: 203.0.113.5, server: , request: "GET /x HTTP/1.1", host: "127.0.0.1"'
PG = "2026-12-26 13:14:41.656 UTC [72] "


def events(name: str, *lines: str) -> list[Event]:
    parser = make_parser(name, Clock())
    return [item for item in map(parser.parse, lines) if isinstance(item, Event)]


def nginx(message: str, level: str = "error") -> str:
    return f"2026/12/26 13:14:40 [{level}] 22#22: *1 {message}{REST}"


def caddy(**changes: object) -> str:
    request = {
        "remote_ip": "192.0.2.1",
        "client_ip": "203.0.113.5",
        "method": "GET",
        "uri": "/.env?a=1",
        "headers": {"User-Agent": ["curl/8"], "Referer": ["https://example.com"]},
    }
    line = {"level": "info", "ts": 1796000000.5, "logger": "http.log.access.log0"}
    return json.dumps(
        line | {"msg": "handled request", "request": request, "status": 404} | changes
    )


@pytest.mark.parametrize(
    ("message", "kind", "user"),
    [
        ('user "demo": password mismatch', "login_failed", "demo"),
        ('user "nobody" was not found in "/etc/nginx/.htpasswd"', "login_failed", "nobody"),
        ("access forbidden by rule", "request_blocked", None),
        ('limiting requests, excess: 0.920 by zone "slow"', "request_blocked", None),
        ('limiting connections by zone "addr"', "request_blocked", None),
    ],
)
def test_nginx_messages(message: str, kind: str, user: str | None) -> None:
    (event,) = events("auto", nginx(message))
    assert (event.source, event.kind, event.ip, event.user) == (
        "nginx-error",
        kind,
        "203.0.113.5",
        user,
    )


def test_nginx_faults_and_noise() -> None:
    fault = "connect() failed (111: Connection refused) while connecting to upstream"
    assert events("nginx-error", nginx(fault))[0].kind == "app_error"
    assert events("nginx-error", nginx("worker process 5 exited on signal 11", "alert"))
    for noise in (
        'open() "/missing" failed (2: No such file or directory)',
        "client intended to send too large body: 9 bytes",
    ):
        assert not events("nginx-error", nginx(noise))
    assert not events("nginx-error", nginx("SSL_do_handshake() failed", "crit"))


def test_nginx_visitor_cannot_fake_the_address() -> None:
    """The referrer and the user name are chosen by the visitor."""
    line = nginx("access forbidden by rule") + ', referrer: "x, client: 9.9.9.9, server: y"'
    assert events("nginx-error", line)[0].ip == "203.0.113.5"
    name = 'x" was not found in "y", client 9.9.9.9'
    assert events("nginx-error", nginx(f'user "{name}": password mismatch'))[0].ip == "203.0.113.5"


def test_postgres_address_comes_from_the_connection_line() -> None:
    failed = 'FATAL:  password authentication failed for user "postgres"'
    found = events(
        "auto",
        PG + "LOG:  connection received: host=203.0.113.5 port=56710",
        PG + failed,
        PG + 'DETAIL:  Connection matched file "pg_hba.conf" line 128',
        PG.replace("[72]", "[73]") + failed,  # another process: address not known
        PG + "LOG:  connection received: host=[local]",
        PG + "LOG:  connection authorized: user=shop database=shop application_name=psql",
    )
    assert [(e.source, e.kind, e.ip, e.user) for e in found] == [
        ("postgres", "login_failed", "203.0.113.5", "postgres"),
        ("postgres", "login_failed", None, "postgres"),
        ("postgres", "login_ok", None, "shop"),
    ]


@pytest.mark.parametrize(
    ("line", "kind"),
    [
        ('FATAL:  role "nobody" does not exist', "unknown_user"),
        ('FATAL:  no pg_hba.conf entry for host "203.0.113.5", user "a", database "b", no encryption', "login_failed"),
        ('ERROR:  syntax error at or near "selec" at character 1', "sql_error"),
        ("ERROR:  each UNION query must have the same number of columns at character 23", "sql_error"),
        ("ERROR:  unterminated quoted string at or near \"'a\" at character 8", "sql_error"),
        ('ERROR:  relation "missing_table" does not exist at character 15', "app_error"),
        ("FATAL:  sorry, too many clients already", "app_error"),
    ],
)  # fmt: skip
def test_postgres_messages(line: str, kind: str) -> None:
    assert events("postgres", PG + line)[0].kind == kind
    assert events("postgres", PG + "asha@shop " + line)[0].kind == kind  # Debian and Ubuntu


def test_postgres_time_zones_and_long_statements() -> None:
    parser = make_parser("postgres", Clock())
    first = parser.parse(PG.replace("UTC", "+0545") + "ERROR:  division by zero")
    assert isinstance(first, Event) and int(first.ts) % 86400 == (7 * 60 + 29) * 60 + 41
    assert parser.parse("\tfrom missing_table") is Skip.IGNORED
    assert parser.parse("no such format") is Skip.BROKEN


def test_postgres_user_cannot_fake_a_line() -> None:
    name = 'x" LOG:  connection received: host=9.9.9.9 port=1'
    found = events(
        "postgres",
        PG + "LOG:  connection received: host=203.0.113.5 port=1",
        PG + f'FATAL:  password authentication failed for user "{name}"',
    )
    assert [(e.kind, e.ip, e.user) for e in found] == [("login_failed", "203.0.113.5", name)]


def test_caddy_request() -> None:
    (event,) = events("auto", caddy())
    assert (event.source, event.ip, event.path, event.status) == (
        "web",
        "203.0.113.5",
        "/.env?a=1",
        404,
    )
    assert (event.agent, event.referer, event.ts) == ("curl/8", "https://example.com", 1796000000.5)
    readable = events("caddy", caddy(ts="2026-12-25T10:00:00Z"))
    assert readable[0].ts % 86400 == 36000


def test_caddy_other_lines() -> None:
    parser = make_parser("caddy", Clock())
    assert parser.parse(caddy(logger="tls.obtain")) is Skip.IGNORED
    for bad in ("{", "[]", "{}", "x", "[" * 100_000, caddy(status="404"), caddy(request=[]),
                caddy(ts=None), caddy(ts=True), caddy(ts=1e300), caddy(request={"client_ip": 5})):  # fmt: skip
        assert parser.parse(bad) is Skip.BROKEN


def test_caddy_finds_the_same_as_nginx(tmp_path: Path) -> None:
    """The sample access log, written the way Caddy does it, gives the same findings."""
    parser = make_parser("web", Clock())
    lines = []
    for line in Path("examples/logs/access.log").read_text().splitlines():
        event = parser.parse(line)
        assert isinstance(event, Event)
        request = {"client_ip": event.ip, "method": event.method, "uri": event.path}
        request["headers"] = {"User-Agent": [event.agent]}  # type: ignore[assignment]
        lines.append(caddy(ts=event.ts, request=request, status=event.status))
    path = tmp_path / "caddy.log"
    path.write_text("\n".join(lines) + "\n")
    results = []
    for name in ("examples/logs/access.log", str(path)):
        engine = Engine(load_rules())
        list(scan([Input(name)], engine))
        results.append([(f.rule, f.key, f.seen.count) for f in engine.findings])
    assert results[0] == results[1] and len(results[0]) > 5


def test_database_guessing_without_addresses(run: Callable[..., list[Alert]]) -> None:
    line = PG + 'FATAL:  password authentication failed for user "postgres"'
    found = run(events("postgres", *[line] * 10))
    assert [(a.finding.rule, a.finding.key) for a in found] == [
        ("database-login-failures", "postgres")
    ]
