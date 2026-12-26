from __future__ import annotations

import re
import signal
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from log_watch.baseline import DAY
from log_watch.cli import main
from log_watch.dashboard import Filters, make_server, render
from log_watch.engine import Engine
from log_watch.findings import Finding
from log_watch.history import History
from log_watch.rules import load_rules
from tests.conftest import T0, failed, web

EVIL = "<script>alert(1)</script>\"'><img src=x>"
NOW = T0 + DAY


@pytest.fixture(scope="module")
def findings() -> list[Finding]:
    engine = Engine(load_rules())
    events = [failed(n, user=EVIL) for n in range(10)]
    events += [web(100, f"/{EVIL}?q=<script>", ip="198.51.100.7")]
    events += [failed(200 + n, ip="198.51.100.7") for n in range(10)]
    for event in events:
        list(engine.process(event))
    return engine.findings


@pytest.fixture
def address(tmp_path: Path, findings: list[Finding]) -> Iterator[str]:
    path = str(tmp_path / "h.db")
    history = History(path)
    history.save(findings, Engine([]).baseline)
    history.close()
    server, url = make_server(path, 0, lambda: NOW)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield url
    server.shutdown()
    server.server_close()


def get(url: str, host: str | None = None) -> tuple[int, str, dict[str, str]]:
    request = urllib.request.Request(url, headers={"Host": host} if host else {})
    try:
        with urllib.request.urlopen(request, timeout=5) as answer:
            return answer.status, answer.read().decode(), dict(answer.headers)
    except urllib.error.HTTPError as error:
        with error:
            return error.code, error.read().decode(), dict(error.headers)


def test_page_shows_alerts_and_escapes_log_text(address: str) -> None:
    status, page, headers = get(address)
    assert status == 200 and "Many failed logins from one address" in page
    assert "<script" not in page and "<img" not in page and "&lt;script&gt;" in page
    policy = headers["Content-Security-Policy"]
    assert "default-src 'none'" in policy and "script-src" not in policy
    assert headers["Cache-Control"] == "no-store"


def test_only_the_secret_address_works(address: str) -> None:
    parts = urlsplit(address)
    root = f"http://{parts.netloc}"
    for url in (root + "/", root + "/x/", address[:-1], address + "x"):
        status, page, _ = get(url)
        assert status == 404 and "failed logins" not in page
    assert get(address, host="evil.example.com:80")[0] == 404  # DNS rebinding
    assert get(address, host="localhost:9000")[0] == 200  # through an SSH tunnel
    connection = HTTPConnection("127.0.0.1", parts.port or 0, timeout=5)
    connection.request("POST", parts.path)
    assert connection.getresponse().status == 501
    connection.close()


def test_filters(address: str) -> None:
    def titles(query: str) -> list[str]:
        return re.findall(r"<h3>(.*?)</h3>", get(address + query)[1])

    assert len(titles("")) == 3
    assert titles("?severity=high") == ["Attack text in a web request"]
    assert titles("?source=web") == ["Attack text in a web request"]
    assert len(titles("?ip=198.51.100.7")) == 2
    assert titles("?ip=192.0.2.1") == []
    assert len(titles("?severity=nope&period=nope&x=%ff")) == 3
    assert len(titles("?" + "&".join(["a=1"] * 50))) == 3
    assert "<script" not in get(address + "?ip=%22%3E%3Cscript%3E")[1]


def test_time_filter_and_chart(findings: list[Finding]) -> None:
    page = render(findings, Filters("7d"), NOW)
    assert page.count('<rect class="hit"') == 2  # one bar for medium and one for high
    assert "2 medium</title>" in page and "1 high</title>" in page
    late = render(findings, Filters("24h"), T0 - 3 * DAY)  # a clock that is wrong
    assert "2 medium</title>" in late


def test_empty_page() -> None:
    assert "No alerts for this choice" in render([], Filters(), NOW)


def test_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "h.db"
    assert main(["dashboard", str(path)]) == 2
    assert main(["dashboard", str(path), "--port", "99999"]) == 2
    assert "Traceback" not in capsys.readouterr().err
    assert main(["scan", "examples/logs/auth.log", "--history", str(path)]) == 0
    command = [sys.executable, "-m", "log_watch", "dashboard", str(path)]
    command += ["--port", "0", "--no-browser"]
    with subprocess.Popen(command, stderr=subprocess.PIPE, text=True) as process:
        assert process.stderr
        url = process.stderr.readline().split()[-1]
        assert get(url)[0] == 200
        assert main(["dashboard", str(path), "--port", str(urlsplit(url).port)]) == 2
        assert "try --port 0" in capsys.readouterr().err
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=5) == 0
