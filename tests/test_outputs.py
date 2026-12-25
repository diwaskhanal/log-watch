from __future__ import annotations

import io
import json
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from log_watch.engine import Engine
from log_watch.output.html import render
from log_watch.output.report import InputStats, Report
from log_watch.output.terminal import Terminal
from log_watch.rules import load_rules
from log_watch.text import clean, for_message
from tests.conftest import T0, failed

EVIL = (
    "<script>alert(1)</script>\x1b[2J\x1b]0;x\x07\r\n\u202egnp.exe\u2028\"'><img src=x onerror=y>"
)


@pytest.fixture
def report() -> Report:
    engine = Engine(load_rules())
    for number in range(12):
        event = failed(number, user=EVIL)
        event.raw = event.file = EVIL
        list(engine.process(event))
    return Report(
        [InputStats(clean(EVIL), "auth", 12, 12, first=T0, last=T0 + 11)], engine.findings
    )


def test_clean() -> None:
    assert clean("a\x1b[31mb\r\n\u202e") == "a\\x1b[31mb\\x0d\\x0a\\u202e"
    assert clean("नमस्ते café") == "नमस्ते café".replace("\u200d", "\\u200d")
    assert clean("x" * 500) == "x" * 300 + "..."
    assert clean(clean(EVIL)) == clean(EVIL)


def test_for_message() -> None:
    assert (
        for_message("@everyone ``` https://example.com") == "(at)everyone ''' hxxps://example.com"
    )


def test_terminal_shows_no_control_characters(report: Report) -> None:
    stream = io.StringIO()
    Terminal(stream).report(report)
    text = stream.getvalue()
    assert "Many failed logins" in text
    assert all(char.isprintable() or char == "\n" for char in text)


class Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.seen: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.seen.add(tag)
        assert not any(name.startswith("on") or name in ("src", "href") for name, _ in attrs)


def test_html_is_safe_and_self_contained(report: Report) -> None:
    page = render(report)
    parser = Tags()
    parser.feed(page)
    assert "article" in parser.seen and not parser.seen & {"script", "img", "link", "iframe"}
    assert "default-src 'none'" in page and "&lt;script&gt;" in page
    assert not re.search(r"url\(|@import", page)


def test_json_round_trip(report: Report) -> None:
    again = Report.from_json(report.to_json())
    assert render(again) == render(report)
    assert json.loads(report.to_json())["findings"][0]["count"] == 12


def test_changed_json_stays_safe(report: Report) -> None:
    data = json.loads(report.to_json())
    data["findings"][0]["title"] = data["inputs"][0]["file"] = EVIL
    page = render(Report.from_json(json.dumps(data)))
    assert "<script" not in page and "\x1b" not in page


@pytest.mark.parametrize(
    "text", ["", "[]", "{}", '{"tool":"log-watch","schema":1}', "nope", "null"]
)
def test_wrong_json_is_refused(text: str) -> None:
    with pytest.raises(ValueError, match="not a log-watch JSON report"):
        Report.from_json(text)


def test_empty_report() -> None:
    page = render(Report([InputStats("a.log")], []))
    assert "Nothing suspicious was found" in page


def test_no_personal_or_outside_addresses_in_examples() -> None:
    allowed = ("192.0.2.", "198.51.100.", "203.0.113.")
    for path in Path("examples/logs").iterdir():
        for ip in re.findall(r"(?<![\d./])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", path.read_text()):
            assert ip.startswith(allowed), (path, ip)
