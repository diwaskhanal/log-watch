from __future__ import annotations

import json
import socketserver
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from log_watch.config import AlertConfig, EmailConfig, WebhookConfig
from log_watch.engine import Alert, Engine
from log_watch.notify import Email, Notifier, SendError, Webhook, make_channels
from log_watch.rules import ConfigError, load_rules
from tests.conftest import failed, run_with_closed_output

EVIL = "<!channel> @everyone ```\r\nBcc: x@example.com https://example.com"


def alerts(count: int = 1, user: str = "root") -> list[Alert]:
    engine = Engine(load_rules())
    events = [
        failed(i, ip=f"203.0.113.{n}", user=f"{user}{n}") for n in range(count) for i in range(10)
    ]
    return [alert for event in events for alert in engine.process(event)]


class Receiver(HTTPServer):
    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        self.bodies: list[Any] = []
        self.answers: list[int] = []
        self.url = f"http://127.0.0.1:{self.server_port}/hook/SECRET"


class Handler(BaseHTTPRequestHandler):
    server: Receiver

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.bodies.append(json.loads(body))
        code = self.server.answers.pop(0) if self.server.answers else 200
        self.send_response(code)
        if code == 302:
            self.send_header("Location", self.server.url)
        self.end_headers()

    def log_message(self, *_args: object) -> None:
        pass


@pytest.fixture
def receiver() -> Iterator[Receiver]:
    with Receiver() as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield server
        server.shutdown()


def webhook(url: str, style: str = "slack", **options: Any) -> Webhook:
    settings = WebhookConfig(style=style, allow_http=True)
    return Webhook(settings, AlertConfig(webhook=settings, **options), url)


def test_slack_text_cannot_mention_or_link(receiver: Receiver) -> None:
    webhook(receiver.url).send(alerts(user=EVIL))
    body = receiver.bodies[0]
    block = body["blocks"][0]["text"]
    assert block["type"] == "plain_text" and "203.0.113.0" in block["text"]
    assert "@everyone" not in block["text"] and "https://" not in block["text"]
    assert "<" not in body["text"]


def test_discord_text_cannot_leave_the_code_block(receiver: Receiver) -> None:
    webhook(receiver.url, "discord").send(alerts(user=EVIL))
    body = receiver.bodies[0]
    assert body["allowed_mentions"] == {"parse": []} and body["content"].count("```") == 2


def test_messages_stay_within_the_size_limit(receiver: Receiver) -> None:
    many = alerts(30, user="u" * 100)
    webhook(receiver.url, "discord", include_log_lines=True).send(many)
    webhook(receiver.url, "slack").send(many)
    text = receiver.bodies[0]["content"]
    assert len(text) <= 2000 and "more. See the log-watch output" in text
    assert len(receiver.bodies[1]["blocks"][0]["text"]["text"]) <= 3000


def test_log_lines_are_sent_only_if_wanted(receiver: Receiver) -> None:
    webhook(receiver.url, "json").send(alerts())
    webhook(receiver.url, "json", include_log_lines=True).send(alerts())
    assert "evidence" not in receiver.bodies[0]["alerts"][0]
    assert "evidence" in receiver.bodies[1]["alerts"][0]


def test_redirects_are_refused(receiver: Receiver) -> None:
    receiver.answers = [302]
    with pytest.raises(SendError, match="302"):
        webhook(receiver.url).send(alerts())
    assert len(receiver.bodies) == 1


def test_plain_http_is_refused_by_default() -> None:
    with pytest.raises(ConfigError, match="https"):
        Webhook(WebhookConfig(), AlertConfig(), "http://example.com/x")


def test_retry_and_no_secret_in_warnings(receiver: Receiver) -> None:
    warnings: list[str] = []
    receiver.answers = [500, 429]
    notifier = Notifier(
        [webhook(receiver.url)], "low", warnings.append, collect_for=0, retry_wait=0
    )
    notifier.add(alerts()[0])
    notifier.close()
    assert (notifier.sent, notifier.failed, len(receiver.bodies)) == (1, 0, 3)

    receiver.answers = [404]
    dead = webhook("http://127.0.0.1:1/hook/SECRET")
    notifier = Notifier(
        [webhook(receiver.url), dead], "low", warnings.append, collect_for=0, retry_wait=0
    )
    notifier.add(alerts()[0])
    notifier.close()
    assert notifier.failed == 2 and len(receiver.bodies) == 4  # 404 is not tried again
    assert len(warnings) == 2 and "SECRET" not in " ".join(warnings)


def test_many_alerts_become_one_message(receiver: Receiver) -> None:
    notifier = Notifier([webhook(receiver.url)], "medium", print, collect_for=5)
    for alert in alerts(50):
        notifier.add(alert)
    start = time.monotonic()
    notifier.close()  # does not wait the full five seconds
    assert time.monotonic() - start < 3 and len(receiver.bodies) == 1
    assert "50 security alerts" in receiver.bodies[0]["text"]


def test_minimum_severity(receiver: Receiver) -> None:
    notifier = Notifier([webhook(receiver.url)], "high", print, collect_for=0)
    notifier.add(alerts()[0])  # medium
    notifier.close()
    assert receiver.bodies == []


class MailHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        self.wfile.write(b"220 test\r\n")
        while line := self.rfile.readline():
            word = line[:4].upper()
            if word == b"DATA":
                self.wfile.write(b"354 go\r\n")
                data = b""
                while (part := self.rfile.readline()) != b".\r\n":
                    data += part
                self.server.mails.append(data.decode())  # type: ignore[attr-defined]
            self.wfile.write(b"250 ok\r\n" if word != b"QUIT" else b"221 bye\r\n")


def test_email_reaches_a_local_server_and_headers_are_safe() -> None:
    with socketserver.TCPServer(("127.0.0.1", 0), MailHandler) as server:
        server.mails = []  # type: ignore[attr-defined]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        settings = EmailConfig(
            "127.0.0.1", "log-watch@example.com", ("ops@example.com",),
            port=server.server_address[1], security="none",
        )  # fmt: skip
        config = AlertConfig(server_name="web1\r\nBcc: x@example.com", email=settings)
        Email(settings, config, "", "").send(alerts(user=EVIL))
        server.shutdown()
        mail = server.mails[0]  # type: ignore[attr-defined]
    head, _, body = mail.partition("\r\n\r\n")
    assert "To: ops@example.com" in head and "\nBcc:" not in mail
    assert "203.0.113.0" in body


def test_password_needs_encryption() -> None:
    settings = EmailConfig("mail.example.com", "a@example.com", ("b@example.com",), security="none")
    with pytest.raises(ConfigError, match="password needs"):
        Email(settings, AlertConfig(), "user", "pass")


def test_channels_need_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LOG_WATCH_WEBHOOK_URL", raising=False)
    with pytest.raises(ConfigError, match="needs a config file"):
        make_channels(AlertConfig())
    with pytest.raises(ConfigError, match="LOG_WATCH_WEBHOOK_URL"):
        make_channels(AlertConfig(webhook=WebhookConfig()))


def test_an_alert_is_not_changed_while_it_waits() -> None:
    class Slow:
        name = "slow"
        counts: list[int] = []  # noqa: RUF012

        def send(self, batch: list[Alert]) -> None:
            self.counts.append(batch[0].finding.seen.count)

    alert = alerts()[0]
    notifier = Notifier([Slow()], "low", print, collect_for=5)
    notifier.add(alert)
    alert.finding.seen.count = 999
    notifier.close()
    assert Slow.counts == [10]


@pytest.mark.parametrize("command", [["scan"], ["follow", "--from-start"]])
def test_cut_output_does_not_lose_alerts(
    command: list[str], receiver: Receiver, tmp_path: Path
) -> None:
    log, config = tmp_path / "auth.log", tmp_path / "config.toml"
    now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    log.write_text(f"{now} h sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n" * 10)
    config.write_text('[alerts]\nmin_severity = "low"\n[alerts.webhook]\nallow_http = true\n')
    options = ["-c", str(config), "--send-alerts"]
    run_with_closed_output(*command, str(log), *options, LOG_WATCH_WEBHOOK_URL=receiver.url)
    assert "203.0.113.9" in str(receiver.bodies)
