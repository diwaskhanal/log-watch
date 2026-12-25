"""Send alerts by webhook and email. Nothing is sent unless the user asks for it.

Alerts are collected for a few seconds and sent as one message, so an attack
from many addresses does not become many messages. Secrets are read from
environment variables and never printed.
"""

from __future__ import annotations

import copy
import json
import os
import queue
import smtplib
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from email.message import EmailMessage
from typing import Any, Protocol
from urllib.parse import urlsplit

from log_watch.config import AlertConfig, EmailConfig, WebhookConfig
from log_watch.engine import Alert
from log_watch.findings import facts
from log_watch.rules import SEVERITIES, ConfigError
from log_watch.text import for_message

MAX_PER_MESSAGE = 8
_TIMEOUT = 10


class SendError(Exception):
    """Sending failed. The text never holds the webhook address or password."""

    def __init__(self, text: str, *, retry: bool = True) -> None:
        super().__init__(text)
        self.retry = retry


class Channel(Protocol):
    name: str

    def send(self, alerts: list[Alert]) -> None: ...


def headline(alerts: list[Alert], server: str) -> str:
    place = f" on {for_message(server, 60)}" if server else ""
    first = alerts[0].finding
    if len(alerts) == 1:
        return f"[{first.severity.upper()}] {for_message(first.title)}{place}"
    return f"{len(alerts)} security alerts{place}, worst: {first.severity.upper()}"


def message(alerts: list[Alert], config: AlertConfig, limit: int) -> str:
    """Plain text for people. ``limit`` is the longest text the receiver accepts."""
    parts = [headline(alerts, config.server_name)]
    left_out = len(alerts)
    for alert in alerts[:MAX_PER_MESSAGE]:
        finding = alert.finding
        state = "" if alert.is_new else " (still going on)"
        lines = [f"  {finding.key_type}: {for_message(finding.key, 80)}{state}"]
        if len(alerts) > 1:  # a single alert has this in its headline
            lines.insert(0, f"{finding.severity.upper()}: {for_message(finding.title)}")
        lines += [f"  {label}: {for_message(text)}" for label, text in facts(finding)]
        if config.include_log_lines and finding.seen.evidence:
            lines.append(f"  Log: {for_message(finding.seen.evidence[-1].text)}")
        part = "\n".join(lines)
        if sum(len(item) + 2 for item in parts) + len(part) > limit - 60:
            break
        parts.append(part)
        left_out -= 1
    if left_out:
        parts.append(f"... and {left_out} more. See the log-watch output on the server.")
    return "\n\n".join(parts)


def slack_body(text: str) -> dict[str, Any]:
    # "plain_text" blocks ignore formatting and mentions. "text" is the preview.
    escaped = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    section = {"type": "plain_text", "text": text, "emoji": False}
    return {
        "text": escaped.partition("\n")[0],
        "blocks": [{"type": "section", "text": section}],
    }


def discord_body(text: str) -> dict[str, Any]:
    # for_message() has removed backticks, so log text cannot close the code block.
    return {"content": f"```\n{text}\n```", "allowed_mentions": {"parse": []}}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None  # never carry alerts to an address the user did not choose


class Webhook:
    name = "webhook"

    def __init__(self, webhook: WebhookConfig, alerts: AlertConfig, url: str) -> None:
        parts = urlsplit(url)
        allowed = ("https", "http") if webhook.allow_http else ("https",)
        if parts.scheme not in allowed or not parts.hostname:
            raise ConfigError(
                f"the address in {webhook.url_env} must start with https:// "
                "(set allow_http = true only for a test on your own machine)"
            )
        self._url = url
        self._style = webhook.style
        self._config = alerts
        self._opener = urllib.request.build_opener(_NoRedirect)

    def _body(self, alerts: list[Alert]) -> dict[str, Any]:
        if self._style == "slack":
            return slack_body(message(alerts, self._config, 2900))
        if self._style == "discord":
            return discord_body(message(alerts, self._config, 1900))
        findings = []
        for alert in alerts:
            data = alert.finding.to_dict() | {"new": alert.is_new}
            if not self._config.include_log_lines:
                del data["evidence"]
            findings.append(data)
        return {"tool": "log-watch", "server": self._config.server_name, "alerts": findings}

    def send(self, alerts: list[Alert]) -> None:
        request = urllib.request.Request(  # noqa: S310 - scheme checked above
            self._url,
            data=json.dumps(self._body(alerts)).encode(),
            headers={"Content-Type": "application/json", "User-Agent": "log-watch"},
        )
        try:
            with self._opener.open(request, timeout=_TIMEOUT):
                pass
        except urllib.error.HTTPError as error:
            busy = error.code == 429 or error.code >= 500
            error.close()
            raise SendError(f"the receiver answered with status {error.code}", retry=busy) from None
        except (OSError, ValueError) as error:
            reason = getattr(error, "reason", None)
            raise SendError(f"no connection ({type(reason or error).__name__})") from None


class Email:
    name = "email"

    def __init__(self, email: EmailConfig, alerts: AlertConfig, user: str, password: str) -> None:
        if password and email.security == "none":
            raise ConfigError('email: a password needs security = "starttls" or "tls"')
        self._email = email
        self._config = alerts
        self._user = user
        self._password = password

    def build(self, alerts: list[Alert]) -> EmailMessage:
        mail = EmailMessage()
        mail["Subject"] = f"log-watch: {headline(alerts, self._config.server_name)}"
        mail["From"] = self._email.sender
        mail["To"] = ", ".join(self._email.to)
        mail.set_content(message(alerts, self._config, 20_000))
        return mail

    def send(self, alerts: list[Alert]) -> None:
        settings = self._email
        secure = ssl.create_default_context()
        try:
            server = (
                smtplib.SMTP_SSL(settings.host, settings.port, timeout=_TIMEOUT, context=secure)
                if settings.security == "tls"
                else smtplib.SMTP(settings.host, settings.port, timeout=_TIMEOUT)
            )
            with server:
                if settings.security == "starttls":
                    server.starttls(context=secure)
                if self._password:
                    server.login(self._user, self._password)
                server.send_message(self.build(alerts))
        except smtplib.SMTPAuthenticationError:
            raise SendError(
                "the mail server refused the user name or password", retry=False
            ) from None
        except (OSError, smtplib.SMTPException) as error:
            raise SendError(f"mail server problem ({type(error).__name__})") from None


def make_channels(config: AlertConfig) -> list[Channel]:
    channels: list[Channel] = []
    if config.webhook:
        url = os.environ.get(config.webhook.url_env, "")
        if not url:
            raise ConfigError(f"set the environment variable {config.webhook.url_env}")
        channels.append(Webhook(config.webhook, config, url))
    if config.email:
        user = os.environ.get(config.email.username_env, "")
        password = os.environ.get(config.email.password_env, "")
        channels.append(Email(config.email, config, user, password))
    if not channels:
        raise ConfigError(
            "--send-alerts needs a config file with [alerts.webhook] or [alerts.email]"
        )
    return channels


class Notifier:
    """Sends in the background, so a slow receiver never holds up log reading."""

    def __init__(
        self,
        channels: list[Channel],
        min_severity: str,
        warn: Callable[[str], None],
        *,
        collect_for: float = 5.0,
        retry_wait: float = 2.0,
    ) -> None:
        self.sent = 0
        self.failed = 0
        self._channels = channels
        self._wanted = SEVERITIES[SEVERITIES.index(min_severity) :]
        self._warn = warn
        self._collect_for = collect_for
        self._retry_wait = retry_wait
        self._queue: queue.Queue[Alert] = queue.Queue(maxsize=1000)
        self._dropped = 0
        self._closing = threading.Event()
        self._thread = threading.Thread(target=self._run, name="alerts", daemon=True)
        self._thread.start()

    def add(self, alert: Alert) -> None:
        if alert.finding.severity not in self._wanted:
            return
        # Copy it: the engine keeps changing the finding while this thread sends it.
        alert = copy.deepcopy(alert)
        try:
            self._queue.put_nowait(alert)
        except queue.Full:
            self._dropped += 1

    def close(self, wait: float = 60.0) -> None:
        """Send what is left, then stop."""
        self._closing.set()
        self._thread.join(wait)
        if self._thread.is_alive():
            self._warn("some alerts were not sent in time")
        if self._dropped:
            self._warn(f"{self._dropped} alerts were not sent because too many came at once")

    def _run(self) -> None:
        while not (self._closing.is_set() and self._queue.empty()):
            try:
                batch = [self._queue.get(timeout=0.2)]
            except queue.Empty:
                continue
            self._closing.wait(self._collect_for)
            while not self._queue.empty():
                batch.append(self._queue.get_nowait())
            batch.sort(key=lambda alert: -SEVERITIES.index(alert.finding.severity))
            for channel in self._channels:
                self._send(channel, batch)

    def _send(self, channel: Channel, batch: list[Alert]) -> None:
        for attempt in range(3):
            try:
                channel.send(batch)
            except SendError as error:
                if error.retry and attempt < 2:
                    time.sleep(self._retry_wait * (attempt + 1))
                    continue
                self.failed += 1
                self._warn(f"could not send {channel.name} alert: {error}")
            except Exception as error:  # one bad alert must not stop later ones
                self.failed += 1
                self._warn(f"could not send {channel.name} alert ({type(error).__name__})")
            else:
                self.sent += 1
            return
