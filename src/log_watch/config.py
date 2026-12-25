"""Read the optional config file. Every mistake gives a clear message."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import UTC, tzinfo
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from log_watch.rules import SEVERITIES, ConfigError, Rule, load_rules, read_toml, seconds, tune

STYLES = ("slack", "discord", "json")
SECURITY = ("starttls", "tls", "none")


@dataclass(frozen=True)
class WebhookConfig:
    style: str = "slack"
    url_env: str = "LOG_WATCH_WEBHOOK_URL"
    allow_http: bool = False


@dataclass(frozen=True)
class EmailConfig:
    host: str
    sender: str
    to: tuple[str, ...]
    port: int = 587
    security: str = "starttls"
    username_env: str = "LOG_WATCH_SMTP_USER"
    password_env: str = "LOG_WATCH_SMTP_PASSWORD"  # noqa: S105 - a variable name, not a secret


@dataclass(frozen=True)
class AlertConfig:
    server_name: str = ""
    min_severity: str = "medium"
    repeat_every: float = 900.0
    include_log_lines: bool = False
    webhook: WebhookConfig | None = None
    email: EmailConfig | None = None


@dataclass(frozen=True)
class Config:
    rules: list[Rule]
    zone: tzinfo = UTC
    allow_ips: tuple[str, ...] = ()
    allow_users: tuple[str, ...] = ()
    alerts: AlertConfig = field(default_factory=AlertConfig)


class _Table:
    """A TOML table that checks types and notices settings nobody asked for."""

    def __init__(self, data: object, where: str) -> None:
        if not isinstance(data, dict):
            raise ConfigError(f"{where}: must be a table")
        self._data: dict[str, Any] = dict(data)
        self.where = where

    def take(self, name: str, kind: type, default: Any) -> Any:
        value = self._data.pop(name, default)
        if value is not default and type(value) is not kind:
            raise ConfigError(f"{self.where}: {name} must be of type {kind.__name__}")
        return value

    def need(self, name: str, kind: type) -> Any:
        if name not in self._data:
            raise ConfigError(f"{self.where}: missing {name}")
        return self.take(name, kind, None)

    def texts(self, name: str) -> tuple[str, ...]:
        value = self.take(name, list, [])
        if not all(isinstance(item, str) for item in value):
            raise ConfigError(f"{self.where}: {name} must be a list of texts")
        return tuple(value)

    def choice(self, name: str, allowed: tuple[str, ...], default: str) -> str:
        value = self.take(name, str, default)
        if value not in allowed:
            raise ConfigError(f"{self.where}: {name} must be one of {', '.join(allowed)}")
        return str(value)

    def table(self, name: str) -> _Table | None:
        if name not in self._data:
            return None
        return _Table(self._data.pop(name), f"{self.where}: [{name}]")

    def done(self) -> None:
        if self._data:
            raise ConfigError(f"{self.where}: unknown setting {', '.join(sorted(self._data))}")


def _webhook(table: _Table) -> WebhookConfig:
    result = WebhookConfig(
        style=table.choice("style", STYLES, "slack"),
        url_env=table.take("url_env", str, WebhookConfig.url_env),
        allow_http=table.take("allow_http", bool, False),
    )
    table.done()
    return result


def _email(table: _Table) -> EmailConfig:
    result = EmailConfig(
        host=table.need("host", str),
        port=table.take("port", int, 587),
        security=table.choice("security", SECURITY, "starttls"),
        sender=table.need("from", str),
        to=table.texts("to"),
        username_env=table.take("username_env", str, EmailConfig.username_env),
        password_env=table.take("password_env", str, EmailConfig.password_env),
    )
    table.done()
    if not result.to:
        raise ConfigError(f"{table.where}: missing to")
    return result


def _alerts(table: _Table) -> AlertConfig:
    webhook, email = table.table("webhook"), table.table("email")
    result = AlertConfig(
        server_name=table.take("server_name", str, ""),
        min_severity=table.choice("min_severity", SEVERITIES, "medium"),
        repeat_every=seconds(
            table.take("repeat_every", str, "15m"), f"{table.where}: repeat_every"
        ),
        include_log_lines=table.take("include_log_lines", bool, False),
        webhook=_webhook(webhook) if webhook else None,
        email=_email(email) if email else None,
    )
    table.done()
    return result


def _zone(name: str, where: str) -> tzinfo:
    try:
        return UTC if name == "UTC" else ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError) as error:
        raise ConfigError(f"{where}: unknown timezone {name!r}") from error


def load_config(path: str | None = None, extra_rules: tuple[str, ...] = ()) -> Config:
    if path is None:
        return Config(rules=load_rules(extra_rules))
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ConfigError(f"cannot read config file {path}: {error}") from error
    table = _Table(read_toml(text, path), path)

    # Rule files are found next to the config file.
    files = [Path(path).parent / name for name in table.texts("rule_files")]
    rules = {rule.id: rule for rule in load_rules([*files, *extra_rules])}
    changes = table.take("rules", dict, {})
    for name, change in changes.items():
        if name not in rules:
            raise ConfigError(f"{path}: [rules.{name}]: there is no such rule")
        rules[name] = tune(rules[name], change, f"{path}: [rules.{name}]")

    config = Config(
        rules=list(rules.values()), zone=_zone(table.take("timezone", str, "UTC"), path)
    )
    if allow := table.table("allow"):
        config = replace(config, allow_ips=allow.texts("ips"), allow_users=allow.texts("users"))
        allow.done()
    if alerts := table.table("alerts"):
        config = replace(config, alerts=_alerts(alerts))
    table.done()
    return config
