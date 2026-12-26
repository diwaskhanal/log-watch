"""Load detection rules from TOML files and check them for mistakes."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, fields, replace
from importlib import resources
from pathlib import Path
from typing import Any

from log_watch.events import KINDS, LOGIN_OK, SOURCES, Event

SEVERITIES = ("low", "medium", "high", "critical")
TYPES = ("count", "distinct", "sequence", "pattern", "spike", "unusual")
GROUPS = ("ip", "user", "source")
TEXT_FIELDS = ("path", "agent", "referer", "user", "method")
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


class ConfigError(Exception):
    """A mistake in a rule or config file, explained for the person who wrote it."""


def seconds(value: object, where: str) -> float:
    """Read a length of time such as "30s", "5m" or "1h"."""
    match = re.fullmatch(r"(\d{1,6})([smhd])", value) if isinstance(value, str) else None
    if not match or int(match[1]) == 0:
        raise ConfigError(f'{where}: {value!r} is not a length of time; use e.g. "30s", "5m", "1h"')
    return float(int(match[1]) * _UNITS[match[2]])


@dataclass(frozen=True, eq=False)  # compared by identity, which makes caching fast
class Rule:
    id: str
    title: str
    severity: str
    type: str
    event: str
    explain: str
    check: str = ""
    group_by: str = "ip"
    threshold: int = 1
    window: float = 300.0
    quiet: float = 1800.0  # a repeat after this much silence is a new finding
    distinct: str = ""
    then: str = ""
    unusual: str = ""  # what to compare with earlier logins: "hour" or "address"
    days: int = 1  # different days with logins before an account is known well enough
    unless: str = ""  # stay quiet while this other rule already reports the same thing
    baseline: float = 3600.0
    factor: float = 5.0
    sources: tuple[str, ...] = SOURCES
    status: frozenset[int] = frozenset()
    fields: tuple[str, ...] = ()
    patterns: tuple[tuple[str, re.Pattern[str]], ...] = ()
    attack_id: str = ""
    attack_name: str = ""
    allow_ips: tuple[str, ...] = ()
    allow_users: tuple[str, ...] = ()
    enabled: bool = True

    def matches(self, event: Event) -> bool:
        return event.source in self.sources and (not self.status or event.status in self.status)


_KNOWN = {item.name for item in fields(Rule)}
# What a config file may change about a rule, without rewriting it.
TUNABLE = {
    "threshold", "window", "quiet", "baseline", "factor", "severity",
    "enabled", "allow_ips", "allow_users", "days",
}  # fmt: skip


def _strings(value: object, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigError(f"{where}: must be a list of texts")
    return tuple(value)


def _statuses(value: object, where: str) -> frozenset[int]:
    codes: set[int] = set()
    for item in value if isinstance(value, list) else [value]:
        if isinstance(item, int) and 100 <= item <= 599:
            codes.add(item)
        elif isinstance(item, str) and re.fullmatch(r"[1-5]xx", item):
            codes.update(range(int(item[0]) * 100, int(item[0]) * 100 + 100))
        else:
            raise ConfigError(f'{where}: {item!r} is not a status such as 404 or "5xx"')
    return frozenset(codes)


def _patterns(value: object, where: str) -> tuple[tuple[str, re.Pattern[str]], ...]:
    if not isinstance(value, dict) or not value:
        raise ConfigError(f"{where}: must be a table of name = 'pattern'")
    result = []
    for name, text in value.items():
        try:
            result.append((str(name), re.compile(text, re.IGNORECASE)))
        except (re.error, TypeError) as error:
            raise ConfigError(f"{where}: pattern {name!r} does not work: {error}") from error
    return tuple(result)


def _convert(name: str, value: Any, where: str) -> Any:
    if name in ("window", "quiet", "baseline"):
        return seconds(value, where)
    if name in ("threshold", "days"):
        if type(value) is not int or not 1 <= value <= 100_000:
            raise ConfigError(f"{where}: must be a whole number from 1 to 100000")
        return value
    if name == "factor":
        if type(value) not in (int, float) or not value >= 1:
            raise ConfigError(f"{where}: must be a number of 1 or more")
        return float(value)
    if name == "enabled":
        if not isinstance(value, bool):
            raise ConfigError(f"{where}: must be true or false")
        return value
    if name in ("sources", "fields", "allow_ips", "allow_users"):
        return _strings(value, where)
    if name == "status":
        return _statuses(value, where)
    if name == "patterns":
        return _patterns(value, where)
    if not isinstance(value, str):
        raise ConfigError(f"{where}: must be text")
    return value


def _check(rule: Rule, where: str) -> None:
    choices: list[tuple[str, Iterable[str], tuple[str, ...]]] = [
        ("severity", [rule.severity], SEVERITIES),
        ("type", [rule.type], TYPES),
        ("event", [rule.event], KINDS),
        ("group_by", [rule.group_by], GROUPS),
        ("sources", rule.sources, SOURCES),
        ("fields", rule.fields, TEXT_FIELDS),
    ]
    if rule.type == "distinct":
        choices.append(("distinct", [rule.distinct], ("ip", "user", "path")))
    if rule.type == "sequence":
        choices.append(("then", [rule.then], KINDS))
    if rule.type == "unusual":
        choices += [
            ("unusual", [rule.unusual], ("hour", "address")),
            ("event", [rule.event], (LOGIN_OK,)),
            ("group_by", [rule.group_by], ("user",)),
        ]
    for name, values, allowed in choices:
        for value in values:
            if value not in allowed:
                raise ConfigError(f"{where}: {name} is {value!r}; choose from {', '.join(allowed)}")
    if not _ID.fullmatch(rule.id):
        raise ConfigError(f"{where}: id must be small letters, numbers and single dashes")
    if rule.type == "pattern" and not (rule.patterns and rule.fields):
        raise ConfigError(f"{where}: a pattern rule needs fields and patterns")
    if rule.type == "spike" and rule.baseline < rule.window:
        raise ConfigError(f"{where}: baseline must be at least as long as window")


def build_rule(data: dict[str, Any], where: str) -> Rule:
    where = f"{where}: rule {data.get('id', '(no id)')!r}"
    for name in data:
        if name not in _KNOWN:
            raise ConfigError(f"{where}: unknown setting {name!r}")
    required = {"id", "title", "severity", "type", "event", "explain"}
    if data.get("type") == "unusual":
        required |= {"threshold"}
    elif data.get("type") != "pattern":
        required |= {"threshold", "window"}
    if missing := required - set(data):
        raise ConfigError(f"{where}: missing {', '.join(sorted(missing))}")
    rule = Rule(**{key: _convert(key, value, f"{where}: {key}") for key, value in data.items()})
    _check(rule, where)
    return rule


def tune(rule: Rule, changes: object, where: str) -> Rule:
    """Apply the settings that a config file gives for one rule."""
    if not isinstance(changes, dict):
        raise ConfigError(f"{where}: must be a table")
    for name in changes:
        if name not in TUNABLE:
            raise ConfigError(
                f"{where}: cannot set {name!r} here; choose from {', '.join(sorted(TUNABLE))}"
            )
    converted = {key: _convert(key, value, f"{where}: {key}") for key, value in changes.items()}
    changed = replace(rule, **converted)
    _check(changed, where)
    return changed


def read_toml(text: str, where: str) -> dict[str, Any]:
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"{where}: {error}") from error


def _from_text(text: str, where: str) -> list[Rule]:
    data = read_toml(text, where)
    if set(data) != {"rule"} or not isinstance(data["rule"], list):
        raise ConfigError(f"{where}: a rule file holds [[rule]] entries and nothing else")
    rules = [build_rule(item, where) for item in data["rule"]]
    ids = [rule.id for rule in rules]
    if repeated := {name for name in ids if ids.count(name) > 1}:
        raise ConfigError(f"{where}: rule id used twice: {', '.join(sorted(repeated))}")
    return rules


def load_rules(extra: Iterable[str | Path] = ()) -> list[Rule]:
    """The built-in rules plus those in extra files. The same id replaces a built-in rule."""
    text = resources.files(__name__).joinpath("default.toml").read_text(encoding="utf-8")
    rules = {rule.id: rule for rule in _from_text(text, "built-in rules")}
    for path in extra:
        try:
            text = Path(path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise ConfigError(f"cannot read rule file {path}: {error}") from error
        rules.update({rule.id: rule for rule in _from_text(text, str(path))})
    return list(rules.values())
