from __future__ import annotations

import re
from pathlib import Path

import pytest

from log_watch.config import load_config
from log_watch.rules import ConfigError, load_rules, seconds

GOOD = """
[[rule]]
id = "slow"
title = "Slow"
severity = "low"
type = "count"
event = "login_failed"
threshold = 20
window = "6h"
explain = "Slow guessing."
"""


def test_built_in_rules_are_explained_and_have_real_technique_numbers() -> None:
    rules = load_rules()
    assert len(rules) == 18
    for rule in rules:
        assert rule.explain and rule.check
        assert bool(rule.attack_id) == bool(rule.attack_name)
        assert not rule.attack_id or re.fullmatch(r"T\d{4}(\.\d{3})?", rule.attack_id)


def test_time_lengths() -> None:
    assert [seconds(text, "x") for text in ("30s", "5m", "2h", "1d")] == [30, 300, 7200, 86400]
    for bad in ("5", "0m", "5 m", 5, "-5m", None):
        with pytest.raises(ConfigError):
            seconds(bad, "x")


def test_extra_rules_add_and_replace(tmp_path: Path) -> None:
    path = tmp_path / "more.toml"
    path.write_text(GOOD)
    assert "slow" in [rule.id for rule in load_rules([path])]
    path.write_text(GOOD.replace('"slow"', '"brute-force"'))
    rules = {rule.id: rule for rule in load_rules([path])}
    assert len(rules) == 18 and rules["brute-force"].threshold == 20


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ('"low"', '"huge"', "severity is 'huge'"),
        ("threshold = 20", "", "missing threshold"),
        ("threshold = 20", "threshold = 0", "whole number"),
        ("threshold = 20", "threshold = true", "whole number"),
        ('"6h"', '"6"', "length of time"),
        ('"count"', '"distinct"', "distinct is ''"),
        ('"count"', '"sequence"', "then is ''"),
        ('"count"', '"pattern"', "needs fields and patterns"),
        ('"slow"', '"Bad Id"', "small letters"),
        ("threshold", "treshold", "unknown setting 'treshold'"),
        ("[[rule]]", "[rule]", "holds [[rule]] entries"),
        ("[[rule]]", "[[rule", "more.toml"),
    ],
)
def test_rule_mistakes_are_explained(tmp_path: Path, old: str, new: str, message: str) -> None:
    path = tmp_path / "more.toml"
    path.write_text(GOOD.replace(old, new, 1))
    with pytest.raises(ConfigError, match=re.escape(message)):
        load_rules([path])


def test_bad_pattern_is_explained(tmp_path: Path) -> None:
    path = tmp_path / "more.toml"
    text = GOOD.replace('"count"', '"pattern"').replace('"login_failed"', '"web_request"')
    path.write_text(text + 'fields = ["path"]\n[rule.patterns]\nbad = "("\n')
    with pytest.raises(ConfigError, match="pattern 'bad' does not work"):
        load_rules([path])


def test_example_config_loads() -> None:
    config = load_config("examples/config.toml")
    rules = {rule.id: rule for rule in config.rules}
    assert "slow-path-scanning" in rules
    assert config.alerts.webhook and config.alerts.email


def test_config_changes_rules(tmp_path: Path) -> None:
    path = tmp_path / "c.toml"
    path.write_text(
        'timezone = "Asia/Kathmandu"\n[allow]\nips = ["192.0.2.0/24"]\n'
        '[rules.brute-force]\nthreshold = 50\nwindow = "1h"\n[rules.unknown-users]\nenabled = false\n'
    )
    config = load_config(str(path))
    rules = {rule.id: rule for rule in config.rules}
    assert (rules["brute-force"].threshold, rules["brute-force"].window) == (50, 3600)
    assert not rules["unknown-users"].enabled and config.allow_ips == ("192.0.2.0/24",)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("nope = 1", "unknown setting nope"),
        ("[rules.nope]\nthreshold = 1", "no such rule"),
        ("[rules.brute-force]\ntype = 'spike'", "cannot set 'type'"),
        ("timezone = 'Mars/Base'", "unknown timezone"),
        ("[alerts]\nmin_severity = 'x'", "min_severity must be one of"),
        ("[alerts.webhook]\nurl = 'https://example.com'", "unknown setting url"),
        ("[alerts.email]\nhost = 'mail.example.com'", "missing from"),
    ],
)
def test_config_mistakes_are_explained(tmp_path: Path, text: str, message: str) -> None:
    path = tmp_path / "c.toml"
    path.write_text(text)
    with pytest.raises(ConfigError, match=re.escape(message)):
        load_config(str(path))
