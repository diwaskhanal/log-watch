from __future__ import annotations

import io
from pathlib import Path

import pytest

from log_watch import demo
from log_watch.cli import main


def test_demo_catches_the_attack(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["demo", "--fast"]) == 0
    text = capsys.readouterr().out
    guessing = text.index("Many failed logins from one address: 203.0.113.50")
    assert guessing < text.index("Login worked after many failures: 203.0.113.50")
    assert list(tmp_path.iterdir()) == []


def test_demo_pauses_and_blames_only_the_attacker() -> None:
    waits: list[float] = []
    report = demo.run(io.StringIO(), 0.4, waits.append)
    assert 5 < sum(waits) < 20
    assert [item.key for item in report.findings] == ["203.0.113.50"] * 2
    assert report.inputs[0].broken == 0
