"""The slow-guessing rule, the rules that learn what is normal, and the history file."""

from __future__ import annotations

import json
import sqlite3
import stat
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from log_watch import history as history_module
from log_watch.baseline import DAY, MAX_NETWORKS, Baseline, network
from log_watch.cli import main
from log_watch.engine import Alert, Engine
from log_watch.evaluate import evaluate
from log_watch.events import Event
from log_watch.history import History, HistoryError
from log_watch.rules import load_rules
from log_watch.samples import make_weeks
from tests.conftest import T0, failed, ok

HOME = "203.0.113.5"
START = T0 - T0 % DAY + 9 * 3600  # nine in the morning


def weeks(days: int = 10, logins: int = 3) -> list[Event]:
    """Logins at nine, ten and eleven o'clock, from home."""
    first = START - T0
    return [
        ok(first + d * DAY + n * 3600, HOME, "asha") for d in range(days) for n in range(logins)
    ]


def later(day: int, hour: float, ip: str = HOME, user: str = "asha") -> Event:
    return ok(START - T0 + day * DAY + (hour - 9) * 3600, ip, user)


def rules_of(alerts: list[Alert]) -> list[str]:
    return [alert.finding.rule for alert in alerts if alert.is_new]


def test_new_network_and_hour(run: Callable[..., list[Alert]]) -> None:
    normal = weeks()
    assert not run([*normal, later(11, 12.5, "203.0.113.77")])  # near the usual hours, same network
    assert rules_of(run([*normal, later(11, 10, "198.51.100.1")])) == ["unusual-address"]
    assert rules_of(run([*normal, later(11, 3)])) == ["unusual-hour"]
    both = run([*normal, later(11, 3, "198.51.100.1")])
    assert sorted(rules_of(both)) == ["unusual-address", "unusual-hour"]
    assert "never logged in around 03:00 UTC before" in str([a.finding.notes for a in both])


def test_told_once_then_known(run: Callable[..., list[Alert]]) -> None:
    found = run([*weeks(), later(11, 3, "198.51.100.1"), later(13, 3, "198.51.100.1")])
    assert len(found) == 2


@pytest.mark.parametrize(
    "normal", [weeks(days=4, logins=9), weeks(days=9, logins=2)], ids=["few days", "few logins"]
)
def test_quiet_until_the_account_is_known(
    run: Callable[..., list[Alert]], normal: list[Event]
) -> None:
    assert not run([*normal, later(11, 3, "198.51.100.1")])


def test_hours_go_round_midnight() -> None:
    baseline = Baseline()
    for day in range(30):
        baseline.learn(later(day, 23.5))
    assert not baseline.unusual("hour", later(31, 25), logins=20, days=7)
    assert baseline.unusual("hour", later(31, 27), logins=20, days=7)


def test_people_who_move_a_lot_are_left_alone(run: Callable[..., list[Alert]]) -> None:
    moving = [later(day, 9, f"10.{day}.0.1") for day in range(30)]
    assert not run([*moving, later(31, 9, "198.51.100.1")])


def test_failed_logins_teach_nothing_and_memory_is_bounded() -> None:
    engine = Engine(load_rules())
    for number in range(200):
        list(engine.process(failed(number, user=f"u{number}")))
    assert not engine.baseline.profiles
    for number in range(200):
        engine.baseline.learn(later(number, 9, f"10.{number}.0.1"))
    assert len(engine.baseline.profiles["auth", "asha"].networks) == MAX_NETWORKS


def test_networks() -> None:
    assert network("203.0.113.77") == "203.0.113.0/24"
    assert network("2001:db8:1:2::3") == "2001:db8:1::/48"


def test_slow_guessing(run: Callable[..., list[Alert]]) -> None:
    slow = [failed(number * 600) for number in range(30)]
    assert rules_of(run(slow)) == ["slow-guessing"]
    fast = [failed(number) for number in range(200)]
    assert set(rules_of(run(fast))) == {"brute-force"}  # not reported a second time
    after = [failed(7200 + number * 600) for number in range(10)]
    assert set(rules_of(run([*fast, *after]))) == {"brute-force"}


def test_measured_result_of_the_learning_rules() -> None:
    score = evaluate(range(1, 6), make=make_weeks)
    assert score.total(score.misses, "clear") == 0
    assert score.false_alarms.total() <= 4 * 5


# --- the history file ---


def test_history_remembers_between_runs(tmp_path: Path) -> None:
    path = str(tmp_path / "h.db")
    first = History(path)
    engine = Engine(load_rules(), baseline=first.load_baseline())
    for event in weeks():
        list(engine.process(event))
    first.save(engine.findings, engine.baseline)
    first.close()
    assert stat.S_IMODE(Path(path).stat().st_mode) == 0o600

    second = History(path)
    engine = Engine(load_rules(), baseline=second.load_baseline())
    for event in [*weeks(), later(11, 3)]:  # the old lines are read again
        list(engine.process(event))
    assert engine.baseline.profiles["auth", "asha"].logins == 32  # the last old line counts twice
    assert [finding.rule for finding in engine.findings] == ["unusual-hour"]
    second.save(engine.findings, engine.baseline)
    second.save(engine.findings, engine.baseline)
    (saved,) = second.findings()
    assert saved.to_dict() == engine.findings[0].to_dict()
    assert not second.findings(since=saved.seen.last_seen + 1)
    second.close()


def test_scan_twice_gives_each_finding_once(tmp_path: Path) -> None:
    path = tmp_path / "h.db"
    for _ in range(2):
        assert main(["scan", "examples/logs/auth.log", "--history", str(path)]) == 0
    history = History(str(path), create=False)
    assert len(history.findings()) == 11
    history.close()


def test_old_findings_are_removed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    engine = Engine(load_rules())
    for number in range(10):
        list(engine.process(failed(number)))
    history = History(str(tmp_path / "h.db"))
    monkeypatch.setattr(history_module.time, "time", lambda: T0 + 100 * DAY)
    history.save(engine.findings, engine.baseline)
    assert history.findings()
    monkeypatch.setattr(history_module.time, "time", lambda: T0 + 400 * DAY)
    history.save([], engine.baseline)
    assert not history.findings()
    history.close()


def test_other_files_are_not_touched(tmp_path: Path) -> None:
    text = tmp_path / "notes.txt"
    text.write_text("my notes, long enough to not be an empty file " * 40)
    other = tmp_path / "other.db"
    with sqlite3.connect(other) as db:
        db.execute("CREATE TABLE mine (x)")
    before = text.read_bytes(), other.read_bytes()
    for path in (text, other):
        with pytest.raises(HistoryError):
            History(str(path))
        assert main(["scan", "examples/logs/auth.log", "--history", str(path)]) == 2
    assert before == (text.read_bytes(), other.read_bytes())
    with pytest.raises(HistoryError, match="there is no history file"):
        History(str(tmp_path / "missing.db"), create=False)


def test_damaged_history_is_explained(tmp_path: Path) -> None:
    path = tmp_path / "h.db"
    History(str(path)).close()
    with sqlite3.connect(path) as db:
        db.execute("INSERT INTO account VALUES ('auth', 'a', 1, 1, 1, '[1]', '{}')")
        db.execute("INSERT INTO finding VALUES ('a', 'b', 'c', 1, 1, 'low', '{}')")
    history = History(str(path))
    with pytest.raises(HistoryError, match="damaged"):
        history.load_baseline()
    with pytest.raises(HistoryError, match="cannot read"):
        history.findings()
    history.close()


def test_follow_saves_while_it_runs(tmp_path: Path) -> None:
    log, path = tmp_path / "auth.log", tmp_path / "h.db"
    now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    log.write_text(f"{now} h sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n" * 10)
    command = [sys.executable, "-m", "log_watch", "follow", str(log), "--from-start"]
    command += ["--output", "json", "--history", str(path)]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        assert process.stdout
        assert json.loads(process.stdout.readline())["rule"] == "brute-force"
        time.sleep(0.5)
        history = History(str(path), create=False)
        assert [finding.key for finding in history.findings()] == ["203.0.113.9"]
        history.close()
        process.kill()  # not even a sudden end loses it
