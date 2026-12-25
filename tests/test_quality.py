"""Guards the measured results in the README."""

from __future__ import annotations

from pathlib import Path

from log_watch.evaluate import evaluate, table
from log_watch.rules import load_rules
from log_watch.samples import make_world, write_samples


def test_every_clear_attack_is_found() -> None:
    score = evaluate(range(1, 6))
    assert score.total(score.misses, "clear") == 0
    assert score.total(score.hits, "clear") == 21 * 5
    assert score.false_alarms.total() <= 5 * 5
    assert not [note for note in score.false_notes if "other traffic" in note]
    assert "| **All** | 105/105 (100%)" in table(score)


def test_scoring_notices_missing_rules() -> None:
    """The measurement itself must be able to fail."""
    score = evaluate(range(1, 2), [rule for rule in load_rules() if rule.id != "brute-force"])
    assert score.misses["clear", "brute-force"] == 2


def test_same_seed_gives_same_logs(tmp_path: Path) -> None:
    write_samples(tmp_path / "a", 3)
    write_samples(tmp_path / "b", 3)
    for path in (tmp_path / "a").iterdir():
        assert path.read_bytes() == (tmp_path / "b" / path.name).read_bytes()
    assert make_world(3).text("web") != make_world(4).text("web")
