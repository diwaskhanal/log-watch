"""Measure the rules on sample logs: hits, misses and false alarms.

    python -m log_watch.evaluate --runs 20

A finding is a hit if it has the rule, log, address and time of a labelled
attack. "Related" means a second rule rightly noticed the same attack (for
example, brute force during password spraying). Every other finding is a false
alarm, even if a person would want to know about it.
"""

from __future__ import annotations

import argparse
import tempfile
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from log_watch.engine import Engine
from log_watch.findings import Finding
from log_watch.pipeline import Input, scan
from log_watch.rules import Rule, load_rules
from log_watch.samples import FILES, Attack, World, make_weeks, make_world, write_samples

_SLACK = 5.0  # seconds; attacks on whole logs may start with an ordinary error


@dataclass
class Score:
    hits: Counter[tuple[str, str]] = field(default_factory=Counter)  # (level, rule)
    misses: Counter[tuple[str, str]] = field(default_factory=Counter)
    missed_notes: Counter[str] = field(default_factory=Counter)
    false_alarms: Counter[str] = field(default_factory=Counter)  # rule
    false_notes: Counter[str] = field(default_factory=Counter)
    related: int = 0
    repeats: int = 0

    def total(self, counts: Counter[tuple[str, str]], level: str) -> int:
        return sum(number for (name, _), number in counts.items() if name == level)


def _overlaps(finding: Finding, attack: Attack) -> bool:
    return (
        finding.source == attack.source
        and finding.seen.first_seen <= attack.end + _SLACK
        and finding.seen.last_seen >= attack.start - _SLACK
    )


def compare(world: World, findings: list[Finding], score: Score) -> None:
    found: set[str] = set()
    for finding in findings:
        near = [item for item in world.attacks if _overlaps(finding, item)]
        exact = [i for i in near if i.rule == finding.rule and i.key == finding.key]
        if exact:
            score.repeats += exact[0].id in found
            found.add(exact[0].id)
        elif any(finding.rule in i.also_ok and finding.key in i.keys for i in near):
            score.related += 1
        else:
            score.false_alarms[finding.rule] += 1
            notes = [item.note for item in world.tricky if item.key == finding.key]
            score.false_notes[f"{finding.rule}: {notes[0] if notes else 'other traffic'}"] += 1
    for attack in world.attacks:
        if attack.id in found:
            score.hits[attack.level, attack.rule] += 1
        else:
            score.misses[attack.level, attack.rule] += 1
            score.missed_notes[f"{attack.rule}: {attack.note}"] += 1


def evaluate(
    seeds: range,
    rules: list[Rule] | None = None,
    make: Callable[[int], World] = make_world,
) -> Score:
    score = Score()
    for seed in seeds:
        with tempfile.TemporaryDirectory() as name:
            world = write_samples(Path(name), seed, make(seed))
            engine = Engine(rules if rules is not None else load_rules())
            for _ in scan([Input(str(Path(name) / file)) for file in FILES.values()], engine):
                pass
        compare(world, engine.findings, score)
    return score


def _share(hits: int, total: int) -> str:
    return f"{hits}/{total} ({100 * hits / total:.0f}%)" if total else "-"


def table(score: Score) -> str:
    """The result as a Markdown table, ready for the README."""
    lines = [
        "| Rule | Clear attacks found | Hard attacks found | False alarms |",
        "|---|---|---|---|",
    ]
    names = sorted({rule for _, rule in [*score.hits, *score.misses]} | set(score.false_alarms))
    for rule in names:
        cells = [
            _share(score.hits[level, rule], score.hits[level, rule] + score.misses[level, rule])
            for level in ("clear", "hard")
        ]
        lines.append(f"| {rule} | {cells[0]} | {cells[1]} | {score.false_alarms[rule]} |")
    cells = []
    for level in ("clear", "hard"):
        hits = score.total(score.hits, level)
        cells.append(_share(hits, hits + score.total(score.misses, level)))
    lines.append(f"| **All** | {cells[0]} | {cells[1]} | {score.false_alarms.total()} |")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="python -m log_watch.evaluate", description="Measure the rules on sample logs."
    )
    parser.add_argument("--runs", type=int, default=20, help="number of sample days (default: 20)")
    parser.add_argument("--first-seed", type=int, default=1)
    args = parser.parse_args()
    seeds = range(args.first_seed, args.first_seed + args.runs)
    print(f"One day of logs, {args.runs} times\n")
    show(evaluate(seeds))
    print(f"\n45 days of logins by ten people, {args.runs} times\n")
    show(evaluate(seeds, make=make_weeks))


def show(score: Score) -> None:
    print(table(score))
    print(f"\nRelated findings: {score.related}. Repeats: {score.repeats}.")
    for title, counts in (("Missed", score.missed_notes), ("False alarms", score.false_notes)):
        print(f"\n{title}:")
        for note, number in counts.most_common():
            print(f"- {number} x {note}")


if __name__ == "__main__":
    main()
