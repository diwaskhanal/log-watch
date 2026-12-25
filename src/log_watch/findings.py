"""A finding is one attack (or fault) with everything that was seen of it."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from log_watch.events import Event
from log_watch.text import clean

MAX_NAMES = 50  # different users, paths or addresses to remember per finding
MAX_EVIDENCE = 5


def when(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def duration(start: float, end: float) -> str:
    total = int(end - start)
    if total < 60:
        return f"{total}s"
    if total < 3600:
        return f"{total // 60}m {total % 60}s"
    return f"{total // 3600}h {total % 3600 // 60}m"


@dataclass(slots=True)
class Evidence:
    file: str
    line: int
    text: str


@dataclass(slots=True)
class Summary:
    """Small, bounded notes about a run of matching events. All text is cleaned here."""

    first_seen: float
    last_seen: float
    count: int = 0
    users: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    statuses: Counter[int] = field(default_factory=Counter)
    evidence: list[Evidence] = field(default_factory=list)

    def add(self, event: Event, *, important: bool = False) -> None:
        self.first_seen = min(self.first_seen, event.ts)
        self.last_seen = max(self.last_seen, event.ts)
        self.count += event.count
        if event.user is not None:
            _remember(self.users, event.user)
        if event.ip:
            _remember(self.ips, event.ip)
        if event.path:
            _remember(self.paths, event.path)
        if event.status:
            self.statuses[event.status] += 1
        if len(self.evidence) < MAX_EVIDENCE or important:
            if len(self.evidence) >= MAX_EVIDENCE:
                del self.evidence[-1]
            self.evidence.append(Evidence(clean(event.file), event.line_no, clean(event.raw)))


def _remember(names: list[str], value: str) -> None:
    if len(names) < MAX_NAMES:
        value = clean(value, 120) or "(empty)"
        if value not in names:
            names.append(value)


@dataclass(slots=True)
class Finding:
    rule: str
    title: str
    severity: str
    source: str
    key_type: str
    key: str
    explain: str
    check: str
    attack_id: str
    attack_name: str
    seen: Summary
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        seen = self.seen
        return {
            "rule": self.rule,
            "title": self.title,
            "severity": self.severity,
            "source": self.source,
            "key_type": self.key_type,
            "key": self.key,
            "first_seen": when(seen.first_seen),
            "last_seen": when(seen.last_seen),
            "first_seen_epoch": seen.first_seen,
            "last_seen_epoch": seen.last_seen,
            "count": seen.count,
            "notes": self.notes,
            "users": seen.users,
            "ips": seen.ips,
            "paths": seen.paths,
            "statuses": {str(code): number for code, number in sorted(seen.statuses.items())},
            "attack_id": self.attack_id,
            "attack_name": self.attack_name,
            "explain": self.explain,
            "check": self.check,
            "evidence": [
                {"file": item.file, "line": item.line, "text": item.text} for item in seen.evidence
            ],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        """Rebuild from JSON. The file may have been changed, so clean the text again."""

        def texts(name: str) -> list[str]:
            return [clean(str(item)) for item in data[name]]

        def text(name: str) -> str:
            return clean(str(data[name]), 1000)

        return cls(
            rule=text("rule"),
            title=text("title"),
            severity=text("severity"),
            source=text("source"),
            key_type=text("key_type"),
            key=text("key"),
            explain=text("explain"),
            check=text("check"),
            attack_id=text("attack_id"),
            attack_name=text("attack_name"),
            notes=texts("notes"),
            seen=Summary(
                first_seen=float(data["first_seen_epoch"]),
                last_seen=float(data["last_seen_epoch"]),
                count=int(data["count"]),
                users=texts("users"),
                ips=texts("ips"),
                paths=texts("paths"),
                statuses=Counter({int(k): int(v) for k, v in data["statuses"].items()}),
                evidence=[
                    Evidence(clean(str(item["file"])), int(item["line"]), clean(str(item["text"])))
                    for item in data["evidence"]
                ],
            ),
        )


def facts(finding: Finding) -> list[tuple[str, str]]:
    """The details worth showing, as (label, text) pairs, for every kind of output."""
    seen = finding.seen
    result = [
        (
            "When",
            f"{when(seen.first_seen)}, for {duration(seen.first_seen, seen.last_seen)}"
            if seen.last_seen - seen.first_seen >= 1
            else when(seen.first_seen),
        ),
        ("Events", f"{seen.count} in the {finding.source} log"),
    ]
    result += [("Note", note) for note in finding.notes]
    if seen.users:
        result.append(("Accounts", some(seen.users)))
    if finding.key_type != "ip" and seen.ips:
        result.append(("Addresses", some(seen.ips)))
    if seen.paths:
        result.append(("Requests", some(seen.paths, 4)))
    if seen.statuses:
        codes = ", ".join(f"{code} x{number}" for code, number in seen.statuses.most_common(5))
        result.append(("Answers", codes))
    if finding.attack_id:
        result.append(("ATT&CK", f"{finding.attack_id} {finding.attack_name}"))
    return result


def some(names: list[str], limit: int = 6) -> str:
    shown = ", ".join(names[:limit])
    if len(names) >= MAX_NAMES:
        return f"{shown} and at least {len(names) - limit} more"
    return f"{shown} and {len(names) - limit} more" if len(names) > limit else shown


def by_severity(findings: Iterable[Finding]) -> list[Finding]:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(findings, key=lambda item: (order.get(item.severity, 4), item.seen.first_seen))
