"""The full result of a scan, and its JSON form."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from log_watch import __version__
from log_watch.findings import Finding, by_severity, when
from log_watch.rules import SEVERITIES
from log_watch.text import clean


@dataclass(slots=True)
class InputStats:
    """How many lines of one file were understood. Shown so that gaps are not hidden."""

    file: str
    format: str = "unknown"
    lines: int = 0
    events: int = 0
    ignored: int = 0
    broken: int = 0
    first: float | None = None
    last: float | None = None
    error: str = ""


@dataclass(slots=True)
class Report:
    inputs: list[InputStats]
    findings: list[Finding]
    not_kept: int = 0
    made_at: float = field(default_factory=time.time)

    def __post_init__(self) -> None:
        self.findings = by_severity(self.findings)

    def period(self) -> tuple[float, float] | None:
        first = [item.first for item in self.inputs if item.first is not None]
        last = [item.last for item in self.inputs if item.last is not None]
        return (min(first), max(last)) if first and last else None

    def totals(self) -> dict[str, int]:
        return {
            name: sum(finding.severity == name for finding in self.findings)
            for name in reversed(SEVERITIES)
        }

    def to_json(self) -> str:
        data = {
            "tool": "log-watch",
            "version": __version__,
            "schema": 1,
            "made_at": when(self.made_at),
            "made_at_epoch": self.made_at,
            "inputs": [asdict(item) for item in self.inputs],
            "not_kept": self.not_kept,
            "findings": [finding.to_dict() for finding in self.findings],
        }
        return json.dumps(data, indent=2) + "\n"

    @classmethod
    def from_json(cls, text: str) -> Report:
        """Raises ValueError if the text is not a log-watch report."""
        try:
            data: dict[str, Any] = json.loads(text)
            if data["tool"] != "log-watch" or data["schema"] != 1:
                raise ValueError("wrong kind of file")
            inputs = []
            for raw in data["inputs"]:
                item = InputStats(**raw)
                item.file, item.format = clean(str(item.file)), clean(str(item.format))
                item.error = clean(str(item.error))
                for name in ("lines", "events", "ignored", "broken"):
                    setattr(item, name, int(getattr(item, name)))
                inputs.append(item)
            findings = [Finding.from_dict(item) for item in data["findings"]]
            if any(finding.severity not in SEVERITIES for finding in findings):
                raise ValueError("unknown severity")
            return cls(inputs, findings, int(data["not_kept"]), float(data["made_at_epoch"]))
        except (KeyError, TypeError, AttributeError, ValueError, RecursionError) as error:
            raise ValueError(f"not a log-watch JSON report ({error})") from error
