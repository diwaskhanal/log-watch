"""Plain text for people, with colour only on a real terminal."""

from __future__ import annotations

import os
from typing import TextIO

from log_watch.engine import Alert
from log_watch.findings import Finding, facts
from log_watch.output.report import Report

_COLOURS = {"critical": "1;31", "high": "31", "medium": "33", "low": "36"}


class Terminal:
    def __init__(self, stream: TextIO) -> None:
        self._stream = stream
        self._colour = stream.isatty() and "NO_COLOR" not in os.environ

    def _paint(self, text: str, code: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self._colour else text

    def line(self, text: str = "") -> None:
        print(text, file=self._stream, flush=True)

    def finding(self, finding: Finding, state: str = "") -> None:
        badge = self._paint(f"{finding.severity.upper():<8}", _COLOURS.get(finding.severity, "0"))
        self.line(f"{badge} {finding.title}: {self._paint(finding.key, '1')}{state}")
        for label, text in facts(finding):
            self.line(f"         {label + ':':<10} {text}")
        if finding.check:
            self.line(f"         {'Check:':<10} {finding.check}")
        self.line()

    def alert(self, alert: Alert) -> None:
        self.finding(alert.finding, "" if alert.is_new else "  (still going on)")

    def report(self, report: Report, *, details: bool = True) -> None:
        if details:
            for finding in report.findings:
                self.finding(finding)
        self.line(summary_line(report))
        for item in report.inputs:
            self.line(
                f"  {item.file} ({item.format}): {item.lines:,} lines, "
                f"{item.events:,} used, {item.broken:,} not understood"
            )
            if item.error:
                self.line(f"    Warning: {item.error}")
        if report.not_kept:
            self.line(f"  Warning: {report.not_kept:,} more findings are not shown")


def summary_line(report: Report) -> str:
    if not report.findings:
        return "No findings."
    parts = [f"{number} {name}" for name, number in report.totals().items() if number]
    word = "finding" if len(report.findings) == 1 else "findings"
    return f"{len(report.findings)} {word}: {', '.join(parts)}"
