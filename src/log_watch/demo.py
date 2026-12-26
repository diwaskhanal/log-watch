"""A made-up password attack, to see log-watch work without a server.

The lines go through the same parser and rules as real logs. Nothing is written
to disk and nothing is sent. The addresses are reserved for documentation.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import TextIO

from log_watch.engine import Engine
from log_watch.output.report import Report
from log_watch.output.terminal import Terminal
from log_watch.pipeline import Input
from log_watch.rules import load_rules

_OFFICE, _ATTACKER = "198.51.100.20", "203.0.113.50"
STORY = (
    ("Deepa logs in from the office. Nothing is wrong.", ["Accepted"], _OFFICE),
    ("Someone else starts to guess Deepa's password.", ["Failed"] * 12, _ATTACKER),
    ("One guess was right.", ["Accepted"], _ATTACKER),
)


def run(stream: TextIO, wait: float = 0.4, sleep: Callable[[float], None] = time.sleep) -> Report:
    """Play the attack; ``wait`` is the time between two lines in seconds."""
    terminal = Terminal(stream)
    log = Input("auth=-", live=True)
    log.stats.file = "made-up auth.log"
    engine = Engine(load_rules())
    terminal.line("A made-up attack. Nothing leaves this computer and no file is written.")
    for text, results, ip in STORY:
        sleep(wait * 3)
        terminal.line(f"\n# {text}\n")
        for result in results:
            sleep(wait)
            now = time.strftime("%b %d %H:%M:%S", time.gmtime())
            line = f"{now} web1 sshd[812]: {result} password for deepa from {ip} port 5000 ssh2"
            terminal.line(line)
            event = log.event(line)
            for alert in engine.process(event) if event else ():
                terminal.line()
                terminal.alert(alert)
                sleep(wait * 5)
    report = Report([log.stats], engine.findings, engine.not_kept)
    terminal.report(report, details=False)
    return report
