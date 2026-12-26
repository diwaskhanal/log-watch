"""The command line: scan, follow, report, dashboard, rules and demo."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import signal
import sys
import time
import webbrowser
from collections.abc import Iterator
from pathlib import Path
from types import FrameType

from log_watch import __version__, demo
from log_watch.config import Config, load_config
from log_watch.dashboard import make_server
from log_watch.engine import Alert, Engine
from log_watch.findings import Finding
from log_watch.history import History, HistoryError
from log_watch.notify import Notifier, make_channels
from log_watch.output.html import render
from log_watch.output.report import Report
from log_watch.output.terminal import Terminal
from log_watch.pipeline import Input, scan
from log_watch.reader import Follower, iter_lines
from log_watch.rules import SEVERITIES, ConfigError, Rule
from log_watch.text import clean

_SAVE_EVERY = 5.0  # seconds; follow does not write to the history file more often


def warn(text: str) -> None:
    print(f"log-watch: {text}", file=sys.stderr, flush=True)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-watch",
        description="Reads server logs, spots suspicious activity and sends alerts. "
        "It only watches and reports; it never blocks anything.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    settings = argparse.ArgumentParser(add_help=False)
    settings.add_argument("-c", "--config", metavar="FILE", help="settings file (TOML)")
    settings.add_argument(
        "--rules", action="append", default=[], metavar="FILE", help="extra rule file"
    )

    running = argparse.ArgumentParser(add_help=False)
    running.add_argument(
        "logs",
        nargs="+",
        metavar="LOG",
        help="log file, or - for standard input. The type is found by itself; "
        "to set it, write auth=FILE, web=FILE or odoo=FILE",
    )
    running.add_argument(
        "--output", choices=("text", "json"), default="text", help="what to print (default: text)"
    )
    running.add_argument("--json", metavar="FILE", help="also save the result as JSON")
    running.add_argument(
        "--history",
        metavar="FILE",
        help="remember findings and normal logins in this file, for the "
        "unusual-login rules and the dashboard",
    )
    running.add_argument("--html", metavar="FILE", help="also save the result as a web page")
    running.add_argument(
        "--send-alerts",
        action="store_true",
        help="send alerts as set in the config file (off by default)",
    )

    command = commands.add_parser(
        "scan", parents=[settings, running], help="read finished log files"
    )
    command.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        help="end with exit code 1 if there is a finding this serious",
    )

    command = commands.add_parser(
        "follow", parents=[settings, running], help="watch live log files until stopped"
    )
    command.add_argument(
        "--from-start", action="store_true", help="also read what is already in the files"
    )
    command.add_argument(
        "--every",
        type=float,
        default=0.5,
        metavar="SECONDS",
        help="how often to look for new lines (default: 0.5)",
    )

    command = commands.add_parser("report", help="turn a saved JSON result into a web page")
    command.add_argument("result", metavar="JSON", help="file made with --json")
    command.add_argument("-o", "--html", metavar="FILE", help="web page to write")

    command = commands.add_parser(
        "dashboard", help="show past alerts in the browser, on this computer only"
    )
    command.add_argument("history", metavar="FILE", help="file made with --history")
    command.add_argument("--port", type=int, default=8321, help="default: 8321; 0 picks a free one")
    command.add_argument("--no-browser", action="store_true", help="only print the address")

    command = commands.add_parser("rules", parents=[settings], help="list, explain and check rules")
    command.add_argument("rule", nargs="?", metavar="ID", help="show one rule in full")

    command = commands.add_parser("demo", help="play a made-up attack and watch it get caught")
    command.add_argument("--fast", action="store_true", help="do not pause between the lines")
    return parser


def _make_engine(config: Config, history: History | None) -> Engine:
    return Engine(
        config.rules,
        allow_ips=config.allow_ips,
        allow_users=config.allow_users,
        repeat_every=config.alerts.repeat_every,
        baseline=history.load_baseline() if history else None,
    )


def _make_notifier(config: Config, wanted: bool) -> Notifier | None:
    if not wanted:
        return None
    return Notifier(make_channels(config.alerts), config.alerts.min_severity, warn)


def _save(report: Report, args: argparse.Namespace) -> None:
    # Findings hold log text, so only the current user may read the files.
    for name, make in ((args.json, report.to_json), (args.html, lambda: render(report))):
        if name:
            handle = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(handle, "w", encoding="utf-8") as file:
                file.write(make())


def _finish(
    report: Report,
    args: argparse.Namespace,
    engine: Engine,
    notifier: Notifier | None,
    history: History | None,
) -> None:
    try:
        try:
            _save(report, args)
        finally:
            if history:
                history.save(engine.findings, engine.baseline)
                history.close()
    finally:  # a full disk must not hold back the alerts
        if notifier:
            notifier.close()


def _scan(args: argparse.Namespace) -> int:
    config = load_config(args.config, tuple(args.rules))
    inputs = [Input(spec, config.zone) for spec in args.logs]
    history = History(args.history) if args.history else None
    engine = _make_engine(config, history)
    notifier = _make_notifier(config, args.send_alerts)
    for alert in scan(inputs, engine):
        if notifier and alert.is_new:  # a finished file has no "still going on"
            notifier.add(alert)
    report = Report([item.stats for item in inputs], engine.findings, engine.not_kept)
    try:
        if args.output == "json":
            sys.stdout.write(report.to_json())
        else:
            Terminal(sys.stdout).report(report)
    finally:  # also when the output is cut off, as in "log-watch scan ... | head"
        _finish(report, args, engine, notifier, history)
    for item in inputs:
        if item.stats.error:
            warn(f"{item.stats.file}: {item.stats.error}")
    if (notifier and notifier.failed) or any(item.stats.error for item in inputs):
        return 2
    if args.fail_on:
        serious = SEVERITIES[SEVERITIES.index(args.fail_on) :]
        return int(any(finding.severity in serious for finding in engine.findings))
    return 0


def _live_lines(inputs: list[Input], from_start: bool, every: float) -> Iterator[tuple[Input, str]]:
    if inputs[0].path == "-":
        for line in iter_lines(sys.stdin.buffer):
            yield inputs[0], line
        return
    followers = []
    for item in inputs:
        if not Path(item.path).exists():
            warn(f"{item.stats.file} does not exist yet; waiting for it")
        # A file that appears later is new, so it is always read from its start.
        followers.append((item, Follower(item.path, from_start=from_start)))
    while True:
        for item, follower in followers:
            before = follower.rotations
            try:
                for line in follower.poll():
                    yield item, line
            except OSError as error:
                if not item.stats.error:
                    warn(f"{item.stats.file}: {clean(str(error))}; will keep trying")
                item.stats.error = f"could not be read for a while: {clean(str(error))}"
            if follower.rotations != before:
                warn(f"{item.stats.file} was rotated; reading the new file")
        time.sleep(every)


def _stop(_signal: int, _frame: FrameType | None) -> None:
    raise KeyboardInterrupt


def _follow(args: argparse.Namespace) -> int:
    config = load_config(args.config, tuple(args.rules))
    if "-" in [spec.rpartition("=")[2] for spec in args.logs] and len(args.logs) > 1:
        raise ConfigError("follow can read standard input (-) only on its own")
    if not 0.05 <= args.every <= 3600:
        raise ConfigError("--every must be between 0.05 and 3600 seconds")
    inputs = [Input(spec, config.zone, live=True) for spec in args.logs]
    history = History(args.history) if args.history else None
    engine = _make_engine(config, history)
    notifier = _make_notifier(config, args.send_alerts)
    terminal = Terminal(sys.stdout)
    signal.signal(signal.SIGTERM, _stop)  # sent by "docker stop" and systemd

    def tell(alert: Alert) -> None:
        if notifier:  # first, because printing can fail
            notifier.add(alert)
        if args.output == "json":
            print(json.dumps(alert.finding.to_dict() | {"new": alert.is_new}), flush=True)
        else:
            terminal.alert(alert)

    warn(f"watching {len(inputs)} log(s) with {len(engine.active)} rules; press Ctrl+C to stop")
    unsaved: list[Finding] = []
    save_at = 0.0
    try:
        for item, line in _live_lines(inputs, args.from_start, args.every):
            event = item.event(line)
            if event is not None:
                for alert in engine.process(event):
                    tell(alert)
                    unsaved.append(alert.finding)
                now = time.monotonic()
                if history and (unsaved or engine.baseline.changed) and now >= save_at:
                    history.save(unsaved, engine.baseline)
                    unsaved.clear()
                    save_at = now + _SAVE_EVERY
    except KeyboardInterrupt:
        pass
    finally:
        report = Report([item.stats for item in inputs], engine.findings, engine.not_kept)
        _finish(report, args, engine, notifier, history)
    Terminal(sys.stderr).report(report, details=False)
    return 0


def _report(args: argparse.Namespace) -> int:
    try:
        report = Report.from_json(Path(args.result).read_text(encoding="utf-8"))
    except ValueError as error:
        raise ConfigError(f"{args.result}: {error}") from error
    if args.html:
        args.json = None
        _save(report, args)
        warn(f"wrote {args.html}")
    else:
        Terminal(sys.stdout).report(report)
    return 0


def _dashboard(args: argparse.Namespace) -> int:
    if not 0 <= args.port <= 65535:
        raise ConfigError("--port must be between 0 and 65535")
    try:
        server, address = make_server(args.history, args.port)
    except OSError as error:
        raise ConfigError(f"cannot use port {args.port}: {error}; try --port 0") from error
    signal.signal(signal.SIGTERM, _stop)
    warn(f"dashboard at {address}")
    warn("anyone with this address can read it on this computer; press Ctrl+C to stop")
    with server:
        if not args.no_browser:
            webbrowser.open(address)
        with contextlib.suppress(KeyboardInterrupt):
            server.serve_forever()
    return 0


def _describe(rule: Rule) -> Iterator[str]:
    yield f"{rule.id} ({rule.severity}{'' if rule.enabled else ', turned off'})"
    yield f"  {rule.title}. {rule.explain}"
    yield f"  Check:     {rule.check}"
    if rule.attack_id:
        yield f"  ATT&CK:    {rule.attack_id} {rule.attack_name}"
    yield f"  Looks at:  {rule.event} in {', '.join(rule.sources)}, grouped by {rule.group_by}"
    if rule.type == "pattern":
        for name, pattern in rule.patterns:
            yield f"  Pattern:   {name}: {pattern.pattern}"
    elif rule.type == "unusual":
        yield f"  Limit:     needs {rule.threshold} earlier logins on {rule.days} different days"
    else:
        what = f"different {rule.distinct} values" if rule.type == "distinct" else "events"
        limit = f"  Limit:     {rule.threshold} {what} in {rule.window:g} seconds"
        if rule.type == "sequence":
            limit += f", then {rule.then}"
        if rule.type == "spike":
            limit += f", and {rule.factor:g} times the usual rate"
        yield limit


def _rules(args: argparse.Namespace) -> int:
    rules = load_config(args.config, tuple(args.rules)).rules
    if args.rule:
        chosen = [rule for rule in rules if rule.id == args.rule]
        if not chosen:
            raise ConfigError(f"there is no rule {args.rule!r}")
        print("\n".join(_describe(chosen[0])))
        return 0
    for rule in rules:
        state = rule.severity if rule.enabled else "off"
        print(f"{rule.id:<24} {state:<9} {rule.attack_id or '-':<10} {rule.title}")
    return 0


def _demo(args: argparse.Namespace) -> int:
    demo.run(sys.stdout, 0.0 if args.fast else 0.4)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    commands = {
        "scan": _scan,
        "follow": _follow,
        "report": _report,
        "dashboard": _dashboard,
        "rules": _rules,
        "demo": _demo,
    }
    run = commands[args.command]
    try:
        return run(args)
    except (ConfigError, HistoryError) as error:
        warn(str(error))
    except BrokenPipeError:  # for example "log-watch scan ... | head"
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    except OSError as error:
        warn(str(error))
    except KeyboardInterrupt:
        return 130
    return 2
