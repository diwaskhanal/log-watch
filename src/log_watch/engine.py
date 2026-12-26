"""Compare events with the rules and group repeats into findings.

Memory is bounded. Each rule keeps notes for at most ``max_keys`` addresses (the
least recently seen is dropped first), and for each address only as many events
as its threshold needs.
"""

from __future__ import annotations

import ipaddress
import re
from collections import OrderedDict, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote_plus

from log_watch.baseline import Baseline
from log_watch.events import LOGIN_OK, Event
from log_watch.findings import Finding, Summary
from log_watch.rules import ConfigError, Rule
from log_watch.text import clean

# "UNION/**/SELECT" is a common way to write SQL without spaces.
_SQL_COMMENT = re.compile(r"/\*[^*]{0,40}\*/")


@dataclass(slots=True)
class Alert:
    """Something to tell the user now: a new finding, or news about an old one."""

    finding: Finding
    is_new: bool


class _State:
    """What one rule remembers about one address (or user, or log)."""

    __slots__ = ("buckets", "finding", "summary", "times", "told_at", "values", "winners")

    def __init__(self, rule: Rule, ts: float) -> None:
        self.summary = Summary(ts, ts)
        self.finding: Finding | None = None
        self.told_at = ts
        self.times: deque[float] = deque(maxlen=rule.threshold)
        self.values: OrderedDict[int, float] = OrderedDict()  # hash of the value -> last seen
        self.buckets: deque[list[float]] = deque()  # [start time, count]
        self.winners: list[str] = []  # accounts that got in (sequence rules)


def decode(text: str) -> str:
    """Undo the encodings used to hide attack text, so that patterns can see it."""
    text = text.replace("\\x", "%")  # nginx writes odd bytes as \x22
    for _ in range(2):  # twice, because %252e is a common trick
        if "%" not in text and "+" not in text:
            break
        text = unquote_plus(text, errors="replace")
    return _SQL_COMMENT.sub(" ", text) if "/*" in text else text


class AllowList:
    def __init__(self, ips: Iterable[str], users: Iterable[str]) -> None:
        self._networks = []
        for text in ips:
            try:
                self._networks.append(ipaddress.ip_network(text, strict=False))
            except ValueError as error:
                raise ConfigError(f"allow list: {text!r} is not an address or network") from error
        self._users = frozenset(users)
        self._has_ip = lru_cache(maxsize=65536)(self._look_up)

    def _look_up(self, ip: str) -> bool:
        address = ipaddress.ip_address(ip)
        return any(address in network for network in self._networks)

    def covers(self, event: Event) -> bool:
        if self._users and event.user in self._users:
            return True
        return bool(self._networks and event.ip and self._has_ip(event.ip))


class Engine:
    def __init__(
        self,
        rules: Iterable[Rule],
        *,
        allow_ips: Iterable[str] = (),
        allow_users: Iterable[str] = (),
        repeat_every: float = 900.0,
        max_keys: int = 20_000,
        max_findings: int = 10_000,
        baseline: Baseline | None = None,
    ) -> None:
        self.findings: list[Finding] = []
        self.active = [rule for rule in rules if rule.enabled]
        self.not_kept = 0  # findings beyond max_findings
        self.baseline = baseline if baseline is not None else Baseline()
        self._repeat_every = repeat_every
        self._max_keys = max_keys
        self._max_findings = max_findings
        self._allow = AllowList(allow_ips, allow_users)
        self._by_kind: dict[str, list[tuple[Rule, AllowList]]] = {}
        self._states: dict[str, OrderedDict[tuple[str, str], _State]] = {}
        for rule in self.active:
            self._states[rule.id] = OrderedDict()
            allow = AllowList(rule.allow_ips, rule.allow_users)
            for kind in {rule.event, rule.then} - {""}:
                self._by_kind.setdefault(kind, []).append((rule, allow))

    def process(self, event: Event) -> Iterator[Alert]:
        if self._allow.covers(event):
            return
        for rule, allow in self._by_kind.get(event.kind, ()):
            if rule.matches(event) and not allow.covers(event):
                alert = self._apply(rule, event)
                if alert:
                    yield alert
        if event.kind == LOGIN_OK and event.user:
            self.baseline.learn(event)  # after the rules, so a login is not compared with itself

    def _apply(self, rule: Rule, event: Event) -> Alert | None:
        note = ""
        if rule.type == "pattern":
            note = _find_pattern(rule, event)
            if not note:
                return None
        elif rule.type == "unusual":
            note = self.baseline.unusual(rule.unusual, event, logins=rule.threshold, days=rule.days)
            if not note:
                return None
        key = event.source if rule.group_by == "source" else getattr(event, rule.group_by)
        if key is None:
            return None
        key = key[:200]

        state = self._state(rule, (event.source, key), event.ts)
        if rule.unless and self._reported(rule.unless, (event.source, key), event.ts):
            state.times.clear()  # start counting again when the other rule goes quiet
            return None
        completes = rule.type == "sequence" and event.kind == rule.then
        if state.finding is None and completes and not _reached(rule, state, event.ts):
            return None  # an ordinary login
        failures = state.summary.count
        state.summary.add(event, important=completes)
        if completes:
            winner = clean(event.user or "", 60)
            if winner not in state.winners and len(state.winners) < 5:
                state.winners.append(winner)
                note = f"login as '{winner}' worked after {failures} failed logins"

        if state.finding is not None:
            _add_note(state.finding, note)
            if event.ts - state.told_at < self._repeat_every:
                return None
            state.told_at = event.ts
            return Alert(state.finding, is_new=False)

        if not (completes or self._observe(rule, state, event)):
            return None
        return self._open(rule, state, event, key, note)

    def _reported(self, rule_id: str, key: tuple[str, str], ts: float) -> bool:
        """Has the other rule an open finding for the same key?"""
        rule = next((item for item in self.active if item.id == rule_id), None)
        state = self._states[rule_id].get(key) if rule else None
        if rule is None or state is None or state.finding is None:
            return False
        return ts - state.finding.seen.last_seen <= rule.quiet

    def _state(self, rule: Rule, key: tuple[str, str], ts: float) -> _State:
        states = self._states[rule.id]
        state = states.get(key)
        if state is not None:
            states.move_to_end(key)
            gap = ts - state.summary.last_seen
            if state.finding is not None:
                stale = gap > rule.quiet
            elif rule.type == "spike":
                stale = False  # it needs its history, and trims it itself
            else:
                stale = gap > rule.window
            # A clock that jumps far back would confuse the time windows.
            if not stale and gap >= -max(rule.window, rule.quiet):
                return state
        fresh = _State(rule, ts)
        if state is not None and rule.type == "spike":
            fresh.buckets = state.buckets if ts >= state.summary.last_seen else fresh.buckets
        states[key] = fresh
        if len(states) > self._max_keys:
            states.popitem(last=False)
        return fresh

    def _observe(self, rule: Rule, state: _State, event: Event) -> bool:
        """Take in one event and say if the rule's limit is now reached."""
        if rule.type in ("pattern", "unusual"):
            return True
        if rule.type == "spike":
            return _spike(rule, state, event)
        if rule.type == "distinct":
            value = getattr(event, rule.distinct)
            if value is None:
                return False
            if rule.distinct == "path":
                value = value.partition("?")[0]
            mark = hash(value)  # a number, so that long names do not fill the memory
            state.values[mark] = event.ts
            state.values.move_to_end(mark)
            if len(state.values) > rule.threshold:
                state.values.popitem(last=False)
            oldest = next(iter(state.values.values()))
            return len(state.values) == rule.threshold and event.ts - oldest <= rule.window
        state.times.extend([event.ts] * min(event.count, rule.threshold))
        return rule.type == "count" and _reached(rule, state, event.ts)

    def _open(self, rule: Rule, state: _State, event: Event, key: str, note: str) -> Alert:
        if rule.type == "spike":
            # Ordinary errors from earlier are not part of the spike.
            recent = [b for b in state.buckets if b[0] > event.ts - rule.window]
            state.summary = Summary(recent[0][0], event.ts)
            state.summary.add(event)
            state.summary.count = int(sum(b[1] for b in recent))
        state.finding = Finding(
            rule=rule.id,
            title=rule.title,
            severity=rule.severity,
            source=event.source,
            key_type=rule.group_by,
            key=clean(key, 120) or "(empty)",
            explain=rule.explain,
            check=rule.check,
            attack_id=rule.attack_id,
            attack_name=rule.attack_name,
            seen=state.summary,
        )
        _add_note(state.finding, note)
        state.told_at = event.ts
        if len(self.findings) < self._max_findings:
            self.findings.append(state.finding)
        else:
            self.not_kept += 1
        return Alert(state.finding, is_new=True)


def _reached(rule: Rule, state: _State, ts: float) -> bool:
    return len(state.times) == rule.threshold and ts - state.times[0] <= rule.window


def _add_note(finding: Finding, note: str) -> None:
    if note and note not in finding.notes and len(finding.notes) < 5:
        finding.notes.append(note)


def _find_pattern(rule: Rule, event: Event) -> str:
    for name in rule.fields:
        text = getattr(event, name)
        if text and text != "-":
            # Pages and browser names repeat a lot, so remember answers for short texts.
            label = _search(rule, text) if len(text) <= 500 else _search.__wrapped__(rule, text)
            if label:
                return label
    return ""


@lru_cache(maxsize=20_000)
def _search(rule: Rule, text: str) -> str:
    text = decode(text)
    return next((label for label, pattern in rule.patterns if pattern.search(text)), "")


def _spike(rule: Rule, state: _State, event: Event) -> bool:
    """Compare the last window with the average window during the time before it."""
    size = rule.window / 10
    start = event.ts // size * size
    buckets = state.buckets
    if buckets and start <= buckets[-1][0]:
        buckets[-1][1] += event.count
    else:
        buckets.append([start, event.count])
    while buckets[0][0] < event.ts - rule.window - rule.baseline:
        buckets.popleft()
    edge = event.ts - rule.window
    now = sum(count for begin, count in buckets if begin > edge)
    if now < rule.threshold:
        return False
    before = sum(count for begin, count in buckets if begin <= edge)
    history = min(rule.baseline, edge - buckets[0][0])
    usual = before / max(history / rule.window, 1.0)
    return now >= rule.factor * usual
