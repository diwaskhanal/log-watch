"""One private file (SQLite) with past findings and what is normal for each account.

It is made only if the user asks for it with --history. It holds account names,
addresses and log lines, so only the current user may read it.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from collections.abc import Iterable
from pathlib import Path

from log_watch.baseline import DAY, Baseline, Profile
from log_watch.findings import Finding
from log_watch.rules import SEVERITIES

KEEP_DAYS = 365
_APPLICATION = 0x6C6F6777  # "logw": tells our files from other SQLite files
_VERSION = 1
_TABLES = """
CREATE TABLE finding (
    rule TEXT, source TEXT, key TEXT, first_seen REAL, last_seen REAL, severity TEXT, data TEXT,
    PRIMARY KEY (rule, source, key, first_seen)
);
CREATE INDEX finding_time ON finding (last_seen);
CREATE TABLE account (
    source TEXT, user TEXT, logins INTEGER, days INTEGER, last REAL, hours TEXT, networks TEXT,
    PRIMARY KEY (source, user)
);
"""


class HistoryError(Exception):
    """The history file cannot be used. The text is for the user."""


class History:
    def __init__(self, path: str, *, create: bool = True) -> None:
        self.path = path
        if create:
            # Made here, not by SQLite, so that nobody else can read it even for a moment.
            os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
        elif not Path(path).is_file():
            raise HistoryError(f"there is no history file {path}; make one with --history {path}")
        try:
            self._db = sqlite3.connect(path, timeout=10)
            self._prepare(create)
        except sqlite3.Error as error:
            raise HistoryError(f"cannot use {path} as a history file: {error}") from error

    def _prepare(self, create: bool) -> None:
        kind = self._db.execute("PRAGMA application_id").fetchone()[0]
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        tables = self._db.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]
        if create and not (kind or version or tables):
            self._db.executescript(
                f"BEGIN;{_TABLES}PRAGMA application_id={_APPLICATION};"
                f"PRAGMA user_version={_VERSION};COMMIT;"
            )
        elif kind != _APPLICATION:
            self._db.close()
            raise HistoryError(f"{self.path} is not a log-watch history file")
        elif version != _VERSION:
            self._db.close()
            raise HistoryError(f"{self.path} was made by another version of log-watch")

    def close(self) -> None:
        self._db.close()

    def load_baseline(self) -> Baseline:
        baseline = Baseline()
        rows = self._db.execute(
            "SELECT source, user, logins, days, last, hours, networks FROM account ORDER BY last"
        )
        try:
            for source, user, logins, days, last, hours, networks in rows:
                profile = Profile(logins, days, last, json.loads(hours), json.loads(networks))
                if len(profile.hours) != 24:
                    raise ValueError("wrong number of hours")
                baseline.profiles[source, user] = profile
        except (sqlite3.Error, ValueError, TypeError) as error:
            raise HistoryError(f"{self.path} is damaged: {error}") from error
        return baseline

    def save(self, findings: Iterable[Finding], baseline: Baseline) -> None:
        """Save everything new in one step: all of it, or nothing."""
        try:
            with self._db:
                self._db.executemany(
                    "INSERT OR REPLACE INTO finding VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        (
                            item.rule,
                            item.source,
                            item.key,
                            item.seen.first_seen,
                            item.seen.last_seen,
                            item.severity,
                            json.dumps(item.to_dict()),
                        )
                        for item in findings
                    ),
                )
                self._db.executemany(
                    "INSERT OR REPLACE INTO account VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        (
                            *key,
                            profile.logins,
                            profile.days,
                            profile.last,
                            json.dumps(profile.hours),
                            json.dumps(profile.networks),
                        )
                        for key in baseline.changed
                        if (profile := baseline.profiles.get(key))
                    ),
                )
                oldest = time.time() - KEEP_DAYS * DAY
                self._db.execute("DELETE FROM finding WHERE last_seen < ?", (oldest,))
                self._db.execute("DELETE FROM account WHERE last < ?", (oldest,))
        except sqlite3.Error as error:
            raise HistoryError(f"could not save to {self.path}: {error}") from error
        baseline.changed.clear()

    def findings(self, since: float = 0.0, limit: int = 5000) -> list[Finding]:
        """The newest findings that were still going on after ``since``."""
        try:
            rows = self._db.execute(
                "SELECT data FROM finding WHERE last_seen >= ? ORDER BY last_seen DESC LIMIT ?",
                (since, limit),
            ).fetchall()
            found = [Finding.from_dict(json.loads(data)) for (data,) in rows]
        except (sqlite3.Error, ValueError, KeyError, TypeError, AttributeError) as error:
            raise HistoryError(f"cannot read {self.path}: {error}") from error
        return [item for item in found if item.severity in SEVERITIES]
