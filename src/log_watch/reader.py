"""Read log lines from finished files and from files that are still growing.

Memory use stays small whatever the file size: lines are read one at a time and
very long lines are cut.
"""

from __future__ import annotations

import contextlib
import gzip
import os
import time
from collections.abc import Iterator
from pathlib import Path
from typing import IO, BinaryIO, cast

MAX_LINE = 16 * 1024
_CHUNK = 256 * 1024


def _decode(data: bytes) -> str:
    return data[:MAX_LINE].rstrip(b"\r\n").decode("utf-8", errors="replace")


def iter_lines(stream: IO[bytes]) -> Iterator[str]:
    """Yield text lines. Bad bytes are replaced; anything past MAX_LINE is dropped."""
    while data := stream.readline(MAX_LINE + 1):
        rest = data
        while not rest.endswith(b"\n") and (rest := stream.readline(_CHUNK)):
            pass
        yield _decode(data)


@contextlib.contextmanager
def open_log(path: str) -> Iterator[IO[bytes]]:
    """Open a log for one read from start to end; ``.gz`` files are unpacked on the fly."""
    if path.endswith(".gz"):
        with gzip.open(path, "rb") as packed:
            yield cast(IO[bytes], packed)
    else:
        with open(path, "rb") as plain:
            yield plain


class _OpenFile:
    """One open file and the unfinished line at its end."""

    def __init__(self, path: Path) -> None:
        self.stream: BinaryIO = open(path, "rb", buffering=0)  # noqa: SIM115
        info = os.fstat(self.stream.fileno())
        self.identity = (info.st_dev, info.st_ino)
        self.last_data = time.monotonic()
        self._partial = b""
        self._head = b""

    def go_to_end(self) -> None:
        self.stream.seek(0, os.SEEK_END)
        self._remember_head()

    def _remember_head(self) -> None:
        if len(self._head) < 64:
            self._head = os.pread(self.stream.fileno(), 64, 0)

    def was_restarted(self) -> bool:
        """True if the file was emptied and reused (logrotate's "copytruncate")."""
        if os.fstat(self.stream.fileno()).st_size < self.stream.tell():
            return True
        # It may have grown past our position again, so compare the first bytes too.
        return os.pread(self.stream.fileno(), len(self._head), 0) != self._head

    def restart(self) -> None:
        self.stream.seek(0)
        self._partial, self._head = b"", b""

    def lines(self) -> Iterator[str]:
        """Yield the complete lines that are new since the last call."""
        while data := self.stream.read(_CHUNK):
            self.last_data = time.monotonic()
            self._remember_head()
            *complete, tail = (self._partial + data).split(b"\n")
            # Keep only the start of an endless line, so that memory stays small.
            self._partial = tail[:MAX_LINE]
            for line in complete:
                yield _decode(line)

    def leftover(self) -> Iterator[str]:
        if self._partial:
            yield _decode(self._partial)
            self._partial = b""

    def close(self) -> None:
        self.stream.close()


class Follower:
    """Follow a live log file, like ``tail -F``.

    Handles both common ways of log rotation: the file is renamed and a new one
    is made, or the file is copied and emptied in place. After a rename the old
    file is still read for a while, because servers often write a few more
    lines to it before they switch.
    """

    def __init__(self, path: str, *, from_start: bool = False, grace: float = 10.0) -> None:
        self.path = Path(path)
        self.rotations = 0
        self._grace = grace
        self._current: _OpenFile | None = None
        self._old: list[_OpenFile] = []
        if self.path.exists():
            self._current = _OpenFile(self.path)
            if not from_start:
                self._current.go_to_end()

    def poll(self) -> Iterator[str]:
        """Yield all lines that are ready now. Call this again and again."""
        for old in list(self._old):
            yield from old.lines()
            if time.monotonic() - old.last_data > self._grace:
                yield from old.leftover()
                old.close()
                self._old.remove(old)

        if self._current is not None:
            if self._current.was_restarted():
                self.rotations += 1
                self._current.restart()
            yield from self._current.lines()

        try:
            info = os.stat(self.path)
        except FileNotFoundError:
            return  # between the rename and the new file; look again next time
        if self._current is not None and self._current.identity == (info.st_dev, info.st_ino):
            return
        try:
            fresh = _OpenFile(self.path)
        except FileNotFoundError:
            return
        if self._current is not None:
            self.rotations += 1
            self._current.last_data = time.monotonic()
            self._old.append(self._current)
        self._current = fresh
        yield from fresh.lines()

    def close(self) -> Iterator[str]:
        """Yield unfinished last lines, then close everything."""
        for item in [*self._old, *([self._current] if self._current else [])]:
            yield from item.leftover()
            item.close()
        self._old, self._current = [], None
