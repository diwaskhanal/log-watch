from __future__ import annotations

import gzip
import io
import os
import shutil
from pathlib import Path

from log_watch.reader import MAX_LINE, Follower, iter_lines, open_log


def add(path: Path, text: str) -> None:
    with path.open("a") as file:
        file.write(text)


def test_lines_with_bad_bytes_long_lines_and_no_last_newline() -> None:
    long = b"x" * (3 * 1024 * 1024)
    data = b"one\r\n\xff\xfe\n" + long + b"\nlast"
    lines = list(iter_lines(io.BytesIO(data)))
    assert lines[0] == "one" and lines[1] == "\ufffd\ufffd" and lines[3] == "last"
    assert len(lines) == 4 and len(lines[2]) == MAX_LINE


def test_gzip(tmp_path: Path) -> None:
    path = tmp_path / "a.log.1.gz"
    path.write_bytes(gzip.compress(b"one\ntwo\n"))
    with open_log(str(path)) as stream:
        assert list(iter_lines(stream)) == ["one", "two"]


def test_follow_new_lines_and_half_lines(tmp_path: Path) -> None:
    path = tmp_path / "a.log"
    path.write_text("old\n")
    follower = Follower(str(path))
    assert list(follower.poll()) == []
    add(path, "new\nhal")
    assert list(follower.poll()) == ["new"]
    add(path, "f\n")
    assert list(follower.poll()) == ["half"]
    add(path, "end")
    assert list(follower.poll()) == [] and list(follower.close()) == ["end"]


def test_follow_from_start_and_missing_file(tmp_path: Path) -> None:
    path = tmp_path / "a.log"
    follower = Follower(str(path))
    assert list(follower.poll()) == []
    path.write_text("first\n")
    assert list(follower.poll()) == ["first"]
    assert follower.rotations == 0
    assert list(Follower(str(path), from_start=True).poll()) == ["first"]


def test_rotation_by_rename_loses_nothing(tmp_path: Path) -> None:
    path, old = tmp_path / "a.log", tmp_path / "a.log.1"
    path.write_text("")
    follower = Follower(str(path), grace=0.0)
    add(path, "1\n")
    assert list(follower.poll()) == ["1"]
    add(path, "2\n")  # written after the last look, before the rename
    path.rename(old)
    add(old, "3\n")  # the server still has the old file open
    assert list(follower.poll()) == ["2", "3"]
    path.write_text("4\n")
    assert list(follower.poll()) == ["4"]
    add(old, "5\n")  # even later, still in the old file
    add(path, "6\n")
    assert list(follower.poll()) == ["5", "6"]
    assert follower.rotations == 1


def test_rotation_by_copy_and_truncate(tmp_path: Path) -> None:
    path = tmp_path / "a.log"
    path.write_text("line one\nline two\n")
    follower = Follower(str(path))
    shutil.copy(path, tmp_path / "a.log.1")
    os.truncate(path, 0)
    add(path, "new\n")
    assert list(follower.poll()) == ["new"]
    assert follower.rotations == 1


def test_truncate_is_noticed_even_if_the_new_file_is_already_longer(tmp_path: Path) -> None:
    path = tmp_path / "a.log"
    path.write_text("10:00 a\n")
    follower = Follower(str(path))
    path.write_text("11:00 b\n11:01 c\n11:02 d\n")
    assert list(follower.poll()) == ["11:00 b", "11:01 c", "11:02 d"]


def test_endless_line_does_not_fill_memory(tmp_path: Path) -> None:
    path = tmp_path / "a.log"
    path.write_text("")
    follower = Follower(str(path))
    for _ in range(20):
        add(path, "x" * 1_000_000)
        assert list(follower.poll()) == []
    assert follower._current is not None and len(follower._current._partial) <= MAX_LINE
    add(path, "\nnext\n")
    assert list(follower.poll())[1] == "next"
