from __future__ import annotations

import gzip
import io
import json
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from log_watch.cli import main
from tests.conftest import run_with_closed_output

LOGS = [f"examples/logs/{name}" for name in ("auth.log", "access.log", "odoo.log")]


def ssh_lines(count: int, ip: str = "203.0.113.9") -> str:
    now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    line = f"{now} h sshd[1]: Failed password for root from {ip} port 1 ssh2\n"
    return line * count


def test_scan_writes_all_outputs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    result, page, page2 = tmp_path / "r.json", tmp_path / "r.html", tmp_path / "r2.html"
    assert main(["scan", *LOGS, "--json", str(result), "--html", str(page)]) == 0
    assert "Login worked after many failures" in capsys.readouterr().out
    assert result.stat().st_mode & 0o077 == 0
    assert main(["report", str(result), "-o", str(page2)]) == 0
    assert page.read_text() == page2.read_text()


def test_scan_json_and_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", LOGS[0], "--output", "json", "--fail-on", "critical"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["inputs"][0]["format"] == "auth" and data["findings"]


def test_scan_standard_input(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    text = io.TextIOWrapper(io.BytesIO(ssh_lines(10).encode()))
    monkeypatch.setattr(sys, "stdin", text)
    assert main(["scan", "-"]) == 0
    assert "203.0.113.9" in capsys.readouterr().out


def test_damaged_gzip_is_reported(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "a.gz"
    path.write_bytes(gzip.compress(ssh_lines(5000).encode())[:-30])
    assert main(["scan", str(path)]) == 2
    assert "reading stopped early" in capsys.readouterr().err


@pytest.mark.parametrize(
    "args",
    [
        ["scan", "/no/such/file"],
        ["scan", LOGS[0], "-c", "/no/such/file"],
        ["scan", LOGS[0], "--send-alerts"],
        ["report", LOGS[0]],
        ["rules", "no-such-rule"],
        ["follow", "-", LOGS[0]],
    ],
)
def test_mistakes_give_one_clear_line(args: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main(args) == 2
    error = capsys.readouterr().err
    assert error.startswith("log-watch: ") and "Traceback" not in error


def test_rules_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    assert "T1110.003" in capsys.readouterr().out
    assert main(["rules", "brute-force"]) == 0
    assert "10 events in 300 seconds" in capsys.readouterr().out


@pytest.mark.parametrize("rotate", ["rename", "truncate"])
def test_follow_through_rotation(tmp_path: Path, rotate: str) -> None:
    """The real program, on a real file, with an attack split by a log rotation."""
    path, result = tmp_path / "auth.log", tmp_path / "r.json"
    path.write_text(ssh_lines(3, "192.0.2.1"))
    command = [sys.executable, "-m", "log_watch", "follow", str(path)]
    command += ["--every", "0.05", "--output", "json", "--json", str(result)]
    with subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    ) as process:
        assert process.stdout and process.stderr
        assert "watching 1 log" in process.stderr.readline()
        time.sleep(0.3)
        with path.open("a") as file:
            file.write(ssh_lines(6))
        time.sleep(0.3)
        if rotate == "rename":
            path.rename(tmp_path / "auth.log.1")
            path.write_text(ssh_lines(4))
        else:
            path.write_text("")
            time.sleep(0.2)
            path.write_text(ssh_lines(4))
        alert = json.loads(process.stdout.readline())
        time.sleep(0.3)
        process.send_signal(signal.SIGTERM)
        _, errors = process.communicate(timeout=10)
    assert process.returncode == 0
    assert (alert["rule"], alert["key"], alert["new"]) == ("brute-force", "203.0.113.9", True)
    assert "was rotated" in errors
    assert json.loads(result.read_text())["findings"][0]["count"] == 10


@pytest.mark.parametrize("command", [["scan"], ["follow", "--from-start"]])
def test_cut_output_does_not_lose_the_files(command: list[str], tmp_path: Path) -> None:
    log, result, page = tmp_path / "auth.log", tmp_path / "r.json", tmp_path / "r.html"
    log.write_text(ssh_lines(10))
    options = ["--json", str(result), "--html", str(page)]
    assert run_with_closed_output(*command, str(log), *options) == 2
    assert json.loads(result.read_text())["findings"]
    assert "203.0.113.9" in page.read_text()
