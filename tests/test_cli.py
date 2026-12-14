"""CLI subcommand tests for NetworkScan Pro."""

from __future__ import annotations

import json
import subprocess
import sys


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "networkscanner.py", *args],
        capture_output=True,
        text=True,
        timeout=25,
    )


def test_cli_help_and_version() -> None:
    res = _run("--help")
    assert res.returncode == 0
    assert "NetworkScan Pro" in res.stdout

    ver = _run("--version")
    assert ver.returncode == 0
    assert "2.0.0" in ver.stdout


def test_cli_check_json() -> None:
    res = _run("--json", "check")
    assert res.returncode == 0
    data = json.loads(res.stdout)
    assert data["packages"]["textual"] is True
    assert data["packages"]["psutil"] is True


def test_cli_netinfo_local_json() -> None:
    res = _run("--json", "netinfo", "--type", "local")
    assert res.returncode == 0
    data = json.loads(res.stdout)
    assert "system" in data
    assert len(data["interfaces"]) >= 1


def test_cli_ping_loopback_json() -> None:
    res = _run("--json", "ping", "127.0.0.1", "--count", "2", "--interval", "0.1")
    assert res.returncode == 0
    data = json.loads(res.stdout)
    assert data["reachable"] is True
    assert data["sent"] == 2
