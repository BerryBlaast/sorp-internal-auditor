"""Injectable nmap runner: success, missing binary, timeout, non-zero exit."""

from __future__ import annotations

import subprocess

import pytest

from sorp.discovery import nmap_runner


def _completed(argv: list[str], returncode: int = 0, stdout: str = "", stderr: str = ""):
    return subprocess.CompletedProcess(argv, returncode, stdout=stdout, stderr=stderr)


def test_run_returns_xml() -> None:
    result = nmap_runner.run(
        ["nmap", "-sn"], runner=lambda argv, **kwargs: _completed(argv, stdout="<nmaprun/>")
    )
    assert result.xml == "<nmaprun/>"
    assert result.returncode == 0
    assert result.argv == ("nmap", "-sn")


def test_missing_binary_raises() -> None:
    def boom(argv, **kwargs):
        raise FileNotFoundError("nmap")

    with pytest.raises(nmap_runner.NmapNotFound):
        nmap_runner.run(["nmap"], runner=boom)


def test_timeout_raises() -> None:
    def boom(argv, **kwargs):
        raise subprocess.TimeoutExpired("nmap", 1)

    with pytest.raises(nmap_runner.NmapTimeout):
        nmap_runner.run(["nmap"], runner=boom, timeout=1)


def test_nonzero_exit_raises() -> None:
    with pytest.raises(nmap_runner.NmapError, match="exited with 2"):
        nmap_runner.run(
            ["nmap"],
            runner=lambda argv, **kwargs: _completed(argv, returncode=2, stderr="bad args"),
        )


def test_scan_argv_privileged() -> None:
    argv = nmap_runner.build_scan_argv(["10.0.0.5"], [445, 139], privileged=True)
    assert argv[:2] == ["nmap", "-sS"]
    assert "-Pn" in argv
    assert "-oX" in argv and "-" in argv
    assert argv[argv.index("-p") + 1] == "445,139"
    assert argv[-1] == "10.0.0.5"
    assert "--script" in argv


def test_scan_argv_unprivileged_uses_connect_scan() -> None:
    argv = nmap_runner.build_scan_argv(["10.0.0.5"], [445], privileged=False)
    assert argv[1] == "-sT"


def test_sweep_argv() -> None:
    argv = nmap_runner.build_sweep_argv(["10.0.0.5"])
    assert argv[:4] == ["nmap", "-sn", "-oX", "-"]


def test_version_argv() -> None:
    assert nmap_runner.build_version_argv() == ["nmap", "--version"]
