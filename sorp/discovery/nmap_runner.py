"""Thin, injectable nmap wrapper.

The command is *built* here and *executed* through a callable so tests can pass a
fake runner (no nmap binary, no network). XML always goes to stdout via ``-oX -``.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from typing import Callable, Sequence

DEFAULT_BINARY = "nmap"
DEFAULT_TIMING = "-T3"
SIGNING_SCRIPT = "smb2-security-mode"


class NmapError(RuntimeError):
    """Base class for nmap invocation failures."""


class NmapNotFound(NmapError):
    """nmap is not installed or not on PATH."""


class NmapTimeout(NmapError):
    """nmap exceeded the per-invocation timeout."""


@dataclass(frozen=True)
class NmapResult:
    """Outcome of one nmap invocation."""

    argv: tuple[str, ...]
    xml: str
    returncode: int
    stderr: str


#: Signature-compatible with ``subprocess.run``.
Runner = Callable[..., subprocess.CompletedProcess]


def is_privileged() -> bool:
    """True when raw sockets are available (root / CAP_NET_RAW)."""
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid and geteuid() == 0)


def scan_type(privileged: bool) -> str:
    """``-sS`` when privileged, ``-sT`` otherwise (A34)."""
    return "-sS" if privileged else "-sT"


def build_version_argv(*, binary: str = DEFAULT_BINARY) -> list[str]:
    return [binary, "--version"]


def build_sweep_argv(
    targets: Sequence[str],
    *,
    binary: str = DEFAULT_BINARY,
    timing: str = DEFAULT_TIMING,
) -> list[str]:
    """Ping/ARP sweep used for host discovery."""
    return [binary, "-sn", "-oX", "-", timing, *targets]


def build_scan_argv(
    targets: Sequence[str],
    ports: Sequence[int],
    *,
    binary: str = DEFAULT_BINARY,
    timing: str = DEFAULT_TIMING,
    privileged: bool = True,
    script: str | None = SIGNING_SCRIPT,
) -> list[str]:
    """Port scan of the selected ports, always with ``-Pn`` (Q4 fallback)."""
    argv: list[str] = [
        binary,
        scan_type(privileged),
        "-Pn",
        "-oX",
        "-",
        timing,
        "-p",
        ",".join(str(int(p)) for p in ports),
    ]
    if script:
        argv.extend(["--script", script])
    argv.extend(targets)
    return argv


def run(
    argv: Sequence[str],
    *,
    runner: Runner | None = None,
    timeout: float = 120.0,
    env: dict[str, str] | None = None,
) -> NmapResult:
    """Execute nmap and return its XML, mapping OS errors to typed exceptions."""
    call = runner or subprocess.run
    try:
        completed = call(
            [str(a) for a in argv],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
    except FileNotFoundError as exc:
        raise NmapNotFound(f"nmap not found: {argv[0]!r}") from exc
    except subprocess.TimeoutExpired as exc:
        raise NmapTimeout(f"nmap timed out after {timeout}s") from exc

    if completed.returncode != 0:
        stderr = (completed.stderr or "").strip()
        raise NmapError(f"nmap exited with {completed.returncode}: {stderr[:400]}")

    return NmapResult(
        argv=tuple(str(a) for a in argv),
        xml=completed.stdout or "",
        returncode=completed.returncode,
        stderr=completed.stderr or "",
    )
