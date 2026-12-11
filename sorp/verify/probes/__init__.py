"""Probe result types and registries.

Dataclasses live here (not in ``file.py``) so both probe modules and tests can
import them without triggering an import cycle.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping

PROBE_OBSERVED: tuple[str, ...] = ("allow", "deny", "error")


@dataclass(frozen=True)
class ProbeOutcome:
    observed: str
    evidence: str
    error: str = ""

    def __post_init__(self) -> None:
        if self.observed not in PROBE_OBSERVED:
            raise ValueError(
                f"unknown probe outcome {self.observed!r}; allowed: {list(PROBE_OBSERVED)}"
            )
        if self.observed == "error" and not self.error:
            raise ValueError("an error outcome requires an error message")


@dataclass(frozen=True)
class PrinterProbeOutcome:
    observed: str
    evidence: str
    error: str = ""

    def __post_init__(self) -> None:
        if self.observed not in PROBE_OBSERVED:
            raise ValueError(
                f"unknown printer probe outcome {self.observed!r}; allowed: {list(PROBE_OBSERVED)}"
            )
        if self.observed == "error" and not self.error:
            raise ValueError("an error outcome requires an error message")


def file_probes() -> dict[str, Callable[..., ProbeOutcome]]:
    from sorp.verify.probes import file as file_probe

    return {
        "list": file_probe.probe_list,
        "read": file_probe.probe_read,
        "write": file_probe.probe_write,
        "delete": file_probe.probe_delete,
    }


def printer_probes() -> dict[str, Callable[..., Any]]:
    from sorp.verify.probes import print as print_probe

    return {
        "list": print_probe.probe_queue_properties,
        "read": print_probe.probe_queue_properties,
        "print": print_probe.not_probed,
        "manage": print_probe.not_probed,
    }


__all__ = [
    "PROBE_OBSERVED",
    "PrinterProbeOutcome",
    "ProbeOutcome",
    "file_probes",
    "printer_probes",
]
