"""Canary lifecycle and strict cleanup (R5).

Every WRITE canary is tracked with the transport that created it. Cleanup runs in a
``finally`` block and deletes only tracked paths. It never enumerates or deletes
pre-existing content, and it does not rely on the caller remembering to clean up.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


class CleanupError(RuntimeError):
    """Raised when a tracked canary could not be removed."""


def canary_name(prefix: str, run_id: str, subject: str, op: str) -> str:
    """Build the deterministic canary filename from ``scope.md`` §6."""
    safe_subject = re.sub(r"[^A-Za-z0-9_.-]+", "-", subject).strip("-") or "subject"
    safe_run = re.sub(r"[^A-Za-z0-9_.-]+", "-", run_id).strip("-") or "run"
    return f"{prefix}-{safe_run}-{safe_subject}-{op}"


def sandbox_path(sandbox_dir: str, subdir: str, name: str) -> str:
    """Return a Windows-style path inside the write sandbox."""
    parts = [part.strip("\\/") for part in (sandbox_dir, subdir, name) if part]
    return "\\" + "\\".join(parts)


@dataclass
class _Tracked:
    transport: Any
    path: str


@dataclass
class CanaryTracker:
    """Track own canaries and delete them even when verification raises."""

    pending: list[_Tracked] = field(default_factory=list)

    def track(self, transport: Any, path: str) -> None:
        self.pending.append(_Tracked(transport=transport, path=path))

    def forget(self, path: str) -> None:
        self.pending = [item for item in self.pending if item.path != path]

    def cleanup(self) -> list[str]:
        """Delete every tracked canary; return human-readable failure strings."""
        failures: list[str] = []
        remaining: list[_Tracked] = []
        for item in reversed(self.pending):
            try:
                item.transport.delete_file(item.path)
            except Exception as exc:  # noqa: BLE001 - collect, never abort cleanup
                failures.append(f"{item.path}: {type(exc).__name__}: {exc}")
                remaining.append(item)
        self.pending = list(reversed(remaining))
        return failures

    def __enter__(self) -> "CanaryTracker":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        failures = self.cleanup()
        if failures and exc_type is None:
            raise CleanupError("canary cleanup failed: " + "; ".join(failures))
        return False  # never swallow the original exception
