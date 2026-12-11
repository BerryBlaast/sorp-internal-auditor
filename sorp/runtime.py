"""Run directory, timestamps, hashing, and deterministic JSON output.

Every phase writes into ``runs/<run_id>/``. The writer is deterministic so a cached
rerun produces byte-identical normalized artifacts (R2), which is what makes the
Phase 5 time-to-find comparison reproducible and diffable.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

RUN_ID_FMT = "%Y%m%dT%H%M%S%fZ"

_last_run_id: str | None = None


class KillSwitchError(RuntimeError):
    """Raised when ``SORP_KILL_SWITCH`` is not explicitly set to ``0``."""


def require_kill_switch() -> None:
    """Abort before any phase opens a socket.

    The rules of engagement require an explicit opt-in per operator shell. Only the
    exact value ``"0"`` proceeds; unset, ``"1"``, ``"false"``, and everything else
    abort (``docs/scope.md`` §3).
    """
    value = os.environ.get("SORP_KILL_SWITCH")
    if value != "0":
        raise KillSwitchError(
            f"SORP_KILL_SWITCH must be exactly '0' to proceed (got {value!r}). "
            "Export SORP_KILL_SWITCH=0 in your operator shell."
        )


def utc_now() -> datetime:
    """Current UTC time, second precision."""
    return datetime.now(timezone.utc).replace(microsecond=0)


def utc_now_iso() -> str:
    """Current UTC time as ``YYYY-MM-DDTHH:MM:SSZ``."""
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def new_run_id(now: datetime | None = None) -> str:
    """Return a unique, sortable UTC run id.

    Microsecond resolution plus a monotonic guard guarantees uniqueness even when two
    contexts are created in the same clock tick (tested in ``test_runtime.py``).
    """
    global _last_run_id
    ts = now or datetime.now(timezone.utc)
    run_id = ts.strftime(RUN_ID_FMT)
    if run_id == _last_run_id:
        ts = ts + timedelta(microseconds=1)
        run_id = ts.strftime(RUN_ID_FMT)
    _last_run_id = run_id
    return run_id


def sha256_file(path: str | Path) -> str:
    """SHA-256 of a file's bytes, or ``""`` if it does not exist."""
    p = Path(path)
    if not p.exists():
        return ""
    digest = hashlib.sha256()
    with p.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def dumps_deterministic(obj: Any) -> str:
    """Stable JSON serialization used for every artifact (R2)."""
    return json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def verify_config_hashes(meta: dict[str, Any], base: str | Path | None = None) -> list[str]:
    """Return config paths whose current hash differs from ``meta['config_hashes']``.

    An empty list means the run is still comparable to the configuration it records.
    """
    recorded = meta.get("config_hashes") or {}
    base_path = Path(base) if base is not None else Path.cwd()
    mismatched: list[str] = []
    for raw_path, expected in recorded.items():
        candidate = Path(raw_path)
        if not candidate.is_absolute():
            candidate = base_path / candidate
        if sha256_file(candidate) != expected:
            mismatched.append(raw_path)
    return sorted(mismatched)


@dataclass
class RunContext:
    """A timestamped run directory plus its ``meta.json``."""

    root: Path
    run_id: str
    directory: Path
    meta: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def create(
        cls,
        root: str | Path,
        *,
        lab_id: str,
        config_paths: Iterable[str | Path] = (),
        run_id: str | None = None,
        clock: Any = None,
    ) -> RunContext:
        del clock  # reserved for tests that need a fixed clock
        root_path = Path(root)
        rid = run_id or new_run_id()
        directory = root_path / rid
        directory.mkdir(parents=True, exist_ok=False)
        meta: dict[str, Any] = {
            "run_id": rid,
            "lab_id": lab_id,
            "started_at": utc_now_iso(),
            "ended_at": None,
            "config_hashes": {str(p): sha256_file(p) for p in config_paths},
            "cmdlines": [],
            "cache": "miss",
            "cache_source": None,
            "schema_version": "1.0",
        }
        ctx = cls(root=root_path, run_id=rid, directory=directory, meta=meta)
        ctx.write_meta()
        return ctx

    # -- paths ---------------------------------------------------------------
    def path(self, *parts: str) -> Path:
        target = self.directory.joinpath(*parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        return target

    # -- writers -------------------------------------------------------------
    def write_text(self, relpath: str, text: str) -> Path:
        target = self.path(relpath)
        target.write_text(text, encoding="utf-8")
        return target

    def write_json(self, relpath: str, obj: Any) -> Path:
        return self.write_text(relpath, dumps_deterministic(obj))

    def record_cmd(self, argv: Iterable[str]) -> None:
        self.meta.setdefault("cmdlines", []).append([str(a) for a in argv])

    def write_meta(self) -> Path:
        return self.write_json("meta.json", self.meta)

    def finalize(self, **extra: Any) -> dict[str, Any]:
        """Close the run: stamp ``ended_at`` and persist final metadata."""
        self.meta.update(extra)
        self.meta["ended_at"] = utc_now_iso()
        self.write_meta()
        return self.meta

    def relative(self, path: str | Path) -> str:
        """Path relative to the run directory, for evidence references."""
        try:
            return str(Path(path).resolve().relative_to(self.directory.resolve()))
        except ValueError:
            return os.path.relpath(str(path), str(self.directory))
