"""Discovery cache.

A run may reuse a previous normalized result only when the effective target set, the
port set, the nmap flags, and the nmap version all match (A30). ``--fresh`` bypasses
the cache entirely. Cache hits are always annotated in ``meta.json`` so Phase 5 can
exclude them from time-to-find.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

from sorp.runtime import dumps_deterministic

CACHE_SCHEMA = 1


def compute_key(
    *,
    targets_fingerprint: str,
    ports: Sequence[int],
    nmap_args: Sequence[str],
    nmap_version: str,
    schema: int = CACHE_SCHEMA,
) -> str:
    """Stable cache key for one discovery configuration."""
    payload = {
        "schema": schema,
        "targets": targets_fingerprint,
        "ports": sorted(int(p) for p in ports),
        "args": list(nmap_args),
        "nmap": nmap_version,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


def fingerprint_targets(pairs: Sequence[tuple[str, str]]) -> str:
    """Hash the effective ``(host_id, ip)`` set, sorted for stability."""
    encoded = json.dumps(sorted(pairs), sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass
class DiscoveryCache:
    """Filesystem cache rooted at ``runs/_cache``."""

    root: Path
    ttl_s: int = 86400
    clock: Callable[[], float] = time.time

    def _entry_dir(self, key: str) -> Path:
        return Path(self.root) / key

    def get(self, key: str) -> tuple[dict[str, Any] | None, str | None]:
        """Return ``(payload, source_run_id)`` or ``(None, None)`` if absent/expired."""
        entry = self._entry_dir(key)
        payload_path = entry / "hosts.json"
        meta_path = entry / "cache_meta.json"
        if not payload_path.exists() or not meta_path.exists():
            return None, None
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None, None
        created_at = float(meta.get("created_at", 0))
        if self.ttl_s >= 0 and (self.clock() - created_at) > self.ttl_s:
            return None, None
        try:
            payload = json.loads(payload_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None, None
        return payload, meta.get("source_run_id")

    def put(self, key: str, payload: dict[str, Any], *, source_run_id: str | None) -> None:
        """Persist a normalized payload for later runs."""
        entry = self._entry_dir(key)
        entry.mkdir(parents=True, exist_ok=True)
        (entry / "hosts.json").write_text(dumps_deterministic(payload), encoding="utf-8")
        meta = {
            "key": key,
            "created_at": self.clock(),
            "source_run_id": source_run_id,
            "schema": CACHE_SCHEMA,
        }
        (entry / "cache_meta.json").write_text(dumps_deterministic(meta), encoding="utf-8")

    def invalidate(self, key: str) -> None:
        entry = self._entry_dir(key)
        for name in ("hosts.json", "cache_meta.json"):
            try:
                (entry / name).unlink()
            except FileNotFoundError:
                pass
