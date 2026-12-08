"""Cache key sensitivity, TTL expiry, and round-trip behavior."""

from __future__ import annotations

from pathlib import Path

from sorp.discovery.cache import DiscoveryCache, compute_key, fingerprint_targets

BASE = {
    "targets_fingerprint": "abc123",
    "ports": [445, 139],
    "nmap_args": ["-sS", "-Pn", "-T3"],
    "nmap_version": "Nmap version 7.94",
}


def test_key_is_stable_and_order_insensitive_for_ports() -> None:
    a = compute_key(**BASE)
    b = compute_key(**{**BASE, "ports": [139, 445]})
    assert a == b
    assert len(a) == 64


def test_key_changes_with_each_input() -> None:
    base = compute_key(**BASE)
    assert compute_key(**{**BASE, "ports": [445]}) != base
    assert compute_key(**{**BASE, "nmap_args": ["-sT", "-Pn", "-T3"]}) != base
    assert compute_key(**{**BASE, "nmap_version": "Nmap version 7.95"}) != base
    assert compute_key(**{**BASE, "targets_fingerprint": "zzz"}) != base


def test_fingerprint_is_order_insensitive() -> None:
    assert fingerprint_targets([("a", "1.1.1.1"), ("b", "2.2.2.2")]) == fingerprint_targets(
        [("b", "2.2.2.2"), ("a", "1.1.1.1")]
    )


def test_roundtrip_and_ttl(tmp_path: Path) -> None:
    now = [1000.0]
    cache = DiscoveryCache(root=tmp_path / "cache", ttl_s=10, clock=lambda: now[0])

    cache.put("k1", {"hosts": [], "schema_version": "1.0"}, source_run_id="run-a")
    payload, source = cache.get("k1")
    assert payload == {"hosts": [], "schema_version": "1.0"}
    assert source == "run-a"

    now[0] += 11
    assert cache.get("k1") == (None, None)


def test_missing_entry(tmp_path: Path) -> None:
    cache = DiscoveryCache(root=tmp_path / "cache", ttl_s=10)
    assert cache.get("nope") == (None, None)


def test_invalidate(tmp_path: Path) -> None:
    cache = DiscoveryCache(root=tmp_path / "cache", ttl_s=10)
    cache.put("k", {"a": 1}, source_run_id="r")
    assert cache.get("k")[0] == {"a": 1}
    cache.invalidate("k")
    assert cache.get("k") == (None, None)
