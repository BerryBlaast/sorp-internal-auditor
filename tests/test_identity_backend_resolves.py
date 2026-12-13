"""Guard rails for the Phase 5 identity-backend drift (A60-A62)."""

from __future__ import annotations

import configparser
from pathlib import Path

import yaml


def _targets(repo_root: Path) -> dict:
    return yaml.safe_load((repo_root / "config" / "targets.yaml").read_text(encoding="utf-8"))


def _lab(repo_root: Path) -> configparser.ConfigParser:
    lab = configparser.ConfigParser()
    lab.read(repo_root / "config" / "lab.ini", encoding="utf-8")
    return lab


def test_identity_backend_target_exists_in_targets_yaml(repo_root: Path) -> None:
    """Every identity_backend=ldap host must exist in targets.yaml with a matching IP.

    Previously the identity backend pointed at dc01 (10.10.20.10), a host that
    did not exist in the real lab.
    """
    lab = _lab(repo_root)
    targets = _targets(repo_root)

    ad_server = lab["enumeration"]["ad_server"]
    host_ips = {h["ip"]: h for h in targets["hosts"] if h.get("enabled", True)}

    assert ad_server in host_ips, (
        f"ad_server={ad_server} not found in targets.yaml. "
        f"Known IPs: {sorted(host_ips.keys())}"
    )
    assert host_ips[ad_server].get("identity_backend") == "ldap"
    assert "dc01" not in {h["id"] for h in targets["hosts"]}
    # The loader's key is ldap_server; it must agree with ad_server.
    assert lab["enumeration"]["ldap_server"] == ad_server


def test_ldap_base_dn_matches_real_domain(repo_root: Path) -> None:
    """Base DN should be corp.local, not the fictional sorp.lab."""
    base = _lab(repo_root)["enumeration"]["ldap_base_dn"]
    assert "DC=corp,DC=local" in base or "corp.local" in base, (
        f"ldap_base_dn={base} does not match real domain corp.local"
    )


def test_no_sorp_lab_references_in_config(repo_root: Path) -> None:
    """Guard against future drift: no sorp.lab in active config."""
    for path in (repo_root / "config").rglob("*"):
        if path.suffix in (".yaml", ".ini") and path.is_file():
            content = path.read_text(encoding="utf-8")
            assert "sorp.lab" not in content, (
                f"{path} still references sorp.lab — real domain is corp.local"
            )
            assert "DC=sorp" not in content, (
                f"{path} still references DC=sorp — real base is DC=corp,DC=local"
            )
            assert "10.10.20.10" not in content, (
                f"{path} still references dc01's nonexistent 10.10.20.10"
            )
