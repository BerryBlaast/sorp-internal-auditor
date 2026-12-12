"""F1: configuration defaults and rejection of invalid roles/ops."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from sorp.config import ConfigError, load_ini, load_policy, load_targets

ROOT = Path(__file__).resolve().parents[1]


def _write_targets(tmp_path: Path, hosts: list[dict], ports: list[int] | None = None) -> Path:
    data = {
        "lab_id": "TEST-LAB",
        "scope": {"cidr": "10.9.0.0/24"},
        "discovery": {"tcp_ports": ports or [445]},
        "hosts": hosts,
    }
    path = tmp_path / "targets.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_enabled_defaults_to_true(tmp_path: Path) -> None:
    path = _write_targets(
        tmp_path,
        [{"id": "h1", "hostname": "H1", "ip": "10.9.0.5", "roles": ["workstation"]}],
    )
    cfg = load_targets(path)
    assert cfg.hosts[0].enabled is True


def test_enabled_false_is_honoured(tmp_path: Path) -> None:
    path = _write_targets(
        tmp_path,
        [{"id": "h1", "hostname": "H1", "ip": "10.9.0.5", "enabled": False}],
    )
    cfg = load_targets(path)
    assert cfg.hosts[0].enabled is False
    assert cfg.enabled_hosts == ()


def test_invalid_role_rejected(tmp_path: Path) -> None:
    path = _write_targets(
        tmp_path,
        [{"id": "h1", "hostname": "H1", "ip": "10.9.0.5", "roles": ["wizard"]}],
    )
    with pytest.raises(ConfigError, match="unknown role"):
        load_targets(path)


def test_duplicate_host_id_rejected(tmp_path: Path) -> None:
    path = _write_targets(
        tmp_path,
        [
            {"id": "h1", "hostname": "H1", "ip": "10.9.0.5"},
            {"id": "h1", "hostname": "H2", "ip": "10.9.0.6"},
        ],
    )
    with pytest.raises(ConfigError, match="duplicate host id"):
        load_targets(path)


def test_invalid_ip_rejected(tmp_path: Path) -> None:
    path = _write_targets(tmp_path, [{"id": "h1", "hostname": "H1", "ip": "10.9.0.999"}])
    with pytest.raises(ConfigError, match="invalid IPv4"):
        load_targets(path)


def test_unknown_op_rejected(tmp_path: Path) -> None:
    policy = {
        "ops_vocabulary": ["list", "read", "execute"],
        "subjects": [],
        "resources": [],
        "grants": [],
    }
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(policy), encoding="utf-8")
    with pytest.raises(ConfigError, match="unknown op"):
        load_policy(path)


def test_grant_with_unknown_subject_rejected(tmp_path: Path) -> None:
    policy = {
        "ops_vocabulary": ["list", "read"],
        "subjects": [{"id": "a"}],
        "resources": [{"id": "r"}],
        "grants": [{"subject": "ghost", "resource": "r", "ops": ["read"]}],
    }
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(policy), encoding="utf-8")
    with pytest.raises(ConfigError, match="unknown subject"):
        load_policy(path)


def test_real_targets_load() -> None:
    cfg = load_targets(ROOT / "config/targets.yaml")
    assert len(cfg.hosts) == 10
    assert len(cfg.enabled_hosts) == 8
    assert "nas01" in {h.id for h in cfg.disabled_hosts}
    assert 445 in cfg.ports


def test_real_ini_loads() -> None:
    parser = load_ini(ROOT / "config/lab.ini")
    assert parser.get("discovery", "nmap") == "nmap"
    assert parser.get("secrets", "provider") == "env"


def test_credentials_use_corp_prefix() -> None:
    cfg = load_targets(ROOT / "config/targets.yaml")
    accounts = (cfg.raw or {})["credentials"]["accounts"]
    assert len(accounts) == 6
    for account in accounts:
        assert account["username"].startswith("CORP\\"), account


def test_credential_env_names_use_password_suffix() -> None:
    cfg = load_targets(ROOT / "config/targets.yaml")
    accounts = (cfg.raw or {})["credentials"]["accounts"]
    assert len(accounts) == 6
    for account in accounts:
        env_name = account.get("env")
        assert env_name, account
        assert env_name.startswith("SORP_CRED_"), account
        assert env_name.endswith("_PASSWORD"), account
