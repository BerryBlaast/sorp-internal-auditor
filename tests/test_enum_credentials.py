"""Credential loading, redaction, and the C4 password-leak guard."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from sorp.config import CredentialError, load_credentials, load_targets

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "Sup3rSecret!DoNotLog"


def test_loads_only_requested_subject() -> None:
    targets = load_targets(ROOT / "config/targets.yaml")
    creds = load_credentials(
        targets,
        environ={"SORP_CRED_HR_USER_PASSWORD": PASSWORD, "SORP_CRED_FIN_USER_PASSWORD": "other"},
        subjects=["hr.user"],
    )
    assert set(creds) == {"hr.user"}
    assert creds["hr.user"].username == "CORP\\hr.user"
    assert creds["hr.user"].password == PASSWORD


def test_ldap_credential_is_read_only() -> None:
    targets = load_targets(ROOT / "config/targets.yaml")
    creds = load_credentials(
        targets,
        environ={"SORP_CRED_SVC_LDAP_PASSWORD": PASSWORD},
        subjects=["svc_ldap"],
    )
    assert creds["svc_ldap"].read_only is True
    assert creds["svc_ldap"].bind_dn == "CN=svc_ldap,OU=Service Accounts,DC=corp,DC=local"


def test_missing_credential_names_env_var_but_never_a_value() -> None:
    targets = load_targets(ROOT / "config/targets.yaml")
    with pytest.raises(CredentialError) as excinfo:
        load_credentials(targets, environ={}, subjects=["hr.user"])
    message = str(excinfo.value)
    assert "SORP_CRED_HR_USER_PASSWORD" in message
    assert "hr.user" in message
    assert PASSWORD not in message


def test_repr_redacts_password(caplog: pytest.LogCaptureFixture) -> None:
    targets = load_targets(ROOT / "config/targets.yaml")
    cred = load_credentials(
        targets, environ={"SORP_CRED_HR_USER_PASSWORD": PASSWORD}, subjects=["hr.user"]
    )["hr.user"]

    caplog.set_level(logging.DEBUG, logger="sorp")
    logging.getLogger("sorp").debug("resolved credential %r", cred)

    assert PASSWORD not in repr(cred)
    assert "<redacted>" in repr(cred)
    assert PASSWORD not in caplog.text  # C4: DEBUG logs never contain the password
    assert "<redacted>" in caplog.text


def test_strict_false_returns_partial_set() -> None:
    targets = load_targets(ROOT / "config/targets.yaml")
    creds = load_credentials(
        targets,
        environ={"SORP_CRED_HR_USER_PASSWORD": PASSWORD},
        subjects=["hr.user", "fin.user"],
        strict=False,
    )
    assert set(creds) == {"hr.user"}
