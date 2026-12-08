"""Service classification and signing-text normalization."""

from __future__ import annotations

import pytest

from sorp.discovery.classify import classify_service, extract_signing_state, signing_from_scripts


@pytest.mark.parametrize(
    ("port", "expected"),
    [
        (445, "smb"),
        (139, "smb"),
        (631, "print"),
        (9100, "print"),
        (2049, "nfs"),
        (80, "http-admin"),
        (443, "http-admin"),
        (389, "ldap"),
        (636, "ldap"),
        (53, "dns"),
        (3389, "other"),
        (135, "other"),
        (65535, "other"),
    ],
)
def test_port_classification(port: int, expected: str) -> None:
    assert classify_service(port) == expected


def test_product_hints_win() -> None:
    assert classify_service(445, "microsoft-ds", "Samba smbd 4.15.13") == "smb"
    assert classify_service(9999, "ipp", "CUPS 2.4") == "print"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Message signing enabled and required", "required"),
        ("Message signing enabled but not required", "enabled_not_required"),
        ("Message signing disabled", "disabled"),
        ("  \n 2.02:\n   Message signing enabled and required ", "required"),
        ("no idea", "unknown"),
        ("", "unknown"),
    ],
)
def test_signing_text(text: str, expected: str) -> None:
    assert extract_signing_state(text) == expected


def test_signing_prefers_smb2() -> None:
    state, source = signing_from_scripts(
        {
            "smb-security-mode": "Message signing disabled",
            "smb2-security-mode": "Message signing enabled and required",
        }
    )
    assert state == "required"
    assert source == "nmap:smb2-security-mode"


def test_no_signing_script() -> None:
    assert signing_from_scripts({"http-title": "x"}) == (None, None)
