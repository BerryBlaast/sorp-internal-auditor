"""Discovery parser fidelity and malformed-input handling."""

from __future__ import annotations

from typing import Callable

import pytest

from sorp.discovery.parser import NmapParseError, parse_nmap_xml


def test_windows_fs01_parsed(nmap_fixture: Callable[[str], str]) -> None:
    hosts = parse_nmap_xml(nmap_fixture("windows_fs01.xml"))
    assert len(hosts) == 1
    host = hosts[0]
    assert host.ip == "10.10.20.20"
    assert host.hostname == ""
    assert host.status == "up"
    assert host.discovery_method == "icmp"
    assert host.reachable_ports == 7

    smb = [s for s in host.services if s.port == 445]
    assert len(smb) == 1
    assert smb[0].service_class == "smb"
    assert smb[0].smb_signing == "enabled_not_required"
    assert smb[0].signing_source == "nmap:smb2-security-mode"
    # A38: the host-level SMB2 script must not be copied onto SMB1/NetBIOS (139).
    smb1 = next(s for s in host.services if s.port == 139)
    assert smb1.smb_signing is None


def test_samba_fixture_uses_port_script(nmap_fixture: Callable[[str], str]) -> None:
    hosts = parse_nmap_xml(nmap_fixture("samba_lnx01.xml"))
    smb = next(s for s in hosts[0].services if s.port == 445)
    assert smb.smb_signing == "enabled_not_required"
    assert hosts[0].reachable_ports == 3


def test_signing_states_fixture(nmap_fixture: Callable[[str], str]) -> None:
    hosts = parse_nmap_xml(nmap_fixture("signing_states.xml"))
    states = {
        h.ip: next(s.smb_signing for s in h.services if s.port == 445)
        for h in hosts
    }
    assert states == {
        "10.10.20.20": "required",
        "10.10.20.21": "enabled_not_required",
        "10.10.20.22": "disabled",
        "10.10.20.23": None,
    }


def test_mfp_fixture_classification(nmap_fixture: Callable[[str], str]) -> None:
    host = parse_nmap_xml(nmap_fixture("mfp01.xml"))[0]
    classes = {s.port: s.service_class for s in host.services}
    assert classes == {80: "http-admin", 631: "print", 9100: "print"}


def test_empty_scan(nmap_fixture: Callable[[str], str]) -> None:
    assert parse_nmap_xml(nmap_fixture("empty.xml")) == []


def test_malformed_xml_raises() -> None:
    with pytest.raises(NmapParseError, match="malformed"):
        parse_nmap_xml("<nmaprun><host>")


def test_wrong_root_raises() -> None:
    with pytest.raises(NmapParseError, match="unexpected root"):
        parse_nmap_xml("<html></html>")


def test_empty_input_raises() -> None:
    with pytest.raises(NmapParseError):
        parse_nmap_xml("   ")
