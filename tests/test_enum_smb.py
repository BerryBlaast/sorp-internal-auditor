"""SMB share parsing, ACE normalization, and security-descriptor mapping."""

from __future__ import annotations

import json
import sys
import types
from typing import Any, Callable

from sorp.enumeration.smb import (
    ace_access_type,
    inheritance_flags,
    normalize_share_type,
    parse_security_descriptor,
    parse_shares_payload,
)


def _payload(enum_fixture: Callable[[str], str]) -> dict[str, Any]:
    return json.loads(enum_fixture("srvsvc_shares.json"))


def test_share_fixture_parses_all_shares(enum_fixture: Callable[[str], str]) -> None:
    shares = parse_shares_payload(_payload(enum_fixture), host_id="fs01")
    assert [s.name for s in shares] == [
        "Engagement",
        "Finance_Shared",
        "HR_Shared",
        "IT_Admin",
        "Public",
        "Sales_Shared",
    ]
    assert all(s.share_type == "disk" for s in shares)
    assert all(s.acl_status == "ok" for s in shares)


def test_mc01_share_acl_is_raw_and_named(enum_fixture: Callable[[str], str]) -> None:
    shares = {s.name: s for s in parse_shares_payload(_payload(enum_fixture), host_id="fs01")}
    everyone = next(a for a in shares["HR_Shared"].aces if a.sid == "S-1-1-0")
    assert everyone.mask == 2032127
    assert everyone.access_type == "allow"
    assert everyone.name == "Everyone"
    assert everyone.inheritance == ["CI", "OI"]


def test_mc04_orphan_sid_is_preserved_unresolved(enum_fixture: Callable[[str], str]) -> None:
    shares = {s.name: s for s in parse_shares_payload(_payload(enum_fixture), host_id="fs01")}
    orphan = next(
        a for a in shares["IT_Admin"].aces if a.sid.endswith("-1999")
    )
    assert orphan.name == ""
    assert orphan.resolved is False
    assert orphan.mask == 2032127


def test_share_type_and_ace_helpers() -> None:
    assert normalize_share_type(0) == "disk"
    assert normalize_share_type(1) == "print"
    assert normalize_share_type("IPC") == "ipc"
    assert normalize_share_type("bogus") == "disk"
    assert ace_access_type(0) == "allow"
    assert ace_access_type(1) == "deny"
    assert ace_access_type(2) == "audit"
    assert inheritance_flags(0x01 | 0x02) == ["CI", "OI"]
    assert inheritance_flags("OI, CI") == ["CI", "OI"]


def _fake_impacket(monkeypatch, dacl_aces: list[dict[str, Any]]) -> None:
    """Install a minimal fake impacket.ldap.ldaptypes for offline SD parsing."""
    module = types.ModuleType("impacket.ldap.ldaptypes")

    class _Sid:
        def __init__(self, value: str) -> None:
            self.value = value

        def formatCanonical(self) -> str:
            return self.value

    class _AceBody(dict):
        pass

    class _Ace(dict):
        pass

    class _Dacl:
        def __init__(self, aces: list[Any]) -> None:
            self.aces = aces

    class _SD(dict):
        def __init__(self, data: bytes | None = None, **_: Any) -> None:
            self.aces = [
                _Ace(
                    {
                        "AceType": ace["type"],
                        "AceFlags": ace["flags"],
                        "Ace": _AceBody(
                            {
                                "Sid": _Sid(ace["sid"]),
                                "Mask": {"Mask": ace["mask"]},
                            }
                        ),
                    }
                )
                for ace in dacl_aces
            ]
            super().__init__({"Dacl": _Dacl(self.aces)})

    module.SR_SECURITY_DESCRIPTOR = _SD
    impacket = types.ModuleType("impacket")
    ldap = types.ModuleType("impacket.ldap")
    impacket.ldap = ldap
    ldap.ldaptypes = module
    monkeypatch.setitem(sys.modules, "impacket", impacket)
    monkeypatch.setitem(sys.modules, "impacket.ldap", ldap)
    monkeypatch.setitem(sys.modules, "impacket.ldap.ldaptypes", module)


def test_security_descriptor_maps_allow_deny_and_inheritance(monkeypatch) -> None:
    _fake_impacket(
        monkeypatch,
        [
            {
                "type": 0,
                "flags": 0x03,
                "sid": "S-1-5-21-3177882233-1993457619-2753340714-1202",
                "mask": 1245631,
            },
            {
                "type": 1,
                "flags": 0x10,
                "sid": "S-1-5-21-3177882233-1993457619-2753340714-1999",
                "mask": 2032127,
            },
        ],
    )
    aces = parse_security_descriptor(b"\x00" * 20, source="ntfs")
    assert [a.access_type for a in aces] == ["allow", "deny"]
    assert aces[0].inheritance == ["CI", "OI"]
    assert aces[0].name == ""
    assert aces[0].resolved is False
    assert aces[1].inherited is True
    assert aces[1].sid.endswith("-1999")
