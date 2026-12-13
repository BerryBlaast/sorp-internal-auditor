"""Identity payload expansion, nested groups, and SID conversion."""

from __future__ import annotations

import json
from typing import Any, Callable
from unittest.mock import MagicMock

import pytest

from sorp.enumeration.identity import (
    IdentityError,
    LdapIdentitySource,
    expand_group_sids,
    parse_identity_payload,
    sid_to_str,
    split_identity_subjects,
)

DOMAIN = "S-1-5-21-1664528473-1905383713-4079965525"


def _payload(enum_fixture: Callable[[str], str]) -> dict[str, Any]:
    return json.loads(enum_fixture("ldap_groups.json"))


def _groups(subjects, subject_id: str) -> set[str]:
    return set(next(s for s in subjects if s.id == subject_id).groups)


def test_mc06_sales_user_inherits_hr_manager_group(enum_fixture: Callable[[str], str]) -> None:
    subjects = parse_identity_payload(_payload(enum_fixture))
    sales = _groups(subjects, "sales.user")
    # GG_Sales_Staff (1105) is nested inside DL_HR_Managers (1107) -> MC-06.
    assert f"{DOMAIN}-1105" in sales
    assert f"{DOMAIN}-1107" in sales
    assert f"{DOMAIN}-1103" in sales
    # Downward nesting used by MC-03.
    assert f"{DOMAIN}-1106" in sales


def test_hr_user_does_not_gain_sales_group(enum_fixture: Callable[[str], str]) -> None:
    subjects = parse_identity_payload(_payload(enum_fixture))
    hr = _groups(subjects, "hr.user")
    assert f"{DOMAIN}-1107" in hr
    assert f"{DOMAIN}-1103" in hr
    assert f"{DOMAIN}-1200" in hr
    assert f"{DOMAIN}-1105" not in hr


def test_subject_records_include_group_records(enum_fixture: Callable[[str], str]) -> None:
    subjects = parse_identity_payload(_payload(enum_fixture))
    kinds = {s.kind for s in subjects}
    assert kinds == {"user", "group"}
    group = next(s for s in subjects if s.sid == f"{DOMAIN}-1107")
    assert group.kind == "group"
    assert f"{DOMAIN}-1103" in group.groups


def test_max_depth_limits_expansion(enum_fixture: Callable[[str], str]) -> None:
    payload = _payload(enum_fixture)
    shallow = parse_identity_payload(payload, max_depth=0)
    sales = _groups(shallow, "sales.user")
    assert sales == {f"{DOMAIN}-1200", f"{DOMAIN}-1105"}  # direct seeds only
    deep = _groups(parse_identity_payload(payload, max_depth=6), "sales.user")
    assert f"{DOMAIN}-1107" in deep


def test_cycle_is_safe() -> None:
    parents = {"user": ["a"], "a": ["b"], "b": ["a", "c"], "c": []}
    assert expand_group_sids(["user"], parents, max_depth=10) == {"user", "a", "b", "c"}


def test_sid_to_str_round_trip() -> None:
    subs = [21, 1664528473, 1905383713, 4079965525, 1109]
    binary = bytes([1, len(subs)]) + (5).to_bytes(6, "big")
    for sub in subs:
        binary += sub.to_bytes(4, "little")
    assert sid_to_str(binary) == f"{DOMAIN}-1109"


def test_short_binary_sid_raises() -> None:
    with pytest.raises(IdentityError, match="too short"):
        sid_to_str(b"\x01\x00")


# ---------------------------------------------------------------------------
# A68 — LDAP memberOf DN -> SID translation and transitive closure
# ---------------------------------------------------------------------------

USERS_DN = "CN=Users,DC=corp,DC=local"


def _sid(rid: int) -> str:
    return f"{DOMAIN}-{rid}"


def _sid_bytes(rid: int) -> bytes:
    return (
        b"\x01\x05\x00\x00\x00\x00\x00\x05"
        + (21).to_bytes(4, "little")
        + (1664528473).to_bytes(4, "little")
        + (1905383713).to_bytes(4, "little")
        + (4079965525).to_bytes(4, "little")
        + rid.to_bytes(4, "little")
    )


def _entry(dn: str, rid: int, classes: list[str], **attrs: Any) -> dict[str, Any]:
    attributes = {
        "sAMAccountName": attrs.pop("name", ""),
        "objectSid": _sid_bytes(rid),
        "objectClass": classes,
        "distinguishedName": dn,
    }
    attributes.update(attrs)
    return {"type": "searchResEntry", "dn": dn, "attributes": attributes}


def _fake_connection(*entries: dict[str, Any]) -> MagicMock:
    connection = MagicMock()
    connection.search.return_value = True
    connection.result = {"controls": {}}
    connection.response = list(entries)
    return connection


def _payload_from(*entries: dict[str, Any]) -> dict[str, Any]:
    source = LdapIdentitySource("dc01.corp.local")
    groups, users = source._search_directory(_fake_connection(*entries), MagicMock())
    return {"source": "ldap", "subjects": users, "groups": groups}


def _user_dn(name: str) -> str:
    return f"CN={name},{USERS_DN}"


def _group_dn(name: str) -> str:
    return f"CN={name},{USERS_DN}"


def test_hr_user_has_gg_hr_staff() -> None:
    payload = _payload_from(
        _entry(
            _user_dn("hr.user"),
            1109,
            ["top", "person", "user"],
            name="hr.user",
            displayName="Riya Nair",
            primaryGroupID=513,
            memberOf=[_group_dn("GG_HR_Staff")],
        ),
        _entry(
            _group_dn("GG_HR_Staff"),
            1103,
            ["top", "group"],
            name="GG_HR_Staff",
            member=[_user_dn("hr.user")],
        ),
    )
    hr = next(u for u in payload["subjects"] if u["id"] == "hr.user")
    assert _sid(1103) in hr["groups"]

    parsed = {s.id: s for s in parse_identity_payload(payload)}
    assert _sid(1103) in parsed["hr.user"].groups
    # The primary group is always a direct seed as well.
    assert _sid(513) in parsed["hr.user"].groups


def test_dl_hr_managers_nested_in_gg_sales_staff() -> None:
    # Direction 1: DL_HR_Managers is a member of GG_Sales_Staff, so the group's
    # own parent list must contain -1105 and its members inherit it.
    nested = _payload_from(
        _entry(
            _group_dn("DL_HR_Managers"),
            1107,
            ["top", "group"],
            name="DL_HR_Managers",
            member=[],
            memberOf=[_group_dn("GG_Sales_Staff")],
        ),
        _entry(
            _group_dn("GG_Sales_Staff"),
            1105,
            ["top", "group"],
            name="GG_Sales_Staff",
            member=[_group_dn("DL_HR_Managers")],
        ),
        _entry(
            _user_dn("hr.user"),
            1109,
            ["top", "person", "user"],
            name="hr.user",
            primaryGroupID=513,
            memberOf=[_group_dn("DL_HR_Managers")],
        ),
    )
    dl = next(g for g in nested["groups"] if g["sid"] == _sid(1107))
    assert _sid(1105) in dl["groups"]
    parsed = {s.id: s for s in parse_identity_payload(nested)}
    assert _sid(1105) in parsed["hr.user"].groups

    # Direction 2 (MC-06 in the fixture): GG_Sales_Staff is nested inside
    # DL_HR_Managers, so sales.user inherits the HR-manager group.
    mc06 = _payload_from(
        _entry(
            _group_dn("DL_HR_Managers"),
            1107,
            ["top", "group"],
            name="DL_HR_Managers",
            member=[_group_dn("GG_Sales_Staff")],
        ),
        _entry(
            _group_dn("GG_Sales_Staff"),
            1105,
            ["top", "group"],
            name="GG_Sales_Staff",
            member=[_user_dn("sales.user")],
            memberOf=[_group_dn("DL_HR_Managers")],
        ),
        _entry(
            _user_dn("sales.user"),
            1111,
            ["top", "person", "user"],
            name="sales.user",
            primaryGroupID=513,
            memberOf=[_group_dn("GG_Sales_Staff")],
        ),
    )
    parsed_mc06 = {s.id: s for s in parse_identity_payload(mc06)}
    assert _sid(1107) in parsed_mc06["sales.user"].groups


def test_transitive_closure_bounded_by_max_group_depth() -> None:
    # A is the direct group (depth 0); each subsequent group is its parent.
    # max_depth=6 therefore reaches G (depth 6) but not H (depth 7).
    names = ["A", "B", "C", "D", "E", "F", "G", "H"]
    groups = []
    for index, name in enumerate(names):
        parent = [f"{DOMAIN}-{9000 + index + 1}"] if index + 1 < len(names) else []
        groups.append(
            {
                "sid": f"{DOMAIN}-{9000 + index}",
                "name": f"G_{name}",
                "members": [],
                "groups": parent,
            }
        )
    payload = {
        "source": "ldap",
        "subjects": [
            {
                "id": "deep.user",
                "sid": f"{DOMAIN}-9999",
                "name": "Deep User",
                "kind": "user",
                "groups": [f"{DOMAIN}-9000"],
            }
        ],
        "groups": groups,
    }
    parsed = {s.id: s for s in parse_identity_payload(payload, max_depth=6)}
    reached = set(parsed["deep.user"].groups)
    for index in range(len(names) - 1):  # A..G
        assert f"{DOMAIN}-{9000 + index}" in reached
    assert f"{DOMAIN}-{9007}" not in reached  # H is the 7th parent edge


def test_groups_not_in_subjects(enum_fixture: Callable[[str], str]) -> None:
    parsed = parse_identity_payload(_payload(enum_fixture))
    users, groups = split_identity_subjects(parsed)

    assert users, "the fixture must contain user subjects"
    assert groups, "the fixture must contain group subjects"
    assert all(subject.kind == "user" for subject in users)
    assert all(subject.kind == "group" for subject in groups)
    # The two arrays written to identities.json are disjoint.
    assert {subject.id for subject in users}.isdisjoint(
        {subject.id for subject in groups}
    )


def test_primary_group_included() -> None:
    payload = _payload_from(
        _entry(
            _user_dn("svc_ldap"),
            1114,
            ["top", "person", "user"],
            name="svc_ldap",
            primaryGroupID=513,
            memberOf=[],
        )
    )
    svc = next(u for u in payload["subjects"] if u["id"] == "svc_ldap")
    assert svc["groups"] == [_sid(513)]

    parsed = {s.id: s for s in parse_identity_payload(payload)}
    assert parsed["svc_ldap"].groups == [_sid(513)]


def test_dn_case_insensitive_translation() -> None:
    payload = _payload_from(
        _entry(
            _user_dn("hr.user"),
            1109,
            ["top", "person", "user"],
            name="hr.user",
            primaryGroupID=513,
            # AD may return a different case than the group's distinguishedName.
            memberOf=["cn=gg_hr_staff,cn=users,dc=corp,dc=local"],
        ),
        _entry(
            _group_dn("GG_HR_Staff"),
            1103,
            ["top", "group"],
            name="GG_HR_Staff",
            member=[],
            memberOf=[],
        ),
    )
    hr = next(u for u in payload["subjects"] if u["id"] == "hr.user")
    assert _sid(1103) in hr["groups"]

