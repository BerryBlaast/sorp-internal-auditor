"""Identity payload expansion, nested groups, and SID conversion."""

from __future__ import annotations

import json
from typing import Any, Callable

import pytest

from sorp.enumeration.identity import (
    IdentityError,
    expand_group_sids,
    parse_identity_payload,
    sid_to_str,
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
    subs = [21, 1664528473, 1905383713, 4079965525, 1101]
    binary = bytes([1, len(subs)]) + (5).to_bytes(6, "big")
    for sub in subs:
        binary += sub.to_bytes(4, "little")
    assert sid_to_str(binary) == f"{DOMAIN}-1101"


def test_short_binary_sid_raises() -> None:
    with pytest.raises(IdentityError, match="too short"):
        sid_to_str(b"\x01\x00")
