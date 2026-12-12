"""A43 resource resolution, transitive-group indexing, and evidence gaps."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

import pytest

from sorp.config import load_policy
from sorp.enumeration.identity import parse_identity_payload
from sorp.models import Subject
from sorp.perms.resolve import (
    AUTHENTICATED_USERS_SID,
    EVERYONE_SID,
    PermsError,
    SubjectIndex,
    normalize_windows_path,
    parse_ntfs_records,
    parse_share_records,
    path_matches,
    resolve_resource_to_acl,
)

DOMAIN = "S-1-5-21-1664528473-1905383713-4079965525"


def _policy(repo_root: Path) -> dict[str, Any]:
    return load_policy(repo_root / "config" / "policy.yaml")


def _resource(policy: dict[str, Any], resource_id: str) -> dict[str, Any]:
    return next(r for r in policy["resources"] if r["id"] == resource_id)


def _records(enum_fixture: Callable[[str], str]) -> tuple[list[Any], list[Any]]:
    return (
        parse_share_records(json.loads(enum_fixture("srvsvc_shares.json"))),
        parse_ntfs_records(json.loads(enum_fixture("ntfs_aces.json"))),
    )


# ---------------------------------------------------------------------------
# A43.4 — path disambiguation
# ---------------------------------------------------------------------------


def test_resolve_sales_paths_disambiguated(
    repo_root: Path, enum_fixture: Callable[[str], str]
) -> None:
    policy = _policy(repo_root)
    shares, ntfs = _records(enum_fixture)

    shared = resolve_resource_to_acl(
        _resource(policy, "fs01.sales_shared"),
        shares=shares,
        ntfs=ntfs,
        printers=[],
    )
    q4 = resolve_resource_to_acl(
        _resource(policy, "fs01.sales_q4"),
        shares=shares,
        ntfs=ntfs,
        printers=[],
    )

    assert shared.status == "ok"
    assert q4.status == "ok"
    assert shared.acl_path == "C:\\Shares\\Sales"
    assert q4.acl_path == "C:\\Shares\\Sales\\Q4"
    assert shared.acl_path != q4.acl_path
    assert shared.inheritance_enabled is True
    assert q4.inheritance_enabled is False


def test_resolve_ambiguous_share_emits_evidence_gap(
    enum_fixture: Callable[[str], str],
) -> None:
    shares, ntfs = _records(enum_fixture)
    # No path on either resource: the calculator must not guess which Sales ACL
    # belongs to which policy resource.
    first = {
        "id": "fs01.sales_shared",
        "host": "fs01",
        "kind": "smb_share",
        "share": "Sales_Shared",
    }
    second = {
        "id": "fs01.sales_q4",
        "host": "fs01",
        "kind": "smb_share",
        "share": "Sales_Shared",
    }
    for resource in (first, second):
        resolved = resolve_resource_to_acl(
            resource, shares=shares, ntfs=ntfs, printers=[]
        )
        assert resolved.status == "ambiguous_share"
        assert resolved.evidence_gap == "ambiguous_share"
        assert "no policy path" in resolved.note


def test_resolve_path_suffix_matching(enum_fixture: Callable[[str], str]) -> None:
    shares, ntfs = _records(enum_fixture)
    resource = {
        "id": "synthetic.q4",
        "host": "fs01",
        "kind": "smb_share",
        "share": "Sales_Shared",
        "path": "\\Q4",
    }
    resolved = resolve_resource_to_acl(
        resource, shares=shares, ntfs=ntfs, printers=[]
    )
    assert resolved.status == "ok"
    assert resolved.acl_path == "C:\\Shares\\Sales\\Q4"


def test_path_matching_is_case_insensitive() -> None:
    assert path_matches("C:\\Shares\\Sales\\Q4", "c:\\shares\\sales\\q4")
    assert path_matches("C:\\Shares\\Sales\\Q4", "\\q4")
    assert not path_matches("C:\\Shares\\Sales", "\\Q4")
    assert normalize_windows_path("C:/Shares/Sales/Q4/") == "c:\\shares\\sales\\q4"


# ---------------------------------------------------------------------------
# Q-PRE / R3 — transitive groups are consumed, never re-flattened
# ---------------------------------------------------------------------------


def test_subject_index_trusts_phase2_transitive_groups(
    enum_fixture: Callable[[str], str],
) -> None:
    subjects = parse_identity_payload(
        json.loads(enum_fixture("ldap_groups.json"))
    )
    index = SubjectIndex.build(subjects)

    sales_sids = index.sids_for("sales.user")
    assert f"{DOMAIN}-1105" in sales_sids  # direct (GG_Sales_Staff)
    assert f"{DOMAIN}-1106" in sales_sids  # downward nesting (MC-03)
    assert f"{DOMAIN}-1107" in sales_sids  # managers nesting (MC-06)
    assert EVERYONE_SID in sales_sids
    assert AUTHENTICATED_USERS_SID in sales_sids


def test_empty_group_list_is_surfaced_not_papered_over() -> None:
    subject = Subject(
        id="broken.user",
        sid=f"{DOMAIN}-9999",
        kind="user",
        groups=[],
    )
    index = SubjectIndex.build([subject])
    assert index.empty_group_subjects == ["broken.user"]
    with pytest.raises(PermsError, match="empty group list"):
        SubjectIndex.build([subject], strict=True)


def test_universal_sids_apply_only_to_authenticated_subjects(
    enum_fixture: Callable[[str], str],
) -> None:
    subjects = parse_identity_payload(
        json.loads(enum_fixture("ldap_groups.json"))
    )
    guest = Subject(
        id="guest",
        sid=f"{DOMAIN}-501",
        kind="guest",
        groups=[],
    )
    index = SubjectIndex.build([*subjects, guest])

    assert "guest" not in index.subjects_for_sid(EVERYONE_SID)
    assert "sales.user" in index.subjects_for_sid(EVERYONE_SID)
    # Built-in Administrators is a real membership, not a universal SID (Q3).
    assert index.subjects_for_sid("S-1-5-32-544") == set()


# ---------------------------------------------------------------------------
# A47 — identity fixture completeness (Domain Users / Domain Admins / svc_ldap)
# ---------------------------------------------------------------------------


def test_svc_ldap_has_domain_users_transitively(
    enum_fixture: Callable[[str], str],
) -> None:
    subjects = parse_identity_payload(
        json.loads(enum_fixture("ldap_groups.json"))
    )
    index = SubjectIndex.build(subjects)

    svc = index.subjects["svc_ldap"]
    assert svc.groups, "svc_ldap must have a non-empty transitive group list"
    assert f"{DOMAIN}-513" in index.sids_for("svc_ldap")
    # The direct group list stays empty: Domain Users is reached transitively.
    assert f"{DOMAIN}-513" not in [
        str(s) for s in json.loads(enum_fixture("ldap_groups.json"))["subjects"][-1]
        .get("groups", [])
    ]


def test_it_admin_in_domain_admins(
    enum_fixture: Callable[[str], str],
) -> None:
    subjects = parse_identity_payload(
        json.loads(enum_fixture("ldap_groups.json"))
    )
    index = SubjectIndex.build(subjects)

    assert f"{DOMAIN}-512" in index.sids_for("it.admin")
    assert index.name_for_sid(f"{DOMAIN}-512") == "Domain Admins"
