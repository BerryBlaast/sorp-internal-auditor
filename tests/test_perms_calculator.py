"""Effective-permission calculator: deny-wins, layer intersection, MC paths."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Iterable

import pytest

from sorp.config import load_policy
from sorp.enumeration.identity import parse_identity_payload
from sorp.models import Ace, EffectivePermission, ReasonStep, Subject
from sorp.perms.calculator import compute_permission, compute_policy_permissions
from sorp.perms.resolve import (
    AclRecord,
    Evidence,
    PermsError,
    ResolvedAcl,
    SubjectIndex,
    parse_ntfs_records,
    parse_printer_records,
    parse_share_records,
    resolve_resource_to_acl,
)

DOMAIN = "S-1-5-21-1664528473-1905383713-4079965525"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _policy(repo_root: Path) -> dict[str, Any]:
    return load_policy(repo_root / "config" / "policy.yaml")


def _resource(policy: dict[str, Any], resource_id: str) -> dict[str, Any]:
    return next(r for r in policy["resources"] if r["id"] == resource_id)


def _subjects(enum_fixture: Callable[[str], str]) -> list[Subject]:
    return parse_identity_payload(json.loads(enum_fixture("ldap_groups.json")))


def _subject(subjects: Iterable[Subject], subject_id: str) -> Subject:
    return next(s for s in subjects if s.id == subject_id)


def _evidence(
    enum_fixture: Callable[[str], str], subjects: list[Subject]
) -> Evidence:
    return Evidence(
        shares=parse_share_records(json.loads(enum_fixture("srvsvc_shares.json"))),
        ntfs=parse_ntfs_records(json.loads(enum_fixture("ntfs_aces.json"))),
        printers=parse_printer_records(json.loads(enum_fixture("win_printers.json"))),
        subjects=subjects,
    )


def _resolved(
    policy: dict[str, Any],
    evidence: Evidence,
    resource_id: str,
) -> ResolvedAcl:
    return resolve_resource_to_acl(
        _resource(policy, resource_id),
        shares=evidence.shares,
        ntfs=evidence.ntfs,
        printers=evidence.printers,
    )


def _perm(
    policy: dict[str, Any],
    evidence: Evidence,
    subjects: list[Subject],
    subject_id: str,
    resource_id: str,
) -> EffectivePermission:
    index = SubjectIndex.build(subjects)
    return compute_permission(
        _subject(subjects, subject_id),
        _resolved(policy, evidence, resource_id),
        index=index,
    )


def _ace(
    sid: str,
    mask: int,
    *,
    access_type: str = "allow",
    inherited: bool = False,
) -> Ace:
    return Ace(sid=sid, mask=mask, access_type=access_type, inherited=inherited)


def _synthetic(
    share_aces: list[Ace],
    ntfs_aces: list[Ace],
    *,
    inheritance_enabled: bool = True,
) -> ResolvedAcl:
    return ResolvedAcl(
        resource_id="fs01.synthetic",
        host_id="fs01",
        kind="smb_share",
        share_name="Synthetic",
        acl_path="D:\\Synthetic",
        share=AclRecord(
            host_id="fs01", name="Synthetic", aces=share_aces, kind="share"
        ),
        ntfs=AclRecord(
            host_id="fs01",
            name="Synthetic",
            path="D:\\Synthetic",
            aces=ntfs_aces,
            inheritance_enabled=inheritance_enabled,
            kind="ntfs",
        ),
        inheritance_enabled=inheritance_enabled,
        status="ok",
    )


def _intended(policy: dict[str, Any], subject_id: str, resource_id: str) -> set[str]:
    for grant in policy.get("grants", []):
        if grant["subject"] == subject_id and grant["resource"] == resource_id:
            return set(grant["ops"])
    return set()


# ---------------------------------------------------------------------------
# R1 — deny-wins, order-independent
# ---------------------------------------------------------------------------


def test_r1_deny_wins_regardless_of_ace_order() -> None:
    allow = _ace(f"{DOMAIN}-1109", 0x1F01FF)
    deny = _ace(f"{DOMAIN}-1109", 0x1, access_type="deny")
    subject = Subject(id="u", sid=f"{DOMAIN}-1109", groups=[f"{DOMAIN}-1103"])
    index = SubjectIndex.build([subject])

    for aces in ([allow, deny], [deny, allow]):
        result = compute_permission(
            subject,
            _synthetic([allow], aces),
            index=index,
        )
        assert "read" not in result.effective_ops
        assert "list" not in result.effective_ops
        assert "write" in result.effective_ops
        assert {"list", "read"} <= set(result.denied_ops)
        deny_steps = [s for s in result.reason_chain if s.type == "deny"]
        assert deny_steps and deny_steps[0].sid == f"{DOMAIN}-1109"


def test_r1_deny_for_one_op_does_not_remove_unrelated_allows() -> None:
    subject = Subject(id="u", sid=f"{DOMAIN}-1109", groups=[f"{DOMAIN}-1103"])
    index = SubjectIndex.build([subject])
    result = compute_permission(
        subject,
        _synthetic(
            [_ace(f"{DOMAIN}-1109", 0x1F01FF)],
            [
                _ace(f"{DOMAIN}-1109", 0x1F01FF),
                _ace(f"{DOMAIN}-1109", 0x2, access_type="deny"),
            ],
        ),
        index=index,
    )
    assert "write" not in result.effective_ops
    assert {"list", "read", "delete", "manage"} <= set(result.effective_ops)


# ---------------------------------------------------------------------------
# R2 — share ∩ NTFS (both directions)
# ---------------------------------------------------------------------------


def test_r2_mc01_share_open_ntfs_restricts(
    repo_root: Path, enum_fixture: Callable[[str], str]
) -> None:
    policy = _policy(repo_root)
    subjects = _subjects(enum_fixture)
    evidence = _evidence(enum_fixture, subjects)

    hr = _perm(policy, evidence, subjects, "hr.user", "fs01.hr_shared")
    fin = _perm(policy, evidence, subjects, "fin.user", "fs01.hr_shared")

    # Share is Everyone:Full, but NTFS only grants HR groups Modify (0x1301BF).
    assert {"list", "read", "write", "delete"} == set(hr.effective_ops)
    assert "manage" not in hr.effective_ops
    assert fin.effective_ops == []


def test_r2_mc09_share_overgrant_masked_by_ntfs(
    repo_root: Path, enum_fixture: Callable[[str], str]
) -> None:
    policy = _policy(repo_root)
    subjects = _subjects(enum_fixture)
    evidence = _evidence(enum_fixture, subjects)

    sales = _perm(policy, evidence, subjects, "sales.user", "fs01.sales_shared")
    hr = _perm(policy, evidence, subjects, "hr.user", "fs01.sales_shared")

    # Share grants Authenticated Users:Change; NTFS narrows to Sales.
    assert {"list", "read", "write"} <= set(sales.effective_ops)
    assert hr.effective_ops == []


def test_r2_mc02_opposite_direction_share_restricts_ntfs_open(
    repo_root: Path, enum_fixture: Callable[[str], str]
) -> None:
    policy = _policy(repo_root)
    subjects = _subjects(enum_fixture)
    evidence = _evidence(enum_fixture, subjects)

    # MC-02 is the inverse of MC-01: share ACL is narrow, NTFS is open to
    # Authenticated Users. The intersection must still be empty for HR.
    hr = _perm(policy, evidence, subjects, "hr.user", "fs01.finance_shared")
    fin = _perm(policy, evidence, subjects, "fin.user", "fs01.finance_shared")

    assert hr.effective_ops == []
    assert {"list", "read", "write"} <= set(fin.effective_ops)


def test_r2_intersection_is_not_union() -> None:
    subject = Subject(id="u", sid=f"{DOMAIN}-1109", groups=[f"{DOMAIN}-1103"])
    index = SubjectIndex.build([subject])
    result = compute_permission(
        subject,
        _synthetic(
            [_ace(f"{DOMAIN}-1109", 0x1)],  # share: read/list only
            [_ace(f"{DOMAIN}-1109", 0x1F01FF)],  # NTFS: full
        ),
        index=index,
    )
    assert result.effective_ops == ["list", "read"]


# ---------------------------------------------------------------------------
# R5 / Q4 — inheritance is metadata, never a filter
# ---------------------------------------------------------------------------


def test_r5_inherited_ace_contributes() -> None:
    subject = Subject(id="u", sid=f"{DOMAIN}-1109", groups=[f"{DOMAIN}-1103"])
    index = SubjectIndex.build([subject])
    result = compute_permission(
        subject,
        _synthetic(
            [_ace(f"{DOMAIN}-1109", 0x1F01FF)],
            [_ace(f"{DOMAIN}-1109", 0x1, inherited=True)],
        ),
        index=index,
    )
    assert result.effective_ops == ["list", "read"]
    ntfs_steps = [s for s in result.reason_chain if s.source == "ntfs"]
    assert ntfs_steps and ntfs_steps[0].inherited is True


def test_r5_no_filtering_when_inheritance_is_disabled() -> None:
    subject = Subject(id="u", sid=f"{DOMAIN}-1109", groups=[f"{DOMAIN}-1103"])
    index = SubjectIndex.build([subject])
    result = compute_permission(
        subject,
        _synthetic(
            [_ace(f"{DOMAIN}-1109", 0x1F01FF)],
            [_ace(f"{DOMAIN}-1109", 0x1, inherited=True)],
            inheritance_enabled=False,
        ),
        index=index,
    )
    # Q4 override: inheritance_enabled=False is metadata; the ACE list is authority.
    assert result.effective_ops == ["list", "read"]
    assert result.inheritance_enabled is False


def test_mc03_protected_dacl_trusts_explicit_aces(
    repo_root: Path, enum_fixture: Callable[[str], str]
) -> None:
    policy = _policy(repo_root)
    subjects = _subjects(enum_fixture)
    evidence = _evidence(enum_fixture, subjects)

    result = _perm(policy, evidence, subjects, "sales.user", "fs01.sales_q4")
    assert result.inheritance_enabled is False
    assert {"list", "read", "write"} <= set(result.effective_ops)
    emea = [
        step
        for step in result.reason_chain
        if step.source == "ntfs" and step.sid == f"{DOMAIN}-1106"
    ]
    assert emea, "GG_Sales_EMEA ACE must be in the reason chain"
    assert emea[0].inherited is False
    assert emea[0].contributed_to_effective_ops is True


def test_mc06_nested_group_leak(
    repo_root: Path, enum_fixture: Callable[[str], str]
) -> None:
    policy = _policy(repo_root)
    subjects = _subjects(enum_fixture)
    evidence = _evidence(enum_fixture, subjects)

    # sales.user -> GG_Sales_Staff -> DL_HR_Managers -> GG_HR_Staff (MC-06).
    # The real HR ACL grants GG_HR_Staff, so that is the contributing ACE.
    result = _perm(policy, evidence, subjects, "sales.user", "fs01.hr_shared")
    assert {"list", "read"} <= set(result.effective_ops)
    managers = [
        step
        for step in result.reason_chain
        if step.source == "ntfs" and step.sid == f"{DOMAIN}-1103"
    ]
    assert managers and managers[0].contributed_to_effective_ops is True


# ---------------------------------------------------------------------------
# R4 / R7 / R8 — model validation and printer ops
# ---------------------------------------------------------------------------


def test_r4_reason_chain_is_required_at_model_construction() -> None:
    with pytest.raises(ValueError, match="reason_chain"):
        EffectivePermission(subject="s", resource="r", computed=True)
    allowed = EffectivePermission(
        subject="s",
        resource="r",
        computed=True,
        reason_chain=[ReasonStep(source="ntfs", sid="S-1-5-21-1-1-1-1-1101")],
    )
    assert allowed.computed is True


def test_r8_printer_ops_include_print_and_manage() -> None:
    subject = Subject(id="hr.user", sid=f"{DOMAIN}-1109", groups=[f"{DOMAIN}-1103"])
    index = SubjectIndex.build([subject])
    resolved = ResolvedAcl(
        resource_id="fs01.printer_hr",
        host_id="fs01",
        kind="printer",
        share_name="SORP-HR",
        printer=AclRecord(
            host_id="fs01",
            name="SORP-HR",
            aces=[Ace(sid=f"{DOMAIN}-1109", mask=0x1F01FF)],
            kind="printer",
        ),
        status="ok",
    )

    result = compute_permission(subject, resolved, index=index)
    assert {"print", "manage"} <= set(result.effective_ops)


def test_r8_unknown_op_is_rejected(
    repo_root: Path, enum_fixture: Callable[[str], str]
) -> None:
    policy = _policy(repo_root)
    subjects = _subjects(enum_fixture)
    evidence = _evidence(enum_fixture, subjects)
    index = SubjectIndex.build(subjects)

    with pytest.raises(PermsError, match="unknown op"):
        compute_permission(
            _subject(subjects, "hr.user"),
            _resolved(policy, evidence, "fs01.hr_shared"),
            index=index,
            ops_vocabulary=["read", "execute"],
        )

    with pytest.raises(ValueError, match="unknown effective op"):
        EffectivePermission(
            subject="s",
            resource="r",
            effective_ops=["execute"],
            computed=True,
            reason_chain=[ReasonStep(source="ntfs")],
        )


# ---------------------------------------------------------------------------
# Q2 — evidence gaps and clean controls
# ---------------------------------------------------------------------------


def test_evidence_insufficient_marked(
    repo_root: Path, enum_fixture: Callable[[str], str]
) -> None:
    policy = _policy(repo_root)
    subjects = _subjects(enum_fixture)
    evidence = _evidence(enum_fixture, subjects)

    result = _perm(policy, evidence, subjects, "fin.user", "fs01.printer_fin")
    assert result.evidence_insufficient is True
    assert result.evidence_gap == "A39"
    assert result.effective_ops == []
    assert any("A39" in step.note for step in result.reason_chain)


def test_clean_controls_no_false_positives(
    repo_root: Path, enum_fixture: Callable[[str], str]
) -> None:
    policy = _policy(repo_root)
    subjects = _subjects(enum_fixture)
    evidence = _evidence(enum_fixture, subjects)

    for resource_id in ("fs01.engagement", "fs01.printer_fin"):
        for subject in subjects:
            if subject.kind == "group":
                continue
            result = _perm(policy, evidence, subjects, subject.id, resource_id)
            overgrants = set(result.effective_ops) - _intended(
                policy, subject.id, resource_id
            )
            assert overgrants == set(), (
                f"false positive for {subject.id} on {resource_id}: {overgrants}"
            )


def test_policy_matrix_contains_all_pairs_and_disambiguates_sales(
    repo_root: Path, enum_fixture: Callable[[str], str]
) -> None:
    policy = _policy(repo_root)
    subjects = _subjects(enum_fixture)
    evidence = _evidence(enum_fixture, subjects)

    result = compute_policy_permissions(policy, evidence)
    permissions = result["permissions"]

    assert result["phase3_status"] == "APPROVED-AS-IN-PROGRESS"
    assert len(permissions) == len(policy["subjects"]) * len(policy["resources"])
    assert all(permission["computed"] for permission in permissions)

    paths = {
        (permission["subject"], permission["resource"]): permission["acl_path"]
        for permission in permissions
        if permission["resource"] in {"fs01.sales_shared", "fs01.sales_q4"}
        and permission["subject"] == "sales.user"
    }
    assert paths[("sales.user", "fs01.sales_shared")] == "C:\\Shares\\Sales"
    assert paths[("sales.user", "fs01.sales_q4")] == "C:\\Shares\\Sales\\Q4"


# ---------------------------------------------------------------------------
# A47 — fixture completeness removes identity-derived gaps
# ---------------------------------------------------------------------------


def test_no_unresolved_policy_groups(
    repo_root: Path, enum_fixture: Callable[[str], str]
) -> None:
    policy = _policy(repo_root)
    subjects = _subjects(enum_fixture)
    evidence = _evidence(enum_fixture, subjects)

    result = compute_policy_permissions(policy, evidence)
    summary = result["summary"]

    unresolved_groups = [
        gap
        for gap in summary["evidence_gaps"]
        if gap.get("kind") == "unresolved_policy_group"
    ]
    assert unresolved_groups == [], unresolved_groups
    assert summary["empty_group_subjects"] == []
    # `guest` is a policy-only account with no LDAP record (lab_constants.guest_sid);
    # that is structural, not the A47 identity gap under test.
    assert summary["unresolved_subjects"] == ["guest"]


def test_svc_ldap_computes_non_trivially_on_core_share(
    repo_root: Path, enum_fixture: Callable[[str], str]
) -> None:
    policy = _policy(repo_root)
    subjects = _subjects(enum_fixture)
    evidence = _evidence(enum_fixture, subjects)

    result = _perm(policy, evidence, subjects, "svc_ldap", "fs01.public")
    assert result.evidence_insufficient is False
    assert result.effective_ops == ["delete", "list", "manage", "read", "write"]
    assert {step.source for step in result.reason_chain} >= {
        "share",
        "ntfs",
        "well_known_universal",
    }


def test_builtin_users_auto_applied() -> None:
    """BUILTIN\\Users (S-1-5-32-545) is implicitly held by every authenticated
    domain user via Domain Users -> BUILTIN\\Users (A67)."""
    # Domain Users gives the subject a non-empty group list (R3); the BUILTIN
    # ACE is granted on both layers because R2 intersects share and NTFS.
    subject = Subject(
        id="u", sid=f"{DOMAIN}-1111", groups=[f"{DOMAIN}-513"]
    )
    acl = _synthetic(
        [_ace("S-1-5-32-545", 0x1)],
        [_ace("S-1-5-32-545", 0x1)],
    )
    result = compute_permission(subject, acl, index=SubjectIndex.build([subject]))
    assert "read" in result.effective_ops
    wk_steps = [
        step for step in result.reason_chain if step.source == "well_known_universal"
    ]
    assert any(step.sid == "S-1-5-32-545" for step in wk_steps)
