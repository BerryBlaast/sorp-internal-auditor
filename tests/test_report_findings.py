"""Phase 6 finding-card assembly tests."""

from __future__ import annotations

from sorp.eval.compare import CatalogEntry
from sorp.report.findings import (
    REMEDIATION,
    REMEDIATION_LABEL,
    build_findings,
    remediation_for,
)


def _catalog_entry(
    mc: str,
    resource: str,
    severity: str,
    *,
    status: str = "live",
    intended: str = "intended",
    observed: str = "observed",
) -> CatalogEntry:
    return CatalogEntry(
        id=mc,
        status=status,
        host="fs01",
        resource=resource,
        intended=intended,
        observed=observed,
        severity=severity,
        baseline="◐",
        planted="B.3",
    )


def _policy() -> dict:
    return {
        "lab_id": "SORP-LAB-TEST",
        "ops_vocabulary": ["list", "read", "write", "delete", "manage", "print"],
        "subjects": [
            {"id": "alice", "privilege": "standard"},
            {"id": "bob", "privilege": "consultant"},
            {"id": "admin", "privilege": "elevated"},
            {"id": "guest", "privilege": "guest"},
        ],
        "resources": [
            {
                "id": "fs01.public",
                "host": "fs01",
                "kind": "smb_share",
                "sensitivity": "low",
                "catalog_ids": ["MC-05"],
            },
            {
                "id": "fs01.it_admin",
                "host": "fs01",
                "kind": "smb_share",
                "sensitivity": "critical",
                "catalog_ids": ["MC-04", "MC-16"],
            },
            {
                "id": "fs01.hr_shared",
                "host": "fs01",
                "kind": "smb_share",
                "sensitivity": "high",
                "catalog_ids": ["MC-01"],
            },
            {
                "id": "fs01.engagement",
                "host": "fs01",
                "kind": "smb_share",
                "sensitivity": "low",
                "catalog_ids": [],
            },
        ],
        "grants": [
            {"subject": "alice", "resource": "fs01.public", "ops": ["list", "read"]},
            {"subject": "bob", "resource": "fs01.public", "ops": ["list", "read"]},
            {
                "subject": "admin",
                "resource": "fs01.public",
                "ops": ["list", "read", "write", "delete", "manage"],
            },
            {
                "subject": "admin",
                "resource": "fs01.it_admin",
                "ops": ["list", "read", "write", "delete", "manage"],
            },
            {
                "subject": "alice",
                "resource": "fs01.engagement",
                "ops": ["list", "read", "write", "delete"],
            },
        ],
    }


def _catalog() -> dict[str, CatalogEntry]:
    entries = [
        _catalog_entry(
            "MC-01",
            "fs01.hr_shared",
            "Medium",
            intended="HR + IT only",
            observed="Share ACL `Everyone: Full Control`, masked by HR-only NTFS",
        ),
        _catalog_entry(
            "MC-04",
            "fs01.it_admin",
            "Medium",
            intended="IT only",
            observed="Orphaned SID `…-1116` (deleted group) has Full Control",
        ),
        _catalog_entry(
            "MC-05",
            "fs01.public",
            "Medium",
            intended="All staff read-only (`list,read`)",
            observed="`Everyone: Full Control` at share and NTFS",
        ),
        _catalog_entry("MC-06", "fs01.hr_shared", "High"),
        _catalog_entry("MC-08", "fs01.smb_service", "Low"),
        _catalog_entry(
            "MC-16",
            "fs01.it_admin",
            "Medium",
            intended="IT only",
            observed="Share ACL `Authenticated Users: Read`",
        ),
    ]
    return {entry.id: entry for entry in entries}


def _permissions() -> list[dict]:
    return [
        {
            "resource": "fs01.public",
            "subject": "alice",
            "computed": True,
            "evidence_insufficient": False,
            "effective_ops": ["list", "read", "write"],
            "allowed_ops": ["list", "read", "write"],
            "denied_ops": [],
            "reason_chain": [
                {
                    "source": "share",
                    "name": "Everyone",
                    "sid": "S-1-1-0",
                    "rights": ["write"],
                    "inherited": False,
                    "mask": 2,
                    "type": "allow",
                    "note": "",
                    "contributed_to_effective_ops": True,
                },
                {
                    "source": "ntfs",
                    "name": "GG_Staff",
                    "sid": "S-1-5-21-1-2-3-1100",
                    "rights": ["list", "read"],
                    "inherited": True,
                    "mask": 3,
                    "type": "allow",
                    "note": "",
                    "contributed_to_effective_ops": False,
                },
            ],
        },
        {
            "resource": "fs01.it_admin",
            "subject": "bob",
            "computed": True,
            "evidence_insufficient": False,
            "effective_ops": ["delete", "list", "read", "write"],
            "allowed_ops": ["delete", "list", "read", "write"],
            "denied_ops": [],
            "reason_chain": [
                {
                    "source": "ntfs",
                    "name": "GG_IT_Admins",
                    "sid": "S-1-5-21-1-2-3-1108",
                    "rights": ["delete", "list", "read", "write"],
                    "inherited": False,
                    "mask": 2032127,
                    "type": "allow",
                    "note": "",
                    "contributed_to_effective_ops": True,
                }
            ],
        },
        {
            "resource": "fs01.hr_shared",
            "subject": "alice",
            "computed": True,
            "evidence_insufficient": False,
            "effective_ops": ["list", "read"],
            "allowed_ops": ["list", "read"],
            "denied_ops": [],
            "reason_chain": [
                {
                    "source": "ntfs",
                    "name": "GG_HR_Staff",
                    "sid": "S-1-5-21-1-2-3-1103",
                    "rights": ["list", "read"],
                    "inherited": False,
                    "mask": 3,
                    "type": "allow",
                    "note": "",
                    "contributed_to_effective_ops": True,
                }
            ],
        },
        {
            "resource": "fs01.engagement",
            "subject": "alice",
            "computed": True,
            "evidence_insufficient": False,
            "effective_ops": ["delete", "list", "read", "write"],
            "allowed_ops": ["delete", "list", "read", "write"],
            "denied_ops": [],
            "reason_chain": [
                {
                    "source": "ntfs",
                    "name": "GG_Staff",
                    "sid": "S-1-5-21-1-2-3-1100",
                    "rights": ["delete", "list", "read", "write"],
                    "inherited": False,
                    "mask": 2032127,
                    "type": "allow",
                    "note": "",
                    "contributed_to_effective_ops": True,
                }
            ],
        },
    ]


def _observations() -> list[dict]:
    return [
        {
            "obs_id": "o1",
            "subject": "alice",
            "resource": "fs01.public",
            "op": "write",
            "observed": "allow",
            "expected": "deny",
            "evidence_path": "verify/evidence/o1/evidence-7.txt",
            "timestamp_utc": "2026-01-01T00:00:01Z",
            "catalog_ids": ["MC-05"],
            "match": False,
        },
        {
            "obs_id": "o2",
            "subject": "bob",
            "resource": "fs01.it_admin",
            "op": "delete",
            "observed": "allow",
            "expected": "deny",
            "evidence_path": "verify/evidence/o2/evidence-7.txt",
            "timestamp_utc": "2026-01-01T00:00:02Z",
            "catalog_ids": ["MC-04", "MC-16"],
            "match": False,
        },
    ]


def _comparison() -> dict:
    return {
        "run_id": "test-run",
        "lab_id": "SORP-LAB-TEST",
        "per_mc": [
            {
                "mc": "MC-01",
                "kind": "latent",
                "status": "live",
                "host": "fs01",
                "resource": "fs01.hr_shared",
                "intended": "HR + IT only",
                "observed": "Share ACL Everyone: Full Control, masked",
                "severity": "Medium",
                "verdict": "detected (latent)",
                "rationale": "latent: share Everyone Full Control masked by HR-only NTFS",
                "notes": "masked share over-grant",
                "access_evidence": [],
                "latent_evidence": [
                    {
                        "contributed": False,
                        "layer": "share",
                        "principal": "Everyone",
                        "rights": ["delete", "list", "manage", "read", "write"],
                    },
                    {
                        "contributed": False,
                        "layer": "share",
                        "principal": "Authenticated Users",
                        "rights": ["delete", "list", "read", "write"],
                    },
                ],
                "evidence_refs": ["perms/effective.json#fs01.hr_shared"],
                "baseline_verdict": "not detected",
                "baseline_rationale": "no shares",
            },
            {
                "mc": "MC-04",
                "kind": "access",
                "status": "live",
                "host": "fs01",
                "resource": "fs01.it_admin",
                "intended": "IT only",
                "observed": "Orphaned SID …-1116 has Full Control",
                "severity": "Medium",
                "verdict": "detected (access)",
                "access_cause": "identity",
                "rationale": "access: bob delete not granted by policy; identity-contaminated",
                "notes": "identity contamination",
                "access_evidence": [
                    {
                        "cause": "identity",
                        "groups": ["GG_IT_Admins"],
                        "obs_id": "o2",
                        "op": "delete",
                        "subject": "bob",
                    }
                ],
                "latent_evidence": [
                    {
                        "contributed": False,
                        "layer": "ntfs",
                        "principal": "S-1-5-21-1-2-3-1116",
                        "rights": ["delete", "list", "manage", "read", "write"],
                    }
                ],
                "evidence_refs": [
                    "perms/effective.json#fs01.it_admin",
                    "verify/observations.jsonl#o2",
                ],
                "baseline_verdict": "not detected",
                "baseline_rationale": "no shares",
            },
            {
                "mc": "MC-05",
                "kind": "access",
                "status": "live",
                "host": "fs01",
                "resource": "fs01.public",
                "intended": "All staff read-only",
                "observed": "Everyone Full Control",
                "severity": "Medium",
                "verdict": "detected (access)",
                "access_cause": "catalogued",
                "rationale": "access: alice write not granted by policy",
                "notes": "public over-grant",
                "access_evidence": [
                    {
                        "cause": "catalogued",
                        "groups": [],
                        "obs_id": "o1",
                        "op": "write",
                        "subject": "alice",
                    }
                ],
                "latent_evidence": [],
                "evidence_refs": [
                    "perms/effective.json#fs01.public",
                    "verify/observations.jsonl#o1",
                ],
                "baseline_verdict": "not detected",
                "baseline_rationale": "no shares",
            },
            {
                "mc": "MC-06",
                "kind": "not_evaluable",
                "status": "live",
                "host": "fs01",
                "resource": "fs01.hr_shared",
                "verdict": "not evaluable",
                "rationale": "lab drift",
            },
            {
                "mc": "MC-08",
                "kind": "hardening",
                "status": "live",
                "host": "fs01",
                "resource": "fs01.smb_service",
                "verdict": "not reproduced (hardening)",
                "rationale": "signing required",
            },
            {
                "mc": "MC-16",
                "kind": "access",
                "status": "live",
                "host": "fs01",
                "resource": "fs01.engagement",
                "verdict": "detected (access)",
                "severity": "Medium",
                "access_evidence": [
                    {
                        "cause": "identity",
                        "groups": [],
                        "obs_id": "o1",
                        "op": "write",
                        "subject": "alice",
                    }
                ],
                "latent_evidence": [],
                "evidence_refs": [],
            },
        ],
    }


def _build() -> list[dict]:
    return build_findings(
        comparison=_comparison(),
        policy=_policy(),
        observations=_observations(),
        permissions=_permissions(),
        catalog_entries=_catalog(),
    )


def test_build_findings_selects_only_detected_non_control_cards() -> None:
    findings = _build()
    assert {f["mc"] for f in findings} == {"MC-01", "MC-04", "MC-05"}
    # MC-06 not evaluable, MC-08 hardening and the fs01.engagement clean
    # control record never become cards.
    assert all(f["resource"] != "fs01.engagement" for f in findings)


def test_access_card_carries_catalog_subject_reason_chain_evidence_and_remediation() -> None:
    card = next(f for f in _build() if f["mc"] == "MC-05")
    assert card["kind"] == "access"
    assert card["host"] == "fs01"
    assert card["resource"] == "fs01.public"
    assert card["subject"] == "alice"
    assert card["catalog"]["id"] == "MC-05"
    assert "Intended: All staff read-only" in card["catalog_description"]
    assert "Everyone: Full Control" in card["catalog_description"]
    assert card["violating_ops"] == ["write"]
    assert card["effective_exposure_ops"] == ["list", "read", "write"]
    # Contributing ACEs only; non-contributing entry is omitted.
    names = [ace["name"] for ace in card["reason_chain"]]
    assert names == ["Everyone"]
    assert card["reason_chain"][0]["rights"] == ["write"]
    assert card["evidence"] == [
        {
            "obs_id": "o1",
            "evidence_path": "verify/evidence/o1/evidence-7.txt",
            "subject": "alice",
            "op": "write",
            "observed": "allow",
            "expected": "deny",
            "timestamp_utc": "2026-01-01T00:00:01Z",
            "resource": "fs01.public",
            "cause": "catalogued",
            "groups": [],
        }
    ]
    assert card["cvss"]["vector"] == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    assert card["cvss"]["score"] == 8.1
    assert "write" in card["cvss"]["justification"]
    assert "o1" in card["cvss"]["justification"]
    assert "verify/evidence/o1/evidence-7.txt" in card["cvss"]["justification"]
    assert card["severity"]["band"] == "Medium"
    # S=low 1, E=write 2, P=standard 3.
    assert card["severity"]["risk_score"] == 1 * 2 * 3
    assert card["remediation"]["label"] == REMEDIATION_LABEL
    assert "Public" in card["remediation"]["text"]


def test_latent_card_is_labelled_masked_and_uses_approved_vector() -> None:
    card = next(f for f in _build() if f["mc"] == "MC-01")
    assert card["kind"] == "latent"
    assert card["display_kind"] == "latent — no effective access observed"
    assert card["subject"].startswith("masked (no effective access observed)")
    assert card["evidence"] == []
    assert card["evidence_refs"] == ["perms/effective.json#fs01.hr_shared"]
    principals = {ace["principal"] for ace in card["latent_aces"]}
    assert principals == {"Everyone", "Authenticated Users"}
    everyone = next(
        ace for ace in card["latent_aces"] if ace["principal"] == "Everyone"
    )
    assert set(everyone["rights"]) == {"delete", "list", "manage", "read", "write"}
    assert card["cvss"]["vector"] == (
        "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N"
    )
    assert card["cvss"]["score"] == 3.1
    assert "no effective access" in card["cvss"]["justification"]
    # S=high 3, E=delete/manage 4, P=Everyone includes guest 5.
    assert card["severity"]["band"] == "Medium"
    assert card["severity"]["risk_score"] == 3 * 4 * 5


def test_mc04_emits_distinct_access_and_latent_subfindings() -> None:
    card = next(f for f in _build() if f["mc"] == "MC-04")
    sub = card["sub_findings"]
    assert [item["id"] for item in sub] == ["MC-04-access", "MC-04-latent"]
    assert [item["kind"] for item in sub] == ["access", "latent"]
    access = sub[0]["cvss"]
    latent = sub[1]["cvss"]
    assert access["vector"] == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    assert access["score"] == 8.1
    assert latent["vector"] == "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N"
    assert latent["score"] == 3.1
    assert access["vector"] != latent["vector"]
    assert card["cvss"] == access
    assert "GG_IT_Admins" in access["justification"]
    assert "S-1-5-21-1-2-3-1116" in latent["justification"]
    assert card["severity"]["band"] == "Medium"
    assert card["severity"]["risk_score"] == 4 * 4 * 4


def test_findings_are_sorted_by_inherited_band_then_risk_score() -> None:
    findings = _build()
    medium_order = [f["mc"] for f in findings if f["severity"]["band"] == "Medium"]
    assert medium_order == ["MC-04", "MC-01", "MC-05"]


def test_remediation_map_covers_catalog_entries_and_is_labelled_phase6() -> None:
    for number in range(1, 17):
        mc = f"MC-{number:02d}"
        assert mc in REMEDIATION
        assert remediation_for(mc) == REMEDIATION[mc]
        assert remediation_for(mc)
    assert "Phase 6 guidance" in REMEDIATION_LABEL
    assert "A77" in REMEDIATION_LABEL
    assert "Phase 7" in REMEDIATION_LABEL
    assert remediation_for("MC-01") == remediation_for("MC-01")
