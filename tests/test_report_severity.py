"""Phase 6 severity decomposition tests (A79)."""

from __future__ import annotations

import pytest

from sorp.report.severity import (
    EXPOSURE_WEIGHTS,
    PRIVILEGE_WEIGHTS,
    SENSITIVITY_WEIGHTS,
    SeverityError,
    assess_finding,
    clean_control_zeroes,
    decompose,
    exposure_weight,
    latent_principal_privileges,
    sort_findings,
)


def test_weight_tables_match_gate_decision() -> None:
    assert SENSITIVITY_WEIGHTS == {
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
    }
    assert {key: EXPOSURE_WEIGHTS[key] for key in ("list", "write", "read", "delete", "manage")} == {
        "list": 1,
        "write": 2,
        "read": 3,
        "delete": 4,
        "manage": 4,
    }
    assert PRIVILEGE_WEIGHTS == {
        "elevated": 1,
        "service": 2,
        "standard": 3,
        "consultant": 4,
        "guest": 5,
    }


def test_exposure_ordering_read_delete_manage_gt_write_gt_list() -> None:
    assert exposure_weight(["list"]) == 1
    assert exposure_weight(["write"]) == 2
    assert exposure_weight(["read"]) == 3
    assert exposure_weight(["delete"]) == 4
    assert exposure_weight(["manage"]) == 4
    assert exposure_weight(["list", "read"]) == 3
    assert exposure_weight([]) == 0


def test_decompose_formula_is_s_times_e_times_p() -> None:
    axes = decompose("critical", ["list", "read"], ["consultant", "standard"])
    assert axes["sensitivity_weight"] == 4
    assert axes["exposure_weight"] == 3
    assert axes["privilege_weight"] == 4
    assert axes["risk_score"] == 4 * 3 * 4 == 48
    assert axes["formula"] == "S × E × P"


def test_clean_control_zeroes_subset_only() -> None:
    assert clean_control_zeroes(["list", "read"], ["list", "read", "write"])
    assert clean_control_zeroes([], [])
    assert clean_control_zeroes([], ["list"])
    assert not clean_control_zeroes(["delete"], ["list", "read"])


def test_assess_finding_inherits_catalog_band_not_rederived() -> None:
    # MC-04: S=4 critical, E=4 delete, P=4 consultant => risk 64, but the
    # catalog band (Medium) is authoritative (A79).
    result = assess_finding(
        sensitivity="critical",
        ops=["delete", "write"],
        privileges=["consultant"],
        catalog_band="Medium",
    )
    assert result["band"] == "Medium"
    assert result["band_source"] == "catalog"
    assert result["risk_score"] == 64
    assert result["axes"]["exposure_weight"] == 4


def test_assess_finding_clean_control_zeroes_risk_score() -> None:
    result = assess_finding(
        sensitivity="low",
        ops=["delete"],
        privileges=["consultant"],
        catalog_band="Medium",
        clean_control=True,
    )
    assert result["risk_score"] == 0
    assert result["clean_control"] is True


def test_sort_findings_band_then_risk_descending_then_mc() -> None:
    findings = [
        {"mc": "MC-05", "severity": {"band": "Medium", "risk_score": 16}},
        {"mc": "MC-03", "severity": {"band": "High", "risk_score": 36}},
        {"mc": "MC-02", "severity": {"band": "Critical", "risk_score": 64}},
        {"mc": "MC-04", "severity": {"band": "Medium", "risk_score": 64}},
        {"mc": "MC-01", "severity": {"band": "Medium", "risk_score": 60}},
        {"mc": "MC-09", "severity": {"band": "Medium", "risk_score": 24}},
    ]
    ordered = [item["mc"] for item in sort_findings(findings)]
    assert ordered == ["MC-02", "MC-03", "MC-04", "MC-01", "MC-09", "MC-05"]


def test_latent_principal_privileges_maps_broad_and_unresolved_principals() -> None:
    subjects = [
        {"id": "it.admin", "privilege": "elevated"},
        {"id": "svc_ldap", "privilege": "service"},
        {"id": "hr.user", "privilege": "standard"},
        {"id": "consultant", "privilege": "consultant"},
        {"id": "guest", "privilege": "guest"},
    ]
    everyone = latent_principal_privileges("Everyone", subjects)
    assert "guest" in everyone
    assert max(PRIVILEGE_WEIGHTS[level] for level in everyone) == 5
    authenticated = latent_principal_privileges("Authenticated Users", subjects)
    assert "guest" not in authenticated
    assert max(PRIVILEGE_WEIGHTS[level] for level in authenticated) == 4
    orphan = latent_principal_privileges("S-1-5-21-1-2-3-1116", subjects)
    assert "guest" not in orphan
    assert max(PRIVILEGE_WEIGHTS[level] for level in orphan) == 4


@pytest.mark.parametrize(
    "kwargs",
    [
        {"sensitivity": "unknown", "ops": ["read"], "privileges": ["standard"], "catalog_band": "High"},
        {"sensitivity": "low", "ops": ["explode"], "privileges": ["standard"], "catalog_band": "High"},
        {"sensitivity": "low", "ops": ["read"], "privileges": ["root"], "catalog_band": "High"},
        {"sensitivity": "low", "ops": ["read"], "privileges": ["standard"], "catalog_band": "Urgent"},
    ],
)
def test_unknown_values_raise_severity_error(kwargs: dict) -> None:
    with pytest.raises(SeverityError):
        assess_finding(**kwargs)
