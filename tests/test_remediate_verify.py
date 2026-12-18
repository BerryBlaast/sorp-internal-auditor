"""Phase 7 verification helper tests (A70 direct computation, offline)."""

from __future__ import annotations

import json
from pathlib import Path

from sorp.remediate import confirm_clean, evaluate_run, load_policy

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY = load_policy(REPO_ROOT / "config" / "policy.yaml")
ORPHAN = "S-1-5-21-1664528473-1905383713-4079965525-1116"


def _write_run(
    root: Path,
    *,
    permissions: list[dict],
    observations: list[dict],
    raw_entries: list[dict] | None = None,
    run_id: str = "test-run",
) -> Path:
    (root / "perms").mkdir(parents=True, exist_ok=True)
    (root / "verify").mkdir(parents=True, exist_ok=True)
    (root / "perms" / "effective.json").write_text(
        json.dumps({"permissions": permissions}), encoding="utf-8"
    )
    lines = "\n".join(json.dumps(row) for row in observations)
    (root / "verify" / "observations.jsonl").write_text(
        lines + ("\n" if lines else ""), encoding="utf-8"
    )
    if raw_entries is not None:
        (root / "enumeration").mkdir(parents=True, exist_ok=True)
        (root / "enumeration" / "ntfs_acl.json").write_text(
            json.dumps({"entries": raw_entries}), encoding="utf-8"
        )
    (root / "meta.json").write_text(json.dumps({"run_id": run_id}), encoding="utf-8")
    return root


def _perm(subject: str, resource: str, chain: list[dict]) -> dict:
    return {
        "subject": subject,
        "resource": resource,
        "evidence_insufficient": False,
        "reason_chain": chain,
    }


def _step(
    *,
    name: str,
    sid: str,
    source: str = "ntfs",
    rights: list[str],
    contributed: bool = True,
    inherited: bool = False,
    step_type: str = "allow",
) -> dict:
    return {
        "name": name,
        "sid": sid,
        "source": source,
        "rights": rights,
        "contributed_to_effective_ops": contributed,
        "inherited": inherited,
        "type": step_type,
    }


def _obs(
    obs_id: str,
    subject: str,
    resource: str,
    op: str,
    observed: str,
) -> dict:
    return {
        "obs_id": obs_id,
        "subject": subject,
        "resource": resource,
        "op": op,
        "observed": observed,
    }


def test_clean_run_has_zero_findings_and_eight_evaluable_entries(tmp_path: Path) -> None:
    permissions = [
        _perm(
            "hr.user",
            "fs01.public",
            [
                _step(
                    name="BUILTIN\\Users",
                    sid="S-1-5-32-545",
                    rights=["list", "read", "write"],  # ignored platform principal
                    inherited=True,
                ),
                _step(name="hr.user", sid="S-1-5-21-1-2-3-1109", rights=["list", "read"]),
            ],
        ),
        _perm(
            "it.admin",
            "fs01.it_admin",
            [
                _step(
                    name="Domain Admins",
                    sid="S-1-5-21-1-2-3-512",
                    rights=["list", "read", "write", "delete", "manage"],
                ),
            ],
        ),
        _perm(
            "svc_ldap",
            "fs01.public",
            [
                _step(
                    name="BUILTIN\\Users",
                    sid="S-1-5-32-545",
                    rights=["list", "read"],
                    inherited=True,
                )
            ],
        ),
    ]
    observations = [
        _obs("o1", "hr.user", "fs01.public", "list", "allow"),
        _obs("o2", "hr.user", "fs01.public", "read", "allow"),
        _obs("o3", "svc_ldap", "fs01.public", "read", "deny"),
        _obs("o4", "it.admin", "fs01.it_admin", "manage", "allow"),
    ]
    run = _write_run(tmp_path / "clean", permissions=permissions, observations=observations)
    summary = evaluate_run(run, POLICY)
    assert summary["zero_findings"] is True
    assert summary["line_a_count"] == 0
    assert summary["line_b_count"] == 0
    assert summary["finding_count"] == 0
    assert summary["evaluable_count"] == 8
    assert [row["mc"] for row in summary["evaluable_entries"]] == [
        "MC-01",
        "MC-02",
        "MC-03",
        "MC-04",
        "MC-05",
        "MC-06",
        "MC-09",
        "MC-16",
    ]
    assert confirm_clean(run, POLICY) is True


def test_access_and_latent_violation_maps_to_mc_05(tmp_path: Path) -> None:
    permissions = [
        _perm(
            "hr.user",
            "fs01.public",
            [
                _step(
                    name="Everyone",
                    sid="S-1-1-0",
                    rights=["list", "read", "write", "delete", "manage"],
                )
            ],
        )
    ]
    observations = [
        _obs("o1", "hr.user", "fs01.public", "write", "allow"),
        _obs("o2", "hr.user", "fs01.public", "manage", "allow"),
    ]
    run = _write_run(tmp_path / "violation", permissions=permissions, observations=observations)
    summary = evaluate_run(run, POLICY)
    assert summary["zero_findings"] is False
    assert summary["line_a_zero"] is False
    assert summary["line_b_zero"] is False
    assert summary["line_a_count"] == 1
    assert summary["line_b_count"] == 1
    assert summary["line_a_mcs"] == ["MC-05"]
    assert summary["line_b_mcs"] == ["MC-05"]
    assert summary["finding_count"] == 1
    assert summary["line_a_pairs_count"] == 2
    assert summary["line_a_pairs"][0]["resource"] == "fs01.public"


def test_masked_overgrant_is_line_b_only(tmp_path: Path) -> None:
    permissions = [
        _perm(
            "hr.user",
            "fs01.finance_shared",
            [
                _step(
                    name="Authenticated Users",
                    sid="S-1-5-11",
                    rights=["list", "read", "write", "delete"],
                    contributed=False,
                )
            ],
        )
    ]
    observations = [
        _obs("o1", "hr.user", "fs01.finance_shared", "read", "deny"),
    ]
    run = _write_run(tmp_path / "latent", permissions=permissions, observations=observations)
    summary = evaluate_run(run, POLICY)
    assert summary["zero_findings"] is False
    assert summary["line_a_zero"] is True
    assert summary["line_b_zero"] is False
    assert summary["line_a_count"] == 0
    assert summary["line_b_count"] == 1
    assert summary["line_b_mcs"] == ["MC-02"]
    assert summary["line_b_steps"][0]["principal"] == "Authenticated Users"


def test_unresolved_orphan_sid_is_surfaced_from_raw_acl(tmp_path: Path) -> None:
    raw_entries = [
        {
            "id": "fs01:IT_Admin:root",
            "ntfs_aces": [
                {
                    "sid": ORPHAN,
                    "resolved": False,
                    "access_type": "allow",
                    "mask": 2032127,
                }
            ],
        }
    ]
    run = _write_run(
        tmp_path / "orphan",
        permissions=[],
        observations=[_obs("o1", "consultant", "fs01.it_admin", "write", "deny")],
        raw_entries=raw_entries,
    )
    summary = evaluate_run(run, POLICY)
    assert summary["raw_acl_checked"] is True
    assert summary["zero_findings"] is False
    assert summary["line_a_zero"] is True
    assert summary["line_b_mcs"] == ["MC-04"]
    assert summary["unresolved_sids"][0]["sid"] == ORPHAN
    assert summary["unresolved_sids"][0]["mc"] == "MC-04"


def test_identity_caused_mc04_and_share_mc16_split_by_diagnostic_ops(
    tmp_path: Path,
) -> None:
    permissions = [
        _perm(
            "consultant",
            "fs01.it_admin",
            [
                _step(
                    name="GG_IT_Admins",
                    sid="S-1-5-21-1664528473-1905383713-4079965525-1108",
                    rights=["list", "read", "write", "delete"],
                ),
                _step(
                    name="Authenticated Users",
                    sid="S-1-5-11",
                    source="share",
                    rights=["list", "read"],
                ),
            ],
        )
    ]
    observations = [
        _obs("o1", "consultant", "fs01.it_admin", "write", "allow"),
        _obs("o2", "consultant", "fs01.it_admin", "read", "allow"),
    ]
    run = _write_run(tmp_path / "it", permissions=permissions, observations=observations)
    summary = evaluate_run(run, POLICY)
    assert summary["line_a_mcs"] == ["MC-04", "MC-16"]
    by_op = {pair["op"]: pair["mcs"] for pair in summary["line_a_pairs"]}
    assert by_op["write"] == ["MC-04"]
    assert by_op["read"] == ["MC-16"]


def test_mc06_nested_group_access_and_latent_mapping(tmp_path: Path) -> None:
    permissions = [
        _perm(
            "sales.user",
            "fs01.hr_shared",
            [
                _step(
                    name="DL_HR_Managers",
                    sid="S-1-5-21-1664528473-1905383713-4079965525-1107",
                    rights=["list", "read", "write", "delete"],
                ),
                _step(
                    name="Everyone",
                    sid="S-1-1-0",
                    source="share",
                    rights=["list", "read", "write", "delete", "manage"],
                ),
            ],
        )
    ]
    observations = [
        _obs("o1", "sales.user", "fs01.hr_shared", "write", "allow"),
        _obs("o2", "sales.user", "fs01.hr_shared", "list", "allow"),
    ]
    run = _write_run(tmp_path / "mc06", permissions=permissions, observations=observations)
    summary = evaluate_run(run, POLICY)
    assert "MC-06" in summary["line_a_mcs"]
    assert "MC-06" in summary["line_b_mcs"]
    assert summary["finding_count"] >= 2  # MC-01 + MC-06 both present pre-fix

    # After remediation: the DL_HR_Managers step is gone from sales.user's chain.
    permissions_after = [
        _perm(
            "hr.user",
            "fs01.hr_shared",
            [
                _step(
                    name="DL_HR_Managers",
                    sid="S-1-5-21-1664528473-1905383713-4079965525-1107",
                    rights=["list", "read", "write", "delete"],
                ),
                _step(
                    name="GG_HR_Staff",
                    sid="S-1-5-21-1664528473-1905383713-4079965525-1103",
                    rights=["list", "read", "write", "delete"],
                ),
            ],
        )
    ]
    clean = _write_run(
        tmp_path / "mc06-clean",
        permissions=permissions_after,
        observations=[_obs("o1", "hr.user", "fs01.hr_shared", "write", "allow")],
    )
    clean_summary = evaluate_run(clean, POLICY)
    assert clean_summary["zero_findings"] is True
    assert "MC-06" not in clean_summary["line_b_mcs"]


def test_missing_artifacts_raise_clear_error(tmp_path: Path) -> None:
    import pytest

    from sorp.remediate import RemediateError

    with pytest.raises(RemediateError):
        evaluate_run(tmp_path / "missing", POLICY)


# --- Claude audit #9: one shared principal -> MC map ------------------------


def test_principal_mc_maps_identical() -> None:
    from sorp._constants import PRINCIPAL_MC as shared
    from sorp.eval.compare import _PRINCIPAL_MC as eval_map
    from sorp.remediate.verify import PRINCIPAL_MC as remediate_map

    assert eval_map is shared
    assert remediate_map is shared
    assert shared["fs01.it_admin"] == {"S-1-5-11": "MC-16", "-1116": "MC-04"}
