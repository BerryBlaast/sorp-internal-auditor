"""Phase 7 before/after/idempotent diff tests (offline, synthetic runs)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import main as cli
from sorp.remediate import compare_runs, load_policy, write_diff
from sorp.remediate.generator import generate_remediation

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "config" / "policy.yaml"
POLICY = load_policy(POLICY_PATH)


def _perm(subject: str, resource: str, chain: list[dict]) -> dict:
    return {
        "subject": subject,
        "resource": resource,
        "evidence_insufficient": False,
        "reason_chain": chain,
    }


def _step(name: str, sid: str, rights: list[str], *, source: str = "ntfs") -> dict:
    return {
        "name": name,
        "sid": sid,
        "source": source,
        "rights": rights,
        "contributed_to_effective_ops": True,
        "inherited": False,
        "type": "allow",
    }


def _write_raw_acl(root: Path) -> None:
    """Minimal enumeration/ntfs_acl.json so ``raw_acl_checked`` is true."""
    (root / "enumeration").mkdir(parents=True, exist_ok=True)
    entry = {
        "id": "fs01:HR_Shared:root",
        "ntfs_aces": [
            {
                "sid": "S-1-5-21-1664528473-1905383713-4079965525-1103",
                "resolved": True,
                "access_type": "allow",
                "mask": 0x1F01FF,
            }
        ],
    }
    (root / "enumeration" / "ntfs_acl.json").write_text(
        json.dumps({"entries": [entry]}), encoding="utf-8"
    )


def _clean_run(root: Path, *, run_id: str, extra_obs: int = 4, raw_acl: bool = True) -> Path:
    (root / "perms").mkdir(parents=True, exist_ok=True)
    (root / "verify").mkdir(parents=True, exist_ok=True)
    permissions = [
        _perm(
            "hr.user",
            "fs01.hr_shared",
            [
                _step(
                    "GG_HR_Staff",
                    "S-1-5-21-1664528473-1905383713-4079965525-1103",
                    ["list", "read", "write", "delete"],
                )
            ],
        )
    ]
    (root / "perms" / "effective.json").write_text(
        json.dumps({"permissions": permissions}), encoding="utf-8"
    )
    obs = [
        {
            "obs_id": "o1",
            "subject": "hr.user",
            "resource": "fs01.hr_shared",
            "op": "read",
            "observed": "allow",
        }
    ]
    # Denied probes (policy-compliant) keep coverage >= the violating pass.
    for index in range(extra_obs):
        obs.append(
            {
                "obs_id": f"d{index}",
                "subject": "fin.user",
                "resource": "fs01.hr_shared",
                "op": ["list", "read", "write", "delete"][index % 4],
                "observed": "deny",
            }
        )
    (root / "verify" / "observations.jsonl").write_text(
        "\n".join(json.dumps(row) for row in obs) + "\n", encoding="utf-8"
    )
    (root / "meta.json").write_text(json.dumps({"run_id": run_id}), encoding="utf-8")
    if raw_acl:
        _write_raw_acl(root)
    return root


def _violation_run(
    root: Path, *, run_id: str, include_mc06: bool = True, raw_acl: bool = True
) -> Path:
    (root / "perms").mkdir(parents=True, exist_ok=True)
    (root / "verify").mkdir(parents=True, exist_ok=True)
    permissions = [
        _perm(
            "consultant",
            "fs01.public",
            [
                _step(
                    "Everyone",
                    "S-1-1-0",
                    ["list", "read", "write", "delete", "manage"],
                    source="share",
                )
            ],
        )
    ]
    if include_mc06:
        permissions.append(
            _perm(
                "sales.user",
                "fs01.hr_shared",
                [
                    _step(
                        "DL_HR_Managers",
                        "S-1-5-21-1664528473-1905383713-4079965525-1107",
                        ["list", "read", "write", "delete"],
                    )
                ],
            )
        )
    (root / "perms" / "effective.json").write_text(
        json.dumps({"permissions": permissions}), encoding="utf-8"
    )
    obs = [
        {
            "obs_id": "o1",
            "subject": "consultant",
            "resource": "fs01.public",
            "op": "write",
            "observed": "allow",
        }
    ]
    if include_mc06:
        obs.append(
            {
                "obs_id": "o2",
                "subject": "sales.user",
                "resource": "fs01.hr_shared",
                "op": "write",
                "observed": "allow",
            }
        )
    (root / "verify" / "observations.jsonl").write_text(
        "\n".join(json.dumps(row) for row in obs) + "\n", encoding="utf-8"
    )
    (root / "meta.json").write_text(json.dumps({"run_id": run_id}), encoding="utf-8")
    if raw_acl:
        _write_raw_acl(root)
    return root


def test_compare_before_after_idempotent_reaches_zero(tmp_path: Path) -> None:
    before = _violation_run(tmp_path / "p7-before", run_id="before")
    after = _clean_run(tmp_path / "p7-after", run_id="after")
    idem = _clean_run(tmp_path / "p7-idempotent", run_id="idem")
    diff = compare_runs(
        before_run=before,
        after_run=after,
        idempotent_run=idem,
        policy=POLICY,
    )
    assert diff["phase"] == "7"
    assert diff["delta"]["before_finding_count"] >= 2
    assert diff["delta"]["after_finding_count"] == 0
    assert "MC-06" in diff["delta"]["cleared_mcs"]
    assert "MC-05" in diff["delta"]["cleared_mcs"]
    assert diff["delta"]["remaining_mcs"] == []
    assert diff["checks"]["after_zero_findings"] is True
    assert diff["checks"]["idempotent_zero_findings"] is True
    assert diff["checks"]["mc06_evaluable"] is True
    assert diff["checks"]["mc06_cleared"] is True
    assert diff["checks"]["success"] is True
    assert diff["idempotent"]["run_id"] == "idem"


def test_compare_fails_when_after_or_idempotent_dirty(tmp_path: Path) -> None:
    before = _violation_run(tmp_path / "p7-before", run_id="before")
    dirty = _violation_run(tmp_path / "p7-after", run_id="after", include_mc06=False)
    diff = compare_runs(before_run=before, after_run=dirty, policy=POLICY)
    assert diff["checks"]["success"] is False
    assert diff["checks"]["after_zero_findings"] is False

    clean = _clean_run(tmp_path / "p7-clean", run_id="clean")
    dirty_idem = _violation_run(tmp_path / "p7-idem", run_id="idem", include_mc06=False)
    diff2 = compare_runs(
        before_run=before,
        after_run=clean,
        idempotent_run=dirty_idem,
        policy=POLICY,
    )
    assert diff2["checks"]["after_zero_findings"] is True
    assert diff2["checks"]["idempotent_zero_findings"] is False
    assert diff2["checks"]["success"] is False


def test_write_diff_updates_generated_manifest(tmp_path: Path) -> None:
    report = {
        "schema_version": "1.0",
        "lab_id": "SORP-LAB-2026",
        "run_id": "20261213T045429047861Z",
        "findings": [],
    }
    out = tmp_path / "p7" / "remediate"
    # No findings still emits the MC-06 pre-step bundle and manifest.
    generate_remediation(report=report, policy=POLICY, out_dir=out)
    before = _violation_run(tmp_path / "p7-before", run_id="before")
    after = _clean_run(tmp_path / "p7-after", run_id="after")
    idem = _clean_run(tmp_path / "p7-idempotent", run_id="idem")
    diff = compare_runs(
        before_run=before, after_run=after, idempotent_run=idem, policy=POLICY
    )
    write_diff(diff, out_path=out / "diff.json", manifest_path=out / "manifest.json")
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["passes"]["before"]["run_id"] == "before"
    assert manifest["passes"]["after"]["finding_count"] == 0
    assert manifest["passes"]["idempotent"]["finding_count"] == 0
    assert manifest["diff"]["success"] is True
    assert manifest["counts"]["after_findings"] == 0
    assert manifest["counts"]["idempotent_findings"] == 0
    saved = json.loads((out / "diff.json").read_text(encoding="utf-8"))
    assert saved["checks"]["success"] is True


def test_cli_diff_exit_codes_and_manifest_update(tmp_path: Path) -> None:
    out = tmp_path / "p7" / "remediate"
    out.mkdir(parents=True)
    before = _violation_run(tmp_path / "p7-before", run_id="before")
    after = _clean_run(tmp_path / "p7-after", run_id="after")
    idem = _clean_run(tmp_path / "p7-idempotent", run_id="idem")
    rc = cli.main(
        [
            "remediate",
            "diff",
            "--before-run",
            str(before),
            "--after-run",
            str(after),
            "--idempotent-run",
            str(idem),
            "--policy",
            str(POLICY_PATH),
            "--out-dir",
            str(out),
        ]
    )
    assert rc == 0
    assert (out / "diff.json").is_file()
    assert (out / "manifest.json").is_file()

    dirty = _violation_run(tmp_path / "p7-dirty", run_id="dirty", include_mc06=False)
    rc2 = cli.main(
        [
            "remediate",
            "diff",
            "--before-run",
            str(before),
            "--after-run",
            str(dirty),
            "--policy",
            str(POLICY_PATH),
            "--out-dir",
            str(tmp_path / "p7-dirty-out"),
        ]
    )
    assert rc2 == 2
    diff = json.loads((tmp_path / "p7-dirty-out" / "diff.json").read_text(encoding="utf-8"))
    assert diff["checks"]["success"] is False


def test_diff_does_not_depend_on_phase5_eval(tmp_path: Path) -> None:
    import ast

    source = (REPO_ROOT / "sorp" / "remediate" / "diff.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = {
        node.module or ""
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
    } | {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    assert not any(name.startswith("sorp.eval") for name in imported)
    before = _violation_run(tmp_path / "p7-before", run_id="before")
    after = _clean_run(tmp_path / "p7-after", run_id="after")
    diff = compare_runs(before_run=before, after_run=after, policy=POLICY)
    assert diff["checks"]["after_zero_findings"] is True


# --- Claude audit #3: success needs more than "zero findings" ---------------


def _good(tmp_path: Path):
    return (
        _violation_run(tmp_path / "b", run_id="before"),
        _clean_run(tmp_path / "a", run_id="after"),
        _clean_run(tmp_path / "i", run_id="idem"),
    )


def test_diff_baseline_fixture_succeeds_with_no_failed_preconditions(tmp_path: Path) -> None:
    before, after, idem = _good(tmp_path)
    checks = compare_runs(
        before_run=before, after_run=after, idempotent_run=idem, policy=POLICY
    )["checks"]
    assert checks["success"] is True
    assert checks["failed_preconditions"] == []
    assert checks["reason"] is None


def test_diff_empty_before_fails(tmp_path: Path) -> None:
    empty = _clean_run(tmp_path / "b", run_id="before")  # 0 findings
    after = _clean_run(tmp_path / "a", run_id="after")
    checks = compare_runs(before_run=empty, after_run=after, policy=POLICY)["checks"]
    assert checks["after_zero_findings"] is True
    assert checks["success"] is False
    assert "nothing to clear" in checks["reason"]


def test_diff_coverage_drop_fails(tmp_path: Path) -> None:
    before, _, _ = _good(tmp_path)
    thin = _clean_run(tmp_path / "thin", run_id="thin", extra_obs=0)
    checks = compare_runs(before_run=before, after_run=thin, policy=POLICY)["checks"]
    assert checks["success"] is False
    assert "coverage dropped" in checks["reason"]


def test_diff_same_run_fails(tmp_path: Path) -> None:
    before, _, _ = _good(tmp_path)
    checks = compare_runs(before_run=before, after_run=before, policy=POLICY)["checks"]
    assert checks["success"] is False
    assert "same run" in checks["reason"]


def test_diff_success_requires_raw_acl_checked(tmp_path: Path) -> None:
    before, _, idem = _good(tmp_path)
    no_acl = _clean_run(tmp_path / "noacl", run_id="after", raw_acl=False)
    checks = compare_runs(
        before_run=before, after_run=no_acl, idempotent_run=idem, policy=POLICY
    )["checks"]
    assert checks["success"] is False
    assert "raw_acl_checked false on after" in checks["reason"]


def test_diff_requires_real_improvement(tmp_path: Path) -> None:
    before, _, _ = _good(tmp_path)
    same = _violation_run(tmp_path / "same", run_id="after")
    checks = compare_runs(before_run=before, after_run=same, policy=POLICY)["checks"]
    assert checks["success"] is False
    assert "no improvement" in checks["reason"]


def test_diff_idempotent_must_match_after(tmp_path: Path) -> None:
    before, after, _ = _good(tmp_path)
    # Idempotent pass with a different finding count than 'after' (here: after has 0).
    dirty = _violation_run(tmp_path / "idirty", run_id="idem")
    checks = compare_runs(
        before_run=before, after_run=after, idempotent_run=dirty, policy=POLICY
    )["checks"]
    assert checks["success"] is False
    assert "idempotent pass differs" in checks["reason"]


def test_evaluate_run_on_empty_run_is_not_a_success(tmp_path: Path) -> None:
    """An empty run is 'zero findings' but can never satisfy diff success."""
    empty = tmp_path / "empty"
    (empty / "perms").mkdir(parents=True)
    (empty / "verify").mkdir()
    (empty / "perms" / "effective.json").write_text('{"permissions": []}')
    (empty / "verify" / "observations.jsonl").write_text("")
    before, _, _ = _good(tmp_path)
    checks = compare_runs(before_run=before, after_run=empty, policy=POLICY)["checks"]
    assert checks["after_zero_findings"] is True
    assert checks["success"] is False
