"""Phase 5 comparison: dual-line detection, denominator, FP and TTF semantics."""

from __future__ import annotations

import json
from pathlib import Path

from main import main
from sorp.eval.compare import (
    CatalogEntry,
    compare_run,
    extract_denominator_clause,
    load_catalog,
)

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "docs" / "misconfig_catalog.md"

POLICY = {
    "lab_id": "SORP-LAB-TEST",
    "subjects": [
        {"id": "alice", "groups": ["GG_Staff"]},
        {"id": "bob", "groups": ["GG_Staff"]},
    ],
    "grants": [
        {"subject": "alice", "resource": "fs01.public", "ops": ["list", "read"]},
        {"subject": "bob", "resource": "fs01.public", "ops": ["list", "read"]},
    ],
}

CLAUSE = "The evaluation denominator is the set of live catalog entries that emit a probe."


def _entry(
    mc: str,
    resource: str,
    *,
    status: str = "live",
    observed: str = "catalogued fault",
) -> CatalogEntry:
    return CatalogEntry(
        id=mc,
        status=status,
        host="fs01",
        resource=resource,
        intended="intended",
        observed=observed,
        severity="Medium",
        baseline="○",
        planted="B.3",
    )


def _obs(
    obs_id: str,
    subject: str,
    resource: str,
    op: str,
    observed: str,
    *,
    timestamp: str = "2026-01-01T00:00:00Z",
    match: bool | None = None,
    reason: str | None = None,
) -> dict:
    row = {
        "obs_id": obs_id,
        "subject": subject,
        "resource": resource,
        "op": op,
        "observed": observed,
        "timestamp_utc": timestamp,
    }
    if match is not None:
        row["match"] = match
    if reason is not None:
        row["reason"] = reason
    return row


def _compare(
    *,
    entries: list[CatalogEntry],
    observations: list[dict],
    permissions: list[dict] | None = None,
    identities: dict | None = None,
    baseline: dict | None = None,
    raw_acls: dict | None = None,
    policy: dict | None = None,
    timings: dict | None = None,
) -> dict:
    return compare_run(
        catalog=entries,
        clause=CLAUSE,
        policy=policy or POLICY,
        permissions=permissions or [],
        observations=observations,
        identities=identities,
        baseline=baseline,
        raw_acls=raw_acls,
        baseline_timings=timings,
        run_id="test-run",
        lab_id="SORP-LAB-TEST",
        generated_at="2026-01-01T00:00:00Z",
    )


def test_line_a_flags_allow_where_policy_denies() -> None:
    result = _compare(
        entries=[_entry("MC-05", "fs01.public")],
        observations=[
            _obs("o1", "alice", "fs01.public", "read", "allow"),
            _obs("o2", "alice", "fs01.public", "write", "allow"),
        ],
    )

    record = result["per_mc"][0]
    assert record["kind"] == "access"
    assert record["verdict"] == "detected (access)"
    assert record["access_evidence"][0]["op"] == "write"
    assert result["sorp"]["line_a"]["detected"] == 1
    assert result["sorp"]["line_a"]["detected_mcs"] == ["MC-05"]


def test_match_flag_is_not_a_detection_rule() -> None:
    """A granted allow with match=false must not be a hit; a hit need not carry match."""
    result = _compare(
        entries=[_entry("MC-05", "fs01.public")],
        observations=[
            _obs("granted", "alice", "fs01.public", "read", "allow", match=False),
            _obs("denied", "alice", "fs01.public", "write", "allow", match=True),
        ],
    )

    pairs = result["per_mc"][0]["access_evidence"]
    assert [pair["op"] for pair in pairs] == ["write"]
    assert result["detection_rule"]["match_false"].startswith("consistency metric")


def test_line_b_adds_masked_acl_over_grant() -> None:
    permissions = [
        {
            "subject": "alice",
            "resource": "fs01.hr_shared",
            "effective_ops": ["list", "read"],
            "evidence_insufficient": False,
            "reason_chain": [
                {
                    "source": "share",
                    "type": "allow",
                    "sid": "S-1-1-0",
                    "name": "Everyone",
                    "rights": ["list", "read", "write"],
                    "contributed_to_effective_ops": False,
                }
            ],
        }
    ]
    result = _compare(
        entries=[_entry("MC-01", "fs01.hr_shared")],
        observations=[_obs("o1", "alice", "fs01.hr_shared", "read", "allow")],
        permissions=permissions,
        policy={
            "subjects": [{"id": "alice", "groups": []}],
            "grants": [
                {"subject": "alice", "resource": "fs01.hr_shared", "ops": ["list", "read"]}
            ],
        },
    )

    record = result["per_mc"][0]
    assert record["kind"] == "latent"
    assert record["verdict"] == "detected (latent)"
    assert "Everyone grants write" in record["rationale"]
    assert result["sorp"]["line_a"]["detected"] == 0
    assert result["sorp"]["line_b"]["detected_mcs"] == ["MC-01"]


def test_orphan_sid_ace_is_surfaced_from_raw_acl() -> None:
    permissions: list[dict] = []
    raw = {
        "fs01.it_admin": [
            {
                "sid": "S-1-5-21-1-2-3-1116",
                "name": "",
                "resolved": False,
                "access_type": "allow",
                "mask": 2032127,
            }
        ]
    }
    result = _compare(
        entries=[
            _entry("MC-04", "fs01.it_admin", observed="Orphaned SID `…-1116` has Full Control")
        ],
        observations=[_obs("o1", "alice", "fs01.it_admin", "read", "deny")],
        permissions=permissions,
        raw_acls=raw,
    )

    record = result["per_mc"][0]
    assert record["kind"] == "latent"
    assert record["latent_evidence"][0]["principal"].endswith("1116")
    assert "S-1-5-21" in record["rationale"]


def test_identity_cause_is_labelled_and_reported_separately() -> None:
    permissions = [
        {
            "subject": "alice",
            "resource": "fs01.it_admin",
            "effective_ops": ["list", "read", "write"],
            "evidence_insufficient": False,
            "reason_chain": [
                {
                    "source": "ntfs",
                    "type": "allow",
                    "sid": "S-1-5-21-1-2-3-1108",
                    "name": "GG_IT_Admins",
                    "rights": ["list", "read", "write"],
                    "contributed_to_effective_ops": True,
                }
            ],
        }
    ]
    identities = {
        "groups": [{"sid": "S-1-5-21-1-2-3-1108", "name": "GG_IT_Admins"}],
        "subjects": [{"id": "alice", "groups": ["S-1-5-21-1-2-3-1108"]}],
    }
    result = _compare(
        entries=[_entry("MC-16", "fs01.it_admin")],
        observations=[_obs("o1", "alice", "fs01.it_admin", "read", "allow")],
        permissions=permissions,
        identities=identities,
        policy={
            "subjects": [{"id": "alice", "groups": ["GG_Staff"]}],
            "grants": [{"subject": "bob", "resource": "fs01.public", "ops": ["list"]}],
        },
    )

    record = result["per_mc"][0]
    assert record["access_cause"] == "identity"
    assert "GG_IT_Admins" in record["rationale"]
    assert result["sorp"]["fault_verified"]["detected"] == 0
    assert result["sorp"]["additional_findings"][0]["kind"] == "identity_over_assignment"


def test_denominator_excludes_hardening_and_deferred_entries() -> None:
    result = _compare(
        entries=[
            _entry("MC-05", "fs01.public"),
            _entry("MC-01", "fs01.hr_shared"),
            _entry("MC-08", "fs01.smb_service"),
            _entry("D-NFS-01", "/srv/nfs/finance", status="deferred"),
        ],
        observations=[
            _obs("o1", "alice", "fs01.public", "write", "allow"),
            _obs("o2", "alice", "fs01.smb_service", "list", "allow"),
            _obs("o3", "alice", "fs01.public", "read", "allow"),
        ],
    )

    denominator = result["denominator"]
    assert denominator["scored"] == 1
    assert denominator["scored_mcs"] == ["MC-05"]
    assert denominator["not_verifiable_mcs"] == ["MC-01"]
    assert denominator["hardening_only"] == ["MC-08"]
    assert denominator["deferred"] == ["D-NFS-01"]

    kinds = {record["mc"]: record["kind"] for record in result["per_mc"]}
    assert kinds["MC-08"] == "hardening"
    assert kinds["D-NFS-01"] == "deferred"
    assert kinds["MC-01"] == "not_verifiable"


def test_mc06_inconsistent_identity_graph_is_not_evaluable() -> None:
    identities = {
        "groups": [
            {"sid": "S-1-5-21-1-2-3-1105", "name": "GG_Sales_Staff"},
            {"sid": "S-1-5-21-1-2-3-1107", "name": "DL_HR_Managers"},
        ],
        "subjects": [
            {"id": "hr.user", "groups": ["S-1-5-21-1-2-3-1105"]},
            {"id": "sales.user", "groups": []},
        ],
    }
    result = _compare(
        entries=[_entry("MC-06", "fs01.hr_shared")],
        observations=[_obs("o1", "alice", "fs01.hr_shared", "read", "deny")],
        identities=identities,
    )

    record = result["per_mc"][0]
    assert record["kind"] == "not_evaluable"
    assert record["verdict"] == "not evaluable"
    assert result["mc06"]["status"] == "inconsistent"
    assert "GG_Sales_Staff" in record["rationale"]


def test_baseline_primary_counts_only_asserted_violations() -> None:
    baseline = {
        "findings": [
            {
                "id": "BL-01",
                "tool": "enum4linux-ng",
                "kind": "guest_access",
                "catalog_ids": ["MC-07"],
                "asserts_violation": True,
            }
        ],
        "sensitivity_claims": [
            {"share": "HR_Shared", "catalog_ids": []},
            {"share": "Public", "catalog_ids": []},
        ],
        "sessions": [{"access_denied": True}],
        "enum4linux": {"signing_required": True},
    }
    result = _compare(
        entries=[
            _entry("MC-05", "fs01.public"),
            # MC-07 is catalogued but outside the access denominator; the
            # baseline really does observe guest access, so it is a config
            # finding, never a false positive.
            _entry("MC-07", "fs01.smb_service", observed="Guest enabled"),
        ],
        observations=[_obs("o1", "alice", "fs01.public", "write", "allow")],
        baseline=baseline,
    )

    primary = result["baseline"]["primary"]
    assert primary["claims"] == 1
    assert primary["detected"] == 0
    assert primary["false_positives"] == []
    assert primary["config_findings"] == ["MC-07"]

    sensitivity = result["baseline"]["sensitivity"]
    assert sensitivity["claims"] == 2
    assert sensitivity["true_positives"] == 0
    assert sensitivity["false_positives"] == 2
    assert result["baseline"]["clean_control"]["false_positives"] == 0


def test_baseline_false_positive_is_counted() -> None:
    baseline = {
        "findings": [
            {
                "id": "BL-01",
                "tool": "smbmap",
                "kind": "share_access",
                "catalog_ids": ["MC-99"],
                "asserts_violation": True,
            }
        ],
        "sessions": [],
    }
    result = _compare(
        entries=[_entry("MC-05", "fs01.public")],
        observations=[_obs("o1", "alice", "fs01.public", "write", "allow")],
        baseline=baseline,
    )

    assert len(result["baseline"]["primary"]["false_positives"]) == 1


def test_sorp_clean_control_counts_real_false_positives() -> None:
    permissions = [
        {
            "subject": "alice",
            "resource": "fs01.engagement",
            "effective_ops": ["list"],
            "evidence_insufficient": False,
            "reason_chain": [
                {
                    "source": "ntfs",
                    "type": "allow",
                    "sid": "S-1-5-21-1-2-3-1108",
                    "name": "GG_IT_Admins",
                    "rights": ["list", "write"],
                    "contributed_to_effective_ops": True,
                }
            ],
        }
    ]
    result = _compare(
        entries=[_entry("MC-05", "fs01.public")],
        observations=[_obs("o1", "alice", "fs01.public", "write", "allow")],
        permissions=permissions,
        policy={
            "subjects": [{"id": "alice", "groups": ["GG_IT_Admins"]}],
            "grants": [{"subject": "alice", "resource": "fs01.engagement", "ops": ["list"]}],
        },
    )

    assert result["sorp"]["false_positives"]["tested"] == 1
    assert len(result["sorp"]["false_positives"]["violations"]) == 1


def test_timing_is_phase_level_only() -> None:
    result = _compare(
        entries=[_entry("MC-05", "fs01.public")],
        observations=[
            _obs("o1", "alice", "fs01.public", "write", "allow", timestamp="2026-01-01T00:00:00Z"),
            _obs("o2", "alice", "fs01.public", "read", "allow", timestamp="2026-01-01T00:00:03Z"),
        ],
        timings={"nmap": {"elapsed_s": 5.87, "source": "embedded nmap timestamps"}},
    )

    timing = result["timing"]
    assert timing["sorp"]["phase_elapsed_s"] == 3
    assert timing["sorp"]["per_mc_derivable"] is False
    assert timing["baseline"]["nmap"]["elapsed_s"] == 5.87
    assert all(record["sorp_ttf_s"] is None for record in result["per_mc"])


def test_duplicate_observations_latest_wins() -> None:
    result = _compare(
        entries=[_entry("MC-05", "fs01.public")],
        observations=[
            _obs("same", "alice", "fs01.public", "write", "allow"),
            _obs("same", "alice", "fs01.public", "write", "deny"),
        ],
    )

    assert result["per_mc"][0]["kind"] == "none"
    assert result["sorp"]["line_a"]["detected"] == 0


def test_catalog_parses_frozen_clause_and_deferred_rows() -> None:
    entries, clause = load_catalog(CATALOG)

    ids = {entry.id for entry in entries}
    assert {"MC-01", "MC-16", "D-NFS-01", "D-NFS-02"} <= ids
    assert "15 of 18" in clause
    assert "never be counted as false negatives" in clause
    assert extract_denominator_clause(CATALOG.read_text(encoding="utf-8")) == clause


def test_eval_cli_end_to_end(tmp_path: Path, monkeypatch, repo_root: Path) -> None:
    monkeypatch.chdir(repo_root)
    run_id = "20260101T000000000000Z"
    run_dir = tmp_path / run_id
    (run_dir / "verify").mkdir(parents=True)
    (run_dir / "perms").mkdir()
    (run_dir / "enumeration").mkdir()
    (run_dir / "meta.json").write_text(
        json.dumps({"run_id": run_id, "lab_id": "SORP-LAB-2026"}), encoding="utf-8"
    )
    observations = [
        _obs("o1", "svc_ldap", "fs01.public", "write", "allow"),
        _obs("o2", "hr.user", "fs01.hr_shared", "read", "deny"),
    ]
    (run_dir / "verify" / "observations.jsonl").write_text(
        "\n".join(json.dumps(row) for row in observations) + "\n", encoding="utf-8"
    )
    (run_dir / "perms" / "effective.json").write_text(
        json.dumps({"permissions": []}), encoding="utf-8"
    )

    baseline_dir = tmp_path / "baseline"
    baseline_dir.mkdir()
    (baseline_dir / "enum4linux.txt").write_text(
        "[*] Long domain name is: corp.local\n"
        "[+] SMB signing required: true\n"
        "[*] Completed after 0.90 seconds\n",
        encoding="utf-8",
    )
    (baseline_dir / "smbmap-anon.txt").write_text(
        "[!] Access denied on 10.10.20.20, no fun for you...\n", encoding="utf-8"
    )

    rc = main(
        [
            "--runs-root",
            str(tmp_path),
            "--ini",
            str(repo_root / "config" / "lab.ini"),
            "eval",
            "--run-dir",
            str(run_dir),
            "--baseline-dir",
            str(baseline_dir),
        ]
    )

    assert rc == 0
    comparison = json.loads((run_dir / "eval" / "comparison.json").read_text())
    assert comparison["denominator"]["scored"] == 3
    assert comparison["sorp"]["line_a"]["detected_mcs"] == ["MC-05"]
    assert (run_dir / "eval" / "baseline.json").exists()
    assert (run_dir / "eval" / "evaluation_matrix.md").exists()
    assert (run_dir / "eval" / "evaluation_matrix.csv").exists()
    meta = json.loads((run_dir / "meta.json").read_text())
    assert meta["eval"]["scored"] == 3


def test_eval_cli_requires_kill_switch_for_live_capture(tmp_path: Path, monkeypatch, repo_root: Path) -> None:
    monkeypatch.chdir(repo_root)
    monkeypatch.delenv("SORP_KILL_SWITCH", raising=False)

    rc = main(
        [
            "--runs-root",
            str(tmp_path),
            "--ini",
            str(repo_root / "config" / "lab.ini"),
            "eval",
            "--run-baseline",
        ]
    )

    assert rc == 1


# --- Claude audit #6 / #15 ---------------------------------------------------


def _compare_no_clock(n: int) -> dict:
    from sorp.eval.compare import compare_run

    observations = [
        _obs(
            f"o{i}", "alice", "fs01.public", "read", "allow",
            timestamp=f"2026-01-01T00:00:0{i % 5}Z",
        )
        for i in range(n)
    ]
    return compare_run(
        catalog=[_entry("MC-05", "fs01.public")],
        clause=CLAUSE,
        policy=POLICY,
        permissions=[],
        observations=observations,
        run_id="test-run",
        lab_id="SORP-LAB-TEST",
    )


def test_timing_note_uses_actual_counts() -> None:
    result = _compare_no_clock(7)
    sorp = result["timing"]["sorp"]
    assert sorp["observation_count"] == 7
    assert "7 observations" in sorp["note"]
    assert "4-second window" in sorp["note"]
    assert "393" not in sorp["note"]
    assert "3-second" not in sorp["note"]


def test_comparison_json_deterministic_across_rebuilds() -> None:
    first = json.dumps(_compare_no_clock(7), sort_keys=True)
    second = json.dumps(_compare_no_clock(7), sort_keys=True)
    assert first == second
    assert _compare_no_clock(7)["generated_at"] == "2026-01-01T00:00:04Z"


# --- Claude audit #5: catalog is the ground truth for the baseline too -------


def _bl(catalog_ids: list[str]) -> dict:
    return {
        "findings": [
            {
                "id": "BL-01",
                "tool": "smbmap",
                "kind": "share_access",
                "catalog_ids": catalog_ids,
                "asserts_violation": True,
            }
        ],
        "sessions": [],
    }


def test_baseline_claim_on_cataloged_mc_is_tp() -> None:
    # SORP's Line A scored 0 for MC-01 (only a read, which policy grants), but the
    # baseline asserted it and MC-01 is catalogued: baseline TP, not an FP.
    result = _compare(
        entries=[_entry("MC-01", "fs01.hr_shared")],
        observations=[_obs("o1", "hr.user", "fs01.hr_shared", "read", "deny")],
        baseline=_bl(["MC-01"]),
    )
    assert result["sorp"]["line_a"]["detected"] == 0
    primary = result["baseline"]["primary"]
    assert primary["detected"] == 1
    assert primary["detected_mcs"] == ["MC-01"]
    assert primary["false_positives"] == []


def test_baseline_claim_on_non_cataloged_resource_is_fp() -> None:
    for ids in (["MC-99"], []):
        result = _compare(
            entries=[_entry("MC-05", "fs01.public")],
            observations=[_obs("o1", "alice", "fs01.public", "write", "allow")],
            baseline=_bl(ids),
        )
        primary = result["baseline"]["primary"]
        assert primary["detected"] == 0
        assert len(primary["false_positives"]) == 1


def test_baseline_tp_is_independent_of_sorp_detection() -> None:
    # Same baseline claim, SORP detects in one run and not in the other: same TP.
    detected = _compare(
        entries=[_entry("MC-05", "fs01.public")],
        observations=[_obs("o1", "alice", "fs01.public", "write", "allow")],
        baseline=_bl(["MC-05"]),
    )
    missed = _compare(
        entries=[_entry("MC-05", "fs01.public")],
        observations=[_obs("o1", "alice", "fs01.public", "write", "deny")],
        baseline=_bl(["MC-05"]),
    )
    assert detected["baseline"]["primary"]["detected"] == 1
    assert missed["baseline"]["primary"]["detected"] == 1
    assert missed["sorp"]["line_a"]["detected"] == 0
