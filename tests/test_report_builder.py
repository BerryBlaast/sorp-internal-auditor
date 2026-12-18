"""Phase 6 report builder, matrix, CLI, PDF deferral and real-run tests."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

import main as sorp_main
from main import main
from sorp.config import load_policy
from sorp.report import (
    PDF_WARNING,
    build_report,
    generate_report,
    write_report_files,
)
from sorp.report.builder import _dedupe_observations
from sorp.runtime import dumps_deterministic

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / "config" / "policy.yaml"
CATALOG_PATH = ROOT / "docs" / "misconfig_catalog.md"
REAL_RUN = ROOT / "runs" / "20261213T045429047861Z"


def _comparison() -> dict:
    return {
        "schema_version": "1.0",
        "run_id": "test-run",
        "lab_id": "SORP-LAB-2026",
        "generated_at": "2026-01-01T00:00:00Z",
        "detection_rule": {
            "line_a": "observed=allow where policy denies (A70)",
            "line_b": "line_a plus masked ACL grants (A70)",
            "match_false": "consistency metric only (A70)",
        },
        "denominator": {
            "scored": 2,
            "live_access": 15,
            "not_verifiable": 7,
            "catalog_total": 18,
            "live_total": 16,
            "scored_mcs": ["MC-04", "MC-05"],
            "not_verifiable_mcs": ["MC-07"],
            "hardening_only": ["MC-08"],
            "deferred": ["D-NFS-01", "D-NFS-02"],
            "clause": "The evaluation denominator is 15 of 18.",
        },
        "sorp": {
            "line_a": {
                "detected": 2,
                "denominator": 2,
                "rate": 1.0,
                "detected_mcs": ["MC-04", "MC-05"],
            },
            "line_b": {
                "detected": 3,
                "denominator": 2,
                "rate": 1.5,
                "detected_mcs": ["MC-01", "MC-04", "MC-05"],
            },
            "fault_verified": {
                "detected": 1,
                "denominator": 2,
                "rate": 0.5,
                "detected_mcs": ["MC-05"],
                "note": "catalogued principal only",
            },
            "false_positives": {
                "tested": 1,
                "clean_control": ["fs01.engagement"],
                "false_positives": 0,
                "violations": [],
            },
        },
        "baseline": {
            "primary": {
                "claims": 1,
                "detected": 0,
                "denominator": 2,
                "false_positives": [],
                "definition": "violations the baseline asserts (A71)",
            },
            "sensitivity": {
                "claims": 2,
                "true_positives": 0,
                "false_positives": 2,
                "fp_rate": 1.0,
                "definition": "admin inventory as claims (A71)",
            },
        },
        "timing": {
            "sorp": {
                "phase_elapsed_s": 3,
                "phase_started_at": "2026-01-01T00:00:00Z",
                "phase_ended_at": "2026-01-01T00:00:03Z",
                "resolution_s": 1,
                "note": "per-MC not derivable (A72)",
            },
            "baseline": {
                "nmap": {"elapsed_s": 5.87, "source": "embedded timestamps"},
                "enum4linux": {"elapsed_s": 0.9, "source": "self-reported"},
                "smbmap": {"elapsed_s": None, "source": "unavailable"},
            },
        },
        "per_mc": [
            {
                "mc": "MC-01",
                "kind": "latent",
                "status": "live",
                "host": "fs01",
                "resource": "fs01.hr_shared",
                "intended": "HR + IT only",
                "observed": "Share ACL Everyone Full Control masked by NTFS",
                "severity": "Medium",
                "verdict": "detected (latent)",
                "rationale": "latent masked share over-grant",
                "notes": "masked",
                "access_evidence": [],
                "latent_evidence": [
                    {
                        "contributed": False,
                        "layer": "share",
                        "principal": "Everyone",
                        "rights": ["delete", "list", "manage", "read", "write"],
                    }
                ],
                "evidence_refs": ["perms/effective.json#fs01.hr_shared"],
            },
            {
                "mc": "MC-04",
                "kind": "access",
                "status": "live",
                "host": "fs01",
                "resource": "fs01.it_admin",
                "intended": "IT only",
                "observed": "Orphaned SID has Full Control",
                "severity": "Medium",
                "verdict": "detected (access)",
                "access_cause": "identity",
                "rationale": "consultant delete not granted by policy",
                "notes": "identity contamination",
                "access_evidence": [
                    {
                        "cause": "identity",
                        "groups": ["GG_IT_Admins"],
                        "obs_id": "o2",
                        "op": "delete",
                        "subject": "consultant",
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
                "evidence_refs": ["perms/effective.json#fs01.it_admin"],
            },
            {
                "mc": "MC-05",
                "kind": "access",
                "status": "live",
                "host": "fs01",
                "resource": "fs01.public",
                "intended": "All staff read-only",
                "observed": "Everyone Full Control at share and NTFS",
                "severity": "Medium",
                "verdict": "detected (access)",
                "access_cause": "catalogued",
                "rationale": "hr.user write not granted by policy",
                "notes": "public over-grant",
                "access_evidence": [
                    {
                        "cause": "catalogued",
                        "groups": [],
                        "obs_id": "o1",
                        "op": "write",
                        "subject": "hr.user",
                    }
                ],
                "latent_evidence": [],
                "evidence_refs": ["perms/effective.json#fs01.public"],
            },
            {
                "mc": "MC-06",
                "kind": "not_evaluable",
                "status": "live",
                "host": "fs01",
                "resource": "fs01.hr_shared",
                "verdict": "not evaluable",
                "rationale": "lab artifact drift (A73)",
            },
            {
                "mc": "MC-08",
                "kind": "hardening",
                "status": "live",
                "host": "fs01",
                "resource": "fs01.smb_service",
                "verdict": "not reproduced (hardening)",
                "rationale": "signing required (A75)",
            },
            {
                "mc": "D-NFS-01",
                "kind": "deferred",
                "status": "deferred",
                "host": "",
                "resource": "/srv/nfs/finance",
                "verdict": "deferred (not scored)",
                "rationale": "NFS deferred",
            },
        ],
    }


def _effective() -> dict:
    return {
        "lab_id": "SORP-LAB-2026",
        "permissions": [
            {
                "resource": "fs01.public",
                "subject": "hr.user",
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
                    }
                ],
            },
            {
                "resource": "fs01.it_admin",
                "subject": "consultant",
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
                "subject": "hr.user",
                "computed": True,
                "evidence_insufficient": False,
                "effective_ops": ["delete", "list", "read", "write"],
                "allowed_ops": ["delete", "list", "read", "write"],
                "denied_ops": [],
                "reason_chain": [
                    {
                        "source": "ntfs",
                        "name": "GG_HR_Staff",
                        "sid": "S-1-5-21-1-2-3-1103",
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
                "resource": "fs01.engagement",
                "subject": "consultant",
                "computed": True,
                "evidence_insufficient": False,
                "effective_ops": ["delete", "list", "read", "write"],
                "allowed_ops": ["delete", "list", "read", "write"],
                "denied_ops": [],
                "reason_chain": [
                    {
                        "source": "ntfs",
                        "name": "GG_Consultants",
                        "sid": "S-1-5-21-1-2-3-1205",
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
                "resource": "fs01.engagement",
                "subject": "it.admin",
                "computed": True,
                "evidence_insufficient": False,
                "effective_ops": ["delete", "list", "manage", "read", "write"],
                "allowed_ops": ["delete", "list", "manage", "read", "write"],
                "denied_ops": [],
                "reason_chain": [
                    {
                        "source": "ntfs",
                        "name": "GG_IT_Admins",
                        "sid": "S-1-5-21-1-2-3-1108",
                        "rights": ["delete", "list", "manage", "read", "write"],
                        "inherited": False,
                        "mask": 2032127,
                        "type": "allow",
                        "note": "",
                        "contributed_to_effective_ops": True,
                    }
                ],
            },
        ],
    }


def _observation(
    obs_id: str,
    subject: str,
    resource: str,
    op: str,
    observed: str,
    evidence_path: str,
) -> dict:
    return {
        "obs_id": obs_id,
        "subject": subject,
        "resource": resource,
        "op": op,
        "expected": "allow",
        "observed": observed,
        "evidence_path": evidence_path,
        "timestamp_utc": "2026-01-01T00:00:00Z",
        "catalog_ids": [],
        "error": None,
        "reason": None,
        "match": True,
    }


def _write_run(tmp_path: Path) -> Path:
    run_dir = tmp_path / "run"
    (run_dir / "eval").mkdir(parents=True)
    (run_dir / "perms").mkdir(parents=True)
    (run_dir / "verify").mkdir(parents=True)
    (run_dir / "eval" / "comparison.json").write_text(
        json.dumps(_comparison()), encoding="utf-8"
    )
    (run_dir / "perms" / "effective.json").write_text(
        json.dumps(_effective()), encoding="utf-8"
    )
    observations = [
        _observation(
            "o1",
            "hr.user",
            "fs01.public",
            "write",
            "allow",
            "verify/evidence/o1/evidence-7.txt",
        ),
        _observation(
            "o2",
            "consultant",
            "fs01.it_admin",
            "delete",
            "allow",
            "verify/evidence/o2/evidence-7.txt",
        ),
    ]
    (run_dir / "verify" / "observations.jsonl").write_text(
        "\n".join(json.dumps(row) for row in observations) + "\n",
        encoding="utf-8",
    )
    return run_dir


def _build(run_dir: Path, *, formats: list[str] | None = None) -> dict:
    return build_report(
        run_dir=run_dir,
        policy=load_policy(POLICY_PATH),
        catalog_path=CATALOG_PATH,
        formats=formats or ["html", "json"],
        repo_root=ROOT,
    )


def test_build_report_from_artifacts_has_findings_matrix_and_sections(
    tmp_path: Path,
) -> None:
    run_dir = _write_run(tmp_path)
    report = _build(run_dir, formats=["html", "pdf", "json"])
    assert report["run_id"] == "test-run"
    assert report["lab_id"] == "SORP-LAB-2026"
    assert [f["mc"] for f in report["findings"]] == ["MC-04", "MC-01", "MC-05"]
    assert report["matrix"]["summary"] == {
        "subjects": 7,
        "resources": 15,
        "pairs": 105,
        "pass": 3,
        "fail": 2,
        "not_verifiable": 100,
    }
    assert report["formats"]["emitted"] == ["html", "json"]
    assert report["formats"]["pdf"]["status"] == "deferred"
    assert report["formats"]["pdf"]["assumption"] == "A80"


def test_matrix_marks_intended_vs_observed_pass_fail_and_not_verifiable(
    tmp_path: Path,
) -> None:
    report = _build(_write_run(tmp_path))
    cells = report["matrix"]["cells"]
    public = cells["hr.user"]["fs01.public"]
    assert public["status"] == "fail"
    assert public["intended_ops"] == ["list", "read"]
    assert public["observed_ops"] == ["list", "read", "write"]
    assert public["overgrant_ops"] == ["write"]
    assert cells["consultant"]["fs01.it_admin"]["status"] == "fail"
    engagement = cells["consultant"]["fs01.engagement"]
    assert engagement["status"] == "pass"
    assert engagement["overgrant_ops"] == []
    assert cells["hr.user"]["fs01.hr_shared"]["status"] == "pass"
    # Missing ACL evidence on printer_hr is explicit not_verifiable.
    assert cells["hr.user"]["fs01.printer_hr"]["status"] == "not_verifiable"


def test_clean_control_scores_zero_and_generates_no_finding(tmp_path: Path) -> None:
    report = _build(_write_run(tmp_path))
    clean = report["clean_control"]
    assert clean["resource"] == "fs01.engagement"
    assert clean["findings"] == 0
    assert clean["risk_score"] == 0
    assert clean["clean"] is True
    assert clean["within_policy"] is True
    assert clean["tested"] == 7
    assert all(subject["risk_score"] == 0 for subject in clean["subjects"])
    assert all(f["resource"] != "fs01.engagement" for f in report["findings"])
    assert "0 findings" in clean["confirmation"]


def test_limitations_cover_required_assumptions_and_pdf_deferral(tmp_path: Path) -> None:
    report = _build(_write_run(tmp_path))
    ids = [item["id"] for item in report["limitations"]]
    for required in ("A39", "A48", "A51", "A72", "A73", "A75", "A80"):
        assert required in ids
    a80 = next(item for item in report["limitations"] if item["id"] == "A80")
    assert "WeasyPrint" in a80["text"]
    assert "HTML and JSON" in a80["text"]
    assert report["methodology"]["reproducibility"]["command"] == (
        "python main.py report --run-dir runs/test-run"
    )


def test_report_json_is_deterministic_and_html_is_self_contained(tmp_path: Path) -> None:
    run_dir = _write_run(tmp_path)
    first = _build(run_dir)
    second = _build(run_dir)
    assert dumps_deterministic(first) == dumps_deterministic(second)

    out_a = tmp_path / "out-a"
    out_b = tmp_path / "out-b"
    paths_a = write_report_files(first, out_a, formats=["html", "json"])
    paths_b = write_report_files(second, out_b, formats=["html", "json"])
    assert paths_a["json"].read_bytes() == paths_b["json"].read_bytes()
    assert paths_a["html"].read_bytes() == paths_b["html"].read_bytes()

    html = paths_a["html"].read_text(encoding="utf-8")
    assert html.startswith("<!DOCTYPE html>")
    assert "<style>" in html
    assert "<link" not in html
    assert "<script" not in html
    assert html.count('class="finding-card"') == 3
    assert "Research question" in html
    assert "Intended-vs-Observed Access Matrix" in html
    assert "A51 —" in html
    assert "PDF deferral (A80)" in html
    assert "fs01.engagement" in html


def test_pdf_request_logs_warning_and_does_not_emit_pdf(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    report = _build(_write_run(tmp_path), formats=["html", "pdf", "json"])
    out = tmp_path / "report"
    with caplog.at_level(logging.WARNING, logger="sorp.report.builder"):
        paths = write_report_files(
            report, out, formats=["html", "pdf", "json"], logger=logging.getLogger("sorp.report.builder")
        )
    assert PDF_WARNING in caplog.text
    assert "PDF deferred per A80; HTML emitted" in caplog.text
    assert set(paths) == {"json", "html"}
    assert not (out / "report.pdf").exists()
    assert (out / "report.json").exists()
    assert (out / "report.html").exists()


def test_generate_report_writes_default_report_directory(tmp_path: Path) -> None:
    run_dir = _write_run(tmp_path)
    report, paths = generate_report(
        run_dir=run_dir,
        policy=load_policy(POLICY_PATH),
        catalog_path=CATALOG_PATH,
        formats=["html", "json"],
        repo_root=ROOT,
    )
    assert paths["json"] == run_dir / "report" / "report.json"
    assert paths["html"] == run_dir / "report" / "report.html"
    payload = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert len(payload["findings"]) == len(report["findings"]) == 3


def test_report_cli_runs_offline_and_reports_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run_dir = _write_run(tmp_path)
    monkeypatch.chdir(ROOT)
    # No kill switch is required: report reads artifacts only.
    monkeypatch.delenv("SORP_KILL_SWITCH", raising=False)
    code = main(
        [
            "--ini",
            "config/lab.ini",
            "report",
            "--run-dir",
            str(run_dir),
            "--catalog",
            "docs/misconfig_catalog.md",
        ]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "findings:  3 (access=2, latent=1)" in out
    assert "control:   fs01.engagement findings=0 risk_score=0" in out
    assert (run_dir / "report" / "report.json").exists()
    assert (run_dir / "report" / "report.html").exists()
    assert not (run_dir / "report" / "report.pdf").exists()


def test_report_open_flag_opens_html_only_when_requested(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run_dir = _write_run(tmp_path)
    monkeypatch.chdir(ROOT)
    monkeypatch.delenv("SORP_KILL_SWITCH", raising=False)
    opened: list[str] = []
    monkeypatch.setattr(
        sorp_main.webbrowser, "open", lambda url: opened.append(url) or True
    )
    base = [
        "--ini",
        "config/lab.ini",
        "report",
        "--run-dir",
        str(run_dir),
        "--catalog",
        "docs/misconfig_catalog.md",
    ]
    assert main(base) == 0
    assert opened == []
    capsys.readouterr()
    assert main([*base, "--open"]) == 0
    assert opened == [(run_dir / "report" / "report.html").resolve().as_uri()]


def test_observation_dedupe_keeps_latest_by_obs_id() -> None:
    rows = [
        {"obs_id": "a", "observed": "deny", "value": 1},
        {"obs_id": "b", "observed": "allow", "value": 2},
        {"obs_id": "a", "observed": "allow", "value": 3},
    ]
    deduped = _dedupe_observations(rows)
    assert [row["obs_id"] for row in deduped] == ["a", "b"]
    assert deduped[0]["value"] == 3


@pytest.mark.skipif(
    not (REAL_RUN / "eval" / "comparison.json").exists(),
    reason="real run artifacts not present in this checkout",
)
def test_real_run_artifact_report_integration(tmp_path: Path) -> None:
    policy = load_policy(POLICY_PATH)
    report = build_report(
        run_dir=REAL_RUN,
        policy=policy,
        catalog_path=CATALOG_PATH,
        formats=["html", "pdf", "json"],
        repo_root=ROOT,
    )
    assert report["run_id"] == "20261213T045429047861Z"
    assert [f["mc"] for f in report["findings"]] == [
        "MC-02",
        "MC-03",
        "MC-04",
        "MC-01",
        "MC-16",
        "MC-09",
        "MC-05",
    ]
    assert report["executive_summary"]["opening_statement"] == (
        "SORP detected 7 findings: 5 access-verifiable violations confirming actual "
        "unauthorized access (MC-03, MC-04, MC-05, MC-09, MC-16) and 2 latent "
        "ACL-layer over-grants that are masked by share∩NTFS intersection but still "
        "represent misconfigurations (MC-01, MC-02). The clean control "
        "(fs01.engagement) generated 0 findings, confirming no false positives on "
        "correctly configured resources."
    )
    answer = report["executive_summary"]["research_question_answer"]
    assert "5/8" in answer
    assert "7/8" in answer
    assert "3/8" in answer
    assert "0/1" in answer
    assert "0/8" in answer
    assert "0 TP / 6 FP" in answer
    assert "8/15" in answer
    assert report["clean_control"]["findings"] == 0
    assert report["clean_control"]["risk_score"] == 0
    assert report["clean_control"]["clean"] is True
    assert report["matrix"]["summary"]["pairs"] == 105
    assert report["matrix"]["summary"]["fail"] == 12

    by_mc = {finding["mc"]: finding for finding in report["findings"]}
    assert by_mc["MC-01"]["cvss"]["vector"] == (
        "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N"
    )
    assert by_mc["MC-03"]["cvss"]["vector"] == (
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    )
    assert by_mc["MC-05"]["cvss"]["vector"] == (
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    )
    mc04 = by_mc["MC-04"]
    assert [sub["id"] for sub in mc04["sub_findings"]] == [
        "MC-04-access",
        "MC-04-latent",
    ]
    assert mc04["sub_findings"][0]["cvss"]["vector"] != (
        mc04["sub_findings"][1]["cvss"]["vector"]
    )
    assert {f["mc"] for f in report["findings"]} == {
        "MC-01",
        "MC-02",
        "MC-03",
        "MC-04",
        "MC-05",
        "MC-09",
        "MC-16",
    }
    # Every access card carries obs_id + evidence_path.
    for mc in ("MC-03", "MC-04", "MC-05", "MC-09", "MC-16"):
        assert by_mc[mc]["evidence"]
        for ev in by_mc[mc]["evidence"]:
            assert ev["obs_id"]
            assert ev["evidence_path"].startswith("verify/evidence/")
    assert [item["id"] for item in report["limitations"]] == [
        "A39",
        "A48",
        "A51",
        "A72",
        "A73",
        "A75",
        "A80",
    ]

    # Determinism check on the real artifact set.
    again = build_report(
        run_dir=REAL_RUN,
        policy=policy,
        catalog_path=CATALOG_PATH,
        formats=["html", "pdf", "json"],
        repo_root=ROOT,
    )
    assert dumps_deterministic(report) == dumps_deterministic(again)

    paths = write_report_files(report, tmp_path / "out", formats=["html", "json"])
    assert paths["json"].read_text(encoding="utf-8") == dumps_deterministic(report)
    html = paths["html"].read_text(encoding="utf-8")
    assert html.count('class="finding-card"') == 7
    assert not (tmp_path / "out" / "report.pdf").exists()
