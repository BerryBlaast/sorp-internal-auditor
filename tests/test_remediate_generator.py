"""Phase 7 remediation generator tests (offline, synthetic report)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import main as cli
from sorp.remediate import (
    ADVISORY_BASH_LABEL,
    DEFERRED_REASON,
    EVIDENCE_GAP_REASON,
    EVALUABLE_AFTER_REBUILD,
    MC06_REBUILD_COMMANDS,
    REBUILD_SCRIPT_NAME,
    build_plan,
    generate_remediation,
    load_policy,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "config" / "policy.yaml"
REAL_REPORT = REPO_ROOT / "runs" / "20261213T045429047861Z" / "report" / "report.json"


def _synthetic_report() -> dict:
    return {
        "schema_version": "1.0",
        "phase": "6",
        "lab_id": "SORP-LAB-2026",
        "run_id": "20261213T045429047861Z",
        "generated_at": "2026-12-13T18:44:41Z",
        "remediation_policy": {
            "label": (
                "Phase 6 guidance — descriptive intent (executable remediation "
                "commands are Phase 7, A77)"
            )
        },
        "findings": [
            {
                "mc": "MC-02",
                "kind": "latent",
                "resource": "fs01.finance_shared",
                "host": "fs01",
                "sub_findings": [{"id": "MC-02-latent"}],
                "subjects": [],
                "severity": {"band": "Critical"},
                "access_cause": "",
                "remediation": {"text": "Remove Authenticated Users Modify from Finance NTFS."},
            },
            {
                "mc": "MC-03",
                "kind": "access",
                "resource": "fs01.sales_q4",
                "host": "fs01",
                "sub_findings": [{"id": "MC-03-access"}],
                "subjects": ["sales.user"],
                "severity": {"band": "High"},
                "access_cause": "catalogued",
                "remediation": {"text": "Remove GG_Sales_EMEA from Q4."},
            },
            {
                "mc": "MC-04",
                "kind": "access",
                "resource": "fs01.it_admin",
                "host": "fs01",
                "sub_findings": [
                    {"id": "MC-04-access"},
                    {"id": "MC-04-latent"},
                ],
                "subjects": ["consultant"],
                "severity": {"band": "Medium"},
                "access_cause": "identity",
                "remediation": {"text": "Remove orphan SID and consultant membership."},
            },
            {
                "mc": "MC-01",
                "kind": "latent",
                "resource": "fs01.hr_shared",
                "host": "fs01",
                "sub_findings": [{"id": "MC-01-latent"}],
                "subjects": [],
                "severity": {"band": "Medium"},
                "access_cause": "",
                "remediation": {"text": "Remove Everyone/AU share over-grant on HR_Shared."},
            },
            {
                "mc": "MC-16",
                "kind": "access",
                "resource": "fs01.it_admin",
                "host": "fs01",
                "sub_findings": [{"id": "MC-16-access"}],
                "subjects": ["consultant", "hr.user"],
                "severity": {"band": "Medium"},
                "access_cause": "catalogued",
                "remediation": {"text": "Remove AU Read from IT_Admin share."},
            },
            {
                "mc": "MC-09",
                "kind": "access",
                "resource": "fs01.sales_shared",
                "host": "fs01",
                "sub_findings": [{"id": "MC-09-access"}],
                "subjects": ["hr.user"],
                "severity": {"band": "Medium"},
                "access_cause": "identity",
                "remediation": {"text": "Remove AU Change from Sales_Shared share."},
            },
            {
                "mc": "MC-05",
                "kind": "access",
                "resource": "fs01.public",
                "host": "fs01",
                "sub_findings": [{"id": "MC-05-access"}],
                "subjects": ["consultant", "fin.user", "hr.user", "sales.user"],
                "severity": {"band": "Medium"},
                "access_cause": "catalogued",
                "remediation": {"text": "Restrict Public to read-only for staff."},
            },
        ],
    }


def _generate(tmp_path: Path) -> tuple[Path, dict]:
    out = tmp_path / "remediate"
    manifest = generate_remediation(
        report=_synthetic_report(),
        policy=load_policy(POLICY_PATH),
        out_dir=out,
    )
    return out, manifest


def test_bundle_contract_and_plan_counts(tmp_path: Path) -> None:
    out, manifest = _generate(tmp_path)
    for name in (
        "remediation.ps1",
        "remediation.sh",
        "remediation.json",
        "remediation-rollback.ps1",
        "remediation-rollback.sh",
        REBUILD_SCRIPT_NAME,
    ):
        assert (out / name).is_file(), name
    assert (out / "snapshots" / "pre").is_dir()
    assert (out / "snapshots" / "pre" / "snapshot-plan.json").is_file()
    assert (out / "manifest.json").is_file()

    plan = json.loads((out / "remediation.json").read_text(encoding="utf-8"))
    assert plan["phase"] == "7"
    assert plan["counts"]["confirmed_findings"] == 7
    assert plan["counts"]["generated_mcs"] == sorted(EVALUABLE_AFTER_REBUILD)
    assert plan["counts"]["generated_count"] == 8
    assert plan["counts"]["not_generated"] == 10
    assert plan["counts"]["total_catalog_entries"] == 18
    assert plan["counts"]["evaluable_after_rebuild"] == 8
    assert plan["counts"]["pre_step_mc"] == "MC-06"
    assert [f["mc"] for f in plan["findings"]] == [
        "MC-02",
        "MC-03",
        "MC-04",
        "MC-01",
        "MC-16",
        "MC-09",
        "MC-05",
    ]
    assert plan["target"]["apply_flag"] is False
    assert plan["target"]["remote_execution"] is False
    assert manifest["counts"]["expected_findings_after_remediation"] == 0


def test_only_confirmed_findings_have_executable_recipes(tmp_path: Path) -> None:
    out, _ = _generate(tmp_path)
    plan = json.loads((out / "remediation.json").read_text(encoding="utf-8"))
    by_mc = {f["mc"]: f for f in plan["findings"]}
    assert set(by_mc) == {
        "MC-01",
        "MC-02",
        "MC-03",
        "MC-04",
        "MC-05",
        "MC-09",
        "MC-16",
    }
    assert "MC-06" not in by_mc  # pre-step, not a confirmed pre-rebuild finding
    assert "MC-06" in plan["pre_step"]["mc"]
    assert any("Remove-SorpNtfsAce" in c and "S-1-5-11" in c for c in by_mc["MC-02"]["commands"])
    assert any("Remove-SorpNtfsAce" in c and "GG_Sales_EMEA" in c for c in by_mc["MC-03"]["commands"])
    assert all("/remove:g" not in c for f in by_mc.values() for c in f["commands"])
    mc04 = " ".join(by_mc["MC-04"]["commands"])
    assert "S-1-5-21-1664528473-1905383713-4079965525-1116" in mc04
    assert "GG_IT_Admins" in mc04 and "consultant" in mc04
    mc05 = " ".join(by_mc["MC-05"]["commands"])
    assert "Revoke-SmbShareAccess" in mc05
    assert "Grant-SmbShareAccess" in mc05
    assert "icacls" in mc05
    mc01 = " ".join(by_mc["MC-01"]["commands"])
    assert "Everyone" in mc01 and "Authenticated Users" in mc01
    mc09 = " ".join(by_mc["MC-09"]["commands"])
    assert "hr.user" in mc09


def test_not_generated_reasons(tmp_path: Path) -> None:
    out, _ = _generate(tmp_path)
    plan = json.loads((out / "remediation.json").read_text(encoding="utf-8"))
    not_generated = {row["mc"]: row for row in plan["not_generated"]}
    for mc in ("MC-07", "MC-10", "MC-11", "MC-12", "MC-13", "MC-14", "MC-15", "MC-08"):
        assert not_generated[mc]["status"] == "not_generated"
        assert not_generated[mc]["reason"] == EVIDENCE_GAP_REASON
    for mc in ("D-NFS-01", "D-NFS-02"):
        assert not_generated[mc]["status"] == "not_generated"
        assert not_generated[mc]["reason"] == DEFERRED_REASON


def test_mc06_rebuild_pre_step_commands(tmp_path: Path) -> None:
    out, _ = _generate(tmp_path)
    plan = json.loads((out / "remediation.json").read_text(encoding="utf-8"))
    pre = plan["pre_step"]
    assert pre["rebuild_commands"] == list(MC06_REBUILD_COMMANDS)
    script = (out / REBUILD_SCRIPT_NAME).read_text(encoding="utf-8")
    for command in MC06_REBUILD_COMMANDS:
        assert command in script
    assert "Remove-ADGroupMember -Identity DL_HR_Managers -Members GG_Sales_Staff" in (
        out / "remediation.ps1"
    ).read_text(encoding="utf-8") or "Remove-SorpGroupMember -Group 'DL_HR_Managers' -Member 'GG_Sales_Staff'" in (
        out / "remediation.ps1"
    ).read_text(encoding="utf-8")


def test_scripts_use_env_password_and_never_embed_one(tmp_path: Path) -> None:
    out, _ = _generate(tmp_path)
    for name in ("remediation.ps1", "remediation-rollback.ps1", REBUILD_SCRIPT_NAME):
        text = (out / name).read_text(encoding="utf-8")
        assert "$env:SORP_CRED_IT_ADMIN_PASSWORD" in text
        assert "Read-Host -AsSecureString" in text
        assert "ConvertTo-SecureString" in text
        lower = text.lower()
        assert "password=" not in lower
        assert "p@ssw0rd" not in lower
        assert "sorp_cred_it_admin_password=" not in lower


def test_advisory_bash_is_labeled_and_never_executes_printer_changes(
    tmp_path: Path,
) -> None:
    out, _ = _generate(tmp_path)
    text = (out / "remediation.sh").read_text(encoding="utf-8")
    assert ADVISORY_BASH_LABEL in text
    assert "template only, no confirmed lnx01 finding exists (A48 deferred)" in text
    assert "Printer ACL commands are intentionally NOT generated" in text
    assert "Do NOT run it against lnx01 or mfp01" in text
    rollback = (out / "remediation-rollback.sh").read_text(encoding="utf-8")
    assert ADVISORY_BASH_LABEL in rollback
    assert "No executable Linux remediation was generated" in rollback


def test_rollback_restores_from_snapshots_not_intent(tmp_path: Path) -> None:
    out, _ = _generate(tmp_path)
    text = (out / "remediation-rollback.ps1").read_text(encoding="utf-8")
    assert "snapshots\\pre" in text
    assert "snapshots\\pre-rebuild" in text
    assert "icacls $Path /restore $aclFile /c" in text
    assert "Set-Acl -LiteralPath $Path -AclObject $acl" in text
    assert "Import-Clixml" in text
    assert "Test-SorpNtfsContainsSid" in text
    assert "verified Authenticated Users (S-1-5-11) ACE restored on C:\\Shares\\Finance" in text
    assert "& icacls 'C:\\Shares\\Finance'" in text
    assert "Restore-SorpNtfsSnapshot -Path 'C:\\Shares\\Finance' -Slug 'finance_shared'" in text
    assert text.index("Restore-SorpNtfsSnapshot -Path 'C:\\Shares\\Finance'") < text.index(
        "verified Authenticated Users (S-1-5-11) ACE restored"
    )
    assert "Import-Csv" in text
    assert "Add-ADGroupMember" in text
    assert "Remove-ADGroupMember" in text
    assert "snapshot.json" in text
    assert "-IncludeRebuild" in text
    assert "$PreDir" in text and "$RebuildDir" in text
    assert "if ($havePre)" in text
    assert "pre-rebuild snapshots" in text


def test_snapshot_and_idempotency_helpers_in_apply_script(tmp_path: Path) -> None:
    out, _ = _generate(tmp_path)
    text = (out / "remediation.ps1").read_text(encoding="utf-8")
    assert "Save-SorpNtfsSnapshot" in text
    assert "Save-SorpShareSnapshot" in text
    assert "Save-SorpGroupSnapshot" in text
    assert "icacls $Path /save $aclFile /t /c" in text
    assert "Get-SmbShareAccess" in text
    assert "already absent" in text
    assert "already present" in text
    assert "Test-SorpRemediationState" in text
    assert "-WhatIf" in text


def test_generation_is_deterministic(tmp_path: Path) -> None:
    out_a = tmp_path / "a" / "remediate"
    out_b = tmp_path / "b" / "remediate"
    policy = load_policy(POLICY_PATH)
    generate_remediation(
        report=_synthetic_report(), policy=policy, out_dir=out_a
    )
    generate_remediation(
        report=_synthetic_report(), policy=policy, out_dir=out_b
    )
    names = (
        "remediation.ps1",
        "remediation.sh",
        "remediation.json",
        "remediation-rollback.ps1",
        "remediation-rollback.sh",
        REBUILD_SCRIPT_NAME,
        "snapshots/pre/snapshot-plan.json",
    )
    for name in names:
        assert (out_a / name).read_bytes() == (out_b / name).read_bytes(), name


def test_serialized_plan_hashes_match_scripts(tmp_path: Path) -> None:
    import hashlib

    out, _ = _generate(tmp_path)
    plan = json.loads((out / "remediation.json").read_text(encoding="utf-8"))
    for name, info in plan["scripts"].items():
        digest = hashlib.sha256((out / name).read_bytes()).hexdigest()
        assert digest == info["sha256"], name


def test_build_plan_does_not_write_files(tmp_path: Path) -> None:
    plan = build_plan(
        report=_synthetic_report(),
        policy=load_policy(POLICY_PATH),
        source_report="runs/example/report/report.json",
    )
    assert plan["source"]["report"] == "runs/example/report/report.json"
    assert not list(tmp_path.iterdir())


def test_cli_generates_scripts_and_rejects_apply(tmp_path: Path) -> None:
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(_synthetic_report()), encoding="utf-8")
    out_dir = tmp_path / "p7" / "remediate"
    rc = cli.main(
        [
            "remediate",
            "--report",
            str(report_path),
            "--policy",
            str(POLICY_PATH),
            "--out-dir",
            str(out_dir),
        ]
    )
    assert rc == 0
    assert (out_dir / "remediation.ps1").is_file()
    with pytest.raises(SystemExit) as exc:
        cli.main(["remediate", "--apply"])
    assert exc.value.code == 2


@pytest.mark.skipif(not REAL_REPORT.exists(), reason="real Phase 6 report artifact absent")
def test_real_phase6_report_generates_seven_findings(tmp_path: Path) -> None:
    out = tmp_path / "real" / "remediate"
    manifest = generate_remediation(
        report_path=REAL_REPORT,
        policy_path=POLICY_PATH,
        out_dir=out,
    )
    assert manifest["counts"]["confirmed_findings"] == 7
    plan = json.loads((out / "remediation.json").read_text(encoding="utf-8"))
    assert plan["source"]["run_id"] == "20261213T045429047861Z"
    assert any(
        "S-1-5-21-1664528473-1905383713-4079965525-1106" in c
        for f in plan["findings"]
        for c in f["commands"]
    )


@pytest.mark.skipif(not REAL_REPORT.exists(), reason="real Phase 6 report artifact absent")
def test_mc03_sid_matches_identities_artifact(tmp_path: Path) -> None:
    out = tmp_path / "real" / "remediate"
    generate_remediation(
        report_path=REAL_REPORT,
        policy_path=POLICY_PATH,
        out_dir=out,
    )
    identities = json.loads(
        (
            REAL_REPORT.parent.parent / "enumeration" / "identities.json"
        ).read_text(encoding="utf-8")
    )
    group = next(g for g in identities["groups"] if g.get("name") == "GG_Sales_EMEA")
    expected_sid = group["sid"]
    assert expected_sid == "S-1-5-21-1664528473-1905383713-4079965525-1106"
    plan = json.loads((out / "remediation.json").read_text(encoding="utf-8"))
    by_mc = {f["mc"]: f for f in plan["findings"]}
    mc03 = " ".join(by_mc["MC-03"]["commands"])
    assert expected_sid in mc03
    assert "/remove:g" not in mc03
    assert "4679965525" not in mc03
    script = (out / "remediation.ps1").read_text(encoding="utf-8")
    lines = script.splitlines()
    assert any("Q4''s" in line and line.startswith("Write-Host '=== MC-03:") for line in lines)
    assert not any("Q4's" in line and line.startswith("Write-Host") for line in lines)
    assert any(
        line.startswith("Invoke-SorpOperation -Finding 'MC-03' -Action { Remove-SorpNtfsAce")
        for line in lines
    )
    assert any(
        line.startswith("Invoke-SorpOperation -Finding 'MC-03' -Action { Protect-SorpNtfsPath")
        for line in lines
    )
    assert not any(
        line.startswith("Write-Host") and "Remove-SorpNtfsAce" in line for line in lines
    )


def test_script_idempotent_skips_absent_aces(tmp_path: Path) -> None:
    out, _ = _generate(tmp_path)
    script = (out / "remediation.ps1").read_text(encoding="utf-8")
    assert "function Test-SorpNtfsAce" in script
    assert "function Remove-SorpNtfsAce" in script
    remove_body = script.split("function Remove-SorpNtfsAce", 1)[1].split(
        "function Grant-SorpNtfsAce", 1
    )[0]
    assert "Test-SorpNtfsAce -Path $Path -Identity $Identity -Sid $Sid" in remove_body
    assert remove_body.index("Test-SorpNtfsAce") < remove_body.index("Set-Acl")
    assert "[skip] ACE $Label not present on $Path" in remove_body
    assert "System.Security.Principal.SecurityIdentifier" in script
    assert "Remove-SorpNtfsAce" in script


def test_script_continues_after_one_finding_fails(tmp_path: Path) -> None:
    out, _ = _generate(tmp_path)
    script = (out / "remediation.ps1").read_text(encoding="utf-8")
    assert "function Invoke-SorpOperation" in script
    assert "$script:SorpFailures = New-Object System.Collections.Generic.List[string]" in script
    assert "[switch]$ContinueOnError" in script
    assert "if ($ContinueOnError)" in script
    lines = script.splitlines()
    mc04_index = next(
        i for i, line in enumerate(lines)
        if line.startswith("Invoke-SorpOperation -Finding 'MC-04'")
    )
    mc05_index = next(
        i for i, line in enumerate(lines)
        if line.startswith("Invoke-SorpOperation -Finding 'MC-05'")
    )
    assert mc05_index > mc04_index
    # Every operation is wrapped, so one exception cannot stop later findings.
    for mc in ("MC-01", "MC-02", "MC-03", "MC-04", "MC-05", "MC-09", "MC-16", "MC-06"):
        assert f"Invoke-SorpOperation -Finding '{mc}'" in script, mc
    assert "throw \"Remediation completed with $($script:SorpFailures.Count) failure(s)" in script
    assert "ContinueOnError" in script and "-ContinueOnError" in script


def test_mc04_uses_set_acl_not_icacls(tmp_path: Path) -> None:
    out, _ = _generate(tmp_path)
    plan = json.loads((out / "remediation.json").read_text(encoding="utf-8"))
    by_mc = {f["mc"]: f for f in plan["findings"]}
    mc04 = " ".join(by_mc["MC-04"]["commands"])
    assert "S-1-5-21-1664528473-1905383713-4079965525-1116" in mc04
    assert "Remove-SorpNtfsAce" in mc04
    assert "/remove:g" not in mc04
    assert "icacls" not in mc04

    script = (out / "remediation.ps1").read_text(encoding="utf-8")
    assert "/remove:g" not in script
    assert "& icacls $Path /remove:g" not in script
    remove_body = script.split("function Remove-SorpNtfsAce", 1)[1].split(
        "function Grant-SorpNtfsAce", 1
    )[0]
    assert "Get-Acl -LiteralPath $Path" in remove_body
    assert "New-Object System.Security.Principal.SecurityIdentifier($Sid)" in remove_body
    assert "Get-SorpAceSidText" in remove_body
    assert "RemoveAccessRule" in remove_body
    assert "Set-Acl -LiteralPath $Path -AclObject $acl" in remove_body
    assert "icacls" not in remove_body
    assert (
        "# ACE removal: Get-Acl + SecurityIdentifier comparison + "
        "RemoveAccessRule + Set-Acl" in script
    )


def test_invoke_sorp_operation_executes_action(tmp_path: Path) -> None:
    out, _ = _generate(tmp_path)
    script = (out / "remediation.ps1").read_text(encoding="utf-8")
    start = script.index("function Invoke-SorpOperation")
    invoke_body = script[start : start + 600]
    assert "[scriptblock]$Action" in invoke_body
    assert "& $Action" in invoke_body

    lines = script.splitlines()
    mc03_actions = [
        line
        for line in lines
        if line.startswith("Invoke-SorpOperation -Finding 'MC-03' -Action {")
    ]
    assert any("Remove-SorpNtfsAce -Path 'C:\\Shares\\Sales\\Q4'" in line for line in mc03_actions)
    assert any("Protect-SorpNtfsPath -Path 'C:\\Shares\\Sales\\Q4'" in line for line in mc03_actions)
    assert any(
        line.startswith("Write-Host '=== MC-03:")
        and "Q4''s ACL protected" in line
        for line in lines
    )
    assert any(
        line.startswith("Write-Host '=== MC-04:")
        and "consultant''s out-of-policy" in line
        for line in lines
    )
    # The section heading must never break the following Invoke-SorpOperation calls.
    assert not any(
        "Q4's" in line or "consultant's" in line
        for line in lines
        if line.startswith(("Write-Host", "Write-Warning"))
    )


def test_orphan_sid_removal_idempotent(tmp_path: Path) -> None:
    out, _ = _generate(tmp_path)
    script = (out / "remediation.ps1").read_text(encoding="utf-8")
    remove_body = script.split("function Remove-SorpNtfsAce", 1)[1].split(
        "function Grant-SorpNtfsAce", 1
    )[0]
    skip_guard = "if (-not (Test-SorpNtfsAce -Path $Path -Identity $Identity -Sid $Sid))"
    assert skip_guard in remove_body
    assert 'Write-Host "[skip] ACE $Label not present on $Path"' in remove_body
    assert remove_body.index(skip_guard) < remove_body.index("Set-Acl")
    assert "New-Object System.Security.Principal.SecurityIdentifier($Sid)" in remove_body
    assert "Set-Acl -LiteralPath $Path -AclObject $acl" in remove_body
    assert "icacls" not in remove_body
    # The absent-ACE path returns before any ACL write.
    skip_block = remove_body.split(skip_guard, 1)[1][:200]
    assert "return" in skip_block


def test_grant_with_sid_also_uses_star(tmp_path: Path) -> None:
    from sorp.remediate.generator import _command_text, _script_call

    op = {
        "kind": "ntfs_grant",
        "path": r"C:\Shares\Public",
        "identity": "",
        "sid": "S-1-5-11",
        "rights": "(OI)(CI)RX",
    }
    assert "*S-1-5-11:(OI)(CI)RX" in _command_text(op)
    call = _script_call(op)
    assert "-Sid 'S-1-5-11'" in call
    assert "-Identity ''" in call

    out, _ = _generate(tmp_path)
    script = (out / "remediation.ps1").read_text(encoding="utf-8")
    grant_body = script.split("function Grant-SorpNtfsAce", 1)[1].split(
        "function Protect-SorpNtfsPath", 1
    )[0]
    assert '$target = if ($Sid) { "*$Sid" } else { $Identity }' in grant_body
    assert "& icacls $Path /grant \"${target}:${Rights}\"" in grant_body


_PS_VAR_COLON_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*):(?!:)")
_PS_ALLOWED_SCOPES = {
    "env",
    "script",
    "global",
    "local",
    "private",
    "using",
    "variable",
    "function",
}


def _bad_ps_var_colon_refs(text: str) -> list[str]:
    return [
        match.group(0)
        for match in _PS_VAR_COLON_RE.finditer(text)
        if match.group(1).lower() not in _PS_ALLOWED_SCOPES
    ]


def test_no_var_colon_without_braces(tmp_path: Path) -> None:
    out, _ = _generate(tmp_path)
    ps1_paths = [
        out / "remediation.ps1",
        out / "remediation-rollback.ps1",
        out / REBUILD_SCRIPT_NAME,
        REPO_ROOT / "scripts" / REBUILD_SCRIPT_NAME,
    ]
    for path in ps1_paths:
        bad = _bad_ps_var_colon_refs(path.read_text(encoding="utf-8"))
        assert not bad, f"{path} has undelimited $var: references: {bad}"


@pytest.mark.skipif(
    shutil.which("pwsh") is None, reason="pwsh not available to validate PowerShell parse"
)
def test_generated_ps1_parses_without_executing(tmp_path: Path) -> None:
    out, _ = _generate(tmp_path)
    pwsh = shutil.which("pwsh")
    assert pwsh is not None
    parse_command = (
        "$content = Get-Content -Raw -LiteralPath $env:SORP_PS1_UNDER_TEST; "
        "[void][scriptblock]::Create($content); 'PARSE OK'"
    )
    for name in ("remediation.ps1", "remediation-rollback.ps1", REBUILD_SCRIPT_NAME):
        env = dict(os.environ)
        env["SORP_PS1_UNDER_TEST"] = str(out / name)
        result = subprocess.run(
            [pwsh, "-NoProfile", "-NonInteractive", "-Command", parse_command],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        assert result.returncode == 0, f"{name}: {result.stderr}"
        assert "PARSE OK" in result.stdout, name
