"""SN3: `perms` reads artifacts from disk and must not require the kill switch."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable

from main import main
from sorp.enumeration.identity import parse_identity_payload


def _write_run(
    *,
    run_root: Path,
    repo_root: Path,
    enum_fixture: Callable[[str], str],
) -> Path:
    run_id = "20260101T000000000000Z"
    run_dir = run_root / run_id
    enum_dir = run_dir / "enumeration"
    enum_dir.mkdir(parents=True)

    (run_dir / "meta.json").write_text(
        json.dumps({"run_id": run_id, "lab_id": "SORP-LAB-2026"}),
        encoding="utf-8",
    )
    for source, target in (
        ("srvsvc_shares.json", "smb_shares.json"),
        ("ntfs_aces.json", "ntfs_acl.json"),
        ("win_printers.json", "printers.json"),
    ):
        (enum_dir / target).write_text(enum_fixture(source), encoding="utf-8")

    # Simulate Phase 2's identities.json: parse_identity_payload is the Phase 2
    # expansion step; Phase 3 only consumes the resulting expanded records.
    expanded = parse_identity_payload(
        json.loads(enum_fixture("ldap_groups.json"))
    )
    (enum_dir / "identities.json").write_text(
        json.dumps({"subjects": [subject.to_dict() for subject in expanded]}),
        encoding="utf-8",
    )
    return run_dir


def test_perms_runs_without_kill_switch(
    repo_root: Path,
    enum_fixture: Callable[[str], str],
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.chdir(repo_root)
    monkeypatch.delenv("SORP_KILL_SWITCH", raising=False)
    run_dir = _write_run(
        run_root=tmp_path, repo_root=repo_root, enum_fixture=enum_fixture
    )

    rc = main(
        [
            "--runs-root",
            str(tmp_path),
            "--ini",
            str(repo_root / "config" / "lab.ini"),
            "perms",
            "--run-dir",
            str(run_dir),
        ]
    )
    assert rc == 0

    output = run_dir / "perms" / "effective.json"
    assert output.exists()
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["phase3_status"] == "APPROVED-AS-IN-PROGRESS"
    assert payload["summary"]["pairs"] > 0
    assert any(
        permission["resource"] == "fs01.sales_q4"
        and permission["acl_path"] == "D:\\Shares\\Sales\\Q4"
        for permission in payload["permissions"]
    )


def test_perms_subcommand_does_not_call_require_kill_switch(
    repo_root: Path,
) -> None:
    # Guard the SN3 contract at the source level as well as behaviourally.
    source = (repo_root / "main.py").read_text(encoding="utf-8")
    perms_block = source.split("def cmd_perms", 1)[1].split("\ndef ", 1)[0]
    assert "require_kill_switch" not in perms_block
