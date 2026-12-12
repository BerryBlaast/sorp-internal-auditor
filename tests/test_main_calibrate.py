"""CLI wiring tests for `verify --calibrate` (A49 gate)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import sorp.verify.calibrate as calibrate
from main import build_parser, cmd_verify, main
from sorp.runtime import KillSwitchError


def _fixture(repo_root: Path, *parts: str) -> str:
    return (repo_root.joinpath("tests", "fixtures", *parts)).read_text(encoding="utf-8")


def _json_fixture(repo_root: Path, *parts: str) -> dict:
    return json.loads(_fixture(repo_root, *parts))


def test_verify_calibrate_flag_accepted() -> None:
    args = build_parser().parse_args(["verify", "--calibrate", "--host", "fs01"])
    assert args.command == "verify"
    assert args.calibrate is True
    assert args.host == "fs01"


def test_verify_calibrate_respects_kill_switch(
    repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(repo_root)
    monkeypatch.delenv("SORP_KILL_SWITCH", raising=False)

    socket_calls: list[str] = []

    def fail_socket(*args: object, **kwargs: object) -> None:
        socket_calls.append("socket")
        raise AssertionError("a socket must not be opened before the kill switch")

    monkeypatch.setattr("sorp.discovery.signing.SMBConnection", fail_socket)
    monkeypatch.setattr(
        calibrate,
        "capture_nmap",
        lambda *args, **kwargs: socket_calls.append("nmap") or "",
    )

    args = build_parser().parse_args(
        [
            "--runs-root",
            str(tmp_path),
            "--ini",
            str(repo_root / "config" / "lab.ini"),
            "--targets",
            str(repo_root / "config" / "targets.yaml"),
            "verify",
            "--calibrate",
        ]
    )
    with pytest.raises(KillSwitchError):
        cmd_verify(args)
    assert socket_calls == []


def test_verify_calibrate_calls_run_calibration(
    repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(repo_root)
    monkeypatch.setenv("SORP_KILL_SWITCH", "0")
    monkeypatch.setenv("SORP_CRED_IT_ADMIN_PASSWORD", "P@ssw0rd!2026")

    nmap_xml = _fixture(repo_root, "nmap", "windows_fs01.xml")
    ntfs_payload = _json_fixture(repo_root, "enum", "ntfs_aces.json")
    printer_payload = _json_fixture(repo_root, "enum", "win_printers.json")

    monkeypatch.setattr(calibrate, "capture_nmap", lambda *a, **k: nmap_xml)
    monkeypatch.setattr(calibrate, "capture_signing", lambda *a, **k: "enabled_not_required")
    monkeypatch.setattr(calibrate, "capture_acl", lambda *a, **k: ntfs_payload)
    monkeypatch.setattr(calibrate, "capture_printers", lambda *a, **k: printer_payload)

    real_run = calibrate.run_calibration
    calls: list[tuple[object, object]] = []

    def spy(capture: object, expectation: object) -> object:
        calls.append((capture, expectation))
        return real_run(capture, expectation)

    monkeypatch.setattr(calibrate, "run_calibration", spy)

    rc = main(
        [
            "--runs-root",
            str(tmp_path),
            "--ini",
            str(repo_root / "config" / "lab.ini"),
            "--targets",
            str(repo_root / "config" / "targets.yaml"),
            "verify",
            "--calibrate",
            "--host",
            "fs01",
        ]
    )

    assert rc == 0
    assert len(calls) == 1
    artifacts = list(tmp_path.glob("calibration-*/calibration.json"))
    assert len(artifacts) == 1
    payload = json.loads(artifacts[0].read_text(encoding="utf-8"))
    assert payload["ok"] is True
    assert payload["classification"] == "match"
    assert payload["classifications"]["nmap_hosts"] == "match"
    assert payload["classifications"]["ntfs_acl"] == "match"
    assert payload["classifications"]["printer_sd"] == "match"
    assert payload["classifications"]["samba_acl"] == "structural_expected"
    assert payload["calibration_target"]["host_id"] == "fs01"


def test_verify_without_calibrate_flag_still_works(
    repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(repo_root)
    monkeypatch.setenv("SORP_KILL_SWITCH", "0")

    run_dir = tmp_path / "run"
    (run_dir / "perms").mkdir(parents=True)
    (run_dir / "meta.json").write_text(
        json.dumps({"run_id": "run", "lab_id": "SORP-LAB-2026"}),
        encoding="utf-8",
    )
    (run_dir / "perms" / "effective.json").write_text(
        json.dumps(
            {
                "permissions": [
                    {
                        "subject": "hr.user",
                        "resource": "fs01.hr_shared",
                        "effective_ops": [],
                        "evidence_insufficient": False,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    built: list[dict] = []

    class FakeEngine:
        def __init__(self, **kwargs: object) -> None:
            built.append(kwargs)

        def run(self) -> SimpleNamespace:
            return SimpleNamespace(
                summary={
                    "counts": {
                        "observations": 0,
                        "allow": 0,
                        "deny": 0,
                        "error": 0,
                        "not_verifiable": 0,
                        "match": 0,
                        "mismatch": 0,
                        "not_probed": 0,
                    }
                },
                observations_path=run_dir / "verify" / "observations.jsonl",
                summary_path=run_dir / "verify" / "summary.json",
            )

    monkeypatch.setattr("main.VerificationEngine", FakeEngine)

    rc = main(
        [
            "--runs-root",
            str(tmp_path),
            "--ini",
            str(repo_root / "config" / "lab.ini"),
            "--targets",
            str(repo_root / "config" / "targets.yaml"),
            "verify",
            "--run-dir",
            str(run_dir),
        ]
    )

    assert rc == 0
    assert len(built) == 1
