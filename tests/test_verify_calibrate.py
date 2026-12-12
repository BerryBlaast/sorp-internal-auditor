"""Offline proof that calibrate.py runs capture -> parse -> diff -> report (C2)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sorp.verify.calibrate import (
    CalibrationError,
    capture_live,
    expectation_from_fixtures,
    load_capture,
    run_calibration,
)

FIXTURES = Path(__file__).parent / "fixtures" / "verify"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_calibration_ok_capture_has_no_diffs(repo_root: Path) -> None:
    capture = load_capture(FIXTURES / "calibration_capture_ok.json", repo_root=repo_root)
    assert capture.fixture_kind == "reconstructed"
    assert capture.host_id == "fs01"

    report = run_calibration(capture, expectation_from_fixtures(repo_root))

    assert report.ok is True
    assert report.diffs == []
    assert any("A48" in note for note in report.deferred)
    assert report.to_dict()["ok"] is True


def test_calibration_mismatch_reports_nmap_acl_printer_and_signing(
    repo_root: Path,
) -> None:
    capture = load_capture(
        FIXTURES / "calibration_capture_mismatch.json", repo_root=repo_root
    )
    report = run_calibration(capture, expectation_from_fixtures(repo_root))

    assert report.ok is False
    kinds = {diff.kind for diff in report.diffs}
    assert {"ntfs_acl", "printer_sd", "signing"} <= kinds

    ntfs = next(
        diff
        for diff in report.diffs
        if diff.kind == "ntfs_acl" and "HR_Shared" in diff.note
    )
    assert ntfs.expected != ntfs.actual

    signing = next(diff for diff in report.diffs if diff.kind == "signing")
    assert signing.expected == "enabled_not_required"
    assert signing.actual == "disabled"


def test_capture_live_is_offline_and_injectable(repo_root: Path) -> None:
    nmap_xml = (repo_root / "tests" / "fixtures" / "nmap" / "windows_fs01.xml").read_text(
        encoding="utf-8"
    )
    ntfs = json.loads(
        (repo_root / "tests" / "fixtures" / "enum" / "ntfs_aces.json").read_text(
            encoding="utf-8"
        )
    )
    printers = json.loads(
        (repo_root / "tests" / "fixtures" / "enum" / "win_printers.json").read_text(
            encoding="utf-8"
        )
    )

    capture = capture_live(
        "fs01",
        nmap_capture=lambda: nmap_xml,
        ntfs_capture=lambda: ntfs,
        printer_capture=lambda: printers,
        signing_capture=lambda: "enabled_not_required",
        fixture_kind="recorded",
    )
    assert capture.fixture_kind == "recorded"
    assert "nmaprun" in capture.nmap_xml

    report = run_calibration(capture, expectation_from_fixtures(repo_root))
    assert report.ok is True


def test_capture_live_names_the_failing_stage() -> None:
    def boom() -> dict:
        raise RuntimeError("impacket exploded")

    with pytest.raises(CalibrationError, match="ntfs capture failed"):
        capture_live(
            "fs01",
            nmap_capture=lambda: "<nmaprun/>",
            ntfs_capture=boom,
        )


def test_calibration_report_is_deterministic(repo_root: Path) -> None:
    capture = load_capture(FIXTURES / "calibration_capture_ok.json", repo_root=repo_root)
    first = run_calibration(capture, expectation_from_fixtures(repo_root)).to_dict()
    second = run_calibration(capture, expectation_from_fixtures(repo_root)).to_dict()
    assert first["diffs"] == second["diffs"]
    assert first["deferred"] == second["deferred"]
