"""Phase 7 fs01 integration test guarded by reachability skipif (offline-safe)."""

from __future__ import annotations

import socket
from pathlib import Path

import pytest

from sorp.remediate import generate_remediation, load_policy

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "config" / "policy.yaml"
REAL_REPORT = REPO_ROOT / "runs" / "20261213T045429047861Z" / "report" / "report.json"


def _fs01_reachable() -> bool:
    try:
        with socket.create_connection(("10.10.20.20", 445), timeout=0.25):
            return True
    except OSError:
        return False


HAS_REAL = REAL_REPORT.exists()
REACHABLE = HAS_REAL and _fs01_reachable()


@pytest.mark.skipif(not HAS_REAL, reason="real Phase 6 report artifact absent")
@pytest.mark.skipif(not REACHABLE, reason="fs01 (10.10.20.20:445) not reachable")
def test_real_report_generation_against_reachable_fs01_evidence(tmp_path: Path) -> None:
    out_a = tmp_path / "a" / "remediate"
    out_b = tmp_path / "b" / "remediate"
    policy = load_policy(POLICY_PATH)
    manifest = generate_remediation(
        report_path=REAL_REPORT, policy=policy, out_dir=out_a
    )
    generate_remediation(report_path=REAL_REPORT, policy=policy, out_dir=out_b)
    assert manifest["counts"]["confirmed_findings"] == 7
    assert manifest["counts"]["generated_count"] == 8
    assert manifest["target"]["host_id"] == "fs01"
    assert manifest["target"]["remote_execution"] is False
    for name in ("remediation.ps1", "remediation.json", "remediation-rollback.ps1"):
        assert (out_a / name).read_bytes() == (out_b / name).read_bytes()
