"""Engine tests: expected-allow/deny, gaps, guest, anonymous, validation, kill switch."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from sorp.models import Observation
from sorp.verify.engine import VerificationEngine, VerifySettings, VerifyError
from sorp.verify.transport import TransportDenied, TransportError

FIXTURES = Path(__file__).parent / "fixtures" / "verify"


@dataclass
class FakeCredential:
    subject: str
    username: str = "SORP\\user"
    password: str = "secret"


@dataclass
class FakeTransport:
    outcomes: dict[str, str]
    listing: list[str] = field(default_factory=lambda: ["read-canary.txt"])
    canary: bytes = b"SORP-SYNTHETIC read canary"
    deny_message: str = "STATUS_ACCESS_DENIED"
    error_message: str = "STATUS_IO_TIMEOUT"
    files: dict[str, bytes] = field(default_factory=dict)

    def _check(self, op: str) -> None:
        outcome = self.outcomes.get(op, "allow")
        if outcome == "deny":
            raise TransportDenied(self.deny_message)
        if outcome == "error":
            raise TransportError(self.error_message)

    def connect(self) -> None:
        return None

    def list_path(self, path: str = "") -> list[str]:
        self._check("list")
        return list(self.listing)

    def read_file(self, path: str) -> bytes:
        # A write read-back targets a sandbox path created by this run; it is not
        # subject to the READ probe's outcome.
        if path in self.files:
            return self.files[path]
        self._check("read")
        if path.endswith("read-canary.txt"):
            return self.canary
        raise TransportDenied(self.deny_message)

    def write_file(self, path: str, data: bytes) -> None:
        self._check("write")
        self.files[path] = data

    def delete_file(self, path: str) -> None:
        self._check("delete")
        if path not in self.files:
            raise TransportDenied(self.deny_message)
        del self.files[path]

    def close(self) -> None:
        return None


def _policy() -> dict[str, Any]:
    return {
        "lab_id": "SORP-LAB-2026",
        "resources": [
            {
                "id": "fs01.hr_shared",
                "host": "fs01",
                "kind": "smb_share",
                "share": "HR_Shared",
                "path": "C:\\Shares\\HR",
                "catalog_ids": ["MC-01"],
            },
            {
                "id": "fs01.sales_q4",
                "host": "fs01",
                "kind": "smb_share",
                "share": "Sales_Shared",
                "path": "C:\\Shares\\Sales\\Q4",
                "catalog_ids": ["MC-03"],
            },
            {
                "id": "fs01.printer_hr",
                "host": "fs01",
                "kind": "printer",
                "queue": "HR-Printer-01",
                "catalog_ids": ["MC-10"],
            },
            {
                "id": "lnx01.public",
                "host": "lnx01",
                "kind": "smb_share",
                "share": "public",
                "path": "/srv/public",
                "catalog_ids": [],
            },
        ],
    }


def _permission(
    subject: str,
    resource: str,
    *,
    effective: list[str] | None = None,
    evidence_insufficient: bool = False,
    gap: str = "",
) -> dict[str, Any]:
    return {
        "subject": subject,
        "resource": resource,
        "effective_ops": effective or [],
        "denied_ops": [],
        "evidence_insufficient": evidence_insufficient,
        "evidence_gap": gap,
    }


def _engine(
    tmp_path: Path,
    permissions: list[dict[str, Any]],
    *,
    outcomes: dict[str, str] | None = None,
    credentials: dict[str, Any] | None = None,
    property_reader_factory=None,
    share_roots: dict[str, str] | None = None,
) -> VerificationEngine:
    outcomes = outcomes or {}
    creds = credentials if credentials is not None else {
        "hr.user": FakeCredential("hr.user"),
        "fin.user": FakeCredential("fin.user"),
    }

    def factory(host: str, share: str, credential: Any) -> FakeTransport:
        subject = getattr(credential, "subject", "")
        return FakeTransport(outcomes=outcomes.get(subject, outcomes.get("*", {})))

    return VerificationEngine(
        policy=_policy(),
        permissions=permissions,
        credentials=creds,
        transport_factory=factory,
        property_reader_factory=property_reader_factory,
        run_dir=tmp_path,
        settings=VerifySettings(run_id="run1"),
        share_roots=share_roots
        or {"HR_Shared": "C:\\Shares\\HR", "Sales_Shared": "C:\\Shares\\Sales"},
    )


def _by_op(result, op: str) -> Observation:
    return next(o for o in result.observations if o.op == op and o.subject == "hr.user")


def test_expected_allow_and_expected_deny_both_match(tmp_path: Path) -> None:
    engine = _engine(
        tmp_path,
        [_permission("hr.user", "fs01.hr_shared", effective=["list", "write", "delete"])],
        outcomes={"hr.user": {"list": "allow", "read": "deny", "write": "allow", "delete": "allow"}},
    )
    result = engine.run()

    assert _by_op(result, "list").match is True
    assert _by_op(result, "write").match is True
    assert _by_op(result, "delete").match is True
    read = _by_op(result, "read")
    assert read.expected == "deny"
    assert read.observed == "deny"
    assert read.match is True
    assert result.summary["counts"]["mismatch"] == 0
    assert result.summary["counts"]["match"] == 4


def test_mismatch_is_a_finding_not_an_exception(tmp_path: Path) -> None:
    engine = _engine(
        tmp_path,
        [_permission("hr.user", "fs01.hr_shared", effective=["list"])],
        outcomes={"hr.user": {"list": "allow", "read": "allow", "write": "deny", "delete": "deny"}},
    )
    result = engine.run()

    read = _by_op(result, "read")
    assert read.expected == "deny"
    assert read.observed == "allow"
    assert read.match is False
    assert result.summary["counts"]["mismatch"] == 1  # read only
    assert len(result.summary["mismatches"]) == 1


def test_missing_credential_is_auth_gap_and_run_continues(tmp_path: Path) -> None:
    engine = _engine(
        tmp_path,
        [_permission("hr.user", "fs01.hr_shared", effective=["list"])],
        credentials={},
    )
    result = engine.run()

    assert all(o.observed == "not_verifiable" for o in result.observations)
    assert all(o.reason == "auth_gap" for o in result.observations)
    assert all(o.match is None for o in result.observations)
    assert result.summary["counts"]["mismatch"] == 0


def test_guest_is_policy_only_subject(tmp_path: Path) -> None:
    engine = _engine(
        tmp_path,
        [_permission("guest", "fs01.hr_shared", effective=[])],
        credentials={},
    )
    result = engine.run()

    assert result.observations
    assert all(o.subject == "guest" for o in result.observations)
    assert all(o.reason == "policy_only_subject" for o in result.observations)
    assert all(o.expected == "deny" for o in result.observations)


def test_evidence_insufficient_is_not_verifiable(tmp_path: Path) -> None:
    engine = _engine(
        tmp_path,
        [
            _permission(
                "hr.user",
                "fs01.printer_hr",
                evidence_insufficient=True,
                gap="A39",
            )
        ],
    )
    result = engine.run()

    assert all(o.observed == "not_verifiable" for o in result.observations)
    assert all(o.reason == "evidence_insufficient" for o in result.observations)


def test_lnx_rows_and_anonymous_row_are_deferred_a48(tmp_path: Path) -> None:
    engine = _engine(
        tmp_path,
        [_permission("hr.user", "lnx01.public", effective=["read"])],
    )
    result = engine.run()

    lnx = [o for o in result.observations if o.subject == "hr.user"]
    assert lnx and all(o.reason == "deferred_a48" for o in lnx)

    anonymous = [o for o in result.observations if o.subject == "anonymous"]
    assert len(anonymous) == 1
    row = anonymous[0]
    assert row.resource == "lnx01.public"
    assert row.op == "read"
    assert row.observed == "not_verifiable"
    assert row.reason == "deferred_a48"
    assert "MC-15" in row.catalog_ids


def test_printer_manage_and_print_are_not_probed(tmp_path: Path) -> None:
    engine = _engine(
        tmp_path,
        [_permission("hr.user", "fs01.printer_hr", effective=["list", "read", "print"])],
        property_reader_factory=lambda host, queue, credential: (
            lambda: {"driver": "Generic / Text Only", "port": "LPT1:", "jobs": 0}
        ),
    )
    result = engine.run()

    by_op = {o.op: o for o in result.observations}
    assert by_op["list"].observed == "allow"
    assert by_op["read"].observed == "allow"
    assert by_op["print"].observed == "not_verifiable"
    assert by_op["print"].reason == "not_probed"
    assert by_op["manage"].observed == "not_verifiable"
    assert by_op["manage"].reason == "not_probed"


def test_q4_read_canary_uses_share_relative_path(tmp_path: Path) -> None:
    engine = _engine(
        tmp_path,
        [_permission("hr.user", "fs01.sales_q4", effective=["read"])],
        outcomes={"hr.user": {"read": "allow"}},
    )
    assert engine._read_canary_path(_policy()["resources"][1]) == "\\Q4\\read-canary.txt"


def test_observations_jsonl_and_summary_are_written(tmp_path: Path) -> None:
    engine = _engine(
        tmp_path,
        [_permission("hr.user", "fs01.hr_shared", effective=["list"])],
        outcomes={"hr.user": {"list": "allow", "read": "deny", "write": "deny", "delete": "deny"}},
    )
    result = engine.run()

    lines = result.observations_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4
    rows = [json.loads(line) for line in lines]
    required = {
        "obs_id",
        "subject",
        "resource",
        "op",
        "expected",
        "observed",
        "evidence_path",
        "timestamp_utc",
        "catalog_ids",
        "error",
        "reason",
        "match",
    }
    assert required <= set(rows[0])
    for row in rows:
        assert (tmp_path / row["evidence_path"]).exists()
    summary = json.loads(result.summary_path.read_text(encoding="utf-8"))
    assert summary["phase4_status"] == "APPROVED-AS-IN-PROGRESS"
    assert "A49" in summary["exit_gate"]


def test_observations_file_is_append_only_across_runs(tmp_path: Path) -> None:
    engine = _engine(
        tmp_path,
        [_permission("hr.user", "fs01.hr_shared", effective=["list"])],
        outcomes={"hr.user": {"list": "allow", "read": "deny", "write": "deny", "delete": "deny"}},
    )
    first = engine.run()
    assert len(first.observations_path.read_text(encoding="utf-8").splitlines()) == 4

    second = engine.run()
    assert len(second.observations_path.read_text(encoding="utf-8").splitlines()) == 8
    assert second.summary["counts"]["total_records"] == 8
    assert second.summary["counts"]["observations"] == 4
    # Re-runs preserve prior evidence files instead of overwriting them.
    first_evidence = {obs.evidence_path for obs in first.observations}
    second_evidence = {obs.evidence_path for obs in second.observations}
    assert first_evidence.isdisjoint(second_evidence)


def test_unknown_resource_is_a_configuration_error(tmp_path: Path) -> None:
    engine = _engine(tmp_path, [_permission("hr.user", "fs01.missing")])
    with pytest.raises(VerifyError, match="unknown subject/resource"):
        engine.run()


# ---------------------------------------------------------------------------
# Observation validation matrix (gate)
# ---------------------------------------------------------------------------


def _observation(**overrides: Any) -> Observation:
    base = {
        "obs_id": "obs1",
        "subject": "s",
        "resource": "r",
        "op": "read",
        "expected": "allow",
        "observed": "allow",
        "evidence_path": "verify/evidence/obs1/evidence.txt",
        "timestamp_utc": "2026-01-01T00:00:00Z",
        "catalog_ids": [],
        "match": True,
    }
    base.update(overrides)
    return Observation(**base)


def test_observation_rejects_match_on_not_verifiable() -> None:
    with pytest.raises(ValueError, match="match must be None"):
        _observation(observed="not_verifiable", match=True, reason="auth_gap")


def test_observation_rejects_reason_when_probe_ran() -> None:
    with pytest.raises(ValueError, match="reason must be None"):
        _observation(observed="allow", reason="auth_gap")


def test_observation_rejects_error_on_deny_row() -> None:
    with pytest.raises(ValueError, match="error must be None"):
        _observation(observed="deny", error="boom")


def test_observation_rejects_bad_catalog_ids() -> None:
    with pytest.raises(TypeError, match="catalog_ids"):
        _observation(catalog_ids="MC-01")
    with pytest.raises(TypeError, match="catalog_ids"):
        _observation(catalog_ids=[1])


def test_observation_requires_reason_for_not_verifiable() -> None:
    with pytest.raises(ValueError, match="reason is required"):
        _observation(observed="not_verifiable", match=None)


# ---------------------------------------------------------------------------
# Kill switch (R8) — behaviour + source contract
# ---------------------------------------------------------------------------


def test_cmd_verify_calls_kill_switch_but_cmd_perms_does_not(
    repo_root: Path,
) -> None:
    source = (repo_root / "main.py").read_text(encoding="utf-8")
    verify_block = source.split("def cmd_verify", 1)[1].split("\ndef ", 1)[0]
    perms_block = source.split("def cmd_perms", 1)[1].split("\ndef ", 1)[0]
    assert verify_block.index("require_kill_switch()") < verify_block.index("load_ini")
    assert "require_kill_switch" not in perms_block
