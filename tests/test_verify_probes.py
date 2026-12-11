"""Offline probe tests against a fake SMB/printer transport."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from sorp.verify.probes.file import (
    EVIDENCE_LIMIT,
    probe_delete,
    probe_list,
    probe_read,
    probe_write,
)
from sorp.verify.probes.print import not_probed, probe_queue_properties
from sorp.verify.transport import TransportDenied, TransportError


@dataclass
class FakeTransport:
    outcomes: dict[str, str] = field(default_factory=dict)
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
        self._check("read")
        if path in self.files:
            return self.files[path]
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


def test_probe_list_returns_names() -> None:
    outcome = probe_list(FakeTransport())
    assert outcome.observed == "allow"
    assert "read-canary.txt" in outcome.evidence
    assert outcome.error == ""


def test_probe_read_hashes_canary() -> None:
    transport = FakeTransport()
    outcome = probe_read(transport, "\\read-canary.txt")
    assert outcome.observed == "allow"
    assert hashlib.sha256(transport.canary).hexdigest() in outcome.evidence


def test_probe_read_deny_is_a_result_not_an_exception() -> None:
    outcome = probe_read(FakeTransport(outcomes={"read": "deny"}), "\\read-canary.txt")
    assert outcome.observed == "deny"
    assert "STATUS_ACCESS_DENIED" in outcome.evidence
    assert outcome.error == ""


def test_probe_read_error_carries_message() -> None:
    outcome = probe_read(FakeTransport(outcomes={"read": "error"}), "\\read-canary.txt")
    assert outcome.observed == "error"
    assert outcome.error
    assert "STATUS_IO_TIMEOUT" in outcome.error


def test_probe_write_reads_back_and_verifies() -> None:
    transport = FakeTransport()
    outcome = probe_write(transport, "\\_sorp_sandbox\\verify_write_test\\canary", b"token")
    assert outcome.observed == "allow"
    assert "verified=True" in outcome.evidence
    assert transport.files["\\_sorp_sandbox\\verify_write_test\\canary"] == b"token"


def test_probe_write_reports_readback_mismatch() -> None:
    class Mismatch(FakeTransport):
        def read_file(self, path: str) -> bytes:
            return b"different"

    outcome = probe_write(Mismatch(), "\\sandbox\\canary", b"token")
    assert outcome.observed == "error"
    assert "mismatch" in outcome.error


def test_probe_delete_succeeds_only_for_own_canary() -> None:
    transport = FakeTransport()
    transport.write_file("\\sandbox\\canary", b"token")
    assert probe_delete(transport, "\\sandbox\\canary").observed == "allow"
    assert transport.files == {}
    denied = probe_delete(transport, "\\sandbox\\canary")
    assert denied.observed == "deny"


def test_probe_list_evidence_is_capped_at_one_megabyte() -> None:
    huge = FakeTransport(listing=[f"name-{i}" for i in range(200_000)])
    outcome = probe_list(huge)
    assert len(outcome.evidence) <= EVIDENCE_LIMIT + 200
    assert "truncated" in outcome.evidence


def test_printer_property_probe_allow_deny_error() -> None:
    allow = probe_queue_properties(lambda: {"driver": "Generic", "jobs": 0})
    assert allow.observed == "allow"
    assert "Generic" in allow.evidence

    def denied() -> dict:
        raise TransportDenied("STATUS_ACCESS_DENIED")

    def failed() -> dict:
        raise TransportError("RPC_S_SERVER_UNAVAILABLE")

    assert probe_queue_properties(denied).observed == "deny"
    error = probe_queue_properties(failed)
    assert error.observed == "error"
    assert "RPC_S_SERVER_UNAVAILABLE" in error.error


def test_print_and_manage_are_marked_not_probed() -> None:
    for op in ("print", "manage"):
        outcome = not_probed(op)
        assert outcome.observed == "error"
        assert "not probed" in outcome.evidence
        assert op in outcome.error
