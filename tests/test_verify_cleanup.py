"""Cleanup guarantees: no canary survives, even on a forced exception (R5)."""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest

from sorp.verify.cleanup import CanaryTracker, CleanupError, canary_name, sandbox_path
from sorp.verify.transport import TransportDenied


@dataclass
class CleanupTransport:
    files: dict[str, bytes] = field(default_factory=dict)
    fail_delete: bool = False
    deleted: list[str] = field(default_factory=list)

    def write_file(self, path: str, data: bytes) -> None:
        self.files[path] = data

    def read_file(self, path: str) -> bytes:
        return self.files[path]

    def delete_file(self, path: str) -> None:
        if self.fail_delete:
            raise TransportDenied("STATUS_ACCESS_DENIED")
        self.files.pop(path, None)
        self.deleted.append(path)


def test_canary_name_is_scope_compliant_and_sanitised() -> None:
    name = canary_name("sorp-canary", "20260101T000000000000Z", "hr.user", "write")
    assert name == "sorp-canary-20260101T000000000000Z-hr.user-write"
    bold = canary_name("sorp-canary", "run", "SORP\\hr user", "write")
    assert "\\" not in bold and " " not in bold


def test_sandbox_path_is_windows_style() -> None:
    assert (
        sandbox_path("_sorp_sandbox", "verify_write_test", "canary.txt")
        == "\\_sorp_sandbox\\verify_write_test\\canary.txt"
    )


def test_tracker_deletes_only_tracked_canaries() -> None:
    transport = CleanupTransport(files={"preexisting.txt": b"keep"})
    with CanaryTracker() as tracker:
        transport.write_file("\\sandbox\\own.txt", b"token")
        tracker.track(transport, "\\sandbox\\own.txt")
    assert transport.files == {"preexisting.txt": b"keep"}
    assert tracker.pending == []


def test_cleanup_leaves_nothing_when_write_raises() -> None:
    transport = CleanupTransport()
    path = "\\_sorp_sandbox\\verify_write_test\\sorp-canary-run-hr.user-write"

    with pytest.raises(RuntimeError, match="forced"):
        with CanaryTracker() as tracker:
            transport.write_file(path, b"token")
            tracker.track(transport, path)
            raise RuntimeError("forced failure during verification")

    assert transport.files == {}
    assert transport.deleted == [path]


def test_cleanup_failure_is_reported_when_no_original_exception() -> None:
    transport = CleanupTransport(fail_delete=True)
    with pytest.raises(CleanupError, match="cleanup failed"):
        with CanaryTracker() as tracker:
            tracker.track(transport, "\\sandbox\\canary")
    assert tracker.pending


def test_cleanup_does_not_mask_the_original_exception() -> None:
    transport = CleanupTransport(fail_delete=True)
    with pytest.raises(RuntimeError, match="original"):
        with CanaryTracker() as tracker:
            tracker.track(transport, "\\sandbox\\canary")
            raise RuntimeError("original")
