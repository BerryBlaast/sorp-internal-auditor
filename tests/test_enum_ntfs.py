"""NTFS/path ACL parsing, relative-path derivation, and evidence-gap handling."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from sorp.config import load_policy
from sorp.enumeration.ntfs import (
    NtfsEnumerator,
    NtfsTarget,
    parse_ntfs_payload,
    targets_from_resources,
)
from sorp.enumeration.smb import parse_shares_payload
from sorp.models import Ace

ROOT = Path(__file__).resolve().parents[1]


def _payload(enum_fixture: Callable[[str], str]) -> dict[str, Any]:
    return json.loads(enum_fixture("ntfs_aces.json"))


def test_ntfs_fixture_preserves_orphan_and_inheritance(enum_fixture: Callable[[str], str]) -> None:
    entries = {entry.name + ":" + entry.path: entry for entry in parse_ntfs_payload(
        _payload(enum_fixture), host_id="fs01"
    )}
    it_admin = next(e for k, e in entries.items() if k.startswith("IT_Admin:"))
    orphan = next(a for a in it_admin.ntfs_aces if a.sid.endswith("-1116"))
    assert orphan.resolved is False
    assert orphan.mask == 2032127

    inherited = next(
        a for a in it_admin.ntfs_aces if a.inherited and a.sid == "S-1-5-32-544"
    )
    assert inherited.inheritance == ["CI", "INHERITED", "OI"]

    hr = next(e for k, e in entries.items() if k.startswith("HR_Shared:"))
    admins = next(a for a in hr.ntfs_aces if a.sid.endswith("-512"))
    assert admins.inherited is False


def test_target_relative_path_for_q4() -> None:
    target = NtfsTarget(
        host_id="fs01",
        share="Sales_Shared",
        full_path="C:\\Shares\\Sales\\Q4",
        share_path="C:\\Shares\\Sales",
    )
    assert target.relative == "Q4"
    assert target.id == "fs01:Sales_Shared:Q4"

    root = NtfsTarget(
        host_id="fs01",
        share="Sales_Shared",
        full_path="C:\\Shares\\Sales",
        share_path="C:\\Shares\\Sales",
    )
    assert root.relative == ""
    assert root.id == "fs01:Sales_Shared:root"


def test_targets_include_policy_subpath(enum_fixture: Callable[[str], str]) -> None:
    shares = parse_shares_payload(
        json.loads(enum_fixture("srvsvc_shares.json")), host_id="fs01"
    )
    policy = load_policy(ROOT / "config/policy.yaml")
    targets = targets_from_resources(
        host_id="fs01", shares=shares, resources=policy["resources"]
    )
    assert any(t.share == "Sales_Shared" and t.relative == "Q4" for t in targets)
    assert all(t.acl_style == "ntfs" for t in targets)


class FakeSession:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.calls: list[tuple[str, str]] = []

    def path_sd(self, share: str, path: str = "") -> bytes:
        self.calls.append((share, path))
        if self.fail:
            raise RuntimeError("access denied")
        return b"\x00" * 8


def test_enumerator_reads_and_marks_ok(monkeypatch) -> None:
    monkeypatch.setattr(
        "sorp.enumeration.ntfs.parse_security_descriptor",
        lambda data, source, names=None: [
            Ace(sid="S-1-1-0", name="Everyone", mask=1, source=source)
        ],
    )
    session = FakeSession()
    entries = NtfsEnumerator().enumerate(
        session,
        [NtfsTarget(host_id="fs01", share="Public", full_path="C:\\Shares\\Public", share_path="C:\\Shares\\Public")],
    )
    assert entries[0].acl_status == "ok"
    assert entries[0].ntfs_aces[0].sid == "S-1-1-0"
    assert session.calls == [("Public", "")]


def test_enumerator_marks_unavailable_instead_of_raising(monkeypatch) -> None:
    session = FakeSession(fail=True)
    entries = NtfsEnumerator().enumerate(
        session,
        [NtfsTarget(host_id="fs01", share="Public", full_path="C:\\Shares\\Public")],
    )
    assert entries[0].acl_status == "unavailable"
    assert entries[0].ntfs_aces == []
