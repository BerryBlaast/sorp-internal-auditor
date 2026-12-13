"""Regression and cross-phase integration tests for all audited bug fixes."""

from __future__ import annotations

import inspect
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from sorp.config import Credential, TargetHost, TargetsConfig, load_ini, load_policy, load_targets
from sorp.discovery import signing
from sorp.discovery.parser import parse_nmap_xml
from sorp.discovery.service import DiscoveryService
from sorp.enumeration.identity import LdapIdentitySource, expand_group_sids, sid_to_str
from sorp.enumeration.ntfs import NtfsTarget, targets_from_resources
from sorp.enumeration.service import EnumerationService
from sorp.enumeration.smb import (
    LiveSmbSession,
    merge_share_and_ntfs,
    normalize_share_type,
    parse_security_descriptor,
)
from sorp.models import Ace, Share, Subject
from sorp.perms.calculator import compute_permission, compute_policy_permissions, ops_for_mask
from sorp.perms.resolve import (
    AclRecord,
    ResolvedAcl,
    SubjectIndex,
    build_policy_subjects,
    load_enumeration_artifacts,
    resolve_resource_to_acl,
)
from sorp.runtime import RunContext
from sorp.verify.cleanup import CleanupError
from sorp.verify.engine import VerificationEngine, VerifySettings
from sorp.verify.probes.file import probe_write
from sorp.verify.transport import ImpacketSMBTransport, TransportDenied, TransportError


# ---------------------------------------------------------------------------
# #1: Cross-phase Phase 2 -> Phase 3 integration (ntfs_acl.json ntfs_aces)
# ---------------------------------------------------------------------------


def test_phase2_ntfs_acl_json_is_consumed_by_phase3(
    tmp_path: Path, repo_root: Path
) -> None:
    """EnumerationService writes `ntfs_aces`; Phase 3 must read it, not empty `aces`."""
    targets = load_targets(repo_root / "config" / "targets.yaml")
    lab = load_ini(repo_root / "config" / "lab.ini")
    policy = load_policy(repo_root / "config" / "policy.yaml")
    ctx = RunContext.create(tmp_path, lab_id=targets.lab_id)

    domain_sid = policy["lab_constants"]["domain_sid"]
    hr_user_sid = f"{domain_sid}-1109"
    hr_grp_sid = f"{domain_sid}-1103"

    class FakeIdentitySource:
        def fetch(self, credential: Any) -> dict[str, Any]:
            return {
                "source": "ldap",
                "subjects": [
                    {"id": "hr.user", "sid": hr_user_sid, "name": "Riya Nair", "groups": [hr_grp_sid]},
                ],
                "groups": [
                    {"sid": hr_grp_sid, "name": "GG_HR_Staff", "members": [hr_user_sid]},
                ],
            }

    class FakeSmbSession:
        def list_shares(self) -> list[dict[str, Any]]:
            return [
                {
                    "name": "HR_Shared",
                    "path": r"C:\Shares\HR",
                    "type": 0,
                    "acl_status": "ok",
                    "aces": [{"sid": "S-1-1-0", "mask": 0x1F01FF, "type": "allow"}],
                }
            ]

        def path_sd(self, share: str, path: str = "") -> bytes:
            from impacket.ldap.ldaptypes import ACCESS_ALLOWED_ACE, ACCESS_MASK, ACE, ACL, LDAP_SID, SR_SECURITY_DESCRIPTOR

            sd = SR_SECURITY_DESCRIPTOR()
            sd["Revision"] = b"\x01"
            sd["Sbz1"] = b"\x00"
            sd["Control"] = 0x8004  # SE_SELF_RELATIVE | SE_DACL_PRESENT
            sd["OwnerSid"] = b""
            sd["GroupSid"] = b""
            sd["Sacl"] = b""
            dacl = ACL()
            dacl["AclRevision"] = 2
            dacl["Sbz1"] = 0
            dacl["Sbz2"] = 0
            ace = ACE()
            ace["AceType"] = ACCESS_ALLOWED_ACE.ACE_TYPE
            ace["AceFlags"] = 0
            allowed = ACCESS_ALLOWED_ACE()
            mask = ACCESS_MASK()
            mask["Mask"] = 0x1301BF
            allowed["Mask"] = mask
            sid = LDAP_SID()
            sid.fromCanonical(hr_grp_sid)
            allowed["Sid"] = sid
            ace["Ace"] = allowed
            dacl.aces = [ace]
            sd["Dacl"] = dacl
            return sd.getData()

        def close(self) -> None:
            pass

    creds = {
        "it.admin": Credential("it.admin", r"SORP\it.admin", "pw"),
        "svc_ldap": Credential("svc_ldap", r"SORP\svc_ldap", "pw"),
    }
    discovery = {
        "schema_version": "1.0",
        "lab_id": targets.lab_id,
        "hosts": [
            {
                "id": "fs01",
                "ip": "10.10.20.20",
                "status": "up",
                "services": [{"port": 445, "state": "open"}],
            }
        ],
    }

    EnumerationService(
        targets,
        lab,
        ctx,
        creds,
        policy,
        discovery_payload=discovery,
        smb_session_factory=lambda ip, c: FakeSmbSession(),
        identity_source=FakeIdentitySource(),
    ).run()

    # Verify Phase 2 wrote ntfs_aces (and empty aces)
    raw_ntfs = json.loads((ctx.directory / "enumeration" / "ntfs_acl.json").read_text(encoding="utf-8"))
    assert raw_ntfs["entries"][0]["aces"] == []
    assert len(raw_ntfs["entries"][0]["ntfs_aces"]) == 1

    # Verify Phase 3 loads it and computes non-empty effective_ops
    evidence = load_enumeration_artifacts(ctx.directory / "enumeration")
    result = compute_policy_permissions(policy, evidence)
    assert result["schema_version"] == "1.0"
    hr_perm = next(
        p for p in result["permissions"] if p["subject"] == "hr.user" and p["resource"] == "fs01.hr_shared"
    )
    assert hr_perm["evidence_insufficient"] is False
    assert set(hr_perm["effective_ops"]) == {"list", "read", "write", "delete"}


# ---------------------------------------------------------------------------
# #2 & #22: ImpacketSMBTransport.read_file callback + connect socket cleanup
# ---------------------------------------------------------------------------


def test_impacket_transport_read_file_uses_callback() -> None:
    from impacket.smbconnection import SMBConnection

    sig = inspect.signature(SMBConnection.getFile)
    assert "callback" in sig.parameters

    transport = ImpacketSMBTransport("10.10.20.20", "HR_Shared", Credential("u", r"SORP\u", "pw"))
    fake_conn = MagicMock()

    def _fake_get_file(share: str, path: str, callback: Any) -> None:
        assert share == "HR_Shared"
        assert path == r"\read-canary.txt"
        callback(b"canary-bytes")

    fake_conn.getFile.side_effect = _fake_get_file
    transport._connection = fake_conn

    assert transport.read_file(r"\read-canary.txt") == b"canary-bytes"


def test_impacket_transport_connect_closes_on_tree_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    import impacket.smbconnection as smbconn_mod

    fake_conn = MagicMock()
    fake_conn.connectTree.side_effect = RuntimeError("STATUS_ACCESS_DENIED")
    monkeypatch.setattr(smbconn_mod, "SMBConnection", lambda *a, **k: fake_conn)

    transport = ImpacketSMBTransport("10.10.20.20", "IT_Admin", Credential("u", r"SORP\u", "pw"))
    with pytest.raises(TransportDenied):
        transport.connect()
    fake_conn.close.assert_called_once()


# ---------------------------------------------------------------------------
# #3 & #4 & #12c & #13: SMB path_sd, LPBYTE, NULL DACL, STYPE_SPECIAL
# ---------------------------------------------------------------------------


def test_path_sd_uses_smb2_info_security_and_disconnects_tree() -> None:
    session = LiveSmbSession("10.10.20.20", Credential("u", r"SORP\u", "pw"))
    fake_conn = MagicMock()
    fake_smb_srv = MagicMock()
    fake_conn.connectTree.return_value = 7
    fake_conn.openFile.return_value = b"fid"
    fake_conn.getSMBServer.return_value = fake_smb_srv
    fake_smb_srv.queryInfo.return_value = b"\x01\x00"
    session._connection = fake_conn

    data = session.path_sd("HR_Shared", "Q4")
    assert data == b"\x01\x00"
    _, kwargs = fake_smb_srv.queryInfo.call_args
    assert kwargs["infoType"] == 0x03  # SMB2_0_INFO_SECURITY
    assert kwargs["additionalInformation"] == 0x04  # DACL_SECURITY_INFORMATION
    fake_conn.closeFile.assert_called_once_with(7, b"fid")
    fake_conn.disconnectTree.assert_called_once_with(7)


def test_normalize_share_type_masks_special_flag() -> None:
    assert normalize_share_type(0x80000003) == "ipc"
    assert normalize_share_type(0x80000000) == "disk"
    assert normalize_share_type(0x80000001) == "print"


def test_null_dacl_grants_everyone_full_control() -> None:
    # Minimal 20-byte self-relative SD header: Revision=1, Control=0x8000 (no DACL)
    raw = b"\x01\x00\x00\x80" + b"\x00" * 16
    aces = parse_security_descriptor(raw, source="ntfs")
    assert len(aces) == 1
    assert aces[0].sid == "S-1-1-0"
    assert aces[0].mask == 0x1F01FF
    assert aces[0].access_type == "allow"


def test_merge_share_and_ntfs_does_not_mutate_originals() -> None:
    orig = Share(id="fs01:HR", host_id="fs01", name="HR")
    merged = merge_share_and_ntfs([orig], {"HR": [Ace(sid="S-1-1-0", mask=0x1F01FF)]})
    assert orig.ntfs_aces == []
    assert len(merged[0].ntfs_aces) == 1


# ---------------------------------------------------------------------------
# #5 & #17 & #18 & #25: Discovery signing, exclude_ips, cache, parser
# ---------------------------------------------------------------------------


def test_probe_signing_reads_security_mode_when_isSigningEnabled_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class RealLikeConn:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.manual = kwargs.get("manualNegotiate")
            # Real impacket SMB3 stores the server's negotiate SecurityMode here.
            self._SMBConnection = MagicMock(_Connection={"ServerSecurityMode": 0x01})

        def negotiateSession(self) -> None:
            pass

        def getDialect(self) -> bytes:
            return b"3.1.1"

        def isSigningRequired(self) -> bool:
            # impacket hardcodes True for SMB 3.1.1; the server mode must win.
            return True

        def close(self) -> None:
            pass

    monkeypatch.setattr(signing, "SMBConnection", RealLikeConn)
    result = signing.probe_signing("10.10.20.20")
    assert result.state == "enabled_not_required"


def test_discovery_enforces_exclude_ips(tmp_path: Path, repo_root: Path) -> None:
    lab = load_ini(repo_root / "config" / "lab.ini")
    targets = TargetsConfig(
        lab_id="TEST",
        cidr="10.0.0.0/24",
        hosts=(
            TargetHost(id="gw", hostname="GW", ip="10.0.0.1", enabled=True),
        ),
        ports=(445,),
        exclude_ips=("10.0.0.1",),
        raw={},
    )
    ctx = RunContext.create(tmp_path, lab_id="TEST")
    payload = DiscoveryService(targets, lab, ctx).run()
    assert payload["hosts"] == []
    skipped = json.loads((ctx.directory / "discovery" / "skipped.json").read_text(encoding="utf-8"))
    assert skipped == [{"id": "gw", "hostname": "GW", "ip": "10.0.0.1", "reason": "excluded_ip"}]


def test_parser_preserves_unknown_host_status() -> None:
    xml = '<nmaprun><host><status state="unknown" reason="user-set"/><address addr="10.0.0.5" addrtype="ipv4"/></host></nmaprun>'
    hosts = parse_nmap_xml(xml)
    assert hosts[0].status == "unknown"


# ---------------------------------------------------------------------------
# #8, #15, #19a, #33: Identity BFS, primaryGroupID, NtfsTarget prefix boundary
# ---------------------------------------------------------------------------


def test_expand_group_sids_bfs_finds_shorter_path_within_max_depth() -> None:
    # Seed -> A -> B -> X (depth 3) and Seed -> X (depth 1) -> Y (depth 2).
    # With max_depth=2, DFS visiting A->B->X first would fail to expand X->Y; BFS must find Y.
    parents = {
        "seed": ["X", "A"],
        "A": ["B"],
        "B": ["X"],
        "X": ["Y"],
    }
    found = expand_group_sids(["seed"], parents, max_depth=2)
    assert "Y" in found


def test_sid_to_str_accepts_zero_subauthorities() -> None:
    # Revision=1, SubAuthorityCount=0, Authority=5 -> S-1-5 (8 bytes)
    assert sid_to_str(b"\x01\x00\x00\x00\x00\x00\x00\x05") == "S-1-5"


def test_ldap_search_includes_primary_group_id() -> None:
    src = LdapIdentitySource("10.10.20.20")
    # S-1-5-21-1-2-3-1101
    user_sid_bytes = (
        b"\x01\x05\x00\x00\x00\x00\x00\x05"
        + (21).to_bytes(4, "little")
        + (1).to_bytes(4, "little")
        + (2).to_bytes(4, "little")
        + (3).to_bytes(4, "little")
        + (1101).to_bytes(4, "little")
    )
    fake_conn = MagicMock()
    fake_conn.search.return_value = True
    fake_conn.result = {"controls": {}}
    fake_conn.response = [
        {
            "type": "searchResEntry",
            "dn": "CN=svc_ldap,DC=corp,DC=local",
            "attributes": {
                "sAMAccountName": "svc_ldap",
                "objectSid": user_sid_bytes,
                "displayName": "LDAP Reader",
                "primaryGroupID": 513,
                "objectClass": ["top", "person", "user"],
            },
        }
    ]
    _, users = src._search_directory(fake_conn, MagicMock())
    assert users[0]["groups"] == ["S-1-5-21-1-2-3-513"]


def test_ntfs_target_relative_rejects_prefix_collision() -> None:
    target = NtfsTarget(
        host_id="fs01",
        share="Sales",
        full_path=r"C:\Shares\Sales_Archive",
        share_path=r"C:\Shares\Sales",
    )
    assert target.relative == ""


def test_targets_from_resources_skips_ipc_shares() -> None:
    shares = [
        Share(id="fs01:IPC$", host_id="fs01", name="IPC$", share_type="ipc"),
        Share(id="fs01:HR", host_id="fs01", name="HR", path=r"C:\Shares\HR", share_type="disk"),
    ]
    targets = targets_from_resources(host_id="fs01", shares=shares, resources=[])
    assert [t.share for t in targets] == ["HR"]


# ---------------------------------------------------------------------------
# #12a-b, #20, #30: IO ACEs, generic masks, case-insensitive resolve
# ---------------------------------------------------------------------------


def test_perms_skips_inherit_only_and_handles_generic_masks() -> None:
    assert ops_for_mask(0x10000000) == {"list", "read", "write", "delete", "manage"}
    assert ops_for_mask(0x80000000) == {"list", "read"}
    assert ops_for_mask(0x00020000) == set()  # READ_CONTROL alone is not file content read

    subj = Subject(id="u", sid="S-1-5-21-1-2-3-1001", groups=["S-1-5-21-1-2-3-513"])
    index = SubjectIndex.build([subj])
    resolved = ResolvedAcl(
        resource_id="fs01.test",
        host_id="fs01",
        kind="smb_share",
        share=AclRecord(
            host_id="fs01",
            name="Test",
            aces=[Ace(sid="S-1-1-0", mask=0x1F01FF)],
            kind="share",
        ),
        ntfs=AclRecord(
            host_id="fs01",
            name="Test",
            path=r"D:\Test",
            aces=[Ace(sid="S-1-1-0", mask=0x1F01FF, inheritance=["CI", "IO", "OI"])],
            kind="ntfs",
        ),
        status="ok",
    )
    perm = compute_permission(subj, resolved, index=index)
    assert perm.effective_ops == []  # IO ACE does not apply to directory itself


def test_case_insensitive_subject_and_share_resolution() -> None:
    policy = {
        "subjects": [{"id": "hr.user", "role": "staff"}],
        "resources": [{"id": "fs01.hr", "host": "fs01", "kind": "smb_share", "share": "HR_Shared", "path": r"D:\HR"}],
    }
    identities = [Subject(id="HR.User", sid="S-1-5-21-1-2-3-1101", groups=["S-1-5-21-1-2-3-513"])]
    built = build_policy_subjects(policy, identities)
    assert built[0].id == "hr.user"
    assert built[0].resolved is True

    resolved = resolve_resource_to_acl(
        policy["resources"][0],
        shares=[AclRecord(host_id="fs01", name="hr_shared", path=r"D:\HR", kind="share")],
        ntfs=[AclRecord(host_id="fs01", name="hr_shared", path=r"D:\HR", kind="ntfs")],
        printers=[],
    )
    assert resolved.computable is True


# ---------------------------------------------------------------------------
# #6, #10, #16: Subpath probes, write-allowed/read-denied cleanup, error!=mismatch
# ---------------------------------------------------------------------------


def test_verify_sales_q4_probes_subpath_for_all_ops(tmp_path: Path, repo_root: Path) -> None:
    policy = load_policy(repo_root / "config" / "policy.yaml")
    recorded: dict[str, list[str]] = {"list": [], "read": [], "write": [], "delete": []}

    class RecordingTransport:
        def connect(self) -> None:
            pass

        def list_path(self, path: str = "") -> list[str]:
            recorded["list"].append(path)
            return []

        def read_file(self, path: str) -> bytes:
            recorded["read"].append(path)
            return b"SORP-CANARY|run|sales.user|fs01.sales_q4"

        def write_file(self, path: str, data: bytes) -> None:
            recorded["write"].append(path)

        def delete_file(self, path: str) -> None:
            recorded["delete"].append(path)

        def close(self) -> None:
            pass

    engine = VerificationEngine(
        policy=policy,
        permissions=[
            {
                "subject": "sales.user",
                "resource": "fs01.sales_q4",
                "effective_ops": ["list", "read", "write", "delete"],
                "evidence_insufficient": False,
            }
        ],
        credentials={"sales.user": Credential("sales.user", r"SORP\sales.user", "pw")},
        transport_factory=lambda host, share, cred: RecordingTransport(),
        run_dir=tmp_path,
        settings=VerifySettings(run_id="run"),
    )
    engine.run()

    assert recorded["list"] == ["Q4"]
    assert recorded["read"][0] == r"\Q4\read-canary.txt"
    assert all(p.startswith(r"\Q4\_sorp_sandbox\verify_write_test\sorp-canary-") for p in recorded["write"])
    assert all(p.startswith(r"\Q4\_sorp_sandbox\verify_write_test\sorp-canary-") for p in recorded["delete"])


def test_probe_write_tracks_canary_even_when_readback_denied(tmp_path: Path, repo_root: Path) -> None:
    policy = load_policy(repo_root / "config" / "policy.yaml")
    deleted: list[str] = []

    class WriteOnlyTransport:
        def connect(self) -> None:
            pass

        def list_path(self, path: str = "") -> list[str]:
            raise TransportDenied("denied")

        def read_file(self, path: str) -> bytes:
            raise TransportDenied("read denied")

        def write_file(self, path: str, data: bytes) -> None:
            pass

        def delete_file(self, path: str) -> None:
            deleted.append(path)

        def close(self) -> None:
            pass

    engine = VerificationEngine(
        policy=policy,
        permissions=[
            {
                "subject": "hr.user",
                "resource": "fs01.hr_shared",
                "effective_ops": ["write"],
                "evidence_insufficient": False,
            }
        ],
        credentials={"hr.user": Credential("hr.user", r"SORP\hr.user", "pw")},
        transport_factory=lambda host, share, cred: WriteOnlyTransport(),
        run_dir=tmp_path,
        settings=VerifySettings(run_id="run"),
    )
    engine.run()
    # Both write and delete probes wrote a canary and then got readback-denied;
    # strict cleanup must have deleted both canaries.
    assert len(deleted) == 2


def test_verify_transport_error_is_not_counted_as_policy_mismatch(
    tmp_path: Path, repo_root: Path
) -> None:
    policy = load_policy(repo_root / "config" / "policy.yaml")

    class BrokenTransport:
        def connect(self) -> None:
            raise TransportError("connection timed out")

        def close(self) -> None:
            pass

    engine = VerificationEngine(
        policy=policy,
        permissions=[
            {
                "subject": "hr.user",
                "resource": "fs01.hr_shared",
                "effective_ops": ["list", "read"],
                "evidence_insufficient": False,
            }
        ],
        credentials={"hr.user": Credential("hr.user", r"SORP\hr.user", "pw")},
        transport_factory=lambda host, share, cred: BrokenTransport(),
        run_dir=tmp_path,
        settings=VerifySettings(run_id="run"),
    )
    result = engine.run()
    assert result.summary["counts"]["error"] == 4
    assert result.summary["counts"]["mismatch"] == 0
    assert result.summary["mismatches"] == []
