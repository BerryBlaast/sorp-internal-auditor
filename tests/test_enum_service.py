"""End-to-end enumeration with fake transports (no network, no impacket)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from sorp.config import Credential, TargetHost, TargetsConfig, load_ini, load_policy
from sorp.enumeration import EnumerationService
from sorp.models import Ace, HttpObservation
from sorp.runtime import RunContext

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "Sup3rSecret!DoNotLog"


def make_targets() -> TargetsConfig:
    hosts = [
        TargetHost(
            id="fs01",
            hostname="FS01",
            ip="10.10.20.20",
            roles=("file_server", "print_server", "smb"),
            share_host=True,
            acl_style="ntfs",
        ),
        TargetHost(
            id="lnx01",
            hostname="LNX01",
            ip="10.10.20.21",
            roles=("samba_member", "cups"),
            share_host=True,
            acl_style="posix",
        ),
        TargetHost(
            id="mfp01",
            hostname="MFP01",
            ip="10.10.20.60",
            roles=("printer_device",),
        ),
        TargetHost(
            id="nas01",
            hostname="NAS01",
            ip="10.10.20.30",
            roles=("nfs_server",),
            enabled=False,
        ),
    ]
    return TargetsConfig(
        lab_id="SORP-LAB-2026",
        cidr="10.10.20.0/24",
        hosts=tuple(hosts),
        ports=(80, 139, 445, 631, 9100),
        exclude_ips=(),
        raw={},
    )


def discovery_payload() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "lab_id": "SORP-LAB-2026",
        "hosts": [
            {
                "id": "fs01",
                "ip": "10.10.20.20",
                "status": "up",
                "services": [
                    {"port": 139, "state": "open"},
                    {"port": 445, "state": "open"},
                ],
            },
            {
                "id": "lnx01",
                "ip": "10.10.20.21",
                "status": "up",
                "services": [
                    {"port": 445, "state": "open"},
                    {"port": 631, "state": "open"},
                ],
            },
            {
                "id": "mfp01",
                "ip": "10.10.20.60",
                "status": "up",
                "services": [
                    {"port": 80, "state": "open"},
                    {"port": 631, "state": "open"},
                    {"port": 9100, "state": "open"},
                ],
            },
            {"id": "nas01", "ip": "10.10.20.30", "status": "unknown", "services": []},
        ],
    }


SAMBA_SHARES = [
    {
        "name": "sales_drop",
        "path": "/srv/samba/sales_drop",
        "remark": "",
        "type": "disk",
        "acl_status": "ok",
        "aces": [{"sid": "S-1-5-11", "name": "Authenticated Users", "mask": 7, "type": "allow"}],
    },
    {
        "name": "finance_archive",
        "path": "/srv/samba/finance_archive",
        "remark": "",
        "type": "disk",
        "acl_status": "ok",
        "aces": [{"sid": "S-1-1-0", "name": "Everyone", "mask": 7, "type": "allow"}],
    },
    {
        "name": "public",
        "path": "/srv/samba/public",
        "remark": "",
        "type": "disk",
        "acl_status": "ok",
        "aces": [{"sid": "S-1-1-0", "name": "Everyone", "mask": 1, "type": "allow"}],
    },
]


class FakeSession:
    def __init__(self, ip: str, fs01_payload: dict[str, Any]) -> None:
        self.ip = ip
        self.fs01_payload = fs01_payload
        self.closed = False

    def list_shares(self) -> list[dict[str, Any]]:
        if self.ip == "10.10.20.20":
            return self.fs01_payload["shares"]
        if self.ip == "10.10.20.21":
            return SAMBA_SHARES
        return []

    def path_sd(self, share: str, path: str = "") -> bytes:
        return b"\x00" * 16

    def close(self) -> None:
        self.closed = True


class FakeIdentity:
    def __init__(self, payload: dict[str, Any]) -> None:
        self.payload = payload

    def fetch(self, credential: Any) -> dict[str, Any]:
        return self.payload


class FailingIdentity:
    def fetch(self, credential: Any) -> dict[str, Any]:
        raise RuntimeError("ldap unreachable")


class FakePrinterReader:
    def read(self, session: Any, queue: str) -> list[Ace]:
        if queue == "FIN-Printer-01":
            raise RuntimeError("rprn SD unavailable")
        return [Ace(sid="S-1-1-0", name="Everyone", mask=983052, source="rprn")]


def fake_http(host: str, port: int, path: str, timeout: float) -> HttpObservation:
    status = 200
    if host == "10.10.20.60" and path == "/admin/":
        status = 401
    return HttpObservation(
        host_id={"10.10.20.21": "lnx01", "10.10.20.60": "mfp01"}.get(host, host),
        url=f"http://{host}:{port}{path}",
        path=path,
        status=status,
        authenticated=False,
        body_head="<html><title>SORP</title></html>",
        title="SORP",
    )


def credentials() -> dict[str, Credential]:
    return {
        "it.admin": Credential("it.admin", "SORP\\it.admin", PASSWORD),
        "svc_ldap": Credential("svc_ldap", "SORP\\svc_ldap", PASSWORD, read_only=True),
    }


def make_service(
    tmp_path: Path,
    enum_fixture: Callable[[str], str],
    **kwargs: Any,
) -> tuple[EnumerationService, RunContext]:
    targets = make_targets()
    lab = load_ini(ROOT / "config/lab.ini")
    policy = load_policy(ROOT / "config/policy.yaml")
    ctx = RunContext.create(tmp_path / "runs", lab_id=targets.lab_id)
    fs01_payload = json.loads(enum_fixture("srvsvc_shares.json"))
    identity_payload = json.loads(enum_fixture("ldap_groups.json"))
    identity_source = kwargs.pop("identity_source", FakeIdentity(identity_payload))
    service = EnumerationService(
        targets,
        lab,
        ctx,
        credentials(),
        policy,
        discovery_payload=discovery_payload(),
        smb_session_factory=lambda ip, cred: FakeSession(ip, fs01_payload),
        identity_source=identity_source,
        printer_acl_reader=FakePrinterReader(),
        http_fetcher=fake_http,
        nfs_text=enum_fixture("nfs_exports.txt"),
        enumerator_subject="it.admin",
        **kwargs,
    )
    return service, ctx


def test_service_writes_five_artifacts_and_summary(
    tmp_path: Path, enum_fixture: Callable[[str], str], monkeypatch
) -> None:
    monkeypatch.setattr(
        "sorp.enumeration.ntfs.parse_security_descriptor",
        lambda data, source, names=None: [
            Ace(sid="S-1-1-0", name="Everyone", mask=1, source=source)
        ],
    )
    service, ctx = make_service(tmp_path, enum_fixture)
    summary = service.run()

    for name in (
        "smb_shares.json",
        "ntfs_acl.json",
        "identities.json",
        "printers.json",
        "nfs_exports.json",
        "summary.json",
    ):
        assert (ctx.directory / "enumeration" / name).exists()

    counts = summary["counts"]
    assert counts["shares"] == 9  # 6 Windows + 3 Samba
    assert counts["ntfs_entries"] > 0
    assert counts["subjects"] > 0
    assert counts["printers"] == 2
    assert counts["print_interfaces"] == 6  # fs01 445; lnx01 445/631; mfp01 80/631/9100
    assert counts["http_admin_responses"] == 3  # mfp / + /admin/, lnx /admin/
    assert counts["nfs_exports"] == 3

    assert summary["effective_permissions_computed"] == 0
    assert all(
        gap["kind"] == "printer_acl" and "FIN" in gap["id"]
        for gap in summary["evidence_gaps"]
    )


def test_artifacts_are_deterministic_and_redact_passwords(
    tmp_path: Path, enum_fixture: Callable[[str], str], monkeypatch
) -> None:
    monkeypatch.setattr(
        "sorp.enumeration.ntfs.parse_security_descriptor",
        lambda data, source, names=None: [Ace(sid="S-1-1-0", mask=1, source=source)],
    )
    service1, ctx1 = make_service(tmp_path / "a", enum_fixture)
    service1.run()
    service2, ctx2 = make_service(tmp_path / "b", enum_fixture)
    service2.run()

    names = [
        "smb_shares.json",
        "ntfs_acl.json",
        "identities.json",
        "printers.json",
        "nfs_exports.json",
        "summary.json",
    ]
    for name in names:
        first = (ctx1.directory / "enumeration" / name).read_text(encoding="utf-8")
        second = (ctx2.directory / "enumeration" / name).read_text(encoding="utf-8")
        assert first == second
        assert PASSWORD not in first


def test_artifacts_carry_enumerator_subject(
    tmp_path: Path, enum_fixture: Callable[[str], str], monkeypatch
) -> None:
    monkeypatch.setattr(
        "sorp.enumeration.ntfs.parse_security_descriptor",
        lambda data, source, names=None: [],
    )
    service, ctx = make_service(tmp_path, enum_fixture)
    service.run()
    for name in (
        "smb_shares.json",
        "ntfs_acl.json",
        "identities.json",
        "printers.json",
        "nfs_exports.json",
        "summary.json",
    ):
        payload = json.loads((ctx.directory / "enumeration" / name).read_text())
        assert payload["enumerator_subject"] == "it.admin"


def test_identity_fallback_uses_second_source(
    tmp_path: Path, enum_fixture: Callable[[str], str], monkeypatch
) -> None:
    monkeypatch.setattr(
        "sorp.enumeration.ntfs.parse_security_descriptor",
        lambda data, source, names=None: [],
    )
    payload = json.loads(enum_fixture("ldap_groups.json"))
    service, ctx = make_service(
        tmp_path,
        enum_fixture,
        identity_source=[FailingIdentity(), FakeIdentity(payload)],
    )
    summary = service.run()
    assert summary["counts"]["subjects"] > 0
    assert any(error["stage"] == "identity" for error in summary["errors"])

    identities = json.loads((ctx.directory / "enumeration" / "identities.json").read_text())
    sales = next(s for s in identities["subjects"] if s["id"] == "sales.user")
    assert "S-1-5-21-1664528473-1905383713-4079965525-1107" in sales["groups"]
