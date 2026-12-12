"""End-to-end discovery against recorded nmap XML (no binary, no network)."""

from __future__ import annotations

import configparser
import json
import subprocess
from pathlib import Path
from typing import Callable

import pytest

from sorp.config import TargetHost, TargetsConfig
from sorp.discovery.service import DiscoveryService
from sorp.discovery.signing import SigningProbeResult
from sorp.runtime import RunContext

ROOT = Path(__file__).resolve().parents[1]


def make_lab() -> configparser.ConfigParser:
    lab = configparser.ConfigParser(interpolation=None)
    lab.read_dict(
        {
            "discovery": {
                "nmap": "nmap",
                "timing": "-T3",
                "host_timeout_s": "5",
                "cache_ttl_s": "3600",
            }
        }
    )
    return lab


def make_targets(hosts: list[TargetHost]) -> TargetsConfig:
    return TargetsConfig(
        lab_id="SORP-LAB-2026",
        cidr="10.10.20.0/24",
        hosts=tuple(hosts),
        ports=(135, 139, 445, 631),
        exclude_ips=(),
        raw={},
    )


class FakeRunner:
    """Returns canned XML per invocation kind and records every argv."""

    def __init__(self, version: str, sweep: str, scan: str) -> None:
        self.version = version
        self.sweep = sweep
        self.scan = scan
        self.calls: list[list[str]] = []

    def __call__(self, argv, **kwargs):
        self.calls.append([str(a) for a in argv])
        if "--version" in argv:
            stdout = self.version
        elif "-sn" in argv:
            stdout = self.sweep
        else:
            stdout = self.scan
        return subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr="")


def no_probe(ip: str, timeout: float = 5.0) -> SigningProbeResult:  # pragma: no cover - guard
    raise AssertionError(f"unexpected signing probe for {ip}")


def make_service(tmp_path: Path, targets: TargetsConfig, runner: FakeRunner, **kwargs):
    ctx = RunContext.create(tmp_path / "runs", lab_id=targets.lab_id)
    service = DiscoveryService(
        targets,
        make_lab(),
        ctx,
        runner=runner,
        signer=kwargs.pop("signer", no_probe),
        privileged=False,
        cache_root=tmp_path / "cache",
        **kwargs,
    )
    return service, ctx


def test_fs01_signing_populated_and_skipped_logged(
    tmp_path: Path, nmap_fixture: Callable[[str], str]
) -> None:
    targets = make_targets(
        [
            TargetHost(id="fs01", hostname="FS01", ip="10.10.20.20"),
            TargetHost(id="nas01", hostname="NAS01", ip="10.10.20.30", enabled=False),
        ]
    )
    runner = FakeRunner(
        "Nmap version 7.94",
        nmap_fixture("windows_fs01.xml"),
        nmap_fixture("windows_fs01.xml"),
    )
    service, ctx = make_service(tmp_path, targets, runner)
    payload = service.run()

    fs01 = next(h for h in payload["hosts"] if h["id"] == "fs01")
    smb = next(
        s for s in fs01["services"] if s["service_class"] == "smb" and s["port"] == 445
    )
    assert smb["smb_signing"] == "enabled_not_required"  # F3
    assert fs01["status"] == "up"
    assert fs01["discovery_method"] == "icmp"

    skipped = json.loads((ctx.directory / "discovery/skipped.json").read_text())
    assert [s["id"] for s in skipped] == ["nas01"]
    assert skipped[0]["reason"] == "enabled=false"


def test_pn_with_zero_ports_is_unknown(
    tmp_path: Path, nmap_fixture: Callable[[str], str]
) -> None:
    targets = make_targets([TargetHost(id="lnx01", hostname="LNX01", ip="10.10.20.21")])
    runner = FakeRunner(
        "Nmap version 7.94",
        nmap_fixture("empty.xml"),
        nmap_fixture("icmp_blocked.xml"),
    )
    service, _ = make_service(tmp_path, targets, runner)
    payload = service.run()

    host = payload["hosts"][0]
    assert host["discovery_method"] == "tcp-pn"
    assert host["reachable_ports"] == 0
    assert host["status"] == "unknown"  # A32: no phantom "up"


def test_cached_rerun_is_byte_identical(
    tmp_path: Path, nmap_fixture: Callable[[str], str]
) -> None:
    targets = make_targets([TargetHost(id="fs01", hostname="FS01", ip="10.10.20.20")])
    runner = FakeRunner(
        "Nmap version 7.94",
        nmap_fixture("windows_fs01.xml"),
        nmap_fixture("windows_fs01.xml"),
    )

    service1, ctx1 = make_service(tmp_path, targets, runner)
    service1.run()
    first = (ctx1.directory / "discovery/hosts.json").read_bytes()
    assert ctx1.meta["cache"] == "miss"
    assert len(runner.calls) == 3  # version + sweep + scan

    service2, ctx2 = make_service(tmp_path, targets, runner)
    service2.run()
    second = (ctx2.directory / "discovery/hosts.json").read_bytes()

    assert first == second
    assert ctx2.meta["cache"] == "hit"
    assert ctx2.meta["cache_source"] == ctx1.run_id
    assert len(runner.calls) == 4  # only the version probe ran again


def test_fresh_bypasses_cache(tmp_path: Path, nmap_fixture: Callable[[str], str]) -> None:
    targets = make_targets([TargetHost(id="fs01", hostname="FS01", ip="10.10.20.20")])
    runner = FakeRunner(
        "Nmap version 7.94",
        nmap_fixture("windows_fs01.xml"),
        nmap_fixture("windows_fs01.xml"),
    )
    make_service(tmp_path, targets, runner)[0].run()
    calls_after_first = len(runner.calls)

    service, ctx = make_service(tmp_path, targets, runner, fresh=True)
    service.run()
    assert ctx.meta["cache"] == "miss"
    assert len(runner.calls) > calls_after_first + 1


def test_all_disabled_writes_empty_inventory(tmp_path: Path) -> None:
    targets = make_targets(
        [TargetHost(id="nas01", hostname="NAS01", ip="10.10.20.30", enabled=False)]
    )
    runner = FakeRunner("Nmap version 7.94", "", "")
    service, ctx = make_service(tmp_path, targets, runner)
    payload = service.run()

    assert payload["hosts"] == []
    assert (ctx.directory / "discovery/hosts.json").exists()
    assert runner.calls == []
