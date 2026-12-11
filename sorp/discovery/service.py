"""Discovery orchestrator.

Flow: scope filter → ``-sn`` sweep → ``-Pn`` port scan → classify → signing probe →
deterministic artifacts. Unauthenticated only; nothing here reads a credential.
"""

from __future__ import annotations

import configparser
import logging
import time
from pathlib import Path
from typing import Any, Callable, Sequence

from sorp import runtime
from sorp.config import TargetHost, TargetsConfig
from sorp.discovery import cache as cache_mod
from sorp.discovery import nmap_runner, signing
from sorp.discovery.nmap_runner import NmapError
from sorp.discovery.parser import NmapParseError, parse_nmap_xml
from sorp.models import Host, SkippedHost

LOGGER = logging.getLogger(__name__)


class DiscoveryService:
    """Run one unauthenticated discovery pass against the enabled targets."""

    def __init__(
        self,
        targets: TargetsConfig,
        lab: configparser.ConfigParser,
        ctx: runtime.RunContext,
        *,
        runner: nmap_runner.Runner | None = None,
        signer: Callable[..., signing.SigningProbeResult] | None = None,
        privileged: bool | None = None,
        fresh: bool = False,
        cache_root: str | Path | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.targets = targets
        self.lab = lab
        self.ctx = ctx
        self.runner = runner
        self.signer = signer or signing.probe_signing
        self.privileged = nmap_runner.is_privileged() if privileged is None else privileged
        self.fresh = fresh
        self.clock = clock

        self.binary = lab.get("discovery", "nmap", fallback="nmap")
        self.timing = lab.get("discovery", "timing", fallback="-T3")
        self.timeout = lab.getint("discovery", "host_timeout_s", fallback=120)
        ttl = lab.getint("discovery", "cache_ttl_s", fallback=86400)
        root = Path(cache_root) if cache_root is not None else Path(ctx.root) / "_cache"
        self.cache = cache_mod.DiscoveryCache(root=root, ttl_s=ttl, clock=clock)

    # -- public --------------------------------------------------------------
    def run(self) -> dict[str, Any]:
        excluded = set(self.targets.exclude_ips)
        enabled = [h for h in self.targets.enabled_hosts if h.ip not in excluded]
        skipped = [
            SkippedHost(id=h.id, hostname=h.hostname, ip=h.ip, reason="enabled=false")
            for h in self.targets.disabled_hosts
        ]
        skipped.extend(
            SkippedHost(id=h.id, hostname=h.hostname, ip=h.ip, reason="excluded_ip")
            for h in self.targets.enabled_hosts
            if h.ip in excluded
        )
        skipped.sort(key=lambda s: s.id)
        self.ctx.write_json("discovery/skipped.json", [s.to_dict() for s in skipped])
        self.ctx.meta["skipped"] = len(skipped)
        for host in skipped:
            LOGGER.info("skip %s (%s): %s", host.id, host.ip, host.reason)

        if not enabled:
            LOGGER.warning("no enabled targets; writing empty inventory")
            empty = {"schema_version": "1.0", "lab_id": self.targets.lab_id, "hosts": []}
            self.ctx.write_json("discovery/hosts.json", empty)
            return self._finish([], cache_state="miss", payload=empty)

        key = self._cache_key(enabled)
        if not self.fresh:
            payload, source = self.cache.get(key)
            if payload is not None:
                LOGGER.info("cache hit for %s (source run %s)", key[:12], source)
                self.ctx.record_cmd(["cache", key])
                self.ctx.write_json("discovery/hosts.json", payload)
                return self._finish(
                    payload.get("hosts", []),
                    cache_state="hit",
                    cache_source=source,
                    payload=payload,
                )

        ips = sorted({h.ip for h in enabled})
        sweep_hosts = self._sweep(ips)
        scan_hosts = self._scan(ips)

        hosts: list[Host] = []
        for target in sorted(enabled, key=lambda h: h.id):
            hosts.append(self._merge_target(target, sweep_hosts.get(target.ip), scan_hosts.get(target.ip)))

        payload = {
            "schema_version": "1.0",
            "lab_id": self.targets.lab_id,
            "hosts": [h.to_dict() for h in hosts],
        }
        self.ctx.write_json("discovery/hosts.json", payload)
        self.cache.put(key, payload, source_run_id=self.ctx.run_id)
        return self._finish(hosts, cache_state="miss", payload=payload)

    # -- stages --------------------------------------------------------------
    def _sweep(self, ips: Sequence[str]) -> dict[str, Host]:
        argv = nmap_runner.build_sweep_argv(ips, binary=self.binary, timing=self.timing)
        self.ctx.record_cmd(argv)
        result = nmap_runner.run(argv, runner=self.runner, timeout=self.timeout)
        self.ctx.write_text("discovery/raw/01-sweep.xml", result.xml)
        try:
            hosts = parse_nmap_xml(result.xml)
        except NmapParseError as exc:
            LOGGER.error("sweep XML parse failed: %s", exc)
            hosts = []
        return {h.ip: h for h in hosts}

    def _scan(self, ips: Sequence[str]) -> dict[str, Host]:
        argv = nmap_runner.build_scan_argv(
            ips,
            self.targets.ports,
            binary=self.binary,
            timing=self.timing,
            privileged=self.privileged,
        )
        self.ctx.record_cmd(argv)
        result = nmap_runner.run(argv, runner=self.runner, timeout=self.timeout)
        self.ctx.write_text("discovery/raw/02-scan.xml", result.xml)
        try:
            hosts = parse_nmap_xml(result.xml)
        except NmapParseError as exc:
            LOGGER.error("scan XML parse failed: %s", exc)
            hosts = []
        return {h.ip: h for h in hosts}

    def _merge_target(
        self, target: TargetHost, sweep: Host | None, scanned: Host | None
    ) -> Host:
        host = Host(
            id=target.id,
            hostname=target.hostname,
            ip=target.ip,
            os=target.os,
            roles=list(target.roles),
            tags=list(target.tags),
            identity_backend=target.identity_backend,
            share_host=target.share_host,
        )
        if scanned is not None:
            for service in scanned.services:
                service.host_id = target.id
                host.add_service(service)
            host.os = target.os if target.os and target.os != "unknown" else scanned.os

        if sweep is not None and sweep.status == "up":
            method = "arp" if sweep.discovery_method == "arp" else "icmp"
            status = "up"
        elif scanned is not None:
            method = "syn-pn" if self.privileged else "tcp-pn"
            status = "up" if host.reachable_ports > 0 else "unknown"
        else:
            method = "unreachable"
            status = "unknown"

        host.discovery_method = method
        host.status = status
        if method.endswith("-pn") and host.reachable_ports == 0:
            host.status = "unknown"  # A32: never emit a phantom "up"

        self._probe_signing(host)
        return host

    def _probe_signing(self, host: Host) -> None:
        for service in host.services:
            if service.service_class != "smb" or service.port != 445:
                continue  # SMB2/3 negotiate only; 139 is SMB1 and not probeable this way
            if service.smb_signing not in (None, "unknown"):
                continue
            result = self.signer(host.ip, timeout=5.0)
            service.smb_signing = result.state
            service.signing_source = result.source
            if result.state == "unknown":
                LOGGER.warning("signing unknown for %s (%s)", host.id, result.detail or result.source)

    # -- helpers -------------------------------------------------------------
    def _cache_key(self, enabled: Sequence[TargetHost]) -> str:
        version = self._nmap_version()
        fingerprint = cache_mod.fingerprint_targets(
            [
                (
                    h.id,
                    h.ip,
                    h.hostname,
                    h.os,
                    tuple(sorted(h.roles)),
                    tuple(sorted(h.tags)),
                    h.identity_backend,
                    h.share_host,
                )
                for h in enabled
            ]
        )
        flags = [
            nmap_runner.scan_type(self.privileged),
            "-Pn",
            self.timing,
            nmap_runner.SIGNING_SCRIPT or "",
        ]
        return cache_mod.compute_key(
            targets_fingerprint=fingerprint,
            ports=self.targets.ports,
            nmap_args=flags,
            nmap_version=version,
        )

    def _nmap_version(self) -> str:
        argv = nmap_runner.build_version_argv(binary=self.binary)
        self.ctx.record_cmd(argv)
        try:
            result = nmap_runner.run(argv, runner=self.runner, timeout=10)
        except NmapError as exc:
            LOGGER.warning("could not read nmap version: %s", exc)
            return "unknown"
        first = (result.xml or "").strip().splitlines()
        return first[0].strip() if first else "unknown"

    def _finish(
        self,
        hosts: Sequence[Host | dict[str, Any]],
        *,
        cache_state: str,
        cache_source: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if payload is None:
            payload = {
                "schema_version": "1.0",
                "lab_id": self.targets.lab_id,
                "hosts": [h.to_dict() if isinstance(h, Host) else h for h in hosts],
            }
        self.ctx.meta["cache"] = cache_state
        self.ctx.meta["cache_source"] = cache_source
        self.ctx.meta["hosts"] = len(payload.get("hosts", []))
        self.ctx.meta["services"] = sum(
            len(h.get("services", [])) for h in payload.get("hosts", []) if isinstance(h, dict)
        )
        self.ctx.finalize()
        return payload
