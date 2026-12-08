"""Core data models shared by every SORP phase.

Only the fields needed by discovery are defined here; later phases extend these
dataclasses (share ACLs, ACEs, observations) without changing the JSON contract.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

#: Allowed SMB signing states. ``unknown`` is a first-class value and always means
#: "evidence missing", never "signing is fine".
SIGNING_STATES: tuple[str, ...] = ("required", "enabled_not_required", "disabled", "unknown")

#: Host reachability methods recorded by discovery (A32).
DISCOVERY_METHODS: tuple[str, ...] = ("arp", "icmp", "tcp-pn", "syn-pn", "unreachable")

#: Host states (A32). ``unknown`` replaces the old phantom "up".
HOST_STATES: tuple[str, ...] = ("up", "down", "unknown")


@dataclass
class Service:
    """A single discovered network service on a host."""

    host_id: str
    port: int
    proto: str = "tcp"
    name: str = ""
    product: str = ""
    version: str = ""
    state: str = "open"
    service_class: str = "other"
    smb_signing: str | None = None
    signing_source: str | None = None
    scripts: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return a deterministic, JSON-safe representation."""
        return {
            "host_id": self.host_id,
            "port": self.port,
            "proto": self.proto,
            "name": self.name,
            "product": self.product,
            "version": self.version,
            "state": self.state,
            "service_class": self.service_class,
            "smb_signing": self.smb_signing,
            "signing_source": self.signing_source,
            "scripts": {k: self.scripts[k] for k in sorted(self.scripts)},
        }


@dataclass
class Host:
    """A discovered host with its services."""

    id: str
    hostname: str
    ip: str
    os: str = "unknown"
    roles: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    status: str = "unknown"
    discovery_method: str = "unreachable"
    reachable_ports: int = 0
    identity_backend: str = "none"
    share_host: bool = False
    services: list[Service] = field(default_factory=list)

    @property
    def is_up(self) -> bool:
        return self.status == "up"

    def add_service(self, service: Service) -> None:
        self.services.append(service)
        self.reachable_ports = sum(1 for s in self.services if s.state == "open")

    def to_dict(self) -> dict[str, Any]:
        """Return a deterministic, JSON-safe representation.

        Sorting here (not only at the writer) guarantees byte-identical reruns even
        when nmap emits hosts or ports in a different order (R2).
        """
        services = sorted(self.services, key=lambda s: (s.port, s.proto, s.name))
        return {
            "id": self.id,
            "hostname": self.hostname,
            "ip": self.ip,
            "os": self.os,
            "roles": sorted(self.roles),
            "tags": sorted(self.tags),
            "status": self.status,
            "discovery_method": self.discovery_method,
            "reachable_ports": self.reachable_ports,
            "identity_backend": self.identity_backend,
            "share_host": self.share_host,
            "services": [s.to_dict() for s in services],
        }


@dataclass
class SkippedHost:
    """A target intentionally not scanned (``enabled: false``)."""

    id: str
    hostname: str
    ip: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "hostname": self.hostname,
            "ip": self.ip,
            "reason": self.reason,
        }
