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


# ---------------------------------------------------------------------------
# Phase 2 — enumeration models
# ---------------------------------------------------------------------------

#: ACE access types as they appear in Windows security descriptors.
ACE_TYPES: tuple[str, ...] = ("allow", "deny", "audit")


@dataclass
class Ace:
    """One access-control entry from a share or NTFS security descriptor.

    ``sid`` is always preserved, even when the name cannot be resolved. An unresolved
    SID is evidence (MC-04), not a reason to drop the ACE.
    """

    sid: str
    name: str = ""
    mask: int = 0
    access_type: str = "allow"
    inherited: bool = False
    inheritance: list[str] = field(default_factory=list)
    resolved: bool = True
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "sid": self.sid,
            "name": self.name,
            "mask": self.mask,
            "access_type": self.access_type,
            "inherited": self.inherited,
            "inheritance": sorted(self.inheritance),
            "resolved": self.resolved,
            "source": self.source,
        }


@dataclass
class Share:
    """A discovered SMB share with its share-level and NTFS ACEs."""

    id: str
    host_id: str
    name: str
    path: str = ""
    remark: str = ""
    share_type: str = "disk"
    acl_status: str = "ok"
    aces: list[Ace] = field(default_factory=list)
    ntfs_aces: list[Ace] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "host_id": self.host_id,
            "name": self.name,
            "path": self.path,
            "remark": self.remark,
            "share_type": self.share_type,
            "acl_status": self.acl_status,
            "aces": [a.to_dict() for a in sorted(self.aces, key=lambda a: (a.sid, a.mask))],
            "ntfs_aces": [a.to_dict() for a in sorted(self.ntfs_aces, key=lambda a: (a.sid, a.mask))],
        }


@dataclass
class Subject:
    """A user or group with its resolved, transitively nested group SIDs.

    Phase 3 matches ACE SIDs against ``groups``; this is why expansion must complete
    before the calculator runs.
    """

    id: str
    sid: str = ""
    name: str = ""
    kind: str = "user"
    groups: list[str] = field(default_factory=list)
    resolved: bool = True
    source: str = "ldap"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "sid": self.sid,
            "name": self.name,
            "kind": self.kind,
            "groups": sorted(self.groups),
            "resolved": self.resolved,
            "source": self.source,
        }


@dataclass
class Resource:
    """A policy resource resolved to a concrete host/path (Phase 3 input)."""

    id: str
    host_id: str
    kind: str
    name: str
    path: str = ""
    sensitivity: str = "medium"
    catalog_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "host_id": self.host_id,
            "kind": self.kind,
            "name": self.name,
            "path": self.path,
            "sensitivity": self.sensitivity,
            "catalog_ids": sorted(self.catalog_ids),
        }


@dataclass
class Printer:
    """A Windows spooler queue or a network print device.

    ``acl_status`` is ``ok`` only when a security descriptor was actually read;
    ``unavailable`` is an explicit evidence gap (MC-10), never a silent empty ACL.
    """

    id: str
    host_id: str
    name: str
    share_name: str = ""
    driver: str = ""
    port: str = ""
    acl_status: str = "ok"
    aces: list[Ace] = field(default_factory=list)
    interfaces: list[int] = field(default_factory=list)
    catalog_ids: list[str] = field(default_factory=list)
    source: str = "rprn"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "host_id": self.host_id,
            "name": self.name,
            "share_name": self.share_name,
            "driver": self.driver,
            "port": self.port,
            "acl_status": self.acl_status,
            "aces": [a.to_dict() for a in sorted(self.aces, key=lambda a: (a.sid, a.mask))],
            "interfaces": sorted(self.interfaces),
            "catalog_ids": sorted(self.catalog_ids),
            "source": self.source,
        }


@dataclass
class HttpObservation:
    """One unauthenticated HTTP GET used as MC-11/MC-12 evidence."""

    host_id: str
    url: str
    path: str
    status: int | None = None
    authenticated: bool = False
    body_head: str = ""
    title: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "host_id": self.host_id,
            "url": self.url,
            "path": self.path,
            "status": self.status,
            "authenticated": self.authenticated,
            "body_head": self.body_head,
            "title": self.title,
            "error": self.error,
        }


@dataclass
class NfsExport:
    """An NFS export model. Live verification is deferred (A2)."""

    id: str
    host_id: str
    path: str
    clients: list[str] = field(default_factory=list)
    options: list[str] = field(default_factory=list)
    status: str = "deferred"
    reason: str = "A2: NFS live verification deferred"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "host_id": self.host_id,
            "path": self.path,
            "clients": sorted(self.clients),
            "options": sorted(self.options),
            "status": self.status,
            "reason": self.reason,
        }


@dataclass
class EffectivePermission:
    """**Scaffold only.** Phase 3 computes it; Phase 2 must never populate results.

    ``computed=False`` is a deliberate guard so a report cannot render a permission
    that has not gone through the calculator.
    """

    subject: str
    resource: str
    allowed_ops: list[str] = field(default_factory=list)
    denied_ops: list[str] = field(default_factory=list)
    reason_chain: list[dict[str, Any]] = field(default_factory=list)
    computed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "resource": self.resource,
            "allowed_ops": sorted(self.allowed_ops),
            "denied_ops": sorted(self.denied_ops),
            "reason_chain": list(self.reason_chain),
            "computed": self.computed,
        }
