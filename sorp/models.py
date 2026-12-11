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

#: Allowed permission operation names. Mirrors ``config/policy.yaml#ops_vocabulary``
#: and ``config/policy.schema.json#/$defs/op`` (R8).
ALLOWED_OPS: frozenset[str] = frozenset({"list", "read", "write", "delete", "manage", "print"})

#: Provenance values allowed on a reason-chain step.
REASON_SOURCES: tuple[str, ...] = (
    "share",
    "ntfs",
    "printer",
    "well_known_universal",
    "evidence",
)

#: Reason-step types. ``evidence`` records an explicit gap, never a decision.
REASON_TYPES: tuple[str, ...] = ("allow", "deny", "evidence")

#: Phase 4 expectations derived from Phase 3 (BQ5).
EXPECTED_STATES: tuple[str, ...] = ("allow", "deny", "not_verifiable")

#: Phase 4 observed outcomes (BQ5). ``not_verifiable`` is never a decision.
OBSERVED_STATES: tuple[str, ...] = ("allow", "deny", "error", "not_verifiable")

#: Why an observation could not be verified (BQ5 + BQ3 ``not_probed``).
VERIFY_REASONS: frozenset[str] = frozenset(
    {
        "auth_gap",
        "policy_only_subject",
        "deferred_a48",
        "evidence_insufficient",
        "ambiguous_share",
        "not_probed",
    }
)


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
class ReasonStep:
    """One contributing ACE (or explicit evidence gap) behind an effective result.

    R4/R5: ``inherited`` is **metadata only**. Phase 3 never filters an ACE because
    ``inheritance_enabled`` is false; the ACE list is the authority (Q4 override).
    """

    source: str
    sid: str = ""
    name: str = ""
    type: str = "allow"
    rights: list[str] = field(default_factory=list)
    mask: int = 0
    inherited: bool = False
    contributed_to_effective_ops: bool = False
    note: str = ""

    def __post_init__(self) -> None:
        if self.source not in REASON_SOURCES:
            raise ValueError(
                f"unknown reason source {self.source!r}; allowed: {sorted(REASON_SOURCES)}"
            )
        if self.type not in REASON_TYPES:
            raise ValueError(
                f"unknown reason type {self.type!r}; allowed: {sorted(REASON_TYPES)}"
            )
        bad = [op for op in self.rights if op not in ALLOWED_OPS]
        if bad:
            raise ValueError(
                f"unknown op(s) in reason step {bad}; allowed: {sorted(ALLOWED_OPS)}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "sid": self.sid,
            "name": self.name,
            "type": self.type,
            "rights": sorted(self.rights),
            "mask": self.mask,
            "inherited": self.inherited,
            "contributed_to_effective_ops": self.contributed_to_effective_ops,
            "note": self.note,
        }


@dataclass
class EffectivePermission:
    """A computed effective permission for one subject/resource pair.

    ``computed=False`` is a deliberate guard so a report cannot render a permission
    that has not gone through the calculator. ``__post_init__`` rejects
    ``computed=True`` with an empty reason chain (R4), unknown operations (R8), and
    an evidence gap without a code (A39).
    """

    subject: str
    resource: str
    effective_ops: list[str] = field(default_factory=list)
    denied_ops: list[str] = field(default_factory=list)
    reason_chain: list[ReasonStep] = field(default_factory=list)
    computed: bool = False
    evidence_insufficient: bool = False
    evidence_gap: str = ""
    inheritance_enabled: bool | None = None
    acl_path: str = ""
    share_acl_status: str = ""
    ntfs_acl_status: str = ""
    printer_acl_status: str = ""

    def __post_init__(self) -> None:
        for op in [*self.effective_ops, *self.denied_ops]:
            if op not in ALLOWED_OPS:
                raise ValueError(
                    f"unknown effective op {op!r}; allowed: {sorted(ALLOWED_OPS)}"
                )
        if self.computed:
            if not self.reason_chain:
                raise ValueError(
                    "computed EffectivePermission requires a non-empty reason_chain"
                )
            for step in self.reason_chain:
                if not isinstance(step, ReasonStep):
                    raise TypeError("reason_chain entries must be ReasonStep instances")
        if self.evidence_insufficient and not self.evidence_gap:
            raise ValueError("evidence_insufficient requires an evidence_gap code")

    @property
    def allowed_ops(self) -> list[str]:
        """Backward-compatible view; ``effective_ops`` is authoritative."""
        return list(self.effective_ops)

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "resource": self.resource,
            "effective_ops": sorted(self.effective_ops),
            "allowed_ops": sorted(self.effective_ops),
            "denied_ops": sorted(self.denied_ops),
            "reason_chain": [
                step.to_dict()
                for step in sorted(
                    self.reason_chain,
                    key=lambda s: (s.source, s.sid, s.type, s.mask, tuple(s.rights)),
                )
            ],
            "computed": self.computed,
            "evidence_insufficient": self.evidence_insufficient,
            "evidence_gap": self.evidence_gap,
            "inheritance_enabled": self.inheritance_enabled,
            "acl_path": self.acl_path,
            "share_acl_status": self.share_acl_status,
            "ntfs_acl_status": self.ntfs_acl_status,
            "printer_acl_status": self.printer_acl_status,
        }


# ---------------------------------------------------------------------------
# Phase 4 — verification observations
# ---------------------------------------------------------------------------


@dataclass
class Observation:
    """One authenticated probe result for a ``(subject, resource, op)`` pair.

    The field contract is BQ5: every row carries its Phase 3 ``expected`` value,
    the live ``observed`` outcome, an evidence path, a UTC timestamp, and the
    catalogue IDs that touch the pair. ``match`` is the Phase 5 aggregation key:
    a bool whenever a probe ran, ``None`` when the row is ``not_verifiable``.
    """

    obs_id: str
    subject: str
    resource: str
    op: str
    expected: str
    observed: str
    evidence_path: str
    timestamp_utc: str
    catalog_ids: list[str] = field(default_factory=list)
    error: str | None = None
    reason: str | None = None
    match: bool | None = None

    def __post_init__(self) -> None:
        if not self.obs_id:
            raise ValueError("obs_id must not be empty")
        if self.op not in ALLOWED_OPS:
            raise ValueError(
                f"unknown observation op {self.op!r}; allowed: {sorted(ALLOWED_OPS)}"
            )
        if self.expected not in EXPECTED_STATES:
            raise ValueError(
                f"unknown expected state {self.expected!r}; allowed: {list(EXPECTED_STATES)}"
            )
        if self.observed not in OBSERVED_STATES:
            raise ValueError(
                f"unknown observed state {self.observed!r}; allowed: {list(OBSERVED_STATES)}"
            )
        if not isinstance(self.catalog_ids, list) or any(
            not isinstance(catalog_id, str) for catalog_id in self.catalog_ids
        ):
            raise TypeError("catalog_ids must be a list of strings")
        if not isinstance(self.timestamp_utc, str) or not self.timestamp_utc.endswith("Z"):
            raise ValueError("timestamp_utc must be an ISO-8601 UTC string ending in 'Z'")
        if not self.evidence_path:
            raise ValueError("evidence_path must not be empty")

        if self.observed == "not_verifiable":
            if self.match is not None:
                raise ValueError("match must be None when observed is not_verifiable")
            if self.reason is None:
                raise ValueError("reason is required when observed is not_verifiable")
            if self.reason not in VERIFY_REASONS:
                raise ValueError(
                    f"unknown verify reason {self.reason!r}; allowed: {sorted(VERIFY_REASONS)}"
                )
            if self.error is not None:
                raise ValueError("error must be None when observed is not_verifiable")
            return

        # A probe actually ran: match is mandatory so Phase 5 never re-derives it.
        if not isinstance(self.match, bool):
            raise ValueError("match must be a bool when a probe ran")
        if self.reason is not None:
            raise ValueError("reason must be None when a probe ran")

        if self.observed == "error":
            if not self.error:
                raise ValueError("error is required when observed is error")
        elif self.error is not None:
            raise ValueError("error must be None when observed is allow or deny")

    def to_dict(self) -> dict[str, Any]:
        return {
            "obs_id": self.obs_id,
            "subject": self.subject,
            "resource": self.resource,
            "op": self.op,
            "expected": self.expected,
            "observed": self.observed,
            "evidence_path": self.evidence_path,
            "timestamp_utc": self.timestamp_utc,
            "catalog_ids": sorted(self.catalog_ids),
            "error": self.error,
            "reason": self.reason,
            "match": self.match,
        }
