"""Configuration loaders and validators.

Loads ``config/targets.yaml`` (what exists) and ``config/lab.ini`` (how to run).
No credentials are read here; secrets stay in environment variables (A29/A27).
"""

from __future__ import annotations

import configparser
import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

import yaml

#: Roles accepted in ``targets.yaml``. Unknown roles are a hard error: a typo such
#: as ``fileserver`` would silently disable enumeration later.
ALLOWED_ROLES: frozenset[str] = frozenset(
    {
        "domain_controller",
        "dns",
        "ldap",
        "file_server",
        "print_server",
        "smb",
        "samba_member",
        "cups",
        "nfs_server",
        "printer_device",
        "workstation",
        "service",
        "agent_host",
    }
)

#: Ops allowed by the policy vocabulary and the JSON schema enum.
ALLOWED_OPS: frozenset[str] = frozenset({"list", "read", "write", "delete", "manage", "print"})

_HOST_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")


class ConfigError(ValueError):
    """Raised when a configuration file is missing, malformed, or inconsistent."""


@dataclass(frozen=True)
class TargetHost:
    """A validated target host from ``targets.yaml``."""

    id: str
    hostname: str
    ip: str
    os: str = "unknown"
    roles: tuple[str, ...] = ()
    enabled: bool = True
    tags: tuple[str, ...] = ()
    expected_services: tuple[dict[str, Any], ...] = ()
    identity_backend: str = "none"
    share_host: bool = False
    acl_style: str = "unknown"
    raw: dict[str, Any] | None = None


@dataclass(frozen=True)
class TargetsConfig:
    """Validated view of ``targets.yaml``."""

    lab_id: str
    cidr: str
    hosts: tuple[TargetHost, ...]
    ports: tuple[int, ...]
    exclude_ips: tuple[str, ...]
    raw: dict[str, Any]

    @property
    def enabled_hosts(self) -> tuple[TargetHost, ...]:
        return tuple(h for h in self.hosts if h.enabled)

    @property
    def disabled_hosts(self) -> tuple[TargetHost, ...]:
        return tuple(h for h in self.hosts if not h.enabled)

    def by_id(self, host_id: str) -> TargetHost | None:
        for host in self.hosts:
            if host.id == host_id:
                return host
        return None

    def by_ip(self, ip: str) -> TargetHost | None:
        for host in self.hosts:
            if host.ip == ip:
                return host
        return None


def _require(mapping: dict[str, Any], key: str, where: str) -> Any:
    if key not in mapping:
        raise ConfigError(f"{where}: missing required key '{key}'")
    return mapping[key]


def _validate_ip(value: Any, where: str) -> str:
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError as exc:
        raise ConfigError(f"{where}: invalid IPv4 address {value!r}") from exc


def _validate_roles(value: Any, where: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ConfigError(f"{where}: 'roles' must be a list")
    unknown = [r for r in value if r not in ALLOWED_ROLES]
    if unknown:
        raise ConfigError(
            f"{where}: unknown role(s) {unknown}; allowed: {sorted(ALLOWED_ROLES)}"
        )
    return tuple(str(r) for r in value)


def _validate_ports(value: Any, where: str) -> tuple[int, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not value:
        raise ConfigError(f"{where}: 'discovery.tcp_ports' must be a non-empty list")
    ports: list[int] = []
    for item in value:
        try:
            port = int(item)
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"{where}: invalid port {item!r}") from exc
        if not 1 <= port <= 65535:
            raise ConfigError(f"{where}: port out of range: {port}")
        ports.append(port)
    return tuple(sorted(set(ports)))


def load_targets(path: str | Path) -> TargetsConfig:
    """Load and validate ``targets.yaml``.

    ``enabled`` defaults to ``True`` when omitted (F1).
    """
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"targets file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"targets file is not valid YAML: {path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: top-level document must be a mapping")

    lab_id = str(_require(raw, "lab_id", str(path)))
    scope = raw.get("scope") or {}
    if not isinstance(scope, dict):
        raise ConfigError(f"{path}: 'scope' must be a mapping")
    cidr = str(scope.get("cidr", "0.0.0.0/0"))
    exclude = tuple(_validate_ip(i, f"{path}: scope.exclude_ips") for i in scope.get("exclude_ips", []))

    discovery = raw.get("discovery") or {}
    if not isinstance(discovery, dict):
        raise ConfigError(f"{path}: 'discovery' must be a mapping")
    ports = _validate_ports(discovery.get("tcp_ports"), f"{path}: discover")

    raw_hosts = raw.get("hosts")
    if not isinstance(raw_hosts, list) or not raw_hosts:
        raise ConfigError(f"{path}: 'hosts' must be a non-empty list")

    hosts: list[TargetHost] = []
    seen: set[str] = set()
    for index, item in enumerate(raw_hosts):
        where = f"{path}: hosts[{index}]"
        if not isinstance(item, dict):
            raise ConfigError(f"{where}: must be a mapping")
        host_id = str(_require(item, "id", where))
        if not _HOST_ID_RE.match(host_id):
            raise ConfigError(f"{where}: invalid host id {host_id!r}")
        if host_id in seen:
            raise ConfigError(f"{where}: duplicate host id {host_id!r}")
        seen.add(host_id)

        expected = item.get("expected_services") or []
        if not isinstance(expected, list):
            raise ConfigError(f"{where}: 'expected_services' must be a list")

        hosts.append(
            TargetHost(
                id=host_id,
                hostname=str(_require(item, "hostname", where)),
                ip=_validate_ip(_require(item, "ip", where), where),
                os=str(item.get("os", "unknown")),
                roles=_validate_roles(item.get("roles"), where),
                enabled=bool(item.get("enabled", True)),  # F1 default
                tags=tuple(str(t) for t in item.get("tags", [])),
                expected_services=tuple(expected),
                identity_backend=str(item.get("identity_backend", "none")),
                share_host=bool(item.get("share_host", False)),
                acl_style=str(item.get("acl_style", "unknown")),
                raw=item,
            )
        )

    return TargetsConfig(
        lab_id=lab_id,
        cidr=cidr,
        hosts=tuple(hosts),
        ports=ports,
        exclude_ips=exclude,
        raw=raw,
    )


def load_ini(path: str | Path) -> configparser.ConfigParser:
    """Load ``lab.ini`` without interpolation (``%`` is not an escape here)."""
    path = Path(path)
    if not path.exists():
        raise ConfigError(f"ini file not found: {path}")
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read(path, encoding="utf-8")
    except configparser.Error as exc:
        raise ConfigError(f"invalid ini file {path}: {exc}") from exc
    return parser


def load_policy(path: str | Path) -> dict[str, Any]:
    """Load ``policy.yaml`` and validate the op vocabulary and references.

    Discovery does not consume the policy; this loader exists so the same validator
    is available to later phases and to ``tests/test_config.py`` (F1).
    """
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"policy file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"policy file is not valid YAML: {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: top-level document must be a mapping")

    ops = raw.get("ops_vocabulary") or []
    if not isinstance(ops, list) or not ops:
        raise ConfigError(f"{path}: 'ops_vocabulary' must be a non-empty list")
    unknown = [op for op in ops if op not in ALLOWED_OPS]
    if unknown:
        raise ConfigError(f"{path}: unknown op(s) {unknown}; allowed: {sorted(ALLOWED_OPS)}")

    subjects = {s.get("id") for s in raw.get("subjects", []) if isinstance(s, dict)}
    resources = {r.get("id") for r in raw.get("resources", []) if isinstance(r, dict)}
    grants = raw.get("grants", [])
    if not isinstance(grants, list):
        raise ConfigError(f"{path}: 'grants' must be a list")
    for index, grant in enumerate(grants):
        where = f"{path}: grants[{index}]"
        if not isinstance(grant, dict):
            raise ConfigError(f"{where}: must be a mapping")
        if grant.get("subject") not in subjects:
            raise ConfigError(f"{where}: unknown subject {grant.get('subject')!r}")
        if grant.get("resource") not in resources:
            raise ConfigError(f"{where}: unknown resource {grant.get('resource')!r}")
        bad = [op for op in grant.get("ops", []) if op not in ALLOWED_OPS]
        if bad:
            raise ConfigError(f"{where}: unknown op(s) {bad}")

    return raw


def collect_ips(hosts: Iterable[TargetHost]) -> list[str]:
    """Return a stable, de-duplicated list of IPs."""
    return sorted({h.ip for h in hosts})
