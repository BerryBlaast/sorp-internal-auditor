"""Enumeration orchestrator.

Reads the Phase 1 inventory, resolves identities, reads share/NTFS/printer ACLs with
authenticated lab accounts, records unauthenticated HTTP evidence, and writes five
deterministic artifacts plus ``summary.json`` under ``enumeration/``.

No EffectivePermission is computed here. Phase 3 owns that calculation; this module
only records raw evidence and the resolved subject graph it needs.
"""

from __future__ import annotations

import configparser
import logging
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from sorp import runtime
from sorp.config import Credential, TargetsConfig
from sorp.enumeration.identity import (
    IdentityError,
    LdapIdentitySource,
    SamrIdentitySource,
    parse_identity_payload,
    split_identity_subjects,
)
from sorp.enumeration.nfs import NfsEnumerator
from sorp.enumeration.ntfs import NtfsEnumerator, targets_from_resources
from sorp.enumeration.printers import (
    RprnPrinterAclReader,
    WindowsPrinterEnumerator,
    http_paths_for,
    probe_http_paths,
)
from sorp.enumeration.smb import (
    LiveSmbSession,
    SmbError,
    parse_share_entry,
)
from sorp.models import HttpObservation, NfsExport, Printer, Share, Subject

LOGGER = logging.getLogger(__name__)

SCHEMA_VERSION = "1.0"


class EnumerationError(RuntimeError):
    """Raised when enumeration cannot start or its inventory is missing."""


class EnumerationService:
    """One authenticated enumeration pass over an existing discovery run."""

    def __init__(
        self,
        targets: TargetsConfig,
        lab: configparser.ConfigParser,
        ctx: runtime.RunContext,
        credentials: Mapping[str, Credential],
        policy: Mapping[str, Any],
        *,
        discovery_payload: Mapping[str, Any] | None = None,
        smb_session_factory: Callable[[str, Credential], Any] | None = None,
        identity_source: Any | None = None,
        printer_acl_reader: Any | None = None,
        http_fetcher: Any | None = None,
        nfs_text: str | None = None,
        enumerator_subject: str = "it.admin",
        identity_subject: str = "svc_ldap",
        max_group_depth: int | None = None,
    ) -> None:
        self.targets = targets
        self.lab = lab
        self.ctx = ctx
        self.credentials = dict(credentials)
        self.policy = dict(policy)
        self.discovery_payload = dict(discovery_payload) if discovery_payload else None
        self.smb_session_factory = smb_session_factory or self._live_session
        self.identity_source = identity_source
        self.printer_acl_reader = printer_acl_reader or RprnPrinterAclReader()
        self.http_fetcher = http_fetcher
        self.nfs_text = nfs_text
        self.enumerator_subject = enumerator_subject
        self.identity_subject = identity_subject
        self.max_group_depth = (
            max_group_depth
            if max_group_depth is not None
            else lab.getint("enumeration", "max_group_depth", fallback=6)
        )

        self._subjects: list[Subject] = []
        self._names: dict[str, str] = {}
        self._shares_by_host: dict[str, list[Share]] = {}
        self._ntfs_entries: list[Share] = []
        self._printers: list[Printer] = []
        self._print_interfaces: list[dict[str, Any]] = []
        self._http: list[HttpObservation] = []
        self._nfs: list[NfsExport] = []
        self._errors: list[dict[str, Any]] = []
        self._gaps: list[dict[str, Any]] = []
        self._hosts: list[dict[str, Any]] = []

    # -- public --------------------------------------------------------------
    def run(self) -> dict[str, Any]:
        payload = self._load_discovery()
        self._hosts = [h for h in payload.get("hosts", []) if isinstance(h, Mapping)]
        self._hosts.sort(key=lambda h: str(h.get("id", "")))

        self._resolve_identities()
        self._names = {
            s.sid: s.name for s in self._subjects if s.sid and s.name
        }

        for host in self._hosts:
            self._enumerate_host(host)

        # Deferred NFS targets are often disabled in discovery and therefore absent
        # from hosts.json; still record their documented export model (never as access).
        recorded_nfs = {export.host_id for export in self._nfs}
        for target in self.targets.hosts:
            if "nfs_server" in target.roles and target.id not in recorded_nfs:
                self._enumerate_nfs(target.id, target)

        summary = self._write_artifacts()
        return summary

    # -- discovery -----------------------------------------------------------
    def _load_discovery(self) -> dict[str, Any]:
        if self.discovery_payload is not None:
            return self.discovery_payload
        path = self.ctx.directory / "discovery" / "hosts.json"
        if not path.exists():
            raise EnumerationError(
                f"discovery inventory not found: {path}; run `main.py discover` first"
            )
        import json

        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise EnumerationError(f"cannot read discovery inventory {path}: {exc}") from exc
        if not isinstance(payload, dict):
            raise EnumerationError(f"discovery inventory {path} is not a JSON object")
        return payload

    # -- identity ------------------------------------------------------------
    def _resolve_identities(self) -> None:
        credential = self.credentials.get(self.identity_subject)
        if credential is None:
            self._errors.append(
                {
                    "stage": "identity",
                    "subject": self.identity_subject,
                    "error": "credential not available",
                }
            )
            return

        sources = []
        if isinstance(self.identity_source, (list, tuple)):
            sources.extend(self.identity_source)
        elif self.identity_source is not None:
            sources.append(self.identity_source)
        else:
            ldap_server = self.lab.get(
                "enumeration", "ldap_server", fallback=self._target_ip("dc01")
            )
            base_dn = self.lab.get("enumeration", "ldap_base_dn", fallback="DC=sorp,DC=lab")
            sources.append(
                LdapIdentitySource(
                    server=ldap_server,
                    base_dn=base_dn,
                    timeout=float(self.lab.getfloat("enumeration", "ldap_timeout_s", fallback=10.0)),
                    page_size=self.lab.getint("enumeration", "ldap_page_size", fallback=500),
                )
            )
            sources.append(SamrIdentitySource(server=ldap_server))

        payload: dict[str, Any] | None = None
        for source in sources:
            try:
                payload = source.fetch(credential)
                break
            except Exception as exc:  # noqa: BLE001 - fallback is required (Q3)
                LOGGER.warning("identity source %s failed: %s", type(source).__name__, exc)
                self._errors.append(
                    {
                        "stage": "identity",
                        "source": type(source).__name__,
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )

        if payload is None:
            return
        try:
            self._subjects = parse_identity_payload(
                payload, max_depth=self.max_group_depth
            )
        except IdentityError as exc:
            self._errors.append({"stage": "identity", "error": str(exc)})

    # -- per-host ------------------------------------------------------------
    def _enumerate_host(self, host: Mapping[str, Any]) -> None:
        host_id = str(host.get("id", ""))
        target = self.targets.by_id(host_id)
        if target is None:
            return
        if not target.enabled:
            # Deferred NFS hosts are not scanned, but their documented export model
            # is still recorded (status="deferred", never evidence of access).
            self._enumerate_nfs(host_id, target)
            return
        services = {
            int(service.get("port", 0))
            for service in host.get("services", [])
            if isinstance(service, Mapping) and service.get("state") == "open"
        }

        if set(target.roles) & {"print_server", "cups", "printer_device"}:
            for port in sorted(services & {80, 445, 631, 9100}):
                self._print_interfaces.append(
                    {"host_id": host_id, "port": port, "state": "open"}
                )

        if 445 in services:
            self._enumerate_smb(host_id, target, str(host.get("ip", "")))
        self._enumerate_printers(host_id, target, services)
        self._enumerate_http(host_id, target, str(host.get("ip", "")), services)
        self._enumerate_nfs(host_id, target)

    def _enumerate_smb(self, host_id: str, target: Any, ip: str) -> None:
        credential = self.credentials.get(self.enumerator_subject)
        if credential is None:
            self._errors.append(
                {
                    "stage": "smb",
                    "host_id": host_id,
                    "error": f"credential for {self.enumerator_subject!r} not available",
                }
            )
            return

        session = None
        try:
            session = self.smb_session_factory(ip, credential)
            raw_shares = session.list_shares()
            shares = [
                parse_share_entry(record, host_id=host_id, names=self._names)
                for record in raw_shares
                if isinstance(record, Mapping)
            ]
            shares = sorted(shares, key=lambda s: (s.name, s.id))
            self._shares_by_host[host_id] = shares
            for share in shares:
                if share.acl_status != "ok":
                    self._gaps.append(
                        {
                            "host_id": host_id,
                            "kind": "share_acl",
                            "id": share.id,
                            "reason": "share security descriptor unavailable",
                        }
                    )

            resources = [
                resource
                for resource in self.policy.get("resources", [])
                if isinstance(resource, Mapping) and str(resource.get("host")) == host_id
            ]
            targets = targets_from_resources(
                host_id=host_id,
                shares=shares,
                resources=resources,
                acl_style=target.acl_style,
            )
            entries = NtfsEnumerator().enumerate(session, targets, names=self._names)
            self._ntfs_entries.extend(entries)
            for entry in entries:
                if entry.acl_status != "ok":
                    self._gaps.append(
                        {
                            "host_id": host_id,
                            "kind": "path_acl",
                            "id": entry.id,
                            "reason": "path security descriptor unavailable",
                        }
                    )
        except Exception as exc:  # noqa: BLE001 - one host must not abort the run
            LOGGER.warning("SMB enumeration failed for %s: %s", host_id, exc)
            self._errors.append(
                {
                    "stage": "smb",
                    "host_id": host_id,
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
        finally:
            if session is not None:
                try:
                    session.close()
                except Exception:  # pragma: no cover - defensive
                    pass

    def _enumerate_printers(self, host_id: str, target: Any, services: set[int]) -> None:
        if "print_server" not in target.roles:
            return
        queues: list[str] = []
        catalog_ids: dict[str, list[str]] = {}
        for resource in self.policy.get("resources", []):
            if not isinstance(resource, Mapping) or str(resource.get("host")) != host_id:
                continue
            if resource.get("kind") != "printer" or not resource.get("queue"):
                continue
            queue = str(resource["queue"])
            queues.append(queue)
            catalog_ids[queue] = [str(c) for c in resource.get("catalog_ids", []) or []]
        if not queues:
            return

        enumerator = WindowsPrinterEnumerator(acl_reader=self.printer_acl_reader)
        credential = self.credentials.get(self.enumerator_subject)
        session = None
        try:
            if credential is None:
                raise EnumerationError("enumerator credential unavailable")
            session = self.smb_session_factory(str(self._host_ip(host_id)), credential)
            printers = enumerator.enumerate(
                session,
                queues,
                host_id=host_id,
                interfaces=sorted(services & {80, 445, 631, 9100}),
                catalog_ids=catalog_ids,
            )
            self._printers.extend(printers)
            for printer in printers:
                if printer.acl_status != "ok":
                    self._gaps.append(
                        {
                            "host_id": host_id,
                            "kind": "printer_acl",
                            "id": printer.id,
                            "reason": "queue security descriptor unavailable (MC-10 evidence gap)",
                        }
                    )
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning("printer enumeration failed for %s: %s", host_id, exc)
            self._errors.append(
                {
                    "stage": "printers",
                    "host_id": host_id,
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
        finally:
            if session is not None:
                try:
                    session.close()
                except Exception:  # pragma: no cover - defensive
                    pass

    def _enumerate_http(
        self, host_id: str, target: Any, ip: str, services: set[int]
    ) -> None:
        device_paths = self._split_ini(
            self.lab.get("enumeration", "http_device_paths", fallback="/,/admin/")
        )
        cups_admin = self.lab.get("enumeration", "http_cups_admin_path", fallback="/admin/")
        timeout = float(self.lab.getfloat("enumeration", "http_timeout_s", fallback=5.0))
        for port in sorted(services & {80, 631}):
            paths = http_paths_for(
                roles=target.roles,
                port=port,
                device_paths=device_paths,
                cups_admin_path=cups_admin,
            )
            if not paths:
                continue
            observations = probe_http_paths(
                host_id=host_id,
                host=ip,
                port=port,
                paths=paths,
                timeout=timeout,
                fetcher=self.http_fetcher,
            )
            self._http.extend(observations)

    def _enumerate_nfs(self, host_id: str, target: Any) -> None:
        if "nfs_server" not in target.roles:
            return
        text = self.nfs_text
        if text is None:
            configured = self.lab.get("enumeration", "nfs_exports_file", fallback="")
            if configured:
                path = Path(configured)
                if path.exists():
                    text = path.read_text(encoding="utf-8")
        if text is None:
            text = ""
        live = self.lab.getboolean("enumeration", "nfs_live", fallback=False)
        self._nfs.extend(NfsEnumerator(live_enabled=live).enumerate(text, host_id=host_id))

    # -- artifacts -----------------------------------------------------------
    def _write_artifacts(self) -> dict[str, Any]:
        common = {
            "schema_version": SCHEMA_VERSION,
            "lab_id": self.targets.lab_id,
            "enumerator_subject": self.enumerator_subject,
        }
        identity_users, identity_groups = split_identity_subjects(self._subjects)

        smb_payload = {
            **common,
            "hosts": [
                {
                    "host_id": host_id,
                    "shares": [share.to_dict() for share in sorted(shares, key=lambda s: (s.name, s.id))],
                }
                for host_id, shares in sorted(self._shares_by_host.items())
            ],
        }
        ntfs_payload = {
            **common,
            "entries": [
                entry.to_dict()
                for entry in sorted(self._ntfs_entries, key=lambda s: (s.host_id, s.name, s.path, s.id))
            ],
        }
        identity_payload = {
            **common,
            "identity_subject": self.identity_subject,
            "subjects": [subject.to_dict() for subject in identity_users],
            "groups": [subject.to_dict() for subject in identity_groups],
        }
        printer_payload = {
            **common,
            "printers": [
                printer.to_dict()
                for printer in sorted(self._printers, key=lambda p: (p.host_id, p.name, p.id))
            ],
            "print_interfaces": sorted(
                self._print_interfaces, key=lambda i: (i["host_id"], i["port"])
            ),
            "http_admin_responses": [
                observation.to_dict()
                for observation in sorted(self._http, key=lambda o: (o.host_id, o.url, o.path))
            ],
        }
        nfs_live = self.lab.getboolean("enumeration", "nfs_live", fallback=False)
        nfs_payload = {
            **common,
            "status": "unverified" if nfs_live else "deferred",
            "exports": [export.to_dict() for export in sorted(self._nfs, key=lambda e: (e.host_id, e.path))],
        }

        self.ctx.write_json("enumeration/smb_shares.json", smb_payload)
        self.ctx.write_json("enumeration/ntfs_acl.json", ntfs_payload)
        self.ctx.write_json("enumeration/identities.json", identity_payload)
        self.ctx.write_json("enumeration/printers.json", printer_payload)
        self.ctx.write_json("enumeration/nfs_exports.json", nfs_payload)

        summary = {
            **common,
            "hosts_considered": len(self._hosts),
            "hosts_with_shares": sorted(self._shares_by_host),
            "counts": {
                "shares": sum(len(s) for s in self._shares_by_host.values()),
                "share_aces": sum(
                    len(share.aces)
                    for shares in self._shares_by_host.values()
                    for share in shares
                ),
                "ntfs_entries": len(self._ntfs_entries),
                "ntfs_aces": sum(len(s.ntfs_aces) for s in self._ntfs_entries),
                "subjects": len(identity_users),
                "groups": len(identity_groups),
                "printers": len(self._printers),
                "print_interfaces": len(self._print_interfaces),
                "http_admin_responses": len(self._http),
                "nfs_exports": len(self._nfs),
            },
            "evidence_gaps": sorted(
                self._gaps, key=lambda g: (g.get("host_id", ""), g.get("kind", ""), g.get("id", ""))
            ),
            "errors": sorted(
                self._errors,
                key=lambda e: (e.get("stage", ""), e.get("host_id", ""), e.get("error", "")),
            ),
            "artifacts": [
                "enumeration/smb_shares.json",
                "enumeration/ntfs_acl.json",
                "enumeration/identities.json",
                "enumeration/printers.json",
                "enumeration/nfs_exports.json",
            ],
            "effective_permissions_computed": 0,
            "note": "Phase 2 records raw ACL evidence only; Phase 3 computes EffectivePermission.",
        }
        self.ctx.write_json("enumeration/summary.json", summary)
        return summary

    # -- helpers -------------------------------------------------------------
    def _live_session(self, ip: str, credential: Credential) -> LiveSmbSession:
        return LiveSmbSession(
            ip,
            credential,
            timeout=float(self.lab.getfloat("enumeration", "smb_timeout_s", fallback=15.0)),
        )

    def _target_ip(self, host_id: str) -> str:
        target = self.targets.by_id(host_id)
        return target.ip if target else "127.0.0.1"

    def _host_ip(self, host_id: str) -> str:
        for host in self._hosts:
            if str(host.get("id")) == host_id:
                return str(host.get("ip") or self._target_ip(host_id))
        return self._target_ip(host_id)

    @staticmethod
    def _split_ini(value: str) -> list[str]:
        return [part.strip() for part in value.split(",") if part.strip()]
