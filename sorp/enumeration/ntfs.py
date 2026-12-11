"""NTFS / POSIX path ACL enumeration.

Reads security descriptors through :class:`sorp.enumeration.smb.LiveSmbSession`
(``queryInfo``), never through ``getFileSecurity``. Samba paths use the same SMB
transport but are labelled ``posix`` so Phase 3 can apply platform semantics.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from sorp.enumeration.smb import ace_from_mapping, parse_security_descriptor
from sorp.models import Ace, Share

LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class NtfsTarget:
    """One path whose DACL should be read."""

    host_id: str
    share: str
    full_path: str
    share_path: str = ""
    acl_style: str = "ntfs"

    @property
    def relative(self) -> str:
        """Path relative to the share root, as SMB expects (no leading slash)."""
        full = self.full_path.replace("/", "\\").rstrip("\\")
        root = self.share_path.replace("/", "\\").rstrip("\\")
        full_l = full.lower()
        root_l = root.lower()
        if root and (full_l == root_l or full_l.startswith(root_l + "\\")):
            return full[len(root) :].lstrip("\\")
        return ""

    @property
    def id(self) -> str:
        suffix = self.relative or "root"
        return f"{self.host_id}:{self.share}:{suffix}"


def parse_ntfs_payload(
    payload: Mapping[str, Any],
    *,
    host_id: str,
    names: Mapping[str, str] | None = None,
    acl_style: str = "ntfs",
) -> list[Share]:
    """Parse a recorded NTFS payload (fixture shape) into path-bearing shares."""
    entries: list[Share] = []
    for record in payload.get("shares", []):
        if not isinstance(record, Mapping):
            continue
        name = str(record.get("name") or "")
        path = str(record.get("path") or "")
        aces = [
            ace_from_mapping(ace, source=acl_style, names=names)
            for ace in record.get("aces", []) or []
            if isinstance(ace, Mapping)
        ]
        entries.append(
            Share(
                id=f"{host_id}:{name}:{path or 'root'}",
                host_id=host_id,
                name=name,
                path=path,
                share_type="disk",
                acl_status=str(record.get("acl_status") or "ok"),
                ntfs_aces=sorted(aces, key=lambda a: (a.sid, a.mask)),
            )
        )
    return sorted(entries, key=lambda s: (s.name, s.path, s.id))


class NtfsEnumerator:
    """Read DACLs for share roots and policy-relevant subpaths."""

    def enumerate(
        self,
        session: Any,
        targets: Iterable[NtfsTarget],
        *,
        names: Mapping[str, str] | None = None,
    ) -> list[Share]:
        results: list[Share] = []
        for target in sorted(targets, key=lambda t: (t.host_id, t.share, t.full_path)):
            share = Share(
                id=target.id,
                host_id=target.host_id,
                name=target.share,
                path=target.full_path,
                share_type="disk",
            )
            try:
                data = session.path_sd(target.share, target.relative)
                share.ntfs_aces = parse_security_descriptor(
                    data, source=target.acl_style, names=names
                )
                share.acl_status = "ok"
            except Exception as exc:  # noqa: BLE001 - evidence gap, not a crash
                share.acl_status = "unavailable"
                LOGGER.warning(
                    "NTFS ACL unavailable for %s\\%s: %s",
                    target.share,
                    target.relative,
                    exc,
                )
            results.append(share)
        return sorted(results, key=lambda s: (s.name, s.path, s.id))


def targets_from_resources(
    *,
    host_id: str,
    shares: Iterable[Share],
    resources: Iterable[Mapping[str, Any]],
    acl_style: str = "ntfs",
) -> list[NtfsTarget]:
    """Build read targets from policy resources plus discovered share paths."""
    share_list = list(shares)
    resource_list = list(resources)
    share_paths: dict[str, str] = {
        s.name: s.path for s in share_list if s.path
    }
    # Fallback: if a share's 502 path was unavailable, infer root from shortest policy path.
    for resource in resource_list:
        if str(resource.get("host")) != host_id:
            continue
        share_name = str(resource.get("share") or "")
        path = str(resource.get("path") or "")
        if share_name and path and (
            share_name not in share_paths or len(path) < len(share_paths[share_name])
        ):
            share_paths[share_name] = path

    targets: list[NtfsTarget] = []
    seen: set[tuple[str, str]] = set()

    for share in share_list:
        if share.share_type != "disk":
            continue
        key = (share.name, share.path)
        if key not in seen:
            seen.add(key)
            targets.append(
                NtfsTarget(
                    host_id=host_id,
                    share=share.name,
                    full_path=share.path,
                    share_path=share.path,
                    acl_style=acl_style,
                )
            )

    for resource in resource_list:
        if str(resource.get("host")) != host_id:
            continue
        share_name = resource.get("share")
        path = resource.get("path")
        if not share_name or not path:
            continue
        key = (str(share_name), str(path))
        if key in seen:
            continue
        seen.add(key)
        targets.append(
            NtfsTarget(
                host_id=host_id,
                share=str(share_name),
                full_path=str(path),
                share_path=share_paths.get(str(share_name), ""),
                acl_style=acl_style,
            )
        )
    return sorted(targets, key=lambda t: (t.share, t.full_path))


def aces_from_fixture(
    records: Iterable[Mapping[str, Any]],
    *,
    source: str = "ntfs",
    names: Mapping[str, str] | None = None,
) -> list[Ace]:
    """Parse a bare ACE list (used by tests and future capture tooling)."""
    return sorted(
        (
            ace_from_mapping(record, source=source, names=names)
            for record in records
            if isinstance(record, Mapping)
        ),
        key=lambda a: (a.sid, a.mask),
    )
