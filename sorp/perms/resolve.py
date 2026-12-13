"""Resolve Phase 2 evidence into Phase 3 calculator inputs.

Phase 2 already expanded every subject's group SIDs transitively
(``sorp.enumeration.identity.expand_group_sids``). Phase 3 therefore **indexes**
``Subject.groups`` and never re-flattens it (R3 / Q-PRE option a).

A43: two policy resources can share one SMB share name while targeting different
paths (``fs01.sales_shared`` vs ``fs01.sales_q4``). When a resource declares a
``path``, the NTFS ACL is matched by host, share name, and normalised path suffix.
Without a path, a share name that maps to multiple ACL records is reported as an
``ambiguous_share`` evidence gap — never guessed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterable, Mapping

from sorp.models import Ace, Subject

EVERYONE_SID = "S-1-1-0"
AUTHENTICATED_USERS_SID = "S-1-5-11"
BUILTIN_USERS_SID = "S-1-5-32-545"

#: Automatically applicable to every authenticated policy subject (Q3/A67).
#: BUILTIN\Users is implicit in standard AD via Domain Users -> BUILTIN\Users:
#: AD applies it at SID filtering, not through an ``objectSid`` memberOf edge, so
#: Phase 2 enumeration cannot surface it. Other built-ins (Administrators,
#: Anonymous, CREATOR OWNER) remain real memberships and must arrive through
#: Phase 2 ``groups`` or be surfaced as gaps.
UNIVERSAL_SIDS: frozenset[str] = frozenset(
    {EVERYONE_SID, AUTHENTICATED_USERS_SID, BUILTIN_USERS_SID}
)


class PermsError(RuntimeError):
    """Raised when Phase 3 evidence is missing or internally inconsistent."""


# ---------------------------------------------------------------------------
# A43 path normalisation and matching
# ---------------------------------------------------------------------------

_MULTI_BACKSLASH = re.compile(r"\\+")


def normalize_windows_path(path: str) -> str:
    """Normalise a Windows path for case-insensitive suffix matching.

    ``D:/Shares/Sales/Q4/`` and ``d:\\shares\\sales\\q4`` both become
    ``d:\\shares\\sales\\q4``. A lone separator (the share root) stays ``\\``.
    """
    text = str(path or "").strip().replace("/", "\\")
    if not text:
        return ""
    text = _MULTI_BACKSLASH.sub(lambda _match: "\\", text)
    if len(text) > 1:
        text = text.rstrip("\\")
    return text.lower()


def path_is_root(path: str) -> bool:
    return normalize_windows_path(path) in {"", "\\"}


def path_matches(fixture_path: str, policy_path: str, *, share_root: str = "") -> bool:
    """Return True when a fixture path satisfies a policy path (A43.3).

    A policy root (``\\`` or empty) matches the share's root ACL. Otherwise an
    exact match or a normalised path-suffix match is accepted, so ``\\Q4``
    matches ``D:\\Shares\\Sales\\Q4`` and ``D:\\Shares\\Sales\\Q4`` matches itself.
    """
    fixture = normalize_windows_path(fixture_path)
    policy = normalize_windows_path(policy_path)
    if not fixture or not policy:
        return False
    if policy == "\\":
        root = normalize_windows_path(share_root)
        return bool(root) and fixture == root
    if fixture == policy:
        return True
    suffix = "\\" + policy.lstrip("\\")
    return fixture.endswith(suffix)


# ---------------------------------------------------------------------------
# Evidence records
# ---------------------------------------------------------------------------


@dataclass
class AclRecord:
    """One ACL-bearing record from a Phase 2 artifact (or a reconstructed fixture)."""

    host_id: str
    name: str
    path: str = ""
    aces: list[Ace] = field(default_factory=list)
    acl_status: str = "ok"
    inheritance_enabled: bool | None = None
    kind: str = "share"  # share | ntfs | printer
    share_name: str = ""


@dataclass
class Evidence:
    """Normalised Phase 2 artifacts consumed by the calculator."""

    shares: list[AclRecord] = field(default_factory=list)
    ntfs: list[AclRecord] = field(default_factory=list)
    printers: list[AclRecord] = field(default_factory=list)
    subjects: list[Subject] = field(default_factory=list)
    source_paths: dict[str, str] = field(default_factory=dict)


@dataclass
class ResolvedAcl:
    """The concrete ACL evidence selected for one policy resource."""

    resource_id: str
    host_id: str
    kind: str
    share_name: str = ""
    acl_path: str = ""
    share: AclRecord | None = None
    ntfs: AclRecord | None = None
    printer: AclRecord | None = None
    inheritance_enabled: bool | None = None
    status: str = "ok"
    evidence_gap: str = ""
    note: str = ""

    @property
    def computable(self) -> bool:
        return self.status == "ok"


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _ace_from_mapping(record: Mapping[str, Any], *, source: str) -> Ace:
    return Ace(
        sid=str(record.get("sid") or record.get("Sid") or ""),
        name=str(record.get("name") or ""),
        mask=_int(record.get("mask", record.get("Mask", 0))),
        access_type=str(
            record.get("type") or record.get("access_type") or "allow"
        ).lower(),
        inherited=bool(record.get("inherited", False)),
        inheritance=sorted(str(f) for f in record.get("inheritance", []) or []),
        resolved=bool(record.get("resolved", bool(record.get("name")))),
        source=source,
    )


def _record(
    *,
    host_id: str,
    name: str,
    aces: Iterable[Mapping[str, Any]],
    path: str = "",
    acl_status: str = "ok",
    inheritance_enabled: bool | None = None,
    kind: str,
    share_name: str = "",
) -> AclRecord:
    return AclRecord(
        host_id=host_id,
        name=name,
        path=path,
        aces=[_ace_from_mapping(ace, source=kind) for ace in aces],
        acl_status=str(acl_status or "ok"),
        inheritance_enabled=inheritance_enabled,
        kind=kind,
        share_name=share_name,
    )


def _share_records(payload: Mapping[str, Any]) -> list[AclRecord]:
    records: list[AclRecord] = []
    if isinstance(payload.get("hosts"), list):
        host_groups = payload["hosts"]
    else:
        host_groups = [
            {"host_id": payload.get("host_id", ""), "shares": payload.get("shares", [])}
        ]
    for host in host_groups:
        if not isinstance(host, Mapping):
            continue
        host_id = str(host.get("host_id") or "")
        for share in host.get("shares", []) or []:
            if not isinstance(share, Mapping):
                continue
            records.append(
                _record(
                    host_id=host_id,
                    name=str(share.get("name") or ""),
                    path=str(share.get("path") or ""),
                    aces=share.get("aces", []) or [],
                    acl_status=str(share.get("acl_status") or "ok"),
                    kind="share",
                )
            )
    return records


def _ntfs_records(payload: Mapping[str, Any]) -> list[AclRecord]:
    entries = payload.get("entries")
    if entries is None:
        entries = payload.get("shares", [])
    top_host = str(payload.get("host_id") or "")
    records: list[AclRecord] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        inheritance = entry.get("inheritance_enabled")
        records.append(
            _record(
                host_id=str(entry.get("host_id") or top_host),
                name=str(entry.get("name") or ""),
                path=str(entry.get("path") or ""),
                aces=entry.get("ntfs_aces") or entry.get("aces") or [],
                acl_status=str(entry.get("acl_status") or "ok"),
                inheritance_enabled=None if inheritance is None else bool(inheritance),
                kind="ntfs",
            )
        )
    return records


def _printer_records(payload: Mapping[str, Any]) -> list[AclRecord]:
    top_host = str(payload.get("host_id") or "")
    records: list[AclRecord] = []
    for printer in payload.get("printers", []) or []:
        if not isinstance(printer, Mapping):
            continue
        records.append(
            _record(
                host_id=str(printer.get("host_id") or top_host),
                name=str(printer.get("name") or ""),
                aces=printer.get("aces", []) or [],
                acl_status=str(printer.get("acl_status") or "ok"),
                kind="printer",
                share_name=str(printer.get("share_name") or ""),
            )
        )
    return records


def parse_share_records(payload: Mapping[str, Any]) -> list[AclRecord]:
    """Public wrapper used by tests and callers holding an in-memory payload."""
    return _share_records(payload)


def parse_ntfs_records(payload: Mapping[str, Any]) -> list[AclRecord]:
    """Public wrapper used by tests and callers holding an in-memory payload."""
    return _ntfs_records(payload)


def parse_printer_records(payload: Mapping[str, Any]) -> list[AclRecord]:
    """Public wrapper used by tests and callers holding an in-memory payload."""
    return _printer_records(payload)


def parse_subject_records(payload: Mapping[str, Any]) -> list[Subject]:
    """Public wrapper used by tests and callers holding an in-memory payload."""
    return _subject_records(payload)


def _subject_records(payload: Mapping[str, Any]) -> list[Subject]:
    # identities.json keeps users and groups in separate arrays (A68). Older
    # artifacts folded both into ``subjects``; merging both keys makes the loader
    # compatible with either layout without changing the calculator.
    records = [
        *(payload.get("subjects", []) or []),
        *(payload.get("groups", []) or []),
    ]
    subjects: list[Subject] = []
    for record in records:
        if not isinstance(record, Mapping):
            continue
        sid = str(record.get("sid") or "")
        subject_id = str(record.get("id") or record.get("name") or sid)
        if not subject_id:
            continue
        subjects.append(
            Subject(
                id=subject_id,
                sid=sid,
                name=str(record.get("name") or ""),
                kind=str(record.get("kind") or "user"),
                groups=sorted(str(g) for g in record.get("groups", []) or []),
                resolved=bool(record.get("resolved", True)),
                source=str(record.get("source") or "ldap"),
            )
        )
    return sorted(subjects, key=lambda s: (s.kind, s.id, s.sid))


def _read_json(path: Path) -> Mapping[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise PermsError(f"enumeration artifact missing: {path}") from exc
    except Exception as exc:  # noqa: BLE001 - surface parse failures with context
        raise PermsError(f"cannot read enumeration artifact {path}: {exc}") from exc
    if not isinstance(payload, Mapping):
        raise PermsError(f"enumeration artifact {path} is not a JSON object")
    return payload


def load_enumeration_artifacts(enum_dir: str | Path) -> Evidence:
    """Load the Phase 2 artifacts without resolving or flattening anything."""
    directory = Path(enum_dir)
    shares_payload = _read_json(directory / "smb_shares.json")
    ntfs_payload = _read_json(directory / "ntfs_acl.json")
    identity_payload = _read_json(directory / "identities.json")
    printer_path = directory / "printers.json"
    printers_payload = _read_json(printer_path) if printer_path.exists() else {"printers": []}
    return Evidence(
        shares=_share_records(shares_payload),
        ntfs=_ntfs_records(ntfs_payload),
        printers=_printer_records(printers_payload),
        subjects=_subject_records(identity_payload),
        source_paths={
            "smb_shares": str(directory / "smb_shares.json"),
            "ntfs_acl": str(directory / "ntfs_acl.json"),
            "identities": str(directory / "identities.json"),
            "printers": str(printer_path),
        },
    )


# ---------------------------------------------------------------------------
# A43 resource -> ACL resolution
# ---------------------------------------------------------------------------


def _resource_label(resource: Mapping[str, Any]) -> str:
    return str(resource.get("id") or "")


def _resource_name(resource: Mapping[str, Any]) -> str:
    for key in ("share", "queue", "service", "export"):
        value = resource.get(key)
        if value:
            return str(value)
    return ""


def resolve_resource_to_acl(
    resource: Mapping[str, Any],
    *,
    shares: Iterable[AclRecord],
    ntfs: Iterable[AclRecord],
    printers: Iterable[AclRecord],
) -> ResolvedAcl:
    """Select the ACL records for one policy resource (A43.3).

    The function never guesses between multiple same-named ACL records: it returns
    an ``ambiguous_share`` / ``ambiguous_queue`` evidence gap instead.
    """
    host = str(resource.get("host") or "")
    kind = str(resource.get("kind") or "")
    name = _resource_name(resource)
    resource_id = _resource_label(resource)
    policy_path = str(resource.get("path") or "")

    if kind == "smb_share":
        share_candidates = [
            record
            for record in shares
            if record.host_id == host and record.name.lower() == name.lower()
        ]
        if len(share_candidates) > 1:
            return ResolvedAcl(
                resource_id=resource_id,
                host_id=host,
                kind=kind,
                share_name=name,
                status="ambiguous_share",
                evidence_gap="ambiguous_share",
                note=f"{len(share_candidates)} share ACL records named {name!r}",
            )
        share = share_candidates[0] if share_candidates else None

        ntfs_candidates = [
            record
            for record in ntfs
            if record.host_id == host and record.name.lower() == name.lower()
        ]
        if policy_path:
            matched = [
                record
                for record in ntfs_candidates
                if path_matches(
                    record.path,
                    policy_path,
                    share_root=share.path if share else "",
                )
            ]
        else:
            matched = list(ntfs_candidates)
            if len(ntfs_candidates) > 1:
                return ResolvedAcl(
                    resource_id=resource_id,
                    host_id=host,
                    kind=kind,
                    share_name=name,
                    share=share,
                    status="ambiguous_share",
                    evidence_gap="ambiguous_share",
                    note=(
                        f"{len(ntfs_candidates)} NTFS ACL records named {name!r} and no "
                        "policy path disambiguates them"
                    ),
                )

        if len(matched) > 1:
            return ResolvedAcl(
                resource_id=resource_id,
                host_id=host,
                kind=kind,
                share_name=name,
                share=share,
                status="ambiguous_share",
                evidence_gap="ambiguous_share",
                note=(
                    f"{len(matched)} NTFS ACL records match {name!r} path "
                    f"{policy_path!r}"
                ),
            )

        if share is None:
            return ResolvedAcl(
                resource_id=resource_id,
                host_id=host,
                kind=kind,
                share_name=name,
                status="missing_share",
                evidence_gap="missing_share",
                note=f"no share ACL record for {host}:{name}",
            )

        ntfs_record = matched[0] if matched else None
        if ntfs_record is None:
            return ResolvedAcl(
                resource_id=resource_id,
                host_id=host,
                kind=kind,
                share_name=name,
                share=share,
                status="missing_acl_path",
                evidence_gap="missing_acl_path",
                note=(
                    f"no NTFS ACL record for {host}:{name} path {policy_path!r}"
                    if policy_path
                    else f"no NTFS ACL record for {host}:{name}"
                ),
            )
        return ResolvedAcl(
            resource_id=resource_id,
            host_id=host,
            kind=kind,
            share_name=name,
            acl_path=ntfs_record.path,
            share=share,
            ntfs=ntfs_record,
            inheritance_enabled=ntfs_record.inheritance_enabled,
            status="ok",
        )

    if kind == "printer":
        candidates = [
            record
            for record in printers
            if record.host_id == host and record.name.lower() == name.lower()
        ]
        if len(candidates) > 1:
            return ResolvedAcl(
                resource_id=resource_id,
                host_id=host,
                kind=kind,
                share_name=name,
                status="ambiguous_queue",
                evidence_gap="ambiguous_queue",
                note=f"{len(candidates)} printer ACL records named {name!r}",
            )
        if not candidates:
            return ResolvedAcl(
                resource_id=resource_id,
                host_id=host,
                kind=kind,
                share_name=name,
                status="missing_queue",
                evidence_gap="missing_queue",
                note=f"no printer ACL record for {host}:{name}",
            )
        printer = candidates[0]
        return ResolvedAcl(
            resource_id=resource_id,
            host_id=host,
            kind=kind,
            share_name=name,
            printer=printer,
            status="ok",
        )

    if kind == "smb_service":
        return ResolvedAcl(
            resource_id=resource_id,
            host_id=host,
            kind=kind,
            status="not_modelled",
            evidence_gap="not_modelled",
            note="MC-07/MC-08 are configuration findings, not ACL calculations",
        )

    if kind in {"cups_queue", "nfs_export"}:
        return ResolvedAcl(
            resource_id=resource_id,
            host_id=host,
            kind=kind,
            status="deferred",
            evidence_gap="deferred",
            note=f"{kind} is outside the Phase 3 ACL calculator",
        )

    return ResolvedAcl(
        resource_id=resource_id,
        host_id=host,
        kind=kind,
        status="unsupported_kind",
        evidence_gap="unsupported_kind",
        note=f"unsupported resource kind {kind!r}",
    )


# ---------------------------------------------------------------------------
# Subject index — trust Phase 2 groups, never flatten again
# ---------------------------------------------------------------------------


def _is_authenticated(subject: Subject) -> bool:
    return subject.kind != "group" and subject.kind != "guest" and subject.id != "guest"


@dataclass
class SubjectIndex:
    """SID → subject lookup built from Phase 2's already-expanded groups."""

    subjects: dict[str, Subject] = field(default_factory=dict)
    sid_to_subject_ids: dict[str, set[str]] = field(default_factory=dict)
    group_names: dict[str, str] = field(default_factory=dict)
    applicable: dict[str, frozenset[str]] = field(default_factory=dict)
    empty_group_subjects: list[str] = field(default_factory=list)
    unresolved_subjects: list[str] = field(default_factory=list)
    universal_sids: frozenset[str] = UNIVERSAL_SIDS

    @classmethod
    def build(
        cls,
        subjects: Iterable[Subject],
        *,
        universal_sids: frozenset[str] = UNIVERSAL_SIDS,
        strict: bool = False,
        policy_subject_ids: Iterable[str] | None = None,
    ) -> "SubjectIndex":
        index = cls(universal_sids=universal_sids)
        tracked_ids = set(policy_subject_ids) if policy_subject_ids is not None else None
        for subject in subjects:
            index.subjects[subject.id] = subject
            if subject.kind == "group" and subject.sid:
                index.group_names[subject.sid] = subject.name

        for subject in index.subjects.values():
            if subject.kind == "group":
                continue
            in_scope = tracked_ids is None or subject.id in tracked_ids
            if in_scope and not subject.sid:
                index.unresolved_subjects.append(subject.id)
            if in_scope and not subject.groups and subject.id != "guest":
                index.empty_group_subjects.append(subject.id)

            sids = {subject.sid} if subject.sid else set()
            sids.update(subject.groups)
            if _is_authenticated(subject):
                sids.update(index.universal_sids)
            index.applicable[subject.id] = frozenset(sids)
            for sid in sids:
                index.sid_to_subject_ids.setdefault(sid, set()).add(subject.id)

        index.empty_group_subjects.sort()
        index.unresolved_subjects.sort()
        if strict and index.empty_group_subjects:
            raise PermsError(
                "Phase 2 identity integrity error: user subject(s) have an empty "
                f"group list: {', '.join(index.empty_group_subjects)}"
            )
        return index

    def sids_for(self, subject_id: str) -> frozenset[str]:
        return self.applicable.get(subject_id, frozenset())

    def subjects_for_sid(self, sid: str) -> set[str]:
        return set(self.sid_to_subject_ids.get(sid, set()))

    def name_for_sid(self, sid: str) -> str:
        return self.group_names.get(sid, "")


def build_policy_subjects(
    policy: Mapping[str, Any],
    identities: Iterable[Subject],
) -> list[Subject]:
    """Join policy subjects to Phase 2 identities by id.

    Missing identities are preserved as unresolved subjects with an empty group
    list; the calculator turns that into an explicit evidence gap instead of
    silently deciding "no access" (R3).
    """
    identity_by_id = {subject.id.lower(): subject for subject in identities}
    result: list[Subject] = []
    for record in policy.get("subjects", []) or []:
        if not isinstance(record, Mapping):
            continue
        subject_id = str(record.get("id") or "")
        if not subject_id:
            continue
        found = identity_by_id.get(subject_id.lower())
        if found is not None:
            result.append(replace(found, id=subject_id) if found.id != subject_id else found)
            continue
        role = str(record.get("role") or "user")
        kind = "guest" if role == "guest" else "service" if role == "service" else "user"
        result.append(
            Subject(
                id=subject_id,
                sid="",
                name=str(record.get("display_name") or subject_id),
                kind=kind,
                groups=[],
                resolved=False,
                source="policy-only",
            )
        )
    return sorted(result, key=lambda s: s.id)


def policy_group_gaps(
    policy: Mapping[str, Any],
    index: SubjectIndex,
) -> list[dict[str, str]]:
    """Surface policy-declared group names missing from Phase 2 ``groups``.

    Universal built-ins are exempt because Phase 3 applies them explicitly (Q3).
    """
    universal_names = {"everyone", "authenticated users"}
    gaps: list[dict[str, str]] = []
    for record in policy.get("subjects", []) or []:
        if not isinstance(record, Mapping):
            continue
        subject_id = str(record.get("id") or "")
        subject = index.subjects.get(subject_id)
        if subject is None or not subject.groups:
            continue
        resolved_names = {
            index.group_names.get(sid, "").lower() for sid in subject.groups
        }
        for declared in record.get("groups", []) or []:
            name = str(declared)
            if name.lower() in universal_names or name.lower() in resolved_names:
                continue
            gaps.append(
                {
                    "subject": subject_id,
                    "group": name,
                    "kind": "unresolved_policy_group",
                    "note": "policy group not present in Phase 2 transitive groups",
                }
            )
    return sorted(gaps, key=lambda g: (g["subject"], g["group"]))
