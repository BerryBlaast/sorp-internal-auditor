"""Effective-permission calculator (Phase 3).

Rules implemented here:

* R1 — an explicit deny for an operation wins over any allow, regardless of ACE
  order. Ordering is irrelevant because each layer unions allows and denies, then
  subtracts the deny set.
* R2 — effective = share-rights ∩ NTFS-rights. MC-01 (share open / NTFS closed)
  and the inverse direction both reduce to the intersection.
* R5/Q4 — the ACE list is authoritative. ``inherited`` is reason-chain metadata;
  ``inheritance_enabled`` is recorded but never used to filter an ACE.
* R8 — printer queues additionally expose ``print`` and ``manage``; any operation
  outside the policy vocabulary is rejected.

The module imports only the standard library plus ``sorp.models`` (R7).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from sorp.models import ALLOWED_OPS, Ace, EffectivePermission, ReasonStep, Subject
from sorp.perms.resolve import (
    UNIVERSAL_SIDS,
    Evidence,
    PermsError,
    ResolvedAcl,
    SubjectIndex,
    build_policy_subjects,
    policy_group_gaps,
    resolve_resource_to_acl,
)

# ---------------------------------------------------------------------------
# Access-mask decomposition
# ---------------------------------------------------------------------------

FILE_ALL_ACCESS = 0x1F01FF
SHARE_FULL = 0x1F01FF
SHARE_CHANGE = 0x1301BF
SHARE_READ = 0x120089
FILE_GENERIC_READ = 0x120089
FILE_GENERIC_WRITE = 0x120116
FILE_GENERIC_EXECUTE = 0x1200A0

#: Exact composite masks are decomposed before per-bit matching. In Windows,
#: ``SHARE_CHANGE`` / NTFS ``Modify`` (``0x1301BF``) includes ``DELETE`` (0x10000)
#: and grants list, read, write, and delete.
_FILE_COMPOSITES: dict[int, tuple[str, ...]] = {
    FILE_ALL_ACCESS: ("list", "read", "write", "delete", "manage"),
    SHARE_CHANGE: ("list", "read", "write", "delete"),
    SHARE_READ: ("list", "read"),
    FILE_GENERIC_READ: ("list", "read"),
    FILE_GENERIC_WRITE: ("write",),
    # ``execute`` is not in the policy vocabulary; FILE_GENERIC_EXECUTE does not
    # grant file content read (FILE_READ_DATA is unset).
    FILE_GENERIC_EXECUTE: (),
}

_FILE_BITS: dict[int, tuple[str, ...]] = {
    0x00000001: ("list", "read"),       # FILE_READ_DATA / FILE_LIST_DIRECTORY
    0x00000002: ("write",),             # FILE_WRITE_DATA
    0x00000004: ("write",),             # FILE_APPEND_DATA
    0x00000040: ("delete",),            # FILE_DELETE_CHILD
    0x00010000: ("delete",),            # DELETE
    0x00040000: ("manage",),            # WRITE_DAC
    0x00080000: ("manage",),            # WRITE_OWNER
    0x10000000: ("list", "read", "write", "delete", "manage"),  # GENERIC_ALL
    0x40000000: ("write",),             # GENERIC_WRITE
    0x80000000: ("list", "read"),       # GENERIC_READ
}

#: Printer rights: PRINTER_ACCESS_USE is ``print``, PRINTER_ACCESS_ADMINISTER is
#: ``manage``; WRITE_DAC / WRITE_OWNER also count as manage (R8).
PRINTER_ALL_ACCESS = 0xF000C
_PRINTER_COMPOSITES: dict[int, tuple[str, ...]] = {
    PRINTER_ALL_ACCESS: ("print", "manage", "delete"),
    FILE_ALL_ACCESS: ("list", "read", "write", "delete", "manage", "print"),
}
_PRINTER_BITS: dict[int, tuple[str, ...]] = {
    0x00000001: ("list", "read"),
    0x00000002: ("write",),
    0x00000004: ("manage",),            # PRINTER_ACCESS_ADMINISTER
    0x00000008: ("print",),             # PRINTER_ACCESS_USE
    0x00000040: ("manage",),            # PRINTER_ACCESS_MANAGE_LIMITS
    0x00000080: ("read",),
    0x00010000: ("delete",),
    0x00020000: ("read",),              # READ_CONTROL (queue metadata)
    0x00040000: ("manage",),            # WRITE_DAC
    0x00080000: ("manage",),            # WRITE_OWNER
    0x10000000: ("list", "read", "write", "delete", "manage", "print"),  # GENERIC_ALL
    0x20000000: ("print",),             # GENERIC_EXECUTE
    0x40000000: ("write",),             # GENERIC_WRITE
    0x80000000: ("list", "read"),       # GENERIC_READ
}


def ops_for_mask(mask: int, *, layer: str = "ntfs") -> set[str]:
    """Return the policy operations encoded by one access mask.

    ``layer`` is ``share``, ``ntfs``, or ``printer``. The result may contain only
    names in :data:`sorp.models.ALLOWED_OPS`.
    """
    if layer == "printer":
        composites, bits = _PRINTER_COMPOSITES, _PRINTER_BITS
    else:
        composites, bits = _FILE_COMPOSITES, _FILE_BITS
    if mask in composites:
        return set(composites[mask])
    ops: set[str] = set()
    for bit, names in bits.items():
        if mask & bit:
            ops.update(names)
    return ops


# ---------------------------------------------------------------------------
# Layer evaluation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Contribution:
    ace: Ace
    ops: tuple[str, ...]
    layer: str


def _vocabulary(ops: Iterable[str]) -> frozenset[str]:
    vocab = frozenset(str(op) for op in ops)
    if not vocab:
        raise PermsError("ops vocabulary must not be empty")
    unknown = vocab - ALLOWED_OPS
    if unknown:
        raise PermsError(
            f"unknown op(s) {sorted(unknown)}; allowed: {sorted(ALLOWED_OPS)}"
        )
    return vocab


def _collect(
    aces: Iterable[Ace],
    subject_sids: frozenset[str],
    *,
    layer: str,
    vocabulary: frozenset[str],
) -> tuple[set[str], set[str], list[_Contribution]]:
    """Union allow/deny operations for the matching ACEs in one layer."""
    allow: set[str] = set()
    deny: set[str] = set()
    contributions: list[_Contribution] = []
    for ace in aces:
        if ace.sid not in subject_sids:
            continue
        if ace.access_type not in {"allow", "deny"}:
            continue
        # INHERIT_ONLY_ACE (IO) applies only to child objects, never to the object itself.
        if "IO" in ace.inheritance:
            continue
        ops = {
            op for op in ops_for_mask(ace.mask, layer=layer) if op in vocabulary
        }
        if not ops:
            continue
        contributions.append(_Contribution(ace=ace, ops=tuple(sorted(ops)), layer=layer))
        if ace.access_type == "deny":
            deny.update(ops)
        else:
            allow.update(ops)
    return allow, deny, contributions


def _reason_steps(
    contributions: Iterable[_Contribution],
    *,
    effective: set[str],
    layer_allows: Mapping[str, set[str]],
) -> list[ReasonStep]:
    steps: list[ReasonStep] = []
    for contribution in contributions:
        ace = contribution.ace
        if ace.access_type == "deny":
            contributed = bool(set(contribution.ops) & layer_allows.get(contribution.layer, set()))
        else:
            contributed = bool(set(contribution.ops) & effective)
        steps.append(
            ReasonStep(
                source=contribution.layer,
                sid=ace.sid,
                name=ace.name,
                type=ace.access_type,
                rights=list(contribution.ops),
                mask=ace.mask,
                inherited=ace.inherited,
                contributed_to_effective_ops=contributed,
            )
        )
        # A67: UNIVERSAL_SIDS includes BUILTIN\Users (S-1-5-32-545), implicit
        # for every authenticated domain user via Domain Users.
        if ace.sid in UNIVERSAL_SIDS:
            steps.append(
                ReasonStep(
                    source="well_known_universal",
                    sid=ace.sid,
                    name=ace.name or ace.sid,
                    type=ace.access_type,
                    rights=list(contribution.ops),
                    mask=ace.mask,
                    inherited=ace.inherited,
                    contributed_to_effective_ops=contributed,
                    note=f"auto-applied to authenticated subjects on {contribution.layer}",
                )
            )
    return steps


def _default_deny_step(layer: str) -> ReasonStep:
    return ReasonStep(
        source="evidence",
        type="evidence",
        note=(
            f"no matching {layer} ACE for this subject; default-deny is the "
            "policy baseline"
        ),
        contributed_to_effective_ops=False,
    )


def _gap(
    subject: Subject,
    resolved: ResolvedAcl,
    *,
    code: str,
    note: str,
) -> EffectivePermission:
    step = ReasonStep(
        source="evidence",
        type="evidence",
        note=note or code,
        contributed_to_effective_ops=False,
    )
    return EffectivePermission(
        subject=subject.id,
        resource=resolved.resource_id,
        effective_ops=[],
        denied_ops=[],
        reason_chain=[step],
        computed=True,
        evidence_insufficient=True,
        evidence_gap=code,
        inheritance_enabled=resolved.inheritance_enabled,
        acl_path=resolved.acl_path,
        share_acl_status=resolved.share.acl_status if resolved.share else "",
        ntfs_acl_status=resolved.ntfs.acl_status if resolved.ntfs else "",
        printer_acl_status=resolved.printer.acl_status if resolved.printer else "",
    )


def _statuses(resolved: ResolvedAcl) -> dict[str, str]:
    return {
        "share_acl_status": resolved.share.acl_status if resolved.share else "",
        "ntfs_acl_status": resolved.ntfs.acl_status if resolved.ntfs else "",
        "printer_acl_status": resolved.printer.acl_status if resolved.printer else "",
    }


def compute_permission(
    subject: Subject,
    resolved: ResolvedAcl,
    *,
    index: SubjectIndex,
    ops_vocabulary: Iterable[str] = ALLOWED_OPS,
) -> EffectivePermission:
    """Compute one subject/resource effective permission with a reason chain."""
    vocabulary = _vocabulary(ops_vocabulary)

    # R3: an empty group list is a Phase 2 integrity error. Surface it as an
    # explicit evidence gap; never treat it as "no group access".
    if subject.id in index.empty_group_subjects:
        return _gap(
            subject,
            resolved,
            code="empty_groups",
            note=(
                "Phase 2 identity integrity error: subject has an empty group list; "
                "R3 requires surfacing, not re-resolving"
            ),
        )

    if not resolved.computable:
        return _gap(
            subject,
            resolved,
            code=resolved.evidence_gap or resolved.status,
            note=resolved.note,
        )

    subject_sids = index.sids_for(subject.id)
    statuses = _statuses(resolved)

    if resolved.kind == "smb_share":
        if resolved.share is None or resolved.ntfs is None:
            return _gap(
                subject,
                resolved,
                code="missing_acl",
                note="share or NTFS ACL record missing",
            )
        if resolved.share.acl_status != "ok" or resolved.ntfs.acl_status != "ok":
            return _gap(
                subject,
                resolved,
                code="acl_unavailable",
                note="share or NTFS ACL could not be read; evidence gap, not a decision",
            )

        share_allow, share_deny, share_contrib = _collect(
            resolved.share.aces, subject_sids, layer="share", vocabulary=vocabulary
        )
        ntfs_allow, ntfs_deny, ntfs_contrib = _collect(
            resolved.ntfs.aces, subject_sids, layer="ntfs", vocabulary=vocabulary
        )
        share_effective = share_allow - share_deny
        ntfs_effective = ntfs_allow - ntfs_deny
        # R2: the most restrictive layer wins; never union the two layers.
        effective = share_effective & ntfs_effective
        denied = share_deny | ntfs_deny
        steps = _reason_steps(
            [*share_contrib, *ntfs_contrib],
            effective=effective,
            layer_allows={"share": share_allow, "ntfs": ntfs_allow},
        )
        if not steps:
            steps = [_default_deny_step("share/NTFS")]
        return EffectivePermission(
            subject=subject.id,
            resource=resolved.resource_id,
            effective_ops=sorted(effective),
            denied_ops=sorted(denied),
            reason_chain=steps,
            computed=True,
            inheritance_enabled=resolved.inheritance_enabled,
            acl_path=resolved.acl_path,
            **statuses,
        )

    if resolved.kind == "printer":
        if resolved.printer is None:
            return _gap(
                subject, resolved, code="missing_acl", note="printer ACL record missing"
            )
        if resolved.printer.acl_status != "ok":
            return _gap(
                subject,
                resolved,
                code="A39",
                note=(
                    "A39: printer queue ACL unavailable; this is an evidence gap, "
                    "not evidence of no access or full access"
                ),
            )
        allow, deny, contributions = _collect(
            resolved.printer.aces, subject_sids, layer="printer", vocabulary=vocabulary
        )
        effective = allow - deny
        steps = _reason_steps(
            contributions, effective=effective, layer_allows={"printer": allow}
        )
        if not steps:
            steps = [_default_deny_step("printer")]
        return EffectivePermission(
            subject=subject.id,
            resource=resolved.resource_id,
            effective_ops=sorted(effective),
            denied_ops=sorted(deny),
            reason_chain=steps,
            computed=True,
            inheritance_enabled=resolved.inheritance_enabled,
            acl_path=resolved.acl_path,
            **statuses,
        )

    return _gap(
        subject,
        resolved,
        code=resolved.evidence_gap or "not_modelled",
        note=resolved.note or f"resource kind {resolved.kind!r} has no ACL calculator",
    )


def _policy_resources(policy: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [
        resource
        for resource in policy.get("resources", []) or []
        if isinstance(resource, Mapping) and resource.get("id")
    ]


def compute_policy_permissions(
    policy: Mapping[str, Any],
    evidence: Evidence,
    *,
    ops_vocabulary: Iterable[str] | None = None,
    strict_groups: bool = False,
) -> dict[str, Any]:
    """Compute the full policy subject × resource matrix (Q2)."""
    vocabulary = _vocabulary(
        ops_vocabulary if ops_vocabulary is not None else policy.get("ops_vocabulary") or ALLOWED_OPS
    )
    subjects = build_policy_subjects(policy, evidence.subjects)
    # Include identity group records so policy-declared group names can be checked
    # and names resolve, but evaluate only policy subjects.
    index = SubjectIndex.build(
        [*evidence.subjects, *subjects],
        strict=strict_groups,
        policy_subject_ids=[subject.id for subject in subjects],
    )

    resources = _policy_resources(policy)
    resolved = {
        str(resource["id"]): resolve_resource_to_acl(
            resource,
            shares=evidence.shares,
            ntfs=evidence.ntfs,
            printers=evidence.printers,
        )
        for resource in resources
    }

    permissions: list[EffectivePermission] = []
    for subject in subjects:
        for resource in resources:
            resource_id = str(resource["id"])
            permissions.append(
                compute_permission(
                    subject,
                    resolved[resource_id],
                    index=index,
                    ops_vocabulary=vocabulary,
                )
            )

    gaps: list[dict[str, str]] = []
    for resource_id, record in sorted(resolved.items()):
        if record.computable:
            continue
        gaps.append(
            {
                "resource": resource_id,
                "kind": "resource_evidence",
                "code": record.evidence_gap or record.status,
                "note": record.note,
            }
        )
    gaps.extend(policy_group_gaps(policy, index))

    return {
        "schema_version": "1.0",
        "lab_id": str(policy.get("lab_id") or ""),
        "policy_id": str(policy.get("policy_id") or ""),
        "phase3_status": "APPROVED-AS-IN-PROGRESS",
        "r6_note": (
            "R6 real-ACL validation deferred to Phase 4 entry per A42; this artifact "
            "was computed from Phase 2 evidence, not a live fs01 capture."
        ),
        "ops_vocabulary": sorted(vocabulary),
        "permissions": [permission.to_dict() for permission in permissions],
        "summary": {
            "pairs": len(permissions),
            "effective_permissions_computed": len(permissions),
            "subjects": sorted(subject.id for subject in subjects),
            "resources": sorted(str(resource["id"]) for resource in resources),
            "evidence_insufficient": sum(
                1 for permission in permissions if permission.evidence_insufficient
            ),
            "evidence_gaps": sorted(
                gaps,
                key=lambda gap: (
                    gap.get("resource", gap.get("subject", "")),
                    gap.get("code", gap.get("kind", "")),
                ),
            ),
            "empty_group_subjects": index.empty_group_subjects,
            "unresolved_subjects": index.unresolved_subjects,
        },
    }
