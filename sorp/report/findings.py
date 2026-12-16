"""Per-finding card assembly for the Phase 6 report.

The finding set is the confirmed SORP results from ``eval/comparison.json``:

* access findings (Line A): MC-03, MC-04, MC-05, MC-09, MC-16;
* latent findings (Line B only): MC-01, MC-02.

Each card carries catalog metadata, host/resource, affected subjects, the
effective-permission ``reason_chain`` entries that contributed, observation
``obs_id`` + ``evidence_path`` references, CVSS 3.1 vector/score with a
justification naming the operations and evidence, the inherited catalog band
plus the S×E×P decomposition, and Phase 6 remediation guidance.

Remediation text is deliberately **descriptive intent** authored from the
catalog's ``Intended`` state and entry notes (A77).  Executable commands are
Phase 7's responsibility; the frozen catalog is not modified.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

from sorp.report.cvss import (
    build_cvss,
    vector_for_access,
    vector_for_latent,
)
from sorp.report.severity import (
    assess_finding,
    latent_principal_privileges,
    sort_findings,
)

#: Label carried on every remediation block (A77).
REMEDIATION_LABEL = (
    "Phase 6 guidance — descriptive intent (executable remediation commands are "
    "Phase 7, A77)"
)

#: Deterministic per-MC remediation intent authored from the catalog Intended
#: state + entry notes. The catalog stays frozen; no commands are emitted.
REMEDIATION: dict[str, str] = {
    "MC-01": (
        "Remove the Everyone/Authenticated Users share-level Full Control/Change "
        "over-grant on HR_Shared; restrict the share ACL to HR staff and IT so it "
        "matches the HR-only NTFS ACL."
    ),
    "MC-02": (
        "Remove Authenticated Users Modify from the Finance_Shared NTFS ACL; keep "
        "NTFS restricted to Finance staff and IT so the share ACL no longer masks "
        "an NTFS-layer over-grant."
    ),
    "MC-03": (
        "Restore NTFS inheritance and remove the GG_Sales_EMEA Modify ACE on "
        "C:\\Shares\\Sales\\Q4; restrict Q4 NTFS access to IT (and explicitly "
        "model any approved manager exception)."
    ),
    "MC-04": (
        "Resolve and remove the orphaned SID S-1-5-21-1664528473-1905383713-4079965525-1116 "
        "Full Control ACE from the IT_Admin NTFS ACL; remove consultant's "
        "out-of-policy GG_IT_Admins membership so IT_Admin stays IT-only."
    ),
    "MC-05": (
        "Restrict the Public share and NTFS ACLs to read-only for staff "
        "(list,read), removing Everyone Full Control and the broad "
        "write/delete/manage rights."
    ),
    "MC-06": (
        "Rebuild the DL_HR_Managers nesting so GG_Sales_Staff is not a member and "
        "scope the HR_Shared ACE to DL_HR_Managers/HR staff and IT; re-verify "
        "after the AD group direction is corrected (A73)."
    ),
    "MC-07": (
        "Disable the Guest account and set RestrictNullSessAccess=1 / clear "
        "NullSessionShares so anonymous SMB tree connects are refused; retain "
        "configuration-state verification rather than an access probe (A51)."
    ),
    "MC-08": (
        "Require SMB signing on fs01; real signing is already required (A75), so "
        "this remains a hardening-control check outside the access denominator."
    ),
    "MC-09": (
        "Remove Authenticated Users Change from the Sales_Shared share ACL and "
        "keep share access limited to Sales staff and IT, matching the NTFS ACL."
    ),
    "MC-10": (
        "Restrict the SORP-HR printer queue ACL to HR users (print only) and IT "
        "(manage); remove Everyone Manage documents once queue ACLs can be read "
        "and written (A39)."
    ),
    "MC-11": (
        "Restrict MFP01 management/print exposure on IPP 631 and RAW 9100 to an "
        "authenticated server-mediated path and segment the device interfaces."
    ),
    "MC-12": (
        "Configure the PRN-CUPS-01 CUPS queue with authenticated access restricted "
        "to Sales staff and IT instead of AuthType None / Allow all."
    ),
    "MC-13": (
        "Remove guest ok from finance_archive, set valid users to Finance staff and "
        "IT, and replace POSIX mode 0777 with least-privilege ownership and mode."
    ),
    "MC-14": (
        "Correct force group and create mask on sales_drop so new files inherit the "
        "Sales group and least-privilege permissions instead of finance/0777."
    ),
    "MC-15": (
        "Remove guest ok and map to guest=bad user from lnx01 public; require "
        "authenticated staff read-only access."
    ),
    "MC-16": (
        "Remove Authenticated Users Read from the IT_Admin share ACL so only IT "
        "can list/read share metadata; keep NTFS content restricted to IT."
    ),
    "D-NFS-01": "Deferred NFS entry; out of scope while NFS is deferred (A25).",
    "D-NFS-02": "Deferred NFS entry; out of scope while NFS is deferred (A25).",
}


def remediation_for(mc_id: str) -> str:
    """Return the deterministic Phase 6 remediation intent for an MC."""
    text = REMEDIATION.get(str(mc_id))
    if not text:
        raise KeyError(f"no remediation intent authored for {mc_id!r}")
    return text


def _cat_get(entry: Any, key: str, default: Any = "") -> Any:
    if isinstance(entry, Mapping):
        return entry.get(key, default)
    return getattr(entry, key, default)


def _ordered_ops(ops: Iterable[str], policy: Mapping[str, Any]) -> list[str]:
    values = {str(op).strip().lower() for op in ops if str(op).strip()}
    vocabulary = [str(op).strip().lower() for op in (policy.get("ops_vocabulary") or [])]
    ordered = [op for op in vocabulary if op in values]
    ordered.extend(sorted(op for op in values if op not in set(vocabulary)))
    return ordered


def _clean_chain_entry(entry: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "source": entry.get("source", ""),
        "name": entry.get("name", ""),
        "sid": entry.get("sid", ""),
        "rights": list(entry.get("rights") or []),
        "inherited": entry.get("inherited"),
        "mask": entry.get("mask"),
        "type": entry.get("type", ""),
        "note": entry.get("note", ""),
        "contributed_to_effective_ops": bool(
            entry.get("contributed_to_effective_ops")
        ),
    }


def _dedupe_reason_chain(entries: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[Any, ...]] = set()
    output: list[dict[str, Any]] = []
    for entry in entries:
        cleaned = _clean_chain_entry(entry)
        key = (
            cleaned["source"],
            cleaned["name"],
            cleaned["sid"],
            tuple(cleaned["rights"]),
            cleaned["inherited"],
            cleaned["mask"],
            cleaned["type"],
            cleaned["note"],
        )
        if key in seen:
            continue
        seen.add(key)
        output.append(cleaned)
    return output


def _subject_permission(
    permission: Mapping[str, Any] | None, *, policy: Mapping[str, Any]
) -> dict[str, Any] | None:
    if not permission:
        return None
    contributing = [
        entry
        for entry in (permission.get("reason_chain") or [])
        if entry.get("contributed_to_effective_ops")
    ]
    return {
        "subject": permission.get("subject", ""),
        "resource": permission.get("resource", ""),
        "computed": bool(permission.get("computed")),
        "effective_ops": _ordered_ops(
            permission.get("effective_ops") or [], policy
        ),
        "allowed_ops": _ordered_ops(permission.get("allowed_ops") or [], policy),
        "denied_ops": _ordered_ops(permission.get("denied_ops") or [], policy),
        "evidence_insufficient": bool(permission.get("evidence_insufficient")),
        "evidence_gap": permission.get("evidence_gap", ""),
        "ntfs_acl_status": permission.get("ntfs_acl_status", ""),
        "share_acl_status": permission.get("share_acl_status", ""),
        "printer_acl_status": permission.get("printer_acl_status", ""),
        "inheritance_enabled": permission.get("inheritance_enabled"),
        "acl_path": permission.get("acl_path", ""),
        "reason_chain": _dedupe_reason_chain(contributing),
    }


def _latent_aces(record: Mapping[str, Any]) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for item in record.get("latent_evidence") or []:
        principal = str(item.get("principal") or "")
        layer = str(item.get("layer") or "")
        key = (principal, layer)
        bucket = grouped.setdefault(
            key,
            {"principal": principal, "layer": layer, "rights": set(), "contributed": False},
        )
        bucket["rights"] |= set(item.get("rights") or [])
        bucket["contributed"] = bucket["contributed"] or bool(item.get("contributed"))
    output = []
    for key in sorted(grouped):
        bucket = grouped[key]
        output.append(
            {
                "principal": bucket["principal"],
                "layer": bucket["layer"],
                "rights": sorted(bucket["rights"]),
                "contributed": bucket["contributed"],
            }
        )
    return output


def _is_unresolved_principal(principal: str) -> bool:
    """Return True when a principal is an unresolved domain SID (e.g. orphan)."""
    value = str(principal or "")
    return value.startswith("S-1-5-21-")


def _access_evidence(
    record: Mapping[str, Any],
    *,
    obs_index: Mapping[str, Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    by_subject: dict[str, list[dict[str, Any]]] = {}
    all_items: list[dict[str, Any]] = []
    for item in record.get("access_evidence") or []:
        obs_id = str(item.get("obs_id") or "")
        obs = obs_index.get(obs_id, {})
        subject = str(item.get("subject") or obs.get("subject") or "")
        entry = {
            "obs_id": obs_id,
            "evidence_path": str(obs.get("evidence_path") or ""),
            "subject": subject,
            "op": str(item.get("op") or obs.get("op") or ""),
            "observed": str(obs.get("observed") or ""),
            "expected": str(obs.get("expected") or ""),
            "timestamp_utc": str(obs.get("timestamp_utc") or ""),
            "resource": str(obs.get("resource") or record.get("resource") or ""),
            "cause": str(item.get("cause") or ""),
            "groups": list(item.get("groups") or []),
        }
        by_subject.setdefault(subject, []).append(entry)
        all_items.append(entry)
    all_items.sort(key=lambda e: (e["subject"], e["op"], e["obs_id"]))
    for subject in by_subject:
        by_subject[subject].sort(key=lambda e: (e["op"], e["obs_id"]))
    return all_items, by_subject


def _policy_subject(policy: Mapping[str, Any], subject_id: str) -> Mapping[str, Any]:
    for subject in policy.get("subjects") or []:
        if subject.get("id") == subject_id:
            return subject
    return {}


def _policy_resource(policy: Mapping[str, Any], resource_id: str) -> Mapping[str, Any]:
    for resource in policy.get("resources") or []:
        if resource.get("id") == resource_id:
            return resource
    return {}


def _grants_map(policy: Mapping[str, Any]) -> dict[tuple[str, str], set[str]]:
    grants: dict[tuple[str, str], set[str]] = {}
    for grant in policy.get("grants") or []:
        subject = str(grant.get("subject") or "")
        resource = str(grant.get("resource") or "")
        ops = {str(op).strip().lower() for op in (grant.get("ops") or [])}
        grants.setdefault((subject, resource), set()).update(ops)
    return grants


def _effective_overgrant_ops(
    *,
    resource: str,
    subjects: Sequence[str],
    permission_index: Mapping[tuple[str, str], Mapping[str, Any]],
    grants: Mapping[tuple[str, str], set[str]],
) -> set[str]:
    ops: set[str] = set()
    for subject in subjects:
        permission = permission_index.get((resource, subject))
        if not permission:
            continue
        if not permission.get("computed") or permission.get("evidence_insufficient"):
            continue
        effective = {str(op).lower() for op in (permission.get("effective_ops") or [])}
        granted = grants.get((resource, subject), set())
        ops |= effective - granted
    return ops


def _evidence_summary(items: Sequence[Mapping[str, Any]]) -> str:
    return "; ".join(
        f"{item['subject']} {item['op']} (obs {item['obs_id']}, {item['evidence_path']})"
        for item in items
    )


def _access_justification(
    *,
    resource: str,
    host: str,
    exposure_ops: Sequence[str],
    cvss_subjects: Sequence[str],
    evidence: Sequence[Mapping[str, Any]],
    identity_contaminated: bool,
    identity_groups: Sequence[str],
) -> str:
    ops_text = ", ".join(exposure_ops) if exposure_ops else "none recorded"
    subjects_text = ", ".join(cvss_subjects) if cvss_subjects else "affected subjects"
    ev_text = _evidence_summary(evidence) if evidence else "no observation references"
    justification = (
        f"Access finding on {resource} ({host}). Actual over-granted effective "
        f"operations for {subjects_text} are {ops_text} (derived from "
        f"effective.json minus policy grants, with observations.jsonl allow "
        f"evidence: {ev_text}). AV:N/AC:L/PR:L/UI:N/S:U because a low-privilege "
        f"authenticated subject reached the resource over SMB; availability is "
        f"N (not exercised); confidentiality/integrity reflect whether read/list "
        f"or write/delete/manage was actually reachable."
    )
    if identity_contaminated:
        groups_text = ", ".join(identity_groups) if identity_groups else "an out-of-policy group"
        justification += (
            f" Identity cause: access is granted through out-of-policy membership "
            f"in {groups_text}, not the catalogued ACE (A70 keeps it in Line A and "
            f"labels the cause)."
        )
    return justification


def _latent_justification(
    *,
    resource: str,
    host: str,
    latent_aces: Sequence[Mapping[str, Any]],
    rationale: str,
) -> str:
    ace_text = "; ".join(
        f"{ace['principal']} [{ace['layer']}: {', '.join(ace['rights'])}]"
        for ace in latent_aces
    )
    return (
        f"Latent ACL over-grant on {resource} ({host}); no effective access was "
        f"observed because the share∩NTFS intersection masks the grant "
        f"({rationale}). Catalogue of masked ACEs: {ace_text or 'none'}. "
        f"AC:H because a second-layer ACL change is required to expose it; C:L "
        f"for potential disclosure of metadata/content, I:N and A:N because no "
        f"write/delete/availability impact is presently effective."
    )


def _build_one(
    record: Mapping[str, Any],
    *,
    catalog_map: Mapping[str, Any],
    policy: Mapping[str, Any],
    observations_by_id: Mapping[str, Mapping[str, Any]],
    permission_index: Mapping[tuple[str, str], Mapping[str, Any]],
    grants: Mapping[tuple[str, str], set[str]],
) -> dict[str, Any]:
    mc = str(record.get("mc") or "")
    entry = catalog_map.get(mc)
    if entry is None:
        raise KeyError(f"catalog entry missing for {mc!r}")
    resource = str(record.get("resource") or _cat_get(entry, "resource", ""))
    host = str(record.get("host") or _cat_get(entry, "host", ""))
    kind = str(record.get("kind") or "")
    if kind not in {"access", "latent"}:
        kind = "access" if record.get("access_evidence") else "latent"

    policy_resource = _policy_resource(policy, resource)
    sensitivity = str(policy_resource.get("sensitivity") or "low")
    subjects_policy = list(policy.get("subjects") or [])

    evidence, evidence_by_subject = _access_evidence(
        record, obs_index=observations_by_id
    )
    access_subjects = sorted(evidence_by_subject)
    latent_aces = _latent_aces(record)

    if kind == "access":
        affected_subjects = access_subjects
        privilege_levels = [
            str(_policy_subject(policy, subj).get("privilege") or "standard")
            for subj in affected_subjects
        ] or ["standard"]
        violating_ops = _ordered_ops(
            {item["op"] for item in evidence}, policy
        )
        # CVSS follows the catalogued subjects when present; identity-caused
        # extras that belong to another MC on a shared resource (e.g. MC-16 vs
        # MC-04 on fs01.it_admin) are not allowed to double-count.
        catalogued_subjects = sorted(
            {
                str(item["subject"])
                for item in evidence
                if str(item.get("cause") or "") == "catalogued"
            }
        )
        cvss_subjects = catalogued_subjects or affected_subjects
        exposure_ops_set = _effective_overgrant_ops(
            resource=resource,
            subjects=cvss_subjects,
            permission_index=permission_index,
            grants=grants,
        )
        exposure_ops_set |= {str(item["op"]).lower() for item in evidence}
        exposure_ops = _ordered_ops(exposure_ops_set, policy)
        if not exposure_ops:
            exposure_ops = violating_ops

        identity_subjects = [
            subj
            for subj in affected_subjects
            if any(
                str(item.get("cause") or "") == "identity"
                for item in evidence_by_subject.get(subj, [])
            )
        ]
        identity_groups = sorted(
            {
                group
                for item in evidence
                if str(item.get("cause") or "") == "identity"
                for group in (item.get("groups") or [])
            }
        )
        access_cvss = build_cvss(
            vector_for_access(exposure_ops),
            justification=_access_justification(
                resource=resource,
                host=host,
                exposure_ops=exposure_ops,
                cvss_subjects=cvss_subjects,
                evidence=evidence,
                identity_contaminated=bool(identity_subjects),
                identity_groups=identity_groups,
            ),
        )

        sub_findings: list[dict[str, Any]] = [
            {
                "id": f"{mc}-access",
                "kind": "access",
                "label": "Observed unauthorized access",
                "cvss": access_cvss,
            }
        ]
        unresolved = [
            ace for ace in latent_aces if _is_unresolved_principal(ace["principal"])
        ]
        if unresolved:
            latent_cvss = build_cvss(
                vector_for_latent(),
                justification=(
                    f"Latent ACE sub-finding on {resource} ({host}) on the same "
                    f"resource as {mc} access: unresolved/orphan SID ACE(s) "
                    + "; ".join(
                        f"{ace['principal']} [{ace['layer']}: "
                        f"{', '.join(ace['rights'])}]"
                        for ace in unresolved
                    )
                    + ". No live subject resolves through the SID, so no effective "
                    "access is observed (A70 surfaces the raw SID from raw NTFS "
                    "evidence). AC:H/C:L/I:N/A:N reflects the masked latent risk; "
                    "this vector is distinct from the observed access exposure."
                ),
            )
            sub_findings.append(
                {
                    "id": f"{mc}-latent",
                    "kind": "latent",
                    "label": "latent — no effective access observed (orphan SID ACE)",
                    "cvss": latent_cvss,
                }
            )
        primary_cvss = access_cvss
        subject_text = ", ".join(affected_subjects) if affected_subjects else "—"
        reason_chain_subjects = affected_subjects
    else:
        affected_subjects = []
        violating_ops = []
        latent_privileges = sorted(
            {
                level
                for ace in latent_aces
                for level in latent_principal_privileges(ace["principal"], subjects_policy)
            }
        ) or ["standard"]
        privilege_levels = latent_privileges
        latent_cvss = build_cvss(
            vector_for_latent(),
            justification=_latent_justification(
                resource=resource,
                host=host,
                latent_aces=latent_aces,
                rationale=str(record.get("rationale") or ""),
            ),
        )
        primary_cvss = latent_cvss
        principals_text = ", ".join(sorted({ace["principal"] for ace in latent_aces}))
        subject_text = (
            "masked (no effective access observed); ACE principals: "
            + (principals_text or "—")
        )
        sub_findings = [
            {
                "id": f"{mc}-latent",
                "kind": "latent",
                "label": "latent — no effective access observed",
                "cvss": latent_cvss,
            }
        ]
        reason_chain_subjects = sorted(
            {
                subject
                for (subject, res), ops in grants.items()
                if res == resource and ops
            }
        )

    # Severity: for latent findings the exposure axis comes from the masked ACE
    # rights; for access findings it comes from the violating observed ops.
    if kind == "latent":
        severity_ops = sorted(
            {right for ace in latent_aces for right in ace["rights"]}
        )
    else:
        severity_ops = violating_ops
    severity = assess_finding(
        sensitivity=sensitivity,
        ops=severity_ops,
        privileges=privilege_levels,
        catalog_band=str(_cat_get(entry, "severity", "")),
    )

    subject_permissions: list[dict[str, Any]] = []
    for subject in sorted(set(reason_chain_subjects)):
        detail = _subject_permission(
            permission_index.get((resource, subject)), policy=policy
        )
        if detail is not None:
            subject_permissions.append(detail)

    flat_chain: list[dict[str, Any]] = []
    for detail in subject_permissions:
        for ace in detail["reason_chain"]:
            flat_chain.append({"subject": detail["subject"], **ace})

    catalog_intended = str(_cat_get(entry, "intended", record.get("intended", "")))
    catalog_observed = str(_cat_get(entry, "observed", record.get("observed", "")))
    catalog_info = {
        "id": mc,
        "description": f"Intended: {catalog_intended}. Observed: {catalog_observed}.",
        "status": str(_cat_get(entry, "status", "")),
        "host": str(_cat_get(entry, "host", host)),
        "policy_resource": str(_cat_get(entry, "resource", resource)),
        "intended": catalog_intended,
        "observed": catalog_observed,
        "severity_band": str(_cat_get(entry, "severity", "")),
        "baseline_visibility": str(_cat_get(entry, "baseline", "")),
        "planted": str(_cat_get(entry, "planted", "")),
    }

    card = {
        "mc": mc,
        "kind": kind,
        "display_kind": (
            "latent — no effective access observed"
            if kind == "latent"
            else "access-verifiable violation"
        ),
        "verdict": str(record.get("verdict") or ""),
        "status": str(record.get("status") or catalog_info["status"]),
        "host": host,
        "resource": resource,
        "subject": subject_text,
        "subjects": affected_subjects,
        "latent_principals": sorted({ace["principal"] for ace in latent_aces}),
        "latent_aces": latent_aces,
        "catalog": catalog_info,
        "catalog_description": catalog_info["description"],
        "violating_ops": violating_ops,
        "effective_exposure_ops": (
            exposure_ops if kind == "access" else []
        ),
        "effective_permissions": subject_permissions,
        "reason_chain": flat_chain,
        "evidence": evidence,
        "evidence_refs": list(record.get("evidence_refs") or []),
        "cvss": primary_cvss,
        "sub_findings": sub_findings,
        "severity": severity,
        "remediation": {
            "label": REMEDIATION_LABEL,
            "text": remediation_for(mc),
            "source": "embedded Phase 6 map authored from catalog Intended state (A77)",
        },
        "rationale": str(record.get("rationale") or ""),
        "notes": str(record.get("notes") or ""),
        "access_cause": str(record.get("access_cause") or ""),
        "baseline_verdict": str(record.get("baseline_verdict") or ""),
        "baseline_rationale": str(record.get("baseline_rationale") or ""),
    }
    return card


def build_findings(
    *,
    comparison: Mapping[str, Any],
    policy: Mapping[str, Any],
    observations: Sequence[Mapping[str, Any]],
    permissions: Sequence[Mapping[str, Any]],
    catalog_entries: Any,
) -> list[dict[str, Any]]:
    """Build and sort all confirmed finding cards from the real artifacts."""
    if isinstance(catalog_entries, Mapping):
        catalog_map = dict(catalog_entries)
    else:
        catalog_map = {
            str(_cat_get(entry, "id", "")): entry for entry in catalog_entries
        }
    observations_by_id: dict[str, Mapping[str, Any]] = {}
    for row in observations:
        obs_id = str(row.get("obs_id") or "")
        if obs_id:
            observations_by_id[obs_id] = row
    permission_index = {
        (str(p.get("resource") or ""), str(p.get("subject") or "")): p
        for p in permissions
    }
    grants = _grants_map(policy)

    findings: list[dict[str, Any]] = []
    for record in comparison.get("per_mc") or []:
        verdict = str(record.get("verdict") or "")
        if not verdict.startswith("detected"):
            continue
        if str(record.get("resource") or "") == "fs01.engagement":
            # Clean control: never generate a finding card.
            continue
        findings.append(
            _build_one(
                record,
                catalog_map=catalog_map,
                policy=policy,
                observations_by_id=observations_by_id,
                permission_index=permission_index,
                grants=grants,
            )
        )
    return list(sort_findings(findings))


__all__ = [
    "REMEDIATION",
    "REMEDIATION_LABEL",
    "build_findings",
    "remediation_for",
]
