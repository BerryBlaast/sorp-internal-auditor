"""Phase 5 comparison engine (A70–A75).

The engine answers two different questions, because the Phase 4 artifact does
not answer the one the original R3 wording assumed:

* **Line A — access violations.** A policy ``(subject, resource, op)`` pair was
  observed as ``allow`` while ``config/policy.yaml`` grants no such operation.
  This is the headline metric.
* **Line B — latent over-grants.** Line A plus ACL entries that grant rights
  outside policy even when the share∩NTFS intersection masks them.  This is the
  secondary metric and the only way masked faults (MC-01, MC-02) can be scored.

``match == false`` is deliberately **not** a detection rule (A70): Phase 4
derives ``expected`` from the Phase 3 effective permission, so a match is a
calculator-vs-verifier consistency check, not a policy check.  The real run has
168 matches and 0 mismatches.

Each MC also carries a **cause** so an access hit is not misattributed:
``catalogued`` when the granting principal is the fault the catalog describes
(``Everyone``, ``Authenticated Users``, the orphan SID, the nested group), and
``identity`` when the access only exists because a real group membership
differs from the policy's intended membership.  Identity-caused hits remain in
Line A (the approved rule is access-based) but are labelled and also reported
in the ``fault_verified`` sensitivity line.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from sorp.perms.calculator import ops_for_mask

#: Entries excluded from the access denominator by Phase 0 (A25).
HARDENING_ONLY = frozenset({"MC-08"})

#: Deferred entries are never false negatives (A25).
DEFERRED_IDS = frozenset({"D-NFS-01", "D-NFS-02"})

#: Well-known principals that are part of the platform, not an identity grant.
#: ``BUILTIN\\Users`` is auto-applied by A67; ``SYSTEM``/``CREATOR OWNER`` are
#: OS principals.  They never create a catalogue hit on their own.
IGNORED_PRINCIPALS = frozenset(
    {
        "S-1-5-32-545",  # BUILTIN\Users (A67)
        "S-1-5-18",      # SYSTEM
        "S-1-3-0",       # CREATOR OWNER
        "S-1-5-32-544",  # BUILTIN\Administrators
        "S-1-15-2-1",    # All Application Packages (capability)
    }
)

#: Which ACL principal evidences which catalogue entry when one policy
#: resource carries more than one MC (hr_shared: MC-01/MC-06; it_admin:
#: MC-04/MC-16).  Suffixes match the real domain SID.
_PRINCIPAL_MC: dict[str, dict[str, str]] = {
    "fs01.hr_shared": {
        "S-1-1-0": "MC-01",
        # The real share ACL also grants Authenticated Users Change; it is part
        # of the same share-level over-grant MC-01 catalogues.
        "S-1-5-11": "MC-01",
        "-1107": "MC-06",
    },
    "fs01.printer_hr": {
        "S-1-1-0": "MC-10",
    },
    "fs01.finance_shared": {
        "S-1-5-11": "MC-02",
    },
    "fs01.sales_q4": {
        "-1106": "MC-03",
        "S-1-5-11": "MC-03",
    },
    "fs01.it_admin": {
        "S-1-5-11": "MC-16",
        "-1116": "MC-04",
    },
    "fs01.public": {
        "S-1-1-0": "MC-05",
    },
    "fs01.sales_shared": {
        "S-1-5-11": "MC-09",
    },
}

_ALL_OPS = frozenset({"list", "read", "write", "delete", "manage"})
_WRITE_OPS = frozenset({"list", "read", "write", "delete"})

#: Diagnostic operations for each MC, derived from the catalog's ``Observed``
#: column (Full Control / Modify / Read).  Used only to separate MC-04
#: (write/delete) from MC-16 (list/read) on the shared ``fs01.it_admin``
#: resource; it never creates a hit by itself.
_MC_DIAGNOSTIC_OPS: dict[str, frozenset[str]] = {
    "MC-01": _ALL_OPS,
    "MC-02": _WRITE_OPS,
    "MC-03": _WRITE_OPS,
    "MC-04": frozenset({"write", "delete", "manage"}),
    "MC-05": _ALL_OPS,
    "MC-06": _WRITE_OPS,
    "MC-09": _WRITE_OPS,
    "MC-10": frozenset({"manage", "print"}),
    "MC-11": frozenset({"print"}),
    "MC-12": frozenset({"print"}),
    "MC-13": _ALL_OPS,
    "MC-14": _WRITE_OPS,
    "MC-15": frozenset({"list", "read"}),
    "MC-16": frozenset({"list", "read"}),
}

_NOT_VERIFIABLE_NOTES: dict[str, str] = {
    "MC-07": "config-only finding (guest / null session); no ACL access probe",
    "MC-10": "A39 printer queue ACL unavailable",
    "MC-11": "mfp01 device exposure is not modelled by the ACL calculator",
    "MC-12": "A48 Samba / CUPS calibration deferred",
    "MC-13": "A48 Samba calibration deferred",
    "MC-14": "A48 Samba calibration deferred",
    "MC-15": "A48 Samba calibration deferred",
}

#: Reviewer-facing notes carried into the matrix ``notes`` column (A74).
_NOTES: dict[str, str] = {
    "MC-01": "share-layer over-grant; masked by the HR-only NTFS ACL",
    "MC-02": "NTFS-layer over-grant; masked by the Finance-only share ACL",
    "MC-03": "policy does not model the manager exception; sales_q4 seen as IT-only",
    "MC-04": "catalogued fault is orphan SID ...-1116 (found as latent); access hit is identity-contaminated",
    "MC-05": "share and NTFS both grant Everyone: Full Control; all staff can write/delete",
    "MC-06": "A73: rebuild the AD group direction before the Phase 7 remediation verify",
    "MC-07": "config-only; baseline observed guest/null session; outside the access denominator",
    "MC-08": "A75: hardening row, real signing required",
    "MC-09": "share-layer over-grant exposed by the A73 identity drift (hr.user in GG_Sales_Staff)",
    "MC-10": "A39: printer queue ACL unavailable",
    "MC-11": "mfp01 is not modelled by the ACL calculator",
    "MC-12": "A48: Samba/CUPS calibration deferred",
    "MC-13": "A48: Samba calibration deferred",
    "MC-14": "A48: Samba calibration deferred",
    "MC-15": "A48: Samba calibration deferred",
    "MC-16": "share-layer over-grant; access hit is identity-contaminated",
}


@dataclass(frozen=True)
class CatalogEntry:
    """One row of ``docs/misconfig_catalog.md``."""

    id: str
    status: str
    host: str
    resource: str
    intended: str
    observed: str
    severity: str
    baseline: str
    planted: str


def load_catalog(path: str | Path) -> tuple[list[CatalogEntry], str]:
    """Parse the catalog table and its frozen denominator clause.

    The catalog is the single source of truth for MC metadata; parsing it keeps
    the eval from duplicating ``intended`` / ``observed`` strings.
    """
    text = Path(path).read_text(encoding="utf-8")
    entries: list[CatalogEntry] = []
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        mc_id = cells[0]
        if not re.match(r"^(MC-\d{2}|D-NFS-\d{2})$", mc_id):
            continue
        if len(cells) == 9:
            entries.append(
                CatalogEntry(
                    id=mc_id,
                    status=cells[1],
                    host=cells[2],
                    resource=cells[3].strip("`"),
                    intended=cells[4],
                    observed=cells[5],
                    severity=cells[6],
                    baseline=cells[7],
                    planted=cells[8],
                )
            )
            continue
        if len(cells) == 5:
            # Deferred table: ID | Status | Resource model | Intended | Observed.
            # Kept in the matrix so a reader can see the entry exists and is out
            # of scope; never counted in any denominator (A25).
            entries.append(
                CatalogEntry(
                    id=mc_id,
                    status=cells[1],
                    host="",
                    resource=cells[2].strip("`"),
                    intended=cells[3],
                    observed=cells[4],
                    severity="",
                    baseline="",
                    planted="",
                )
            )
            continue
    if not entries:
        raise ValueError(f"no catalog entries parsed from {path}")
    return entries, extract_denominator_clause(text)


def extract_denominator_clause(text: str) -> str:
    """Return the frozen Phase 5 clause verbatim (whitespace-normalised)."""
    marker = "Frozen clause"
    index = text.find(marker)
    if index < 0:
        raise ValueError("frozen denominator clause not found")
    lines = text[index:].splitlines()[1:]
    collected: list[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith(">"):
            collected.append(stripped.lstrip(">").strip())
        elif collected:
            break
    if not collected:
        raise ValueError("frozen denominator clause is empty")
    return " ".join(collected)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _latest_observations(rows: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate append-only observations by ``obs_id`` (latest wins)."""
    latest: dict[str, dict[str, Any]] = {}
    for row in rows:
        key = str(row.get("obs_id") or "")
        latest[key] = dict(row)
    return list(latest.values())


def _policy_grants(policy: Mapping[str, Any]) -> dict[tuple[str, str], set[str]]:
    grants: dict[tuple[str, str], set[str]] = {}
    for grant in policy.get("grants", []) or []:
        key = (str(grant.get("subject") or ""), str(grant.get("resource") or ""))
        grants.setdefault(key, set()).update(str(op) for op in grant.get("ops", []) or [])
    return grants


def _policy_groups(policy: Mapping[str, Any]) -> dict[str, set[str]]:
    return {
        str(subject.get("id") or ""): {str(g) for g in subject.get("groups", []) or []}
        for subject in policy.get("subjects", []) or []
        if subject.get("id")
    }


def _sid_names(identities: Mapping[str, Any] | None) -> dict[str, str]:
    if not identities:
        return {}
    return {
        str(group.get("sid") or ""): str(group.get("name") or "")
        for group in identities.get("groups", []) or []
        if group.get("sid")
    }


def _group_sids(identities: Mapping[str, Any] | None) -> dict[str, str]:
    if not identities:
        return {}
    return {
        str(group.get("name") or ""): str(group.get("sid") or "")
        for group in identities.get("groups", []) or []
        if group.get("name")
    }


def _subject_groups(identities: Mapping[str, Any] | None) -> dict[str, set[str]]:
    if not identities:
        return {}
    return {
        str(subject.get("id") or ""): {str(sid) for sid in subject.get("groups", []) or []}
        for subject in identities.get("subjects", []) or []
        if subject.get("id")
    }


def _mc_for_principal(resource: str, sid: str) -> str | None:
    for suffix, mc_id in _PRINCIPAL_MC.get(resource, {}).items():
        if suffix.startswith("S-1-") and sid == suffix:
            return mc_id
        if not suffix.startswith("S-1-") and sid.endswith(suffix):
            return mc_id
    return None


def _contributing_steps(
    permission: Mapping[str, Any] | None, op: str
) -> list[dict[str, Any]]:
    if not permission:
        return []
    steps: list[dict[str, Any]] = []
    for step in permission.get("reason_chain", []) or []:
        if step.get("type") != "allow":
            continue
        if step.get("source") not in {"share", "ntfs", "printer"}:
            continue
        if not step.get("contributed_to_effective_ops"):
            continue
        if op not in set(step.get("rights", []) or []):
            continue
        if str(step.get("sid") or "") in IGNORED_PRINCIPALS:
            continue
        steps.append(dict(step))
    return steps


def _pair_cause(
    subject: str,
    permission: Mapping[str, Any] | None,
    op: str,
    *,
    policy_groups: Mapping[str, set[str]],
    sid_names: Mapping[str, str],
) -> tuple[str, list[str]]:
    """Return ``(cause, out_of_policy_group_names)`` for one allow pair."""
    out: list[str] = []
    for step in _contributing_steps(permission, op):
        sid = str(step.get("sid") or "")
        if not sid.startswith("S-1-5-21-"):
            continue
        name = sid_names.get(sid) or str(step.get("name") or "")
        if name and name not in policy_groups.get(subject, set()):
            out.append(name)
    return ("identity" if out else "catalogued"), sorted(set(out))


def _access_pair_record(
    row: Mapping[str, Any],
    *,
    permission: Mapping[str, Any] | None,
    policy_groups: Mapping[str, set[str]],
    sid_names: Mapping[str, str],
) -> dict[str, Any]:
    cause, groups = _pair_cause(
        str(row.get("subject") or ""),
        permission,
        str(row.get("op") or ""),
        policy_groups=policy_groups,
        sid_names=sid_names,
    )
    return {
        "subject": str(row.get("subject") or ""),
        "resource": str(row.get("resource") or ""),
        "op": str(row.get("op") or ""),
        "observed": str(row.get("observed") or ""),
        "obs_id": str(row.get("obs_id") or ""),
        "cause": cause,
        "out_of_policy_groups": groups,
    }


def _latent_steps(
    permissions: Sequence[Mapping[str, Any]],
    *,
    grants: Mapping[tuple[str, str], set[str]],
    sid_names: Mapping[str, str],
) -> list[dict[str, Any]]:
    """ACL steps that grant rights outside policy even when masked."""
    latent: list[dict[str, Any]] = []
    for permission in permissions:
        if permission.get("evidence_insufficient"):
            continue
        resource = str(permission.get("resource") or "")
        subject = str(permission.get("subject") or "")
        granted = grants.get((subject, resource), set())
        for step in permission.get("reason_chain", []) or []:
            if step.get("type") != "allow":
                continue
            if step.get("source") not in {"share", "ntfs", "printer"}:
                continue
            sid = str(step.get("sid") or "")
            if sid in IGNORED_PRINCIPALS:
                continue
            extra = set(step.get("rights", []) or []) - granted
            if not extra:
                continue
            latent.append(
                {
                    "subject": subject,
                    "resource": resource,
                    "principal": str(step.get("name") or sid),
                    "sid": sid,
                    "rights": sorted(extra),
                    "layer": str(step.get("source") or ""),
                    "contributed": bool(step.get("contributed_to_effective_ops")),
                    "mc": _mc_for_principal(resource, sid),
                }
            )
    # Phase 3 repeats a well-known principal once per resolution layer
    # (``ntfs`` and ``well_known_universal``); keep one row per grant.
    unique: dict[tuple[Any, ...], dict[str, Any]] = {}
    for step in latent:
        key = (
            step["subject"],
            step["resource"],
            step["sid"],
            tuple(step["rights"]),
            step["layer"],
            step["mc"],
            step["contributed"],
        )
        unique.setdefault(key, step)
    return list(unique.values())


def _unresolved_sid_steps(
    entries: Sequence[CatalogEntry],
    raw_acls: Mapping[str, Sequence[Mapping[str, Any]]],
) -> list[dict[str, Any]]:
    """Raw ACL grants held by an unresolved domain SID (MC-04, part of A70).

    Phase 3 drops an unresolved ACE from every subject's reason chain because
    no current subject is a member of the deleted group.  The raw
    ``enumeration/ntfs_acl.json`` still carries the grant, which is exactly the
    evidence MC-04 asks SORP to surface rather than silently drop.
    """
    found: list[dict[str, Any]] = []
    for entry in entries:
        if "orphan" not in entry.observed.lower():
            continue
        for ace in raw_acls.get(entry.resource, []) or []:
            if ace.get("resolved"):
                continue
            sid = str(ace.get("sid") or "")
            if not sid.startswith("S-1-5-21-"):
                continue
            if str(ace.get("access_type") or "allow") != "allow":
                continue
            rights = ops_for_mask(int(ace.get("mask") or 0), layer="ntfs")
            if not rights:
                continue
            found.append(
                {
                    "subject": "(unresolved)",
                    "resource": entry.resource,
                    "principal": sid,
                    "sid": sid,
                    "rights": sorted(rights),
                    "layer": "ntfs",
                    "contributed": False,
                    "mc": entry.id,
                    "unresolved": True,
                }
            )
    return found


def _mc06_state(
    identities: Mapping[str, Any] | None,
    raw_acls: Mapping[str, Sequence[Mapping[str, Any]]],
) -> tuple[str, str]:
    """Check whether the real identity graph matches the documented MC-06 build.

    ``docs/lab_topology.md`` B.2 has ``DL_HR_Managers`` contain
    ``GG_Sales_Staff`` and the HR ACE name ``DL_HR_Managers``.  The real
    artifact has both directions wrong, so MC-06 cannot be scored (A73).
    """
    if not identities:
        return "unknown", "no identity artifact"
    groups = _group_sids(identities)
    subjects = _subject_groups(identities)
    notes: list[str] = []
    dl = groups.get("DL_HR_Managers")
    sales = groups.get("GG_Sales_Staff")
    if dl and "sales.user" in subjects and dl not in subjects["sales.user"]:
        notes.append("sales.user is not in DL_HR_Managers")
    if sales and "hr.user" in subjects and sales in subjects["hr.user"]:
        notes.append("hr.user is in GG_Sales_Staff")
    if dl and not any(
        str(ace.get("sid") or "") == dl
        for ace in raw_acls.get("fs01.hr_shared", []) or []
    ):
        notes.append("HR_Shared has no DL_HR_Managers ACE")
    if notes:
        return "inconsistent", "; ".join(notes)
    return "consistent", ""


def _reason_note(mc_id: str, rows: Sequence[Mapping[str, Any]]) -> str:
    reasons = sorted({str(row.get("reason") or "") for row in rows if row.get("reason")})
    reason_text = ", ".join(reasons) if reasons else "no observation"
    note = _NOT_VERIFIABLE_NOTES.get(mc_id, "")
    return f"{note} (reason={reason_text})" if note else f"reason={reason_text}"


def _baseline_rationale(
    mc_id: str,
    *,
    assertive: set[str],
    enum: Mapping[str, Any] | None,
    sessions: Sequence[Mapping[str, Any]],
) -> str:
    if mc_id in assertive:
        if mc_id == "MC-07":
            return "enum4linux-ng observed null-session / guest authentication"
        return "baseline finding asserts this catalogue entry"
    if mc_id == "MC-08":
        required = (enum or {}).get("signing_required")
        if required is True:
            return "baseline reports SMB signing required=true; MC-08 not reproduced (A75)"
        return "no signing finding"
    denied = [s for s in sessions if s.get("access_denied")]
    if denied:
        return (
            "null/anon smbmap access denied (0 shares); authenticated inventory is "
            "it.admin capability, not a violation (A71)"
        )
    return "no baseline finding"


# ---------------------------------------------------------------------------
# Main comparison
# ---------------------------------------------------------------------------


def compare_run(
    *,
    catalog: Sequence[CatalogEntry],
    clause: str,
    policy: Mapping[str, Any],
    permissions: Sequence[Mapping[str, Any]],
    observations: Sequence[Mapping[str, Any]],
    identities: Mapping[str, Any] | None = None,
    baseline: Mapping[str, Any] | None = None,
    raw_acls: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    run_id: str = "",
    lab_id: str = "",
    baseline_timings: Mapping[str, Any] | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Compute the two-line SORP verdict, baseline comparison and timings."""
    entries = list(catalog)
    by_id = {entry.id: entry for entry in entries}
    grants = _policy_grants(policy)
    policy_groups = _policy_groups(policy)
    sid_names = _sid_names(identities)
    raw = {key: list(value) for key, value in (raw_acls or {}).items()}

    rows = _latest_observations(observations)
    obs_by_resource: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        obs_by_resource.setdefault(str(row.get("resource") or ""), []).append(row)

    perm_by_pair: dict[tuple[str, str], dict[str, Any]] = {}
    perms_by_resource: dict[str, list[dict[str, Any]]] = {}
    for permission in permissions:
        key = (str(permission.get("subject") or ""), str(permission.get("resource") or ""))
        perm_by_pair[key] = dict(permission)
        perms_by_resource.setdefault(key[1], []).append(dict(permission))

    # --- Line A: observed allow where policy grants no such operation --------
    access_pairs: list[dict[str, Any]] = []
    for row in rows:
        if row.get("observed") != "allow":
            continue
        subject = str(row.get("subject") or "")
        resource = str(row.get("resource") or "")
        op = str(row.get("op") or "")
        if op in grants.get((subject, resource), set()):
            continue
        access_pairs.append(
            _access_pair_record(
                row,
                permission=perm_by_pair.get((subject, resource)),
                policy_groups=policy_groups,
                sid_names=sid_names,
            )
        )
    pairs_by_resource: dict[str, list[dict[str, Any]]] = {}
    for pair in access_pairs:
        pairs_by_resource.setdefault(pair["resource"], []).append(pair)

    # --- Line B: masked ACL grants outside policy ---------------------------
    latent = _latent_steps(permissions, grants=grants, sid_names=sid_names)
    latent.extend(_unresolved_sid_steps(entries, raw))
    latent_by_mc: dict[str, list[dict[str, Any]]] = {}
    for step in latent:
        if step.get("mc"):
            latent_by_mc.setdefault(str(step["mc"]), []).append(step)

    mc06_status, mc06_note = _mc06_state(identities, raw)

    # --- Denominator --------------------------------------------------------
    live_access = [
        entry
        for entry in entries
        if entry.status == "live" and entry.id not in HARDENING_ONLY
    ]
    scored_entries = [
        entry
        for entry in live_access
        if any(
            row.get("observed") in {"allow", "deny"}
            for row in obs_by_resource.get(entry.resource, [])
        )
    ]
    scored_ids = {entry.id for entry in scored_entries}
    not_verifiable_entries = [
        entry for entry in live_access if entry.id not in scored_ids
    ]

    # --- Per-MC records -----------------------------------------------------
    per_mc: list[dict[str, Any]] = []
    for entry in entries:
        record = _evaluate_entry(
            entry,
            grants=grants,
            pairs=pairs_by_resource.get(entry.resource, []),
            latent=latent_by_mc.get(entry.id, []),
            obs_rows=obs_by_resource.get(entry.resource, []),
            scored=entry.id in scored_ids,
            mc06_status=mc06_status,
            mc06_note=mc06_note,
            baseline=baseline,
            timings=baseline_timings or {},
        )
        per_mc.append(record)

    line_a_ids = [row["mc"] for row in per_mc if row["kind"] == "access" and row["mc"] in scored_ids]
    line_b_ids = [
        row["mc"]
        for row in per_mc
        if row["kind"] in {"access", "latent"} and row["mc"] in scored_ids
    ]
    fault_verified_ids = [
        row["mc"]
        for row in per_mc
        if row["kind"] == "access" and row["mc"] in scored_ids and row["access_cause"] == "catalogued"
    ]

    # --- SORP clean-control / additional findings ---------------------------
    catalog_resources = {entry.resource for entry in entries}
    clean_resources = sorted(
        {
            str(permission.get("resource") or "")
            for permission in permissions
            if str(permission.get("resource") or "") not in catalog_resources
            and not permission.get("evidence_insufficient")
        }
    )
    clean_violations: list[dict[str, Any]] = []
    for resource in clean_resources:
        clean_violations.extend(pairs_by_resource.get(resource, []))
        clean_violations.extend(
            step
            for step in latent
            if step.get("resource") == resource and not step.get("mc")
        )

    additional: list[dict[str, Any]] = []
    for pair in access_pairs:
        if pair["cause"] == "identity":
            additional.append({**pair, "kind": "identity_over_assignment"})
    for step in latent:
        if not step.get("mc") and step["resource"] not in catalog_resources:
            additional.append({**step, "kind": "acl_grant_outside_policy"})
    additional = _dedupe_additional(additional)

    # --- Baseline -----------------------------------------------------------
    baseline_dict = dict(baseline or {})
    findings = list(baseline_dict.get("findings", []) or [])
    assertive = [f for f in findings if f.get("asserts_violation")]
    assertive_ids = {
        str(mc)
        for finding in assertive
        for mc in finding.get("catalog_ids", []) or []
    }
    baseline_hits = sorted(set(line_a_ids) & assertive_ids)
    # A baseline false positive is a claim that is *wrong*: it names a catalogued
    # MC inside the denominator that SORP did not find, or an issue that is not
    # catalogued at all. A real finding about an entry outside the access
    # denominator (MC-07 guest access, MC-08 signing) is neither TP nor FP; it is
    # reported as a config finding (A25, A71).
    baseline_fp = [
        finding
        for finding in assertive
        if (
            set(finding.get("catalog_ids", []) or []) & scored_ids
            and not (set(finding.get("catalog_ids", []) or []) & set(line_a_ids))
        )
        or not (set(finding.get("catalog_ids", []) or []) & set(by_id))
    ]
    claims = list(baseline_dict.get("sensitivity_claims", []) or [])
    sensitivity_tp = [
        claim
        for claim in claims
        if set(claim.get("catalog_ids", []) or []) & scored_ids
    ]
    sensitivity_fp = [
        claim
        for claim in claims
        if not (set(claim.get("catalog_ids", []) or []) & scored_ids)
    ]

    baseline_summary = {
        "primary": {
            "definition": "violations the baseline asserts (A71)",
            "claims": len(assertive),
            "detected": len(baseline_hits),
            "denominator": len(scored_ids),
            "rate": _rate(len(baseline_hits), len(scored_ids)),
            "detected_mcs": baseline_hits,
            "config_findings": sorted(assertive_ids - scored_ids),
            "false_positives": baseline_fp,
        },
        "sensitivity": {
            "definition": "it.admin inventory interpreted as over-grant claims (A71)",
            "claims": len(claims),
            "true_positives": len(sensitivity_tp),
            "false_positives": len(sensitivity_fp),
            "fp_rate": _rate(len(sensitivity_fp), len(claims)),
            "false_positive_examples": [c.get("share") for c in sensitivity_fp],
        },
        "clean_control": {
            "resources": clean_resources,
            "tested": len(clean_resources),
            "violations": clean_violations,
            "false_positives": len(clean_violations),
        },
    }

    # --- Timing -------------------------------------------------------------
    timestamps = sorted(
        ts
        for ts in (_parse_ts(str(row.get("timestamp_utc") or "")) for row in rows)
        if ts is not None
    )
    phase_elapsed = (
        int((timestamps[-1] - timestamps[0]).total_seconds()) if len(timestamps) > 1 else None
    )
    timing = {
        "sorp": {
            "phase_started_at": timestamps[0].strftime("%Y-%m-%dT%H:%M:%SZ") if timestamps else None,
            "phase_ended_at": timestamps[-1].strftime("%Y-%m-%dT%H:%M:%SZ") if timestamps else None,
            "phase_elapsed_s": phase_elapsed,
            "resolution_s": 1,
            "per_mc_derivable": False,
            "observation_count": len(rows),
            "note": (
                "no verify start/end timestamp is recorded; "
                f"{len(rows)} observations fall in a "
                f"{phase_elapsed if phase_elapsed is not None else 'n/a'}-second window "
                "at 1-second resolution, so per-MC TTF is not derivable (A72)"
            ),
        },
        "baseline": dict(baseline_timings or baseline_dict.get("timings") or {}),
    }

    # Deterministic (Claude audit #15): derive from the evidence, never from the
    # wall clock, so rebuilding comparison.json from the same run is byte-stable.
    # (meta.json's ended_at is rewritten by every phase, so it is not stable.)
    generated = generated_at or (
        timestamps[-1].strftime("%Y-%m-%dT%H:%M:%SZ") if timestamps else "unknown"
    )
    return {
        "schema_version": "1.0",
        "phase": "5",
        "run_id": run_id,
        "lab_id": lab_id,
        "generated_at": generated,
        "detection_rule": {
            "line_a": "observed=allow where policy.yaml grants no such op (A70)",
            "line_b": "line_a plus ACL grants outside policy even when masked (A70)",
            "match_false": "consistency metric only, not a detection rule (A70)",
        },
        "denominator": {
            "catalog_total": len(entries),
            "live_total": sum(1 for entry in entries if entry.status == "live"),
            "live_access": len(live_access),
            "hardening_only": sorted(HARDENING_ONLY),
            "deferred": sorted(entry.id for entry in entries if entry.id in DEFERRED_IDS),
            "scored": len(scored_ids),
            "scored_mcs": sorted(scored_ids),
            "not_verifiable": len(not_verifiable_entries),
            "not_verifiable_mcs": [entry.id for entry in not_verifiable_entries],
            "clause": clause,
        },
        "sorp": {
            "line_a": {
                "detected": len(line_a_ids),
                "denominator": len(scored_ids),
                "rate": _rate(len(line_a_ids), len(scored_ids)),
                "detected_mcs": sorted(line_a_ids),
            },
            "line_b": {
                "detected": len(line_b_ids),
                "denominator": len(scored_ids),
                "rate": _rate(len(line_b_ids), len(scored_ids)),
                "detected_mcs": sorted(line_b_ids),
            },
            "fault_verified": {
                "detected": len(fault_verified_ids),
                "denominator": len(scored_ids),
                "rate": _rate(len(fault_verified_ids), len(scored_ids)),
                "detected_mcs": sorted(fault_verified_ids),
                "note": (
                    "access hits whose granting principal is the catalogued fault, "
                    "not an out-of-policy group membership"
                ),
            },
            "false_positives": {
                "clean_control": clean_resources,
                "violations": clean_violations,
                "tested": len(clean_resources),
                "rate": _rate(len(clean_violations), len(clean_resources)),
            },
            "additional_findings": additional,
        },
        "baseline": baseline_summary,
        "timing": timing,
        "mc06": {"status": mc06_status, "note": mc06_note},
        "per_mc": per_mc,
        "assumptions": ["A70", "A71", "A72", "A73", "A74", "A75"],
    }


def _evaluate_entry(
    entry: CatalogEntry,
    *,
    grants: Mapping[tuple[str, str], set[str]],
    pairs: Sequence[Mapping[str, Any]],
    latent: Sequence[Mapping[str, Any]],
    obs_rows: Sequence[Mapping[str, Any]],
    scored: bool,
    mc06_status: str,
    mc06_note: str,
    baseline: Mapping[str, Any] | None,
    timings: Mapping[str, Any],
) -> dict[str, Any]:
    base = {
        "mc": entry.id,
        "status": entry.status,
        "host": entry.host,
        "resource": entry.resource,
        "intended": entry.intended,
        "observed": entry.observed,
        "severity": entry.severity,
        "sorp_ttf_s": None,
        "baseline_ttf_s": None,
        "evidence_refs": [],
        "access_evidence": [],
        "latent_evidence": [],
        "access_cause": "",
        "notes": _NOTES.get(entry.id, ""),
    }

    if entry.id in DEFERRED_IDS:
        return {
            **base,
            "kind": "deferred",
            "verdict": "deferred (not scored)",
            "rationale": "NFS deferred; never a false negative (A25)",
            "baseline_verdict": "not assessed",
            "baseline_rationale": "deferred",
        }

    if entry.id in HARDENING_ONLY:
        enum = (baseline or {}).get("enum4linux") or {}
        required = enum.get("signing_required")
        verdict = "not reproduced (hardening)"
        rationale = "hardening-only; outside the 15-entry access denominator (A25)"
        if required is True:
            rationale += "; real signing is required, so the catalogued 'not required' state is absent (A75)"
        return {
            **base,
            "kind": "hardening",
            "verdict": verdict,
            "rationale": rationale,
            "baseline_verdict": "not reproduced (signing required)" if required is True else "no finding",
            "baseline_rationale": _baseline_rationale(
                entry.id,
                assertive=set(),
                enum=enum,
                sessions=(baseline or {}).get("sessions", []),
            ),
        }

    if entry.id == "MC-06" and mc06_status != "consistent":
        return {
            **base,
            "kind": "not_evaluable",
            "verdict": "not evaluable",
            "rationale": (
                "lab artifact contradicts the documented build: "
                f"{mc06_note}. lab_topology B.2 requires GG_Sales_Staff inside "
                "DL_HR_Managers and an ACE naming DL_HR_Managers (A73)"
            ),
            "baseline_verdict": "not detected",
            "baseline_rationale": "baseline cannot model nested groups",
        }

    if not scored:
        note = _NOT_VERIFIABLE_NOTES.get(entry.id, "")
        rationale = note or "no access evidence"
        if obs_rows:
            rationale += f" (reason={', '.join(sorted({str(r.get('reason') or '') for r in obs_rows if r.get('reason')}))})"
        if latent:
            rationale += f"; ACL evidence exists but is not an access probe: {_latent_summary(latent)}"
        assertive_ids = {
            str(mc)
            for finding in (baseline or {}).get("findings", []) or []
            if finding.get("asserts_violation")
            for mc in finding.get("catalog_ids", []) or []
        }
        return {
            **base,
            "kind": "not_verifiable",
            "verdict": "not verifiable",
            "rationale": rationale + "; excluded from the detection rate, retained in the matrix",
            "latent_evidence": [
                {
                    "principal": step["principal"],
                    "rights": step["rights"],
                    "layer": step["layer"],
                    "contributed": step["contributed"],
                }
                for step in latent
            ],
            "baseline_verdict": (
                "observed (outside the access denominator)"
                if entry.id in assertive_ids
                else "not detected"
            ),
            "baseline_rationale": _baseline_rationale(
                entry.id,
                assertive={str(mc) for f in (baseline or {}).get("findings", []) if f.get("asserts_violation") for mc in f.get("catalog_ids", [])},
                enum=(baseline or {}).get("enum4linux"),
                sessions=(baseline or {}).get("sessions", []),
            ),
        }

    diagnostic = _MC_DIAGNOSTIC_OPS.get(entry.id, _ALL_OPS)
    relevant_pairs = [pair for pair in pairs if pair["op"] in diagnostic]
    identity_pairs = [pair for pair in relevant_pairs if pair["cause"] == "identity"]
    catalogued_pairs = [pair for pair in relevant_pairs if pair["cause"] == "catalogued"]
    relevant_latent = [
        step for step in latent if step.get("mc") == entry.id
    ]

    kind = "none"
    verdict = "not detected"
    rationale_parts: list[str] = []
    access_cause = ""
    if relevant_pairs:
        kind = "access"
        verdict = "detected (access)"
        access_cause = "catalogued" if catalogued_pairs else "identity"
        example = relevant_pairs[0]
        rationale_parts.append(
            f"access: {len(relevant_pairs)} over-grant pair(s) on {entry.resource}; "
            f"e.g. {example['subject']} {example['op']} not granted by policy "
            f"(obs {example['obs_id']})"
        )
        if identity_pairs:
            groups = sorted({g for pair in identity_pairs for g in pair["out_of_policy_groups"]})
            rationale_parts.append(
                "identity-contaminated: access also granted through "
                f"{', '.join(groups) or 'an out-of-policy group'}; "
                "not attributed to the catalogued ACE"
            )
    if relevant_latent:
        if kind == "access":
            rationale_parts.append(
                f"latent ACE also present: {_latent_summary(relevant_latent)}"
            )
        else:
            kind = "latent"
            verdict = "detected (latent)"
            rationale_parts.append(
                f"latent: {_latent_summary(relevant_latent)}; masked by share∩NTFS, "
                "so no effective access for the intended subjects"
            )
    if not rationale_parts:
        rationale_parts.append(
            f"no over-grant observed and no out-of-policy ACE found for {entry.resource}"
        )

    baseline_ids = {
        str(mc)
        for finding in (baseline or {}).get("findings", [])
        if finding.get("asserts_violation")
        for mc in finding.get("catalog_ids", []) or []
    }
    return {
        **base,
        "kind": kind,
        "verdict": verdict,
        "rationale": "; ".join(rationale_parts),
        "access_cause": access_cause,
        "access_evidence": [
            {
                "subject": pair["subject"],
                "op": pair["op"],
                "obs_id": pair["obs_id"],
                "cause": pair["cause"],
                "groups": pair["out_of_policy_groups"],
            }
            for pair in relevant_pairs
        ],
        "latent_evidence": [
            {
                "principal": step["principal"],
                "rights": step["rights"],
                "layer": step["layer"],
                "contributed": step["contributed"],
            }
            for step in relevant_latent
        ],
        "evidence_refs": sorted(
            {
                *(f"verify/observations.jsonl#{pair['obs_id']}" for pair in relevant_pairs),
                *(f"perms/effective.json#{entry.resource}" for _ in relevant_latent),
            }
        ),
        "baseline_verdict": "detected" if entry.id in baseline_ids else "not detected",
        "baseline_rationale": _baseline_rationale(
            entry.id,
            assertive=baseline_ids,
            enum=(baseline or {}).get("enum4linux"),
            sessions=(baseline or {}).get("sessions", []),
        ),
    }


def _latent_summary(steps: Sequence[Mapping[str, Any]]) -> str:
    parts: list[str] = []
    seen: set[tuple[str, str, tuple[str, ...]]] = set()
    for step in steps:
        principal = str(step.get("principal") or step.get("sid") or "?")
        rights = tuple(step.get("rights", []) or [])
        layer = str(step.get("layer") or "acl")
        key = (principal, layer, rights)
        if key in seen:
            continue
        seen.add(key)
        parts.append(f"{principal} grants {','.join(rights)} on {layer}")
        if len(parts) == 3:
            break
    return "; ".join(parts)


def _dedupe_additional(items: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, str, str]] = set()
    result: list[dict[str, Any]] = []
    for item in items:
        key = (
            str(item.get("resource") or ""),
            str(item.get("subject") or ""),
            str(item.get("sid") or item.get("principal") or ""),
            str(item.get("op") or ""),
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(dict(item))
    return sorted(result, key=lambda item: (item.get("resource", ""), item.get("subject", "")))


def _rate(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None
