"""Read-only Phase 7 verification helpers.

These helpers read a completed SORP run directory (``perms/effective.json``,
``verify/observations.jsonl`` and, when present, ``enumeration/ntfs_acl.json``)
and apply the A70 rules directly:

* **Line A** — an observed ``allow`` for a ``(subject, resource, op)`` that
  ``config/policy.yaml`` does not grant.
* **Line B** — Line A plus latent ACL over-grants (allow steps whose rights
  exceed the policy grant) and unresolved domain SIDs on catalogued paths.

Phase 7 intentionally does **not** call the Phase 5 ``eval`` command and does
not mutate any Phase 1–6 artifact.  The computation is local and offline.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from sorp.perms.calculator import ops_for_mask
from sorp.remediate.generator import EVALUABLE_AFTER_REBUILD, RemediateError

#: Well-known principals that are platform defaults, not identity grants.
IGNORED_PRINCIPALS = frozenset(
    {
        "S-1-5-32-545",  # BUILTIN\Users (A67)
        "S-1-5-18",  # SYSTEM
        "S-1-3-0",  # CREATOR OWNER
        "S-1-5-32-544",  # BUILTIN\Administrators
        "S-1-15-2-1",  # All Application Packages (capability)
    }
)

#: Mirror of the Phase 5 A70 principal -> catalog entry map.  Kept local so
#: Phase 7 does not depend on the Phase 5 comparison module.
PRINCIPAL_MC: dict[str, dict[str, str]] = {
    "fs01.hr_shared": {
        "S-1-1-0": "MC-01",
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

MC_DIAGNOSTIC_OPS: dict[str, frozenset[str]] = {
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

#: Evaluable entries after the MC-06 rebuild, in canonical order.
EVALUABLE_ENTRIES = EVALUABLE_AFTER_REBUILD


def _load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise RemediateError(f"required artifact not found: {path}")
    import json

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise RemediateError(f"cannot read artifact {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise RemediateError(f"artifact {path} is not a JSON object")
    return payload


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        raise RemediateError(f"required artifact not found: {path}")
    import json

    rows: list[dict[str, Any]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RemediateError(f"bad JSONL at {path}:{number}: {exc}") from exc
        if isinstance(row, dict):
            rows.append(row)
    return rows


def load_permissions(run_dir: str | Path) -> list[dict[str, Any]]:
    payload = _load_json(Path(run_dir) / "perms" / "effective.json")
    permissions = payload.get("permissions")
    if not isinstance(permissions, list):
        raise RemediateError(
            f"perms/effective.json in {run_dir} has no permissions array"
        )
    return [dict(p) for p in permissions if isinstance(p, Mapping)]


def load_observations(run_dir: str | Path) -> list[dict[str, Any]]:
    rows = _load_jsonl(Path(run_dir) / "verify" / "observations.jsonl")
    latest: dict[str, dict[str, Any]] = {}
    for index, row in enumerate(rows):
        key = str(row.get("obs_id") or f"__row_{index}")
        latest[key] = dict(row)
    return list(latest.values())


def load_identities(run_dir: str | Path) -> dict[str, Any] | None:
    path = Path(run_dir) / "enumeration" / "identities.json"
    if not path.exists():
        return None
    return _load_json(path)


def load_raw_acls(run_dir: str | Path) -> dict[str, list[dict[str, Any]]] | None:
    path = Path(run_dir) / "enumeration" / "ntfs_acl.json"
    if not path.exists():
        return None
    payload = _load_json(path)
    entries = payload.get("entries")
    if not isinstance(entries, list):
        return {}
    by_id: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        by_id[str(entry.get("id") or "")] = [
            dict(ace) for ace in (entry.get("ntfs_aces") or []) if isinstance(ace, Mapping)
        ]
    return by_id


def policy_grants(policy: Mapping[str, Any]) -> dict[tuple[str, str], set[str]]:
    grants: dict[tuple[str, str], set[str]] = {}
    for grant in policy.get("grants") or []:
        if not isinstance(grant, Mapping):
            continue
        key = (str(grant.get("subject") or ""), str(grant.get("resource") or ""))
        grants.setdefault(key, set()).update(
            str(op).strip().lower() for op in (grant.get("ops") or [])
        )
    return grants


def policy_groups(policy: Mapping[str, Any]) -> dict[str, set[str]]:
    groups: dict[str, set[str]] = {}
    for subject in policy.get("subjects") or []:
        if not isinstance(subject, Mapping):
            continue
        sid = str(subject.get("id") or "")
        if sid:
            groups[sid] = {str(g) for g in (subject.get("groups") or [])}
    return groups


def _acl_rel(share: str, path: str) -> str:
    text = str(path or "").replace("/", "\\")
    marker = "\\" + str(share)
    index = text.find(marker)
    if index < 0:
        return "root"
    rest = text[index + len(marker) :].strip("\\")
    return rest.replace("\\", "/") if rest else "root"


def raw_acls_by_resource(
    run_dir: str | Path, policy: Mapping[str, Any]
) -> dict[str, list[dict[str, Any]]]:
    by_id = load_raw_acls(run_dir)
    if not by_id:
        return {}
    mapping: dict[str, list[dict[str, Any]]] = {}
    for resource in policy.get("resources") or []:
        if not isinstance(resource, Mapping):
            continue
        if str(resource.get("kind") or "") != "smb_share":
            continue
        resource_id = str(resource.get("id") or "")
        host = str(resource.get("host") or "")
        share = str(resource.get("share") or "")
        rel = _acl_rel(share, str(resource.get("path") or ""))
        aces = by_id.get(f"{host}:{share}:{rel}")
        if aces is not None:
            mapping[resource_id] = aces
    return mapping


def _sid_names(identities: Mapping[str, Any] | None) -> dict[str, str]:
    if not identities:
        return {}
    names: dict[str, str] = {}
    for group in identities.get("groups") or []:
        if isinstance(group, Mapping) and group.get("sid"):
            names[str(group["sid"])] = str(group.get("name") or "")
    return names


def _mc_for_principal(resource: str, sid: str) -> str | None:
    for suffix, mc_id in PRINCIPAL_MC.get(resource, {}).items():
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
    for step in permission.get("reason_chain") or []:
        if not isinstance(step, Mapping):
            continue
        if step.get("type") != "allow":
            continue
        if step.get("source") not in {"share", "ntfs", "printer"}:
            continue
        if not step.get("contributed_to_effective_ops"):
            continue
        if op not in set(step.get("rights") or []):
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
    groups: Mapping[str, set[str]],
    sid_names: Mapping[str, str],
) -> tuple[str, list[str]]:
    out: list[str] = []
    for step in _contributing_steps(permission, op):
        sid = str(step.get("sid") or "")
        if not sid.startswith("S-1-5-21-"):
            continue
        name = sid_names.get(sid) or str(step.get("name") or "")
        if name and name not in groups.get(subject, set()):
            out.append(name)
    return ("identity" if out else "catalogued"), sorted(set(out))


#: Catalog resource for each evaluable Phase 7 entry.  Mirrors the Phase 5
#: per-MC attribution: an access pair is attributed to every evaluable entry on
#: that resource whose diagnostic ops include the observed op (see
#: ``sorp/eval/compare.py::_evaluate_entry``).
MC_RESOURCE: dict[str, str] = {
    "MC-01": "fs01.hr_shared",
    "MC-02": "fs01.finance_shared",
    "MC-03": "fs01.sales_q4",
    "MC-04": "fs01.it_admin",
    "MC-05": "fs01.public",
    "MC-06": "fs01.hr_shared",
    "MC-09": "fs01.sales_shared",
    "MC-16": "fs01.it_admin",
}


def _mcs_for_pair(resource: str, op: str) -> list[str]:
    return sorted(
        mc
        for mc in EVALUABLE_ENTRIES
        if MC_RESOURCE.get(mc) == resource
        and op in MC_DIAGNOSTIC_OPS.get(mc, _ALL_OPS)
    )


def _latent_steps(
    permissions: Sequence[Mapping[str, Any]],
    *,
    grants: Mapping[tuple[str, str], set[str]],
) -> list[dict[str, Any]]:
    latent: list[dict[str, Any]] = []
    for permission in permissions:
        if permission.get("evidence_insufficient"):
            continue
        resource = str(permission.get("resource") or "")
        subject = str(permission.get("subject") or "")
        granted = grants.get((subject, resource), set())
        for step in permission.get("reason_chain") or []:
            if not isinstance(step, Mapping):
                continue
            if step.get("type") != "allow":
                continue
            if step.get("source") not in {"share", "ntfs", "printer"}:
                continue
            sid = str(step.get("sid") or "")
            if sid in IGNORED_PRINCIPALS:
                continue
            extra = set(step.get("rights") or []) - granted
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
    raw_by_resource: Mapping[str, Sequence[Mapping[str, Any]]],
) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for resource, aces in sorted(raw_by_resource.items()):
        for ace in aces:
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
                    "resource": resource,
                    "principal": sid,
                    "sid": sid,
                    "rights": sorted(rights),
                    "layer": "ntfs",
                    "contributed": False,
                    "mc": _mc_for_principal(resource, sid),
                    "unresolved": True,
                }
            )
    return found


def _run_id(run_dir: Path) -> str:
    import json

    meta = run_dir / "meta.json"
    if meta.exists():
        try:
            payload = json.loads(meta.read_text(encoding="utf-8"))
            if payload.get("run_id"):
                return str(payload["run_id"])
        except Exception:  # noqa: BLE001
            pass
    return run_dir.name


def _additional_violations(
    line_a: Sequence[Mapping[str, Any]],
    latent: Sequence[Mapping[str, Any]],
    catalog_resources: set[str],
) -> list[dict[str, Any]]:
    """Identity over-assignments plus latent grants outside the catalog.

    Mirrors ``compare_run``: identity-caused access pairs are labelled
    ``identity_over_assignment``; unmapped latent grants are only additional
    when they live on a resource outside the catalog.
    """
    extra: list[dict[str, Any]] = []
    for pair in line_a:
        if pair.get("cause") == "identity":
            extra.append({**pair, "kind": "identity_over_assignment"})
    for step in latent:
        if not step.get("mc") and str(step.get("resource") or "") not in catalog_resources:
            extra.append({**step, "kind": "acl_grant_outside_policy"})
    unique: dict[tuple[Any, ...], dict[str, Any]] = {}
    for row in extra:
        key = (
            row.get("kind"),
            row.get("subject"),
            row.get("resource"),
            row.get("principal") or row.get("op"),
            row.get("sid"),
        )
        unique.setdefault(key, row)
    return list(unique.values())


def evaluate_run(
    run_dir: str | Path,
    policy: Mapping[str, Any],
) -> dict[str, Any]:
    """Evaluate one run directory against the A70 Line A / Line B rules."""
    directory = Path(run_dir)
    if not directory.is_dir():
        raise RemediateError(f"run directory not found: {directory}")
    permissions = load_permissions(directory)
    observations = load_observations(directory)
    identities = load_identities(directory)
    grants = policy_grants(policy)
    groups = policy_groups(policy)
    sid_names = _sid_names(identities)

    perm_by_pair: dict[tuple[str, str], dict[str, Any]] = {}
    for permission in permissions:
        key = (str(permission.get("subject") or ""), str(permission.get("resource") or ""))
        perm_by_pair[key] = permission

    line_a: list[dict[str, Any]] = []
    for row in observations:
        if row.get("observed") != "allow":
            continue
        subject = str(row.get("subject") or "")
        resource = str(row.get("resource") or "")
        op = str(row.get("op") or "")
        if op in grants.get((subject, resource), set()):
            continue
        permission = perm_by_pair.get((subject, resource))
        cause, out_groups = _pair_cause(
            subject,
            permission,
            op,
            groups=groups,
            sid_names=sid_names,
        )
        line_a.append(
            {
                "subject": subject,
                "resource": resource,
                "op": op,
                "observed": "allow",
                "obs_id": str(row.get("obs_id") or ""),
                "cause": cause,
                "out_of_policy_groups": out_groups,
                "mcs": _mcs_for_pair(resource, op),
            }
        )

    latent = _latent_steps(permissions, grants=grants)
    raw_map = raw_acls_by_resource(directory, policy)
    unresolved = _unresolved_sid_steps(raw_map)
    latent_all = latent + unresolved

    line_a_mcs = sorted({mc for pair in line_a for mc in pair["mcs"]})
    line_b_mcs = sorted(
        set(line_a_mcs) | {step["mc"] for step in latent_all if step.get("mc")}
    )
    unmapped_pairs = [pair for pair in line_a if not pair["mcs"]]
    catalog_resources = set(MC_RESOURCE.values()) | {"fs01.printer_hr", "fs01.printer_fin"}
    additional = _additional_violations(line_a, latent_all, catalog_resources)

    evaluable: list[dict[str, Any]] = []
    for mc in EVALUABLE_ENTRIES:
        in_a = mc in line_a_mcs
        in_b = mc in line_b_mcs
        evaluable.append(
            {
                "mc": mc,
                "line_a": in_a,
                "line_b": in_b,
                "finding": in_b,
                "status": "violation" if in_b else "clean",
            }
        )

    zero = (
        len(line_a_mcs) == 0
        and len(line_b_mcs) == 0
        and len(additional) == 0
    )
    raw_checked = bool(raw_map)
    return {
        "run_dir": str(directory),
        "run_id": _run_id(directory),
        "line_a_count": len(line_a_mcs),
        "line_a_mcs": line_a_mcs,
        "line_a_pairs_count": len(line_a),
        "line_a_pairs": line_a,
        "line_b_count": len(line_b_mcs),
        "line_b_mcs": line_b_mcs,
        "line_b_steps_count": len(latent_all),
        "line_b_steps": latent_all,
        "unmapped_access_pairs": unmapped_pairs,
        "additional_violations": additional,
        "unresolved_sids": unresolved,
        "raw_acl_checked": raw_checked,
        "observation_count": len(observations),
        "evaluable_entries": evaluable,
        "evaluable_count": len(EVALUABLE_ENTRIES),
        "finding_count": len(line_b_mcs),
        "zero_findings": zero,
        "line_a_zero": len(line_a_mcs) == 0,
        "line_b_zero": len(line_b_mcs) == 0,
    }


def confirm_clean(run_dir: str | Path, policy: Mapping[str, Any]) -> bool:
    """Return True when the run has 0 findings across all evaluable entries."""
    return bool(evaluate_run(run_dir, policy)["zero_findings"])
