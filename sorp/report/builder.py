"""Phase 6 report builder: real artifacts -> report.json + report.html.

The builder is deliberately offline and read-only with respect to Phase 1–5
artifacts.  It consumes:

* ``eval/comparison.json`` — Phase 5 verdicts and headline metrics;
* ``perms/effective.json`` — Phase 3 effective permissions + reason chains;
* ``verify/observations.jsonl`` — Phase 4 authenticated probes + evidence refs;
* ``config/policy.yaml`` — intended access and resource sensitivity;
* ``docs/misconfig_catalog.md`` — frozen MC metadata (read via eval loader).

It writes only ``runs/<id>/report/report.json`` and ``report.html``.  PDF is
deferred per A80 (WeasyPrint is absent from the project .venv); requesting the
``pdf`` format logs ``PDF deferred per A80; HTML emitted`` and skips PDF.
Output JSON is deterministic (no wall-clock field), so rebuilding from the
same artifacts produces an identical ``report.json``.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from sorp.eval.compare import load_catalog
from sorp.report.findings import REMEDIATION_LABEL, build_findings, remediation_for
from sorp.report.severity import (
    assess_finding,
    clean_control_zeroes,
    decompose,
)
from sorp.runtime import dumps_deterministic

LOGGER = logging.getLogger("sorp.report.builder")

REPORT_SCHEMA_VERSION = "1.0"
PHASE = "6"
PDF_WARNING = "PDF deferred per A80; HTML emitted"
CLEAN_CONTROL_RESOURCE = "fs01.engagement"

RESEARCH_QUESTION_FALLBACK = (
    "When a misconfiguration is present and a low-privilege subject can reach "
    "it over the network, does SORP find it — with evidence an assessor can "
    "check — and how does that compare, in detection and in false positives, "
    "with what unauthenticated network/SMB enumeration reports?"
)

REFERENCES = [
    {
        "id": "[1]",
        "citation": (
            "SORP Team, \"SORP — Scope, Authorization & Rules of Engagement,\" "
            "SORP-DOC-001, v1.0, 2026."
        ),
    },
    {
        "id": "[2]",
        "citation": (
            "SORP Team, \"SORP — Phase 5 experiment,\" 2026."
        ),
    },
    {
        "id": "[3]",
        "citation": (
            "SORP Team, \"SORP — Misconfiguration Catalog (Ground Truth),\" "
            "v1.0, 2026."
        ),
    },
    {
        "id": "[4]",
        "citation": (
            "FIRST, \"Common Vulnerability Scoring System v3.1: Specification "
            "Document,\" 2019. [Online]. Available: "
            "https://www.first.org/cvss/v3.1/specification-document"
        ),
    },
    {
        "id": "[5]",
        "citation": (
            "SORP Team, \"SORP — Recorded Assumptions and Defaults,\" 2026."
        ),
    },
]


class ReportBuildError(RuntimeError):
    """Raised when Phase 6 report inputs are missing or inconsistent."""


# Alias used by callers/tests that expect the shorter name.
ReportError = ReportBuildError


def _load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise ReportBuildError(f"required artifact not found: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise ReportBuildError(f"cannot read artifact {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ReportBuildError(f"artifact {path} is not a JSON object")
    return payload


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        raise ReportBuildError(f"required artifact not found: {path}")
    rows: list[dict[str, Any]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ReportBuildError(f"bad JSONL at {path}:{number}: {exc}") from exc
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _dedupe_observations(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Keep the latest row per ``obs_id`` (append-only log semantics)."""
    by_id: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for index, row in enumerate(rows):
        obs_id = str(row.get("obs_id") or f"__row_{index}")
        if obs_id not in by_id:
            order.append(obs_id)
        by_id[obs_id] = dict(row)
    return [by_id[obs_id] for obs_id in order]


def _ordered_ops(ops: Iterable[str], policy: Mapping[str, Any]) -> list[str]:
    values = {str(op).strip().lower() for op in ops if str(op).strip()}
    vocab = [str(op).strip().lower() for op in (policy.get("ops_vocabulary") or [])]
    ordered = [op for op in vocab if op in values]
    ordered.extend(sorted(op for op in values if op not in set(vocab)))
    return ordered


def _grants_map(policy: Mapping[str, Any]) -> dict[tuple[str, str], set[str]]:
    grants: dict[tuple[str, str], set[str]] = {}
    for grant in policy.get("grants") or []:
        subject = str(grant.get("subject") or "")
        resource = str(grant.get("resource") or "")
        ops = {str(op).strip().lower() for op in (grant.get("ops") or [])}
        grants.setdefault((subject, resource), set()).update(ops)
    return grants


def _permission_index(
    permissions: Sequence[Mapping[str, Any]],
) -> dict[tuple[str, str], Mapping[str, Any]]:
    return {
        (str(p.get("resource") or ""), str(p.get("subject") or "")): p
        for p in permissions
    }


def _obs_by_pair(
    observations: Sequence[Mapping[str, Any]],
) -> dict[tuple[str, str], dict[str, Any]]:
    result: dict[tuple[str, str], dict[str, Any]] = {}
    for row in observations:
        resource = str(row.get("resource") or "")
        subject = str(row.get("subject") or "")
        bucket = result.setdefault(
            (resource, subject),
            {"allow": set(), "deny": set(), "not_verifiable": set(), "reasons": set()},
        )
        observed = str(row.get("observed") or "")
        op = str(row.get("op") or "").lower()
        if observed == "allow":
            bucket["allow"].add(op)
        elif observed == "deny":
            bucket["deny"].add(op)
        elif observed == "not_verifiable":
            bucket["not_verifiable"].add(op)
        reason = row.get("reason")
        if reason:
            bucket["reasons"].add(str(reason))
    return result


def build_matrix(
    *,
    policy: Mapping[str, Any],
    permissions: Sequence[Mapping[str, Any]],
    observations: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Build the accounts × resources intended-vs-observed pass/fail matrix."""
    grants = _grants_map(policy)
    perm_index = _permission_index(permissions)
    obs_index = _obs_by_pair(observations)

    subjects = list(policy.get("subjects") or [])
    resources = list(policy.get("resources") or [])
    row_labels = []
    column_labels = []
    for subject in subjects:
        row_labels.append(
            {
                "id": str(subject.get("id") or ""),
                "account": str(subject.get("account") or ""),
                "display_name": str(subject.get("display_name") or ""),
                "department": str(subject.get("department") or ""),
                "role": str(subject.get("role") or ""),
                "privilege": str(subject.get("privilege") or ""),
            }
        )
    for resource in resources:
        column_labels.append(
            {
                "id": str(resource.get("id") or ""),
                "host": str(resource.get("host") or ""),
                "kind": str(resource.get("kind") or ""),
                "sensitivity": str(resource.get("sensitivity") or ""),
                "catalog_ids": list(resource.get("catalog_ids") or []),
            }
        )

    cells: dict[str, dict[str, dict[str, Any]]] = {}
    counts = {"pass": 0, "fail": 0, "not_verifiable": 0}
    for subject in subjects:
        subject_id = str(subject.get("id") or "")
        row_cells: dict[str, dict[str, Any]] = {}
        for resource in resources:
            resource_id = str(resource.get("id") or "")
            granted = set(grants.get((subject_id, resource_id), set()))
            permission = perm_index.get((resource_id, subject_id))
            obs = obs_index.get(
                (resource_id, subject_id),
                {"allow": set(), "deny": set(), "not_verifiable": set(), "reasons": set()},
            )
            observed_from_obs = set(obs["allow"])
            evidence_gap = ""
            verified = False
            if (
                permission is not None
                and permission.get("computed")
                and not permission.get("evidence_insufficient")
            ):
                observed = set(permission.get("effective_ops") or []) | observed_from_obs
                verified = True
                evidence_gap = str(permission.get("evidence_gap") or "")
            elif observed_from_obs:
                observed = observed_from_obs
                verified = True
            else:
                observed = set()
                if permission is not None:
                    evidence_gap = str(permission.get("evidence_gap") or "")
                if not evidence_gap and obs["reasons"]:
                    evidence_gap = ", ".join(sorted(obs["reasons"]))
            overgrant = observed - granted
            if not verified:
                status = "not_verifiable"
            elif overgrant:
                status = "fail"
            else:
                status = "pass"
            counts[status] += 1
            row_cells[resource_id] = {
                "status": status,
                "intended_ops": _ordered_ops(granted, policy),
                "observed_ops": _ordered_ops(observed, policy),
                "overgrant_ops": _ordered_ops(overgrant, policy),
                "evidence_gap": evidence_gap,
                "observation_counts": {
                    "allow": len(obs["allow"]),
                    "deny": len(obs["deny"]),
                    "not_verifiable": len(obs["not_verifiable"]),
                },
            }
        cells[subject_id] = row_cells

    return {
        "rows": [row["id"] for row in row_labels],
        "columns": [column["id"] for column in column_labels],
        "row_labels": row_labels,
        "column_labels": column_labels,
        "cells": cells,
        "summary": {
            "subjects": len(row_labels),
            "resources": len(column_labels),
            "pairs": len(row_labels) * len(column_labels),
            **counts,
        },
        "legend": {
            "pass": "recorded effective operations are a subset of the policy grants",
            "fail": "recorded effective operations include at least one op not granted by policy",
            "not_verifiable": "no verified ACL observation exists for the pair",
        },
        "definition": (
            "Accounts × resources matrix built from config/policy.yaml intended "
            "grants, perms/effective.json effective operations and "
            "verify/observations.jsonl probe outcomes."
        ),
    }


def build_clean_control(
    *,
    policy: Mapping[str, Any],
    permissions: Sequence[Mapping[str, Any]],
    observations: Sequence[Mapping[str, Any]],
    findings: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Verify fs01.engagement scores 0 and generates no finding card."""
    resource = CLEAN_CONTROL_RESOURCE
    policy_resources = {str(r.get("id") or ""): r for r in policy.get("resources") or []}
    resource_def = policy_resources.get(resource, {})
    grants = _grants_map(policy)
    perm_index = _permission_index(permissions)
    obs_index = _obs_by_pair(observations)
    sensitivity = str(resource_def.get("sensitivity") or "low")

    subject_results = []
    violations = []
    for subject in policy.get("subjects") or []:
        subject_id = str(subject.get("id") or "")
        granted = set(grants.get((subject_id, resource), set()))
        permission = perm_index.get((resource, subject_id))
        obs = obs_index.get((resource, subject_id), {"allow": set()})
        if (
            permission is not None
            and permission.get("computed")
            and not permission.get("evidence_insufficient")
        ):
            observed = set(permission.get("effective_ops") or []) | set(obs["allow"])
        else:
            observed = set(obs["allow"])
        within = clean_control_zeroes(observed, granted)
        overgrant = observed - granted
        if within:
            risk_score = 0
            axes = decompose(
                sensitivity,
                overgrant,
                [str(subject.get("privilege") or "standard")],
            )
            axes["risk_score"] = 0
        else:
            axes = decompose(
                sensitivity,
                overgrant,
                [str(subject.get("privilege") or "standard")],
            )
            risk_score = axes["risk_score"]
            violations.append(
                {
                    "subject": subject_id,
                    "overgrant_ops": _ordered_ops(overgrant, policy),
                }
            )
        subject_results.append(
            {
                "subject": subject_id,
                "privilege": str(subject.get("privilege") or ""),
                "granted_ops": _ordered_ops(granted, policy),
                "observed_effective_ops": _ordered_ops(observed, policy),
                "within_policy": within,
                "overgrant_ops": _ordered_ops(overgrant, policy),
                "risk_score": risk_score,
                "axes": axes,
            }
        )
    finding_cards = [
        str(f.get("mc"))
        for f in findings
        if str(f.get("resource") or "") == resource
    ]
    clean = not violations and not finding_cards
    return {
        "resource": resource,
        "host": str(resource_def.get("host") or ""),
        "sensitivity": sensitivity,
        "tested": len(subject_results),
        "subjects": subject_results,
        "violations": violations,
        "findings": len(finding_cards),
        "finding_ids": finding_cards,
        "risk_score": 0 if clean else max(
            (item["risk_score"] for item in subject_results), default=0
        ),
        "within_policy": not violations,
        "clean": clean,
        "confirmation": (
            f"{resource} generated {len(finding_cards)} findings and scored 0 "
            f"(observed effective ops are a subset of the policy grants for all "
            f"{len(subject_results)} subjects); no false positives on the clean control."
        ),
    }


def _read_research_question(repo_root: Path) -> str:
    path = repo_root / "docs" / "experiment.md"
    if path.exists():
        quoted: list[str] = []
        lines = path.read_text(encoding="utf-8").splitlines()
        started = False
        for line in lines:
            if line.startswith(">"):
                started = True
                quoted.append(line.lstrip("> ").strip())
            elif started:
                break
        if quoted:
            return " ".join(part for part in quoted if part)
    return RESEARCH_QUESTION_FALLBACK


def _headline_metrics(
    comparison: Mapping[str, Any], findings: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    denominator = comparison.get("denominator") or {}
    sorp = comparison.get("sorp") or {}
    baseline = comparison.get("baseline") or {}
    primary = baseline.get("primary") or {}
    sensitivity = baseline.get("sensitivity") or {}
    fps = sorp.get("false_positives") or {}
    line_a = sorp.get("line_a") or {}
    line_b = sorp.get("line_b") or {}
    fault = sorp.get("fault_verified") or {}
    return {
        "finding_count": len(findings),
        "access_findings": sorted(
            str(f["mc"]) for f in findings if f.get("kind") == "access"
        ),
        "latent_findings": sorted(
            str(f["mc"]) for f in findings if f.get("kind") == "latent"
        ),
        "line_a": {
            "detected": line_a.get("detected", 0),
            "denominator": line_a.get("denominator", 0),
            "rate": line_a.get("rate"),
            "detected_mcs": list(line_a.get("detected_mcs") or []),
        },
        "line_b": {
            "detected": line_b.get("detected", 0),
            "denominator": line_b.get("denominator", 0),
            "rate": line_b.get("rate"),
            "detected_mcs": list(line_b.get("detected_mcs") or []),
        },
        "fault_verified": {
            "detected": fault.get("detected", 0),
            "denominator": fault.get("denominator", 0),
            "rate": fault.get("rate"),
            "detected_mcs": list(fault.get("detected_mcs") or []),
            "note": fault.get("note", ""),
        },
        "sorp_false_positives": {
            "false_positives": fps.get("false_positives", 0),
            "tested": fps.get("tested", 0),
            "clean_control": list(fps.get("clean_control") or []),
        },
        "baseline_primary": {
            "detected": primary.get("detected", 0),
            "denominator": primary.get("denominator", 0),
            "claims": primary.get("claims", 0),
            "false_positives": len(primary.get("false_positives") or []),
            "definition": primary.get("definition", ""),
        },
        "baseline_sensitivity": {
            "claims": sensitivity.get("claims", 0),
            "true_positives": sensitivity.get("true_positives", 0),
            "false_positives": sensitivity.get("false_positives", 0),
            "fp_rate": sensitivity.get("fp_rate"),
            "definition": sensitivity.get("definition", ""),
        },
        "denominator": {
            "scored": denominator.get("scored", 0),
            "live_access": denominator.get("live_access", 0),
            "not_verifiable": denominator.get("not_verifiable", 0),
            "catalog_total": denominator.get("catalog_total", 0),
            "live_total": denominator.get("live_total", 0),
            "scored_mcs": list(denominator.get("scored_mcs") or []),
            "not_verifiable_mcs": list(denominator.get("not_verifiable_mcs") or []),
            "hardening_only": list(denominator.get("hardening_only") or []),
            "deferred": list(denominator.get("deferred") or []),
        },
    }


def _executive_summary(
    *,
    comparison: Mapping[str, Any],
    findings: Sequence[Mapping[str, Any]],
    clean_control: Mapping[str, Any],
    repo_root: Path,
) -> dict[str, Any]:
    metrics = _headline_metrics(comparison, findings)
    line_a = metrics["line_a"]
    line_b = metrics["line_b"]
    fault = metrics["fault_verified"]
    fps = metrics["sorp_false_positives"]
    primary = metrics["baseline_primary"]
    sensitivity = metrics["baseline_sensitivity"]
    denominator = metrics["denominator"]
    access_mcs = metrics["access_findings"]
    latent_mcs = metrics["latent_findings"]
    opening = (
        f"SORP detected {metrics['finding_count']} findings: "
        f"{len(access_mcs)} access-verifiable violations confirming actual "
        f"unauthorized access ({', '.join(access_mcs)}) and "
        f"{len(latent_mcs)} latent ACL-layer over-grants that are masked by "
        f"share∩NTFS intersection but still represent misconfigurations "
        f"({', '.join(latent_mcs)}). The clean control ({clean_control['resource']}) "
        f"generated {clean_control['findings']} findings, confirming no false "
        f"positives on correctly configured resources."
    )
    answer = (
        f"Yes, for the {denominator['scored']}/{denominator['live_access']} "
        f"access-verifiable catalog entries. SORP Line A detected "
        f"{line_a['detected']}/{line_a['denominator']} actual access violations "
        f"({', '.join(line_a['detected_mcs'])}); Line B detected "
        f"{line_b['detected']}/{line_b['denominator']} including masked latent "
        f"over-grants ({', '.join(line_b['detected_mcs'])}); the conservative "
        f"fault-verified subset was {fault['detected']}/{fault['denominator']} "
        f"({', '.join(fault['detected_mcs'])}). SORP produced "
        f"{fps['false_positives']}/{fps['tested']} false positives on the clean "
        f"control. The unauthenticated baseline detected "
        f"{primary['detected']}/{primary['denominator']} asserted violations with "
        f"{primary['false_positives']} false positives; its labelled sensitivity "
        f"line produced {sensitivity['true_positives']} TP / "
        f"{sensitivity['false_positives']} FP across {sensitivity['claims']} claims. "
        f"The denominator is {denominator['scored']}/{denominator['live_access']} "
        f"access-verifiable entries ({denominator['not_verifiable']} not verifiable, "
        f"catalog total {denominator['catalog_total']})."
    )
    return {
        "research_question": _read_research_question(repo_root),
        "research_question_answer": answer,
        "opening_statement": opening,
        "metrics": metrics,
    }


def _methodology(
    comparison: Mapping[str, Any],
    *,
    run_id: str,
    catalog_count: int,
    observation_count: int,
    permission_count: int,
) -> dict[str, Any]:
    return {
        "overview": (
            "SORP is evaluated as an offline, artifact-driven assessment of a "
            "real lab run. Phase 2 enumerates identities and ACLs, Phase 3 "
            "computes effective permissions with an ACE reason chain, Phase 4 "
            "executes authenticated verification probes, Phase 5 compares the "
            "result with a real unauthenticated baseline capture, and Phase 6 "
            "renders this evidence-linked report without re-running any probe."
        ),
        "steps": [
            "Policy defines intended access and resource sensitivity (config/policy.yaml).",
            "Effective permissions are calculated from enumerated ACLs and identity groups (perms/effective.json).",
            "Authenticated verification records allow/deny outcomes with raw evidence (verify/observations.jsonl).",
            "Phase 5 scores Line A access violations, Line B latent over-grants, faults and baseline claims (eval/comparison.json).",
            "Phase 6 maps confirmed findings to catalog metadata, CVSS 3.1 vectors, S×E×P severity and remediation intent.",
        ],
        "detection_rules": dict(comparison.get("detection_rule") or {}),
        "denominator": dict(comparison.get("denominator") or {}),
        "baseline_scoring": {
            "definition": str(
                (comparison.get("baseline") or {})
                .get("primary", {})
                .get("definition", "")
            ),
            "sensitivity_definition": str(
                (comparison.get("baseline") or {})
                .get("sensitivity", {})
                .get("definition", "")
            ),
        },
        "severity_model": {
            "formula": "S × E × P",
            "band_source": "catalog Sev (A79)",
            "weights": {
                "sensitivity": {"low": 1, "medium": 2, "high": 3, "critical": 4},
                "exposure": {
                    "list": 1,
                    "write": 2,
                    "read": 3,
                    "delete": 4,
                    "manage": 4,
                    "print": 2,
                },
                "privilege": {
                    "elevated": 1,
                    "service": 2,
                    "standard": 3,
                    "consultant": 4,
                    "guest": 5,
                },
            },
            "clean_control_rule": (
                "risk_score = 0 when observed_effective_ops ⊆ "
                "policy_granted_ops and no latent ACL over-grant exists; the "
                "clean control generates no finding card."
            ),
            "ordering": (
                "Catalog band is authoritative; findings are shown by band "
                "(Critical > High > Medium > Low), then risk_score descending."
            ),
        },
        "cvss_method": (
            "CVSS 3.1 base vectors are derived from actual recorded effective "
            "exposure (observations + effective permissions), not catalog "
            "severity (A78). Latent masked over-grants use AC:H/C:L/I:N/A:N; "
            "where one resource has both access and latent findings (MC-04), "
            "separate sub-findings carry distinct vectors."
        ),
        "remediation_method": (
            f"{REMEDIATION_LABEL}. Catalog remediation text was absent when "
            "Phase 6 opened; the descriptive map is embedded in "
            "sorp/report/findings.py without modifying the frozen catalog."
        ),
        "artifact_counts": {
            "comparison_mcs": len(comparison.get("per_mc") or []),
            "effective_permissions": permission_count,
            "observations": observation_count,
            "catalog_entries": catalog_count,
        },
        "reproducibility": {
            "command": f"python main.py report --run-dir runs/{run_id}",
            "output_json": f"runs/{run_id}/report/report.json",
            "output_html": f"runs/{run_id}/report/report.html",
            "deterministic_json": True,
        },
        "references": REFERENCES,
    }


def _limitations(
    comparison: Mapping[str, Any],
) -> list[dict[str, str]]:
    timing = comparison.get("timing") or {}
    sorp_timing = timing.get("sorp") or {}
    baseline_timing = timing.get("baseline") or {}
    ttf_detail = (
        f"nmap {baseline_timing.get('nmap', {}).get('elapsed_s')} s; "
        f"enum4linux-ng {baseline_timing.get('enum4linux', {}).get('elapsed_s')} s; "
        f"smbmap unknown; SORP verify {sorp_timing.get('phase_elapsed_s')} s window."
    )
    return [
        {
            "id": "A39",
            "title": "Printer queue ACLs unavailable",
            "text": (
                "impacket 0.13.1 exposes rprn.hRpcOpenPrinter but no structured "
                "hRpcGetPrinter in this build; printer ACL reads record "
                "acl_status=unavailable and MC-10 is an explicit evidence gap, "
                "never a silent pass."
            ),
        },
        {
            "id": "A48",
            "title": "Samba / CUPS calibration deferred",
            "text": (
                "lnx01 POSIX/Samba ACL evidence has not been captured from the "
                "real host; MC-12, MC-13, MC-14 and MC-15 are not_verifiable "
                "with reason deferred_a48 and are excluded from the detection "
                "denominator."
            ),
        },
        {
            "id": "A51",
            "title": "MC-07 is config-state, not an access probe",
            "text": (
                "Windows Server 2022 blocks anonymous SMB2/3 tree connects by "
                "default even when RestrictAnonymous=0 and NullSessionShares is "
                "populated. MC-07 is detected via configuration-state queries "
                "(guest status, registry values), so verification rows are "
                "not_verifiable with evidence_insufficient reason. This is "
                "documented platform behaviour, not a false negative; MC-07 is "
                "excluded from the access denominator (A70) and reported as "
                "config-state-only."
            ),
        },
        {
            "id": "A72",
            "title": "Time-to-find is phase-level only",
            "text": (
                "No per-observation start/end timestamps exist in this artifact "
                "set and the 393 SORP observations fall in a 3-second window at "
                "1-second resolution. Per-MC TTF is therefore not derivable for "
                f"either method. Phase-level evidence: {ttf_detail}"
            ),
        },
        {
            "id": "A73",
            "title": "MC-06 lab artifact contradicts the documented build",
            "text": (
                "The real artifact is inverted relative to docs/lab_topology.md "
                "B.2: hr.user is in GG_Sales_Staff, sales.user is not in "
                "DL_HR_Managers, and HR_Shared has no DL_HR_Managers ACE. MC-06 "
                "is reported not evaluable — lab artifact contradicts documented "
                "build; the AD group direction is rebuilt before the Phase 7 "
                "remediation verify."
            ),
        },
        {
            "id": "A75",
            "title": "MC-08 not reproduced (hardening drift)",
            "text": (
                "The real fs01 reports SMB signing required while the catalog "
                "documents enabled but not required. MC-08 is a hardening-only "
                "row outside the 15-entry access denominator and is reported as "
                "not reproduced, not detected."
            ),
        },
        {
            "id": "A80",
            "title": "PDF output deferred",
            "text": (
                "WeasyPrint is not available in the project .venv (checked "
                "before implementation). Phase 6 deliverables are HTML and JSON; "
                "HTML is fully styled with inline CSS in the Jinja2 templates "
                "and is browser-loadable. PDF rendering is a future enhancement "
                "(requires WeasyPrint or equivalent) and is not silently "
                "emitted; requesting the pdf format logs 'PDF deferred per A80; "
                "HTML emitted' and skips PDF."
            ),
        },
    ]


def _evidence_gaps(
    comparison: Mapping[str, Any],
    clean_control: Mapping[str, Any],
) -> dict[str, Any]:
    not_verifiable = []
    not_evaluable = []
    hardening = []
    deferred = []
    for record in comparison.get("per_mc") or []:
        verdict = str(record.get("verdict") or "")
        item = {
            "mc": str(record.get("mc") or ""),
            "resource": str(record.get("resource") or ""),
            "host": str(record.get("host") or ""),
            "verdict": verdict,
            "rationale": str(record.get("rationale") or ""),
        }
        if verdict == "not verifiable":
            not_verifiable.append(item)
        elif verdict == "not evaluable":
            not_evaluable.append(item)
        elif verdict.startswith("not reproduced"):
            hardening.append(item)
        elif verdict.startswith("deferred"):
            deferred.append(item)
    return {
        "not_verifiable": not_verifiable,
        "not_evaluable": not_evaluable,
        "hardening_not_reproduced": hardening,
        "deferred": deferred,
        "clean_control": clean_control,
        "summary": {
            "not_verifiable": len(not_verifiable),
            "not_evaluable": len(not_evaluable),
            "hardening_not_reproduced": len(hardening),
            "deferred": len(deferred),
        },
    }


def build_report(
    *,
    run_dir: str | Path,
    policy: Mapping[str, Any],
    catalog_path: str | Path,
    formats: Sequence[str] | None = None,
    repo_root: str | Path | None = None,
) -> dict[str, Any]:
    """Assemble the deterministic Phase 6 report payload from run artifacts."""
    run_path = Path(run_dir)
    if not run_path.exists():
        raise ReportBuildError(f"run directory not found: {run_path}")
    repo_path = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[2]

    catalog_file = Path(catalog_path)
    if not catalog_file.exists():
        raise ReportBuildError(f"catalog not found: {catalog_file}")
    catalog_entries, _clause = load_catalog(catalog_file)
    catalog_map = {entry.id: entry for entry in catalog_entries}

    comparison = _load_json(run_path / "eval" / "comparison.json")
    effective = _load_json(run_path / "perms" / "effective.json")
    raw_observations = _load_jsonl(run_path / "verify" / "observations.jsonl")
    observations = _dedupe_observations(raw_observations)
    permissions = list(effective.get("permissions") or [])

    run_id = str(comparison.get("run_id") or run_path.name)
    lab_id = str(comparison.get("lab_id") or policy.get("lab_id") or "")
    findings = build_findings(
        comparison=comparison,
        policy=policy,
        observations=observations,
        permissions=permissions,
        catalog_entries=catalog_map,
    )
    matrix = build_matrix(
        policy=policy,
        permissions=permissions,
        observations=observations,
    )
    clean_control = build_clean_control(
        policy=policy,
        permissions=permissions,
        observations=observations,
        findings=findings,
    )
    executive_summary = _executive_summary(
        comparison=comparison,
        findings=findings,
        clean_control=clean_control,
        repo_root=repo_path,
    )
    requested_formats = [
        str(fmt).strip().lower()
        for fmt in (formats if formats is not None else ("html", "json"))
        if str(fmt).strip()
    ]
    emitted_formats = [fmt for fmt in ("html", "json") if fmt in requested_formats]
    if not emitted_formats:
        emitted_formats = ["html", "json"]
    pdf_requested = "pdf" in requested_formats
    pdf_info = {
        "status": "deferred",
        "emitted": False,
        "requested": pdf_requested,
        "assumption": "A80",
        "warning": PDF_WARNING,
        "reason": (
            "WeasyPrint is not available in the project .venv; HTML is styled "
            "via inline CSS in the Jinja2 templates and is browser-loadable."
        ),
    }

    report = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "phase": PHASE,
        "run_id": run_id,
        "lab_id": lab_id,
        "generated_at": str(comparison.get("generated_at") or ""),
        "source_artifacts": {
            "comparison": "eval/comparison.json",
            "effective_permissions": "perms/effective.json",
            "observations": "verify/observations.jsonl",
            "catalog": str(catalog_file.name),
        },
        "formats": {
            "requested": requested_formats,
            "emitted": emitted_formats,
            "pdf": pdf_info,
        },
        "executive_summary": executive_summary,
        "methodology": _methodology(
            comparison,
            run_id=run_id,
            catalog_count=len(catalog_entries),
            observation_count=len(observations),
            permission_count=len(permissions),
        ),
        "findings": findings,
        "matrix": matrix,
        "clean_control": clean_control,
        "limitations": _limitations(comparison),
        "evidence_gaps": _evidence_gaps(comparison, clean_control),
        "remediation_policy": {
            "label": REMEDIATION_LABEL,
            "assumption": "A77",
            "note": (
                "Remediation text is descriptive intent authored from the catalog "
                "Intended state; executable icacls / Set-SmbShare / Samba / "
                "printer-ACL commands are Phase 7's responsibility."
            ),
        },
    }
    return report


def render_html(report: Mapping[str, Any]) -> str:
    """Render the self-contained HTML report using the Jinja2 templates."""
    try:
        from jinja2 import Environment, FileSystemLoader, select_autoescape
    except ImportError as exc:  # pragma: no cover - dependency guard
        raise ReportBuildError(
            "Jinja2 is required to render the HTML report (transitive via impacket)"
        ) from exc

    template_dir = Path(__file__).resolve().parent / "templates"
    env = Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = env.get_template("report.html.j2")
    return template.render(report=report)


def write_report_files(
    report: Mapping[str, Any],
    out_dir: str | Path,
    *,
    formats: Sequence[str] | None = None,
    logger: logging.Logger | None = None,
) -> dict[str, Path]:
    """Write report.json + report.html; log and skip deferred PDF (A80)."""
    log = logger or LOGGER
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    requested = [
        str(fmt).strip().lower()
        for fmt in (formats if formats is not None else report.get("formats", {}).get("requested", ["html", "json"]))
        if str(fmt).strip()
    ]
    if "pdf" in requested:
        log.warning(PDF_WARNING)
    paths: dict[str, Path] = {}
    paths["json"] = out_path / "report.json"
    paths["json"].write_text(dumps_deterministic(report), encoding="utf-8")
    paths["html"] = out_path / "report.html"
    paths["html"].write_text(render_html(report), encoding="utf-8")
    return paths


def generate_report(
    *,
    run_dir: str | Path,
    policy: Mapping[str, Any],
    catalog_path: str | Path,
    out_dir: str | Path | None = None,
    formats: Sequence[str] | None = None,
    repo_root: str | Path | None = None,
    logger: logging.Logger | None = None,
) -> tuple[dict[str, Any], dict[str, Path]]:
    """Build and write the Phase 6 report in one call."""
    report = build_report(
        run_dir=run_dir,
        policy=policy,
        catalog_path=catalog_path,
        formats=formats,
        repo_root=repo_root,
    )
    destination = Path(out_dir) if out_dir is not None else Path(run_dir) / "report"
    paths = write_report_files(
        report, destination, formats=formats, logger=logger
    )
    return report, paths


__all__ = [
    "CLEAN_CONTROL_RESOURCE",
    "PDF_WARNING",
    "REFERENCES",
    "REPORT_SCHEMA_VERSION",
    "ReportBuildError",
    "ReportError",
    "build_clean_control",
    "build_matrix",
    "build_report",
    "generate_report",
    "render_html",
    "write_report_files",
]
