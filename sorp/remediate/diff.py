"""Phase 7 before/after/idempotent comparison.

Computes the A70 Line A / Line B counts directly from each pass's
``perms/effective.json`` + ``verify/observations.jsonl`` (plus the raw NTFS
ACL when present) and writes a before/after delta.  It never invokes the
Phase 5 ``eval`` command.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from sorp.remediate.generator import (
    EVALUABLE_AFTER_REBUILD,
    REMEDIATE_SCHEMA_VERSION,
    RemediateError,
    load_policy,
)
from sorp.remediate.verify import evaluate_run
from sorp.runtime import dumps_deterministic

DIFF_SCHEMA_VERSION = "1.0"


def _load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise RemediateError(f"required artifact not found: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise RemediateError(f"cannot read artifact {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise RemediateError(f"artifact {path} is not a JSON object")
    return payload


def _pass_summary(run_dir: str | Path, policy: Mapping[str, Any]) -> dict[str, Any]:
    summary = evaluate_run(run_dir, policy)
    return summary


def _precondition_failures(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    idempotent: Mapping[str, Any] | None,
) -> list[str]:
    """Return human-readable reasons the passes cannot support a success claim."""
    failures: list[str] = []
    before_n = int(before["finding_count"])
    after_n = int(after["finding_count"])
    if before_n <= 0:
        failures.append(f"before run has {before_n} findings; nothing to clear")
    if str(before["run_id"]) == str(after["run_id"]):
        failures.append(
            f"before and after are the same run ({before['run_id']}); "
            "no remediation was verified"
        )
    before_obs = int(before.get("observation_count", 0))
    after_obs = int(after.get("observation_count", 0))
    if after_obs < before_obs:
        failures.append(
            f"coverage dropped: before={before_obs} observations, after={after_obs}"
        )
    if idempotent is not None:
        idem_obs = int(idempotent.get("observation_count", 0))
        if idem_obs < before_obs:
            failures.append(
                f"coverage dropped: before={before_obs} observations, "
                f"idempotent={idem_obs}"
            )
    for name, summary in (
        ("before", before),
        ("after", after),
        ("idempotent", idempotent),
    ):
        if summary is not None and not summary.get("raw_acl_checked"):
            failures.append(f"raw_acl_checked false on {name} pass")
    if before_n > 0 and after_n >= before_n:
        failures.append(
            f"no improvement: before={before_n} findings, after={after_n}"
        )
    if idempotent is not None and int(idempotent["finding_count"]) != after_n:
        failures.append(
            f"idempotent pass differs from after: after={after_n}, "
            f"idempotent={int(idempotent['finding_count'])}"
        )
    return failures


def compare_runs(
    *,
    before_run: str | Path,
    after_run: str | Path,
    policy: Mapping[str, Any],
    idempotent_run: str | Path | None = None,
) -> dict[str, Any]:
    """Compare before and after (and optional idempotent) verification passes."""
    before = _pass_summary(before_run, policy)
    after = _pass_summary(after_run, policy)
    idempotent = (
        _pass_summary(idempotent_run, policy)
        if idempotent_run is not None
        else None
    )

    before_mcs = set(before["line_b_mcs"])
    after_mcs = set(after["line_b_mcs"])
    cleared = sorted(before_mcs - after_mcs)
    remaining = sorted(after_mcs)
    new = sorted(after_mcs - before_mcs)

    success = bool(after["zero_findings"])
    if idempotent is not None:
        success = success and bool(idempotent["zero_findings"])
    success = success and bool(after["line_a_zero"]) and bool(after["line_b_zero"])

    # Claude audit #3: "zero findings" alone is vacuously true for an empty or
    # thin run.  Success additionally requires evidence that the passes are
    # comparable and that something was actually cleared.
    failures = _precondition_failures(before, after, idempotent)
    if failures:
        success = False
    reason = "; ".join(failures) if failures else None

    return {
        "schema_version": DIFF_SCHEMA_VERSION,
        "phase": "7",
        "remediate_schema_version": REMEDIATE_SCHEMA_VERSION,
        "evaluable_entries": list(EVALUABLE_AFTER_REBUILD),
        "before": before,
        "after": after,
        "idempotent": idempotent,
        "delta": {
            "before_line_a_count": before["line_a_count"],
            "after_line_a_count": after["line_a_count"],
            "line_a_reduction": before["line_a_count"] - after["line_a_count"],
            "before_line_b_count": before["line_b_count"],
            "after_line_b_count": after["line_b_count"],
            "line_b_reduction": before["line_b_count"] - after["line_b_count"],
            "before_finding_count": before["finding_count"],
            "after_finding_count": after["finding_count"],
            "findings_reduction": before["finding_count"] - after["finding_count"],
            "cleared_mcs": cleared,
            "remaining_mcs": remaining,
            "new_mcs": new,
            "idempotent_line_a_count": (
                idempotent["line_a_count"] if idempotent is not None else None
            ),
            "idempotent_line_b_count": (
                idempotent["line_b_count"] if idempotent is not None else None
            ),
        },
        "checks": {
            "after_zero_findings": bool(after["zero_findings"]),
            "after_line_a_zero": bool(after["line_a_zero"]),
            "after_line_b_zero": bool(after["line_b_zero"]),
            "idempotent_zero_findings": (
                bool(idempotent["zero_findings"]) if idempotent is not None else None
            ),
            "mc06_evaluable": "MC-06" in EVALUABLE_AFTER_REBUILD,
            "mc06_cleared": "MC-06" in cleared and "MC-06" not in after_mcs,
            "evaluable_count": len(EVALUABLE_AFTER_REBUILD),
            "preconditions_ok": not failures,
            "failed_preconditions": failures,
            "reason": reason,
            "success": success,
        },
        "passes": {
            "before": {"run_dir": str(before["run_dir"]), "run_id": before["run_id"]},
            "after": {"run_dir": str(after["run_dir"]), "run_id": after["run_id"]},
            "idempotent": (
                {
                    "run_dir": str(idempotent["run_dir"]),
                    "run_id": idempotent["run_id"],
                }
                if idempotent is not None
                else None
            ),
        },
    }


def write_diff(
    diff: Mapping[str, Any],
    *,
    out_path: str | Path,
    manifest_path: str | Path | None = None,
) -> Path:
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(dumps_deterministic(dict(diff)), encoding="utf-8")
    if manifest_path is not None:
        update_manifest(manifest_path, diff, diff_path=target)
    return target


def update_manifest(
    manifest_path: str | Path,
    diff: Mapping[str, Any],
    *,
    diff_path: str | Path | None = None,
) -> dict[str, Any]:
    path = Path(manifest_path)
    manifest = _load_json(path) if path.exists() else {}
    passes: dict[str, Any] = {}
    for name in ("before", "after", "idempotent"):
        summary = diff.get(name)
        if not isinstance(summary, Mapping):
            continue
        passes[name] = {
            "run_dir": summary.get("run_dir"),
            "run_id": summary.get("run_id"),
            "line_a_count": summary.get("line_a_count"),
            "line_b_count": summary.get("line_b_count"),
            "line_a_pairs_count": summary.get("line_a_pairs_count"),
            "line_b_steps_count": summary.get("line_b_steps_count"),
            "finding_count": summary.get("finding_count"),
            "line_a_mcs": summary.get("line_a_mcs"),
            "line_b_mcs": summary.get("line_b_mcs"),
            "zero_findings": summary.get("zero_findings"),
        }
    manifest["passes"] = passes
    manifest["diff"] = {
        "path": str(diff_path) if diff_path is not None else "diff.json",
        "success": bool((diff.get("checks") or {}).get("success")),
        "delta": diff.get("delta"),
        "checks": diff.get("checks"),
    }
    counts = dict(manifest.get("counts") or {})
    counts["after_findings"] = (diff.get("after") or {}).get("finding_count")
    counts["idempotent_findings"] = (
        (diff.get("idempotent") or {}).get("finding_count")
        if isinstance(diff.get("idempotent"), Mapping)
        else None
    )
    manifest["counts"] = counts
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps_deterministic(manifest), encoding="utf-8")
    return manifest


def load_diff(path: str | Path) -> dict[str, Any]:
    return _load_json(Path(path))


def default_policy_path() -> Path:
    return Path("config") / "policy.yaml"


def policy_from_path(path: str | Path | None = None) -> dict[str, Any]:
    return load_policy(path or default_policy_path())
