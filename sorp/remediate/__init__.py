"""Phase 7 remediation generation, verification and diffing."""

from __future__ import annotations

from sorp.remediate.diff import compare_runs, update_manifest, write_diff
from sorp.remediate.generator import (
    ADVISORY_BASH_LABEL,
    DEFERRED_REASON,
    EVIDENCE_GAP_REASON,
    EVALUABLE_AFTER_REBUILD,
    MC06_REBUILD_COMMANDS,
    REBUILD_SCRIPT_NAME,
    RemediateError,
    build_plan,
    generate_remediation,
    load_policy,
    load_report,
)
from sorp.remediate.verify import confirm_clean, evaluate_run

__all__ = [
    "ADVISORY_BASH_LABEL",
    "DEFERRED_REASON",
    "EVIDENCE_GAP_REASON",
    "EVALUABLE_AFTER_REBUILD",
    "MC06_REBUILD_COMMANDS",
    "REBUILD_SCRIPT_NAME",
    "RemediateError",
    "build_plan",
    "compare_runs",
    "confirm_clean",
    "evaluate_run",
    "generate_remediation",
    "load_policy",
    "load_report",
    "update_manifest",
    "write_diff",
]
