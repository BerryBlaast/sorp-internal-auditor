"""Phase 6 — report generation from real run artifacts.

Produces deterministic ``report.json`` and self-contained ``report.html`` from
``eval/comparison.json``, ``perms/effective.json``, ``verify/observations.jsonl``,
``config/policy.yaml`` and the frozen catalog.  PDF is deferred per A80
(WeasyPrint is not available in the project .venv); requesting it logs a warning
and skips PDF.
"""

from __future__ import annotations

from sorp.report.builder import (
    CLEAN_CONTROL_RESOURCE,
    PDF_WARNING,
    REFERENCES,
    REPORT_SCHEMA_VERSION,
    ReportBuildError,
    ReportError,
    build_clean_control,
    build_matrix,
    build_report,
    generate_report,
    render_html,
    write_report_files,
)
from sorp.report.cvss import (
    BASE_METRICS,
    CvssError,
    base_score,
    build_cvss,
    format_vector,
    parse_vector,
    qualitative_rating,
    vector_for_access,
    vector_for_latent,
)
from sorp.report.findings import (
    REMEDIATION,
    REMEDIATION_LABEL,
    build_findings,
    remediation_for,
)
from sorp.report.severity import (
    BANDS,
    BAND_ORDER,
    EXPOSURE_WEIGHTS,
    PRIVILEGE_WEIGHTS,
    SENSITIVITY_WEIGHTS,
    SeverityError,
    assess_finding,
    clean_control_zeroes,
    decompose,
    exposure_weight,
    latent_principal_privileges,
    max_privilege_weight,
    privilege_weight,
    sensitivity_weight,
    severity_sort_key,
    sort_findings,
)

__all__ = [
    "BANDS",
    "BAND_ORDER",
    "BASE_METRICS",
    "CLEAN_CONTROL_RESOURCE",
    "CvssError",
    "EXPOSURE_WEIGHTS",
    "PDF_WARNING",
    "PRIVILEGE_WEIGHTS",
    "REFERENCES",
    "REMEDIATION",
    "REMEDIATION_LABEL",
    "REPORT_SCHEMA_VERSION",
    "ReportBuildError",
    "ReportError",
    "SENSITIVITY_WEIGHTS",
    "SeverityError",
    "assess_finding",
    "base_score",
    "build_clean_control",
    "build_cvss",
    "build_findings",
    "build_matrix",
    "build_report",
    "clean_control_zeroes",
    "decompose",
    "exposure_weight",
    "format_vector",
    "generate_report",
    "latent_principal_privileges",
    "max_privilege_weight",
    "parse_vector",
    "privilege_weight",
    "qualitative_rating",
    "remediation_for",
    "render_html",
    "sensitivity_weight",
    "severity_sort_key",
    "sort_findings",
    "vector_for_access",
    "vector_for_latent",
    "write_report_files",
]
