"""Phase 5 — evaluation of SORP findings against the baseline capture.

The package is stdlib-only (R7). It reads the Phase 1–4 artifacts and the real
Kali baseline under ``runs/sorp-baseline-20261213/``; it never opens a socket
unless the caller explicitly asks for ``--run-baseline``.

Two questions are answered separately (A70):

* Line A — access violations: ``observed=allow`` where ``policy.yaml`` denies.
* Line B — latent over-grants: Line A plus ACL grants outside policy that the
  share∩NTFS intersection masks (MC-01, MC-02).

``match == false`` is a calculator-vs-verifier consistency metric, not a
detection rule.
"""

from __future__ import annotations

from sorp.eval.baseline import (
    BaselineCapture,
    BaselineError,
    BaselineFinding,
    BaselineSettings,
    capture_to_csv,
    load_baseline,
    parse_enum4linux,
    parse_nmap,
    parse_smbmap,
    run_baseline_capture,
)
from sorp.eval.compare import (
    CatalogEntry,
    compare_run,
    extract_denominator_clause,
    load_catalog,
)
from sorp.eval.report import (
    MATRIX_COLUMNS,
    ReportError,
    check_frozen_clause,
    counts_by_verdict,
    render_csv,
    render_markdown,
    rows,
    write_matrix,
)

__all__ = [
    "MATRIX_COLUMNS",
    "BaselineCapture",
    "BaselineError",
    "BaselineFinding",
    "BaselineSettings",
    "CatalogEntry",
    "ReportError",
    "capture_to_csv",
    "check_frozen_clause",
    "compare_run",
    "counts_by_verdict",
    "extract_denominator_clause",
    "load_baseline",
    "load_catalog",
    "parse_enum4linux",
    "parse_nmap",
    "parse_smbmap",
    "render_csv",
    "render_markdown",
    "rows",
    "run_baseline_capture",
    "write_matrix",
]
