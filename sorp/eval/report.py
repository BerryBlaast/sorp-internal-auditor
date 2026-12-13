"""Phase 5 report rendering.

Two artifacts are produced from one ``comparison.json``:

* ``evaluation_matrix.md`` — the review artefact, with the canonical Phase 5
  columns (A74).  It is written **into the run directory**, never into
  ``docs/``: the checked-in ``docs/evaluation_matrix.md`` is a snapshot that a
  human refreshes deliberately, and an eval run must not rewrite the repo.
* ``evaluation_matrix.csv`` — the same rows for spreadsheet review.

The renderer refuses to emit a matrix when the frozen denominator clause of
``docs/misconfig_catalog.md`` no longer matches the clause captured in the
comparison artifact.  That guards against a catalog edit silently changing the
denominator behind a published report (A70).
"""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any, Mapping, Sequence

#: Canonical Phase 5 column set, approved before implementation (A74).
MATRIX_COLUMNS: tuple[str, ...] = (
    "MC",
    "status",
    "host",
    "policy resource",
    "intended",
    "catalog observed",
    "SORP verdict",
    "SORP rationale",
    "SORP evidence ref",
    "baseline verdict",
    "baseline rationale",
    "baseline evidence ref",
    "SORP TTF",
    "baseline TTF",
    "notes",
)


class ReportError(RuntimeError):
    """Raised when the report cannot be rendered safely."""


def check_frozen_clause(catalog_clause: str, comparison: Mapping[str, Any]) -> str:
    """Return the clause, or fail when the catalog and report disagree."""
    expected = str(comparison.get("denominator", {}).get("clause") or "").strip()
    if not expected:
        raise ReportError("comparison artifact has no frozen denominator clause")
    if " ".join(catalog_clause.split()) != " ".join(expected.split()):
        raise ReportError(
            "frozen denominator clause changed since the comparison was computed; "
            "re-run `python main.py eval` before publishing the matrix"
        )
    return expected


def _ttf(value: Any) -> str:
    if isinstance(value, (int, float)):
        return f"{value:g} s"
    return "not derivable (A72)" if value is None else str(value)


def _evidence(record: Mapping[str, Any]) -> str:
    refs = list(record.get("evidence_refs") or [])
    return "; ".join(str(ref) for ref in refs) if refs else "—"


def _baseline_evidence(record: Mapping[str, Any]) -> str:
    verdict = str(record.get("baseline_verdict") or "")
    if "not detected" in verdict or "not assessed" in verdict or "no finding" in verdict:
        return "runs/sorp-baseline-20261213/"
    return "runs/sorp-baseline-20261213/enum4linux.txt"


def matrix_row(record: Mapping[str, Any], timing: Mapping[str, Any]) -> dict[str, str]:
    """Flatten one comparison record into the approved column set."""
    baseline_ttf = _baseline_ttf(record, timing)
    return {
        "MC": str(record.get("mc") or ""),
        "status": str(record.get("status") or ""),
        "host": str(record.get("host") or "—"),
        "policy resource": str(record.get("resource") or "—"),
        "intended": str(record.get("intended") or ""),
        "catalog observed": str(record.get("observed") or ""),
        "SORP verdict": str(record.get("verdict") or ""),
        "SORP rationale": str(record.get("rationale") or ""),
        "SORP evidence ref": _evidence(record),
        "baseline verdict": str(record.get("baseline_verdict") or ""),
        "baseline rationale": str(record.get("baseline_rationale") or ""),
        "baseline evidence ref": _baseline_evidence(record),
        "SORP TTF": _ttf(record.get("sorp_ttf_s")),
        "baseline TTF": baseline_ttf,
        "notes": str(record.get("notes") or ""),
    }


def _baseline_ttf(record: Mapping[str, Any], timing: Mapping[str, Any]) -> str:
    explicit = record.get("baseline_ttf_s")
    if isinstance(explicit, (int, float)):
        return f"{explicit:g} s"
    tools = timing.get("baseline") or {}
    measured = [
        f"{name} {info.get('elapsed_s'):g} s"
        for name, info in sorted(tools.items())
        if isinstance(info, Mapping) and isinstance(info.get("elapsed_s"), (int, float))
    ]
    if measured:
        # Phase-level only: the capture records one elapsed time per tool, not a
        # per-finding timestamp (A72).
        return "not derivable per MC (A72); phase: " + ", ".join(measured)
    return "not derivable (A72)"


def _escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(comparison: Mapping[str, Any]) -> str:
    """Render the evaluation matrix as Markdown (canonical columns first)."""
    denominator = comparison.get("denominator", {})
    sorp = comparison.get("sorp", {})
    baseline = comparison.get("baseline", {})
    timing = comparison.get("timing", {})
    per_mc = list(comparison.get("per_mc") or [])

    lines: list[str] = []
    lines.append("# SORP Phase 5 — evaluation matrix")
    lines.append("")
    lines.append(f"- Run: `{comparison.get('run_id', '')}` (lab `{comparison.get('lab_id', '')}`)")
    lines.append(f"- Generated: {comparison.get('generated_at', '')}")
    lines.append(
        "- Detection rule: "
        + str(comparison.get("detection_rule", {}).get("line_a", ""))
    )
    lines.append(
        "- Denominator: "
        f"{denominator.get('scored', 0)}/{denominator.get('live_access', 0)} live, "
        "access-verifiable entries "
        f"({', '.join(denominator.get('scored_mcs', []))}); "
        f"{denominator.get('not_verifiable', 0)} not verifiable "
        f"({', '.join(denominator.get('not_verifiable_mcs', []))})"
    )
    lines.append(
        "- Frozen clause: " + str(denominator.get("clause", "")).replace(">", "")
    )
    lines.append("")

    header = "| " + " | ".join(MATRIX_COLUMNS) + " |"
    divider = "|" + "|".join("---" for _ in MATRIX_COLUMNS) + "|"
    lines.append(header)
    lines.append(divider)
    for record in per_mc:
        row = matrix_row(record, timing)
        lines.append(
            "| " + " | ".join(_escape(row[column]) for column in MATRIX_COLUMNS) + " |"
        )
    lines.append("")

    line_a = sorp.get("line_a", {})
    line_b = sorp.get("line_b", {})
    fault = sorp.get("fault_verified", {})
    fps = sorp.get("false_positives", {})
    lines.append("## Headline")
    lines.append("")
    lines.append(
        f"- SORP Line A (access violation): **{line_a.get('detected', 0)}"
        f"/{line_a.get('denominator', 0)}** "
        f"({', '.join(line_a.get('detected_mcs', [])) or 'none'})"
    )
    lines.append(
        f"- SORP Line B (latent over-grant): **{line_b.get('detected', 0)}"
        f"/{line_b.get('denominator', 0)}** "
        f"({', '.join(line_b.get('detected_mcs', [])) or 'none'})"
    )
    lines.append(
        f"- SORP fault-verified (catalogued principal): "
        f"{fault.get('detected', 0)}/{fault.get('denominator', 0)} "
        f"({', '.join(fault.get('detected_mcs', [])) or 'none'})"
    )
    lines.append(
        f"- SORP false positives on the clean control: "
        f"{fps.get('false_positives', 0)}/{fps.get('tested', 0)} "
        f"({', '.join(fps.get('clean_control', [])) or 'no clean resource'})"
    )
    primary = baseline.get("primary", {})
    lines.append(
        f"- Baseline primary (asserted violations only, A71): "
        f"**{primary.get('detected', 0)}/{primary.get('denominator', 0)}**, "
        f"false positives {len(primary.get('false_positives', []) or [])}"
    )
    sensitivity = baseline.get("sensitivity", {})
    lines.append(
        f"- Baseline sensitivity (admin inventory as claims, labelled): "
        f"{sensitivity.get('true_positives', 0)} TP / "
        f"{sensitivity.get('false_positives', 0)} FP "
        f"across {sensitivity.get('claims', 0)} claims "
        f"(FP rate {sensitivity.get('fp_rate')})"
    )
    lines.append("")

    lines.append("## Time to find")
    lines.append("")
    sorp_timing = timing.get("sorp", {})
    lines.append(
        f"- SORP phase elapsed: {sorp_timing.get('phase_elapsed_s')} s "
        f"({sorp_timing.get('phase_started_at')} → {sorp_timing.get('phase_ended_at')}, "
        f"{sorp_timing.get('resolution_s')} s resolution). "
        f"{sorp_timing.get('note', '')}"
    )
    for name, info in sorted((timing.get("baseline") or {}).items()):
        if not isinstance(info, Mapping):
            continue
        elapsed = info.get("elapsed_s")
        detail = f"{elapsed:g} s" if isinstance(elapsed, (int, float)) else "unknown"
        lines.append(f"- Baseline `{name}`: {detail} ({info.get('source', 'unknown')})")
    lines.append("")
    return "\n".join(lines)


def render_csv(comparison: Mapping[str, Any]) -> str:
    """Render the same matrix as CSV with the canonical column order."""
    timing = comparison.get("timing", {})
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(MATRIX_COLUMNS), lineterminator="\n")
    writer.writeheader()
    for record in comparison.get("per_mc") or []:
        writer.writerow(matrix_row(record, timing))
    return buffer.getvalue()


def write_matrix(
    out_dir: str | Path,
    comparison: Mapping[str, Any],
    *,
    catalog_clause: str | None = None,
) -> dict[str, Path]:
    """Write ``evaluation_matrix.{md,csv}`` under ``out_dir``.

    ``out_dir`` must not be (or live under) ``docs/``; the repository copy is a
    reviewed snapshot and is updated by hand, not by an eval run.
    """
    directory = Path(out_dir)
    resolved = directory.resolve()
    docs = (Path.cwd() / "docs").resolve()
    if resolved == docs or docs in resolved.parents:
        raise ReportError(
            f"refusing to write the evaluation matrix under {docs}; "
            "eval output belongs in the run directory (A74)"
        )
    if catalog_clause is not None:
        check_frozen_clause(catalog_clause, comparison)

    directory.mkdir(parents=True, exist_ok=True)
    md_path = directory / "evaluation_matrix.md"
    csv_path = directory / "evaluation_matrix.csv"
    md_path.write_text(render_markdown(comparison), encoding="utf-8")
    csv_path.write_text(render_csv(comparison), encoding="utf-8")
    return {"markdown": md_path, "csv": csv_path}


def counts_by_verdict(comparison: Mapping[str, Any]) -> dict[str, int]:
    """Small helper used by the CLI summary line and its tests."""
    counts: dict[str, int] = {}
    for record in comparison.get("per_mc") or []:
        verdict = str(record.get("verdict") or "")
        counts[verdict] = counts.get(verdict, 0) + 1
    return dict(sorted(counts.items()))


def rows(comparison: Mapping[str, Any]) -> list[dict[str, str]]:
    """Return matrix rows for programmatic consumers (tests, scripts)."""
    timing = comparison.get("timing", {})
    return [matrix_row(record, timing) for record in comparison.get("per_mc") or []]


__all__: Sequence[str] = (
    "MATRIX_COLUMNS",
    "ReportError",
    "check_frozen_clause",
    "counts_by_verdict",
    "matrix_row",
    "render_csv",
    "render_markdown",
    "rows",
    "write_matrix",
)
