"""Phase 5 matrix rendering: canonical columns, guard rails, CSV parity."""

from __future__ import annotations

import csv
import io
from pathlib import Path

import pytest

from sorp.eval.report import (
    MATRIX_COLUMNS,
    ReportError,
    check_frozen_clause,
    counts_by_verdict,
    matrix_row,
    render_csv,
    render_markdown,
    rows,
    write_matrix,
)


def _record(
    mc: str,
    *,
    kind: str = "access",
    verdict: str = "detected (access)",
    sorp_ttf: float | None = None,
) -> dict:
    return {
        "mc": mc,
        "status": "live",
        "host": "fs01",
        "resource": f"fs01.{mc.lower()}",
        "intended": "HR + IT",
        "observed": "Share ACL Everyone: Full Control",
        "kind": kind,
        "verdict": verdict,
        "rationale": f"rationale for {mc} | with pipe",
        "access_cause": "catalogued",
        "evidence_refs": [f"verify/observations.jsonl#obs-{mc}"],
        "latent_evidence": [],
        "baseline_verdict": "not detected",
        "baseline_rationale": "null/anon smbmap access denied",
        "sorp_ttf_s": sorp_ttf,
        "baseline_ttf_s": None,
        "notes": "note",
    }


def _comparison() -> dict:
    return {
        "schema_version": "1.0",
        "run_id": "run-1",
        "lab_id": "SORP-LAB-TEST",
        "generated_at": "2026-01-01T00:00:00Z",
        "detection_rule": {
            "line_a": "observed=allow where policy grants no op (A70)",
            "line_b": "plus masked ACL grants (A70)",
            "match_false": "consistency only",
        },
        "denominator": {
            "scored": 2,
            "live_access": 2,
            "scored_mcs": ["MC-01", "MC-05"],
            "not_verifiable": 1,
            "not_verifiable_mcs": ["MC-07"],
            "clause": "The denominator is 15 of 18.",
        },
        "sorp": {
            "line_a": {"detected": 1, "denominator": 2, "detected_mcs": ["MC-05"]},
            "line_b": {"detected": 2, "denominator": 2, "detected_mcs": ["MC-01", "MC-05"]},
            "fault_verified": {"detected": 1, "denominator": 2, "detected_mcs": ["MC-05"]},
            "false_positives": {"tested": 1, "clean_control": ["fs01.engagement"], "false_positives": 0, "violations": []},
        },
        "baseline": {
            "primary": {"claims": 1, "detected": 0, "denominator": 2, "false_positives": []},
            "sensitivity": {
                "claims": 2,
                "true_positives": 0,
                "false_positives": 2,
                "fp_rate": 1.0,
            },
        },
        "timing": {
            "sorp": {
                "phase_elapsed_s": 3,
                "phase_started_at": "2026-01-01T00:00:00Z",
                "phase_ended_at": "2026-01-01T00:00:03Z",
                "resolution_s": 1,
                "note": "not derivable per MC (A72)",
            },
            "baseline": {
                "nmap": {"elapsed_s": 5.87, "source": "embedded nmap timestamps"},
                "smbmap": {"elapsed_s": None, "source": "unavailable"},
            },
        },
        "per_mc": [
            _record("MC-01", kind="latent", verdict="detected (latent)"),
            _record("MC-05"),
        ],
    }


def test_matrix_columns_are_the_approved_set() -> None:
    assert MATRIX_COLUMNS == (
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


def test_render_markdown_contains_header_rows_and_headline() -> None:
    text = render_markdown(_comparison())

    assert text.startswith("# SORP Phase 5 — evaluation matrix")
    header = "| " + " | ".join(MATRIX_COLUMNS) + " |"
    assert header in text
    assert "| MC-01 |" in text
    assert "| MC-05 |" in text
    # Pipes inside cells are escaped so the table stays valid.
    assert "rationale for MC-01 \\| with pipe" in text
    assert "SORP Line A (access violation): **1/2**" in text
    assert "SORP Line B (latent over-grant): **2/2**" in text
    assert "Baseline sensitivity" in text
    assert "not derivable per MC (A72); phase: nmap 5.87 s" in text


def test_render_csv_matches_markdown_rows() -> None:
    comparison = _comparison()
    csv_text = render_csv(comparison)
    parsed = list(csv.DictReader(io.StringIO(csv_text)))

    assert list(parsed[0]) == list(MATRIX_COLUMNS)
    assert [row["MC"] for row in parsed] == ["MC-01", "MC-05"]
    assert parsed[1]["SORP rationale"] == "rationale for MC-05 | with pipe"
    assert len(rows(comparison)) == 2


def test_ttf_cells_never_invent_per_mc_values() -> None:
    comparison = _comparison()
    for row in rows(comparison):
        assert row["SORP TTF"] == "not derivable (A72)"
        assert row["baseline TTF"].startswith("not derivable per MC (A72)")

    explicit = matrix_row(_record("MC-05", sorp_ttf=4), comparison["timing"])
    assert explicit["SORP TTF"] == "4 s"


def test_write_matrix_writes_both_formats(tmp_path: Path) -> None:
    out = tmp_path / "eval"
    paths = write_matrix(out, _comparison(), catalog_clause="The denominator is 15 of 18.")

    assert paths["markdown"].read_text().startswith("# SORP Phase 5")
    assert paths["csv"].read_text().startswith("MC,status,host")
    assert paths["markdown"].parent == out


def test_write_matrix_refuses_to_touch_docs(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    docs = tmp_path / "docs"
    docs.mkdir()

    with pytest.raises(ReportError):
        write_matrix(docs, _comparison())
    with pytest.raises(ReportError):
        write_matrix(docs / "eval", _comparison())


def test_frozen_clause_guard_detects_catalog_drift() -> None:
    comparison = _comparison()

    assert (
        check_frozen_clause("The denominator is 15 of 18.", comparison)
        == "The denominator is 15 of 18."
    )
    with pytest.raises(ReportError):
        check_frozen_clause("The denominator is 9 of 15.", comparison)
    with pytest.raises(ReportError):
        check_frozen_clause("anything", {})


def test_counts_by_verdict() -> None:
    counts = counts_by_verdict(_comparison())

    assert counts == {"detected (access)": 1, "detected (latent)": 1}
