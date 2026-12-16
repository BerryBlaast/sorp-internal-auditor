"""Phase 6 CVSS 3.1 derivation and scoring tests (A78)."""

from __future__ import annotations

import pytest

from sorp.report.cvss import (
    CvssError,
    base_score,
    build_cvss,
    format_vector,
    parse_vector,
    qualitative_rating,
    vector_for_access,
    vector_for_latent,
)


def test_known_base_scores_match_cvss31() -> None:
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N") == 8.1
    assert base_score("CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N") == 3.1
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N") == 6.5
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


def test_parse_and_format_roundtrip_canonical_order() -> None:
    metrics = parse_vector("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N")
    assert metrics["AV"] == "N"
    assert format_vector(metrics) == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    # Canonical order is enforced even if input order differs.
    reordered = format_vector(
        {
            "A": "N",
            "I": "H",
            "C": "H",
            "S": "U",
            "UI": "N",
            "PR": "L",
            "AC": "L",
            "AV": "N",
        }
    )
    assert reordered == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"


@pytest.mark.parametrize(
    "bad",
    [
        "CVSS:2.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:X",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/C:H/A:N",
        "not-a-vector",
    ],
)
def test_parse_vector_rejects_malformed_vectors(bad: str) -> None:
    with pytest.raises(CvssError):
        parse_vector(bad)


def test_access_vector_is_derived_from_actual_ops() -> None:
    assert vector_for_access(["read", "write"]) == (
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    )
    assert vector_for_access(["read"]) == (
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
    )
    assert vector_for_access(["list"]) == (
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
    )
    assert vector_for_access(["write"]) == (
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N"
    )
    assert vector_for_access(["delete"]) == (
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N"
    )
    assert vector_for_access(["manage"], unauthenticated=True) == (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"
    )


def test_latent_vector_matches_approved_mc01_example() -> None:
    vector = vector_for_latent()
    assert vector == "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N"
    assert base_score(vector) == 3.1
    assert vector_for_latent(unauthenticated=True) == (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
    )


@pytest.mark.parametrize(
    "score,rating",
    [
        (0.0, "None"),
        (0.1, "Low"),
        (3.9, "Low"),
        (4.0, "Medium"),
        (6.9, "Medium"),
        (7.0, "High"),
        (8.9, "High"),
        (9.0, "Critical"),
        (10.0, "Critical"),
    ],
)
def test_qualitative_rating_boundaries(score: float, rating: str) -> None:
    assert qualitative_rating(score) == rating


def test_build_cvss_payload_carries_vector_score_and_justification() -> None:
    payload = build_cvss(
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        justification="read/write observed on fs01.sales_q4",
    )
    assert payload["vector"] == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    assert payload["score"] == 8.1
    assert payload["rating"] == "High"
    assert payload["metrics"]["C"] == "H"
    assert "read/write observed" in payload["justification"]
    assert "A78" in payload["basis"]
