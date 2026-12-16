"""CVSS 3.1 base-vector derivation for Phase 6 findings (A78).

Vectors are derived from the **actual recorded effective exposure** of a
finding (Phase 4 observations + Phase 3 ``effective.json`` reason chains), not
from catalog severity or boilerplate.  Two shapes are used:

* **Access finding** — an operation outside policy was observed as allowed.
  ``AC:L`` (the authenticated transport needed no special precondition),
  confidentiality/integrity follow the over-granted effective operations:
  ``read`` -> ``C:H``, ``list`` only -> ``C:L``, ``write``/``delete``/
  ``manage`` -> ``I:H``; availability is ``N`` because no availability test is
  performed.
* **Latent finding** — a masked ACL over-grant with no observed effective
  access.  The mask requires a second-layer change, so ``AC:H``; potential
  disclosure is ``C:L`` and no effective integrity/availability impact is
  observed (``I:N/A:N``).  This reproduces the approved MC-01 example
  ``AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N``.

Scores use the official CVSS v3.1 base-score equations.  No score is invented
for the clean control: it is not a finding and is handled by
``severity.clean_control_zeroes``.
"""

from __future__ import annotations

import math
from typing import Any, Iterable, Mapping

BASE_METRICS: tuple[str, ...] = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

METRIC_VALUES: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}

#: PR weights depend on Scope (Unchanged / Changed).
PR_WEIGHTS: dict[str, dict[str, float]] = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}

ALLOWED_VALUES: dict[str, tuple[str, ...]] = {
    "AV": ("N", "A", "L", "P"),
    "AC": ("L", "H"),
    "PR": ("N", "L", "H"),
    "UI": ("N", "R"),
    "S": ("U", "C"),
    "C": ("H", "L", "N"),
    "I": ("H", "L", "N"),
    "A": ("H", "L", "N"),
}


class CvssError(ValueError):
    """Raised when a CVSS 3.1 base vector is malformed."""


def parse_vector(vector: str) -> dict[str, str]:
    """Parse ``CVSS:3.1/AV:...`` into a validated base-metric dictionary."""
    text = str(vector or "").strip()
    if text.startswith("CVSS:3.1/"):
        text = text[len("CVSS:3.1/") :]
    elif text.startswith("CVSS:"):
        raise CvssError(f"unsupported CVSS version prefix in {vector!r}")
    metrics: dict[str, str] = {}
    for part in text.split("/"):
        if not part:
            continue
        if ":" not in part:
            raise CvssError(f"malformed CVSS component {part!r}")
        key, value = part.split(":", 1)
        key = key.upper()
        value = value.upper()
        if key not in ALLOWED_VALUES:
            raise CvssError(f"unknown CVSS base metric {key!r}")
        if value not in ALLOWED_VALUES[key]:
            raise CvssError(f"invalid value {value!r} for CVSS metric {key}")
        if key in metrics:
            raise CvssError(f"duplicate CVSS metric {key}")
        metrics[key] = value
    missing = [metric for metric in BASE_METRICS if metric not in metrics]
    if missing:
        raise CvssError(f"missing CVSS base metrics: {', '.join(missing)}")
    return {metric: metrics[metric] for metric in BASE_METRICS}


def format_vector(metrics: Mapping[str, str]) -> str:
    """Format validated base metrics in canonical CVSS 3.1 order."""
    parsed = parse_vector("/".join(f"{key}:{metrics[key]}" for key in BASE_METRICS))
    return "CVSS:3.1/" + "/".join(f"{key}:{parsed[key]}" for key in BASE_METRICS)


def _roundup(value: float) -> float:
    """CVSS v3.1 Roundup function (Appendix A)."""
    int_input = int(round(value * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def base_score(metrics_or_vector: Mapping[str, str] | str) -> float:
    """Return the CVSS 3.1 base score for a vector or metric mapping."""
    if isinstance(metrics_or_vector, str):
        metrics = parse_vector(metrics_or_vector)
    else:
        metrics = parse_vector(
            "/".join(f"{key}:{metrics_or_vector[key]}" for key in BASE_METRICS)
        )

    scope = metrics["S"]
    conf = METRIC_VALUES["C"][metrics["C"]]
    integ = METRIC_VALUES["I"][metrics["I"]]
    avail = METRIC_VALUES["A"][metrics["A"]]
    iss = 1.0 - (1.0 - conf) * (1.0 - integ) * (1.0 - avail)

    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15

    if impact <= 0:
        return 0.0

    exploitability = (
        8.22
        * METRIC_VALUES["AV"][metrics["AV"]]
        * METRIC_VALUES["AC"][metrics["AC"]]
        * PR_WEIGHTS[scope][metrics["PR"]]
        * METRIC_VALUES["UI"][metrics["UI"]]
    )

    if scope == "U":
        raw = min(impact + exploitability, 10.0)
    else:
        raw = min(1.08 * (impact + exploitability), 10.0)
    return _roundup(raw)


def qualitative_rating(score: float) -> str:
    """CVSS v3.1 qualitative severity rating for a base score."""
    value = float(score)
    if value <= 0.0:
        return "None"
    if value < 4.0:
        return "Low"
    if value < 7.0:
        return "Medium"
    if value < 9.0:
        return "High"
    return "Critical"


def vector_for_access(
    ops: Iterable[str], *, unauthenticated: bool = False
) -> str:
    """Derive the base vector for an access finding from actual effective ops."""
    op_set = {str(op).strip().lower() for op in ops if str(op).strip()}
    if "read" in op_set:
        confidentiality = "H"
    elif "list" in op_set:
        confidentiality = "L"
    else:
        confidentiality = "N"
    if op_set & {"write", "delete", "manage"}:
        integrity = "H"
    elif "print" in op_set:
        integrity = "L"
    else:
        integrity = "N"
    privilege = "N" if unauthenticated else "L"
    return (
        f"CVSS:3.1/AV:N/AC:L/PR:{privilege}/UI:N/S:U/"
        f"C:{confidentiality}/I:{integrity}/A:N"
    )


def vector_for_latent(*, unauthenticated: bool = False) -> str:
    """Derive the base vector for a latent (masked) ACL over-grant (A78)."""
    privilege = "N" if unauthenticated else "L"
    return (
        f"CVSS:3.1/AV:N/AC:H/PR:{privilege}/UI:N/S:U/C:L/I:N/A:N"
    )


def build_cvss(
    vector: str, *, justification: str, basis: str = "actual recorded effective exposure (A78)"
) -> dict[str, Any]:
    """Build the JSON payload shared by every finding card."""
    canonical = format_vector(parse_vector(vector))
    score = base_score(canonical)
    return {
        "vector": canonical,
        "score": score,
        "rating": qualitative_rating(score),
        "metrics": parse_vector(canonical),
        "justification": justification,
        "basis": basis,
    }


__all__ = [
    "BASE_METRICS",
    "CvssError",
    "base_score",
    "build_cvss",
    "format_vector",
    "parse_vector",
    "qualitative_rating",
    "vector_for_access",
    "vector_for_latent",
]
