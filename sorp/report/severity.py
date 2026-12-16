"""Three-axis severity decomposition for Phase 6 reporting (A79).

The report **inherits its severity band from the catalog** (Phase 0 calibrated
rubric).  The three-axis decomposition is an auditable supporting metric and
the ordering key inside a band:

``risk_score = S x E x P``

* ``S`` — policy resource sensitivity weight from
  ``policy.yaml#sensitivity_weights``.
* ``E`` — maximum exposure weight across the finding's violating operations
  (access) or catalogued ACL rights (latent).
* ``P`` — maximum subject privilege weight across affected subjects (higher
  weight means less trusted: ``it.admin`` is discounted because exposure to an
  account that already holds admin capability is lower marginal risk).

A clean control whose observed effective operations are a subset of the policy
grants and which has no latent ACL over-grant scores **0** and produces no
finding card.  Re-deriving the band from ``risk_score`` was explicitly
considered and rejected at the Phase 6 gate: it would move 4 of 7 findings
away from the catalog (A79).
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

SENSITIVITY_WEIGHTS: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

EXPOSURE_WEIGHTS: dict[str, int] = {
    "list": 1,
    "write": 2,
    "read": 3,
    "delete": 4,
    "manage": 4,
    # The policy vocabulary includes print; it is outside the scored SMB
    # findings and is weighted like write for completeness (documented in
    # docs/severity_model.md).
    "print": 2,
}

PRIVILEGE_WEIGHTS: dict[str, int] = {
    "elevated": 1,
    "service": 2,
    "standard": 3,
    "consultant": 4,
    "guest": 5,
}

BANDS: tuple[str, ...] = ("Critical", "High", "Medium", "Low")
BAND_ORDER: dict[str, int] = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


class SeverityError(ValueError):
    """Raised when a sensitivity, op, or privilege value is unknown."""


def sensitivity_weight(level: str) -> int:
    key = str(level or "").strip().lower()
    if key not in SENSITIVITY_WEIGHTS:
        raise SeverityError(f"unknown sensitivity level: {level!r}")
    return SENSITIVITY_WEIGHTS[key]


def exposure_weight(ops: Iterable[str]) -> int:
    weights = []
    for op in ops:
        key = str(op or "").strip().lower()
        if not key:
            continue
        if key not in EXPOSURE_WEIGHTS:
            raise SeverityError(f"unknown exposure operation: {op!r}")
        weights.append(EXPOSURE_WEIGHTS[key])
    return max(weights, default=0)


def privilege_weight(level: str) -> int:
    key = str(level or "").strip().lower()
    if key not in PRIVILEGE_WEIGHTS:
        raise SeverityError(f"unknown privilege level: {level!r}")
    return PRIVILEGE_WEIGHTS[key]


def max_privilege_weight(levels: Iterable[str]) -> int:
    weights = [privilege_weight(level) for level in levels]
    return max(weights, default=0)


def clean_control_zeroes(
    observed_effective_ops: Iterable[str], policy_granted_ops: Iterable[str]
) -> bool:
    """Return True when observed effective ops are within the policy grants."""
    return set(observed_effective_ops) <= set(policy_granted_ops)


def decompose(
    sensitivity: str,
    ops: Iterable[str],
    privileges: Iterable[str] | str,
) -> dict[str, Any]:
    """Compute ``S x E x P`` with the exact weights in the gate decision."""
    if isinstance(privileges, str):
        privilege_levels = [privileges]
    else:
        privilege_levels = list(privileges)
    s_weight = sensitivity_weight(sensitivity)
    op_list = sorted({str(op).strip().lower() for op in ops if str(op).strip()})
    e_weight = exposure_weight(op_list)
    p_weight = max_privilege_weight(privilege_levels)
    return {
        "formula": "S × E × P",
        "sensitivity_level": str(sensitivity).lower(),
        "sensitivity_weight": s_weight,
        "exposure_ops": op_list,
        "exposure_weight": e_weight,
        "privilege_levels": sorted({str(level).lower() for level in privilege_levels}),
        "privilege_weight": p_weight,
        "risk_score": s_weight * e_weight * p_weight,
    }


def assess_finding(
    *,
    sensitivity: str,
    ops: Iterable[str],
    privileges: Iterable[str] | str,
    catalog_band: str,
    clean_control: bool = False,
) -> dict[str, Any]:
    """Return the finding's inherited band plus the three-axis decomposition."""
    if catalog_band not in BAND_ORDER:
        raise SeverityError(f"unknown severity band: {catalog_band!r}")
    axes = decompose(sensitivity, ops, privileges)
    if clean_control:
        axes["risk_score"] = 0
    return {
        "band": catalog_band,
        "band_source": "catalog",
        "risk_score": axes["risk_score"],
        "axes": axes,
        "clean_control": bool(clean_control),
    }


def severity_sort_key(finding: Mapping[str, Any]) -> tuple[int, int, str]:
    """Sort by inherited band, then descending risk_score, then MC id."""
    band = str(finding.get("severity", {}).get("band") or "")
    risk = int(finding.get("severity", {}).get("risk_score") or 0)
    return (-BAND_ORDER.get(band, 0), -risk, str(finding.get("mc") or ""))


def sort_findings(findings: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return sorted(findings, key=severity_sort_key)


def latent_principal_privileges(
    principal: str,
    policy_subjects: Sequence[Mapping[str, Any]],
) -> list[str]:
    """Return privilege levels potentially affected by a latent ACE principal.

    ``Everyone`` reaches every policy subject (including the policy-only guest);
    ``Authenticated Users`` reaches every non-guest subject; an unresolved
    orphan SID has no live member, so the authenticated pool is used as the
    potential-privilege bound.
    """
    name = str(principal or "").strip()
    levels: list[str] = []
    for subject in policy_subjects:
        privilege = str(subject.get("privilege") or "").strip().lower()
        if not privilege:
            continue
        if name in {"Everyone", "S-1-1-0"}:
            levels.append(privilege)
        elif name in {"Authenticated Users", "S-1-5-11"}:
            if privilege != "guest":
                levels.append(privilege)
        else:
            if privilege != "guest":
                levels.append(privilege)
    return sorted(set(levels))


__all__ = [
    "BANDS",
    "BAND_ORDER",
    "EXPOSURE_WEIGHTS",
    "PRIVILEGE_WEIGHTS",
    "SENSITIVITY_WEIGHTS",
    "SeverityError",
    "assess_finding",
    "clean_control_zeroes",
    "decompose",
    "exposure_weight",
    "latent_principal_privileges",
    "max_privilege_weight",
    "privilege_weight",
    "sensitivity_weight",
    "severity_sort_key",
    "sort_findings",
]
