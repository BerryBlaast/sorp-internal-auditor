"""Service classification and SMB signing extraction.

Kept pure (no I/O) so every rule is unit-testable and reused by Phase 2.
"""

from __future__ import annotations

from collections.abc import Mapping

#: Port → coarse service class. Product/name hints refine ambiguous ports.
PORT_CLASSES: dict[int, str] = {
    53: "dns",
    80: "http-admin",
    88: "ldap",
    135: "other",
    139: "smb",
    389: "ldap",
    443: "http-admin",
    445: "smb",
    631: "print",
    636: "ldap",
    2049: "nfs",
    3389: "other",
    9100: "print",
}

SMB_SIGNING_SCRIPTS: tuple[str, ...] = ("smb2-security-mode", "smb-security-mode")


def classify_service(port: int, name: str = "", product: str = "") -> str:
    """Map a port plus nmap hints to ``smb|print|nfs|http-admin|ldap|dns|other``."""
    name_l = (name or "").lower()
    product_l = (product or "").lower()

    if port in (139, 445) or "smb" in name_l or "samba" in product_l:
        return "smb"
    if port in (631, 9100) or "cups" in product_l or "ipp" in name_l or "jetdirect" in product_l:
        return "print"
    if port == 2049 or "nfs" in name_l:
        return "nfs"
    if port in (80, 443, 8080, 8443) or "http" in name_l:
        return "http-admin"
    if port in (88, 389, 636) or "ldap" in name_l:
        return "ldap"
    if port == 53 or "domain" in name_l:
        return "dns"
    return PORT_CLASSES.get(port, "other")


def extract_signing_state(script_output: str) -> str:
    """Normalize an NSE signing message to one of the four canonical states.

    Real outputs observed from ``smb2-security-mode``:
      * ``Message signing enabled and required``
      * ``Message signing enabled but not required``
      * ``Message signing disabled``
    """
    text = " ".join((script_output or "").split()).lower()
    if not text or "signing" not in text:
        return "unknown"
    if "disabled" in text:
        return "disabled"
    if "not required" in text:
        return "enabled_not_required"
    if "required" in text:
        return "required"
    return "unknown"


def signing_from_scripts(scripts: Mapping[str, str]) -> tuple[str | None, str | None]:
    """Return ``(state, source)`` from host/port scripts, preferring SMB2."""
    for script_id in SMB_SIGNING_SCRIPTS:
        if script_id in scripts:
            state = extract_signing_state(scripts[script_id])
            return state, f"nmap:{script_id}"
    return None, None
