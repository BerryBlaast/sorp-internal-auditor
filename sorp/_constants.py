"""Constants shared by Phase 5 (eval) and Phase 7 (remediate verify).

Kept in one neutral module so the two A70 implementations cannot drift apart
(Claude audit #9).  Neither phase imports the other.
"""

from __future__ import annotations

#: Which ACL principal evidences which catalogue entry when one policy
#: resource carries more than one MC (hr_shared: MC-01/MC-06; it_admin:
#: MC-04/MC-16).  Keys are either a full well-known SID (``S-1-...``) or a
#: RID suffix (``-1107``) matched against the real domain SID.  Lab-specific.
PRINCIPAL_MC: dict[str, dict[str, str]] = {
    "fs01.hr_shared": {
        "S-1-1-0": "MC-01",
        # The real share ACL also grants Authenticated Users Change; it is part
        # of the same share-level over-grant MC-01 catalogues.
        "S-1-5-11": "MC-01",
        "-1107": "MC-06",
    },
    "fs01.printer_hr": {
        "S-1-1-0": "MC-10",
    },
    "fs01.finance_shared": {
        "S-1-5-11": "MC-02",
    },
    "fs01.sales_q4": {
        "-1106": "MC-03",
        "S-1-5-11": "MC-03",
    },
    "fs01.it_admin": {
        "S-1-5-11": "MC-16",
        "-1116": "MC-04",
    },
    "fs01.public": {
        "S-1-1-0": "MC-05",
    },
    "fs01.sales_shared": {
        "S-1-5-11": "MC-09",
    },
}

__all__ = ["PRINCIPAL_MC"]
