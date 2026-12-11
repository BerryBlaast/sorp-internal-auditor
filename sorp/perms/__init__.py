"""Phase 3 — effective-permission resolution and calculation.

The package is deliberately stdlib-only (R7). Phase 2 owns enumeration and the
impacket/ldap3 dependencies; Phase 3 consumes its JSON artifacts and computes.
"""

from __future__ import annotations

from sorp.perms.calculator import (
    compute_permission,
    compute_policy_permissions,
    ops_for_mask,
)
from sorp.perms.resolve import (
    AUTHENTICATED_USERS_SID,
    EVERYONE_SID,
    AclRecord,
    Evidence,
    PermsError,
    ResolvedAcl,
    SubjectIndex,
    build_policy_subjects,
    load_enumeration_artifacts,
    normalize_windows_path,
    parse_ntfs_records,
    parse_printer_records,
    parse_share_records,
    parse_subject_records,
    policy_group_gaps,
    resolve_resource_to_acl,
)

__all__ = [
    "AUTHENTICATED_USERS_SID",
    "EVERYONE_SID",
    "AclRecord",
    "Evidence",
    "PermsError",
    "ResolvedAcl",
    "SubjectIndex",
    "build_policy_subjects",
    "compute_permission",
    "compute_policy_permissions",
    "load_enumeration_artifacts",
    "normalize_windows_path",
    "ops_for_mask",
    "parse_ntfs_records",
    "parse_printer_records",
    "parse_share_records",
    "parse_subject_records",
    "policy_group_gaps",
    "resolve_resource_to_acl",
]
