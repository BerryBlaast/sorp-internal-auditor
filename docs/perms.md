# Phase 3 — Effective Permission Calculator

> **Phase 3 status: APPROVED-AS-IN-PROGRESS.** R6 real-ACL validation deferred to
> Phase 4 entry per A42.

Phase 3 turns raw Phase 2 ACL evidence into an auditable effective permission for
each policy subject/resource pair. It is pure stdlib logic (R7); it never imports
impacket or ldap3.

## 1. Pipeline

```
discovery/hosts.json
        ↓  (Phase 2)
enumeration/smb_shares.json      share DACL
enumeration/ntfs_acl.json        NTFS/path DACL
enumeration/identities.json      Subject.groups = transitive SIDs
enumeration/printers.json        queue DACL
        ↓  (Phase 3)
perms/effective.json             EffectivePermission[] + evidence gaps
```

```bash
# SORP_KILL_SWITCH is NOT required: perms reads files and opens no socket (SN3).
python main.py perms --run-dir runs/<run_id>

# or pick the latest run automatically
python main.py perms
```

The output is written to `runs/<run_id>/perms/effective.json` using the
deterministic JSON writer.

## 2. Module surface

| Module | Responsibility |
|---|---|
| `sorp/perms/resolve.py` | Parse Phase 2 artifacts, index SIDs, resolve resource → ACL (A43), surface evidence gaps |
| `sorp/perms/calculator.py` | Mask decomposition, deny-wins, share ∩ NTFS, printer ops, reason chains |
| `sorp/models.py` | `ReasonStep`, enriched `EffectivePermission`, validation |

Key calls:

```python
from sorp.perms import (
    load_enumeration_artifacts,
    resolve_resource_to_acl,
    SubjectIndex,
    compute_permission,
    compute_policy_permissions,
)

evidence = load_enumeration_artifacts("runs/<id>/enumeration")
index = SubjectIndex.build(evidence.subjects)      # trusts Phase 2 groups
resolved = resolve_resource_to_acl(policy_resource, shares=..., ntfs=..., printers=...)
permission = compute_permission(subject, resolved, index=index)
```

## 3. A43 — resource-to-ACL resolution

`fs01.sales_shared` and `fs01.sales_q4` both target the SMB share
`Sales_Shared`, but their NTFS ACLs are at different paths:

| Policy resource | Policy `path` | Fixture path | `inheritance_enabled` |
|---|---|---|---|
| `fs01.sales_shared` | `D:\Shares\Sales` | `D:\Shares\Sales` | `true` |
| `fs01.sales_q4` | `D:\Shares\Sales\Q4` | `D:\Shares\Sales\Q4` | `false` |

Rule implemented by `resolve_resource_to_acl()`:

1. If the policy resource has `path`, match the NTFS record by
   `(host, share_name, normalised path suffix, case-insensitive)`.
2. If it has no `path`, match by `(host, share_name)`. If more than one ACL record
   matches, both results become `ambiguous_share` evidence gaps — never a guess.
3. A leading `\` in a policy path is share-relative (`\Q4`); an absolute path
   (`D:\Shares\Sales\Q4`) matches exactly or by suffix.

`config/policy.yaml` already carried absolute `path` values for both sales
resources. Those values were kept because Phase 2's `targets_from_resources()`
uses the same field to build live NTFS read targets; replacing them with
share-relative values would break live enumeration. `config/policy.schema.json`
now validates absolute Windows, share-relative Windows, and POSIX path forms.

## 4. Subject/SID resolution (R3 / Q-PRE)

Phase 2's `Subject.groups` is already the transitive closure
(`expand_group_sids()` in `sorp/enumeration/identity.py`). Phase 3 indexes it and
does **not** re-flatten:

- applicable SIDs = subject SID + `Subject.groups` + universal SIDs.
- universal SIDs auto-applied to authenticated subjects: `S-1-1-0` (Everyone),
  `S-1-5-11` (Authenticated Users), `S-1-5-32-545` (BUILTIN\Users); each
  application appears in the reason chain with `source="well_known_universal"`.
- **not** auto-applied: Anonymous, BUILTIN\Administrators, CREATOR OWNER. These
  must arrive through Phase 2 membership or be surfaced as a
  `unresolved_policy_group` gap.
- A67: the original Q3 decision excluded BUILTIN\Users on the assumption that AD
  would enumerate it through `memberOf`. Real AD applies BUILTIN\Users at SID
  filtering, not as an `objectSid` membership, so auto-application is the correct
  model. Verified against real `fs01` ACLs on `IT_Admin` and `Public`.
- a user with an empty `groups[]` is an explicit `empty_groups` evidence gap, not
  "no group access".

## 5. Mask decomposition

Composite masks are decomposed before per-bit matching. In Windows,
`SHARE_CHANGE` / NTFS `Modify` (`0x1301BF`) includes `DELETE` (`0x10000`) and
grants list, read, write, and delete.

| Mask | Operations |
|---|---|
| `0x1F01FF` `FILE_ALL_ACCESS` / `SHARE_FULL` | list, read, write, delete, manage |
| `0x1301BF` `SHARE_CHANGE` / NTFS `Modify` | list, read, write, delete |
| `0x120089` `SHARE_READ` / `FILE_GENERIC_READ` | list, read |
| `0x120116` `FILE_GENERIC_WRITE` | write |
| `0x1200A0` `FILE_GENERIC_EXECUTE` | (none; `FILE_READ_DATA` unset) |
| `0xF000C` printer all access | print, manage, delete |

Per-bit fallback:

| Bit | Share/NTFS | Printer |
|---|---|---|
| `0x1` | list, read | list, read |
| `0x2` / `0x4` | write | write / manage |
| `0x8` | — | print |
| `0x40` | delete | manage |
| `0x80` | read | read |
| `0x10000` | delete | delete |
| `0x20000` | read | read |
| `0x40000` | manage | manage |

`manage` is `WRITE_DAC (0x40000)` or `FILE_ALL_ACCESS`. `read` includes
`READ_CONTROL (0x20000)`. Unknown operations are rejected at model construction
and at calculator entry (R8).

## 6. Decision rules

**R1 — deny-wins.** For each layer, union all matching allow ops and all matching
deny ops, then subtract the deny set. The result is independent of ACE order; a
deny for one operation does not remove unrelated allows.

**R2 — share ∩ NTFS.** `effective = (share_allow − share_deny) ∩ (ntfs_allow −
ntfs_deny)`. The layers are never unioned. Both directions are tested:

| Case | Share | NTFS | Effective |
|---|---|---|---|
| MC-01 | `Everyone:Full` | HR groups only | HR ops |
| MC-02 | Finance only | `Authenticated Users:Modify` | Finance ops |
| MC-09 | `Authenticated Users:Change` | Sales only | Sales ops |

> Note: the catalog's MC-09 is a share over-grant masked by NTFS (same direction as
> MC-01). The inverse direction is MC-02; both are tested explicitly.

**R5/Q4 — inheritance.** Every present ACE contributes. `inherited` is
reason-chain metadata and `inheritance_enabled` is result metadata; neither filters
the ACE list. MC-03 (`D:\Shares\Sales\Q4`, protected DACL, explicit
`GG_Sales_EMEA:Modify`) is detected through transitive group membership.

**R8 — printers.** Queue ACLs expose `print` (`PRINTER_ACCESS_USE 0x8`) and
`manage` (`PRINTER_ACCESS_ADMINISTER 0x4` / `WRITE_DAC 0x40000`) plus the file
operations.

## 7. Reason chain (R4)

Every computed `EffectivePermission` carries a non-empty `reason_chain`. The model
raises at `__post_init__` if `computed=True` and the chain is empty; it does not
wait until report time.

Each step serialises as:

```json
{
  "source": "share|ntfs|printer|well_known_universal|evidence",
  "sid": "S-1-5-21-...-1106",
  "name": "GG_Sales_EMEA",
  "type": "allow|deny|evidence",
  "rights": ["list", "read", "write"],
  "mask": 1245631,
  "inherited": false,
  "contributed_to_effective_ops": true,
  "note": ""
}
```

A result with no matching ACE still gets an `evidence` step documenting
default-deny, so the chain is never empty.

## 8. Evidence gaps

| Code | Meaning |
|---|---|
| `A39` | Printer queue ACL unavailable (impacket 0.13.1); not "no access", not "full access" |
| `ambiguous_share` | Multiple ACL records share a name and no policy path disambiguates |
| `missing_share` / `missing_acl_path` | ACL record absent from Phase 2 evidence |
| `acl_unavailable` | Share/NTFS ACL read failed |
| `empty_groups` | Phase 2 identity integrity error (R3) |
| `not_modelled` / `deferred` | SMB service config, CUPS, NFS — outside the ACL calculator |

An evidence-gap result has `evidence_insufficient: true`, a non-empty
`evidence_gap`, and an explicit `source="evidence"` reason step.

## 9. Tests

- `tests/test_perms_resolve.py` — A43 disambiguation, suffix/case matching,
  transitive-group indexing, universal-SID scope, strict empty-group surfacing.
- `tests/test_perms_calculator.py` — R1 order-swapped deny-wins, R2 MC-01/MC-02/
  MC-09, MC-03/MC-06, R4 model validation, R8 printer ops, A39 evidence gap,
  clean-control false-positive check, full policy matrix.
- `tests/test_main_perms.py` — `perms` succeeds with `SORP_KILL_SWITCH` unset and
  `cmd_perms()` never calls `require_kill_switch()`.

Offline suite: `python -m pytest -q`.

## 10. Known limitations

- Parent-folder ACL traversal is out of scope; Phase 2 records the relevant
  per-share/per-path DACLs directly.
- SMB service configuration (MC-07/MC-08) and CUPS/NFS are not ACL calculations.
- Live fs01 validation is deferred (A42); the reconstructed fixtures exercise the
  MC-01/MC-02/MC-03/MC-06/MC-09 paths but do not replace one real capture.
