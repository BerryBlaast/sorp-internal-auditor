# SORP — Phase 2 Enumeration

Authenticated, read-only evidence collection. Phase 2 **records** ACLs and identities;
it does not compute or assert effective permissions — that is Phase 3.

## 1. Goal

- Inventory every SMB share and read both layers of access control: share-level and
  NTFS/path-level, storing raw SIDs, masks, ACE types, and inheritance flags.
- Resolve every policy subject to its **transitively nested** group SIDs so Phase 3 can
  evaluate nested-group leaks (MC-06) and downward nesting (MC-03).
- Collect printer-queue ACLs and unauthenticated HTTP interface evidence (MC-10/11/12),
  plus the documented (deferred) NFS export model.

## 2. Flow

```
runs/<run_id>/discovery/hosts.json
        │
        ├─ identity:  ldap3 (svc_ldap) ──fallback──► SAMR (hSamrConnect)
        │                   └─ transitive group expansion (max_group_depth)
        │
        ├─ SMB hosts: SMBConnection.login
        │      ├─ srvs.hNetrShareEnum + hNetrShareGetInfo(502)  → share DACL
        │      └─ connectTree/openFile/queryInfo(FileSecurityInformation) → path DACL
        │
        ├─ spooler hosts: rprn.hRpcOpenPrinter → queue DACL (or "unavailable")
        ├─ print/CUPS hosts: stdlib http.client GET (no credentials)
        └─ NFS hosts: /etc/exports model (status="deferred", never connected)

runs/<run_id>/enumeration/{smb_shares,ntfs_acl,identities,printers,nfs_exports}.json
runs/<run_id>/enumeration/summary.json
```

Only the policy test accounts from `config/targets.yaml` are used. `it.admin` is the
default enumerator (Q1 audit identity); `svc_ldap` is the read-only identity bind.
Passwords are read from `SORP_CRED_<SUBJECT>_PASSWORD` environment variables and never written to an
artifact, a log line, or `repr()` (A40).

## 3. Artifacts

| Artifact | Contents |
|---|---|
| `smb_shares.json` | Per host: share name/path/remark/type, `acl_status`, raw share ACEs |
| `ntfs_acl.json` | Per share/path: raw NTFS (or POSIX) ACEs, inheritance flags, `acl_status` |
| `identities.json` | Users and groups with all resolved nested group SIDs, `source` |
| `printers.json` | Windows queue metadata/ACEs, `print_interfaces` port state, and `http_admin_responses` (MC-11/12) |
| `nfs_exports.json` | Documented exports with `status="deferred"` (A2) |
| `summary.json` | Counts, evidence gaps, errors, artifact list, `effective_permissions_computed: 0` |

Every artifact contains `enumerator_subject` (Q1). ACLs are stored raw — SID, mask,
ACE type, inherited flag, inheritance mnemonics — and unresolved SIDs are retained with
`resolved=false` (MC-04). A missing queue/share/path security descriptor is recorded as
`acl_status="unavailable"`; the run never aborts for one evidence gap.

`EffectivePermission` exists only as a scaffold in `sorp/models.py`; `summary.json`
asserts that zero effective permissions were computed in Phase 2.

## 4. Approved API surface (A37 validation checklist)

| Purpose | API | Guard |
|---|---|---|
| SMB session | `impacket.smbconnection.SMBConnection`, `.login`, `.connectTree`, `.openFile`, `.closeFile` | authenticated lab account only |
| Path DACL | `SMBConnection.queryInfo(treeId, fileId, FileSecurityInformation)` | `getFileSecurity` is forbidden |
| Share list/DACL | `srvs.hNetrShareEnum`, `srvs.hNetrShareGetInfo(level=502)` | read-only |
| NTFS parsing | `impacket.ldap.ldaptypes.SR_SECURITY_DESCRIPTOR` | DACL only |
| Spooler | `rprn.hRpcOpenPrinter`; `rprn.hRpcGetPrinter` if the build exposes it | no jobs/drivers |
| SAMR fallback | `samr.hSamrConnect` and read-only enumeration calls | no writes |
| LDAP | `ldap3.Server`, `ldap3.Connection`, `.search` with paging | `svc_ldap` read-only |
| HTTP evidence | `http.client.HTTPConnection` | unauthenticated GET only |

Version reporting, if needed, uses `importlib.metadata.version("impacket")`. The
`impacket.__version__` attribute is never read.

`rprn` on impacket 0.13.1 exposes `hRpcOpenPrinter` but not a structured
`hRpcGetPrinter`; the reader therefore records `acl_status="unavailable"` for queue
ACLs (A39). This is an explicit MC-10 evidence gap, not a pass.

## 5. Identity expansion (MC-03 / MC-06)

- LDAP is primary (`objectClass=group`, `member`, `objectSid`); `member` DNs are mapped
  back to SIDs before the graph is built.
- SAMR is the fallback (`hSamrConnect` → domain → users/groups → members). Any failure
  is recorded in `summary.json#errors`; the rest of the run continues.
- Expansion is a reverse-membership BFS: from a subject SID, add every group that
  contains it, then every group containing that group, bounded by `max_group_depth`
  (`config/lab.ini`, default 6). Cycles cannot loop.
- `sales.user` therefore inherits `DL_HR_Managers` through the planted
  `GG_Sales_Staff ⊂ DL_HR_Managers` nesting (MC-06), and `GG_Sales_EMEA` through the
  downward nesting (MC-03).

## 6. Printer and HTTP evidence

- Windows queues come from `policy.yaml` resources (`kind: printer`, `queue:`), so
  enumeration is configuration-driven rather than name-guessing.
- Queue ACLs are read through `rprn.hRpcOpenPrinter`. Failure ⇒ `acl_status="unavailable"`,
  empty `aces`, and an `evidence_gaps` entry.
- MC-11: port state is already in the Phase 1 inventory; Phase 2 adds unauthenticated
  GETs to `/` and `/admin/` on the device HTTP port (80).
- MC-12: unauthenticated GET to `/admin/` on CUPS port 631.
- No `Authorization` header is ever sent. No IPP operation, print job, or driver read is
  performed; IPP attribute scraping was dropped at the gate.

## 7. NFS (deferred, A2)

`sorp/enumeration/nfs.py` ships with a complete `/etc/exports` parser and model. While
`nfs_live=false` (default), exports are written with `status="deferred"` and no socket is
opened. Deferred entries are never counted as false negatives in Phase 5.

## 8. Determinism

- All lists are sorted: shares by `(name, id)`, ACEs by `(sid, mask, access_type)`,
  subjects by `(kind, id, sid)`, HTTP observations by `(host_id, url, path)`.
- JSON is written with `sort_keys=True, indent=2, ensure_ascii=False`.
- Artifacts contain no timestamps or run-specific values, so two runs over the same
  inputs are byte-identical (verified in `test_enum_service.py`).
- Credentials are never included in any serialized object.

## 9. Fixture provenance (C5)

All six fixtures are **reconstructed** from the documented lab contract, not captured
from live hardware (no VM existed while Phase 2 was written). Each states its source in
its `recorded_from` field or header comment.

| Fixture | Status | Source |
|---|---|---|
| `srvsvc_shares.json` | reconstructed | `docs/lab_topology.md` §5 + `srvs` `SHARE_INFO_502` field shape |
| `ntfs_aces.json` | reconstructed | `docs/lab_topology.md` §5 + NTFS DACL/ACE semantics |
| `ldap_groups.json` | reconstructed | `docs/lab_topology.md` §4/Appendix B.2 group nesting |
| `win_printers.json` | reconstructed | `docs/lab_topology.md` §7 + `rprn` printer-info shape |
| `http_admin_responses.json` | reconstructed | `docs/lab_topology.md` §6/§7 CUPS and MFP interfaces |
| `nfs_exports.txt` | reconstructed | `docs/lab_topology.md` Appendix A.3 deferred export model |

Validation path: fixtures feed the same parsing functions as production. When the lab
exists, capture one real response per fixture and diff it; only the fixture should
change unless a real API mismatch is found (then record an assumption).

## 10. Commands

```bash
# after a discovery run exists (credentials must be exported)
python main.py enumerate
python main.py enumerate --discovery-run runs/<run_id> --enumerator it.admin

# tests (no network, no nmap, no live impacket calls)
python -m pytest -q
```

## 11. Gate deviations

- `sorp/enumeration/service.py` was added as the orchestrator (approved deviation #1).
- `sorp/config.py` gained the environment credential loader (A31/A40).
- `sorp/models.py` gained `Ace`, `Share`, `Subject`, `Resource`, `Printer`,
  `HttpObservation`, `NfsExport`, and the `EffectivePermission` scaffold.
- No exploitation, write, delete, print, or driver operation exists in this package.
