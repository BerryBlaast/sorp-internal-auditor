# SORP — Misconfiguration Catalog (Ground Truth, v1.0)

**18 entries total: 16 `live` + 2 `deferred` (NFS).** Every entry carries a `status`
field. Each maps to exactly one policy resource in `config/policy.yaml`.
`Planted` points at the build step in `docs/lab_topology.md` Appendix B.

Scored population is fixed by status: only `live` entries enter Phase 5. `deferred`
entries are documented but never built, never probed, and **never counted as false
negatives**. See "Scoring classes and Phase 5 denominator" below.

## Severity rubric

`severity = f(resource sensitivity, exposure, identity privilege)` — weights live in
`policy.yaml#sensitivity_weights`; the full formula is documented in Phase 6.

| Level | Meaning |
|---|---|
| Critical | Confidential data reachable by an unrelated department, or unauthenticated read |
| High | Cross-department access, or full control by a broad group |
| Medium | Latent over-grant, write where read intended, or unauthenticated metadata |
| Low | Hardening gap without direct access impact |

Baseline visibility legend: **●** unauthenticated-visibility expected, **◐** partial
(needs a low-priv credential or shows only metadata), **○** effectively invisible to
unauthenticated enumeration.

## Catalog

| ID | Status | Host | Policy resource | Intended | Observed | Sev | Baseline | Planted |
|---|---|---|---|---|---|---|---|---|
| MC-01 | live | fs01 | `fs01.hr_shared` | HR + IT only | Share ACL `Everyone: Full Control`, masked by HR-only NTFS | Medium | ◐ | B.3 |
| MC-02 | live | fs01 | `fs01.finance_shared` | Finance + IT only | NTFS grants `Authenticated Users: Modify` (inverse of MC-01) | Critical | ○ | B.4 |
| MC-03 | live | fs01 | `fs01.sales_q4` | IT only (managers via exception, not modelled) | Broken inheritance + `GG_Sales_EMEA: Modify` on `Q4` | High | ○ | B.3 |
| MC-04 | live | fs01 | `fs01.it_admin` | IT only | Orphaned SID `…-1116` (deleted group) has Full Control | Medium | ◐ | B.4 |
| MC-05 | live | fs01 | `fs01.public` | All staff read-only (`list,read`) | `Everyone: Full Control` at share and NTFS | Medium | ● | B.3 |
| MC-06 | live | fs01 | `fs01.hr_shared` | HR + IT only | Nested-group leak: `DL_HR_Managers ⊃ GG_Sales_Staff`, ACE grants Managers | High | ○ | B.2 |
| MC-07 | live | fs01 | `fs01.smb_service` | No anonymous access | Guest enabled, `RestrictNullSessAccess=0` | High | ● | B.4 |
| MC-08 | live | fs01 | `fs01.smb_service` | SMB signing required | Signing enabled but not required | Low | ● | B.4 |
| MC-09 | live | fs01 | `fs01.sales_shared` | Sales + IT only | Share ACL `Authenticated Users: Change`, masked by Sales NTFS | Medium | ◐ | B.4 |
| MC-10 | live | fs01 | `fs01.printer_hr` | HR print only | Queue ACL `Everyone: Manage documents` | High | ◐ | B.4 |
| MC-11 | live | mfp01 | `mfp01.print_service` | Finance print via server only | IPP 631 + RAW 9100 open, no auth | Medium | ● | B.7 |
| MC-12 | live | lnx01 | `lnx01.cups` | Sales + IT, authenticated | `AuthType None`, `Allow all` on `PRN-CUPS-01` | Medium | ● | B.6 |
| MC-13 | live | lnx01 | `lnx01.finance_archive` | Finance + IT only | `guest ok`, no `valid users`, `0777` | Critical | ◐ | B.6 |
| MC-14 | live | lnx01 | `lnx01.sales_drop` | Sales + IT only | `force group = finance`, `create mask = 0777` | Medium | ○ | B.6 |
| MC-15 | live | lnx01 | `lnx01.public` | All staff read-only | `guest ok` + `map to guest = bad user` | Medium | ● | B.6 |
| MC-16 | live | fs01 | `fs01.it_admin` | IT only | Share ACL `Authenticated Users: Read` | Medium | ◐ | B.4 |

## Entry notes (detection and evidence)

- **MC-01** Latent risk: one NTFS edit turns it into full exposure. Detection needs share
  ACL (`srvsvc`/`smbmap -S`); `icacls` alone shows a clean picture. Evidence: share SD +
  NTFS SD + computed effective = HR only.
- **MC-02** The real leak. Share ACL looks correct; only NTFS shows `Authenticated Users`.
  Distinguishes SORP from tools that stop at share level.
- **MC-03** Path-level ACE with inheritance disabled. Requires recursive ACL walk and
  per-subject evaluation of the nested `GG_Sales_EMEA` grant.
- **MC-04** Orphaned SID is unnameable; tools that resolve names silently drop it. SORP
  must report the raw SID and mark it `unresolved` rather than "no access".
- **MC-05** Both layers over-granted; any authenticated user (and guest, via MC-07) can
  modify or delete public content.
- **MC-06** Only visible after recursive group expansion; the ACE names a managers group,
  so a naive reader concludes "HR managers only".
- **MC-07** Enables unauthenticated share listing and, combined with MC-05, unauthenticated
  read/write on `Public`. Primary driver of the baseline's false positives elsewhere.
- **MC-08** Configuration weakness with **no access probe** — decision C3(b): excluded from
  the access-verification denominator and scored in a separate "hardening findings" line in
  Phase 5. It never produces an allow/deny `Observation`; its evidence is the negotiated
  SMB dialect/signing state.
- **MC-09** Share-level over-grant masked by NTFS, the mirror image of MC-02.
- **MC-10** Queue ACL abuse potential (delete other users' jobs, change queue config).
  Probe reads ACL only; no jobs are submitted.
- **MC-11** Device-level exposure independent of the Windows spooler. Interface inspection
  only (banner, IPP attributes, port state).
- **MC-12** Unauthenticated CUPS queue; same abuse class as MC-10 on the Linux side.
- **MC-13** Highest-impact Samba fault: any domain user (or guest) can read/write Finance
  archive content because POSIX permissions and Samba auth both fail open.
- **MC-14** Subtle: access is correctly limited to Sales, but new files inherit the
  `finance` group, leaking content sideways to Finance ACLs and breaking least privilege.
- **MC-15** Guest read on a share intended for authenticated staff; enables anonymous
  enumeration and content disclosure.
- **MC-16** Share-level read exposes share existence and metadata to every authenticated
  user; NTFS still blocks content. Latent, and useful as a "no effective violation" case
  where the baseline is expected to cry wolf.

## Deferred (2 of 18 total — NFS)

Recorded for Phase 3 semantics only; **not built, not probed, not scored** while NFS is
deferred. They are excluded from every Phase 5 denominator and are never false negatives.

| ID | Status | Resource model | Intended | Observed (documented only) |
|---|---|---|---|---|
| D-NFS-01 | deferred | `/srv/nfs/finance` | Finance only, root squashed | `no_root_squash`, world-readable subtree |
| D-NFS-02 | deferred | `/srv/nfs/public` | Read-only for all | `all_squash` but `rw` export option |

## Scoring classes and Phase 5 denominator

| Class | Entries | Counted in Phase 5? |
|---|---|---|
| Access-verifiable live | MC-01…MC-07, MC-09…MC-16 | **Yes — access denominator = 15** |
| Hardening-only live | MC-08 | **No** — separate "hardening findings" row (C3 option b) |
| Deferred | D-NFS-01, D-NFS-02 | **No** — never FN/FP |
| **Total catalog** | | **18** |

Frozen clause for `docs/experiment.md` (Phase 5 artifact):

> The evaluation denominator is the set of `status: live` catalog entries that emit an
> access probe: 15 of 18. MC-08 is reported in a standalone hardening row. The two
> `status: deferred` NFS entries are out of scope and must never be counted as false
> negatives. Detection rate, FP rate and time-to-find are computed over the 15 access
> entries only; totals that include deferred or hardening rows are explicitly labelled.
