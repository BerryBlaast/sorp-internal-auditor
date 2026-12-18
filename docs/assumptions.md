# SORP — Recorded Assumptions and Defaults

Every open decision from the Phase 0 kick-off is recorded here. If an assumption is later
invalidated, the affected phases are listed so the blast radius is explicit.

Note: The A-number scheme has gaps (A50, A64–A66 are not recorded). These are historical
gaps in the numbering — the corresponding fixes are documented in commit messages and
code. A51 was recorded in Phase 6 after being referenced in Phase 6's prompt before being
documented.

## A. Team and schedule

| ID | Assumption | Rationale | Impact if wrong |
|---|---|---|---|
| A1 | Team of 4, 8 weeks, code freeze Friday of Week 7 | Supervisor constraint | Re-plan gate dates |
| A2 | Gates run every Friday; demo/viva in Week 8 | Same | Demo buffer shrinks |
| A3 | Role split: A discovery/enumeration, B perms core, C verify/eval, D report/remediate/CLI; QA rotates weekly | Balanced load, one owner per core differentiator | Re-balance at Week 2 gate |
| A4 | NFS is **deferred**: `NAS01` documented, powered off during scored runs | No NFS in live lab; keeps research question comparable | NFS entries must be activated and re-scored |

## B. Lab platform

| ID | Assumption | Rationale | Impact if wrong |
|---|---|---|---|
| A5 | Windows Server 2022 (21H2, build 20348), domain-joined | Stated by user | ACL/SD fidelity, printer cmdlets change |
| A6 | AD domain `sorp.lab`, NetBIOS `SORP` — **corrected at A60/A61**: real domain is `corp.local`, NetBIOS `CORP` | Conventional lab naming (superseded by the real `fs01` capture) | SIDs, bind DNs, policy accounts |
| A7 | Ubuntu 22.04 LTS, Samba 4.15, standalone **member** server (not DC) | Stated | `identity.py` Samba path changes |
| A8 | Windows Print Server role on `FS01` **and** CUPS on `LNX01` | Stated ("Windows Print Server + CUPS") | Printer module scope |
| A9 | One network MFP (`MFP01`) with IPP 631 + RAW 9100 | Needed for the "open IPP/RAW" catalog entry | Remove MC-11 |
| A10 | Read-only LDAP bind account `svc_ldap` available | Stated | Fallback to `net group` / `wbinfo` |
| A11 | Flat `/24` lab VLAN `10.10.20.0/24`, gateway `.1`, no internet egress | Isolation requirement | Re-address all configs |
| A12 | Domain SID `S-1-5-21-3177882233-1993457619-2753340714`; orphan RID `1999` | Deterministic ground truth for orphaned-SID test. **Superseded by A55** after real fs01 capture (domain `corp.local`, orphan RID `1116`) | Regenerate `groundtruth/sids.json` |
| A13 | All lab business documents are synthetic and tagged `SORP-SYNTHETIC` | Ethics constraint | Stop run |
| A14 | `it.admin` is a test subject modelling an over-privileged builder | Needed for high-privilege comparison | Re-define privilege tiers |

## C. Accounts and identity

| ID | Assumption | Rationale | Impact if wrong |
|---|---|---|---|
| A15 | One human per department (`hr.user`, `fin.user`, `sales.user`) plus `consultant` | Minimal but sufficient for nesting tests | More accounts, wider matrix |
| A16 | Group nesting is 3 levels deep min (`DL_HR_Managers → GG_HR_Staff → GG_AllStaff`) | Exercises recursive resolution | Weaker Phase 3 tests |
| A17 | Credentials supplied via `SORP_CRED_<SUBJECT>` env vars | No secrets in repo | Secret-store adapter needed |

## D. Tooling and deliverables

| ID | Assumption | Rationale | Impact if wrong |
|---|---|---|---|
| A18 | Python 3.11+, stdlib-first; approved external libs only: `impacket`, `ldap3`, `jinja2`, `pyyaml`, `python-nmap` | Project constraint | Written justification update |
| A19 | `jsonschema` is **dev/CI only**, never a runtime dependency; runtime validation is a hand-rolled checker | Not on the approved list | Replace checker |
| A20 | Baseline tools: `nmap`, `smbmap`, `enum4linux-ng` (Kali) | Phase 5 requirement | Swap baseline, re-run |
| A21 | Report: Jinja2 → HTML → PDF (WeasyPrint or headless Chromium), plus JSON; CVSS 3.1; IEEE citations | Stated | Template rewrite |
| A22 | Charts emitted as chart-ready CSV/JSON; plotting left to Excel/`matplotlib` in analysis only | Avoids runtime plotting dependency | Add plotting stage |
| A23 | Run artifacts under `runs/<run_id>/`, UTC, content-hashed (see `docs/scope.md` §7) | Reproducibility | Evidence rework |
| A24 | Severity = f(resource sensitivity, exposure, identity privilege) with weights in `policy.yaml` | Phase 6 formula must be documented and stable | Recalibrate ratings |

## E. Explicit non-goals

- No exploitation, lateral movement, persistence, or credential dumping.
- No bulk printing or driver interaction.
- No NFS scoring while deferred.
- No real personal or financial data anywhere in the lab.

## F. Gate-1 corrections (frozen decisions)

| ID | Decision | Source |
|---|---|---|
| A25 | Catalog is **18 total: 16 live + 2 deferred**. Phase 5 access denominator = **15**; MC-08 is hardening-only and excluded from access scoring | C2 / C3 |
| A26 | `docs/experiment.md` (Phase 5) must copy the frozen denominator clause from `docs/misconfig_catalog.md` verbatim | C2 |
| A27 | `config/lab.ini` stays **tracked** (no secrets). The Phase 1 `.gitignore` ignores `runs/`, `*.local.ini`, `.env*`, and credential files — never `config/lab.ini` | Minor |
| A28 | `fs01.public` intended access is `list,read` for all staff; `Everyone:FC` is a genuine fault (MC-05), not a false positive | Minor |

## G. Phase 1 gate decisions (frozen)

| ID | Decision | Source |
|---|---|---|
| A29 | `impacket` is a **Phase 1 runtime dependency**, used only for unauthenticated SMB negotiate (`negotiateSession`/`getDialect`). No login/credential API may exist in `sorp/discovery/`; enforced by an AST test | Q2(b) |
| A30 | Cross-run cache reuse permitted when `targets.yaml` hash + port set + nmap args + nmap version match. Phase 5 time-to-find **excludes** cached runs and annotates `cache=hit`; cached samples are never silently averaged in | Q3 |
| A31 | Tree amendment approved: `sorp/config.py` and `sorp/runtime.py`. Rule: **max 2 file deviations per phase**, requested at the gate and recorded here; not a standing license | Q5 |
| A32 | Host semantics: `status ∈ {up,down,unknown}`, `discovery_method ∈ {arp,icmp,tcp-pn,syn-pn,unreachable}`, `reachable_ports:int`. Any `*-pn` method with `reachable_ports == 0` ⇒ `status=unknown` (no phantom hosts) | Q4 |
| A33 | SMB signing evidence = nmap `smb2-security-mode` + unauthenticated impacket negotiate. Probe timeout/refused/no-SMB ⇒ `smb_signing="unknown"` with no exception. Field lives on `Service`, not `Host` | Q2 / F3 |
| A34 | nmap is invoked directly (`-oX -`, stdlib `ElementTree`); `-sS` when root, `-sT` otherwise; `python-nmap` is not used | Q1 |
| A35 | `sorp/discovery/signing.py` accepted as a split of signing responsibility out of `classify.py`, driven by the F2 test requirement. Phase 1 deviation count = **3** (`config.py`, `runtime.py`, `signing.py`); exception is Phase 1 only | Gate |

## H. Phase 1 → Phase 2 carry-over

| ID | Decision | Status |
|---|---|---|
| A36 | Real-nmap calibration is deferred until `fs01` exists. Phase 2 must still **write and document** `scripts/calibrate_nmap.sh` (capture live XML from fs01, diff against `tests/fixtures/nmap/*.xml`); execution is a post-lab-build step | **deferred / pending-lab** |
| A37 | Live impacket negotiate validation is deferred until `fs01` exists. `docs/discovery.md` must list the exact API calls relied on (`SMBConnection`, `negotiateSession`, `getDialect`, `isSigningRequired`, `isSigningEnabled`) so validation is a 5-minute check | **deferred / pending-lab** |
| A38 | Port-139 signing provenance: the fixture carries `smb2-security-mode` in `<hostscript>`, not on 139; `parser.py` merged host scripts into all ports. Fixture is correct, parser merge was over-broad. Fixed: host-level SMB2 signing is applied only when `port == 445`; 139 now stays `None` unless it carries its own script | **resolved** |

## I. Phase 2 gate decisions

| ID | Decision | Source |
|---|---|---|
| A39 | Printer queue ACLs on impacket 0.13.1: `rprn.hRpcOpenPrinter` is available but no structured `hRpcGetPrinter`. Phase 2 attempts the read and records `acl_status="unavailable"` on failure; the run continues and the gap is listed in `summary.json#evidence_gaps`. MC-10 is therefore an explicit evidence gap in this build, never a silent pass | Q4 |
| A40 | Credential variables use the **`SORP_CRED_*`** prefix, matching `config/targets.yaml#credentials` and `config/lab.ini#secrets`. `.env.example` is the only `.env*` file allowed by `.gitignore` (negation `!.env.example`); it contains names and blank values only, never a secret. Values are read only from the process environment. **Superseded by A52** (exact name is now `SORP_CRED_<SUBJECT>_PASSWORD`) | C3 |
| A41 | Process note (SN1): `tests/test_discovery_service.py` was edited without being on the approved Phase 2 file list. The selector now requires `port == 445`; the assertion was made more specific, not weaker. Acknowledged, not reverted. Rule going forward: any test file outside the approved modified list must be requested at the gate before editing | Gate review |

## J. Kill-switch remediation

`docs/scope.md` §3/§7 and `docs/lab_topology.md` state that `SORP_KILL_SWITCH=0` is
required and that any other value aborts before sockets open. That claim was
documented but not implemented during Phase 1/2 (SN2). Fixed before Phase 3:
`sorp.runtime.require_kill_switch()` raises `KillSwitchError` unless the variable is
exactly `"0"`, and both `discover` and `enumerate` call it before loading targets,
nmap, SMB, LDAP, or HTTP. Covered by `tests/test_runtime.py`.

## K. Phase 3 gate decisions

| ID | Decision | Source |
|---|---|---|
| A42 | Phase 3 is **APPROVED-AS-IN-PROGRESS**, not complete. The calculator is proven against reconstructed fixtures; R6 additionally requires one real ACL captured from `fs01` producing non-trivial output. No live fs01 was available, so real-ACL validation is deferred to Phase 4 entry | Gate Q5 / R6 |
| A43 | **Resource ACL path disambiguation.** `fs01.sales_shared` and `fs01.sales_q4` share the SMB name `Sales_Shared` but target different NTFS paths. `resolve_resource_to_acl()` matches on `(host, share, normalised path suffix)` and emits `ambiguous_share` rather than guessing when no path disambiguates. `config/policy.yaml` already carried absolute `path` values for both sales resources (and Phase 2's `targets_from_resources()` relies on those absolute paths to build live NTFS read targets), so the policy data was **not** changed; `config/policy.schema.json` now validates absolute, share-relative, and POSIX path forms | Gate A43 |
| A44 | **SN3:** `perms` reads only on-disk enumeration artifacts and opens no socket, so `cmd_perms()` must not call `require_kill_switch()`. The kill switch remains mandatory for `discover` and `enumerate` (and later `verify`) | Gate SN3 |
| A45 | **Q4 inheritance override:** the ACE list is authoritative. An inherited ACE contributes whenever it is present; `inheritance_enabled` is recorded as DACL metadata in the result and never used to filter ACEs. A malformed fixture with inherited ACEs plus `inheritance_enabled=false` is a fixture bug, not a calculator branch | Gate Q4 |
| A46 | **Gate process:** if a requested opposite-direction pair is actually the same direction in the catalog, surface the conflict during the questions phase, not in the landing report | Gate A46 |
| A47 | **Identity fixture completeness.** `tests/fixtures/enum/ldap_groups.json` gained `Domain Users` (`…-513`), `Domain Admins` (`…-512`), and the `svc_ldap` user (`…-1106`, empty direct groups). This removes the 15 `empty_groups` gaps without touching calculator logic, ACL fixtures, or policy. `guest` remains a policy-only account with no LDAP record, so it stays in `unresolved_subjects` by design | Gate A47 |
| A48 | **Samba calibration is carried into Phase 4.** `lnx01` Samba shares are enumerated from SMB, but their POSIX ACL evidence has not been captured from the real host. Until it is, every `lnx01.*` verification row is `not_verifiable` with reason `deferred_a48`; no synthetic Samba ACL is treated as ground truth. Phase 5's denominator is therefore 9/15 access-verifiable MCs, not 15/15 | Gate A48 |
| A49 | **Real calibration is the Phase 4 exit gate, not an optional follow-up.** `sorp/verify/calibrate.py` must run against real `fs01` (and `lnx01` once A48 is captured), and every diff between the real capture and the reconstructed fixtures must be resolved, before Phase 4 is complete or Phase 5 opens. Phase 4 may be `APPROVED-AS-IN-PROGRESS` after the offline fixture suite passes, but that is not completion | Gate A49 / Q-PRE |

## L. Phase 4 gate decisions

| ID | Decision | Source |
|---|---|---|
| BQ1 | **Every subject is probed with its own credential.** `it.admin` is not a universal verifier; it verifies only its own rows. A missing `SORP_CRED_*` produces `not_verifiable` / `auth_gap` for that subject's rows and the run continues | R2 / BQ1 |
| BQ2 | **`guest` is policy-only and non-authenticatable.** Every `guest` row is `not_verifiable` / `policy_only_subject`; no `SORP_CRED_GUEST` exists and Phase 3 does not change. An anonymous SMB row for `lnx01.public` is a separate subject `anonymous`, `not_verifiable` / `deferred_a48` | BQ2 |
| BQ3 | **Printer probes are read-only.** Phase 4 connects and reads queue properties only. `print` and `manage` are `not_verifiable` / `not_probed` with the Phase 3 expectation preserved; no job, driver, pause, or resume call is made | R9/R10 / BQ3 |
| BQ4 | **Canaries are pre-provisioned by the lab build.** SORP reads the existing `read-canary.txt` and may create/delete only its own canaries under `_sorp_sandbox/verify_write_test/` | BQ4 |
| BQ5 | **Observation contract.** `verify/observations.jsonl` is the canonical append-only record; `verify/summary.json` is derived. Every row carries `obs_id, subject, resource, op, expected, observed, evidence_path, timestamp_utc, catalog_ids, error, reason, match` and is validated on construction | BQ5 |

## M. A49 pre-calibration corrections

| ID | Decision | Source |
|---|---|---|
| A52 | **Credential env-var scheme is `SORP_CRED_<SUBJECT>_PASSWORD`** (for example `SORP_CRED_HR_USER_PASSWORD`, `SORP_CRED_IT_ADMIN_PASSWORD`). This supersedes A40 (`SORP_ACCT_*`) and the interim unsuffixed `SORP_CRED_<SUBJECT>` form. All credentials are loaded from environment variables; no secrets live in files, and `.env.example` carries names plus placeholder values only | A49 prep / C3 |
| A53 | **`config/targets.yaml` credential usernames use the `CORP\` prefix**, matching the real AD NetBIOS name on `fs01` (`corp.local`). `SORP\` was a Phase-0 placeholder that was never validated against real AD; corrected during A49 preparation | A49 prep |
| A54 | **`svc_ldap` bind DN is `CN=svc_ldap,OU=Service Accounts,DC=corp,DC=local`** (real domain `corp.local`). Verify with `Get-ADUser svc_ldap | Select DistinguishedName` on `fs01` before relying on the LDAP path; the SAMR fallback works regardless. **Superseded by A58**: the real DN is `CN=svc_ldap,CN=Users,DC=corp,DC=local` | A49 prep |

## N. A49 fixture regeneration

| ID | Decision | Source |
|---|---|---|
| A55 | **Phase 2 fixtures regenerated from the real `fs01` capture at A49.** `tests/fixtures/enum/ntfs_aces.json` now carries the exact seven share ACLs read from `fs01` (including inherited Windows defaults: `SYSTEM`, `CREATOR OWNER`, `BUILTIN\Administrators`, `BUILTIN\Users`), and `tests/fixtures/nmap/windows_fs01.xml` carries the real seven open ports with SMB 3.1.1 `enabled_not_required`. The prior domain SID `S-1-5-21-3177882233-1993457619-2753340714` (`sorp.lab`) was fictional; the real domain is `corp.local` with SID `S-1-5-21-1664528473-1905383713-4079965525`. Verified ACL RIDs: `GG_HR_Staff -1103`, `GG_Finance_Staff -1104`, `GG_Sales_Staff -1105`, `GG_Sales_EMEA -1106`, `DL_HR_Managers -1107`, `GG_IT_Admins -1108`, deleted `GG_Orphan_Test -1116`. `srvsvc_shares.json` was mechanically remapped because the A49 bundle has no share-DACL capture. User RIDs were not part of the capture and were provisionally assigned; they were verified against real AD and corrected in A59 (`hr.user -1109`, `fin.user -1110`, `sales.user -1111`, `it.admin -1112`, `consultant -1113`, `svc_ldap -1114`). `GG_AllStaff -1200` and `GG_Consultants -1205` were not observed and retain their prior RIDs pending a dedicated identity capture. Fixtures are now labelled **recorded** (A47 honesty standard), not reconstructed | A49 / A55 |
| A56 | **Printer queue names are `SORP-HR` and `SORP-FIN`**, matching real `fs01`; prior `HR-Printer-01` / `FIN-Printer-01` were placeholders. Both queue ACL reads return `acl_status="unavailable"` with no ACEs (A39), so MC-10 remains an explicit evidence gap, never a silent pass | A49 / A56 |
| A57 | **A49 exit gate satisfied after fixture regeneration.** Calibration against the real capture now matches `nmap_hosts` (host `10.10.20.20`, seven services), `ntfs_acl` (all seven shares), `signing` (`enabled_not_required`), and `printer_sd` (both queues unavailable by A39); `samba_acl` remains `structural_expected` under A48. The signing probe now reads the server's SMB2/3 negotiate `SecurityMode` rather than impacket's `isSigningRequired()`, which hardcodes `True` for dialect 3.1.1. Phase 4 is complete; Phase 5 may open | A49 / A57 |
| A58 | **`svc_ldap` was created on `fs01` as `CN=svc_ldap,CN=Users,DC=corp,DC=local`** during A49 preparation. The A54 `OU=Service Accounts` path was fictional; `config/targets.yaml` and its credential test now use `CN=Users` | A49 / A58 |
| A59 | **Real AD user RIDs verified on `fs01` (2026-12-12).** `hr.user -1109`, `fin.user -1110`, `sales.user -1111`, `it.admin -1112`, `consultant -1113`, `svc_ldap -1114` replace the provisional values from A55. They live in the Phase 2 identity fixture `tests/fixtures/enum/ldap_groups.json`; `config/policy.yaml` intentionally stores no subject SID (the policy joins subjects by `id`; SIDs are enumeration evidence). Calibration could not detect this drift because it diffs `nmap_hosts`, `ntfs_acl`, `printer_sd`, `samba_acl`, and `signing` only, and users inherit access through groups. A49 completion cleanup | A59 / 2026-12-12 |
| A60 | **The identity backend is `fs01` (10.10.20.20), not a separate `dc01`.** The original `targets.yaml` listed `dc01` at 10.10.20.10, which never existed in the real lab. The single Windows Server `fs01` is both the domain controller (DNS, LDAP, Kerberos) and the file/print server. The `dc01` entry was consolidated into `fs01` at Phase 5 prep and all `.sorp.lab` FQDNs were corrected to `.corp.local` | A60 / Phase 5 prep |
| A61 | **The real domain is `corp.local` (`DC=corp,DC=local`), not `sorp.lab`.** The original `lab.ini` had `ldap_server`/`ad_server` = 10.10.20.10 and `ldap_base_dn=DC=sorp,DC=lab`; both are corrected, and `tests/test_identity_backend_resolves.py` guards against re-drift | A61 / Phase 5 prep |
| A62 | **`fqdn` fields are corrected from `*.sorp.lab` to `*.corp.local` across `targets.yaml`.** The field is documentation-only (never used for resolution), but the placeholder was misleading in the viva/report | A62 / Phase 5 prep |
| A63 | **Verify status message updated to reflect A49 satisfied (`fs01`) and A48 pending (`lnx01`).** The prior message claimed A49 was still pending, which became inaccurate after the 2026-12-12 calibration MATCH. The printed status is now `A48 pending (lnx01 Samba calibration); fs01 A49 satisfied 2026-12-12`, and `summary.json` carries `phase4_status=A48_PENDING` with the same explanation | A63 / Phase 4 cleanup |
| A67 | **The calculator auto-applies BUILTIN\Users (`S-1-5-32-545`) to every authenticated policy subject.** In standard AD every domain user is implicitly a member via Domain Users -> BUILTIN\Users; AD applies this at SID filtering, not through an `objectSid` `memberOf` edge. Phase 3 Q3 excluded BUILTIN\Users on the assumption that memberships would be enumerated from AD; real AD does not expose this membership, so auto-application is the correct model. Confidence: verified against real `fs01` ACLs where BUILTIN\Users grants produce Windows-observed access on `IT_Admin` and `Public` | A67 / Phase 4 cleanup |
| A68 | **LDAP identity resolution fetches `memberOf` on both users and groups, resolves every `memberOf`/`member` DN to a SID through a case-folded DN→SID table built after the full search, and runs a bounded transitive closure.** The prior live path requested only `member` and mapped it to users' direct groups inconsistently (ldap3 can return a single-valued attribute as a scalar, so iterating it walked characters), leaving every user with only the `primaryGroupID`-derived Domain Users SID. `identities.json` also folded all group records into `subjects`. The corrected path emits users in `subjects[]`, groups in `groups[]`, and carries each group's direct parent SIDs so MC-06 nesting is visible. Transitive closure is bounded by `max_group_depth` (default 6) in `expand_group_sids` | A68 / Phase 4 cleanup |

A69 — Phase 3 perms loader accepts identities.json with groups[] array separate
      from subjects[]. Prior loader only read subjects[]; the A68 fix moved
      group records into their own array for honesty. The adapter in
      resolve.py::_subject_records reads both arrays and is required for group
      name resolution. This is the ONLY sorp/perms change made during Phase 4
      cleanup; calculator logic is untouched (215 tests confirm).

## O. Phase 5 evaluation

| ID | Decision | Source |
|---|---|---|
| A70 | **Detection is access-based, not `match`-based.** Line A counts a `(subject, resource, op)` observed as `allow` while `config/policy.yaml` grants no such operation. Line B (the latent-over-grant line) adds ACL entries that grant rights outside policy even when the share∩NTFS intersection masks them, which is the only way MC-01 and MC-02 can be scored. `match == false` is a calculator-vs-verifier consistency metric, never a detection rule; the real run has 168 matches and 0 mismatches. The orphan ACE in MC-04 (RID `-1116`) is surfaced from the raw `enumeration/ntfs_acl.json` because Phase 3 deliberately drops an ACE no live subject resolves through. Denominator: 8 of the 15 access-verifiable entries are probe-measurable; the other 7 are `not_verifiable` and stay in the matrix but not in the rate | Phase 5 / A25 |
| A71 | **The baseline is scored only on violations it asserts, and it can assert.** An anonymous or null-session `smbmap` row with READ or WRITE on a catalogued policy share (system shares, "NO ACCESS" rows, shares outside the catalogue and the clean control excluded) asserts a violation mapped to that share's `catalog_ids`. Baseline TP/FP use the planted-misconfiguration catalog as ground truth, the same as SORP: a claim naming a scored catalogue entry is a TP whether or not SORP found it; a claim naming nothing in the catalogue is an FP. On the real `fs01` capture the assertion rule fires zero times because Windows Server 2022 blocks anonymous SMB2/3 tree connects (A51): `smbmap` null/anonymous sessions list zero shares ("Access denied"). So baseline 0/8 is a real observation-based result, not a construction artifact (`tests/test_eval_baseline.py`, `tests/test_eval_compare.py`). the authenticated `it.admin` inventory shows 11 shares as READ,WRITE, which is *admin capability*, not a violation claim. Primary baseline result: 0/8 detected, 0 false positives. The inventory is kept as a labelled sensitivity line (6 business shares, 0 TP / 6 FP): it is an upper bound on what an operator could claim, not a finding set. Reading the inventory as findings would fail every share it lists, including the clean control | Phase 5 / R1, R5 |
| A72 | **Time-to-find is phase-level only in this artifact set.** nmap embeds start/end (`04:27:55Z → 04:28:01Z`, 5.87 s); enum4linux-ng self-reports `0.90 s`; smbmap has no timestamp; the 393 SORP verify observations fall inside a 3-second window at 1-second resolution with no per-observation start/end. Per-MC TTF is therefore marked "not derivable" for both methods, and `eval --run-baseline` records per-tool timestamps for future runs. TTF granularity is stated rather than fabricated | Phase 5 / R4 |
| A73 | **MC-06 is not evaluable against this lab build.** `docs/lab_topology.md` B.2 documents `DL_HR_Managers ⊃ GG_Sales_Staff` with an ACE naming `DL_HR_Managers` on `HR_Shared`. The real artifact is inverted: `hr.user` is inside `GG_Sales_Staff` (HR→Sales leak) and `sales.user` is not inside `DL_HR_Managers` (the documented Sales→HR nesting is absent); `HR_Shared` has no `DL_HR_Managers` ACE. SORP detects either direction, so no tool change is needed, but the entry cannot be credited or failed as built. Phase 5 reports "not evaluable — lab artifact contradicts documented build"; the AD group direction is rebuilt before the Phase 7 remediation verify | Phase 5 / A49 |
| A74 | **`docs/evaluation_matrix.md` is created by Phase 5 with the canonical columns**: `MC, status, host, policy resource, intended, catalog observed, SORP verdict, SORP rationale, SORP evidence ref, baseline verdict, baseline rationale, baseline evidence ref, SORP TTF, baseline TTF, notes`. The file never existed on `main`, so Phase 5 defines the set; Person B reviews it at the next sync. Eval runs write their matrix into the run directory (`eval/evaluation_matrix.md`) and never rewrite `docs/`, so a published snapshot is only changed deliberately | Phase 5 / A3 |
| A75 | **MC-08 is a hardening drift, not a detection.** The real `fs01` reports SMB signing `required`, while the catalog documents "enabled but not required". SORP's verify row is therefore "not reproduced", not "detected", and the baseline agrees (`signing required: true`). MC-08 sits outside the 15-entry access denominator as a standalone hardening row; the real signing behaviour is recorded in the Phase 1 calibration | Phase 5 / A57 |
| A76 | **`--run-baseline` help text said `SORP_KILL_SWITCH=1`; the kill switch requires the exact string `"0"` per `runtime.py::require_kill_switch`.** Corrected the help string to `SORP_KILL_SWITCH=0`. No behavioral change — help text only. | A76 / Phase 5 cleanup |

## P. Phase 6 reporting

| ID | Decision | Source |
|---|---|---|
| A51 | **MC-07 is a config-state finding, not an access-probe finding.** Windows Server 2022 blocks anonymous SMB2/3 tree connects by default, even when `RestrictAnonymous=0` and `NullSessionShares` is populated. SORP detects MC-07 via configuration-state queries (guest account status via SAMR, `RestrictAnonymous`/`NullSessionShares` registry values), not via successful anonymous tree connect. Verification probes for MC-07 record `not_verifiable` with `evidence_insufficient` reason. This is documented behavior of the Windows platform, not a false negative. MC-07 is excluded from the access denominator (A70) and reported in the baseline-comparison matrix as config-state-only | Phase 6 / R5 |
| A77 | **Phase 6 remediation text in finding cards is descriptive intent** (authored from catalog `Intended` state), not executable commands. Phase 7's remediation generator will emit the actual `icacls` / `Set-SmbShare` / Samba / printer-ACL commands matching this intent. Phase 6 does not modify `docs/misconfig_catalog.md` — the catalog stays a frozen reference | Phase 6 gate Q1 |
| A78 | **CVSS vectors in the report are derived from actual recorded effective exposure**, not from catalog severity or boilerplate. Where a resource has both an access finding and a latent ACE finding, the report issues separate sub-findings with distinct vectors and rationale. The Phase 6 opening prompt examples (MC-03 `C:H/I:N/A:N`, MC-04 orphan-SID) were based on mistaken assumptions about the actual observations and are superseded by the real data | Phase 6 gate Q2 |
| A79 | **Report severity band inherits from catalog `Sev`.** `risk_score = S × E × P` is computed as supporting decomposition and ordering key: `S = policy.yaml#sensitivity_weights` (low=1, medium=2, high=3, critical=4); `E = max exposure` across violating ops (list=1, write=2, read=3, delete=4, manage=4); `P = max subject privilege` (elevated=1, service=2, standard=3, consultant=4, guest=5). Re-derivation was considered and rejected (4 of 7 findings would change band vs catalog: MC-04, MC-16 Medium→Critical; MC-09, MC-01 Medium→High). The 3-axis decomposition is shown per finding; sort within each band by `risk_score` descending. Clean control rule: `risk_score = 0` when `observed_effective_ops ⊆ policy_granted_ops` (fs01.engagement scores 0 and produces no card) | Phase 6 gate Q3 |
| A80 | **PDF output deferred.** WeasyPrint is not available in the project `.venv`. Phase 6 deliverables are HTML + JSON. HTML is fully styled via inline CSS in the Jinja2 templates. PDF rendering is documented as a future enhancement (requires weasyprint or equivalent); HTML output is sufficient for viva demonstration via browser or HTML-to-PDF conversion in a user-installed tool. `config/lab.ini [report] formats` stays `html,pdf,json` (aspirational); requesting pdf logs `PDF deferred per A80; HTML emitted` and skips PDF | Phase 6 gate A |


## Q. Phase 7 remediation (A81–A89)

| ID | Decision | Source |
|---|---|---|
| A81 | **Documentation-only exception: CVSS 3.1 vs catalog-band divergence.** The catalog band is the Phase 0 risk-adjusted rubric (sensitivity × exposure × privilege); CVSS 3.1 measures technical severity of current observed exposure as recorded in run artifacts (A78). They answer different questions and are not reconciled: e.g. MC-02 catalog Critical scores 3.1 as masked latent ACE; MC-01 Medium scores 3.1 latent; MC-04/MC-09/MC-05 catalog Medium score 8.1 for live write/delete. Clarification lives in `docs/severity_model.md` §5.5, `docs/report_template.md` §4 and a static callout in `sorp/report/templates/summary.html.j2`. No `sorp/report/` executable code (`builder.py`, `findings.py`, `severity.py`, `cvss.py`) changed and report behavior is identical | Phase 7 gate Q2/A81 |
| A82 | **Operator-applied remediation only.** `python main.py remediate` generates scripts; there is no `--apply` flag and SORP performs no WinRM/SSH/impacket remote execution. The operator runs the PowerShell scripts locally on `fs01` as local Administrator using RSAT ActiveDirectory PowerShell. Credentials come from `$env:SORP_CRED_IT_ADMIN_PASSWORD` with a `Read-Host -AsSecureString` fallback; no password is embedded in any generated file | Phase 7 gate Q4 / R7 |
| A83 | **Only the 7 confirmed findings get executable content, plus the MC-06 pre-step.** Confirmed Phase 6 findings MC-01, MC-02, MC-03, MC-04, MC-05, MC-09, MC-16 map to executable commands semantically matching Phase 6 A77 intent; latent MC-01/MC-02 still receive executable ACL removals. MC-06 is generated as a pre-step plus post-rebuild remediation and would become an 8th evaluable finding after the rebuild; the verified pass did not exercise the rebuild, so the verified result is 0/7 (MC-06 not evaluable, A73), and 0/8 is claimable only if the rebuild is run. MC-07 and MC-10–MC-15 emit `not_generated` with `evidence gap — no confirmed finding`; D-NFS-01/02 emit `not_generated` with `deferred per A2`; MC-08 remains hardening-only and is `not_generated` with the evidence-gap reason | Phase 7 gate Q3, Q5 / R1–R4 |
| A84 | **MC-06 rebuild is a documented pre-step, not the remediation target.** `scripts/remediate-mc06-rebuild.ps1` (copied into the bundle) runs the exact R4 commands locally on `fs01`: `Remove-ADGroupMember -Identity GG_Sales_Staff -Members DL_HR_Managers`; `Add-ADGroupMember -Identity DL_HR_Managers -Members GG_Sales_Staff`; `icacls "C:\Shares\HR" /grant "CORP\DL_HR_Managers:(OI)(CI)M"`. It restores the documented B.2 misconfiguration so MC-06 would be an 8th finding in the before-pass (not exercised in the verified pass, A73/A93); `remediation.ps1` then removes `GG_Sales_Staff` from `DL_HR_Managers` while keeping the DL_HR_Managers ACE. Rebuild snapshots go to `snapshots/pre-rebuild/` | Phase 7 gate Q1 / R4 |
| A85 | **`remediation.sh` is an advisory template only.** No confirmed `lnx01` finding exists (Samba/CUPS calibration deferred per A48), so the bash script is labelled "template only, no confirmed lnx01 finding exists (A48 deferred)" and never executes changes automatically against `lnx01` or `mfp01`. Printer ACL commands appear only if a confirmed printer finding exists; because MC-10/MC-11 are evidence gaps, the template explicitly states printer ACL commands are not generated | Phase 7 gate Q3 / R2 |
| A86 | **Rollback is snapshot-based, not descriptive.** `remediation.ps1` captures pre-change NTFS ACLs (`icacls /save` plus `Get-Acl \| Export-Clixml`), SMB share ACLs (`Get-SmbShareAccess \| Export-Csv` plus `Get-SmbShare \| Export-Clixml`) and AD group memberships (`Get-ADGroupMember \| Export-Csv`) into `snapshots/pre/` and writes a `snapshot.json` marker. `remediation-rollback.ps1` restores those files (NTFS `/restore` with `Set-Acl` XML fallback, share ACL revoke/regrant, AD membership reconcile); `-IncludeRebuild` restores `snapshots/pre-rebuild/` captured by the MC-06 pre-step | Phase 7 gate Q4 / R6 |
| A87 | **Idempotency and diff use A70 directly, without Phase 5 `eval`.** `remediation.ps1` checks current state before each operation and skips already-clean items; applying it twice must leave the second apply clean and the after/idempotent verify passes at 0 findings. `python main.py remediate diff --before-run ... --after-run ... --idempotent-run ...` computes A70 Line A / Line B directly from each pass's `perms/effective.json`, `verify/observations.jsonl` and raw `enumeration/ntfs_acl.json`; it never invokes Phase 5 `eval` and records optional `line_a_count`/`line_b_count` deltas in `diff.json` and the bundle `manifest.json` | Phase 7 gate Q5 / R5 |
| A88 | **Recipe subtleties from the real artifacts.** MC-03 removes `GG_Sales_EMEA` from `C:\Shares\Sales\Q4` and keeps inheritance protected (`/inheritance:r`) because re-enabling inheritance from `Sales_Shared` would re-grant `GG_Sales_Staff` Modify and break policy (Q4 is IT-only in the policy model). MC-05 grants Public explicitly to the policy subjects because `GG_AllStaff` does not resolve in the real identity artifact. MC-09 removes `Authenticated Users` from the `Sales_Shared` share and also removes `hr.user` from `GG_Sales_Staff` to clear the identity drift that causes MC-09 access (without it, `hr.user` keeps unintended Sales access through the group) | Phase 7 prep inspection / R1, R4 effect |
| A89 | **Pass layout and landing evidence.** One `<p7>` orchestration id owns `runs/<p7>/remediate/`, `runs/<p7>-before/`, `runs/<p7>-after/` and `runs/<p7>-idempotent/`; the bundle `manifest.json` links the source report, target, script SHA256 hashes, commands, pass IDs/counts, snapshot/rollback paths and diff result. Landing evidence must confirm `fs01` was online/reachable when the operator executed the apply step. Offline tests do not require `fs01`; the integration test is guarded by a reachability `skipif` | Phase 7 gate Q-PRE / R3, R9 |
| A90 | **Phase 7 apply hardening after partial failures.** NTFS ACE removal no longer calls `icacls /remove:g` (exit 1332 persists even with `*SID` on orphan SIDs). `Remove-SorpNtfsAce` resolves the target `SecurityIdentifier`, compares rule SIDs directly (`Get-SorpAceSidText` handles both resolved groups and raw orphan SIDs without LSA name lookup), removes matching explicit rules via `$acl.RemoveAccessRule`, and writes the DACL with `Set-Acl`. Absent ACEs are detected with `Test-SorpNtfsAce` and log `[skip]`. `GG_Sales_EMEA` SID is resolved at generation time from `enumeration/identities.json` / ACL artifacts (`...-4079965525-1106`), never hardcoded. Every finding operation runs through `Invoke-SorpOperation` (`[scriptblock]$Action`, invoked via `& $Action`), logging `[error]` and continuing past a failed finding until an aggregate throw unless `-ContinueOnError` is passed. SID-based `icacls /grant` targets retain the `*SID` prefix. Rollback restores the exact NTFS ACL from the `Get-Acl` Clixml snapshot via `Set-Acl` (in addition to best-effort `icacls /restore`), which preserves raw orphan SIDs, and prints/checks `icacls C:\\Shares\\Finance` for the restored `Authenticated Users` (`S-1-5-11`) ACE | Phase 7 bugfix 2026-12-17 |
| A91 | **PowerShell section headings are quote-escaped.** `remediation.ps1` emits `Write-Host` headings through `_ps_quote` (doubling `'`), so apostrophes in summaries (MC-03 `Q4's`, MC-04 `consultant's`) cannot terminate the single-quoted string and swallow the following `Invoke-SorpOperation` lines as literal output | Phase 7 bugfix 2026-12-17 |
| A92 | **Variable references followed by a colon are brace-delimited.** PowerShell parses `$Path:` as a drive-qualified variable, so the `Remove-SorpNtfsAce` identity-resolution error uses `${Path}:`; generated apply, rollback and MC-06 scripts are scanned for undelimited `$var:` references (excluding real scopes such as `$env:`/`$script:`) and optionally parsed with `pwsh` without execution | Phase 7 bugfix 2026-12-18 |
| A93 | **Phase 7 remediation verified end-to-end on real fs01: 7 findings → 0.** Starting from the Phase 6 7-finding state, `remediation.ps1` applied all 7 findings (MC-01, MC-02, MC-03, MC-04, MC-05, MC-09, MC-16). Operator testing on real fs01 caught three real bugs across iterations, all fixed before final validation: A90 (icacls /remove:g limitation on orphan SIDs → .NET ACL API), A91 (PowerShell apostrophe escape in Write-Host), A92 (PowerShell `$var:` drive-prefix parser error). Final verify after remediation: allow 84→48, deny 84→120 (−36 over-grants revoked). Report: findings 0, clean control 0, fp=0; `eval` prints line_a=0/8 and line_b=0/8 against the frozen 8-entry denominator, but the verified claim is **0/7 verified-cleared**: MC-06 was not evaluable in this pass (A73; the MC-06 rebuild pre-step was not exercised), `diff.json` shows `mc06_cleared: false`. Idempotent re-apply: all `[skip]`, findings 0. Diff: before=7, after=0, idempotent=0, cleared=MC-01, MC-02, MC-03, MC-04, MC-05, MC-09, MC-16, remaining=-, success=true (re-confirmed offline after the Claude-audit #3 success preconditions). | A93 / Phase 7 landing |
| A94 | **Optional report browser open.** `python main.py report --open` calls `webbrowser.open` on the generated `report.html` after the report files are written. The flag is off by default; without `--open` the command behaves exactly as before (including offline/no-kill-switch behavior). Added as a UX convenience in Phase 8; covered by one CLI regression test. | Phase 8 docs / A94 |
