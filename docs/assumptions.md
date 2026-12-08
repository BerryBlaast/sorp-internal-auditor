# SORP — Recorded Assumptions and Defaults

Every open decision from the Phase 0 kick-off is recorded here. If an assumption is later
invalidated, the affected phases are listed so the blast radius is explicit.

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
| A6 | AD domain `sorp.lab`, NetBIOS `SORP` | Conventional lab naming | SIDs, bind DNs, policy accounts |
| A7 | Ubuntu 22.04 LTS, Samba 4.15, standalone **member** server (not DC) | Stated | `identity.py` Samba path changes |
| A8 | Windows Print Server role on `FS01` **and** CUPS on `LNX01` | Stated ("Windows Print Server + CUPS") | Printer module scope |
| A9 | One network MFP (`MFP01`) with IPP 631 + RAW 9100 | Needed for the "open IPP/RAW" catalog entry | Remove MC-11 |
| A10 | Read-only LDAP bind account `svc_ldap` available | Stated | Fallback to `net group` / `wbinfo` |
| A11 | Flat `/24` lab VLAN `10.10.20.0/24`, gateway `.1`, no internet egress | Isolation requirement | Re-address all configs |
| A12 | Domain SID `S-1-5-21-3177882233-1993457619-2753340714`; orphan RID `1999` | Deterministic ground truth for orphaned-SID test | Regenerate `groundtruth/sids.json` |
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
