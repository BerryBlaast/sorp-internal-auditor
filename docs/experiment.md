# SORP — Phase 5 experiment

Phase 5 asks one question:

> When a misconfiguration is present and a low-privilege subject can reach it over
> the network, does SORP find it — with evidence an assessor can check — and how
> does that compare, in detection and in false positives, with what unauthenticated
> network/SMB enumeration reports?

The comparison is between a **real baseline capture** taken from Kali against the
live lab (`runs/sorp-baseline-20261213/`) and the **real SORP Phase 4 evidence** in
`runs/20261213T045429047861Z/`. No fixture, mock, or synthesised finding participates
in the scored result. This is an assessment comparison only: neither arm exploits a
finding, and no remediation is performed.

## 1. Arms

| Arm | What it is | Tools | Privilege |
|---|---|---|---|
| A — baseline | Unauthenticated/authenticated network and SMB enumeration, as an operator would start | nmap 7.99, smbmap 1.10.7, enum4linux-ng 1.3.10 | anonymous, null session, and one authenticated admin session (`it.admin`) |
| B — SORP | Policy-driven ACL enumeration, effective-permission calculation, authenticated verification | SORP Phases 1–4, evaluated by Phase 5 | one credential per policy subject (`it.admin`, `hr.user`, `fin.user`, `sales.user`, `consultant`, `svc_ldap`) |

The baseline's authenticated session is deliberate: it bounds how much a
credentialed enumerator can see. It is not treated as a low-privilege attacker.

## 2. Environment

- `fs01` — Windows Server 2022, `corp.local`, `10.10.20.20`; DC, SMB shares, print server.
- `lnx01` — Ubuntu, Samba/CUPS, `10.10.20.21` (A48 calibration still deferred).
- `mfp01` — network MFP, `10.10.20.60`, IPP 631 / RAW 9100 (not modelled by the ACL
  calculator).
- SORP runs on `WS-CONS01` (Python 3.11, `impacket`, `ldap3`, `pyyaml`); the baseline
  was captured from a Kali host.
- Policy and catalog: `config/policy.yaml`, `docs/misconfig_catalog.md`
  (frozen denominator, 15 access entries + MC-08 hardening + 2 deferred NFS entries).

## 3. Reproducibility

### 3.1 Baseline capture (Kali)

The capture directory is `runs/sorp-baseline-20261213/`. nmap embeds its own
argv, which is the authoritative nmap command:

```bash
nmap -sS -p 53,88,135,139,389,445,636,3268,3389,631 -Pn \
     -oA /home/kali/sorp-baseline-20261213/nmap 10.10.20.20
```

```bash
# anonymous and null-session SMB enumeration
smbmap -H 10.10.20.20                              > smbmap-anon.txt
smbmap -H 10.10.20.20 -u '' -p ''                  > smbmap-noauth.txt
# authenticated inventory (bounding case, not the primary baseline)
smbmap -H 10.10.20.20 -u 'corp\it.admin' -p "$SORP_CRED_IT_ADMIN_PASSWORD" \
       > smbmap-auth-admin.txt
# broad unauthenticated enumeration (the -A invocation is the documented run;
# the transcript records the target and facts, not argv)
enum4linux-ng -A 10.10.20.20                       > enum4linux.txt
```

The SYSVOL handle left behind by the authenticated `smbmap` run could not be
removed; `\\FS01\SYSVOL\ZENWFPSABG.txt` remains in the lab (see §6).

### 3.2 SORP run

```bash
export SORP_KILL_SWITCH=1
export SORP_CRED_IT_ADMIN_PASSWORD='...'    # test-lab secret, operator shell only
export SORP_CRED_HR_USER_PASSWORD='...'
export SORP_CRED_FIN_USER_PASSWORD='...'
export SORP_CRED_SALES_USER_PASSWORD='...'
export SORP_CRED_CONSULTANT_PASSWORD='...'
export SORP_CRED_SVC_LDAP_PASSWORD='...'

python main.py discover
python main.py enumerate
python main.py perms
python main.py verify
```

Credential names follow A52 (`SORP_CRED_<SUBJECT>_PASSWORD`). No secret is written
to an artifact, a log line, or this document.

### 3.3 Phase 5 evaluation (offline; no socket)

```bash
python main.py eval \
  --run-dir runs/20261213T045429047861Z \
  --baseline-dir runs/sorp-baseline-20261213/
```

This reads artifacts only. It does **not** re-run discovery, enumeration, `perms`,
or verification, and it does not require `SORP_KILL_SWITCH`.

A future live baseline is opt-in and does require the kill switch; it records
per-tool start/end timestamps so per-finding time-to-find becomes derivable:

```bash
SORP_KILL_SWITCH=1 python main.py eval --run-dir runs/<id> --run-baseline
```

Outputs, under `runs/<id>/eval/`:

| File | Contents |
|---|---|
| `baseline.json` | parsed nmap/smbmap/enum4linux facts, findings, sensitivity claims, per-tool timings |
| `baseline.csv` | same findings, one row each |
| `comparison.json` | per-MC verdict/rationale/evidence, denominator, detection, FP, TTF |
| `evaluation_matrix.md` | the canonical matrix (A74) |
| `evaluation_matrix.csv` | the matrix for spreadsheet review |

`eval` never writes `docs/`. The snapshot at `docs/evaluation_matrix.md` is copied
from the run deliberately, so a published matrix cannot change behind a reader's back.

## 4. Decision rules

### 4.1 Detection (A70)

- **Line A — access violation.** A `(subject, resource, op)` observed `allow` where
  `config/policy.yaml` grants no such operation. This is the headline.
- **Line B — latent over-grant.** Line A plus ACL entries that grant rights outside
  policy even when the share∩NTFS intersection masks them. This is the only way the
  masked entries (MC-01, MC-02) can be scored, and it surfaces the orphan ACE in
  MC-04.
- `match == false` is **not** a detection rule. Phase 4 derives `expected` from the
  Phase 3 calculation, so a match is a calculator-vs-verifier consistency check. The
  run has 168 matches / 0 mismatches / 225 `not_verifiable`.
- Each hit carries a **cause**: `catalogued` when the granting principal is the fault
  the catalog describes, `identity` when an out-of-policy group membership is what
  produced the access. Identity-caused hits remain in Line A (the rule is
  access-based) but are labelled, and `fault_verified` reports the subset whose
  granting principal is the catalogued fault.

### 4.2 Denominator

> The evaluation denominator is the set of `status: live` catalog entries that emit an
> access probe: 15 of 18. MC-08 is reported in a standalone hardening row. The two
> `status: deferred` NFS entries are out of scope and must never be counted as false
> negatives. Detection rate, FP rate and time-to-find are computed over the 15 access
> entries only; totals that include deferred or hardening rows are explicitly labelled.

Of those 15, **8 are probe-measurable in this artifact set**: MC-01, MC-02, MC-03,
MC-04, MC-05, MC-06, MC-09, MC-16. The other **7 are not verifiable** and stay in the
matrix without entering the rate: MC-07 (config-only: guest/null session, no ACL
probe), MC-10 (A39 printer queue ACL unavailable), MC-11 (`mfp01` not modelled),
MC-12…MC-15 (A48 Samba not calibrated). MC-06 is probe-measurable in principle but is
reported **not evaluable** in this lab build (A73). `D-NFS-01`/`D-NFS-02` are deferred
and never false negatives (A25).

### 4.3 Baseline scoring (A71)

The baseline is scored only on **violations it asserts**, and it can assert: an
anonymous or null-session `smbmap` row with READ or WRITE on a catalogued policy share
(system shares, "NO ACCESS" rows, shares outside the catalogue and the clean control
excluded) is a violation claim mapped to that share's `catalog_ids`. Baseline TP/FP
use the planted-misconfiguration catalog as ground truth, the same as SORP (A71).

- anonymous and null-session `smbmap` runs see zero shares ("Access denied"), so the
  assertion rule fires zero times on the real capture: Windows Server 2022 blocks
  anonymous SMB2/3 tree connects (A51);
- `enum4linux-ng` observes guest/null-session authentication (a real finding for
  MC-07, which is outside the access denominator) and reports signing `required`
  (MC-08 not reproduced, A75);
- the authenticated `it.admin` inventory shows 11 shares as READ,WRITE. That is admin
  capability, not a claim that a low-privilege subject is over-granted.

Primary baseline: **0/8 detected, 0 false positives**. The baseline was capable of
asserting but could not observe (A51), so 0/8 is a real observation-based result, not
a construction artifact. The inventory is also reported
as a labelled sensitivity line (6 business shares; 0 TP / 6 FP) to show what an
operator would get if they claimed every readable share as a finding.

### 4.4 False positives

- SORP: every policy resource that is not a catalog entry must yield no over-grant.
  `fs01.engagement` is the clean control; a hit there would be a SORP false positive.
- Baseline: a claim is a false positive when it names a scored entry that SORP did not
  find, or something not in the catalog. A correct observation of an out-of-denominator
  entry is a config finding, not a false positive.

### 4.5 Time to find (A72)

Time is wall-clock and phase-level, at the granularity the artifacts support:

| Arm | Source | Value |
|---|---|---|
| Baseline nmap | embedded start/end | 5.87 s (`04:27:55Z → 04:28:01Z`) |
| Baseline enum4linux-ng | self-reported | 0.90 s |
| Baseline smbmap | none | unknown |
| SORP verify | observation timestamps | 3 s (`06:39:30Z → 06:39:33Z`, 1 s resolution) |

Per-MC TTF is **not derivable** from this artifact set: there is no per-observation
start/end, and the 393 verify rows fall inside a 3-second window. The matrix states
that rather than inventing a number. `eval --run-baseline` records per-tool timestamps
for future runs.

## 5. Results snapshot

| Metric | SORP | Baseline |
|---|---|---|
| Access detection (Line A) | 5/8 (MC-03, MC-04, MC-05, MC-09, MC-16) | 0/8 |
| Latent over-grant (Line B) | 7/8 (adds MC-01, MC-02) | not modelled |
| Fault-verified (catalogued principal) | 3/8 (MC-03, MC-05, MC-16) | — |
| False positives (clean control) | 0/1 | 0 |
| Sensitivity claims (labelled) | — | 6 claims, 0 TP / 6 FP |
| MC-06 | not evaluable (lab drift) | cannot model nested groups |
| MC-08 | not reproduced (hardening) | not reproduced |

The full per-entry rationale, evidence reference and baseline rationale are in
`docs/evaluation_matrix.md` and `runs/20261213T045429047861Z/eval/comparison.json`.
MC-04 and MC-09 access hits are identity-contaminated: the catalogued ACE evidence is
present (orphan SID, share over-grant) but the observed access is also produced by the
real group drift described in A73. They stay in Line A because the rule is
access-based; `fault_verified` shows the conservative subset.

## 6. Limitations and threats to validity

1. **One lab, one run.** The numbers describe `SORP-LAB-2026`, not a population. The
   eight-entry denominator is small, so a single entry moves the rate by 12.5 points.
2. **MC-06 is not evaluable.** The real AD has `GG_Sales_Staff` containing `hr.user`
   (HR→Sales leak) and no `DL_HR_Managers` containing `sales.user`; the documented
   build has the reverse direction. Phase 7 rebuilds the group direction before the
   remediation verify. SORP detects either direction, so this is lab drift, not a
   tool gap (A73).
3. **MC-08 is a hardening drift.** Real signing is `required`; the catalog documents
   "enabled but not required". Reported as "not reproduced", outside the denominator
   (A75).
4. **Seven entries are not verifiable here.** A39 (printer queue ACL), A48 (Samba),
   MC-07 (config-only), MC-11 (device not modelled). They are listed in the matrix and
   excluded from every rate, never silently counted as misses.
5. **Baseline coverage is one host, and two ports were filtered.** nmap scanned
   `10.10.20.20` only; `lnx01` and `mfp01` were not enumerated by the baseline
   capture, and fs01 ports 631 (IPP) and 3389 (RDP) came back `filtered` from the
   Kali vantage point.
6. **TTF is coarse.** Phase-level only, per A72. Do not read 3 s as per-finding time.
7. **SYSVOL residue.** The authenticated `smbmap` run could not remove
   `\\FS01\SYSVOL\ZENWFPSABG.txt`. It is a baseline-side artifact, not a SORP action,
   and does not affect any scored entry.
8. **No exploitation.** Both arms are assessment tools. SORP's writes are limited to
   its own canaries under `_sorp_sandbox/verify_write_test/` (BQ4); no delete, print,
   or configuration change is performed against lab data.

## 7. Provenance map

| Input | Path |
|---|---|
| Baseline capture | `runs/sorp-baseline-20261213/` (`nmap.xml`, `smbmap-*.txt`, `enum4linux.txt`) |
| SORP policy | `config/policy.yaml` |
| Catalog + frozen clause | `docs/misconfig_catalog.md` |
| Effective permissions / reason chains | `runs/20261213T045429047861Z/perms/effective.json` |
| Verification observations | `runs/20261213T045429047861Z/verify/observations.jsonl` |
| Identities (drift evidence) | `runs/20261213T045429047861Z/enumeration/identities.json` |
| Raw ACLs (orphan ACE) | `runs/20261213T045429047861Z/enumeration/ntfs_acl.json` |
| Phase 5 result | `runs/20261213T045429047861Z/eval/comparison.json` |
