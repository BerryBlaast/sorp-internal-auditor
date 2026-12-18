# SORP — Phase 7 Remediation Bundle

Phase 7 turns a Phase 6 `report.json` plus `config/policy.yaml` into an
operator-applied remediation bundle. It **never executes** changes itself:
there is no `--apply` flag and no WinRM/SSH/impacket remote transport. The
operator runs the generated PowerShell locally on `fs01` and then re-runs the
normal enumerate → perms → verify pipeline to prove the result.

## 0. Operator checklist (follow in order)

- [ ] **STEP 0 — Confirm fs01 is reachable.** From the operator workstation
      confirm `10.10.20.20:445` (and `:389`) is reachable and record the time.
      If the lab is in a partial state from an earlier failed apply, run
      `.\remediation-rollback.ps1` locally on `fs01` first. The script prints
      `[verify] icacls C:\Shares\Finance` plus
      `[ok] verified Authenticated Users (S-1-5-11) ACE restored on
      C:\Shares\Finance`; confirm that same line manually with `icacls
      C:\Shares\Finance` before continuing.
- [ ] **STEP 1 — RUN `remediate-mc06-rebuild.ps1` on fs01.** This restores the
      documented B.2 misconfiguration (`GG_Sales_Staff` inside
      `DL_HR_Managers`, plus the `DL_HR_Managers` ACE on `HR_Shared`) and
      creates MC-06 as an 8th finding. Optional: this step was **not exercised in
      the verified pass** (A73, A93), which cleared 7 findings; skip it and expect
      7 findings below.
- [ ] **STEP 2 — Before-pass.** Run a fresh discover → enumerate → perms →
      verify pass into a new run directory (`runs/<p7>-before/`; run `eval` and
      `report` on that run if you want the human-readable finding list). It must
      report **8 findings** (the 7 original findings plus MC-06) if STEP 1 was run,
      or **7 findings** if it was not (the verified pass).
- [ ] **STEP 3 — Apply `remediation.ps1` on fs01.** All 8 entries should log
      `[ok]` or `[skip]`; a failure is logged `[error]` and the script still
      attempts the remaining findings, then throws an aggregate error at the
      end unless `-ContinueOnError` is supplied.
- [ ] **STEP 4 — After-pass.** Run a fresh pipeline pass (plus `eval`/`report`
      if desired) into `runs/<p7>-after/`. It must report **0 findings across
      evaluable entries**. The verified pass is 0/7 verified-cleared with MC-06 not
      evaluable per A73; 0/8 is only claimable if STEP 1 was run and MC-06 was a
      finding in the before-pass.
- [ ] **STEP 5 — Re-apply `remediation.ps1` on fs01.** This is the idempotency
      check: every operation must log `[skip]` and the script must finish clean.
- [ ] **STEP 6 — Idempotent-pass.** Run a fresh pipeline pass (plus
      `eval`/`report` if desired) into `runs/<p7>-idempotent/`. It must still
      report **0 findings**.
- [ ] **STEP 7 — Diff.** Run `python main.py remediate diff --before-run
      runs/<p7>-before --after-run runs/<p7>-after --idempotent-run
      runs/<p7>-idempotent`. Expect `before = 8`, `after = 0`,
      `idempotent = 0`, `success: true`.

## 1. Command

```bash
# Generate scripts only (default; no changes anywhere)
python main.py remediate \
  --report runs/20261213T045429047861Z/report/report.json \
  --out-dir runs/20261213T045429047861Z-p7/remediate

# Compare pre-remediation, post-remediation and second-apply verify passes
python main.py remediate diff \
  --before-run runs/20261213T045429047861Z-p7-before \
  --after-run runs/20261213T045429047861Z-p7-after \
  --idempotent-run runs/20261213T045429047861Z-p7-idempotent
```

Without `--report`, the latest `runs/*/report/report.json` is used and the
default output directory is `runs/<report-run>-p7/remediate`. `remediate diff`
computes A70 Line A / Line B directly from each pass's `perms/effective.json`,
`verify/observations.jsonl` and raw `enumeration/ntfs_acl.json`; it does **not**
invoke the Phase 5 `eval` command.

## 2. Bundle layout

| File | Role |
|---|---|
| `remediation.ps1` | Executable apply script for `fs01` (PowerShell 5.1+, RSAT ActiveDirectory). Snapshots first, is idempotent, verifies its own final state |
| `remediation.sh` | **Advisory template only** — labelled `template only, no confirmed lnx01 finding exists (A48 deferred)`; never auto-applied to `lnx01`/`mfp01` |
| `remediation.json` | Deterministic plan: target, source report, per-finding commands, `not_generated` entries, counts, script SHA256 hashes, snapshot/rollback references |
| `remediation-rollback.ps1` | Restores pre-change state from `snapshots/pre/`; `-IncludeRebuild` restores `snapshots/pre-rebuild/` |
| `remediation-rollback.sh` | Advisory rollback template for the deferred Linux side (no changes applied) |
| `remediate-mc06-rebuild.ps1` | MC-06 rebuild pre-step (exact R4 commands, local RSAT, snapshots to `snapshots/pre-rebuild/`) |
| `snapshots/pre/` | Populated on `fs01` by `remediation.ps1` before the first change; `snapshot-plan.json` lists expected files |
| `manifest.json` | Orchestration record: source report, target, script hashes, commands, pass IDs/counts, snapshot/rollback paths, diff result |

`remediation.sh` and `remediation-rollback.sh` are intentionally non-mutating
templates. Printer ACL commands are not generated because MC-10/MC-11 are
evidence gaps (A39/A48).

## 3. Credentials and operator model

* Target host: `fs01` (`fs01.corp.local`), run locally as local Administrator
  with RSAT ActiveDirectory PowerShell.
* AD operations use `CORP\it.admin`. Every PowerShell script accepts
  `-AdminUser` and `-AdminPassword`; if no password is passed it reads
  `$env:SORP_CRED_IT_ADMIN_PASSWORD` and falls back to
  `Read-Host -AsSecureString`. No password is ever embedded in a generated
  file.
* `-WhatIf` previews changes. `-SkipVerify` skips the script's own post-apply
  state check (the authoritative proof remains the before/after SORP verify
  runs). `-ContinueOnError` attempts every finding and suppresses the final
  aggregate throw for operator retry after a partial failure.
* NTFS ACE removal uses the .NET ACL API (`Get-Acl`,
  `SecurityIdentifier` comparison, `RemoveAccessRule`, `Set-Acl`) rather than
  `icacls /remove:g`; this handles orphan SIDs without LSA name resolution.
  The SID is resolved from the source run's `enumeration/identities.json` and
  ACL artifacts rather than hardcoded. Before each removal the script checks
  the ACE via `Get-Acl` and prints `[skip]` if it is already absent. SID-based
  `icacls /grant` still uses the `*SID` form.

## 4. Confirmed findings → recipes

Only the 7 confirmed Phase 6 findings receive executable commands, plus the
MC-06 pre-step/post-rebuild remediation. MC-01 and MC-02 are latent findings
and still receive executable ACL removals.

| MC | Commands (intent) |
|---|---|
| MC-01 | Revoke `Everyone` and `Authenticated Users` from `HR_Shared` share; grant `CORP\GG_HR_Staff` Change and `CORP\Domain Admins` Full |
| MC-02 | `Remove-SorpNtfsAce` via `Set-Acl` + `SecurityIdentifier` for `S-1-5-11` on `C:\Shares\Finance` (Authenticated Users) |
| MC-03 | `Remove-SorpNtfsAce` via `Set-Acl` + `SecurityIdentifier` for `GG_Sales_EMEA` on `C:\Shares\Sales\Q4`; keep `/inheritance:r` protected |
| MC-04 | Remove orphan SID `*S-1-5-21-1664528473-1905383713-4079965525-1116` from `C:\Shares\IT`; remove `consultant` from `GG_IT_Admins` |
| MC-05 | Revoke `Everyone` from `Public` share + NTFS; grant staff subjects Read/`(OI)(CI)RX` and `it.admin` Full/`(OI)(CI)F` |
| MC-06 | Post-rebuild: remove `GG_Sales_Staff` from `DL_HR_Managers`; keep the `DL_HR_Managers` ACE |
| MC-09 | Revoke `Authenticated Users` from `Sales_Shared`; grant `CORP\GG_Sales_Staff` Change and `CORP\Domain Admins` Full; remove `hr.user` from `GG_Sales_Staff` if present |
| MC-16 | Revoke `Authenticated Users` from `IT_Admin` share |

`not_generated` entries in `remediation.json`:

* MC-07, MC-10–MC-15 and MC-08 (hardening-only): `evidence gap — no confirmed finding`.
* D-NFS-01, D-NFS-02: `deferred per A2`.

### Recipe subtleties

* **MC-03 (Q4 inheritance):** Q4's ACL is already protected. Re-enabling
  inheritance from `Sales_Shared` would re-grant `GG_Sales_Staff` Modify and
  keep `sales.user` in violation, because the policy models Q4 as IT-only.
  The recipe removes `GG_Sales_EMEA` and explicitly keeps inheritance
  protected.
* **MC-05 (Public subjects):** `GG_AllStaff` is not present in the real
  identity artifact, so Public is granted to the policy subjects explicitly
  rather than to an unresolved group.
* **MC-09 (identity drift):** the share over-grant alone leaves `hr.user` in
  `GG_Sales_Staff` (directly or through the pre-rebuild nesting). The recipe
  revokes the share ACE and removes `hr.user` from `GG_Sales_Staff` when
  present, clearing both causes.

## 5. MC-06 rebuild pre-step (A84 / R4)

MC-06 cannot be scored on the real lab build until the documented B.2
misconfiguration is restored (A73). Before the before-pass, run locally on
`fs01`:

```powershell
.\remediate-mc06-rebuild.ps1
```

It runs the exact R4 commands (after capturing `snapshots/pre-rebuild/`):

```powershell
Remove-ADGroupMember -Identity GG_Sales_Staff -Members DL_HR_Managers
Add-ADGroupMember -Identity DL_HR_Managers -Members GG_Sales_Staff
icacls "C:\Shares\HR" /grant "CORP\DL_HR_Managers:(OI)(CI)M"
```

After this pre-step MC-06 would be an 8th confirmed finding in the before-pass
(not exercised in the verified pass, A73/A93).
`remediation.ps1` then performs the actual MC-06 remediation (removing
`GG_Sales_Staff` from `DL_HR_Managers`) as part of the same apply run. The
rebuild is a pre-step, not the remediation target itself.

## 6. Snapshots and rollback (A86 / R6)

`remediation.ps1` writes, before the first change:

* `ntfs-<slug>.acl` (`icacls /save /t /c`) and `ntfs-<slug>.acl.xml`
  (`Get-Acl | Export-Clixml`) for `HR`, `Finance`, `Sales`, `Sales\Q4`, `IT`,
  `Public`;
* `share-<name>.csv` (`Get-SmbShareAccess | Export-Csv`) and
  `share-<name>.xml` (`Get-SmbShare | Export-Clixml`) for every share;
* `ad-<group>.csv` (`Get-ADGroupMember | Export-Csv`) for `DL_HR_Managers`,
  `GG_Sales_Staff`, `GG_IT_Admins`;
* a `snapshot.json` marker.

`remediation-rollback.ps1` restores NTFS ACLs from both the `icacls /save`
file (recursive `/restore`, best effort) and the exact `Get-Acl | Export-Clixml`
snapshot via `Set-Acl` (authoritative for the resource root), restores share
ACLs by revoking current entries and re-granting from the CSV, and reconciles
AD memberships against the CSV. After the pre-remediation restore it prints
`icacls C:\Shares\Finance` and verifies that the `Authenticated Users`
(`S-1-5-11`) ACE is present (`[ok] verified ...`), which is the expected state
when rolling back the partial first apply from the bug report.
`-IncludeRebuild` switches the snapshot directory to `snapshots/pre-rebuild/`
so the original pre-rebuild group direction and HR ACL can be restored.
Rollback refuses to run if no `snapshot.json` exists.

## 7. Apply and idempotency procedure (A87 / R3–R5)

1. Confirm `fs01` is online/reachable and record the time (landing evidence).
2. Run `remediate-mc06-rebuild.ps1` locally on `fs01`.
3. Run a fresh SORP pass into `runs/<p7>-before/` (enumerate → perms → verify).
4. Run `remediation.ps1` locally on `fs01` (first apply).
5. Run a fresh SORP pass into `runs/<p7>-after/`.
6. Run `remediation.ps1` again (second apply): every step should log `[skip]`
   and the script should finish clean.
7. Run a fresh SORP pass into `runs/<p7>-idempotent/`.
8. Run `python main.py remediate diff --before-run ... --after-run ...
   --idempotent-run ...`. Success requires 0 findings across the evaluable
   entries that were findings before (0/8 only if the MC-06 rebuild was run and
   MC-06 was a before-pass finding; the verified pass is 0/7, MC-06 not evaluable
   per A73), `after` and `idempotent` both at
   `line_a_count == 0`, `line_b_count == 0`, and `success: true` in
   `diff.json` / `manifest.json`.

The second apply must be a no-op; both post-apply passes must remain clean.
An optional rollback drill restores `snapshots/pre/` (or `-IncludeRebuild`
for `snapshots/pre-rebuild/`) and re-verifies the before state.
