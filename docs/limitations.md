# SORP — Consolidated Limitations Register

This is the curated limitations view for the final report and viva. It covers the
limitations that affect interpretation of the results, the known platform gaps, and
the issues that were found and closed during delivery. It is deliberately shorter than
the full decision log: see [`docs/assumptions.md`](assumptions.md) for the complete
A1–A94 register.

| ID | One-line description | Category | Status | Workaround or future work |
|---|---|---|---|---|
| A39 | Printer queue ACLs cannot be read with impacket 0.13.1 (`rprn` exposes `hRpcOpenPrinter` but no structured `hRpcGetPrinter`), so MC-10 is an explicit evidence gap rather than a pass or fail. | Platform | Open | Record `acl_status="unavailable"` and keep MC-10 `not_verifiable`; future work is a newer impacket build or a read-only spooler security-descriptor reader. |
| A48 | `lnx01` Samba/POSIX ACL evidence has not been captured from the real host, so every `lnx01.*` verification row is `not_verifiable` with reason `deferred_a48`. | Platform | Open | Keep `lnx01` rows in the matrix but outside the rate; future work is a real `lnx01` Samba/CUPS capture and calibration diff before enabling those rows. |
| A51 | MC-07 is a configuration-state finding (guest enabled / `RestrictNullSessAccess=0`), not an access-probe finding, because Windows Server 2022 blocks anonymous SMB2/3 tree connects by default. | Platform | Accepted (documented Windows behaviour) | Detect via configuration-state queries and report MC-07 outside the access denominator; do not treat the missing tree connect as a false negative. |
| A51-baseline | The baseline's 0/8 result depends on Windows Server 2022's default of blocking anonymous SMB2/3 tree connects even with `RestrictAnonymous=0`. The baseline can assert anonymous READ/WRITE on catalogued shares, but on this lab it never observes such a claim because the platform blocks the session. On a platform without that default, the baseline would likely score higher. | Platform | Accepted (documented Windows behaviour; result is observation-based) | Report 0/8 as "capable but blocked" (A71, A51); a lab with null sessions permitted would be needed to measure the baseline's upper bound. |
| A90 | Phase 7 `icacls /remove:g` failed on orphan SIDs (exit 1332), so NTFS ACE removal was hardened to use the .NET ACL API with SID comparison, `[skip]` checks, aggregate error handling and Clixml rollback. | Platform | Fixed (hardening in place) | Generated scripts now use `Remove-SorpNtfsAce` / `Set-Acl` and `Test-SorpNtfsAce`; keep the `*SID` grant form and Clixml snapshot fallback for future bundles. |
| A67 | `BUILTIN\Users` (`S-1-5-32-545`) is auto-applied to every authenticated policy subject because real AD applies it at SID filtering rather than exposing an `objectSid` membership edge. | Design | Accepted (verified against real `fs01` ACLs) | Keep the auto-application visible in the reason chain (`well_known_universal`); revisit only if the identity-enumeration model changes. |
| A70 | Detection is access-based, not `match`-based: Line A counts observed `allow` outside policy and Line B adds masked ACL over-grants; `match == false` is only a calculator-vs-verifier consistency metric. | Design | Accepted (frozen evaluation rule) | Report Line A and Line B separately, label identity-caused hits and expose `fault_verified`; future work can improve principal attribution without changing the access-based rule. |
| A81 | Catalog severity band and CVSS 3.1 base score answer different questions and intentionally diverge (for example MC-02 is catalog Critical but CVSS 3.1 masked-latent 3.1; MC-04 is Medium but CVSS 8.1). | Design | Accepted (documentation-only exception) | Show both views side by side on every card and explain the distinction in `docs/severity_model.md` §5.5; do not reconcile them without a rubric change. |
| A94 | `report --open` is an opt-in convenience that calls `webbrowser.open` on the generated `report.html`; off by default, no change to the offline report path or the kill-switch posture. | Design | Accepted (opt-in UX, covered by one CLI regression test) | None required; keep it off by default so report generation stays a pure artifact read. |
| A72 | Time-to-find is phase-level only in this artifact set because per-observation start/end timestamps are absent; per-MC TTF is marked "not derivable". | Measurement | Open | State the phase-level values and their granularity rather than fabricating per-MC numbers; future runs use `eval --run-baseline` per-tool timestamps and richer observation timing. |
| A73 | MC-06 was not evaluable in the Phase 5 lab build because the real AD group direction and HR ACE contradicted the documented B.2 build (`hr.user` was in `GG_Sales_Staff`, no `DL_HR_Managers` ACE on `HR_Shared`). | Measurement | Open — pre-step documented, not exercised in the verified pass (A93) | `remediate-mc06-rebuild.ps1` is the documented pre-step that would make MC-06 an 8th finding; it was not run in the verified 7→0 pass; future rebuilds must verify the documented B.2 state before scoring. |
| A75 | MC-08 is a hardening drift, not a detection: real `fs01` requires SMB signing while the catalog documents "enabled but not required", so SORP reports "not reproduced". | Measurement | Accepted (hardening row outside denominator) | Keep MC-08 as a standalone hardening row outside the 15-entry access denominator and record the real signing state; re-catalog only if the lab baseline changes. |
| A91 | PowerShell section headings containing apostrophes (`Q4's`, `consultant's`) could terminate a single-quoted string and swallow following `Invoke-SorpOperation` lines. | Fixed | Fixed (2026-12-17) | `Write-Host` headings now go through `_ps_quote`, doubling apostrophes; generated-script tests cover the quoting path. |
| A92 | PowerShell parses `$Path:` as a drive-qualified variable, which caused a parser error in the `Remove-SorpNtfsAce` error path. | Fixed | Fixed (2026-12-18) | Error text uses `${Path}:`; generated apply, rollback and MC-06 scripts are scanned for undelimited `$var:` references and optionally parsed with `pwsh` without execution. |
| A80 | PDF report output is deferred because WeasyPrint is not available in the project `.venv`; Phase 6 emits self-contained HTML and JSON only. | Deferred | Open (deferred) | Use `report.html` in a browser or the user's HTML-to-PDF tool; future work is installing a renderer (WeasyPrint or headless Chromium) and enabling the PDF stage. |
| A93 | Phase 7 remediation was verified end-to-end on real `fs01`: 7 findings → 0 (**0/7 verified-cleared**; MC-06 not evaluable, A73), idempotent re-apply all `[skip]`, clean control 0, Line A/B 0 against the frozen 8-entry denominator, FP 0, diff `success: true`. | Landing | Verified / closed | No workaround required; retain the before/after/idempotent runs and `diff.json` as landing evidence, and re-run the same sequence after any lab rebuild. |

## Category count

| Category | Entries | Count |
|---|---|---:|
| Platform | A39, A48, A51, A51-baseline, A90 | 5 |
| Design | A67, A70, A81, A94 | 4 |
| Measurement | A72, A73, A75 | 3 |
| Fixed | A91, A92 | 2 |
| Deferred | A80 | 1 |
| Landing | A93 | 1 |
| **Total curated entries** | | **16** |

For the complete assumption and decision record — including the historical numbering
gaps and every gate decision — see [`docs/assumptions.md`](assumptions.md), the full
A1–A94 register (A94 is the Phase 8 `report --open` flag).

## MC-06 in the verified remediation pass

MC-06 was not evaluable in the verified remediation pass. The lab AD group direction
was inverted versus the documentation (A73), so the MC-06 leak could not be exercised;
the `remediate-mc06-rebuild.ps1` pre-step is documented (A84) but was not run in the
verified pass. The 7→0 remediation claim is therefore **0/7 verified-cleared**, not a
verified 0/8. `diff.json` records this as `mc06_evaluable: true` (policy capability)
with `mc06_cleared: false` (not a finding in the before pass).
