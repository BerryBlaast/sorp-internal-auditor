# SORP — Viva Questions and Answers

Every answer is grounded in a recorded assumption (`docs/assumptions.md`) or an
artifact path in this repository. The numbers refer to the real run
`runs/20261213T045429047861Z/` and the Phase 7 verification passes unless stated
otherwise.

## 1. Framing and scope

### Q1. Give the one-sentence contribution of SORP.

SORP is an identity-aware, policy-driven access-verification framework that turns
authenticated SMB/NTFS ACL evidence into per-subject effective permissions and then
probes the live server as each subject, so it detects over-grants that
unauthenticated SMB enumeration misses — including ACL faults masked by the
share∩NTFS intersection. See `docs/scope.md` §1, `docs/experiment.md` §1,
`docs/perms.md` §6, and A70.

### Q2. Why is SORP a CLI and not a GUI?

The project is a reproducible assessment pipeline whose evidence standard is
artifact-first and scriptable: every phase writes deterministic files under
`runs/<run_id>/`, and the CLI is the single entry point for all phases (`main.py`;
`docs/scope.md` §7; A3). A GUI would add a second stateful surface without changing
the research result. Phase 8 adds only an opt-in `report --open` convenience that
calls `webbrowser.open` on the generated HTML after the files are written; it is off
by default and changes no other behaviour (A94, `tests/test_report_builder.py`).

### Q3. What is the research question and the preliminary answer?

The question is whether identity-aware authenticated access verification detects
permission violations more effectively than unauthenticated network/SMB enumeration,
using detection rate, false-positive rate and time-to-find
(`docs/experiment.md` opening; `docs/evaluation_matrix.md`). On the real
`SORP-LAB-2026` run, SORP reports 5/8 Line A access violations and 7/8 Line B
latent over-grants, with 0 false positives on the clean control; the primary
baseline is 0/8 with 0 false positives. The baseline is capable of asserting
anonymous READ/WRITE on catalogued shares; it scores 0/8 because Windows Server 2022
blocks anonymous access (A51), not because it cannot make claims
(`docs/evaluation_matrix.md` Headline;
`runs/20261213T045429047861Z/eval/comparison.json`; A70, A71).

### Q4. What is inside and outside the lab-only, no-exploitation boundary?

Only the isolated `10.10.20.0/24` lab defined in `docs/scope.md` §2 and
`docs/lab_topology.md` may be touched. Out of scope are the internet/campus
network, exploitation, privilege escalation, password attacks, credential dumping,
pass-the-hash/relay/coercion, denial of service, bulk writes/printing, and reading
real personal or financial data (`docs/scope.md` §4). Phase 1 discovery is
AST-audited to contain no authentication API (A29,
`tests/test_no_auth_in_discovery.py`); printer probes are read-only and never submit
a job or driver operation (BQ3, `docs/verify.md` §4); verification writes/deletes
only its own canaries under `_sorp_sandbox/verify_write_test/` (BQ4,
`docs/verify.md` §5); and Phase 7 only generates scripts for a human operator —
there is no `--apply` or remote execution (A82,
`docs/remediation_template.md` opening).

### Q5. Why is NFS deferred and how does that affect scoring?

NFS is documented but deferred (`NAS01` is powered off during scored runs) so the
research question stays comparable across the live SMB/Windows/Samba lab (A4,
`docs/lab_topology.md` §1; `docs/assumptions.md` A4). The two NFS catalog entries
`D-NFS-01` and `D-NFS-02` are `status: deferred`, never built or probed, and must
never be counted as false negatives (A25, `docs/misconfig_catalog.md`).

## 2. Method and implementation

### Q6. How does SORP calculate effective permission?

It combines share-level and NTFS/path-level ACLs, per subject, using the
transitively expanded group SIDs from Phase 2 (`docs/perms.md` §1–§2;
`sorp/perms/calculator.py`). For each layer it unions matching allow operations,
subtracts matching deny operations, then intersects the two layers:
`effective = (share_allow − share_deny) ∩ (ntfs_allow − ntfs_deny)`. Composite
masks are decomposed into `list/read/write/delete/manage` operations, inherited ACEs
are all authoritative (A45), and every result carries a non-empty reason chain
(`docs/perms.md` §5–§7). Resource-to-ACL path disambiguation is explicit and emits
`ambiguous_share` instead of guessing (A43, `docs/perms.md` §3).

### Q7. How does deny-wins work in the calculator?

For each layer, SORP unions all matching allow operations and all matching deny
operations independently of ACE order, then subtracts the deny set from the allow
set; a deny for one operation does not remove unrelated allows (`docs/perms.md` §6
R1). The tests include order-swapped deny/allow cases in
`tests/test_perms_calculator.py`. This is the frozen rule from the Phase 3 gate
(`docs/perms.md` §6; A45 for the related inheritance decision).

### Q8. Why do you auto-apply `BUILTIN\Users` to authenticated subjects?

Because real AD does not expose the implicit `Domain Users → BUILTIN\Users`
membership through `objectSid` `memberOf` edges; Windows applies it at SID
filtering. The original Phase 3 assumption excluded it, but calibration against
real `fs01` ACLs showed that auto-application is the correct model, and the
application is visible in the reason chain as `well_known_universal` (A67,
`docs/perms.md` §4; `sorp/perms/resolve.py`). The fix is covered by the permission
tests and the real-ACL verification path.

### Q9. How is SORP different from `smbmap` / `enum4linux-ng`?

The baseline tools enumerate what an anonymous, null-session or authenticated admin
session can list: in the real capture the anonymous/null `smbmap` runs see zero
shares ("Access denied"), while the authenticated `it.admin` inventory sees 11
shares as READ,WRITE — that is admin capability, not a violation claim (A71,
`docs/experiment.md` §3.1, §4.3; `runs/sorp-baseline-20261213/`). The baseline *can*
assert violations: an anonymous or null-session `smbmap` READ/WRITE on a catalogued
policy share (not system shares, not the clean control) is scored as a claim mapped
to that share's catalog ids, and it is a TP or FP against the catalog, never against
SORP's own output (`tests/test_eval_baseline.py`, `tests/test_eval_compare.py`).
On the real capture it scores 0/8 because Windows Server 2022 blocks anonymous SMB2/3
tree connects (A51) — a real capability gap, not a scoring artifact. SORP instead
computes per-subject effective permissions from policy and raw ACLs, then verifies
each subject with its own credential, so it can score masked share-layer or
NTFS-layer over-grants that never appear as an effective allow for the baseline
(A70, `docs/experiment.md` §4.1–§4.4; `docs/evaluation_matrix.md`).

### Q10. What is the difference between Line A and Line B, and why is `match` not the detection rule?

Line A is the access-based headline: a `(subject, resource, op)` observed as
`allow` while `config/policy.yaml` grants no such operation. Line B adds latent ACL
over-grants that grant rights outside policy even when the share∩NTFS intersection
masks them; this is how MC-01 and MC-02 are scored and how the raw orphan ACE in
MC-04 is surfaced (A70, `docs/experiment.md` §4.1; `docs/evaluation_matrix.md`).
`match == false` is only a calculator-vs-verifier consistency metric because Phase
4 derives `expected` from the Phase 3 calculation; the real run has 168 matches
and 0 mismatches, and `match == false` is never used as a detection rule (A70,
`docs/experiment.md` §4.1).

### Q11. Why is the denominator 8/15 and not 15/15 or 8/18?

The catalog has 18 entries: 16 live and 2 deferred NFS entries. Of the 16 live
entries, MC-08 is hardening-only and outside the access denominator, leaving the
frozen 15-entry live access population (A25, `docs/misconfig_catalog.md`). Of those
15, only 8 are probe-measurable in this artifact set: MC-01, MC-02, MC-03, MC-04,
MC-05, MC-06, MC-09 and MC-16. The other 7 remain in the matrix but not in the rate:
MC-07 is config-only (A51), MC-10 is an A39 printer-ACL gap, MC-11 is not modelled
by the ACL calculator, and MC-12–MC-15 are deferred under A48 (`docs/experiment.md`
§4.2; `docs/evaluation_matrix.md`). MC-06 is probe-measurable in principle but was
not evaluable in the Phase 5 lab build (A73), so the scored snapshot is 8/15 with
MC-06 explicitly labelled.

### Q12. What happens if `policy.yaml` is wrong?

`config/policy.yaml` is the authoritative intended-access ground truth, so SORP
detects deviations *relative to the policy*; a wrong policy produces a faithful
measurement of the wrong intent, not a hidden correction (A70,
`docs/scope.md` §1, §11; `docs/experiment.md` §4.1). The policy is schema-validated
by `config/policy.schema.json`, is deliberately not modified after the Phase 3
freeze without a catalog delta note (`docs/scope.md` §12), and stores no subject
SIDs — SIDs are enumeration evidence, so policy joins subjects by `id` (A59,
`config/policy.yaml`). Known intent subtleties are recorded explicitly, for example
`fs01.public` intended access is `list,read` (A28). If the lab contract changes,
the correct fix is a reviewed policy/catalog change, not a post-hoc edit to scored
results.

### Q13. Which environments or lab steps need modification, and which do not?

The real lab had to be reconciled with the recorded build before scoring: the
placeholder `sorp.lab` / separate `dc01` model was corrected to the real
`corp.local` domain and consolidated `fs01` DC/file/print server (A60–A62), real
user/group RIDs and the real domain SID were captured from `fs01` and fixtures were
regenerated (A55–A59), and the `svc_ldap` DN was corrected to
`CN=svc_ldap,CN=Users,DC=corp,DC=local` (A58). The lab build must pre-provision
read canaries and the `_sorp_sandbox/verify_write_test/` write sandbox under each
resource path (BQ4, `docs/lab_topology.md` B.10). For Phase 7, MC-06 requires the
documented `remediate-mc06-rebuild.ps1` pre-step to restore the B.2 misconfiguration
so it can become an 8th finding; the pre-step was not exercised in the verified
7→0 pass (A73, A84,
`docs/remediation_template.md` §5). No production host is modified, `lnx01` remains
unmodified/deferred under A48, and generated remediation is operator-applied only
(A82, A85).

### Q14. How was real-AD calibration performed and what did it prove?

Calibration captures real `fs01` nmap XML, NTFS DACLs, SMB signing and printer
security descriptors, parses them with the same code as the assessment, and diffs
them against fixtures (`docs/verify.md` §6; `sorp/verify/calibrate.py`). After the
A49 fixture regeneration, the calibration matched `nmap_hosts`, `ntfs_acl`,
`signing` and `printer_sd`; `samba_acl` remained `structural_expected` under A48
(A57, A55–A56). Follow-up cleanups verified real user RIDs (A59), corrected the
domain/DC model (A60–A62), corrected the status message (A63), and fixed
LDAP `memberOf` DN→SID translation plus transitive closure (A68) and
`BUILTIN\Users` application (A67). The offline capture→parse→diff→report path is
tested in `tests/test_verify_calibrate.py`; real calibration artifacts are under
`runs/calibration-*`.

## 3. Evidence, bugs and remediation

### Q15. What were the Phase 7 operator bugs and how were they fixed?

Real `fs01` operator testing exposed three bugs: A90 — `icacls /remove:g` failed on
orphan SIDs (exit 1332), so NTFS ACE removal was changed to the .NET ACL API with
`SecurityIdentifier` comparison, `RemoveAccessRule`/`Set-Acl`, `[skip]` detection
and Clixml rollback; A91 — apostrophes in `Write-Host` headings could terminate a
single-quoted PowerShell string and swallow following `Invoke-SorpOperation` lines,
fixed by `_ps_quote` escaping; A92 — `$Path:` was parsed as a drive-qualified
variable, fixed by brace-delimiting `${Path}:` and scanning generated scripts for
undelimited `$var:` references (A90–A92,
`docs/remediation_template.md` §3–§4; `docs/assumptions.md`). The fixes are in the
git history: `1eec1d2`, `18ae6b6`, `ffdef0e`, with final verification recorded in
A93 (`7c6e923`).

### Q16. What is the accurate bug-fix narrative for the project?

The accurate narrative is the recorded calibration and operator-testing trail, not
an undocumented bug count. Phase 4 calibration fixes addressed port-139 signing
provenance (A38), sales path/ACL disambiguation (A43), identity-fixture
completeness (A47), Samba calibration deferral (A48), real `fs01` fixture/SID
regeneration (A55–A59), stale verify status (A63), `BUILTIN\Users` auto-application
(A67) and LDAP `memberOf`/transitive closure (A68). Phase 7 operator testing on
real `fs01` found and fixed A90–A92, followed by the A93 7→0→0 verification
(`docs/assumptions.md`; `docs/remediation_template.md`; git commits `1eec1d2`,
`18ae6b6`, `ffdef0e`, `7c6e923`; `tests/test_regression_fixes.py`).

### Q17. Why was MC-06 not evaluable in Phase 5, and what changed in Phase 7?

The documented B.2 build says `DL_HR_Managers ⊃ GG_Sales_Staff` with an ACE naming
`DL_HR_Managers` on `HR_Shared`. The real Phase 5 artifact was inverted:
`hr.user` was inside `GG_Sales_Staff` (an HR→Sales leak), `sales.user` was not in
`DL_HR_Managers`, and `HR_Shared` had no `DL_HR_Managers` ACE, so MC-06 was
reported "not evaluable — lab artifact contradicts documented build" (A73,
`docs/evaluation_matrix.md` MC-06 row). Phase 7 added the documented
`remediate-mc06-rebuild.ps1` pre-step to restore B.2, but that pre-step was **not
exercised in the verified pass**: the verified Phase 7 result is **7 findings → 0**
(MC-01, MC-02, MC-03, MC-04, MC-05, MC-09, MC-16), i.e. **0/7 verified-cleared**.
MC-06 was never a finding in the before pass (`diff.json`: `before_finding_count: 7`,
`mc06_cleared: false`), so it is flagged not-evaluable per A73 and is not claimed as
cleared. The "0/8" printed by `eval` is against the frozen 8-entry denominator, one
member of which (MC-06) is not evaluable (A73, A84, A93,
`docs/remediation_template.md` §5; `runs/20261213T045429047861Z-p7/remediate/diff.json`).

### Q18. What does Phase 7 remediation do, and how do you know it worked?

`python main.py remediate` generates an operator-applied bundle from
`report.json` and `policy.yaml`: executable commands for the 7 confirmed findings
plus the MC-06 pre-step/post-rebuild, `not_generated` entries for evidence gaps and
deferred NFS, snapshot-based rollback, and no `--apply`/remote transport (A82–A86,
`docs/remediation_template.md` §1–§4, §6). `remediate diff` computes A70 Line A /
Line B directly from before/after/idempotent artifacts without calling `eval`
(A87). On real `fs01`, the Phase 7 result was 7 findings → 0, idempotent re-apply
all `[skip]`, clean control 0, Line A 0 and Line B 0 against the frozen 8-entry
denominator (0/7 verified-cleared; MC-06 not evaluable, A73), FP 0, allow 84→48 and
deny 84→120, diff `success: true` (A93,
`runs/20261213T045429047861Z-p7/remediate/diff.json`;
`runs/20261213T045429047861Z-p7-after/report/report.html`).

### Q19. What is the security model for credentials, kill switch and generated scripts?

Credentials exist only in the operator environment as
`SORP_CRED_<SUBJECT>_PASSWORD` values and are never written to code, YAML, INI,
git, artifacts or logs; `.env.example` carries names/placeholders only (A17, A40,
A52, `docs/scope.md` §8, `.env.example`). `svc_ldap` is a read-only bind account,
`it.admin` is a test subject, and each verification subject uses its own credential
(BQ1, `docs/verify.md` §4). `SORP_KILL_SWITCH=0` is required exactly — any other
value aborts before sockets open for `discover`, `enumerate`, `verify` and live
`--run-baseline`; offline artifact commands (`perms`, `eval`, `report`, `remediate`)
do not require it (A44, A76, `sorp/runtime.py`, `docs/scope.md` §6; A94 preserves
this for `report`). Phase 7 scripts accept `-AdminUser`/`-AdminPassword` or read
`$env:SORP_CRED_IT_ADMIN_PASSWORD` with a `Read-Host` fallback and embed no password
(A82, `docs/remediation_template.md` §3).

### Q20. How do you prevent false positives and what is the clean-control result?

Detection is based on observed effective access outside policy, not on every
readable share: `match == false` is never a finding rule (A70), the baseline is
scored only on violations it asserts (including anonymous READ/WRITE on catalogued
shares) rather than on `it.admin`'s admin capability (A71), and the clean control `fs01.engagement` is within policy for all 7 subjects
and generates 0 finding cards with `risk_score = 0` (A79,
`docs/severity_model.md` §2; `docs/evaluation_matrix.md` Headline). The real report
confirms `control: fs01.engagement findings=0 risk_score=0` and 0/1 SORP false
positives (`runs/20261213T045429047861Z/report/report.html`;
`runs/20261213T045429047861Z/eval/comparison.json`; A70, A79).

### Q21. Why do the catalog severity band and CVSS 3.1 score disagree, and which one wins?

They answer different questions: the catalog band is the Phase 0 risk-adjusted
rubric (sensitivity × exposure × privilege) and remains the authoritative heading
and sort order, while CVSS 3.1 scores the technical severity of current observed
exposure recorded in the run artifacts (A78, A79, A81). For example MC-02 is catalog
Critical but CVSS 3.1 is 3.1 for a masked latent ACE, while MC-04 is catalog Medium
but CVSS 3.1 is 8.1 for live write/delete exposure; both are shown without
reconciliation and this is documentation-only under A81 (`docs/severity_model.md`
§5.5; `docs/report_template.md` §4).

### Q22. Is SORP reproducible?

Yes: artifacts are UTC, content-hashed and written deterministically, and each phase
is reproducible from on-disk artifacts (`docs/scope.md` §7; A23, A74). The exact
offline replay commands are `python main.py eval --run-dir
runs/20261213T045429047861Z-p7-after --baseline-dir
runs/sorp-baseline-20261213/`, `python main.py report --run-dir
runs/20261213T045429047861Z-p7-after`, and `python main.py remediate diff
--before-run runs/20261213T045429047861Z --after-run
runs/20261213T045429047861Z-p7-after` (`docs/experiment.md` §3.3,
`docs/report_template.md` §1, `docs/remediation_template.md` §1). Report JSON and
HTML are byte-deterministic in `tests/test_report_builder.py`; `remediate diff`
uses A70 directly from each pass's artifacts (A87). The captured-artifact replay
does not re-run discover/enumerate/perms/verify; live Phase 7 verification requires
`fs01` (`docs/demo_script.md`).

## 4. Limitations and delivery

### Q23. What are the key limitations a reader must keep in mind?

The curated register is `docs/limitations.md`: platform gaps A39 (printer ACL
unavailable), A48 (Samba deferred), A51 (MC-07 config-state only) and A90
(hardened after partial failures); design choices A67 (`BUILTIN\Users`
auto-application), A70 (access-based Line A/B) and A81 (CVSS-vs-band);
measurement limits A72 (phase-level TTF), A73 (MC-06 lab drift; not evaluable, rebuild pre-step
not exercised in the verified Phase 7 pass) and A75 (MC-08 hardening not reproduced); fixed A91/A92; deferred A80
(PDF); and landing A93. One lab and one run means the 8-entry rate is descriptive,
not a population estimate (`docs/experiment.md` §6; `docs/limitations.md`).

### Q24. Why is there no PDF report?

WeasyPrint is not available in the project `.venv`, so PDF output is deferred under
A80. Phase 6 emits fully styled, self-contained `report.html` plus deterministic
`report.json`; requesting PDF logs `PDF deferred per A80; HTML emitted` and skips
PDF generation (`docs/report_template.md` §7; `report.html` artifacts under
`runs/20261213T045429047861Z/report/` and
`runs/20261213T045429047861Z-p7-after/report/`). The HTML is sufficient for the
viva or user-side HTML-to-PDF conversion, and the future work is installing a
renderer (A80, `docs/limitations.md`).

### Q25. What is the test and delivery status?

The offline suite lives under `tests/` and runs with `.venv/bin/python -m pytest
-q`; the final Phase 8 run is **332 passed, 1 skipped** (the optional `pwsh`
generated-script parser test). Phase 8 adds the A94
`report --open` regression test in `tests/test_report_builder.py` and the docs
`docs/demo_script.md`, `docs/viva_qa.md`, `docs/limitations.md` and root
`README.md` (`docs/assumptions.md` A94; `README.md`). Phase 7 is closed with A93
and the recorded 7→0→0 evidence (`docs/assumptions.md` A93;
`runs/20261213T045429047861Z-p7/remediate/diff.json`).

### Q26. What did `report --open` change, and does it affect the evidence path?

It is an opt-in UX convenience only: `python main.py report --open` calls
`webbrowser.open` on the generated `report.html` after report generation, is off by
default, and leaves the offline/no-kill-switch report behaviour unchanged (A94,
`main.py`; `tests/test_report_builder.py::test_report_open_flag_opens_html_only_when_requested`).
The report builder still reads artifacts only and writes `report.json` +
`report.html`; no socket, discovery, enumeration, permission calculation or
verification probe is re-run (`docs/report_template.md` opening; A94).
