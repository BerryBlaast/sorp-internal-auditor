# SORP — 8-Minute Demo Script

**Mode: live-first.** Run the live sequence when `fs01` is reachable, credentials are
exported and `nmap` is available. If the live lab is unavailable, switch to the
separately labelled **Captured-artifact replay fallback** below and say so out loud.

> **Replay honesty note:** the replay reads existing files only. It does **not**
> re-run `discover`, `enumerate`, `perms` or `verify`, and it is not evidence of the
> current live host state. Live Phase 7 verification (applying `remediation.ps1` and
> running fresh before/after/idempotent passes) requires `fs01` to be reachable and
> the operator to run the generated PowerShell locally (A82, A89, A93).

## Timing summary

| Segment | Clock | Duration | Live action | Replay fallback |
|---|---:|---:|---|---|
| Setup | 0:00–0:30 | 30 s | Export kill switch + credentials; state scope | Same (no sockets opened) |
| Discover | 0:30–1:00 | 30 s | `python main.py discover` | Show existing `discovery/hosts.json` |
| Enumerate | 1:00–1:45 | 45 s | `python main.py enumerate` | Show existing `enumeration/*.json` |
| Perms | 1:45–2:30 | 45 s | `python main.py perms` | Show existing `perms/effective.json` |
| Verify | 2:30–3:30 | 60 s | `python main.py verify` | Show existing `verify/observations.jsonl` + `summary.json` |
| Eval | 3:30–4:15 | 45 s | `python main.py eval --run-dir "$RUN" --baseline-dir runs/sorp-baseline-20261213/` | `python main.py eval --run-dir runs/20261213T045429047861Z-p7-after --baseline-dir runs/sorp-baseline-20261213/` |
| Report + browser | 4:15–5:15 | 60 s | `python main.py report --run-dir "$RUN" --open` | `python main.py report --run-dir runs/20261213T045429047861Z-p7-after` then open HTML |
| Finding detail | 5:15–6:00 | 45 s | Walk the MC-04 card in `$RUN/report/report.html` | Open captured `runs/20261213T045429047861Z/report/report.html` (7 findings) |
| Remediation + diff | 6:00–7:00 | 60 s | Generate bundle; show operator procedure; replay diff if no `fs01` apply | `python main.py remediate diff --before-run runs/20261213T045429047861Z --after-run runs/20261213T045429047861Z-p7-after` |
| Q&A handoff | 7:00–8:00 | 60 s | Hand off to `docs/viva_qa.md` | Same |

Total: **8:00** (7:00 of demo + 1:00 Q&A handoff).

## Live sequence

### 0:00–0:30 — Setup (30 s)

```bash
export SORP_KILL_SWITCH=0
set -a; source .env; set +a
python --version
```

Speaker notes:

- "SORP is an identity-aware, policy-driven access-verification CLI; it is lab-only
  and never exploits. The kill switch must be exactly `SORP_KILL_SWITCH=0`, and
  credentials come only from the operator environment (`SORP_CRED_<SUBJECT>_PASSWORD`,
  A52; `docs/scope.md` §6, §8)."
- "The lab is the isolated `10.10.20.0/24` environment in `docs/lab_topology.md`;
  `fs01` is the Windows DC/file/print server, `lnx01` is Samba/CUPS (A48 deferred),
  and NFS is deferred (A4)."

### 0:30–1:00 — Discover (30 s)

```bash
python main.py discover
```

Speaker notes:

- "Phase 1 is unauthenticated inventory only; an AST test forbids authentication APIs
  in `sorp/discovery/` (A29; `tests/test_no_auth_in_discovery.py`)."
- "We get host status, open ports, and SMB signing evidence; port 139 is not
  contaminated by host-level SMB2 signing after the A38 parser fix
  (`docs/discovery.md` §6)."

### 1:00–1:45 — Enumerate (45 s)

```bash
python main.py enumerate
```

Speaker notes:

- "Phase 2 authenticates only with lab accounts and reads raw ACLs and identities;
  it does not compute permissions (`docs/enumeration.md` §1–§3)."
- "It expands group membership transitively for nested-group leaks and retains raw
  unresolved SIDs instead of silently dropping them (A68, MC-04;
  `docs/enumeration.md` §5)."
- "Printer queue ACLs are recorded unavailable under A39; that is an explicit gap,
  not a pass."

### 1:45–2:30 — Perms (45 s)

```bash
python main.py perms
```

Speaker notes:

- "Phase 3 is pure stdlib and opens no socket, so it needs no kill switch (A44;
  `docs/perms.md` §1)."
- "Effective permission is `(share_allow − share_deny) ∩ (ntfs_allow − ntfs_deny)`,
  with deny-wins and a reason chain per subject/resource pair (`docs/perms.md` §5–§7)."
- "This is where share-level faults masked by NTFS — MC-01 and MC-02 — become
  visible as latent over-grants (A70)."

### 2:30–3:30 — Verify (60 s)

```bash
python main.py verify
RUN=$(ls -dt runs/*/verify/summary.json | head -1 | cut -d/ -f2)
```

Speaker notes:

- "Phase 4 asks each subject, with its own credential, what the live server actually
  allows; it never reuses `it.admin` as a universal verifier (BQ1;
  `docs/verify.md` §4)."
- "Writes and deletes are restricted to SORP's own canaries under
  `_sorp_sandbox/verify_write_test/`, cleaned in a `finally` block (BQ4;
  `docs/verify.md` §5)."
- "The real run produced 393 observations with 168 matches and 0 mismatches; the
  clean control `fs01.engagement` is within policy (A70, A79;
  `runs/20261213T045429047861Z/verify/summary.json`)."

### 3:30–4:15 — Eval (45 s)

```bash
python main.py eval --run-dir "$RUN" --baseline-dir runs/sorp-baseline-20261213/
```

Speaker notes:

- "Phase 5 is offline: it reads the real SORP artifacts and the real Kali baseline
  capture, and opens no socket (`docs/experiment.md` §3.3)."
- "Line A counts observed allows outside policy; Line B adds masked ACL over-grants;
  `match == false` is only a consistency metric, never a detection rule (A70)."
- "Headline: SORP 5/8 Line A, 7/8 Line B, 3/8 fault-verified, 0 false positives on
  the clean control; baseline primary 0/8 with 0 FP, with the labelled sensitivity
  line 0 TP / 6 FP (A71; `docs/evaluation_matrix.md` Headline)."
- "The denominator is 8 probe-measurable entries out of the frozen 15 live access
  entries; MC-08 is hardening-only, NFS is deferred, and the other 7 are not
  verifiable here (A25, A39, A48, A51, A70)."

### 4:15–5:15 — Report + browser (60 s)

```bash
python main.py report --run-dir "$RUN" --open
```

Speaker notes:

- "Phase 6 renders self-contained `report.html` and deterministic `report.json` from
  artifacts only; it does not re-run any earlier phase (`docs/report_template.md` §1)."
- "`--open` is the A94 UX flag: it calls `webbrowser.open` after the files are
  written, is off by default, and changes nothing else (`main.py`;
  `tests/test_report_builder.py`)."
- "The report shows the research answer, severity bands with the three-axis
  decomposition, CVSS 3.1 alongside the catalog band (A81), the 105-pair
  intended-vs-observed matrix, evidence gaps, limitations and reproducibility
  command (`docs/report_template.md` §3–§8)."
- "PDF is deferred under A80 because WeasyPrint is unavailable; HTML + JSON are the
  deliverables."

### 5:15–6:00 — Finding detail (45 s)

```bash
python -c "import json; r=json.load(open('$RUN/report/report.json')); f=[x for x in r['findings'] if x['mc']=='MC-04'][0]; print(f['severity']['band'], f['cvss']['vector'], [s['id'] for s in f['sub_findings']])"
```

Speaker notes (while pointing at the MC-04 card in the browser):

- "MC-04 is the orphan-SID case: raw SID `…-1116` is retained, not dropped, and the
  card splits access and latent sub-findings with distinct CVSS vectors (A78;
  `docs/evaluation_matrix.md` MC-04 row)."
- "The access hit is labelled identity-contaminated because `consultant` also reaches
  IT through `GG_IT_Admins`; the catalogued orphan ACE is still surfaced as latent,
  and `fault_verified` reports the conservative subset (A70; `docs/experiment.md`
  §5)."
- "Reason chains and evidence references in `perms/effective.json` and
  `verify/observations.jsonl` make each claim auditable (`docs/perms.md` §7;
  `docs/verify.md` §3)."

### 6:00–7:00 — Remediation + diff (60 s)

Live generation (safe; no changes applied):

```bash
python main.py remediate --report "$RUN/report/report.json" --out-dir "$RUN-p7/remediate"
```

If the live `fs01` apply has already been completed, show the operator-produced
passes and run the live diff; otherwise use the captured Phase 7 diff:

```bash
python main.py remediate diff --before-run runs/20261213T045429047861Z --after-run runs/20261213T045429047861Z-p7-after
```

Speaker notes:

- "Phase 7 never applies anything itself: there is no `--apply` and no remote
  transport. The operator runs the generated PowerShell locally on `fs01` with
  snapshots and rollback available (A82, A86; `docs/remediation_template.md` §3, §6)."
- "Live Phase 7 verification needs `fs01` reachable: `remediate-mc06-rebuild.ps1`
  restores the documented B.2 state so MC-06 can become an 8th finding (it was not
  exercised in the captured pass), then `remediation.ps1` is applied and fresh before/after/idempotent passes are run
  (A73, A84, A89)."
- "The captured real result is 7 findings → 0, idempotent re-apply all `[skip]`,
  clean control 0, Line A 0 and Line B 0 (0/7 verified-cleared; MC-06 not evaluable
  per A73), FP 0, allow 84→48, deny 84→120, and
  `success: true` (A93; `runs/20261213T045429047861Z-p7/remediate/diff.json`)."
- "The three operator bugs found on real `fs01` were fixed and recorded: A90
  orphan-SID removal via .NET ACL API, A91 quote-escaped headings, A92
  brace-delimited `${Path}:` (`docs/assumptions.md`; git `1eec1d2`, `18ae6b6`,
  `ffdef0e`)."

### 7:00–8:00 — Q&A handoff (60 s)

No command. Hand off to `docs/viva_qa.md`.

Speaker notes:

- "Summary: 5/8 access violations and 7/8 latent over-grants vs 0/8 for the primary
  baseline, with 0 false positives on the clean control; the denominator is 8/15
  probe-measurable live access entries, and the curated limitations are in
  `docs/limitations.md`."
- "The full decision record is `docs/assumptions.md` (A1–A94); the exact replay
  commands are in the fallback section below; code is tested offline in `tests/`."

## Captured-artifact replay fallback (clearly labelled)

Use this only when the live lab is unavailable. Say: **"This is a captured-artifact
replay, not a live run; it does not re-run discover, enumerate, perms or verify, and
live Phase 7 verification requires `fs01`."**

The three required offline replay commands are:

```bash
python main.py eval --run-dir runs/20261213T045429047861Z-p7-after --baseline-dir runs/sorp-baseline-20261213/
```

```bash
python main.py report --run-dir runs/20261213T045429047861Z-p7-after
```

```bash
python main.py remediate diff --before-run runs/20261213T045429047861Z --after-run runs/20261213T045429047861Z-p7-after
```

Then open the captured HTML artifacts directly:

```bash
xdg-open runs/20261213T045429047861Z-p7-after/report/report.html
xdg-open runs/20261213T045429047861Z/report/report.html
```

Fallback notes:

- `eval` on `20261213T045429047861Z-p7-after` reads the post-remediation artifacts
  and baseline capture only; it does not run discovery, enumeration, `perms` or
  `verify` (A87, `docs/experiment.md` §3.3).
- `report` on `20261213T045429047861Z-p7-after` shows the post-remediation result
  (0 findings); the original `runs/20261213T045429047861Z/report/report.html` has
  the 7-finding pre-remediation cards for the finding-detail segment (A93).
- `remediate diff` computes A70 Line A / Line B directly from the before/after
  artifacts without invoking Phase 5 `eval` (A87).
- If the live `report` segment is shown but no browser is installed, use the exact
  replay report command above and open the HTML manually; `--open` is optional and
  off by default (A94).
