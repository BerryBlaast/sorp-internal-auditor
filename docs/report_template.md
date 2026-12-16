# SORP — Phase 6 Report Template

Phase 6 turns the real Phase 1–5 artifacts of a run into a self-contained
assessment report: deterministic `report.json` and browser-loadable
`report.html`. No discovery, enumeration, permission calculation or
verification probe is re-run; the builder only reads on-disk artifacts.

## 1. Command and output location

Exact reproducibility command (from the repository root):

```bash
python main.py report --run-dir runs/20261213T045429047861Z
```

Outputs:

```
runs/20261213T045429047861Z/report/report.json
runs/20261213T045429047861Z/report/report.html
```

Equivalent invocation with the project virtualenv:
`.venv/bin/python main.py report --run-dir runs/20261213T045429047861Z`.
The command needs `config/lab.ini` + `config/policy.yaml` + the frozen catalog
`docs/misconfig_catalog.md`, and the run directory must contain
`eval/comparison.json`, `perms/effective.json` and `verify/observations.jsonl`.
It opens no socket and does not require `SORP_KILL_SWITCH`.

Optional flags: `--catalog <path>` (default `docs/misconfig_catalog.md`) and
`--out-dir <path>` (default `[paths] report_dir = report` inside the run).
`--run-dir` omitted selects the latest run that has the three required
artifact families.

Rebuilding from the same run artifacts produces **identical** `report.json`
(no wall-clock field; `generated_at` is taken from `eval/comparison.json` and
the serialization uses `sorp.runtime.dumps_deterministic`).

## 2. Report structure

| Section | Content |
|---|---|
| Header | Run id, lab id, source timestamp, schema/phase |
| I. Executive Summary | Phase 5 research question quoted verbatim, direct answer with real metrics, exact headline statement, metrics table, clean-control confirmation |
| II. Methodology | Artifact-driven pipeline, detection rules (Line A/Line B, `match` is consistency only), frozen denominator, baseline scoring (A71), severity/CVSS/remediation methods, artifact counts, reproducibility command, IEEE-style references |
| III. Findings | One card per confirmed finding (7 in the real run) |
| IV. Intended-vs-Observed Access Matrix | 7 policy accounts × 15 policy resources = 105 cells, PASS / FAIL / not-verifiable, derived from `policy.yaml` + `effective.json` + `observations.jsonl` |
| V. Severity and CVSS Summary | Per-finding band, S/E/P decomposition, risk score, CVSS vector/score; clean-control callout; PDF deferral callout |
| VI. Evidence Gaps | Not-verifiable entries (MC-07, MC-10, MC-11, MC-12…15), not evaluable (MC-06 A73), hardening not reproduced (MC-08 A75), deferred NFS entries |
| VII. Limitations | A39, A48, A51, A72, A73, A75, A80 |
| References | IEEE-numbered citations [1]–[5] |

## 3. Finding cards

Each confirmed finding card contains:

1. **MC ID + catalog description** — `Intended` and `Observed` from the frozen
   `docs/misconfig_catalog.md`, plus status, baseline visibility and planted
   step.
2. **Affected resource + host** — policy resource id (e.g. `fs01.sales_q4`) and
   host (`fs01`).
3. **Subject** — affected account(s) for access findings; for latent findings
   the card states `masked (no effective access observed)` and lists the ACE
   principals.
4. **Effective permission `reason_chain`** — contributing ACE entries from
   `perms/effective.json` (`source`, principal, SID, rights, inherited, note)
   for the affected subjects; latent cards additionally show the masked ACE
   table.
5. **Evidence reference** — `obs_id` + `evidence_path` for every violating
   observation (e.g. `verify/evidence/<obs_id>/evidence-7.txt`); latent cards
   carry the comparison evidence refs (`perms/effective.json#<resource>`).
6. **CVSS 3.1 vector, score and justification** — see §4.
7. **Severity decomposition** — catalog band + S/E/P + `risk_score`; see
   `docs/severity_model.md`.
8. **Remediation** — descriptive Phase 6 guidance (A77), see §5.

The finding set for run `20261213T045429047861Z` is exactly 7 cards:

* Access (5): MC-03, MC-04, MC-05, MC-09, MC-16.
* Latent (2, labelled `latent — no effective access observed`): MC-01, MC-02.

Excluded from cards: MC-06 (not evaluable — A73, in limitations), MC-08
(hardening only — A75, in evidence gaps), MC-07/MC-10–MC-15 (not verifiable,
in evidence gaps), D-NFS-01/D-NFS-02 (deferred, in evidence gaps), and
`fs01.engagement` (clean control — 0 findings, risk_score 0).

## 4. CVSS 3.1 derivation (A78)

Vectors are derived from **actual recorded effective exposure** (`observations`
+ `effective.json`), not from catalog severity and not from boilerplate:

* **Access finding**: `AV:N` (SMB network), `AC:L` (no special precondition
  beyond authentication), `PR:L` (authenticated low-privilege subject),
  `UI:N`, `S:U`, `A:N` (availability not tested). Confidentiality is
  `H` if actual over-granted exposure includes `read`, `L` for `list` only,
  otherwise `N`; integrity is `H` if it includes `write`/`delete`/`manage`.
  Effective over-granted ops come from `effective.json` for the finding's
  affected subjects minus policy grants; where the finding has catalogued-cause
  subjects, those subjects drive the vector (identity-caused extras attributed
  to another MC on a shared resource are not double-counted).
* **Latent finding**: no effective access observed; the share∩NTFS mask
  requires another layer change, so `AC:H`, `C:L`, `I:N`, `A:N`, giving the
  approved MC-01 vector `AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N` (base score 3.1).
* **Sub-findings**: MC-04 has both an observed access finding (consultant via
  `GG_IT_Admins`) and a latent orphan-SID ACE (`…-1116` Full Control). It emits
  two sub-findings with distinct vectors: `MC-04-access`
  (`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`, 8.1) and `MC-04-latent`
  (`AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N`, 3.1).
* Scores use the official CVSS v3.1 base-score equations (`sorp/report/cvss.py`).
  Examples in the real report: MC-03/04/05/09 access `C:H/I:H/A:N` = 8.1;
  MC-16 catalogued read exposure `C:H/I:N/A:N` = 6.5; MC-01/02 latent = 3.1.
* Justifications name the actual effective ops and observation ids/paths, and
  state identity contamination where present (`MC-04`, `MC-09`, `MC-16`).
* **Divergence from the catalog band is expected.** The catalog band is the
  risk-adjusted Phase 0 rubric; CVSS 3.1 scores the current observed exposure.
  The report keeps both views without reconciling them; see
  `docs/severity_model.md` §5.5 and the A81 methodology callout in
  `summary.html.j2`.

## 5. Remediation (A77)

`docs/misconfig_catalog.md` has no remediation column (9 columns:
`ID | Status | Host | Policy resource | Intended | Observed | Sev | Baseline | Planted`).
`docs/misconfig_catalog.md` is frozen and is **not modified** by Phase 6.
Instead `sorp/report/findings.py` holds a deterministic per-MC remediation map
authored from each entry's `Intended` state and entry notes, labelled
**"Phase 6 guidance — descriptive intent (executable remediation commands are
Phase 7, A77)"**. It describes the repair intent (remove ACE, restore
inheritance, restrict queue/share/NTFS ACLs); Phase 7's remediation generator
must semantically match this intent and emit the actual `icacls` /
`Set-SmbShare` / Samba / printer-ACL commands.

## 6. Templates

`sorp/report/builder.py` renders three Jinja2 templates (Jinja2 is present
transitively via impacket, no new dependency):

| Template | Role |
|---|---|
| `sorp/report/templates/report.html.j2` | Document skeleton: inline CSS theme, header/meta grid, includes summary and finding cards, matrix, severity/CVSS summary, evidence gaps, limitations, references |
| `sorp/report/templates/summary.html.j2` | IEEE-style Executive Summary (research question, answer, metrics) and Methodology (pipeline, rules, denominator, severity/CVSS/remediation, reproducibility) |
| `sorp/report/templates/finding.html.j2` | One finding card: catalog description, subject/resource/host, reason chains, latent ACE table, evidence links, CVSS + sub-findings, severity axes, remediation |

The HTML is self-contained (inline CSS, no external assets, no JavaScript) and
opens in any browser for the viva.

## 7. PDF deferral (A80)

WeasyPrint was checked before implementation and is **not available** in
either system `python3` or `.venv` (`ModuleNotFoundError: No module named
'weasyprint'`). Per A80:

* Phase 6 emits **HTML + JSON only**; no PDF file is created.
* HTML is fully styled via inline CSS and is sufficient for viva
  demonstration or user-side HTML-to-PDF conversion.
* `config/lab.ini [report] formats` remains `html,pdf,json` (aspirational and
  intentionally unchanged); when the report command sees `pdf` it logs
  `PDF deferred per A80; HTML emitted` and skips PDF.
* The deferral is also recorded in `report.json#formats.pdf` and in the
  report's own Limitations section (A80).

## 8. Limitations coverage (R5)

The report's limitations section documents: A39 (printer queue ACL gap),
A48 (Samba/CUPS deferred), A51 (MC-07 config-state only; Windows blocks
anonymous SMB2/3 tree connects), A72 (phase-level TTF only), A73 (MC-06 lab
artifact drift), A75 (MC-08 signing already required, hardening not
reproduced), and A80 (PDF deferred).

## 9. Verification

* `pytest -q` covers CVSS scoring/derivation, severity weights/ordering/clean
  control, finding-card assembly/remediation/CVSS sub-findings, matrix,
  builder determinism, PDF warning, CLI, and a real-artifact integration test
  when `runs/20261213T045429047861Z/` is present.
* Constraints: Phase 6 does not modify `sorp/eval`, `sorp/enumeration`,
  `sorp/perms`, `sorp/verify`, fixtures, existing run artifacts, the catalog or
  the evaluation matrix; it writes only `runs/<id>/report/report.{json,html}`.
