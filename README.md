# SORP — Identity-Aware Access Verification

![Tests](https://img.shields.io/badge/tests-332%20passed%2C%201%20skipped-brightgreen)
![Phases](https://img.shields.io/badge/phases-0--7%20complete%20%C2%B7%20phase%208%20docs-blue)
![Python](https://img.shields.io/badge/python-3.11%2B-3776AB)
![Scope](https://img.shields.io/badge/scope-isolated%20lab%20only-red)
![Evidence](https://img.shields.io/badge/evidence-artifact--first-informational)

**Status:** Phases 0–7 are complete and verified (A93); Phase 8 documentation is landing on `feat/phase8-docs` — 8 of 9 phases complete, docs only remaining.

SORP is a CLI framework that measures whether **identity-aware authenticated access
verification** detects permission violations more effectively than unauthenticated
network/SMB enumeration. It combines policy-driven share/NTFS ACL analysis,
per-subject effective-permission calculation, live authenticated verification,
baseline comparison, evidence-backed reporting and operator-applied remediation.

## Scope and ethics (read first)

SORP is **lab-only** and was built for the isolated `SORP-LAB-2026` environment
(`10.10.20.0/24`, no internet or campus route) defined in
[`docs/scope.md`](docs/scope.md) and [`docs/lab_topology.md`](docs/lab_topology.md).
It performs no exploitation, privilege escalation, password attack, credential
dumping, lateral movement, denial of service, bulk writes or bulk printing. All lab
documents are synthetic and tagged `SORP-SYNTHETIC`; no real personal or financial
data is processed (`docs/scope.md` §4, §9–§10; A13).

Safety interlocks: the network kill switch must be exported as exactly
`SORP_KILL_SWITCH=0` before any socket-opening phase; credentials exist only in the
operator environment as `SORP_CRED_<SUBJECT>_PASSWORD` and are never written to
artifacts, logs or git; verification writes/deletes only its own canaries under
`_sorp_sandbox/verify_write_test/`; and remediation is operator-applied only, with no
`--apply` or remote transport (A17, A40, A44, A52, A82; BQ4; `docs/scope.md` §6–§8).

## Problem

Unauthenticated SMB enumeration tells an assessor which hosts and shares answer, not
whether a low-privilege identity can actually read, write or delete through the
intersection of share and NTFS ACLs. Share-level over-grants masked by NTFS (or the
reverse), nested-group leaks, orphan SIDs and path-level ACEs are invisible to a
share listing and can be misreported as "no access" or as broad false-positive
inventory claims (A70, A71; `docs/experiment.md` §1, §4.3).

SORP closes that gap by treating **identity as the unit of analysis**: it reads raw
ACLs and identities, resolves nested groups and well-known SIDs, computes effective
permissions with deny-wins and share∩NTFS intersection, then verifies the result
against the live server as each subject using that subject's own credential.

## Research question

> When a misconfiguration is present and a low-privilege subject can reach it over
> the network, does SORP find it — with evidence an assessor can check — and how
> does that compare, in detection and in false positives, with what unauthenticated
> network/SMB enumeration reports?

Full experiment design, decision rules and threats to validity are in
[`docs/experiment.md`](docs/experiment.md); the frozen catalog and denominator clause
are in [`docs/misconfig_catalog.md`](docs/misconfig_catalog.md); the canonical
per-entry matrix is [`docs/evaluation_matrix.md`](docs/evaluation_matrix.md).

## Preliminary results

Real run `20261213T045429047861Z` (baseline capture `runs/sorp-baseline-20261213/`):

| Metric | SORP | Baseline (primary) |
|---|---|---|
| Access detection — Line A | **5/8** (MC-03, MC-04, MC-05, MC-09, MC-16) | **0/8** |
| Latent over-grant — Line B | **7/8** (adds MC-01, MC-02) | not modelled |
| Fault-verified (catalogued principal) | 3/8 (MC-03, MC-05, MC-16) | — |
| False positives on clean control (`fs01.engagement`) | **0/1** (0 findings, risk score 0) | 0 |
| Labelled sensitivity line (`it.admin` inventory as claims) | — | 0 TP / 6 FP |
| MC-06 | not evaluable in Phase 5 lab build (A73); rebuilt in Phase 7 | cannot model nested groups |
| MC-08 | not reproduced (hardening; A75) | not reproduced |

The denominator is **8 probe-measurable entries out of the frozen 15 live access
entries** (A25, A70): MC-01, MC-02, MC-03, MC-04, MC-05, MC-06, MC-09, MC-16.
MC-08 is a standalone hardening row; the two deferred NFS entries are never counted
as false negatives; the remaining 7 live entries are `not_verifiable` here
(MC-07 config-only under A51, MC-10 printer-ACL gap under A39, MC-11 not modelled,
MC-12–MC-15 Samba deferred under A48). Time-to-find is phase-level only (A72).

Phase 7 remediation was verified end-to-end on real `fs01`: **7 findings → 0**,
idempotent re-apply all `[skip]`, clean control 0, Line A 0 and Line B 0 (0/7
verified-cleared; MC-06 not evaluable per A73), FP 0,
allow 84→48, deny 84→120, diff `success: true` (A93).

## Per-phase summary

| Phase | Scope | Key output | Evidence/docs |
|---|---|---|---|
| 0 | Scope, policy, catalog, assumptions | Frozen 18-entry catalog, policy model, assumptions register | [`docs/scope.md`](docs/scope.md), [`docs/misconfig_catalog.md`](docs/misconfig_catalog.md), [`docs/assumptions.md`](docs/assumptions.md) |
| 1 | Unauthenticated discovery | `discovery/hosts.json`, SMB signing evidence | [`docs/discovery.md`](docs/discovery.md) |
| 2 | Authenticated read-only enumeration | `enumeration/{smb_shares,ntfs_acl,identities,printers,nfs_exports}.json` | [`docs/enumeration.md`](docs/enumeration.md) |
| 3 | Effective-permission calculator | `perms/effective.json` with deny-wins, share∩NTFS, reason chains | [`docs/perms.md`](docs/perms.md) |
| 4 | Authenticated verification + calibration | `verify/observations.jsonl`, `verify/summary.json`, calibration artifacts | [`docs/verify.md`](docs/verify.md) |
| 5 | Baseline comparison | `eval/comparison.json`, `eval/evaluation_matrix.md` | [`docs/experiment.md`](docs/experiment.md), [`docs/evaluation_matrix.md`](docs/evaluation_matrix.md) |
| 6 | Report | Deterministic `report/report.json` + self-contained `report/report.html` | [`docs/report_template.md`](docs/report_template.md), [`docs/severity_model.md`](docs/severity_model.md) |
| 7 | Operator-applied remediation | Remediation/rollback scripts, snapshots, diff evidence (7→0→0) | [`docs/remediation_template.md`](docs/remediation_template.md), A82–A93 |
| 8 | Final documentation | Demo script, viva Q&A, curated limitations, README, `report --open` (A94) | [`docs/demo_script.md`](docs/demo_script.md), [`docs/viva_qa.md`](docs/viva_qa.md), [`docs/limitations.md`](docs/limitations.md) |

## Architecture tree

```text
.
├── main.py                     # CLI: discover, enumerate, perms, verify, eval, report, remediate
├── config/
│   ├── lab.ini                 # runtime parameters (no secrets; tracked)
│   ├── targets.yaml            # declarative target inventory
│   ├── policy.yaml             # intended-access policy (authoritative ground truth)
│   └── policy.schema.json      # policy JSON Schema
├── sorp/
│   ├── config.py               # config, policy, target and credential loading
│   ├── runtime.py              # run context, deterministic JSON, kill switch
│   ├── models.py               # shared models and validation
│   ├── discovery/              # Phase 1: nmap runner, parser, signing, cache, classify
│   ├── enumeration/            # Phase 2: SMB/NTFS, LDAP/SAMR identity, printers, NFS
│   ├── perms/                  # Phase 3: resolver + effective-permission calculator
│   ├── verify/                 # Phase 4: transport, file/print probes, cleanup, calibration
│   ├── eval/                   # Phase 5: baseline capture/parse, comparison, matrix
│   ├── report/                 # Phase 6: builder, findings, severity, CVSS, Jinja2 templates
│   └── remediate/              # Phase 7: generator, rollback, diff
├── scripts/
│   └── remediate-mc06-rebuild.ps1   # documented MC-06 B.2 rebuild pre-step
├── docs/                       # scope, design, matrix, templates, demo/viva/limitations
├── tests/                      # offline pytest suite (fixtures under tests/fixtures/)
├── requirements.txt
├── .env.example                # credential variable names + placeholders only
└── runs/                       # generated artifacts (gitignored; never commit secrets/evidence)
```

## Installation, environment and kill switch

Requires Python 3.11+ on the operator workstation (`WS-CONS01` in the lab), plus
`nmap`, `smbmap` and `enum4linux-ng` for discovery/baseline capture, and PowerShell
5.1+ with RSAT ActiveDirectory for operator-run remediation on `fs01`
(`docs/lab_topology.md` §3, B.7; `docs/remediation_template.md` §3).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# edit .env locally with lab-only values; never commit it
set -a; source .env; set +a
export SORP_KILL_SWITCH=0
```

- **Kill switch:** `SORP_KILL_SWITCH=0` is required for `discover`, `enumerate`,
  `verify` and live `eval --run-baseline`; any other value aborts before sockets
  open (`sorp/runtime.py`; A44, A76). `perms`, offline `eval`, `report` and
  `remediate` read artifacts only and do not require it.
- **Credentials:** `SORP_CRED_<SUBJECT>_PASSWORD`, for example
  `SORP_CRED_HR_USER_PASSWORD`, `SORP_CRED_IT_ADMIN_PASSWORD` (A52;
  `.env.example`; `docs/scope.md` §8). No secrets are stored in the repository.
- **Targets/policy:** `config/targets.yaml` and `config/policy.yaml` are the lab
  contract; any host/account/share change requires updating them first
  (`docs/scope.md` §12).

## Usage

```bash
# Phase 1: unauthenticated discovery
python main.py discover

# Phase 2: authenticated read-only ACL/identity enumeration
python main.py enumerate

# Phase 3: effective permissions (offline; no kill switch)
python main.py perms

# Phase 4: authenticated verification (requires SORP_KILL_SWITCH=0)
python main.py verify

# Phase 5: compare against the captured baseline (offline)
python main.py eval --run-dir runs/<run_id> --baseline-dir runs/sorp-baseline-20261213/

# Phase 6: render HTML + JSON report (offline); --open is optional (A94)
python main.py report --run-dir runs/<run_id>
python main.py report --run-dir runs/<run_id> --open

# Phase 7: generate operator-applied scripts (never applies changes)
python main.py remediate --report runs/<run_id>/report/report.json \
  --out-dir runs/<run_id>-p7/remediate

# Phase 7: compare before/after/idempotent passes
python main.py remediate diff --before-run runs/<before> \
  --after-run runs/<after> --idempotent-run runs/<idempotent>
```

For the captured-artifact demo replay (no sockets; does not re-run discover,
enumerate, perms or verify), use the exact commands in
[`docs/demo_script.md`](docs/demo_script.md):

```bash
python main.py eval --run-dir runs/20261213T045429047861Z-p7-after --baseline-dir runs/sorp-baseline-20261213/
python main.py report --run-dir runs/20261213T045429047861Z-p7-after
python main.py remediate diff --before-run runs/20261213T045429047861Z --after-run runs/20261213T045429047861Z-p7-after
```

## Artifacts

All runs write under `runs/<run_id>/` (UTC, content-hashed; `runs/` is gitignored):

```text
runs/<run_id>/
├── meta.json
├── discovery/{hosts.json, skipped.json, raw/*.xml}
├── enumeration/{smb_shares.json, ntfs_acl.json, identities.json, printers.json, nfs_exports.json, summary.json}
├── perms/effective.json
├── verify/{observations.jsonl, summary.json, evidence/<obs_id>/}
├── eval/{baseline.json, baseline.csv, comparison.json, evaluation_matrix.md, evaluation_matrix.csv}
└── report/{report.json, report.html}
```

Evidence rules (SHA-256 of raw evidence, UTC timestamps, immutability, redaction,
traceability) are in [`docs/scope.md`](docs/scope.md) §7. `verify/observations.jsonl`
is canonical and append-only; `verify/summary.json` is derived (`docs/verify.md` §3).

## Testing

```bash
.venv/bin/python -m pytest -q
```

Current result: **332 passed, 1 skipped** (the skipped test is the optional `pwsh`
generated-script parser check when `pwsh` is not installed). The suite is offline:
it uses fixtures under `tests/fixtures/` and does not require `fs01`, `lnx01`, nmap
or live credentials. It covers configuration, discovery parsing/signing/cache,
enumeration, the permission calculator, verification probes/cleanup/calibration,
evaluation, report determinism/CVSS/severity, remediation generation/diff/verify and
the CLI regression tests (`tests/`).

## Lab setup

The lab topology, host addresses, identity model, planted faults and build steps
(including the B.10 read-canary and write-sandbox provisioning) are in
[`docs/lab_topology.md`](docs/lab_topology.md). In brief: `fs01` (`10.10.20.20`,
Windows Server 2022, real domain `corp.local`) is the DC, SMB/NTFS and print server;
`lnx01` (`10.10.20.21`) is Samba/CUPS (calibration deferred under A48); `mfp01`
(`10.10.20.60`) is the network MFP; `nas01` is powered off while NFS is deferred
(A4). The real lab is `corp.local`/`CORP`, not the earlier `sorp.lab` placeholder
(A60–A62). Lab content is synthetic; use `remediate-mc06-rebuild.ps1` only as the
documented Phase 7 pre-step (A73, A84).

## Limitations

The curated limitations register — platform gaps (A39, A48, A51, A90), design
choices (A67, A70, A81), measurement limits (A72, A73, A75), fixed items (A91,
A92), deferred PDF (A80) and landing verification (A93) — is
[`docs/limitations.md`](docs/limitations.md). The complete decision record is
[`docs/assumptions.md`](docs/assumptions.md) (A1–A94 after Phase 8).

## Roadmap

- **Phases 0–7: complete** (scope/policy, discovery, enumeration, permissions,
  verification/calibration, evaluation, reporting, remediation).
- **Phase 8: in progress** — 8 of 9 phases complete; docs-only work plus the A94
  `report --open` UX flag remains to land on `feat/phase8-docs`.
- Future work: real `lnx01` Samba/CUPS calibration (A48), printer queue ACL capture
  (A39), PDF rendering once a renderer is available (A80), and richer per-observation
  timing for per-MC TTF (A72).

## Documentation links

All links below point to files present in this repository:

| Document | Purpose |
|---|---|
| [`docs/scope.md`](docs/scope.md) | Scope, authorization, rules of engagement, evidence standard, ethics |
| [`docs/lab_topology.md`](docs/lab_topology.md) | Lab hosts, identity model, build steps, canaries/sandboxes |
| [`docs/misconfig_catalog.md`](docs/misconfig_catalog.md) | Frozen 18-entry catalog and Phase 5 denominator clause |
| [`docs/assumptions.md`](docs/assumptions.md) | Full A1–A94 assumptions and gate decisions |
| [`docs/discovery.md`](docs/discovery.md) | Phase 1 discovery design, signing contract, cache |
| [`docs/enumeration.md`](docs/enumeration.md) | Phase 2 authenticated enumeration and API surface |
| [`docs/perms.md`](docs/perms.md) | Phase 3 effective-permission calculator rules |
| [`docs/verify.md`](docs/verify.md) | Phase 4 verification engine, canaries, calibration |
| [`docs/experiment.md`](docs/experiment.md) | Phase 5 experiment, decision rules, results snapshot |
| [`docs/evaluation_matrix.md`](docs/evaluation_matrix.md) | Canonical per-MC evaluation matrix snapshot |
| [`docs/report_template.md`](docs/report_template.md) | Phase 6 report structure and PDF deferral |
| [`docs/severity_model.md`](docs/severity_model.md) | Three-axis severity, band inheritance, CVSS 3.1 vs band |
| [`docs/remediation_template.md`](docs/remediation_template.md) | Phase 7 remediation bundle, rollback and operator procedure |
| [`docs/limitations.md`](docs/limitations.md) | Curated limitations register |
| [`docs/demo_script.md`](docs/demo_script.md) | Timed 8-minute live-first demo and replay fallback |
| [`docs/viva_qa.md`](docs/viva_qa.md) | 26 cited viva questions and answers |

Configuration and entry points: [`main.py`](main.py),
[`config/lab.ini`](config/lab.ini), [`config/targets.yaml`](config/targets.yaml),
[`config/policy.yaml`](config/policy.yaml),
[`config/policy.schema.json`](config/policy.schema.json),
[`.env.example`](.env.example), [`requirements.txt`](requirements.txt),
[`scripts/remediate-mc06-rebuild.ps1`](scripts/remediate-mc06-rebuild.ps1).

## Development log

- **Phase 0:** scope, authorization, policy and 18-entry catalog frozen; assumptions
  register opened.
- **Phase 1:** discovery package + CLI; A38 port-139 signing fix; AST no-auth guard.
- **Phase 2:** authenticated enumeration (SMB/NTFS/identity/printers/NFS); fixtures
  and API surface documented.
- **Phase 3:** effective-permission calculator with deny-wins, share∩NTFS, A43 path
  disambiguation and reason chains.
- **Phase 4:** verification engine, canaries/cleanup and calibration; real `fs01`
  calibration fixes A55–A59, A63, A67 (`BUILTIN\Users`), A68 (`memberOf` closure).
- **Phase 5:** baseline capture + evaluation (`A70` Line A/Line B, A71 baseline
  scoring, A72 TTF granularity, A73 MC-06 drift, A74 matrix, A75 MC-08 hardening).
- **Phase 6:** artifact-driven HTML/JSON report, CVSS/severity model, A51/A77–A80
  decisions (`7f6b1ca`, `4ca5d35`).
- **Phase 7:** operator-applied remediation, rollback and diff (`dff4e9f`,
  `dc52687`); real-`fs01` bug fixes `1eec1d2` (A90), `18ae6b6` (A90/A91),
  `ffdef0e` (A92); final A93 verification 7→0→0 (`7c6e923`).
- **Phase 8:** `feat/phase8-docs` — demo script, viva Q&A, curated limitations,
  root README and A94 `report --open` CLI flag/test.

## Team, license and acknowledgements

- **Team:** four-person capstone team (A1, A3) with the role split recorded in
  `docs/assumptions.md`: A discovery/enumeration, B perms core, C verify/eval,
  D report/remediate/CLI, with weekly rotating QA. Repository history includes
  contributions from BerryBlaast and MariyamShams-malik.
- **License:** no open-source license is declared in this repository; the project is
  an academic capstone assessed under the lab-only terms in
  [`docs/scope.md`](docs/scope.md). Do not use it outside an authorized isolated lab.
- **Acknowledgements:** the faculty supervisor and lab owner for the isolated
  `SORP-LAB-2026` environment and authorization, and the maintainers of the
  open-source tools used for discovery, SMB/LDAP interaction and baseline capture
  (`nmap`, `impacket`, `ldap3`, `smbmap`, `enum4linux-ng`, `Jinja2`, `PyYAML`).
