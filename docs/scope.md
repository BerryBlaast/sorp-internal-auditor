# SORP — Scope, Authorization & Rules of Engagement

| Field | Value |
|---|---|
| Document ID | SORP-DOC-001 |
| Version | 1.0 |
| Status | Approved for lab use only |
| Lab ID | SORP-LAB-2026 |
| Owner | Capstone team (4) + faculty supervisor |
| Review cadence | Re-signed at every Friday gate |

## 1. Purpose

SORP measures whether **identity-aware authenticated access verification** detects
permission violations more effectively than **unauthenticated network/SMB enumeration**.
The metric triad is detection rate, false-positive rate, and time-to-find, computed per
catalogued fault and per violation class (see `docs/experiment.md`, Phase 5).

This document defines what may be touched, how, and what evidence must survive each run.

## 2. Authorization

Assessment is permitted **only** against the isolated lab defined in
`docs/lab_topology.md` and `config/targets.yaml`.

| Requirement | Rule |
|---|---|
| Written authorization | Signed lab authorization held by the supervisor; reference recorded at every run |
| Scope boundary | `10.10.20.0/24` only; no route to internet or campus production |
| Validity window | Lab term only; expires at code freeze (end of Week 7) |
| Per-run gate | `SORP_KILL_SWITCH=0` must be exported explicitly; default is abort |
| Change control | Any host/account/share added → `targets.yaml` + `policy.yaml` updated first |

**No authorization artifact → no scan.** This is enforced by `main.py` in Phase 1.

## 3. In scope

| Asset class | Examples | Permitted actions |
|---|---|---|
| Windows Server 2022 | `FS01` (DC + file/print server) | Port scan, SMB/RPC/LDAP read, share + ACL enumeration, printer config read |
| Ubuntu 22.04 Samba 4.15 | `LNX01` | Port scan, SMB read, share enumeration, CUPS config read |
| Network MFP | `MFP01` | Port scan, IPP/RAW **interface inspection only** |
| Department workstations | `WS-*` | Port scan, SMB read only |
| Designated lab accounts | `hr.user`, `fin.user`, `sales.user`, `it.admin`, `consultant`, `svc_ldap` | Authenticate, LIST/READ/WRITE/DELETE on canaries, printer connect + queue read |
| NAS / NFS | `NAS01` | **Deferred** — documented, powered off during scored runs |

## 4. Out of scope (hard prohibitions)

- Internet, campus network, or any host outside `10.10.20.0/24`.
- Exploitation, privilege escalation, password attacks, credential dumping (LSASS, SAM,
  secretsdump), pass-the-hash, relay, coercion, persistence.
- Denial of service, resource exhaustion, fuzzing, or bulk writes.
- Bulk print jobs, driver installation, or printer firmware interaction.
- Reading, copying, or exfiltrating real personal/financial data. All lab content is
  synthetic and tagged `SORP-SYNTHETIC`.
- Modifying target configuration outside the documented build/plant scripts.
- NFS `no_root_squash` testing while NFS is deferred.

## 5. Rules of engagement

| Parameter | Value |
|---|---|
| Run window | 08:00–18:00 local, weekdays; no unattended runs |
| Concurrency | ≤ 4 concurrent hosts, ≤ 2 ops per resource at once |
| Rate limit | 50–500 packets/sec (see `config/lab.ini`) |
| Stop conditions | Kill switch set, unexpected host responds, scope drift, any destructive side effect |
| Escalation | Team lead → supervisor within 15 min of a stop condition |
| Cleanup | Mandatory before session end; `verify` engine enforces `cleanup = strict` |

## 6. Safety interlocks

1. **Kill switch** — `SORP_KILL_SWITCH=0` required; any other value aborts before sockets open.
2. **Canary naming** — every artifact created is named `sorp-canary-<run_id>-<subject>-<op>`.
3. **Sandbox** — writes only inside `_sorp_sandbox/` below the authorized resource root.
4. **One-shot ops** — at most one WRITE and one DELETE per (subject, resource, run).
5. **Own-artifact deletion only** — the engine may delete only paths matching its canary prefix.
6. **Timeouts** — per-op timeout 20 s, per-host 120 s; exceeded ⇒ `observed=timeout`, never retried blindly.
7. **No job submission** — printer probes connect, enumerate queues/drivers, disconnect.

## 7. Evidence standard

Every observation must be reproducible from artifacts alone.

```
runs/<run_id>/
  meta.json                 # scope hash, config hashes, operator, kill-switch state
  discovery/hosts.json
  enumeration/{smb,ntfs,printers,identity}.json
  perms/effective.json
  verify/observations.jsonl # one JSON object per line, append-only
  verify/evidence/<obs_id>/ # raw command output, transcript, sha256
  eval/{baseline.csv,comparison.json}
  report/report.html, report.pdf, report.json
```

| Rule | Detail |
|---|---|
| Hashing | SHA-256 of every raw evidence file recorded in `meta.json` |
| Timestamps | UTC, ISO-8601 with `Z` |
| Immutability | Evidence files opened read-only after write; re-runs use a new `run_id` |
| Redaction | Passwords never logged; `svc_ldap` bind DN is not sensitive, its secret is |
| Traceability | Each `Observation` carries `catalog_id` and `policy_resource_id` |

## 8. Accounts and secrets

- Credentials live **only** in the operator environment as `SORP_CRED_<SUBJECT>_PASSWORD`; never in
  code, YAML, INI, git, or logs.
- `svc_ldap` is a read-only bind account (no write delegation) used solely for group
  resolution in Phase 2/3.
- Each lab account is restored to a known state before a scored run (password rotation
  procedure in Appendix B of `docs/lab_topology.md`).
- `it.admin` exists to model an over-privileged builder; it is a **test subject**, not an
  operator identity.

## 9. Data handling

| Class | Content | Handling |
|---|---|---|
| Synthetic business data | `SORP-SYNTHETIC` documents in every share | May be read/copied for hashing evidence only |
| Canary content | Fixed random token per run | Deleted at cleanup; hash retained |
| Credentials | Operator env vars | Never persisted; rotated after any suspected exposure |
| Evidence | JSON + transcripts | Retained 90 days, then purged with `main.py runs purge` |

## 10. Ethics and legal

The lab is isolated and instructor-owned. Work is performed under the university's
acceptable-use policy and the applicable computer-misuse legislation. Findings are
reported to the supervisor, never published with real identifiers. No third-party data is
processed.

## 11. Deliverables and acceptance

`docs/scope.md`, `docs/lab_topology.md`, `config/targets.yaml`, `config/policy.yaml`,
`config/policy.schema.json`, `docs/misconfig_catalog.md`, `docs/assumptions.md`,
`config/lab.ini`.

Acceptance: policy validates against schema; 16 catalog entries each map to exactly one
policy resource; ground truth is reproducible from Appendix B.

## 12. Change control and sign-off

Any scope change requires a new document version and re-signature at the next Friday gate.
Changes to `policy.yaml` after Phase 3 freeze require a catalogue delta note.

| Role | Name | Signature | Date |
|---|---|---|---|
| Faculty supervisor |  |  |  |
| Team lead |  |  |  |
| Lab owner (IT) |  |  |  |
