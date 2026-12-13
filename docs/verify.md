# Phase 4 — Authenticated Access Verification

> **Phase 4 status: A48 pending (lnx01 Samba calibration); fs01 A49 satisfied
> 2026-12-12.** The engine is proven offline against reconstructed fixtures, and
> the real `fs01` calibration matched on 2026-12-12 (A49/A57). Phase 4 completes
> and Phase 5 opens once the `lnx01` Samba capture is resolved (A48).

Phase 4 answers one question per policy `(subject, resource, op)` pair: **does the
live server actually behave the way Phase 3 says it should, when the request is made
as that subject?** It records the answer as an observation; it does not exploit,
modify, or remediate anything.

## 1. Pipeline

```
discovery/hosts.json
        ↓  (Phase 2)
enumeration/{smb_shares,ntfs_acl,identities,printers}.json
        ↓  (Phase 3)
perms/effective.json                      expected permissions
        ↓  (Phase 4 — one credential per subject)
verify/observations.jsonl                 canonical, append-only rows
verify/evidence/<obs_id>/evidence.txt     raw probe evidence (cap ~1 MB)
verify/summary.json                       derived counts, by_reason, mismatches
```

```bash
# Required: the lab kill switch (R8/A44).
export SORP_KILL_SWITCH=0
python main.py verify --run-dir runs/<run_id>

# or pick the latest enumeration run
python main.py verify
```

`verify` calls `require_kill_switch()` **before** loading config, opening SMB, or
touching the spooler. `perms` intentionally does not.

## 2. Module surface

| Module | Responsibility |
|---|---|
| `sorp/verify/transport.py` | `SMBTransport` protocol, `TransportDenied`/`TransportError`, lazy impacket adapter |
| `sorp/verify/probes/file.py` | `list`, `read`, `write`, `delete` probes; 1 MB evidence cap |
| `sorp/verify/probes/print.py` | read-only queue-property probe; `not_probed` sentinel; live reader |
| `sorp/verify/cleanup.py` | `CanaryTracker`, deterministic canary names, strict cleanup |
| `sorp/verify/engine.py` | Subject/resource iteration, verifiability rules, observation + summary writer |
| `sorp/verify/calibrate.py` | Capture → parse → diff → report, and the A49 real-lab gate |
| `sorp/models.py` | `Observation` + cross-field validation |

All modules are stdlib-first. Impacket is imported lazily inside the transport,
live printer reader, and calibration helpers, so the offline suite never opens a
socket.

## 3. Observation contract (BQ5)

`verify/observations.jsonl` is canonical; `verify/summary.json` is derived from it.
Every row has exactly these fields:

| Field | Meaning |
|---|---|
| `obs_id` | Stable 16-hex ID from `subject|resource|op` |
| `subject` | Policy subject (`guest` and `anonymous` included) |
| `resource` | Policy resource ID |
| `op` | `list`, `read`, `write`, `delete`, `print`, `manage` |
| `expected` | Phase 3 state: `allow`, `deny`, or `not_verifiable` |
| `observed` | Live state: `allow`, `deny`, `error`, or `not_verifiable` |
| `evidence_path` | Relative path under `verify/evidence/<obs_id>/` |
| `timestamp_utc` | ISO-8601 UTC ending in `Z` |
| `catalog_ids` | List of catalogue IDs touching the resource |
| `error` | Message only when `observed == "error"` |
| `reason` | Why the row is not verifiable; only with `observed == "not_verifiable"` |
| `match` | `bool` iff a probe ran; `None` iff `observed == "not_verifiable"` |

`Observation.__post_init__` rejects the invalid combinations directly:
`match` on a `not_verifiable` row, `reason` on a row where a probe ran,
`error` on a `deny` row, a missing `reason`, a non-list/non-string `catalog_ids`,
an unknown state, or a timestamp that does not end in `Z`.

`match` is stored, never re-derived by Phase 5. A mismatch is a finding, not an
exception: it appears in `summary.json` under `mismatches` and the run continues.

`observations.jsonl` is append-only across runs. The verify summary line printed to
stdout is authoritative for the current run. Historical runs are visible by timestamp
in `meta.json`. Do not count total lines in `observations.jsonl` to derive current-run
statistics; Phase 5 eval code must read the summary line or use `meta.json`
timestamps, not raw line counts.

## 4. What is verifiable, and what is deliberately not

| Situation | Observed | Reason |
|---|---|---|
| Subject has its own credential | probe runs | — |
| Credential env var absent | `not_verifiable` | `auth_gap` |
| `guest` (policy-only account) | `not_verifiable` | `policy_only_subject` |
| `lnx01.*` row before A48 capture | `not_verifiable` | `deferred_a48` |
| Anonymous SMB row for `lnx01.public` | `not_verifiable` | `deferred_a48` |
| Phase 3 evidence gap | `not_verifiable` | `evidence_insufficient` / `ambiguous_share` |
| Printer `print` / `manage` | `not_verifiable` | `not_probed` |

Important rules:

- **Every subject uses its own credential** (BQ1). `it.admin` is the Phase 2
  enumerator, but in Phase 4 it verifies only its own rows. There is no universal
  verifier and no credential reuse across subjects.
- **`guest` is not authenticated** (BQ2). It has no `SORP_CRED_GUEST`, and its
  Phase 3 expectations are preserved unchanged.
- **`anonymous` is not `guest`** (BQ2). The anonymous SMB row targets
  `lnx01.public`, carries `MC-15`, and is deferred with A48.
- **Printers are read-only** (BQ3). `list`/`read` read queue properties; `print`
  and `manage` are never exercised. No job, driver, pause, or resume call exists.

## 5. Canaries and cleanup (BQ4 / R5)

The lab build provisions, before a run:

```
\\FS01\<resource path>\read-canary.txt          READ canary (pre-existing; SORP never writes it)
\\FS01\<resource path>\_sorp_sandbox\verify_write_test\   WRITE/DELETE sandbox
```

The sandbox sits below the resource path, not always the share root: the
`Sales_Shared\Q4` resource is verified against `\\FS01\Sales_Shared\Q4\...`.

A WRITE probe creates `sorp-canary-<run_id>-<subject>-<op>` inside the sandbox,
reads it back, and verifies the SHA-256. A DELETE probe creates its own canary,
deletes it, and records the result. Every canary is registered with
`CanaryTracker`; the tracker runs in a `finally` block, so nothing survives a
forced exception. SORP deletes only tracked paths and never enumerates or removes
pre-existing content.

If cleanup fails while no other exception is active, `CleanupError` is raised; if
the run is already failing, the original exception is never masked. See
`tests/test_verify_cleanup.py`.

## 6. Calibration — the A49 exit gate

`sorp/verify/calibrate.py` captures real lab evidence, parses it with the same code
the assessment uses, and diffs the result against the reconstructed fixtures:

| Stage | Real capture | Fixture |
|---|---|---|
| Discovery | same nmap arguments, XML output | `tests/fixtures/nmap/` |
| NTFS ACL | impacket `queryInfo` security descriptor | `tests/fixtures/enum/ntfs_aces.json` |
| SMB signing | negotiate response on `fs01` | nmap signing state |
| Printer SD | spooler queue security descriptor | `tests/fixtures/enum/win_printers.json` |
| Samba ACL | real `lnx01` SMB/POSIX ACLs (A48) | no fixture yet |

Run it offline today (reconstructed bundle, no sockets):

```bash
python -m pytest -q tests/test_verify_calibrate.py
```

The offline test proves the full **capture → parse → diff → report** path, including
a deliberately drifted bundle that must produce `ntfs_acl`, `printer_sd`, and
`signing` diffs. It does **not** satisfy A49.

## Running A49 calibration against real fs01

```bash
python main.py verify --calibrate [--host fs01] [--runs-root runs/]
```

`verify --calibrate` calls `require_kill_switch()` first, then captures:

- nmap XML for the target host;
- NTFS DACLs for every policy share on the host;
- SMB signing state on port 445;
- printer queue security descriptors for the policy queues;
- a best-effort Samba ACL capture on `lnx01` when that target is present (A48).

The capture is diffed against `tests/fixtures/{nmap,enum,verify}/`. The live
capture is never written into the fixtures or into policy.

Output: `runs/calibration-<UTC>/calibration.json`, with the raw report plus a
per-target classification:

| Classification | Meaning |
|---|---|
| `match` | Real capture agrees with the fixture |
| `shape_mismatch` | Real capture differs; this blocks A49 until reviewed |
| `structural_expected` | Deferred by design, currently the A48 Samba capture |

Exit code is `0` when every target is `match` or `structural_expected`, and `2` if
any `shape_mismatch` remains. The command does not run verification probes.

On real calibration, a diff must stop the run and be reported to the reviewer with
its expected/actual payload. It must not be "fixed" by editing a Phase 1/2 fixture
or parser without a separate approved A-number (C3).

## 7. Current limitations

- Real `fs01`/`lnx01` calibration has **not** run; no live hosts were available.
- Samba ACL capture (A48) is outstanding. `lnx01.*` rows remain
  `not_verifiable` / `deferred_a48`, and Phase 5's denominator stays 9/15
  access-verifiable MCs until A48 lands.
- Fixture bundles are labelled `recorded` or `reconstructed`. The Phase 4 bundles
  under `tests/fixtures/verify/` are `reconstructed` and say so in `fixture_kind`.

## 8. Gate summary

| Gate | Evidence |
|---|---|
| C2 offline calibration | `tests/test_verify_calibrate.py` (capture/parse/diff/report) |
| C3 no speculative edits | calibration reports diffs and stops |
| C4 evidence for every row | engine writes `evidence.txt` for allow, deny, error, and gaps |
| C4 1 MB cap | `EVIDENCE_LIMIT` + truncation note in `file.py` / `print.py` |
| C5 kill switch | `cmd_verify()` calls `require_kill_switch()` first |
| C6 explicit `match` | `Observation.match` is `bool` or `None`, validated |
| R5 cleanup | `CanaryTracker` `finally` + forced-exception test |
| BQ1 own credentials | per-subject factory; `auth_gap` instead of reuse |
| BQ2 guest/anonymous | `policy_only_subject` and a separate `anonymous` row |
| BQ3 read-only printers | `not_probed` for `print` / `manage` |
| BQ5 canonical rows | `observations.jsonl` + derived `summary.json` |
