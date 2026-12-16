# SORP — Phase 6 Severity Model

Phase 6 reports a **three-axis decomposition** alongside the severity band
inherited from the catalog (A79). The implementation lives in
`sorp/report/severity.py`.

## 1. Axes and weights

| Axis | Meaning | Source | Weights |
|---|---|---|---|
| `S` — sensitivity | How sensitive the affected policy resource is | `config/policy.yaml#resources[].sensitivity` resolved through `sensitivity_weights` | `low = 1`, `medium = 2`, `high = 3`, `critical = 4` |
| `E` — exposure | How powerful the violating operation or masked ACE right is | Violating observed ops (access findings) or catalogued ACL rights (latent findings) | `list = 1`, `write = 2`, `read = 3`, `delete = 4`, `manage = 4` |
| `P` — privilege | How untrusted the affected subject is (higher = lower trust) | `config/policy.yaml#subjects[].privilege` | `elevated = 1`, `service = 2`, `standard = 3`, `consultant = 4`, `guest = 5` |

`print = 2` is recorded as a write-equivalent extension for the policy's wider
`ops_vocabulary`; no scored Phase 6 SMB finding uses `print`.

### Formula

```
risk_score = S × E × P
```

* **Exposure** is the maximum weight across the finding's violating operations
  (access) or the masked ACE's rights (latent). The ordering confirmed at the
  gate is `read/delete/manage > write > list`.
* **Privilege** is the maximum weight across affected subjects. `it.admin`
  (`elevated = 1`) is discounted because it already holds admin capability;
  `consultant = 4` and `guest = 5` represent less-trusted identities.
* For a **latent finding** there is no observed affected subject. The
  privilege axis uses the principal's potential subject pool: `Everyone`
  reaches every policy subject (including the policy-only `guest`),
  `Authenticated Users` reaches non-guest subjects, and an unresolved orphan
  SID has no live member so the authenticated pool is the bound.

## 2. Clean-control rule

A candidate scores `0` and produces **no finding card** when:

```
observed_effective_ops ⊆ policy_granted_ops
```

and there is no latent ACL over-grant on the resource. In the real run,
`fs01.engagement` is within policy for all 7 subjects and generates 0 finding
cards, confirming 0/1 false positives on the clean control. The builder
records this confirmation in `report.json#clean_control`.

## 3. Band inheritance and ordering (Option A)

The **severity band is inherited from the catalog `Sev` column**. The catalog
rubric was calibrated in Phase 0 and already encodes sensitivity × exposure ×
privilege; re-deriving the band from `risk_score` was considered and rejected
at the Phase 6 gate because 4 of 7 findings would change band:

| MC | Catalog band | Re-derived band if forced | Change |
|---|---|---|---|
| MC-04 | Medium | Critical | Medium → Critical |
| MC-16 | Medium | Critical | Medium → Critical |
| MC-09 | Medium | High | Medium → High |
| MC-01 | Medium | High | Medium → High |

The report therefore:

1. displays the catalog band as authoritative;
2. shows `S`, `E`, `P`, the contributing ops/privileges and `risk_score` per card;
3. sorts findings by band (`Critical > High > Medium > Low`), then by
   `risk_score` descending, then MC id.

## 4. Real-run finding decomposition

| MC | Kind | Band (catalog) | S | E | P | risk_score |
|---|---|---|---|---:|---:|---:|
| MC-02 | latent | Critical | 4 (critical) | 4 (delete) | 4 (Authenticated Users: consultant max) | 64 |
| MC-03 | access | High | 3 (high) | 4 (delete) | 3 (sales.user standard) | 36 |
| MC-04 | access | Medium | 4 (critical) | 4 (delete/write) | 4 (consultant) | 64 |
| MC-01 | latent | Medium | 3 (high) | 4 (manage/delete) | 5 (Everyone incl. guest) | 60 |
| MC-16 | access | Medium | 4 (critical) | 3 (read) | 4 (consultant max) | 48 |
| MC-09 | access | Medium | 2 (medium) | 4 (delete) | 3 (hr.user standard) | 24 |
| MC-05 | access | Medium | 1 (low) | 4 (delete) | 4 (consultant max) | 16 |

The report order follows band then descending `risk_score`:
MC-02 (Critical), MC-03 (High), MC-04 (64), MC-01 (60), MC-16 (48),
MC-09 (24), MC-05 (16).
