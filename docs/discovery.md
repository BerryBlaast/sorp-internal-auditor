# SORP — Phase 1 Discovery

Unauthenticated inventory only. No credential is read, no session is established.

## 1. Flow

```
targets.yaml ──► enabled filter ──► nmap -sn ──► nmap -sS|-sT -Pn -p <ports>
                                                      │
                                     parse XML (stdlib ElementTree)
                                                      │
                            classify ──► SMB signing (nmap + negotiate)
                                                      │
                         runs/<run_id>/discovery/{hosts,skipped}.json + raw/*.xml
```

Two nmap invocations per run (plus `--version` for the cache key). The `-Pn` scan is
always run so ICMP-filtered hosts are still covered (Q4); the sweep only decides which
method to record.

## 2. Field authority

| Field | Authority | Notes |
|---|---|---|
| `ip`, `hostname` | **Authoritative** (targets + nmap PTR) | targets.yaml is source of truth for `id` |
| `status`, `discovery_method`, `reachable_ports` | **Authoritative for this run** | computed from sweep + scan, A32 |
| `services[].port/proto/state` | **Authoritative** | open/open-filtered only are emitted |
| `services[].product/version` | Best-effort | nmap fingerprints can be empty |
| `services[].smb_signing` | **Authoritative when `required`/`disabled`**; best-effort when `enabled_not_required` | `unknown` means evidence gap, never "safe" |
| `service_class` | Derived | rule table in `classify.py` |

## 3. SMB signing contract (MC-08 evidence)

- Primary source: `nmap --script smb2-security-mode` (`required`, `enabled_not_required`,
  `disabled`).
- Secondary source: unauthenticated impacket negotiate (`negotiateSession()` +
  `getDialect()` + the `isSigningRequired`/`isSigningEnabled` state getters). This
  distinguishes *disabled* from *not required* when nmap is inconclusive.
- Any timeout, refusal, or protocol error ⇒ `smb_signing = "unknown"`, `signing_source =
  "probe-error"`. The run continues.
- The field lives on **Service**, so MC-08 maps to `fs01.smb_service` and not to the host.

## 4. Host status semantics (A32)

| Situation | `status` | `discovery_method` |
|---|---|---|
| answered sweep via ARP | `up` | `arp` |
| answered sweep via ICMP/echo | `up` | `icmp` |
| only found by `-Pn`, open ports > 0 | `up` | `syn-pn` / `tcp-pn` |
| only found by `-Pn`, open ports = 0 | `unknown` | `syn-pn` / `tcp-pn` |
| absent from both scans | `unknown` | `unreachable` |

A `*-pn` host with zero reachable ports is never reported as `up`.

## 5. Cache and determinism

- Key = `targets.yaml` effective fingerprint + port set + nmap flags + nmap version.
- TTL from `lab.ini` (`cache_ttl_s`, default 86400). `--fresh` bypasses.
- On a hit, `meta.json` records `cache="hit"` and `cache_source=<run_id>`; Phase 5
  excludes or annotates these runs when computing time-to-find (A30).
- `hosts.json` is written with `sort_keys=True, indent=2, ensure_ascii=False`; hosts are
  sorted by `id`, services by `(port, proto, name)`, scripts by name. A cached rerun is
  therefore byte-identical (verified in `test_cached_rerun_is_byte_identical`).

## 6. Fixture provenance (R3)

`tests/fixtures/nmap/windows_fs01.xml` reproduces the XML shape emitted by
**nmap 7.94** for `--script smb2-security-mode`: the script block sits under
`<hostscript>` with an `output` attribute containing the `2.02:` dialect line and
`Message signing enabled and required`, plus the `<table>/<elem>` children the NSE
script emits. It is a *documented reconstruction* of that output, not a byte-for-byte
capture from this project's lab hardware (no lab was reachable while writing Phase 1).

Validation path is identical to production: parser → `signing_from_scripts()` →
`Service.smb_signing`. If your nmap version emits a different dialect line, capture one
real XML in the lab and diff it against the fixture; only the fixture should change.

### A38 — port 139 provenance (resolved)

In `windows_fs01.xml` the `smb2-security-mode` block is **not** attached to port 139; it
sits in `<hostscript>`. Port 139 has no `<script>` child. `classify.py` does **not** copy
from port 445; the over-broad merge was in `parser.py`, which applied host-level scripts
to every port (`merged.setdefault(...)`) before calling `signing_from_scripts`.
Consequence before the fix: both 139 and 445 reported `required`, even though SMB2
signing semantics do not apply to SMB1/NetBIOS.

Verdict: the fixture is faithful (nmap reports `smb2-security-mode` at host level); the
parser merge was too broad. **Fixed** in `sorp/discovery/parser.py`: host-level
`smb2-security-mode` is applied only when `port == 445`; 139 stays `None` unless it has
its own script. Covered by `tests/test_discovery_parser.py` and
`tests/test_discovery_service.py`. Tracked as A38 in `docs/assumptions.md`.

## 7. Commands

```bash
# discovery against the lab (requires nmap + impacket + the SORP env vars)
python main.py discover

# force a rescan, ignoring the cache
python main.py discover --fresh

# tests (no nmap, no network)
python -m pytest -q
```

Artifacts:

```
runs/<run_id>/meta.json
runs/<run_id>/discovery/hosts.json
runs/<run_id>/discovery/skipped.json
runs/<run_id>/discovery/raw/01-sweep.xml
runs/<run_id>/discovery/raw/02-scan.xml
```

## 8. Authentication guard

`sorp/discovery/` is AST-audited: no `login`, `kerberosLogin`, `sendCredential`, or
`sendSMB` call may exist (`tests/test_no_auth_in_discovery.py`). Discovery therefore
cannot authenticate even if a credential happens to be exported in the operator shell.
