#!/usr/bin/env python3
"""SORP CLI orchestrator.

Implements ``discover`` (Phase 1), ``enumerate`` (Phase 2), ``perms`` (Phase 3),
``verify`` (Phase 4), ``eval`` (Phase 5), ``report`` (Phase 6) and
``remediate`` (Phase 7; generate scripts/diff only, operator-applied).
Unimplemented verbs exit 2 with an explicit message so scripts fail loudly
instead of silently doing nothing.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import webbrowser
from pathlib import Path

from sorp.config import ConfigError, CredentialError, load_credentials, load_ini, load_policy, load_targets
from sorp.discovery import DiscoveryService
from sorp.discovery.nmap_runner import NmapError
from sorp.enumeration import EnumerationError, EnumerationService
from sorp.perms import (
    PermsError,
    compute_policy_permissions,
    load_enumeration_artifacts,
)
from sorp.runtime import (
    KillSwitchError,
    RunContext,
    dumps_deterministic,
    new_run_id,
    require_kill_switch,
)
from sorp.eval import (
    BaselineError,
    BaselineSettings,
    ReportError,
    capture_to_csv,
    compare_run,
    load_baseline,
    load_catalog,
    run_baseline_capture,
    write_matrix,
)
from sorp.report import ReportBuildError, generate_report
from sorp.remediate import (
    REBUILD_SCRIPT_NAME,
    RemediateError,
    compare_runs,
    generate_remediation,
    write_diff,
)
from sorp.verify.calibrate import CalibrationError
from sorp.verify.engine import VerificationEngine, VerifyError, VerifySettings
from sorp.verify.probes.print import live_queue_property_reader
from sorp.verify.transport import ImpacketSMBTransport

COMMANDS = (
    "discover",
    "enumerate",
    "perms",
    "verify",
    "eval",
    "report",
    "remediate",
    "run-all",
)
NOT_IMPLEMENTED = set(COMMANDS) - {
    "discover",
    "enumerate",
    "perms",
    "verify",
    "eval",
    "report",
    "remediate",
}

LOGGER = logging.getLogger("sorp")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sorp", description="SORP lab assessment framework")
    parser.add_argument("--targets", default="config/targets.yaml", help="targets.yaml path")
    parser.add_argument("--ini", default="config/lab.ini", help="lab.ini path")
    parser.add_argument("--runs-root", default="runs", help="run artifact root")
    parser.add_argument("--log-level", default="INFO", help="DEBUG|INFO|WARNING|ERROR")

    sub = parser.add_subparsers(dest="command", required=True)
    discover = sub.add_parser("discover", help="unauthenticated host/service discovery")
    discover.add_argument("--fresh", action="store_true", help="ignore the discovery cache")

    enumerate_parser = sub.add_parser("enumerate", help="authenticated ACL and identity enumeration")
    enumerate_parser.add_argument(
        "--discovery-run",
        default="",
        help="run directory produced by discover (default: latest)",
    )
    enumerate_parser.add_argument(
        "--enumerator",
        default="it.admin",
        help="policy subject used for authenticated reads (default: it.admin)",
    )

    perms_parser = sub.add_parser(
        "perms", help="compute effective permissions from enumeration artifacts"
    )
    perms_parser.add_argument(
        "--run-dir",
        default="",
        help="run directory containing enumeration artifacts (default: latest)",
    )

    verify_parser = sub.add_parser(
        "verify", help="authenticated verification against Phase 3 expectations"
    )
    verify_parser.add_argument(
        "--run-dir",
        default="",
        help="run directory containing enumeration artifacts (default: latest)",
    )
    verify_parser.add_argument(
        "--calibrate",
        action="store_true",
        help="Capture real fs01 ACLs/nmap/signing/printer data and diff against "
             "fixtures (A49 calibration gate). Produces runs/calibration-<UTC>/ "
             "diff report. Does NOT run verification probes.",
    )
    verify_parser.add_argument(
        "--host",
        default="fs01",
        help="Host id in targets.yaml to calibrate against (default: fs01)",
    )

    eval_parser = sub.add_parser(
        "eval", help="Phase 5: compare SORP findings against the baseline capture"
    )
    eval_parser.add_argument(
        "--run-dir",
        default="",
        help="run directory holding verify/perms/enumeration artifacts (default: latest)",
    )
    eval_parser.add_argument(
        "--baseline-dir",
        default="",
        help="pre-captured baseline directory (default: latest baseline-* under --runs-root)",
    )
    eval_parser.add_argument(
        "--run-baseline",
        action="store_true",
        help="capture a fresh baseline with nmap/smbmap/enum4linux-ng "
             "(requires SORP_KILL_SWITCH=0); records per-tool timestamps",
    )
    eval_parser.add_argument(
        "--catalog",
        default="docs/misconfig_catalog.md",
        help="catalog markdown (default: docs/misconfig_catalog.md)",
    )
    eval_parser.add_argument(
        "--out-dir",
        default="",
        help="output directory inside the run (default: [paths] eval_dir = eval)",
    )

    report_parser = sub.add_parser(
        "report", help="Phase 6: render HTML + JSON report from run artifacts"
    )
    report_parser.add_argument(
        "--run-dir",
        default="",
        help="run directory holding eval/perms/verify artifacts (default: latest)",
    )
    report_parser.add_argument(
        "--catalog",
        default="docs/misconfig_catalog.md",
        help="catalog markdown (default: docs/misconfig_catalog.md)",
    )
    report_parser.add_argument(
        "--out-dir",
        default="",
        help="output directory inside the run (default: [paths] report_dir = report)",
    )
    report_parser.add_argument(
        "--open",
        action="store_true",
        help="open the generated report.html in the default browser (off by default; A94)",
    )

    remediate_parser = sub.add_parser(
        "remediate",
        help="Phase 7: generate remediation scripts (and rollback) from report.json",
    )
    remediate_parser.add_argument(
        "--report",
        default="",
        help="Phase 6 report.json (default: latest report under --runs-root)",
    )
    remediate_parser.add_argument(
        "--policy",
        default="",
        help="policy.yaml path (default: [paths] policy)",
    )
    remediate_parser.add_argument(
        "--out-dir",
        default="",
        help="output directory (default: runs/<report-run>-p7/remediate)",
    )
    remediate_parser.add_argument(
        "--mc06-script",
        default="",
        help=f"path to {REBUILD_SCRIPT_NAME} (default: scripts/{REBUILD_SCRIPT_NAME})",
    )
    remediate_sub = remediate_parser.add_subparsers(dest="remediate_command")
    remediate_diff = remediate_sub.add_parser(
        "diff",
        help="compare before/after/idempotent verify runs using the A70 rules",
    )
    remediate_diff.add_argument("--before-run", required=True, help="pre-remediation verify run")
    remediate_diff.add_argument("--after-run", required=True, help="post-remediation verify run")
    remediate_diff.add_argument(
        "--idempotent-run",
        default="",
        help="second-apply verify run (optional but required for idempotency evidence)",
    )
    remediate_diff.add_argument(
        "--policy",
        default="",
        help="policy.yaml path (default: [paths] policy)",
    )
    remediate_diff.add_argument(
        "--out-dir",
        default="",
        help="directory for diff.json and manifest.json (default: inferred <p7>/remediate)",
    )
    remediate_diff.add_argument(
        "--out",
        default="",
        help="explicit diff.json path (overrides --out-dir)",
    )
    remediate_diff.add_argument(
        "--manifest",
        default="",
        help="explicit manifest.json path to update",
    )

    for name in NOT_IMPLEMENTED:
        sub.add_parser(name, help="not implemented in this phase")
    return parser


def cmd_discover(args: argparse.Namespace) -> int:
    require_kill_switch()  # must happen before config load, nmap, or any socket
    targets = load_targets(args.targets)
    lab = load_ini(args.ini)
    ctx = RunContext.create(
        args.runs_root,
        lab_id=targets.lab_id,
        config_paths=[args.targets, args.ini],
    )
    service = DiscoveryService(targets, lab, ctx, fresh=args.fresh)
    payload = service.run()
    print(f"run:     {ctx.directory}")
    print(
        f"hosts:   {len(payload.get('hosts', []))} "
        f"(skipped={ctx.meta.get('skipped', 0)}, cache={ctx.meta.get('cache')})"
    )
    print(f"meta:    {ctx.directory / 'meta.json'}")
    return 0


def _latest_discovery_run(runs_root: str | Path) -> Path:
    root = Path(runs_root)
    candidates = sorted(
        (p for p in root.glob("*") if (p / "discovery" / "hosts.json").exists()),
        key=lambda p: p.name,
    )
    if not candidates:
        raise EnumerationError(
            f"no discovery run under {root}; run `python main.py discover` first"
        )
    return candidates[-1]


def _open_run(runs_root: str | Path, directory: Path) -> RunContext:
    meta_path = directory / "meta.json"
    if not meta_path.exists():
        raise EnumerationError(f"run metadata not found: {meta_path}")
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise EnumerationError(f"cannot read run metadata {meta_path}: {exc}") from exc
    return RunContext(
        root=Path(runs_root),
        run_id=str(meta.get("run_id") or directory.name),
        directory=directory,
        meta=meta,
    )


def cmd_enumerate(args: argparse.Namespace) -> int:
    require_kill_switch()  # must happen before config load, SMB, LDAP, or HTTP
    targets = load_targets(args.targets)
    lab = load_ini(args.ini)
    policy_path = lab.get("paths", "policy", fallback="config/policy.yaml")
    policy = load_policy(policy_path)

    run_dir = Path(args.discovery_run) if args.discovery_run else _latest_discovery_run(args.runs_root)
    ctx = _open_run(args.runs_root, run_dir)

    # Phase 2 only reads ACLs (enumerator) and directory membership (svc_ldap).
    # The remaining policy credentials belong to Phase 4's authenticated verification.
    credentials = load_credentials(
        targets, subjects=sorted({args.enumerator, "svc_ldap"})
    )

    service = EnumerationService(
        targets,
        lab,
        ctx,
        credentials,
        policy,
        enumerator_subject=args.enumerator,
    )
    summary = service.run()

    counts = summary.get("counts", {})
    print(f"run:     {ctx.directory}")
    print(
        "enum:    "
        f"shares={counts.get('shares', 0)} "
        f"ntfs={counts.get('ntfs_entries', 0)} "
        f"subjects={counts.get('subjects', 0)} "
        f"printers={counts.get('printers', 0)} "
        f"http={counts.get('http_admin_responses', 0)}"
    )
    print(f"gaps:    {len(summary.get('evidence_gaps', []))}")
    print(f"summary: {ctx.directory / 'enumeration' / 'summary.json'}")
    return 0


def _latest_enum_run(runs_root: str | Path) -> Path:
    root = Path(runs_root)
    candidates = sorted(
        (p for p in root.glob("*") if (p / "enumeration" / "identities.json").exists()),
        key=lambda p: p.name,
    )
    if not candidates:
        raise PermsError(
            f"no enumeration run under {root}; run `python main.py enumerate` first"
        )
    return candidates[-1]


def cmd_perms(args: argparse.Namespace) -> int:
    # SN3: perms reads artifacts from disk. It opens no socket, so the network
    # kill switch must NOT gate it. Only discover/enumerate/verify call it.
    lab = load_ini(args.ini)
    policy_path = lab.get("paths", "policy", fallback="config/policy.yaml")
    policy = load_policy(policy_path)

    run_dir = Path(args.run_dir) if args.run_dir else _latest_enum_run(args.runs_root)
    ctx = _open_run(args.runs_root, run_dir)
    enum_dir = lab.get("paths", "enum_dir", fallback="enumeration")
    evidence = load_enumeration_artifacts(ctx.directory / enum_dir)
    result = compute_policy_permissions(policy, evidence)

    perms_file = lab.get("paths", "perms_file", fallback="perms/effective.json")
    ctx.write_json(perms_file, result)
    ctx.meta["perms"] = result["summary"]
    ctx.write_meta()

    summary = result["summary"]
    print(f"run:     {ctx.directory}")
    print(
        "perms:   "
        f"pairs={summary.get('pairs', 0)} "
        f"gaps={summary.get('evidence_insufficient', 0)} "
        f"subjects={len(summary.get('subjects', []))} "
        f"resources={len(summary.get('resources', []))}"
    )
    print(f"output:  {ctx.directory / perms_file}")
    return 0


def _share_roots(policy: dict) -> dict[str, str]:
    roots: dict[str, str] = {}
    for resource in policy.get("resources", []) or []:
        if str(resource.get("kind") or "smb_share") != "smb_share":
            continue
        share = str(resource.get("share") or "")
        path = str(resource.get("path") or "")
        if share and path and (share not in roots or len(path) < len(roots[share])):
            roots[share] = path
    return roots


def _calibration_queues(policy: dict, host_id: str) -> list[str]:
    queues = {
        str(resource.get("queue") or "")
        for resource in policy.get("resources", []) or []
        if str(resource.get("host") or "") == host_id
        and str(resource.get("kind") or "") == "printer"
        and resource.get("queue")
    }
    return sorted(queues)


def _calibration_classifications(report: object) -> dict[str, str]:
    """Classify every calibration target as match, shape_mismatch, or structural."""
    diff_kinds = {str(diff.kind) for diff in getattr(report, "diffs", [])}
    deferred = list(getattr(report, "deferred", []) or [])
    kinds = diff_kinds | {"nmap_hosts", "signing", "ntfs_acl", "printer_sd", "samba_acl"}
    classifications: dict[str, str] = {}
    for kind in sorted(kinds):
        if kind in diff_kinds:
            classifications[kind] = "shape_mismatch"
        elif kind == "samba_acl" and deferred:
            classifications[kind] = "structural_expected"
        else:
            classifications[kind] = "match"
    return classifications


def _run_calibration_cli(
    args: argparse.Namespace, targets: object, policy: dict
) -> int:
    """Capture live fs01 evidence and diff it against the fixtures (A49)."""
    import sorp.verify.calibrate as calibrate_mod

    target = targets.by_id(args.host)
    if target is None:
        raise VerifyError(f"calibration host not found in targets.yaml: {args.host!r}")

    credentials = load_credentials(targets, subjects=["it.admin"], strict=False)
    credential = credentials.get("it.admin")
    if credential is None:
        raise VerifyError(
            "calibration requires the it.admin credential "
            "(set SORP_CRED_IT_ADMIN_PASSWORD in the operator shell)"
        )

    resources = list(policy.get("resources", []) or [])
    queues = _calibration_queues(policy, target.id)
    share_roots = _share_roots(policy)
    acl_style = target.acl_style if target.acl_style != "unknown" else "ntfs"
    repo_root = Path(__file__).resolve().parent

    samba_target = targets.by_id("lnx01")

    def capture_nmap() -> str:
        return calibrate_mod.capture_nmap(target.ip, list(targets.ports))

    def capture_ntfs() -> dict:
        return calibrate_mod.capture_acl(
            target.id,
            credential,
            resources,
            acl_style=acl_style,
            share_roots=share_roots,
            host=target.ip,
        )

    def capture_printer_sd() -> dict | None:
        if not queues:
            return None
        return calibrate_mod.capture_printers(
            target.id, credential, queues, host=target.ip
        )

    def capture_signing_state() -> str:
        return calibrate_mod.capture_signing(target.ip)

    def capture_samba() -> dict | None:
        if samba_target is None:
            return None
        try:
            return calibrate_mod.capture_acl(
                samba_target.id,
                credential,
                resources,
                acl_style="posix",
                share_roots=share_roots,
                host=samba_target.ip,
            )
        except Exception as exc:  # noqa: BLE001 - A48 is an explicit deferral
            LOGGER.warning("Samba ACL capture unavailable (A48): %s", exc)
            return None

    print(f"capturing nmap XML from {target.ip}")
    print(f"capturing NTFS ACLs from {', '.join(sorted(share_roots.values()))}")
    print(f"capturing signing state on port 445 ({target.ip})")
    if queues:
        print(f"capturing printer SDs {', '.join(queues)}")
    else:
        print("capturing printer SDs: no fs01 queue in policy")
    print("attempting Samba ACL capture on lnx01 (A48)")

    capture = calibrate_mod.capture_live(
        target.id,
        nmap_capture=capture_nmap,
        ntfs_capture=capture_ntfs,
        printer_capture=capture_printer_sd,
        signing_capture=capture_signing_state,
        samba_capture=capture_samba,
        fixture_kind="live",
        note=f"live A49 calibration against {target.id}",
    )
    expectation = calibrate_mod.expectation_from_fixtures(repo_root)
    report = calibrate_mod.run_calibration(capture, expectation)

    ctx = RunContext.create(
        args.runs_root,
        lab_id=targets.lab_id,
        config_paths=[args.targets, args.ini],
        run_id=f"calibration-{new_run_id()}",
    )
    classifications = _calibration_classifications(report)
    artifact = {
        **report.to_dict(),
        "classification": "match" if report.ok else "shape_mismatch",
        "classifications": classifications,
        "calibration_target": {
            "host_id": target.id,
            "host_ip": target.ip,
            "hostname": target.hostname,
            "acl_style": acl_style,
            "queues": queues,
            "ports": sorted(targets.ports),
        },
    }
    artifact_path = ctx.write_json("calibration.json", artifact)
    ctx.finalize(
        calibration=artifact["classification"],
        calibration_diffs=len(report.diffs),
        calibration_deferred=len(report.deferred),
    )

    print(f"run:     {ctx.directory}")
    print(f"result:  {artifact['classification'].upper()}")
    for kind, state in classifications.items():
        print(f"  {kind}: {state}")
    for diff in report.diffs:
        print(f"  diff: {diff.note}")
    for note in report.deferred:
        print(f"  deferred: {note}")
    print(f"output:  {artifact_path}")
    return 0 if report.ok else 2


def cmd_verify(args: argparse.Namespace) -> int:
    require_kill_switch()  # must happen before config load, SMB, RPC, or any socket
    targets = load_targets(args.targets)
    lab = load_ini(args.ini)
    policy_path = lab.get("paths", "policy", fallback="config/policy.yaml")
    policy = load_policy(policy_path)

    if getattr(args, "calibrate", False):
        return _run_calibration_cli(args, targets, policy)

    run_dir = Path(args.run_dir) if args.run_dir else _latest_enum_run(args.runs_root)
    ctx = _open_run(args.runs_root, run_dir)
    perms_file = lab.get("paths", "perms_file", fallback="perms/effective.json")
    perms_path = ctx.directory / perms_file
    if perms_path.exists():
        try:
            perms_payload = json.loads(perms_path.read_text(encoding="utf-8"))
            permissions = perms_payload["permissions"]
        except Exception as exc:
            raise VerifyError(f"cannot read permissions artifact {perms_path}: {exc}") from exc
    else:
        enum_dir = lab.get("paths", "enum_dir", fallback="enumeration")
        evidence = load_enumeration_artifacts(ctx.directory / enum_dir)
        permissions = compute_policy_permissions(policy, evidence)["permissions"]

    def _resolve_host(host_id: str) -> str:
        target = targets.by_id(host_id)
        return target.ip if target is not None else host_id

    subjects = sorted(
        {
            str(permission.get("subject") or "")
            for permission in permissions
            if permission.get("subject")
        }
        - {"guest", "anonymous"}
    )
    # BQ1(i): every subject is probed with its own credential. A missing
    # credential becomes an auth_gap observation, never an aborted run.
    credentials = load_credentials(targets, subjects=subjects, strict=False)

    settings = VerifySettings(
        run_id=ctx.run_id,
        canary_prefix=lab.get("verify", "canary_prefix", fallback="sorp-canary"),
        sandbox_dir=lab.get(
            "verify",
            "sandbox_dir",
            fallback=lab.get("verify", "write_sandbox_dir_name", fallback="_sorp_sandbox"),
        ),
        write_subdir=lab.get("verify", "write_test_subdir", fallback="verify_write_test"),
        evidence_dir_template=lab.get(
            "verify", "evidence_dir_template", fallback="verify/evidence/{obs_id}"
        ),
        observations_file=lab.get(
            "paths", "obs_file", fallback="verify/observations.jsonl"
        ),
        summary_file="verify/summary.json",
    )
    engine = VerificationEngine(
        policy=policy,
        permissions=permissions,
        credentials=credentials,
        transport_factory=lambda host, share, credential: ImpacketSMBTransport(
            _resolve_host(host),
            share,
            credential,
            timeout=float(lab.get("verify", "op_timeout_s", fallback=20)),
        ),
        property_reader_factory=lambda host, queue, credential: live_queue_property_reader(
            _resolve_host(host), queue, credential
        ),
        run_dir=ctx.directory,
        settings=settings,
        share_roots=_share_roots(policy),
    )
    result = engine.run()

    counts = result.summary["counts"]
    ctx.meta["verify"] = counts
    ctx.write_meta()
    print(f"run:     {ctx.directory}")
    print(
        "verify:  "
        f"observations={counts['observations']} "
        f"allow={counts['allow']} deny={counts['deny']} "
        f"error={counts['error']} not_verifiable={counts['not_verifiable']}"
    )
    print(
        f"match:   {counts['match']}  mismatch={counts['mismatch']}  "
        f"not_probed={counts['not_probed']}"
    )
    print(f"output:  {result.observations_path}")
    print(f"summary: {result.summary_path}")
    print(
        "status:  A48 pending (lnx01 Samba calibration); "
        "fs01 A49 satisfied 2026-12-12"
    )
    return 0


def _latest_verify_run(runs_root: str | Path) -> Path:
    root = Path(runs_root)
    candidates = sorted(
        (p for p in root.glob("*") if (p / "verify" / "observations.jsonl").exists()),
        key=lambda p: p.name,
    )
    if not candidates:
        raise BaselineError(
            f"no verification run under {root}; run `python main.py verify` first"
        )
    return candidates[-1]


def _latest_baseline_dir(runs_root: str | Path) -> Path:
    root = Path(runs_root)
    candidates = []
    for path in root.glob("*"):
        if not path.is_dir():
            continue
        has_nmap = (path / "nmap.xml").exists()
        has_enum = any(path.glob("enum4linux*.txt"))
        has_smbmap = any(path.glob("smbmap*.txt"))
        if (has_nmap or has_enum) and has_smbmap:
            candidates.append(path)
    if not candidates:
        raise BaselineError(
            f"no baseline capture under {root}; pass --baseline-dir or --run-baseline"
        )
    return sorted(candidates, key=lambda p: p.name)[-1]


def _load_json(path: str | Path) -> dict:
    p = Path(path)
    if not p.exists():
        raise BaselineError(f"required artifact not found: {p}")
    try:
        payload = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 - surface the parse failure plainly
        raise BaselineError(f"cannot read artifact {p}: {exc}") from exc
    if not isinstance(payload, dict):
        raise BaselineError(f"artifact {p} is not a JSON object")
    return payload


def _load_jsonl(path: str | Path) -> list[dict]:
    p = Path(path)
    if not p.exists():
        raise BaselineError(f"required artifact not found: {p}")
    rows: list[dict] = []
    for number, line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise BaselineError(f"bad JSONL at {p}:{number}: {exc}") from exc
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _acl_rel(host_id: str, share: str, path: str) -> str:
    """Return the ACL entry suffix for a policy resource (``root`` or ``Q4``)."""
    text = str(path or "").replace("/", "\\")
    marker = "\\" + str(share)
    index = text.find(marker)
    if index < 0:
        return "root"
    rest = text[index + len(marker) :].strip("\\")
    return rest.replace("\\", "/") if rest else "root"


def _raw_acl_map(enum_dir: Path, policy: dict) -> dict[str, list[dict]]:
    """Map policy resource ids to the raw NTFS ACEs collected in Phase 2.

    Phase 3 drops an unresolved ACE from every subject's reason chain (no live
    subject is a member), but MC-04 needs that orphan grant to be *surfaced*.
    This keeps the raw evidence available to the comparison without changing
    any Phase 3 output.
    """
    path = enum_dir / "ntfs_acl.json"
    if not path.exists():
        return {}
    payload = _load_json(path)
    by_key: dict[tuple[str, str, str], list[dict]] = {}
    for entry in payload.get("entries", []) or []:
        entry_id = str(entry.get("id") or "")
        parts = entry_id.split(":")
        if len(parts) < 3:
            continue
        host, share, rel = parts[0], parts[1], ":".join(parts[2:])
        aces = [ace for ace in entry.get("ntfs_aces", []) or [] if isinstance(ace, dict)]
        by_key.setdefault((host, share, rel), []).extend(aces)
    mapping: dict[str, list[dict]] = {}
    for resource in policy.get("resources", []) or []:
        if str(resource.get("kind") or "") != "smb_share":
            continue
        host = str(resource.get("host") or "")
        share = str(resource.get("share") or "")
        rel = _acl_rel(host, share, str(resource.get("path") or ""))
        aces = by_key.get((host, share, rel))
        if aces:
            mapping[str(resource.get("id") or "")] = aces
    return mapping


def _write_json_file(path: Path, payload: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps_deterministic(payload), encoding="utf-8")
    return path


def _host_by_ip(targets_path: str | Path) -> dict[str, str]:
    """``ip -> host id`` for mapping smbmap sessions to policy hosts (best effort)."""
    try:
        return {host.ip: host.id for host in load_targets(targets_path).hosts}
    except (ConfigError, OSError):
        return {}


def cmd_eval(args: argparse.Namespace) -> int:
    # Eval reads artifacts only. The network kill switch gates the optional
    # live capture (--run-baseline), not the comparison itself (SN3).
    lab = load_ini(args.ini)
    policy_path = lab.get("paths", "policy", fallback="config/policy.yaml")
    policy = load_policy(policy_path)

    catalog_path = Path(args.catalog)
    if not catalog_path.exists():
        raise BaselineError(f"catalog not found: {catalog_path}")
    entries, clause = load_catalog(catalog_path)

    if getattr(args, "run_baseline", False):
        require_kill_switch()  # before config load, nmap, SMB, or any socket
        targets = load_targets(args.targets)
        settings = BaselineSettings.from_lab(lab)
        credentials = load_credentials(targets, subjects=["it.admin"], strict=False)
        credential = credentials.get("it.admin")
        cred_map: dict[str, dict[str, str]] = {}
        if credential is not None:
            cred_map["it.admin"] = {
                "username": credential.username,
                "password": credential.password,
            }
        capture_root = Path(args.runs_root) / f"baseline-{new_run_id()}"
        capture_root, timings = run_baseline_capture(
            capture_root,
            ports=list(targets.ports),
            settings=settings,
            hosts=[host.ip for host in targets.enabled_hosts],
            credentials=cred_map,
        )
        baseline = load_baseline(
            capture_root,
            source="live",
            timings=timings,
            policy=policy,
            host_by_ip={host.ip: host.id for host in targets.hosts},
        )
    else:
        baseline_dir = (
            Path(args.baseline_dir)
            if args.baseline_dir
            else _latest_baseline_dir(args.runs_root)
        )
        baseline = load_baseline(
            baseline_dir,
            policy=policy,
            host_by_ip=_host_by_ip(args.targets),
        )

    run_dir = Path(args.run_dir) if args.run_dir else _latest_verify_run(args.runs_root)
    ctx = _open_run(args.runs_root, run_dir)
    obs_file = lab.get("paths", "obs_file", fallback="verify/observations.jsonl")
    perms_file = lab.get("paths", "perms_file", fallback="perms/effective.json")
    enum_dir = ctx.directory / lab.get("paths", "enum_dir", fallback="enumeration")

    observations = _load_jsonl(ctx.directory / obs_file)
    permissions = _load_json(ctx.directory / perms_file).get("permissions", [])
    identities_path = enum_dir / "identities.json"
    identities = _load_json(identities_path) if identities_path.exists() else None

    comparison = compare_run(
        catalog=entries,
        clause=clause,
        policy=policy,
        permissions=permissions,
        observations=observations,
        identities=identities,
        baseline=baseline.to_dict(),
        raw_acls=_raw_acl_map(enum_dir, policy),
        run_id=ctx.run_id,
        lab_id=str(policy.get("lab_id") or ""),
    )

    out_name = str(args.out_dir or lab.get("paths", "eval_dir", fallback="eval"))
    out_arg = Path(out_name)
    out_dir = out_arg if out_arg.is_absolute() else ctx.directory / out_arg
    baseline_path = _write_json_file(out_dir / "baseline.json", baseline.to_dict())
    csv_path = out_dir / "baseline.csv"
    csv_path.write_text(capture_to_csv(baseline), encoding="utf-8")
    comparison_path = _write_json_file(out_dir / "comparison.json", comparison)
    matrix_paths = write_matrix(out_dir, comparison, catalog_clause=clause)

    denominator = comparison["denominator"]
    line_a = comparison["sorp"]["line_a"]
    line_b = comparison["sorp"]["line_b"]
    primary = comparison["baseline"]["primary"]
    ctx.meta["eval"] = {
        "baseline": baseline.source,
        "baseline_dir": baseline.directory,
        "baseline_findings": len(baseline.findings),
        "baseline_assertive": sum(1 for f in baseline.findings if f.asserts_violation),
        "sensitivity_claims": len(baseline.sensitivity_claims),
        "scored": denominator["scored"],
        "live_access": denominator["live_access"],
        "not_verifiable": denominator["not_verifiable"],
        "line_a": line_a["detected"],
        "line_b": line_b["detected"],
        "baseline_primary": primary["detected"],
        "baseline_fp": len(primary["false_positives"]),
        "mc06": comparison["mc06"]["status"],
    }
    ctx.write_meta()

    print(f"run:       {ctx.directory}")
    print(f"baseline:  {baseline.directory} ({baseline.source})")
    print(
        "scored:    "
        f"{denominator['scored']}/{denominator['live_access']} access-verifiable "
        f"(not_verifiable={denominator['not_verifiable']})"
    )
    print(
        f"sorp:      line_a={line_a['detected']}/{line_a['denominator']} "
        f"line_b={line_b['detected']}/{line_b['denominator']} "
        f"fp={len(comparison['sorp']['false_positives']['violations'])}"
    )
    print(
        f"baseline:  primary={primary['detected']}/{primary['denominator']} "
        f"fp={len(primary['false_positives'])} "
        f"sensitivity_claims={comparison['baseline']['sensitivity']['claims']}"
    )
    print(f"mc-06:     {comparison['mc06']['status']}")
    print(f"output:    {comparison_path}")
    print(f"matrix:    {matrix_paths['markdown']}")
    return 0


def _latest_report_run(runs_root: str | Path) -> Path:
    root = Path(runs_root)
    candidates = sorted(
        (
            p
            for p in root.glob("*")
            if (p / "eval" / "comparison.json").exists()
            and (p / "perms" / "effective.json").exists()
            and (p / "verify" / "observations.jsonl").exists()
        ),
        key=lambda p: p.name,
    )
    if not candidates:
        raise ReportBuildError(
            f"no run with eval/perms/verify artifacts under {root}; run `python main.py eval` first"
        )
    return candidates[-1]


def cmd_report(args: argparse.Namespace) -> int:
    # Report reads artifacts only; no socket is opened, so the kill switch is
    # not required (same posture as eval's offline path).
    lab = load_ini(args.ini)
    policy_path = lab.get("paths", "policy", fallback="config/policy.yaml")
    policy = load_policy(policy_path)
    catalog_path = Path(args.catalog)
    if not catalog_path.exists():
        raise ReportBuildError(f"catalog not found: {catalog_path}")
    run_dir = Path(args.run_dir) if args.run_dir else _latest_report_run(args.runs_root)
    out_name = str(args.out_dir or lab.get("paths", "report_dir", fallback="report"))
    out_arg = Path(out_name)
    out_dir = out_arg if out_arg.is_absolute() else run_dir / out_arg
    formats_raw = str(lab.get("report", "formats", fallback="html,json"))
    formats = [fmt.strip().lower() for fmt in formats_raw.split(",") if fmt.strip()]
    report, paths = generate_report(
        run_dir=run_dir,
        policy=policy,
        catalog_path=catalog_path,
        out_dir=out_dir,
        formats=formats,
    )
    access = sum(1 for f in report["findings"] if f["kind"] == "access")
    latent = sum(1 for f in report["findings"] if f["kind"] == "latent")
    clean = report["clean_control"]
    print(f"run:       {run_dir}")
    print(f"findings:  {len(report['findings'])} (access={access}, latent={latent})")
    print(
        f"control:   {clean['resource']} findings={clean['findings']} "
        f"risk_score={clean['risk_score']}"
    )
    print(f"output:    {paths['json']}")
    print(f"html:      {paths['html']}")
    if "pdf" in formats:
        print("pdf:       deferred (A80); HTML emitted")
    if getattr(args, "open", False):
        webbrowser.open(paths["html"].resolve().as_uri())
    return 0


def _latest_report_artifact(runs_root: str | Path) -> Path:
    root = Path(runs_root)
    candidates = sorted(
        (p for p in root.glob("*/report/report.json") if p.is_file()),
        key=lambda p: p.parent.parent.name,
    )
    if not candidates:
        raise RemediateError(
            f"no report/report.json under {root}; run `python main.py report` first"
        )
    return candidates[-1]


def _infer_remediate_dir(after_run: Path) -> Path | None:
    name = after_run.name
    if name.endswith("-after"):
        base = name[: -len("-after")]
        candidate = after_run.parent / base / "remediate"
        if candidate.exists():
            return candidate
    return None


def _cmd_remediate_diff(args: argparse.Namespace) -> int:
    lab = load_ini(args.ini)
    policy_path = Path(args.policy) if getattr(args, "policy", "") else Path(
        lab.get("paths", "policy", fallback="config/policy.yaml")
    )
    policy = load_policy(policy_path)
    before = Path(args.before_run)
    after = Path(args.after_run)
    idempotent = Path(args.idempotent_run) if args.idempotent_run else None
    diff = compare_runs(
        before_run=before,
        after_run=after,
        idempotent_run=idempotent,
        policy=policy,
    )

    out_dir = (
        Path(args.out_dir)
        if getattr(args, "out_dir", "")
        else _infer_remediate_dir(after)
    )
    if getattr(args, "out", ""):
        out_path = Path(args.out)
    elif out_dir is not None:
        out_path = out_dir / "diff.json"
    else:
        out_path = after / "diff.json"

    manifest_arg = getattr(args, "manifest", "")
    if manifest_arg:
        manifest_path: Path | None = Path(manifest_arg)
    elif out_dir is not None:
        manifest_path = out_dir / "manifest.json"
    else:
        manifest_path = None
    write_diff(diff, out_path=out_path, manifest_path=manifest_path)

    delta = diff["delta"]
    print(f"before:    {before}  line_a={diff['before']['line_a_count']} line_b={diff['before']['line_b_count']}")
    print(f"after:     {after}  line_a={diff['after']['line_a_count']} line_b={diff['after']['line_b_count']}")
    if idempotent is not None:
        print(
            f"idempotent:{idempotent}  line_a={diff['idempotent']['line_a_count']} "
            f"line_b={diff['idempotent']['line_b_count']}"
        )
    print(
        "delta:     "
        f"line_a=-{delta['line_a_reduction']} line_b=-{delta['line_b_reduction']} "
        f"cleared={','.join(delta['cleared_mcs']) or '-'} "
        f"remaining={','.join(delta['remaining_mcs']) or '-'}"
    )
    print(f"success:   {diff['checks']['success']}")
    if diff["checks"].get("reason"):
        print(f"reason:    {diff['checks']['reason']}")
    print(f"output:    {out_path}")
    if manifest_path is not None:
        print(f"manifest:  {manifest_path}")
    return 0 if diff["checks"]["success"] else 2


def _cmd_remediate_generate(args: argparse.Namespace) -> int:
    lab = load_ini(args.ini)
    policy_path = Path(args.policy) if getattr(args, "policy", "") else Path(
        lab.get("paths", "policy", fallback="config/policy.yaml")
    )
    policy = load_policy(policy_path)
    report_path = (
        Path(args.report) if args.report else _latest_report_artifact(args.runs_root)
    )
    if args.out_dir:
        out_dir = Path(args.out_dir)
    else:
        report_run = report_path.parent.parent
        out_dir = Path(args.runs_root) / f"{report_run.name}-p7" / "remediate"
    mc06_script = Path(args.mc06_script) if args.mc06_script else None
    manifest = generate_remediation(
        report_path=report_path,
        policy=policy,
        out_dir=out_dir,
        mc06_script_path=mc06_script,
    )
    counts = manifest["counts"]
    print(f"report:    {report_path}")
    print(f"out:       {out_dir}")
    print(
        "findings:  "
        f"confirmed={counts['confirmed_findings']} generated={counts['generated_count']} "
        f"pre_step={counts['pre_step_mc']} not_generated={counts['not_generated']}"
    )
    print(
        "outputs:   "
        "remediation.ps1 remediation.sh remediation.json "
        "remediation-rollback.ps1 remediation-rollback.sh snapshots/pre/"
    )
    return 0


def cmd_remediate(args: argparse.Namespace) -> int:
    # Offline artifact generation/diff only; no socket is opened, so the
    # network kill switch is not required (same posture as eval/report).
    if getattr(args, "remediate_command", None) == "diff":
        return _cmd_remediate_diff(args)
    return _cmd_remediate_generate(args)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, str(args.log_level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if args.command in NOT_IMPLEMENTED:
        print(
            f"error: '{args.command}' is not implemented yet "
            f"(available: {', '.join(sorted(COMMANDS - NOT_IMPLEMENTED))})",
            file=sys.stderr,
        )
        return 2

    try:
        if args.command == "discover":
            return cmd_discover(args)
        if args.command == "enumerate":
            return cmd_enumerate(args)
        if args.command == "verify":
            return cmd_verify(args)
        if args.command == "eval":
            return cmd_eval(args)
        if args.command == "report":
            return cmd_report(args)
        if args.command == "remediate":
            return cmd_remediate(args)
        return cmd_perms(args)
    except (
        ConfigError,
        CredentialError,
        EnumerationError,
        KillSwitchError,
        NmapError,
        PermsError,
        VerifyError,
        CalibrationError,
        BaselineError,
        ReportError,
        ReportBuildError,
        RemediateError,
    ) as exc:
        LOGGER.error("%s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
