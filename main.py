#!/usr/bin/env python3
"""SORP CLI orchestrator.

Implements ``discover`` (Phase 1), ``enumerate`` (Phase 2), ``perms`` (Phase 3),
and ``verify`` (Phase 4). Unimplemented verbs exit 2 with an explicit message so
scripts fail loudly instead of silently doing nothing.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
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
from sorp.runtime import KillSwitchError, RunContext, new_run_id, require_kill_switch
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
NOT_IMPLEMENTED = set(COMMANDS) - {"discover", "enumerate", "perms", "verify"}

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
        "status:  APPROVED-AS-IN-PROGRESS (A49 exit gate: real fs01/lnx01 "
        "calibration and diff resolution still required)"
    )
    return 0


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
    ) as exc:
        LOGGER.error("%s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
