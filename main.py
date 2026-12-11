#!/usr/bin/env python3
"""SORP CLI orchestrator.

Phase 1 implements ``discover``; Phase 2 adds ``enumerate``. Every other verb exits 2
with an explicit "not implemented" message so scripts fail loudly instead of silently
doing nothing.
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
from sorp.runtime import KillSwitchError, RunContext, require_kill_switch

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
NOT_IMPLEMENTED = set(COMMANDS) - {"discover", "enumerate"}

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


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, str(args.log_level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if args.command in NOT_IMPLEMENTED:
        print(
            f"error: '{args.command}' is not implemented in Phase 1 "
            f"(only: {', '.join(sorted(COMMANDS - NOT_IMPLEMENTED))})",
            file=sys.stderr,
        )
        return 2

    try:
        if args.command == "discover":
            return cmd_discover(args)
        return cmd_enumerate(args)
    except (ConfigError, CredentialError, EnumerationError, KillSwitchError, NmapError) as exc:
        LOGGER.error("%s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
