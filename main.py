#!/usr/bin/env python3
"""SORP CLI orchestrator.

Phase 1 implements ``discover`` only. Every other verb exits 2 with an explicit
"not implemented" message so scripts fail loudly instead of silently doing nothing.
"""

from __future__ import annotations

import argparse
import logging
import sys

from sorp.config import ConfigError, load_ini, load_targets
from sorp.discovery import DiscoveryService
from sorp.discovery.nmap_runner import NmapError
from sorp.runtime import RunContext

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
NOT_IMPLEMENTED = set(COMMANDS) - {"discover"}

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
    for name in NOT_IMPLEMENTED:
        sub.add_parser(name, help="not implemented in Phase 1")
    return parser


def cmd_discover(args: argparse.Namespace) -> int:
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
        return cmd_discover(args)
    except (ConfigError, NmapError) as exc:
        LOGGER.error("%s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
