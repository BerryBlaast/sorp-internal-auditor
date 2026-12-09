"""NFS export model and parser.

The module ships in full, but live verification is **deferred** while A2 is in effect.
When ``nfs_live`` is false (the default), exports are recorded with
``status="deferred"`` and no socket is opened. A deferred export is never evidence of
access and must never be counted as a false negative in Phase 5.
"""

from __future__ import annotations

import logging
import re
from typing import Iterable

from sorp.models import NfsExport

LOGGER = logging.getLogger(__name__)

_CLIENT_RE = re.compile(r"^(?P<client>[^()]+?)(?:\((?P<options>[^)]*)\))?$")


class NfsError(RuntimeError):
    """Raised when an exports line cannot be parsed."""


def parse_exports(text: str, *, host_id: str = "nas01") -> list[NfsExport]:
    """Parse an ``/etc/exports``-style document into deferred export records."""
    exports: list[NfsExport] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            raise NfsError(f"line {lineno}: expected a path and at least one client")
        path = parts[0]
        clients: list[str] = []
        options: set[str] = set()
        for token in parts[1:]:
            match = _CLIENT_RE.match(token)
            if not match:
                raise NfsError(f"line {lineno}: invalid client spec {token!r}")
            client = match.group("client").strip()
            if client:
                clients.append(client)
            if match.group("options"):
                options.update(
                    opt.strip() for opt in match.group("options").split(",") if opt.strip()
                )
        exports.append(
            NfsExport(
                id=f"{host_id}:{path}",
                host_id=host_id,
                path=path,
                clients=sorted(set(clients)),
                options=sorted(options),
                status="deferred",
                reason="A2: NFS live verification deferred",
            )
        )
    return sorted(exports, key=lambda e: (e.path, e.id))


class NfsEnumerator:
    """Deferred-by-default NFS reader.

    ``live_enabled`` exists so the future Phase 3/4 build can flip one config flag;
    until then it must stay false and :meth:`enumerate` returns the documented model.
    """

    def __init__(self, *, live_enabled: bool = False) -> None:
        self.live_enabled = live_enabled

    def enumerate(self, text: str, *, host_id: str = "nas01") -> list[NfsExport]:
        exports = parse_exports(text, host_id=host_id)
        if not self.live_enabled:
            for export in exports:
                export.status = "deferred"
                export.reason = "A2: NFS live verification deferred"
            LOGGER.info("NFS live verification disabled; %d export(s) recorded as deferred", len(exports))
            return exports

        # Live verification is intentionally not implemented while A2 is active.
        # Fail closed rather than pretending an export was verified.
        for export in exports:
            export.status = "unverified"
            export.reason = "A2: live NFS implementation not enabled in this build"
        return exports


def exports_from_lines(
    lines: Iterable[str], *, host_id: str = "nas01"
) -> list[NfsExport]:
    """Convenience wrapper for callers that already split a file into lines."""
    return parse_exports("\n".join(lines), host_id=host_id)
