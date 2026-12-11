"""SMB file probes: LIST, READ, WRITE, DELETE.

READ only opens the pre-provisioned ``read-canary.txt``. WRITE and DELETE operate
on canaries created by this run under the configured sandbox. Evidence is capped
at 1 MB per observation (C4); a larger listing is truncated with a note.
"""

from __future__ import annotations

import hashlib

from sorp.verify.probes import ProbeOutcome
from sorp.verify.transport import SMBTransport, classify_transport_exception

EVIDENCE_LIMIT = 1_000_000

#: Human-readable rights per file operation, recorded in evidence headers.
_OP_LABEL = {
    "list": "LIST",
    "read": "READ",
    "write": "WRITE",
    "delete": "DELETE",
}


def _truncate(text: str) -> str:
    if len(text) <= EVIDENCE_LIMIT:
        return text
    omitted = len(text) - EVIDENCE_LIMIT
    return text[:EVIDENCE_LIMIT] + f"\n[truncated {omitted} bytes at 1 MB evidence cap]\n"


def _evidence(op: str, heading: str, body: str) -> str:
    return _truncate(f"[{_OP_LABEL.get(op, op.upper())}] {heading}\n{body}\n")


def _failure(op: str, exc: BaseException) -> ProbeOutcome:
    kind = classify_transport_exception(exc)
    message = f"{type(exc).__name__}: {exc}"
    if kind == "deny":
        return ProbeOutcome("deny", _evidence(op, "access denied", message))
    return ProbeOutcome("error", _evidence(op, "probe error", message), error=message)


def probe_list(transport: SMBTransport, path: str = "") -> ProbeOutcome:
    """Enumerate a directory. Harmless and read-only."""
    try:
        names = transport.list_path(path)
    except Exception as exc:  # noqa: BLE001 - deny/error is a result, not a crash
        return _failure("list", exc)
    body = "\n".join(names) if names else "(empty)"
    return ProbeOutcome("allow", _evidence("list", f"path={path!r}", body))


def probe_read(transport: SMBTransport, canary_path: str) -> ProbeOutcome:
    """Read the designated canary and record its size and SHA-256."""
    try:
        data = transport.read_file(canary_path)
    except Exception as exc:  # noqa: BLE001
        return _failure("read", exc)
    digest = hashlib.sha256(data).hexdigest()
    preview = data[:256].decode("utf-8", errors="replace")
    body = f"path={canary_path!r}\nsize={len(data)}\nsha256={digest}\npreview={preview!r}"
    return ProbeOutcome("allow", _evidence("read", "canary read", body))


def probe_write(
    transport: SMBTransport,
    canary_path: str,
    data: bytes,
    *,
    tracker: object | None = None,
) -> ProbeOutcome:
    """Create a fresh canary, then read it back to prove the write landed."""
    try:
        transport.write_file(canary_path, data)
    except Exception as exc:  # noqa: BLE001
        return _failure("write", exc)
    # Track immediately after write succeeds so a readback denial or mismatch
    # never leaves an orphaned canary on the target share (R5).
    track_fn = getattr(tracker, "track", None)
    if callable(track_fn):
        track_fn(transport, canary_path)
    try:
        readback = transport.read_file(canary_path)
    except Exception as exc:  # noqa: BLE001
        return _failure("write", exc)
    expected = hashlib.sha256(data).hexdigest()
    actual = hashlib.sha256(readback).hexdigest()
    body = (
        f"path={canary_path!r}\nsize={len(data)}\nsha256={expected}\n"
        f"readback_sha256={actual}\nverified={expected == actual}"
    )
    if expected != actual:
        message = "write readback content mismatch"
        return ProbeOutcome("error", _evidence("write", "readback mismatch", body), error=message)
    return ProbeOutcome("allow", _evidence("write", "canary written and read back", body))


def probe_delete(transport: SMBTransport, canary_path: str) -> ProbeOutcome:
    """Delete a canary created by this run."""
    try:
        transport.delete_file(canary_path)
    except Exception as exc:  # noqa: BLE001
        return _failure("delete", exc)
    return ProbeOutcome(
        "allow", _evidence("delete", "canary deleted", f"path={canary_path!r}")
    )


__all__ = [
    "EVIDENCE_LIMIT",
    "probe_delete",
    "probe_list",
    "probe_read",
    "probe_write",
]
