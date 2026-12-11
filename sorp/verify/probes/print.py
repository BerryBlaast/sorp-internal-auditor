"""Read-only printer probes.

Phase 4 connects to a queue and reads its properties; it never submits a job,
uploads a driver, or pauses a real queue (R9/R10, BQ3). ``print`` and ``manage``
are therefore recorded as not probed, with the Phase 3 expectation preserved.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Mapping

from sorp.verify.probes import PrinterProbeOutcome
from sorp.verify.transport import classify_transport_exception

EVIDENCE_LIMIT = 1_000_000

PropertyReader = Callable[[], Mapping[str, Any]]


def _truncate(text: str) -> str:
    if len(text) <= EVIDENCE_LIMIT:
        return text
    omitted = len(text) - EVIDENCE_LIMIT
    return text[:EVIDENCE_LIMIT] + f"\n[truncated {omitted} bytes at 1 MB evidence cap]\n"


def probe_queue_properties(
    reader: PropertyReader | None, *, op: str = "read"
) -> PrinterProbeOutcome:
    """Read queue configuration. No state is changed."""
    label = op.upper()
    if reader is None:
        return PrinterProbeOutcome(
            "error",
            f"[{label}] no printer property reader configured\n",
            error="no printer property reader configured",
        )
    try:
        properties = reader()
    except Exception as exc:  # noqa: BLE001 - deny/error is a result
        kind = classify_transport_exception(exc)
        message = f"{type(exc).__name__}: {exc}"
        if kind == "deny":
            return PrinterProbeOutcome("deny", _truncate(f"[{label}] access denied\n{message}\n"))
        return PrinterProbeOutcome(
            "error", _truncate(f"[{label}] probe error\n{message}\n"), error=message
        )
    body = json.dumps(dict(properties), sort_keys=True, indent=2, ensure_ascii=False)
    return PrinterProbeOutcome("allow", _truncate(f"[{label}] queue properties\n{body}\n"))


def not_probed(op: str) -> PrinterProbeOutcome:
    """Return a sentinel outcome for an operation deliberately not exercised.

    The engine converts this into ``observed=not_verifiable`` with reason
    ``not_probed``; the probe type stays simple.
    """
    return PrinterProbeOutcome(
        "error",
        f"[{op.upper()}] not probed: read-only Phase 4 policy (R9/R10, BQ3)\n",
        error=f"{op} is not probed by Phase 4 policy",
    )


def live_queue_property_reader(
    host: str, queue: str, credential: Any
) -> PropertyReader:
    """Build a read-only queue-property reader for a live spooler.

    Only ``hRpcOpenPrinter`` + ``hRpcGetPrinter`` are used. No job, driver, or
    state-changing call is made (BQ3). The impacket import stays lazy.
    """

    def read() -> Mapping[str, Any]:
        from sorp.enumeration.smb import LiveSmbSession

        session = LiveSmbSession(host, credential)
        dce = None
        handle = None
        try:
            from impacket.dcerpc.v5 import rprn  # type: ignore[import-not-found]

            dce = session._rpc(r"\spoolss")
            dce.bind(rprn.MSRPC_UUID_RPRN)
            printer_name = (
                f"\\\\{host}\\{queue}\x00"
                if host and not queue.startswith("\\\\")
                else queue + "\x00"
            )
            opened = rprn.hRpcOpenPrinter(dce, printer_name)
            handle = (
                opened["pHandle"]
                if isinstance(opened, Mapping) and "pHandle" in opened
                else opened
            )
            getter = getattr(rprn, "hRpcGetPrinter", None)
            if getter is None:
                raise RuntimeError("rprn GetPrinter is not exposed by this impacket build")
            response = getter(dce, handle, 2)
            info = response["InfoStruct"]["PrinterInfo2"]
            return {
                "queue": queue,
                "name": str(info["pPrinterName"]),
                "driver": str(info["pDriverName"]),
                "port": str(info["pPortName"]),
                "status": int(info["Status"]),
                "jobs": int(info["cJobs"]),
            }
        finally:
            if handle is not None:
                try:
                    rprn.hRpcClosePrinter(dce, handle)  # type: ignore[name-defined]
                except Exception:  # pragma: no cover - defensive
                    pass
            if dce is not None:
                try:
                    dce.disconnect()
                except Exception:  # pragma: no cover - defensive
                    pass
            try:
                session.close()
            except Exception:  # pragma: no cover - defensive
                pass

    return read


__all__ = [
    "EVIDENCE_LIMIT",
    "PropertyReader",
    "live_queue_property_reader",
    "not_probed",
    "probe_queue_properties",
]
