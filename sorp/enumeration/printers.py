"""Printer queue and print-service enumeration.

Windows spooler queues are read through ``rprn.hRpcOpenPrinter``. When the queue
security descriptor cannot be read (including impacket builds that do not expose
``RpcGetPrinter``), the queue is kept with ``acl_status="unavailable"`` and the run
continues (MC-10 evidence gap, Q4).

Network printers and CUPS are inspected through unauthenticated HTTP GETs with the
standard library only. No print jobs, drivers, or IPP operations are performed.
"""

from __future__ import annotations

import http.client
import logging
import re
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, Sequence

from sorp.enumeration.smb import ace_from_mapping, parse_security_descriptor
from sorp.models import Ace, HttpObservation, Printer

LOGGER = logging.getLogger(__name__)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


class PrinterError(RuntimeError):
    """Raised when a queue cannot be reached."""


class PrinterAclUnavailable(PrinterError):
    """Queue metadata was reachable but its security descriptor was not."""


def parse_printer_payload(
    payload: Mapping[str, Any],
    *,
    host_id: str,
    names: Mapping[str, str] | None = None,
) -> list[Printer]:
    """Parse a recorded rprn payload (fixture shape) into printers."""
    printers: list[Printer] = []
    for record in payload.get("printers", []):
        if not isinstance(record, Mapping):
            continue
        name = str(record.get("name") or "")
        if not name:
            continue
        aces = [
            ace_from_mapping(ace, source="rprn", names=names)
            for ace in record.get("aces", []) or []
            if isinstance(ace, Mapping)
        ]
        printers.append(
            Printer(
                id=f"{host_id}:{name}",
                host_id=host_id,
                name=name,
                share_name=str(record.get("share_name") or ""),
                driver=str(record.get("driver") or ""),
                port=str(record.get("port") or ""),
                acl_status=str(record.get("acl_status") or "ok"),
                aces=sorted(aces, key=lambda a: (a.sid, a.mask)),
                interfaces=[int(p) for p in record.get("interfaces", []) or []],
                catalog_ids=[str(c) for c in record.get("catalog_ids", []) or []],
            )
        )
    return sorted(printers, key=lambda p: (p.name, p.id))


def parse_printer_ports(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return the recorded printer-port metadata in deterministic order."""
    ports = [
        dict(record)
        for record in payload.get("ports", [])
        if isinstance(record, Mapping)
    ]
    return sorted(ports, key=lambda p: (str(p.get("name", "")), str(p.get("host_address", ""))))


class WindowsPrinterEnumerator:
    """Enumerate Windows spooler queues with a pluggable ACL reader.

    ``queue_names`` normally comes from the policy (config-driven); the enumerator
    never guesses queue names from a network scan. The ACL reader is injectable so
    tests can simulate both ``ok`` and ``unavailable`` without impacket.
    """

    def __init__(
        self,
        *,
        acl_reader: "PrinterAclReader | None" = None,
    ) -> None:
        self.acl_reader = acl_reader

    def enumerate(
        self,
        session: Any,
        queue_names: Iterable[str],
        *,
        host_id: str,
        interfaces: Sequence[int] = (445,),
        catalog_ids: Mapping[str, Sequence[str]] | None = None,
    ) -> list[Printer]:
        printers: list[Printer] = []
        for name in sorted({str(n) for n in queue_names if str(n)}):
            printer = Printer(
                id=f"{host_id}:{name}",
                host_id=host_id,
                name=name,
                share_name=name,
                interfaces=list(interfaces),
                catalog_ids=list((catalog_ids or {}).get(name, [])),
            )
            try:
                if self.acl_reader is None:
                    raise PrinterAclUnavailable("no printer ACL reader configured")
                printer.aces = self.acl_reader.read(session, name)
                printer.acl_status = "ok"
            except Exception as exc:  # noqa: BLE001 - evidence gap must not abort
                printer.acl_status = "unavailable"
                printer.aces = []
                LOGGER.warning("printer ACL unavailable for %s on %s: %s", name, host_id, exc)
            printers.append(printer)
        return sorted(printers, key=lambda p: (p.name, p.id))


class PrinterAclReader:
    """Protocol-like base class for a queue ACL reader."""

    def read(self, session: Any, queue: str) -> list[Ace]:  # pragma: no cover - interface
        raise NotImplementedError


class RprnPrinterAclReader(PrinterAclReader):
    """Read a queue DACL through the spooler RPC interface.

    The project targets ``rprn.hRpcOpenPrinter``. Some impacket releases do not ship
    a structured ``GetPrinter`` helper; in that case the reader raises
    :class:`PrinterAclUnavailable`, which the orchestrator records as an evidence
    gap rather than failing the run (A39).
    """

    def read(self, session: Any, queue: str) -> list[Ace]:
        try:
            from impacket.dcerpc.v5 import rprn  # type: ignore[import-not-found]
        except Exception as exc:  # pragma: no cover - only without impacket
            raise PrinterAclUnavailable(f"impacket unavailable: {exc}") from exc

        dce = session._rpc(r"\spoolss")
        handle = None
        try:
            dce.bind(rprn.MSRPC_UUID_RPRN)
            host = getattr(session, "host", "")
            printer_name = f"\\\\{host}\\{queue}\x00" if host and not queue.startswith("\\\\") else queue + "\x00"
            opened = rprn.hRpcOpenPrinter(dce, printer_name)
            handle = opened["pHandle"] if isinstance(opened, Mapping) and "pHandle" in opened else opened
            getter = getattr(rprn, "hRpcGetPrinter", None)
            if getter is None:
                raise PrinterAclUnavailable(
                    "rprn GetPrinter is not exposed by this impacket build"
                )
            response = getter(dce, handle, 3)
            descriptor = response["InfoStruct"]["PrinterInfo3"]["pSecurityDescriptor"]
            return parse_security_descriptor(descriptor, source="rprn")
        except PrinterAclUnavailable:
            raise
        except Exception as exc:  # pragma: no cover - live only
            raise PrinterAclUnavailable(f"spooler read failed: {type(exc).__name__}") from exc
        finally:
            if handle is not None:
                try:
                    closer = getattr(rprn, "hRpcClosePrinter", None)
                    if callable(closer):
                        closer(dce, handle)
                except Exception:  # pragma: no cover - defensive
                    pass
            try:
                dce.disconnect()
            except Exception:  # pragma: no cover - defensive
                pass


# ---------------------------------------------------------------------------
# Unauthenticated HTTP interface evidence (MC-11 / MC-12)
# ---------------------------------------------------------------------------

Fetcher = Callable[[str, int, str, float], "HttpObservation"]


def http_get(
    host: str,
    port: int,
    path: str,
    *,
    host_id: str = "",
    timeout: float = 5.0,
    max_body: int = 512,
) -> HttpObservation:
    """Perform one unauthenticated GET using only :mod:`http.client`."""
    url = f"http://{host}:{port}{path}"
    connection = None
    try:
        connection = http.client.HTTPConnection(host, port, timeout=timeout)
        connection.request(
            "GET",
            path,
            headers={"User-Agent": "SORP/2.0", "Accept": "text/html,*/*"},
        )
        response = connection.getresponse()
        body = response.read(max_body)
        text = body.decode("utf-8", errors="replace")
        match = _TITLE_RE.search(text)
        return HttpObservation(
            host_id=host_id,
            url=url,
            path=path,
            status=int(response.status),
            authenticated=False,
            body_head=text[:200],
            title=(match.group(1).strip() if match else ""),
        )
    except Exception as exc:  # noqa: BLE001 - a missing interface is evidence, not a crash
        LOGGER.warning("HTTP probe failed for %s: %s", url, exc)
        return HttpObservation(
            host_id=host_id,
            url=url,
            path=path,
            status=None,
            authenticated=False,
            error=f"{type(exc).__name__}: {exc}",
        )
    finally:
        if connection is not None:
            try:
                connection.close()
            except Exception:  # pragma: no cover - defensive
                pass


def probe_http_paths(
    *,
    host_id: str,
    host: str,
    port: int,
    paths: Iterable[str],
    timeout: float = 5.0,
    fetcher: Fetcher | None = None,
) -> list[HttpObservation]:
    """Probe a fixed path list without credentials, in deterministic order."""
    probe = fetcher or (
        lambda h, p, path, t: http_get(h, p, path, host_id=host_id, timeout=t)
    )
    observations = [probe(host, port, path, timeout) for path in sorted(set(paths))]
    return sorted(observations, key=lambda o: (o.host_id, o.url, o.path))


def http_paths_for(
    *,
    roles: Sequence[str],
    port: int,
    device_paths: Sequence[str] = ("/", "/admin/"),
    cups_admin_path: str = "/admin/",
) -> list[str]:
    """Return the evidence paths for a host role/port pair (config-driven)."""
    roles_set = set(roles)
    if "printer_device" in roles_set and port == 80:
        return sorted(set(device_paths))
    if "cups" in roles_set and port == 631:
        return [cups_admin_path]
    return []
