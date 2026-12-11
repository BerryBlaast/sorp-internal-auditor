"""Phase 4 calibration harness (A36/A37/A39/A48/A49).

Calibration is the Phase 4 exit gate: capture real fs01 data, parse it with the
same code the assessment uses, and diff the result against the reconstructed
fixtures. A mismatch means the fixture or parser is wrong; the harness reports it
and stops. It never edits a Phase 1/2 module on its own (C3).

The live capture helpers are thin and injectable. Offline tests call
:func:`capture_live` with mocked nmap/impacket callables, so the full
capture -> parse -> diff -> report path is exercised without a lab.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from sorp.discovery.nmap_runner import build_scan_argv
from sorp.discovery.parser import parse_nmap_xml
from sorp.discovery.signing import probe_signing
from sorp.enumeration.ntfs import parse_ntfs_payload
from sorp.enumeration.printers import RprnPrinterAclReader, WindowsPrinterEnumerator, parse_printer_payload
from sorp.enumeration.smb import LiveSmbSession, parse_security_descriptor
from sorp.runtime import utc_now_iso


class CalibrationError(RuntimeError):
    """Raised when a capture stage cannot run or a fixture cannot be read."""


# ---------------------------------------------------------------------------
# Capture
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CalibrationCapture:
    """Raw evidence captured from a host, before any fixture comparison."""

    host_id: str
    fixture_kind: str
    nmap_xml: str
    ntfs_payload: Mapping[str, Any]
    signing_state: str = "unknown"
    printer_payload: Mapping[str, Any] | None = None
    samba_payload: Mapping[str, Any] | None = None
    note: str = ""


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise CalibrationError(f"cannot read fixture {path}: {exc}") from exc


def _resolve_file(value: str, repo_root: Path) -> Path:
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = repo_root / candidate
    if not candidate.exists():
        raise CalibrationError(f"calibration source file not found: {candidate}")
    return candidate


def load_capture(path: str | Path, *, repo_root: str | Path) -> CalibrationCapture:
    """Load a recorded/reconstructed capture bundle from JSON.

    Fields may be inline (``nmap_xml``, ``ntfs_payload``, ...) or a ``*_file``
    reference relative to the repository root. Inline wins.
    """
    payload = _load_json(Path(path))
    if not isinstance(payload, Mapping):
        raise CalibrationError("calibration capture must be a JSON object")
    root = Path(repo_root)

    def inline_or_file(inline_key: str, file_key: str) -> Any:
        if inline_key in payload:
            return payload[inline_key]
        if file_key in payload and payload[file_key]:
            return _load_json(_resolve_file(str(payload[file_key]), root))
        return None

    nmap_xml = payload.get("nmap_xml")
    if nmap_xml is None:
        nmap_file = payload.get("nmap_xml_file")
        if not nmap_file:
            raise CalibrationError("capture has neither nmap_xml nor nmap_xml_file")
        nmap_xml = _resolve_file(str(nmap_file), root).read_text(encoding="utf-8")

    ntfs_payload = inline_or_file("ntfs_payload", "ntfs_payload_file")
    printer_payload = inline_or_file("printer_payload", "printer_payload_file")
    samba_payload = inline_or_file("samba_payload", "samba_payload_file")

    return CalibrationCapture(
        host_id=str(payload.get("host_id") or ""),
        fixture_kind=str(payload.get("fixture_kind") or "reconstructed"),
        nmap_xml=str(nmap_xml),
        ntfs_payload=ntfs_payload or {"shares": []},
        signing_state=str(payload.get("signing_state") or "unknown"),
        printer_payload=printer_payload,
        samba_payload=samba_payload,
        note=str(payload.get("note") or ""),
    )


def capture_live(
    host_id: str,
    *,
    nmap_capture: Callable[[], str],
    ntfs_capture: Callable[[], Mapping[str, Any]],
    printer_capture: Callable[[], Mapping[str, Any]] | None = None,
    signing_capture: Callable[[], str] | None = None,
    samba_capture: Callable[[], Mapping[str, Any]] | None = None,
    fixture_kind: str = "live",
    note: str = "",
) -> CalibrationCapture:
    """Run injected capture callables and package the result.

    Every callable is required to be a zero-argument closure; the caller owns
    credentials, host names, and socket policy. A failure is wrapped so the CLI can
    report which stage broke rather than emitting a partial capture.
    """
    stages: tuple[tuple[str, Callable[[], Any] | None], ...] = (
        ("nmap", nmap_capture),
        ("ntfs", ntfs_capture),
        ("printer", printer_capture),
        ("signing", signing_capture),
        ("samba", samba_capture),
    )
    values: dict[str, Any] = {}
    for stage, callable_ in stages:
        if callable_ is None:
            values[stage] = None
            continue
        try:
            values[stage] = callable_()
        except Exception as exc:  # noqa: BLE001 - calibration must name the stage
            raise CalibrationError(f"{stage} capture failed: {type(exc).__name__}: {exc}") from exc

    return CalibrationCapture(
        host_id=host_id,
        fixture_kind=fixture_kind,
        nmap_xml=str(values["nmap"] or ""),
        ntfs_payload=values["ntfs"] or {"shares": []},
        signing_state=str(values["signing"] or "unknown"),
        printer_payload=values["printer"],
        samba_payload=values["samba"],
        note=note,
    )


# ---------------------------------------------------------------------------
# Expectation + diff
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CalibrationExpectation:
    """The reconstructed fixtures calibration compares against."""

    nmap_xml: str
    ntfs_payload: Mapping[str, Any]
    printer_payload: Mapping[str, Any] | None = None
    samba_payload: Mapping[str, Any] | None = None


def expectation_from_fixtures(repo_root: str | Path) -> CalibrationExpectation:
    root = Path(repo_root)
    return CalibrationExpectation(
        nmap_xml=(root / "tests" / "fixtures" / "nmap" / "windows_fs01.xml").read_text(
            encoding="utf-8"
        ),
        ntfs_payload=_load_json(root / "tests" / "fixtures" / "enum" / "ntfs_aces.json"),
        printer_payload=_load_json(root / "tests" / "fixtures" / "enum" / "win_printers.json"),
        samba_payload=None,
    )


@dataclass(frozen=True)
class CalibrationDiff:
    kind: str
    match: bool
    note: str
    expected: Any = None
    actual: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "match": self.match,
            "note": self.note,
            "expected": self.expected,
            "actual": self.actual,
        }


@dataclass
class CalibrationReport:
    host_id: str
    fixture_kind: str
    generated_at_utc: str
    diffs: list[CalibrationDiff] = field(default_factory=list)
    deferred: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.diffs

    def to_dict(self) -> dict[str, Any]:
        return {
            "host_id": self.host_id,
            "fixture_kind": self.fixture_kind,
            "generated_at_utc": self.generated_at_utc,
            "ok": self.ok,
            "diffs": [diff.to_dict() for diff in self.diffs],
            "deferred": sorted(self.deferred),
        }


def _host_signature(xml: str) -> dict[str, Any]:
    hosts = parse_nmap_xml(xml)
    signature: dict[str, Any] = {}
    for host in hosts:
        signature[host.id] = {
            "status": host.status,
            "services": sorted(
                (s.port, s.proto, s.name, s.product, s.smb_signing)
                for s in host.services
            ),
        }
    return signature


def _expected_signing(signature: Mapping[str, Any]) -> str | None:
    for host in signature.values():
        for service in host.get("services", []):
            state = service[4]
            if state:
                return str(state)
    return None


def _acl_signature(payload: Mapping[str, Any], *, host_id: str) -> dict[str, Any]:
    shares = parse_ntfs_payload(payload, host_id=host_id)
    signature: dict[str, Any] = {}
    for share in shares:
        signature[f"{share.name}|{share.path}"] = {
            "acl_status": share.acl_status,
            "aces": sorted(
                (ace.sid, ace.mask, ace.access_type, ace.inherited, tuple(ace.inheritance))
                for ace in share.ntfs_aces
            ),
        }
    return signature


def _printer_signature(payload: Mapping[str, Any], *, host_id: str) -> dict[str, Any]:
    printers = parse_printer_payload(payload, host_id=host_id)
    signature: dict[str, Any] = {}
    for printer in printers:
        signature[printer.name] = {
            "acl_status": printer.acl_status,
            "aces": sorted(
                (ace.sid, ace.mask, ace.access_type, ace.inherited, tuple(ace.inheritance))
                for ace in printer.aces
            ),
        }
    return signature


def _diff_signature(
    kind: str, expected: Mapping[str, Any], actual: Mapping[str, Any]
) -> list[CalibrationDiff]:
    diffs: list[CalibrationDiff] = []
    for key in sorted(set(expected) | set(actual)):
        if expected.get(key) != actual.get(key):
            diffs.append(
                CalibrationDiff(
                    kind=kind,
                    match=False,
                    note=f"{kind} mismatch for {key}",
                    expected=expected.get(key),
                    actual=actual.get(key),
                )
            )
    return diffs


def run_calibration(
    capture: CalibrationCapture,
    expectation: CalibrationExpectation,
) -> CalibrationReport:
    """Parse the capture, diff it against the fixtures, and return a report."""
    expected_hosts = _host_signature(expectation.nmap_xml)
    actual_hosts = _host_signature(capture.nmap_xml)
    diffs = _diff_signature("nmap_hosts", expected_hosts, actual_hosts)

    expected_signing = _expected_signing(expected_hosts)
    if expected_signing is not None and capture.signing_state != expected_signing:
        diffs.append(
            CalibrationDiff(
                kind="signing",
                match=False,
                note=(
                    "SMB signing state differs between the real capture and the nmap "
                    "fixture"
                ),
                expected=expected_signing,
                actual=capture.signing_state,
            )
        )

    diffs.extend(
        _diff_signature(
            "ntfs_acl",
            _acl_signature(expectation.ntfs_payload, host_id=capture.host_id),
            _acl_signature(capture.ntfs_payload, host_id=capture.host_id),
        )
    )

    deferred: list[str] = []
    if expectation.printer_payload is not None and capture.printer_payload is not None:
        diffs.extend(
            _diff_signature(
                "printer_sd",
                _printer_signature(expectation.printer_payload, host_id=capture.host_id),
                _printer_signature(capture.printer_payload, host_id=capture.host_id),
            )
        )
    elif expectation.printer_payload is not None:
        diffs.append(
            CalibrationDiff(
                kind="printer_sd",
                match=False,
                note="printer SD capture missing from the bundle",
            )
        )

    if capture.samba_payload is None:
        deferred.append("A48: Samba ACL capture not provided; lnx01 calibration deferred")
    elif expectation.samba_payload is None:
        deferred.append(
            "A48: Samba capture provided but no Samba fixture exists to diff against"
        )
    else:
        diffs.extend(
            _diff_signature(
                "samba_acl",
                _acl_signature(expectation.samba_payload, host_id=capture.host_id),
                _acl_signature(capture.samba_payload, host_id=capture.host_id),
            )
        )

    return CalibrationReport(
        host_id=capture.host_id,
        fixture_kind=capture.fixture_kind,
        generated_at_utc=utc_now_iso(),
        diffs=diffs,
        deferred=deferred,
    )


# ---------------------------------------------------------------------------
# Live capture helpers (only called by the CLI; never by offline tests)
# ---------------------------------------------------------------------------


def capture_nmap(
    host: str,
    ports: Sequence[int],
    *,
    binary: str = "nmap",
    timing: str = "-T3",
    timeout: float = 180.0,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> str:
    argv = build_scan_argv([host], list(ports), binary=binary, timing=timing, privileged=False)
    try:
        completed = runner(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except FileNotFoundError as exc:
        raise CalibrationError(f"nmap binary not found: {binary}") from exc
    except Exception as exc:  # pragma: no cover - live only
        raise CalibrationError(f"nmap capture failed: {type(exc).__name__}: {exc}") from exc
    if completed.returncode != 0:
        raise CalibrationError(f"nmap exited {completed.returncode}: {completed.stderr[:200]}")
    return completed.stdout


def capture_signing(host: str) -> str:
    return probe_signing(host).state


def capture_acl(
    host_id: str,
    credential: Any,
    resources: Sequence[Mapping[str, Any]],
    *,
    acl_style: str,
    share_roots: Mapping[str, str],
    names: Mapping[str, str] | None = None,
    session_factory: Callable[..., Any] = LiveSmbSession,
    host: str | None = None,
) -> dict[str, Any]:
    session = session_factory(host or host_id, credential)
    records: list[dict[str, Any]] = []
    try:
        for resource in resources:
            if str(resource.get("host")) != host_id:
                continue
            share = str(resource.get("share") or "")
            if not share:
                continue
            full_path = str(resource.get("path") or "").replace("/", "\\").rstrip("\\")
            root = share_roots.get(share, "").replace("/", "\\").rstrip("\\")
            full_l = full_path.lower()
            root_l = root.lower()
            relative = ""
            if root and (full_l == root_l or full_l.startswith(root_l + "\\")):
                relative = full_path[len(root) :].lstrip("\\")
            record: dict[str, Any] = {
                "name": share,
                "path": full_path,
                "acl_status": "unavailable",
                "aces": [],
            }
            try:
                data = session.path_sd(share, relative)
                aces = parse_security_descriptor(data, source=acl_style, names=names)
                record["aces"] = [ace.to_dict() for ace in aces]
                record["acl_status"] = "ok"
            except Exception as exc:  # noqa: BLE001 - evidence gap, not a crash
                record["note"] = f"{type(exc).__name__}: {exc}"
            records.append(record)
    finally:
        close = getattr(session, "close", None)
        if callable(close):
            close()
    return {"shares": records}


def capture_printers(
    host_id: str,
    credential: Any,
    queues: Sequence[str],
    *,
    session_factory: Callable[..., Any] = LiveSmbSession,
    host: str | None = None,
) -> dict[str, Any]:
    session = session_factory(host or host_id, credential)
    try:
        enumerator = WindowsPrinterEnumerator(acl_reader=RprnPrinterAclReader())
        printers = enumerator.enumerate(session, queues, host_id=host_id)
        return {"printers": [printer.to_dict() for printer in printers]}
    finally:
        close = getattr(session, "close", None)
        if callable(close):
            close()
