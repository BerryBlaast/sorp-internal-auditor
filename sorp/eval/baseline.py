"""Phase 5 baseline evidence: capture-loading and live invocation.

The baseline is the "unauthenticated network/SMB enumeration" arm of the
experiment: ``nmap``, ``smbmap`` and ``enum4linux-ng``.  Two modes are
supported (Q-PRE):

* ``load_baseline(directory)`` reads the pre-captured Kali output under
  ``runs/sorp-baseline-20261213/`` (the mode used for the Phase 5 report);
* :func:`run_baseline_capture` executes the same tools live, one subprocess at
  a time, and records per-tool wall-clock timestamps.

Both modes produce the same ``baseline.json`` / ``baseline.csv`` shape, so the
comparison logic never has to know which mode produced the evidence.  Nothing
here opens a socket on its own; the live path is gated by the caller
(``main.py eval --run-baseline`` calls ``require_kill_switch`` first).

Scoring note (A71): the authenticated ``smbmap`` run uses ``it.admin`` and
lists 11 shares as READ,WRITE.  That is *admin capability*, not a violation
claim.  Only findings explicitly marked ``asserts_violation`` participate in
the primary baseline result; the share inventory is kept separately as the
``sensitivity_claims`` upper bound.
"""

from __future__ import annotations

import re
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from sorp.runtime import utc_now_iso


class BaselineError(RuntimeError):
    """Raised when baseline evidence cannot be captured or parsed."""


#: ``cmd`` used by the live path; injectable so tests never spawn a process.
Runner = Callable[..., "subprocess.CompletedProcess[str]"]

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_GUEST_RE = re.compile(
    r"Server allows authentication via username '([^']*)' and password ''"
)
_SIGNING_RE = re.compile(r"SMB signing required:\s*(true|false)", re.IGNORECASE)
_SHARES_RE = re.compile(r"Found (\d+) share\(s\)", re.IGNORECASE)
_ELAPSED_RE = re.compile(r"Completed after ([\d.]+) seconds", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"Long domain name is:\s*(\S+)", re.IGNORECASE)

#: Business shares (not ADMIN$/C$/IPC$/NETLOGON/SYSVOL).  Used only for the
#: sensitivity interpretation of the authenticated inventory (A71).
_ADMIN_SHARES = frozenset({"ADMIN$", "C$", "IPC$", "NETLOGON", "SYSVOL"})


_SECRET_FLAGS = frozenset({"-p", "--password", "--pass"})


def _redact_argv(argv: Sequence[str]) -> list[str]:
    """Return a copy of ``argv`` that is safe to persist in artifacts.

    The value following ``-p`` / ``--password`` is replaced with
    ``<redacted>``; ``--password=value`` and attached ``-pvalue`` forms are
    handled too.  Only the *stored* copy is redacted; the real subprocess call
    still receives the original argv.
    """
    items = [str(item) for item in argv]
    # nmap's ``-p`` is a port list, not a password; nothing secret is passed.
    if items and Path(items[0]).name.lower().startswith("nmap"):
        return items
    redacted: list[str] = []
    hide_next = False
    for arg in items:
        if hide_next:
            redacted.append("<redacted>")
            hide_next = False
        elif arg in _SECRET_FLAGS:
            redacted.append(arg)
            hide_next = True
        elif arg.startswith("--password=") or arg.startswith("--pass="):
            redacted.append(arg.split("=", 1)[0] + "=<redacted>")
        elif arg.startswith("-p") and len(arg) > 2 and not arg.startswith("--"):
            redacted.append("-p<redacted>")
        else:
            redacted.append(arg)
    return redacted


def _clean(text: str) -> str:
    return _ANSI_RE.sub("", text).replace("\r", "\n")


def _iso(epoch: int | float | None) -> str | None:
    if not epoch:
        return None
    return datetime.fromtimestamp(float(epoch), tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


@dataclass(frozen=True)
class BaselineSettings:
    """Tools, timeout and target ports for a live capture."""

    nmap: str = "nmap"
    smbmap: str = "smbmap"
    enum4linux: str = "enum4linux-ng"
    timeout_s: int = 900
    ports: str = "53,88,135,139,389,445,631,636,3268,3389"

    @classmethod
    def from_lab(cls, lab: Any) -> BaselineSettings:
        """Build settings from ``[eval]`` / ``[discovery]`` in ``lab.ini``."""
        tools = [
            part.strip()
            for part in str(
                lab.get("eval", "baseline_tools", fallback="nmap,smbmap,enum4linux-ng")
            ).split(",")
            if part.strip()
        ]
        return cls(
            nmap=tools[0] if len(tools) > 0 else "nmap",
            smbmap=tools[1] if len(tools) > 1 else "smbmap",
            enum4linux=tools[2] if len(tools) > 2 else "enum4linux-ng",
            timeout_s=int(lab.get("eval", "baseline_timeout_s", fallback=900)),
        )


@dataclass
class BaselineFinding:
    """One fact extracted from a baseline tool."""

    id: str
    tool: str
    kind: str
    host: str = ""
    share: str = ""
    subject: str = ""
    access: str = ""
    catalog_ids: list[str] = field(default_factory=list)
    asserts_violation: bool = False
    evidence: str = ""
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tool": self.tool,
            "kind": self.kind,
            "host": self.host,
            "share": self.share,
            "subject": self.subject,
            "access": self.access,
            "catalog_ids": sorted(self.catalog_ids),
            "asserts_violation": self.asserts_violation,
            "evidence": self.evidence,
            "note": self.note,
        }


@dataclass
class BaselineCapture:
    """Parsed baseline evidence plus derived findings and timings."""

    source: str
    directory: str
    nmap: dict[str, Any] | None = None
    sessions: list[dict[str, Any]] = field(default_factory=list)
    enum4linux: dict[str, Any] | None = None
    timings: dict[str, Any] = field(default_factory=dict)
    findings: list[BaselineFinding] = field(default_factory=list)
    sensitivity_claims: list[dict[str, Any]] = field(default_factory=list)
    catalog_drift: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "source": self.source,
            "directory": self.directory,
            "nmap": self.nmap,
            "sessions": self.sessions,
            "enum4linux": self.enum4linux,
            "timings": self.timings,
            "findings": [f.to_dict() for f in self.findings],
            "sensitivity_claims": self.sensitivity_claims,
            "catalog_drift": sorted(self.catalog_drift),
        }


# ---------------------------------------------------------------------------
# Tool parsers
# ---------------------------------------------------------------------------


def parse_nmap(path: str | Path) -> dict[str, Any]:
    """Parse an nmap XML file into hosts, services and embedded timings."""
    p = Path(path)
    if not p.exists():
        raise BaselineError(f"nmap XML not found: {p}")
    try:
        root = ET.parse(p).getroot()
    except ET.ParseError as exc:  # pragma: no cover - malformed capture
        raise BaselineError(f"cannot parse {p}: {exc}") from exc

    hosts: list[dict[str, Any]] = []
    for host in root.findall("host"):
        status = host.find("status")
        address = ""
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                address = str(addr.get("addr") or "")
                break
        ports: list[dict[str, Any]] = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            service = port.find("service")
            ports.append(
                {
                    "port": int(port.get("portid") or 0),
                    "proto": str(port.get("protocol") or "tcp"),
                    "state": str(state.get("state") if state is not None else ""),
                    "service": str(service.get("name") if service is not None else ""),
                }
            )
        hosts.append(
            {
                "ip": address,
                "state": str(status.get("state") if status is not None else "unknown"),
                "ports": sorted(ports, key=lambda item: item["port"]),
            }
        )

    start = root.get("start")
    finished = root.find("runstats/finished")
    end = finished.get("time") if finished is not None else None
    elapsed = finished.get("elapsed") if finished is not None else None
    return {
        "start_epoch": int(start) if start else None,
        "end_epoch": int(end) if end else None,
        "started_at": _iso(int(start) if start else None),
        "ended_at": _iso(int(end) if end else None),
        "elapsed_s": float(elapsed) if elapsed else None,
        "args": str(root.get("args") or ""),
        "hosts": sorted(hosts, key=lambda item: item["ip"]),
    }


def _profile_from_name(path: Path) -> tuple[str, str]:
    name = path.name.lower()
    if "auth-admin" in name or "auth_admin" in name:
        return "auth-admin", "it.admin"
    if "noauth" in name:
        return "noauth", "null-session"
    if "anon" in name:
        return "anon", "anonymous"
    match = re.search(r"auth-(.+)\.txt$", name)
    if match:
        return "auth-admin", match.group(1)
    return "unknown", "unknown"


def parse_smbmap(text: str, *, filename: str = "") -> dict[str, Any]:
    """Parse one ``smbmap`` transcript into a session record.

    The table rows are tab-separated in the real capture; a two-or-more-space
    fallback keeps hand-written fixtures readable.
    """
    profile, subject = _profile_from_name(Path(filename))
    shares: list[dict[str, str]] = []
    access_denied = False
    in_table = False
    host = ""

    for raw in _clean(text).splitlines():
        line = raw.rstrip()
        if not host:
            match = re.search(r"IP:\s*(\S+):445", line)
            if match:
                host = match.group(1)
            else:
                match = re.search(r"Access denied on (\S+?)[,\s]", line)
                if match:
                    host = match.group(1)
        if "Disk" in line and "Permissions" in line:
            in_table = True
            continue
        if "Access denied" in line:
            access_denied = True
            in_table = False
            continue
        if not in_table or not line.strip():
            continue
        if set(line.strip()) <= {"-", " "}:
            continue

        parts = [part.strip() for part in line.split("\t") if part.strip()]
        if len(parts) < 2:
            match = re.match(r"^\s*(\S.*?)\s{2,}(.+?)\s*$", line)
            if not match:
                continue
            parts = [match.group(1).strip(), match.group(2).strip()]
        if not re.search(r"(READ|WRITE|NO ACCESS)", parts[1], re.IGNORECASE):
            continue
        shares.append(
            {
                "share": parts[0],
                "permissions": parts[1],
                "comment": parts[2] if len(parts) > 2 else "",
            }
        )

    return {
        "tool": "smbmap",
        "file": Path(filename).name,
        "profile": profile,
        "subject": subject,
        "host": host,
        "access_denied": access_denied,
        "shares": shares,
    }


def parse_enum4linux(text: str) -> dict[str, Any]:
    """Extract the facts Phase 5 uses from an ``enum4linux-ng`` transcript."""
    clean = _clean(text)
    signing_match = _SIGNING_RE.search(clean)
    shares_match = _SHARES_RE.search(clean)
    elapsed_match = _ELAPSED_RE.search(clean)
    domain_match = _DOMAIN_RE.search(clean)

    null_session = bool(
        re.search(r"Server allows authentication via username '' and password ''", clean)
    )
    guest_user = ""
    for match in _GUEST_RE.finditer(clean):
        candidate = match.group(1).strip()
        if candidate:
            guest_user = candidate
            break

    return {
        "tool": "enum4linux-ng",
        "domain": domain_match.group(1) if domain_match else "",
        "signing_required": (
            signing_match.group(1).lower() == "true" if signing_match else None
        ),
        "null_session": null_session,
        "guest_allowed": bool(guest_user),
        "guest_user": guest_user,
        "share_count": int(shares_match.group(1)) if shares_match else None,
        "elapsed_s": float(elapsed_match.group(1)) if elapsed_match else None,
    }


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

#: smbmap profiles that carry no credential.  A READ/WRITE seen by one of these
#: on a catalogued business share *is* a violation claim (Claude audit #1).
_UNAUTH_PROFILES = frozenset({"anon", "noauth"})


def build_share_catalog(policy: Mapping[str, Any] | None) -> dict[str, dict[str, list[str]]]:
    """Map ``host id -> lower-cased share name -> catalog ids`` from the policy.

    Only SMB file shares that carry a non-empty ``catalog_ids`` list qualify (the
    clean control, printers and services do not).  When several resources sit
    on one share (``Sales_Shared`` root vs ``Sales\\Q4``) the shallowest path is
    the share-level resource, because smbmap reports share-level permissions.
    """
    best: dict[tuple[str, str], tuple[int, list[str]]] = {}
    for resource in (policy or {}).get("resources", []) or []:
        if not isinstance(resource, Mapping) or resource.get("kind") != "smb_share":
            continue
        catalog_ids = [str(mc) for mc in resource.get("catalog_ids", []) or []]
        share = str(resource.get("share") or "").lower()
        host = str(resource.get("host") or "")
        if not catalog_ids or not share or share in {s.lower() for s in _ADMIN_SHARES}:
            continue
        depth = len(re.split(r"[\\/]+", str(resource.get("path") or "").strip("\\/")))
        key = (host, share)
        if key not in best or depth < best[key][0]:
            best[key] = (depth, sorted(catalog_ids))
    catalog: dict[str, dict[str, list[str]]] = {}
    for (host, share), (_, ids) in best.items():
        catalog.setdefault(host, {})[share] = ids
    return catalog


def _catalog_ids_for_share(
    share_catalog: Mapping[str, Mapping[str, Sequence[str]]],
    host_by_ip: Mapping[str, str],
    session_host: str,
    share: str,
) -> list[str]:
    """Catalog ids for a share seen on ``session_host``; ``[]`` when unknown/ambiguous."""
    key = share.lower()
    host_id = host_by_ip.get(session_host, "")
    if host_id:
        return list(share_catalog.get(host_id, {}).get(key, []))
    matches = [ids for per_host in share_catalog.values() for name, ids in per_host.items() if name == key]
    return list(matches[0]) if len(matches) == 1 else []


def _derive_findings(
    sessions: Sequence[Mapping[str, Any]],
    enum: Mapping[str, Any] | None,
    *,
    share_catalog: Mapping[str, Mapping[str, Sequence[str]]] | None = None,
    host_by_ip: Mapping[str, str] | None = None,
) -> tuple[list[BaselineFinding], list[dict[str, Any]], list[str]]:
    findings: list[BaselineFinding] = []
    sensitivity: list[dict[str, Any]] = []
    drift: list[str] = []

    def next_id() -> str:
        return f"BL-{len(findings) + 1:02d}"

    for session in sessions:
        unauthenticated = session.get("profile") in _UNAUTH_PROFILES
        for share in session.get("shares", []) or []:
            permissions = str(share.get("permissions") or "")
            share_name = str(share.get("share") or "")
            has_access = bool(re.search(r"READ|WRITE", permissions, re.IGNORECASE))
            is_business = share_name not in _ADMIN_SHARES
            # Claude audit #1: an unauthenticated session that can READ/WRITE a
            # catalogued business share is an asserted violation.  "NO ACCESS",
            # system shares and shares outside the catalogue never assert.
            asserted_ids: list[str] = []
            if unauthenticated and has_access and is_business and share_catalog:
                asserted_ids = _catalog_ids_for_share(
                    share_catalog,
                    host_by_ip or {},
                    str(session.get("host") or ""),
                    share_name,
                )
            if is_business and has_access and not asserted_ids:
                sensitivity.append(
                    {
                        "share": share.get("share", ""),
                        "permissions": permissions,
                        "profile": session.get("profile", ""),
                        "subject": session.get("subject", ""),
                        "catalog_ids": [],
                    }
                )
            if asserted_ids:
                note = (
                    "unauthenticated session can access a catalogued share: "
                    "asserted violation (Claude audit #1)"
                )
            elif session.get("profile") == "auth-admin":
                note = "authenticated admin capability, not a violation claim (A71)"
            else:
                note = "share listing, not a violation claim"
            findings.append(
                BaselineFinding(
                    id=next_id(),
                    tool="smbmap",
                    kind="share_access",
                    host=str(session.get("host") or ""),
                    share=share_name,
                    subject=str(session.get("subject") or ""),
                    access=permissions,
                    catalog_ids=list(asserted_ids),
                    asserts_violation=bool(asserted_ids),
                    evidence=f"{session.get('file', '')}: {share_name}",
                    note=note,
                )
            )

    if enum is not None:
        if enum.get("guest_allowed") or enum.get("null_session"):
            findings.append(
                BaselineFinding(
                    id=next_id(),
                    tool="enum4linux-ng",
                    kind="guest_access",
                    subject="guest",
                    access="authentication allowed with empty password",
                    catalog_ids=["MC-07"],
                    asserts_violation=True,
                    evidence="enum4linux.txt: null-session / guest authentication",
                    note="guest/null-session authentication accepted",
                )
            )
        if enum.get("signing_required") is False:
            findings.append(
                BaselineFinding(
                    id=next_id(),
                    tool="enum4linux-ng",
                    kind="signing",
                    access="SMB signing not required",
                    catalog_ids=["MC-08"],
                    asserts_violation=True,
                    evidence="enum4linux.txt: SMB signing required: false",
                    note="hardening-only entry; outside the access denominator",
                )
            )
        elif enum.get("signing_required") is True:
            drift.append(
                "MC-08: baseline reports SMB signing required=true; catalog "
                "documents 'enabled but not required' (A75)"
            )

    return findings, sensitivity, drift


# ---------------------------------------------------------------------------
# Loading and capture
# ---------------------------------------------------------------------------


def load_baseline(
    directory: str | Path,
    *,
    source: str = "captured",
    timings: Mapping[str, Any] | None = None,
    policy: Mapping[str, Any] | None = None,
    host_by_ip: Mapping[str, str] | None = None,
) -> BaselineCapture:
    """Read a baseline capture directory (mode ``--baseline-dir``)."""
    root = Path(directory)
    if not root.exists():
        raise BaselineError(f"baseline directory not found: {root}")

    capture = BaselineCapture(source=source, directory=str(root))
    merged_timings: dict[str, Any] = dict(timings or {})

    nmap_path = root / "nmap.xml"
    if nmap_path.exists():
        capture.nmap = parse_nmap(nmap_path)
        merged_timings.setdefault(
            "nmap",
            {
                "started_at": capture.nmap.get("started_at"),
                "ended_at": capture.nmap.get("ended_at"),
                "elapsed_s": capture.nmap.get("elapsed_s"),
                "source": "embedded nmap timestamps",
            },
        )

    for path in sorted(root.glob("smbmap*.txt")):
        try:
            session = parse_smbmap(path.read_text(encoding="utf-8", errors="replace"), filename=str(path))
        except OSError as exc:  # pragma: no cover - unreadable capture
            raise BaselineError(f"cannot read {path}: {exc}") from exc
        capture.sessions.append(session)
    if capture.sessions:
        measured = any(key.startswith("smbmap") for key in merged_timings)
        if measured:
            merged_timings.setdefault(
                "smbmap",
                {
                    **merged_timings.get("smbmap-anon", {}),
                    "note": "anonymous run; authenticated runs carry their own keys",
                },
            )
        else:
            merged_timings.setdefault(
                "smbmap",
                {
                    "started_at": None,
                    "ended_at": None,
                    "elapsed_s": None,
                    "source": "unavailable",
                    "note": (
                        "captured smbmap output has no timestamps; file mtime is a copy time"
                    ),
                },
            )

    enum_candidates = sorted(root.glob("enum4linux*.txt"))
    if enum_candidates:
        path = enum_candidates[0]
        try:
            capture.enum4linux = parse_enum4linux(path.read_text(encoding="utf-8", errors="replace"))
        except OSError as exc:  # pragma: no cover - unreadable capture
            raise BaselineError(f"cannot read {path}: {exc}") from exc
        merged_timings.setdefault(
            "enum4linux",
            {
                "started_at": None,
                "ended_at": None,
                "elapsed_s": capture.enum4linux.get("elapsed_s"),
                "source": "self-reported",
                "note": "enum4linux-ng reports duration only; no absolute start time",
            },
        )

    if capture.nmap is None and not capture.sessions and capture.enum4linux is None:
        raise BaselineError(f"no baseline output found under {root}")

    capture.timings = merged_timings
    findings, sensitivity, drift = _derive_findings(
        capture.sessions,
        capture.enum4linux,
        share_catalog=build_share_catalog(policy),
        host_by_ip=host_by_ip,
    )
    capture.findings = findings
    capture.sensitivity_claims = sensitivity
    capture.catalog_drift = drift
    return capture


def run_baseline_capture(
    directory: str | Path,
    *,
    ports: Sequence[int] | str,
    settings: BaselineSettings | None = None,
    hosts: Sequence[str] = (),
    credentials: Mapping[str, Mapping[str, str]] | None = None,
    runner: Runner | None = None,
    clock: Callable[[], str] | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Execute the baseline tools and write a capture directory.

    ``credentials`` maps a subject (for example ``it.admin``) to a mapping with
    ``username`` and ``password``; when present, one authenticated ``smbmap``
    run is captured as ``smbmap-auth-<subject>.txt``.  A missing tool or a
    timeout is recorded as a timing ``error`` and does not abort the remaining
    tools: the report has to state what evidence exists, not hide a gap.
    """
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    config = settings or BaselineSettings()
    run = runner or subprocess.run
    now = clock or utc_now_iso
    port_text = (
        ",".join(str(port) for port in ports) if not isinstance(ports, str) else ports
    )
    ip_list = list(hosts)

    timings: dict[str, Any] = {}

    def invoke(name: str, argv: list[str], target: Path) -> None:
        started = now()
        try:
            result = run(
                argv,
                timeout=config.timeout_s,
                capture_output=True,
                text=True,
            )
        except FileNotFoundError as exc:
            timings[name] = {
                "started_at": started,
                "ended_at": now(),
                "elapsed_s": None,
                "error": f"tool not found: {exc}",
                "argv": _redact_argv(argv),
            }
            return
        except subprocess.TimeoutExpired:
            timings[name] = {
                "started_at": started,
                "ended_at": now(),
                "elapsed_s": None,
                "error": f"timeout after {config.timeout_s}s",
                "argv": _redact_argv(argv),
            }
            return
        ended = now()
        target.write_text(result.stdout or "", encoding="utf-8")
        if result.stderr:
            target.with_suffix(target.suffix + ".err").write_text(
                result.stderr, encoding="utf-8"
            )
        timings[name] = {
            "started_at": started,
            "ended_at": ended,
            "elapsed_s": _seconds_between(started, ended),
            "returncode": result.returncode,
            "argv": _redact_argv(argv),
        }

    nmap_argv = [
        config.nmap,
        "-sS" if _is_root() else "-sT",
        "-Pn",
        "-p",
        port_text,
        "-oA",
        str(root / "nmap"),
        *ip_list,
    ]
    invoke("nmap", nmap_argv, root / "nmap.stdout")

    for ip in ip_list:
        invoke("smbmap-anon", [config.smbmap, "-H", ip], root / "smbmap-anon.txt")
        break
    for subject, credential in sorted((credentials or {}).items()):
        ip = ip_list[0] if ip_list else ""
        invoke(
            f"smbmap-auth-{subject}",
            [
                config.smbmap,
                "-H",
                ip,
                "-u",
                str(credential.get("username") or ""),
                "-p",
                str(credential.get("password") or ""),
            ],
            root / f"smbmap-auth-{subject}.txt",
        )

    if ip_list:
        invoke(
            "enum4linux",
            [config.enum4linux, "-A", ip_list[0]],
            root / "enum4linux.txt",
        )

    return root, timings


def _seconds_between(start: str, end: str) -> float | None:
    try:
        first = datetime.strptime(start, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        last = datetime.strptime(end, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None
    return round((last - first).total_seconds(), 2)


def _is_root() -> bool:
    try:
        import os

        return os.geteuid() == 0
    except AttributeError:  # pragma: no cover - non-POSIX
        return False


def capture_to_csv(capture: BaselineCapture) -> str:
    """Render ``baseline.csv`` (stable column order, one row per finding)."""
    columns = [
        "finding_id",
        "tool",
        "kind",
        "profile",
        "host",
        "share",
        "subject",
        "access",
        "catalog_ids",
        "asserts_violation",
        "evidence",
        "note",
    ]
    lines = [",".join(columns)]
    profile_by_file = {
        str(session.get("file")): str(session.get("profile"))
        for session in capture.sessions
    }
    for finding in capture.findings:
        row = {
            "finding_id": finding.id,
            "tool": finding.tool,
            "kind": finding.kind,
            "profile": profile_by_file.get(finding.evidence.split(":", 1)[0], ""),
            "host": finding.host,
            "share": finding.share,
            "subject": finding.subject,
            "access": finding.access,
            "catalog_ids": ";".join(sorted(finding.catalog_ids)),
            "asserts_violation": "true" if finding.asserts_violation else "false",
            "evidence": finding.evidence,
            "note": finding.note,
        }
        lines.append(",".join(_csv_cell(row[column]) for column in columns))
    return "\n".join(lines) + "\n"


def _csv_cell(value: Any) -> str:
    text = str(value)
    if any(char in text for char in [",", '"', "\n"]):
        return '"' + text.replace('"', '""') + '"'
    return text
