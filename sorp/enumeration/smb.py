"""SMB share and share-ACL enumeration (read-only, authenticated).

Approved surface: ``srvs.hNetrShareEnum`` / ``srvs.hNetrShareGetInfo`` and
``SMBConnection.queryInfo`` with a ``FileSecurityInformation`` selector. The
``getFileSecurity`` helper is deliberately not used (Q2/Q4 surface constraint).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, replace
from typing import Any, Iterable, Mapping

from sorp.enumeration.identity import resolve_name
from sorp.models import Ace, Share

LOGGER = logging.getLogger(__name__)

#: MSRPC share types.
SHARE_TYPES: dict[int, str] = {0: "disk", 1: "print", 2: "device", 3: "ipc"}

#: ACE type values that map to allow / deny / audit.
_ACE_ALLOW = {0, 5, 9, 11}
_ACE_DENY = {1, 6, 10, 12}
_ACE_AUDIT = {2, 7, 13, 15}

#: ACE inheritance flags.
_ACE_FLAGS: tuple[tuple[int, str], ...] = (
    (0x01, "OI"),
    (0x02, "CI"),
    (0x04, "NP"),
    (0x08, "IO"),
    (0x10, "INHERITED"),
)


class SmbError(RuntimeError):
    """Raised when a share or security descriptor cannot be read."""


def normalize_share_type(value: Any) -> str:
    """Normalize an srvsvc numeric type or a fixture's textual type."""
    if isinstance(value, str):
        text = value.strip().lower()
        if text in SHARE_TYPES.values():
            return text
        try:
            value = int(text)
        except ValueError:
            return "disk"
    try:
        return SHARE_TYPES.get(int(value) & 0x0FFFFFFF, "disk")
    except (TypeError, ValueError):
        return "disk"


def ace_access_type(value: Any) -> str:
    """Map a numeric ACE type or textual value to ``allow``/``deny``/``audit``."""
    if isinstance(value, str):
        text = value.strip().lower()
        return text if text in ("allow", "deny", "audit") else "allow"
    try:
        number = int(value)
    except (TypeError, ValueError):
        return "allow"
    if number in _ACE_DENY:
        return "deny"
    if number in _ACE_AUDIT:
        return "audit"
    if number in _ACE_ALLOW:
        return "allow"
    return "allow"


def inheritance_flags(value: Any) -> list[str]:
    """Return the SMB inheritance mnemonics for a numeric flag bitmask."""
    if isinstance(value, (list, tuple)):
        return sorted(str(v) for v in value)
    if isinstance(value, str):
        return sorted(part for part in value.replace(",", " ").split() if part)
    try:
        bits = int(value)
    except (TypeError, ValueError):
        return []
    return sorted(name for bit, name in _ACE_FLAGS if bits & bit)


def ace_from_mapping(
    record: Mapping[str, Any],
    *,
    source: str,
    names: Mapping[str, str] | None = None,
) -> Ace:
    """Build an :class:`Ace` from an srvsvc/NTFS record, preserving the raw SID."""
    sid = str(record.get("sid") or record.get("Sid") or "")
    name = str(record.get("name") or "")
    resolved = bool(record.get("resolved", True)) if name else False
    if not name:
        name = resolve_name(sid, names)
        resolved = bool(name)
    return Ace(
        sid=sid,
        name=name,
        mask=int(record.get("mask", record.get("Mask", 0)) or 0),
        access_type=ace_access_type(record.get("type", record.get("access_type", "allow"))),
        inherited=bool(record.get("inherited", False)),
        inheritance=inheritance_flags(
            record.get("inheritance", record.get("flags", []))
        ),
        resolved=resolved,
        source=source,
    )


def parse_share_entry(
    entry: Mapping[str, Any],
    *,
    host_id: str,
    source: str = "srvsvc",
    names: Mapping[str, str] | None = None,
) -> Share:
    """Convert one srvsvc share record into a :class:`Share`."""
    name = str(entry.get("name") or entry.get("shi1_netname") or "").rstrip("\x00")
    if not name:
        raise SmbError("share record has no name")
    acl_status = str(entry.get("acl_status") or "ok")
    aces = [
        ace_from_mapping(record, source=f"{source}:share", names=names)
        for record in entry.get("aces", []) or []
        if isinstance(record, Mapping)
    ]
    return Share(
        id=f"{host_id}:{name}",
        host_id=host_id,
        name=name,
        path=str(entry.get("path") or entry.get("shi502_path") or ""),
        remark=str(entry.get("remark") or entry.get("shi1_remark") or ""),
        share_type=normalize_share_type(entry.get("type", entry.get("shi1_type", 0))),
        acl_status=acl_status,
        aces=aces,
    )


def parse_shares_payload(
    payload: Mapping[str, Any],
    *,
    host_id: str,
    names: Mapping[str, str] | None = None,
) -> list[Share]:
    """Parse a recorded srvsvc payload (fixture shape) into shares."""
    shares = [
        parse_share_entry(entry, host_id=host_id, source="srvsvc", names=names)
        for entry in payload.get("shares", [])
        if isinstance(entry, Mapping)
    ]
    return sorted(shares, key=lambda s: (s.name, s.id))


def parse_security_descriptor(
    data: bytes | bytearray,
    *,
    source: str,
    names: Mapping[str, str] | None = None,
) -> list[Ace]:
    """Parse a raw Windows security descriptor.

    Impacket is imported lazily so the whole test suite runs without it. Any parse
    failure is surfaced as :class:`SmbError`; the caller records an evidence gap.
    """
    try:
        from impacket.ldap.ldaptypes import SR_SECURITY_DESCRIPTOR  # type: ignore[import-not-found]
    except Exception as exc:  # pragma: no cover - exercised only without impacket
        raise SmbError(f"impacket unavailable for SD parsing: {exc}") from exc

    try:
        descriptor = SR_SECURITY_DESCRIPTOR(data=bytes(data))
    except Exception as exc:
        raise SmbError(f"invalid security descriptor: {exc}") from exc

    dacl = descriptor["Dacl"]
    if not dacl:
        # In Windows, a NULL DACL grants Everyone Full Control (unlike an empty DACL).
        everyone_name = resolve_name("S-1-1-0", names) or "Everyone"
        return [
            Ace(
                sid="S-1-1-0",
                name=everyone_name,
                mask=0x1F01FF,
                access_type="allow",
                inherited=False,
                inheritance=[],
                resolved=True,
                source=f"{source}:null_dacl",
            )
        ]

    aces: list[Ace] = []
    try:
        raw_aces = dacl.aces
    except Exception as exc:  # pragma: no cover - defensive
        raise SmbError(f"invalid DACL: {exc}") from exc

    for ace in raw_aces:
        try:
            sid = ace["Ace"]["Sid"].formatCanonical()
            mask = int(ace["Ace"]["Mask"]["Mask"])
            flags = int(ace["AceFlags"])
        except Exception:  # pragma: no cover - exotic ACE forms
            continue
        name = resolve_name(sid, names)
        aces.append(
            Ace(
                sid=sid,
                name=name,
                mask=mask,
                access_type=ace_access_type(ace["AceType"]),
                inherited=bool(flags & 0x10),
                inheritance=inheritance_flags(flags),
                resolved=bool(name),
                source=source,
            )
        )
    return sorted(aces, key=lambda a: (a.sid, a.mask, a.access_type))


class LiveSmbSession:
    """Authenticated SMB session used by the live enumerators.

    One session is reused for srvsvc and file-security reads on a host. Tests inject
    a fake object with the same three methods instead.
    """

    def __init__(
        self,
        host: str,
        credential: Any,
        *,
        port: int = 445,
        timeout: float = 15.0,
    ) -> None:
        self.host = host
        self.credential = credential
        self.port = port
        self.timeout = timeout
        self._connection: Any = None

    # -- transport -----------------------------------------------------------
    def _connect(self) -> Any:
        if self._connection is not None:
            return self._connection
        try:
            from impacket.smbconnection import SMBConnection  # type: ignore[import-not-found]
        except Exception as exc:  # pragma: no cover - only without impacket
            raise SmbError(f"impacket unavailable: {exc}") from exc

        username = str(self.credential.username)
        domain = ""
        if "\\" in username:
            domain, username = username.split("\\", 1)
        try:
            connection = SMBConnection(self.host, self.host, sess_port=self.port, timeout=self.timeout)
            connection.login(username, self.credential.password, domain)
        except Exception as exc:
            raise SmbError(f"SMB login failed on {self.host}: {type(exc).__name__}") from exc
        self._connection = connection
        return connection

    def _rpc(self, interface: str) -> Any:
        try:
            from impacket.dcerpc.v5 import transport  # type: ignore[import-not-found]
        except Exception as exc:  # pragma: no cover - only without impacket
            raise SmbError(f"impacket unavailable: {exc}") from exc
        rpc = transport.SMBTransport(
            self.host, self.port, interface, smb_connection=self._connect()
        )
        dce = rpc.get_dce_rpc()
        dce.connect()
        return dce

    # -- reads ---------------------------------------------------------------
    def list_shares(self) -> list[dict[str, Any]]:
        """Enumerate shares and their share-level DACLs."""
        try:
            from impacket.dcerpc.v5 import srvs  # type: ignore[import-not-found]
        except Exception as exc:  # pragma: no cover - only without impacket
            raise SmbError(f"impacket unavailable: {exc}") from exc

        dce = self._rpc(r"\srvsvc")
        dce.bind(srvs.MSRPC_UUID_SRVS)
        records: list[dict[str, Any]] = []
        try:
            response = srvs.hNetrShareEnum(dce, 1)
            entries = response["InfoStruct"]["ShareInfo"]["Level1"]["Buffer"]
            for entry in entries:
                name = str(entry["shi1_netname"]).rstrip("\x00")
                record: dict[str, Any] = {
                    "name": name,
                    "remark": str(entry["shi1_remark"]).rstrip("\x00"),
                    "type": int(entry["shi1_type"]),
                    "aces": [],
                    "acl_status": "unavailable",
                }
                try:
                    info = srvs.hNetrShareGetInfo(dce, name + "\x00", 502)
                    sd = info["InfoStruct"]["ShareInfo502"]["shi502_security_descriptor"]
                    if isinstance(sd, (bytes, bytearray)):
                        raw_sd = bytes(sd)
                    elif isinstance(sd, list):
                        raw_sd = b"".join(
                            b if isinstance(b, (bytes, bytearray)) else bytes([int(b)])
                            for b in sd
                        )
                    else:
                        raw_sd = bytes(sd)
                    record["path"] = str(
                        info["InfoStruct"]["ShareInfo502"]["shi502_path"]
                    ).rstrip("\x00")
                    record["aces"] = [
                        _ace_to_mapping(a) for a in parse_security_descriptor(
                            raw_sd, source="srvsvc:share"
                        )
                    ]
                    record["acl_status"] = "ok"
                except Exception as exc:  # noqa: BLE001 - one share must not abort
                    LOGGER.warning("share ACL unavailable for %s on %s: %s", name, self.host, exc)
                records.append(record)
        finally:
            try:
                dce.disconnect()
            except Exception:  # pragma: no cover - defensive
                pass
        return records

    def path_sd(self, share: str, path: str = "") -> bytes:
        """Read the DACL of a share path through ``queryInfo`` (never getFileSecurity)."""
        try:
            from impacket.smb3structs import (  # type: ignore[import-not-found]
                DACL_SECURITY_INFORMATION,
                FILE_DIRECTORY_FILE,
                READ_CONTROL,
                SMB2_0_INFO_SECURITY,
            )
        except Exception as exc:  # pragma: no cover - only without impacket
            raise SmbError(f"impacket unavailable: {exc}") from exc

        connection = self._connect()
        tree_id = connection.connectTree(share)
        file_id = None
        try:
            file_id = connection.openFile(
                tree_id,
                path or "\\",
                desiredAccess=READ_CONTROL,
                creationOption=FILE_DIRECTORY_FILE,
            )
            get_server = getattr(connection, "getSMBServer", None)
            if callable(get_server):
                smb_server = get_server()
                return bytes(
                    smb_server.queryInfo(
                        tree_id,
                        file_id,
                        infoType=SMB2_0_INFO_SECURITY,
                        fileInfoClass=0,
                        additionalInformation=DACL_SECURITY_INFORMATION,
                    )
                )
            return bytes(connection.queryInfo(tree_id, file_id, DACL_SECURITY_INFORMATION))
        except Exception as exc:
            raise SmbError(f"NTFS ACL read failed for {share}\\{path}: {type(exc).__name__}") from exc
        finally:
            if file_id is not None:
                try:
                    connection.closeFile(tree_id, file_id)
                except Exception:  # pragma: no cover - defensive
                    pass
            try:
                connection.disconnectTree(tree_id)
            except Exception:  # pragma: no cover - defensive
                pass

    def close(self) -> None:
        if self._connection is not None:
            try:
                self._connection.close()
            except Exception:  # pragma: no cover - defensive
                pass
            self._connection = None


def share_sd_aces(
    data: bytes | bytearray,
    *,
    names: Mapping[str, str] | None = None,
) -> list[Ace]:
    """Convenience wrapper used by the orchestrator and tests."""
    return parse_security_descriptor(data, source="ntfs", names=names)


def merge_share_and_ntfs(
    shares: Iterable[Share], ntfs_by_share: Mapping[str, Iterable[Ace]]
) -> list[Share]:
    """Attach NTFS ACEs to their shares without mutating the originals."""
    result: list[Share] = []
    for share in shares:
        result.append(replace(share, ntfs_aces=list(ntfs_by_share.get(share.name, []))))
    return sorted(result, key=lambda s: (s.name, s.id))


def _ace_to_mapping(ace: Ace) -> dict[str, Any]:
    return {
        "sid": ace.sid,
        "name": ace.name,
        "mask": ace.mask,
        "type": ace.access_type,
        "inherited": ace.inherited,
        "inheritance": ace.inheritance,
        "resolved": ace.resolved,
    }


@dataclass(frozen=True)
class SmbSessionFactory:
    """Create live sessions; overridable in tests."""

    port: int = 445
    timeout: float = 15.0

    def __call__(self, host: str, credential: Any) -> LiveSmbSession:
        return LiveSmbSession(host, credential, port=self.port, timeout=self.timeout)
