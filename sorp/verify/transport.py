"""SMB transport used by the Phase 4 probes.

The protocol and its single impacket implementation live together so tests can
substitute a fake with the same six methods and never open a socket. Probes depend
only on :class:`SMBTransport`, never on impacket directly.
"""

from __future__ import annotations

import io
from typing import Any, Protocol, runtime_checkable

from sorp.config import Credential


class TransportError(RuntimeError):
    """A transport operation failed for a reason that is not an access denial."""


class TransportDenied(TransportError):
    """The server refused the operation with an access-denied status."""


@runtime_checkable
class SMBTransport(Protocol):
    """The minimal SMB surface a verification probe needs."""

    def connect(self) -> None:
        """Open the session and connect the tree."""

    def list_path(self, path: str = "") -> list[str]:
        """Return entry names directly under ``path``."""

    def read_file(self, path: str) -> bytes:
        """Read a file's bytes or raise :class:`TransportDenied`."""

    def write_file(self, path: str, data: bytes) -> None:
        """Create/overwrite a file or raise :class:`TransportDenied`."""

    def delete_file(self, path: str) -> None:
        """Delete a file or raise :class:`TransportDenied`."""

    def close(self) -> None:
        """Close the session; safe to call more than once."""


def classify_transport_exception(exc: BaseException) -> str:
    """Return ``deny`` for access-denied failures and ``error`` otherwise."""
    if isinstance(exc, TransportDenied):
        return "deny"
    code = None
    getter = getattr(exc, "getErrorCode", None)
    if callable(getter):
        try:
            code = getter()
        except Exception:  # pragma: no cover - defensive
            code = None
    if code in (0xC0000022, 5):  # STATUS_ACCESS_DENIED / ERROR_ACCESS_DENIED
        return "deny"
    text = f"{type(exc).__name__}: {exc}".lower()
    markers = (
        "access_denied",
        "access denied",
        "status_access_denied",
        "0xc0000022",
        "permission denied",
        "not authorized",
    )
    return "deny" if any(marker in text for marker in markers) else "error"


def _as_impacket_error(exc: BaseException) -> TransportError:
    if classify_transport_exception(exc) == "deny":
        return TransportDenied(f"{type(exc).__name__}: {exc}")
    return TransportError(f"{type(exc).__name__}: {exc}")


class ImpacketSMBTransport:
    """Impcket-backed transport for one ``(host, share, credential)``."""

    def __init__(
        self,
        host: str,
        share: str,
        credential: Credential,
        *,
        port: int = 445,
        timeout: float = 20.0,
    ) -> None:
        self.host = host
        self.share = share
        self.credential = credential
        self.port = port
        self.timeout = timeout
        self._connection: Any = None
        self._tree_id: Any = None

    # -- lifecycle -----------------------------------------------------------
    def connect(self) -> None:
        if self._connection is not None:
            return
        try:
            from impacket.smbconnection import SMBConnection  # type: ignore[import-not-found]
        except Exception as exc:  # pragma: no cover - only without impacket
            raise TransportError(f"impacket unavailable: {exc}") from exc

        username = str(self.credential.username)
        domain = ""
        if "\\" in username:
            domain, username = username.split("\\", 1)
        connection: Any = None
        try:
            connection = SMBConnection(
                self.host, self.host, sess_port=self.port, timeout=self.timeout
            )
            connection.login(username, self.credential.password, domain)
            tree_id = connection.connectTree(self.share)
        except Exception as exc:
            if connection is not None:
                try:
                    connection.close()
                except Exception:  # pragma: no cover - defensive
                    pass
            raise _as_impacket_error(exc) from exc
        self._connection = connection
        self._tree_id = tree_id

    def close(self) -> None:
        if self._connection is not None:
            try:
                self._connection.close()
            except Exception:  # pragma: no cover - defensive
                pass
        self._connection = None
        self._tree_id = None

    # -- helpers -------------------------------------------------------------
    def _require(self) -> Any:
        if self._connection is None:
            self.connect()
        return self._connection

    @staticmethod
    def _listing_pattern(path: str) -> str:
        normalized = (path or "").replace("/", "\\").strip("\\")
        return f"\\{normalized}\\*" if normalized else "\\*"

    @staticmethod
    def _normalize(path: str) -> str:
        normalized = (path or "").replace("/", "\\").strip("\\")
        return f"\\{normalized}" if normalized else "\\"

    # -- operations ----------------------------------------------------------
    def list_path(self, path: str = "") -> list[str]:
        connection = self._require()
        try:
            entries = connection.listPath(self.share, self._listing_pattern(path))
        except Exception as exc:
            raise _as_impacket_error(exc) from exc
        names: list[str] = []
        for entry in entries:
            getter = getattr(entry, "get_longname", None)
            name = getter() if callable(getter) else getattr(entry, "filename", "")
            if name and name not in (".", ".."):
                names.append(str(name))
        return sorted(names)

    def read_file(self, path: str) -> bytes:
        connection = self._require()
        buf = io.BytesIO()
        try:
            connection.getFile(self.share, self._normalize(path), buf.write)
            return buf.getvalue()
        except Exception as exc:
            raise _as_impacket_error(exc) from exc

    def write_file(self, path: str, data: bytes) -> None:
        connection = self._require()
        try:
            connection.putFile(self.share, self._normalize(path), io.BytesIO(data).read)
        except Exception as exc:
            raise _as_impacket_error(exc) from exc

    def delete_file(self, path: str) -> None:
        connection = self._require()
        try:
            connection.deleteFile(self.share, self._normalize(path))
        except Exception as exc:
            raise _as_impacket_error(exc) from exc
