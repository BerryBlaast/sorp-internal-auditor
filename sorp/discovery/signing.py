"""Unauthenticated SMB signing probe.

Uses impacket **only** to open a connection and negotiate a dialect. No session is
established: ``login``, ``kerberosLogin``, ``sendCredential`` and authenticated
``sendSMB`` are forbidden in this package and enforced by an AST test (F2/Q2).

The signing flags are read from the negotiate response via the public getters
``isSigningRequired`` / ``isSigningEnabled``. These are pure state accessors, not
authentication calls. For SMB2/3 the server's negotiate ``SecurityMode`` is used
when impacket exposes it: impacket forces ``RequireSigning=True`` for dialect
3.1.1, which would otherwise report every SMB 3.1.1 host as ``required``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

try:  # A29: impacket is a Phase 1 runtime dependency.
    from impacket.smbconnection import SMBConnection  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - exercised only when impacket is absent
    SMBConnection = None  # type: ignore[assignment]


@dataclass(frozen=True)
class SigningProbeResult:
    """Outcome of one unauthenticated negotiate."""

    state: str
    source: str
    detail: str = ""


def _dialect_name(connection: Any) -> str:
    try:
        dialect = connection.getDialect()
    except Exception:  # pragma: no cover - defensive
        return "unknown"
    if isinstance(dialect, bytes):
        return dialect.decode("ascii", errors="replace")
    return str(dialect)


def _flag(connection: Any, method: str) -> bool | None:
    getter = getattr(connection, method, None)
    if not callable(getter):
        return None
    try:
        return bool(getter())
    except Exception:  # pragma: no cover - defensive
        return None


def _signing_enabled_from_connection(connection: Any) -> bool | None:
    enabled = _flag(connection, "isSigningEnabled")
    if enabled is not None:
        return enabled
    smb_srv = getattr(connection, "_SMBConnection", None)
    conn_state = getattr(smb_srv, "_Connection", None) if smb_srv is not None else None
    if isinstance(conn_state, dict) and "SecurityMode" in conn_state:
        try:
            return bool(int(conn_state["SecurityMode"]) & 0x01)
        except (TypeError, ValueError):
            return None
    return None


#: SMB2/3 negotiate ``SecurityMode`` bits (MS-SMB2 2.2.4). Note that impacket's
#: SMB3 implementation sets ``RequireSigning=True`` unconditionally for dialect
#: 3.1.1, so ``isSigningRequired()`` is not authoritative there. The server's
#: negotiate ``SecurityMode`` is.
SMB2_NEGOTIATE_SIGNING_ENABLED = 0x01
SMB2_NEGOTIATE_SIGNING_REQUIRED = 0x02


def _server_security_mode(connection: Any) -> int | None:
    """Return the server's SMB2/3 negotiate ``SecurityMode`` when impacket kept it."""
    smb_srv = getattr(connection, "_SMBConnection", None)
    conn_state = getattr(smb_srv, "_Connection", None) if smb_srv is not None else None
    if not isinstance(conn_state, dict):
        return None
    for key in ("ServerSecurityMode", "SecurityMode"):
        if key in conn_state:
            try:
                return int(conn_state[key])
            except (TypeError, ValueError):
                return None
    return None


def _signing_state_from_server_mode(mode: int) -> str:
    if mode & SMB2_NEGOTIATE_SIGNING_REQUIRED:
        return "required"
    if mode & SMB2_NEGOTIATE_SIGNING_ENABLED:
        return "enabled_not_required"
    return "disabled"


def probe_signing(host: str, *, port: int = 445, timeout: float = 5.0) -> SigningProbeResult:
    """Negotiate SMB against ``host`` and return the signing state.

    Never raises: timeouts, refusals, and protocol errors all yield ``unknown`` so one
    unreachable host cannot abort a discovery run (A33/F2).
    """
    if SMBConnection is None:
        return SigningProbeResult("unknown", "impacket-unavailable", "impacket not installed")

    connection: Any = None
    try:
        connection = SMBConnection(
            host, host, sess_port=port, timeout=timeout, manualNegotiate=True
        )
        connection.negotiateSession()
        dialect = _dialect_name(connection)
        mode = _server_security_mode(connection)
        if mode is not None:
            # Authoritative for SMB2/3; avoids impacket's hardcoded
            # RequireSigning=True on dialect 3.1.1.
            state = _signing_state_from_server_mode(mode)
        else:
            required = _flag(connection, "isSigningRequired")
            enabled = _signing_enabled_from_connection(connection)
            if required:
                state = "required"
            elif enabled:
                state = "enabled_not_required"
            elif required is False and enabled is False:
                state = "disabled"
            else:
                state = "unknown"
        return SigningProbeResult(state, f"impacket-negotiate:{dialect}")
    except Exception as exc:  # noqa: BLE001 - safe-fail is the requirement
        return SigningProbeResult("unknown", "probe-error", f"{type(exc).__name__}: {exc}")
    finally:
        if connection is not None:
            try:
                close = getattr(connection, "close", None)
                if callable(close):
                    close()
            except Exception:  # pragma: no cover - defensive
                pass
