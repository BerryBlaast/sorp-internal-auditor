"""F2: SMB signing probe — four states plus failure paths, fully mocked.

No real socket is opened: ``signing.SMBConnection`` is replaced with a fake class
(monkeypatch), satisfying DoD #5 ("no network") rather than catching exceptions.
"""

from __future__ import annotations

import pytest

from sorp.discovery import signing


class FakeConnection:
    def __init__(self, *, required: bool, enabled: bool, dialect: bytes = b"3.1.1") -> None:
        self.required = required
        self.enabled = enabled
        self.dialect = dialect
        self.negotiated = False
        self.closed = False

    def negotiateSession(self) -> None:
        self.negotiated = True

    def getDialect(self) -> bytes:
        return self.dialect

    def isSigningRequired(self) -> bool:
        return self.required

    def isSigningEnabled(self) -> bool:
        return self.enabled

    def close(self) -> None:
        self.closed = True


@pytest.mark.parametrize(
    ("required", "enabled", "expected"),
    [
        (True, True, "required"),
        (False, True, "enabled_not_required"),
        (False, False, "disabled"),
    ],
)
def test_probe_maps_signing_flags(
    monkeypatch: pytest.MonkeyPatch, required: bool, enabled: bool, expected: str
) -> None:
    conn = FakeConnection(required=required, enabled=enabled)
    monkeypatch.setattr(signing, "SMBConnection", lambda *a, **k: conn)

    result = signing.probe_signing("10.10.20.20")

    assert result.state == expected
    assert result.source.startswith("impacket-negotiate")
    assert conn.negotiated is True
    assert conn.closed is True


def test_probe_timeout_is_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    class TimeoutConnection(FakeConnection):
        def negotiateSession(self) -> None:
            raise TimeoutError("timed out")

    monkeypatch.setattr(
        signing, "SMBConnection", lambda *a, **k: TimeoutConnection(required=True, enabled=True)
    )
    result = signing.probe_signing("10.10.20.20", timeout=0.1)
    assert result.state == "unknown"
    assert result.source == "probe-error"


def test_probe_connection_refused_is_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(signing, "SMBConnection", refuse)
    result = signing.probe_signing("10.10.20.20")
    assert result.state == "unknown"
    assert "ConnectionRefusedError" in result.detail


def test_probe_without_impacket_is_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(signing, "SMBConnection", None)
    result = signing.probe_signing("10.10.20.20")
    assert result.state == "unknown"
    assert result.source == "impacket-unavailable"


def test_probe_handles_missing_getters(monkeypatch: pytest.MonkeyPatch) -> None:
    class BareConnection:
        def negotiateSession(self) -> None:
            pass

        def getDialect(self) -> bytes:
            return b"2.10"

        def close(self) -> None:
            pass

    monkeypatch.setattr(signing, "SMBConnection", lambda *a, **k: BareConnection())
    result = signing.probe_signing("10.10.20.20")
    assert result.state == "unknown"
