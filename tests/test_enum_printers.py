"""Printer ACL parsing, unavailable semantics, and unauthenticated HTTP evidence."""

from __future__ import annotations

import json
from typing import Any, Callable

from sorp.enumeration.printers import (
    WindowsPrinterEnumerator,
    http_get,
    http_paths_for,
    parse_printer_payload,
    parse_printer_ports,
    probe_http_paths,
)
from sorp.models import Ace


def _payload(enum_fixture: Callable[[str], str]) -> dict[str, Any]:
    return json.loads(enum_fixture("win_printers.json"))


def test_printer_fixture_marks_unavailable_and_keeps_ok_acl(enum_fixture: Callable[[str], str]) -> None:
    printers = {p.name: p for p in parse_printer_payload(_payload(enum_fixture), host_id="fs01")}
    assert printers["HR-Printer-01"].acl_status == "ok"
    assert printers["HR-Printer-01"].aces[0].sid == "S-1-1-0"
    assert printers["HR-Printer-01"].aces[0].mask == 983052
    assert printers["FIN-Printer-01"].acl_status == "unavailable"
    assert printers["FIN-Printer-01"].aces == []


def test_printer_ports_are_metadata_only(enum_fixture: Callable[[str], str]) -> None:
    ports = parse_printer_ports(_payload(enum_fixture))
    assert ports == [
        {"name": "LPT1:", "protocol": "raw", "port_number": 9100, "host_address": "10.10.20.20"}
    ]


class FakeReader:
    def read(self, session: Any, queue: str) -> list[Ace]:
        if queue == "FIN-Printer-01":
            raise RuntimeError("rprn SD unavailable")
        return [Ace(sid="S-1-1-0", name="Everyone", mask=983052, source="rprn")]


def test_enumerator_records_evidence_gap_without_failing() -> None:
    printers = WindowsPrinterEnumerator(acl_reader=FakeReader()).enumerate(
        object(), ["HR-Printer-01", "FIN-Printer-01"], host_id="fs01", interfaces=[445]
    )
    by_name = {p.name: p for p in printers}
    assert by_name["HR-Printer-01"].acl_status == "ok"
    assert by_name["FIN-Printer-01"].acl_status == "unavailable"
    assert by_name["FIN-Printer-01"].aces == []


def test_http_paths_are_role_and_port_specific() -> None:
    assert http_paths_for(roles=["printer_device"], port=80) == ["/", "/admin/"]
    assert http_paths_for(roles=["printer_device"], port=631) == []
    assert http_paths_for(roles=["cups"], port=631) == ["/admin/"]
    assert http_paths_for(roles=["cups"], port=80) == []
    assert http_paths_for(roles=["file_server"], port=80) == []


class _FakeResponse:
    status = 200

    def __init__(self, body: bytes) -> None:
        self.body = body

    def read(self, amount: int) -> bytes:
        return self.body[:amount]


class _FakeConnection:
    last: "_FakeConnection | None" = None

    def __init__(self, host: str, port: int, timeout: float | None = None) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.method = ""
        self.path = ""
        self.headers: dict[str, str] = {}
        _FakeConnection.last = self

    def request(self, method: str, path: str, headers: dict[str, str] | None = None) -> None:
        self.method = method
        self.path = path
        self.headers = dict(headers or {})

    def getresponse(self) -> _FakeResponse:
        return _FakeResponse(b"<html><title>CUPS</title></html>")

    def close(self) -> None:
        pass


def test_http_get_is_unauthenticated_and_standard_library(monkeypatch) -> None:
    monkeypatch.setattr(
        "sorp.enumeration.printers.http.client.HTTPConnection", _FakeConnection
    )
    observation = http_get("10.10.20.21", 631, "/admin/", host_id="lnx01")

    assert observation.status == 200
    assert observation.authenticated is False
    assert observation.title == "CUPS"
    assert observation.url == "http://10.10.20.21:631/admin/"
    assert _FakeConnection.last is not None
    assert _FakeConnection.last.method == "GET"
    assert _FakeConnection.last.path == "/admin/"
    assert "Authorization" not in _FakeConnection.last.headers


def test_probe_http_paths_sorts_and_uses_fetcher() -> None:
    seen: list[str] = []

    def fetcher(host: str, port: int, path: str, timeout: float):
        seen.append(path)
        return http_paths_observation(host, port, path)

    observations = probe_http_paths(
        host_id="mfp01",
        host="10.10.20.60",
        port=80,
        paths=["/admin/", "/"],
        fetcher=fetcher,
    )
    assert seen == ["/", "/admin/"]  # deterministic order
    assert [o.path for o in observations] == ["/", "/admin/"]


def http_paths_observation(host: str, port: int, path: str):
    from sorp.models import HttpObservation

    return HttpObservation(
        host_id="mfp01",
        url=f"http://{host}:{port}{path}",
        path=path,
        status=200 if path == "/" else 401,
        authenticated=False,
    )


def test_recorded_http_fixture_has_mc11_and_mc12_evidence(
    enum_fixture: Callable[[str], str],
) -> None:
    responses = json.loads(enum_fixture("http_admin_responses.json"))["responses"]
    by_url = {r["url"]: r for r in responses}
    assert by_url["http://10.10.20.21:631/admin/"]["status"] == 200  # MC-12
    assert by_url["http://10.10.20.60/"]["status"] == 200  # MC-11
    assert by_url["http://10.10.20.60/admin/"]["status"] == 401  # MC-11 closed path
