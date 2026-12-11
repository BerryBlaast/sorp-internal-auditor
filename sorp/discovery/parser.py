"""nmap XML → :class:`sorp.models.Host` parser (stdlib ``ElementTree`` only)."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from sorp.discovery.classify import classify_service, signing_from_scripts
from sorp.models import Host, Service


class NmapParseError(ValueError):
    """Raised when nmap output is not well-formed or not an nmap document."""


_REASON_METHOD = {
    "arp-response": "arp",
    "echo-reply": "icmp",
    "syn-ack": "icmp",
    "user-set": "unreachable",
    "no-response": "unreachable",
}


def _local(tag: str) -> str:
    """Strip an XML namespace from a tag name."""
    return tag.rsplit("}", 1)[-1]


def _children(element: ET.Element, name: str) -> list[ET.Element]:
    return [child for child in list(element) if _local(child.tag) == name]


def _first(element: ET.Element, name: str) -> ET.Element | None:
    found = _children(element, name)
    return found[0] if found else None


def _scripts(element: ET.Element) -> dict[str, str]:
    result: dict[str, str] = {}
    for script in _children(element, "script"):
        script_id = script.get("id")
        if script_id:
            result[script_id] = script.get("output", "") or ""
    return result


def parse_nmap_xml(xml: str) -> list[Host]:
    """Parse nmap XML into hosts with classified services.

    Raises:
        NmapParseError: malformed XML, or a root element other than ``nmaprun``.
    """
    if not xml or not xml.strip():
        raise NmapParseError("empty nmap output")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise NmapParseError(f"malformed nmap XML: {exc}") from exc
    if _local(root.tag) != "nmaprun":
        raise NmapParseError(f"unexpected root element: {_local(root.tag)!r}")

    hosts: list[Host] = []
    for host_el in [el for el in root.iter() if _local(el.tag) == "host"]:
        status_el = _first(host_el, "status")
        state = status_el.get("state", "unknown") if status_el is not None else "unknown"
        reason = status_el.get("reason", "") if status_el is not None else ""

        ip = ""
        for address in _children(host_el, "address"):
            if address.get("addrtype") == "ipv4":
                ip = address.get("addr", "") or ""
                break
        if not ip:
            for address in _children(host_el, "address"):
                candidate = address.get("addr", "")
                if candidate and ":" not in candidate:
                    ip = candidate
                    break
        if not ip:
            continue

        hostname = ""
        hostnames_el = _first(host_el, "hostnames")
        if hostnames_el is not None:
            hostname_el = _first(hostnames_el, "hostname")
            if hostname_el is not None:
                hostname = hostname_el.get("name", "") or ""

        host_scripts: dict[str, str] = {}
        hostscript_el = _first(host_el, "hostscript")
        if hostscript_el is not None:
            host_scripts = _scripts(hostscript_el)

        host = Host(
            id=(hostname or ip).lower(),
            hostname=hostname,
            ip=ip,
            status=state if state in ("up", "down", "unknown") else "unknown",
            discovery_method=_REASON_METHOD.get(reason, "unreachable"),
        )

        ports_el = _first(host_el, "ports")
        if ports_el is not None:
            for port_el in _children(ports_el, "port"):
                try:
                    port = int(port_el.get("portid", "0"))
                except ValueError:
                    continue
                proto = port_el.get("protocol", "tcp")
                state_el = _first(port_el, "state")
                port_state = state_el.get("state", "unknown") if state_el is not None else "unknown"
                if port_state not in ("open", "open|filtered"):
                    continue

                service_el = _first(port_el, "service")
                name = service_el.get("name", "") if service_el is not None else ""
                product = service_el.get("product", "") if service_el is not None else ""
                version = service_el.get("version", "") if service_el is not None else ""

                scripts = _scripts(port_el)
                merged = dict(scripts)
                # A38: host-level ``smb2-security-mode`` describes SMB2/3 on 445.
                # Applying it to 139 would falsely claim SMB1/NBT signing evidence.
                if port == 445:
                    for script_id, output in host_scripts.items():
                        merged.setdefault(script_id, output)

                service = Service(
                    host_id=host.id,
                    port=port,
                    proto=proto,
                    name=name,
                    product=product,
                    version=version,
                    state="open",
                    service_class=classify_service(port, name, product),
                    scripts=scripts,
                )
                if service.service_class == "smb":
                    signing_state, signing_source = signing_from_scripts(merged)
                    service.smb_signing = signing_state
                    service.signing_source = signing_source
                host.add_service(service)

        hosts.append(host)

    return hosts
