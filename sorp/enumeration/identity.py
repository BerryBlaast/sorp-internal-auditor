"""Identity resolution and transitive group expansion (Phase 2).

LDAP is the primary source; SAMR is the fallback (Q3). Phase 3 matches ACE SIDs
against :attr:`sorp.models.Subject.groups`, so expansion must be complete before a
run leaves this package. Unresolvable SIDs are preserved, never dropped (MC-04).
"""

from __future__ import annotations

import logging
from collections import deque
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from sorp.models import Subject

LOGGER = logging.getLogger(__name__)

#: Well-known SIDs the lab relies on. Unknown SIDs stay unresolved on purpose.
WELL_KNOWN_SIDS: dict[str, str] = {
    "S-1-1-0": "Everyone",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-18": "SYSTEM",
    "S-1-5-19": "LOCAL SERVICE",
    "S-1-5-20": "NETWORK SERVICE",
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-32-546": "BUILTIN\\Guests",
}


class IdentityError(RuntimeError):
    """Raised when an identity source cannot return a usable payload."""


def sid_to_str(binary: bytes) -> str:
    """Convert a binary SID (as returned by LDAP/SAMR) to canonical text."""
    if not binary or len(binary) < 8:
        raise IdentityError("binary SID is too short")
    revision = binary[0]
    count = binary[1]
    authority = int.from_bytes(binary[2:8], "big")
    expected = 8 + count * 4
    if len(binary) < expected:
        raise IdentityError(f"binary SID truncated (need {expected} bytes)")
    sub_authorities = [
        int.from_bytes(binary[8 + i * 4 : 12 + i * 4], "little") for i in range(count)
    ]
    parts = [str(revision), str(authority), *[str(s) for s in sub_authorities]]
    return "S-" + "-".join(parts)


def resolve_name(sid: str, names: Mapping[str, str] | None = None) -> str:
    """Return a display name for ``sid`` or ``""`` when it cannot be resolved."""
    if names and sid in names:
        return names[sid]
    return WELL_KNOWN_SIDS.get(sid, "")


def _group_parents(group_records: Iterable[dict[str, Any]]) -> dict[str, list[str]]:
    """Build a ``child SID -> parent group SIDs`` map for BFS.

    Two sources are merged so the map survives either direction from the
    directory:

    * ``members`` is the reverse edge (a group lists the SIDs it contains);
    * ``groups`` is the forward ``memberOf`` edge (a group lists its parents).

    Real AD returns both as inverses, but a partial capture may contain only one.
    """
    parents: dict[str, list[str]] = {}
    for group in group_records:
        sid = str(group.get("sid", ""))
        if not sid:
            continue
        for member in group.get("members", []) or []:
            member_sid = str(member)
            parents.setdefault(member_sid, []).append(sid)
        for parent in group.get("groups", []) or []:
            parent_sid = str(parent)
            parents.setdefault(sid, []).append(parent_sid)
    return {child: sorted(set(edges)) for child, edges in parents.items()}


def split_identity_subjects(
    subjects: Iterable[Subject],
) -> tuple[list[Subject], list[Subject]]:
    """Return ``(users, groups)`` for the Phase 2 ``identities.json`` artifact.

    Phase 3 accepts a single subject graph, but the on-disk artifact keeps the
    two kinds separate so a reader never has to guess whether a record is a
    policy subject or a group (A68).
    """
    users: list[Subject] = []
    groups: list[Subject] = []
    for subject in subjects:
        (groups if subject.kind == "group" else users).append(subject)
    return users, groups


def expand_group_sids(
    seeds: Iterable[str],
    parents: Mapping[str, list[str]],
    *,
    max_depth: int = 6,
) -> set[str]:
    """Transitive closure of group memberships.

    ``seeds`` may contain the subject SID and its direct groups. The returned set
    includes every parent group reachable within ``max_depth`` edges; the caller
    removes the subject's own SID.
    """
    if max_depth < 0:
        raise ValueError("max_depth must be >= 0")

    seen: set[str] = set()
    frontier: deque[tuple[str, int]] = deque((sid, 0) for sid in seeds)
    while frontier:
        sid, depth = frontier.popleft()
        if sid in seen:
            continue
        seen.add(sid)
        if depth >= max_depth:
            continue
        for parent in parents.get(sid, ()):
            if parent not in seen:
                frontier.append((parent, depth + 1))
    return seen


def parse_identity_payload(
    payload: Mapping[str, Any],
    *,
    max_depth: int = 6,
    source: str | None = None,
) -> list[Subject]:
    """Expand a recorded LDAP/SAMR payload into :class:`Subject` records.

    The payload shape is the one emitted by :class:`LdapIdentitySource` and by the
    ``ldap_groups.json`` fixture: ``subjects`` (users) and ``groups`` (group SIDs
    with their direct member SIDs and/or direct parent SIDs).  User records carry
    direct-group seeds; this function performs the bounded transitive closure.
    """
    if not isinstance(payload, Mapping):
        raise IdentityError("identity payload must be a mapping")

    groups: list[dict[str, Any]] = [
        dict(g) for g in payload.get("groups", []) if isinstance(g, Mapping)
    ]
    parents = _group_parents(groups)
    group_names = {
        str(g.get("sid")): str(g.get("name") or "")
        for g in groups
        if g.get("sid")
    }
    resolved_source = source or str(payload.get("source") or "ldap")

    subjects: list[Subject] = []
    for record in payload.get("subjects", []):
        if not isinstance(record, Mapping):
            continue
        sid = str(record.get("sid", ""))
        if not sid:
            continue
        direct = [str(s) for s in record.get("groups", []) or []]
        expanded = expand_group_sids(
            [sid, *direct], parents, max_depth=max_depth
        )
        expanded.discard(sid)
        subjects.append(
            Subject(
                id=str(record.get("id") or record.get("name") or sid),
                sid=sid,
                name=str(record.get("name") or group_names.get(sid, "")),
                kind=str(record.get("kind") or "user"),
                groups=sorted(expanded),
                resolved=True,
                source=resolved_source,
            )
        )

    # Emit groups as first-class subjects too. Their own group list is the set of
    # parent groups, which keeps Phase 3's nested-group reasoning auditable.
    known_subject_ids = {s.id for s in subjects}
    for group in groups:
        sid = str(group.get("sid", ""))
        if not sid:
            continue
        expanded = expand_group_sids([sid], parents, max_depth=max_depth)
        expanded.discard(sid)
        group_id = str(group.get("name") or sid)
        if group_id in known_subject_ids:
            group_id = f"group:{sid}"
        subjects.append(
            Subject(
                id=group_id,
                sid=sid,
                name=str(group.get("name") or ""),
                kind="group",
                groups=sorted(expanded),
                resolved=True,
                source=resolved_source,
            )
        )

    return sorted(subjects, key=lambda s: (s.kind, s.id, s.sid))


@dataclass
class LdapIdentitySource:
    """Primary identity source: read-only LDAP bind with ``svc_ldap``."""

    server: str
    port: int = 389
    base_dn: str = "DC=sorp,DC=lab"
    timeout: float = 10.0
    page_size: int = 500

    def fetch(self, credential: Any) -> dict[str, Any]:
        """Return a payload compatible with :func:`parse_identity_payload`."""
        try:
            import ldap3  # type: ignore[import-not-found]
        except Exception as exc:  # pragma: no cover - only without ldap3
            raise IdentityError(f"ldap3 unavailable: {exc}") from exc

        server = ldap3.Server(self.server, port=self.port, get_info=ldap3.NONE)
        bind_user = getattr(credential, "bind_dn", None) or credential.username
        try:
            connection = ldap3.Connection(
                server,
                user=bind_user,
                password=credential.password,
                authentication=ldap3.SIMPLE,
                receive_timeout=int(self.timeout),
                auto_bind=True,
            )
        except Exception as exc:  # pragma: no cover - live only
            raise IdentityError(f"LDAP bind failed: {type(exc).__name__}") from exc

        try:
            groups, users = self._search_directory(connection, ldap3)
        finally:
            try:
                connection.unbind()
            except Exception:  # pragma: no cover - defensive
                pass

        return {"source": "ldap", "base_dn": self.base_dn, "subjects": users, "groups": groups}

    def _search_directory(
        self, connection: Any, ldap3: Any
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Read users and groups, resolving ``memberOf``/``member`` DNs to SIDs.

        AD stores ``memberOf`` (user -> parent group) and ``member`` (group ->
        child) as distinguished names, never as SIDs.  Both branches are fetched
        with their own filter, then a single DN -> SID table is built from every
        entry *before* any translation happens.  That ordering is what makes
        nested groups (MC-06) and mixed-case DNs resolve correctly.

        The returned user ``groups`` are direct seeds: the primary group from
        ``primaryGroupID`` plus every direct ``memberOf`` group.  Transitive
        expansion is performed by :func:`parse_identity_payload`, which bounds
        the BFS with the lab's ``max_group_depth``.
        """
        user_entries = self._paged_search(
            connection,
            ldap3,
            "(&(&(objectClass=user)(!(objectClass=computer)))(objectSid=*))",
            [
                "sAMAccountName",
                "objectSid",
                "displayName",
                "cn",
                "memberOf",
                "primaryGroupID",
                "distinguishedName",
                "objectClass",
            ],
        )
        group_entries = self._paged_search(
            connection,
            ldap3,
            "(&(objectClass=group)(objectSid=*))",
            [
                "sAMAccountName",
                "objectSid",
                "cn",
                "member",
                "memberOf",
                "distinguishedName",
                "objectClass",
            ],
        )

        # Pass 1: map every user and group DN to its canonical SID.  Case is
        # folded because AD may return a memberOf DN with different casing than
        # the distinguishedName used to fetch the entry.
        dn_to_sid: dict[str, str] = {}
        for entry in [*user_entries, *group_entries]:
            attrs = entry.get("attributes") or {}
            sid_bytes = _first_bytes(attrs.get("objectSid"))
            if sid_bytes is None:
                continue
            dn = _first_str(attrs.get("distinguishedName")) or str(entry.get("dn") or "")
            if dn:
                dn_to_sid[dn.lower()] = sid_to_str(sid_bytes)

        users: list[dict[str, Any]] = []
        for entry in user_entries:
            attrs = entry.get("attributes") or {}
            classes = {str(c).lower() for c in _as_list(attrs.get("objectClass"))}
            if "user" not in classes or "computer" in classes:
                continue
            sid_bytes = _first_bytes(attrs.get("objectSid"))
            if sid_bytes is None:
                continue
            sid = sid_to_str(sid_bytes)
            name = _first_str(attrs.get("sAMAccountName")) or sid
            direct_groups = set(_translate_dns(_as_list(attrs.get("memberOf")), dn_to_sid))
            primary_gid = _first_str(attrs.get("primaryGroupID"))
            if primary_gid and "-" in sid:
                domain_prefix = sid.rsplit("-", 1)[0]
                direct_groups.add(f"{domain_prefix}-{primary_gid}")
            users.append(
                {
                    "id": name,
                    "sid": sid,
                    "name": _first_str(attrs.get("displayName")) or name,
                    "kind": "user",
                    "groups": sorted(direct_groups),
                }
            )

        groups: list[dict[str, Any]] = []
        for entry in group_entries:
            attrs = entry.get("attributes") or {}
            classes = {str(c).lower() for c in _as_list(attrs.get("objectClass"))}
            if "group" not in classes:
                continue
            sid_bytes = _first_bytes(attrs.get("objectSid"))
            if sid_bytes is None:
                continue
            groups.append(
                {
                    "sid": sid_to_str(sid_bytes),
                    "name": _first_str(attrs.get("sAMAccountName"))
                    or sid_to_str(sid_bytes),
                    "members": _translate_dns(_as_list(attrs.get("member")), dn_to_sid),
                    "groups": _translate_dns(_as_list(attrs.get("memberOf")), dn_to_sid),
                }
            )

        return (
            sorted(groups, key=lambda g: g["sid"]),
            sorted(users, key=lambda u: (u["id"], u["sid"])),
        )

    def _paged_search(
        self, connection: Any, ldap3: Any, search_filter: str, attributes: list[str]
    ) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        cookie: Any = None
        while True:
            ok = connection.search(
                self.base_dn,
                search_filter,
                attributes=attributes,
                paged_size=self.page_size,
                paged_cookie=cookie,
            )
            if not ok:
                raise IdentityError(f"LDAP search failed: {connection.result}")
            for item in connection.response or []:
                if item.get("type") == "searchResEntry":
                    entries.append(item)
            cookie = (
                connection.result.get("controls", {})
                .get("1.2.840.113556.1.4.319", {})
                .get("value", {})
                .get("cookie")
            )
            if not cookie:
                break
        return entries


@dataclass
class SamrIdentitySource:
    """Fallback identity source: SAMR over SMB (Q3)."""

    server: str
    timeout: float = 15.0

    def fetch(self, credential: Any) -> dict[str, Any]:
        """Return the same payload shape as :class:`LdapIdentitySource`.

        The fallback is intentionally small: connect, enumerate domain users and
        groups, then read each group's members. Any transport failure is raised as
        :class:`IdentityError` so the orchestrator can record the gap.
        """
        try:
            from impacket.dcerpc.v5 import samr, transport  # type: ignore[import-not-found]
            from impacket.dcerpc.v5.dtypes import MAXIMUM_ALLOWED
            from impacket.smbconnection import SMBConnection  # type: ignore[import-not-found]
        except Exception as exc:  # pragma: no cover - only without impacket
            raise IdentityError(f"impacket unavailable: {exc}") from exc

        connection = None
        dce = None
        try:
            username = str(credential.username)
            domain = ""
            if "\\" in username:
                domain, username = username.split("\\", 1)
            connection = SMBConnection(self.server, self.server, sess_port=445, timeout=self.timeout)
            connection.login(username, credential.password, domain)
            rpc = transport.SMBTransport(self.server, 445, r"\samr", smb_connection=connection)
            dce = rpc.get_dce_rpc()
            dce.connect()
            dce.bind(samr.MSRPC_UUID_SAMR)
            server_handle = samr.hSamrConnect(dce, self.server + "\x00")["ServerHandle"]
            domains = samr.hSamrEnumerateDomainsInSamServer(
                dce, server_handle
            )["Buffer"]["Buffer"]
            domain_name = next(
                (d["Name"] for d in domains if str(d["Name"]).lower() != "builtin"),
                domains[0]["Name"],
            )
            domain_sid = samr.hSamrLookupDomainInSamServer(
                dce, server_handle, domain_name
            )["DomainId"]
            domain_handle = samr.hSamrOpenDomain(
                dce, server_handle, domainId=domain_sid, desiredAccess=MAXIMUM_ALLOWED
            )["DomainHandle"]

            users = self._enum_users(dce, samr, domain_handle)
            groups = self._enum_groups(dce, samr, domain_handle)
            return {
                "source": "samr",
                "domain_sid": _sid_or_empty(domain_sid),
                "subjects": users,
                "groups": groups,
            }
        except IdentityError:
            raise
        except Exception as exc:  # pragma: no cover - live only
            raise IdentityError(f"SAMR enumeration failed: {type(exc).__name__}: {exc}") from exc
        finally:
            for closeable in (dce, connection):
                if closeable is not None:
                    try:
                        close = getattr(closeable, "disconnect", None) or getattr(closeable, "close", None)
                        if callable(close):
                            close()
                    except Exception:  # pragma: no cover - defensive
                        pass

    def _enum_users(self, dce: Any, samr: Any, domain_handle: Any) -> list[dict[str, Any]]:
        users: list[dict[str, Any]] = []
        response = samr.hSamrEnumerateUsersInDomain(dce, domain_handle, samr.USER_NORMAL_ACCOUNT)
        for item in response["Buffer"]["Buffer"]:
            sid = samr.hSamrRidToSid(dce, domain_handle, item["RelativeId"])["Sid"]
            users.append(
                {
                    "id": str(item["Name"]).rstrip("\x00"),
                    "sid": _sid_or_empty(sid),
                    "name": str(item["Name"]).rstrip("\x00"),
                    "kind": "user",
                    "groups": [],
                }
            )
        return sorted(users, key=lambda u: (u["id"], u["sid"]))

    def _enum_groups(self, dce: Any, samr: Any, domain_handle: Any) -> list[dict[str, Any]]:
        groups: list[dict[str, Any]] = []
        response = samr.hSamrEnumerateGroupsInDomain(dce, domain_handle)
        for item in response["Buffer"]["Buffer"]:
            sid = samr.hSamrRidToSid(dce, domain_handle, item["RelativeId"])["Sid"]
            members: list[str] = []
            group_handle = None
            try:
                group_handle = samr.hSamrOpenGroup(dce, domain_handle, groupId=item["RelativeId"])["GroupHandle"]
                membership = samr.hSamrGetMembersInGroup(dce, group_handle)["Members"]["Members"]
                for rid in membership:
                    member_sid = samr.hSamrRidToSid(dce, domain_handle, rid)["Sid"]
                    members.append(_sid_or_empty(member_sid))
            except Exception:  # pragma: no cover - live only
                members = []
            finally:
                if group_handle is not None:
                    try:
                        samr.hSamrCloseHandle(dce, group_handle)
                    except Exception:  # pragma: no cover - defensive
                        pass
            groups.append(
                {
                    "sid": _sid_or_empty(sid),
                    "name": str(item["Name"]).rstrip("\x00"),
                    "members": sorted(m for m in members if m),
                }
            )
        # Also enumerate Domain Local groups (aliases) so DL_* groups are captured.
        try:
            aliases = samr.hSamrEnumerateAliasesInDomain(dce, domain_handle)["Buffer"]["Buffer"]
        except Exception:  # pragma: no cover - live only
            aliases = []
        for item in aliases:
            sid = samr.hSamrRidToSid(dce, domain_handle, item["RelativeId"])["Sid"]
            members = []
            alias_handle = None
            try:
                alias_handle = samr.hSamrOpenAlias(dce, domain_handle, aliasId=item["RelativeId"])["AliasHandle"]
                membership = samr.hSamrGetMembersInAlias(dce, alias_handle)["Members"]["Sids"]
                for entry in membership:
                    members.append(_sid_or_empty(entry["SidPointer"]))
            except Exception:  # pragma: no cover - live only
                members = []
            finally:
                if alias_handle is not None:
                    try:
                        samr.hSamrCloseHandle(dce, alias_handle)
                    except Exception:  # pragma: no cover - defensive
                        pass
            groups.append(
                {
                    "sid": _sid_or_empty(sid),
                    "name": str(item["Name"]).rstrip("\x00"),
                    "members": sorted(m for m in members if m),
                }
            )
        return sorted(groups, key=lambda g: g["sid"])


def _first_str(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return str(value[0]) if value else ""
    return "" if value is None else str(value)


def _as_list(value: Any) -> list[Any]:
    """Normalise an LDAP attribute to a list.

    ldap3 returns multi-valued attributes as lists but may return a single value
    as a scalar.  Iterating a scalar string would walk its characters, silently
    breaking ``member``/``memberOf``/``objectClass`` handling.
    """
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _translate_dns(dns: Iterable[Any], dn_to_sid: Mapping[str, str]) -> list[str]:
    """Translate distinguished names to canonical SIDs, case-insensitively.

    ``dn_to_sid`` keys must already be lower-cased.  DNs that are not in the
    table are dropped rather than guessed; they are outside the enumerated
    naming context or refer to an object that no longer exists.
    """
    resolved = {
        dn_to_sid[str(dn).lower()]
        for dn in dns
        if dn and str(dn).lower() in dn_to_sid
    }
    return sorted(resolved)


def _first_bytes(value: Any) -> bytes | None:
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    return None


def _sid_or_empty(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        try:
            return sid_to_str(bytes(value))
        except IdentityError:
            return ""
    formatter = getattr(value, "formatCanonical", None)
    if callable(formatter):
        try:
            return str(formatter())
        except Exception:  # pragma: no cover - defensive
            return ""
    return str(value or "")
