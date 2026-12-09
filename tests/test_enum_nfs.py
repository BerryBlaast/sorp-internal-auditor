"""NFS export parsing and the A2 deferred-by-default contract."""

from __future__ import annotations

from typing import Callable

import pytest

from sorp.enumeration.nfs import NfsEnumerator, NfsError, parse_exports


def test_nfs_fixture_parses_clients_and_options(enum_fixture: Callable[[str], str]) -> None:
    exports = parse_exports(enum_fixture("nfs_exports.txt"), host_id="nas01")
    assert [e.path for e in exports] == ["/srv/nfs/finance", "/srv/nfs/hr", "/srv/nfs/public"]
    finance = next(e for e in exports if e.path == "/srv/nfs/finance")
    assert finance.clients == ["10.10.20.0/24"]
    assert "no_root_squash" in finance.options
    public = next(e for e in exports if e.path == "/srv/nfs/public")
    assert public.clients == ["*"]


def test_deferred_by_default_never_claims_verification(enum_fixture: Callable[[str], str]) -> None:
    exports = NfsEnumerator(live_enabled=False).enumerate(
        enum_fixture("nfs_exports.txt"), host_id="nas01"
    )
    assert exports
    assert all(e.status == "deferred" for e in exports)
    assert all("A2" in e.reason for e in exports)


def test_live_flag_still_fails_closed(enum_fixture: Callable[[str], str]) -> None:
    exports = NfsEnumerator(live_enabled=True).enumerate(
        enum_fixture("nfs_exports.txt"), host_id="nas01"
    )
    assert all(e.status == "unverified" for e in exports)


def test_comment_and_blank_lines_are_ignored() -> None:
    text = """
    # comment
    /srv/a 10.0.0.1/32(ro)

    """
    exports = parse_exports(text)
    assert len(exports) == 1
    assert exports[0].clients == ["10.0.0.1/32"]


def test_malformed_export_raises() -> None:
    with pytest.raises(NfsError, match="path and at least one client"):
        parse_exports("/srv/only-path\n")
