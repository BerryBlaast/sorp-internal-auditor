"""Phase 5 baseline parsers and capture plumbing.

The scoring-relevant tests run against inline samples in ``tmp_path`` so they
never depend on the lab.  One smoke test reads the real Kali capture when it is
present; it is skipped (not faked) when ``runs/`` is absent, matching the rule
that Phase 5 uses real evidence or states that it is missing.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from sorp.eval import baseline as bl
from sorp.eval.baseline import (
    BaselineError,
    BaselineSettings,
    capture_to_csv,
    load_baseline,
    parse_enum4linux,
    parse_nmap,
    parse_smbmap,
    run_baseline_capture,
)

ROOT = Path(__file__).resolve().parents[1]
REAL_CAPTURE = ROOT / "runs" / "sorp-baseline-20261213"

NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -Pn -p 445 10.0.0.5" start="1765600075">
  <host>
    <status state="up" reason="user-set"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="445">
        <state state="open" reason="syn-ack"/>
        <service name="microsoft-ds"/>
      </port>
      <port protocol="tcp" portid="631">
        <state state="filtered" reason="no-response"/>
        <service name="ipp"/>
      </port>
    </ports>
  </host>
  <runstats>
    <finished time="1765600081" elapsed="5.87" exit="success"/>
  </runstats>
</nmaprun>
"""

SMBMAP_DENIED = """SMBMap - Samba Share Enumerator
[*] Detected 1 hosts serving SMB
[+] IP: 10.0.0.5:445\tName: FS01
[-] Authenticating...
[!] Access denied on 10.0.0.5, no fun for you...
"""

SMBMAP_ADMIN = """SMBMap - Samba Share Enumerator
[+] IP: 10.0.0.5:445\tName: FS01
[+] Authenticated as it.admin
\tDisk\tPermissions\tComment
\t----\t-----------\t-------
\tADMIN$\tREAD, WRITE\tRemote Admin
\tPublic\tREAD, WRITE\t
\tSYSVOL\tREAD, WRITE\tLogon server share
"""

ENUM4LINUX = """ENUM4LINUX - next generation
[*] Long domain name is: corp.local
[+] Server allows authentication via username 'guestabc' and password ''
[+] Server allows authentication via username '' and password ''
[+] SMB signing required: true
[+] Found 0 share(s) for user 'guest'
[*] Completed after 0.90 seconds
"""


def test_parse_nmap_reads_hosts_ports_and_embedded_timings(tmp_path: Path) -> None:
    path = tmp_path / "nmap.xml"
    path.write_text(NMAP_XML, encoding="utf-8")

    parsed = parse_nmap(path)

    assert parsed["elapsed_s"] == 5.87
    assert parsed["started_at"] == "2025-12-13T04:27:55Z"
    assert parsed["ended_at"] == "2025-12-13T04:28:01Z"
    assert parsed["hosts"][0]["ip"] == "10.0.0.5"
    assert [(port["port"], port["state"]) for port in parsed["hosts"][0]["ports"]] == [
        (445, "open"),
        (631, "filtered"),
    ]


def test_parse_nmap_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(BaselineError):
        parse_nmap(tmp_path / "absent.xml")


def test_parse_smbmap_denied_session_keeps_host_and_zero_shares() -> None:
    session = parse_smbmap(SMBMAP_DENIED, filename="smbmap-anon.txt")

    assert session["profile"] == "anon"
    assert session["access_denied"] is True
    assert session["shares"] == []
    assert session["host"] == "10.0.0.5"


def test_parse_smbmap_admin_table_lists_shares() -> None:
    session = parse_smbmap(SMBMAP_ADMIN, filename="smbmap-auth-admin.txt")

    assert session["profile"] == "auth-admin"
    assert session["subject"] == "it.admin"
    assert session["access_denied"] is False
    names = [share["share"] for share in session["shares"]]
    assert names == ["ADMIN$", "Public", "SYSVOL"]
    assert session["shares"][0]["permissions"] == "READ, WRITE"


def test_parse_smbmap_live_filename_maps_subject() -> None:
    session = parse_smbmap(SMBMAP_ADMIN, filename="smbmap-auth-it.admin.txt")

    assert session["profile"] == "auth-admin"
    assert session["subject"] == "it.admin"


def test_parse_enum4linux_extracts_documented_facts() -> None:
    parsed = parse_enum4linux(ENUM4LINUX)

    assert parsed["domain"] == "corp.local"
    assert parsed["signing_required"] is True
    assert parsed["null_session"] is True
    assert parsed["guest_allowed"] is True
    assert parsed["guest_user"] == "guestabc"
    assert parsed["share_count"] == 0
    assert parsed["elapsed_s"] == 0.9


def _write_capture(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "nmap.xml").write_text(NMAP_XML, encoding="utf-8")
    (root / "smbmap-anon.txt").write_text(SMBMAP_DENIED, encoding="utf-8")
    (root / "smbmap-auth-admin.txt").write_text(SMBMAP_ADMIN, encoding="utf-8")
    (root / "enum4linux.txt").write_text(ENUM4LINUX, encoding="utf-8")
    return root


def test_load_baseline_builds_findings_and_marks_admin_inventory(tmp_path: Path) -> None:
    capture = load_baseline(_write_capture(tmp_path / "baseline"))

    # Anonymous sessions saw nothing; the authenticated table is capability,
    # not a violation claim (A71).
    assertive = [finding for finding in capture.findings if finding.asserts_violation]
    assert [finding.catalog_ids for finding in assertive] == [["MC-07"]]
    assert capture.sensitivity_claims
    assert {claim["share"] for claim in capture.sensitivity_claims} == {"Public"}
    assert capture.timings["nmap"]["elapsed_s"] == 5.87
    assert capture.timings["nmap"]["source"] == "embedded nmap timestamps"
    assert capture.timings["smbmap"]["elapsed_s"] is None
    assert capture.timings["enum4linux"]["elapsed_s"] == 0.9

    # Real signing is required, so the catalogued MC-08 state is absent (A75).
    assert any("MC-08" in drift for drift in capture.catalog_drift)
    assert not any(finding.kind == "signing" for finding in capture.findings)

    csv_text = capture_to_csv(capture)
    assert csv_text.startswith("finding_id,tool,kind,profile,host,share,subject,access,")
    assert "enum4linux-ng" in csv_text


def test_load_baseline_signing_false_is_assertive(tmp_path: Path) -> None:
    root = _write_capture(tmp_path / "baseline")
    (root / "enum4linux.txt").write_text(
        ENUM4LINUX.replace("signing required: true", "signing required: false"),
        encoding="utf-8",
    )

    capture = load_baseline(root)

    signing = [finding for finding in capture.findings if finding.kind == "signing"]
    assert signing and signing[0].asserts_violation is True
    assert signing[0].catalog_ids == ["MC-08"]


def test_load_baseline_rejects_empty_directory(tmp_path: Path) -> None:
    root = tmp_path / "empty"
    root.mkdir()
    with pytest.raises(BaselineError):
        load_baseline(root)
    with pytest.raises(BaselineError):
        load_baseline(tmp_path / "missing")


def test_run_baseline_capture_records_per_tool_timestamps(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def fake_runner(argv, **kwargs):  # noqa: ANN001 - subprocess signature
        calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, stdout="[+] fake output\n", stderr="")

    ticks = iter(
        [
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:06Z",
            "2026-01-01T00:00:06Z",
            "2026-01-01T00:00:07Z",
            "2026-01-01T00:00:07Z",
            "2026-01-01T00:00:08Z",
            "2026-01-01T00:00:08Z",
            "2026-01-01T00:00:09Z",
        ]
    )
    out, timings = run_baseline_capture(
        tmp_path / "baseline",
        ports=[445, 631],
        settings=BaselineSettings(),
        hosts=["10.0.0.5"],
        credentials={"it.admin": {"username": "it.admin", "password": "secret"}},
        runner=fake_runner,
        clock=lambda: next(ticks),
    )

    assert (out / "smbmap-anon.txt").exists()
    assert (out / "smbmap-auth-it.admin.txt").exists()
    assert (out / "enum4linux.txt").exists()
    assert timings["nmap"]["elapsed_s"] == 6.0
    assert timings["nmap"]["argv"][-1] == "10.0.0.5"
    assert "445,631" in timings["nmap"]["argv"]
    assert timings["enum4linux"]["started_at"] == "2026-01-01T00:00:08Z"
    authenticated = [call for call in calls if "-u" in call]
    assert authenticated and "it.admin" in authenticated[0]
    assert any("10.0.0.5" in call for call in calls)


def test_run_baseline_capture_missing_tool_does_not_abort(tmp_path: Path) -> None:
    def missing(argv, **kwargs):  # noqa: ANN001
        raise FileNotFoundError("nmap")

    _, timings = run_baseline_capture(
        tmp_path / "baseline",
        ports=[445],
        hosts=["10.0.0.5"],
        runner=missing,
        clock=lambda: "2026-01-01T00:00:00Z",
    )

    assert "tool not found" in timings["nmap"]["error"]
    # Every tool is attempted and recorded; a missing binary never aborts the run.
    assert set(timings) == {"nmap", "smbmap-anon", "enum4linux"}
    assert all("error" in info for info in timings.values())


@pytest.mark.skipif(not REAL_CAPTURE.exists(), reason="real Kali capture not present")
def test_real_capture_smoke() -> None:
    """Guard the parsers against the actual Kali transcript format."""
    capture = load_baseline(REAL_CAPTURE)

    assert capture.nmap is not None
    assert capture.nmap["elapsed_s"] == pytest.approx(5.87)
    assert sorted(port["port"] for port in capture.nmap["hosts"][0]["ports"]) == [
        53,
        88,
        135,
        139,
        389,
        445,
        631,
        636,
        3268,
        3389,
    ]
    auth = [session for session in capture.sessions if session["profile"] == "auth-admin"]
    assert auth and len(auth[0]["shares"]) == 11
    assert capture.enum4linux is not None
    assert capture.enum4linux["signing_required"] is True
    assert capture.enum4linux["elapsed_s"] == pytest.approx(0.9)


# --- Claude audit #2: credentials must never be persisted -------------------


def test_redact_argv_handles_p_flag() -> None:
    assert bl._redact_argv(["smbmap", "-H", "h", "-p", "secret", "-d", "DOM"]) == [
        "smbmap", "-H", "h", "-p", "<redacted>", "-d", "DOM",
    ]


def test_redact_argv_handles_password_long_flag() -> None:
    assert bl._redact_argv(["-u", "u", "--password", "pw"]) == [
        "-u", "u", "--password", "<redacted>",
    ]
    assert bl._redact_argv(["--password=pw"]) == ["--password=<redacted>"]
    assert bl._redact_argv(["smbmap", "-psecret"]) == ["smbmap", "-p<redacted>"]


def test_redact_argv_leaves_nmap_port_list_alone() -> None:
    argv = ["nmap", "-sT", "-p", "445,631", "10.0.0.5"]
    assert bl._redact_argv(argv) == argv


def test_password_never_in_baseline_json(tmp_path: Path) -> None:
    import json

    password = "S3cr3t-Pa55!"

    def fake_runner(argv, **kwargs):  # noqa: ANN001
        return subprocess.CompletedProcess(argv, 0, stdout="[+] ok\n", stderr="")

    def exploding_runner(argv, **kwargs):  # noqa: ANN001
        raise subprocess.TimeoutExpired(argv, 1)

    for runner in (fake_runner, exploding_runner):
        root = tmp_path / runner.__name__
        _, timings = run_baseline_capture(
            root,
            ports=[445],
            settings=BaselineSettings(),
            hosts=["10.0.0.5"],
            credentials={"it.admin": {"username": "it.admin", "password": password}},
            runner=runner,
        )
        capture = bl.BaselineCapture(source="live", directory=str(root), timings=timings)
        dumped = json.dumps(capture.to_dict())
        assert password not in dumped
        assert password not in json.dumps(timings)
        assert "<redacted>" in dumped


# --- Claude audit #1: unauthenticated READ/WRITE on a catalogued share asserts


def _policy() -> dict:
    import yaml

    return yaml.safe_load((ROOT / "config" / "policy.yaml").read_text(encoding="utf-8"))


HOSTS = {"10.0.0.5": "fs01"}

SMBMAP_ANON_HR = """SMBMap - Samba Share Enumerator
[+] IP: 10.0.0.5:445\tName: FS01
\tDisk\tPermissions\tComment
\t----\t-----------\t-------
\tHR_Shared\tREAD ONLY\t
\tFinance_Shared\tNO ACCESS\t
\tEngagement\tREAD, WRITE\t
\tNotInPolicy\tREAD, WRITE\t
\tIPC$\tREAD ONLY\tRemote IPC
\tSYSVOL\tREAD ONLY\tLogon server share
"""


def _anon_capture(tmp_path: Path, text: str, name: str = "smbmap-anon.txt") -> Path:
    root = tmp_path / "cap"
    root.mkdir()
    (root / name).write_text(text, encoding="utf-8")
    return root


def test_anonymous_smbmap_read_asserts_mc01(tmp_path: Path) -> None:
    capture = load_baseline(
        _anon_capture(tmp_path, SMBMAP_ANON_HR), policy=_policy(), host_by_ip=HOSTS
    )
    assertive = [f for f in capture.findings if f.asserts_violation]
    assert [(f.share, f.catalog_ids) for f in assertive] == [
        ("HR_Shared", ["MC-01", "MC-06"])
    ]
    # NO ACCESS, system shares, shares outside the catalogue never assert.
    by_share = {f.share: f for f in capture.findings}
    for name in ("Finance_Shared", "Engagement", "NotInPolicy", "IPC$", "SYSVOL"):
        assert not by_share[name].asserts_violation
    # Asserted claims are primary, not sensitivity; unasserted business access stays sensitivity.
    assert {c["share"] for c in capture.sensitivity_claims} == {"Engagement", "NotInPolicy"}


def test_anonymous_smbmap_access_denied_no_assertion(tmp_path: Path) -> None:
    capture = load_baseline(
        _anon_capture(tmp_path, SMBMAP_DENIED), policy=_policy(), host_by_ip=HOSTS
    )
    assert capture.sessions[0]["access_denied"] is True
    assert not [f for f in capture.findings if f.asserts_violation]


def test_authenticated_admin_inventory_never_asserts(tmp_path: Path) -> None:
    capture = load_baseline(
        _anon_capture(tmp_path, SMBMAP_ADMIN, "smbmap-auth-admin.txt"),
        policy=_policy(),
        host_by_ip=HOSTS,
    )
    assert not [f for f in capture.findings if f.asserts_violation]


def test_share_name_on_other_host_is_not_confused(tmp_path: Path) -> None:
    text = SMBMAP_ANON_HR.replace("10.0.0.5", "10.0.0.9")
    capture = load_baseline(
        _anon_capture(tmp_path, text),
        policy=_policy(),
        host_by_ip={"10.0.0.9": "lnx01"},
    )
    # HR_Shared does not exist on lnx01 -> no catalogue mapping -> no assertion.
    assert not [f for f in capture.findings if f.asserts_violation]


def test_shallowest_resource_wins_for_shared_share_name() -> None:
    catalog = bl.build_share_catalog(_policy())
    assert catalog["fs01"]["sales_shared"] == ["MC-09"]  # not sales_q4 (MC-03)
    assert "engagement" not in catalog["fs01"]  # clean control never maps


def test_real_capture_asserts_nothing_on_share_listings() -> None:
    if not REAL_CAPTURE.exists():
        pytest.skip("real capture not present")
    capture = load_baseline(REAL_CAPTURE, policy=_policy(), host_by_ip=HOSTS)
    smbmap_assertive = [
        f for f in capture.findings if f.tool == "smbmap" and f.asserts_violation
    ]
    assert smbmap_assertive == []
    anon = [s for s in capture.sessions if s["profile"] in {"anon", "noauth"}]
    assert anon and all(s["access_denied"] and not s["shares"] for s in anon)
