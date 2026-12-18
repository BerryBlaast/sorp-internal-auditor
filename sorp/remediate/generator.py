"""Phase 7 remediation generator.

Turns a Phase 6 ``report.json`` plus ``config/policy.yaml`` into an executable
per-OS remediation bundle under ``runs/<id>/remediate/``:

* ``remediation.ps1`` — operator-applied PowerShell for the real Windows host
  (``fs01``).  It snapshots live state before changing anything and is
  idempotent: a second apply is a clean no-op.
* ``remediation.sh`` — advisory template only.  No confirmed ``lnx01`` finding
  exists (A48 deferred), so nothing in this file is executed.
* ``remediation.json`` — deterministic plan, commands, not-generated entries,
  script hashes and snapshot/rollback references.
* ``remediation-rollback.ps1`` — restores the snapshots written by
  ``remediation.ps1`` (or ``snapshots/pre-rebuild`` with ``-IncludeRebuild``).
* ``remediation-rollback.sh`` — advisory no-op rollback template for the
  deferred Linux side.
* ``snapshots/pre/`` — snapshot metadata/plan directory populated on the host
  by ``remediation.ps1`` before the first change.

The generator never opens a socket, never embeds a password, and never emits
an ``--apply`` switch.  The operator runs the scripts manually on the target.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from sorp.report.findings import REMEDIATION as PHASE6_REMEDIATION
from sorp.runtime import dumps_deterministic

REMEDIATE_SCHEMA_VERSION = "1.0"
PHASE = "7"
ADVISORY_BASH_LABEL = (
    "template only, no confirmed lnx01 finding exists (A48 deferred)"
)
EVIDENCE_GAP_REASON = "evidence gap — no confirmed finding"
DEFERRED_REASON = "deferred per A2"

#: Canonical order used for scripts and JSON.
MC_ORDER = (
    "MC-01",
    "MC-02",
    "MC-03",
    "MC-04",
    "MC-05",
    "MC-06",
    "MC-09",
    "MC-16",
)

#: Catalog entries that never receive executable commands in this phase.
NOT_GENERATED: dict[str, str] = {
    "MC-07": EVIDENCE_GAP_REASON,
    "MC-08": EVIDENCE_GAP_REASON,
    "MC-10": EVIDENCE_GAP_REASON,
    "MC-11": EVIDENCE_GAP_REASON,
    "MC-12": EVIDENCE_GAP_REASON,
    "MC-13": EVIDENCE_GAP_REASON,
    "MC-14": EVIDENCE_GAP_REASON,
    "MC-15": EVIDENCE_GAP_REASON,
    "D-NFS-01": DEFERRED_REASON,
    "D-NFS-02": DEFERRED_REASON,
}

#: The eight entries that become evaluable once the MC-06 rebuild pre-step runs.
EVALUABLE_AFTER_REBUILD = (
    "MC-01",
    "MC-02",
    "MC-03",
    "MC-04",
    "MC-05",
    "MC-06",
    "MC-09",
    "MC-16",
)

REBUILD_SCRIPT_NAME = "remediate-mc06-rebuild.ps1"

#: MC-06 rebuild commands from the approved Phase 7 gate (R4).
MC06_REBUILD_COMMANDS = (
    "Remove-ADGroupMember -Identity GG_Sales_Staff -Members DL_HR_Managers",
    "Add-ADGroupMember -Identity DL_HR_Managers -Members GG_Sales_Staff",
    'icacls "C:\\Shares\\HR" /grant "CORP\\DL_HR_Managers:(OI)(CI)M"',
)


class RemediateError(RuntimeError):
    """Raised when Phase 7 inputs are missing or inconsistent."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _ps_quote(value: Any) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _slug(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "_", value).strip("_").lower()
    return cleaned or "item"


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _load_json(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        raise RemediateError(f"required artifact not found: {p}")
    try:
        payload = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise RemediateError(f"cannot read artifact {p}: {exc}") from exc
    if not isinstance(payload, dict):
        raise RemediateError(f"artifact {p} is not a JSON object")
    return payload


def load_report(path: str | Path) -> dict[str, Any]:
    payload = _load_json(path)
    if "findings" not in payload:
        raise RemediateError(f"report {path} has no findings array")
    return payload


def load_policy(path: str | Path) -> dict[str, Any]:
    try:
        import yaml
    except Exception as exc:  # pragma: no cover - yaml is a project dependency
        raise RemediateError(f"PyYAML is required to read {path}: {exc}") from exc
    p = Path(path)
    if not p.exists():
        raise RemediateError(f"policy not found: {p}")
    payload = yaml.safe_load(p.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise RemediateError(f"policy {path} is not a mapping")
    return payload


def _resource_index(policy: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for resource in policy.get("resources") or []:
        rid = str(resource.get("id") or "")
        if rid:
            index[rid] = dict(resource)
    return index


def _subject_index(policy: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for subject in policy.get("subjects") or []:
        sid = str(subject.get("id") or "")
        if sid:
            index[sid] = dict(subject)
    return index


def _lab_constants(policy: Mapping[str, Any]) -> dict[str, Any]:
    return dict(policy.get("lab_constants") or {})


def _artifact_sid_index(report_path: str | Path | None) -> dict[str, str]:
    """Resolve principal names to real SIDs from the source run artifacts.

    The report carries no SIDs, and hardcoding them drifted once already
    (GG_Sales_EMEA ``...-4679965525-1106`` vs the real ``...-4079965525-1106``).
    Prefer the enumeration evidence next to ``report.json`` and fall back to
    the policy constants only where the policy itself is the source of truth.
    """
    if report_path is None:
        return {}
    run_dir = Path(report_path).resolve().parent.parent
    names: dict[str, str] = {}

    def remember(name: Any, sid: Any) -> None:
        key = str(name or "").strip()
        value = str(sid or "").strip()
        if key and value and key not in names:
            names[key] = value

    identities = run_dir / "enumeration" / "identities.json"
    if identities.exists():
        try:
            payload = json.loads(identities.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 - evidence is best-effort here
            payload = {}
        for record in payload.get("groups") or []:
            if isinstance(record, Mapping):
                remember(record.get("name") or record.get("id"), record.get("sid"))
        for record in payload.get("subjects") or []:
            if isinstance(record, Mapping):
                remember(record.get("name") or record.get("id"), record.get("sid"))

    for filename, container in (
        ("ntfs_acl.json", "entries"),
        ("smb_shares.json", "hosts"),
    ):
        path = run_dir / "enumeration" / filename
        if not path.exists():
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        records = payload.get(container) or []
        if filename == "smb_shares.json":
            expanded: list[Mapping[str, Any]] = []
            for host in records:
                if isinstance(host, Mapping):
                    expanded.extend(
                        item for item in host.get("shares") or [] if isinstance(item, Mapping)
                    )
            records = expanded
        for record in records:
            if not isinstance(record, Mapping):
                continue
            for ace in record.get("ntfs_aces") or record.get("aces") or []:
                if isinstance(ace, Mapping):
                    remember(ace.get("name") or ace.get("principal_name"), ace.get("sid"))
    return names


# ---------------------------------------------------------------------------
# Operation model
# ---------------------------------------------------------------------------


def _op(kind: str, **kwargs: Any) -> dict[str, Any]:
    return {"kind": kind, **kwargs}


def _command_text(op: Mapping[str, Any]) -> str:
    kind = op["kind"]
    if kind == "share_revoke":
        return (
            f"Revoke-SmbShareAccess -Name {_ps_quote(op['share'])} "
            f"-AccountName {_ps_quote(op['account'])} -Force"
        )
    if kind == "share_grant":
        return (
            f"Grant-SmbShareAccess -Name {_ps_quote(op['share'])} "
            f"-AccountName {_ps_quote(op['account'])} "
            f"-AccessRight {_ps_quote(op['access_right'])} -Force"
        )
    if kind == "ntfs_remove":
        label = op.get("label") or op.get("identity") or op.get("sid") or "ACE"
        return (
            f"Remove-SorpNtfsAce -Path {_ps_quote(op['path'])} "
            f"-Identity {_ps_quote(op.get('identity', ''))} "
            f"-Sid {_ps_quote(op.get('sid', ''))} "
            f"-Label {_ps_quote(label)}"
        )
    if kind == "ntfs_grant":
        target = f"*{op['sid']}" if op.get("sid") else str(op.get("identity") or "")
        return (
            f"icacls {_ps_quote(op['path'])} /grant "
            f"{_ps_quote(target + ':' + op['rights'])}"
        )
    if kind == "ntfs_protect":
        return f"icacls {_ps_quote(op['path'])} /inheritance:r"
    if kind == "ad_remove":
        return (
            f"Remove-ADGroupMember -Identity {_ps_quote(op['group'])} "
            f"-Members {_ps_quote(op['member'])} -Confirm:$false"
        )
    if kind == "ad_add":
        return (
            f"Add-ADGroupMember -Identity {_ps_quote(op['group'])} "
            f"-Members {_ps_quote(op['member'])}"
        )
    raise RemediateError(f"unknown remediation operation kind: {kind!r}")


def _script_call(op: Mapping[str, Any]) -> str:
    kind = op["kind"]
    if kind == "share_revoke":
        return (
            f"Remove-SorpShareAccess -Share {_ps_quote(op['share'])} "
            f"-Account {_ps_quote(op['account'])}"
        )
    if kind == "share_grant":
        return (
            f"Grant-SorpShareAccess -Share {_ps_quote(op['share'])} "
            f"-Account {_ps_quote(op['account'])} "
            f"-AccessRight {_ps_quote(op['access_right'])}"
        )
    if kind == "ntfs_remove":
        label = op.get("label") or op.get("identity") or op.get("sid") or "ACE"
        return (
            f"Remove-SorpNtfsAce -Path {_ps_quote(op['path'])} "
            f"-Identity {_ps_quote(op.get('identity', ''))} "
            f"-Sid {_ps_quote(op.get('sid', ''))} "
            f"-Label {_ps_quote(label)}"
        )
    if kind == "ntfs_grant":
        sid_arg = (
            f" -Sid {_ps_quote(op['sid'])}" if op.get("sid") else ""
        )
        return (
            f"Grant-SorpNtfsAce -Path {_ps_quote(op['path'])} "
            f"-Identity {_ps_quote(op.get('identity', ''))}"
            f"{sid_arg} "
            f"-Rights {_ps_quote(op['rights'])}"
        )
    if kind == "ntfs_protect":
        return f"Protect-SorpNtfsPath -Path {_ps_quote(op['path'])}"
    if kind == "ad_remove":
        return (
            f"Remove-SorpGroupMember -Group {_ps_quote(op['group'])} "
            f"-Member {_ps_quote(op['member'])}"
        )
    if kind == "ad_add":
        return (
            f"Add-SorpGroupMember -Group {_ps_quote(op['group'])} "
            f"-Member {_ps_quote(op['member'])}"
        )
    raise RemediateError(f"unknown remediation operation kind: {kind!r}")


def _ops_to_commands(ops: Iterable[Mapping[str, Any]]) -> list[str]:
    return [_command_text(op) for op in ops]


# ---------------------------------------------------------------------------
# Recipes (semantically matching the Phase 6 A77 intent)
# ---------------------------------------------------------------------------


def _build_recipes(
    policy: Mapping[str, Any],
    report: Mapping[str, Any],
    artifact_sids: Mapping[str, str] | None = None,
) -> dict[str, dict[str, Any]]:
    resources = _resource_index(policy)
    subjects = _subject_index(policy)
    constants = _lab_constants(policy)
    artifact_sids = artifact_sids or {}
    orphan_sid = str(
        constants.get("orphan_sid")
        or "S-1-5-21-1664528473-1905383713-4079965525-1116"
    )
    everyone_sid = str(constants.get("everyone_sid") or "S-1-1-0")
    authenticated_sid = str(constants.get("authenticated_users_sid") or "S-1-5-11")
    domain_prefix = "CORP"

    def artifact_sid(name: str) -> str:
        return str(artifact_sids.get(name) or "")

    def account(subject_id: str) -> str:
        subject = subjects.get(subject_id) or {}
        return str(subject.get("account") or f"{domain_prefix}\\{subject_id}")

    def res(resource_id: str) -> Mapping[str, Any]:
        resource = resources.get(resource_id)
        if not resource:
            raise RemediateError(f"policy resource not found: {resource_id}")
        return resource

    def path(resource_id: str) -> str:
        return str(res(resource_id).get("path") or "")

    def share(resource_id: str) -> str:
        return str(res(resource_id).get("share") or "")

    hr = res("fs01.hr_shared")
    finance = res("fs01.finance_shared")
    sales = res("fs01.sales_shared")
    q4 = res("fs01.sales_q4")
    it = res("fs01.it_admin")
    public = res("fs01.public")

    recipes: dict[str, dict[str, Any]] = {
        "MC-01": {
            "summary": (
                "Remove the share-level Everyone/Authenticated Users over-grant "
                "on HR_Shared and grant only HR staff and IT."
            ),
            "ops": [
                _op("share_revoke", share=hr["share"], account="Everyone"),
                _op("share_revoke", share=hr["share"], account="Authenticated Users"),
                _op(
                    "share_grant",
                    share=hr["share"],
                    account=f"{domain_prefix}\\GG_HR_Staff",
                    access_right="Change",
                ),
                _op(
                    "share_grant",
                    share=hr["share"],
                    account=f"{domain_prefix}\\Domain Admins",
                    access_right="Full",
                ),
            ],
        },
        "MC-02": {
            "summary": (
                "Remove the masked Authenticated Users Modify ACE from the "
                "Finance_Shared NTFS ACL."
            ),
            "ops": [
                _op(
                    "ntfs_remove",
                    path=finance["path"],
                    identity="",
                    sid=authenticated_sid,
                    label="Authenticated Users",
                ),
            ],
        },
        "MC-03": {
            "summary": (
                "Remove the GG_Sales_EMEA Modify ACE from Q4 and keep Q4's ACL "
                "protected so it does not re-inherit the Sales-wide grant."
            ),
            "ops": [
                _op(
                    "ntfs_remove",
                    path=q4["path"],
                    identity=f"{domain_prefix}\\GG_Sales_EMEA",
                    sid=artifact_sid("GG_Sales_EMEA"),
                    label="GG_Sales_EMEA",
                ),
                _op("ntfs_protect", path=q4["path"]),
            ],
            "note": (
                "Re-enabling inheritance from Sales_Shared would re-grant "
                "GG_Sales_Staff Modify on Q4 and keep sales.user in violation; "
                "the executable fix therefore removes the offending ACE and keeps "
                "Q4 protected (IT-only), matching the policy intent."
            ),
        },
        "MC-04": {
            "summary": (
                "Remove the orphan SID Full Control ACE from IT_Admin NTFS and "
                "remove consultant's out-of-policy GG_IT_Admins membership."
            ),
            "ops": [
                _op(
                    "ntfs_remove",
                    path=it["path"],
                    identity="",
                    sid=orphan_sid,
                    label=orphan_sid,
                ),
                _op(
                    "ad_remove",
                    group="GG_IT_Admins",
                    member="consultant",
                ),
            ],
        },
        "MC-05": {
            "summary": (
                "Remove Everyone Full Control from Public at share and NTFS "
                "layers and grant only the policy-approved staff read-only access "
                "plus IT manage."
            ),
            "ops": [
                _op("share_revoke", share=public["share"], account="Everyone"),
                _op(
                    "share_grant",
                    share=public["share"],
                    account=account("hr.user"),
                    access_right="Read",
                ),
                _op(
                    "share_grant",
                    share=public["share"],
                    account=account("fin.user"),
                    access_right="Read",
                ),
                _op(
                    "share_grant",
                    share=public["share"],
                    account=account("sales.user"),
                    access_right="Read",
                ),
                _op(
                    "share_grant",
                    share=public["share"],
                    account=account("consultant"),
                    access_right="Read",
                ),
                _op(
                    "share_grant",
                    share=public["share"],
                    account=account("it.admin"),
                    access_right="Full",
                ),
                _op(
                    "ntfs_remove",
                    path=public["path"],
                    identity="Everyone",
                    sid=everyone_sid,
                    label="Everyone",
                ),
                _op(
                    "ntfs_grant",
                    path=public["path"],
                    identity=account("hr.user"),
                    rights="(OI)(CI)RX",
                ),
                _op(
                    "ntfs_grant",
                    path=public["path"],
                    identity=account("fin.user"),
                    rights="(OI)(CI)RX",
                ),
                _op(
                    "ntfs_grant",
                    path=public["path"],
                    identity=account("sales.user"),
                    rights="(OI)(CI)RX",
                ),
                _op(
                    "ntfs_grant",
                    path=public["path"],
                    identity=account("consultant"),
                    rights="(OI)(CI)RX",
                ),
                _op(
                    "ntfs_grant",
                    path=public["path"],
                    identity=account("it.admin"),
                    rights="(OI)(CI)F",
                ),
            ],
            "note": (
                "GG_AllStaff is not present in the real identity artifact, so "
                "Public grants are made to the policy subjects explicitly rather "
                "than to a group that would not resolve."
            ),
        },
        "MC-06": {
            "summary": (
                "Remove GG_Sales_Staff from DL_HR_Managers after the rebuild "
                "pre-step so the HR managers ACE no longer leaks to Sales."
            ),
            "ops": [
                _op("ad_remove", group="DL_HR_Managers", member="GG_Sales_Staff"),
            ],
            "pre_step": True,
        },
        "MC-09": {
            "summary": (
                "Remove Authenticated Users Change from the Sales_Shared share "
                "ACL, grant only Sales and IT, and remove the out-of-policy "
                "hr.user membership in GG_Sales_Staff."
            ),
            "ops": [
                _op("share_revoke", share=sales["share"], account="Authenticated Users"),
                _op(
                    "share_grant",
                    share=sales["share"],
                    account=f"{domain_prefix}\\GG_Sales_Staff",
                    access_right="Change",
                ),
                _op(
                    "share_grant",
                    share=sales["share"],
                    account=f"{domain_prefix}\\Domain Admins",
                    access_right="Full",
                ),
                _op("ad_remove", group="GG_Sales_Staff", member="hr.user"),
            ],
            "note": (
                "The real identity artifact has hr.user directly inside "
                "GG_Sales_Staff; removing only the share over-grant would leave "
                "the identity-caused MC-09 access in place."
            ),
        },
        "MC-16": {
            "summary": (
                "Remove Authenticated Users Read from the IT_Admin share ACL so "
                "share metadata is IT-only."
            ),
            "ops": [
                _op("share_revoke", share=it["share"], account="Authenticated Users"),
            ],
        },
    }
    del report  # recipes are policy-driven; report only selects confirmed MCs
    return recipes


# ---------------------------------------------------------------------------
# Finding extraction
# ---------------------------------------------------------------------------


def _sub_finding_ids(finding: Mapping[str, Any]) -> list[str]:
    ids: list[str] = []
    for sub in finding.get("sub_findings") or []:
        if isinstance(sub, Mapping) and sub.get("id"):
            ids.append(str(sub["id"]))
    if ids:
        return ids
    mc = str(finding.get("mc") or "")
    kind = str(finding.get("kind") or "")
    return [f"{mc}-{kind}" if kind else mc]


def _confirmed_findings(
    report: Mapping[str, Any],
    policy: Mapping[str, Any],
    recipes: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    resources = _resource_index(policy)
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for order, finding in enumerate(report.get("findings") or []):
        if not isinstance(finding, Mapping):
            continue
        mc = str(finding.get("mc") or "")
        if mc not in recipes or mc == "MC-06":
            # MC-06 is emitted through the pre_step block, not as a confirmed
            # pre-rebuild finding.
            continue
        if mc in seen:
            continue
        seen.add(mc)
        recipe = recipes[mc]
        resource = resources.get(str(finding.get("resource") or ""), {})
        ops = list(recipe["ops"])
        records.append(
            {
                "id": f"{mc}-remediation",
                "mc": mc,
                "kind": str(finding.get("kind") or ""),
                "resource": str(finding.get("resource") or ""),
                "host": str(finding.get("host") or resource.get("host") or ""),
                "path": str(resource.get("path") or ""),
                "share": str(resource.get("share") or ""),
                "sub_finding_ids": _sub_finding_ids(finding),
                "access_cause": str(finding.get("access_cause") or ""),
                "subjects": list(finding.get("subjects") or []),
                "severity_band": str(
                    (finding.get("severity") or {}).get("band") or ""
                ),
                "phase6_intent": str(
                    (finding.get("remediation") or {}).get("text") or ""
                ),
                "summary": str(recipe.get("summary") or ""),
                "note": str(recipe.get("note") or ""),
                "commands": _ops_to_commands(ops),
                "operations": ops,
                "report_order": order,
            }
        )
    return records


def _mc06_pre_step(
    policy: Mapping[str, Any],
    recipes: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    recipe = recipes["MC-06"]
    ops = list(recipe["ops"])
    hr = _resource_index(policy).get("fs01.hr_shared", {})
    return {
        "mc": "MC-06",
        "resource": "fs01.hr_shared",
        "host": "fs01",
        "path": str(hr.get("path") or "C:\\Shares\\HR"),
        "share": str(hr.get("share") or "HR_Shared"),
        "script": REBUILD_SCRIPT_NAME,
        "rebuild_commands": list(MC06_REBUILD_COMMANDS),
        "rebuild_operations": [
            _op("ad_remove", group="GG_Sales_Staff", member="DL_HR_Managers"),
            _op("ad_add", group="DL_HR_Managers", member="GG_Sales_Staff"),
            _op(
                "ntfs_grant",
                path=str(hr.get("path") or "C:\\Shares\\HR"),
                identity="CORP\\DL_HR_Managers",
                rights="(OI)(CI)M",
            ),
        ],
        "post_rebuild_remediation": {
            "id": "MC-06-remediation",
            "mc": "MC-06",
            "summary": str(recipe.get("summary") or ""),
            "phase6_intent": PHASE6_REMEDIATION.get("MC-06", ""),
            "commands": _ops_to_commands(ops),
            "operations": ops,
            "note": str(recipe.get("note") or ""),
        },
        "note": (
            "Run remediate-mc06-rebuild.ps1 first to restore the documented "
            "B.2 misconfiguration; MC-06 then becomes the 8th finding and "
            "remediation.ps1 removes the nested membership."
        ),
    }


def _not_generated_entries() -> list[dict[str, Any]]:
    return [
        {
            "mc": mc,
            "status": "not_generated",
            "reason": reason,
        }
        for mc, reason in sorted(NOT_GENERATED.items())
    ]


# ---------------------------------------------------------------------------
# PowerShell script templates
# ---------------------------------------------------------------------------


PS_COMMON_HELPERS = r'''
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-SorpShortName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
    if ($Name -match '\\') { return ($Name -split '\\')[-1] }
    return $Name
}

function Get-SorpAdminCredential {
    param(
        [string]$User = 'CORP\it.admin',
        [SecureString]$Password
    )
    if (-not $Password) {
        $plain = $env:SORP_CRED_IT_ADMIN_PASSWORD
        if ($plain) {
            $Password = ConvertTo-SecureString $plain -AsPlainText -Force
        } else {
            $Password = Read-Host -AsSecureString "Enter password for $User"
        }
    }
    return New-Object System.Management.Automation.PSCredential($User, $Password)
}

function Get-SorpDomainName {
    if ($env:USERDNSDOMAIN) { return $env:USERDNSDOMAIN.ToLowerInvariant() }
    return 'corp.local'
}

function Get-SorpAceSidText {
    param($Rule)
    try {
        $ref = $Rule.IdentityReference
        if ($ref -is [System.Security.Principal.SecurityIdentifier]) {
            return $ref.Value
        }
        return $ref.Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        try {
            return [string]$Rule.IdentityReference.Value
        } catch {
            return ''
        }
    }
}

function Test-SorpNtfsAce {
    param(
        [string]$Path,
        [string]$Identity = '',
        [string]$Sid = ''
    )
    $acl = Get-Acl -LiteralPath $Path
    $short = Get-SorpShortName $Identity
    foreach ($rule in $acl.Access) {
        if ($rule.IsInherited) { continue }
        if ($Sid) {
            $ruleSid = Get-SorpAceSidText -Rule $rule
            if ($ruleSid -ieq $Sid) { return $true }
            continue
        }
        $ruleName = Get-SorpShortName $rule.IdentityReference.Value
        if ($short -and ($ruleName -ieq $short)) { return $true }
    }
    return $false
}

function Remove-SorpNtfsAce {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [string]$Path,
        [string]$Identity = '',
        [string]$Sid = '',
        [string]$Label = ''
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "NTFS path not found: $Path"
    }
    if (-not (Test-SorpNtfsAce -Path $Path -Identity $Identity -Sid $Sid)) {
        Write-Host "[skip] ACE $Label not present on $Path"
        return
    }
    $targetSid = $null
    if ($Sid) {
        $targetSid = New-Object System.Security.Principal.SecurityIdentifier($Sid)
    } elseif ($Identity) {
        try {
            $targetSid = (New-Object System.Security.Principal.NTAccount($Identity)).Translate([System.Security.Principal.SecurityIdentifier])
        } catch {
            throw "Cannot resolve identity '$Identity' to a SID on ${Path}: $($_.Exception.Message)"
        }
    } else {
        throw "No identity or SID supplied for ACE removal on $Path"
    }
    if ($PSCmdlet.ShouldProcess("$Path", "Remove ACE $Label")) {
        $acl = Get-Acl -LiteralPath $Path
        $removed = $false
        foreach ($rule in @($acl.Access)) {
            if ($rule.IsInherited) { continue }
            $ruleSid = Get-SorpAceSidText -Rule $rule
            if ($ruleSid -and ($ruleSid -ieq $targetSid.Value)) {
                $acl.RemoveAccessRule($rule) | Out-Null
                $removed = $true
            }
        }
        if (-not $removed) {
            Write-Host "[skip] ACE $Label not present on $Path"
            return
        }
        Set-Acl -LiteralPath $Path -AclObject $acl
        Write-Host "[ok] removed ACE $Label from $Path"
    }
}

function Grant-SorpNtfsAce {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [string]$Path,
        [string]$Identity = '',
        [string]$Sid = '',
        [string]$Rights
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "NTFS path not found: $Path"
    }
    if (Test-SorpNtfsAce -Path $Path -Identity $Identity -Sid $Sid) {
        $label = if ($Identity) { $Identity } else { $Sid }
        Write-Host "[skip] ACE already present: $label on $Path"
        return
    }
    $target = if ($Sid) { "*$Sid" } else { $Identity }
    if (-not $target) {
        throw "No identity or SID supplied for ACE grant on $Path"
    }
    $label = if ($Identity) { $Identity } else { $Sid }
    if ($PSCmdlet.ShouldProcess("$Path", "Grant $label $Rights")) {
        & icacls $Path /grant "${target}:${Rights}" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "icacls /grant $target failed for $label on $Path (exit $LASTEXITCODE)"
        }
        Write-Host "[ok] granted $label ($Rights) on $Path"
    }
}

function Protect-SorpNtfsPath {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "NTFS path not found: $Path"
    }
    $acl = Get-Acl -LiteralPath $Path
    if ($acl.AreAccessRulesProtected) {
        Write-Host "[skip] NTFS inheritance already protected: $Path"
        return
    }
    if ($PSCmdlet.ShouldProcess($Path, 'Disable NTFS inheritance')) {
        & icacls $Path /inheritance:r | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "icacls /inheritance:r failed for $Path (exit $LASTEXITCODE)"
        }
        Write-Host "[ok] protected NTFS inheritance on $Path"
    }
}

function Get-SorpShareAccess {
    param([string]$Share)
    return @(Get-SmbShareAccess -Name $Share)
}

function Remove-SorpShareAccess {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [string]$Share,
        [string]$Account
    )
    $short = Get-SorpShortName $Account
    $hits = @(Get-SorpShareAccess -Share $Share | Where-Object {
        (Get-SorpShortName $_.AccountName) -ieq $short
    })
    if ($hits.Count -eq 0) {
        Write-Host "[skip] share ACE already absent: $Account on $Share"
        return
    }
    foreach ($entry in $hits) {
        if ($PSCmdlet.ShouldProcess($Share, "Revoke $($entry.AccountName)")) {
            Revoke-SmbShareAccess -Name $Share -AccountName $entry.AccountName -Force | Out-Null
            Write-Host "[ok] revoked $($entry.AccountName) from share $Share"
        }
    }
}

function Grant-SorpShareAccess {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [string]$Share,
        [string]$Account,
        [string]$AccessRight
    )
    $short = Get-SorpShortName $Account
    $existing = @(Get-SorpShareAccess -Share $Share | Where-Object {
        (Get-SorpShortName $_.AccountName) -ieq $short
    })
    if ($existing.Count -gt 0) {
        Write-Host "[skip] share ACE already present: $Account on $Share"
        return
    }
    if ($PSCmdlet.ShouldProcess($Share, "Grant $Account $AccessRight")) {
        Grant-SmbShareAccess -Name $Share -AccountName $Account -AccessRight $AccessRight -Force | Out-Null
        Write-Host "[ok] granted $Account ($AccessRight) on share $Share"
    }
}

function Get-SorpGroupMembers {
    param([string]$Group)
    try {
        return @(Get-ADGroupMember -Identity $Group -Credential $AdminCredential -Server $Domain -ErrorAction Stop)
    } catch {
        throw "Cannot query AD group '$Group': $($_.Exception.Message)"
    }
}

function Test-SorpGroupMember {
    param(
        [string]$Group,
        [string]$Member
    )
    $short = Get-SorpShortName $Member
    foreach ($entry in Get-SorpGroupMembers -Group $Group) {
        $name = if ($entry.SamAccountName) { $entry.SamAccountName } else { $entry.Name }
        if ($name -ieq $short -or $entry.Name -ieq $short) { return $true }
    }
    return $false
}

function Remove-SorpGroupMember {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [string]$Group,
        [string]$Member
    )
    if (-not (Test-SorpGroupMember -Group $Group -Member $Member)) {
        Write-Host "[skip] group member already absent: $Member in $Group"
        return
    }
    if ($PSCmdlet.ShouldProcess($Group, "Remove $Member")) {
        Remove-ADGroupMember -Identity $Group -Members $Member -Credential $AdminCredential -Server $Domain -Confirm:$false
        Write-Host "[ok] removed $Member from $Group"
    }
}

function Add-SorpGroupMember {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [string]$Group,
        [string]$Member
    )
    if (Test-SorpGroupMember -Group $Group -Member $Member) {
        Write-Host "[skip] group member already present: $Member in $Group"
        return
    }
    if ($PSCmdlet.ShouldProcess($Group, "Add $Member")) {
        Add-ADGroupMember -Identity $Group -Members $Member -Credential $AdminCredential -Server $Domain
        Write-Host "[ok] added $Member to $Group"
    }
}

function Save-SorpNtfsSnapshot {
    param(
        [string]$Path,
        [string]$Slug
    )
    $aclFile = Join-Path $SnapshotsDir "ntfs-$Slug.acl"
    $xmlFile = Join-Path $SnapshotsDir "ntfs-$Slug.acl.xml"
    & icacls $Path /save $aclFile /t /c | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls /save failed for $Path (exit $LASTEXITCODE)"
    }
    Get-Acl -LiteralPath $Path | Export-Clixml -Path $xmlFile
}

function Save-SorpShareSnapshot {
    param([string]$Share)
    $csvFile = Join-Path $SnapshotsDir "share-$Share.csv"
    $xmlFile = Join-Path $SnapshotsDir "share-$Share.xml"
    Get-SmbShareAccess -Name $Share | Export-Csv -Path $csvFile -NoTypeInformation -Encoding UTF8
    Get-SmbShare -Name $Share | Export-Clixml -Path $xmlFile
}

function Save-SorpGroupSnapshot {
    param([string]$Group)
    $csvFile = Join-Path $SnapshotsDir "ad-$Group.csv"
    Get-ADGroupMember -Identity $Group -Credential $AdminCredential -Server $Domain |
        Select-Object SamAccountName, Name, ObjectGUID |
        Export-Csv -Path $csvFile -NoTypeInformation -Encoding UTF8
}

$script:SorpFailures = New-Object System.Collections.Generic.List[string]

function Invoke-SorpOperation {
    param(
        [string]$Finding,
        [scriptblock]$Action
    )
    try {
        & $Action
    } catch {
        $message = "$Finding failed: $($_.Exception.Message)"
        Write-Host "[error] $message"
        $script:SorpFailures.Add($message) | Out-Null
    }
}
'''

PS_SNAPSHOT_CAPTURE = r'''
$snapshotMarker = Join-Path $SnapshotsDir 'snapshot.json'
if ((Test-Path -LiteralPath $snapshotMarker) -and -not $ForceSnapshot) {
    Write-Host "[skip] pre-change snapshot already exists: $SnapshotsDir"
} else {
    New-Item -ItemType Directory -Force -Path $SnapshotsDir | Out-Null
    Write-Host "[snapshot] capturing pre-change state into $SnapshotsDir"
    Save-SorpNtfsSnapshot -Path 'C:\Shares\HR' -Slug 'hr_shared'
    Save-SorpNtfsSnapshot -Path 'C:\Shares\Finance' -Slug 'finance_shared'
    Save-SorpNtfsSnapshot -Path 'C:\Shares\Sales' -Slug 'sales_shared'
    Save-SorpNtfsSnapshot -Path 'C:\Shares\Sales\Q4' -Slug 'sales_q4'
    Save-SorpNtfsSnapshot -Path 'C:\Shares\IT' -Slug 'it_admin'
    Save-SorpNtfsSnapshot -Path 'C:\Shares\Public' -Slug 'public'
    Save-SorpShareSnapshot -Share 'HR_Shared'
    Save-SorpShareSnapshot -Share 'Finance_Shared'
    Save-SorpShareSnapshot -Share 'Sales_Shared'
    Save-SorpShareSnapshot -Share 'IT_Admin'
    Save-SorpShareSnapshot -Share 'Public'
    Save-SorpGroupSnapshot -Group 'DL_HR_Managers'
    Save-SorpGroupSnapshot -Group 'GG_Sales_Staff'
    Save-SorpGroupSnapshot -Group 'GG_IT_Admins'
    $snapshotMeta = [ordered]@{
        schema_version = '1.0'
        host = $env:COMPUTERNAME
        user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        captured_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        paths = @('C:\Shares\HR','C:\Shares\Finance','C:\Shares\Sales','C:\Shares\Sales\Q4','C:\Shares\IT','C:\Shares\Public')
        shares = @('HR_Shared','Finance_Shared','Sales_Shared','IT_Admin','Public')
        groups = @('DL_HR_Managers','GG_Sales_Staff','GG_IT_Admins')
    }
    $snapshotMeta | ConvertTo-Json -Depth 5 | Set-Content -Path $snapshotMarker -Encoding UTF8
    Write-Host "[snapshot] complete"
}
'''

PS_ROLLBACK_HELPERS = r'''
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-SorpShortName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
    if ($Name -match '\\') { return ($Name -split '\\')[-1] }
    return $Name
}

function Get-SorpAdminCredential {
    param(
        [string]$User = 'CORP\it.admin',
        [SecureString]$Password
    )
    if (-not $Password) {
        $plain = $env:SORP_CRED_IT_ADMIN_PASSWORD
        if ($plain) {
            $Password = ConvertTo-SecureString $plain -AsPlainText -Force
        } else {
            $Password = Read-Host -AsSecureString "Enter password for $User"
        }
    }
    return New-Object System.Management.Automation.PSCredential($User, $Password)
}

function Get-SorpDomainName {
    if ($env:USERDNSDOMAIN) { return $env:USERDNSDOMAIN.ToLowerInvariant() }
    return 'corp.local'
}

function Restore-SorpNtfsSnapshot {
    param(
        [string]$Path,
        [string]$Slug
    )
    $aclFile = Join-Path $SnapshotsDir "ntfs-$Slug.acl"
    $xmlFile = Join-Path $SnapshotsDir "ntfs-$Slug.acl.xml"
    $restored = $false
    if (Test-Path -LiteralPath $aclFile) {
        & icacls $Path /restore $aclFile /c | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "[ok] restored recursive NTFS ACL from $aclFile"
            $restored = $true
        } else {
            Write-Warning "icacls /restore failed for $Path (exit $LASTEXITCODE); using Set-Acl XML snapshot"
        }
    }
    if (Test-Path -LiteralPath $xmlFile) {
        $acl = Import-Clixml -Path $xmlFile
        Set-Acl -LiteralPath $Path -AclObject $acl
        Write-Host "[ok] restored NTFS ACL from $xmlFile"
        $restored = $true
    }
    if (-not $restored) {
        throw "No NTFS snapshot found for $Path in $SnapshotsDir"
    }
}

function Test-SorpNtfsContainsSid {
    param(
        [string]$Path,
        [string]$Sid
    )
    $acl = Get-Acl -LiteralPath $Path
    foreach ($rule in $acl.Access) {
        try {
            $ruleSid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        } catch {
            $ruleSid = $rule.IdentityReference.Value
        }
        if ($ruleSid -ieq $Sid) { return $true }
    }
    return $false
}

function Restore-SorpShareSnapshot {
    param([string]$Share)
    $csvFile = Join-Path $SnapshotsDir "share-$Share.csv"
    if (-not (Test-Path -LiteralPath $csvFile)) {
        throw "No share snapshot found for $Share in $SnapshotsDir"
    }
    foreach ($entry in @(Get-SmbShareAccess -Name $Share)) {
        Revoke-SmbShareAccess -Name $Share -AccountName $entry.AccountName -Force | Out-Null
    }
    Import-Csv -Path $csvFile | ForEach-Object {
        Grant-SmbShareAccess -Name $Share -AccountName $_.AccountName -AccessRight $_.AccessRight -Force | Out-Null
    }
    Write-Host "[ok] restored share ACL for $Share from $csvFile"
}

function Restore-SorpGroupSnapshot {
    param([string]$Group)
    $csvFile = Join-Path $SnapshotsDir "ad-$Group.csv"
    if (-not (Test-Path -LiteralPath $csvFile)) {
        throw "No AD group snapshot found for $Group in $SnapshotsDir"
    }
    $snapshot = @(Import-Csv -Path $csvFile)
    $snapNames = @($snapshot | ForEach-Object {
        if ($_.SamAccountName) { $_.SamAccountName } else { $_.Name }
    })
    $current = @(Get-ADGroupMember -Identity $Group -Credential $AdminCredential -Server $Domain -ErrorAction Stop)
    $currentNames = @($current | ForEach-Object {
        if ($_.SamAccountName) { $_.SamAccountName } else { $_.Name }
    })
    foreach ($name in $snapNames) {
        if ($currentNames -notcontains $name) {
            Add-ADGroupMember -Identity $Group -Members $name -Credential $AdminCredential -Server $Domain
            Write-Host "[ok] restored member $name to $Group"
        }
    }
    foreach ($name in $currentNames) {
        if ($snapNames -notcontains $name) {
            Remove-ADGroupMember -Identity $Group -Members $name -Credential $AdminCredential -Server $Domain -Confirm:$false
            Write-Host "[ok] removed extra member $name from $Group"
        }
    }
}
'''

PS_VERIFY_BLOCK = r'''
function Test-SorpRemediationState {
    $problems = New-Object System.Collections.Generic.List[string]
    if (Test-SorpNtfsAce -Path 'C:\Shares\Finance' -Identity '' -Sid 'S-1-5-11') {
        $problems.Add('Finance NTFS still has Authenticated Users')
    }
    if (Test-SorpNtfsAce -Path 'C:\Shares\Sales\Q4' -Identity 'CORP\GG_Sales_EMEA' -Sid '') {
        $problems.Add('Q4 NTFS still has GG_Sales_EMEA')
    }
    if (Test-SorpNtfsAce -Path 'C:\Shares\IT' -Identity '' -Sid 'S-1-5-21-1664528473-1905383713-4079965525-1116') {
        $problems.Add('IT_Admin NTFS still has the orphan SID ACE')
    }
    if (Test-SorpNtfsAce -Path 'C:\Shares\Public' -Identity 'Everyone' -Sid '') {
        $problems.Add('Public NTFS still has Everyone')
    }
    foreach ($share in @('HR_Shared','Public','Sales_Shared','IT_Admin')) {
        foreach ($account in @('Everyone','Authenticated Users')) {
            $short = Get-SorpShortName $account
            $hit = @(Get-SmbShareAccess -Name $share | Where-Object {
                (Get-SorpShortName $_.AccountName) -ieq $short
            })
            if ($hit.Count -gt 0) {
                $problems.Add("share $share still grants $account")
            }
        }
    }
    if (Test-SorpGroupMember -Group 'GG_IT_Admins' -Member 'consultant') {
        $problems.Add('consultant is still in GG_IT_Admins')
    }
    if (Test-SorpGroupMember -Group 'DL_HR_Managers' -Member 'GG_Sales_Staff') {
        $problems.Add('GG_Sales_Staff is still in DL_HR_Managers')
    }
    if (Test-SorpGroupMember -Group 'GG_Sales_Staff' -Member 'hr.user') {
        $problems.Add('hr.user is still in GG_Sales_Staff')
    }
    if ($problems.Count -gt 0) {
        $problems | ForEach-Object { Write-Host "[warn] $_" }
        return $false
    }
    Write-Host '[ok] remediation state verified on this host'
    return $true
}
'''


def _render_remediation_ps1(
    *,
    source_report: str,
    run_id: str,
    findings: Sequence[Mapping[str, Any]],
    pre_step: Mapping[str, Any],
    snapshots_rel: str,
) -> str:
    lines: list[str] = []
    lines.append("#Requires -Version 5.1")
    lines.append("<#")
    lines.append(".SYNOPSIS")
    lines.append("  SORP Phase 7 remediation for fs01 (operator-applied).")
    lines.append(".DESCRIPTION")
    lines.append(f"  Generated deterministically from {source_report} (run {run_id}).")
    lines.append("  Run locally on fs01 as Administrator with RSAT ActiveDirectory")
    lines.append("  PowerShell. No remote execution is performed by SORP.")
    lines.append("  The password is read from $env:SORP_CRED_IT_ADMIN_PASSWORD or")
    lines.append("  prompted with Read-Host -AsSecureString; no secret is embedded.")
    lines.append(".PARAMETER WhatIf")
    lines.append("  Preview changes without writing them.")
    lines.append(".PARAMETER ContinueOnError")
    lines.append("  Attempt every finding even if one fails, and do not throw an")
    lines.append("  aggregate error at the end (for operator retry after partial failure).")
    lines.append(".EXAMPLE")
    lines.append("  .\\remediation.ps1 -WhatIf")
    lines.append("  .\\remediation.ps1")
    lines.append("  .\\remediation.ps1 -ContinueOnError")
    lines.append("#>")
    lines.append("[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]")
    lines.append("param(")
    lines.append("    [string]$AdminUser = 'CORP\\it.admin',")
    lines.append("    [SecureString]$AdminPassword,")
    lines.append(
        "    [string]$SnapshotsDir = (Join-Path $PSScriptRoot "
        + _ps_quote(snapshots_rel)
        + "),"
    )
    lines.append("    [switch]$SkipSnapshot,")
    lines.append("    [switch]$ForceSnapshot,")
    lines.append("    [switch]$SkipVerify,")
    lines.append("    [switch]$ContinueOnError")
    lines.append(")")
    lines.append("")
    lines.append(PS_COMMON_HELPERS.strip())
    lines.append("")
    lines.append("$AdminCredential = Get-SorpAdminCredential -User $AdminUser -Password $AdminPassword")
    lines.append("$Domain = Get-SorpDomainName")
    lines.append("")
    lines.append("if ($env:COMPUTERNAME -and ($env:COMPUTERNAME -ine 'FS01')) {")
    lines.append("    Write-Warning \"This script targets fs01; current host is $env:COMPUTERNAME.\"")
    lines.append("}")
    lines.append("")
    if pre_step.get("pre_step_note"):
        lines.append("# " + str(pre_step["pre_step_note"]))
    lines.append("Write-Host '[preflight] checking MC-06 rebuild pre-step state'")
    lines.append("try {")
    lines.append("    $mc06Nested = Test-SorpGroupMember -Group 'DL_HR_Managers' -Member 'GG_Sales_Staff'")
    lines.append("    if (-not $mc06Nested) {")
    lines.append("        Write-Warning 'MC-06 rebuild pre-step not detected (GG_Sales_Staff not in DL_HR_Managers); run remediate-mc06-rebuild.ps1 before the before-pass if MC-06 is in scope.'")
    lines.append("    }")
    lines.append("} catch {")
    lines.append("    $preflightMessage = \"preflight MC-06 check failed: $($_.Exception.Message)\"")
    lines.append("    Write-Host \"[error] $preflightMessage\"")
    lines.append("    $script:SorpFailures.Add($preflightMessage) | Out-Null")
    lines.append("}")
    lines.append("")
    lines.append("# ---- Pre-change snapshots (rollback source) -------------------------------")
    lines.append("if (-not $SkipSnapshot) {")
    lines.append(PS_SNAPSHOT_CAPTURE.strip())
    lines.append("} else {")
    lines.append("    Write-Host '[skip] snapshot capture disabled by -SkipSnapshot'")
    lines.append("}")
    lines.append("")
    lines.append("# ---- Remediation steps ---------------------------------------------------")
    for finding in findings:
        mc = finding["mc"]
        lines.append("")
        heading = f"=== {mc}: {finding['summary']} ==="
        lines.append(f"Write-Host {_ps_quote(heading)}")
        if finding.get("note"):
            lines.append(f"# Note: {finding['note']}")
        if any(op["kind"] == "ntfs_remove" for op in finding["operations"]):
            lines.append(
                "# ACE removal: Get-Acl + SecurityIdentifier comparison + "
                "RemoveAccessRule + Set-Acl (orphan-SID safe; no icacls name lookup)."
            )
        for op in finding["operations"]:
            lines.append(
                "Invoke-SorpOperation -Finding "
                + _ps_quote(mc)
                + " -Action { "
                + _script_call(op)
                + " }"
            )
    lines.append("")
    lines.append("Write-Host '=== MC-06: post-rebuild remediation ==='")
    post = pre_step["post_rebuild_remediation"]
    if post.get("note"):
        lines.append(f"# Note: {post['note']}")
    for op in post["operations"]:
        lines.append(
            "Invoke-SorpOperation -Finding 'MC-06' -Action { "
            + _script_call(op)
            + " }"
        )
    lines.append("")
    lines.append("# ---- Post-apply state check ----------------------------------------------")
    lines.append(PS_VERIFY_BLOCK.strip())
    lines.append("if (-not $SkipVerify) {")
    lines.append("    try {")
    lines.append("        if (-not (Test-SorpRemediationState)) {")
    lines.append("            $script:SorpFailures.Add('Post-apply verification found residual remediation items.') | Out-Null")
    lines.append("        }")
    lines.append("    } catch {")
    lines.append("        $verifyMessage = \"post-apply verification failed: $($_.Exception.Message)\"")
    lines.append("        Write-Host \"[error] $verifyMessage\"")
    lines.append("        $script:SorpFailures.Add($verifyMessage) | Out-Null")
    lines.append("    }")
    lines.append("} else {")
    lines.append("    Write-Host '[skip] post-apply check disabled by -SkipVerify'")
    lines.append("}")
    lines.append("")
    lines.append("if ($script:SorpFailures.Count -gt 0) {")
    lines.append("    $failureSummary = $script:SorpFailures -join '; '")
    lines.append("    if ($ContinueOnError) {")
    lines.append("        Write-Warning \"[warn] $($script:SorpFailures.Count) remediation operation(s) failed; -ContinueOnError set, not throwing. Review failures and re-run.\"")
    lines.append("    } else {")
    lines.append("        throw \"Remediation completed with $($script:SorpFailures.Count) failure(s): $failureSummary\"")
    lines.append("    }")
    lines.append("} else {")
    lines.append("    Write-Host '[done] remediation apply complete (idempotent).'")
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


def _render_rollback_ps1(
    *,
    source_report: str,
    run_id: str,
    snapshots_rel: str,
    pre_rebuild_rel: str,
) -> str:
    lines: list[str] = []
    lines.append("#Requires -Version 5.1")
    lines.append("<#")
    lines.append(".SYNOPSIS")
    lines.append("  Roll back SORP Phase 7 remediation from pre-change snapshots.")
    lines.append(".DESCRIPTION")
    lines.append(f"  Generated from {source_report} (run {run_id}).")
    lines.append("  Restores NTFS ACLs, SMB share ACLs and AD group memberships from the")
    lines.append("  snapshots written by remediation.ps1. Use -IncludeRebuild to undo the")
    lines.append("  MC-06 rebuild as well, restoring the original pre-rebuild state captured")
    lines.append("  by remediate-mc06-rebuild.ps1 (snapshots/pre-rebuild/).")
    lines.append("#>")
    lines.append("[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]")
    lines.append("param(")
    lines.append("    [string]$AdminUser = 'CORP\\it.admin',")
    lines.append("    [SecureString]$AdminPassword,")
    lines.append(
        "    [string]$SnapshotsDir = (Join-Path $PSScriptRoot "
        + _ps_quote(snapshots_rel)
        + "),"
    )
    lines.append("    [switch]$IncludeRebuild")
    lines.append(")")
    lines.append("")
    lines.append(PS_ROLLBACK_HELPERS.strip())
    lines.append("")
    lines.append("$AdminCredential = Get-SorpAdminCredential -User $AdminUser -Password $AdminPassword")
    lines.append("$Domain = Get-SorpDomainName")
    lines.append("")
    lines.append(
        "$PreDir = if ($SnapshotsDir) { $SnapshotsDir } else { Join-Path $PSScriptRoot "
        + _ps_quote(snapshots_rel)
        + " }"
    )
    lines.append(
        "$RebuildDir = Join-Path $PSScriptRoot " + _ps_quote(pre_rebuild_rel)
    )
    lines.append("$havePre = Test-Path -LiteralPath (Join-Path $PreDir 'snapshot.json')")
    lines.append("$haveRebuild = Test-Path -LiteralPath (Join-Path $RebuildDir 'snapshot.json')")
    lines.append("")
    lines.append("if ($IncludeRebuild -and -not $haveRebuild) {")
    lines.append(
        "    throw \"No pre-rebuild snapshot.json in $RebuildDir; run remediate-mc06-rebuild.ps1 first.\""
    )
    lines.append("}")
    lines.append("if (-not $IncludeRebuild -and -not $havePre) {")
    lines.append(
        "    throw \"No snapshot.json in $PreDir; run remediation.ps1 first.\""
    )
    lines.append("}")
    lines.append("")
    lines.append("if ($havePre) {")
    lines.append("    $SnapshotsDir = $PreDir")
    lines.append("    Write-Host \"[rollback] restoring post-rebuild/pre-remediation snapshots from $PreDir\"")
    lines.append("    Restore-SorpNtfsSnapshot -Path 'C:\\Shares\\HR' -Slug 'hr_shared'")
    lines.append("    Restore-SorpNtfsSnapshot -Path 'C:\\Shares\\Finance' -Slug 'finance_shared'")
    lines.append("    Restore-SorpNtfsSnapshot -Path 'C:\\Shares\\Sales' -Slug 'sales_shared'")
    lines.append("    Restore-SorpNtfsSnapshot -Path 'C:\\Shares\\Sales\\Q4' -Slug 'sales_q4'")
    lines.append("    Restore-SorpNtfsSnapshot -Path 'C:\\Shares\\IT' -Slug 'it_admin'")
    lines.append("    Restore-SorpNtfsSnapshot -Path 'C:\\Shares\\Public' -Slug 'public'")
    lines.append("    Restore-SorpShareSnapshot -Share 'HR_Shared'")
    lines.append("    Restore-SorpShareSnapshot -Share 'Finance_Shared'")
    lines.append("    Restore-SorpShareSnapshot -Share 'Sales_Shared'")
    lines.append("    Restore-SorpShareSnapshot -Share 'IT_Admin'")
    lines.append("    Restore-SorpShareSnapshot -Share 'Public'")
    lines.append("    Restore-SorpGroupSnapshot -Group 'DL_HR_Managers'")
    lines.append("    Restore-SorpGroupSnapshot -Group 'GG_Sales_Staff'")
    lines.append("    Restore-SorpGroupSnapshot -Group 'GG_IT_Admins'")
    lines.append("    Write-Host '[verify] icacls C:\\Shares\\Finance'")
    lines.append("    & icacls 'C:\\Shares\\Finance'")
    lines.append("    if (Test-SorpNtfsContainsSid -Path 'C:\\Shares\\Finance' -Sid 'S-1-5-11') {")
    lines.append("        Write-Host '[ok] verified Authenticated Users (S-1-5-11) ACE restored on C:\\Shares\\Finance'")
    lines.append("    } else {")
    lines.append("        Write-Warning 'Authenticated Users (S-1-5-11) ACE not found on C:\\Shares\\Finance after rollback; inspect icacls output'")
    lines.append("    }")
    lines.append("}")
    lines.append("if ($IncludeRebuild) {")
    lines.append("    $SnapshotsDir = $RebuildDir")
    lines.append("    Write-Host \"[rollback] restoring pre-rebuild snapshots from $RebuildDir\"")
    lines.append("    Restore-SorpNtfsSnapshot -Path 'C:\\Shares\\HR' -Slug 'hr_shared'")
    lines.append("    Restore-SorpShareSnapshot -Share 'HR_Shared'")
    lines.append("    Restore-SorpGroupSnapshot -Group 'DL_HR_Managers'")
    lines.append("    Restore-SorpGroupSnapshot -Group 'GG_Sales_Staff'")
    lines.append("}")
    lines.append("")
    lines.append("Write-Host '[done] rollback restored from snapshots.'")
    lines.append("")
    return "\n".join(lines)


def _render_advisory_sh(source_report: str, run_id: str) -> str:
    return f"""#!/usr/bin/env bash
# {ADVISORY_BASH_LABEL}
# Generated deterministically from {source_report} (run {run_id}).
#
# SORP Phase 7 does not emit executable Linux remediation because there is no
# confirmed lnx01 finding: Samba/CUPS calibration is deferred (A48), and
# printer queue ACLs are unavailable (A39). This file is a copy/paste template
# for an operator only. Do NOT run it against lnx01 or mfp01 as an automatic
# apply step; it performs no changes.
set -euo pipefail

cat <<'SORP_ADVISORY'
{ADVISORY_BASH_LABEL}

No confirmed lnx01 finding exists (A48 deferred). The commands below are
advisory intent only; review and apply manually if a future confirmed finding
requires them. SORP never applies them.

--- lnx01 / Samba intended state (MC-12..MC-15, not confirmed) ---
# [sales_drop] in /etc/samba/smb.conf
#   valid users = @sales, @it
#   force group = sales
#   create mask = 0660
#   directory mask = 2770
# [finance_archive]
#   guest ok = no
#   valid users = @finance, @it
# [public]
#   guest ok = no
#   map to guest = never
#   valid users = @staff, @it
#   read only = yes
# POSIX examples (review ownership first):
#   chown root:finance /srv/samba/finance_archive && chmod 0770 /srv/samba/finance_archive
#   chown root:sales /srv/samba/sales_drop && chmod 2770 /srv/samba/sales_drop
#   chown root:staff /srv/samba/public && chmod 0755 /srv/samba/public
# CUPS (PRN-CUPS-01):
#   AuthType Default
#   Require user @sales @it

--- fs01 printer queue (MC-10, evidence gap — no confirmed finding) ---
# Printer ACL commands are intentionally NOT generated: MC-10/MC-11 are not
# confirmed findings (A39/A48). Do not apply printer ACL changes from this file.
SORP_ADVISORY

echo "advisory template only — no changes applied"
"""


def _render_rollback_sh(source_report: str, run_id: str) -> str:
    return f"""#!/usr/bin/env bash
# SORP Phase 7 advisory rollback — {ADVISORY_BASH_LABEL}
# Generated deterministically from {source_report} (run {run_id}).
#
# No Linux remediation was generated, so there is nothing SORP-applied to roll
# back. If an operator manually applied the advisory template, restore from a
# pre-change snapshot directory passed as the first argument. This script never
# touches lnx01 or mfp01 on its own.
set -euo pipefail

SNAPSHOT_DIR="${{1:-snapshots/pre}}"
echo "{ADVISORY_BASH_LABEL}"
echo "No executable Linux remediation was generated; no rollback actions taken."
if [ -d "$SNAPSHOT_DIR" ]; then
  echo "Snapshot directory present: $SNAPSHOT_DIR"
  echo "If manual changes were made, restore Samba/CUPS files from that snapshot"
  echo "with your normal configuration-management procedure."
else
  echo "No snapshot directory at $SNAPSHOT_DIR; nothing to restore."
fi
"""


# ---------------------------------------------------------------------------
# Snapshot plan/metadata emitted into snapshots/pre/
# ---------------------------------------------------------------------------


def _rebuild_snapshot_plan() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "kind": "pre-rebuild",
        "description": (
            "Populated on fs01 by remediate-mc06-rebuild.ps1 before the MC-06 "
            "rebuild pre-step; remediation-rollback.ps1 -IncludeRebuild restores "
            "from these files."
        ),
        "files": {
            "ntfs": [
                "ntfs-hr_shared.acl",
                "ntfs-hr_shared.acl.xml",
            ],
            "shares": [
                "share-HR_Shared.csv",
                "share-HR_Shared.xml",
            ],
            "ad_groups": [
                "ad-DL_HR_Managers.csv",
                "ad-GG_Sales_Staff.csv",
            ],
            "marker": "snapshot.json",
        },
        "paths": ["C:\\Shares\\HR"],
        "shares": ["HR_Shared"],
        "groups": ["DL_HR_Managers", "GG_Sales_Staff"],
    }


def _snapshot_plan() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "description": (
            "Populated on fs01 by remediation.ps1 before the first change; "
            "remediation-rollback.ps1 restores from these files."
        ),
        "files": {
            "ntfs": [
                "ntfs-hr_shared.acl",
                "ntfs-hr_shared.acl.xml",
                "ntfs-finance_shared.acl",
                "ntfs-finance_shared.acl.xml",
                "ntfs-sales_shared.acl",
                "ntfs-sales_shared.acl.xml",
                "ntfs-sales_q4.acl",
                "ntfs-sales_q4.acl.xml",
                "ntfs-it_admin.acl",
                "ntfs-it_admin.acl.xml",
                "ntfs-public.acl",
                "ntfs-public.acl.xml",
            ],
            "shares": [
                "share-HR_Shared.csv",
                "share-HR_Shared.xml",
                "share-Finance_Shared.csv",
                "share-Finance_Shared.xml",
                "share-Sales_Shared.csv",
                "share-Sales_Shared.xml",
                "share-IT_Admin.csv",
                "share-IT_Admin.xml",
                "share-Public.csv",
                "share-Public.xml",
            ],
            "ad_groups": [
                "ad-DL_HR_Managers.csv",
                "ad-GG_Sales_Staff.csv",
                "ad-GG_IT_Admins.csv",
            ],
            "marker": "snapshot.json",
        },
        "paths": [
            "C:\\Shares\\HR",
            "C:\\Shares\\Finance",
            "C:\\Shares\\Sales",
            "C:\\Shares\\Sales\\Q4",
            "C:\\Shares\\IT",
            "C:\\Shares\\Public",
        ],
        "shares": ["HR_Shared", "Finance_Shared", "Sales_Shared", "IT_Admin", "Public"],
        "groups": ["DL_HR_Managers", "GG_Sales_Staff", "GG_IT_Admins"],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def build_plan(
    *,
    report: Mapping[str, Any],
    policy: Mapping[str, Any],
    source_report: str = "",
    artifact_sids: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Build the deterministic remediation plan (no files written)."""
    artifact_sids = dict(artifact_sids or {})
    recipes = _build_recipes(policy, report, artifact_sids)
    findings = _confirmed_findings(report, policy, recipes)
    pre_step = _mc06_pre_step(policy, recipes)
    not_generated = _not_generated_entries()
    run_id = str(report.get("run_id") or "")
    generated_mcs = sorted({f["mc"] for f in findings} | {"MC-06"})
    return {
        "schema_version": REMEDIATE_SCHEMA_VERSION,
        "phase": PHASE,
        "source": {
            "report": source_report,
            "run_id": run_id,
            "lab_id": str(report.get("lab_id") or policy.get("lab_id") or ""),
            "report_generated_at": str(report.get("generated_at") or ""),
            "phase6_remediation_label": str(
                (report.get("remediation_policy") or {}).get("label") or ""
            ),
            "artifact_sids": dict(sorted(artifact_sids.items())),
        },
        "target": {
            "host_id": "fs01",
            "hostname": "fs01.corp.local",
            "domain": "corp.local",
            "transport": "operator-local (RSAT ActiveDirectory + icacls/SmbShare)",
            "remote_execution": False,
            "apply_flag": False,
        },
        "findings": findings,
        "pre_step": pre_step,
        "not_generated": not_generated,
        "counts": {
            "confirmed_findings": len(findings),
            "generated_mcs": generated_mcs,
            "generated_count": len(generated_mcs),
            "pre_step_mc": "MC-06",
            "not_generated": len(not_generated),
            "evaluable_after_rebuild": len(EVALUABLE_AFTER_REBUILD),
            "expected_findings_after_remediation": 0,
            "total_catalog_entries": len(generated_mcs) + len(not_generated),
        },
        "verification": {
            "success_definition": (
                "0 findings across all evaluable catalog entries after the MC-06 "
                "rebuild pre-step (0/8), not 0/7."
            ),
            "evaluable_entries": list(EVALUABLE_AFTER_REBUILD),
            "expected_after": {"line_a_count": 0, "line_b_count": 0, "findings": 0},
            "idempotency": (
                "Applying remediation.ps1 twice must leave the second apply clean "
                "and the after/idempotent verify passes at 0 findings."
            ),
            "diff_command": (
                "python main.py remediate diff --before-run runs/<p7>-before "
                "--after-run runs/<p7>-after --idempotent-run runs/<p7>-idempotent"
            ),
        },
    }


def generate_remediation(
    *,
    report_path: str | Path | None = None,
    report: Mapping[str, Any] | None = None,
    policy_path: str | Path | None = None,
    policy: Mapping[str, Any] | None = None,
    out_dir: str | Path,
    mc06_script_path: str | Path | None = None,
) -> dict[str, Any]:
    """Generate the remediation bundle into ``out_dir``.

    Returns the manifest written to ``manifest.json`` (the deterministic plan
    is in ``remediation.json``).
    """
    if report is None:
        if report_path is None:
            raise RemediateError("either report_path or report is required")
        report = load_report(report_path)
    if policy is None:
        if policy_path is None:
            raise RemediateError("either policy_path or policy is required")
        policy = load_policy(policy_path)

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    snapshots_pre = out / "snapshots" / "pre"
    snapshots_pre.mkdir(parents=True, exist_ok=True)
    snapshots_rebuild = out / "snapshots" / "pre-rebuild"
    snapshots_rebuild.mkdir(parents=True, exist_ok=True)

    source_report = str(report_path) if report_path is not None else ""
    run_id = str(report.get("run_id") or "")
    artifact_sids = _artifact_sid_index(report_path)
    recipes = _build_recipes(policy, report, artifact_sids)
    findings = _confirmed_findings(report, policy, recipes)
    pre_step = _mc06_pre_step(policy, recipes)
    pre_step["pre_step_note"] = (
        "MC-06 is a pre-step: run remediate-mc06-rebuild.ps1 before the before-pass."
    )

    remediation_ps1 = _render_remediation_ps1(
        source_report=source_report,
        run_id=run_id,
        findings=findings,
        pre_step=pre_step,
        snapshots_rel="snapshots\\pre",
    )
    rollback_ps1 = _render_rollback_ps1(
        source_report=source_report,
        run_id=run_id,
        snapshots_rel="snapshots\\pre",
        pre_rebuild_rel="snapshots\\pre-rebuild",
    )
    advisory_sh = _render_advisory_sh(source_report, run_id)
    rollback_sh = _render_rollback_sh(source_report, run_id)

    mc06_source = (
        Path(mc06_script_path)
        if mc06_script_path is not None
        else _repo_root() / "scripts" / REBUILD_SCRIPT_NAME
    )
    if not mc06_source.exists():
        raise RemediateError(f"MC-06 rebuild script not found: {mc06_source}")
    mc06_ps1 = mc06_source.read_text(encoding="utf-8")

    files = {
        "remediation.ps1": remediation_ps1,
        "remediation-rollback.ps1": rollback_ps1,
        "remediation.sh": advisory_sh,
        "remediation-rollback.sh": rollback_sh,
        REBUILD_SCRIPT_NAME: mc06_ps1,
    }
    for name, text in files.items():
        (out / name).write_text(text, encoding="utf-8")

    (snapshots_pre / "README.md").write_text(
        "# Pre-change snapshots\n\n"
        "This directory is populated on fs01 by `remediation.ps1` before the first\n"
        "change. `remediation-rollback.ps1` restores NTFS ACLs, SMB share ACLs and\n"
        "AD group memberships from these files. `snapshot-plan.json` lists the\n"
        "expected files.\n",
        encoding="utf-8",
    )
    (snapshots_pre / "snapshot-plan.json").write_text(
        dumps_deterministic(_snapshot_plan()), encoding="utf-8"
    )
    (snapshots_rebuild / "README.md").write_text(
        "# Pre-rebuild snapshots\n\n"
        "Populated on fs01 by `remediate-mc06-rebuild.ps1` before the MC-06 rebuild\n"
        "pre-step. `remediation-rollback.ps1 -IncludeRebuild` restores the original\n"
        "pre-rebuild state from these files.\n",
        encoding="utf-8",
    )
    (snapshots_rebuild / "snapshot-plan.json").write_text(
        dumps_deterministic(_rebuild_snapshot_plan()), encoding="utf-8"
    )

    plan = build_plan(
        report=report,
        policy=policy,
        source_report=source_report,
        artifact_sids=artifact_sids,
    )
    plan["scripts"] = {
        name: {"path": name, "sha256": _sha256(text)}
        for name, text in sorted(files.items())
    }
    plan["snapshots"] = {
        "pre": "snapshots/pre",
        "pre_rebuild": "snapshots/pre-rebuild",
        "plan": "snapshots/pre/snapshot-plan.json",
        "rebuild_plan": "snapshots/pre-rebuild/snapshot-plan.json",
        "rollback_ps1": "remediation-rollback.ps1",
        "rollback_sh": "remediation-rollback.sh",
    }
    (out / "remediation.json").write_text(dumps_deterministic(plan), encoding="utf-8")

    orchestration_id = out.parent.name if out.name == "remediate" else run_id
    manifest = {
        "schema_version": REMEDIATE_SCHEMA_VERSION,
        "phase": PHASE,
        "orchestration_id": orchestration_id,
        "source_report": source_report,
        "target": plan["target"],
        "scripts": plan["scripts"],
        "commands": {
            "findings": {f["mc"]: f["commands"] for f in findings},
            "mc06_rebuild": pre_step["rebuild_commands"],
            "mc06_remediation": pre_step["post_rebuild_remediation"]["commands"],
        },
        "passes": {},
        "counts": plan["counts"],
        "snapshots": plan["snapshots"],
        "rollback": {
            "powershell": "remediation-rollback.ps1",
            "bash": "remediation-rollback.sh",
        },
    }
    (out / "manifest.json").write_text(dumps_deterministic(manifest), encoding="utf-8")
    return manifest
