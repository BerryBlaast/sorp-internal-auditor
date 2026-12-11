"""Phase 4 verification orchestrator.

For every policy (subject, resource, op) pair the engine:

1. derives ``expected`` from the Phase 3 ``EffectivePermission``;
2. decides whether the pair is verifiable at all (guest, auth gap, A48, evidence
   gap) and records ``not_verifiable`` instead of inventing a deny;
3. otherwise opens an authenticated transport for that subject and runs the safe
   probe, tracking canaries for strict cleanup;
4. writes one :class:`sorp.models.Observation` per op to
   ``verify/observations.jsonl`` plus a derived ``verify/summary.json``.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from sorp.models import Observation
from sorp.runtime import utc_now_iso
from sorp.verify.cleanup import CanaryTracker, canary_name, sandbox_path
from sorp.verify.probes import ProbeOutcome
from sorp.verify.probes.file import probe_delete, probe_list, probe_read, probe_write
from sorp.verify.probes.print import probe_queue_properties
from sorp.verify.transport import SMBTransport, classify_transport_exception

SMB_OPS: tuple[str, ...] = ("list", "read", "write", "delete")
PRINTER_OPS: tuple[str, ...] = ("list", "read", "print", "manage")
OTHER_OPS: tuple[str, ...] = ("list", "read")

_NOT_PROBED_OPS = frozenset({"print", "manage"})
_LNX_HOSTS = frozenset({"lnx01"})


class VerifyError(RuntimeError):
    """Raised when the verification engine receives unusable inputs."""


@dataclass(frozen=True)
class VerifySettings:
    run_id: str
    canary_prefix: str = "sorp-canary"
    sandbox_dir: str = "_sorp_sandbox"
    write_subdir: str = "verify_write_test"
    evidence_dir_template: str = "verify/evidence/{obs_id}"
    observations_file: str = "verify/observations.jsonl"
    summary_file: str = "verify/summary.json"


TransportFactory = Callable[[str, str, Any], SMBTransport]
PropertyReaderFactory = Callable[[str, str, Any], Any]


@dataclass
class VerificationResult:
    observations: list[Observation]
    summary: dict[str, Any]
    observations_path: Path
    summary_path: Path


@dataclass
class VerificationEngine:
    policy: Mapping[str, Any]
    permissions: Iterable[Mapping[str, Any] | Any]
    credentials: Mapping[str, Any] = field(default_factory=dict)
    transport_factory: TransportFactory | None = None
    property_reader_factory: PropertyReaderFactory | None = None
    run_dir: Path = Path(".")
    settings: VerifySettings = field(default_factory=lambda: VerifySettings(run_id="run"))
    share_roots: Mapping[str, str] = field(default_factory=dict)
    clock: Callable[[], str] = utc_now_iso
    observations: list[Observation] = field(default_factory=list)

    # -- setup ---------------------------------------------------------------
    def _resource_map(self) -> dict[str, dict[str, Any]]:
        resources: dict[str, dict[str, Any]] = {}
        for resource in self.policy.get("resources", []) or []:
            if isinstance(resource, Mapping) and resource.get("id"):
                resources[str(resource["id"])] = dict(resource)
        return resources

    def _permission_dict(self, permission: Any) -> dict[str, Any]:
        if isinstance(permission, Mapping):
            return dict(permission)
        to_dict = getattr(permission, "to_dict", None)
        if callable(to_dict):
            return dict(to_dict())
        raise VerifyError("permission entries must be mappings or EffectivePermission")

    # -- helpers -------------------------------------------------------------
    def _obs_id(self, subject: str, resource: str, op: str) -> str:
        material = f"{subject}|{resource}|{op}".encode("utf-8")
        return hashlib.sha256(material).hexdigest()[:16]

    def _evidence_text(self, obs_id: str, text: str) -> str:
        rel_dir = self.settings.evidence_dir_template.format(obs_id=obs_id)
        base = self.run_dir / rel_dir
        base.mkdir(parents=True, exist_ok=True)
        filename = "evidence.txt"
        target = base / filename
        # Never overwrite prior evidence on re-runs (append-only observations.jsonl).
        if target.exists():
            attempt = 2
            while (base / f"evidence-{attempt}.txt").exists():
                attempt += 1
            filename = f"evidence-{attempt}.txt"
            target = base / filename
        target.write_text(text, encoding="utf-8")
        return f"{rel_dir}/{filename}"

    def _add(
        self,
        *,
        subject: str,
        resource: str,
        op: str,
        expected: str,
        observed: str,
        catalog_ids: Iterable[str],
        evidence: str = "",
        error: str | None = None,
        reason: str | None = None,
    ) -> Observation:
        obs_id = self._obs_id(subject, resource, op)
        evidence_path = self._evidence_text(
            obs_id, evidence or f"[{op.upper()}] observed={observed} reason={reason or ''}\n"
        )
        match = None if observed == "not_verifiable" else (observed == expected)
        observation = Observation(
            obs_id=obs_id,
            subject=subject,
            resource=resource,
            op=op,
            expected=expected,
            observed=observed,
            evidence_path=evidence_path,
            timestamp_utc=self.clock(),
            catalog_ids=sorted(str(c) for c in catalog_ids),
            error=error,
            reason=reason,
            match=match,
        )
        self.observations.append(observation)
        return observation

    def _expected_for(self, op: str, permission: Mapping[str, Any]) -> str:
        if permission.get("evidence_insufficient"):
            return "not_verifiable"
        return "allow" if op in set(permission.get("effective_ops") or []) else "deny"

    def _blocked_reason(
        self,
        *,
        subject: str,
        resource: Mapping[str, Any],
        resource_id: str,
        permission: Mapping[str, Any],
        kind: str,
    ) -> str | None:
        if subject == "guest":
            return "policy_only_subject"
        host = str(resource.get("host") or "")
        if host in _LNX_HOSTS or resource_id.split(".", 1)[0] in _LNX_HOSTS:
            return "deferred_a48"
        if permission.get("evidence_insufficient"):
            gap = str(permission.get("evidence_gap") or "")
            return "ambiguous_share" if gap == "ambiguous_share" else "evidence_insufficient"
        if kind not in {"smb_share", "printer"}:
            return "evidence_insufficient"
        if self.credentials.get(subject) is None:
            return "auth_gap"
        return None

    def _relative_subpath(self, resource: Mapping[str, Any]) -> str:
        share = str(resource.get("share") or "")
        full = str(resource.get("path") or "").replace("/", "\\").rstrip("\\")
        root = str(self.share_roots.get(share) or "")
        if not root:
            root = str(self._derived_share_roots().get(share) or "")
        root = root.replace("/", "\\").rstrip("\\")
        full_l = full.lower()
        root_l = root.lower()
        relative = ""
        if root and (full_l == root_l or full_l.startswith(root_l + "\\")):
            relative = full[len(root) :]
        return relative.strip("\\")

    def _canary_path(self, op: str, subject: str, *, subpath: str = "") -> str:
        name = canary_name(
            self.settings.canary_prefix, self.settings.run_id, subject, op
        )
        prefix = f"{subpath}\\{self.settings.sandbox_dir}" if subpath else self.settings.sandbox_dir
        return sandbox_path(prefix, self.settings.write_subdir, name)

    def _read_canary_path(self, resource: Mapping[str, Any]) -> str:
        relative = self._relative_subpath(resource)
        if relative:
            return f"\\{relative}\\read-canary.txt"
        return "\\read-canary.txt"

    def _derived_share_roots(self) -> dict[str, str]:
        """Use the shortest policy path per share as the share root."""
        roots: dict[str, str] = {}
        for resource in self.policy.get("resources", []) or []:
            if not isinstance(resource, Mapping):
                continue
            if str(resource.get("kind") or "smb_share") != "smb_share":
                continue
            share = str(resource.get("share") or "")
            path = str(resource.get("path") or "")
            if share and path and (share not in roots or len(path) < len(roots[share])):
                roots[share] = path
        return roots

    def _outcome_observation(
        self,
        *,
        subject: str,
        resource_id: str,
        op: str,
        expected: str,
        outcome: ProbeOutcome,
        catalog_ids: Iterable[str],
    ) -> Observation:
        return self._add(
            subject=subject,
            resource=resource_id,
            op=op,
            expected=expected,
            observed=outcome.observed,
            catalog_ids=catalog_ids,
            evidence=outcome.evidence,
            error=outcome.error or None,
        )

    def _probe_delete(
        self,
        transport: SMBTransport,
        path: str,
        tracker: CanaryTracker,
        token: bytes,
    ) -> ProbeOutcome:
        written = probe_write(transport, path, token, tracker=tracker)
        if written.observed != "allow":
            return written
        deleted = probe_delete(transport, path)
        if deleted.observed == "allow":
            tracker.forget(path)
        return deleted

    # -- main ----------------------------------------------------------------
    def run(self) -> VerificationResult:
        if self.transport_factory is None:
            raise VerifyError("a transport factory is required to verify SMB resources")
        self.observations = []
        resources = self._resource_map()
        permissions = sorted(
            (self._permission_dict(p) for p in self.permissions),
            key=lambda p: (str(p.get("subject")), str(p.get("resource"))),
        )

        for permission in permissions:
            subject = str(permission.get("subject") or "")
            resource_id = str(permission.get("resource") or "")
            resource = resources.get(resource_id)
            if not subject or not resource_id or resource is None:
                raise VerifyError(
                    f"permission references unknown subject/resource: {permission!r}"
                )
            kind = str(resource.get("kind") or "smb_share")
            ops = (
                SMB_OPS
                if kind == "smb_share"
                else PRINTER_OPS
                if kind == "printer"
                else OTHER_OPS
            )
            catalog_ids = resource.get("catalog_ids") or []
            blocked = self._blocked_reason(
                subject=subject,
                resource=resource,
                resource_id=resource_id,
                permission=permission,
                kind=kind,
            )
            if blocked is not None:
                for op in ops:
                    self._add(
                        subject=subject,
                        resource=resource_id,
                        op=op,
                        expected=self._expected_for(op, permission),
                        observed="not_verifiable",
                        catalog_ids=catalog_ids,
                        reason=blocked,
                    )
                continue

            if kind == "smb_share":
                self._verify_smb(
                    subject=subject,
                    resource=resource,
                    resource_id=resource_id,
                    permission=permission,
                    catalog_ids=catalog_ids,
                )
            else:
                self._verify_printer(
                    subject=subject,
                    resource=resource,
                    resource_id=resource_id,
                    permission=permission,
                    catalog_ids=catalog_ids,
                )

        self._add_anonymous_row(resources, {p.get("resource") for p in permissions})
        return self._write()

    def _verify_smb(
        self,
        *,
        subject: str,
        resource: Mapping[str, Any],
        resource_id: str,
        permission: Mapping[str, Any],
        catalog_ids: Iterable[str],
    ) -> None:
        host = str(resource.get("host") or "")
        share = str(resource.get("share") or "")
        credential = self.credentials.get(subject)
        transport = self.transport_factory(host, share, credential)
        subpath = self._relative_subpath(resource)
        try:
            with CanaryTracker() as tracker:
                try:
                    transport.connect()
                except Exception as exc:  # noqa: BLE001 - login/network failure is evidence
                    kind = classify_transport_exception(exc)
                    message = f"{type(exc).__name__}: {exc}"
                    for op in SMB_OPS:
                        self._add(
                            subject=subject,
                            resource=resource_id,
                            op=op,
                            expected=self._expected_for(op, permission),
                            observed=kind,
                            catalog_ids=catalog_ids,
                            evidence=f"[{op.upper()}] transport failure\n{message}\n",
                            error=message if kind == "error" else None,
                        )
                    return

                for op in SMB_OPS:
                    expected = self._expected_for(op, permission)
                    if op == "list":
                        outcome = probe_list(transport, subpath)
                    elif op == "read":
                        outcome = probe_read(transport, self._read_canary_path(resource))
                    elif op == "write":
                        path = self._canary_path("write", subject, subpath=subpath)
                        outcome = probe_write(
                            transport,
                            path,
                            self._token(subject, resource_id),
                            tracker=tracker,
                        )
                    else:
                        path = self._canary_path("delete", subject, subpath=subpath)
                        outcome = self._probe_delete(
                            transport, path, tracker, self._token(subject, resource_id)
                        )
                    self._outcome_observation(
                        subject=subject,
                        resource_id=resource_id,
                        op=op,
                        expected=expected,
                        outcome=outcome,
                        catalog_ids=catalog_ids,
                    )
        finally:
            transport.close()

    def _verify_printer(
        self,
        *,
        subject: str,
        resource: Mapping[str, Any],
        resource_id: str,
        permission: Mapping[str, Any],
        catalog_ids: Iterable[str],
    ) -> None:
        host = str(resource.get("host") or "")
        queue = str(resource.get("queue") or resource.get("share") or resource.get("id") or "")
        reader = (
            self.property_reader_factory(host, queue, self.credentials.get(subject))
            if self.property_reader_factory is not None
            else None
        )
        cached_outcome: ProbeOutcome | None = None
        for op in PRINTER_OPS:
            expected = self._expected_for(op, permission)
            if op in _NOT_PROBED_OPS:
                self._add(
                    subject=subject,
                    resource=resource_id,
                    op=op,
                    expected=expected,
                    observed="not_verifiable",
                    catalog_ids=catalog_ids,
                    reason="not_probed",
                )
                continue
            if cached_outcome is None:
                cached_outcome = probe_queue_properties(reader, op=op)
                outcome = cached_outcome
            else:
                # Reuse the single RPC queue-property read with the current op label.
                body = cached_outcome.evidence.split("]", 1)[-1] if "]" in cached_outcome.evidence else f" {cached_outcome.evidence}"
                outcome = ProbeOutcome(
                    cached_outcome.observed,
                    f"[{op.upper()}]{body}",
                    error=cached_outcome.error,
                )
            self._outcome_observation(
                subject=subject,
                resource_id=resource_id,
                op=op,
                expected=expected,
                outcome=outcome,
                catalog_ids=catalog_ids,
            )

    def _token(self, subject: str, resource_id: str) -> bytes:
        return f"SORP-CANARY|{self.settings.run_id}|{subject}|{resource_id}".encode("utf-8")

    def _add_anonymous_row(
        self,
        resources: Mapping[str, dict[str, Any]],
        verified_resource_ids: set[Any],
    ) -> None:
        if "lnx01.public" not in verified_resource_ids:
            return
        resource = resources.get("lnx01.public")
        if resource is None:
            return
        catalog_ids = list(resource.get("catalog_ids") or [])
        if "MC-15" not in catalog_ids:
            catalog_ids.append("MC-15")
        self._add(
            subject="anonymous",
            resource="lnx01.public",
            op="read",
            expected="not_verifiable",
            observed="not_verifiable",
            catalog_ids=catalog_ids,
            reason="deferred_a48",
        )

    # -- output --------------------------------------------------------------
    def _write(self) -> VerificationResult:
        ordered = sorted(
            self.observations, key=lambda o: (o.subject, o.resource, o.op, o.obs_id)
        )
        self.observations = ordered

        obs_path = self.run_dir / self.settings.observations_file
        obs_path.parent.mkdir(parents=True, exist_ok=True)
        # BQ5: the canonical file is append-only. A re-run never rewrites or drops
        # a previous observation; the summary below is derived from the whole file.
        with obs_path.open("a", encoding="utf-8") as handle:
            for observation in ordered:
                handle.write(json.dumps(observation.to_dict(), sort_keys=True) + "\n")

        all_rows = [
            json.loads(line)
            for line in obs_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        # Deduplicate by obs_id (latest wins) so summary.json does not double-count
        # when verify is re-run into the same append-only observations.jsonl.
        latest_by_id: dict[str, dict[str, Any]] = {}
        for row in all_rows:
            latest_by_id[str(row.get("obs_id") or "")] = row
        rows = list(latest_by_id.values())
        mismatches = [
            row
            for row in rows
            if row.get("match") is False and row.get("observed") != "error"
        ]
        counts = {
            "observations": len(rows),
            "total_records": len(all_rows),
            "allow": sum(1 for row in rows if row.get("observed") == "allow"),
            "deny": sum(1 for row in rows if row.get("observed") == "deny"),
            "error": sum(1 for row in rows if row.get("observed") == "error"),
            "not_verifiable": sum(
                1 for row in rows if row.get("observed") == "not_verifiable"
            ),
            "match": sum(1 for row in rows if row.get("match") is True),
            "mismatch": len(mismatches),
            "not_probed": sum(1 for row in rows if row.get("reason") == "not_probed"),
        }
        summary = {
            "schema_version": "1.0",
            "phase4_status": "APPROVED-AS-IN-PROGRESS",
            "exit_gate": (
                "A49: calibrate.py must run against real fs01 (+ lnx01 per A48) and "
                "every diff resolved before Phase 4 is complete or Phase 5 starts"
            ),
            "counts": counts,
            "by_reason": {
                reason: sum(1 for row in rows if row.get("reason") == reason)
                for reason in sorted(
                    {str(row.get("reason")) for row in rows if row.get("reason")}
                )
            },
            "mismatches": mismatches,
            "subjects": sorted({str(row.get("subject")) for row in rows}),
            "resources": sorted({str(row.get("resource")) for row in rows}),
        }
        summary_path = self.run_dir / self.settings.summary_file
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        summary_path.write_text(
            json.dumps(summary, sort_keys=True, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return VerificationResult(
            observations=ordered,
            summary=summary,
            observations_path=obs_path,
            summary_path=summary_path,
        )
