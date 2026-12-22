"""Recon Agent: selectable, authorized inventory modules over approved inputs.

The agent never touches the network and never authorizes anything:

* Imports run only as the ``inventory.import`` capability, through the policy service
  and the ``ExecutionGate`` (signed, single-use, request-bound ALLOW decision).
* Inputs are limited to approved passive-source exports, inventory exports, scoped
  analyst observations and, in isolated labs only, lab fixtures.
* Discovered assets are observations. ``propose_followups`` may turn in-scope
  observations into *proposed* ``ActionRequest``s from an agent principal; those are
  marked ``derived_from_untrusted`` and therefore always need human approval.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum

from secassess import __version__
from secassess.contracts.audit import AuditAction
from secassess.contracts.authorization import (
    ActionRequest,
    RequestOrigin,
    ResourceEstimate,
)
from secassess.contracts.common import (
    Principal,
    PrincipalKind,
    Role,
    new_id,
    sha256_hex,
)
from secassess.contracts.engagement import Environment
from secassess.contracts.observation import SourceKind, UntrustedContent
from secassess.contracts.recon import (
    ObservationOrigin,
    ReconModule,
    ReconObservation,
    ScopeStatus,
)
from secassess.contracts.task import TaskStatus
from secassess.execution.gate import ExecutionContext
from secassess.security.redaction import redact_text
from secassess.wiring import Core

from .modules import run_modules
from .parsers import MAX_IMPORT_BYTES, ImportFormat, ImportParseError, parse_import
from .recorder import CaptureContext, ObservationRecorder

IMPORT_CAPABILITY = "inventory.import"
FOLLOWUP_CAPABILITY = "mapping.browser_snapshot"
TOOL_NAME = "secassess.recon"
RECON_AGENT = Principal(
    id="agent.recon", kind=PrincipalKind.AGENT, roles=frozenset({Role.ANALYST})
)

# Approved passive sources are *exports the analyst obtained out of band*; the system
# never queries these services itself.
APPROVED_PASSIVE_SOURCES: dict[str, str] = {
    "ct_log_export": "Certificate-transparency log export saved by the analyst",
    "passive_dns_export": "Passive DNS dataset export saved by the analyst",
    "client_dns_zone": "Client-supplied DNS zone export",
    "search_index_export": "Search-engine/web-archive URL export saved by the analyst",
}
IMPORTABLE_ORIGINS = frozenset(
    {
        ObservationOrigin.PASSIVE_SOURCE,
        ObservationOrigin.ANALYST_OBSERVATION,
        ObservationOrigin.INVENTORY_EXPORT,
        ObservationOrigin.LAB_FIXTURE,
    }
)


class ImportStatus(StrEnum):
    COMPLETED = "completed"
    REJECTED = "rejected"  # input refused before any policy decision
    DENIED = "denied"  # policy said no
    FAILED = "failed"
    CANCELLED = "cancelled"
    BLOCKED = "blocked"
    BUDGET_EXHAUSTED = "budget_exhausted"


@dataclass(frozen=True)
class ImportResult:
    status: ImportStatus
    task_id: str | None
    reasons: tuple[str, ...] = ()
    decision_id: str | None = None
    evidence_id: str | None = None
    observation_ids: tuple[str, ...] = ()
    counts: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class _Staged:
    content: bytes
    sha256: str
    fmt: ImportFormat
    modules: frozenset[ReconModule]
    origin: ObservationOrigin
    source_label: str
    requested_by: Principal


class StagedInputTamperedError(RuntimeError):
    pass


class ReconAgent:
    def __init__(self, core: Core, recorder: ObservationRecorder) -> None:
        self._core = core
        self._recorder = recorder
        self._staged: dict[str, _Staged] = {}
        self._outcomes: dict[str, ImportResult] = {}
        self._errors: dict[str, str] = {}
        self._lock = threading.Lock()

    @property
    def recorder(self) -> ObservationRecorder:
        return self._recorder

    def install(self, admin: Principal) -> None:
        """Explicit admin step: wire the import handler behind the execution gate."""
        self._core.gate.register_handler(IMPORT_CAPABILITY, self._handle_import, admin)

    # ------------------------------------------------------------------- imports
    def _reject(
        self, engagement_id: str, actor: Principal, why: str, project_id: str | None = None
    ) -> ImportResult:
        self._core.audit.append(
            actor=actor,
            action=AuditAction.RECON_IMPORT,
            outcome="rejected",
            project_id=project_id,
            engagement_id=engagement_id,
            details={"why": why},
        )
        return ImportResult(ImportStatus.REJECTED, None, (why,))

    def run_import(
        self,
        *,
        engagement_id: str,
        requested_by: Principal,
        origin: ObservationOrigin,
        source_label: str,
        fmt: ImportFormat,
        modules: Iterable[ReconModule],
        content: bytes,
    ) -> ImportResult:
        rec = self._core.engagements.get(engagement_id)
        if rec is None:
            return self._reject(engagement_id, requested_by, "engagement_unknown")
        eng = rec.engagement
        pid = eng.project_id
        selected = frozenset(modules)
        if not selected:
            return self._reject(engagement_id, requested_by, "no_modules_selected", pid)
        if origin not in IMPORTABLE_ORIGINS:
            return self._reject(engagement_id, requested_by, "origin_not_importable", pid)
        if origin is ObservationOrigin.PASSIVE_SOURCE and source_label not in (
            APPROVED_PASSIVE_SOURCES
        ):
            return self._reject(engagement_id, requested_by, "passive_source_not_approved", pid)
        if origin is ObservationOrigin.LAB_FIXTURE and eng.environment is not (
            Environment.ISOLATED_LAB
        ):
            return self._reject(engagement_id, requested_by, "lab_fixture_outside_lab", pid)
        if not content or len(content) > MAX_IMPORT_BYTES:
            return self._reject(engagement_id, requested_by, "content_size_out_of_bounds", pid)
        if requested_by.kind is not PrincipalKind.HUMAN:
            return self._reject(engagement_id, requested_by, "imports_are_analyst_led", pid)

        task_id = new_id("task")
        request = ActionRequest(
            request_id=new_id("req"),
            engagement_id=eng.id,
            engagement_version=eng.version,
            engagement_digest=rec.pinned_digest,
            task_id=task_id,
            capability_id=IMPORT_CAPABILITY,
            target=None,
            environment=eng.environment,
            requested_by=requested_by,
            origin=RequestOrigin.ANALYST,
            derived_from_untrusted=True,
            estimate=ResourceEstimate(requests=0, tokens=0, wall_seconds=0, tasks=1),
        )
        with self._lock:
            self._staged[task_id] = _Staged(
                content, sha256_hex(content), fmt, selected, origin, source_label, requested_by
            )
        try:
            decision = self._core.policy.decide(request)
            if not decision.allowed:
                reasons = tuple(r.value for r in decision.reasons)
                self._core.audit.append(
                    actor=requested_by,
                    action=AuditAction.RECON_IMPORT,
                    outcome="denied",
                    project_id=pid,
                    engagement_id=eng.id,
                    subject_id=task_id,
                    details={"reasons": list(reasons), "decision_id": decision.decision_id},
                )
                return ImportResult(ImportStatus.DENIED, task_id, reasons, decision.decision_id)
            result = self._core.gate.execute(request, decision)
        finally:
            with self._lock:
                self._staged.pop(task_id, None)
                outcome = self._outcomes.pop(task_id, None)
                error = self._errors.pop(task_id, None)
        status = {
            TaskStatus.COMPLETED: ImportStatus.COMPLETED,
            TaskStatus.CANCELLED: ImportStatus.CANCELLED,
            TaskStatus.BUDGET_EXHAUSTED: ImportStatus.BUDGET_EXHAUSTED,
            TaskStatus.BLOCKED: ImportStatus.BLOCKED,
        }.get(result.status, ImportStatus.FAILED)
        if status is ImportStatus.COMPLETED and outcome is not None:
            final = outcome
        else:
            reasons = (error,) if error else (result.reason,)
            final = ImportResult(status, task_id, reasons, decision.decision_id)
        self._core.audit.append(
            actor=requested_by,
            action=AuditAction.RECON_IMPORT,
            outcome=final.status.value,
            project_id=pid,
            engagement_id=eng.id,
            subject_id=task_id,
            details={
                "decision_id": decision.decision_id,
                "format": fmt.value,
                "origin": origin.value,
                "modules": sorted(m.value for m in selected),
                "content_sha256": sha256_hex(content),
                "observations": len(final.observation_ids),
                "reasons": list(final.reasons),
            },
        )
        return final

    def _handle_import(self, ctx: ExecutionContext) -> UntrustedContent:
        task_id = ctx.request.task_id
        with self._lock:
            staged = self._staged.get(task_id)
        if staged is None:
            raise LookupError("no staged input for task")
        if sha256_hex(staged.content) != staged.sha256:
            raise StagedInputTamperedError("staged input changed after it was submitted")
        rec = self._core.engagements.get(ctx.request.engagement_id)
        if rec is None:
            raise LookupError("engagement vanished")
        try:
            records = parse_import(staged.fmt, staged.content, ctx.should_stop)
        except ImportParseError as exc:
            with self._lock:
                self._errors[task_id] = redact_text(str(exc))[0]
            raise
        drafts = run_modules(records, staged.modules, ctx.should_stop)
        if ctx.should_stop():
            return UntrustedContent.of("{}", "application/json")  # nothing persisted
        source_kind = (
            SourceKind.ANALYST_NOTE
            if staged.origin is ObservationOrigin.ANALYST_OBSERVATION
            else SourceKind.UPLOADED_DOCUMENT
        )
        recorded = self._recorder.record(
            CaptureContext(
                engagement=rec.engagement,
                decision=ctx.decision,
                task_id=task_id,
                capability_id=IMPORT_CAPABILITY,
                collected_by=staged.requested_by,
                origin=staged.origin,
                source_kind=source_kind,
                source_label=staged.source_label,
                source_uri=f"import://{staged.origin.value}/{staged.source_label}/{staged.sha256}",
                tool_name=TOOL_NAME,
                tool_version=__version__,
            ),
            drafts,
            raw=staged.content,
            media_type=_MEDIA[staged.fmt],
            summary=(
                f"{staged.origin.value} import '{staged.source_label}' "
                f"({staged.fmt.value}, {len(records)} records)"
            ),
            evidence_limitations=(
                "Imported material is untrusted and was not independently verified.",
                "Completeness of the source export is unknown.",
            ),
        )
        counts: dict[str, int] = {}
        for o in recorded.observations:
            counts[o.scope_status.value] = counts.get(o.scope_status.value, 0) + 1
        outcome = ImportResult(
            ImportStatus.COMPLETED,
            task_id,
            (),
            ctx.decision.decision_id,
            recorded.evidence.id,
            tuple(o.id for o in recorded.observations),
            counts,
        )
        with self._lock:
            self._outcomes[task_id] = outcome
        return UntrustedContent.of(
            json.dumps({"evidence_id": recorded.evidence.id, "counts": counts}, sort_keys=True),
            "application/json",
        )

    # ---------------------------------------------------------------- proposals
    def propose_followups(
        self, observations: Sequence[ReconObservation], *, limit: int = 20
    ) -> list[ActionRequest]:
        """Agent-side planning: propose, never authorize.

        Only in-scope URL observations are eligible. Every proposal comes from the agent
        principal and is marked as derived from untrusted material, so the policy service
        requires a human approval before anything touches the network.
        """
        out: list[ActionRequest] = []
        seen: set[str] = set()
        for obs in observations:
            if obs.scope_status is not ScopeStatus.IN_SCOPE:
                continue
            url = obs.attributes.get("url")
            if not isinstance(url, str) or url in seen:
                continue
            if obs.module not in {ReconModule.CONTENT_ENDPOINTS, ReconModule.JS_API_REFERENCES}:
                continue
            rec = self._core.engagements.get(obs.engagement_id)
            if rec is None:
                continue
            seen.add(url)
            out.append(
                ActionRequest(
                    request_id=new_id("req"),
                    engagement_id=rec.engagement.id,
                    engagement_version=rec.engagement.version,
                    engagement_digest=rec.pinned_digest,
                    task_id=new_id("task"),
                    capability_id=FOLLOWUP_CAPABILITY,
                    target=url,
                    environment=rec.engagement.environment,
                    requested_by=RECON_AGENT,
                    origin=RequestOrigin.AGENT_PLAN,
                    derived_from_untrusted=True,
                    estimate=ResourceEstimate(requests=1, tokens=0, wall_seconds=60, tasks=1),
                )
            )
            if len(out) >= limit:
                break
        return out


_MEDIA = {
    ImportFormat.RECORDS_JSON: "application/json",
    ImportFormat.LINES: "text/plain",
    ImportFormat.SERVICES_CSV: "text/csv",
    ImportFormat.HAR: "application/json",
}
