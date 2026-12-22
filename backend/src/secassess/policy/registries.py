"""Authoritative registries for approved engagements and capabilities."""

from __future__ import annotations

import threading
from dataclasses import dataclass

from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.capability import Capability, CapabilityCategory
from secassess.contracts.common import Principal, Role
from secassess.contracts.engagement import ApprovedEngagement, EngagementStatus


class RegistryError(PermissionError):
    pass


@dataclass(frozen=True)
class EngagementRecord:
    engagement: ApprovedEngagement
    pinned_digest: str
    status: EngagementStatus


class EngagementRegistry:
    """Pins each approved engagement version by digest. Versions are never mutated."""

    def __init__(self, audit: AuditSink) -> None:
        self._audit = audit
        self._records: dict[str, EngagementRecord] = {}  # key: engagement id (latest only)
        self._lock = threading.Lock()

    def register(self, engagement: ApprovedEngagement, approver: Principal) -> EngagementRecord:
        if not approver.has_role(Role.ENGAGEMENT_APPROVER):
            raise RegistryError("only a human engagement approver can register an engagement")
        if engagement.approved_by != approver.id:
            raise RegistryError("approved_by must be the registering approver")
        with self._lock:
            current = self._records.get(engagement.id)
            if current and engagement.version <= current.engagement.version:
                raise RegistryError("engagement versions are immutable; register a new version")
            if current and engagement.project_id != current.engagement.project_id:
                raise RegistryError("an engagement cannot move between projects")
            record = EngagementRecord(engagement, engagement.digest(), EngagementStatus.APPROVED)
            self._records[engagement.id] = record
        self._audit.append(
            actor=approver,
            action=AuditAction.ENGAGEMENT_REGISTERED,
            outcome="approved",
            project_id=engagement.project_id,
            engagement_id=engagement.id,
            details={"version": engagement.version, "digest": record.pinned_digest},
        )
        return record

    def set_status(self, engagement_id: str, status: EngagementStatus, actor: Principal) -> None:
        if not actor.has_role(Role.ENGAGEMENT_APPROVER):
            raise RegistryError("only a human engagement approver can change status")
        with self._lock:
            rec = self._records[engagement_id]
            if rec.status is EngagementStatus.REVOKED:
                raise RegistryError("revoked engagements cannot be reactivated")
            self._records[engagement_id] = EngagementRecord(
                rec.engagement, rec.pinned_digest, status
            )
        self._audit.append(
            actor=actor,
            action=AuditAction.ENGAGEMENT_STATUS_CHANGED,
            outcome=status.value,
            project_id=rec.engagement.project_id,
            engagement_id=engagement_id,
        )

    def get(self, engagement_id: str) -> EngagementRecord | None:
        with self._lock:
            return self._records.get(engagement_id)


class CapabilityRegistry:
    """Catalog of reviewed capabilities. Declared != enabled; enabling is explicit."""

    def __init__(self, catalog: tuple[Capability, ...], *, active_validation_enabled: bool) -> None:
        ids = [c.id for c in catalog]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate capability ids")
        self._catalog = {c.id: c for c in catalog}
        self._enabled: set[str] = set()
        self._active_validation_enabled = active_validation_enabled

    def get(self, capability_id: str) -> Capability | None:
        return self._catalog.get(capability_id)

    def is_enabled(self, capability_id: str) -> bool:
        return capability_id in self._enabled

    def enable(self, capability_id: str, actor: Principal) -> None:
        if not actor.has_role(Role.ADMIN):
            raise RegistryError("only an admin can enable a capability")
        cap = self._catalog.get(capability_id)
        if cap is None:
            raise RegistryError("unknown capability")
        if cap.category is CapabilityCategory.ACTIVE_VALIDATION and not (
            self._active_validation_enabled
        ):
            raise RegistryError("active validation is disabled in this deployment")
        self._enabled.add(capability_id)

    def catalog(self) -> tuple[Capability, ...]:
        return tuple(self._catalog.values())
