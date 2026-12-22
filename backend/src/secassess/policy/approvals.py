"""Human approvals bound to a specific request digest, signed by the approval identity."""

from __future__ import annotations

from datetime import datetime, timedelta

from secassess.audit.log import AuditSink
from secassess.contracts.audit import AuditAction
from secassess.contracts.authorization import ActionRequest, ApprovalRecord
from secassess.contracts.common import Principal, Role, canonical_json, new_id, utcnow
from secassess.security.keys import SigningKey

MAX_APPROVAL_TTL = timedelta(hours=8)


class ApprovalError(PermissionError):
    pass


def _approval_payload(r: ApprovalRecord) -> bytes:
    return canonical_json(
        {
            "approval_id": r.approval_id,
            "request_digest": r.request_digest,
            "approver_id": r.approver_id,
            "approved_at": r.approved_at.isoformat(),
            "expires_at": r.expires_at.isoformat(),
        }
    )


class ApprovalService:
    def __init__(self, key: SigningKey, audit: AuditSink) -> None:
        self._key = key
        self._audit = audit

    def approve(
        self,
        request: ActionRequest,
        approver: Principal,
        ttl: timedelta = timedelta(minutes=30),
        now: datetime | None = None,
    ) -> ApprovalRecord:
        def refuse(why: str) -> ApprovalError:
            self._audit.append(
                actor=approver,
                action=AuditAction.APPROVAL_REFUSED,
                outcome=why,
                engagement_id=request.engagement_id,
                subject_id=request.request_id,
            )
            return ApprovalError(why)

        if not approver.has_role(Role.ACTION_APPROVER):
            raise refuse("approver must be a human with the action_approver role")
        if approver.id == request.requested_by.id:
            raise refuse("requesters cannot approve their own requests")
        if ttl <= timedelta(0) or ttl > MAX_APPROVAL_TTL:
            raise refuse("approval ttl out of bounds")
        now = now or utcnow()
        unsigned = ApprovalRecord.model_construct(
            approval_id=new_id("apr"),
            request_digest=request.digest(),
            approver_id=approver.id,
            approved_at=now,
            expires_at=now + ttl,
            signature="0" * 64,
        )
        record = ApprovalRecord(
            **{**unsigned.__dict__, "signature": self._key.sign(_approval_payload(unsigned))}
        )
        self._audit.append(
            actor=approver,
            action=AuditAction.APPROVAL_GRANTED,
            outcome="granted",
            engagement_id=request.engagement_id,
            subject_id=request.request_id,
            details={
                "approval_id": record.approval_id,
                "expires_at": record.expires_at.isoformat(),
            },
        )
        return record

    def verify(self, record: ApprovalRecord, request: ActionRequest, now: datetime) -> bool:
        return (
            self._key.verify(_approval_payload(record), record.signature)
            and record.request_digest == request.digest()
            and record.approver_id != request.requested_by.id
            and record.approved_at <= now < record.expires_at
        )
