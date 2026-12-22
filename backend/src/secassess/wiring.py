"""Composition root. Builds the security core with separate service identities."""

from __future__ import annotations

from dataclasses import dataclass

from secassess.audit.log import AuditSink, InMemoryAuditLog
from secassess.contracts.capability import Capability
from secassess.evidence.integrity import (
    BlobStore,
    EvidenceIndex,
    EvidenceRecorder,
    InMemoryBlobStore,
)
from secassess.execution.gate import ExecutionGate
from secassess.policy.approvals import ApprovalService
from secassess.policy.budgets import BudgetLedger, CancellationRegistry
from secassess.policy.catalog import DEFAULT_CATALOG
from secassess.policy.registries import CapabilityRegistry, EngagementRegistry
from secassess.policy.service import PolicyConfig, PolicyService
from secassess.security.keys import SigningKey


@dataclass(frozen=True)
class Keys:
    policy: SigningKey
    approval: SigningKey
    audit: SigningKey

    @classmethod
    def ephemeral(cls) -> Keys:
        """Fresh keys per process. Production loads them from a secret manager."""
        return cls(
            SigningKey.generate("svc.policy"),
            SigningKey.generate("svc.approval"),
            SigningKey.generate("svc.audit"),
        )

    def __post_init__(self) -> None:
        identities = {self.policy.identity, self.approval.identity, self.audit.identity}
        if len(identities) != 3:
            raise ValueError("policy, approval and audit must be distinct identities")


@dataclass(frozen=True)
class Core:
    config: PolicyConfig
    audit: AuditSink
    engagements: EngagementRegistry
    capabilities: CapabilityRegistry
    approvals: ApprovalService
    budgets: BudgetLedger
    cancellation: CancellationRegistry
    policy: PolicyService
    gate: ExecutionGate
    evidence: EvidenceRecorder


def build_core(
    config: PolicyConfig | None = None,
    keys: Keys | None = None,
    catalog: tuple[Capability, ...] = DEFAULT_CATALOG,
    audit: AuditSink | None = None,
    blob_store: BlobStore | None = None,
    evidence_index: EvidenceIndex | None = None,
) -> Core:
    config = config or PolicyConfig()
    keys = keys or Keys.ephemeral()
    audit_sink: AuditSink = audit if audit is not None else InMemoryAuditLog(keys.audit)
    engagements = EngagementRegistry(audit_sink)
    capabilities = CapabilityRegistry(
        catalog, active_validation_enabled=config.active_validation_enabled
    )
    approvals = ApprovalService(keys.approval, audit_sink)
    budgets = BudgetLedger()
    cancellation = CancellationRegistry()
    policy = PolicyService(
        config=config,
        key=keys.policy,
        engagements=engagements,
        capabilities=capabilities,
        approvals=approvals,
        budgets=budgets,
        cancellation=cancellation,
        audit=audit_sink,
    )
    gate = ExecutionGate(
        policy=policy,
        engagements=engagements,
        capabilities=capabilities,
        budgets=budgets,
        cancellation=cancellation,
        audit=audit_sink,
    )
    evidence = EvidenceRecorder(
        policy=policy,
        engagements=engagements,
        store=blob_store if blob_store is not None else InMemoryBlobStore(),
        audit=audit_sink,
        index=evidence_index,
    )
    return Core(
        config, audit_sink, engagements, capabilities, approvals, budgets, cancellation,
        policy, gate, evidence,
    )
