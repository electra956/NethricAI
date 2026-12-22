"""Composition root. Builds the security core with separate service identities."""

from __future__ import annotations

from dataclasses import dataclass

from secassess.audit.log import InMemoryAuditLog
from secassess.contracts.capability import Capability
from secassess.evidence.integrity import EvidenceRecorder, InMemoryBlobStore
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
    audit: InMemoryAuditLog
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
) -> Core:
    config = config or PolicyConfig()
    keys = keys or Keys.ephemeral()
    audit = InMemoryAuditLog(keys.audit)
    engagements = EngagementRegistry(audit)
    capabilities = CapabilityRegistry(
        catalog, active_validation_enabled=config.active_validation_enabled
    )
    approvals = ApprovalService(keys.approval, audit)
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
        audit=audit,
    )
    gate = ExecutionGate(
        policy=policy,
        engagements=engagements,
        capabilities=capabilities,
        budgets=budgets,
        cancellation=cancellation,
        audit=audit,
    )
    evidence = EvidenceRecorder(
        policy=policy, engagements=engagements, store=InMemoryBlobStore(), audit=audit
    )
    return Core(
        config, audit, engagements, capabilities, approvals, budgets, cancellation,
        policy, gate, evidence,
    )
