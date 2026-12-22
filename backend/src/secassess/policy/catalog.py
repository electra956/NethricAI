"""Declared capability catalog. Declaring is not enabling: all start disabled.

Phase 1 declares the planned production capabilities so contracts and policy can be
tested against them. No handler exists for any of them yet. Active-validation
capabilities are intentionally not declared until the isolated-lab phase.
"""

from __future__ import annotations

from secassess.contracts.capability import (
    Capability,
    CapabilityCategory,
    NetworkAccess,
    RiskLevel,
)
from secassess.contracts.engagement import Environment

_BOTH = frozenset({Environment.PRODUCTION, Environment.ISOLATED_LAB})

DEFAULT_CATALOG: tuple[Capability, ...] = (
    Capability(
        id="inventory.import",
        description="Import an analyst-supplied, approved asset inventory (no network).",
        category=CapabilityCategory.INVENTORY,
        risk=RiskLevel.LOW,
        network=NetworkAccess.NONE,
        allowed_environments=_BOTH,
        requires_human_approval=False,
        requires_target=False,
    ),
    Capability(
        id="mapping.http_fetch",
        description="Analyst-directed fetch of a single in-scope URL through the egress proxy.",
        category=CapabilityCategory.ANALYST_MAPPING,
        risk=RiskLevel.MEDIUM,
        network=NetworkAccess.IN_SCOPE_HTTP,
        allowed_environments=_BOTH,
        requires_human_approval=False,
        requires_target=True,
    ),
    Capability(
        id="mapping.browser_snapshot",
        description="Analyst-directed sandboxed browser snapshot of an in-scope page.",
        category=CapabilityCategory.ANALYST_MAPPING,
        risk=RiskLevel.MEDIUM,
        network=NetworkAccess.IN_SCOPE_HTTP,
        allowed_environments=_BOTH,
        requires_human_approval=True,
        requires_target=True,
    ),
    Capability(
        id="evidence.review",
        description="Offline review and annotation of stored evidence.",
        category=CapabilityCategory.EVIDENCE_REVIEW,
        risk=RiskLevel.LOW,
        network=NetworkAccess.NONE,
        allowed_environments=_BOTH,
        requires_human_approval=False,
        requires_target=False,
    ),
    Capability(
        id="report.docx",
        description="Generate a DOCX report from reviewed findings (offline).",
        category=CapabilityCategory.REPORTING,
        risk=RiskLevel.LOW,
        network=NetworkAccess.NONE,
        allowed_environments=_BOTH,
        requires_human_approval=False,
        requires_target=False,
    ),
)
