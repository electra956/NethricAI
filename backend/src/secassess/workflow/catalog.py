"""Workflow architecture catalog: the nodes and edges of the visualizer.

Every node maps to code that exists in this repository (``implementation``). Maturity is
stated honestly and part of it is evaluated at runtime (capability enabled by an admin,
browser driver configured, model configured for the project). Nothing here grants or
implies authority: it is a description for display.
"""

from __future__ import annotations

import itertools
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from secassess.contracts.assessment import SpecialistDomain
from secassess.contracts.workflow import Maturity

RULE_BASED = "Not connected: rule-based logic (no model assigned)"


@dataclass(frozen=True)
class NodeSpec:
    id: str
    name: str
    group: str  # pipeline | support | dispatch | specialist
    icon: str
    responsibility: str
    implementation: tuple[str, ...]
    maturity: Maturity = Maturity.OPERATIONAL
    maturity_note: str = ""
    capabilities: tuple[str, ...] = ()
    skills: tuple[str, ...] = ()
    model: str = RULE_BASED
    order: int = 0
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EdgeSpec:
    id: str
    source: str
    target: str
    kind: str  # flow | support | branch | merge | feedback
    label: str = ""
    feedback: str | None = None


PIPELINE: tuple[NodeSpec, ...] = (
    NodeSpec("scope", "Target URL & Authorized Scope", "pipeline", "target",
             "Immutable, versioned, digest-pinned engagement scope approved by a human. "
             "Every orchestrator step re-checks it.",
             ("backend/src/secassess/contracts/engagement.py",
              "backend/src/secassess/policy/scope.py")),
    NodeSpec("governance", "Security Governance", "pipeline", "shield",
             "Default-deny policy service, signed single-use decisions, human approvals, "
             "budgets, kill switch and the ExecutionGate.",
             ("backend/src/secassess/policy/service.py",
              "backend/src/secassess/policy/approvals.py",
              "backend/src/secassess/execution/gate.py")),
    NodeSpec("orchestrator", "Central LangGraph Orchestrator", "pipeline", "workflow",
             "Stateful LangGraph run: validate scope, plan, select tasks over a dependency DAG, "
             "evaluate observations, identify gaps and replan within budget. It proposes; the "
             "policy service decides.",
             ("backend/src/secassess/orchestrator/engine.py",
              "backend/src/secassess/orchestrator/planning.py"),
             maturity_note="Planning is rule-based. A validated model-proposal hook exists but "
                           "no model is wired to it.",
             skills=("inventory", "feature-mapping", "evidence-review")),
    NodeSpec("recon", "Recon Agent", "pipeline", "radar",
             "Imports analyst-supplied, approved inventory through the policy service and "
             "ExecutionGate; runs 7 network-free recon modules and normalizes observations.",
             ("backend/src/secassess/recon/agent.py", "backend/src/secassess/recon/modules.py"),
             capabilities=("inventory.import",), skills=("inventory",)),
    NodeSpec("browser", "Authenticated Browser Workspace", "pipeline", "globe",
             "Analyst-driven, scope-enforced browser sessions; the analyst logs in, the agent "
             "never handles credentials.",
             ("backend/src/secassess/browser/workspace.py",
              "backend/src/secassess/workers/playwright_driver.py"),
             capabilities=("mapping.browser_snapshot",), skills=("feature-mapping",)),
    NodeSpec("mapping", "Application Mapping Agent", "pipeline", "network",
             "Builds the application graph and classifies features (15 feature types) from "
             "stored, verified observations.",
             ("backend/src/secassess/mapping/service.py",
              "backend/src/secassess/mapping/builder.py"),
             skills=("feature-mapping",)),
    NodeSpec("planning", "Security Test Planning Engine", "pipeline", "list",
             "Recommends unassessed catalog objectives (31 objectives, v1.0.0) per feature, "
             "grounded in approved knowledge references.",
             ("backend/src/secassess/coverage/service.py",
              "backend/src/secassess/orchestrator/engine.py"),
             skills=("feature-mapping", "evidence-review")),
    NodeSpec("dispatch", "Approved Specialist Review Dispatch", "dispatch", "split",
             "One human-requested, policy-approved evidence.review action. Specialist tasks "
             "run in bounded parallel levels with shared budgets and per-task timeouts.",
             ("backend/src/secassess/review/waves.py",),
             capabilities=("evidence.review",)),
    NodeSpec("verifier", "Evidence Verification Engine", "pipeline", "check",
             "Independent verifier: 8 deterministic checks per candidate (record integrity, "
             "provenance, byte integrity, scope binding, assertions, sufficiency, objective, "
             "support). SHA-256 shows byte integrity only.",
             ("backend/src/secassess/review/findings.py",)),
    NodeSpec("audit_engine", "Independent Audit Engine", "pipeline", "scale",
             "A separate auditor accepts a verified candidate for human review, rejects it or "
             "asks for more evidence, bound to the candidate's content digest.",
             ("backend/src/secassess/review/findings.py",)),
    NodeSpec("risk", "Risk Analysis", "pipeline", "gauge",
             "Impact ceiling derived from the application map; an independent human reviewer "
             "confirms or dismisses and sets severity within that ceiling.",
             ("backend/src/secassess/review/impact.py",
              "backend/src/secassess/review/findings.py")),
    NodeSpec("report", "Final Security Report", "pipeline", "file",
             "Word report generated offline through the governed report.docx capability.",
             ("backend/src/secassess/reporting/service.py",),
             capabilities=("report.docx",)),
)

SUPPORT: tuple[NodeSpec, ...] = (
    NodeSpec("model_gateway", "LLM Model Gateway", "support", "cpu",
             "Per-project model configuration and connection test for 7 provider kinds, "
             "with redaction at egress. External processing is off by default.",
             ("backend/src/secassess/models/gateway.py",
              "backend/src/secassess/models/adapters.py"),
             maturity=Maturity.EXPERIMENTAL,
             maturity_note="Configuration, connection test, and structured calls for "
                           "specialist agents an administrator assigns a model to (Phase 11.1)."),
    NodeSpec("prompts", "System Prompt Registry", "support", "scroll",
             "Reviewed, digest-pinned prompts composed into prompt manifests per task.",
             ("backend/src/secassess/registries/service.py",
              "backend/src/secassess/orchestrator/prompt_builder.py")),
    NodeSpec("skills", "SKILL.md Registry", "support", "book",
             "Reviewed SKILL.md guidance (inventory, feature-mapping, evidence-review). Skills "
             "grant no authority.",
             ("backend/src/secassess/registries/service.py", "skills/")),
    NodeSpec("tools", "Tool Registry", "support", "wrench",
             "Capability catalog: declared capabilities start disabled and need an explicit "
             "admin enable step.",
             ("backend/src/secassess/policy/catalog.py",
              "backend/src/secassess/policy/registries.py")),
    NodeSpec("rag", "RAG Engine", "support", "search",
             "Knowledge Hub retrieval over approved, assigned collections with citation and "
             "injection screening. Local hashing embeddings by default.",
             ("backend/src/secassess/knowledge/hub.py",
              "backend/src/secassess/knowledge/grounding.py")),
    NodeSpec("graphrag", "GraphRAG Engine", "support", "share",
             "Knowledge graph seeded from the objective catalog; grounding combines graph and "
             "retrieval references.",
             ("backend/src/secassess/knowledge/graph.py",),
             maturity_note="Graph is stored in the primary database. The optional Neo4j "
                           "mirror is experimental."),
    NodeSpec("memory", "Persistent Memory", "support", "database",
             "Project-scoped, evidence-linked memory with secret screening.",
             ("backend/src/secassess/knowledge/memory.py",)),
)

_D = SpecialistDomain
SPECIALIST_INFO: dict[SpecialistDomain, tuple[str, str, str, bool]] = {
    # domain: (name, icon, coverage note, produces candidates)
    _D.AUTHENTICATION: ("Authentication Agent", "key",
                        "Login, MFA and credential-handling evidence.", True),
    _D.SESSION: ("Session Management Agent", "cookie",
                 "Session cookie and token handling evidence.", True),
    _D.AUTHORIZATION: ("Access Control Agent", "lock",
                       "Authorization and object-level access evidence.", True),
    _D.API: ("API Security Agent", "plug", "API surface and API-specific controls.", True),
    _D.CONFIGURATION: ("Configuration Agent", "settings",
                       "Security headers and deployment configuration.", True),
    _D.PRIVACY: ("Privacy Agent", "eye", "Personal-data exposure in approved evidence.", True),
    _D.CLIENT_INPUT: ("Client-side Input Agent", "code",
                      "Client-side input handling (the XSS-related objectives). Passive "
                      "evidence review only.", True),
    _D.SERVER_INPUT: ("Server-side Input Agent", "server",
                      "Server-side input handling (SQL injection / SSRF-related objectives). "
                      "Reports missing evidence only: validation needs an isolated lab.", False),
    _D.FILE_HANDLING: ("File Handling Agent", "upload",
                       "File upload handling. Reports missing evidence only.", False),
    _D.BUSINESS_LOGIC: ("Business Logic Agent", "route",
                        "Workflow-order and value validation. Reports missing evidence only.",
                        False),
    _D.AI_APPLICATION: ("AI Security Agent", "bot",
                        "AI application features (model endpoints, prompts). Reports missing "
                        "evidence only.", False),
}


def specialist_node_id(domain: str) -> str:
    return f"specialist.{domain}"


def specialists() -> tuple[NodeSpec, ...]:
    out = []
    for i, (d, (name, icon, note, produces)) in enumerate(SPECIALIST_INFO.items()):
        out.append(NodeSpec(
            specialist_node_id(d.value), name, "specialist", icon,
            note + (" Proposes candidates only; nothing is confirmed without independent "
                    "audit and human review." if produces else ""),
            ("backend/src/secassess/review/specialists.py",),
            maturity_note="" if produces else
            "Evidence-gap reviewer: never proposes findings.",
            capabilities=("evidence.review",), skills=("evidence-review",), order=i,
            extra={"domain": d.value, "produces_candidates": produces}))
    return tuple(out)


def all_nodes() -> tuple[NodeSpec, ...]:
    return PIPELINE + SUPPORT + specialists()


def edges() -> tuple[EdgeSpec, ...]:
    chain = ["scope", "governance", "orchestrator", "recon", "mapping", "planning", "dispatch"]
    out = [EdgeSpec(f"flow:{a}->{b}", a, b, "flow") for a, b in itertools.pairwise(chain)]
    out += [EdgeSpec("flow:recon->browser", "recon", "browser", "flow",
                     "Analyst-driven capture"),
            EdgeSpec("flow:browser->mapping", "browser", "mapping", "flow",
                     "Captured observations")]
    for s in specialists():
        out.append(EdgeSpec(f"branch:dispatch->{s.id}", "dispatch", s.id, "branch"))
        out.append(EdgeSpec(f"merge:{s.id}->verifier", s.id, "verifier", "merge"))
    tail = ["verifier", "audit_engine", "risk", "report"]
    out += [EdgeSpec(f"flow:{a}->{b}", a, b, "flow") for a, b in itertools.pairwise(tail)]
    for n in SUPPORT:
        out.append(EdgeSpec(f"support:{n.id}->orchestrator", n.id, "orchestrator", "support"))
    out += [
        EdgeSpec("feedback:planning->orchestrator", "planning", "orchestrator", "feedback",
                 "Approved replanning (bounded iterations)", "replan"),
        EdgeSpec("feedback:verifier->orchestrator", "verifier", "orchestrator", "feedback",
                 "Missing evidence / gaps", "missing_evidence"),
        EdgeSpec("feedback:governance->orchestrator", "governance", "orchestrator", "feedback",
                 "Analyst input or approval required", "analyst_input"),
    ]
    return tuple(out)


@dataclass(frozen=True)
class RuntimeFacts:
    capability_enabled: Callable[[str], bool]
    browser_driver_configured: bool
    model_configs: list[dict[str, str]]  # provider/model_name only, never keys
    active_validation_enabled: bool
    neo4j_configured: bool
    # Phase 11.1: node id -> model state text for model-capable agents (never keys).
    agent_models: dict[str, str] = field(default_factory=dict)


def architecture(facts: RuntimeFacts) -> dict[str, Any]:
    nodes = []
    for n in all_nodes():
        maturity, note = n.maturity, n.maturity_note
        disabled_caps = [c for c in n.capabilities if not facts.capability_enabled(c)]
        if n.id == "browser" and not facts.browser_driver_configured:
            maturity = Maturity.UNAVAILABLE
            note = ("No browser driver is configured in this deployment "
                    "(SECASSESS_BROWSER_DRIVER=playwright enables it).")
        elif disabled_caps and maturity is Maturity.OPERATIONAL:
            maturity = Maturity.DISABLED
            note = ("Capability not enabled by an admin: " + ", ".join(disabled_caps)
                    + (f". {note}" if note else ""))
        model = facts.agent_models.get(n.id, n.model)
        if n.id == "model_gateway":
            model = ("; ".join(f"{m['provider']} / {m['model_name']}"
                               for m in facts.model_configs[:3])
                     or "No model configured for this project")
        if n.id == "graphrag" and facts.neo4j_configured:
            note = note + " Neo4j mirror configured."
        nodes.append({
            "id": n.id, "name": n.name, "group": n.group, "icon": n.icon,
            "responsibility": n.responsibility, "implementation": list(n.implementation),
            "maturity": maturity.value, "maturity_note": note,
            "capabilities": [{"id": c, "enabled": facts.capability_enabled(c)}
                             for c in n.capabilities],
            "skills": list(n.skills), "model": model, "order": n.order, **n.extra,
        })
    return {
        "release": "0.10.0rc1",
        "nodes": nodes,
        "edges": [{"id": e.id, "source": e.source, "target": e.target, "kind": e.kind,
                   "label": e.label, "feedback": e.feedback} for e in edges()],
        "lab_validation": {
            "active_validation_enabled": facts.active_validation_enabled,
            "note": "Automated security validation runs only in isolated local labs with "
                    "active validation explicitly enabled; it is off in every shipped config.",
        },
        "notes": [
            ("Specialist agents with an assigned model propose structured candidates that the "
             "independent verifier checks; all other agents are rule-based."
             if any(not v.startswith("Not connected") for v in facts.agent_models.values())
             else "Agents are rule-based: no model is assigned to any agent in this project."),
            "Specialist candidates are unconfirmed until independent audit and human review.",
        ],
    }
