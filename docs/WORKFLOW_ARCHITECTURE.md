# Workflow architecture

This page describes the workflow that the Live Workflow visualizer draws, as implemented in
release candidate **0.10.0rc1**. Every node corresponds to code in this repository. The
catalog that defines the nodes and edges is
`backend/src/secassess/workflow/catalog.py`,
served by `GET …/workflow/architecture`.

> **Agents are rule-based by default.** Since Phase 11.1 an administrator can assign a model
> to a specialist review agent; it then proposes structured candidates that the independent
> verifier re-checks (`docs/LLM_INTELLIGENCE.md`). Planning and reports stay rule-based, and
> the orchestrator's validated hook for model-proposed plans is still not wired.

## Pipeline

```mermaid
flowchart TB
  scope[Target URL & Authorized Scope] --> gov[Security Governance]
  gov --> orch[Central LangGraph Orchestrator]
  orch --> recon[Recon Agent]
  recon --> mapping[Application Mapping Agent]
  recon -. analyst-driven capture .-> browser[Authenticated Browser Workspace]
  browser -. captured observations .-> mapping
  mapping --> planning[Security Test Planning Engine]
  planning --> dispatch[Approved Specialist Review Dispatch]
  dispatch --> s1[11 specialist review agents, parallel levels]
  s1 --> verifier[Evidence Verification Engine]
  verifier --> audit[Independent Audit Engine]
  audit --> risk[Risk Analysis]
  risk --> report[Final Security Report]
  planning -. approved replanning .-> orch
  verifier -. missing evidence / gaps .-> orch
  gov -. analyst input or approval required .-> orch
```

| Node | What it is in code | Maturity |
|---|---|---|
| Target URL & Authorized Scope | Immutable, versioned, digest-pinned engagement (`contracts/engagement.py`, `policy/scope.py`) | Operational |
| Security Governance | Default-deny policy service, approvals, budgets, kill switch, ExecutionGate | Operational |
| Central LangGraph Orchestrator | `orchestrator/engine.py`: validate scope → plan → task DAG → evaluate → gaps → replan/finalize | Operational. Planning is rule-based. |
| Recon Agent | `recon/agent.py`: analyst-supplied inventory through policy and gate; 7 network-free modules | Operational when `inventory.import` is enabled |
| Authenticated Browser Workspace | `browser/workspace.py`: analyst-driven, scope-enforced sessions | **Unavailable** when no browser driver is configured; **Disabled** when `mapping.browser_snapshot` is not enabled |
| Application Mapping Agent | `mapping/service.py`: application graph, 15 feature types | Operational |
| Security Test Planning Engine | `coverage/service.py` plus the `recommend_tests` step: unassessed catalog objectives per feature | Operational |
| Approved Specialist Review Dispatch | `review/waves.py`: one human-requested, policy-approved `evidence.review` action, run in bounded parallel levels | Operational when `evidence.review` is enabled |
| Evidence Verification Engine | `review/findings.py`: 8 deterministic checks per candidate | Operational |
| Independent Audit Engine | `review/findings.py`: a separate auditor accepts, rejects or asks for more evidence | Operational |
| Risk Analysis | `review/impact.py`: the impact ceiling; a human reviewer sets severity within it | Operational |
| Final Security Report | `reporting/service.py`: Word report through `report.docx` | Operational when `report.docx` is enabled |

"Operational" means the code path exists and is tested. It does **not** mean that a
production deployment has enabled it: capabilities start disabled and need an admin.

## Specialist branching

The dispatch node fans out to the **11 specialist agents that exist in
`review/specialists.py`**. The prompt that requested this feature listed XSS, SQL injection
and SSRF agents. No agents with those names exist. Those objectives belong to the
input-handling reviewers:

| Node | Domain | Produces candidates? |
|---|---|---|
| Authentication Agent | `authentication` | Yes |
| Session Management Agent | `session` | Yes |
| Access Control Agent | `authorization` | Yes |
| API Security Agent | `api` | Yes |
| Configuration Agent | `configuration` | Yes |
| Privacy Agent | `privacy` | Yes |
| Client-side Input Agent | `client_input` (the XSS-related objectives) | Yes. Passive evidence review only. |
| Server-side Input Agent | `server_input` (the SQL injection and SSRF-related objectives) | **No**: reports missing evidence only |
| File Handling Agent | `file_handling` | **No**: reports missing evidence only |
| Business Logic Agent | `business_logic` | **No**: reports missing evidence only |
| AI Security Agent | `ai_application` | **No**: reports missing evidence only |

Parallelism is real and bounded:
- Tasks are grouped into dependency levels; business logic runs after authorization and
  session, and privacy after configuration.
- Each level runs in a thread pool of `max_parallel` (default 4, at most 8).
- The level shares a deadline, a task budget and a candidate budget, and each task has its
  own timeout.

The visualizer shows several specialists *Executing* at once because the backend emitted a
`review.started` event for each of them before any of them finished.

All specialist candidates merge into the Evidence Verification Engine. A candidate is
**unconfirmed** until it is verified, accepted by the independent audit and confirmed by an
independent human reviewer.

**Automated vulnerability validation is not part of this workflow.** It is allowed only in
explicitly isolated local labs with `PolicyConfig.active_validation_enabled`, which is off in
every shipped configuration. The architecture endpoint reports the current value.

## Supporting components (connected to the orchestrator)

| Node | Code | Maturity |
|---|---|---|
| LLM Model Gateway | `models/gateway.py`, `models/adapters.py` | **Experimental**: configuration, connection test, and structured calls for specialists with an assigned model (Phase 11.1) |
| System Prompt Registry | `registries/service.py`, `orchestrator/prompt_builder.py` | Operational (digest-pinned prompt manifests) |
| SKILL.md Registry | `skills/*/SKILL.md` via the registry | Operational (guidance only; grants no authority) |
| Tool Registry | `policy/catalog.py`, `policy/registries.py` | Operational (capabilities start disabled) |
| RAG Engine | `knowledge/hub.py`, `knowledge/grounding.py` | Operational (local hashing embeddings by default) |
| GraphRAG Engine | `knowledge/graph.py` | Operational in the primary database. The Neo4j mirror is experimental and is not wired by the platform. |
| Persistent Memory | `knowledge/memory.py` | Operational |

The prompt also listed a "Security Governance Engine" as a supporting component. It is the
same component as the **Security Governance** pipeline node, so it appears once, with a
feedback edge into the orchestrator.

## Feedback loops

| Edge | Shown as active when |
|---|---|
| Planning → Orchestrator: approved replanning | The orchestrator's latest event carries `feedback=replan` (plan iteration ≥ 2, or an evaluation that requested a replan). Iterations are capped by `RunBudget.max_iterations`. |
| Verifier → Orchestrator: missing evidence | A verifier, audit or specialist event carries `feedback=missing_evidence`: failed sufficiency or support checks, an audit verdict of `needs_more_evidence`, or a specialist that reported missing evidence. |
| Governance → Orchestrator: analyst input | A node is waiting for a human: an approval interrupt, a pause, a scope approval, a browser re-authentication, or a policy `needs_approval`. |

These loops are drawn from events the backend actually emitted. Nothing re-runs
automatically: replanning stays inside the approved scope and budget, and new evidence must
come from an analyst through an approved capability.
