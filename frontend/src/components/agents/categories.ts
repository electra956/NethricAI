/**
 * Phase 10.6 brief agent names → agents that are actually registered in the backend
 * workflow catalog. A name with no agent of its own is shown as a *category* of the agent
 * that covers it, never as a separate functional agent.
 */
import type { ArchNode } from "../workflow/model.ts";

export interface BriefAgent {
  name: string;
  /** Registered workflow node ids that implement it (empty = not implemented). */
  nodes: string[];
  /** True when the brief name is a category inside another agent, not an agent itself. */
  categoryOnly: boolean;
  note: string;
}

export const BRIEF_AGENTS: BriefAgent[] = [
  { name: "Recon Agent", nodes: ["recon", "browser"], categoryOnly: false,
    note: "Approved inventory import plus human-approved browser observation. No autonomous recon." },
  { name: "Client-Side Agent", nodes: ["specialist.client_input"], categoryOnly: false, note: "" },
  { name: "Server-Side Agent", nodes: ["specialist.server_input"], categoryOnly: false, note: "" },
  { name: "XSS Review Agent", nodes: ["specialist.client_input"], categoryOnly: true,
    note: "No separate agent: XSS-related checks are part of the Client-Side agent." },
  { name: "SQL Injection Review Agent", nodes: ["specialist.server_input"], categoryOnly: true,
    note: "No separate agent: SQL injection belongs to the Server-Side agent, which reports evidence gaps only." },
  { name: "API Security Agent", nodes: ["specialist.api"], categoryOnly: false, note: "" },
  { name: "Authentication Agent", nodes: ["specialist.authentication", "specialist.session"], categoryOnly: false,
    note: "Authentication and session handling are two registered agents." },
  { name: "Access Control Agent", nodes: ["specialist.authorization"], categoryOnly: false, note: "" },
  { name: "Configuration Agent", nodes: ["specialist.configuration"], categoryOnly: false, note: "" },
  { name: "Business Logic Agent", nodes: ["specialist.business_logic"], categoryOnly: false, note: "" },
  { name: "AI Application Security Agent", nodes: ["specialist.ai_application"], categoryOnly: false, note: "" },
];

export type Capability = "findings" | "gaps_only" | "pipeline" | "support";

/** What an agent can actually produce, from catalog fields only. */
export function capabilityOf(n: ArchNode): Capability {
  if (n.group === "specialist") return n.produces_candidates === false ? "gaps_only" : "findings";
  return n.group === "support" ? "support" : "pipeline";
}

export const CAPABILITY_LABEL: Record<Capability, string> = {
  findings: "Proposes candidates",
  gaps_only: "Evidence gaps only",
  pipeline: "Pipeline stage",
  support: "Supporting component",
};

/** Every catalog model string says whether a model is connected; agents run rules today. */
export function usesModel(n: ArchNode): boolean {
  return !/not connected|rule-based|no llm/i.test(n.model);
}

/** Brief agents whose nodes are missing from the given architecture (should be none). */
export function missingBriefAgents(nodes: readonly ArchNode[]): BriefAgent[] {
  const ids = new Set(nodes.map((n) => n.id));
  return BRIEF_AGENTS.filter((b) => b.nodes.length === 0 || b.nodes.some((id) => !ids.has(id)));
}
