import type { Ratio } from "../../types.ts";

export interface CoverageSummaryJson {
  total: number;
  by_state: Record<string, number>;
  in_scope: number;
  conclusive: number;
  open: number;
  coverage: Ratio;
  pass_rate: Ratio;
  definitions: Record<string, string>;
}

export interface SessionInfo {
  session_id: string;
  engagement_id: string;
  role_label: string;
  owner_id: string;
  status: string;
  auth_state: string;
  opened_at: string;
  expires_at: string;
  requests_permitted: number;
  requests_blocked: number;
  status_reason: string | null;
}

export interface RunSummary {
  run_id: string;
  status: string;
  created_by: string;
  created_at: string;
  summary: { status: string; iteration: number; tasks: number; gaps: number };
}

export interface Overview {
  engagement: { id: string; name: string; environment: string; status: string; digest: string };
  simulated: boolean;
  observations: { total: number; by_scope: Record<string, number> };
  evidence: number;
  features: number;
  coverage: CoverageSummaryJson;
  candidates: Record<string, number>;
  findings: Record<string, number>;
  runs: RunSummary[];
  sessions: SessionInfo[];
  reports: number;
}

export interface Provenance {
  capability_id: string;
  decision_id: string;
  task_id: string;
  collected_by: string;
  tool_name: string;
  tool_version: string;
}

export interface Observation {
  id: string;
  module: string;
  kind: string;
  origin: string;
  subject: string;
  attributes: Record<string, unknown>;
  scope_status: string;
  scope_reason: string | null;
  confidence: string;
  evidence_refs: string[];
  limitations: string[];
  provenance: Provenance & { source_kind: string; source_label: string };
  first_seen_at: string;
  last_seen_at: string;
  sightings: number;
  trust: string;
}

export interface EvidenceItem {
  id: string;
  artifact: { sha256: string; size_bytes: number; media_type: string };
  provenance: Provenance & {
    sources: Array<{ kind: string; uri: string; retrieved_at: string }>;
    collected_at: string;
  };
  summary: string;
  confidence: string;
  limitations: string[];
  integrity_note: string;
}

export interface Check {
  name: string;
  ok: boolean;
  detail: string;
}

export interface CandidateView {
  candidate: {
    id: string;
    domain: string;
    title: string;
    claim: string;
    feature_ids: string[];
    test_case_ids: string[];
    evidence_ids: string[];
    severity_proposed: string;
    severity_justification: string;
    confidence: string;
    uncertainty: string;
    missing_evidence: string[];
    impact: { data_categories: string[]; workflows: string[]; reachability: string };
    limitations: string[];
    needs_lab_validation: boolean;
    produced_by: string;
    sightings: number;
  };
  state: string;
  digest: string;
  verification: { passed: boolean; checks: Check[]; verified_at: string } | null;
  audit: { verdict: string; rationale: string; auditor: string; auditor_kind: string; decided_at: string } | null;
  finding: {
    status: string;
    body: { severity: string; description: string };
    reviews: Array<{ reviewer: { id: string }; verdict: string; rationale: string }>;
  } | null;
  integrity_note: string;
}

export interface AuditEventJson {
  seq: number;
  event_id: string;
  at: string;
  actor_id: string;
  actor_kind: string;
  action: string;
  engagement_id: string | null;
  subject_id: string | null;
  outcome: string;
  details: Record<string, unknown>;
  hash: string;
}

export interface ReportMeta {
  id: string;
  sha256: string;
  size_bytes: number;
  created_by: string;
  created_at: string;
  findings: number;
  unconfirmed: number;
  coverage: Ratio;
  simulated: boolean;
}

export interface Capability {
  id: string;
  category: string;
  risk: string;
  network: string;
  requires_human_approval: boolean;
  enabled: boolean;
}

export interface RunDetail {
  run_id: string;
  status: string;
  status_reason: string | null;
  iteration: number;
  steps: number;
  awaiting_approval: string[];
  tasks: Array<{
    id: string;
    kind: string;
    state: string;
    reason: string | null;
    rationale: string;
    iteration: number;
  }>;
  plan_history: Array<{ iteration: number; why: string; added: string[] }>;
  adaptations: Array<{ iteration: number; kind: string; change: string; reason: string; evidence: string[] }>;
  gaps: Array<{ kind: string; subject: string; detail: string }>;
  follow_ups: Array<{ request_id: string; target: string; status: string; reasons: string[] }>;
  recommendations: Array<{
    feature: string;
    test_case_id: string;
    title: string;
    objective_area: string;
    approval_requirement: string;
    references: string[];
    rationale: string;
  }>;
  knowledge: Record<string, Array<{ chunk_id: string; document: string; locator: string; suspicious: string[] }>>;
}
