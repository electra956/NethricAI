export interface User {
  id: string;
  email: string;
  display_name: string;
  roles: string[];
  created_at: string;
}

export interface PolicyStatus {
  policy_version: string;
  workers_enabled: boolean;
  active_validation_enabled: boolean;
  kill_switch: boolean;
  capabilities: Array<{
    id: string;
    category: string;
    risk: string;
    network: string;
    requires_human_approval: boolean;
    enabled: boolean;
  }>;
}

export interface ReadyHealth {
  status: string;
  database: string;
  audit_chain: string;
  secret_master_key: string;
  workers_enabled: boolean;
  active_validation_enabled: boolean;
}

export interface Project {
  id: string;
  name: string;
  description: string;
  owner_id: string;
  classification: "internal" | "confidential" | "client_restricted";
  namespace: string;
  external_processing_allowed: boolean;
  engagement_count: number;
  model_count: number;
  created_at: string;
  updated_at: string;
}

export interface Engagement {
  id: string;
  version: number;
  project_id: string;
  name: string;
  target_url: string;
  authorization_reference: string;
  environment: "production" | "isolated_lab";
  scope: {
    include: Array<{ scheme: string; host: string; port: number | null; path_prefix: string }>;
    exclude: Array<{ scheme: string; host: string; port: number | null; path_prefix: string }>;
    lab_hosts: string[];
  };
  allowed_capabilities: string[];
  task_categories: string[];
  budget: {
    max_requests: number;
    max_wall_seconds: number;
    max_tokens: number;
    max_tasks: number;
  };
  data_handling: {
    external_processing_allowed: boolean;
    allowed_model_providers: string[];
    trace_export_allowed: boolean;
  };
  window_start: string;
  window_end: string;
  approved_by: string;
  approved_at: string;
  pinned_digest: string;
  digest_note: string;
  status: "approved" | "suspended" | "revoked";
}

export interface ProviderSpec {
  kind: string;
  display_name: string;
  description: string;
  external: boolean;
  requires_api_key: boolean;
  requires_base_url: boolean;
  requires_api_version: boolean;
  default_base_url: string | null;
  default_model: string;
  sample_models: string[];
}

export interface ModelConfig {
  id: string;
  project_id: string;
  provider: string;
  model_name: string;
  display_name: string;
  base_url: string | null;
  api_version: string | null;
  external: boolean;
  secret_configured: boolean;
  secret_masked_hint: string | null;
  is_default: boolean;
  enabled: boolean;
  last_tested_at: string | null;
  last_test_status: string | null;
  max_output_tokens: number;
  timeout_seconds: number;
  token_budget: number | null;
  tokens_used: number;
  last_test_latency_ms: number | null;
  last_test_error: string | null;
  last_test_preview: string | null;
  created_at: string;
  updated_at: string;
}

export interface ModelTestResult {
  ok: boolean;
  provider: string;
  model: string;
  latency_ms: number;
  preview: string | null;
  error_kind: string | null;
  error: string | null;
  deterministic: boolean;
}

export type RegistryKind = "prompt" | "skill" | "tool" | "agent";

export interface RegistryEntry {
  id: string;
  kind: RegistryKind;
  entry_id: string;
  version: string;
  name: string;
  description: string;
  content_text: string;
  metadata: Record<string, unknown>;
  content_digest: string;
  digest_note: string;
  trust_level: string;
  status: string;
  reviewed_by: string | null;
  reviewed_at: string | null;
  created_by: string;
  created_at: string | null;
}

export interface TaskItem {
  id: string;
  project_id: string;
  engagement_id: string | null;
  title: string;
  category: string;
  status: string;
  current_message: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface TaskEventItem {
  seq: number;
  event_id: string;
  project_id: string;
  task_id: string | null;
  event_type: string;
  status: string;
  message: string;
  actor_id: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface AuditResponse {
  chain_verified: boolean;
  problems: string[];
  integrity_note: string;
  events: Array<{
    seq: number;
    event_id: string;
    at: string;
    actor_id: string;
    actor_kind: string;
    action: string;
    outcome: string;
    subject_id: string | null;
    details: Record<string, unknown>;
    hash: string;
  }>;
}

// ------------------------------------------------------------ Phase 4: mapping/coverage
export type Basis = "observed" | "inferred" | "analyst";
export type CoverageStateName =
  | "not_assessed"
  | "planned"
  | "pending_approval"
  | "in_progress"
  | "passed"
  | "failed"
  | "blocked"
  | "not_applicable"
  | "inconclusive";

export interface GraphNodeData {
  id: string;
  kind: string;
  key: string;
  label: string;
  basis: Basis;
  confidence: string;
  attributes: Record<string, unknown>;
  evidence_ids: string[];
  inferred_by: string | null;
  rationale: string | null;
  correction_id: string | null;
}

export interface GraphEdgeData {
  id: string;
  kind: string;
  source: string;
  target: string;
  basis: Basis;
  confidence: string;
  rationale: string | null;
}

export interface AppGraph {
  nodes: GraphNodeData[];
  edges: GraphEdgeData[];
  warnings: string[];
  digest: string;
  basis_note: string;
}

export interface Ratio {
  numerator: number;
  denominator: number;
  value: number | null;
}

export interface CoverageSummaryData {
  total: number;
  by_state: Record<CoverageStateName, number>;
  in_scope: number;
  conclusive: number;
  open: number;
  coverage: Ratio;
  pass_rate: Ratio;
  definitions?: Record<string, string>;
}

export interface FeatureSummary {
  id: string;
  label: string;
  category: string;
  feature_type: string;
  basis: Basis;
  confidence: string;
  coverage_state: CoverageStateName;
  coverage: CoverageSummaryData;
  counts: Record<string, number>;
}

export interface FeatureTree {
  categories: Array<{ category: string; features: FeatureSummary[] }>;
  coverage: CoverageSummaryData;
  warnings: string[];
  basis_note: string;
  feature_types: string[];
}

export interface BriefNode {
  id: string;
  kind: string;
  label: string;
  basis: Basis;
  confidence: string;
  attributes: Record<string, unknown>;
  evidence_ids: string[];
  rationale: string | null;
  link_basis?: Basis;
}

export interface CoverageItemData {
  test_case_id: string;
  test_case_version: string;
  title: string;
  objective_area: string;
  applicability: "applicable" | "conditional";
  unmet_prerequisites: string[];
  approval_requirement: string;
  review_method: string;
  state: CoverageStateName;
  effective_state: CoverageStateName;
  stale_reason: string | null;
  evidence_ids: string[];
  reason: string | null;
  updated_by: string | null;
  updated_at: string | null;
  references?: KReference[];
}

export interface FeatureDetail extends FeatureSummary {
  pages: BriefNode[];
  endpoints: BriefNode[];
  methods: BriefNode[];
  forms: BriefNode[];
  fields: BriefNode[];
  workflows: BriefNode[];
  roles: BriefNode[];
  auth_requirements: Array<{
    endpoint_id: string;
    endpoint: string;
    requirement: string;
    basis: Basis;
    confidence: string;
    rationale: string | null;
  }>;
  evidence_ids: string[];
  test_cases: CoverageItemData[];
}

export interface CoverageMatrixData {
  catalog_version: string;
  summary: CoverageSummaryData;
  by_objective_area: Record<string, CoverageSummaryData>;
  features: Array<{
    id: string;
    label: string;
    category: string;
    coverage_state: CoverageStateName;
    summary: CoverageSummaryData;
    items: CoverageItemData[];
  }>;
}

// ------------------------------------------------------------ Phase 5: knowledge
export interface KCollection {
  id: string;
  name: string;
  description: string;
  visibility: "global" | "project" | "private";
  project_id: string | null;
  owner_id: string;
  status: "active" | "revoked";
  allow_external_embedding: boolean;
}

export interface KDocument {
  id: string;
  collection_id: string;
  title: string;
  source_type: string;
  declared_format: string;
  status: "pending_review" | "approved" | "rejected" | "revoked" | "deleted";
  chunk_count: number;
  page_count: number | null;
  index_version: number;
  embedding_model: string | null;
  limitations: string[];
  owner_id: string;
  sha256: string;
}

export interface KCitation {
  document_id: string;
  document_title: string;
  document_sha256: string;
  chunk_id: string;
  chunk_sha256: string;
  page_start: number | null;
  page_end: number | null;
  line_start: number | null;
  line_end: number | null;
  section: string | null;
  quote: string;
}

export interface KHit {
  citation: KCitation;
  locator: string;
  text: string;
  score: number;
  vector_score: number;
  keyword_score: number;
  source_type: string;
  suspicious_instructions: string[];
}

export interface KReference {
  method: "graph" | "hybrid";
  via: string;
  document_title: string;
  locator: string;
  quote: string;
}

export interface KCandidate {
  id: string;
  kind: string;
  source_label: string;
  target_label: string;
  evidence_chunk_id: string | null;
}

export interface MemoryItemData {
  id: string;
  version: number;
  kind: string;
  title: string;
  body: string;
  visibility: "private" | "project";
  status: "proposed" | "approved" | "revoked" | "superseded";
  author_id: string;
  source_engagement_id: string;
}
