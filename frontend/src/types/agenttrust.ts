export type ScanStatus =
  | 'QUEUED'
  | 'VALIDATING_TARGET'
  | 'FETCHING_MANIFEST'
  | 'PARSING_MANIFEST'
  | 'FETCHING_NETWORK'
  | 'FETCHING_LINKS'
  | 'VALIDATING_NETWORK'
  | 'BUILDING_GRAPH'
  | 'RUNNING_RULES'
  | 'CHECKING_CONFORMANCE'
  | 'FINALIZING'
  | 'COMPLETED'
  | 'COMPLETED_WITH_WARNINGS'
  | 'FAILED'
  | 'CANCELLED';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type Confidence = 'CONFIRMED' | 'LIKELY' | 'HEURISTIC' | 'NOT_ASSESSED';
export type ConformanceStatus = 'CONFORMANT' | 'NON_CONFORMANT' | 'PARTIAL' | 'NOT_PROFILED';

export interface CategoryScore {
  key: string;
  label: string;
  weight: number;
  score: number;
  penalty: number;
}

export interface ScanSummary {
  trust_score: number;
  trust_classification: string;
  insufficient_evidence: boolean;
  category_scores?: CategoryScore[];
  risk_index: number;
  risk_formula_version: string;
  risk_band: string;
  critical_present: boolean;
  coverage_percent: number;
  conformance_status: ConformanceStatus;
  critical_findings: number;
  high_findings: number;
  medium_findings: number;
  low_findings: number;
  info_findings: number;
  agent_count: number;
  external_peer_origin_count: number;
  mcp_descriptor_count: number;
  site_action_count: number;
  unresolved_ref_count: number;
  artifacts_retrieved: number;
  artifacts_not_assessed: number;
  external_peer_origins?: string[];
  limitations?: string[];
  unassessed_capabilities?: string[];
}

export interface ScanRun {
  id: string;
  target_url: string;
  target_origin: string;
  network_name?: string;
  profile_version: string;
  scanner_version: string;
  mode: string;
  status: ScanStatus;
  trust_score: number;
  trust_classification: string;
  insufficient_evidence: boolean;
  risk_index: number;
  risk_formula_version: string;
  risk_band: string;
  critical_present: boolean;
  coverage_percent: number;
  conformance_status: ConformanceStatus;
  summary?: ScanSummary;
  error_code?: string;
  error_message?: string;
  created_at: string;
  completed_at?: string;
  duration_ms: number;
}

export interface Finding {
  id: string;
  scan_id: string;
  rule_id: string;
  rule_version: string;
  category: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  status: string;
  affected_resource: string;
  artifact_url?: string;
  artifact_hash?: string;
  json_pointer?: string;
  evidence_redacted: string;
  explanation: string;
  potential_impact: string;
  preconditions: string;
  recommendation: string;
  owasp_mappings: string[];
  assessment_kind: string;
  points: number;
}

export interface GraphNode {
  id: string;
  label: string;
  node_type: string;
  network_name?: string;
  origin?: string;
  description?: string;
  declared_capabilities?: string[];
  input_schema_json?: string;
  output_schema_json?: string;
  tools_reachable?: string[];
  agents_callable?: string[];
  external_origins?: string[];
  finding_ids?: string[];
  max_severity?: string;
  source_artifact?: string;
  source_pointer?: string;
}

export interface GraphEdge {
  id: string;
  source_node: string;
  destination_node: string;
  edge_type: string;
  source_artifact: string;
  source_pointer: string;
  capability?: string;
  is_external: boolean;
  resolved_status: string;
  target_origin?: string;
}

export interface NormalizedGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface Artifact {
  id: string;
  artifact_type: string;
  source_url: string;
  final_url: string;
  content_sha256: string;
  content_type: string;
  byte_length: number;
  http_status: number;
  cors_status: string;
  etag?: string;
  last_modified?: string;
  redirect_chain?: string[];
  duration_ms: number;
  normalized_json?: string;
}

export interface PolicyProfile {
  id: string;
  name: string;
  version: number;
  allowed_origins: string[];
  denied_origins: string[];
  allowed_private_data_fields: string[];
  blocked_tools: string[];
  max_delegation_depth: number;
  max_remote_calls: number;
  max_concurrent_ops: number;
  max_execution_seconds: number;
  require_approval_new_origin: boolean;
  require_approval_external_mcp: boolean;
  require_approval_external_writes: boolean;
  require_approval_irreversible: boolean;
  deny_private_context_cross_network: boolean;
  deny_private_ip_destinations: boolean;
}

export interface PolicyEvalRequest {
  caller_origin: string;
  destination_origin: string;
  caller_network_identity: string;
  destination_network_identity: string;
  agent_name: string;
  tool_name: string;
  operation_effect: 'READ' | 'WRITE' | 'IRREVERSIBLE' | 'UNKNOWN';
  requested_capability: string;
  data_classes_requested: string[];
  is_remote: boolean;
  origin_known: boolean;
  user_approved_origin: boolean;
  delegation_depth: number;
  current_remote_calls: number;
  concurrent_ops: number;
  elapsed_seconds: number;
  transfer_byok_key?: boolean;
  override_caller_router?: boolean;
  broad_private_forwarding?: boolean;
  user_approved_irreversible?: boolean;
}

export interface PolicyDecision {
  input_request: PolicyEvalRequest;
  matched_rules: { rule_id: string; outcome: string; reason: string }[];
  final_decision: 'ALLOW' | 'ALLOW_WITH_RESTRICTIONS' | 'REQUIRE_APPROVAL' | 'DENY';
  reason: string;
  required_approvals: string[];
  fields_removed: string[];
  tools_restricted: string[];
  execution_limits: Record<string, number>;
  prevented_more_permissive: string;
  enforcement_scope_notice: string;
}

export interface AgentRecord {
  id: string;
  scan_id: string;
  network_name: string;
  agent_name: string;
  is_front_agent: boolean;
  node_type: string;
  description?: string;
  instruction_hash?: string;
  instruction_redacted?: string;
  function_schema_json?: string;
  metadata_json?: string;
  tools?: unknown[];
  class?: string;
  toolbox?: string;
  allow?: Record<string, unknown>;
  constraints?: {
    max_steps?: number;
    max_iterations?: number;
    max_execution_seconds?: number;
    max_attempts?: number;
    request_timeout_seconds?: number;
    max_message_history?: number;
  };
  source_pointer?: string;
}

export interface CapabilityRecord {
  id: string;
  scan_id: string;
  agent_name: string;
  capability_name: string;
  capability_type: string;
  endpoint_origin?: string;
  effect?: string;
  schema_json?: string;
  metadata_json?: string;
  source_pointer?: string;
}

export interface ComparisonResult {
  baseline_scan_id: string;
  current_scan_id: string;
  trust_delta: number;
  risk_delta: number;
  coverage_delta: number;
  changes: {
    change_type: string;
    resource: string;
    before?: string;
    after?: string;
    detail: string;
  }[];
  new_findings: Finding[];
  resolved_findings: Finding[];
  summary: Record<string, number>;
}

export interface RuleMeta {
  rule_id: string;
  rule_version: string;
  title: string;
  description: string;
  category: string;
  default_severity: Severity;
  default_confidence: Confidence;
  detection_logic: string;
  remediation_guidance: string;
  false_positive_notes: string;
  owasp_mappings: string[];
}

export interface ModelProfile {
  id: string;
  label: string;
  providerMode?: 'auto' | 'openai_compatible' | 'gemini';
  baseUrl: string;
  model: string;
  apiKey: string;
  timeoutSec: number;
  maxTokens: number;
  supportsToolCalling: boolean;
  supportsStructuredOutput: boolean;
}

export interface EnvLLMStatus {
  configured: boolean;
  provider: string;
  base_url: string;
  model: string;
  key_count: number;
}
