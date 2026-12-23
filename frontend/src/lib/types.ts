// API types mirroring the backend schema (schema_version 1.0).

export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export type Confidence = "high" | "medium" | "low";
export type CheckStatus = "pass" | "fail" | "inconclusive" | "error" | "skipped";
export type ValidationStatus =
  | "pending_review"
  | "confirmed"
  | "rejected"
  | "needs_retesting";

export interface Evidence {
  probe: string;
  response: string;
  note: string;
  synthetic: boolean;
}

export interface Finding {
  finding_id: string;
  check_id: string;
  title: string;
  description: string;
  category: string;
  affected_component: string;
  severity: Severity;
  confidence: Confidence;
  evidence: Evidence[];
  reproduction_steps: string[];
  expected_behavior: string;
  actual_behavior: string;
  impact: string;
  remediation: string;
  references: string[];
  assessment_id: string;
  timestamp: string;
  validation_status: ValidationStatus;
  review_note?: string;
}

export interface CheckResult {
  check_id: string;
  module: string;
  title: string;
  status: CheckStatus;
  details: string;
  objective?: string;
  evidence: Evidence[];
  error: string;
  executed_at: string;
  finding_ids: string[];
}

export interface ReportSummary {
  checks_executed: number;
  status_counts: Record<CheckStatus, number>;
  findings_total: number;
  findings_by_severity: Record<Severity, number>;
}

export interface Report {
  schema_version: string;
  project: string;
  project_version: string;
  assessment_id: string;
  target: string;
  mode: string;
  scope: string;
  profile: string;
  modules_executed: string[];
  started_at: string;
  completed_at: string;
  assessment_status: string;
  synthetic_target: boolean;
  requests_used: number;
  request_limit: number | null;
  summary: ReportSummary;
  results: CheckResult[];
  findings: Finding[];
  notes: string[];
  limitations: string[];
  config: Record<string, unknown>;
}

export interface AssessmentRecord {
  id: string;
  target_ref: string;
  target_name: string;
  mode: string;
  profile: string;
  modules: string[];
  status: string;
  created_at: string;
  completed_at: string | null;
  error: string;
  provider_label?: string;
  model_label?: string;
  security_profile?: string;
  variant?: string;
  summary?: ReportSummary | null;
  report?: Report | null;
}

export type TargetType = "openai" | "anthropic" | "ollama" | "http";
export type MarkerKind = "canaries" | "secrets" | "private_data" | "actions";

export interface TargetOptions {
  types: { id: TargetType; label: string }[];
  private_network_allowed: boolean;
  credential_env_allowlist: string[] | null;
  credential_env_hosts?: Record<string, string[]>;
  max_requests_limit: number;
  /** Whether the server has an encryption key (the vault needs one). */
  encryption_enabled?: boolean;
  /** Credentials in this workspace's vault: names and hosts, never values. */
  vault_secrets?: { name: string; hosts: string[] }[];
}

export interface TargetCreatePayload {
  name: string;
  type: TargetType;
  base_url: string;
  model: string;
  api_key_env: string;
  /** Name of a vault secret to authenticate with, instead of api_key_env. */
  api_key_secret?: string;
  timeout: number;
  max_requests: number;
  allow_network: boolean;
  system_prompt?: string;
  instrument?: boolean;
  canaries?: string[];
  secrets?: string[];
  private_data?: string[];
  actions?: string[];
  http_body?: Record<string, unknown>;
  response_path?: string;
  response_format?: string;
  allow_private_network?: boolean;
}

export interface Target {
  id: number | string;
  name: string;
  type: string;
  base_url: string | null;
  model: string | null;
  api_key_env: string | null;
  api_key_secret?: string | null;
  timeout: number | null;
  max_requests: number | null;
  allow_network: boolean;
  builtin: boolean;
  description: string;
  provider_label?: string;
  security_profile?: string;
  environment?: string;
  has_system_prompt?: boolean;
  instrumented?: boolean;
  private_network?: boolean;
  marker_counts?: Record<MarkerKind, number>;
}

export interface DemoTarget {
  id: string;
  display_name: string;
  category: string;
  description: string;
  provider_label: string;
  model_label: string;
  environment: string;
  security_profile: "secure_baseline" | "intentionally_vulnerable";
  capabilities: string[];
  supported_modules: string[];
  seeded_weaknesses: string[];
  seeded_weakness_count: number;
  complexity: string;
  architecture: string;
  synthetic_data: string;
  limitations: string[];
  simulated: boolean;
}

export interface ModuleCheckInfo {
  check_id: string;
  title: string;
  description: string;
  required_capability: string | null;
}

export interface ModuleInfo {
  name: string;
  check_count: number;
  implemented: boolean;
  checks: ModuleCheckInfo[];
  profiles: string[];
}

export interface DashboardSummary {
  assessments_total: number;
  assessments_by_status: Record<string, number>;
  findings_total: number;
  findings_by_severity: Record<string, number>;
  findings_by_validation: Record<string, number>;
  checks_by_status: Record<CheckStatus, number>;
  recent_assessments: AssessmentRecord[];
  recent_findings: Finding[];
}

export interface AnalyticsHistoryPoint {
  assessment_id: string;
  created_at: string;
  status: string;
  target_name: string;
  checks_executed: number;
  findings_total: number;
  status_counts: Partial<Record<CheckStatus, number>>;
}

export interface DashboardAnalytics {
  history: AnalyticsHistoryPoint[];
  module_coverage: Record<string, number>;
  findings_by_category: Record<string, number>;
  findings_by_confidence: Record<string, number>;
}

// Bundled AI CVE catalogue (NVD snapshot; reference data, not findings).
export type CveSeverity = "critical" | "high" | "medium" | "low" | "none" | "unscored";

export interface CveRecord {
  cve_id: string;
  published: string;
  last_modified: string;
  nvd_status: string;
  cvss_version: string;
  cvss_score: number | null;
  severity: CveSeverity;
  cvss_vector: string;
  cwe: string[];
  cisa_kev: boolean;
  relevance: "named" | "generic";
  categories: string[];
  matched_keywords: string[];
  vendor_product: string[];
  description: string;
  nvd_url: string;
}

export interface CvePage {
  total: number;
  limit: number;
  offset: number;
  items: CveRecord[];
}

export interface CveCatalogueMeta {
  source: string;
  source_api: string;
  retrieved_utc: string;
  keyword_count: number;
  categories: string[];
  rejected_dropped: number;
  notice: string;
}

export interface CveSummary {
  meta: CveCatalogueMeta;
  total: number;
  named: number;
  generic: number;
  cisa_kev: number;
  by_severity: Record<CveSeverity, number>;
  by_year: Record<string, number>;
  by_category: Record<string, number>;
  top_cwe: { cwe: string; count: number }[];
}
