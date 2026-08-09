export interface AssessRequest {
  name: string;
  jurisdiction: string;
  entity_type: string;
  processes_card_payments: boolean;
  eu_nexus: boolean;
  employee_count: number;
  hipaa_covered_entity: boolean;
}

export interface RegulationControl {
  title: string;
  status: string;
  findings: string[];
}

export interface RegulationReport {
  regulation_id: string;
  regulation_name: string;
  institution_name: string;
  assessed_at: string;
  overall_status: string;
  risk_score: number;
  applicable: boolean;
  recommendations: string[];
  controls: Record<string, RegulationControl>;
}

export type AssessResponse = Record<string, RegulationReport>;

export interface AuditStatus {
  [key: string]: unknown;
}

export interface AuditChain {
  entries: Array<Record<string, unknown>>;
  error?: string;
}

export interface KeyCheckResult {
  ok: boolean;
  findings: string[];
  key_algorithm: string | null;
  key_age_days: number | null;
  round_trip_passed: boolean | null;
}

export interface KeyReplaceResult {
  ok: boolean;
  algorithm: string;
  public_key: string;
}

export interface RotationManifest {
  rotated_at: string;
  new_algorithm: string;
  old_algorithm: string;
  chain_of_custody_signed: boolean;
  action: string;
  [key: string]: unknown;
}

export type SarFormat = "pdf" | "xml" | "json";
export type SarFilingType = "INITIAL" | "CORRECT" | "JOINT";

export interface MonitorJob {
  job_id: string;
  regulation_id: string;
  cron: string;
  profile: AssessRequest;
  last_run: string | null;
  last_status: string | null;
}

export interface CreateMonitorRequest {
  regulation: string;
  schedule: string;
  name: string;
  jurisdiction: string;
  entity_type: string;
  processes_card_payments: boolean;
  eu_nexus: boolean;
  employee_count: number;
  hipaa_covered_entity: boolean;
}

/**
 * Per-source liveness is tri-state: true = live data loaded, false = attempted
 * and fell back to static data, null = never attempted (e.g. no FinCEN key).
 */
export interface SanctionsStatus {
  sanctions_cache_status: string;
  ofac_live: boolean | null;
  unsc_live: boolean | null;
  uk_live: boolean | null;
  fincen_live: boolean | null;
  fincen_api_key_configured: boolean;
}

export interface ComplianceRow {
  section: string;
  description: string;
  module: string;
  configured: boolean;
}

export interface ValidateRulesResult {
  valid: boolean;
  rule_count: number;
  errors: string[];
}

export interface BenchmarkResult {
  /** What the caller asked for. */
  requested_algorithm?: string;
  /** What actually ran — QuantumSafeSigner falls back to RSA-4096 without liboqs. */
  effective_algorithm?: string;
  /** True when a post-quantum algorithm was requested but RSA-4096 ran instead. */
  fallback_active?: boolean;
  key_generation: { avg_ms: number; samples: number };
  signing: { avg_ms: number; samples: number };
}

export interface TrainModelResult {
  metrics: Record<string, number>;
  model_path: string;
}

// --- Compliance programme ---------------------------------------------------

export interface VendorRecord {
  vendor_id: string;
  name: string;
  service_type: string;
  contact_email: string;
  risk_level: string;
  registered_at: string;
  last_assessed_at: string | null;
  contract_expiry: string | null;
  contract_requirements: string[];
  assessment_findings: string[];
  status: string;
}

export interface VendorReport {
  compliance_pct: number;
  compliant_vendors: number;
  total_vendors?: number;
  generated_at: string;
  overdue_assessments: VendorRecord[];
  expired_contracts: VendorRecord[];
  [key: string]: unknown;
}

export interface TrainingRecord {
  employee_id: string;
  course_id: string;
  status: string;
  assigned_at: string;
  due_date: string;
  completed_at: string | null;
  score: number | null;
}

export interface EmployeeSummary {
  employee_id: string;
  total_assigned: number;
  completed: number;
  pending: number;
  overdue: number;
  /** Progress through what was assigned — not the same as being compliant. */
  compliance_pct: number;
  required_total: number;
  required_completed: number;
  required_pct: number;
  is_compliant: boolean;
  required_courses: string[];
  records: TrainingRecord[];
}

export interface ChangeRecord {
  change_id: string;
  change_type: string;
  component: string;
  description: string;
  changed_by: string;
  ticket_id: string | null;
  timestamp: string;
  hostname: string;
  [key: string]: unknown;
}

export interface ManagedEntry {
  path: string;
  type: "file" | "directory" | "symlink";
  size_bytes: number | null;
}

export interface ManagedListing {
  root: string;
  entries: ManagedEntry[];
}

export interface InventoryRecord {
  path: string;
  size_bytes: number;
  pii_types_found: string[];
  classification: string;
  last_modified: string;
}

export interface InventoryReport {
  scanned_at: string;
  root_directory: string;
  total_files: number;
  sensitive_files: number;
  restricted_files: number;
  public_files: number;
  records: InventoryRecord[];
}

export interface ComplianceControl {
  section: string;
  title: string;
  status: string;
  last_audit: string;
  next_audit: string;
  findings: string[];
  remediation_required: boolean;
}

export interface ComplianceCheckResult {
  institution_name: string;
  report_date: string;
  next_review_date: string;
  overall_status: string;
  risk_score: number;
  recommendations: string[];
  controls: Record<string, ComplianceControl>;
}

// --- AML graph --------------------------------------------------------------

export interface AmlPattern {
  pattern_type: string;
  entities: string[];
  transaction_ids: string[];
  confidence: number;
  description: string;
}

export interface AmlPatterns {
  pattern_count: number;
  patterns: AmlPattern[];
}

export interface GlbaSections {
  sections: Record<string, string>;
  count: number;
  /** False means this build's requirements table has drifted from the rule. */
  requirements_table_complete: boolean;
}

export interface MonitorStatus {
  running: boolean;
  job_count: number;
  jobs_ever_run: number;
  last_run: string | null;
}
