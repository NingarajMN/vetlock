export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type ThemeMode = "light" | "dark" | "system";

export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    remediation?: string;
  };
}

export interface HealthResponse {
  status: string;
  vetlock_version: string;
  offline_mode: boolean;
  telemetry_enabled: boolean;
  live_connect_enabled: boolean;
}

export interface CoverageStats {
  configs_scanned: number;
  configs_failed: number;
  schemas_scanned: number;
  schemas_failed: number;
  skills_scanned: number;
  skills_failed: number;
  skipped: number;
}

export interface ScanErrorItem {
  target_kind: string;
  path: string;
  message: string;
  failure_code: string | null;
  is_failure: boolean;
}

export interface ScanRun {
  id: number;
  started_at: string;
  finished_at: string | null;
  status: "running" | "completed" | "failed";
  vetlock_version: string;
  workspace_path: string;
  policy_path: string | null;
  incomplete_scan: boolean;
  coverage: CoverageStats;
  summary: Record<Severity, number>;
  warnings: string[];
  errors?: ScanErrorItem[];
  finding_count?: number;
}

export interface FindingItem {
  id: number;
  scan_id: number;
  rule_id: string;
  severity: Severity;
  severity_rank: number;
  target_key: string;
  tool: string | null;
  source: string | null;
  message: string;
  evidence: string;
  fingerprint: string;
  rule?: {
    rule_id: string;
    name: string;
    shortDescription: string;
    remediation: string;
  } | null;
}

export interface HistoryEvent {
  event: "added" | "removed" | "changed" | "pin_drift";
  scan_id: number;
  observed_at: string;
  target_kind: string;
  target_key: string;
  client?: string;
  source_path: string | null;
  old_sha256?: string | null;
  new_sha256?: string | null;
  rule_id?: string;
  severity?: Severity;
  message?: string;
}

export interface OverviewResponse {
  has_scans: boolean;
  discovered_clients_count: number;
  mcp_server_count: { total: number; stdio: number; http: number };
  installed_skills_count: number;
  findings_by_severity: Record<Severity, number>;
  policy_compliance: {
    configured: boolean;
    policy_path: string | null;
    source: string;
    status: string;
    violation_count: number | null;
    checked_at: string | null;
  };
  recent_changes: HistoryEvent[];
  last_successful_scan_at: string | null;
  last_scan_id: number | null;
  scan_completeness: {
    complete: boolean | null;
    coverage: CoverageStats | null;
    error_count: number;
    failure_codes: string[];
  };
  guard_summary: {
    installed_clients: string[];
    managed_clients: string[];
    mdm_active: boolean;
    errors: number;
  };
  scan_running: boolean;
}

export interface Paginated<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface InventoryServer {
  client: string;
  name: string;
  transport: "stdio" | "http";
  source_path: string;
  scope?: string | null;
  command?: string | null;
  args?: string[];
  env_keys?: string[];
  url?: string | null;
  header_keys?: string[];
}

export interface InventorySkill {
  client: string;
  name: string;
  path: string;
  size_bytes?: number | null;
  companion_count?: number;
}

export interface InventoryResponse {
  collected: boolean;
  bundle: {
    generated_at: string;
    hostname: string;
    platform: string;
    summary: { users: number; servers: number; skills: number; errors: number };
    users: Array<{
      username: string;
      home_dir: string;
      servers: InventoryServer[];
      skills: InventorySkill[];
      errors: string[];
    }>;
    errors: string[];
  } | null;
}

export interface PolicyCurrentResponse {
  configured: boolean;
  source: string;
  policy_path: string | null;
  valid: boolean | null;
  policy: Record<string, unknown> | null;
  error: { code: string; message: string } | null;
  last_check: {
    checked_at: string;
    policy_path: string;
    status: string;
    violation_count: number;
    incomplete_scan: boolean;
  } | null;
}

export interface CompilePreviewResponse {
  policy_path: string;
  source: string;
  has_unsupported: boolean;
  written_files: string[];
  targets: Array<{
    ide: string;
    filename: string;
    payload: Record<string, unknown>;
    validation_error: string | null;
    compatibility: Array<{
      ide: string;
      control: string;
      status: string;
      detail: string;
    }>;
  }>;
}

export interface RegistryTargetItem {
  canonical_id_hash: string;
  canonical_id: string;
  kind: string;
  display_name: string;
  endpoint_or_pkg: string;
  grade: string;
  score: number | null;
  freshness_status: string;
  confidence: string;
  drift_count: number;
  latest_snapshot_at: string | null;
}

export interface GuardStatusResponse {
  statuses: Array<{
    client: string;
    scope: string;
    target_path: string;
    exists: boolean;
    installed: boolean;
    events: string[];
    error: string | null;
  }>;
  mdm_settings: {
    policy_path: string | null;
    fail_mode: string | null;
    managed_by: string | null;
    source: string | null;
    warnings: string[];
    is_configured: boolean;
  };
}

export interface SettingsResponse {
  workspace_paths: string[];
  policy_path: string | null;
  pins_path: string | null;
  observatory_db_path: string | null;
  guard_audit_log_path: string | null;
  theme: ThemeMode;
  retention_scans: number;
  defaults: {
    pins_path: string;
    observatory_db_path: string;
    dashboard_db_path: string;
  };
  privacy: {
    offline_mode: boolean;
    telemetry_enabled: boolean;
    live_connect_enabled: boolean;
    bind: string;
  };
}
