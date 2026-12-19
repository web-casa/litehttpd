export type ViewId = 'dashboard' | 'defense' | 'htaccess' | 'ols' | 'sites' | 'settings';
export type Theme = 'dark' | 'light';
export type Locale = 'en' | 'zh';

export interface HealthResponse {
  ok: boolean;
  version: string;
  release_ui: boolean;
  ols_running: boolean;
  shm_available: boolean;
  tls_expires_at: string;
  audit_write_errors?: number;
}

export interface SetupStatus {
  needs_setup: boolean;
  locked: boolean;
  expired: boolean;
  expires_at?: string;
  failed_attempts: number;
}

export interface AuthResponse {
  username: string;
  csrf_token: string;
  expires_at?: string;
}

export interface PasswordChangeResponse {
  ok: boolean;
  csrf_token: string;
}

export interface ShmMetrics {
  available: boolean;
  generation: number;
  started_at: number;
  feature_flags: number;

  // CL1
  requests_total: number;
  htaccess_evals_total: number;
  htaccess_cache_hits_total: number;
  htaccess_cache_misses_total: number;

  // CL2
  bc_triggered_total: number;
  bc_trigger_rate_total: number;
  bc_trigger_bruteforce_total: number;
  bc_trigger_conn_total: number;
  bc_trigger_error_total: number;
  bc_trigger_preset_total: number;
  bc_denied_total: number;
  bc_fw_escalations_total: number;

  // CL3
  pow_issued_total: number;
  pow_passed_total: number;
  pow_failed_total: number;
  altcha_issued_total: number;
  altcha_passed_total: number;
  altcha_failed_total: number;
  altcha_replay_total: number;
  bc_fail_closed_total: number;

  // CL4
  ratelimit_allowed_total: number;
  ratelimit_blocked_total: number;
  ratelimit_fw_escalations_total: number;
  bruteforce_failures_total: number;
  bruteforce_blocked_total: number;
  bruteforce_fw_escalations_total: number;

  // CL5
  auth_passed_total: number;
  auth_denied_total: number;
  esi_responses_total: number;
  esi_includes_static_total: number;
  esi_includes_dynamic_total: number;
  esi_includes_failed_total: number;

  // CL6
  has_cl6: boolean;
  auth_cache_hits_total: number;
  auth_cache_misses_total: number;
  firewalld_notify_errors_total: number;
  altcha_table_saturated_total: number;
  esi_includes_chunked_total: number;

  // CL7
  has_cl7: boolean;
  policy_sig_verified_total: number;
  policy_sig_failed_total: number;
  policy_parse_errors_total: number;
  policy_lkg_fallback_total: number;
  ai_policy_allowed_total: number;
  ai_policy_denied_total: number;
  ai_policy_payment_total: number;
  ai_policy_challenged_total: number;

  // CL8
  has_cl8: boolean;
  verified_bot_rfc9421_total: number;
  verified_bot_cidr_total: number;
  verified_bot_spoofed_total: number;
  verified_bot_sig_failed_total: number;
  verified_bot_replay_blocked_total: number;
  bot_score_high_total: number;

  // CL9
  has_cl9: boolean;
  policy_epoch: number;
  dir_plan_hits_total: number;
  stat_cache_hits_total: number;
  stat_cache_neg_hits_total: number;
}

export interface SystemStats {
  cpu_percent: number;
  mem_total_bytes: number;
  mem_avail_bytes: number;
  mem_used_bytes: number;
  mem_used_percent: number;
  load_1: number;
  load_5: number;
  load_15: number;
  uptime_secs: number;
  ols_master_pid: number;
  ols_workers: number;
  ols_running: boolean;
}

export interface MetricsResponse {
  timestamp: string;
  shm: ShmMetrics;
  system: SystemStats;
  shm_error?: string;
}

export interface StreamMetricsEvent {
  ts: string;
  shm: ShmMetrics;
  system: SystemStats;
}

export interface DefenseConfig {
  enabled: string;
  stat_cache_ttl_ms: string;
  bot_challenge: string;
  altcha: string;
  rate_limit: string;
  ai_policy: string;
  verified_bot: string;
  policy_sign_mode: string;
  extra_params?: Record<string, string>;
}

export interface PolicyStatusInfo {
  binary_installed: boolean;
  version?: string;
  policy_epoch: number;
  shm_available: boolean;
}

export interface DefenseResponse {
  etag?: string;
  defense: DefenseConfig;
  policy_status: PolicyStatusInfo;
  warning?: string;
}

export interface BanEntry {
  ip: string;
  source: string;
  blocked_at: number;
  ttl: number | null;
  remaining_secs: number | null;
}

export interface FirewalldTotals {
  'bot-challenge': number;
  'brute-force': number;
  manual: number;
  'rate-limit': number;
}

export interface FirewalldStatus {
  backend: string;
  uptime_secs: number;
  active_count: number;
  active_cidr_count: number;
  totals: FirewalldTotals;
  entries?: BanEntry[];
}

export interface HtaccessFileItem {
  site: string;
  doc_root: string;
  rel_path: string;
  exists: boolean;
}

export interface HtaccessFileResponse {
  site: string;
  path: string;
  content: string;
  etag?: string;
  exists: boolean;
}

export interface HtaccessSaveResponse {
  ok: boolean;
  etag: string;
  epoch_bumped: boolean;
  policy_epoch: number;
  epoch_warning?: string;
}

export interface AuditFinding {
  file?: string;
  line: number;
  status: string;
  severity?: string;
  rule_id: string;
  directive: string;
  raw: string;
  evidence?: string;
  message: string;
  suggestion: string;
  remediation?: string;
}

export interface AuditFileReport {
  path: string;
  supported: number;
  partial: number;
  unsupported: number;
  findings: AuditFinding[];
}

export interface AuditSummary {
  files_scanned: number;
  supported: number;
  partial: number;
  unsupported: number;
  errors?: number;
  warnings?: number;
  infos?: number;
  uncertain?: number;
  strict_failed: boolean;
}

export interface AuditReport {
  version: string;
  mode?: string;
  target?: string;
  summary: AuditSummary;
  findings?: AuditFinding[];
  files?: AuditFileReport[];
}

export interface ExplainWalked {
  path: string;
  exists: boolean;
  directives: number;
  sig_status: string;
  sig_kid: string;
  sig_version: number;
  parse_errors: number;
}

export interface ExplainStageEvent {
  stage: string;
  line: number;
  directive: string;
  outcome: string;
  fidelity: string;
  detail: string;
}

export interface ExplainReport {
  version?: string;
  fidelity?: string;
  request?: {
    root: string;
    uri: string;
    query_string: string;
    method: string;
    ip: string;
    host: string;
    https: boolean;
    headers?: Array<{ name: string; value: string }>;
  };
  walked?: ExplainWalked[];
  blocked_by_override?: Array<{ file: string; line: number; directive: string; reason: string }>;
  shadowed?: Array<{ file: string; line: number; directive: string; reason: string }>;
  stages?: ExplainStageEvent[];
  verified_bot?: {
    active: boolean;
    verified?: boolean;
    spoofed?: boolean;
    result?: string;
    bot_id?: string;
    method?: string;
    assurance?: string;
    category?: string;
    effective_ip?: string;
    bot_score?: number;
    reasons?: string;
  };
  verdict?: {
    status: number;
    uri: string;
    query_string: string;
    rewritten: boolean;
    location: string | null;
    www_authenticate: string | null;
    content_type: string | null;
  };
  response_headers?: Array<{ name: string; value: string }>;
  env?: Array<{ name: string; value: string }>;
  php_ini?: Array<{ name: string; value: string; type: number }>;
  logs?: Array<{ level: number; message: string }>;
  assertions?: Array<{ check: string; passed: boolean; detail: string }>;
}

export interface ServerTuning {
  httpd_workers: string;
  max_connections: string;
  max_ssl_connections: string;
  enable_gzip_compress: string;
  enable_br_compress: string;
}

export interface ExtProcessor {
  name: string;
  type: string;
  address: string;
  max_conns: string;
  instances: string;
  persist_conn: string;
  backlog: string;
  php_lsapi_children: string;
}

export interface ListenerInfo {
  name: string;
  address: string;
  secure: string;
  maps: string[];
}

export interface VHostInfo {
  name: string;
  vh_root: string;
  config_file: string;
}

export interface OLSConfigResponse {
  path: string;
  etag: string;
  raw: string;
  parse_error?: string;
  tuning?: ServerTuning;
  ext_processors?: ExtProcessor[];
  listeners?: ListenerInfo[];
  vhosts?: VHostInfo[];
}

export interface ConfigTestResult {
  ok: boolean;
  exit_code: number;
  errors: string[];
  warnings: string[];
  raw: string;
}

export interface ApplyResult {
  prev_etag?: string;
  etag: string;
  snapshot_id: string;
  audit?: AuditReport;
  audit_note?: string;
  config_test: ConfigTestResult;
  reload_output?: string;
  rolled_back: boolean;
  rollback_error?: string;
  policy_epoch?: number;
  epoch_bumped: boolean;
}

export interface SnapshotMeta {
  id: string;
  created_at: string;
  target_path: string;
  sha256: string;
  uid: number;
  gid: number;
  mode: number;
  size: number;
  note?: string;
}

export type SiteTemplate = 'static' | 'wordpress' | 'proxy';

export interface Site {
  name: string;
  domain: string;
  template: SiteTemplate;
  doc_root: string;
  vh_root: string;
  vh_conf_path: string;
  upstream_port?: number;
  ssl_enabled: boolean;
  cert_path?: string;
  key_path?: string;
  created_at: string;
}

export interface IssuedCert {
  domain: string;
  cert_path: string;
  key_path: string;
  not_after: string;
  reused: boolean;
}

export interface Settings {
  ip_allowlist: string[];
  secret_path_prefix: string;
  panel_domain: string;
  acme_staging: boolean;
  acme_email?: string;
}

export interface SettingsResponse {
  settings: Settings;
  tls_fingerprint: string;
  tls_expires_at: string;
}

export interface AuditEvent {
  ts: string;
  actor: string;
  action: string;
  target?: string;
  result: string;
  remote_ip?: string;
  detail?: string;
}

export interface ToastMessage {
  id: number;
  kind: 'ok' | 'err' | 'warn' | 'info';
  text: string;
}
