export type ViewId =
  | 'dashboard'
  | 'proxies'
  | 'sites'
  | 'traffic'
  | 'defense'
  | 'htaccess'
  | 'server'
  | 'system';

export type ThemeMode = 'system' | 'light' | 'dark';
export type Theme = 'light' | 'dark';
export type Locale = 'zh' | 'en';
export type QuickActionKind = 'proxy' | 'site' | 'listener';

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

export type UserRole = 'admin' | 'operator' | 'viewer';
export type SiteScopeMode = 'all' | 'restricted';

export interface AuthResponse {
  username: string;
  csrf_token: string;
  expires_at?: string;
  role?: UserRole;
  scopes?: string[];
  site_scope_mode?: SiteScopeMode;
  allowed_sites?: string[];
  totp_enabled?: boolean;
  recovery_codes_remaining?: number;
  session_id?: string;
  mfa_required?: boolean;
  challenge_token?: string;
}

export interface TOTPSetupResponse {
  secret_base32: string;
  otpauth_uri: string;
  qr_svg: string;
  expires_at?: string;
}

export interface TOTPEnableResponse {
  enabled: boolean;
  recovery_codes: string[];
  csrf_token: string;
  session_id?: string;
  expires_at?: string;
}

export interface TOTPDisableResponse {
  enabled: boolean;
}

export interface TOTPRecoveryRegenerateResponse {
  recovery_codes: string[];
  csrf_token?: string;
  session_id?: string;
}

export interface SessionView {
  id: string;
  username: string;
  role?: UserRole | string;
  remote_ip?: string;
  user_agent?: string;
  auth_method: 'password' | 'totp' | 'recovery_code' | string;
  created_at: string;
  last_seen: string;
  expires_at: string;
  is_current: boolean;
}

export interface UserView {
  username: string;
  user_gen?: number;
  role: UserRole;
  enabled: boolean;
  site_scope_mode: SiteScopeMode;
  allowed_sites: string[];
  totp_enabled: boolean;
  recovery_codes_remaining: number;
  last_login_at?: string;
  created_at: string;
  updated_at: string;
}

export interface CreateUserRequest {
  username: string;
  password: string;
  role: UserRole;
  enabled?: boolean;
  site_scope_mode: SiteScopeMode;
  allowed_sites: string[];
}

export interface UpdateUserRequest {
  role?: UserRole;
  enabled?: boolean;
  site_scope_mode?: SiteScopeMode;
  allowed_sites?: string[];
}

export interface PasswordChangeResponse {
  ok: boolean;
  csrf_token: string;
  session_id?: string;
}

/* ── Capabilities & Field Metadata ── */

export interface ProxyCapabilities {
  http: boolean;
  https_upstream: boolean;
  websocket: boolean;
  wss_backend: boolean;
  load_balancer: boolean;
  sse_zero_buffer: boolean;
  grpc: string;
}

export type EngineMode = 'litehttpd-full' | 'litehttpd-thin' | 'stock-ols';

export interface Capabilities {
  engine: EngineMode;
  ols_version: string;
  module_loaded: boolean;
  has_zstd_static: boolean;
  has_pqc: boolean;
  has_shm_cl9: boolean;
  has_firewalld: boolean;
  has_audit_cli: boolean;
  has_explain_cli: boolean;
  proxy: ProxyCapabilities;
  notes?: string[];
}

export interface ConfigField {
  key: string;
  section: string;
  label_zh: string;
  label_en: string;
  desc_zh: string;
  desc_en: string;
  unit?: string;
  default_val: string;
  recommended_val?: string;
  min?: number;
  max?: number;
  scope: string[];
  risk_zh?: string;
  risk_en?: string;
  config_file: string;
  reload_mode: string;
}

export interface EffectiveField {
  key: string;
  default: string;
  server_val: string;
  vhost_val: string;
  effective: string;
  source: 'vhost' | 'server' | 'default';
}

export type DiscoveredPortCategory = 'app' | 'ai' | 'system' | 'database';

export interface ContainerPort {
  host_ip?: string;
  public_port: number;
  private_port: number;
  protocol: string;
}

export interface ContainerMatch {
  container_id: string;
  container_name: string;
  image: string;
  runtime: string;
  compose_project?: string;
  private_port: number;
  confidence: 'exact' | 'wildcard_bind' | string;
  hint_domain?: string;
  hint_profile?: string;
}

export interface DiscoveredContainer {
  id: string;
  name: string;
  image: string;
  runtime: string;
  state: string;
  compose_project?: string;
  ports?: ContainerPort[];
  hint_domain?: string;
  hint_profile?: string;
}

export interface RuntimeStatus {
  runtime: string;
  socket_path: string;
  available: boolean;
  count: number;
  error?: string;
}

export interface ContainerDiscoveryResult {
  enabled: boolean;
  runtimes: RuntimeStatus[];
  containers: DiscoveredContainer[];
  security_notice_zh: string;
  security_notice_en: string;
  drop_in_snippet: string;
}

export interface DiscoveredPort {
  port: number;
  addrs: string[];
  pid?: number;
  process?: string;
  cmdline?: string;
  category: DiscoveredPortCategory;
  label?: string;
  publish_recommended: boolean;
  needs_auth_warning: boolean;
  published_site?: string;
  systemd_unit?: string;
  systemd_candidates?: string[];
  container_matches?: ContainerMatch[];
}

/* ── SHM Telemetry & System Metrics ── */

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
  restricted?: boolean;
  shm?: ShmMetrics;
  system?: SystemStats;
  shm_error?: string;
}

export interface StreamMetricsEvent {
  ts: string;
  restricted?: boolean;
  shm?: ShmMetrics;
  system?: SystemStats;
}

/* ── 5D Defense & Firewalld ── */

export interface DefenseConfig {
  enabled: string;
  stat_cache_ttl_ms: string;
  bot_challenge: string;
  altcha: string;
  rate_limit: string;
  ai_policy: string;
  verified_bot: string;
  policy_sign_mode: string;
  bot_challenge_mode?: string;
  bot_challenge_provider?: string;
  bot_challenge_difficulty?: string;
  bot_challenge_ttl?: string;
  bot_challenge_action?: string;
  bot_challenge_escalate?: string;
  bot_challenge_preset?: string;
  altcha_max_number?: string;
  altcha_invisible?: string;
  brute_force_protection?: string;
  brute_force_allowed_attempts?: string;
  brute_force_window?: string;
  brute_force_action?: string;
  ai_policy_signal?: string;
  ai_policy_verify?: string;
  verified_bot_sig_policy?: string;
  clear_keys?: string[];
  extra_params?: Record<string, string>;
}

export interface PolicyStatusInfo {
  binary_installed: boolean;
  version?: string;
  policy_epoch: number;
  shm_available: boolean;
}

export interface DefenseGlobalResponse {
  scope?: string;
  etag?: string;
  defense: DefenseConfig;
  policy_status: PolicyStatusInfo;
  warning?: string;
}

export type DefenseResponse = DefenseGlobalResponse;

export interface SitePolicy {
  bot_enabled: boolean;
  bot_mode: string;
  bot_provider: string;
  bot_difficulty: number;
  bot_ttl: number;
  bot_action: string;
  bot_escalate: string;
  bot_preset: string;
  altcha_max_number: number;
  altcha_invisible: boolean;
  rate_limit_enabled: boolean;
  rate_limit_count: number;
  rate_limit_window: number;
  brute_force_enabled: boolean;
  brute_force_attempts: number;
  brute_force_window: number;
  brute_force_action: string;
  brute_force_protect_path: string;
  ai_policy_enabled: boolean;
  ai_search: string;
  ai_train: string;
  ai_input: string;
  ai_signal: boolean;
  ai_license: string;
  ai_verify: string;
  verified_bot_enabled: boolean;
  verified_bot_sig_policy: string;
  sec_rule_engine: string;
}

export interface DefenseSiteResponse {
  scope: string;
  policy: SitePolicy;
  has_block: boolean;
  preview: string;
  htaccess_path: string;
  etag: string;
  policy_status: PolicyStatusInfo;
}

export interface DefenseSiteSaveResponse {
  ok: boolean;
  scope: string;
  policy: SitePolicy;
  preview: string;
  etag: string;
  epoch_bumped: boolean;
  policy_epoch: number;
  epoch_warning?: string;
}

export interface DefensePreviewRequest {
  scope: string;
  defense?: DefenseConfig;
  policy?: SitePolicy;
  preset?: string;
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

/* ── .htaccess Workbench, Audit & Explain ── */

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

export interface DirectiveSnippet {
  id: string;
  category: string;
  title_zh: string;
  title_en: string;
  desc_zh: string;
  desc_en: string;
  code: string;
  tags?: string[];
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

export interface ExplainParityInfo {
  case: string;
  apache_equivalent: string;
  note: string;
}

export interface ExplainStageEvent {
  stage: string;
  line: number;
  directive: string;
  outcome: string;
  fidelity: string;
  detail: string;
  parity?: ExplainParityInfo;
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
  parity_divergences?: ExplainParityInfo[];
}

export type ExplainResponse = ExplainReport;

/* ── OpenLiteSpeed Server Configuration ── */

export interface ServerGeneral {
  server_name: string;
  httpd_workers: string;
  user: string;
  group: string;
  priority: string;
  auto_restart: string;
  auto_fix_503: string;
  graceful_restart_timeout: string;
  in_mem_buf_size: string;
  swapping_dir: string;
  show_version_number: string;
  use_ip_in_proxy_header: string;
  admin_emails: string;
  worker_vault: string;
}

export interface CompressionConfig {
  enable_gzip_compress: string;
  enable_dyn_gzip_compress: string;
  gzip_compress_level: string;
  gzip_auto_update_static: string;
  gzip_static_compress_level: string;
  gzip_min_file_size: string;
  gzip_max_file_size: string;
  enable_br_compress: string;
  br_static_compress_level: string;
  enable_zstd_compress: string;
  zstd_compress_level: string;
  zstd_auto_update_static: string;
  zstd_static_compress_level: string;
  compressible_types: string;
}

export interface ServerTuning {
  httpd_workers: string;
  max_connections: string;
  max_ssl_connections: string;
  enable_gzip_compress: string;
  enable_br_compress: string;
  conn_timeout?: string;
  max_keep_alive_req?: string;
  keep_alive_timeout?: string;
  smart_keep_alive?: string;
  snd_buf_size?: string;
  rcv_buf_size?: string;
  max_req_url_len?: string;
  max_req_header_size?: string;
  max_req_body_size?: string;
  max_dyn_resp_header_size?: string;
  max_dyn_resp_size?: string;
  use_sendfile?: string;
  enable_mmap?: string;
  total_in_mem_cache_size?: string;
  total_mmap_cache_size?: string;
  quic_enable?: string;
  quic_shm_dir?: string;
  quic_versions?: string;
  quic_max_streams?: string;
  quic_handshake_timeout?: string;
  quic_idle_timeout?: string;
}

export interface AccessControl {
  allow: string;
  deny: string;
}

export interface PerClientConnLimit {
  static_req_per_sec: string;
  dyn_req_per_sec: string;
  out_bandwidth: string;
  in_bandwidth: string;
  soft_limit: string;
  hard_limit: string;
  grace_period: string;
  ban_period: string;
}

export interface FileAccessControl {
  follow_symbol_link: string;
  check_symbol_link: string;
  required_permission_mask: string;
  restricted_permission_mask: string;
}

export interface ServerSecurity {
  access_control: AccessControl;
  per_client_conn_limit: PerClientConnLimit;
  file_access_control: FileAccessControl;
}

export interface ErrorLogConfig {
  path: string;
  log_level: string;
  debug_level: string;
  rolling_size: string;
  keep_days: string;
}

export interface AccessLogConfig {
  path: string;
  log_format: string;
  rolling_size: string;
  keep_days: string;
}

export interface ServerLogs {
  error_log: ErrorLogConfig;
  access_log: AccessLogConfig;
}

export interface ModuleConfig {
  name: string;
  ls_enabled: string;
  params?: Record<string, string>;
  clear_params?: string[];
}

export interface ServerFullConfig {
  etag: string;
  path: string;
  parse_error: string;
  general?: ServerGeneral;
  compression?: CompressionConfig;
  tuning?: ServerTuning;
  security?: ServerSecurity;
  logs?: ServerLogs;
  modules?: ModuleConfig[];
}

export interface ServerFullConfigUpdate {
  expected_etag: string;
  general?: ServerGeneral;
  compression?: CompressionConfig;
  tuning?: ServerTuning;
  security?: ServerSecurity;
  logs?: ServerLogs;
  modules?: ModuleConfig[];
  strict_audit?: boolean;
  note?: string;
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
  resp_buffer?: string;
  init_timeout?: string;
  retry_timeout?: string;
  path?: string;
  env?: string[];
  workers?: string;
  mem_soft_limit?: string;
  mem_hard_limit?: string;
  proc_soft_limit?: string;
  proc_hard_limit?: string;
}

export interface ScriptHandler {
  suffix: string;
  type: string;
  handler: string;
}

export interface ListenerInfo {
  name: string;
  address: string;
  secure: string;
  maps: string[];
}

export interface ListenerMapping {
  vhost: string;
  domains: string;
}

export interface ListenerConfig {
  name: string;
  address: string;
  secure: string;
  notes?: string;
  maps: ListenerMapping[];
  key_file?: string;
  cert_file?: string;
  cert_chain?: string;
  ssl_protocol?: string;
  ciphers?: string;
  enable_ecdhe?: string;
  reneg_protection?: string;
  enable_spdy?: string;
  enable_ocsp?: string;
}

export interface ListenerBinding {
  listener_name: string;
  domains: string;
}

export interface VHostInfo {
  name: string;
  vh_root: string;
  config_file: string;
}

export interface VHostGeneral {
  doc_root: string;
  vh_domain: string;
  vh_aliases: string;
  admin_emails: string;
  enable_gzip: string;
  enable_br: string;
  enable_zstd: string;
  index_files: string;
  use_server_index: string;
  auto_index: string;
}

export interface VHostRewrite {
  enable: string;
  auto_load_htaccess: string;
  log_level: string;
  rules: string;
}

export interface VHostContext {
  uri: string;
  type: string;
  location?: string;
  handler?: string;
  allow_browse?: string;
  add_default_charset?: string;
  extra_headers?: string;
  enable_expires?: string;
  expires_default?: string;
  status_code?: string;
  strip_prefix?: boolean;
}

export interface VHostWebSocket {
  uri: string;
  address: string;
}

export interface VHostExpires {
  enable_expires: string;
  expires_default: string;
  expires_by_type: string;
}

export interface VHostSSL {
  key_file: string;
  cert_file: string;
  cert_chain: string;
  ssl_protocol: string;
  ciphers: string;
  enable_spdy: string;
  enable_ocsp: string;
}

export interface VHostLogs {
  error_log_path: string;
  error_log_level: string;
  access_log_path: string;
  access_log_format: string;
}

export interface VHostDetail {
  general: VHostGeneral;
  rewrite: VHostRewrite;
  contexts: VHostContext[];
  websockets: VHostWebSocket[];
  expires: VHostExpires;
  ssl: VHostSSL;
  access_control: AccessControl;
  logs: VHostLogs;
  ext_processors: ExtProcessor[];
  script_handlers: ScriptHandler[];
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

export interface OLSReloadResult {
  ok: boolean;
  output: string;
  error?: string;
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

export interface CheckStep {
  name: string;
  ok: boolean;
  message?: string;
}

export interface MultiApplyResult {
  snapshot_id?: string;
  files: string[];
  check_steps: CheckStep[];
  reloaded: boolean;
  rolled_back: boolean;
  warnings?: string[];
  error?: string;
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

/* ── Sites, Reverse Proxies & Certificates ── */

export type SiteTemplate = 'static' | 'wordpress' | 'proxy';

export type AppProfile =
  | 'webapp'
  | 'api'
  | 'nextjs'
  | 'ai-chat'
  | 'ai-inference'
  | 'websocket'
  | 'mcp'
  | 'static'
  | 'spa'
  | 'wordpress'
  | 'php'
  | 'custom';

export interface Backend {
  id?: string;
  scheme: 'http' | 'https' | 'uds';
  address: string;
  port?: number;
  weight?: number;
  enabled: boolean;
}

export interface Upstream {
  name: string;
  backends: Backend[];
  resp_buffer?: string;
  init_timeout?: number;
  max_conns?: number;
  persist_conn?: boolean;
}

export interface Route {
  id: string;
  match_type: 'prefix' | 'exact';
  path: string;
  action: 'proxy' | 'static' | 'spa' | 'php' | 'redirect' | 'websocket' | 'deny';
  upstream?: string;
  target?: string;
  strip_prefix?: boolean;
  status_code?: number;
  websocket?: boolean;
  extra_headers?: string;
}

export interface Site {
  name: string;
  domain: string;
  domains?: string[];
  template: SiteTemplate;
  profile?: AppProfile | string;
  managed_state?: 'managed' | 'imported' | 'external';
  enabled?: boolean;
  listeners?: string[];
  upstreams?: Upstream[];
  routes?: Route[];
  streaming_mode?: boolean;
  websocket_path?: string;
  force_https?: boolean;
  defense_preset?: string;
  access_list_id?: string;
  header_preset?: string;
  php_version?: string;
  generation?: number;
  doc_root: string;
  vh_root: string;
  vh_conf_path: string;
  upstream_port?: number;
  ssl_enabled: boolean;
  ssl_days_left?: number | null;
  cert_path?: string;
  key_path?: string;
  created_at: string;
}

export interface QuickProxyRequest {
  name?: string;
  domain: string;
  domains?: string[];
  target?: string;
  backends?: Backend[];
  profile?: string;
  streaming_mode?: boolean;
  websocket?: boolean;
  websocket_path?: string;
  force_https?: boolean;
  routes?: Route[];
  listeners?: string[];
  defense_preset?: string;
  clear_defense_preset?: boolean;
  header_preset?: string;
  clear_header_preset?: boolean;
  auto_ssl?: boolean;
  enabled?: boolean;
}

export interface ProxyResponse extends Site {
  warnings?: string[];
}

export interface SiteCreateRequest {
  name: string;
  domain: string;
  domains?: string[];
  template: SiteTemplate;
  profile?: string;
  upstream_port?: number;
  upstream_target?: string;
  backends?: Backend[];
  routes?: Route[];
  streaming_mode?: boolean;
  websocket?: boolean;
  websocket_path?: string;
  force_https?: boolean;
  listeners?: string[];
  defense_preset?: string;
  auto_ssl?: boolean;
}

export interface SiteDetail {
  site: Site;
  detail: VHostDetail;
  listener_bindings: ListenerBinding[];
  vhconf_raw: string;
  vhconf_etag: string;
  httpd_etag: string;
  defense_policy: SitePolicy;
  has_defense_block: boolean;
}

export interface SiteDetailUpdate {
  detail: VHostDetail;
  listener_bindings?: ListenerBinding[];
  expected_vh_etag?: string;
  expected_httpd_etag?: string;
  defense_policy?: SitePolicy;
  strict_audit?: boolean;
  note?: string;
}

export type DNSProviderType =
  | 'cloudflare'
  | 'aliyun'
  | 'dnspod'
  | 'route53'
  | 'hetzner'
  | 'porkbun'
  | 'digitalocean'
  | 'webhook';

export interface HetznerCredentials {
  api_token?: string;
  zone?: string;
  endpoint?: string;
}

export interface PorkbunCredentials {
  api_key?: string;
  secret_api_key?: string;
  domain?: string;
  endpoint?: string;
}

export interface DigitalOceanCredentials {
  api_token?: string;
  domain?: string;
  endpoint?: string;
}

export interface DNSProviderView {
  id: string;
  name: string;
  type: DNSProviderType;
  zone_hint?: string;
  masked_summary: string;
  allow_loopback?: boolean;
  created_at: string;
  updated_at: string;
}

export interface DNSProviderInput {
  name: string;
  type: DNSProviderType;
  cloudflare?: {
    api_token?: string;
    zone_id?: string;
  };
  aliyun?: {
    access_key_id?: string;
    access_key_secret?: string;
    domain_name?: string;
  };
  dnspod?: {
    secret_id?: string;
    secret_key?: string;
    region?: 'cn' | 'intl' | string;
    domain_name?: string;
    record_line?: string;
    record_line_id?: string;
  };
  route53?: {
    access_key_id?: string;
    secret_access_key?: string;
    session_token?: string;
    hosted_zone_id?: string;
  };
  hetzner?: HetznerCredentials;
  porkbun?: PorkbunCredentials;
  digitalocean?: DigitalOceanCredentials;
  webhook?: {
    endpoint_url?: string;
    allow_loopback?: boolean;
    bearer_token?: string;
    hmac_secret?: string;
  };
}

export interface DNSProviderTestResult {
  ok: boolean;
  zone?: string;
  message?: string;
  error?: string;
}

export interface CertIssueRequest {
  domains?: string[];
  domain?: string;
  challenge?: 'http-01' | 'dns-01';
  dns_provider_id?: string;
  force?: boolean;
  site?: string;
  include_wildcard?: boolean;
}

export interface IssuedCert {
  domain: string;
  domains?: string[];
  cert_id?: string;
  challenge?: 'http-01' | 'dns-01' | string;
  cert_path: string;
  key_path: string;
  not_after: string;
  reused: boolean;
}

export interface CertificateInfo {
  cert_id?: string;
  scope: string;
  source: 'acme' | 'custom' | 'listener';
  domain: string;
  sans?: string[];
  challenge?: 'http-01' | 'dns-01' | string;
  dns_provider_id?: string;
  referenced_sites?: string[];
  last_error?: string;
  issuer?: string;
  not_before?: string;
  not_after?: string;
  days_remaining: number;
  valid: boolean;
  cert_path: string;
  key_path?: string;
  error?: string;
}

export type CertSummary = CertificateInfo;

export interface TLSAuditRequest {
  domain?: string;
  site?: string;
  sni?: string;
  cert_path?: string;
  local_addr?: string;
  public_port?: number;
  skip_public?: boolean;
  check_hsts?: boolean;
  check_ocsp?: boolean;
  probe_pqc?: boolean;
}

export interface OCSPAuditResult {
  status: 'good' | 'revoked' | 'unknown' | 'not_applicable' | string;
  source: 'stapled' | 'online' | 'none' | string;
  responder?: string;
  this_update?: string;
  next_update?: string;
  produced_at?: string;
  revoked_at?: string;
  reason?: string;
  error?: string;
}

export interface TLSCertSnapshot {
  subject: string;
  issuer: string;
  sans: string[];
  not_before: string;
  not_after: string;
  days_left: number;
  sha256: string;
  self_signed: boolean;
  serial: string;
}

export interface TLSProbeEndpoint {
  checked: boolean;
  address?: string;
  sni?: string;
  reachable: boolean;
  handshake_ok: boolean;
  hostname_ok: boolean;
  chain_trusted: boolean;
  expired: boolean;
  self_signed: boolean;
  verify_error?: string;
  tls_version?: string;
  alpn?: string;
  cipher_suite?: string;
  curve_id?: number;
  curve_name?: string;
  pqc_negotiated: boolean;
  pqc_support: 'negotiated' | 'supported' | 'unsupported' | 'unknown' | string;
  hsts?: string;
  ocsp?: OCSPAuditResult;
  dial_ms: number;
  error?: string;
  cert?: TLSCertSnapshot;
}

export interface TLSAuditReport {
  domain: string;
  sni: string;
  status: 'ok' | 'warn' | 'error';
  disk_local_match?: boolean;
  local_public_match?: boolean;
  disk?: TLSCertSnapshot;
  disk_error?: string;
  local: TLSProbeEndpoint;
  public: TLSProbeEndpoint;
  diagnosis_zh: string;
  diagnosis_en: string;
  verify_note_zh: string;
  verify_note_en: string;
}

/* ── Diagnostics & Logs ── */

export interface ProbeResult {
  target: string;
  network: string;
  reachable: boolean;
  dial_ms: number;
  status_code?: number;
  error?: string;
  diagnosis_zh: string;
  diagnosis_en: string;
}

export interface SSETestResult {
  target: string;
  status_code?: number;
  content_type?: string;
  event_times_ms: number[];
  buffered: boolean;
  error?: string;
  diagnosis_zh: string;
  diagnosis_en: string;
}

export interface WSTestResult {
  target: string;
  dial_ms: number;
  tls_ms: number;
  upgrade_ms: number;
  status_code?: number;
  accepted: boolean;
  error?: string;
  diagnosis_zh: string;
  diagnosis_en: string;
}

export interface RoutePreview {
  request_path: string;
  prefix: string;
  matched: boolean;
  strip_prefix: boolean;
  mapped_path: string;
  upstream_url: string;
  warnings?: string[];
}

export interface InspectRequest {
  site?: string;
  url?: string;
  host?: string;
  path?: string;
  method?: string;
  ip?: string;
  ua?: string;
  https?: boolean;
  live_probe?: boolean;
  run_explain?: boolean;
}

export interface InspectResult {
  host: string;
  path: string;
  method: string;
  https: boolean;
  matched_listener?: ListenerConfig;
  matched_vhost: string;
  matched_context?: VHostContext;
  matched_upstream?: ExtProcessor;
  route_preview?: RoutePreview;
  tls_status?: {
    ssl_enabled: boolean;
    cert_path?: string;
    ssl_days_left?: number | null;
  };
  explain?: ExplainReport | string;
  explain_error?: string;
  live_probe?: ProbeResult;
  warnings?: string[];
}

export interface LogEntry {
  line: number;
  level?: string;
  text: string;
  hint_zh?: string;
  hint_en?: string;
}

export interface LogPage {
  file: string;
  truncated: boolean;
  entries: LogEntry[];
}

/* ── Panel Settings, Audit & UI ── */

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

export type APITokenScope =
  | 'read'
  | 'diag:read'
  | 'proxy:write'
  | 'cert:write'
  | 'defense:write'
  | 'admin';

export interface APITokenView {
  id: string;
  name: string;
  prefix?: string;
  scopes: string[];
  created_at: string;
  expires_at?: string;
  last_used_at?: string;
  revoked_at?: string;
  revoked: boolean;
}

export interface APITokenCreateRequest {
  name: string;
  scopes: string[];
  ttl_days?: number;
}

export interface APITokenCreatedResponse {
  token: APITokenView;
  plaintext: string;
}

export interface ToastMessage {
  id: number;
  kind: 'ok' | 'err' | 'warn' | 'info';
  text: string;
}

/* ── v3.3.0: Access Lists ── */

export type AccessListIPMode = 'off' | 'allow' | 'deny';
export type AccessListPreset = 'private_rfc1918' | 'loopback' | 'cloudflare_ipv4' | 'cloudflare_ipv6';

export interface AccessListBasicUser {
  username: string;
  enabled: boolean;
  note?: string;
  created_at?: string;
}

export interface AccessListBasicUserInput {
  username: string;
  password?: string;
  enabled?: boolean;
  note?: string;
}

export interface AccessListAPIKey {
  id: string;
  label?: string;
  enabled: boolean;
  created_at?: string;
}

export interface AccessListCreatedAPIKey {
  entry: AccessListAPIKey;
  secret: string;
  basic_auth: string;
}

/* ── v3.4.0: Native Edge Auth (EdgeApiKey & EdgeJwtVerify) ── */

export type EdgeAuthMode = 'off' | 'native';
export type EdgeJWTMode = 'eddsa' | 'hs256_file';

export interface EdgeAPIKeyEntry {
  id: string;
  label?: string;
  rate_limit?: string;
  enabled: boolean;
  created_at?: string;
}

export interface CreatedEdgeAPIKey {
  entry: EdgeAPIKeyEntry;
  secret: string;
}

export interface EdgeJWTConfig {
  enabled: boolean;
  mode?: EdgeJWTMode;
  eddsa_pub_key?: string;
  hs256_secret_file?: string;
  has_hs256_secret?: boolean;
  issuer?: string;
  audience?: string;
  leeway_sec?: number;
  header?: string;
}

export interface AccessList {
  id: string;
  name: string;
  description?: string;
  ip_mode: AccessListIPMode;
  ip_cidrs?: string[];
  presets?: AccessListPreset[];
  basic_users?: AccessListBasicUser[];
  api_keys?: AccessListAPIKey[];
  path_prefixes?: string[];
  auth_realm_title?: string;
  edge_auth_mode?: EdgeAuthMode;
  edge_api_key_header?: string;
  edge_api_keys?: EdgeAPIKeyEntry[];
  edge_jwt?: EdgeJWTConfig | null;
  updated_at: string;
}

export interface AccessListCreateRequest {
  name: string;
  description?: string;
  ip_mode?: AccessListIPMode;
  ip_cidrs?: string[];
  presets?: string[];
  basic_users?: AccessListBasicUserInput[];
  api_key_labels?: string[];
  path_prefixes?: string[];
  auth_realm_title?: string;
  edge_auth_mode?: EdgeAuthMode;
  edge_api_key_header?: string;
  edge_jwt?: EdgeJWTConfig | null;
}

export interface AccessListUpdateRequest {
  name?: string;
  description?: string;
  ip_mode?: AccessListIPMode;
  ip_cidrs?: string[];
  presets?: string[];
  basic_users?: AccessListBasicUserInput[];
  path_prefixes?: string[];
  auth_realm_title?: string;
  edge_auth_mode?: EdgeAuthMode;
  edge_api_key_header?: string;
  edge_jwt?: EdgeJWTConfig | null;
}

/* ── v3.3.0: Upstream Health Monitor ── */

export interface HealthMonSiteConfig {
  enabled: boolean;
  interval_sec: number;
  health_path: string;
  expected_min: number;
  expected_max: number;
  auto_eject: boolean;
  fail_threshold: number;
  recover_threshold: number;
  cooldown_sec: number;
}

export interface HealthMonBackendStatus {
  backend_id: string;
  url: string;
  enabled: boolean;
  ejected: boolean;
  healthy?: boolean;
  last_status_code?: number;
  last_rt_ms: number;
  last_error?: string;
  last_checked_at?: string;
  consecutive_fail: number;
  consecutive_ok: number;
  availability_24h?: number;
  samples_24h: number;
  missing_buckets: number;
}

export interface HealthMonSiteStatus {
  site_name: string;
  config: HealthMonSiteConfig;
  last_reload_at?: string;
  backends: HealthMonBackendStatus[];
}

export interface HealthMonBucket {
  ts: number;
  total: number;
  ok: number;
  sum_rt_ms: number;
  max_rt_ms: number;
}

export interface HealthMonBackendHistory {
  backend_id: string;
  url: string;
  availability_24h?: number;
  samples_24h: number;
  missing_buckets: number;
  buckets: HealthMonBucket[];
}

/* ── v3.3.0: RTReport & Telemetry Time Series ── */

export type TelemetryTier = '1h' | '24h' | '7d';

export interface RTReqRate {
  vhost?: string;
  req_processing: number;
  req_per_sec: number;
  tot_reqs: number;
  pub_cache_hits_per_sec: number;
  total_pub_cache_hits: number;
  private_cache_hits_per_sec: number;
  total_private_cache_hits: number;
  static_hits_per_sec: number;
  total_static_hits: number;
}

export interface RTExtApp {
  type: string;
  vhost?: string;
  name: string;
  cmax_conn: number;
  emax_conn: number;
  pool_size: number;
  inuse_conn: number;
  idle_conn: number;
  waitq_depth: number;
  req_per_sec: number;
  tot_reqs: number;
}

export interface RTReportSnapshot {
  sampled: boolean;
  worker_files: number;
  stale_files: number;
  incomplete_files: number;
  truncated_files?: boolean;
  collected_at: string;
  version?: string;
  uptime?: string;
  bps_in: number;
  bps_out: number;
  ssl_bps_in: number;
  ssl_bps_out: number;
  max_conn: number;
  max_ssl_conn: number;
  plain_conn: number;
  avail_conn: number;
  idle_conn: number;
  ssl_conn: number;
  avail_ssl: number;
  global_req_rate: RTReqRate;
  vhost_rates: RTReqRate[];
  ext_apps: RTExtApp[];
}

export interface TelemetryPoint {
  ts: number;
  rps: number;
  cache_hit_rate: number;
  defense_blocked_delta: number;
  bps_in: number;
  bps_out: number;
  active_conn: number;
  cpu_percent: number;
  mem_percent: number;
  max_waitq: number;
}

export interface TelemetrySeriesResponse {
  tier: TelemetryTier;
  points: TelemetryPoint[];
  latest?: TelemetryPoint | null;
}

/* ── v3.3.0: Live Access Log SSE ── */

export interface AccessLogEvent {
  ts?: string;
  client_ip: string;
  method: string;
  path: string;
  status: number;
  bytes: number;
  ua?: string;
  raw: string;
}

export interface AccessLogStatusBuckets {
  '2xx': number;
  '3xx': number;
  '4xx': number;
  '5xx': number;
}

export interface AccessLogIPCount {
  ip: string;
  count: number;
}

export interface AccessLogStats {
  active_streams?: number;
  dropped_lines?: number;
  status_buckets: AccessLogStatusBuckets;
  top_ips: AccessLogIPCount[];
}

/* ── v3.3.0: Firewalld Whitelist ── */

export interface FirewalldWhitelistEntry {
  target: string;
  origin: 'builtin' | 'env' | 'dynamic' | string;
  added_at: number;
  note: string;
}

export interface FirewalldWhitelistStatus {
  entries: FirewalldWhitelistEntry[];
  dynamic_count: number;
  static_count: number;
}

/* ── v3.3.0: Alerts Center ── */

export type AlertChannelType = 'webhook' | 'telegram' | 'slack' | 'discord' | 'smtp';

export interface AlertChannelInput {
  name: string;
  type: AlertChannelType;
  enabled?: boolean;
  webhook?: {
    url: string;
    allow_loopback?: boolean;
    hmac_secret?: string;
  };
  telegram?: {
    bot_token: string;
    chat_id: string;
  };
  slack?: {
    webhook_url: string;
  };
  discord?: {
    webhook_url: string;
  };
  smtp?: {
    host: string;
    port: number;
    tls_mode?: 'starttls' | 'implicit' | string;
    username?: string;
    password?: string;
    from: string;
    to: string[];
  };
}

export interface AlertChannelView {
  id: string;
  name: string;
  type: AlertChannelType;
  enabled: boolean;
  masked_summary: string;
  allow_loopback?: boolean;
  created_at: string;
  updated_at: string;
}

export interface AlertRule {
  id: string;
  enabled: boolean;
  severity: 'info' | 'warning' | 'critical' | string;
  threshold: number;
  critical_below?: number;
  consecutive_required?: number;
  cooldown_minutes: number;
  channels?: string[];
}

export interface AlertHistoryEntry {
  id: string;
  event_id: string;
  rule: string;
  severity: string;
  status: 'firing' | 'resolved' | string;
  target?: string;
  summary: string;
  channel_id: string;
  channel_name: string;
  channel_type: string;
  delivered: boolean;
  error?: string;
  timestamp: string;
}

export interface AlertEngineStats {
  sent_total: number;
  failed_total: number;
  dropped_total: number;
  queue_len: number;
}

/* ── v3.3.0: Snapshot Diffs & Multi-File Snapshots ── */

export interface DiffResult {
  unified_text: string;
  added_lines: number;
  removed_lines: number;
  changed: boolean;
  truncated: boolean;
  summary: string;
}

export interface SnapshotDiffResponse {
  id: string;
  target_path?: string;
  diff: DiffResult;
}

export interface MultiSnapshotMeta {
  id: string;
  created_at: string;
  note?: string;
  files: string[];
}

export interface MultiSnapshotFileDiff {
  path: string;
  status: 'unchanged' | 'added' | 'deleted' | 'modified' | string;
  diff: DiffResult;
}

export interface MultiSnapshotDiffResponse {
  id: string;
  files: MultiSnapshotFileDiff[];
}

/* ── v3.3.0: Config Migration Bundle ── */

export type CredentialPolicy = 'keep_existing' | 'require_reenter' | 'clear';

export interface BundlePlaceholders {
  has_redacted_access_credentials: boolean;
  credential_policy_hint: string;
  requires_tls_cert_rebind: boolean;
  requires_alert_channel_secrets: boolean;
  requires_dns_provider_secrets: boolean;
  notes?: string[];
}

export interface BundleV1 {
  schema_version: number;
  panel_version: string;
  exported_at: string;
  sites: unknown[];
  access_lists: unknown[];
  defense_policies: unknown[];
  alert_rules: unknown[];
  server_tuning_safe?: Record<string, unknown>;
  placeholders: BundlePlaceholders;
}

export interface BundlePreviewToken {
  bundle_sha256: string;
  target_etags: Record<string, string>;
  overwrite_sites: string[];
  credential_policy: CredentialPolicy;
  expires_at: string;
  digest: string;
}

export interface BundlePreviewResult {
  can_apply: boolean;
  credential_policy: CredentialPolicy;
  conflicts: string[];
  unauthorized_conflicts: string[];
  requires_credential_reentry: boolean;
  warnings?: string[];
  diff: DiffResult;
  preview_token: BundlePreviewToken;
}

/* ── v3.3.0: PHP Runtime & Pools ── */

export interface PHPVersionInfo {
  key: string;
  rel_path: string;
  path: string;
  installed: boolean;
  safe: boolean;
  unsafe_reason?: string;
  exact_version?: string;
  probe_error?: string;
}

export interface PHPPoolInfo {
  name: string;
  address: string;
  path: string;
  max_conns: string;
  instances: string;
  persist_conn: string;
  auto_start: string;
  php_lsapi_children: string;
  warnings?: string[];
}

export interface PHPInventory {
  ols_root: string;
  versions: PHPVersionInfo[];
  pools: PHPPoolInfo[];
}

export interface PHPPoolRequest {
  name: string;
  version_key: string;
  socket_path?: string;
  max_conns?: number;
  instances?: number;
  persist_conn?: boolean;
  php_lsapi_children?: number;
  mem_soft_limit?: string;
  mem_hard_limit?: string;
  proc_soft_limit?: string;
  proc_hard_limit?: string;
}
