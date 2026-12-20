import type {
  AccessList,
  AccessListBasicUserInput,
  AccessListCreatedAPIKey,
  AccessListCreateRequest,
  AccessListUpdateRequest,
  AlertChannelInput,
  AlertChannelView,
  AlertEngineStats,
  AlertHistoryEntry,
  AlertRule,
  APITokenCreatedResponse,
  APITokenCreateRequest,
  APITokenView,
  ApplyResult,
  AuditEvent,
  AuditReport,
  AuthResponse,
  BundlePreviewResult,
  BundleV1,
  Capabilities,
  CertificateInfo,
  CertIssueRequest,
  ConfigField,
  ConfigTestResult,
  ContainerDiscoveryResult,
  CreatedEdgeAPIKey,
  CreateUserRequest,
  CredentialPolicy,
  DefenseConfig,
  DefenseGlobalResponse,
  DefensePreviewRequest,
  DefenseSiteResponse,
  DefenseSiteSaveResponse,
  DirectiveSnippet,
  DiscoveredPort,
  DNSProviderInput,
  DNSProviderTestResult,
  DNSProviderView,
  ExplainReport,
  ExtProcessor,
  FirewalldStatus,
  FirewalldWhitelistStatus,
  HealthMonBackendHistory,
  HealthMonSiteConfig,
  HealthMonSiteStatus,
  HealthResponse,
  HtaccessFileItem,
  HtaccessFileResponse,
  HtaccessSaveResponse,
  InspectRequest,
  InspectResult,
  IssuedCert,
  ListenerConfig,
  LogPage,
  MetricsResponse,
  MultiApplyResult,
  MultiSnapshotDiffResponse,
  MultiSnapshotMeta,
  OLSConfigResponse,
  OLSReloadResult,
  PasswordChangeResponse,
  PHPInventory,
  PHPPoolInfo,
  PHPPoolRequest,
  ProbeResult,
  ProxyResponse,
  QuickProxyRequest,
  RoutePreview,
  RTReportSnapshot,
  ScriptHandler,
  ServerFullConfig,
  ServerFullConfigUpdate,
  ServerTuning,
  SessionView,
  Settings,
  SettingsResponse,
  SetupStatus,
  Site,
  SiteCreateRequest,
  SiteDetail,
  SiteDetailUpdate,
  SitePolicy,
  SnapshotDiffResponse,
  SnapshotMeta,
  SSETestResult,
  TelemetrySeriesResponse,
  TelemetryTier,
  TLSAuditReport,
  TLSAuditRequest,
  TOTPDisableResponse,
  TOTPEnableResponse,
  TOTPRecoveryRegenerateResponse,
  TOTPSetupResponse,
  UpdateUserRequest,
  UserView,
  WSTestResult,
} from './types';

export class ApiError extends Error {
  status: number;
  payload: unknown;

  constructor(status: number, message: string, payload?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.payload = payload;
  }
}

let csrfToken = '';
let onUnauthorized: (() => void) | null = null;

export function setCSRFToken(token: string) {
  csrfToken = token;
}

export function getCSRFToken(): string {
  return csrfToken;
}

export function setUnauthorizedHandler(fn: (() => void) | null) {
  onUnauthorized = fn;
}

/**
 * Resolves a relative API path against the panel base path so requests work
 * identically at `/` and under an arbitrary `secret_path_prefix` (e.g. `/panel-x9a2/`),
 * including when loaded at `/setup` or `/<prefix>/setup`.
 */
export function apiUrl(path: string): string {
  const clean = path.replace(/^\/+/, '');
  return `./${clean}`;
}

interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  skipAuthRedirect?: boolean;
  signal?: AbortSignal;
}

async function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const method = opts.method ?? 'GET';
  const headers: Record<string, string> = {
    Accept: 'application/json',
  };
  let body: BodyInit | undefined;
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(opts.body);
  }
  if (method !== 'GET' && csrfToken) {
    headers['X-CSRF-Token'] = csrfToken;
  }

  const res = await fetch(apiUrl(path), {
    method,
    headers,
    body,
    credentials: 'same-origin',
    signal: opts.signal,
  });

  const ct = res.headers.get('content-type') || '';
  let data: unknown = null;
  if (ct.includes('application/json')) {
    try {
      data = await res.json();
    } catch {
      data = null;
    }
  } else {
    const txt = await res.text();
    data = txt ? { error: txt } : null;
  }

  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    if (
      data &&
      typeof data === 'object' &&
      'error' in data &&
      typeof (data as { error: unknown }).error === 'string'
    ) {
      msg = (data as { error: string }).error;
    }
    if (res.status === 401 && !opts.skipAuthRedirect && onUnauthorized) {
      onUnauthorized();
    }
    throw new ApiError(res.status, msg, data);
  }

  return data as T;
}

export const api = {
  /* ── Auth & Health ── */
  health: () => request<HealthResponse>('api/v1/health', { skipAuthRedirect: true }),
  setupStatus: () => request<SetupStatus>('api/v1/setup/status', { skipAuthRedirect: true }),
  setupSubmit: (token: string, username: string, password: string) =>
    request<AuthResponse>('api/v1/setup', {
      method: 'POST',
      body: { token, username, password },
      skipAuthRedirect: true,
    }),

  login: (username: string, password: string) =>
    request<AuthResponse>('api/v1/auth/login', {
      method: 'POST',
      body: { username, password },
      skipAuthRedirect: true,
    }),
  logout: () => request<{ ok: boolean }>('api/v1/auth/logout', { method: 'POST', body: {} }),
  me: () => request<AuthResponse>('api/v1/auth/me', { skipAuthRedirect: true }),
  changePassword: (current_password: string, new_password: string) =>
    request<PasswordChangeResponse>('api/v1/auth/password', {
      method: 'POST',
      body: { current_password, new_password },
    }),

  /* ── v3.4.0: Two-Stage TOTP 2FA, Active Sessions & Multi-Admin RBAC ── */
  mfaVerify: (challenge_token: string, code: string) =>
    request<AuthResponse>('api/v1/auth/mfa/verify', {
      method: 'POST',
      body: { challenge_token, code },
      skipAuthRedirect: true,
    }),
  totpSetup: () =>
    request<TOTPSetupResponse>('api/v1/auth/totp/setup', {
      method: 'POST',
      body: {},
    }),
  totpEnable: (code: string) =>
    request<TOTPEnableResponse>('api/v1/auth/totp/enable', {
      method: 'POST',
      body: { code },
    }),
  totpDisable: (password: string, code: string) =>
    request<TOTPDisableResponse>('api/v1/auth/totp/disable', {
      method: 'POST',
      body: { password, code },
    }),
  totpRegenerateRecovery: (password: string, code: string) =>
    request<TOTPRecoveryRegenerateResponse>('api/v1/auth/totp/recovery/regenerate', {
      method: 'POST',
      body: { password, code },
    }),
  listSessions: (username?: string) =>
    request<{ items: SessionView[] }>(
      username
        ? `api/v1/auth/sessions?username=${encodeURIComponent(username)}`
        : 'api/v1/auth/sessions',
    ),
  revokeSession: (id: string) =>
    request<{ ok: boolean; id?: string }>(`api/v1/auth/sessions/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  revokeOtherSessions: () =>
    request<{ ok: boolean; revoked?: number }>('api/v1/auth/sessions/revoke-others', {
      method: 'POST',
      body: {},
    }),
  listUsers: () => request<{ items: UserView[] }>('api/v1/users'),
  createUser: (req: CreateUserRequest) =>
    request<{ item: UserView }>('api/v1/users', {
      method: 'POST',
      body: req,
    }),
  updateUser: (username: string, req: UpdateUserRequest) =>
    request<{ item: UserView }>(`api/v1/users/${encodeURIComponent(username)}`, {
      method: 'PATCH',
      body: req,
    }),
  deleteUser: (username: string) =>
    request<{ ok: boolean }>(`api/v1/users/${encodeURIComponent(username)}`, {
      method: 'DELETE',
    }),
  resetUserPassword: (username: string, password: string) =>
    request<{ ok: boolean }>(`api/v1/users/${encodeURIComponent(username)}/reset-password`, {
      method: 'POST',
      body: { password },
    }),
  resetUserTOTP: (username: string) =>
    request<{ ok: boolean }>(`api/v1/users/${encodeURIComponent(username)}/reset-totp`, {
      method: 'POST',
      body: {},
    }),

  /* ── Dashboard & Discovery ── */
  metrics: () => request<MetricsResponse>('api/v1/dashboard/metrics'),
  capabilities: () => request<Capabilities>('api/v1/capabilities'),
  metaFields: (section?: string) =>
    request<{ fields: ConfigField[] }>(
      section ? `api/v1/meta/fields?section=${encodeURIComponent(section)}` : 'api/v1/meta/fields',
    ),
  discoverPorts: () => request<{ ports: DiscoveredPort[] }>('api/v1/discover/ports'),
  discoverContainers: () => request<ContainerDiscoveryResult>('api/v1/discover/containers'),

  /* ── Reverse Proxies ── */
  proxiesList: () => request<{ proxies: Site[] }>('api/v1/proxies'),
  proxiesCreate: (payload: QuickProxyRequest) =>
    request<ProxyResponse>('api/v1/proxies', {
      method: 'POST',
      body: payload,
    }),
  proxiesUpdate: (name: string, payload: QuickProxyRequest) =>
    request<ProxyResponse>(`api/v1/proxies/${encodeURIComponent(name)}`, {
      method: 'PUT',
      body: payload,
    }),
  proxiesDelete: (name: string) =>
    request<{ ok: boolean }>(`api/v1/proxies/${encodeURIComponent(name)}`, {
      method: 'DELETE',
    }),

  /* ── 5D Defense & Firewalld ── */
  defenseGet: () => request<DefenseGlobalResponse>('api/v1/defense'),
  defenseSiteGet: (scope: string) =>
    request<DefenseSiteResponse>(`api/v1/defense?scope=${encodeURIComponent(scope)}`),
  defensePut: (expected_etag: string, defense: DefenseConfig) =>
    request<ApplyResult>('api/v1/defense', {
      method: 'PUT',
      body: { expected_etag, defense },
    }),
  defenseSitePut: (
    scope: string,
    payload: { expected_etag?: string; policy?: SitePolicy; preset?: string },
  ) =>
    request<DefenseSiteSaveResponse>(`api/v1/defense?scope=${encodeURIComponent(scope)}`, {
      method: 'PUT',
      body: payload,
    }),
  defensePreview: (payload: DefensePreviewRequest) =>
    request<{ scope: string; preview: string }>('api/v1/defense/preview', {
      method: 'POST',
      body: payload,
    }),

  firewalldStatus: () => request<FirewalldStatus>('api/v1/firewalld/status'),
  firewalldBans: () => request<FirewalldStatus>('api/v1/firewalld/bans'),
  firewalldBan: (ip: string, ttl: number, source: string) =>
    request<{ ok: boolean; ip: string }>('api/v1/firewalld/ban', {
      method: 'POST',
      body: { ip, ttl, source },
    }),
  firewalldUnban: (ip: string) =>
    request<{ ok: boolean; ip: string }>('api/v1/firewalld/unban', {
      method: 'POST',
      body: { ip },
    }),
  firewalldFlush: (scope = 'all') =>
    request<{ ok: boolean; scope: string; result: string }>('api/v1/firewalld/flush', {
      method: 'POST',
      body: { scope },
    }),

  /* ── .htaccess Workbench ── */
  htaccessList: () => request<{ files: HtaccessFileItem[] }>('api/v1/htaccess/list'),
  htaccessGet: (site: string, path = '.htaccess') =>
    request<HtaccessFileResponse>(
      `api/v1/htaccess/file?site=${encodeURIComponent(site)}&path=${encodeURIComponent(path)}`,
    ),
  htaccessPut: (site: string, path: string, content: string, expected_etag?: string) =>
    request<HtaccessSaveResponse>('api/v1/htaccess/file', {
      method: 'PUT',
      body: expected_etag ? { site, path, content, expected_etag } : { site, path, content },
    }),
  htaccessAudit: (site: string, path: string, content: string) =>
    request<AuditReport>('api/v1/htaccess/audit', {
      method: 'POST',
      body: { site, path, content },
    }),
  htaccessExplain: (payload: {
    site: string;
    uri: string;
    method: string;
    ip: string;
    host: string;
    ua: string;
    https: boolean;
  }) =>
    request<ExplainReport>('api/v1/htaccess/explain', {
      method: 'POST',
      body: payload,
    }),
  htaccessSnippets: (category?: string) =>
    request<{ snippets: DirectiveSnippet[] }>(
      category
        ? `api/v1/htaccess/snippets?category=${encodeURIComponent(category)}`
        : 'api/v1/htaccess/snippets',
    ),

  /* ── OpenLiteSpeed Config, Listeners, ExtProcessors & ScriptHandlers ── */
  olsGet: () => request<OLSConfigResponse>('api/v1/ols/config'),
  olsPut: (payload: {
    expected_etag: string;
    raw?: string;
    tuning?: ServerTuning;
    ext_processors?: ExtProcessor[];
    strict_audit?: boolean;
    note?: string;
    wp_root?: string;
  }) =>
    request<ApplyResult>('api/v1/ols/config', {
      method: 'PUT',
      body: payload,
    }),
  olsAudit: (raw: string, wp_root = '') =>
    request<AuditReport>('api/v1/ols/audit', {
      method: 'POST',
      body: wp_root ? { raw, wp_root } : { raw },
    }),
  olsSnapshots: () => request<{ snapshots: SnapshotMeta[] }>('api/v1/ols/snapshots'),
  olsRollback: (id: string, expected_etag?: string) =>
    request<ApplyResult>(`api/v1/ols/snapshots/${encodeURIComponent(id)}/rollback`, {
      method: 'POST',
      body: expected_etag ? { expected_etag } : {},
    }),

  olsServerGet: () => request<ServerFullConfig>('api/v1/ols/server'),
  olsServerPut: (payload: ServerFullConfigUpdate) =>
    request<ApplyResult>('api/v1/ols/server', {
      method: 'PUT',
      body: payload,
    }),

  olsListenersList: () =>
    request<{ etag: string; listeners: ListenerConfig[] }>('api/v1/ols/listeners'),
  olsListenerCreate: (listener: ListenerConfig, expected_etag = '') =>
    request<ApplyResult>('api/v1/ols/listeners', {
      method: 'POST',
      body: { expected_etag, listener },
    }),
  olsListenerUpdate: (name: string, listener: ListenerConfig, expected_etag = '') =>
    request<ApplyResult>(`api/v1/ols/listeners/${encodeURIComponent(name)}`, {
      method: 'PUT',
      body: { expected_etag, listener },
    }),
  olsListenerDelete: (name: string, expected_etag = '') =>
    request<ApplyResult>(`api/v1/ols/listeners/${encodeURIComponent(name)}`, {
      method: 'DELETE',
      body: expected_etag ? { expected_etag } : {},
    }),

  olsExtProcessorsList: () =>
    request<{ etag: string; ext_processors: ExtProcessor[] }>('api/v1/ols/extprocessors'),
  olsExtProcessorCreate: (ext_processor: ExtProcessor, expected_etag = '') =>
    request<ApplyResult>('api/v1/ols/extprocessors', {
      method: 'POST',
      body: { expected_etag, ext_processor },
    }),
  olsExtProcessorUpdate: (name: string, ext_processor: ExtProcessor, expected_etag = '') =>
    request<ApplyResult>(`api/v1/ols/extprocessors/${encodeURIComponent(name)}`, {
      method: 'PUT',
      body: { expected_etag, ext_processor },
    }),
  olsExtProcessorDelete: (name: string, expected_etag = '') =>
    request<ApplyResult>(`api/v1/ols/extprocessors/${encodeURIComponent(name)}`, {
      method: 'DELETE',
      body: expected_etag ? { expected_etag } : {},
    }),

  olsScriptHandlersList: () =>
    request<{ etag: string; script_handlers: ScriptHandler[] }>('api/v1/ols/scripthandlers'),
  olsScriptHandlerCreate: (script_handler: ScriptHandler, expected_etag = '') =>
    request<ApplyResult>('api/v1/ols/scripthandlers', {
      method: 'POST',
      body: { expected_etag, script_handler },
    }),
  olsScriptHandlerUpdate: (suffix: string, script_handler: ScriptHandler, expected_etag = '') =>
    request<ApplyResult>(`api/v1/ols/scripthandlers/${encodeURIComponent(suffix)}`, {
      method: 'PUT',
      body: { expected_etag, script_handler },
    }),
  olsScriptHandlerDelete: (suffix: string, expected_etag = '') =>
    request<ApplyResult>(`api/v1/ols/scripthandlers/${encodeURIComponent(suffix)}`, {
      method: 'DELETE',
      body: expected_etag ? { expected_etag } : {},
    }),

  olsTest: () => request<ConfigTestResult>('api/v1/ols/test', { method: 'POST', body: {} }),
  olsReload: () => request<OLSReloadResult>('api/v1/ols/reload', { method: 'POST', body: {} }),

  /* ── Sites, VHost Detail & Certificates ── */
  sitesList: () => request<{ sites: Site[] }>('api/v1/sites'),
  sitesCreate: (payload: SiteCreateRequest) =>
    request<Site>('api/v1/sites', {
      method: 'POST',
      body: payload,
    }),
  sitesDetailGet: (name: string) =>
    request<SiteDetail>(`api/v1/sites/${encodeURIComponent(name)}/detail`),
  sitesDetailPut: (name: string, payload: SiteDetailUpdate) =>
    request<{ detail: SiteDetail; result: MultiApplyResult }>(
      `api/v1/sites/${encodeURIComponent(name)}/detail`,
      {
        method: 'PUT',
        body: payload,
      },
    ),
  sitesCustomSSL: (
    name: string,
    payload: { cert_pem: string; key_pem: string; chain_pem?: string },
  ) =>
    request<{ site: Site; certificate: CertificateInfo }>(
      `api/v1/sites/${encodeURIComponent(name)}/ssl/custom`,
      {
        method: 'POST',
        body: payload,
      },
    ),
  sitesDelete: (name: string) =>
    request<{ ok: boolean }>(`api/v1/sites/${encodeURIComponent(name)}`, {
      method: 'DELETE',
    }),
  sitesSSL: (name: string, forceOrReq: boolean | CertIssueRequest = false) =>
    request<{ site: Site; certificate: IssuedCert }>(
      `api/v1/sites/${encodeURIComponent(name)}/ssl`,
      {
        method: 'POST',
        body: typeof forceOrReq === 'boolean' ? { force: forceOrReq } : forceOrReq,
      },
    ),
  siteIssueSSL: (name: string, req?: CertIssueRequest) =>
    request<{ site: Site; certificate: IssuedCert }>(
      `api/v1/sites/${encodeURIComponent(name)}/ssl`,
      {
        method: 'POST',
        body: req ?? {},
      },
    ),
  certsList: () => request<{ certificates: CertificateInfo[] }>('api/v1/certs'),
  certIssue: (req: CertIssueRequest) =>
    request<{ certificate: IssuedCert; site?: Site }>('api/v1/certs/issue', {
      method: 'POST',
      body: req,
    }),

  /* ── DNS-01 Providers ── */
  dnsProvidersList: () => request<{ providers: DNSProviderView[] }>('api/v1/dns-providers'),
  dnsProviderCreate: (input: DNSProviderInput) =>
    request<DNSProviderView>('api/v1/dns-providers', {
      method: 'POST',
      body: input,
    }),
  dnsProviderUpdate: (id: string, input: DNSProviderInput) =>
    request<DNSProviderView>(`api/v1/dns-providers/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: input,
    }),
  dnsProviderDelete: (id: string, force = false) =>
    request<{ ok: boolean }>(
      force
        ? `api/v1/dns-providers/${encodeURIComponent(id)}?force=true`
        : `api/v1/dns-providers/${encodeURIComponent(id)}`,
      { method: 'DELETE' },
    ),
  dnsProviderTest: (id: string) =>
    request<DNSProviderTestResult>(`api/v1/dns-providers/${encodeURIComponent(id)}/test`, {
      method: 'POST',
      body: {},
    }),

  /* ── Diagnostics & Logs ── */
  diagTLS: (req: TLSAuditRequest) =>
    request<TLSAuditReport>('api/v1/diag/tls', {
      method: 'POST',
      body: req,
    }),
  diagProbe: (target: string) =>
    request<ProbeResult>('api/v1/diag/probe', {
      method: 'POST',
      body: { target },
    }),
  diagSSE: (url: string, timeout_sec = 5) =>
    request<SSETestResult>('api/v1/diag/sse', {
      method: 'POST',
      body: { url, timeout_sec },
    }),
  diagWS: (url: string) =>
    request<WSTestResult>('api/v1/diag/ws', {
      method: 'POST',
      body: { url },
    }),
  diagRoutePreview: (payload: {
    request_path: string;
    prefix: string;
    strip_prefix: boolean;
    upstream: string;
  }) =>
    request<RoutePreview>('api/v1/diag/route-preview', {
      method: 'POST',
      body: payload,
    }),
  diagInspect: (payload: InspectRequest) =>
    request<InspectResult>('api/v1/diag/inspect', {
      method: 'POST',
      body: payload,
    }),
  logs: (params: { file?: string; level?: string; q?: string; lines?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.file) qs.set('file', params.file);
    if (params.level) qs.set('level', params.level);
    if (params.q) qs.set('q', params.q);
    if (params.lines && params.lines > 0) qs.set('lines', String(params.lines));
    const qstr = qs.toString();
    return request<LogPage>(qstr ? `api/v1/logs?${qstr}` : 'api/v1/logs');
  },

  /* ── Panel Settings & Audit Log ── */
  settingsGet: () => request<SettingsResponse>('api/v1/settings'),
  settingsPut: (settings: Settings, issueSSL = false) =>
    request<{ settings: Settings; certificate: IssuedCert | null }>(
      issueSSL ? 'api/v1/settings?issue_ssl=1' : 'api/v1/settings',
      {
        method: 'PUT',
        body: settings,
      },
    ),

  /* ── API Tokens ── */
  tokensList: () => request<{ tokens: APITokenView[] }>('api/v1/tokens'),
  tokenCreate: (req: APITokenCreateRequest) =>
    request<APITokenCreatedResponse>('api/v1/tokens', {
      method: 'POST',
      body: req,
    }),
  tokenRevoke: (id: string) =>
    request<{ ok: boolean }>(`api/v1/tokens/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  auditLog: (limit = 150) => request<{ events: AuditEvent[] }>(`api/v1/audit-log?limit=${limit}`),

  /* ── v3.3.0: Access Lists ── */
  accessListsList: () =>
    request<{ items: AccessList[]; presets?: string[] }>('api/v1/access-lists'),
  accessListCreate: (payload: AccessListCreateRequest) =>
    request<{ item: AccessList; created_api_keys: AccessListCreatedAPIKey[] }>(
      'api/v1/access-lists',
      {
        method: 'POST',
        body: payload,
      },
    ),
  accessListUpdate: (id: string, payload: AccessListUpdateRequest) =>
    request<{ item: AccessList; synced_sites: string[] }>(
      `api/v1/access-lists/${encodeURIComponent(id)}`,
      {
        method: 'PUT',
        body: payload,
      },
    ),
  accessListDelete: (id: string, force = false) =>
    request<{ deleted: boolean; unbound_sites: string[] }>(
      force
        ? `api/v1/access-lists/${encodeURIComponent(id)}?force=true`
        : `api/v1/access-lists/${encodeURIComponent(id)}`,
      {
        method: 'DELETE',
      },
    ),
  accessListAddUser: (id: string, payload: AccessListBasicUserInput) =>
    request<{ item: AccessList }>(`api/v1/access-lists/${encodeURIComponent(id)}/users`, {
      method: 'POST',
      body: payload,
    }),
  accessListDeleteUser: (id: string, username: string) =>
    request<{ item: AccessList }>(
      `api/v1/access-lists/${encodeURIComponent(id)}/users/${encodeURIComponent(username)}`,
      { method: 'DELETE' },
    ),
  accessListCreateKey: (id: string, label: string) =>
    request<{ item: AccessList; created_key: AccessListCreatedAPIKey }>(
      `api/v1/access-lists/${encodeURIComponent(id)}/keys`,
      {
        method: 'POST',
        body: { label },
      },
    ),
  accessListDeleteKey: (id: string, keyId: string) =>
    request<{ item: AccessList }>(
      `api/v1/access-lists/${encodeURIComponent(id)}/keys/${encodeURIComponent(keyId)}`,
      { method: 'DELETE' },
    ),
  addAccessListEdgeKey: (listId: string, payload: { label?: string; rate_limit?: string }) =>
    request<{ item: CreatedEdgeAPIKey }>(
      `api/v1/access-lists/${encodeURIComponent(listId)}/edge-keys`,
      {
        method: 'POST',
        body: payload,
      },
    ),
  deleteAccessListEdgeKey: (listId: string, keyId: string) =>
    request<{ item: AccessList }>(
      `api/v1/access-lists/${encodeURIComponent(listId)}/edge-keys/${encodeURIComponent(keyId)}`,
      { method: 'DELETE' },
    ),
  siteSetAccessList: (siteName: string, access_list_id: string) =>
    request<{ site: Site }>(`api/v1/sites/${encodeURIComponent(siteName)}/access-list`, {
      method: 'PUT',
      body: { access_list_id },
    }),

  /* ── v3.3.0: Upstream Health Monitoring ── */
  healthmonStatus: () => request<{ items: HealthMonSiteStatus[] }>('api/v1/healthmon/status'),
  healthmonHistory: (siteName: string) =>
    request<{ site: string; backends: HealthMonBackendHistory[] }>(
      `api/v1/healthmon/history?site=${encodeURIComponent(siteName)}`,
    ),
  healthmonConfigGet: (siteName: string) =>
    request<{ config: HealthMonSiteConfig }>(
      `api/v1/healthmon/config/${encodeURIComponent(siteName)}`,
    ),
  healthmonConfigPut: (siteName: string, config: HealthMonSiteConfig) =>
    request<{ config: HealthMonSiteConfig }>(
      `api/v1/healthmon/config/${encodeURIComponent(siteName)}`,
      {
        method: 'PUT',
        body: config,
      },
    ),
  healthmonProbe: (siteName: string) =>
    request<{ status: HealthMonSiteStatus }>(
      `api/v1/healthmon/probe/${encodeURIComponent(siteName)}`,
      {
        method: 'POST',
        body: {},
      },
    ),

  /* ── v3.3.0: Telemetry & RTReport ── */
  telemetryRTReport: () => request<RTReportSnapshot>('api/v1/telemetry/rtreport'),
  telemetrySeries: (tier: TelemetryTier) =>
    request<TelemetrySeriesResponse>(`api/v1/telemetry/series?tier=${encodeURIComponent(tier)}`),
  metricsPrometheus: async () => {
    const res = await fetch(apiUrl('api/v1/metrics/prometheus'), {
      credentials: 'same-origin',
    });
    if (!res.ok) throw new ApiError(res.status, `HTTP ${res.status}`);
    return res.text();
  },

  /* ── v3.3.0: Firewalld Whitelist ── */
  firewalldWhitelistList: () => request<FirewalldWhitelistStatus>('api/v1/firewalld/whitelist'),
  firewalldWhitelistAdd: (target: string, note: string, force = false) =>
    request<{ ok: boolean; result: string }>('api/v1/firewalld/whitelist', {
      method: 'POST',
      body: { target, note, force },
    }),
  firewalldWhitelistDelete: (target: string) =>
    request<{ ok: boolean; result: string }>(
      `api/v1/firewalld/whitelist?target=${encodeURIComponent(target)}`,
      {
        method: 'DELETE',
        body: { target },
      },
    ),

  /* ── v3.3.0: Alerts Center ── */
  alertChannelsList: () => request<{ items: AlertChannelView[] }>('api/v1/alerts/channels'),
  alertChannelCreate: (input: AlertChannelInput) =>
    request<{ item: AlertChannelView }>('api/v1/alerts/channels', {
      method: 'POST',
      body: input,
    }),
  alertChannelUpdate: (id: string, input: AlertChannelInput) =>
    request<{ item: AlertChannelView }>(`api/v1/alerts/channels/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: input,
    }),
  alertChannelDelete: (id: string) =>
    request<{ deleted: boolean }>(`api/v1/alerts/channels/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  alertChannelTest: (id: string) =>
    request<{ ok: boolean; error?: string }>(
      `api/v1/alerts/channels/${encodeURIComponent(id)}/test`,
      { method: 'POST', body: {} },
    ),
  alertRulesGet: () => request<{ items: AlertRule[] }>('api/v1/alerts/rules'),
  alertRulesPut: (items: AlertRule[]) =>
    request<{ items: AlertRule[] }>('api/v1/alerts/rules', {
      method: 'PUT',
      body: { items },
    }),
  alertHistory: (limit = 100) =>
    request<{ items: AlertHistoryEntry[]; stats?: AlertEngineStats }>(
      `api/v1/alerts/history?limit=${limit}`,
    ),

  /* ── v3.3.0: Snapshot Diffs & Multi-File Snapshots ── */
  olsSnapshotDiff: (id: string) =>
    request<SnapshotDiffResponse>(`api/v1/ols/snapshots/${encodeURIComponent(id)}/diff`),
  olsMultiSnapshots: () =>
    request<{ items: MultiSnapshotMeta[] }>('api/v1/ols/snapshots/multi'),
  olsMultiSnapshotDiff: (id: string) =>
    request<MultiSnapshotDiffResponse>(
      `api/v1/ols/snapshots/multi/${encodeURIComponent(id)}/diff`,
    ),
  olsMultiRollback: (id: string) =>
    request<{ rolled_back: boolean; id: string; result: MultiApplyResult }>(
      `api/v1/ols/snapshots/multi/${encodeURIComponent(id)}/rollback`,
      {
        method: 'POST',
        body: {},
      },
    ),

  /* ── v3.3.0: Redacted Config Migration Bundle ── */
  configExport: () => request<BundleV1>('api/v1/config/export'),
  configImportPreview: (payload: {
    bundle: unknown;
    credential_policy: CredentialPolicy;
    overwrite_sites: string[];
  }) =>
    request<BundlePreviewResult>('api/v1/config/import/preview', {
      method: 'POST',
      body: payload,
    }),
  configImportApply: (payload: {
    bundle: unknown;
    credential_policy: CredentialPolicy;
    overwrite_sites: string[];
    preview_token: BundlePreviewResult['preview_token'];
  }) =>
    request<{ applied: boolean; sites_applied: number; access_lists_applied: number }>(
      'api/v1/config/import/apply',
      {
        method: 'POST',
        body: payload,
      },
    ),

  /* ── v3.3.0: PHP Runtime & LSAPI Pools ── */
  phpVersions: () => request<PHPInventory>('api/v1/php/versions'),
  phpPoolCreate: (payload: PHPPoolRequest) =>
    request<{ pool: PHPPoolInfo; warnings?: string[] }>('api/v1/php/pools', {
      method: 'POST',
      body: payload,
    }),
  siteSetPHP: (siteName: string, version_key: string) =>
    request<{ site: Site; warnings?: string[] }>(
      `api/v1/sites/${encodeURIComponent(siteName)}/php`,
      {
        method: 'PUT',
        body: { version_key },
      },
    ),
};
