import type {
  ApplyResult,
  AuditEvent,
  AuditReport,
  AuthResponse,
  DefenseConfig,
  DefenseResponse,
  ExplainReport,
  ExtProcessor,
  FirewalldStatus,
  HealthResponse,
  HtaccessFileItem,
  HtaccessFileResponse,
  HtaccessSaveResponse,
  IssuedCert,
  MetricsResponse,
  OLSConfigResponse,
  PasswordChangeResponse,
  ServerTuning,
  Settings,
  SettingsResponse,
  SetupStatus,
  Site,
  SiteTemplate,
  SnapshotMeta,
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
    if (data && typeof data === 'object' && 'error' in data && typeof (data as { error: unknown }).error === 'string') {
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

  metrics: () => request<MetricsResponse>('api/v1/dashboard/metrics'),

  defenseGet: () => request<DefenseResponse>('api/v1/defense'),
  defensePut: (expected_etag: string, defense: DefenseConfig) =>
    request<ApplyResult>('api/v1/defense', {
      method: 'PUT',
      body: { expected_etag, defense },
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
  olsRollback: (id: string) =>
    request<ApplyResult>(`api/v1/ols/snapshots/${encodeURIComponent(id)}/rollback`, {
      method: 'POST',
    }),

  sitesList: () => request<{ sites: Site[] }>('api/v1/sites'),
  sitesCreate: (payload: { name: string; domain: string; template: SiteTemplate; upstream_port?: number }) =>
    request<Site>('api/v1/sites', {
      method: 'POST',
      body: payload,
    }),
  sitesDelete: (name: string) =>
    request<{ ok: boolean }>(`api/v1/sites/${encodeURIComponent(name)}`, {
      method: 'DELETE',
    }),
  sitesSSL: (name: string, force = false) =>
    request<{ site: Site; certificate: IssuedCert }>(`api/v1/sites/${encodeURIComponent(name)}/ssl`, {
      method: 'POST',
      body: { force },
    }),

  settingsGet: () => request<SettingsResponse>('api/v1/settings'),
  settingsPut: (settings: Settings, issueSSL = false) =>
    request<{ settings: Settings; certificate: IssuedCert | null }>(
      issueSSL ? 'api/v1/settings?issue_ssl=1' : 'api/v1/settings',
      {
        method: 'PUT',
        body: settings,
      },
    ),

  auditLog: (limit = 150) => request<{ events: AuditEvent[] }>(`api/v1/audit-log?limit=${limit}`),
};
