import { api, setCSRFToken } from './api';
import { getDict, type Dict } from './i18n';
import type {
  AuthResponse,
  Capabilities,
  ConfigField,
  ConfigTestResult,
  HealthResponse,
  Locale,
  QuickActionKind,
  SiteScopeMode,
  Theme,
  ThemeMode,
  ToastMessage,
  UserRole,
  ViewId,
} from './types';

function readInitialThemeMode(): ThemeMode {
  try {
    const saved = localStorage.getItem('litehttpd.themeMode');
    if (saved === 'system' || saved === 'light' || saved === 'dark') {
      return saved;
    }
    const legacy = localStorage.getItem('litehttpd.theme');
    if (legacy === 'light' || legacy === 'dark') {
      return legacy;
    }
  } catch {
    // ignore storage errors
  }
  return 'system';
}

function readSystemDark(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false;
  }
  return window.matchMedia('(prefers-color-scheme: dark)').matches;
}

function readInitialLocale(): Locale {
  try {
    const saved = localStorage.getItem('litehttpd.locale');
    if (saved === 'zh' || saved === 'en') return saved;
  } catch {
    // ignore
  }
  return typeof navigator !== 'undefined' && navigator.language.toLowerCase().startsWith('zh')
    ? 'zh'
    : 'en';
}

export function resolveViewFromHash(rawHash: string): ViewId | null {
  const h = rawHash.replace(/^#\/?/, '').trim().toLowerCase();
  // Backward-compatible aliases from v3.0
  if (h === 'ols') return 'server';
  if (h === 'settings') return 'system';
  if (
    h === 'dashboard' ||
    h === 'proxies' ||
    h === 'sites' ||
    h === 'traffic' ||
    h === 'defense' ||
    h === 'htaccess' ||
    h === 'server' ||
    h === 'system'
  ) {
    return h;
  }
  return null;
}

function readInitialView(): ViewId {
  if (typeof window === 'undefined') return 'dashboard';
  return resolveViewFromHash(window.location.hash) ?? 'dashboard';
}

let toastSeq = 1;
let mediaBound = false;

export class AppState {
  private reloginHandler: (() => void) | null = null;

  themeMode = $state<ThemeMode>(readInitialThemeMode());
  systemDark = $state<boolean>(readSystemDark());
  resolvedTheme = $derived<Theme>(
    this.themeMode === 'system' ? (this.systemDark ? 'dark' : 'light') : this.themeMode,
  );
  // Backward-compatible getter for legacy views until Wave 3B completes
  get theme(): Theme {
    return this.resolvedTheme;
  }

  locale = $state<Locale>(readInitialLocale());
  view = $state<ViewId>(readInitialView());
  mobileMenuOpen = $state(false);

  username = $state('');
  sessionExpiresAt = $state('');
  role = $state<UserRole | ''>('');
  scopes = $state<string[]>([]);
  siteScopeMode = $state<SiteScopeMode>('restricted');
  allowedSites = $state<string[]>([]);
  totpEnabled = $state(false);
  recoveryCodesRemaining = $state<number | null>(null);
  sessionId = $state('');
  policyEpoch = $state<number | null>(null);
  olsRunning = $state<boolean | null>(null);
  shmAvailable = $state<boolean | null>(null);
  version = $state('');
  health = $state.raw<HealthResponse | null>(null);

  capabilities = $state.raw<Capabilities | null>(null);
  fieldMeta = $state<Record<string, ConfigField>>({});

  // Cross-view deep-link context
  selectedSiteForDetail = $state<string | null>(null);
  selectedSiteForDefense = $state<string | null>(null);
  selectedSiteForHtaccess = $state<string | null>(null);
  selectedSystemTab = $state<'logs' | 'certs' | 'panel' | 'audit' | null>(null);
  quickActionModal = $state<QuickActionKind | null>(null);

  // Global topbar OLS action state
  olsTesting = $state(false);
  olsReloading = $state(false);
  lastConfigTest = $state.raw<ConfigTestResult | null>(null);

  // Optional live sidebar counters updated by views
  siteCount = $state<number | null>(null);
  proxyCount = $state<number | null>(null);
  banCount = $state<number | null>(null);

  toasts = $state<ToastMessage[]>([]);

  t: Dict = $derived(getDict(this.locale));

  constructor() {
    this.bindSystemThemeListener();
  }

  bindSystemThemeListener() {
    if (mediaBound || typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return;
    }
    mediaBound = true;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const handler = (ev: MediaQueryListEvent) => {
      this.systemDark = ev.matches;
      if (this.themeMode === 'system') {
        document.documentElement.dataset.theme = ev.matches ? 'dark' : 'light';
      }
    };
    if (typeof mq.addEventListener === 'function') {
      mq.addEventListener('change', handler);
    }
  }

  setThemeMode(next: ThemeMode) {
    this.themeMode = next;
    const resolved: Theme = next === 'system' ? (this.systemDark ? 'dark' : 'light') : next;
    if (typeof document !== 'undefined') {
      document.documentElement.dataset.theme = resolved;
    }
    try {
      localStorage.setItem('litehttpd.themeMode', next);
    } catch {
      // ignore
    }
  }

  setTheme(next: Theme) {
    this.setThemeMode(next);
  }

  toggleTheme() {
    this.setThemeMode(this.resolvedTheme === 'dark' ? 'light' : 'dark');
  }

  setLocale(next: Locale) {
    this.locale = next;
    if (typeof document !== 'undefined') {
      document.documentElement.lang = next === 'zh' ? 'zh-CN' : 'en';
    }
    try {
      localStorage.setItem('litehttpd.locale', next);
    } catch {
      // ignore
    }
  }

  toggleLocale() {
    this.setLocale(this.locale === 'en' ? 'zh' : 'en');
  }

  navigate(next: ViewId) {
    this.view = next;
    this.mobileMenuOpen = false;
    if (typeof window !== 'undefined' && window.location.hash !== `#${next}`) {
      window.location.hash = next;
    }
  }

  openSiteDetail(siteName: string) {
    this.selectedSiteForDetail = siteName;
    this.navigate('sites');
  }

  openSiteDefense(siteName: string) {
    this.selectedSiteForDefense = siteName;
    this.navigate('defense');
  }

  openSiteHtaccess(siteName: string) {
    this.selectedSiteForHtaccess = siteName;
    this.navigate('htaccess');
  }

  openSystemTab(tab: 'logs' | 'certs' | 'panel' | 'audit') {
    this.selectedSystemTab = tab;
    this.navigate('system');
  }

  openQuickAction(kind: QuickActionKind) {
    this.quickActionModal = kind;
    if (kind === 'proxy') {
      this.navigate('proxies');
    } else if (kind === 'site') {
      this.navigate('sites');
    } else if (kind === 'listener') {
      this.navigate('traffic');
    }
  }

  clearQuickAction() {
    this.quickActionModal = null;
  }

  getFieldMeta(key: string): ConfigField | null {
    const normalized = key.trim().toLowerCase();
    return this.fieldMeta[normalized] ?? null;
  }

  async loadBootstrapMeta() {
    const [capRes, fieldsRes] = await Promise.allSettled([api.capabilities(), api.metaFields()]);
    if (capRes.status === 'fulfilled') {
      this.capabilities = capRes.value;
    }
    if (fieldsRes.status === 'fulfilled') {
      const map: Record<string, ConfigField> = {};
      for (const f of fieldsRes.value.fields ?? []) {
        map[f.key.toLowerCase()] = f;
      }
      this.fieldMeta = map;
    }
  }

  hasScope(scope: string): boolean {
    return this.scopes.includes('admin') || this.scopes.includes(scope);
  }

  isAdmin = $derived(this.role === 'admin' || this.scopes.includes('admin'));

  setSession(auth: AuthResponse) {
    this.username = auth.username;
    this.sessionExpiresAt = auth.expires_at ?? '';
    this.role = auth.role ?? 'viewer';
    this.scopes = Array.isArray(auth.scopes) ? [...auth.scopes] : [];
    this.siteScopeMode = auth.site_scope_mode ?? 'restricted';
    this.allowedSites = Array.isArray(auth.allowed_sites) ? [...auth.allowed_sites] : [];
    this.totpEnabled = Boolean(auth.totp_enabled);
    this.recoveryCodesRemaining =
      typeof auth.recovery_codes_remaining === 'number' ? auth.recovery_codes_remaining : null;
    this.sessionId = auth.session_id ?? '';
    setCSRFToken(auth.csrf_token);
  }

  setReloginHandler(fn: (() => void) | null) {
    this.reloginHandler = fn;
  }

  forceRelogin() {
    this.clearSession();
    if (this.reloginHandler) {
      this.reloginHandler();
    }
  }

  clearSession() {
    this.username = '';
    this.sessionExpiresAt = '';
    this.role = '';
    this.scopes = [];
    this.siteScopeMode = 'restricted';
    this.allowedSites = [];
    this.totpEnabled = false;
    this.recoveryCodesRemaining = null;
    this.sessionId = '';
    this.policyEpoch = null;
    this.capabilities = null;
    this.fieldMeta = {};
    this.selectedSiteForDetail = null;
    this.selectedSiteForDefense = null;
    this.selectedSiteForHtaccess = null;
    this.selectedSystemTab = null;
    this.quickActionModal = null;
    this.lastConfigTest = null;
    this.mobileMenuOpen = false;
    this.siteCount = null;
    this.proxyCount = null;
    this.banCount = null;
    this.olsTesting = false;
    this.olsReloading = false;
    setCSRFToken('');
  }

  updateEpoch(epoch: number | null | undefined, bumped?: boolean) {
    if (typeof epoch === 'number' && (bumped !== false || epoch > 0)) {
      this.policyEpoch = epoch;
    }
  }

  toast(kind: ToastMessage['kind'], text: string, durationMs = 4200) {
    const id = toastSeq++;
    this.toasts.push({ id, kind, text });
    if (this.toasts.length > 5) {
      this.toasts.shift();
    }
    if (typeof window !== 'undefined') {
      window.setTimeout(() => {
        this.dismissToast(id);
      }, durationMs);
    }
  }

  dismissToast(id: number) {
    const idx = this.toasts.findIndex((t) => t.id === id);
    if (idx >= 0) this.toasts.splice(idx, 1);
  }
}

export const appState = new AppState();
