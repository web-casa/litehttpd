import { setCSRFToken } from './api';
import { getDict, type Dict } from './i18n';
import type { HealthResponse, Locale, Theme, ToastMessage, ViewId } from './types';

function readInitialTheme(): Theme {
  try {
    const saved = localStorage.getItem('litehttpd.theme');
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // ignore
  }
  return 'dark';
}

function readInitialLocale(): Locale {
  try {
    const saved = localStorage.getItem('litehttpd.locale');
    if (saved === 'zh' || saved === 'en') return saved;
  } catch {
    // ignore
  }
  return typeof navigator !== 'undefined' && navigator.language.toLowerCase().startsWith('zh') ? 'zh' : 'en';
}

function readInitialView(): ViewId {
  if (typeof window === 'undefined') return 'dashboard';
  const h = window.location.hash.replace(/^#\/?/, '').trim();
  if (h === 'dashboard' || h === 'defense' || h === 'htaccess' || h === 'ols' || h === 'sites' || h === 'settings') {
    return h;
  }
  return 'dashboard';
}

let toastSeq = 1;

export class AppState {
  theme = $state<Theme>(readInitialTheme());
  locale = $state<Locale>(readInitialLocale());
  view = $state<ViewId>(readInitialView());
  mobileMenuOpen = $state(false);

  username = $state('');
  sessionExpiresAt = $state('');
  policyEpoch = $state<number | null>(null);
  olsRunning = $state<boolean | null>(null);
  shmAvailable = $state<boolean | null>(null);
  version = $state('');
  health = $state.raw<HealthResponse | null>(null);

  toasts = $state<ToastMessage[]>([]);

  t: Dict = $derived(getDict(this.locale));

  setTheme(next: Theme) {
    this.theme = next;
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem('litehttpd.theme', next);
    } catch {
      // ignore
    }
  }

  toggleTheme() {
    this.setTheme(this.theme === 'dark' ? 'light' : 'dark');
  }

  setLocale(next: Locale) {
    this.locale = next;
    document.documentElement.lang = next;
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
    if (window.location.hash !== `#${next}`) {
      window.location.hash = next;
    }
  }

  setSession(username: string, csrf: string, expiresAt = '') {
    this.username = username;
    this.sessionExpiresAt = expiresAt;
    setCSRFToken(csrf);
  }

  clearSession() {
    this.username = '';
    this.sessionExpiresAt = '';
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
    window.setTimeout(() => {
      this.dismissToast(id);
    }, durationMs);
  }

  dismissToast(id: number) {
    const idx = this.toasts.findIndex((t) => t.id === id);
    if (idx >= 0) this.toasts.splice(idx, 1);
  }
}

export const appState = new AppState();
