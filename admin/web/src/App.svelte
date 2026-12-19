<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ApiError, setUnauthorizedHandler } from './lib/api';
  import DashboardView from './lib/components/DashboardView.svelte';
  import DefenseView from './lib/components/DefenseView.svelte';
  import HtaccessView from './lib/components/HtaccessView.svelte';
  import Icon from './lib/components/Icon.svelte';
  import LoginView from './lib/components/LoginView.svelte';
  import OlsConfigView from './lib/components/OlsConfigView.svelte';
  import SettingsView from './lib/components/SettingsView.svelte';
  import SetupView from './lib/components/SetupView.svelte';
  import SitesView from './lib/components/SitesView.svelte';
  import ToastHost from './lib/components/ToastHost.svelte';
  import { appState } from './lib/state.svelte';
  import type { AuthResponse, SetupStatus, ViewId } from './lib/types';

  type Gate = 'loading' | 'setup' | 'login' | 'ready';

  let gate = $state<Gate>('loading');
  let setupStatus = $state.raw<SetupStatus | null>(null);
  let bootError = $state('');

  const navItems: Array<{ id: ViewId; icon: 'activity' | 'shield' | 'file-code' | 'server' | 'globe' | 'settings' }> = [
    { id: 'dashboard', icon: 'activity' },
    { id: 'defense', icon: 'shield' },
    { id: 'htaccess', icon: 'file-code' },
    { id: 'ols', icon: 'server' },
    { id: 'sites', icon: 'globe' },
    { id: 'settings', icon: 'settings' },
  ];

  async function boot() {
    gate = 'loading';
    bootError = '';
    try {
      const [hRes, sRes] = await Promise.allSettled([api.health(), api.setupStatus()]);
      if (hRes.status === 'fulfilled') {
        appState.health = hRes.value;
        appState.version = hRes.value.version;
        appState.olsRunning = hRes.value.ols_running;
        appState.shmAvailable = hRes.value.shm_available;
      }
      if (sRes.status === 'fulfilled') {
        setupStatus = sRes.value;
        if (sRes.value.needs_setup) {
          gate = 'setup';
          return;
        }
      }
      try {
        const me = await api.me();
        appState.setSession(me.username, me.csrf_token, me.expires_at ?? '');
        gate = 'ready';
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          appState.clearSession();
          gate = 'login';
          return;
        }
        throw err;
      }
    } catch (err) {
      bootError = err instanceof ApiError ? err.message : String(err);
      gate = 'login';
    }
  }

  onMount(() => {
    setUnauthorizedHandler(() => {
      appState.clearSession();
      gate = 'login';
    });
    void boot();
    return () => setUnauthorizedHandler(null);
  });

  $effect(() => {
    document.documentElement.lang = appState.locale;
    document.documentElement.dataset.theme = appState.theme;
  });

  function handleHashChange() {
    const h = window.location.hash.replace(/^#\/?/, '').trim();
    if (h === 'dashboard' || h === 'defense' || h === 'htaccess' || h === 'ols' || h === 'sites' || h === 'settings') {
      appState.view = h;
    }
  }

  function handleAuthSuccess(auth: AuthResponse, fromSetup = false) {
    appState.setSession(auth.username, auth.csrf_token, auth.expires_at ?? '');
    if (fromSetup) {
      appState.toast('ok', appState.t.setup.success);
      // Normalize URL away from /setup (preserving any secret_path_prefix!)
      const cleaned = window.location.pathname.replace(/\/setup\/?$/, '/');
      if (cleaned !== window.location.pathname || window.location.search) {
        window.history.replaceState(null, '', `${cleaned}#dashboard`);
      }
      appState.view = 'dashboard';
    }
    gate = 'ready';
  }

  async function handleLogout() {
    try {
      await api.logout();
    } catch {
      // Clear local session regardless.
    }
    appState.clearSession();
    gate = 'login';
  }

  let currentNavLabel = $derived(appState.t.nav[appState.view]);
</script>

<svelte:window onhashchange={handleHashChange} />

{#if gate === 'loading'}
  <div class="boot-screen">
    <div class="boot-brand">
      <Icon name="shield" size={26} />
      <span>{appState.t.brand.name}</span>
    </div>
    <div class="dim mono" style="font-size:12px">{appState.t.common.loading}</div>
  </div>
{:else if gate === 'setup' && setupStatus}
  <SetupView status={setupStatus} onComplete={(auth) => handleAuthSuccess(auth, true)} />
{:else if gate === 'login'}
  <div class="login-wrap">
    {#if bootError}
      <div class="boot-banner alert alert-err">
        <Icon name="alert" size={14} />
        <span>{bootError}</span>
      </div>
    {/if}
    <LoginView onLogin={(auth) => handleAuthSuccess(auth, false)} />
  </div>
{:else}
  <div class="shell">
    {#if appState.mobileMenuOpen}
      <button
        type="button"
        class="rail-backdrop"
        aria-label={appState.t.common.close}
        onclick={() => (appState.mobileMenuOpen = false)}
      ></button>
    {/if}

    <aside class={['rail', { open: appState.mobileMenuOpen }]}>
      <div class="rail-brand">
        <div class="rail-mark">
          <Icon name="shield" size={17} />
        </div>
        <div class="rail-brand-text">
          <strong>{appState.t.brand.name}</strong>
          <span>{appState.t.brand.sub}</span>
        </div>
      </div>

      <nav class="rail-nav" aria-label="Primary navigation">
        {#each navItems as item (item.id)}
          <button
            type="button"
            class={['nav-item', { active: appState.view === item.id }]}
            aria-current={appState.view === item.id ? 'page' : undefined}
            onclick={() => appState.navigate(item.id)}
          >
            <Icon name={item.icon} size={15} />
            <span>{appState.t.nav[item.id]}</span>
          </button>
        {/each}
      </nav>

      <div class="rail-foot">
        <div class="mono dim" style="font-size:11px">
          v{appState.version || '3.0.0'}
        </div>
        <div class="mono dim" style="font-size:11px">{appState.username}</div>
      </div>
    </aside>

    <div class="main-col">
      <header class="topbar">
        <div class="topbar-left">
          <button
            type="button"
            class="btn btn-sm btn-ghost mobile-menu-btn"
            aria-label={appState.t.topbar.menu}
            onclick={() => (appState.mobileMenuOpen = !appState.mobileMenuOpen)}
          >
            <Icon name="menu" size={16} />
          </button>
          <span class="topbar-title">{currentNavLabel}</span>
        </div>

        <div class="topbar-right">
          <span
            class={[
              'badge',
              appState.olsRunning === true ? 'badge-ok' : appState.olsRunning === false ? 'badge-warn' : 'badge-neutral',
            ]}
          >
            <span class="dot"></span>
            <span class="hide-xs">
              {appState.olsRunning === true
                ? appState.t.topbar.olsOnline
                : appState.olsRunning === false
                  ? appState.t.topbar.olsOffline
                  : appState.t.topbar.olsUnknown}
            </span>
          </span>

          {#if appState.policyEpoch !== null}
            <span class="badge badge-accent mono tabular hide-sm">
              {appState.t.topbar.epoch} #{appState.policyEpoch}
            </span>
          {/if}

          <button
            type="button"
            class="btn btn-sm btn-ghost"
            aria-label="Toggle language"
            onclick={() => appState.toggleLocale()}
          >
            {appState.t.topbar.langSwitch}
          </button>

          <button
            type="button"
            class="btn btn-sm btn-ghost"
            aria-label={appState.theme === 'dark' ? appState.t.topbar.themeDark : appState.t.topbar.themeLight}
            onclick={() => appState.toggleTheme()}
          >
            <Icon name={appState.theme === 'dark' ? 'sun' : 'moon'} size={15} />
          </button>

          <button
            type="button"
            class="btn btn-sm btn-ghost"
            aria-label={appState.t.topbar.logout}
            onclick={() => void handleLogout()}
          >
            <Icon name="logout" size={14} />
            <span class="hide-sm">{appState.t.topbar.logout}</span>
          </button>
        </div>
      </header>

      <main class="content">
        {#if appState.view === 'dashboard'}
          <DashboardView />
        {:else if appState.view === 'defense'}
          <DefenseView />
        {:else if appState.view === 'htaccess'}
          <HtaccessView />
        {:else if appState.view === 'ols'}
          <OlsConfigView />
        {:else if appState.view === 'sites'}
          <SitesView />
        {:else if appState.view === 'settings'}
          <SettingsView />
        {/if}
      </main>
    </div>
  </div>
{/if}

<ToastHost />

<style>
  .boot-screen {
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 10px;
    background: var(--bg-canvas);
  }

  .boot-brand {
    display: flex;
    align-items: center;
    gap: 8px;
    color: var(--accent);
    font-size: 18px;
    font-weight: 700;
  }

  .login-wrap {
    position: relative;
  }

  .boot-banner {
    position: fixed;
    top: 12px;
    left: 50%;
    transform: translateX(-50%);
    z-index: 40;
    max-width: 90vw;
  }

  .shell {
    min-height: 100vh;
    display: flex;
    background: var(--bg-canvas);
  }

  .rail {
    width: var(--rail-w);
    flex-shrink: 0;
    background: var(--bg-surface);
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    position: sticky;
    top: 0;
    height: 100vh;
    z-index: 45;
  }

  .rail-brand {
    height: var(--topbar-h);
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 0 14px;
    border-bottom: 1px solid var(--border);
  }

  .rail-mark {
    width: 28px;
    height: 28px;
    border-radius: 6px;
    background: var(--accent-soft);
    color: var(--accent);
    display: flex;
    align-items: center;
    justify-content: center;
    border: 1px solid rgba(56, 189, 248, 0.25);
  }

  .rail-brand-text {
    display: flex;
    flex-direction: column;
    line-height: 1.15;
  }

  .rail-brand-text strong {
    font-size: 13.5px;
    font-weight: 700;
  }

  .rail-brand-text span {
    font-size: 11px;
    color: var(--text-muted);
  }

  .rail-nav {
    flex: 1;
    padding: 10px 8px;
    display: flex;
    flex-direction: column;
    gap: 3px;
    overflow-y: auto;
  }

  .nav-item {
    display: flex;
    align-items: center;
    gap: 9px;
    height: 35px;
    padding: 0 10px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-secondary);
    font-size: 13px;
    font-weight: 500;
    text-align: left;
    white-space: nowrap;
    transition: background-color 0.12s ease, color 0.12s ease, border-color 0.12s ease;
  }

  .nav-item:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .nav-item.active {
    background: var(--accent-soft);
    color: var(--accent);
    border-color: rgba(56, 189, 248, 0.22);
    font-weight: 600;
  }

  .rail-foot {
    padding: 10px 14px;
    border-top: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .rail-backdrop {
    display: none;
  }

  .main-col {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
  }

  .topbar {
    height: var(--topbar-h);
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 16px;
    position: sticky;
    top: 0;
    z-index: 30;
    gap: 10px;
  }

  .topbar-left,
  .topbar-right {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .topbar-title {
    font-size: 13.5px;
    font-weight: 600;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .mobile-menu-btn {
    display: none;
  }

  .content {
    flex: 1;
    padding: 18px 20px 32px;
    max-width: 1440px;
    width: 100%;
    margin: 0 auto;
  }

  @media (max-width: 960px) {
    .rail {
      position: fixed;
      left: 0;
      top: 0;
      bottom: 0;
      transform: translateX(-100%);
      transition: transform 0.16s ease;
    }

    .rail.open {
      transform: translateX(0);
    }

    .rail-backdrop {
      display: block;
      position: fixed;
      inset: 0;
      z-index: 40;
      border: none;
      background: rgba(5, 8, 13, 0.65);
    }

    .mobile-menu-btn {
      display: inline-flex;
    }

    .content {
      padding: 14px 12px 28px;
    }
  }

  @media (max-width: 640px) {
    .hide-sm {
      display: none;
    }
  }

  @media (max-width: 420px) {
    .hide-xs {
      display: none;
    }
  }
</style>
