<script lang="ts">
  import type { Component } from 'svelte';
  import { onMount } from 'svelte';
  import { api, ApiError, setUnauthorizedHandler } from './lib/api';
  import DashboardView from './lib/components/DashboardView.svelte';
  import Icon, { type IconName } from './lib/components/Icon.svelte';
  import LoginView from './lib/components/LoginView.svelte';
  import Logo from './lib/components/Logo.svelte';
  import ToastHost from './lib/components/ToastHost.svelte';
  import { appState, resolveViewFromHash } from './lib/state.svelte';
  import type { AuthResponse, SetupStatus, ThemeMode, ViewId } from './lib/types';

  type LazyViewId = Exclude<ViewId, 'dashboard'>;

  const viewLoaders: Record<LazyViewId, () => Promise<{ default: Component }>> = {
    proxies: () => import('./lib/components/ProxyHostsView.svelte'),
    sites: () => import('./lib/components/SitesView.svelte'),
    traffic: () => import('./lib/components/TrafficView.svelte'),
    defense: () => import('./lib/components/DefenseView.svelte'),
    htaccess: () => import('./lib/components/HtaccessView.svelte'),
    server: () => import('./lib/components/ServerConfigView.svelte'),
    system: () => import('./lib/components/SystemView.svelte'),
  };

  let loadedViews = $state<Partial<Record<LazyViewId, Component>>>({});
  let viewLoadErr = $state<Partial<Record<LazyViewId, string>>>({});
  let setupComp = $state.raw<Component<{ status: SetupStatus; onComplete: (auth: AuthResponse) => void }> | null>(null);
  let setupLoadErr = $state('');
  let setupLoadSeq = $state(0);
  let ActiveCmp = $derived(appState.view !== 'dashboard' ? loadedViews[appState.view] ?? null : null);
  let SetupCmp = $derived(setupComp);

  $effect(() => {
    void setupLoadSeq;
    if (gate === 'setup' && !setupComp) {
      setupLoadErr = '';
      void import('./lib/components/SetupView.svelte')
        .then((m) => {
          setupComp = m.default;
          setupLoadErr = '';
        })
        .catch((err) => {
          setupLoadErr = err instanceof Error ? err.message : String(err);
        });
    }
  });

  $effect(() => {
    const v = appState.view;
    if (gate !== 'ready' || v === 'dashboard' || loadedViews[v]) return;
    if ((v === 'server' || v === 'traffic') && !appState.isAdmin) return;
    if (v === 'htaccess' && !appState.hasScope('diag:read')) return;
    const loader = viewLoaders[v];
    void loader()
      .then((mod) => {
        loadedViews = { ...loadedViews, [v]: mod.default };
        if (viewLoadErr[v]) {
          const nextErr = { ...viewLoadErr };
          delete nextErr[v];
          viewLoadErr = nextErr;
        }
      })
      .catch((err) => {
        viewLoadErr = {
          ...viewLoadErr,
          [v]: err instanceof Error ? err.message : String(err),
        };
      });
  });

  type Gate = 'loading' | 'setup' | 'login' | 'ready';

  let gate = $state<Gate>('loading');
  let setupStatus = $state.raw<SetupStatus | null>(null);
  let bootError = $state('');
  let showTestBanner = $state(false);

  interface NavItem {
    id: ViewId;
    icon: IconName;
  }

  interface NavGroup {
    labelKey: 'appsTraffic' | 'securityRules' | 'serverSystem';
    items: NavItem[];
  }

  const navGroups: NavGroup[] = [
    {
      labelKey: 'appsTraffic',
      items: [
        { id: 'dashboard', icon: 'dashboard' },
        { id: 'proxies', icon: 'proxy' },
        { id: 'sites', icon: 'sites' },
        { id: 'traffic', icon: 'traffic' },
      ],
    },
    {
      labelKey: 'securityRules',
      items: [
        { id: 'defense', icon: 'shield' },
        { id: 'htaccess', icon: 'code' },
      ],
    },
    {
      labelKey: 'serverSystem',
      items: [
        { id: 'server', icon: 'server' },
        { id: 'system', icon: 'settings' },
      ],
    },
  ];

  let visibleNavGroups = $derived.by(() =>
    navGroups
      .map((group) => ({
        ...group,
        items: group.items.filter((item) => {
          if (item.id === 'server' || item.id === 'traffic') {
            return appState.isAdmin;
          }
          if (item.id === 'htaccess') {
            return appState.hasScope('diag:read');
          }
          return true;
        }),
      }))
      .filter((group) => group.items.length > 0),
  );

  let roleTone = $derived.by(() => {
    if (appState.role === 'admin') return 'accent';
    if (appState.role === 'operator') return 'warn';
    return 'neutral';
  });

  const themeOptions: Array<{ mode: ThemeMode; icon: IconName }> = [
    { mode: 'system', icon: 'monitor' },
    { mode: 'light', icon: 'sun' },
    { mode: 'dark', icon: 'moon' },
  ];

  function themeLabel(mode: ThemeMode): string {
    if (mode === 'system') return appState.t.topbar.themeSystem;
    if (mode === 'light') return appState.t.topbar.themeLight;
    return appState.t.topbar.themeDark;
  }

  function badgeForNav(id: ViewId): number | null {
    if (id === 'proxies') return appState.proxyCount;
    if (id === 'sites') return appState.siteCount;
    if (id === 'defense') return appState.banCount;
    return null;
  }

  let engineLabel = $derived.by(() => {
    const eng = appState.capabilities?.engine;
    if (eng === 'litehttpd-full') return appState.t.engine.full;
    if (eng === 'litehttpd-thin') return appState.t.engine.thin;
    if (eng === 'stock-ols') return appState.t.engine.stock;
    return appState.t.engine.checking;
  });

  let engineTone = $derived.by(() => {
    const eng = appState.capabilities?.engine;
    if (eng === 'litehttpd-full') return 'accent';
    if (eng === 'litehttpd-thin') return 'warn';
    return 'neutral';
  });

  let olsStatusText = $derived.by(() => {
    const ver =
      appState.capabilities?.ols_version && appState.capabilities.ols_version !== 'unknown'
        ? `OLS ${appState.capabilities.ols_version}`
        : 'OLS';
    if (appState.olsRunning === true) return `${ver} · ${appState.t.topbar.olsOnline}`;
    if (appState.olsRunning === false) return `${ver} · ${appState.t.topbar.olsOffline}`;
    return `${ver} · ${appState.t.topbar.olsUnknown}`;
  });

  function ensureAllowedView() {
    if (
      ((appState.view === 'server' || appState.view === 'traffic') && !appState.isAdmin) ||
      (appState.view === 'htaccess' && !appState.hasScope('diag:read'))
    ) {
      appState.navigate('dashboard');
    }
  }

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
        appState.setSession(me);
        ensureAllowedView();
        gate = 'ready';
        void appState.loadBootstrapMeta();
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
    appState.bindSystemThemeListener();
    const goLogin = () => {
      appState.clearSession();
      showTestBanner = false;
      gate = 'login';
    };
    setUnauthorizedHandler(goLogin);
    appState.setReloginHandler(() => {
      showTestBanner = false;
      gate = 'login';
    });
    void boot();
    return () => {
      setUnauthorizedHandler(null);
      appState.setReloginHandler(null);
    };
  });

  $effect(() => {
    document.documentElement.lang = appState.locale === 'zh' ? 'zh-CN' : 'en';
    document.documentElement.dataset.theme = appState.resolvedTheme;
  });

  function handleHashChange() {
    const resolved = resolveViewFromHash(window.location.hash);
    if (resolved) {
      appState.view = resolved;
      if (gate === 'ready') {
        ensureAllowedView();
      }
    }
  }

  function handleAuthSuccess(auth: AuthResponse, fromSetup = false) {
    appState.setSession(auth);
    if (fromSetup) {
      appState.toast('ok', appState.t.setup.success);
      const cleaned = window.location.pathname.replace(/\/setup\/?$/, '/');
      if (cleaned !== window.location.pathname || window.location.search) {
        window.history.replaceState(null, '', `${cleaned}#dashboard`);
      }
      appState.view = 'dashboard';
    } else {
      ensureAllowedView();
    }
    gate = 'ready';
    void appState.loadBootstrapMeta();
  }

  async function handleLogout() {
    try {
      await api.logout();
    } catch {
      // Clear local session regardless.
    }
    appState.clearSession();
    showTestBanner = false;
    gate = 'login';
  }

  async function handleSyntaxCheck() {
    if (appState.olsTesting) return;
    appState.olsTesting = true;
    try {
      const res = await api.olsTest();
      appState.lastConfigTest = res;
      if (!res.ok) {
        showTestBanner = true;
        appState.toast('err', appState.t.topbar.syntaxFail, 6000);
      } else if (res.warnings && res.warnings.length > 0) {
        showTestBanner = true;
        appState.toast('warn', appState.t.topbar.syntaxWarn, 5000);
      } else {
        showTestBanner = false;
        appState.toast('ok', appState.t.topbar.syntaxOk);
      }
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : String(err);
      appState.toast('err', `${appState.t.topbar.syntaxFail} ${msg}`, 6000);
    } finally {
      appState.olsTesting = false;
    }
  }

  async function handleGracefulReload() {
    if (appState.olsReloading) return;
    appState.olsReloading = true;
    try {
      const res = await api.olsReload();
      if (res.ok) {
        appState.toast('ok', appState.t.topbar.reloadOk);
        const h = await api.health().catch(() => null);
        if (h) {
          appState.health = h;
          appState.olsRunning = h.ols_running;
          appState.shmAvailable = h.shm_available;
        }
      } else {
        appState.toast('err', res.error || res.output || appState.t.topbar.reloadFail, 6000);
      }
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : String(err);
      appState.toast('err', `${appState.t.topbar.reloadFail} ${msg}`, 6000);
    } finally {
      appState.olsReloading = false;
    }
  }
</script>

<svelte:window onhashchange={handleHashChange} />

{#if gate === 'loading'}
  <div class="boot-screen">
    <Logo size={42} />
    <div class="boot-wordmark">{appState.t.brand.name}</div>
    <div class="dim mono" style="font-size:12.5px">{appState.t.common.loading}</div>
  </div>
{:else if gate === 'setup' && setupStatus}
  {#if SetupCmp}
    <SetupCmp status={setupStatus} onComplete={(auth) => handleAuthSuccess(auth, true)} />
  {:else if setupLoadErr}
    <div class="boot-screen">
      <Logo size={42} />
      <div class="pg-alert err" role="alert" style="max-width:440px">
        <Icon name="error" size={15} />
        <span>{setupLoadErr}</span>
      </div>
      <button type="button" class="pg-btn primary sm" onclick={() => (setupLoadSeq += 1)}>
        {appState.locale === 'zh' ? '重试' : 'Retry'}
      </button>
    </div>
  {:else}
    <div class="boot-screen">
      <Logo size={42} />
      <div class="dim mono" style="font-size:12.5px">{appState.t.common.loading}</div>
    </div>
  {/if}
{:else if gate === 'login'}
  <div class="login-wrap">
    {#if bootError}
      <div class="boot-banner pg-alert err" role="alert">
        <Icon name="error" size={15} />
        <span>{bootError}</span>
      </div>
    {/if}
    <LoginView onLogin={(auth) => handleAuthSuccess(auth, false)} />
  </div>
{:else}
  <header class="pg-topbar">
    <div class="topbar-left">
      <button
        type="button"
        class="pg-btn ghost sm mobile-menu-btn"
        aria-label={appState.t.topbar.menu}
        onclick={() => (appState.mobileMenuOpen = !appState.mobileMenuOpen)}
      >
        <Icon name={appState.mobileMenuOpen ? 'x' : 'menu'} size={17} />
      </button>

      <button
        type="button"
        class="brand-btn"
        onclick={() => appState.navigate('dashboard')}
        aria-label={appState.t.nav.dashboard}
      >
        <Logo size={26} />
        <span class="brand-wordmark">{appState.t.brand.name}</span>
      </button>

      <span class="topbar-sep hide-md" aria-hidden="true"></span>

      <span class="live-status mono hide-sm" title={olsStatusText}>
        <span
          class={[
            'status-dot',
            appState.olsRunning === true
              ? 'ok'
              : appState.olsRunning === false
                ? 'err'
                : 'amber',
          ]}
          aria-hidden="true"
        ></span>
        <span class="live-status-text">{olsStatusText}</span>
      </span>

      {#if appState.policyEpoch !== null}
        <span class="pg-badge accent mono tabular hide-lg">
          {appState.t.topbar.epoch} #{appState.policyEpoch}
        </span>
      {/if}
    </div>

    <div class="topbar-right">
      {#if appState.isAdmin}
        <button
          type="button"
          class="pg-btn subtle sm hide-md"
          disabled={appState.olsTesting}
          onclick={() => void handleSyntaxCheck()}
        >
          <Icon name="check" size={14} />
          <span>{appState.olsTesting ? appState.t.topbar.syntaxChecking : appState.t.topbar.syntaxCheck}</span>
        </button>

        <button
          type="button"
          class="pg-btn subtle sm hide-sm"
          disabled={appState.olsReloading}
          onclick={() => void handleGracefulReload()}
        >
          <Icon name="refresh" size={14} />
          <span>{appState.olsReloading ? appState.t.topbar.reloading : appState.t.topbar.gracefulReload}</span>
        </button>
      {/if}

      {#if appState.hasScope('proxy:write') && (appState.isAdmin || appState.siteScopeMode === 'all')}
        <button
          type="button"
          class="pg-btn primary sm"
          onclick={() => appState.openQuickAction('proxy')}
        >
          <Icon name="plus" size={14} />
          <span class="hide-xs">{appState.t.topbar.quickProxy}</span>
        </button>
      {/if}

      <div class="theme-seg" role="group" aria-label={appState.t.topbar.themeLabel}>
        {#each themeOptions as opt (opt.mode)}
          <button
            type="button"
            aria-pressed={appState.themeMode === opt.mode}
            aria-label={themeLabel(opt.mode)}
            title={themeLabel(opt.mode)}
            onclick={() => appState.setThemeMode(opt.mode)}
          >
            <Icon name={opt.icon} size={13} />
            <span class="hide-lg">{themeLabel(opt.mode)}</span>
          </button>
        {/each}
      </div>

      <button
        type="button"
        class="pg-btn ghost sm"
        aria-label="Toggle language"
        onclick={() => appState.toggleLocale()}
      >
        {appState.t.topbar.langSwitch}
      </button>

      {#if appState.username}
        <span class="user-chip hide-xl" title={appState.username}>
          <span class="mono">{appState.username}</span>
          {#if appState.role}
            <span class={['pg-badge mono role-badge', roleTone]}>{appState.role}</span>
          {/if}
        </span>
      {/if}

      <button
        type="button"
        class="pg-btn ghost sm"
        aria-label={appState.t.topbar.logout}
        title={appState.t.topbar.logout}
        onclick={() => void handleLogout()}
      >
        <Icon name="logout" size={15} />
        <span class="hide-xl">{appState.t.topbar.logout}</span>
      </button>
    </div>
  </header>

  {#if showTestBanner && appState.lastConfigTest}
    <div class="test-banner-wrap">
      <div class={['pg-alert', appState.lastConfigTest.ok ? 'warn' : 'err']} role="status">
        <Icon name={appState.lastConfigTest.ok ? 'warn' : 'error'} size={15} />
        <div class="test-banner-body">
          <strong>
            {appState.lastConfigTest.ok ? appState.t.topbar.syntaxWarn : appState.t.topbar.syntaxFail}
          </strong>
          {#if appState.lastConfigTest.errors?.length}
            <ul class="test-banner-list mono">
              {#each appState.lastConfigTest.errors as line, i (i)}
                <li>{line}</li>
              {/each}
            </ul>
          {/if}
          {#if appState.lastConfigTest.warnings?.length}
            <ul class="test-banner-list mono">
              {#each appState.lastConfigTest.warnings as line, i (i)}
                <li>{line}</li>
              {/each}
            </ul>
          {/if}
        </div>
        <button
          type="button"
          class="pg-btn ghost sm"
          aria-label={appState.t.common.close}
          onclick={() => (showTestBanner = false)}
        >
          <Icon name="x" size={14} />
        </button>
      </div>
    </div>
  {/if}

  <div class="pg-shell">
    {#if appState.mobileMenuOpen}
      <button
        type="button"
        class="rail-backdrop"
        aria-label={appState.t.common.close}
        onclick={() => (appState.mobileMenuOpen = false)}
      ></button>
    {/if}

    <nav class={['pg-rail', { open: appState.mobileMenuOpen }]} aria-label="Primary navigation">
      <div class="rail-mobile-head">
        <div class="rail-mobile-brand">
          <Logo size={24} />
          <span class="brand-wordmark">{appState.t.brand.name}</span>
        </div>
        <button
          type="button"
          class="pg-btn ghost sm"
          aria-label={appState.t.common.close}
          onclick={() => (appState.mobileMenuOpen = false)}
        >
          <Icon name="x" size={16} />
        </button>
      </div>

      {#each visibleNavGroups as group (group.labelKey)}
        <div class="nav-group">
          <div class="nav-group-label">{appState.t.navGroups[group.labelKey]}</div>
          <ul class="nav-list">
            {#each group.items as item (item.id)}
              <li>
                <button
                  type="button"
                  class="nav-item"
                  aria-current={appState.view === item.id ? 'page' : undefined}
                  onclick={() => appState.navigate(item.id)}
                >
                  <span class="nav-item-main">
                    <Icon name={item.icon} size={15} />
                    <span class="nav-item-label">{appState.t.nav[item.id]}</span>
                  </span>
                  {#if badgeForNav(item.id) !== null && (badgeForNav(item.id) ?? 0) > 0}
                    <span class="nav-badge">{badgeForNav(item.id)}</span>
                  {/if}
                </button>
              </li>
            {/each}
          </ul>
        </div>
      {/each}

      <div class="rail-foot">
        <span class={['pg-badge mono', engineTone]}>{engineLabel}</span>
        <div class="rail-foot-meta mono">
          {#if appState.policyEpoch !== null}
            <span>policy_epoch #{appState.policyEpoch}</span>
          {/if}
          <span>v{appState.version || '3.4.0'}</span>
        </div>
      </div>
    </nav>

    <div class="pg-main">
      <main class="view-host">
        {#if appState.view === 'dashboard'}
          <DashboardView />
        {:else if ((appState.view === 'server' || appState.view === 'traffic') && !appState.isAdmin) || (appState.view === 'htaccess' && !appState.hasScope('diag:read'))}
          <div class="pg-page">
            <div class="pg-surface stack" style="gap:8px;max-width:520px">
              <h2 class="pg-section-title">
                <Icon name="lock" size={16} />
                {appState.t.roles.accessDeniedTitle}
              </h2>
              <p class="dim" style="margin:0">{appState.t.roles.accessDeniedDesc}</p>
            </div>
          </div>
        {:else if ActiveCmp}
          <ActiveCmp />
        {:else if viewLoadErr[appState.view]}
          <div class="pg-page">
            <div class="pg-alert err">
              <Icon name="error" size={15} />
              <span class="mono">{viewLoadErr[appState.view]}</span>
            </div>
          </div>
        {:else}
          <div class="pg-page">
            <div class="pg-empty">{appState.t.common.loading}</div>
          </div>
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
    gap: 12px;
  }

  .boot-wordmark {
    font-size: 18px;
    font-weight: 660;
    letter-spacing: -0.02em;
    color: var(--ink);
  }

  .login-wrap {
    position: relative;
  }

  .boot-banner {
    position: fixed;
    top: 14px;
    left: 50%;
    transform: translateX(-50%);
    z-index: 50;
    max-width: min(560px, calc(100vw - 24px));
    box-shadow: var(--shadow-float);
  }

  .topbar-left {
    display: flex;
    align-items: center;
    gap: 12px;
    flex: 1;
    min-width: 0;
  }

  .topbar-right {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .brand-btn {
    display: inline-flex;
    align-items: center;
    gap: 9px;
    padding: 2px 4px 2px 0;
    border: none;
    background: transparent;
    color: var(--ink);
    flex-shrink: 0;
  }

  .brand-wordmark {
    font-size: 15px;
    font-weight: 660;
    letter-spacing: -0.02em;
    white-space: nowrap;
  }

  .topbar-sep {
    width: 1px;
    height: 16px;
    background: var(--line-strong);
    flex-shrink: 0;
  }

  .live-status {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 12.5px;
    color: var(--ink-2);
    min-width: 0;
  }

  .live-status-text {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .status-dot {
    width: 7px;
    height: 7px;
    border-radius: 999px;
    flex-shrink: 0;
  }

  .status-dot.ok {
    background: var(--accent);
    box-shadow: 0 0 0 3px var(--accent-soft);
  }

  .status-dot.amber {
    background: var(--amber);
    box-shadow: 0 0 0 3px var(--amber-soft);
  }

  .status-dot.err {
    background: var(--red);
    box-shadow: 0 0 0 3px var(--red-soft);
  }

  .theme-seg {
    display: inline-flex;
    align-items: center;
    background: var(--surface);
    border-radius: var(--radius-sm);
    padding: 3px;
    gap: 2px;
    flex-shrink: 0;
  }

  .theme-seg button {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 4px;
    min-height: 26px;
    padding: 3px 8px;
    border: none;
    background: transparent;
    color: var(--ink-2);
    border-radius: 4px;
    font-size: 12px;
    font-weight: 500;
    white-space: nowrap;
    transition: background-color 140ms ease, color 140ms ease;
  }

  .theme-seg button:hover {
    color: var(--ink);
  }

  .theme-seg button[aria-pressed='true'] {
    background: var(--bg);
    color: var(--ink);
    font-weight: 600;
    box-shadow: var(--shadow-seg);
  }

  :root[data-theme='dark'] .theme-seg button[aria-pressed='true'] {
    background: var(--surface-strong);
  }

  .user-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    color: var(--ink-2);
    padding: 0 4px;
    white-space: nowrap;
  }

  .role-badge {
    min-height: 18px;
    padding: 0 6px;
    font-size: 10.5px;
    line-height: 1.4;
  }

  .test-banner-wrap {
    padding: 12px 20px 0;
    max-width: 1440px;
  }

  .test-banner-body {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .test-banner-list {
    margin: 2px 0 0;
    padding-left: 16px;
    font-size: 12px;
    line-height: 1.5;
  }

  .mobile-menu-btn {
    display: none;
    padding: 4px 6px;
  }

  .rail-mobile-head {
    display: none;
  }

  .rail-backdrop {
    display: none;
  }

  .nav-group {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .nav-group-label {
    font-size: 12px;
    font-weight: 560;
    color: var(--ink-3);
    padding: 0 12px 4px;
    letter-spacing: 0.01em;
  }

  .nav-list {
    display: flex;
    flex-direction: column;
    gap: 2px;
    list-style: none;
    margin: 0;
    padding: 0;
  }

  .nav-item {
    position: relative;
    width: 100%;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 12px;
    min-height: 36px;
    border: none;
    background: transparent;
    color: var(--ink-2);
    font-size: 13.5px;
    font-weight: 480;
    text-align: left;
    border-radius: var(--radius-sm);
    transition: background-color 120ms ease, color 120ms ease;
  }

  .nav-item::before {
    content: '';
    position: absolute;
    left: 0;
    top: 9px;
    bottom: 9px;
    width: 2.5px;
    border-radius: 2px;
    background: var(--accent);
    opacity: 0;
    transition: opacity 140ms ease;
  }

  .nav-item:hover {
    color: var(--ink);
    background: var(--surface);
  }

  .nav-item[aria-current='page'] {
    color: var(--ink);
    font-weight: 600;
    background: transparent;
  }

  .nav-item[aria-current='page']::before {
    opacity: 1;
  }

  .nav-item-main {
    display: inline-flex;
    align-items: center;
    gap: 9px;
    min-width: 0;
  }

  .nav-item-label {
    white-space: nowrap;
  }

  .nav-badge {
    font-size: 12px;
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    color: var(--ink-3);
    flex-shrink: 0;
  }

  .nav-item[aria-current='page'] .nav-badge {
    color: var(--accent);
  }

  .rail-foot {
    margin-top: auto;
    padding: 16px 10px 0;
    border-top: 1px solid var(--line);
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 8px;
  }

  .rail-foot-meta {
    display: flex;
    flex-direction: column;
    gap: 2px;
    font-size: 12px;
    color: var(--ink-3);
  }

  .view-host {
    width: 100%;
    min-width: 0;
  }

  @media (max-width: 1240px) {
    .hide-xl {
      display: none;
    }
  }

  @media (max-width: 1100px) {
    .hide-lg {
      display: none;
    }
  }

  @media (max-width: 960px) {
    .mobile-menu-btn {
      display: inline-flex;
    }

    .rail-mobile-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 4px 8px;
      border-bottom: 1px solid var(--line);
    }

    .rail-mobile-brand {
      display: inline-flex;
      align-items: center;
      gap: 8px;
    }

    .rail-backdrop {
      display: block;
      position: fixed;
      inset: 0;
      z-index: 50;
      border: none;
      background: var(--backdrop);
    }
  }

  @media (max-width: 820px) {
    .hide-md {
      display: none;
    }
  }

  @media (max-width: 640px) {
    .hide-sm {
      display: none;
    }
  }

  @media (max-width: 440px) {
    .hide-xs {
      display: none;
    }

    .brand-wordmark {
      font-size: 14px;
    }
  }
</style>
