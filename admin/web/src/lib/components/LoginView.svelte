<script lang="ts">
  import { api, ApiError } from '../api';
  import { appState } from '../state.svelte';
  import type { AuthResponse, ThemeMode } from '../types';
  import Icon, { type IconName } from './Icon.svelte';
  import Logo from './Logo.svelte';

  let { onLogin }: { onLogin: (auth: AuthResponse) => void } = $props();

  let username = $state('admin');
  let password = $state('');
  let busy = $state(false);
  let errorMsg = $state('');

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

  async function handleSubmit(e: SubmitEvent) {
    e.preventDefault();
    errorMsg = '';
    busy = true;
    try {
      const auth = await api.login(username.trim(), password);
      password = '';
      onLogin(auth);
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 429) {
          errorMsg = appState.t.login.rateLimited;
        } else if (err.status === 401) {
          errorMsg = appState.t.login.invalidCreds;
        } else if (err.status === 503) {
          errorMsg = appState.t.login.busy;
        } else {
          errorMsg = err.message;
        }
      } else {
        errorMsg = String(err);
      }
    } finally {
      busy = false;
    }
  }
</script>

<div class="auth-shell">
  <div class="auth-toolbar">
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
          <span>{themeLabel(opt.mode)}</span>
        </button>
      {/each}
    </div>
    <button type="button" class="pg-btn ghost sm" onclick={() => appState.toggleLocale()}>
      {appState.t.topbar.langSwitch}
    </button>
  </div>

  <div class="auth-card">
    <div class="brand-row">
      <Logo size={42} />
      <div class="brand-copy">
        <h1 class="auth-title">{appState.t.login.title}</h1>
        <p class="auth-sub">{appState.t.login.subtitle}</p>
      </div>
    </div>

    {#if errorMsg}
      <div class="pg-alert err" role="alert">
        <Icon name="error" size={15} />
        <span>{errorMsg}</span>
      </div>
    {/if}

    <form class="stack" onsubmit={handleSubmit}>
      <div class="pg-field">
        <label class="pg-field-label" for="login-user">{appState.t.login.usernameLabel}</label>
        <input
          id="login-user"
          class="pg-input"
          type="text"
          autocomplete="username"
          bind:value={username}
          disabled={busy}
          required
        />
      </div>

      <div class="pg-field">
        <label class="pg-field-label" for="login-pass">{appState.t.login.passwordLabel}</label>
        <input
          id="login-pass"
          class="pg-input"
          type="password"
          autocomplete="current-password"
          bind:value={password}
          disabled={busy}
          required
        />
      </div>

      <button type="submit" class="pg-btn primary auth-submit" disabled={busy}>
        {busy ? appState.t.login.submitting : appState.t.login.submit}
      </button>
    </form>

    {#if appState.version}
      <div class="auth-foot mono">
        <span>litehttpd-admin v{appState.version}</span>
      </div>
    {/if}
  </div>
</div>

<style>
  .auth-shell {
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 72px 16px 32px;
    position: relative;
  }

  .auth-toolbar {
    position: fixed;
    top: 16px;
    right: 20px;
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    z-index: 10;
  }

  .theme-seg {
    display: inline-flex;
    align-items: center;
    background: var(--surface);
    border: 1px solid var(--line);
    border-radius: var(--radius-sm);
    padding: 3px;
    gap: 2px;
  }

  .theme-seg button {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    min-height: 26px;
    padding: 3px 9px;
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

  .auth-card {
    width: 100%;
    max-width: 420px;
    padding: 28px;
    display: flex;
    flex-direction: column;
    gap: 20px;
    background: var(--bg);
    border: 1px solid var(--line-strong);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow-float);
  }

  .brand-row {
    display: flex;
    align-items: flex-start;
    gap: 14px;
  }

  .brand-copy {
    flex: 1;
    min-width: 0;
  }

  .auth-title {
    margin: 0;
    font-size: 20px;
    font-weight: 660;
    letter-spacing: -0.02em;
    line-height: 1.25;
  }

  .auth-sub {
    margin: 4px 0 0;
    color: var(--ink-2);
    font-size: 13px;
    line-height: 1.45;
  }

  .auth-submit {
    min-height: 40px;
    width: 100%;
    font-size: 14px;
  }

  .auth-foot {
    padding-top: 12px;
    border-top: 1px solid var(--line);
    font-size: 12px;
    color: var(--ink-3);
    text-align: right;
  }

  @media (max-width: 440px) {
    .auth-card {
      padding: 22px 18px;
    }

    .theme-seg button span {
      display: none;
    }
  }
</style>
