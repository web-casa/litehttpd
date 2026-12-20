<script lang="ts">
  import { api, ApiError } from '../api';
  import { appState } from '../state.svelte';
  import type { AuthResponse, SetupStatus, ThemeMode } from '../types';
  import Icon, { type IconName } from './Icon.svelte';
  import Logo from './Logo.svelte';

  let {
    status,
    onComplete,
  }: {
    status: SetupStatus;
    onComplete: (auth: AuthResponse) => void;
  } = $props();

  let token = $state('');
  let username = $state('admin');
  let password = $state('');
  let confirm = $state('');
  let busy = $state(false);
  let errorMsg = $state('');
  let nowMs = $state(Date.now());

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

  // Security: NEVER read token from URL query string; only warn if present.
  let hasQueryToken = $derived.by(() => {
    if (typeof window === 'undefined') return false;
    const p = new URLSearchParams(window.location.search);
    return p.has('token') || p.has('setup_token');
  });

  $effect(() => {
    if (!status.expires_at) return;
    const id = window.setInterval(() => {
      nowMs = Date.now();
    }, 1000);
    return () => window.clearInterval(id);
  });

  let countdown = $derived.by(() => {
    if (!status.expires_at) return '';
    const diff = Math.max(0, Math.floor((new Date(status.expires_at).getTime() - nowMs) / 1000));
    const m = Math.floor(diff / 60);
    const s = diff % 60;
    return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  });

  let disabledGate = $derived(status.locked || status.expired);

  async function handleSubmit(e: SubmitEvent) {
    e.preventDefault();
    errorMsg = '';
    if (!token.trim()) {
      errorMsg = appState.t.setup.missingToken;
      return;
    }
    if (password.length < 12 || password.length > 256) {
      errorMsg = appState.t.setup.weakPassword;
      return;
    }
    if (password !== confirm) {
      errorMsg = appState.t.setup.mismatch;
      return;
    }
    busy = true;
    try {
      const auth = await api.setupSubmit(token.trim(), username.trim(), password);
      token = '';
      password = '';
      confirm = '';
      onComplete(auth);
    } catch (err) {
      if (err instanceof ApiError) {
        errorMsg = err.message;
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
        <h1 class="auth-title">{appState.t.setup.title}</h1>
        <p class="auth-sub">{appState.t.setup.subtitle}</p>
      </div>
    </div>

    <div class="meta-bar">
      <code class="cmd mono">{appState.t.setup.tokenCmdHint}</code>
      <div class="row" style="gap:8px">
        {#if countdown && !status.expired}
          <span class="pg-badge warn tabular mono">{appState.t.setup.expiresIn}: {countdown}</span>
        {/if}
        {#if status.failed_attempts > 0}
          <span class="pg-badge neutral tabular">{appState.t.setup.attempts}: {status.failed_attempts}</span>
        {/if}
      </div>
    </div>

    {#if hasQueryToken}
      <div class="pg-alert warn" role="alert">
        <Icon name="warn" size={15} />
        <span>{appState.t.setup.urlQueryWarn}</span>
      </div>
    {/if}

    {#if status.locked}
      <div class="pg-alert err" role="alert">
        <Icon name="lock" size={15} />
        <span>{appState.t.setup.lockedBanner}</span>
      </div>
    {:else if status.expired}
      <div class="pg-alert warn" role="alert">
        <Icon name="warn" size={15} />
        <span>{appState.t.setup.expiredBanner}</span>
      </div>
    {/if}

    {#if errorMsg}
      <div class="pg-alert err" role="alert">
        <Icon name="error" size={15} />
        <span>{errorMsg}</span>
      </div>
    {/if}

    <form class="stack" onsubmit={handleSubmit}>
      <div class="pg-field">
        <label class="pg-field-label" for="setup-token">{appState.t.setup.tokenLabel}</label>
        <input
          id="setup-token"
          class="pg-input mono"
          type="password"
          autocomplete="off"
          spellcheck="false"
          bind:value={token}
          placeholder={appState.t.setup.tokenPlaceholder}
          disabled={disabledGate || busy}
          required
        />
      </div>

      <div class="pg-field">
        <label class="pg-field-label" for="setup-user">{appState.t.setup.usernameLabel}</label>
        <input
          id="setup-user"
          class="pg-input"
          type="text"
          autocomplete="username"
          bind:value={username}
          disabled={disabledGate || busy}
          required
        />
        <span class="pg-field-hint">{appState.t.setup.usernameHint}</span>
      </div>

      <div class="grid-2">
        <div class="pg-field">
          <label class="pg-field-label" for="setup-pass">{appState.t.setup.passwordLabel}</label>
          <input
            id="setup-pass"
            class="pg-input"
            type="password"
            autocomplete="new-password"
            bind:value={password}
            disabled={disabledGate || busy}
            required
          />
          <span class="pg-field-hint">{appState.t.setup.passwordHint}</span>
        </div>

        <div class="pg-field">
          <label class="pg-field-label" for="setup-confirm">{appState.t.setup.confirmLabel}</label>
          <input
            id="setup-confirm"
            class="pg-input"
            type="password"
            autocomplete="new-password"
            bind:value={confirm}
            disabled={disabledGate || busy}
            required
          />
        </div>
      </div>

      <button type="submit" class="pg-btn primary auth-submit" disabled={disabledGate || busy}>
        {busy ? appState.t.setup.submitting : appState.t.setup.submit}
      </button>
    </form>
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
    max-width: 520px;
    padding: 28px;
    display: flex;
    flex-direction: column;
    gap: 18px;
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

  .meta-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    padding: 10px 12px;
    background: var(--code-bg);
    border: 1px solid var(--line);
    border-radius: var(--radius-sm);
  }

  .cmd {
    font-size: 12.5px;
    color: var(--accent-ink);
  }

  :root[data-theme='dark'] .cmd {
    color: var(--accent);
  }

  .auth-submit {
    min-height: 40px;
    width: 100%;
    font-size: 14px;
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
