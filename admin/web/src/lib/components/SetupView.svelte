<script lang="ts">
  import { api, ApiError } from '../api';
  import { appState } from '../state.svelte';
  import type { AuthResponse, SetupStatus } from '../types';
  import Icon from './Icon.svelte';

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
    <button type="button" class="btn btn-sm btn-ghost" onclick={() => appState.toggleLocale()}>
      {appState.t.topbar.langSwitch}
    </button>
    <button
      type="button"
      class="btn btn-sm btn-ghost"
      aria-label={appState.theme === 'dark' ? appState.t.topbar.themeDark : appState.t.topbar.themeLight}
      onclick={() => appState.toggleTheme()}
    >
      <Icon name={appState.theme === 'dark' ? 'sun' : 'moon'} size={14} />
    </button>
  </div>

  <div class="auth-card panel">
    <div class="brand-row">
      <div class="brand-mark">
        <Icon name="shield" size={20} />
      </div>
      <div>
        <h1 class="auth-title">{appState.t.setup.title}</h1>
        <p class="auth-sub">{appState.t.setup.subtitle}</p>
      </div>
    </div>

    <div class="meta-bar">
      <code class="cmd mono">{appState.t.setup.tokenCmdHint}</code>
      <div class="row" style="gap:8px">
        {#if countdown && !status.expired}
          <span class="badge badge-warn tabular mono">{appState.t.setup.expiresIn}: {countdown}</span>
        {/if}
        {#if status.failed_attempts > 0}
          <span class="badge badge-neutral tabular">{appState.t.setup.attempts}: {status.failed_attempts}</span>
        {/if}
      </div>
    </div>

    {#if hasQueryToken}
      <div class="alert alert-warn" role="alert">
        <Icon name="alert" size={15} />
        <span>{appState.t.setup.urlQueryWarn}</span>
      </div>
    {/if}

    {#if status.locked}
      <div class="alert alert-err" role="alert">
        <Icon name="lock" size={15} />
        <span>{appState.t.setup.lockedBanner}</span>
      </div>
    {:else if status.expired}
      <div class="alert alert-warn" role="alert">
        <Icon name="alert" size={15} />
        <span>{appState.t.setup.expiredBanner}</span>
      </div>
    {/if}

    {#if errorMsg}
      <div class="alert alert-err" role="alert">
        <Icon name="alert" size={15} />
        <span>{errorMsg}</span>
      </div>
    {/if}

    <form class="stack" onsubmit={handleSubmit}>
      <div class="field">
        <label for="setup-token">{appState.t.setup.tokenLabel}</label>
        <input
          id="setup-token"
          class="input mono"
          type="password"
          autocomplete="off"
          spellcheck="false"
          bind:value={token}
          placeholder={appState.t.setup.tokenPlaceholder}
          disabled={disabledGate || busy}
          required
        />
      </div>

      <div class="field">
        <label for="setup-user">{appState.t.setup.usernameLabel}</label>
        <input
          id="setup-user"
          class="input"
          type="text"
          autocomplete="username"
          bind:value={username}
          disabled={disabledGate || busy}
          required
        />
        <span class="field-hint">{appState.t.setup.usernameHint}</span>
      </div>

      <div class="grid-2">
        <div class="field">
          <label for="setup-pass">{appState.t.setup.passwordLabel}</label>
          <input
            id="setup-pass"
            class="input"
            type="password"
            autocomplete="new-password"
            bind:value={password}
            disabled={disabledGate || busy}
            required
          />
          <span class="field-hint">{appState.t.setup.passwordHint}</span>
        </div>

        <div class="field">
          <label for="setup-confirm">{appState.t.setup.confirmLabel}</label>
          <input
            id="setup-confirm"
            class="input"
            type="password"
            autocomplete="new-password"
            bind:value={confirm}
            disabled={disabledGate || busy}
            required
          />
        </div>
      </div>

      <button type="submit" class="btn btn-primary" style="height:38px" disabled={disabledGate || busy}>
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
    padding: 24px 16px;
    background: var(--bg-canvas);
    position: relative;
  }

  .auth-toolbar {
    position: absolute;
    top: 16px;
    right: 16px;
    display: flex;
    gap: 6px;
  }

  .auth-card {
    width: 100%;
    max-width: 520px;
    padding: 24px;
    display: flex;
    flex-direction: column;
    gap: 16px;
    box-shadow: var(--shadow-lg);
  }

  .brand-row {
    display: flex;
    align-items: flex-start;
    gap: 12px;
  }

  .brand-mark {
    width: 38px;
    height: 38px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    color: var(--accent);
    display: flex;
    align-items: center;
    justify-content: center;
    border: 1px solid rgba(56, 189, 248, 0.25);
    flex-shrink: 0;
  }

  .auth-title {
    margin: 0;
    font-size: 18px;
    font-weight: 650;
    letter-spacing: -0.01em;
  }

  .auth-sub {
    margin: 3px 0 0;
    color: var(--text-secondary);
    font-size: 12.5px;
  }

  .meta-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    padding: 9px 11px;
    background: var(--bg-code);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }

  .cmd {
    font-size: 12px;
    color: var(--accent);
  }
</style>
