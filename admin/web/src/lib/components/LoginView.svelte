<script lang="ts">
  import { api, ApiError } from '../api';
  import { appState } from '../state.svelte';
  import type { AuthResponse } from '../types';
  import Icon from './Icon.svelte';

  let { onLogin }: { onLogin: (auth: AuthResponse) => void } = $props();

  let username = $state('admin');
  let password = $state('');
  let busy = $state(false);
  let errorMsg = $state('');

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
        <h1 class="auth-title">{appState.t.login.title}</h1>
        <p class="auth-sub">{appState.t.login.subtitle}</p>
      </div>
    </div>

    {#if errorMsg}
      <div class="alert alert-err" role="alert">
        <Icon name="alert" size={15} />
        <span>{errorMsg}</span>
      </div>
    {/if}

    <form class="stack" onsubmit={handleSubmit}>
      <div class="field">
        <label for="login-user">{appState.t.login.usernameLabel}</label>
        <input
          id="login-user"
          class="input"
          type="text"
          autocomplete="username"
          bind:value={username}
          disabled={busy}
          required
        />
      </div>

      <div class="field">
        <label for="login-pass">{appState.t.login.passwordLabel}</label>
        <input
          id="login-pass"
          class="input"
          type="password"
          autocomplete="current-password"
          bind:value={password}
          disabled={busy}
          required
        />
      </div>

      <button type="submit" class="btn btn-primary" style="height:38px" disabled={busy}>
        {busy ? appState.t.login.submitting : appState.t.login.submit}
      </button>
    </form>

    {#if appState.version}
      <div class="dim mono" style="font-size:11px;text-align:right">
        litehttpd-admin v{appState.version}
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
    max-width: 420px;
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
</style>
