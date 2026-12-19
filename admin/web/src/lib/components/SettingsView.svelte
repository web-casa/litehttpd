<script lang="ts">
  import { api, ApiError, setCSRFToken } from '../api';
  import { fmtTime } from '../format';
  import { appState } from '../state.svelte';
  import type { AuditEvent } from '../types';
  import Icon from './Icon.svelte';

  let loading = $state(true);
  let saving = $state(false);
  let settingsErr = $state('');
  let prefixNotice = $state('');

  let panelDomain = $state('');
  let acmeEmail = $state('');
  let acmeStaging = $state(false);
  let issueSslOnSave = $state(false);
  let secretPrefix = $state('');
  let originalPrefix = $state('');
  let allowlistText = $state('');
  let tlsFingerprint = $state('');
  let tlsExpiresAt = $state('');

  // password form
  let currentPassword = $state('');
  let newPassword = $state('');
  let confirmPassword = $state('');
  let pwBusy = $state(false);
  let pwErr = $state('');

  // audit log
  let events = $state.raw<AuditEvent[]>([]);
  let auditQuery = $state('');
  let auditResultFilter = $state('all');

  async function loadAll() {
    loading = true;
    settingsErr = '';
    try {
      const [sRes, aRes] = await Promise.all([api.settingsGet(), api.auditLog(200)]);
      panelDomain = sRes.settings.panel_domain ?? '';
      acmeEmail = sRes.settings.acme_email ?? '';
      acmeStaging = Boolean(sRes.settings.acme_staging);
      secretPrefix = sRes.settings.secret_path_prefix ?? '';
      originalPrefix = secretPrefix;
      allowlistText = (sRes.settings.ip_allowlist ?? []).join('\n');
      tlsFingerprint = sRes.tls_fingerprint ?? '';
      tlsExpiresAt = sRes.tls_expires_at ?? '';
      events = aRes.events ?? [];
    } catch (err) {
      settingsErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      loading = false;
    }
  }

  async function refreshAudit() {
    try {
      const res = await api.auditLog(200);
      events = res.events ?? [];
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    }
  }

  $effect(() => {
    void loadAll();
  });

  async function saveSettings(e: SubmitEvent) {
    e.preventDefault();
    saving = true;
    settingsErr = '';
    prefixNotice = '';
    const list = allowlistText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    const nextPrefix = secretPrefix.trim();
    try {
      await api.settingsPut(
        {
          panel_domain: panelDomain.trim(),
          acme_email: acmeEmail.trim(),
          acme_staging: acmeStaging,
          secret_path_prefix: nextPrefix,
          ip_allowlist: list,
        },
        issueSslOnSave && Boolean(panelDomain.trim()),
      );
      if (nextPrefix !== originalPrefix) {
        prefixNotice = `${window.location.origin}${nextPrefix || ''}/`;
        originalPrefix = nextPrefix;
      }
      appState.toast('ok', appState.t.settings.settingsSaved);
    } catch (err) {
      settingsErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      saving = false;
    }
  }

  async function handlePassword(e: SubmitEvent) {
    e.preventDefault();
    pwErr = '';
    if (newPassword !== confirmPassword) {
      pwErr = appState.t.settings.passwordMismatch;
      return;
    }
    pwBusy = true;
    try {
      const res = await api.changePassword(currentPassword, newPassword);
      setCSRFToken(res.csrf_token);
      currentPassword = '';
      newPassword = '';
      confirmPassword = '';
      appState.toast('ok', appState.t.settings.passwordUpdated);
      void refreshAudit();
    } catch (err) {
      pwErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      pwBusy = false;
    }
  }

  async function copyFingerprint() {
    if (!tlsFingerprint) return;
    try {
      await navigator.clipboard.writeText(tlsFingerprint);
      appState.toast('ok', appState.t.common.copied);
    } catch {
      // ignore clipboard errors
    }
  }

  let filteredEvents = $derived.by(() => {
    const q = auditQuery.trim().toLowerCase();
    return events.filter((ev) => {
      if (auditResultFilter !== 'all' && ev.result.toLowerCase() !== auditResultFilter) return false;
      if (!q) return true;
      return (
        ev.actor.toLowerCase().includes(q) ||
        ev.action.toLowerCase().includes(q) ||
        (ev.target ?? '').toLowerCase().includes(q) ||
        (ev.remote_ip ?? '').toLowerCase().includes(q) ||
        (ev.detail ?? '').toLowerCase().includes(q)
      );
    });
  });

  function resultBadge(res: string): string {
    const r = res.toLowerCase();
    if (r === 'ok') return 'badge-ok';
    if (r === 'denied') return 'badge-warn';
    return 'badge-err';
  }
</script>

<div class="stack">
  <div class="row-between">
    <div>
      <h2 class="view-heading">{appState.t.settings.title}</h2>
      <p class="panel-sub">{appState.t.settings.subtitle}</p>
    </div>
    <button type="button" class="btn btn-sm" onclick={() => void loadAll()}>
      <Icon name="refresh" size={13} />
      {appState.t.common.refresh}
    </button>
  </div>

  <div class="grid-2" style="align-items:start">
    <!-- Panel Security & ACME Settings -->
    <section class="panel">
      <div class="panel-head">
        <h3 class="panel-title">
          <Icon name="settings" size={15} />
          {appState.t.settings.panelSecurity}
        </h3>
      </div>
      <div class="panel-body">
        {#if loading}
          <div class="dim">{appState.t.common.loading}</div>
        {:else}
          <form class="stack" onsubmit={saveSettings}>
            {#if settingsErr}
              <div class="alert alert-err">
                <Icon name="alert" size={15} />
                <span>{settingsErr}</span>
              </div>
            {/if}
            {#if prefixNotice}
              <div class="alert alert-warn">
                <Icon name="alert" size={15} />
                <span>{appState.t.settings.prefixChangedWarn} <code class="mono">{prefixNotice}</code></span>
              </div>
            {/if}

            <div class="field">
              <label for="set-domain">{appState.t.settings.panelDomain}</label>
              <input id="set-domain" class="input mono" type="text" bind:value={panelDomain} placeholder="panel.example.com" />
              <span class="field-hint">{appState.t.settings.panelDomainHint}</span>
            </div>

            <div class="field">
              <label for="set-email">{appState.t.settings.acmeEmail}</label>
              <input id="set-email" class="input" type="email" bind:value={acmeEmail} placeholder="ops@example.com" />
            </div>

            <label class="check-inline">
              <input type="checkbox" bind:checked={acmeStaging} />
              <span>{appState.t.settings.acmeStaging}</span>
            </label>

            <label class="check-inline">
              <input type="checkbox" bind:checked={issueSslOnSave} />
              <span>{appState.t.settings.issueSslOnSave}</span>
            </label>

            <div class="field">
              <label for="set-prefix">{appState.t.settings.secretPrefix}</label>
              <input id="set-prefix" class="input mono" type="text" bind:value={secretPrefix} placeholder="/panel-x9a2" />
              <span class="field-hint">{appState.t.settings.secretPrefixHint}</span>
            </div>

            <div class="field">
              <label for="set-allowlist">{appState.t.settings.ipAllowlist}</label>
              <textarea
                id="set-allowlist"
                class="textarea"
                bind:value={allowlistText}
                placeholder="203.0.113.0/24&#10;198.51.100.10"
              ></textarea>
              <span class="field-hint">{appState.t.settings.ipAllowlistHint}</span>
            </div>

            <div class="tls-info">
              <div class="row-between">
                <span class="dim" style="font-size:11.5px">{appState.t.settings.tlsFingerprint}</span>
                <button type="button" class="btn btn-sm btn-ghost" onclick={() => void copyFingerprint()}>
                  <Icon name="copy" size={12} />
                  {appState.t.common.copy}
                </button>
              </div>
              <div class="mono" style="font-size:11px;word-break:break-all">{tlsFingerprint || '—'}</div>
              <div class="dim mono" style="font-size:11px;margin-top:4px">
                {appState.t.settings.tlsExpires}: {fmtTime(tlsExpiresAt)}
              </div>
            </div>

            <div class="row" style="justify-content:flex-end">
              <button type="submit" class="btn btn-primary" disabled={saving}>
                <Icon name="check" size={14} />
                {saving ? appState.t.common.saving : appState.t.settings.saveSettings}
              </button>
            </div>
          </form>
        {/if}
      </div>
    </section>

    <!-- Change Password -->
    <section class="panel">
      <div class="panel-head">
        <h3 class="panel-title">
          <Icon name="key" size={15} />
          {appState.t.settings.passwordTitle}
        </h3>
      </div>
      <div class="panel-body">
        <form class="stack" onsubmit={handlePassword}>
          {#if pwErr}
            <div class="alert alert-err">
              <Icon name="alert" size={15} />
              <span>{pwErr}</span>
            </div>
          {/if}
          <div class="field">
            <label for="pw-cur">{appState.t.settings.currentPassword}</label>
            <input id="pw-cur" class="input" type="password" autocomplete="current-password" bind:value={currentPassword} required />
          </div>
          <div class="field">
            <label for="pw-new">{appState.t.settings.newPassword}</label>
            <input id="pw-new" class="input" type="password" autocomplete="new-password" bind:value={newPassword} required />
          </div>
          <div class="field">
            <label for="pw-confirm">{appState.t.settings.confirmPassword}</label>
            <input id="pw-confirm" class="input" type="password" autocomplete="new-password" bind:value={confirmPassword} required />
          </div>
          <div class="row" style="justify-content:flex-end">
            <button type="submit" class="btn btn-primary" disabled={pwBusy}>
              {appState.t.settings.updatePassword}
            </button>
          </div>
        </form>
      </div>
    </section>
  </div>

  <!-- Audit Log Viewer -->
  <section class="panel">
    <div class="panel-head">
      <h3 class="panel-title">
        <Icon name="history" size={15} />
        {appState.t.settings.auditTitle}
        <span class="badge badge-neutral tabular">{filteredEvents.length}</span>
      </h3>
      <div class="row">
        <input
          type="text"
          class="input"
          style="height:30px;width:240px"
          bind:value={auditQuery}
          placeholder={appState.t.settings.auditFilterPlaceholder}
        />
        <select class="select" style="height:30px;width:130px" bind:value={auditResultFilter}>
          <option value="all">{appState.t.settings.auditResultAll}</option>
          <option value="ok">ok</option>
          <option value="failed">failed</option>
          <option value="denied">denied</option>
        </select>
        <button type="button" class="btn btn-sm" onclick={() => void refreshAudit()}>
          <Icon name="refresh" size={13} />
        </button>
      </div>
    </div>
    <div class="table-wrap">
      <table class="table">
        <thead>
          <tr>
            <th>{appState.t.settings.auditColTime}</th>
            <th>{appState.t.settings.auditColActor}</th>
            <th>{appState.t.settings.auditColAction}</th>
            <th>{appState.t.settings.auditColTarget}</th>
            <th>{appState.t.settings.auditColResult}</th>
            <th>{appState.t.settings.auditColIp}</th>
            <th>{appState.t.settings.auditColDetail}</th>
          </tr>
        </thead>
        <tbody>
          {#if filteredEvents.length === 0}
            <tr><td colspan="7" class="dim" style="text-align:center;padding:20px">{appState.t.settings.emptyAudit}</td></tr>
          {:else}
            {#each filteredEvents as ev, i (`${ev.ts}:${ev.action}:${i}`)}
              <tr>
                <td class="mono tabular dim" style="white-space:nowrap">{fmtTime(ev.ts)}</td>
                <td class="mono">{ev.actor}</td>
                <td class="mono">{ev.action}</td>
                <td class="mono dim" style="font-size:11.5px">{ev.target || '—'}</td>
                <td><span class={['badge mono', resultBadge(ev.result)]}>{ev.result}</span></td>
                <td class="mono dim">{ev.remote_ip || '—'}</td>
                <td style="font-size:12px;max-width:260px;overflow-wrap:anywhere">{ev.detail || '—'}</td>
              </tr>
            {/each}
          {/if}
        </tbody>
      </table>
    </div>
  </section>
</div>

<style>
  .view-heading {
    margin: 0;
    font-size: 17px;
    font-weight: 650;
  }

  .check-inline {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 12.5px;
    cursor: pointer;
  }

  .tls-info {
    padding: 10px 12px;
    background: var(--bg-code);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }
</style>
