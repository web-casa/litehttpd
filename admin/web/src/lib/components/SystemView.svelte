<script lang="ts">
  import { untrack } from 'svelte';
  import { api, ApiError, setCSRFToken } from '../api';
  import { fmtTime } from '../format';
  import { appState } from '../state.svelte';
  import type { AuditEvent, CertificateInfo, LogEntry } from '../types';
  import Icon from './Icon.svelte';

  type SysTab = 'logs' | 'certs' | 'panel';

  const LOG_FILES = ['error.log', 'stderr.log', 'access.log'] as const;
  const LOG_LEVELS = ['', 'ERROR', 'WARN', 'NOTICE', 'INFO'] as const;
  const LINE_OPTIONS = [50, 100, 300] as const;

  let isZh = $derived(appState.locale === 'zh');
  let activeTab = $state<SysTab>('logs');

  // Logs tab state
  let logFile = $state<(typeof LOG_FILES)[number]>('error.log');
  let logLevel = $state<(typeof LOG_LEVELS)[number]>('');
  let logQuery = $state('');
  let logLines = $state<number>(100);
  let logAutoRefresh = $state(false);
  let logLoading = $state(false);
  let logTruncated = $state(false);
  let logErr = $state('');
  let logEntries = $state.raw<LogEntry[]>([]);
  let logSeq = 0;
  let logQueryTimer: ReturnType<typeof setTimeout> | null = null;

  // Certs tab state
  let certsLoading = $state(false);
  let certsErr = $state('');
  let certs = $state.raw<CertificateInfo[]>([]);
  let renewingScope = $state('');

  // Panel settings state (100% parity with SettingsView.svelte)
  let settingsLoading = $state(false);
  let settingsLoaded = $state(false);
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

  // Password form
  let currentPassword = $state('');
  let newPassword = $state('');
  let confirmPassword = $state('');
  let pwBusy = $state(false);
  let pwErr = $state('');

  // Audit trail
  let events = $state.raw<AuditEvent[]>([]);
  let auditErr = $state('');
  let auditQuery = $state('');
  let auditResultFilter = $state('all');

  async function loadLogs() {
    const seq = ++logSeq;
    logLoading = true;
    logErr = '';
    try {
      const res = await api.logs({
        file: logFile,
        level: logLevel || undefined,
        q: logQuery.trim() || undefined,
        lines: logLines,
      });
      if (seq !== logSeq) return;
      logTruncated = Boolean(res.truncated);
      logEntries = res.entries ?? [];
    } catch (err) {
      if (seq !== logSeq) return;
      logErr = err instanceof ApiError ? err.message : String(err);
      logEntries = [];
    } finally {
      if (seq === logSeq) logLoading = false;
    }
  }

  async function loadCerts() {
    certsLoading = true;
    certsErr = '';
    try {
      const res = await api.certsList();
      certs = res.certificates ?? [];
    } catch (err) {
      certsErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      certsLoading = false;
    }
  }

  async function loadPanelSettings() {
    settingsLoading = true;
    settingsLoaded = false;
    settingsErr = '';
    auditErr = '';
    const [sRes, aRes] = await Promise.allSettled([api.settingsGet(), api.auditLog(200)]);

    if (sRes.status === 'fulfilled') {
      const s = sRes.value;
      panelDomain = s.settings.panel_domain ?? '';
      acmeEmail = s.settings.acme_email ?? '';
      acmeStaging = Boolean(s.settings.acme_staging);
      secretPrefix = s.settings.secret_path_prefix ?? '';
      originalPrefix = secretPrefix;
      allowlistText = (s.settings.ip_allowlist ?? []).join('\n');
      tlsFingerprint = s.tls_fingerprint ?? '';
      tlsExpiresAt = s.tls_expires_at ?? '';
      settingsLoaded = true;
    } else {
      settingsErr = sRes.reason instanceof ApiError ? sRes.reason.message : String(sRes.reason);
      settingsLoaded = false;
    }

    if (aRes.status === 'fulfilled') {
      events = aRes.value.events ?? [];
    } else {
      auditErr = aRes.reason instanceof ApiError ? aRes.reason.message : String(aRes.reason);
    }

    settingsLoading = false;
  }

  async function refreshAudit() {
    auditErr = '';
    try {
      const res = await api.auditLog(200);
      events = res.events ?? [];
    } catch (err) {
      auditErr = err instanceof ApiError ? err.message : String(err);
      appState.toast('err', auditErr);
    }
  }

  function scheduleLogQueryReload() {
    if (logQueryTimer) clearTimeout(logQueryTimer);
    logQueryTimer = setTimeout(() => {
      logQueryTimer = null;
      void loadLogs();
    }, 300);
  }

  // Deep-link consumption from DashboardView (certs/logs/panel/audit)
  $effect(() => {
    const requested = appState.selectedSystemTab;
    if (requested) {
      untrack(() => {
        appState.selectedSystemTab = null;
        activeTab = requested === 'audit' ? 'panel' : requested;
      });
    }
  });

  // Initial load for active tab + reload ONLY when switching tabs
  $effect(() => {
    const tab = activeTab;
    untrack(() => {
      if (tab === 'logs') {
        void loadLogs();
      } else if (tab === 'certs') {
        void loadCerts();
      } else if (tab === 'panel' && !settingsLoaded) {
        void loadPanelSettings();
      }
    });
  });

  // Clear pending debounce timer on unmount
  $effect(() => {
    return () => {
      if (logQueryTimer) {
        clearTimeout(logQueryTimer);
        logQueryTimer = null;
      }
    };
  });

  // Auto-refresh timer for logs
  $effect(() => {
    if (activeTab !== 'logs' || !logAutoRefresh) return;
    const timer = setInterval(() => {
      void loadLogs();
    }, 4000);
    return () => clearInterval(timer);
  });

  async function renewCert(cert: CertificateInfo) {
    renewingScope = cert.scope;
    try {
      await api.sitesSSL(cert.scope, true);
      appState.toast('ok', `${appState.t.sites.sslOk} (${cert.domain})`);
      await loadCerts();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      renewingScope = '';
    }
  }

  async function saveSettings(e: SubmitEvent) {
    e.preventDefault();
    if (saving || !settingsLoaded) return;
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
      void refreshAudit();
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

  async function copyText(text: string) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      appState.toast('ok', appState.t.common.copied);
    } catch {
      // ignore clipboard errors
    }
  }

  function logLevelTone(lvl: string | undefined): string {
    const u = (lvl || '').toUpperCase();
    if (u === 'ERROR') return 'err';
    if (u === 'WARN' || u === 'WARNING') return 'warn';
    if (u === 'NOTICE') return 'accent';
    return 'neutral';
  }

  function certDaysTone(c: CertificateInfo): string {
    if (!c.valid || c.days_remaining <= 0) return 'err';
    if (c.days_remaining <= 30) return 'warn';
    return 'ok';
  }

  function sourceLabel(src: CertificateInfo['source']): string {
    if (src === 'acme') return 'ACME';
    if (src === 'custom') return isZh ? '自定义' : 'Custom';
    return 'Listener';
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

  function resultTone(res: string): string {
    const r = res.toLowerCase();
    if (r === 'ok') return 'ok';
    if (r === 'denied') return 'warn';
    return 'err';
  }
</script>

<div class="pg-page">
  <header class="pg-header">
    <div>
      <h1 class="pg-title">{appState.t.system.title}</h1>
      <p class="pg-subtitle">{appState.t.system.subtitle}</p>
    </div>
    <div class="pg-actions">
      <div class="pg-tabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'logs'}
          class={['pg-tab', { active: activeTab === 'logs' }]}
          onclick={() => (activeTab = 'logs')}
        >
          <Icon name="terminal" size={14} />
          {isZh ? '实时日志' : 'Live Logs'}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'certs'}
          class={['pg-tab', { active: activeTab === 'certs' }]}
          onclick={() => (activeTab = 'certs')}
        >
          <Icon name="lock" size={14} />
          {isZh ? '证书中心' : 'Certificates'}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'panel'}
          class={['pg-tab', { active: activeTab === 'panel' }]}
          onclick={() => (activeTab = 'panel')}
        >
          <Icon name="settings" size={14} />
          {isZh ? '面板与安全设置' : 'Panel & Security'}
        </button>
      </div>
    </div>
  </header>

  {#if activeTab === 'logs'}
    <section class="pg-surface log-toolbar">
      <div class="toolbar-row">
        <div class="chip-wrap" role="group" aria-label={appState.t.system.logFile}>
          {#each LOG_FILES as lf (lf)}
            <button
              type="button"
              class={['pg-chip mono', { active: logFile === lf }]}
              aria-pressed={logFile === lf}
              onclick={() => {
                logFile = lf;
                void loadLogs();
              }}
            >
              {lf}
            </button>
          {/each}
        </div>

        <div class="toolbar-controls">
          <select
            class="pg-select ctrl-sel"
            aria-label={appState.t.system.logLevel}
            bind:value={logLevel}
            onchange={() => void loadLogs()}
          >
            {#each LOG_LEVELS as lv (lv)}
              <option value={lv}>{lv || (isZh ? '全部级别' : 'All levels')}</option>
            {/each}
          </select>

          <select
            class="pg-select ctrl-sel mono"
            aria-label={isZh ? '显示行数' : 'Line limit'}
            bind:value={logLines}
            onchange={() => void loadLogs()}
          >
            {#each LINE_OPTIONS as cnt (cnt)}
              <option value={cnt}>{cnt} {isZh ? '行' : 'lines'}</option>
            {/each}
          </select>

          <input
            type="text"
            class="pg-input ctrl-search"
            aria-label={appState.t.system.logSearch}
            placeholder={appState.t.system.logSearch}
            bind:value={logQuery}
            oninput={scheduleLogQueryReload}
            onkeydown={(e) => {
              if (e.key === 'Enter') {
                if (logQueryTimer) {
                  clearTimeout(logQueryTimer);
                  logQueryTimer = null;
                }
                void loadLogs();
              }
            }}
          />

          <label class="pg-switch">
            <input type="checkbox" bind:checked={logAutoRefresh} />
            <span class="pg-switch-track"></span>
            <span class="switch-text">{isZh ? '自动刷新' : 'Auto'}</span>
          </label>

          <button type="button" class="pg-btn subtle sm" disabled={logLoading} onclick={() => void loadLogs()}>
            <Icon name="refresh" size={13} />
            {appState.t.common.refresh}
          </button>
        </div>
      </div>

      {#if logTruncated}
        <div class="dim" style="font-size:12px">{appState.t.system.logTruncated}</div>
      {/if}
    </section>

    {#if logErr}
      <div class="pg-alert warn" style="margin-top:14px">
        <Icon name="warn" size={15} />
        <span class="mono">{logErr}</span>
      </div>
    {/if}

    <section class="pg-surface log-list-surface">
      {#if logLoading && logEntries.length === 0}
        <div class="dim" style="padding:20px;text-align:center">{appState.t.common.loading}</div>
      {:else if logEntries.length === 0}
        <div class="dim" style="padding:24px;text-align:center">
          {isZh ? '暂无匹配日志记录。' : 'No matching log entries.'}
        </div>
      {:else}
        <div class="log-rows">
          {#each logEntries as entry, i (`${entry.line}:${i}`)}
            <div class="log-row">
              <div class="log-line-head">
                <span class="log-ln mono tabular dim">#{entry.line}</span>
                {#if entry.level}
                  <span class={['pg-badge mono', logLevelTone(entry.level)]}>{entry.level}</span>
                {/if}
                <code class="log-text mono">{entry.text}</code>
              </div>
              {#if (isZh ? entry.hint_zh : entry.hint_en)}
                <div class="log-hint">
                  <Icon name="info" size={13} />
                  <span>{isZh ? entry.hint_zh : entry.hint_en}</span>
                </div>
              {/if}
            </div>
          {/each}
        </div>
      {/if}
    </section>
  {:else if activeTab === 'certs'}
    <section class="pg-surface sys-section">
      <div class="pg-section-head">
        <div>
          <h2 class="pg-section-title">{isZh ? '站点与监听器 TLS 证书总览' : 'Site & Listener TLS Certificates'}</h2>
          <p class="panel-lead">
            {isZh
              ? '自动汇总 ACME、自定义上传与监听器绑定的 SSL/TLS 证书及到期预警状态。'
              : 'Aggregated view of ACME, custom, and listener certificates with expiry alerts.'}
          </p>
        </div>
        <button type="button" class="pg-btn subtle sm" disabled={certsLoading} onclick={() => void loadCerts()}>
          <Icon name="refresh" size={13} />
          {appState.t.common.refresh}
        </button>
      </div>

      {#if certsErr}
        <div class="pg-alert err">
          <Icon name="error" size={15} />
          <span class="mono">{certsErr}</span>
        </div>
      {/if}

      <div class="pg-table-wrap">
        <table class="pg-table">
          <thead>
            <tr>
              <th>{isZh ? '域名 / SANs' : 'Domain / SANs'}</th>
              <th>{isZh ? '作用域' : 'Scope'}</th>
              <th>{isZh ? '来源' : 'Source'}</th>
              <th>{isZh ? '签发机构' : 'Issuer'}</th>
              <th>{isZh ? '到期日期' : 'Expires'}</th>
              <th>{isZh ? '剩余天数' : 'Remaining'}</th>
              <th class="col-right">{appState.t.common.actions}</th>
            </tr>
          </thead>
          <tbody>
            {#if certsLoading && certs.length === 0}
              <tr>
                <td colspan="7" class="dim" style="text-align:center;padding:24px">{appState.t.common.loading}</td>
              </tr>
            {:else if certs.length === 0}
              <tr>
                <td colspan="7" class="dim" style="text-align:center;padding:24px">{appState.t.system.certsEmpty}</td>
              </tr>
            {:else}
              {#each certs as c (`${c.scope}:${c.cert_path}`)}
                <tr>
                  <td>
                    <div class="mono" style="font-weight:560">{c.domain || '—'}</div>
                    {#if c.sans && c.sans.length > 1}
                      <div class="dim mono" style="font-size:11.5px;overflow-wrap:anywhere">
                        {c.sans.join(', ')}
                      </div>
                    {/if}
                    {#if c.error}
                      <div class="cert-err mono">{c.error}</div>
                    {/if}
                  </td>
                  <td class="mono dim">{c.scope}</td>
                  <td><span class="pg-badge neutral">{sourceLabel(c.source)}</span></td>
                  <td class="dim" style="font-size:12.5px">{c.issuer || '—'}</td>
                  <td class="mono tabular dim">{c.not_after ? fmtTime(c.not_after) : '—'}</td>
                  <td>
                    <span class={['pg-badge mono tabular', certDaysTone(c)]}>
                      {#if !c.valid}
                        {isZh ? '异常/过期' : 'Invalid'}
                      {:else}
                        {c.days_remaining}d
                      {/if}
                    </span>
                  </td>
                  <td class="col-right">
                    <div class="cert-actions">
                      {#if c.source !== 'listener'}
                        <button
                          type="button"
                          class="pg-btn subtle sm"
                          onclick={() => appState.openSiteDetail(c.scope)}
                        >
                          {isZh ? 'SSL 设置' : 'SSL'}
                        </button>
                      {/if}
                      {#if c.source === 'acme'}
                        <button
                          type="button"
                          class="pg-btn primary sm"
                          disabled={renewingScope === c.scope}
                          onclick={() => void renewCert(c)}
                        >
                          {renewingScope === c.scope
                            ? appState.t.sites.issuingSsl
                            : appState.t.sites.renewSsl}
                        </button>
                      {/if}
                    </div>
                  </td>
                </tr>
              {/each}
            {/if}
          </tbody>
        </table>
      </div>
    </section>
  {:else}
    <!-- Panel & Security Settings (100% parity with SettingsView.svelte) -->
    <div class="stack">
      <div class="grid-2" style="align-items:start">
        <section class="pg-surface sys-section">
          <div class="pg-section-head">
            <h2 class="pg-section-title">
              <Icon name="settings" size={15} />
              {appState.t.settings.panelSecurity}
            </h2>
            <button type="button" class="pg-btn subtle sm" onclick={() => void loadPanelSettings()}>
              <Icon name="refresh" size={13} />
            </button>
          </div>

          {#if settingsLoading}
            <div class="dim">{appState.t.common.loading}</div>
          {:else if !settingsLoaded}
            <div class="pg-alert err">
              <Icon name="error" size={15} />
              <span>{settingsErr || (isZh ? '未能加载面板设置，已禁用保存以防止覆盖配置。' : 'Failed to load panel settings. Saving is disabled to prevent overwriting existing configuration.')}</span>
              <button type="button" class="pg-btn subtle sm" onclick={() => void loadPanelSettings()}>
                <Icon name="refresh" size={13} />
                {isZh ? '重试' : 'Retry'}
              </button>
            </div>
          {:else}
            <form class="stack" onsubmit={saveSettings}>
              {#if settingsErr}
                <div class="pg-alert err">
                  <Icon name="error" size={15} />
                  <span>{settingsErr}</span>
                </div>
              {/if}
              {#if prefixNotice}
                <div class="pg-alert warn">
                  <Icon name="warn" size={15} />
                  <span>
                    {appState.t.settings.prefixChangedWarn}
                    <code class="mono">{prefixNotice}</code>
                  </span>
                </div>
              {/if}

              <div class="pg-field">
                <label class="pg-field-label" for="set-domain">{appState.t.settings.panelDomain}</label>
                <input id="set-domain" class="pg-input mono" type="text" bind:value={panelDomain} placeholder="panel.example.com" />
                <span class="pg-field-hint">{appState.t.settings.panelDomainHint}</span>
              </div>

              <div class="pg-field">
                <label class="pg-field-label" for="set-email">{appState.t.settings.acmeEmail}</label>
                <input id="set-email" class="pg-input" type="email" bind:value={acmeEmail} placeholder="ops@example.com" />
              </div>

              <label class="pg-switch">
                <input type="checkbox" bind:checked={acmeStaging} />
                <span class="pg-switch-track"></span>
                <span class="switch-text">{appState.t.settings.acmeStaging}</span>
              </label>

              <label class="pg-switch">
                <input type="checkbox" bind:checked={issueSslOnSave} />
                <span class="pg-switch-track"></span>
                <span class="switch-text">{appState.t.settings.issueSslOnSave}</span>
              </label>

              <div class="pg-field">
                <label class="pg-field-label" for="set-prefix">{appState.t.settings.secretPrefix}</label>
                <input id="set-prefix" class="pg-input mono" type="text" bind:value={secretPrefix} placeholder="/panel-x9a2" />
                <span class="pg-field-hint">{appState.t.settings.secretPrefixHint}</span>
              </div>

              <div class="pg-field">
                <label class="pg-field-label" for="set-allowlist">{appState.t.settings.ipAllowlist}</label>
                <textarea
                  id="set-allowlist"
                  class="pg-textarea"
                  bind:value={allowlistText}
                  placeholder="203.0.113.0/24&#10;198.51.100.10"
                ></textarea>
                <span class="pg-field-hint">{appState.t.settings.ipAllowlistHint}</span>
              </div>

              <div class="tls-info">
                <div class="pg-section-head">
                  <span class="dim" style="font-size:12px">{appState.t.settings.tlsFingerprint}</span>
                  <button type="button" class="pg-btn ghost sm" onclick={() => void copyText(tlsFingerprint)}>
                    <Icon name="copy" size={12} />
                    {appState.t.common.copy}
                  </button>
                </div>
                <div class="mono" style="font-size:11.5px;overflow-wrap:anywhere">{tlsFingerprint || '—'}</div>
                <div class="dim mono" style="font-size:11.5px">
                  {appState.t.settings.tlsExpires}: {fmtTime(tlsExpiresAt)}
                </div>
              </div>

              <div class="form-foot">
                <button type="submit" class="pg-btn primary" disabled={saving || !settingsLoaded}>
                  <Icon name="check" size={14} />
                  {saving ? appState.t.common.saving : appState.t.settings.saveSettings}
                </button>
              </div>
            </form>
          {/if}
        </section>

        <div class="stack">
          <!-- Change Password -->
          <section class="pg-surface sys-section">
            <h2 class="pg-section-title">
              <Icon name="key" size={15} />
              {appState.t.settings.passwordTitle}
            </h2>
            <form class="stack" onsubmit={handlePassword}>
              {#if pwErr}
                <div class="pg-alert err">
                  <Icon name="error" size={15} />
                  <span>{pwErr}</span>
                </div>
              {/if}
              <div class="pg-field">
                <label class="pg-field-label" for="pw-cur">{appState.t.settings.currentPassword}</label>
                <input id="pw-cur" class="pg-input" type="password" autocomplete="current-password" bind:value={currentPassword} required />
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="pw-new">{appState.t.settings.newPassword}</label>
                <input id="pw-new" class="pg-input" type="password" autocomplete="new-password" bind:value={newPassword} required />
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="pw-confirm">{appState.t.settings.confirmPassword}</label>
                <input id="pw-confirm" class="pg-input" type="password" autocomplete="new-password" bind:value={confirmPassword} required />
              </div>
              <div class="form-foot">
                <button type="submit" class="pg-btn primary" disabled={pwBusy}>
                  {appState.t.settings.updatePassword}
                </button>
              </div>
            </form>
          </section>

          <!-- :7080 Takeover Guidance -->
          <section class="pg-surface sys-section">
            <h2 class="pg-section-title">
              <Icon name="terminal" size={15} />
              {isZh ? ':7080 原生 WebAdmin 接管说明' : ':7080 WebAdmin Takeover'}
            </h2>
            <p class="panel-lead">
              {isZh
                ? 'LiteHTTPD Admin 默认独立监听，不会自动覆盖 OLS 原生 :7080 WebAdmin。如需安全接管或恢复原生面板，请在服务器终端执行以下命令：'
                : 'LiteHTTPD Admin runs standalone and does not overwrite OLS :7080 automatically. Run on the host shell to switch or revert:'}
            </p>
            <div class="cli-box">
              <code class="mono">sudo litehttpd-admin takeover-7080</code>
              <button type="button" class="pg-btn ghost sm" onclick={() => void copyText('sudo litehttpd-admin takeover-7080')}>
                <Icon name="copy" size={12} />
              </button>
            </div>
            <div class="cli-box">
              <code class="mono">sudo litehttpd-admin takeover-7080 --revert</code>
              <button type="button" class="pg-btn ghost sm" onclick={() => void copyText('sudo litehttpd-admin takeover-7080 --revert')}>
                <Icon name="copy" size={12} />
              </button>
            </div>
          </section>
        </div>
      </div>

      <!-- Audit Log Table -->
      <section class="pg-surface sys-section">
        <div class="pg-section-head">
          <div class="title-with-count">
            <h2 class="pg-section-title">
              <Icon name="history" size={15} />
              {appState.t.settings.auditTitle}
            </h2>
            <span class="pg-badge neutral tabular">{filteredEvents.length}</span>
          </div>
          <div class="audit-filters">
            <input
              type="text"
              class="pg-input ctrl-search"
              bind:value={auditQuery}
              placeholder={appState.t.settings.auditFilterPlaceholder}
            />
            <select class="pg-select ctrl-sel" bind:value={auditResultFilter}>
              <option value="all">{appState.t.settings.auditResultAll}</option>
              <option value="ok">ok</option>
              <option value="failed">failed</option>
              <option value="denied">denied</option>
            </select>
            <button type="button" class="pg-btn subtle sm" onclick={() => void refreshAudit()}>
              <Icon name="refresh" size={13} />
            </button>
          </div>
        </div>

        {#if auditErr}
          <div class="pg-alert warn">
            <Icon name="warn" size={15} />
            <span class="mono">{auditErr}</span>
          </div>
        {/if}

        <div class="pg-table-wrap">
          <table class="pg-table">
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
                <tr>
                  <td colspan="7" class="dim" style="text-align:center;padding:22px">
                    {appState.t.settings.emptyAudit}
                  </td>
                </tr>
              {:else}
                {#each filteredEvents as ev, i (`${ev.ts}:${ev.action}:${i}`)}
                  <tr>
                    <td class="mono tabular dim" style="white-space:nowrap">{fmtTime(ev.ts)}</td>
                    <td class="mono">{ev.actor}</td>
                    <td class="mono">{ev.action}</td>
                    <td class="mono dim" style="font-size:12px;overflow-wrap:anywhere">{ev.target || '—'}</td>
                    <td><span class={['pg-badge mono', resultTone(ev.result)]}>{ev.result}</span></td>
                    <td class="mono dim">{ev.remote_ip || '—'}</td>
                    <td style="font-size:12.5px;max-width:260px;overflow-wrap:anywhere">{ev.detail || '—'}</td>
                  </tr>
                {/each}
              {/if}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  {/if}
</div>

<style>
  .sys-section {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .panel-lead {
    margin: 3px 0 0;
    font-size: 13px;
    color: var(--ink-2);
    line-height: 1.45;
  }

  .log-toolbar {
    display: flex;
    flex-direction: column;
    gap: 10px;
    margin-bottom: 14px;
  }

  .toolbar-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .chip-wrap {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .toolbar-controls,
  .audit-filters {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .ctrl-sel {
    width: auto;
    min-width: 112px;
    min-height: 32px;
    font-size: 12.5px;
    padding: 4px 9px;
  }

  .ctrl-search {
    width: 210px;
    min-height: 32px;
    font-size: 12.5px;
    padding: 4px 10px;
  }

  .switch-text {
    font-size: 12.5px;
    color: var(--ink-2);
    white-space: nowrap;
  }

  .log-list-surface {
    padding: 10px 14px;
  }

  .log-rows {
    display: flex;
    flex-direction: column;
  }

  .log-row {
    padding: 9px 0;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .log-row + .log-row {
    border-top: 1px solid var(--line);
  }

  .log-line-head {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    min-width: 0;
    flex-wrap: wrap;
  }

  .log-ln {
    font-size: 11.5px;
    min-width: 34px;
    flex-shrink: 0;
  }

  .log-text {
    flex: 1;
    min-width: 220px;
    font-size: 12px;
    line-height: 1.5;
    color: var(--ink);
    overflow-wrap: anywhere;
    white-space: pre-wrap;
  }

  .log-hint {
    display: flex;
    align-items: center;
    gap: 7px;
    margin-left: 42px;
    padding: 6px 10px;
    border-radius: var(--radius-sm);
    background: var(--info-soft);
    color: var(--info);
    font-size: 12.5px;
    line-height: 1.4;
  }

  .cert-err {
    margin-top: 3px;
    font-size: 11.5px;
    color: var(--red);
    overflow-wrap: anywhere;
  }

  .cert-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    justify-content: flex-end;
  }

  .tls-info {
    padding: 11px 13px;
    background: var(--code-bg);
    border-radius: var(--radius-md);
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .cli-box {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 12px;
    border-radius: var(--radius-sm);
    background: var(--code-bg);
    font-size: 12.5px;
    overflow-x: auto;
  }

  .form-foot {
    display: flex;
    justify-content: flex-end;
  }

  .title-with-count {
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }

  @media (max-width: 640px) {
    .log-hint {
      margin-left: 0;
    }

    .ctrl-search {
      width: 100%;
    }
  }
</style>
