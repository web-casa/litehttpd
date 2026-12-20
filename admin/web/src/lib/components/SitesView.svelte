<script lang="ts">
  import { api, ApiError } from '../api';
  import { appState } from '../state.svelte';
  import type { ListenerConfig, Site, SiteCreateRequest, SiteTemplate } from '../types';
  import Icon from './Icon.svelte';
  import VHostDetailView from './VHostDetailView.svelte';

  type FilterKind = 'all' | 'site' | 'proxy' | 'imported';

  type AppTypeId = 'wordpress' | 'php' | 'static' | 'spa' | 'proxy' | 'custom';

  interface AppTypeOption {
    id: AppTypeId;
    template: SiteTemplate;
    profile: string;
    labelZh: string;
    labelEn: string;
    descZh: string;
    descEn: string;
  }

  const APP_TYPES: AppTypeOption[] = [
    {
      id: 'wordpress',
      template: 'wordpress',
      profile: 'wordpress',
      labelZh: 'WordPress',
      labelEn: 'WordPress',
      descZh: '伪静态、LSCache 排除与 uploads 禁 PHP。',
      descEn: 'Rewrites, LSCache exclusions, and uploads PHP lock.',
    },
    {
      id: 'php',
      template: 'wordpress',
      profile: 'php',
      labelZh: 'PHP 应用',
      labelEn: 'PHP App',
      descZh: '通用 PHP/LSAPI 虚拟主机配置。',
      descEn: 'Standard PHP / LSAPI virtual host.',
    },
    {
      id: 'static',
      template: 'static',
      profile: 'static',
      labelZh: '静态网站',
      labelEn: 'Static Site',
      descZh: '纯 HTML/CSS/JS，内置 Options -Indexes。',
      descEn: 'Static assets with Options -Indexes.',
    },
    {
      id: 'spa',
      template: 'static',
      profile: 'spa',
      labelZh: 'SPA 单页应用',
      labelEn: 'SPA App',
      descZh: '自动回退至 index.html 支持前端路由。',
      descEn: 'Automatic fallback rewrite to index.html.',
    },
    {
      id: 'proxy',
      template: 'proxy',
      profile: 'webapp',
      labelZh: '反向代理',
      labelEn: 'Reverse Proxy',
      descZh: '转发流量至本机或内网上游应用。',
      descEn: 'Proxy traffic to a local or internal backend.',
    },
    {
      id: 'custom',
      template: 'static',
      profile: 'custom',
      labelZh: '自定义 VHost',
      labelEn: 'Custom VHost',
      descZh: '最小骨架，创建后在详情页自由配置。',
      descEn: 'Minimal skeleton for custom contexts and rules.',
    },
  ];

  const DEFENSE_PRESETS = [
    { id: '', zh: '无（继承全局）', en: 'None (inherit global)' },
    { id: 'monitor', zh: '仅观测', en: 'Monitor' },
    { id: 'wp-login', zh: 'WP 登录保护', en: 'WP Login' },
    { id: 'api-protect', zh: 'API 限流保护', en: 'API Protect' },
    { id: 'ai-strict', zh: 'AI 爬虫管控', en: 'AI Strict' },
    { id: 'high-defense', zh: '全站高防', en: 'High Defense' },
  ];

  let isZh = $derived(appState.locale === 'zh');

  let activeSiteName = $state<string | null>(null);
  let filter = $state<FilterKind>('all');

  let sites = $state.raw<Site[]>([]);
  let listeners = $state.raw<ListenerConfig[]>([]);
  let loading = $state(true);
  let loadError = $state('');

  let issuingName = $state('');
  let deleteTarget = $state.raw<Site | null>(null);
  let deleting = $state(false);

  // Create wizard modal state
  let showWizard = $state(false);
  let appType = $state<AppTypeId>('wordpress');
  let formName = $state('');
  let formDomain = $state('');
  let formTarget = $state('127.0.0.1:3000');
  let formListeners = $state<string[]>([]);
  let formDefensePreset = $state('');
  let formForceHttps = $state(false);
  let creating = $state(false);
  let createError = $state('');

  function isProxyEntry(s: Site): boolean {
    if (s.template === 'proxy' || (s.upstreams && s.upstreams.length > 0)) return true;
    return (s.routes ?? []).some((r) => r.action === 'proxy' || r.action === 'websocket');
  }

  async function loadSites() {
    loading = true;
    loadError = '';
    try {
      const [sRes, lRes] = await Promise.allSettled([
        api.sitesList(),
        appState.isAdmin ? api.olsListenersList() : Promise.resolve({ etag: '', listeners: [] }),
      ]);
      if (sRes.status === 'fulfilled') {
        const list = sRes.value.sites ?? [];
        sites = list;
        appState.siteCount = list.length;
        appState.proxyCount = list.filter(isProxyEntry).length;
      } else {
        loadError = sRes.reason instanceof ApiError ? sRes.reason.message : String(sRes.reason);
      }
      if (lRes.status === 'fulfilled') {
        listeners = lRes.value.listeners ?? [];
      }
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void loadSites();
  });

  $effect(() => {
    if (appState.selectedSiteForDetail) {
      activeSiteName = appState.selectedSiteForDetail;
      appState.selectedSiteForDetail = null;
    }
  });

  $effect(() => {
    if (appState.quickActionModal === 'site') {
      appState.clearQuickAction();
      activeSiteName = null;
      openWizard();
    }
  });

  function openWizard() {
    createError = '';
    appType = 'wordpress';
    formName = '';
    formDomain = '';
    formTarget = '127.0.0.1:3000';
    formListeners = [];
    formDefensePreset = '';
    formForceHttps = false;
    showWizard = true;
  }

  function toggleListener(name: string) {
    if (formListeners.includes(name)) {
      formListeners = formListeners.filter((n) => n !== name);
    } else {
      formListeners = [...formListeners, name];
    }
  }

  async function handleCreate(e: SubmitEvent) {
    e.preventDefault();
    if (creating) return;
    createError = '';

    const domains = formDomain
      .split(',')
      .map((d) => d.trim().toLowerCase())
      .filter(Boolean);
    if (domains.length === 0) {
      createError = isZh ? '请输入至少一个有效域名。' : 'Enter at least one domain.';
      return;
    }
    const cleanName = formName.trim().toLowerCase();
    if (!cleanName) {
      createError = isZh ? '请输入站点标识名。' : 'Site identifier is required.';
      return;
    }

    const spec = APP_TYPES.find((t) => t.id === appType) ?? APP_TYPES[0];
    const payload: SiteCreateRequest = {
      name: cleanName,
      domain: domains[0],
      domains,
      template: spec.template,
      profile: spec.profile,
      listeners: formListeners.length > 0 ? formListeners : undefined,
      defense_preset: formDefensePreset || undefined,
      force_https: formForceHttps,
    };
    if (appType === 'proxy') {
      payload.upstream_target = formTarget.trim();
      const portMatch = formTarget.trim().match(/:(\d{1,5})$/);
      if (portMatch) {
        payload.upstream_port = Number.parseInt(portMatch[1], 10);
      }
    }

    creating = true;
    try {
      await api.sitesCreate(payload);
      showWizard = false;
      appState.toast('ok', appState.t.sites.createdOk);
      await loadSites();
    } catch (err) {
      createError = err instanceof ApiError ? err.message : String(err);
    } finally {
      creating = false;
    }
  }

  async function handleSSL(site: Site) {
    if (issuingName) return;
    issuingName = site.name;
    try {
      await api.sitesSSL(site.name, site.ssl_enabled);
      appState.toast('ok', appState.t.sites.sslOk);
      await loadSites();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err), 6000);
    } finally {
      issuingName = '';
    }
  }

  async function handleDelete() {
    if (!deleteTarget || deleting) return;
    deleting = true;
    try {
      await api.sitesDelete(deleteTarget.name);
      deleteTarget = null;
      appState.toast('ok', appState.t.sites.deletedOk);
      await loadSites();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      deleting = false;
    }
  }

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      if (showWizard) showWizard = false;
      else if (deleteTarget) deleteTarget = null;
    }
  }

  function managedLabel(state: Site['managed_state']): string {
    if (state === 'imported') return appState.t.common.imported;
    if (state === 'external') return appState.t.common.external;
    return appState.t.common.managed;
  }

  function profileLabel(s: Site): string {
    const p = (s.profile || s.template || 'static').toLowerCase();
    switch (p) {
      case 'wordpress':
        return appState.t.profiles.wordpress;
      case 'php':
        return appState.t.profiles.php;
      case 'spa':
        return appState.t.profiles.spa;
      case 'ai-chat':
        return appState.t.profiles.aiChat;
      case 'ai-inference':
        return appState.t.profiles.aiInference;
      case 'api':
        return appState.t.profiles.api;
      case 'nextjs':
        return appState.t.profiles.nextjs;
      case 'websocket':
        return appState.t.profiles.websocket;
      case 'mcp':
        return appState.t.profiles.mcp;
      case 'webapp':
        return appState.t.profiles.webapp;
      case 'proxy':
        return appState.t.sites.tplProxyName;
      case 'custom':
        return appState.t.profiles.custom;
      default:
        return appState.t.profiles.static;
    }
  }

  let filteredSites = $derived.by(() => {
    if (filter === 'all') return sites;
    if (filter === 'proxy') return sites.filter(isProxyEntry);
    if (filter === 'site') return sites.filter((s) => !isProxyEntry(s));
    return sites.filter((s) => s.managed_state === 'imported' || s.managed_state === 'external');
  });
</script>

<svelte:window onkeydown={handleKeydown} />

{#if activeSiteName}
  <VHostDetailView
    siteName={activeSiteName}
    onBack={() => {
      activeSiteName = null;
      void loadSites();
    }}
  />
{:else}
  <div class="pg-page">
    <header class="pg-header">
      <div>
        <h1 class="pg-title">{appState.t.sites.title}</h1>
        <p class="pg-subtitle">{appState.t.sites.subtitle}</p>
      </div>
      <div class="pg-actions">
        <button type="button" class="pg-btn subtle sm" onclick={() => void loadSites()}>
          <Icon name="refresh" size={13} />
          <span>{appState.t.common.refresh}</span>
        </button>
        <button
          type="button"
          class="pg-btn primary sm"
          disabled={!appState.hasScope('proxy:write') || (!appState.isAdmin && appState.siteScopeMode === 'restricted')}
          title={!appState.hasScope('proxy:write') ? appState.t.roles.viewerReadOnly : undefined}
          onclick={openWizard}
        >
          <Icon name="plus" size={13} />
          <span>{appState.t.sites.createBtn}</span>
        </button>
      </div>
    </header>

    <div class="row" style="gap:8px; margin-bottom:20px">
      <button type="button" class={['pg-chip', { active: filter === 'all' }]} onclick={() => (filter = 'all')}>
        {isZh ? '全部' : 'All'} ({sites.length})
      </button>
      <button type="button" class={['pg-chip', { active: filter === 'site' }]} onclick={() => (filter = 'site')}>
        {isZh ? '网站' : 'Sites'} ({sites.filter((s) => !isProxyEntry(s)).length})
      </button>
      <button type="button" class={['pg-chip', { active: filter === 'proxy' }]} onclick={() => (filter = 'proxy')}>
        {isZh ? '反向代理' : 'Proxies'} ({sites.filter(isProxyEntry).length})
      </button>
      <button type="button" class={['pg-chip', { active: filter === 'imported' }]} onclick={() => (filter = 'imported')}>
        {isZh ? '已导入 OLS' : 'Imported OLS'} ({sites.filter((s) => s.managed_state === 'imported' || s.managed_state === 'external').length})
      </button>
    </div>

    {#if loadError}
      <div class="pg-alert err">
        <Icon name="error" size={15} />
        <span>{loadError}</span>
      </div>
    {:else if loading}
      <div class="pg-empty">{appState.t.common.loading}</div>
    {:else if filteredSites.length === 0}
      <div class="pg-empty">
        <span>{sites.length === 0 ? appState.t.sites.emptySites : appState.t.common.filterEmpty}</span>
        {#if sites.length === 0 && appState.hasScope('proxy:write') && (appState.isAdmin || appState.siteScopeMode === 'all')}
          <button type="button" class="pg-btn primary sm" onclick={openWizard}>
            <Icon name="plus" size={13} />
            <span>{appState.t.sites.createBtn}</span>
          </button>
        {:else}
          <button type="button" class="pg-btn subtle sm" onclick={() => (filter = 'all')}>
            {appState.t.common.resetFilter}
          </button>
        {/if}
      </div>
    {:else}
      <div class="pg-table-wrap">
        <table class="pg-table">
          <thead>
            <tr>
              <th>{isZh ? '站点 / 域名' : 'Site / Domain'}</th>
              <th>{isZh ? '托管状态' : 'State'}</th>
              <th>{isZh ? '类型' : 'Profile'}</th>
              <th>{isZh ? '监听器' : 'Listeners'}</th>
              <th>TLS / ACME</th>
              <th class="col-right">{appState.t.common.actions}</th>
            </tr>
          </thead>
          <tbody>
            {#each filteredSites as site (site.name)}
              <tr>
                <td>
                  <div class="mono site-dom">{site.domain}</div>
                  <div class="dim mono site-id">
                    {site.name}
                    {#if site.domains && site.domains.length > 1}
                      <span>· +{site.domains.length - 1}</span>
                    {/if}
                  </div>
                </td>
                <td>
                  <span
                    class={[
                      'pg-badge',
                      site.managed_state === 'external'
                        ? 'warn'
                        : site.managed_state === 'imported'
                          ? 'neutral'
                          : 'accent',
                    ]}
                  >
                    {managedLabel(site.managed_state)}
                  </span>
                </td>
                <td>
                  <div class="row" style="gap:4px; flex-wrap:wrap">
                    <span class="pg-badge neutral">{profileLabel(site)}</span>
                    {#if site.php_version}
                      <span class="pg-badge accent mono" style="font-size:11px">{site.php_version}</span>
                    {/if}
                    {#if site.access_list_id}
                      <span class="pg-badge warn mono" style="font-size:11px" title={site.access_list_id}>AL</span>
                    {/if}
                  </div>
                </td>
                <td>
                  {#if site.listeners && site.listeners.length > 0}
                    <div class="row" style="gap:4px">
                      {#each site.listeners as ln (ln)}
                        <span class="pg-badge neutral mono">{ln}</span>
                      {/each}
                    </div>
                  {:else}
                    <span class="dim">—</span>
                  {/if}
                </td>
                <td>
                  {#if site.ssl_enabled}
                    <span
                      class={[
                        'pg-badge mono tabular',
                        site.ssl_days_left !== null && site.ssl_days_left !== undefined && site.ssl_days_left < 30
                          ? 'warn'
                          : 'ok',
                      ]}
                    >
                      <Icon name="lock" size={11} />
                      {site.ssl_days_left !== null && site.ssl_days_left !== undefined
                        ? `${site.ssl_days_left}d`
                        : appState.t.sites.sslActive}
                    </span>
                  {:else}
                    <span class="pg-badge neutral mono">{appState.t.sites.sslPending}</span>
                  {/if}
                </td>
                <td class="col-right">
                  <div class="row-actions">
                    <button
                      type="button"
                      class="pg-btn subtle sm"
                      onclick={() => (activeSiteName = site.name)}
                    >
                      {isZh ? '完整配置' : 'Configure'}
                    </button>
                    <button
                      type="button"
                      class="pg-btn ghost sm"
                      disabled={issuingName === site.name}
                      onclick={() => void handleSSL(site)}
                    >
                      {issuingName === site.name ? appState.t.sites.issuingSsl : 'ACME'}
                    </button>
                    <button
                      type="button"
                      class="pg-btn ghost sm"
                      onclick={() => appState.openSiteDefense(site.name)}
                    >
                      5D
                    </button>
                    <button
                      type="button"
                      class="pg-btn ghost sm mono"
                      onclick={() => appState.openSiteHtaccess(site.name)}
                    >
                      .htaccess
                    </button>
                    <button
                      type="button"
                      class="pg-btn danger sm"
                      disabled={site.managed_state === 'external' || !appState.hasScope('proxy:write')}
                      title={!appState.hasScope('proxy:write')
                        ? appState.t.roles.viewerReadOnly
                        : site.managed_state === 'external'
                          ? isZh
                            ? '外部 VHost（非面板托管），请先在 OLS 中解除关联或手动维护。'
                            : 'External VHost cannot be deleted from this view.'
                          : appState.t.common.delete}
                      onclick={() => (deleteTarget = site)}
                    >
                      <Icon name="trash" size={13} />
                    </button>
                  </div>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </div>
{/if}

<!-- Create Site Wizard Modal -->
{#if showWizard}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal wide" role="dialog" aria-modal="true" aria-labelledby="site-wiz-title">
      <div class="pg-modal-head">
        <h3 id="site-wiz-title" class="pg-modal-title">{appState.t.sites.wizardTitle}</h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (showWizard = false)}>
          <Icon name="x" size={14} />
        </button>
      </div>

      <form onsubmit={handleCreate}>
        <div class="pg-modal-body stack" style="gap:16px">
          {#if createError}
            <div class="pg-alert err">
              <Icon name="error" size={15} />
              <span>{createError}</span>
            </div>
          {/if}

          <div class="pg-field">
            <span class="pg-field-label">{appState.t.sites.stepTemplate}</span>
            <div class="type-grid">
              {#each APP_TYPES as opt (opt.id)}
                <button
                  type="button"
                  class={['tpl-card', { selected: appType === opt.id }]}
                  onclick={() => (appType = opt.id)}
                >
                  <strong>{isZh ? opt.labelZh : opt.labelEn}</strong>
                  <span class="dim">{isZh ? opt.descZh : opt.descEn}</span>
                </button>
              {/each}
            </div>
          </div>

          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="site-name">{appState.t.sites.siteName}</label>
              <input id="site-name" class="pg-input mono" bind:value={formName} placeholder="my-site" required />
              <span class="pg-field-hint">{appState.t.sites.siteNameHint}</span>
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="site-domain">{isZh ? '主域名（支持逗号分隔别名）' : 'Domain(s) (comma-separated)'}</label>
              <input id="site-domain" class="pg-input mono" bind:value={formDomain} placeholder="example.com, www.example.com" required />
            </div>
          </div>

          {#if appType === 'proxy'}
            <div class="pg-field" style="max-width:320px">
              <label class="pg-field-label" for="site-target">{appState.t.proxies.targetLabel}</label>
              <input id="site-target" class="pg-input mono" bind:value={formTarget} placeholder="http://127.0.0.1:3000" required />
            </div>
          {/if}

          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="site-defense">{appState.t.proxies.defenseLabel}</label>
              <select id="site-defense" class="pg-select" bind:value={formDefensePreset}>
                {#each DEFENSE_PRESETS as dp (dp.id)}
                  <option value={dp.id}>{isZh ? dp.zh : dp.en}</option>
                {/each}
              </select>
            </div>
            <div class="pg-field" style="justify-content:flex-end">
              <label class="pg-switch">
                <input type="checkbox" bind:checked={formForceHttps} />
                <span class="pg-switch-track"></span>
                <span>{isZh ? '强制 HTTPS（自动挂接 :80 & :443）' : 'Force HTTPS (:80 & :443)'}</span>
              </label>
            </div>
          </div>

          {#if listeners.length > 0}
            <div class="pg-field">
              <span class="pg-field-label">{isZh ? '挂接监听器（可选）' : 'Attach Listeners (optional)'}</span>
              <div class="row" style="gap:6px">
                {#each listeners as l (l.name)}
                  <button
                    type="button"
                    class={['pg-chip mono', { active: formListeners.includes(l.name) }]}
                    onclick={() => toggleListener(l.name)}
                  >
                    {l.name} ({l.address})
                  </button>
                {/each}
              </div>
            </div>
          {/if}
        </div>

        <div class="pg-modal-foot">
          <button type="button" class="pg-btn subtle" onclick={() => (showWizard = false)}>{appState.t.common.cancel}</button>
          <button type="submit" class="pg-btn primary" disabled={creating}>
            {creating ? appState.t.sites.creating : appState.t.sites.createSubmit}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- Delete Confirm Modal -->
{#if deleteTarget}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="del-site-title">
      <div class="pg-modal-head">
        <h3 id="del-site-title" class="pg-modal-title">{appState.t.sites.deleteConfirmTitle}</h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (deleteTarget = null)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <div class="pg-modal-body stack" style="gap:8px">
        <p style="margin:0">{appState.t.sites.deleteConfirmDesc}</p>
        <div class="mono" style="font-weight:600">{deleteTarget.name} ({deleteTarget.domain})</div>
      </div>
      <div class="pg-modal-foot">
        <button type="button" class="pg-btn subtle" onclick={() => (deleteTarget = null)}>{appState.t.common.cancel}</button>
        <button type="button" class="pg-btn danger" disabled={deleting} onclick={() => void handleDelete()}>
          {deleting ? appState.t.common.loading : appState.t.common.delete}
        </button>
      </div>
    </div>
  </div>
{/if}

<style>
  .site-dom {
    font-weight: 600;
    color: var(--ink);
  }

  .site-id {
    font-size: 12px;
    margin-top: 2px;
  }

  .row-actions {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    flex-wrap: nowrap;
  }

  .type-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 8px;
  }

  @media (max-width: 640px) {
    .type-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }

  .tpl-card {
    text-align: left;
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 11px 12px;
    border-radius: var(--radius-md);
    border: 1px solid var(--line);
    background: var(--surface);
    color: var(--ink);
    font-size: 12px;
    line-height: 1.4;
    transition: border-color 120ms ease, background-color 120ms ease;
  }

  .tpl-card:hover {
    background: var(--surface-hover);
    border-color: var(--line-strong);
  }

  .tpl-card.selected {
    border-color: var(--accent);
    background: var(--accent-soft);
  }
</style>
