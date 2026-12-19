<script lang="ts">
  import { api, ApiError } from '../api';
  import { fmtTime } from '../format';
  import { appState } from '../state.svelte';
  import type { Site, SiteTemplate } from '../types';
  import Icon from './Icon.svelte';

  let sites = $state.raw<Site[]>([]);
  let loading = $state(true);
  let showWizard = $state(false);
  let creating = $state(false);
  let createError = $state('');
  let issuingName = $state('');
  let deleteTarget = $state.raw<Site | null>(null);
  let deleting = $state(false);

  let template = $state<SiteTemplate>('static');
  let name = $state('');
  let domain = $state('');
  let upstreamPort = $state('3000');

  async function loadSites() {
    loading = true;
    try {
      const res = await api.sitesList();
      sites = res.sites ?? [];
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void loadSites();
  });

  function openWizard() {
    createError = '';
    template = 'static';
    name = '';
    domain = '';
    upstreamPort = '3000';
    showWizard = true;
  }

  async function handleCreate(e: SubmitEvent) {
    e.preventDefault();
    creating = true;
    createError = '';
    try {
      const payload: { name: string; domain: string; template: SiteTemplate; upstream_port?: number } = {
        name: name.trim().toLowerCase(),
        domain: domain.trim().toLowerCase(),
        template,
      };
      if (template === 'proxy') {
        payload.upstream_port = Number.parseInt(upstreamPort, 10) || 0;
      }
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
    issuingName = site.name;
    try {
      await api.sitesSSL(site.name, site.ssl_enabled);
      appState.toast('ok', appState.t.sites.sslOk);
      await loadSites();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      issuingName = '';
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    const target = deleteTarget.name;
    deleting = true;
    try {
      await api.sitesDelete(target);
      deleteTarget = null;
      appState.toast('ok', appState.t.sites.deletedOk);
      await loadSites();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      deleting = false;
    }
  }

  function templateLabel(t: SiteTemplate): string {
    if (t === 'wordpress') return appState.t.sites.tplWpName;
    if (t === 'proxy') return appState.t.sites.tplProxyName;
    return appState.t.sites.tplStaticName;
  }
</script>

<div class="stack">
  <div class="row-between">
    <div>
      <h2 class="view-heading">{appState.t.sites.title}</h2>
      <p class="panel-sub">{appState.t.sites.subtitle}</p>
    </div>
    <div class="row">
      <button type="button" class="btn btn-sm" onclick={() => void loadSites()}>
        <Icon name="refresh" size={13} />
        {appState.t.common.refresh}
      </button>
      <button type="button" class="btn btn-sm btn-primary" onclick={openWizard}>
        <Icon name="plus" size={13} />
        {appState.t.sites.createBtn}
      </button>
    </div>
  </div>

  <section class="panel">
    <div class="panel-head">
      <h3 class="panel-title">
        <Icon name="globe" size={15} />
        {appState.t.sites.tableTitle}
        <span class="badge badge-neutral tabular">{sites.length}</span>
      </h3>
    </div>

    <div class="table-wrap">
      <table class="table">
        <thead>
          <tr>
            <th>{appState.t.sites.colName}</th>
            <th>{appState.t.sites.colDomain}</th>
            <th>{appState.t.sites.colTemplate}</th>
            <th>{appState.t.sites.colDocRoot}</th>
            <th>{appState.t.sites.colSsl}</th>
            <th>{appState.t.sites.colCreated}</th>
            <th>{appState.t.common.actions}</th>
          </tr>
        </thead>
        <tbody>
          {#if loading}
            <tr><td colspan="7" class="dim" style="padding:18px">{appState.t.common.loading}</td></tr>
          {:else if sites.length === 0}
            <tr>
              <td colspan="7" class="dim" style="text-align:center;padding:24px">{appState.t.sites.emptySites}</td>
            </tr>
          {:else}
            {#each sites as site (site.name)}
              <tr>
                <td class="mono" style="font-weight:600">{site.name}</td>
                <td class="mono">{site.domain}</td>
                <td>
                  <span class="badge badge-accent">
                    {templateLabel(site.template)}
                    {#if site.template === 'proxy' && site.upstream_port}
                      :{site.upstream_port}
                    {/if}
                  </span>
                </td>
                <td class="mono dim" style="font-size:11.5px">{site.doc_root}</td>
                <td>
                  <span class={['badge', site.ssl_enabled ? 'badge-ok' : 'badge-neutral']}>
                    <span class="dot"></span>
                    {site.ssl_enabled ? appState.t.sites.sslActive : appState.t.sites.sslPending}
                  </span>
                </td>
                <td class="mono tabular dim">{fmtTime(site.created_at)}</td>
                <td>
                  <div class="row" style="gap:6px;flex-wrap:nowrap">
                    <button
                      type="button"
                      class="btn btn-sm"
                      disabled={issuingName === site.name}
                      onclick={() => void handleSSL(site)}
                    >
                      <Icon name="lock" size={12} />
                      {issuingName === site.name
                        ? appState.t.sites.issuingSsl
                        : site.ssl_enabled
                          ? appState.t.sites.renewSsl
                          : appState.t.sites.issueSsl}
                    </button>
                    <button
                      type="button"
                      class="btn btn-sm btn-danger"
                      onclick={() => (deleteTarget = site)}
                    >
                      <Icon name="trash" size={12} />
                      {appState.t.common.delete}
                    </button>
                  </div>
                </td>
              </tr>
            {/each}
          {/if}
        </tbody>
      </table>
    </div>
  </section>
</div>

<!-- Create Site Wizard Modal -->
{#if showWizard}
  <div class="modal-backdrop" role="presentation">
    <div class="modal modal-wide" role="dialog" aria-modal="true" aria-labelledby="site-wiz-title">
      <div class="modal-head">
        <h3 id="site-wiz-title" class="modal-title">{appState.t.sites.wizardTitle}</h3>
        <button type="button" class="btn btn-sm btn-ghost" onclick={() => (showWizard = false)}>
          <Icon name="close" size={14} />
        </button>
      </div>

      <form onsubmit={handleCreate}>
        <div class="modal-body stack">
          {#if createError}
            <div class="alert alert-err">
              <Icon name="alert" size={15} />
              <span>{createError}</span>
            </div>
          {/if}

          <div class="field">
            <span class="field-label">{appState.t.sites.stepTemplate}</span>
            <div class="grid-3">
              <button
                type="button"
                class={['tpl-card', { selected: template === 'static' }]}
                onclick={() => (template = 'static')}
              >
                <div class="tpl-icon"><Icon name="file-code" size={18} /></div>
                <strong>{appState.t.sites.tplStaticName}</strong>
                <span class="dim">{appState.t.sites.tplStaticDesc}</span>
              </button>

              <button
                type="button"
                class={['tpl-card', { selected: template === 'wordpress' }]}
                onclick={() => (template = 'wordpress')}
              >
                <div class="tpl-icon"><Icon name="layers" size={18} /></div>
                <strong>{appState.t.sites.tplWpName}</strong>
                <span class="dim">{appState.t.sites.tplWpDesc}</span>
              </button>

              <button
                type="button"
                class={['tpl-card', { selected: template === 'proxy' }]}
                onclick={() => (template = 'proxy')}
              >
                <div class="tpl-icon"><Icon name="zap" size={18} /></div>
                <strong>{appState.t.sites.tplProxyName}</strong>
                <span class="dim">{appState.t.sites.tplProxyDesc}</span>
              </button>
            </div>
          </div>

          <div class="grid-2">
            <div class="field">
              <label for="site-name">{appState.t.sites.siteName}</label>
              <input id="site-name" class="input mono" type="text" bind:value={name} placeholder="my-app" required />
              <span class="field-hint">{appState.t.sites.siteNameHint}</span>
            </div>
            <div class="field">
              <label for="site-domain">{appState.t.sites.domainLabel}</label>
              <input id="site-domain" class="input mono" type="text" bind:value={domain} placeholder="app.example.com" required />
              <span class="field-hint">{appState.t.sites.domainHint}</span>
            </div>
          </div>

          {#if template === 'proxy'}
            <div class="field" style="max-width:240px">
              <label for="site-port">{appState.t.sites.upstreamPort}</label>
              <input
                id="site-port"
                class="input mono tabular"
                type="number"
                min="1"
                max="65535"
                bind:value={upstreamPort}
                required
              />
            </div>
          {/if}
        </div>

        <div class="modal-foot">
          <button type="button" class="btn" onclick={() => (showWizard = false)}>{appState.t.common.cancel}</button>
          <button type="submit" class="btn btn-primary" disabled={creating}>
            {creating ? appState.t.sites.creating : appState.t.sites.createSubmit}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- Delete Confirm Modal -->
{#if deleteTarget}
  <div class="modal-backdrop" role="presentation">
    <div class="modal" role="dialog" aria-modal="true" aria-labelledby="del-site-title">
      <div class="modal-head">
        <h3 id="del-site-title" class="modal-title">{appState.t.sites.deleteConfirmTitle}</h3>
        <button type="button" class="btn btn-sm btn-ghost" onclick={() => (deleteTarget = null)}>
          <Icon name="close" size={14} />
        </button>
      </div>
      <div class="modal-body stack" style="gap:8px">
        <p style="margin:0">{appState.t.sites.deleteConfirmDesc}</p>
        <div class="mono" style="font-weight:600">{deleteTarget.name} ({deleteTarget.domain})</div>
      </div>
      <div class="modal-foot">
        <button type="button" class="btn" onclick={() => (deleteTarget = null)}>{appState.t.common.cancel}</button>
        <button type="button" class="btn btn-danger" disabled={deleting} onclick={() => void handleDelete()}>
          {appState.t.common.delete}
        </button>
      </div>
    </div>
  </div>
{/if}

<style>
  .view-heading {
    margin: 0;
    font-size: 17px;
    font-weight: 650;
  }

  .tpl-card {
    text-align: left;
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 12px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-strong);
    color: var(--text-primary);
    font-size: 12px;
    line-height: 1.4;
    transition: border-color 0.12s ease, background-color 0.12s ease;
  }

  .tpl-card:hover {
    background: var(--bg-hover);
  }

  .tpl-card.selected {
    border-color: var(--accent);
    background: var(--accent-soft);
  }

  .tpl-icon {
    color: var(--accent);
    display: inline-flex;
  }
</style>
