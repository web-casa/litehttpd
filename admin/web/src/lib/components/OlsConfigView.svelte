<script lang="ts">
  import { api, ApiError } from '../api';
  import { fmtBytes, fmtTime, shortHash } from '../format';
  import { appState } from '../state.svelte';
  import type {
    ApplyResult,
    AuditReport,
    ExtProcessor,
    ListenerInfo,
    ServerTuning,
    SnapshotMeta,
    VHostInfo,
  } from '../types';
  import AuditPanel from './AuditPanel.svelte';
  import Icon from './Icon.svelte';

  let tab = $state<'structured' | 'raw' | 'snapshots'>('structured');
  let loading = $state(true);
  let saving = $state(false);
  let auditing = $state(false);
  let rollingBack = $state('');

  let confPath = $state('');
  let etag = $state('');
  let raw = $state('');
  let parseError = $state('');
  let tuning = $state<ServerTuning>({
    httpd_workers: '',
    max_connections: '',
    max_ssl_connections: '',
    enable_gzip_compress: '',
    enable_br_compress: '',
  });
  let extProcessors = $state<ExtProcessor[]>([]);
  let listeners = $state.raw<ListenerInfo[]>([]);
  let vhosts = $state.raw<VHostInfo[]>([]);

  let strictAudit = $state(false);
  let note = $state('');
  let wpRoot = $state('');

  let auditReport = $state.raw<AuditReport | null>(null);
  let auditError = $state('');
  let applyResult = $state.raw<ApplyResult | null>(null);
  let configError = $state('');

  let snapshots = $state.raw<SnapshotMeta[]>([]);
  let confirmRollbackSnap = $state.raw<SnapshotMeta | null>(null);

  const gzipPresets = ['1', '0'];
  const brPresets = ['0', '1', '2', '3', '4', '5', '6'];

  let rawLineCount = $derived(Math.max(1, raw.split('\n').length));
  let gutterEl: HTMLDivElement | undefined = $state();

  async function loadConfig() {
    loading = true;
    configError = '';
    try {
      const res = await api.olsGet();
      confPath = res.path;
      etag = res.etag;
      raw = res.raw;
      parseError = res.parse_error ?? '';
      if (parseError) tab = 'raw';
      tuning = {
        httpd_workers: res.tuning?.httpd_workers ?? '',
        max_connections: res.tuning?.max_connections ?? '',
        max_ssl_connections: res.tuning?.max_ssl_connections ?? '',
        enable_gzip_compress: res.tuning?.enable_gzip_compress ?? '',
        enable_br_compress: res.tuning?.enable_br_compress ?? '',
      };
      extProcessors = (res.ext_processors ?? []).map((ep) => ({ ...ep }));
      listeners = res.listeners ?? [];
      vhosts = res.vhosts ?? [];
    } catch (err) {
      configError = err instanceof ApiError ? err.message : String(err);
    } finally {
      loading = false;
    }
  }

  async function loadSnapshots() {
    try {
      const res = await api.olsSnapshots();
      snapshots = res.snapshots ?? [];
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    }
  }

  $effect(() => {
    void loadConfig();
    void loadSnapshots();
  });

  async function runAudit() {
    auditing = true;
    auditError = '';
    try {
      auditReport = await api.olsAudit(raw, wpRoot.trim());
    } catch (err) {
      auditReport = null;
      auditError = err instanceof ApiError ? err.message : String(err);
    } finally {
      auditing = false;
    }
  }

  async function applyStructured(e: SubmitEvent) {
    e.preventDefault();
    saving = true;
    configError = '';
    applyResult = null;
    try {
      const res = await api.olsPut({
        expected_etag: etag,
        tuning,
        ext_processors: extProcessors,
        strict_audit: strictAudit,
        note: note.trim(),
        wp_root: wpRoot.trim(),
      });
      applyResult = res;
      if (res.audit) auditReport = res.audit;
      if (res.epoch_bumped) appState.updateEpoch(res.policy_epoch, true);
      note = '';
      appState.toast('ok', appState.t.ols.appliedOk);
      await loadConfig();
      await loadSnapshots();
    } catch (err) {
      if (err instanceof ApiError) {
        configError = err.status === 409 ? appState.t.common.conflictHint : err.message;
        const p = err.payload as { result?: ApplyResult } | null;
        if (p?.result) applyResult = p.result;
      } else {
        configError = String(err);
      }
      appState.toast('err', configError);
    } finally {
      saving = false;
    }
  }

  async function applyRaw() {
    saving = true;
    configError = '';
    applyResult = null;
    try {
      const res = await api.olsPut({
        expected_etag: etag,
        raw,
        strict_audit: strictAudit,
        note: note.trim(),
        wp_root: wpRoot.trim(),
      });
      applyResult = res;
      if (res.audit) auditReport = res.audit;
      if (res.epoch_bumped) appState.updateEpoch(res.policy_epoch, true);
      note = '';
      appState.toast('ok', appState.t.ols.appliedOk);
      await loadConfig();
      await loadSnapshots();
    } catch (err) {
      if (err instanceof ApiError) {
        configError = err.status === 409 ? appState.t.common.conflictHint : err.message;
        const p = err.payload as { result?: ApplyResult } | null;
        if (p?.result) applyResult = p.result;
      } else {
        configError = String(err);
      }
      appState.toast('err', configError);
    } finally {
      saving = false;
    }
  }

  async function confirmRollback() {
    if (!confirmRollbackSnap) return;
    const id = confirmRollbackSnap.id;
    confirmRollbackSnap = null;
    rollingBack = id;
    try {
      const res = await api.olsRollback(id);
      applyResult = res;
      if (res.epoch_bumped) appState.updateEpoch(res.policy_epoch, true);
      appState.toast('ok', appState.t.ols.rollbackOk);
      await loadConfig();
      await loadSnapshots();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      rollingBack = '';
    }
  }

  function handleRawScroll(e: Event) {
    if (gutterEl) gutterEl.scrollTop = (e.currentTarget as HTMLTextAreaElement).scrollTop;
  }
</script>

<div class="stack">
  <div class="row-between">
    <div>
      <h2 class="view-heading">{appState.t.ols.title}</h2>
      <p class="panel-sub">{appState.t.ols.subtitle}</p>
    </div>
    <div class="row">
      {#if etag}
        <span class="badge badge-neutral mono" style="font-size:11px">
          {appState.t.ols.etagLabel}: {shortHash(etag, 12)}
        </span>
      {/if}
      <button
        type="button"
        class="btn btn-sm"
        onclick={() => {
          void loadConfig();
          void loadSnapshots();
        }}
      >
        <Icon name="refresh" size={13} />
        {appState.t.common.refresh}
      </button>
    </div>
  </div>

  <div class="row-between">
    <div class="tabs" role="tablist">
      <button
        type="button"
        role="tab"
        aria-selected={tab === 'structured'}
        class={['tab', { active: tab === 'structured' }]}
        onclick={() => (tab = 'structured')}
      >
        {appState.t.ols.tabStructured}
      </button>
      <button
        type="button"
        role="tab"
        aria-selected={tab === 'raw'}
        class={['tab', { active: tab === 'raw' }]}
        onclick={() => (tab = 'raw')}
      >
        {appState.t.ols.tabRaw}
      </button>
      <button
        type="button"
        role="tab"
        aria-selected={tab === 'snapshots'}
        class={['tab', { active: tab === 'snapshots' }]}
        onclick={() => (tab = 'snapshots')}
      >
        {appState.t.ols.tabSnapshots} ({snapshots.length})
      </button>
    </div>

    <div class="row">
      <button type="button" class="btn btn-sm" disabled={auditing || loading} onclick={() => void runAudit()}>
        <Icon name="search" size={13} />
        {appState.t.ols.auditBtn}
      </button>
    </div>
  </div>

  {#if parseError}
    <div class="alert alert-warn">
      <Icon name="alert" size={15} />
      <span>{appState.t.ols.parseError} <code class="mono">{parseError}</code></span>
    </div>
  {/if}

  {#if configError}
    <div class="alert alert-err">
      <Icon name="alert" size={15} />
      <span style="flex:1">{configError}</span>
      <button type="button" class="btn btn-sm" onclick={() => void loadConfig()}>{appState.t.common.reloadLatest}</button>
    </div>
  {/if}

  {#if applyResult}
    <div class={['alert', applyResult.rolled_back ? 'alert-err' : 'alert-ok']}>
      <Icon name={applyResult.rolled_back ? 'alert' : 'check'} size={15} />
      <div class="mono" style="font-size:12px">
        <strong>{applyResult.rolled_back ? appState.t.ols.rolledBack : applyResult.config_test?.ok ? appState.t.ols.testPassed : appState.t.ols.testFailed}</strong>
        {#if applyResult.snapshot_id} · Snapshot: {applyResult.snapshot_id}{/if}
        {#if applyResult.epoch_bumped} · Epoch: {applyResult.policy_epoch}{/if}
      </div>
    </div>
  {/if}

  {#if tab === 'structured'}
    {#if loading}
      <div class="panel panel-body dim">{appState.t.common.loading}</div>
    {:else}
      <form class="stack" onsubmit={applyStructured}>
        <section class="panel">
          <div class="panel-head">
            <h3 class="panel-title">
              <Icon name="server" size={15} />
              {appState.t.ols.serverTuning}
            </h3>
            <span class="dim mono" style="font-size:11.5px">{confPath}</span>
          </div>
          <div class="panel-body grid-5">
            <div class="field">
              <label for="ols-workers">{appState.t.ols.httpdWorkers}</label>
              <input id="ols-workers" class="input mono tabular" type="text" placeholder="auto" bind:value={tuning.httpd_workers} />
            </div>
            <div class="field">
              <label for="ols-maxconn">{appState.t.ols.maxConnections}</label>
              <input id="ols-maxconn" class="input mono tabular" type="text" bind:value={tuning.max_connections} />
            </div>
            <div class="field">
              <label for="ols-maxssl">{appState.t.ols.maxSSLConnections}</label>
              <input id="ols-maxssl" class="input mono tabular" type="text" bind:value={tuning.max_ssl_connections} />
            </div>
            <div class="field">
              <label for="ols-gzip">{appState.t.ols.enableGzip}</label>
              <select id="ols-gzip" class="select mono" bind:value={tuning.enable_gzip_compress}>
                <option value="">(unset)</option>
                <option value="1">1</option>
                <option value="0">0</option>
                {#if tuning.enable_gzip_compress && !gzipPresets.includes(tuning.enable_gzip_compress)}
                  <option value={tuning.enable_gzip_compress}>{tuning.enable_gzip_compress}</option>
                {/if}
              </select>
            </div>
            <div class="field">
              <label for="ols-br">{appState.t.ols.enableBr}</label>
              <select id="ols-br" class="select mono" bind:value={tuning.enable_br_compress}>
                <option value="">(unset)</option>
                <option value="0">0 (Off)</option>
                <option value="1">1</option>
                <option value="2">2</option>
                <option value="3">3</option>
                <option value="4">4</option>
                <option value="5">5</option>
                <option value="6">6</option>
                {#if tuning.enable_br_compress && !brPresets.includes(tuning.enable_br_compress)}
                  <option value={tuning.enable_br_compress}>{tuning.enable_br_compress}</option>
                {/if}
              </select>
            </div>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h3 class="panel-title">
              <Icon name="layers" size={15} />
              {appState.t.ols.extProcessors}
            </h3>
          </div>
          <div class="panel-body stack">
            {#if extProcessors.length === 0}
              <div class="dim">{appState.t.ols.noExtProc}</div>
            {:else}
              {#each extProcessors as ep (ep.name)}
                <div class="ep-card">
                  <div class="row-between" style="margin-bottom:10px">
                    <div class="row" style="gap:8px">
                      <strong class="mono">{ep.name}</strong>
                      <span class="badge badge-accent mono">{ep.type || 'ext'}</span>
                    </div>
                    <span class="dim mono" style="font-size:11.5px">{ep.address}</span>
                  </div>
                  <div class="grid-5">
                    <div class="field">
                      <label for={`ep-${ep.name}-max`}>{appState.t.ols.epMaxConns}</label>
                      <input id={`ep-${ep.name}-max`} class="input mono tabular" type="text" bind:value={ep.max_conns} />
                    </div>
                    <div class="field">
                      <label for={`ep-${ep.name}-inst`}>{appState.t.ols.epInstances}</label>
                      <input id={`ep-${ep.name}-inst`} class="input mono tabular" type="text" bind:value={ep.instances} />
                    </div>
                    <div class="field">
                      <label for={`ep-${ep.name}-persist`}>{appState.t.ols.epPersist}</label>
                      <select id={`ep-${ep.name}-persist`} class="select mono" bind:value={ep.persist_conn}>
                        <option value="">(keep)</option>
                        <option value="1">1</option>
                        <option value="0">0</option>
                      </select>
                    </div>
                    <div class="field">
                      <label for={`ep-${ep.name}-backlog`}>{appState.t.ols.epBacklog}</label>
                      <input id={`ep-${ep.name}-backlog`} class="input mono tabular" type="text" bind:value={ep.backlog} />
                    </div>
                    <div class="field">
                      <label for={`ep-${ep.name}-children`}>{appState.t.ols.epChildren}</label>
                      <input id={`ep-${ep.name}-children`} class="input mono tabular" type="text" bind:value={ep.php_lsapi_children} />
                    </div>
                  </div>
                </div>
              {/each}
            {/if}
          </div>
        </section>

        <!-- Transaction Footer Controls -->
        <section class="panel panel-body stack">
          <div class="grid-2">
            <div class="field">
              <label for="ols-note">{appState.t.ols.noteLabel}</label>
              <input id="ols-note" class="input" type="text" bind:value={note} placeholder={appState.t.ols.notePlaceholder} />
            </div>
            <div class="field">
              <label for="ols-wp">{appState.t.ols.wpRootLabel}</label>
              <input id="ols-wp" class="input mono" type="text" bind:value={wpRoot} placeholder={appState.t.ols.wpRootPlaceholder} />
            </div>
          </div>
          <div class="row-between">
            <label class="check-inline">
              <input type="checkbox" bind:checked={strictAudit} />
              <span>{appState.t.ols.strictAudit}</span>
            </label>
            <button type="submit" class="btn btn-primary" disabled={saving}>
              <Icon name="check" size={14} />
              {saving ? appState.t.ols.applying : appState.t.ols.applyBtn}
            </button>
          </div>
        </section>

        {#if listeners.length > 0 || vhosts.length > 0}
          <div class="grid-2">
            <section class="panel">
              <div class="panel-head"><h3 class="panel-title">{appState.t.ols.listeners}</h3></div>
              <div class="table-wrap">
                <table class="table">
                  <thead><tr><th>Name</th><th>Address</th><th>Maps</th></tr></thead>
                  <tbody>
                    {#each listeners as li (li.name)}
                      <tr>
                        <td class="mono">{li.name}</td>
                        <td class="mono tabular">{li.address}</td>
                        <td class="mono dim" style="font-size:11.5px">{li.maps.join(', ') || '—'}</td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            </section>
            <section class="panel">
              <div class="panel-head"><h3 class="panel-title">{appState.t.ols.vhosts}</h3></div>
              <div class="table-wrap">
                <table class="table">
                  <thead><tr><th>Name</th><th>vhRoot</th></tr></thead>
                  <tbody>
                    {#each vhosts as vh (vh.name)}
                      <tr>
                        <td class="mono">{vh.name}</td>
                        <td class="mono dim" style="font-size:11.5px">{vh.vh_root}</td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        {/if}
      </form>
    {/if}
  {:else if tab === 'raw'}
    <section class="panel">
      <div class="panel-head">
        <span class="mono dim" style="font-size:12px">{confPath || 'httpd_config.conf'}</span>
        <div class="row">
          <input
            type="text"
            class="input"
            style="height:28px;width:220px"
            bind:value={note}
            placeholder={appState.t.ols.notePlaceholder}
          />
          <button type="button" class="btn btn-sm btn-primary" disabled={saving || loading} onclick={() => void applyRaw()}>
            <Icon name="check" size={13} />
            {saving ? appState.t.ols.applying : appState.t.ols.applyBtn}
          </button>
        </div>
      </div>
      <div class="editor-shell">
        <div class="editor-gutter mono tabular" bind:this={gutterEl} aria-hidden="true">
          {#each Array.from({ length: rawLineCount }, (_, i) => i + 1) as ln (ln)}
            <div>{ln}</div>
          {/each}
        </div>
        <textarea
          class="editor-area mono"
          aria-label="Raw httpd_config.conf editor"
          spellcheck="false"
          bind:value={raw}
          onscroll={handleRawScroll}
        ></textarea>
      </div>
    </section>
  {:else}
    <section class="panel">
      <div class="table-wrap">
        <table class="table">
          <thead>
            <tr>
              <th>{appState.t.ols.snapColId}</th>
              <th>{appState.t.ols.snapColTime}</th>
              <th>{appState.t.ols.snapColSize}</th>
              <th>{appState.t.ols.snapColSha}</th>
              <th>{appState.t.ols.snapColNote}</th>
              <th>{appState.t.common.actions}</th>
            </tr>
          </thead>
          <tbody>
            {#if snapshots.length === 0}
              <tr>
                <td colspan="6" class="dim" style="text-align:center;padding:20px">{appState.t.ols.emptySnapshots}</td>
              </tr>
            {:else}
              {#each snapshots as snap (snap.id)}
                <tr>
                  <td class="mono">{snap.id}</td>
                  <td class="mono tabular dim">{fmtTime(snap.created_at)}</td>
                  <td class="mono tabular">{fmtBytes(snap.size)}</td>
                  <td class="mono dim">{shortHash(snap.sha256, 12)}</td>
                  <td>{snap.note || '—'}</td>
                  <td>
                    <button
                      type="button"
                      class="btn btn-sm"
                      disabled={rollingBack === snap.id}
                      onclick={() => (confirmRollbackSnap = snap)}
                    >
                      <Icon name="history" size={13} />
                      {appState.t.ols.rollbackBtn}
                    </button>
                  </td>
                </tr>
              {/each}
            {/if}
          </tbody>
        </table>
      </div>
    </section>
  {/if}

  {#if auditError || auditReport}
    <section class="panel">
      <div class="panel-head">
        <h3 class="panel-title">
          <Icon name="shield" size={15} />
          {appState.t.ols.auditPanelTitle}
        </h3>
      </div>
      <div class="panel-body">
        {#if auditError}
          <div class="alert alert-warn">
            <Icon name="alert" size={15} />
            <span class="mono" style="font-size:12px">{auditError}</span>
          </div>
        {:else if auditReport}
          <AuditPanel report={auditReport} />
        {/if}
      </div>
    </section>
  {/if}
</div>

{#if confirmRollbackSnap}
  <div class="modal-backdrop" role="presentation">
    <div class="modal" role="dialog" aria-modal="true" aria-labelledby="rb-title">
      <div class="modal-head">
        <h3 id="rb-title" class="modal-title">{appState.t.ols.rollbackConfirmTitle}</h3>
        <button type="button" class="btn btn-sm btn-ghost" onclick={() => (confirmRollbackSnap = null)}>
          <Icon name="close" size={14} />
        </button>
      </div>
      <div class="modal-body stack" style="gap:10px">
        <p style="margin:0">{appState.t.ols.rollbackConfirmDesc}</p>
        <div class="mono dim" style="font-size:12px">{confirmRollbackSnap.id} ({confirmRollbackSnap.note || '—'})</div>
      </div>
      <div class="modal-foot">
        <button type="button" class="btn" onclick={() => (confirmRollbackSnap = null)}>{appState.t.common.cancel}</button>
        <button type="button" class="btn btn-primary" onclick={() => void confirmRollback()}>{appState.t.ols.rollbackBtn}</button>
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

  .ep-card {
    padding: 12px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border);
  }

  .check-inline {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 12.5px;
    cursor: pointer;
  }

  .editor-shell {
    display: flex;
    background: var(--bg-code);
    border-radius: 0 0 var(--radius-md) var(--radius-md);
    height: 440px;
    overflow: hidden;
  }

  .editor-gutter {
    width: 52px;
    padding: 12px 8px 12px 0;
    text-align: right;
    color: var(--text-muted);
    font-size: 12.5px;
    line-height: 1.55;
    border-right: 1px solid var(--border);
    overflow: hidden;
    user-select: none;
    flex-shrink: 0;
  }

  .editor-area {
    flex: 1;
    border: none;
    outline: none;
    resize: none;
    background: transparent;
    color: var(--text-primary);
    padding: 12px 14px;
    font-size: 12.5px;
    line-height: 1.55;
    overflow: auto;
    white-space: pre;
    tab-size: 2;
  }
</style>
