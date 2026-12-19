<script lang="ts">
  import { api, ApiError } from '../api';
  import { appState } from '../state.svelte';
  import type { AuditReport, ExplainReport, HtaccessFileItem } from '../types';
  import AuditPanel from './AuditPanel.svelte';
  import Icon from './Icon.svelte';

  let files = $state.raw<HtaccessFileItem[]>([]);
  let selectedSite = $state('');
  let relPath = $state('.htaccess');
  let content = $state('');
  let originalContent = $state('');
  let fileETag = $state('');
  let fileExists = $state(true);
  let loading = $state(false);
  let saving = $state(false);
  let auditing = $state(false);
  let explaining = $state(false);

  let auditReport = $state.raw<AuditReport | null>(null);
  let auditError = $state('');
  let explainReport = $state.raw<ExplainReport | null>(null);
  let explainError = $state('');

  let expUri = $state('/');
  let expMethod = $state('GET');
  let expIp = $state('203.0.113.10');
  let expHost = $state('localhost');
  let expUa = $state('Mozilla/5.0');
  let expHttps = $state(true);

  let gutterEl: HTMLDivElement | undefined = $state();

  let dirty = $derived(content !== originalContent);
  let lineCount = $derived(Math.max(1, content.split('\n').length));

  let loadSeq = 0;

  async function loadListAndFile() {
    const seq = ++loadSeq;
    loading = true;
    try {
      const res = await api.htaccessList();
      if (seq !== loadSeq) return;
      files = res.files ?? [];
      if (files.length > 0 && !files.some((f) => f.site === selectedSite)) {
        selectedSite = files[0].site;
        relPath = files[0].rel_path || '.htaccess';
      }
      await loadFile(selectedSite, relPath);
    } catch (err) {
      if (seq !== loadSeq) return;
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      if (seq === loadSeq) {
        loading = false;
      }
    }
  }

  async function loadFile(site: string, path: string) {
    const seq = ++loadSeq;
    loading = true;
    auditReport = null;
    auditError = '';
    explainReport = null;
    explainError = '';
    try {
      const res = await api.htaccessGet(site, path);
      if (seq !== loadSeq) return;
      content = res.content ?? '';
      originalContent = content;
      fileETag = res.etag ?? '';
      fileExists = res.exists;
    } catch (err) {
      if (seq !== loadSeq) return;
      content = '';
      originalContent = '';
      fileETag = '';
      fileExists = false;
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      if (seq === loadSeq) {
        loading = false;
      }
    }
  }

  $effect(() => {
    void loadListAndFile();
  });

  async function handleSave() {
    saving = true;
    try {
      const res = await api.htaccessPut(selectedSite, relPath, content, fileETag || undefined);
      originalContent = content;
      fileETag = res.etag ?? '';
      fileExists = true;
      if (res.epoch_bumped) {
        appState.updateEpoch(res.policy_epoch, true);
        appState.toast('ok', `${appState.t.htaccess.savedEpoch} ${appState.t.common.epochUpdated} ${res.policy_epoch}`);
      } else if (res.epoch_warning) {
        appState.toast('warn', `${appState.t.htaccess.savedEpoch} (${res.epoch_warning})`);
      } else {
        appState.toast('ok', appState.t.htaccess.savedEpoch);
      }
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      saving = false;
    }
  }

  async function runAudit() {
    auditing = true;
    auditError = '';
    try {
      auditReport = await api.htaccessAudit(selectedSite, relPath, content);
    } catch (err) {
      auditReport = null;
      auditError = err instanceof ApiError ? err.message : String(err);
    } finally {
      auditing = false;
    }
  }

  async function runExplain(e: SubmitEvent) {
    e.preventDefault();
    explaining = true;
    explainError = '';
    try {
      explainReport = await api.htaccessExplain({
        site: selectedSite,
        uri: expUri.trim() || '/',
        method: expMethod,
        ip: expIp.trim() || '127.0.0.1',
        host: expHost.trim() || 'localhost',
        ua: expUa.trim(),
        https: expHttps,
      });
    } catch (err) {
      explainReport = null;
      explainError = err instanceof ApiError ? err.message : String(err);
    } finally {
      explaining = false;
    }
  }

  function handleEditorScroll(e: Event) {
    if (gutterEl) {
      gutterEl.scrollTop = (e.currentTarget as HTMLTextAreaElement).scrollTop;
    }
  }

  function handleEditorKeydown(e: KeyboardEvent) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
      e.preventDefault();
      void handleSave();
      return;
    }
    if (e.key === 'Tab') {
      e.preventDefault();
      const ta = e.currentTarget as HTMLTextAreaElement;
      const start = ta.selectionStart;
      const end = ta.selectionEnd;
      content = content.slice(0, start) + '  ' + content.slice(end);
      queueMicrotask(() => {
        ta.selectionStart = ta.selectionEnd = start + 2;
      });
    }
  }

  function statusBadge(code: number): string {
    if (code >= 500) return 'badge-err';
    if (code >= 400) return 'badge-warn';
    if (code >= 300) return 'badge-info';
    return 'badge-ok';
  }
</script>

<div class="stack">
  <div class="row-between">
    <div>
      <h2 class="view-heading">{appState.t.htaccess.title}</h2>
      <p class="panel-sub">{appState.t.htaccess.subtitle}</p>
    </div>
    <div class="row">
      <button type="button" class="btn btn-sm" onclick={() => void loadListAndFile()}>
        <Icon name="refresh" size={13} />
        {appState.t.common.refresh}
      </button>
    </div>
  </div>

  <!-- Editor Panel -->
  <section class="panel">
    <div class="panel-head">
      <div class="row" style="gap:10px;flex:1;min-width:220px">
        <label for="ht-site-select" class="field-label" style="white-space:nowrap">{appState.t.htaccess.selectSite}</label>
        <select
          id="ht-site-select"
          class="select mono"
          style="max-width:280px;height:30px"
          bind:value={selectedSite}
          onchange={() => void loadFile(selectedSite, relPath)}
        >
          {#each files as f (f.site)}
            <option value={f.site}>{f.site} ({f.exists ? '.htaccess' : 'new'})</option>
          {/each}
          <option value="">{appState.t.htaccess.rootOption}</option>
        </select>

        {#if dirty}
          <span class="badge badge-warn">{appState.t.htaccess.dirty}</span>
        {:else if !fileExists}
          <span class="badge badge-neutral">{appState.t.htaccess.fileMissing}</span>
        {/if}
      </div>

      <div class="row">
        <span class="dim" style="font-size:11.5px">{appState.t.htaccess.saveHint}</span>
        <button type="button" class="btn btn-sm" disabled={auditing || loading} onclick={() => void runAudit()}>
          <Icon name="search" size={13} />
          {auditing ? appState.t.htaccess.auditing : appState.t.htaccess.runAudit}
        </button>
        <button type="button" class="btn btn-sm btn-primary" disabled={saving || loading} onclick={() => void handleSave()}>
          <Icon name="check" size={13} />
          {saving ? appState.t.common.saving : appState.t.htaccess.saveFile}
        </button>
      </div>
    </div>

    <div class="editor-shell">
      <div class="editor-gutter mono tabular" bind:this={gutterEl} aria-hidden="true">
        {#each Array.from({ length: lineCount }, (_, i) => i + 1) as ln (ln)}
          <div>{ln}</div>
        {/each}
      </div>
      <textarea
        class="editor-area mono"
        spellcheck="false"
        aria-label=".htaccess editor"
        bind:value={content}
        onscroll={handleEditorScroll}
        onkeydown={handleEditorKeydown}
      ></textarea>
    </div>
  </section>

  <!-- Audit Panel -->
  <section class="panel">
    <div class="panel-head">
      <h3 class="panel-title">
        <Icon name="shield" size={15} />
        {appState.t.htaccess.auditTitle}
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
      {:else}
        <div class="dim">{appState.t.htaccess.auditEmpty}</div>
      {/if}
    </div>
  </section>

  <!-- Explain Simulator -->
  <section class="panel">
    <div class="panel-head">
      <h3 class="panel-title">
        <Icon name="play" size={15} />
        {appState.t.htaccess.explainTitle}
      </h3>
    </div>
    <div class="panel-body stack">
      {#if dirty}
        <div class="alert alert-info" style="padding:8px 12px;font-size:12px">
          <Icon name="alert" size={14} />
          <span>{appState.t.htaccess.explainDirtyHint}</span>
        </div>
      {/if}
      <form class="explain-form" onsubmit={runExplain}>
        <div class="field" style="flex:2;min-width:180px">
          <label for="exp-uri">{appState.t.htaccess.explainUri}</label>
          <input id="exp-uri" class="input mono" type="text" bind:value={expUri} placeholder="/wp-login.php" />
        </div>
        <div class="field" style="width:100px">
          <label for="exp-method">{appState.t.htaccess.explainMethod}</label>
          <select id="exp-method" class="select mono" bind:value={expMethod}>
            <option value="GET">GET</option>
            <option value="POST">POST</option>
            <option value="HEAD">HEAD</option>
            <option value="PUT">PUT</option>
            <option value="DELETE">DELETE</option>
          </select>
        </div>
        <div class="field" style="flex:1;min-width:130px">
          <label for="exp-ip">{appState.t.htaccess.explainIp}</label>
          <input id="exp-ip" class="input mono" type="text" bind:value={expIp} />
        </div>
        <div class="field" style="flex:1;min-width:140px">
          <label for="exp-host">{appState.t.htaccess.explainHost}</label>
          <input id="exp-host" class="input mono" type="text" bind:value={expHost} />
        </div>
        <div class="field" style="flex:1.5;min-width:160px">
          <label for="exp-ua">{appState.t.htaccess.explainUa}</label>
          <input id="exp-ua" class="input mono" type="text" bind:value={expUa} />
        </div>
        <label class="check-inline" style="align-self:flex-end;height:34px">
          <input type="checkbox" bind:checked={expHttps} />
          <span class="mono">{appState.t.htaccess.explainHttps}</span>
        </label>
        <button type="submit" class="btn btn-primary" style="height:34px;align-self:flex-end" disabled={explaining}>
          <Icon name="zap" size={14} />
          {explaining ? appState.t.htaccess.explaining : appState.t.htaccess.runExplain}
        </button>
      </form>

      {#if explainError}
        <div class="alert alert-warn">
          <Icon name="alert" size={15} />
          <span class="mono" style="font-size:12px">{explainError}</span>
        </div>
      {:else if !explainReport}
        <div class="dim">{appState.t.htaccess.explainEmpty}</div>
      {:else}
        <div class="stack" style="gap:12px">
          {#if explainReport.verdict}
            <div class="verdict-bar">
              <span class="muted">{appState.t.htaccess.verdict}</span>
              <span class={['badge mono tabular', statusBadge(explainReport.verdict.status)]}>
                HTTP {explainReport.verdict.status}
              </span>
              <span class="mono">{explainReport.verdict.uri}{explainReport.verdict.query_string ? `?${explainReport.verdict.query_string}` : ''}</span>
              {#if explainReport.verdict.rewritten}
                <span class="badge badge-accent">{appState.t.htaccess.rewritten}</span>
              {/if}
              {#if explainReport.verdict.location}
                <span class="mono dim">→ {explainReport.verdict.location}</span>
              {/if}
              {#if explainReport.fidelity}
                <span class="badge badge-neutral mono" style="margin-left:auto">{explainReport.fidelity}</span>
              {/if}
            </div>
          {/if}

          {#if explainReport.walked && explainReport.walked.length > 0}
            <div>
              <div class="subhead">{appState.t.htaccess.walkedFiles}</div>
              <div class="table-wrap panel">
                <table class="table">
                  <thead>
                    <tr><th>Path</th><th>Exists</th><th>Directives</th><th>Signature</th><th>Parse Errors</th></tr>
                  </thead>
                  <tbody>
                    {#each explainReport.walked as w (w.path)}
                      <tr>
                        <td class="mono">{w.path}</td>
                        <td><span class={['badge', w.exists ? 'badge-ok' : 'badge-neutral']}>{w.exists ? appState.t.common.yes : appState.t.common.no}</span></td>
                        <td class="mono tabular">{w.directives}</td>
                        <td class="mono">{w.sig_status}</td>
                        <td class="mono tabular">{w.parse_errors}</td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            </div>
          {/if}

          {#if explainReport.stages && explainReport.stages.length > 0}
            <div>
              <div class="subhead">{appState.t.htaccess.traceStages}</div>
              <div class="table-wrap panel">
                <table class="table">
                  <thead>
                    <tr><th>Stage</th><th>Line</th><th>Directive</th><th>Outcome</th><th>Detail</th></tr>
                  </thead>
                  <tbody>
                    {#each explainReport.stages as st, i (`${st.stage}:${st.line}:${i}`)}
                      <tr>
                        <td class="mono">{st.stage}</td>
                        <td class="mono tabular dim">L{st.line}</td>
                        <td class="mono">{st.directive}</td>
                        <td><span class="badge badge-neutral mono">{st.outcome}</span></td>
                        <td class="mono" style="font-size:12px">{st.detail}</td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            </div>
          {/if}

          <div class="grid-3">
            {#if explainReport.response_headers && explainReport.response_headers.length > 0}
              <div class="mini-box">
                <div class="subhead">{appState.t.htaccess.respHeaders}</div>
                {#each explainReport.response_headers as h (`${h.name}:${h.value}`)}
                  <div class="mono" style="font-size:11.5px">{h.name}: {h.value}</div>
                {/each}
              </div>
            {/if}
            {#if explainReport.env && explainReport.env.length > 0}
              <div class="mini-box">
                <div class="subhead">{appState.t.htaccess.envVars}</div>
                {#each explainReport.env as ev (`${ev.name}:${ev.value}`)}
                  <div class="mono" style="font-size:11.5px">{ev.name}={ev.value}</div>
                {/each}
              </div>
            {/if}
            {#if explainReport.verified_bot?.active}
              <div class="mini-box">
                <div class="subhead">{appState.t.htaccess.botInfo}</div>
                <div class="mono" style="font-size:11.5px">
                  bot_id={explainReport.verified_bot.bot_id || '—'} · score={explainReport.verified_bot.bot_score ?? 0} · {explainReport.verified_bot.result || ''}
                </div>
              </div>
            {/if}
          </div>
        </div>
      {/if}
    </div>
  </section>
</div>

<style>
  .view-heading {
    margin: 0;
    font-size: 17px;
    font-weight: 650;
  }

  .editor-shell {
    display: flex;
    background: var(--bg-code);
    border-radius: 0 0 var(--radius-md) var(--radius-md);
    height: 360px;
    overflow: hidden;
  }

  .editor-gutter {
    width: 48px;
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

  .explain-form {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    padding: 12px;
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }

  .check-inline {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12.5px;
    cursor: pointer;
  }

  .verdict-bar {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    padding: 10px 12px;
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }

  .subhead {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
    margin-bottom: 6px;
  }

  .mini-box {
    padding: 10px 12px;
    background: var(--bg-code);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
</style>
