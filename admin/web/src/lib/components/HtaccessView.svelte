<script lang="ts">
  import { untrack } from 'svelte';
  import { api, ApiError } from '../api';
  import { appState } from '../state.svelte';
  import type {
    AuditReport,
    DirectiveSnippet,
    ExplainReport,
    HtaccessFileItem,
    InspectResult,
    RoutePreview,
    SSETestResult,
    WSTestResult,
  } from '../types';
  import AuditPanel from './AuditPanel.svelte';
  import Icon from './Icon.svelte';

  const SNIPPET_CATEGORIES = [
    { id: 'all', zh: '全部', en: 'All' },
    { id: 'wordpress', zh: 'WordPress', en: 'WordPress' },
    { id: 'defense-5d', zh: '5D 防御', en: '5D Defense' },
    { id: 'proxy-security', zh: '反代安全', en: 'Proxy Sec' },
    { id: 'headers', zh: '响应头', en: 'Headers' },
    { id: 'redirects', zh: '重定向', en: 'Redirects' },
    { id: 'caching', zh: '缓存', en: 'Caching' },
    { id: 'access-control', zh: '访问控制', en: 'Access' },
    { id: 'php', zh: 'PHP', en: 'PHP' },
  ];

  const EXPLAIN_PRESETS = [
    {
      id: 'visitor',
      zh: '普通访客 /',
      en: 'Visitor /',
      uri: '/',
      method: 'GET',
      ip: '203.0.113.10',
      ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/128.0',
      https: true,
    },
    {
      id: 'googlebot',
      zh: 'Googlebot',
      en: 'Googlebot',
      uri: '/',
      method: 'GET',
      ip: '66.249.66.1',
      ua: 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
      https: true,
    },
    {
      id: 'spoof-gptbot',
      zh: '伪造 GPTBot',
      en: 'Spoofed GPTBot',
      uri: '/pricing',
      method: 'GET',
      ip: '198.51.100.88',
      ua: 'Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.2; +https://openai.com/gptbot)',
      https: true,
    },
    {
      id: 'wp-brute',
      zh: 'wp-login 爆破 POST',
      en: 'wp-login POST',
      uri: '/wp-login.php',
      method: 'POST',
      ip: '198.51.100.42',
      ua: 'python-requests/2.31.0',
      https: true,
    },
  ];

  let isZh = $derived(appState.locale === 'zh');
  let canDiagRead = $derived(appState.hasScope('diag:read'));
  let activeTab = $state<'workbench' | 'diagnostics'>('workbench');

  // Workbench state
  let files = $state.raw<HtaccessFileItem[]>([]);
  let selectedSite = $state('');
  let relPath = $state('.htaccess');
  let loadedSite = $state('');
  let loadedRelPath = $state('');
  let loadedETag = $state('');
  let loadedOk = $state(false);
  let content = $state('');
  let originalContent = $state('');
  let fileExists = $state(true);
  let loading = $state(false);
  let saving = $state(false);
  let auditing = $state(false);
  let explaining = $state(false);
  let highlightedLine = $state<number | null>(null);
  let highlightTimer: ReturnType<typeof setTimeout> | null = null;
  let drawerOpen = $state(true);

  // Snippets
  let snippets = $state.raw<DirectiveSnippet[]>([]);
  let snippetCat = $state('all');
  let snippetQuery = $state('');

  // Audit & Explain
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

  let editorEl: HTMLTextAreaElement | undefined = $state();
  let gutterEl: HTMLDivElement | undefined = $state();

  // Diagnostics Tab state
  let inspectUrl = $state('https://example.com/api/users?id=123');
  let inspectMethod = $state('GET');
  let inspectLiveProbe = $state(true);
  let inspectRunExplain = $state(false);
  let inspecting = $state(false);
  let inspectErr = $state('');
  let inspectResult = $state.raw<InspectResult | null>(null);

  let sseUrl = $state('http://127.0.0.1:18080/sse');
  let sseTimeout = $state(5);
  let sseBusy = $state(false);
  let sseErr = $state('');
  let sseResult = $state.raw<SSETestResult | null>(null);

  let wsUrl = $state('ws://127.0.0.1:18080/ws');
  let wsBusy = $state(false);
  let wsErr = $state('');
  let wsResult = $state.raw<WSTestResult | null>(null);

  let routePath = $state('/api/users?id=123');
  let routePrefix = $state('/api');
  let routeStrip = $state(true);
  let routeUpstream = $state('http://127.0.0.1:3000');
  let routeBusy = $state(false);
  let routeErr = $state('');
  let routeResult = $state.raw<RoutePreview | null>(null);

  let dirty = $derived(content !== originalContent);
  let pathMatchesLoaded = $derived(
    loadedOk && selectedSite === loadedSite && relPath.trim() === loadedRelPath,
  );
  let lineCount = $derived(Math.max(1, content.split('\n').length));
  let filteredSnippets = $derived.by(() => {
    const q = snippetQuery.trim().toLowerCase();
    return snippets.filter((sn) => {
      if (snippetCat !== 'all' && sn.category !== snippetCat) return false;
      if (!q) return true;
      return (
        sn.title_zh.toLowerCase().includes(q) ||
        sn.title_en.toLowerCase().includes(q) ||
        sn.desc_zh.toLowerCase().includes(q) ||
        sn.desc_en.toLowerCase().includes(q) ||
        sn.code.toLowerCase().includes(q) ||
        (sn.tags ?? []).some((t) => t.toLowerCase().includes(q))
      );
    });
  });

  let maxSseTime = $derived.by(() => {
    const times = sseResult?.event_times_ms ?? [];
    if (times.length === 0) return 1;
    return Math.max(1, ...times);
  });

  let loadSeq = 0;

  async function loadSnippets() {
    if (!canDiagRead) return;
    try {
      const res = await api.htaccessSnippets();
      snippets = res.snippets ?? [];
    } catch {
      snippets = [];
    }
  }

  async function loadListAndFile(preferredSite?: string) {
    if (!canDiagRead) return;
    const seq = ++loadSeq;
    loading = true;
    try {
      const res = await api.htaccessList();
      if (seq !== loadSeq) return;
      files = res.files ?? [];
      if (preferredSite && files.some((f) => f.site === preferredSite)) {
        selectedSite = preferredSite;
        const match = files.find((f) => f.site === preferredSite);
        relPath = match?.rel_path || '.htaccess';
      } else if (files.length > 0 && !files.some((f) => f.site === selectedSite)) {
        selectedSite = files[0].site;
        relPath = files[0].rel_path || '.htaccess';
      }
      if (selectedSite && expHost === 'localhost') {
        expHost = selectedSite;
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
    if (!canDiagRead) return;
    const seq = ++loadSeq;
    const cleanPath = path.trim() || '.htaccess';
    relPath = cleanPath;
    loading = true;
    loadedOk = false;
    loadedETag = '';
    loadedSite = '';
    loadedRelPath = '';
    auditReport = null;
    auditError = '';
    explainReport = null;
    explainError = '';
    highlightedLine = null;
    try {
      const res = await api.htaccessGet(site, cleanPath);
      if (seq !== loadSeq) return;
      content = res.content ?? '';
      originalContent = content;
      loadedSite = site;
      loadedRelPath = cleanPath;
      loadedETag = res.etag ?? '';
      loadedOk = true;
      fileExists = res.exists;
    } catch (err) {
      if (seq !== loadSeq) return;
      content = '';
      originalContent = '';
      loadedSite = '';
      loadedRelPath = '';
      loadedETag = '';
      loadedOk = false;
      fileExists = false;
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      if (seq === loadSeq) {
        loading = false;
      }
    }
  }

  let initialized = false;
  $effect(() => {
    const deepSite = appState.selectedSiteForHtaccess;
    if (!canDiagRead) {
      if (deepSite) {
        untrack(() => {
          appState.selectedSiteForHtaccess = null;
        });
      }
      return;
    }
    if (deepSite) {
      untrack(() => {
        appState.selectedSiteForHtaccess = null;
        activeTab = 'workbench';
        if (!initialized) {
          initialized = true;
          void loadSnippets();
        }
        void loadListAndFile(deepSite);
      });
    } else if (!initialized) {
      initialized = true;
      untrack(() => {
        void loadSnippets();
        void loadListAndFile();
      });
    }
  });

  $effect(() => {
    return () => {
      if (highlightTimer) clearTimeout(highlightTimer);
    };
  });

  async function handleSave() {
    if (saving || loading || !loadedOk || selectedSite !== loadedSite || relPath.trim() !== loadedRelPath) {
      return;
    }
    saving = true;
    const submittedSite = loadedSite;
    const submittedPath = loadedRelPath;
    const submittedContent = content;
    const submittedETag = loadedETag;
    try {
      const res = await api.htaccessPut(
        submittedSite,
        submittedPath,
        submittedContent,
        submittedETag || undefined,
      );
      if (loadedSite === submittedSite && loadedRelPath === submittedPath) {
        originalContent = submittedContent;
        loadedETag = res.etag ?? '';
        fileExists = true;
      }
      if (res.epoch_bumped) {
        appState.updateEpoch(res.policy_epoch, true);
        appState.toast(
          'ok',
          `${appState.t.htaccess.savedEpoch} ${appState.t.common.epochUpdated} #${res.policy_epoch}`,
        );
      } else if (res.epoch_warning) {
        appState.toast('warn', `${appState.t.htaccess.savedEpoch} (${res.epoch_warning})`);
      } else {
        appState.toast('ok', appState.t.htaccess.savedEpoch);
      }
    } catch (err) {
      const msg =
        err instanceof ApiError && err.status === 409
          ? appState.t.common.conflictHint
          : err instanceof ApiError
            ? err.message
            : String(err);
      appState.toast('err', msg);
    } finally {
      saving = false;
    }
  }

  async function runAudit() {
    if (!canDiagRead) return;
    auditing = true;
    auditError = '';
    try {
      auditReport = await api.htaccessAudit(selectedSite, relPath.trim() || '.htaccess', content);
    } catch (err) {
      auditReport = null;
      auditError = err instanceof ApiError ? err.message : String(err);
    } finally {
      auditing = false;
    }
  }

  async function runExplain(e?: SubmitEvent) {
    if (e) e.preventDefault();
    if (!canDiagRead) return;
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

  function applyExplainPreset(p: (typeof EXPLAIN_PRESETS)[number]) {
    expUri = p.uri;
    expMethod = p.method;
    expIp = p.ip;
    expUa = p.ua;
    expHttps = p.https;
    if (selectedSite) expHost = selectedSite;
  }

  function insertSnippet(sn: DirectiveSnippet) {
    const trimmedEnd = content.length === 0 ? '' : content.endsWith('\n') ? content + '\n' : content + '\n\n';
    content = trimmedEnd + sn.code.trimEnd() + '\n';
    appState.toast('ok', isZh ? `已插入「${sn.title_zh}」` : `Inserted "${sn.title_en}"`);
    editorEl?.focus();
  }

  function jumpToLine(line: number) {
    if (line <= 0) return;
    highlightedLine = line;
    if (highlightTimer) clearTimeout(highlightTimer);
    highlightTimer = setTimeout(() => {
      highlightedLine = null;
    }, 3200);
    if (!editorEl) return;
    const lines = content.split('\n');
    const clamped = Math.min(lines.length, Math.max(1, line));
    let charPos = 0;
    for (let i = 0; i < clamped - 1; i++) {
      charPos += lines[i].length + 1;
    }
    const computedLineHeight = Number.parseFloat(getComputedStyle(editorEl).lineHeight);
    const lineHeight =
      Number.isFinite(computedLineHeight) && computedLineHeight > 0 ? computedLineHeight : 20.625;
    const targetScroll = Math.max(0, (clamped - 4) * lineHeight);
    editorEl.focus();
    editorEl.setSelectionRange(charPos, charPos + (lines[clamped - 1]?.length ?? 0));
    editorEl.scrollTop = targetScroll;
    if (gutterEl) gutterEl.scrollTop = targetScroll;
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

  async function runInspect(e: SubmitEvent) {
    e.preventDefault();
    if (!appState.isAdmin) return;
    inspecting = true;
    inspectErr = '';
    inspectResult = null;
    try {
      inspectResult = await api.diagInspect({
        url: inspectUrl.trim(),
        method: inspectMethod,
        live_probe: inspectLiveProbe,
        run_explain: inspectRunExplain,
        site: selectedSite || undefined,
      });
    } catch (err) {
      inspectErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      inspecting = false;
    }
  }

  async function runSSETest(e: SubmitEvent) {
    e.preventDefault();
    if (!appState.isAdmin) return;
    sseBusy = true;
    sseErr = '';
    sseResult = null;
    try {
      sseResult = await api.diagSSE(sseUrl.trim(), Math.min(20, Math.max(1, Number(sseTimeout) || 5)));
    } catch (err) {
      sseErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      sseBusy = false;
    }
  }

  async function runWSTest(e: SubmitEvent) {
    e.preventDefault();
    if (!appState.isAdmin) return;
    wsBusy = true;
    wsErr = '';
    wsResult = null;
    try {
      wsResult = await api.diagWS(wsUrl.trim());
    } catch (err) {
      wsErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      wsBusy = false;
    }
  }

  async function runRoutePreview(e?: SubmitEvent) {
    if (e) e.preventDefault();
    if (!appState.isAdmin) return;
    routeBusy = true;
    routeErr = '';
    try {
      routeResult = await api.diagRoutePreview({
        request_path: routePath.trim() || '/',
        prefix: routePrefix.trim() || '/',
        strip_prefix: routeStrip,
        upstream: routeUpstream.trim(),
      });
    } catch (err) {
      routeResult = null;
      routeErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      routeBusy = false;
    }
  }

  function statusTone(code: number): string {
    if (code >= 500) return 'err';
    if (code >= 400) return 'warn';
    if (code >= 300) return 'neutral';
    return 'ok';
  }
</script>

<div class="pg-page">
  <header class="pg-header">
    <div>
      <h1 class="pg-title">{appState.t.htaccess.title}</h1>
      <p class="pg-subtitle">{appState.t.htaccess.subtitle}</p>
    </div>
    <div class="pg-actions">
      <div class="pg-tabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'workbench'}
          class={['pg-tab', { active: activeTab === 'workbench' }]}
          onclick={() => (activeTab = 'workbench')}
        >
          <Icon name="code" size={14} />
          {isZh ? '135 指令工作台' : '135-Directive Workbench'}
        </button>
        {#if appState.isAdmin}
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'diagnostics'}
            class={['pg-tab', { active: activeTab === 'diagnostics' }]}
            onclick={() => (activeTab = 'diagnostics')}
          >
            <Icon name="activity" size={14} />
            {isZh ? 'Request Inspector 与流式诊断' : 'Request Inspector & Streaming'}
          </button>
        {/if}
      </div>
    </div>
  </header>

  {#if !canDiagRead}
    <div class="pg-surface stack" style="gap:8px;max-width:520px">
      <h2 class="pg-section-title">
        <Icon name="lock" size={16} />
        {appState.t.roles.accessDeniedTitle}
      </h2>
      <p class="dim" style="margin:0">{appState.t.roles.accessDeniedDesc}</p>
    </div>
  {:else if activeTab === 'workbench' || !appState.isAdmin}
    <!-- Workbench Toolbar -->
    <section class="pg-surface wb-bar">
      <div class="wb-bar-left">
        <div class="wb-field">
          <label class="pg-field-label" for="ht-site-select">{appState.t.htaccess.selectSite}</label>
          <select
            id="ht-site-select"
            class="pg-select mono"
            bind:value={selectedSite}
            onchange={() => void loadFile(selectedSite, relPath)}
          >
            {#each files as f (f.site)}
              <option value={f.site}>{f.site} ({f.exists ? '.htaccess' : 'new'})</option>
            {/each}
            <option value="">{appState.t.htaccess.rootOption}</option>
          </select>
        </div>

        <div class="wb-field wb-path">
          <label class="pg-field-label" for="ht-rel-path">{isZh ? '相对路径' : 'Relative Path'}</label>
          <div class="path-inline">
            <input
              id="ht-rel-path"
              class="pg-input mono"
              type="text"
              bind:value={relPath}
              placeholder=".htaccess"
              onkeydown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  void loadFile(selectedSite, relPath);
                }
              }}
            />
            <button
              type="button"
              class="pg-btn subtle sm"
              onclick={() => void loadFile(selectedSite, relPath)}
            >
              {isZh ? '打开' : 'Load'}
            </button>
          </div>
        </div>

        <div class="wb-status">
          {#if dirty}
            <span class="pg-badge warn">{isZh ? '未保存修改' : 'Unsaved'}</span>
          {:else if !fileExists}
            <span class="pg-badge neutral">{appState.t.htaccess.fileMissing}</span>
          {:else}
            <span class="pg-badge ok">{isZh ? '已保存' : 'Saved'}</span>
          {/if}
        </div>
      </div>

      <div class="wb-bar-right">
        <button
          type="button"
          class="pg-btn subtle sm"
          onclick={() => (drawerOpen = !drawerOpen)}
        >
          <Icon name="layers" size={13} />
          {drawerOpen
            ? isZh
              ? '隐藏模板库'
              : 'Hide Library'
            : isZh
              ? '显示模板库'
              : 'Show Library'}
        </button>
        {#if canDiagRead}
          <button
            type="button"
            class="pg-btn subtle sm"
            disabled={auditing || loading}
            onclick={() => void runAudit()}
          >
            <Icon name="search" size={13} />
            {auditing ? appState.t.htaccess.auditing : isZh ? '静态审计 (Audit)' : 'Static Audit'}
          </button>
        {/if}
        <button
          type="button"
          class="pg-btn primary sm"
          disabled={saving || loading || !pathMatchesLoaded || !appState.hasScope('proxy:write')}
          title={!appState.hasScope('proxy:write') ? appState.t.roles.viewerReadOnly : undefined}
          onclick={() => void handleSave()}
        >
          <Icon name="check" size={13} />
          {saving ? appState.t.common.saving : isZh ? '保存并刷新 Epoch' : 'Save & Bump Epoch'}
        </button>
      </div>
    </section>

    {#if !loading && !pathMatchesLoaded}
      <div class="pg-alert warn" style="margin-bottom:14px">
        <Icon name="warn" size={15} />
        <span>
          {loadedOk
            ? isZh
              ? '站点或相对路径已变更，请先点击「打开」加载目标文件后再保存。'
              : 'Site or relative path changed. Click Load to open the target file before saving.'
            : isZh
              ? '当前尚未成功加载目标文件，请先点击「打开」加载后再保存。'
              : 'No file loaded yet. Click Load to open the target file before saving.'}
        </span>
      </div>
    {/if}

    <!-- 2-pane Editor + Snippet Drawer -->
    <div class={['wb-grid', { collapsed: !drawerOpen }]}>
      {#if drawerOpen}
        <aside class="pg-surface snippet-drawer" aria-label={isZh ? '135 指令与场景模板库' : 'Snippet library'}>
          <div class="drawer-head">
            <h2 class="pg-section-title">
              <Icon name="file-code" size={15} />
              {isZh ? '135 指令与模板' : 'Directive Snippets'}
            </h2>
            <span class="pg-badge neutral tabular">{filteredSnippets.length}</span>
          </div>

          <input
            type="text"
            class="pg-input mono"
            aria-label={isZh ? '搜索指令模板' : 'Search snippets'}
            placeholder={isZh ? '搜索 Rewrite / ALTCHA / php…' : 'Search Rewrite / ALTCHA…'}
            bind:value={snippetQuery}
          />

          <div class="chip-wrap">
            {#each SNIPPET_CATEGORIES as cat (cat.id)}
              <button
                type="button"
                class={['pg-chip', 'sm-chip', { active: snippetCat === cat.id }]}
                aria-pressed={snippetCat === cat.id}
                onclick={() => (snippetCat = cat.id)}
              >
                {isZh ? cat.zh : cat.en}
              </button>
            {/each}
          </div>

          <div class="snippet-list">
            {#if filteredSnippets.length === 0}
              <div class="dim" style="font-size:12.5px;padding:12px 0;text-align:center">
                {appState.t.common.filterEmpty}
              </div>
            {:else}
              {#each filteredSnippets as sn (sn.id)}
                <div class="snippet-item">
                  <div class="snippet-top">
                    <div class="snippet-title">{isZh ? sn.title_zh : sn.title_en}</div>
                    <button
                      type="button"
                      class="pg-btn subtle sm"
                      onclick={() => insertSnippet(sn)}
                    >
                      <Icon name="plus" size={12} />
                      {isZh ? '插入' : 'Insert'}
                    </button>
                  </div>
                  <p class="snippet-desc">{isZh ? sn.desc_zh : sn.desc_en}</p>
                  <pre class="snippet-preview mono">{sn.code.trim()}</pre>
                </div>
              {/each}
            {/if}
          </div>
        </aside>
      {/if}

      <div class="wb-main">
        <div class="pg-editor">
          <div class="editor-head mono">
            <span>{selectedSite || 'sites_root'} / {relPath || '.htaccess'}</span>
            <span class="dim">{lineCount} {isZh ? '行' : 'lines'} · Ctrl/Cmd+S</span>
          </div>
          <div class="editor-shell">
            <div class="editor-gutter mono tabular" bind:this={gutterEl} aria-hidden="true">
              {#each Array.from({ length: lineCount }, (_, i) => i + 1) as ln (ln)}
                <div class={['gutter-line', { hit: highlightedLine === ln }]}>{ln}</div>
              {/each}
            </div>
            <textarea
              bind:this={editorEl}
              class="editor-area mono"
              spellcheck="false"
              aria-label=".htaccess editor"
              bind:value={content}
              onscroll={handleEditorScroll}
              onkeydown={handleEditorKeydown}
            ></textarea>
          </div>
        </div>

        <!-- Audit Results -->
        <section class="pg-section">
          <div class="pg-section-head">
            <h2 class="pg-section-title">
              <Icon name="shield" size={15} />
              {appState.t.htaccess.auditTitle}
            </h2>
            {#if auditReport}
              <span class="pg-section-meta">
                {isZh ? '点击行号徽章可跳转至编辑器对应行' : 'Click line badges to jump in editor'}
              </span>
            {/if}
          </div>
          {#if auditError}
            <div class="pg-alert warn">
              <Icon name="warn" size={15} />
              <span class="mono">{auditError}</span>
            </div>
          {:else if auditReport}
            <AuditPanel report={auditReport} onSelectLine={jumpToLine} />
          {:else}
            <div class="pg-surface dim" style="font-size:13px">
              {appState.t.htaccess.auditEmpty}
            </div>
          {/if}
        </section>

        <!-- Explain Simulator -->
        <section class="pg-section">
          <div class="pg-section-head">
            <h2 class="pg-section-title">
              <Icon name="play" size={15} />
              {isZh ? '场景化 Explain 请求模拟器' : 'Scenario-Based Explain Simulator'}
            </h2>
            <div class="chip-wrap">
              {#each EXPLAIN_PRESETS as p (p.id)}
                <button
                  type="button"
                  class="pg-chip sm-chip"
                  onclick={() => applyExplainPreset(p)}
                >
                  {isZh ? p.zh : p.en}
                </button>
              {/each}
            </div>
          </div>

          {#if dirty}
            <div class="pg-alert info">
              <Icon name="info" size={15} />
              <span>{appState.t.htaccess.explainDirtyHint}</span>
            </div>
          {/if}

          <form class="pg-surface explain-form" onsubmit={runExplain}>
            <div class="grid-3">
              <div class="pg-field">
                <label class="pg-field-label" for="exp-uri">{appState.t.htaccess.explainUri}</label>
                <input id="exp-uri" class="pg-input mono" type="text" bind:value={expUri} />
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="exp-method">{appState.t.htaccess.explainMethod}</label>
                <select id="exp-method" class="pg-select mono" bind:value={expMethod}>
                  <option value="GET">GET</option>
                  <option value="POST">POST</option>
                  <option value="HEAD">HEAD</option>
                  <option value="PUT">PUT</option>
                  <option value="DELETE">DELETE</option>
                </select>
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="exp-ip">{appState.t.htaccess.explainIp}</label>
                <input id="exp-ip" class="pg-input mono" type="text" bind:value={expIp} />
              </div>
            </div>
            <div class="grid-3">
              <div class="pg-field">
                <label class="pg-field-label" for="exp-host">{appState.t.htaccess.explainHost}</label>
                <input id="exp-host" class="pg-input mono" type="text" bind:value={expHost} />
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="exp-ua">{appState.t.htaccess.explainUa}</label>
                <input id="exp-ua" class="pg-input mono" type="text" bind:value={expUa} />
              </div>
              <div class="explain-submit-row">
                <label class="pg-switch">
                  <input type="checkbox" bind:checked={expHttps} />
                  <span class="pg-switch-track"></span>
                  <span class="mono" style="font-size:12.5px">HTTPS</span>
                </label>
                <button type="submit" class="pg-btn primary" disabled={explaining || !canDiagRead}>
                  <Icon name="zap" size={14} />
                  {explaining ? appState.t.htaccess.explaining : isZh ? '模拟评估' : 'Simulate'}
                </button>
              </div>
            </div>
          </form>

          {#if explainError}
            <div class="pg-alert warn">
              <Icon name="warn" size={15} />
              <span class="mono">{explainError}</span>
            </div>
          {:else if !explainReport}
            <div class="dim" style="font-size:13px">{appState.t.htaccess.explainEmpty}</div>
          {:else}
            <div class="stack">
              {#if explainReport.verdict}
                <div class="pg-surface verdict-bar">
                  <span class="muted">{appState.t.htaccess.verdict}</span>
                  <span class={['pg-badge mono tabular', statusTone(explainReport.verdict.status)]}>
                    HTTP {explainReport.verdict.status}
                  </span>
                  <code class="mono">
                    {explainReport.verdict.uri}{explainReport.verdict.query_string ? `?${explainReport.verdict.query_string}` : ''}
                  </code>
                  {#if explainReport.verdict.rewritten}
                    <span class="pg-badge accent">{appState.t.htaccess.rewritten}</span>
                  {/if}
                  {#if explainReport.verdict.location}
                    <span class="mono dim">→ {explainReport.verdict.location}</span>
                  {/if}
                  {#if explainReport.fidelity}
                    <span class="pg-badge neutral mono" style="margin-left:auto">{explainReport.fidelity}</span>
                  {/if}
                </div>
              {/if}

              {#if explainReport.parity_divergences && explainReport.parity_divergences.length > 0}
                <div class="pg-surface parity-card">
                  <div class="parity-head">
                    <div class="parity-title-row">
                      <Icon name="warn" size={15} />
                      <strong>{appState.t.htaccess.parityTitle}</strong>
                      <span class="pg-badge warn mono tabular">{explainReport.parity_divergences.length}</span>
                    </div>
                    <span class="dim" style="font-size:12px">{appState.t.htaccess.paritySubtitle}</span>
                  </div>
                  <div class="parity-list">
                    {#each explainReport.parity_divergences as div, idx (`${div.case}:${idx}`)}
                      <div class="parity-item">
                        <span class="pg-badge warn mono parity-case-badge">[{div.case}]</span>
                        <div class="parity-compare">
                          <div class="parity-col">
                            <span class="parity-label">{appState.t.htaccess.parityApache}</span>
                            <span class="mono parity-val">{div.apache_equivalent}</span>
                          </div>
                          <div class="parity-col">
                            <span class="parity-label">{appState.t.htaccess.parityLitehttpd}</span>
                            <span class="mono parity-val">{div.note}</span>
                          </div>
                        </div>
                      </div>
                    {/each}
                  </div>
                </div>
              {/if}

              {#if explainReport.stages && explainReport.stages.length > 0}
                <div class="pg-surface">
                  <div class="subhead">{appState.t.htaccess.traceStages}</div>
                  <div class="pg-table-wrap">
                    <table class="pg-table">
                      <thead>
                        <tr>
                          <th>Stage</th>
                          <th>Line</th>
                          <th>Directive</th>
                          <th>Outcome</th>
                          <th>Detail</th>
                        </tr>
                      </thead>
                      <tbody>
                        {#each explainReport.stages as st, i (`${st.stage}:${st.line}:${i}`)}
                          <tr>
                            <td class="mono">{st.stage}</td>
                            <td class="mono tabular dim">
                              {#if st.line > 0}
                                <button
                                  type="button"
                                  class="mini-line mono"
                                  onclick={() => jumpToLine(st.line)}
                                >
                                  L{st.line}
                                </button>
                              {:else}
                                —
                              {/if}
                            </td>
                            <td class="mono">{st.directive}</td>
                            <td><span class="pg-badge neutral mono">{st.outcome}</span></td>
                            <td class="mono" style="font-size:12px;overflow-wrap:anywhere">
                              <div>{st.detail}</div>
                              {#if st.parity}
                                <div class="stage-parity">
                                  <span class="pg-badge warn mono parity-case-badge">[{st.parity.case}]</span>
                                  <span class="stage-parity-text">
                                    <strong>{appState.t.htaccess.parityApache}:</strong> {st.parity.apache_equivalent}
                                    <span class="dim">|</span>
                                    <strong>{appState.t.htaccess.parityLitehttpd}:</strong> {st.parity.note}
                                  </span>
                                </div>
                              {/if}
                            </td>
                          </tr>
                        {/each}
                      </tbody>
                    </table>
                  </div>
                </div>
              {/if}

              {#if explainReport.walked && explainReport.walked.length > 0}
                <div class="pg-surface">
                  <div class="subhead">{appState.t.htaccess.walkedFiles}</div>
                  <div class="pg-table-wrap">
                    <table class="pg-table">
                      <thead>
                        <tr><th>Path</th><th>Exists</th><th>Directives</th><th>Signature</th><th>Errors</th></tr>
                      </thead>
                      <tbody>
                        {#each explainReport.walked as w (w.path)}
                          <tr>
                            <td class="mono">{w.path}</td>
                            <td>
                              <span class={['pg-badge', w.exists ? 'ok' : 'neutral']}>
                                {w.exists ? appState.t.common.yes : appState.t.common.no}
                              </span>
                            </td>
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

              <div class="grid-3">
                {#if explainReport.response_headers && explainReport.response_headers.length > 0}
                  <div class="pg-surface kv-card">
                    <div class="subhead">{appState.t.htaccess.respHeaders}</div>
                    {#each explainReport.response_headers as h (`${h.name}:${h.value}`)}
                      <div class="mono kv-line">{h.name}: {h.value}</div>
                    {/each}
                  </div>
                {/if}
                {#if explainReport.env && explainReport.env.length > 0}
                  <div class="pg-surface kv-card">
                    <div class="subhead">{appState.t.htaccess.envVars}</div>
                    {#each explainReport.env as ev (`${ev.name}:${ev.value}`)}
                      <div class="mono kv-line">{ev.name}={ev.value}</div>
                    {/each}
                  </div>
                {/if}
                {#if explainReport.verified_bot?.active}
                  <div class="pg-surface kv-card">
                    <div class="subhead">{appState.t.htaccess.botInfo}</div>
                    <div class="mono kv-line">bot_id={explainReport.verified_bot.bot_id || '—'}</div>
                    <div class="mono kv-line">score={explainReport.verified_bot.bot_score ?? 0}</div>
                    <div class="mono kv-line">result={explainReport.verified_bot.result || '—'}</div>
                  </div>
                {/if}
              </div>
            </div>
          {/if}
        </section>
      </div>
    </div>
  {:else}
    <!-- Tab 2: Request Inspector & Streaming / WebSocket Diagnostics -->
    <div class="diag-stack">
      <!-- Sub-panel A: Request Inspector -->
      <section class="pg-surface diag-panel">
        <div>
          <h2 class="pg-section-title">
            <Icon name="search" size={16} />
            {isZh ? 'A. Request Inspector 请求全链路追踪' : 'A. Request Inspector Pipeline'}
          </h2>
          <p class="panel-lead">
            {isZh
              ? '输入完整 URL，追踪 Listener → VHost → TLS → Context → 上游处理器匹配链路，并可选实时探测上游延迟。'
              : 'Trace Listener → VHost → TLS → Context → Upstream resolution for any URL, with optional live probe.'}
          </p>
        </div>

        <form class="diag-form" onsubmit={runInspect}>
          <div class="pg-field" style="flex:3;min-width:240px">
            <label class="pg-field-label" for="ins-url">{isZh ? '完整请求 URL' : 'Full Request URL'}</label>
            <input
              id="ins-url"
              class="pg-input mono"
              type="text"
              bind:value={inspectUrl}
              placeholder="https://shop.example.com/api/users?id=123"
              required
            />
          </div>
          <div class="pg-field" style="width:110px">
            <label class="pg-field-label" for="ins-method">Method</label>
            <select id="ins-method" class="pg-select mono" bind:value={inspectMethod}>
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="HEAD">HEAD</option>
              <option value="PUT">PUT</option>
              <option value="DELETE">DELETE</option>
            </select>
          </div>
          <button type="submit" class="pg-btn primary" style="align-self:flex-end;min-height:36px" disabled={inspecting}>
            <Icon name="play" size={14} />
            {inspecting ? (isZh ? '检查中…' : 'Inspecting…') : appState.t.diag.inspectBtn}
          </button>
        </form>

        <div class="chip-wrap">
          <label class="pg-switch">
            <input type="checkbox" bind:checked={inspectLiveProbe} />
            <span class="pg-switch-track"></span>
            <span class="switch-label">{isZh ? '同步执行实时 HTTP 探测' : 'Run live HTTP probe'}</span>
          </label>
          <label class="pg-switch">
            <input type="checkbox" bind:checked={inspectRunExplain} />
            <span class="pg-switch-track"></span>
            <span class="switch-label">{isZh ? '同步运行 .htaccess Explain' : 'Include .htaccess Explain'}</span>
          </label>
        </div>

        {#if inspectErr}
          <div class="pg-alert err">
            <Icon name="error" size={15} />
            <span class="mono">{inspectErr}</span>
          </div>
        {/if}

        {#if inspectResult}
          <div class="pipeline-grid">
            <div class="pipe-step">
              <span class="pipe-num mono">1</span>
              <div class="pipe-body">
                <strong>Listener {isZh ? '匹配' : 'Match'}</strong>
                {#if inspectResult.matched_listener}
                  <div class="mono pipe-val">{inspectResult.matched_listener.name} ({inspectResult.matched_listener.address})</div>
                  <div class="dim pipe-sub">TLS={inspectResult.matched_listener.secure === '1' ? 'On' : 'Off'}</div>
                {:else}
                  <div class="dim pipe-sub">{isZh ? '未匹配监听器' : 'No listener matched'}</div>
                {/if}
              </div>
            </div>

            <div class="pipe-step">
              <span class="pipe-num mono">2</span>
              <div class="pipe-body">
                <strong>VHost {isZh ? '匹配' : 'Match'}</strong>
                <div class="mono pipe-val">{inspectResult.matched_vhost || '—'}</div>
                <div class="dim pipe-sub">{inspectResult.host} {inspectResult.path}</div>
              </div>
            </div>

            <div class="pipe-step">
              <span class="pipe-num mono">3</span>
              <div class="pipe-body">
                <strong>TLS {isZh ? '证书状态' : 'Certificate'}</strong>
                {#if inspectResult.tls_status}
                  <span class={['pg-badge', inspectResult.tls_status.ssl_enabled ? 'ok' : 'neutral']}>
                    {inspectResult.tls_status.ssl_enabled
                      ? isZh
                        ? `HTTPS 已启用 (${inspectResult.tls_status.ssl_days_left ?? '—'}天)`
                        : `HTTPS (${inspectResult.tls_status.ssl_days_left ?? '—'}d left)`
                      : isZh
                        ? '仅 HTTP'
                        : 'HTTP only'}
                  </span>
                {:else}
                  <div class="dim pipe-sub">—</div>
                {/if}
              </div>
            </div>

            <div class="pipe-step">
              <span class="pipe-num mono">4</span>
              <div class="pipe-body">
                <strong>Context / {isZh ? '路由' : 'Route'}</strong>
                {#if inspectResult.matched_context}
                  <div class="mono pipe-val">{inspectResult.matched_context.uri} ({inspectResult.matched_context.type})</div>
                  <div class="dim pipe-sub">{inspectResult.matched_context.handler || inspectResult.matched_context.location || '—'}</div>
                {:else}
                  <div class="dim pipe-sub">{isZh ? '默认文档根目录处理' : 'Default docroot'}</div>
                {/if}
              </div>
            </div>

            <div class="pipe-step">
              <span class="pipe-num mono">5</span>
              <div class="pipe-body">
                <strong>{isZh ? '上游目标' : 'Upstream'}</strong>
                {#if inspectResult.matched_upstream}
                  <div class="mono pipe-val">{inspectResult.matched_upstream.name}</div>
                  <div class="dim pipe-sub mono">{inspectResult.matched_upstream.address}</div>
                {:else if inspectResult.route_preview?.upstream_url}
                  <div class="mono pipe-val">{inspectResult.route_preview.upstream_url}</div>
                {:else}
                  <div class="dim pipe-sub">{isZh ? '静态/本地文件' : 'Local / static'}</div>
                {/if}
              </div>
            </div>

            <div class="pipe-step">
              <span class="pipe-num mono">6</span>
              <div class="pipe-body">
                <strong>{isZh ? '实时探测' : 'Live Probe'}</strong>
                {#if inspectResult.live_probe}
                  <div class="pipe-badges">
                    <span class={['pg-badge', inspectResult.live_probe.reachable ? 'ok' : 'err']}>
                      {inspectResult.live_probe.reachable ? appState.t.diag.reachable : appState.t.diag.unreachable}
                    </span>
                    <span class="pg-badge neutral mono tabular">{inspectResult.live_probe.dial_ms}ms</span>
                    {#if inspectResult.live_probe.status_code}
                      <span class={['pg-badge mono tabular', statusTone(inspectResult.live_probe.status_code)]}>
                        HTTP {inspectResult.live_probe.status_code}
                      </span>
                    {/if}
                  </div>
                  <div class="diag-copy">
                    {isZh ? inspectResult.live_probe.diagnosis_zh : inspectResult.live_probe.diagnosis_en}
                  </div>
                {:else}
                  <div class="dim pipe-sub">{isZh ? '未执行实时探测' : 'Skipped'}</div>
                {/if}
              </div>
            </div>
          </div>

          {#if inspectResult.warnings?.length}
            <div class="pg-alert warn">
              <Icon name="warn" size={15} />
              <div>
                {#each inspectResult.warnings as w, i (i)}
                  <div class="mono" style="font-size:12px">{w}</div>
                {/each}
              </div>
            </div>
          {/if}
        {/if}
      </section>

      <!-- Sub-panel B & C: AI SSE + WebSocket -->
      <div class="grid-2">
        <!-- B: AI SSE Streaming Buffering Test -->
        <section class="pg-surface diag-panel">
          <div>
            <h2 class="pg-section-title">
              <Icon name="zap" size={16} />
              {isZh ? 'B. AI SSE 流式响应缓冲测试' : 'B. AI SSE Streaming Buffer Check'}
            </h2>
            <p class="panel-lead">
              {isZh
                ? '验证 SSE / LLM Token 流是否逐块即时下发，还是被中间缓冲一次性攒包吐出。'
                : 'Verify whether SSE / LLM token chunks arrive immediately or get buffered until completion.'}
            </p>
          </div>

          <form class="diag-form" onsubmit={runSSETest}>
            <div class="pg-field" style="flex:1;min-width:180px">
              <label class="pg-field-label" for="sse-url">{isZh ? 'SSE 端点 URL' : 'SSE Endpoint URL'}</label>
              <input
                id="sse-url"
                class="pg-input mono"
                type="url"
                bind:value={sseUrl}
                placeholder="http://127.0.0.1:18080/sse"
                required
              />
            </div>
            <div class="pg-field" style="width:90px">
              <label class="pg-field-label" for="sse-to">{isZh ? '超时(s)' : 'Timeout'}</label>
              <input id="sse-to" class="pg-input mono tabular" type="number" min="1" max="20" bind:value={sseTimeout} />
            </div>
            <button type="submit" class="pg-btn primary" style="align-self:flex-end;min-height:36px" disabled={sseBusy}>
              {sseBusy ? (isZh ? '检测中…' : 'Testing…') : appState.t.diag.sseBtn}
            </button>
          </form>

          {#if sseErr}
            <div class="pg-alert err">
              <Icon name="error" size={15} />
              <span class="mono">{sseErr}</span>
            </div>
          {/if}

          {#if sseResult}
            <div class={['pg-alert', sseResult.buffered ? 'err' : 'ok']}>
              <Icon name={sseResult.buffered ? 'warn' : 'check'} size={15} />
              <div>
                <strong>
                  {sseResult.buffered
                    ? isZh
                      ? '检测到响应被集中缓冲'
                      : 'Response buffering detected'
                    : isZh
                      ? '流式透传正常，未被缓冲'
                      : 'Streaming healthy, zero buffering'}
                </strong>
                <div style="font-size:12.5px;margin-top:3px">
                  {isZh ? sseResult.diagnosis_zh : sseResult.diagnosis_en}
                </div>
              </div>
            </div>

            {#if sseResult.event_times_ms && sseResult.event_times_ms.length > 0}
              <div class="timeline">
                {#each sseResult.event_times_ms as ms, idx (`${idx}:${ms}`)}
                  <div class="timeline-row">
                    <span class="mono dim timeline-label">Event #{idx + 1}</span>
                    <div class="timeline-track">
                      <div
                        class={['timeline-bar', { bad: sseResult.buffered }]}
                        style={`width:${Math.max(4, Math.min(100, (ms / maxSseTime) * 100))}%`}
                      ></div>
                    </div>
                    <span class="mono tabular timeline-ms">{ms}ms</span>
                  </div>
                {/each}
              </div>
            {/if}
          {/if}
        </section>

        <!-- C: WebSocket 101 Handshake Check -->
        <section class="pg-surface diag-panel">
          <div>
            <h2 class="pg-section-title">
              <Icon name="traffic" size={16} />
              {isZh ? 'C. WebSocket 101 握手诊断' : 'C. WebSocket 101 Handshake'}
            </h2>
            <p class="panel-lead">
              {isZh
                ? '检测 Dial、TLS 与 Upgrade 耗时，确认服务端是否正确返回 101 Switching Protocols。'
                : 'Measure Dial, TLS, and Upgrade timing and verify HTTP 101 Switching Protocols.'}
            </p>
          </div>

          <form class="diag-form" onsubmit={runWSTest}>
            <div class="pg-field" style="flex:1;min-width:180px">
              <label class="pg-field-label" for="ws-url">WebSocket URL</label>
              <input
                id="ws-url"
                class="pg-input mono"
                type="text"
                bind:value={wsUrl}
                placeholder="ws://127.0.0.1:18080/ws"
                required
              />
            </div>
            <button type="submit" class="pg-btn primary" style="align-self:flex-end;min-height:36px" disabled={wsBusy}>
              {wsBusy ? (isZh ? '握手中…' : 'Testing…') : appState.t.diag.wsBtn}
            </button>
          </form>

          {#if wsErr}
            <div class="pg-alert err">
              <Icon name="error" size={15} />
              <span class="mono">{wsErr}</span>
            </div>
          {/if}

          {#if wsResult}
            <div class={['pg-alert', wsResult.accepted ? 'ok' : 'err']}>
              <Icon name={wsResult.accepted ? 'check' : 'error'} size={15} />
              <div>
                <strong>
                  {wsResult.accepted
                    ? '101 Switching Protocols'
                    : isZh
                      ? `握手未通过${wsResult.status_code ? ` (HTTP ${wsResult.status_code})` : ''}`
                      : `Upgrade rejected${wsResult.status_code ? ` (HTTP ${wsResult.status_code})` : ''}`}
                </strong>
                <div style="font-size:12.5px;margin-top:3px">
                  {isZh ? wsResult.diagnosis_zh : wsResult.diagnosis_en}
                </div>
              </div>
            </div>

            <div class="timing-row mono tabular">
              <div class="timing-cell">
                <span class="dim">Dial</span>
                <strong>{wsResult.dial_ms}ms</strong>
              </div>
              <div class="timing-cell">
                <span class="dim">TLS</span>
                <strong>{wsResult.tls_ms}ms</strong>
              </div>
              <div class="timing-cell">
                <span class="dim">Upgrade</span>
                <strong>{wsResult.upgrade_ms}ms</strong>
              </div>
            </div>
          {/if}
        </section>
      </div>

      <!-- Sub-panel D: Route Transform Previewer -->
      <section class="pg-surface diag-panel">
        <div>
          <h2 class="pg-section-title">
            <Icon name="proxy" size={16} />
            {isZh ? 'D. 路径转换预览器' : 'D. Route Transform Preview'}
          </h2>
          <p class="panel-lead">
            {isZh
              ? '预览开启/关闭 Strip Prefix 后的最终上游 URL，并自动提示 /api 与 /apiv2 等前缀边界风险。'
              : 'Preview final upstream URL with Strip Prefix on/off, catching /api vs /apiv2 boundary issues.'}
          </p>
        </div>

        <form class="diag-form" onsubmit={runRoutePreview}>
          <div class="pg-field" style="flex:1.4;min-width:170px">
            <label class="pg-field-label" for="rt-path">{isZh ? '请求路径' : 'Request Path'}</label>
            <input id="rt-path" class="pg-input mono" type="text" bind:value={routePath} placeholder="/api/users?id=1" />
          </div>
          <div class="pg-field" style="flex:1;min-width:120px">
            <label class="pg-field-label" for="rt-prefix">{isZh ? '路由前缀' : 'Prefix'}</label>
            <input id="rt-prefix" class="pg-input mono" type="text" bind:value={routePrefix} placeholder="/api" />
          </div>
          <div class="pg-field" style="flex:1.4;min-width:170px">
            <label class="pg-field-label" for="rt-up">{isZh ? '上游地址' : 'Upstream'}</label>
            <input id="rt-up" class="pg-input mono" type="text" bind:value={routeUpstream} placeholder="http://127.0.0.1:3000" />
          </div>
          <label class="pg-switch" style="align-self:flex-end;min-height:36px">
            <input type="checkbox" bind:checked={routeStrip} />
            <span class="pg-switch-track"></span>
            <span class="switch-label">Strip Prefix</span>
          </label>
          <button type="submit" class="pg-btn primary" style="align-self:flex-end;min-height:36px" disabled={routeBusy}>
            {routeBusy ? (isZh ? '计算中…' : 'Previewing…') : isZh ? '预览转换' : 'Preview'}
          </button>
        </form>

        {#if routeErr}
          <div class="pg-alert err">
            <Icon name="error" size={15} />
            <span class="mono">{routeErr}</span>
          </div>
        {/if}

        {#if routeResult}
          <div class="route-result">
            <span class={['pg-badge', routeResult.matched ? 'ok' : 'warn']}>
              {routeResult.matched ? (isZh ? '命中前缀' : 'Matched') : isZh ? '未命中' : 'Not matched'}
            </span>
            <code class="mono">{routeResult.request_path}</code>
            <span class="dim">→</span>
            <code class="mono route-out">{routeResult.upstream_url || routeResult.mapped_path}</code>
          </div>
          {#if routeResult.warnings?.length}
            <div class="pg-alert warn">
              <Icon name="warn" size={15} />
              <div>
                {#each routeResult.warnings as rw, i (i)}
                  <div style="font-size:12.5px">{rw}</div>
                {/each}
              </div>
            </div>
          {/if}
        {/if}
      </section>
    </div>
  {/if}
</div>

<style>
  .wb-bar {
    display: flex;
    align-items: flex-end;
    justify-content: space-between;
    gap: 14px;
    margin-bottom: 16px;
    flex-wrap: wrap;
  }

  .wb-bar-left {
    display: flex;
    align-items: flex-end;
    gap: 12px;
    flex: 1;
    min-width: 240px;
    flex-wrap: wrap;
  }

  .wb-field {
    display: flex;
    flex-direction: column;
    gap: 5px;
    min-width: 190px;
  }

  .wb-path {
    min-width: 220px;
  }

  .path-inline {
    display: flex;
    gap: 6px;
    align-items: center;
  }

  .wb-status {
    display: flex;
    align-items: center;
    min-height: 36px;
  }

  .wb-bar-right {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .wb-grid {
    display: grid;
    grid-template-columns: 296px minmax(0, 1fr);
    gap: 18px;
    align-items: start;
  }

  .wb-grid.collapsed {
    grid-template-columns: minmax(0, 1fr);
  }

  .snippet-drawer {
    display: flex;
    flex-direction: column;
    gap: 12px;
    max-height: calc(100vh - 140px);
    position: sticky;
    top: calc(var(--topbar-h) + 16px);
    overflow: hidden;
  }

  .drawer-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .chip-wrap {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .sm-chip {
    min-height: 26px;
    padding: 3px 9px;
    font-size: 12px;
  }

  .snippet-list {
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding-right: 2px;
    flex: 1;
    min-height: 180px;
  }

  .snippet-item {
    background: var(--bg);
    border-radius: var(--radius-md);
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .snippet-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .snippet-title {
    font-size: 13px;
    font-weight: 600;
    color: var(--ink);
  }

  .snippet-desc {
    margin: 0;
    font-size: 12px;
    color: var(--ink-2);
    line-height: 1.4;
  }

  .snippet-preview {
    margin: 0;
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    background: var(--code-bg);
    font-size: 11px;
    line-height: 1.45;
    max-height: 92px;
    overflow: auto;
    white-space: pre;
    color: var(--ink-2);
  }

  .wb-main {
    display: flex;
    flex-direction: column;
    gap: 16px;
    min-width: 0;
  }

  .editor-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 9px 14px;
    border-bottom: 1px solid var(--line);
    font-size: 12px;
    color: var(--ink-2);
    background: var(--surface);
    flex-wrap: wrap;
  }

  .editor-shell {
    display: flex;
    height: 390px;
    overflow: hidden;
    background: var(--code-bg);
  }

  .editor-gutter {
    width: 50px;
    padding: 14px 8px 14px 0;
    text-align: right;
    color: var(--ink-3);
    font-size: 12.5px;
    line-height: 1.65;
    border-right: 1px solid var(--line);
    overflow: hidden;
    user-select: none;
    flex-shrink: 0;
  }

  .gutter-line {
    padding-right: 2px;
    border-radius: 3px 0 0 3px;
  }

  .gutter-line.hit {
    background: var(--code-warn-bg);
    color: var(--amber-ink);
    font-weight: 700;
  }

  .editor-area {
    flex: 1;
    border: none;
    outline: none;
    resize: none;
    background: transparent;
    color: var(--ink);
    padding: 14px;
    font-size: 12.5px;
    line-height: 1.65;
    overflow: auto;
    white-space: pre;
    tab-size: 2;
    min-height: 0;
  }

  .explain-form {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .explain-submit-row {
    display: flex;
    align-items: flex-end;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .verdict-bar {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .subhead {
    font-size: 12px;
    font-weight: 600;
    color: var(--ink-3);
    text-transform: uppercase;
    letter-spacing: 0.04em;
    margin-bottom: 8px;
  }

  .mini-line {
    border: 1px solid var(--line-strong);
    background: var(--bg);
    color: var(--accent-ink);
    border-radius: 4px;
    padding: 1px 6px;
    font-size: 12px;
    font-weight: 600;
  }

  :root[data-theme='dark'] .mini-line {
    color: var(--accent);
  }

  .kv-card {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .kv-line {
    font-size: 12px;
    color: var(--ink-2);
    overflow-wrap: anywhere;
  }

  /* Diagnostics Tab */
  .diag-stack {
    display: flex;
    flex-direction: column;
    gap: 18px;
  }

  .diag-panel {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .panel-lead {
    margin: 4px 0 0;
    font-size: 13px;
    color: var(--ink-2);
    line-height: 1.45;
  }

  .diag-form {
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    align-items: flex-end;
  }

  .switch-label {
    font-size: 12.5px;
    color: var(--ink-2);
  }

  .pipeline-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 12px;
  }

  .pipe-step {
    display: flex;
    gap: 10px;
    padding: 12px;
    border-radius: var(--radius-md);
    background: var(--bg);
    min-width: 0;
  }

  .pipe-num {
    width: 22px;
    height: 22px;
    border-radius: 999px;
    background: var(--surface-2);
    color: var(--ink-2);
    font-size: 12px;
    font-weight: 650;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .pipe-body {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
    font-size: 12.5px;
  }

  .pipe-val {
    font-size: 12.5px;
    color: var(--ink);
    overflow-wrap: anywhere;
  }

  .pipe-sub {
    font-size: 12px;
    overflow-wrap: anywhere;
  }

  .pipe-badges {
    display: flex;
    gap: 5px;
    flex-wrap: wrap;
  }

  .diag-copy {
    font-size: 12px;
    color: var(--ink-2);
    line-height: 1.4;
  }

  .timeline {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg);
  }

  .timeline-row {
    display: grid;
    grid-template-columns: 74px minmax(0, 1fr) 62px;
    gap: 10px;
    align-items: center;
    font-size: 12px;
  }

  .timeline-track {
    height: 8px;
    border-radius: 999px;
    background: var(--surface-2);
    overflow: hidden;
  }

  .timeline-bar {
    height: 100%;
    border-radius: 999px;
    background: var(--accent);
  }

  .timeline-bar.bad {
    background: var(--red);
  }

  .timeline-ms {
    text-align: right;
    color: var(--ink);
  }

  .timing-row {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 10px;
  }

  .timing-cell {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg);
    font-size: 12px;
  }

  .timing-cell strong {
    font-size: 16px;
    color: var(--ink);
  }

  .route-result {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    padding: 10px 14px;
    border-radius: var(--radius-md);
    background: var(--bg);
    font-size: 13px;
    overflow-wrap: anywhere;
  }

  .route-out {
    color: var(--accent-ink);
    font-weight: 600;
  }

  :root[data-theme='dark'] .route-out {
    color: var(--accent);
  }

  .parity-card {
    border: 1px solid rgba(217, 119, 6, 0.34);
    background: var(--amber-soft);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .parity-head {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .parity-title-row {
    display: flex;
    align-items: center;
    gap: 7px;
    color: var(--amber-ink);
    font-size: 13.5px;
  }

  :root[data-theme='dark'] .parity-title-row {
    color: var(--amber);
  }

  .parity-list {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .parity-item {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 9px 11px;
    border-radius: var(--radius-sm);
    background: var(--bg);
    border: 1px solid rgba(217, 119, 6, 0.25);
  }

  .parity-case-badge {
    min-height: 20px;
    padding: 1px 7px;
    font-size: 11px;
    flex-shrink: 0;
  }

  .parity-compare {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
    flex: 1;
    min-width: 0;
  }

  .parity-col {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .parity-label {
    font-size: 11px;
    font-weight: 600;
    color: var(--ink-3);
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }

  .parity-val {
    font-size: 12px;
    color: var(--ink);
    overflow-wrap: anywhere;
  }

  .stage-parity {
    margin-top: 6px;
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    background: var(--amber-soft);
    border: 1px solid rgba(217, 119, 6, 0.24);
    display: flex;
    align-items: flex-start;
    gap: 7px;
    flex-wrap: wrap;
    font-size: 11.5px;
    color: var(--amber-ink);
  }

  :root[data-theme='dark'] .stage-parity {
    color: var(--amber);
  }

  .stage-parity-text {
    line-height: 1.45;
    overflow-wrap: anywhere;
  }

  @media (max-width: 720px) {
    .parity-item {
      flex-direction: column;
      gap: 6px;
    }

    .parity-compare {
      grid-template-columns: minmax(0, 1fr);
      width: 100%;
    }
  }

  @media (max-width: 1080px) {
    .wb-grid {
      grid-template-columns: minmax(0, 1fr);
    }

    .snippet-drawer {
      position: static;
      max-height: 360px;
    }

    .pipeline-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }

  @media (max-width: 640px) {
    .pipeline-grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
