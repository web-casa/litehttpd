<script lang="ts">
  import { api, ApiError } from '../api';
  import { appState } from '../state.svelte';
  import type {
    ExtProcessor,
    ListenerConfig,
    ListenerMapping,
    ScriptHandler,
  } from '../types';
  import FieldHint from './FieldHint.svelte';
  import Icon from './Icon.svelte';

  type TrafficTab = 'listeners' | 'extprocs' | 'handlers';

  let isZh = $derived(appState.locale === 'zh');

  let activeTab = $state<TrafficTab>('listeners');
  let loading = $state(true);
  let conflictMsg = $state('');

  let listeners = $state.raw<ListenerConfig[]>([]);
  let listenersETag = $state('');
  let extProcs = $state.raw<ExtProcessor[]>([]);
  let extProcsETag = $state('');
  let scriptHandlers = $state.raw<ScriptHandler[]>([]);
  let scriptHandlersETag = $state('');
  let vhostNames = $state<string[]>([]);

  // Listener modal
  interface MapDraft {
    id: number;
    vhost: string;
    domains: string;
  }
  let mapRowSeq = 1;
  let lisModalOpen = $state(false);
  let lisEditingName = $state<string | null>(null);
  let lisMapDrafts = $state<MapDraft[]>([]);
  let lisDraft = $state<ListenerConfig>({
    name: '',
    address: '*:80',
    secure: '0',
    maps: [],
    key_file: '',
    cert_file: '',
    cert_chain: '',
    ssl_protocol: '24',
    ciphers: '',
    enable_ecdhe: '1',
    reneg_protection: '1',
    enable_spdy: '12',
    enable_ocsp: '1',
  });
  let lisShowLegacyTls = $state(false);
  let lisSaving = $state(false);
  let lisError = $state('');

  // ExtProcessor modal
  let epModalOpen = $state(false);
  let epEditingName = $state<string | null>(null);
  let epDraft = $state<ExtProcessor>({
    name: '',
    type: 'proxy',
    address: 'http://127.0.0.1:3000',
    max_conns: '100',
    instances: '1',
    persist_conn: '0',
    backlog: '100',
    php_lsapi_children: '10',
    resp_buffer: '0',
    init_timeout: '60',
    retry_timeout: '0',
    path: '',
    workers: '',
    mem_soft_limit: '',
    mem_hard_limit: '',
    proc_soft_limit: '',
    proc_hard_limit: '',
  });
  let epEnvText = $state('');
  let epSaving = $state(false);
  let epError = $state('');

  // ScriptHandler modal
  let shModalOpen = $state(false);
  let shEditingSuffix = $state<string | null>(null);
  let shDraft = $state<ScriptHandler>({ suffix: 'php', type: 'lsapi', handler: '' });
  let shSaving = $state(false);
  let shError = $state('');

  // Delete confirmation modal
  let deleteConfirm = $state.raw<{ kind: TrafficTab; key: string; label: string } | null>(null);
  let deleting = $state(false);

  async function loadAll() {
    loading = true;
    conflictMsg = '';
    const [lRes, eRes, sRes, vRes] = await Promise.allSettled([
      api.olsListenersList(),
      api.olsExtProcessorsList(),
      api.olsScriptHandlersList(),
      api.sitesList(),
    ]);

    if (lRes.status === 'fulfilled') {
      listeners = lRes.value.listeners ?? [];
      listenersETag = lRes.value.etag ?? '';
    }
    if (eRes.status === 'fulfilled') {
      extProcs = eRes.value.ext_processors ?? [];
      extProcsETag = eRes.value.etag ?? '';
    }
    if (sRes.status === 'fulfilled') {
      scriptHandlers = sRes.value.script_handlers ?? [];
      scriptHandlersETag = sRes.value.etag ?? '';
    }
    if (vRes.status === 'fulfilled') {
      vhostNames = (vRes.value.sites ?? []).map((s) => s.name);
    }
    loading = false;
  }

  $effect(() => {
    void loadAll();
  });

  $effect(() => {
    if (appState.quickActionModal === 'listener') {
      appState.clearQuickAction();
      activeTab = 'listeners';
      openListenerCreate();
    }
  });

  /* ── Bitmask helpers ── */
  function parseMask(val: string | undefined, fallback: number): number {
    const n = Number.parseInt((val ?? '').trim(), 10);
    return Number.isNaN(n) ? fallback : n;
  }

  function formatTlsBadges(l: ListenerConfig): string[] {
    if (l.secure !== '1') return ['HTTP'];
    const badges: string[] = ['HTTPS'];
    const spdy = parseMask(l.enable_spdy, 12);
    if ((spdy & 4) !== 0) badges.push('HTTP/2');
    if ((spdy & 8) !== 0) badges.push('HTTP/3');
    const proto = parseMask(l.ssl_protocol, 24);
    const vers: string[] = [];
    if ((proto & 8) !== 0) vers.push('1.2');
    if ((proto & 16) !== 0) vers.push('1.3');
    if (vers.length > 0) badges.push(`TLS ${vers.join('+')}`);
    if ((proto & 16) !== 0 && appState.capabilities?.has_pqc) badges.push('PQC');
    return badges;
  }

  function toggleLisSslBit(bit: number) {
    const cur = parseMask(lisDraft.ssl_protocol, 24);
    const next = cur ^ bit;
    if (next <= 0) {
      appState.toast('warn', isZh ? '至少保留一个 TLS 版本。' : 'At least one TLS version is required.');
      return;
    }
    lisDraft.ssl_protocol = String(next);
  }

  function toggleLisSpdyBit(bit: number) {
    const cur = parseMask(lisDraft.enable_spdy, 12);
    lisDraft.enable_spdy = String(cur ^ bit);
  }

  /* ── Listener CRUD ── */
  function openListenerCreate() {
    lisEditingName = null;
    lisError = '';
    lisShowLegacyTls = false;
    lisMapDrafts = [];
    lisDraft = {
      name: '',
      address: '*:443',
      secure: '1',
      maps: [],
      key_file: '',
      cert_file: '',
      cert_chain: '',
      ssl_protocol: '24',
      ciphers: '',
      enable_ecdhe: '1',
      reneg_protection: '1',
      enable_spdy: '12',
      enable_ocsp: '1',
    };
    lisModalOpen = true;
  }

  function openListenerEdit(l: ListenerConfig) {
    lisEditingName = l.name;
    lisError = '';
    const proto = parseMask(l.ssl_protocol, 24);
    lisShowLegacyTls = (proto & 7) !== 0;
    lisMapDrafts = (l.maps ?? []).map((m) => ({
      id: mapRowSeq++,
      vhost: m.vhost,
      domains: m.domains,
    }));
    lisDraft = {
      ...l,
      maps: (l.maps ?? []).map((m) => ({ ...m })),
      ssl_protocol: l.ssl_protocol || '24',
      enable_spdy: l.enable_spdy ?? '12',
      enable_ecdhe: l.enable_ecdhe ?? '1',
      reneg_protection: l.reneg_protection ?? '1',
      enable_ocsp: l.enable_ocsp ?? '1',
    };
    lisModalOpen = true;
  }

  function addListenerMapRow() {
    lisMapDrafts = [...lisMapDrafts, { id: mapRowSeq++, vhost: vhostNames[0] || '', domains: '*' }];
  }

  function removeListenerMapRow(id: number) {
    lisMapDrafts = lisMapDrafts.filter((m) => m.id !== id);
  }

  async function saveListener(e: SubmitEvent) {
    e.preventDefault();
    if (lisSaving) return;
    lisError = '';
    if (!lisDraft.name.trim() || !lisDraft.address.trim()) {
      lisError = isZh ? '请填写监听器名称与绑定地址。' : 'Name and address are required.';
      return;
    }

    const cleanMaps: ListenerMapping[] = lisMapDrafts
      .filter((m) => m.vhost.trim() !== '')
      .map((m) => ({ vhost: m.vhost.trim(), domains: m.domains.trim() || '*' }));

    const payload: ListenerConfig = {
      name: lisDraft.name.trim(),
      address: lisDraft.address.trim(),
      secure: lisDraft.secure === '1' ? '1' : '0',
      notes: lisDraft.notes?.trim() || undefined,
      maps: cleanMaps,
      key_file: lisDraft.secure === '1' ? lisDraft.key_file?.trim() || undefined : undefined,
      cert_file: lisDraft.secure === '1' ? lisDraft.cert_file?.trim() || undefined : undefined,
      cert_chain: lisDraft.secure === '1' ? lisDraft.cert_chain?.trim() || undefined : undefined,
      ssl_protocol: lisDraft.secure === '1' ? lisDraft.ssl_protocol || '24' : undefined,
      ciphers: lisDraft.secure === '1' ? lisDraft.ciphers?.trim() || undefined : undefined,
      enable_ecdhe: lisDraft.secure === '1' ? lisDraft.enable_ecdhe || '1' : undefined,
      reneg_protection: lisDraft.secure === '1' ? lisDraft.reneg_protection || '1' : undefined,
      enable_spdy: lisDraft.secure === '1' ? lisDraft.enable_spdy ?? '12' : undefined,
      enable_ocsp: lisDraft.secure === '1' ? lisDraft.enable_ocsp || '1' : undefined,
    };

    lisSaving = true;
    try {
      if (lisEditingName) {
        await api.olsListenerUpdate(lisEditingName, payload, listenersETag);
      } else {
        await api.olsListenerCreate(payload, listenersETag);
      }
      lisModalOpen = false;
      appState.toast('ok', appState.t.common.savedOk);
      await loadAll();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) conflictMsg = appState.t.common.conflictHint;
      lisError = err instanceof ApiError ? err.message : String(err);
    } finally {
      lisSaving = false;
    }
  }

  /* ── ExtProcessor CRUD ── */
  function openExtProcCreate() {
    epEditingName = null;
    epError = '';
    epEnvText = '';
    epDraft = {
      name: '',
      type: 'proxy',
      address: 'http://127.0.0.1:3000',
      max_conns: '100',
      instances: '1',
      persist_conn: '0',
      backlog: '100',
      php_lsapi_children: '',
      resp_buffer: '0',
      init_timeout: '60',
      retry_timeout: '0',
      path: '',
      workers: '',
      mem_soft_limit: '',
      mem_hard_limit: '',
      proc_soft_limit: '',
      proc_hard_limit: '',
    };
    epModalOpen = true;
  }

  function openExtProcEdit(ep: ExtProcessor) {
    epEditingName = ep.name;
    epError = '';
    epEnvText = (ep.env ?? []).join('\n');
    epDraft = { ...ep };
    epModalOpen = true;
  }

  function appendWorkerChip(workerRef: string) {
    const existing = (epDraft.workers ?? '')
      .split(',')
      .map((w) => w.trim())
      .filter(Boolean);
    if (!existing.includes(workerRef)) {
      epDraft.workers = [...existing, workerRef].join(',');
    }
  }

  function syncPhpChildrenToEnv(val: string) {
    const trimmed = val.trim();
    const lines = epEnvText
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean);
    const filtered = lines.filter((l) => !l.startsWith('PHP_LSAPI_CHILDREN='));
    if (trimmed) {
      filtered.push(`PHP_LSAPI_CHILDREN=${trimmed}`);
    }
    epEnvText = filtered.join('\n');
  }

  function syncEnvToPhpChildren(text: string) {
    const match = text
      .split('\n')
      .map((l) => l.trim())
      .find((l) => l.startsWith('PHP_LSAPI_CHILDREN='));
    epDraft.php_lsapi_children = match ? match.slice('PHP_LSAPI_CHILDREN='.length) : '';
  }

  async function saveExtProc(e: SubmitEvent) {
    e.preventDefault();
    if (epSaving) return;
    epError = '';
    if (!epDraft.name.trim()) {
      epError = isZh ? '请输入外部应用名称。' : 'External app name is required.';
      return;
    }

    epSaving = true;
    try {
      const backlogStr = String(epDraft.backlog ?? '').trim();
      const backlogNum = backlogStr ? Number.parseInt(backlogStr, 10) : 0;
      if (
        backlogStr &&
        (!/^\d+$/.test(backlogStr) || Number.isNaN(backlogNum) || backlogNum < 0 || backlogNum > 100)
      ) {
        epError = isZh
          ? 'OLS 安全上限要求 backlog 必须在 0–100 之间。'
          : 'Backlog must be between 0 and 100 (OLS safe limit).';
        return;
      }

      const phpChildren = String(epDraft.php_lsapi_children ?? '').trim();
      const envLines = epEnvText
        .split('\n')
        .map((l) => l.trim())
        .filter(Boolean);

      const payload: ExtProcessor = {
        ...epDraft,
        name: epDraft.name.trim(),
        backlog: backlogStr,
        php_lsapi_children: phpChildren,
        env: envLines,
      };

      if (epEditingName) {
        await api.olsExtProcessorUpdate(epEditingName, payload, extProcsETag);
      } else {
        await api.olsExtProcessorCreate(payload, extProcsETag);
      }
      epModalOpen = false;
      appState.toast('ok', appState.t.common.savedOk);
      await loadAll();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) conflictMsg = appState.t.common.conflictHint;
      epError = err instanceof ApiError ? err.message : String(err);
    } finally {
      epSaving = false;
    }
  }

  /* ── ScriptHandler CRUD ── */
  function openHandlerCreate() {
    shEditingSuffix = null;
    shError = '';
    shDraft = {
      suffix: 'php',
      type: 'lsapi',
      handler: extProcs.find((e) => e.type === 'lsapi')?.name ?? extProcs[0]?.name ?? '',
    };
    shModalOpen = true;
  }

  function openHandlerEdit(sh: ScriptHandler) {
    shEditingSuffix = sh.suffix;
    shError = '';
    shDraft = { ...sh };
    shModalOpen = true;
  }

  async function saveHandler(e: SubmitEvent) {
    e.preventDefault();
    if (shSaving) return;
    shError = '';
    if (!shDraft.suffix.trim() || !shDraft.handler.trim()) {
      shError = isZh ? '请填写后缀与目标处理器名称。' : 'Suffix and handler are required.';
      return;
    }

    shSaving = true;
    try {
      if (shEditingSuffix) {
        await api.olsScriptHandlerUpdate(shEditingSuffix, shDraft, scriptHandlersETag);
      } else {
        await api.olsScriptHandlerCreate(shDraft, scriptHandlersETag);
      }
      shModalOpen = false;
      appState.toast('ok', appState.t.common.savedOk);
      await loadAll();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) conflictMsg = appState.t.common.conflictHint;
      shError = err instanceof ApiError ? err.message : String(err);
    } finally {
      shSaving = false;
    }
  }

  async function handleConfirmDelete() {
    if (!deleteConfirm || deleting) return;
    deleting = true;
    try {
      if (deleteConfirm.kind === 'listeners') {
        await api.olsListenerDelete(deleteConfirm.key, listenersETag);
      } else if (deleteConfirm.kind === 'extprocs') {
        await api.olsExtProcessorDelete(deleteConfirm.key, extProcsETag);
      } else {
        await api.olsScriptHandlerDelete(deleteConfirm.key, scriptHandlersETag);
      }
      deleteConfirm = null;
      appState.toast('ok', isZh ? '已删除并平滑重载。' : 'Deleted and reloaded.');
      await loadAll();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) conflictMsg = appState.t.common.conflictHint;
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      deleting = false;
    }
  }

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      if (lisModalOpen) lisModalOpen = false;
      else if (epModalOpen) epModalOpen = false;
      else if (shModalOpen) shModalOpen = false;
      else if (deleteConfirm) deleteConfirm = null;
    }
  }

  function openPrimaryCreate() {
    if (activeTab === 'listeners') openListenerCreate();
    else if (activeTab === 'extprocs') openExtProcCreate();
    else openHandlerCreate();
  }

  let primaryCtaLabel = $derived(
    activeTab === 'listeners'
      ? isZh
        ? '新增监听端口'
        : 'New Listener'
      : activeTab === 'extprocs'
        ? isZh
          ? '新增外部应用'
          : 'New External App'
        : isZh
          ? '新增脚本处理器'
          : 'New Script Handler',
  );

  let workerCandidates = $derived(
    extProcs
      .filter((e) => e.type === 'proxy' || e.type === 'lsapi' || e.type === 'fcgi')
      .map((e) => `${e.type}::${e.name}`),
  );
</script>

<svelte:window onkeydown={handleKeydown} />

<div class="pg-page">
  <header class="pg-header">
    <div>
      <h1 class="pg-title">{appState.t.traffic.title}</h1>
      <p class="pg-subtitle">{appState.t.traffic.subtitle}</p>
    </div>
    <div class="pg-actions">
      <button type="button" class="pg-btn subtle sm" onclick={() => void loadAll()}>
        <Icon name="refresh" size={13} />
        <span>{appState.t.common.refresh}</span>
      </button>
      <button type="button" class="pg-btn primary sm" onclick={openPrimaryCreate}>
        <Icon name="plus" size={13} />
        <span>{primaryCtaLabel}</span>
      </button>
    </div>
  </header>

  {#if conflictMsg}
    <div class="pg-alert warn" style="margin-bottom:16px">
      <Icon name="warn" size={15} />
      <span>{conflictMsg}</span>
      <button type="button" class="pg-btn subtle sm" onclick={() => void loadAll()}>
        {appState.t.common.reloadLatest}
      </button>
    </div>
  {/if}

  <div class="pg-tabs" role="tablist" style="margin-bottom:22px">
    <button type="button" role="tab" class={['pg-tab', { active: activeTab === 'listeners' }]} aria-selected={activeTab === 'listeners'} onclick={() => (activeTab = 'listeners')}>
      {isZh ? '监听端口' : 'Listeners'} ({listeners.length})
    </button>
    <button type="button" role="tab" class={['pg-tab', { active: activeTab === 'extprocs' }]} aria-selected={activeTab === 'extprocs'} onclick={() => (activeTab = 'extprocs')}>
      {isZh ? '外部应用' : 'External Apps'} ({extProcs.length})
    </button>
    <button type="button" role="tab" class={['pg-tab', { active: activeTab === 'handlers' }]} aria-selected={activeTab === 'handlers'} onclick={() => (activeTab = 'handlers')}>
      {isZh ? '脚本处理器' : 'Script Handlers'} ({scriptHandlers.length})
    </button>
  </div>

  {#if loading}
    <div class="pg-empty">{appState.t.common.loading}</div>

  <!-- Tab 1: Listeners -->
  {:else if activeTab === 'listeners'}
    {#if listeners.length === 0}
      <div class="pg-empty">
        <span>{appState.t.traffic.emptyListeners}</span>
        <button type="button" class="pg-btn primary sm" onclick={openListenerCreate}>
          <Icon name="plus" size={13} />
          <span>{isZh ? '新增监听端口' : 'New Listener'}</span>
        </button>
      </div>
    {:else}
      <div class="pg-table-wrap">
        <table class="pg-table">
          <thead>
            <tr>
              <th>{isZh ? '监听器名称' : 'Name'}</th>
              <th>{appState.t.traffic.colAddress}</th>
              <th>{isZh ? '协议栈' : 'Protocol'}</th>
              <th>{appState.t.traffic.colMaps}</th>
              <th class="col-right">{appState.t.common.actions}</th>
            </tr>
          </thead>
          <tbody>
            {#each listeners as l, idx (`${l.name}-${l.address}-${idx}`)}
              <tr>
                <td class="mono" style="font-weight:600">{l.name}</td>
                <td class="mono">{l.address}</td>
                <td>
                  <div class="row" style="gap:4px">
                    {#each formatTlsBadges(l) as badge (badge)}
                      <span
                        class={[
                          'pg-badge mono',
                          badge === 'HTTPS' || badge === 'PQC' ? 'ok' : 'neutral',
                        ]}
                      >
                        {badge}
                      </span>
                    {/each}
                  </div>
                </td>
                <td>
                  {#if l.maps?.length}
                    <div class="row" style="gap:4px">
                      {#each l.maps as m (`${m.vhost}:${m.domains}`)}
                        <span class="pg-badge neutral mono">{m.vhost} → {m.domains}</span>
                      {/each}
                    </div>
                  {:else}
                    <span class="dim">—</span>
                  {/if}
                </td>
                <td class="col-right">
                  <div class="row-actions">
                    <button type="button" class="pg-btn ghost sm" onclick={() => openListenerEdit(l)}>
                      {appState.t.common.edit}
                    </button>
                    <button
                      type="button"
                      class="pg-btn danger sm"
                      onclick={() => (deleteConfirm = { kind: 'listeners', key: l.name, label: `${l.name} (${l.address})` })}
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

  <!-- Tab 2: External Apps -->
  {:else if activeTab === 'extprocs'}
    {#if extProcs.length === 0}
      <div class="pg-empty">
        <span>{appState.t.traffic.emptyExtProcs}</span>
        <button type="button" class="pg-btn primary sm" onclick={openExtProcCreate}>
          <Icon name="plus" size={13} />
          <span>{isZh ? '新增外部应用' : 'New External App'}</span>
        </button>
      </div>
    {:else}
      <div class="pg-table-wrap">
        <table class="pg-table">
          <thead>
            <tr>
              <th>{isZh ? '名称' : 'Name'}</th>
              <th>{appState.t.traffic.colType}</th>
              <th>{isZh ? '目标 / Worker 池' : 'Address / Workers'}</th>
              <th>{isZh ? '关键参数' : 'Key Params'}</th>
              <th class="col-right">{appState.t.common.actions}</th>
            </tr>
          </thead>
          <tbody>
            {#each extProcs as ep (ep.name)}
              <tr>
                <td class="mono" style="font-weight:600">{ep.name}</td>
                <td><span class="pg-badge accent mono">{ep.type.toUpperCase()}</span></td>
                <td class="mono dim" style="max-width:280px; overflow-wrap:anywhere">
                  {ep.type === 'loadbalancer' ? ep.workers || '—' : ep.address || ep.path || '—'}
                </td>
                <td>
                  <div class="row" style="gap:4px">
                    {#if ep.max_conns}
                      <span class="pg-badge neutral mono">maxConns={ep.max_conns}</span>
                    {/if}
                    {#if ep.persist_conn !== undefined && ep.persist_conn !== ''}
                      <span
                        class={[
                          'pg-badge mono',
                          ep.type === 'lsapi' && ep.persist_conn === '1'
                            ? 'warn'
                            : 'ok',
                        ]}
                        title={ep.type === 'lsapi' && ep.persist_conn === '1'
                          ? isZh
                            ? '多 Worker 下开启 persistConn 可能导致连接饥饿，推荐设为 0。'
                            : 'persistConn=1 on multi-worker LSAPI can cause starvation; 0 recommended.'
                          : undefined}
                      >
                        persistConn={ep.persist_conn}
                      </span>
                    {/if}
                    {#if ep.resp_buffer !== undefined && ep.resp_buffer !== ''}
                      <span class="pg-badge neutral mono">respBuffer={ep.resp_buffer}</span>
                    {/if}
                    {#if ep.backlog}
                      <span class="pg-badge neutral mono">backlog={ep.backlog}</span>
                    {/if}
                  </div>
                </td>
                <td class="col-right">
                  <div class="row-actions">
                    <button type="button" class="pg-btn ghost sm" onclick={() => openExtProcEdit(ep)}>
                      {appState.t.common.edit}
                    </button>
                    <button
                      type="button"
                      class="pg-btn danger sm"
                      onclick={() => (deleteConfirm = { kind: 'extprocs', key: ep.name, label: `${ep.name} (${ep.type})` })}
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

  <!-- Tab 3: Script Handlers -->
  {:else}
    {#if scriptHandlers.length === 0}
      <div class="pg-empty">
        <span>{appState.t.traffic.emptyScriptHandlers}</span>
        <button type="button" class="pg-btn primary sm" onclick={openHandlerCreate}>
          <Icon name="plus" size={13} />
          <span>{isZh ? '新增脚本处理器' : 'New Script Handler'}</span>
        </button>
      </div>
    {:else}
      <div class="pg-table-wrap">
        <table class="pg-table">
          <thead>
            <tr>
              <th>{appState.t.traffic.colSuffix}</th>
              <th>{appState.t.traffic.colType}</th>
              <th>{appState.t.traffic.colHandler}</th>
              <th class="col-right">{appState.t.common.actions}</th>
            </tr>
          </thead>
          <tbody>
            {#each scriptHandlers as sh (sh.suffix)}
              <tr>
                <td class="mono" style="font-weight:600">.{sh.suffix}</td>
                <td><span class="pg-badge neutral mono">{sh.type}</span></td>
                <td class="mono">{sh.handler}</td>
                <td class="col-right">
                  <div class="row-actions">
                    <button type="button" class="pg-btn ghost sm" onclick={() => openHandlerEdit(sh)}>
                      {appState.t.common.edit}
                    </button>
                    <button
                      type="button"
                      class="pg-btn danger sm"
                      onclick={() => (deleteConfirm = { kind: 'handlers', key: sh.suffix, label: `.${sh.suffix} → ${sh.type}:${sh.handler}` })}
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
  {/if}
</div>

<!-- Listener Modal -->
{#if lisModalOpen}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal wide" role="dialog" aria-modal="true" aria-labelledby="lis-modal-title">
      <div class="pg-modal-head">
        <h3 id="lis-modal-title" class="pg-modal-title">
          {lisEditingName
            ? isZh
              ? `编辑监听端口：${lisEditingName}`
              : `Edit Listener: ${lisEditingName}`
            : isZh
              ? '新增监听端口'
              : 'New Listener'}
        </h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (lisModalOpen = false)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <form onsubmit={saveListener}>
        <div class="pg-modal-body stack" style="gap:16px">
          {#if lisError}
            <div class="pg-alert err">
              <Icon name="error" size={15} />
              <span>{lisError}</span>
            </div>
          {/if}

          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="lis-name">{isZh ? '监听器名称' : 'Listener Name'}</label>
              <input id="lis-name" class="pg-input mono" bind:value={lisDraft.name} disabled={Boolean(lisEditingName)} placeholder="HTTPS" required />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="lis-addr">{isZh ? '绑定地址 / 端口' : 'Bind Address'}</label>
              <input id="lis-addr" class="pg-input mono" bind:value={lisDraft.address} placeholder="*:443" required />
              <span class="pg-field-hint">{isZh ? '支持 *:80、*:443、*:8443、[ :: ]:443 等格式。' : 'Supports *:80, *:443, *:8443, [::]:443.'}</span>
            </div>
          </div>

          <label class="pg-switch">
            <input
              type="checkbox"
              checked={lisDraft.secure === '1'}
              onchange={(e) => (lisDraft.secure = e.currentTarget.checked ? '1' : '0')}
            />
            <span class="pg-switch-track"></span>
            <span>{isZh ? '启用 HTTPS / TLS 加密 (secure=1)' : 'Enable HTTPS / TLS (secure=1)'}</span>
          </label>

          {#if lisDraft.secure === '1'}
            <div class="pg-surface stack" style="gap:14px">
              <div class="grid-2">
                <div class="pg-field">
                  <div class="pg-field-label">
                    <span>{isZh ? 'TLS 协议版本' : 'TLS Protocols'}</span>
                    <span class="row" style="gap:6px">
                      <code class="pg-badge neutral mono">sslProtocol={parseMask(lisDraft.ssl_protocol, 24)}</code>
                      <FieldHint fieldKey="sslProtocol" currentVal={lisDraft.ssl_protocol} />
                    </span>
                  </div>
                  <div class="check-row">
                    <label class="check-pill">
                      <input type="checkbox" checked={(parseMask(lisDraft.ssl_protocol, 24) & 8) !== 0} onchange={() => toggleLisSslBit(8)} />
                      <span>TLS 1.2 <span class="dim">({isZh ? '推荐' : 'rec'})</span></span>
                    </label>
                    <label class="check-pill">
                      <input type="checkbox" checked={(parseMask(lisDraft.ssl_protocol, 24) & 16) !== 0} onchange={() => toggleLisSslBit(16)} />
                      <span>
                        TLS 1.3
                        {#if appState.capabilities?.has_pqc}
                          <span class="pg-badge accent mono" style="margin-left:4px">X25519MLKEM768</span>
                        {/if}
                      </span>
                    </label>
                  </div>
                  <button type="button" class="pg-btn ghost sm" style="align-self:flex-start" onclick={() => (lisShowLegacyTls = !lisShowLegacyTls)}>
                    {lisShowLegacyTls ? (isZh ? '隐藏旧协议' : 'Hide legacy TLS') : isZh ? '展开旧协议（不推荐）' : 'Legacy TLS (not recommended)'}
                  </button>
                  {#if lisShowLegacyTls}
                    <div class="pg-alert warn" style="padding:8px 10px; font-size:12.5px">
                      <Icon name="warn" size={14} />
                      <div class="stack" style="gap:6px">
                        <span>{isZh ? 'TLS 1.0/1.1 与 SSLv3 已废弃，仅限兼容场景。' : 'TLS 1.0/1.1 and SSLv3 are deprecated.'}</span>
                        <div class="check-row">
                          <label class="check-pill"><input type="checkbox" checked={(parseMask(lisDraft.ssl_protocol, 24) & 4) !== 0} onchange={() => toggleLisSslBit(4)} /><span>TLS 1.1 [4]</span></label>
                          <label class="check-pill"><input type="checkbox" checked={(parseMask(lisDraft.ssl_protocol, 24) & 2) !== 0} onchange={() => toggleLisSslBit(2)} /><span>TLS 1.0 [2]</span></label>
                          <label class="check-pill"><input type="checkbox" checked={(parseMask(lisDraft.ssl_protocol, 24) & 1) !== 0} onchange={() => toggleLisSslBit(1)} /><span>SSLv3 [1]</span></label>
                        </div>
                      </div>
                    </div>
                  {/if}
                </div>

                <div class="pg-field">
                  <div class="pg-field-label">
                    <span>{isZh ? '传输协议' : 'Transport Protocols'}</span>
                    <span class="row" style="gap:6px">
                      <code class="pg-badge neutral mono">enableSpdy={parseMask(lisDraft.enable_spdy, 12)}</code>
                      <FieldHint fieldKey="enableSpdy" currentVal={lisDraft.enable_spdy} />
                    </span>
                  </div>
                  <div class="check-row">
                    <label class="check-pill"><input type="checkbox" checked={(parseMask(lisDraft.enable_spdy, 12) & 4) !== 0} onchange={() => toggleLisSpdyBit(4)} /><span>HTTP/2 [4]</span></label>
                    <label class="check-pill"><input type="checkbox" checked={(parseMask(lisDraft.enable_spdy, 12) & 8) !== 0} onchange={() => toggleLisSpdyBit(8)} /><span>HTTP/3 QUIC [8]</span></label>
                  </div>
                </div>
              </div>

              <div class="grid-3">
                <div class="pg-field">
                  <label class="pg-field-label" for="lis-cert">certFile</label>
                  <input id="lis-cert" class="pg-input mono" bind:value={lisDraft.cert_file} placeholder="/etc/ssl/certs/..." />
                </div>
                <div class="pg-field">
                  <label class="pg-field-label" for="lis-key">keyFile</label>
                  <input id="lis-key" class="pg-input mono" bind:value={lisDraft.key_file} placeholder="/etc/ssl/private/..." />
                </div>
                <div class="pg-field">
                  <label class="pg-field-label" for="lis-chain">certChain</label>
                  <input id="lis-chain" class="pg-input mono" bind:value={lisDraft.cert_chain} placeholder={appState.t.common.optional} />
                </div>
              </div>

              <div class="pg-field">
                <label class="pg-field-label" for="lis-ciphers">ciphers</label>
                <input id="lis-ciphers" class="pg-input mono" bind:value={lisDraft.ciphers} placeholder={isZh ? '留空使用推荐套件' : 'Blank for modern defaults'} />
              </div>

              <div class="row" style="gap:18px">
                <label class="pg-switch"><input type="checkbox" checked={lisDraft.enable_ecdhe === '1'} onchange={(e) => (lisDraft.enable_ecdhe = e.currentTarget.checked ? '1' : '0')} /><span class="pg-switch-track"></span><span>enableECDHE</span></label>
                <label class="pg-switch"><input type="checkbox" checked={lisDraft.reneg_protection === '1'} onchange={(e) => (lisDraft.reneg_protection = e.currentTarget.checked ? '1' : '0')} /><span class="pg-switch-track"></span><span>renegProtection</span></label>
                <label class="pg-switch"><input type="checkbox" checked={lisDraft.enable_ocsp === '1'} onchange={(e) => (lisDraft.enable_ocsp = e.currentTarget.checked ? '1' : '0')} /><span class="pg-switch-track"></span><span>OCSP Stapling</span></label>
              </div>
            </div>
          {/if}

          <!-- Listener VHost Mapping editor -->
          <div class="stack" style="gap:8px; padding-top:8px; border-top:1px solid var(--line)">
            <div class="pg-section-head">
              <span class="pg-field-label">{isZh ? 'Virtual Host 域名映射' : 'Virtual Host Domain Mappings'}</span>
              <button type="button" class="pg-btn subtle sm" onclick={addListenerMapRow}>
                <Icon name="plus" size={12} />
                <span>{isZh ? '添加映射' : 'Add Map'}</span>
              </button>
            </div>
            {#each lisMapDrafts as m (m.id)}
              <div class="map-row">
                <input list="vhost-options" class="pg-input mono" bind:value={m.vhost} placeholder="vhost-name" />
                <input class="pg-input mono" bind:value={m.domains} placeholder="example.com, www.example.com" />
                <button type="button" class="pg-btn danger sm" onclick={() => removeListenerMapRow(m.id)}>
                  <Icon name="trash" size={12} />
                </button>
              </div>
            {/each}
            <datalist id="vhost-options">
              {#each vhostNames as vn (vn)}
                <option value={vn}></option>
              {/each}
            </datalist>
          </div>
        </div>
        <div class="pg-modal-foot">
          <button type="button" class="pg-btn subtle" onclick={() => (lisModalOpen = false)}>{appState.t.common.cancel}</button>
          <button type="submit" class="pg-btn primary" disabled={lisSaving}>
            {lisSaving ? appState.t.common.saving : appState.t.common.save}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- External App Modal -->
{#if epModalOpen}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal wide" role="dialog" aria-modal="true" aria-labelledby="ep-modal-title">
      <div class="pg-modal-head">
        <h3 id="ep-modal-title" class="pg-modal-title">
          {epEditingName
            ? isZh
              ? `编辑外部应用：${epEditingName}`
              : `Edit External App: ${epEditingName}`
            : isZh
              ? '新增外部应用'
              : 'New External App'}
        </h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (epModalOpen = false)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <form onsubmit={saveExtProc}>
        <div class="pg-modal-body stack" style="gap:14px">
          {#if epError}
            <div class="pg-alert err">
              <Icon name="error" size={15} />
              <span>{epError}</span>
            </div>
          {/if}

          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="ep-name">{isZh ? '名称' : 'Name'}</label>
              <input id="ep-name" class="pg-input mono" bind:value={epDraft.name} disabled={Boolean(epEditingName)} placeholder="app_proxy" required />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="ep-type">{appState.t.traffic.colType}</label>
              <select id="ep-type" class="pg-select mono" bind:value={epDraft.type}>
                <option value="proxy">proxy</option>
                <option value="loadbalancer">loadbalancer</option>
                <option value="lsapi">lsapi</option>
                <option value="fcgi">fcgi</option>
                <option value="appserver">appserver</option>
                <option value="cgi">cgi</option>
              </select>
            </div>
          </div>

          {#if epDraft.type === 'loadbalancer'}
            <div class="pg-field">
              <label class="pg-field-label" for="ep-workers">{isZh ? 'Worker 池 (workers)' : 'Workers'}</label>
              <input id="ep-workers" class="pg-input mono" bind:value={epDraft.workers} placeholder="proxy::app1,proxy::app2" required />
              {#if workerCandidates.length > 0}
                <div class="row" style="gap:5px; margin-top:4px">
                  {#each workerCandidates as cand (cand)}
                    <button type="button" class="pg-chip mono" style="min-height:24px; padding:2px 8px; font-size:11.5px" onclick={() => appendWorkerChip(cand)}>
                      + {cand}
                    </button>
                  {/each}
                </div>
              {/if}
            </div>
          {:else}
            <div class="pg-field">
              <label class="pg-field-label" for="ep-addr">{isZh ? '目标地址 (address)' : 'Address'}</label>
              <input id="ep-addr" class="pg-input mono" bind:value={epDraft.address} placeholder={epDraft.type === 'lsapi' ? 'uds://tmp/lshttpd/lsphp.sock' : 'http://127.0.0.1:3000'} />
            </div>
          {/if}

          <div class="grid-3">
            <div class="pg-field">
              <label class="pg-field-label" for="ep-maxconns">maxConns</label>
              <input id="ep-maxconns" class="pg-input mono" bind:value={epDraft.max_conns} placeholder="100" />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="ep-init-to">initTimeout (s)</label>
              <input id="ep-init-to" class="pg-input mono" bind:value={epDraft.init_timeout} placeholder="60" />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="ep-retry-to">retryTimeout (s)</label>
              <input id="ep-retry-to" class="pg-input mono" bind:value={epDraft.retry_timeout} placeholder="0" />
            </div>
          </div>

          {#if epDraft.type === 'proxy'}
            <div class="grid-2">
              <div class="pg-field">
                <div class="pg-field-label">
                  <span>respBuffer</span>
                  <FieldHint fieldKey="respBuffer" currentVal={epDraft.resp_buffer} />
                </div>
                <select class="pg-select mono" bind:value={epDraft.resp_buffer}>
                  <option value="0">0 ({isZh ? '关闭 - SSE/LLM 流式推荐' : 'Off - SSE/LLM recommended'})</option>
                  <option value="1">1 ({isZh ? '开启缓冲' : 'On'})</option>
                </select>
              </div>
              <div class="pg-field">
                <div class="pg-field-label">
                  <span>persistConn</span>
                  <FieldHint fieldKey="persistConn" currentVal={epDraft.persist_conn} />
                </div>
                <select class="pg-select mono" bind:value={epDraft.persist_conn}>
                  <option value="0">0</option>
                  <option value="1">1</option>
                </select>
              </div>
            </div>
          {/if}

          {#if epDraft.type === 'lsapi' || epDraft.type === 'fcgi' || epDraft.type === 'appserver' || epDraft.type === 'cgi'}
            <div class="grid-2">
              <div class="pg-field">
                <label class="pg-field-label" for="ep-path">path</label>
                <input id="ep-path" class="pg-input mono" bind:value={epDraft.path} placeholder="/usr/local/lsws/lsphp82/bin/lsphp" />
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="ep-instances">instances</label>
                <input id="ep-instances" class="pg-input mono" bind:value={epDraft.instances} placeholder="1" />
              </div>
            </div>

            <div class="grid-3">
              <div class="pg-field">
                <div class="pg-field-label">
                  <span>backlog (≤ 100)</span>
                  <FieldHint fieldKey="backlog" currentVal={epDraft.backlog} />
                </div>
                <input class="pg-input mono" type="text" inputmode="numeric" bind:value={epDraft.backlog} placeholder="100" />
              </div>
              <div class="pg-field">
                <div class="pg-field-label">
                  <span>persistConn</span>
                  <FieldHint fieldKey="persistConn" currentVal={epDraft.persist_conn} />
                </div>
                <select class="pg-select mono" bind:value={epDraft.persist_conn}>
                  <option value="0">0 ({isZh ? '多 Worker 推荐' : 'Multi-worker rec'})</option>
                  <option value="1">1</option>
                </select>
                {#if epDraft.persist_conn === '1'}
                  <span class="pg-field-hint" style="color:var(--amber)">
                    {isZh ? '注意：多 Worker 下 persistConn=1 可能引起连接饥饿。' : 'Warning: persistConn=1 can starve connections under multi-worker OLS.'}
                  </span>
                {/if}
              </div>
              {#if epDraft.type === 'lsapi'}
                <div class="pg-field">
                  <label class="pg-field-label" for="ep-children">PHP_LSAPI_CHILDREN</label>
                  <input
                    id="ep-children"
                    class="pg-input mono"
                    bind:value={epDraft.php_lsapi_children}
                    oninput={(e) => syncPhpChildrenToEnv(e.currentTarget.value)}
                    placeholder="10"
                  />
                </div>
              {/if}
            </div>

            <div class="pg-field">
              <label class="pg-field-label" for="ep-env">{isZh ? '环境变量（每行 KEY=VALUE）' : 'Environment (one KEY=VALUE per line)'}</label>
              <textarea
                id="ep-env"
                class="pg-textarea"
                style="min-height:72px"
                bind:value={epEnvText}
                oninput={(e) => syncEnvToPhpChildren(e.currentTarget.value)}
                placeholder="PHP_LSAPI_CHILDREN=10"
              ></textarea>
            </div>
          {/if}
        </div>
        <div class="pg-modal-foot">
          <button type="button" class="pg-btn subtle" onclick={() => (epModalOpen = false)}>{appState.t.common.cancel}</button>
          <button type="submit" class="pg-btn primary" disabled={epSaving}>
            {epSaving ? appState.t.common.saving : appState.t.common.save}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- Script Handler Modal -->
{#if shModalOpen}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="sh-modal-title">
      <div class="pg-modal-head">
        <h3 id="sh-modal-title" class="pg-modal-title">
          {shEditingSuffix
            ? isZh
              ? `编辑脚本处理器：.${shEditingSuffix}`
              : `Edit Script Handler: .${shEditingSuffix}`
            : isZh
              ? '新增脚本处理器'
              : 'New Script Handler'}
        </h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (shModalOpen = false)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <form onsubmit={saveHandler}>
        <div class="pg-modal-body stack" style="gap:14px">
          {#if shError}
            <div class="pg-alert err">
              <Icon name="error" size={15} />
              <span>{shError}</span>
            </div>
          {/if}
          <div class="pg-field">
            <label class="pg-field-label" for="sh-suffix">{appState.t.traffic.colSuffix}</label>
            <input id="sh-suffix" class="pg-input mono" bind:value={shDraft.suffix} disabled={Boolean(shEditingSuffix)} placeholder="php" required />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="sh-type">{appState.t.traffic.colType}</label>
            <select id="sh-type" class="pg-select mono" bind:value={shDraft.type}>
              <option value="lsapi">lsapi</option>
              <option value="fcgi">fcgi</option>
              <option value="cgi">cgi</option>
            </select>
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="sh-handler">{appState.t.traffic.colHandler}</label>
            <input id="sh-handler" list="extproc-options" class="pg-input mono" bind:value={shDraft.handler} placeholder="lsphp" required />
            <datalist id="extproc-options">
              {#each extProcs as ep (ep.name)}
                <option value={ep.name}></option>
              {/each}
            </datalist>
          </div>
        </div>
        <div class="pg-modal-foot">
          <button type="button" class="pg-btn subtle" onclick={() => (shModalOpen = false)}>{appState.t.common.cancel}</button>
          <button type="submit" class="pg-btn primary" disabled={shSaving}>
            {shSaving ? appState.t.common.saving : appState.t.common.save}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- Delete Confirm Modal -->
{#if deleteConfirm}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="del-traffic-title">
      <div class="pg-modal-head">
        <h3 id="del-traffic-title" class="pg-modal-title">{isZh ? '确认删除' : 'Confirm Deletion'}</h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (deleteConfirm = null)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <div class="pg-modal-body stack" style="gap:8px">
        <p style="margin:0">{isZh ? '将从 httpd_config.conf 中移除并平滑重载：' : 'This will be removed from httpd_config.conf and reloaded:'}</p>
        <div class="mono" style="font-weight:600">{deleteConfirm.label}</div>
      </div>
      <div class="pg-modal-foot">
        <button type="button" class="pg-btn subtle" onclick={() => (deleteConfirm = null)}>{appState.t.common.cancel}</button>
        <button type="button" class="pg-btn danger" disabled={deleting} onclick={() => void handleConfirmDelete()}>
          {deleting ? appState.t.common.loading : appState.t.common.delete}
        </button>
      </div>
    </div>
  </div>
{/if}

<style>
  .row-actions {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    flex-wrap: nowrap;
  }

  .check-row {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .check-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 6px 10px;
    border: 1px solid var(--line-strong);
    border-radius: var(--radius-sm);
    background: var(--bg);
    font-size: 13px;
    cursor: pointer;
  }

  .map-row {
    display: grid;
    grid-template-columns: minmax(140px, 200px) minmax(0, 1fr) auto;
    gap: 8px;
    align-items: center;
  }
</style>
