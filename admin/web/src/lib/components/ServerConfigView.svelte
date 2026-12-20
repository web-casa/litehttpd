<script lang="ts">
  import { api, ApiError } from '../api';
  import { fmtBytes, fmtTime, shortHash } from '../format';
  import { appState } from '../state.svelte';
  import type {
    ApplyResult,
    AuditReport,
    CompressionConfig,
    ModuleConfig,
    MultiSnapshotMeta,
    OLSConfigResponse,
    PHPInventory,
    ServerFullConfig,
    ServerGeneral,
    ServerSecurity,
    ServerTuning,
    SnapshotMeta,
  } from '../types';
  import AuditPanel from './AuditPanel.svelte';
  import DiffViewerModal, { type DiffFileEntry } from './DiffViewerModal.svelte';
  import FieldHint from './FieldHint.svelte';
  import Icon from './Icon.svelte';

  type ServerTab = 'general' | 'compression' | 'tuning' | 'security' | 'modules' | 'raw';

  const QUICK_MIMES = [
    'text/*',
    'text/html',
    'text/css',
    'text/plain',
    'application/javascript',
    'application/json',
    'application/xml',
    'image/svg+xml',
    'application/wasm',
    'font/ttf',
    'font/otf',
    'application/rss+xml',
  ];

  const BR_LEVELS = [
    { val: '0', zh: '0（关闭）', en: '0 (Off)' },
    { val: '1', zh: '1（极速）', en: '1 (Fastest)' },
    { val: '2', zh: '2', en: '2' },
    { val: '3', zh: '3', en: '3' },
    { val: '4', zh: '4（动态推荐平衡）', en: '4 (Recommended)' },
    { val: '5', zh: '5（较高压缩）', en: '5 (Higher)' },
    { val: '6', zh: '6（高 CPU）', en: '6 (Heavy CPU)' },
  ];

  let isZh = $derived(appState.locale === 'zh');
  let activeTab = $state<ServerTab>('general');

  let loading = $state(true);
  let saving = $state(false);
  let auditing = $state(false);
  let rollingBack = $state('');

  let confPath = $state('');
  let structuredETag = $state('');
  let rawETag = $state('');
  let raw = $state('');
  let parseError = $state('');
  let configError = $state('');
  let applyResult = $state.raw<ApplyResult | null>(null);
  let auditReport = $state.raw<AuditReport | null>(null);
  let auditError = $state('');
  let strictAudit = $state(false);
  let note = $state('');
  let wpRoot = $state('');

  let general = $state<ServerGeneral>({
    server_name: '',
    httpd_workers: '',
    user: '',
    group: '',
    priority: '',
    auto_restart: '',
    auto_fix_503: '',
    graceful_restart_timeout: '',
    in_mem_buf_size: '',
    swapping_dir: '',
    show_version_number: '',
    use_ip_in_proxy_header: '',
    admin_emails: '',
    worker_vault: '',
  });

  let compression = $state<CompressionConfig>({
    enable_gzip_compress: '1',
    enable_dyn_gzip_compress: '1',
    gzip_compress_level: '6',
    gzip_auto_update_static: '1',
    gzip_static_compress_level: '6',
    gzip_min_file_size: '300',
    gzip_max_file_size: '10M',
    enable_br_compress: '4',
    br_static_compress_level: '5',
    enable_zstd_compress: '0',
    zstd_compress_level: '3',
    zstd_auto_update_static: '0',
    zstd_static_compress_level: '3',
    compressible_types: 'default',
  });

  let mimeMode = $state<'default' | 'custom'>('default');
  let selectedMimes = $state<string[]>(['text/*', 'application/javascript', 'application/json', 'image/svg+xml']);
  let customMimeInput = $state('');

  let tuning = $state<ServerTuning>({
    httpd_workers: '',
    max_connections: '',
    max_ssl_connections: '',
    enable_gzip_compress: '',
    enable_br_compress: '',
    conn_timeout: '',
    max_keep_alive_req: '',
    keep_alive_timeout: '',
    smart_keep_alive: '',
    snd_buf_size: '',
    rcv_buf_size: '',
    max_req_url_len: '',
    max_req_header_size: '',
    max_req_body_size: '',
    max_dyn_resp_header_size: '',
    max_dyn_resp_size: '',
    use_sendfile: '',
    enable_mmap: '',
    total_in_mem_cache_size: '',
    total_mmap_cache_size: '',
    quic_enable: '',
    quic_shm_dir: '',
    quic_versions: '',
    quic_max_streams: '',
    quic_handshake_timeout: '',
    quic_idle_timeout: '',
  });

  let security = $state<ServerSecurity>({
    access_control: { allow: '', deny: '' },
    per_client_conn_limit: {
      static_req_per_sec: '',
      dyn_req_per_sec: '',
      out_bandwidth: '',
      in_bandwidth: '',
      soft_limit: '',
      hard_limit: '',
      grace_period: '',
      ban_period: '',
    },
    file_access_control: {
      follow_symbol_link: '',
      check_symbol_link: '',
      required_permission_mask: '',
      restricted_permission_mask: '',
    },
  });

  interface EditableModule {
    name: string;
    ls_enabled: string;
    params: Array<{ key: string; value: string }>;
    clear_params: string[];
    isNew?: boolean;
  }

  let modules = $state<EditableModule[]>([]);
  let showAddModule = $state(false);
  let newModName = $state('');
  let newModEnabled = $state('1');

  let snapshots = $state.raw<SnapshotMeta[]>([]);
  let confirmRollbackSnap = $state.raw<SnapshotMeta | null>(null);

  // v3.3.0: Multi-file snapshots, Unified Diff modal & LSPHP Pools
  let snapMode = $state<'single' | 'multi'>('single');
  let multiSnapshots = $state.raw<MultiSnapshotMeta[]>([]);
  let diffOpen = $state(false);
  let diffTitle = $state('');
  let diffSubtitle = $state('');
  let diffFiles = $state<DiffFileEntry[]>([]);
  let diffLoading = $state(false);
  let diffError = $state('');
  let diffTarget = $state<{ kind: 'single' | 'multi'; id: string } | null>(null);

  let phpInventory = $state.raw<PHPInventory | null>(null);
  let phpModalOpen = $state(false);
  let phpPoolName = $state('lsphp83');
  let phpPoolVer = $state('');
  let phpPoolMaxConns = $state(35);
  let phpPoolChildren = $state(35);
  let phpPoolPersist = $state(false);
  let phpPoolBusy = $state(false);
  let phpPoolErr = $state('');
  let phpPoolWarnings = $state<string[]>([]);

  let rawEl: HTMLTextAreaElement | undefined = $state();
  let gutterEl: HTMLDivElement | undefined = $state();
  let highlightedRawLine = $state<number | null>(null);
  let rawHighlightTimer: ReturnType<typeof setTimeout> | null = null;

  let rawLineCount = $derived(Math.max(1, raw.split('\n').length));
  let effectiveCompressibleTypes = $derived(
    mimeMode === 'default'
      ? 'default'
      : selectedMimes.filter(Boolean).join(', ') || 'default',
  );

  function parseCompressibleTypes(val: string | undefined) {
    const trimmed = (val ?? '').trim();
    if (!trimmed || trimmed.toLowerCase() === 'default') {
      mimeMode = 'default';
      selectedMimes = ['text/*', 'application/javascript', 'application/json', 'image/svg+xml'];
      return;
    }
    mimeMode = 'custom';
    selectedMimes = trimmed
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function hydrateModules(list: ModuleConfig[] | undefined) {
    modules = (list ?? []).map((m) => ({
      name: m.name,
      ls_enabled: m.ls_enabled || '0',
      params: Object.entries(m.params ?? {}).map(([key, value]) => ({ key, value })),
      clear_params: [],
    }));
  }

  let loadSeq = 0;

  async function loadAll() {
    const seq = ++loadSeq;
    loading = true;
    configError = '';
    try {
      let srvRes!: ServerFullConfig;
      let rawRes!: OLSConfigResponse;
      let snapRes: { snapshots: SnapshotMeta[] } = { snapshots: [] };
      for (let attempt = 0; attempt < 2; attempt++) {
        [srvRes, rawRes, snapRes] = await Promise.all([
          api.olsServerGet(),
          api.olsGet(),
          api.olsSnapshots().catch(() => ({ snapshots: [] as SnapshotMeta[] })),
        ]);
        if (seq !== loadSeq) return;
        if (!srvRes.etag || !rawRes.etag || srvRes.etag === rawRes.etag) {
          break;
        }
      }

      confPath = srvRes.path || rawRes.path;
      structuredETag = srvRes.etag ?? '';
      rawETag = rawRes.etag ?? '';
      if (srvRes.etag && rawRes.etag && srvRes.etag !== rawRes.etag) {
        configError = isZh
          ? '配置在加载期间发生变化（结构化与源码 ETag 不一致），请刷新后重试。'
          : 'Configuration changed while loading (structured and raw ETags differ). Please refresh and retry.';
      }
      raw = rawRes.raw ?? '';
      parseError = srvRes.parse_error || rawRes.parse_error || '';
      if (parseError) activeTab = 'raw';

      if (srvRes.general) {
        general = { ...general, ...srvRes.general };
      }
      if (srvRes.compression) {
        compression = {
          enable_gzip_compress: srvRes.compression.enable_gzip_compress || '1',
          enable_dyn_gzip_compress: srvRes.compression.enable_dyn_gzip_compress || '1',
          gzip_compress_level: srvRes.compression.gzip_compress_level || '6',
          gzip_auto_update_static: srvRes.compression.gzip_auto_update_static || '1',
          gzip_static_compress_level: srvRes.compression.gzip_static_compress_level || '6',
          gzip_min_file_size: srvRes.compression.gzip_min_file_size || '',
          gzip_max_file_size: srvRes.compression.gzip_max_file_size || '',
          enable_br_compress: srvRes.compression.enable_br_compress || '0',
          br_static_compress_level: srvRes.compression.br_static_compress_level || '5',
          enable_zstd_compress: srvRes.compression.enable_zstd_compress || '0',
          zstd_compress_level: srvRes.compression.zstd_compress_level || '3',
          zstd_auto_update_static: srvRes.compression.zstd_auto_update_static || '0',
          zstd_static_compress_level: srvRes.compression.zstd_static_compress_level || '3',
          compressible_types: srvRes.compression.compressible_types || 'default',
        };
        parseCompressibleTypes(srvRes.compression.compressible_types);
      }
      if (srvRes.tuning) {
        tuning = { ...tuning, ...srvRes.tuning };
      }
      if (srvRes.security) {
        security = {
          access_control: {
            allow: srvRes.security.access_control?.allow ?? '',
            deny: srvRes.security.access_control?.deny ?? '',
          },
          per_client_conn_limit: {
            static_req_per_sec: srvRes.security.per_client_conn_limit?.static_req_per_sec ?? '',
            dyn_req_per_sec: srvRes.security.per_client_conn_limit?.dyn_req_per_sec ?? '',
            out_bandwidth: srvRes.security.per_client_conn_limit?.out_bandwidth ?? '',
            in_bandwidth: srvRes.security.per_client_conn_limit?.in_bandwidth ?? '',
            soft_limit: srvRes.security.per_client_conn_limit?.soft_limit ?? '',
            hard_limit: srvRes.security.per_client_conn_limit?.hard_limit ?? '',
            grace_period: srvRes.security.per_client_conn_limit?.grace_period ?? '',
            ban_period: srvRes.security.per_client_conn_limit?.ban_period ?? '',
          },
          file_access_control: {
            follow_symbol_link: srvRes.security.file_access_control?.follow_symbol_link ?? '',
            check_symbol_link: srvRes.security.file_access_control?.check_symbol_link ?? '',
            required_permission_mask: srvRes.security.file_access_control?.required_permission_mask ?? '',
            restricted_permission_mask: srvRes.security.file_access_control?.restricted_permission_mask ?? '',
          },
        };
      }
      hydrateModules(srvRes.modules);
      snapshots = snapRes.snapshots ?? [];
      void Promise.allSettled([api.olsMultiSnapshots(), api.phpVersions()]).then(([mRes, pRes]) => {
        if (seq !== loadSeq) return;
        if (mRes.status === 'fulfilled') multiSnapshots = mRes.value.items ?? [];
        if (pRes.status === 'fulfilled') {
          phpInventory = pRes.value;
          const firstInstalled = (pRes.value.versions ?? []).find((v) => v.installed && v.safe);
          if (firstInstalled && !phpPoolVer) {
            phpPoolVer = firstInstalled.key;
            phpPoolName = firstInstalled.key;
          }
        }
      });
    } catch (err) {
      if (seq !== loadSeq) return;
      configError = err instanceof ApiError ? err.message : String(err);
    } finally {
      if (seq === loadSeq) loading = false;
    }
  }

  $effect(() => {
    void loadAll();
    return () => {
      if (rawHighlightTimer) clearTimeout(rawHighlightTimer);
    };
  });

  function toggleMimeChip(mime: string) {
    if (selectedMimes.includes(mime)) {
      selectedMimes = selectedMimes.filter((m) => m !== mime);
    } else {
      selectedMimes = [...selectedMimes, mime];
    }
  }

  function addCustomMime() {
    const tokens = customMimeInput
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (tokens.length === 0) return;
    const next = [...selectedMimes];
    for (const tok of tokens) {
      if (!next.includes(tok)) next.push(tok);
    }
    selectedMimes = next;
    customMimeInput = '';
  }

  function addModuleParam(modIdx: number) {
    modules[modIdx].params.push({ key: '', value: '' });
  }

  function removeModuleParam(modIdx: number, paramIdx: number) {
    const mod = modules[modIdx];
    const [removed] = mod.params.splice(paramIdx, 1);
    if (removed?.key && !mod.clear_params.includes(removed.key)) {
      mod.clear_params.push(removed.key);
    }
  }

  function addNewModule() {
    const name = newModName.trim();
    if (!name) return;
    if (modules.some((m) => m.name.toLowerCase() === name.toLowerCase())) {
      appState.toast('warn', isZh ? '模块已存在。' : 'Module already exists.');
      return;
    }
    modules.push({
      name,
      ls_enabled: newModEnabled,
      params: [],
      clear_params: [],
      isNew: true,
    });
    newModName = '';
    newModEnabled = '1';
    showAddModule = false;
  }

  async function applyStructured() {
    if (saving || !structuredETag) return;
    saving = true;
    configError = '';
    applyResult = null;
    try {
      const compPayload: CompressionConfig = {
        ...compression,
        gzip_compress_level: String(compression.gzip_compress_level ?? ''),
        gzip_static_compress_level: String(compression.gzip_static_compress_level ?? ''),
        br_static_compress_level: String(compression.br_static_compress_level ?? ''),
        zstd_compress_level: String(compression.zstd_compress_level ?? ''),
        zstd_static_compress_level: String(compression.zstd_static_compress_level ?? ''),
        compressible_types: effectiveCompressibleTypes,
      };
      const tuningPayload: ServerTuning = {
        ...tuning,
        // Avoid double-writing gzip/br from tuning when compression tab is authoritative
        enable_gzip_compress: '',
        enable_br_compress: '',
        httpd_workers: general.httpd_workers,
      };
      const modsPayload: ModuleConfig[] = modules.map((m) => {
        const params: Record<string, string> = {};
        for (const kv of m.params) {
          const k = kv.key.trim();
          const v = kv.value.trim();
          if (k && v) params[k] = v;
        }
        return {
          name: m.name,
          ls_enabled: m.ls_enabled,
          params,
          clear_params: m.clear_params.length > 0 ? m.clear_params : undefined,
        };
      });

      const res = await api.olsServerPut({
        expected_etag: structuredETag,
        general,
        compression: compPayload,
        tuning: tuningPayload,
        security,
        modules: modsPayload,
        strict_audit: strictAudit,
        note: note.trim(),
      });
      applyResult = res;
      if (res.audit) auditReport = res.audit;
      if (res.epoch_bumped) appState.updateEpoch(res.policy_epoch, true);
      note = '';
      appState.toast('ok', appState.t.ols.appliedOk);
      await loadAll();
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
    if (saving || !rawETag) return;
    saving = true;
    configError = '';
    applyResult = null;
    try {
      const res = await api.olsPut({
        expected_etag: rawETag,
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
      await loadAll();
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

  async function confirmRollback() {
    if (!confirmRollbackSnap) return;
    const id = confirmRollbackSnap.id;
    confirmRollbackSnap = null;
    rollingBack = id;
    configError = '';
    try {
      const expectedETag = structuredETag || rawETag || undefined;
      const res = await api.olsRollback(id, expectedETag);
      applyResult = res;
      if (res.epoch_bumped) appState.updateEpoch(res.policy_epoch, true);
      appState.toast('ok', appState.t.ols.rollbackOk);
      await loadAll();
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
      rollingBack = '';
    }
  }

  async function openSnapshotDiff(kind: 'single' | 'multi', id: string, noteText?: string) {
    diffOpen = true;
    diffLoading = true;
    diffError = '';
    diffFiles = [];
    diffTarget = { kind, id };
    diffTitle =
      kind === 'multi'
        ? isZh ? `多文件快照 Diff (${id})` : `Multi-File Snapshot Diff (${id})`
        : isZh ? `单文件快照 Diff (${id})` : `Snapshot Diff (${id})`;
    diffSubtitle = noteText || '';
    try {
      if (kind === 'single') {
        const res = await api.olsSnapshotDiff(id);
        diffFiles = [
          {
            path: res.target_path || confPath || 'httpd_config.conf',
            existed: true,
            diff: res.diff,
          },
        ];
      } else {
        const res = await api.olsMultiSnapshotDiff(id);
        diffFiles = (res.files ?? []).map((f) => ({
          path: f.path,
          existed: f.status !== 'added',
          diff: f.diff,
        }));
      }
    } catch (err) {
      diffError = err instanceof ApiError ? err.message : String(err);
    } finally {
      diffLoading = false;
    }
  }

  async function handleDiffRollback() {
    if (!diffTarget || rollingBack) return;
    const { kind, id } = diffTarget;
    rollingBack = id;
    try {
      if (kind === 'single') {
        const expectedETag = structuredETag || rawETag || undefined;
        const res = await api.olsRollback(id, expectedETag);
        applyResult = res;
        if (res.epoch_bumped) appState.updateEpoch(res.policy_epoch, true);
      } else {
        await api.olsMultiRollback(id);
      }
      diffOpen = false;
      appState.toast('ok', appState.t.ols.rollbackOk);
      await loadAll();
    } catch (err) {
      diffError = err instanceof ApiError ? err.message : String(err);
      appState.toast('err', diffError);
    } finally {
      rollingBack = '';
    }
  }

  async function handleCreatePhpPool(e: SubmitEvent) {
    e.preventDefault();
    if (phpPoolBusy || !phpPoolName.trim() || !phpPoolVer) return;
    phpPoolBusy = true;
    phpPoolErr = '';
    phpPoolWarnings = [];
    try {
      const res = await api.phpPoolCreate({
        name: phpPoolName.trim(),
        version_key: phpPoolVer,
        max_conns: Number(phpPoolMaxConns) || 35,
        php_lsapi_children: Number(phpPoolChildren) || 35,
        persist_conn: phpPoolPersist,
      });
      phpPoolWarnings = res.warnings ?? [];
      appState.toast('ok', isZh ? `已创建 LSPHP 池 ${res.pool.name}` : `Created LSPHP pool ${res.pool.name}`);
      if (!phpPoolWarnings.length) phpModalOpen = false;
      await loadAll();
    } catch (err) {
      phpPoolErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      phpPoolBusy = false;
    }
  }

  function handleRawScroll(e: Event) {
    if (gutterEl) gutterEl.scrollTop = (e.currentTarget as HTMLTextAreaElement).scrollTop;
  }

  function jumpToRawLine(line: number) {
    activeTab = 'raw';
    highlightedRawLine = line;
    if (rawHighlightTimer) clearTimeout(rawHighlightTimer);
    rawHighlightTimer = setTimeout(() => (highlightedRawLine = null), 3000);
    queueMicrotask(() => {
      if (!rawEl) return;
      const lines = raw.split('\n');
      const clamped = Math.min(lines.length, Math.max(1, line));
      let pos = 0;
      for (let i = 0; i < clamped - 1; i++) pos += lines[i].length + 1;
      const computedLineHeight = Number.parseFloat(getComputedStyle(rawEl).lineHeight);
      const lineHeight =
        Number.isFinite(computedLineHeight) && computedLineHeight > 0 ? computedLineHeight : 20.625;
      const top = Math.max(0, (clamped - 4) * lineHeight);
      rawEl.focus();
      rawEl.setSelectionRange(pos, pos + (lines[clamped - 1]?.length ?? 0));
      rawEl.scrollTop = top;
      if (gutterEl) gutterEl.scrollTop = top;
    });
  }
</script>

<svelte:window
  onkeydown={(e) => {
    if (e.key === 'Escape') {
      if (phpModalOpen) phpModalOpen = false;
      else if (confirmRollbackSnap) confirmRollbackSnap = null;
    }
  }}
/>

<div class="pg-page">
  <header class="pg-header">
    <div>
      <h1 class="pg-title">{appState.t.server.title}</h1>
      <p class="pg-subtitle">{appState.t.server.subtitle}</p>
    </div>
    <div class="pg-actions">
      {#if (activeTab === 'raw' ? rawETag : structuredETag)}
        <span class="pg-badge neutral mono">ETag {shortHash(activeTab === 'raw' ? rawETag : structuredETag, 10)}</span>
      {/if}
      <button type="button" class="pg-btn subtle sm" onclick={() => { phpPoolErr = ''; phpPoolWarnings = []; phpModalOpen = true; }}>
        <Icon name="plus" size={14} />
        {isZh ? '一键创建 LSPHP 池' : 'Create LSPHP Pool'}
      </button>
      <button type="button" class="pg-btn subtle sm" onclick={() => void loadAll()}>
        <Icon name="refresh" size={14} />
        {appState.t.common.refresh}
      </button>
    </div>
  </header>

  <div class="pg-subtabs" role="tablist" aria-label={appState.t.server.title}>
    <button
      type="button"
      role="tab"
      aria-selected={activeTab === 'general'}
      class={['pg-subtab', { active: activeTab === 'general' }]}
      onclick={() => (activeTab = 'general')}
    >
      {isZh ? '常规' : 'General'}
    </button>
    <button
      type="button"
      role="tab"
      aria-selected={activeTab === 'compression'}
      class={['pg-subtab', { active: activeTab === 'compression' }]}
      onclick={() => (activeTab = 'compression')}
    >
      {isZh ? '压缩与文件格式' : 'Compression & MIME'}
    </button>
    <button
      type="button"
      role="tab"
      aria-selected={activeTab === 'tuning'}
      class={['pg-subtab', { active: activeTab === 'tuning' }]}
      onclick={() => (activeTab = 'tuning')}
    >
      {isZh ? '连接、缓冲与 QUIC' : 'Tuning & QUIC'}
    </button>
    <button
      type="button"
      role="tab"
      aria-selected={activeTab === 'security'}
      class={['pg-subtab', { active: activeTab === 'security' }]}
      onclick={() => (activeTab = 'security')}
    >
      {isZh ? '安全与限流' : 'Security & Limits'}
    </button>
    <button
      type="button"
      role="tab"
      aria-selected={activeTab === 'modules'}
      class={['pg-subtab', { active: activeTab === 'modules' }]}
      onclick={() => (activeTab = 'modules')}
    >
      {isZh ? '模块管理' : 'Modules'} ({modules.length})
    </button>
    <button
      type="button"
      role="tab"
      aria-selected={activeTab === 'raw'}
      class={['pg-subtab', { active: activeTab === 'raw' }]}
      onclick={() => (activeTab = 'raw')}
    >
      {isZh ? '源码、审计与快照' : 'Raw, Audit & Snapshots'} ({snapshots.length})
    </button>
  </div>

  {#if parseError}
    <div class="pg-alert warn" style="margin-bottom:14px">
      <Icon name="warn" size={15} />
      <span>{appState.t.ols.parseError} <code class="mono">{parseError}</code></span>
    </div>
  {/if}

  {#if configError}
    <div class="pg-alert err" style="margin-bottom:14px">
      <Icon name="error" size={15} />
      <span>{configError}</span>
      <button type="button" class="pg-btn subtle sm" onclick={() => void loadAll()}>
        {appState.t.common.reloadLatest}
      </button>
    </div>
  {/if}

  {#if applyResult}
    <div class={['pg-alert', applyResult.rolled_back ? 'err' : 'ok']} style="margin-bottom:14px">
      <Icon name={applyResult.rolled_back ? 'error' : 'check'} size={15} />
      <div class="mono" style="font-size:12px">
        <strong>
          {applyResult.rolled_back
            ? appState.t.ols.rolledBack
            : applyResult.config_test?.ok
              ? appState.t.ols.testPassed
              : appState.t.ols.testFailed}
        </strong>
        {#if applyResult.snapshot_id} · Snapshot {shortHash(applyResult.snapshot_id, 14)}{/if}
        {#if applyResult.epoch_bumped} · Epoch #{applyResult.policy_epoch}{/if}
      </div>
    </div>
  {/if}

  {#if loading}
    <div class="pg-empty">{appState.t.common.loading}</div>
  {:else if activeTab === 'general'}
    <div class="stack">
      <section class="pg-surface srv-section">
        <div class="pg-section-head">
          <h2 class="pg-section-title">{isZh ? '服务进程与标识' : 'Process & Server Identity'}</h2>
          <span class="dim mono" style="font-size:12px">{confPath}</span>
        </div>

        <div class="grid-3">
          <div class="pg-field">
            <label class="pg-field-label" for="g-name">serverName</label>
            <input id="g-name" class="pg-input mono" type="text" bind:value={general.server_name} />
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="g-workers">httpdWorkers</label>
              <FieldHint fieldKey="httpdWorkers" currentVal={general.httpd_workers} />
            </div>
            <input id="g-workers" class="pg-input mono tabular" type="text" placeholder="0 (auto)" bind:value={general.httpd_workers} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="g-prio">priority</label>
            <input id="g-prio" class="pg-input mono tabular" type="text" placeholder="0" bind:value={general.priority} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="g-user">user</label>
            <input id="g-user" class="pg-input mono" type="text" bind:value={general.user} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="g-group">group</label>
            <input id="g-group" class="pg-input mono" type="text" bind:value={general.group} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="g-email">adminEmails</label>
            <input id="g-email" class="pg-input" type="text" bind:value={general.admin_emails} />
          </div>
        </div>
      </section>

      <section class="pg-surface srv-section">
        <h2 class="pg-section-title">{isZh ? '容错、缓冲与代理头安全' : 'Resilience, Buffering & Proxy IP'}</h2>

        <div class="grid-3">
          <div class="pg-field">
            <label class="pg-field-label" for="g-restart">autoRestart</label>
            <select id="g-restart" class="pg-select" bind:value={general.auto_restart}>
              <option value="">(unset)</option>
              <option value="1">1 ({isZh ? '开启' : 'On'})</option>
              <option value="0">0 ({isZh ? '关闭' : 'Off'})</option>
            </select>
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="g-fix503">autoFix503</label>
              <FieldHint fieldKey="autoFix503" currentVal={general.auto_fix_503} />
            </div>
            <select id="g-fix503" class="pg-select" bind:value={general.auto_fix_503}>
              <option value="">(unset)</option>
              <option value="1">1 ({isZh ? '开启' : 'On'})</option>
              <option value="0">0 ({isZh ? '关闭' : 'Off'})</option>
            </select>
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="g-grace">gracefulRestartTimeout (s)</label>
            <input id="g-grace" class="pg-input mono tabular" type="text" placeholder="300" bind:value={general.graceful_restart_timeout} />
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="g-mem">inMemBufSize</label>
              <FieldHint fieldKey="inMemBufSize" currentVal={general.in_mem_buf_size} />
            </div>
            <input id="g-mem" class="pg-input mono" type="text" placeholder="120M" bind:value={general.in_mem_buf_size} />
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="g-swap">swappingDir</label>
              <FieldHint fieldKey="swappingDir" currentVal={general.swapping_dir} />
            </div>
            <input id="g-swap" class="pg-input mono" type="text" placeholder="/tmp/lshttpd/swap" bind:value={general.swapping_dir} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="g-vault">
              workerVault <span class="pg-badge neutral">{appState.t.common.readOnly}</span>
            </label>
            <input id="g-vault" class="pg-input mono" type="text" value={general.worker_vault || '—'} readonly />
          </div>
        </div>

        <div class="sub-divider">
          <div class="grid-2">
            <div class="pg-field">
              <div class="pg-field-label">
                <label for="g-ver">showVersionNumber</label>
                <FieldHint fieldKey="showVersionNumber" currentVal={general.show_version_number} />
              </div>
              <select id="g-ver" class="pg-select" bind:value={general.show_version_number}>
                <option value="">(unset)</option>
                <option value="0">0 ({isZh ? '隐藏版本号 — 安全推荐' : 'Hide version — recommended'})</option>
                <option value="1">1 ({isZh ? '仅显示 OpenLiteSpeed' : 'Server name only'})</option>
                <option value="2">2 ({isZh ? '显示完整版本号' : 'Full version'})</option>
              </select>
              <span class="pg-field-hint">
                {isZh
                  ? '隐藏版本号可降低自动化漏洞扫描器识别指纹的风险。'
                  : 'Keep at 0 to avoid disclosing exact server version fingerprints.'}
              </span>
            </div>

            <div class="pg-field">
              <div class="pg-field-label">
                <label for="g-proxyip">useIpInProxyHeader</label>
                <FieldHint fieldKey="useIpInProxyHeader" currentVal={general.use_ip_in_proxy_header} />
              </div>
              <select id="g-proxyip" class="pg-select" bind:value={general.use_ip_in_proxy_header}>
                <option value="">(unset)</option>
                <option value="0">0 ({isZh ? '直连公网，不使用代理头' : 'Direct traffic (off)'})</option>
                <option value="1">1 ({isZh ? '信任所有前置代理头' : 'Trust proxy headers'})</option>
                <option value="2">2 ({isZh ? '仅信任 allow 列表代理 — 推荐' : 'Trusted proxy list only — rec'})</option>
              </select>
              <span class="pg-field-hint">
                {isZh
                  ? '部署在 Cloudflare / CDN / 负载均衡后方时建议设为 1 或 2，否则限流与 5D 封禁将误判为 CDN IP。'
                  : 'Set 1 or 2 behind Cloudflare/CDN so rate limits and bans target real client IPs.'}
              </span>
            </div>
          </div>
        </div>
      </section>
    </div>
  {:else if activeTab === 'compression'}
    <div class="stack">
      <!-- Gzip -->
      <section class="pg-surface srv-section">
        <div class="pg-section-head">
          <div>
            <h2 class="pg-section-title">
              {isZh ? 'Gzip 压缩' : 'Gzip Compression'}
              <FieldHint fieldKey="enableGzipCompress" currentVal={compression.enable_gzip_compress} />
            </h2>
            <p class="panel-lead">
              {isZh ? '兼容所有浏览器与旧版客户端的通用文本压缩。' : 'Universally supported HTTP compression for text and scripts.'}
            </p>
          </div>
          <label class="pg-switch">
            <input
              type="checkbox"
              checked={compression.enable_gzip_compress === '1'}
              onchange={(e) =>
                (compression.enable_gzip_compress = (e.currentTarget as HTMLInputElement).checked ? '1' : '0')}
            />
            <span class="pg-switch-track"></span>
            <span class="switch-text">{compression.enable_gzip_compress === '1' ? appState.t.common.enabled : appState.t.common.disabled}</span>
          </label>
        </div>

        <div class={['grid-3', { dimmed: compression.enable_gzip_compress !== '1' }]}>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="gz-dyn-on">enableDynGzipCompress</label>
              <FieldHint fieldKey="enableDynGzipCompress" />
            </div>
            <label class="pg-switch" style="min-height:36px">
              <input
                id="gz-dyn-on"
                type="checkbox"
                checked={compression.enable_dyn_gzip_compress === '1'}
                onchange={(e) =>
                  (compression.enable_dyn_gzip_compress = (e.currentTarget as HTMLInputElement).checked ? '1' : '0')}
              />
              <span class="pg-switch-track"></span>
              <span class="switch-text">{compression.enable_dyn_gzip_compress === '1' ? 'On' : 'Off'}</span>
            </label>
          </div>

          <div class="pg-field">
            <div class="pg-field-label">
              <label for="gz-lvl">gzipCompressLevel: <strong class="mono">{compression.gzip_compress_level}</strong></label>
              <FieldHint fieldKey="gzipCompressLevel" />
            </div>
            <input
              id="gz-lvl"
              class="pg-range"
              type="range"
              min="1"
              max="9"
              value={Number(compression.gzip_compress_level || '0')}
              oninput={(e) => {
                compression.gzip_compress_level = e.currentTarget.value;
              }}
            />
          </div>

          <div class="pg-field">
            <div class="pg-field-label">
              <label for="gz-auto">gzipAutoUpdateStatic</label>
              <FieldHint fieldKey="gzipAutoUpdateStatic" />
            </div>
            <label class="pg-switch" style="min-height:36px">
              <input
                id="gz-auto"
                type="checkbox"
                checked={compression.gzip_auto_update_static === '1'}
                onchange={(e) =>
                  (compression.gzip_auto_update_static = (e.currentTarget as HTMLInputElement).checked ? '1' : '0')}
              />
              <span class="pg-switch-track"></span>
              <span class="switch-text">{compression.gzip_auto_update_static === '1' ? 'On (.gz)' : 'Off'}</span>
            </label>
          </div>

          <div class="pg-field">
            <div class="pg-field-label">
              <label for="gz-slvl">gzipStaticCompressLevel: <strong class="mono">{compression.gzip_static_compress_level}</strong></label>
              <FieldHint fieldKey="gzipStaticCompressLevel" />
            </div>
            <input
              id="gz-slvl"
              class="pg-range"
              type="range"
              min="1"
              max="9"
              value={Number(compression.gzip_static_compress_level || '0')}
              oninput={(e) => {
                compression.gzip_static_compress_level = e.currentTarget.value;
              }}
            />
          </div>

          <div class="pg-field">
            <label class="pg-field-label" for="gz-min">gzipMinFileSize</label>
            <input id="gz-min" class="pg-input mono" type="text" placeholder="300" bind:value={compression.gzip_min_file_size} />
          </div>

          <div class="pg-field">
            <label class="pg-field-label" for="gz-max">gzipMaxFileSize</label>
            <input id="gz-max" class="pg-input mono" type="text" placeholder="10M" bind:value={compression.gzip_max_file_size} />
          </div>
        </div>
      </section>

      <!-- Brotli -->
      <section class="pg-surface srv-section">
        <div class="pg-section-head">
          <div>
            <h2 class="pg-section-title">
              {isZh ? 'Brotli 压缩 (br)' : 'Brotli Compression (br)'}
              <FieldHint fieldKey="enableBrCompress" currentVal={compression.enable_br_compress} />
            </h2>
            <p class="panel-lead">
              {isZh ? 'HTTPS 下比 Gzip 平均再省 15–25% 体积；动态推荐级别为 4。' : 'Typically 15–25% smaller than Gzip over HTTPS; level 4 is recommended for dynamic responses.'}
            </p>
          </div>
        </div>

        <div class="grid-2">
          <div class="pg-field">
            <label class="pg-field-label" for="br-dyn">enableBrCompress</label>
            <select id="br-dyn" class="pg-select" bind:value={compression.enable_br_compress}>
              {#each BR_LEVELS as bl (bl.val)}
                <option value={bl.val}>{isZh ? bl.zh : bl.en}</option>
              {/each}
            </select>
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="br-static">brStaticCompressLevel: <strong class="mono">{compression.br_static_compress_level}</strong> (0–11)</label>
              <FieldHint fieldKey="brStaticCompressLevel" />
            </div>
            <input
              id="br-static"
              class="pg-range"
              type="range"
              min="0"
              max="11"
              value={Number(compression.br_static_compress_level || '0')}
              oninput={(e) => {
                compression.br_static_compress_level = e.currentTarget.value;
              }}
            />
          </div>
        </div>
      </section>

      <!-- Zstd 1.6.0 -->
      <section class="pg-surface srv-section">
        <div class="pg-section-head">
          <div>
            <h2 class="pg-section-title">
              {isZh ? 'Zstd 1.6.0 压缩 (.lzs)' : 'Zstd 1.6.0 Compression (.lzs)'}
              <FieldHint fieldKey="enableZstdCompress" currentVal={compression.enable_zstd_compress} />
            </h2>
            <p class="panel-lead">
              {isZh ? '超低解压延迟的现代压缩算法，适合高并发 API 与静态资源。' : 'Ultra-fast decompression with strong ratios for modern browsers.'}
            </p>
          </div>
          <div class="badge-group">
            <span class={['pg-badge', appState.capabilities?.has_zstd_static ? 'ok' : 'warn']}>
              {appState.capabilities?.has_zstd_static
                ? isZh
                  ? '引擎已支持 Zstd Static'
                  : 'Zstd Static supported'
                : isZh
                  ? '未检测到 Zstd Static 能力'
                  : 'Zstd Static unavailable'}
            </span>
            <label class="pg-switch">
              <input
                type="checkbox"
                checked={compression.enable_zstd_compress === '1'}
                onchange={(e) =>
                  (compression.enable_zstd_compress = (e.currentTarget as HTMLInputElement).checked ? '1' : '0')}
              />
              <span class="pg-switch-track"></span>
              <span class="switch-text">{compression.enable_zstd_compress === '1' ? appState.t.common.enabled : appState.t.common.disabled}</span>
            </label>
          </div>
        </div>

        <div class="pg-alert warn">
          <Icon name="warn" size={15} />
          <span>
            {isZh
              ? '重要提醒：必须开启 zstdAutoUpdateStatic = 1，OpenLiteSpeed 才会在首次访问静态文件时自动生成 .lzs 预压缩缓存！'
              : 'Important: zstdAutoUpdateStatic MUST be enabled (1) for OLS to auto-generate cached .lzs static files.'}
          </span>
        </div>

        <div class={['grid-3', { dimmed: compression.enable_zstd_compress !== '1' }]}>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="zs-auto">zstdAutoUpdateStatic</label>
              <FieldHint fieldKey="zstdAutoUpdateStatic" />
            </div>
            <label class="pg-switch" style="min-height:36px">
              <input
                id="zs-auto"
                type="checkbox"
                checked={compression.zstd_auto_update_static === '1'}
                onchange={(e) =>
                  (compression.zstd_auto_update_static = (e.currentTarget as HTMLInputElement).checked ? '1' : '0')}
              />
              <span class="pg-switch-track"></span>
              <span class="switch-text">{compression.zstd_auto_update_static === '1' ? '1 (On — .lzs)' : '0 (Off)'}</span>
            </label>
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="zs-lvl">
              zstdCompressLevel: <strong class="mono">{compression.zstd_compress_level}</strong> (1–19)
            </label>
            <input
              id="zs-lvl"
              class="pg-range"
              type="range"
              min="1"
              max="19"
              value={Number(compression.zstd_compress_level || '0')}
              oninput={(e) => {
                compression.zstd_compress_level = e.currentTarget.value;
              }}
            />
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="zs-slvl">zstdStaticCompressLevel: <strong class="mono">{compression.zstd_static_compress_level}</strong> (1–19)</label>
              <FieldHint fieldKey="zstdStaticCompressLevel" />
            </div>
            <input
              id="zs-slvl"
              class="pg-range"
              type="range"
              min="1"
              max="19"
              value={Number(compression.zstd_static_compress_level || '0')}
              oninput={(e) => {
                compression.zstd_static_compress_level = e.currentTarget.value;
              }}
            />
          </div>
        </div>
      </section>

      <!-- Compressible MIME Types -->
      <section class="pg-surface srv-section">
        <div class="pg-section-head">
          <div>
            <h2 class="pg-section-title">
              {isZh ? '可压缩文件类型 (compressibleTypes)' : 'Compressible MIME Types'}
              <FieldHint fieldKey="compressibleTypes" currentVal={effectiveCompressibleTypes} />
            </h2>
            <p class="panel-lead">
              {isZh
                ? '切勿加入 image/jpeg、video/*、application/zip 等已压缩二进制类型。'
                : 'Never add already-compressed formats like image/jpeg, video/*, or application/zip.'}
            </p>
          </div>
          <div class="pg-tabs" role="group" aria-label={isZh ? 'MIME 模式' : 'MIME mode'}>
            <button
              type="button"
              class={['pg-tab', { active: mimeMode === 'default' }]}
              aria-pressed={mimeMode === 'default'}
              onclick={() => (mimeMode = 'default')}
            >
              {isZh ? '使用 OLS 默认列表 (default)' : 'OLS Default (default)'}
            </button>
            <button
              type="button"
              class={['pg-tab', { active: mimeMode === 'custom' }]}
              aria-pressed={mimeMode === 'custom'}
              onclick={() => (mimeMode = 'custom')}
            >
              {isZh ? '自定义 MIME 类型' : 'Custom MIME List'}
            </button>
          </div>
        </div>

        {#if mimeMode === 'custom'}
          <div class="chip-wrap">
            {#each QUICK_MIMES as m (m)}
              <button
                type="button"
                class={['pg-chip mono', { active: selectedMimes.includes(m) }]}
                aria-pressed={selectedMimes.includes(m)}
                onclick={() => toggleMimeChip(m)}
              >
                {selectedMimes.includes(m) ? '✓ ' : '+ '}{m}
              </button>
            {/each}
          </div>

          <div class="mime-add-row">
            <input
              type="text"
              class="pg-input mono"
              style="max-width:340px"
              aria-label={isZh ? '追加自定义 MIME 类型' : 'Add custom MIME type'}
              placeholder="e.g. application/manifest+json"
              bind:value={customMimeInput}
              onkeydown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  addCustomMime();
                }
              }}
            />
            <button type="button" class="pg-btn subtle" onclick={addCustomMime}>
              <Icon name="plus" size={14} />
              {isZh ? '添加' : 'Add'}
            </button>
          </div>

          {#if selectedMimes.some((m) => !QUICK_MIMES.includes(m))}
            <div class="chip-wrap">
              {#each selectedMimes.filter((m) => !QUICK_MIMES.includes(m)) as cm (cm)}
                <button
                  type="button"
                  class="pg-chip active mono"
                  title={isZh ? '点击移除' : 'Click to remove'}
                  onclick={() => toggleMimeChip(cm)}
                >
                  {cm} ×
                </button>
              {/each}
            </div>
          {/if}
        {/if}

        <div class="mime-preview">
          <span class="dim">{isZh ? '将写入 httpd_config.conf：' : 'Written to httpd_config.conf:'}</span>
          <code class="mono">compressibleTypes {effectiveCompressibleTypes}</code>
        </div>
      </section>
    </div>
  {:else if activeTab === 'tuning'}
    <div class="stack">
      <section class="pg-surface srv-section">
        <h2 class="pg-section-title">{isZh ? '连接与 Keep-Alive' : 'Connections & Keep-Alive'}</h2>
        <div class="grid-3">
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="t-mc">maxConnections</label>
              <FieldHint fieldKey="maxConnections" />
            </div>
            <input id="t-mc" class="pg-input mono tabular" type="text" bind:value={tuning.max_connections} />
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="t-mssl">maxSSLConnections</label>
              <FieldHint fieldKey="maxSSLConnections" />
            </div>
            <input id="t-mssl" class="pg-input mono tabular" type="text" bind:value={tuning.max_ssl_connections} />
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="t-cto">connTimeout (s)</label>
              <FieldHint fieldKey="connTimeout" />
            </div>
            <input id="t-cto" class="pg-input mono tabular" type="text" bind:value={tuning.conn_timeout} />
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="t-mkar">maxKeepAliveReq</label>
              <FieldHint fieldKey="maxKeepAliveReq" />
            </div>
            <input id="t-mkar" class="pg-input mono tabular" type="text" bind:value={tuning.max_keep_alive_req} />
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="t-kato">keepAliveTimeout (s)</label>
              <FieldHint fieldKey="keepAliveTimeout" />
            </div>
            <input id="t-kato" class="pg-input mono tabular" type="text" bind:value={tuning.keep_alive_timeout} />
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="t-ska">smartKeepAlive</label>
              <FieldHint fieldKey="smartKeepAlive" />
            </div>
            <select id="t-ska" class="pg-select" bind:value={tuning.smart_keep_alive}>
              <option value="">(unset)</option>
              <option value="0">0 ({isZh ? '关闭' : 'Off'})</option>
              <option value="1">1 ({isZh ? '开启' : 'On'})</option>
            </select>
          </div>
        </div>
      </section>

      <section class="pg-surface srv-section">
        <h2 class="pg-section-title">{isZh ? '请求与响应缓冲限制' : 'Request & Response Buffers'}</h2>
        <div class="grid-3">
          <div class="pg-field">
            <label class="pg-field-label" for="t-urllen">maxReqURLLen</label>
            <input id="t-urllen" class="pg-input mono tabular" type="text" placeholder="32768" bind:value={tuning.max_req_url_len} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="t-hdr">maxReqHeaderSize</label>
            <input id="t-hdr" class="pg-input mono tabular" type="text" placeholder="65536" bind:value={tuning.max_req_header_size} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="t-body">maxReqBodySize</label>
            <input id="t-body" class="pg-input mono" type="text" placeholder="2047M" bind:value={tuning.max_req_body_size} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="t-dhdr">maxDynRespHeaderSize</label>
            <input id="t-dhdr" class="pg-input mono tabular" type="text" placeholder="32768" bind:value={tuning.max_dyn_resp_header_size} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="t-dresp">maxDynRespSize</label>
            <input id="t-dresp" class="pg-input mono" type="text" placeholder="2047M" bind:value={tuning.max_dyn_resp_size} />
          </div>
        </div>
      </section>

      <section class="pg-surface srv-section">
        <h2 class="pg-section-title">{isZh ? '静态文件加速' : 'Static File Acceleration'}</h2>
        <div class="grid-4">
          <div class="pg-field">
            <label class="pg-field-label" for="t-sf">useSendfile</label>
            <select id="t-sf" class="pg-select" bind:value={tuning.use_sendfile}>
              <option value="">(unset)</option>
              <option value="1">1 (On)</option>
              <option value="0">0 (Off)</option>
            </select>
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="t-mmap">enableMMAP</label>
            <select id="t-mmap" class="pg-select" bind:value={tuning.enable_mmap}>
              <option value="">(unset)</option>
              <option value="1">1 (On)</option>
              <option value="0">0 (Off)</option>
            </select>
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="t-memc">totalInMemCacheSize</label>
            <input id="t-memc" class="pg-input mono" type="text" placeholder="20M" bind:value={tuning.total_in_mem_cache_size} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="t-mmapc">totalMMapCacheSize</label>
            <input id="t-mmapc" class="pg-input mono" type="text" placeholder="40M" bind:value={tuning.total_mmap_cache_size} />
          </div>
        </div>
      </section>

      <section class="pg-surface srv-section">
        <div class="pg-section-head">
          <div>
            <h2 class="pg-section-title">
              {isZh ? 'QUIC / HTTP3 与全局 TLS' : 'QUIC / HTTP3 & Global TLS'}
              <FieldHint fieldKey="quicEnable" currentVal={tuning.quic_enable} />
            </h2>
            <p class="panel-lead">
              {isZh ? '开启后请确认防火墙已放行 UDP/443。' : 'Ensure UDP/443 is open in your firewall when HTTP/3 is enabled.'}
            </p>
          </div>
          <label class="pg-switch">
            <input
              type="checkbox"
              checked={tuning.quic_enable === '1'}
              onchange={(e) => (tuning.quic_enable = (e.currentTarget as HTMLInputElement).checked ? '1' : '0')}
            />
            <span class="pg-switch-track"></span>
            <span class="switch-text">quicEnable = {tuning.quic_enable || '0'}</span>
          </label>
        </div>

        <div class="grid-3">
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="q-ver">quicVersions</label>
              <FieldHint fieldKey="quicVersions" />
            </div>
            <input id="q-ver" class="pg-input mono" type="text" placeholder="h3" bind:value={tuning.quic_versions} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="q-ms">quicMaxStreams</label>
            <input id="q-ms" class="pg-input mono tabular" type="text" placeholder="100" bind:value={tuning.quic_max_streams} />
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="q-shm">quicShmDir</label>
              <FieldHint fieldKey="quicShmDir" />
            </div>
            <input id="q-shm" class="pg-input mono" type="text" placeholder="/dev/shm" bind:value={tuning.quic_shm_dir} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="q-hs">quicHandshakeTimeout (s)</label>
            <input id="q-hs" class="pg-input mono tabular" type="text" placeholder="10" bind:value={tuning.quic_handshake_timeout} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="q-idle">quicIdleTimeout (s)</label>
            <input id="q-idle" class="pg-input mono tabular" type="text" placeholder="30" bind:value={tuning.quic_idle_timeout} />
          </div>
        </div>

        <div class="pqc-banner">
          <Icon name="lock" size={16} />
          <div class="pqc-copy">
            <div class="pqc-title">
              <strong>BoringSSL PQC · X25519MLKEM768</strong>
              <span class={['pg-badge', appState.capabilities?.has_pqc ? 'ok' : 'neutral']}>
                {appState.capabilities?.has_pqc
                  ? isZh
                    ? '已就绪'
                    : 'Active'
                  : isZh
                    ? '当前构建未启用'
                    : 'Unavailable'}
              </span>
            </div>
            <span class="dim" style="font-size:12.5px">
              {isZh
                ? 'LiteHTTPD Full 在 TLS 1.3 与 HTTP/3 下默认启用后量子混合密钥交换，防御先窃取后解密攻击。'
                : 'LiteHTTPD Full enables hybrid post-quantum key exchange by default on TLS 1.3 and HTTP/3.'}
            </span>
          </div>
        </div>
      </section>
    </div>
  {:else if activeTab === 'security'}
    <div class="stack">
      <section class="pg-surface srv-section">
        <h2 class="pg-section-title">{isZh ? '全局 IP 访问控制 (accessControl)' : 'Global IP Access Control'}</h2>
        <div class="grid-2">
          <div class="pg-field">
            <label class="pg-field-label" for="ac-allow">allow</label>
            <input id="ac-allow" class="pg-input mono" type="text" placeholder="ALL" bind:value={security.access_control.allow} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="ac-deny">deny</label>
            <input id="ac-deny" class="pg-input mono" type="text" placeholder="e.g. 203.0.113.0/24" bind:value={security.access_control.deny} />
          </div>
        </div>
      </section>

      <section class="pg-surface srv-section">
        <div class="pg-section-head">
          <h2 class="pg-section-title">
            {isZh ? '单 IP 限流与防 DDoS (perClientConnLimit)' : 'Per-Client Connection Limit'}
            <FieldHint fieldKey="perClientConnLimit" />
          </h2>
        </div>
        <div class="grid-4">
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="pc-s">staticReqPerSec</label>
              <FieldHint fieldKey="staticReqPerSec" />
            </div>
            <input id="pc-s" class="pg-input mono tabular" type="text" bind:value={security.per_client_conn_limit.static_req_per_sec} />
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="pc-d">dynReqPerSec</label>
              <FieldHint fieldKey="dynReqPerSec" />
            </div>
            <input id="pc-d" class="pg-input mono tabular" type="text" bind:value={security.per_client_conn_limit.dyn_req_per_sec} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="pc-ob">outBandwidth (B/s)</label>
            <input id="pc-ob" class="pg-input mono tabular" type="text" bind:value={security.per_client_conn_limit.out_bandwidth} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="pc-ib">inBandwidth (B/s)</label>
            <input id="pc-ib" class="pg-input mono tabular" type="text" bind:value={security.per_client_conn_limit.in_bandwidth} />
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="pc-soft">softLimit</label>
              <FieldHint fieldKey="softLimit" />
            </div>
            <input id="pc-soft" class="pg-input mono tabular" type="text" bind:value={security.per_client_conn_limit.soft_limit} />
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="pc-hard">hardLimit</label>
              <FieldHint fieldKey="hardLimit" />
            </div>
            <input id="pc-hard" class="pg-input mono tabular" type="text" bind:value={security.per_client_conn_limit.hard_limit} />
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <label for="pc-grace">gracePeriod (s)</label>
              <FieldHint fieldKey="gracePeriod" />
            </div>
            <input id="pc-grace" class="pg-input mono tabular" type="text" bind:value={security.per_client_conn_limit.grace_period} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="pc-ban">banPeriod (s)</label>
            <input id="pc-ban" class="pg-input mono tabular" type="text" bind:value={security.per_client_conn_limit.ban_period} />
          </div>
        </div>
      </section>

      <section class="pg-surface srv-section">
        <h2 class="pg-section-title">{isZh ? '文件符号链接与权限检查 (fileAccessControl)' : 'File Access Control'}</h2>
        <div class="grid-4">
          <div class="pg-field">
            <label class="pg-field-label" for="fac-fsl">followSymbolLink</label>
            <select id="fac-fsl" class="pg-select" bind:value={security.file_access_control.follow_symbol_link}>
              <option value="">(unset)</option>
              <option value="1">1 (Yes)</option>
              <option value="0">0 (No)</option>
            </select>
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="fac-csl">checkSymbolLink</label>
            <select id="fac-csl" class="pg-select" bind:value={security.file_access_control.check_symbol_link}>
              <option value="">(unset)</option>
              <option value="1">1 (Yes)</option>
              <option value="0">0 (No)</option>
            </select>
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="fac-req">requiredPermissionMask</label>
            <input id="fac-req" class="pg-input mono" type="text" placeholder="000" bind:value={security.file_access_control.required_permission_mask} />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="fac-res">restrictedPermissionMask</label>
            <input id="fac-res" class="pg-input mono" type="text" placeholder="000" bind:value={security.file_access_control.restricted_permission_mask} />
          </div>
        </div>
      </section>
    </div>
  {:else if activeTab === 'modules'}
    <div class="stack">
      <div class="pg-section-head">
        <div>
          <h2 class="pg-section-title">{isZh ? '已加载模块配置块' : 'httpd_config.conf Modules'}</h2>
          <p class="panel-lead">
            {isZh
              ? '开关模块 ls_enabled 或编辑 param 参数；如需彻底移除非核心模块块，请切换至「源码、审计与快照」编辑。'
              : 'Toggle ls_enabled or edit module param keys; to remove a non-core module block permanently, edit in Raw Config.'}
          </p>
        </div>
        <button type="button" class="pg-btn subtle sm" onclick={() => (showAddModule = !showAddModule)}>
          <Icon name="plus" size={14} />
          {isZh ? '新增模块' : 'Add Module'}
        </button>
      </div>

      {#if showAddModule}
        <section class="pg-surface add-mod-bar">
          <div class="pg-field" style="flex:1;min-width:180px">
            <label class="pg-field-label" for="new-mod-name">{isZh ? '模块名称' : 'Module Name'}</label>
            <input id="new-mod-name" class="pg-input mono" type="text" bind:value={newModName} placeholder="e.g. cache" />
          </div>
          <div class="pg-field" style="width:140px">
            <label class="pg-field-label" for="new-mod-en">ls_enabled</label>
            <select id="new-mod-en" class="pg-select" bind:value={newModEnabled}>
              <option value="1">1 (On)</option>
              <option value="0">0 (Off)</option>
            </select>
          </div>
          <button type="button" class="pg-btn primary" style="align-self:flex-end;min-height:36px" onclick={addNewModule}>
            {isZh ? '添加到列表' : 'Add'}
          </button>
        </section>
      {/if}

      {#if modules.length === 0}
        <div class="pg-empty">{isZh ? 'httpd_config.conf 中暂无 module 配置块。' : 'No module blocks found.'}</div>
      {:else}
        {#each modules as mod, mi (mod.name)}
          <section class="pg-surface srv-section">
            <div class="pg-section-head">
              <div class="badge-group">
                <strong class="mono" style="font-size:15px">{mod.name}</strong>
                {#if mod.name === 'litehttpd_htaccess'}
                  <span class="pg-badge accent">{isZh ? '核心引擎' : 'Core'}</span>
                {/if}
                {#if mod.isNew}
                  <span class="pg-badge warn">{isZh ? '待保存' : 'Unsaved'}</span>
                {/if}
              </div>
              <div class="badge-group">
                <label class="pg-switch">
                  <input
                    type="checkbox"
                    checked={mod.ls_enabled === '1'}
                    onchange={(e) => (mod.ls_enabled = (e.currentTarget as HTMLInputElement).checked ? '1' : '0')}
                  />
                  <span class="pg-switch-track"></span>
                  <span class="switch-text">ls_enabled = {mod.ls_enabled}</span>
                </label>
                <button type="button" class="pg-btn subtle sm" onclick={() => addModuleParam(mi)}>
                  <Icon name="plus" size={12} />
                  param
                </button>
                {#if mod.name !== 'litehttpd_htaccess'}
                  <button
                    type="button"
                    class="pg-btn ghost sm"
                    title={isZh ? '跳转至源码页移除该模块块' : 'Open Raw config to delete block'}
                    onclick={() => {
                      mod.ls_enabled = '0';
                      appState.toast(
                        'info',
                        isZh
                          ? `已将 ${mod.name} 设为停用 (0)，保存即可生效；若需彻底删除块请前往源码页。`
                          : `Disabled ${mod.name}; save to apply, or remove the block in Raw Config.`,
                      );
                    }}
                  >
                    <Icon name="trash" size={13} />
                  </button>
                {/if}
              </div>
            </div>

            {#if mod.params.length > 0}
              <div class="mod-params">
                {#each mod.params as kv, pi (`${mod.name}:${pi}`)}
                  <div class="mod-param-row">
                    <input
                      type="text"
                      class="pg-input mono"
                      placeholder="key"
                      aria-label={`${mod.name} param key ${pi + 1}`}
                      bind:value={kv.key}
                    />
                    <input
                      type="text"
                      class="pg-input mono"
                      placeholder="value"
                      aria-label={`${mod.name} param value ${pi + 1}`}
                      bind:value={kv.value}
                    />
                    <button
                      type="button"
                      class="pg-btn ghost sm"
                      aria-label={appState.t.common.delete}
                      onclick={() => removeModuleParam(mi, pi)}
                    >
                      <Icon name="x" size={14} />
                    </button>
                  </div>
                {/each}
              </div>
            {/if}
          </section>
        {/each}
      {/if}
      <!-- LSPHP Runtime Pools Summary inside Modules/ExtApps tab -->
      <section class="pg-surface srv-section">
        <div class="pg-section-head">
          <div>
            <h2 class="pg-section-title">
              <Icon name="code" size={15} />
              {isZh ? 'LSPHP 运行时池 (ExtApps)' : 'LSPHP Runtime Pools (ExtApps)'}
            </h2>
            <p class="panel-lead">
              {isZh
                ? '自动探测已安装的 lsphp74..85 二进制；创建全局 LSAPI 池时默认关闭 persistConn 以防 LHT-OLS-001 worker 饿死。'
                : 'Auto-detects installed lsphp74..85 binaries; defaults persistConn=0 to prevent LHT-OLS-001 worker starvation.'}
            </p>
          </div>
          <button type="button" class="pg-btn primary sm" onclick={() => { phpPoolErr = ''; phpPoolWarnings = []; phpModalOpen = true; }}>
            <Icon name="plus" size={13} />
            {isZh ? '一键创建 LSPHP 运行时池' : 'One-Click LSPHP Pool'}
          </button>
        </div>

        {#if phpInventory}
          <div class="row" style="gap:6px; flex-wrap:wrap">
            {#each phpInventory.versions as v (v.key)}
              <span class={['pg-badge mono', v.installed && v.safe ? 'ok' : v.installed ? 'warn' : 'neutral']}>
                {v.key}{v.exact_version ? ` ${v.exact_version}` : v.installed ? '' : isZh ? ' 未安装' : ' missing'}
              </span>
            {/each}
          </div>
          {#if phpInventory.pools.length > 0}
            <div class="pg-table-wrap">
              <table class="pg-table">
                <thead>
                  <tr>
                    <th>{isZh ? '池名称' : 'Pool'}</th>
                    <th>Socket</th>
                    <th>maxConns / children</th>
                    <th>persistConn</th>
                    <th>{isZh ? '告警' : 'Warnings'}</th>
                  </tr>
                </thead>
                <tbody>
                  {#each phpInventory.pools as pool (pool.name)}
                    <tr>
                      <td class="mono" style="font-weight:600">{pool.name}</td>
                      <td class="mono dim">{pool.address}</td>
                      <td class="mono tabular">{pool.max_conns} / {pool.php_lsapi_children}</td>
                      <td>
                        <span class={['pg-badge mono', pool.persist_conn === '1' ? 'warn' : 'ok']}>
                          {pool.persist_conn === '1' ? '1' : '0'}
                        </span>
                      </td>
                      <td class="mono" style="font-size:11.5px; color:var(--amber-ink)">
                        {pool.warnings?.length ? pool.warnings.join('; ') : '—'}
                      </td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
        {/if}
      </section>
    </div>
  {:else}
    <!-- Raw, Audit & Snapshots -->
    <div class="stack">
      <section class="pg-editor">
        <div class="editor-head">
          <span class="mono dim" style="font-size:12px">{confPath || 'httpd_config.conf'}</span>
          <div class="badge-group">
            <input
              type="text"
              class="pg-input"
              style="min-height:30px;width:200px;font-size:12.5px"
              aria-label={appState.t.ols.noteLabel}
              bind:value={note}
              placeholder={appState.t.ols.notePlaceholder}
            />
            <button type="button" class="pg-btn subtle sm" disabled={auditing} onclick={() => void runAudit()}>
              <Icon name="search" size={13} />
              {appState.t.ols.auditBtn}
            </button>
            <button type="button" class="pg-btn primary sm" disabled={saving || !rawETag} onclick={() => void applyRaw()}>
              <Icon name="check" size={13} />
              {saving ? appState.t.ols.applying : appState.t.ols.applyBtn}
            </button>
          </div>
        </div>
        <div class="editor-shell">
          <div class="editor-gutter mono tabular" bind:this={gutterEl} aria-hidden="true">
            {#each Array.from({ length: rawLineCount }, (_, i) => i + 1) as ln (ln)}
              <div class={['gutter-line', { hit: highlightedRawLine === ln }]}>{ln}</div>
            {/each}
          </div>
          <textarea
            bind:this={rawEl}
            class="editor-area mono"
            aria-label="Raw httpd_config.conf editor"
            spellcheck="false"
            bind:value={raw}
            onscroll={handleRawScroll}
          ></textarea>
        </div>
      </section>

      <!-- Audit options & panel -->
      <section class="pg-surface srv-section">
        <div class="pg-section-head">
          <h2 class="pg-section-title">
            <Icon name="shield" size={15} />
            {appState.t.ols.auditPanelTitle}
          </h2>
          <div class="badge-group">
            <input
              type="text"
              class="pg-input mono"
              style="min-height:32px;width:240px;font-size:12.5px"
              bind:value={wpRoot}
              placeholder={appState.t.ols.wpRootPlaceholder}
              aria-label={appState.t.ols.wpRootLabel}
            />
            <label class="pg-switch">
              <input type="checkbox" bind:checked={strictAudit} />
              <span class="pg-switch-track"></span>
              <span class="switch-text">{isZh ? '严格审计' : 'Strict'}</span>
            </label>
          </div>
        </div>
        {#if auditError}
          <div class="pg-alert warn">
            <Icon name="warn" size={15} />
            <span class="mono">{auditError}</span>
          </div>
        {:else if auditReport}
          <AuditPanel report={auditReport} onSelectLine={jumpToRawLine} />
        {:else}
          <div class="dim" style="font-size:13px">
            {isZh ? '点击上方「配置审计」执行 litehttpd-audit --ols-config 体检。' : 'Click "Audit Config" to run litehttpd-audit --ols-config.'}
          </div>
        {/if}
      </section>

      <!-- Snapshots table (Single & Multi-file) -->
      <section class="pg-surface srv-section">
        <div class="pg-section-head">
          <h2 class="pg-section-title">
            <Icon name="history" size={15} />
            {appState.t.ols.tabSnapshots}
          </h2>
          <div class="pg-tabs" role="tablist" aria-label={isZh ? '快照类型' : 'Snapshot mode'}>
            <button
              type="button"
              role="tab"
              aria-selected={snapMode === 'single'}
              class={['pg-tab', { active: snapMode === 'single' }]}
              onclick={() => (snapMode = 'single')}
            >
              {isZh ? '单文件快照' : 'Single-file'} ({snapshots.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={snapMode === 'multi'}
              class={['pg-tab', { active: snapMode === 'multi' }]}
              onclick={() => (snapMode = 'multi')}
            >
              {isZh ? '多文件事务快照' : 'Multi-file'} ({multiSnapshots.length})
            </button>
          </div>
        </div>

        {#if snapMode === 'single'}
          <div class="pg-table-wrap">
            <table class="pg-table">
              <thead>
                <tr>
                  <th>{appState.t.ols.snapColId}</th>
                  <th>{appState.t.ols.snapColTime}</th>
                  <th>{appState.t.ols.snapColSize}</th>
                  <th>{appState.t.ols.snapColSha}</th>
                  <th>{appState.t.ols.snapColNote}</th>
                  <th class="col-right">{appState.t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {#if snapshots.length === 0}
                  <tr>
                    <td colspan="6" class="dim" style="text-align:center;padding:22px">
                      {appState.t.ols.emptySnapshots}
                    </td>
                  </tr>
                {:else}
                  {#each snapshots as snap (snap.id)}
                    <tr>
                      <td class="mono">{snap.id}</td>
                      <td class="mono tabular dim">{fmtTime(snap.created_at)}</td>
                      <td class="mono tabular">{fmtBytes(snap.size)}</td>
                      <td class="mono dim">{shortHash(snap.sha256, 12)}</td>
                      <td>{snap.note || '—'}</td>
                      <td class="col-right">
                        <div class="row" style="gap:6px; justify-content:flex-end">
                          <button
                            type="button"
                            class="pg-btn ghost sm"
                            onclick={() => void openSnapshotDiff('single', snap.id, snap.note)}
                          >
                            {isZh ? '查看 Diff' : 'View Diff'}
                          </button>
                          <button
                            type="button"
                            class="pg-btn subtle sm"
                            disabled={rollingBack === snap.id}
                            onclick={() => (confirmRollbackSnap = snap)}
                          >
                            <Icon name="undo" size={13} />
                            {rollingBack === snap.id ? (isZh ? '回滚中…' : 'Rolling back…') : appState.t.ols.rollbackBtn}
                          </button>
                        </div>
                      </td>
                    </tr>
                  {/each}
                {/if}
              </tbody>
            </table>
          </div>
        {:else}
          <div class="pg-table-wrap">
            <table class="pg-table">
              <thead>
                <tr>
                  <th>{appState.t.ols.snapColId}</th>
                  <th>{appState.t.ols.snapColTime}</th>
                  <th>{isZh ? '包含文件' : 'Files'}</th>
                  <th>{appState.t.ols.snapColNote}</th>
                  <th class="col-right">{appState.t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {#if multiSnapshots.length === 0}
                  <tr>
                    <td colspan="5" class="dim" style="text-align:center;padding:22px">
                      {isZh ? '暂无多文件事务快照。' : 'No multi-file snapshots yet.'}
                    </td>
                  </tr>
                {:else}
                  {#each multiSnapshots as ms (ms.id)}
                    <tr>
                      <td class="mono">{ms.id}</td>
                      <td class="mono tabular dim">{fmtTime(ms.created_at)}</td>
                      <td class="mono" style="font-size:12px">
                        <span class="pg-badge neutral">{ms.files.length}</span>
                        <span class="dim" style="margin-left:6px">{ms.files.slice(0, 2).join(', ')}{ms.files.length > 2 ? '…' : ''}</span>
                      </td>
                      <td>{ms.note || '—'}</td>
                      <td class="col-right">
                        <button
                          type="button"
                          class="pg-btn subtle sm"
                          disabled={rollingBack === ms.id}
                          onclick={() => void openSnapshotDiff('multi', ms.id, ms.note)}
                        >
                          {isZh ? '查看 Diff / 回滚' : 'View Diff / Rollback'}
                        </button>
                      </td>
                    </tr>
                  {/each}
                {/if}
              </tbody>
            </table>
          </div>
        {/if}
      </section>
    </div>
  {/if}

  <!-- Shared Sticky Bottom Apply Bar for Structured Tabs -->
  {#if !loading && activeTab !== 'raw'}
    <div class="sticky-apply">
      <div class="sticky-apply-left">
        <input
          type="text"
          class="pg-input note-input"
          aria-label={appState.t.ols.noteLabel}
          bind:value={note}
          placeholder={appState.t.ols.notePlaceholder}
        />
        <label class="pg-switch">
          <input type="checkbox" bind:checked={strictAudit} />
          <span class="pg-switch-track"></span>
          <span class="switch-text">{isZh ? '存在 Error 阻止保存' : 'Strict audit'}</span>
        </label>
      </div>
      <button type="button" class="pg-btn primary" disabled={saving || !structuredETag} onclick={() => void applyStructured()}>
        <Icon name="check" size={15} />
        {saving ? appState.t.ols.applying : isZh ? '保存并原子应用' : 'Save & Apply Atomically'}
      </button>
    </div>
  {/if}
</div>

<!-- Rollback Confirmation Modal -->
{#if confirmRollbackSnap}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="rb-title">
      <div class="pg-modal-head">
        <h3 id="rb-title" class="pg-modal-title">{appState.t.ols.rollbackConfirmTitle}</h3>
        <button
          type="button"
          class="pg-btn ghost sm"
          aria-label={appState.t.common.close}
          onclick={() => (confirmRollbackSnap = null)}
        >
          <Icon name="x" size={15} />
        </button>
      </div>
      <div class="pg-modal-body stack" style="gap:10px">
        <p style="margin:0">{appState.t.ols.rollbackConfirmDesc}</p>
        <div class="mono dim" style="font-size:12.5px">
          {confirmRollbackSnap.id} ({confirmRollbackSnap.note || '—'})
        </div>
      </div>
      <div class="pg-modal-foot">
        <button type="button" class="pg-btn subtle" onclick={() => (confirmRollbackSnap = null)}>
          {appState.t.common.cancel}
        </button>
        <button type="button" class="pg-btn primary" onclick={() => void confirmRollback()}>
          {appState.t.ols.rollbackBtn}
        </button>
      </div>
    </div>
  </div>
{/if}

<!-- Unified Diff Viewer Modal (Single & Multi-file snapshots) -->
<DiffViewerModal
  open={diffOpen}
  title={diffTitle}
  subtitle={diffSubtitle}
  files={diffFiles}
  loading={diffLoading}
  error={diffError}
  rollingBack={Boolean(diffTarget && rollingBack === diffTarget.id)}
  onRollback={() => void handleDiffRollback()}
  onClose={() => (diffOpen = false)}
/>

<!-- One-Click LSPHP Runtime Pool Modal -->
{#if phpModalOpen}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="php-pool-title">
      <div class="pg-modal-head">
        <h3 id="php-pool-title" class="pg-modal-title">
          {isZh ? '一键创建 LSPHP 运行时池' : 'Create LSPHP Runtime Pool'}
        </h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (phpModalOpen = false)}>
          <Icon name="x" size={15} />
        </button>
      </div>
      <form onsubmit={handleCreatePhpPool}>
        <div class="pg-modal-body stack" style="gap:12px">
          <div class="pg-alert info" style="font-size:12px">
            <Icon name="info" size={14} />
            <span>
              {isZh
                ? 'LHT-OLS-001 防饿死提示：多 worker 场景下建议保持 persistConn=0 且 PHP_LSAPI_CHILDREN ≥ maxConns，Unix Socket 路径长度严格限制 < 104 字节。'
                : 'LHT-OLS-001 advisory: keep persistConn=0 and PHP_LSAPI_CHILDREN >= maxConns; Unix socket path must be < 104 bytes.'}
            </span>
          </div>
          {#if phpPoolErr}
            <div class="pg-alert err">
              <Icon name="error" size={14} />
              <span class="mono">{phpPoolErr}</span>
            </div>
          {/if}
          {#if phpPoolWarnings.length > 0}
            <div class="pg-alert warn mono" style="font-size:12px">
              <Icon name="warn" size={14} />
              <div>
                {#each phpPoolWarnings as w, i (i)}
                  <div>{w}</div>
                {/each}
              </div>
            </div>
          {/if}
          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="php-pool-name">{isZh ? '池名称 (ExtApp)' : 'Pool Name'}</label>
              <input id="php-pool-name" class="pg-input mono" bind:value={phpPoolName} required />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="php-pool-ver">{isZh ? '已安装版本' : 'Installed Version'}</label>
              <select id="php-pool-ver" class="pg-select mono" bind:value={phpPoolVer} required>
                {#each (phpInventory?.versions ?? []).filter((v) => v.installed) as v (v.key)}
                  <option value={v.key} disabled={!v.safe}>
                    {v.key}{v.exact_version ? ` (${v.exact_version})` : ''}{v.safe ? '' : ' — unsafe'}
                  </option>
                {/each}
              </select>
            </div>
          </div>
          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="php-pool-max">maxConns</label>
              <input id="php-pool-max" class="pg-input mono tabular" type="number" min="1" max="500" bind:value={phpPoolMaxConns} />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="php-pool-children">PHP_LSAPI_CHILDREN</label>
              <input id="php-pool-children" class="pg-input mono tabular" type="number" min="1" max="500" bind:value={phpPoolChildren} />
            </div>
          </div>
          <label class="pg-switch">
            <input type="checkbox" bind:checked={phpPoolPersist} />
            <span class="pg-switch-track"></span>
            <span>{isZh ? '启用持久连接 persistConn（不推荐，可能触发 LHT-OLS-001）' : 'Enable persistConn (not recommended; LHT-OLS-001)'}</span>
          </label>
        </div>
        <div class="pg-modal-foot">
          <button type="button" class="pg-btn subtle" onclick={() => (phpModalOpen = false)}>{appState.t.common.close}</button>
          <button type="submit" class="pg-btn primary" disabled={phpPoolBusy || !phpPoolVer}>
            {phpPoolBusy ? appState.t.common.saving : isZh ? '创建运行时池' : 'Create Pool'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<style>
  .srv-section {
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

  .sub-divider {
    padding-top: 14px;
    border-top: 1px solid var(--line);
  }

  .dimmed {
    opacity: 0.56;
  }

  .switch-text {
    font-size: 12.5px;
    color: var(--ink-2);
    white-space: nowrap;
  }

  .badge-group {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .chip-wrap {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .pg-range {
    width: 100%;
    accent-color: var(--accent);
    cursor: pointer;
    margin-top: 6px;
  }

  .mime-add-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .mime-preview {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    padding: 9px 12px;
    border-radius: var(--radius-sm);
    background: var(--code-bg);
    font-size: 12.5px;
    overflow-wrap: anywhere;
  }

  .pqc-banner {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 12px 14px;
    border-radius: var(--radius-md);
    background: var(--bg);
  }

  .pqc-copy {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .pqc-title {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    font-size: 13.5px;
  }

  .add-mod-bar {
    display: flex;
    align-items: flex-end;
    gap: 10px;
    flex-wrap: wrap;
  }

  .mod-params {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding-top: 10px;
    border-top: 1px solid var(--line);
  }

  .mod-param-row {
    display: grid;
    grid-template-columns: minmax(120px, 1fr) minmax(160px, 2fr) auto;
    gap: 8px;
    align-items: center;
  }

  .editor-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 9px 14px;
    background: var(--surface);
    border-bottom: 1px solid var(--line);
    flex-wrap: wrap;
  }

  .editor-shell {
    display: flex;
    height: 440px;
    overflow: hidden;
    background: var(--code-bg);
  }

  .editor-gutter {
    width: 52px;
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

  .sticky-apply {
    position: sticky;
    bottom: 14px;
    z-index: 20;
    margin-top: 20px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    padding: 12px 16px;
    border-radius: var(--radius-lg);
    background: var(--topbar-bg);
    backdrop-filter: blur(12px);
    -webkit-backdrop-filter: blur(12px);
    border: 1px solid var(--line-strong);
    box-shadow: var(--shadow-float);
  }

  .sticky-apply-left {
    display: flex;
    align-items: center;
    gap: 12px;
    flex: 1;
    min-width: 240px;
    flex-wrap: wrap;
  }

  .note-input {
    max-width: 320px;
    min-height: 34px;
    font-size: 13px;
  }

  @media (max-width: 640px) {
    .mod-param-row {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
