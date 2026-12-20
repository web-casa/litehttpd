<script lang="ts">
  import { api, ApiError } from '../api';
  import { appState } from '../state.svelte';
  import type {
    AccessList,
    DNSProviderView,
    ListenerBinding,
    ListenerConfig,
    MultiApplyResult,
    PHPInventory,
    RoutePreview,
    Site,
    TLSAuditReport,
    VHostContext,
    VHostDetail,
    VHostWebSocket,
  } from '../types';
  import FieldHint from './FieldHint.svelte';
  import Icon from './Icon.svelte';
  import TLSAuditPanel from './TLSAuditPanel.svelte';

  type DetailTab =
    | 'general'
    | 'bindings'
    | 'ssl'
    | 'contexts'
    | 'rewrite'
    | 'websockets'
    | 'expires'
    | 'logs';

  let {
    siteName,
    onBack,
  }: {
    siteName: string;
    onBack: () => void;
  } = $props();

  let isZh = $derived(appState.locale === 'zh');
  let tTls = $derived(appState.t.tlsAudit);
  let tDns = $derived(appState.t.dns);

  let activeTab = $state<DetailTab>('general');
  let loading = $state(true);
  let loadError = $state('');
  let conflictState = $state(false);
  let saving = $state(false);
  let saveError = $state('');
  let applyResult = $state.raw<MultiApplyResult | null>(null);

  let site = $state.raw<Site | null>(null);
  let detail = $state<VHostDetail | null>(null);
  let vhconfRaw = $state('');
  let vhconfETag = $state('');
  let httpdETag = $state('');
  let listeners = $state.raw<ListenerConfig[]>([]);
  let listenersLoaded = $state(false);
  let bindingMap = $state<Record<string, { enabled: boolean; domains: string }>>({});
  let dirty = $state(false);
  let showLegacyTls = $state(false);
  let showRawConf = $state(false);

  // ACME & custom SSL
  let issuingSSL = $state(false);
  let sslChallenge = $state<'http-01' | 'dns-01'>('http-01');
  let sslProviderId = $state('');
  let sslIncludeWildcard = $state(false);
  let sslForce = $state(false);
  let dnsProviders = $state.raw<DNSProviderView[]>([]);
  let accessLists = $state.raw<AccessList[]>([]);
  let selectedAccessListId = $state('');
  let accessListSaving = $state(false);
  let phpInventory = $state.raw<PHPInventory | null>(null);
  let selectedPhpVersion = $state('');
  let phpSaving = $state(false);
  let phpWarnings = $state<string[]>([]);
  let tlsAuditBusy = $state(false);
  let tlsAuditErr = $state('');
  let tlsAuditReport = $state.raw<TLSAuditReport | null>(null);
  let loadSeq = 0;
  let tlsAuditSeq = 0;
  let showCustomSSL = $state(false);
  let customCertPem = $state('');
  let customKeyPem = $state('');
  let customChainPem = $state('');
  let customSSLSaving = $state(false);
  let customSSLError = $state('');

  // Context modal state
  let ctxModalOpen = $state(false);
  let ctxEditIndex = $state(-1);
  let ctxDraft = $state<VHostContext>({
    uri: '',
    type: 'proxy',
    location: '',
    handler: '',
    allow_browse: '1',
    add_default_charset: 'off',
    extra_headers: '',
    enable_expires: '',
    expires_default: '',
    status_code: '',
    strip_prefix: false,
  });
  let ctxError = $state('');
  let ctxPreviewReqPath = $state('');
  let ctxPreview = $state.raw<RoutePreview | null>(null);
  let ctxPreviewBusy = $state(false);

  // WebSocket modal state
  let wsModalOpen = $state(false);
  let wsEditIndex = $state(-1);
  let wsDraft = $state<VHostWebSocket>({ uri: '/ws', address: '127.0.0.1:8080' });
  let wsError = $state('');

  // Expires by type visual rows
  interface ExpiresRuleRow {
    id: number;
    mime: string;
    value: string;
  }
  let expiresRowSeq = 1;
  let expiresRows = $state<ExpiresRuleRow[]>([]);

  const EXPIRES_PRESETS = ['A3600', 'A86400', 'A604800', 'A2592000', 'M3600'];

  function cloneDetail(src: VHostDetail): VHostDetail {
    return {
      general: { ...src.general },
      rewrite: { ...src.rewrite },
      contexts: (src.contexts ?? []).map((c) => ({ ...c })),
      websockets: (src.websockets ?? []).map((w) => ({ ...w })),
      expires: { ...src.expires },
      ssl: { ...src.ssl },
      access_control: { ...src.access_control },
      logs: { ...src.logs },
      ext_processors: (src.ext_processors ?? []).map((ep) => ({
        ...ep,
        env: ep.env ? [...ep.env] : undefined,
      })),
      script_handlers: (src.script_handlers ?? []).map((sh) => ({ ...sh })),
    };
  }

  function parseExpiresByType(raw: string): ExpiresRuleRow[] {
    if (!raw.trim()) return [];
    return raw
      .split(',')
      .map((part) => part.trim())
      .filter(Boolean)
      .map((part) => {
        const eq = part.indexOf('=');
        if (eq > 0) {
          return { id: expiresRowSeq++, mime: part.slice(0, eq).trim(), value: part.slice(eq + 1).trim() };
        }
        return { id: expiresRowSeq++, mime: part, value: 'A604800' };
      });
  }

  function syncExpiresRowsToDetail() {
    if (!detail) return;
    detail.expires.expires_by_type = expiresRows
      .filter((r) => r.mime.trim() !== '' && r.value.trim() !== '')
      .map((r) => `${r.mime.trim()}=${r.value.trim()}`)
      .join(', ');
    markDirty();
  }

  function markDirty() {
    dirty = true;
  }

  function applyLoadedState(
    det: {
      site: Site;
      detail: VHostDetail;
      listener_bindings: ListenerBinding[];
      vhconf_raw: string;
      vhconf_etag: string;
      httpd_etag: string;
    },
    allListeners: ListenerConfig[],
  ) {
    site = det.site;
    selectedAccessListId = det.site.access_list_id ?? '';
    selectedPhpVersion = det.site.php_version ?? '';
    detail = cloneDetail(det.detail);
    vhconfRaw = det.vhconf_raw ?? '';
    vhconfETag = det.vhconf_etag ?? '';
    httpdETag = det.httpd_etag ?? '';
    listeners = allListeners;
    expiresRows = parseExpiresByType(det.detail.expires?.expires_by_type ?? '');

    const nextBindings: Record<string, { enabled: boolean; domains: string }> = {};
    const boundByName = new Map<string, string>();
    for (const b of det.listener_bindings ?? []) {
      boundByName.set(b.listener_name, b.domains);
    }
    const defaultDomains = [det.detail.general?.vh_domain, det.detail.general?.vh_aliases]
      .filter((v) => v && v.trim())
      .join(', ');
    for (const l of allListeners) {
      const bound = boundByName.has(l.name);
      nextBindings[l.name] = {
        enabled: bound,
        domains: bound ? (boundByName.get(l.name) ?? '') : defaultDomains || det.site.domain,
      };
    }
    bindingMap = nextBindings;
    dirty = false;
    conflictState = false;
    saveError = '';
  }

  async function loadAll(targetName: string) {
    const seq = ++loadSeq;
    loading = true;
    loadError = '';
    try {
      const [detRes, lisRes, dnsRes, alRes, phpRes] = await Promise.allSettled([
        api.sitesDetailGet(targetName),
        appState.isAdmin ? api.olsListenersList() : Promise.resolve({ etag: '', listeners: [] }),
        appState.isAdmin ? api.dnsProvidersList() : Promise.resolve({ providers: [] }),
        api.accessListsList(),
        appState.isAdmin ? api.phpVersions() : Promise.resolve(null),
      ]);
      if (seq !== loadSeq) return;
      if (detRes.status !== 'fulfilled') {
        throw detRes.reason;
      }
      if (dnsRes.status === 'fulfilled') {
        const list = dnsRes.value.providers ?? [];
        dnsProviders = list;
        if (!sslProviderId && list.length > 0) {
          sslProviderId = list[0].id;
        }
      }
      if (alRes.status === 'fulfilled') {
        accessLists = alRes.value.items ?? [];
      }
      if (phpRes.status === 'fulfilled' && phpRes.value) {
        phpInventory = phpRes.value;
      }
      if (lisRes.status === 'fulfilled') {
        listenersLoaded = true;
        applyLoadedState(detRes.value, lisRes.value.listeners ?? []);
      } else {
        listenersLoaded = false;
        applyLoadedState(detRes.value, []);
      }
    } catch (err) {
      if (seq !== loadSeq) return;
      loadError = err instanceof ApiError ? err.message : String(err);
    } finally {
      if (seq === loadSeq) loading = false;
    }
  }

  $effect(() => {
    const target = siteName;
    tlsAuditSeq++;
    tlsAuditBusy = false;
    tlsAuditReport = null;
    tlsAuditErr = '';
    sslForce = false;
    void loadAll(target);
  });

  let boundAccessList = $derived(
    accessLists.find((a) => a.id === (site?.access_list_id || selectedAccessListId)) ?? null,
  );

  let installedPhpVersions = $derived(
    (phpInventory?.versions ?? []).filter((v) => v.installed),
  );

  async function handleSaveAccessList() {
    if (!site || accessListSaving) return;
    accessListSaving = true;
    try {
      const res = await api.siteSetAccessList(site.name, selectedAccessListId);
      site = res.site;
      appState.toast(
        'ok',
        selectedAccessListId
          ? isZh ? '已绑定 Access List 边缘门禁' : 'Access List bound to site'
          : isZh ? '已解除 Access List 绑定' : 'Access List unbound',
      );
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      accessListSaving = false;
    }
  }

  async function handleSavePHPVersion() {
    if (!site || phpSaving) return;
    phpSaving = true;
    phpWarnings = [];
    try {
      const res = await api.siteSetPHP(site.name, selectedPhpVersion);
      site = res.site;
      phpWarnings = res.warnings ?? [];
      appState.toast(
        'ok',
        isZh
          ? `已切换 PHP 运行时为 ${selectedPhpVersion || '默认'}`
          : `Switched PHP runtime to ${selectedPhpVersion || 'default'}`,
      );
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      phpSaving = false;
    }
  }

  function buildListenerBindings(): ListenerBinding[] {
    const out: ListenerBinding[] = [];
    for (const l of listeners) {
      const entry = bindingMap[l.name];
      if (entry?.enabled) {
        out.push({
          listener_name: l.name,
          domains: entry.domains.trim() || detail?.general.vh_domain.trim() || site?.domain || '*',
        });
      }
    }
    return out;
  }

  async function handleSave() {
    if (!detail || saving) return;
    saving = true;
    saveError = '';
    applyResult = null;
    try {
      const res = await api.sitesDetailPut(siteName, {
        detail: cloneDetail(detail),
        listener_bindings: listenersLoaded ? buildListenerBindings() : undefined,
        expected_vh_etag: vhconfETag,
        expected_httpd_etag: httpdETag,
        note: `update vhost ${siteName}`,
      });
      applyResult = res.result;
      const lis = appState.isAdmin ? await api.olsListenersList().catch(() => null) : null;
      if (lis) {
        listenersLoaded = true;
        applyLoadedState(res.detail, lis.listeners ?? []);
      } else {
        applyLoadedState(res.detail, listeners);
      }
      appState.toast(
        'ok',
        isZh ? '虚拟主机配置已保存并验证回读。' : 'Virtual host saved and verified.',
      );
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 409) {
          conflictState = true;
        }
        const payload = err.payload as { result?: MultiApplyResult } | undefined;
        if (payload?.result) {
          applyResult = payload.result;
        }
        saveError = err.message;
      } else {
        saveError = String(err);
      }
      appState.toast('err', saveError, 6000);
    } finally {
      saving = false;
    }
  }

  /* ── Bitmask Helpers for SSL & HTTP/2/3 ── */
  function getSslMask(): number {
    const raw = (detail?.ssl.ssl_protocol ?? '').trim();
    const n = Number.parseInt(raw || '24', 10);
    return Number.isNaN(n) ? 24 : n;
  }

  function hasSslBit(bit: number): boolean {
    return (getSslMask() & bit) !== 0;
  }

  function toggleSslBit(bit: number) {
    if (!detail) return;
    const next = getSslMask() ^ bit;
    if (next <= 0) {
      appState.toast('warn', isZh ? '至少需要保留一个 TLS 版本。' : 'At least one TLS version must remain enabled.');
      return;
    }
    detail.ssl.ssl_protocol = String(next);
    markDirty();
  }

  function getSpdyMask(): number {
    const raw = (detail?.ssl.enable_spdy ?? '').trim();
    if (raw === '') return 12;
    const n = Number.parseInt(raw, 10);
    return Number.isNaN(n) ? 12 : n;
  }

  function hasSpdyBit(bit: number): boolean {
    return (getSpdyMask() & bit) !== 0;
  }

  function toggleSpdyBit(bit: number) {
    if (!detail) return;
    detail.ssl.enable_spdy = String(getSpdyMask() ^ bit);
    markDirty();
  }

  /* ── ACME & Custom PEM SSL ── */
  async function handleIssueAcme() {
    if (!site || issuingSSL) return;
    if (sslChallenge === 'dns-01' && !sslProviderId) {
      appState.toast('warn', tDns.providerRequired);
      return;
    }
    issuingSSL = true;
    try {
      await api.siteIssueSSL(site.name, {
        challenge: sslChallenge,
        dns_provider_id: sslChallenge === 'dns-01' ? sslProviderId : undefined,
        include_wildcard: sslChallenge === 'dns-01' ? sslIncludeWildcard : false,
        force: sslForce,
      });
      sslForce = false;
      appState.toast('ok', appState.t.sites.sslOk);
      await loadAll(siteName);
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err), 6000);
    } finally {
      issuingSSL = false;
    }
  }

  async function handleRunTLSAudit() {
    if (!site || tlsAuditBusy) return;
    const seq = ++tlsAuditSeq;
    tlsAuditBusy = true;
    tlsAuditErr = '';
    tlsAuditReport = null;
    try {
      const report = await api.diagTLS({
        site: site.name,
        probe_pqc: true,
      });
      if (seq !== tlsAuditSeq) return;
      tlsAuditReport = report;
    } catch (err) {
      if (seq !== tlsAuditSeq) return;
      tlsAuditErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      if (seq === tlsAuditSeq) tlsAuditBusy = false;
    }
  }

  async function handleCustomSSLSubmit(e: SubmitEvent) {
    e.preventDefault();
    if (!site || customSSLSaving) return;
    customSSLSaving = true;
    customSSLError = '';
    try {
      await api.sitesCustomSSL(site.name, {
        cert_pem: customCertPem.trim(),
        key_pem: customKeyPem.trim(),
        chain_pem: customChainPem.trim() || undefined,
      });
      showCustomSSL = false;
      customCertPem = '';
      customKeyPem = '';
      customChainPem = '';
      appState.toast('ok', isZh ? '自定义证书已校验并挂载。' : 'Custom certificate imported and attached.');
      await loadAll(siteName);
    } catch (err) {
      customSSLError = err instanceof ApiError ? err.message : String(err);
    } finally {
      customSSLSaving = false;
    }
  }

  /* ── Context Modal CRUD ── */
  function openContextCreate() {
    ctxEditIndex = -1;
    ctxError = '';
    ctxPreview = null;
    ctxPreviewReqPath = '/api/users?id=1';
    ctxDraft = {
      uri: '/',
      type: 'proxy',
      location: '',
      handler: detail?.ext_processors[0]?.name ?? '',
      allow_browse: '1',
      add_default_charset: 'off',
      extra_headers: '',
      enable_expires: '',
      expires_default: '',
      status_code: '',
      strip_prefix: false,
    };
    ctxModalOpen = true;
  }

  function openContextEdit(idx: number) {
    if (!detail) return;
    const item = detail.contexts[idx];
    if (!item) return;
    ctxEditIndex = idx;
    ctxError = '';
    ctxPreview = null;
    ctxPreviewReqPath = item.uri.endsWith('/') ? `${item.uri}users?id=1` : `${item.uri}/users?id=1`;
    ctxDraft = { ...item };
    ctxModalOpen = true;
  }

  function saveContextDraft(e: SubmitEvent) {
    e.preventDefault();
    if (!detail) return;
    const uri = ctxDraft.uri.trim();
    if (!uri || !uri.startsWith('/')) {
      ctxError = isZh ? 'Context URI 必须以 / 开头。' : 'Context URI must start with /.';
      return;
    }
    const clean: VHostContext = {
      uri,
      type: ctxDraft.type,
      location: ctxDraft.location?.trim() || undefined,
      handler: ctxDraft.handler?.trim() || undefined,
      allow_browse: ctxDraft.allow_browse?.trim() || undefined,
      add_default_charset: ctxDraft.add_default_charset?.trim() || undefined,
      extra_headers: ctxDraft.extra_headers?.trim() || undefined,
      enable_expires: ctxDraft.enable_expires?.trim() || undefined,
      expires_default: ctxDraft.expires_default?.trim() || undefined,
      status_code: ctxDraft.status_code?.trim() || undefined,
      strip_prefix: ctxDraft.strip_prefix || undefined,
    };
    if (ctxEditIndex >= 0) {
      detail.contexts[ctxEditIndex] = clean;
    } else {
      detail.contexts = [...detail.contexts, clean];
    }
    ctxModalOpen = false;
    markDirty();
  }

  function deleteContext(idx: number) {
    if (!detail) return;
    detail.contexts = detail.contexts.filter((_, i) => i !== idx);
    markDirty();
  }

  async function previewContextPath() {
    if (ctxPreviewBusy) return;
    ctxPreviewBusy = true;
    ctxPreview = null;
    try {
      const upstreamAddr =
        detail?.ext_processors.find((ep) => ep.name === ctxDraft.handler)?.address ||
        ctxDraft.location ||
        'http://127.0.0.1:3000';
      ctxPreview = await api.diagRoutePreview({
        request_path: ctxPreviewReqPath.trim() || ctxDraft.uri,
        prefix: ctxDraft.uri.trim() || '/',
        strip_prefix: Boolean(ctxDraft.strip_prefix),
        upstream: upstreamAddr,
      });
    } catch (err) {
      ctxError = err instanceof ApiError ? err.message : String(err);
    } finally {
      ctxPreviewBusy = false;
    }
  }

  /* ── WebSocket Modal CRUD ── */
  function openWsCreate() {
    wsEditIndex = -1;
    wsError = '';
    wsDraft = { uri: '/ws', address: '127.0.0.1:8080' };
    wsModalOpen = true;
  }

  function openWsEdit(idx: number) {
    if (!detail) return;
    const item = detail.websockets[idx];
    if (!item) return;
    wsEditIndex = idx;
    wsError = '';
    wsDraft = { ...item };
    wsModalOpen = true;
  }

  function saveWsDraft(e: SubmitEvent) {
    e.preventDefault();
    if (!detail) return;
    if (!wsDraft.uri.trim().startsWith('/')) {
      wsError = isZh ? 'WebSocket URI 必须以 / 开头。' : 'WebSocket URI must start with /.';
      return;
    }
    if (!wsDraft.address.trim()) {
      wsError = isZh ? '请填写后端目标地址。' : 'Backend address is required.';
      return;
    }
    const clean: VHostWebSocket = {
      uri: wsDraft.uri.trim(),
      address: wsDraft.address.trim(),
    };
    if (wsEditIndex >= 0) {
      detail.websockets[wsEditIndex] = clean;
    } else {
      detail.websockets = [...detail.websockets, clean];
    }
    wsModalOpen = false;
    markDirty();
  }

  function deleteWs(idx: number) {
    if (!detail) return;
    detail.websockets = detail.websockets.filter((_, i) => i !== idx);
    markDirty();
  }

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      if (ctxModalOpen) ctxModalOpen = false;
      else if (wsModalOpen) wsModalOpen = false;
      else if (showCustomSSL) showCustomSSL = false;
    }
  }

  function addExpiresRow() {
    expiresRows = [...expiresRows, { id: expiresRowSeq++, mime: 'image/*', value: 'A604800' }];
    syncExpiresRowsToDetail();
  }

  function removeExpiresRow(id: number) {
    expiresRows = expiresRows.filter((r) => r.id !== id);
    syncExpiresRowsToDetail();
  }

  function managedLabel(state: Site['managed_state'] | undefined): string {
    if (state === 'imported') return appState.t.common.imported;
    if (state === 'external') return appState.t.common.external;
    return appState.t.common.managed;
  }
</script>

<svelte:window onkeydown={handleKeydown} />

<div class="pg-page">
  <header class="pg-header">
    <div>
      <button type="button" class="pg-btn ghost sm back-btn" onclick={onBack}>
        <Icon name="undo" size={13} />
        <span>{isZh ? '返回站点列表' : 'Back to Sites'}</span>
      </button>
      <div class="title-line">
        <h1 class="pg-title mono">{siteName}</h1>
        {#if site}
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
        {/if}
        {#if dirty}
          <span class="pg-badge warn">{isZh ? '有未保存更改' : 'Unsaved changes'}</span>
        {/if}
      </div>
      {#if site}
        <p class="pg-subtitle mono">{site.domain} · {site.vh_conf_path}</p>
      {/if}
    </div>

    <div class="pg-actions">
      <button
        type="button"
        class="pg-btn subtle sm"
        onclick={() => appState.openSiteDefense(siteName)}
      >
        <Icon name="shield" size={13} />
        <span>{isZh ? '5D 防御' : '5D Defense'}</span>
      </button>
      <button
        type="button"
        class="pg-btn subtle sm mono"
        onclick={() => appState.openSiteHtaccess(siteName)}
      >
        <Icon name="code" size={13} />
        <span>.htaccess</span>
      </button>
      <button
        type="button"
        class="pg-btn subtle sm"
        onclick={() => void loadAll(siteName)}
      >
        <Icon name="refresh" size={13} />
        <span>{appState.t.common.refresh}</span>
      </button>
      <button
        type="button"
        class="pg-btn primary sm"
        disabled={saving || loading || !detail}
        onclick={() => void handleSave()}
      >
        <Icon name="check" size={13} />
        <span>{saving ? appState.t.common.saving : isZh ? '保存更改' : 'Save Changes'}</span>
      </button>
    </div>
  </header>

  {#if conflictState}
    <div class="pg-alert warn" style="margin-bottom:16px">
      <Icon name="warn" size={15} />
      <span>{appState.t.common.conflictHint}</span>
      <button type="button" class="pg-btn subtle sm" onclick={() => void loadAll(siteName)}>
        {appState.t.common.reloadLatest}
      </button>
    </div>
  {/if}

  {#if saveError}
    <div class="pg-alert err" style="margin-bottom:16px">
      <Icon name="error" size={15} />
      <span>{saveError}</span>
    </div>
  {/if}

  {#if applyResult}
    <section
      class={['pg-alert', applyResult.rolled_back || applyResult.error ? 'err' : 'ok']}
      style="margin-bottom:16px"
    >
      <Icon name={applyResult.rolled_back || applyResult.error ? 'error' : 'check'} size={15} />
      <div class="stack" style="gap:6px">
        <div class="row" style="gap:8px">
          <strong>
            {applyResult.rolled_back
              ? appState.t.defense.rolledBack
              : applyResult.reloaded
                ? isZh
                  ? '多文件事务已应用并平滑重载'
                  : 'Transaction applied and reloaded'
                : isZh
                  ? '多文件事务已写入'
                  : 'Transaction applied'}
          </strong>
          {#if applyResult.snapshot_id}
            <span class="pg-badge neutral mono">{applyResult.snapshot_id}</span>
          {/if}
        </div>
        {#if applyResult.check_steps?.length}
          <div class="tx-steps">
            {#each applyResult.check_steps as step (step.name)}
              <span class={['pg-badge mono', step.ok ? 'ok' : 'err']}>
                {step.ok ? '✓' : '✕'} {step.name}{step.message ? `: ${step.message}` : ''}
              </span>
            {/each}
          </div>
        {/if}
        {#if applyResult.warnings?.length}
          <ul class="warn-list">
            {#each applyResult.warnings as w, i (i)}
              <li>{w}</li>
            {/each}
          </ul>
        {/if}
      </div>
    </section>
  {/if}

  {#if loading}
    <div class="pg-empty">{appState.t.common.loading}</div>
  {:else if loadError || !detail}
    <div class="pg-alert err">
      <Icon name="error" size={15} />
      <span>{loadError || appState.t.common.notAvailable}</span>
    </div>
  {:else}
    <!-- 8-section Paper Grid underline subtabs -->
    <div class="pg-subtabs" role="tablist" aria-label={isZh ? '虚拟主机配置分区' : 'Virtual host sections'}>
      <button type="button" role="tab" class={['pg-subtab', { active: activeTab === 'general' }]} aria-selected={activeTab === 'general'} onclick={() => (activeTab = 'general')}>
        {isZh ? '常规' : 'General'}
      </button>
      <button type="button" role="tab" class={['pg-subtab', { active: activeTab === 'bindings' }]} aria-selected={activeTab === 'bindings'} onclick={() => (activeTab = 'bindings')}>
        {isZh ? '域名与监听绑定' : 'Listeners'}
      </button>
      <button type="button" role="tab" class={['pg-subtab', { active: activeTab === 'ssl' }]} aria-selected={activeTab === 'ssl'} onclick={() => (activeTab = 'ssl')}>
        {isZh ? 'HTTPS 与证书' : 'HTTPS & SSL'}
      </button>
      <button type="button" role="tab" class={['pg-subtab', { active: activeTab === 'contexts' }]} aria-selected={activeTab === 'contexts'} onclick={() => (activeTab = 'contexts')}>
        {isZh ? '上下文与路由' : 'Contexts'} ({detail.contexts.length})
      </button>
      <button type="button" role="tab" class={['pg-subtab', { active: activeTab === 'rewrite' }]} aria-selected={activeTab === 'rewrite'} onclick={() => (activeTab = 'rewrite')}>
        {isZh ? 'Rewrite 重写' : 'Rewrite'}
      </button>
      <button type="button" role="tab" class={['pg-subtab', { active: activeTab === 'websockets' }]} aria-selected={activeTab === 'websockets'} onclick={() => (activeTab = 'websockets')}>
        WebSocket ({detail.websockets.length})
      </button>
      <button type="button" role="tab" class={['pg-subtab', { active: activeTab === 'expires' }]} aria-selected={activeTab === 'expires'} onclick={() => (activeTab = 'expires')}>
        {isZh ? '缓存与 Expires' : 'Expires'}
      </button>
      <button type="button" role="tab" class={['pg-subtab', { active: activeTab === 'logs' }]} aria-selected={activeTab === 'logs'} onclick={() => (activeTab = 'logs')}>
        {isZh ? '日志、ACL 与源码' : 'Logs, ACL & Raw'}
      </button>
    </div>

    <!-- Tab 1: General -->
    {#if activeTab === 'general'}
      <div class="stack" style="gap:20px">
        <section class="pg-surface stack">
          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="vh-docroot">
                <span>{isZh ? '文档根目录 (docRoot)' : 'Document Root (docRoot)'}</span>
              </label>
              <input id="vh-docroot" class="pg-input mono" bind:value={detail.general.doc_root} oninput={markDirty} />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="vh-admin-emails">
                <span>{isZh ? '管理员邮箱 (adminEmails)' : 'Admin Emails'}</span>
              </label>
              <input id="vh-admin-emails" class="pg-input mono" bind:value={detail.general.admin_emails} oninput={markDirty} placeholder="admin@example.com" />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="vh-domain">
                <span>{isZh ? '主域名 (vhDomain)' : 'Primary Domain (vhDomain)'}</span>
              </label>
              <input id="vh-domain" class="pg-input mono" bind:value={detail.general.vh_domain} oninput={markDirty} />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="vh-aliases">
                <span>{isZh ? '域名别名 (vhAliases)' : 'Domain Aliases (vhAliases)'}</span>
              </label>
              <input id="vh-aliases" class="pg-input mono" bind:value={detail.general.vh_aliases} oninput={markDirty} placeholder="www.example.com, cdn.example.com" />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="vh-index">
                <span>{isZh ? '默认索引文件 (indexFiles)' : 'Index Files'}</span>
              </label>
              <input id="vh-index" class="pg-input mono" bind:value={detail.general.index_files} oninput={markDirty} placeholder="index.html, index.php" />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="vh-autoindex">
                <span>{isZh ? '目录列表 (autoIndex)' : 'Auto Index'}</span>
              </label>
              <select id="vh-autoindex" class="pg-select" bind:value={detail.general.auto_index} onchange={markDirty}>
                <option value="">{isZh ? '继承服务器默认' : 'Inherit server default'}</option>
                <option value="0">{isZh ? '禁用 (0 - 推荐)' : 'Disabled (0 - Recommended)'}</option>
                <option value="1">{isZh ? '启用 (1)' : 'Enabled (1)'}</option>
              </select>
            </div>
          </div>

          <div class="row" style="gap:20px; padding-top:8px">
            <label class="pg-switch">
              <input
                type="checkbox"
                checked={detail.general.use_server_index === '1'}
                onchange={(e) => {
                  if (detail) {
                    detail.general.use_server_index = e.currentTarget.checked ? '1' : '0';
                    markDirty();
                  }
                }}
              />
              <span class="pg-switch-track"></span>
              <span>{isZh ? '继承服务器 indexFiles' : 'Use server index files'}</span>
            </label>
          </div>
        </section>

        <section class="pg-surface stack">
          <div class="pg-section-head">
            <h2 class="pg-section-title">{isZh ? 'VHost 级压缩覆写' : 'VHost Compression Overrides'}</h2>
          </div>
          <div class="grid-3">
            <div class="pg-field">
              <div class="pg-field-label">
                <span>Gzip (enableGzip)</span>
                <FieldHint fieldKey="enableGzipCompress" currentVal={detail.general.enable_gzip} />
              </div>
              <select class="pg-select" bind:value={detail.general.enable_gzip} onchange={markDirty}>
                <option value="">{isZh ? '继承全局' : 'Inherit global'}</option>
                <option value="1">{appState.t.common.enabled} (1)</option>
                <option value="0">{appState.t.common.disabled} (0)</option>
              </select>
            </div>
            <div class="pg-field">
              <div class="pg-field-label">
                <span>Brotli (enableBr)</span>
                <FieldHint fieldKey="enableBrCompress" currentVal={detail.general.enable_br} />
              </div>
              <select class="pg-select" bind:value={detail.general.enable_br} onchange={markDirty}>
                <option value="">{isZh ? '继承全局' : 'Inherit global'}</option>
                <option value="1">{appState.t.common.enabled} (1)</option>
                <option value="0">{appState.t.common.disabled} (0)</option>
              </select>
            </div>
            <div class="pg-field">
              <div class="pg-field-label">
                <span>Zstd (enableZstd)</span>
                <FieldHint fieldKey="enableZstdCompress" currentVal={detail.general.enable_zstd} />
              </div>
              <select class="pg-select" bind:value={detail.general.enable_zstd} onchange={markDirty}>
                <option value="">{isZh ? '继承全局' : 'Inherit global'}</option>
                <option value="1">{appState.t.common.enabled} (1)</option>
                <option value="0">{appState.t.common.disabled} (0)</option>
              </select>
            </div>
          </div>
        </section>

        <!-- v3.3.0: Edge Protection / Access List Binding -->
        <section class="pg-surface stack" style="gap:12px">
          <div class="pg-section-head">
            <div>
              <h2 class="pg-section-title">
                <Icon name="shield" size={15} />
                {isZh ? '边缘保护 / Access List 门禁绑定' : 'Edge Protection / Access List'}
              </h2>
              <p class="dim" style="margin:3px 0 0; font-size:12.5px">
                {isZh
                  ? '凭据文件存放于 web 根目录之外：conf/vhosts/' + (site?.name ?? '<site>') + '/lht_access.htpasswd（仅存储 $6$ 哈希）。'
                  : 'Credentials live outside web root at conf/vhosts/' + (site?.name ?? '<site>') + '/lht_access.htpasswd ($6$ hashes only).'}
              </p>
            </div>
            <button type="button" class="pg-btn ghost sm" onclick={() => appState.openSiteDefense(site?.name ?? '')}>
              {isZh ? '管理 Access Lists' : 'Manage Lists'}
            </button>
          </div>
          <div class="row" style="gap:10px; align-items:flex-end; flex-wrap:wrap">
            <div class="pg-field" style="flex:1; min-width:240px">
              <label class="pg-field-label" for="vh-access-list">{isZh ? '绑定的 Access List' : 'Bound Access List'}</label>
              <select id="vh-access-list" class="pg-select mono" bind:value={selectedAccessListId}>
                <option value="">{isZh ? '未绑定（开放访问）' : 'None (public)'}</option>
                {#each accessLists as al (al.id)}
                  <option value={al.id}>
                    {al.name} ({al.ip_mode}{((al.basic_users?.length ?? 0) + (al.api_keys?.length ?? 0)) > 0 ? ' + auth' : ''})
                  </option>
                {/each}
              </select>
            </div>
            <button type="button" class="pg-btn primary sm" style="min-height:36px" disabled={accessListSaving} onclick={() => void handleSaveAccessList()}>
              <Icon name="check" size={13} />
              {accessListSaving ? appState.t.common.saving : isZh ? '应用绑定' : 'Bind'}
            </button>
          </div>
          {#if boundAccessList}
            <div class="row" style="gap:6px; flex-wrap:wrap">
              <span class="pg-badge neutral mono">IP: {boundAccessList.ip_mode}</span>
              <span class="pg-badge neutral mono tabular">
                {boundAccessList.ip_cidrs?.length ?? 0} CIDR · {boundAccessList.presets?.length ?? 0} preset
              </span>
              <span class="pg-badge accent mono tabular">
                {boundAccessList.basic_users?.length ?? 0} users · {boundAccessList.api_keys?.length ?? 0} keys
              </span>
              {#if boundAccessList.path_prefixes?.length}
                <span class="pg-badge neutral mono">{boundAccessList.path_prefixes.join(', ')}</span>
              {/if}
            </div>
          {/if}
        </section>

        <!-- v3.3.0: PHP Runtime / LSPHP Version Switcher -->
        <section class="pg-surface stack" style="gap:12px">
          <div class="pg-section-head">
            <div>
              <h2 class="pg-section-title">
                <Icon name="code" size={15} />
                {isZh ? 'PHP 运行时版本 (LSPHP)' : 'PHP Runtime Version (LSPHP)'}
              </h2>
              <p class="dim" style="margin:3px 0 0; font-size:12.5px">
                {isZh
                  ? '一键切换本站点使用的已安装 lsphp74..85 版本；切换后将自动检验 LSAPI 池并提醒 LHT-OLS-001 并发风险。'
                  : 'Switch between installed lsphp74..85 runtimes for this site with LHT-OLS-001 advisory checks.'}
              </p>
            </div>
            {#if site?.php_version}
              <span class="pg-badge accent mono">{site.php_version}</span>
            {/if}
          </div>

          <div class="row" style="gap:10px; align-items:flex-end; flex-wrap:wrap">
            <div class="pg-field" style="flex:1; min-width:240px">
              <label class="pg-field-label" for="vh-php-ver">{isZh ? '选择 LSPHP 版本' : 'Select LSPHP Version'}</label>
              <select id="vh-php-ver" class="pg-select mono" bind:value={selectedPhpVersion}>
                <option value="">{isZh ? '默认 / 继承全局 scriptHandler' : 'Default / Inherit global handler'}</option>
                {#each installedPhpVersions as ver (ver.key)}
                  <option value={ver.key} disabled={!ver.safe}>
                    {ver.key}{ver.exact_version ? ` (${ver.exact_version})` : ''}{ver.safe ? '' : ` — unsafe: ${ver.unsafe_reason ?? ''}`}
                  </option>
                {/each}
              </select>
            </div>
            <button type="button" class="pg-btn primary sm" style="min-height:36px" disabled={phpSaving} onclick={() => void handleSavePHPVersion()}>
              <Icon name="check" size={13} />
              {phpSaving ? appState.t.common.saving : isZh ? '切换 PHP' : 'Switch PHP'}
            </button>
          </div>

          {#if phpWarnings.length > 0}
            <div class="pg-alert warn" style="font-size:12px">
              <Icon name="warn" size={14} />
              <div class="mono">
                {#each phpWarnings as w, i (i)}
                  <div>{w}</div>
                {/each}
              </div>
            </div>
          {/if}
          {#if installedPhpVersions.length === 0 && phpInventory}
            <div class="dim" style="font-size:12.5px">
              {isZh ? '当前 OLS 目录下未检测到已安装的 lsphp74..85 二进制。' : 'No installed lsphp74..85 binaries detected under OLS root.'}
            </div>
          {/if}
        </section>

        <div class="pg-alert info">
          <Icon name="info" size={15} />
          <span>
            {isZh
              ? '提示：virtualhost 块级属性（allowSymbolLink、enableScript、restrained、setUIDMode）存储在 httpd_config.conf 中，如需调整请前往“服务器配置 → 原始配置”。'
              : 'Note: virtualhost block flags (allowSymbolLink, enableScript, restrained, setUIDMode) live in httpd_config.conf. Edit them under Server Config → Raw Config.'}
          </span>
        </div>
      </div>

    <!-- Tab 2: Listener Bindings -->
    {:else if activeTab === 'bindings'}
      <section class="pg-surface stack">
        <div class="pg-section-head">
          <h2 class="pg-section-title">{isZh ? '域名与监听端口绑定' : 'Listener Domain Bindings'}</h2>
          <button type="button" class="pg-btn subtle sm" onclick={() => appState.navigate('traffic')}>
            {isZh ? '管理监听器' : 'Manage Listeners'}
          </button>
        </div>
        <p class="dim" style="margin:0; font-size:13px">
          {isZh
            ? '勾选此站点要挂接的 Listener 并指定匹配域名（多个域名以逗号分隔），保存时自动原子更新 httpd_config.conf。'
            : 'Select listeners for this virtual host and specify comma-separated domains. Saved atomically to httpd_config.conf.'}
        </p>

        {#if !listenersLoaded}
          <div class="pg-alert warn">
            <Icon name="warn" size={15} />
            <span>{isZh ? '未能加载监听器列表，保存时将保留现有监听映射不变。' : 'Listeners failed to load; existing listener mappings will be preserved on save.'}</span>
          </div>
        {:else if listeners.length === 0}
          <div class="pg-empty">{appState.t.traffic.emptyListeners}</div>
        {:else}
          <div class="binding-list">
            {#each listeners as l (l.name)}
              <div class="binding-row">
                <label class="pg-switch binding-check">
                  <input
                    type="checkbox"
                    checked={bindingMap[l.name]?.enabled ?? false}
                    onchange={(e) => {
                      const prev = bindingMap[l.name];
                      bindingMap = {
                        ...bindingMap,
                        [l.name]: {
                          enabled: e.currentTarget.checked,
                          domains: prev?.domains || detail?.general.vh_domain || site?.domain || '',
                        },
                      };
                      markDirty();
                    }}
                  />
                  <span class="pg-switch-track"></span>
                  <span class="binding-info">
                    <strong class="mono">{l.name}</strong>
                    <span class="dim mono">{l.address}</span>
                    {#if l.secure === '1'}
                      <span class="pg-badge ok mono">HTTPS</span>
                    {:else}
                      <span class="pg-badge neutral mono">HTTP</span>
                    {/if}
                  </span>
                </label>
                <input
                  class="pg-input mono"
                  disabled={!bindingMap[l.name]?.enabled}
                  value={bindingMap[l.name]?.domains ?? ''}
                  placeholder="example.com, www.example.com"
                  oninput={(e) => {
                    bindingMap = {
                      ...bindingMap,
                      [l.name]: {
                        enabled: bindingMap[l.name]?.enabled ?? true,
                        domains: e.currentTarget.value,
                      },
                    };
                    markDirty();
                  }}
                />
              </div>
            {/each}
          </div>
        {/if}
      </section>

    <!-- Tab 3: HTTPS & SSL -->
    {:else if activeTab === 'ssl'}
      <div class="stack" style="gap:20px">
        <section class="pg-surface stack">
          <div class="pg-section-head">
            <div>
              <h2 class="pg-section-title">{isZh ? 'HTTPS 与 TLS 证书配置 (vhssl)' : 'HTTPS & Certificate (vhssl)'}</h2>
              {#if site?.ssl_enabled}
                <div class="pg-section-meta mono" style="margin-top:3px">
                  {isZh ? '已启用 HTTPS' : 'HTTPS active'}
                  {#if site.ssl_days_left !== null && site.ssl_days_left !== undefined}
                    · {site.ssl_days_left} {isZh ? '天剩余' : 'days remaining'}
                  {/if}
                </div>
              {/if}
            </div>
            <div class="row">
              <button
                type="button"
                class="pg-btn subtle sm"
                disabled={tlsAuditBusy}
                onclick={() => void handleRunTLSAudit()}
              >
                <Icon name="shield" size={13} />
                <span>{tlsAuditBusy ? tTls.running : tTls.btnLabel}</span>
              </button>
              <button type="button" class="pg-btn subtle sm" onclick={() => { customSSLError = ''; showCustomSSL = true; }}>
                <Icon name="key" size={13} />
                <span>{appState.t.sites.customSsl}</span>
              </button>
              <button type="button" class="pg-btn primary sm" disabled={issuingSSL} onclick={() => void handleIssueAcme()}>
                <Icon name="lock" size={13} />
                <span>
                  {issuingSSL
                    ? appState.t.sites.issuingSsl
                    : site?.ssl_enabled
                      ? appState.t.sites.renewSsl
                      : sslChallenge === 'dns-01'
                        ? tDns.siteIssueDns
                        : tDns.siteIssueHttp}
                </span>
              </button>
            </div>
          </div>

          <!-- ACME Challenge Selector (HTTP-01 / DNS-01 + Wildcard) -->
          <div class="ssl-challenge-box pg-surface bordered">
            <div class="grid-2" style="align-items:end">
              <div class="pg-field">
                <label class="pg-field-label" for="vh-ssl-challenge">{tDns.challengeLabel}</label>
                <select id="vh-ssl-challenge" class="pg-select" bind:value={sslChallenge}>
                  <option value="http-01">{tDns.challengeHttp}</option>
                  <option value="dns-01">{tDns.challengeDns}</option>
                </select>
              </div>
              {#if sslChallenge === 'dns-01'}
                <div class="pg-field">
                  <label class="pg-field-label" for="vh-ssl-provider">{tDns.providerLabel}</label>
                  {#if dnsProviders.length === 0}
                    <div class="pg-alert warn" style="padding:7px 10px;font-size:12px">
                      <Icon name="warn" size={13} />
                      <span>{tDns.noProvidersHint}</span>
                    </div>
                  {:else}
                    <select id="vh-ssl-provider" class="pg-select" bind:value={sslProviderId}>
                      <option value="">{tDns.providerPlaceholder}</option>
                      {#each dnsProviders as prov (prov.id)}
                        <option value={prov.id}>{prov.name} ({prov.type})</option>
                      {/each}
                    </select>
                  {/if}
                </div>
              {/if}
            </div>
            <div class="row-between" style="gap:10px;flex-wrap:wrap">
              <div class="row" style="gap:16px;flex-wrap:wrap">
                {#if sslChallenge === 'dns-01'}
                  <label class="pg-switch">
                    <input type="checkbox" bind:checked={sslIncludeWildcard} />
                    <span class="pg-switch-track"></span>
                    <span style="font-size:13px">
                      {tDns.includeWildcard}
                      {#if site?.domain}
                        <code class="mono" style="margin-left:4px">*.{site.domain.replace(/^\*\./, '')}</code>
                      {/if}
                    </span>
                  </label>
                {/if}
                <label class="pg-switch">
                  <input type="checkbox" bind:checked={sslForce} />
                  <span class="pg-switch-track"></span>
                  <span style="font-size:13px">{tDns.forceRenew}</span>
                </label>
              </div>
              {#if sslChallenge === 'dns-01'}
                <span class="dim" style="font-size:12px">{tDns.siteChallengeHint}</span>
              {/if}
            </div>
          </div>

          {#if tlsAuditErr}
            <div class="pg-alert err">
              <Icon name="error" size={15} />
              <span class="mono">{tlsAuditErr}</span>
            </div>
          {/if}

          {#if tlsAuditReport}
            <TLSAuditPanel report={tlsAuditReport} onClose={() => (tlsAuditReport = null)} />
          {/if}

          <div class="grid-3">
            <div class="pg-field">
              <label class="pg-field-label" for="vh-cert">certFile</label>
              <input id="vh-cert" class="pg-input mono" bind:value={detail.ssl.cert_file} oninput={markDirty} placeholder="/etc/letsencrypt/live/.../fullchain.pem" />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="vh-key">keyFile</label>
              <input id="vh-key" class="pg-input mono" bind:value={detail.ssl.key_file} oninput={markDirty} placeholder="/etc/letsencrypt/live/.../privkey.pem" />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="vh-chain">certChain</label>
              <input id="vh-chain" class="pg-input mono" bind:value={detail.ssl.cert_chain} oninput={markDirty} placeholder={appState.t.common.optional} />
            </div>
          </div>

          <div class="grid-2" style="padding-top:8px">
            <div class="pg-field">
              <div class="pg-field-label">
                <span>{isZh ? 'TLS 协议版本' : 'TLS Protocol Versions'}</span>
                <span class="row" style="gap:6px">
                  <code class="pg-badge neutral mono">sslProtocol={getSslMask()}</code>
                  <FieldHint fieldKey="sslProtocol" currentVal={String(getSslMask())} />
                </span>
              </div>
              <div class="check-row">
                <label class="check-pill">
                  <input type="checkbox" checked={hasSslBit(8)} onchange={() => toggleSslBit(8)} />
                  <span>TLS 1.2 <span class="dim mono">[8]</span></span>
                </label>
                <label class="check-pill">
                  <input type="checkbox" checked={hasSslBit(16)} onchange={() => toggleSslBit(16)} />
                  <span>
                    TLS 1.3 <span class="dim mono">[16]</span>
                    {#if appState.capabilities?.has_pqc}
                      <span class="pg-badge accent mono" style="margin-left:4px">PQC</span>
                    {/if}
                  </span>
                </label>
                <button type="button" class="pg-btn ghost sm" onclick={() => (showLegacyTls = !showLegacyTls)}>
                  {showLegacyTls ? (isZh ? '隐藏旧协议' : 'Hide legacy') : isZh ? '旧协议警示' : 'Legacy TLS'}
                </button>
              </div>
              {#if showLegacyTls}
                <div class="pg-alert warn" style="margin-top:8px">
                  <Icon name="warn" size={14} />
                  <div class="stack" style="gap:6px">
                    <span>{isZh ? 'TLS 1.0/1.1 与 SSLv3 存在已知降级漏洞，仅在兼容老旧客户端时临时启用。' : 'TLS 1.0/1.1 and SSLv3 are deprecated and insecure.'}</span>
                    <div class="check-row">
                      <label class="check-pill">
                        <input type="checkbox" checked={hasSslBit(4)} onchange={() => toggleSslBit(4)} />
                        <span>TLS 1.1 [4]</span>
                      </label>
                      <label class="check-pill">
                        <input type="checkbox" checked={hasSslBit(2)} onchange={() => toggleSslBit(2)} />
                        <span>TLS 1.0 [2]</span>
                      </label>
                      <label class="check-pill">
                        <input type="checkbox" checked={hasSslBit(1)} onchange={() => toggleSslBit(1)} />
                        <span>SSLv3 [1]</span>
                      </label>
                    </div>
                  </div>
                </div>
              {/if}
            </div>

            <div class="pg-field">
              <div class="pg-field-label">
                <span>{isZh ? '传输协议 (HTTP/2 & HTTP/3)' : 'Transport (HTTP/2 & HTTP/3)'}</span>
                <span class="row" style="gap:6px">
                  <code class="pg-badge neutral mono">enableSpdy={getSpdyMask()}</code>
                  <FieldHint fieldKey="enableSpdy" currentVal={String(getSpdyMask())} />
                </span>
              </div>
              <div class="check-row">
                <label class="check-pill">
                  <input type="checkbox" checked={hasSpdyBit(4)} onchange={() => toggleSpdyBit(4)} />
                  <span>HTTP/2 <span class="dim mono">[4]</span></span>
                </label>
                <label class="check-pill">
                  <input type="checkbox" checked={hasSpdyBit(8)} onchange={() => toggleSpdyBit(8)} />
                  <span>HTTP/3 QUIC <span class="dim mono">[8]</span></span>
                </label>
                <label class="check-pill">
                  <input
                    type="checkbox"
                    checked={detail.ssl.enable_ocsp === '1'}
                    onchange={(e) => {
                      if (detail) {
                        detail.ssl.enable_ocsp = e.currentTarget.checked ? '1' : '0';
                        markDirty();
                      }
                    }}
                  />
                  <span>OCSP Stapling</span>
                </label>
              </div>
            </div>
          </div>

          <div class="pg-field">
            <label class="pg-field-label" for="vh-ciphers">ciphers</label>
            <input id="vh-ciphers" class="pg-input mono" bind:value={detail.ssl.ciphers} oninput={markDirty} placeholder={isZh ? '留空使用推荐套件' : 'Leave blank for default modern ciphers'} />
          </div>
        </section>
      </div>

    <!-- Tab 4: Contexts -->
    {:else if activeTab === 'contexts'}
      <section class="pg-section" style="padding-top:0; border-bottom:none">
        <div class="pg-section-head">
          <div>
            <h2 class="pg-section-title">{isZh ? '上下文与混合路由 (Contexts)' : 'Contexts & Mixed Routing'}</h2>
            <p class="pg-section-meta" style="margin:2px 0 0">
              {isZh ? '同一站点可按 URI 混合挂载静态目录、反向代理、PHP LSAPI 或重定向。' : 'Mix static dirs, proxy routes, LSAPI, and redirects per URI path.'}
            </p>
          </div>
          <button type="button" class="pg-btn primary sm" onclick={openContextCreate}>
            <Icon name="plus" size={13} />
            <span>{isZh ? '新增 Context' : 'Add Context'}</span>
          </button>
        </div>

        {#if detail.contexts.length === 0}
          <div class="pg-empty">{isZh ? '暂无自定义 Context。' : 'No custom contexts defined.'}</div>
        {:else}
          <div class="pg-table-wrap">
            <table class="pg-table">
              <thead>
                <tr>
                  <th>URI</th>
                  <th>{appState.t.traffic.colType}</th>
                  <th>{isZh ? '目标 / Handler' : 'Location / Handler'}</th>
                  <th>{isZh ? '标记' : 'Flags'}</th>
                  <th class="col-right">{appState.t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {#each detail.contexts as ctx, i (`${ctx.uri}-${ctx.type}-${i}`)}
                  <tr>
                    <td class="mono" style="font-weight:600">{ctx.uri}</td>
                    <td><span class="pg-badge neutral mono">{ctx.type}</span></td>
                    <td class="mono dim">{ctx.handler || ctx.location || '—'}</td>
                    <td>
                      <div class="row" style="gap:4px">
                        {#if ctx.strip_prefix}
                          <span class="pg-badge accent mono">stripPrefix</span>
                        {/if}
                        {#if ctx.allow_browse === '0'}
                          <span class="pg-badge warn mono">denyBrowse</span>
                        {/if}
                        {#if ctx.status_code}
                          <span class="pg-badge neutral mono">{ctx.status_code}</span>
                        {/if}
                      </div>
                    </td>
                    <td class="col-right">
                      <div class="row" style="justify-content:flex-end; gap:4px">
                        <button type="button" class="pg-btn ghost sm" onclick={() => openContextEdit(i)}>
                          <Icon name="edit" size={13} />
                          <span>{appState.t.common.edit}</span>
                        </button>
                        <button type="button" class="pg-btn danger sm" onclick={() => deleteContext(i)}>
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
      </section>

    <!-- Tab 5: Rewrite -->
    {:else if activeTab === 'rewrite'}
      <section class="pg-surface stack">
        <div class="row" style="gap:24px">
          <label class="pg-switch">
            <input
              type="checkbox"
              checked={detail.rewrite.enable === '1'}
              onchange={(e) => {
                if (detail) {
                  detail.rewrite.enable = e.currentTarget.checked ? '1' : '0';
                  markDirty();
                }
              }}
            />
            <span class="pg-switch-track"></span>
            <span>{isZh ? '启用 Rewrite 引擎 (enable)' : 'Enable Rewrite Engine'}</span>
          </label>

          <div class="row" style="gap:8px">
            <label class="pg-switch">
              <input
                type="checkbox"
                checked={detail.rewrite.auto_load_htaccess === '1'}
                onchange={(e) => {
                  if (detail) {
                    detail.rewrite.auto_load_htaccess = e.currentTarget.checked ? '1' : '0';
                    markDirty();
                  }
                }}
              />
              <span class="pg-switch-track"></span>
              <span>autoLoadHtaccess</span>
            </label>
            <FieldHint fieldKey="autoLoadHtaccess" currentVal={detail.rewrite.auto_load_htaccess} />
          </div>

          <div class="row" style="gap:8px">
            <label for="vh-rw-log" class="dim" style="font-size:13px">logLevel</label>
            <select id="vh-rw-log" class="pg-select" style="width:92px" bind:value={detail.rewrite.log_level} onchange={markDirty}>
              <option value="0">0</option>
              <option value="1">1</option>
              <option value="3">3</option>
              <option value="5">5</option>
              <option value="9">9</option>
            </select>
          </div>
        </div>

        <div class="pg-field">
          <label class="pg-field-label" for="vh-rw-rules">
            <span>{isZh ? 'Rewrite 规则 (vhconf.conf)' : 'Rewrite Rules (vhconf.conf)'}</span>
          </label>
          <div class="pg-editor">
            <textarea
              id="vh-rw-rules"
              class="mono"
              style="min-height:280px"
              bind:value={detail.rewrite.rules}
              oninput={markDirty}
              placeholder="RewriteRule ^old/(.*)$ /new/$1 [R=301,L]"
            ></textarea>
          </div>
        </div>
      </section>

    <!-- Tab 6: WebSocket -->
    {:else if activeTab === 'websockets'}
      <section class="pg-section" style="padding-top:0; border-bottom:none">
        <div class="pg-section-head">
          <h2 class="pg-section-title">{isZh ? '原生 WebSocket 代理块' : 'Native WebSocket Proxy'}</h2>
          <button type="button" class="pg-btn primary sm" onclick={openWsCreate}>
            <Icon name="plus" size={13} />
            <span>{isZh ? '新增 WebSocket' : 'Add WebSocket'}</span>
          </button>
        </div>

        <div class="pg-alert info">
          <Icon name="info" size={15} />
          <span>
            {isZh
              ? '引擎说明：客户端可正常通过 wss:// 连接站点；OLS 原生 websocket {} 块指向的后端目标通常使用明文 ws:// 或 host:port（如 127.0.0.1:8080）。'
              : 'Engine note: clients connect via wss:// normally; OLS native websocket {} backend targets use plaintext ws:// or host:port (e.g. 127.0.0.1:8080).'}
          </span>
        </div>

        {#if detail.websockets.length === 0}
          <div class="pg-empty">{isZh ? '尚未配置 WebSocket 代理路径。' : 'No WebSocket proxy paths configured.'}</div>
        {:else}
          <div class="pg-table-wrap">
            <table class="pg-table">
              <thead>
                <tr>
                  <th>URI</th>
                  <th>{isZh ? '后端地址' : 'Backend Address'}</th>
                  <th class="col-right">{appState.t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {#each detail.websockets as ws, i (`${ws.uri}-${i}`)}
                  <tr>
                    <td class="mono" style="font-weight:600">{ws.uri}</td>
                    <td class="mono">{ws.address}</td>
                    <td class="col-right">
                      <div class="row" style="justify-content:flex-end; gap:4px">
                        <button type="button" class="pg-btn ghost sm" onclick={() => openWsEdit(i)}>
                          <Icon name="edit" size={13} />
                          <span>{appState.t.common.edit}</span>
                        </button>
                        <button type="button" class="pg-btn danger sm" onclick={() => deleteWs(i)}>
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
      </section>

    <!-- Tab 7: Cache & Expires -->
    {:else if activeTab === 'expires'}
      <section class="pg-surface stack">
        <div class="row" style="gap:16px">
          <label class="pg-switch">
            <input
              type="checkbox"
              checked={detail.expires.enable_expires === '1'}
              onchange={(e) => {
                if (detail) {
                  detail.expires.enable_expires = e.currentTarget.checked ? '1' : '0';
                  markDirty();
                }
              }}
            />
            <span class="pg-switch-track"></span>
            <span>{isZh ? '启用 Expires 缓存头 (enableExpires)' : 'Enable Expires Headers'}</span>
          </label>
          <FieldHint fieldKey="enableExpires" currentVal={detail.expires.enable_expires} />
        </div>

        <div class="pg-field">
          <label class="pg-field-label" for="vh-exp-default">
            <span>{isZh ? '默认有效期 (expiresDefault)' : 'Default Expiry (expiresDefault)'}</span>
          </label>
          <input id="vh-exp-default" class="pg-input mono" style="max-width:260px" bind:value={detail.expires.expires_default} oninput={markDirty} placeholder="A604800" />
          <div class="row" style="gap:6px; margin-top:4px">
            {#each EXPIRES_PRESETS as preset (preset)}
              <button
                type="button"
                class={['pg-chip mono', { active: detail.expires.expires_default === preset }]}
                onclick={() => {
                  if (detail) {
                    detail.expires.expires_default = preset;
                    markDirty();
                  }
                }}
              >
                {preset}
              </button>
            {/each}
          </div>
        </div>

        <div class="stack" style="gap:10px; padding-top:8px; border-top:1px solid var(--line)">
          <div class="pg-section-head">
            <span class="pg-field-label">{isZh ? '按 MIME 类型设置 (expiresByType)' : 'Expires by MIME Type'}</span>
            <button type="button" class="pg-btn subtle sm" onclick={addExpiresRow}>
              <Icon name="plus" size={13} />
              <span>{isZh ? '添加规则' : 'Add Rule'}</span>
            </button>
          </div>

          {#if expiresRows.length > 0}
            <div class="stack" style="gap:8px">
              {#each expiresRows as row (row.id)}
                <div class="exp-row">
                  <input class="pg-input mono" bind:value={row.mime} placeholder="image/*" oninput={syncExpiresRowsToDetail} />
                  <input class="pg-input mono" bind:value={row.value} placeholder="A604800" oninput={syncExpiresRowsToDetail} />
                  <button type="button" class="pg-btn danger sm" onclick={() => removeExpiresRow(row.id)}>
                    <Icon name="trash" size={13} />
                  </button>
                </div>
              {/each}
            </div>
          {/if}

          <div class="pg-field">
            <label class="pg-field-label" for="vh-exp-raw">
              <span class="dim">{isZh ? '原始 expiresByType 字符串' : 'Raw expiresByType string'}</span>
            </label>
            <input
              id="vh-exp-raw"
              class="pg-input mono"
              bind:value={detail.expires.expires_by_type}
              oninput={() => {
                if (detail) {
                  expiresRows = parseExpiresByType(detail.expires.expires_by_type);
                  markDirty();
                }
              }}
              placeholder="image/*=A604800, text/css=A86400"
            />
          </div>
        </div>
      </section>

    <!-- Tab 8: Logs, ACL, ExtProcessors & Raw vhconf -->
    {:else if activeTab === 'logs'}
      <div class="stack" style="gap:20px">
        <section class="pg-surface stack">
          <h2 class="pg-section-title">{isZh ? 'VHost 独立日志' : 'Virtual Host Logs'}</h2>
          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="vh-err-path">errorLog.path</label>
              <input id="vh-err-path" class="pg-input mono" bind:value={detail.logs.error_log_path} oninput={markDirty} />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="vh-err-lvl">errorLog.logLevel</label>
              <select id="vh-err-lvl" class="pg-select mono" bind:value={detail.logs.error_log_level} onchange={markDirty}>
                <option value="">{isZh ? '默认' : 'Default'}</option>
                <option value="ERROR">ERROR</option>
                <option value="WARN">WARN</option>
                <option value="NOTICE">NOTICE</option>
                <option value="INFO">INFO</option>
                <option value="DEBUG">DEBUG</option>
              </select>
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="vh-acc-path">accessLog.path</label>
              <input id="vh-acc-path" class="pg-input mono" bind:value={detail.logs.access_log_path} oninput={markDirty} />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="vh-acc-fmt">accessLog.logFormat</label>
              <input id="vh-acc-fmt" class="pg-input mono" bind:value={detail.logs.access_log_format} oninput={markDirty} placeholder='%h %l %u %t "%r" %>s %b' />
            </div>
          </div>
        </section>

        <section class="pg-surface stack">
          <h2 class="pg-section-title">{isZh ? 'IP 访问控制 (accessControl)' : 'IP Access Control'}</h2>
          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="vh-acl-allow">allow</label>
              <input id="vh-acl-allow" class="pg-input mono" bind:value={detail.access_control.allow} oninput={markDirty} placeholder="ALL" />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="vh-acl-deny">deny</label>
              <input id="vh-acl-deny" class="pg-input mono" bind:value={detail.access_control.deny} oninput={markDirty} placeholder="203.0.113.0/24" />
            </div>
          </div>
        </section>

        <section class="pg-surface stack">
          <h2 class="pg-section-title">{isZh ? 'VHost 级外部应用与脚本处理器（只读概览）' : 'VHost ExtProcessors & ScriptHandlers (Read-only)'}</h2>
          <div class="grid-2">
            <div>
              <div class="dim" style="font-size:12.5px; margin-bottom:6px">extprocessor ({detail.ext_processors.length})</div>
              {#if detail.ext_processors.length === 0}
                <div class="dim" style="font-size:12.5px">—</div>
              {:else}
                <div class="stack" style="gap:6px">
                  {#each detail.ext_processors as ep (ep.name)}
                    <div class="mini-row mono">
                      <strong>{ep.name}</strong>
                      <span class="pg-badge neutral">{ep.type}</span>
                      <span class="dim">{ep.address || ep.workers || '—'}</span>
                    </div>
                  {/each}
                </div>
              {/if}
            </div>
            <div>
              <div class="dim" style="font-size:12.5px; margin-bottom:6px">scripthandler ({detail.script_handlers.length})</div>
              {#if detail.script_handlers.length === 0}
                <div class="dim" style="font-size:12.5px">—</div>
              {:else}
                <div class="stack" style="gap:6px">
                  {#each detail.script_handlers as sh (sh.suffix)}
                    <div class="mini-row mono">
                      <strong>.{sh.suffix}</strong>
                      <span class="pg-badge neutral">{sh.type}:{sh.handler}</span>
                    </div>
                  {/each}
                </div>
              {/if}
            </div>
          </div>
        </section>

        <section class="pg-surface stack">
          <div class="pg-section-head">
            <h2 class="pg-section-title">{isZh ? '原始 vhconf.conf（只读）' : 'Raw vhconf.conf (Read-only)'}</h2>
            <button type="button" class="pg-btn subtle sm" onclick={() => (showRawConf = !showRawConf)}>
              {showRawConf ? (isZh ? '折叠' : 'Collapse') : isZh ? '展开查看' : 'Expand'}
            </button>
          </div>
          {#if showRawConf}
            <pre class="pg-code">{vhconfRaw || (isZh ? '（空文件）' : '(empty file)')}</pre>
          {/if}
        </section>
      </div>
    {/if}
  {/if}
</div>

<!-- Custom PEM SSL Modal -->
{#if showCustomSSL}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal wide" role="dialog" aria-modal="true" aria-labelledby="custom-ssl-title">
      <div class="pg-modal-head">
        <h3 id="custom-ssl-title" class="pg-modal-title">{isZh ? '导入自定义 PEM 证书' : 'Import Custom PEM Certificate'}</h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (showCustomSSL = false)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <form onsubmit={handleCustomSSLSubmit}>
        <div class="pg-modal-body stack">
          {#if customSSLError}
            <div class="pg-alert err">
              <Icon name="error" size={15} />
              <span>{customSSLError}</span>
            </div>
          {/if}
          <div class="pg-field">
            <label class="pg-field-label" for="pem-cert">{isZh ? '证书 PEM (cert_pem)' : 'Certificate PEM'}</label>
            <textarea id="pem-cert" class="pg-textarea" bind:value={customCertPem} placeholder="-----BEGIN CERTIFICATE-----" required></textarea>
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="pem-key">{isZh ? '私钥 PEM (key_pem)' : 'Private Key PEM'}</label>
            <textarea id="pem-key" class="pg-textarea" bind:value={customKeyPem} placeholder="-----BEGIN PRIVATE KEY-----" required></textarea>
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="pem-chain">{isZh ? '证书链 PEM（可选）' : 'CA Chain PEM (optional)'}</label>
            <textarea id="pem-chain" class="pg-textarea" bind:value={customChainPem} placeholder="-----BEGIN CERTIFICATE-----"></textarea>
          </div>
        </div>
        <div class="pg-modal-foot">
          <button type="button" class="pg-btn subtle" onclick={() => (showCustomSSL = false)}>{appState.t.common.cancel}</button>
          <button type="submit" class="pg-btn primary" disabled={customSSLSaving}>
            {customSSLSaving ? appState.t.common.saving : isZh ? '校验并挂载' : 'Validate & Attach'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- Context Create/Edit Modal -->
{#if ctxModalOpen}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal wide" role="dialog" aria-modal="true" aria-labelledby="ctx-modal-title">
      <div class="pg-modal-head">
        <h3 id="ctx-modal-title" class="pg-modal-title">
          {ctxEditIndex >= 0 ? (isZh ? '编辑 Context' : 'Edit Context') : isZh ? '新增 Context' : 'Add Context'}
        </h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (ctxModalOpen = false)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <form onsubmit={saveContextDraft}>
        <div class="pg-modal-body stack">
          {#if ctxError}
            <div class="pg-alert err">
              <Icon name="error" size={14} />
              <span>{ctxError}</span>
            </div>
          {/if}
          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="ctx-uri">URI</label>
              <input id="ctx-uri" class="pg-input mono" bind:value={ctxDraft.uri} placeholder="/api/" required />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="ctx-type">{appState.t.traffic.colType}</label>
              <select id="ctx-type" class="pg-select mono" bind:value={ctxDraft.type}>
                <option value="static">static</option>
                <option value="proxy">proxy</option>
                <option value="redirect">redirect</option>
                <option value="lsapi">lsapi</option>
                <option value="fcgi">fcgi</option>
              </select>
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="ctx-loc">{isZh ? 'Location（目录或目标 URL）' : 'Location'}</label>
              <input id="ctx-loc" class="pg-input mono" bind:value={ctxDraft.location} placeholder="/var/www/static 或 http://127.0.0.1:3000" />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="ctx-handler">Handler</label>
              <input id="ctx-handler" class="pg-input mono" bind:value={ctxDraft.handler} placeholder="app_proxy" />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="ctx-browse">allowBrowse</label>
              <select id="ctx-browse" class="pg-select" bind:value={ctxDraft.allow_browse}>
                <option value="">{isZh ? '默认' : 'Default'}</option>
                <option value="1">1 ({isZh ? '允许' : 'Allow'})</option>
                <option value="0">0 ({isZh ? '禁止' : 'Deny'})</option>
              </select>
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="ctx-charset">addDefaultCharset</label>
              <input id="ctx-charset" class="pg-input mono" bind:value={ctxDraft.add_default_charset} placeholder="off" />
            </div>
          </div>
          {#if ctxDraft.type === 'redirect'}
            <div class="pg-field">
              <label class="pg-field-label" for="ctx-status">statusCode</label>
              <select id="ctx-status" class="pg-select mono" style="max-width:180px" bind:value={ctxDraft.status_code}>
                <option value="301">301</option>
                <option value="302">302</option>
                <option value="307">307</option>
                <option value="308">308</option>
              </select>
            </div>
          {/if}
          <div class="pg-field">
            <label class="pg-field-label" for="ctx-headers">extraHeaders</label>
            <input id="ctx-headers" class="pg-input mono" bind:value={ctxDraft.extra_headers} placeholder="X-Accel-Buffering no" />
          </div>
          {#if ctxDraft.type === 'proxy'}
            <label class="pg-switch">
              <input type="checkbox" checked={Boolean(ctxDraft.strip_prefix)} onchange={(e) => (ctxDraft.strip_prefix = e.currentTarget.checked)} />
              <span class="pg-switch-track"></span>
              <span>Strip Prefix</span>
            </label>
            <div class="pg-surface stack" style="gap:8px; padding:12px 14px">
              <div class="row" style="gap:8px">
                <input class="pg-input mono" style="flex:1" bind:value={ctxPreviewReqPath} placeholder="/api/users?id=1" />
                <button type="button" class="pg-btn subtle sm" disabled={ctxPreviewBusy} onclick={() => void previewContextPath()}>
                  {appState.t.proxies.routePreviewBtn}
                </button>
              </div>
              {#if ctxPreview}
                <div class="mono" style="font-size:12px; color:var(--ink-2)">
                  {ctxPreview.request_path} → <strong>{ctxPreview.upstream_url}</strong>
                </div>
              {/if}
            </div>
          {/if}
        </div>
        <div class="pg-modal-foot">
          <button type="button" class="pg-btn subtle" onclick={() => (ctxModalOpen = false)}>{appState.t.common.cancel}</button>
          <button type="submit" class="pg-btn primary">{appState.t.common.apply}</button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- WebSocket Create/Edit Modal -->
{#if wsModalOpen}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="ws-modal-title">
      <div class="pg-modal-head">
        <h3 id="ws-modal-title" class="pg-modal-title">
          {wsEditIndex >= 0 ? (isZh ? '编辑 WebSocket' : 'Edit WebSocket') : isZh ? '新增 WebSocket' : 'Add WebSocket'}
        </h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (wsModalOpen = false)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <form onsubmit={saveWsDraft}>
        <div class="pg-modal-body stack">
          {#if wsError}
            <div class="pg-alert err">
              <Icon name="error" size={14} />
              <span>{wsError}</span>
            </div>
          {/if}
          <div class="pg-field">
            <label class="pg-field-label" for="ws-uri">URI</label>
            <input id="ws-uri" class="pg-input mono" bind:value={wsDraft.uri} placeholder="/ws" required />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="ws-addr">{isZh ? '后端地址' : 'Backend Address'}</label>
            <input id="ws-addr" class="pg-input mono" bind:value={wsDraft.address} placeholder="127.0.0.1:8080" required />
            <span class="pg-field-hint">{isZh ? 'OLS 原生使用 host:port 或 ws://，客户端仍可通过 wss:// 访问。' : 'Use host:port or ws://; clients connect over wss://.'}</span>
          </div>
        </div>
        <div class="pg-modal-foot">
          <button type="button" class="pg-btn subtle" onclick={() => (wsModalOpen = false)}>{appState.t.common.cancel}</button>
          <button type="submit" class="pg-btn primary">{appState.t.common.apply}</button>
        </div>
      </form>
    </div>
  </div>
{/if}

<style>
  .back-btn {
    padding-left: 4px;
    margin-bottom: 6px;
  }

  .title-line {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .tx-steps {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .warn-list {
    margin: 2px 0 0;
    padding-left: 16px;
    font-size: 12.5px;
  }

  .binding-list {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .binding-row {
    display: grid;
    grid-template-columns: minmax(220px, 280px) minmax(0, 1fr);
    align-items: center;
    gap: 14px;
    padding: 10px 12px;
    background: var(--bg);
    border: 1px solid var(--line);
    border-radius: var(--radius-md);
  }

  @media (max-width: 720px) {
    .binding-row {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  .binding-info {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    font-size: 13px;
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

  .exp-row {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 160px auto;
    gap: 8px;
    align-items: center;
  }

  .mini-row {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 10px;
    background: var(--bg);
    border: 1px solid var(--line);
    border-radius: var(--radius-sm);
    font-size: 12.5px;
    flex-wrap: wrap;
  }

  .ssl-challenge-box {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px 14px;
    background: var(--bg);
  }
</style>
