<script lang="ts">
  import { api, ApiError } from '../api';
  import { appState } from '../state.svelte';
  import type {
    Backend,
    ContainerDiscoveryResult,
    DiscoveredPort,
    HealthMonSiteConfig,
    HealthMonSiteStatus,
    ListenerConfig,
    ProbeResult,
    QuickProxyRequest,
    Route,
    RoutePreview,
    Site,
  } from '../types';
  import Icon from './Icon.svelte';

  type ProxyProfileId =
    | 'webapp'
    | 'api'
    | 'nextjs'
    | 'ai-chat'
    | 'ai-inference'
    | 'websocket'
    | 'mcp';

  interface ProfileOption {
    id: ProxyProfileId;
    labelZh: string;
    labelEn: string;
    shortZh: string;
    shortEn: string;
    descZh: string;
    descEn: string;
    streaming: boolean;
    websocket: boolean;
  }

  const PROFILE_OPTIONS: ProfileOption[] = [
    {
      id: 'webapp',
      labelZh: 'Web 应用',
      labelEn: 'Web App',
      shortZh: 'Web App',
      shortEn: 'Web App',
      descZh: '通用动态站点（60s 超时，适合管理后台、论坛与常规反代）。',
      descEn: 'General web app proxy (60s timeout for dashboards and full-stack apps).',
      streaming: false,
      websocket: false,
    },
    {
      id: 'api',
      labelZh: 'REST API',
      labelEn: 'REST API',
      shortZh: 'REST API',
      shortEn: 'REST API',
      descZh: '关闭默认 Charset 改写，120s 超时，保持 JSON/二进制响应原样透传。',
      descEn: 'Disables default charset override with 120s timeout for JSON/API backends.',
      streaming: false,
      websocket: false,
    },
    {
      id: 'nextjs',
      labelZh: 'Next.js / SSR',
      labelEn: 'Next.js / SSR',
      shortZh: 'Next.js',
      shortEn: 'Next.js',
      descZh: '120s 超时并启用 WebSocket 升级，兼顾 SSR 流式渲染与热更新/实时推送。',
      descEn: '120s timeout with WebSocket upgrade for SSR streaming and real-time updates.',
      streaming: false,
      websocket: true,
    },
    {
      id: 'ai-chat',
      labelZh: 'AI 对话 · SSE',
      labelEn: 'AI Chat · SSE',
      shortZh: 'AI Chat · SSE',
      shortEn: 'AI Chat · SSE',
      descZh: '自动开启 SSE 零缓冲（respBuffer=0）、禁用动态缓存并延长超时至 300s。',
      descEn: 'Auto-enables zero-buffer SSE (respBuffer=0), disables cache, and sets 300s timeout.',
      streaming: true,
      websocket: false,
    },
    {
      id: 'ai-inference',
      labelZh: 'AI 推理 (LLM)',
      labelEn: 'AI Inference (LLM)',
      shortZh: 'AI Inference',
      shortEn: 'AI Inference',
      descZh: '针对 Ollama / vLLM 等长耗时模型推理，零缓冲 SSE + 600s 超时 + 并发保护。',
      descEn: 'Long-timeout (600s) zero-buffer SSE tuned for Ollama / vLLM model endpoints.',
      streaming: true,
      websocket: false,
    },
    {
      id: 'websocket',
      labelZh: 'WebSocket',
      labelEn: 'WebSocket',
      shortZh: 'WebSocket',
      shortEn: 'WebSocket',
      descZh: '面向实时协同、终端与消息推送服务，开启原生 websocket 升级与 300s 超时。',
      descEn: 'Native websocket upgrade and 300s timeout for real-time apps and sockets.',
      streaming: false,
      websocket: true,
    },
    {
      id: 'mcp',
      labelZh: 'MCP 服务',
      labelEn: 'MCP Server',
      shortZh: 'MCP',
      shortEn: 'MCP',
      descZh: '面向 Model Context Protocol SSE/Streamable HTTP 服务，零缓冲 + 300s 超时。',
      descEn: 'Zero-buffer SSE and 300s timeout for Model Context Protocol servers.',
      streaming: true,
      websocket: false,
    },
  ];

  const DEFENSE_PRESETS = [
    { id: '', zh: '无（继承全局）', en: 'None (inherit global)' },
    { id: 'api-protect', zh: 'API 限流保护', en: 'API Protect' },
    { id: 'ai-strict', zh: 'AI 爬虫管控', en: 'AI Strict' },
    { id: 'high-defense', zh: '全站高防', en: 'High Defense' },
    { id: 'wp-login', zh: '登录防爆破', en: 'Login Protection' },
    { id: 'monitor', zh: '仅观测', en: 'Monitor Only' },
  ];

  const HEADER_PRESETS = [
    { id: 'none', zh: '无 (none)', en: 'None' },
    { id: 'strict_security', zh: '严格安全头 (strict_security)', en: 'Strict Security Headers' },
    { id: 'cors_api', zh: 'CORS API 预设 (cors_api)', en: 'CORS API Preset' },
    { id: 'hide_server', zh: '隐藏服务器指纹 (hide_server)', en: 'Hide Server Banner' },
  ];

  const DEFAULT_HEALTHMON_CFG: HealthMonSiteConfig = {
    enabled: true,
    interval_sec: 30,
    health_path: '/',
    expected_min: 200,
    expected_max: 399,
    auto_eject: false,
    fail_threshold: 3,
    recover_threshold: 2,
    cooldown_sec: 120,
  };

  let isZh = $derived(appState.locale === 'zh');
  let tDisc = $derived(appState.t.discovery);

  let proxies = $state.raw<Site[]>([]);
  let loading = $state(true);
  let loadError = $state('');

  let ports = $state.raw<DiscoveredPort[]>([]);
  let portsLoading = $state(false);
  let portsExpanded = $state(true);
  let showAllPortCats = $state(false);

  // Opt-in container discovery status
  let containerDiscovery = $state.raw<ContainerDiscoveryResult | null>(null);
  let containerLoading = $state(false);
  let containerErr = $state('');
  let showContainerDisclosure = $state(false);
  let modalPrefillHint = $state(false);

  let listeners = $state.raw<ListenerConfig[]>([]);

  // Per-row probe states
  let probingByName = $state<Record<string, boolean>>({});
  let probeResultsByName = $state<Record<string, ProbeResult>>({});

  // v3.3.0: HealthMon status map
  let healthBySite = $state<Record<string, HealthMonSiteStatus>>({});
  let hmProbingBySite = $state<Record<string, boolean>>({});

  // Delete confirm modal
  let deleteTarget = $state.raw<Site | null>(null);
  let deleting = $state(false);

  // Create / Edit modal state
  let modalOpen = $state(false);
  let editingName = $state<string | null>(null);
  let formDomain = $state('');
  let formTarget = $state('127.0.0.1:3000');
  let formProfile = $state<ProxyProfileId>('webapp');
  let formStreaming = $state(false);
  let formWebSocket = $state(false);
  let formWebSocketPath = $state('/ws');
  let formForceHttps = $state(false);
  let formListeners = $state<string[]>([]);
  let formDefensePreset = $state('');
  let formHeaderPreset = $state('none');
  let showAdvanced = $state(false);
  let showHealthMon = $state(false);
  let formHealthMon = $state<HealthMonSiteConfig>({ ...DEFAULT_HEALTHMON_CFG });
  let hmConfigLoading = $state(false);

  interface BackendDraft {
    id: number;
    scheme: 'http' | 'https' | 'uds';
    address: string;
    port: string;
    weight: string;
    enabled: boolean;
  }
  interface RouteDraft extends Route {
    _uid: number;
  }
  let draftSeq = 1;
  let formBackends = $state<BackendDraft[]>([]);
  let formRoutes = $state<RouteDraft[]>([]);

  let formSaving = $state(false);
  let formError = $state('');
  let formWarnings = $state<string[]>([]);

  // Modal inline connectivity probe
  let modalProbing = $state(false);
  let modalProbeResult = $state.raw<ProbeResult | null>(null);

  // Route path preview state
  let previewReqPath = $state('/api/users?id=1');
  let previewByRouteUid = $state<Record<number, RoutePreview>>({});
  let previewBusyUid = $state<number | null>(null);

  async function loadProxies() {
    loading = true;
    loadError = '';
    try {
      const res = await api.proxiesList();
      const list = res.proxies ?? [];
      proxies = list;
      appState.proxyCount = list.length;
    } catch (err) {
      loadError = err instanceof ApiError ? err.message : String(err);
    } finally {
      loading = false;
    }
  }

  async function loadPorts() {
    portsLoading = true;
    try {
      const res = await api.discoverPorts();
      ports = res.ports ?? [];
    } catch (err) {
      if (err instanceof ApiError && err.status !== 401) {
        appState.toast('warn', err.message);
      }
    } finally {
      portsLoading = false;
    }
  }

  async function loadContainers() {
    containerLoading = true;
    containerErr = '';
    try {
      containerDiscovery = await api.discoverContainers();
    } catch (err) {
      containerErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      containerLoading = false;
    }
  }

  async function copySnippet(text: string) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      appState.toast('ok', appState.t.common.copied);
    } catch {
      // ignore clipboard errors
    }
  }

  async function loadListeners() {
    if (!appState.isAdmin) return;
    try {
      const res = await api.olsListenersList();
      listeners = res.listeners ?? [];
    } catch {
      // Keep existing listeners fallback
    }
  }

  async function loadHealthMonStatus() {
    try {
      const res = await api.healthmonStatus();
      const map: Record<string, HealthMonSiteStatus> = {};
      for (const st of res.items ?? []) {
        map[st.site_name] = st;
      }
      healthBySite = map;
    } catch {
      // Optional subsystem when backend healthmon is unavailable
    }
  }

  async function runHealthMonProbe(siteName: string) {
    if (hmProbingBySite[siteName]) return;
    hmProbingBySite = { ...hmProbingBySite, [siteName]: true };
    try {
      const res = await api.healthmonProbe(siteName);
      healthBySite = { ...healthBySite, [siteName]: res.status };
      appState.toast('ok', isZh ? `已完成 ${siteName} 健康探测` : `Probed ${siteName}`);
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      hmProbingBySite = { ...hmProbingBySite, [siteName]: false };
    }
  }

  function summarizeHealthMon(siteName: string): {
    label: string;
    tone: string;
    rtText: string;
    availText: string;
  } | null {
    const st = healthBySite[siteName];
    if (!st || !st.backends?.length) return null;
    const total = st.backends.length;
    const ejectedCount = st.backends.filter((b) => b.ejected).length;
    const checked = st.backends.filter((b) => b.healthy !== undefined);
    const healthyCount = st.backends.filter((b) => b.healthy === true).length;
    const avgRT =
      checked.length > 0
        ? Math.round(checked.reduce((s, b) => s + (b.last_rt_ms || 0), 0) / checked.length)
        : null;
    const withAvail = st.backends.filter((b) => b.availability_24h !== undefined);
    const avgAvail =
      withAvail.length > 0
        ? withAvail.reduce((s, b) => s + (b.availability_24h ?? 0), 0) / withAvail.length
        : null;

    let label = 'unknown';
    let tone = 'neutral';
    if (ejectedCount > 0) {
      label = isZh ? `已摘除 (${ejectedCount})` : `ejected (${ejectedCount})`;
      tone = 'warn';
    } else if (checked.length === 0) {
      label = isZh ? '待探测' : 'pending';
      tone = 'neutral';
    } else if (healthyCount === total) {
      label = 'healthy';
      tone = 'ok';
    } else if (healthyCount > 0) {
      label = 'degraded';
      tone = 'warn';
    } else {
      label = 'down';
      tone = 'err';
    }
    return {
      label,
      tone,
      rtText: avgRT !== null ? `${avgRT}ms` : '',
      availText: avgAvail !== null ? `${avgAvail.toFixed(1)}% 24h` : '',
    };
  }

  async function refreshAll() {
    await Promise.all([loadProxies(), loadPorts(), loadContainers(), loadListeners(), loadHealthMonStatus()]);
  }

  $effect(() => {
    void refreshAll();
  });

  $effect(() => {
    if (appState.quickActionModal === 'proxy') {
      appState.clearQuickAction();
      openCreateModal();
    }
  });

  function formatBackend(be: Backend): string {
    if (be.scheme === 'uds') {
      return be.address.startsWith('uds://') ? be.address : `uds://${be.address}`;
    }
    const port = be.port ?? (be.scheme === 'https' ? 443 : 80);
    return `${be.scheme}://${be.address}:${port}`;
  }

  function primaryTargetForProxy(p: Site): string {
    const first = p.upstreams?.[0]?.backends?.find((b) => b.enabled) ?? p.upstreams?.[0]?.backends?.[0];
    if (first) return formatBackend(first);
    if (p.upstream_port) return `http://127.0.0.1:${p.upstream_port}`;
    return '';
  }

  function enabledBackendCount(p: Site): number {
    return (p.upstreams?.[0]?.backends ?? []).filter((b) => b.enabled).length;
  }

  function profileSpec(id: string | undefined): ProfileOption {
    return (
      PROFILE_OPTIONS.find((opt) => opt.id === (id || 'webapp').toLowerCase()) ?? PROFILE_OPTIONS[0]
    );
  }

  function parseTargetToDraft(raw: string): BackendDraft | null {
    const trimmed = raw.trim();
    if (!trimmed) return null;
    if (trimmed.toLowerCase().startsWith('uds://')) {
      return {
        id: draftSeq++,
        scheme: 'uds',
        address: trimmed.slice(6),
        port: '',
        weight: '1',
        enabled: true,
      };
    }
    const withScheme = trimmed.includes('://') ? trimmed : `http://${trimmed}`;
    try {
      const u = new URL(withScheme);
      const scheme = u.protocol === 'https:' ? 'https' : 'http';
      return {
        id: draftSeq++,
        scheme,
        address: u.hostname,
        port: u.port || (scheme === 'https' ? '443' : '80'),
        weight: '1',
        enabled: true,
      };
    } catch {
      return null;
    }
  }

  function resolveHintProfile(raw: string | undefined, fallback: ProxyProfileId): ProxyProfileId {
    if (!raw) return fallback;
    const norm = raw.trim().toLowerCase();
    return PROFILE_OPTIONS.find((opt) => opt.id === norm)?.id ?? fallback;
  }

  function openCreateModal(prefill?: {
    target?: string;
    profile?: ProxyProfileId;
    domain?: string;
    fromContainerLabel?: boolean;
  }) {
    editingName = null;
    formDomain = prefill?.domain || '';
    formTarget = prefill?.target || '127.0.0.1:3000';
    const nextProfile = prefill?.profile ?? 'webapp';
    const spec = profileSpec(nextProfile);
    formProfile = nextProfile;
    formStreaming = spec.streaming;
    formWebSocket = spec.websocket;
    formWebSocketPath = '/ws';
    formForceHttps = false;
    formListeners = [];
    formDefensePreset = '';
    formHeaderPreset = 'none';
    showAdvanced = false;
    showHealthMon = false;
    formHealthMon = { ...DEFAULT_HEALTHMON_CFG };
    formBackends = [];
    formRoutes = [];
    formError = '';
    formWarnings = [];
    modalProbeResult = null;
    previewByRouteUid = {};
    modalPrefillHint = Boolean(prefill?.fromContainerLabel);
    modalOpen = true;
  }

  function openEditModal(p: Site) {
    editingName = p.name;
    modalPrefillHint = false;
    formDomain = p.domains?.length ? p.domains.join(', ') : p.domain;
    formTarget = primaryTargetForProxy(p) || '127.0.0.1:3000';
    const rawProf = (p.profile || 'webapp').toLowerCase();
    const matched = PROFILE_OPTIONS.find((o) => o.id === rawProf)?.id ?? 'webapp';
    formProfile = matched;
    formStreaming = Boolean(p.streaming_mode);
    const wsRoute = (p.routes ?? []).find((r) => r.action === 'websocket');
    formWebSocket =
      matched === 'websocket' ||
      matched === 'nextjs' ||
      Boolean(p.websocket_path) ||
      (p.routes ?? []).some((r) => r.action === 'websocket' || r.websocket);
    formWebSocketPath = p.websocket_path || wsRoute?.path || '/ws';
    formForceHttps = Boolean(p.force_https);
    formListeners = [...(p.listeners ?? [])];
    formDefensePreset = p.defense_preset ?? '';
    formHeaderPreset = p.header_preset || 'none';
    showHealthMon = false;
    formHealthMon = { ...DEFAULT_HEALTHMON_CFG };
    hmConfigLoading = true;
    void api
      .healthmonConfigGet(p.name)
      .then((res) => {
        if (editingName === p.name && res?.config) {
          formHealthMon = { ...DEFAULT_HEALTHMON_CFG, ...res.config };
        }
      })
      .catch(() => {
        // Ignore if not configured yet
      })
      .finally(() => {
        if (editingName === p.name) hmConfigLoading = false;
      });

    const bes = p.upstreams?.[0]?.backends ?? [];
    formBackends =
      bes.length > 1
        ? bes.map((b) => ({
            id: draftSeq++,
            scheme: b.scheme,
            address: b.address,
            port: b.port ? String(b.port) : '',
            weight: String(b.weight ?? 1),
            enabled: b.enabled,
          }))
        : [];
    formRoutes = (p.routes ?? []).map((r) => ({ ...r, _uid: draftSeq++ }));
    showAdvanced = formBackends.length > 0 || formRoutes.length > 0;
    formError = '';
    formWarnings = [];
    modalProbeResult = null;
    previewByRouteUid = {};
    modalOpen = true;
  }

  function selectProfile(id: ProxyProfileId) {
    formProfile = id;
    const spec = profileSpec(id);
    formStreaming = spec.streaming;
    formWebSocket = spec.websocket;
  }

  function toggleListener(name: string) {
    if (formListeners.includes(name)) {
      formListeners = formListeners.filter((n) => n !== name);
    } else {
      formListeners = [...formListeners, name];
    }
  }

  function addBackendRow() {
    if (formBackends.length === 0) {
      const first = parseTargetToDraft(formTarget);
      if (first) {
        formBackends = [first];
      }
    }
    formBackends = [
      ...formBackends,
      { id: draftSeq++, scheme: 'http', address: '127.0.0.1', port: '3001', weight: '1', enabled: true },
    ];
  }

  function removeBackendRow(id: number) {
    formBackends = formBackends.filter((b) => b.id !== id);
  }

  function addRouteRow() {
    formRoutes = [
      ...formRoutes,
      {
        _uid: draftSeq++,
        id: `rt-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        match_type: 'prefix',
        path: '/api/',
        action: 'proxy',
        target: formTarget.trim() || 'http://127.0.0.1:3000',
        strip_prefix: false,
        websocket: false,
      },
    ];
  }

  function removeRouteRow(uid: number) {
    formRoutes = formRoutes.filter((r) => r._uid !== uid);
  }

  async function probeRow(p: Site) {
    const target = primaryTargetForProxy(p);
    if (!target || probingByName[p.name]) return;
    probingByName = { ...probingByName, [p.name]: true };
    try {
      const res = await api.diagProbe(target);
      probeResultsByName = { ...probeResultsByName, [p.name]: res };
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      probingByName = { ...probingByName, [p.name]: false };
    }
  }

  async function probeModalTarget() {
    const target = formTarget.trim();
    if (!target || modalProbing) return;
    modalProbing = true;
    modalProbeResult = null;
    try {
      modalProbeResult = await api.diagProbe(target);
    } catch (err) {
      formError = err instanceof ApiError ? err.message : String(err);
    } finally {
      modalProbing = false;
    }
  }

  async function previewRoute(rt: RouteDraft) {
    if (previewBusyUid === rt._uid) return;
    previewBusyUid = rt._uid;
    try {
      const upstream = rt.target?.trim() || formTarget.trim() || 'http://127.0.0.1:3000';
      const res = await api.diagRoutePreview({
        request_path: previewReqPath.trim() || `${rt.path}users?id=1`,
        prefix: rt.path.trim() || '/',
        strip_prefix: Boolean(rt.strip_prefix),
        upstream,
      });
      previewByRouteUid = { ...previewByRouteUid, [rt._uid]: res };
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      previewBusyUid = null;
    }
  }

  async function handleSaveProxy(e: SubmitEvent) {
    e.preventDefault();
    if (formSaving) return;
    formError = '';
    formWarnings = [];

    const domains = formDomain
      .split(',')
      .map((d) => d.trim().toLowerCase())
      .filter(Boolean);
    if (domains.length === 0) {
      formError = isZh ? '请输入至少一个有效域名。' : 'Enter at least one domain.';
      return;
    }

    let backendsPayload: Backend[] | undefined;
    if (formBackends.length > 0) {
      if (formBackends.some((b) => !b.address.trim())) {
        formError = isZh
          ? '每个后端实例都需要填写地址。'
          : 'Every backend instance requires an address.';
        return;
      }
      backendsPayload = formBackends.map((b) => ({
        scheme: b.scheme,
        address: b.address.trim(),
        port: b.scheme === 'uds' ? undefined : Number.parseInt(b.port, 10) || (b.scheme === 'https' ? 443 : 80),
        weight: Math.max(1, Number.parseInt(b.weight, 10) || 1),
        enabled: b.enabled,
      }));
    } else if (!formTarget.trim()) {
      formError = isZh ? '请输入上游目标地址或添加至少一个后端。' : 'Enter an upstream target or add a backend.';
      return;
    }

    const cleanRoutes: Route[] = formRoutes.map((rt) => ({
      id: rt.id,
      match_type: rt.match_type,
      path: rt.path,
      action: rt.action,
      upstream: rt.upstream,
      target: rt.target,
      strip_prefix: rt.strip_prefix,
      status_code: rt.status_code,
      websocket: rt.websocket,
      extra_headers: rt.extra_headers,
    }));

    const isUpdate = editingName !== null;
    const payload: QuickProxyRequest = {
      domain: domains[0],
      domains,
      target: backendsPayload ? undefined : formTarget.trim(),
      backends: backendsPayload,
      profile: formProfile,
      streaming_mode: formStreaming,
      websocket: formWebSocket,
      websocket_path: formWebSocket ? formWebSocketPath.trim() || '/ws' : undefined,
      force_https: formForceHttps,
      listeners: isUpdate ? formListeners : formListeners.length > 0 ? formListeners : undefined,
      defense_preset: formDefensePreset,
      clear_defense_preset: isUpdate && formDefensePreset === '' ? true : undefined,
      header_preset: formHeaderPreset !== 'none' ? formHeaderPreset : undefined,
      clear_header_preset: isUpdate && formHeaderPreset === 'none' ? true : undefined,
      routes: isUpdate ? cleanRoutes : cleanRoutes.length > 0 ? cleanRoutes : undefined,
    };

    formSaving = true;
    try {
      const res = editingName
        ? await api.proxiesUpdate(editingName, payload)
        : await api.proxiesCreate(payload);
      const savedName = res.name || editingName;
      if (savedName && (showHealthMon || editingName)) {
        try {
          await api.healthmonConfigPut(savedName, {
            ...formHealthMon,
            interval_sec: Math.min(300, Math.max(10, Number(formHealthMon.interval_sec) || 30)),
            expected_min: Math.min(599, Math.max(100, Number(formHealthMon.expected_min) || 200)),
            expected_max: Math.min(599, Math.max(100, Number(formHealthMon.expected_max) || 399)),
            fail_threshold: Math.min(100, Math.max(1, Number(formHealthMon.fail_threshold) || 3)),
            recover_threshold: Math.min(100, Math.max(1, Number(formHealthMon.recover_threshold) || 2)),
            cooldown_sec: Math.min(3600, Math.max(120, Number(formHealthMon.cooldown_sec) || 120)),
          });
        } catch (hmErr) {
          appState.toast(
            'warn',
            hmErr instanceof ApiError ? `HealthMon: ${hmErr.message}` : String(hmErr),
            5000,
          );
        }
      }
      if (res.warnings?.length) {
        appState.toast('warn', res.warnings[0], 6000);
      } else {
        appState.toast('ok', editingName ? appState.t.proxies.updatedOk : appState.t.proxies.createdOk);
      }
      modalOpen = false;
      await Promise.all([loadProxies(), loadPorts(), loadHealthMonStatus()]);
    } catch (err) {
      formError = err instanceof ApiError ? err.message : String(err);
    } finally {
      formSaving = false;
    }
  }

  async function handleConfirmDelete() {
    if (!deleteTarget || deleting) return;
    deleting = true;
    try {
      await api.proxiesDelete(deleteTarget.name);
      deleteTarget = null;
      appState.toast('ok', appState.t.proxies.deletedOk);
      await Promise.all([loadProxies(), loadPorts()]);
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      deleting = false;
    }
  }

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      if (modalOpen) modalOpen = false;
      else if (deleteTarget) deleteTarget = null;
    }
  }

  function categoryBadgeLabel(cat: DiscoveredPort['category']): string {
    if (cat === 'ai') return 'AI';
    if (cat === 'database') return 'Database';
    if (cat === 'system') return 'System';
    return 'App';
  }

  function findContainerHint(pt: DiscoveredPort) {
    return pt.container_matches?.find((m) => m.hint_domain || m.hint_profile);
  }

  let visiblePorts = $derived.by(() => {
    if (showAllPortCats) return ports;
    return ports.filter((p) => p.publish_recommended && !p.published_site);
  });

  let selectablePorts = $derived(
    ports.filter((p) => p.publish_recommended).slice(0, 8),
  );

  let currentProfileSpec = $derived(profileSpec(formProfile));
  let activeLbCount = $derived(formBackends.filter((b) => b.enabled && b.address.trim()).length);
  let totalLbSlots = $derived(
    formBackends
      .filter((b) => b.enabled && b.address.trim())
      .reduce((sum, b) => sum + Math.max(1, Math.min(32, Number.parseInt(b.weight, 10) || 1)), 0),
  );
  function weightPercent(be: BackendDraft): string {
    if (!be.enabled || totalLbSlots <= 0) return '0%';
    const w = Math.max(1, Math.min(32, Number.parseInt(be.weight, 10) || 1));
    return `${((w / totalLbSlots) * 100).toFixed(0)}%`;
  }
</script>

<svelte:window onkeydown={handleKeydown} />

<div class="pg-page">
  <header class="pg-header">
    <div>
      <h1 class="pg-title">{appState.t.proxies.title}</h1>
      <p class="pg-subtitle">{appState.t.proxies.subtitle}</p>
    </div>
    <div class="pg-actions">
      <button
        type="button"
        class="pg-btn subtle sm"
        disabled={portsLoading}
        onclick={() => {
          portsExpanded = true;
          void loadPorts();
        }}
      >
        <Icon name="search" size={13} />
        <span>{portsLoading ? appState.t.common.loading : appState.t.proxies.discoverBtn}</span>
      </button>
      <button type="button" class="pg-btn subtle sm" onclick={() => void refreshAll()}>
        <Icon name="refresh" size={13} />
        <span>{appState.t.common.refresh}</span>
      </button>
      <button
        type="button"
        class="pg-btn primary sm"
        disabled={!appState.hasScope('proxy:write') || (!appState.isAdmin && appState.siteScopeMode === 'restricted')}
        title={!appState.hasScope('proxy:write') ? appState.t.roles.viewerReadOnly : undefined}
        onclick={() => openCreateModal()}
      >
        <Icon name="plus" size={13} />
        <span>{isZh ? '快速反代' : 'Quick Proxy'}</span>
      </button>
    </div>
  </header>

  <!-- Proxy Hosts Table (Primary Protagonist First) -->
  <section class="pg-section" style="padding-top:0; border-bottom:none; margin-bottom:24px">
    <div class="pg-section-head">
      <h2 class="pg-section-title">
        {isZh ? '反向代理主机列表' : 'Reverse Proxy Hosts'}
        <span class="pg-badge neutral mono tabular">{proxies.length}</span>
      </h2>
    </div>

    {#if loadError}
      <div class="pg-alert err">
        <Icon name="error" size={15} />
        <span>{loadError}</span>
      </div>
    {:else if loading}
      <div class="pg-empty">{appState.t.common.loading}</div>
    {:else if proxies.length === 0}
      <div class="pg-empty">
        <span>{appState.t.proxies.empty}</span>
        {#if appState.hasScope('proxy:write') && (appState.isAdmin || appState.siteScopeMode === 'all')}
          <button type="button" class="pg-btn primary sm" onclick={() => openCreateModal()}>
            <Icon name="plus" size={13} />
            <span>{isZh ? '快速反代' : 'Quick Proxy'}</span>
          </button>
        {/if}
      </div>
    {:else}
      <div class="pg-table-wrap">
        <table class="pg-table">
          <thead>
            <tr>
              <th>{isZh ? '状态 / 探活' : 'Health'}</th>
              <th>{appState.t.proxies.domainLabel}</th>
              <th>{isZh ? '上游后端' : 'Upstream'}</th>
              <th>Profile</th>
              <th>HTTPS</th>
              <th class="col-right">{appState.t.common.actions}</th>
            </tr>
          </thead>
          <tbody>
            {#each proxies as p (p.name)}
              <tr>
                <td>
                  <div class="probe-cell">
                    {#if summarizeHealthMon(p.name)}
                      <span class={['pg-badge mono', summarizeHealthMon(p.name)?.tone ?? 'neutral']} title={isZh ? '主动健康监控状态' : 'Active health monitor status'}>
                        <span class={['probe-dot', summarizeHealthMon(p.name)?.tone === 'ok' ? 'ok' : summarizeHealthMon(p.name)?.tone === 'err' ? 'err' : 'amber']}></span>
                        {summarizeHealthMon(p.name)?.label ?? 'unknown'}
                      </span>
                      {#if summarizeHealthMon(p.name)?.rtText || summarizeHealthMon(p.name)?.availText}
                        <div class="dim mono tabular" style="font-size:11px">
                          {summarizeHealthMon(p.name)?.rtText}{summarizeHealthMon(p.name)?.rtText && summarizeHealthMon(p.name)?.availText ? ' · ' : ''}{summarizeHealthMon(p.name)?.availText}
                        </div>
                      {/if}
                    {:else if probingByName[p.name]}
                      <span class="pg-badge neutral mono">…</span>
                    {:else if probeResultsByName[p.name]}
                      <button
                        type="button"
                        class={[
                          'pg-badge mono probe-badge',
                          probeResultsByName[p.name].reachable ? 'ok' : 'err',
                        ]}
                        title={isZh
                          ? probeResultsByName[p.name].diagnosis_zh
                          : probeResultsByName[p.name].diagnosis_en}
                        onclick={() => void probeRow(p)}
                      >
                        <span
                          class={[
                            'probe-dot',
                            probeResultsByName[p.name].reachable ? 'ok' : 'err',
                          ]}
                        ></span>
                        {probeResultsByName[p.name].reachable
                          ? `${probeResultsByName[p.name].dial_ms}ms`
                          : probeResultsByName[p.name].error || (isZh ? '不可达' : 'Down')}
                      </button>
                      {#if !probeResultsByName[p.name].reachable}
                        <div class="probe-diag">
                          {isZh
                            ? probeResultsByName[p.name].diagnosis_zh
                            : probeResultsByName[p.name].diagnosis_en}
                        </div>
                      {/if}
                    {:else}
                      <button
                        type="button"
                        class="pg-btn ghost sm"
                        onclick={() => void probeRow(p)}
                      >
                        {isZh ? '探活' : 'Probe'}
                      </button>
                    {/if}
                    <button
                      type="button"
                      class="pg-btn ghost sm hm-probe-btn"
                      disabled={Boolean(hmProbingBySite[p.name])}
                      onclick={() => void runHealthMonProbe(p.name)}
                    >
                      {hmProbingBySite[p.name] ? '…' : isZh ? '立即探测' : 'Probe Now'}
                    </button>
                  </div>
                </td>
                <td>
                  <div class="mono domain-main">{p.domain}</div>
                  <div class="dim mono domain-sub">
                    {p.name}
                    {#if p.domains && p.domains.length > 1}
                      <span class="pg-badge neutral mono" style="margin-left:4px; min-height:18px; padding:0 6px; font-size:11px">
                        +{p.domains.length - 1}
                      </span>
                    {/if}
                  </div>
                </td>
                <td>
                  {#if enabledBackendCount(p) > 1}
                    <span class="pg-badge accent mono">
                      LB · {enabledBackendCount(p)} {isZh ? '个后端' : 'backends'}
                    </span>
                  {:else}
                    <span class="mono upstream-text">{primaryTargetForProxy(p) || '—'}</span>
                  {/if}
                  {#if p.routes && p.routes.length > 0}
                    <div class="dim mono domain-sub">
                      {p.routes.length} {isZh ? '条子路由' : 'route(s)'}
                    </div>
                  {/if}
                </td>
                <td>
                  <span
                    class={[
                      'pg-badge',
                      p.profile === 'ai-chat' || p.profile === 'ai-inference' || p.profile === 'mcp'
                        ? 'accent'
                        : 'neutral',
                    ]}
                  >
                    {isZh ? profileSpec(p.profile).shortZh : profileSpec(p.profile).shortEn}
                  </span>
                </td>
                <td>
                  {#if p.ssl_enabled}
                    <span
                      class={[
                        'pg-badge mono tabular',
                        p.ssl_days_left !== null && p.ssl_days_left !== undefined && p.ssl_days_left < 30
                          ? 'warn'
                          : 'ok',
                      ]}
                    >
                      <Icon name="lock" size={11} />
                      {p.ssl_days_left !== null && p.ssl_days_left !== undefined
                        ? `${p.ssl_days_left}d`
                        : 'HTTPS'}
                    </span>
                  {:else}
                    <span class="pg-badge neutral mono">HTTP</span>
                  {/if}
                </td>
                <td class="col-right">
                  <div class="row-actions">
                    <button
                      type="button"
                      class="pg-btn ghost sm"
                      disabled={Boolean(probingByName[p.name])}
                      onclick={() => void probeRow(p)}
                    >
                      {isZh ? '探活' : 'Probe'}
                    </button>
                    <button
                      type="button"
                      class="pg-btn ghost sm"
                      onclick={() => openEditModal(p)}
                    >
                      {appState.t.common.edit}
                    </button>
                    <button
                      type="button"
                      class="pg-btn ghost sm"
                      onclick={() => appState.openSiteDetail(p.name)}
                    >
                      {isZh ? '详情' : 'VHost'}
                    </button>
                    <button
                      type="button"
                      class="pg-btn ghost sm"
                      onclick={() => appState.openSiteDefense(p.name)}
                    >
                      5D
                    </button>
                    <button
                      type="button"
                      class="pg-btn danger sm"
                      disabled={p.managed_state === 'external' || !appState.hasScope('proxy:write')}
                      title={!appState.hasScope('proxy:write')
                        ? appState.t.roles.viewerReadOnly
                        : p.managed_state === 'external'
                          ? isZh
                            ? '外部配置不可直接删除'
                            : 'External config cannot be deleted here'
                          : undefined}
                      onclick={() => (deleteTarget = p)}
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
  </section>

  <!-- Discovered Local Listening Ports Bar -->
  <section class="pg-surface stack" style="gap:12px">
    <div class="pg-section-head">
      <h2 class="pg-section-title">
        <Icon name="activity" size={14} />
        {isZh ? '本机已发现待发布端口' : 'Discovered Local Ports'}
        <span class="pg-badge neutral mono tabular">{visiblePorts.length} / {ports.length}</span>
      </h2>
      <div class="row" style="gap:6px">
        <button
          type="button"
          class={['pg-chip', { active: showAllPortCats }]}
          onclick={() => (showAllPortCats = !showAllPortCats)}
        >
          {showAllPortCats ? (isZh ? '显示全部端口' : 'All ports') : isZh ? '仅推荐待发布' : 'Recommended'}
        </button>
        <button
          type="button"
          class="pg-btn ghost sm"
          onclick={() => (portsExpanded = !portsExpanded)}
        >
          {portsExpanded ? (isZh ? '收起' : 'Collapse') : isZh ? '展开' : 'Expand'}
        </button>
      </div>
    </div>

    {#if portsExpanded}
      {#if portsLoading && ports.length === 0}
        <div class="dim" style="font-size:13px">{appState.t.common.loading}</div>
      {:else if visiblePorts.length === 0}
        <div class="dim" style="font-size:13px">{appState.t.proxies.discoverEmpty}</div>
      {:else}
        <div class="port-strip">
          {#each visiblePorts.slice(0, showAllPortCats ? 40 : 8) as pt (pt.port)}
            <div class="port-item">
              <div class="port-main">
                <span class="mono port-addr">127.0.0.1:{pt.port}</span>
                <span
                  class={[
                    'pg-badge mono',
                    pt.category === 'ai'
                      ? 'accent'
                      : pt.category === 'database'
                        ? 'warn'
                        : 'neutral',
                  ]}
                >
                  {categoryBadgeLabel(pt.category)}
                </span>
                {#if pt.systemd_unit}
                  <span class="pg-badge neutral mono disc-badge" title={tDisc.systemdTitle}>
                    <Icon name="server" size={11} />
                    {pt.systemd_unit}
                  </span>
                {/if}
                {#if pt.container_matches && pt.container_matches.length > 0}
                  {#each pt.container_matches as cm (`${cm.runtime}:${cm.container_id}:${cm.private_port}`)}
                    <span
                      class={['pg-badge mono disc-badge', cm.confidence === 'exact' ? 'ok' : 'neutral']}
                      title={`${tDisc.containerMatchTitle}: ${cm.image}`}
                    >
                      {cm.runtime}:{cm.container_name}{#if cm.compose_project} ({cm.compose_project}){/if} · {cm.confidence === 'exact' ? tDisc.confidenceExact : tDisc.confidenceWildcard}
                    </span>
                  {/each}
                {/if}
                {#if pt.process || pt.label}
                  <span class="dim port-proc">{pt.label || pt.process}</span>
                {/if}
                {#if pt.needs_auth_warning}
                  <span class="pg-badge warn" title={appState.t.proxies.authWarn}>
                    <Icon name="warn" size={11} />
                    {isZh ? '需要鉴权警告' : 'Needs auth'}
                  </span>
                {/if}
              </div>
              <div class="port-act">
                {#if pt.published_site}
                  <button
                    type="button"
                    class="pg-btn ghost sm mono"
                    onclick={() => appState.openSiteDetail(pt.published_site || '')}
                  >
                    {appState.t.proxies.alreadyPublished}: {pt.published_site}
                  </button>
                {:else}
                  <button
                    type="button"
                    class="pg-btn subtle sm"
                    onclick={() => {
                      const fallbackProfile: ProxyProfileId =
                        pt.category === 'ai' ? 'ai-inference' : 'webapp';
                      const hintMatch = findContainerHint(pt);
                      openCreateModal({
                        target: `http://127.0.0.1:${pt.port}`,
                        profile: resolveHintProfile(hintMatch?.hint_profile, fallbackProfile),
                        domain: hintMatch?.hint_domain || undefined,
                        fromContainerLabel: Boolean(
                          hintMatch?.hint_domain || hintMatch?.hint_profile,
                        ),
                      });
                    }}
                  >
                    <Icon name="plus" size={12} />
                    <span>{appState.t.proxies.publishBtn}</span>
                  </button>
                {/if}
              </div>
            </div>
          {/each}
        </div>
      {/if}
    {/if}

    <!-- Opt-in Container Discovery Status Bar -->
    <div class="container-status-bar">
      <div class="container-status-row">
        <div class="row" style="gap:8px">
          <Icon name="layers" size={13} />
          <span class="container-bar-title">{tDisc.containerBarTitle}</span>
          {#if containerLoading && !containerDiscovery}
            <span class="dim" style="font-size:12px">{tDisc.loadingStatus}</span>
          {:else if containerErr}
            <span class="pg-badge err mono">{containerErr}</span>
          {:else if containerDiscovery}
            {#if containerDiscovery.enabled}
              <span class="pg-badge ok">{tDisc.enabledBadge}</span>
              <span class="pg-badge neutral mono tabular">
                {containerDiscovery.containers.length} {tDisc.containerCount}
              </span>
              {#each containerDiscovery.runtimes as rt (rt.runtime)}
                <span
                  class={['pg-badge mono', rt.available ? 'ok' : 'warn']}
                  title={rt.error || rt.socket_path}
                >
                  {rt.runtime}: {rt.available ? `${tDisc.runtimeOk} (${rt.count})` : tDisc.runtimeUnavailable}
                </span>
              {/each}
            {:else}
              <span class="pg-badge neutral">{tDisc.disabledBadge}</span>
              <button
                type="button"
                class="pg-btn ghost sm"
                onclick={() => (showContainerDisclosure = !showContainerDisclosure)}
              >
                <Icon name="info" size={12} />
                {showContainerDisclosure ? tDisc.hideDisclosure : tDisc.enableDisclosure}
              </button>
            {/if}
          {/if}
        </div>
      </div>

      {#if containerDiscovery && !containerDiscovery.enabled && showContainerDisclosure}
        <div class="container-disclosure stack" style="gap:10px">
          <div class="pg-alert warn" style="font-size:12.5px">
            <Icon name="warn" size={14} />
            <span>{isZh ? containerDiscovery.security_notice_zh : containerDiscovery.security_notice_en}</span>
          </div>
          <div class="pg-field">
            <div class="pg-field-label">
              <span>{tDisc.configSnippetLabel}</span>
              <button
                type="button"
                class="pg-btn ghost sm"
                onclick={() => void copySnippet(containerDiscovery?.drop_in_snippet || '')}
              >
                <Icon name="copy" size={12} />
                {appState.t.common.copy}
              </button>
            </div>
            <pre class="pg-code" style="font-size:12px">{containerDiscovery.drop_in_snippet}</pre>
          </div>
        </div>
      {/if}
    </div>
  </section>
</div>

<!-- Quick Proxy Create / Edit Modal -->
{#if modalOpen}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal wide" role="dialog" aria-modal="true" aria-labelledby="proxy-modal-title">
      <div class="pg-modal-head">
        <h3 id="proxy-modal-title" class="pg-modal-title">
          {editingName
            ? isZh
              ? `编辑反向代理：${editingName}`
              : `Edit Proxy: ${editingName}`
            : isZh
              ? '快速反向代理'
              : 'Quick Reverse Proxy'}
        </h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (modalOpen = false)}>
          <Icon name="x" size={14} />
        </button>
      </div>

      <form onsubmit={handleSaveProxy}>
        <div class="pg-modal-body stack" style="gap:18px">
          {#if formError}
            <div class="pg-alert err">
              <Icon name="error" size={15} />
              <span>{formError}</span>
            </div>
          {/if}

          {#if modalPrefillHint}
            <div class="pg-alert info" style="font-size:12.5px">
              <Icon name="info" size={14} />
              <span>{tDisc.prefillHint}</span>
            </div>
          {/if}

          {#if formWarnings.length > 0}
            <div class="pg-alert warn">
              <Icon name="warn" size={15} />
              <span>{formWarnings.join(' · ')}</span>
            </div>
          {/if}

          <!-- Top 2 core fields -->
          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="px-domain">
                <span>{isZh ? '域名（逗号分隔多域名）' : 'Domain(s) (comma-separated)'}</span>
              </label>
              <input
                id="px-domain"
                class="pg-input mono"
                bind:value={formDomain}
                placeholder="app.example.com, www.example.com"
                required
              />
            </div>

            <div class="pg-field">
              <label class="pg-field-label" for="px-target">
                <span>{appState.t.proxies.targetLabel}</span>
              </label>
              <div class="target-row">
                <input
                  id="px-target"
                  class="pg-input mono"
                  bind:value={formTarget}
                  oninput={() => (modalProbeResult = null)}
                  placeholder="127.0.0.1:3000"
                  required={formBackends.length === 0}
                />
                <button
                  type="button"
                  class="pg-btn subtle sm"
                  disabled={modalProbing || !formTarget.trim()}
                  onclick={() => void probeModalTarget()}
                >
                  {modalProbing ? '…' : isZh ? '测试连通性' : 'Test'}
                </button>
              </div>
              {#if selectablePorts.length > 0}
                <div class="port-chips">
                  <span class="dim" style="font-size:11.5px">{isZh ? '本机端口：' : 'Local:'}</span>
                  {#each selectablePorts as sp (sp.port)}
                    <button
                      type="button"
                      class="pg-chip mono"
                      style="min-height:24px; padding:2px 8px; font-size:11.5px"
                      onclick={() => {
                        formTarget = `http://127.0.0.1:${sp.port}`;
                        modalProbeResult = null;
                        if (sp.category === 'ai') selectProfile('ai-inference');
                      }}
                    >
                      :{sp.port}{sp.process ? ` ${sp.process}` : ''}
                    </button>
                  {/each}
                </div>
              {/if}
              {#if modalProbeResult}
                <div class={['pg-alert', modalProbeResult.reachable ? 'ok' : 'err']} style="margin-top:4px; padding:8px 10px; font-size:12.5px">
                  <Icon name={modalProbeResult.reachable ? 'check' : 'error'} size={14} />
                  <span>
                    <strong class="mono">
                      {modalProbeResult.reachable
                        ? `${modalProbeResult.dial_ms}ms`
                        : modalProbeResult.error || (isZh ? '不可达' : 'Unreachable')}
                    </strong>
                    · {isZh ? modalProbeResult.diagnosis_zh : modalProbeResult.diagnosis_en}
                  </span>
                </div>
              {/if}
            </div>
          </div>

          <!-- Application Profile selector cards -->
          <div class="pg-field">
            <span class="pg-field-label">{appState.t.proxies.profileLabel}</span>
            <div class="profile-grid">
              {#each PROFILE_OPTIONS as opt (opt.id)}
                <button
                  type="button"
                  class={['profile-card', { selected: formProfile === opt.id }]}
                  onclick={() => selectProfile(opt.id)}
                >
                  <span class="profile-card-name">{isZh ? opt.labelZh : opt.labelEn}</span>
                  <span class="dim profile-card-sub">
                    {#if opt.streaming}SSE 0-buf{:else if opt.websocket}WebSocket{:else}HTTP{/if}
                  </span>
                </button>
              {/each}
            </div>
            <div class="pg-field-hint">
              {isZh ? currentProfileSpec.descZh : currentProfileSpec.descEn}
            </div>
          </div>

          {#if formProfile === 'ai-inference'}
            <div class="pg-alert warn">
              <Icon name="warn" size={16} />
              <span>
                {isZh
                  ? '本地模型推理服务直接暴露公网存在高风险，强烈建议同时启用 IP 白名单或 API 防护（例如在下方选择 AI 爬虫管控 / API 限流保护）。'
                  : 'Exposing local LLM inference directly to the internet carries high abuse and cost risk. Enable an IP allowlist or defense preset below.'}
              </span>
            </div>
          {/if}

          <!-- Quick switches -->
          <div class="quick-grid">
            <label class="pg-switch">
              <input
                type="checkbox"
                checked={formStreaming}
                onchange={(e) => (formStreaming = e.currentTarget.checked)}
              />
              <span class="pg-switch-track"></span>
              <span>{isZh ? 'AI 流式响应 / SSE 无缓冲' : 'Zero-buffer SSE / Streaming'}</span>
            </label>

            <label class="pg-switch">
              <input
                type="checkbox"
                checked={formWebSocket}
                onchange={(e) => (formWebSocket = e.currentTarget.checked)}
              />
              <span class="pg-switch-track"></span>
              <span>{appState.t.proxies.websocketLabel}</span>
            </label>

            <label class="pg-switch">
              <input
                type="checkbox"
                checked={formForceHttps}
                onchange={(e) => (formForceHttps = e.currentTarget.checked)}
              />
              <span class="pg-switch-track"></span>
              <span>{isZh ? '强制 HTTPS（自动挂接 :80 & :443）' : 'Force HTTPS (:80 & :443)'}</span>
            </label>
          </div>

          {#if formWebSocket}
            <div class="pg-field" style="max-width:260px">
              <label class="pg-field-label" for="px-ws-path">WebSocket URI</label>
              <input id="px-ws-path" class="pg-input mono" bind:value={formWebSocketPath} placeholder="/ws" />
            </div>
          {/if}

          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="px-defense">{appState.t.proxies.defenseLabel}</label>
              <select id="px-defense" class="pg-select" bind:value={formDefensePreset}>
                {#each DEFENSE_PRESETS as dp (dp.id)}
                  <option value={dp.id}>{isZh ? dp.zh : dp.en}</option>
                {/each}
              </select>
            </div>

            <div class="pg-field">
              <label class="pg-field-label" for="px-header-preset">{isZh ? '代理安全头 / CORS 预设' : 'Security Headers / CORS Preset'}</label>
              <select id="px-header-preset" class="pg-select mono" bind:value={formHeaderPreset}>
                {#each HEADER_PRESETS as hp (hp.id)}
                  <option value={hp.id}>{isZh ? hp.zh : hp.en}</option>
                {/each}
              </select>
            </div>
          </div>

          <div class="pg-field">
            <span class="pg-field-label">{isZh ? '绑定监听器（留空默认 HTTP/HTTPS）' : 'Listeners (blank = default)'}</span>
            <div class="row" style="gap:6px">
              {#if listeners.length === 0}
                <span class="dim" style="font-size:12.5px">{isZh ? '自动匹配默认 :80 / :443' : 'Auto-attach :80 / :443'}</span>
              {:else}
                {#each listeners as l (l.name)}
                  <button
                    type="button"
                    class={['pg-chip mono', { active: formListeners.includes(l.name) }]}
                    onclick={() => toggleListener(l.name)}
                  >
                    {l.name} ({l.address})
                  </button>
                {/each}
              {/if}
            </div>
          </div>

          <!-- Collapsible Advanced: LB Pool & Sub-path Routing -->
          <div class="adv-box">
            <button
              type="button"
              class="adv-toggle"
              aria-expanded={showAdvanced}
              onclick={() => (showAdvanced = !showAdvanced)}
            >
              <span>
                {isZh
                  ? '高级：多后端负载均衡 & 子路径分流'
                  : 'Advanced: Load Balancer & Sub-path Routes'}
              </span>
              <span class="pg-badge neutral mono">
                {formBackends.length > 0 ? `${formBackends.length} backends · ` : ''}{formRoutes.length} routes
              </span>
            </button>

            {#if showAdvanced}
              <div class="stack" style="gap:16px; padding-top:14px">
                <!-- Multi-backend Load Balancer -->
                <div class="stack" style="gap:8px">
                  <div class="pg-section-head">
                    <span class="pg-field-label">{isZh ? '多后端负载均衡池' : 'Load Balancer Pool'}</span>
                    <button type="button" class="pg-btn subtle sm" onclick={addBackendRow}>
                      <Icon name="plus" size={12} />
                      <span>{isZh ? '添加后端实例' : 'Add Backend'}</span>
                    </button>
                  </div>
                  {#if activeLbCount > 1}
                    <div class="pg-alert info" style="padding:8px 10px; font-size:12.5px">
                      <Icon name="info" size={14} />
                      <span>
                        {isZh
                          ? `检测到 ${activeLbCount} 个启用后端，保存后将自动生成 OLS type loadbalancer 负载均衡池。`
                          : `${activeLbCount} enabled backends — OLS type loadbalancer pool will be generated.`}
                      </span>
                    </div>
                  {/if}
                  {#if formBackends.length > 0}
                    <div class={['pg-alert', totalLbSlots > 32 ? 'warn' : 'info']} style="padding:8px 10px; font-size:12px">
                      <Icon name={totalLbSlots > 32 ? 'warn' : 'info'} size={14} />
                      <span>
                        {isZh
                          ? `当前权重槽位总计 ${totalLbSlots} / 32（OLS 负载均衡池通过槽位展开实现灰度比例，总槽位建议 ≤ 32）。`
                          : `Total weight slots: ${totalLbSlots} / 32 (OLS expands weights into slots; keep total ≤ 32).`}
                      </span>
                    </div>
                  {/if}
                  {#each formBackends as be (be.id)}
                    <div class="be-card">
                      <div class="be-row">
                        <select class="pg-select mono" bind:value={be.scheme}>
                          <option value="http">http</option>
                          <option value="https">https</option>
                          <option value="uds">uds</option>
                        </select>
                        <input class="pg-input mono" bind:value={be.address} placeholder={be.scheme === 'uds' ? '/run/app.sock' : '127.0.0.1'} />
                        <input class="pg-input mono" bind:value={be.port} disabled={be.scheme === 'uds'} placeholder="3000" />
                        <input class="pg-input mono" type="number" min="1" max="32" bind:value={be.weight} placeholder="weight" />
                        <label class="pg-switch" title={appState.t.common.enabled}>
                          <input type="checkbox" bind:checked={be.enabled} />
                          <span class="pg-switch-track"></span>
                        </label>
                        <button type="button" class="pg-btn danger sm" onclick={() => removeBackendRow(be.id)}>
                          <Icon name="trash" size={12} />
                        </button>
                      </div>
                      <div class="weight-slider-row">
                        <span class="dim" style="font-size:11.5px">{isZh ? '灰度权重' : 'Weight'}</span>
                        <input
                          type="range"
                          min="1"
                          max="16"
                          class="weight-range"
                          aria-label={isZh ? '后端权重滑块' : 'Backend weight slider'}
                          value={Math.min(16, Math.max(1, Number.parseInt(be.weight, 10) || 1))}
                          oninput={(e) => (be.weight = e.currentTarget.value)}
                        />
                        <span class="mono tabular pg-badge neutral" style="min-height:20px;font-size:11px">
                          w={be.weight || '1'} · {weightPercent(be)}
                        </span>
                      </div>
                    </div>
                  {/each}
                </div>

                <!-- Sub-path Routes -->
                <div class="stack" style="gap:8px; padding-top:12px; border-top:1px solid var(--line)">
                  <div class="pg-section-head">
                    <span class="pg-field-label">{isZh ? '子路径路由分流' : 'Sub-path Routes'}</span>
                    <button type="button" class="pg-btn subtle sm" onclick={addRouteRow}>
                      <Icon name="plus" size={12} />
                      <span>{isZh ? '添加子路径' : 'Add Route'}</span>
                    </button>
                  </div>
                  {#if formRoutes.length > 0}
                    <div class="row" style="gap:8px">
                      <span class="dim" style="font-size:12px">{isZh ? '测试请求路径：' : 'Preview request:'}</span>
                      <input class="pg-input mono" style="max-width:260px; min-height:30px" bind:value={previewReqPath} placeholder="/api/users?id=1" />
                    </div>
                    {#each formRoutes as rt (rt._uid)}
                      <div class="route-card">
                        <div class="route-row">
                          <input class="pg-input mono" bind:value={rt.path} placeholder="/api/" />
                          <select class="pg-select mono" bind:value={rt.action}>
                            <option value="proxy">proxy</option>
                            <option value="websocket">websocket</option>
                            <option value="static">static</option>
                            <option value="redirect">redirect</option>
                            <option value="deny">deny</option>
                          </select>
                          <input class="pg-input mono" bind:value={rt.target} placeholder="http://127.0.0.1:4000" />
                          <button type="button" class="pg-btn subtle sm" disabled={previewBusyUid === rt._uid} onclick={() => void previewRoute(rt)}>
                            {isZh ? '预览' : 'Preview'}
                          </button>
                          <button type="button" class="pg-btn danger sm" onclick={() => removeRouteRow(rt._uid)}>
                            <Icon name="trash" size={12} />
                          </button>
                        </div>
                        <div class="row" style="gap:16px; margin-top:6px">
                          <label class="pg-switch" style="font-size:12px">
                            <input type="checkbox" checked={Boolean(rt.strip_prefix)} onchange={(e) => (rt.strip_prefix = e.currentTarget.checked)} />
                            <span class="pg-switch-track"></span>
                            <span>Strip Prefix</span>
                          </label>
                          <label class="pg-switch" style="font-size:12px">
                            <input type="checkbox" checked={Boolean(rt.websocket)} onchange={(e) => (rt.websocket = e.currentTarget.checked)} />
                            <span class="pg-switch-track"></span>
                            <span>WebSocket</span>
                          </label>
                        </div>
                        {#if previewByRouteUid[rt._uid]}
                          <div class="route-preview mono">
                            {previewByRouteUid[rt._uid].request_path} → <strong>{previewByRouteUid[rt._uid].upstream_url}</strong>
                            {#if previewByRouteUid[rt._uid].warnings?.length}
                              <span style="color:var(--amber)"> · {previewByRouteUid[rt._uid].warnings?.join('; ')}</span>
                            {/if}
                          </div>
                        {/if}
                      </div>
                    {/each}
                  {/if}
                </div>
              </div>
            {/if}
          </div>

          <!-- Collapsible Health Monitor & Auto-Eject Settings -->
          <div class="adv-box">
            <button
              type="button"
              class="adv-toggle"
              aria-expanded={showHealthMon}
              onclick={() => (showHealthMon = !showHealthMon)}
            >
              <span>
                {isZh ? '健康监控与自动摘除 (HealthMon)' : 'Health Monitoring & Auto-Eject'}
              </span>
              <span class={['pg-badge mono', formHealthMon.auto_eject ? 'warn' : 'neutral']}>
                {formHealthMon.auto_eject
                  ? isZh ? '自动摘除已开启' : 'auto_eject ON'
                  : isZh ? '只读观测模式' : 'read-only'}
              </span>
            </button>

            {#if showHealthMon}
              <div class="stack" style="gap:12px; padding-top:14px">
                {#if hmConfigLoading}
                  <div class="dim" style="font-size:12px">{appState.t.common.loading}</div>
                {/if}
                <div class="pg-alert warn" style="font-size:12px; padding:8px 10px">
                  <Icon name="info" size={14} />
                  <span>
                    {isZh
                      ? '说明：默认只读不改配置；开启自动摘除 (auto_eject) 会在故障切换时触发 OLS 重载并可能短暂影响长连接，且始终保留最后 1 个存活节点。'
                      : 'Note: read-only by default. Enabling auto_eject triggers an OLS reload on failover (which may briefly affect long connections) and always keeps at least 1 live backend.'}
                  </span>
                </div>
                <div class="row" style="gap:18px; flex-wrap:wrap">
                  <label class="pg-switch">
                    <input type="checkbox" bind:checked={formHealthMon.enabled} />
                    <span class="pg-switch-track"></span>
                    <span>{isZh ? '启用主动健康探测' : 'Enable active probing'}</span>
                  </label>
                  <label class="pg-switch">
                    <input type="checkbox" bind:checked={formHealthMon.auto_eject} />
                    <span class="pg-switch-track"></span>
                    <span>{isZh ? '开启自动摘除 (auto_eject)' : 'Enable auto-eject'}</span>
                  </label>
                </div>
                <div class="grid-3">
                  <div class="pg-field">
                    <label class="pg-field-label" for="hm-interval">{isZh ? '探测间隔 (s)' : 'Interval (s)'}</label>
                    <input id="hm-interval" class="pg-input mono tabular" type="number" min="10" max="300" bind:value={formHealthMon.interval_sec} />
                  </div>
                  <div class="pg-field">
                    <label class="pg-field-label" for="hm-path">{isZh ? '健康路径' : 'Health Path'}</label>
                    <input id="hm-path" class="pg-input mono" bind:value={formHealthMon.health_path} placeholder="/healthz" />
                  </div>
                  <div class="pg-field">
                    <label class="pg-field-label" for="hm-cool">{isZh ? '冷却时间 (s)' : 'Cooldown (s)'}</label>
                    <input id="hm-cool" class="pg-input mono tabular" type="number" min="120" max="3600" bind:value={formHealthMon.cooldown_sec} />
                  </div>
                </div>
                <div class="grid-4">
                  <div class="pg-field">
                    <label class="pg-field-label" for="hm-min">expected_min</label>
                    <input id="hm-min" class="pg-input mono tabular" type="number" min="100" max="599" bind:value={formHealthMon.expected_min} />
                  </div>
                  <div class="pg-field">
                    <label class="pg-field-label" for="hm-max">expected_max</label>
                    <input id="hm-max" class="pg-input mono tabular" type="number" min="100" max="599" bind:value={formHealthMon.expected_max} />
                  </div>
                  <div class="pg-field">
                    <label class="pg-field-label" for="hm-fail">{isZh ? '失败阈值' : 'Fail threshold'}</label>
                    <input id="hm-fail" class="pg-input mono tabular" type="number" min="1" max="100" bind:value={formHealthMon.fail_threshold} />
                  </div>
                  <div class="pg-field">
                    <label class="pg-field-label" for="hm-rec">{isZh ? '恢复阈值' : 'Recover threshold'}</label>
                    <input id="hm-rec" class="pg-input mono tabular" type="number" min="1" max="100" bind:value={formHealthMon.recover_threshold} />
                  </div>
                </div>
              </div>
            {/if}
          </div>
        </div>

        <div class="pg-modal-foot">
          <button type="button" class="pg-btn subtle" onclick={() => (modalOpen = false)}>
            {appState.t.common.cancel}
          </button>
          <button type="submit" class="pg-btn primary" disabled={formSaving}>
            {formSaving ? appState.t.common.saving : editingName ? appState.t.common.save : appState.t.proxies.createBtn}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- Delete Confirm Modal -->
{#if deleteTarget}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="del-proxy-title">
      <div class="pg-modal-head">
        <h3 id="del-proxy-title" class="pg-modal-title">{isZh ? '确认删除反向代理' : 'Delete Reverse Proxy'}</h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (deleteTarget = null)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <div class="pg-modal-body stack" style="gap:8px">
        <p style="margin:0">{appState.t.proxies.deleteConfirm}</p>
        <div class="mono" style="font-weight:600">{deleteTarget.domain} ({deleteTarget.name})</div>
      </div>
      <div class="pg-modal-foot">
        <button type="button" class="pg-btn subtle" onclick={() => (deleteTarget = null)}>{appState.t.common.cancel}</button>
        <button type="button" class="pg-btn danger" disabled={deleting} onclick={() => void handleConfirmDelete()}>
          {deleting ? appState.t.common.loading : appState.t.common.delete}
        </button>
      </div>
    </div>
  </div>
{/if}

<style>
  .port-strip {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .port-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 12px;
    border-radius: var(--radius-md);
    background: var(--bg);
    border: 1px solid var(--line);
    flex-wrap: wrap;
  }

  .port-main {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .port-addr {
    font-weight: 600;
    font-size: 13px;
  }

  .port-proc {
    font-size: 12.5px;
  }

  .probe-cell {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 4px;
  }

  .probe-badge {
    border: none;
    cursor: pointer;
  }

  .probe-dot {
    width: 7px;
    height: 7px;
    border-radius: 999px;
    background: currentColor;
  }

  .probe-diag {
    font-size: 11.5px;
    color: var(--red);
    max-width: 220px;
    line-height: 1.35;
  }

  .domain-main {
    font-weight: 600;
    color: var(--ink);
  }

  .domain-sub {
    font-size: 12px;
    margin-top: 2px;
  }

  .upstream-text {
    font-size: 12.5px;
    color: var(--ink-2);
    overflow-wrap: anywhere;
  }

  .row-actions {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    flex-wrap: nowrap;
  }

  .target-row {
    display: flex;
    gap: 8px;
    align-items: center;
  }

  .port-chips {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 5px;
    margin-top: 2px;
  }

  .profile-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 8px;
  }

  @media (max-width: 640px) {
    .profile-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }

  .profile-card {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 3px;
    padding: 9px 11px;
    border-radius: var(--radius-md);
    border: 1px solid var(--line);
    background: var(--surface);
    color: var(--ink);
    text-align: left;
    transition: border-color 120ms ease, background-color 120ms ease;
  }

  .profile-card:hover {
    border-color: var(--line-strong);
    background: var(--surface-hover);
  }

  .profile-card.selected {
    border-color: var(--accent);
    background: var(--accent-soft);
  }

  .profile-card-name {
    font-size: 13px;
    font-weight: 600;
  }

  .profile-card-sub {
    font-size: 11px;
    font-family: var(--font-mono);
  }

  .quick-grid {
    display: flex;
    flex-wrap: wrap;
    gap: 18px;
    padding: 12px 14px;
    background: var(--surface);
    border-radius: var(--radius-md);
  }

  .adv-box {
    border-top: 1px solid var(--line);
    padding-top: 12px;
  }

  .adv-toggle {
    width: 100%;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    border: none;
    background: transparent;
    padding: 4px 0;
    color: var(--ink-2);
    font-size: 13.5px;
    font-weight: 600;
  }

  .adv-toggle:hover {
    color: var(--ink);
  }

  .be-row {
    display: grid;
    grid-template-columns: 88px minmax(0, 1fr) 82px 72px auto auto;
    gap: 8px;
    align-items: center;
  }

  @media (max-width: 680px) {
    .be-row {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }

  .route-card {
    padding: 10px;
    border: 1px solid var(--line);
    border-radius: var(--radius-md);
    background: var(--surface);
  }

  .route-row {
    display: grid;
    grid-template-columns: 110px 112px minmax(0, 1fr) auto auto;
    gap: 8px;
    align-items: center;
  }

  @media (max-width: 680px) {
    .route-row {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  .route-preview {
    margin-top: 6px;
    font-size: 12px;
    color: var(--ink-2);
    overflow-wrap: anywhere;
  }

  .disc-badge {
    font-size: 11px;
    min-height: 20px;
    padding: 1px 7px;
  }

  .container-status-bar {
    padding-top: 10px;
    border-top: 1px solid var(--line);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .container-status-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .container-bar-title {
    font-size: 12.5px;
    font-weight: 560;
    color: var(--ink-2);
  }

  .container-disclosure {
    padding: 12px;
    border-radius: var(--radius-md);
    border: 1px solid var(--line);
    background: var(--bg);
  }

  .hm-probe-btn {
    min-height: 22px;
    padding: 1px 6px;
    font-size: 11px;
  }

  .be-card {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px;
    border: 1px solid var(--line);
    border-radius: var(--radius-sm);
    background: var(--bg);
  }

  .weight-slider-row {
    display: flex;
    align-items: center;
    gap: 10px;
  }

  .weight-range {
    flex: 1;
    accent-color: var(--accent);
  }

  .probe-dot.amber {
    background: var(--amber);
  }
</style>
