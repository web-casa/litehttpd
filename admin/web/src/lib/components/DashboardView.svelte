<script lang="ts">
  import { api, apiUrl, ApiError } from '../api';
  import { fmtBytes, fmtDuration, fmtNum, fmtPct } from '../format';
  import { appState } from '../state.svelte';
  import type {
    CertificateInfo,
    LogEntry,
    RTReportSnapshot,
    ShmMetrics,
    Site,
    StreamMetricsEvent,
    SystemStats,
    TelemetryPoint,
    TelemetryTier,
  } from '../types';
  import AccessLogDrawer from './AccessLogDrawer.svelte';
  import Icon from './Icon.svelte';
  import TrendSparkline from './TrendSparkline.svelte';

  const MAX_SAMPLES = 28;
  const MAX_COMPACT_LOGS = 8;

  let shm = $state.raw<ShmMetrics | null>(null);
  let system = $state.raw<SystemStats | null>(null);
  let metricsRestricted = $state(false);
  let shmError = $state('');
  let lastTs = $state('');
  let streamState = $state<'connecting' | 'live' | 'paused' | 'error'>('connecting');
  let paused = $state(false);
  let reqHistory = $state<number[]>([]);
  let cpuHistory = $state<number[]>([]);
  let memHistory = $state<number[]>([]);

  let sites = $state.raw<Site[]>([]);
  let sitesLoading = $state(true);
  let sitesError = $state('');

  let banCount = $state<number | null>(null);
  let fwdOnline = $state<boolean | null>(null);

  let certs = $state.raw<CertificateInfo[]>([]);
  let compactLogs = $state<Array<{ key: number; entry: LogEntry }>>([]);
  let logsLoading = $state(true);
  let logsError = $state('');

  // v3.3.0: RTReport, Telemetry Series & Live Access Log Drawer
  let rtReport = $state.raw<RTReportSnapshot | null>(null);
  let rtError = $state('');
  let seriesTier = $state<TelemetryTier>('1h');
  let seriesPoints = $state.raw<TelemetryPoint[]>([]);
  let seriesLoading = $state(false);
  let accessDrawerOpen = $state(false);

  let prevReq: number | null = null;
  let logKeySeq = 1;

  let isZh = $derived(appState.locale === 'zh');

  function applySnapshot(
    nextShm: ShmMetrics | null,
    nextSys: SystemStats | null,
    ts: string,
    restricted = false,
  ) {
    metricsRestricted = restricted;
    lastTs = ts;
    if (restricted) {
      shm = null;
      system = null;
      shmError = '';
      appState.shmAvailable = false;
      return;
    }
    shm = nextShm;
    system = nextSys;
    if (nextSys) {
      appState.olsRunning = nextSys.ols_running;
      cpuHistory = [...cpuHistory.slice(-(MAX_SAMPLES - 1)), Math.round(nextSys.cpu_percent * 10) / 10];
      memHistory = [
        ...memHistory.slice(-(MAX_SAMPLES - 1)),
        Math.round(nextSys.mem_used_percent * 10) / 10,
      ];
    }
    if (nextShm?.available) {
      shmError = '';
      appState.shmAvailable = true;
      if (nextShm.has_cl9) {
        appState.updateEpoch(nextShm.policy_epoch, true);
      }
      if (prevReq !== null) {
        const delta = Math.max(0, nextShm.requests_total - prevReq);
        reqHistory = [...reqHistory.slice(-(MAX_SAMPLES - 1)), delta];
      }
      prevReq = nextShm.requests_total;
    } else {
      appState.shmAvailable = false;
    }
  }

  function isProxyEntry(s: Site): boolean {
    if (s.template === 'proxy' || (s.upstreams && s.upstreams.length > 0)) return true;
    return (s.routes ?? []).some((rt) => rt.action === 'proxy' || rt.action === 'websocket');
  }

  async function refreshMetrics() {
    try {
      const res = await api.metrics();
      const restricted = Boolean(res.restricted);
      shmError = restricted ? '' : (res.shm_error ?? '');
      applySnapshot(
        !restricted && res.shm?.available ? res.shm : null,
        restricted ? null : (res.system ?? null),
        res.timestamp,
        restricted,
      );
    } catch (err) {
      if (err instanceof ApiError && err.status !== 401) {
        appState.toast('err', err.message);
      }
    }
  }

  async function loadOverviewData() {
    sitesLoading = true;
    sitesError = '';
    const isAdmin = appState.isAdmin;
    logsLoading = isAdmin;
    logsError = '';

    const [sitesRes, certsRes, fwdRes, logsRes] = await Promise.allSettled([
      api.sitesList(),
      api.certsList(),
      isAdmin ? api.firewalldStatus() : Promise.resolve(null),
      isAdmin ? api.logs({ file: 'error', lines: MAX_COMPACT_LOGS }) : Promise.resolve(null),
    ]);

    if (sitesRes.status === 'fulfilled') {
      const list = sitesRes.value.sites ?? [];
      sites = list;
      appState.siteCount = list.length;
      appState.proxyCount = list.filter(isProxyEntry).length;
    } else {
      sitesError =
        sitesRes.reason instanceof ApiError ? sitesRes.reason.message : String(sitesRes.reason);
    }
    sitesLoading = false;

    if (isAdmin) {
      if (fwdRes.status === 'fulfilled' && fwdRes.value) {
        fwdOnline = true;
        banCount = fwdRes.value.active_count + fwdRes.value.active_cidr_count;
        appState.banCount = banCount;
      } else {
        fwdOnline = false;
        banCount = null;
      }
    } else {
      fwdOnline = null;
      banCount = null;
    }

    if (certsRes.status === 'fulfilled') {
      certs = certsRes.value.certificates ?? [];
    }

    if (isAdmin) {
      if (logsRes.status === 'fulfilled' && logsRes.value) {
        compactLogs = (logsRes.value.entries ?? [])
          .slice(-MAX_COMPACT_LOGS)
          .map((entry) => ({ key: logKeySeq++, entry }));
      } else if (logsRes.status === 'rejected') {
        logsError =
          logsRes.reason instanceof ApiError ? logsRes.reason.message : String(logsRes.reason);
      }
    } else {
      compactLogs = [];
    }
    logsLoading = false;
  }

  async function loadRTReport() {
    if (!appState.isAdmin) return;
    try {
      rtReport = await api.telemetryRTReport();
      rtError = '';
    } catch (err) {
      rtError = err instanceof ApiError ? err.message : String(err);
    }
  }

  async function loadTelemetrySeries(tier: TelemetryTier) {
    if (!appState.isAdmin) return;
    seriesLoading = true;
    try {
      const res = await api.telemetrySeries(tier);
      if (tier === seriesTier) {
        seriesPoints = res.points ?? [];
      }
    } catch {
      // Non-fatal: keep previous points or empty state
    } finally {
      if (tier === seriesTier) seriesLoading = false;
    }
  }

  function changeSeriesTier(next: TelemetryTier) {
    seriesTier = next;
    void loadTelemetrySeries(next);
  }

  async function copyPrometheusEndpoint() {
    const path = `${window.location.origin}${apiUrl('api/v1/metrics/prometheus').replace(/^\.\//, '/')}`;
    try {
      await navigator.clipboard.writeText(path);
      appState.toast('ok', isZh ? '已复制 Prometheus 指标端点' : 'Copied Prometheus metrics endpoint');
    } catch {
      appState.toast('info', path);
    }
  }

  async function refreshAll() {
    await Promise.all([refreshMetrics(), loadOverviewData(), loadRTReport(), loadTelemetrySeries(seriesTier)]);
  }

  $effect(() => {
    void refreshMetrics();
    void loadOverviewData();
    void loadRTReport();
    void loadTelemetrySeries(seriesTier);
  });

  $effect(() => {
    if (paused || !appState.isAdmin) return;
    const timer = window.setInterval(() => {
      void loadRTReport();
    }, 10000);
    return () => window.clearInterval(timer);
  });

  $effect(() => {
    if (paused) {
      streamState = 'paused';
      return;
    }
    streamState = 'connecting';
    const es = new EventSource(apiUrl('api/v1/dashboard/stream'), { withCredentials: true });

    const onMetrics = (ev: MessageEvent) => {
      try {
        const data = JSON.parse(ev.data) as StreamMetricsEvent;
        streamState = 'live';
        const restricted = Boolean(data.restricted);
        applySnapshot(
          !restricted && data.shm?.available ? data.shm : null,
          restricted ? null : (data.system ?? null),
          data.ts,
          restricted,
        );
      } catch {
        // Ignore malformed SSE frame.
      }
    };

    const onLog = (ev: MessageEvent) => {
      try {
        const data = JSON.parse(ev.data) as { line?: string };
        if (data.line) {
          const entry: LogEntry = {
            line: 0,
            level: detectLogLevel(data.line),
            text: data.line,
          };
          compactLogs = [
            ...compactLogs.slice(-(MAX_COMPACT_LOGS - 1)),
            { key: logKeySeq++, entry },
          ];
        }
      } catch {
        // Ignore malformed log frame.
      }
    };

    es.addEventListener('metrics', onMetrics);
    es.addEventListener('log', onLog);
    es.onerror = () => {
      if (!paused) streamState = 'error';
    };

    return () => {
      es.removeEventListener('metrics', onMetrics);
      es.removeEventListener('log', onLog);
      es.close();
    };
  });

  function detectLogLevel(text: string): string {
    const u = text.toUpperCase();
    if (u.includes('[ERROR]') || u.includes('[FATAL]') || u.includes('[ALERT]')) return 'ERROR';
    if (u.includes('[WARN]')) return 'WARN';
    if (u.includes('[NOTICE]')) return 'NOTICE';
    return 'INFO';
  }

  function logBadgeClass(level: string | undefined, text: string): string {
    const lv = (level || detectLogLevel(text)).toUpperCase();
    if (lv === 'ERROR' || lv === 'FATAL' || lv === 'ALERT') return 'err';
    if (lv === 'WARN' || lv === 'WARNING') return 'warn';
    return 'neutral';
  }

  function logBadgeLabel(level: string | undefined, text: string): string {
    const lv = (level || detectLogLevel(text)).toUpperCase();
    if (lv === 'FATAL' || lv === 'ALERT') return 'ERR';
    if (lv === 'WARNING') return 'WARN';
    return lv.slice(0, 6);
  }

  function sparkPath(values: number[], width = 96, height = 22, maxFixed?: number): string {
    if (values.length < 2) return '';
    const maxVal = maxFixed ?? Math.max(1, ...values);
    const step = width / (values.length - 1);
    return values
      .map((v, i) => {
        const x = (i * step).toFixed(1);
        const y = (height - 2 - (Math.min(v, maxVal) / maxVal) * (height - 4)).toFixed(1);
        return `${x},${y}`;
      })
      .join(' ');
  }

  function profileLabel(s: Site): string {
    const p = (s.profile || s.template || 'static').toLowerCase();
    switch (p) {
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
      case 'wordpress':
        return appState.t.profiles.wordpress;
      case 'php':
        return appState.t.profiles.php;
      case 'spa':
        return appState.t.profiles.spa;
      case 'proxy':
        return appState.t.sites.tplProxyName;
      case 'custom':
        return appState.t.profiles.custom;
      default:
        return appState.t.profiles.static;
    }
  }

  function managedLabel(state: Site['managed_state']): string {
    if (state === 'imported') return appState.t.common.imported;
    if (state === 'external') return appState.t.common.external;
    return appState.t.common.managed;
  }

  let engineLabel = $derived.by(() => {
    const eng = appState.capabilities?.engine;
    if (eng === 'litehttpd-full') return appState.t.engine.full;
    if (eng === 'litehttpd-thin') return appState.t.engine.thin;
    if (eng === 'stock-ols') return appState.t.engine.stock;
    return appState.t.engine.checking;
  });

  let streamMeta = $derived.by(() => {
    if (streamState === 'live') return { tone: 'ok', label: appState.t.dashboard.streamLive };
    if (streamState === 'paused') return { tone: 'warn', label: appState.t.dashboard.streamPaused };
    if (streamState === 'connecting') {
      return { tone: 'neutral', label: appState.t.dashboard.streamConnecting };
    }
    return { tone: 'err', label: appState.t.dashboard.streamError };
  });

  let totalEdgeBlocks = $derived(
    (shm?.bc_triggered_total ?? 0) +
      (shm?.ratelimit_blocked_total ?? 0) +
      (shm?.bruteforce_blocked_total ?? 0) +
      (shm?.ai_policy_denied_total ?? 0),
  );

  let cacheHitRate = $derived(
    fmtPct(
      shm?.htaccess_cache_hits_total ?? 0,
      (shm?.htaccess_cache_hits_total ?? 0) + (shm?.htaccess_cache_misses_total ?? 0),
    ),
  );

  let expiringCerts = $derived(
    certs.filter((c) => !c.valid || c.days_remaining < 30),
  );

  let olsRuntimeLabel = $derived.by(() => {
    const ver =
      appState.capabilities?.ols_version && appState.capabilities.ols_version !== 'unknown'
        ? `OLS ${appState.capabilities.ols_version}`
        : 'OLS';
    const running = system?.ols_running ?? appState.olsRunning;
    if (running === true) return `${ver} · ${appState.t.topbar.olsOnline}`;
    if (running === false) return `${ver} · ${appState.t.topbar.olsOffline}`;
    return `${ver} · ${appState.t.topbar.olsUnknown}`;
  });

  let rtCacheHitRate = $derived.by(() => {
    const g = rtReport?.global_req_rate;
    if (!g) return null;
    const hits = g.pub_cache_hits_per_sec + g.private_cache_hits_per_sec;
    const total = g.req_per_sec;
    if (total <= 0) return null;
    return Math.min(100, (hits / total) * 100);
  });

  let rtActiveHttp = $derived(rtReport ? rtReport.plain_conn : null);
  let rtActiveHttps = $derived(rtReport ? rtReport.ssl_conn : null);
  let rtBpsIn = $derived(rtReport ? rtReport.bps_in + rtReport.ssl_bps_in : null);
  let rtBpsOut = $derived(rtReport ? rtReport.bps_out + rtReport.ssl_bps_out : null);

  let topVHosts = $derived.by(() =>
    [...(rtReport?.vhost_rates ?? [])]
      .sort((a, b) => b.req_per_sec - a.req_per_sec || b.tot_reqs - a.tot_reqs)
      .slice(0, 6),
  );

  let extAppsSorted = $derived.by(() =>
    [...(rtReport?.ext_apps ?? [])]
      .sort((a, b) => b.waitq_depth - a.waitq_depth || b.inuse_conn - a.inuse_conn)
      .slice(0, 8),
  );

  let hasWaitQWarning = $derived(extAppsSorted.some((e) => e.waitq_depth > 0));

  let rpsSeries = $derived(seriesPoints.map((p) => ({ ts: p.ts, value: p.rps })));
  let blockedSeries = $derived(seriesPoints.map((p) => ({ ts: p.ts, value: p.defense_blocked_delta })));
  let cacheSeries = $derived(seriesPoints.map((p) => ({ ts: p.ts, value: Math.round(p.cache_hit_rate * 1000) / 10 })));
  let cpuSeries = $derived(seriesPoints.map((p) => ({ ts: p.ts, value: p.cpu_percent })));
  let memSeries = $derived(seriesPoints.map((p) => ({ ts: p.ts, value: p.mem_percent })));
</script>

<div class="pg-page">
  <header class="pg-header">
    <div>
      <h1 class="pg-title">{appState.t.dashboard.title}</h1>
      <div class="meta-row">
        <span class="meta-item mono">
          <span
            class={[
              'status-dot',
              (system?.ols_running ?? appState.olsRunning) === true
                ? 'ok'
                : (system?.ols_running ?? appState.olsRunning) === false
                  ? 'err'
                  : 'amber',
            ]}
          ></span>
          {olsRuntimeLabel}
        </span>
        <span class="pg-badge neutral mono">{engineLabel}</span>
        {#if appState.policyEpoch !== null}
          <span class="pg-badge accent mono tabular">policy_epoch #{appState.policyEpoch}</span>
        {/if}
        <span class={['pg-badge mono', streamMeta.tone]}>{streamMeta.label}</span>
      </div>
    </div>

    <div class="pg-actions">
      <button type="button" class="pg-btn subtle sm" onclick={() => (accessDrawerOpen = true)}>
        <Icon name="terminal" size={13} />
        <span>{isZh ? '实时访问日志' : 'Live Access Log'}</span>
      </button>
      <button
        type="button"
        class="pg-btn ghost sm mono"
        title="/api/v1/metrics/prometheus"
        onclick={() => void copyPrometheusEndpoint()}
      >
        <Icon name="copy" size={13} />
        <span>{isZh ? 'Prometheus 指标' : 'Prometheus'}</span>
      </button>
      <button type="button" class="pg-btn ghost sm" onclick={() => (paused = !paused)}>
        <Icon name={paused ? 'play' : 'pause'} size={13} />
        <span>{paused ? appState.t.dashboard.resume : appState.t.dashboard.pause}</span>
      </button>
      <button type="button" class="pg-btn subtle sm" onclick={() => void refreshAll()}>
        <Icon name="refresh" size={13} />
        <span>{appState.t.common.refresh}</span>
      </button>
      <button
        type="button"
        class="pg-btn subtle sm"
        onclick={() => appState.openQuickAction('site')}
      >
        <Icon name="plus" size={13} />
        <span>{isZh ? '新建站点' : 'New Site'}</span>
      </button>
      <button
        type="button"
        class="pg-btn primary sm"
        onclick={() => appState.openQuickAction('proxy')}
      >
        <Icon name="plus" size={13} />
        <span>{isZh ? '快速反代' : 'Quick Proxy'}</span>
      </button>
    </div>
  </header>

  {#if metricsRestricted}
    <div class="pg-alert info" style="margin-bottom: 18px">
      <Icon name="info" size={15} />
      <span>
        {isZh
          ? '当前账户受站点范围限制，仅展示已授权站点的摘要与证书；全局服务器与 SHM 指标已隐藏。'
          : 'Site-scoped session: showing authorized sites and certificates only. Global server and SHM metrics are hidden.'}
      </span>
    </div>
  {:else if !shm && (shmError || lastTs)}
    <div class="pg-alert warn" style="margin-bottom: 18px">
      <Icon name="warn" size={15} />
      <span>{appState.t.dashboard.shmUnavailable}</span>
    </div>
  {/if}

  <!-- 4-cell hairline KPI strip -->
  <section class="pg-kpi-strip" aria-label={isZh ? '核心指标' : 'Key metrics'}>
    <div class="pg-kpi-cell">
      <div class="pg-kpi-label">{appState.t.dashboard.requestsTotal}</div>
      <div class="pg-kpi-value">{shm ? fmtNum(shm.requests_total) : '—'}</div>
      <div class="pg-kpi-foot">
        <span class="mono">{appState.t.dashboard.sparkReq}</span>
        <svg class="spark-sm" viewBox="0 0 88 18" aria-hidden="true">
          {#if reqHistory.length >= 2}
            <polyline
              fill="none"
              stroke="var(--accent)"
              stroke-width="1.6"
              stroke-linecap="round"
              stroke-linejoin="round"
              points={sparkPath(reqHistory, 88, 18)}
            />
          {:else}
            <line
              x1="0"
              y1="15"
              x2="88"
              y2="15"
              stroke="var(--line-strong)"
              stroke-width="1.2"
              stroke-dasharray="3 3"
            />
          {/if}
        </svg>
      </div>
    </div>

    <div class="pg-kpi-cell">
      <div class="pg-kpi-label">{isZh ? 'dir_plan_t 与规则缓存' : 'dir_plan_t & Rule Cache'}</div>
      <div class="pg-kpi-value">
        {shm ? cacheHitRate : '—'}
      </div>
      <div class="pg-kpi-foot mono tabular">
        <span>
          dir_plan {shm?.has_cl9 ? fmtNum(shm.dir_plan_hits_total) : '—'}
        </span>
        <span>·</span>
        <span>
          stat {shm?.has_cl9 ? fmtNum(shm.stat_cache_hits_total) : '—'}
        </span>
      </div>
    </div>

    <div class="pg-kpi-cell">
      <div class="pg-kpi-label">{isZh ? '5D 边缘拦截' : '5D Edge Blocks'}</div>
      <div class="pg-kpi-value">{shm ? fmtNum(totalEdgeBlocks) : '—'}</div>
      <div class="pg-kpi-foot mono tabular">
        <span>BC {fmtNum(shm?.bc_triggered_total)}</span>
        <span>·</span>
        <span>RL {fmtNum(shm?.ratelimit_blocked_total)}</span>
        <span>·</span>
        <span>BF {fmtNum(shm?.bruteforce_blocked_total)}</span>
        <span>·</span>
        <span>AI {fmtNum(shm?.ai_policy_denied_total)}</span>
      </div>
    </div>

    <div class="pg-kpi-cell">
      <div class="pg-kpi-label">{appState.t.dashboard.activeBans}</div>
      <div class="pg-kpi-value">
        {banCount !== null ? fmtNum(banCount) : '—'}
      </div>
      <div class="pg-kpi-foot">
        <span class="mono">
          {fwdOnline === false
            ? isZh
              ? 'firewalld 未连接'
              : 'firewalld offline'
            : 'firewalld'}
        </span>
        {#if appState.capabilities?.has_pqc}
          <span class="pg-badge accent mono">X25519MLKEM768 PQC</span>
        {/if}
      </div>
    </div>
  </section>

  <!-- v3.3.0: OLS Live RTReport Overview Card -->
  {#if appState.isAdmin && !metricsRestricted}
  <section class="pg-surface rt-card" aria-label={isZh ? 'OLS 实时运行报表' : 'OLS live RTReport'}>
    <div class="pg-section-head">
      <div class="row" style="gap:8px">
        <h2 class="pg-section-title">
          <Icon name="activity" size={15} />
          {isZh ? 'OLS 实时 RTReport 概览' : 'OLS Live RTReport'}
        </h2>
        <span class="pg-badge neutral mono">
          {isZh ? '采样数据 (sampled)' : 'sampled'}
        </span>
        {#if rtReport}
          <span class="pg-badge neutral mono tabular">
            {rtReport.worker_files} {isZh ? '个 worker' : 'worker(s)'}
          </span>
          {#if rtReport.stale_files > 0}
            <span class="pg-badge warn mono tabular">
              {rtReport.stale_files} {isZh ? '过期跳过' : 'stale'}
            </span>
          {/if}
        {/if}
      </div>
      {#if rtReport?.uptime}
        <span class="dim mono" style="font-size:12px">
          {isZh ? '运行' : 'Uptime'} {rtReport.uptime}
        </span>
      {/if}
    </div>

    {#if rtError && !rtReport}
      <div class="dim mono" style="font-size:12.5px">{rtError}</div>
    {:else}
      <div class="rt-grid mono tabular">
        <div class="rt-metric">
          <span class="dim rt-label">{isZh ? '实时 RPS' : 'Live RPS'}</span>
          <strong class="rt-num">{rtReport ? rtReport.global_req_rate.req_per_sec.toFixed(1) : '—'}</strong>
          <span class="dim rt-sub">{isZh ? '处理中' : 'in-flight'} {rtReport ? rtReport.global_req_rate.req_processing : '—'}</span>
        </div>
        <div class="rt-metric">
          <span class="dim rt-label">{isZh ? '活跃 HTTP / HTTPS 连接' : 'Active HTTP / HTTPS'}</span>
          <strong class="rt-num">
            {rtActiveHttp !== null && rtActiveHttps !== null ? `${fmtNum(rtActiveHttp)} / ${fmtNum(rtActiveHttps)}` : '—'}
          </strong>
          <span class="dim rt-sub">
            {isZh ? '空闲' : 'idle'} {rtReport ? fmtNum(rtReport.idle_conn) : '—'}
          </span>
        </div>
        <div class="rt-metric">
          <span class="dim rt-label">{isZh ? '入 / 出站带宽' : 'Bandwidth In / Out'}</span>
          <strong class="rt-num">
            {rtBpsIn !== null && rtBpsOut !== null ? `${fmtBytes(rtBpsIn)}/s · ${fmtBytes(rtBpsOut)}/s` : '—'}
          </strong>
          <span class="dim rt-sub">
            TLS {rtReport ? `${fmtBytes(rtReport.ssl_bps_out)}/s` : '—'}
          </span>
        </div>
        <div class="rt-metric">
          <span class="dim rt-label">{isZh ? 'LSCache 命中率' : 'LSCache Hit Rate'}</span>
          <strong class="rt-num">
            {rtCacheHitRate !== null ? `${rtCacheHitRate.toFixed(1)}%` : '—'}
          </strong>
          <span class="dim rt-sub">
            {isZh ? '静态' : 'static'} {rtReport ? `${rtReport.global_req_rate.static_hits_per_sec.toFixed(1)}/s` : '—'}
          </span>
        </div>
      </div>
    {/if}
  </section>

  <!-- v3.3.0: TrendSparkline Section (1h / 24h / 7d) -->
  <section class="trend-section" aria-label={isZh ? '历史趋势图' : 'Telemetry Trends'}>
    <div class="pg-section-head" style="margin-bottom:10px">
      <div class="row" style="gap:8px">
        <h2 class="pg-section-title">{isZh ? '时序趋势' : 'Telemetry Trends'}</h2>
        {#if seriesLoading}
          <span class="dim mono" style="font-size:12px">{appState.t.common.loading}</span>
        {/if}
      </div>
      <div class="tier-switch" role="group" aria-label={isZh ? '时间范围' : 'Time range'}>
        {#each ['1h', '24h', '7d'] as tr (tr)}
          <button
            type="button"
            class={['pg-chip mono', { active: seriesTier === tr }]}
            aria-pressed={seriesTier === tr}
            onclick={() => changeSeriesTier(tr as TelemetryTier)}
          >
            {tr}
          </button>
        {/each}
      </div>
    </div>

    <div class="trend-grid">
      <TrendSparkline
        title="RPS"
        currentValue={rtReport ? rtReport.global_req_rate.req_per_sec.toFixed(1) : '—'}
        color="var(--accent)"
        points={rpsSeries}
        tier={seriesTier}
        emptyText={isZh ? '采集积累中' : 'Collecting…'}
      />
      <TrendSparkline
        title={isZh ? '5D 拦截增量' : '5D Block Delta'}
        currentValue={seriesPoints.length ? fmtNum(seriesPoints[seriesPoints.length - 1].defense_blocked_delta) : '—'}
        color="var(--amber)"
        points={blockedSeries}
        tier={seriesTier}
        emptyText={isZh ? '采集积累中' : 'Collecting…'}
      />
      <TrendSparkline
        title={isZh ? '缓存命中率' : 'Cache Hit Rate'}
        unit="%"
        maxFixed={100}
        currentValue={seriesPoints.length ? `${(seriesPoints[seriesPoints.length - 1].cache_hit_rate * 100).toFixed(1)}%` : '—'}
        color="var(--info)"
        points={cacheSeries}
        tier={seriesTier}
        emptyText={isZh ? '采集积累中' : 'Collecting…'}
      />
      <TrendSparkline
        title="CPU"
        unit="%"
        maxFixed={100}
        currentValue={system ? `${system.cpu_percent.toFixed(1)}%` : '—'}
        color="var(--accent)"
        points={cpuSeries}
        tier={seriesTier}
        emptyText={isZh ? '采集积累中' : 'Collecting…'}
      />
      <TrendSparkline
        title={isZh ? '内存' : 'Memory'}
        unit="%"
        maxFixed={100}
        currentValue={system ? `${system.mem_used_percent.toFixed(1)}%` : '—'}
        color="var(--ink-2)"
        points={memSeries}
        tier={seriesTier}
        emptyText={isZh ? '采集积累中' : 'Collecting…'}
      />
    </div>
  </section>
  {/if}

  <!-- v3.3.0: Top VHosts & ExtApp WAITQ Live Table -->
  {#if topVHosts.length > 0 || extAppsSorted.length > 0}
    <section class="pg-split" style="margin-bottom:18px">
      <div class="pg-surface stack" style="gap:10px">
        <div class="pg-section-head">
          <h2 class="pg-section-title">{isZh ? 'Top VHosts (实时 RPS)' : 'Top VHosts (Live RPS)'}</h2>
          <span class="pg-badge neutral mono">{topVHosts.length}</span>
        </div>
        {#if topVHosts.length === 0}
          <div class="dim" style="font-size:12.5px">{isZh ? '暂无 VHost 实时流量。' : 'No active vhost traffic yet.'}</div>
        {:else}
          <div class="pg-table-wrap">
            <table class="pg-table">
              <thead>
                <tr>
                  <th>VHost</th>
                  <th class="col-right">RPS</th>
                  <th class="col-right">{isZh ? '处理中' : 'In-Flight'}</th>
                  <th class="col-right">{isZh ? '累计请求' : 'Total'}</th>
                </tr>
              </thead>
              <tbody>
                {#each topVHosts as vh (vh.vhost || '_default')}
                  <tr>
                    <td class="mono">{vh.vhost || '_default'}</td>
                    <td class="col-right mono tabular">{vh.req_per_sec.toFixed(1)}</td>
                    <td class="col-right mono tabular">{fmtNum(vh.req_processing)}</td>
                    <td class="col-right mono tabular dim">{fmtNum(vh.tot_reqs)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>

      <div class="pg-surface stack" style="gap:10px">
        <div class="pg-section-head">
          <div class="row" style="gap:8px">
            <h2 class="pg-section-title">{isZh ? 'ExtApp WAITQ 实时队列' : 'ExtApp WAITQ Status'}</h2>
            {#if hasWaitQWarning}
              <span class="pg-badge warn">{isZh ? '队列拥堵警告' : 'WAITQ Congestion'}</span>
            {/if}
          </div>
          <span class="pg-badge neutral mono">{extAppsSorted.length}</span>
        </div>
        {#if extAppsSorted.length === 0}
          <div class="dim" style="font-size:12.5px">{isZh ? '暂无活跃 ExtApp 池数据。' : 'No active ExtApp pool stats.'}</div>
        {:else}
          <div class="pg-table-wrap">
            <table class="pg-table">
              <thead>
                <tr>
                  <th>ExtApp</th>
                  <th class="col-right">{isZh ? '占用/池' : 'InUse/Pool'}</th>
                  <th class="col-right">WAITQ</th>
                  <th class="col-right">RPS</th>
                </tr>
              </thead>
              <tbody>
                {#each extAppsSorted as ea (`${ea.type}:${ea.vhost || ''}:${ea.name}`)}
                  <tr class={{ 'waitq-row': ea.waitq_depth > 0 }}>
                    <td>
                      <div class="mono" style="font-weight:600">{ea.name}</div>
                      <div class="dim mono" style="font-size:11px">{ea.type}{ea.vhost ? ` · ${ea.vhost}` : ''}</div>
                    </td>
                    <td class="col-right mono tabular">{ea.inuse_conn}/{ea.pool_size || ea.emax_conn || ea.cmax_conn}</td>
                    <td class="col-right">
                      <span class={['pg-badge mono tabular', ea.waitq_depth > 0 ? 'warn' : 'neutral']}>
                        {ea.waitq_depth}
                      </span>
                    </td>
                    <td class="col-right mono tabular">{ea.req_per_sec.toFixed(1)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>
    </section>
  {/if}

  <!-- Main two-column Paper Grid split -->
  <div class="pg-split">
    <!-- Left: Managed apps & sites hairline table -->
    <section class="pg-section" style="padding-top:0; border-bottom:none">
      <div class="pg-section-head">
        <h2 class="pg-section-title">
          {isZh ? '托管应用与站点' : 'Managed Apps & Sites'}
          <span class="pg-badge neutral mono tabular">{sites.length}</span>
        </h2>
        <div class="row" style="gap:6px">
          <button
            type="button"
            class="pg-btn ghost sm"
            onclick={() => appState.navigate('proxies')}
          >
            {appState.t.nav.proxies}
          </button>
          <button
            type="button"
            class="pg-btn ghost sm"
            onclick={() => appState.navigate('sites')}
          >
            {appState.t.nav.sites}
            <Icon name="chevron-right" size={13} />
          </button>
        </div>
      </div>

      {#if sitesError}
        <div class="pg-alert err">
          <Icon name="error" size={15} />
          <span>{sitesError}</span>
        </div>
      {:else if sitesLoading}
        <div class="pg-empty">
          <span>{appState.t.common.loading}</span>
        </div>
      {:else if sites.length === 0}
        <div class="pg-empty">
          <span>
            {isZh
              ? '当前尚未发布任何反向代理或站点，立即发布一个本机端口或创建新虚拟主机。'
              : 'No reverse proxies or sites configured yet. Publish a local port or create your first site.'}
          </span>
          <div class="row" style="margin-top:4px">
            <button
              type="button"
              class="pg-btn primary sm"
              onclick={() => appState.openQuickAction('proxy')}
            >
              <Icon name="plus" size={13} />
              <span>{isZh ? '快速反代' : 'Quick Proxy'}</span>
            </button>
            <button
              type="button"
              class="pg-btn subtle sm"
              onclick={() => appState.openQuickAction('site')}
            >
              <Icon name="plus" size={13} />
              <span>{isZh ? '新建站点' : 'New Site'}</span>
            </button>
          </div>
        </div>
      {:else}
        <div class="pg-table-wrap">
          <table class="pg-table">
            <thead>
              <tr>
                <th>{isZh ? '域名 / 站点' : 'Domain / Site'}</th>
                <th>{isZh ? '类型' : 'Profile'}</th>
                <th>{appState.t.common.status}</th>
                <th>TLS</th>
                <th class="col-right">{appState.t.common.actions}</th>
              </tr>
            </thead>
            <tbody>
              {#each sites as site (site.name)}
                <tr>
                  <td>
                    <div class="site-primary mono">{site.domain}</div>
                    <div class="site-sub mono">
                      {site.name}
                      {#if site.domains && site.domains.length > 1}
                        <span>· +{site.domains.length - 1}</span>
                      {/if}
                    </div>
                  </td>
                  <td>
                    <span class="pg-badge neutral">{profileLabel(site)}</span>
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
                    {#if site.ssl_enabled}
                      <span
                        class={[
                          'pg-badge mono tabular',
                          site.ssl_days_left !== null &&
                          site.ssl_days_left !== undefined &&
                          site.ssl_days_left < 30
                            ? 'warn'
                            : 'ok',
                        ]}
                      >
                        <Icon name="lock" size={11} />
                        {site.ssl_days_left !== null && site.ssl_days_left !== undefined
                          ? `${site.ssl_days_left}d`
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
                        onclick={() => appState.openSiteDetail(site.name)}
                      >
                        {appState.t.common.viewDetails}
                      </button>
                      <button
                        type="button"
                        class="pg-btn ghost sm"
                        onclick={() => appState.openSiteDefense(site.name)}
                      >
                        5D
                      </button>
                      {#if appState.hasScope('diag:read')}
                        <button
                          type="button"
                          class="pg-btn ghost sm mono"
                          onclick={() => appState.openSiteHtaccess(site.name)}
                        >
                          .htaccess
                        </button>
                      {/if}
                    </div>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>

    <!-- Right: Engine capabilities + compact error log tail -->
    <aside class="stack">
      <section class="pg-surface stack" style="gap:14px">
        <div class="pg-section-head">
          <h2 class="pg-section-title">{isZh ? '引擎能力与健康状态' : 'Engine & Health'}</h2>
          <span class="pg-section-meta mono tabular">
            {system ? `${appState.t.dashboard.workers}: ${system.ols_workers}` : '—'}
          </span>
        </div>

        <div class="health-grid">
          <div class="health-item">
            <div class="row-between">
              <span class="dim">{appState.t.dashboard.cpu}</span>
              <span class="mono tabular health-val">
                {system ? `${system.cpu_percent.toFixed(1)}%` : '—'}
              </span>
            </div>
            <div class="meter">
              <div
                class="meter-fill"
                style:width="{Math.min(100, Math.max(0, system?.cpu_percent ?? 0))}%"
              ></div>
            </div>
          </div>

          <div class="health-item">
            <div class="row-between">
              <span class="dim">{appState.t.dashboard.memory}</span>
              <span class="mono tabular health-val">
                {system ? `${system.mem_used_percent.toFixed(1)}%` : '—'}
              </span>
            </div>
            <div class="meter">
              <div
                class="meter-fill"
                style:width="{Math.min(100, Math.max(0, system?.mem_used_percent ?? 0))}%"
              ></div>
            </div>
            <div class="health-sub mono tabular">
              {system
                ? `${fmtBytes(system.mem_used_bytes)} / ${fmtBytes(system.mem_total_bytes)}`
                : '—'}
            </div>
          </div>
        </div>

        <div class="kv-compact mono tabular">
          <div class="kv-row">
            <span class="dim">{appState.t.dashboard.load}</span>
            <span>
              {system
                ? `${system.load_1.toFixed(2)} / ${system.load_5.toFixed(2)} / ${system.load_15.toFixed(2)}`
                : '—'}
            </span>
          </div>
          <div class="kv-row">
            <span class="dim">{appState.t.dashboard.masterPid}</span>
            <span>{system?.ols_master_pid || '—'}</span>
          </div>
          <div class="kv-row">
            <span class="dim">{appState.t.dashboard.uptime}</span>
            <span>{system ? fmtDuration(system.uptime_secs) : '—'}</span>
          </div>
        </div>

        <div class="cap-pills">
          <span class={['pg-badge mono', appState.capabilities?.module_loaded ? 'ok' : 'neutral']}>
            {engineLabel}
          </span>
          <span class={['pg-badge mono', appState.capabilities?.has_zstd_static ? 'ok' : 'neutral']}>
            Zstd {appState.capabilities === null ? '—' : appState.capabilities.has_zstd_static ? 'ON' : 'OFF'}
          </span>
          <span class={['pg-badge mono', appState.capabilities?.has_pqc ? 'ok' : 'neutral']}>
            PQC {appState.capabilities === null ? '—' : appState.capabilities.has_pqc ? 'ON' : 'OFF'}
          </span>
          <span class={['pg-badge mono', appState.capabilities?.has_shm_cl9 ? 'ok' : 'neutral']}>
            SHM CL9 {appState.capabilities === null ? '—' : appState.capabilities.has_shm_cl9 ? 'ON' : 'OFF'}
          </span>
          <span
            class={[
              'pg-badge mono',
              fwdOnline === true || appState.capabilities?.has_firewalld ? 'ok' : 'neutral',
            ]}
          >
            Firewalld {fwdOnline === true ? 'ON' : appState.capabilities === null ? '—' : appState.capabilities.has_firewalld ? 'ON' : 'OFF'}
          </span>
        </div>

        {#if expiringCerts.length > 0}
          <button
            type="button"
            class="cert-alert pg-alert warn"
            onclick={() => appState.openSystemTab('certs')}
          >
            <Icon name="warn" size={15} />
            <div>
              <strong>
                {isZh
                  ? `${expiringCerts.length} 张证书即将过期或异常`
                  : `${expiringCerts.length} certificate(s) expiring soon or invalid`}
              </strong>
              <div class="cert-alert-sub mono">
                {expiringCerts
                  .slice(0, 3)
                  .map((c) => `${c.domain} (${c.valid ? `${c.days_remaining}d` : 'invalid'})`)
                  .join(', ')}
              </div>
            </div>
          </button>
        {/if}
      </section>

      <section class="pg-surface stack" style="gap:12px">
        <div class="pg-section-head">
          <h2 class="pg-section-title">
            <Icon name="terminal" size={14} />
            {isZh ? '实时错误日志' : 'Live Error Log'}
          </h2>
          {#if appState.isAdmin}
            <button
              type="button"
              class="pg-btn ghost sm"
              onclick={() => appState.openSystemTab('logs')}
            >
              {isZh ? '完整日志' : 'Full Logs'}
              <Icon name="chevron-right" size={13} />
            </button>
          {/if}
        </div>

        {#if !appState.isAdmin}
          <div class="dim" style="font-size:12.5px">{appState.t.roles.accessDeniedDesc}</div>
        {:else if logsError}
          <div class="pg-alert err">
            <Icon name="error" size={14} />
            <span>{logsError}</span>
          </div>
        {:else if logsLoading}
          <div class="dim" style="font-size:12.5px">{appState.t.common.loading}</div>
        {:else if compactLogs.length === 0}
          <div class="dim" style="font-size:12.5px">{appState.t.dashboard.logEmpty}</div>
        {:else}
          <div class="log-feed">
            {#each compactLogs as row (row.key)}
              <div class="log-row">
                <span class={['pg-badge mono log-pill', logBadgeClass(row.entry.level, row.entry.text)]}>
                  {logBadgeLabel(row.entry.level, row.entry.text)}
                </span>
                <span class="log-text mono" title={row.entry.text}>{row.entry.text}</span>
              </div>
            {/each}
          </div>
        {/if}
      </section>
    </aside>
  </div>
</div>

<AccessLogDrawer open={accessDrawerOpen} {sites} onClose={() => (accessDrawerOpen = false)} />

<style>
  .meta-row {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-top: 7px;
    flex-wrap: wrap;
  }

  .meta-item {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: 12.5px;
    color: var(--ink-2);
  }

  .status-dot {
    width: 7px;
    height: 7px;
    border-radius: 999px;
    flex-shrink: 0;
  }

  .status-dot.ok {
    background: var(--accent);
    box-shadow: 0 0 0 3px var(--accent-soft);
  }

  .status-dot.amber {
    background: var(--amber);
    box-shadow: 0 0 0 3px var(--amber-soft);
  }

  .status-dot.err {
    background: var(--red);
    box-shadow: 0 0 0 3px var(--red-soft);
  }

  .spark-sm {
    width: 76px;
    height: 18px;
    flex-shrink: 0;
  }

  .spark-bar {
    width: 100%;
    height: 18px;
    display: block;
  }

  .site-primary {
    font-weight: 600;
    color: var(--ink);
    font-size: 13.5px;
    overflow-wrap: anywhere;
  }

  .site-sub {
    font-size: 12px;
    color: var(--ink-3);
    margin-top: 2px;
  }

  .row-actions {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    flex-wrap: nowrap;
  }

  .health-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 14px;
  }

  .health-item {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
  }

  .health-val {
    font-size: 13px;
    font-weight: 600;
    color: var(--ink);
  }

  .health-sub {
    font-size: 11.5px;
    color: var(--ink-3);
  }

  .meter {
    height: 5px;
    border-radius: 999px;
    background: var(--bg);
    border: 1px solid var(--line);
    overflow: hidden;
  }

  .meter-fill {
    height: 100%;
    border-radius: 999px;
    background: var(--accent);
    transition: width 220ms ease;
  }

  .kv-compact {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding-top: 10px;
    border-top: 1px solid var(--line);
    font-size: 12.5px;
  }

  .kv-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }

  .cap-pills {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    padding-top: 10px;
    border-top: 1px solid var(--line);
  }

  .cert-alert {
    width: 100%;
    text-align: left;
    cursor: pointer;
    font-size: 12.5px;
  }

  .cert-alert:hover {
    border-color: var(--amber);
  }

  .cert-alert-sub {
    font-size: 11.5px;
    margin-top: 2px;
    opacity: 0.9;
  }

  .log-feed {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .log-row {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    min-width: 0;
    padding-bottom: 8px;
    border-bottom: 1px solid var(--line);
  }

  .log-row:last-child {
    padding-bottom: 0;
    border-bottom: none;
  }

  .log-pill {
    font-size: 10.5px;
    padding: 1px 6px;
    min-height: 19px;
    flex-shrink: 0;
  }

  .log-text {
    font-size: 11.5px;
    line-height: 1.45;
    color: var(--ink-2);
    overflow: hidden;
    text-overflow: ellipsis;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    line-clamp: 2;
    -webkit-box-orient: vertical;
    word-break: break-word;
  }

  /* v3.3.0 RTReport & TrendSparkline styles */
  .rt-card {
    display: flex;
    flex-direction: column;
    gap: 12px;
    margin-bottom: 18px;
  }

  .rt-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 12px;
  }

  @media (max-width: 900px) {
    .rt-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }

  @media (max-width: 520px) {
    .rt-grid {
      grid-template-columns: 1fr;
    }
  }

  .rt-metric {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 10px 12px;
    border: 1px solid var(--line);
    border-radius: var(--radius-sm);
    background: var(--bg);
    min-width: 0;
  }

  .rt-label {
    font-size: 11.5px;
  }

  .rt-num {
    font-size: 16px;
    font-weight: 660;
    color: var(--ink);
    overflow-wrap: anywhere;
  }

  .rt-sub {
    font-size: 11px;
  }

  .trend-section {
    margin-bottom: 18px;
  }

  .tier-switch {
    display: inline-flex;
    gap: 4px;
  }

  .trend-grid {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 10px;
  }

  @media (max-width: 1180px) {
    .trend-grid {
      grid-template-columns: repeat(3, minmax(0, 1fr));
    }
  }

  @media (max-width: 760px) {
    .trend-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }

  @media (max-width: 520px) {
    .trend-grid {
      grid-template-columns: 1fr;
    }
  }

  .waitq-row td {
    background: var(--amber-soft);
  }
</style>
