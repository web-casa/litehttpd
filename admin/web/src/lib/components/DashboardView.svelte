<script lang="ts">
  import { api, apiUrl, ApiError } from '../api';
  import { fmtBytes, fmtDuration, fmtNum, fmtPct } from '../format';
  import { appState } from '../state.svelte';
  import type {
    CertificateInfo,
    LogEntry,
    ShmMetrics,
    Site,
    StreamMetricsEvent,
    SystemStats,
  } from '../types';
  import Icon from './Icon.svelte';

  const MAX_SAMPLES = 28;
  const MAX_COMPACT_LOGS = 8;

  let shm = $state.raw<ShmMetrics | null>(null);
  let system = $state.raw<SystemStats | null>(null);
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

  let prevReq: number | null = null;
  let logKeySeq = 1;

  let isZh = $derived(appState.locale === 'zh');

  function applySnapshot(nextShm: ShmMetrics | null, nextSys: SystemStats, ts: string) {
    shm = nextShm;
    system = nextSys;
    lastTs = ts;
    appState.olsRunning = nextSys.ols_running;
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
    cpuHistory = [...cpuHistory.slice(-(MAX_SAMPLES - 1)), Math.round(nextSys.cpu_percent * 10) / 10];
    memHistory = [...memHistory.slice(-(MAX_SAMPLES - 1)), Math.round(nextSys.mem_used_percent * 10) / 10];
  }

  function isProxyEntry(s: Site): boolean {
    if (s.template === 'proxy' || (s.upstreams && s.upstreams.length > 0)) return true;
    return (s.routes ?? []).some((rt) => rt.action === 'proxy' || rt.action === 'websocket');
  }

  async function refreshMetrics() {
    try {
      const res = await api.metrics();
      shmError = res.shm_error ?? '';
      applySnapshot(res.shm?.available ? res.shm : null, res.system, res.timestamp);
    } catch (err) {
      if (err instanceof ApiError && err.status !== 401) {
        appState.toast('err', err.message);
      }
    }
  }

  async function loadOverviewData() {
    sitesLoading = true;
    sitesError = '';
    logsLoading = true;
    logsError = '';

    const [sitesRes, fwdRes, certsRes, logsRes] = await Promise.allSettled([
      api.sitesList(),
      api.firewalldStatus(),
      api.certsList(),
      api.logs({ file: 'error', lines: MAX_COMPACT_LOGS }),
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

    if (fwdRes.status === 'fulfilled') {
      fwdOnline = true;
      banCount = fwdRes.value.active_count + fwdRes.value.active_cidr_count;
      appState.banCount = banCount;
    } else {
      fwdOnline = false;
      banCount = null;
    }

    if (certsRes.status === 'fulfilled') {
      certs = certsRes.value.certificates ?? [];
    }

    if (logsRes.status === 'fulfilled') {
      compactLogs = (logsRes.value.entries ?? [])
        .slice(-MAX_COMPACT_LOGS)
        .map((entry) => ({ key: logKeySeq++, entry }));
    } else {
      logsError =
        logsRes.reason instanceof ApiError ? logsRes.reason.message : String(logsRes.reason);
    }
    logsLoading = false;
  }

  async function refreshAll() {
    await Promise.all([refreshMetrics(), loadOverviewData()]);
  }

  $effect(() => {
    void refreshMetrics();
    void loadOverviewData();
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
        if (data.shm && data.shm.available) {
          applySnapshot(data.shm, data.system, data.ts);
        } else {
          applySnapshot(null, data.system, data.ts);
        }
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

  {#if !shm && (shmError || lastTs)}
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
                      <button
                        type="button"
                        class="pg-btn ghost sm mono"
                        onclick={() => appState.openSiteHtaccess(site.name)}
                      >
                        .htaccess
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
            Zstd {appState.capabilities?.has_zstd_static ? 'ON' : 'OFF'}
          </span>
          <span class={['pg-badge mono', appState.capabilities?.has_pqc ? 'ok' : 'neutral']}>
            PQC {appState.capabilities?.has_pqc ? 'ON' : 'OFF'}
          </span>
          <span class={['pg-badge mono', appState.capabilities?.has_shm_cl9 ? 'ok' : 'neutral']}>
            SHM CL9
          </span>
          <span
            class={[
              'pg-badge mono',
              fwdOnline === true || appState.capabilities?.has_firewalld ? 'ok' : 'neutral',
            ]}
          >
            Firewalld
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
          <button
            type="button"
            class="pg-btn ghost sm"
            onclick={() => appState.openSystemTab('logs')}
          >
            {isZh ? '完整日志' : 'Full Logs'}
            <Icon name="chevron-right" size={13} />
          </button>
        </div>

        {#if logsError}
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
</style>
