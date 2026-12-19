<script lang="ts">
  import { api, apiUrl, ApiError } from '../api';
  import { fmtBytes, fmtDuration, fmtNum, fmtPct } from '../format';
  import { appState } from '../state.svelte';
  import type { ShmMetrics, StreamMetricsEvent, SystemStats } from '../types';
  import Icon from './Icon.svelte';

  const MAX_LOGS = 200;
  const MAX_SAMPLES = 30;

  let shm = $state.raw<ShmMetrics | null>(null);
  let system = $state.raw<SystemStats | null>(null);
  let shmError = $state('');
  let lastTs = $state('');
  let streamState = $state<'connecting' | 'live' | 'paused' | 'error'>('connecting');
  let paused = $state(false);
  let logFilter = $state('');
  let logs = $state<Array<{ id: number; line: string }>>([]);
  let reqHistory = $state<number[]>([]);
  let cpuHistory = $state<number[]>([]);
  let memHistory = $state<number[]>([]);

  let logSeq = 1;
  let prevReq: number | null = null;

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

  async function refreshOnce() {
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

  // Initial metrics load + SSE stream lifecycle
  $effect(() => {
    void refreshOnce();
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
        // Ignore malformed frame.
      }
    };

    const onLog = (ev: MessageEvent) => {
      try {
        const data = JSON.parse(ev.data) as { line?: string };
        if (data.line) {
          logs = [...logs.slice(-(MAX_LOGS - 1)), { id: logSeq++, line: data.line }];
        }
      } catch {
        // Ignore malformed log line.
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

  let filteredLogs = $derived.by(() => {
    const q = logFilter.trim().toLowerCase();
    if (!q) return logs;
    return logs.filter((entry) => entry.line.toLowerCase().includes(q));
  });

  let streamBadge = $derived.by(() => {
    if (streamState === 'live') return { cls: 'badge-ok', label: appState.t.dashboard.streamLive };
    if (streamState === 'paused') return { cls: 'badge-warn', label: appState.t.dashboard.streamPaused };
    if (streamState === 'connecting') return { cls: 'badge-info', label: appState.t.dashboard.streamConnecting };
    return { cls: 'badge-err', label: appState.t.dashboard.streamError };
  });

  function sparkPath(values: number[], width = 120, height = 28, maxFixed?: number): string {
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

  function logLevelClass(line: string): string {
    const u = line.toUpperCase();
    if (u.includes('[ERROR]') || u.includes('[FATAL]') || u.includes('[ALERT]')) return 'log-err';
    if (u.includes('[WARN]')) return 'log-warn';
    return 'log-info';
  }
</script>

<div class="stack">
  <div class="row-between">
    <div>
      <h2 class="view-heading">{appState.t.dashboard.title}</h2>
      <p class="panel-sub">{appState.t.dashboard.subtitle}</p>
    </div>
    <div class="row">
      <span class={['badge', streamBadge.cls]}>
        <span class="dot"></span>
        {streamBadge.label}
      </span>
      <button type="button" class="btn btn-sm" onclick={() => (paused = !paused)}>
        <Icon name={paused ? 'play' : 'pause'} size={13} />
        {paused ? appState.t.dashboard.resume : appState.t.dashboard.pause}
      </button>
      <button type="button" class="btn btn-sm" onclick={() => void refreshOnce()}>
        <Icon name="refresh" size={13} />
        {appState.t.common.refresh}
      </button>
    </div>
  </div>

  <!-- Host /proc Telemetry Strip -->
  <section class="panel telemetry-strip">
    <div class="tele-item">
      <div class="tele-label">{appState.t.dashboard.cpu}</div>
      <div class="tele-val-row">
        <span class="tele-val mono tabular">{system ? `${system.cpu_percent.toFixed(1)}%` : '—'}</span>
        <svg class="spark" viewBox="0 0 120 28" aria-hidden="true">
          {#if cpuHistory.length >= 2}
            <polyline fill="none" stroke="var(--accent)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" points={sparkPath(cpuHistory, 120, 28, 100)} />
          {:else}
            <line x1="0" y1="26" x2="120" y2="26" stroke="var(--border-strong)" stroke-width="1.4" stroke-dasharray="3 3" />
          {/if}
        </svg>
      </div>
      <div class="meter"><div class="meter-fill" style:width="{(system?.cpu_percent ?? 0) < 0.5 ? 0 : Math.min(100, system?.cpu_percent ?? 0)}%"></div></div>
    </div>

    <div class="tele-item">
      <div class="tele-label">{appState.t.dashboard.memory}</div>
      <div class="tele-val-row">
        <span class="tele-val mono tabular">{system ? `${system.mem_used_percent.toFixed(1)}%` : '—'}</span>
        <svg class="spark" viewBox="0 0 120 28" aria-hidden="true">
          {#if memHistory.length >= 2}
            <polyline fill="none" stroke="var(--ok)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" points={sparkPath(memHistory, 120, 28, 100)} />
          {:else}
            <line x1="0" y1="26" x2="120" y2="26" stroke="var(--border-strong)" stroke-width="1.4" stroke-dasharray="3 3" />
          {/if}
        </svg>
      </div>
      <div class="tele-sub mono tabular">
        {system ? `${fmtBytes(system.mem_used_bytes)} / ${fmtBytes(system.mem_total_bytes)}` : '—'}
      </div>
    </div>

    <div class="tele-item">
      <div class="tele-label">{appState.t.dashboard.load}</div>
      <div class="tele-val mono tabular">
        {system ? `${system.load_1.toFixed(2)} ${system.load_5.toFixed(2)} ${system.load_15.toFixed(2)}` : '—'}
      </div>
      <div class="tele-sub mono tabular">
        {appState.t.dashboard.uptime}: {system ? fmtDuration(system.uptime_secs) : '—'}
      </div>
    </div>

    <div class="tele-item">
      <div class="tele-label">{appState.t.dashboard.olsProc}</div>
      <div class="row" style="gap:6px;margin-top:2px">
        <span class={['badge', system?.ols_running ? 'badge-ok' : 'badge-warn']}>
          <span class="dot"></span>
          {system?.ols_running ? appState.t.topbar.olsOnline : appState.t.topbar.olsOffline}
        </span>
      </div>
      <div class="tele-sub mono tabular">
        {appState.t.dashboard.masterPid}: {system?.ols_master_pid || '—'} · {appState.t.dashboard.workers}: {system?.ols_workers ?? 0}
      </div>
    </div>
  </section>

  {#if !shm && (shmError || lastTs)}
    <div class="alert alert-warn">
      <Icon name="alert" size={15} />
      <span>{appState.t.dashboard.shmUnavailable}</span>
    </div>
  {/if}

  <!-- Primary CL0-CL9 KPI Cards (5x2 grid) -->
  <section class="grid-5">
    <div class="panel kpi">
      <div class="kpi-label">{appState.t.dashboard.requestsTotal}</div>
      <div class="kpi-val mono tabular">{fmtNum(shm?.requests_total)}</div>
      <div class="kpi-foot">
        <span class="dim">{appState.t.dashboard.sparkReq}</span>
        <svg class="spark-sm" viewBox="0 0 90 22" aria-hidden="true">
          {#if reqHistory.length >= 2}
            <polyline fill="none" stroke="var(--accent)" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" points={sparkPath(reqHistory, 90, 22)} />
          {:else}
            <line x1="0" y1="20" x2="90" y2="20" stroke="var(--border-strong)" stroke-width="1.2" stroke-dasharray="3 3" />
          {/if}
        </svg>
      </div>
    </div>

    <div class="panel kpi">
      <div class="kpi-label">{appState.t.dashboard.htaccessEvals}</div>
      <div class="kpi-val mono tabular">{fmtNum(shm?.htaccess_evals_total)}</div>
      <div class="kpi-foot mono tabular dim">
        {appState.t.dashboard.cacheHitRate}: {fmtPct(
          shm?.htaccess_cache_hits_total ?? 0,
          (shm?.htaccess_cache_hits_total ?? 0) + (shm?.htaccess_cache_misses_total ?? 0),
        )}
      </div>
    </div>

    <div class="panel kpi">
      <div class="kpi-label">{appState.t.dashboard.dirPlanHits}</div>
      <div class="kpi-val mono tabular accent-text">{shm?.has_cl9 ? fmtNum(shm.dir_plan_hits_total) : '—'}</div>
      <div class="kpi-foot dim mono">CL9</div>
    </div>

    <div class="panel kpi">
      <div class="kpi-label">{appState.t.dashboard.statCache}</div>
      <div class="kpi-val mono tabular">
        {shm?.has_cl9 ? `${fmtNum(shm.stat_cache_hits_total)} / ${fmtNum(shm.stat_cache_neg_hits_total)}` : '—'}
      </div>
      <div class="kpi-foot dim mono">CL9 positive / negative</div>
    </div>

    <div class="panel kpi">
      <div class="kpi-label">{appState.t.dashboard.policyEpoch}</div>
      <div class="kpi-val mono tabular ok-text">{shm?.has_cl9 ? fmtNum(shm.policy_epoch) : '—'}</div>
      <div class="kpi-foot dim mono">gen {shm?.generation ?? 0} · flags 0x{(shm?.feature_flags ?? 0).toString(16)}</div>
    </div>

    <div class="panel kpi">
      <div class="kpi-label">{appState.t.dashboard.bcTriggered}</div>
      <div class="kpi-val mono tabular warn-text">{fmtNum(shm?.bc_triggered_total)}</div>
      <div class="kpi-foot dim mono tabular">
        {appState.t.dashboard.failClosed}: {fmtNum(shm?.bc_fail_closed_total)} · {appState.t.dashboard.fwEscalations}: {fmtNum(shm?.bc_fw_escalations_total)}
      </div>
    </div>

    <div class="panel kpi">
      <div class="kpi-label">{appState.t.dashboard.powAltcha}</div>
      <div class="kpi-val mono tabular">
        {fmtNum((shm?.pow_passed_total ?? 0) + (shm?.altcha_passed_total ?? 0))}
        <span class="dim">/</span>
        <span class="err-text">{fmtNum((shm?.pow_failed_total ?? 0) + (shm?.altcha_failed_total ?? 0))}</span>
      </div>
      <div class="kpi-foot dim mono tabular">
        ALTCHA replay: {fmtNum(shm?.altcha_replay_total)}
      </div>
    </div>

    <div class="panel kpi">
      <div class="kpi-label">{appState.t.dashboard.rateLimitBrute}</div>
      <div class="kpi-val mono tabular err-text">
        {fmtNum((shm?.ratelimit_blocked_total ?? 0) + (shm?.bruteforce_blocked_total ?? 0))}
      </div>
      <div class="kpi-foot dim mono tabular">
        RL: {fmtNum(shm?.ratelimit_blocked_total)} · BF: {fmtNum(shm?.bruteforce_blocked_total)}
      </div>
    </div>

    <div class="panel kpi">
      <div class="kpi-label">{appState.t.dashboard.aiPolicy}</div>
      <div class="kpi-val mono tabular">
        {shm?.has_cl7
          ? fmtNum(
              shm.ai_policy_allowed_total +
                shm.ai_policy_denied_total +
                shm.ai_policy_payment_total +
                shm.ai_policy_challenged_total,
            )
          : '—'}
      </div>
      <div class="kpi-foot dim mono tabular">
        {#if shm?.has_cl7}
          {appState.t.dashboard.allow} {fmtNum(shm.ai_policy_allowed_total)} · {appState.t.dashboard.deny} {fmtNum(shm.ai_policy_denied_total)} · {appState.t.dashboard.payment} {fmtNum(shm.ai_policy_payment_total)}
        {:else}
          CL7
        {/if}
      </div>
    </div>

    <div class="panel kpi">
      <div class="kpi-label">{appState.t.dashboard.verifiedBot}</div>
      <div class="kpi-val mono tabular ok-text">
        {shm?.has_cl8 ? fmtNum(shm.verified_bot_rfc9421_total + shm.verified_bot_cidr_total) : '—'}
      </div>
      <div class="kpi-foot dim mono tabular">
        {#if shm?.has_cl8}
          {appState.t.dashboard.spoofed}: {fmtNum(shm.verified_bot_spoofed_total)} · {appState.t.dashboard.botScoreHigh}: {fmtNum(shm.bot_score_high_total)}
        {:else}
          CL8
        {/if}
      </div>
    </div>
  </section>

  <!-- Extended CL5-CL8 Breakdown -->
  <section class="grid-3">
    <div class="panel">
      <div class="panel-head">
        <h3 class="panel-title">{appState.t.dashboard.clAuthEsi}</h3>
      </div>
      <div class="panel-body kv-list">
        <div class="kv-row">
          <span class="muted">{appState.t.dashboard.authPassDeny}</span>
          <span class="mono tabular">{fmtNum(shm?.auth_passed_total)} / {fmtNum(shm?.auth_denied_total)}</span>
        </div>
        <div class="kv-row">
          <span class="muted">{appState.t.dashboard.authCache}</span>
          <span class="mono tabular">{shm?.has_cl6 ? `${fmtNum(shm.auth_cache_hits_total)} / ${fmtNum(shm.auth_cache_misses_total)}` : '—'}</span>
        </div>
        <div class="kv-row">
          <span class="muted">{appState.t.dashboard.esiStaticDyn}</span>
          <span class="mono tabular">
            {fmtNum(shm?.esi_includes_static_total)} / {fmtNum(shm?.esi_includes_dynamic_total)} / {fmtNum(shm?.esi_includes_chunked_total)}
          </span>
        </div>
        <div class="kv-row">
          <span class="muted">{appState.t.dashboard.esiFailed}</span>
          <span class="mono tabular">{fmtNum(shm?.esi_includes_failed_total)}</span>
        </div>
        <div class="kv-row">
          <span class="muted">{appState.t.dashboard.fwNotifyErr}</span>
          <span class="mono tabular">{shm?.has_cl6 ? fmtNum(shm.firewalld_notify_errors_total) : '—'}</span>
        </div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <h3 class="panel-title">{appState.t.dashboard.clPolicySig}</h3>
      </div>
      <div class="panel-body kv-list">
        <div class="kv-row">
          <span class="muted">{appState.t.dashboard.sigVerifiedFail}</span>
          <span class="mono tabular">
            {shm?.has_cl7 ? `${fmtNum(shm.policy_sig_verified_total)} / ${fmtNum(shm.policy_sig_failed_total)}` : '—'}
          </span>
        </div>
        <div class="kv-row">
          <span class="muted">{appState.t.dashboard.parseErrLkg}</span>
          <span class="mono tabular">
            {shm?.has_cl7 ? `${fmtNum(shm.policy_parse_errors_total)} / ${fmtNum(shm.policy_lkg_fallback_total)}` : '—'}
          </span>
        </div>
        <div class="kv-row">
          <span class="muted">{appState.t.dashboard.challenge}</span>
          <span class="mono tabular">{shm?.has_cl7 ? fmtNum(shm.ai_policy_challenged_total) : '—'}</span>
        </div>
        <div class="kv-row">
          <span class="muted">{appState.t.dashboard.altchaSat}</span>
          <span class="mono tabular">{shm?.has_cl6 ? fmtNum(shm.altcha_table_saturated_total) : '—'}</span>
        </div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <h3 class="panel-title">{appState.t.dashboard.clVerifiedBot}</h3>
      </div>
      <div class="panel-body kv-list">
        <div class="kv-row">
          <span class="muted">{appState.t.dashboard.rfc9421Cidr}</span>
          <span class="mono tabular">
            {shm?.has_cl8 ? `${fmtNum(shm.verified_bot_rfc9421_total)} / ${fmtNum(shm.verified_bot_cidr_total)}` : '—'}
          </span>
        </div>
        <div class="kv-row">
          <span class="muted">{appState.t.dashboard.spoofed}</span>
          <span class="mono tabular">{shm?.has_cl8 ? fmtNum(shm.verified_bot_spoofed_total) : '—'}</span>
        </div>
        <div class="kv-row">
          <span class="muted">{appState.t.dashboard.sigFailed}</span>
          <span class="mono tabular">{shm?.has_cl8 ? fmtNum(shm.verified_bot_sig_failed_total) : '—'}</span>
        </div>
        <div class="kv-row">
          <span class="muted">{appState.t.dashboard.replayBlocked}</span>
          <span class="mono tabular">{shm?.has_cl8 ? fmtNum(shm.verified_bot_replay_blocked_total) : '—'}</span>
        </div>
      </div>
    </div>
  </section>

  <!-- Live OLS Error Log Stream -->
  <section class="panel">
    <div class="panel-head">
      <h3 class="panel-title">
        <Icon name="terminal" size={15} />
        {appState.t.dashboard.logTitle}
        <span class="badge badge-neutral tabular">{filteredLogs.length}</span>
      </h3>
      <div class="row">
        <div class="log-filter-box">
          <Icon name="search" size={13} />
          <input
            type="text"
            class="log-filter-input"
            bind:value={logFilter}
            placeholder={appState.t.dashboard.logFilterPlaceholder}
          />
        </div>
        <button type="button" class="btn btn-sm btn-ghost" onclick={() => (logs = [])}>
          {appState.t.common.clear}
        </button>
      </div>
    </div>
    <div class="log-console mono">
      {#if filteredLogs.length === 0}
        <div class="dim">{appState.t.dashboard.logEmpty}</div>
      {:else}
        {#each filteredLogs as entry (entry.id)}
          <div class={['log-line', logLevelClass(entry.line)]}>{entry.line}</div>
        {/each}
      {/if}
    </div>
  </section>
</div>

<style>
  .view-heading {
    margin: 0;
    font-size: 17px;
    font-weight: 650;
    letter-spacing: -0.01em;
  }

  .telemetry-strip {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }

  @media (max-width: 1024px) {
    .telemetry-strip {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }

  @media (max-width: 600px) {
    .telemetry-strip {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  .tele-item {
    padding: 12px 16px;
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 5px;
    min-width: 0;
  }

  .tele-item:last-child {
    border-right: none;
  }

  .tele-label {
    font-size: 11.5px;
    font-weight: 500;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }

  .tele-val-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .tele-val {
    font-size: 19px;
    font-weight: 650;
    letter-spacing: -0.02em;
  }

  .tele-sub {
    font-size: 11.5px;
    color: var(--text-secondary);
  }

  .meter {
    height: 4px;
    border-radius: 999px;
    background: var(--bg-input);
    overflow: hidden;
  }

  .meter-fill {
    height: 100%;
    border-radius: 999px;
    background: var(--accent);
    transition: width 0.25s ease;
  }

  .spark {
    width: 110px;
    height: 28px;
    flex-shrink: 0;
  }

  .spark-sm {
    width: 78px;
    height: 20px;
  }

  .kpi {
    padding: 13px 15px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
  }

  .kpi-label {
    font-size: 12px;
    color: var(--text-secondary);
    font-weight: 500;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .kpi-val {
    font-size: 21px;
    font-weight: 650;
    letter-spacing: -0.02em;
    line-height: 1.15;
  }

  .kpi-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    font-size: 11px;
    min-height: 18px;
  }

  .accent-text {
    color: var(--accent);
  }
  .ok-text {
    color: var(--ok);
  }
  .warn-text {
    color: var(--warn);
  }
  .err-text {
    color: var(--err);
  }

  .kv-list {
    display: flex;
    flex-direction: column;
    gap: 9px;
  }

  .kv-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    font-size: 12.5px;
  }

  .log-filter-box {
    display: flex;
    align-items: center;
    gap: 6px;
    background: var(--bg-input);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-sm);
    padding: 0 8px;
    height: 28px;
    color: var(--text-muted);
  }

  .log-filter-input {
    border: none;
    background: transparent;
    color: var(--text-primary);
    outline: none;
    width: 220px;
    font-size: 12px;
  }

  .log-console {
    padding: 12px 14px;
    background: var(--bg-code);
    max-height: 280px;
    overflow-y: auto;
    font-size: 12px;
    line-height: 1.5;
    border-radius: 0 0 var(--radius-md) var(--radius-md);
  }

  .log-line {
    white-space: pre-wrap;
    word-break: break-all;
    padding: 1px 0;
  }

  .log-err {
    color: var(--err);
  }
  .log-warn {
    color: var(--warn);
  }
  .log-info {
    color: var(--text-secondary);
  }
</style>
