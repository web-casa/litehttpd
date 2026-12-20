<script lang="ts">
  import { api, apiUrl, ApiError } from '../api';
  import { fmtBytes, fmtNum } from '../format';
  import { appState } from '../state.svelte';
  import type { AccessLogEvent, AccessLogStats, Site } from '../types';
  import Icon from './Icon.svelte';

  let {
    open = false,
    sites = [],
    onClose,
  }: {
    open: boolean;
    sites?: Site[];
    onClose: () => void;
  } = $props();

  const MAX_LINES = 250;
  type StatusFilter = '' | '2xx' | '3xx' | '4xx' | '5xx';

  let isZh = $derived(appState.locale === 'zh');

  let siteFilter = $state('');
  let statusFilter = $state<StatusFilter>('');
  let ipFilter = $state('');
  let queryFilter = $state('');
  let debouncedIp = $state('');
  let debouncedQuery = $state('');
  let paused = $state(false);
  let streamState = $state<'idle' | 'connecting' | 'live' | 'error'>('idle');
  let streamError = $state('');

  let rowSeq = 1;
  let events = $state<Array<{ key: number; ev: AccessLogEvent }>>([]);
  let stats = $state.raw<AccessLogStats | null>(null);
  let actionBusyIp = $state('');

  $effect(() => {
    const nextIp = ipFilter.trim();
    const nextQuery = queryFilter.trim();
    const timer = setTimeout(() => {
      debouncedIp = nextIp;
      debouncedQuery = nextQuery;
    }, 350);
    return () => clearTimeout(timer);
  });

  // Local counters fallback if backend omits stats event
  let statusBuckets = $derived.by(() => {
    if (stats?.status_buckets) return stats.status_buckets;
    const b = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 };
    for (const row of events) {
      const s = row.ev.status;
      if (s >= 200 && s < 300) b['2xx']++;
      else if (s >= 300 && s < 400) b['3xx']++;
      else if (s >= 400 && s < 500) b['4xx']++;
      else if (s >= 500 && s < 600) b['5xx']++;
    }
    return b;
  });

  let totalStatus = $derived(
    statusBuckets['2xx'] + statusBuckets['3xx'] + statusBuckets['4xx'] + statusBuckets['5xx'],
  );

  let topIPs = $derived.by(() => {
    if (stats?.top_ips?.length) return stats.top_ips.slice(0, 8);
    const map = new Map<string, number>();
    for (const row of events) {
      const ip = row.ev.client_ip;
      if (!ip) continue;
      map.set(ip, (map.get(ip) ?? 0) + 1);
    }
    return Array.from(map.entries())
      .map(([ip, count]) => ({ ip, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 8);
  });

  let streamUrl = $derived.by(() => {
    const qs = new URLSearchParams();
    if (siteFilter) qs.set('site', siteFilter);
    if (statusFilter) qs.set('status', statusFilter);
    if (debouncedIp) qs.set('ip', debouncedIp);
    if (debouncedQuery) qs.set('q', debouncedQuery);
    const s = qs.toString();
    return apiUrl(s ? `api/v1/diag/access-log/stream?${s}` : 'api/v1/diag/access-log/stream');
  });

  $effect(() => {
    const url = streamUrl;
    if (!open) {
      streamState = 'idle';
      return;
    }
    // Reset buffered lines & stats whenever site/filter criteria change.
    events = [];
    stats = null;
    if (paused) {
      streamState = 'idle';
      return;
    }

    let disposed = false;
    let activeES: EventSource | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let probeAbort: AbortController | null = null;
    let attempt = 0;

    const cleanupES = () => {
      if (!activeES) return;
      activeES.removeEventListener('access', onEntry);
      activeES.removeEventListener('log', onEntry);
      activeES.removeEventListener('stats', onStats);
      activeES.removeEventListener('error', onErrEvent as EventListener);
      activeES.close();
      activeES = null;
    };

    const scheduleReconnect = () => {
      if (disposed || paused) return;
      const delay = Math.min(15000, 1000 * 2 ** Math.min(attempt, 4));
      attempt += 1;
      retryTimer = setTimeout(() => {
        if (!disposed && !paused) connect();
      }, delay);
    };

    const probeFailure = async () => {
      probeAbort?.abort();
      probeAbort = new AbortController();
      try {
        const res = await fetch(url, {
          credentials: 'same-origin',
          headers: { Accept: 'text/event-stream' },
          signal: probeAbort.signal,
        });
        probeAbort.abort();
        if (disposed) return;
        if (res.status === 401) {
          streamError = isZh
            ? '未授权或会话已过期 (401)，请重新登录。'
            : 'Unauthorized (401): please sign in again.';
          return;
        }
        if (res.status === 403) {
          streamError = isZh
            ? '权限不足 (403)：需要 diag:read 权限才能查看实时访问日志。'
            : 'Forbidden (403): diag:read scope is required.';
          return;
        }
        if (res.status === 429) {
          streamError = isZh
            ? '并发日志流已达上限 (429)，将在退避后自动重试。'
            : 'Too many concurrent streams (429); retrying with backoff.';
          scheduleReconnect();
          return;
        }
        if (res.status >= 400 && res.status < 500) {
          streamError = isZh
            ? `连接失败 (HTTP ${res.status})`
            : `Stream rejected (HTTP ${res.status})`;
          return;
        }
        scheduleReconnect();
      } catch (err) {
        if (disposed) return;
        if (err instanceof DOMException && err.name === 'AbortError') return;
        streamError = isZh
          ? '实时日志连接中断，正在退避重连…'
          : 'Live log connection lost; reconnecting…';
        scheduleReconnect();
      }
    };

    const onEntry = (msg: MessageEvent) => {
      try {
        const parsed = JSON.parse(msg.data) as AccessLogEvent;
        streamState = 'live';
        streamError = '';
        attempt = 0;
        if (parsed && parsed.raw) {
          events = [{ key: rowSeq++, ev: parsed }, ...events.slice(0, MAX_LINES - 1)];
        }
      } catch {
        // ignore malformed frame
      }
    };

    const onStats = (msg: MessageEvent) => {
      try {
        const parsed = JSON.parse(msg.data) as AccessLogStats;
        streamState = 'live';
        streamError = '';
        attempt = 0;
        if (parsed?.status_buckets) stats = parsed;
      } catch {
        // ignore malformed frame
      }
    };

    const onErrEvent = (msg: MessageEvent) => {
      try {
        const parsed = JSON.parse(msg.data) as { error?: string };
        if (parsed?.error) streamError = parsed.error;
      } catch {
        // ignore
      }
    };

    const connect = () => {
      cleanupES();
      streamState = 'connecting';
      const es = new EventSource(url, { withCredentials: true });
      activeES = es;
      es.onopen = () => {
        streamState = 'live';
        streamError = '';
        attempt = 0;
      };
      es.addEventListener('access', onEntry);
      es.addEventListener('log', onEntry);
      es.addEventListener('stats', onStats);
      es.addEventListener('error', onErrEvent as EventListener);
      es.onmessage = onEntry;
      es.onerror = () => {
        cleanupES();
        if (disposed || paused) return;
        streamState = 'error';
        void probeFailure();
      };
    };

    connect();

    return () => {
      disposed = true;
      if (retryTimer) clearTimeout(retryTimer);
      probeAbort?.abort();
      cleanupES();
    };
  });

  function statusTone(code: number): string {
    if (code >= 500) return 'err';
    if (code >= 400) return 'warn';
    if (code >= 300) return 'neutral';
    return 'ok';
  }

  function pct(val: number): string {
    if (totalStatus <= 0) return '0%';
    return `${((val / totalStatus) * 100).toFixed(1)}%`;
  }

  async function quickBan(ip: string) {
    if (!ip || ip === '_other' || actionBusyIp) return;
    actionBusyIp = `ban:${ip}`;
    try {
      await api.firewalldBan(ip, 3600, 'manual');
      appState.toast('ok', isZh ? `已封禁 ${ip}（1 小时）` : `Banned ${ip} (1h)`);
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      actionBusyIp = '';
    }
  }

  async function quickWhitelist(ip: string) {
    if (!ip || ip === '_other' || actionBusyIp) return;
    actionBusyIp = `wl:${ip}`;
    try {
      await api.firewalldWhitelistAdd(ip, 'access-log-drawer', false);
      appState.toast('ok', isZh ? `已将 ${ip} 加入白名单` : `Whitelisted ${ip}`);
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      actionBusyIp = '';
    }
  }

  function handleKeydown(ev: KeyboardEvent) {
    if (open && ev.key === 'Escape') onClose();
  }
</script>

<svelte:window onkeydown={handleKeydown} />

{#if open}
  <button
    type="button"
    class="drawer-backdrop"
    aria-label={appState.t.common.close}
    onclick={onClose}
  ></button>
  <div class="access-drawer" role="dialog" aria-modal="true" aria-labelledby="al-drawer-title">
    <div class="drawer-head">
      <div class="row" style="gap:8px">
        <Icon name="terminal" size={16} />
        <h2 id="al-drawer-title" class="drawer-title">
          {isZh ? '实时访问日志 (SSE)' : 'Live Access Log (SSE)'}
        </h2>
        <span
          class={[
            'pg-badge mono',
            streamState === 'live' ? 'ok' : streamState === 'error' ? 'err' : 'neutral',
          ]}
        >
          {streamState === 'live'
            ? isZh ? '实时' : 'Live'
            : streamState === 'connecting'
              ? isZh ? '连接中' : 'Connecting'
              : streamState === 'error'
                ? isZh ? '已断开' : 'Error'
                : isZh ? '已暂停' : 'Paused'}
        </span>
      </div>
      <div class="row" style="gap:6px">
        <button type="button" class="pg-btn ghost sm" onclick={() => (paused = !paused)}>
          <Icon name={paused ? 'play' : 'pause'} size={13} />
          <span>{paused ? (isZh ? '继续' : 'Resume') : (isZh ? '暂停' : 'Pause')}</span>
        </button>
        <button type="button" class="pg-btn ghost sm" onclick={() => (events = [])}>
          {isZh ? '清空' : 'Clear'}
        </button>
        <button type="button" class="pg-btn ghost sm" aria-label={appState.t.common.close} onclick={onClose}>
          <Icon name="x" size={15} />
        </button>
      </div>
    </div>

    <div class="drawer-filters">
      <select class="pg-select mono" aria-label={isZh ? '站点筛选' : 'Filter by site'} bind:value={siteFilter}>
        <option value="">{isZh ? '全局访问日志' : 'Global access.log'}</option>
        {#each sites as s (s.name)}
          <option value={s.name}>{s.name} ({s.domain})</option>
        {/each}
      </select>
      <div class="status-chips" role="group" aria-label={isZh ? '状态码筛选' : 'Status code filter'}>
        {#each ['', '2xx', '3xx', '4xx', '5xx'] as st (st)}
          <button
            type="button"
            class={['pg-chip mono', { active: statusFilter === st }]}
            aria-pressed={statusFilter === st}
            onclick={() => (statusFilter = st as StatusFilter)}
          >
            {st || (isZh ? '全部' : 'All')}
          </button>
        {/each}
      </div>
      <input
        type="text"
        class="pg-input mono"
        aria-label={isZh ? '筛选 IP' : 'Filter IP'}
        placeholder={isZh ? '按 IP 过滤…' : 'Filter IP…'}
        bind:value={ipFilter}
      />
      <input
        type="text"
        class="pg-input mono"
        aria-label={isZh ? '搜索路径或关键词' : 'Search path or keyword'}
        placeholder={isZh ? '关键词 / 路径…' : 'Keyword / path…'}
        bind:value={queryFilter}
      />
    </div>

    {#if streamError}
      <div class="pg-alert warn" style="margin:0 16px">
        <Icon name="warn" size={14} />
        <span class="mono">{streamError}</span>
      </div>
    {/if}

    <!-- Status distribution bar & Top IPs -->
    <div class="drawer-summary">
      <div class="dist-box">
        <div class="dist-head mono tabular">
          <span class="dim">{isZh ? '状态码分布' : 'Status distribution'}</span>
          <span class="ok-txt">2xx {fmtNum(statusBuckets['2xx'])}</span>
          <span class="dim">3xx {fmtNum(statusBuckets['3xx'])}</span>
          <span class="warn-txt">4xx {fmtNum(statusBuckets['4xx'])}</span>
          <span class="err-txt">5xx {fmtNum(statusBuckets['5xx'])}</span>
        </div>
        <div class="dist-bar" aria-hidden="true">
          {#if totalStatus > 0}
            <div class="seg s2" style:width={pct(statusBuckets['2xx'])}></div>
            <div class="seg s3" style:width={pct(statusBuckets['3xx'])}></div>
            <div class="seg s4" style:width={pct(statusBuckets['4xx'])}></div>
            <div class="seg s5" style:width={pct(statusBuckets['5xx'])}></div>
          {/if}
        </div>
      </div>

      {#if topIPs.length > 0}
        <div class="top-ips">
          <div class="top-ips-head">{isZh ? '活跃来源 IP (Top IPs)' : 'Top Client IPs'}</div>
          <div class="top-ips-list">
            {#each topIPs as row (row.ip)}
              <div class="top-ip-row mono">
                <span class="top-ip-addr">{row.ip}</span>
                <span class="top-ip-cnt tabular dim">{fmtNum(row.count)}</span>
                {#if row.ip !== '_other'}
                  <button
                    type="button"
                    class="pg-btn danger sm ip-act"
                    disabled={actionBusyIp === `ban:${row.ip}`}
                    onclick={() => void quickBan(row.ip)}
                  >
                    {isZh ? '封禁' : 'Ban'}
                  </button>
                  <button
                    type="button"
                    class="pg-btn subtle sm ip-act"
                    disabled={actionBusyIp === `wl:${row.ip}`}
                    onclick={() => void quickWhitelist(row.ip)}
                  >
                    {isZh ? '白名单' : 'Allow'}
                  </button>
                {/if}
              </div>
            {/each}
          </div>
        </div>
      {/if}
    </div>

    <div class="drawer-stream">
      {#if events.length === 0}
        <div class="pg-empty">
          {isZh ? '等待新访问日志流入…（后端自动过滤敏感查询串与控制字符）' : 'Waiting for live access log lines…'}
        </div>
      {:else}
        {#each events as row (row.key)}
          <div class="log-entry">
            <span class={['pg-badge mono tabular st-badge', statusTone(row.ev.status)]}>{row.ev.status}</span>
            <span class="mono method-badge">{row.ev.method}</span>
            <span class="mono path-text" title={row.ev.path}>{row.ev.path}</span>
            <span class="mono dim ip-text">{row.ev.client_ip}</span>
            <span class="mono dim bytes-text">{fmtBytes(row.ev.bytes)}</span>
          </div>
        {/each}
      {/if}
    </div>
  </div>
{/if}

<style>
  .drawer-backdrop {
    position: fixed;
    inset: 0;
    z-index: 60;
    border: none;
    background: var(--backdrop);
  }

  .access-drawer {
    position: fixed;
    top: 0;
    right: 0;
    bottom: 0;
    z-index: 65;
    width: min(760px, 96vw);
    display: flex;
    flex-direction: column;
    gap: 12px;
    background: var(--bg);
    border-left: 1px solid var(--line-strong);
    box-shadow: var(--shadow-float);
    padding: 16px 0;
  }

  .drawer-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding: 0 18px 12px;
    border-bottom: 1px solid var(--line);
  }

  .drawer-title {
    margin: 0;
    font-size: 16px;
    font-weight: 660;
    color: var(--ink);
  }

  .drawer-filters {
    display: grid;
    grid-template-columns: 180px auto 130px minmax(0, 1fr);
    gap: 8px;
    align-items: center;
    padding: 0 18px;
  }

  @media (max-width: 720px) {
    .drawer-filters {
      grid-template-columns: 1fr;
    }
  }

  .status-chips {
    display: inline-flex;
    gap: 4px;
    flex-wrap: wrap;
  }

  .drawer-summary {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 0 18px;
  }

  .dist-box {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 8px 10px;
    border: 1px solid var(--line);
    border-radius: var(--radius-sm);
    background: var(--surface);
  }

  .dist-head {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    font-size: 11.5px;
  }

  .ok-txt {
    color: var(--accent-ink);
  }

  .warn-txt {
    color: var(--amber-ink);
  }

  .err-txt {
    color: var(--red-ink);
  }

  .dist-bar {
    display: flex;
    height: 6px;
    border-radius: 999px;
    overflow: hidden;
    background: var(--line);
  }

  .seg {
    height: 100%;
  }

  .seg.s2 {
    background: var(--accent);
  }

  .seg.s3 {
    background: var(--info);
  }

  .seg.s4 {
    background: var(--amber);
  }

  .seg.s5 {
    background: var(--red);
  }

  .top-ips {
    border: 1px solid var(--line);
    border-radius: var(--radius-sm);
    background: var(--surface);
    padding: 8px 10px;
  }

  .top-ips-head {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--ink-2);
    margin-bottom: 6px;
  }

  .top-ips-list {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(240px, 1fr));
    gap: 6px;
  }

  .top-ip-row {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11.5px;
    padding: 4px 6px;
    background: var(--bg);
    border: 1px solid var(--line);
    border-radius: var(--radius-sm);
  }

  .top-ip-addr {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .top-ip-cnt {
    font-size: 11px;
  }

  .ip-act {
    min-height: 22px;
    padding: 1px 6px;
    font-size: 11px;
  }

  .drawer-stream {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    border-top: 1px solid var(--line);
    padding: 6px 18px 12px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .log-entry {
    display: grid;
    grid-template-columns: 44px 48px minmax(0, 1fr) auto 60px;
    align-items: center;
    gap: 8px;
    font-size: 12px;
    padding: 5px 6px;
    border-bottom: 1px solid var(--line);
  }

  .log-entry:last-child {
    border-bottom: none;
  }

  .st-badge {
    min-height: 20px;
    padding: 0 6px;
    font-size: 11px;
    justify-content: center;
  }

  .method-badge {
    font-weight: 600;
    color: var(--ink-2);
    font-size: 11px;
  }

  .path-text {
    color: var(--ink);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .ip-text,
  .bytes-text {
    font-size: 11px;
    white-space: nowrap;
  }

  .bytes-text {
    text-align: right;
  }
</style>
