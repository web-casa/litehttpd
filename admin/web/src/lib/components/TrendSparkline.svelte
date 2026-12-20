<script module lang="ts">
  let nextSparkGradientId = 0;
</script>

<script lang="ts">
  import type { TelemetryTier } from '../types';

  export interface SparkPoint {
    ts: number;
    value: number;
  }

  let {
    title,
    unit = '',
    currentValue = '—',
    color = 'var(--accent)',
    points = [],
    maxFixed,
    tier,
    onTierChange,
    emptyText = '—',
  }: {
    title: string;
    unit?: string;
    currentValue?: string;
    color?: string;
    points?: SparkPoint[];
    maxFixed?: number;
    tier?: TelemetryTier;
    onTierChange?: (next: TelemetryTier) => void;
    emptyText?: string;
  } = $props();

  const W = 280;
  const H = 68;
  const PAD_Y = 6;
  const PAD_X = 2;

  let hoverIdx = $state<number | null>(null);
  const uid = `s${++nextSparkGradientId}`;

  let maxVal = $derived.by(() => {
    if (maxFixed !== undefined && maxFixed > 0) return maxFixed;
    let m = 0;
    for (const p of points) {
      if (p.value > m) m = p.value;
    }
    return m > 0 ? m * 1.1 : 1;
  });

  let coords = $derived.by(() => {
    if (points.length === 0) return [];
    const spanX = W - PAD_X * 2;
    const spanY = H - PAD_Y * 2;
    const denom = Math.max(1, points.length - 1);
    return points.map((p, i) => {
      const x = points.length === 1 ? W / 2 : PAD_X + (i / denom) * spanX;
      const ratio = Math.min(1, Math.max(0, p.value / maxVal));
      const y = H - PAD_Y - ratio * spanY;
      return { x, y, ts: p.ts, value: p.value };
    });
  });

  let linePath = $derived.by(() => {
    if (coords.length < 2) return '';
    return coords.map((c, i) => `${i === 0 ? 'M' : 'L'}${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(' ');
  });

  let areaPath = $derived.by(() => {
    if (coords.length < 2) return '';
    const first = coords[0];
    const last = coords[coords.length - 1];
    return `${linePath} L${last.x.toFixed(1)},${(H - PAD_Y).toFixed(1)} L${first.x.toFixed(1)},${(H - PAD_Y).toFixed(1)} Z`;
  });

  let hovered = $derived(hoverIdx !== null && coords[hoverIdx] ? coords[hoverIdx] : null);

  function fmtTs(tsSec: number): string {
    if (!Number.isFinite(tsSec) || tsSec <= 0) return '';
    const d = new Date(tsSec * 1000);
    const pad = (n: number) => String(n).padStart(2, '0');
    if (tier === '7d') {
      return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
    }
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function fmtVal(v: number): string {
    if (!Number.isFinite(v)) return '0';
    if (Math.abs(v) >= 100 || Number.isInteger(v)) return `${Math.round(v)}${unit}`;
    return `${v.toFixed(1)}${unit}`;
  }

  function handleMove(ev: PointerEvent) {
    if (coords.length === 0) return;
    const svg = ev.currentTarget as SVGSVGElement;
    const rect = svg.getBoundingClientRect();
    if (rect.width <= 0) return;
    const relX = ((ev.clientX - rect.left) / rect.width) * W;
    let best = 0;
    let bestDist = Infinity;
    for (let i = 0; i < coords.length; i++) {
      const dist = Math.abs(coords[i].x - relX);
      if (dist < bestDist) {
        bestDist = dist;
        best = i;
      }
    }
    hoverIdx = best;
  }

  const TIERS: TelemetryTier[] = ['1h', '24h', '7d'];
</script>

<div class="spark-card">
  <div class="spark-head">
    <div class="spark-title-group">
      <span class="spark-title">{title}</span>
      <span class="spark-val mono tabular">
        {hovered ? fmtVal(hovered.value) : currentValue}
      </span>
    </div>
    {#if onTierChange && tier}
      <div class="spark-tiers" role="group" aria-label={title}>
        {#each TIERS as tr (tr)}
          <button
            type="button"
            class={['spark-tier-btn mono', { active: tier === tr }]}
            aria-pressed={tier === tr}
            onclick={() => onTierChange(tr)}
          >
            {tr}
          </button>
        {/each}
      </div>
    {:else if hovered && hovered.ts > 0}
      <span class="spark-ts mono tabular">{fmtTs(hovered.ts)}</span>
    {/if}
  </div>

  <div class="spark-plot">
    <svg
      viewBox="0 0 {W} {H}"
      preserveAspectRatio="none"
      class="spark-svg"
      role="img"
      aria-label={title}
      onpointermove={handleMove}
      onpointerleave={() => (hoverIdx = null)}
    >
      <defs>
        <linearGradient id="sg-{uid}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color={color} stop-opacity="0.24" />
          <stop offset="100%" stop-color={color} stop-opacity="0.01" />
        </linearGradient>
      </defs>

      <!-- subtle hairline grid -->
      <line x1="0" y1={PAD_Y} x2={W} y2={PAD_Y} stroke="var(--line)" stroke-width="1" stroke-dasharray="2 3" />
      <line x1="0" y1={H / 2} x2={W} y2={H / 2} stroke="var(--line)" stroke-width="1" stroke-dasharray="2 3" />
      <line x1="0" y1={H - PAD_Y} x2={W} y2={H - PAD_Y} stroke="var(--line-strong)" stroke-width="1" />

      {#if coords.length >= 2}
        <path d={areaPath} fill="url(#sg-{uid})" />
        <path
          d={linePath}
          fill="none"
          stroke={color}
          stroke-width="1.75"
          stroke-linecap="round"
          stroke-linejoin="round"
          vector-effect="non-scaling-stroke"
        />
      {:else if coords.length === 1}
        <circle cx={coords[0].x} cy={coords[0].y} r="3" fill={color} />
      {/if}

      {#if hovered}
        <line
          x1={hovered.x}
          y1={PAD_Y}
          x2={hovered.x}
          y2={H - PAD_Y}
          stroke={color}
          stroke-width="1"
          stroke-dasharray="2 2"
          vector-effect="non-scaling-stroke"
        />
        <circle cx={hovered.x} cy={hovered.y} r="3.2" fill="var(--bg)" stroke={color} stroke-width="2" />
      {/if}
    </svg>

    {#if points.length === 0}
      <div class="spark-empty mono">{emptyText}</div>
    {:else if hovered}
      <div
        class="spark-tooltip mono tabular"
        style:left="{Math.min(82, Math.max(18, (hovered.x / W) * 100))}%"
      >
        <strong>{fmtVal(hovered.value)}</strong>
        {#if hovered.ts > 0}
          <span class="dim">{fmtTs(hovered.ts)}</span>
        {/if}
      </div>
    {/if}
  </div>
</div>

<style>
  .spark-card {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 12px 14px;
    border: 1px solid var(--line);
    border-radius: var(--radius-md);
    background: var(--bg);
    min-width: 0;
  }

  .spark-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .spark-title-group {
    display: flex;
    align-items: baseline;
    gap: 8px;
    min-width: 0;
  }

  .spark-title {
    font-size: 12.5px;
    font-weight: 560;
    color: var(--ink-2);
    white-space: nowrap;
  }

  .spark-val {
    font-size: 15px;
    font-weight: 660;
    color: var(--ink);
  }

  .spark-ts {
    font-size: 11px;
    color: var(--ink-3);
  }

  .spark-tiers {
    display: inline-flex;
    align-items: center;
    background: var(--surface);
    border-radius: var(--radius-sm);
    padding: 2px;
    gap: 1px;
  }

  .spark-tier-btn {
    border: none;
    background: transparent;
    color: var(--ink-3);
    font-size: 11px;
    font-weight: 500;
    padding: 2px 6px;
    border-radius: 4px;
  }

  .spark-tier-btn:hover {
    color: var(--ink);
  }

  .spark-tier-btn.active {
    background: var(--bg);
    color: var(--ink);
    font-weight: 600;
    box-shadow: var(--shadow-seg);
  }

  .spark-plot {
    position: relative;
    height: 68px;
    width: 100%;
  }

  .spark-svg {
    width: 100%;
    height: 100%;
    display: block;
    cursor: crosshair;
  }

  .spark-empty {
    position: absolute;
    inset: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 11.5px;
    color: var(--ink-3);
    pointer-events: none;
  }

  .spark-tooltip {
    position: absolute;
    top: -4px;
    transform: translateX(-50%);
    pointer-events: none;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 2px 7px;
    font-size: 11px;
    border: 1px solid var(--line-strong);
    border-radius: var(--radius-sm);
    background: var(--bg);
    box-shadow: var(--shadow-seg);
    white-space: nowrap;
  }
</style>
