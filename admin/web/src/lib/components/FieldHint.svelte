<script lang="ts">
  import { appState } from '../state.svelte';
  import type { ConfigField } from '../types';
  import Icon from './Icon.svelte';

  let {
    fieldKey,
    field,
    currentVal,
    effectiveVal,
    effectiveSource,
    inline = false,
    defaultOpen = false,
  }: {
    fieldKey?: string;
    field?: ConfigField;
    currentVal?: string;
    effectiveVal?: string;
    effectiveSource?: 'vhost' | 'server' | 'default';
    inline?: boolean;
    defaultOpen?: boolean;
  } = $props();

  let expanded = $state(false);
  let initApplied = false;

  $effect(() => {
    if (!initApplied) {
      expanded = defaultOpen;
      initApplied = true;
    }
  });

  let meta = $derived.by(() => {
    if (field) return field;
    if (!fieldKey) return null;
    return appState.getFieldMeta(fieldKey);
  });

  let isZh = $derived(appState.locale === 'zh');
  let label = $derived(meta ? (isZh ? meta.label_zh : meta.label_en) : '');
  let desc = $derived(meta ? (isZh ? meta.desc_zh : meta.desc_en) : '');
  let risk = $derived(meta ? (isZh ? meta.risk_zh || '' : meta.risk_en || '') : '');
  let reloadLabel = $derived.by(() => {
    if (!meta) return '';
    if (meta.reload_mode === 'policy_epoch_instant') return appState.t.fieldHint.reloadInstant;
    return appState.t.fieldHint.reloadGraceful;
  });

  let hasValuesRow = $derived(
    meta !== null &&
      (meta.default_val !== '' ||
        (currentVal !== undefined && currentVal !== '') ||
        (effectiveVal !== undefined && effectiveVal !== '')),
  );
</script>

{#if meta}
  {#if inline}
    <div class="pg-hint-card hint-inline">
      <div class="hint-head">
        <span class="hint-title">
          <Icon name="info" size={14} />
          <span>{label}</span>
          <code class="hint-key mono">{meta.key}</code>
        </span>
        <span class="hint-badges">
          {#if meta.recommended_val}
            <span class="pg-badge accent mono">
              {appState.t.fieldHint.recommended}: {meta.recommended_val}{meta.unit ? ` ${meta.unit}` : ''}
            </span>
          {/if}
          {#if reloadLabel}
            <span class="pg-badge neutral">{reloadLabel}</span>
          {/if}
        </span>
      </div>
      <p class="hint-desc">{desc}</p>
      {#if hasValuesRow}
        <div class="hint-pills">
          {#if meta.default_val !== ''}
            <span class="hint-pill mono">
              {appState.t.fieldHint.defaultVal}: <strong>{meta.default_val}</strong>
            </span>
          {/if}
          {#if currentVal !== undefined && currentVal !== ''}
            <span class="hint-pill mono">
              {appState.t.fieldHint.currentVal}: <strong>{currentVal}</strong>
            </span>
          {/if}
          {#if effectiveVal !== undefined && effectiveVal !== ''}
            <span class="hint-pill effective mono">
              {appState.t.fieldHint.effectiveVal}: <strong>{effectiveVal}</strong>
              {#if effectiveSource}
                <span class="hint-src">({effectiveSource})</span>
              {/if}
            </span>
          {/if}
          {#if meta.min !== undefined || meta.max !== undefined}
            <span class="hint-pill mono">
              {appState.t.fieldHint.range}: {meta.min ?? '—'}–{meta.max ?? '—'}{meta.unit ? ` ${meta.unit}` : ''}
            </span>
          {/if}
        </div>
      {/if}
      {#if risk}
        <div class="hint-risk">
          <Icon name="warn" size={13} />
          <span>{risk}</span>
        </div>
      {/if}
    </div>
  {:else}
    <span class="hint-wrap">
      <button
        type="button"
        class={['hint-trigger', { active: expanded }]}
        aria-expanded={expanded}
        aria-label={`${label} (${meta.key})`}
        onclick={() => (expanded = !expanded)}
      >
        <Icon name="info" size={13} />
        <span class="hint-trigger-text">{appState.t.fieldHint.help}</span>
      </button>

      {#if expanded}
        <div class="pg-hint-card hint-pop">
          <div class="hint-head">
            <span class="hint-title">
              <span>{label}</span>
              <code class="hint-key mono">{meta.key}</code>
            </span>
            <button
              type="button"
              class="pg-btn ghost sm hint-close"
              aria-label={appState.t.common.close}
              onclick={() => (expanded = false)}
            >
              <Icon name="x" size={13} />
            </button>
          </div>
          <p class="hint-desc">{desc}</p>
          <div class="hint-pills">
            {#if meta.default_val !== ''}
              <span class="hint-pill mono">
                {appState.t.fieldHint.defaultVal}: <strong>{meta.default_val}</strong>
              </span>
            {/if}
            {#if currentVal !== undefined && currentVal !== ''}
              <span class="hint-pill mono">
                {appState.t.fieldHint.currentVal}: <strong>{currentVal}</strong>
              </span>
            {/if}
            {#if effectiveVal !== undefined && effectiveVal !== ''}
              <span class="hint-pill effective mono">
                {appState.t.fieldHint.effectiveVal}: <strong>{effectiveVal}</strong>
                {#if effectiveSource}
                  <span class="hint-src">({effectiveSource})</span>
                {/if}
              </span>
            {/if}
            {#if meta.recommended_val}
              <span class="pg-badge accent mono">
                {appState.t.fieldHint.recommended}: {meta.recommended_val}{meta.unit ? ` ${meta.unit}` : ''}
              </span>
            {/if}
            {#if reloadLabel}
              <span class="pg-badge neutral">{reloadLabel}</span>
            {/if}
          </div>
          {#if meta.config_file}
            <div class="hint-meta mono">{meta.config_file}</div>
          {/if}
          {#if risk}
            <div class="hint-risk">
              <Icon name="warn" size={13} />
              <span>{risk}</span>
            </div>
          {/if}
        </div>
      {/if}
    </span>
  {/if}
{/if}

<style>
  .hint-wrap {
    display: inline-flex;
    flex-direction: column;
    gap: 6px;
    max-width: 100%;
    min-width: 0;
  }

  .hint-trigger {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    align-self: flex-start;
    padding: 2px 7px;
    min-height: 22px;
    border-radius: 999px;
    border: 1px solid var(--line);
    background: var(--surface);
    color: var(--ink-3);
    font-size: 12px;
    font-weight: 500;
    line-height: 1.2;
    flex-shrink: 0;
    transition: background-color 120ms ease, color 120ms ease, border-color 120ms ease;
  }

  .hint-trigger:hover,
  .hint-trigger.active {
    color: var(--ink);
    border-color: var(--line-strong);
    background: var(--surface-hover);
  }

  .hint-trigger-text {
    white-space: nowrap;
  }

  .hint-inline {
    width: 100%;
  }

  .hint-pop {
    width: 100%;
    max-width: 480px;
  }

  .hint-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .hint-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-weight: 600;
    color: var(--ink);
    flex-wrap: wrap;
    min-width: 0;
  }

  .hint-key {
    font-size: 12px;
    color: var(--ink-3);
    background: var(--bg);
    border: 1px solid var(--line);
    border-radius: 4px;
    padding: 1px 5px;
  }

  .hint-badges {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .hint-desc {
    margin: 0;
    color: var(--ink-2);
    font-size: 12.5px;
    line-height: 1.5;
  }

  .hint-pills {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .hint-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 7px;
    border-radius: 5px;
    background: var(--bg);
    border: 1px solid var(--line);
    font-size: 12px;
    color: var(--ink-2);
  }

  .hint-pill strong {
    color: var(--ink);
    font-weight: 600;
  }

  .hint-pill.effective {
    border-color: rgba(22, 163, 74, 0.35);
    background: var(--accent-soft);
    color: var(--accent-ink);
  }

  :root[data-theme='dark'] .hint-pill.effective {
    color: var(--accent);
    border-color: rgba(74, 222, 128, 0.32);
  }

  .hint-src {
    opacity: 0.82;
  }

  .hint-meta {
    font-size: 12px;
    color: var(--ink-3);
    overflow-wrap: anywhere;
  }

  .hint-risk {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--amber-soft);
    color: var(--amber-ink);
    font-size: 12.5px;
    line-height: 1.4;
  }

  :root[data-theme='dark'] .hint-risk {
    color: var(--amber-ink);
  }

  .hint-close {
    padding: 2px 5px;
    min-height: 24px;
  }
</style>
