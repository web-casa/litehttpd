<script lang="ts">
  import { appState } from '../state.svelte';
  import type { DiffResult } from '../types';
  import Icon from './Icon.svelte';

  export interface DiffFileEntry {
    path: string;
    existed?: boolean;
    diff: DiffResult;
  }

  let {
    open = false,
    title = '',
    subtitle = '',
    files = [],
    loading = false,
    error = '',
    warnings = [],
    alertBanner = '',
    confirmText = '',
    rollbackLabel = '',
    rollingBack = false,
    actionDisabled = false,
    onRollback,
    onClose,
  }: {
    open: boolean;
    title?: string;
    subtitle?: string;
    files?: DiffFileEntry[];
    loading?: boolean;
    error?: string;
    warnings?: string[];
    alertBanner?: string;
    confirmText?: string;
    rollbackLabel?: string;
    rollingBack?: boolean;
    actionDisabled?: boolean;
    onRollback?: () => void | Promise<void>;
    onClose: () => void;
  } = $props();

  let isZh = $derived(appState.locale === 'zh');
  let selectedIdx = $state(0);
  let confirming = $state(false);

  $effect(() => {
    if (open) {
      selectedIdx = 0;
      confirming = false;
    }
  });

  let activeFile = $derived(files[selectedIdx] ?? files[0] ?? null);

  interface DiffLine {
    key: number;
    kind: 'add' | 'del' | 'hunk' | 'meta' | 'ctx';
    text: string;
  }

  let parsedLines = $derived.by((): DiffLine[] => {
    const raw = activeFile?.diff.unified_text ?? '';
    if (!raw) return [];
    return raw.split('\n').map((line, i) => {
      if (line.startsWith('+++') || line.startsWith('---')) {
        return { key: i, kind: 'meta', text: line };
      }
      if (line.startsWith('@@')) {
        return { key: i, kind: 'hunk', text: line };
      }
      if (line.startsWith('+')) {
        return { key: i, kind: 'add', text: line };
      }
      if (line.startsWith('-')) {
        return { key: i, kind: 'del', text: line };
      }
      return { key: i, kind: 'ctx', text: line };
    });
  });

  let totals = $derived.by(() => {
    let added = 0;
    let removed = 0;
    for (const f of files) {
      added += f.diff.added_lines ?? 0;
      removed += f.diff.removed_lines ?? 0;
    }
    return { added, removed };
  });

  function shortFile(path: string): string {
    const parts = path.split('/');
    return parts.length > 2 ? `…/${parts.slice(-2).join('/')}` : path;
  }

  function handleKeydown(ev: KeyboardEvent) {
    if (!open) return;
    if (ev.key === 'Escape') {
      if (confirming) confirming = false;
      else onClose();
    }
  }
</script>

<svelte:window onkeydown={handleKeydown} />

{#if open}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal diff-modal" role="dialog" aria-modal="true" aria-labelledby="diff-modal-title">
      <div class="pg-modal-head">
        <div class="diff-head-meta">
          <h3 id="diff-modal-title" class="pg-modal-title">{title || (isZh ? '变更对比 (Unified Diff)' : 'Unified Diff')}</h3>
          {#if subtitle}
            <div class="dim mono" style="font-size:12px">{subtitle}</div>
          {/if}
        </div>
        <div class="row" style="gap:8px;flex-wrap:nowrap">
          {#if files.length > 0}
            <span class="pg-badge ok mono tabular">+{totals.added}</span>
            <span class="pg-badge err mono tabular">-{totals.removed}</span>
          {/if}
          <button type="button" class="pg-btn ghost sm" aria-label={appState.t.common.close} onclick={onClose}>
            <Icon name="x" size={15} />
          </button>
        </div>
      </div>

      <div class="pg-modal-body diff-body">
        {#if alertBanner}
          <div class="pg-alert warn" role="alert">
            <Icon name="warn" size={15} />
            <span>{alertBanner}</span>
          </div>
        {/if}
        {#if warnings.length > 0}
          <div class="pg-alert warn" role="status">
            <Icon name="warn" size={15} />
            <ul style="margin:0; padding-left:18px; display:flex; flex-direction:column; gap:3px">
              {#each warnings as w, wi (wi)}
                <li>{w}</li>
              {/each}
            </ul>
          </div>
        {/if}
        {#if loading}
          <div class="pg-empty">{appState.t.common.loading}</div>
        {:else if error}
          <div class="pg-alert err">
            <Icon name="error" size={15} />
            <span class="mono">{error}</span>
          </div>
        {:else if files.length === 0}
          <div class="pg-empty">{isZh ? '暂无差异数据。' : 'No diff data available.'}</div>
        {:else}
          {#if files.length > 1}
            <div class="diff-file-tabs" role="tablist" aria-label={isZh ? '快照文件列表' : 'Changed files'}>
              {#each files as f, i (f.path)}
                <button
                  type="button"
                  role="tab"
                  aria-selected={selectedIdx === i}
                  class={['diff-file-tab mono', { active: selectedIdx === i }]}
                  title={f.path}
                  onclick={() => (selectedIdx = i)}
                >
                  <span>{shortFile(f.path)}</span>
                  <span class="diff-mini-stat">
                    <span class="add">+{f.diff.added_lines}</span>
                    <span class="del">-{f.diff.removed_lines}</span>
                  </span>
                </button>
              {/each}
            </div>
          {/if}

          {#if activeFile}
            <div class="diff-file-bar mono">
              <span class="diff-file-path" title={activeFile.path}>{activeFile.path}</span>
              <div class="row" style="gap:6px">
                {#if activeFile.existed === false}
                  <span class="pg-badge warn">{isZh ? '回滚时将删除新增文件' : 'New file (deleted on rollback)'}</span>
                {/if}
                {#if activeFile.diff.truncated}
                  <span class="pg-badge warn">{isZh ? '内容过长已截断' : 'Truncated'}</span>
                {/if}
                <span class="pg-badge neutral">{activeFile.diff.summary}</span>
              </div>
            </div>

            {#if !activeFile.diff.changed}
              <div class="pg-alert info">
                <Icon name="info" size={14} />
                <span>{isZh ? '当前配置与快照内容完全一致，无差异行。' : 'No differences between current config and snapshot.'}</span>
              </div>
            {:else}
              <div class="diff-view mono">
                {#each parsedLines as ln (ln.key)}
                  <div class={['diff-line', ln.kind]}>{ln.text || ' '}</div>
                {/each}
              </div>
            {/if}
          {/if}
        {/if}
      </div>

      <div class="pg-modal-foot diff-foot">
        {#if confirming && onRollback && !actionDisabled}
          <span class="diff-confirm-warn">
            <Icon name="warn" size={14} />
            {confirmText || (isZh ? '确认覆盖当前配置并原子回滚？' : 'Confirm atomic rollback over current config?')}
          </span>
          <div class="row" style="gap:8px">
            <button type="button" class="pg-btn subtle sm" disabled={rollingBack} onclick={() => (confirming = false)}>
              {appState.t.common.cancel}
            </button>
            <button
              type="button"
              class="pg-btn danger sm"
              disabled={rollingBack || actionDisabled}
              onclick={() => void onRollback()}
            >
              <Icon name="undo" size={13} />
              {rollingBack ? (isZh ? '回滚中…' : 'Rolling back…') : (rollbackLabel || (isZh ? '确认回滚' : 'Confirm Rollback'))}
            </button>
          </div>
        {:else}
          <button type="button" class="pg-btn subtle" onclick={onClose}>
            {appState.t.common.close}
          </button>
          {#if onRollback && !loading && !error && files.length > 0}
            <button type="button" class="pg-btn primary" disabled={rollingBack || actionDisabled} onclick={() => (confirming = true)}>
              <Icon name="undo" size={14} />
              {rollbackLabel || (isZh ? '回滚到此快照' : 'Rollback to Snapshot')}
            </button>
          {/if}
        {/if}
      </div>
    </div>
  </div>
{/if}

<style>
  .diff-modal {
    width: min(980px, calc(100vw - 28px));
    max-width: 980px;
  }

  .diff-head-meta {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .diff-body {
    display: flex;
    flex-direction: column;
    gap: 10px;
    max-height: 68vh;
    overflow: hidden;
  }

  .diff-file-tabs {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .diff-file-tab {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 5px 10px;
    font-size: 12px;
    border: 1px solid var(--line);
    border-radius: var(--radius-sm);
    background: var(--surface);
    color: var(--ink-2);
  }

  .diff-file-tab:hover {
    color: var(--ink);
    border-color: var(--line-strong);
  }

  .diff-file-tab.active {
    background: var(--bg);
    color: var(--ink);
    border-color: var(--accent);
    font-weight: 600;
  }

  .diff-mini-stat {
    display: inline-flex;
    gap: 4px;
    font-size: 11px;
  }

  .diff-mini-stat .add {
    color: var(--accent-ink);
  }

  .diff-mini-stat .del {
    color: var(--red-ink);
  }

  .diff-file-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding: 6px 10px;
    background: var(--surface);
    border: 1px solid var(--line);
    border-radius: var(--radius-sm);
    font-size: 12px;
  }

  .diff-file-path {
    color: var(--ink);
    overflow-wrap: anywhere;
  }

  .diff-view {
    overflow: auto;
    max-height: 52vh;
    border: 1px solid var(--line);
    border-radius: var(--radius-sm);
    background: var(--code-bg);
    font-size: 12px;
    line-height: 1.5;
  }

  .diff-line {
    white-space: pre;
    padding: 0 12px;
    min-width: max-content;
    color: var(--ink-2);
  }

  .diff-line.add {
    background: rgba(22, 163, 74, 0.14);
    color: var(--accent-ink);
  }

  .diff-line.del {
    background: rgba(220, 38, 38, 0.13);
    color: var(--red-ink);
  }

  .diff-line.hunk {
    background: var(--info-soft);
    color: var(--info);
    padding-top: 2px;
    padding-bottom: 2px;
  }

  .diff-line.meta {
    background: var(--surface-2);
    color: var(--ink);
    font-weight: 600;
  }

  .diff-foot {
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
  }

  .diff-confirm-warn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12.5px;
    font-weight: 600;
    color: var(--amber-ink);
  }
</style>
