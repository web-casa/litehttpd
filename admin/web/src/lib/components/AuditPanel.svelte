<script lang="ts">
  import { appState } from '../state.svelte';
  import type { AuditFinding, AuditReport } from '../types';
  import Icon from './Icon.svelte';

  let {
    report,
    onSelectLine,
  }: {
    report: AuditReport;
    onSelectLine?: (line: number) => void;
  } = $props();

  let isZh = $derived(appState.locale === 'zh');
  let isOlsMode = $derived(report.mode === 'ols-config');

  let allFindings = $derived.by(() => {
    const rows: Array<{ file: string; finding: AuditFinding }> = [];
    for (const item of report.findings ?? []) {
      rows.push({ file: item.file || report.target || '', finding: item });
    }
    for (const f of report.files ?? []) {
      for (const item of f.findings ?? []) {
        rows.push({ file: item.file || f.path, finding: item });
      }
    }
    return rows;
  });

  let hasSummaryIssues = $derived(
    (report.summary.errors ?? 0) > 0 ||
      (report.summary.warnings ?? 0) > 0 ||
      (report.summary.uncertain ?? 0) > 0,
  );

  function shortFile(path: string): string {
    if (!path) return '';
    const parts = path.split('/');
    return parts[parts.length - 1] || path;
  }

  function formatLocation(file: string, line: number): string {
    if (isOlsMode && file) {
      return `${shortFile(file)}:${line || 0}`;
    }
    return `L${line || 0}`;
  }

  function evidenceText(f: AuditFinding): string {
    return f.evidence || f.raw || '';
  }

  function remediationText(f: AuditFinding): string {
    return f.remediation || f.suggestion || '';
  }

  function badgeTone(f: AuditFinding): string {
    const lvl = (f.severity || f.status || '').toLowerCase();
    if (lvl === 'error' || lvl === 'unsupported' || lvl === 'fail') return 'err';
    if (lvl === 'warning' || lvl === 'warn' || lvl === 'partial') return 'warn';
    if (lvl === 'uncertain') return 'info-tone';
    if (lvl === 'supported' || lvl === 'ok') return 'ok';
    return 'neutral';
  }

  function sevLabel(f: AuditFinding): string {
    return (f.severity || f.status || 'info').toUpperCase();
  }
</script>

<div class="audit-wrap">
  <div class="audit-summary">
    {#if isOlsMode}
      <span class="pg-badge neutral tabular">
        {appState.t.htaccess.summaryFilesScanned}: {report.summary.files_scanned}
      </span>
      <span class={['pg-badge tabular', (report.summary.errors ?? 0) > 0 ? 'err' : 'neutral']}>
        {appState.t.htaccess.summaryErrors}: {report.summary.errors ?? 0}
      </span>
      <span class={['pg-badge tabular', (report.summary.warnings ?? 0) > 0 ? 'warn' : 'neutral']}>
        {appState.t.htaccess.summaryWarnings}: {report.summary.warnings ?? 0}
      </span>
      <span class={['pg-badge tabular', (report.summary.uncertain ?? 0) > 0 ? 'info-tone' : 'neutral']}>
        {appState.t.htaccess.summaryUncertain}: {report.summary.uncertain ?? 0}
      </span>
      <span class="pg-badge neutral tabular">
        {appState.t.htaccess.summaryInfos}: {report.summary.infos ?? 0}
      </span>
    {:else}
      <span class="pg-badge ok tabular">
        {appState.t.htaccess.summarySupported}: {report.summary.supported}
      </span>
      <span class="pg-badge warn tabular">
        {appState.t.htaccess.summaryPartial}: {report.summary.partial}
      </span>
      <span class="pg-badge err tabular">
        {appState.t.htaccess.summaryUnsupported}: {report.summary.unsupported}
      </span>
      {#if (report.summary.errors ?? 0) > 0}
        <span class="pg-badge err tabular">
          {appState.t.htaccess.summaryErrors}: {report.summary.errors}
        </span>
      {/if}
      {#if (report.summary.warnings ?? 0) > 0}
        <span class="pg-badge warn tabular">
          {appState.t.htaccess.summaryWarnings}: {report.summary.warnings}
        </span>
      {/if}
      {#if (report.summary.uncertain ?? 0) > 0}
        <span class="pg-badge info-tone tabular">
          {appState.t.htaccess.summaryUncertain}: {report.summary.uncertain}
        </span>
      {/if}
      {#if (report.summary.infos ?? 0) > 0}
        <span class="pg-badge neutral tabular">
          {appState.t.htaccess.summaryInfos}: {report.summary.infos}
        </span>
      {/if}
    {/if}
    <span class="audit-version mono dim">v{report.version}</span>
  </div>

  {#if allFindings.length === 0 && !hasSummaryIssues}
    <div class="pg-alert ok">
      <Icon name="check" size={15} />
      <span>{appState.t.audit.noFindings}</span>
    </div>
  {:else if allFindings.length === 0}
    <div class="pg-alert warn">
      <Icon name="warn" size={15} />
      <span>{appState.t.audit.findingsInSummaryOnly}</span>
    </div>
  {:else}
    <div class="pg-surface audit-table-surface">
      <div class="pg-table-wrap">
        <table class="pg-table">
          <thead>
            <tr>
              <th>{isOlsMode ? appState.t.audit.colLocation : appState.t.audit.colLine}</th>
              <th>{appState.t.audit.colSeverity}</th>
              <th>{appState.t.audit.colRule}</th>
              {#if !isOlsMode}
                <th>{appState.t.audit.colDirective}</th>
              {/if}
              <th>{appState.t.audit.colMessage}</th>
            </tr>
          </thead>
          <tbody>
            {#each allFindings as row, idx (`${row.file}:${row.finding.line}:${row.finding.rule_id}:${idx}`)}
              <tr>
                <td class="mono tabular dim loc-cell" title={row.file || undefined}>
                  {#if onSelectLine && row.finding.line > 0}
                    <button
                      type="button"
                      class="line-jump mono tabular"
                      title={isZh ? '跳转到编辑器对应行' : 'Jump to line in editor'}
                      onclick={() => onSelectLine(row.finding.line)}
                    >
                      {formatLocation(row.file, row.finding.line)}
                    </button>
                  {:else}
                    {formatLocation(row.file, row.finding.line)}
                  {/if}
                </td>
                <td>
                  <span class={['pg-badge', badgeTone(row.finding)]}>{sevLabel(row.finding)}</span>
                </td>
                <td class="mono rule-cell">{row.finding.rule_id || '—'}</td>
                {#if !isOlsMode}
                  <td class="mono dir-cell">{row.finding.directive || '—'}</td>
                {/if}
                <td class="msg-cell">
                  <div class="msg-text">{row.finding.message}</div>
                  {#if evidenceText(row.finding)}
                    <div class="evidence mono">{appState.t.audit.evidence}: {evidenceText(row.finding)}</div>
                  {/if}
                  {#if remediationText(row.finding)}
                    <div class="suggestion">
                      {row.finding.remediation ? appState.t.audit.remediation : appState.t.audit.suggestion}: {remediationText(row.finding)}
                    </div>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </div>
  {/if}
</div>

<style>
  .audit-wrap {
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-width: 0;
  }

  .audit-summary {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .audit-version {
    margin-left: auto;
    font-size: 12px;
  }

  .audit-table-surface {
    padding: 4px 10px 6px;
  }

  .pg-badge.info-tone {
    background: var(--info-soft);
    color: var(--info);
  }

  .loc-cell {
    white-space: nowrap;
  }

  .line-jump {
    display: inline-flex;
    align-items: center;
    padding: 2px 7px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--line-strong);
    background: var(--bg);
    color: var(--accent-ink);
    font-size: 12px;
    font-weight: 600;
    transition: background-color 120ms ease, border-color 120ms ease, color 120ms ease;
  }

  :root[data-theme='dark'] .line-jump {
    color: var(--accent);
  }

  .line-jump:hover {
    background: var(--accent-soft);
    border-color: var(--accent);
  }

  .rule-cell {
    font-size: 12px;
    color: var(--ink-2);
    white-space: nowrap;
  }

  .dir-cell {
    font-size: 12.5px;
    color: var(--ink);
    white-space: nowrap;
  }

  .msg-cell {
    min-width: 220px;
    overflow-wrap: anywhere;
  }

  .msg-text {
    color: var(--ink);
    font-size: 13px;
    line-height: 1.45;
  }

  .evidence {
    display: inline-block;
    max-width: 100%;
    margin-top: 5px;
    padding: 2px 7px;
    border-radius: 5px;
    background: var(--code-bg);
    color: var(--ink-2);
    font-size: 12px;
    overflow-wrap: anywhere;
  }

  .suggestion {
    margin-top: 4px;
    font-size: 12.5px;
    line-height: 1.45;
    color: var(--accent-ink);
  }

  :root[data-theme='dark'] .suggestion {
    color: var(--accent);
  }
</style>
