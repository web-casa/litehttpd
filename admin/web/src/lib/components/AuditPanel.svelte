<script lang="ts">
  import { appState } from '../state.svelte';
  import type { AuditFinding, AuditReport } from '../types';
  import Icon from './Icon.svelte';

  let { report }: { report: AuditReport } = $props();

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

  function badgeClass(f: AuditFinding): string {
    const lvl = (f.severity || f.status || '').toLowerCase();
    if (lvl === 'error' || lvl === 'unsupported' || lvl === 'fail') return 'badge-err';
    if (lvl === 'warning' || lvl === 'warn' || lvl === 'partial') return 'badge-warn';
    if (lvl === 'uncertain') return 'badge-info';
    if (lvl === 'supported' || lvl === 'ok') return 'badge-ok';
    return 'badge-neutral';
  }

  function sevLabel(f: AuditFinding): string {
    return (f.severity || f.status || 'info').toUpperCase();
  }
</script>

<div class="audit-wrap">
  <div class="row" style="margin-bottom:10px">
    {#if isOlsMode}
      <span class="badge badge-neutral tabular">{appState.t.htaccess.summaryFilesScanned}: {report.summary.files_scanned}</span>
      <span class={['badge tabular', (report.summary.errors ?? 0) > 0 ? 'badge-err' : 'badge-neutral']}>
        {appState.t.htaccess.summaryErrors}: {report.summary.errors ?? 0}
      </span>
      <span class={['badge tabular', (report.summary.warnings ?? 0) > 0 ? 'badge-warn' : 'badge-neutral']}>
        {appState.t.htaccess.summaryWarnings}: {report.summary.warnings ?? 0}
      </span>
      <span class={['badge tabular', (report.summary.uncertain ?? 0) > 0 ? 'badge-info' : 'badge-neutral']}>
        {appState.t.htaccess.summaryUncertain}: {report.summary.uncertain ?? 0}
      </span>
      <span class="badge badge-neutral tabular">{appState.t.htaccess.summaryInfos}: {report.summary.infos ?? 0}</span>
    {:else}
      <span class="badge badge-ok tabular">{appState.t.htaccess.summarySupported}: {report.summary.supported}</span>
      <span class="badge badge-warn tabular">{appState.t.htaccess.summaryPartial}: {report.summary.partial}</span>
      <span class="badge badge-err tabular">{appState.t.htaccess.summaryUnsupported}: {report.summary.unsupported}</span>
      {#if (report.summary.errors ?? 0) > 0}
        <span class="badge badge-err tabular">{appState.t.htaccess.summaryErrors}: {report.summary.errors}</span>
      {/if}
      {#if (report.summary.warnings ?? 0) > 0}
        <span class="badge badge-warn tabular">{appState.t.htaccess.summaryWarnings}: {report.summary.warnings}</span>
      {/if}
      {#if (report.summary.uncertain ?? 0) > 0}
        <span class="badge badge-info tabular">{appState.t.htaccess.summaryUncertain}: {report.summary.uncertain}</span>
      {/if}
      {#if (report.summary.infos ?? 0) > 0}
        <span class="badge badge-neutral tabular">{appState.t.htaccess.summaryInfos}: {report.summary.infos}</span>
      {/if}
    {/if}
    <span class="dim mono" style="font-size:11.5px;margin-left:auto">v{report.version}</span>
  </div>

  {#if allFindings.length === 0 && !hasSummaryIssues}
    <div class="alert alert-ok">
      <Icon name="check" size={14} />
      <span>{appState.t.audit.noFindings}</span>
    </div>
  {:else if allFindings.length === 0}
    <div class="alert alert-warn">
      <Icon name="alert" size={14} />
      <span>{appState.t.audit.findingsInSummaryOnly}</span>
    </div>
  {:else}
    <div class="table-wrap panel">
      <table class="table">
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
              <td class="mono tabular dim" title={row.file || undefined}>{formatLocation(row.file, row.finding.line)}</td>
              <td><span class={['badge', badgeClass(row.finding)]}>{sevLabel(row.finding)}</span></td>
              <td class="mono" style="font-size:11.5px">{row.finding.rule_id || '—'}</td>
              {#if !isOlsMode}
                <td class="mono" style="font-size:12px">{row.finding.directive || '—'}</td>
              {/if}
              <td>
                <div style="color:var(--text-primary)">{row.finding.message}</div>
                {#if evidenceText(row.finding)}
                  <div class="mono dim evidence">{appState.t.audit.evidence}: {evidenceText(row.finding)}</div>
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
  {/if}
</div>

<style>
  .audit-wrap {
    min-width: 0;
  }

  .evidence {
    font-size: 11.5px;
    margin-top: 3px;
    padding: 2px 6px;
    border-radius: 3px;
    background: var(--bg-code);
    display: inline-block;
    max-width: 100%;
    overflow-wrap: anywhere;
  }

  .suggestion {
    font-size: 11.5px;
    color: var(--accent);
    margin-top: 3px;
  }
</style>
