<script lang="ts">
  import { appState } from '../state.svelte';
  import type { TLSAuditReport, TLSProbeEndpoint } from '../types';
  import Icon from './Icon.svelte';

  let {
    report,
    onClose,
  }: {
    report: TLSAuditReport;
    onClose?: () => void;
  } = $props();

  let isZh = $derived(appState.locale === 'zh');
  let t = $derived(appState.t.tlsAudit);

  function statusTone(status: TLSAuditReport['status']): string {
    if (status === 'ok') return 'ok';
    if (status === 'warn') return 'warn';
    return 'err';
  }

  function statusLabel(status: TLSAuditReport['status']): string {
    if (status === 'ok') return t.statusOk;
    if (status === 'warn') return t.statusWarn;
    return t.statusError;
  }

  function shortHash(sha?: string): string {
    if (!sha) return '—';
    const clean = sha.trim();
    return clean.length > 16 ? `${clean.slice(0, 16)}…` : clean;
  }

  function pqcBadge(ep: TLSProbeEndpoint): { tone: string; label: string } {
    if (ep.pqc_negotiated) {
      return {
        tone: 'accent',
        label: ep.curve_name ? `PQC ${ep.curve_name}` : t.pqcNegotiated,
      };
    }
    if (ep.pqc_support === 'supported') {
      return {
        tone: 'accent',
        label: ep.curve_name ? `PQC ${ep.curve_name}` : t.pqcSupported,
      };
    }
    if (ep.pqc_support === 'unsupported') {
      return { tone: 'neutral', label: t.pqcUnsupported };
    }
    return { tone: 'neutral', label: t.pqcUnknown };
  }

  function daysTone(days: number): string {
    if (days <= 0) return 'err';
    if (days <= 30) return 'warn';
    return 'ok';
  }

  function ocspBadge(ep: TLSProbeEndpoint): { tone: string; label: string } | null {
    const ocsp = ep.ocsp;
    if (!ocsp) return null;
    const src =
      ocsp.source === 'stapled'
        ? t.ocspStapled
        : ocsp.source === 'online'
          ? t.ocspOnline
          : '';
    const suffix = src ? ` · ${src}` : '';
    if (ocsp.status === 'good') return { tone: 'ok', label: `${t.ocspGood}${suffix}` };
    if (ocsp.status === 'revoked') return { tone: 'err', label: `${t.ocspRevoked}${suffix}` };
    if (ocsp.status === 'not_applicable') return { tone: 'neutral', label: t.ocspNotApplicable };
    return { tone: 'warn', label: `${t.ocspUnknown}${suffix}` };
  }
  let localOcsp = $derived(ocspBadge(report.local));
  let publicOcsp = $derived(ocspBadge(report.public));
</script>

<div class="tls-audit-panel pg-surface bordered">
  <div class="pg-section-head">
    <div class="audit-title-row">
      <Icon name="shield" size={15} />
      <strong class="audit-heading">{t.title}</strong>
      <span class="pg-badge neutral mono">{report.domain}</span>
      {#if report.sni && report.sni !== report.domain}
        <span class="pg-badge neutral mono">{t.sniLabel}: {report.sni}</span>
      {/if}
      <span class={['pg-badge', statusTone(report.status)]}>{statusLabel(report.status)}</span>
      {#if report.disk_local_match !== undefined}
        <span class={['pg-badge mono', report.disk_local_match ? 'ok' : 'warn']}>
          {report.disk_local_match ? t.diskLocalMatch : t.diskLocalMismatch}
        </span>
      {/if}
      {#if report.local_public_match !== undefined}
        <span class={['pg-badge mono', report.local_public_match ? 'ok' : 'warn']}>
          {report.local_public_match ? t.localPublicMatch : t.localPublicMismatch}
        </span>
      {/if}
    </div>
    {#if onClose}
      <button type="button" class="pg-btn ghost sm" onclick={onClose}>
        <Icon name="x" size={13} />
        <span>{t.closeBtn}</span>
      </button>
    {/if}
  </div>

  <div class={['pg-alert', statusTone(report.status)]}>
    <Icon
      name={report.status === 'ok' ? 'check' : report.status === 'warn' ? 'warn' : 'error'}
      size={15}
    />
    <span>{isZh ? report.diagnosis_zh : report.diagnosis_en}</span>
  </div>

  <div class="audit-grid">
    <!-- Column 1: Disk PEM -->
    <div class="audit-col">
      <div class="audit-col-head">
        <span class="audit-col-title">
          <Icon name="file" size={13} />
          {t.colDisk}
        </span>
        {#if report.disk}
          <span class={['pg-badge mono tabular', daysTone(report.disk.days_left)]}>
            {report.disk.days_left}d
          </span>
        {/if}
      </div>

      {#if report.disk_error}
        <div class="audit-err mono">{report.disk_error}</div>
      {:else if !report.disk}
        <div class="dim audit-empty">{t.diskMissing}</div>
      {:else}
        <dl class="audit-dl">
          <div class="audit-kv">
            <dt>{t.issuer}</dt>
            <dd>{report.disk.issuer || '—'}</dd>
          </div>
          <div class="audit-kv">
            <dt>{t.sha256}</dt>
            <dd class="mono" title={report.disk.sha256}>{shortHash(report.disk.sha256)}</dd>
          </div>
          <div class="audit-kv">
            <dt>{t.daysLeft}</dt>
            <dd class="mono tabular">{report.disk.days_left}</dd>
          </div>
          <div class="audit-kv">
            <dt>{t.serialLabel}</dt>
            <dd class="mono" style="overflow-wrap:anywhere">{report.disk.serial || '—'}</dd>
          </div>
          <div class="audit-kv">
            <dt>{t.sans}</dt>
            <dd class="mono san-list">
              {#if report.disk.sans?.length}
                {report.disk.sans.join(', ')}
              {:else}
                —
              {/if}
            </dd>
          </div>
        </dl>
        {#if report.disk.self_signed}
          <div class="audit-badges">
            <span class="pg-badge warn">{t.selfSigned}</span>
          </div>
        {/if}
      {/if}
    </div>

    <!-- Column 2: Local OLS -->
    <div class="audit-col">
      <div class="audit-col-head">
        <span class="audit-col-title">
          <Icon name="server" size={13} />
          {t.colLocal}
        </span>
        {#if report.local.checked}
          <span class={['pg-badge mono', pqcBadge(report.local).tone]}>
            {pqcBadge(report.local).label}
          </span>
        {/if}
      </div>

      {#if !report.local.checked}
        <div class="dim audit-empty">{t.notChecked}</div>
      {:else}
        <div class="audit-badges">
          <span class={['pg-badge', report.local.handshake_ok ? 'ok' : 'err']}>
            {report.local.handshake_ok ? t.handshakeOk : t.handshakeFail}
          </span>
          {#if report.local.handshake_ok}
            <span class={['pg-badge', report.local.chain_trusted ? 'ok' : 'warn']}>
              {report.local.chain_trusted ? t.chainTrusted : t.chainUntrusted}
            </span>
          {/if}
          {#if report.disk_local_match !== undefined}
            <span class={['pg-badge mono', report.disk_local_match ? 'ok' : 'warn']}>
              {report.disk_local_match ? t.diskLocalMatch : t.diskLocalMismatch}
            </span>
          {/if}
          {#if report.local.expired}
            <span class="pg-badge err">{t.expired}</span>
          {/if}
          {#if report.local.self_signed}
            <span class="pg-badge warn">{t.selfSigned}</span>
          {/if}
          {#if report.local.handshake_ok && !report.local.hostname_ok}
            <span class="pg-badge warn">{t.hostnameMismatch}</span>
          {/if}
          {#if localOcsp}
            <span class={['pg-badge mono', localOcsp.tone]} title={report.local.ocsp?.error || report.local.ocsp?.responder || ''}>
              {localOcsp.label}
            </span>
          {/if}
        </div>
        {#if report.local.ocsp?.status === 'revoked' && report.local.ocsp?.reason}
          <div class="audit-err mono">{t.ocspReason}: {report.local.ocsp.reason}</div>
        {/if}

        {#if report.local.error}
          <div class="audit-err mono">{report.local.error}</div>
        {/if}
        {#if report.local.verify_error}
          <div class="audit-err mono">{t.verifyError}: {report.local.verify_error}</div>
        {/if}

        <dl class="audit-dl">
          <div class="audit-kv">
            <dt>{t.tlsVersion}</dt>
            <dd class="mono">{report.local.tls_version || '—'}</dd>
          </div>
          <div class="audit-kv">
            <dt>{t.alpn}</dt>
            <dd class="mono">{report.local.alpn || '—'}</dd>
          </div>
          <div class="audit-kv">
            <dt>{t.curve}</dt>
            <dd class="mono">{report.local.curve_name || '—'}</dd>
          </div>
          <div class="audit-kv">
            <dt>{t.sha256}</dt>
            <dd class="mono" title={report.local.cert?.sha256}>
              {shortHash(report.local.cert?.sha256)}
            </dd>
          </div>
          <div class="audit-kv">
            <dt>{t.dialMs}</dt>
            <dd class="mono tabular">{report.local.dial_ms}ms</dd>
          </div>
        </dl>
      {/if}
    </div>

    <!-- Column 3: Public DNS -->
    <div class="audit-col">
      <div class="audit-col-head">
        <span class="audit-col-title">
          <Icon name="globe" size={13} />
          {t.colPublic}
        </span>
        {#if report.public.checked}
          <span class={['pg-badge', report.public.reachable ? 'ok' : 'err']}>
            {report.public.reachable ? t.reachable : t.unreachable}
          </span>
        {/if}
      </div>

      {#if !report.public.checked}
        <div class="dim audit-empty">{t.notChecked}</div>
      {:else}
        <div class="audit-badges">
          {#if report.public.reachable}
            <span class={['pg-badge', report.public.chain_trusted ? 'ok' : 'warn']}>
              {report.public.chain_trusted ? t.chainTrusted : t.chainUntrusted}
            </span>
          {/if}
          {#if report.local_public_match !== undefined}
            <span class={['pg-badge', report.local_public_match ? 'ok' : 'warn']}>
              {report.local_public_match ? t.directIndicator : t.edgeIndicator}
            </span>
          {/if}
          {#if report.public.pqc_negotiated || report.public.pqc_support === 'supported'}
            <span class={['pg-badge mono', pqcBadge(report.public).tone]}>
              {pqcBadge(report.public).label}
            </span>
          {/if}
          {#if report.public.expired}
            <span class="pg-badge err">{t.expired}</span>
          {/if}
          {#if report.public.self_signed}
            <span class="pg-badge warn">{t.selfSigned}</span>
          {/if}
          {#if publicOcsp}
            <span class={['pg-badge mono', publicOcsp.tone]} title={report.public.ocsp?.error || report.public.ocsp?.responder || ''}>
              {publicOcsp.label}
            </span>
          {/if}
        </div>
        {#if report.public.ocsp?.status === 'revoked' && report.public.ocsp?.reason}
          <div class="audit-err mono">{t.ocspReason}: {report.public.ocsp.reason}</div>
        {/if}

        {#if report.public.error}
          <div class="audit-err mono">{report.public.error}</div>
        {/if}
        {#if report.public.verify_error}
          <div class="audit-err mono">{t.verifyError}: {report.public.verify_error}</div>
        {/if}

        <dl class="audit-dl">
          <div class="audit-kv">
            <dt>{t.issuer}</dt>
            <dd>{report.public.cert?.issuer || '—'}</dd>
          </div>
          <div class="audit-kv">
            <dt>{t.tlsVersion}</dt>
            <dd class="mono">{report.public.tls_version || '—'}</dd>
          </div>
          <div class="audit-kv">
            <dt>{t.hsts}</dt>
            <dd class="mono" style="overflow-wrap:anywhere">{report.public.hsts || '—'}</dd>
          </div>
          <div class="audit-kv">
            <dt>{t.sha256}</dt>
            <dd class="mono" title={report.public.cert?.sha256}>
              {shortHash(report.public.cert?.sha256)}
            </dd>
          </div>
          <div class="audit-kv">
            <dt>{t.dialMs}</dt>
            <dd class="mono tabular">{report.public.dial_ms}ms</dd>
          </div>
        </dl>
      {/if}
    </div>
  </div>

  <div class="verify-note">
    <Icon name="info" size={13} />
    <span>{isZh ? report.verify_note_zh : report.verify_note_en}</span>
  </div>
</div>

<style>
  .tls-audit-panel {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .audit-title-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .audit-heading {
    font-size: 14px;
    font-weight: 620;
    color: var(--ink);
  }

  .audit-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 10px;
  }

  @media (max-width: 980px) {
    .audit-grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  .audit-col {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 12px 13px;
    border: 1px solid var(--line);
    border-radius: var(--radius-md);
    background: var(--surface);
    min-width: 0;
  }

  .audit-col-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    padding-bottom: 6px;
    border-bottom: 1px solid var(--line);
  }

  .audit-col-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12.5px;
    font-weight: 620;
    color: var(--ink);
  }

  .audit-badges {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }

  .audit-dl {
    margin: 0;
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .audit-kv {
    display: grid;
    grid-template-columns: 84px minmax(0, 1fr);
    gap: 8px;
    font-size: 12px;
    line-height: 1.4;
  }

  .audit-kv dt {
    color: var(--ink-3);
  }

  .audit-kv dd {
    margin: 0;
    color: var(--ink);
    overflow-wrap: anywhere;
  }

  .san-list {
    font-size: 11.5px;
    color: var(--ink-2);
  }

  .audit-err {
    font-size: 11.5px;
    color: var(--red);
    overflow-wrap: anywhere;
    line-height: 1.4;
  }

  .audit-empty {
    font-size: 12.5px;
  }

  .verify-note {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--info-soft);
    color: var(--info);
    font-size: 12px;
    line-height: 1.45;
  }
</style>
