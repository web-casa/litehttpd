<script lang="ts">
  import { api, ApiError } from '../api';
  import { fmtDuration, fmtEpochSec, fmtNum } from '../format';
  import { appState } from '../state.svelte';
  import type { ApplyResult, DefenseConfig, FirewalldStatus, PolicyStatusInfo } from '../types';
  import Icon from './Icon.svelte';

  let loading = $state(true);
  let saving = $state(false);
  let etag = $state('');
  let warning = $state('');
  let policyStatus = $state.raw<PolicyStatusInfo | null>(null);
  let applyResult = $state.raw<ApplyResult | null>(null);
  let defenseError = $state('');

  let defense = $state<DefenseConfig>({
    enabled: '1',
    stat_cache_ttl_ms: '',
    bot_challenge: '',
    altcha: '',
    rate_limit: '',
    ai_policy: '',
    verified_bot: '',
    policy_sign_mode: '',
    extra_params: {},
  });

  // firewalld state
  let fwdStatus = $state.raw<FirewalldStatus | null>(null);
  let fwdError = $state('');
  let fwdLoading = $state(false);
  let banIp = $state('');
  let banTtl = $state('3600');
  let banSource = $state<'manual' | 'bot-challenge' | 'brute-force' | 'rate-limit'>('manual');
  let banning = $state(false);
  let unbanningIp = $state('');

  let extraEntries = $derived(Object.entries(defense.extra_params ?? {}));

  async function loadDefense() {
    loading = true;
    defenseError = '';
    try {
      const res = await api.defenseGet();
      etag = res.etag ?? '';
      warning = res.warning ?? '';
      policyStatus = res.policy_status;
      defense = {
        enabled: res.defense.enabled ?? '0',
        stat_cache_ttl_ms: res.defense.stat_cache_ttl_ms ?? '',
        bot_challenge: res.defense.bot_challenge ?? '',
        altcha: res.defense.altcha ?? '',
        rate_limit: res.defense.rate_limit ?? '',
        ai_policy: res.defense.ai_policy ?? '',
        verified_bot: res.defense.verified_bot ?? '',
        policy_sign_mode: res.defense.policy_sign_mode ?? '',
        extra_params: res.defense.extra_params ?? {},
      };
      if (res.policy_status.shm_available) {
        appState.updateEpoch(res.policy_status.policy_epoch, true);
      }
    } catch (err) {
      defenseError = err instanceof ApiError ? err.message : String(err);
    } finally {
      loading = false;
    }
  }

  async function loadFirewalld() {
    fwdLoading = true;
    fwdError = '';
    try {
      fwdStatus = await api.firewalldBans();
    } catch (err) {
      fwdStatus = null;
      fwdError = err instanceof ApiError ? err.message : String(err);
    } finally {
      fwdLoading = false;
    }
  }

  $effect(() => {
    void loadDefense();
    void loadFirewalld();
  });

  async function saveDefense(e: SubmitEvent) {
    e.preventDefault();
    saving = true;
    defenseError = '';
    applyResult = null;
    try {
      const res = await api.defensePut(etag, {
        enabled: defense.enabled,
        stat_cache_ttl_ms: defense.stat_cache_ttl_ms.trim(),
        bot_challenge: defense.bot_challenge.trim(),
        altcha: defense.altcha.trim(),
        rate_limit: defense.rate_limit.trim(),
        ai_policy: defense.ai_policy.trim(),
        verified_bot: defense.verified_bot.trim(),
        policy_sign_mode: defense.policy_sign_mode.trim(),
      });
      etag = res.etag || etag;
      applyResult = res;
      if (res.epoch_bumped) {
        appState.updateEpoch(res.policy_epoch, true);
      }
      appState.toast('ok', appState.t.defense.savedDefense);
    } catch (err) {
      if (err instanceof ApiError) {
        defenseError = err.status === 409 ? appState.t.common.conflictHint : err.message;
        const p = err.payload as { result?: ApplyResult } | null;
        if (p?.result) applyResult = p.result;
      } else {
        defenseError = String(err);
      }
      appState.toast('err', defenseError);
    } finally {
      saving = false;
    }
  }

  async function handleBan(e: SubmitEvent) {
    e.preventDefault();
    const target = banIp.trim();
    if (!target) return;
    const ttlNum = Math.max(0, Number.parseInt(String(banTtl), 10) || 0);
    banning = true;
    try {
      const res = await api.firewalldBan(target, ttlNum, banSource);
      appState.toast('ok', `${appState.t.defense.banOk}: ${res.ip}`);
      banIp = '';
      await loadFirewalld();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      banning = false;
    }
  }

  async function handleUnban(ip: string) {
    unbanningIp = ip;
    try {
      const res = await api.firewalldUnban(ip);
      appState.toast('ok', `${appState.t.defense.unbanOk}: ${res.ip}`);
      await loadFirewalld();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      unbanningIp = '';
    }
  }
</script>

<div class="stack">
  <div class="row-between">
    <div>
      <h2 class="view-heading">{appState.t.defense.title}</h2>
      <p class="panel-sub">{appState.t.defense.subtitle}</p>
    </div>
    <div class="row">
      {#if policyStatus}
        <span class={['badge', policyStatus.binary_installed ? 'badge-ok' : 'badge-neutral']}>
          {appState.t.defense.policyBinary}: {policyStatus.binary_installed ? appState.t.defense.installed : appState.t.defense.notInstalled}
        </span>
      {/if}
      <button
        type="button"
        class="btn btn-sm"
        onclick={() => {
          void loadDefense();
          void loadFirewalld();
        }}
      >
        <Icon name="refresh" size={13} />
        {appState.t.common.refresh}
      </button>
    </div>
  </div>

  <!-- Module Defense Params -->
  <section class="panel">
    <div class="panel-head">
      <div>
        <h3 class="panel-title">
          <Icon name="shield" size={15} />
          {appState.t.defense.moduleCard}
        </h3>
        <p class="panel-sub">{appState.t.defense.rawHint}</p>
      </div>
      {#if etag}
        <span class="badge badge-neutral mono" style="font-size:11px">ETag: {etag.slice(0, 10)}</span>
      {/if}
    </div>

    <div class="panel-body">
      {#if warning}
        <div class="alert alert-warn" style="margin-bottom:12px">
          <Icon name="alert" size={15} />
          <span>{warning}</span>
        </div>
      {/if}
      {#if defenseError}
        <div class="alert alert-err" style="margin-bottom:12px">
          <Icon name="alert" size={15} />
          <span>{defenseError}</span>
        </div>
      {/if}

      {#if loading}
        <div class="dim">{appState.t.common.loading}</div>
      {:else}
        <form class="stack" onsubmit={saveDefense}>
          <div class="grid-4">
            <div class="field">
              <label for="def-enabled">{appState.t.defense.moduleEnabled}</label>
              <select id="def-enabled" class="select" bind:value={defense.enabled}>
                <option value="1">1 ({appState.t.common.enabled})</option>
                <option value="0">0 ({appState.t.common.disabled})</option>
              </select>
            </div>

            <div class="field">
              <label for="def-bc">{appState.t.defense.botChallenge}</label>
              <select id="def-bc" class="select" bind:value={defense.bot_challenge}>
                <option value="">(unset)</option>
                <option value="off">off</option>
                <option value="auto">auto</option>
                <option value="on">on</option>
                <option value="strict">strict</option>
              </select>
            </div>

            <div class="field">
              <label for="def-altcha">{appState.t.defense.altcha}</label>
              <select id="def-altcha" class="select" bind:value={defense.altcha}>
                <option value="">(unset)</option>
                <option value="off">off</option>
                <option value="on">on</option>
                <option value="auto">auto</option>
              </select>
            </div>

            <div class="field">
              <label for="def-rl">{appState.t.defense.rateLimit}</label>
              <select id="def-rl" class="select" bind:value={defense.rate_limit}>
                <option value="">(unset)</option>
                <option value="off">off</option>
                <option value="on">on</option>
                <option value="auto">auto</option>
              </select>
            </div>

            <div class="field">
              <label for="def-ai">{appState.t.defense.aiPolicy}</label>
              <select id="def-ai" class="select" bind:value={defense.ai_policy}>
                <option value="">(unset)</option>
                <option value="off">off</option>
                <option value="on">on</option>
                <option value="warn">warn</option>
                <option value="enforce">enforce</option>
              </select>
            </div>

            <div class="field">
              <label for="def-vb">{appState.t.defense.verifiedBot}</label>
              <select id="def-vb" class="select" bind:value={defense.verified_bot}>
                <option value="">(unset)</option>
                <option value="off">off</option>
                <option value="on">on</option>
                <option value="strict">strict</option>
              </select>
            </div>

            <div class="field">
              <label for="def-sign">{appState.t.defense.policySignMode}</label>
              <select id="def-sign" class="select" bind:value={defense.policy_sign_mode}>
                <option value="">(unset)</option>
                <option value="off">off</option>
                <option value="warn">warn</option>
                <option value="shadow">shadow</option>
                <option value="enforce">enforce</option>
              </select>
            </div>

            <div class="field">
              <label for="def-ttl">{appState.t.defense.statCacheTTL}</label>
              <input
                id="def-ttl"
                class="input mono tabular"
                type="text"
                inputmode="numeric"
                placeholder="e.g. 2000"
                bind:value={defense.stat_cache_ttl_ms}
              />
            </div>
          </div>

          {#if extraEntries.length > 0}
            <div class="extra-box">
              <div class="field-label" style="margin-bottom:6px">{appState.t.defense.extraParams}</div>
              <div class="row" style="gap:6px">
                {#each extraEntries as [k, v] (k)}
                  <span class="badge badge-neutral mono">{k}={v}</span>
                {/each}
              </div>
            </div>
          {/if}

          {#if applyResult}
            <div class={['alert', applyResult.rolled_back ? 'alert-err' : 'alert-ok']}>
              <Icon name={applyResult.rolled_back ? 'alert' : 'check'} size={15} />
              <div class="mono" style="font-size:12px">
                <strong>{applyResult.rolled_back ? appState.t.defense.rolledBack : appState.t.defense.appliedOk}</strong>
                {#if applyResult.snapshot_id} · {appState.t.defense.snapshotId}: {applyResult.snapshot_id}{/if}
                {#if applyResult.epoch_bumped} · Epoch: {applyResult.policy_epoch}{/if}
              </div>
            </div>
          {/if}

          <div class="row" style="justify-content:flex-end">
            <button type="submit" class="btn btn-primary" disabled={saving || !etag}>
              <Icon name="check" size={14} />
              {saving ? appState.t.common.saving : appState.t.defense.saveModule}
            </button>
          </div>
        </form>
      {/if}
    </div>
  </section>

  <!-- Firewalld Panel -->
  <section class="panel">
    <div class="panel-head">
      <h3 class="panel-title">
        <Icon name="zap" size={15} />
        {appState.t.defense.fwdTitle}
      </h3>
      <div class="row">
        {#if fwdStatus}
          <span class="badge badge-ok"><span class="dot"></span>{appState.t.defense.fwdOnline}</span>
          <span class="badge badge-neutral mono">{appState.t.defense.fwdBackend}: {fwdStatus.backend}</span>
          <span class="badge badge-neutral mono tabular">{appState.t.defense.fwdUptime}: {fmtDuration(fwdStatus.uptime_secs)}</span>
        {:else if !fwdLoading}
          <span class="badge badge-warn"><span class="dot"></span>{appState.t.defense.fwdOffline}</span>
        {/if}
      </div>
    </div>

    <div class="panel-body stack">
      {#if fwdError}
        <div class="alert alert-warn">
          <Icon name="alert" size={15} />
          <span class="mono" style="font-size:12px">{fwdError}</span>
        </div>
      {/if}

      {#if fwdStatus}
        <div class="grid-4">
          <div class="mini-stat">
            <span class="dim">{appState.t.defense.fwdActiveIps}</span>
            <strong class="mono tabular">{fmtNum(fwdStatus.active_count)}</strong>
          </div>
          <div class="mini-stat">
            <span class="dim">{appState.t.defense.fwdActiveCidrs}</span>
            <strong class="mono tabular">{fmtNum(fwdStatus.active_cidr_count)}</strong>
          </div>
          <div class="mini-stat">
            <span class="dim">bot-challenge / rate-limit</span>
            <strong class="mono tabular">
              {fmtNum(fwdStatus.totals['bot-challenge'])} / {fmtNum(fwdStatus.totals['rate-limit'])}
            </strong>
          </div>
          <div class="mini-stat">
            <span class="dim">brute-force / manual</span>
            <strong class="mono tabular">
              {fmtNum(fwdStatus.totals['brute-force'])} / {fmtNum(fwdStatus.totals.manual)}
            </strong>
          </div>
        </div>
      {/if}

      <!-- Manual Ban Form (firewalld protocol: ip, ttl, source) -->
      <form class="ban-form" onsubmit={handleBan}>
        <div class="field" style="flex:2;min-width:190px">
          <label for="ban-ip">{appState.t.defense.banIp}</label>
          <input
            id="ban-ip"
            class="input mono"
            type="text"
            bind:value={banIp}
            placeholder={appState.t.defense.banIpPlaceholder}
            required
          />
        </div>

        <div class="field" style="flex:1;min-width:130px">
          <label for="ban-ttl">{appState.t.defense.banTtl}</label>
          <input id="ban-ttl" class="input mono tabular" type="number" min="0" bind:value={banTtl} />
        </div>

        <div class="field" style="flex:1;min-width:140px">
          <label for="ban-source">{appState.t.defense.banSource}</label>
          <select id="ban-source" class="select mono" bind:value={banSource}>
            <option value="manual">manual</option>
            <option value="bot-challenge">bot-challenge</option>
            <option value="brute-force">brute-force</option>
            <option value="rate-limit">rate-limit</option>
          </select>
        </div>

        <button type="submit" class="btn btn-danger" style="height:34px;align-self:flex-end" disabled={banning || !banIp.trim()}>
          <Icon name="lock" size={14} />
          {appState.t.defense.banSubmit}
        </button>
      </form>

      <div class="row" style="gap:6px;margin-top:-8px">
        <button type="button" class={['ttl-pill', { active: String(banTtl) === '3600' }]} onclick={() => (banTtl = '3600')}>{appState.t.defense.banPreset1h}</button>
        <button type="button" class={['ttl-pill', { active: String(banTtl) === '86400' }]} onclick={() => (banTtl = '86400')}>{appState.t.defense.banPreset24h}</button>
        <button type="button" class={['ttl-pill', { active: String(banTtl) === '604800' }]} onclick={() => (banTtl = '604800')}>{appState.t.defense.banPreset7d}</button>
        <button type="button" class={['ttl-pill', { active: String(banTtl) === '0' }]} onclick={() => (banTtl = '0')}>{appState.t.defense.banPresetPerm}</button>
      </div>

      <!-- Ban Table -->
      <div class="table-wrap panel">
        <table class="table">
          <thead>
            <tr>
              <th>{appState.t.defense.colIp}</th>
              <th>{appState.t.defense.colSource}</th>
              <th>{appState.t.defense.colBlockedAt}</th>
              <th>{appState.t.defense.colRemaining}</th>
              <th>{appState.t.common.actions}</th>
            </tr>
          </thead>
          <tbody>
            {#if !fwdStatus?.entries || fwdStatus.entries.length === 0}
              <tr>
                <td colspan="5" class="dim" style="text-align:center;padding:18px">{appState.t.defense.emptyBans}</td>
              </tr>
            {:else}
              {#each fwdStatus.entries as entry (entry.ip)}
                <tr>
                  <td class="mono">{entry.ip}</td>
                  <td><span class="badge badge-neutral mono">{entry.source}</span></td>
                  <td class="mono tabular dim">{fmtEpochSec(entry.blocked_at)}</td>
                  <td class="mono tabular">
                    {#if entry.ttl === null || entry.remaining_secs === null}
                      <span class="badge badge-err">{appState.t.defense.permanent}</span>
                    {:else}
                      {fmtDuration(entry.remaining_secs)}
                    {/if}
                  </td>
                  <td>
                    <button
                      type="button"
                      class="btn btn-sm"
                      disabled={unbanningIp === entry.ip}
                      onclick={() => void handleUnban(entry.ip)}
                    >
                      {appState.t.defense.unban}
                    </button>
                  </td>
                </tr>
              {/each}
            {/if}
          </tbody>
        </table>
      </div>
    </div>
  </section>
</div>

<style>
  .view-heading {
    margin: 0;
    font-size: 17px;
    font-weight: 650;
  }

  .extra-box {
    padding: 10px 12px;
    background: var(--bg-code);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }

  .mini-stat {
    padding: 10px 12px;
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    display: flex;
    flex-direction: column;
    gap: 3px;
    font-size: 12px;
  }

  .mini-stat strong {
    font-size: 17px;
  }

  .ban-form {
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    padding: 12px;
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }

  .ttl-pill {
    display: inline-flex;
    align-items: center;
    padding: 2px 8px;
    border-radius: 999px;
    border: 1px solid var(--border);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: 11.5px;
    font-weight: 500;
    line-height: 1.5;
    transition: background-color 0.12s ease, border-color 0.12s ease, color 0.12s ease;
  }

  .ttl-pill:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .ttl-pill.active {
    background: var(--accent-soft);
    border-color: var(--accent);
    color: var(--accent);
    font-weight: 600;
  }
</style>
