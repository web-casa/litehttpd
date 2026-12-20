<script lang="ts">
  import { api, ApiError } from '../api';
  import { fmtDuration, fmtEpochSec, fmtNum, shortHash } from '../format';
  import { appState } from '../state.svelte';
  import type {
    AccessList,
    AccessListCreatedAPIKey,
    AccessListIPMode,
    AccessListPreset,
    ApplyResult,
    CreatedEdgeAPIKey,
    DefenseConfig,
    DefenseSiteSaveResponse,
    EdgeAuthMode,
    EdgeJWTConfig,
    EdgeJWTMode,
    FirewalldStatus,
    FirewalldWhitelistEntry,
    FirewalldWhitelistStatus,
    PolicyStatusInfo,
    Site,
    SitePolicy,
  } from '../types';
  import FieldHint from './FieldHint.svelte';
  import Icon from './Icon.svelte';

  type BanSource = 'manual' | 'bot-challenge' | 'brute-force' | 'rate-limit';
  type AIAction = 'allow' | 'deny' | 'challenge' | 'payment';
  type PresetId = 'monitor' | 'wp-login' | 'ai-strict' | 'api-protect' | 'high-defense';

  const MANAGED_GLOBAL_CLEAR_PAIRS: Array<{ key: string; field: keyof DefenseConfig }> = [
    { key: 'BotChallengeMode', field: 'bot_challenge_mode' },
    { key: 'BotChallengeProvider', field: 'bot_challenge_provider' },
    { key: 'BotChallengeDifficulty', field: 'bot_challenge_difficulty' },
    { key: 'BotChallengeTTL', field: 'bot_challenge_ttl' },
    { key: 'BotChallengeAction', field: 'bot_challenge_action' },
    { key: 'BotChallengeEscalate', field: 'bot_challenge_escalate' },
    { key: 'BotChallengePreset', field: 'bot_challenge_preset' },
    { key: 'ALTCHAMaxNumber', field: 'altcha_max_number' },
    { key: 'ALTCHAInvisible', field: 'altcha_invisible' },
    { key: 'BruteForceAllowedAttempts', field: 'brute_force_allowed_attempts' },
    { key: 'BruteForceWindow', field: 'brute_force_window' },
    { key: 'BruteForceAction', field: 'brute_force_action' },
    { key: 'AIPolicySignal', field: 'ai_policy_signal' },
    { key: 'AIPolicyVerify', field: 'ai_policy_verify' },
    { key: 'VerifiedBotSigPolicy', field: 'verified_bot_sig_policy' },
  ];

  const PRESETS: Record<
    PresetId,
    {
      labelZh: string;
      labelEn: string;
      descZh: string;
      descEn: string;
      policy: SitePolicy;
    }
  > = {
    monitor: {
      labelZh: '宽松监测',
      labelEn: 'Monitor',
      descZh: '仅记录异常与启用Bot验证',
      descEn: 'Observe anomalies & log only',
      policy: {
        bot_enabled: false,
        bot_mode: 'on-demand',
        bot_provider: 'builtin',
        bot_difficulty: 14,
        bot_ttl: 3600,
        bot_action: 'challenge',
        bot_escalate: 'none',
        bot_preset: '',
        altcha_max_number: 50000,
        altcha_invisible: true,
        rate_limit_enabled: false,
        rate_limit_count: 120,
        rate_limit_window: 60,
        brute_force_enabled: true,
        brute_force_attempts: 10,
        brute_force_window: 300,
        brute_force_action: 'log',
        brute_force_protect_path: '',
        ai_policy_enabled: true,
        ai_search: 'allow',
        ai_train: 'allow',
        ai_input: 'allow',
        ai_signal: true,
        ai_license: '',
        ai_verify: 'Off',
        verified_bot_enabled: true,
        verified_bot_sig_policy: 'compat',
        sec_rule_engine: 'DetectionOnly',
      },
    },
    'wp-login': {
      labelZh: 'WordPress 防爆破',
      labelEn: 'WP Login',
      descZh: '保护 wp-login 并拦截训练爬虫',
      descEn: 'Protect wp-login & block training',
      policy: {
        bot_enabled: true,
        bot_mode: 'on-demand',
        bot_provider: 'builtin',
        bot_difficulty: 16,
        bot_ttl: 3600,
        bot_action: 'challenge',
        bot_escalate: 'none',
        bot_preset: 'wp-login',
        altcha_max_number: 50000,
        altcha_invisible: true,
        rate_limit_enabled: true,
        rate_limit_count: 120,
        rate_limit_window: 60,
        brute_force_enabled: true,
        brute_force_attempts: 5,
        brute_force_window: 300,
        brute_force_action: 'challenge',
        brute_force_protect_path: '/wp-login.php',
        ai_policy_enabled: true,
        ai_search: 'allow',
        ai_train: 'deny',
        ai_input: 'deny',
        ai_signal: true,
        ai_license: '',
        ai_verify: 'spoof-challenge',
        verified_bot_enabled: true,
        verified_bot_sig_policy: 'compat',
        sec_rule_engine: 'On',
      },
    },
    'ai-strict': {
      labelZh: 'AI 爬虫严格管控',
      labelEn: 'AI Strict',
      descZh: 'ALTCHA 无感验证 + 伪造直接拒绝',
      descEn: 'ALTCHA PoW + spoof-deny',
      policy: {
        bot_enabled: true,
        bot_mode: 'on-demand',
        bot_provider: 'altcha',
        bot_difficulty: 16,
        bot_ttl: 3600,
        bot_action: 'challenge',
        bot_escalate: 'none',
        bot_preset: 'ai-bots',
        altcha_max_number: 50000,
        altcha_invisible: true,
        rate_limit_enabled: false,
        rate_limit_count: 120,
        rate_limit_window: 60,
        brute_force_enabled: false,
        brute_force_attempts: 5,
        brute_force_window: 300,
        brute_force_action: 'challenge',
        brute_force_protect_path: '',
        ai_policy_enabled: true,
        ai_search: 'allow',
        ai_train: 'deny',
        ai_input: 'deny',
        ai_signal: true,
        ai_license: '',
        ai_verify: 'spoof-deny',
        verified_bot_enabled: true,
        verified_bot_sig_policy: 'strict',
        sec_rule_engine: 'On',
      },
    },
    'api-protect': {
      labelZh: 'API 保护',
      labelEn: 'API Protect',
      descZh: '限速节流 + 拒绝未验证爬虫',
      descEn: 'Rate limit & require-verified',
      policy: {
        bot_enabled: false,
        bot_mode: 'on-demand',
        bot_provider: 'builtin',
        bot_difficulty: 16,
        bot_ttl: 3600,
        bot_action: 'deny',
        bot_escalate: 'none',
        bot_preset: '',
        altcha_max_number: 50000,
        altcha_invisible: true,
        rate_limit_enabled: true,
        rate_limit_count: 120,
        rate_limit_window: 60,
        brute_force_enabled: true,
        brute_force_attempts: 10,
        brute_force_window: 120,
        brute_force_action: 'throttle',
        brute_force_protect_path: '',
        ai_policy_enabled: true,
        ai_search: 'deny',
        ai_train: 'deny',
        ai_input: 'deny',
        ai_signal: true,
        ai_license: '',
        ai_verify: 'require-verified',
        verified_bot_enabled: true,
        verified_bot_sig_policy: 'strict',
        sec_rule_engine: 'On',
      },
    },
    'high-defense': {
      labelZh: '全站高防',
      labelEn: 'High Defense',
      descZh: '全量挑战 + 升级至 Firewalld 封禁',
      descEn: 'Always challenge + firewall escalation',
      policy: {
        bot_enabled: true,
        bot_mode: 'always',
        bot_provider: 'builtin',
        bot_difficulty: 20,
        bot_ttl: 1800,
        bot_action: 'challenge',
        bot_escalate: 'firewall',
        bot_preset: '',
        altcha_max_number: 50000,
        altcha_invisible: false,
        rate_limit_enabled: true,
        rate_limit_count: 60,
        rate_limit_window: 60,
        brute_force_enabled: true,
        brute_force_attempts: 5,
        brute_force_window: 300,
        brute_force_action: 'challenge-drop',
        brute_force_protect_path: '',
        ai_policy_enabled: true,
        ai_search: 'allow',
        ai_train: 'deny',
        ai_input: 'deny',
        ai_signal: true,
        ai_license: '',
        ai_verify: 'spoof-deny',
        verified_bot_enabled: true,
        verified_bot_sig_policy: 'strict',
        sec_rule_engine: 'On',
      },
    },
  };

  const PRESET_ORDER: PresetId[] = ['monitor', 'wp-login', 'ai-strict', 'api-protect', 'high-defense'];
  const TTL_PRESETS = [
    { labelZh: '15 分钟', labelEn: '15m', value: '900' },
    { labelZh: '1 小时', labelEn: '1h', value: '3600' },
    { labelZh: '24 小时', labelEn: '24h', value: '86400' },
    { labelZh: '永久', labelEn: 'Permanent', value: '0' },
  ];
  const STAT_CACHE_PRESETS = [
    { labelZh: '0ms 实时', labelEn: '0ms Live', value: '0' },
    { labelZh: '500ms', labelEn: '500ms', value: '500' },
    { labelZh: '1000ms 推荐', labelEn: '1000ms Rec', value: '1000' },
    { labelZh: '3000ms', labelEn: '3000ms', value: '3000' },
  ];
  const AI_ACTIONS: Array<{ val: AIAction; zh: string; en: string }> = [
    { val: 'allow', zh: '允许', en: 'Allow' },
    { val: 'deny', zh: '拒绝', en: 'Deny' },
    { val: 'challenge', zh: '质询', en: 'Challenge' },
    { val: 'payment', zh: '402 付费', en: 'Payment' },
  ];
  const BF_ACTIONS = [
    { val: 'block', zh: 'block（直接封锁 IP）', en: 'block (Hard block IP)' },
    { val: 'throttle', zh: 'throttle（延迟限速响应）', en: 'throttle (Slow down)' },
    { val: 'log', zh: 'log（仅记录不拦截）', en: 'log (Observe only)' },
    { val: 'challenge', zh: 'challenge（触发人机挑战）', en: 'challenge (PoW gate)' },
    { val: 'challenge-drop', zh: 'challenge-drop（挑战失败即丢弃）', en: 'challenge-drop (Drop on fail)' },
  ];

  function defaultSitePolicy(): SitePolicy {
    return {
      bot_enabled: false,
      bot_mode: 'on-demand',
      bot_provider: 'builtin',
      bot_difficulty: 16,
      bot_ttl: 3600,
      bot_action: 'challenge',
      bot_escalate: 'none',
      bot_preset: '',
      altcha_max_number: 50000,
      altcha_invisible: true,
      rate_limit_enabled: false,
      rate_limit_count: 120,
      rate_limit_window: 60,
      brute_force_enabled: false,
      brute_force_attempts: 5,
      brute_force_window: 300,
      brute_force_action: 'challenge',
      brute_force_protect_path: '/wp-login.php',
      ai_policy_enabled: false,
      ai_search: 'allow',
      ai_train: 'deny',
      ai_input: 'deny',
      ai_signal: true,
      ai_license: '',
      ai_verify: 'Off',
      verified_bot_enabled: false,
      verified_bot_sig_policy: 'compat',
      sec_rule_engine: '',
    };
  }

  let isZh = $derived(appState.locale === 'zh');

  let sites = $state.raw<Site[]>([]);
  let defenseTab = $state<'policy' | 'access-lists'>('policy');
  let scope = $state<string>('global');
  let activePreset = $state<PresetId | ''>('');
  let loading = $state(true);
  let scopeLoaded = $state(false);
  let saving = $state(false);
  let etag = $state('');
  let warning = $state('');
  let defenseError = $state('');
  let htaccessPath = $state('');
  let hasSiteBlock = $state(false);
  let policyStatus = $state.raw<PolicyStatusInfo | null>(null);
  let applyResult = $state.raw<ApplyResult | null>(null);
  let siteSaveResult = $state.raw<DefenseSiteSaveResponse | null>(null);

  // Global-only fields
  let moduleEnabled = $state('1');
  let policySignMode = $state('off');
  let statCacheTTL = $state('1000');
  let extraParams = $state<Record<string, string>>({});
  let initialGlobalSnapshot = $state<Record<string, string>>({});

  // Shared 5D editor model (works seamlessly for both global and site scopes!)
  let policy = $state<SitePolicy>(defaultSitePolicy());

  // Live preview state
  let previewText = $state('');
  let previewLoading = $state(false);
  let previewError = $state('');
  let previewSeq = 0;
  let previewTimer: ReturnType<typeof setTimeout> | null = null;

  // Firewalld state
  let fwdStatus = $state.raw<FirewalldStatus | null>(null);
  let fwdError = $state('');
  let fwdLoading = $state(false);
  let banIp = $state('');
  let banTtl = $state('3600');
  let banSource = $state<BanSource>('manual');
  let banning = $state(false);
  let unbanningIp = $state('');

  // v3.3.0: Firewalld Whitelist state
  let wlStatus = $state.raw<FirewalldWhitelistStatus | null>(null);
  let wlError = $state('');
  let wlTarget = $state('');
  let wlNote = $state('');
  let wlAdding = $state(false);
  let wlDeletingTarget = $state('');
  let wlConflict = $state<{ target: string; note: string; message: string } | null>(null);

  // v3.3.0: Access Lists state
  const AL_PRESETS: Array<{ id: AccessListPreset; zh: string; en: string }> = [
    { id: 'private_rfc1918', zh: '内网 RFC1918', en: 'RFC1918 Private' },
    { id: 'loopback', zh: '本机回环', en: 'Loopback' },
    { id: 'cloudflare_ipv4', zh: 'Cloudflare IPv4', en: 'Cloudflare IPv4' },
    { id: 'cloudflare_ipv6', zh: 'Cloudflare IPv6', en: 'Cloudflare IPv6' },
  ];
  let accessLists = $state.raw<AccessList[]>([]);
  let alLoading = $state(false);
  let alError = $state('');
  let alModalOpen = $state(false);
  let alEditingId = $state<string | null>(null);
  let alFormName = $state('');
  let alFormDesc = $state('');
  let alFormIPMode = $state<AccessListIPMode>('allow');
  let alFormPresets = $state<AccessListPreset[]>([]);
  let alFormCidrs = $state('');
  let alFormPaths = $state('');
  let alFormRealm = $state('');
  let alSaving = $state(false);
  let alFormErr = $state('');
  let alDeleteTarget = $state.raw<AccessList | null>(null);
  let alDeleting = $state(false);

  // Access List User & API Key management
  let alSelected = $state.raw<AccessList | null>(null);
  let alNewUser = $state('');
  let alNewPass = $state('');
  let alNewUserNote = $state('');
  let alUserBusy = $state(false);
  let alNewKeyLabel = $state('');
  let alKeyBusy = $state(false);
  let alRevealedKey = $state.raw<AccessListCreatedAPIKey | null>(null);
  // v3.4.0: Native Edge Auth state
  let alEdgeMode = $state<EdgeAuthMode>('off');
  let alEdgeHeader = $state('');
  let alEdgeKeyLabel = $state('');
  let alEdgeKeyRate = $state('');
  let alEdgeKeyBusy = $state(false);
  let alEdgeSaving = $state(false);
  let alEdgeErr = $state('');
  let alRevealedEdgeKey = $state.raw<CreatedEdgeAPIKey | null>(null);
  let alJwtEnabled = $state(false);
  let alJwtMode = $state<EdgeJWTMode>('eddsa');
  let alJwtPubKey = $state('');
  let alJwtSecretFile = $state('');
  let alJwtIssuer = $state('');
  let alJwtAudience = $state('');
  let alJwtLeeway = $state('0');
  let alJwtHeader = $state('');
  let banSourceFilter = $state<'all' | BanSource>('all');
  let banQuery = $state('');
  let flushModalScope = $state<string | null>(null);
  let flushing = $state(false);

  let loadSeq = 0;
  let sitesLoaded = false;

  function normalizeAIAction(v: string | undefined): AIAction {
    const low = (v ?? '').trim().toLowerCase();
    if (low === 'yes' || low === 'allow') return 'allow';
    if (low === 'no' || low === 'deny') return 'deny';
    if (low === 'challenge') return 'challenge';
    if (low === 'payment') return 'payment';
    return 'allow';
  }

  function parseRateLimit(raw: string | undefined): { enabled: boolean; count: number; window: number } {
    const s = (raw ?? '').trim();
    if (!s || s.toLowerCase() === 'off' || s.toLowerCase() === '0') {
      return { enabled: false, count: 120, window: 60 };
    }
    const m = /^(\d+)\s*\/\s*(\d+)\s*([smh]?)$/i.exec(s);
    if (!m) return { enabled: true, count: 120, window: 60 };
    const count = Math.max(1, Number.parseInt(m[1], 10) || 120);
    let win = Math.max(1, Number.parseInt(m[2], 10) || 60);
    const unit = (m[3] || 's').toLowerCase();
    if (unit === 'm') win *= 60;
    if (unit === 'h') win *= 3600;
    return { enabled: true, count, window: win };
  }

  function parseAIPolicyString(raw: string | undefined): {
    enabled: boolean;
    search: AIAction;
    train: AIAction;
    input: AIAction;
  } {
    const s = (raw ?? '').trim();
    if (!s || s.toLowerCase() === 'off') {
      return { enabled: false, search: 'allow', train: 'deny', input: 'deny' };
    }
    let search: AIAction = 'allow';
    let train: AIAction = 'deny';
    let input: AIAction = 'deny';
    for (const tok of s.split(/\s+/)) {
      const idx = tok.indexOf('=');
      if (idx <= 0) continue;
      const k = tok.slice(0, idx).toLowerCase();
      const v = normalizeAIAction(tok.slice(idx + 1));
      if (k === 'search') search = v;
      if (k === 'ai-train') train = v;
      if (k === 'ai-input') input = v;
    }
    return { enabled: true, search, train, input };
  }

  function buildLocalPreview(): string {
    if (scope === 'global') {
      const lines = ['module litehttpd_htaccess {', `  ls_enabled ${moduleEnabled || '0'}`];
      const gd = buildGlobalPayload(false);
      if (gd.stat_cache_ttl_ms) lines.push(`  param HTAccessStatCacheTTL ${gd.stat_cache_ttl_ms}`);
      if (gd.bot_challenge) lines.push(`  param BotChallenge ${gd.bot_challenge}`);
      if (gd.bot_challenge_mode) lines.push(`  param BotChallengeMode ${gd.bot_challenge_mode}`);
      if (gd.bot_challenge_provider) lines.push(`  param BotChallengeProvider ${gd.bot_challenge_provider}`);
      if (gd.bot_challenge_difficulty) lines.push(`  param BotChallengeDifficulty ${gd.bot_challenge_difficulty}`);
      if (gd.bot_challenge_ttl) lines.push(`  param BotChallengeTTL ${gd.bot_challenge_ttl}`);
      if (gd.bot_challenge_action) lines.push(`  param BotChallengeAction ${gd.bot_challenge_action}`);
      if (gd.bot_challenge_escalate) lines.push(`  param BotChallengeEscalate ${gd.bot_challenge_escalate}`);
      if (gd.bot_challenge_preset) lines.push(`  param BotChallengePreset ${gd.bot_challenge_preset}`);
      if (gd.altcha_max_number) lines.push(`  param ALTCHAMaxNumber ${gd.altcha_max_number}`);
      if (gd.altcha_invisible) lines.push(`  param ALTCHAInvisible ${gd.altcha_invisible}`);
      if (gd.rate_limit) lines.push(`  param RateLimit ${gd.rate_limit}`);
      if (gd.brute_force_protection) lines.push(`  param BruteForceProtection ${gd.brute_force_protection}`);
      if (gd.brute_force_allowed_attempts) {
        lines.push(`  param BruteForceAllowedAttempts ${gd.brute_force_allowed_attempts}`);
      }
      if (gd.brute_force_window) lines.push(`  param BruteForceWindow ${gd.brute_force_window}`);
      if (gd.brute_force_action) lines.push(`  param BruteForceAction ${gd.brute_force_action}`);
      if (gd.ai_policy) lines.push(`  param AIPolicy ${gd.ai_policy}`);
      if (gd.ai_policy_signal) lines.push(`  param AIPolicySignal ${gd.ai_policy_signal}`);
      if (gd.ai_policy_verify) lines.push(`  param AIPolicyVerify ${gd.ai_policy_verify}`);
      if (gd.verified_bot) lines.push(`  param VerifiedBot ${gd.verified_bot}`);
      if (gd.verified_bot_sig_policy) lines.push(`  param VerifiedBotSigPolicy ${gd.verified_bot_sig_policy}`);
      if (gd.policy_sign_mode) lines.push(`  param PolicySignMode ${gd.policy_sign_mode}`);
      for (const [k, v] of Object.entries(extraParams)) {
        if (v !== '') lines.push(`  param ${k} ${v}`);
      }
      lines.push('}');
      return lines.join('\n') + '\n';
    }

    const lines: string[] = [];
    if (policy.bot_enabled) {
      lines.push('BotChallenge On');
      if (policy.bot_mode) lines.push(`BotChallengeMode ${policy.bot_mode}`);
      if (policy.bot_provider) lines.push(`BotChallengeProvider ${policy.bot_provider}`);
      lines.push(`BotChallengeDifficulty ${policy.bot_difficulty}`);
      lines.push(`BotChallengeTTL ${policy.bot_ttl}`);
      if (policy.bot_action) lines.push(`BotChallengeAction ${policy.bot_action}`);
      if (policy.bot_escalate) lines.push(`BotChallengeEscalate ${policy.bot_escalate}`);
      if (policy.bot_preset) lines.push(`BotChallengePreset ${policy.bot_preset}`);
      if (policy.bot_provider === 'altcha') {
        lines.push(`AltchaMaxNumber ${policy.altcha_max_number}`);
        lines.push(`AltchaInvisible ${policy.altcha_invisible ? 'On' : 'Off'}`);
      }
    }
    if (policy.rate_limit_enabled && policy.rate_limit_count > 0 && policy.rate_limit_window > 0) {
      lines.push(`RateLimit ${policy.rate_limit_count}/${policy.rate_limit_window}s`);
    }
    if (policy.brute_force_enabled) {
      lines.push('BruteForceProtection On');
      lines.push(`BruteForceAllowedAttempts ${policy.brute_force_attempts}`);
      lines.push(`BruteForceWindow ${policy.brute_force_window}`);
      if (policy.brute_force_action) lines.push(`BruteForceAction ${policy.brute_force_action}`);
      if (policy.brute_force_protect_path.trim()) {
        lines.push(`BruteForceProtectPath ${policy.brute_force_protect_path.trim()}`);
      }
    }
    if (policy.ai_policy_enabled) {
      lines.push(
        `AIPolicy search=${normalizeAIAction(policy.ai_search)} ai-train=${normalizeAIAction(policy.ai_train)} ai-input=${normalizeAIAction(policy.ai_input)}`,
      );
      lines.push(`AIPolicySignal ${policy.ai_signal ? 'On' : 'Off'}`);
      if (policy.ai_license.trim()) lines.push(`AIPolicyLicense ${policy.ai_license.trim()}`);
      if (policy.ai_verify) lines.push(`AIPolicyVerify ${policy.ai_verify}`);
    }
    if (policy.verified_bot_enabled) {
      lines.push('VerifiedBot On');
      if (policy.verified_bot_sig_policy) {
        lines.push(`VerifiedBotSigPolicy ${policy.verified_bot_sig_policy}`);
      }
    }
    if (policy.sec_rule_engine) {
      lines.push(`SecRuleEngine ${policy.sec_rule_engine}`);
    }
    if (lines.length === 0) {
      return isZh
        ? '# 当前站点未启用任何 5D 受控指令（保存将移除受控区块并继承全局默认）'
        : '# No site-level 5D directives enabled (saving removes managed block and inherits global defaults)';
    }
    return ['# BEGIN LiteHTTPD 5D Defense', ...lines, '# END LiteHTTPD 5D Defense'].join('\n') + '\n';
  }

  function buildGlobalPayload(includeClearKeys = true): DefenseConfig {
    const isAltcha = policy.bot_provider === 'altcha';
    const next: DefenseConfig = {
      enabled: moduleEnabled || '0',
      stat_cache_ttl_ms: String(statCacheTTL ?? '').trim(),
      bot_challenge: policy.bot_enabled ? 'On' : 'Off',
      altcha: policy.bot_enabled && isAltcha ? 'On' : 'Off',
      rate_limit: policy.rate_limit_enabled
        ? `${Math.max(1, policy.rate_limit_count)}/${Math.max(1, policy.rate_limit_window)}s`
        : 'Off',
      ai_policy: policy.ai_policy_enabled
        ? `search=${normalizeAIAction(policy.ai_search)} ai-train=${normalizeAIAction(policy.ai_train)} ai-input=${normalizeAIAction(policy.ai_input)}`
        : 'Off',
      verified_bot: policy.verified_bot_enabled ? 'On' : 'Off',
      policy_sign_mode: policySignMode.trim() || 'off',
      extra_params: { ...extraParams },
    };

    if (policy.bot_enabled) {
      next.bot_challenge_mode = policy.bot_mode || 'on-demand';
      next.bot_challenge_provider = policy.bot_provider || 'builtin';
      next.bot_challenge_difficulty = String(Math.min(24, Math.max(8, policy.bot_difficulty || 16)));
      next.bot_challenge_ttl = String(Math.max(0, policy.bot_ttl || 3600));
      next.bot_challenge_action = policy.bot_action || 'challenge';
      next.bot_challenge_escalate = policy.bot_escalate || 'none';
      next.bot_challenge_preset = policy.bot_preset || '';
      if (isAltcha) {
        next.altcha_max_number = String(Math.max(1000, policy.altcha_max_number || 50000));
        next.altcha_invisible = policy.altcha_invisible ? 'On' : 'Off';
      }
    }

    next.brute_force_protection = policy.brute_force_enabled ? 'On' : 'Off';
    if (policy.brute_force_enabled) {
      next.brute_force_allowed_attempts = String(Math.max(1, policy.brute_force_attempts || 5));
      next.brute_force_window = String(Math.max(1, policy.brute_force_window || 300));
      next.brute_force_action = policy.brute_force_action || 'challenge';
    }

    if (policy.ai_policy_enabled) {
      next.ai_policy_signal = policy.ai_signal ? 'On' : 'Off';
      next.ai_policy_verify = policy.ai_verify || 'Off';
    }

    if (policy.verified_bot_enabled) {
      next.verified_bot_sig_policy = policy.verified_bot_sig_policy || 'compat';
    }

    if (includeClearKeys) {
      const clears: string[] = [];
      if (initialGlobalSnapshot.HTAccessStatCacheTTL && !next.stat_cache_ttl_ms) {
        clears.push('HTAccessStatCacheTTL', 'HTACCESS_STAT_CACHE_TTL_MS');
      }
      for (const { key, field } of MANAGED_GLOBAL_CLEAR_PAIRS) {
        const val = next[field];
        if (initialGlobalSnapshot[key] && (!val || (typeof val === 'string' && val.trim() === ''))) {
          clears.push(key);
        }
      }
      if (clears.length > 0) {
        next.clear_keys = clears;
      }
    }

    return next;
  }

  function hydrateFromGlobal(d: DefenseConfig) {
    moduleEnabled = d.enabled ?? '0';
    policySignMode = (d.policy_sign_mode || 'off').toLowerCase();
    statCacheTTL = d.stat_cache_ttl_ms ?? '1000';
    extraParams = { ...(d.extra_params ?? {}) };

    initialGlobalSnapshot = {
      HTAccessStatCacheTTL: d.stat_cache_ttl_ms ?? '',
      BotChallengeMode: d.bot_challenge_mode ?? '',
      BotChallengeProvider: d.bot_challenge_provider ?? '',
      BotChallengeDifficulty: d.bot_challenge_difficulty ?? '',
      BotChallengeTTL: d.bot_challenge_ttl ?? '',
      BotChallengeAction: d.bot_challenge_action ?? '',
      BotChallengeEscalate: d.bot_challenge_escalate ?? '',
      BotChallengePreset: d.bot_challenge_preset ?? '',
      ALTCHAMaxNumber: d.altcha_max_number ?? '',
      ALTCHAInvisible: d.altcha_invisible ?? '',
      BruteForceAllowedAttempts: d.brute_force_allowed_attempts ?? '',
      BruteForceWindow: d.brute_force_window ?? '',
      BruteForceAction: d.brute_force_action ?? '',
      AIPolicySignal: d.ai_policy_signal ?? '',
      AIPolicyVerify: d.ai_policy_verify ?? '',
      VerifiedBotSigPolicy: d.verified_bot_sig_policy ?? '',
    };

    const rl = parseRateLimit(d.rate_limit);
    const ai = parseAIPolicyString(d.ai_policy);
    const bcRaw = (d.bot_challenge ?? '').toLowerCase();
    const botOn = bcRaw === 'on' || bcRaw === '1' || bcRaw === 'auto' || bcRaw === 'strict';
    const altchaRaw = (d.altcha ?? '').toLowerCase();
    const provRaw = (d.bot_challenge_provider ?? '').toLowerCase();
    const provider = provRaw === 'altcha' || altchaRaw === 'on' || altchaRaw === 'auto' ? 'altcha' : 'builtin';

    policy = {
      bot_enabled: botOn,
      bot_mode: (d.bot_challenge_mode || (bcRaw === 'strict' ? 'always' : 'on-demand')).toLowerCase(),
      bot_provider: provider,
      bot_difficulty: Math.min(24, Math.max(8, Number.parseInt(d.bot_challenge_difficulty || '16', 10) || 16)),
      bot_ttl: Math.max(0, Number.parseInt(d.bot_challenge_ttl || '3600', 10) || 3600),
      bot_action: (d.bot_challenge_action || 'challenge').toLowerCase(),
      bot_escalate: (d.bot_challenge_escalate || 'none').toLowerCase(),
      bot_preset: (d.bot_challenge_preset || '').toLowerCase(),
      altcha_max_number: Math.max(1000, Number.parseInt(d.altcha_max_number || '50000', 10) || 50000),
      altcha_invisible: (d.altcha_invisible || 'on').toLowerCase() !== 'off',
      rate_limit_enabled: rl.enabled,
      rate_limit_count: rl.count,
      rate_limit_window: rl.window,
      brute_force_enabled: (d.brute_force_protection || '').toLowerCase() === 'on',
      brute_force_attempts: Math.max(1, Number.parseInt(d.brute_force_allowed_attempts || '5', 10) || 5),
      brute_force_window: Math.max(1, Number.parseInt(d.brute_force_window || '300', 10) || 300),
      brute_force_action: (d.brute_force_action || 'challenge').toLowerCase(),
      brute_force_protect_path: '',
      ai_policy_enabled: ai.enabled,
      ai_search: ai.search,
      ai_train: ai.train,
      ai_input: ai.input,
      ai_signal: (d.ai_policy_signal || 'on').toLowerCase() !== 'off',
      ai_license: '',
      ai_verify: d.ai_policy_verify || 'Off',
      verified_bot_enabled: (d.verified_bot || '').toLowerCase() === 'on' || (d.verified_bot || '').toLowerCase() === 'strict',
      verified_bot_sig_policy: (d.verified_bot_sig_policy || ((d.verified_bot || '').toLowerCase() === 'strict' ? 'strict' : 'compat')).toLowerCase(),
      sec_rule_engine: '',
    };
  }

  function hydrateFromSite(p: SitePolicy) {
    policy = {
      bot_enabled: Boolean(p.bot_enabled),
      bot_mode: p.bot_mode || 'on-demand',
      bot_provider: p.bot_provider || 'builtin',
      bot_difficulty: Math.min(24, Math.max(8, p.bot_difficulty || 16)),
      bot_ttl: p.bot_ttl > 0 ? p.bot_ttl : 3600,
      bot_action: p.bot_action || 'challenge',
      bot_escalate: p.bot_escalate || 'none',
      bot_preset: p.bot_preset || '',
      altcha_max_number: p.altcha_max_number >= 1000 ? p.altcha_max_number : 50000,
      altcha_invisible: Boolean(p.altcha_invisible),
      rate_limit_enabled: Boolean(p.rate_limit_enabled),
      rate_limit_count: p.rate_limit_count > 0 ? p.rate_limit_count : 120,
      rate_limit_window: p.rate_limit_window > 0 ? p.rate_limit_window : 60,
      brute_force_enabled: Boolean(p.brute_force_enabled),
      brute_force_attempts: p.brute_force_attempts > 0 ? p.brute_force_attempts : 5,
      brute_force_window: p.brute_force_window > 0 ? p.brute_force_window : 300,
      brute_force_action: p.brute_force_action || 'challenge',
      brute_force_protect_path: p.brute_force_protect_path || '',
      ai_policy_enabled: Boolean(p.ai_policy_enabled),
      ai_search: normalizeAIAction(p.ai_search),
      ai_train: normalizeAIAction(p.ai_train),
      ai_input: normalizeAIAction(p.ai_input),
      ai_signal: p.ai_signal !== false,
      ai_license: p.ai_license || '',
      ai_verify: p.ai_verify || 'Off',
      verified_bot_enabled: Boolean(p.verified_bot_enabled),
      verified_bot_sig_policy: p.verified_bot_sig_policy || 'compat',
      sec_rule_engine: p.sec_rule_engine || '',
    };
  }

  async function loadSites() {
    try {
      const res = await api.sitesList();
      sites = res.sites ?? [];
      appState.siteCount = sites.length;
    } catch {
      sites = [];
    } finally {
      sitesLoaded = true;
    }
  }

  async function loadScope(targetScope: string, preserveReceipt = false) {
    const seq = ++loadSeq;
    loading = true;
    scopeLoaded = false;
    etag = '';
    previewText = '';
    previewError = '';
    defenseError = '';
    warning = '';
    htaccessPath = '';
    hasSiteBlock = false;
    if (!preserveReceipt) {
      applyResult = null;
      siteSaveResult = null;
    }
    activePreset = '';
    policy = defaultSitePolicy();
    if (targetScope === 'global') {
      moduleEnabled = '0';
      policySignMode = 'off';
      statCacheTTL = '1000';
      extraParams = {};
      initialGlobalSnapshot = {};
    }
    try {
      if (targetScope === 'global') {
        const res = await api.defenseGet();
        if (seq !== loadSeq) return;
        etag = res.etag ?? '';
        warning = res.warning ?? '';
        policyStatus = res.policy_status;
        htaccessPath = '';
        hasSiteBlock = false;
        hydrateFromGlobal(res.defense);
        if (res.policy_status.shm_available) {
          appState.updateEpoch(res.policy_status.policy_epoch, true);
        }
        scopeLoaded = true;
        previewText = buildLocalPreview();
      } else {
        const res = await api.defenseSiteGet(targetScope);
        if (seq !== loadSeq) return;
        etag = res.etag ?? '';
        policyStatus = res.policy_status;
        htaccessPath = res.htaccess_path;
        hasSiteBlock = res.has_block;
        hydrateFromSite(res.policy);
        if (res.policy_status.shm_available) {
          appState.updateEpoch(res.policy_status.policy_epoch, true);
        }
        scopeLoaded = true;
        previewText = res.preview || buildLocalPreview();
      }
      schedulePreview(60);
    } catch (err) {
      if (seq !== loadSeq) return;
      scopeLoaded = false;
      defenseError = err instanceof ApiError ? err.message : String(err);
    } finally {
      if (seq === loadSeq) {
        loading = false;
      }
    }
  }

  function schedulePreview(delayMs = 220) {
    if (previewTimer) clearTimeout(previewTimer);
    previewTimer = setTimeout(() => {
      void fetchPreview();
    }, delayMs);
  }

  async function fetchPreview() {
    if (loading || !scopeLoaded) return;
    const seq = ++previewSeq;
    previewLoading = true;
    previewError = '';
    const localFallback = buildLocalPreview();
    try {
      const res =
        scope === 'global'
          ? await api.defensePreview({
              scope: 'global',
              defense: buildGlobalPayload(true),
            })
          : await api.defensePreview({
              scope,
              policy: normalizeSitePolicyPayload(),
            });
      if (seq !== previewSeq) return;
      previewText = res.preview || localFallback;
    } catch (err) {
      if (seq !== previewSeq) return;
      previewText = localFallback;
      previewError = err instanceof ApiError ? err.message : String(err);
    } finally {
      if (seq === previewSeq) {
        previewLoading = false;
      }
    }
  }

  function normalizeSitePolicyPayload(): SitePolicy {
    return {
      ...policy,
      bot_difficulty: Math.min(24, Math.max(8, Number(policy.bot_difficulty) || 16)),
      bot_ttl: Math.min(2592000, Math.max(0, Number(policy.bot_ttl) || 3600)),
      altcha_max_number: Math.min(10000000, Math.max(1000, Number(policy.altcha_max_number) || 50000)),
      rate_limit_count: Math.max(1, Number(policy.rate_limit_count) || 120),
      rate_limit_window: Math.max(1, Number(policy.rate_limit_window) || 60),
      brute_force_attempts: Math.max(1, Number(policy.brute_force_attempts) || 5),
      brute_force_window: Math.max(1, Number(policy.brute_force_window) || 300),
      brute_force_protect_path: policy.brute_force_protect_path.trim(),
      ai_search: normalizeAIAction(policy.ai_search),
      ai_train: normalizeAIAction(policy.ai_train),
      ai_input: normalizeAIAction(policy.ai_input),
      ai_license: policy.ai_license.trim(),
    };
  }

  async function loadFirewalld() {
    if (!appState.isAdmin) return;
    fwdLoading = true;
    fwdError = '';
    wlError = '';
    const [bRes, wRes] = await Promise.allSettled([
      api.firewalldBans(),
      api.firewalldWhitelistList(),
    ]);
    if (bRes.status === 'fulfilled') {
      fwdStatus = bRes.value;
      appState.banCount = (bRes.value.active_count ?? 0) + (bRes.value.active_cidr_count ?? 0);
    } else {
      fwdStatus = null;
      fwdError = bRes.reason instanceof ApiError ? bRes.reason.message : String(bRes.reason);
    }
    if (wRes.status === 'fulfilled') {
      wlStatus = wRes.value;
    } else {
      wlStatus = null;
      wlError = wRes.reason instanceof ApiError ? wRes.reason.message : String(wRes.reason);
    }
    fwdLoading = false;
  }

  async function handleWhitelistAdd(e?: SubmitEvent, force = false) {
    e?.preventDefault();
    const target = force && wlConflict ? wlConflict.target : wlTarget.trim();
    const note = force && wlConflict ? wlConflict.note : wlNote.trim();
    if (!target || wlAdding) return;
    wlAdding = true;
    try {
      await api.firewalldWhitelistAdd(target, note, force);
      wlConflict = null;
      if (!force) {
        wlTarget = '';
        wlNote = '';
      }
      appState.toast('ok', isZh ? `已添加白名单 ${target}` : `Whitelisted ${target}`);
      await loadFirewalld();
    } catch (err) {
      if (!force && err instanceof ApiError && (err.status === 409 || /ban|conflict/i.test(err.message))) {
        wlConflict = { target, note, message: err.message };
      } else {
        appState.toast('err', err instanceof ApiError ? err.message : String(err));
      }
    } finally {
      wlAdding = false;
    }
  }

  async function handleWhitelistDelete(entry: FirewalldWhitelistEntry) {
    if (wlDeletingTarget) return;
    wlDeletingTarget = entry.target;
    try {
      await api.firewalldWhitelistDelete(entry.target);
      appState.toast('ok', isZh ? `已移除白名单 ${entry.target}` : `Removed ${entry.target} from whitelist`);
      await loadFirewalld();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      wlDeletingTarget = '';
    }
  }

  function syncEdgeAuthForm(al: AccessList | null) {
    alEdgeErr = '';
    if (!al) {
      alEdgeMode = 'off';
      alEdgeHeader = '';
      alJwtEnabled = false;
      alJwtMode = 'eddsa';
      alJwtPubKey = '';
      alJwtSecretFile = '';
      alJwtIssuer = '';
      alJwtAudience = '';
      alJwtLeeway = '0';
      alJwtHeader = '';
      return;
    }
    alEdgeMode = al.edge_auth_mode === 'native' ? 'native' : 'off';
    alEdgeHeader = al.edge_api_key_header ?? '';
    const jwt = al.edge_jwt;
    alJwtEnabled = Boolean(jwt?.enabled);
    alJwtMode = jwt?.mode === 'hs256_file' ? 'hs256_file' : 'eddsa';
    alJwtPubKey = jwt?.eddsa_pub_key ?? '';
    alJwtSecretFile = jwt?.hs256_secret_file ?? '';
    alJwtIssuer = jwt?.issuer ?? '';
    alJwtAudience = jwt?.audience ?? '';
    alJwtLeeway = String(jwt?.leeway_sec ?? 0);
    alJwtHeader = jwt?.header ?? '';
  }

  function selectAccessList(al: AccessList) {
    alSelected = al;
    syncEdgeAuthForm(al);
  }

  async function loadAccessLists() {
    alLoading = true;
    alError = '';
    try {
      const res = await api.accessListsList();
      const list = res.items ?? [];
      accessLists = list;
      if (alSelected) {
        const refreshed = list.find((item) => item.id === alSelected?.id) ?? null;
        alSelected = refreshed;
        syncEdgeAuthForm(refreshed);
      }
    } catch (err) {
      alError = err instanceof ApiError ? err.message : String(err);
    } finally {
      alLoading = false;
    }
  }

  function openALCreate() {
    alEditingId = null;
    alFormName = '';
    alFormDesc = '';
    alFormIPMode = 'allow';
    alFormPresets = ['private_rfc1918', 'loopback'];
    alFormCidrs = '';
    alFormPaths = '';
    alFormRealm = '';
    alFormErr = '';
    alModalOpen = true;
  }

  function openALEdit(al: AccessList) {
    alEditingId = al.id;
    alFormName = al.name;
    alFormDesc = al.description ?? '';
    alFormIPMode = al.ip_mode;
    alFormPresets = [...(al.presets ?? [])];
    alFormCidrs = (al.ip_cidrs ?? []).join('\n');
    alFormPaths = (al.path_prefixes ?? []).join('\n');
    alFormRealm = al.auth_realm_title ?? '';
    alFormErr = '';
    alModalOpen = true;
  }

  function toggleALPreset(p: AccessListPreset) {
    if (alFormPresets.includes(p)) {
      alFormPresets = alFormPresets.filter((x) => x !== p);
    } else {
      alFormPresets = [...alFormPresets, p];
    }
  }

  async function handleSaveAL(e: SubmitEvent) {
    e.preventDefault();
    if (alSaving) return;
    alFormErr = '';
    const name = alFormName.trim();
    if (!name) {
      alFormErr = isZh ? '请输入 Access List 名称。' : 'Name is required.';
      return;
    }
    const ip_cidrs = alFormCidrs
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const path_prefixes = alFormPaths
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    alSaving = true;
    try {
      const savedRes = alEditingId
        ? await api.accessListUpdate(alEditingId, {
            name,
            description: alFormDesc.trim(),
            ip_mode: alFormIPMode,
            presets: alFormPresets,
            ip_cidrs,
            path_prefixes,
            auth_realm_title: alFormRealm.trim(),
          })
        : await api.accessListCreate({
            name,
            description: alFormDesc.trim(),
            ip_mode: alFormIPMode,
            presets: alFormPresets,
            ip_cidrs,
            path_prefixes,
            auth_realm_title: alFormRealm.trim(),
          });
      alModalOpen = false;
      selectAccessList(savedRes.item);
      appState.toast('ok', isZh ? 'Access List 已保存' : 'Access List saved');
      await loadAccessLists();
    } catch (err) {
      alFormErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      alSaving = false;
    }
  }

  async function handleDeleteAL() {
    if (!alDeleteTarget || alDeleting) return;
    alDeleting = true;
    try {
      await api.accessListDelete(alDeleteTarget.id);
      if (alSelected?.id === alDeleteTarget.id) alSelected = null;
      alDeleteTarget = null;
      appState.toast('ok', isZh ? 'Access List 已删除' : 'Access List deleted');
      await loadAccessLists();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      alDeleting = false;
    }
  }

  async function handleALAddUser(e: SubmitEvent) {
    e.preventDefault();
    if (!alSelected || alUserBusy) return;
    if (!alNewUser.trim() || !alNewPass) return;
    alUserBusy = true;
    try {
      const updated = await api.accessListAddUser(alSelected.id, {
        username: alNewUser.trim(),
        password: alNewPass,
        enabled: true,
        note: alNewUserNote.trim(),
      });
      alSelected = updated.item;
      alNewUser = '';
      alNewPass = '';
      alNewUserNote = '';
      appState.toast('ok', isZh ? '已添加 Basic Auth 用户（仅存 $6$ 哈希）' : 'User added ($6$ hash stored)');
      await loadAccessLists();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      alUserBusy = false;
    }
  }

  async function handleALDeleteUser(username: string) {
    if (!alSelected || alUserBusy) return;
    alUserBusy = true;
    try {
      const updated = await api.accessListDeleteUser(alSelected.id, username);
      alSelected = updated.item;
      appState.toast('ok', isZh ? `已删除用户 ${username}` : `Deleted user ${username}`);
      await loadAccessLists();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      alUserBusy = false;
    }
  }

  async function handleALCreateKey(e: SubmitEvent) {
    e.preventDefault();
    if (!alSelected || alKeyBusy) return;
    alKeyBusy = true;
    try {
      const res = await api.accessListCreateKey(alSelected.id, alNewKeyLabel.trim() || 'api-key');
      alSelected = res.item;
      alRevealedKey = res.created_key;
      alNewKeyLabel = '';
      await loadAccessLists();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      alKeyBusy = false;
    }
  }

  async function handleALDeleteKey(keyId: string) {
    if (!alSelected || alKeyBusy) return;
    alKeyBusy = true;
    try {
      const updated = await api.accessListDeleteKey(alSelected.id, keyId);
      alSelected = updated.item;
      appState.toast('ok', isZh ? `已吊销 Key ${keyId}` : `Revoked key ${keyId}`);
      await loadAccessLists();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      alKeyBusy = false;
    }
  }

  async function handleSaveEdgeAuth(e: SubmitEvent) {
    e.preventDefault();
    if (!alSelected || alEdgeSaving || !appState.isAdmin) return;
    alEdgeErr = '';
    const leewayNum = Math.min(300, Math.max(0, Number.parseInt(alJwtLeeway, 10) || 0));
    let edge_jwt: EdgeJWTConfig | null = null;
    if (alJwtEnabled) {
      if (alJwtMode === 'eddsa' && !alJwtPubKey.trim()) {
        alEdgeErr = isZh
          ? '启用 EdDSA JWT 验签时必须填写 43 位 Base64URL 公钥。'
          : 'EdDSA JWT mode requires a 43-character base64url Ed25519 public key.';
        return;
      }
      if (alJwtMode === 'hs256_file' && !alJwtSecretFile.trim()) {
        alEdgeErr = isZh
          ? '启用 HS256 文件模式时必须填写位于 webroot 之外的密钥文件绝对路径。'
          : 'HS256 file mode requires an absolute secret file path outside webroot.';
        return;
      }
      edge_jwt = {
        enabled: true,
        mode: alJwtMode,
        eddsa_pub_key: alJwtMode === 'eddsa' ? alJwtPubKey.trim() : undefined,
        hs256_secret_file: alJwtMode === 'hs256_file' ? alJwtSecretFile.trim() : undefined,
        issuer: alJwtIssuer.trim() || undefined,
        audience: alJwtAudience.trim() || undefined,
        leeway_sec: leewayNum,
        header: alJwtHeader.trim() || undefined,
      };
    } else if (alSelected.edge_jwt) {
      edge_jwt = { enabled: false };
    }
    alEdgeSaving = true;
    try {
      const updated = await api.accessListUpdate(alSelected.id, {
        edge_auth_mode: alEdgeMode,
        edge_api_key_header: alEdgeHeader.trim(),
        edge_jwt,
      });
      selectAccessList(updated.item);
      appState.toast(
        'ok',
        isZh
          ? `Native Edge Auth 已更新（同步 ${updated.synced_sites?.length ?? 0} 个站点）`
          : `Native Edge Auth updated (${updated.synced_sites?.length ?? 0} site(s) synced)`,
      );
      await loadAccessLists();
    } catch (err) {
      alEdgeErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      alEdgeSaving = false;
    }
  }

  async function handleALCreateEdgeKey(e: SubmitEvent) {
    e.preventDefault();
    if (!alSelected || alEdgeKeyBusy || !appState.isAdmin) return;
    alEdgeErr = '';
    alEdgeKeyBusy = true;
    try {
      const res = await api.addAccessListEdgeKey(alSelected.id, {
        label: alEdgeKeyLabel.trim() || undefined,
        rate_limit: alEdgeKeyRate.trim() || undefined,
      });
      alRevealedEdgeKey = res.item;
      alEdgeKeyLabel = '';
      alEdgeKeyRate = '';
      await loadAccessLists();
    } catch (err) {
      alEdgeErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      alEdgeKeyBusy = false;
    }
  }

  async function handleALDeleteEdgeKey(keyId: string) {
    if (!alSelected || alEdgeKeyBusy || !appState.isAdmin) return;
    alEdgeKeyBusy = true;
    alEdgeErr = '';
    try {
      const updated = await api.deleteAccessListEdgeKey(alSelected.id, keyId);
      selectAccessList(updated.item);
      appState.toast('ok', isZh ? `已吊销 Edge API Key ${keyId}` : `Revoked Edge API key ${keyId}`);
      await loadAccessLists();
    } catch (err) {
      alEdgeErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      alEdgeKeyBusy = false;
    }
  }

  async function copyPlain(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      appState.toast('ok', appState.t.common.copied);
    } catch {
      // ignore
    }
  }

  // Initial load & deep-link consumption
  $effect(() => {
    void (async () => {
      if (!sitesLoaded) {
        await loadSites();
      }
      let initial = appState.isAdmin ? 'global' : (sites[0]?.name ?? '');
      if (appState.selectedSiteForDefense) {
        initial = appState.selectedSiteForDefense;
        appState.selectedSiteForDefense = null;
      }
      scope = initial;
      if (initial) {
        await Promise.all([
          loadScope(initial),
          appState.isAdmin ? loadFirewalld() : Promise.resolve(),
        ]);
      } else {
        loading = false;
      }
    })();
    return () => {
      if (previewTimer) clearTimeout(previewTimer);
    };
  });

  function switchScope(next: string) {
    if (next === scope) return;
    scope = next;
    void loadScope(next);
  }

  function applyPreset(id: PresetId) {
    activePreset = id;
    const p = PRESETS[id].policy;
    policy = {
      ...p,
      // Keep site-specific optional values if user already customized license/protect_path outside wp-login
      ai_license: policy.ai_license,
      brute_force_protect_path: p.brute_force_protect_path || (id === 'wp-login' ? '/wp-login.php' : ''),
    };
    previewText = buildLocalPreview();
    schedulePreview(20);
  }

  function onPolicyEdited() {
    activePreset = '';
    previewText = buildLocalPreview();
    schedulePreview(240);
  }

  async function saveDefense() {
    if (saving || loading || !scopeLoaded || (scope === 'global' && !etag)) return;
    saving = true;
    defenseError = '';
    applyResult = null;
    siteSaveResult = null;
    try {
      if (scope === 'global') {
        const res = await api.defensePut(etag, buildGlobalPayload(true));
        etag = res.etag || etag;
        applyResult = res;
        if (res.epoch_bumped) appState.updateEpoch(res.policy_epoch, true);
        appState.toast('ok', isZh ? '全局 5D 防御配置已原子应用。' : 'Global 5D defense applied.');
        await loadScope('global', true);
      } else {
        const res = await api.defenseSitePut(scope, {
          expected_etag: etag || undefined,
          policy: normalizeSitePolicyPayload(),
        });
        etag = res.etag || etag;
        siteSaveResult = res;
        hasSiteBlock = Boolean(res.preview);
        previewText = res.preview || buildLocalPreview();
        if (res.epoch_bumped) {
          appState.updateEpoch(res.policy_epoch, true);
          appState.toast(
            'ok',
            `${isZh ? '站点防御块已写入并刷新 Epoch #' : 'Site defense applied, Epoch #'}${res.policy_epoch}`,
          );
        } else {
          appState.toast('ok', isZh ? '站点 5D 防御配置已保存。' : 'Site defense policy saved.');
        }
        await loadScope(scope, true);
      }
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

  async function copyPreview() {
    if (!previewText) return;
    try {
      await navigator.clipboard.writeText(previewText);
      appState.toast('ok', appState.t.common.copied);
    } catch {
      appState.toast('err', isZh ? '复制失败，请手动选中复制。' : 'Clipboard copy failed.');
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

  async function confirmFlush() {
    if (!flushModalScope) return;
    const targetScope = flushModalScope;
    flushing = true;
    try {
      await api.firewalldFlush(targetScope);
      flushModalScope = null;
      appState.toast(
        'ok',
        targetScope === 'all'
          ? isZh
            ? '已清空全部封禁记录。'
            : 'All firewalld bans flushed.'
          : isZh
            ? `已清空来源 ${targetScope.replace('source:', '')} 的封禁。`
            : `Flushed bans for ${targetScope.replace('source:', '')}.`,
      );
      await loadFirewalld();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      flushing = false;
    }
  }

  function estimatePowHint(bits: number): string {
    const iters = Math.pow(2, bits);
    if (bits <= 12) return isZh ? `≈ ${(iters / 1000).toFixed(1)}k 次哈希（<10ms，极轻）` : `~${(iters / 1000).toFixed(1)}k hashes (<10ms)`;
    if (bits <= 15) return isZh ? `≈ ${(iters / 1000).toFixed(0)}k 次哈希（~15–40ms，流畅）` : `~${(iters / 1000).toFixed(0)}k hashes (~15–40ms)`;
    if (bits <= 17) return isZh ? `≈ ${(iters / 1000).toFixed(0)}k 次哈希（~50–150ms，推荐）` : `~${(iters / 1000).toFixed(0)}k hashes (~50–150ms, rec)`;
    if (bits <= 19) return isZh ? `≈ ${(iters / 1000).toFixed(0)}k 次哈希（~200–600ms，偏强）` : `~${(iters / 1000).toFixed(0)}k hashes (~200–600ms)`;
    if (bits <= 21) return isZh ? `≈ ${(iters / 1000000).toFixed(2)}M 次哈希（~1–3s，手机偏慢）` : `~${(iters / 1000000).toFixed(2)}M hashes (~1–3s, heavy)`;
    return isZh ? `≈ ${(iters / 1000000).toFixed(1)}M 次哈希（>4s，仅建议应急）` : `~${(iters / 1000000).toFixed(1)}M hashes (>4s, emergency)`;
  }

  type ApplyReceipt = ApplyResult & { error?: string; applied?: boolean };
  let applyReceipt = $derived.by(() => {
    const r = applyResult as ApplyReceipt | null;
    if (!r) return null;
    if (!(r.snapshot_id || r.epoch_bumped || r.rolled_back || r.error || r.applied)) {
      return null;
    }
    return r;
  });

  let hasSiteSaveReceipt = $derived(
    Boolean(
      siteSaveResult &&
        (siteSaveResult.ok || siteSaveResult.epoch_bumped || siteSaveResult.epoch_warning),
    ),
  );

  let extraEntries = $derived(Object.entries(extraParams));
  let filteredBans = $derived.by(() => {
    const q = banQuery.trim().toLowerCase();
    return (fwdStatus?.entries ?? []).filter((entry) => {
      if (banSourceFilter !== 'all' && entry.source !== banSourceFilter) return false;
      if (!q) return true;
      return entry.ip.toLowerCase().includes(q) || entry.source.toLowerCase().includes(q);
    });
  });

  let keyringState = $derived.by(() => {
    const keys = Object.keys(extraParams).filter((k) => /key|ring|pubkey|sign/i.test(k));
    if (policySignMode === 'off') {
      return { tone: 'neutral', zh: '签名校验已关闭', en: 'Signing disabled' };
    }
    if (keys.length > 0) {
      return { tone: 'ok', zh: `检测到 ${keys.length} 项公钥/签名参数`, en: `${keys.length} keyring param(s) configured` };
    }
    return {
      tone: 'warn',
      zh: '未在模块参数中检测到显式公钥环配置（请确认默认密钥目录）',
      en: 'No explicit keyring param found (using default path)',
    };
  });
</script>

<svelte:window
  onkeydown={(e) => {
    if (e.key === 'Escape') {
      if (alModalOpen) alModalOpen = false;
      else if (alDeleteTarget && !alDeleting) alDeleteTarget = null;
      else if (alRevealedEdgeKey) alRevealedEdgeKey = null;
      else if (alRevealedKey) alRevealedKey = null;
      else if (wlConflict) wlConflict = null;
      else if (flushModalScope && !flushing) flushModalScope = null;
    }
  }}
/>

<div class="pg-page">
  <header class="pg-header">
    <div>
      <h1 class="pg-title">{appState.t.defense.title}</h1>
      <p class="pg-subtitle">{appState.t.defense.subtitle}</p>
    </div>
    <div class="pg-actions">
      <div class="pg-tabs" role="tablist" aria-label={appState.t.defense.title}>
        <button
          type="button"
          role="tab"
          aria-selected={defenseTab === 'policy'}
          class={['pg-tab', { active: defenseTab === 'policy' }]}
          onclick={() => (defenseTab = 'policy')}
        >
          <Icon name="shield" size={14} />
          {isZh ? '5D 策略 & Firewalld' : '5D & Firewalld'}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={defenseTab === 'access-lists'}
          class={['pg-tab', { active: defenseTab === 'access-lists' }]}
          onclick={() => {
            defenseTab = 'access-lists';
            void loadAccessLists();
          }}
        >
          <Icon name="lock" size={14} />
          {isZh ? 'Access Lists / 边缘门禁' : 'Access Lists'}
        </button>
      </div>
      {#if policyStatus && defenseTab === 'policy'}
        <span class={['pg-badge', policyStatus.binary_installed ? 'ok' : 'neutral']}>
          {appState.t.defense.policyBinary}:
          {policyStatus.binary_installed ? appState.t.defense.installed : appState.t.defense.notInstalled}
        </span>
      {/if}
      <button
        type="button"
        class="pg-btn subtle sm"
        onclick={() => {
          if (defenseTab === 'access-lists') {
            void loadAccessLists();
          } else {
            void loadSites();
            void loadScope(scope);
            if (appState.isAdmin) void loadFirewalld();
          }
        }}
      >
        <Icon name="refresh" size={14} />
        {appState.t.common.refresh}
      </button>
    </div>
  </header>

  {#if defenseTab === 'access-lists'}
    <div class="pg-split" style="margin-top:4px">
      <section class="pg-surface stack" style="gap:14px">
        <div class="pg-section-head">
          <div>
            <h2 class="pg-section-title">{isZh ? '边缘门禁列表 (Access Lists)' : 'Edge Access Lists'}</h2>
            <p class="panel-lead">
              {isZh
                ? '复用 OLS 原生 Realm 与 accessControl，支持内网/Cloudflare CIDR 预设、Basic Auth 与哈希 API Key（仅存 $6$ 哈希，不保存明文）。'
                : 'OLS-native Realm & accessControl templates with CIDR presets, Basic Auth, and hashed API keys ($6$ hashes only).'}
            </p>
          </div>
          <button
            type="button"
            class="pg-btn primary sm"
            disabled={!appState.isAdmin}
            title={!appState.isAdmin ? appState.t.roles.accessDeniedDesc : undefined}
            onclick={openALCreate}
          >
            <Icon name="plus" size={13} />
            {isZh ? '新建门禁' : 'New Access List'}
          </button>
        </div>

        {#if alError}
          <div class="pg-alert err">
            <Icon name="error" size={15} />
            <span class="mono">{alError}</span>
          </div>
        {/if}

        {#if alLoading && accessLists.length === 0}
          <div class="pg-empty">{appState.t.common.loading}</div>
        {:else if accessLists.length === 0}
          <div class="pg-empty">
            {isZh ? '尚未创建 Access List，点击右上角「新建门禁」开始。' : 'No Access Lists yet.'}
          </div>
        {:else}
          <div class="pg-table-wrap">
            <table class="pg-table">
              <thead>
                <tr>
                  <th>{isZh ? '名称 / ID' : 'Name / ID'}</th>
                  <th>{isZh ? 'IP 模式' : 'IP Mode'}</th>
                  <th>{isZh ? '凭据' : 'Auth'}</th>
                  <th class="col-right">{appState.t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {#each accessLists as al (al.id)}
                  <tr class={{ 'al-row-selected': alSelected?.id === al.id }}>
                    <td>
                      <button
                        type="button"
                        class="al-pick-btn"
                        onclick={() => selectAccessList(al)}
                      >
                        <strong style="color:var(--ink)">{al.name}</strong>
                        <span class="dim mono" style="font-size:11.5px">{al.id}</span>
                      </button>
                    </td>
                    <td>
                      <span class={['pg-badge mono', al.ip_mode === 'off' ? 'neutral' : al.ip_mode === 'allow' ? 'accent' : 'warn']}>
                        {al.ip_mode}
                      </span>
                      <div class="dim mono" style="font-size:11px">
                        {al.presets?.length ?? 0} preset · {al.ip_cidrs?.length ?? 0} cidr
                      </div>
                    </td>
                    <td class="mono tabular">
                      {al.basic_users?.length ?? 0} user · {(al.api_keys?.length ?? 0) + (al.edge_api_keys?.length ?? 0)} key
                      {#if al.edge_auth_mode === 'native' || al.edge_jwt?.enabled}
                        <div class="row" style="gap:4px; margin-top:4px">
                          {#if al.edge_auth_mode === 'native'}
                            <span class="pg-badge accent">native</span>
                          {/if}
                          {#if al.edge_jwt?.enabled}
                            <span class="pg-badge neutral">JWT</span>
                          {/if}
                        </div>
                      {/if}
                    </td>
                    <td class="col-right">
                      <div class="row" style="gap:4px; justify-content:flex-end">
                        <button type="button" class="pg-btn ghost sm" onclick={() => selectAccessList(al)}>
                          {isZh ? '凭据' : 'Keys'}
                        </button>
                        {#if appState.isAdmin}
                          <button type="button" class="pg-btn ghost sm" onclick={() => openALEdit(al)}>
                            {appState.t.common.edit}
                          </button>
                          <button type="button" class="pg-btn danger sm" onclick={() => (alDeleteTarget = al)}>
                            <Icon name="trash" size={12} />
                          </button>
                        {/if}
                      </div>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </section>

      <aside class="pg-surface stack" style="gap:16px">
        {#if !alSelected}
          <div class="pg-empty">
            {isZh ? '在左侧选择一个 Access List 以管理 Basic Auth 用户与 Hashed API Key。' : 'Select an Access List to manage Basic Auth users and hashed API keys.'}
          </div>
        {:else}
          <div class="pg-section-head">
            <div>
              <h2 class="pg-section-title">{alSelected.name}</h2>
              <div class="dim mono" style="font-size:11.5px">{alSelected.id}</div>
            </div>
            <button type="button" class="pg-btn subtle sm" disabled={!appState.isAdmin} onclick={() => alSelected && openALEdit(alSelected)}>
              {appState.t.common.edit}
            </button>
          </div>

          <!-- Basic Auth Users -->
          <div class="stack" style="gap:8px; padding-top:8px; border-top:1px solid var(--line)">
            <div class="pg-field-label">{isZh ? 'Basic Auth 用户（仅存储 $6$ 哈希）' : 'Basic Auth Users ($6$ hash only)'}</div>
            {#if appState.isAdmin}
              <form class="al-inline-form" onsubmit={handleALAddUser}>
                <input class="pg-input mono" bind:value={alNewUser} placeholder="username" required />
                <input class="pg-input mono" type="password" bind:value={alNewPass} placeholder="password" required />
                <input class="pg-input" bind:value={alNewUserNote} placeholder={isZh ? '备注' : 'note'} />
                <button type="submit" class="pg-btn primary sm" disabled={alUserBusy}>
                  <Icon name="plus" size={12} />
                  {isZh ? '添加' : 'Add'}
                </button>
              </form>
            {/if}
            {#if alSelected.basic_users?.length}
              <div class="al-list">
                {#each alSelected.basic_users as u (u.username)}
                  <div class="al-list-row mono">
                    <span>{u.username}</span>
                    <span class="dim" style="font-size:11.5px;flex:1">{u.note || ''}</span>
                    {#if appState.isAdmin}
                      <button type="button" class="pg-btn ghost sm" disabled={alUserBusy} onclick={() => void handleALDeleteUser(u.username)}>
                        <Icon name="trash" size={12} />
                      </button>
                    {/if}
                  </div>
                {/each}
              </div>
            {/if}
          </div>

          <!-- Hashed API Keys -->
          <div class="stack" style="gap:8px; padding-top:12px; border-top:1px solid var(--line)">
            <div class="pg-field-label">{isZh ? 'Hashed API Keys（Basic Auth 机器凭据）' : 'Hashed API Keys'}</div>
            {#if appState.isAdmin}
              <form class="row" style="gap:8px" onsubmit={handleALCreateKey}>
                <input class="pg-input" style="flex:1" bind:value={alNewKeyLabel} placeholder={isZh ? 'Key 标签，如 ci-probe' : 'Key label (e.g. ci-probe)'} />
                <button type="submit" class="pg-btn primary sm" disabled={alKeyBusy}>
                  <Icon name="key" size={12} />
                  {isZh ? '签发 Key' : 'Issue Key'}
                </button>
              </form>
            {/if}
            {#if alSelected.api_keys?.length}
              <div class="al-list">
                {#each alSelected.api_keys as k (k.id)}
                  <div class="al-list-row mono">
                    <span class="pg-badge neutral">{k.id}</span>
                    <span style="flex:1;font-size:12px">{k.label || '—'}</span>
                    {#if appState.isAdmin}
                      <button type="button" class="pg-btn danger sm" disabled={alKeyBusy} onclick={() => void handleALDeleteKey(k.id)}>
                        {isZh ? '吊销' : 'Revoke'}
                      </button>
                    {/if}
                  </div>
                {/each}
              </div>
            {/if}
          </div>

          <!-- v3.4.0: Native Edge Auth (X-API-Key / Bearer / JWT) -->
          <div class="stack" style="gap:10px; padding-top:12px; border-top:1px solid var(--line)">
            <div class="pg-section-head">
              <div class="pg-field-label">
                {isZh ? 'Native Edge Auth (X-API-Key / Bearer / JWT)' : 'Native Edge Auth (X-API-Key / Bearer / JWT)'}
              </div>
              <span class={['pg-badge mono', alEdgeMode === 'native' ? 'accent' : 'neutral']}>
                {alEdgeMode}
              </span>
            </div>

            {#if alEdgeErr}
              <div class="pg-alert err" style="font-size:12px">
                <Icon name="error" size={14} />
                <span>{alEdgeErr}</span>
              </div>
            {/if}

            <form class="stack" style="gap:8px" onsubmit={handleSaveEdgeAuth}>
              <div class="grid-2" style="gap:8px">
                <div class="pg-field">
                  <label class="pg-field-label" for="edge-auth-mode">{isZh ? '模式' : 'Mode'}</label>
                  <select id="edge-auth-mode" class="pg-select mono" bind:value={alEdgeMode} disabled={!appState.isAdmin}>
                    <option value="off">off</option>
                    <option value="native">native (.htaccess)</option>
                  </select>
                </div>
                <div class="pg-field">
                  <label class="pg-field-label" for="edge-key-header">{isZh ? '自定义请求头' : 'API Key Header'}</label>
                  <input
                    id="edge-key-header"
                    class="pg-input mono"
                    bind:value={alEdgeHeader}
                    placeholder="X-API-Key"
                    disabled={!appState.isAdmin}
                  />
                </div>
              </div>
              <span class="pg-field-hint">
                {isZh
                  ? '默认同时接受 X-API-Key 与 Authorization: Bearer；仅写入 SHA-256 哈希，不保存明文。'
                  : 'Accepts X-API-Key and Authorization: Bearer by default; only SHA-256 verifiers are written.'}
              </span>

              <div class="edge-jwt-box stack" style="gap:8px">
                <label class="pg-switch">
                  <input type="checkbox" bind:checked={alJwtEnabled} disabled={!appState.isAdmin} />
                  <span class="pg-switch-track"></span>
                  <span class="mono" style="font-size:12px">{isZh ? '启用 EdgeJwtVerify 验签' : 'Enable EdgeJwtVerify'}</span>
                </label>

                {#if alJwtEnabled}
                  <div class="pg-field">
                    <label class="pg-field-label" for="edge-jwt-mode">{isZh ? 'JWT 算法与密钥源' : 'JWT Mode'}</label>
                    <select id="edge-jwt-mode" class="pg-select mono" bind:value={alJwtMode} disabled={!appState.isAdmin}>
                      <option value="eddsa">eddsa (Ed25519 public key)</option>
                      <option value="hs256_file">hs256_file (external file outside webroot)</option>
                    </select>
                  </div>

                  {#if alJwtMode === 'eddsa'}
                    <div class="pg-field">
                      <label class="pg-field-label" for="edge-jwt-pub">{isZh ? 'Ed25519 公钥 (43 位 Base64URL)' : 'Ed25519 Public Key (43-char base64url)'}</label>
                      <input
                        id="edge-jwt-pub"
                        class="pg-input mono"
                        bind:value={alJwtPubKey}
                        placeholder="43-char unpadded base64url pubkey"
                        disabled={!appState.isAdmin}
                      />
                    </div>
                  {:else}
                    <div class="pg-field">
                      <label class="pg-field-label" for="edge-jwt-file">{isZh ? 'HS256 密钥文件路径' : 'HS256 Secret File Path'}</label>
                      <input
                        id="edge-jwt-file"
                        class="pg-input mono"
                        bind:value={alJwtSecretFile}
                        placeholder="/usr/local/lsws/conf/vhosts/site/jwt.key"
                        disabled={!appState.isAdmin}
                      />
                      <span class="pg-field-hint">
                        {isZh
                          ? '严禁内联对称密钥；文件必须位于 OLS conf/ 下且在 webroot 之外（0600，>=32B）。'
                          : 'Inline HS256 secrets are forbidden; file must reside under OLS conf/ outside webroot (0600, >=32B).'}
                      </span>
                    </div>
                  {/if}

                  <div class="grid-2" style="gap:8px">
                    <div class="pg-field">
                      <label class="pg-field-label" for="edge-jwt-iss">Issuer (iss)</label>
                      <input id="edge-jwt-iss" class="pg-input mono" bind:value={alJwtIssuer} placeholder="https://auth.example.com" disabled={!appState.isAdmin} />
                    </div>
                    <div class="pg-field">
                      <label class="pg-field-label" for="edge-jwt-aud">Audience (aud)</label>
                      <input id="edge-jwt-aud" class="pg-input mono" bind:value={alJwtAudience} placeholder="api.example.com" disabled={!appState.isAdmin} />
                    </div>
                  </div>
                  <div class="grid-2" style="gap:8px">
                    <div class="pg-field">
                      <label class="pg-field-label" for="edge-jwt-leeway">Leeway (s)</label>
                      <input id="edge-jwt-leeway" class="pg-input mono tabular" type="number" min="0" max="300" bind:value={alJwtLeeway} disabled={!appState.isAdmin} />
                    </div>
                    <div class="pg-field">
                      <label class="pg-field-label" for="edge-jwt-hdr">{isZh ? 'JWT 请求头' : 'JWT Header'}</label>
                      <input id="edge-jwt-hdr" class="pg-input mono" bind:value={alJwtHeader} placeholder="Authorization" disabled={!appState.isAdmin} />
                    </div>
                  </div>
                {/if}
              </div>

              {#if appState.isAdmin}
                <button type="submit" class="pg-btn subtle sm" disabled={alEdgeSaving}>
                  <Icon name="check" size={12} />
                  {alEdgeSaving ? appState.t.common.saving : isZh ? '保存 Edge Auth 配置' : 'Save Edge Auth Settings'}
                </button>
              {/if}
            </form>

            {#if appState.isAdmin}
              <form class="edge-key-form" onsubmit={handleALCreateEdgeKey}>
                <input
                  class="pg-input mono"
                  bind:value={alEdgeKeyLabel}
                  placeholder={isZh ? 'label（如 mobile-app）' : 'label (e.g. mobile-app)'}
                />
                <input
                  class="pg-input mono"
                  bind:value={alEdgeKeyRate}
                  placeholder={isZh ? '限速 100/60s' : 'rate 100/60s'}
                />
                <button type="submit" class="pg-btn primary sm" disabled={alEdgeKeyBusy}>
                  <Icon name="key" size={12} />
                  {isZh ? '签发' : 'Issue'}
                </button>
              </form>
            {/if}

            {#if alSelected.edge_api_keys?.length}
              <div class="al-list">
                {#each alSelected.edge_api_keys as ek (ek.id)}
                  <div class="al-list-row mono" style="flex-wrap:wrap">
                    <span class="pg-badge accent">{ek.id}</span>
                    <span style="flex:1;font-size:12px">{ek.label || '—'}</span>
                    {#if ek.rate_limit}
                      <span class="pg-badge neutral tabular">{ek.rate_limit}</span>
                    {/if}
                    {#if appState.isAdmin}
                      <button type="button" class="pg-btn danger sm" disabled={alEdgeKeyBusy} onclick={() => void handleALDeleteEdgeKey(ek.id)}>
                        {isZh ? '吊销' : 'Revoke'}
                      </button>
                    {/if}
                  </div>
                {/each}
              </div>
            {/if}
          </div>
        {/if}
      </aside>
    </div>
  {:else}

  <!-- Scope Switcher Bar -->
  <section class="pg-surface scope-bar">
    <div class="scope-row">
      <div class="scope-picker">
        <label class="pg-field-label" for="def-scope-select">
          {isZh ? '策略作用域' : 'Policy Scope'}
        </label>
        <select
          id="def-scope-select"
          class="pg-select scope-select mono"
          value={scope}
          onchange={(e) => switchScope((e.currentTarget as HTMLSelectElement).value)}
        >
          {#if appState.isAdmin}
            <option value="global">
              {isZh ? '全局默认 (module litehttpd_htaccess param)' : 'Global Defaults (module litehttpd_htaccess)'}
            </option>
          {/if}
          {#each sites as s (s.name)}
            <option value={s.name}>
              {s.name} ({s.domain}) — {isZh ? '.htaccess 受控区块覆写' : '.htaccess managed override'}
            </option>
          {/each}
        </select>
      </div>

      <div class="scope-meta">
        {#if etag}
          <span class="pg-badge neutral mono">ETag {shortHash(etag, 10)}</span>
        {/if}
        {#if scope !== 'global'}
          <span class={['pg-badge', hasSiteBlock ? 'accent' : 'neutral']}>
            {hasSiteBlock
              ? isZh
                ? '已有受控覆写区块'
                : 'Managed block active'
              : isZh
                ? '当前继承全局默认'
                : 'Inherits global defaults'}
          </span>
        {/if}
      </div>
    </div>

    <div class="precedence-banner">
      <Icon name="info" size={14} />
      <span>
        {#if isZh}
          生效优先级：<strong>单站点 .htaccess 显式指令</strong> &gt; <strong>module litehttpd_htaccess 全局 param</strong> &gt; <strong>内置默认</strong>
          {#if htaccessPath}
            · 目标文件 <code class="mono">{htaccessPath}</code>
          {/if}
        {:else}
          Precedence: <strong>Site .htaccess explicit directives</strong> &gt; <strong>module litehttpd_htaccess global param</strong> &gt; <strong>Built-in defaults</strong>
          {#if htaccessPath}
            · Target <code class="mono">{htaccessPath}</code>
          {/if}
        {/if}
      </span>
    </div>
  </section>

  <!-- One-Click Scenario Preset Strip -->
  <section class="preset-strip" aria-label={appState.t.defense.presetLabel}>
    <span class="preset-label">{appState.t.defense.presetLabel}</span>
    <div class="preset-chips">
      {#each PRESET_ORDER as pid (pid)}
        <button
          type="button"
          class={['pg-chip', 'preset-chip', { active: activePreset === pid }]}
          aria-pressed={activePreset === pid}
          title={isZh ? PRESETS[pid].descZh : PRESETS[pid].descEn}
          onclick={() => applyPreset(pid)}
        >
          <span>{isZh ? PRESETS[pid].labelZh : PRESETS[pid].labelEn}</span>
          <span class="preset-desc">{isZh ? PRESETS[pid].descZh : PRESETS[pid].descEn}</span>
        </button>
      {/each}
    </div>
  </section>

  {#if warning}
    <div class="pg-alert warn" style="margin-bottom:16px">
      <Icon name="warn" size={15} />
      <span>{warning}</span>
    </div>
  {/if}
  {#if defenseError}
    <div class="pg-alert err" style="margin-bottom:16px">
      <Icon name="error" size={15} />
      <span>{defenseError}</span>
      <button type="button" class="pg-btn sm subtle" onclick={() => void loadScope(scope)}>
        {appState.t.common.reloadLatest}
      </button>
    </div>
  {/if}

  <div class="pg-split">
    <!-- Left Column: 5 Visual Defense Panels -->
    <div class="defense-left">
      {#if loading}
        <div class="pg-empty">{appState.t.common.loading}</div>
      {:else}
        <!-- Panel 1: Bot Challenge & ALTCHA PoW -->
        <section class="pg-surface defense-panel">
          <div class="panel-top">
            <div>
              <h2 class="pg-section-title">
                <Icon name="shield" size={16} />
                {isZh ? '1. Bot Challenge 与 ALTCHA PoW' : '1. Bot Challenge & ALTCHA PoW'}
              </h2>
              <p class="panel-lead">
                {isZh
                  ? '在边缘通过工作量证明（内置 JS 或自托管 ALTCHA v1）拦截自动化脚本，无需第三方验证码。'
                  : 'Block automated scrapers at the edge with built-in JS PoW or self-hosted ALTCHA v1—no external captchas.'}
              </p>
            </div>
            <label class="pg-switch">
              <input
                type="checkbox"
                bind:checked={policy.bot_enabled}
                onchange={onPolicyEdited}
              />
              <span class="pg-switch-track"></span>
              <span class="switch-text">{policy.bot_enabled ? appState.t.common.enabled : appState.t.common.disabled}</span>
            </label>
          </div>

          <div class={['panel-fields', { dimmed: !policy.bot_enabled }]}>
            <div class="grid-3">
              <div class="pg-field">
                <div class="pg-field-label">
                  <label for="bc-mode">{isZh ? '触发模式' : 'Mode'}</label>
                  <FieldHint fieldKey="BotChallengeMode" />
                </div>
                <select id="bc-mode" class="pg-select" bind:value={policy.bot_mode} onchange={onPolicyEdited}>
                  <option value="on-demand">on-demand ({isZh ? '按需触发' : 'Suspicious only'})</option>
                  <option value="always">always ({isZh ? '全量触发' : 'Challenge all'})</option>
                </select>
              </div>

              <div class="pg-field">
                <div class="pg-field-label">
                  <label for="bc-provider">{isZh ? '挑战引擎' : 'Provider'}</label>
                  <FieldHint fieldKey="BotChallengeProvider" />
                </div>
                <select id="bc-provider" class="pg-select" bind:value={policy.bot_provider} onchange={onPolicyEdited}>
                  <option value="builtin">builtin (JS PoW)</option>
                  <option value="altcha">altcha (ALTCHA v1)</option>
                </select>
              </div>

              <div class="pg-field">
                <label class="pg-field-label" for="bc-preset">{isZh ? '场景预设' : 'Preset'}</label>
                <select id="bc-preset" class="pg-select" bind:value={policy.bot_preset} onchange={onPolicyEdited}>
                  <option value="">{isZh ? '无' : 'None'}</option>
                  <option value="wp-login">wp-login</option>
                  <option value="wp-dynamic">wp-dynamic</option>
                  <option value="ai-bots">ai-bots</option>
                </select>
                {#if policy.bot_preset === 'wp-dynamic'}
                  <span class="pg-field-hint">
                    {isZh
                      ? '保护高耗时 WordPress 动态入口（/wp-login.php、/xmlrpc.php、/wp-comments-post.php、/wp-json/wp/v2/、?s=、?wc-ajax=），不误伤 WooCommerce Webhook 且绝不信任可伪造 Cookie。'
                      : 'Protects high-cost WordPress dynamic endpoints (/wp-login.php, /xmlrpc.php, /wp-comments-post.php, /wp-json/wp/v2/, ?s=, ?wc-ajax=) without breaking WooCommerce webhooks or trusting forgeable cookies.'}
                  </span>
                {/if}
              </div>
            </div>

            <div class="pg-field">
              <div class="pg-field-label">
                <label for="bc-diff">
                  {isZh ? 'PoW 难度位数' : 'Difficulty Bits'}: <strong class="mono">{policy.bot_difficulty}</strong>
                </label>
                <span class="diff-est mono">{estimatePowHint(policy.bot_difficulty)}</span>
              </div>
              <input
                id="bc-diff"
                class="pg-range"
                type="range"
                min="8"
                max="24"
                step="1"
                bind:value={policy.bot_difficulty}
                oninput={onPolicyEdited}
              />
              <div class="range-ticks mono dim">
                <span>8</span><span>12</span><span>16</span><span>20</span><span>24</span>
              </div>
            </div>

            <div class="grid-3">
              <div class="pg-field">
                <div class="pg-field-label">
                  <label for="bc-ttl">{isZh ? '放行 TTL (秒)' : 'Clearance TTL (s)'}</label>
                  <FieldHint fieldKey="BotChallengeTTL" />
                </div>
                <input
                  id="bc-ttl"
                  class="pg-input mono tabular"
                  type="number"
                  min="0"
                  max="2592000"
                  bind:value={policy.bot_ttl}
                  oninput={onPolicyEdited}
                />
              </div>

              <div class="pg-field">
                <div class="pg-field-label">
                  <label for="bc-action">{isZh ? '失败处置' : 'Failure Action'}</label>
                  <FieldHint fieldKey="BotChallengeAction" />
                </div>
                <select id="bc-action" class="pg-select" bind:value={policy.bot_action} onchange={onPolicyEdited}>
                  <option value="challenge">challenge ({isZh ? '继续质询' : 'Show gate'})</option>
                  <option value="deny">deny ({isZh ? '直接 403 拒绝' : 'Return 403'})</option>
                </select>
              </div>

              <div class="pg-field">
                <div class="pg-field-label">
                  <label for="bc-esc">{isZh ? '升级至 Firewalld' : 'Escalate'}</label>
                  <FieldHint fieldKey="BotChallengeEscalate" />
                </div>
                <select id="bc-esc" class="pg-select" bind:value={policy.bot_escalate} onchange={onPolicyEdited}>
                  <option value="none">none ({isZh ? '仅内存限流' : 'SHM only'})</option>
                  <option value="firewall">firewall ({isZh ? '自动上报封禁' : 'Firewalld ban'})</option>
                </select>
              </div>
            </div>

            {#if policy.bot_provider === 'altcha'}
              <div class="sub-divider">
                <div class="grid-2">
                  <div class="pg-field">
                    <div class="pg-field-label">
                      <label for="altcha-max">ALTCHA MaxNumber</label>
                      <FieldHint fieldKey="AltchaMaxNumber" />
                    </div>
                    <input
                      id="altcha-max"
                      class="pg-input mono tabular"
                      type="number"
                      min="1000"
                      max="10000000"
                      step="1000"
                      bind:value={policy.altcha_max_number}
                      oninput={onPolicyEdited}
                    />
                  </div>
                  <div class="pg-field" style="justify-content:center">
                    <span class="pg-field-label">{isZh ? '无感自动解算 (AltchaInvisible)' : 'Invisible Auto-Solve'}</span>
                    <label class="pg-switch">
                      <input
                        type="checkbox"
                        bind:checked={policy.altcha_invisible}
                        onchange={onPolicyEdited}
                      />
                      <span class="pg-switch-track"></span>
                      <span class="switch-text">
                        {policy.altcha_invisible
                          ? isZh
                            ? '开启：用户无感知自动通过'
                            : 'On: auto-solve silently'
                          : isZh
                            ? '关闭：展示复选交互页'
                            : 'Off: show interactive widget'}
                      </span>
                    </label>
                  </div>
                </div>
              </div>
            {/if}
          </div>
        </section>

        <!-- Panel 2: RateLimit & BruteForce -->
        <section class="pg-surface defense-panel">
          <div class="panel-top">
            <div>
              <h2 class="pg-section-title">
                <Icon name="zap" size={16} />
                {isZh ? '2. RateLimit 限速与暴力破解防护' : '2. RateLimit & Brute-Force Protection'}
              </h2>
              <p class="panel-lead">
                {isZh
                  ? '在无锁共享内存层按源 IP 计数限速，并针对登录路径防撞库爆破。'
                  : 'Lock-free SHM per-IP request throttling and targeted brute-force mitigation on login endpoints.'}
              </p>
            </div>
          </div>

          <div class="sub-block">
            <div class="sub-head">
              <div class="sub-title-row">
                <strong>RateLimit</strong>
                <FieldHint fieldKey="RateLimit" />
              </div>
              <label class="pg-switch">
                <input type="checkbox" bind:checked={policy.rate_limit_enabled} onchange={onPolicyEdited} />
                <span class="pg-switch-track"></span>
                <span class="switch-text">{policy.rate_limit_enabled ? appState.t.common.enabled : appState.t.common.disabled}</span>
              </label>
            </div>
            <div class={['grid-2', { dimmed: !policy.rate_limit_enabled }]}>
              <div class="pg-field">
                <label class="pg-field-label" for="rl-count">{isZh ? '允许请求数 (N)' : 'Max Requests (N)'}</label>
                <input
                  id="rl-count"
                  class="pg-input mono tabular"
                  type="number"
                  min="1"
                  bind:value={policy.rate_limit_count}
                  oninput={onPolicyEdited}
                />
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="rl-win">{isZh ? '统计窗口秒数 (W)' : 'Window Seconds (W)'}</label>
                <input
                  id="rl-win"
                  class="pg-input mono tabular"
                  type="number"
                  min="1"
                  bind:value={policy.rate_limit_window}
                  oninput={onPolicyEdited}
                />
              </div>
            </div>
          </div>

          <div class="sub-divider">
            <div class="sub-head">
              <div class="sub-title-row">
                <strong>BruteForceProtection</strong>
                <FieldHint fieldKey="BruteForceProtection" />
              </div>
              <label class="pg-switch">
                <input type="checkbox" bind:checked={policy.brute_force_enabled} onchange={onPolicyEdited} />
                <span class="pg-switch-track"></span>
                <span class="switch-text">{policy.brute_force_enabled ? appState.t.common.enabled : appState.t.common.disabled}</span>
              </label>
            </div>
            <div class={['panel-fields', { dimmed: !policy.brute_force_enabled }]}>
              <div class="grid-3">
                <div class="pg-field">
                  <label class="pg-field-label" for="bf-att">{isZh ? '最大失败次数' : 'Max Attempts'}</label>
                  <input
                    id="bf-att"
                    class="pg-input mono tabular"
                    type="number"
                    min="1"
                    bind:value={policy.brute_force_attempts}
                    oninput={onPolicyEdited}
                  />
                </div>
                <div class="pg-field">
                  <label class="pg-field-label" for="bf-win">{isZh ? '窗口秒数' : 'Window (s)'}</label>
                  <input
                    id="bf-win"
                    class="pg-input mono tabular"
                    type="number"
                    min="1"
                    bind:value={policy.brute_force_window}
                    oninput={onPolicyEdited}
                  />
                </div>
                <div class="pg-field">
                  <label class="pg-field-label" for="bf-act">{isZh ? '处置动作' : 'Action'}</label>
                  <select id="bf-act" class="pg-select" bind:value={policy.brute_force_action} onchange={onPolicyEdited}>
                    {#each BF_ACTIONS as a (a.val)}
                      <option value={a.val}>{isZh ? a.zh : a.en}</option>
                    {/each}
                  </select>
                </div>
              </div>
              {#if scope !== 'global'}
                <div class="pg-field">
                  <label class="pg-field-label" for="bf-path">
                    {isZh ? '保护路径（如 /wp-login.php）' : 'Protect Path (e.g. /wp-login.php)'}
                  </label>
                  <input
                    id="bf-path"
                    class="pg-input mono"
                    type="text"
                    placeholder="/wp-login.php"
                    bind:value={policy.brute_force_protect_path}
                    oninput={onPolicyEdited}
                  />
                </div>
              {/if}
            </div>
          </div>
        </section>

        <!-- Panel 3: AI Policy & Verified Bot (RFC 9421) -->
        <section class="pg-surface defense-panel">
          <div class="panel-top">
            <div>
              <h2 class="pg-section-title">
                <Icon name="globe" size={16} />
                {isZh ? '3. AI Policy 与 Verified Bot (RFC 9421)' : '3. AI Policy & Verified Bot (RFC 9421)'}
              </h2>
              <p class="panel-lead">
                {isZh
                  ? '区分搜索索引、模型训练与 RAG 检索三类爬虫权限，结合 RFC 9421 签名识别伪造 UA。'
                  : 'Set distinct rules for search indexing, training, and RAG retrieval; verify crawler identity via RFC 9421 & CIDR.'}
              </p>
            </div>
            <label class="pg-switch">
              <input type="checkbox" bind:checked={policy.ai_policy_enabled} onchange={onPolicyEdited} />
              <span class="pg-switch-track"></span>
              <span class="switch-text">{policy.ai_policy_enabled ? appState.t.common.enabled : appState.t.common.disabled}</span>
            </label>
          </div>

          <div class={['panel-fields', { dimmed: !policy.ai_policy_enabled }]}>
            <div class="matrix">
              <div class="matrix-row">
                <div class="matrix-name">
                  <strong class="mono">search</strong>
                  <span>{isZh ? '搜索引擎索引' : 'Search indexing'}</span>
                </div>
                <div class="matrix-actions">
                  {#each AI_ACTIONS as act (act.val)}
                    <button
                      type="button"
                      class={['pg-chip', { active: normalizeAIAction(policy.ai_search) === act.val }]}
                      aria-pressed={normalizeAIAction(policy.ai_search) === act.val}
                      onclick={() => {
                        policy.ai_search = act.val;
                        onPolicyEdited();
                      }}
                    >
                      {isZh ? act.zh : act.en}
                    </button>
                  {/each}
                </div>
              </div>

              <div class="matrix-row">
                <div class="matrix-name">
                  <strong class="mono">ai-train</strong>
                  <span>{isZh ? '大模型训练抓取' : 'Model training'}</span>
                </div>
                <div class="matrix-actions">
                  {#each AI_ACTIONS as act (act.val)}
                    <button
                      type="button"
                      class={['pg-chip', { active: normalizeAIAction(policy.ai_train) === act.val }]}
                      aria-pressed={normalizeAIAction(policy.ai_train) === act.val}
                      onclick={() => {
                        policy.ai_train = act.val;
                        onPolicyEdited();
                      }}
                    >
                      {isZh ? act.zh : act.en}
                    </button>
                  {/each}
                </div>
              </div>

              <div class="matrix-row">
                <div class="matrix-name">
                  <strong class="mono">ai-input</strong>
                  <span>{isZh ? 'RAG 实时检索引用' : 'RAG live retrieval'}</span>
                </div>
                <div class="matrix-actions">
                  {#each AI_ACTIONS as act (act.val)}
                    <button
                      type="button"
                      class={['pg-chip', { active: normalizeAIAction(policy.ai_input) === act.val }]}
                      aria-pressed={normalizeAIAction(policy.ai_input) === act.val}
                      onclick={() => {
                        policy.ai_input = act.val;
                        onPolicyEdited();
                      }}
                    >
                      {isZh ? act.zh : act.en}
                    </button>
                  {/each}
                </div>
              </div>
            </div>

            <div class="grid-2">
              <div class="pg-field">
                <span class="pg-field-label">Content-Signal {isZh ? '响应头' : 'Header'}</span>
                <label class="pg-switch">
                  <input type="checkbox" bind:checked={policy.ai_signal} onchange={onPolicyEdited} />
                  <span class="pg-switch-track"></span>
                  <span class="switch-text">
                    {policy.ai_signal ? 'AIPolicySignal On' : 'AIPolicySignal Off'}
                  </span>
                </label>
              </div>
              <div class="pg-field">
                <div class="pg-field-label">
                  <label for="ai-verify">{isZh ? '防伪造策略' : 'Spoof Verification'}</label>
                  <FieldHint fieldKey="AIPolicyVerify" />
                </div>
                <select id="ai-verify" class="pg-select" bind:value={policy.ai_verify} onchange={onPolicyEdited}>
                  <option value="Off">Off ({isZh ? '不校验' : 'Disabled'})</option>
                  <option value="spoof-deny">spoof-deny ({isZh ? '伪造直接 403' : 'Deny spoofed'})</option>
                  <option value="spoof-challenge">spoof-challenge ({isZh ? '伪造触发挑战' : 'Challenge spoofed'})</option>
                  <option value="require-verified">require-verified ({isZh ? '必须通过签名/CIDR' : 'Require verified'})</option>
                </select>
              </div>
            </div>

            {#if scope !== 'global'}
              <div class="pg-field">
                <label class="pg-field-label" for="ai-license">
                  {isZh ? 'RSL 许可证 URL（可选）' : 'RSL License URL (optional)'}
                </label>
                <input
                  id="ai-license"
                  class="pg-input mono"
                  type="url"
                  placeholder="https://example.com/rsl.xml"
                  bind:value={policy.ai_license}
                  oninput={onPolicyEdited}
                />
              </div>
            {/if}
          </div>

          <div class="sub-divider">
            <div class="sub-head">
              <div class="sub-title-row">
                <strong>VerifiedBot (RFC 9421 / CIDR)</strong>
                <FieldHint fieldKey="VerifiedBot" />
              </div>
              <label class="pg-switch">
                <input type="checkbox" bind:checked={policy.verified_bot_enabled} onchange={onPolicyEdited} />
                <span class="pg-switch-track"></span>
                <span class="switch-text">{policy.verified_bot_enabled ? appState.t.common.enabled : appState.t.common.disabled}</span>
              </label>
            </div>
            <div class={['pg-field', { dimmed: !policy.verified_bot_enabled }]}>
              <div class="pg-field-label">
                <label for="vb-policy">{isZh ? '签名严格度' : 'Signature Policy'}</label>
                <FieldHint fieldKey="VerifiedBotSigPolicy" />
              </div>
              <select
                id="vb-policy"
                class="pg-select"
                style="max-width:340px"
                bind:value={policy.verified_bot_sig_policy}
                onchange={onPolicyEdited}
              >
                <option value="compat">compat ({isZh ? '兼容官方 CIDR 验证' : 'Allow CIDR-verified'})</option>
                <option value="strict">strict ({isZh ? '严格要求 RFC 9421 签名' : 'Require RFC 9421'})</option>
              </select>
            </div>
          </div>
        </section>

        <!-- Panel 4: Global PolicySign & Stat Cache OR Site WAF Bridge -->
        <section class="pg-surface defense-panel">
          {#if scope === 'global'}
            <div class="panel-top">
              <div>
                <h2 class="pg-section-title">
                  <Icon name="lock" size={16} />
                  {isZh ? '4. Ed25519 策略签名与热路径缓存' : '4. Ed25519 Policy Signing & Stat Cache'}
                </h2>
                <p class="panel-lead">
                  {isZh
                    ? '控制模块总开关、.htaccess Ed25519 签名验证策略以及 stat 元数据热路径缓存 TTL。'
                    : 'Module master switch, Ed25519 .htaccess signature enforcement, and stat metadata hot-path cache TTL.'}
                </p>
              </div>
              <label class="pg-switch">
                <input
                  type="checkbox"
                  checked={moduleEnabled === '1'}
                  onchange={(e) => {
                    moduleEnabled = (e.currentTarget as HTMLInputElement).checked ? '1' : '0';
                    onPolicyEdited();
                  }}
                />
                <span class="pg-switch-track"></span>
                <span class="switch-text">ls_enabled = {moduleEnabled}</span>
              </label>
            </div>

            <div class="grid-2">
              <div class="pg-field">
                <label class="pg-field-label" for="sign-mode">
                  {isZh ? 'PolicySignMode 签名模式' : 'PolicySignMode'}
                </label>
                <select id="sign-mode" class="pg-select" bind:value={policySignMode} onchange={onPolicyEdited}>
                  <option value="off">off ({isZh ? '关闭验签' : 'Disabled'})</option>
                  <option value="warn">warn ({isZh ? '验签失败仅告警' : 'Warn on mismatch'})</option>
                  <option value="enforce">enforce ({isZh ? '强制验签并回退 LKG' : 'Enforce & LKG fallback'})</option>
                  <option value="shadow">shadow ({isZh ? '影子采样记录' : 'Shadow audit'})</option>
                </select>
                <div class="keyring-row">
                  <span class={['pg-badge', keyringState.tone]}>
                    {isZh ? keyringState.zh : keyringState.en}
                  </span>
                </div>
              </div>

              <div class="pg-field">
                <div class="pg-field-label">
                  <label for="stat-ttl">
                    HTACCESS_STAT_CACHE_TTL_MS: <strong class="mono">{statCacheTTL || '0'}ms</strong>
                  </label>
                  <FieldHint fieldKey="HTAccessStatCacheTTL" currentVal={statCacheTTL} />
                </div>
                <input
                  id="stat-ttl"
                  class="pg-range"
                  type="range"
                  min="0"
                  max="5000"
                  step="100"
                  value={Number.parseInt(statCacheTTL || '0', 10) || 0}
                  oninput={(e) => {
                    statCacheTTL = (e.currentTarget as HTMLInputElement).value;
                    onPolicyEdited();
                  }}
                />
                <div class="preset-chips">
                  {#each STAT_CACHE_PRESETS as sp (sp.value)}
                    <button
                      type="button"
                      class={['pg-chip', { active: String(statCacheTTL) === sp.value }]}
                      onclick={() => {
                        statCacheTTL = sp.value;
                        onPolicyEdited();
                      }}
                    >
                      {isZh ? sp.labelZh : sp.labelEn}
                    </button>
                  {/each}
                </div>
              </div>
            </div>

            {#if extraEntries.length > 0}
              <div class="sub-divider">
                <div class="pg-field-label" style="margin-bottom:6px">
                  {appState.t.defense.extraParams}
                </div>
                <div class="preset-chips">
                  {#each extraEntries as [k, v] (k)}
                    <span class="pg-badge neutral mono">{k}={v}</span>
                  {/each}
                </div>
              </div>
            {/if}
          {:else}
            <div class="panel-top">
              <div>
                <h2 class="pg-section-title">
                  <Icon name="lock" size={16} />
                  {isZh ? '4. WAF 桥接（ModSecurity SecRuleEngine）' : '4. WAF Bridge (ModSecurity SecRuleEngine)'}
                </h2>
                <p class="panel-lead">
                  {isZh
                    ? '为当前站点单独设置 ModSecurity 引擎模式，首次启用建议先选 DetectionOnly 观察误报。'
                    : 'Override ModSecurity mode for this site; start with DetectionOnly to review false positives.'}
                </p>
              </div>
              <FieldHint fieldKey="SecRuleEngine" />
            </div>

            <div class="pg-field" style="max-width:380px">
              <label class="pg-field-label" for="waf-mode">SecRuleEngine</label>
              <select id="waf-mode" class="pg-select" bind:value={policy.sec_rule_engine} onchange={onPolicyEdited}>
                <option value="">{isZh ? '默认继承（不写入此指令）' : 'Inherit default (omit)'}</option>
                <option value="On">On ({isZh ? '启用拦截' : 'Blocking mode'})</option>
                <option value="DetectionOnly">DetectionOnly ({isZh ? '仅记录告警' : 'Log only'})</option>
                <option value="Off">Off ({isZh ? '关闭 WAF' : 'Disabled'})</option>
              </select>
            </div>
          {/if}
        </section>
      {/if}

      <!-- Panel 5: Firewalld Live Bans (Admin Only) -->
      {#if appState.isAdmin}
      <section class="pg-surface defense-panel">
        <div class="panel-top">
          <div>
            <h2 class="pg-section-title">
              <Icon name="activity" size={16} />
              {isZh ? '5. Firewalld 实时封禁管理' : '5. Firewalld Live Bans'}
            </h2>
            <p class="panel-lead">
              {isZh
                ? '连接 litehttpd-firewalld 守护进程，按来源筛选、快速封禁/解封 IP 或 CIDR，以及按来源一键清理。'
                : 'Live UDS control for litehttpd-firewalld: filter by source, ban/unban IP or CIDR, and flush safely.'}
            </p>
          </div>
          <div class="status-pills">
            {#if fwdStatus}
              <span class="pg-badge ok">{appState.t.defense.fwdOnline}</span>
              <span class="pg-badge neutral mono">{fwdStatus.backend}</span>
              <span class="pg-badge neutral mono tabular">{fmtDuration(fwdStatus.uptime_secs)}</span>
            {:else if !fwdLoading}
              <span class="pg-badge warn">{appState.t.defense.fwdOffline}</span>
            {/if}
          </div>
        </div>

        {#if fwdError}
          <div class="pg-alert warn">
            <Icon name="warn" size={15} />
            <span class="mono">{fwdError}</span>
          </div>
        {/if}

        {#if fwdStatus}
          <div class="ban-stats">
            <div class="ban-stat">
              <span class="dim">{appState.t.defense.fwdActiveIps}</span>
              <strong class="mono tabular">{fmtNum(fwdStatus.active_count)}</strong>
            </div>
            <div class="ban-stat">
              <span class="dim">{appState.t.defense.fwdActiveCidrs}</span>
              <strong class="mono tabular">{fmtNum(fwdStatus.active_cidr_count)}</strong>
            </div>
            <div class="ban-stat">
              <span class="dim">bot / rate</span>
              <strong class="mono tabular">
                {fmtNum(fwdStatus.totals['bot-challenge'])} / {fmtNum(fwdStatus.totals['rate-limit'])}
              </strong>
            </div>
            <div class="ban-stat">
              <span class="dim">brute / manual</span>
              <strong class="mono tabular">
                {fmtNum(fwdStatus.totals['brute-force'])} / {fmtNum(fwdStatus.totals.manual)}
              </strong>
            </div>
          </div>
        {/if}

        <!-- Quick Ban Form -->
        <form class="ban-form" onsubmit={handleBan}>
          <div class="ban-row">
            <div class="pg-field ban-ip-field">
              <label class="pg-field-label" for="ban-ip">{appState.t.defense.banIp}</label>
              <input
                id="ban-ip"
                class="pg-input mono"
                type="text"
                bind:value={banIp}
                placeholder={appState.t.defense.banIpPlaceholder}
                required
              />
            </div>

            <div class="pg-field ban-src-field">
              <label class="pg-field-label" for="ban-source">{appState.t.defense.banSource}</label>
              <select id="ban-source" class="pg-select mono" bind:value={banSource}>
                <option value="manual">manual</option>
                <option value="bot-challenge">bot-challenge</option>
                <option value="brute-force">brute-force</option>
                <option value="rate-limit">rate-limit</option>
              </select>
            </div>

            <div class="pg-field ban-ttl-field">
              <label class="pg-field-label" for="ban-ttl">{isZh ? '时长(秒)' : 'TTL (s)'}</label>
              <input id="ban-ttl" class="pg-input mono tabular" type="number" min="0" bind:value={banTtl} />
            </div>

            <button
              type="submit"
              class="pg-btn danger ban-submit-btn"
              disabled={banning || !banIp.trim()}
            >
              <Icon name="lock" size={14} />
              {appState.t.defense.banSubmit}
            </button>
          </div>

          <div class="preset-chips">
            {#each TTL_PRESETS as tp (tp.value)}
              <button
                type="button"
                class={['pg-chip', { active: String(banTtl) === tp.value }]}
                onclick={() => (banTtl = tp.value)}
              >
                {isZh ? `${tp.labelZh} (${tp.value === '0' ? '0' : `${tp.value}s`})` : `${tp.labelEn} (${tp.value === '0' ? '0' : `${tp.value}s`})`}
              </button>
            {/each}
          </div>
        </form>

        <!-- Filter & Flush Bar -->
        <div class="ban-toolbar">
          <div class="preset-chips">
            {#each ['all', 'manual', 'bot-challenge', 'brute-force', 'rate-limit'] as src (src)}
              <button
                type="button"
                class={['pg-chip', { active: banSourceFilter === src }]}
                aria-pressed={banSourceFilter === src}
                onclick={() => (banSourceFilter = src as 'all' | BanSource)}
              >
                {src === 'all' ? (isZh ? '全部' : 'All') : src}
              </button>
            {/each}
          </div>
          <div class="ban-toolbar-right">
            <input
              type="text"
              class="pg-input ban-search mono"
              aria-label={isZh ? '搜索 IP 或 CIDR' : 'Search IP or CIDR'}
              placeholder={isZh ? '搜索 IP / CIDR…' : 'Search IP / CIDR…'}
              bind:value={banQuery}
            />
            <button
              type="button"
              class="pg-btn amber sm"
              disabled={!fwdStatus || flushing}
              onclick={() =>
                (flushModalScope = banSourceFilter === 'all' ? 'all' : `source:${banSourceFilter}`)}
            >
              <Icon name="trash" size={13} />
              {banSourceFilter === 'all'
                ? isZh
                  ? '一键清空全部'
                  : 'Flush All'
                : isZh
                  ? `清空 ${banSourceFilter}`
                  : `Flush ${banSourceFilter}`}
            </button>
          </div>
        </div>

        <!-- Bans Table -->
        <div class="pg-table-wrap">
          <table class="pg-table">
            <thead>
              <tr>
                <th>{appState.t.defense.colIp}</th>
                <th>{appState.t.defense.colSource}</th>
                <th>{appState.t.defense.colBlockedAt}</th>
                <th>{appState.t.defense.colRemaining}</th>
                <th class="col-right">{appState.t.common.actions}</th>
              </tr>
            </thead>
            <tbody>
              {#if filteredBans.length === 0}
                <tr>
                  <td colspan="5" class="dim" style="text-align:center;padding:22px">
                    {fwdStatus?.entries?.length
                      ? appState.t.common.filterEmpty
                      : appState.t.defense.emptyBans}
                  </td>
                </tr>
              {:else}
                {#each filteredBans as entry (entry.ip)}
                  <tr>
                    <td class="mono">{entry.ip}</td>
                    <td><span class="pg-badge neutral mono">{entry.source}</span></td>
                    <td class="mono tabular dim">{fmtEpochSec(entry.blocked_at)}</td>
                    <td class="mono tabular">
                      {#if entry.ttl === null || entry.remaining_secs === null}
                        <span class="pg-badge err">{appState.t.defense.permanent}</span>
                      {:else}
                        {fmtDuration(entry.remaining_secs)}
                      {/if}
                    </td>
                    <td class="col-right">
                      <button
                        type="button"
                        class="pg-btn subtle sm"
                        disabled={unbanningIp === entry.ip}
                        onclick={() => void handleUnban(entry.ip)}
                      >
                        {unbanningIp === entry.ip
                          ? isZh
                            ? '解封中…'
                            : 'Unbanning…'
                          : appState.t.defense.unban}
                      </button>
                    </td>
                  </tr>
                {/each}
              {/if}
            </tbody>
          </table>
        </div>

        <!-- v3.3.0: Firewalld Dynamic Whitelist -->
        <div class="stack wl-section" style="gap:10px; padding-top:16px; border-top:1px solid var(--line)">
          <div class="pg-section-head">
            <div>
              <h3 class="pg-section-title" style="font-size:14.5px">
                {isZh ? '动态白名单 (Whitelist)' : 'Firewalld Whitelist'}
              </h3>
              <p class="dim" style="margin:2px 0 0; font-size:12px">
                {isZh
                  ? 'builtin / env 条目受系统保护不可删除，仅 dynamic 条目支持在线移除。'
                  : 'builtin and env entries are read-only; only dynamic entries can be deleted here.'}
              </p>
            </div>
            {#if wlStatus}
              <span class="pg-badge neutral mono tabular">
                static {wlStatus.static_count} · dynamic {wlStatus.dynamic_count}
              </span>
            {/if}
          </div>

          {#if wlError}
            <div class="pg-alert warn" style="font-size:12px">
              <Icon name="warn" size={14} />
              <span class="mono">{wlError}</span>
            </div>
          {/if}

          <form class="wl-form" onsubmit={(e) => void handleWhitelistAdd(e, false)}>
            <input class="pg-input mono" bind:value={wlTarget} placeholder="203.0.113.10 or 10.0.0.0/8" required />
            <input class="pg-input" bind:value={wlNote} placeholder={isZh ? '备注（不含逗号，≤128字节）' : 'Note (no commas)'} maxlength="128" />
            <button type="submit" class="pg-btn primary sm" disabled={wlAdding || !wlTarget.trim()}>
              <Icon name="plus" size={13} />
              {isZh ? '加入白名单' : 'Add'}
            </button>
          </form>

          <div class="pg-table-wrap">
            <table class="pg-table">
              <thead>
                <tr>
                  <th>{isZh ? '目标 IP / CIDR' : 'Target'}</th>
                  <th>{isZh ? '来源' : 'Origin'}</th>
                  <th>{isZh ? '备注' : 'Note'}</th>
                  <th class="col-right">{appState.t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {#if !wlStatus?.entries?.length}
                  <tr>
                    <td colspan="4" class="dim" style="text-align:center;padding:16px">
                      {isZh ? '暂无白名单记录。' : 'No whitelist entries.'}
                    </td>
                  </tr>
                {:else}
                  {#each wlStatus.entries as item (`${item.origin}:${item.target}`)}
                    <tr>
                      <td class="mono">{item.target}</td>
                      <td>
                        <span
                          class={[
                            'pg-badge mono',
                            item.origin === 'dynamic'
                              ? 'accent'
                              : item.origin === 'env'
                                ? 'warn'
                                : 'neutral',
                          ]}
                        >
                          {item.origin}
                        </span>
                      </td>
                      <td class="dim">{item.note || '—'}</td>
                      <td class="col-right">
                        {#if item.origin === 'dynamic'}
                          <button
                            type="button"
                            class="pg-btn danger sm"
                            disabled={wlDeletingTarget === item.target}
                            onclick={() => void handleWhitelistDelete(item)}
                          >
                            <Icon name="trash" size={12} />
                            {appState.t.common.delete}
                          </button>
                        {:else}
                          <span class="dim mono" style="font-size:11px">{isZh ? '只读' : 'read-only'}</span>
                        {/if}
                      </td>
                    </tr>
                  {/each}
                {/if}
              </tbody>
            </table>
          </div>
        </div>
      </section>
      {/if}
    </div>

    <!-- Right Sticky Column: Live Generated Preview & Apply -->
    <aside class="pg-sticky preview-aside">
      <div class="pg-surface preview-card">
        <div class="preview-head">
          <div>
            <h2 class="pg-section-title">{appState.t.defense.previewTitle}</h2>
            <div class="dim preview-sub mono">
              {scope === 'global' ? 'httpd_config.conf · module litehttpd_htaccess' : `${scope} · .htaccess`}
            </div>
          </div>
          <div class="preview-head-actions">
            {#if previewLoading}
              <span class="pg-badge neutral">{isZh ? '同步中' : 'Sync'}</span>
            {/if}
            <button type="button" class="pg-btn subtle sm" onclick={() => void copyPreview()}>
              <Icon name="copy" size={13} />
              {appState.t.common.copy}
            </button>
          </div>
        </div>

        <pre class="pg-code preview-code">{previewText || (scopeLoaded ? buildLocalPreview() : isZh ? '# 策略未成功加载，请点击上方「重新加载最新」后再操作' : '# Policy not loaded. Reload before applying.')}</pre>

        {#if previewError}
          <div class="pg-alert warn" style="font-size:12px">
            <Icon name="warn" size={14} />
            <span>
              {isZh ? '服务端预览暂不可用，当前显示本地预览：' : 'Showing local preview: '}
              <span class="mono">{previewError}</span>
            </span>
          </div>
        {/if}

        {#if applyReceipt}
          <div
            class={[
              'pg-alert',
              applyReceipt.rolled_back || applyReceipt.error || applyReceipt.config_test?.ok === false
                ? 'err'
                : 'ok',
            ]}
          >
            <Icon
              name={applyReceipt.rolled_back || applyReceipt.error || applyReceipt.config_test?.ok === false
                ? 'error'
                : 'check'}
              size={15}
            />
            <div class="mono" style="font-size:12px">
              <strong>
                {applyReceipt.rolled_back
                  ? appState.t.defense.rolledBack
                  : applyReceipt.error
                    ? applyReceipt.error
                    : appState.t.defense.appliedOk}
              </strong>
              {#if applyReceipt.snapshot_id} · {shortHash(applyReceipt.snapshot_id, 12)}{/if}
              {#if applyReceipt.epoch_bumped} · Epoch #{applyReceipt.policy_epoch}{/if}
            </div>
          </div>
        {/if}

        {#if hasSiteSaveReceipt && siteSaveResult}
          <div class={['pg-alert', siteSaveResult.ok ? 'ok' : 'warn']}>
            <Icon name={siteSaveResult.ok ? 'check' : 'warn'} size={15} />
            <div class="mono" style="font-size:12px">
              <strong>
                {siteSaveResult.ok
                  ? isZh
                    ? '受控区块已写入'
                    : 'Managed block saved'
                  : isZh
                    ? '受控区块保存异常'
                    : 'Managed block warning'}
              </strong>
              {#if siteSaveResult.epoch_bumped} · Epoch #{siteSaveResult.policy_epoch}{/if}
              {#if siteSaveResult.epoch_warning} · {siteSaveResult.epoch_warning}{/if}
            </div>
          </div>
        {/if}

        <button
          type="button"
          class="pg-btn primary apply-btn"
          disabled={saving || loading || !scopeLoaded || (scope === 'global' && !etag) || !appState.hasScope('defense:write')}
          title={!appState.hasScope('defense:write') ? appState.t.roles.viewerReadOnly : undefined}
          onclick={() => void saveDefense()}
        >
          <Icon name="check" size={15} />
          {saving
            ? appState.t.common.saving
            : isZh
              ? '应用并刷新 policy_epoch'
              : 'Apply & Bump policy_epoch'}
        </button>

        <p class="preview-note">
          {scope === 'global'
            ? isZh
              ? '全局参数通过 6 步原子事务写入 httpd_config.conf 并自动执行语法检查与平滑重载。'
              : 'Global params update httpd_config.conf via atomic 6-step test, reload, and auto-rollback.'
            : isZh
              ? '仅更新 # BEGIN LiteHTTPD 5D Defense 区块，完整保留您手写的其他 .htaccess 规则。'
              : 'Updates only the managed 5D block; all other user .htaccess directives remain untouched.'}
        </p>
      </div>
    </aside>
  </div>
  {/if}
</div>

<!-- v3.3.0: Access List Create / Edit Modal -->
{#if alModalOpen}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="al-modal-title">
      <div class="pg-modal-head">
        <h3 id="al-modal-title" class="pg-modal-title">
          {alEditingId ? (isZh ? '编辑 Access List' : 'Edit Access List') : (isZh ? '新建 Access List' : 'New Access List')}
        </h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (alModalOpen = false)}>
          <Icon name="x" size={15} />
        </button>
      </div>
      <form onsubmit={handleSaveAL}>
        <div class="pg-modal-body stack" style="gap:12px">
          {#if alFormErr}
            <div class="pg-alert err">
              <Icon name="error" size={14} />
              <span>{alFormErr}</span>
            </div>
          {/if}
          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="al-name">{isZh ? '名称' : 'Name'}</label>
              <input id="al-name" class="pg-input" bind:value={alFormName} placeholder="Internal Admin Only" required />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="al-ipmode">{isZh ? 'IP 访问模式' : 'IP Mode'}</label>
              <select id="al-ipmode" class="pg-select mono" bind:value={alFormIPMode}>
                <option value="off">off</option>
                <option value="allow">allow</option>
                <option value="deny">deny</option>
              </select>
            </div>
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="al-desc">{isZh ? '说明（可选）' : 'Description'}</label>
            <input id="al-desc" class="pg-input" bind:value={alFormDesc} />
          </div>
          <div class="pg-field">
            <span class="pg-field-label">{isZh ? '一键勾选 CIDR 预设' : 'Built-in CIDR Presets'}</span>
            <div class="row" style="gap:6px; flex-wrap:wrap">
              {#each AL_PRESETS as pr (pr.id)}
                <button
                  type="button"
                  class={['pg-chip mono', { active: alFormPresets.includes(pr.id) }]}
                  aria-pressed={alFormPresets.includes(pr.id)}
                  onclick={() => toggleALPreset(pr.id)}
                >
                  {isZh ? pr.zh : pr.en}
                </button>
              {/each}
            </div>
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="al-cidrs">{isZh ? '自定义 IP / CIDR（每行或逗号分隔）' : 'Custom IP / CIDRs'}</label>
            <textarea id="al-cidrs" class="pg-input mono" rows="3" bind:value={alFormCidrs} placeholder="203.0.113.0/24"></textarea>
          </div>
          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="al-paths">{isZh ? '受保护路径前缀（默认 /）' : 'Protected Path Prefixes'}</label>
              <input id="al-paths" class="pg-input mono" bind:value={alFormPaths} placeholder="/admin/, /internal/" />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="al-realm">{isZh ? '认证提示标题 (Realm)' : 'Auth Realm Title'}</label>
              <input id="al-realm" class="pg-input" bind:value={alFormRealm} placeholder="Restricted Area" />
            </div>
          </div>
        </div>
        <div class="pg-modal-foot">
          <button type="button" class="pg-btn subtle" onclick={() => (alModalOpen = false)}>{appState.t.common.cancel}</button>
          <button type="submit" class="pg-btn primary" disabled={alSaving}>
            {alSaving ? appState.t.common.saving : appState.t.common.save}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- v3.3.0: Access List Delete Confirm Modal -->
{#if alDeleteTarget}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="al-del-title">
      <div class="pg-modal-head">
        <h3 id="al-del-title" class="pg-modal-title">{isZh ? '删除 Access List' : 'Delete Access List'}</h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (alDeleteTarget = null)}>
          <Icon name="x" size={15} />
        </button>
      </div>
      <div class="pg-modal-body">
        <p style="margin:0">{isZh ? `确认删除门禁列表「${alDeleteTarget.name}」？若仍有站点引用该列表，后端将拒绝删除。` : `Delete Access List "${alDeleteTarget.name}"? Referenced lists cannot be deleted.`}</p>
      </div>
      <div class="pg-modal-foot">
        <button type="button" class="pg-btn subtle" onclick={() => (alDeleteTarget = null)}>{appState.t.common.cancel}</button>
        <button type="button" class="pg-btn danger" disabled={alDeleting} onclick={() => void handleDeleteAL()}>
          {alDeleting ? appState.t.common.saving : appState.t.common.delete}
        </button>
      </div>
    </div>
  </div>
{/if}

<!-- v3.3.0: One-Time Revealed Hashed API Key Modal -->
{#if alRevealedKey}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="al-key-title">
      <div class="pg-modal-head">
        <h3 id="al-key-title" class="pg-modal-title">{isZh ? 'API Key 已签发（仅展示一次）' : 'API Key Issued (Shown Once)'}</h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (alRevealedKey = null)}>
          <Icon name="x" size={15} />
        </button>
      </div>
      <div class="pg-modal-body stack" style="gap:10px">
        <div class="pg-alert warn" style="font-size:12.5px">
          <Icon name="warn" size={15} />
          <span>
            {isZh
              ? '明文 Key 仅此次返回，服务器只持久化 $6$ SHA-512 哈希。关闭后无法找回！'
              : 'Shown once only. Only a $6$ SHA-512 hash is persisted on disk.'}
          </span>
        </div>
        <div class="pg-field">
          <span class="pg-field-label">Secret ({alRevealedKey.entry.id})</span>
          <div class="row" style="gap:8px">
            <code class="pg-code mono" style="flex:1;overflow-wrap:anywhere;user-select:all">{alRevealedKey.secret}</code>
            <button type="button" class="pg-btn subtle sm" onclick={() => alRevealedKey && void copyPlain(alRevealedKey.secret)}>
              <Icon name="copy" size={12} />
            </button>
          </div>
        </div>
        <div class="pg-field">
          <span class="pg-field-label">curl -u {isZh ? '示例' : 'example'}</span>
          <pre class="pg-code mono" style="font-size:12px">curl -u "{alRevealedKey.entry.id}:{alRevealedKey.secret}" https://example.com/</pre>
        </div>
        <div class="pg-field">
          <span class="pg-field-label">Authorization: Basic {isZh ? '请求头' : 'header'}</span>
          <pre class="pg-code mono" style="font-size:12px;overflow-wrap:anywhere">Authorization: {alRevealedKey.basic_auth}</pre>
        </div>
      </div>
      <div class="pg-modal-foot">
        <button type="button" class="pg-btn primary" onclick={() => (alRevealedKey = null)}>
          {isZh ? '我已妥善保存' : 'I have copied it'}
        </button>
      </div>
    </div>
  </div>
{/if}

<!-- v3.4.0: One-Time Revealed Native Edge API Key Modal -->
{#if alRevealedEdgeKey}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="al-edge-key-title">
      <div class="pg-modal-head">
        <h3 id="al-edge-key-title" class="pg-modal-title">
          {isZh ? 'Edge API Key 已签发（仅展示一次）' : 'Edge API Key Issued (Shown Once)'}
        </h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (alRevealedEdgeKey = null)}>
          <Icon name="x" size={15} />
        </button>
      </div>
      <div class="pg-modal-body stack" style="gap:10px">
        <div class="pg-alert warn" style="font-size:12.5px">
          <Icon name="warn" size={15} />
          <span>
            {isZh
              ? '明文 lhtek_… 密钥仅此一次返回，.htaccess 与服务端只存储 SHA-256 校验哈希。关闭后无法找回！'
              : 'Plaintext lhtek_… key is shown only once. Only the SHA-256 verifier hash is stored in .htaccess.'}
          </span>
        </div>
        <div class="pg-field">
          <span class="pg-field-label">Secret ({alRevealedEdgeKey.entry.id}{alRevealedEdgeKey.entry.label ? ` · ${alRevealedEdgeKey.entry.label}` : ''})</span>
          <div class="row" style="gap:8px">
            <code class="pg-code mono" style="flex:1;overflow-wrap:anywhere;user-select:all">{alRevealedEdgeKey.secret}</code>
            <button type="button" class="pg-btn subtle sm" onclick={() => alRevealedEdgeKey && void copyPlain(alRevealedEdgeKey.secret)}>
              <Icon name="copy" size={12} />
            </button>
          </div>
        </div>
        <div class="pg-field">
          <span class="pg-field-label">X-API-Key {isZh ? '示例' : 'example'}</span>
          <pre class="pg-code mono" style="font-size:12px">curl -H "{alEdgeHeader.trim() || 'X-API-Key'}: {alRevealedEdgeKey.secret}" https://example.com/</pre>
        </div>
        <div class="pg-field">
          <span class="pg-field-label">Authorization: Bearer {isZh ? '示例' : 'example'}</span>
          <pre class="pg-code mono" style="font-size:12px">curl -H "Authorization: Bearer {alRevealedEdgeKey.secret}" https://example.com/</pre>
        </div>
      </div>
      <div class="pg-modal-foot">
        <button type="button" class="pg-btn primary" onclick={() => (alRevealedEdgeKey = null)}>
          {isZh ? '我已妥善保存' : 'I have copied it'}
        </button>
      </div>
    </div>
  </div>
{/if}

<!-- v3.3.0: Whitelist Parent-Ban Conflict Force Confirm Modal -->
{#if wlConflict}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="wl-force-title">
      <div class="pg-modal-head">
        <h3 id="wl-force-title" class="pg-modal-title">{isZh ? '白名单与活跃封禁冲突' : 'Whitelist Conflicts with Active Ban'}</h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (wlConflict = null)}>
          <Icon name="x" size={15} />
        </button>
      </div>
      <div class="pg-modal-body stack" style="gap:10px">
        <p style="margin:0">{isZh ? `添加白名单 ${wlConflict.target} 时检测到父级或精确封禁冲突：` : `Adding ${wlConflict.target} conflicted with an existing ban:`}</p>
        <div class="pg-alert warn mono" style="font-size:12px">{wlConflict.message}</div>
        <p style="margin:0; font-size:12.5px" class="dim">
          {isZh ? '是否以 force=true 强制写入白名单？' : 'Retry with force=true to override the conflict?'}
        </p>
      </div>
      <div class="pg-modal-foot">
        <button type="button" class="pg-btn subtle" onclick={() => (wlConflict = null)}>{appState.t.common.cancel}</button>
        <button type="button" class="pg-btn amber" disabled={wlAdding} onclick={() => void handleWhitelistAdd(undefined, true)}>
          {isZh ? '强制加入白名单 (force)' : 'Force Whitelist'}
        </button>
      </div>
    </div>
  </div>
{/if}

<!-- Flush Confirmation Modal -->
{#if flushModalScope}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="flush-title">
      <div class="pg-modal-head">
        <h3 id="flush-title" class="pg-modal-title">
          {isZh ? '确认清空 Firewalld 封禁' : 'Confirm Firewalld Flush'}
        </h3>
        <button
          type="button"
          class="pg-btn ghost sm"
          aria-label={appState.t.common.close}
          disabled={flushing}
          onclick={() => (flushModalScope = null)}
        >
          <Icon name="x" size={15} />
        </button>
      </div>
      <div class="pg-modal-body">
        <p style="margin:0;line-height:1.6">
          {#if flushModalScope === 'all'}
            {isZh
              ? '将清空 firewalld 中全部来源的活跃 IP/CIDR 封禁记录，操作无法撤销。确认继续？'
              : 'This removes ALL active IP/CIDR bans from firewalld immediately and cannot be undone. Continue?'}
          {:else}
            {isZh
              ? `将清空来源为 ${flushModalScope.replace('source:', '')} 的全部活跃封禁记录，操作无法撤销。确认继续？`
              : `This removes all active bans with source "${flushModalScope.replace('source:', '')}". Continue?`}
          {/if}
        </p>
      </div>
      <div class="pg-modal-foot">
        <button
          type="button"
          class="pg-btn subtle"
          disabled={flushing}
          onclick={() => (flushModalScope = null)}
        >
          {appState.t.common.cancel}
        </button>
        <button
          type="button"
          class="pg-btn danger"
          disabled={flushing}
          onclick={() => void confirmFlush()}
        >
          {flushing ? (isZh ? '清空中…' : 'Flushing…') : isZh ? '确认清空' : 'Confirm Flush'}
        </button>
      </div>
    </div>
  </div>
{/if}

<style>
  .scope-bar {
    display: flex;
    flex-direction: column;
    gap: 12px;
    margin-bottom: 14px;
  }

  .scope-row {
    display: flex;
    align-items: flex-end;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .scope-picker {
    display: flex;
    flex-direction: column;
    gap: 6px;
    flex: 1;
    min-width: 240px;
    max-width: 560px;
  }

  .scope-select {
    font-size: 13px;
  }

  .scope-meta {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .precedence-banner {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 12px;
    border-radius: var(--radius-sm);
    background: var(--bg);
    color: var(--ink-2);
    font-size: 12.5px;
    line-height: 1.45;
    flex-wrap: wrap;
    overflow-wrap: anywhere;
  }

  .precedence-banner strong {
    color: var(--ink);
    font-weight: 600;
  }

  .preset-strip {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 20px;
    flex-wrap: wrap;
  }

  .preset-label {
    font-size: 12.5px;
    font-weight: 560;
    color: var(--ink-3);
    white-space: nowrap;
  }

  .preset-chips {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .preset-chip {
    white-space: normal;
    text-align: left;
  }

  .preset-desc {
    font-size: 11.5px;
    opacity: 0.72;
    font-weight: 400;
  }

  .defense-left {
    display: flex;
    flex-direction: column;
    gap: 16px;
    min-width: 0;
  }

  .defense-panel {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .panel-top {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 14px;
    flex-wrap: wrap;
  }

  .panel-lead {
    margin: 4px 0 0;
    font-size: 13px;
    color: var(--ink-2);
    line-height: 1.45;
  }

  .panel-fields {
    display: flex;
    flex-direction: column;
    gap: 14px;
    transition: opacity 150ms ease;
  }

  .dimmed {
    opacity: 0.56;
  }

  .switch-text {
    font-size: 12.5px;
    color: var(--ink-2);
    white-space: nowrap;
  }

  .sub-block {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .sub-divider {
    padding-top: 14px;
    border-top: 1px solid var(--line);
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .sub-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .sub-title-row {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .pg-range {
    width: 100%;
    accent-color: var(--accent);
    cursor: pointer;
  }

  .range-ticks {
    display: flex;
    justify-content: space-between;
    font-size: 11.5px;
  }

  .diff-est {
    font-size: 12px;
    color: var(--accent-ink);
    font-weight: 500;
  }

  :root[data-theme='dark'] .diff-est {
    color: var(--accent);
  }

  .matrix {
    display: flex;
    flex-direction: column;
    background: var(--bg);
    border-radius: var(--radius-md);
    overflow: hidden;
  }

  .matrix-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 14px;
    flex-wrap: wrap;
  }

  .matrix-row + .matrix-row {
    border-top: 1px solid var(--line);
  }

  .matrix-name {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 140px;
  }

  .matrix-name strong {
    font-size: 13px;
    color: var(--ink);
  }

  .matrix-name span {
    font-size: 12px;
    color: var(--ink-3);
  }

  .matrix-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .keyring-row {
    margin-top: 2px;
  }

  .status-pills {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .ban-stats {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 0;
    border-top: 1px solid var(--line);
    border-bottom: 1px solid var(--line);
    padding: 10px 0;
  }

  .ban-stat {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 0 12px;
    font-size: 12px;
    min-width: 0;
  }

  .ban-stat:first-child {
    padding-left: 0;
  }

  .ban-stat + .ban-stat {
    border-left: 1px solid var(--line);
  }

  .ban-stat strong {
    font-size: 17px;
    color: var(--ink);
  }

  .ban-form {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px 14px;
    border-radius: var(--radius-md);
    background: var(--bg);
  }

  .ban-row {
    display: flex;
    align-items: flex-end;
    gap: 10px;
    flex-wrap: wrap;
  }

  .ban-ip-field {
    flex: 2;
    min-width: 190px;
  }

  .ban-src-field {
    flex: 1;
    min-width: 140px;
  }

  .ban-ttl-field {
    width: 120px;
  }

  .ban-submit-btn {
    min-height: 36px;
  }

  .ban-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .ban-toolbar-right {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    flex: 1;
    justify-content: flex-end;
    min-width: 220px;
  }

  .ban-search {
    min-height: 32px;
    max-width: 220px;
    font-size: 12.5px;
  }

  .preview-aside {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .preview-card {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .preview-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
  }

  .preview-sub {
    font-size: 12px;
    margin-top: 2px;
    overflow-wrap: anywhere;
  }

  .preview-head-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .preview-code {
    max-height: 460px;
    overflow: auto;
    font-size: 12px;
    line-height: 1.55;
  }

  .apply-btn {
    width: 100%;
    min-height: 38px;
  }

  .preview-note {
    margin: 0;
    font-size: 12px;
    line-height: 1.5;
    color: var(--ink-3);
  }

  @media (max-width: 720px) {
    .ban-stats {
      grid-template-columns: repeat(2, minmax(0, 1fr));
      row-gap: 10px;
    }

    .ban-stat:nth-child(odd) {
      padding-left: 0;
      border-left: none;
    }
  }

  .al-row-selected td {
    background: var(--accent-soft);
  }

  .al-pick-btn {
    border: none;
    background: transparent;
    padding: 0;
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    text-align: left;
    gap: 2px;
  }

  .al-inline-form {
    display: grid;
    grid-template-columns: 1fr 1fr 1fr auto;
    gap: 6px;
  }

  @media (max-width: 900px) {
    .al-inline-form {
      grid-template-columns: 1fr 1fr;
    }
  }

  .al-list {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .al-list-row {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 5px 8px;
    border: 1px solid var(--line);
    border-radius: var(--radius-sm);
    background: var(--bg);
    font-size: 12px;
  }

  .edge-jwt-box {
    padding: 10px 12px;
    border: 1px solid var(--line);
    border-radius: var(--radius-sm);
    background: var(--bg);
  }

  .edge-key-form {
    display: grid;
    grid-template-columns: 1fr 110px auto;
    gap: 6px;
  }

  @media (max-width: 680px) {
    .edge-key-form {
      grid-template-columns: 1fr;
    }
  }

  .wl-form {
    display: grid;
    grid-template-columns: 200px minmax(0, 1fr) auto;
    gap: 8px;
  }

  @media (max-width: 680px) {
    .wl-form {
      grid-template-columns: 1fr;
    }
  }
</style>
