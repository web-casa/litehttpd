<script lang="ts">
  import { untrack } from 'svelte';
  import { api, ApiError, setCSRFToken } from '../api';
  import { fmtTime } from '../format';
  import { appState } from '../state.svelte';
  import type {
    AlertChannelInput,
    AlertChannelType,
    AlertChannelView,
    AlertEngineStats,
    AlertHistoryEntry,
    AlertRule,
    APITokenScope,
    APITokenView,
    AuditEvent,
    BundlePreviewResult,
    CertificateInfo,
    CreateUserRequest,
    CredentialPolicy,
    DNSProviderInput,
    DNSProviderTestResult,
    DNSProviderType,
    DNSProviderView,
    LogEntry,
    SessionView,
    SiteScopeMode,
    TLSAuditReport,
    TOTPSetupResponse,
    UpdateUserRequest,
    UserRole,
    UserView,
  } from '../types';
  import DiffViewerModal, { type DiffFileEntry } from './DiffViewerModal.svelte';
  import Icon from './Icon.svelte';
  import TLSAuditPanel from './TLSAuditPanel.svelte';

  type SysTab = 'logs' | 'certs' | 'alerts' | 'migrate' | 'panel';

  const LOG_FILES = ['error.log', 'stderr.log', 'access.log'] as const;
  const LOG_LEVELS = ['', 'ERROR', 'WARN', 'NOTICE', 'INFO'] as const;
  const LINE_OPTIONS = [50, 100, 300] as const;
  const TTL_OPTIONS = [7, 30, 90, 365] as const;
  const TOKEN_SCOPES: APITokenScope[] = [
    'read',
    'diag:read',
    'proxy:write',
    'cert:write',
    'defense:write',
    'admin',
  ];

  let isZh = $derived(appState.locale === 'zh');
  let tTls = $derived(appState.t.tlsAudit);
  let tDns = $derived(appState.t.dns);
  let tTok = $derived(appState.t.tokens);
  let tTotp = $derived(appState.t.totp);
  let tSess = $derived(appState.t.sessions);
  let tUsers = $derived(appState.t.users);
  let tRoles = $derived(appState.t.roles);
  let activeTab = $state<SysTab>(appState.isAdmin ? 'logs' : 'panel');

  // Logs tab state
  let logFile = $state<(typeof LOG_FILES)[number]>('error.log');
  let logLevel = $state<(typeof LOG_LEVELS)[number]>('');
  let logQuery = $state('');
  let logLines = $state<number>(100);
  let logAutoRefresh = $state(false);
  let logLoading = $state(false);
  let logTruncated = $state(false);
  let logErr = $state('');
  let logEntries = $state.raw<LogEntry[]>([]);
  let logSeq = 0;
  let logQueryTimer: ReturnType<typeof setTimeout> | null = null;

  // Certs tab state
  let certsLoading = $state(false);
  let certsErr = $state('');
  let certs = $state.raw<CertificateInfo[]>([]);
  let certSiteNames = $state.raw<string[]>([]);
  let renewingScope = $state('');

  // 3-Way TLS Audit state
  let quickAuditDomain = $state('');
  let checkOcsp = $state(false);
  let tlsAuditBusyKey = $state('');
  let tlsAuditErr = $state('');
  let tlsAuditReport = $state.raw<TLSAuditReport | null>(null);
  let tlsAuditSeq = 0;

  // Wildcard / Multi-SAN Issuance form state
  let showIssueForm = $state(false);
  let issueDomainsText = $state('');
  let issueChallenge = $state<'http-01' | 'dns-01'>('dns-01');
  let issueProviderId = $state('');
  let issueForce = $state(false);
  let issueBusy = $state(false);
  let issueErr = $state('');

  // DNS-01 Providers Vault state
  let dnsProvidersLoading = $state(false);
  let dnsProvidersErr = $state('');
  let dnsProviders = $state.raw<DNSProviderView[]>([]);
  let dnsTestingId = $state('');
  let dnsTestResults = $state<Record<string, DNSProviderTestResult>>({});

  let dnsModalOpen = $state(false);
  let dnsEditingId = $state<string | null>(null);
  let dnsEditingSummary = $state('');
  let dnsFormName = $state('');
  let dnsFormType = $state<DNSProviderType>('cloudflare');
  let dnsCfToken = $state('');
  let dnsCfZoneId = $state('');
  let dnsAliKeyId = $state('');
  let dnsAliKeySecret = $state('');
  let dnsAliDomain = $state('');
  let dnsDpSecretId = $state('');
  let dnsDpSecretKey = $state('');
  let dnsDpRegion = $state<'cn' | 'intl'>('cn');
  let dnsDpDomain = $state('');
  let dnsDpLine = $state('');
  let dnsDpLineId = $state('');
  let dnsR53KeyId = $state('');
  let dnsR53Secret = $state('');
  let dnsR53Token = $state('');
  let dnsR53ZoneId = $state('');
  let dnsHcToken = $state('');
  let dnsHcZone = $state('');
  let dnsPbApiKey = $state('');
  let dnsPbSecretKey = $state('');
  let dnsPbDomain = $state('');
  let dnsDoToken = $state('');
  let dnsDoDomain = $state('');
  let dnsWhEndpoint = $state('');
  let dnsWhAllowLoopback = $state(false);
  let dnsWhBearer = $state('');
  let dnsWhHmac = $state('');
  let dnsFormBusy = $state(false);
  let dnsFormErr = $state('');

  // v3.3.0: Alerts Center state
  let alertChannels = $state.raw<AlertChannelView[]>([]);
  let alertRules = $state<AlertRule[]>([]);
  let alertHistory = $state.raw<AlertHistoryEntry[]>([]);
  let alertStats = $state.raw<AlertEngineStats | null>(null);
  let alertsLoading = $state(false);
  let alertsErr = $state('');
  let alertRulesSaving = $state(false);
  let alertTestingId = $state('');
  let chModalOpen = $state(false);
  let chEditingId = $state<string | null>(null);
  let chName = $state('');
  let chType = $state<AlertChannelType>('webhook');
  let chEnabled = $state(true);
  let chWebhookUrl = $state('');
  let chWebhookLoopback = $state(false);
  let chWebhookHmac = $state('');
  let chTgToken = $state('');
  let chTgChatId = $state('');
  let chSlackUrl = $state('');
  let chDiscordUrl = $state('');
  let chSmtpHost = $state('');
  let chSmtpPort = $state(587);
  let chSmtpTls = $state<'starttls' | 'implicit'>('starttls');
  let chSmtpUser = $state('');
  let chSmtpPass = $state('');
  let chSmtpFrom = $state('');
  let chSmtpTo = $state('');
  let chSaving = $state(false);
  let chFormErr = $state('');

  // v3.3.0: Config Migration Bundle state
  let bundleExportBusy = $state(false);
  let bundleRawText = $state('');
  let bundleParsed = $state.raw<unknown>(null);
  let bundleFileName = $state('');
  let bundleCredPolicy = $state<CredentialPolicy>('keep_existing');
  let bundleOverwriteSites = $state<string[]>([]);
  let bundlePreview = $state.raw<BundlePreviewResult | null>(null);
  let bundlePreviewBusy = $state(false);
  let bundleApplyBusy = $state(false);
  let bundleErr = $state('');
  let bundleDiffOpen = $state(false);
  let bundleDiffFiles = $state<DiffFileEntry[]>([]);

  let dnsDeleteTarget = $state.raw<DNSProviderView | null>(null);
  let dnsDeleteInUse = $state(false);
  let dnsDeleteBusy = $state(false);
  let dnsDeleteErr = $state('');

  // API Tokens state
  let tokensLoading = $state(false);
  let tokensErr = $state('');
  let tokens = $state.raw<APITokenView[]>([]);
  let tokenName = $state('');
  let tokenTtlDays = $state<number>(90);
  let tokenScopes = $state<APITokenScope[]>(['read']);
  let tokenCreateBusy = $state(false);
  let tokenCreateErr = $state('');
  let revealedPlaintext = $state('');
  let revealedTokenName = $state('');
  let revokeTarget = $state.raw<APITokenView | null>(null);
  let revokeBusy = $state(false);

  // Panel settings state (100% parity with SettingsView.svelte)
  let settingsLoading = $state(false);
  let settingsLoaded = $state(false);
  let saving = $state(false);
  let settingsErr = $state('');
  let prefixNotice = $state('');

  let panelDomain = $state('');
  let acmeEmail = $state('');
  let acmeStaging = $state(false);
  let issueSslOnSave = $state(false);
  let secretPrefix = $state('');
  let originalPrefix = $state('');
  let allowlistText = $state('');
  let tlsFingerprint = $state('');
  let tlsExpiresAt = $state('');

  // Password form
  let currentPassword = $state('');
  let newPassword = $state('');
  let confirmPassword = $state('');
  let pwBusy = $state(false);
  let pwErr = $state('');

  // Audit trail
  let events = $state.raw<AuditEvent[]>([]);
  let auditErr = $state('');
  let auditQuery = $state('');
  let auditResultFilter = $state('all');

  // v3.4.0: TOTP 2FA state
  let totpSetupBusy = $state(false);
  let totpSetupData = $state.raw<TOTPSetupResponse | null>(null);
  let totpQrDataUrl = $derived(
    totpSetupData?.qr_svg
      ? `data:image/svg+xml;utf8,${encodeURIComponent(totpSetupData.qr_svg)}`
      : '',
  );
  let totpEnableCode = $state('');
  let totpEnableBusy = $state(false);
  let totpErr = $state('');
  let recoveryCodesModal = $state.raw<string[] | null>(null);
  let totpRegenModalOpen = $state(false);
  let totpRegenPassword = $state('');
  let totpRegenCode = $state('');
  let totpRegenBusy = $state(false);
  let totpRegenErr = $state('');
  let totpDisableModalOpen = $state(false);
  let totpDisablePassword = $state('');
  let totpDisableCode = $state('');
  let totpDisableBusy = $state(false);
  let totpDisableErr = $state('');

  // v3.4.0: Active Sessions state
  let sessions = $state.raw<SessionView[]>([]);
  let sessionsLoading = $state(false);
  let sessionsErr = $state('');
  let revokingSessionId = $state('');
  let revokingOthers = $state(false);

  // v3.4.0: Multi-Admin Users & RBAC state (admin only)
  let users = $state.raw<UserView[]>([]);
  let usersLoading = $state(false);
  let usersErr = $state('');
  let rbacSites = $state.raw<string[]>([]);
  let userModalOpen = $state(false);
  let userEditingUsername = $state<string | null>(null);
  let userFormUsername = $state('');
  let userFormPassword = $state('');
  let userFormRole = $state<UserRole>('operator');
  let userFormEnabled = $state(true);
  let userFormScopeMode = $state<SiteScopeMode>('restricted');
  let userFormAllowedSites = $state('');
  let userFormBusy = $state(false);
  let userFormErr = $state('');
  let resetPwTarget = $state.raw<UserView | null>(null);
  let resetPwValue = $state('');
  let resetPwBusy = $state(false);
  let resetPwErr = $state('');
  let resetTotpTarget = $state.raw<UserView | null>(null);
  let resetTotpBusy = $state(false);
  let deleteUserTarget = $state.raw<UserView | null>(null);
  let deleteUserBusy = $state(false);

  let parsedAllowedSites = $derived.by(() =>
    userFormAllowedSites
      .split(/[\s,]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );

  async function loadLogs() {
    const seq = ++logSeq;
    logLoading = true;
    logErr = '';
    try {
      const res = await api.logs({
        file: logFile,
        level: logLevel || undefined,
        q: logQuery.trim() || undefined,
        lines: logLines,
      });
      if (seq !== logSeq) return;
      logTruncated = Boolean(res.truncated);
      logEntries = res.entries ?? [];
    } catch (err) {
      if (seq !== logSeq) return;
      logErr = err instanceof ApiError ? err.message : String(err);
      logEntries = [];
    } finally {
      if (seq === logSeq) logLoading = false;
    }
  }

  async function loadCerts() {
    certsLoading = true;
    certsErr = '';
    try {
      const res = await api.certsList();
      certs = res.certificates ?? [];
    } catch (err) {
      certsErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      certsLoading = false;
    }
  }

  async function loadCertSites() {
    try {
      const res = await api.sitesList();
      certSiteNames = (res.sites ?? []).map((s) => s.name);
    } catch {
      certSiteNames = [];
    }
  }

  function certTargetSite(cert: CertificateInfo): string {
    const ref = cert.referenced_sites?.[0]?.trim();
    if (ref) return ref;
    if (cert.scope && certSiteNames.includes(cert.scope)) return cert.scope;
    return '';
  }

  async function loadDNSProviders() {
    dnsProvidersLoading = true;
    dnsProvidersErr = '';
    try {
      const res = await api.dnsProvidersList();
      const list = res.providers ?? [];
      dnsProviders = list;
      if (!issueProviderId && list.length > 0) {
        issueProviderId = list[0].id;
      }
    } catch (err) {
      dnsProvidersErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      dnsProvidersLoading = false;
    }
  }

  async function loadTokens() {
    tokensLoading = true;
    tokensErr = '';
    try {
      const res = await api.tokensList();
      tokens = res.tokens ?? [];
    } catch (err) {
      tokensErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      tokensLoading = false;
    }
  }

  async function runTLSAudit(opts: { key: string; domain: string; certPath?: string }) {
    if (!appState.isAdmin) return;
    const dom = opts.domain.trim();
    if (!dom) return;
    const seq = ++tlsAuditSeq;
    tlsAuditBusyKey = opts.key;
    tlsAuditErr = '';
    tlsAuditReport = null;
    try {
      const report = await api.diagTLS({
        domain: dom,
        cert_path: opts.certPath || undefined,
        check_ocsp: checkOcsp,
        probe_pqc: true,
      });
      if (seq !== tlsAuditSeq) return;
      tlsAuditReport = report;
    } catch (err) {
      if (seq !== tlsAuditSeq) return;
      tlsAuditErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      if (seq === tlsAuditSeq) tlsAuditBusyKey = '';
    }
  }

  async function handleIssueCert(e: SubmitEvent) {
    e.preventDefault();
    if (issueBusy) return;
    issueErr = '';
    const domains = issueDomainsText
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    if (domains.length === 0) {
      issueErr = tDns.domainsRequired;
      return;
    }
    if (issueChallenge === 'dns-01' && !issueProviderId) {
      issueErr = tDns.providerRequired;
      return;
    }
    issueBusy = true;
    try {
      await api.certIssue({
        domains,
        challenge: issueChallenge,
        dns_provider_id: issueChallenge === 'dns-01' ? issueProviderId : undefined,
        force: issueForce,
      });
      appState.toast('ok', tDns.issueOk);
      issueDomainsText = '';
      issueForce = false;
      showIssueForm = false;
      await loadCerts();
    } catch (err) {
      issueErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      issueBusy = false;
    }
  }

  function openDNSCreate() {
    dnsEditingId = null;
    dnsEditingSummary = '';
    dnsFormName = '';
    dnsFormType = 'cloudflare';
    dnsCfToken = '';
    dnsCfZoneId = '';
    dnsAliKeyId = '';
    dnsAliKeySecret = '';
    dnsAliDomain = '';
    dnsDpSecretId = '';
    dnsDpSecretKey = '';
    dnsDpRegion = 'cn';
    dnsDpDomain = '';
    dnsDpLine = '';
    dnsDpLineId = '';
    dnsR53KeyId = '';
    dnsR53Secret = '';
    dnsR53Token = '';
    dnsR53ZoneId = '';
    dnsHcToken = '';
    dnsHcZone = '';
    dnsPbApiKey = '';
    dnsPbSecretKey = '';
    dnsPbDomain = '';
    dnsDoToken = '';
    dnsDoDomain = '';
    dnsWhEndpoint = '';
    dnsWhAllowLoopback = false;
    dnsWhBearer = '';
    dnsWhHmac = '';
    dnsFormErr = '';
    dnsModalOpen = true;
  }

  function openDNSEdit(p: DNSProviderView) {
    dnsEditingId = p.id;
    dnsEditingSummary = p.masked_summary ?? '';
    dnsFormName = p.name;
    dnsFormType = p.type;
    dnsCfToken = '';
    dnsCfZoneId = p.type === 'cloudflare' ? (p.zone_hint ?? '') : '';
    dnsAliKeyId = '';
    dnsAliKeySecret = '';
    dnsAliDomain = p.type === 'aliyun' ? (p.zone_hint ?? '') : '';
    dnsDpSecretId = '';
    dnsDpSecretKey = '';
    dnsDpRegion = 'cn';
    dnsDpDomain = p.type === 'dnspod' ? (p.zone_hint ?? '') : '';
    dnsDpLine = '';
    dnsDpLineId = '';
    dnsR53KeyId = '';
    dnsR53Secret = '';
    dnsR53Token = '';
    dnsR53ZoneId = p.type === 'route53' ? (p.zone_hint ?? '') : '';
    dnsHcToken = '';
    dnsHcZone = p.type === 'hetzner' ? (p.zone_hint ?? '') : '';
    dnsPbApiKey = '';
    dnsPbSecretKey = '';
    dnsPbDomain = p.type === 'porkbun' ? (p.zone_hint ?? '') : '';
    dnsDoToken = '';
    dnsDoDomain = p.type === 'digitalocean' ? (p.zone_hint ?? '') : '';
    dnsWhEndpoint = '';
    dnsWhAllowLoopback = Boolean(p.allow_loopback);
    dnsWhBearer = '';
    dnsWhHmac = '';
    dnsFormErr = '';
    dnsModalOpen = true;
  }

  async function handleSaveDNSProvider(e: SubmitEvent) {
    e.preventDefault();
    if (dnsFormBusy) return;
    dnsFormErr = '';
    const name = dnsFormName.trim();
    if (!name) {
      dnsFormErr = tDns.formRequired;
      return;
    }
    const input: DNSProviderInput = { name, type: dnsFormType };
    if (dnsFormType === 'cloudflare') {
      if (!dnsEditingId && !dnsCfToken.trim()) {
        dnsFormErr = tDns.formRequired;
        return;
      }
      input.cloudflare = {
        api_token: dnsCfToken.trim() || undefined,
        zone_id: dnsCfZoneId.trim() || undefined,
      };
    } else if (dnsFormType === 'aliyun') {
      if (!dnsEditingId && (!dnsAliKeyId.trim() || !dnsAliKeySecret.trim())) {
        dnsFormErr = tDns.formRequired;
        return;
      }
      input.aliyun = {
        access_key_id: dnsAliKeyId.trim() || undefined,
        access_key_secret: dnsAliKeySecret.trim() || undefined,
        domain_name: dnsAliDomain.trim() || undefined,
      };
    } else if (dnsFormType === 'dnspod') {
      if (!dnsEditingId && (!dnsDpSecretId.trim() || !dnsDpSecretKey.trim())) {
        dnsFormErr = tDns.formRequired;
        return;
      }
      input.dnspod = {
        secret_id: dnsDpSecretId.trim() || undefined,
        secret_key: dnsDpSecretKey.trim() || undefined,
        region: dnsDpRegion,
        domain_name: dnsDpDomain.trim() || undefined,
        record_line: dnsDpLine.trim() || undefined,
        record_line_id: dnsDpLineId.trim() || undefined,
      };
    } else if (dnsFormType === 'route53') {
      if (!dnsEditingId && (!dnsR53KeyId.trim() || !dnsR53Secret.trim())) {
        dnsFormErr = tDns.formRequired;
        return;
      }
      input.route53 = {
        access_key_id: dnsR53KeyId.trim() || undefined,
        secret_access_key: dnsR53Secret.trim() || undefined,
        session_token: dnsR53Token.trim() || undefined,
        hosted_zone_id: dnsR53ZoneId.trim() || undefined,
      };
    } else if (dnsFormType === 'hetzner') {
      if (!dnsEditingId && !dnsHcToken.trim()) {
        dnsFormErr = tDns.formRequired;
        return;
      }
      input.hetzner = {
        api_token: dnsHcToken.trim() || undefined,
        zone: dnsHcZone.trim() || undefined,
      };
    } else if (dnsFormType === 'porkbun') {
      if (!dnsEditingId && (!dnsPbApiKey.trim() || !dnsPbSecretKey.trim())) {
        dnsFormErr = tDns.formRequired;
        return;
      }
      input.porkbun = {
        api_key: dnsPbApiKey.trim() || undefined,
        secret_api_key: dnsPbSecretKey.trim() || undefined,
        domain: dnsPbDomain.trim() || undefined,
      };
    } else if (dnsFormType === 'digitalocean') {
      if (!dnsEditingId && !dnsDoToken.trim()) {
        dnsFormErr = tDns.formRequired;
        return;
      }
      input.digitalocean = {
        api_token: dnsDoToken.trim() || undefined,
        domain: dnsDoDomain.trim() || undefined,
      };
    } else {
      if (!dnsEditingId && !dnsWhEndpoint.trim()) {
        dnsFormErr = tDns.formRequired;
        return;
      }
      input.webhook = {
        endpoint_url: dnsWhEndpoint.trim() || undefined,
        allow_loopback: dnsWhAllowLoopback,
        bearer_token: dnsWhBearer.trim() || undefined,
        hmac_secret: dnsWhHmac.trim() || undefined,
      };
    }
    dnsFormBusy = true;
    try {
      if (dnsEditingId) {
        await api.dnsProviderUpdate(dnsEditingId, input);
      } else {
        await api.dnsProviderCreate(input);
      }
      dnsModalOpen = false;
      appState.toast('ok', tDns.savedOk);
      await loadDNSProviders();
    } catch (err) {
      dnsFormErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      dnsFormBusy = false;
    }
  }

  async function handleTestDNSProvider(p: DNSProviderView) {
    if (dnsTestingId) return;
    dnsTestingId = p.id;
    try {
      const res = await api.dnsProviderTest(p.id);
      dnsTestResults = { ...dnsTestResults, [p.id]: res };
    } catch (err) {
      dnsTestResults = {
        ...dnsTestResults,
        [p.id]: {
          ok: false,
          error: err instanceof ApiError ? err.message : String(err),
        },
      };
    } finally {
      dnsTestingId = '';
    }
  }

  function openDNSDelete(p: DNSProviderView) {
    dnsDeleteTarget = p;
    dnsDeleteInUse = false;
    dnsDeleteErr = '';
  }

  async function handleConfirmDNSDelete(force = false) {
    if (!dnsDeleteTarget || dnsDeleteBusy) return;
    dnsDeleteBusy = true;
    dnsDeleteErr = '';
    try {
      await api.dnsProviderDelete(dnsDeleteTarget.id, force);
      if (issueProviderId === dnsDeleteTarget.id) issueProviderId = '';
      dnsDeleteTarget = null;
      dnsDeleteInUse = false;
      appState.toast('ok', tDns.deletedOk);
      await loadDNSProviders();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409 && !force) {
        dnsDeleteInUse = true;
        dnsDeleteErr = err.message;
      } else {
        dnsDeleteErr = err instanceof ApiError ? err.message : String(err);
      }
    } finally {
      dnsDeleteBusy = false;
    }
  }

  function toggleTokenScope(scope: APITokenScope) {
    if (tokenScopes.includes(scope)) {
      tokenScopes = tokenScopes.filter((s) => s !== scope);
    } else {
      tokenScopes = [...tokenScopes, scope];
    }
  }

  function scopeDescription(scope: APITokenScope): string {
    switch (scope) {
      case 'read':
        return tTok.scopeRead;
      case 'diag:read':
        return tTok.scopeDiagRead;
      case 'proxy:write':
        return tTok.scopeProxyWrite;
      case 'cert:write':
        return tTok.scopeCertWrite;
      case 'defense:write':
        return tTok.scopeDefenseWrite;
      case 'admin':
        return tTok.scopeAdmin;
    }
  }

  async function handleCreateToken(e: SubmitEvent) {
    e.preventDefault();
    if (tokenCreateBusy) return;
    tokenCreateErr = '';
    const name = tokenName.trim();
    if (!name) {
      tokenCreateErr = tTok.nameRequired;
      return;
    }
    if (tokenScopes.length === 0) {
      tokenCreateErr = tTok.scopeRequired;
      return;
    }
    tokenCreateBusy = true;
    try {
      const res = await api.tokenCreate({
        name,
        scopes: [...tokenScopes],
        ttl_days: tokenTtlDays,
      });
      revealedPlaintext = res.plaintext;
      revealedTokenName = res.token?.name || name;
      tokenName = '';
      tokenScopes = ['read'];
      appState.toast('ok', tTok.createdOk);
      await loadTokens();
      void refreshAudit();
    } catch (err) {
      tokenCreateErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      tokenCreateBusy = false;
    }
  }

  async function handleConfirmRevoke() {
    if (!revokeTarget || revokeBusy) return;
    revokeBusy = true;
    try {
      await api.tokenRevoke(revokeTarget.id);
      revokeTarget = null;
      appState.toast('ok', tTok.revokedOk);
      await loadTokens();
      void refreshAudit();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      revokeBusy = false;
    }
  }

  function handleSysKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      if (recoveryCodesModal) return;
      if (totpRegenModalOpen) totpRegenModalOpen = false;
      else if (totpDisableModalOpen) totpDisableModalOpen = false;
      else if (userModalOpen) userModalOpen = false;
      else if (resetPwTarget) resetPwTarget = null;
      else if (resetTotpTarget && !resetTotpBusy) resetTotpTarget = null;
      else if (deleteUserTarget && !deleteUserBusy) deleteUserTarget = null;
      else if (chModalOpen) chModalOpen = false;
      else if (dnsModalOpen) dnsModalOpen = false;
      else if (dnsDeleteTarget) dnsDeleteTarget = null;
      else if (revokeTarget) revokeTarget = null;
    }
  }

  /* ── v3.4.0: TOTP 2FA, Active Sessions & Multi-Admin RBAC handlers ── */
  async function handleStartTOTPSetup() {
    totpSetupBusy = true;
    totpErr = '';
    totpEnableCode = '';
    try {
      totpSetupData = await api.totpSetup();
    } catch (err) {
      totpErr = err instanceof ApiError ? err.message : tTotp.startSetupErr;
    } finally {
      totpSetupBusy = false;
    }
  }

  async function handleConfirmTOTPEnable(e: SubmitEvent) {
    e.preventDefault();
    if (totpEnableBusy) return;
    totpErr = '';
    totpEnableBusy = true;
    try {
      const res = await api.totpEnable(totpEnableCode.trim());
      setCSRFToken(res.csrf_token);
      appState.totpEnabled = Boolean(res.enabled);
      appState.recoveryCodesRemaining = res.recovery_codes?.length ?? 0;
      if (res.session_id) appState.sessionId = res.session_id;
      totpSetupData = null;
      totpEnableCode = '';
      recoveryCodesModal = res.recovery_codes ?? [];
      appState.toast('ok', tTotp.enabledOk);
      void loadSessions();
      if (appState.isAdmin) void loadUsers();
    } catch (err) {
      totpErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      totpEnableBusy = false;
    }
  }

  async function handleRegenRecovery(e: SubmitEvent) {
    e.preventDefault();
    if (totpRegenBusy) return;
    totpRegenErr = '';
    totpRegenBusy = true;
    try {
      const res = await api.totpRegenerateRecovery(totpRegenPassword, totpRegenCode.trim());
      if (res.csrf_token) setCSRFToken(res.csrf_token);
      if (res.session_id) appState.sessionId = res.session_id;
      appState.recoveryCodesRemaining = res.recovery_codes?.length ?? 0;
      totpRegenModalOpen = false;
      totpRegenPassword = '';
      totpRegenCode = '';
      recoveryCodesModal = res.recovery_codes ?? [];
      appState.toast('ok', tTotp.regenOk);
      if (appState.isAdmin) void loadUsers();
    } catch (err) {
      totpRegenErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      totpRegenBusy = false;
    }
  }

  async function handleDisableTOTP(e: SubmitEvent) {
    e.preventDefault();
    if (totpDisableBusy) return;
    totpDisableErr = '';
    totpDisableBusy = true;
    try {
      await api.totpDisable(totpDisablePassword, totpDisableCode.trim());
      totpDisableModalOpen = false;
      totpDisablePassword = '';
      totpDisableCode = '';
      appState.toast('ok', tTotp.disableReloginOk);
      appState.forceRelogin();
    } catch (err) {
      totpDisableErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      totpDisableBusy = false;
    }
  }

  function downloadRecoveryCodes(codes: string[]) {
    const content = [
      'LiteHTTPD Admin — One-Time 2FA Recovery Codes',
      `User: ${appState.username || 'unknown'}`,
      `Generated: ${new Date().toISOString()}`,
      '',
      ...codes,
      '',
      'Each code can be used only once. Store securely offline.',
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `litehttpd-recovery-codes-${appState.username || 'user'}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function loadSessions() {
    sessionsLoading = true;
    sessionsErr = '';
    try {
      const res = await api.listSessions();
      sessions = res.items ?? [];
    } catch (err) {
      sessionsErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      sessionsLoading = false;
    }
  }

  async function handleRevokeSession(id: string) {
    if (revokingSessionId) return;
    revokingSessionId = id;
    try {
      await api.revokeSession(id);
      appState.toast('ok', tSess.revokedOk);
      await loadSessions();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      revokingSessionId = '';
    }
  }

  async function handleRevokeOtherSessions() {
    if (revokingOthers) return;
    revokingOthers = true;
    try {
      await api.revokeOtherSessions();
      appState.toast('ok', tSess.revokedOthersOk);
      await loadSessions();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      revokingOthers = false;
    }
  }

  async function loadUsers() {
    if (!appState.isAdmin) return;
    usersLoading = true;
    usersErr = '';
    try {
      const res = await api.listUsers();
      users = res.items ?? [];
    } catch (err) {
      usersErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      usersLoading = false;
    }
  }

  async function loadRBACSites() {
    if (!appState.isAdmin) return;
    try {
      const res = await api.sitesList();
      rbacSites = (res.sites ?? []).map((s) => s.name).sort();
    } catch {
      rbacSites = [];
    }
  }

  function openUserCreate() {
    userEditingUsername = null;
    userFormUsername = '';
    userFormPassword = '';
    userFormRole = 'operator';
    userFormEnabled = true;
    userFormScopeMode = 'restricted';
    userFormAllowedSites = '';
    userFormErr = '';
    userModalOpen = true;
    if (rbacSites.length === 0) void loadRBACSites();
  }

  function openUserEdit(u: UserView) {
    userEditingUsername = u.username;
    userFormUsername = u.username;
    userFormPassword = '';
    userFormRole = u.role;
    userFormEnabled = u.enabled;
    userFormScopeMode = u.role === 'admin' ? 'all' : u.site_scope_mode;
    userFormAllowedSites = (u.allowed_sites ?? []).join(', ');
    userFormErr = '';
    userModalOpen = true;
    if (rbacSites.length === 0) void loadRBACSites();
  }

  function toggleAllowedSiteChip(siteName: string) {
    const cur = new Set(parsedAllowedSites);
    if (cur.has(siteName)) {
      cur.delete(siteName);
    } else {
      cur.add(siteName);
    }
    userFormAllowedSites = Array.from(cur).sort().join(', ');
  }

  async function handleSaveUser(e: SubmitEvent) {
    e.preventDefault();
    if (userFormBusy) return;
    userFormErr = '';
    const effectiveScope: SiteScopeMode = userFormRole === 'admin' ? 'all' : userFormScopeMode;
    const effectiveSites = effectiveScope === 'all' ? [] : parsedAllowedSites;
    userFormBusy = true;
    try {
      if (userEditingUsername) {
        const req: UpdateUserRequest = {
          role: userFormRole,
          enabled: userFormEnabled,
          site_scope_mode: effectiveScope,
          allowed_sites: effectiveSites,
        };
        await api.updateUser(userEditingUsername, req);
        appState.toast('ok', tUsers.updatedOk);
      } else {
        const req: CreateUserRequest = {
          username: userFormUsername.trim(),
          password: userFormPassword,
          role: userFormRole,
          enabled: userFormEnabled,
          site_scope_mode: effectiveScope,
          allowed_sites: effectiveSites,
        };
        await api.createUser(req);
        appState.toast('ok', tUsers.createdOk);
      }
      userModalOpen = false;
      await loadUsers();
      void loadSessions();
    } catch (err) {
      userFormErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      userFormBusy = false;
    }
  }

  async function handleResetUserPassword(e: SubmitEvent) {
    e.preventDefault();
    if (!resetPwTarget || resetPwBusy) return;
    resetPwErr = '';
    resetPwBusy = true;
    try {
      await api.resetUserPassword(resetPwTarget.username, resetPwValue);
      resetPwTarget = null;
      resetPwValue = '';
      appState.toast('ok', tUsers.resetPwOk);
      void loadSessions();
    } catch (err) {
      resetPwErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      resetPwBusy = false;
    }
  }

  async function handleConfirmResetUserTOTP() {
    if (!resetTotpTarget || resetTotpBusy) return;
    resetTotpBusy = true;
    try {
      await api.resetUserTOTP(resetTotpTarget.username);
      if (resetTotpTarget.username === appState.username) {
        appState.totpEnabled = false;
        appState.recoveryCodesRemaining = 0;
      }
      resetTotpTarget = null;
      appState.toast('ok', tUsers.resetTotpOk);
      await loadUsers();
      void loadSessions();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      resetTotpBusy = false;
    }
  }

  async function handleConfirmDeleteUser() {
    if (!deleteUserTarget || deleteUserBusy) return;
    deleteUserBusy = true;
    try {
      await api.deleteUser(deleteUserTarget.username);
      deleteUserTarget = null;
      appState.toast('ok', tUsers.deletedOk);
      await loadUsers();
      void loadSessions();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      deleteUserBusy = false;
    }
  }

  /* ── v3.3.0: Alerts Center handlers ── */
  async function loadAlerts() {
    alertsLoading = true;
    alertsErr = '';
    const [chRes, rRes, hRes] = await Promise.allSettled([
      api.alertChannelsList(),
      api.alertRulesGet(),
      api.alertHistory(100),
    ]);
    if (chRes.status === 'fulfilled') alertChannels = chRes.value.items ?? [];
    else alertsErr = chRes.reason instanceof ApiError ? chRes.reason.message : String(chRes.reason);
    if (rRes.status === 'fulfilled') {
      alertRules = (rRes.value.items ?? []).map((r) => ({ ...r, channels: r.channels ? [...r.channels] : [] }));
    }
    if (hRes.status === 'fulfilled') {
      alertHistory = hRes.value.items ?? [];
      if (hRes.value.stats) alertStats = hRes.value.stats;
    }
    alertsLoading = false;
  }

  function openChCreate() {
    chEditingId = null;
    chName = '';
    chType = 'webhook';
    chEnabled = true;
    chWebhookUrl = '';
    chWebhookLoopback = false;
    chWebhookHmac = '';
    chTgToken = '';
    chTgChatId = '';
    chSlackUrl = '';
    chDiscordUrl = '';
    chSmtpHost = '';
    chSmtpPort = 587;
    chSmtpTls = 'starttls';
    chSmtpUser = '';
    chSmtpPass = '';
    chSmtpFrom = '';
    chSmtpTo = '';
    chFormErr = '';
    chModalOpen = true;
  }

  function openChEdit(ch: AlertChannelView) {
    chEditingId = ch.id;
    chName = ch.name;
    chType = ch.type;
    chEnabled = ch.enabled;
    chWebhookUrl = '';
    chWebhookLoopback = Boolean(ch.allow_loopback);
    chWebhookHmac = '';
    chTgToken = '';
    chTgChatId = '';
    chSlackUrl = '';
    chDiscordUrl = '';
    chSmtpHost = '';
    chSmtpPort = 587;
    chSmtpTls = 'starttls';
    chSmtpUser = '';
    chSmtpPass = '';
    chSmtpFrom = '';
    chSmtpTo = '';
    chFormErr = '';
    chModalOpen = true;
  }

  async function handleSaveChannel(e: SubmitEvent) {
    e.preventDefault();
    if (chSaving || !chName.trim()) return;
    chFormErr = '';
    const input: AlertChannelInput = {
      name: chName.trim(),
      type: chType,
      enabled: chEnabled,
    };
    if (chType === 'webhook') {
      input.webhook = {
        url: chWebhookUrl.trim(),
        allow_loopback: chWebhookLoopback,
        hmac_secret: chWebhookHmac.trim() || undefined,
      };
    } else if (chType === 'telegram') {
      input.telegram = {
        bot_token: chTgToken.trim(),
        chat_id: chTgChatId.trim(),
      };
    } else if (chType === 'slack') {
      input.slack = { webhook_url: chSlackUrl.trim() };
    } else if (chType === 'discord') {
      input.discord = { webhook_url: chDiscordUrl.trim() };
    } else {
      input.smtp = {
        host: chSmtpHost.trim(),
        port: Number(chSmtpPort) || (chSmtpTls === 'implicit' ? 465 : 587),
        tls_mode: chSmtpTls,
        username: chSmtpUser.trim() || undefined,
        password: chSmtpPass || undefined,
        from: chSmtpFrom.trim(),
        to: chSmtpTo
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      };
    }
    chSaving = true;
    try {
      if (chEditingId) {
        await api.alertChannelUpdate(chEditingId, input);
      } else {
        await api.alertChannelCreate(input);
      }
      chModalOpen = false;
      appState.toast('ok', isZh ? '告警渠道已保存' : 'Alert channel saved');
      await loadAlerts();
    } catch (err) {
      chFormErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      chSaving = false;
    }
  }

  async function handleTestChannel(id: string) {
    if (alertTestingId) return;
    alertTestingId = id;
    try {
      const res = await api.alertChannelTest(id);
      if (res.ok) appState.toast('ok', isZh ? '测试通知发送成功' : 'Test alert delivered');
      else appState.toast('err', res.error || (isZh ? '发送失败' : 'Test failed'));
      await loadAlerts();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      alertTestingId = '';
    }
  }

  async function handleDeleteChannel(id: string) {
    try {
      await api.alertChannelDelete(id);
      appState.toast('ok', isZh ? '已删除告警渠道' : 'Alert channel deleted');
      await loadAlerts();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    }
  }

  async function handleSaveAlertRules() {
    if (alertRulesSaving) return;
    alertRulesSaving = true;
    try {
      await api.alertRulesPut(alertRules);
      appState.toast('ok', isZh ? '告警规则已保存' : 'Alert rules saved');
      await loadAlerts();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      alertRulesSaving = false;
    }
  }

  function alertRuleLabel(id: string): string {
    if (id === 'cert_expiring') return isZh ? '证书即将过期 (天)' : 'Cert Expiring (days)';
    if (id === 'upstream_down') return isZh ? '上游节点故障' : 'Upstream Down';
    if (id === 'ols_unhealthy') return isZh ? 'OLS 进程异常' : 'OLS Unhealthy';
    if (id === 'defense_spike') return isZh ? '5D 拦截激增 (次数)' : 'Defense Block Spike';
    if (id === 'extapp_waitq') return isZh ? 'ExtApp WAITQ 积压' : 'ExtApp WAITQ Backlog';
    return id;
  }

  /* ── v3.3.0: Config Bundle Export / Preview / Apply ── */
  async function handleExportBundle() {
    if (bundleExportBusy) return;
    bundleExportBusy = true;
    bundleErr = '';
    try {
      const data = await api.configExport();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `litehttpd-bundle-v${data.schema_version || 1}-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      appState.toast('ok', isZh ? '已导出脱敏配置包（零密钥/零脚本）' : 'Exported redacted bundle');
    } catch (err) {
      bundleErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      bundleExportBusy = false;
    }
  }

  async function handleBundleFileSelect(ev: Event) {
    const input = ev.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    bundleErr = '';
    bundlePreview = null;
    bundleFileName = file.name;
    try {
      const txt = await file.text();
      bundleRawText = txt;
      bundleParsed = JSON.parse(txt) as unknown;
      bundleOverwriteSites = [];
    } catch (err) {
      bundleParsed = null;
      bundleErr = err instanceof Error ? err.message : String(err);
    }
  }

  function toggleOverwriteSite(name: string) {
    if (bundleOverwriteSites.includes(name)) {
      bundleOverwriteSites = bundleOverwriteSites.filter((s) => s !== name);
    } else {
      bundleOverwriteSites = [...bundleOverwriteSites, name];
    }
  }

  async function handleBundlePreview() {
    if (!bundleParsed || bundlePreviewBusy) return;
    bundlePreviewBusy = true;
    bundleErr = '';
    try {
      const res = await api.configImportPreview({
        bundle: bundleParsed,
        credential_policy: bundleCredPolicy,
        overwrite_sites: bundleOverwriteSites,
      });
      bundlePreview = res;
      bundleDiffFiles = [{ path: bundleFileName || 'bundle.json', existed: true, diff: res.diff }];
      bundleDiffOpen = true;
    } catch (err) {
      bundleErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      bundlePreviewBusy = false;
    }
  }

  async function handleBundleApply() {
    if (!bundleParsed || !bundlePreview || bundleApplyBusy) return;
    bundleApplyBusy = true;
    bundleErr = '';
    try {
      const res = await api.configImportApply({
        bundle: bundleParsed,
        credential_policy: bundleCredPolicy,
        overwrite_sites: bundleOverwriteSites,
        preview_token: bundlePreview.preview_token,
      });
      bundleDiffOpen = false;
      bundlePreview = null;
      appState.toast(
        'ok',
        isZh
          ? `配置包已安全应用（站点 ${res.sites_applied}，Access List ${res.access_lists_applied}）`
          : `Bundle applied (${res.sites_applied} site(s), ${res.access_lists_applied} access list(s))`,
        5000,
      );
    } catch (err) {
      bundleErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      bundleApplyBusy = false;
    }
  }

  async function loadPanelSettings() {
    settingsLoading = true;
    settingsLoaded = false;
    settingsErr = '';
    auditErr = '';
    const [sRes, aRes] = await Promise.allSettled([api.settingsGet(), api.auditLog(200)]);

    if (sRes.status === 'fulfilled') {
      const s = sRes.value;
      panelDomain = s.settings.panel_domain ?? '';
      acmeEmail = s.settings.acme_email ?? '';
      acmeStaging = Boolean(s.settings.acme_staging);
      secretPrefix = s.settings.secret_path_prefix ?? '';
      originalPrefix = secretPrefix;
      allowlistText = (s.settings.ip_allowlist ?? []).join('\n');
      tlsFingerprint = s.tls_fingerprint ?? '';
      tlsExpiresAt = s.tls_expires_at ?? '';
      settingsLoaded = true;
    } else {
      settingsErr = sRes.reason instanceof ApiError ? sRes.reason.message : String(sRes.reason);
      settingsLoaded = false;
    }

    if (aRes.status === 'fulfilled') {
      events = aRes.value.events ?? [];
    } else {
      auditErr = aRes.reason instanceof ApiError ? aRes.reason.message : String(aRes.reason);
    }

    settingsLoading = false;
  }

  async function refreshAudit() {
    if (!appState.isAdmin) return;
    auditErr = '';
    try {
      const res = await api.auditLog(200);
      events = res.events ?? [];
    } catch (err) {
      auditErr = err instanceof ApiError ? err.message : String(err);
      appState.toast('err', auditErr);
    }
  }

  function scheduleLogQueryReload() {
    if (logQueryTimer) clearTimeout(logQueryTimer);
    logQueryTimer = setTimeout(() => {
      logQueryTimer = null;
      void loadLogs();
    }, 300);
  }

  // Deep-link consumption from DashboardView (certs/logs/panel/audit)
  $effect(() => {
    const requested = appState.selectedSystemTab;
    if (requested) {
      untrack(() => {
        appState.selectedSystemTab = null;
        if (!appState.isAdmin && (requested === 'logs' || requested === 'audit')) {
          activeTab = 'panel';
        } else {
          activeTab = requested === 'audit' ? 'panel' : requested;
        }
      });
    }
  });

  // Initial load for active tab + reload ONLY when switching tabs
  $effect(() => {
    const tab = activeTab;
    const isAdmin = appState.isAdmin;
    untrack(() => {
      if (!isAdmin && (tab === 'logs' || tab === 'alerts' || tab === 'migrate')) {
        activeTab = 'panel';
        return;
      }
      if (tab === 'logs') {
        void loadLogs();
      } else if (tab === 'certs') {
        void loadCerts();
        void loadCertSites();
        if (isAdmin) void loadDNSProviders();
      } else if (tab === 'alerts') {
        void loadAlerts();
      } else if (tab === 'panel') {
        void loadSessions();
        if (isAdmin) {
          if (!settingsLoaded) void loadPanelSettings();
          void loadTokens();
          void loadUsers();
          void loadRBACSites();
        }
      }
    });
  });

  // Clear pending debounce timer on unmount
  $effect(() => {
    return () => {
      if (logQueryTimer) {
        clearTimeout(logQueryTimer);
        logQueryTimer = null;
      }
    };
  });

  // Auto-refresh timer for logs
  $effect(() => {
    if (activeTab !== 'logs' || !logAutoRefresh) return;
    const timer = setInterval(() => {
      void loadLogs();
    }, 4000);
    return () => clearInterval(timer);
  });

  async function renewCert(cert: CertificateInfo) {
    renewingScope = cert.cert_id || cert.scope;
    try {
      if (cert.cert_id) {
        const challenge = cert.challenge === 'dns-01' ? 'dns-01' : 'http-01';
        if (challenge === 'dns-01' && !cert.dns_provider_id) {
          appState.toast(
            'err',
            isZh
              ? '该 DNS-01 托管证书未绑定有效的 DNS 服务商（可能已被删除），请使用「签发」表单重新指定服务商后再续期。'
              : 'This DNS-01 managed certificate has no DNS provider configured (it may have been deleted). Re-issue it via the issuance form with a valid DNS provider.',
            6000,
          );
          return;
        }
        const domains = cert.sans?.length ? cert.sans : cert.domain ? [cert.domain] : [];
        if (domains.length === 0) {
          appState.toast(
            'err',
            isZh
              ? '该托管证书缺少域名信息，无法续期。'
              : 'This managed certificate has no domain names and cannot be renewed.',
            6000,
          );
          return;
        }
        await api.certIssue({
          domains,
          challenge,
          dns_provider_id: challenge === 'dns-01' ? cert.dns_provider_id : undefined,
          force: true,
        });
      } else {
        const targetSite = certTargetSite(cert);
        if (!targetSite) {
          appState.toast(
            'err',
            isZh
              ? '无法确定该证书对应的站点，请通过「签发」表单重新签发。'
              : 'Unable to determine a site for this certificate. Re-issue it via the issuance form.',
            6000,
          );
          return;
        }
        await api.siteIssueSSL(targetSite, { force: true });
      }
      appState.toast('ok', `${appState.t.sites.sslOk} (${cert.domain})`);
      await loadCerts();
    } catch (err) {
      appState.toast('err', err instanceof ApiError ? err.message : String(err));
    } finally {
      renewingScope = '';
    }
  }

  async function saveSettings(e: SubmitEvent) {
    e.preventDefault();
    if (saving || !settingsLoaded) return;
    saving = true;
    settingsErr = '';
    prefixNotice = '';
    const list = allowlistText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    const nextPrefix = secretPrefix.trim();
    try {
      await api.settingsPut(
        {
          panel_domain: panelDomain.trim(),
          acme_email: acmeEmail.trim(),
          acme_staging: acmeStaging,
          secret_path_prefix: nextPrefix,
          ip_allowlist: list,
        },
        issueSslOnSave && Boolean(panelDomain.trim()),
      );
      if (nextPrefix !== originalPrefix) {
        prefixNotice = `${window.location.origin}${nextPrefix || ''}/`;
        originalPrefix = nextPrefix;
      }
      appState.toast('ok', appState.t.settings.settingsSaved);
      void refreshAudit();
    } catch (err) {
      settingsErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      saving = false;
    }
  }

  async function handlePassword(e: SubmitEvent) {
    e.preventDefault();
    pwErr = '';
    if (newPassword !== confirmPassword) {
      pwErr = appState.t.settings.passwordMismatch;
      return;
    }
    pwBusy = true;
    try {
      const res = await api.changePassword(currentPassword, newPassword);
      setCSRFToken(res.csrf_token);
      if (res.session_id) appState.sessionId = res.session_id;
      currentPassword = '';
      newPassword = '';
      confirmPassword = '';
      appState.toast('ok', appState.t.settings.passwordUpdated);
      if (appState.isAdmin) void refreshAudit();
    } catch (err) {
      pwErr = err instanceof ApiError ? err.message : String(err);
    } finally {
      pwBusy = false;
    }
  }

  async function copyText(text: string) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      appState.toast('ok', appState.t.common.copied);
    } catch {
      // ignore clipboard errors
    }
  }

  function logLevelTone(lvl: string | undefined): string {
    const u = (lvl || '').toUpperCase();
    if (u === 'ERROR') return 'err';
    if (u === 'WARN' || u === 'WARNING') return 'warn';
    if (u === 'NOTICE') return 'accent';
    return 'neutral';
  }

  function certDaysTone(c: CertificateInfo): string {
    if (!c.valid || c.days_remaining <= 0) return 'err';
    if (c.days_remaining <= 30) return 'warn';
    return 'ok';
  }

  function sourceLabel(src: CertificateInfo['source']): string {
    if (src === 'acme') return 'ACME';
    if (src === 'custom') return tTls.sourceCustom;
    return 'Listener';
  }

  function providerTypeLabel(typ: DNSProviderType): string {
    if (typ === 'cloudflare') return tDns.typeCloudflare;
    if (typ === 'aliyun') return tDns.typeAliyun;
    if (typ === 'dnspod') return tDns.typeDnspod;
    if (typ === 'route53') return tDns.typeRoute53;
    if (typ === 'hetzner') return tDns.typeHetzner;
    if (typ === 'porkbun') return tDns.typePorkbun;
    if (typ === 'digitalocean') return tDns.typeDigitalOcean;
    return tDns.typeWebhook;
  }

  function authMethodLabel(method: string): string {
    if (method === 'totp') return tSess.methodTotp;
    if (method === 'recovery_code') return tSess.methodRecovery;
    return tSess.methodPassword;
  }

  function roleBadgeTone(role: UserRole): string {
    if (role === 'admin') return 'accent';
    if (role === 'operator') return 'warn';
    return 'neutral';
  }

  let openApiUrl = $derived.by(() => {
    if (typeof window === 'undefined') return '/api/v1/openapi.json';
    const rawPrefix = (originalPrefix || '').trim();
    if (rawPrefix) {
      const normalized = rawPrefix.startsWith('/') ? rawPrefix : `/${rawPrefix}`;
      return `${window.location.origin}${normalized.replace(/\/+$/, '')}/api/v1/openapi.json`;
    }
    const basePath = window.location.pathname.replace(/\/(?:setup)?$/, '');
    return `${window.location.origin}${basePath.replace(/\/+$/, '')}/api/v1/openapi.json`;
  });

  let mcpConfigSnippet = $derived.by(() =>
    JSON.stringify(
      {
        mcpServers: {
          litehttpd: {
            command: 'litehttpd-admin',
            args: ['mcp', '--read-only'],
          },
        },
      },
      null,
      2,
    ),
  );

  let filteredEvents = $derived.by(() => {
    const q = auditQuery.trim().toLowerCase();
    return events.filter((ev) => {
      if (auditResultFilter !== 'all' && ev.result.toLowerCase() !== auditResultFilter) return false;
      if (!q) return true;
      return (
        ev.actor.toLowerCase().includes(q) ||
        ev.action.toLowerCase().includes(q) ||
        (ev.target ?? '').toLowerCase().includes(q) ||
        (ev.remote_ip ?? '').toLowerCase().includes(q) ||
        (ev.detail ?? '').toLowerCase().includes(q)
      );
    });
  });

  function resultTone(res: string): string {
    const r = res.toLowerCase();
    if (r === 'ok') return 'ok';
    if (r === 'denied') return 'warn';
    return 'err';
  }
</script>

<svelte:window onkeydown={handleSysKeydown} />

<div class="pg-page">
  <header class="pg-header">
    <div>
      <h1 class="pg-title">{appState.t.system.title}</h1>
      <p class="pg-subtitle">{appState.t.system.subtitle}</p>
    </div>
    <div class="pg-actions">
      <div class="pg-tabs" role="tablist">
        {#if appState.isAdmin}
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'logs'}
            class={['pg-tab', { active: activeTab === 'logs' }]}
            onclick={() => (activeTab = 'logs')}
          >
            <Icon name="terminal" size={14} />
            {isZh ? '实时日志' : 'Live Logs'}
          </button>
        {/if}
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'certs'}
          class={['pg-tab', { active: activeTab === 'certs' }]}
          onclick={() => (activeTab = 'certs')}
        >
          <Icon name="lock" size={14} />
          {isZh ? '证书中心' : 'Certificates'}
        </button>
        {#if appState.isAdmin}
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'alerts'}
            class={['pg-tab', { active: activeTab === 'alerts' }]}
            onclick={() => (activeTab = 'alerts')}
          >
            <Icon name="alert" size={14} />
            {isZh ? '告警中心' : 'Alerts'}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'migrate'}
            class={['pg-tab', { active: activeTab === 'migrate' }]}
            onclick={() => (activeTab = 'migrate')}
          >
            <Icon name="layers" size={14} />
            {isZh ? '配置迁移' : 'Migrate'}
          </button>
        {/if}
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'panel'}
          class={['pg-tab', { active: activeTab === 'panel' }]}
          onclick={() => (activeTab = 'panel')}
        >
          <Icon name="settings" size={14} />
          {isZh ? '面板与安全设置' : 'Panel & Security'}
        </button>
      </div>
    </div>
  </header>

  {#if activeTab === 'logs'}
    <section class="pg-surface log-toolbar">
      <div class="toolbar-row">
        <div class="chip-wrap" role="group" aria-label={appState.t.system.logFile}>
          {#each LOG_FILES as lf (lf)}
            <button
              type="button"
              class={['pg-chip mono', { active: logFile === lf }]}
              aria-pressed={logFile === lf}
              onclick={() => {
                logFile = lf;
                void loadLogs();
              }}
            >
              {lf}
            </button>
          {/each}
        </div>

        <div class="toolbar-controls">
          <select
            class="pg-select ctrl-sel"
            aria-label={appState.t.system.logLevel}
            bind:value={logLevel}
            onchange={() => void loadLogs()}
          >
            {#each LOG_LEVELS as lv (lv)}
              <option value={lv}>{lv || (isZh ? '全部级别' : 'All levels')}</option>
            {/each}
          </select>

          <select
            class="pg-select ctrl-sel mono"
            aria-label={isZh ? '显示行数' : 'Line limit'}
            bind:value={logLines}
            onchange={() => void loadLogs()}
          >
            {#each LINE_OPTIONS as cnt (cnt)}
              <option value={cnt}>{cnt} {isZh ? '行' : 'lines'}</option>
            {/each}
          </select>

          <input
            type="text"
            class="pg-input ctrl-search"
            aria-label={appState.t.system.logSearch}
            placeholder={appState.t.system.logSearch}
            bind:value={logQuery}
            oninput={scheduleLogQueryReload}
            onkeydown={(e) => {
              if (e.key === 'Enter') {
                if (logQueryTimer) {
                  clearTimeout(logQueryTimer);
                  logQueryTimer = null;
                }
                void loadLogs();
              }
            }}
          />

          <label class="pg-switch">
            <input type="checkbox" bind:checked={logAutoRefresh} />
            <span class="pg-switch-track"></span>
            <span class="switch-text">{isZh ? '自动刷新' : 'Auto'}</span>
          </label>

          <button type="button" class="pg-btn subtle sm" disabled={logLoading} onclick={() => void loadLogs()}>
            <Icon name="refresh" size={13} />
            {appState.t.common.refresh}
          </button>
        </div>
      </div>

      {#if logTruncated}
        <div class="dim" style="font-size:12px">{appState.t.system.logTruncated}</div>
      {/if}
    </section>

    {#if logErr}
      <div class="pg-alert warn" style="margin-top:14px">
        <Icon name="warn" size={15} />
        <span class="mono">{logErr}</span>
      </div>
    {/if}

    <section class="pg-surface log-list-surface">
      {#if logLoading && logEntries.length === 0}
        <div class="dim" style="padding:20px;text-align:center">{appState.t.common.loading}</div>
      {:else if logEntries.length === 0}
        <div class="dim" style="padding:24px;text-align:center">
          {isZh ? '暂无匹配日志记录。' : 'No matching log entries.'}
        </div>
      {:else}
        <div class="log-rows">
          {#each logEntries as entry, i (`${entry.line}:${i}`)}
            <div class="log-row">
              <div class="log-line-head">
                <span class="log-ln mono tabular dim">#{entry.line}</span>
                {#if entry.level}
                  <span class={['pg-badge mono', logLevelTone(entry.level)]}>{entry.level}</span>
                {/if}
                <code class="log-text mono">{entry.text}</code>
              </div>
              {#if (isZh ? entry.hint_zh : entry.hint_en)}
                <div class="log-hint">
                  <Icon name="info" size={13} />
                  <span>{isZh ? entry.hint_zh : entry.hint_en}</span>
                </div>
              {/if}
            </div>
          {/each}
        </div>
      {/if}
    </section>
  {:else if activeTab === 'certs'}
    <div class="stack" style="gap:18px">
      <section class="pg-surface sys-section">
        <div class="pg-section-head">
          <div>
            <h2 class="pg-section-title">{tTls.certsTableTitle}</h2>
            <p class="panel-lead">{tTls.certsTableDesc}</p>
          </div>
          <div class="row" style="gap:8px">
            {#if appState.hasScope('cert:write')}
              <button
                type="button"
                class={['pg-btn sm', showIssueForm ? 'subtle' : 'primary']}
                onclick={() => {
                  issueErr = '';
                  showIssueForm = !showIssueForm;
                }}
              >
                <Icon name={showIssueForm ? 'x' : 'plus'} size={13} />
                <span>{showIssueForm ? tDns.issueToggleHide : tDns.issueBtn}</span>
              </button>
            {/if}
            <button
              type="button"
              class="pg-btn subtle sm"
              disabled={certsLoading}
              onclick={() => {
                void loadCerts();
                void loadCertSites();
                if (appState.isAdmin) void loadDNSProviders();
              }}
            >
              <Icon name="refresh" size={13} />
              {appState.t.common.refresh}
            </button>
          </div>
        </div>

        <!-- Quick 3-Way TLS Audit Bar (Admin Only) -->
        {#if appState.isAdmin}
          <form
            class="quick-audit-bar"
            onsubmit={(e) => {
              e.preventDefault();
              void runTLSAudit({ key: '__quick__', domain: quickAuditDomain });
            }}
          >
            <span class="dim quick-audit-label">{tTls.quickLabel}</span>
            <input
              type="text"
              class="pg-input mono quick-audit-input"
              bind:value={quickAuditDomain}
              placeholder={tTls.quickPlaceholder}
            />
            <label class="pg-switch" style="font-size:12px; white-space:nowrap">
              <input type="checkbox" bind:checked={checkOcsp} />
              <span class="pg-switch-track"></span>
              <span>{tTls.checkOcspLabel}</span>
            </label>
            <button
              type="submit"
              class="pg-btn subtle sm"
              disabled={tlsAuditBusyKey === '__quick__' || !quickAuditDomain.trim()}
            >
              <Icon name="shield" size={13} />
              <span>{tlsAuditBusyKey === '__quick__' ? tTls.running : tTls.runBtn}</span>
            </button>
          </form>
        {/if}

        <!-- Collapsible Wildcard / Multi-SAN Issuance Panel -->
        {#if showIssueForm}
          <form class="pg-surface bordered stack issue-panel" onsubmit={handleIssueCert}>
            <div class="pg-section-head">
              <div>
                <h3 class="sub-card-title">{tDns.issueTitle}</h3>
                <p class="panel-lead">{tDns.issueSubtitle}</p>
              </div>
            </div>
            {#if issueErr}
              <div class="pg-alert err">
                <Icon name="error" size={15} />
                <span>{issueErr}</span>
              </div>
            {/if}
            <div class="grid-2">
              <div class="pg-field">
                <label class="pg-field-label" for="cert-issue-domains">{tDns.domainsLabel}</label>
                <input
                  id="cert-issue-domains"
                  type="text"
                  class="pg-input mono"
                  bind:value={issueDomainsText}
                  placeholder={tDns.domainsPlaceholder}
                  required
                />
                <span class="pg-field-hint">{tDns.domainsHint}</span>
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="cert-issue-challenge">{tDns.challengeLabel}</label>
                <select id="cert-issue-challenge" class="pg-select" bind:value={issueChallenge}>
                  <option value="http-01">{tDns.challengeHttp}</option>
                  <option value="dns-01">{tDns.challengeDns}</option>
                </select>
              </div>
            </div>
            {#if issueChallenge === 'dns-01'}
              <div class="pg-field">
                <label class="pg-field-label" for="cert-issue-provider">{tDns.providerLabel}</label>
                {#if dnsProviders.length === 0}
                  <div class="pg-alert warn">
                    <Icon name="warn" size={14} />
                    <span>{tDns.noProvidersHint}</span>
                  </div>
                {:else}
                  <select id="cert-issue-provider" class="pg-select" bind:value={issueProviderId}>
                    <option value="">{tDns.providerPlaceholder}</option>
                    {#each dnsProviders as prov (prov.id)}
                      <option value={prov.id}>{prov.name} ({providerTypeLabel(prov.type)})</option>
                    {/each}
                  </select>
                {/if}
              </div>
            {/if}
            <div class="row-between">
              <label class="pg-switch">
                <input type="checkbox" bind:checked={issueForce} />
                <span class="pg-switch-track"></span>
                <span class="switch-text">{tDns.forceLabel}</span>
              </label>
              <div class="row" style="gap:8px">
                <button type="button" class="pg-btn subtle sm" onclick={() => (showIssueForm = false)}>
                  {appState.t.common.cancel}
                </button>
                <button type="submit" class="pg-btn primary sm" disabled={issueBusy}>
                  <Icon name="lock" size={13} />
                  <span>{issueBusy ? tDns.issuing : tDns.issueSubmit}</span>
                </button>
              </div>
            </div>
          </form>
        {/if}

        {#if appState.isAdmin && tlsAuditErr}
          <div class="pg-alert err">
            <Icon name="error" size={15} />
            <span class="mono">{tlsAuditErr}</span>
          </div>
        {/if}

        {#if appState.isAdmin && tlsAuditReport}
          <TLSAuditPanel report={tlsAuditReport} onClose={() => (tlsAuditReport = null)} />
        {/if}

        {#if certsErr}
          <div class="pg-alert err">
            <Icon name="error" size={15} />
            <span class="mono">{certsErr}</span>
          </div>
        {/if}

        <div class="pg-table-wrap">
          <table class="pg-table">
            <thead>
              <tr>
                <th>{tTls.colDomainSans}</th>
                <th>{tTls.colScope}</th>
                <th>{tTls.colSource}</th>
                <th>{tTls.colChallenge}</th>
                <th>{tTls.colIssuer}</th>
                <th>{tTls.colExpires}</th>
                <th>{tTls.colRemaining}</th>
                <th class="col-right">{appState.t.common.actions}</th>
              </tr>
            </thead>
            <tbody>
              {#if certsLoading && certs.length === 0}
                <tr>
                  <td colspan="8" class="dim" style="text-align:center;padding:24px">{appState.t.common.loading}</td>
                </tr>
              {:else if certs.length === 0}
                <tr>
                  <td colspan="8" class="dim" style="text-align:center;padding:24px">{appState.t.system.certsEmpty}</td>
                </tr>
              {:else}
                {#each certs as c (`${c.cert_id ?? ''}:${c.scope}:${c.cert_path}`)}
                  <tr>
                    <td>
                      <div class="mono" style="font-weight:560">{c.domain || '—'}</div>
                      {#if c.sans && c.sans.length > 0}
                        <div class="san-meta">
                          {#if c.sans.length > 1}
                            <span class="pg-badge neutral mono san-count">{c.sans.length} {tTls.sanCountSuffix}</span>
                          {/if}
                          <span class="dim mono" style="font-size:11.5px;overflow-wrap:anywhere">
                            {c.sans.join(', ')}
                          </span>
                        </div>
                      {/if}
                      {#if c.referenced_sites && c.referenced_sites.length > 0}
                        <div class="dim mono" style="font-size:11px;margin-top:2px">
                          {tTls.referencedSites}: {c.referenced_sites.join(', ')}
                        </div>
                      {/if}
                      {#if c.last_error}
                        <div class="cert-err mono">{tTls.lastError}: {c.last_error}</div>
                      {:else if c.error}
                        <div class="cert-err mono">{c.error}</div>
                      {/if}
                    </td>
                    <td class="mono dim">{c.scope}</td>
                    <td><span class="pg-badge neutral">{sourceLabel(c.source)}</span></td>
                    <td>
                      {#if c.challenge}
                        <span class={['pg-badge mono', c.challenge === 'dns-01' ? 'accent' : 'neutral']}>
                          {c.challenge === 'dns-01' ? tTls.challengeDns : tTls.challengeHttp}
                        </span>
                      {:else}
                        <span class="dim">—</span>
                      {/if}
                    </td>
                    <td class="dim" style="font-size:12.5px">{c.issuer || '—'}</td>
                    <td class="mono tabular dim">{c.not_after ? fmtTime(c.not_after) : '—'}</td>
                    <td>
                      <span class={['pg-badge mono tabular', certDaysTone(c)]}>
                        {#if !c.valid}
                          {tTls.statusInvalid}
                        {:else}
                          {c.days_remaining}d
                        {/if}
                      </span>
                    </td>
                    <td class="col-right">
                      <div class="cert-actions">
                        {#if appState.isAdmin && c.domain}
                          <button
                            type="button"
                            class="pg-btn subtle sm"
                            disabled={tlsAuditBusyKey === (c.cert_id || `${c.scope}:${c.cert_path}`)}
                            onclick={() =>
                              void runTLSAudit({
                                key: c.cert_id || `${c.scope}:${c.cert_path}`,
                                domain: c.domain,
                                certPath: c.cert_path,
                              })}
                          >
                            <Icon name="shield" size={12} />
                            {tlsAuditBusyKey === (c.cert_id || `${c.scope}:${c.cert_path}`) ? tTls.running : tTls.btnLabel}
                          </button>
                        {/if}
                        {#if c.source !== 'listener' && certTargetSite(c)}
                          <button
                            type="button"
                            class="pg-btn subtle sm"
                            onclick={() => appState.openSiteDetail(certTargetSite(c))}
                          >
                            {tTls.sslSettingsBtn}
                          </button>
                        {/if}
                        {#if c.source === 'acme' && appState.hasScope('cert:write')}
                          <button
                            type="button"
                            class="pg-btn primary sm"
                            disabled={renewingScope === (c.cert_id || c.scope)}
                            onclick={() => void renewCert(c)}
                          >
                            {renewingScope === (c.cert_id || c.scope)
                              ? appState.t.sites.issuingSsl
                              : appState.t.sites.renewSsl}
                          </button>
                        {/if}
                      </div>
                    </td>
                  </tr>
                {/each}
              {/if}
            </tbody>
          </table>
        </div>
      </section>

      <!-- DNS-01 Providers Vault (Admin Only) -->
      {#if appState.isAdmin}
      <section class="pg-surface sys-section">
        <div class="pg-section-head">
          <div>
            <h2 class="pg-section-title">
              <Icon name="key" size={15} />
              {tDns.providersTitle}
            </h2>
            <p class="panel-lead">{tDns.providersSubtitle}</p>
          </div>
          <div class="row" style="gap:8px">
            <button
              type="button"
              class="pg-btn subtle sm"
              disabled={dnsProvidersLoading}
              onclick={() => void loadDNSProviders()}
            >
              <Icon name="refresh" size={13} />
              {appState.t.common.refresh}
            </button>
            <button type="button" class="pg-btn primary sm" onclick={openDNSCreate}>
              <Icon name="plus" size={13} />
              {tDns.addProvider}
            </button>
          </div>
        </div>

        <div class="pg-alert info" style="font-size:12.5px">
          <Icon name="info" size={14} />
          <span>{tDns.vaultNote}</span>
        </div>

        {#if dnsProvidersErr}
          <div class="pg-alert err">
            <Icon name="error" size={15} />
            <span class="mono">{dnsProvidersErr}</span>
          </div>
        {/if}

        <div class="pg-table-wrap">
          <table class="pg-table">
            <thead>
              <tr>
                <th>{tDns.colName}</th>
                <th>{tDns.colType}</th>
                <th>{tDns.colZone}</th>
                <th>{tDns.colCreds}</th>
                <th class="col-right">{appState.t.common.actions}</th>
              </tr>
            </thead>
            <tbody>
              {#if dnsProvidersLoading && dnsProviders.length === 0}
                <tr>
                  <td colspan="5" class="dim" style="text-align:center;padding:20px">{appState.t.common.loading}</td>
                </tr>
              {:else if dnsProviders.length === 0}
                <tr>
                  <td colspan="5" class="dim" style="text-align:center;padding:22px">{tDns.emptyProviders}</td>
                </tr>
              {:else}
                {#each dnsProviders as prov (prov.id)}
                  <tr>
                    <td>
                      <div style="font-weight:560">{prov.name}</div>
                      <div class="dim mono" style="font-size:11px">{prov.id}</div>
                      {#if dnsTestResults[prov.id]}
                        <div class={['dns-test-status mono', dnsTestResults[prov.id].ok ? 'ok' : 'err']}>
                          {dnsTestResults[prov.id].ok
                            ? `${tDns.testPass}${dnsTestResults[prov.id].zone ? ` (${dnsTestResults[prov.id].zone})` : ''}${dnsTestResults[prov.id].message ? ` · ${dnsTestResults[prov.id].message}` : ''}`
                            : `${tDns.testFail}: ${dnsTestResults[prov.id].error || dnsTestResults[prov.id].message || ''}`}
                        </div>
                      {/if}
                    </td>
                    <td>
                      <div class="row" style="gap:5px">
                        <span class="pg-badge neutral mono">{providerTypeLabel(prov.type)}</span>
                        {#if prov.allow_loopback}
                          <span class="pg-badge warn mono">{tDns.loopbackBadge}</span>
                        {/if}
                      </div>
                    </td>
                    <td class="mono dim" style="font-size:12px;overflow-wrap:anywhere">{prov.zone_hint || '—'}</td>
                    <td class="mono dim" style="font-size:12px;overflow-wrap:anywhere">{prov.masked_summary}</td>
                    <td class="col-right">
                      <div class="cert-actions">
                        <button
                          type="button"
                          class="pg-btn subtle sm"
                          disabled={dnsTestingId === prov.id}
                          onclick={() => void handleTestDNSProvider(prov)}
                        >
                          {dnsTestingId === prov.id ? tDns.testingBtn : tDns.testBtn}
                        </button>
                        <button type="button" class="pg-btn ghost sm" onclick={() => openDNSEdit(prov)}>
                          {appState.t.common.edit}
                        </button>
                        <button type="button" class="pg-btn danger sm" onclick={() => openDNSDelete(prov)}>
                          <Icon name="trash" size={13} />
                        </button>
                      </div>
                    </td>
                  </tr>
                {/each}
              {/if}
            </tbody>
          </table>
        </div>
      </section>
      {/if}
    </div>
  {:else if activeTab === 'panel'}
    <!-- Panel & Security Settings -->
    <div class="stack">
      <div class={appState.isAdmin ? 'grid-2' : 'stack'} style="align-items:start">
        {#if appState.isAdmin}
        <section class="pg-surface sys-section">
          <div class="pg-section-head">
            <h2 class="pg-section-title">
              <Icon name="settings" size={15} />
              {appState.t.settings.panelSecurity}
            </h2>
            <button type="button" class="pg-btn subtle sm" onclick={() => void loadPanelSettings()}>
              <Icon name="refresh" size={13} />
            </button>
          </div>

          {#if settingsLoading}
            <div class="dim">{appState.t.common.loading}</div>
          {:else if !settingsLoaded}
            <div class="pg-alert err">
              <Icon name="error" size={15} />
              <span>{settingsErr || (isZh ? '未能加载面板设置，已禁用保存以防止覆盖配置。' : 'Failed to load panel settings. Saving is disabled to prevent overwriting existing configuration.')}</span>
              <button type="button" class="pg-btn subtle sm" onclick={() => void loadPanelSettings()}>
                <Icon name="refresh" size={13} />
                {isZh ? '重试' : 'Retry'}
              </button>
            </div>
          {:else}
            <form class="stack" onsubmit={saveSettings}>
              {#if settingsErr}
                <div class="pg-alert err">
                  <Icon name="error" size={15} />
                  <span>{settingsErr}</span>
                </div>
              {/if}
              {#if prefixNotice}
                <div class="pg-alert warn">
                  <Icon name="warn" size={15} />
                  <span>
                    {appState.t.settings.prefixChangedWarn}
                    <code class="mono">{prefixNotice}</code>
                  </span>
                </div>
              {/if}

              <div class="pg-field">
                <label class="pg-field-label" for="set-domain">{appState.t.settings.panelDomain}</label>
                <input id="set-domain" class="pg-input mono" type="text" bind:value={panelDomain} placeholder="panel.example.com" />
                <span class="pg-field-hint">{appState.t.settings.panelDomainHint}</span>
              </div>

              <div class="pg-field">
                <label class="pg-field-label" for="set-email">{appState.t.settings.acmeEmail}</label>
                <input id="set-email" class="pg-input" type="email" bind:value={acmeEmail} placeholder="ops@example.com" />
              </div>

              <label class="pg-switch">
                <input type="checkbox" bind:checked={acmeStaging} />
                <span class="pg-switch-track"></span>
                <span class="switch-text">{appState.t.settings.acmeStaging}</span>
              </label>

              <label class="pg-switch">
                <input type="checkbox" bind:checked={issueSslOnSave} />
                <span class="pg-switch-track"></span>
                <span class="switch-text">{appState.t.settings.issueSslOnSave}</span>
              </label>

              <div class="pg-field">
                <label class="pg-field-label" for="set-prefix">{appState.t.settings.secretPrefix}</label>
                <input id="set-prefix" class="pg-input mono" type="text" bind:value={secretPrefix} placeholder="/panel-x9a2" />
                <span class="pg-field-hint">{appState.t.settings.secretPrefixHint}</span>
              </div>

              <div class="pg-field">
                <label class="pg-field-label" for="set-allowlist">{appState.t.settings.ipAllowlist}</label>
                <textarea
                  id="set-allowlist"
                  class="pg-textarea"
                  bind:value={allowlistText}
                  placeholder="203.0.113.0/24&#10;198.51.100.10"
                ></textarea>
                <span class="pg-field-hint">{appState.t.settings.ipAllowlistHint}</span>
              </div>

              <div class="tls-info">
                <div class="pg-section-head">
                  <span class="dim" style="font-size:12px">{appState.t.settings.tlsFingerprint}</span>
                  <button type="button" class="pg-btn ghost sm" onclick={() => void copyText(tlsFingerprint)}>
                    <Icon name="copy" size={12} />
                    {appState.t.common.copy}
                  </button>
                </div>
                <div class="mono" style="font-size:11.5px;overflow-wrap:anywhere">{tlsFingerprint || '—'}</div>
                <div class="dim mono" style="font-size:11.5px">
                  {appState.t.settings.tlsExpires}: {fmtTime(tlsExpiresAt)}
                </div>
              </div>

              <div class="form-foot">
                <button type="submit" class="pg-btn primary" disabled={saving || !settingsLoaded}>
                  <Icon name="check" size={14} />
                  {saving ? appState.t.common.saving : appState.t.settings.saveSettings}
                </button>
              </div>
            </form>
          {/if}
        </section>
        {/if}

        <div class="stack">
          <!-- v3.4.0: TOTP 2FA Security Card (All authenticated users) -->
          <section class="pg-surface sys-section">
            <div class="pg-section-head">
              <div>
                <h2 class="pg-section-title">
                  <Icon name="shield" size={15} />
                  {tTotp.title}
                </h2>
                <p class="panel-lead">{tTotp.subtitle}</p>
              </div>
              <span class={['pg-badge', appState.totpEnabled ? 'ok' : 'neutral']}>
                {appState.totpEnabled ? tTotp.statusEnabled : tTotp.statusDisabled}
              </span>
            </div>

            {#if totpErr}
              <div class="pg-alert err">
                <Icon name="error" size={15} />
                <span>{totpErr}</span>
              </div>
            {/if}

            {#if appState.totpEnabled}
              <div class="totp-enabled-bar">
                <div class="mono" style="font-size:12.5px">
                  {#if appState.recoveryCodesRemaining !== null}
                    <span class={['pg-badge mono tabular', appState.recoveryCodesRemaining <= 2 ? 'warn' : 'neutral']}>
                      {appState.recoveryCodesRemaining} {tTotp.recoveryLeft}
                    </span>
                  {/if}
                </div>
                <div class="row" style="gap:8px;flex-wrap:wrap">
                  <button
                    type="button"
                    class="pg-btn subtle sm"
                    onclick={() => {
                      totpRegenErr = '';
                      totpRegenPassword = '';
                      totpRegenCode = '';
                      totpRegenModalOpen = true;
                    }}
                  >
                    <Icon name="refresh" size={13} />
                    {tTotp.regenBtn}
                  </button>
                  <button
                    type="button"
                    class="pg-btn danger sm"
                    onclick={() => {
                      totpDisableErr = '';
                      totpDisablePassword = '';
                      totpDisableCode = '';
                      totpDisableModalOpen = true;
                    }}
                  >
                    <Icon name="unlock" size={13} />
                    {tTotp.disableBtn}
                  </button>
                </div>
              </div>
            {:else if totpSetupData}
              <div class="totp-setup-box">
                <p class="dim" style="margin:0;font-size:12.5px">{tTotp.scanHint}</p>
                <div class="totp-setup-grid">
                  {#if totpQrDataUrl}
                    <div class="totp-qr-frame">
                      <img src={totpQrDataUrl} alt={tTotp.qrAlt} width="168" height="168" />
                    </div>
                  {/if}
                  <form class="stack" style="gap:10px;flex:1;min-width:200px" onsubmit={handleConfirmTOTPEnable}>
                    <div class="pg-field">
                      <span class="pg-field-label">{tTotp.manualSecretLabel}</span>
                      <div class="cli-box">
                        <code class="mono" style="overflow-wrap:anywhere;user-select:all">{totpSetupData.secret_base32}</code>
                        <button type="button" class="pg-btn ghost sm" onclick={() => totpSetupData && void copyText(totpSetupData.secret_base32)}>
                          <Icon name="copy" size={12} />
                        </button>
                      </div>
                    </div>
                    <div class="pg-field">
                      <label class="pg-field-label" for="totp-verify-code">{tTotp.verifyCodeLabel}</label>
                      <input
                        id="totp-verify-code"
                        class="pg-input mono"
                        type="text"
                        inputmode="numeric"
                        autocomplete="one-time-code"
                        placeholder={tTotp.verifyCodePlaceholder}
                        bind:value={totpEnableCode}
                        required
                      />
                    </div>
                    {#if totpSetupData.expires_at}
                      <span class="pg-field-hint mono">{tTotp.expiresPrefix}: {fmtTime(totpSetupData.expires_at)}</span>
                    {/if}
                    <div class="row" style="gap:8px;flex-wrap:wrap">
                      <button type="submit" class="pg-btn primary sm" disabled={totpEnableBusy}>
                        <Icon name="check" size={13} />
                        {totpEnableBusy ? appState.t.common.saving : tTotp.confirmEnableBtn}
                      </button>
                      <button
                        type="button"
                        class="pg-btn ghost sm"
                        onclick={() => {
                          totpSetupData = null;
                          totpEnableCode = '';
                          totpErr = '';
                        }}
                      >
                        {appState.t.common.cancel}
                      </button>
                    </div>
                  </form>
                </div>
              </div>
            {:else}
              <div>
                <button type="button" class="pg-btn primary sm" disabled={totpSetupBusy} onclick={() => void handleStartTOTPSetup()}>
                  <Icon name="lock" size={13} />
                  {totpSetupBusy ? appState.t.common.loading : tTotp.enableBtn}
                </button>
              </div>
            {/if}
          </section>

          <!-- Change Password -->
          <section class="pg-surface sys-section">
            <h2 class="pg-section-title">
              <Icon name="key" size={15} />
              {appState.t.settings.passwordTitle}
            </h2>
            <form class="stack" onsubmit={handlePassword}>
              {#if pwErr}
                <div class="pg-alert err">
                  <Icon name="error" size={15} />
                  <span>{pwErr}</span>
                </div>
              {/if}
              <div class="pg-field">
                <label class="pg-field-label" for="pw-cur">{appState.t.settings.currentPassword}</label>
                <input id="pw-cur" class="pg-input" type="password" autocomplete="current-password" bind:value={currentPassword} required />
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="pw-new">{appState.t.settings.newPassword}</label>
                <input id="pw-new" class="pg-input" type="password" autocomplete="new-password" bind:value={newPassword} required />
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="pw-confirm">{appState.t.settings.confirmPassword}</label>
                <input id="pw-confirm" class="pg-input" type="password" autocomplete="new-password" bind:value={confirmPassword} required />
              </div>
              <div class="form-foot">
                <button type="submit" class="pg-btn primary" disabled={pwBusy}>
                  {appState.t.settings.updatePassword}
                </button>
              </div>
            </form>
          </section>

          <!-- :7080 Takeover Guidance (Admin Only) -->
          {#if appState.isAdmin}
          <section class="pg-surface sys-section">
            <h2 class="pg-section-title">
              <Icon name="terminal" size={15} />
              {isZh ? ':7080 原生 WebAdmin 接管说明' : ':7080 WebAdmin Takeover'}
            </h2>
            <p class="panel-lead">
              {isZh
                ? 'LiteHTTPD Admin 默认独立监听，不会自动覆盖 OLS 原生 :7080 WebAdmin。如需安全接管或恢复原生面板，请在服务器终端执行以下命令：'
                : 'LiteHTTPD Admin runs standalone and does not overwrite OLS :7080 automatically. Run on the host shell to switch or revert:'}
            </p>
            <div class="cli-box">
              <code class="mono">sudo litehttpd-admin takeover-7080</code>
              <button type="button" class="pg-btn ghost sm" onclick={() => void copyText('sudo litehttpd-admin takeover-7080')}>
                <Icon name="copy" size={12} />
              </button>
            </div>
            <div class="cli-box">
              <code class="mono">sudo litehttpd-admin takeover-7080 --revert</code>
              <button type="button" class="pg-btn ghost sm" onclick={() => void copyText('sudo litehttpd-admin takeover-7080 --revert')}>
                <Icon name="copy" size={12} />
              </button>
            </div>
          </section>
          {/if}
        </div>
      </div>

      <!-- v3.4.0: Active Sessions Card (All authenticated users; admins see all) -->
      <section class="pg-surface sys-section">
        <div class="pg-section-head">
          <div>
            <h2 class="pg-section-title">
              <Icon name="monitor" size={15} />
              {tSess.title}
              <span class="pg-badge neutral tabular">{sessions.length}</span>
            </h2>
            <p class="panel-lead">{tSess.subtitle}</p>
          </div>
          <div class="row" style="gap:8px;flex-wrap:wrap">
            <button type="button" class="pg-btn subtle sm" disabled={sessionsLoading} onclick={() => void loadSessions()}>
              <Icon name="refresh" size={13} />
              {appState.t.common.refresh}
            </button>
            <button
              type="button"
              class="pg-btn danger sm"
              disabled={revokingOthers || sessions.filter((s) => !s.is_current).length === 0}
              onclick={() => void handleRevokeOtherSessions()}
            >
              {revokingOthers ? appState.t.common.saving : tSess.revokeOthersBtn}
            </button>
          </div>
        </div>

        {#if sessionsErr}
          <div class="pg-alert err">
            <Icon name="error" size={14} />
            <span class="mono">{sessionsErr}</span>
          </div>
        {/if}

        <div class="pg-table-wrap">
          <table class="pg-table">
            <thead>
              <tr>
                <th>{tSess.colId}</th>
                <th>{tSess.colUser}</th>
                <th>{tSess.colIp}</th>
                <th>{tSess.colMethod}</th>
                <th>{tSess.colClient}</th>
                <th>{tSess.colLastSeen}</th>
                <th class="col-right">{appState.t.common.actions}</th>
              </tr>
            </thead>
            <tbody>
              {#if sessionsLoading && sessions.length === 0}
                <tr>
                  <td colspan="7" class="dim" style="text-align:center;padding:20px">{appState.t.common.loading}</td>
                </tr>
              {:else if sessions.length === 0}
                <tr>
                  <td colspan="7" class="dim" style="text-align:center;padding:20px">{tSess.empty}</td>
                </tr>
              {:else}
                {#each sessions as s (s.id)}
                  <tr>
                    <td class="mono">
                      <div class="row" style="gap:6px;flex-wrap:nowrap">
                        <span>{s.id}</span>
                        {#if s.is_current}
                          <span class="pg-badge ok">{tSess.currentBadge}</span>
                        {/if}
                      </div>
                    </td>
                    <td class="mono" style="font-weight:560">
                      <div class="row" style="gap:6px;flex-wrap:nowrap">
                        <span>{s.username}</span>
                        {#if s.role}
                          <span class={['pg-badge mono', roleBadgeTone(s.role as UserRole)]}>{s.role}</span>
                        {/if}
                      </div>
                    </td>
                    <td class="mono dim">{s.remote_ip || '—'}</td>
                    <td>
                      <span class={['pg-badge mono', s.auth_method === 'totp' ? 'accent' : s.auth_method === 'recovery_code' ? 'warn' : 'neutral']}>
                        {authMethodLabel(s.auth_method)}
                      </span>
                    </td>
                    <td class="dim mono" style="font-size:11.5px;max-width:240px;overflow-wrap:anywhere">{s.user_agent || '—'}</td>
                    <td class="mono tabular dim" style="white-space:nowrap">{fmtTime(s.last_seen)}</td>
                    <td class="col-right">
                      <button
                        type="button"
                        class="pg-btn danger sm"
                        disabled={s.is_current || revokingSessionId === s.id}
                        onclick={() => void handleRevokeSession(s.id)}
                      >
                        {tSess.revokeBtn}
                      </button>
                    </td>
                  </tr>
                {/each}
              {/if}
            </tbody>
          </table>
        </div>
      </section>

      <!-- v3.4.0: Multi-Admin Users & RBAC Card (Admin Only) -->
      {#if appState.isAdmin}
      <section class="pg-surface sys-section">
        <div class="pg-section-head">
          <div>
            <h2 class="pg-section-title">
              <Icon name="shield" size={15} />
              {tUsers.title}
              <span class="pg-badge neutral tabular">{users.length}</span>
            </h2>
            <p class="panel-lead">{tUsers.subtitle}</p>
          </div>
          <div class="row" style="gap:8px;flex-wrap:wrap">
            <button type="button" class="pg-btn subtle sm" disabled={usersLoading} onclick={() => void loadUsers()}>
              <Icon name="refresh" size={13} />
              {appState.t.common.refresh}
            </button>
            <button type="button" class="pg-btn primary sm" onclick={openUserCreate}>
              <Icon name="plus" size={13} />
              {tUsers.createBtn}
            </button>
          </div>
        </div>

        {#if usersErr}
          <div class="pg-alert err">
            <Icon name="error" size={14} />
            <span class="mono">{usersErr}</span>
          </div>
        {/if}

        <div class="pg-table-wrap">
          <table class="pg-table">
            <thead>
              <tr>
                <th>{tUsers.colUsername}</th>
                <th>{tUsers.colRole}</th>
                <th>{tUsers.colScope}</th>
                <th>{tUsers.colTwoFactor}</th>
                <th>{tUsers.colStatus}</th>
                <th>{tUsers.colLastLogin}</th>
                <th class="col-right">{appState.t.common.actions}</th>
              </tr>
            </thead>
            <tbody>
              {#if usersLoading && users.length === 0}
                <tr>
                  <td colspan="7" class="dim" style="text-align:center;padding:20px">{appState.t.common.loading}</td>
                </tr>
              {:else if users.length === 0}
                <tr>
                  <td colspan="7" class="dim" style="text-align:center;padding:20px">{tUsers.empty}</td>
                </tr>
              {:else}
                {#each users as u (u.username)}
                  <tr>
                    <td class="mono" style="font-weight:580">{u.username}</td>
                    <td><span class={['pg-badge mono', roleBadgeTone(u.role)]}>{u.role}</span></td>
                    <td>
                      {#if u.site_scope_mode === 'all'}
                        <span class="pg-badge neutral">{tRoles.allSites}</span>
                      {:else}
                        <span
                          class={['pg-badge mono tabular', (u.allowed_sites?.length ?? 0) === 0 ? 'warn' : 'neutral']}
                          title={(u.allowed_sites ?? []).join(', ') || tRoles.restrictedZeroWarn}
                        >
                          {tRoles.restrictedSites} ({u.allowed_sites?.length ?? 0})
                        </span>
                      {/if}
                    </td>
                    <td>
                      {#if u.totp_enabled}
                        <span class="pg-badge ok mono tabular">2FA ({u.recovery_codes_remaining})</span>
                      {:else}
                        <span class="pg-badge neutral">{tTotp.statusDisabled}</span>
                      {/if}
                    </td>
                    <td>
                      <span class={['pg-badge', u.enabled ? 'ok' : 'err']}>
                        {u.enabled ? appState.t.common.enabled : appState.t.common.disabled}
                      </span>
                    </td>
                    <td class="mono tabular dim" style="white-space:nowrap">{u.last_login_at ? fmtTime(u.last_login_at) : '—'}</td>
                    <td class="col-right">
                      <div class="cert-actions">
                        <button type="button" class="pg-btn ghost sm" onclick={() => openUserEdit(u)}>
                          {appState.t.common.edit}
                        </button>
                        <button
                          type="button"
                          class="pg-btn subtle sm"
                          onclick={() => {
                            resetPwTarget = u;
                            resetPwValue = '';
                            resetPwErr = '';
                          }}
                        >
                          {tUsers.resetPwBtn}
                        </button>
                        {#if u.totp_enabled}
                          <button type="button" class="pg-btn amber sm" onclick={() => (resetTotpTarget = u)}>
                            {tUsers.resetTotpBtn}
                          </button>
                        {/if}
                        <button type="button" class="pg-btn danger sm" onclick={() => (deleteUserTarget = u)}>
                          <Icon name="trash" size={13} />
                        </button>
                      </div>
                    </td>
                  </tr>
                {/each}
              {/if}
            </tbody>
          </table>
        </div>
      </section>
      {/if}

      <!-- API Tokens & AI Agent Ecosystem (Admin Only) -->
      {#if appState.isAdmin}
      <section class="pg-surface sys-section">
        <div class="pg-section-head">
          <div>
            <h2 class="pg-section-title">
              <Icon name="terminal" size={15} />
              {tTok.sectionTitle}
            </h2>
            <p class="panel-lead">{tTok.sectionSubtitle}</p>
          </div>
          <button type="button" class="pg-btn subtle sm" disabled={tokensLoading} onclick={() => void loadTokens()}>
            <Icon name="refresh" size={13} />
            {appState.t.common.refresh}
          </button>
        </div>

        {#if revealedPlaintext}
          <div class="pg-alert warn reveal-box">
            <Icon name="warn" size={16} />
            <div class="stack" style="gap:8px">
              <strong>{tTok.revealTitle} ({revealedTokenName})</strong>
              <span style="font-size:12.5px">{tTok.revealWarn}</span>
              <div class="cli-box">
                <code class="mono" style="overflow-wrap:anywhere;user-select:all">{revealedPlaintext}</code>
                <button type="button" class="pg-btn subtle sm" onclick={() => void copyText(revealedPlaintext)}>
                  <Icon name="copy" size={12} />
                  {appState.t.common.copy}
                </button>
              </div>
              <div>
                <button
                  type="button"
                  class="pg-btn ghost sm"
                  onclick={() => {
                    revealedPlaintext = '';
                    revealedTokenName = '';
                  }}
                >
                  {tTok.dismissBtn}
                </button>
              </div>
            </div>
          </div>
        {/if}

        <div class="grid-2" style="align-items:start">
          <!-- Create Token Form -->
          <form class="pg-surface bordered stack" onsubmit={handleCreateToken}>
            <h3 class="sub-card-title">{tTok.createTitle}</h3>
            {#if tokenCreateErr}
              <div class="pg-alert err">
                <Icon name="error" size={14} />
                <span>{tokenCreateErr}</span>
              </div>
            {/if}
            <div class="grid-2">
              <div class="pg-field">
                <label class="pg-field-label" for="tok-name">{tTok.nameLabel}</label>
                <input
                  id="tok-name"
                  class="pg-input mono"
                  bind:value={tokenName}
                  placeholder={tTok.namePlaceholder}
                  required
                />
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="tok-ttl">{tTok.ttlLabel}</label>
                <select id="tok-ttl" class="pg-select" bind:value={tokenTtlDays}>
                  {#each TTL_OPTIONS as days (days)}
                    <option value={days}>
                      {days === 7 ? tTok.ttl7 : days === 30 ? tTok.ttl30 : days === 90 ? tTok.ttl90 : tTok.ttl365}
                    </option>
                  {/each}
                </select>
              </div>
            </div>

            <div class="pg-field">
              <span class="pg-field-label">{tTok.scopesLabel}</span>
              <div class="scope-grid">
                {#each TOKEN_SCOPES as sc (sc)}
                  <label class="scope-item">
                    <input
                      type="checkbox"
                      checked={tokenScopes.includes(sc)}
                      onchange={() => toggleTokenScope(sc)}
                    />
                    <div class="scope-meta">
                      <span class={['pg-badge mono', sc === 'admin' ? 'warn' : 'neutral']}>{sc}</span>
                      <span class="dim scope-desc">{scopeDescription(sc)}</span>
                    </div>
                  </label>
                {/each}
              </div>
            </div>

            <div class="pg-alert info" style="font-size:12px">
              <Icon name="info" size={14} />
              <span>{tTok.adminWarn}</span>
            </div>

            <div class="form-foot">
              <button type="submit" class="pg-btn primary sm" disabled={tokenCreateBusy}>
                <Icon name="plus" size={13} />
                {tokenCreateBusy ? tTok.creating : tTok.createBtn}
              </button>
            </div>
          </form>

          <!-- OpenAPI 3.1 & MCP Quick Connect Card -->
          <div class="pg-surface bordered stack">
            <h3 class="sub-card-title">{tTok.openapiTitle}</h3>
            <p class="panel-lead">{tTok.openapiDesc}</p>

            <div class="pg-field">
              <span class="pg-field-label">{tTok.openapiLabel}</span>
              <div class="cli-box">
                <code class="mono" style="white-space: nowrap; overflow-x: auto;">{openApiUrl}</code>
                <div class="row" style="gap:4px;flex-wrap:nowrap">
                  <button type="button" class="pg-btn ghost sm" onclick={() => void copyText(openApiUrl)}>
                    <Icon name="copy" size={12} />
                  </button>
                  <a class="pg-btn subtle sm" href={openApiUrl} target="_blank" rel="noopener noreferrer">
                    <Icon name="external" size={12} />
                    {tTok.openapiOpen}
                  </a>
                </div>
              </div>
            </div>

            <div class="pg-field">
              <div class="pg-field-label">
                <span>{tTok.mcpLabel}</span>
                <button type="button" class="pg-btn ghost sm" onclick={() => void copyText(mcpConfigSnippet)}>
                  <Icon name="copy" size={12} />
                  {appState.t.common.copy}
                </button>
              </div>
              <pre class="pg-code" style="font-size:12px">{mcpConfigSnippet}</pre>
              <span class="pg-field-hint">{tTok.mcpNote}</span>
            </div>
          </div>
        </div>

        <!-- Scoped Tokens Table -->
        <div class="stack" style="gap:8px;padding-top:4px">
          <div class="title-with-count">
            <h3 class="sub-card-title">{tTok.listTitle}</h3>
            <span class="pg-badge neutral tabular">{tokens.length}</span>
          </div>
          {#if tokensErr}
            <div class="pg-alert err">
              <Icon name="error" size={14} />
              <span class="mono">{tokensErr}</span>
            </div>
          {/if}
          <div class="pg-table-wrap">
            <table class="pg-table">
              <thead>
                <tr>
                  <th>{tTok.colName}</th>
                  <th>{tTok.colPrefix}</th>
                  <th>{tTok.colScopes}</th>
                  <th>{tTok.colExpires}</th>
                  <th>{tTok.colLastUsed}</th>
                  <th>{tTok.colStatus}</th>
                  <th class="col-right">{appState.t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {#if tokensLoading && tokens.length === 0}
                  <tr>
                    <td colspan="7" class="dim" style="text-align:center;padding:20px">{appState.t.common.loading}</td>
                  </tr>
                {:else if tokens.length === 0}
                  <tr>
                    <td colspan="7" class="dim" style="text-align:center;padding:20px">{tTok.empty}</td>
                  </tr>
                {:else}
                  {#each tokens as tok (tok.id)}
                    <tr>
                      <td style="font-weight:560">{tok.name}</td>
                      <td class="mono dim">{tok.prefix || `lht_${tok.id}_…`}</td>
                      <td>
                        <div class="row" style="gap:4px">
                          {#each tok.scopes as sc (sc)}
                            <span class={['pg-badge mono', sc === 'admin' ? 'warn' : 'neutral']}>{sc}</span>
                          {/each}
                        </div>
                      </td>
                      <td class="mono tabular dim">{tok.expires_at ? fmtTime(tok.expires_at) : tTok.noExpiry}</td>
                      <td class="mono tabular dim">{tok.last_used_at ? fmtTime(tok.last_used_at) : tTok.neverUsed}</td>
                      <td>
                        <span class={['pg-badge', tok.revoked ? 'err' : 'ok']}>
                          {tok.revoked ? tTok.statusRevoked : tTok.statusActive}
                        </span>
                      </td>
                      <td class="col-right">
                        <button
                          type="button"
                          class="pg-btn danger sm"
                          disabled={tok.revoked}
                          onclick={() => (revokeTarget = tok)}
                        >
                          {tTok.revokeBtn}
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

      <!-- Audit Log Table -->
      <section class="pg-surface sys-section">
        <div class="pg-section-head">
          <div class="title-with-count">
            <h2 class="pg-section-title">
              <Icon name="history" size={15} />
              {appState.t.settings.auditTitle}
            </h2>
            <span class="pg-badge neutral tabular">{filteredEvents.length}</span>
          </div>
          <div class="audit-filters">
            <input
              type="text"
              class="pg-input ctrl-search"
              bind:value={auditQuery}
              placeholder={appState.t.settings.auditFilterPlaceholder}
            />
            <select class="pg-select ctrl-sel" bind:value={auditResultFilter}>
              <option value="all">{appState.t.settings.auditResultAll}</option>
              <option value="ok">ok</option>
              <option value="failed">failed</option>
              <option value="denied">denied</option>
            </select>
            <button type="button" class="pg-btn subtle sm" onclick={() => void refreshAudit()}>
              <Icon name="refresh" size={13} />
            </button>
          </div>
        </div>

        {#if auditErr}
          <div class="pg-alert warn">
            <Icon name="warn" size={15} />
            <span class="mono">{auditErr}</span>
          </div>
        {/if}

        <div class="pg-table-wrap">
          <table class="pg-table">
            <thead>
              <tr>
                <th>{appState.t.settings.auditColTime}</th>
                <th>{appState.t.settings.auditColActor}</th>
                <th>{appState.t.settings.auditColAction}</th>
                <th>{appState.t.settings.auditColTarget}</th>
                <th>{appState.t.settings.auditColResult}</th>
                <th>{appState.t.settings.auditColIp}</th>
                <th>{appState.t.settings.auditColDetail}</th>
              </tr>
            </thead>
            <tbody>
              {#if filteredEvents.length === 0}
                <tr>
                  <td colspan="7" class="dim" style="text-align:center;padding:22px">
                    {appState.t.settings.emptyAudit}
                  </td>
                </tr>
              {:else}
                {#each filteredEvents as ev, i (`${ev.ts}:${ev.action}:${i}`)}
                  <tr>
                    <td class="mono tabular dim" style="white-space:nowrap">{fmtTime(ev.ts)}</td>
                    <td class="mono">{ev.actor}</td>
                    <td class="mono">{ev.action}</td>
                    <td class="mono dim" style="font-size:12px;overflow-wrap:anywhere">{ev.target || '—'}</td>
                    <td><span class={['pg-badge mono', resultTone(ev.result)]}>{ev.result}</span></td>
                    <td class="mono dim">{ev.remote_ip || '—'}</td>
                    <td style="font-size:12.5px;max-width:260px;overflow-wrap:anywhere">{ev.detail || '—'}</td>
                  </tr>
                {/each}
              {/if}
            </tbody>
          </table>
        </div>
      </section>
      {/if}
    </div>
  {:else if activeTab === 'alerts'}
    <!-- v3.3.0: Alerts Center -->
    <div class="stack" style="gap:18px">
      <section class="pg-surface sys-section">
        <div class="pg-section-head">
          <div>
            <h2 class="pg-section-title">
              <Icon name="alert" size={15} />
              {isZh ? '通知渠道 (Alerts Vault)' : 'Alert Notification Channels'}
            </h2>
            <p class="panel-lead">
              {isZh
                ? '独立主密钥 alerts.key + AES-256-GCM 静态加密存储；SMTP 强制仅允许 TLS / STARTTLS，防止凭据明文降级。'
                : 'Isolated alerts.key AES-256-GCM vault. SMTP strictly requires TLS/STARTTLS (plaintext downgrade forbidden).'}
            </p>
          </div>
          <div class="row" style="gap:8px">
            {#if alertStats}
              <span class="pg-badge neutral mono tabular">
                sent {alertStats.sent_total} · fail {alertStats.failed_total}
              </span>
            {/if}
            <button type="button" class="pg-btn primary sm" onclick={openChCreate}>
              <Icon name="plus" size={13} />
              {isZh ? '添加渠道' : 'Add Channel'}
            </button>
          </div>
        </div>
        {#if alertsErr}
          <div class="pg-alert err">
            <Icon name="error" size={14} />
            <span class="mono">{alertsErr}</span>
          </div>
        {/if}
        <div class="pg-table-wrap">
          <table class="pg-table">
            <thead>
              <tr>
                <th>{isZh ? '名称' : 'Name'}</th>
                <th>{isZh ? '类型' : 'Type'}</th>
                <th>{isZh ? '摘要' : 'Summary'}</th>
                <th>{appState.t.common.status}</th>
                <th class="col-right">{appState.t.common.actions}</th>
              </tr>
            </thead>
            <tbody>
              {#if alertsLoading && alertChannels.length === 0}
                <tr><td colspan="5" class="dim" style="text-align:center;padding:18px">{appState.t.common.loading}</td></tr>
              {:else if alertChannels.length === 0}
                <tr><td colspan="5" class="dim" style="text-align:center;padding:18px">{isZh ? '暂未配置通知渠道。' : 'No alert channels yet.'}</td></tr>
              {:else}
                {#each alertChannels as ch (ch.id)}
                  <tr>
                    <td style="font-weight:600">{ch.name}</td>
                    <td><span class="pg-badge neutral mono">{ch.type}</span></td>
                    <td class="mono dim" style="font-size:12px">{ch.masked_summary}</td>
                    <td><span class={['pg-badge', ch.enabled ? 'ok' : 'neutral']}>{ch.enabled ? appState.t.common.enabled : appState.t.common.disabled}</span></td>
                    <td class="col-right">
                      <div class="row" style="gap:4px; justify-content:flex-end">
                        <button type="button" class="pg-btn subtle sm" disabled={alertTestingId === ch.id} onclick={() => void handleTestChannel(ch.id)}>
                          {alertTestingId === ch.id ? '…' : isZh ? '测试发送' : 'Test'}
                        </button>
                        <button type="button" class="pg-btn ghost sm" onclick={() => openChEdit(ch)}>
                          {appState.t.common.edit}
                        </button>
                        <button type="button" class="pg-btn danger sm" onclick={() => void handleDeleteChannel(ch.id)}>
                          <Icon name="trash" size={12} />
                        </button>
                      </div>
                    </td>
                  </tr>
                {/each}
              {/if}
            </tbody>
          </table>
        </div>
      </section>

      <section class="pg-surface sys-section">
        <div class="pg-section-head">
          <h2 class="pg-section-title">{isZh ? '5 类内置告警规则' : 'Built-in Alert Rules'}</h2>
          <button type="button" class="pg-btn primary sm" disabled={alertRulesSaving} onclick={() => void handleSaveAlertRules()}>
            <Icon name="check" size={13} />
            {alertRulesSaving ? appState.t.common.saving : appState.t.common.save}
          </button>
        </div>
        <div class="pg-table-wrap">
          <table class="pg-table">
            <thead>
              <tr>
                <th>{isZh ? '启用' : 'On'}</th>
                <th>{isZh ? '规则' : 'Rule'}</th>
                <th>{isZh ? '阈值' : 'Threshold'}</th>
                <th>{isZh ? '冷却 (分钟)' : 'Cooldown (m)'}</th>
                <th>{isZh ? '严重级别' : 'Severity'}</th>
              </tr>
            </thead>
            <tbody>
              {#each alertRules as rule (rule.id)}
                <tr>
                  <td>
                    <label class="pg-switch">
                      <input type="checkbox" bind:checked={rule.enabled} />
                      <span class="pg-switch-track"></span>
                    </label>
                  </td>
                  <td>
                    <div style="font-weight:600">{alertRuleLabel(rule.id)}</div>
                    <div class="dim mono" style="font-size:11px">{rule.id}</div>
                  </td>
                  <td>
                    <input class="pg-input mono tabular" style="width:96px; min-height:30px" type="number" min="0" bind:value={rule.threshold} />
                  </td>
                  <td>
                    <input class="pg-input mono tabular" style="width:96px; min-height:30px" type="number" min="1" bind:value={rule.cooldown_minutes} />
                  </td>
                  <td><span class={['pg-badge mono', rule.severity === 'critical' ? 'err' : 'warn']}>{rule.severity}</span></td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>

      <section class="pg-surface sys-section">
        <h2 class="pg-section-title">{isZh ? '最近投递历史' : 'Recent Delivery History'}</h2>
        <div class="pg-table-wrap">
          <table class="pg-table">
            <thead>
              <tr>
                <th>{isZh ? '时间' : 'Time'}</th>
                <th>{isZh ? '规则 / 目标' : 'Rule / Target'}</th>
                <th>{isZh ? '渠道' : 'Channel'}</th>
                <th>{isZh ? '状态' : 'Result'}</th>
                <th>{isZh ? '摘要' : 'Summary'}</th>
              </tr>
            </thead>
            <tbody>
              {#if alertHistory.length === 0}
                <tr><td colspan="5" class="dim" style="text-align:center;padding:18px">{isZh ? '暂无告警投递记录。' : 'No alert deliveries yet.'}</td></tr>
              {:else}
                {#each alertHistory as h (h.id)}
                  <tr>
                    <td class="mono dim" style="white-space:nowrap;font-size:12px">{fmtTime(h.timestamp)}</td>
                    <td class="mono" style="font-size:12px">{h.rule}{h.target ? ` · ${h.target}` : ''}</td>
                    <td class="mono" style="font-size:12px">{h.channel_name} ({h.channel_type})</td>
                    <td><span class={['pg-badge mono', h.delivered ? 'ok' : 'err']}>{h.delivered ? 'ok' : 'failed'}</span></td>
                    <td style="font-size:12px;max-width:300px;overflow-wrap:anywhere">{h.error ? `${h.summary} — ${h.error}` : h.summary}</td>
                  </tr>
                {/each}
              {/if}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  {:else if activeTab === 'migrate'}
    <!-- v3.3.0: Redacted Config Migration Bundle -->
    <div class="stack" style="gap:18px">
      <section class="pg-surface sys-section">
        <div class="pg-section-head">
          <div>
            <h2 class="pg-section-title">
              <Icon name="layers" size={15} />
              {isZh ? '导出脱敏配置包 (Bundle v1)' : 'Export Redacted Config Bundle (v1)'}
            </h2>
            <p class="panel-lead">
              {isZh
                ? '安全承诺：导出包严格遵循白名单结构（零私钥、零明文/哈希密码、零原始 OLS 指令或可执行脚本路径）。'
                : 'Zero-secret guarantee: contains strictly typed metadata only — no private keys, passwords, hashes, raw OLS directives, or script paths.'}
            </p>
          </div>
          <button type="button" class="pg-btn primary sm" disabled={bundleExportBusy} onclick={() => void handleExportBundle()}>
            <Icon name="copy" size={13} />
            {bundleExportBusy ? (isZh ? '导出中…' : 'Exporting…') : (isZh ? '导出脱敏配置包 (JSON)' : 'Export Bundle JSON')}
          </button>
        </div>
      </section>

      <section class="pg-surface sys-section">
        <h2 class="pg-section-title">{isZh ? '导入并预览 Diff（两阶段安全应用）' : 'Import & Preview Diff (Two-Phase Apply)'}</h2>
        {#if bundleErr}
          <div class="pg-alert err">
            <Icon name="error" size={14} />
            <span class="mono">{bundleErr}</span>
          </div>
        {/if}

        <div class="grid-2">
          <div class="pg-field">
            <label class="pg-field-label" for="bundle-file">{isZh ? '上传 Bundle JSON 文件' : 'Upload Bundle JSON'}</label>
            <input id="bundle-file" class="pg-input" type="file" accept="application/json,.json" onchange={handleBundleFileSelect} />
            {#if bundleFileName}
              <span class="pg-field-hint mono">{bundleFileName} ({bundleRawText.length} B)</span>
            {/if}
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="bundle-cred-policy">{isZh ? '凭据处理策略' : 'Credential Policy'}</label>
            <select id="bundle-cred-policy" class="pg-select mono" bind:value={bundleCredPolicy}>
              <option value="keep_existing">keep_existing ({isZh ? '保留本机现有凭据' : 'keep local'})</option>
              <option value="require_reenter">require_reenter ({isZh ? '阻止盲应用，须重填' : 'require re-entry'})</option>
              <option value="clear">clear ({isZh ? '清空旧凭据' : 'clear existing'})</option>
            </select>
          </div>
        </div>

        {#if bundlePreview?.requires_credential_reentry}
          <div class="pg-alert warn" role="alert">
            <Icon name="warn" size={15} />
            <span>
              {isZh
                ? '此配置包中的 AccessList 凭据已脱敏，需先处理凭据策略：keep_existing（仅保留本地已存在的同名列表凭据）、require_reenter（阻断导入直至补录凭据）或 clear（清空已有凭据）。'
                : 'This bundle contains redacted AccessList credentials. Choose a credential policy: keep_existing (preserve local credentials for matching lists only), require_reenter (block apply until re-entered locally), or clear (remove existing credentials).'}
            </span>
          </div>
        {/if}
        {#if bundlePreview?.warnings?.length}
          <div class="pg-alert warn" role="status">
            <Icon name="warn" size={15} />
            <ul style="margin:0; padding-left:18px; display:flex; flex-direction:column; gap:3px">
              {#each bundlePreview.warnings as warnMsg, wi (wi)}
                <li>{warnMsg}</li>
              {/each}
            </ul>
          </div>
        {/if}
        {#if bundlePreview?.conflicts?.length}
          <div class="stack" style="gap:6px">
            <span class="pg-field-label">{isZh ? '检测到同名站点冲突（勾选以授权覆盖）' : 'Site collisions (check to allow overwrite)'}</span>
            <div class="row" style="gap:8px; flex-wrap:wrap">
              {#each bundlePreview.conflicts as sName (sName)}
                <button
                  type="button"
                  class={['pg-chip mono', { active: bundleOverwriteSites.includes(sName) }]}
                  aria-pressed={bundleOverwriteSites.includes(sName)}
                  onclick={() => toggleOverwriteSite(sName)}
                >
                  {sName}
                </button>
              {/each}
            </div>
          </div>
        {/if}

        <div class="row" style="gap:8px">
          <button type="button" class="pg-btn subtle sm" disabled={!bundleParsed || bundlePreviewBusy} onclick={() => void handleBundlePreview()}>
            <Icon name="search" size={13} />
            {bundlePreviewBusy ? (isZh ? '计算 Diff…' : 'Computing Diff…') : (isZh ? '预览导入 Diff' : 'Preview Diff')}
          </button>
          {#if bundlePreview}
            <button
              type="button"
              class="pg-btn primary sm"
              disabled={!bundlePreview.can_apply || bundleApplyBusy}
              onclick={() => void handleBundleApply()}
            >
              <Icon name="check" size={13} />
              {bundleApplyBusy ? appState.t.common.saving : (isZh ? '确认应用配置包' : 'Confirm Apply Bundle')}
            </button>
          {/if}
        </div>
      </section>
    </div>
  {/if}
</div>

<!-- v3.3.0: Bundle Import Diff Preview Modal -->
<DiffViewerModal
  open={bundleDiffOpen}
  title={isZh ? '配置包导入 Diff 预览' : 'Config Bundle Import Diff'}
  subtitle={bundleFileName}
  files={bundleDiffFiles}
  warnings={bundlePreview?.warnings ?? []}
  alertBanner={bundlePreview?.requires_credential_reentry
    ? (isZh
        ? '包含脱敏凭据：请确认凭据策略 — keep_existing 仅保留本地已存在 AccessList 的凭据；require_reenter 会阻止导入，需手动重录；clear 将清空原有凭据。'
        : 'Redacted credentials detected: keep_existing preserves credentials on existing local AccessLists only; require_reenter blocks apply until credentials are re-entered locally; clear removes existing credentials.')
    : ''}
  confirmText={isZh ? '确认按预览结果应用此配置包？' : 'Confirm applying this previewed configuration bundle?'}
  rollbackLabel={isZh ? '确认应用配置包' : 'Confirm Apply Bundle'}
  rollingBack={bundleApplyBusy}
  actionDisabled={!bundlePreview?.can_apply || bundleApplyBusy}
  onRollback={bundlePreview ? () => void handleBundleApply() : undefined}
  onClose={() => (bundleDiffOpen = false)}
/>

<!-- v3.3.0: Alert Channel Create / Edit Modal -->
{#if chModalOpen}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="ch-modal-title">
      <div class="pg-modal-head">
        <h3 id="ch-modal-title" class="pg-modal-title">
          {chEditingId ? (isZh ? '编辑告警渠道' : 'Edit Alert Channel') : (isZh ? '添加告警渠道' : 'Add Alert Channel')}
        </h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (chModalOpen = false)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <form onsubmit={handleSaveChannel}>
        <div class="pg-modal-body stack" style="gap:12px">
          {#if chFormErr}
            <div class="pg-alert err">
              <Icon name="error" size={14} />
              <span>{chFormErr}</span>
            </div>
          {/if}
          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="ch-name">{isZh ? '渠道名称' : 'Name'}</label>
              <input id="ch-name" class="pg-input" bind:value={chName} required />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="ch-type">{isZh ? '渠道类型' : 'Type'}</label>
              <select id="ch-type" class="pg-select mono" bind:value={chType}>
                <option value="webhook">webhook</option>
                <option value="telegram">telegram</option>
                <option value="slack">slack</option>
                <option value="discord">discord</option>
                <option value="smtp">smtp (TLS/STARTTLS)</option>
              </select>
            </div>
          </div>
          <label class="pg-switch">
            <input type="checkbox" bind:checked={chEnabled} />
            <span class="pg-switch-track"></span>
            <span>{appState.t.common.enabled}</span>
          </label>
          {#if chType === 'webhook'}
            <div class="pg-field">
              <label class="pg-field-label" for="ch-wh-url">Webhook URL</label>
              <input id="ch-wh-url" class="pg-input mono" bind:value={chWebhookUrl} placeholder="https://hooks.example.com/alert" required={!chEditingId} />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="ch-wh-hmac">HMAC-SHA256 Secret ({isZh ? '可选' : 'optional'})</label>
              <input id="ch-wh-hmac" class="pg-input mono" type="password" autocomplete="off" bind:value={chWebhookHmac} />
            </div>
            <label class="pg-switch">
              <input type="checkbox" bind:checked={chWebhookLoopback} />
              <span class="pg-switch-track"></span>
              <span>{isZh ? '允许 loopback 地址测试' : 'Allow loopback'}</span>
            </label>
          {:else if chType === 'telegram'}
            <div class="pg-field">
              <label class="pg-field-label" for="ch-tg-token">Bot Token</label>
              <input id="ch-tg-token" class="pg-input mono" type="password" autocomplete="off" bind:value={chTgToken} required={!chEditingId} />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="ch-tg-chat">Chat ID</label>
              <input id="ch-tg-chat" class="pg-input mono" bind:value={chTgChatId} required={!chEditingId} />
            </div>
          {:else if chType === 'slack'}
            <div class="pg-field">
              <label class="pg-field-label" for="ch-slack-url">Slack Incoming Webhook URL</label>
              <input id="ch-slack-url" class="pg-input mono" type="password" autocomplete="off" bind:value={chSlackUrl} required={!chEditingId} />
            </div>
          {:else if chType === 'discord'}
            <div class="pg-field">
              <label class="pg-field-label" for="ch-discord-url">Discord Webhook URL</label>
              <input id="ch-discord-url" class="pg-input mono" type="password" autocomplete="off" bind:value={chDiscordUrl} required={!chEditingId} />
            </div>
          {:else}
            <div class="pg-alert warn" style="font-size:12px">
              <Icon name="lock" size={14} />
              <span>
                {isZh
                  ? '安全策略：SMTP 仅允许 STARTTLS (587) 或隐式 TLS (465)，严禁明文降级发送。'
                  : 'Security policy: SMTP strictly requires STARTTLS or implicit TLS; plaintext downgrade is forbidden.'}
              </span>
            </div>
            <div class="grid-3">
              <div class="pg-field">
                <label class="pg-field-label" for="ch-smtp-host">Host</label>
                <input id="ch-smtp-host" class="pg-input mono" bind:value={chSmtpHost} placeholder="smtp.example.com" required={!chEditingId} />
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="ch-smtp-port">Port</label>
                <input id="ch-smtp-port" class="pg-input mono tabular" type="number" bind:value={chSmtpPort} />
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="ch-smtp-tls">TLS Mode</label>
                <select id="ch-smtp-tls" class="pg-select mono" bind:value={chSmtpTls}>
                  <option value="starttls">starttls</option>
                  <option value="implicit">implicit</option>
                </select>
              </div>
            </div>
            <div class="grid-2">
              <div class="pg-field">
                <label class="pg-field-label" for="ch-smtp-user">Username</label>
                <input id="ch-smtp-user" class="pg-input mono" bind:value={chSmtpUser} />
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="ch-smtp-pass">Password</label>
                <input id="ch-smtp-pass" class="pg-input mono" type="password" autocomplete="off" bind:value={chSmtpPass} />
              </div>
            </div>
            <div class="grid-2">
              <div class="pg-field">
                <label class="pg-field-label" for="ch-smtp-from">From</label>
                <input id="ch-smtp-from" class="pg-input mono" bind:value={chSmtpFrom} placeholder="alerts@example.com" required={!chEditingId} />
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="ch-smtp-to">To ({isZh ? '逗号分隔' : 'comma-separated'})</label>
                <input id="ch-smtp-to" class="pg-input mono" bind:value={chSmtpTo} placeholder="ops@example.com" required={!chEditingId} />
              </div>
            </div>
          {/if}
        </div>
        <div class="pg-modal-foot">
          <button type="button" class="pg-btn subtle" onclick={() => (chModalOpen = false)}>{appState.t.common.cancel}</button>
          <button type="submit" class="pg-btn primary" disabled={chSaving}>
            {chSaving ? appState.t.common.saving : appState.t.common.save}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- DNS-01 Provider Create / Edit Modal -->
{#if dnsModalOpen}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="dns-modal-title">
      <div class="pg-modal-head">
        <h3 id="dns-modal-title" class="pg-modal-title">
          {dnsEditingId ? tDns.editProvider : tDns.addProvider}
        </h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (dnsModalOpen = false)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <form onsubmit={handleSaveDNSProvider}>
        <div class="pg-modal-body stack">
          {#if dnsFormErr}
            <div class="pg-alert err">
              <Icon name="error" size={14} />
              <span>{dnsFormErr}</span>
            </div>
          {/if}
          {#if dnsEditingId}
            <div class="pg-alert info" style="font-size:12.5px">
              <Icon name="info" size={14} />
              <span>{tDns.preserveHint}</span>
            </div>
          {/if}
          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="dns-name">{tDns.nameLabel}</label>
              <input
                id="dns-name"
                class="pg-input"
                bind:value={dnsFormName}
                placeholder={tDns.namePlaceholder}
                required
              />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="dns-type">{tDns.typeLabel}</label>
              <select id="dns-type" class="pg-select" bind:value={dnsFormType}>
                <option value="cloudflare">{tDns.typeCloudflare}</option>
                <option value="aliyun">{tDns.typeAliyun}</option>
                <option value="dnspod">{tDns.typeDnspod}</option>
                <option value="route53">{tDns.typeRoute53}</option>
                <option value="hetzner">{tDns.typeHetzner}</option>
                <option value="porkbun">{tDns.typePorkbun}</option>
                <option value="digitalocean">{tDns.typeDigitalOcean}</option>
                <option value="webhook">{tDns.typeWebhook}</option>
              </select>
            </div>
          </div>

          {#if dnsFormType === 'cloudflare'}
            <div class="pg-field">
              <label class="pg-field-label" for="dns-cf-token">{tDns.cfTokenLabel}</label>
              <input
                id="dns-cf-token"
                class="pg-input mono"
                type="password"
                autocomplete="off"
                bind:value={dnsCfToken}
                placeholder={tDns.cfTokenPlaceholder}
                required={!dnsEditingId}
              />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="dns-cf-zone">{tDns.cfZoneLabel}</label>
              <input
                id="dns-cf-zone"
                class="pg-input mono"
                bind:value={dnsCfZoneId}
                placeholder={tDns.cfZonePlaceholder}
              />
            </div>
          {:else if dnsFormType === 'aliyun'}
            <div class="pg-field">
              <label class="pg-field-label" for="dns-ali-id">{tDns.aliKeyIdLabel}</label>
              <input
                id="dns-ali-id"
                class="pg-input mono"
                autocomplete="off"
                bind:value={dnsAliKeyId}
                required={!dnsEditingId}
              />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="dns-ali-secret">{tDns.aliKeySecretLabel}</label>
              <input
                id="dns-ali-secret"
                class="pg-input mono"
                type="password"
                autocomplete="off"
                bind:value={dnsAliKeySecret}
                required={!dnsEditingId}
              />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="dns-ali-domain">{tDns.aliDomainLabel}</label>
              <input
                id="dns-ali-domain"
                class="pg-input mono"
                bind:value={dnsAliDomain}
                placeholder={tDns.aliDomainPlaceholder}
              />
            </div>
          {:else if dnsFormType === 'dnspod'}
            <div class="pg-field">
              <label class="pg-field-label" for="dns-dp-id">{tDns.dpSecretIdLabel}</label>
              <input id="dns-dp-id" class="pg-input mono" autocomplete="off" bind:value={dnsDpSecretId} required={!dnsEditingId} />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="dns-dp-key">{tDns.dpSecretKeyLabel}</label>
              <input id="dns-dp-key" class="pg-input mono" type="password" autocomplete="off" bind:value={dnsDpSecretKey} required={!dnsEditingId} />
            </div>
            <div class="grid-2">
              <div class="pg-field">
                <label class="pg-field-label" for="dns-dp-region">{tDns.dpRegionLabel}</label>
                <select id="dns-dp-region" class="pg-select mono" bind:value={dnsDpRegion}>
                  <option value="cn">{tDns.dpRegionCn}</option>
                  <option value="intl">{tDns.dpRegionIntl}</option>
                </select>
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="dns-dp-domain">{tDns.dpDomainLabel}</label>
                <input id="dns-dp-domain" class="pg-input mono" bind:value={dnsDpDomain} placeholder={tDns.dpDomainPlaceholder} />
              </div>
            </div>
            <div class="grid-2">
              <div class="pg-field">
                <label class="pg-field-label" for="dns-dp-line">{tDns.dpLineLabel}</label>
                <input id="dns-dp-line" class="pg-input" bind:value={dnsDpLine} placeholder={tDns.dpLinePlaceholder} />
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="dns-dp-line-id">{tDns.dpLineIdLabel}</label>
                <input id="dns-dp-line-id" class="pg-input mono" bind:value={dnsDpLineId} placeholder={tDns.dpLineIdPlaceholder} />
              </div>
            </div>
          {:else if dnsFormType === 'route53'}
            <div class="pg-field">
              <label class="pg-field-label" for="dns-r53-id">{tDns.r53KeyIdLabel}</label>
              <input id="dns-r53-id" class="pg-input mono" autocomplete="off" bind:value={dnsR53KeyId} required={!dnsEditingId} />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="dns-r53-secret">{tDns.r53SecretLabel}</label>
              <input id="dns-r53-secret" class="pg-input mono" type="password" autocomplete="off" bind:value={dnsR53Secret} required={!dnsEditingId} />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="dns-r53-token">{tDns.r53TokenLabel}</label>
              <input id="dns-r53-token" class="pg-input mono" type="password" autocomplete="off" bind:value={dnsR53Token} />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="dns-r53-zone">{tDns.r53ZoneIdLabel}</label>
              <input id="dns-r53-zone" class="pg-input mono" bind:value={dnsR53ZoneId} placeholder={tDns.r53ZonePlaceholder} />
            </div>
          {:else if dnsFormType === 'hetzner'}
            <div class="pg-field">
              <label class="pg-field-label" for="dns-hc-token">{tDns.hcTokenLabel}</label>
              <input
                id="dns-hc-token"
                class="pg-input mono"
                type="password"
                autocomplete="off"
                bind:value={dnsHcToken}
                placeholder={tDns.hcTokenPlaceholder}
                required={!dnsEditingId}
              />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="dns-hc-zone">{tDns.hcZoneLabel}</label>
              <input
                id="dns-hc-zone"
                class="pg-input mono"
                bind:value={dnsHcZone}
                placeholder={tDns.hcZonePlaceholder}
              />
              <span class="pg-field-hint">{tDns.hcHint}</span>
            </div>
          {:else if dnsFormType === 'porkbun'}
            <div class="pg-field">
              <label class="pg-field-label" for="dns-pb-key">{tDns.pbApiKeyLabel}</label>
              <input
                id="dns-pb-key"
                class="pg-input mono"
                type="password"
                autocomplete="off"
                bind:value={dnsPbApiKey}
                required={!dnsEditingId}
              />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="dns-pb-secret">{tDns.pbSecretKeyLabel}</label>
              <input
                id="dns-pb-secret"
                class="pg-input mono"
                type="password"
                autocomplete="off"
                bind:value={dnsPbSecretKey}
                required={!dnsEditingId}
              />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="dns-pb-domain">{tDns.pbDomainLabel}</label>
              <input
                id="dns-pb-domain"
                class="pg-input mono"
                bind:value={dnsPbDomain}
                placeholder={tDns.pbDomainPlaceholder}
              />
              <span class="pg-field-hint">{tDns.pbHint}</span>
            </div>
          {:else if dnsFormType === 'digitalocean'}
            <div class="pg-field">
              <label class="pg-field-label" for="dns-do-token">{tDns.doTokenLabel}</label>
              <input
                id="dns-do-token"
                class="pg-input mono"
                type="password"
                autocomplete="off"
                bind:value={dnsDoToken}
                placeholder={tDns.doTokenPlaceholder}
                required={!dnsEditingId}
              />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="dns-do-domain">{tDns.doDomainLabel}</label>
              <input
                id="dns-do-domain"
                class="pg-input mono"
                bind:value={dnsDoDomain}
                placeholder={tDns.doDomainPlaceholder}
              />
              <span class="pg-field-hint">{tDns.doHint}</span>
            </div>
          {:else}
            <div class="pg-field">
              <label class="pg-field-label" for="dns-wh-url">{tDns.whEndpointLabel}</label>
              <input
                id="dns-wh-url"
                class="pg-input mono"
                bind:value={dnsWhEndpoint}
                placeholder={dnsEditingId && dnsEditingSummary
                  ? `${dnsEditingSummary} (${isZh ? '留空保留原地址' : 'leave blank to keep'})`
                  : tDns.whEndpointPlaceholder}
                required={!dnsEditingId}
              />
            </div>
            <label class="pg-switch">
              <input type="checkbox" bind:checked={dnsWhAllowLoopback} />
              <span class="pg-switch-track"></span>
              <span class="switch-text">{tDns.whLoopbackLabel}</span>
            </label>
            <div class="pg-field">
              <label class="pg-field-label" for="dns-wh-bearer">{tDns.whBearerLabel}</label>
              <input
                id="dns-wh-bearer"
                class="pg-input mono"
                type="password"
                autocomplete="off"
                bind:value={dnsWhBearer}
              />
            </div>
            <div class="pg-field">
              <label class="pg-field-label" for="dns-wh-hmac">{tDns.whHmacLabel}</label>
              <input
                id="dns-wh-hmac"
                class="pg-input mono"
                type="password"
                autocomplete="off"
                bind:value={dnsWhHmac}
              />
              <span class="pg-field-hint">{tDns.whHmacHint}</span>
            </div>
          {/if}
        </div>
        <div class="pg-modal-foot">
          <button type="button" class="pg-btn subtle" onclick={() => (dnsModalOpen = false)}>
            {appState.t.common.cancel}
          </button>
          <button type="submit" class="pg-btn primary" disabled={dnsFormBusy}>
            {dnsFormBusy ? appState.t.common.saving : appState.t.common.save}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- DNS Provider Delete Confirm Modal -->
{#if dnsDeleteTarget}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="dns-del-title">
      <div class="pg-modal-head">
        <h3 id="dns-del-title" class="pg-modal-title">{tDns.deleteConfirmTitle}</h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (dnsDeleteTarget = null)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <div class="pg-modal-body stack" style="gap:10px">
        <p style="margin:0">{tDns.deleteConfirmDesc}</p>
        <div class="mono" style="font-weight:600">{dnsDeleteTarget.name} ({dnsDeleteTarget.id})</div>
        {#if dnsDeleteInUse}
          <div class="pg-alert warn">
            <Icon name="warn" size={14} />
            <span>{tDns.forceDeleteWarn}</span>
          </div>
        {:else if dnsDeleteErr}
          <div class="pg-alert err">
            <Icon name="error" size={14} />
            <span>{dnsDeleteErr}</span>
          </div>
        {/if}
      </div>
      <div class="pg-modal-foot">
        <button type="button" class="pg-btn subtle" onclick={() => (dnsDeleteTarget = null)}>
          {appState.t.common.cancel}
        </button>
        {#if dnsDeleteInUse}
          <button
            type="button"
            class="pg-btn danger"
            disabled={dnsDeleteBusy}
            onclick={() => void handleConfirmDNSDelete(true)}
          >
            {tDns.forceDeleteBtn}
          </button>
        {:else}
          <button
            type="button"
            class="pg-btn danger"
            disabled={dnsDeleteBusy}
            onclick={() => void handleConfirmDNSDelete(false)}
          >
            {appState.t.common.delete}
          </button>
        {/if}
      </div>
    </div>
  </div>
{/if}

<!-- v3.4.0: One-Time TOTP Recovery Codes Modal -->
{#if recoveryCodesModal}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="totp-recovery-title">
      <div class="pg-modal-head">
        <h3 id="totp-recovery-title" class="pg-modal-title">{tTotp.recoveryTitle}</h3>
      </div>
      <div class="pg-modal-body stack" style="gap:12px">
        <div class="pg-alert warn" style="font-size:12.5px">
          <Icon name="warn" size={15} />
          <span>{tTotp.recoveryWarn}</span>
        </div>
        <div class="recovery-grid mono">
          {#each recoveryCodesModal as code (code)}
            <div class="recovery-code-item">{code}</div>
          {/each}
        </div>
        <div class="row" style="gap:8px;flex-wrap:wrap">
          <button type="button" class="pg-btn subtle sm" onclick={() => recoveryCodesModal && void copyText(recoveryCodesModal.join('\n'))}>
            <Icon name="copy" size={13} />
            {tTotp.copyAllBtn}
          </button>
          <button type="button" class="pg-btn subtle sm" onclick={() => recoveryCodesModal && downloadRecoveryCodes(recoveryCodesModal)}>
            <Icon name="file" size={13} />
            {tTotp.downloadBtn}
          </button>
        </div>
      </div>
      <div class="pg-modal-foot">
        <button type="button" class="pg-btn primary" onclick={() => (recoveryCodesModal = null)}>
          {tTotp.recoverySavedBtn}
        </button>
      </div>
    </div>
  </div>
{/if}

<!-- v3.4.0: Regenerate Recovery Codes Modal -->
{#if totpRegenModalOpen}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="totp-regen-title">
      <div class="pg-modal-head">
        <h3 id="totp-regen-title" class="pg-modal-title">{tTotp.regenTitle}</h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (totpRegenModalOpen = false)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <form onsubmit={handleRegenRecovery}>
        <div class="pg-modal-body stack" style="gap:12px">
          <p class="dim" style="margin:0;font-size:12.5px">{tTotp.regenHint}</p>
          {#if totpRegenErr}
            <div class="pg-alert err">
              <Icon name="error" size={14} />
              <span>{totpRegenErr}</span>
            </div>
          {/if}
          <div class="pg-field">
            <label class="pg-field-label" for="totp-regen-pw">{tTotp.passwordLabel}</label>
            <input id="totp-regen-pw" class="pg-input" type="password" autocomplete="current-password" bind:value={totpRegenPassword} required />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="totp-regen-code">{tTotp.verifyCodeLabel}</label>
            <input id="totp-regen-code" class="pg-input mono" type="text" inputmode="numeric" autocomplete="one-time-code" placeholder="000000" bind:value={totpRegenCode} required />
          </div>
        </div>
        <div class="pg-modal-foot">
          <button type="button" class="pg-btn subtle" onclick={() => (totpRegenModalOpen = false)}>{appState.t.common.cancel}</button>
          <button type="submit" class="pg-btn primary" disabled={totpRegenBusy}>
            {totpRegenBusy ? appState.t.common.saving : tTotp.regenBtn}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- v3.4.0: Disable 2FA Modal -->
{#if totpDisableModalOpen}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="totp-dis-title">
      <div class="pg-modal-head">
        <h3 id="totp-dis-title" class="pg-modal-title">{tTotp.disableTitle}</h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (totpDisableModalOpen = false)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <form onsubmit={handleDisableTOTP}>
        <div class="pg-modal-body stack" style="gap:12px">
          <div class="pg-alert warn" style="font-size:12.5px">
            <Icon name="warn" size={15} />
            <span>{tTotp.disableHint}</span>
          </div>
          {#if totpDisableErr}
            <div class="pg-alert err">
              <Icon name="error" size={14} />
              <span>{totpDisableErr}</span>
            </div>
          {/if}
          <div class="pg-field">
            <label class="pg-field-label" for="totp-dis-pw">{tTotp.passwordLabel}</label>
            <input id="totp-dis-pw" class="pg-input" type="password" autocomplete="current-password" bind:value={totpDisablePassword} required />
          </div>
          <div class="pg-field">
            <label class="pg-field-label" for="totp-dis-code">{tTotp.codeLabel}</label>
            <input id="totp-dis-code" class="pg-input mono" type="text" autocomplete="one-time-code" placeholder="123456 or XXXX-XXXX-XXXX-XXXX" bind:value={totpDisableCode} required />
            <span class="pg-field-hint">{tTotp.disableCodeHint}</span>
          </div>
        </div>
        <div class="pg-modal-foot">
          <button type="button" class="pg-btn subtle" onclick={() => (totpDisableModalOpen = false)}>{appState.t.common.cancel}</button>
          <button type="submit" class="pg-btn danger" disabled={totpDisableBusy}>
            {totpDisableBusy ? appState.t.common.saving : tTotp.disableBtn}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- v3.4.0: Create / Edit User Modal -->
{#if userModalOpen}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="user-modal-title">
      <div class="pg-modal-head">
        <h3 id="user-modal-title" class="pg-modal-title">
          {userEditingUsername ? `${tUsers.editTitle}: ${userEditingUsername}` : tUsers.createTitle}
        </h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (userModalOpen = false)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <form onsubmit={handleSaveUser}>
        <div class="pg-modal-body stack" style="gap:12px">
          {#if userFormErr}
            <div class="pg-alert err">
              <Icon name="error" size={14} />
              <span>{userFormErr}</span>
            </div>
          {/if}

          {#if !userEditingUsername}
            <div class="grid-2">
              <div class="pg-field">
                <label class="pg-field-label" for="u-name">{tUsers.usernameLabel}</label>
                <input id="u-name" class="pg-input mono" bind:value={userFormUsername} placeholder="ops-alice" required />
                <span class="pg-field-hint">{tUsers.usernameHint}</span>
              </div>
              <div class="pg-field">
                <label class="pg-field-label" for="u-pass">{tUsers.passwordLabel}</label>
                <input id="u-pass" class="pg-input" type="password" autocomplete="new-password" bind:value={userFormPassword} required />
              </div>
            </div>
          {/if}

          <div class="grid-2">
            <div class="pg-field">
              <label class="pg-field-label" for="u-role">{tUsers.roleLabel}</label>
              <select
                id="u-role"
                class="pg-select mono"
                bind:value={userFormRole}
                onchange={() => {
                  if (userFormRole === 'admin') {
                    userFormScopeMode = 'all';
                    userFormAllowedSites = '';
                  }
                }}
              >
                <option value="admin">admin</option>
                <option value="operator">operator</option>
                <option value="viewer">viewer</option>
              </select>
              <span class="pg-field-hint">
                {userFormRole === 'admin'
                  ? tUsers.roleAdminDesc
                  : userFormRole === 'operator'
                    ? tUsers.roleOperatorDesc
                    : tUsers.roleViewerDesc}
              </span>
            </div>
            <div class="pg-field">
              <span class="pg-field-label">{tUsers.colStatus}</span>
              <label class="pg-switch" style="min-height:36px">
                <input type="checkbox" bind:checked={userFormEnabled} />
                <span class="pg-switch-track"></span>
                <span class="switch-text">{tUsers.enabledLabel}</span>
              </label>
            </div>
          </div>

          {#if userFormRole === 'admin'}
            <div class="pg-alert info" style="font-size:12px">
              <Icon name="info" size={14} />
              <span>{tUsers.adminScopeNote}</span>
            </div>
          {:else}
            <div class="pg-field">
              <label class="pg-field-label" for="u-scope">{tUsers.scopeModeLabel}</label>
              <select id="u-scope" class="pg-select mono" bind:value={userFormScopeMode}>
                <option value="all">{tUsers.scopeAllOption}</option>
                <option value="restricted">{tUsers.scopeRestrictedOption}</option>
              </select>
            </div>

            {#if userFormScopeMode === 'restricted'}
              <div class="pg-field">
                <label class="pg-field-label" for="u-sites">{tUsers.allowedSitesLabel}</label>
                <input
                  id="u-sites"
                  class="pg-input mono"
                  bind:value={userFormAllowedSites}
                  placeholder={tUsers.allowedSitesPlaceholder}
                />
                <span class="pg-field-hint">{tUsers.allowedSitesHint}</span>
                {#if rbacSites.length > 0}
                  <div class="row" style="gap:6px;flex-wrap:wrap;margin-top:4px">
                    {#each rbacSites as siteName (siteName)}
                      <button
                        type="button"
                        class={['pg-chip mono', { active: parsedAllowedSites.includes(siteName.toLowerCase()) }]}
                        aria-pressed={parsedAllowedSites.includes(siteName.toLowerCase())}
                        onclick={() => toggleAllowedSiteChip(siteName)}
                      >
                        {siteName}
                      </button>
                    {/each}
                  </div>
                {/if}
                {#if parsedAllowedSites.length === 0}
                  <div class="pg-alert warn" style="font-size:12px;margin-top:4px">
                    <Icon name="warn" size={14} />
                    <span>{tRoles.restrictedZeroWarn}</span>
                  </div>
                {/if}
              </div>
            {/if}
          {/if}
        </div>
        <div class="pg-modal-foot">
          <button type="button" class="pg-btn subtle" onclick={() => (userModalOpen = false)}>{appState.t.common.cancel}</button>
          <button type="submit" class="pg-btn primary" disabled={userFormBusy}>
            {userFormBusy ? appState.t.common.saving : appState.t.common.save}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- v3.4.0: Reset User Password Modal -->
{#if resetPwTarget}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="u-pw-title">
      <div class="pg-modal-head">
        <h3 id="u-pw-title" class="pg-modal-title">{tUsers.resetPwTitle}: {resetPwTarget.username}</h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (resetPwTarget = null)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <form onsubmit={handleResetUserPassword}>
        <div class="pg-modal-body stack" style="gap:12px">
          <p class="dim" style="margin:0;font-size:12.5px">{tUsers.resetPwHint}</p>
          {#if resetPwErr}
            <div class="pg-alert err">
              <Icon name="error" size={14} />
              <span>{resetPwErr}</span>
            </div>
          {/if}
          <div class="pg-field">
            <label class="pg-field-label" for="u-reset-pw">{tUsers.passwordLabel}</label>
            <input id="u-reset-pw" class="pg-input" type="password" autocomplete="new-password" bind:value={resetPwValue} required />
          </div>
        </div>
        <div class="pg-modal-foot">
          <button type="button" class="pg-btn subtle" onclick={() => (resetPwTarget = null)}>{appState.t.common.cancel}</button>
          <button type="submit" class="pg-btn primary" disabled={resetPwBusy}>
            {resetPwBusy ? appState.t.common.saving : tUsers.resetPwBtn}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- v3.4.0: Reset User 2FA Confirm Modal -->
{#if resetTotpTarget}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="u-totp-title">
      <div class="pg-modal-head">
        <h3 id="u-totp-title" class="pg-modal-title">{tUsers.resetTotpTitle}: {resetTotpTarget.username}</h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (resetTotpTarget = null)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <div class="pg-modal-body">
        <p style="margin:0">{tUsers.resetTotpDesc}</p>
      </div>
      <div class="pg-modal-foot">
        <button type="button" class="pg-btn subtle" onclick={() => (resetTotpTarget = null)}>{appState.t.common.cancel}</button>
        <button type="button" class="pg-btn amber" disabled={resetTotpBusy} onclick={() => void handleConfirmResetUserTOTP()}>
          {resetTotpBusy ? appState.t.common.saving : tUsers.resetTotpBtn}
        </button>
      </div>
    </div>
  </div>
{/if}

<!-- v3.4.0: Delete User Confirm Modal -->
{#if deleteUserTarget}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="u-del-title">
      <div class="pg-modal-head">
        <h3 id="u-del-title" class="pg-modal-title">{tUsers.deleteTitle}: {deleteUserTarget.username}</h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (deleteUserTarget = null)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <div class="pg-modal-body">
        <p style="margin:0">{tUsers.deleteDesc}</p>
      </div>
      <div class="pg-modal-foot">
        <button type="button" class="pg-btn subtle" onclick={() => (deleteUserTarget = null)}>{appState.t.common.cancel}</button>
        <button type="button" class="pg-btn danger" disabled={deleteUserBusy} onclick={() => void handleConfirmDeleteUser()}>
          {deleteUserBusy ? appState.t.common.saving : appState.t.common.delete}
        </button>
      </div>
    </div>
  </div>
{/if}

<!-- API Token Revoke Confirm Modal -->
{#if revokeTarget}
  <div class="pg-modal-backdrop" role="presentation">
    <div class="pg-modal" role="dialog" aria-modal="true" aria-labelledby="tok-revoke-title">
      <div class="pg-modal-head">
        <h3 id="tok-revoke-title" class="pg-modal-title">{tTok.revokeBtn}</h3>
        <button type="button" class="pg-btn ghost sm" onclick={() => (revokeTarget = null)}>
          <Icon name="x" size={14} />
        </button>
      </div>
      <div class="pg-modal-body stack" style="gap:8px">
        <p style="margin:0">{tTok.revokeConfirm}</p>
        <div class="mono" style="font-weight:600">{revokeTarget.name} ({revokeTarget.prefix || `lht_${revokeTarget.id}_…`})</div>
      </div>
      <div class="pg-modal-foot">
        <button type="button" class="pg-btn subtle" onclick={() => (revokeTarget = null)}>
          {appState.t.common.cancel}
        </button>
        <button type="button" class="pg-btn danger" disabled={revokeBusy} onclick={() => void handleConfirmRevoke()}>
          {tTok.revokeBtn}
        </button>
      </div>
    </div>
  </div>
{/if}

<style>
  .sys-section {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .panel-lead {
    margin: 3px 0 0;
    font-size: 13px;
    color: var(--ink-2);
    line-height: 1.45;
  }

  .log-toolbar {
    display: flex;
    flex-direction: column;
    gap: 10px;
    margin-bottom: 14px;
  }

  .toolbar-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .chip-wrap {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .toolbar-controls,
  .audit-filters {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .ctrl-sel {
    width: auto;
    min-width: 112px;
    min-height: 32px;
    font-size: 12.5px;
    padding: 4px 9px;
  }

  .ctrl-search {
    width: 210px;
    min-height: 32px;
    font-size: 12.5px;
    padding: 4px 10px;
  }

  .switch-text {
    font-size: 12.5px;
    color: var(--ink-2);
    white-space: nowrap;
  }

  .log-list-surface {
    padding: 10px 14px;
  }

  .log-rows {
    display: flex;
    flex-direction: column;
  }

  .log-row {
    padding: 9px 0;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .log-row + .log-row {
    border-top: 1px solid var(--line);
  }

  .log-line-head {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    min-width: 0;
    flex-wrap: wrap;
  }

  .log-ln {
    font-size: 11.5px;
    min-width: 34px;
    flex-shrink: 0;
  }

  .log-text {
    flex: 1;
    min-width: 220px;
    font-size: 12px;
    line-height: 1.5;
    color: var(--ink);
    overflow-wrap: anywhere;
    white-space: pre-wrap;
  }

  .log-hint {
    display: flex;
    align-items: center;
    gap: 7px;
    margin-left: 42px;
    padding: 6px 10px;
    border-radius: var(--radius-sm);
    background: var(--info-soft);
    color: var(--info);
    font-size: 12.5px;
    line-height: 1.4;
  }

  .cert-err {
    margin-top: 3px;
    font-size: 11.5px;
    color: var(--red);
    overflow-wrap: anywhere;
  }

  .cert-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    justify-content: flex-end;
  }

  .tls-info {
    padding: 11px 13px;
    background: var(--code-bg);
    border-radius: var(--radius-md);
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .cli-box {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 12px;
    border-radius: var(--radius-sm);
    background: var(--code-bg);
    font-size: 12.5px;
    overflow-x: auto;
  }

  .form-foot {
    display: flex;
    justify-content: flex-end;
  }

  .title-with-count {
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }

  .sub-card-title {
    margin: 0;
    font-size: 13.5px;
    font-weight: 620;
    color: var(--ink);
  }

  .quick-audit-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    padding: 9px 12px;
    border-radius: var(--radius-md);
    border: 1px solid var(--line);
    background: var(--bg);
  }

  .quick-audit-label {
    font-size: 12.5px;
    white-space: nowrap;
  }

  .quick-audit-input {
    flex: 1;
    min-width: 180px;
    min-height: 31px;
    padding: 4px 10px;
    font-size: 12.5px;
  }

  .issue-panel {
    gap: 12px;
  }

  .san-meta {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    margin-top: 2px;
  }

  .san-count {
    min-height: 18px;
    padding: 0 6px;
    font-size: 10.5px;
  }

  .dns-test-status {
    margin-top: 4px;
    font-size: 11.5px;
    overflow-wrap: anywhere;
  }

  .dns-test-status.ok {
    color: var(--accent-ink);
  }

  :root[data-theme='dark'] .dns-test-status.ok {
    color: var(--accent);
  }

  .dns-test-status.err {
    color: var(--red);
  }

  .reveal-box {
    border-width: 1px;
  }

  .scope-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  @media (max-width: 720px) {
    .scope-grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  .scope-item {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    padding: 8px 10px;
    border: 1px solid var(--line);
    border-radius: var(--radius-sm);
    background: var(--surface);
    cursor: pointer;
  }

  .scope-item input {
    margin-top: 3px;
    accent-color: var(--accent);
  }

  .scope-meta {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }

  .scope-desc {
    font-size: 11.5px;
    line-height: 1.35;
  }

  .totp-enabled-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding: 10px 12px;
    border-radius: var(--radius-sm);
    background: var(--bg);
    border: 1px solid var(--line);
  }

  .totp-setup-box {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 12px;
    border-radius: var(--radius-md);
    background: var(--bg);
    border: 1px solid var(--line);
  }

  .totp-setup-grid {
    display: flex;
    align-items: flex-start;
    gap: 16px;
    flex-wrap: wrap;
  }

  .totp-qr-frame {
    padding: 8px;
    border-radius: var(--radius-sm);
    background: #ffffff;
    border: 1px solid var(--line-strong);
    flex-shrink: 0;
  }

  .totp-qr-frame img {
    display: block;
    width: 168px;
    height: 168px;
  }

  .recovery-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .recovery-code-item {
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--line-strong);
    background: var(--code-bg);
    text-align: center;
    font-size: 13px;
    font-weight: 600;
    letter-spacing: 0.04em;
    user-select: all;
  }

  @media (max-width: 480px) {
    .recovery-grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  @media (max-width: 640px) {
    .log-hint {
      margin-left: 0;
    }

    .ctrl-search {
      width: 100%;
    }
  }
</style>
