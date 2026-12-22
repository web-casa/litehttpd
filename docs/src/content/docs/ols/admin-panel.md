---
title: "litehttpd-admin (Zero-PHP Control Panel)"
description: "LiteHTTPD v3.4.3 Paper Grid zero-PHP HTTPS/UDS control panel with TOTP 2FA, Multi-Admin RBAC, Active Sessions, Native Edge Auth UI, 8 DNS-01 providers, 135 OpenAPI routes, and 19 MCP tools."
---

**`litehttpd-admin`** is an optional, standalone, zero-PHP HTTPS and Unix Domain Socket (UDS) control panel for **LiteHTTPD `v3.4.3`**. Built with pure-stdlib **Go `1.27.5`** (zero external Go dependencies, `CGO_ENABLED=0` static ELF) and a redesigned **Svelte `5` / Vite `8` Paper Grid** UI, it delivers **TOTP 2FA (SVG QR + recovery codes)**, **Schema v2 Multi-Admin RBAC** (`admin`/`operator`/`viewer` + `site_scope_mode`), **Active Sessions management**, **Native Edge Auth UI** (`EdgeApiKey`/`EdgeApiKeyHeader`/`EdgeJwtVerify`), **full OpenLiteSpeed `1.9.6` WebAdmin parity (zero PHP)**, **Proxy Gateway Pro** (weighted load balancing, header presets, OLS-native & Native Edge Auth Access Lists, active upstream health monitoring), **zero-patch `.rtreport` telemetry & Prometheus export**, **Access Log Live Tail SSE**, **multi-channel Alerts Center**, **snapshot Myers diff & sanitized config export/import**, **multi-version LSPHP switching**, **ACME DNS-01 wildcard certificates (8 providers) & RFC 6960 OCSP**, **3-way TLS/PQC consistency auditing**, **Systemd & opt-in container discovery**, **dual-layer 5D Edge Defense**, and an **AI Agent automation ecosystem** (6-scope Bearer tokens, 135-route OpenAPI 3.1.0, 19-tool `litehttpd-admin mcp`, and `skills/litehttpd-admin/SKILL.md`).

:::tip
`litehttpd-admin` is distributed as an **independent optional package** (`x86_64` & `aarch64`). You can install it alongside `openlitespeed-litehttpd` or `litehttpd`, leave port `7080` untouched, or explicitly switch over with `sudo litehttpd-admin takeover-7080` (reversible anytime with `--revert`).
:::

## What's New in `v3.4.0` — TOTP 2FA, Multi-Admin RBAC, Native Edge Auth & 8 DNS-01 Providers

- **Admin Security & Multi-Admin Governance**:
  - **Pure-Go-Stdlib RFC 6238/4226 TOTP 2FA**: Zero-dependency ISO/IEC 18004 SVG QR enrollment, 8×80-bit single-use recovery codes, isolated `auth_totp.key` AES-256-GCM secret box, two-stage MFA login with anti-replay step tracking, and local recovery CLI `sudo litehttpd-admin reset-totp --user <name>` with immediate cross-process session revocation.
  - **Schema v2 Multi-Admin RBAC**: `admin`, `operator`, and `viewer` roles with explicit `site_scope_mode: all | restricted` and `allowed_sites` scoping, fail-closed last-admin deletion/demotion protection, mandatory **135-route** `AccessPolicy` enforcement, and non-admin guards preventing operator views from calling admin-only `/api/v1/ols/listeners`.
  - **Active Sessions Visibility & Immediate Revocation**: View active sessions, revoke individual sessions or run `POST /api/v1/auth/sessions/revoke-others`, serialized with cross-process `sessions.lock`.
- **Native Edge Auth UI (`EdgeApiKey`, `EdgeApiKeyHeader`, `EdgeJwtVerify`)**:
  - Advances LiteHTTPD to **137 `DIR_*` directives** (`v3.4.1+` security hardening) and **Rust FFI ABI v7**: manages `# BEGIN LITEHTTPD-EDGE-AUTH` `.htaccess` blocks backed by Ed25519 (`eddsa:pub:`) / outside-webroot HS256 JWT (`hs256:file:` confined by default to `/etc/litehttpd`; opt into additional dirs such as `<olsRoot>/conf` explicitly via `LITEHTTPD_AUTH_ALLOWED_DIRS`), constant-time SHA-256 API keys, LSCache isolation (`Cache-Control: private, no-store`, `X-LiteSpeed-Cache-Control: no-cache`, `Vary`), SHM v4 `LHTak4` per-key rate limiting (`429 Retry-After`), Metrics SHM `CL10`, and redacted Config Bundle round-trips.
- **Explain Parity Annotations & 8 DNS-01 Providers**:
  - Displays inline Apache 2.4 intentional parity divergence annotations (`AUTH-08`, `AUTH-13`, `HDR-05`, `REDIRECT-FRAG`, etc.) in the Admin Explain UI and simulates Edge Auth offline with full credential redaction.
  - Adds **Hetzner Cloud DNS** (`api.hetzner.cloud/v1` RRSet API), **Porkbun v3**, and **DigitalOcean v2** — bringing built-in non-destructive ACME DNS-01 providers to **8**.
- **135 OpenAPI 3.1.0 Routes & 19 MCP Tools**: Expands the OpenAPI 3.1.0 contract from 119 to **135 routes** while preserving **19 MCP tools** (16 read-only default + 3 opt-in write).

## Highlights from `v3.3.0` — Proxy Gateway Pro, Observability, Alerts, OCSP & Dynamic Whitelist

`v3.3.0` expanded `litehttpd-admin` and `litehttpd-firewalld` with zero C11 hot-path changes:

- **Proxy Gateway Pro**:
  - **Weighted Multi-Backend Load Balancing & Header Presets**: `proxy::<worker>` + `type loadbalancer` with GCD weight normalization (`<= 32` slots, minimum 1 enabled backend) and response header presets (`strict_security`, `cors_api`, `hide_server`).
  - **OLS-Native Edge Access Lists**: `vhconf.conf` `realm` + `context` `accessControl` rules supporting CIDR presets + custom CIDRs, HTTP Basic Auth (pure-stdlib SHA-512 `$6$` / `$apr1$` crypt), and hashed API keys (`lhtk_<8hex>`, plaintext shown once). Credentials are stored strictly outside the web docroot at `<olsRoot>/conf/vhosts/<site>/lht_access.htpasswd` (`0:workerGID`, mode `0640`).
  - **Active Upstream Health Monitoring**: `HEAD -> GET` fallback on `405`/`501`, true 24-hour (`288 x 5m`) time buckets, read-only default, and per-site opt-in `auto_eject` with last-surviving-backend guardrail, saved ETag/generation conflict check, anti-flap cooldowns, and startup reconciliation.
- **Observability, Alerts & Operations**:
  - **Zero-Patch OLS `.rtreport` Live Telemetry & Prometheus**: `os.OpenRoot`-confined reader (`/dev/shm/ols/status` & `/tmp/lshttpd`) with pre/post `(ino, size, mtime)` + `EOF` verification, 3-tier ring series (`1h` / `24h` / `7d`), and canonical Prometheus export at `GET /api/v1/metrics/prometheus` (`ScopeRead`, 1 MiB cap).
  - **Access Log Live Tail SSE**: `GET /api/v1/diag/access-log/stream` with `redact-before-truncate`, query-string stripping, logrotate FD drain handling, and global/per-principal stream caps.
  - **Multi-Channel Alerts Center**: Isolated `alerts.key` AES-256-GCM vault supporting HMAC-SHA256 Webhook, Telegram, Slack, Discord, and mandatory TLS/STARTTLS SMTP across 5 built-in rules (`Cert Expiring`, `Upstream Down`, `OLS Unhealthy`, `Defense Block Spike`, `ExtApp WAITQ Backlog`).
  - **Multi-File Snapshot Diff, Tx Journal & Sanitized Config Export/Import**: Unified Myers diff across single- and multi-file snapshots (`/api/v1/ols/snapshots/{id}/diff`, `/api/v1/ols/snapshots/multi/{id}/diff`), crash-safe `olsconf_tx_journal.json`, and zero-secret sanitized bundle export/import (`litehttpd-admin config export|import`) using two-phase server-HMAC `PreviewToken`, fail-closed `keep_existing`, and zero raw OLS config import.
- **Runtime, DNS-01, OCSP & Firewalld Whitelist**:
  - **Multi-Version LSPHP Detection & Targeted Site Switching**: `os.OpenRoot` + `lsphp -v` probe (`litehttpd-admin php list`), global pool creation with `autoStart 1`, and per-site switching (`PUT /api/v1/sites/{name}/php`) that preserves existing proxy extprocessors.
  - **Tencent Cloud DNSPod & AWS Route53 DNS-01 + RFC 6960 OCSP**: Pure-stdlib **DNSPod (`TC3-HMAC-SHA256`)** and **AWS Route53 (`SigV4`)** DNS-01 providers plus **RFC 6960 OCSP** stapling and online revocation verification.
  - **Dynamic Firewalld Whitelist**: Persisted `whitelist.db` (`0600`), immutable `builtin`/`env` static protection, bidirectional CIDR overlap & `parent_ban_conflict` guard (`--force` to override), managed via `litehttpd-firewalld allow|unallow|whitelist`.
- **119 OpenAPI 3.1.0 Routes & 19 MCP Tools**: Expanded OpenAPI 3.1.0 from 80 to **119 routes** and `litehttpd-admin mcp` from 14 to **19 tools** (16 read-only default + 3 opt-in write), adding `litehttpd_rtreport`, `litehttpd_health_status`, `litehttpd_list_snapshots`, `litehttpd_diff_snapshot`, and `litehttpd_list_alerts`.

## Highlights from `v3.2.0` — DNS-01 Wildcard TLS, PQC Audit & AI Agent Ecosystem

- **ACME DNS-01 Wildcard & Multi-SAN Certificates**: Pure-stdlib `dns-01` issuance (`example.com` + `*.example.com`) with **Cloudflare**, **Aliyun DNS (`ACS3-HMAC-SHA256`)**, and **Generic Signed Webhook** providers, stored inside an **AES-256-GCM credential vault** (`secrets.key` `0600` with crash-safe key rotation), recoverable versioned cert transactions, and a persisted DNS cleanup journal.
- **3-Way TLS & Post-Quantum Consistency Audit**: `POST /api/v1/diag/tls` compares **Disk PEM** vs **Local OLS** vs **Public DNS**, probing hybrid/PQ TLS 1.3 groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`). `EnsureListenerDefaultSSL` automatically seeds fallback TLS certs on fresh secure `*:443` listeners while preserving existing configurations.
- **Systemd & Opt-In Container Discovery**: Always-on zero-exec `/proc/<pid>/cgroup` Systemd unit association (`CAP_SYS_PTRACE` in `litehttpd-admin.service` for accurate cross-process socket correlation) plus default-OFF (`"container_discovery": false`) opt-in Docker/Podman UDS discovery with `SO_PEERCRED` verification.
- **AI Agent Automation Ecosystem**:
  - **6-Scope Least-Privilege Bearer API Tokens** (`read`, `diag:read`, `proxy:write`, `cert:write`, `defense:write`, `admin`; password changes and logout remain strictly session-only).
  - **Authoritative 135-Route OpenAPI 3.1.0 Spec** (`GET /api/v1/openapi.json` and `litehttpd-admin openapi`).
  - **Pure-Stdlib MCP JSON-RPC 2.0 Stdio Server** (`litehttpd-admin mcp`, defaulting to `--read-only`, 16 read-only + 3 opt-in write tools).
  - **Official Agent Skill** (`skills/litehttpd-admin/SKILL.md`).
- **Hardening & Reliability**: `HEAD 501 -> GET` zero-body fallback in `ProbeUpstream` and centralized 3-policy `netguard` SSRF/cloud-metadata protection blocking AWS/Alibaba/Azure metadata endpoints.

## Highlights from `v3.1.0` — Paper Grid Workbench

- **Paper Grid UI & Zero-Flash System Theme**: Borderless 3-group, 8-view navigation (`Overview`, `Reverse Proxies`, `Sites & VHosts`, `Listeners & Backends`, `5D Edge Defense`, `.htaccess & Diag`, `Server Config`, `Logs & Panel`) with the official LiteHTTPD logo, default follow-system **`System | Light | Dark`** theming (`theme-init.js`, strict CSP `script-src 'self'`), and **68 bilingual inline field explanations (`FieldHint`)**.
- **AI-Era Quick Reverse Proxy & Diagnostics**: "Two inputs to reverse proxy" (`domain` + `127.0.0.1:port` / `uds://`), **11 behavioral Application Profiles** including SSE zero-buffer streaming (`respBuffer 0`, `initTimeout 300`, `addDefaultCharset off`), multi-backend load balancing (`type loadbalancer`), per-route upstream target & `strip_prefix` `RewriteRule`, WebSocket proxy path persistence, `/proc/net/tcp(6)` local port discovery with AI service auth warnings (e.g. Ollama `:11434`), and live Upstream / SSE Streaming / RFC 6455 WebSocket / Route Preview diagnostics with SSRF & cloud-metadata guardrails.
- **Full OpenLiteSpeed `1.9.6` WebAdmin Parity**: Lossless heredoc CST and multi-file atomic transactions (`ApplyMulti` with trusted root confinement, lock-inside `ExpectedSHA256`, and snapshot rollback) covering an 8-tab VHost detail editor, full `Listeners & Backends` CRUD (TLS 1.3 PQC `X25519MLKEM768` & HTTP/3 QUIC), and full `Server Config` (including Gzip, Brotli, and Zstd `1.6.0` `.lzs` compression).
- **Dual-Layer 5D Edge Defense**: Directly manages global `module litehttpd_htaccess` defaults (powered by `v3.1.0`'s native C11 `lsi_confparser_t`), per-site `# BEGIN LiteHTTPD 5D Defense` managed `.htaccess` blocks (5 presets with lossless preservation of custom options), and live `litehttpd-firewalld` bans over the unified canonical socket `/run/litehttpd-firewalld/firewall.sock`.
- **Agent-Friendly CLI**: Scriptable JSON workflows for `proxy add`/`list`/`test`, `sites list`, and `doctor --json`.

## Why Zero-PHP?

- **Smaller attack surface**: Legacy OLS WebAdmin embeds a dedicated `admin_php` runtime and PHP codebase to serve `:7080`. `litehttpd-admin` compiles into a single static Go binary with zero third-party Go modules (`go.mod` has zero `require` lines) and zero runtime PHP dependency.
- **Native LiteHTTPD observability**: Reads lock-free atomic `/run/litehttpd/metrics.shm` Cachelines 0–9 directly and streams real-time Server-Sent Events (SSE) telemetry with negligible overhead.
- **Instant cache invalidation**: Saving rules inside the `.htaccess` workbench or dual-layer 5D Defense view bumps the atomic `policy_epoch` in SHM Cacheline 9 (`LHT_METRICS_FEAT_CL9`), immediately invalidating worker `dir_plan_t` caches without restarting OLS.
- **Safe coexistence & reversible takeover**: Never forces port takeover during package install; operators explicitly run `takeover-7080` or keep `litehttpd-admin` on its own listener, and can roll back with `--revert`.

## Installation

Configure the official GPG-signed repository first (if you have not already):

```bash
curl -fsSL https://rpms.litehttpd.com/setup.sh | sudo bash
```

```bash
# EL 8 / 9 / 10 (RPM)
sudo dnf install -y litehttpd-admin

# Debian 13 / Ubuntu 26.04 (DEB)
sudo apt install -y litehttpd-admin
```

## First-Time Setup

1. **(Optional) Take over legacy WebAdmin port `7080`**:
   ```bash
   sudo litehttpd-admin takeover-7080
   ```
   To restore the backed-up legacy `admin_config.conf` later:
   ```bash
   sudo litehttpd-admin takeover-7080 --revert
   ```

2. **Start and enable the service**:
   ```bash
   sudo systemctl enable --now litehttpd-admin
   ```

3. **Reveal the one-time setup token** (printed strictly to the terminal — **never** passed in URL query strings):
   ```bash
   sudo litehttpd-admin setup-token
   ```

4. **Complete onboarding** at `https://<your-server>:7080`, paste the one-time setup token, and create your administrator password (hashed with PBKDF2-SHA256, 600,000 iterations).

## Workbench Tour (8 Views)

### 1. Overview (Real-Time SHM Dashboard & System/Light/Dark Theme)

Live **Cacheline 0–9** SSE telemetry (request throughput, `dir_plan_t` / short-TTL stat cache hit counters, `policy_epoch`, 5D Defense decisions, memory & worker status) with instant English/Chinese switching and zero-flash follow-system **System / Light / Dark** themes.

![litehttpd-admin Overview Dashboard (Light Theme, English)](../../../assets/admin/dashboard-light-en.png)

![litehttpd-admin Overview Dashboard (Dark Theme, English)](../../../assets/admin/dashboard-dark-en.png)

### 2. Reverse Proxies (AI-Era Quick Proxy & Port Discovery)

Create production reverse proxies with just **two inputs** (`domain` + `127.0.0.1:port` or `uds://`). Choose from **11 behavioral Application Profiles** (`webapp`, `api`, `nextjs`, `ai-chat`, `ai-inference`, `websocket`, `mcp`, `wordpress`, `php-app`, `static`, `spa`), configure multi-backend load balancing (`type loadbalancer`), per-route upstream targets with real `strip_prefix` `RewriteRule`, and WebSocket proxy path persistence. Built-in **`/proc/net/tcp(6)` local port discovery** surfaces listening apps with AI service auth warnings (such as unauthenticated Ollama on `:11434`).

![litehttpd-admin Quick Reverse Proxies & Port Discovery (English)](../../../assets/admin/proxy-hosts-en.png)

### 3. Sites & VHosts (Zero-Drift Discovery & 8-Tab Detail Editor)

Create Static, WordPress, PHP, SPA, or Reverse-Proxy virtual hosts cleanly with built-in **ACME v2 HTTP-01** TLS automation and zero-drift discovery of native/imported OLS vhosts.

![litehttpd-admin Sites & VHosts Overview (English)](../../../assets/admin/sites-en.png)

Open any virtual host in the **8-tab VHost Detail Editor**: `General`, `Listeners`, `HTTPS & SSL` (with versioned custom PEM import), `Contexts`, `Rewrite`, `WebSocket`, `Expires`, and `Logs/ACL/Raw`.

![litehttpd-admin 8-Tab VHost Detail Editor (English)](../../../assets/admin/vhost-detail-en.png)

### 4. Listeners & Backends (TLS 1.3 PQC, HTTP/3 QUIC & ExtApps)

Full CRUD over OLS **Listeners** (`sslProtocol=24` TLS 1.2+1.3 with BoringSSL **`X25519MLKEM768`** PQC capability detection, `enableSpdy=15` HTTP/2 + HTTP/3 QUIC), **External Processors** (with `backlog <= 100` clamp guardrails), and **Script Handlers**.

![litehttpd-admin Listeners & Backends (English)](../../../assets/admin/traffic-listeners-en.png)

### 5. 5D Edge Defense (Dual-Layer Policy & `litehttpd-firewalld`)

Manage all three defense layers from one screen:
1. **Server-Global Defaults**: Native `module litehttpd_htaccess { param ... }` settings (`HTAccessStatCacheTTL`, `PolicySignMode`, `BotChallenge*`, `ALTCHA*`, `RateLimit`, `BruteForce*`, `AIPolicy*`, `VerifiedBot*`) applied directly inside OLS workers — even on vhosts without `.htaccess` or with `AllowOverride None`.
2. **Per-Site Managed Blocks**: `# BEGIN LiteHTTPD 5D Defense` `.htaccess` blocks with 5 presets and lossless preservation of custom options.
3. **Live Kernel Bans**: Real-time IPv4/IPv6 `ban` / `unban` / `flush` over the unified canonical socket `/run/litehttpd-firewalld/firewall.sock`.

![litehttpd-admin Dual-Layer 5D Edge Defense (English)](../../../assets/admin/defense-dual-layer-en.png)

![litehttpd-admin Native Edge Auth Access Lists — EdgeApiKey & EdgeJwtVerify (Light Theme, English)](../../../assets/admin/admin-v34-edge-auth-light.png)

### 6. `.htaccess` & Diagnostics Workbench

Edit per-site `.htaccess` files inside an `os.OpenRoot`-confined workspace with built-in **`litehttpd-audit`** static checks, **`litehttpd-explain`** request simulation, instant cross-process **`policy_epoch`** cache invalidation, and live **Upstream / SSE Streaming / RFC 6455 WebSocket / Route Preview** diagnostics protected by SSRF & cloud-metadata guardrails.

![litehttpd-admin .htaccess & Diagnostics Workbench (English)](../../../assets/admin/htaccess-workbench-en.png)

![litehttpd-admin Explain Simulator with Inline Apache 2.4 Parity Divergences (Dark Theme, English)](../../../assets/admin/admin-v34-explain-parity-dark.png)

### 7. Server Config (Full OLS `1.9.6` Parity & Zstd `1.6.0`)

Manage every server-level section with lossless heredoc CST editing and multi-file atomic `ApplyMulti` transactions (`ExpectedSHA256` verification + snapshot rollback): **General**, **Compression & MIME** (Gzip, Brotli, Zstd `1.6.0` `.lzs` with `zstdAutoUpdateStatic` warning and `compressibleTypes` chip selector), **Tuning & QUIC**, **Security & Per-Client Limits**, **Modules**, and **Raw & Snapshots**.

![litehttpd-admin Server Config Compression & MIME (English)](../../../assets/admin/server-compression-en.png)

### 8. Logs & Panel

Inspect live OLS error/access logs, panel status, capability diagnostics (including OpenSSL/BoringSSL `has_pqc` detection on OLS `>= 1.9.6`), and theme/language preferences.

![litehttpd-admin Logs & Panel System View (English)](../../../assets/admin/system-logs-en.png)

![litehttpd-admin TOTP 2FA Enrollment with Zero-Dependency SVG QR Code (Light Theme, English)](../../../assets/admin/admin-v34-totp-rbac-light.png)

![litehttpd-admin Active Sessions & Multi-Admin RBAC Governance (Dark Theme, English)](../../../assets/admin/admin-v34-sessions-users-dark.png)

## CLI Subcommands (Including Agent-Friendly JSON CLI)

| Command | Description |
| :--- | :--- |
| `litehttpd-admin serve [--config <path>]` | Run the HTTPS/UDS control-panel daemon (managed by systemd) |
| `litehttpd-admin setup-token [--config <path>]` | Print the active one-time initial setup token (valid only before setup completes) |
| `litehttpd-admin reset-setup [--config <path>]` | Re-enable initial setup or clear setup-token lockout after repeated failed attempts |
| `litehttpd-admin reset-password [--config <path>] [--user admin]` | Rotate an administrator password locally from a root shell |
| `litehttpd-admin reset-totp --user <name> [--config <path>]` | Disable TOTP 2FA, clear recovery codes, and revoke active sessions across processes |
| `litehttpd-admin takeover-7080 [--config <path>] [--revert]` | Explicitly switch port `7080` from legacy `admin_php` WebAdmin, or restore the backup with `--revert` |
| `litehttpd-admin status [--config <path>]` | Print daemon version, embedded UI status, and service state |
| `litehttpd-admin proxy add <domain> <target> [--profile ...] [--streaming] [--https auto\|off] [--dry-run] [--json]` | Validate/preview or atomically create a reverse proxy site with the selected application profile |
| `litehttpd-admin proxy list [--config <path>] [--json]` | List managed reverse-proxy hosts and upstream profiles |
| `litehttpd-admin proxy test <domain-or-target> [--sse\|--ws] [--json]` | Run live upstream reachability, SSE zero-buffer streaming, or RFC 6455 WebSocket upgrade diagnostics |
| `litehttpd-admin sites list [--config <path>] [--json]` | List discovered virtual hosts and site metadata |
| `litehttpd-admin doctor [--config <path>] [--json]` | Read-only health check (read-only store open, live OLS/module capability & PQC detection) |
| `litehttpd-admin config export [--config <path>] [--out <path>]` | Export a zero-secret sanitized configuration bundle |
| `litehttpd-admin config import --file <path> [--dry-run] [--credential-policy keep_existing\|require_reenter\|clear] [--overwrite <s1,s2>] [--json]` | Preview (server-HMAC `PreviewToken`) or apply a sanitized config bundle (fail-closed `keep_existing` default, zero raw OLS import) |
| `litehttpd-admin php list [--config <path>] [--json]` | Detect installed LSPHP runtimes safely via `os.OpenRoot` + `lsphp -v` |
| `litehttpd-admin openapi [--out <file>]` | Emit the authoritative 135-route OpenAPI 3.1.0 JSON specification |
| `litehttpd-admin mcp [--read-only=true] [--allow-write]` | Run the pure-stdlib 19-tool MCP JSON-RPC 2.0 stdio server (16 read-only by default + 3 opt-in write) |
| `litehttpd-admin version` | Print build version, Go toolchain version, and `release_webui` flag |

Example automation workflow:

```bash
# Preview an AI chat SSE streaming reverse proxy without writing configs
sudo litehttpd-admin proxy add chat.example.com 127.0.0.1:8080 \
  --profile ai-chat --streaming --dry-run --json

# Test live SSE zero-buffer streaming against the upstream
sudo litehttpd-admin proxy test chat.example.com --sse --json

# Inspect full environment & PQC capabilities safely (read-only)
sudo litehttpd-admin doctor --json
```

See also [CLI Toolchain](/ols/cli-tools/) for `litehttpd-audit --ols-config`, `litehttpd-explain`, `litehttpd-policy`, and `litehttpd-firewalld`.

## Security Architecture

| Layer | Control |
| :--- | :--- |
| **Runtime & Dependencies** | Pure-stdlib Go `1.27.5` (`require`-free `go.mod`), `CGO_ENABLED=0` static ELF, zero shell interpolation (`exec.CommandContext` fixed allowlists) |
| **Local IPC Auth** | `SO_PEERCRED` peer-credential verification on Unix Domain Sockets (`/run/litehttpd-firewalld/firewall.sock` / admin socket) |
| **Filesystem Isolation** | `os.OpenRoot` path confinement & trusted-root `ApplyMulti` transactions with lock-inside `ExpectedSHA256` verification |
| **Authentication & Sessions** | PBKDF2-SHA256 (`600,000` iterations), terminal-only one-time setup token (never URL-transmitted), hardened `308` SPA redirects under `secret_path_prefix` |
| **Browser & SSRF Defense** | Strict CSP (`script-src 'self'`), zero-flash `theme-init.js`, double-submit CSRF tokens, SSRF & cloud-metadata guardrails on proxy diagnostics |
| **OS Hardening** | systemd `ProtectSystem=strict` with scoped `ReadWritePaths` (including `/run/litehttpd-firewalld/firewall.sock`); verified under **`SELinux Enforcing`** with **0 AVC denials** |

## Comparison: `litehttpd-admin` vs Legacy OLS WebAdmin vs LLStack v2.0

| Feature | `litehttpd-admin` (`v3.4.3`) | Legacy OLS WebAdmin | [LLStack v2.0](https://www.llstack.com/) |
| :--- | :--- | :--- | :--- |
| **Runtime** | Pure-stdlib Go `1.27.5` (zero PHP) | Embedded `admin_php` (PHP) | Pure Go dual-process |
| **OLS `1.9.6` WebAdmin Parity** | Full (VHost 8-tab, Listeners, Compression/Zstd, Tuning, Security) | Yes | Full |
| **AI Quick Proxy & SSE/WS Diagnostics** | Yes (11 profiles + port discovery) | No | Yes |
| **Real-time SHM CL0–CL9 SSE** | Yes | No | Yes |
| **Dual-Layer 5D Defense & `firewalld`** | Yes (`module litehttpd_htaccess` + `.htaccess` + UDS) | No | Yes |
| **Atomic Multi-File Rollback (`ApplyMulti`)** | Yes (`ExpectedSHA256` + snapshots) | Manual | Yes |
| **Agent-Friendly JSON CLI & MCP** | Yes (JSON CLI, 135-route OpenAPI 3.1.0, 19-tool `litehttpd-admin mcp`, `SKILL.md`) | No | Yes (26 MCP tools) |
| **ACME v2 HTTP-01, DNS-01 & OCSP** | Built-in (wildcard + 8 DNS providers + vault + RFC 6960 OCSP) | Manual | Built-in |
| **Databases / PHP Fleet / DR / MCP** | Out of scope (focused web panel) | No | Yes (PostgreSQL, MariaDB, WordPress toolkit, DR, 26 MCP tools) |
| **Best For** | Lightweight single-node LiteHTTPD/OLS ops & AI proxy hosting | Legacy compatibility | Full-stack Enterprise Linux hosting |

For multi-service server management (databases, PHP fleets, encrypted disaster recovery, and MCP tooling), see [Control Panels](/ols/control-panels/).
