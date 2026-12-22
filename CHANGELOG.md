# Changelog

All notable changes to litehttpd will be documented in this file.

## [3.4.3] - 2026-12-22

Patch release fixing the stock OpenLiteSpeed `RequestHeader unset` regression, GCC 13/14 and libFuzzer linking, Go admin `-race` concurrency alignment on 2-vCPU CI runners, and upgrading all GitHub Actions workflows to native `node24`.

### Stock OpenLiteSpeed `RequestHeader unset` Regression Fix (`src/lsiapi_shim.c`)
- **Restored Three-Tier `lsi_session_remove_req_header()` Dispatch**: On stock unpatched OpenLiteSpeed, `lsi_session_remove_req_header()` now overwrites `HTTP_<NAME>` with `""` (fixing the `v3.4.1`/`v3.4.2` regression where `!HTTP_*` failed to neutralize client-supplied headers for PHP/LSAPI backends). Older patched OLS without `LITEHTTPD_FEAT_REQ_HEADER_DELETE` falls back to `LSI_HEADEROP_SET("", 0)` + `HTTP_<NAME>=""`, while patched OLS 1.9.6+ (`LITEHTTPD_FEAT_REQ_HEADER_DELETE`) continues using `LSI_HEADEROP_DELETE` (preserving `EdgeAuth` fail-closed `403` enforcement). Verified by `AbiHandshakeTest` regression coverage and live Apache 2.4 differential conformance (`HDR-05`, 76/76 passing).

### CI, Fuzzing & Native Node 24 Workflow Hardening
- **GCC 13/14 & Clang libFuzzer Linking**: Moved `extern "C"` out of the anonymous namespace in `tests/unit/test_track_b_security.cpp` to fix GCC 13/14 linking, and added missing `src/htaccess_client_ip.c` to `tests/fuzz/CMakeLists.txt` (restoring all 9 Clang libFuzzer targets).
- **Go Admin 2-vCPU `-race` Test Stability**: Aligned `TestSetupTokenPersistenceLockoutAndConsume` concurrency to `MaxAuthOpPBKDF2InFlight` (`admin/internal/auth/auth.go`, `auth_test.go`), eliminating 2-vCPU `-race` flakiness.
- **Native Node 24 GitHub Actions Workflows**: Upgraded all 7 `.github/workflows/*.yml` workflows to native `node24` major versions (`actions/checkout@v7`, `actions/setup-node@v7`, `actions/cache@v6`, `actions/download-artifact@v8`).

## [3.4.2] - 2026-12-22

Apache `.htaccess` parity, real OpenLiteSpeed 1.9.6 multi-line response header fix (`Set-Cookie` / `Link`), and security/CodeQL hardening release (all **137 `DIR_*` directives**, 0 consistency gaps, 0 open Code Scanning alerts across C/C++ and Go).

### Real OpenLiteSpeed 1.9.6 Response Header Engine Fix (`lsiapi_shim.c`)
- **Fixed Upstream OLS `set_resp_header()` Enum Mismatch (`ADD=0`, `APPEND=2`)**: OpenLiteSpeed's `lsiapilib.cpp:set_resp_header()` forwards `add_method` verbatim to `HttpRespHeaders::add()`, which uses OLS's internal `src/http/httpheader.h` enum (`LSI_HEADER_ADD=0`, `SET=1`, `APPEND=2`, `MERGE=3`) rather than public `include/ls.h` `LSI_HEADEROP_*` (`SET=0`, `APPEND=1`, `MERGE=2`, `ADD=3`). Passing OLS's internal op values directly in `lsi_session_add_resp_header()` and `lsi_session_append_resp_header()` ensures repeated `Set-Cookie` and `Link` headers emit true separate HTTP field lines (instead of being comma-merged into a single line) on both stock and patched OLS 1.8/1.9, locked in by `AbiHandshakeTest.RespHeaderAddAndAppendMatchOlsInternalHeaderOps` and verified live against PHP on OLS 1.9.6.

### Apache `.htaccess` Compatibility & Fail-Open Fixes (`litehttpd_htaccess.so` + `litehttpd-audit`)
- **Multi-Line `Header edit`, Quote Unescaping, `RequestHeader env=` & Fail-Closed `expr=`**:
  - `Header [always] edit|edit*` now edits each repeated field line individually via `lsi_session_get_resp_header_lines()`, preserving multiple `Set-Cookie` / `Link` headers across consecutive edits.
  - Quoted `Header`/`RequestHeader` values properly unescape `\"` and `\\`, ignore `env=` inside quotes, handle case-insensitive/tab-delimited `env=[!]VAR`, and round-trip cleanly through `htaccess_print()`.
  - `RequestHeader set|unset` now evaluates `env=[!]VAR` conditions and expands `%{VAR}e` references (with CRLF rejection after expansion).
  - Unsupported `expr=` conditions on `Header` and `RequestHeader` are rejected as syntax errors (fail-closed) rather than leaked into header values, mirrored in `litehttpd-audit` (`LHT-HDR-001`).
- **ACL `env=[!]VAR`, Partial IPv4 Prefixes, Dotted Netmasks & Apache Default `Order`**:
  - Added `cidr_parse_host_spec()` supporting 1–3 octet partial IPv4 prefixes (`10`, `10.1`, `192.168.`) and dotted netmasks (`10.1.0.0/255.255.0.0`) across both `Allow/Deny from` and `Require [not] ip`.
  - Evaluated `Allow/Deny from env=[!]VAR` (closing a fail-open gap for `SetEnvIf` + `Deny from env=bad_bot`) and added parse-time warnings for unmatchable hostnames or empty `env=`/`env=!` (without warning on `all`).
  - **Behaviour Change (Apache `mod_access_compat` Parity)**: Default `Order` when omitted is now `Order Deny,Allow` (previously `Order Allow,Deny`). A lone `Deny from 1.2.3.4` no longer locks out all clients; a lone `Allow from X` without `Order`/`Deny` now matches Apache and allows all clients.
- **Backslash Line Continuations (`\`)**: Folded trailing-backslash physical line continuations (LF, CRLF, and EOF `\\\n`) in-place in `htaccess_parse_ex()` while preserving the first physical line number, closing fail-open truncation on multi-line `Deny from` lists and multi-line CSP headers.
- **Sibling Non-Shadowing in `htaccess_dirwalker.c`**: Replaced `merge_directives()`'s self-scanning merge loop with deterministic inherited-vs-child tracking (separate child-append list + in-place replacement tracking), fixing repeated `Header add Link`, conditional `Header set ... env=`, and multi-rule `Redirect` in child `.htaccess` files when a parent `.htaccess` exists.
- **`Redirect` / `RedirectMatch` RFC 3986 Percent-Encoding & Fragment Fix**: Re-encoded decoded URI tails and regex captures in `Location` (preventing decoded `%3F`/`%23` from injecting queries or fragments while preserving explicit length tracking for control-character checks), and stopped treating `?` inside `#fragment` as a target query string.
- **`Expires` Duration Parity**: Added `week`/`weeks` (`604800s`), optional `plus`, and the `now` base alias in `parse_expires_duration()`.

### Security & Tooling Hardening (`litehttpd-admin`, `litehttpd-confconv`, CodeQL)
- **`litehttpd-admin` Hardening**: Hardened `serveSPA` redirect canonicalization against leading `/\` backslash protocol-relative URLs (`/%5Cevil.com/`), switched webhook HMAC-SHA256 signing (`dns01_webhook.go`, `alerts/notify.go`) to streaming `mac.Write()`, and simplified `site.validationf()` with Go multi-`%w` wrapping.
- **`litehttpd-confconv` Hardening**: Replaced `fopen(..., "w")` with symlink-safe `O_NOFOLLOW | O_CLOEXEC` `0644` output file creation (`ols_fopen_write`) and cleaned redundant null checks.
- **CodeQL C/C++ + Go `security-extended`**: Switched `.github/workflows/codeql.yml` to `security-extended` and added Go 1.27.5 (`litehttpd-admin`) analysis, bringing public Code Scanning alerts to **0 open**.

## [3.4.1] - 2026-12-21

Full-stack security hardening release across OLS patch `0001`, C11 engine, pure-`std` Rust crates (`litehttpd-core`, `litehttpd-policy`, `litehttpd-firewalld`), Go `litehttpd-admin`, RPM/DEB packaging, systemd, and CI/CD, advancing LiteHTTPD to **137 `DIR_*` `.htaccess` directives** (0 consistency gaps).

### OLS `0001` Patch & C11 Engine (`litehttpd_htaccess.so`)
- **`EdgeAuth` Raw Request-Header Stripping & Fail-Closed**: Added raw `HttpReq` header removal in `0001-lsiapi-phpconfig.patch` with post-removal re-read verification so spoofed `X-LiteHTTPD-EdgeAuth-*` headers are stripped completely; fails closed (`403`) on unpatched OLS where raw stripping is unavailable, and adds an `edge_auth_cache_lock` fallback guard.
- **Internal Env Prefix & Client IP Hardening**: Blocked `LITEHTTPD_` (and related internal prefixes) from `.htaccess` env writes; unified multi-hop `X-Forwarded-For` / `PROXY_REMOTE_ADDR` client IP resolution in `htaccess_client_ip.c`.
- **Keyed SHM v4 & Fail-Closed Defense Gates**: Switched SHM v4 hashing to SipHash-2-4 keyed digests, made `AltchaIf` and `BotChallengeIf` fail closed on expression/internal errors, capped `rws_append` at 64 KiB, and rejected `\t`/C0 control characters in redirect targets.
- **2 New Backward-Compatible ESI Security Directives (`135 -> 137` `DIR_*`, 0 consistency gaps)**: Added `EsiRequireResponseHeader` (`On|Off`, requires upstream `X-LiteSpeed-ESI: on`) and `EsiIncludeAllowPrefix` (`<prefix>|Off`, restricts `<esi:include src="...">` prefixes), plus `esi-subreq-v2` HMAC client-IP binding on loopback dynamic ESI subrequests and fail-closed `/proc/self/fd` `readlink` verification.
- **`EdgeJwtVerify` Secret-Root Confinement**: Confined default `hs256:file:` secret reads strictly to `/etc/litehttpd` (no longer trusting multi-tenant `<olsRoot>/conf` by default); operators opt into additional directories explicitly via `LITEHTTPD_AUTH_ALLOWED_DIRS`.

### Rust Core, Policy & Firewalld (`litehttpd-core`, `litehttpd-policy`, `litehttpd-firewalld`)
- **`litehttpd-firewalld` UDS & Privilege Hardening**: Added admin-reserved UDS connection slots, slow-drip request deadlines and empty-line caps, non-admin finite TTL / source allowlist / 80% capacity ceiling / anti-weakening checks, `O_NOFOLLOW|O_NONBLOCK` DB loading, and trusted absolute `nft`/`iptables` binary paths.
- **Crypto & Key Hygiene (`litehttpd-core`, `litehttpd-policy`)**: Enforced `0600` mode checks on private key files and switched `scoped_cookie_mac` to full-length MAC output.

### Go Control Plane (`litehttpd-admin`)
- **Multi-Tenant RBAC & Reflection Invariants**: Tightened RBAC field guards on `/sites/{name}/detail` and `/proxies/{name}`, added `archcheck` `RULE-09`/`RULE-10` static checks and `rbac_invariant_test.go` reflection tests.
- **SSRF, Bundle & Config Confinement**: Added unified UDS allowlist validation (`netguard/uds.go`), cloud IMDS and obfuscated numeric IP SSRF blocking, `BundleV1` relative static subpath confinement, `ExtraAllowedRoots` per-transaction isolation with crash recovery, and rejection of `<<<` single-line heredocs.
- **Auth & Token Hardening**: Split PBKDF2 semaphores with `(IP, username)` backoff, role-aware session eviction, and fail-closed `tokens.json` caching.

### Packaging, Systemd, CI/CD & Governance
- **Maintainer Scriptlet & Service Hardening**: Dropped privileges via `runuser -u lsadm` inside service-owned directories, enforced `umask 077` and stdin/temp-file password hashing in `postinst`, preserved `/etc/tmpfiles.d/` overrides, and hardened `litehttpd-firewalld.service` with EL8-compatible capability/sandbox directives.
- **GPG-Pinned Repository Setup (`packaging/setup-repo.sh`)**: Enforced strict `https://` URLs (TLS 1.2+, 1 MiB cap, no userinfo/control chars), single-primary-key 40-char GPG fingerprint and SHA-256 pinning, and `--dry-run` preview mode.
- **CI/CD & Public Mirror Hygiene**: Restricted `release.yml` to least-privilege `contents: read` (except draft upload), switched to `apt` `awscli`, added `$GNUPGHOME` `if: always()` cleanup and `SHA256SUMS.asc`, hardened `public-repo/sync.sh` with `git archive` + secret scanning, added `scripts/security-guard.sh`, `SECURITY.md`, `AGENTS.md` §7 security invariants, and resolved 16 Dependabot advisories in `docs/`.

## [3.4.0] - 2026-12-21

Major security, multi-admin governance, native edge-authentication, and ecosystem release advancing LiteHTTPD to **135 `DIR_*` `.htaccess` directives** (0 consistency gaps), **Rust FFI ABI v7**, **8 built-in ACME DNS-01 providers**, and **135 OpenAPI 3.1.0 routes**.

### Admin Security & Multi-Admin Governance (`litehttpd-admin`)
- **Pure-Go-Stdlib RFC 6238/4226 TOTP 2FA**: Added zero-dependency ISO/IEC 18004 SVG QR code generation, 8×80-bit single-use recovery codes, isolated `auth_totp.key` AES-256-GCM secret box, two-stage MFA login, anti-replay step tracking, and CLI `litehttpd-admin reset-totp --user <name>` with immediate cross-process session revocation.
- **Schema v2 Multi-Admin RBAC**: Added `admin` / `operator` / `viewer` roles with explicit `site_scope_mode: all|restricted` and `allowed_sites` scoping, fail-closed last-admin deletion/demotion protection, mandatory 135-route `AccessPolicy` enforcement, and non-admin listener-binding guards.
- **Active Sessions Visibility & Immediate Revocation**: Added active session listing, per-session revocation, `POST /api/v1/auth/sessions/revoke-others`, and cross-process `sessions.lock` serialization.

### Native Edge Auth (`litehttpd_htaccess.so` + `litehttpd-core`)
- **3 New Append-Only `.htaccess` Directives (`132 -> 135` `DIR_*` types, 0 consistency gaps)**: Added `EdgeApiKey`, `EdgeApiKeyHeader`, and `EdgeJwtVerify`.
- **Pure-`std` Rust FFI ABI v7 (`litehttpd-core`)**: Implemented RFC 8032 Ed25519 verification (`eddsa:pub:<b64url>`), outside-webroot `hs256:file:<abs>` with `0004`/`0002` permission and symlink rejection, constant-time SHA-256 API key verification, and `iss`/`aud`/`exp`/`nbf` + leeway claim validation.
- **Dual-Hook Execution, LSCache Isolation & Metrics**: Executed across `on_uri_map_early` + `on_uri_map` with mandatory LSCache isolation (`Cache-Control: private, no-store`, `X-LiteSpeed-Cache-Control: no-cache`, `Vary: Authorization, <KeyHeader>`), SHM v4 `LHTak4` per-key sliding-window rate limiting (`429 Retry-After`), Metrics SHM `CL10` (`LHT_METRICS_FEAT_CL10`, `litehttpd_edge_auth_pass_total` / `deny_total` / `ratelimit_total`), managed `# BEGIN LITEHTTPD-EDGE-AUTH` `.htaccess` synchronization, and redacted Config Bundle round-trip support.

### WordPress / OLS 1.9.6 Benchmark P3 Hardening
- **`BotChallengePreset wp-dynamic`**: Protects dynamic WordPress/WooCommerce endpoints (`/wp-login.php`, `/xmlrpc.php`, `/wp-comments-post.php`, `/wp-json/wp/v2/*`, `/?s=`, `/?wc-ajax=`, `/?add-to-cart=`) while exempting webhooks (`/wp-json/wc-webhook/`, `/wp-json/wc/v3/`, `/wp-cron.php`) and refusing forgeable `wordpress_logged_in_*` cookie bypasses.
- **`litehttpd-audit --ols-config` Rule `LHT-OLS-006`**: Audits OpenLiteSpeed 1.9.6 Gzip / Brotli / Zstd compression tiering and CPU-cost optimization across Text, JSON, and SARIF 2.1.0 outputs.

### Community & Ecosystem
- **`litehttpd-explain` Apache 2.4 Parity Annotations**: Added inline intentional parity divergence annotations (`AUTH-08`, `AUTH-13`, `HDR-05`, `REDIRECT-FRAG`, etc.) across CLI text/JSON and Admin Explain UI, offline Edge Auth simulation, and full credential redaction across headers and fields.
- **8 Built-In ACME DNS-01 Providers**: Added 3 non-destructive providers — **Hetzner Cloud DNS** (`api.hetzner.cloud/v1` RRSet API), **Porkbun v3**, and **DigitalOcean v2** — alongside Cloudflare, Aliyun DNS, Tencent Cloud DNSPod, AWS Route53, and Generic Signed Webhook.

### Real-Machine Bugfixes Verified on OLS 1.9.6
- **OLS 1.9.6 `StaticUrlFileCache` `Options -Indexes` Fix**: Fixed false-positive `403` responses on warm `StaticUrlFileCache` (`m_pUrlStaticFileData`) hits for static index directories while keeping OLS 1.9.6 native `AutoIndex`, `<Files>` ACLs, PHP-only directories, and symlinks strictly fail-closed (`403`).
- **Outside-Webroot `hs256:file:` & Operator View Hardening**: Aligned allowed roots (`<olsRoot>/conf` and `/etc/litehttpd`) between Go Admin and the C11 module for `EdgeJwtVerify hs256:file:`, and guarded non-admin operator views from issuing admin-only `/api/v1/ols/listeners` requests.

## [3.3.0] - 2026-12-21

Major control-plane, observability, DNS-01, and firewall operations release for **`litehttpd-admin`** and **`litehttpd-firewalld`**, with **zero C11 hot-path or OLS patch changes** (all 132 Apache directives, `dir_plan_t` L1/L2 cache, and 5D edge defense remain untouched for zero performance regression).

### Proxy Gateway Pro
- **Weighted Multi-Backend Load Balancing & Header Presets**: Added `proxy::<worker>` + `type loadbalancer` with GCD weight normalization (`<= 32` slots, minimum 1 enabled backend) and response header presets (`strict_security`, `cors_api`, `hide_server`).
- **OLS-Native Edge Access Lists**: Managed `vhconf.conf` `realm` + `context` `accessControl` rules with CIDR presets + custom CIDRs, HTTP Basic Auth using pure-stdlib SHA-512 `$6$` / `$apr1$` crypt, and hashed API keys (`lhtk_<8hex>`, plaintext shown once). `lht_access.htpasswd` is written strictly outside the web docroot at `<olsRoot>/conf/vhosts/<site>/lht_access.htpasswd` (`0:workerGID`, mode `0640`).
- **Active Upstream Health Monitoring**: Added active probes with `HEAD -> GET` fallback on `405`/`501`, true 24-hour (`288 x 5m`) time-bucket history, read-only default behavior, and per-site opt-in `auto_eject` with last-surviving-backend guardrail, saved ETag/generation conflict checks, anti-flap cooldowns, and startup reconciliation.

### Observability, Operations & Migration
- **Zero-Patch OLS `.rtreport` Live Telemetry & Prometheus Export**: Added an `os.OpenRoot`-confined `.rtreport` reader (`/dev/shm/ols/status` & `/tmp/lshttpd`) with pre/post `(ino, size, mtime)` + `EOF` verification, 3-tier ring time series (`1h` / `24h` / `7d`), and a canonical Prometheus exporter at `GET /api/v1/metrics/prometheus` (`ScopeRead`, 1 MiB response cap).
- **Access Log Live Tail SSE**: Added `/api/v1/diag/access-log/stream` with `redact-before-truncate`, query-string stripping, logrotate FD drain handling, and global/per-principal stream caps.
- **Multi-Channel Alerts Center**: Added an isolated `alerts.key` AES-256-GCM secret vault powering HMAC-SHA256 Webhook, Telegram, Slack, Discord, and mandatory TLS/STARTTLS SMTP delivery across 5 built-in rules (`Cert Expiring`, `Upstream Down`, `OLS Unhealthy`, `Defense Block Spike`, `ExtApp WAITQ Backlog`).
- **Multi-File Snapshot Diff, Tx Journal & Sanitized Config Export/Import**: Added unified Myers diff across multi-file snapshots, crash-safe multi-file transaction journaling (`olsconf_tx_journal.json`), and zero-secret sanitized config bundle export/import (`litehttpd-admin config export|import`) with two-phase server-HMAC `PreviewToken`, fail-closed `keep_existing` default credential policy, and zero raw OLS config import.

### Runtime, DNS-01, Firewalld & AI Ecosystem
- **Multi-Version LSPHP Safe Detection & Targeted Site Switching**: Added `os.OpenRoot` + `lsphp -v` probing (`litehttpd-admin php list`), global pool creation with `autoStart 1`, and targeted per-site switching (`PUT /api/v1/sites/{name}/php`) that preserves existing proxy extprocessors.
- **Tencent Cloud DNSPod & AWS Route53 DNS-01 + RFC 6960 OCSP**: Added pure-stdlib **DNSPod (`TC3-HMAC-SHA256`)** and **AWS Route53 (`SigV4`)** DNS-01 providers alongside **RFC 6960 OCSP** stapling and online certificate revocation verification.
- **`litehttpd-firewalld` Dynamic Whitelist**: Added persisted dynamic IP/CIDR allowlisting (`whitelist.db`, mode `0600`, `nftables` + `iptables` fallback), immutable `builtin`/`env` static protection, bidirectional CIDR overlap and `parent_ban_conflict` guards with `--force` override, and admin CLI subcommands (`allow`, `unallow`, `whitelist [--json]`).
- **119 OpenAPI 3.1.0 Routes & 19 MCP Tools**: Expanded the authoritative OpenAPI 3.1.0 specification from 80 to **119 routes** and `litehttpd-admin mcp` from 14 to **19 tools** (16 read-only by default + 3 opt-in write), adding `litehttpd_rtreport`, `litehttpd_health_status`, `litehttpd_list_snapshots`, `litehttpd_diff_snapshot`, and `litehttpd_list_alerts`.

## [3.2.0] - 2026-12-20

Major TLS automation, observability, and AI-agent automation release for **`litehttpd-admin`**, adding pure-stdlib **ACME DNS-01 wildcard & multi-SAN certificates**, **3-way TLS & Post-Quantum (`X25519MLKEM768` / `SecP256r1MLKEM768` / `SecP384r1MLKEM1024` / `MLKEM1024`) consistency auditing**, **Systemd unit & opt-in container discovery**, **6-scope least-privilege Bearer API tokens**, an authoritative **80-route OpenAPI 3.1.0 spec**, a pure-stdlib **MCP JSON-RPC 2.0 stdio server**, and the official **`litehttpd-admin` Agent Skill**.

### ACME DNS-01 Wildcard & Multi-SAN Certificates + Credential Vault
- **Wildcard & Multi-SAN Issuance**: Added pure-stdlib ACME v2 `dns-01` certificate automation supporting wildcard and multi-SAN certificates (e.g., `example.com` + `*.example.com`) alongside existing `http-01`.
- **3 DNS Providers**: Built-in providers for **Cloudflare**, **Aliyun DNS (`ACS3-HMAC-SHA256`)**, and **Generic Signed Webhook** (with HMAC/Bearer auth and strict credential redaction across API responses and audit logs).
- **AES-256-GCM Credential Vault & Key Rotation**: Encrypted DNS provider credentials at rest using `secrets.key` (`0600`) with crash-safe key rotation.
- **Recoverable Cert Transactions & Cleanup Journal**: Added versioned certificate commit/rollback transactions and a persisted DNS TXT cleanup journal to guarantee stale challenge records are removed after crashes or restarts.

### 3-Way TLS & Post-Quantum Consistency Audit
- **Disk vs Local OLS vs Public DNS**: Added `POST /api/v1/diag/tls` comparing disk PEM certificates (confined under allowed roots including `<StateDir>/certs`), local OLS SNI handshakes, and public DNS endpoints with actionable bilingual diagnostics.
- **Post-Quantum Key-Exchange Probing**: Probes and reports hybrid/PQ TLS 1.3 groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`).
- **Fallback TLS Seeding (`EnsureListenerDefaultSSL`)**: Automatically populates fallback `keyFile`, `certFile`, `certChain 1`, and `sslProtocol 24` on fresh secure OLS `*:443` listeners so BoringSSL initializes cleanly even before individual vhosts add `vhssl` blocks, while preserving any existing listener certificate configuration.

### Systemd & Opt-In Container Discovery
- **Zero-Exec Systemd Unit Association**: Always-on `/proc/<pid>/cgroup` parsing maps discovered listening sockets directly to their owning systemd units without spawning subprocesses (`CAP_SYS_PTRACE` added to `litehttpd-admin.service` `CapabilityBoundingSet` for accurate cross-process socket correlation).
- **Opt-In Docker/Podman UDS Discovery**: Disabled by default (`"container_discovery": false` in `admin.json`), with explicit opt-in discovery over Docker/Podman Unix Domain Sockets, honest threat-model disclosure, and `SO_PEERCRED` verification.

### Full AI Agent Automation Ecosystem
- **6-Scope Least-Privilege Bearer API Tokens**: Added revocable Bearer API tokens (`read`, `diag:read`, `proxy:write`, `cert:write`, `defense:write`, `admin`) with strict header precedence (never falling back to session cookies), CSRF exemption for Bearer writes, per-field scope checks on vhost detail updates, SSE log redaction/gating, and `token:<id>:<name>` audit attribution. Password changes and logout remain strictly session-only.
- **Authoritative 80-Route OpenAPI 3.1.0 Spec**: Exposed via `GET /api/v1/openapi.json` and `litehttpd-admin openapi`, protected by bidirectional route-parity unit tests.
- **Pure-Stdlib MCP Stdio Server (`litehttpd-admin mcp`)**: Ships an offline-safe JSON-RPC 2.0 MCP server over stdio, defaulting to **`--read-only`**.
- **Official Agent Skill**: Added `skills/litehttpd-admin/SKILL.md` documenting safe automation patterns, scopes, CLI workflows, and guardrails.

### Pillar 0 Fixes & Security Hardening
- **Deterministic CLI Tests**: Fixed `TestAgentCLISubcommands` determinism in CI.
- **Upstream Probe Fallback**: Updated `ProbeUpstream` to fall back from `HEAD 501` to a zero-body `GET` check.
- **3-Policy Outbound SSRF Guard (`netguard`)**: Centralized outbound network checks with 3-policy SSRF and cloud-metadata protection, blocking AWS/Alibaba/Azure instance metadata endpoints.
- **UI & Diagnostic Polish**: Kept the OpenAPI 3.1 URL pill single-line (`white-space: nowrap; overflow-x: auto;`) in the Panel tab and fixed spacing in the Chinese local-OLS self-signed TLS audit message.

## [3.1.0] - 2026-12-20

Major control-plane and global-configuration release introducing native **`lsi_confparser_t` global module configuration** in `litehttpd_htaccess.so`, the completely redesigned **Paper Grid** `litehttpd-admin` workbench with full **OpenLiteSpeed `1.9.6` WebAdmin parity (zero PHP)**, **AI-era Quick Reverse Proxy & streaming diagnostics**, dual-layer **5D Edge Defense**, and **agent-friendly JSON CLI** commands.

### C11 Native `lsi_confparser_t` Global Module Configuration
- **Server-Level Module Defaults**: Wired OpenLiteSpeed `1.9.6`'s native `lsi_confparser_t` (`LSI_CFG_SERVER`, 25 prefix-safe registered `config_keys` sorted strictly by ascending key length, `pthread_rwlock_t` atomic snapshot swap, monotonic `mod_cfg_gen` cache invalidation, and fail-closed validation preserving the last known-good snapshot).
- **Direct Worker Application**: Global defaults in `module litehttpd_htaccess { param <<<END_param ... END_param }` — including `HTAccessStatCacheTTL`, `PolicySignMode`, `BotChallenge*`, `ALTCHA*`, `RateLimit`, `BruteForce*`, `AIPolicy*`, and `VerifiedBot*` — now take effect directly in OLS workers, even on virtual hosts with no `.htaccess` or `AllowOverride None`.
- **Deterministic Precedence**: Site `.htaccess` explicit directive > `module litehttpd_htaccess` global `param` > built-in defaults (explicit process environment variables still override `HTACCESS_STAT_CACHE_TTL_MS` and `LITEHTTPD_POLICY_SIGNING` for container/systemd backward compatibility).
- **`RateLimit` Window Units**: Added consistent `s`/`m`/`h` window unit support across both C11 (`litehttpd_htaccess.so`) and Go (`litehttpd-admin`).

### `litehttpd-admin` v3.1.0 — Paper Grid Workbench & Full OLS `1.9.6` WebAdmin Parity (Zero PHP)
- **Paper Grid UI Redesign (Svelte `5` + Vite `8`)**:
  - Redesigned around the **Paper Grid** aesthetic with the official LiteHTTPD logo, zero-flash default follow-system **`System | Light | Dark`** theming (`theme-init.js`, strict CSP `script-src 'self'`), borderless 3-group 8-view navigation (`Overview`, `Reverse Proxies`, `Sites & VHosts`, `Listeners & Backends`, `5D Edge Defense`, `.htaccess & Diag`, `Server Config`, `Logs & Panel`), and **68 bilingual inline field explanations (`FieldHint`)**.
- **AI-Era Quick Reverse Proxy & Diagnostics**:
  - Added "two inputs to reverse proxy" (`domain` + `127.0.0.1:port` / `uds://`) backed by **11 behavioral Application Profiles** (`webapp`, `api`, `nextjs`, `ai-chat`, `ai-inference`, `websocket`, `mcp`, `wordpress`, `php-app`, `static`, `spa`), including SSE zero-buffer streaming (`respBuffer 0`, `initTimeout 300`, `addDefaultCharset off`).
  - Added multi-backend load balancing (`type loadbalancer`), per-route upstream target & real `strip_prefix` `RewriteRule`, WebSocket proxy path persistence, `/proc/net/tcp(6)` local port discovery with AI service auth warnings (e.g. Ollama `:11434`), and live Upstream / SSE Streaming / RFC 6455 WebSocket / Route Preview diagnostics with SSRF & cloud-metadata guardrails.
- **Full OpenLiteSpeed `1.9.6` WebAdmin Parity**:
  - Powered by a lossless heredoc CST and multi-file atomic transactions (`ApplyMulti` with trusted root confinement, lock-inside `ExpectedSHA256`, and snapshot rollback):
  - **8-Tab VHost Detail Editor** (`General`, `Listeners`, `HTTPS & SSL` with versioned custom PEM import, `Contexts`, `Rewrite`, `WebSocket`, `Expires`, `Logs/ACL/Raw`) plus zero-drift discovery of native and imported OLS virtual hosts.
  - **Full `Listeners & Backends` CRUD** (`sslProtocol=24` TLS 1.2+1.3 / BoringSSL `X25519MLKEM768` PQC, `enableSpdy=15` HTTP/2 + HTTP/3 QUIC, External Processors with `backlog <= 100`, Script Handlers).
  - **Full `Server Config` Parity**: General, **Compression & MIME** (Gzip, Brotli, Zstd `1.6.0` `.lzs` with `zstdAutoUpdateStatic` warning, `compressibleTypes` chip selector), Tuning & QUIC, Security & Per-Client Limits, Modules, Raw & Snapshots.
- **Dual-Layer 5D Edge Defense**:
  - Manage global `module litehttpd_htaccess` defaults, per-site `# BEGIN LiteHTTPD 5D Defense` managed `.htaccess` blocks (with 5 presets and lossless preservation of custom options), and live `litehttpd-firewalld` ban/unban/flush operations.
- **Agent-Friendly CLI**:
  - Added `litehttpd-admin proxy add [--profile ...] [--streaming] [--https auto|off] [--dry-run] [--json] <domain> <target>`, `proxy list --json`, `proxy test [--sse|--ws] [--json] <target>`, `sites list --json`, and `doctor --json` (read-only store open, live capability & PQC detection).

### Fixed
- **Reverse-Proxy Empty `docRoot` 403**: Removed `Options -Indexes` from reverse-proxy `.htaccess` templates to fix HTTP `403` responses on empty `docRoot` `/` when `mod_htaccess` runs before `context / { type proxy }`.
- **Canonical `firewalld` Socket Path**: Unified `firewalld_sock` to `/run/litehttpd-firewalld/firewall.sock` across Go config, capability checks, and the systemd unit (`ReadWritePaths`).
- **PQC Capability Detection**: Added `has_pqc` detection in `litehttpd-admin` for OpenLiteSpeed `>= 1.9.6`.
- **SPA Redirect Hardening**: Hardened SPA trailing-slash redirects (`308`) under `secret_path_prefix`.

## [3.0.0] - 2026-12-20

Major architectural release introducing the **zero-copy `dir_plan_t` hot-path engine** (up to **+92.0%** throughput and **-69.2%** P50 latency on 200-line WordPress `.htaccess`), the **scoped OLS & WordPress static auditor** (`litehttpd-audit --ols-config`), and the optional standalone zero-PHP **`litehttpd-admin`** HTTPS/UDS control panel (pure-stdlib Go `1.27.5` + Svelte `5` / Vite `8`).

### Zero-Copy `dir_plan_t` Hot-Path Engine & Short-TTL Stat Cache (C11)
- **Immutable Refcounted `dir_plan_t` Engine**:
  - Replaced per-request dynamic tree rebuilds with immutable refcounted `dir_plan_t` snapshots, a 64-bit recursive `feature_mask` fast-skip bitfield, sidecar precompiled `htre` regex table, `on_uri_map_early` → `on_uri_map` handoff, and a stack-disciplined worker scratch arena.
  - Added a bounded short-TTL stat & negative cache (`HTACCESS_STAT_CACHE_TTL_MS`, default `1000 ms`, clamped `0..5000`; `0` disables caching while preserving the full zero-copy `dir_plan_t` speedup), hardened with `openat(O_PATH|O_NOFOLLOW|O_DIRECTORY)` symlink containment.
  - Added cross-process atomic `policy_epoch` in `/run/litehttpd/metrics.shm` Cacheline 9 (`LHT_METRICS_FEAT_CL9 = 1 << 3`, offset `576`) for instant cluster-wide cache invalidation across OLS workers and `litehttpd-admin`.
- **Null-VHost Listener Guard**: Guarded against OLS `RequestVars::getReqVar(LSI_VAR_DOC_ROOT)` NULL-vhost dereference via `get_req_vhost` when listeners have no catch-all wildcard map.
- **CPU-Pinned Rocky Linux 9 Benchmarks (`v2.14.2` → `v3.0.0`, 2 OLS cores vs 4 `wrk` cores, `wrk -t4 -c64 -d10s`, 3-round median, 0 errors)**:
  - **No `.htaccess`**: `35,594.3 → 67,287.2 RPS` (**`+89.0%`**, P50 `1.040 ms → 0.557 ms`, **`76.9%`** of raw Stock OLS `1.9.6`; **`+65.0%`** at `TTL=0`).
  - **50-line 3-level `.htaccess`**: `16,144.7 → 24,569.2 RPS` (**`+52.2%`**, P50 `2.470 ms → 1.640 ms`; **`+44.9%`** at `TTL=0`).
  - **200-line WordPress 3-level `.htaccess`**: `6,060.7 → 11,636.0 RPS` (**`+92.0%`**, P50 **`-69.2%`**: `11.770 ms → 3.630 ms`, P99 **`-37.4%`**: `48.71 ms → 30.48 ms`; **`+87.4%`** at `TTL=0`).

### Scoped OLS & WordPress Configuration Auditor (`litehttpd-audit --ols-config`, Pure-`std` Rust)
- Added include-aware, path-confined static auditing for `httpd_config.conf`, `vhconf.conf`, `admin_config.conf`, and optional `--server-root <dir>` / repeatable `--wp-root <dir>` flags with Text, JSON, and SARIF 2.1.0 outputs.
- Implemented rules **`LHT-OLS-001`** (`persistConn=1` multi-worker starvation risk), **`LHT-OLS-002`** (extProcessor backlog exceeding OLS `100` clamp limit), **`LHT-OLS-003`** (missing LiteHTTPD module or vhost `.htaccess` override setting), **`LHT-OLS-004`** (legacy PHP WebAdmin `:7080` advisory), **`LHT-OLS-005`** (missing explicit `configFile` / literal include), **`LHT-WP-001`** (`qsCache=1` without `?s=` exclusion), and **`LHT-WP-002`** (`wp-content/uploads/` PHP execution guard status).

### Standalone Zero-PHP Control Panel (`litehttpd-admin`, Go `1.27.5` + Svelte `5` / Vite `8`)
- Shipped as an **independent optional package** — RPM (EL 8/9/10) and DEB (Debian 13 / Ubuntu 26.04) for both `x86_64` and `aarch64`: zero external Go dependencies (`CGO_ENABLED=0` static ELF), embedded `< 67 KB` gzip bilingual (EN/ZH) Dark/Light Svelte 5 UI compiled with `-tags release_webui`.
- **Capabilities**:
  - Real-time SHM CL0–CL9 SSE telemetry dashboard and OLS error log streaming.
  - 5D Edge Defense overview & `litehttpd-firewalld` UDS live ban/unban manager.
  - Confined `.htaccess` workbench integrating `litehttpd-audit`, `litehttpd-explain`, and instant Cacheline 9 `policy_epoch` invalidation.
  - Atomic 6-step OLS configuration editor with snapshots and one-click rollback.
  - Built-in ACME v2 HTTP-01 TLS automation and lightweight Static / WordPress / Reverse-Proxy site wizard.
  - Safe opt-in port takeover CLI (`litehttpd-admin takeover-7080 [--revert]`), one-time setup token (`setup-token`, never URL-transmitted), `reset-setup`, `reset-password`, `status`, and `version`.
- **Security Hardening**: `SO_PEERCRED` UDS authentication, `os.OpenRoot` path confinement, PBKDF2-SHA256 (600,000 iterations), double-submit CSRF protection, systemd hardening (`ProtectSystem=strict`), and `SELinux Enforcing` compatibility with **0 AVC denials**.

### Engineering & Go Quality Detection Gate
- Added 9-stage `scripts/quality-go.sh` (`blocking` / `full`) enforcing the pure-stdlib AST `archcheck` gate, `gofmt -s`, `go vet`, `golangci-lint v2`, `govulncheck`, `CGO_ENABLED=1 go test -race` with `>= 70%` unrounded business statement coverage, and GLIBC 2.28 static release builds across `amd64`/`arm64`.

## [2.14.2] - 2026-12-19

### Changed
- Fix HTTP_AUTH Options -Indexes false 403 on cached directory LSCache HITs by checking g_api->is_req_handler_registered(session) alongside safe local index verification.

## [2.14.1] - 2026-12-19

### Changed
- Fix WordPress/LSCache homepage (/) early cache veto with standard .htaccess hardening (<FilesMatch>, Options -Indexes, BotChallengePreset, uploads/.htaccess), add store-time cache veto for custom/subdir vhost indexFiles in on_http_auth, and align OLS-native CacheKeyModify parsing across C and litehttpd-audit.

## [2.14.0] - 2026-12-19

Engineering modularization, expanded live Apache 2.4 conformance (`76/76`), end-to-end Post-Quantum TLS (`X25519MLKEM768`) verification gates, hot-path regex cache fix (`3.54×` speedup on multi-`<FilesMatch>` WordPress `.htaccess`), cross-review fail-closed hardening, and refreshed CPU-pinned OLS `1.9.6` benchmarks:

### Architecture Modularization & Toolchain Contracts (D1)
- **`firewalld` Rust Modularization & Real `rustc 1.75.0` MSRV CI Gate**:
  - Split `firewalld/src/main.rs` (3,911 lines) into 6 pure-`std` modules (`sys.rs`, `state.rs`, `auth.rs`, `protocol.rs`, `cli.rs`, `main.rs`) with documented `op_lock -> state` lock ordering, in-lock sweep persistence (eliminating flush/sweep snapshot race), bounded graceful shutdown drain (`active_conns`), startup expired-rule `unblock` & transient-error DB preservation, and configurable ban-table capacity cap (`LITEHTTPD_FW_MAX_ENTRIES`, default `100,000`).
  - Added `rust-version = "1.75"` across all 4 crates (`litehttpd-core`, `litehttpd-audit`, `litehttpd-policy`, `litehttpd-firewalld`) and added a blocking `rust-msrv` (`dtolnay/rust-toolchain@1.75.0`) CI job alongside `Cargo.lock` `version = 3` verification (`137/137` Rust tests passing on `rustc 1.75.0`).
- **`src/mod_htaccess.c` C11 Split & Frozen `.so` Dynamic Export Gate**:
  - Split `src/mod_htaccess.c` (8,739 lines) into 4 C11 translation units (`mod_htaccess.c`, `mod_htaccess_esi.c`, `mod_htaccess_helpers.c`, `mod_htaccess_resp.c`) plus hidden-visibility `src/mod_htaccess_internal.h` (`LHT_INTERNAL`), and converted all remaining bare `req_cache_store()` request-phase exits to fail-closed `req_cache_store_or_deny()`.
  - Froze the 399-symbol `.so` dynamic export allowlist (`tests/so_export_allowlist.txt`) and wired `scripts/check-so-exports.sh` into CI (narrowing Rust `_ZN` filtering strictly to `17h<16-hex>E` hashes so unexpected C++ exports are caught; 0 drift, 0 `pcre2_*` leaks).

### Apache 2.4 Conformance Fixes & 76-Case Differential Suite (D2)
- Fixed verified Apache 2.4 edge cases & cross-review security findings with dedicated unit tests (`1,390/1,390` CTest passing on Debug & ASan/LSan/UBSan):
  1. Recursive response-phase execution of `<Files>`, `<FilesMatch>`, `<Limit>`, `<LimitExcept>`, and nested `<If>` inside `<If>`/`<ElseIf>`/`<Else>` (depth cap 16), with fail-closed `500` error propagation on regex/nesting errors.
  2. `Header` (`onsuccess`) scoped to `2xx`/`304` responses while `Header always` emits on redirects (`3xx`) and errors (`4xx`/`5xx`), matching `mod_headers`.
  3. `RedirectMatch` RFC 3986 query-string preservation before `#fragment` via shared helper with `Redirect` (414 fail-closed on overflow), normalized leading `/\evil` & `\\evil` open-redirect defense, and fail-closed HTTP `500` when hitting PCRE2 `HTRE_HIT_LIMIT`/`HTRE_ERROR`.
  4. `AddDefaultCharset` scoped strictly to `text/plain` & `text/html` without existing `charset=`, expanding `On` to `iso-8859-1`, and unified post-container resolution so `<Files>`, `<FilesMatch>`, `<If>`, and child `Off` directives cleanly override outer charsets.
- Upgraded `tests/e2e/compare/conformance.py` (`{CLIENT_IP}` dynamic probe patching, `expected_probe`, strict non-null header presence/value checks, `expected_content_type`, `repeat`/`expected_statuses` validation) and expanded `tests/e2e/compare/suites/v3_conformance.json` from 51 to **76 cases** — **76/76 passing** against live Apache 2.4 (`67/70` exact `shared` + `3` documented intentional divergences + `6/6` `litehttpd_only`, `0` failures).

### Post-Quantum Cryptography (`X25519MLKEM768`) Gates & Docs (P1 / P2)
- Added build-time `X25519MLKEM768` binary symbol verification across all 6 packaging & CI checkpoints (`openlitespeed-litehttpd.spec`, `build-ols-deb.sh`, `build-release-ols-artifacts.sh`, `release.yml`, `Dockerfile.custom-ols`, `check-release-matrix.sh`).
- Upgraded DEB container verification harness to verify live TLS 1.3 `X25519MLKEM768` negotiation AND classical `X25519` fallback on **both** `:7080` (WebAdmin) and `:8443` (frontend `SslContext`), verified in `debian:13` (`OpenSSL 3.5.10`) and `ubuntu:26.04` (`OpenSSL 3.5.5`).
- Added EN/ZH Post-Quantum TLS 1.3 & HTTP/3 documentation (`ols/ssl.md`, `ols/security-overview.md`) with honest classical-certificate boundaries, one-liner verification commands, and measured handshake overhead.

### Hot-Path Regex Cache Fix & OLS `1.9.6` Benchmark Refresh (D3)
- Expanded per-worker PCRE2 caches (`FM_REGEX_CACHE_SLOTS` `4 → 64` in `src/htaccess_exec_files_match.c`, `HTRE_CACHE_SLOTS` `16 → 64` in `src/htaccess_regex.c`), eliminating 0%-hit JIT thrashing on WordPress `.htaccess` files with `>= 5` `<FilesMatch>` blocks (**3.54×** throughput improvement on 200-line WP `.htaccess`).
- Completed CPU-pinned (`4C server / 4C client`, `wrk 5 × 20s` median, 0 errors) OLS `1.9.6` benchmarks across Apache 2.4 (`mpm_event`), Stock OLS `1.9.6`, and LiteHTTPD-Full `v2.14.0` (including Static Zstd `1.6.0`, 5D Defense, and OpenSSL `3.5.10` TLS 1.3 PQC vs classical handshakes) and replaced contradictory `v2.0.3` benchmark docs.

### Release Hygiene & Anti-Leak Hardening
- Hardened `public-repo/sync.sh` and `scripts/check-public-release-sync.sh` to strip private bench/E2E scripts and run content-level anti-leak scanning via private blocklist; wired strict sync verification into `.github/workflows/release.yml`.
- Upgraded `scripts/bump-release-version.sh` and `scripts/check-release-metadata.sh` (`ols_version`, monotonic `Release:` EVR `1.9.6-2.litehttpd`, all 4 `Cargo.toml` versions, `Cargo.lock version = 3`, `directive_count >= 132`), and hardened `scripts/bench.sh`.

## [2.13.0] - 2026-12-18

Full upstream runtime and static-dependency security refresh on **OpenLiteSpeed `1.9.6`**:

### Upgraded Upstream Stack (LiteHTTPD-Full)
- **OpenLiteSpeed `1.9.5 → 1.9.6`** (with bundled **`lsquic v4.12.1`**, fixing `GHSA-q722-vjxp-8wwg`, `GHSA-hgqg-pxfp-29g6`, `GHSA-453c-qxm5-97cv`):
  - Dedicated unprivileged worker account (`workerUser lswrkr`), opt-in mount-namespace worker sandbox (`workerVault` + `conf/worker_vault.conf`), Open Directory Cache (`ls_odc`), CGI root-execution allowlist (`admin/cgid/conf/root_exec_allow.conf`), ACME P-384 / non-wildcard DNS-01 fixes, `RewriteFile` depth/vhRoot confinement, and `lsiapilib.cpp` X509 client-cert leak fix.
  - Rebased all 3 patches (`patches/0001–0003`) to **zero fuzz, zero offset** against `v1.9.6`; `0002-lsiapi-rewrite.patch` now passes `depth=1000, inVhRoot=1` to `RewriteEngine::parseRules()` to unconditionally block `RewriteFile` before `ConfigCtx` or filesystem access.
- **ModSecurity v3 (`libmodsecurity`) `3.0.17 → 3.0.18`** (plus submodule `libinjection` → `v4.0.3`):
  - Incorporates **18 upstream security advisories** (including `GHSA-36c5-qm92-2fc5`, `GHSA-chwp-3pfw-qxhq`, `GHSA-7hxp-rxw5-4wmh`, `GHSA-67wx-88wj-22fj`, `GHSA-qf32-9h56-9jp3`, `GHSA-q794-hcfq-9599`, `GHSA-2h3m-xwfc-8qw3`, `GHSA-367x-ppw2-2mrv`, `GHSA-xf4x-wc54-3v5x`, `GHSA-j87m-vm3f-93p4`).
  - **Upgrade Notice (Breaking Defaults)**: Unset `SecRequestBodyLimit` now defaults to `134217728` (128 MiB), unset `SecResponseBodyLimit` defaults to `524288` (512 KiB; `0` = unlimited), default limit action is `Reject`, Phase 2/4 rules now run even when request/response body access is `Off`, and multipart parsing halts on the first invalid part header (`REQBODY_ERROR`).
- **Static Core Dependencies**:
  - **zstd `1.5.7 → 1.6.0`**: fixes `CVE-2026-124851` (uninitialized memory exposure on malformed streaming decompression) plus 8 OOB/UAF/MT fixes.
  - **PCRE2 `10.45 → 10.50`**: fixes 5+ security advisories (`GHSA-xp6h-2mfg-88g9`, etc.) and suppresses static PCRE2 symbol re-export from `litehttpd_htaccess.so` (verified via `nm -D` gate).
  - **zlib `e3dc0a85 → v1.4`**: fixes `CVE-2026-85091` (non-blocking `gzwrite()` buffer overflow) and `TOB-ZLIB-009`.
  - **libxml2 `2.15.3 → 2.15.4`**: fixes `CVE-2026-86138`, `CVE-2026-86139`, `CVE-2026-86140`, `xmlregexp` OOB read, and `xmlIO`/`XPointer` overflow checks (statically linked into `admin_php` + `mod_security.so`).
  - **`litespeedtech/third-party` `2f45015407 → 0ef87715ec`**: updates `libexpat` (`2.11.0`), `libmaxminddb` (`1.14.1`), `ip2loc` (`8.7.0`), and `udns` GCC compatibility (`BoringSSL` intentionally stays pinned at `8b43ff0f` to match `bssl_lstls.patch` and `lsquic v4.12.1`).

### Security & Packaging Hardening
- **OLS `1.9.6` `workerUser lswrkr` & Unified Least-Privilege Matrix**:
  - Provisioned `lswrkr` account idempotently in RPM `%pre`, DEB `preinst`, and `packaging/tarball/install-full.sh`.
  - Fixed `packaging/tarball/install-full.sh` recursive `chown -R lsadm:lsadm` privilege escalation risk; aligned RPM `%post`, DEB `postinst`, and tarball installer with OLS `1.9.6` `fixServerDirs()` (`bin/`/`modules/`/`admin/fcgi-bin/`/`root_exec_allow.conf` stay `root:root`, `tmp`/`autoupdate` owned by `WRK_USER:WS_GROUP`, `tmp/ocspcache` `0700`, `cachedata` `WS_USER:WS_GROUP`).
  - Neutralized build-host `create_lswrkr` side effects during `%install` for hermetic RPM builds and protected `conf/worker_vault.conf` + `admin/cgid/conf/root_exec_allow.conf` via `%config(noreplace)` and DEB `conffiles`.
- **Safe `workerVault` Public Trust Root Rules & Automatic Stamp Touch**:
  - Pre-seeded per-file `copy-try` entries ONLY for `/etc/litehttpd/verified-bots.conf` and `/etc/litehttpd/policy-pubkeys.txt` in `worker_vault.conf` (never copying the `/etc/litehttpd` directory, preventing any `*.key` private signing keys from entering worker vaults).
  - Updated `litehttpd-update-verified-bots` (`tools/update-verified-bots.sh`) to automatically touch `${LSWS_HOME}/conf/worker_vault.conf.stamp` when `workerVault 1` is detected.
- **Blocking CI 0-Fuzz Patch Gate**:
  - Reordered `.github/workflows/release.yml` to run `OLS_SOURCE_DIR=/tmp/ols-src bash tests/check_patches.sh` after cloning `v1.9.6`, upgraded RPM `%prep` to `--fuzz=0` with offset/fuzz rejection, and expanded stale-pin guards across spec, source-cache, and Debian scripts.

## [2.12.2] - 2026-12-05

Unified multi-version RPM + APT package distribution platform and native dual-arch (`x86_64` + `aarch64`) release on OpenLiteSpeed `1.9.5`:

### Added
- **Unified RPM + APT Repository (`https://rpms.litehttpd.com/`)**:
  - Single setup command `curl -fsSL https://rpms.litehttpd.com/setup.sh | sudo bash` now supports EL 8/9/10 (`x86_64` & `aarch64`) via `/etc/yum.repos.d/litehttpd.repo` (`repo_gpgcheck=1`) and Debian 13 (`trixie`) / Ubuntu 26.04 LTS (`resolute`) (`amd64` & `arm64`) via DEB822 `/etc/apt/sources.list.d/litehttpd.sources` + pre-dearmored `/usr/share/keyrings/litehttpd-archive-keyring.gpg` (zero client `gnupg` dependency).
  - Append-only historical package pools for both RPM (`el{8,9,10}/{x86_64,aarch64}`) and APT (`apt/pool/main/{trixie,resolute}` indexed via `dpkg-scanpackages --multiversion`), signed with `--digest-algo SHA256` (`repomd.xml.asc`, `InRelease`, `Release.gpg`, and `SHA256SUMS.asc`).
- **Native Dual-Arch (`x86_64` + `aarch64`) Release Matrix (Zero QEMU)**:
  - Expanded `build-module` (8 `.so`), `build-rpm-module` (6 standalone RPMs across EL 8/9/10), `build-rpm-ols` (6 full OLS RPMs + 6 dual-arch `.tgz` tarballs) across native `ubuntu-22.04` and `ubuntu-24.04-arm` runners.
  - `build-deb-ols-arm64` now reuses the native `aarch64` EL8 tarball from `build-rpm-ols` instead of compiling OLS a second time.

### Security & Hardening
- **Two-Phase Zero-404 Atomic R2 Publishing**: Uploads package payloads before metadata (`hashed repodata` → `repomd.xml.asc` → `repomd.xml`; `Packages*` → `Release.gpg` / `Release` → `InRelease`) without `--delete` on hashed metadata, and computes `SHA256SUMS` + `SHA256SUMS.asc` against the exact signed repository files.
- **Release Gate Hardening**: Added ELF `e_machine` cross-checks on `.so` and `.tgz` artifacts, fail-closed `preflight` checks on the private release repository, `REPO_URL` allowlist validation, and interactive-safe `apt-get update` (`Dir::Etc::sourcelist=/dev/null`).

## [2.12.1] - 2026-12-05

Maintenance and packaging release on OpenLiteSpeed `1.9.5`:

### Fixed
- **`Options -Indexes` vs. Stock OLS 1.7/1.8 Autoindex (`src/mod_htaccess.c`)**:
  - Blocked OLS 1.7/1.8 `HSPS_FILE_MAP` internal redirects to `/_autoindex/default.php`
    (`LS_AI_PATH`) and custom `autoIndexURI` aliases outside `doc_root` in both
    `on_http_auth()` and `on_uri_map()` re-entry when `Options -Indexes` is active on a
    directory containing non-index files, while preserving legitimate custom vhost
    `indexFiles` resolution.
- **Ubuntu 26.04 LTS (`resolute`) & Debian 13 (`trixie`) Compatibility**:
  - Statically linked `libxml2` and `libz` into locally built WebAdmin `admin_php`
    (zero `libxml2.so.2` runtime dependency on Ubuntu 26.04 `libxml2-16` hosts, enforced
    by `readelf -d` and live XML/Zlib smoke gates).
- **Conformance Scoreboard**:
  - Updated `COMPATIBILITY_SCOREBOARD.md` internal `DIR_*` count to `132`.

## [2.12.0] - 2026-11-30

Cryptographic RFC 9421 Web Bot Auth + official crawler CIDR verification,
right-to-left multi-hop trusted proxy peeling (`LITEHTTPD_TRUSTED_PROXIES`),
isolated SHM nonce replay cache (`LHTvb4`), programmable `BOT_SCORE` (`0..100`)
with 7 write-protected security environment variables, `AIPolicyVerify`
anti-spoofing enforcement (125 → 130 `DIR_*` directive types, zero consistency
gaps, pure-`std` Rust `litehttpd-core` ABI v5), SHM Metrics Cacheline 8
(`LHT_METRICS_FEAT_CL8`), and hardened supply-chain feed sync
(`litehttpd-update-verified-bots`).

### Added — Pure-`std` Rust RFC 9421 Web Bot Auth, Trusted CIDR Bundle & `BOT_SCORE` (ABI v5)
- **RFC 8941 / RFC 9421 Ed25519 Verifier & Signer (`rust/litehttpd-core/src/webbotauth.rs`, `b64.rs`, `include/litehttpd_rs.h`)**:
  - 100% pure-`std` Rust RFC 8941 Structured Field parser (`Signature-Input`
    Inner List dictionary + `Signature` Byte Sequence dictionary, 8 KiB / 32-key
    cap, duplicate-key/duplicate-param fail-closed rejection, strict component
    parameter allowlist accepting `;key="<member>"` and rejecting `;sf`/`;bs`/`;req`/`;tr`)
    paired with non-malleable RFC 8032 PureEd25519 verification (`tag="web-bot-auth"`).
  - Enforces `GET`/`HEAD`-only crawler safety, raw `@method` case preservation,
    exact `lsi_session_get_org_uri` raw URI / `/p` vs `/p?` empty-query binding,
    duplicate-`Host` header smuggling rejection, RFC 9421 multi-header `, `
    joining, mandatory `Signature-Agent` binding (both bare SF-String and
    dictionary `;key="<label>"` forms), and dual signature policy (`VerifiedBotSigPolicy strict|compat`, default `strict`).
- **Per-Bot Merged CIDR Index & Six-State Verification Machine**:
  - Compiles `/etc/litehttpd/verified-bots.conf` (`O_NOFOLLOW` root-owned `0644`
    verification, nanosecond hot-reload, zero LKG tolerance for corrupted root
    trust anchors) into per-bot merged IPv4 `(u32, u32)` and IPv6 `(u128, u128)`
    intervals and specificity-sorted UA claim rules.
  - Enforces a strict 6-state machine where `LHT_VB_RES_SIG_INVALID` and
    `LHT_VB_RES_SIG_REPLAYED` **never** fall back to IP/CIDR verification even
    when the client IP belongs to an official crawler CIDR.
- **Right-to-Left Multi-Hop `X-Forwarded-For` Peeling (`LITEHTTPD_TRUSTED_PROXIES`)**:
  - Administrator-only `LITEHTTPD_TRUSTED_PROXIES` env boundary (never writable
    from `.htaccess`); peels trusted right-hand proxy hops right-to-left across
    multiple `X-Forwarded-For` headers and fails closed (`HTTP 500`) on
    malformed hops or invalid proxy CIDRs.
- **Isolated 6th SHM Table `LHTvb4` (`src/htaccess_shm.c`)**:
  - Mounts `LHTvb4` (`v:` prefix, 2,048 4-way slots) inside the existing 4 MiB
    `LHTbf4` SHM pool (`BF_RECORD_MAGIC` unchanged) for 100% lossless rolling
    upgrades; inserts replay keys **only after** full Ed25519 + URI + UA
    verification succeeds, preventing unauthenticated slot-exhaustion DoS.
- **Programmable `BOT_SCORE` (`0..100`) & 7 Write-Protected Env Vars (`src/htaccess_exec_verified_bot.c`, `src/htaccess_exec_env.c`, `src/htaccess_exec_header.c`)**:
  - Exports `VERIFIED_BOT`, `VERIFIED_BOT_METHOD`, `VERIFIED_BOT_ASSURANCE`,
    `VERIFIED_BOT_CATEGORY`, `VERIFIED_BOT_SPOOFED`, `BOT_SCORE`, and
    `BOT_SCORE_REASONS` at stage `(00)` of `on_uri_map`; blocks `SetEnv`,
    `SetEnvIf`, `BrowserMatch`, and `RewriteRule [E=...]` from overwriting
    `VERIFIED_BOT*` / `BOT_SCORE*` / `AI_BOT_*` / `AI_POLICY_ACTION`, and blocks
    `RequestHeader` from mutating `Signature` / `Signature-Input` / `Signature-Agent`.
  - `bc_peek_reputation_and_clearance()` feeds docroot-scoped SHM `http_fails`,
    `challenge_fails`, and `lhttpd_bot` PoW clearance cookies into `BOT_SCORE`
    while denying clearance discounts whenever `blocked_until > now`.

### Added — 5 New Directives (125 → 130), `AIPolicyVerify`, Tooling & Cacheline 8
- **5 Append-Only Directives (`125..129`, `ALLOW_OVERRIDE_LIMIT`)**:
  - `VerifiedBot On|Off`, `VerifiedBotNonceReplay On|Off`,
    `VerifiedBotMaxWindow <1..3600>`, `VerifiedBotSigPolicy strict|compat`, and
    `AIPolicyVerify Off|spoof-deny|spoof-challenge|require-verified`.
- **`AIPolicyVerify` & Anti-Cache-Poisoning (`src/htaccess_exec_aipolicy.c`, `src/mod_htaccess.c`)**:
  - Deterministic 5-step pipeline: `AIPolicyExempt` never exempts
    `VERIFIED_BOT_SPOOFED == 1`; `AIPolicy Off` resets inherited
    `AIPolicyVerify`; missing/empty `verified-bots.conf` fails closed (`HTTP 500`)
    when `AIPolicyVerify != Off`; active `VerifiedBot` / `AIPolicyVerify` forces
    `X-LiteSpeed-Cache-Control: no-cache` (even after `CacheEnable public`) and
    merges `Vary: User-Agent, Signature, Signature-Input`.
- **CLI Tooling, SHM Metrics Cacheline 8, Supply-Chain Sync & Fuzzing**:
  - Extended `litehttpd-policy` (`bot-keygen`, `bot-sign`, `bot-verify-bundle`),
    `litehttpd-explain` (`--bot-bundle`, `--bot-now`, `--trusted-proxies`,
    `--sim-http-fails`, `--sim-challenge-fails`, `--sim-pow-cleared`,
    `--expect-verified-bot`, `--expect-bot-score-min/max`), `litehttpd-audit`
    (130 directives + `LHT-BOT-001`), and `litehttpd-update-verified-bots`
    (`tools/update-verified-bots.sh`, packaged in both RPM specs, `Release: 9.litehttpd`).
  - Extended SHM Metrics v1 with rolling-upgrade safe **Cacheline 8**
    (`LHT_METRICS_FEAT_CL8`, 6 counters: `verified_bot_rfc9421_total`,
    `verified_bot_cidr_total`, `verified_bot_spoofed_total`,
    `verified_bot_sig_failed_total`, `verified_bot_replay_blocked_total`,
    `bot_score_high_total`) and added 9th Clang libFuzzer target `fuzz_webbotauth`
    + live container `E2E-15`.

## [2.11.0] - 2026-11-30

Ed25519 `.htaccess` policy integrity & read-only manifest governance (pure-`std`
Rust SHA-512 + RFC 8032 PureEd25519, zero OpenSSL/BoringSSL compile or runtime
dependency, ABI v4), atomic Last-Known-Good (LKG) hot-reload with anti-DoS
bad-snapshot caching, per-directory two-phase `AIPolicy` declaration + runtime
enforcement (120 → 125 `DIR_*` directive types, zero consistency gaps), and SHM
Metrics Cacheline 7 (`LHT_METRICS_FEAT_CL7`).

### Added — Pure-`std` Rust Ed25519 Policy Integrity & Atomic LKG Hot-Reload
- **Pure-`std` Rust SHA-512 + RFC 8032 PureEd25519 (`rust/litehttpd-core`, ABI v4)**:
  - Implemented FIPS 180-4 SHA-512 (`sha512.rs`) and non-malleable RFC 8032
    PureEd25519 (`ed25519.rs`) in 100% pure `std` Rust (MSRV 1.75.0, zero
    external crates, zero OpenSSL/BoringSSL dependency), rejecting `S >= L`,
    non-canonical `y >= p` / negative zero, and all 8 torsion/small-order &
    mixed-order points; verified against RFC 8032 §7.1, Wycheproof boundary
    vectors, and 1,000-iteration differential cross-tests against OpenSSL 3.5.5.
- **`LHTSIG-V1` Domain/Scope/Version-Bound Policy Signatures (`policysig.rs`, `src/htaccess_policy_integrity.c`)**:
  - Binds `(domain, canonical scope, monotonic version, kid, expires, sha256)`
    so a valid `.htaccess` + `.htaccess.sig` pair cannot be copied across
    directories or tenants to weaken stricter rules.
  - Process/vhost-level trusted configuration (`LITEHTTPD_POLICY_SIGNING=off|verify|enforce-root`,
    `LITEHTTPD_ON_POLICY_ERROR=fail-closed|last-known-good`,
    `LITEHTTPD_POLICY_PUBKEY_FILE`, `LITEHTTPD_POLICY_MANIFEST_FILE`,
    `LITEHTTPD_POLICY_DOMAIN`, `LITEHTTPD_POLICY_STRICT_UNKNOWN`,
    `LITEHTTPD_POLICY_CLOCK_SKEW_SEC`) — never controllable from `.htaccess`.
  - Optional read-only `LITEHTTPD_POLICY_MANIFEST_FILE` enforces `required=1`
    and monotonic `min_version` across worker cold starts and cache evictions,
    preventing both double-deletion (`.htaccess` + `.htaccess.sig`) and
    signature rollback attacks.
- **Structured Parser Diagnostics & Nanosecond LKG Cache (`htaccess_parse_ex`, `htaccess_cache.c`, `htaccess_dirwalker.c`)**:
  - `htaccess_parse_ex()` distinguishes syntax hard errors, unknown directives,
    and OOM (`HTACCESS_PARSE_OK | HTACCESS_PARSE_ERR_SYNTAX | HTACCESS_PARSE_ERR_OOM`)
    while preserving 100% backward compatibility in `htaccess_parse()`.
  - Dual-backend (`ls_hash` + `djb2`) nanosecond `(dev, ino, size, mtim, ctim)`
    file-meta cache with per-request expiration/pubkey-fingerprint/manifest
    `min_version` re-validation, atomic Last-Known-Good fallback on post-boot
    tamper/parse errors, verified 0-byte empty `.htaccess` caching, and
    60s-cooldown bad-snapshot negative cache against tamper/re-verify CPU DoS.
- **Standalone CLI `litehttpd-policy` (`rust/litehttpd-policy`)**:
  - Pure-`std` Rust CLI providing `keygen` (`O_CREAT|O_EXCL|O_NOFOLLOW` `0600`
    atomic key creation), `sign`, `verify`, `manifest-gen`, and `inspect`;
    packaged in both `litehttpd.spec` and `openlitespeed-litehttpd.spec`
    (`Release: 8.litehttpd`).

### Added — Per-Directory Two-Phase `AIPolicy` (120 → 125 Directives)
- **5 Append-Only Directives (`120..124`)**:
  - `AIPolicy` (`Off` or `<search|ai-train|ai-input>=<allow|deny|payment|challenge>`),
    `AIPolicySignal On|Off`, `AIPolicyLicense <url>|Off|None`,
    `AIPolicyExempt <regex>`, and `AIPolicyBot <none|search|ai-train|ai-input> <ua-token>`
    (directory top-level / `<IfModule>` only; rejected inside runtime containers).
- **Two-Phase Execution, BotChallenge Isolation & Cache Safety (`src/htaccess_exec_aipolicy.c`, `src/htaccess_exec_botchallenge.c`, `src/mod_htaccess.c`)**:
  - **Stage 1 (`exec_ai_policy_classify`)**: O(N) specificity-ordered pure-`std`
    Rust UA classifier (`Applebot-Extended` / `Google-Extended` before
    `Applebot` / `Googlebot`) runs before `<If>` and `Require expr`, exporting
    `AI_BOT_CATEGORY`, `AI_BOT_NAME`, and `AI_POLICY_ACTION`.
  - **Stage 2 (`exec_ai_policy_enforce`)**: enforces `allow`, `deny` (`403` JSON),
    `payment` (`402 Payment Required` + RFC 8288 RSL `Link: <url>; rel="license"; type="application/rsl+xml"` + RFC 8259 JSON),
    and `challenge` (isolated 3-state `BotChallenge` handoff: auto-arms builtin
    PoW when `BotChallenge` is unset, fails closed `403` when explicit
    `BotChallenge Off`, and bypasses `BotChallengeIf` / `BotChallengeExempt` /
    `BotChallengeRobotList` so generic allowlists cannot neutralize `AIPolicy`).
  - **Response & Cache Hardening**: tri-state `Content-Signal` (never fabricates
    `yes` for unset categories), lossless deduplicated `Link` append preserving
    upstream `rel="preload"`, automatic `Vary: User-Agent` merge + `Cache-Control: private, no-store` / `X-LiteSpeed-Cache-Control: no-cache`, and `ErrorDocument 402/403` immunity (`rctx->ai_self_responded`).
- **Observability, Simulator, Auditor & Fuzzing**:
  - Extended SHM Metrics v1 with rolling-upgrade safe **Cacheline 7**
    (`LHT_METRICS_FEAT_CL7`, 8 counters: `policy_sig_verified_total`,
    `policy_sig_failed_total`, `policy_parse_errors_total`, `policy_lkg_fallback_total`,
    `ai_policy_allowed_total`, `ai_policy_denied_total`,
    `ai_policy_payment_total`, `ai_policy_challenged_total`) in C and
    `litehttpd-firewalld metrics`.
  - Upgraded `litehttpd-explain` (`--ua`, `--policy-signing`, `--policy-domain`,
    `--policy-pubkey`, `--policy-manifest`, `--on-policy-error`, `walked[].sig_*`),
    `litehttpd-audit` (125-directive table + `LHT-AI-001`), and Clang libFuzzer
    (8 targets, adding `fuzz_policysig` and `fuzz_aipolicy`).

## [2.10.0] - 2026-11-30

Apache 2.4 conformance closure (116 → 120 `DIR_*` directive types, zero
consistency gaps), real Apache 2.4 vs real OpenLiteSpeed differential
conformance engine with deterministic `COMPATIBILITY_SCOREBOARD.md` enforced
as a blocking CI gate, and the standalone C11 offline `.htaccess` policy
simulator & CI assertion CLI `litehttpd-explain` sharing the exact
`litehttpd_core_objs` object library with `litehttpd_htaccess.so`.

### Added — Apache 2.4 Conformance Closure (116 → 120 Directives)
- **`Require expr` & `Require not expr` (`DIR_REQUIRE_EXPR`, `DIR_REQUIRE_INVALID`)**:
  - Evaluates Apache 2.4 `ap_expr` boolean conditions inside `Require` via the
    statically linked pure-`std` Rust `litehttpd-core` expression parser.
  - Preserves Apache 2.4 3-state authorization semantics (`GRANTED` / `DENIED` /
    `NEUTRAL`) across `<RequireAll>`, `<RequireAny>`, and `<RequireNone>`,
    failing closed (HTTP `403` on standalone negated `Require not`, HTTP `500`
    on malformed/unparseable `Require expr` expressions).
- **`<RequireNone>` Container (`DIR_REQUIRE_NONE_OPEN`)**:
  - Implements Apache 2.4 `<RequireNone>` negation semantics: any matching child
    yields `AUTHZ_DENIED`, while non-matching children (including anonymous
    `DENIED_NO_USER` folded to `AUTHZ_NEUTRAL`) do not spuriously trigger HTTP
    `401` challenges inside `<RequireAll>`.
- **`AuthGroupFile` + `Require group` (`DIR_AUTH_GROUP_FILE`) & Generalized Auth File Confinement**:
  - Adds Apache 2.4 `AuthGroupFile` parsing (32-slot `(dev, ino, mtim, ctim, size)`
    LRU cache, 256 KiB file cap, `\` line continuations, multiple group names per
    `Require group g1 g2`) with verified `REMOTE_USER` propagation and early `401`
    challenge before touching disk when unauthenticated.
  - Generalizes `open_confined_auth_file()` (`src/htaccess_exec_auth.c`) across
    both `AuthUserFile` and `AuthGroupFile`: confines paths strictly to
    `doc_root`, validated `HTACCESS_VHROOT` (ancestor of `doc_root`, never `/`),
    and opt-in fail-closed `LITEHTTPD_AUTH_ALLOWED_DIRS`, using component-by-component
    `openat(O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` descent plus `/proc/self/fd`
    post-open re-verification.
- **`RedirectPermanent` / `RedirectTemp` & Query-String Preservation**:
  - Adds native parsing, printing, and `litehttpd-confconv` conversion for
    `RedirectPermanent` (301) and `RedirectTemp` (302) while preserving directive
    names for accurate `AllowOverrideList` matching.
  - Preserves incoming query strings on `Redirect` / `RedirectPermanent` /
    `RedirectTemp` when the target URL has no query component (matching Apache
    `mod_alias` behavior, including `#fragment` insertion and CR/LF rejection).
- **`AllowOverride` ∪ `AllowOverrideList` Server Governance**:
  - Implements per-directive `AllowOverrideList` (max 64 tokens, union with
    `AllowOverride`, fail-closed `*err_out = 1` on malformed/oversized lists)
    across `htaccess_dirwalker.c` and `tools/apacheconf_parser.c` /
    `tools/ols_config_writer.c` (`[E=HTACCESS_ALLOW_OVERRIDE_LIST:...]`).
  - Anti-fail-open container guards replace stripped `<RequireAll>` /
    `<RequireNone>` or emptied `<RequireAny>` with `DIR_REQUIRE_ALL_DENIED`,
    and block `RewriteRule` whenever an attached `RewriteCond` is disallowed.

### Added — Standalone Offline Policy Simulator (`litehttpd-explain`)
- **Shared CMake Object Library (`litehttpd_core_objs`)**:
  - Split `CMakeLists.txt` into 32 pure policy/parser/dirwalk/executor C files
    (`litehttpd_core_objs`) shared between `litehttpd_htaccess.so` and
    `litehttpd-explain`, plus 13 OLS-only runtime/SHM/UDS/ESI-fetch files,
    guaranteeing zero parser or executor drift between offline simulation and
    live OpenLiteSpeed execution.
- **`litehttpd-explain` CLI (`include/htaccess_explain.h`, `src/htaccess_explain_session.c`, `tools/litehttpd-explain.c`)**:
  - Pure-C11 in-memory LSI session simulator (zero OLS daemon, zero SHM, zero
    network/UDS) with 10-stage trace (`dirwalk`, `options`, `env`, `conditionals`,
    `scopes`, `authz`, `redirect`, `rewrite`, `defense` [simulated], `response`).
  - Supports `--format text|json`, `--allow-override`, `--allow-override-list`,
    `--vhroot`, `--auth-allowed-dirs`, `--auth-env` / `--auth-file` with strict
    credential redaction (`Basic <redacted>`), default uid-0 refusal (`--allow-root`
    opt-in), and CI assertion gates (`--expect-status`, `--expect-header`,
    `--expect-location`, `--expect-uri`, `--allow-simulated`, exit codes `0`/`1`/`3`).
  - Integrated `litehttpd-audit explain ...` passthrough (`rust/litehttpd-audit`)
    and packaged `litehttpd-explain` in both `litehttpd.spec` and
    `openlitespeed-litehttpd.spec` (`Release: 7.litehttpd`).

### Added — Real Apache 2.4 Differential Conformance Engine & Scoreboard
- **Differential Harness (`tests/e2e/compare/conformance.py`, `suites/v3_conformance.json`)**:
  - Pure-stdlib Python 3 side-by-side harness running **51 test cases** (**47 `shared`**
    across 9 Apache 2.4 directive families L1/L2/L3 + **4 `litehttpd_only`** native
    edge extensions) against live **Apache httpd 2.4** and live **OpenLiteSpeed +
    `litehttpd_htaccess.so`** with response normalization, explicit verification of
    all 3 documented intentional divergences (`AUTH-08`, `AUTH-13`, `HDR-05`), and
    byte-deterministic `COMPATIBILITY_SCOREBOARD.md` generation (**44/47 exact match,
    3 verified intentional divergences, 0 failures; 4/4 `litehttpd_only` passing**).
- **Blocking CI & Container E2E Gates**:
  - Upgraded `.github/workflows/ci.yml` `apache-comparison` job into a blocking
    dual-engine differential gate that verifies `COMPATIBILITY_SCOREBOARD.md`
    sync on every commit, and updated `.su` stack-usage reporting to cover
    `litehttpd_core_objs`, `litehttpd_htaccess`, and `litehttpd-explain`.
  - Added `E2E-13` to `.github/workflows/e2e-ols-container.yml` validating all
    v2.10.0 directives live on OLS plus `litehttpd-explain` root refusal, JSON
    assertions, auth redaction, and `litehttpd-audit explain` passthrough.

### Fixed
- **OLS Custom Response-Header Duplication (`src/lsiapi_shim.c`, `src/htaccess_exec_header.c`)**:
  - Caught by live Apache 2.4 differential testing (`HDR-02`): OpenLiteSpeed's
    `set_resp_header(..., LSI_HEADEROP_SET)` appends a duplicate header line for
    custom (`LSI_RSPHDR_UNKNOWN`) or backend-emitted headers instead of replacing
    them. `lsi_session_set_resp_header()` now removes existing matching headers
    before `LSI_HEADEROP_SET`, fixing `Header set`, `Header edit`, and `Header edit*`
    on real OLS.
- **`Header always` Child Override Shadowing (`src/htaccess_dirwalker.c`)**:
  - Added `DIR_HEADER_ALWAYS_SET/UNSET/APPEND/MERGE/ADD` case-insensitive matching
    to `directives_match_for_override()` so child `.htaccess` `Header always`
    directives accurately shadow parent directives in dirwalk and `litehttpd-explain`.
- **`litehttpd-audit` 120-Enum Completeness (`rust/litehttpd-audit/src/main.rs`)**:
  - Updated enum contract test to 120 `DIR_*` directives, added real `ap_expr`
    validation for `Require [not] expr`, recognized `<RequireNone>` and
    `AuthGroupFile`/`Require group`, and aligned `LHT-SEC-001` with `HTACCESS_VHROOT`
    / `LITEHTTPD_AUTH_ALLOWED_DIRS`.

## [2.9.0] - 2026-11-30

Admin-only IPv4/IPv6 CIDR banning in `litehttpd-firewalld` with 3-state
`nftables` interval sets and non-overlap guards, cross-language Clang libFuzzer
repair + blocking CI `fuzz-smoke` gate, Apache 2.4 `[QSD]` & atomic chained
rewrite semantics + `< 2.5 KB` stack remediation + zero GCC Release warnings,
and C-parser/executor-aligned deep static analysis in `litehttpd-audit`.

### Added — Firewalld CIDR Ops, Cross-Language Fuzzing & Audit Deep Checks
- **`litehttpd-firewalld` IPv4/IPv6 CIDR Banning & Guardrails (`firewalld/src/cidr.rs`,
  `backend.rs`, `main.rs`, `persist.rs`, `metrics.rs`)**:
  - Added pure-`std` CIDR module supporting canonical IPv4/IPv6 host & CIDR
    targets (`ban <ip|cidr> [ttl] [--source <src>]`, `unban <ip|cidr>`,
    `status [--source <src>] [--json]`).
  - Strictly rejects non-canonical CIDR host bits (e.g., `203.0.113.55/24`) with
    an actionable canonical network hint (`use 203.0.113.0/24`), rejects private/
    reserved/loopback/link-local/multicast/broadcast/documentation-protected
    ranges overlapping protected targets, and enforces default minimum prefixes
    (`/16` IPv4 via `LITEHTTPD_FW_MIN_CIDR_V4` in `8..=32`; `/32` IPv6 via
    `LITEHTTPD_FW_MIN_CIDR_V6` in `16..=128`). Invalid `LITEHTTPD_FW_PROTECTED_IPS`
    or `LITEHTTPD_FW_MIN_CIDR_*` fail closed at daemon startup.
  - Enforces `SO_PEERCRED` admin-only gate (`cred.uid == 0 || cred.uid == daemon_euid`)
    for CIDR bans before policy, backend, or state mutations — OLS workers remain
    confined to single-IP escalation only.
  - Unified non-overlap invariant across all active single-IP and CIDR targets
    with deterministic persistence restore ordering (`manual` → shorter prefix →
    lex key → permanent → longer TTL).
  - Decoupled 3-state `nftables` CIDR backend (`Uninit` / `Ready` / `Unsupported`)
    using `blocked4_cidr` / `blocked6_cidr` (`flags interval, timeout;`, without
    `auto-merge`), exact token-based chain rule matching, strict `nft_add_element_strict`
    / `nft_delete_element`, `EOPNOTSUPP` negative caching with `iptables`/`ip6tables`
    CIDR fallback, and `litehttpd_firewalld_active_cidr_bans` metric (omitted /
    JSON `null` when querying legacy pre-v2.9 daemons).
- **Cross-Language Clang libFuzzer Repair & Blocking CI `fuzz-smoke` (`CMakeLists.txt`,
  `tests/fuzz/`, `.github/workflows/ci.yml`)**:
  - Wired `BUILD_FUZZING=ON` into root `CMakeLists.txt`, fixed `tests/fuzz/CMakeLists.txt`
    linkage (full C/C++ core + PCRE2 + Rust `litehttpd_core` + `libcrypt`,
    `-fsanitize=fuzzer-no-link,address,undefined`, `-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`,
    isolated per-target build work directories keeping git seeds clean).
  - Expanded libFuzzer coverage to 6 targets (`fuzz_parser`, `fuzz_cidr`,
    `fuzz_redirect`, `fuzz_rewrite_native`, `fuzz_header`, `fuzz_rust_ffi`
    covering all 8 Rust FFI surfaces with `LHT_RS_ERR_PANIC` trap) plus per-target
    seed corpora.
  - Added blocking `fuzz-smoke` job (`timeout-minutes: 20`) to `.github/workflows/ci.yml`
    enforcing non-zero edge coverage (`DONE cov:`) on every C/C++/FFI target and
    `LHT_FUZZ_ITERS=10000` (60,000 iterations) across the pure-`std` Rust fuzz suite.
- **`litehttpd-audit` Parser/Executor-Aligned Deep Checks (`rust/litehttpd-audit/src/main.rs`)**:
  - Added `LHT-STRUCT-001` (`Unsupported`): C-parser-aligned container nesting
    stack (`MAX_CONTAINER_DEPTH = 16`), EOF unclosed blocks, stray closes, outer-close
    inner unwind, If-family mismatched closes, and same-depth orphaned `<Else>` /
    `<ElseIf>` detection without double-reporting unsupported `<Directory>`/`<Location>`.
  - Added `LHT-CFG-001`: executor-aligned validation for `BotChallengeTTL`
    (`0..=2592000` parser / `60..=2592000` effective clamp), `BotChallengeDifficulty`
    (`0..=i32::MAX` parser / `8..=24` effective clamp), `RateLimit` (missing `/`
    as `Unsupported`, out-of-range/fallback/invalid options as `Partial`, accepting
    `60s`/`60S`), and empty `AuthUserFile`.
  - Added `LHT-SEC-001` (`Partial`, non-blocking under `--strict`): flags `Options +Indexes`
    / `Indexes` / `All` (unless cancelled by `-Indexes`) and relative or web-root
    `AuthUserFile` paths; added SARIF 2.1.0 descriptions for all three rules.

### Changed — Native Rewrite `[QSD]`, Stack Margin & Release Warning Elimination
- **Apache 2.4 `[QSD]` & Atomic Chained Rewrite Semantics (`include/ls.h`,
  `src/lsiapi_shim.c`, `src/htaccess_rewrite_native.c`, `include/htaccess_rewrite_native.h`)**:
  - Added `lsi_session_set_uri_internal_qs()` (`LSI_URL_REDIRECT_INTERNAL | LSI_URL_QS_SET`
    or `LSI_URL_QS_DELETE`) so internal rewrites with `[QSD]` or bare trailing `?`
    genuinely clear `QUERY_STRING` on live OpenLiteSpeed instead of falling back to
    `LSI_URL_QS_NOCHANGE`.
  - Implemented Apache 2.4 `[QSD]` across internal rewrites and external redirects
    with `[QSD]` precedence over `[QSA]`, preserving target-supplied `?newq`, and
    pre-validating path/query buffer bounds + OLS return codes before committing
    in-memory `path`/`query` for subsequent chained rules.
- **Stack Margin & Zero GCC Release Warnings (`src/htaccess_rewrite_native.c`,
  `src/htaccess_exec_altcha.c`, `src/mod_htaccess.c`, `src/htaccess_exec_botchallenge.c`)**:
  - Consolidated `rewrite_native_exec` (plus inlined `eval_cond_chain` / `eval_cond`)
    and `altcha_serve_page` local scratch buffers into single heap structs, dropping
    Release `-O2` stack frames from **7,984 B → 1,104 B** and **6,352 B → 208 B**
    (repository-wide max frame now **4,592 B**).
  - Eliminated all 3 remaining GCC Release `-O2` warnings (`-Wsign-compare` in
    `mod_htaccess.c`, `-Wunused-result` on `fchown`/`fchmod` and `-Wformat-truncation`
    in `htaccess_exec_botchallenge.c`) for clean `-O2 -Werror` builds across all 46 C files.
- **Documentation & E2E Refresh**:
  - Refreshed `COMPATIBILITY.md` from v1.0 (59 directives) to v2.9.0 (116 directives,
    dual-track Rust core, live test counts), updated English/Chinese `firewall.md`,
    `metrics.md`, `rewrite.md`, and `testing.md`, and added `E2E-12` (live `nftables`
    CIDR + OLS `[QSD]` + `litehttpd-audit` deep checks) to `.github/workflows/e2e-ols-container.yml`.

## [2.8.0] - 2026-11-30

Dual-track Rust Wave 3 (unified crypto + Basic Auth/`$apr1$`/`{SHA}` +
BotChallenge parsers/renderers + bounded incremental HTTP/1.1 & RFC 9112
`Transfer-Encoding: chunked` dynamic ESI parser), full-repository C stack-frame
remediation (`<= 8 KB`), privilege-tiered `litehttpd-firewalld` single-IP ops
CLI, SHM Metrics v1 Cacheline 6 (`feature_flags` rolling-upgrade safe),
`litehttpd-audit` real `ap_expr` + SARIF 2.1.0 + 116-directive completeness
verification, and a pure-`std` Rust deterministic mutation fuzz suite.

### Added — Operational Hardening, Observability & Static Analysis
- **Privilege-tiered `litehttpd-firewalld` single-IP Ops CLI (`firewalld/src/main.rs`,
  `firewalld/src/backend.rs`, `firewalld/src/persist.rs`)**:
  - New CLI subcommands: `ban <ip> [ttl] [--source <src>] [--sock PATH]`,
    `unban <ip> [--sock PATH]`, and `flush (--source <src> | --all --yes) [--sock PATH]`.
  - Strict `SO_PEERCRED` privilege tiering: OLS worker peers (`allowed_uid` /
    `allowed_gid`) may only issue `b`, `s`, `sj`, `sa`, `q`; destructive verbs
    `u` (unban) and `f` (flush) strictly require `cred.uid == 0 || cred.uid == daemon_euid`.
  - Honest item-by-item `flush`: strictly validates `KNOWN_SOURCES` (never
    falls back to `manual`), removes only backend-confirmed entries, retains
    failed entries with `dirty = true` for retry, performs immediate best-effort
    atomic persistence (`persist=deferred` on failure), and returns
    `ok f removed=N failed=M`.
  - Bounded 5-second subprocess timeouts (with bounded 256 KiB pipe drains and
    child kill) for all `nft` / `iptables` / `ip6tables` invocations to prevent
    `op_lock` stalls.
- **SHM Metrics v1 `feature_flags` + Cacheline 6 (`include/htaccess_metrics.h`,
  `src/htaccess_metrics.c`, `firewalld/src/metrics.rs`)**:
  - Preserves `version = 1` and `4096 B` size while repurposing the first 4 bytes
    of Cacheline 0 `_pad0` as `uint32_t feature_flags` (`LHT_METRICS_FEAT_CL6 = 1u << 0`).
  - Rolling upgrades reusing pre-v2.8.0 (`feature_flags == 0`) inodes atomically
    zero Cacheline 6 before `RELEASE`-setting `LHT_METRICS_FEAT_CL6` and bumping
    `generation++`; Rust readers gate Cacheline 6 on `FEAT_CL6` and include all
    37 counters in double-read consistency and monotonicity checks.
  - Five single-site Cacheline 6 counters: `auth_cache_hits_total`,
    `auth_cache_misses_total`, `firewalld_notify_errors_total`,
    `altcha_table_saturated_total`, and `esi_includes_chunked_total`.
- **`litehttpd-audit` semantic & CI upgrades (`rust/litehttpd-audit/src/main.rs`)**:
  - Clarified `AGENTS.md` §3.1 (zero external crates.io/git dependencies;
    intra-workspace `path` dependencies permitted while keeping 100% pure-`std`,
    `--offline`, and `Cargo.lock version = 3`).
  - Wired `litehttpd-audit` to `litehttpd_core::validate_expr()` mirroring C
    `htaccess_parser.c` extraction rules (`rest_of_line_expr` + `is_if_open` /
    `is_elseif_open`) for `<If>`, `<ElseIf>`, `BotChallengeIf`, and `AltchaIf`
    with C↔Rust parity tests.
  - Added `--format text|json|sarif` (OASIS SARIF 2.1.0 for GitHub Code Scanning;
    preserves legacy `--json`) and an automated 116-directive enum completeness
    test parsing `include/htaccess_directive.h`.
- **Pure-`std` Rust deterministic mutation fuzz suite (`rust/litehttpd-core/src/fuzz_tests.rs`)**:
  - Covers all 6 untrusted parsing surfaces (`altcha`, `esi`, `expr`, `auth`,
    `botchallenge`, `esi_http`) with security property assertions (IR bounds,
    zeroization on auth error, anti-open-redirect/CRLF, 64 KiB body cap,
    fail-closed persistence), default 2000 iterations/module (`LHT_FUZZ_ITERS` configurable).

### Changed — Rust Wave 3 Migration (`litehttpd-core` ABI v3) & Full Stack Remediation
- **Wave 3A — Unified Crypto & Basic Auth / htpasswd (`rust/litehttpd-core/src/auth.rs`,
  `sha256.rs`, `src/htaccess_botcrypto.c`, `src/htaccess_exec_auth.c`)**:
  - Upgraded `LHT_RS_ABI_VERSION` to `3u` with fail-closed startup verification.
  - Exported `lht_sha256`, `lht_hmac_sha256`, `lht_ct_eq`, `lht_fnv1a_pow_ok`,
    `lht_auth_parse_basic` (rejects embedded NULs, zeroizes outputs on failure),
    `lht_htpasswd_verify_apr1`, `lht_htpasswd_verify_sha1`, and
    `lht_htpasswd_parse_cost`.
  - Retained OLS-native `crypt_r()`, cost limits, 256-slot HMAC-keyed Auth LRU
    cache, and non-existent-user dummy-work timing protection in C.
- **Wave 3B — BotChallenge Rust Core & All 13 `>8 KB` C Stack Frames Remediated
  (`rust/litehttpd-core/src/botchallenge.rs`, `src/*.c`, `CMakeLists.txt`)**:
  - Migrated Host normalization, IP class, salt/cookie mint & verify (explicit
    `now_unix`), JS escaping, challenge page & template rendering, query/cookie/XFF
    parsing, and safe target URI generation into `litehttpd-core`.
  - Remediated all 13 empirically measured `>8 KB` C stack frames across `src/*.c`
    (down from 90.5 KB in `mod_htaccess.c:on_uri_map` and 44.3 KB in
    `exec_bot_challenge_gate` to `<= 8192 B` at both `-O2` and `-O0`).
  - Added portable `-Werror=frame-larger-than=8192` guard for non-sanitizer C
    targets and optional `-DLITEHTTPD_STACK_USAGE=ON` (`-fstack-usage`) reporting.
- **Wave 3C — Dynamic ESI Bounded Incremental HTTP/1.1 + Chunked Parser
  (`rust/litehttpd-core/src/esi_http.rs`, `src/htaccess_esi_fetch.c`)**:
  - Added zero-allocation incremental HTTP/1.1 + RFC 9112 `Transfer-Encoding: chunked`
    parser strictly preserving `ESI_DYN_BODY_MAX = 64 KiB` (8 KiB header cap,
    128 KiB wire cap, 4096 max chunks, chunk extensions & trailers, immediate
    stop on terminal chunk, strict rejection of CL+TE smuggling, duplicate CL/TE,
    bare LF, obs-fold, non-identity `Content-Encoding`, and truncated responses).

## [2.7.0] - 2026-11-30

Dual-track Rust Wave 2 (migrating the ESI streaming state machine and `ap_expr`
lexer/AST parser into pure-`std` `litehttpd-core`) and zero-intrusion lock-free
security observability (Master-`mmap` `0640` SHM metrics + `litehttpd-firewalld`
Prometheus/JSON CLI and opt-in loopback HTTP exporter).

### Added — Zero-Intrusion Security Observability (B2)
- **Master-`mmap` `0640` lock-free SHM metrics (`include/htaccess_metrics.h`,
  `src/htaccess_metrics.c`)**:
  - Provisioned in OLS master `init_module()` before `fork()` at
    `/run/litehttpd/metrics.shm` (4 KB, `_Alignas(64)` cacheline-partitioned
    counters, Scheme A1 `0640 root:<worker_group>`).
  - Master calls `mmap(MAP_SHARED)` and **immediately closes `fd` before
    `fork()`**, so worker processes inherit the writable mapping with zero
    writable file descriptors and zero `0660` disk write bits (eliminating
    `ftruncate` SIGBUS and same-group tampering).
  - Master reloads reuse valid existing inodes without `O_TRUNC`, incrementing
    `generation` while preserving cumulative counters; symlinks, FIFOs, and
    unsafe custom paths fail safely to process-local atomic fallback.
  - Hot-path instrumentation (~2 ns relaxed atomic fetch-add) across requests,
    `.htaccess` cache hits/misses, 5D BotChallenge triggers/denies/fail-closed,
    Builtin PoW & ALTCHA v1 outcomes/replays, RateLimit, BruteForce, Auth/ACL,
    and ESI static/dynamic/failed includes.
- **Rust `litehttpd-firewalld` metrics CLI & opt-in loopback exporter
  (`firewalld/src/metrics.rs`, `firewalld/src/main.rs`)**:
  - Pure-`std`, zero-`unsafe` SHM reader using `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`
    (architecture-accurate Linux flags for x86_64/aarch64), `fstat(S_ISREG, 4096)`,
    `(st_dev, st_ino, generation)` tracking, and double-read consistency validation.
  - New `litehttpd-firewalld metrics [--prometheus|--json] [--sock PATH] [--metrics-shm PATH]`
    CLI subcommand and lightweight UDS `sa` aggregate query (zero IP lists exposed).
  - Opt-in loopback-only HTTP exporter (`LITEHTTPD_METRICS_LISTEN`, disabled by
    default): strictly requires numeric loopback (`127.0.0.0/8` or `[::1]`),
    isolated 8-connection cap separate from UDS 64-slot budget, non-blocking
    accept loop with prompt SIGTERM/SIGINT shutdown, 500 ms I/O timeouts, 4 KB
    header cap, `GET`/`HEAD` only, rejects `Content-Length`/`Transfer-Encoding`.
  - Updated `firewalld/litehttpd-firewalld.service` with `ReadOnlyPaths=-/run/litehttpd`
    and documented opt-in `LITEHTTPD_METRICS_LISTEN`.
- **Documentation & E2E**: Added English and Chinese observability guides
  (`docs/src/content/docs/ols/metrics.md`, `zh/ols/metrics.md`) and live container
  verification (`E2E-10`).

### Changed — Rust Wave 2 Parser & State-Machine Migration (`litehttpd-core` ABI v2)
- **Wave 2A — Pure-`std` Rust ESI engine (`rust/litehttpd-core/src/esi.rs`)**:
  - Migrated full-slice ESI tag detection, quote-aware `<esi:include src>`
    attribute parsing (rejects `data-src=`/`x-src=` and handles `>` inside
    quotes), `$(VAR)` expansion, URI security validation, streaming state machine,
    and nonce placeholder splicing into `litehttpd-core` (`catch_unwind` FFI).
  - Reduced `src/htaccess_esi.c` to a thin C11 adapter retaining all buffer
    ownership, OS-CSPRNG-only nonces (disabling dynamic includes if entropy is
    unavailable), and heap-allocated path scratch in `esi_include_read()`
    (eliminating ~20 KB stack frames to obey `AGENTS.md` §4.3).
- **Wave 2B — Pure-`std` Rust `ap_expr` lexer & AST parser (`rust/litehttpd-core/src/expr.rs`)**:
  - Replaced ~800 lines of hand-written C tokenizer/parser in `src/htaccess_expr.c`
    with a zero-allocation single-pass Rust parser emitting a post-order flat IR
    (`lht_expr_ir_t`) into a heap-allocated C buffer, materialized iteratively
    with compile-time `_Static_assert` verification of every struct offset and
    all 29 `expr_node_type_t` ordinals.
  - Enforces hard fail-closed bounds on all AST nodes (`256`), nesting depth
    (`32`), string pool (`8192`, zero silent truncation), input length (`16384`),
    and embedded NUL bytes.

## [2.6.1] - 2026-11-29

Maintenance and reliability release fixing 2-worker `SO_REUSEPORT` dynamic ESI
loopback timeouts, adding the repository-level `AGENTS.md` engineering
constitution, and synchronizing the public open-source mirror.

### Fixed
- **Dynamic ESI loopback reliability on 2-worker OLS hosts (`src/htaccess_esi_fetch.c`)**:
  Replaced the sequential 2-attempt loopback timeout (which had a 25% per-fragment
  `SO_REUSEPORT` self-landing failure rate on 2-worker hosts) with staggered
  hedged connections (up to 12 concurrent attempts spaced 120ms apart within the
  existing deadline) and `SO_LINGER(1, 0)` TCP RST cleanup of losing 0-byte
  sockets, while preserving single-connection fast paths (~2ms), slow-TTFB PHP
  survival, and zero-amplification `FETCH_FATAL` aborts.
- **Rust CLI version single source of truth**: `litehttpd-firewalld` and
  `litehttpd-audit` now read `env!("CARGO_PKG_VERSION")` directly from
  `Cargo.toml`.

### Added
- **`AGENTS.md` engineering & architecture constitution**: Codifies the
  mandatory Rust vs. OLS-native C/C++ language selection gate, pure-`std`
  offline Rust 1.75 MSRV / `Cargo.lock` v3 / Rust 1.100+ Clippy / EL8 GLIBC
  2.28 contract, C11 security rules, and dual-repository sync boundaries.
- **Public mirror sync updates**: Updated `public-repo/sync.sh` and
  `scripts/check-public-release-sync.sh` to mirror `rust/`, `firewalld/`,
  `packaging/`, `scripts/`, `.github/`, `README*.md`, and `AGENTS.md` cleanly
  while stripping `target/` and private-only files.

## [2.6.0] - 2026-11-29

Native 5-dimension bot defense, dual-track pure-`std` Rust architecture
(`litehttpd-core` ALTCHA v1 + `litehttpd-firewalld` observability +
`litehttpd-audit` migration CLI), `AuthType Basic` hardening, and OLS 1.9.5
Zstd/ModSecurity operational completeness.

### Added — Native 5D Bot Defense Engine (98 → 116 directives)
- **18 new directives** (append-only in `include/htaccess_directive.h`, total
  **116**): `BotChallengeMode` (`always|on-demand`, default `always`),
  `BotChallengeConnLimit`, `BotChallengeMaxTries`, `BotChallengeBlockTTL`,
  `BotChallengeFailLimit` (default `0`=off, opt-in HTTP `401/403/404`
  observer with zero SHM writes on `200 OK`), `BotChallengeFailWindow`,
  `BotChallengeRobotList`, `BotChallengeRobotHits`,
  `BotChallengeVerifyCaptcha`, `BotChallengeAction` (`challenge|deny`),
  `BotChallengeEscalate` (`none|firewall`), `BotChallengePreset`
  (`wp-login|ai-bots`), `BotChallengeDebugHeader` (`X-LiteHTTPD-Challenge`),
  `BotChallengeProvider` (`builtin|altcha`), `AltchaMaxNumber`, `AltchaTTL`,
  `AltchaInvisible`, and `AltchaIf`.
- **Cross-subsystem defense escalation**:
  - `RateLimit` gains `action=challenge` (triggers BotChallenge) and
    `action=ban` (HTTP `429` + `litehttpd-firewalld` timed ban tagged
    `rate-limit`).
  - `BruteForceAction` gains `challenge` and `challenge-drop` (challenge first,
    escalate on `BotChallengeMaxTries` to 403 + drop + `firewalld`).
  - Stock/Thin `htaccess_rewrite_native.c` now parses colon-less `[E=VAR]`
    (e.g. `[E=verifycaptcha]` and `[E=verifycaptcha:deny]`) cleanly.
- **SHM v4 (`BF_RECORD_MAGIC = 0x4C485404`, 4 MB pool)** with 5 isolated
  tables (`LHTbf4`, `LHTrl4`, `LHTbc4`, `LHTsc4` for docroot inflight counters
  with 120s stale recovery, and `LHTal4` for expired-only fail-closed ALTCHA
  replay protection) plus `LSI_HKPT_HTTP_END` guaranteed inflight release.

### Added — Dual-Track Pure-`std` Rust Components (Zero External Crates)
- **`rust/litehttpd-core` (staticlib → `litehttpd_htaccess.so`)**: Pure-`std`
  Rust ALTCHA v1 SHA-256 PoW engine (SHA-256, HMAC-SHA256, strict Base64,
  strict flat JSON parser, same-path `?__lha=challenge|verify` endpoints,
  zero-CDN Web Worker / `setTimeout` HTML page, HTTPS-only with automatic
  `builtin` fallback on plain HTTP, unified `lhttpd_bot` cookie with
  difficulty non-downgrade, and zero extra `DT_NEEDED`).
- **`litehttpd-firewalld` source tags & status CLI**: Backward-compatible UDS
  protocol `b,<ip>[,ttl[,source]]` (`brute-force`/`rate-limit`/`bot-challenge`/
  `manual`), `sj` single-line JSON status query, and
  `litehttpd-firewalld status [--json] [--sock PATH]`.
- **`litehttpd-audit` CLI (`rust/litehttpd-audit`)**: Read-only `.htaccess`
  compatibility auditor (`litehttpd-audit [--json] [--strict] <file-or-dir>`)
  flagging supported, partial/caveat, and unsupported directives with
  actionable OLS/LiteHTTPD rewrite suggestions.

### Security — `AuthType Basic` Hardening
- **bcrypt cost cap**: Rejects bcrypt hashes (`$2a$`/`$2b$`/`$2x$`/`$2y$`)
  above `max_bcrypt_cost` (default `12`, configurable via
  `LITEHTTPD_MAX_BCRYPT_COST` clamped to `4..16`) before `crypt_r()` to prevent
  single-threaded worker CPU DoS.
- **Bounded per-worker positive verification cache**: 256-slot 60s LRU cache
  keyed by per-worker CSPRNG `HMAC-SHA256(st_dev|st_ino|st_mtim|st_size|cost|user|pass)`
  (fork-safe re-keying, zero plaintext password storage, automatic invalidation
  on `.htpasswd` change, failures never cached).

### Changed — Docs, Zstd Defaults & RPM Packaging
- **Fresh-install static Zstd `.lzs` defaults**: RPM `%post` idempotently sets
  `enableZstdCompress 1`, `zstdCompressLevel 3`, `zstdAutoUpdateStatic 1`, and
  `zstdStaticCompressLevel 3` (upstream OLS defaults `zstdAutoUpdateStatic` to `0`).
- **Docs (EN + ZH)**: Added ModSecurity 3.0.17 JSON/XML &
  `ctl:ruleRemoveTargetById/ByTag` guide, fixed Brotli keys
  (`enableBrCompress` / `brStaticCompressLevel`) and added Zstd `.lzs` guide,
  fixed legacy `uds://tmp/lshttpd/*.sock` extapp paths to
  `uds://usr/local/lsws/extapp-sock/*.sock`, documented v2.6.0 BotChallenge +
  ALTCHA, and added deferred P2 design memo (`docs/specs/anubis-backend.md`).
- **Bundled Rust binaries in main RPMs**: `litehttpd` and
  `openlitespeed-litehttpd` bundle `litehttpd-firewalld` (+ systemd unit, not
  auto-enabled) and `litehttpd-audit` directly into `/usr/local/lsws/bin/` with
  `/usr/bin/` symlinks.

## [2.5.0] - 2026-11-28

Major security, concurrency, and upstream platform release: rebased onto
OpenLiteSpeed 1.9.5 with pinned static `zstd 1.5.7` and `libmodsecurity 3.0.17`,
plus comprehensive Phases 0–5 security/concurrency hardening.

### Changed — platform & packaging
- **Patched OLS base 1.9.4 → 1.9.5** (patches `0001`–`0003` regenerated with
  0 fuzz / 0 offset against upstream `v1.9.5`; legacy `0004-autoindex-403.patch`
  removed and replaced by module-side `Options -Indexes` enforcement on both
  stock and custom OLS):
  - Upstream OLS 1.9.5: `openat2`/`restrained` docroot symlink confinement,
    native autoindex, cached HTTP Basic auth, `Accept-Encoding: zstd`,
    `modsecurity` tri-state (`off` / `on` / `always`), and real error return
    codes from `lsi_session_set_resp_header`.
- **Static `libzstd 1.5.7`** built from pinned SHA256 source inside
  `third-party` and explicitly enabled via `-DWITH_ZSTD=ON` with absolute
  `ZSTD_INCLUDE_DIR` / `ZSTD_LIBRARY` pins and `readelf -d` zero-`DT_NEEDED`
  verification (no runtime `libzstd.so` dependency).
- **`libmodsecurity` upgraded `3.0.15 → 3.0.17`** using the canonical
  `owasp-modsecurity/ModSecurity` repository and pinned recursive submodule
  manifest.
- **Release metadata check tightened**: `scripts/check-release-metadata.sh` now
  asserts `packaging/litehttpd.spec` version equals `litehttpd_version`.

### Security & Concurrency Hardening
- **Per-request `LSI_DATA_HTTP` state & bounded SHM**: migrated request caches
  and header shadow state from static globals to per-session `LSI_DATA_HTTP`,
  replaced unbounded SHM growth with fixed 4-way set-associative slot rings,
  and migrated `litehttpd-firewalld` to `/run/litehttpd-firewalld/firewall.sock`
  (`0750 root:<worker_group>`, `0660` socket, zero external Rust crate deps).
- **Versioned ABI handshake (`litehttpd_get_abi_info`)**: validates magic,
  version, `api_struct_size`, and per-feature bitmap before reading custom
  `lsi_api_t` extension pointers; patch `0001` isolates per-request `PHPConfig`
  on `HttpReq::m_pReqPHPConfig` instead of mutating shared `HttpContext`.
- **FIFO non-blocking open hardening**: `.htaccess` (`read_and_cache`) and
  `AuthUserFile` (`open_confined_htpasswd`) now open with `O_NONBLOCK`, verify
  `S_ISREG` via `fstat`, and clear `O_NONBLOCK` with error checks so local FIFO
  files (including post-`lstat`/`realpath` swaps) cannot hang OLS workers.
- **Unified `.htaccess` mode validation** across both pre-cache `lstat()` and
  post-open `fstat()` so permission transitions (e.g., `0644 → 0666`) fail
  closed immediately without serving stale cache entries.
- **Server-side scoped `RateLimit` / `BruteForce` bucketing (SHM v3)**: removed
  untrusted client `Host:` header bucketing to prevent random-`Host` bypass and
  SHM flooding; widened SHM keys to `ip[72]` with 64-bit FNV-1a hashes (zero
  IPv6 truncation), bumped `BF_RECORD_MAGIC` (`v3`) and SHM hash table names
  (`LHTbf3` / `LHTrl3`), and isolated identical `RateLimit` rules across
  subdirectories via declaring `.htaccess` `source_hash`.
- **`lsi_session_redirect` error propagation**: checks `set_resp_header`
  return code for `Location` before committing redirect responses on OLS 1.9.5+.
- **Parser, expression, Auth, ACL, ESI & Rewrite hardening**: nested container
  stack bounds, strict CIDR prefix parsing + `::ffff:` unwrapping, `$apr1$` /
  `{SHA}` password verification, `<Files>` full path-segment matching, PCRE2
  `match_limit`, and `RewriteMap` disabled in `.htaccess` module execution.

### Breaking Changes & Migration Guide (from v2.4.0)
1. **`.htaccess` permission policy & trust model**:
   - World-writable (`S_IWOTH`, e.g., `0666`), symlinked, FIFO, unreadable, or
     oversized `.htaccess` files now **fail closed with HTTP 500** instead of
     silently skipping rules.
   - Group-writable (`S_IWGRP`, e.g., `0664`) files remain **allowed with a
     `WARN` log** by default for RHEL/Ubuntu `umask 002` / UPG and hosting panel
     compatibility. **Security boundary**: allowing `S_IWGRP` assumes the file's
     group is NOT the OLS worker group (`nobody`/`nogroup`/`lsadm`) or a shared
     multi-tenant group. High-security deployments can enforce fail-closed on
     group-writable files by setting `LITEHTTPD_STRICT_GROUP_WRITE=1`.
2. **`Options` non-incremental (absolute) syntax**:
   - Absolute forms such as `Options FollowSymLinks` or `Options None` now
     explicitly clear unlisted option bits (matching Apache semantics), e.g.,
     disabling `Indexes`. To add an option without clearing others, use
     incremental syntax (`Options +FollowSymLinks`).
3. **`<IfModule>` allowlist evaluation**:
   - `<IfModule mod_foo.c>` now evaluates against the supported module allowlist
     instead of unconditionally expanding unknown module blocks.
4. **Stricter Auth / ACL fail-closed semantics**:
   - Orphan `Require not ip`, `Require valid-user` without `AuthType`, and
     `Deny from all` + `Satisfy Any` without authentication fail closed;
     `<Files>` matches any URI path segment; Apache `$apr1$` and `{SHA}`
     htpasswd hashes are now verified rather than skipped.
5. **`RateLimit` / `BruteForce` bucketing & SHM v3 upgrade**:
   - `RateLimit` without `burst=` enforces the exact `N` limit (`N+1` triggers
     action, removing the old implicit 2× burst).
   - Buckets are now keyed by server-side `doc_root` (plus declaring `.htaccess`
     file for `RateLimit`) instead of client `Host:`. Two separate vhosts that
     intentionally share the exact same `doc_root` will share their `doc_root`
     bucket. Upgrading from v2.4.0 switches to clean SHM v3 tables (`LHTbf3` /
     `LHTrl3`), so active counters reset cleanly on restart.
6. **`litehttpd-firewalld` runtime socket path**:
   - Moved from `/tmp/litehttpd-firewalld.sock` to
     `/run/litehttpd-firewalld/firewall.sock` (`0750 root:<worker_group>`).
     Restart/upgrade the `litehttpd-firewalld` systemd service alongside
     `openlitespeed` / `litehttpd`.
7. **OLS 1.9.5 `modsecurity always`**:
   - Per-directory `.htaccess` `SecRuleEngine Off` requires OLS `modsecurity on`;
     OLS 1.9.5's new `modsecurity always` intentionally ignores per-request
     `modsecurity=off` bypasses.

## [2.4.0] - 2026-11-01

Rebased onto OpenLiteSpeed 1.9.4 — carrying its security fixes — plus
the BotChallenge hardening from the external codex review.

### Changed — platform
- **Patched OLS base 1.9.1 → 1.9.4** (all four patches apply; verified
  against the v1.9.4 tree):
  - 1.9.4: **WebAdmin disabled by default** and admin_php rebuilt for
    **CVE-2026-109618 / CVE-2026-109619** ("php2shell", CVSS 9.2
    unauthenticated PHP RCE — our self-built admin_php uses PHP 7.4.33
    and cannot be source-patched; the default-off WebAdmin plus
    firewalling :7080 is the effective mitigation), brotli 1.2.1
    (CVE-2026-111497), 103 Early Hints, server push dropped.
  - 1.9.3: CGI execution and protocol security hardening.
  - 1.9.2: HTTP/2 + HTTP/3 header validation.
  - third-party pinned to 2f450154 (brotli v1.2.1 submodule; lsquic
    ships inside the OLS tree).
  - Known note: admin_php remains on EOL PHP 7.4 — keep WebAdmin off
    (the new default) or firewall it; moving it to a patched PHP 8.x
    is tracked as follow-up work.
- The module itself was already runtime-verified on 1.9.4 (CI E2E
  container) — only the release packaging pinned 1.9.1 until now.

### Fixed — BotChallenge (external codex review of 2.2.0..2.3.0)
- **Gate bypass via overlong URI** (HIGH): a 2047-byte URI of
  quote-only characters overflowed the 2048-byte JS-escape check, the
  challenge page failed to build, and the gate failed OPEN — the most
  hostile inputs were exactly the ones let through. Escape buffers
  sized for the worst case (8192) and the built-in page renders into
  the full buffer.
- **Solved-challenge answer left `?__lhc=<nonce>` in the URL** (HIGH,
  cache-poisoning adjacent): the cleanup rewrote only the path while
  OLS preserved the query — so a CDN could cache the credential-free
  200 as a PoW-free copy of the content. A solved nonce now gets a
  **302 to the clean URL** (other params kept; query dropped when
  __lhc was the only one); the browser lands on a canonical,
  cacheable address.
- **Remote-triggered signed overflow** (MED): multi-hundred-digit
  `__lhc` values overflowed a long during parsing (UB); oversized
  values are now rejected cleanly.
- Regression unit tests pin all three (suite 1161/1161); the E2E
  solver follows the real browser flow (302 + cookie jar).

## [2.3.0] - 2026-10-31

The self-hosted bot-defense release: LSWS Enterprise "managed challenge"
parity without any external service, plus CDN-correct identity binding.

### Added — BotChallenge (JS proof-of-work gate)
- **`BotChallenge On`** — clients without a valid credential cookie get an
  inline HTML+JS challenge; the browser solves an FNV-1a proof-of-work
  (daily salt, `BotChallengeDifficulty` bits, default 16, cap 24) and
  receives an HMAC-SHA256 cookie (`exp|hexmac`, secret + client IP class,
  constant-time verify, `BotChallengeTTL` seconds, floor 60). Stateless,
  no storage; cookie is `HttpOnly; SameSite=Lax; Path=/`; challenge
  responses are `Cache-Control: no-store`.
- **`BotChallengeTrustedProxy "cidr-list"`** — behind Cloudflare/Nginx the
  credential binds the RIGHTMOST `X-Forwarded-For` token when (and only
  when) the direct peer is a listed proxy; spoofable XFF from unlisted
  peers is ignored entirely. Fixes "every visitor shares the CDN's IP
  class" behind a proxy.
- **`BotChallengeIf "ap_expr"`** — per-request trigger condition (URI,
  headers, env). Pairs with the GeoIP pathway for country-scoped gating;
  unparsable expressions fail OPEN (gate off) with a WARN.
- **`BotChallengeExempt "regex"`** — UA allowlist (verified crawlers).
- **`BotChallengePage template.html`** — custom branded challenge page
  with `%{SALT}` `%{DIFF}` `%{URI}` substitution, realpath-confined to
  the .htaccess tree, O_NOFOLLOW; invalid/missing template falls back to
  the built-in page.
- **`tools/rotate-botsecret.sh`** — atomic HMAC-secret rotation (temp +
  rename, worker-user ownership, graceful OLS restart). RPM %post and
  tmpfiles.d provision `/run/litehttpd` for the OLS worker user.
- **Dynamic ESI includes** — `<esi:include>` of PHP fragments via loopback
  sub-requests with hold-and-join splicing (bounded, fail-open), plus
  handler-suffix fast-path exclusion so handler sources are never inlined.

### Fixed
- **Challenge-page script injection (hardening):** the request URI was
  embedded into the inline challenge script unescaped — a crafted request
  line (quotes / `</script>`) could inject script into the served page.
  All interpolations now go through a strict JS escaper (hex-escape
  outside `[A-Za-z0-9/_?.=&%-~]`), pinned by breakout unit tests.
- `RateLimit action=throttle` no longer sleeps inside the hook — a
  sleeping hook parks the worker and one client could occupy every
  worker (the trap behind upstream OLS issue #531). It now answers
  **429 + `Retry-After: <seconds-to-window-reset>`**.

### Testing
- Suite 1158/1158; +8 BotChallenge unit tests (crypto vectors, cookie
  matrix, XFF selection, JS-escape breakouts, template substitution).
- CI `E2E-6` (full PoW loop incl. trusted-proxy XFF class binding,
  conditional gate, custom template) and `E2E-7` — permanent regressions
  for upstream OLS issues #533 (gate bypass while pending) and #531
  (concurrent rate-limit batch release): 40-way concurrency must hit the
  configured ceiling EXACTLY.

## [2.2.0] - 2026-10-31

The Enterprise-parity feature release. Everything below is verified against
real OpenLiteSpeed 1.9.4 (x86_64 container CI: actual OLS + libmodsecurity
3.0.15 + nftables, running WordPress).

### Added — Enterprise feature bridges
- **Native RewriteRule/RewriteCond execution** (the headline): stock OLS now
  executes rewrites with a built-in PCRE2 engine — no patch required.
  Apache mod_rewrite subset: `R[=301..308] L END NC QSA F G`, `!` negation,
  `$0..$9` groups, `%{VAR}` expansion, `-f/-d/-s` / `<` `>` `=` conditions,
  `NC`/`OR` cond flags, `RewriteBase`, QSA. Patched OLS keeps its fast path.
- **ModSecurity bridge**: `SecRuleEngine Off` per directory — an LSWS
  Enterprise feature — via an early URI hook that wins the env race against
  the WAF (verified: SQLi probe 403 outside, 200 inside a bridged dir).
- **ESI**, opt-in per directory with `EsiEnable`: `<esi:include>` (static
  fragments, realpath-contained to the docroot), `<esi:remove>`,
  `<esi:comment>`, `<esi:vars>` substitution; chunk-boundary reassembly so
  split tags never leak; PHP-handler output filtered end to end.
- **Firewall full chain**: brute-force thresholds escalate to kernel-level
  nftables drops via the `litehttpd-firewalld` daemon (input + forward
  hooks, kernel TTL timeouts, persistence, once-per-window notification).
  Verified transcript: 200x3 -> 403 -> kernel drop -> TTL auto-expiry.
- **LSCache bridge**: `CacheEnable public[,esi=on]` / `CacheDisable` /
  `CacheMaxExpire` / `CacheDefaultExpire` drive the OLS cache module from
  `.htaccess`; `,esi=on` marks fragment-aware pages.
- `RateLimit N/M [burst=B] [action=deny|throttle|log]` per-IP limiting.

### Fixed — found by real-OLS container e2e (each shipped broken before)
- `ls_shmhash_get` called with 4 args against OLS's 5-arg API — wrote a
  flag through a garbage register pointer; **every brute-force check
  segfaulted the worker**. Signatures now match `ls_shm.h` exactly.
- Module .so deployed without `htaccess_stream.c` (undefined symbol — load
  failure) — CMake target fixed.
- Brute-force POST counting had no caller outside the auth-fail branch:
  form-logins (WordPress) were never blocked.
- nftables backend never created its table/set (`add element` always
  failed); TTL was hardcoded. Now idempotent layout + kernel timeouts.
- ESI filter returned `len1` without `stream_write_next` — consumed input
  is not auto-forwarded in the OLS stream contract; the body would have
  been dropped once ESI engaged. Backpressure semantics corrected too.
- ESI include resolved `src` against a hardcoded `/` docroot (arbitrary
  file read, caught before release by the codex probe + self-review);
  now session-docroot-bounded with realpath containment.
- RateLimit and brute-force shared one SHM record namespace — rate-limited
  normal clients fed login-failure counters. Namespaced `b:`/`r:`.
- Firewall client `connect()` was unbounded on AF_UNIX (socket timeouts do
  not cover it); now non-blocking connect + poll deadline.
- Escalation fired on every over-threshold request; now once per window.

### Testing
- Suite 1131/1131; directive/printer/generator consistency 0 gaps.
- New GitHub Actions job `E2E (OLS container)`: five live checks (htaccess
  header, native rewrite redirect, ESI include + comment strip, firewall
  full chain with kernel drop, modsec bridge) on every push/PR.
- Hook-level regression tests pin the stream-filter contract; stub-daemon
  tests pin the firewall wire protocol; split-tag ESI tests.

## [2.1.5] - 2026-07-05

### Changed
- Release metadata and final release gates for v2.1.5.

## [2.1.4] - 2026-06-11

Security hardening release. Audited with a multi-agent review plus external
(Codex) cross-review; all identified fail-open paths are closed. No functional
directives were removed; a few behaviours are intentionally stricter (see
"Changed" / "Security").

### Security
- **Auth fail-open fixed (critical):** `Require user` and `Require group` were
  silently dropped by the parser, leaving a directory protected by
  `AuthType Basic` served to everyone with no authentication. `Require user`
  is now fully implemented (username-list enforcement); `Require group` and any
  other unrecognised `Require` form now **fail closed** (deny) instead of being
  dropped. This also applies inside `<RequireAny>`/`<RequireAll>` (previously
  dropped by the container allow-list).
- **`<RequireAll>` AND semantics for usernames:** multiple `Require user` lists
  inside `<RequireAll>` are now AND-combined (must match all), not OR-combined.
- **Nested container logic fix:** a `<RequireAll>` nested in `<RequireAny>` no
  longer leaks its children into the outer `RequireAny` (which silently turned
  AND into OR).
- **AuthUserFile confinement:** `AuthUserFile` is now restricted to the
  document-root subtree and opened with `O_NOFOLLOW` + post-open `/proc/self/fd`
  re-validation (closes a symlink/TOCTOU path-escape that allowed using the
  Basic-Auth endpoint as a password-test oracle against arbitrary files such as
  `/etc/shadow`). `check_auth_credentials()` shares the same confined opener.
- **Brute-force X-Forwarded-For spoofing fixed:** `BruteForceXForwardedFor` now
  requires the new **`BruteForceTrustedProxy <cidr-list>`** directive; XFF is
  only honoured when the direct peer is a trusted proxy, the rightmost
  (proxy-added) token is used, validated as an IP, and length-capped. Without a
  trusted-proxy list, XFF is ignored and the real peer IP is used.
- **Shared-memory hardening:** brute-force SHM uses LiteHTTPD-private segment
  names (no longer collides with CyberPanel's `BFProt`/`IPQuota`) and a
  magic/version guard, preventing cross-process record-layout corruption.
- **Expression-engine DoS guards:** `tolower()`/`toupper()` nesting is now
  depth-limited (stack-exhaustion), and regex matching caps untrusted subject
  length (ReDoS).
- **Memory-safety / overflow:** length-bounded URI scanning (no OOB reads on a
  non-NUL-terminated request URI), `Expires` duration integer-overflow guards,
  and a `time_t` overflow cap on the `Expires` date.

### Added
- `Require user <u1 u2 ...>` username-list authorization.
- `BruteForceTrustedProxy <cidr-list>` directive.
- **Binary tarball distribution** (distro-independent, glibc 2.28+), alongside
  the RPMs, published to the GitHub Release and `rpms.litehttpd.com`:
  - `openlitespeed-litehttpd-<ver>-x86_64-linux.tgz` — complete patched OLS +
    module + `install.sh` (fresh install, like the official OLS tarball).
  - `litehttpd-ols-patch-<ver>-x86_64-linux.tgz` — overlay for an existing
    **official OLS of the same version**: backs up and replaces the binary +
    adds the module (full features; install.sh verifies the version).
  - `litehttpd-module-<ver>-x86_64-linux.tgz` — module-only overlay for an
    existing OLS of **any** version (no binary change).

### Changed
- `AuthUserFile` outside the document root is now rejected (was: any absolute
  path). Place `.htpasswd` within the site's document root.
- `BruteForceXForwardedFor On` now has no effect unless
  `BruteForceTrustedProxy` is also configured (fail-safe default).
- Build now applies exploit-mitigation flags (`-fstack-protector-strong`,
  `-fstack-clash-protection`, `_FORTIFY_SOURCE=2`, full RELRO, `-z noexecstack`,
  `-Werror=format-security`); the RPM spec passes distro `%optflags`.

### Notes
- Known fail-CLOSED limitation: a mixed `<RequireAny>` combining a non-auth
  branch (e.g. `Require ip`) with `Require user` is evaluated more strictly than
  Apache — a user from the allowed IP who is not in the user list is still
  challenged/denied. This over-denies (safe) rather than risking a fail-open.

## [2.0.3] - 2026-04-09

### Fixed
- Pin litehttpd + third-party git clones to version tags (supply-chain safety)
- Module build failure is now FATAL (was silently skipped)
- Use %{_builddir} instead of /tmp for inter-phase artifacts (no race condition)
- Binary-safe buildroot cleanup (grep -rlI skips all binary formats)
- %post uses idempotent grep guards for both install AND upgrade
- Rewrite enable sed narrowed to rewrite{} block only

## [2.0.2] - 2026-04-09

### Added
- litehttpd_htaccess.so module bundled inside OLS RPM
- RPM %post auto-enables module in httpd_config.conf
- One RPM install = patched OLS + module + auto-configured

## [2.0.1] - 2026-04-08

### Fixed
- RPM now contains all 4 patches (was only patch 0003)
  Root cause: rpmbuild __spec_install_post replaced patched binary
  Fix: disable post-processing + save/restore patched binary
- All RPMs built on AlmaLinux 8 (glibc 2.28) for EL8/9/10 compatibility
- RPM %post auto-configures rewrite enable, indexFiles, PHP workers

## [2.0.0] - 2026-04-08

### Added
- Phase 7a: WordPress uploads PHP protection, ErrorDocument 401 security, adaptive cache
- Phase 7b: If/ElseIf/Else conditional blocks with Expression engine
- Phase 7b: RewriteOptions inherit/IgnoreInherit, RewriteMap txt/rnd/int
- Phase 8: IPv6 CIDR access control, Require env, Require ip prefix matching
- Phase 8: HTACCESS_VHROOT three-level .htaccess merging
- Phase 9: RemoveType, RemoveHandler, Action directives
- Phase 10: litehttpd-confconv Apache-to-OLS config converter (40 directives)
- Phase 11: litehttpd-confconv extended (60+ directives, OLS patch, hot reload)
- Phase 12: readApacheConf embedded in-process Apache config parser (like LSWS/CyberPanel)
- Phase 13a: Complete ap_expr AST engine (&&, ||, !, parens, -ipmatch, functions)
- confconv: Panel detection (DirectAdmin, InterWorx, CyberCP)
- confconv: SSL extended directives (SSLVerifyClient, SSLVerifyDepth, SSLSessionTickets, SSLOCSPDefaultResponder, SSLCACertificateFile/Path, SSLCARevocationFile)
- confconv: Macro support (<Macro>/<Use> with $param/@param substitution)
- confconv: PHP path mapping (version extraction, normalized lsphpXY format)
- confconv: Context inheritance (docroot Directory merging, allowOverride inheritance)
- OLS Patch 0003: readApacheConf startup integration
- OLS Patch 0004: Options -Indexes returns 403 (match Apache autoindex behavior)
- Full static build matching official LiteSpeed (BoringSSL, pcre-8.45, all libs from source)
- EL8/EL9/EL10 RPM builds verified
- Property-based test generators for all 80 directive types
- 1036 total tests (786 unit + 124 property + 52 compat + 55 confconv + 19 new)

### Fixed
- PHPConfig type mapping (1=VALUE, 2=FLAG, 3=ADMIN_VALUE, 4=ADMIN_FLAG)
- .ht* file protection (403 for .htaccess/.htpasswd)
- Redirect priority (executes before RewriteRule, matching Apache mod_alias)
- CRLF injection protection on Header/Redirect values
- If nesting inside Files/FilesMatch/IfModule containers
- IPv4-mapped IPv6 ACL bypass prevention
- Expression engine TLS buffer aliasing fix
- Multiple Codex review security fixes (7 rounds)
- ErrorDocument use-after-free in URI_MAP handler
- Macro parameter boundary (delimiters for <Directory $path>)
- Block-bearing macros (fmemopen in-memory stream parsing)
- Context inheritance security (parent Require denied propagation)
- Recursive macro protection (depth limit 16)
- SSLCARevocationFile emission (CRLFile output)
- SSLVerifyDepth validation (strtol + range check)
- Panel detection config path checks

### Security
- 4 rounds of manual security audit + 7 rounds of Codex automated review
- Codex full codebase review: 7 HIGH + 11 MEDIUM + 4 LOW findings fixed
- All CRITICAL and HIGH findings resolved
- Thread-local regex and negative stat caching for performance hardening
- Header injection protection (CRLF filtering)
- ExecCGI/cgi-script execution blocked via AllowOverride
- Environment variable blacklist (SERVER_SOFTWARE, PATH, etc.)
- .htaccess file size limit enforcement
- ErrorDocument path traversal blocked (reject ".." in local paths)
- SHM brute-force atomic increment (prevent race condition)
- Request cache stale data prevention (clear at on_uri_map entry)
- Include symlink traversal blocked (realpath + server_root check)
- RewriteMap unsafe types blocked (allowlist: txt/rnd/int/dbm only)
- php_admin_value/flag blocked from .htaccess (prevent disable_functions override)
- CRLF injection guard on all header setters
- DirectoryIndex path traversal blocked
- Brute force throttle overflow protection

## [1.0.0] - 2026-03-15

### Added
- Initial release with 71 .htaccess directives
- Header set/unset/append/merge/add with always variants and edit/edit*
- RequestHeader set/unset
- php_value, php_flag, php_admin_value, php_admin_flag (dual-mode: native API + env-var fallback)
- Order/Allow/Deny access control
- Redirect and RedirectMatch with status codes
- ErrorDocument for custom error pages
- ExpiresActive, ExpiresByType, ExpiresDefault
- SetEnv, SetEnvIf, SetEnvIfNoCase, BrowserMatch
- FilesMatch, Files, IfModule containers
- Options directive (Indexes, FollowSymLinks, MultiViews, ExecCGI)
- Require all granted/denied, Require ip/not ip, RequireAny/RequireAll
- Require valid-user with AuthType Basic, AuthName, AuthUserFile
- Limit/LimitExcept containers
- AddType, AddHandler, SetHandler, ForceType, AddEncoding, AddCharset
- DirectoryIndex
- RewriteEngine, RewriteBase, RewriteCond, RewriteRule
- AddDefaultCharset, DefaultType, Satisfy
- AllowOverride category filtering (5 categories)
- LiteSpeed brute-force protection (8 directives)
- OLS native API integration via dlsym (ls_hash, ls_shmhash)
- Dual-mode cache (OLS native + djb2 fallback)
- Dual-mode SHM (OLS ls_shmhash + in-memory fallback)
- 838 tests (662 unit + 124 property + 52 compat)
- RPM packaging for EL 9/10 (x86_64 + aarch64)
- CI pipeline with ASan/UBSan, consistency checks, E2E tests
- OLS patches: PHPConfig (0001) + Rewrite (0002)
