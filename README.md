# LiteHTTPD -- Apache .htaccess Compatibility for OpenLiteSpeed

Apache .htaccess compatibility module for OpenLiteSpeed, plus the `litehttpd-confconv` Apache-to-OLS config converter and the optional standalone zero-PHP **`litehttpd-admin`** HTTPS/UDS control panel (`v3.4.3`).

## Editions

| | LiteHTTPD-Thin | LiteHTTPD-Full |
|-|---------------|----------------|
| **What** | `litehttpd_htaccess.so` module only | Module + Patched OLS (3 patches) |
| **Install on** | Stock (unmodified) OLS | Custom-built OLS (v1.9.6) |
| **Install time** | 1 minute | 10-15 minutes |
| **Directives** | 137 (security, headers, caching, conditionals, redirects, native PCRE2 RewriteRule, hardened ESI, 5D BotChallenge + Rust ALTCHA v1, RateLimit, Native Edge Auth `EdgeApiKey`/`EdgeApiKeyHeader`/`EdgeJwtVerify`, `Options -Indexes`, `Require expr`/`<RequireNone>`/`AuthGroupFile`, `AllowOverrideList`, per-directory `AIPolicy` + `AIPolicyVerify`, RFC 9421 Web Bot Auth + trusted crawler CIDRs + `BOT_SCORE`, Ed25519 `.htaccess` signing + atomic LKG) | **137 (adds OLS native RewriteEngine, per-request `php_value`/`php_flag`, `readApacheConf`, static zstd 1.6.0, libmodsecurity 3.0.18, PCRE2 10.50, zlib 1.4, libxml2 2.15.4)** |
| **Best for** | Quick .htaccess support, Docker, evaluation | Full Apache migration, WordPress with advanced plugins |

**LiteHTTPD-Thin** works on any stock OLS -- just copy the `.so` and restart. All 137 security, header, caching, ESI, 5D BotChallenge + ALTCHA v1, RateLimit, Native Edge Auth (`EdgeApiKey`, `EdgeApiKeyHeader`, `EdgeJwtVerify`), `Options -Indexes`, `Require expr`/`<RequireNone>`/`AuthGroupFile`, `AllowOverrideList`, per-directory `AIPolicy` + `AIPolicyVerify`, RFC 9421 Web Bot Auth + trusted crawler CIDRs + `BOT_SCORE`, Ed25519 `.htaccess` policy signing + LKG hot-reload, and built-in PCRE2 `RewriteRule` directives work immediately (`php_value` falls back to LSAPI env variables where supported).

**LiteHTTPD-Full** compiles OLS v1.9.6 (`lsquic v4.12.1`, `workerUser lswrkr`, opt-in `workerVault`, Open Directory Cache) with 3 patches (`0001`–`0003`), static `libzstd 1.6.0` (`-DWITH_ZSTD=ON`, `zstdAutoUpdateStatic 1`), `libmodsecurity 3.0.18` (18 security advisories + `libinjection v4.0.3`), static `PCRE2 10.50`, `zlib 1.4`, `libxml2 2.15.4`, the `v3.0.0` zero-copy `dir_plan_t` hot-path engine + bounded short-TTL stat cache (`HTACCESS_STAT_CACHE_TTL_MS`, instant Cacheline 9 `policy_epoch` invalidation), pure-`std` Rust `litehttpd-core` (statically linked ABI v7: Native Edge Auth Ed25519/HS256 JWT + constant-time SHA-256 API keys, RFC 9421 Ed25519 Web Bot Auth + trusted crawler CIDR engine + `BOT_SCORE`, PureEd25519/SHA-512 policy integrity, deterministic `AIPolicy` classifier/formatters, ALTCHA v1, ESI + RFC 9112 chunked dynamic HTTP, `ap_expr`, unified crypto & Basic Auth/`$apr1$`/`{SHA}`, BotChallenge parsers/renderers), lock-free Master-`mmap` `0640` SHM security metrics (with `feature_flags` + Cachelines 6–10), `litehttpd-policy` (Ed25519 policy + RFC 9421 `bot-keygen`/`bot-sign`/`bot-verify-bundle` CLI), `litehttpd-update-verified-bots`, `litehttpd-explain` (standalone offline `.htaccess` policy simulator with Apache 2.4 parity annotations, offline Edge Auth simulation & CI assertions), `litehttpd-firewalld` (privilege-tiered `ban`/`unban`/`flush` + `allow`/`unallow`/`whitelist` + `status` + `metrics` CLI + opt-in loopback Prometheus/JSON exporter), `litehttpd-audit` (137-directive auditor + real `ap_expr` + `LHT-AI-001`/`LHT-BOT-001` + `--ols-config` `LHT-OLS-001..006`/`LHT-WP-001..002` + SARIF 2.1.0 + `explain` passthrough), and a versioned ABI handshake (`litehttpd_get_abi_info`).

Optional standalone package: **`litehttpd-admin`** (`v3.4.3`, pure-stdlib Go `1.27.5` + embedded Svelte `5` / Vite `8` **Paper Grid** UI) — zero-PHP HTTPS/UDS control panel with pure-stdlib RFC 6238/4226 TOTP 2FA (SVG QR + recovery codes + `reset-totp` CLI), Schema v2 Multi-Admin RBAC (`admin`/`operator`/`viewer` + `site_scope_mode`), Active Sessions management & revocation, Proxy Gateway Pro (weighted load balancing, header presets, OLS-native & Native Edge Auth Access Lists, active upstream health monitoring), zero-patch OLS `.rtreport` telemetry + 3-tier ring series + Prometheus export, Access Log Live Tail SSE, multi-channel Alerts Center, multi-file snapshot Myers diff & crash-safe tx journal, sanitized config export/import, multi-version LSPHP switching, ACME DNS-01 wildcard/multi-SAN certs (**8 providers**: Cloudflare, Aliyun, Tencent Cloud DNSPod, AWS Route53, Hetzner Cloud DNS, Porkbun v3, DigitalOcean v2, Generic Signed Webhook + AES-256-GCM vault) + RFC 6960 OCSP, 3-way TLS/PQC audit, Systemd & opt-in Docker/Podman discovery, dual-layer 5D Defense + `firewalld` dynamic whitelist, and AI Agent automation (6-scope Bearer API tokens, **135-route** OpenAPI 3.1.0, **19-tool** `litehttpd-admin mcp` stdio server, and `skills/litehttpd-admin/SKILL.md`).

## Features

- **`v3.4.3` Stock OLS `RequestHeader unset` Fix, CI/Fuzzing & Native Node 24 Workflows** -- Restores three-tier `lsi_session_remove_req_header()` dispatch in `src/lsiapi_shim.c` so stock unpatched OpenLiteSpeed overwrites `HTTP_<NAME>` with `""` (fixing the `v3.4.1`/`v3.4.2` regression for PHP/LSAPI backends), older patched OLS falls back to `LSI_HEADEROP_SET("", 0)` + `HTTP_<NAME>=""`, and patched OLS 1.9.6+ (`LITEHTTPD_FEAT_REQ_HEADER_DELETE`) keeps `LSI_HEADEROP_DELETE` (preserving `EdgeAuth` fail-closed `403`, verified by `AbiHandshakeTest` and `HDR-05` 76/76 conformance); fixes GCC 13/14 linking in `test_track_b_security.cpp`, adds missing `src/htaccess_client_ip.c` to `tests/fuzz/CMakeLists.txt` (all 9 libFuzzer targets), aligns `TestSetupTokenPersistenceLockoutAndConsume` to `MaxAuthOpPBKDF2InFlight`, and upgrades all 7 GitHub Actions workflows to native `node24`.
- **`v3.4.2` Apache `.htaccess` Parity, Real OLS 1.9.6 Multi-Line Header Fix & CodeQL Hardening** -- Fixes upstream OpenLiteSpeed 1.9.6's `set_resp_header()` enum mismatch in `lsiapi_shim.c` (`ADD=0`, `APPEND=2`) so repeated `Set-Cookie` and `Link` headers stay on separate HTTP lines across stock & patched OLS; adds multi-line `Header edit` (preserving every `Set-Cookie` line), quote unescaping & printer round-trip, `RequestHeader env=[!]VAR` & `%{VAR}e`, fail-closed `expr=` rejection (`litehttpd-audit` `LHT-HDR-001`), `Allow/Deny from env=[!]VAR`, partial IPv4 prefixes & dotted netmasks, Apache default `Order Deny,Allow`, backslash line continuations, deterministic dirwalker sibling preservation, RFC 3986 percent-encoding on `Redirect`/`RedirectMatch` + `#fragment?query` fix, `Expires` `week(s)`/optional `plus`/`now`, `litehttpd-confconv` `O_NOFOLLOW`/`0644` hardening, Go `litehttpd-admin` `/\` redirect & streaming HMAC hardening, and CodeQL C/C++ + Go `security-extended` (0 open alerts).
- **`v3.4.1` Full-Stack Security Hardening & 137 Directives** -- Hardens OLS `0001`, C11 engine, pure-`std` Rust (`litehttpd-core`/`litehttpd-policy`/`litehttpd-firewalld`), Go `litehttpd-admin`, packaging/systemd, and CI/CD: adds `EsiRequireResponseHeader` and `EsiIncludeAllowPrefix` (`135 -> 137` `DIR_*` directives, 0 consistency gaps) + `esi-subreq-v2` HMAC client-IP binding; raw `HttpReq` `EdgeAuth` header stripping (fail-closed `403` on unpatched OLS); `LITEHTTPD_` env blacklist; SipHash-2-4 SHM v4; `EdgeJwtVerify hs256:file:` default `/etc/litehttpd` root confinement; `litehttpd-firewalld` admin-reserved UDS slots, slow-drip limits & absolute `nft`/`iptables` paths; Go admin multi-tenant RBAC guards, `BundleV1` subpath confinement, UDS/IMDS SSRF blocking, split PBKDF2 semaphores & fail-closed `tokens.json`; `runuser` `postinst` privilege drop; GPG-pinned `setup-repo.sh --dry-run`; `scripts/security-guard.sh`, `SECURITY.md`, and `AGENTS.md` §7.
- **`v3.4.0` TOTP 2FA, Multi-Admin RBAC, Native Edge Auth, `wp-dynamic`, `LHT-OLS-006` & 8 DNS-01 Providers** -- Advances LiteHTTPD to **135 `DIR_*` `.htaccess` directives** (0 consistency gaps) and **Rust FFI ABI v7**. Adds pure-Go-stdlib RFC 6238/4226 TOTP 2FA (zero-dependency SVG QR, 8×80-bit recovery codes, isolated `auth_totp.key` AES-256-GCM box, `litehttpd-admin reset-totp`), Schema v2 Multi-Admin RBAC (`admin`/`operator`/`viewer` with `site_scope_mode: all|restricted`, last-admin guardrails, 135-route `AccessPolicy` enforcement), Active Sessions visibility & revocation (`revoke-others`, cross-process `sessions.lock`), Native Edge Auth (`EdgeApiKey`, `EdgeApiKeyHeader`, `EdgeJwtVerify` with Ed25519/outside-webroot HS256 JWT, LSCache isolation, SHM v4 `LHTak4` per-key rate limiting, Metrics SHM `CL10`, managed `# BEGIN LITEHTTPD-EDGE-AUTH` sync & redacted bundle round-trip), `BotChallengePreset wp-dynamic` (dynamic WP/WooCommerce endpoints protected, webhooks exempted, no forgeable cookie bypass), `litehttpd-audit --ols-config` rule **`LHT-OLS-006`** (Gzip/Brotli/Zstd compression tiering), `litehttpd-explain` inline Apache 2.4 intentional parity divergence annotations & offline Edge Auth simulation, **3 new DNS-01 providers** (**Hetzner Cloud DNS**, **Porkbun v3**, **DigitalOcean v2** — 8 total), and the OLS 1.9.6 warm `StaticUrlFileCache` `Options -Indexes` fix.
- **`v3.3.0` Proxy Gateway Pro, Observability, Alerts, DNSPod/Route53, OCSP & Dynamic Whitelist (`litehttpd-admin` + `litehttpd-firewalld`)** -- Zero C11 hot-path / OLS patch changes. Adds weighted multi-backend load balancing (`<= 32` GCD-normalized slots) & header presets (`strict_security`/`cors_api`/`hide_server`), OLS-native Edge Access Lists (`lht_access.htpasswd` `0:workerGID 0640` outside docroot, pure-stdlib `$6$`/`$apr1$`, hashed `lhtk_<8hex>` API keys), active upstream health monitoring (`HEAD -> GET` on 405/501, 24h `288 x 5m` buckets, opt-in `auto_eject` with last-backend guardrail & startup reconciliation), zero-patch `.rtreport` telemetry + 3-tier ring series (`1h/24h/7d`) + Prometheus `/api/v1/metrics/prometheus`, Access Log Live Tail SSE (`redact-before-truncate`, query stripping, logrotate FD drain), multi-channel Alerts Center (isolated `alerts.key` vault; Webhook HMAC, Telegram, Slack, Discord, TLS/STARTTLS SMTP; 5 built-in rules), multi-file snapshot Myers diff + crash-safe `olsconf_tx_journal.json`, zero-secret sanitized `config export/import` (server-HMAC `PreviewToken`, fail-closed `keep_existing`), multi-version LSPHP detection & targeted site switching, **Tencent Cloud DNSPod (`TC3-HMAC-SHA256`)** & **AWS Route53 (`SigV4`)** DNS-01 + pure-stdlib **RFC 6960 OCSP** stapling/verification, `litehttpd-firewalld` persisted dynamic whitelist (`whitelist.db` `0600`, `allow`/`unallow`/`whitelist`, `parent_ban_conflict` + `--force`), 119 OpenAPI routes (expanded to **135** in `v3.4.0`), and **19 MCP tools** (16 read-only default + 3 opt-in write).
- **`v3.2.0` TLS Automation, 3-Way PQC Audit, Discovery & AI Agent Ecosystem (`litehttpd-admin`)** -- Pure-stdlib ACME DNS-01 wildcard & multi-SAN certificates (Cloudflare, Aliyun `ACS3-HMAC-SHA256`, Generic Signed Webhook) backed by an AES-256-GCM vault (`secrets.key` `0600` + crash-safe key rotation), recoverable cert transactions, and a persisted DNS cleanup journal; 3-way TLS/PQC consistency audit (`Disk PEM` vs `Local OLS` vs `Public DNS`, probing `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`) plus `EnsureListenerDefaultSSL` fallback seeding; always-on zero-exec `/proc/<pid>/cgroup` Systemd unit association (`CAP_SYS_PTRACE`) + default-OFF opt-in Docker/Podman UDS discovery (`SO_PEERCRED`); 6-scope Bearer API tokens (`read`, `diag:read`, `proxy:write`, `cert:write`, `defense:write`, `admin`; session-only password/logout), OpenAPI 3.1.0 (`GET /api/v1/openapi.json` & `litehttpd-admin openapi`), pure-stdlib MCP JSON-RPC 2.0 stdio server (`litehttpd-admin mcp`, default `--read-only`), official Agent Skill (`skills/litehttpd-admin/SKILL.md`), `HEAD 501 -> GET` probe fallback, and 3-policy `netguard` SSRF/cloud-metadata protection.
- **`v3.1.0` Native `lsi_confparser_t` Global Module Config & `RateLimit` Units (C11)** -- `litehttpd_htaccess.so` wires OLS `1.9.6`'s native `lsi_confparser_t` (`LSI_CFG_SERVER`, 25 prefix-safe registered `config_keys`, `pthread_rwlock_t` atomic snapshot swap, monotonic `mod_cfg_gen` invalidation, fail-closed LKG preservation) so `module litehttpd_htaccess { param ... }` global defaults (`HTAccessStatCacheTTL`, `PolicySignMode`, `BotChallenge*`, `ALTCHA*`, `RateLimit`, `BruteForce*`, `AIPolicy*`, `VerifiedBot*`) take effect directly in OLS workers even without `.htaccess` or under `AllowOverride None`. `RateLimit` now accepts `s`/`m`/`h` window units identically across C11 and Go.
- **`v3.0.0` Zero-Copy `dir_plan_t` Hot-Path Engine (`+89%` No-`.htaccess`, `+92%` 200-Line WP `.htaccess`)** -- Immutable refcounted `dir_plan_t` snapshots, 64-bit recursive `feature_mask`, sidecar precompiled `htre` regex table, `on_uri_map_early` → `on_uri_map` handoff, bounded short-TTL stat/negative cache (`HTACCESS_STAT_CACHE_TTL_MS`, default `1000 ms`, `0..5000`), `openat(O_PATH|O_NOFOLLOW|O_DIRECTORY)` symlink containment, and cross-process atomic `policy_epoch` in SHM Cacheline 9 (`LHT_METRICS_FEAT_CL9`). CPU-pinned Rocky Linux 9 gains vs `v2.14.2`: **`+89.0%`** no-`.htaccess` (`35,594 → 67,287 RPS`, `76.9%` of raw Stock OLS; `+65.0%` at `TTL=0`), **`+52.2%`** 50-line 3-level `.htaccess`, and **`+92.0%`** 200-line WordPress `.htaccess` (`6,061 → 11,636 RPS`, P50 `-69.2%`: `11.77 → 3.63 ms`).
- **Optional Zero-PHP Control Panel (`litehttpd-admin` v3.4.3 — Paper Grid Workbench)** -- Independent RPM/DEB package (`x86_64` & `aarch64`) built with pure-stdlib Go `1.27.5` (`CGO_ENABLED=0`) + Svelte `5` / Vite `8` Paper Grid UI (`System | Light | Dark` zero-flash theme, strict CSP `script-src 'self'`, borderless 3-group 8-view navigation, bilingual `FieldHint` tooltips): TOTP 2FA (SVG QR + recovery codes), Schema v2 Multi-Admin RBAC & Active Sessions, full OLS `1.9.6` WebAdmin parity (8-tab VHost editor, Listeners & Backends CRUD with TLS 1.3 PQC / HTTP/3 QUIC, Compression & MIME with Zstd `1.6.0` `.lzs`, Tuning & Security, multi-file atomic `ApplyMulti` rollback + Myers diff + `olsconf_tx_journal.json`), Proxy Gateway Pro (11 profiles, weighted LB, header presets, OLS-native & Native Edge Auth Access Lists, active health monitoring, live SSE/WS/3-way TLS & OCSP diagnostics), observability & Alerts Center (`.rtreport`, 3-tier ring series, Prometheus exporter, Access Log SSE, 5 built-in rules), multi-LSPHP switching, 8 DNS-01 providers, dual-layer 5D Defense (`module litehttpd_htaccess` + managed `.htaccess` + `firewalld` dynamic whitelist), and AI Agent ecosystem (JSON CLI, 6-scope Bearer tokens, 135-route OpenAPI 3.1.0, 19-tool `litehttpd-admin mcp`, `skills/litehttpd-admin/SKILL.md`).
- **137 .htaccess directives (76/76 Passing: 70 Shared Apache 2.4 Differential + 6 Native Extensions)** -- Header (`set`/`always`/`append`/`merge`/`add`/`unset`/`edit`/`edit*`, with `onsuccess` scoped to `2xx`/`304`), Redirect (`Redirect`, `RedirectPermanent`, `RedirectTemp`, `RedirectMatch` with RFC 3986 query-string & `#fragment` preservation and fail-closed PCRE2 limit guard), RewriteRule/RewriteCond (`[QSD]`, `[QSA]`, `[E=verifycaptcha]`), SetEnv, Expires, `AddDefaultCharset` (MIME-scoped + unified `<Files>`/`<FilesMatch>`/`<If>` & child `Off` override), php\_value/php\_flag, Options (`-Indexes`, `-FollowSymLinks`), `<If>` nested containers (`<FilesMatch>`/`<Limit>`/`<If>`), `Require expr`/`not expr`, `<RequireNone>`/`<RequireAll>`/`<RequireAny>`, `AuthGroupFile` + `Require group`, hardened AuthType Basic (`$apr1$`/`{SHA}`/`crypt` + bcrypt cost cap, HMAC-keyed positive cache & confined auth file loading via `HTACCESS_VHROOT` / `LITEHTTPD_AUTH_ALLOWED_DIRS`), DirectoryIndex, FilesMatch (64-slot PCRE2 JIT cache), ESI, Native Edge Auth (`EdgeApiKey`, `EdgeApiKeyHeader`, `EdgeJwtVerify`), 5D BotChallenge (`BotChallengePreset wp-login|ai-bots|wp-dynamic`) + ALTCHA v1, RateLimit (`action=challenge|ban`), RFC 9421 `VerifiedBot` + `BOT_SCORE`, per-directory `AIPolicy` + `AIPolicyVerify` (`Content-Signal` + RSL `Link` + `402`/`403`/PoW), LSCache, ModSecurity bridge, and more — backed by our blocking 76-case real Apache 2.4 differential suite (`67/70` exact + `3` documented intentional divergences + `6/6` native extensions; [COMPATIBILITY_SCOREBOARD.md](COMPATIBILITY_SCOREBOARD.md))
- **Default Post-Quantum TLS 1.3 & HTTP/3 (`X25519MLKEM768`)** -- LiteHTTPD-Full links `BoringSSL 0.20260713.0` + `lsquic 4.12.1` with hybrid `X25519MLKEM768` (NIST FIPS 203 ML-KEM-768 + X25519) enabled by default across TCP TLS 1.3 and QUIC HTTP/3, verified by build-time binary symbol gates and live OpenSSL 3.5 dual-`SslContext` (`:7080` + `:8443`) handshake + classical `X25519` fallback tests (`+0.225 ms` P50 overhead on fresh handshakes)
- **RFC 9421 Web Bot Auth, Trusted Crawler CIDRs & Programmable `BOT_SCORE`** -- Pure-`std` Rust RFC 8941/9421 Ed25519 signature verifier (`Signature-Input` + `Signature` + mandatory `Signature-Agent` binding, `strict`/`compat` assurance, optional `LHTvb4` SHM nonce replay defense) + per-bot merged official IPv4/IPv6 CIDR bundle (`/etc/litehttpd/verified-bots.conf`, synced via `litehttpd-update-verified-bots`), right-to-left multi-hop `LITEHTTPD_TRUSTED_PROXIES` peeling, 7 write-protected `VERIFIED_BOT*` / `BOT_SCORE*` env vars, and `AIPolicyVerify` (`spoof-deny | spoof-challenge | require-verified`) ([docs/verified-bot-auth.md](docs/verified-bot-auth.md))
- **Ed25519 Policy Integrity & Atomic LKG Hot-Reload (`litehttpd-policy`)** -- Pure-`std` Rust RFC 8032 PureEd25519 `.htaccess.sig` verification (`LHTSIG-V1` binding `domain` + canonical `scope` + monotonic `version` + `expires` + `sha256`, zero OpenSSL/BoringSSL dependency), optional root-owned read-only manifest (`required=1`, `min_version`) blocking double-deletion and rollback, and atomic Last-Known-Good (`LITEHTTPD_ON_POLICY_ERROR=last-known-good`) retaining verified policies on post-boot tamper/syntax errors ([docs/policy-integrity.md](docs/policy-integrity.md))
- **Per-Directory `AIPolicy` (Declaration + Runtime Enforcement)** -- Configure `AIPolicy search=allow ai-train=payment ai-input=challenge`, `AIPolicySignal On`, `AIPolicyLicense /licenses/rsl.xml`, `AIPolicyExempt`, and `AIPolicyBot` per directory: exports `AI_BOT_CATEGORY`/`AI_BOT_NAME`/`AI_POLICY_ACTION` to `<If>` & `Require expr`, emits tri-state `Content-Signal` + lossless deduplicated RSL `Link` + `Vary: User-Agent`, and enforces `402 Payment Required`, `403`, or isolated 3-state `BotChallenge` PoW ([docs/ai-policy.md](docs/ai-policy.md))
- **Offline Policy Simulator & CI Gate (`litehttpd-explain`)** -- Standalone C11 CLI sharing the exact `litehttpd_core_objs` object library with `litehttpd_htaccess.so` (zero OLS daemon, zero SHM/network): 10-stage execution trace (`dirwalk` → `response`, including `--ua`, `AIPolicy`, and `--policy-signing` diagnostics), `--format text|json`, `--allow-override`/`--allow-override-list`, `--auth-env`/`--auth-file` credential redaction, default uid-0 refusal, CI assertions (`--expect-status`/`--expect-header`/`--expect-location`/`--expect-uri`), and `litehttpd-audit explain` passthrough
- **Pure-`std` Rust Security Core (`litehttpd-core` ABI v7)** -- Statically linked into `litehttpd_htaccess.so` (zero external crates, MSRV 1.75.0, `catch_unwind` FFI isolation) powering Native Edge Auth (RFC 8032 Ed25519 / outside-webroot HS256 JWT + constant-time SHA-256 API keys), RFC 9421 Ed25519 Web Bot Auth + CIDR matching, SHA-512 + PureEd25519 policy verification, O(N) `AIPolicy` classification/formatting, unified SHA-256/HMAC/MD5/SHA-1 crypto, Basic Auth/`$apr1$`/`{SHA}`, BotChallenge parsers & HTML/JS renderers, ALTCHA v1 PoW/HMAC, the quote-aware ESI streaming state machine, bounded incremental HTTP/1.1 + RFC 9112 chunked dynamic ESI parsing, and the single-pass `ap_expr` lexer/AST parser
- **Zero-Intrusion Security Observability** -- 4 KB cacheline-aligned atomic SHM page (`/run/litehttpd/metrics.shm`, Master-`mmap` `0640` with immediate `close(fd)` before `fork()`, rolling-upgrade `feature_flags` + Cachelines 6 & 7), `litehttpd-firewalld metrics [--prometheus|--json]` CLI, and opt-in non-blocking loopback HTTP `/metrics` exporter (zero IP lists exposed)
- **Native 5D Bot Defense & Pure-`std` Rust ALTCHA v1** -- `BotChallengeMode on-demand`, `RateLimit action=challenge|ban`, opt-in `BotChallengeFailLimit`, `BotChallengeConnLimit`, `BruteForceAction challenge|challenge-drop`, `[E=verifycaptcha]`, `BotChallengePreset`, `BotChallengeEscalate firewall`, `BotChallengeDebugHeader`, and zero-CDN SHA-256 `BotChallengeProvider altcha`
- **Rust Ops, Signing & Migration CLIs** -- `litehttpd-policy` (Ed25519 `keygen`/`sign`/`verify`/`manifest-gen`/`inspect` + RFC 9421 `bot-*` + `vault-touch-stamp`), `litehttpd-firewalld` (admin-only IPv4/IPv6 CIDR & single-IP `ban`/`unban`/`flush --source|--all --yes` with `SO_PEERCRED` tiering & non-overlap guards, `status [--source <src>] [--json]`, `metrics [--prometheus|--json]`), and `litehttpd-audit [--format text|json|sarif] [--strict]` (read-only 137-directive `.htaccess` structural stack, real `ap_expr`, `LHT-AI-001`, config-bounds & security-advisory auditor, **`--ols-config`** static OLS/WordPress config auditing for `LHT-OLS-001..006` & `LHT-WP-001..002`, plus `explain` subcommand)
- **If/ElseIf/Else** conditional blocks & **`Require [not] expr`** with **ap\_expr** engine (`&&`, `||`, `!`, `-f`, `-d`, `-ipmatch`, regex, functions)
- **RewriteOptions** inherit/IgnoreInherit and native/OLS RewriteEngine execution
- **IPv4/IPv6 CIDR** access control with IPv4-mapped IPv6 unwrapping (`::ffff:`), `Require ip`/`Require not ip`, `Require env`, `Require group`, `<RequireNone>`, and `Satisfy`
- **AllowOverride ∪ AllowOverrideList** category and per-directive governance filtering (AuthConfig, FileInfo, Indexes, Limit, Options + 64-token directive allowlist with fail-closed container protection)
- **HTACCESS\_VHROOT** three-level `.htaccess` merging
- **litehttpd-confconv**: Apache `httpd.conf` to OLS config converter (65+ directives, panel detection, Macro support, SSL extended)
- **readApacheConf**: Embedded Apache config parser in OLS binary (like CyberPanel/LSWS)

## Quick Start

### LiteHTTPD-Full (RPM, EL 8/9/10)

One RPM installs everything: patched OLS + litehttpd module + auto-configuration.

```bash
# Add repository and install (recommended)
curl -s https://rpms.litehttpd.com/setup.sh | bash
dnf install openlitespeed-litehttpd

# Or download RPM directly from https://rpms.litehttpd.com/
rpm -ivh openlitespeed-litehttpd-1.9.6-9.litehttpd.el9.x86_64.rpm

# Restart OLS
/usr/local/lsws/bin/lswsctrl restart
```

The RPM `%post` automatically:
- Enables the litehttpd module in `httpd_config.conf`
- Enables vhost rewrite (for WordPress permalinks)
- Adds `index.php` to indexFiles

PHP is not included — install your preferred PHP separately (lsphp from LiteSpeed repo, or php-litespeed from Remi).

### Optional: Zero-PHP Control Panel (`litehttpd-admin`, v3.4.3)

Install the independent standalone HTTPS/UDS control panel (EL 8/9/10 & Debian 13 / Ubuntu 26.04, `x86_64` & `aarch64`):

```bash
# EL 8/9/10
sudo dnf install -y litehttpd-admin

# Debian 13 / Ubuntu 26.04
sudo apt install -y litehttpd-admin

# Take over legacy port 7080 (revert anytime with --revert), start, and reveal setup token
sudo litehttpd-admin takeover-7080
sudo systemctl enable --now litehttpd-admin
sudo litehttpd-admin setup-token
```

See the full guide at [docs.litehttpd.com/ols/admin-panel/](https://docs.litehttpd.com/ols/admin-panel/).

### LiteHTTPD-Thin (stock OLS, any platform)

For stock (unpatched) OLS. Download the `.so` from [rpms.litehttpd.com](https://rpms.litehttpd.com/):

```bash
# Download module for your platform (el8/el9/el10/ubuntu22)
curl -LO https://rpms.litehttpd.com/el9/x86_64/RPMS/litehttpd_htaccess-el9-x86_64.so
cp litehttpd_htaccess-el9-x86_64.so /usr/local/lsws/modules/litehttpd_htaccess.so

# Enable module
cat >> /usr/local/lsws/conf/httpd_config.conf <<'EOF'

module litehttpd_htaccess {
    ls_enabled              1
}
EOF

# Enable rewrite in vhost (required for WordPress permalinks)
VHCONF=/usr/local/lsws/conf/vhosts/Example/vhconf.conf
sed -i '/^rewrite {/,/^}/s/enable 0/enable 1/' $VHCONF
sed -i 's/indexFiles index.html/indexFiles index.php, index.html/' $VHCONF

# Restart OLS
/usr/local/lsws/bin/lswsctrl restart
```

> **Note**: Thin mode supports all 137 directives including Native Edge Auth (`EdgeApiKey`, `EdgeApiKeyHeader`, `EdgeJwtVerify`), RFC 9421 `VerifiedBot` + `BOT_SCORE`, per-directory `AIPolicy` + `AIPolicyVerify`, Ed25519 `.htaccess` policy signing + LKG hot-reload, `Require expr`/`<RequireNone>`/`AuthGroupFile`, `AllowOverrideList`, built-in PCRE2 `RewriteRule` (`[QSD]`, `[E=verifycaptcha]`), 5D BotChallenge + Rust ALTCHA v1, and module-enforced `Options -Indexes`. Full mode adds OLS-native `RewriteEngine`, per-request `PHPConfig` (`php_value`/`php_flag`), `set_req_header`, and `readApacheConf`.

## Apache Config Conversion

LiteHTTPD provides two ways to convert Apache `httpd.conf` to OLS format, using the same parser (65+ directives, panel detection, Macro support, SSL extended):

### readApacheConf (recommended for production)

Add one line to OLS config -- Apache config is parsed **in-process** at startup (like CyberPanel/LSWS):

```
# In /usr/local/lsws/conf/httpd_config.conf:
readApacheConf /etc/httpd/conf/httpd.conf portmap=80:8088,443:8443
```

OLS starts, parses the Apache config, generates native OLS vhost/listener configs, and loads them automatically. No external tools, no fork/exec.

### litehttpd-confconv CLI (for migration, debugging, CI)

Standalone tool for manual conversion, change detection, and hot-reload:

```bash
# One-time conversion
litehttpd-confconv --input /etc/httpd/conf/httpd.conf \
                   --output /usr/local/lsws/conf/apacheconf/ \
                   portmap=80:8088,443:8443

# Check if Apache config changed (for CI/scripts)
litehttpd-confconv --check /etc/httpd/conf/httpd.conf --state /var/run/confconv.state
# Exit: 0=changed, 1=unchanged, 2=error

# Watch mode (auto-reconvert on changes)
litehttpd-confconv --watch /etc/httpd/conf/httpd.conf --interval 60 \
                   --output /usr/local/lsws/conf/apacheconf/
```

Both use the same parser. `readApacheConf` is for "set and forget" production use; the CLI is for migration previews, debugging, CI pipelines, and llstack integration.

## OLS Patches

Three patches extend OpenLiteSpeed 1.9.6 for full functionality (`Options -Indexes` 403 is enforced directly inside `litehttpd_htaccess.so`, so the legacy autoindex patch is no longer needed):

| Patch | Description |
|-------|-------------|
| `0001-lsiapi-phpconfig.patch` | Per-request PHPConfig (`php_value`/`php_flag` to lsphp), `set_req_header`, and versioned ABI handshake (`litehttpd_get_abi_info`) |
| `0002-lsiapi-rewrite.patch` | RewriteRule engine LSIAPI extensions (`parse`/`exec`/`free` with `RewriteBase` override and defense-in-depth `RewriteFile` rejection) |
| `0003-readapacheconf.patch` | Embedded Apache config parser + `readApacheConf` directive (heap-allocated config, post-parse `portmap=`) |

Apply to OLS 1.9.6 source before building:

```bash
cd openlitespeed-1.9.6/
# Copy confconv parser/writer into OLS source tree (needed by patch 0003)
cp /path/to/apacheconf_parser.{c,h} src/main/
cp /path/to/ols_config_writer.{c,h} src/main/
# Apply patches in order
patch -p1 < 0001-lsiapi-phpconfig.patch
patch -p1 < 0002-lsiapi-rewrite.patch
patch -p1 < 0003-readapacheconf.patch
```

Without patches, the module still works on stock OLS -- `RewriteRule` uses the built-in PCRE2 rewrite engine, `Options -Indexes` is enforced by the module, and `php_value`/`php_flag` degrade safely.

## Building from Source

### Requirements

- CMake >= 3.14
- GCC or Clang with C11 support
- `libpcre2-dev` / `pcre2-devel` and `pkg-config`
- `libcrypt-dev` / `libxcrypt-devel`
- Rust toolchain (only if building optional `firewalld/`)

### Build

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)

# Output:
#   build/litehttpd_htaccess.so   -- the module
#   build/litehttpd-confconv      -- the config converter
```

### Build without tests

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build build -j$(nproc)
```

## Testing

The project includes 1,296+ C/C++ tests via CTest, 104+ pure-`std` Rust unit/mutation-fuzz/UDS integration tests (`litehttpd-core`, `litehttpd-audit`, `litehttpd-firewalld`), and a 6-target Clang libFuzzer suite (`-DBUILD_FUZZING=ON`) gated in CI (`fuzz-smoke`):

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j$(nproc)

# Run all C/C++ tests (unit, property, compat, confconv, ESI, SHM, BotChallenge, concurrency, ABI)
ctest --test-dir build --output-on-failure -j$(nproc)

# Run Rust firewalld checks & tests
cargo fmt --manifest-path firewalld/Cargo.toml --check
cargo clippy --manifest-path firewalld/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path firewalld/Cargo.toml
```

### Consistency & patch checks

Verifies all 98 directive types are covered across parser, printer, executor, dirwalker, free, and generator:

```bash
bash tests/check_consistency.sh
bash tests/check_patches.sh
```

### Sanitizers (ASan + LSan + UBSan)

```bash
cmake -B build-san -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
  -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
  -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"
cmake --build build-san -j$(nproc)
ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
  ctest --test-dir build-san --output-on-failure -j$(nproc)
```

## Supported Directives

<details>
<summary>Full list of 98 supported directives</summary>

**Headers**: Header set/unset/append/merge/add/edit/edit\*, Header always set/unset/append/merge/add/edit/edit\*, RequestHeader set/unset

**PHP**: php\_value, php\_flag, php\_admin\_value, php\_admin\_flag

**Access Control**: Order, Allow/Deny from, Require all granted/denied, Require ip, Require not ip, Require env, Require valid-user, RequireAny, RequireAll, Satisfy

**Authentication**: AuthType, AuthName, AuthUserFile

**Redirects**: Redirect, RedirectMatch, ErrorDocument

**Rewrite**: RewriteEngine, RewriteBase, RewriteCond, RewriteRule, RewriteOptions (`RewriteMap` is parsed/recognized only and intentionally disabled in `.htaccess` for security; configure `RewriteMap` in native OLS vhost config)

**Conditionals**: If, ElseIf, Else, IfModule

**Content**: AddType, AddEncoding, AddCharset, AddDefaultCharset, DefaultType, ForceType, DirectoryIndex, RemoveType, AddHandler¹, SetHandler¹, RemoveHandler¹, Action¹

**Caching**: ExpiresActive, ExpiresByType, ExpiresDefault

**Environment**: SetEnv, SetEnvIf, SetEnvIfNoCase, BrowserMatch

**Containers**: Files, FilesMatch, Limit, LimitExcept

**Options**: Options

**Brute Force**: LSBruteForceProtection, LSBruteForceAllowedAttempts, LSBruteForceWindow, LSBruteForceAction, LSBruteForceThrottleDuration, LSBruteForceXForwardedFor, LSBruteForceWhitelist, LSBruteForceProtectPath

¹ *Parsed but no-op: OLS uses `scriptHandler` in vhost config instead of .htaccess handler directives. These directives are recognized and logged but do not change request handling.*

</details>

## Performance

### Benchmark Results (`v2.14.0` / OLS `1.9.6`, 8 vCPU KVM: 4C Server / 4C `wrk`, AlmaLinux 9, 5 × 20s Median, 0 Errors)

| Scenario | Apache 2.4 (`mpm_event`) | **LiteHTTPD-Full `v2.14.0`** | Stock OLS `1.9.6` |
| :--- | :--- | :--- | :--- |
| Static 4 KB (no `.htaccess`) | 72,276 RPS (`67.1 MB` RSS) | **61,353 RPS** (**`49.3 MB` RSS**, `-26.5%`) | 197,521 RPS (`46.1 MB`) |
| Static 4 KB (4-line `.htaccess`) | 62,754 RPS (P99 `1.38 ms`) | **57,036 RPS** (P99 **`1.33 ms`**, `50.4 MB`) | *N/A (ignores ACL/Header)* |
| **Static 4 KB (200-line WP `.htaccess`)** | 20,509 RPS (P99 `133.24 ms`, `87.1 MB`) | **17,313 RPS** (**P99 `4.43 ms`**, **`55.5 MB`**) | *N/A (ignores ACL/Header)* |
| `Require all denied` (`403`) | 69,531 RPS (P99 `2.36 ms`) | **63,419 RPS** (**P99 `1.23 ms`**) | *N/A (**returns 200**)* |
| `RewriteRule [R=301]` | 67,097 RPS (P99 `0.95 ms`) | **87,579 RPS** (**+30.5% vs Apache**) | 396,150 RPS (P99 `0.26 ms`) |
| Static Zstd `1.6.0` (`.lzs`, 64 KB JS) | — | **60,378 RPS** (`P50 0.740 ms`, `-83.8%` wire) | — |
| Native 5D Defense (`RateLimit` 429 / `BotChallenge`) | — | **52,748 / 50,307 RPS** (`P99 < 1.6 ms`) | — |
| TLS 1.3 PQC (`X25519MLKEM768` vs `X25519` fresh) | — | **P50 `0.816 ms` (`+0.225 ms`)**, `4,206 /s` | — |

Full tables (including Brotli/Gzip comparison and archived `v2.0.3` Linode 4C/8G WordPress PHP baseline): [docs/src/content/docs/performance/benchmark.md](docs/src/content/docs/performance/benchmark.md).

### Archived WordPress Full-Stack & Plugin Parity (v2.0.3, Linode 4C/8G EL9, PHP 8.3)

#### Functional Compatibility

| Test | Apache | OLS-Thin | OLS-Full | Stock OLS |
|------|--------|----------|----------|-----------|
| WordPress Home | ✅ 200 | ✅ 200 | ✅ 200 | ✅ 200 |
| Pretty Permalink | ✅ 200 | ✅ 200 | ✅ 200 | ✅ 200 |
| Security Headers (nosniff, X-Frame) | ✅ | ✅ | ✅ | ❌ |
| wp-config.php blocked | ✅ 403 | ✅ 403 | ✅ 403 | ❌ 200 |
| xmlrpc.php blocked | ✅ 403 | ✅ 403 | ✅ 403 | ❌ 405 |
| .htaccess blocked | ✅ 403 | ✅ 403 | ✅ 403 | ✅ 403 |
| **Pass rate** | **10/10** | **10/10** | **10/10** | **6/10** |

#### Performance

| Metric | Apache | Stock OLS | **OLS-Full (RPM)** |
|--------|--------|-----------|-------------------|
| Static RPS | 23,909 | 63,140 | **58,891** |
| PHP RPS (wp-login) | 274 | 258 | **292** |
| Permalink RPS | **69** | 1.1 | 1.1 |

#### Resource Usage (after load)

| Metric | Apache | Stock OLS | **OLS-Full (RPM)** |
|--------|--------|-----------|-------------------|
| Total Memory | 818 MB | **654 MB** | 689 MB |
| Server RSS | 618 MB | **320 MB** | 449 MB |
| Process Count | 18 | 14 | 17 |

- **OLS-Full (RPM)**: One RPM install — patched OLS + bundled module + auto-configured
- **Stock OLS**: Official OLS without .htaccess module

**Key findings**:
- OLS-Full achieves **100% Apache .htaccess compatibility** (10/10 vs Stock OLS 6/10)
- Static performance **2.5x faster than Apache** with 20% less memory
- PHP performance slightly better than Apache (292 vs 274 rps)
- Stock OLS **exposes wp-config.php** (200) — security risk without .htaccess
- Permalink rewrite is slow on all OLS engines (OLS architecture limitation)

#### WordPress Plugin Compatibility (10 plugins, .htaccess dependent)

Tested with: Wordfence, All In One WP Security, W3 Total Cache, WP Super Cache, Yoast SEO, Redirection, WPS Hide Login, Disable XML-RPC, iThemes Security, HTTP Headers

| Test | Apache | OLS-Full (RPM) |
|------|--------|----------------|
| Home (10 plugins active) | ✅ 200 | ✅ 200 |
| Pretty Permalink | ✅ 200 | ✅ 200 |
| Yoast Sitemap | ✅ 200 | ✅ 200 |
| xmlrpc blocked | ✅ 403 | ✅ 403 |
| wp-config protected | ✅ 403 | ✅ 403 |
| Security Headers | ✅ nosniff + xframe | ✅ nosniff + xframe |
| Cache Headers on JS | ✅ 2 headers | ✅ 2 headers |
| REST API | ✅ 200 | ✅ 200 |
| RSS Feed | ✅ 200 | ✅ 200 |
| **Result** | **9/9 match** | **9/9 match** |

OLS-Full produces **identical results** to Apache on all .htaccess-dependent plugin tests.

Previous benchmark (5-engine, 19 WP plugins): [tests/e2e/vps-5engine/benchmark-results.md](tests/e2e/vps-5engine/benchmark-results.md)

### PHP Performance Tuning

LiteHTTPD uses lsphp (LSAPI protocol) for PHP processing. The default OLS configuration starts a single lsphp process and forks on demand, which causes slow cold starts under load. To match Apache PHP-FPM performance, configure lsphp worker pool size:

```
# In httpd_config.conf extprocessor section:
extProcessor lsphp {
    ...
    env                     PHP_LSAPI_CHILDREN=10
    env                     PHP_LSAPI_MAX_IDLE=300
    ...
}
```

| Config | PHP RPS (wp-login.php, c=5) | Behavior |
|--------|----------------------------|----------|
| Default (`CHILDREN=1`) | ~5 rps | Fork on demand, cold start ~1s per request |
| `CHILDREN=10` | ~15-20 rps | Pre-forked pool, no cold start |
| Apache PHP-FPM (pm=dynamic) | ~16 rps | Pre-forked pool (reference) |

> **Note**: Stock OLS and LSWS may show very high PHP RPS (20K-35K) in benchmarks due to built-in page caching (LSCache). This is the cache module returning stored responses, not actual PHP execution. LiteHTTPD does not include a page cache module — use LiteSpeed Cache WordPress plugin with OLS native cache module for equivalent behavior.

## Troubleshooting

### WordPress permalinks return 404

OLS defaults to `rewrite { enable 0 }` in vhost config. The `.htaccess` RewriteRule is parsed by litehttpd but OLS's rewrite engine won't execute it unless vhost-level rewrite is enabled.

**Fix**: Edit your vhost config (e.g., `/usr/local/lsws/conf/vhosts/Example/vhconf.conf`):

```
rewrite {
  enable                  1    # <-- change from 0 to 1
  logLevel                0
}
```

Then restart OLS: `/usr/local/lsws/bin/lswsctrl restart`

### PHP files return 403 "access denied"

OLS needs a `scriptHandler` mapping PHP to lsphp. Check that your `httpd_config.conf` has:

```
scriptHandler {
    add lsapi:lsphp php    # name must match extProcessor name
}
```

And the `extProcessor lsphp` path points to the correct lsphp binary (e.g., `$SERVER_ROOT/lsphp83/bin/lsphp`).

### Directory index returns 404 (e.g., /wordpress/)

OLS default `indexFiles` only includes `index.html`. Add `index.php`:

```
index {
    indexFiles index.php, index.html
}
```

## Project

LiteHTTPD is a sub-project of [Web.Casa](https://web.casa), an AI-native open source server control panel.

Related project: **[LLStack v2.0](https://www.llstack.com/)** -- an open-source, security-first Enterprise Linux 9/10 server management panel built natively on LiteHTTPD (zero-`sudo` pure-Go privilege separation, SELinux Enforcing, built-in `.htaccess` auditing & LSCache, ALTCHA PoW, and 26 native MCP tools).

## License

This project is licensed under the GNU General Public License v3.0 -- see [LICENSE](LICENSE) for details.

OpenLiteSpeed is developed by LiteSpeed Technologies and is also GPLv3 licensed.
