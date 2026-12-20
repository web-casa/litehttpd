---
name: litehttpd-admin
description: Manage LiteHTTPD / OpenLiteSpeed reverse proxies, DNS-01 wildcard TLS certificates, three-way TLS/PQC audits, 5D edge defense, and local service discovery using LiteHTTPD Admin's MCP stdio server, OpenAPI 3.1 Scoped Bearer REST API, or CLI.
---

# LiteHTTPD Admin Skill

Use this skill when an AI agent or automation workflow needs to inspect or manage a LiteHTTPD + OpenLiteSpeed server through **LiteHTTPD Admin** (`litehttpd-admin`).

## 1. AI Agent Surfaces

LiteHTTPD Admin exposes three consistent control surfaces built on the same authorization, validation, and audit pipeline:

1. **MCP JSON-RPC 2.0 Stdio Server (`litehttpd-admin mcp`)** — Recommended for Claude Code, Codex, Cursor, OpenClaw, and other MCP hosts. Speaks protocol revisions `2025-03-26` and `2024-11-05`, defaults to **read-only**, and caps frame (`1 MiB`), batch (`16`), and output (`512 KiB`) sizes.
2. **Scoped Bearer REST API + OpenAPI 3.1** — Machine-readable contract served at `GET /api/v1/openapi.json` (scope `read`) and printed offline via `litehttpd-admin openapi`. Authenticate with `Authorization: Bearer lht_<8hex_id>_<43char_base64url>`.
3. **CLI (`litehttpd-admin`)** — Local operator commands for diagnostics, certificates, API tokens, OpenAPI export, and launching the MCP server.

## 2. Configuring `litehttpd-admin mcp`

### Modes & Safety Defaults

| Mode | Command | Behavior |
|---|---|---|
| **UDS (recommended)** | `litehttpd-admin mcp --uds /run/litehttpd-admin/admin.sock` | Proxies through the running daemon over local Unix socket with `SO_PEERCRED` verification (server logs HTTP API audit entries, and MCP emits structured JSON audit events on `stderr` with actor `mcp-api`). |
| **HTTPS + Bearer token** | `litehttpd-admin mcp --url https://127.0.0.1:9443 --token-file /path/to/token` | Uses a least-privilege scoped API token against the HTTPS API (server logs HTTP API audit entries, and MCP emits structured JSON audit events on `stderr` with actor `mcp-api`). Never pass plaintext tokens on the command line. |
| **Offline direct** | `litehttpd-admin mcp --direct --config /etc/litehttpd-admin/admin.json` | Operates directly on local state when the daemon is unavailable; appends audit events directly to `audit.ndjson` with actor `mcp-local-uid:<uid>`. |

- **Read-only by default**: `--read-only=true` hides and fail-closed blocks all write tools even if a client invokes them directly by name (denied calls are still audited).
- **Explicit write opt-in**: Add `--allow-write` only when you intentionally want the agent to create proxies, issue certificates, or update 5D defense policies.

### Sample MCP Client Config (Claude Code / Codex / Cursor / OpenClaw)

Read-only UDS configuration (recommended default):

```json
{
  "mcpServers": {
    "litehttpd-admin": {
      "command": "litehttpd-admin",
      "args": [
        "mcp",
        "--uds",
        "/run/litehttpd-admin/admin.sock"
      ]
    }
  }
}
```

Write-enabled HTTPS configuration using a scoped token file (avoid committing token files):

```json
{
  "mcpServers": {
    "litehttpd-admin": {
      "command": "litehttpd-admin",
      "args": [
        "mcp",
        "--url",
        "https://127.0.0.1:9443",
        "--token-file",
        "/etc/litehttpd-admin/agent.token",
        "--allow-write"
      ]
    }
  }
}
```

### Exposed MCP Tools & Resources

**Read-only tools (16 — always available):**
- `litehttpd_doctor` — Environment and health diagnostics
- `litehttpd_list_sites` — Managed, imported, and external sites
- `litehttpd_list_proxies` — Reverse proxy sites and upstream mappings
- `litehttpd_discover_ports` — Local listening ports with systemd cgroup unit correlation
- `litehttpd_discover_containers` — Opt-in Docker/Podman port discovery (default OFF)
- `litehttpd_audit_tls` — Three-way TLS & PQC (`X25519MLKEM768`) consistency audit (supports `check_ocsp` for online RFC 6960 verification)
- `litehttpd_probe_upstream` — Upstream reachability probe (`HEAD 501` falls back to `GET`)
- `litehttpd_test_sse` — Verify incremental SSE streaming without buffering
- `litehttpd_test_ws` — RFC 6455 WebSocket upgrade verification
- `litehttpd_audit_htaccess` — Audit a site's `.htaccess` compatibility
- `litehttpd_tail_logs` — Tail `error`, `access`, `admin`, or `audit` logs
- `litehttpd_rtreport` — Read aggregated OLS native `RTReport` telemetry across active workers
- `litehttpd_health_status` — Read active upstream health monitor status and 24-hour (`288 × 5m`) availability metrics
- `litehttpd_list_snapshots` — List stored OpenLiteSpeed configuration snapshots
- `litehttpd_diff_snapshot` — Compute a bounded Myers unified diff between a stored snapshot and disk
- `litehttpd_list_alerts` — List recent redacted alert delivery history entries

**Write tools (3 — require `--allow-write`):**
- `litehttpd_create_proxy` — Create a reverse proxy (supports route-level `strip_prefix`; `dry_run: true` previews with zero state mutation)
- `litehttpd_issue_cert` — Issue/renew HTTP-01 or DNS-01 certs (supports `staging` and `email` overrides; `dry_run: true` runs `preflight_only` checks)
- `litehttpd_update_defense` — Update 5D edge defense policy (`dry_run: true` previews with zero state mutation)

**MCP resources (3):**
- `litehttpd://openapi.json` (`application/json`)
- `litehttpd://doctor` (`application/json`)
- `litehttpd://sites` (`application/json`)

## 3. Least-Privilege Scoped Bearer Token Guide

Tokens have the format `lht_<8hex_id>_<43char_base64url>` (256-bit random body, stored only as SHA-256 hash, max 64 active tokens, default 90-day TTL).

| Scope | Permitted Operations | Explicitly Excluded |
|---|---|---|
| `read` | Non-sensitive read views (`dashboard`, `metrics`, `sites`, `proxies`, `certs`, redacted `dns-providers`, `discover/*`, `openapi.json`, `defense/policy`) | Raw logs, audit logs, raw vhosts, active network probes |
| `diag:read` | Active probes (`diag/probe`, `diag/sse`, `diag/ws`, `diag/tls`), logs, audit logs, `.htaccess` read/audit, raw vhost, `firewalld/status` | Any state-mutating write |
| `proxy:write` | Site/proxy CRUD, quick proxy, site toggles, routes, site `.htaccess` writes | Global OLS `ServerConfig`, listeners, extapps, snapshot rollback, global reload/restart |
| `cert:write` | Issue/renew certificates using already-configured DNS providers, bind site SSL | Creating/editing/deleting DNS providers (prevents arbitrary webhook injection) |
| `defense:write` | Site 5D defense policy updates, `firewalld` ban/unban | Global OLS config and API token management |
| `admin` | Global OLS config, DNS provider CRUD, panel security settings, token creation/revocation (implies all scopes above) | Password changes and session logout |

### Why Password Changes Are `session_only`

- `POST /api/v1/auth/password` and `POST /api/v1/auth/logout` strictly require an interactive browser session cookie (`litehttpd_admin_session`) plus `X-CSRF-Token` and reject every Bearer token (including `admin`).
- Whenever an `Authorization` header is present on a request, authentication **never** falls back to the session cookie; invalid, expired, or revoked Bearer tokens always fail closed with `401 Unauthorized`.
- All scopes are **instance-wide** for Bearer API tokens in LiteHTTPD Admin `v3.4.0`. Interactive browser users now support **Schema v2 Multi-Admin RBAC** (`admin`, `operator`, `viewer`) with explicit `site_scope_mode: all | restricted` and `allowed_sites`. Issue separate, short-lived Bearer tokens with the narrowest scope each agent needs.

## 4. End-to-End Recipes

### A. Discover Local Services

1. Call `litehttpd_discover_ports` to enumerate listening ports and correlated systemd units (`service`/`scope`).
2. Only if the administrator explicitly enabled `container_discovery: true` in `admin.json`, call `litehttpd_discover_containers` to inspect mapped Docker/Podman ports. Note whether the binding confidence is `exact` or `wildcard_bind`.

### B. Create an AI Streaming Reverse Proxy (`ai-chat` / `mcp`)

1. Probe the upstream first with `litehttpd_probe_upstream` (`{"url": "http://127.0.0.1:8080"}`).
2. Run a zero-mutation preview with `litehttpd_create_proxy`:

```json
{
  "name": "ai-gateway",
  "domain": "ai.example.com",
  "upstream": "http://127.0.0.1:8080",
  "profile": "ai-chat",
  "force_https": true,
  "dry_run": true
}
```

(Use `"profile": "mcp"` for remote MCP streaming endpoints.)
3. After reviewing the preview, re-run with `"dry_run": false` (requires `--allow-write` or a `proxy:write` Bearer token).

### C. Issue a DNS-01 Wildcard Certificate (`*.example.com` + `example.com`)

1. Ensure an administrator (browser session or `admin` token) has already created the DNS provider (`cloudflare`, `aliyun`, `dnspod`, `route53`, `hetzner`, `porkbun`, `digitalocean`, or `webhook`).
2. Run preflight validation first with `litehttpd_issue_cert`:

```json
{
  "domains": ["*.example.com", "example.com"],
  "challenge": "dns-01",
  "dns_provider_id": "dp_0123456789abcdef",
  "site": "ai-gateway",
  "dry_run": true
}
```

3. Review the `preflight_only` result, then re-run with `"dry_run": false`. Both TXT records are tracked individually and cleaned up via the provider record ID even on cancellation or restart recovery.

### D. Three-Way TLS & PQC Audit (`X25519MLKEM768`)

Call `litehttpd_audit_tls`:

```json
{
  "domain": "ai.example.com",
  "check_hsts": true
}
```

For wildcard certificates, pass an explicit concrete `"sni"` hostname (e.g., `"app.example.com"`). Inspect `disk`, `local`, and `public` fingerprints, `status` (`ok`, `warn`, or `error`), `disk_local_match`, `local_public_match`, chain trust, expiry, and each endpoint's `pqc_negotiated` and `pqc_support` (`negotiated`, `supported`, `unsupported`, or `unknown`). Note that certificate verification checks hostname, validity window, and chain trust — it does not perform online OCSP/CRL revocation checks.

### E. Verify SSE Streaming Buffers & WebSockets

- Call `litehttpd_test_sse` with `{"url": "https://ai.example.com/v1/chat/completions", "duration_ms": 5000}` to verify incremental chunks arrive without response buffering (`healthy: true`, `buffered: false`, `event_times_ms`).
- Call `litehttpd_test_ws` with `{"url": "wss://ai.example.com/ws"}` to verify RFC 6455 upgrade negotiation.

## 5. Security Notes

- **Container socket threat model (default OFF)**: Connecting directly to a raw Docker or Podman socket grants engine-equivalent kernel privilege. Although LiteHTTPD Admin restricts requests at the application layer to read-only `GET /containers/json` (2s timeout, 2 MiB cap, no `Env`/`Mounts`), this does not replace a dedicated read-only socket proxy. Keep `container_discovery: false` unless explicitly needed.
- **`dry_run` semantics**: `litehttpd_create_proxy` and `litehttpd_update_defense` with `dry_run: true` guarantee zero business configuration mutations and no OLS reloads (while still appending structured audit entries). `litehttpd_issue_cert` with `dry_run: true` returns `preflight_only` after checking parameters, provider existence, and current cert metadata — it never creates an ACME order or modifies DNS records (while still appending structured audit entries).
- **MCP audit trail**: In `--uds` / `--url` API mode, MCP emits structured JSON audit events (without secrets) to `stderr` (`actor: "mcp-api"`), complementing server-side HTTP API audit entries in `audit.ndjson`. In `--direct` mode, MCP writes audit events directly to `audit.ndjson` (`actor: "mcp-local-uid:<uid>"`).
- **Outbound SSRF protections**: DNS provider APIs, public webhooks, alert channels (`webhook`/`slack`/`discord`/`telegram`/`smtp`), and public TLS/OCSP audits enforce global-unicast public-only IP dialing (`PolicyPublicOnly`), disable environment proxies, and forbid redirects. Internal webhooks require explicit `allow_loopback: true` and are restricted to `127.0.0.1` / `::1`.

## 6. v3.4.0 CLI Subcommands & Security Contracts

### v3.4.0 Governance, Edge Auth & Ecosystem
- **`litehttpd-admin reset-totp --user <name> [--config ...]`** — Local root recovery command to disable TOTP 2FA, clear recovery codes, and immediately revoke all active sessions for `<name>` across processes (`sessions.lock`).
- **RFC 6238/4226 TOTP 2FA & Active Sessions**: Pure-stdlib SVG QR enrollment (ISO/IEC 18004), 8×80-bit single-use recovery codes, isolated `auth_totp.key` AES-256-GCM vault, two-stage MFA login with anti-replay step tracking, active session inspection, per-session revoke, and `POST /api/v1/auth/sessions/revoke-others`.
- **Schema v2 Multi-Admin RBAC**: Supports `admin`, `operator`, and `viewer` roles with explicit `site_scope_mode: all | restricted` and `allowed_sites`, fail-closed last-admin deletion/demotion protection, and mandatory **135-route** `AccessPolicy` enforcement. Non-admin operator views never call admin-only `/api/v1/ols/listeners`.
- **Native Edge Auth Access Lists (`EdgeApiKey` / `EdgeApiKeyHeader` / `EdgeJwtVerify`)**: Generates managed `# BEGIN LITEHTTPD-EDGE-AUTH` `.htaccess` blocks executed by `litehttpd_htaccess.so` + Rust `litehttpd-core` ABI v7 (Ed25519 `eddsa:pub:`, outside-webroot `hs256:file:` confined to `<olsRoot>/conf` and `/etc/litehttpd`, constant-time SHA-256 key verification, LSCache isolation, SHM v4 `LHTak4` per-key rate limiting, and Metrics SHM `CL10`).
- **8 Built-In DNS-01 Providers**: Adds **Hetzner Cloud DNS** (`api.hetzner.cloud/v1` RRSet API), **Porkbun v3**, and **DigitalOcean v2** alongside Cloudflare, Aliyun, DNSPod, Route53, and Generic Signed Webhook.
- **135 OpenAPI 3.1.0 Routes**: Expanded from 119 to **135** routes (preserving **19** MCP tools: 16 read-only default + 3 opt-in write).

## 7. v3.3.0 CLI Subcommands & Security Contracts

### New CLI Commands
- `litehttpd-admin config export [--config ...] [--out <path>]` — Export a sanitized, typed `BundleV1` JSON file (no raw OLS configs, executable paths, includes, or secrets).
- `litehttpd-admin config import --file <path> [--config ...] [--dry-run] [--credential-policy keep_existing|require_reenter|clear] [--overwrite <site1,site2>] [--json]` — Strictly validates `BundleV1` (rejecting unknown fields such as raw `ols_configs`), previews diffs with a token bound to `{bundle_sha256, target_etags, overwrite_sites, expires_at}`, and applies under strict lock order `access_lists.lock -> sites.lock -> olsconf.lock -> alerts.lock`.
- `litehttpd-admin php list [--config ...] [--json]` — Safely probes compile-time allowlisted LSPHP binaries under `ols_root` (`os.OpenRoot`, non-symlink, trusted owner, non-world-writable) and lists global LSAPI pools.

### New v3.3.0 Security Contracts
- **OLS-Native Access Lists**: Enforced via `vhconf.conf` `realm` + `context` `accessControl` (works across `proxy`/`static`/`lsapi`/`fcgi` contexts with zero C11 changes). Authentication files live outside web roots at `<olsRoot>/conf/vhosts/<site>/lht_access.htpasswd` (`0:<workerGID> 0640`, parent `0750`), hashed with pure-stdlib SHA-512 crypt (`$6$`). Strict modes: `IP Only`, `Auth-or-API-Key Only`, or `IP AND Auth`; sub-path prefixes normalize to trailing `/`.
- **Domain-Isolated Alerts Vault**: Alert channel credentials (`webhook`, `telegram`, `slack`, `discord`, `smtp`) are sealed in `alerts.enc.json` using an isolated master key `alerts.key` and AAD prefix `alert:` — completely separated from DNS-01's `secrets.key` / `dns_providers.enc.json` to prevent cross-file rotation tearing.
- **DNSPod & Route53 DNS-01 Providers**: `dnspod` supports Tencent Cloud API v3 (`TC3-HMAC-SHA256`) with explicit `region: "cn" | "intl"` (read-only auth check). `route53` uses AWS SigV4 (`AWS4-HMAC-SHA256`), serializes local writes with `route53_rrset.lock`, paginates `ListResourceRecordSets`, preserves TTL/sibling TXT values, and fails closed on non-Simple routing policies.
- **RFC 6960 OCSP Verification**: Stapled OCSP responses are verified locally when present; enabling `check_ocsp: true` triggers bounded online OCSP checks via `netguard.ValidateOCSPURL` (`PolicyPublicOnly`, pinned IP, no proxy/redirects, 3s timeout, 256 KiB cap) with full `ResponderID`, delegated `id-kp-OCSPSigning` EKU, signature, and freshness validation.
- **Authenticated Prometheus Endpoint**: The sole Prometheus exposition endpoint is `GET /api/v1/metrics/prometheus` (requires `ScopeRead`; no unauthenticated `/metrics` is exposed). Cardinality caps (`VHost ≤ 128`, `ExtApp ≤ 128`, `Backend ≤ 256`, `Cert ≤ 256`, label `≤ 128B`, body `≤ 1 MiB`) omit high-cardinality URI/client-IP labels.
- **Crash-Recovery Journal**: `olsconf.ApplyMulti` persists `olsconf_tx_journal.json` (`staging -> committing -> verifying -> done`). On startup, `RecoverPendingMultiTx()` rolls back interrupted commits or fails closed (`recovery_blocked: true` in `GET /api/v1/health`).
