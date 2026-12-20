---
title: Operational CLI Toolchain
description: All 6 bundled zero-dependency CLIs shipped with LiteHTTPD RPM and DEB packages.
---

Both `openlitespeed-litehttpd` (Full) and `litehttpd` (Thin) RPM/DEB packages install **6 operational CLI tools** into `/usr/local/lsws/bin/` (symlinked to `/usr/bin/`):

| Tool | Language | Purpose |
| :--- | :--- | :--- |
| `litehttpd-explain` | C11 + Rust `litehttpd-core` | Offline `.htaccess` request simulator & CI assertion CLI (zero OLS runtime, zero network) |
| `litehttpd-audit` | Pure-`std` Rust | Recursive `.htaccess` & scoped OLS/WordPress config auditor (`--ols-config`, `text` / `json` / `sarif`) |
| `litehttpd-policy` | Pure-`std` Rust | Ed25519 `.htaccess` policy signing (`keygen`/`sign`/`verify`/`manifest-gen`) & RFC 9421 bot signing (`bot-keygen`/`bot-sign`/`bot-verify-bundle`) |
| `litehttpd-firewalld` | Pure-`std` Rust | Optional privilege-separated firewall escalation daemon (`nftables`/`iptables`) & Prometheus/JSON SHM metrics exporter |
| `litehttpd-confconv` | C11 | Apache `httpd.conf` → OpenLiteSpeed `httpd_config.conf` / `vhconf.conf` converter |
| `litehttpd-update-verified-bots` | POSIX Shell | Automated HTTPS supply-chain updater for `/etc/litehttpd/verified-bots.conf` |

## 1. `litehttpd-explain` — Offline Policy Simulator & CI Assertions

Links the exact compiled `litehttpd_core_objs` + Rust `litehttpd-core` against an in-memory LSIAPI session. Ideal for testing `.htaccess` changes in CI before deploying to production:

```bash
# Assert wp-config.php returns 403 and CSP header is set
litehttpd-explain \
  --root /var/www/html \
  --uri /wp-config.php \
  --expect-status 403

# Assert AI Policy + Verified Bot Auth decision in JSON format
# (v3.4.0+ also includes inline Apache 2.4 intentional parity divergence annotations
#  such as AUTH-08/AUTH-13/HDR-05/REDIRECT-FRAG and offline Edge Auth simulation)
litehttpd-explain \
  --root /var/www/html \
  --uri /articles/2026 \
  --ip 66.249.66.1 \
  --ua "Mozilla/5.0 (compatible; Googlebot/2.1)" \
  --bot-bundle /etc/litehttpd/verified-bots.conf \
  --expect-status 200 \
  --expect-verified-bot googlebot \
  --expect-bot-score-max 0 \
  --format json
```

## 2. `litehttpd-audit` — Migration, Security & OLS Config Auditor

```bash
# Scan a document root and emit SARIF for GitHub Code Scanning
litehttpd-audit --format sarif /var/www/html > litehttpd-audit.sarif

# Strict mode fails non-zero on unsupported directives or container errors
litehttpd-audit --strict /var/www/html/.htaccess

# Audit OLS httpd_config.conf, referenced vhost/admin configs, and WordPress roots (v3.0.0+)
litehttpd-audit --ols-config /usr/local/lsws/conf/httpd_config.conf \
  --server-root /usr/local/lsws \
  --wp-root /var/www/example.com \
  --format text
```

### OLS & WordPress Static Audit Rules (`--ols-config`)

Include-aware, path-confined auditing supports `httpd_config.conf`, `vhconf.conf`, `admin_config.conf`, and optional `--server-root <dir>` / repeatable `--wp-root <dir>` flags (output: `text`, `json`, or `sarif`):

| Rule ID | Description |
| :--- | :--- |
| `LHT-OLS-001` | LSAPI `persistConn=1` worker starvation risk in multi-worker OLS |
| `LHT-OLS-002` | External processor backlog exceeds OpenLiteSpeed `100` clamp limit |
| `LHT-OLS-003` | Missing LiteHTTPD module or virtual host `.htaccess` override setting |
| `LHT-OLS-004` | Legacy PHP WebAdmin listening on port `7080` (advisory) |
| `LHT-OLS-005` | Missing explicit `configFile` or literal include referenced by OLS configuration |
| `LHT-OLS-006` | OpenLiteSpeed 1.9.6 Gzip / Brotli / Zstd compression tiering or CPU-cost optimization finding |
| `LHT-WP-001` | WordPress `qsCache=1` enabled without excluding search query (`?s=`) |
| `LHT-WP-002` | WordPress `wp-content/uploads/` PHP execution guard status |

## 3. `litehttpd-policy` — Ed25519 Signing & RFC 9421 Bot Keys

See [Policy Integrity (Ed25519)](/directives/policy-integrity/) and [Verified Bot Auth (RFC 9421)](/directives/verified-bot-auth/) for full keygen, signing, manifest generation, and verification examples.

## 4. `litehttpd-firewalld` — Escalation Daemon & Metrics

Disabled by default (`systemctl enable --now litehttpd-firewalld` to opt in). Also serves as the zero-dependency SHM metrics reader:

```bash
litehttpd-firewalld metrics --prometheus
litehttpd-firewalld metrics --json

# Dynamic whitelist management (v3.3.0+, admin only)
litehttpd-firewalld allow 203.0.113.10 --note "monitoring" [--force]
litehttpd-firewalld unallow 203.0.113.10
litehttpd-firewalld whitelist [--json]
```

See [Firewall Integration](/ols/firewall/) and [Metrics](/ols/metrics/).

## 5. `litehttpd-admin` — Zero-PHP Control Panel & Agent CLI (Optional Package)

When the independent optional `litehttpd-admin` package (`v3.1.0+`) is installed, it provides both daemon management and **agent-friendly JSON CLI** subcommands:

```bash
# Panel lifecycle & auth
sudo litehttpd-admin takeover-7080            # Switch port 7080 from legacy WebAdmin
sudo litehttpd-admin takeover-7080 --revert   # Restore backed-up admin_config.conf
sudo litehttpd-admin setup-token              # Print one-time initial setup token
sudo litehttpd-admin reset-setup              # Re-enable setup / clear lockout
sudo litehttpd-admin reset-password           # Reset admin password locally
sudo litehttpd-admin reset-totp --user admin  # Disable TOTP 2FA & revoke sessions (v3.4.0+)
sudo litehttpd-admin status                   # Show daemon & embedded UI status
sudo litehttpd-admin version                  # Show version & release_webui flag

# Agent-friendly JSON CLI (v3.1.0+)
sudo litehttpd-admin proxy add chat.example.com 127.0.0.1:8080 \
  --profile ai-chat --streaming --https auto --dry-run --json
sudo litehttpd-admin proxy list --json
sudo litehttpd-admin proxy test chat.example.com --sse --json
sudo litehttpd-admin proxy test ws.example.com --ws --json
sudo litehttpd-admin sites list --json
sudo litehttpd-admin doctor --json            # Read-only store open + live PQC & capability check

# Config bundle export/import, PHP detection, OpenAPI & MCP (v3.2.0 / v3.3.0)
sudo litehttpd-admin config export --out litehttpd-bundle.json
sudo litehttpd-admin config import --file litehttpd-bundle.json --dry-run \
  --credential-policy keep_existing --json
sudo litehttpd-admin php list --json          # Safe os.OpenRoot + lsphp -v probe
sudo litehttpd-admin openapi                  # Emit 135-route OpenAPI 3.1.0 JSON
sudo litehttpd-admin mcp --read-only=true     # 19 MCP tools (16 read-only default + 3 opt-in write)
```

See the full [`litehttpd-admin` guide](/ols/admin-panel/) for installation, Paper Grid UI views, and security details.
