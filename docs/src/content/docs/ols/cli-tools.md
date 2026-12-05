---
title: Operational CLI Toolchain
description: All 6 bundled zero-dependency CLIs shipped with LiteHTTPD RPM and DEB packages.
---

Both `openlitespeed-litehttpd` (Full) and `litehttpd` (Thin) RPM/DEB packages install **6 operational CLI tools** into `/usr/local/lsws/bin/` (symlinked to `/usr/bin/`):

| Tool | Language | Purpose |
| :--- | :--- | :--- |
| `litehttpd-explain` | C11 + Rust `litehttpd-core` | Offline `.htaccess` request simulator & CI assertion CLI (zero OLS runtime, zero network) |
| `litehttpd-audit` | Pure-`std` Rust | Recursive `.htaccess` compatibility & security auditor (`text` / `json` / `sarif` output) |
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

## 2. `litehttpd-audit` — Migration & Security Auditor

```bash
# Scan a document root and emit SARIF for GitHub Code Scanning
litehttpd-audit --format sarif /var/www/html > litehttpd-audit.sarif

# Strict mode fails non-zero on unsupported directives or container errors
litehttpd-audit --strict /var/www/html/.htaccess
```

## 3. `litehttpd-policy` — Ed25519 Signing & RFC 9421 Bot Keys

See [Policy Integrity (Ed25519)](/directives/policy-integrity/) and [Verified Bot Auth (RFC 9421)](/directives/verified-bot-auth/) for full keygen, signing, manifest generation, and verification examples.

## 4. `litehttpd-firewalld` — Escalation Daemon & Metrics

Disabled by default (`systemctl enable --now litehttpd-firewalld` to opt in). Also serves as the zero-dependency SHM metrics reader:

```bash
litehttpd-firewalld metrics --prometheus
litehttpd-firewalld metrics --json
```

See [Firewall Integration](/ols/firewall/) and [Metrics](/ols/metrics/).
