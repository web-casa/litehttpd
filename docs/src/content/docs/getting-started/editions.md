---
title: Editions
description: LiteHTTPD-Thin vs LiteHTTPD-Full — choose the right edition
---

LiteHTTPD comes in two editions. Both are free and open source.

## Comparison

| | LiteHTTPD-Thin | LiteHTTPD-Full |
|-|---------------|----------------|
| **What it is** | `litehttpd_htaccess.so` module only | Module + Patched OpenLiteSpeed |
| **Install on** | Stock (unmodified) OLS | One RPM from rpms.litehttpd.com |
| **Install time** | 1 minute (copy .so) | ~1 minute via RPM repo |
| **OLS binary** | Unchanged | Replaced with patched version (module bundled) |

## Feature Comparison

| Feature | LiteHTTPD-Thin | LiteHTTPD-Full |
|---------|---------------|----------------|
| Header set/unset/append/merge/add/edit | Yes | Yes |
| Require all/ip/env, Order/Allow/Deny | Yes | Yes |
| AuthType Basic + AuthUserFile | Yes | Yes |
| FilesMatch, Files, Limit/LimitExcept | Yes | Yes |
| If/ElseIf/Else conditionals | Yes | Yes |
| Redirect, RedirectMatch | Yes | Yes |
| ErrorDocument | Yes | Yes |
| ExpiresActive/ExpiresByType/ExpiresDefault | Yes | Yes |
| AddType/ForceType/AddCharset/AddDefaultCharset | Yes | Yes |
| SetEnv/SetEnvIf/BrowserMatch | Yes | Yes |
| DirectoryIndex | Yes | Yes |
| LSBruteForceProtection | Yes | Yes |
| Options -Indexes (403 Forbidden) | Yes (module-enforced) | Yes (module-enforced) |
| **RewriteRule execution** | Built-in PCRE2 engine | **OLS native RewriteEngine (fast-path)** |
| **php_value / php_flag** | Env-var fallback | **Per-request PHPConfig to lsphp** |
| **Apache config auto-convert** | Manual (`litehttpd-confconv`) | **Automatic at startup (`readApacheConf`)** |

## When to Use Each Edition

### LiteHTTPD-Thin

Best for:
- Adding security headers, ACL, caching, `Options -Indexes`, and built-in PCRE2 `RewriteRule` execution to stock OLS
- Quick evaluation without rebuilding OLS
- Docker/container environments using official OLS images
- Hosting providers who cannot modify the OLS binary

Limitations:
- `php_value` and `php_flag` fall back to request environment variables rather than OLS per-request `PHPConfig`.
- `readApacheConf` is not available (use the standalone `litehttpd-confconv` CLI instead).

### LiteHTTPD-Full

Best for:
- Full Apache-to-OLS migration with 90%+ compatibility
- Sites needing OLS native `RewriteEngine` execution and per-request `php_value`/`php_flag`
- Production hosting replacing Apache or LSWS Enterprise (ships OLS 1.9.5 with static `zstd 1.5.7` and `libmodsecurity 3.0.17`)

Includes 3 patches applied to OLS 1.9.5 source (`Options -Indexes` 403 is enforced directly inside `litehttpd_htaccess.so` on both editions):
- **Patch 0001** (PHPConfig & ABI): Per-request `php_value`/`php_flag`, `set_req_header`, and versioned `litehttpd_get_abi_info()` handshake
- **Patch 0002** (Rewrite): Enables OLS native `RewriteEngine` execution via LSIAPI with `RewriteBase` override
- **Patch 0003** (readApacheConf): Auto-converts Apache `httpd.conf` in-process at OLS startup

## Installation

### LiteHTTPD-Thin

```bash
# Copy module to stock OLS
cp litehttpd_htaccess.so /usr/local/lsws/modules/

# Enable module
echo 'module litehttpd_htaccess { ls_enabled 1 }' >> /usr/local/lsws/conf/httpd_config.conf

# Restart
/usr/local/lsws/bin/lswsctrl restart
```

### LiteHTTPD-Full (RPM repo -- recommended)

```bash
# Add repo and install (patched OLS + bundled module)
curl -s https://rpms.litehttpd.com/setup.sh | bash
dnf install openlitespeed-litehttpd
systemctl restart lsws
```

### LiteHTTPD-Full (from source)

See [Building from Source](/development/building/) and [Patches](/development/patches/).
