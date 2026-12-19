---
title: Compatibility Results
description: Apache .htaccess compatibility results across 76 live Apache 2.4 differential & extension cases and LiteHTTPD v2.14.0 (132 directives)
---

## Current Release Coverage (LiteHTTPD v2.14.0 / OLS 1.9.6)

LiteHTTPD **v2.14.0** builds on OpenLiteSpeed **1.9.6** with **132 registered `DIR_*` directives**, zero pipeline gaps (`tests/check_consistency.sh` = `0` gaps), and **76 live Apache 2.4 differential & extension cases passing** (`67/70` exact `shared` matches + `3` documented intentional divergences + `6/6` native `litehttpd_only` extensions across 9 directive families; see [`COMPATIBILITY_SCOREBOARD.md`](https://github.com/web-casa/litehttpd/blob/main/COMPATIBILITY_SCOREBOARD.md)).

| Capability Area | LiteHTTPD-Full (v2.14.0) | LiteHTTPD-Thin | Stock OLS 1.9.6 |
|---|---|---|---|
| Registered Apache directives | **132 (`DIR_*`)** | **132 (`DIR_*`)** (LSIAPI hooks + native PCRE2 rewrite) | Rewrite subset only |
| Live Apache 2.4 differential suite | **76/76 passing** (`67/70` exact + 3 intentional + `6/6` ext) | **76/76 passing** | Fails ACL/Header/Auth |
| `Require` / `FilesMatch` / `.htpasswd` ACL | Native fail-closed 403 | Native fail-closed 403 | Ignored (returns 200) |
| `Options -Indexes` | Native 403 in-module | Native 403 in-module | Requires global vhost config |
| `RewriteEngine` / `RewriteCond` / `RewriteRule` | Native via OLS 1.9.6 patch (`0002`) | Built-in PCRE2 native rewrite engine | Partial subset |
| Per-directory `php_value` / `php_flag` | Native via LSIAPI patch (`0001`) | LSAPI env fallback | Ignored |
| `Header` (`onsuccess`/`always`), `Expires`, `AddDefaultCharset`, `ESI` | Native (Apache 2.4 semantics) | Native (Apache 2.4 semantics) | Partial |
| 5D Edge Defense (ModSec 3.0.18, ALTCHA, RFC 9421, AI Policy, PQC TLS) | Native C11 + pure-`std` Rust + BoringSSL PQC | Native C11 + pure-`std` Rust | Not built-in |

### Apache 2.4 Edge-Case Fixes Added in v2.14.0
- **Nested containers inside `<If>`**: `<Files>`, `<FilesMatch>`, `<Limit>`, `<LimitExcept>`, and nested `<If>` blocks inside `<If>`/`<ElseIf>`/`<Else>` now execute response-phase directives recursively (depth cap 16).
- **`Header` onsuccess vs `Header always` on errors**: non-`always` `Header` directives are skipped on `>= 400` error responses while `Header always` continues to emit, matching Apache `mod_headers`.
- **`RedirectMatch` query-string preservation**: `RedirectMatch` now preserves incoming query strings and inserts them before `#fragment` anchors (matching `Redirect` and Apache `mod_alias`), failing closed with `414` on overflow.
- **`AddDefaultCharset` Apache 2.4 MIME scoping & child `Off` override**: scoped strictly to `text/plain` and `text/html` without existing `charset=`, expands `On` to `iso-8859-1`, and honors child `AddDefaultCharset Off` overriding a parent `UTF-8`.

## WordPress + 19 Plugins Differential Test (Historical Cross-Engine Baseline)

Tested side-by-side against Apache 2.4 using a real WordPress site with 19 production plugins (including Wordfence, W3TC/LSCache, Yoast, and WooCommerce):

| Test | Apache 2.4 | LiteHTTPD-Full | Stock OLS | LSWS Enterprise |
|------|--------|-----------|-----------|------|
| Homepage (200) | 200 | 200 | 404 | 200 |
| wp-login.php | 200 | 200 | 200 | 200 |
| wp-admin redirect | 302 | 302 | 404 | 302 |
| .htaccess protection | 403 | 403 | 403 | 403 |
| .htpasswd protection | 403 | 403 | 404 | 403 |
| Options -Indexes | 403 | 403 | 404 | 403 |
| Require all denied | 403 | 403 | 200 | 403 |
| FilesMatch deny .bak | 403 | 403 | 200 | 403 |
| RewriteRule [R=301] | 301 | 301 | 404 | 301 |
| Header set | Yes | Yes | No | Yes |
| Cache-Control | Yes | Yes | No | Yes |
| AddCharset | Yes | Yes | No | Yes |

:::note
"LiteHTTPD-Full" refers to the Full edition (`openlitespeed-litehttpd`) with all 3 OLS patches applied. LiteHTTPD-Thin (`litehttpd`) achieves identical results for ACL, `Options -Indexes`, `Header`, `Expires`, and built-in PCRE2 `RewriteRule` execution; OLS-native `RewriteEngine` fast-path, per-request `php_value`/`php_flag`, and `readApacheConf` require the Full edition.
:::

## Cross-Engine Match Rate

| Engine | Differential Match | Compatibility Rate |
|--------|-------|------|
| **LiteHTTPD-Full** | **18/18** | **90%+ real-world rules** |
| LSWS Enterprise 6.3.5 *(historical baseline)* | 18/18 | 100% |
| Stock OLS 1.8.5 *(historical baseline)* | 8/18 | 44% |

## Pre-Migration Compatibility Check

Before migrating an existing Apache site, run `litehttpd-audit` and `litehttpd-explain` offline against your `.htaccess` tree to verify every directive and simulate critical URLs:

```bash
# Audit every .htaccess file in a site root (supports --format sarif for CI)
litehttpd-audit /var/www/html

# Dry-run a specific request path against your directory rules
litehttpd-explain --docroot /var/www/html --uri /wp-config.php --ip 203.0.113.10
```
