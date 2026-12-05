---
title: Compatibility Results
description: Apache .htaccess compatibility results across 4 web engines and LiteHTTPD v2.12.2 (132 directives)
---

## Current Release Coverage (LiteHTTPD v2.12.2 / OLS 1.9.5)

LiteHTTPD **v2.12.2** builds on OpenLiteSpeed **1.9.5** with **132 registered `DIR_*` directives**, zero pipeline gaps (`tests/check_consistency.sh` = `0` gaps), and pure-`std` Rust parsers for `.htaccess`, `ap_expr`, ESI streams, and cryptographic edge defense.

| Capability Area | LiteHTTPD-Full (v2.12.2) | LiteHTTPD-Thin | Stock OLS 1.9.5 |
|---|---|---|---|
| Registered Apache directives | **132 (`DIR_*`)** | 116 (LSIAPI hooks) | Rewrite subset only |
| `Require` / `FilesMatch` / `.htpasswd` ACL | Native fail-closed 403 | Native fail-closed 403 | Ignored (returns 200) |
| `Options -Indexes` | Native 403 in-module | Native 403 in-module | Requires global vhost config |
| `RewriteEngine` / `RewriteCond` / `RewriteRule` | Native via OLS 1.9.5 patch | Delegated to OLS | Partial subset |
| Per-directory `php_value` / `php_flag` | Native via LSIAPI patch | Not supported | Ignored |
| `Header`, `Expires`, `LSCache`, `ESI` | Native | Native | Partial |
| 5D Edge Defense (ModSec, ALTCHA, RFC 9421, AI Policy) | Native C11 + Rust | Native C11 + Rust | Not built-in |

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
"LiteHTTPD-Full" refers to the Full edition (`openlitespeed-litehttpd`) with all 3 OLS patches applied. LiteHTTPD-Thin (`litehttpd`) achieves identical results for ACL, `Options -Indexes`, `Header`, and `Expires` tests, while full `RewriteRule` and `php_value` forwarding require the Full edition.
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
