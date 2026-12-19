---
title: WordPress Hosting
description: Full .htaccess support for WordPress on OpenLiteSpeed
---

## The Problem

WordPress plugins generate complex `.htaccess` rules for security, caching, SEO, and image optimization. Stock OpenLiteSpeed ignores most of these directives, leaving your site unprotected and misconfigured.

:::note
Full WordPress .htaccess compatibility -- including RewriteRule execution and php_value/php_flag -- requires LiteHTTPD (Full edition, installed via `openlitespeed-litehttpd`). LiteHTTPD-Thin handles security headers, caching, and ACL directives but RewriteRule redirects and PHP INI overrides require the Full edition with OLS patches applied.
:::

## Tested with 15 Popular Plugins

LiteHTTPD has been tested with the most popular WordPress plugins that write `.htaccess` rules:

| Category | Plugins | .htaccess Directives Used |
|----------|---------|--------------------------|
| Security | All-In-One Security, Wordfence | FilesMatch, Require, Order/Deny, Files |
| Cache | W3 Total Cache, WP Super Cache, Far Future Expiry | ExpiresByType, Header set Cache-Control, AddType |
| SEO | Yoast SEO, Rank Math | Redirect, RewriteRule |
| SSL | Really Simple SSL | RewriteCond %{HTTPS}, RewriteRule [R=301] |
| Image | WebP Express, EWWW, Imagify | RewriteCond %{HTTP_ACCEPT}, AddType |
| Headers | HTTP Headers | Header set (CSP, X-Frame-Options) |
| Cache (OLS) | LiteSpeed Cache | CacheLookup, RewriteRule |
| Hide | WP Hide & Security Enhancer | RewriteRule path obfuscation |

All 15 plugins pass the compatibility test with identical behavior to Apache httpd.

## What Works Out of the Box

- WordPress permalink rewrite rules
- Security plugin IP blocking and file protection
- Cache plugin Expires and Cache-Control headers
- SEO plugin redirects and sitemap rules
- SSL/HTTPS forced redirect
- Custom error pages (ErrorDocument)
- PHP configuration (php_value, php_flag)
- Directory index settings
- File upload restrictions

## Quick Setup

```bash
# Install LiteHTTPD (Full edition) via RPM
dnf install ./openlitespeed-litehttpd-*.rpm

# Or manually install the module
cp litehttpd_htaccess.so /usr/local/lsws/modules/

# Enable in OLS config
echo 'module litehttpd_htaccess { ls_enabled 1 }' >> /usr/local/lsws/conf/httpd_config.conf

# Enable .htaccess for WordPress vhost
echo -e "allowOverride 255\nautoLoadHtaccess 1" >> /usr/local/lsws/conf/vhosts/wordpress/vhconf.conf

# Restart
/usr/local/lsws/bin/lswsctrl restart
```

## Performance vs Apache, Nginx & Stock OLS (`v2.14.2`)

Measured on **WordPress 7.2 + WooCommerce 11.4.1 + 9 heavy plugins** (Elementor, Yoast SEO, CF7, Redirection, WP Mail SMTP, UpdraftPlus, WebP Express, Redis Object Cache; 5,000 posts, 5,000+ products, 20,008 orders, 2,000 customers; identical PHP 8.3.38 32-worker pool, MariaDB 4 GiB BP, Redis 512 MiB; 30 minutes sustained heavy load per engine, ~7.85M total requests, 0% errors):

| Metric | Apache 2.4 + WP Super Cache | Nginx + `fastcgi_cache` | Stock OLS `1.9.6` + LSCache | **LiteHTTPD `v2.14.2` + LSCache** | **LiteHTTPD `v2.14.2` + 5D Defense** |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `.htaccess` 18-Check Security Gate | 18/18 PASS | 18/18 PASS *(manual port)* | **SECURITY BYPASS** *(4 ACL + 2 Header fails)* | **18/18 PASS (zero rewrite)** | **18/18 PASS (+ GPTBot `403`)** |
| Cached Full-Page P95 (200 VU) | 5.38 ms | 4.95 ms | 1.98 ms *(unguarded)* | **3.62 ms (-32.7% vs Apache)** | **3.62 ms (+0.00 ms delta)** |
| Static Compression | `gzip` | `gzip` | `br` | **`zstd` (1.6.0)** | **`zstd` (1.6.0)** |
| Web Server RSS (30m Mean) | 146.5 MB | 45.2 MB | 52.3 MB | **64.8 MB (-55.8% vs Apache)** | **67.9 MB (-53.7% vs Apache)** |
| Web Server CPU (30m Mean) | 116.3% | 52.4% | 13.1% | **42.3% (-63.6% vs Apache, -19.3% vs Nginx)** | **47.2% (lower than Nginx)** |
| 200-Line WP `.htaccess` P99 (`wrk`) | 133.24 ms | — | *N/A (ignored)* | **4.43 ms (30.1× lower P99)** | — |

See the full methodology, dynamic WordPress/WooCommerce suites, and Query Monitor / `SAVEQUERIES` bottleneck breakdown in [Benchmark Results](/performance/benchmark/#6-full-stack-wordpress-72--woocommerce-1141-five-engine-heavy-benchmark-v2142).
