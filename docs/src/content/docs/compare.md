---
title: Compare Engines
description: Feature-by-feature comparison of Apache, Stock OLS, LiteHTTPD, and LSWS Enterprise
---

## At a Glance

| | Apache httpd | Stock OLS | LiteHTTPD | LSWS Enterprise |
|-|-------------|-----------|-----------|-----------------|
| **Price** | Free | Free | **Free** | From $0 (1 domain) |
| **License** | Apache 2.0 | GPLv3 | **GPLv3** | Proprietary |
| **Source Code** | Open | Open | **Open** | Closed |
| **.htaccess Support** | Full | Partial | **90%+** | Full |
| **Architecture** | Process-per-connection | Event-driven | **Event-driven** | Event-driven |

---

## .htaccess Directive Support

| Directive Category | Apache | Stock OLS | LiteHTTPD | LSWS |
|-------------------|--------|-----------|-----------|------|
| Header set/unset/append | Yes | No | **Yes** | Yes |
| Require all denied | Yes | No (returns 200) | **Yes** | Yes |
| Options -Indexes | Yes | No (returns 404) | **Yes** | Yes |
| FilesMatch ACL | Yes | No | **Yes** | Yes |
| AuthType Basic | Yes | No | **Yes** | Yes |
| RewriteRule [R=301] | Yes | Yes (via `RewriteFile` / `autoLoadHtaccess`) | **Yes** | Yes |
| ExpiresByType | Yes | Partial | **Yes** | Yes |
| If/ElseIf/Else | Yes | No | **Yes** | Yes |
| php_value/php_flag | Yes | No | **Yes** (patch) | Yes |
| ErrorDocument | Yes | No | **Yes** | Yes |
| SetEnv/SetEnvIf | Yes | No | **Yes** | Yes |
| AddType/ForceType | Yes | Partial | **Yes** | Yes |

:::note
Stock OLS processes `.htaccess` files for RewriteRule only (via `RewriteFile`). It does not execute ACL, Header, Expires, or authentication directives. This means security-critical rules like `Require all denied` silently fail (return 200 instead of 403).
:::

---

## Performance (8 vCPU KVM: 4C Server / 4C `wrk`, AlmaLinux 9, `v2.14.0` / OLS `1.9.6`)

### Core HTTP & `.htaccess` Throughput (5 × 20s Median, 0 Errors)

| Scenario | Apache 2.4 (`mpm_event`) | **LiteHTTPD-Full `v2.14.0`** | Stock OLS `1.9.6` |
| :--- | :--- | :--- | :--- |
| Static 4 KB (no `.htaccess`) | 72,276 RPS (P99 1.00 ms) | **61,353 RPS** (P99 1.30 ms) | 197,521 RPS (P99 0.60 ms) |
| Static 4 KB (4-line `.htaccess`) | 62,754 RPS (P99 1.38 ms) | **57,036 RPS** (P99 **1.33 ms**) | *N/A — ignores Header/Expires/Options* |
| **Static 4 KB (200-line WP `.htaccess`)** | 20,509 RPS (P99 133.24 ms) | **17,313 RPS** (**P99 4.43 ms**, 30× lower) | *N/A — ignores ACL/Header/Expires* |
| `Require all denied` (`403`) | 69,531 RPS (P99 2.36 ms) | **63,419 RPS** (**P99 1.23 ms**) | *N/A — security bypass (returns 200)* |
| `RewriteRule [R=301]` | 67,097 RPS (P99 0.95 ms) | **87,579 RPS** (**+30.5% vs Apache**) | 396,150 RPS (P99 0.26 ms) |

:::caution
**Stock OLS** shows higher raw RPS on `.htaccess` tests only because it does **not** execute ACL, `Header`, `Expires`, or `Options -Indexes` directives — security rules silently fail (returning HTTP `200`). **LSWS Enterprise** *does* enforce `.htaccess` natively (closed-source commercial license); see [Benchmark Results](/performance/benchmark/) for full Zstd `1.6.0`, 5D defense, and TLS 1.3 PQC (`X25519MLKEM768`) measurements.
:::

### Resource & Tail-Latency Footprint (4 Pinned Server Cores)

| Metric | Apache 2.4 | **LiteHTTPD-Full `v2.14.0`** | Stock OLS `1.9.6` |
| :--- | ---: | ---: | ---: |
| Peak RSS (no `.htaccess` -> 200-line `.htaccess`) | 67.1 → 87.1 MB | **49.3 → 55.5 MB** (**-36% vs Apache**) | 46.1 → 48.1 MB |
| Module RSS overhead vs Stock OLS | — | **+3.2 to +7.4 MB** | — |
| 200-line `.htaccess` P99 latency | 133.24 ms | **4.43 ms** (**30.1× lower**) | *N/A (rules ignored)* |
| Default TLS 1.3 & HTTP/3 PQC (`X25519MLKEM768`) | External OpenSSL config | **Built-in (`+0.225 ms` P50)** | BoringSSL built-in |

---

## Security Feature Comparison

| Feature | Apache | Stock OLS | LiteHTTPD | LSWS |
|---------|--------|-----------|-----------|------|
| .htaccess ACL enforcement | Yes | **No** | Yes | Yes |
| .htpasswd protection | Yes | No | Yes | Yes |
| FilesMatch deny | Yes | **No (200)** | Yes (403) | Yes |
| Directory listing control | Yes | No | Yes | Yes |
| Path traversal defense | Yes | OLS engine | **Module + OLS** | Yes |
| ModSecurity | mod_security | OLS module | OLS module | Built-in |
| Anti-DDoS | External | Limited | Via OLS | Built-in |
| Brute force protection | External | No | **Built-in** | Built-in |

---

## When to Choose Each Engine

| Use Case | Recommended |
|----------|------------|
| Maximum Apache compatibility, existing infrastructure | Apache httpd |
| High performance with full .htaccess, free license | **LiteHTTPD** |
| Minimal OLS without .htaccess needs | Stock OLS |
| Enterprise support, cPanel/Plesk integration | LSWS Enterprise |
| Budget-conscious WordPress hosting | **LiteHTTPD** |
| Migrating from Apache to OLS | **LiteHTTPD** |
| Replacing paid LSWS license | **LiteHTTPD** |
| Docker/container environments where OLS binary cannot be replaced | **LiteHTTPD-Thin** |

:::note
LiteHTTPD data in the tables above represents the Full edition (`openlitespeed-litehttpd` RPM/DEB). **LiteHTTPD-Thin** (`litehttpd`) runs on unmodified stock OLS and still enforces all 135 directives — including ACLs, `Header`, `Options -Indexes`, Native Edge Auth, 5D defense, and **built-in PCRE2 `RewriteRule` execution** — while OLS-native `RewriteEngine` fast-path, per-request `php_value`/`php_flag`, static Zstd `1.6.0`, and `readApacheConf` require the Full edition.
:::
