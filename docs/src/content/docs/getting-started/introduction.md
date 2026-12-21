---
title: Introduction
description: What is LiteHTTPD and how its dual-track C11 + Rust architecture powers .htaccess and edge defense on OpenLiteSpeed.
---

LiteHTTPD is an open-source Apache `.htaccess` compatibility and native edge-defense engine for [OpenLiteSpeed](https://openlitespeed.org/). It combines a thin C11 LSIAPI module (`litehttpd_htaccess.so`), a zero-external-crate pure-`std` Rust security core (`litehttpd-core`, **ABI v7**), and (in the Full edition) 3 zero-offset patches against OpenLiteSpeed `1.9.6`.

Together, they implement **137** `DIR_*` directive types (0 consistency gaps across parser, printer, executor, and generator; **76/76** conformance cases passing: 70 shared Apache 2.4 differential + 6 native extensions) alongside Native Edge Auth (`EdgeApiKey`, `EdgeApiKeyHeader`, `EdgeJwtVerify`), 5D `BotChallenge`, ALTCHA v1 PoW, `AIPolicy`, RFC 9421 Web Bot Auth, Ed25519 `.htaccess` policy signing, and default **Post-Quantum TLS 1.3 & HTTP/3 (`X25519MLKEM768`)**.

## Why LiteHTTPD?

OpenLiteSpeed is fast, free, and lightweight — but stock OLS does not natively process `.htaccess` directives such as `Require`, `FilesMatch`, `Header`, `Options -Indexes`, `ExpiresByType`, or `php_value`. Applications like WordPress, WooCommerce, Laravel, and Drupal rely on `.htaccess` for both security boundaries and routing.

| Feature | Apache httpd 2.4 | Stock OLS 1.9.6 | LiteHTTPD `v2.14.0` |
| :--- | :--- | :--- | :--- |
| Live Apache 2.4 differential suite | Baseline | Fails ACL/Header/Auth | **76/76 passing (`137` `DIR_*` types)** |
| `RewriteRule [R=301]` *(OLS 1.9.6, 4C pinned)* | 67,097 RPS | 396,150 RPS | **87,579 RPS (+30.5% vs Apache)** |
| 200-line WP `.htaccess` P99 *(4C pinned)* | 133.24 ms | *Rules ignored* | **4.43 ms (30.1× lower tail latency)** |
| Peak RSS under 200-line `.htaccess` | 87.1 MB | 48.1 MB *(rules ignored)* | **55.5 MB (-36.3% vs Apache)** |
| Native 5D Defense, Static Zstd `1.6.0` & PQC TLS | External modules | Partial / missing | **Built-in (`X25519MLKEM768` `+0.225 ms`)** |

*All latency, throughput, and memory measurements are from the reproducible [v2.14.0 / OLS 1.9.6 CPU-pinned benchmark](/performance/benchmark/).*

## How It Works

`litehttpd_htaccess.so` hooks into OpenLiteSpeed across request and response phases:

1. **Request phase (`URI_MAP` / `HTTP_AUTH`)** — evaluates early RFC 9421 `VerifiedBot` + `BOT_SCORE`, walks `.htaccess` files from document root to request path with mtime caching and `AllowOverride`/`AllowOverrideList` filtering, verifies optional Ed25519 signatures, and executes ACLs, `Options -Indexes`, `AIPolicy`, `BotChallenge`, `RateLimit`, redirects, native `RewriteRule`, and `php_value`.
2. **Response phase (`SEND_RESP_HEADER` / stream filter)** — applies `Header`, `Expires`/`Cache-Control`, `Content-Signal` / RSL headers, `Content-Type` overrides, and ESI stream processing.

## LiteHTTPD-Full vs LiteHTTPD-Thin

- **LiteHTTPD-Full** (`openlitespeed-litehttpd`, recommended): bundles `litehttpd_htaccess.so`, 6 operational CLIs, and OpenLiteSpeed `1.9.6` with 3 zero-offset patches (`php_value`/`php_flag`, native `RewriteEngine`, `readApacheConf`), plus static `zstd 1.6.0`, `libmodsecurity 3.0.18`, `BoringSSL 0.20260713.0` (`X25519MLKEM768` PQC), and static `admin_php`.
- **LiteHTTPD-Thin** (`litehttpd`): standalone module + 6 CLIs for stock OpenLiteSpeed `>= 1.7.0`. Supports ACLs, `Options -Indexes`, headers, auth, expires, built-in PCRE2 `RewriteRule`, `AIPolicy`, `VerifiedBot`, and 5D `BotChallenge` without replacing the OLS binary (OLS-native `RewriteEngine` fast-path and per-request `php_value` require Full).

See [Editions](/getting-started/editions/) and [Installation](/getting-started/installation/) to get started on EL 8/9/10 (`x86_64` & `aarch64`) or Debian 13 / Ubuntu 26.04 (`amd64` & `arm64`).

## Project & Control Panel Ecosystem

LiteHTTPD is a sub-project of [Web.Casa](https://web.casa), an open-source server control panel.

If you want a turnkey, security-first Enterprise Linux (EL 9/10) web hosting panel powered natively by LiteHTTPD, check out **[LLStack v2.0](https://www.llstack.com/)** — featuring pure-Go zero-`sudo` privilege separation, SELinux Enforcing, built-in LiteHTTPD `.htaccess` auditing & LSCache management, local ALTCHA PoW, and native MCP orchestration. See the [Control Panels guide](/ols/control-panels/) for setup details.
