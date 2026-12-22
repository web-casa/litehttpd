---
title: 简介
description: 了解 LiteHTTPD 的双轨 C11 + Rust 架构如何为 OpenLiteSpeed 带来 137 条 .htaccess 指令与原生边缘防御。
---

LiteHTTPD 是面向 [OpenLiteSpeed](https://openlitespeed.org/) 的开源 Apache `.htaccess` 兼容与原生边缘防御引擎，由精简 C11 LSIAPI 模块（`litehttpd_htaccess.so`）、零外部依赖纯 `std` Rust 安全内核（`litehttpd-core`，**ABI v7**），以及 Full 版中针对 OpenLiteSpeed `1.9.6` 的 3 个零偏移补丁共同组成。

当前 `v3.4.3` 支持 **137** 种 `DIR_*` 指令类型（解析器、打印器、执行器与生成器 0 缺口；**76/76** 真实 Apache 2.4 差分一致性与扩展套件全通过），并原生内置边缘鉴权（`EdgeApiKey`/`EdgeApiKeyHeader`/`EdgeJwtVerify`）、5D `BotChallenge`、ALTCHA v1 PoW、`AIPolicy`、RFC 9421 爬虫验签、Ed25519 `.htaccess` 防篡改签名，以及默认开启的 **TLS 1.3 & HTTP/3 抗量子混合密钥交换（`X25519MLKEM768`）**。

## 为什么选择 LiteHTTPD？

OpenLiteSpeed 轻快免费，但原版会静默忽略 `.htaccess` 中的 `Require`、`FilesMatch`、`Header`、`Options -Indexes`、`ExpiresByType` 与 `php_value`，导致 WordPress、WooCommerce、Laravel、Drupal 等应用的安全规则和路由失效。

| 特性 | Apache httpd 2.4 | 原版 OLS 1.9.6 | LiteHTTPD `v2.14.0` |
| :--- | :--- | :--- | :--- |
| 真 Apache 2.4 差分一致性套件 | 基准参照 | ACL/Header/Auth 失效 | **76/76 全通过（137 种 `DIR_*` 指令）** |
| `RewriteRule [R=301]` *（OLS 1.9.6，4 核绑核）* | 67,097 RPS | 396,150 RPS | **87,579 RPS（较 Apache +30.5%）** |
| 200 行 WP `.htaccess` P99 *（4 核绑核）* | 133.24 ms | *规则静默忽略* | **4.43 ms（尾延迟低 30.1 倍）** |
| 200 行 `.htaccess` 峰值 RSS 内存 | 87.1 MB | 48.1 MB *（规则未执行）* | **55.5 MB（较 Apache 省 36.3%）** |
| 原生 5D 防御、静态 Zstd `1.6.0` 与 PQC TLS | 需外挂模块 | 部分缺失 | **原生内置（`X25519MLKEM768` `+0.225 ms`）** |

*注：延迟、吞吐与内存数据均采自可复现的 [v2.14.0 / OLS 1.9.6 核隔离基准测试报告](/zh/performance/benchmark/)。*

## 工作原理

`litehttpd_htaccess.so` 在请求与响应生命周期挂载核心 Hook：

1. **请求阶段（`URI_MAP` / `HTTP_AUTH`）**：先期执行 RFC 9421 `VerifiedBot` 与 `BOT_SCORE` 评分；按 mtime 缓存沿目录树合并 `.htaccess`（支持 `AllowOverride` / `AllowOverrideList` 及可选 Ed25519 验签）；依次执行 ACL、`Options -Indexes`、`AIPolicy`、`BotChallenge`、`RateLimit`、重定向、原生 `RewriteRule` 与 `php_value`。
2. **响应阶段（`SEND_RESP_HEADER` / 流过滤）**：应用 `Header`、`Expires`/`Cache-Control`、`Content-Signal` / RSL 许可头、`Content-Type` 与 ESI 动态拼装。

## LiteHTTPD-Full 与 LiteHTTPD-Thin

- **LiteHTTPD-Full**（`openlitespeed-litehttpd`，推荐）：打包 `litehttpd_htaccess.so`、6 款运维 CLI 与施加 3 个零偏移补丁的 OpenLiteSpeed `1.9.6`（原生 `RewriteEngine`、`php_value`/`php_flag`、`readApacheConf`），并内置静态 `zstd 1.6.0`、`libmodsecurity 3.0.18`、`BoringSSL 0.20260713.0`（`X25519MLKEM768` 抗量子密钥交换）与静态 `admin_php`。
- **LiteHTTPD-Thin**（`litehttpd`）：面向已有官方 OpenLiteSpeed `>= 1.7.0` 的独立模块与 6 款 CLI，无需替换主二进制，完整支持 ACL、`Options -Indexes`、响应头、认证、缓存、内置 PCRE2 `RewriteRule` 执行、`AIPolicy`、`VerifiedBot` 与 5D `BotChallenge`（OLS 原生 `RewriteEngine` 快速路径与逐请求 `php_value` 需 Full 版）。

请参阅 [版本说明](/zh/getting-started/editions/) 与 [安装指南](/zh/getting-started/installation/)（支持 EL 8/9/10 `x86_64`/`aarch64` 与 Debian 13 / Ubuntu 26.04 `amd64`/`arm64` 统一仓库）。

## 项目归属与配套面板

LiteHTTPD 是开源服务器控制面板 [Web.Casa](https://web.casa) 的子项目。

如果你需要一套面向 Enterprise Linux（EL 9/10）、原生驱动 LiteHTTPD 的安全优先开源服务器面板，推荐体验 **[LLStack v2.0](https://www.llstack.com/)** — 采用纯 Go 零 `sudo` 双进程权限分离与 SELinux Enforcing，原生集成 LiteHTTPD `.htaccess` 审计、LSCache、本地 ALTCHA PoW、现代 PHP/数据库栈及 26 个原生 MCP 运维工具。详见[控制面板指南](/zh/ols/control-panels/)。
