---
title: 简介
description: 了解 LiteHTTPD 的双轨 C11 + Rust 架构如何为 OpenLiteSpeed 带来 132 条 .htaccess 指令与原生边缘防御。
---

LiteHTTPD 是面向 [OpenLiteSpeed](https://openlitespeed.org/) 的开源 Apache `.htaccess` 兼容与原生边缘防御引擎，由精简 C11 LSIAPI 模块（`litehttpd_htaccess.so`）、零外部依赖纯 `std` Rust 安全内核（`litehttpd-core`，**ABI v6**），以及 Full 版中针对 OpenLiteSpeed `1.9.6` 的 3 个零偏移补丁共同组成。

当前 `v2.13.0` 支持 **132** 种 `DIR_*` 指令类型（解析器、打印器、执行器与生成器 0 缺口），并原生内置 5D `BotChallenge`、ALTCHA v1 PoW、`AIPolicy`、RFC 9421 爬虫验签与 Ed25519 `.htaccess` 防篡改签名。

## 为什么选择 LiteHTTPD？

OpenLiteSpeed 轻快免费，但原版会静默忽略 `.htaccess` 中的 `Require`、`FilesMatch`、`Header`、`Options -Indexes`、`ExpiresByType` 与 `php_value`，导致 WordPress、WooCommerce、Laravel、Drupal 等应用的安全规则和路由失效。

| 特性 | Apache httpd | 原版 OLS | LiteHTTPD |
| :--- | :--- | :--- | :--- |
| `.htaccess` 实测套件（`18/18` 对比） | 18/18 | 8/18 (44%) | **18/18（132 种 `DIR_*` 指令）** |
| 静态文件吞吐 *（v2.0.3 历史基准）* | 11,082 RPS | 23,242 RPS | **22,104 RPS** |
| 200 行 `.htaccess` 开销 *（v2.0.3 历史基准）* | -4.2% | -18.8% | **-0.7%** |
| 基线内存 *（v2.0.3 历史基准）* | 969 MB | 663 MB | **676 MB** |
| 原生边缘防御与 AI Policy | 需外挂模块 | 缺失 | **内置（纯 `std` Rust）** |

*注：吞吐量、开销与内存数据采自已记录的 [v2.0.3 Full 性能测试报告](/zh/performance/benchmark/)。*

## 工作原理

`litehttpd_htaccess.so` 在请求与响应生命周期挂载核心 Hook：

1. **请求阶段（`URI_MAP` / `HTTP_AUTH`）**：先期执行 RFC 9421 `VerifiedBot` 与 `BOT_SCORE` 评分；按 mtime 缓存沿目录树合并 `.htaccess`（支持 `AllowOverride` / `AllowOverrideList` 及可选 Ed25519 验签）；依次执行 ACL、`Options -Indexes`、`AIPolicy`、`BotChallenge`、`RateLimit`、重定向、原生 `RewriteRule` 与 `php_value`。
2. **响应阶段（`SEND_RESP_HEADER` / 流过滤）**：应用 `Header`、`Expires`/`Cache-Control`、`Content-Signal` / RSL 许可头、`Content-Type` 与 ESI 动态拼装。

## LiteHTTPD-Full 与 LiteHTTPD-Thin

- **LiteHTTPD-Full**（`openlitespeed-litehttpd`，推荐）：打包 `litehttpd_htaccess.so`、6 款运维 CLI 与施加 3 个零偏移补丁的 OpenLiteSpeed `1.9.6`（原生 `RewriteEngine`、`php_value`/`php_flag`、`readApacheConf`），并内置静态 `zstd 1.6.0`、`libmodsecurity 3.0.18` 与静态 `admin_php`。
- **LiteHTTPD-Thin**（`litehttpd`）：面向已有官方 OpenLiteSpeed `>= 1.7.0` 的独立模块与 6 款 CLI，无需替换主二进制，完整支持 ACL、`Options -Indexes`、响应头、认证、缓存、`AIPolicy`、`VerifiedBot` 与 5D `BotChallenge`（不含 `RewriteRule` 与 `php_value` 执行）。

请参阅 [版本说明](/zh/getting-started/editions/) 与 [安装指南](/zh/getting-started/installation/)（支持 EL 8/9/10 `x86_64`/`aarch64` 与 Debian 13 / Ubuntu 26.04 `amd64`/`arm64` 统一仓库）。

## 项目归属与配套面板

LiteHTTPD 是开源服务器控制面板 [Web.Casa](https://web.casa) 的子项目。

如果你需要一套面向 Enterprise Linux（EL 9/10）、原生驱动 LiteHTTPD 的安全优先开源服务器面板，推荐体验 **[LLStack v2.0](https://www.llstack.com/)** — 采用纯 Go 零 `sudo` 双进程权限分离与 SELinux Enforcing，原生集成 LiteHTTPD `.htaccess` 审计、LSCache、本地 ALTCHA PoW、现代 PHP/数据库栈及 26 个原生 MCP 运维工具。详见[控制面板指南](/zh/ols/control-panels/)。
