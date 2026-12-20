---
title: 引擎对比
description: Apache、Stock OLS、LiteHTTPD、LSWS Enterprise 功能对比
---

## 总览

| | Apache httpd | Stock OLS | LiteHTTPD | LSWS Enterprise |
|-|-------------|-----------|-----------|-----------------|
| **价格** | 免费 | 免费 | **免费** | 起步价 $0（1 个域名） |
| **许可证** | Apache 2.0 | GPLv3 | **GPLv3** | 专有 |
| **源代码** | 开源 | 开源 | **开源** | 闭源 |
| **.htaccess 支持** | 完整 | 部分 | **90%+** | 完整 |
| **架构** | 每连接一进程 | 事件驱动 | **事件驱动** | 事件驱动 |

---

## .htaccess 指令支持

| 指令类别 | Apache | Stock OLS | LiteHTTPD | LSWS |
|---------|--------|-----------|-----------|------|
| Header set/unset/append | Yes | No | **Yes** | Yes |
| Require all denied | Yes | No（返回 200） | **Yes** | Yes |
| Options -Indexes | Yes | No（返回 404） | **Yes** | Yes |
| FilesMatch ACL | Yes | No | **Yes** | Yes |
| AuthType Basic | Yes | No | **Yes** | Yes |
| RewriteRule [R=301] | Yes | Yes（需启用 `RewriteFile` / `autoLoadHtaccess`） | **Yes** | Yes |
| ExpiresByType | Yes | 部分 | **Yes** | Yes |
| If/ElseIf/Else | Yes | No | **Yes** | Yes |
| php_value/php_flag | Yes | No | **Yes**（需补丁） | Yes |
| ErrorDocument | Yes | No | **Yes** | Yes |
| SetEnv/SetEnvIf | Yes | No | **Yes** | Yes |
| AddType/ForceType | Yes | 部分 | **Yes** | Yes |

:::note
Stock OLS 仅通过 `RewriteFile` 处理 `.htaccess` 文件中的 RewriteRule。它不会执行 ACL、Header、Expires 或认证指令。这意味着像 `Require all denied` 这样的安全关键规则会静默失败（返回 200 而非 403）。
:::

---

## 性能（8 vCPU KVM：4 核服务端 / 4 核 `wrk`，AlmaLinux 9，`v2.14.0` / OLS `1.9.6`）

### 核心 HTTP 与 `.htaccess` 吞吐量（5 × 20s 中位数，0 错误）

| 场景 | Apache 2.4 (`mpm_event`) | **LiteHTTPD-Full `v2.14.0`** | 原版 OLS `1.9.6` |
| :--- | :--- | :--- | :--- |
| 静态 4 KB（无 `.htaccess`） | 72,276 RPS（P99 1.00 ms） | **61,353 RPS**（P99 1.30 ms） | 197,521 RPS（P99 0.60 ms） |
| 静态 4 KB（4 行 `.htaccess`） | 62,754 RPS（P99 1.38 ms） | **57,036 RPS**（P99 **1.33 ms**） | *N/A — 忽略 Header/Expires/Options* |
| **静态 4 KB（200 行 WP `.htaccess`）** | 20,509 RPS（P99 133.24 ms） | **17,313 RPS**（**P99 4.43 ms**，低 30 倍） | *N/A — 忽略 ACL/Header/Expires* |
| `Require all denied`（`403`） | 69,531 RPS（P99 2.36 ms） | **63,419 RPS**（**P99 1.23 ms**） | *N/A — 安全绕过（返回 200）* |
| `RewriteRule [R=301]` | 67,097 RPS（P99 0.95 ms） | **87,579 RPS**（**较 Apache 高 +30.5%**） | 396,150 RPS（P99 0.26 ms） |

:::caution
**原版 OLS** 在 `.htaccess` 测试中原始 RPS 偏高，是因为它**并不执行** ACL、`Header`、`Expires` 与 `Options -Indexes` 指令，安全规则会静默失效（返回 HTTP `200`）。**LSWS Enterprise** 本身完整支持 `.htaccess`（闭源商业授权）；完整的静态 Zstd `1.6.0`、5D 边缘防御与 TLS 1.3 抗量子（`X25519MLKEM768`）实测数据见[基准测试结果](/zh/performance/benchmark/)。
:::

### 资源占用与尾延迟（4 核严格绑核服务端）

| 指标 | Apache 2.4 | **LiteHTTPD-Full `v2.14.0`** | 原版 OLS `1.9.6` |
| :--- | ---: | ---: | ---: |
| 峰值 RSS（无 `.htaccess` → 200 行 `.htaccess`） | 67.1 → 87.1 MB | **49.3 → 55.5 MB**（**比 Apache 低 36%**） | 46.1 → 48.1 MB |
| 相对原版 OLS 的模块内存开销 | — | **+3.2 ～ +7.4 MB** | — |
| 200 行 `.htaccess` P99 尾延迟 | 133.24 ms | **4.43 ms**（**低 30.1 倍**） | *N/A（规则未执行）* |
| 默认 TLS 1.3 与 HTTP/3 抗量子（`X25519MLKEM768`） | 需外配 OpenSSL 3.5+ | **默认启用（P50 仅 +0.225 ms）** | BoringSSL 内置 |

---

## 安全功能对比

| 特性 | Apache | Stock OLS | LiteHTTPD | LSWS |
|------|--------|-----------|-----------|------|
| .htaccess ACL 执行 | Yes | **No** | Yes | Yes |
| .htpasswd 保护 | Yes | No | Yes | Yes |
| FilesMatch 拒绝 | Yes | **No（200）** | Yes（403） | Yes |
| 目录列表控制 | Yes | No | Yes | Yes |
| 路径穿越防御 | Yes | OLS 引擎 | **模块 + OLS** | Yes |
| ModSecurity | mod_security | OLS 模块 | OLS 模块 | 内置 |
| 抗 DDoS | 外部 | 有限 | 通过 OLS | 内置 |
| 暴力破解防护 | 外部 | No | **内置** | 内置 |

---

## 何时选择哪个引擎

| 使用场景 | 推荐 |
|----------|------|
| 最大程度的 Apache 兼容性，现有基础设施 | Apache httpd |
| 高性能且完整支持 .htaccess，免费许可证 | **LiteHTTPD** |
| 最小化 OLS，无需 .htaccess | Stock OLS |
| 企业支持，cPanel/Plesk 集成 | LSWS Enterprise |
| 预算有限的 WordPress 托管 | **LiteHTTPD** |
| 从 Apache 迁移到 OLS | **LiteHTTPD** |
| 替代付费 LSWS 许可证 | **LiteHTTPD** |
| Docker/容器环境中无法替换 OLS 二进制文件 | **LiteHTTPD-Thin** |

:::note
上表中的 LiteHTTPD 数据代表 Full 版本（`openlitespeed-litehttpd` RPM/DEB）。**LiteHTTPD-Thin**（`litehttpd`）运行在未打补丁的原版 OLS 上，依然支持全部 135 种指令——包含 ACL、`Header`、`Options -Indexes`、原生边缘鉴权、5D 防御以及**模块内置 PCRE2 `RewriteRule` 执行**；而 OLS 原生 `RewriteEngine` 快速路径、逐请求 `php_value`/`php_flag`、静态 Zstd `1.6.0` 与 `readApacheConf` 需要 Full 版本。
:::
