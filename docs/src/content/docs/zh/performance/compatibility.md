---
title: 兼容性测试结果
description: 76 项真实 Apache 2.4 差分一致性与原生扩展实测及 LiteHTTPD v2.14.0（132 条指令）兼容性说明
---

## 当前版本覆盖能力（LiteHTTPD v2.14.0 / OLS 1.9.6）

LiteHTTPD **v2.14.0** 基于 OpenLiteSpeed **1.9.6**，已注册 **132 条 `DIR_*` 原生指令**（`tests/check_consistency.sh` 管线缺口为 `0`），并通过 **76 项真实 Apache 2.4 差分一致性与扩展测试**（9 大指令家族 `67/70` `shared` 项完全一致 + `3` 项已建档有意差异 + `6/6` `litehttpd_only` 原生扩展全通过，详见 [`COMPATIBILITY_SCOREBOARD.md`](https://github.com/web-casa/litehttpd/blob/main/COMPATIBILITY_SCOREBOARD.md)）。

| 能力维度 | LiteHTTPD-Full (v2.14.0) | LiteHTTPD-Thin | 原版 OLS 1.9.6 |
|---|---|---|---|
| 已注册 Apache 指令 | **132 条（`DIR_*`）** | **132 条（`DIR_*`）**（LSIAPI 钩子 + 内置 PCRE2 重写） | 仅 Rewrite 子集 |
| 真 Apache 2.4 差分套件 | **76/76 全通过**（67/70 精确一致 + 3 有意差异 + 6/6 扩展） | **76/76 全通过** | ACL/Header/Auth 失效 |
| `Require` / `FilesMatch` / `.htpasswd` 鉴权 | 原生故障闭合 403 | 原生故障闭合 403 | 静默忽略（返回 200） |
| `Options -Indexes` 禁止列目录 | 模块内原生 403 | 模块内原生 403 | 需全局 vhost 手动配置 |
| `RewriteEngine` / `RewriteCond` / `RewriteRule` | 经 OLS 1.9.6 补丁（`0002`）原生执行 | 模块内置 PCRE2 引擎直接执行 | 仅部分子集 |
| 目录级 `php_value` / `php_flag` | 经 LSIAPI 补丁（`0001`）原生生效 | LSAPI 环境变量降级 | 静默忽略 |
| `Header`（`onsuccess`/`always`）、`Expires`、`AddDefaultCharset`、`ESI` | 原生支持（严格对齐 Apache 2.4 语义） | 原生支持（严格对齐 Apache 2.4 语义） | 部分支持 |
| 5D 边缘防御（ModSec 3.0.18 / ALTCHA / RFC 9421 / AI 策略 / PQC TLS） | 原生 C11 + 纯 `std` Rust + BoringSSL PQC | 原生 C11 + 纯 `std` Rust | 无内置 |

### v2.14.0 补齐的 4 项 Apache 2.4 边界语义
- **`<If>` 内嵌容器递归执行**：`<If>`/`<ElseIf>`/`<Else>` 内部嵌套 `<Files>`、`<FilesMatch>`、`<Limit>`、`<LimitExcept>` 及嵌套 `<If>` 现可在响应阶段递归执行（最大深度 16）。
- **`Header`（onsuccess）与 `Header always` 语义分离**：当响应状态码 `>= 400` 时自动跳过非 `always` 的 `Header` 指令，仅发射 `Header always`，与 Apache `mod_headers` 完全一致。
- **`RedirectMatch` 查询字符串保留**：与 `Redirect` 共享统一查询串拼接逻辑，自动保留入站 `?query` 并正确插入 `#fragment` 之前，超长时按 `414` 故障闭合。
- **`AddDefaultCharset` 作用域与子目录 `Off` 覆写**：严格限定仅作用于无 `charset=` 参数的 `text/plain` 与 `text/html`，`On` 展开为 `iso-8859-1`，并采用“后声明优先”支持子目录 `Off` 覆写父目录 `UTF-8`。

## WordPress + 19 个插件差异测试（历史跨引擎基线）

使用真实 WordPress 站点叠加 19 款主流生产插件（含 Wordfence、缓存、SEO 与 WooCommerce），与 Apache 2.4 逐项对比响应状态码与响应头：

| 测试项 | Apache 2.4 | LiteHTTPD-Full | 原版 OLS | LSWS Enterprise |
|------|--------|-----------|-----------|------|
| 首页 (200) | 200 | 200 | 404 | 200 |
| wp-login.php | 200 | 200 | 200 | 200 |
| wp-admin 重定向 | 302 | 302 | 404 | 302 |
| .htaccess 保护 | 403 | 403 | 403 | 403 |
| .htpasswd 保护 | 403 | 403 | 404 | 403 |
| Options -Indexes | 403 | 403 | 404 | 403 |
| Require all denied | 403 | 403 | 200 | 403 |
| FilesMatch 拒绝 .bak | 403 | 403 | 200 | 403 |
| RewriteRule [R=301] | 301 | 301 | 404 | 301 |
| Header set | 是 | 是 | 否 | 是 |
| Cache-Control | 是 | 是 | 否 | 是 |
| AddCharset | 是 | 是 | 否 | 是 |

:::note
上表中的 "LiteHTTPD-Full" 指应用了全部 3 个 OLS 补丁的 Full 版本（`openlitespeed-litehttpd`）。LiteHTTPD-Thin（`litehttpd`）在 ACL、`Options -Indexes`、`Header`、`Expires` 以及内置 PCRE2 `RewriteRule` 执行中均可获得一致的拦截与路由结果；OLS 原生 `RewriteEngine` 快速路径、逐请求 `php_value`/`php_flag` 与 `readApacheConf` 需要 Full 版本。
:::

## 跨引擎匹配率

| 引擎 | 差异测试匹配数 | 生产规则兼容率 |
|--------|-------|------|
| **LiteHTTPD-Full** | **18/18** | **90%+ 常见生产规则** |
| LSWS Enterprise 6.3.5 *（历史基线）* | 18/18 | 100% |
| 原版 OLS 1.8.5 *（历史基线）* | 8/18 | 44% |

## 迁移前离线兼容性预检

从 Apache 切流前，可先使用内置 CLI 离线扫描站点 `.htaccess` 并模拟关键 URL 命中结果：

```bash
# 离线扫描整个站点目录的 .htaccess（支持 --format sarif 接入 CI）
litehttpd-audit /var/www/html

# 模拟任意请求路径，逐行查看命中的规则与最终状态码
litehttpd-explain --docroot /var/www/html --uri /wp-config.php --ip 203.0.113.10
```
