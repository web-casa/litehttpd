---
title: 兼容性测试结果
description: 4 种引擎的 .htaccess 兼容性横向测试与 LiteHTTPD v2.12.2（132 条指令）覆盖说明
---

## 当前版本覆盖能力（LiteHTTPD v2.12.2 / OLS 1.9.5）

LiteHTTPD **v2.12.2** 基于 OpenLiteSpeed **1.9.5**，已注册 **132 条 `DIR_*` 原生指令**（`tests/check_consistency.sh` 管线缺口为 `0`），并通过纯 `std` Rust 解析器承接 `.htaccess`、`ap_expr`、ESI 流与密码学边缘防御。

| 能力维度 | LiteHTTPD-Full (v2.12.2) | LiteHTTPD-Thin | 原版 OLS 1.9.5 |
|---|---|---|---|
| 已注册 Apache 指令 | **132 条（`DIR_*`）** | 116 条（LSIAPI 钩子） | 仅 Rewrite 子集 |
| `Require` / `FilesMatch` / `.htpasswd` 鉴权 | 原生故障闭合 403 | 原生故障闭合 403 | 静默忽略（返回 200） |
| `Options -Indexes` 禁止列目录 | 模块内原生 403 | 模块内原生 403 | 需全局 vhost 手动配置 |
| `RewriteEngine` / `RewriteCond` / `RewriteRule` | 经 OLS 1.9.5 补丁原生执行 | 交由 OLS 处理 | 仅部分子集 |
| 目录级 `php_value` / `php_flag` | 经 LSIAPI 补丁原生生效 | 不支持 | 静默忽略 |
| `Header`、`Expires`、`LSCache`、`ESI` | 原生支持 | 原生支持 | 部分支持 |
| 5D 边缘防御（ModSec / ALTCHA / RFC 9421 / AI 策略） | 原生 C11 + Rust | 原生 C11 + Rust | 无内置 |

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
上表中的 "LiteHTTPD-Full" 指应用了全部 3 个 OLS 补丁的 Full 版本（`openlitespeed-litehttpd`）。LiteHTTPD-Thin（`litehttpd`）在 ACL、`Options -Indexes`、`Header` 与 `Expires` 测试中可获得完全一致的拦截结果；完整的 `RewriteRule` 与 `php_value` 转发需要 Full 版本。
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
