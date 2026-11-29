---
title: 指令概览
description: 全部 116 个支持的 .htaccess 指令类型
---

LiteHTTPD 支持 **116** 种 Apache 及 LiteHTTPD 原生 `.htaccess` 指令类型，涵盖 16 个功能类别。

| 类别 | 数量 | 页面 |
|------|------|------|
| [Headers](/zh/directives/headers/) | 16 | `Header`、`RequestHeader`（set/unset/append/merge/add/edit/always） |
| [访问控制](/zh/directives/access-control/) | 10 | `Order`、`Allow`、`Deny`、`Require`（granted/denied/ip/not ip/user/env/group）、`Satisfy` |
| [认证](/zh/directives/authentication/) | 4 | `AuthType Basic`（bcrypt cost 上限 + 正向缓存）、`AuthName`、`AuthUserFile`、`Require valid-user` |
| [重写](/zh/directives/rewrite/) | 6 | `RewriteEngine`、`RewriteBase`、`RewriteCond`、`RewriteRule`（含 `[E=verifycaptcha]`）、`RewriteOptions`、`RewriteMap` |
| [重定向](/zh/directives/redirects/) | 4 | `Redirect`、`RedirectMatch`、`ErrorDocument`、`FallbackResource` |
| [缓存与过期](/zh/directives/caching/) | 7 | `ExpiresActive`、`ExpiresByType`、`ExpiresDefault`、`CacheEnable`、`CacheDisable`、`CacheMaxExpire`、`CacheDefaultExpire` |
| [内容类型与处理器](/zh/directives/content-type/) | 12 | `AddHandler`、`SetHandler`、`AddType`、`DirectoryIndex`、`ForceType`、`AddEncoding`、`AddCharset`、`AddDefaultCharset`、`DefaultType`、`RemoveType`、`RemoveHandler`、`Action` |
| [环境变量](/zh/directives/environment/) | 4 | `SetEnv`、`SetEnvIf`、`SetEnvIfNoCase`、`BrowserMatch` |
| [容器](/zh/directives/containers/) | 7 | `<IfModule>`、`<Files>`、`<FilesMatch>`、`<RequireAny>`、`<RequireAll>`、`<Limit>`、`<LimitExcept>` |
| [条件](/zh/directives/conditionals/) | 3 | `<If>`、`<ElseIf>`、`<Else>`（`ap_expr`） |
| [PHP](/zh/directives/php/) | 4 | `php_value`、`php_flag`、`php_admin_value`、`php_admin_flag` |
| [选项](/zh/directives/options/) | 1 | `Options`（`±Indexes`、`±FollowSymLinks`、`±MultiViews`、`±ExecCGI`） |
| [暴力破解防护](/zh/directives/brute-force/) | 9 | `BruteForceProtection`、`BruteForceAction`（`block\|throttle\|log\|challenge\|challenge-drop`）及相关指令 |
| [限流](/zh/directives/rate-limit/) | 1 | `RateLimit`（`action=deny\|throttle\|challenge\|ban`） |
| [ModSecurity 与 ESI](/zh/directives/modsecurity/) | 2 | `SecRuleEngine`、`EsiEnable` |
| [Bot Challenge 与 ALTCHA](/zh/directives/bot-challenge/) | 25 | `BotChallenge*`（5 维正交触发、预设、防火墙联动）+ `Altcha*`（纯 `std` Rust ALTCHA v1） |
| **总计** | **116** | |

> 提示：迁移前可运行 `litehttpd-audit <目录或.htaccess路径>` 自动扫描兼容性并生成改写建议。
