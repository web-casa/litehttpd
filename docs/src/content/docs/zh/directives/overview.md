---
title: 指令概览
description: 全部 120 个支持的 .htaccess 指令类型
---

LiteHTTPD 支持 **120** 种 Apache 及 LiteHTTPD 原生 `.htaccess` 指令类型，涵盖 16 个功能类别，并通过真实 Apache httpd 2.4 差分一致性记分板 [`COMPATIBILITY_SCOREBOARD.md`](https://github.com/web-casa/litehttpd/blob/main/COMPATIBILITY_SCOREBOARD.md) 持续验证。

| 类别 | 数量 | 页面 |
|------|------|------|
| [Headers](/zh/directives/headers/) | 16 | `Header`、`RequestHeader`（set/unset/append/merge/add/edit/always） |
| [访问控制](/zh/directives/access-control/) | 13 | `Order`、`Allow`、`Deny`、`Require`（granted/denied/ip/not ip/user/env/group/expr/not expr）、`Satisfy` |
| [认证](/zh/directives/authentication/) | 5 | `AuthType Basic`（bcrypt cost 上限 + 正向缓存）、`AuthName`、`AuthUserFile`、`AuthGroupFile`、`Require valid-user`/`user`/`group` |
| [重写](/zh/directives/rewrite/) | 6 | `RewriteEngine`、`RewriteBase`、`RewriteCond`、`RewriteRule`（含 `[QSD]`、`[QSA]`、`[E=verifycaptcha]`）、`RewriteOptions`、`RewriteMap` |
| [重定向](/zh/directives/redirects/) | 4 | `Redirect`、`RedirectPermanent`、`RedirectTemp`、`RedirectMatch`、`ErrorDocument`、`FallbackResource` |
| [缓存与过期](/zh/directives/caching/) | 7 | `ExpiresActive`、`ExpiresByType`、`ExpiresDefault`、`CacheEnable`、`CacheDisable`、`CacheMaxExpire`、`CacheDefaultExpire` |
| [内容类型与处理器](/zh/directives/content-type/) | 12 | `AddHandler`、`SetHandler`、`AddType`、`DirectoryIndex`、`ForceType`、`AddEncoding`、`AddCharset`、`AddDefaultCharset`、`DefaultType`、`RemoveType`、`RemoveHandler`、`Action` |
| [环境变量](/zh/directives/environment/) | 4 | `SetEnv`、`SetEnvIf`、`SetEnvIfNoCase`、`BrowserMatch` |
| [容器](/zh/directives/containers/) | 8 | `<IfModule>`、`<Files>`、`<FilesMatch>`、`<RequireAny>`、`<RequireAll>`、`<RequireNone>`、`<Limit>`、`<LimitExcept>` |
| [条件](/zh/directives/conditionals/) | 3 | `<If>`、`<ElseIf>`、`<Else>`（`ap_expr`） |
| [PHP](/zh/directives/php/) | 4 | `php_value`、`php_flag`、`php_admin_value`、`php_admin_flag` |
| [选项](/zh/directives/options/) | 1 | `Options`（`±Indexes`、`±FollowSymLinks`、`±MultiViews`、`±ExecCGI`） |
| [暴力破解防护](/zh/directives/brute-force/) | 9 | `BruteForceProtection`、`BruteForceAction`（`block\|throttle\|log\|challenge\|challenge-drop`）及相关指令 |
| [限流](/zh/directives/rate-limit/) | 1 | `RateLimit`（`action=deny\|throttle\|challenge\|ban`） |
| [ModSecurity 与 ESI](/zh/directives/modsecurity/) | 2 | `SecRuleEngine`、`EsiEnable` |
| [Bot Challenge 与 ALTCHA](/zh/directives/bot-challenge/) | 25 | `BotChallenge*`（5 维正交触发、预设、防火墙联动）+ `Altcha*`（纯 `std` Rust ALTCHA v1） |
| **总计** | **120** | |

> 提示：迁移前可运行 `litehttpd-audit <路径>` 进行静态审计，并运行 `litehttpd-explain --root <文档根> --uri <路径>`（或 `litehttpd-audit explain ...`）离线模拟 `.htaccess` 执行并在 CI 中做状态/响应头断言。
