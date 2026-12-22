---
title: 指令概览
description: 全部 137 种支持的 .htaccess DIR_* 指令类型与 19 个分类。
---

LiteHTTPD `v3.4.2` 支持 **137** 种 Apache 及 LiteHTTPD 原生 `.htaccess` `DIR_*` 指令类型，涵盖 **19 个功能类别**（解析器、打印器、执行器、目录遍历器、释放与生成器 0 缺口），并通过真实 Apache httpd 2.4 差分一致性记分板 [`COMPATIBILITY_SCOREBOARD.md`](https://github.com/web-casa/litehttpd/blob/main/COMPATIBILITY_SCOREBOARD.md)（76 项全通过：70 项双引擎对照 + 6 项原生扩展）持续验证。

| 分类 | 数量 | 页面与核心指令 |
| :--- | ---: | :--- |
| [响应头](/zh/directives/headers/) | 16 | `Header`、`RequestHeader`（`set`/`unset`/`append`/`merge`/`add`/`edit`/`always`） |
| [访问控制](/zh/directives/access-control/) | 13 | `Order`、`Allow`、`Deny`、`Require`（`granted`/`denied`/`ip`/`not ip`/`user`/`env`/`group`/`expr`/`not expr`/未知 fail-closed）、`Satisfy` |
| [身份认证](/zh/directives/authentication/) | 5 | `AuthType Basic`（bcrypt cost 上限 + 正向缓存）、`AuthName`、`AuthUserFile`、`AuthGroupFile`、`Require valid-user`/`user`/`group` |
| [URL 重写](/zh/directives/rewrite/) | 6 | `RewriteEngine`、`RewriteBase`、`RewriteCond`、`RewriteRule`（`[QSD]`、`[QSA]`、`[E=verifycaptcha]`）、`RewriteOptions`、`RewriteMap` |
| [重定向](/zh/directives/redirects/) | 4 | `Redirect`、`RedirectPermanent`、`RedirectTemp`、`RedirectMatch`、`ErrorDocument`、`FallbackResource` |
| [缓存与过期](/zh/directives/caching/) | 9 | `ExpiresActive`、`ExpiresByType`、`ExpiresDefault`、`CacheEnable`、`CacheDisable`、`CacheMaxExpire`、`CacheDefaultExpire`、`CacheLookup`（别名 `CacheEngine`）、`LiteMage` |
| [内容类型与处理器](/zh/directives/content-type/) | 12 | `AddHandler`、`SetHandler`、`AddType`、`DirectoryIndex`、`ForceType`、`AddEncoding`、`AddCharset`、`AddDefaultCharset`、`DefaultType`、`RemoveType`、`RemoveHandler`、`Action` |
| [环境变量](/zh/directives/environment/) | 4 | `SetEnv`、`SetEnvIf`、`SetEnvIfNoCase`、`BrowserMatch` |
| [容器块](/zh/directives/containers/) | 8 | `<IfModule>`、`<Files>`、`<FilesMatch>`、`<RequireAny>`、`<RequireAll>`、`<RequireNone>`、`<Limit>`、`<LimitExcept>` |
| [条件块](/zh/directives/conditionals/) | 3 | `<If>`、`<ElseIf>`、`<Else>`（`ap_expr`） |
| [PHP 配置](/zh/directives/php/) | 4 | `php_value`、`php_flag`、`php_admin_value`、`php_admin_flag` |
| [Options](/zh/directives/options/) | 1 | `Options`（`±Indexes`、`±FollowSymLinks`、`±MultiViews`、`±ExecCGI`） |
| [暴力破解防护](/zh/directives/brute-force/) | 9 | `BruteForceProtection`、`BruteForceAction`（`block\|throttle\|log\|challenge\|challenge-drop`）及相关指令 |
| [频率限制](/zh/directives/rate-limit/) | 1 | `RateLimit`（`action=deny\|throttle\|challenge\|ban`） |
| [ModSecurity 与 ESI](/zh/directives/modsecurity/) | 4 | `SecRuleEngine`、`EsiEnable`、`EsiRequireResponseHeader`、`EsiIncludeAllowPrefix` |
| [Bot Challenge 与 ALTCHA](/zh/directives/bot-challenge/) | 25 | `BotChallenge*`（5 维正交触发、预设 `wp-login\|ai-bots\|wp-dynamic`、防火墙联动）+ `Altcha*`（纯 `std` Rust ALTCHA v1） |
| [AI Policy 与 Content-Signal](/zh/directives/ai-policy/) | 6 | `AIPolicy`、`AIPolicySignal`、`AIPolicyLicense`、`AIPolicyExempt`、`AIPolicyBot`、`AIPolicyVerify` |
| [RFC 9421 爬虫验签](/zh/directives/verified-bot-auth/) | 4 | `VerifiedBot`、`VerifiedBotNonceReplay`、`VerifiedBotMaxWindow`、`VerifiedBotSigPolicy` |
| 原生边缘鉴权（`v3.4.0+`） | 3 | `EdgeApiKey`（恒定时间 SHA-256 + `LHTak4` 按 Key 限流）、`EdgeApiKeyHeader`、`EdgeJwtVerify`（Ed25519 `eddsa:pub:` / webroot 外 `hs256:file:`） |
| **总计（`DIR_*` 枚举类型）** | **137** | 另支持进程级 [Ed25519 策略完整性签名](/zh/directives/policy-integrity/)（`LHTSIG-V1`） |

> 提示：迁移前可运行 `litehttpd-audit <路径>` 进行静态审计，并运行 `litehttpd-explain --root <文档根> --uri <路径>` 在 CI 中离线模拟 `.htaccess` 执行并做断言。详见 [CLI 运维工具链](/zh/ols/cli-tools/)。
