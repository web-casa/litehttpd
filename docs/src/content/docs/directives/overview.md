---
title: Directive Overview
description: All 137 supported .htaccess DIR_* directive types across 19 categories.
---

LiteHTTPD `v3.4.2` supports **137** Apache and LiteHTTPD-native `.htaccess` `DIR_*` directive types organized into **19 categories** (0 consistency gaps across parser, printer, executor, dirwalker, free, and generator), continuously verified against live Apache httpd 2.4 via [`COMPATIBILITY_SCOREBOARD.md`](https://github.com/web-casa/litehttpd/blob/main/COMPATIBILITY_SCOREBOARD.md) (76 cases passing: 70 shared + 6 native extensions).

| Category | Count | Page & Key Directives |
| :--- | ---: | :--- |
| [Headers](/directives/headers/) | 16 | `Header`, `RequestHeader` (`set`/`unset`/`append`/`merge`/`add`/`edit`/`always`) |
| [Access Control](/directives/access-control/) | 13 | `Order`, `Allow`, `Deny`, `Require` (`granted`/`denied`/`ip`/`not ip`/`user`/`env`/`group`/`expr`/`not expr`/fail-closed invalid), `Satisfy` |
| [Authentication](/directives/authentication/) | 5 | `AuthType Basic` (bcrypt cost cap + positive cache), `AuthName`, `AuthUserFile`, `AuthGroupFile`, `Require valid-user`/`user`/`group` |
| [Rewrite](/directives/rewrite/) | 6 | `RewriteEngine`, `RewriteBase`, `RewriteCond`, `RewriteRule` (`[QSD]`, `[QSA]`, `[E=verifycaptcha]`), `RewriteOptions`, `RewriteMap` |
| [Redirects](/directives/redirects/) | 4 | `Redirect`, `RedirectPermanent`, `RedirectTemp`, `RedirectMatch`, `ErrorDocument`, `FallbackResource` |
| [Caching & Expires](/directives/caching/) | 9 | `ExpiresActive`, `ExpiresByType`, `ExpiresDefault`, `CacheEnable`, `CacheDisable`, `CacheMaxExpire`, `CacheDefaultExpire`, `CacheLookup` (alias `CacheEngine`), `LiteMage` |
| [Content Type & Handlers](/directives/content-type/) | 12 | `AddHandler`, `SetHandler`, `AddType`, `DirectoryIndex`, `ForceType`, `AddEncoding`, `AddCharset`, `AddDefaultCharset`, `DefaultType`, `RemoveType`, `RemoveHandler`, `Action` |
| [Environment](/directives/environment/) | 4 | `SetEnv`, `SetEnvIf`, `SetEnvIfNoCase`, `BrowserMatch` |
| [Containers](/directives/containers/) | 8 | `<IfModule>`, `<Files>`, `<FilesMatch>`, `<RequireAny>`, `<RequireAll>`, `<RequireNone>`, `<Limit>`, `<LimitExcept>` |
| [Conditionals](/directives/conditionals/) | 3 | `<If>`, `<ElseIf>`, `<Else>` (`ap_expr`) |
| [PHP](/directives/php/) | 4 | `php_value`, `php_flag`, `php_admin_value`, `php_admin_flag` |
| [Options](/directives/options/) | 1 | `Options` (`±Indexes`, `±FollowSymLinks`, `±MultiViews`, `±ExecCGI`) |
| [Brute Force](/directives/brute-force/) | 9 | `BruteForceProtection`, `BruteForceAction` (`block\|throttle\|log\|challenge\|challenge-drop`), and related |
| [Rate Limit](/directives/rate-limit/) | 1 | `RateLimit` (`action=deny\|throttle\|challenge\|ban`) |
| [ModSecurity & ESI](/directives/modsecurity/) | 4 | `SecRuleEngine`, `EsiEnable`, `EsiRequireResponseHeader`, `EsiIncludeAllowPrefix` |
| [Bot Challenge & ALTCHA](/directives/bot-challenge/) | 25 | `BotChallenge*` (5D triggers, presets `wp-login\|ai-bots\|wp-dynamic`, firewall escalation) + `Altcha*` (pure-`std` Rust ALTCHA v1) |
| [AI Policy & Content-Signal](/directives/ai-policy/) | 6 | `AIPolicy`, `AIPolicySignal`, `AIPolicyLicense`, `AIPolicyExempt`, `AIPolicyBot`, `AIPolicyVerify` |
| [Verified Bot Auth (RFC 9421)](/directives/verified-bot-auth/) | 4 | `VerifiedBot`, `VerifiedBotNonceReplay`, `VerifiedBotMaxWindow`, `VerifiedBotSigPolicy` |
| Native Edge Auth (`v3.4.0+`) | 3 | `EdgeApiKey` (constant-time SHA-256 + `LHTak4` rate limit), `EdgeApiKeyHeader`, `EdgeJwtVerify` (Ed25519 `eddsa:pub:` / outside-webroot `hs256:file:`) |
| **Total (`DIR_*` enum types)** | **137** | Plus process-level [Ed25519 Policy Integrity](/directives/policy-integrity/) (`LHTSIG-V1`) |

> Tip: Run `litehttpd-audit <path>` for static migration auditing and `litehttpd-explain --root <docroot> --uri <path>` to simulate `.htaccess` execution offline and assert status/headers in CI. See [Operational CLI Toolchain](/ols/cli-tools/).
