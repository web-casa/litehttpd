---
title: Directive Overview
description: All 116 supported .htaccess directives
---

LiteHTTPD supports **116** Apache and LiteHTTPD-native `.htaccess` directive types organized into 16 categories.

| Category | Count | Page |
|----------|-------|------|
| [Headers](/directives/headers/) | 16 | `Header`, `RequestHeader` (set/unset/append/merge/add/edit/always) |
| [Access Control](/directives/access-control/) | 10 | `Order`, `Allow`, `Deny`, `Require` (granted/denied/ip/not ip/user/env/group), `Satisfy` |
| [Authentication](/directives/authentication/) | 4 | `AuthType Basic` (bcrypt cost cap + positive cache), `AuthName`, `AuthUserFile`, `Require valid-user` |
| [Rewrite](/directives/rewrite/) | 6 | `RewriteEngine`, `RewriteBase`, `RewriteCond`, `RewriteRule` (`[E=verifycaptcha]`), `RewriteOptions`, `RewriteMap` |
| [Redirects](/directives/redirects/) | 4 | `Redirect`, `RedirectMatch`, `ErrorDocument`, `FallbackResource` |
| [Caching & Expires](/directives/caching/) | 7 | `ExpiresActive`, `ExpiresByType`, `ExpiresDefault`, `CacheEnable`, `CacheDisable`, `CacheMaxExpire`, `CacheDefaultExpire` |
| [Content Type & Handlers](/directives/content-type/) | 12 | `AddHandler`, `SetHandler`, `AddType`, `DirectoryIndex`, `ForceType`, `AddEncoding`, `AddCharset`, `AddDefaultCharset`, `DefaultType`, `RemoveType`, `RemoveHandler`, `Action` |
| [Environment](/directives/environment/) | 4 | `SetEnv`, `SetEnvIf`, `SetEnvIfNoCase`, `BrowserMatch` |
| [Containers](/directives/containers/) | 7 | `<IfModule>`, `<Files>`, `<FilesMatch>`, `<RequireAny>`, `<RequireAll>`, `<Limit>`, `<LimitExcept>` |
| [Conditionals](/directives/conditionals/) | 3 | `<If>`, `<ElseIf>`, `<Else>` (`ap_expr`) |
| [PHP](/directives/php/) | 4 | `php_value`, `php_flag`, `php_admin_value`, `php_admin_flag` |
| [Options](/directives/options/) | 1 | `Options` (`±Indexes`, `±FollowSymLinks`, `±MultiViews`, `±ExecCGI`) |
| [Brute Force](/directives/brute-force/) | 9 | `BruteForceProtection`, `BruteForceAction` (`block\|throttle\|log\|challenge\|challenge-drop`), and related |
| [Rate Limit](/directives/rate-limit/) | 1 | `RateLimit` (`action=deny\|throttle\|challenge\|ban`) |
| [ModSecurity & ESI](/directives/modsecurity/) | 2 | `SecRuleEngine`, `EsiEnable` |
| [Bot Challenge & ALTCHA](/directives/bot-challenge/) | 25 | `BotChallenge*` (5D triggers, presets, firewall escalation) + `Altcha*` (pure-`std` Rust ALTCHA v1) |
| **Total** | **116** | |

> Tip: Run `litehttpd-audit <path-to-.htaccess-or-docroot>` to audit existing Apache/LSWS `.htaccess` files before migrating.
