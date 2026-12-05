---
title: AI Policy & Content-Signal
description: Per-directory AI crawler governance with Content-Signal, RSL license headers, 402/403 enforcement, and AIPolicyVerify.
---

LiteHTTPD provides directory-scoped AI crawler governance directly inside `.htaccess`, combining machine-readable declaration headers (`Content-Signal` and RSL `Link: rel="license"`) with deterministic runtime enforcement (`allow`, `deny`, `payment` HTTP `402`, and isolated `BotChallenge` PoW).

## Directives (`AllowOverride Limit`, Directory Top-Level Only)

`AIPolicy*` directives are valid at the top level of `.htaccess` (or inside `<IfModule>`). Placing them inside runtime containers (`<If>`, `<Files>`, `<FilesMatch>`, `<Limit>`, `<LimitExcept>`) is rejected as a syntax error.

```apache
# /var/www/site/.htaccess — site-wide policy
AIPolicy search=allow ai-train=payment ai-input=challenge
AIPolicySignal On
AIPolicyLicense /licenses/rsl.xml
AIPolicyExempt ^PartnerResearchBot/1\.0
AIPolicyBot ai-train MyCustomDatasetBot
AIPolicyVerify spoof-challenge
```

```apache
# /var/www/site/blog/.htaccess — reset policy for an open section
AIPolicy Off
```

| Directive | Syntax | Inheritance |
| :--- | :--- | :--- |
| `AIPolicy` | `Off` \| `[search=<act>] [ai-train=<act>] [ai-input=<act>]` (`<act>` in `allow\|deny\|payment\|challenge`) | Per-category override; `Off` resets parent categories and resets `AIPolicyVerify` to `Off` |
| `AIPolicySignal` | `On` \| `Off` | Singleton (child overrides parent); emits tri-state `Content-Signal` only for configured categories |
| `AIPolicyLicense` | `<url>` \| `Off` \| `None` | Singleton; validates safe `/...` or `http(s)://...` URL and appends `<url>; rel="license"; type="application/rsl+xml"` |
| `AIPolicyExempt` | `<pcre2-regex>` | Cumulative across parent/child; matching UAs receive `allow` (`AI_POLICY_ACTION=exempt`) |
| `AIPolicyBot` | `<none\|search\|ai-train\|ai-input> <ua-substring>` | Cumulative (last/child wins); overrides built-in classifier |
| `AIPolicyVerify` | `Off` \| `spoof-deny` \| `spoof-challenge` \| `require-verified` | Couples cryptographic [Verified Bot Auth](/directives/verified-bot-auth/) into `AIPolicy` |

## Two-Phase Execution & Programmable Variables

1. **Stage 1 (Early Classification — before `<If>` and `Require expr`)**:
   Exports three per-request environment variables whenever any `AIPolicy*` directive is active:
   - `AI_BOT_CATEGORY`: `none` | `search` | `ai-train` | `ai-input`
   - `AI_BOT_NAME`: matched canonical or custom bot token (or `""`)
   - `AI_POLICY_ACTION`: `allow` | `deny` | `payment` | `challenge` | `exempt`

   ```apache
   Require expr %{ENV:AI_BOT_CATEGORY} != 'ai-train'
   ```

2. **Stage 2 (Runtime Enforcement & Cache Safety)**:
   - `allow`: continues request (`200`) and increments `litehttpd_ai_policy_allowed_total`.
   - `deny`: returns `403 Forbidden` JSON (`{"error":"forbidden","policy":"ai-policy",...}`), immune to `ErrorDocument 403`.
   - `payment`: returns `402 Payment Required` JSON + RSL `Link` header, immune to `ErrorDocument 402`.
   - `challenge`: escalates to `BotChallenge` with 3-state isolation (unset arms safe default PoW; `On` uses directory settings; explicit `Off` fails closed with `403`).
   - Any non-`allow` policy merges `Vary: User-Agent` and sets `Cache-Control: private, no-store` + `X-LiteSpeed-Cache-Control: no-cache` on `402`/`403`/challenge responses to prevent LSCache/CDN poisoning.

## Offline Simulation & Audit

```bash
# Audit .htaccess for LHT-AI-001 syntax and container warnings
litehttpd-audit --strict /var/www/site/.htaccess

# Simulate GPTBot offline in CI
litehttpd-explain --root /var/www/site --uri /article \
  --ua "Mozilla/5.0 (compatible; GPTBot/1.2)" \
  --expect-status 402
```
