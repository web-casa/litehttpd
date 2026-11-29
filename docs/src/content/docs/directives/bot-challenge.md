---
title: Bot Challenge & ALTCHA
description: Native 5-dimension defense engine with built-in JS PoW and pure-std Rust ALTCHA v1 provider
---

`BotChallenge` is LiteHTTPD's fully self-hosted, zero-CDN defense engine against
bots, scrapers, credential-stuffers, and Layer-7 floods. Instead of a black-box
sensitivity slider, v2.6.0 introduces an explicit **5-dimension orthogonal
trigger model**, **kernel firewall escalation** (`litehttpd-firewalld`), and a
**pure-`std` Rust ALTCHA v1** SHA-256 Proof-of-Work provider statically linked
into `litehttpd_htaccess.so`.

## Directives

### Core & Trigger Mode
| Directive | Syntax | Default |
|-----------|--------|---------|
| `BotChallenge` | `On \| Off` | `Off` |
| `BotChallengeMode` | `always \| on-demand` | `always` (preserves v2.5.0 behavior) |
| `BotChallengeTTL` | `seconds` (`>= 60`) | `3600` |
| `BotChallengeDifficulty` | `bits` (`8`–`24`) | `16` |
| `BotChallengeExempt` | `"regex"` (User-Agent) | none |
| `BotChallengeTrustedProxy` | `"cidr-list"` (honour rightmost XFF) | none |
| `BotChallengePage` | `template.html` (builtin custom template) | built-in |
| `BotChallengeIf` | `"ap_expr"` (scope gate per request) | always true |

### v2.6.0 5-Dimension Triggers, Escalation & Observability
| Directive | Syntax | Default |
|-----------|--------|---------|
| `BotChallengeConnLimit` | `N` (`0` = off, docroot inflight limit) | `0` |
| `BotChallengeFailLimit` | `N` (`0` = off, opt-in HTTP `401/403/404` counter) | `0` |
| `BotChallengeFailWindow` | `seconds` (`10`–`3600`) | `300` |
| `BotChallengeMaxTries` | `N` (`1`–`50`) | `5` |
| `BotChallengeBlockTTL` | `seconds` (`10`–`86400`) | `600` |
| `BotChallengeAction` | `challenge \| deny` | `challenge` |
| `BotChallengeEscalate` | `none \| firewall` | `none` |
| `BotChallengeRobotList` | `"regex"` (good-bot UA allowlist) | none |
| `BotChallengeRobotHits` | `N` (hits per 10s per IP) | `30` |
| `BotChallengeVerifyCaptcha` | `On \| Off` (`RewriteRule [E=verifycaptcha]`) | `On` |
| `BotChallengePreset` | `wp-login \| ai-bots` | none |
| `BotChallengeDebugHeader` | `On \| Off` (emits `X-LiteHTTPD-Challenge`) | `Off` |

### v2.6.0 ALTCHA v1 Provider (Pure-`std` Rust `litehttpd-core`)
| Directive | Syntax | Default |
|-----------|--------|---------|
| `BotChallengeProvider` | `builtin \| altcha` | `builtin` |
| `AltchaMaxNumber` | `1000`–`10000000` (SHA-256 search bound) | `100000` |
| `AltchaTTL` | `seconds` (`30`–`600`) | `120` |
| `AltchaInvisible` | `On \| Off` (auto-solve on load vs checkbox) | `On` |
| `AltchaIf` | `"ap_expr"` (optional per-request selector) | always true |

## Quick Examples

### On-Demand Defense with All 5 Triggers + Firewall Escalation
```apache
BotChallenge On
BotChallengeMode on-demand
BotChallengeProvider altcha
BotChallengePreset wp-login

# 1. RateLimit -> challenge (or action=ban for direct 429 + firewalld)
RateLimit 60/60s burst=20 action=challenge

# 2. Opt-in 401/403/404 scanner burst trigger (zero SHM writes on 200 OK)
BotChallengeFailLimit 15
BotChallengeFailWindow 300

# 3. Per-docroot inflight concurrency protection
BotChallengeConnLimit 80

# 4. BruteForce escalation into challenge -> 403+drop+firewall
BruteForceProtection On
BruteForceAllowedAttempts 5
BruteForceWindow 300
BruteForceAction challenge-drop

# 5. Targeted RewriteRule trigger (works on stock & patched OLS)
RewriteEngine On
RewriteRule ^xmlrpc\.php$ - [E=verifycaptcha:deny]

# Escalate repeat challenge failures to kernel nftables/iptables
BotChallengeMaxTries 5
BotChallengeBlockTTL 600
BotChallengeEscalate firewall
BotChallengeDebugHeader On
```

### Always-On Mode (v2.5.0 Compatible)
```apache
BotChallenge On
BotChallengeDifficulty 18
BotChallengeExempt "(?i)(googlebot|bingbot)"
```

## How the 5 Dimensions Work

When `BotChallengeMode on-demand` is set, normal traffic passes straight through
with zero challenge overhead. A challenge (or deny) is triggered only when one of
the 5 orthogonal signals fires:

1. **Rate limit (`RateLimit ... action=challenge|ban`)**: Soft overflow triggers a
   challenge instead of immediate 403; `action=ban` returns HTTP `429` and pushes
   a timed ban tagged `rate-limit` to `litehttpd-firewalld`.
2. **Opt-in HTTP error scanner burst (`BotChallengeFailLimit`)**: Default `0`
   (disabled, zero SHM writes on `200 OK`). When non-zero, counts non-self-denied
   `401`/`403`/`404` responses per IP/docroot in `BotChallengeFailWindow`.
3. **Inflight concurrency (`BotChallengeConnLimit`)**: Tracks active concurrent
   requests per docroot in SHM v4 with 120s stale-counter recovery and guaranteed
   release on `LSI_HKPT_HTTP_END`.
4. **Brute-force escalation (`BruteForceAction challenge|challenge-drop`)**:
   Instead of immediately locking out shared-NAT users, demands a PoW challenge
   first; exceeding `BotChallengeMaxTries` escalates to 403 (+ connection close
   and `firewalld` ban under `challenge-drop` / `BotChallengeEscalate firewall`).
5. **Explicit rules & presets (`[E=verifycaptcha]`, `[E=verifycaptcha:deny]`,
   `BotChallengePreset`, `BotChallengeIf`)**:
   - `[E=verifycaptcha]` challenges the client (fail-closed `403` if `BotChallenge` is off).
   - `[E=verifycaptcha:deny]` challenges the client and enforces `403` deny once `BotChallengeMaxTries` is exceeded (for immediate `403` without a challenge, set `BotChallengeAction deny`).
   - `BotChallengePreset wp-login` targets `wp-login.php` / `xmlrpc.php`;
     `ai-bots` targets known AI scraper User-Agents (`GPTBot`, `ClaudeBot`, `CCBot`, etc.).

## ALTCHA v1 Provider (`BotChallengeProvider altcha`)

- **Pure-`std` Rust engine**: Built into `litehttpd_htaccess.so` via static
  `liblitehttpd_core.a` (zero external crates, zero extra `DT_NEEDED`, zero CDN).
- **HTTPS-only with graceful fallback**: WebCrypto `crypto.subtle.digest('SHA-256')`
  requires a secure context. Over HTTPS, LiteHTTPD serves an inline ALTCHA v1
  page (with Web Worker + `setTimeout` fallback) talking to same-path query
  endpoints `?__lha=challenge` (`GET`) and `?__lha=verify` (`POST`, 8 KB max).
  Over plain HTTP, LiteHTTPD automatically falls back to the `builtin` FNV-1a
  provider so visitors are never stranded.
- **Anti-replay & cookie interoperability**: Verified ALTCHA challenges are
  recorded in a dedicated SHM v4 replay table (`LHTal4`, expired-only eviction,
  fail-closed if all 4 ways are live). On success, ALTCHA mints the **same**
  HMAC-SHA256 `lhttpd_bot` cookie with the directory's effective `difficulty`,
  preventing downgrade when a stricter subdirectory requires higher difficulty.

## Operations & Observability

- **Shared secret**: `/run/litehttpd/botchallenge.secret` (mode `0640`,
  `root:<worker_group>` inside `0750 /run/litehttpd`). Override with
  `LITEHTTPD_BOT_SECRET`; rotate with `tools/rotate-botsecret.sh`.
- **Debug header**: `BotChallengeDebugHeader On` adds
  `X-LiteHTTPD-Challenge: <reason>` (e.g. `pass-cookie`, `rate-limit`,
  `fail-limit`, `conn-limit`, `brute-force`, `verifycaptcha`, `altcha-solved`,
  `blocked-max-tries`) for transparent troubleshooting.
- **Firewall status CLI**: Inspect active kernel bans and per-source counters
  (`brute-force`, `rate-limit`, `bot-challenge`, `manual`):
  ```bash
  litehttpd-firewalld status
  litehttpd-firewalld status --json
  ```
- **Migration auditor CLI**: Check `.htaccess` compatibility (including
  flagging legacy `BotChallengeSensitivity` or `[E=verifycaptcha: deny]` spacing):
  ```bash
  litehttpd-audit /var/www/html
  litehttpd-audit --json --strict /var/www/html/.htaccess
  ```
