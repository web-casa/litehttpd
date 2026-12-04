# Per-Directory `AIPolicy` (Declaration + Runtime Enforcement)

LiteHTTPD v2.11.0 provides directory-scoped AI crawler governance directly inside
`.htaccess`, combining machine-readable policy headers (`Content-Signal` and RSL
`Link: rel="license"`) with deterministic runtime enforcement (`allow`, `deny`,
`payment` HTTP `402`, and isolated `BotChallenge` PoW).

> **Identity note**: `AIPolicy` classifies cooperative and known crawlers by
> deterministic `User-Agent` matching (`identity: "ua-heuristic"`). Pair with
> `RateLimit` and `BotChallenge` for defense against spoofed scrapers.

---

## 1. Directives (`AllowOverride Limit`, Directory Top-Level Only)

`AIPolicy*` directives are valid at the top level of `.htaccess` (or inside
`<IfModule>`), and are rejected as syntax errors inside runtime containers
(`<If>`, `<Files>`, `<FilesMatch>`, `<Limit>`, `<LimitExcept>`).

```apache
# /var/www/site/.htaccess — site-wide policy
AIPolicy search=allow ai-train=payment ai-input=challenge
AIPolicySignal On
AIPolicyLicense /licenses/rsl.xml
AIPolicyExempt ^PartnerResearchBot/1\.0
AIPolicyBot ai-train MyCustomDatasetBot
```

```apache
# /var/www/site/blog/.htaccess — override open directory
AIPolicy Off
```

| Directive | Syntax | Inheritance |
|---|---|---|
| `AIPolicy` | `Off` \| `[search=<act>] [ai-train=<act>] [ai-input=<act>]` (`<act>` ∈ `allow\|deny\|payment\|challenge`) | Per-category override; `Off` resets parent categories |
| `AIPolicySignal` | `On` \| `Off` | Singleton (child overrides parent); emits tri-state `Content-Signal` only for explicitly configured categories |
| `AIPolicyLicense` | `<url>` \| `Off` \| `None` | Singleton; validates safe `/...` or `http(s)://...` URL and appends deduplicated `<url>; rel="license"; type="application/rsl+xml"` |
| `AIPolicyExempt` | `<pcre2-regex>` | Cumulative across parent/child; matching UAs receive `allow` (`AI_POLICY_ACTION=exempt`) |
| `AIPolicyBot` | `<none\|search\|ai-train\|ai-input> <ua-substring>` | Cumulative (last/child wins); overrides built-in classifier |

---

## 2. Two-Phase Execution & Programmable `ap_expr` Variables

1. **Stage 1 (Early Classification — before `<If>` and `Require expr`)**:
   Exports per-request environment variables when any `AIPolicy*` directive is in scope:
   - `AI_BOT_CATEGORY`: `none` | `search` | `ai-train` | `ai-input`
   - `AI_BOT_NAME`: matched canonical or custom bot token (or `""`)
   - `AI_POLICY_ACTION`: `allow` | `deny` | `payment` | `challenge` | `exempt`

   Example composition with `Require expr`:
   ```apache
   Require expr %{ENV:AI_BOT_CATEGORY} != 'ai-train'
   ```

2. **Stage 2 (Runtime Enforcement & Cache Safety)**:
   - `allow`: continues request (`200`) and increments `litehttpd_ai_policy_allowed_total` for classified bots.
   - `deny`: returns `403 Forbidden` JSON (`{"error":"forbidden","policy":"ai-policy",...}`), immune to `ErrorDocument 403`.
   - `payment`: returns `402 Payment Required` JSON (`{"error":"payment_required",...,"license":"..."}`) + RSL `Link` header, immune to `ErrorDocument 402`.
   - `challenge`: escalates to `BotChallenge` with 3-state isolation:
     - `BotChallenge` unset → auto-arms safe default builtin JS PoW;
     - `BotChallenge On` → uses directory `BotChallenge` settings while bypassing generic `BotChallengeIf` / `BotChallengeExempt` / `BotChallengeRobotList` filters;
     - Explicit `BotChallenge Off` → fails closed (`403 Forbidden`).
   - Whenever any non-`allow` action is configured, LiteHTTPD merges `Vary: User-Agent` and sets `Cache-Control: private, no-store` + `X-LiteSpeed-Cache-Control: no-cache` on `402`/`403`/challenge responses to prevent LSCache/CDN poisoning.

---

## 3. Offline Simulation & Static Audit

```bash
# Audit .htaccess files for LHT-AI-001 syntax, container, and semantic warnings
litehttpd-audit --strict /var/www/site/.htaccess

# Simulate GPTBot vs Googlebot offline
litehttpd-explain --root /var/www/site --uri /article \
  --ua "Mozilla/5.0 (compatible; GPTBot/1.2)" \
  --expect-status 402
```
