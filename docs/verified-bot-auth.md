# Verified Bot Auth (RFC 9421 + Trusted Crawler CIDRs), `BOT_SCORE` & `AIPolicyVerify`

LiteHTTPD `v2.12.0` adds zero-dependency cryptographic and network-origin crawler verification directly inside `litehttpd_htaccess.so` (powered by pure-`std` Rust `litehttpd-core` ABI v5 — zero OpenSSL/BoringSSL dependency, MSRV 1.75.0, `catch_unwind` FFI isolation):

1. **RFC 9421 / RFC 8941 Ed25519 Web Bot Auth**: verifies `Signature-Input` + `Signature` (`tag="web-bot-auth"`, `alg="ed25519"`) with mandatory `Signature-Agent` binding, `GET`/`HEAD`-only safety, and configurable `strict` (default, full request target) vs `compat` (`@authority`-only) policy.
2. **Per-Bot Merged Official CIDR Index**: O(log M) binary search over per-crawler merged IPv4/IPv6 intervals compiled from `/etc/litehttpd/verified-bots.conf`.
3. **Six-State Verification Machine**: invalid or replayed RFC 9421 signatures **never** fall back to IP/CIDR verification, even when the request originates from an official crawler IP range.
4. **Programmable `BOT_SCORE` (`0..100`) & 7 Read-Only Security Environment Variables**: evaluated at stage `(00)` of `on_uri_map` (before `SetEnv`, `SetEnvIf`, `RequestHeader`, `RewriteRule`, `<If>`, and `AIPolicy`) and write-protected against `.htaccess` spoofing.
5. **`AIPolicyVerify` (`spoof-deny | spoof-challenge | require-verified`)**: couples cryptographic/CIDR verification directly into per-directory `AIPolicy` enforcement with automatic LSCache anti-poisoning headers.

---

## 1. Trust Bundle (`/etc/litehttpd/verified-bots.conf`)

By default, LiteHTTPD loads `/etc/litehttpd/verified-bots.conf` (overridable at the process/vhost level via `LITEHTTPD_VERIFIED_BOTS_FILE`).

### File Ownership & Fail-Closed Contract
- Every directory component from `/` down to the bundle file is opened step-by-step with `O_NOFOLLOW` and verified to be `root`-owned with zero `S_IWGRP | S_IWOTH` bits (`0755` directories, `0644` file).
- Any symlink, permission violation, or syntax error fails closed with **HTTP `500`** (`Cache-Control: private, no-store`).
- **Anti-Silent-Degradation Rule**: if a directory enables `AIPolicyVerify` (`spoof-deny`, `spoof-challenge`, or `require-verified`) and `/etc/litehttpd/verified-bots.conf` is missing, empty, or contains only expired keys with zero CIDRs, LiteHTTPD fails closed with **HTTP `500`** instead of silently allowing spoofed crawlers through.
- **Anti-Cache-Poisoning Lock**: whenever `VerifiedBot` or `AIPolicyVerify` is active, LiteHTTPD enforces `Cache-Control: private, no-store`, `X-LiteSpeed-Cache-Control: no-cache`, and merges `Vary: User-Agent, Signature, Signature-Input` **after** all `Header`, `Expires`, and `CacheEnable` directives so neither LSCache nor upstream shared CDNs/proxies can serve cached genuine-crawler responses to spoofed IPs or replayed nonces.

### Bundle Syntax
```text
# Declare a crawler identity, category (search|ai-train|ai-input|other),
# comma-separated case-insensitive User-Agent tokens, and optional default Signature-Agent:
bot googlebot category=search ua=Googlebot,GoogleOther
cidr 66.249.64.0/19 bot=googlebot
cidr 2001:4860:4801::/48 bot=googlebot

bot gptbot category=ai-train ua=GPTBot agent="https://openai.com/gptbot"
key oai-2026-q4 bot=gptbot alg=ed25519 pub=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik= expires=1893456000
cidr 20.171.206.0/24 bot=gptbot
```

### Automated Supply-Chain Sync (`litehttpd-update-verified-bots`)
Use `litehttpd-update-verified-bots` (`tools/update-verified-bots.sh`) to fetch official HTTPS JSON IP feeds (Googlebot, Bingbot, GPTBot, OAI-SearchBot, ChatGPT-User, Applebot, PerplexityBot) and merge local Ed25519 keys from `/etc/litehttpd/verified-bots.local.conf`:

```bash
# Optional local key overlay (root:root 0644)
sudo install -d -m 0755 -o root -g root /etc/litehttpd
sudo tee /etc/litehttpd/verified-bots.local.conf >/dev/null <<'EOF'
key partner-k1 bot=gptbot alg=ed25519 pub=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=
EOF
sudo chmod 0644 /etc/litehttpd/verified-bots.local.conf

# Fetch pinned HTTPS feeds (--max-redirs 0, TLS >= 1.2, rejects RFC 1918 / loopback /
# overly broad < /8 IPv4 or < /24 IPv6), verify via litehttpd-policy, and publish atomically:
sudo litehttpd-update-verified-bots
```

Workers automatically hot-reload `/etc/litehttpd/verified-bots.conf` via nanosecond `(dev, ino, size, mtim, ctim)` metadata checks without restarting OpenLiteSpeed.

---

## 2. Trusted Proxy Configuration (`LITEHTTPD_TRUSTED_PROXIES`)

When OpenLiteSpeed sits behind a reverse proxy or CDN (Cloudflare, AWS ALB, HAProxy, Nginx):

1. Set the **administrator-only** environment variable `LITEHTTPD_TRUSTED_PROXIES` (comma/space-separated IPv4/IPv6 IPs or canonical CIDRs, e.g. `LITEHTTPD_TRUSTED_PROXIES="10.0.0.0/8,172.16.0.0/12"`). Directory `.htaccess` files can **never** widen trusted proxy ranges.
2. **CRITICAL OLS Requirement**: keep OpenLiteSpeed's global `useClientIpInHeader` set to **`0` (disabled)**. Do **not** rely on OLS `"Trusted IP Only"` (`2`) or `"Yes"` (`1`), because OLS selects the *leftmost* `X-Forwarded-For` entry when rewriting `REMOTE_ADDR`. (As defense-in-depth, LiteHTTPD also inspects OLS's pre-rewrite `PROXY_REMOTE_ADDR` TCP peer address before running right-to-left XFF peeling.)
3. **Right-to-Left Peeling**:
   - If the direct TCP peer is **not** in `LITEHTTPD_TRUSTED_PROXIES`, all `X-Forwarded-For` and `X-Forwarded-Proto` headers are ignored.
   - If the direct TCP peer **is** trusted, LiteHTTPD concatenates all `X-Forwarded-For` headers in wire order (up to 2,048 bytes) and walks **right-to-left**, stopping at the first non-trusted IP. Any malformed IP token fails closed with **HTTP `500`** (never skipping over garbage to read a left-side attacker-injected hop).

---

## 3. `.htaccess` Directives (`ALLOW_OVERRIDE_LIMIT`)

All 5 directives are valid at the directory top level or inside `<IfModule>` (rejected as syntax hard errors inside runtime `<If>`, `<Files>`, `<FilesMatch>`, or `<Limit>` containers):

| Directive | Default | Description |
|---|---|---|
| `VerifiedBot On\|Off` | `Off` | Enables stage `(00)` crawler verification, `BOT_SCORE`, anti-cache-poisoning headers, and the 7 `VERIFIED_BOT*` / `BOT_SCORE*` environment variables. |
| `VerifiedBotNonceReplay On\|Off` | `Off` | Requires an RFC 9421 `nonce="..."` parameter and inserts `v:<sha256_prefix>` into the isolated `LHTvb4` SHM table. Replays are rejected (`LHT_VB_RES_SIG_REPLAYED`) and never fall back to CIDR. |
| `VerifiedBotMaxWindow <1..3600>` | `300` | Maximum allowed `expires - created` lifetime (seconds) on RFC 9421 signatures. |
| `VerifiedBotSigPolicy strict\|compat` | `strict` | `strict` requires `GET`/`HEAD` + `@method` + unambiguous full target URI (`@target-uri`, `@scheme`+`@authority`+`@request-target`, or `@scheme`+`@authority`+`@path`+`@query` with a non-empty query); `compat` permits `@authority`-only signatures (`VERIFIED_BOT_ASSURANCE=authority`, stateless `BOT_SCORE=10`). |
| `AIPolicyVerify Off\|spoof-deny\|spoof-challenge\|require-verified` | `Off` | Couples `VerifiedBot` into `AIPolicy` (implicitly activating `VerifiedBot` when `!= Off`; reset to `Off` by `AIPolicy Off`). |

> **Single-Host Nonce Replay Scope (`LHTvb4`)**: `VerifiedBotNonceReplay On` uses the 6th isolated shared-memory table `LHTvb4` (2,048 4-way set-associative slots inside the existing 4 MiB `LHTbf4` SHM pool, preserving 100% state across rolling upgrades). Replay state is shared across all OLS worker processes on **one host**; multi-node active-active clusters should pair replay protection with short `VerifiedBotMaxWindow` (e.g., `60`–`120`s) or connection affinity.

---

## 4. Protected Environment Variables & `BOT_SCORE` (`0..100`)

When `VerifiedBot` is active, 7 read-only session environment variables are exported before `<If>`, `Require expr`, `RewriteCond`, and LSAPI/PHP backends (write-protected against `SetEnv`, `SetEnvIf`, `BrowserMatch`, and `RewriteRule [E=...]`):

- `VERIFIED_BOT`: canonical `bot_id` (e.g. `googlebot`, `gptbot`) or `""`
- `VERIFIED_BOT_METHOD`: `rfc9421` | `cidr` | `""`
- `VERIFIED_BOT_ASSURANCE`: `request` | `authority` | `cidr` | `""`
- `VERIFIED_BOT_CATEGORY`: `search` | `ai-train` | `ai-input` | `other` | `""`
- `VERIFIED_BOT_SPOOFED`: `1` if `User-Agent` claims a known bot with active keys/CIDRs in the bundle and verification failed, else `0`
- `BOT_SCORE`: integer string `"0"`..`"100"`
- `BOT_SCORE_REASONS`: comma-separated deterministic reason codes

| Signal | Delta | Reason Token |
|---|---:|---|
| Verified bot (`request` or `cidr`, or `authority` + `VerifiedBotNonceReplay On`) | `= 0` | `verified_bot` |
| Verified bot (`compat` `@authority`-only without `VerifiedBotNonceReplay On`) | `= 10` | `verified_bot,authority_only_sig` |
| Unverified UA claiming known bot with active bundle material | `+75` | `ua_spoofed_bot` |
| Invalid or replayed RFC 9421 `web-bot-auth` signature | `+40` | `invalid_bot_signature` |
| Known automation client UA (`curl`, `python-requests`, `HeadlessChrome`, etc.) | `+35` | `automated_ua` |
| Empty or `< 8`-byte `User-Agent` | `+30` | `empty_or_short_ua` |
| Missing `Accept` header | `+15` | `missing_accept` |
| Browser `Mozilla/` UA missing both `Accept-Language` and `Sec-Fetch-Mode` | `+20` | `browser_ua_missing_headers` |
| SHM `http_fails >= 5` in current `BotChallengeFailWindow` | `+25` | `http_error_burst` |
| SHM `challenge_fails >= 2` or active IP block (`blocked_until > now`) | `+35` | `challenge_failures` |
| Valid `lhttpd_bot` PoW clearance cookie (only when `blocked_until <= now`) | `-35` | `challenge_cleared` |

### Recipes
```apache
# 1. Allow verified search & licensed AI crawlers; block spoofed bots with 403 JSON;
#    challenge suspicious unverified scrapers via BOT_SCORE:
VerifiedBot On
VerifiedBotNonceReplay On
AIPolicy search=allow ai-train=payment ai-input=allow
AIPolicyLicense /licenses/rsl.xml
AIPolicyVerify spoof-deny

BotChallenge On
BotChallengeMode on-demand
BotChallengeIf "%{ENV:BOT_SCORE} -ge 60 && %{ENV:VERIFIED_BOT} == ''"
```

---

## 5. CLI Tooling (`litehttpd-policy`, `litehttpd-explain`, `litehttpd-audit`)

```bash
# 1. Generate an Ed25519 Web Bot Auth test/partner keypair
litehttpd-policy bot-keygen \
  --kid partner-2026 \
  --bot partnerbot \
  --private-out /etc/litehttpd/partner.key \
  --public-out /etc/litehttpd/partner.pub.conf

# 2. Validate a compiled verified-bots.conf bundle
litehttpd-policy bot-verify-bundle /etc/litehttpd/verified-bots.conf

# 3. Sign an outbound HTTP request (RFC 9421 strict @method + @target-uri + Signature-Agent)
litehttpd-policy bot-sign \
  --key /etc/litehttpd/partner.key \
  --authority example.com \
  --scheme https \
  --method GET \
  --uri "/articles/2026?page=1" \
  --signature-agent "https://partner.example/bot" \
  --nonce "req-0001" \
  --expires +300s

# 4. Simulate offline in CI with litehttpd-explain
litehttpd-explain \
  --root /var/www/html \
  --uri /articles/2026 \
  --ip 66.249.66.1 \
  --ua "Mozilla/5.0 (compatible; Googlebot/2.1)" \
  --bot-bundle /etc/litehttpd/verified-bots.conf \
  --expect-status 200 \
  --expect-verified-bot googlebot \
  --expect-bot-score-max 0
```
