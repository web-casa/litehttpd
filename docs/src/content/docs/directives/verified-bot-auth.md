---
title: Verified Bot Auth (RFC 9421)
description: Zero-dependency RFC 9421 Ed25519 Web Bot Auth, trusted crawler CIDR verification, programmable BOT_SCORE, and AIPolicyVerify.
---

LiteHTTPD provides zero-dependency cryptographic and network-origin crawler verification directly inside `litehttpd_htaccess.so` (powered by pure-`std` Rust `litehttpd-core` **ABI v6**, zero OpenSSL/BoringSSL dependency, `catch_unwind` FFI isolation):

- **RFC 9421 / RFC 8941 Ed25519 Web Bot Auth**: verifies `Signature-Input` + `Signature` (`tag="web-bot-auth"`, `alg="ed25519"`) with mandatory `Signature-Agent` binding and `strict` (default) vs `compat` policy.
- **Merged Official CIDR Index**: O(log M) binary search over per-crawler merged IPv4/IPv6 intervals compiled from `/etc/litehttpd/verified-bots.conf`.
- **Six-State Verification Machine**: invalid or replayed RFC 9421 signatures **never** fall back to IP/CIDR verification.
- **Programmable `BOT_SCORE` (`0..100`) & 7 Write-Protected Env Vars**: evaluated at stage `(00)` of `on_uri_map` before `SetEnv`, `RewriteRule`, `<If>`, and `AIPolicy`.

## Trust Bundle (`/etc/litehttpd/verified-bots.conf`)

Workers automatically hot-reload `/etc/litehttpd/verified-bots.conf` (overridable via `LITEHTTPD_VERIFIED_BOTS_FILE`) when metadata changes. Every parent directory and the bundle file must be `root`-owned (`0755` / `0644`, no symlinks); violations fail closed with **HTTP 500**.

```bash
# Optional local Ed25519 partner key overlay
sudo install -d -m 0755 -o root -g root /etc/litehttpd
sudo tee /etc/litehttpd/verified-bots.local.conf >/dev/null <<'EOF'
key partner-k1 bot=gptbot alg=ed25519 pub=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=
EOF
sudo chmod 0644 /etc/litehttpd/verified-bots.local.conf

# Fetch official HTTPS JSON IP feeds, verify, and publish atomically
sudo litehttpd-update-verified-bots
```

## Trusted Proxy Peeling (`LITEHTTPD_TRUSTED_PROXIES`)

Behind Cloudflare, AWS ALB, HAProxy, or Nginx:

1. Set process/vhost environment variable `LITEHTTPD_TRUSTED_PROXIES="10.0.0.0/8,172.16.0.0/12"`. `.htaccess` can never widen trusted proxies.
2. Keep OpenLiteSpeed's global `useClientIpInHeader` set to **`0` (disabled)** so LiteHTTPD performs right-to-left `X-Forwarded-For` peeling safely without leftmost-hop spoofing.

## `.htaccess` Directives (`AllowOverride Limit`)

| Directive | Default | Description |
| :--- | :--- | :--- |
| `VerifiedBot On\|Off` | `Off` | Enables stage `(00)` verification, `BOT_SCORE`, anti-cache-poisoning headers, and the 7 read-only env vars |
| `VerifiedBotNonceReplay On\|Off` | `Off` | Requires RFC 9421 `nonce="..."` and enforces single-host replay rejection via isolated SHM table `LHTvb4` |
| `VerifiedBotMaxWindow <1..3600>` | `300` | Maximum allowed `expires - created` lifetime (seconds) on RFC 9421 signatures |
| `VerifiedBotSigPolicy strict\|compat` | `strict` | `strict` requires `GET`/`HEAD` + `@method` + full target URI; `compat` permits `@authority`-only signatures |
| `AIPolicyVerify Off\|spoof-deny\|spoof-challenge\|require-verified` | `Off` | Couples verification into [AIPolicy](/directives/ai-policy/) enforcement (implicitly enables `VerifiedBot`) |

## Protected Environment Variables & `BOT_SCORE`

Lower `BOT_SCORE` means lower risk (`0` = verified crawler, `100` = maximum risk). All 7 variables are write-protected against `SetEnv`, `SetEnvIf`, `BrowserMatch`, and `RewriteRule [E=...]`:

- `VERIFIED_BOT`, `VERIFIED_BOT_METHOD` (`rfc9421|cidr|""`), `VERIFIED_BOT_ASSURANCE` (`request|authority|cidr|""`), `VERIFIED_BOT_CATEGORY`
- `VERIFIED_BOT_SPOOFED` (`1` when UA claims a known bot with active bundle material and fails verification, else `0`)
- `BOT_SCORE` (`"0"`..`"100"`), `BOT_SCORE_REASONS`

```apache
# Allow verified crawlers, block spoofed bots with 403 JSON, challenge suspicious scrapers:
VerifiedBot On
VerifiedBotNonceReplay On
AIPolicy search=allow ai-train=payment ai-input=allow
AIPolicyLicense /licenses/rsl.xml
AIPolicyVerify spoof-deny

BotChallenge On
BotChallengeMode on-demand
BotChallengeIf "%{ENV:BOT_SCORE} -ge 60 && %{ENV:VERIFIED_BOT} == ''"
```

## CLI Signing & Offline CI Simulation

```bash
# Generate an Ed25519 partner keypair
litehttpd-policy bot-keygen --kid partner-2026 --bot partnerbot \
  --private-out /etc/litehttpd/partner.key --public-out /etc/litehttpd/partner.pub.conf

# Validate compiled trust bundle
litehttpd-policy bot-verify-bundle /etc/litehttpd/verified-bots.conf

# Simulate verified Googlebot offline in CI
litehttpd-explain --root /var/www/html --uri /articles/2026 \
  --ip 66.249.66.1 --ua "Mozilla/5.0 (compatible; Googlebot/2.1)" \
  --bot-bundle /etc/litehttpd/verified-bots.conf \
  --expect-status 200 --expect-verified-bot googlebot --expect-bot-score-max 0
```
