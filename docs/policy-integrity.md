# Ed25519 `.htaccess` Policy Integrity & Atomic Hot-Reload

LiteHTTPD v2.11.0 introduces cryptographic `.htaccess` integrity verification
(`LHTSIG-V1`, pure-`std` Rust SHA-512 + RFC 8032 PureEd25519 with zero
OpenSSL/BoringSSL compile or runtime dependency) paired with optional read-only
manifest governance and atomic **Last-Known-Good (LKG)** hot-reload.

---

## 1. Threat Model & Trust Boundaries

In shared hosting, CMS deployments (e.g., WordPress), and regulated environments,
a compromised web-application worker can often overwrite or delete `.htaccess`
files inside `public_html/` (for example, injecting malicious `RewriteRule`
phishing redirects or stripping `Require` / `BotChallenge` gates).

LiteHTTPD enforces strict separation of privilege:
- **Signing & error-handling knobs are process/vhost-level ONLY** (never read
  from `.htaccess` directives).
- **Public keys (`LITEHTTPD_POLICY_PUBKEY_FILE`) and manifests
  (`LITEHTTPD_POLICY_MANIFEST_FILE`)** must reside in root-owned, non-symlinked,
  non-world/group-writable paths outside web-writable directories.
- **Domain + Canonical Scope + Version Binding (`LHTSIG-V1`)**: Every `.htaccess.sig`
  cryptographically binds `(domain, normalized scope, monotonic version, kid,
  expires, sha256)` so a valid `.htaccess` + `.htaccess.sig` pair from `/public`
  cannot be copied into `/admin` or across tenants.

---

## 2. Server / Vhost Environment Variables

| Variable | Values / Default | Semantics |
|---|---|---|
| `LITEHTTPD_POLICY_SIGNING` | `off` (default) \| `verify` \| `enforce-root` | `verify`: every present `.htaccess` must have a valid `.htaccess.sig`; `enforce-root`: also requires `/.htaccess` + `/.htaccess.sig` at the walk root |
| `LITEHTTPD_ON_POLICY_ERROR` | `fail-closed` \| `last-known-good` | Default when signing is `off`: Apache tolerant mode; default when signing is active: `fail-closed`. `last-known-good` retains the prior verified AST on post-boot tamper or syntax errors |
| `LITEHTTPD_POLICY_PUBKEY_FILE` | `/etc/litehttpd/policy-pubkeys.txt` | Root-owned read-only keyring (`<kid>=ed25519:<base64_32B_pubkey>`, up to 16 active keys; corrupt/missing keyring always fails closed) |
| `LITEHTTPD_POLICY_MANIFEST_FILE` | *(optional)* | Root-owned read-only manifest (`<domain> <scope> <min_version> <required=0\|1>`) preventing `.htaccess`+`.htaccess.sig` double-deletion and signature version rollback across worker restarts |
| `LITEHTTPD_POLICY_DOMAIN` | `default` | Tenant / cluster signing domain (`[A-Za-z0-9._-]{1,64}`) |
| `LITEHTTPD_POLICY_STRICT_UNKNOWN` | `0` (default) \| `1` | Treat unknown directives as hard parse errors (triggering LKG or `500`) |
| `LITEHTTPD_POLICY_CLOCK_SKEW_SEC` | `60` (`0..300`) | Maximum allowed clock skew in seconds |

Any unrecognized value in `LITEHTTPD_POLICY_*` fails closed (`HTTP 500`).

---

## 3. Operational Workflow (`litehttpd-policy`)

```bash
# 1. Generate an Ed25519 keypair (private key atomically created with 0600, refuses symlinks)
sudo install -d -m 0755 /etc/litehttpd
sudo litehttpd-policy keygen \
  --kid prod-2026 \
  --private-out /etc/litehttpd/policy.key \
  --public-out /etc/litehttpd/policy-pubkeys.txt
sudo chmod 0644 /etc/litehttpd/policy-pubkeys.txt

# 2. Sign one .htaccess (or pass --recursive <dir> to sign the whole tree)
litehttpd-policy sign \
  --key /etc/litehttpd/policy.key \
  --domain site-a \
  --root /var/www/site-a/html \
  --version 1 \
  --expires +30d \
  /var/www/site-a/html/.htaccess

# 3. (Optional) Generate a read-only anti-deletion / anti-rollback manifest
sudo litehttpd-policy manifest-gen \
  --domain site-a \
  --root /var/www/site-a/html \
  --out /etc/litehttpd/policy-manifest.txt

# 4. Verify offline or simulate via litehttpd-explain
litehttpd-policy verify \
  --keyring /etc/litehttpd/policy-pubkeys.txt \
  --domain site-a \
  --root /var/www/site-a/html \
  /var/www/site-a/html/.htaccess

litehttpd-explain \
  --root /var/www/site-a/html \
  --uri /admin \
  --policy-signing verify \
  --policy-domain site-a \
  --policy-pubkey /etc/litehttpd/policy-pubkeys.txt \
  --format json
```

---

## 4. SHM Security Metrics (Cacheline 7)

Exposed via `litehttpd-firewalld metrics --prometheus` / `--json`:
- `litehttpd_policy_sig_verified_total`
- `litehttpd_policy_sig_failed_total`
- `litehttpd_policy_lkg_fallback_total`
- `litehttpd_policy_parse_errors_total`
