---
title: Policy Integrity (Ed25519)
description: Cryptographic .htaccess signing (LHTSIG-V1), anti-rollback manifests, and atomic Last-Known-Good (LKG) hot-reload.
---

LiteHTTPD provides cryptographic `.htaccess` integrity verification (`LHTSIG-V1`, pure-`std` Rust SHA-512 + RFC 8032 PureEd25519 with zero OpenSSL/BoringSSL dependency) paired with optional read-only manifests and atomic **Last-Known-Good (LKG)** hot-reload.

## Threat Model & Separation of Privilege

In shared hosting and CMS deployments, a compromised PHP worker can often overwrite or delete `.htaccess` inside `public_html/` to inject malicious redirects or strip security rules. LiteHTTPD enforces strict privilege separation:

- **Process/Vhost-only controls**: signing and error-handling variables are never read from `.htaccess`.
- **Root-owned keyrings & manifests**: `LITEHTTPD_POLICY_PUBKEY_FILE` and `LITEHTTPD_POLICY_MANIFEST_FILE` must live in root-owned, non-symlinked paths outside web-writable directories.
- **Scoped binding (`LHTSIG-V1`)**: every `.htaccess.sig` binds `(domain, normalized scope, monotonic version, kid, expires, sha256)` so a signature from `/public` cannot be transplanted to `/admin` or another tenant.

## Server / Vhost Environment Variables

| Variable | Values / Default | Semantics |
| :--- | :--- | :--- |
| `LITEHTTPD_POLICY_SIGNING` | `off` (default) \| `verify` \| `enforce-root` | `verify`: every present `.htaccess` requires a valid `.htaccess.sig`; `enforce-root`: also requires `/.htaccess` + `/.htaccess.sig` at walk root |
| `LITEHTTPD_ON_POLICY_ERROR` | `fail-closed` \| `last-known-good` | Default when signing is active: `fail-closed` (`500`); `last-known-good` retains the prior verified AST on post-boot tamper or syntax errors |
| `LITEHTTPD_POLICY_PUBKEY_FILE` | `/etc/litehttpd/policy-pubkeys.txt` | Root-owned read-only keyring (`<kid>=ed25519:<base64_32B_pubkey>`, up to 16 active keys) |
| `LITEHTTPD_POLICY_MANIFEST_FILE` | *(optional)* | Read-only manifest (`<domain> <scope> <min_version> <required=0\|1>`) blocking double-deletion and rollback |
| `LITEHTTPD_POLICY_DOMAIN` | `default` | Tenant/cluster signing domain (`[A-Za-z0-9._-]{1,64}`) |
| `LITEHTTPD_POLICY_STRICT_UNKNOWN` | `0` \| `1` | Treat unknown directives as hard parse errors |
| `LITEHTTPD_POLICY_CLOCK_SKEW_SEC` | `60` (`0..300`) | Maximum allowed clock skew in seconds |

## Operational Workflow (`litehttpd-policy`)

```bash
# 1. Generate an Ed25519 keypair (0600 private key, refuses symlinks)
sudo install -d -m 0755 /etc/litehttpd
sudo litehttpd-policy keygen \
  --kid prod-2026 \
  --private-out /etc/litehttpd/policy.key \
  --public-out /etc/litehttpd/policy-pubkeys.txt
sudo chmod 0644 /etc/litehttpd/policy-pubkeys.txt

# 2. Sign a .htaccess file (or pass --recursive <dir>)
litehttpd-policy sign \
  --key /etc/litehttpd/policy.key \
  --domain site-a \
  --root /var/www/site-a/html \
  --version 1 \
  --expires +30d \
  /var/www/site-a/html/.htaccess

# 3. Generate an optional anti-deletion / anti-rollback manifest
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
```

## SHM Security Metrics (Cacheline 7)

Exposed via `litehttpd-firewalld metrics --prometheus` / `--json`:
- `litehttpd_policy_sig_verified_total`
- `litehttpd_policy_sig_failed_total`
- `litehttpd_policy_lkg_fallback_total`
- `litehttpd_policy_parse_errors_total`
