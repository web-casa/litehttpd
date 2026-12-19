---
title: "SSL / TLS"
description: "Configure SSL/TLS certificates, Let's Encrypt integration, and default Post-Quantum Cryptography (X25519MLKEM768) for OpenLiteSpeed and LiteHTTPD."
---

## Listener SSL Configuration

Enable SSL on a listener in `/usr/local/lsws/conf/httpd_config.conf`:

```apache
listener HTTPS {
    address                 *:443
    secure                  1
    keyFile                 /etc/letsencrypt/live/example.com/privkey.pem
    certFile                /etc/letsencrypt/live/example.com/fullchain.pem
    certChain               1
    sslProtocol             24
    ciphers                 ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
    enableECDHE             1
    enableDHE               0
    map                     example.com example.com, www.example.com
}
```

### SSL Parameters

| Parameter | Description |
|---|---|
| `keyFile` | Path to the PEM-encoded private key |
| `certFile` | Path to the PEM-encoded certificate (use fullchain for best compatibility) |
| `certChain` | Set to `1` to enable certificate chain verification |
| `sslProtocol` | Bitmask for enabled protocols. `24` = TLS 1.2 + TLS 1.3 |
| `ciphers` | Colon-separated cipher suite list |
| `enableECDHE` | Enable ECDHE key exchange (`1` = on) |
| `enableDHE` | Enable DHE key exchange (`0` = off, recommended for performance) |

### Protocol Bitmask Values

| Value | Protocol |
|---|---|
| 1 | SSL 3.0 (insecure, do not use) |
| 2 | TLS 1.0 (deprecated) |
| 4 | TLS 1.1 (deprecated) |
| 8 | TLS 1.2 |
| 16 | TLS 1.3 |
| 24 | TLS 1.2 + TLS 1.3 (recommended) |

## Let's Encrypt Integration

### Using Certbot

Install certbot and obtain certificates:

```bash
# AlmaLinux / Rocky
dnf install certbot

# Ubuntu / Debian
apt install certbot
```

Obtain a certificate using the webroot method. OLS serves the challenge files automatically:

```bash
certbot certonly --webroot -w /var/www/example.com/public/ -d example.com -d www.example.com
```

Then point the listener to the generated files:

```apache
keyFile                 /etc/letsencrypt/live/example.com/privkey.pem
certFile                /etc/letsencrypt/live/example.com/fullchain.pem
```

Restart OLS:

```bash
systemctl restart lsws
```

### Auto-Renewal

Certbot installs a systemd timer or cron job for renewal. Add a post-renewal hook to restart OLS:

```bash
# Create /etc/letsencrypt/renewal-hooks/deploy/restart-ols.sh
#!/bin/bash
systemctl restart lsws
```

```bash
chmod +x /etc/letsencrypt/renewal-hooks/deploy/restart-ols.sh
```

Test renewal:

```bash
certbot renew --dry-run
```

## Per-Virtual-Host SSL

For SNI-based multi-domain SSL, configure certificates per virtual host in the vhost config or via WebAdmin. OLS automatically selects the correct certificate based on the requested hostname.

In the WebAdmin GUI:
1. Go to **Virtual Hosts** > your vhost > **SSL**.
2. Set **Private Key File** and **Certificate File**.
3. Save and restart.

## HTTP to HTTPS Redirect

Add a rewrite rule to redirect all HTTP traffic to HTTPS. In the virtual host config:

```apache
rewrite {
    enable                  1
    rules                   <<<END_rules
RewriteCond %{HTTPS} !on
RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
    END_rules
}
```

Or in `.htaccess` (with the LiteHTTPD module):

```apache
RewriteEngine On
RewriteCond %{HTTPS} !on
RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
```

## OCSP Stapling

Enable OCSP stapling for faster SSL handshakes. In the WebAdmin GUI:

1. Go to **Listeners** > your HTTPS listener > **SSL** tab.
2. Set **Enable OCSP Stapling** to `Yes`.
3. Save and restart.

## Post-Quantum Cryptography (`X25519MLKEM768`)

**LiteHTTPD-Full** (`openlitespeed-litehttpd`, OpenLiteSpeed `1.9.6`) statically links **BoringSSL `0.20260713.0`** and **`lsquic 4.12.1`** with hybrid post-quantum key exchange (**`X25519MLKEM768`**, NIST FIPS 203 ML-KEM-768 combined with X25519) **enabled by default** on both **TLS 1.3 (TCP)** and **HTTP/3 (QUIC)** listeners whenever `sslProtocol` includes TLS 1.3 (e.g., `sslProtocol 24` or `16`).

### Security Scope & Honest Boundaries
- **Protected today**: Session key agreement (`X25519MLKEM768`) and symmetric bulk encryption/hashes (AES-256-GCM / ChaCha20-Poly1305 / SHA-256 / SHA-384) protect TLS 1.3 and HTTP/3 traffic against **"harvest now, decrypt later"** adversaries while seamlessly negotiating classical `X25519` for older clients.
- **Verification coverage**: Automated CI build-time gates verify `X25519MLKEM768` support across RPM, DEB, tarball, and container builds, and DEB verification containers run live dual-`SslContext` (`:7080` WebAdmin + `:8443` frontend) OpenSSL `3.5+` TCP TLS 1.3 `X25519MLKEM768` + `X25519` fallback handshakes. Automated HTTP/3 (QUIC) PQC handshake verification is planned as a follow-up CI gate.
- **Classical (algorithm-agile) today**: Public WebPKI X.509 server certificates (ECDSA P-256/P-384 / RSA) and short-lived Ed25519 signatures (`litehttpd-policy`, RFC 9421 Web Bot Auth) remain classical until public CAs and browsers finalize post-quantum certificate chains.

### Verify PQC Negotiation (OpenSSL 3.5+)
Verify that your live LiteHTTPD-Full listener negotiates `X25519MLKEM768` and still falls back cleanly to classical `X25519`:

```bash
# 1. Confirm PQC hybrid key exchange (requires OpenSSL >= 3.5 on the client)
openssl s_client -connect example.com:443 -servername example.com -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 \
  | grep -E 'Protocol|Cipher|Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key'

# 2. Confirm classical X25519 fallback for legacy TLS 1.3 clients
openssl s_client -connect example.com:443 -servername example.com -tls1_3 -groups X25519 </dev/null 2>&1 \
  | grep -E 'Protocol|Cipher|Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key'
```

### Measured TLS 1.3 Handshake Overhead (Fresh Connections, No Resumption)
Measured on an isolated 8 vCPU KVM (`Intel Xeon E-2288G`, 4-core pinned LiteHTTPD-Full `v2.14.0` / OLS `1.9.6` vs. 4-core pinned OpenSSL `3.5.10` `libssl` client, TLS 1.3, 1,000 sequential fresh handshakes + 10s 4-thread concurrent saturation, 0 errors):

| TLS 1.3 Key Exchange Group | Mean Latency | P50 Latency | P95 Latency | P99 Latency | 4-Thread Fresh Handshakes/sec |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `X25519` (classical) | 0.590 ms | 0.591 ms | 0.647 ms | 0.673 ms | 5,617.4 /s |
| **`X25519MLKEM768` (PQC hybrid)** | **0.816 ms** | **0.816 ms** | **0.860 ms** | **0.872 ms** | **4,205.8 /s (74.9%)** |

Enabling hybrid post-quantum key exchange adds only **`+0.225 ms` (225 µs)** to a fresh TLS 1.3 handshake (well under 1 ms) and zero overhead after the handshake completes on keep-alive HTTP/2 and HTTP/3 streams.

## Security Recommendations

- Use `sslProtocol 24` (TLS 1.2 + 1.3 only) so `X25519MLKEM768` is active for TLS 1.3 and HTTP/3 clients.
- Disable DHE in favor of ECDHE for better performance.
- Use a strong cipher list. Prefer GCM and ChaCha20 ciphers.
- Enable HSTS headers. See [Security Headers](/ols/security-headers/).
- Regularly renew certificates before expiration.

## Next Steps

- [Listeners](/ols/listeners/) -- listener configuration basics.
- [Security Headers](/ols/security-headers/) -- add HSTS and other headers.
- [Virtual Hosts](/ols/virtual-hosts/) -- per-vhost SSL settings.
