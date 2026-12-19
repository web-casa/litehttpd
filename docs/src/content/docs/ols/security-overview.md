---
title: "Security Overview"
description: "Overview of OpenLiteSpeed security features and hardening options"
---

## Security Layers

OpenLiteSpeed provides security at multiple levels:

1. **Built-in protections** -- connection limits, per-client throttling, anti-DDoS
2. **ModSecurity** -- web application firewall with OWASP CRS
3. **Access control** -- IP-based restrictions at server, vhost, and context levels
4. **reCAPTCHA** -- server-level bot mitigation
5. **Security headers** -- HTTP response headers for browser-side protection
6. **Post-Quantum TLS 1.3 & HTTP/3** -- default `X25519MLKEM768` hybrid key exchange via BoringSSL `0.20260713.0` + `lsquic 4.12.1` in LiteHTTPD-Full (see [SSL / TLS](/ols/ssl/))
7. **LiteHTTPD module** -- `.htaccess`-based security directives (`Require`, `Order`/`Allow`/`Deny`, `Header`, `BotChallenge`, ALTCHA v1, `AIPolicy`, RFC 9421 Web Bot Auth)

## Built-in Protections

OLS includes several anti-abuse mechanisms configured in `httpd_config.conf`:

### Per-Client Throttling

```apache
security {
  perClientConnLimit {
    staticReqsPerSec      40
    dynReqsPerSec         4
    outBandwidth          0
    inBandwidth           0
    softLimit             500
    hardLimit             1000
    blockBadReq           1
    gracePeriod           15
    banPeriod             60
  }
}
```

| Setting | Description |
|---------|-------------|
| `staticReqsPerSec` | Max static file requests per second per IP |
| `dynReqsPerSec` | Max dynamic (PHP) requests per second per IP |
| `softLimit` | Connections at which throttling begins |
| `hardLimit` | Connections at which new connections are refused |
| `blockBadReq` | Block malformed HTTP requests (set to `1`) |
| `gracePeriod` | Seconds before ban takes effect |
| `banPeriod` | Seconds an IP is banned after exceeding limits |

### Connection Limits

```apache
tuning {
  maxConnections          10000
  maxSSLConnections       10000
  connTimeout             300
  maxKeepAliveReq         10000
  keepAliveTimeout        5
}
```

### CGI Security

OLS does not enable CGI by default. If needed, restrict it carefully:

```apache
security {
  CGIRLimit {
    maxCGIInstances       20
    minUID                11
    minGID                10
    forceGID              0
  }
}
```

## Access Control

OLS provides native IP-based access control at three levels:

- **Server level** -- applies to all requests
- **Virtual host level** -- applies to a specific vhost
- **Context level** -- applies to a specific URL path

See [Access Control](/ols/security-access-control/) for detailed configuration.

## ModSecurity (WAF)

OLS includes built-in ModSecurity v3 support for web application firewall protection. Combined with the OWASP Core Rule Set, it defends against SQL injection, XSS, and other common attacks.

See [ModSecurity](/ols/security-modsecurity/) for setup instructions.

## reCAPTCHA Protection

OLS can present a CAPTCHA challenge to suspicious clients before allowing access, providing server-level DDoS mitigation without application changes.

See [reCAPTCHA](/ols/security-recaptcha/) for configuration.

## Security Headers

HTTP security headers instruct browsers to enable protections like HSTS, CSP, and frame embedding restrictions. Configure them natively in OLS or via `.htaccess` with the LiteHTTPD module.

See [Security Headers](/ols/security-headers/) for examples.

## Post-Quantum Transport Security (PQC)

LiteHTTPD-Full (`openlitespeed-litehttpd`) links BoringSSL `0.20260713.0` and `lsquic 4.12.1` with hybrid post-quantum key exchange (**`X25519MLKEM768`**, NIST FIPS 203 ML-KEM-768 + X25519) enabled by default on both TLS 1.3 (TCP) and HTTP/3 (QUIC) listeners, mitigating "harvest now, decrypt later" attacks while automatically falling back to classical `X25519` for legacy clients. Public WebPKI server certificates and short-lived Ed25519 signing keys remain classical (algorithm-agile) pending CA/browser PQC certificate standardization. See [SSL / TLS](/ols/ssl/#post-quantum-cryptography-x25519mlkem768) for verification commands and handshake overhead benchmarks.

## LiteHTTPD Module Security Features

When the LiteHTTPD module (`litehttpd_htaccess.so`) is installed, you gain `.htaccess`-based security controls that are familiar to Apache administrators:

### Authentication and Authorization

```apache
# .htaccess
<RequireAll>
  Require ip 192.168.1.0/24
  Require valid-user
</RequireAll>
```

### Legacy Access Control

```apache
# .htaccess
Order Deny,Allow
Deny from all
Allow from 192.168.1.0/24
```

### Brute Force Protection

Block PHP execution in upload directories:

```apache
# wp-content/uploads/.htaccess
<FilesMatch "\.php$">
  Require all denied
</FilesMatch>
```

### Security Headers via .htaccess

```apache
Header set X-Frame-Options "SAMEORIGIN"
Header set X-Content-Type-Options "nosniff"
Header set Strict-Transport-Security "max-age=31536000; includeSubDomains"
```

## Recommended Security Checklist

- [ ] Change WebAdmin default password (port 7080)
- [ ] Restrict WebAdmin to trusted IPs
- [ ] Enable per-client throttling
- [ ] Install and configure ModSecurity with OWASP CRS
- [ ] Set security response headers (HSTS, CSP, X-Frame-Options)
- [ ] Disable directory listing (`autoIndex` set to `0`)
- [ ] Block access to sensitive files (`.env`, `.git`, `.htaccess`)
- [ ] Use TLS 1.2+ and disable weak ciphers (see [SSL/TLS](/ols/ssl/))
- [ ] Set `blockBadReq` to `1` in per-client throttle config
- [ ] Restrict PHP execution in upload/static directories
