---
title: "Rust Applications (Axum / Actix / Rocket)"
description: "Deploy Rust web services (Axum, Actix-web, Rocket, Loco) behind LiteHTTPD with HTTP/3, TLS 1.3, Zstd compression, and 5D edge defense."
---

## Overview

Rust web frameworks such as **Axum**, **Actix-web**, **Rocket**, and **Loco** excel at low-latency business logic, but terminating HTTP/3 QUIC, automating TLS certificates, serving compressed static assets, and blocking abusive L7 bots at the edge are best handled by a dedicated edge server.

Placing **LiteHTTPD** in front of your Rust binary gives you:

- **HTTP/3 (QUIC) + TLS 1.3 0-RTT** termination with zero Rust code changes
- **Static `zstd 1.5.7` & Brotli** compression for JSON APIs and frontend assets
- **5D native edge defense** (ModSecurity 3.0.17 WAF, ALTCHA PoW, RFC 9421 Web Bot Auth, AI crawler `Content-Signal`, SHM v4 rate limiting, and `litehttpd-firewalld` auto-banning) before requests ever reach Tokio workers
- **Per-directory `.htaccess` rules** for security headers, CORS, cache control, and IP allowlists

---

## 1. Bind Your Rust Service to Loopback

Keep your Rust process bound to `127.0.0.1` so all public traffic passes through LiteHTTPD's TLS and 5D defense gates.

### Axum Example (`127.0.0.1:8080`)

```rust
use axum::{routing::get, Json, Router};
use serde_json::json;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    let app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/v1/status", get(|| async { Json(json!({ "status": "ok" })) }));

    let listener = TcpListener::bind("127.0.0.1:8080").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
```

> Actix-web (`HttpServer::new(...).bind(("127.0.0.1", 8080))`), Rocket (`address = "127.0.0.1"`, `port = 8080`), and Loco follow the exact same loopback pattern.

---

## 2. Manage the Rust Binary with systemd

Create `/etc/systemd/system/rustapp.service`:

```ini
[Unit]
Description=Rust Web Service (Axum)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=www-data
WorkingDirectory=/srv/rustapp
ExecStart=/srv/rustapp/target/release/rustapp
Restart=always
RestartSec=2
Environment=RUST_LOG=info
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```

Enable and start the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now rustapp
curl -fsS http://127.0.0.1:8080/healthz
```

---

## 3. Configure LiteHTTPD Proxy External App

Define the Rust upstream in `/usr/local/lsws/conf/httpd_config.conf`:

```apache
extprocessor rust_backend {
  type                    proxy
  address                 127.0.0.1:8080
  maxConns                200
  initTimeout             60
  retryTimeout            0
  persistConn             1
  respBuffer              0
}
```

> Setting `respBuffer 0` enables unbuffered streaming for **Server-Sent Events (SSE)** and chunked AI/LLM token responses.

---

## 4. Configure the Virtual Host & Static Offloading

In `/usr/local/lsws/conf/vhosts/rustapp/vhconf.conf`, serve static assets directly from LiteHTTPD while forwarding API and dynamic routes to `rust_backend`:

```apache
docRoot                   /srv/rustapp/public/
enableGzip                1
enableBr                  1

context /assets/ {
  location                /srv/rustapp/public/assets/
  allowBrowse             1
  extraHeaders            Cache-Control: public, max-age=31536000, immutable
}

context / {
  type                    proxy
  handler                 rust_backend
  addDefaultCharset       off
}
```

For WebSocket endpoints (such as `/ws`), add a dedicated WebSocket proxy block in `vhconf.conf`:

```apache
websocket /ws {
  address                 127.0.0.1:8080
}
```

---

## 5. Layer 5D Edge Defense via `.htaccess`

With LiteHTTPD enabled on the virtual host, drop a `.htaccess` in `/srv/rustapp/public/.htaccess` to enforce rate limiting, AI crawler rules, and security headers at the edge—without adding middleware crates to your Rust binary:

```apache
# Security headers
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "DENY"
Header always set Referrer-Policy "strict-origin-when-cross-origin"

# SHM v4 per-IP rate limiting on API routes
RateLimit 120/60

# Verify legitimate crawlers via RFC 9421 (Ed25519) & apply AI policy
VerifiedBotAuth On
AIPolicyDefault allow
AIPolicyRule GPTBot allow
```

Validate your rules offline before reloading:

```bash
litehttpd-audit /srv/rustapp/public
litehttpd-explain --docroot /srv/rustapp/public --uri /api/v1/status --ip 203.0.113.10
sudo /usr/local/lsws/bin/lswsctrl reload
```

---

## Next Steps

- [Reverse Proxy & Headers](/ols/reverse-proxy/) — forward `X-Forwarded-For` / `X-Forwarded-Proto` safely to Axum/Actix extractors.
- [Security Overview](/ols/security-overview/) — full 5D edge defense reference.
- [Dual-Track Architecture](/development/architecture/) — learn how LiteHTTPD itself uses pure-`std` Rust (`litehttpd-core`) inside its C11 LSIAPI hot path.
