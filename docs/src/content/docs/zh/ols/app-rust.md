---
title: "Rust 应用（Axum / Actix / Rocket）"
description: "使用 LiteHTTPD 前置代理 Rust Web 服务（Axum、Actix-web、Rocket、Loco），一键获得 HTTP/3、TLS 1.3、Zstd 压缩与 5D 原生边缘防御。"
---

## 概述

**Axum**、**Actix-web**、**Rocket**、**Loco** 等 Rust Web 框架在低延迟业务逻辑上表现极为出色；而将 HTTP/3 QUIC 终结、TLS 证书管理、静态资源压缩与 L7 边缘安全防护交给专职 Web 服务器处理，可以让业务二进制保持精简与高稳定。

在 Rust 服务前置部署 **LiteHTTPD**，可零改动业务代码获得：

- **HTTP/3 (QUIC) + TLS 1.3 0-RTT** 原生接入
- **静态编译 `zstd 1.5.7` 与 Brotli** 高效压缩 API JSON 与前端静态文件
- **原生 5D 边缘防御**（ModSecurity 3.0.17 WAF、ALTCHA PoW、RFC 9421 Web Bot Auth、AI 爬虫 `Content-Signal`、SHM v4 限流及 `litehttpd-firewalld` 自动封禁），恶意流量在抵达 Tokio Worker 前即被拦截
- **目录级 `.htaccess` 治理**，热更新安全响应头、缓存策略与 IP 白名单，无需重新编译 Rust 业务

---

## 1. 将 Rust 服务仅监听在本地回环

让 Rust 进程绑定 `127.0.0.1`，确保所有公网流量必须经过 LiteHTTPD 的 TLS 与 5D 安全门禁。

### Axum 示例（`127.0.0.1:8080`）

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

> Actix-web（`HttpServer::new(...).bind(("127.0.0.1", 8080))`）、Rocket（`address = "127.0.0.1"`、`port = 8080`）和 Loco 均采用相同的回环监听模式。

---

## 2. 使用 systemd 托管 Rust 进程

创建 `/etc/systemd/system/rustapp.service`：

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

启动服务并检查健康接口：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now rustapp
curl -fsS http://127.0.0.1:8080/healthz
```

---

## 3. 配置 LiteHTTPD 代理外部应用

在 `/usr/local/lsws/conf/httpd_config.conf` 中注册 Rust 后端 `extprocessor`：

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

> 设置 `respBuffer 0` 可关闭响应缓冲，原生支持 **Server-Sent Events (SSE)** 与 AI 流式分块输出。

---

## 4. 配置虚拟主机与静态资源卸载

在 `/usr/local/lsws/conf/vhosts/rustapp/vhconf.conf` 中，将静态文件交由 LiteHTTPD 直接高效吐出，其余动态 API 请求转发至 `rust_backend`：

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

如果服务包含 WebSocket（如 `/ws`），在 `vhconf.conf` 中增加专用 WebSocket 代理块：

```apache
websocket /ws {
  address                 127.0.0.1:8080
}
```

---

## 5. 通过 `.htaccess` 叠加 5D 边缘防御

在 `/srv/rustapp/public/.htaccess` 中直接声明限流、安全头与爬虫治理策略，无需在 Rust 业务中引入额外安全中间件 crate：

```apache
# 安全响应头
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "DENY"
Header always set Referrer-Policy "strict-origin-when-cross-origin"

# SHM v4 单 IP 限流
RateLimit 120/60

# 开启 RFC 9421 (Ed25519) 合法爬虫验签与 AI 爬虫策略
VerifiedBotAuth On
AIPolicyDefault allow
AIPolicyRule GPTBot allow
```

上线前先用内置 CLI 离线校验规则再平滑重载：

```bash
litehttpd-audit /srv/rustapp/public
litehttpd-explain --docroot /srv/rustapp/public --uri /api/v1/status --ip 203.0.113.10
sudo /usr/local/lsws/bin/lswsctrl reload
```

---

## 下一步

- [反向代理](/zh/ols/reverse-proxy/) — 安全透传 `X-Forwarded-For` / `X-Forwarded-Proto` 给 Axum / Actix 提取器。
- [安全总览](/zh/ols/security-overview/) — 深入了解原生 5D 边缘防御能力。
- [双轨架构](/zh/development/architecture/) — 了解 LiteHTTPD 自身如何在 C11 热路径中集成纯 `std` Rust 核心（`litehttpd-core`）。
