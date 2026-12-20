---
title: "Reverse Proxy"
description: "Configuring OpenLiteSpeed as a reverse proxy"
---

## Overview

OLS can act as a reverse proxy, forwarding client requests to one or more backend servers. This is useful for:

- Serving Node.js, Python, Go, or Java applications behind OLS
- AI chat, LLM inference, and MCP streaming backends (SSE zero-buffer)
- SSL termination and HTTP/2 + HTTP/3 offloading
- Serving static files directly while proxying dynamic requests
- Load balancing across multiple backends

:::tip[Quick Setup in LiteHTTPD `v3.1.0`]
With the optional [`litehttpd-admin`](/ols/admin-panel/) panel (`v3.1.0+`), you can create and verify reverse proxies in seconds — either via **Reverse Proxies** in the Web UI (two inputs, `/proc/net/tcp(6)` local port discovery with AI service auth warnings such as Ollama `:11434`, 11 behavioral Application Profiles, and live SSE/WebSocket diagnostics) or from the CLI:

```bash
# Preview or deploy an AI SSE zero-buffer streaming proxy (respBuffer 0, initTimeout 300, addDefaultCharset off)
sudo litehttpd-admin proxy add chat.example.com 127.0.0.1:8080 \
  --profile ai-chat --streaming --https auto --dry-run --json

# Verify live SSE streaming or RFC 6455 WebSocket upgrade
sudo litehttpd-admin proxy test chat.example.com --sse --json
```

Reverse-proxy `.htaccess` templates in `v3.1.0` omit `Options -Indexes` so requests to `/` never trigger a false HTTP `403` on an empty `docRoot` before `context / { type proxy }` executes.
:::

## External Application (Proxy Backend)

Define each backend as an extprocessor of type `proxy` in `httpd_config.conf`:

### HTTP Backend

```apache
extprocessor backend {
  type                    proxy
  address                 127.0.0.1:8080
  maxConns                100
  initTimeout             60
  retryTimeout            0
  persistConn             1
  respBuffer              0
}
```

### HTTPS Backend

```apache
extprocessor secure_backend {
  type                    proxy
  address                 https://192.168.1.10:8443
  maxConns                100
  initTimeout             60
  retryTimeout            0
  persistConn             1
  respBuffer              0
}
```

### Unix Socket Backend

```apache
extprocessor socket_backend {
  type                    proxy
  address                 uds://run/app/backend.sock
  maxConns                100
  initTimeout             60
  retryTimeout            0
  persistConn             1
  respBuffer              0
}
```

### Key Parameters

| Parameter | Description |
|-----------|-------------|
| `type` | Must be `proxy` |
| `address` | Backend address: `IP:port`, `https://IP:port`, or `uds://path` |
| `maxConns` | Max concurrent connections to backend |
| `initTimeout` | Seconds to wait for initial connection |
| `retryTimeout` | Seconds between retry attempts (0 = no retry) |
| `persistConn` | Reuse connections to backend (1 = enabled) |
| `respBuffer` | Buffer backend responses (0 = stream immediately) |

## Context Configuration

Route requests to the proxy backend using contexts in the virtual host configuration:

### Proxy All Requests

```apache
context / {
  type                    proxy
  handler                 backend
  addDefaultCharset       off
}
```

### Proxy Specific Paths

```apache
# API requests go to backend
context /api/ {
  type                    proxy
  handler                 backend
  addDefaultCharset       off
}

# Static files served directly by OLS
context /static/ {
  location                $VH_ROOT/static/
  allowBrowse             1

  extraHeaders {
    set                   Cache-Control "public, max-age=86400"
  }
}
```

### Proxy with URL Rewriting

Strip a prefix when forwarding to the backend:

```apache
context /app/ {
  type                    proxy
  handler                 backend
  addDefaultCharset       off

  rewrite {
    enable                1
    rules                 <<<END_rules
      RewriteRule ^/app/(.*)$ /$1 [P]
    END_rules
  }
}
```

## Forwarding Headers

Pass the real client IP and protocol to the backend:

```apache
context / {
  type                    proxy
  handler                 backend
  addDefaultCharset       off

  extraHeaders {
    set                   X-Forwarded-For %{REMOTE_ADDR}e
    set                   X-Forwarded-Proto %{HTTPS}e
    set                   X-Real-IP %{REMOTE_ADDR}e
    set                   Host %{HTTP_HOST}e
  }
}
```

## WebSocket Proxy

OLS automatically handles WebSocket upgrade requests through proxy contexts. No special configuration is needed -- the `Connection: Upgrade` and `Upgrade: websocket` headers are forwarded to the backend.

```apache
extprocessor wsbackend {
  type                    proxy
  address                 127.0.0.1:3000
  maxConns                1000
  initTimeout             60
  retryTimeout            0
  persistConn             1
  respBuffer              0
}

context /ws/ {
  type                    proxy
  handler                 wsbackend
  addDefaultCharset       off
}
```

For long-lived WebSocket connections, ensure timeout values are high enough in the listener configuration.

## Backend Health Checking

OLS performs basic health checking on proxy backends:

- If a connection to the backend fails, OLS marks it as unavailable.
- After `retryTimeout` seconds, OLS attempts to reconnect.
- If `retryTimeout` is `0`, OLS retries on the next request.

For more sophisticated health checking, use an external tool like HAProxy or a load balancer in front of the backends.

## Multiple Backends

Define separate extprocessors for each backend and use different contexts:

```apache
extprocessor api_backend {
  type                    proxy
  address                 127.0.0.1:8001
  maxConns                50
  persistConn             1
}

extprocessor web_backend {
  type                    proxy
  address                 127.0.0.1:8002
  maxConns                50
  persistConn             1
}
```

```apache
context /api/ {
  type                    proxy
  handler                 api_backend
  addDefaultCharset       off
}

context / {
  type                    proxy
  handler                 web_backend
  addDefaultCharset       off
}
```

## Timeouts

Configure timeouts to match your backend's response characteristics:

```apache
extprocessor slow_backend {
  type                    proxy
  address                 127.0.0.1:8080
  maxConns                50
  initTimeout             120
  retryTimeout            5
  persistConn             1
  respBuffer              1
}
```

For long-running requests (file uploads, report generation), increase `initTimeout`.

## Troubleshooting

**502 Bad Gateway:**
- Verify the backend process is running and listening on the configured address
- Check `/usr/local/lsws/logs/error.log` for connection errors
- Ensure `maxConns` is not exhausted

**504 Gateway Timeout:**
- Increase `initTimeout` for slow backends
- Check backend application logs for long-running requests

**Incorrect client IP in backend logs:**
- Configure forwarding headers (`X-Forwarded-For`, `X-Real-IP`)
- Configure the backend to trust the proxy headers

**WebSocket disconnections:**
- Increase keep-alive timeouts
- Check for intermediate proxies or firewalls terminating idle connections
