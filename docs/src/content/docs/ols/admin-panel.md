---
title: "litehttpd-admin (Zero-PHP Control Panel)"
description: "Optional standalone zero-PHP HTTPS/UDS control panel for LiteHTTPD v3.0.0 — built with pure-stdlib Go 1.27.5 and an embedded Svelte 5 / Vite 8 bilingual UI."
---

**`litehttpd-admin`** is an optional, standalone, zero-PHP HTTPS and Unix Domain Socket (UDS) control panel introduced in **LiteHTTPD `v3.0.0`**. Built with pure-stdlib **Go `1.27.5`** (zero external Go dependencies, `CGO_ENABLED=0` static ELF) and an embedded **`< 67 KB` gzip Svelte `5` / Vite `8`** bilingual Dark/Light UI, it replaces legacy PHP-based OLS WebAdmin (`:7080`) with a minimal, memory-safe, SELinux-friendly console.

:::tip
`litehttpd-admin` is distributed as an **independent optional package** (`x86_64` & `aarch64`). You can install it alongside `openlitespeed-litehttpd` or `litehttpd`, leave port `7080` untouched, or explicitly switch over with `sudo litehttpd-admin takeover-7080` (reversible anytime with `--revert`).
:::

## Why Zero-PHP?

- **Smaller attack surface**: Legacy OLS WebAdmin embeds a dedicated `admin_php` runtime and PHP codebase to serve `:7080`. `litehttpd-admin` compiles into a single static Go binary with zero third-party Go modules (`go.mod` has zero `require` lines) and zero runtime PHP dependency.
- **Native LiteHTTPD observability**: Reads lock-free atomic `/run/litehttpd/metrics.shm` Cachelines 0–9 directly and streams real-time Server-Sent Events (SSE) telemetry with negligible overhead.
- **Instant cache invalidation**: Saving rules inside the `.htaccess` workbench bumps the atomic `policy_epoch` in SHM Cacheline 9 (`LHT_METRICS_FEAT_CL9`), immediately invalidating worker `dir_plan_t` caches without restarting OLS.
- **Safe coexistence & reversible takeover**: Never forces port takeover during package install; operators explicitly run `takeover-7080` or keep `litehttpd-admin` on its own listener, and can roll back with `--revert`.

## Installation

Configure the official GPG-signed repository first (if you have not already):

```bash
curl -fsSL https://rpms.litehttpd.com/setup.sh | sudo bash
```

```bash
# EL 8 / 9 / 10 (RPM)
sudo dnf install -y litehttpd-admin

# Debian 13 / Ubuntu 26.04 (DEB)
sudo apt install -y litehttpd-admin
```

## First-Time Setup

1. **(Optional) Take over legacy WebAdmin port `7080`**:
   ```bash
   sudo litehttpd-admin takeover-7080
   ```
   To restore the backed-up legacy `admin_config.conf` later:
   ```bash
   sudo litehttpd-admin takeover-7080 --revert
   ```

2. **Start and enable the service**:
   ```bash
   sudo systemctl enable --now litehttpd-admin
   ```

3. **Reveal the one-time setup token** (printed strictly to the terminal — **never** passed in URL query strings):
   ```bash
   sudo litehttpd-admin setup-token
   ```

4. **Complete onboarding** at `https://<your-server>:7080`, paste the one-time setup token, and create your administrator password (hashed with PBKDF2-SHA256, 600,000 iterations).

## Feature Tour

### Real-Time SHM Dashboard & Theme Toggle

Live **Cacheline 0–9** SSE telemetry (request throughput, `dir_plan_t` / short-TTL stat cache hit counters, `policy_epoch`, 5D Defense decisions, memory & worker status) paired with a live OLS error log stream, instant English/Chinese switching, and Dark/Light themes.

![litehttpd-admin Dashboard (Dark Theme, English)](../../../assets/admin/dashboard-dark-en.png)

![litehttpd-admin Dashboard (Light Theme, English)](../../../assets/admin/dashboard-light-en.png)

### Confined `.htaccess` Workbench

Edit per-site `.htaccess` files inside an `os.OpenRoot`-confined workspace with built-in **`litehttpd-audit`** static checks, **`litehttpd-explain`** request simulation, and instant cross-process **`policy_epoch`** cache invalidation upon save.

![litehttpd-admin .htaccess Workbench (English)](../../../assets/admin/htaccess-workbench-en.png)

### 5D Edge Defense & `litehttpd-firewalld` Manager

Inspect real-time BotChallenge, ALTCHA v1, RateLimit, AIPolicy, and RFC 9421 VerifiedBot activity, and manage active IPv4/IPv6 bans/unbans directly over the `litehttpd-firewalld` Unix Domain Socket.

![litehttpd-admin Defense and firewalld Manager (English)](../../../assets/admin/defense-firewalld-en.png)

### Atomic 6-Step OLS Config Editor

Modify `httpd_config.conf` and `vhconf.conf` through an atomic 6-step pipeline (validate → syntax check → snapshot → atomic swap → reload → verify) with full snapshot history and one-click rollback.

![litehttpd-admin Atomic OLS Config Editor (English)](../../../assets/admin/ols-config-en.png)

### Lightweight Site Wizard & ACME v2 TLS

Create Static, WordPress, or Reverse-Proxy virtual hosts cleanly and automate Let's Encrypt **ACME v2 HTTP-01** TLS certificate issuance and renewal without external scripts.

![litehttpd-admin Sites Wizard (English)](../../../assets/admin/sites-en.png)

## CLI Subcommands

| Command | Description |
| :--- | :--- |
| `litehttpd-admin serve [--config <path>]` | Run the HTTPS/UDS control-panel daemon (managed by systemd) |
| `litehttpd-admin setup-token [--config <path>]` | Print the active one-time initial setup token (valid only before setup completes) |
| `litehttpd-admin reset-setup [--config <path>]` | Re-enable initial setup or clear setup-token lockout after repeated failed attempts |
| `litehttpd-admin reset-password [--config <path>] [--user admin]` | Rotate an administrator password locally from a root shell |
| `litehttpd-admin takeover-7080 [--config <path>] [--revert]` | Explicitly switch port `7080` from legacy `admin_php` WebAdmin, or restore the backup with `--revert` |
| `litehttpd-admin status [--config <path>]` | Print daemon version, embedded UI status, and service state |
| `litehttpd-admin version` | Print build version, Go toolchain version, and `release_webui` flag |

See also [CLI Toolchain](/ols/cli-tools/) for `litehttpd-audit --ols-config`, `litehttpd-explain`, `litehttpd-policy`, and `litehttpd-firewalld`.

## Security Architecture

| Layer | Control |
| :--- | :--- |
| **Runtime & Dependencies** | Pure-stdlib Go `1.27.5` (`require`-free `go.mod`), `CGO_ENABLED=0` static ELF, zero shell interpolation (`exec.CommandContext` fixed allowlists) |
| **Local IPC Auth** | `SO_PEERCRED` peer-credential verification on Unix Domain Sockets (`litehttpd-firewalld` / admin socket) |
| **Filesystem Isolation** | `os.OpenRoot` path confinement preventing symlink escape and directory traversal across vhost/config edits |
| **Authentication & Sessions** | PBKDF2-SHA256 (`600,000` iterations), terminal-only one-time setup token (never URL-transmitted), lockout & reset flow |
| **Browser Defense** | Double-submit CSRF tokens, strict origin/content-type checks, embedded `< 67 KB` gzip SPA with zero CDN dependencies |
| **OS Hardening** | systemd `ProtectSystem=strict` unit hardening; verified under **`SELinux Enforcing`** with **0 AVC denials** |

## Comparison: `litehttpd-admin` vs Legacy OLS WebAdmin vs LLStack v2.0

| Feature | `litehttpd-admin` (`v3.0.0`) | Legacy OLS WebAdmin | [LLStack v2.0](https://www.llstack.com/) |
| :--- | :--- | :--- | :--- |
| **Runtime** | Pure-stdlib Go `1.27.5` (zero PHP) | Embedded `admin_php` (PHP) | Pure Go dual-process |
| **Footprint** | Single static ELF + `< 67 KB` gzip UI | PHP runtime + multi-file webroot | Full server panel stack |
| **Real-time SHM CL0–CL9 SSE** | Yes | No | Yes |
| **`.htaccess` Workbench + Audit/Explain** | Yes (with instant `policy_epoch`) | No | Yes |
| **`litehttpd-firewalld` Live Bans** | Yes (UDS) | No | Yes |
| **Atomic 6-Step Config Rollback** | Yes | Manual | Yes |
| **ACME v2 HTTP-01 TLS** | Built-in | Manual | Built-in |
| **Databases / PHP Fleet / DR / MCP** | Out of scope (minimal web panel) | No | Yes (PostgreSQL, MariaDB, WordPress toolkit, DR, 26 MCP tools) |
| **Best For** | Lightweight single-node LiteHTTPD/OLS ops | Legacy compatibility | Full-stack Enterprise Linux hosting |

For multi-service server management (databases, PHP fleets, encrypted disaster recovery, and MCP tooling), see [Control Panels](/ols/control-panels/).
