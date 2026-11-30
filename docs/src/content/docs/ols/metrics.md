---
title: Security Metrics & Observability
description: Zero-intrusion lock-free SHM security metrics, Prometheus & JSON CLI, and opt-in loopback HTTP exporter
---

LiteHTTPD v2.7.0 introduces **zero-intrusion, lock-free security observability**
covering HTTP requests, `.htaccess` cache behavior, 5-dimension BotChallenge
triggers, Builtin PoW & ALTCHA v1 verification outcomes, RateLimit,
BruteForce, Auth/ACL, ESI, and `litehttpd-firewalld` aggregate bans.

## Architecture (Master-`mmap` `0640` + Pure-`std` Rust Exporter)

- **Zero worker syscalls / locks on the hot path**: During OLS master
  `init_module()` (running as `root` before `fork()`), LiteHTTPD creates or
  reuses `/run/litehttpd/metrics.shm` (4 KB, `_Alignas(64)` cacheline-separated
  atomic counters) at mode **`0640 root:<worker_group>`**, maps it with
  `MAP_SHARED`, and **immediately calls `close(fd)` before `fork()`**.
- **Eliminates `ftruncate` SIGBUS & tampering**: Workers inherit the writable
  shared mapping with **no writable file descriptor** and **no `0660` disk write
  bits**. Graceful master reloads reuse the existing inode without `O_TRUNC`,
  incrementing `generation` while preserving cumulative counters.
- **Safe double-read consumer**: `litehttpd-firewalld` reads the 4 KB page via
  `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat(S_ISREG, 4096)` with a
  double-read consistency check (eliminating torn 64-bit reads) and zero
  `unsafe` Rust code.
- **No IP lists exposed**: Metrics endpoints only read `firewalld`'s lightweight
  aggregate snapshot (`active_bans` + 4 source totals), never the active IP list.

## CLI Usage

Query metrics at any time (even if the optional HTTP exporter is disabled):

```bash
# Prometheus exposition format (default)
litehttpd-firewalld metrics

# Structured JSON (zero IP addresses)
litehttpd-firewalld metrics --json

# Custom paths
litehttpd-firewalld metrics --prometheus \
  --metrics-shm /run/litehttpd/metrics.shm \
  --sock /run/litehttpd-firewalld/firewall.sock
```

## Opt-In Loopback Prometheus HTTP Exporter

The HTTP exporter is **disabled by default**. Enable it in
`/etc/systemd/system/litehttpd-firewalld.service` (or a systemd drop-in) by
setting `LITEHTTPD_METRICS_LISTEN`:

```ini
[Service]
Environment=LITEHTTPD_METRICS_LISTEN=127.0.0.1:9199
```

Endpoints:
- `GET /metrics` — Prometheus text format (`text/plain; version=0.0.4; charset=utf-8`)
- `GET /metrics.json` — Structured JSON (`application/json`)

Security constraints enforced by the HTTP exporter:
- Accepts **numeric loopback literals only** (`127.0.0.0/8` or `[::1]`).
  Hostnames (`localhost`), wildcards (`0.0.0.0`, `[::]`), public IPs, and
  `[::ffff:127.0.0.1]` fail closed at daemon startup.
- Isolated concurrency cap (`MAX_METRICS_HTTP_CONNS = 8`), completely separate
  from the 64-slot UDS budget used by OLS workers.
- Hardened HTTP/1.1 parser: `GET`/`HEAD` only, 500 ms read/write timeouts, 4 KB
  total header cap, rejects `Content-Length`/`Transfer-Encoding`, `Connection: close`.

## Key Exported Metrics

| Metric | Type | Description |
|--------|------|-------------|
| `litehttpd_metrics_available` | gauge | `1` if `/run/litehttpd/metrics.shm` is readable, `0` otherwise |
| `litehttpd_metrics_generation` | gauge | SHM generation counter (increments on master reload) |
| `litehttpd_metrics_shm_start_time_seconds` | gauge | Unix timestamp of current SHM generation |
| `litehttpd_requests_total` | counter | Total requests observed in `URI_MAP` |
| `litehttpd_htaccess_evals_total` | counter | Requests evaluating `.htaccess` directives |
| `litehttpd_htaccess_cache_hits_total` / `_misses_total` | counter | `.htaccess` directive cache hits and misses |
| `litehttpd_botchallenge_triggered_total` | counter | Effective BotChallenge enforcement triggers |
| `litehttpd_botchallenge_trigger_dimension_total{dimension=...}` | counter | Triggers by dimension (`rate_limit`, `brute_force`, `conn_limit`, `error_rate`, `preset`) |
| `litehttpd_botchallenge_denied_total` | counter | HTTP 403 denials (`action=deny`, blocked, `max-tries`) |
| `litehttpd_botchallenge_fail_closed_total` | counter | Internal/render fail-closed responses (500/503) |
| `litehttpd_pow_{issued,passed,failed}_total` | counter | Builtin JS PoW outcomes |
| `litehttpd_altcha_{issued,passed,failed,replay}_total` | counter | ALTCHA v1 verification and replay outcomes |
| `litehttpd_ratelimit_{allowed,blocked,firewall_escalations}_total` | counter | RateLimit decisions and firewalld escalations |
| `litehttpd_bruteforce_{failures,blocked,firewall_escalations}_total` | counter | BruteForce counts, blocks, and escalations |
| `litehttpd_auth_{passed,denied}_total` | counter | Auth/ACL/Require pass and deny outcomes |
| `litehttpd_auth_cache_{hits,misses}_total` | counter | Basic Auth 256-slot HMAC-keyed positive cache hits and misses (v2.8.0 Cacheline 6) |
| `litehttpd_esi_responses_total` | counter | HTML responses processed by the Rust ESI engine |
| `litehttpd_esi_includes_total{kind=...}` | counter | ESI includes (`static`, `dynamic`, `failed`, `chunked`) |
| `litehttpd_altcha_table_saturated_total` | counter | ALTCHA 4-way replay bucket saturation fail-closed rejections (v2.8.0 Cacheline 6) |
| `litehttpd_firewalld_notify_errors_total` | counter | Worker-to-`firewalld` UDS notification errors (v2.8.0 Cacheline 6) |
| `litehttpd_firewalld_available` / `_active_bans` / `_uptime_seconds` | gauge | `litehttpd-firewalld` health and total active ban count (single IPs + CIDRs) |
| `litehttpd_firewalld_active_cidr_bans` | gauge | Active IPv4/IPv6 CIDR ban count (v2.9.0+; omitted in Prometheus and `null` in JSON when querying legacy pre-v2.9 daemons) |
| `litehttpd_firewalld_bans_total{source=...}` | counter | Cumulative bans per source (`bot-challenge`, `brute-force`, `rate-limit`, `manual`) |

## Rolling-Upgrade Compatibility (`feature_flags`)

Since v2.8.0, SHM Header Cacheline 0 advertises `feature_flags` (`LHT_METRICS_FEAT_CL6 = 1 << 0`) while keeping `version = 1` and `4096 B` size. When a v2.8.0+ OLS master reuses an existing v2.7.0 inode (`feature_flags == 0`), it explicitly zeroes Cacheline 6 before `RELEASE`-setting `FEAT_CL6` and incrementing `generation`. Older pages without `FEAT_CL6` are read safely by `litehttpd-firewalld` with Cacheline 6 counters reported as `0`.
