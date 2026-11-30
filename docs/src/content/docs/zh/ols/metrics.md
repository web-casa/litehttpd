---
title: 安全指标与可观测性
description: 零侵入无锁 SHM 安全指标、Prometheus/JSON CLI 与可选回环 HTTP Exporter
---

LiteHTTPD v2.7.0 引入了**零侵入、无锁原子共享内存安全可观测性**，覆盖
HTTP 请求、`.htaccess` 缓存命中、5 维 BotChallenge 触发、内置 PoW 与
ALTCHA v1 校验结果、RateLimit、BruteForce、Auth/ACL、ESI 以及
`litehttpd-firewalld` 聚合封禁统计。

## 架构设计（Master-`mmap` `0640` + 纯 `std` Rust Exporter）

- **热路径零锁、零系统调用**：OLS Master 进程在 `fork()` 前以 `root` 执行
  `init_module()`，按 Scheme A1 创建或复用 `/run/litehttpd/metrics.shm`
  （4 KB、`_Alignas(64)` cacheline 分区防伪共享），磁盘权限严格保持
  **`0640 root:<worker_group>`**，完成 `MAP_SHARED` 映射后**立即 `close(fd)`**。
- **消除 `ftruncate` SIGBUS 与同组篡改面**：Worker 进程通过 `fork()` 继承
  共享内存写映射，但**不持有任何可写 fd**，磁盘上亦无 `0660` 写位。OLS 优雅
  重载时直接复用原 inode（绝不 `O_TRUNC`），递增 `generation` 并保留历史计数。
- **零 `unsafe` 双读防撕裂**：`litehttpd-firewalld` 以
  `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` 打开并 `fstat` 校验常规 4096B 文件，
  拒绝符号链接与 FIFO 挂起，通过双读一致性检查消除 64 位撕裂读。
- **绝不暴露封禁 IP 列表**：指标接口仅读取 `firewalld` 2 秒周期刷新的轻量
  聚合快照（活跃封禁数 + 4 类来源累计值），绝不输出 IP 明细。

## CLI 查询

无需开启 HTTP 端口即可随时查询：

```bash
# 输出 Prometheus 文本格式（默认）
litehttpd-firewalld metrics

# 输出结构化 JSON（不含 IP 列表）
litehttpd-firewalld metrics --json

# 指定自定义路径
litehttpd-firewalld metrics --prometheus \
  --metrics-shm /run/litehttpd/metrics.shm \
  --sock /run/litehttpd-firewalld/firewall.sock
```

## 可选回环 Prometheus HTTP Exporter

HTTP Exporter **默认关闭**。如需由 Prometheus 抓取，可在
`/etc/systemd/system/litehttpd-firewalld.service`（或 systemd drop-in）中配置
`LITEHTTPD_METRICS_LISTEN`：

```ini
[Service]
Environment=LITEHTTPD_METRICS_LISTEN=127.0.0.1:9199
```

暴露端点：
- `GET /metrics` — Prometheus 暴露格式（`text/plain; version=0.0.4; charset=utf-8`）
- `GET /metrics.json` — 结构化 JSON（`application/json`）

强制安全约束：
- **仅接受纯数字回环地址**（`127.0.0.0/8` 或 `[::1]`），配置主机名
  （`localhost`）、通配符（`0.0.0.0` / `[::]`）、公网 IP 或 `[::ffff:127.0.0.1]`
  会在启动时报错退出（fail-closed）。
- 独立连接上限 `MAX_METRICS_HTTP_CONNS = 8`，与 OLS Worker 使用的 UDS 64 槽
  完全隔离。
- 最小化加固 HTTP/1.1 解析：仅允许 `GET`/`HEAD`、500 ms 读写超时、4 KB 头部上限、
  拒绝 `Content-Length`/`Transfer-Encoding`、固定 `Connection: close`。

## 核心指标清单

| 指标名称 | 类型 | 说明 |
|----------|------|------|
| `litehttpd_metrics_available` | gauge | `/run/litehttpd/metrics.shm` 是否可读（`1`/`0`） |
| `litehttpd_metrics_generation` | gauge | SHM 代际号（Master 重载时递增） |
| `litehttpd_metrics_shm_start_time_seconds` | gauge | 当前 SHM 代际初始化 Unix 时间戳 |
| `litehttpd_requests_total` | counter | 进入 `URI_MAP` 钩子的总请求数 |
| `litehttpd_htaccess_evals_total` | counter | 执行了 `.htaccess` 指令集的请求数 |
| `litehttpd_htaccess_cache_hits_total` / `_misses_total` | counter | `.htaccess` 缓存命中 / 未命中次数 |
| `litehttpd_botchallenge_triggered_total` | counter | BotChallenge 实际生效触发次数 |
| `litehttpd_botchallenge_trigger_dimension_total{dimension=...}` | counter | 按维度拆分的触发数（`rate_limit` / `brute_force` / `conn_limit` / `error_rate` / `preset`） |
| `litehttpd_botchallenge_denied_total` | counter | BotChallenge 403 拒绝次数（`action=deny`/已封禁/超过 `max-tries`） |
| `litehttpd_botchallenge_fail_closed_total` | counter | 内部/渲染异常触发 fail-closed（500/503）次数 |
| `litehttpd_pow_{issued,passed,failed}_total` | counter | 内置 JS PoW 下发 / 通过 / 失败计数 |
| `litehttpd_altcha_{issued,passed,failed,replay}_total` | counter | ALTCHA v1 下发 / 通过 / 失败 / 重放拒绝计数 |
| `litehttpd_ratelimit_{allowed,blocked,firewall_escalations}_total` | counter | RateLimit 放行 / 拦截 / 防火墙升级封禁计数 |
| `litehttpd_bruteforce_{failures,blocked,firewall_escalations}_total` | counter | BruteForce 失败计数 / 拦截 / 防火墙升级封禁计数 |
| `litehttpd_auth_{passed,denied}_total` | counter | Auth/ACL/Require 放行与拒绝计数 |
| `litehttpd_auth_cache_{hits,misses}_total` | counter | Basic Auth 256 槽 HMAC 正向缓存命中 / 未命中计数（v2.8.0 Cacheline 6） |
| `litehttpd_esi_responses_total` | counter | 经由 Rust ESI 引擎处理的 HTML 响应数 |
| `litehttpd_esi_includes_total{kind=...}` | counter | ESI include 结果（`static` / `dynamic` / `failed` / `chunked`） |
| `litehttpd_altcha_table_saturated_total` | counter | ALTCHA 4-way 重放桶未过期满表触发 fail-closed 拒绝次数（v2.8.0 Cacheline 6） |
| `litehttpd_firewalld_notify_errors_total` | counter | OLS Worker 通知 `firewalld` 失败次数（v2.8.0 Cacheline 6） |
| `litehttpd_firewalld_available` / `_active_bans` / `_uptime_seconds` | gauge | `litehttpd-firewalld` 健康状态与当前活跃封禁总数（单 IP + CIDR） |
| `litehttpd_firewalld_active_cidr_bans` | gauge | 当前活跃的 IPv4/IPv6 CIDR 封禁数（v2.9.0+；向 v2.8 旧版守护进程查询时 Prometheus 中自动省略、JSON 中为 `null`） |
| `litehttpd_firewalld_bans_total{source=...}` | counter | 各来源累计内核封禁数（`bot-challenge` / `brute-force` / `rate-limit` / `manual`） |

## 滚动升级兼容（`feature_flags`）

自 v2.8.0 起，SHM Header Cacheline 0 在保持 `version = 1` 与 `4096 B` 页大小不变的前提下引入了 `feature_flags`（`LHT_METRICS_FEAT_CL6 = 1 << 0`）。当 v2.8.0+ OLS Master 原地复用 v2.7.0 旧 inode（`feature_flags == 0`）时，会在 `fork()` 前显式清零 Cacheline 6 后再以 `RELEASE` 语义置位 `FEAT_CL6` 并递增 `generation`；若 `litehttpd-firewalld` 读到 `FEAT_CL6 == 0` 的旧页则自动忽略 Cacheline 6 并安全回退为 `0`。
