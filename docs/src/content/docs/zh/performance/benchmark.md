---
title: 基准测试结果
description: LiteHTTPD v2.14.0（OLS 1.9.6）与 Apache 2.4、原版 OLS 1.9.6 的严格绑核基准测试，含静态 Zstd 1.6.0、5D 边缘防御与 TLS 1.3 抗量子握手实测
---

:::note
本页所有主基准数据均基于 **LiteHTTPD v2.14.0（Full 版本）** + **OpenLiteSpeed 1.9.6**（3 个零偏移补丁、静态 `libzstd 1.6.0`、`libmodsecurity 3.0.18`、`PCRE2 10.50`、`BoringSSL 0.20260713.0`、`lsquic 4.12.1`），在严格 CPU 核隔离环境下通过 **5 轮 × 20 秒 `wrk` 中位数 + 0 错误率门禁** 实测获得。
:::

## 测试环境与方法学

| 项目 | 规格与口径 |
| :--- | :--- |
| 主机环境 | 隔离 8 vCPU KVM（`Intel Xeon E-2288G @ 3.70 GHz`、8 GiB RAM、AlmaLinux 9） |
| CPU 严格核隔离 | 使用 `taskset` 物理隔开：**CPU `0–3`** 运行单个被测 Web 引擎，**CPU `4–7`** 运行压测客户端（`wrk` / OpenSSL 3.5.10），彻底消除服务端与客户端争抢 CPU 失真 |
| Worker 对齐 | 三引擎统一 4 进程：Apache `2.4.62`（`mpm_event`，4 进程 × 64 线程，`MaxKeepAliveRequests 0`）、原版 OLS `1.9.6`（`httpdWorkers 4`，`maxKeepAliveReq 32767`）、LiteHTTPD-Full `v2.14.0`（`httpdWorkers 4`，`maxKeepAliveReq 32767`） |
| HTTP 采样口径 | `wrk -t4 -c50 -d20s --latency`：压测前 `curl` 逐场景精确校验 HTTP 状态码与预期响应头 + 5 秒预热 + **5 轮 × 20 秒** 取统计中位数，**0 socket 错误**（且全部 `200` 场景强制 **0 Non-2xx/3xx**） |
| PQC 握手口径 | 自编 C `libssl` 程序（`OpenSSL 3.5.10`），仅 TLS 1.3 且禁用会话复用（纯新建握手）：1,000 次顺序延迟采样 + 4 线程 10 秒并发压测，0 错误 |

---

## 1. 核心 HTTP 与 `.htaccess` 吞吐量、尾延迟与内存（5 × 20s 中位数）

| 场景 | Apache 2.4 (`mpm_event`) | **LiteHTTPD-Full `v2.14.0`** | 原版 OLS `1.9.6` | 核心结论 |
| :--- | :--- | :--- | :--- | :--- |
| 静态 4 KB（无 `.htaccess`） | 72,276 RPS · P99 `1.00 ms` · `67.1 MB` | **61,353 RPS** · P99 `1.30 ms` · **`49.3 MB`** | 197,521 RPS · P99 `0.60 ms` · `46.1 MB` | LiteHTTPD 内存比 Apache **低 26.5%**（较原版 OLS 仅 `+3.2 MB`） |
| 静态 64 KB JS（无 `.htaccess`） | 61,195 RPS · P99 `1.06 ms` · `69.5 MB` | **55,004 RPS** · P99 `1.49 ms` · **`49.3 MB`** | 153,876 RPS · P99 `0.64 ms` · `46.1 MB` | 64 KB 资源下内存比 Apache **低 29.1%** |
| 静态 4 KB（4 行 `.htaccess`） | 62,754 RPS · P99 `1.38 ms` · `71.6 MB` | **57,036 RPS** · P99 **`1.33 ms`** · **`50.4 MB`** | *N/A — 忽略 Header/Expires/Options*（原始 `196,388`） | 完整安全/头执行，P99 更低且内存省 **29.6%** |
| **静态 4 KB（200 行 WordPress `.htaccess`）** | 20,509 RPS · P99 `133.24 ms` · `87.1 MB` | **17,313 RPS** · **P99 `4.43 ms`** · **`55.5 MB`** | *N/A — 忽略 ACL/Header/Expires*（原始 `165,951`） | **P99 尾延迟比 Apache 低 30.1 倍**，内存省 **36.3%** |
| `Header set`（×4 响应头） | 64,113 RPS · P99 `1.06 ms` · `87.3 MB` | **55,637 RPS** · P99 `1.40 ms` · **`55.5 MB`** | *N/A — 静默忽略* | 稳定低于 1.5 ms P99，完整响应头改写 |
| `Options -Indexes`（`403`） | 59,683 RPS · P99 `2.00 ms` · `87.6 MB` | **56,603 RPS** · P99 **`1.27 ms`** · **`55.5 MB`** | *N/A — 静默忽略* | 模块内原生故障闭合 `403`，P99 比 Apache 低 **36.5%** |
| `Require all denied`（`403`） | 69,531 RPS · P99 `2.36 ms` · `88.6 MB` | **63,419 RPS** · P99 **`1.23 ms`** · **`55.6 MB`** | *N/A — **安全绕过（返回 200）*** | 故障闭合 ACL，P99 比 Apache 低 **47.9%** |
| `RewriteRule [R=301]` | 67,097 RPS · P99 `0.95 ms` · `88.7 MB` | **87,579 RPS** · P99 `1.04 ms` · **`55.6 MB`** | 396,150 RPS · P99 `0.26 ms` · `48.1 MB` | 吞吐比 Apache 2.4 **高 +30.5%** |

:::caution
**为什么原版 OLS 在多项 `.htaccess` 场景标注 `N/A`**：原版 OLS `1.9.6` 仅通过 `autoLoadHtaccess` 解析 `RewriteRule`，会静默忽略 `Require all denied`、`<FilesMatch>`、`Header`、`Expires` 和 `Options -Indexes`——对受保护文件直接返回 HTTP `200`。将跳过安全检查的原版 OLS 原始 RPS 直接与 Apache 或 LiteHTTPD 排名会严重误导选型。
:::

### 尾延迟、内存优势与透明工程边界
- **200 行生产 WordPress `.htaccess` 下 P99 降低 30.1 倍**：Apache `mpm_event` 每次请求都需从磁盘重读并解析 `.htaccess`，高并发下 P99 骤升至 **`133.24 ms`**，而 LiteHTTPD 仅 **`4.43 ms`**。同时 `v2.14.0` 将 per-worker PCRE2 正则缓存由 `FM_REGEX_CACHE_SLOTS 4 → 64`、`HTRE_CACHE_SLOTS 16 → 64` 扩容，消除了含 5 个以上 `<FilesMatch>` 块站点上的 0% 命中 JIT 颠簸（吞吐提升 **3.54×**，由 `5,221` 跃升至 `17,313 RPS`）。
- **极低且平稳的内存曲线**：全部 8 个场景下 LiteHTTPD-Full 峰值 RSS 仅 **`49.3–55.6 MB`**（相比原版 OLS `46.1–48.1 MB` 仅增加 `3.2–7.4 MB`，比 Apache 2.4 的 `67.1–88.7 MB` 节省 **26%–36%**）。
- **无 `.htaccess` 目录的透明说明**：为确保 `.htaccess` 即时热重载与严格的符号链接越界防御，当前版本在无 `.htaccess` 目录下仍会执行逐请求 `realpath()` 与 `stat()` 校验（`61.4k RPS` vs 原版 OLS `197.5k RPS`）。经过安全审计的无 `.htaccess` 负缓存与不可变指令列表缓存已排入 `v2.15.0` 专项优化。

---

## 2. 静态压缩矩阵：静态 Zstd `1.6.0`（`.lzs`）vs Brotli vs Gzip

测试对象：LiteHTTPD-Full `v2.14.0` 提供真实高熵 **64 KB JavaScript 资源**（`65,536 B`，4 核服务端 / 4 核 `wrk`，5 × 20s 中位数）：

| 压缩格式 | 传输体积 | 节省带宽 | 吞吐量 (RPS) | P50 延迟 | P99 延迟 | 峰值 RSS |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| 原文（`identity`） | 65,536 B | 0.0% | 56,088.0 | 0.880 ms | 1.47 ms | 55.6 MB |
| Gzip（`.gz`，Level 6） | 10,441 B | -84.1% | 58,263.6 | 0.806 ms | 1.41 ms | 56.3 MB |
| Brotli（`.br`，Level 6） | 9,052 B | -86.2% | 61,237.2 | 0.839 ms | 1.27 ms | 57.4 MB |
| **静态 Zstd 1.6.0（`.lzs`，Level 3）** | **10,648 B** | **-83.8%** | **60,378.2** | **0.740 ms** | **1.38 ms** | **57.8 MB** |

静态 Zstd `1.6.0` 取得了 4 组中**最低的 P50 延迟（`0.740 ms`）**，节省 **83.8%** 传输带宽，且完全静态链接零 `libzstd.so` 运行时依赖。

---

## 3. 原生 5D 边缘防御拦截吞吐（LiteHTTPD-Full `v2.14.0`）

| 防御门禁 | 返回状态码 | 中位数吞吐 | P50 延迟 | P99 延迟 | 峰值 RSS |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `RateLimit 1/60s action=throttle`（SHM v4） | `429` | **52,747.7 RPS** | 0.890 ms | 1.55 ms | 50.6 MB |
| `BotChallenge On`（内置 JS PoW 挑战页签发） | `200` | **50,307.0 RPS** | 0.940 ms | 1.58 ms | 53.7 MB |

即使在 **50,000+ req/s** 恶意流量冲击下，LiteHTTPD 仍能在进程内将 P99 控制在 **1.6 ms 以内**、峰值 RSS 稳定在 **~50–54 MB**，把攻击流量彻底拦截在 PHP 与数据库之前。

---

## 4. TLS 1.3 抗量子（`X25519MLKEM768`）vs 经典（`X25519`）握手开销

测试对象：LiteHTTPD-Full `v2.14.0`（`BoringSSL 0.20260713.0`，TLS 1.3，禁用会话复用以隔离纯新建密钥协商开销），客户端为 `OpenSSL 3.5.10` `libssl`（1,000 次顺序新建握手 + 4 线程 10 秒并发，0 错误）：

| TLS 1.3 密钥交换组 | 平均延迟 | P50 延迟 | P95 延迟 | P99 延迟 | 4 线程新建握手吞吐 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `X25519`（经典） | 0.590 ms | 0.591 ms | 0.647 ms | 0.673 ms | 5,617.4 次/秒 |
| **`X25519MLKEM768`（抗量子混合）** | **0.816 ms** | **0.816 ms** | **0.860 ms** | **0.872 ms** | **4,205.8 次/秒（74.9%）** |

开启混合抗量子密钥交换仅增加 **`+0.225 ms`（225 微秒）** 纯新建握手延迟，且在 HTTP/2 与 HTTP/3 长连接复用后无额外开销。验真命令详见 [SSL / TLS](/zh/ols/ssl/#抗量子加密x25519mlkem768)。

---

## 历史 WordPress PHP 整栈基线（v2.0.3，Linode 4C/8G）

<details>
<summary>展开查看早期 v2.0.3 WordPress + PHP 8.3 + MariaDB 10.11 整栈测试记录</summary>

采集自 `4 vCPU / 8 GB RAM`（AlmaLinux 9.5，WordPress + PHP 8.3 + MariaDB 10.11，`ab -n 5000 -c 50 -k`，3 轮中位数，早于 `v2.14.0` 严格核隔离 `wrk 5 × 20s` 口径）：

| 指标 | Apache 2.4 | LiteHTTPD-Full（`v2.0.3`） | 原版 OLS |
| :--- | ---: | ---: | ---: |
| 未缓存 PHP（`wp-login.php`） | 274 RPS | **292 RPS** | 258 RPS |
| 整机服务 + PHP/DB 总内存 | 969 MB | **689 MB** | 663 MB |
| WordPress + 10 插件 `.htaccess` 兼容 | 10/10 | **10/10** | 6/10 *（放行 `wp-config.php`）* |

</details>
