---
title: 基准测试结果
description: LiteHTTPD v3.0.0（OLS 1.9.6）与 v2.14.2、Apache 2.4、Nginx、原版 OLS 1.9.6 的完整基准测试：零拷贝 dir_plan_t 提速、绑核微基准、静态 Zstd 1.6.0、5D 边缘防御、TLS 1.3 抗量子握手及五引擎 WordPress 7.2 + WooCommerce 11.4.1 大型压测
---

:::note
**第 1 节**展示 **`v3.0.0` 零拷贝 `dir_plan_t` 与短 TTL Stat 缓存**在 Rocky Linux 9 严格 CPU 绑核环境下相对 `v2.14.2` 与原版 OLS `1.9.6` 的同口径提速结果（`2 OLS 物理核 vs 4 wrk 核`，`wrk -t4 -c64 -d10s`，3 轮中位数，0 错误）。历史微基准（**第 2–5 节**，`v2.14.0`）及**五引擎 WordPress 7.2 + WooCommerce 11.4.1 重度全栈压测**（**第 6 节**，`v2.14.2`）完整保留供对照。
:::

## 1. LiteHTTPD `v3.0.0` 零拷贝 `dir_plan_t` 与短 TTL 缓存提速

测试口径：CPU 绑核 **Rocky Linux 9**（**2 OLS 物理核 vs 4 `wrk` 核**，`wrk -t4 -c64 -d10s`，**3 轮中位数**，**0 错误**）。原版 OLS `1.9.6`（无 `.htaccess`）基准：**`87,482.9 RPS`** · P50 **`0.440 ms`** · P99 **`19.51 ms`** · **`165.7%` CPU**。

| 场景 | `v2.14.2` | `v3.0.0`（`TTL=0`） | **`v3.0.0`（`TTL=1000` 默认）** | 相对 `v2.14.2` 关键提升 |
| :--- | :--- | :--- | :--- | :--- |
| **无 `.htaccess`** | `35,594.3 RPS`（P50 `1.040 ms`） | `58,741.4 RPS`（`+65.0%`） | **`67,287.2 RPS`**（P50 **`0.557 ms`**） | **吞吐 `+89.0%`**（达到原版 OLS 的 **`76.9%`**） |
| **50 行 3 级 `.htaccess`** | `16,144.7 RPS`（P50 `2.470 ms`） | `23,399.4 RPS`（`+44.9%`） | **`24,569.2 RPS`**（P50 **`1.640 ms`**） | **吞吐 `+52.2%`** |
| **200 行 WP 3 级 `.htaccess`** | `6,060.7 RPS`（P50 `11.770 ms`，P99 `48.71 ms`） | `11,356.2 RPS`（`+87.4%`） | **`11,636.0 RPS`**（P50 **`3.630 ms`**，P99 **`30.48 ms`**） | **吞吐 `+92.0%`**，P50 **`-69.2%`**，P99 **`-37.4%`** |

### `HTACCESS_STAT_CACHE_TTL_MS` 调优与即时失效

- **`HTACCESS_STAT_CACHE_TTL_MS`**（默认 **`1000`**，钳制范围 **`0..5000` ms**）：控制每个 Worker 的有界短 TTL Stat 与负缓存窗口（底层采用 `openat(O_PATH|O_NOFOLLOW|O_DIRECTORY)` 符号链接隔离）。
- 设为 **`HTACCESS_STAT_CACHE_TTL_MS=0`** 可关闭短 TTL Stat 缓存以满足逐请求即时盘面校验需求，同时**完整保留零拷贝 `dir_plan_t` 加速**（无 `.htaccess` `+65.0%`、50 行 `+44.9%`、200 行 WP `+87.4%`）。
- **跨进程即时失效**：通过 `litehttpd-admin` 保存 `.htaccess`（或任意组件递增 `/run/litehttpd/metrics.shm` Cacheline 9 中的原子 `policy_epoch`，标记位 `LHT_METRICS_FEAT_CL9 = 1 << 3`），无需等待 TTL 过期或重启 OLS 即可让全部 Worker 立即失效旧缓存。

---

## 测试环境与方法学（`v2.14.0` 历史基线）

| 项目 | 规格与口径 |
| :--- | :--- |
| 主机环境 | 隔离 8 vCPU KVM（`Intel Xeon E-2288G @ 3.70 GHz`、8 GiB RAM、AlmaLinux 9） |
| CPU 严格核隔离 | 使用 `taskset` 物理隔开：**CPU `0–3`** 运行单个被测 Web 引擎，**CPU `4–7`** 运行压测客户端（`wrk` / OpenSSL 3.5.10），彻底消除服务端与客户端争抢 CPU 失真 |
| Worker 对齐 | 三引擎统一 4 进程：Apache `2.4.62`（`mpm_event`，4 进程 × 64 线程，`MaxKeepAliveRequests 0`）、原版 OLS `1.9.6`（`httpdWorkers 4`，`maxKeepAliveReq 32767`）、LiteHTTPD-Full `v2.14.0`（`httpdWorkers 4`，`maxKeepAliveReq 32767`） |
| HTTP 采样口径 | `wrk -t4 -c50 -d20s --latency`：压测前 `curl` 逐场景精确校验 HTTP 状态码与预期响应头 + 5 秒预热 + **5 轮 × 20 秒** 取统计中位数，**0 socket 错误**（且全部 `200` 场景强制 **0 Non-2xx/3xx**） |
| PQC 握手口径 | 自编 C `libssl` 程序（`OpenSSL 3.5.10`），仅 TLS 1.3 且禁用会话复用（纯新建握手）：1,000 次顺序延迟采样 + 4 线程 10 秒并发压测，0 错误 |

---

## 2. 核心 HTTP 与 `.htaccess` 吞吐量、尾延迟与内存（5 × 20s 中位数，`v2.14.0`）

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

## 3. 静态压缩矩阵：静态 Zstd `1.6.0`（`.lzs`）vs Brotli vs Gzip

测试对象：LiteHTTPD-Full `v2.14.0` 提供真实高熵 **64 KB JavaScript 资源**（`65,536 B`，4 核服务端 / 4 核 `wrk`，5 × 20s 中位数）：

| 压缩格式 | 传输体积 | 节省带宽 | 吞吐量 (RPS) | P50 延迟 | P99 延迟 | 峰值 RSS |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| 原文（`identity`） | 65,536 B | 0.0% | 56,088.0 | 0.880 ms | 1.47 ms | 55.6 MB |
| Gzip（`.gz`，Level 6） | 10,441 B | -84.1% | 58,263.6 | 0.806 ms | 1.41 ms | 56.3 MB |
| Brotli（`.br`，Level 6） | 9,052 B | -86.2% | 61,237.2 | 0.839 ms | 1.27 ms | 57.4 MB |
| **静态 Zstd 1.6.0（`.lzs`，Level 3）** | **10,648 B** | **-83.8%** | **60,378.2** | **0.740 ms** | **1.38 ms** | **57.8 MB** |

静态 Zstd `1.6.0` 取得了 4 组中**最低的 P50 延迟（`0.740 ms`）**，节省 **83.8%** 传输带宽，且完全静态链接零 `libzstd.so` 运行时依赖。

---

## 4. 原生 5D 边缘防御拦截吞吐（LiteHTTPD-Full `v2.14.0`）

| 防御门禁 | 返回状态码 | 中位数吞吐 | P50 延迟 | P99 延迟 | 峰值 RSS |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `RateLimit 1/60s action=throttle`（SHM v4） | `429` | **52,747.7 RPS** | 0.890 ms | 1.55 ms | 50.6 MB |
| `BotChallenge On`（内置 JS PoW 挑战页签发） | `200` | **50,307.0 RPS** | 0.940 ms | 1.58 ms | 53.7 MB |

即使在 **50,000+ req/s** 恶意流量冲击下，LiteHTTPD 仍能在进程内将 P99 控制在 **1.6 ms 以内**、峰值 RSS 稳定在 **~50–54 MB**，把攻击流量彻底拦截在 PHP 与数据库之前。

---

## 5. TLS 1.3 抗量子（`X25519MLKEM768`）vs 经典（`X25519`）握手开销

测试对象：LiteHTTPD-Full `v2.14.0`（`BoringSSL 0.20260713.0`，TLS 1.3，禁用会话复用以隔离纯新建密钥协商开销），客户端为 `OpenSSL 3.5.10` `libssl`（1,000 次顺序新建握手 + 4 线程 10 秒并发，0 错误）：

| TLS 1.3 密钥交换组 | 平均延迟 | P50 延迟 | P95 延迟 | P99 延迟 | 4 线程新建握手吞吐 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `X25519`（经典） | 0.590 ms | 0.591 ms | 0.647 ms | 0.673 ms | 5,617.4 次/秒 |
| **`X25519MLKEM768`（抗量子混合）** | **0.816 ms** | **0.816 ms** | **0.860 ms** | **0.872 ms** | **4,205.8 次/秒（74.9%）** |

开启混合抗量子密钥交换仅增加 **`+0.225 ms`（225 微秒）** 纯新建握手延迟，且在 HTTP/2 与 HTTP/3 长连接复用后无额外开销。验真命令详见 [SSL / TLS](/zh/ols/ssl/#抗量子加密x25519mlkem768)。

---

## 6. 五引擎全栈 WordPress 7.2 + WooCommerce 11.4.1 重度压测（`v2.14.2`）

在**双机隔离 AlmaLinux 9 KVM** 上完成（被测机 SUT：`4 vCPU Intel Xeon E-2288G / 12 GiB RAM`；独立压测机 LoadGen：`4 vCPU / 4 GiB RAM / k6 v2.4.0`，LoadGen CPU 均值 `13.7%–16.4%`、峰值 `≤ 55.8%`）。每轮切换引擎前均从只读黄金快照全量恢复 MariaDB `10.5.29`（4 GiB InnoDB BP）、WordPress 文件系统、清空页面缓存并 `redis-cli FLUSHALL`（Redis `6.2.24` 512 MiB 对象缓存）。

- **真实重度站点数据（`heavy-plugins` × `heavy`）**：WordPress `7.2` + Storefront `4.6.2` + **9 个活跃插件**（WooCommerce `11.4.1`、Elementor `4.4.3`、Yoast SEO `29.1`、Contact Form 7、Redirection、WP Mail SMTP、UpdraftPlus 手动模式、WebP Express、Redis Object Cache），内置 **5,000 篇文章**、**100 个页面**、**5,000+ 件商品**、**20,008 笔订单**、**2,000 名客户** 与 **200 张优惠券**。
- **PHP 与缓存语义对齐**：同构 PHP `8.3.38`（完全相同构建时间戳），32 静态子进程（`pm.max_children=32` / `PHP_LSAPI_CHILDREN=32` 且 `persistConn 0`），登录态、搜索（`?s=`）、购物车、REST API 与 POST 请求 100% 强制旁路全页缓存。
- **压测负载**：每引擎持续 30 分钟（10m `static_cache.js` @ 200 VU + 10m `wp_mixed.js` @ 120 VU + 10m `woo_ecommerce.js` @ 150 VU；总计约 **785 万次请求**，全 5 轮 **0.00% 错误率**）。

### 防作弊安全门禁与全页缓存重压（200 VU × 10 分钟）

| 引擎方案 | `.htaccess` 策略方式 | 18 项门禁 | 静态压缩 / 缓存命中头 | 缓存吞吐 (RPS) | 缓存 P50 | **缓存 P95** | Web 内存 / CPU（30m 均值） |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| `apache24`（`2.4.62` + WP Super Cache） | 原生 `.htaccess` | **PASS (18/18)** | `gzip` / `X-WP-Super-Cache: hit` | 2,181.1 | 0.68 ms | 5.38 ms | 146.5 MB / 116.3% |
| `nginx`（`1.20.1` + `fastcgi_cache`） | 手工翻译 `nginx.conf` | **PASS (18/18)** | `gzip` / `X-FastCGI-Cache: HIT` | 2,186.4 | 0.69 ms | 4.95 ms | 45.2 MB / 52.4% |
| `stock_ols`（原版 OLS `1.9.6` + LSCache） | 忽略非 Rewrite 规则 | **SECURITY BYPASS** *（4 项 ACL + 2 项安全头失效）* | `br` / `x-litespeed-cache: hit` | 2,207.5 | 0.50 ms | 1.98 ms | 52.3 MB / 13.1% |
| **`litehttpd_full`（`v2.14.2` + LSCache）** | **原生 132 指令 `.htaccess`** | **PASS (18/18)** | **`zstd` / `x-litespeed-cache: hit`** | **2,191.4** | **0.73 ms** | **3.62 ms** | **64.8 MB / 42.3%** |
| **`litehttpd_full_5d`（`v2.14.2` + 5D）** | **原生 `.htaccess` + 5D 防御** | **PASS (18/18 + GPTBot `403`)** | **`zstd` / `x-litespeed-cache: hit`** | **2,191.1** | **0.76 ms** | **3.62 ms** | **67.9 MB / 47.2%** |

### WordPress 混合（`120 VU`）与 WooCommerce 商城（`150 VU`）动态重压

| 引擎方案 | `wp_mixed` RPS / 总体 P95 / 动态 P95 | `woo_ecommerce` RPS / 总体 P95 / 动态 P95 | 登录 / 加购 / 错误率 |
| :--- | ---: | ---: | ---: |
| `apache24` | 219.5 / 1,101.0 ms / 1,254.3 ms | 201.0 / 1,385.0 ms / 1,471.8 ms | 100% / 100% / 0.00% |
| `nginx` | 220.5 / 1,066.2 ms / 1,211.0 ms | 198.0 / 1,396.4 ms / 1,502.2 ms | 100% / 100% / 0.00% |
| `stock_ols` *（SECURITY BYPASS）* | 218.7 / 1,120.5 ms / 1,260.8 ms | 199.3 / 1,430.4 ms / 1,538.4 ms | 100% / 100% / 0.00% |
| **`litehttpd_full`（`v2.14.2`）** | **217.9 / 1,147.9 ms / 1,294.1 ms** | **198.1 / 1,472.3 ms / 1,586.6 ms** | **100% / 100% / 0.00%** |
| **`litehttpd_full_5d`（`v2.14.2`）** | **217.5 / 1,154.6 ms / 1,305.8 ms** | **198.3 / 1,465.4 ms / 1,595.3 ms** | **100% / 100% / 0.00%** |

### 核心发现与调优建议
- **合规引擎中最低的缓存尾延迟与 Web CPU**：`litehttpd_full` 在 200 VU 全页缓存下 P95 比 **Apache 2.4 低 32.7%**（`3.62 ms` vs `5.38 ms`）、比 **Nginx 低 26.9%**（`4.95 ms`）；Web 内存比 Apache **低 55.8%**，Web CPU 比 Apache **低 63.6%**、比 Nginx **低 19.3%**，且零改写原生执行全部 `.htaccess` 安全策略。
- **原生 5D 边缘防御实测开销 `< 1%`**：叠加 `RateLimit`、`BotChallengePreset ai-bots`、`AIPolicy` 与 `AIPolicySignal` 后，即使页面已命中 LSCache 仍能直接对 `GPTBot/1.0` 返回 `403`，缓存 P95 增量为 **`+0.00 ms`**，满载动态 P95 增量不足 `1%`（`+8.6–11.7 ms`）。
- **动态并发瓶颈剖析（`SAVEQUERIES` / MariaDB / Redis）**：30 分钟重压后 MariaDB InnoDB Buffer Pool 命中率达 **99.99999%**（2,137 万次查询中 **0 条慢查询**），单次动态请求 SQL 仅占 `2.7–4.9 ms`，而 PHP 8.3 加载 9 大重插件需 `83–313 ms`（超过 **95%** 的耗时位于 PHP 业务层，这也是 5 引擎动态吞吐收敛于 `198–201 RPS` 的根本原因）。
- **多 Worker LSAPI 生产调优提示**：当 `httpdWorkers > 1` 且共享 `PHP_LSAPI_CHILDREN` 子进程池时，建议在 `lsphp` 外部处理器中配置 `persistConn 0`，避免多个 OLS Worker 各自占用空闲长连接导致跨 Worker 排队饿死。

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
