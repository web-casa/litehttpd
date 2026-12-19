---
title: Benchmark Results
description: Reproducible benchmarks of LiteHTTPD v3.0.0 (OLS 1.9.6) vs v2.14.2, Apache 2.4, Nginx, and Stock OLS 1.9.6 — zero-copy dir_plan_t speedup, CPU-pinned microbenchmarks, Static Zstd 1.6.0, 5D Edge Defense, TLS 1.3 PQC, and 5-Engine WordPress 7.2 + WooCommerce 11.4.1 Heavy Benchmark
---

:::note
**Section 1** presents the **`v3.0.0` zero-copy `dir_plan_t` & short-TTL stat cache** apples-to-apples speedup vs `v2.14.2` and Stock OLS `1.9.6` on CPU-pinned Rocky Linux 9 (`2 OLS physical cores vs 4 wrk cores`, `wrk -t4 -c64 -d10s`, 3-round median, 0 errors). Historical microbenchmarks (**Sections 2–5**, `v2.14.0`) and the full-stack **5-engine WordPress 7.2 + WooCommerce 11.4.1 heavy benchmark** (**Section 6**, `v2.14.2`) are preserved below for comparison.
:::

## 1. LiteHTTPD `v3.0.0` Zero-Copy `dir_plan_t` & Short-TTL Cache Speedup

Measured apples-to-apples on CPU-pinned **Rocky Linux 9** (**2 physical OLS cores vs 4 `wrk` cores**, `wrk -t4 -c64 -d10s`, **3-round median**, **0 errors**). Stock OLS `1.9.6` (no `.htaccess`) baseline: **`87,482.9 RPS`** · P50 **`0.440 ms`** · P99 **`19.51 ms`** · **`165.7%` CPU**.

| Scenario | `v2.14.2` | `v3.0.0` (`TTL=0`) | **`v3.0.0` (`TTL=1000` default)** | Key Gain vs `v2.14.2` |
| :--- | :--- | :--- | :--- | :--- |
| **No `.htaccess`** | `35,594.3 RPS` (P50 `1.040 ms`) | `58,741.4 RPS` (`+65.0%`) | **`67,287.2 RPS`** (P50 **`0.557 ms`**) | **`+89.0%` throughput** (**`76.9%`** of raw Stock OLS!) |
| **50-line 3-level `.htaccess`** | `16,144.7 RPS` (P50 `2.470 ms`) | `23,399.4 RPS` (`+44.9%`) | **`24,569.2 RPS`** (P50 **`1.640 ms`**) | **`+52.2%` throughput** |
| **200-line WP 3-level `.htaccess`** | `6,060.7 RPS` (P50 `11.770 ms`, P99 `48.71 ms`) | `11,356.2 RPS` (`+87.4%`) | **`11,636.0 RPS`** (P50 **`3.630 ms`**, P99 **`30.48 ms`**) | **`+92.0%` throughput**, P50 **`-69.2%`**, P99 **`-37.4%`** |

### Tuning `HTACCESS_STAT_CACHE_TTL_MS` & Instant Invalidation

- **`HTACCESS_STAT_CACHE_TTL_MS`** (default **`1000`**, clamped to **`0..5000` ms**): Controls the bounded per-worker short-TTL stat & negative cache for directory lookups (protected by `openat(O_PATH|O_NOFOLLOW|O_DIRECTORY)` symlink containment).
- Setting **`HTACCESS_STAT_CACHE_TTL_MS=0`** disables the short-TTL stat cache for strict per-request filesystem re-checks while **preserving the full zero-copy `dir_plan_t` speedup** (`+65.0%` no-`.htaccess`, `+44.9%` 50-line, `+87.4%` 200-line WP).
- **Instant cross-process invalidation**: Saves performed via `litehttpd-admin` (or any caller bumping the atomic `policy_epoch` in `/run/litehttpd/metrics.shm` Cacheline 9, `LHT_METRICS_FEAT_CL9 = 1 << 3`) invalidate cached plans immediately without waiting for the TTL window to expire or restarting OLS.

---

## Test Environment & Methodology (`v2.14.0` Historical Baseline)

| Item | Specification |
| :--- | :--- |
| Host | Isolated 8 vCPU KVM (`Intel Xeon E-2288G @ 3.70 GHz`, 8 GiB RAM, AlmaLinux 9) |
| CPU Isolation | Strict `taskset` core partitioning: **cores `0–3`** for single engine under test, **cores `4–7`** for load generator (`wrk` / OpenSSL 3.5.10) — zero client/server CPU contention |
| Worker Parity | 4 workers per engine: Apache `2.4.62` (`mpm_event`, 4 procs × 64 threads, `MaxKeepAliveRequests 0`), Stock OLS `1.9.6` (`httpdWorkers 4`, `maxKeepAliveReq 32767`), LiteHTTPD-Full `v2.14.0` (`httpdWorkers 4`, `maxKeepAliveReq 32767`) |
| HTTP Sampling | `wrk -t4 -c50 -d20s --latency`: pre-run `curl` exact HTTP status & response-header verification + 5s warmup + **5 × 20s** rounds, **statistical median**, **0 socket errors** (and **0 Non-2xx/3xx** on all `200` scenarios) |
| PQC TLS Sampling | Compiled C `libssl` harness (`OpenSSL 3.5.10`), TLS 1.3 only, session tickets & cache disabled (pure fresh handshakes): 1,000 sequential latency samples + 4-thread 10s saturation, 0 errors |

---

## 2. Core HTTP & `.htaccess` Throughput, Tail Latency & Memory (5 × 20s Median, `v2.14.0`)

| Scenario | Apache 2.4 (`mpm_event`) | **LiteHTTPD-Full `v2.14.0`** | Stock OLS `1.9.6` | Key Takeaway |
| :--- | :--- | :--- | :--- | :--- |
| Static 4 KB (no `.htaccess`) | 72,276 RPS · P99 `1.00 ms` · `67.1 MB` | **61,353 RPS** · P99 `1.30 ms` · **`49.3 MB`** | 197,521 RPS · P99 `0.60 ms` · `46.1 MB` | LiteHTTPD uses **26.5% less RAM** than Apache (`+3.2 MB` over Stock OLS) |
| Static 64 KB JS (no `.htaccess`) | 61,195 RPS · P99 `1.06 ms` · `69.5 MB` | **55,004 RPS** · P99 `1.49 ms` · **`49.3 MB`** | 153,876 RPS · P99 `0.64 ms` · `46.1 MB` | **29.1% less RAM** than Apache under 64 KB payloads |
| Static 4 KB (4-line `.htaccess`) | 62,754 RPS · P99 `1.38 ms` · `71.6 MB` | **57,036 RPS** · P99 **`1.33 ms`** · **`50.4 MB`** | *N/A — ignores Header/Expires/Options* (`196,388` raw) | Full Apache enforcement with lower P99 and **29.6% less RAM** |
| **Static 4 KB (200-line WP `.htaccess`)** | 20,509 RPS · P99 `133.24 ms` · `87.1 MB` | **17,313 RPS** · **P99 `4.43 ms`** · **`55.5 MB`** | *N/A — ignores ACL/Header/Expires* (`165,951` raw) | **30.1× lower P99 tail latency** and **36.3% less RAM** vs Apache 2.4 |
| `Header set` (×4 headers) | 64,113 RPS · P99 `1.06 ms` · `87.3 MB` | **55,637 RPS** · P99 `1.40 ms` · **`55.5 MB`** | *N/A — silently ignored* | Consistent sub-1.5 ms P99 with full header mutation |
| `Options -Indexes` (`403`) | 59,683 RPS · P99 `2.00 ms` · `87.6 MB` | **56,603 RPS** · P99 **`1.27 ms`** · **`55.5 MB`** | *N/A — silently ignored* | In-module fail-closed `403`, **36.5% lower P99** than Apache |
| `Require all denied` (`403`) | 69,531 RPS · P99 `2.36 ms` · `88.6 MB` | **63,419 RPS** · P99 **`1.23 ms`** · **`55.6 MB`** | *N/A — **security bypass (returns 200)*** | Fail-closed ACL with **47.9% lower P99** than Apache |
| `RewriteRule [R=301]` | 67,097 RPS · P99 `0.95 ms` · `88.7 MB` | **87,579 RPS** · P99 `1.04 ms` · **`55.6 MB`** | 396,150 RPS · P99 `0.26 ms` · `48.1 MB` | **+30.5% higher throughput** than Apache 2.4 |

:::caution
**Why Stock OLS rows are marked `N/A` on `.htaccess` ACL/Header scenarios**: Stock OLS `1.9.6` only parses `RewriteRule` via `autoLoadHtaccess` and silently ignores `Require all denied`, `<FilesMatch>`, `Header`, `Expires`, and `Options -Indexes` — returning HTTP `200` on denied resources. Comparing Stock OLS's raw unguarded RPS directly against Apache or LiteHTTPD is misleading because security enforcement is skipped.
:::

### Why LiteHTTPD Excels on Tail Latency & Memory (and Honest Trade-Offs)
- **30× tighter P99 under complex 200-line WordPress `.htaccess`**: Apache `mpm_event` re-parses `.htaccess` from disk per request, causing P99 tail latency to spike to **`133.24 ms`** (vs LiteHTTPD's **`4.43 ms`**). LiteHTTPD's `v2.14.0` release also expanded per-worker PCRE2 regex caches (`FM_REGEX_CACHE_SLOTS` `4 → 64`, `HTRE_CACHE_SLOTS` `16 → 64`), yielding a **3.54×** throughput jump (`5,221 → 17,313 RPS`) on WordPress `.htaccess` files with 5+ `<FilesMatch>` blocks.
- **Lean, flat memory footprint**: Across all 8 scenarios, LiteHTTPD-Full stays at **`49.3–55.6 MB` peak RSS** (`+3.2–7.4 MB` over Stock OLS `46.1–48.1 MB`, and **26%–36% lower** than Apache 2.4's `67.1–88.7 MB`).
- **Transparent engineering note on no-`.htaccess` throughput**: On directories with *no* `.htaccess` file, LiteHTTPD currently performs per-request `realpath()` symlink confinement + `stat()` checks to guarantee instant zero-reload `.htaccess` discovery and strict path-traversal safety (`61.4k RPS` vs Stock OLS `197.5k RPS`). A security-audited negative/stat cache for no-`.htaccess` paths is tracked for `v2.15.0`.

---

## 3. Static Compression Matrix: Zstd `1.6.0` (`.lzs`) vs Brotli vs Gzip

Measured on LiteHTTPD-Full `v2.14.0` serving a deterministic **64 KB realistic JavaScript bundle** (`65,536 B`, 4 pinned workers vs 4 pinned `wrk` threads, 5 × 20s median):

| Encoding | Wire Bytes | Bandwidth Reduction | Throughput (RPS) | P50 Latency | P99 Latency | Peak RSS |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Plain (`identity`) | 65,536 B | 0.0% | 56,088.0 | 0.880 ms | 1.47 ms | 55.6 MB |
| Gzip (`.gz`, level 6) | 10,441 B | -84.1% | 58,263.6 | 0.806 ms | 1.41 ms | 56.3 MB |
| Brotli (`.br`, level 6) | 9,052 B | -86.2% | 61,237.2 | 0.839 ms | 1.27 ms | 57.4 MB |
| **Static Zstd 1.6.0 (`.lzs`, level 3)** | **10,648 B** | **-83.8%** | **60,378.2** | **0.740 ms** | **1.38 ms** | **57.8 MB** |

Static Zstd `1.6.0` achieves the **lowest median latency (`0.740 ms`)** and cuts wire transfer by **83.8%** with zero runtime `libzstd.so` dependency.

---

## 4. Native 5D Edge Defense Throughput (LiteHTTPD-Full `v2.14.0`)

| Defense Gate | Response Status | Median Throughput | P50 Latency | P99 Latency | Peak RSS |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `RateLimit 1/60s action=throttle` (SHM v4) | `429` | **52,747.7 RPS** | 0.890 ms | 1.55 ms | 50.6 MB |
| `BotChallenge On` (Built-in JS PoW issuance) | `200` | **50,307.0 RPS** | 0.940 ms | 1.58 ms | 53.7 MB |

Even while rejecting abusive traffic at over **50,000+ req/s** in-process, LiteHTTPD keeps P99 latency under **1.6 ms** and peak RSS flat at **~50–54 MB** — protecting upstream PHP/database workers before requests ever reach the application tier.

---

## 5. TLS 1.3 Post-Quantum (`X25519MLKEM768`) vs Classical (`X25519`) Handshakes

Measured against LiteHTTPD-Full `v2.14.0` (`BoringSSL 0.20260713.0`, TLS 1.3, session resumption disabled to isolate pure fresh key-exchange cost) using a compiled OpenSSL `3.5.10` `libssl` client (1,000 sequential handshakes + 4-thread 10s concurrent saturation, 0 errors):

| TLS 1.3 Key Exchange Group | Mean | P50 | P95 | P99 | 4-Thread Fresh Handshakes/sec |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `X25519` (classical) | 0.590 ms | 0.591 ms | 0.647 ms | 0.673 ms | 5,617.4 /s |
| **`X25519MLKEM768` (PQC hybrid)** | **0.816 ms** | **0.816 ms** | **0.860 ms** | **0.872 ms** | **4,205.8 /s (74.9%)** |

Post-quantum hybrid key exchange adds just **`+0.225 ms` (225 µs)** on fresh handshakes and zero overhead on established keep-alive HTTP/2 and HTTP/3 streams. See [SSL / TLS](/ols/ssl/#post-quantum-cryptography-x25519mlkem768) for verification commands.

---

## 6. Full-Stack WordPress 7.2 + WooCommerce 11.4.1 Five-Engine Heavy Benchmark (`v2.14.2`)

Measured across **dual isolated AlmaLinux 9 KVMs** (SUT: `4 vCPU Intel Xeon E-2288G / 12 GiB RAM`; independent LoadGen: `4 vCPU / 4 GiB RAM / k6 v2.4.0`, mean LoadGen CPU `13.7%–16.4%`, peak `≤ 55.8%`). Before each engine leg, the MariaDB `10.5.29` database (4 GiB InnoDB BP), WordPress site tree, page caches, and Redis `6.2.24` (512 MiB object cache) were restored from an identical read-only golden snapshot.

- **Dataset (`heavy-plugins` × `heavy`)**: WordPress `7.2` + Storefront `4.6.2` + **9 active plugins** (WooCommerce `11.4.1`, Elementor `4.4.3`, Yoast SEO `29.1`, Contact Form 7, Redirection, WP Mail SMTP, UpdraftPlus manual, WebP Express, Redis Object Cache) seeded with **5,000 posts**, **100 pages**, **5,000+ products**, **20,008 orders**, **2,000 customers**, and **200 coupons**.
- **PHP & Cache Parity**: Identical PHP `8.3.38` build (`Dec 15 2026 14:53:43`), 32 static workers (`pm.max_children=32` / `PHP_LSAPI_CHILDREN=32` with `persistConn 0`), identical dynamic bypass rules (logged-in users, `?s=` search, cart, REST API, and POST always bypass page cache).
- **Workload**: 30 minutes sustained heavy load per engine (10m `static_cache.js` @ 200 VU + 10m `wp_mixed.js` @ 120 VU + 10m `woo_ecommerce.js` @ 150 VU; **~7.85M total requests**, **0.00% errors** across all 5 legs).

### Anti-Cheat Security Gate & Cached Full-Page Throughput (200 VU × 10m)

| Engine | `.htaccess` Enforcement | 18-Check Gate | Compression / Cache Header | Cached RPS | Cached P50 | **Cached P95** | Web RSS / CPU (30m Mean) |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| `apache24` (`2.4.62` + WP Super Cache) | Native `.htaccess` | **PASS (18/18)** | `gzip` / `X-WP-Super-Cache: hit` | 2,181.1 | 0.68 ms | 5.38 ms | 146.5 MB / 116.3% |
| `nginx` (`1.20.1` + `fastcgi_cache`) | Manual `nginx.conf` port | **PASS (18/18)** | `gzip` / `X-FastCGI-Cache: HIT` | 2,186.4 | 0.69 ms | 4.95 ms | 45.2 MB / 52.4% |
| `stock_ols` (OLS `1.9.6` + LSCache) | Ignores non-Rewrite rules | **SECURITY BYPASS** *(4 ACL + 2 Header fails)* | `br` / `x-litespeed-cache: hit` | 2,207.5 | 0.50 ms | 1.98 ms | 52.3 MB / 13.1% |
| **`litehttpd_full` (`v2.14.2` + LSCache)** | **Native 132-dir `.htaccess`** | **PASS (18/18)** | **`zstd` / `x-litespeed-cache: hit`** | **2,191.4** | **0.73 ms** | **3.62 ms** | **64.8 MB / 42.3%** |
| **`litehttpd_full_5d` (`v2.14.2` + 5D)** | **Native `.htaccess` + 5D** | **PASS (18/18 + GPTBot `403`)** | **`zstd` / `x-litespeed-cache: hit`** | **2,191.1** | **0.76 ms** | **3.62 ms** | **67.9 MB / 47.2%** |

### Mixed WordPress (`120 VU`) & WooCommerce Store (`150 VU`) Dynamic Suites

| Engine | `wp_mixed` RPS / P95 / Dyn P95 | `woo_ecommerce` RPS / P95 / Dyn P95 | Login / Cart / Error |
| :--- | ---: | ---: | ---: |
| `apache24` | 219.5 / 1,101.0 ms / 1,254.3 ms | 201.0 / 1,385.0 ms / 1,471.8 ms | 100% / 100% / 0.00% |
| `nginx` | 220.5 / 1,066.2 ms / 1,211.0 ms | 198.0 / 1,396.4 ms / 1,502.2 ms | 100% / 100% / 0.00% |
| `stock_ols` *(SECURITY BYPASS)* | 218.7 / 1,120.5 ms / 1,260.8 ms | 199.3 / 1,430.4 ms / 1,538.4 ms | 100% / 100% / 0.00% |
| **`litehttpd_full` (`v2.14.2`)** | **217.9 / 1,147.9 ms / 1,294.1 ms** | **198.1 / 1,472.3 ms / 1,586.6 ms** | **100% / 100% / 0.00%** |
| **`litehttpd_full_5d` (`v2.14.2`)** | **217.5 / 1,154.6 ms / 1,305.8 ms** | **198.3 / 1,465.4 ms / 1,595.3 ms** | **100% / 100% / 0.00%** |

### Key Takeaways & Bottleneck Findings
- **Lowest compliant cached P95 & leanest Web CPU**: `litehttpd_full` cuts 200 VU cached P95 latency by **32.7% vs Apache 2.4** (`3.62 ms` vs `5.38 ms`) and **26.9% vs Nginx** (`4.95 ms`), while using **55.8% less Web RAM** and **63.6% less Web CPU** than Apache — and **19.3% less Web CPU** than Nginx — with zero `.htaccess` translation.
- **Native 5D Edge Defense costs `< 1%`**: Adding `RateLimit`, `BotChallengePreset ai-bots`, `AIPolicy`, and `AIPolicySignal` blocks `GPTBot/1.0` with `HTTP 403` even on cached pages while adding **`+0.00 ms`** to cached P95 and `< 1%` (`+8.6–11.7 ms`) to saturated dynamic P95.
- **Why dynamic RPS converges across all 5 engines**: Post-run `SAVEQUERIES` / MariaDB / Redis telemetry showed **99.99999% InnoDB Buffer Pool hit ratio** (`0` slow queries across 21.37M queries) and `2.7–4.9 ms` SQL time per dynamic request vs `83–313 ms` PHP execution time — over **95% of dynamic latency is pure PHP 8.3 plugin bootstrap** (WooCommerce, Elementor, Yoast SEO).
- **Production tuning note (Multi-Worker LSAPI)**: When running `httpdWorkers > 1` with a shared `PHP_LSAPI_CHILDREN` pool, set `persistConn 0` on the `lsphp` external processor so idle worker connections never pin PHP children across workers.

---

## Historical WordPress PHP Baseline (v2.0.3, Linode 4C/8G)

<details>
<summary>View archived v2.0.3 full-stack WordPress + PHP 8.3 + MariaDB 10.11 baseline</summary>

Collected on `4 vCPU / 8 GB RAM` (AlmaLinux 9.5, WordPress + PHP 8.3 + MariaDB 10.11, `ab -n 5000 -c 50 -k`, 3-round median) prior to the `v2.14.0` CPU-pinned `wrk 5 × 20s` methodology:

| Metric | Apache 2.4 | LiteHTTPD-Full (`v2.0.3`) | Stock OLS |
| :--- | ---: | ---: | ---: |
| Uncached PHP (`wp-login.php`) | 274 RPS | **292 RPS** | 258 RPS |
| Total Server + PHP/DB Memory | 969 MB | **689 MB** | 663 MB |
| WordPress + 10 Plugins `.htaccess` Parity | 10/10 | **10/10** | 6/10 *(exposed `wp-config.php`)* |

</details>
