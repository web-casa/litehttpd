---
title: Benchmark Results
description: Reproducible CPU-pinned benchmark of LiteHTTPD v2.14.0 (OLS 1.9.6) vs Apache 2.4 vs Stock OLS 1.9.6, including Static Zstd 1.6.0, 5D Edge Defense, and TLS 1.3 PQC (X25519MLKEM768)
---

:::note
All primary numbers on this page were measured on **LiteHTTPD v2.14.0 (Full edition)** built on **OpenLiteSpeed 1.9.6** (3 zero-offset patches, static `libzstd 1.6.0`, `libmodsecurity 3.0.18`, `PCRE2 10.50`, `BoringSSL 0.20260713.0`, `lsquic 4.12.1`) using strict CPU core isolation, 5-round × 20-second `wrk` medians, and a zero-error gate.
:::

## Test Environment & Methodology

| Item | Specification |
| :--- | :--- |
| Host | Isolated 8 vCPU KVM (`Intel Xeon E-2288G @ 3.70 GHz`, 8 GiB RAM, AlmaLinux 9) |
| CPU Isolation | Strict `taskset` core partitioning: **cores `0–3`** for single engine under test, **cores `4–7`** for load generator (`wrk` / OpenSSL 3.5.10) — zero client/server CPU contention |
| Worker Parity | 4 workers per engine: Apache `2.4.62` (`mpm_event`, 4 procs × 64 threads, `MaxKeepAliveRequests 0`), Stock OLS `1.9.6` (`httpdWorkers 4`, `maxKeepAliveReq 32767`), LiteHTTPD-Full `v2.14.0` (`httpdWorkers 4`, `maxKeepAliveReq 32767`) |
| HTTP Sampling | `wrk -t4 -c50 -d20s --latency`: pre-run `curl` exact HTTP status & response-header verification + 5s warmup + **5 × 20s** rounds, **statistical median**, **0 socket errors** (and **0 Non-2xx/3xx** on all `200` scenarios) |
| PQC TLS Sampling | Compiled C `libssl` harness (`OpenSSL 3.5.10`), TLS 1.3 only, session tickets & cache disabled (pure fresh handshakes): 1,000 sequential latency samples + 4-thread 10s saturation, 0 errors |

---

## 1. Core HTTP & `.htaccess` Throughput, Tail Latency & Memory (5 × 20s Median)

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

## 2. Static Compression Matrix: Zstd `1.6.0` (`.lzs`) vs Brotli vs Gzip

Measured on LiteHTTPD-Full `v2.14.0` serving a deterministic **64 KB realistic JavaScript bundle** (`65,536 B`, 4 pinned workers vs 4 pinned `wrk` threads, 5 × 20s median):

| Encoding | Wire Bytes | Bandwidth Reduction | Throughput (RPS) | P50 Latency | P99 Latency | Peak RSS |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Plain (`identity`) | 65,536 B | 0.0% | 56,088.0 | 0.880 ms | 1.47 ms | 55.6 MB |
| Gzip (`.gz`, level 6) | 10,441 B | -84.1% | 58,263.6 | 0.806 ms | 1.41 ms | 56.3 MB |
| Brotli (`.br`, level 6) | 9,052 B | -86.2% | 61,237.2 | 0.839 ms | 1.27 ms | 57.4 MB |
| **Static Zstd 1.6.0 (`.lzs`, level 3)** | **10,648 B** | **-83.8%** | **60,378.2** | **0.740 ms** | **1.38 ms** | **57.8 MB** |

Static Zstd `1.6.0` achieves the **lowest median latency (`0.740 ms`)** and cuts wire transfer by **83.8%** with zero runtime `libzstd.so` dependency.

---

## 3. Native 5D Edge Defense Throughput (LiteHTTPD-Full `v2.14.0`)

| Defense Gate | Response Status | Median Throughput | P50 Latency | P99 Latency | Peak RSS |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `RateLimit 1/60s action=throttle` (SHM v4) | `429` | **52,747.7 RPS** | 0.890 ms | 1.55 ms | 50.6 MB |
| `BotChallenge On` (Built-in JS PoW issuance) | `200` | **50,307.0 RPS** | 0.940 ms | 1.58 ms | 53.7 MB |

Even while rejecting abusive traffic at over **50,000+ req/s** in-process, LiteHTTPD keeps P99 latency under **1.6 ms** and peak RSS flat at **~50–54 MB** — protecting upstream PHP/database workers before requests ever reach the application tier.

---

## 4. TLS 1.3 Post-Quantum (`X25519MLKEM768`) vs Classical (`X25519`) Handshakes

Measured against LiteHTTPD-Full `v2.14.0` (`BoringSSL 0.20260713.0`, TLS 1.3, session resumption disabled to isolate pure fresh key-exchange cost) using a compiled OpenSSL `3.5.10` `libssl` client (1,000 sequential handshakes + 4-thread 10s concurrent saturation, 0 errors):

| TLS 1.3 Key Exchange Group | Mean | P50 | P95 | P99 | 4-Thread Fresh Handshakes/sec |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `X25519` (classical) | 0.590 ms | 0.591 ms | 0.647 ms | 0.673 ms | 5,617.4 /s |
| **`X25519MLKEM768` (PQC hybrid)** | **0.816 ms** | **0.816 ms** | **0.860 ms** | **0.872 ms** | **4,205.8 /s (74.9%)** |

Post-quantum hybrid key exchange adds just **`+0.225 ms` (225 µs)** on fresh handshakes and zero overhead on established keep-alive HTTP/2 and HTTP/3 streams. See [SSL / TLS](/ols/ssl/#post-quantum-cryptography-x25519mlkem768) for verification commands.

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
