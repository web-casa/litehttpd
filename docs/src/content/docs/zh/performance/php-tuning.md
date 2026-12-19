---
title: PHP 性能调优
description: 在 OpenLiteSpeed 上使用 LiteHTTPD 优化 PHP 性能
---

## 默认与调优后的 PHP 性能

| 配置 | PHP RPS (wp-login.php) | 行为 |
|--------|----------------------|----------|
| 默认 (`CHILDREN=1`) | ~5 rps | 按需 fork，冷启动约 1 秒 |
| `CHILDREN=10` | ~15-20 rps | 预创建进程池，无冷启动 |
| Apache PHP-FPM | ~16 rps | 预创建进程池（参考） |

## 配置

添加到你的 OLS `httpd_config.conf` extprocessor 部分：

```
extProcessor lsphp {
    env                     PHP_LSAPI_CHILDREN=10
    env                     PHP_LSAPI_MAX_IDLE=300
}
```

## 为什么默认 PHP 很慢？

OLS 通过 LSAPI 协议使用 lsphp。默认情况下，单个 lsphp 进程启动并按需 fork 新的工作进程。每次 fork 都需要加载所有 PHP 扩展和 WordPress 插件（每次冷启动约 1 秒）。

设置 `PHP_LSAPI_CHILDREN=10` 可预启动 10 个工作进程，消除冷启动延迟，达到与 Apache PHP-FPM 相当的吞吐量。

## 多 Worker 场景下的 LSAPI 调优（`httpdWorkers > 1`）

:::caution
当 `httpdWorkers > 1`（例如 `httpdWorkers 4`）且所有 OLS Worker 共享同一个 `lsphp` 外部处理器（`instances 1`）时，**`maxConns` 按单个 OLS Worker 计算**。若同时开启 `persistConn 1` 且 `maxConns × httpdWorkers > PHP_LSAPI_CHILDREN`（例如 `32 × 4 = 128 > 32`），某几个 Worker 持有的空闲长连接会将 `lsphp` 子进程锁住长达 `pcKeepAliveTimeout` 秒（默认 60 秒），导致高并发下其他 Worker 出现周期性 60 秒超时及大量 `Reached max children process limit` 日志。
:::

在多 Worker 生产环境（尤其是高并发 WordPress / WooCommerce 站点）中，建议在共享 `lsphp` 外部处理器上显式设置 **`persistConn 0`**，让每个完成请求的 PHP 子进程立即回到全局池服务任意 OLS Worker（排队语义与 PHP-FPM 完全一致）：

```
extprocessor lsphp83 {
  type                    lsapi
  address                 uds://tmp/lshttpd/lsphp83.sock
  maxConns                32
  env                     PHP_LSAPI_CHILDREN=32
  env                     PHP_LSAPI_MAX_REQUESTS=5000
  env                     LSAPI_AVOID_FORK=200M
  persistConn             0
  instances               1
  runOnStartUp            3
  path                    /usr/local/lsws/lsphp83/bin/lsphp
}
```

在 `v2.14.2` 150 VU WooCommerce 重压测试中，将 4 Worker 的 OLS/LiteHTTPD 从 `persistConn 1` 切换为 `persistConn 0` 后，跨 Worker 60 秒长连接饿死超时直接清零（错误率 `0.21% → 0.00%`），且相比单 Worker 硬限 `maxConns 8` 降低了 `446 ms` 动态 P95 延迟。
