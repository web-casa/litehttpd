---
title: PHP Performance Tuning
description: Optimize PHP performance with LiteHTTPD on OpenLiteSpeed
---

## Default vs Tuned PHP Performance

| Config | PHP RPS (wp-login.php) | Behavior |
|--------|----------------------|----------|
| Default (`CHILDREN=1`) | ~5 rps | Fork on demand, cold start ~1s |
| `CHILDREN=10` | ~15-20 rps | Pre-forked pool, no cold start |
| Apache PHP-FPM | ~16 rps | Pre-forked pool (reference) |

## Configuration

Add to your OLS `httpd_config.conf` extprocessor section:

```
extProcessor lsphp {
    env                     PHP_LSAPI_CHILDREN=10
    env                     PHP_LSAPI_MAX_IDLE=300
}
```

## Why is Default PHP Slow?

OLS uses lsphp via the LSAPI protocol. By default, a single lsphp process starts and forks new workers on demand. Each fork must load all PHP extensions and WordPress plugins (~1 second per cold start).

Setting `PHP_LSAPI_CHILDREN=10` pre-starts 10 workers, eliminating cold-start latency and matching Apache PHP-FPM throughput.

## Multi-Worker LSAPI Tuning (`httpdWorkers > 1`)

:::caution
When `httpdWorkers` is greater than `1` (e.g., `httpdWorkers 4`) and all OLS workers share a single `lsphp` external processor (`instances 1`), **`maxConns` is enforced per OLS worker**. If `persistConn 1` is combined with `maxConns * httpdWorkers > PHP_LSAPI_CHILDREN` (for example `32 * 4 = 128 > 32`), idle persistent sockets held by one OLS worker can pin `lsphp` children for `pcKeepAliveTimeout` seconds (60s by default), causing periodic request timeouts and `Reached max children process limit` warnings under high concurrency.
:::

For multi-worker WordPress / WooCommerce servers, configure **`persistConn 0`** on the shared `lsphp` processor so every finished PHP child immediately serves queued requests from **any** OLS worker (matching PHP-FPM's global pool semantics):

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

In our `v2.14.2` 150-VU WooCommerce heavy benchmark, switching a 4-worker OLS/LiteHTTPD setup from `persistConn 1` to `persistConn 0` eliminated cross-worker 60s starvation timeouts completely (`0.21% → 0.00%` error rate) while cutting dynamic P95 by `446 ms` compared to hard-capping each worker at `maxConns 8`.
