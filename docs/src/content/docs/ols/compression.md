---
title: "Compression"
description: "Configuring Gzip, Brotli, and static Zstd 1.6.0 (.lzs) compression on OpenLiteSpeed 1.9.6 / LiteHTTPD-Full"
---

## Overview

OpenLiteSpeed 1.9.6 supports **Gzip**, **Brotli**, and **Zstd** (static `.lzs` cache) compression for HTTP responses. Compression reduces bandwidth usage and improves page load times for text-based content like HTML, CSS, JavaScript, JSON, and SVG.

## Enable Compression

Compression is configured in `httpd_config.conf` under the `tuning` section:

```apache
tuning {
  enableGzipCompress      1
  enableDynGzipCompress   1
  gzipCompressLevel       6
  gzipAutoUpdateStatic    1
  gzipStaticCompressLevel 6

  enableBrCompress        1
  brStaticCompressLevel   5

  enableZstdCompress      1
  zstdCompressLevel       3
  zstdAutoUpdateStatic    1
  zstdStaticCompressLevel 3

  compressibleTypes       default
  gzipMaxFileSize         10M
  gzipMinFileSize         300
}
```

### Parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `enableGzipCompress` | 1 | Enable Gzip for static files |
| `enableDynGzipCompress` | 1 | Enable Gzip/Brotli for dynamic (PHP) responses |
| `gzipCompressLevel` | 6 | Gzip level for dynamic content (1-9) |
| `gzipAutoUpdateStatic` | 1 | Auto-create `.gz` cached files for static resources |
| `gzipStaticCompressLevel` | 6 | Gzip level for pre-compressed static files |
| `enableBrCompress` | 1 | Enable Brotli compression (OLS key is `enableBrCompress`, not `enableBrotliCompress`) |
| `brStaticCompressLevel` | 5 | Brotli level for static pre-compression (0-11) |
| `enableZstdCompress` | 1 | Enable Zstd static compression (requires OLS built with `-DWITH_ZSTD=ON`, included in LiteHTTPD-Full) |
| `zstdCompressLevel` | 3 | Zstd compression level (1-19) |
| `zstdAutoUpdateStatic` | **0** | Auto-create `.lzs` static cache files (**must be explicitly set to `1`**; upstream OLS defaults to `0`) |
| `zstdStaticCompressLevel` | 3 | Zstd level for auto-generated `.lzs` static files (1-19) |
| `compressibleTypes` | default | MIME types to compress |
| `gzipMaxFileSize` | 10M | Maximum file size to compress |
| `gzipMinFileSize` | 300 | Minimum file size to compress (skip tiny files) |

## Static Zstd Compression (`.lzs`) on OLS 1.9.6

LiteHTTPD-Full links static `libzstd 1.6.0` (`-DWITH_ZSTD=ON`, zero runtime `libzstd.so` dependency) and configures Zstd static auto-compression on fresh RPM installs:

- **Cache file format**: OLS stores auto-compressed Zstd static files with the `.lzs` extension inside `gzipCacheDir` (defaults to OLS `swappingDir`).
- **Critical default**: Upstream OLS defaults `zstdAutoUpdateStatic` to `0`. Unless `zstdAutoUpdateStatic 1` is present in `tuning {}`, OLS will not automatically generate `.lzs` files on first request.
- **VHost toggle**: Inside a virtual host, ensure `enableZstd 1` is not disabled if you override compression per vhost.
- **Current limitation**: OpenLiteSpeed 1.9.6 supports **static** Zstd (`.lzs`) responses. Streaming Zstd compression for dynamic (PHP/proxy) responses is not yet implemented in upstream OLS 1.9.6 — dynamic responses continue to use Brotli (`br`) or Gzip (`gzip`).

### Measured Static Compression Performance (64 KB Realistic JS Bundle)
Measured on LiteHTTPD-Full `v2.14.0` (OLS `1.9.6`, 4 pinned workers vs. 4 pinned `wrk -t4 -c50 -d20s` threads, 5-run median, 0 errors, `Intel Xeon E-2288G` KVM, AlmaLinux 9):

| Encoding | Wire Size (vs. 65,536 B) | Bandwidth Saved | Throughput (RPS) | P50 Latency | P99 Latency |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Plain (`identity`) | 65,536 B | 0.0% | 56,088.0 | 0.880 ms | 1.47 ms |
| Gzip (`.gz`, level 6) | 10,441 B | -84.1% | 58,263.6 | 0.806 ms | 1.41 ms |
| Brotli (`.br`, level 6) | 9,052 B | -86.2% | 61,237.2 | 0.839 ms | 1.27 ms |
| **Static Zstd 1.6.0 (`.lzs`, level 3)** | **10,648 B** | **-83.8%** | **60,378.2** | **0.740 ms** | **1.38 ms** |

## Compression Levels

### Gzip (1-9)

| Level | CPU usage | Compression ratio | Recommended for |
|-------|-----------|-------------------|-----------------|
| 1 | Very low | ~60% | High-traffic sites where CPU is scarce |
| 4-6 | Moderate | ~75-80% | General purpose (recommended) |
| 9 | High | ~82% | Static pre-compression only |

### Brotli (0-11)

Brotli provides better compression ratios than Gzip at similar CPU cost. Levels above 6 become significantly more CPU-intensive and are only suitable for static pre-compression.

| Level | CPU usage | Compression ratio | Recommended for |
|-------|-----------|-------------------|-----------------|
| 1-4 | Low | Better than Gzip 6 | Dynamic content |
| 5-6 | Moderate | Significantly better | General purpose (recommended) |
| 7-11 | Very high | Maximum compression | Static pre-compression only |

### Zstd (1-19)

| Level | CPU usage | Decompression speed | Recommended for |
|-------|-----------|---------------------|-----------------|
| 1-3 | Very low | Very fast | Static auto-compression (recommended default: `3`) |
| 4-9 | Moderate | Very fast | High-bandwidth static assets |
| 10-19 | High | Very fast | Offline pre-compression only |

## Compressible MIME Types

The `default` value for `compressibleTypes` covers common text-based types. To customize:

```apache
tuning {
  compressibleTypes       text/*, application/javascript, application/json, \
                          application/xml, application/xhtml+xml, \
                          application/rss+xml, application/atom+xml, \
                          application/x-javascript, application/x-httpd-php, \
                          application/x-font-ttf, application/vnd.ms-fontobject, \
                          image/svg+xml, image/x-icon, font/opentype, font/ttf, \
                          font/eot, font/otf
}
```

### Types NOT to Compress

Do not compress already-compressed formats:

- `image/jpeg`, `image/png`, `image/gif`, `image/webp`
- `video/*`, `audio/*`
- `application/zip`, `application/gzip`, `application/pdf`
- `font/woff2` (already Brotli-compressed)

## Static File Pre-Compression

When `gzipAutoUpdateStatic 1` and `zstdAutoUpdateStatic 1` are enabled, OLS automatically creates `.gz` / `.br` / `.lzs` cached versions of static files on demand and refreshes them when the source file changes.

You can also pre-compress Brotli assets offline:

```bash
# Pre-compress static assets with Brotli
find /var/www/example.com -type f \
  \( -name "*.css" -o -name "*.js" -o -name "*.html" -o -name "*.svg" \) \
  -exec brotli -f -Z {} \;
```

## Per-VHost Compression

Override compression settings for a specific virtual host:

```apache
virtualhost example {
  ...
  enableGzip              1
  enableBr                1
  enableZstd              1
}
```

## .htaccess Compression Notes

Per-directory `mod_deflate` directives (`AddOutputFilterByType DEFLATE ...`) are server-level hints in OLS; compression is controlled by OLS `tuning {}` and vhost settings. Run `litehttpd-audit` to inspect `.htaccess` files for `mod_deflate` directives during migration.

## Verify Compression

Check that responses are compressed:

```bash
# Test Gzip
curl -H "Accept-Encoding: gzip" -I https://example.com/style.css

# Test Brotli
curl -H "Accept-Encoding: br" -I https://example.com/style.css

# Test Zstd (static file >= gzipMinFileSize; second request serves cached .lzs)
curl -H "Accept-Encoding: zstd" -I https://example.com/style.css
```

Look for the `Content-Encoding` header (`gzip`, `br`, or `zstd`).

## Troubleshooting

**Zstd responses return uncompressed:**
- Confirm OLS was built with `-DWITH_ZSTD=ON` (included in `openlitespeed-litehttpd` 2.5.0+)
- Verify **both** `enableZstdCompress 1` **and** `zstdAutoUpdateStatic 1` are set in `tuning {}`
- Ensure the request targets a **static file** whose size is `>= gzipMinFileSize` (default 300 bytes) and MIME type is in `compressibleTypes`
- On the very first request to a static file, OLS queues `.lzs` generation asynchronously; re-request once and verify `Content-Encoding: zstd`

**High CPU usage from compression:**
- Lower `gzipCompressLevel` (try 4), `brStaticCompressLevel` (try 4), or `zstdStaticCompressLevel` (try 3)
- Disable dynamic compression (`enableDynGzipCompress 0`) and rely on static pre-compressed files
