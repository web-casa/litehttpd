---
title: "压缩"
description: "在 OpenLiteSpeed 1.9.6 / LiteHTTPD-Full 上配置 Gzip、Brotli 与静态 Zstd 1.6.0（.lzs）压缩"
---

## 概述

OpenLiteSpeed 1.9.6 支持 **Gzip**、**Brotli** 和 **Zstd**（静态 `.lzs` 缓存）三种 HTTP 响应压缩方式。压缩可显著减少带宽消耗并加快 HTML、CSS、JavaScript、JSON、SVG 等文本类资源的加载速度。

## 启用压缩

在 `httpd_config.conf` 的 `tuning` 段中配置压缩参数：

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

### 参数说明

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `enableGzipCompress` | 1 | 为静态文件启用 Gzip |
| `enableDynGzipCompress` | 1 | 为动态（PHP）响应启用 Gzip/Brotli |
| `gzipCompressLevel` | 6 | 动态内容的 Gzip 级别（1-9） |
| `gzipAutoUpdateStatic` | 1 | 自动为静态资源创建 `.gz` 缓存文件 |
| `gzipStaticCompressLevel` | 6 | 预压缩静态文件的 Gzip 级别 |
| `enableBrCompress` | 1 | 启用 Brotli 压缩（注意 OLS 配置键为 `enableBrCompress`，非 `enableBrotliCompress`） |
| `brStaticCompressLevel` | 5 | 静态预压缩 Brotli 级别（0-11） |
| `enableZstdCompress` | 1 | 启用 Zstd 静态压缩（需 OLS 以 `-DWITH_ZSTD=ON` 编译，LiteHTTPD-Full 已内置） |
| `zstdCompressLevel` | 3 | Zstd 压缩级别（1-19） |
| `zstdAutoUpdateStatic` | **0** | 自动生成静态 `.lzs` 缓存文件（**必须显式设为 `1`**，上游 OLS 默认值为 `0`） |
| `zstdStaticCompressLevel` | 3 | 静态自动压缩 `.lzs` 的 Zstd 级别（1-19） |
| `compressibleTypes` | default | 要压缩的 MIME 类型 |
| `gzipMaxFileSize` | 10M | 压缩的最大文件大小 |
| `gzipMinFileSize` | 300 | 压缩的最小文件大小（跳过过小文件） |

## OLS 1.9.6 静态 Zstd 压缩（`.lzs`）

LiteHTTPD-Full 已静态链接 `libzstd 1.6.0`（`-DWITH_ZSTD=ON`，无运行时 `libzstd.so` 依赖），并在 RPM 全新安装时自动写入 Zstd 静态压缩配置：

- **缓存文件格式**：OLS 将自动压缩后的 Zstd 静态缓存以 `.lzs` 后缀保存在 `gzipCacheDir`（默认位于 OLS `swappingDir`）中。
- **关键默认值提醒**：上游 OLS 默认将 `zstdAutoUpdateStatic` 设为 `0`。如果不显式配置 `zstdAutoUpdateStatic 1`，OLS 不会在首次访问静态文件时自动生成 `.lzs` 缓存。
- **虚拟主机开关**：若在 vhost 中单独覆盖压缩设置，请确认未关闭 `enableZstd 1`。
- **当前能力边界**：OpenLiteSpeed 1.9.6 当前仅支持**静态文件**的 Zstd（`.lzs`）压缩；动态（PHP/反代）响应的流式 Zstd 压缩尚未在上游 OLS 1.9.6 中启用，动态内容仍继续使用 Brotli（`br`）或 Gzip（`gzip`）。

### 静态压缩实测对比（64 KB 真实 JS 资源）
测试环境：LiteHTTPD-Full `v2.14.0`（OLS `1.9.6`，4 核服务端 / 4 核 `wrk -t4 -c50 -d20s` 严格绑核，5 轮中位数，0 错误，`Intel Xeon E-2288G` KVM，AlmaLinux 9）：

| 压缩方式 | 传输体积（原始 65,536 B） | 节省带宽 | 吞吐量 (RPS) | P50 延迟 | P99 延迟 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| 原文（`identity`） | 65,536 B | 0.0% | 56,088.0 | 0.880 ms | 1.47 ms |
| Gzip（`.gz`，Level 6） | 10,441 B | -84.1% | 58,263.6 | 0.806 ms | 1.41 ms |
| Brotli（`.br`，Level 6） | 9,052 B | -86.2% | 61,237.2 | 0.839 ms | 1.27 ms |
| **静态 Zstd 1.6.0（`.lzs`，Level 3）** | **10,648 B** | **-83.8%** | **60,378.2** | **0.740 ms** | **1.38 ms** |

## 压缩级别

### Gzip（1-9）

| 级别 | CPU 使用 | 压缩比 | 推荐场景 |
|------|----------|--------|----------|
| 1 | 极低 | 约 60% | CPU 紧张的高流量站点 |
| 4-6 | 中等 | 约 75-80% | 通用场景（推荐） |
| 9 | 高 | 约 82% | 仅用于静态预压缩 |

### Brotli（0-11）

Brotli 在相似 CPU 开销下提供比 Gzip 更高的压缩比；级别高于 6 时 CPU 消耗显著增加，仅适合静态预压缩。

| 级别 | CPU 使用 | 压缩比 | 推荐场景 |
|------|----------|--------|----------|
| 1-4 | 低 | 优于 Gzip 6 | 动态内容 |
| 5-6 | 中等 | 显著优于 Gzip | 通用场景（推荐） |
| 7-11 | 极高 | 最大压缩 | 仅用于静态预压缩 |

### Zstd（1-19）

| 级别 | CPU 使用 | 解压速度 | 推荐场景 |
|------|----------|----------|----------|
| 1-3 | 极低 | 极快 | 静态自动压缩（推荐默认 `3`） |
| 4-9 | 中等 | 极快 | 高带宽静态资源 |
| 10-19 | 高 | 极快 | 离线预压缩 |

## 可压缩 MIME 类型

`compressibleTypes` 的 `default` 值涵盖常见的文本类型。自定义配置：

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

### 不应压缩的类型

不要压缩已经压缩过的格式：

- `image/jpeg`、`image/png`、`image/gif`、`image/webp`
- `video/*`、`audio/*`
- `application/zip`、`application/gzip`、`application/pdf`
- `font/woff2`（已经过 Brotli 压缩）

## 静态文件预压缩

当 `gzipAutoUpdateStatic 1` 和 `zstdAutoUpdateStatic 1` 开启时，OLS 会在首次请求静态文件时自动生成 `.gz` / `.br` / `.lzs` 缓存文件，并在源文件修改时自动更新。

也可使用外部工具离线生成 Brotli 静态压缩文件：

```bash
# 使用 Brotli 预压缩静态资源
find /var/www/example.com -type f \
  \( -name "*.css" -o -name "*.js" -o -name "*.html" -o -name "*.svg" \) \
  -exec brotli -f -Z {} \;
```

## 按虚拟主机配置压缩

```apache
virtualhost example {
  ...
  enableGzip              1
  enableBr                1
  enableZstd              1
}
```

## `.htaccess` 压缩说明

目录级的 `mod_deflate` 指令（如 `AddOutputFilterByType DEFLATE`）在 OLS 中仅作为兼容性提示，实际压缩行为由 OLS 服务器与虚拟主机配置控制。迁移前可运行 `litehttpd-audit` 检查 `.htaccess` 中的压缩相关指令。

## 验证压缩

```bash
# 测试 Gzip
curl -H "Accept-Encoding: gzip" -I https://example.com/style.css

# 测试 Brotli
curl -H "Accept-Encoding: br" -I https://example.com/style.css

# 测试 Zstd（目标需为 >= gzipMinFileSize 的静态文件；第二次请求命中 .lzs 缓存）
curl -H "Accept-Encoding: zstd" -I https://example.com/style.css
```

检查响应头中的 `Content-Encoding`（`gzip`、`br` 或 `zstd`）。

## 故障排除

**Zstd 响应未压缩：**
- 确认 OLS 编译启用了 `-DWITH_ZSTD=ON`（`openlitespeed-litehttpd` 2.5.0+ 已内置）
- 确认 `tuning {}` 中同时开启了 `enableZstdCompress 1` **与** `zstdAutoUpdateStatic 1`
- 确认请求的是**静态文件**，且文件大小 `>= gzipMinFileSize`（默认 300 字节）、MIME 类型属于 `compressibleTypes`
- 首次访问静态文件时 OLS 异步生成 `.lzs` 缓存，再次请求即可看到 `Content-Encoding: zstd`

**压缩导致 CPU 使用率高：**
- 降低 `gzipCompressLevel`（如 4）、`brStaticCompressLevel`（如 4）或 `zstdStaticCompressLevel`（如 3）
- 关闭动态压缩（`enableDynGzipCompress 0`），依赖静态预压缩缓存
