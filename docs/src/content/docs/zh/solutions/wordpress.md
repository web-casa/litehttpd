---
title: WordPress 托管
description: OpenLiteSpeed 上 WordPress 的完整 .htaccess 支持
---

## 问题

WordPress 插件会为安全、缓存、SEO 和图片优化生成复杂的 `.htaccess` 规则。原生 OpenLiteSpeed 会忽略大部分这些指令，导致站点缺乏保护且配置失效。

:::note
完整的 WordPress .htaccess 兼容性 -- 包括 RewriteRule 执行和 php_value/php_flag -- 需要 LiteHTTPD（Full 版本，通过 `openlitespeed-litehttpd` 安装）。LiteHTTPD-Thin 可处理安全头、缓存和 ACL 指令，但 RewriteRule 重定向和 PHP INI 覆盖需要应用 OLS 补丁的 Full 版本。
:::

## 已测试 15 个热门插件

LiteHTTPD 已通过最流行的写入 `.htaccess` 规则的 WordPress 插件测试：

| 类别 | 插件 | 使用的 .htaccess 指令 |
|------|------|----------------------|
| 安全 | All-In-One Security, Wordfence | FilesMatch, Require, Order/Deny, Files |
| 缓存 | W3 Total Cache, WP Super Cache, Far Future Expiry | ExpiresByType, Header set Cache-Control, AddType |
| SEO | Yoast SEO, Rank Math | Redirect, RewriteRule |
| SSL | Really Simple SSL | RewriteCond %{HTTPS}, RewriteRule [R=301] |
| 图片 | WebP Express, EWWW, Imagify | RewriteCond %{HTTP_ACCEPT}, AddType |
| 响应头 | HTTP Headers | Header set (CSP, X-Frame-Options) |
| 缓存 (OLS) | LiteSpeed Cache | CacheLookup, RewriteRule |
| 隐藏 | WP Hide & Security Enhancer | RewriteRule 路径混淆 |

全部 15 个插件均通过兼容性测试，行为与 Apache httpd 完全一致。

## 开箱即用的功能

- WordPress 固定链接重写规则
- 安全插件 IP 封锁和文件保护
- 缓存插件 Expires 和 Cache-Control 响应头
- SEO 插件重定向和站点地图规则
- SSL/HTTPS 强制跳转
- 自定义错误页面 (ErrorDocument)
- PHP 配置 (php_value, php_flag)
- 目录索引设置
- 文件上传限制

## 快速设置

```bash
# 通过 RPM 安装 LiteHTTPD（Full 版本）
dnf install ./openlitespeed-litehttpd-*.rpm

# 或手动安装模块
cp litehttpd_htaccess.so /usr/local/lsws/modules/

# Enable in OLS config
echo 'module litehttpd_htaccess { ls_enabled 1 }' >> /usr/local/lsws/conf/httpd_config.conf

# Enable .htaccess for WordPress vhost
echo -e "allowOverride 255\nautoLoadHtaccess 1" >> /usr/local/lsws/conf/vhosts/wordpress/vhconf.conf

# Restart
/usr/local/lsws/bin/lswsctrl restart
```

## 与 Apache、Nginx 及原版 OLS 的实测对比（`v2.14.2`）

基于 **WordPress 7.2 + WooCommerce 11.4.1 + 9 个重度活跃插件**（Elementor、Yoast SEO、CF7、Redirection、WP Mail SMTP、UpdraftPlus、WebP Express、Redis Object Cache；5,000 篇文章、5,000+ 商品、20,008 笔订单、2,000 客户；同构 PHP 8.3.38 32 静态子进程、MariaDB 4 GiB BP、Redis 512 MiB；每引擎持续 30 分钟重压、约 785 万次总请求、0% 错误率）：

| 对比指标 | Apache 2.4 + WP Super Cache | Nginx + `fastcgi_cache` | 原版 OLS `1.9.6` + LSCache | **LiteHTTPD `v2.14.2` + LSCache** | **LiteHTTPD `v2.14.2` + 5D 防御** |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `.htaccess` 18 项安全门禁 | 18/18 PASS | 18/18 PASS *（需手工翻译）* | **SECURITY BYPASS** *（4 ACL + 2 安全头失效）* | **18/18 PASS（零改写）** | **18/18 PASS（+ GPTBot `403`）** |
| 全页缓存 P95（200 VU） | 5.38 ms | 4.95 ms | 1.98 ms *（未鉴权）* | **3.62 ms（比 Apache 低 32.7%）** | **3.62 ms（+0.00 ms 增量）** |
| 静态资源压缩 | `gzip` | `gzip` | `br` | **`zstd` (1.6.0)** | **`zstd` (1.6.0)** |
| Web 进程平均内存（30m） | 146.5 MB | 45.2 MB | 52.3 MB | **64.8 MB（比 Apache 省 55.8%）** | **67.9 MB（比 Apache 省 53.7%）** |
| Web 进程平均 CPU（30m） | 116.3% | 52.4% | 13.1% | **42.3%（比 Apache 低 63.6%，比 Nginx 低 19.3%）** | **47.2%（仍低于 Nginx）** |
| 200 行 WP `.htaccess` P99（`wrk`） | 133.24 ms | — | *N/A（静默忽略）* | **4.43 ms（P99 降低 30.1 倍）** | — |

完整方法学、WordPress 混合与 WooCommerce 商城动态压测数据及 SQL / Redis 瓶颈剖析，请查看 [基准测试结果](/zh/performance/benchmark/#5-五引擎全栈-wordpress-72--woocommerce-1141-重度压测v2142)。
