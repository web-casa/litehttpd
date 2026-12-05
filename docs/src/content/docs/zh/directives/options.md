---
title: 选项（Options）
description: Options 目录选项指令参考 — Thin 与 Full 双版均支持原生 Options -Indexes 403 拦截
---

## 语法

```apache
Options [+|-]flag [+|-]flag ...
```

## 可用标志

| 标志 | 说明 | Thin / Full 支持情况 |
|------|------|----------------------|
| `Indexes` | 目录缺少默认索引文件时是否允许列出目录内容 | **Thin 与 Full 双版**均在模块内原生返回 403 |
| `FollowSymLinks` | 允许跟随符号链接 | 支持（受 OLS 虚拟主机安全边界约束） |
| `MultiViews` | 内容协商 | 已解析并纳入继承状态 |
| `ExecCGI` | 允许 CGI 执行 | 出于安全考虑，在 `.htaccess` 中**始终阻止** |

使用 `+` 启用标志，`-` 禁用标志；不带前缀时，会直接替换从上级目录继承的设置。

## 示例

### 禁用目录列表（`Options -Indexes`）

原版 OpenLiteSpeed 会忽略 `.htaccess` 中的 `Options -Indexes`，如果忘记在虚拟主机全局关闭，容易泄露目录文件清单。LiteHTTPD 在 LSIAPI 请求管道内直接执行目录索引门禁，**Thin 与 Full 双版**均稳定返回 **HTTP 403 Forbidden**：

```apache
# /var/www/html/uploads/.htaccess
Options -Indexes
```

### 生产环境常用组合选项

```apache
Options -Indexes +FollowSymLinks -MultiViews
```

### 目录层级继承与覆盖

```apache
# 父目录 /var/www/html/.htaccess
Options -Indexes +FollowSymLinks

# 子目录 /var/www/html/public-downloads/.htaccess（仅对下载区放行列表）
Options +Indexes
```

## 上线前离线验真

使用内置 `litehttpd-explain` CLI 离线模拟目录请求，确认规则命中与最终状态码：

```bash
litehttpd-explain --docroot /var/www/html --uri /uploads/ --ip 203.0.113.10
```

:::note
出于安全考虑，`ExecCGI` 在 `.htaccess` 中始终被阻止。如需动态脚本处理，请在 `httpd_config.conf` 中通过 OLS `scriptHandler` 显式配置。
:::
