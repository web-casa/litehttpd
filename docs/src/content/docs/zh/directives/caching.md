---
title: 缓存
description: 缓存指令参考
---

## 指令

| 指令 | 语法 |
|------|------|
| `ExpiresActive` | `ExpiresActive On\|Off` |
| `ExpiresByType` | `ExpiresByType MIME-type "base [plus] num unit"` |
| `ExpiresDefault` | `ExpiresDefault "base [plus] num unit"` |

## 时间单位

`years`, `months`, `weeks`, `days`, `hours`, `minutes`, `seconds`

## 基准值

| 基准 | 含义 |
|------|------|
| `access` | 客户端访问时间（请求时间） |
| `now` | `access` 的别名（Apache `mod_expires`） |
| `modification` | 文件修改时间（在 OLS 中按 access 处理） |

## 示例

### 标准缓存头

```apache
ExpiresActive On
ExpiresByType text/css "access plus 1 year"
ExpiresByType application/javascript "access plus 1 year"
ExpiresByType image/jpeg "access plus 1 month"
ExpiresByType image/png "access plus 1 month"
ExpiresByType image/webp "access plus 1 month"
ExpiresByType font/woff2 "access plus 1 year"
ExpiresDefault "access plus 2 days"
```

这会自动生成 `Cache-Control: max-age=N` 和 `Expires:` 响应头。

### W3 Total Cache 风格

```apache
ExpiresActive On
ExpiresByType text/css "access plus 31536000 seconds"
ExpiresByType application/x-javascript "access plus 31536000 seconds"
ExpiresByType image/gif "access plus 31536000 seconds"
```

## LSCache 桥接

以下指令从 `.htaccess` 设置 `X-LiteSpeed-Cache-Control` 响应头，
以应用侧相同的方式驱动 OLS 缓存模块。

| 指令 | 语法 | 作用 |
|------|------|------|
| `CacheEnable` | `public[,esi=on]\|private[,esi=on]\|off` | 本目录树的缓存模式；`,esi=on` 启用片段感知缓存 |
| `CacheDisable` | （无参数） | `CacheEnable off` 的简写 |
| `CacheMaxExpire` | `秒` | 缓存 TTL 上限（响应头 `max-age`） |
| `CacheDefaultExpire` | `秒` | 未指定时的默认 TTL（3600） |

```apache
CacheEnable public
CacheMaxExpire 3600
```

即设置 `X-LiteSpeed-Cache-Control: public,max-age=3600`，无需改动应用代码即可让 OLS 公共缓存缓存该页面。


### LSCache 插件与 Magento 指令（`CacheLookup`、`LiteMage`）

LiteHTTPD 在 `.htaccess` 中直接兼容 LiteSpeed Cache 官方插件写入的指令（支持置于 `<IfModule LiteSpeed>` 内）：

| 指令 | 语法 | 作用 |
| :--- | :--- | :--- |
| `CacheLookup` *（别名 `CacheEngine`）* | `[public\|private] on\|off` | 控制 WordPress / Drupal / Joomla 的 LSCache 缓存查询 |
| `LiteMage` | `on\|off` | 控制 Magento 站点的 LiteMage 全页缓存开关 |

```apache
<IfModule LiteSpeed>
  CacheLookup on
  LiteMage on
</IfModule>
```
