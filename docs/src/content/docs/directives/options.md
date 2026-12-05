---
title: Options
description: Directory options directive reference — native Options -Indexes 403 enforcement in both Thin and Full editions
---

## Syntax

```apache
Options [+|-]flag [+|-]flag ...
```

## Available Flags

| Flag | Description | Thin / Full Support |
|------|-------------|---------------------|
| `Indexes` | Allow or deny directory listing when no index file exists | Native in-module 403 on `-Indexes` in **both** Thin & Full |
| `FollowSymLinks` | Follow symbolic links | Supported (bounded by OLS vhost policy) |
| `MultiViews` | Content negotiation | Parsed and tracked |
| `ExecCGI` | Allow CGI execution | **Always blocked** in `.htaccess` for security |

Use `+` to enable a flag and `-` to disable it. Omitting `+`/`-` replaces inherited flags from parent directories.

## Examples

### Disable Directory Listing (`Options -Indexes`)

Stock OpenLiteSpeed ignores `Options -Indexes` inside `.htaccess`, exposing directory contents unless disabled globally in the virtual host. LiteHTTPD enforces `Options -Indexes` natively inside the LSIAPI request pipeline and returns **HTTP 403 Forbidden** in both Thin and Full editions:

```apache
# /var/www/html/uploads/.htaccess
Options -Indexes
```

### Combined Production Options

```apache
Options -Indexes +FollowSymLinks -MultiViews
```

### Inherit & Override in a Subdirectory

```apache
# Parent /var/www/html/.htaccess
Options -Indexes +FollowSymLinks

# Child /var/www/html/public-downloads/.htaccess
Options +Indexes
```

## Offline Verification

Use `litehttpd-explain` to confirm how directory inheritance resolves for a target path before deploying:

```bash
litehttpd-explain --docroot /var/www/html --uri /uploads/ --ip 203.0.113.10
```

:::note
`ExecCGI` is always blocked in `.htaccess` for security. Configure dynamic script handlers explicitly via OLS `scriptHandler` in `httpd_config.conf`.
:::
