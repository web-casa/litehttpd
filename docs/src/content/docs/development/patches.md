---
title: OLS Patches
description: Optional patches for OpenLiteSpeed to enable advanced features
---

These patches are what distinguish LiteHTTPD-Full from LiteHTTPD-Thin. LiteHTTPD works with stock OLS (Thin edition, including built-in PCRE2 `RewriteRule` and module-enforced `Options -Indexes`), while these 3 patches enable additional OLS engine capabilities in the Full edition.

## Patch Overview

| Patch | Feature | Required For |
|-------|---------|-------------|
| 0001 | PHPConfig LSIAPI & ABI handshake | Per-request `php_value`/`php_flag` to `lsphp`, `set_req_header`, `litehttpd_get_abi_info()` |
| 0002 | RewriteRule LSIAPI | OLS native `RewriteEngine` fast-path with `RewriteBase` override |
| 0003 | readApacheConf | Auto-convert Apache config in-process at startup |

> **Legacy Patch 0004 removed**: `0004-autoindex-403.patch` has been retired. `Options -Indexes` returning 403 Forbidden is now enforced directly inside `litehttpd_htaccess.so` on both Thin (stock OLS) and Full editions with full `AllowOverride Indexes`, directory inheritance, and `<If>` support.

## Patch 0001: PHPConfig LSIAPI Extensions

Adds function pointers to `lsi_api_t` for PHP configuration:

```c
int (*set_php_config_value)(session, name, value, type);
int (*set_php_config_flag)(session, name, int_value, type);
int (*get_php_config)(session, name, buf, buf_len);
int (*set_req_header)(session, name, name_len, value, value_len, op);
```

**Files modified**: `include/ls.h`, `src/lsiapi/lsiapilib.cpp`

Without this patch, `php_value` and `php_flag` directives are parsed but cannot be passed to lsphp.

## Patch 0002: RewriteRule LSIAPI Extensions

Adds rewrite engine access to the module:

```c
void *(*parse_rewrite_rules)(rules_text, text_len);
int (*exec_rewrite_rules)(session, handle, base, base_len);
void (*free_rewrite_rules)(handle);
```

Also adds `getStatusCode()` public getter to `RewriteEngine` class.

**Files modified**: `include/ls.h`, `src/http/rewriteengine.h`, `src/lsiapi/lsiapilib.cpp`

Without this patch, RewriteRule directives are parsed but not executed. The module falls back to OLS native `RewriteFile .htaccess` processing.

## Patch 0003: readApacheConf Startup Hook

Adds a `readApacheConf` directive to OLS plainconf that embeds the Apache configuration parser directly in the OLS process (in-process, not fork/exec):

```
readApacheConf /etc/httpd/conf/httpd.conf portmap=80:8088,443:8443
```

The confconv parser sources are bundled as Source5-9 in the RPM and compiled into the OLS binary.

**Files modified**: `src/main/CMakeLists.txt`, `src/main/plainconf.cpp`

## Applying Patches

All 3 patches are pre-applied and verified in the `openlitespeed-litehttpd` RPM binary (OLS 1.9.5). For manual builds:

```bash
cd /path/to/openlitespeed-1.9.5
cp /path/to/litehttpd/tools/apacheconf_parser.{c,h} \
   /path/to/litehttpd/tools/ols_config_writer.{c,h} src/main/
patch -p1 < /path/to/litehttpd/patches/0001-lsiapi-phpconfig.patch
patch -p1 < /path/to/litehttpd/patches/0002-lsiapi-rewrite.patch
patch -p1 < /path/to/litehttpd/patches/0003-readapacheconf.patch
bash build.sh
```

## ABI Compatibility

All patches append to the end of existing structures -- they never modify existing field offsets. This ensures:
- Modules compiled against patched headers work with patched OLS
- Stock OLS modules continue to work (new fields are simply unused)
- The module validates patch availability at runtime via the versioned `litehttpd_get_abi_info()` handshake (magic, version, `sizeof(lsi_api_t)`, and feature bitmap)
