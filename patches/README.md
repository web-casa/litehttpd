# OLS Custom Binary Patches

Minimal patches for OpenLiteSpeed **1.9.6** to enable features that cannot be
implemented via stock OLS's public LSIAPI module interface alone.

## Why Custom OLS?

Stock OLS has two limitations for full Apache `.htaccess` compatibility:
1. `g_api->set_req_env("PHP_VALUE", ...)` sets a request environment variable,
   but OLS's LSAPI connector only forwards PHP INI overrides to `lsphp` via
   `PHPConfig::buildLsapiEnv()`.
2. Executing OLS's native C++ `RewriteEngine` on per-directory `.htaccess`
   rules requires `parse_rewrite_rules` / `exec_rewrite_rules` /
   `free_rewrite_rules` (the module falls back to its built-in PCRE2 native
   rewrite engine on stock OLS).

Our module (`litehttpd_htaccess.so`) performs a versioned ABI handshake at
runtime via `litehttpd_get_abi_info()` (see `docs/specs/abi-handshake.md`):
- Valid magic (`0x4C485444`), version (`>= 1`), `api_struct_size`, and feature
  bit -> uses native patched OLS extension.
- Stock OLS (or ABI mismatch) -> fails closed and falls back safely without
  reading past stock `lsi_api_t`.

## Patch Set (3 Patches)

| Patch | Purpose |
|-------|---------|
| `0001-lsiapi-phpconfig.patch` | Exports `litehttpd_get_abi_info()` (plus legacy `litehttpd_lsiapi_extensions_v1()`), adds per-request `HttpReq::m_pReqPHPConfig` (zero cross-request pollution), `set_php_config_value`/`flag`/`get`, and `set_req_header` |
| `0002-lsiapi-rewrite.patch` | Adds `parse_rewrite_rules`/`exec_rewrite_rules`/`free_rewrite_rules`, `RewriteEngine::getStatusCode()`, `RewriteBase` override support, defense-in-depth `RewriteFile` rejection (`depth=1000, inVhRoot=1`), and sets `LITEHTTPD_FEAT_REWRITE` |
| `0003-readapacheconf.patch` | Integrates `readApacheConf` into `plainconf.cpp` (heap-allocated `ap_config_t`, `portmap=` applied after `ap_parse_config()`) |

> **Note**: `0004-autoindex-403.patch` has been removed. `Options -Indexes`
> (403 Forbidden) is enforced directly by `litehttpd_htaccess.so` on both stock
> and custom OLS with full `AllowOverride Indexes`, directory inheritance,
> `<If>`, and `Options None` support.

## Applying (OpenLiteSpeed 1.9.6)

```bash
cd /path/to/openlitespeed-1.9.6
# Required by patch 0003:
cp /path/to/litehttpd/tools/apacheconf_parser.{c,h} \
   /path/to/litehttpd/tools/ols_config_writer.{c,h} src/main/

patch -p1 --fuzz=0 < /path/to/litehttpd/patches/0001-lsiapi-phpconfig.patch
patch -p1 --fuzz=0 < /path/to/litehttpd/patches/0002-lsiapi-rewrite.patch
patch -p1 --fuzz=0 < /path/to/litehttpd/patches/0003-readapacheconf.patch
```

## Verifying Patches Against OLS Source

```bash
OLS_SOURCE_DIR=/path/to/openlitespeed-1.9.6 bash tests/check_patches.sh
```
