# Patch Lifecycle Decision Record

Status: v2 (Phase 4 remediation). Each patch has a verified contract and maintenance plan.

## 0001-lsiapi-phpconfig.patch
- **What it does**:
  - Exports versioned ABI handshake `const litehttpd_abi_info_t *litehttpd_get_abi_info(void)`
    (`magic`, `version`, `api_struct_size = sizeof(lsi_api_t)`, `feature_bitmap`) plus
    deprecated legacy marker `litehttpd_lsiapi_extensions_v1()`.
  - Adds per-request `HttpReq::m_pReqPHPConfig` (cloned from `HttpContext::m_pPHPConfig` on
    first write, cleaned up in `HttpReq::reset()` and `HttpReq::~HttpReq()`, preferred by
    `LsapiReq::appendSpecialEnv()`), eliminating cross-request / cross-directory pollution
    and protecting `PHP_CONF_SYSTEM` (`php_admin_value`/`php_admin_flag`) from non-admin override.
  - Implements `set_php_config_value`, `set_php_config_flag`, `get_php_config`, and
    RFC 9110 / CRLF-validated `set_req_header`.
- **Verdict**: ACTIVE + UPSTREAM CANDIDATE. Pure additive API extension with zero behavioral
  change to stock OLS.

## 0002-lsiapi-rewrite.patch
- **What it does**:
  - Updates `litehttpd_get_abi_info()` `api_struct_size` and sets `LITEHTTPD_FEAT_REWRITE`.
  - Adds `parse_rewrite_rules` / `exec_rewrite_rules` / `free_rewrite_rules` and
    `RewriteEngine::getStatusCode()` + optional `pOverrideBase` in `RewriteEngine::processRuleSet()`.
  - Captures explicit `RewriteBase` onto heap-owned `LiteHttpdRewriteHandle` (surviving
    throwaway `HttpContext tmpCtx`) and clears stale `REWRITE_REDIR` before each execution.
- **Verdict**: ACTIVE (with in-module PCRE2 native rewrite fallback on stock OLS).

## 0003-readapacheconf.patch
- **What it does**:
  - Wires `readApacheConf` into `plainconf.cpp` using `apacheconf_parser.c` and
    `ols_config_writer.c`.
  - Heap-allocates `ap_config_t` (~1.4 MB) via `calloc`/`free` (no stack overflow) and applies
    `portmap=` **after** `ap_parse_config()` (which zeroes `ap_config_t`).
- **Verdict**: TRANSITIONAL MAINTENANCE. Maintained for in-process `readApacheConf` parity;
  new deployments should prefer the standalone `litehttpd-confconv` CLI tool at install/reload time.

## 0004-autoindex-403.patch
- **Status**: **REMOVED (Deprecated)**.
- **Reason**: Directly `fopen()`'d `.htaccess` inside OLS `httpreq.cpp` without `AllowOverride`,
  directory inheritance, `<If>`/`<IfModule>`, symlink checks, or size limits.
- **Replacement**: `Options -Indexes` (including trailing-slash URIs, query strings, bare
  directory paths on disk, `<If>` blocks, `Options None`, and `AllowOverride Indexes`) is now
  enforced uniformly inside `litehttpd_htaccess` (`src/mod_htaccess.c`) on both stock and
  custom OLS.

## OLS version strategy
- Target release version: **OpenLiteSpeed 1.9.5** (verified zero-fuzz, zero-offset apply via
  `OLS_SOURCE_DIR=... bash tests/check_patches.sh`).
- The versioned `litehttpd_get_abi_info()` handshake validates magic, version, and per-feature
  `offsetof(lsi_api_t, ...)` bounds so minor OLS upgrades fail closed instead of reading past
  `lsi_api_t`.
