# Spec: ABI Version Handshake for Custom OLS Patches

## Problem
The hand-maintained `lsi_api_t` stub in `include/ls.h` appends private fields
(`set_php_config_value`, `set_php_config_flag`, `get_php_config`,
`set_req_header`, `parse_rewrite_rules`, `exec_rewrite_rules`,
`free_rewrite_rules`) after the stock OLS public fields. On stock OLS, the
actual `lsi_api_t` struct is shorter — reading past the stock allocation is
undefined behavior.

## Solution
Patched OLS binaries export a versioned C function symbol:

```c
#define LITEHTTPD_ABI_MAGIC     0x4C485444u /* "LHTD" */
#define LITEHTTPD_ABI_VERSION_1 1u

#define LITEHTTPD_FEAT_PHP_CONFIG   (1u << 0)
#define LITEHTTPD_FEAT_REWRITE      (1u << 1)
#define LITEHTTPD_FEAT_REQ_HEADER   (1u << 2)

typedef struct litehttpd_abi_info_s {
    uint32_t magic;           /* LITEHTTPD_ABI_MAGIC ("LHTD") */
    uint32_t version;         /* LITEHTTPD_ABI_VERSION_1 (1) */
    uint32_t api_struct_size; /* sizeof(lsi_api_t) in the patched OLS build */
    uint32_t feature_bitmap;  /* bitmask of LITEHTTPD_FEAT_* */
} litehttpd_abi_info_t;

extern const litehttpd_abi_info_t *litehttpd_get_abi_info(void);
```

Exporting a **function** (`litehttpd_get_abi_info`) rather than a global data
object eliminates PIC/copy-relocation and double-pointer dereference bugs across
shared-object boundaries.

### Safety Rules
1. The module resolves `litehttpd_get_abi_info` via `dlsym(RTLD_DEFAULT, ...)`
   and validates:
   - `info != NULL`
   - `info->magic == LITEHTTPD_ABI_MAGIC`
   - `info->version >= LITEHTTPD_ABI_VERSION_1`
   - `info->api_struct_size >= offsetof(lsi_api_t, set_php_config_value)`
2. Before reading any feature's extension function pointers in `g_api`, the
   module verifies **both**:
   - The corresponding `LITEHTTPD_FEAT_*` bit is set in `info->feature_bitmap`.
   - `info->api_struct_size` covers the end of that feature's fields
     (`offsetof(lsi_api_t, last_field) + sizeof(g_api->last_field)`).
   This supports partial patching (e.g., Patch 0001 without Patch 0002) while
   remaining fail-closed against truncated or mismatched structs.
3. **Deprecated legacy fallback**: Only when `litehttpd_get_abi_info` is absent,
   the module probes `int litehttpd_lsiapi_extensions_v1(void)` for backward
   compatibility with pre-Phase-4 patched OLS binaries, logs a one-time
   `LSI_LOG_WARN`, and enables `LITEHTTPD_FEAT_PHP_CONFIG | LITEHTTPD_FEAT_REWRITE`
   (excluding `LITEHTTPD_FEAT_REQ_HEADER`, which was `nullptr` in legacy builds).
   If `litehttpd_get_abi_info` IS present but fails validation, the module fails
   closed immediately without falling back.
4. On stock OLS (neither symbol found), no appended field of `g_api` is ever read.

## Patch Requirements
- **Patch 0001 (`0001-lsiapi-phpconfig.patch`)**: Exports
  `litehttpd_get_abi_info()` (and legacy `litehttpd_lsiapi_extensions_v1()`),
  populates `api_struct_size = sizeof(lsi_api_t)`, and sets
  `LITEHTTPD_FEAT_PHP_CONFIG | LITEHTTPD_FEAT_REQ_HEADER`.
- **Patch 0002 (`0002-lsiapi-rewrite.patch`)**: Updates
  `api_struct_size = sizeof(lsi_api_t)` and ORs `LITEHTTPD_FEAT_REWRITE` into
  `feature_bitmap`.
