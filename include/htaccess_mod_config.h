/**
 * htaccess_mod_config.h - OLS native module litehttpd_htaccess global config
 *
 * Parses `module litehttpd_htaccess { param ... }` blocks passed by OLS
 * through `lsi_confparser_t` into bounded server-wide defaults:
 *   - HTAccessStatCacheTTL / HTACCESS_STAT_CACHE_TTL_MS (0..5000 ms)
 *   - PolicySignMode / LITEHTTPD_POLICY_SIGNING (off|verify|warn|enforce|enforce-root)
 *   - Server-level default 5D defense directives synthesized into canonical
 *     `.htaccess` syntax and parsed with `htaccess_parse()`.
 *
 * Precedence:
 *   - Env vars (`HTACCESS_STAT_CACHE_TTL_MS`, `LITEHTTPD_POLICY_SIGNING`)
 *     override module params, which override compiled defaults.
 *   - Per-directory `.htaccess` directives override server-level default
 *     directives via standard parent->child `merge_directives()`.
 */
#ifndef HTACCESS_MOD_CONFIG_H
#define HTACCESS_MOD_CONFIG_H

#include "htaccess_directive.h"
#include "htaccess_policy_integrity.h"
#include "ls.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef LHT_INTERNAL
#if defined(__GNUC__) || defined(__clang__)
#define LHT_INTERNAL __attribute__((visibility("hidden")))
#else
#define LHT_INTERNAL
#endif
#endif

#define LHT_MOD_CFG_MAX_PARAM_BYTES 65536u
#define LHT_MOD_CFG_MAX_VALUE_LEN 512u
#define LHT_MOD_CFG_MAX_DEFAULT_LINES 8192u

typedef struct lht_mod_config_s {
    bool has_stat_cache_ttl_ms;
    int stat_cache_ttl_ms;
    bool has_policy_sign_mode;
    int policy_sign_mode; /* policy_signing_mode_t: 0=off, 1=verify, 2=enforce-root, -1=invalid */
    char default_lines[LHT_MOD_CFG_MAX_DEFAULT_LINES];
    size_t default_lines_len;
    htaccess_directive_t *default_directives;
} lht_mod_config_t;

/**
 * Writable OLS 1.9.6 module config key table (terminated by `{NULL, 0, 0}`).
 * Every shorter key MUST precede any longer key sharing its prefix because
 * OLS `ModuleConfig::getKeyIndex` compares with `strncasecmp(keys[i], key, key_len)`.
 */
LHT_INTERNAL extern lsi_config_key_t lht_mod_config_keys[];

/**
 * OLS 1.9.6 `lsi_confparser_t::parse_config` callback.
 * Validates each `module_param_info_t` entry against `lht_mod_config_keys[]`
 * (bounds, embedded NUL, max value length, strict syntax/range checks) and
 * compiles defaults atomically. When `(level & LSI_CFG_SERVER) != 0`, publishes
 * the new server-global snapshot and bumps `lht_mod_config_generation()`.
 * On any error, logs `LSI_LOG_ERROR`, preserves the existing known-good global
 * snapshot, and returns NULL (fail-closed).
 */
LHT_INTERNAL void *lht_mod_parse_config(module_param_info_t *params, int param_count,
                                        void *initial_config, int level, const char *name);

/**
 * OLS `lsi_confparser_t::free_config` callback.
 * Releases `config` and clears the active server-global snapshot if it
 * originated from `config`.
 */
LHT_INTERNAL void lht_mod_free_config(void *config);

/**
 * Thread-safe value getter for server-level `HTAccessStatCacheTTL` (ms).
 * Sets `*has_out = 1` and `*ttl_out` when configured; otherwise `*has_out = 0`.
 */
LHT_INTERNAL void lht_mod_config_get_stat_cache_ttl_ms(int *has_out, int *ttl_out);

/**
 * Thread-safe value getter for server-level `PolicySignMode`.
 * Sets `*has_out = 1` and `*mode_out` when configured; otherwise `*has_out = 0`.
 */
LHT_INTERNAL void lht_mod_config_get_policy_sign_mode(int *has_out,
                                                      policy_signing_mode_t *mode_out);

/** Monotonic generation counter incremented whenever global config changes. */
LHT_INTERNAL uint64_t lht_mod_config_generation(void);

/** Fast thread-safe check (0/1) whether server-level default directives are configured. */
LHT_INTERNAL int lht_mod_config_has_default_directives(void);

/**
 * Thread-safe deep-copy of the active server-level default directive list so
 * each `dir_plan_t` or dirwalk owns independent AST nodes.
 * If `had_defaults_out` is non-NULL, sets it to 1 when defaults were configured
 * (allowing callers to detect clone OOM when return value is NULL).
 */
LHT_INTERNAL htaccess_directive_t *
lht_mod_config_clone_default_directives_ex(int *had_defaults_out);

/** Convenience wrapper around `lht_mod_config_clone_default_directives_ex(NULL)`. */
LHT_INTERNAL htaccess_directive_t *lht_mod_config_clone_default_directives(void);

/** Reset and free the active global module config snapshot (cleanup / tests). */
LHT_INTERNAL void lht_mod_config_reset_for_test(void);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* HTACCESS_MOD_CONFIG_H */
