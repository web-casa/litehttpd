#ifndef HTACCESS_EXEC_CACHE_H
#define HTACCESS_EXEC_CACHE_H

#include "htaccess_directive.h"
#include "ls.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Lookup scope bitmask for CacheLookup [public|private] on|off */
#define HTACCESS_CACHE_SCOPE_PUBLIC 0x1
#define HTACCESS_CACHE_SCOPE_PRIVATE 0x2
#define HTACCESS_CACHE_SCOPE_ALL (HTACCESS_CACHE_SCOPE_PUBLIC | HTACCESS_CACHE_SCOPE_PRIVATE)

/* Incremental state while evaluating cache directives across containers */
typedef struct {
    int base_enabled;                     /* -1=unset, 0=off, 1=public, 2=private */
    int base_esi;                         /* 1=CacheEnable ...,esi=on */
    int esi_enable_on;                    /* 1=EsiEnable On */
    int esi_require_resp_hdr;             /* 1=EsiRequireResponseHeader On */
    const char *esi_include_allow_prefix; /* EsiIncludeAllowPrefix (borrowed from AST) */
    int lookup_off_mask;                  /* HTACCESS_CACHE_SCOPE_* bits */
    int max_expire;
    int default_expire;
} cache_bridge_state_t;

/* Cache bridge configuration from .htaccess */
typedef struct {
    int enabled;        /* 0=off, 1=public, 2=private */
    int max_expire;     /* seconds, 0=use default */
    int default_expire; /* seconds, default 3600 */
    int ignore_no_last_mod;
    int store_private;
    int store_no_store;
    int esi; /* 1=append ",esi=on" (fragment-aware caching) */
} cache_bridge_config_t;

void cache_bridge_state_init(cache_bridge_state_t *st);
void cache_bridge_state_step(cache_bridge_state_t *st, const htaccess_directive_t *dir);
void cache_bridge_state_resolve(const cache_bridge_state_t *st, cache_bridge_config_t *cfg);
int cache_bridge_state_should_disable_lookup(const cache_bridge_state_t *st);
int cache_bridge_state_has_esi(const cache_bridge_state_t *st);
int cache_bridge_exec_state(lsi_session_t *session, const cache_bridge_state_t *st);
int cache_bridge_is_modcache_x_header_name(const char *name);
int cache_bridge_is_cache_header_name(const char *name);
int cache_bridge_should_skip_send_header(int rcvd_cache_headers_applied, int is_local_cache_hit,
                                         const char *name);
int htaccess_is_cache_lookup_method(lsi_session_t *session);
int cache_bridge_apply_veto_env(lsi_session_t *session, int allow_disable_modcache);
int cache_bridge_env_is_cache_control(const char *name);
int cache_bridge_env_is_cache_key(const char *name);
int cache_bridge_value_is_optout(const char *value, size_t len);
int cache_bridge_value_has_zero_ttl(const char *value, size_t len);
int cache_bridge_value_has_token(const char *value, size_t len, const char *token);
int cache_bridge_value_has_bare_token(const char *value, size_t len, const char *token);
int cache_bridge_value_has_malformed_quote(const char *value, size_t len);
int cache_bridge_value_has_unexpanded_var(const char *value, size_t len);

/* Parse CacheEnable/CacheDisable value */
int cache_bridge_parse_enable(const char *value);

/* Parse CacheLookup/CacheEngine value: 1=on, 0=off, -1=invalid */
int cache_bridge_parse_lookup(const char *value);

/* Evaluate merged directives (last-wins) to determine if OLS mod_cache lookup
 * must be disabled for this request via request env `modcache=0`. */
int cache_bridge_should_disable_lookup(const htaccess_directive_t *directives);

/* Detect comma-delimited `esi=on` / `esi="on"` modifier in X-LiteSpeed-Cache-Control */
int cache_bridge_value_has_esi_on(const char *value, size_t len);

/* Execute cache directives: set X-LiteSpeed-Cache-Control header.
 * Called from on_rcvd_resp_header (before OLS mod_cache::createEntry)
 * and as fallback in on_send_resp_header. */
int exec_cache_bridge(lsi_session_t *session, const htaccess_directive_t *directives);

/* Build the X-LiteSpeed-Cache-Control header value from config */
void cache_bridge_build_header(const cache_bridge_config_t *cfg, char *buf, size_t buf_size);

/* Bounded snapshot of response Cache-Control so early storage-policy evaluation
 * never leaks per-request Header edits into mod_cache entries. */
typedef struct {
    int has_val;
    int failed;
    int len;
    char small[1024];
    char *heap;
} htaccess_cc_snapshot_t;

int htaccess_cc_snapshot_capture(lsi_session_t *session, htaccess_cc_snapshot_t *snap);
int htaccess_cc_snapshot_restore_and_free(lsi_session_t *session, htaccess_cc_snapshot_t *snap,
                                          int do_restore);

#ifdef __cplusplus
}
#endif
#endif
