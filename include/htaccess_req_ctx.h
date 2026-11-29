/**
 * htaccess_req_ctx.h - Per-request HTTP session context (OLS LSI_DATA_HTTP)
 *
 * Replaces single-slot cross-hook thread-local variables (req_cache, esi_flag,
 * esi_req, esi_req_subrequest, hdr_shadow) with a dedicated per-session struct
 * attached to each HTTP request via OLS LSI_DATA_HTTP module data.
 *
 * Because OLS worker processes run an asynchronous single-threaded event loop
 * with many concurrent in-flight HTTP sessions, storing per-request state on
 * LSI_DATA_HTTP guarantees strict isolation across interleaved sessions and
 * automatic cleanup on HTTP_END or abnormal client disconnect.
 */
#ifndef HTACCESS_REQ_CTX_H
#define HTACCESS_REQ_CTX_H

#include "htaccess_directive.h"
#include "htaccess_esi.h"
#include "ls.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HTACCESS_HDR_SHADOW_SLOTS 16
#define HTACCESS_HDR_SHADOW_MAX_NAME 127
#define HTACCESS_HDR_SHADOW_MAX_VAL 4095

typedef struct {
    char *name;
    char *value;
    int name_len;
    int val_len;
} htaccess_hdr_shadow_entry_t;

typedef struct {
    htaccess_hdr_shadow_entry_t entries[HTACCESS_HDR_SHADOW_SLOTS];
    int count;
} htaccess_hdr_shadow_t;

typedef struct htaccess_req_ctx_s {
    htaccess_directive_t *directives; /* merged .htaccess directives (owned) */
    esi_ctx_t *esi_ctx;               /* heap ESI stream state (owned) */
    int esi_enabled;                  /* latched EsiEnable decision */
    int esi_initialized;              /* 1 once ESI gate evaluated for request */
    int esi_bypass;                   /* 1 = forward chunks unchanged */
    int esi_subrequest;               /* 1 = subrequest marker header present */
    htaccess_hdr_shadow_t hdr_shadow; /* per-request Header append/merge shadow */
    int indexes_state;                /* Options +/-Indexes per-request state */

    /* Persistent across internal rewrites (decremented once in HTTP_END or release) */
    char challenge_scope_key[72];
    int inflight_counted;

    /* Per-URI_MAP BotChallenge / trigger telemetry (reset on internal rewrite) */
    char challenge_ip_key[72];
    int challenge_fail_limit;
    int challenge_fail_window;
    int challenge_self_denied;
    int challenge_early_passed; /* 1 if EARLY gate passed via valid cookie/exempt */
    char challenge_debug_reason[64];

    /* Pending ALTCHA POST verification state (LSI_HKPT_RCVD_REQ_BODY, Phase 3) */
    int altcha_pending;
    int altcha_responded;
    int altcha_difficulty;
    long altcha_cookie_ttl;
    int altcha_max_number;
    int altcha_max_tries;
    int altcha_block_ttl;
    int altcha_fail_window;
    int altcha_escalate_fw;
    int altcha_deny_after_max;
    int altcha_invisible;
    int altcha_debug_header;
    int altcha_is_https;
    char altcha_host[128];
    char altcha_ip[64];
    char altcha_docroot_hash[20];
    char altcha_ip_key[72];
} htaccess_req_ctx_t;

/**
 * Idempotently decrement latched inflight concurrency counter for `ctx`
 * (called from HTTP_END and as disconnect safety net in htaccess_req_ctx_release).
 */
void htaccess_req_ctx_release_inflight(htaccess_req_ctx_t *ctx);

/**
 * Register the LSI_DATA_HTTP module-data slot and release callback with OLS.
 * Must be called once during mod_htaccess_init().
 */
int htaccess_req_ctx_init_module(const lsi_module_t *module);

/**
 * Release callback registered with OLS LSI_DATA_HTTP (lsi_datarelease_pf).
 * Frees directives, esi_ctx, hdr_shadow entries, and the context itself.
 */
int htaccess_req_ctx_release(void *data);

/**
 * Fetch the per-request context attached to `session`.
 * When `create_if_missing` is non-zero and no context is attached yet,
 * allocates a new zeroed context and binds it to LSI_DATA_HTTP.
 * Returns NULL if `session` is NULL, not found (when create==0), or on OOM /
 * registration failure.
 */
htaccess_req_ctx_t *htaccess_req_ctx_get(lsi_session_t *session, int create_if_missing);

/**
 * Reset per-request state at the start of a fresh URI_MAP pass (handles
 * internal rewrites / ErrorDocument redirects reusing the same HTTP session).
 */
void htaccess_req_ctx_reset_for_uri_map(htaccess_req_ctx_t *ctx);

/**
 * Replace `ctx->directives`, freeing any previously stored directive list.
 * Passing NULL clears the stored list without disturbing `esi_enabled`.
 */
void htaccess_req_ctx_set_directives(htaccess_req_ctx_t *ctx, htaccess_directive_t *dirs);

/**
 * Release and clear `ctx->esi_ctx` (used on EOF, RCVD safety net, or reset).
 */
void htaccess_req_ctx_reset_esi(htaccess_req_ctx_t *ctx);

/**
 * Free all entries in a per-request header shadow table and reset count to 0.
 */
void htaccess_hdr_shadow_reset(htaccess_hdr_shadow_t *shadow);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* HTACCESS_REQ_CTX_H */
