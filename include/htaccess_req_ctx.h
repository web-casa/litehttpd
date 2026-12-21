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
#include "htaccess_exec_aipolicy.h"
#include "htaccess_exec_verified_bot.h"
#include "ls.h"
#include <stdlib.h>
#include <sys/types.h>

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

#define HTACCESS_EARLY_CACHE_KEY_SLOTS 8
#define HTACCESS_BF_COUNTED_SLOTS 12
#define HTACCESS_IF_LATCH_INLINE 128
#define HTACCESS_EARLY_URI_INLINE 256
#define HTACCESS_EARLY_ROOT_INLINE 128
#define HTACCESS_EARLY_TDIR_INLINE 256

#ifndef LHT_INTERNAL
#if defined(__GNUC__) || defined(__clang__)
#define LHT_INTERNAL __attribute__((visibility("hidden")))
#else
#define LHT_INTERNAL
#endif
#endif

struct htaccess_dir_plan_s;

typedef struct {
    char name[32];
    char val[256];
} htaccess_early_cache_key_t;

typedef struct htaccess_env_snap_s {
    struct htaccess_env_snap_s *next;
    char *name;
    char *prev_val; /* NULL when variable did not exist before conditional SetEnvIf */
    int prev_len;
    signed char is_nogzip;
} htaccess_env_snap_t;

typedef struct htaccess_req_ctx_s {
    htaccess_directive_t *directives; /* merged .htaccess directives (owned) */
    esi_ctx_t *esi_ctx;               /* heap ESI stream state (owned) */
    int esi_enabled;                  /* latched EsiEnable decision */
    int esi_initialized;              /* 1 once ESI gate evaluated for request */
    int esi_bypass;                   /* 1 = forward chunks unchanged */
    int esi_failed;                   /* 1 = ESI stream errored; reject later chunks fail-closed */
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

    /* v2.11.0 per-URI_MAP AIPolicy evaluation & response-header latch */
    ai_policy_eval_t ai_eval;
    int ai_self_responded;
    int ai_headers_applied;
    int drop_resp_body; /* 1 = discard response body chunks (response-phase fail-closed) */

    /* v2.12.0 immutable per-URI_MAP VerifiedBot & BOT_SCORE evaluation */
    vb_eval_t vb_eval;
    int vb_response_lock;      /* 1 = VerifiedBot/AIPolicyVerify active in any URI_MAP pass */
    int cache_bridge_applied;  /* 1 = exec_cache_bridge already ran in RCVD_RESP_HEADER */
    int esi_cache_veto;        /* 1 = upstream/rewrite/directive esi=on forbids cache store */
    int rewrite_cache_veto;    /* 1 = rewrite/response cache opt-out forbids cache store */
    int upstream_cache_veto;   /* 1 = pre-Header upstream Cache-Control forbids store */
    int upstream_private_lock; /* 1 = upstream Cache-Control/X-LiteSpeed private requires private */
    int rcvd_cache_headers_applied; /* 1 = Cache-Control/X-LiteSpeed-* applied in RCVD_RESP_HEADER
                                     */
    int local_cache_hit;            /* 1 = OLS local mod_cache HIT on this request */
    int esi_resolved;               /* 1 = EsiEnable resolved across active container tree */
    int early_pass_pending;  /* 1 = on_uri_map_early populated cache state for next on_uri_map */
    int early_cache_checked; /* 1 = on_uri_map_early ran for this URI_MAP pass */
    int early_cache_key_count;
    htaccess_early_cache_key_t early_cache_keys[HTACCESS_EARLY_CACHE_KEY_SLOTS];
    unsigned char early_cache_key_consumed[HTACCESS_EARLY_CACHE_KEY_SLOTS];
    int early_vary_snap_valid;
    int early_vary_had_init;
    int early_vary_had_post;
    char early_vary_init[256];
    char early_vary_post[256];
    htaccess_env_snap_t *setenvif_snaps;
    signed char nogzip_state;     /* 0=untouched, 1=enabled, -1=explicitly cleared by .htaccess */
    signed char nogzip_committed; /* 1=nogzip_state committed in handler/response phase */
    uint8_t bf_counted_count;     /* Counted (doc_root, effective_ip) buckets in this URI_MAP */
    char bf_counted_keys[HTACCESS_BF_COUNTED_SLOTS][72];
    signed char vb_envs_exported; /* 1 = VerifiedBot env vars exported on this session */
    signed char ai_envs_exported; /* 1 = AIPolicy env vars exported on this session */
    uint8_t uri_map_ended_on_dir; /* 1 = URI_MAP finished on a directory URI (vhost indexFiles) */
    uint8_t ols_static_url_cache_pre_hit; /* 1 = OLS preUriMap() set modcache=0 before URI_MAP */
    char *uri_map_tdir; /* Directory path at end of URI_MAP when uri_map_ended_on_dir=1 */

    /* v3.0.0 immutable refcounted dir_plan_t ownership (NEVER freed via directives_free) */
    const struct htaccess_dir_plan_s *plan;
    const struct htaccess_dir_plan_s *early_plan;
    uint32_t uri_map_gen;
    uint32_t early_uri_map_gen;
    uint64_t early_policy_epoch;
    uint64_t early_ctx_hash;
    uint8_t early_handoff_valid;
    char early_uri_inline[HTACCESS_EARLY_URI_INLINE];
    char *early_uri_heap;
    int early_uri_len;
    char early_doc_root_inline[HTACCESS_EARLY_ROOT_INLINE];
    char *early_doc_root_heap;
    int early_doc_root_len;
    char early_tdir_inline[HTACCESS_EARLY_TDIR_INLINE];
    char *early_tdir_heap;
    int early_tdir_len;
    uint8_t early_tdir_has_stat;
    signed char early_is_dir_hint; /* 0=non-dir, 1=dir, -1=unknown */
    dev_t early_tdir_dev;
    ino_t early_tdir_ino;

    /* v3.0.0 per-request <If>/<ElseIf>/<Else> latch slots (128 inline + overflow heap) */
    signed char if_latched_inline[HTACCESS_IF_LATCH_INLINE];
    signed char *if_latched_heap;
    uint32_t if_latched_cap;
    uint32_t if_latched_count;
    const void *if_latched_plan;

    /* v3.4.0 Edge Auth (API Key + JWT) cross-hook state & cache isolation */
    uint8_t edge_auth_cache_lock; /* 1 = force private, no-store + LSCache no-cache + Vary */
    uint8_t edge_auth_pass_counted;
    uint8_t edge_auth_rate_counted;
    uint8_t edge_auth_has_jwt;
    char edge_auth_rate_key[72];
    char edge_auth_vary_hdr[65]; /* custom EdgeApiKeyHeader (if non-default) */
    char edge_auth_jwt_hdr[576]; /* deduplicated comma-separated EdgeJwtVerify headers */

    /* Verified loopback ESI subrequest parent client IP (latched early in URI_MAP) */
    uint8_t has_esi_parent_ip;
    char esi_parent_ip[64];
} htaccess_req_ctx_t;

void htaccess_req_ctx_set_uri_map_tdir(htaccess_req_ctx_t *ctx, char *tdir);

static inline void htaccess_env_snap_free_list(htaccess_env_snap_t **head)
{
    if (!head)
        return;
    htaccess_env_snap_t *cur = *head;
    while (cur) {
        htaccess_env_snap_t *next = cur->next;
        free(cur->name);
        free(cur->prev_val);
        free(cur);
        cur = next;
    }
    *head = NULL;
}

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
 * Reset per-request early cache state at the start of on_uri_map_early().
 */
void htaccess_req_ctx_reset_for_early_uri_map(htaccess_req_ctx_t *ctx);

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
 * v3.0.0 refcounted plan ownership, Early->Main handoff snapshot, and
 * per-request <If> latch helpers (all LHT_INTERNAL to keep .so exports frozen).
 */
LHT_INTERNAL void htaccess_req_ctx_set_plan(htaccess_req_ctx_t *ctx,
                                            const struct htaccess_dir_plan_s *plan);
LHT_INTERNAL void htaccess_req_ctx_set_plan_adopt(htaccess_req_ctx_t *ctx,
                                                  const struct htaccess_dir_plan_s *plan);
LHT_INTERNAL void htaccess_req_ctx_clear_early_handoff(htaccess_req_ctx_t *ctx);
LHT_INTERNAL int htaccess_req_ctx_store_early_handoff(htaccess_req_ctx_t *ctx,
                                                      const struct htaccess_dir_plan_s *plan,
                                                      const char *raw_uri, int raw_uri_len,
                                                      const char *doc_root, int doc_root_len,
                                                      const char *resolved_tdir, int tdir_len,
                                                      uint64_t ctx_hash, uint64_t policy_epoch);
LHT_INTERNAL int htaccess_req_ctx_store_early_handoff_ex(
    htaccess_req_ctx_t *ctx, const struct htaccess_dir_plan_s *plan, const char *raw_uri,
    int raw_uri_len, const char *doc_root, int doc_root_len, const char *resolved_tdir,
    int tdir_len, uint64_t ctx_hash, uint64_t policy_epoch, const struct stat *opt_tdir_st,
    int has_opt_tdir_st, int is_dir_hint);
LHT_INTERNAL const struct htaccess_dir_plan_s *
htaccess_req_ctx_take_early_plan_if_match(htaccess_req_ctx_t *ctx, const char *raw_uri,
                                          int raw_uri_len, const char *doc_root, int doc_root_len,
                                          uint64_t ctx_hash, uint64_t policy_epoch, char *out_tdir,
                                          size_t out_tdir_cap, int *out_tdir_len);
LHT_INTERNAL const struct htaccess_dir_plan_s *htaccess_req_ctx_take_early_plan_if_match_ex(
    htaccess_req_ctx_t *ctx, const char *raw_uri, int raw_uri_len, const char *doc_root,
    int doc_root_len, uint64_t ctx_hash, uint64_t policy_epoch, char *out_tdir, size_t out_tdir_cap,
    int *out_tdir_len, int *out_is_dir_hint);
LHT_INTERNAL int htaccess_req_ctx_if_latch_reset(htaccess_req_ctx_t *ctx,
                                                 const struct htaccess_dir_plan_s *plan);
LHT_INTERNAL signed char htaccess_req_ctx_if_latch_get(const htaccess_req_ctx_t *ctx,
                                                       const htaccess_directive_t *d);
LHT_INTERNAL int htaccess_req_ctx_if_latch_set(htaccess_req_ctx_t *ctx,
                                               const htaccess_directive_t *d, signed char val);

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
