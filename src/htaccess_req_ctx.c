/**
 * htaccess_req_ctx.c - Per-request HTTP session context (OLS LSI_DATA_HTTP)
 */
#include "htaccess_req_ctx.h"
#include "htaccess_client_ip.h"
#include "htaccess_dir_plan.h"
#include "htaccess_shm.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static const lsi_module_t *g_req_ctx_module = NULL;
static int g_req_ctx_registered = 0;

#ifdef HTACCESS_UNIT_TEST
/* Fallback descriptor for standalone unit tests (e.g. test_exec_header,
 * test_esi_stream_hook) that exercise executors without calling MNAME.init_pf. */
static const lsi_module_t g_test_fallback_module = {0};
#endif

void htaccess_hdr_shadow_reset(htaccess_hdr_shadow_t *shadow)
{
    if (!shadow)
        return;
    for (int i = 0; i < shadow->count && i < HTACCESS_HDR_SHADOW_SLOTS; i++) {
        free(shadow->entries[i].name);
        free(shadow->entries[i].value);
        shadow->entries[i].name = NULL;
        shadow->entries[i].value = NULL;
        shadow->entries[i].name_len = 0;
        shadow->entries[i].val_len = 0;
    }
    shadow->count = 0;
}

void htaccess_req_ctx_reset_esi(htaccess_req_ctx_t *ctx)
{
    if (!ctx)
        return;
    if (ctx->esi_ctx) {
        esi_ctx_free(ctx->esi_ctx);
        free(ctx->esi_ctx);
        ctx->esi_ctx = NULL;
    }
    ctx->esi_initialized = 0;
    ctx->esi_bypass = 0;
    ctx->esi_subrequest = 0;
}

static void if_latch_clear_fields(htaccess_req_ctx_t *ctx)
{
    if (!ctx)
        return;
    if (ctx->if_latched_count > 0) {
        if (ctx->if_latched_count <= HTACCESS_IF_LATCH_INLINE) {
            memset(ctx->if_latched_inline, 0, ctx->if_latched_count);
        } else if (ctx->if_latched_heap && ctx->if_latched_cap >= ctx->if_latched_count) {
            memset(ctx->if_latched_heap, 0, ctx->if_latched_count);
        }
    }
    ctx->if_latched_count = 0;
    if (ctx->if_latched_plan) {
        const htaccess_dir_plan_t *prev = (const htaccess_dir_plan_t *)ctx->if_latched_plan;
        ctx->if_latched_plan = NULL;
        htaccess_dir_plan_release(prev);
    }
}

static int copy_snap_str(char *inline_buf, size_t inline_cap, char **heap_ptr, int *len_out,
                         const char *src, int src_len)
{
    free(*heap_ptr);
    *heap_ptr = NULL;
    *len_out = 0;
    if (!src || src_len < 0)
        return -1;
    if ((size_t)src_len + 1u <= inline_cap) {
        if (src_len > 0)
            memcpy(inline_buf, src, (size_t)src_len);
        inline_buf[src_len] = '\0';
        *len_out = src_len;
        return 0;
    }
    char *copy = (char *)malloc((size_t)src_len + 1u);
    if (!copy)
        return -1;
    memcpy(copy, src, (size_t)src_len);
    copy[src_len] = '\0';
    *heap_ptr = copy;
    *len_out = src_len;
    return 0;
}

static const char *snap_str_ptr(const char *inline_buf, const char *heap_ptr)
{
    return heap_ptr ? heap_ptr : inline_buf;
}

LHT_INTERNAL void htaccess_req_ctx_clear_early_handoff(htaccess_req_ctx_t *ctx)
{
    if (!ctx)
        return;
    if (ctx->early_plan) {
        htaccess_dir_plan_release(ctx->early_plan);
        ctx->early_plan = NULL;
    }
    ctx->early_handoff_valid = 0;
    ctx->early_uri_map_gen = 0;
    ctx->early_policy_epoch = 0;
    ctx->early_ctx_hash = 0;
    free(ctx->early_uri_heap);
    ctx->early_uri_heap = NULL;
    ctx->early_uri_inline[0] = '\0';
    ctx->early_uri_len = 0;
    free(ctx->early_doc_root_heap);
    ctx->early_doc_root_heap = NULL;
    ctx->early_doc_root_inline[0] = '\0';
    ctx->early_doc_root_len = 0;
    free(ctx->early_tdir_heap);
    ctx->early_tdir_heap = NULL;
    ctx->early_tdir_inline[0] = '\0';
    ctx->early_tdir_len = 0;
    ctx->early_tdir_has_stat = 0;
    ctx->early_is_dir_hint = -1;
    ctx->early_tdir_dev = 0;
    ctx->early_tdir_ino = 0;
}

LHT_INTERNAL int htaccess_req_ctx_store_early_handoff_ex(
    htaccess_req_ctx_t *ctx, const struct htaccess_dir_plan_s *plan, const char *raw_uri,
    int raw_uri_len, const char *doc_root, int doc_root_len, const char *resolved_tdir,
    int tdir_len, uint64_t ctx_hash, uint64_t policy_epoch, const struct stat *opt_tdir_st,
    int has_opt_tdir_st, int is_dir_hint)
{
    if (!ctx || !plan || !raw_uri || raw_uri_len < 0 || !doc_root || doc_root_len < 0 ||
        !resolved_tdir || tdir_len < 0) {
        return -1;
    }
    htaccess_req_ctx_clear_early_handoff(ctx);
    if (copy_snap_str(ctx->early_uri_inline, sizeof(ctx->early_uri_inline), &ctx->early_uri_heap,
                      &ctx->early_uri_len, raw_uri, raw_uri_len) != 0 ||
        copy_snap_str(ctx->early_doc_root_inline, sizeof(ctx->early_doc_root_inline),
                      &ctx->early_doc_root_heap, &ctx->early_doc_root_len, doc_root,
                      doc_root_len) != 0 ||
        copy_snap_str(ctx->early_tdir_inline, sizeof(ctx->early_tdir_inline), &ctx->early_tdir_heap,
                      &ctx->early_tdir_len, resolved_tdir, tdir_len) != 0) {
        htaccess_req_ctx_clear_early_handoff(ctx);
        return -1;
    }
    if (opt_tdir_st && has_opt_tdir_st) {
        if (!S_ISDIR(opt_tdir_st->st_mode)) {
            htaccess_req_ctx_clear_early_handoff(ctx);
            return -1;
        }
        ctx->early_tdir_has_stat = 1;
        ctx->early_tdir_dev = opt_tdir_st->st_dev;
        ctx->early_tdir_ino = opt_tdir_st->st_ino;
    } else {
        struct stat tdir_st;
        if (lstat(snap_str_ptr(ctx->early_tdir_inline, ctx->early_tdir_heap), &tdir_st) == 0) {
            if (!S_ISDIR(tdir_st.st_mode)) {
                htaccess_req_ctx_clear_early_handoff(ctx);
                return -1;
            }
            ctx->early_tdir_has_stat = 1;
            ctx->early_tdir_dev = tdir_st.st_dev;
            ctx->early_tdir_ino = tdir_st.st_ino;
        } else if (errno == ENOENT) {
            ctx->early_tdir_has_stat = 0;
            ctx->early_tdir_dev = 0;
            ctx->early_tdir_ino = 0;
        } else {
            htaccess_req_ctx_clear_early_handoff(ctx);
            return -1;
        }
    }
    ctx->early_is_dir_hint = (is_dir_hint == 0 || is_dir_hint == 1) ? (signed char)is_dir_hint : -1;
    htaccess_dir_plan_retain(plan);
    ctx->early_plan = plan;
    ctx->early_uri_map_gen = ctx->uri_map_gen;
    ctx->early_ctx_hash = ctx_hash;
    ctx->early_policy_epoch = policy_epoch;
    ctx->early_handoff_valid = 1;
    return 0;
}

LHT_INTERNAL int htaccess_req_ctx_store_early_handoff(htaccess_req_ctx_t *ctx,
                                                      const struct htaccess_dir_plan_s *plan,
                                                      const char *raw_uri, int raw_uri_len,
                                                      const char *doc_root, int doc_root_len,
                                                      const char *resolved_tdir, int tdir_len,
                                                      uint64_t ctx_hash, uint64_t policy_epoch)
{
    return htaccess_req_ctx_store_early_handoff_ex(ctx, plan, raw_uri, raw_uri_len, doc_root,
                                                   doc_root_len, resolved_tdir, tdir_len, ctx_hash,
                                                   policy_epoch, NULL, 0, -1);
}

LHT_INTERNAL const struct htaccess_dir_plan_s *htaccess_req_ctx_take_early_plan_if_match_ex(
    htaccess_req_ctx_t *ctx, const char *raw_uri, int raw_uri_len, const char *doc_root,
    int doc_root_len, uint64_t ctx_hash, uint64_t policy_epoch, char *out_tdir, size_t out_tdir_cap,
    int *out_tdir_len, int *out_is_dir_hint)
{
    if (out_tdir_len)
        *out_tdir_len = 0;
    if (out_is_dir_hint)
        *out_is_dir_hint = -1;
    if (!ctx || !ctx->early_handoff_valid || !ctx->early_plan)
        return NULL;
    if (ctx->early_uri_map_gen != ctx->uri_map_gen || ctx->early_policy_epoch != policy_epoch ||
        ctx->early_ctx_hash != ctx_hash) {
        return NULL;
    }
    if (!raw_uri || raw_uri_len != ctx->early_uri_len ||
        (raw_uri_len > 0 &&
         memcmp(raw_uri, snap_str_ptr(ctx->early_uri_inline, ctx->early_uri_heap),
                (size_t)raw_uri_len) != 0)) {
        return NULL;
    }
    if (!doc_root || doc_root_len != ctx->early_doc_root_len ||
        (doc_root_len > 0 &&
         memcmp(doc_root, snap_str_ptr(ctx->early_doc_root_inline, ctx->early_doc_root_heap),
                (size_t)doc_root_len) != 0)) {
        return NULL;
    }
    const char *snap_tdir = snap_str_ptr(ctx->early_tdir_inline, ctx->early_tdir_heap);
    struct stat tdir_st;
    if (ctx->early_tdir_has_stat) {
        if (lstat(snap_tdir, &tdir_st) != 0 || !S_ISDIR(tdir_st.st_mode) ||
            tdir_st.st_dev != ctx->early_tdir_dev || tdir_st.st_ino != ctx->early_tdir_ino) {
            return NULL;
        }
    } else {
        if (lstat(snap_tdir, &tdir_st) == 0 || errno != ENOENT)
            return NULL;
    }
    if (out_tdir) {
        if ((size_t)ctx->early_tdir_len + 1u > out_tdir_cap)
            return NULL;
        memcpy(out_tdir, snap_tdir, (size_t)ctx->early_tdir_len + 1u);
    }
    if (out_tdir_len)
        *out_tdir_len = ctx->early_tdir_len;
    if (out_is_dir_hint)
        *out_is_dir_hint = (int)ctx->early_is_dir_hint;

    const struct htaccess_dir_plan_s *taken = ctx->early_plan;
    ctx->early_plan = NULL;
    htaccess_req_ctx_clear_early_handoff(ctx);
    return taken;
}

LHT_INTERNAL const struct htaccess_dir_plan_s *
htaccess_req_ctx_take_early_plan_if_match(htaccess_req_ctx_t *ctx, const char *raw_uri,
                                          int raw_uri_len, const char *doc_root, int doc_root_len,
                                          uint64_t ctx_hash, uint64_t policy_epoch, char *out_tdir,
                                          size_t out_tdir_cap, int *out_tdir_len)
{
    return htaccess_req_ctx_take_early_plan_if_match_ex(ctx, raw_uri, raw_uri_len, doc_root,
                                                        doc_root_len, ctx_hash, policy_epoch,
                                                        out_tdir, out_tdir_cap, out_tdir_len, NULL);
}

LHT_INTERNAL void htaccess_req_ctx_set_plan(htaccess_req_ctx_t *ctx,
                                            const struct htaccess_dir_plan_s *plan)
{
    if (!ctx)
        return;
    if (ctx->directives) {
        htaccess_directives_free(ctx->directives);
        ctx->directives = NULL;
    }
    if (plan)
        htaccess_dir_plan_retain(plan);
    if (ctx->plan)
        htaccess_dir_plan_release(ctx->plan);
    ctx->plan = plan;
    if (ctx->if_latched_plan != plan)
        if_latch_clear_fields(ctx);
}

LHT_INTERNAL void htaccess_req_ctx_set_plan_adopt(htaccess_req_ctx_t *ctx,
                                                  const struct htaccess_dir_plan_s *plan)
{
    if (!ctx) {
        htaccess_dir_plan_release(plan);
        return;
    }
    if (ctx->directives) {
        htaccess_directives_free(ctx->directives);
        ctx->directives = NULL;
    }
    if (ctx->plan && ctx->plan != plan)
        htaccess_dir_plan_release(ctx->plan);
    else if (ctx->plan == plan && plan)
        htaccess_dir_plan_release(plan); /* Balance caller's duplicate ref */
    ctx->plan = plan;
    if (ctx->if_latched_plan != plan)
        if_latch_clear_fields(ctx);
}

LHT_INTERNAL int htaccess_req_ctx_if_latch_reset(htaccess_req_ctx_t *ctx,
                                                 const struct htaccess_dir_plan_s *plan)
{
    if (!ctx)
        return plan ? -1 : 0;
    if (!plan) {
        if_latch_clear_fields(ctx);
        return 0;
    }
    uint32_t need = plan->if_node_count;
    if (need >= (uint32_t)UINT16_MAX) {
        if_latch_clear_fields(ctx);
        return -1;
    }
    if (need <= HTACCESS_IF_LATCH_INLINE) {
        if (need > 0)
            memset(ctx->if_latched_inline, 0, need);
        ctx->if_latched_count = need;
        const htaccess_dir_plan_t *prev = (const htaccess_dir_plan_t *)ctx->if_latched_plan;
        htaccess_dir_plan_retain(plan);
        ctx->if_latched_plan = plan;
        htaccess_dir_plan_release(prev);
        return 0;
    }
    if (ctx->if_latched_cap < need) {
        signed char *grown = (signed char *)malloc(need);
        if (!grown) {
            if_latch_clear_fields(ctx);
            return -1; /* Fail closed on OOM */
        }
        free(ctx->if_latched_heap);
        ctx->if_latched_heap = grown;
        ctx->if_latched_cap = need;
    }
    memset(ctx->if_latched_heap, 0, need);
    ctx->if_latched_count = need;
    const htaccess_dir_plan_t *prev = (const htaccess_dir_plan_t *)ctx->if_latched_plan;
    htaccess_dir_plan_retain(plan);
    ctx->if_latched_plan = plan;
    htaccess_dir_plan_release(prev);
    return 0;
}

LHT_INTERNAL signed char htaccess_req_ctx_if_latch_get(const htaccess_req_ctx_t *ctx,
                                                       const htaccess_directive_t *d)
{
    if (!ctx || !d)
        return -2;
    if (!ctx->if_latched_plan) {
        if (ctx->plan || htaccess_active_plan_current())
            return -2; /* Never fall back to frozen AST req_latched */
        return d->data.if_block.req_latched;
    }
    uint32_t idx = (uint32_t)d->data.if_block.latch_idx;
    if (idx >= ctx->if_latched_count)
        return -2;
    if (ctx->if_latched_count <= HTACCESS_IF_LATCH_INLINE)
        return ctx->if_latched_inline[idx];
    if (!ctx->if_latched_heap || idx >= ctx->if_latched_cap)
        return -2;
    return ctx->if_latched_heap[idx];
}

LHT_INTERNAL int htaccess_req_ctx_if_latch_set(htaccess_req_ctx_t *ctx,
                                               const htaccess_directive_t *d, signed char val)
{
    if (!ctx || !d)
        return -1;
    if (!ctx->if_latched_plan) {
        if (ctx->plan || htaccess_active_plan_current())
            return -1; /* Never write back to frozen AST req_latched */
        htaccess_directive_t *mut = (htaccess_directive_t *)d;
        mut->data.if_block.req_latched = val;
        return 0;
    }
    uint32_t idx = (uint32_t)d->data.if_block.latch_idx;
    if (idx >= ctx->if_latched_count)
        return -1;
    if (ctx->if_latched_count <= HTACCESS_IF_LATCH_INLINE) {
        ctx->if_latched_inline[idx] = val;
        return 0;
    }
    if (!ctx->if_latched_heap || idx >= ctx->if_latched_cap)
        return -1;
    ctx->if_latched_heap[idx] = val;
    return 0;
}

void htaccess_req_ctx_set_directives(htaccess_req_ctx_t *ctx, htaccess_directive_t *dirs)
{
    if (!ctx)
        return;
    if (ctx->plan) {
        htaccess_dir_plan_release(ctx->plan);
        ctx->plan = NULL;
    }
    if (ctx->directives && ctx->directives != dirs)
        htaccess_directives_free(ctx->directives);
    ctx->directives = dirs;
    if_latch_clear_fields(ctx);
}

void htaccess_req_ctx_set_uri_map_tdir(htaccess_req_ctx_t *ctx, char *tdir)
{
    if (!ctx) {
        free(tdir);
        return;
    }
    if (ctx->uri_map_tdir && ctx->uri_map_tdir != tdir)
        free(ctx->uri_map_tdir);
    ctx->uri_map_tdir = tdir;
}

void htaccess_req_ctx_release_inflight(htaccess_req_ctx_t *ctx)
{
    if (!ctx || !ctx->inflight_counted)
        return;
    if (ctx->challenge_scope_key[0])
        (void)shm_atomic_inflight_add(ctx->challenge_scope_key, -1, NULL);
    ctx->inflight_counted = 0;
    ctx->challenge_scope_key[0] = '\0';
}

void htaccess_req_ctx_reset_for_early_uri_map(htaccess_req_ctx_t *ctx)
{
    if (!ctx)
        return;
    htaccess_req_ctx_clear_early_handoff(ctx);
    ctx->uri_map_gen++;
    ctx->esi_cache_veto = 0;
    ctx->rewrite_cache_veto = 0;
    ctx->upstream_cache_veto = 0;
    ctx->esi_resolved = 0;
    ctx->early_pass_pending = 1;
    ctx->early_cache_checked = 1;
    ctx->ols_static_url_cache_pre_hit = 0;
    if (ctx->early_cache_key_count > 0) {
        memset(ctx->early_cache_keys, 0,
               (size_t)ctx->early_cache_key_count * sizeof(ctx->early_cache_keys[0]));
        memset(ctx->early_cache_key_consumed, 0, (size_t)ctx->early_cache_key_count);
        ctx->early_cache_key_count = 0;
    }
    ctx->early_vary_snap_valid = 0;
    ctx->early_vary_had_init = 0;
    ctx->early_vary_had_post = 0;
    ctx->early_vary_init[0] = '\0';
    ctx->early_vary_post[0] = '\0';
    /* Preserve edge_auth_cache_lock, edge_auth_pass_counted, edge_auth_rate_counted,
     * edge_auth_rate_key, and recorded Vary header names across internal rewrites
     * within the same HTTP session (LSI_DATA_HTTP frees rctx when the request ends). */
}

void htaccess_req_ctx_reset_for_uri_map(htaccess_req_ctx_t *ctx)
{
    if (!ctx)
        return;
    htaccess_req_ctx_clear_early_handoff(ctx);
    htaccess_req_ctx_set_directives(ctx, NULL);
    if_latch_clear_fields(ctx);
    htaccess_req_ctx_reset_esi(ctx);
    ctx->esi_failed = 0;
    ctx->esi_enabled = 0;
    ctx->esi_resolved = 0;
    htaccess_hdr_shadow_reset(&ctx->hdr_shadow);
    ctx->indexes_state = 0;
    /* Preserve inflight_counted & challenge_scope_key across internal rewrites! */
    ctx->challenge_ip_key[0] = '\0';
    ctx->challenge_fail_limit = 0;
    ctx->challenge_fail_window = 0;
    ctx->challenge_self_denied = 0;
    ctx->challenge_early_passed = 0;
    ctx->challenge_debug_reason[0] = '\0';
    ctx->altcha_pending = 0;
    ctx->altcha_responded = 0;
    memset(&ctx->ai_eval, 0, sizeof(ctx->ai_eval));
    ctx->ai_self_responded = 0;
    ctx->ai_headers_applied = 0;
    ctx->drop_resp_body = 0;
    {
        char saved_rk[LHT_VB_REPLAY_KEY_CAP];
        memcpy(saved_rk, ctx->vb_eval.recorded_replay_key, sizeof(saved_rk));
        memset(&ctx->vb_eval, 0, sizeof(ctx->vb_eval));
        memcpy(ctx->vb_eval.recorded_replay_key, saved_rk, sizeof(saved_rk));
    }
    ctx->cache_bridge_applied = 0;
    ctx->upstream_cache_veto = 0;
    ctx->upstream_private_lock = 0;
    ctx->rcvd_cache_headers_applied = 0;
    ctx->local_cache_hit = 0;
    ctx->nogzip_committed = 0;
    ctx->bf_counted_count = 0;
    ctx->uri_map_ended_on_dir = 0;
    htaccess_req_ctx_set_uri_map_tdir(ctx, NULL);
    if (ctx->early_pass_pending) {
        /* Preserve vetoes and pre-applied cache-key envs from this pass's on_uri_map_early(). */
        ctx->early_pass_pending = 0;
    } else {
        ctx->esi_cache_veto = 0;
        ctx->rewrite_cache_veto = 0;
        ctx->early_cache_checked = 0;
        ctx->ols_static_url_cache_pre_hit = 0;
        if (ctx->early_cache_key_count > 0) {
            memset(ctx->early_cache_keys, 0,
                   (size_t)ctx->early_cache_key_count * sizeof(ctx->early_cache_keys[0]));
            memset(ctx->early_cache_key_consumed, 0, (size_t)ctx->early_cache_key_count);
            ctx->early_cache_key_count = 0;
        }
        ctx->early_vary_snap_valid = 0;
        ctx->early_vary_had_init = 0;
        ctx->early_vary_had_post = 0;
        ctx->early_vary_init[0] = '\0';
        ctx->early_vary_post[0] = '\0';
        /* Preserve edge_auth_* latches across internal rewrites in the same HTTP session. */
    }
}

int htaccess_req_ctx_release(void *data)
{
    htaccess_req_ctx_t *ctx = (htaccess_req_ctx_t *)data;
    if (!ctx)
        return 0;
    htaccess_req_ctx_release_inflight(ctx);
    htaccess_req_ctx_clear_early_handoff(ctx);
    if (ctx->plan) {
        htaccess_dir_plan_release(ctx->plan);
        ctx->plan = NULL;
    }
    if (ctx->directives) {
        htaccess_directives_free(ctx->directives);
        ctx->directives = NULL;
    }
    if_latch_clear_fields(ctx);
    free(ctx->if_latched_heap);
    ctx->if_latched_heap = NULL;
    ctx->if_latched_cap = 0;
    htaccess_req_ctx_reset_esi(ctx);
    htaccess_hdr_shadow_reset(&ctx->hdr_shadow);
    htaccess_env_snap_free_list(&ctx->setenvif_snaps);
    htaccess_req_ctx_set_uri_map_tdir(ctx, NULL);
    free(ctx);
    return 0;
}

static int req_ctx_get_cached_esi_ip(lsi_session_t *session, char *out_ip, size_t out_cap)
{
    if (!session || !out_ip || out_cap < 2)
        return 0;
    htaccess_req_ctx_t *ctx = htaccess_req_ctx_get(session, 0);
    if (!ctx || !ctx->has_esi_parent_ip || !ctx->esi_parent_ip[0])
        return 0;
    size_t len = strlen(ctx->esi_parent_ip);
    if (len >= out_cap)
        return -1;
    memcpy(out_ip, ctx->esi_parent_ip, len + 1u);
    return 1;
}

__attribute__((constructor)) static void req_ctx_esi_ip_init(void)
{
    htaccess_esi_subreq_set_cached_ip_getter(req_ctx_get_cached_esi_ip);
}

int htaccess_req_ctx_init_module(const lsi_module_t *module)
{
    if (!module)
        return -1;
    g_req_ctx_module = module;
    int rc = lsi_init_module_data(module, htaccess_req_ctx_release, LSI_DATA_HTTP);
    g_req_ctx_registered = (rc == 0) ? 1 : 0;
    return rc;
}

static const lsi_module_t *resolve_ctx_module(void)
{
    if (g_req_ctx_module && g_req_ctx_registered)
        return g_req_ctx_module;

#ifdef HTACCESS_UNIT_TEST
    const lsi_module_t *mod = g_req_ctx_module ? g_req_ctx_module : &g_test_fallback_module;
    if (lsi_init_module_data(mod, htaccess_req_ctx_release, LSI_DATA_HTTP) == 0) {
        g_req_ctx_module = mod;
        g_req_ctx_registered = 1;
        return mod;
    }
#endif
    return NULL;
}

htaccess_req_ctx_t *htaccess_req_ctx_get(lsi_session_t *session, int create_if_missing)
{
    if (!session)
        return NULL;

    const lsi_module_t *mod = resolve_ctx_module();
    if (!mod)
        return NULL;

    htaccess_req_ctx_t *ctx =
        (htaccess_req_ctx_t *)lsi_session_get_module_data(session, mod, LSI_DATA_HTTP);
    if (ctx || !create_if_missing)
        return ctx;

    ctx = (htaccess_req_ctx_t *)calloc(1, sizeof(htaccess_req_ctx_t));
    if (!ctx)
        return NULL;

    if (lsi_session_set_module_data(session, mod, LSI_DATA_HTTP, ctx) != 0) {
        free(ctx);
        return NULL;
    }
    return ctx;
}
