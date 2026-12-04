/**
 * htaccess_req_ctx.c - Per-request HTTP session context (OLS LSI_DATA_HTTP)
 */
#include "htaccess_req_ctx.h"
#include "htaccess_shm.h"

#include <stdlib.h>
#include <string.h>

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

void htaccess_req_ctx_set_directives(htaccess_req_ctx_t *ctx, htaccess_directive_t *dirs)
{
    if (!ctx)
        return;
    if (ctx->directives && ctx->directives != dirs)
        htaccess_directives_free(ctx->directives);
    ctx->directives = dirs;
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
    ctx->esi_cache_veto = 0;
    ctx->rewrite_cache_veto = 0;
    ctx->upstream_cache_veto = 0;
    ctx->esi_resolved = 0;
    ctx->early_pass_pending = 1;
    ctx->early_cache_checked = 1;
    ctx->early_cache_key_count = 0;
    memset(ctx->early_cache_keys, 0, sizeof(ctx->early_cache_keys));
    memset(ctx->early_cache_key_consumed, 0, sizeof(ctx->early_cache_key_consumed));
    ctx->early_vary_snap_valid = 0;
    ctx->early_vary_had_init = 0;
    ctx->early_vary_had_post = 0;
    ctx->early_vary_init[0] = '\0';
    ctx->early_vary_post[0] = '\0';
}

void htaccess_req_ctx_reset_for_uri_map(htaccess_req_ctx_t *ctx)
{
    if (!ctx)
        return;
    htaccess_req_ctx_set_directives(ctx, NULL);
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
        ctx->early_cache_key_count = 0;
        memset(ctx->early_cache_keys, 0, sizeof(ctx->early_cache_keys));
        memset(ctx->early_cache_key_consumed, 0, sizeof(ctx->early_cache_key_consumed));
        ctx->early_vary_snap_valid = 0;
        ctx->early_vary_had_init = 0;
        ctx->early_vary_had_post = 0;
        ctx->early_vary_init[0] = '\0';
        ctx->early_vary_post[0] = '\0';
    }
}

int htaccess_req_ctx_release(void *data)
{
    htaccess_req_ctx_t *ctx = (htaccess_req_ctx_t *)data;
    if (!ctx)
        return 0;
    htaccess_req_ctx_release_inflight(ctx);
    if (ctx->directives) {
        htaccess_directives_free(ctx->directives);
        ctx->directives = NULL;
    }
    htaccess_req_ctx_reset_esi(ctx);
    htaccess_hdr_shadow_reset(&ctx->hdr_shadow);
    htaccess_env_snap_free_list(&ctx->setenvif_snaps);
    htaccess_req_ctx_set_uri_map_tdir(ctx, NULL);
    free(ctx);
    return 0;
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
