/**
 * mod_htaccess.c - OLS .htaccess Module Entry Point and Hook Callbacks
 *
 * Implements the LSIAPI module descriptor, initialization/cleanup,
 * request-phase hook (access control, redirect, PHP config, env vars,
 * brute force protection), and response-phase hook (headers, expires,
 * error documents, FilesMatch).
 *
 * Validates: Requirements 1.1, 1.2, 1.3, 1.4, 2.1, 2.4, 4.1-4.7,
 *            6.6, 7.5, 8.1-8.4, 9.1-9.3, 10.1-10.3, 14.1-14.4
 */

#include "mod_htaccess_internal.h"
#include "htaccess_client_ip.h"

/* ------------------------------------------------------------------ */
/*  Constants                                                          */
/* ------------------------------------------------------------------ */

#define MOD_HTACCESS_CACHE_BUCKETS 64
#define MOD_HTACCESS_SHM_MAX_RECORDS 1024
#define MOD_HTACCESS_HOOK_PRIORITY 100
/* Early URI_MAP pass (-12): runs BEFORE mod_cache::checkAssignHandler (LSI_HOOK_FIRST == -10)
 * AND modsecurity-ls (LSI_HOOK_NORMAL == 10) for read-only SecRuleEngine + cache/ESI modcache=0
 * preparation without mutating RequestHeader/URI/QS before ModSecurity inspects the request. */
#define MOD_HTACCESS_URI_MAP_EARLY_PRIORITY (LSI_HOOK_FIRST - 2)
/* Main URI_MAP pass (100): runs AFTER modsecurity-ls (10) so RequestHeader / RewriteRule
 * mutations never alter the original incoming request seen by ModSecurity. */
#define MOD_HTACCESS_URI_MAP_PRIORITY MOD_HTACCESS_HOOK_PRIORITY
/* Must run BEFORE OLS mod_cache::createEntry (LSI_HOOK_LAST + 1 == 31) */
#define MOD_HTACCESS_RCVD_RESP_HDR_PRIORITY LSI_HOOK_NORMAL

/* ------------------------------------------------------------------ */
/*  Per-request directive & state helpers (backed by LSI_DATA_HTTP)    */
/* ------------------------------------------------------------------ */

LHT_INTERNAL int response_is_local_lscache_hit(lsi_session_t *session)
{
    if (!session)
        return 0;
    const char *ht = lsi_session_get_req_handler_type(session);
    if (!ht || strcmp(ht, "module") != 0)
        return 0;
    int xc_len = 0;
    const char *xc = lsi_session_get_resp_header_by_name(session, "X-LiteSpeed-Cache", 17, &xc_len);
    if (!xc || xc_len < 3)
        return 0;
    while (xc_len > 0 && (*xc == ' ' || *xc == '\t')) {
        xc++;
        xc_len--;
    }
    return (xc_len >= 3 && strncasecmp(xc, "hit", 3) == 0 &&
            (xc_len == 3 || xc[3] == ',' || xc[3] == ';' || xc[3] == ' ' || xc[3] == '\t'));
}

LHT_INTERNAL const char *dirs_top_rewrite_base(const htaccess_directive_t *dirs)
{
    const char *base = NULL;
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_REWRITE_BASE && d->value)
            base = d->value;
    }
    return base;
}

LHT_INTERNAL void inspect_session_cache_env(lsi_session_t *session, int *out_esi, int *out_optout)
{
    if (out_esi)
        *out_esi = 0;
    if (out_optout)
        *out_optout = 0;
    if (!session)
        return;

    static const char *const k_ctrl_envs[] = {"cache-control", "Cache-Control", "cache-ctrl",
                                              "Cache-Ctrl"};
    for (size_t i = 0; i < sizeof(k_ctrl_envs) / sizeof(k_ctrl_envs[0]); i++) {
        int elen = 0;
        const char *ev =
            lsi_session_get_env(session, k_ctrl_envs[i], (int)strlen(k_ctrl_envs[i]), &elen);
        if (ev && elen > 0) {
            if (out_esi && cache_bridge_value_has_esi_on(ev, (size_t)elen))
                *out_esi = 1;
            if (out_optout && (cache_bridge_value_is_optout(ev, (size_t)elen) ||
                               cache_bridge_value_has_unexpanded_var(ev, (size_t)elen))) {
                *out_optout = 1;
            }
        }
    }

    static const char *const k_key_envs[] = {"cache-vary", "Cache-Vary", "cache-key-mod",
                                             "Cache-Key-Mod"};
    for (size_t i = 0; i < sizeof(k_key_envs) / sizeof(k_key_envs[0]); i++) {
        int elen = 0;
        const char *ev =
            lsi_session_get_env(session, k_key_envs[i], (int)strlen(k_key_envs[i]), &elen);
        if (out_optout && ev && elen > 0 &&
            cache_bridge_value_has_unexpanded_var(ev, (size_t)elen)) {
            *out_optout = 1;
        }
    }
}

static int req_cache_store(lsi_session_t *session, htaccess_directive_t *dirs)
{
    cache_bridge_state_t st;
    htaccess_collect_cache_state_active(session, dirs, &st);
    int esi_on = st.esi_enable_on;
    int esi_bypass = cache_bridge_state_has_esi(&st);
    int lookup_off = cache_bridge_state_should_disable_lookup(&st);

    int env_esi = 0;
    int env_optout = 0;
    inspect_session_cache_env(session, &env_esi, &env_optout);
    int rw_optout = rewrite_native_inspect_cache_optout(session, dirs, dirs_top_rewrite_base(dirs));

    htaccess_req_ctx_t *ctx = htaccess_req_ctx_get(session, 1);
    if (!ctx) {
        int veto_rc = 0;
        if (esi_on || esi_bypass || env_esi || env_optout || rw_optout || lookup_off)
            veto_rc = cache_bridge_apply_veto_env(session, 1);
        htaccess_directives_free(dirs);
        return (veto_rc == 0) ? -1 : veto_rc;
    }
    htaccess_req_ctx_set_directives(ctx, dirs);
    ctx->esi_enabled = esi_on;
    ctx->esi_resolved = 1;
    if (esi_bypass || env_esi)
        ctx->esi_cache_veto = 1;
    if (env_optout || rw_optout)
        ctx->rewrite_cache_veto = 1;
    if (esi_on || esi_bypass || env_esi || env_optout || rw_optout || lookup_off ||
        ctx->esi_cache_veto || ctx->rewrite_cache_veto || ctx->vb_response_lock ||
        ctx->vb_eval.active || ctx->ai_eval.vary_sig_headers) {
        if (cache_bridge_apply_veto_env(session, 1) != 0)
            return -1;
    }
    return 0;
}

LHT_INTERNAL int req_cache_store_or_deny(lsi_session_t *session, htaccess_directive_t *dirs)
{
    if (req_cache_store(session, dirs) != 0) {
        lsi_session_set_status(session, 500);
        lsi_session_end_resp(session);
        return LSI_DENY;
    }
    return LSI_OK;
}

static int req_cache_store_plan(lsi_session_t *session, const htaccess_dir_plan_t *plan)
{
    const htaccess_directive_t *dirs = plan ? plan->directives : NULL;
    uint64_t fm = plan ? plan->feature_mask : 0ULL;
    cache_bridge_state_t st;
    cache_bridge_state_init(&st);
    int esi_on = 0;
    int esi_bypass = 0;
    int lookup_off = 0;
    if (dirs && (fm & (LHT_FEAT_CACHE | LHT_FEAT_ESI | LHT_FEAT_IF))) {
        htaccess_collect_cache_state_active(session, dirs, &st);
        esi_on = st.esi_enable_on;
        esi_bypass = cache_bridge_state_has_esi(&st);
        lookup_off = cache_bridge_state_should_disable_lookup(&st);
    }

    int env_esi = 0;
    int env_optout = 0;
    inspect_session_cache_env(session, &env_esi, &env_optout);
    int rw_optout =
        (dirs && (fm & LHT_FEAT_REWRITE))
            ? rewrite_native_inspect_cache_optout(session, dirs, dirs_top_rewrite_base(dirs))
            : 0;

    htaccess_req_ctx_t *ctx = htaccess_req_ctx_get(session, 1);
    if (!ctx) {
        int veto_rc = 0;
        if (esi_on || esi_bypass || env_esi || env_optout || rw_optout || lookup_off)
            veto_rc = cache_bridge_apply_veto_env(session, 1);
        htaccess_dir_plan_release(plan);
        return (veto_rc == 0) ? -1 : veto_rc;
    }
    htaccess_req_ctx_set_plan_adopt(ctx, plan);
    ctx->esi_enabled = esi_on;
    ctx->esi_resolved = 1;
    if (esi_bypass || env_esi)
        ctx->esi_cache_veto = 1;
    if (env_optout || rw_optout)
        ctx->rewrite_cache_veto = 1;
    if (esi_on || esi_bypass || env_esi || env_optout || rw_optout || lookup_off ||
        ctx->esi_cache_veto || ctx->rewrite_cache_veto || ctx->vb_response_lock ||
        ctx->vb_eval.active || ctx->ai_eval.vary_sig_headers) {
        if (cache_bridge_apply_veto_env(session, 1) != 0)
            return -1;
    }
    return 0;
}

LHT_INTERNAL int req_cache_store_plan_or_deny(lsi_session_t *session,
                                              const htaccess_dir_plan_t *plan)
{
    if (req_cache_store_plan(session, plan) != 0) {
        lsi_session_set_status(session, 500);
        lsi_session_end_resp(session);
        return LSI_DENY;
    }
    return LSI_OK;
}

LHT_INTERNAL const htaccess_dir_plan_t *req_cache_get_plan(lsi_session_t *session)
{
    htaccess_req_ctx_t *ctx = htaccess_req_ctx_get(session, 0);
    return ctx ? ctx->plan : NULL;
}

LHT_INTERNAL const htaccess_directive_t *req_cache_get(lsi_session_t *session)
{
    htaccess_req_ctx_t *ctx = htaccess_req_ctx_get(session, 0);
    if (!ctx)
        return NULL;
    return ctx->plan ? ctx->plan->directives : ctx->directives;
}

LHT_INTERNAL void req_cache_clear(lsi_session_t *session)
{
    htaccess_req_ctx_t *ctx = htaccess_req_ctx_get(session, 0);
    if (ctx)
        htaccess_req_ctx_set_directives(ctx, NULL);
}

/* ------------------------------------------------------------------ */
/*  Forward declarations                                               */
/* ------------------------------------------------------------------ */

static int mod_htaccess_init(lsi_module_t *module);
int mod_htaccess_cleanup(lsi_module_t *module);
static void mod_htaccess_thread_cleanup_cb(void *arg);
static int on_uri_map(lsi_session_t *session);

/* OLS hook callbacks receive lsi_param_t*, extract session from it */
static int on_uri_map_hook(lsi_param_t *param)
{
    return on_uri_map((lsi_session_t *)param->session);
}

static int on_http_auth_hook(lsi_param_t *param)
{
    return on_http_auth((lsi_session_t *)param->session);
}

/* Early URI_MAP pass (LSI_HOOK_EARLY, before modsecurity-ls at NORMAL):
 * applies SecRuleEngine from .htaccess through the request-env bypass
 * contract. Self-contained walk — the main pass at priority 100 owns its
 * own directive list and its error paths free it, so sharing the list
 * through req_cache would race ownership; the second walk is a validated
 * cache hit (no re-parse), costing only the merge deep-copy. */
static int on_uri_map_early(lsi_session_t *session);
static int on_uri_map_early_hook(lsi_param_t *param)
{
    return on_uri_map_early((lsi_session_t *)param->session);
}

static int on_http_begin_hook(lsi_param_t *param)
{
    return on_http_begin((lsi_session_t *)param->session);
}

static int on_rcvd_resp_header_hook(lsi_param_t *param)
{
    return on_rcvd_resp_header((lsi_session_t *)param->session);
}

static int on_send_resp_header_hook(lsi_param_t *param)
{
    return on_send_resp_header((lsi_session_t *)param->session);
}

/* ------------------------------------------------------------------ */
/*  Server hook array — declares hooks at load time (OLS style)        */
/* ------------------------------------------------------------------ */

static int on_main_atexit_hook(lsi_param_t *param)
{
    (void)param;
    return mod_htaccess_cleanup(NULL);
}

/* Test seam: install a merged directive list for this session exactly as
 * on_uri_map would, so gate-dependent hooks can be exercised in unit
 * tests. Takes ownership of dirs. */
void mod_htaccess_test_prime(lsi_session_t *session, htaccess_directive_t *dirs)
{
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 1);
    if (rctx) {
        htaccess_req_ctx_reset_for_uri_map(rctx);
        if (rctx->setenvif_snaps)
            (void)htaccess_env_snap_restore(session, rctx);
    }
    (void)req_cache_store(session, dirs);
}

static lsi_serverhook_t server_hooks[] = {
    /* URI_MAP early pass (-12): SecRuleEngine & read-only cache/ESI modcache=0
     * preparation before mod_cache::checkAssignHandler (-10) and modsecurity-ls (10). */
    {LSI_HKPT_URI_MAP, on_uri_map_early_hook, MOD_HTACCESS_URI_MAP_EARLY_PRIORITY,
     LSI_FLAG_ENABLED},
    /* URI_MAP (100): ACL, redirects, RequestHeader, RewriteRule, PHP config, env vars,
     * brute force. Runs AFTER modsecurity-ls (10) so WAF inspects original requests. */
    {LSI_HKPT_URI_MAP, on_uri_map_hook, MOD_HTACCESS_URI_MAP_PRIORITY, LSI_FLAG_ENABLED},
    /* HTTP_AUTH: commit deferred no-gzip flag right before OLS staticFileHandle */
    {LSI_HKPT_HTTP_AUTH, on_http_auth_hook, MOD_HTACCESS_HOOK_PRIORITY, LSI_FLAG_ENABLED},
    /* HTTP_BEGIN: ErrorDocument local-path (internal redirect on error status) */
    {LSI_HKPT_HTTP_BEGIN, on_http_begin_hook, MOD_HTACCESS_HOOK_PRIORITY, LSI_FLAG_ENABLED},
    /* RCVD_RESP_HEADER: LSCache bridge + fail-closed ESI/VerifiedBot zero-bleed guard
     * BEFORE OLS mod_cache::createEntry (LSI_HOOK_LAST + 1 == 31). */
    {LSI_HKPT_RCVD_RESP_HEADER, on_rcvd_resp_header_hook, MOD_HTACCESS_RCVD_RESP_HDR_PRIORITY,
     LSI_FLAG_ENABLED},
    /* SEND_RESP_HEADER: response headers, expires, AddType/ForceType, HTTP error telemetry */
    {LSI_HKPT_SEND_RESP_HEADER, on_send_resp_header_hook, MOD_HTACCESS_HOOK_PRIORITY,
     LSI_FLAG_ENABLED},
    /* SEND_RESP_BODY: disabled by default (preserves sendfile); enabled per-session
     * only when a response-phase security gate must fail closed and discard body bytes. */
    {LSI_HKPT_SEND_RESP_BODY, on_send_resp_body_drop_hook, MOD_HTACCESS_HOOK_PRIORITY, 0},
    /* ESI: response body stream filter — per-chunk transform + final flush */
    {LSI_HKPT_RECV_RESP_BODY, on_recv_resp_body_esi_hook, MOD_HTACCESS_HOOK_PRIORITY,
     LSI_FLAG_ENABLED},
    {LSI_HKPT_RCVD_RESP_BODY, on_rcvd_resp_body_esi_hook, MOD_HTACCESS_HOOK_PRIORITY,
     LSI_FLAG_ENABLED},
    /* HTTP_END: early idempotent inflight release (LSI_DATA_HTTP release is disconnect net) */
    {LSI_HKPT_HTTP_END, on_http_end_hook, MOD_HTACCESS_HOOK_PRIORITY, LSI_FLAG_ENABLED},
    /* WORKER_ATEXIT & MAIN_ATEXIT: cleanup per-process caches and SHM handles */
    {LSI_HKPT_WORKER_ATEXIT, on_main_atexit_hook, MOD_HTACCESS_HOOK_PRIORITY, LSI_FLAG_ENABLED},
    {LSI_HKPT_MAIN_ATEXIT, on_main_atexit_hook, MOD_HTACCESS_HOOK_PRIORITY, LSI_FLAG_ENABLED},
    LSI_HOOK_END};

/* ------------------------------------------------------------------ */
/*  Module descriptor (19.1)                                           */
/* ------------------------------------------------------------------ */

static lsi_confparser_t g_mod_confparser = {
    lht_mod_parse_config,
    lht_mod_free_config,
    lht_mod_config_keys,
};

LSMODULE_EXPORT lsi_module_t MNAME = {
    LSI_MODULE_SIGNATURE,
    mod_htaccess_init,     /* init_pf callback */
    &g_altcha_req_handler, /* reqhandler (registered on-demand for POST ?__lha=verify) */
    &g_mod_confparser,     /* config_parser */
    "ols-htaccess v1.0",   /* about */
    server_hooks,          /* serverhook array */
    {0}                    /* reserved */
};

/* ------------------------------------------------------------------ */
/*  Module init / cleanup (19.1)                                       */
/* ------------------------------------------------------------------ */

/**
 * Module initialization — called by LSIAPI when the module is loaded.
 * Initializes cache and shared memory, registers hook callbacks.
 */
static int mod_htaccess_init(lsi_module_t *module)
{
    (void)module;

    /* Fail closed if statically linked Rust core ABI diverges from header. */
    uint32_t rs_abi = lht_rs_abi_version();
    if (rs_abi != LHT_RS_ABI_VERSION) {
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: litehttpd-core ABI mismatch (got %u, expected %u)", rs_abi,
                LHT_RS_ABI_VERSION);
        return LSI_ERROR;
    }

    /* Initialize cache */
    if (htaccess_cache_init(MOD_HTACCESS_CACHE_BUCKETS) != 0) {
        lsi_log(NULL, LSI_LOG_ERROR, "mod_htaccess: failed to initialize cache");
        return LSI_ERROR;
    }

    /* Initialize shared memory for brute force & rate-limit protection */
    if (shm_init("/dev/shm/ols/", MOD_HTACCESS_SHM_MAX_RECORDS) != 0) {
        lsi_log(NULL, LSI_LOG_WARN,
                "mod_htaccess: failed to initialize shared memory, "
                "brute force protection will be disabled");
        /* Non-fatal: continue without brute force protection */
    } else if (!shm_is_native()) {
        lsi_log(NULL, LSI_LOG_WARN,
                "mod_htaccess: OLS native cross-process SHM unavailable; "
                "using per-worker in-memory fallback (counters are not shared "
                "across worker processes)");
    }

    /* Provision or load BotChallenge HMAC secret while still running in the
     * OLS master process (before worker fork/drop-privs). Under Scheme A1,
     * /run/litehttpd is root:<worker_group> 0750 and the secret is 0640; if
     * unavailable, an in-memory CSPRNG secret is inherited by all workers. */
    if (bc_init_secret_master() != 0) {
        const char *bc_env = getenv("LITEHTTPD_BOT_SECRET");
        lsi_log(NULL, LSI_LOG_WARN,
                "mod_htaccess: BotChallenge file-backed secret unavailable at %s; "
                "using inherited in-memory CSPRNG secret (provision /run/litehttpd "
                "as 0750 root:<worker_group> for reload persistence)",
                (bc_env && bc_env[0]) ? bc_env : BC_SECRET_PATH);
    }

    /* Initialize Master-mmap 0640 lock-free security metrics SHM page BEFORE
     * OLS forks worker processes (fd is closed immediately after mmap so
     * workers inherit write mapping without any writable fd or 0660 disk bits). */
    if (lht_metrics_init_master() != 0) {
        lsi_log(NULL, LSI_LOG_WARN,
                "mod_htaccess: shared metrics SHM unavailable at %s; "
                "falling back to per-worker local counters (provision /run/litehttpd "
                "as 0750 root:<worker_group>)",
                lht_metrics_path());
    }

    /* Hooks are registered via the serverhook array in the module descriptor,
     * not via lsi_register_hook() calls.  OLS reads the array at load time. */

    /* Detect RewriteRule support (requires custom OLS with rewrite patch) */
    if (lsiapi_has_rewrite_extensions()) {
        lsi_log(NULL, LSI_LOG_INFO,
                "mod_htaccess: RewriteRule support enabled (custom OLS detected)");
    } else {
        lsi_log(NULL, LSI_LOG_INFO,
                "mod_htaccess: RewriteRule parsing only — execution requires "
                "custom OLS with rewrite patch (patches/0002-lsiapi-rewrite.patch)");
    }

    /* Detect PHPConfig support */
    if (lsiapi_has_php_config_extensions()) {
        lsi_log(NULL, LSI_LOG_INFO,
                "mod_htaccess: PHPConfig native API enabled (custom OLS detected)");
    } else {
        lsi_log(NULL, LSI_LOG_INFO,
                "mod_htaccess: php_value/php_flag via env-var fallback "
                "(native API requires custom OLS with PHPConfig patch)");
    }

    /* Register LSI_DATA_HTTP per-request context + automatic OLS release callback */
    if (htaccess_req_ctx_init_module(module) != 0) {
        lsi_log(NULL, LSI_LOG_WARN,
                "mod_htaccess: failed to register LSI_DATA_HTTP module data; "
                "falling back to stateless per-hook dirwalk");
    }

    /* Register per-thread cleanup for PCRE2 regex cache & BotChallenge cache */
    if (g_api && g_api->register_thread_cleanup) {
        g_api->register_thread_cleanup(module, mod_htaccess_thread_cleanup_cb, NULL);
    }

    lsi_log(NULL, LSI_LOG_INFO,
            "mod_htaccess: module initialized successfully (%d directive types)", LHT_DIR_COUNT);
    return LSI_OK;
}

/**
 * Module cleanup — releases cache and shared memory.
 */
static void mod_htaccess_thread_cleanup_cb(void *arg)
{
    (void)arg;
    lht_scratch_thread_cleanup();
    lht_target_dir_cache_cleanup();
    rewrite_cache_cleanup();
    fm_regex_cache_cleanup();
    htre_thread_cleanup();
    bc_reset_secret_cache();
    verified_bot_reset_cache_for_test();
    policy_integrity_reset_for_test();
    auth_cache_clear();
}

int mod_htaccess_cleanup(lsi_module_t *module)
{
    (void)module;
    lht_scratch_thread_cleanup();
    lht_target_dir_cache_cleanup();
    rewrite_cache_cleanup();
    fm_regex_cache_cleanup();
    htre_thread_cleanup();
    bc_reset_secret_cache();
    verified_bot_reset_cache_for_test();
    policy_integrity_reset_for_test();
    lht_mod_config_reset_for_test();
    auth_cache_clear();
    auth_group_cache_clear();
    htaccess_dir_plan_cache_clear();
    htaccess_cache_destroy();
    shm_destroy();
    lht_metrics_reset_for_test();
    lsi_log(NULL, LSI_LOG_INFO, "mod_htaccess: module cleaned up");
    return LSI_OK;
}

static int on_uri_map_early(lsi_session_t *session)
{
    int doc_root_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &doc_root_len);
    if (!doc_root || doc_root_len <= 0)
        return LSI_OK;

    int uri_len = 0;
    const char *uri = lsi_session_get_uri(session, &uri_len);
    if (!uri || uri_len <= 0)
        return LSI_OK;

    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 1);
    if (rctx) {
        htaccess_req_ctx_reset_for_early_uri_map(rctx);
        /* Detect OLS 1.9.6 HttpSession::preUriMap() warm StaticUrlFileCache HIT:
         * preUriMap() runs right before LSI_HKPT_URI_MAP (-20) and sets env
         * modcache=0 (without setting cache-control=no-cache) when the URI is
         * already mapped in HttpVHost::m_pUrlStaticFileCache. */
        int pre_mc_len = 0;
        const char *pre_mc = lsi_session_get_env(session, "modcache", 8, &pre_mc_len);
        int pre_mc_is_zero = (pre_mc && pre_mc_len == 1 && pre_mc[0] == '0');
        int pre_cc_len = 0;
        const char *pre_cc =
            pre_mc_is_zero ? lsi_session_get_env(session, "cache-control", 13, &pre_cc_len) : NULL;
        if (pre_mc_is_zero && (!pre_cc || pre_cc_len == 0))
            rctx->ols_static_url_cache_pre_hit = 1;
    }

    lht_worker_scratch_t *sc = lht_scratch_acquire();
    if (!sc) {
        if (cache_bridge_apply_veto_env(session, 1) != 0) {
            lsi_session_set_status(session, 500);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }
        return LSI_OK;
    }

    int want_handoff = (rctx != NULL && htaccess_stat_cache_ttl_ms() > 0);
    lht_tdir_info_t tdir_info;
    int orig_tdir_len =
        build_target_dir_buf_ex(doc_root, doc_root_len, uri, uri_len, sc->target_dir,
                                sizeof(sc->target_dir), sc, &tdir_info, want_handoff);
    if (orig_tdir_len < 0) {
        lht_scratch_release(sc);
        if (cache_bridge_apply_veto_env(session, 1) != 0) {
            lsi_session_set_status(session, 500);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }
        return LSI_OK; /* main pass re-runs the checks and denies */
    }
    const char *orig_tdir = sc->target_dir;

    int dw_err = 0;
    const htaccess_dir_plan_t *plan =
        htaccess_dirwalk_plan_get_ex(session, doc_root, orig_tdir, tdir_info.resolved_doc_root,
                                     tdir_info.verified_no_symlinks, &dw_err);
    if (dw_err != 0) {
        htaccess_dir_plan_release(plan);
        lht_scratch_release(sc);
        lsi_session_set_status(session, 500);
        lsi_session_end_resp(session);
        return LSI_DENY;
    }
    const htaccess_directive_t *directives = plan ? plan->directives : NULL;
    if (!directives) {
        int orig_is_dir =
            (tdir_info.is_dir >= 0)
                ? tdir_info.is_dir
                : uri_is_dir_on_disk(session, doc_root, doc_root_len, uri, uri_len, NULL);
        if (orig_is_dir && (mem_find_ci(uri, uri_len, "/wp-content/uploads") != NULL ||
                            (!dir_has_safe_local_index(session, orig_tdir) &&
                             dir_has_descendant_htaccess(orig_tdir)))) {
            if (cache_bridge_apply_veto_env(session, 1) != 0) {
                htaccess_dir_plan_release(plan);
                lht_scratch_release(sc);
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
        }
        /* Store empty/negative plan handoff snapshot when TTL cache is active. */
        if (want_handoff && plan && plan->policy_sign_mode == POLICY_SIGN_OFF) {
            (void)htaccess_req_ctx_store_early_handoff_ex(
                rctx, plan, uri, uri_len, doc_root, doc_root_len, orig_tdir, orig_tdir_len,
                plan->ctx_hash, plan->policy_epoch, &tdir_info.tdir_st, tdir_info.has_tdir_st,
                tdir_info.is_dir);
        }
        htaccess_dir_plan_release(plan);
        lht_scratch_release(sc);
        return LSI_OK;
    }

    const void *prev_re_ctx = NULL;
    htre_sidecar_lookup_fn prev_re_fn = NULL;
    htaccess_active_plan_push(plan, &prev_re_ctx, &prev_re_fn);

    uint64_t fm = plan->feature_mask;
    if (fm & LHT_FEAT_MODSEC)
        exec_modsec_bridge(session, directives);

    /* Read-only pre-lookup cache & ESI veto preparation before mod_cache (-10)
     * WITHOUT mutating headers, URI, or query string before modsecurity-ls (10). */
    cache_bridge_state_t st;
    cache_bridge_state_init(&st);
    if (fm & (LHT_FEAT_CACHE | LHT_FEAT_ESI | LHT_FEAT_IF))
        htaccess_collect_cache_state_active(session, directives, &st);
    int ambiguous_early = dirs_have_ambiguous_early_cache(directives);
    int rw_optout = ambiguous_early ? 1 : 0;
    int env_esi = 0;
    int env_optout = 0;
    int esi_bypass = cache_bridge_state_has_esi(&st);
    int lookup_off = cache_bridge_state_should_disable_lookup(&st);
    int vb_or_ai = (fm & LHT_FEAT_VERIFIED_BOT) ? verified_bot_is_active(directives) : 0;
    int ea_early_veto = 0;

    if (fm & LHT_FEAT_EDGE_AUTH) {
        ea_early_veto = 1;
        if (rctx)
            rctx->edge_auth_cache_lock = 1;
        int strip_rc = edge_auth_strip_spoofed_headers(session);
        if (strip_rc != 0) {
            int deny_status = (strip_rc == -2) ? 403 : 500;
            const char *deny_reason = (strip_rc == -2) ? "spoofed-header" : "strip-failed";
            lsi_session_set_status(session, deny_status);
            (void)edge_auth_apply_resp_isolation(session, rctx);
            (void)cache_bridge_apply_veto_env(session, 1);
            lsi_session_set_resp_header(session, "X-LiteHTTPD-EdgeAuth", 20, deny_reason,
                                        (int)strlen(deny_reason));
            LHT_METRICS_INC(edge_auth_deny);
            lsi_session_end_resp(session);
            htaccess_active_plan_pop(prev_re_ctx, prev_re_fn);
            htaccess_dir_plan_release(plan);
            lht_scratch_release(sc);
            return LSI_DENY;
        }
        if (!edge_auth_tree_has_if_block(directives)) {
            int ea_di = 0;
            for (int i = 0; i < uri_len && ea_di < (int)sizeof(sc->decoded) - 1; i++) {
                if (uri[i] == '%' && i + 2 < uri_len) {
                    int hi = uri[i + 1];
                    int lo = uri[i + 2];
                    int h = (hi >= '0' && hi <= '9')   ? hi - '0'
                            : (hi >= 'a' && hi <= 'f') ? hi - 'a' + 10
                            : (hi >= 'A' && hi <= 'F') ? hi - 'A' + 10
                                                       : -1;
                    int l = (lo >= '0' && lo <= '9')   ? lo - '0'
                            : (lo >= 'a' && lo <= 'f') ? lo - 'a' + 10
                            : (lo >= 'A' && lo <= 'F') ? lo - 'A' + 10
                                                       : -1;
                    if (h >= 0 && l >= 0) {
                        char ch = (char)((h << 4) | l);
                        sc->decoded[ea_di++] = (ch == '\\') ? '/' : ch;
                        i += 2;
                        continue;
                    }
                }
                sc->decoded[ea_di++] = (uri[i] == '\\') ? '/' : uri[i];
            }
            sc->decoded[ea_di] = '\0';
            int ea_mlen = 0;
            const char *ea_method = lsi_session_get_method(session, &ea_mlen);
            if (exec_edge_auth(session, rctx, directives, uri, uri_len, sc->decoded, ea_di,
                               ea_method, orig_tdir, 0) != LSI_OK) {
                (void)cache_bridge_apply_veto_env(session, 1);
                lsi_session_end_resp(session);
                htaccess_active_plan_pop(prev_re_ctx, prev_re_fn);
                htaccess_dir_plan_release(plan);
                lht_scratch_release(sc);
                return LSI_DENY;
            }
        }
    }

    early_hop_scratch_t *hb = &sc->hop;
    if (early_uri_has_pct_dir_mismatch(doc_root, doc_root_len, uri, uri_len, orig_tdir, hb)) {
        rw_optout = 1;
    } else {
        int init_qs_len = 0;
        const char *init_qs = lsi_session_get_query_string(session, &init_qs_len);
        if (!init_qs || init_qs_len < 0)
            init_qs_len = 0;

        int sim_stop = 0;
        int rw_rc = 0;
        if (fm & LHT_FEAT_REWRITE) {
            htaccess_rw_early_sim_t sim = {
                .uri_override = NULL,
                .uri_override_len = 0,
                .qs_override = NULL,
                .qs_override_len = 0,
                .apply_cache_keys = !ambiguous_early,
                .out_path = hb->next_uri,
                .out_path_cap = sizeof(hb->next_uri),
                .out_qs = hb->next_qs,
                .out_qs_cap = sizeof(hb->next_qs),
                .out_rw_rc = &rw_rc,
            };
            if (rewrite_native_simulate_early(session, directives,
                                              dirs_top_rewrite_base(directives), &sim)) {
                rw_optout = 1;
                sim_stop = 1;
            }
        }

        int has_next = 0;
        int fb_used = 0;
        int ed_used = 0;
        if (!sim_stop) {
            if (rw_rc == 1) {
                has_next = 1;
            } else if (rw_rc >= 300 && rw_rc <= 599) {
                rw_optout = 1;
            } else if (rw_rc == 0) {
                has_next = early_predict_non_rewrite_uri(
                    session, doc_root, doc_root_len, orig_tdir, directives, uri, uri_len, init_qs,
                    init_qs_len, hb, &fb_used, &ed_used, &rw_optout);
                if (!has_next &&
                    ((tdir_info.is_dir >= 0) ? tdir_info.is_dir
                                             : uri_is_dir_on_disk(session, doc_root, doc_root_len,
                                                                  uri, uri_len, NULL)) &&
                    dir_unresolved_index_needs_cache_veto(session, orig_tdir, uri, uri_len,
                                                          directives)) {
                    rw_optout = 1;
                    if (subtree_has_esi_directive(directives, 0))
                        esi_bypass = 1;
                }
            }
        }

        const htaccess_dir_plan_t *cur_plan = plan;
        int cur_plan_owned = 0;
        char *cur_tdir = NULL; /* NULL means orig_tdir */

        int prior_hop_mutated = 0;

        for (int hop = 0; hop < MAX_INTERNAL_URI_HOPS && has_next && !sim_stop; hop++) {
            const htaccess_directive_t *cur_dirs = cur_plan->directives;
            const char *cur_tdir_ptr = cur_tdir ? cur_tdir : orig_tdir;

            size_t nulen = strlen(hb->next_uri);
            size_t nqlen = strlen(hb->next_qs);
            if (nulen == 0 || nulen >= sizeof(hb->cur_uri) || nqlen >= sizeof(hb->cur_qs)) {
                rw_optout = 1;
                break;
            }
            memcpy(hb->cur_uri, hb->next_uri, nulen + 1);
            memcpy(hb->cur_qs, hb->next_qs, nqlen + 1);
            int cur_ulen = (int)nulen;
            int cur_qlen = (int)nqlen;
            has_next = 0;

            lht_worker_scratch_t *hop_sc = lht_scratch_acquire();
            if (!hop_sc) {
                rw_optout = 1;
                break;
            }
            int dt_len =
                build_target_dir_buf(doc_root, doc_root_len, hb->cur_uri, cur_ulen,
                                     hop_sc->target_dir, sizeof(hop_sc->target_dir), hop_sc);
            if (dt_len < 0 || early_uri_has_pct_dir_mismatch(doc_root, doc_root_len, hb->cur_uri,
                                                             cur_ulen, hop_sc->target_dir, hb)) {
                lht_scratch_release(hop_sc);
                rw_optout = 1;
                break;
            }

            if (strcmp(hop_sc->target_dir, cur_tdir_ptr) == 0) {
                lht_scratch_release(hop_sc);
                cache_bridge_state_t same_st;
                htaccess_collect_cache_state_active_uri(session, cur_dirs, hb->cur_uri, cur_ulen,
                                                        &same_st);
                if (cache_bridge_state_has_esi(&same_st))
                    esi_bypass = 1;
                if (cache_bridge_state_should_disable_lookup(&same_st))
                    lookup_off = 1;
                if (dirs_if_cache_depends_on_uri_vars(cur_dirs, 0))
                    rw_optout = 1;
                has_next = early_predict_non_rewrite_uri(
                    session, doc_root, doc_root_len, cur_tdir_ptr, cur_dirs, hb->cur_uri, cur_ulen,
                    hb->cur_qs, cur_qlen, hb, &fb_used, &ed_used, &rw_optout);
                if (has_next) {
                    if (strcmp(hb->next_uri, hb->cur_uri) == 0 &&
                        strcmp(hb->next_qs, hb->cur_qs) == 0) {
                        has_next = 0;
                    } else if (hop + 1 >= MAX_INTERNAL_URI_HOPS) {
                        rw_optout = 1;
                        break;
                    } else {
                        continue;
                    }
                }
                if (!has_next &&
                    uri_is_dir_on_disk(session, doc_root, doc_root_len, hb->cur_uri, cur_ulen,
                                       NULL) &&
                    dir_unresolved_index_needs_cache_veto(session, cur_tdir_ptr, hb->cur_uri,
                                                          cur_ulen, cur_dirs)) {
                    rw_optout = 1;
                    if (subtree_has_esi_directive(cur_dirs, 0))
                        esi_bypass = 1;
                }
                break;
            }

            int dest_dw_err = 0;
            const htaccess_dir_plan_t *dest_plan =
                htaccess_dirwalk_plan_get(session, doc_root, hop_sc->target_dir, &dest_dw_err);
            char *dest_tdir_copy = NULL;
            if (dest_dw_err != 0) {
                htaccess_dir_plan_release(dest_plan);
                lht_scratch_release(hop_sc);
                rw_optout = 1;
                break;
            }
            const htaccess_directive_t *dest_dirs = dest_plan ? dest_plan->directives : NULL;
            if (!dest_dirs) {
                if (uri_is_dir_on_disk(session, doc_root, doc_root_len, hb->cur_uri, cur_ulen,
                                       NULL) &&
                    (mem_find_ci(hb->cur_uri, cur_ulen, "/wp-content/uploads") != NULL ||
                     (!dir_has_safe_local_index(session, hop_sc->target_dir) &&
                      dir_has_descendant_htaccess(hop_sc->target_dir)))) {
                    rw_optout = 1;
                }
                htaccess_dir_plan_release(dest_plan);
                lht_scratch_release(hop_sc);
                break;
            }

            const void *prev_hop_ctx = NULL;
            htre_sidecar_lookup_fn prev_hop_fn = NULL;
            htaccess_active_plan_push(dest_plan, &prev_hop_ctx, &prev_hop_fn);

            early_rearm_modsec_if_enabled(session, dest_dirs);

            cache_bridge_state_t dest_st;
            htaccess_collect_cache_state_active_uri(session, dest_dirs, hb->cur_uri, cur_ulen,
                                                    &dest_st);
            if (cache_bridge_state_has_esi(&dest_st))
                esi_bypass = 1;
            if (cache_bridge_state_should_disable_lookup(&dest_st))
                lookup_off = 1;
            if ((dest_plan->feature_mask & LHT_FEAT_VERIFIED_BOT) &&
                verified_bot_is_active(dest_dirs)) {
                vb_or_ai = 1;
            }
            if (dest_plan->feature_mask & LHT_FEAT_EDGE_AUTH) {
                ea_early_veto = 1;
                if (rctx)
                    rctx->edge_auth_cache_lock = 1;
            }

            int dest_new_rw_scope = rewrite_scope_changed(cur_dirs, dest_dirs);
            int dest_has_rw_or_if =
                dirs_have_if_cache_policy(dest_dirs, 0) ||
                (dest_new_rw_scope && (htaccess_dirs_have_cache_rewrite_rules(dest_dirs) ||
                                       htaccess_dirs_have_active_rewrite_rules(dest_dirs)));
            if (dirs_have_ambiguous_early_cache(dest_dirs) ||
                dirs_if_cache_depends_on_uri_vars(dest_dirs, 0) ||
                dirs_mutations_affect_target(directives, dest_dirs) ||
                (cur_dirs != directives && dirs_mutations_affect_target(cur_dirs, dest_dirs)) ||
                (prior_hop_mutated && dest_has_rw_or_if) ||
                (dest_new_rw_scope && htaccess_dirs_have_cache_rewrite_rules(dest_dirs))) {
                rw_optout = 1;
            }

            int sub_rc = 0;
            int sub_sim_err = 0;
            if (dest_new_rw_scope && htaccess_dirs_have_active_rewrite_rules(dest_dirs)) {
                htaccess_rw_early_sim_t sub_sim = {
                    .uri_override = hb->cur_uri,
                    .uri_override_len = cur_ulen,
                    .qs_override = hb->cur_qs,
                    .qs_override_len = cur_qlen,
                    .apply_cache_keys = 0,
                    .out_path = hb->next_uri,
                    .out_path_cap = sizeof(hb->next_uri),
                    .out_qs = hb->next_qs,
                    .out_qs_cap = sizeof(hb->next_qs),
                    .out_rw_rc = &sub_rc,
                };
                if (rewrite_native_simulate_early(session, dest_dirs,
                                                  dirs_top_rewrite_base(dest_dirs), &sub_sim)) {
                    rw_optout = 1;
                    sub_sim_err = 1;
                }
            }

            if (!sub_sim_err) {
                if (sub_rc == 1) {
                    has_next = 1;
                } else if (sub_rc >= 300 && sub_rc <= 599) {
                    rw_optout = 1;
                } else if (sub_rc == 0) {
                    has_next = early_predict_non_rewrite_uri(
                        session, doc_root, doc_root_len, hop_sc->target_dir, dest_dirs, hb->cur_uri,
                        cur_ulen, hb->cur_qs, cur_qlen, hb, &fb_used, &ed_used, &rw_optout);
                    if (has_next && strcmp(hb->next_uri, hb->cur_uri) == 0 &&
                        strcmp(hb->next_qs, hb->cur_qs) == 0) {
                        has_next = 0;
                    }
                }
            }

            if (has_next) {
                if (hop + 1 >= MAX_INTERNAL_URI_HOPS) {
                    rw_optout = 1;
                } else {
                    dest_tdir_copy = strdup(hop_sc->target_dir);
                    if (!dest_tdir_copy) {
                        rw_optout = 1;
                        htaccess_active_plan_pop(prev_hop_ctx, prev_hop_fn);
                        htaccess_dir_plan_release(dest_plan);
                        lht_scratch_release(hop_sc);
                        break;
                    }
                    htaccess_active_plan_pop(prev_hop_ctx, prev_hop_fn);
                    lht_scratch_release(hop_sc);
                    if (cur_plan_owned) {
                        if (dirs_have_any_env_or_hdr_mutation(cur_dirs, 0))
                            prior_hop_mutated = 1;
                        htaccess_dir_plan_release(cur_plan);
                    }
                    cur_plan = dest_plan;
                    cur_plan_owned = 1;
                    free(cur_tdir);
                    cur_tdir = dest_tdir_copy;
                    continue;
                }
            } else if (uri_is_dir_on_disk(session, doc_root, doc_root_len, hb->cur_uri, cur_ulen,
                                          NULL) &&
                       dir_unresolved_index_needs_cache_veto(session, hop_sc->target_dir,
                                                             hb->cur_uri, cur_ulen, dest_dirs)) {
                rw_optout = 1;
                if (subtree_has_esi_directive(dest_dirs, 0))
                    esi_bypass = 1;
            }

            htaccess_active_plan_pop(prev_hop_ctx, prev_hop_fn);
            htaccess_dir_plan_release(dest_plan);
            lht_scratch_release(hop_sc);
            break;
        }

        if (cur_plan_owned)
            htaccess_dir_plan_release(cur_plan);
        free(cur_tdir);
    }

    inspect_session_cache_env(session, &env_esi, &env_optout);
    if (env_esi)
        esi_bypass = 1;

    if (esi_bypass || lookup_off || rw_optout || env_optout || vb_or_ai || ea_early_veto || !rctx) {
        int veto_err = (cache_bridge_apply_veto_env(session, 1) != 0);
        if (rctx) {
            if (esi_bypass)
                rctx->esi_cache_veto = 1;
            if (rw_optout || env_optout)
                rctx->rewrite_cache_veto = 1;
        }
        if (veto_err) {
            if (rctx)
                htaccess_req_ctx_clear_early_handoff(rctx);
            htaccess_active_plan_pop(prev_re_ctx, prev_re_fn);
            htaccess_dir_plan_release(plan);
            lht_scratch_release(sc);
            lsi_session_set_status(session, 500);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }
    }

    /* R-02: Snapshot full Early -> Main handoff identity (unsigned mode with TTL > 0;
     * signed mode always re-verifies live trust roots and signatures in on_uri_map). */
    if (want_handoff && plan->policy_sign_mode == POLICY_SIGN_OFF) {
        (void)htaccess_req_ctx_store_early_handoff_ex(
            rctx, plan, uri, uri_len, doc_root, doc_root_len, orig_tdir, orig_tdir_len,
            plan->ctx_hash, plan->policy_epoch, &tdir_info.tdir_st, tdir_info.has_tdir_st,
            tdir_info.is_dir);
    }

    htaccess_active_plan_pop(prev_re_ctx, prev_re_fn);
    htaccess_dir_plan_release(plan);
    lht_scratch_release(sc);
    return LSI_OK;
}

/**
 * Re-evaluate target URI & target directory .htaccess after an internal URI
 * mutation (RewriteRule, FallbackResource, DirectoryIndex, dynamic ErrorDocument).
 * OLS downgrades LSI_URL_REDIRECT_INTERNAL during URI_MAP to LSI_URL_REWRITE and
 * does NOT re-invoke on_uri_map, so mod_htaccess must resolve and enforce the
 * target directory's security & response directives directly.
 */
/* Returns: 1 = internally redirected to next hop, -1 = terminated response (LSI_DENY), 0 = done */
static int exec_hop_post_rewrite_routes(lsi_session_t *session, const char *doc_root,
                                        int doc_root_len, const char *cur_tdir,
                                        const htaccess_directive_t *cur_dirs, const char *cur_uri,
                                        int cur_len, int idx_state, int run_disabled_php_check,
                                        char *pre_di_uri, int *io_fb_used, int *io_ed_used)
{
    int hop_php_pi = -1;
    int hop_is_dir =
        uri_is_dir_on_disk(session, doc_root, doc_root_len, cur_uri, cur_len, &hop_php_pi);
    const char *nq = (const char *)memchr(cur_uri, '?', (size_t)cur_len);
    int nplain_len = nq ? (int)(nq - cur_uri) : cur_len;
    int dr_clean = doc_root_len;
    while (dr_clean > 0 && doc_root[dr_clean - 1] == '/')
        dr_clean--;

    /* 1. FallbackResource on missing non-directory targets */
    if (!hop_is_dir && !(io_fb_used && *io_fb_used) && !(io_ed_used && *io_ed_used)) {
        const htaccess_directive_t *fallback = NULL;
        for (const htaccess_directive_t *d = cur_dirs; d; d = d->next) {
            if (d->type == DIR_FALLBACK_RESOURCE)
                fallback = d;
        }
        if (fallback && fallback->value && strcasecmp(fallback->value, "disabled") != 0 &&
            fallback->value[0] == '/' && fallback->value[1] != '/' && fallback->value[1] != '\\' &&
            !strchr(fallback->value, '\r') && !strchr(fallback->value, '\n') &&
            !strstr(fallback->value, "..")) {
            const char *fq = strchr(fallback->value, '?');
            size_t fplen = fq ? (size_t)(fq - fallback->value) : strlen(fallback->value);
            if (!(fplen == (size_t)nplain_len && memcmp(fallback->value, cur_uri, fplen) == 0)) {
                char *phys_path = (char *)malloc(4096);
                if (phys_path) {
                    int pn = snprintf(phys_path, 4096, "%.*s%.*s", dr_clean, doc_root, nplain_len,
                                      cur_uri);
                    int exists =
                        (pn > 0 && pn < 4096) ? idx_regular_file_exists(session, phys_path) : 1;
                    free(phys_path);
                    if (!exists && check_php_path_info_cached(session, doc_root, doc_root_len,
                                                              cur_uri, cur_len, &hop_php_pi)) {
                        exists = 1;
                    }
                    if (!exists) {
                        int vlen = (int)strlen(fallback->value);
                        if (lsi_session_set_uri_internal(session, fallback->value, vlen) ==
                            LSI_OK) {
                            if (io_fb_used)
                                *io_fb_used = 1;
                            return 1;
                        }
                    }
                }
            }
        }
    }

    /* 2. DirectoryIndex & Options -Indexes */
    if (hop_is_dir) {
        if (run_disabled_php_check &&
            dir_resolves_to_disabled_php_index(session, cur_tdir, cur_uri, cur_len, cur_dirs)) {
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            return -1;
        }
        int pre_ok = (pre_di_uri && cur_len < 4096);
        if (pre_ok) {
            memcpy(pre_di_uri, cur_uri, (size_t)cur_len);
            pre_di_uri[cur_len] = '\0';
        }
        int di_found = 0;
        for (const htaccess_directive_t *d = find_effective_di_start(cur_dirs); d; d = d->next) {
            if (d->type == DIR_DIRECTORY_INDEX) {
                int di_rc = exec_directory_index(session, d, cur_tdir);
                if (di_rc > 0) {
                    di_found = 1;
                    break;
                } else if (di_rc == LSI_ERROR) {
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    return -1;
                } else if (di_has_disabled_token(d->value)) {
                    break;
                }
            }
        }
        if (di_found) {
            int post_len = 0;
            const char *post_uri = lsi_session_get_uri(session, &post_len);
            if (!pre_ok || !post_uri || post_len != cur_len ||
                memcmp(post_uri, pre_di_uri, (size_t)cur_len) != 0) {
                return 1;
            }
        } else if (idx_state < 0 && !directory_has_common_index(session, cur_tdir)) {
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            return -1;
        }
        return 0;
    }

    /* 3. ErrorDocument 404 on missing non-directory targets */
    if (!(io_ed_used && *io_ed_used) && nplain_len > 0 && cur_uri[nplain_len - 1] != '/') {
        int file_missing = 0;
        char *phys_path = (char *)malloc(4096);
        if (phys_path) {
            int pn = snprintf(phys_path, 4096, "%.*s%.*s", dr_clean, doc_root, nplain_len, cur_uri);
            if (pn > 0 && pn < 4096 && !idx_regular_file_exists(session, phys_path) &&
                !check_php_path_info_cached(session, doc_root, doc_root_len, cur_uri, cur_len,
                                            &hop_php_pi)) {
                file_missing = 1;
            }
            free(phys_path);
        }
        if (file_missing) {
            for (const htaccess_directive_t *d = cur_dirs; d; d = d->next) {
                if (d->type != DIR_ERROR_DOCUMENT || d->data.error_doc.error_code != 404 ||
                    !d->value)
                    continue;
                const char *val = d->value;
                int vlen = (int)strlen(val);
                if (strncasecmp(val, "http://", 7) == 0 || strncasecmp(val, "https://", 8) == 0) {
                    if (!memchr(val, '\r', (size_t)vlen) && !memchr(val, '\n', (size_t)vlen)) {
                        lsi_session_set_status(session, 302);
                        lsi_session_set_resp_header(session, "Location", 8, val, vlen);
                        lsi_session_end_resp(session);
                        return -1;
                    }
                } else if (val[0] == '/') {
                    const char *evq = strchr(val, '?');
                    size_t evplen = evq ? (size_t)(evq - val) : (size_t)vlen;
                    if (val[1] == '/' || val[1] == '\\' || memmem(val, evplen, "..", 2) != NULL ||
                        memchr(val, '\r', (size_t)vlen) || memchr(val, '\n', (size_t)vlen)) {
                        break;
                    }
                    if (errordoc_is_dynamic_or_sensitive(val)) {
                        if (uri_has_php_extension(val, vlen) &&
                            !uri_has_dot_ht_segment(val, vlen)) {
                            const char *vq = strchr(val, '?');
                            size_t vplen = vq ? (size_t)(vq - val) : (size_t)vlen;
                            if (!(vplen == (size_t)nplain_len &&
                                  memcmp(val, cur_uri, vplen) == 0) &&
                                lsi_session_set_uri_internal(session, val, vlen) == LSI_OK) {
                                if (io_ed_used)
                                    *io_ed_used = 1;
                                return 1;
                            }
                        }
                        break;
                    }
                    char *fbuf = (char *)malloc(65536);
                    if (fbuf) {
                        ssize_t n =
                            read_confined_static_errordoc(doc_root, doc_root_len, val, fbuf, 65536);
                        if (n > 0) {
                            lsi_session_set_status(session, 404);
                            lsi_session_set_resp_content_type(session, "text/html", 9);
                            lsi_session_set_resp_body(session, fbuf, (int)n);
                            free(fbuf);
                            lsi_session_end_resp(session);
                            return -1;
                        }
                        free(fbuf);
                    }
                } else if (val[0] == '"' || val[0] == '\'') {
                    char qch = val[0];
                    const char *text = val + 1;
                    int tlen = vlen - 1;
                    if (tlen > 0 && text[tlen - 1] == qch)
                        tlen--;
                    if (tlen > 0) {
                        lsi_session_set_status(session, 404);
                        lsi_session_set_resp_body(session, text, tlen);
                        lsi_session_end_resp(session);
                        return -1;
                    }
                }
                break;
            }
        }
    }

    return 0;
}

static int finalize_internal_uri_change(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                                        const char *doc_root, int doc_root_len,
                                        const char *client_ip, int ip_len, const char *http_method,
                                        char **target_dir_io, const htaccess_dir_plan_t **plan_io,
                                        int cur_follow_symlinks, int init_fb_used, int init_ed_used)
{
    if (!rctx)
        rctx = htaccess_req_ctx_get(session, 1);
    char *dec = (char *)malloc(8192);
    char *pre_di_uri = dec ? (dec + 4096) : NULL;
    if (!rctx || !dec) {
        free(dec);
        lsi_session_set_status(session, 500);
        lsi_session_end_resp(session);
        free(*target_dir_io);
        *target_dir_io = NULL;
        htaccess_dir_plan_release(*plan_io);
        *plan_io = NULL;
        return LSI_DENY;
    }

    const void *hop_prev_ctx = NULL;
    htre_sidecar_lookup_fn hop_prev_fn = NULL;
    int hop_pushed = 0;
#define HOP_REBIND_PLAN(p)                                                                         \
    do {                                                                                           \
        if (hop_pushed)                                                                            \
            htaccess_active_plan_pop(hop_prev_ctx, hop_prev_fn);                                   \
        htaccess_active_plan_push((p), &hop_prev_ctx, &hop_prev_fn);                               \
        hop_pushed = 1;                                                                            \
    } while (0)
#define HOP_POP_PLAN()                                                                             \
    do {                                                                                           \
        if (hop_pushed) {                                                                          \
            htaccess_active_plan_pop(hop_prev_ctx, hop_prev_fn);                                   \
            hop_pushed = 0;                                                                        \
        }                                                                                          \
    } while (0)

    HOP_REBIND_PLAN(*plan_io);

    int follow_state = cur_follow_symlinks;
    int fb_used = init_fb_used;
    int ed_used = init_ed_used;

    for (int hop = 0; hop < MAX_INTERNAL_URI_HOPS; hop++) {
        int new_len = 0;
        const char *new_uri = lsi_session_get_uri(session, &new_len);
        if (!new_uri || new_len <= 0)
            break;

        int new_di = 0;
        if (decode_and_check_uri_guards(session, new_uri, new_len, new_uri, new_len, dec, 4096,
                                        &new_di) != 0) {
            HOP_POP_PLAN();
            free(dec);
            free(*target_dir_io);
            *target_dir_io = NULL;
            htaccess_dir_plan_release(*plan_io);
            *plan_io = NULL;
            return LSI_DENY;
        }

        lht_worker_scratch_t *hop_sc = lht_scratch_acquire();
        if (!hop_sc) {
            HOP_POP_PLAN();
            lsi_session_set_status(session, 500);
            lsi_session_end_resp(session);
            free(dec);
            free(*target_dir_io);
            *target_dir_io = NULL;
            htaccess_dir_plan_release(*plan_io);
            *plan_io = NULL;
            return LSI_DENY;
        }
        int new_tdir_len =
            build_target_dir_buf(doc_root, doc_root_len, new_uri, new_len, hop_sc->target_dir,
                                 sizeof(hop_sc->target_dir), hop_sc);
        if (new_tdir_len < 0) {
            lht_scratch_release(hop_sc);
            HOP_POP_PLAN();
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            free(dec);
            free(*target_dir_io);
            *target_dir_io = NULL;
            htaccess_dir_plan_release(*plan_io);
            *plan_io = NULL;
            return LSI_DENY;
        }

        if (*target_dir_io && strcmp(hop_sc->target_dir, *target_dir_io) == 0) {
            lht_scratch_release(hop_sc);
            if (htaccess_env_snap_restore(session, rctx) != 0) {
                HOP_POP_PLAN();
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                htaccess_dir_plan_release(*plan_io);
                *plan_io = NULL;
                return LSI_DENY;
            }
            const htaccess_dir_plan_t *cur_plan = *plan_io;
            const htaccess_directive_t *cur_dirs = cur_plan ? cur_plan->directives : NULL;
            if (cur_dirs) {
                /* Always reset per-request <If> latch on same-dir internal hop (R-04). */
                if (htaccess_req_ctx_if_latch_reset(rctx, cur_plan) != 0 ||
                    eval_scope_cond_env(session, rctx, cur_dirs, new_uri, new_len, dec, new_di) !=
                        0) {
                    HOP_POP_PLAN();
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    if (rctx && rctx->if_latched_plan == *plan_io)
                        (void)htaccess_req_ctx_if_latch_reset(rctx, NULL);
                    htaccess_dir_plan_release(*plan_io);
                    *plan_io = NULL;
                    return LSI_DENY;
                }
                auth_cfg_t same_auth_cfg;
                auth_collect_config(cur_dirs, NULL, &same_auth_cfg);
                if (cur_plan && (cur_plan->feature_mask & LHT_FEAT_EDGE_AUTH)) {
                    if (exec_edge_auth(session, rctx, cur_dirs, new_uri, new_len, dec, new_di,
                                       http_method, *target_dir_io, 1) != LSI_OK) {
                        HOP_POP_PLAN();
                        lsi_session_end_resp(session);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_dir_plan_release(*plan_io);
                        *plan_io = NULL;
                        return LSI_DENY;
                    }
                }
                int auth_failed = 0;
                if (eval_scope_acl_and_auth(session, cur_dirs, client_ip, &same_auth_cfg,
                                            &auth_failed)) {
                    if (auth_failed && client_ip && ip_len > 0)
                        exec_brute_force(session, cur_dirs, client_ip, BF_COUNT_ALWAYS);
                    HOP_POP_PLAN();
                    lsi_session_end_resp(session);
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_dir_plan_release(*plan_io);
                    *plan_io = NULL;
                    return LSI_DENY;
                }
                if (eval_files_acl_gates(session, new_uri, new_len, dec, new_di, client_ip, ip_len,
                                         cur_dirs, &same_auth_cfg) != 0) {
                    HOP_POP_PLAN();
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_dir_plan_release(*plan_io);
                    *plan_io = NULL;
                    return LSI_DENY;
                }
                for (const htaccess_directive_t *d = cur_dirs; d; d = d->next) {
                    if ((d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) && http_method &&
                        limit_should_exec(d, http_method)) {
                        int lim_auth = 0;
                        if (container_acl_denies(d->data.limit.children, session, client_ip,
                                                 &same_auth_cfg, &lim_auth)) {
                            if (lim_auth && client_ip && ip_len > 0)
                                exec_brute_force(session, cur_dirs, client_ip, BF_COUNT_ALWAYS);
                            HOP_POP_PLAN();
                            lsi_session_end_resp(session);
                            free(dec);
                            free(*target_dir_io);
                            *target_dir_io = NULL;
                            htaccess_dir_plan_release(*plan_io);
                            *plan_io = NULL;
                            return LSI_DENY;
                        }
                    }
                }
                {
                    const htaccess_directive_t *scan = cur_dirs;
                    while (scan) {
                        if (scan->type == DIR_IF) {
                            int has_acl = 0;
                            for (const htaccess_directive_t *c = scan;
                                 c && (c == scan || c->type == DIR_ELSEIF || c->type == DIR_ELSE);
                                 c = c->next) {
                                if (container_has_acl_or_auth(c->data.if_block.children)) {
                                    has_acl = 1;
                                    break;
                                }
                            }
                            if (!has_acl && htaccess_req_ctx_if_latch_get(rctx, scan) == 0) {
                                const htaccess_directive_t *c = scan->next;
                                while (c && (c->type == DIR_ELSEIF || c->type == DIR_ELSE))
                                    c = c->next;
                                scan = c;
                                continue;
                            }
                            const htaccess_directive_t *after = NULL;
                            int if_err = 0;
                            const htaccess_directive_t *chosen =
                                select_req_if_branch(session, scan, &after, &if_err);
                            if (if_err) {
                                HOP_POP_PLAN();
                                lsi_session_set_status(session, 500);
                                lsi_session_end_resp(session);
                                free(dec);
                                free(*target_dir_io);
                                *target_dir_io = NULL;
                                htaccess_dir_plan_release(*plan_io);
                                *plan_io = NULL;
                                return LSI_DENY;
                            }
                            if (chosen) {
                                int if_auth = 0;
                                if (container_acl_denies(chosen->data.if_block.children, session,
                                                         client_ip, &same_auth_cfg, &if_auth)) {
                                    if (if_auth && client_ip && ip_len > 0)
                                        exec_brute_force(session, cur_dirs, client_ip,
                                                         BF_COUNT_ALWAYS);
                                    HOP_POP_PLAN();
                                    lsi_session_end_resp(session);
                                    free(dec);
                                    free(*target_dir_io);
                                    *target_dir_io = NULL;
                                    htaccess_dir_plan_release(*plan_io);
                                    *plan_io = NULL;
                                    return LSI_DENY;
                                }
                            }
                            scan = after;
                        } else {
                            scan = scan->next;
                        }
                    }
                }
                if (eval_php_and_dir_target_gates(session, doc_root, doc_root_len, *target_dir_io,
                                                  new_uri, new_len, dec, new_di, cur_dirs,
                                                  follow_state, 1) != 0) {
                    HOP_POP_PLAN();
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_dir_plan_release(*plan_io);
                    *plan_io = NULL;
                    return LSI_DENY;
                }
                /* Enforce BruteForceProtectPath & URI-conditional BotChallenge on same-dir hops */
                int same_bf_challenge = 0;
                int same_bf_drop = 0;
                if (client_ip && ip_len > 0) {
                    int bf_rc = exec_brute_force(session, cur_dirs, client_ip, BF_COUNT_POST);
                    if (bf_rc == LSI_ERROR) {
                        HOP_POP_PLAN();
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_dir_plan_release(*plan_io);
                        *plan_io = NULL;
                        return LSI_DENY;
                    }
                    if (bf_rc == BF_CHALLENGE_REQUIRED) {
                        same_bf_challenge = 1;
                    } else if (bf_rc == BF_CHALLENGE_DROP_REQUIRED) {
                        same_bf_challenge = 1;
                        same_bf_drop = 1;
                    }
                }
                if (same_bf_challenge || (!(rctx && rctx->challenge_early_passed) &&
                                          scope_has_uri_bot_challenge(cur_dirs))) {
                    bc_gate_input_t bc_in = {
                        BC_PHASE_EARLY, 0, same_bf_challenge, same_bf_drop, 0,
                    };
                    int bc_rc = exec_bot_challenge_gate(session, cur_dirs, *target_dir_io, &bc_in);
                    if (bc_rc == BC_OFF && same_bf_challenge) {
                        lsi_session_set_status(session, 403);
                        if (same_bf_drop)
                            lsi_session_add_resp_header(session, "Connection", 10, "close", 5);
                        HOP_POP_PLAN();
                        lsi_session_end_resp(session);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_dir_plan_release(*plan_io);
                        *plan_io = NULL;
                        return LSI_DENY;
                    }
                    if (bc_rc == BC_CHALLENGE || bc_rc == BC_REDIRECT || bc_rc == BC_DENY) {
                        HOP_POP_PLAN();
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_dir_plan_release(*plan_io);
                        *plan_io = NULL;
                        return LSI_DENY;
                    }
                    if (bc_rc == BC_ALTCHA_WAIT_BODY) {
                        HOP_POP_PLAN();
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        const htaccess_dir_plan_t *store_p = *plan_io;
                        *plan_io = NULL;
                        return req_cache_store_plan_or_deny(session, store_p);
                    }
                }
                {
                    const htaccess_directive_t *scan = cur_dirs;
                    while (scan) {
                        if (scan->type == DIR_IF) {
                            int term = eval_if_chain(session, &scan, exec_if_child_request);
                            if (term < 0) {
                                HOP_POP_PLAN();
                                lsi_session_set_status(session, 500);
                                lsi_session_end_resp(session);
                                free(dec);
                                free(*target_dir_io);
                                *target_dir_io = NULL;
                                htaccess_dir_plan_release(*plan_io);
                                *plan_io = NULL;
                                return LSI_DENY;
                            }
                            if (term > 0) {
                                HOP_POP_PLAN();
                                free(dec);
                                free(*target_dir_io);
                                *target_dir_io = NULL;
                                const htaccess_dir_plan_t *store_p = *plan_io;
                                *plan_io = NULL;
                                return req_cache_store_plan_or_deny(session, store_p);
                            }
                        } else {
                            scan = scan->next;
                        }
                    }
                }
                int same_idx_state = rctx ? rctx->indexes_state : 0;
                int same_route_rc = exec_hop_post_rewrite_routes(
                    session, doc_root, doc_root_len, *target_dir_io, cur_dirs, new_uri, new_len,
                    same_idx_state, 0, pre_di_uri, &fb_used, &ed_used);
                if (same_route_rc < 0) {
                    HOP_POP_PLAN();
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_dir_plan_release(*plan_io);
                    *plan_io = NULL;
                    return LSI_DENY;
                }
                if (same_route_rc > 0) {
                    if (hop + 1 >= MAX_INTERNAL_URI_HOPS) {
                        HOP_POP_PLAN();
                        lsi_session_set_status(session, 500);
                        lsi_session_end_resp(session);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_dir_plan_release(*plan_io);
                        *plan_io = NULL;
                        return LSI_DENY;
                    }
                    continue;
                }
            }
            break;
        }

        char *new_tdir = strdup(hop_sc->target_dir);
        lht_scratch_release(hop_sc);
        if (!new_tdir) {
            HOP_POP_PLAN();
            htaccess_dir_plan_release(*plan_io);
            *plan_io = NULL;
            req_cache_clear(session);
            free(*target_dir_io);
            *target_dir_io = NULL;
            free(dec);
            lsi_session_set_status(session, 500);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }

        int dw_err = 0;
        const htaccess_dir_plan_t *new_plan =
            htaccess_dirwalk_plan_get(session, doc_root, new_tdir, &dw_err);
        if (dw_err != 0) {
            HOP_POP_PLAN();
            htaccess_dir_plan_release(new_plan);
            htaccess_dir_plan_release(*plan_io);
            *plan_io = NULL;
            req_cache_clear(session);
            free(new_tdir);
            free(*target_dir_io);
            *target_dir_io = NULL;
            free(dec);
            lsi_session_set_status(session, 500);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }

        const htaccess_dir_plan_t *prev_plan = *plan_io;
        const htaccess_directive_t *prev_dirs = prev_plan ? prev_plan->directives : NULL;
        char *prev_tdir = *target_dir_io;
        *plan_io = new_plan;
        *target_dir_io = new_tdir;
        HOP_REBIND_PLAN(new_plan);
        const htaccess_directive_t *new_dirs = new_plan ? new_plan->directives : NULL;

        if (htaccess_env_snap_restore(session, rctx) != 0) {
            HOP_POP_PLAN();
            htaccess_dir_plan_release(prev_plan);
            free(prev_tdir);
            htaccess_dir_plan_release(*plan_io);
            *plan_io = NULL;
            req_cache_clear(session);
            free(*target_dir_io);
            *target_dir_io = NULL;
            free(dec);
            lsi_session_set_status(session, 500);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }

        if (!new_dirs) {
            int empty_is_dir =
                uri_is_dir_on_disk(session, doc_root, doc_root_len, new_uri, new_len, NULL);
            HOP_POP_PLAN();
            htaccess_dir_plan_release(prev_plan);
            free(prev_tdir);
            htaccess_dir_plan_release(*plan_io);
            *plan_io = NULL;
            if (rctx && rctx->vb_envs_exported)
                clear_verified_bot_session_envs(session, rctx);
            if (rctx && rctx->ai_envs_exported)
                clear_ai_policy_session_envs(session, rctx);
            req_cache_clear(session);
            if (empty_is_dir && dir_resolves_to_disabled_php_index(session, *target_dir_io, new_uri,
                                                                   new_len, NULL)) {
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                free(*target_dir_io);
                *target_dir_io = NULL;
                free(dec);
                return LSI_DENY;
            }
            if (rctx) {
                rctx->indexes_state = 0;
                rctx->uri_map_ended_on_dir = empty_is_dir ? 1 : 0;
                if (empty_is_dir) {
                    htaccess_req_ctx_set_uri_map_tdir(rctx, *target_dir_io);
                    *target_dir_io = NULL;
                } else {
                    htaccess_req_ctx_set_uri_map_tdir(rctx, NULL);
                }
            }
            free(*target_dir_io);
            *target_dir_io = NULL;
            free(dec);
            return LSI_OK;
        }

        int dest_new_rw_scope = rewrite_scope_changed(prev_dirs, new_dirs);
        int dest_new_bc = bot_challenge_scope_changed(prev_dirs, new_dirs);

        /* (1) Re-evaluate VerifiedBot scope for the rewritten target directory */
        if ((new_plan->feature_mask & LHT_FEAT_VERIFIED_BOT) && verified_bot_is_active(new_dirs)) {
            if (rctx)
                rctx->vb_response_lock = 1;
            vb_eval_opts_t vb_opts = {
                .bundle_path_override = NULL,
                .trusted_proxies_override = NULL,
                .now_override = 0,
                .reputation_fn = bc_peek_reputation_and_clearance,
                .replay_fn = shm_atomic_vb_replay_insert,
                .sim_http_fails = 0,
                .sim_challenge_fails = 0,
                .sim_pow_cleared = 0,
                .sim_ip_blocked = 0,
            };
            if (!rctx ||
                exec_verified_bot_evaluate(session, new_dirs, &vb_opts, &rctx->vb_eval) != 0) {
                HOP_POP_PLAN();
                htaccess_dir_plan_release(prev_plan);
                free(prev_tdir);
                if (rctx) {
                    rctx->ai_self_responded = 1;
                    rctx->ai_headers_applied = 1;
                    rctx->vb_eval.headers_applied = 1;
                }
                lsi_session_set_status(session, 500);
                lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
                lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache",
                                            8);
                lsi_session_end_resp(session);
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                htaccess_dir_plan_release(*plan_io);
                *plan_io = NULL;
                return LSI_DENY;
            }
            rctx->vb_envs_exported = 1;
        } else if (rctx && (rctx->vb_eval.active || rctx->vb_envs_exported)) {
            clear_verified_bot_session_envs(session, rctx);
        }

        /* (2) AIPolicy Stage 1 */
        int dest_ai_active =
            (new_plan->feature_mask & LHT_FEAT_AI_POLICY) && ai_policy_has_any_directive(new_dirs);
        if (dest_ai_active) {
            if (!rctx || exec_ai_policy_classify_ex(session, new_dirs, &rctx->vb_eval,
                                                    &rctx->ai_eval) != 0) {
                HOP_POP_PLAN();
                htaccess_dir_plan_release(prev_plan);
                free(prev_tdir);
                if (rctx) {
                    rctx->ai_self_responded = 1;
                    rctx->ai_headers_applied = 1;
                }
                lsi_session_set_status(session, 500);
                lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
                lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache",
                                            8);
                lsi_session_end_resp(session);
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                if (rctx && rctx->if_latched_plan == *plan_io)
                    (void)htaccess_req_ctx_if_latch_reset(rctx, NULL);
                htaccess_dir_plan_release(*plan_io);
                *plan_io = NULL;
                return LSI_DENY;
            }
            rctx->ai_envs_exported = 1;
        } else if (rctx && (rctx->ai_eval.active || rctx->ai_envs_exported)) {
            clear_ai_policy_session_envs(session, rctx);
        }

        /* (3) SetEnvIf / BrowserMatch / <If>-env in target directory BEFORE ACLs (always reset
         * latch) */
        if (htaccess_req_ctx_if_latch_reset(rctx, new_plan) != 0 ||
            ((new_plan->feature_mask & LHT_FEAT_COND_ENV_ANY) &&
             eval_scope_cond_env(session, rctx, new_dirs, new_uri, new_len, dec, new_di) != 0)) {
            HOP_POP_PLAN();
            htaccess_dir_plan_release(prev_plan);
            free(prev_tdir);
            lsi_session_set_status(session, 500);
            lsi_session_end_resp(session);
            free(dec);
            free(*target_dir_io);
            *target_dir_io = NULL;
            if (rctx && rctx->if_latched_plan == *plan_io)
                (void)htaccess_req_ctx_if_latch_reset(rctx, NULL);
            htaccess_dir_plan_release(*plan_io);
            *plan_io = NULL;
            return LSI_DENY;
        }

        /* (4) Destination Edge Auth, ACLs, Auth, <Files>/<FilesMatch>, <Limit>, <If> ACL,
         * disabled-PHP */
        if (new_plan->feature_mask & LHT_FEAT_EDGE_AUTH) {
            if (exec_edge_auth(session, rctx, new_dirs, new_uri, new_len, dec, new_di, http_method,
                               *target_dir_io, 1) != LSI_OK) {
                HOP_POP_PLAN();
                htaccess_dir_plan_release(prev_plan);
                free(prev_tdir);
                lsi_session_end_resp(session);
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                if (rctx && rctx->if_latched_plan == *plan_io)
                    (void)htaccess_req_ctx_if_latch_reset(rctx, NULL);
                htaccess_dir_plan_release(*plan_io);
                *plan_io = NULL;
                return LSI_DENY;
            }
        }
        auth_cfg_t top_auth_cfg;
        auth_collect_config(new_dirs, NULL, &top_auth_cfg);
        {
            int auth_failed = 0;
            if ((new_plan->feature_mask & (LHT_FEAT_ACL | LHT_FEAT_REQUIRE | LHT_FEAT_AUTH)) &&
                eval_scope_acl_and_auth(session, new_dirs, client_ip, &top_auth_cfg,
                                        &auth_failed)) {
                HOP_POP_PLAN();
                htaccess_dir_plan_release(prev_plan);
                free(prev_tdir);
                if (auth_failed && client_ip && ip_len > 0)
                    exec_brute_force(session, new_dirs, client_ip, BF_COUNT_ALWAYS);
                lsi_session_end_resp(session);
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                if (rctx && rctx->if_latched_plan == *plan_io)
                    (void)htaccess_req_ctx_if_latch_reset(rctx, NULL);
                htaccess_dir_plan_release(*plan_io);
                *plan_io = NULL;
                return LSI_DENY;
            }
        }

        if ((new_plan->feature_mask & (LHT_FEAT_FILES | LHT_FEAT_FILES_MATCH)) &&
            eval_files_acl_gates(session, new_uri, new_len, dec, new_di, client_ip, ip_len,
                                 new_dirs, &top_auth_cfg) != 0) {
            HOP_POP_PLAN();
            htaccess_dir_plan_release(prev_plan);
            free(prev_tdir);
            free(dec);
            free(*target_dir_io);
            *target_dir_io = NULL;
            if (rctx && rctx->if_latched_plan == *plan_io)
                (void)htaccess_req_ctx_if_latch_reset(rctx, NULL);
            htaccess_dir_plan_release(*plan_io);
            *plan_io = NULL;
            return LSI_DENY;
        }

        if (new_plan->feature_mask & LHT_FEAT_LIMIT) {
            for (const htaccess_directive_t *d = new_dirs; d; d = d->next) {
                if ((d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) && http_method &&
                    limit_should_exec(d, http_method)) {
                    int auth_failed = 0;
                    if (container_acl_denies(d->data.limit.children, session, client_ip,
                                             &top_auth_cfg, &auth_failed)) {
                        HOP_POP_PLAN();
                        htaccess_dir_plan_release(prev_plan);
                        free(prev_tdir);
                        if (auth_failed && client_ip && ip_len > 0)
                            exec_brute_force(session, new_dirs, client_ip, BF_COUNT_ALWAYS);
                        lsi_session_end_resp(session);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        if (rctx && rctx->if_latched_plan == *plan_io)
                            (void)htaccess_req_ctx_if_latch_reset(rctx, NULL);
                        htaccess_dir_plan_release(*plan_io);
                        *plan_io = NULL;
                        return LSI_DENY;
                    }
                }
            }
        }

        if (new_plan->feature_mask & LHT_FEAT_IF) {
            const htaccess_directive_t *scan = new_dirs;
            while (scan) {
                if (scan->type == DIR_IF) {
                    int has_acl = 0;
                    for (const htaccess_directive_t *c = scan;
                         c && (c == scan || c->type == DIR_ELSEIF || c->type == DIR_ELSE);
                         c = c->next) {
                        if (container_has_acl_or_auth(c->data.if_block.children)) {
                            has_acl = 1;
                            break;
                        }
                    }
                    if (!has_acl && htaccess_req_ctx_if_latch_get(rctx, scan) == 0) {
                        const htaccess_directive_t *c = scan->next;
                        while (c && (c->type == DIR_ELSEIF || c->type == DIR_ELSE))
                            c = c->next;
                        scan = c;
                        continue;
                    }
                    const htaccess_directive_t *after = NULL;
                    int if_err = 0;
                    const htaccess_directive_t *chosen =
                        select_req_if_branch(session, scan, &after, &if_err);
                    if (if_err) {
                        HOP_POP_PLAN();
                        htaccess_dir_plan_release(prev_plan);
                        free(prev_tdir);
                        lsi_session_set_status(session, 500);
                        lsi_session_end_resp(session);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        if (rctx && rctx->if_latched_plan == *plan_io)
                            (void)htaccess_req_ctx_if_latch_reset(rctx, NULL);
                        htaccess_dir_plan_release(*plan_io);
                        *plan_io = NULL;
                        return LSI_DENY;
                    }
                    if (chosen) {
                        int auth_failed = 0;
                        if (container_acl_denies(chosen->data.if_block.children, session, client_ip,
                                                 &top_auth_cfg, &auth_failed)) {
                            HOP_POP_PLAN();
                            htaccess_dir_plan_release(prev_plan);
                            free(prev_tdir);
                            if (auth_failed && client_ip && ip_len > 0)
                                exec_brute_force(session, new_dirs, client_ip, BF_COUNT_ALWAYS);
                            lsi_session_end_resp(session);
                            free(dec);
                            free(*target_dir_io);
                            *target_dir_io = NULL;
                            if (rctx && rctx->if_latched_plan == *plan_io)
                                (void)htaccess_req_ctx_if_latch_reset(rctx, NULL);
                            htaccess_dir_plan_release(*plan_io);
                            *plan_io = NULL;
                            return LSI_DENY;
                        }
                    }
                    scan = after;
                } else {
                    scan = scan->next;
                }
            }
        }

        if (eval_php_and_dir_target_gates(session, doc_root, doc_root_len, *target_dir_io, new_uri,
                                          new_len, dec, new_di, new_dirs, 0,
                                          !dest_new_rw_scope) != 0) {
            HOP_POP_PLAN();
            htaccess_dir_plan_release(prev_plan);
            free(prev_tdir);
            free(dec);
            free(*target_dir_io);
            *target_dir_io = NULL;
            if (rctx && rctx->if_latched_plan == *plan_io)
                (void)htaccess_req_ctx_if_latch_reset(rctx, NULL);
            htaccess_dir_plan_release(*plan_io);
            *plan_io = NULL;
            return LSI_DENY;
        }

        /* (5) RateLimit -> BruteForce -> AIPolicy Stage 2 -> Challenge Gate */
        int dest_rl_challenge = 0;
        if (new_plan->feature_mask & LHT_FEAT_RATE_LIMIT) {
            for (const htaccess_directive_t *d = new_dirs; d; d = d->next) {
                if (d->type == DIR_RATE_LIMIT && !ratelimit_present_in_prev(prev_dirs, d)) {
                    int rl_rc = exec_ratelimit_scoped(session, d, new_dirs);
                    if (rl_rc == RL_THROTTLED || rl_rc == RL_BANNED) {
                        HOP_POP_PLAN();
                        htaccess_dir_plan_release(prev_plan);
                        free(prev_tdir);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        if (rctx && rctx->if_latched_plan == *plan_io)
                            (void)htaccess_req_ctx_if_latch_reset(rctx, NULL);
                        htaccess_dir_plan_release(*plan_io);
                        *plan_io = NULL;
                        return LSI_DENY;
                    }
                    if (rl_rc == RL_CHALLENGE_REQUIRED) {
                        dest_rl_challenge = 1;
                        continue;
                    }
                    if (rl_rc != LSI_OK) {
                        HOP_POP_PLAN();
                        htaccess_dir_plan_release(prev_plan);
                        free(prev_tdir);
                        lsi_session_set_status(session, 403);
                        lsi_session_end_resp(session);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        if (rctx && rctx->if_latched_plan == *plan_io)
                            (void)htaccess_req_ctx_if_latch_reset(rctx, NULL);
                        htaccess_dir_plan_release(*plan_io);
                        *plan_io = NULL;
                        return LSI_DENY;
                    }
                }
            }
        }
        htaccess_dir_plan_release(prev_plan);
        free(prev_tdir);

        int dest_bf_challenge = 0;
        int dest_bf_drop = 0;
        if ((new_plan->feature_mask & LHT_FEAT_BRUTE_FORCE) && client_ip && ip_len > 0) {
            int bf_rc = exec_brute_force(session, new_dirs, client_ip, BF_COUNT_POST);
            if (bf_rc == LSI_ERROR) {
                HOP_POP_PLAN();
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                if (rctx && rctx->if_latched_plan == *plan_io)
                    (void)htaccess_req_ctx_if_latch_reset(rctx, NULL);
                htaccess_dir_plan_release(*plan_io);
                *plan_io = NULL;
                return LSI_DENY;
            }
            if (bf_rc == BF_CHALLENGE_REQUIRED) {
                dest_bf_challenge = 1;
            } else if (bf_rc == BF_CHALLENGE_DROP_REQUIRED) {
                dest_bf_challenge = 1;
                dest_bf_drop = 1;
            }
        }

        int dest_ai_challenge = 0;
        if (dest_ai_active) {
            int ai_rc = exec_ai_policy_enforce(session, &rctx->ai_eval);
            if (ai_rc == AI_POLICY_RC_DENY) {
                rctx->ai_self_responded = 1;
                rctx->ai_headers_applied = 1;
                HOP_POP_PLAN();
                lsi_session_end_resp(session);
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                if (rctx && rctx->if_latched_plan == *plan_io)
                    (void)htaccess_req_ctx_if_latch_reset(rctx, NULL);
                htaccess_dir_plan_release(*plan_io);
                *plan_io = NULL;
                return LSI_DENY;
            }
            if (ai_rc == AI_POLICY_RC_CHALLENGE)
                dest_ai_challenge = 1;
        }

        if (dest_new_bc || dest_rl_challenge || dest_bf_challenge || dest_ai_challenge ||
            ((new_plan->feature_mask & LHT_FEAT_BOT_CHALLENGE) &&
             !(rctx && rctx->challenge_early_passed) && scope_has_uri_bot_challenge(new_dirs))) {
            if (dest_new_bc && rctx)
                rctx->challenge_early_passed = 0;
            bc_gate_input_t bc_in = {
                BC_PHASE_EARLY, dest_rl_challenge, dest_bf_challenge,
                dest_bf_drop,   dest_ai_challenge,
            };
            int bc_rc = exec_bot_challenge_gate(session, new_dirs, *target_dir_io, &bc_in);
            if (bc_rc == BC_OFF) {
                if (dest_bf_challenge || dest_ai_challenge) {
                    lsi_session_set_status(session, 403);
                    if (dest_ai_challenge && rctx) {
                        if (!rctx->ai_headers_applied) {
                            exec_ai_policy_apply_resp_headers(session, &rctx->ai_eval);
                            rctx->ai_headers_applied = 1;
                        }
                        rctx->ai_self_responded = 1;
                        lsi_session_set_resp_header(session, "Cache-Control", 13,
                                                    "private, no-store", 17);
                        lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25,
                                                    "no-cache", 8);
                    }
                    if (dest_bf_drop)
                        lsi_session_add_resp_header(session, "Connection", 10, "close", 5);
                    HOP_POP_PLAN();
                    lsi_session_end_resp(session);
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_dir_plan_release(*plan_io);
                    *plan_io = NULL;
                    return LSI_DENY;
                }
                if (dest_rl_challenge) {
                    HOP_POP_PLAN();
                    lsi_session_set_status(session, 429);
                    lsi_session_end_resp(session);
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_dir_plan_release(*plan_io);
                    *plan_io = NULL;
                    return LSI_DENY;
                }
            }
            if (bc_rc == BC_CHALLENGE || bc_rc == BC_REDIRECT || bc_rc == BC_DENY) {
                if (dest_ai_challenge && rctx) {
                    if (!rctx->ai_headers_applied) {
                        exec_ai_policy_apply_resp_headers(session, &rctx->ai_eval);
                        rctx->ai_headers_applied = 1;
                    }
                    if (bc_rc == BC_DENY)
                        rctx->ai_self_responded = 1;
                }
                HOP_POP_PLAN();
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                htaccess_dir_plan_release(*plan_io);
                *plan_io = NULL;
                return LSI_DENY;
            }
            if (bc_rc == BC_ALTCHA_WAIT_BODY) {
                HOP_POP_PLAN();
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                const htaccess_dir_plan_t *store_p = *plan_io;
                *plan_io = NULL;
                return req_cache_store_plan_or_deny(session, store_p);
            }
        }

        /* (6) Request-phase SetEnv, PHP, RequestHeader, Options in target directory */
        follow_state = 0;
        int idx_state = 0;
        if (new_plan->feature_mask &
            (LHT_FEAT_SETENV | LHT_FEAT_PHP | LHT_FEAT_REQ_HEADER | LHT_FEAT_OPTIONS)) {
            for (const htaccess_directive_t *d = new_dirs; d; d = d->next) {
                if (d->type == DIR_SETENV) {
                    if (exec_setenv(session, d) != LSI_OK) {
                        HOP_POP_PLAN();
                        lsi_session_set_status(session, 500);
                        lsi_session_end_resp(session);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_dir_plan_release(*plan_io);
                        *plan_io = NULL;
                        return LSI_DENY;
                    }
                } else if (d->type == DIR_PHP_VALUE) {
                    if (exec_php_value(session, d) != LSI_OK) {
                        HOP_POP_PLAN();
                        lsi_session_set_status(session, 500);
                        lsi_session_end_resp(session);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_dir_plan_release(*plan_io);
                        *plan_io = NULL;
                        return LSI_DENY;
                    }
                } else if (d->type == DIR_PHP_FLAG) {
                    if (exec_php_flag(session, d) != LSI_OK) {
                        HOP_POP_PLAN();
                        lsi_session_set_status(session, 500);
                        lsi_session_end_resp(session);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_dir_plan_release(*plan_io);
                        *plan_io = NULL;
                        return LSI_DENY;
                    }
                } else if (d->type == DIR_PHP_ADMIN_VALUE) {
                    if (exec_php_admin_value(session, d) != LSI_OK) {
                        HOP_POP_PLAN();
                        lsi_session_set_status(session, 500);
                        lsi_session_end_resp(session);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_dir_plan_release(*plan_io);
                        *plan_io = NULL;
                        return LSI_DENY;
                    }
                } else if (d->type == DIR_PHP_ADMIN_FLAG) {
                    if (exec_php_admin_flag(session, d) != LSI_OK) {
                        HOP_POP_PLAN();
                        lsi_session_set_status(session, 500);
                        lsi_session_end_resp(session);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_dir_plan_release(*plan_io);
                        *plan_io = NULL;
                        return LSI_DENY;
                    }
                } else if (d->type == DIR_REQUEST_HEADER_SET || d->type == DIR_REQUEST_HEADER_UNSET)
                    exec_request_header(session, d);
                else if (d->type == DIR_OPTIONS) {
                    exec_options(session, d);
                    if (d->data.options.indexes != 0)
                        idx_state = d->data.options.indexes;
                    if (d->data.options.follow_symlinks != 0)
                        follow_state = d->data.options.follow_symlinks;
                }
            }
        }
        if (rctx)
            rctx->indexes_state = idx_state;

        if (follow_state < 0 &&
            (request_path_uses_symlink(doc_root, doc_root_len, new_uri, new_len) ||
             request_path_uses_symlink(doc_root, doc_root_len, dec, new_di))) {
            HOP_POP_PLAN();
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            free(dec);
            free(*target_dir_io);
            *target_dir_io = NULL;
            htaccess_dir_plan_release(*plan_io);
            *plan_io = NULL;
            return LSI_DENY;
        }

        /* <If> non-ACL request-phase in target directory */
        if (new_plan->feature_mask & LHT_FEAT_IF) {
            const htaccess_directive_t *scan = new_dirs;
            while (scan) {
                if (scan->type == DIR_IF) {
                    int term = eval_if_chain(session, &scan, exec_if_child_request);
                    if (term < 0) {
                        HOP_POP_PLAN();
                        lsi_session_set_status(session, 500);
                        lsi_session_end_resp(session);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_dir_plan_release(*plan_io);
                        *plan_io = NULL;
                        return LSI_DENY;
                    }
                    if (term > 0) {
                        HOP_POP_PLAN();
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        const htaccess_dir_plan_t *store_p = *plan_io;
                        *plan_io = NULL;
                        return req_cache_store_plan_or_deny(session, store_p);
                    }
                } else {
                    scan = scan->next;
                }
            }
        }
        if (rctx)
            idx_state = rctx->indexes_state;

        if (dest_new_rw_scope) {
            int sub_rw = exec_rewrite_rules(session, new_dirs);
            if (sub_rw >= 400 && sub_rw <= 599) {
                HOP_POP_PLAN();
                lsi_session_set_status(session, sub_rw);
                lsi_session_end_resp(session);
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                htaccess_dir_plan_release(*plan_io);
                *plan_io = NULL;
                return LSI_DENY;
            }
            if (sub_rw >= 300 && sub_rw <= 399) {
                HOP_POP_PLAN();
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                const htaccess_dir_plan_t *store_p = *plan_io;
                *plan_io = NULL;
                return req_cache_store_plan_or_deny(session, store_p);
            }
            if (new_plan->feature_mask & LHT_FEAT_BOT_CHALLENGE) {
                bc_gate_input_t late_in = {BC_PHASE_LATE, 0, 0, 0, 0};
                int late_rc = exec_bot_challenge_gate(session, new_dirs, *target_dir_io, &late_in);
                if (late_rc == BC_CHALLENGE || late_rc == BC_REDIRECT || late_rc == BC_DENY) {
                    HOP_POP_PLAN();
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_dir_plan_release(*plan_io);
                    *plan_io = NULL;
                    return LSI_DENY;
                }
            }
            if (sub_rw == 1) {
                if (hop + 1 >= MAX_INTERNAL_URI_HOPS) {
                    lsi_log(session, LSI_LOG_WARN,
                            "mod_htaccess: exceeded maximum internal rewrite hops (%d) — failing "
                            "closed (500)",
                            MAX_INTERNAL_URI_HOPS);
                    HOP_POP_PLAN();
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_dir_plan_release(*plan_io);
                    *plan_io = NULL;
                    return LSI_DENY;
                }
                continue;
            }
        }

        int cross_route_rc = exec_hop_post_rewrite_routes(
            session, doc_root, doc_root_len, *target_dir_io, new_dirs, new_uri, new_len, idx_state,
            1, pre_di_uri, &fb_used, &ed_used);
        if (cross_route_rc < 0) {
            HOP_POP_PLAN();
            free(dec);
            free(*target_dir_io);
            *target_dir_io = NULL;
            htaccess_dir_plan_release(*plan_io);
            *plan_io = NULL;
            return LSI_DENY;
        }
        if (cross_route_rc > 0) {
            if (hop + 1 >= MAX_INTERNAL_URI_HOPS) {
                lsi_log(session, LSI_LOG_WARN,
                        "mod_htaccess: exceeded maximum internal rewrite hops (%d) — failing "
                        "closed (500)",
                        MAX_INTERNAL_URI_HOPS);
                HOP_POP_PLAN();
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                htaccess_dir_plan_release(*plan_io);
                *plan_io = NULL;
                return LSI_DENY;
            }
            continue;
        }

        break;
    }

    HOP_POP_PLAN();
#undef HOP_REBIND_PLAN
#undef HOP_POP_PLAN

    if (rctx) {
        int end_len = 0;
        const char *end_uri = lsi_session_get_uri(session, &end_len);
        rctx->uri_map_ended_on_dir =
            (end_uri && end_len > 0 &&
             uri_is_dir_on_disk(session, doc_root, doc_root_len, end_uri, end_len, NULL))
                ? 1
                : 0;
        if (rctx->uri_map_ended_on_dir) {
            htaccess_req_ctx_set_uri_map_tdir(rctx, *target_dir_io);
            *target_dir_io = NULL;
        } else {
            htaccess_req_ctx_set_uri_map_tdir(rctx, NULL);
        }
    }
    free(dec);
    free(*target_dir_io);
    *target_dir_io = NULL;
    const htaccess_dir_plan_t *final_plan = *plan_io;
    *plan_io = NULL;
    return req_cache_store_plan_or_deny(session, final_plan);
}

/* Returns 1 when OLS HSPS_FILE_MAP diverted an unresolved directory request to
 * its built-in PHP autoindex script (e.g. stock OLS 1.7/1.8 `/_autoindex/default.php`
 * setting LS_AI_PATH or rewriting into `/_autoindex/...`). */
LHT_INTERNAL int uri_is_ols_autoindex(lsi_session_t *session, const char *uri, int uri_len,
                                      const char *dec, int dec_len)
{
    int ai_len = 0;
    const char *ai_path = lsi_session_get_env(session, "LS_AI_PATH", 10, &ai_len);
    if (ai_path && ai_len > 0)
        return 1;
    if (uri && uri_len >= 12 && strncasecmp(uri, "/_autoindex/", 12) == 0)
        return 1;
    if (dec && dec_len >= 12 && strncasecmp(dec, "/_autoindex/", 12) == 0)
        return 1;
    return 0;
}

LHT_INTERNAL int uri_maps_to_docroot_regular_file(lsi_session_t *session, const char *doc_root,
                                                  int doc_root_len, const char *uri, int plain_len)
{
    if (!session || !doc_root || doc_root_len <= 0 || !uri || plain_len <= 0)
        return 0;
    int dr_clean = doc_root_len;
    while (dr_clean > 0 && doc_root[dr_clean - 1] == '/')
        dr_clean--;
    char *phys = (char *)malloc(PATH_MAX);
    if (!phys)
        return 0;
    int n = snprintf(phys, PATH_MAX, "%.*s%s%.*s", dr_clean, doc_root, (uri[0] == '/') ? "" : "/",
                     plain_len, uri);
    int ok = 0;
    if (n > 0 && n < PATH_MAX && !path_has_dotdot_segment(phys))
        ok = idx_regular_file_exists(session, phys);
    free(phys);
    return ok;
}

static int on_uri_map(lsi_session_t *session)
{
    LHT_METRICS_INC(requests_total);

    int doc_root_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &doc_root_len);
    int uri_len = 0;
    const char *uri = lsi_session_get_uri(session, &uri_len);

    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 1);
    const htaccess_dir_plan_t *handoff_plan = NULL;
    lht_worker_scratch_t *sc = NULL;
    int tdir_len = -1;
    int tdir_is_dir = -1;

    if (rctx) {
        /* If the prior URI_MAP pass ended on a directory with Options -Indexes
         * and OLS 1.7/1.8 internally redirected straight back to URI_MAP for
         * `/_autoindex/default.php` (or set LS_AI_PATH), deny before resetting. */
        if (rctx->uri_map_ended_on_dir && rctx->indexes_state < 0) {
            if (uri_is_ols_autoindex(session, uri, uri_len, NULL, 0)) {
                lsi_log(session, LSI_LOG_DEBUG,
                        "mod_htaccess: autoindex redirect denied by Options -Indexes");
                htaccess_req_ctx_reset_for_uri_map(rctx);
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
        }

        /* R-02: Validate Early -> Main handoff BEFORE htaccess_req_ctx_reset_for_uri_map()! */
        if (rctx->early_handoff_valid && rctx->early_plan && doc_root && doc_root_len > 0 && uri &&
            uri_len > 0) {
            int eff_ttl_ms = htaccess_stat_cache_ttl_ms();
            if (eff_ttl_ms > 0) {
                int64_t now_mono_ms = htaccess_plan_monotonic_ms();
                uint64_t cur_epoch = lht_metrics_policy_epoch_load();
                if (cur_epoch == rctx->early_policy_epoch &&
                    now_mono_ms >= rctx->early_plan->validated_mono_ms &&
                    (uint64_t)(now_mono_ms - rctx->early_plan->validated_mono_ms) <
                        (uint64_t)eff_ttl_ms) {
                    int live_sign_mode = POLICY_SIGN_OFF;
                    int ctx_err = 0;
                    const char *snap_tdir =
                        rctx->early_tdir_heap ? rctx->early_tdir_heap : rctx->early_tdir_inline;
                    uint64_t live_ctx_hash = htaccess_dir_plan_ctx_hash(
                        session, doc_root, snap_tdir, &live_sign_mode, &ctx_err);
                    if (ctx_err == 0 && live_sign_mode == POLICY_SIGN_OFF) {
                        sc = lht_scratch_acquire();
                        if (sc) {
                            handoff_plan = htaccess_req_ctx_take_early_plan_if_match_ex(
                                rctx, uri, uri_len, doc_root, doc_root_len, live_ctx_hash,
                                cur_epoch, sc->target_dir, sizeof(sc->target_dir), &tdir_len,
                                &tdir_is_dir);
                            if (handoff_plan) {
                                LHT_METRICS_INC(dir_plan_hits_total);
                            } else {
                                tdir_is_dir = -1;
                            }
                        }
                    }
                }
            }
        }

        htaccess_req_ctx_reset_for_uri_map(rctx);
        if (rctx->setenvif_snaps && htaccess_env_snap_restore(session, rctx) != 0) {
            htaccess_dir_plan_release(handoff_plan);
            lht_scratch_release(sc);
            lsi_session_set_status(session, 500);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }
    }

    if (!doc_root || doc_root_len <= 0) {
        htaccess_dir_plan_release(handoff_plan);
        lht_scratch_release(sc);
        lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: no document root, skipping");
        return LSI_OK;
    }

    if (!uri || uri_len <= 0) {
        htaccess_dir_plan_release(handoff_plan);
        lht_scratch_release(sc);
        lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: no request URI, skipping");
        return LSI_OK;
    }

    if (!rctx) {
        htaccess_dir_plan_release(handoff_plan);
        lht_scratch_release(sc);
        lsi_log(session, LSI_LOG_ERROR,
                "mod_htaccess: failed to allocate request context, failing closed (500)");
        lsi_session_set_status(session, 500);
        lsi_session_end_resp(session);
        return LSI_DENY;
    }

    if (!sc) {
        sc = lht_scratch_acquire();
        if (!sc) {
            htaccess_dir_plan_release(handoff_plan);
            lsi_session_set_status(session, 500);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }
    }

    /* Early loopback ESI subrequest authentication (fail closed with 403 before
     * any IP-dependent ACL, Require, expr, SetEnvIf, RateLimit, or BruteForce). */
    if (!rctx->has_esi_parent_ip) {
        char esi_peer[64];
        int esi_poisoned = 0;
        if (htaccess_resolve_tcp_peer(session, esi_peer, sizeof(esi_peer), &esi_poisoned) == 0) {
            char esi_parent[64];
            int esi_rc =
                htaccess_esi_subreq_guard(session, esi_peer, esi_parent, sizeof(esi_parent));
            if (esi_rc < 0) {
                lsi_log(session, LSI_LOG_WARN,
                        "mod_htaccess: rejected forged loopback ESI subrequest (403)");
                htaccess_dir_plan_release(handoff_plan);
                lht_scratch_release(sc);
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
            if (esi_rc > 0) {
                size_t elen = strlen(esi_parent);
                if (elen >= sizeof(rctx->esi_parent_ip)) {
                    htaccess_dir_plan_release(handoff_plan);
                    lht_scratch_release(sc);
                    lsi_session_set_status(session, 403);
                    lsi_session_end_resp(session);
                    return LSI_DENY;
                }
                memcpy(rctx->esi_parent_ip, esi_parent, elen + 1u);
                rctx->has_esi_parent_ip = 1;
            }
        }
    }

    /* Decode original/current URI once for .ht*, traversal, and uploads checks. */
    char decoded[4096];
    int di = 0;
    {
        char *org_uri = NULL;
        int org_len = 0;
        if (g_api && g_api->get_req_org_uri) {
            org_uri = sc->parent;
            org_len = g_api->get_req_org_uri(session, org_uri, (int)(sizeof(sc->parent) - 1u));
            if (org_len >= (int)(sizeof(sc->parent) - 1u)) {
                htaccess_dir_plan_release(handoff_plan);
                lht_scratch_release(sc);
                lsi_session_set_status(session, 414);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
            if (org_len > 0)
                org_uri[org_len] = '\0';
        }
        const char *check_uri = (org_uri && org_len > 0) ? org_uri : uri;
        int check_len = (org_uri && org_len > 0) ? org_len : uri_len;

        if (check_len >= (int)sizeof(decoded)) {
            htaccess_dir_plan_release(handoff_plan);
            lht_scratch_release(sc);
            lsi_session_set_status(session, 414);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }

        for (int i = 0; i < check_len; i++) {
            if (di >= (int)sizeof(decoded) - 1) {
                htaccess_dir_plan_release(handoff_plan);
                lht_scratch_release(sc);
                lsi_session_set_status(session, 414);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
            if (check_uri[i] == '%' && i + 2 < check_len) {
                int hi = check_uri[i + 1];
                int lo = check_uri[i + 2];
                int h = (hi >= '0' && hi <= '9')   ? hi - '0'
                        : (hi >= 'a' && hi <= 'f') ? hi - 'a' + 10
                        : (hi >= 'A' && hi <= 'F') ? hi - 'A' + 10
                                                   : -1;
                int l = (lo >= '0' && lo <= '9')   ? lo - '0'
                        : (lo >= 'a' && lo <= 'f') ? lo - 'a' + 10
                        : (lo >= 'A' && lo <= 'F') ? lo - 'A' + 10
                                                   : -1;
                if (h >= 0 && l >= 0) {
                    char ch = (char)((h << 4) | l);
                    decoded[di++] = (ch == '\\') ? '/' : ch;
                    i += 2;
                    continue;
                }
            }
            decoded[di++] = (check_uri[i] == '\\') ? '/' : check_uri[i];
        }
        decoded[di] = '\0';

        if (uri_has_dot_ht_segment(uri, uri_len) || uri_has_dot_ht_segment(decoded, di)) {
            htaccess_dir_plan_release(handoff_plan);
            lht_scratch_release(sc);
            lsi_log(session, LSI_LOG_INFO,
                    "mod_htaccess: blocked access to %.*s (protected .ht* file)", uri_len, uri);
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }

        for (int i = 0; i < di - 1; i++) {
            if (decoded[i] == '.' && decoded[i + 1] == '.') {
                int before_ok = (i == 0 || decoded[i - 1] == '/');
                int after_ok = (i + 2 >= di || decoded[i + 2] == '/' || decoded[i + 2] == '?' ||
                                decoded[i + 2] == '\0');
                if (before_ok && after_ok) {
                    lsi_log(session, LSI_LOG_INFO, "mod_htaccess: blocked path traversal: %.*s",
                            check_len, check_uri);
                    htaccess_dir_plan_release(handoff_plan);
                    lht_scratch_release(sc);
                    lsi_session_set_status(session, 403);
                    lsi_session_end_resp(session);
                    return LSI_DENY;
                }
            }
        }
    }

    {
        const char *u1 = mem_find_ci(uri, uri_len, "/wp-content/uploads/");
        const char *u2 = mem_find_ci(decoded, di, "/wp-content/uploads/");
        if ((u1 && uri_has_php_extension(u1 + 20, (int)((uri + uri_len) - (u1 + 20)))) ||
            (u2 && uri_has_php_extension(u2 + 20, (int)((decoded + di) - (u2 + 20))))) {
            htaccess_dir_plan_release(handoff_plan);
            lht_scratch_release(sc);
            lsi_log(session, LSI_LOG_INFO, "mod_htaccess: blocked PHP in uploads: %.*s", uri_len,
                    uri);
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }
    }

    const htaccess_dir_plan_t *plan = handoff_plan;
    if (!plan) {
        lht_tdir_info_t tdir_info;
        tdir_len = build_target_dir_buf_ex(doc_root, doc_root_len, uri, uri_len, sc->target_dir,
                                           sizeof(sc->target_dir), sc, &tdir_info, 0);
        if (tdir_len < 0) {
            lht_scratch_release(sc);
            lsi_log(session, LSI_LOG_WARN,
                    "mod_htaccess: target dir build failed (path escape or alloc), denying");
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }
        tdir_is_dir = tdir_info.is_dir;
        int dw_err = 0;
        plan = htaccess_dirwalk_plan_get_ex(session, doc_root, sc->target_dir,
                                            tdir_info.resolved_doc_root,
                                            tdir_info.verified_no_symlinks, &dw_err);
        if (dw_err != 0) {
            lsi_log(session, LSI_LOG_ERROR, "mod_htaccess: dirwalk failed closed (err=%d) for %s",
                    dw_err, sc->target_dir);
            htaccess_dir_plan_release(plan);
            req_cache_clear(session);
            lht_scratch_release(sc);
            lsi_session_set_status(session, 500);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }
    }

    const char *target_dir = sc->target_dir;
    const htaccess_directive_t *directives = plan ? plan->directives : NULL;

    if (!directives) {
        int empty_is_dir = (tdir_is_dir >= 0) ? tdir_is_dir
                                              : uri_is_dir_on_disk(session, doc_root, doc_root_len,
                                                                   uri, uri_len, NULL);
        lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: no directives found for request");
        if (rctx->vb_envs_exported)
            clear_verified_bot_session_envs(session, rctx);
        if (rctx->ai_envs_exported)
            clear_ai_policy_session_envs(session, rctx);
        if (empty_is_dir &&
            dir_resolves_to_disabled_php_index(session, target_dir, uri, uri_len, NULL)) {
            lsi_log(session, LSI_LOG_INFO,
                    "mod_htaccess: blocked PHP directory index in uploads: %.*s", uri_len, uri);
            req_cache_clear(session);
            htaccess_dir_plan_release(plan);
            lht_scratch_release(sc);
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }
        rctx->indexes_state = 0;
        rctx->uri_map_ended_on_dir = empty_is_dir ? 1 : 0;
        if (empty_is_dir) {
            char *td_dup = strdup(target_dir);
            htaccess_req_ctx_set_uri_map_tdir(rctx, td_dup);
        } else {
            htaccess_req_ctx_set_uri_map_tdir(rctx, NULL);
        }
        /* Retain negative/empty plan on rctx so response hooks skip redundant dirwalks. */
        if (plan) {
            htaccess_req_ctx_set_plan_adopt(rctx, plan);
            rctx->esi_enabled = 0;
            rctx->esi_resolved = 1;
        } else {
            req_cache_clear(session);
        }
        lht_scratch_release(sc);
        return LSI_OK;
    }

    const void *prev_re_ctx = NULL;
    htre_sidecar_lookup_fn prev_re_fn = NULL;
    htaccess_active_plan_push(plan, &prev_re_ctx, &prev_re_fn);
    uint64_t fm = plan->feature_mask;

#define MAIN_CLEANUP()                                                                             \
    do {                                                                                           \
        htaccess_active_plan_pop(prev_re_ctx, prev_re_fn);                                         \
        htaccess_dir_plan_release(plan);                                                           \
        lht_scratch_release(sc);                                                                   \
    } while (0)

    LHT_METRICS_INC(htaccess_evals_total);
    const htaccess_directive_t *dir;

    /* (00) VerifiedBot Stage */
    if ((fm & LHT_FEAT_VERIFIED_BOT) && verified_bot_is_active(directives)) {
        if (rctx)
            rctx->vb_response_lock = 1;
        vb_eval_opts_t vb_opts = {
            .bundle_path_override = NULL,
            .trusted_proxies_override = NULL,
            .now_override = 0,
            .reputation_fn = bc_peek_reputation_and_clearance,
            .replay_fn = shm_atomic_vb_replay_insert,
            .sim_http_fails = 0,
            .sim_challenge_fails = 0,
            .sim_pow_cleared = 0,
            .sim_ip_blocked = 0,
        };
        if (!rctx ||
            exec_verified_bot_evaluate(session, directives, &vb_opts, &rctx->vb_eval) != 0) {
            if (rctx) {
                rctx->ai_self_responded = 1;
                rctx->ai_headers_applied = 1;
                rctx->vb_eval.headers_applied = 1;
            }
            lsi_session_set_status(session, 500);
            lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
            lsi_session_end_resp(session);
            MAIN_CLEANUP();
            return LSI_DENY;
        }
        rctx->vb_envs_exported = 1;
    } else if (rctx && (rctx->vb_eval.active || rctx->vb_envs_exported)) {
        clear_verified_bot_session_envs(session, rctx);
    }

    /* (0a) AIPolicy Stage 1 */
    if ((fm & LHT_FEAT_AI_POLICY) && ai_policy_has_any_directive(directives)) {
        if (!rctx ||
            exec_ai_policy_classify_ex(session, directives, &rctx->vb_eval, &rctx->ai_eval) != 0) {
            LHT_METRICS_INC(ai_policy_denied_total);
            if (rctx) {
                rctx->ai_self_responded = 1;
                rctx->ai_headers_applied = 1;
            }
            lsi_session_set_status(session, 500);
            lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
            lsi_session_end_resp(session);
            MAIN_CLEANUP();
            return LSI_DENY;
        }
        rctx->ai_envs_exported = 1;
    } else if (rctx && (rctx->ai_eval.active || rctx->ai_envs_exported)) {
        clear_ai_policy_session_envs(session, rctx);
    }

    /* (0b) Conditional env vars (always bind & reset rctx latch slots for plan) */
    if (htaccess_req_ctx_if_latch_reset(rctx, plan) != 0 ||
        ((fm & LHT_FEAT_COND_ENV_ANY) &&
         eval_scope_cond_env(session, rctx, directives, uri, uri_len, decoded, di) != 0)) {
        lsi_session_set_status(session, 500);
        lsi_session_end_resp(session);
        MAIN_CLEANUP();
        return LSI_DENY;
    }

    /* Extract effective client IP once (ESI-subrequest-aware) */
    int ip_len = 0;
    int esi_forged = 0;
    char client_ip_buf[64] = {0};
    const char *client_ip = htaccess_get_effective_remote_addr(
        session, client_ip_buf, sizeof(client_ip_buf), &ip_len, &esi_forged);
    if (esi_forged) {
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        MAIN_CLEANUP();
        return LSI_DENY;
    }

    auth_cfg_t top_auth_cfg;
    auth_collect_config(directives, NULL, &top_auth_cfg);

    /* (a-edge) Native Edge Auth (API Key SHA-256 + JWT EdDSA/HS256) */
    if (fm & LHT_FEAT_EDGE_AUTH) {
        int ea_mlen = 0;
        const char *ea_method = lsi_session_get_method(session, &ea_mlen);
        if (exec_edge_auth(session, rctx, directives, uri, uri_len, decoded, di, ea_method,
                           target_dir, 1) != LSI_OK) {
            lsi_session_end_resp(session);
            MAIN_CLEANUP();
            return LSI_DENY;
        }
    }

    /* (a) Top-level Access Control + Auth + Satisfy */
    if (fm & (LHT_FEAT_ACL | LHT_FEAT_REQUIRE | LHT_FEAT_AUTH)) {
        int auth_failed = 0;
        if (eval_scope_acl_and_auth(session, directives, client_ip, &top_auth_cfg, &auth_failed)) {
            if (auth_failed && client_ip && ip_len > 0)
                exec_brute_force(session, directives, client_ip, BF_COUNT_ALWAYS);
            lsi_session_end_resp(session);
            MAIN_CLEANUP();
            return LSI_DENY;
        }
    }

    /* (a3) <Files> and <FilesMatch> block access control */
    if (fm & (LHT_FEAT_FILES | LHT_FEAT_FILES_MATCH)) {
        for (const htaccess_directive_t *fdir = directives; fdir != NULL; fdir = fdir->next) {
            if (fdir->type == DIR_FILES && fdir->name) {
                if (htaccess_uri_matches_files_pattern(fdir->name, uri, uri_len) ||
                    htaccess_uri_matches_files_pattern(fdir->name, decoded, di)) {
                    int auth_failed = 0;
                    if (container_acl_denies(fdir->data.files.children, session, client_ip,
                                             &top_auth_cfg, &auth_failed)) {
                        if (auth_failed && client_ip && ip_len > 0)
                            exec_brute_force(session, directives, client_ip, BF_COUNT_ALWAYS);
                        lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: access denied by <Files %s>",
                                fdir->name);
                        lsi_session_end_resp(session);
                        MAIN_CLEANUP();
                        return LSI_DENY;
                    }
                }
            }
            if (fdir->type == DIR_FILES_MATCH && fdir->data.files_match.pattern) {
                int matched_raw =
                    uri_matches_filesmatch_pattern(fdir->data.files_match.pattern, uri, uri_len);
                int matched_dec =
                    uri_matches_filesmatch_pattern(fdir->data.files_match.pattern, decoded, di);
                if ((matched_raw < 0 || matched_dec < 0) &&
                    container_has_acl_or_auth(fdir->data.files_match.children)) {
                    lsi_log(session, LSI_LOG_WARN,
                            "mod_htaccess: <FilesMatch %s> regex error/limit hit — failing closed "
                            "(403)",
                            fdir->data.files_match.pattern);
                    lsi_session_set_status(session, 403);
                    lsi_session_end_resp(session);
                    MAIN_CLEANUP();
                    return LSI_DENY;
                }
                if (matched_raw == 1 || matched_dec == 1) {
                    int auth_failed = 0;
                    if (container_acl_denies(fdir->data.files_match.children, session, client_ip,
                                             &top_auth_cfg, &auth_failed)) {
                        if (auth_failed && client_ip && ip_len > 0)
                            exec_brute_force(session, directives, client_ip, BF_COUNT_ALWAYS);
                        lsi_log(session, LSI_LOG_DEBUG,
                                "mod_htaccess: access denied by <FilesMatch %s>",
                                fdir->data.files_match.pattern);
                        lsi_session_end_resp(session);
                        MAIN_CLEANUP();
                        return LSI_DENY;
                    }
                }
            }
        }
    }

    /* (a4) Limit/LimitExcept method restriction */
    int method_len = 0;
    const char *http_method = lsi_session_get_method(session, &method_len);
    if (fm & LHT_FEAT_LIMIT) {
        for (dir = directives; dir != NULL; dir = dir->next) {
            if (dir->type == DIR_LIMIT || dir->type == DIR_LIMIT_EXCEPT) {
                if (http_method && limit_should_exec(dir, http_method)) {
                    int auth_failed = 0;
                    if (container_acl_denies(dir->data.limit.children, session, client_ip,
                                             &top_auth_cfg, &auth_failed)) {
                        if (auth_failed && client_ip && ip_len > 0)
                            exec_brute_force(session, directives, client_ip, BF_COUNT_ALWAYS);
                        lsi_session_end_resp(session);
                        MAIN_CLEANUP();
                        return LSI_DENY;
                    }
                }
            }
        }
    }

    /* (a4b) <If>/<ElseIf>/<Else> conditional ACL/Auth */
    if (fm & LHT_FEAT_IF) {
        const htaccess_directive_t *scan = directives;
        while (scan) {
            if (scan->type == DIR_IF) {
                int has_acl = 0;
                for (const htaccess_directive_t *c = scan;
                     c && (c == scan || c->type == DIR_ELSEIF || c->type == DIR_ELSE);
                     c = c->next) {
                    if (container_has_acl_or_auth(c->data.if_block.children)) {
                        has_acl = 1;
                        break;
                    }
                }
                if (!has_acl && htaccess_req_ctx_if_latch_get(rctx, scan) == 0) {
                    const htaccess_directive_t *c = scan->next;
                    while (c && (c->type == DIR_ELSEIF || c->type == DIR_ELSE))
                        c = c->next;
                    scan = c;
                    continue;
                }
                const htaccess_directive_t *after = NULL;
                int if_err = 0;
                const htaccess_directive_t *chosen =
                    select_req_if_branch(session, scan, &after, &if_err);
                if (if_err) {
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    MAIN_CLEANUP();
                    return LSI_DENY;
                }
                if (chosen) {
                    int auth_failed = 0;
                    if (container_acl_denies(chosen->data.if_block.children, session, client_ip,
                                             &top_auth_cfg, &auth_failed)) {
                        if (auth_failed && client_ip && ip_len > 0)
                            exec_brute_force(session, directives, client_ip, BF_COUNT_ALWAYS);
                        lsi_session_end_resp(session);
                        MAIN_CLEANUP();
                        return LSI_DENY;
                    }
                }
                scan = after;
            } else {
                scan = scan->next;
            }
        }
    }

    /* (a5) Disabled-PHP gate */
    if ((fm & LHT_FEAT_PHP_DISABLE_ANY) &&
        (uri_has_php_extension(uri, uri_len) || uri_has_php_extension(decoded, di)) &&
        (scope_disables_php(directives, uri, uri_len) ||
         scope_disables_php(directives, decoded, di))) {
        lsi_log(
            session, LSI_LOG_INFO,
            "mod_htaccess: PHP execution disabled by SetHandler/RemoveHandler/php_flag for %.*s",
            uri_len, uri);
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        MAIN_CLEANUP();
        return LSI_DENY;
    }

    /* (a-0) Rate limiting */
    int rl_challenge_required = 0;
    if (fm & LHT_FEAT_RATE_LIMIT) {
        for (dir = directives; dir != NULL; dir = dir->next) {
            if (dir->type == DIR_RATE_LIMIT) {
                int rl_rc = exec_ratelimit_scoped(session, dir, directives);
                if (rl_rc == RL_THROTTLED || rl_rc == RL_BANNED) {
                    MAIN_CLEANUP();
                    return LSI_DENY;
                }
                if (rl_rc == RL_CHALLENGE_REQUIRED) {
                    rl_challenge_required = 1;
                    continue;
                }
                if (rl_rc != LSI_OK) {
                    lsi_log(session, LSI_LOG_WARN,
                            "mod_htaccess: RateLimit exceeded for this client");
                    MAIN_CLEANUP();
                    lsi_session_set_status(session, 403);
                    lsi_session_end_resp(session);
                    return LSI_DENY;
                }
            }
        }
    }

    /* (a-1) Brute force protection */
    int bf_challenge_required = 0;
    int bf_challenge_drop = 0;
    if ((fm & LHT_FEAT_BRUTE_FORCE) && client_ip && ip_len > 0) {
        int rc = exec_brute_force(session, directives, client_ip, 1);
        if (rc == LSI_ERROR) {
            lsi_log(session, LSI_LOG_DEBUG,
                    "mod_htaccess: request blocked by brute force protection");
            MAIN_CLEANUP();
            return LSI_DENY;
        }
        if (rc == BF_CHALLENGE_REQUIRED) {
            bf_challenge_required = 1;
        } else if (rc == BF_CHALLENGE_DROP_REQUIRED) {
            bf_challenge_required = 1;
            bf_challenge_drop = 1;
        }
    }

    /* (a-1b) AIPolicy Stage 2 */
    int ai_challenge_required = 0;
    if (rctx && rctx->ai_eval.active) {
        int ai_rc = exec_ai_policy_enforce(session, &rctx->ai_eval);
        if (ai_rc == AI_POLICY_RC_DENY) {
            rctx->ai_self_responded = 1;
            rctx->ai_headers_applied = 1;
            lsi_session_end_resp(session);
            MAIN_CLEANUP();
            return LSI_DENY;
        }
        if (ai_rc == AI_POLICY_RC_CHALLENGE) {
            ai_challenge_required = 1;
        }
    }

    /* (a-2) Challenge Gate (EARLY) */
    if ((fm & LHT_FEAT_BOT_CHALLENGE) || rl_challenge_required || bf_challenge_required ||
        ai_challenge_required) {
        static int bc_warned = 0;
        bc_gate_input_t bc_in = {
            BC_PHASE_EARLY,    rl_challenge_required, bf_challenge_required,
            bf_challenge_drop, ai_challenge_required,
        };
        int bc_rc = exec_bot_challenge_gate(session, directives, target_dir, &bc_in);
        if (bc_rc != BC_OFF && bc_secret_degraded() && !bc_warned) {
            bc_warned = 1;
            lsi_log(NULL, LSI_LOG_WARN,
                    "mod_htaccess: BotChallenge secret file unavailable at %s; "
                    "active in-memory CSPRNG secret is non-persistent across restarts "
                    "(provision /run/litehttpd as 0750 root:<worker_group> and 0640 secret "
                    "via tmpfiles.d / tools/rotate-botsecret.sh)",
                    getenv("LITEHTTPD_BOT_SECRET") && getenv("LITEHTTPD_BOT_SECRET")[0]
                        ? getenv("LITEHTTPD_BOT_SECRET")
                        : BC_SECRET_PATH);
        }
        if (bc_rc == BC_OFF) {
            if (bf_challenge_required || ai_challenge_required) {
                lsi_session_set_status(session, 403);
                if (ai_challenge_required) {
                    if (rctx && !rctx->ai_headers_applied) {
                        exec_ai_policy_apply_resp_headers(session, &rctx->ai_eval);
                        rctx->ai_headers_applied = 1;
                    }
                    if (rctx)
                        rctx->ai_self_responded = 1;
                    lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store",
                                                17);
                    lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25,
                                                "no-cache", 8);
                }
                if (bf_challenge_drop)
                    lsi_session_add_resp_header(session, "Connection", 10, "close", 5);
                lsi_session_end_resp(session);
                MAIN_CLEANUP();
                return LSI_DENY;
            }
            if (rl_challenge_required) {
                lsi_session_set_status(session, 429);
                lsi_session_end_resp(session);
                MAIN_CLEANUP();
                return LSI_DENY;
            }
        }
        if (bc_rc == BC_CHALLENGE || bc_rc == BC_REDIRECT || bc_rc == BC_DENY) {
            if (ai_challenge_required && rctx) {
                if (!rctx->ai_headers_applied) {
                    exec_ai_policy_apply_resp_headers(session, &rctx->ai_eval);
                    rctx->ai_headers_applied = 1;
                }
                if (bc_rc == BC_DENY)
                    rctx->ai_self_responded = 1;
            }
            MAIN_CLEANUP();
            return LSI_DENY;
        }
        if (bc_rc == BC_ALTCHA_WAIT_BODY) {
            htaccess_active_plan_pop(prev_re_ctx, prev_re_fn);
            lht_scratch_release(sc);
            return req_cache_store_plan_or_deny(session, plan);
        }
    }

    /* (b) Redirects */
    if (fm & LHT_FEAT_REDIRECT) {
        for (dir = directives; dir != NULL; dir = dir->next) {
            int redir_rc = 0;
            if (dir->type == DIR_REDIRECT) {
                redir_rc = exec_redirect(session, dir);
                if (redir_rc > 0) {
                    log_directive_ok(session, dir, "Redirect");
                    htaccess_active_plan_pop(prev_re_ctx, prev_re_fn);
                    lht_scratch_release(sc);
                    return req_cache_store_plan_or_deny(session, plan);
                } else if (redir_rc < 0) {
                    log_directive_fail(session, dir, "Redirect", "execution error");
                }
            } else if (dir->type == DIR_REDIRECT_MATCH) {
                redir_rc = exec_redirect_match(session, dir);
                if (redir_rc > 0) {
                    log_directive_ok(session, dir, "RedirectMatch");
                    htaccess_active_plan_pop(prev_re_ctx, prev_re_fn);
                    lht_scratch_release(sc);
                    return req_cache_store_plan_or_deny(session, plan);
                } else if (redir_rc < 0) {
                    log_directive_fail(session, dir, "RedirectMatch", "execution error");
                }
            }
        }
    }

    /* (b2) Non-terminal request directives (SetEnv, PHP config, RequestHeader, Options) */
    if (fm & LHT_FEAT_SETENV) {
        for (dir = directives; dir != NULL; dir = dir->next) {
            if (dir->type == DIR_SETENV) {
                int env_rc = exec_setenv(session, dir);
                if (env_rc == LSI_OK) {
                    log_directive_ok(session, dir, directive_type_str(dir->type));
                } else {
                    log_directive_fail(session, dir, directive_type_str(dir->type),
                                       "env var error");
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    MAIN_CLEANUP();
                    return LSI_DENY;
                }
            }
        }
    }

    if (fm & LHT_FEAT_PHP) {
        for (dir = directives; dir != NULL; dir = dir->next) {
            int php_rc = LSI_OK;
            const char *type_name = directive_type_str(dir->type);
            switch (dir->type) {
            case DIR_PHP_VALUE:
                php_rc = exec_php_value(session, dir);
                break;
            case DIR_PHP_FLAG:
                php_rc = exec_php_flag(session, dir);
                break;
            case DIR_PHP_ADMIN_VALUE:
                php_rc = exec_php_admin_value(session, dir);
                break;
            case DIR_PHP_ADMIN_FLAG:
                php_rc = exec_php_admin_flag(session, dir);
                break;
            default:
                continue;
            }
            if (php_rc == LSI_OK) {
                log_directive_ok(session, dir, type_name);
            } else {
                log_directive_fail(session, dir, type_name, "PHP config error");
                req_cache_clear(session);
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                MAIN_CLEANUP();
                return LSI_DENY;
            }
        }
    }

    if (fm & LHT_FEAT_REQ_HEADER) {
        for (dir = directives; dir != NULL; dir = dir->next) {
            if (dir->type == DIR_REQUEST_HEADER_SET || dir->type == DIR_REQUEST_HEADER_UNSET) {
                int rh_rc = exec_request_header(session, dir);
                if (rh_rc == LSI_OK)
                    log_directive_ok(session, dir, directive_type_str(dir->type));
                else
                    log_directive_fail(session, dir, directive_type_str(dir->type),
                                       "request header error");
            }
        }
    }

    int indexes_state = 0;
    int follow_symlinks_state = 0;
    if (fm & LHT_FEAT_OPTIONS) {
        for (dir = directives; dir != NULL; dir = dir->next) {
            if (dir->type == DIR_OPTIONS) {
                exec_options(session, dir);
                if (dir->data.options.indexes != 0)
                    indexes_state = dir->data.options.indexes;
                if (dir->data.options.follow_symlinks != 0)
                    follow_symlinks_state = dir->data.options.follow_symlinks;
            }
        }
    }
    if (rctx)
        rctx->indexes_state = indexes_state;

    if (follow_symlinks_state < 0 &&
        (request_path_uses_symlink(doc_root, doc_root_len, uri, uri_len) ||
         request_path_uses_symlink(doc_root, doc_root_len, decoded, di))) {
        lsi_log(session, LSI_LOG_INFO,
                "mod_htaccess: symlink denied by Options -FollowSymLinks: %.*s", uri_len, uri);
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        MAIN_CLEANUP();
        return LSI_DENY;
    }

    /* (c) Rewrite rules */
    if (fm & LHT_FEAT_REWRITE) {
        int rw_rc = exec_rewrite_rules(session, directives);
        if (rw_rc > 0) {
            if (rw_rc >= 400 && rw_rc <= 599) {
                lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: rewrite denied request with %d",
                        rw_rc);
                lsi_session_set_status(session, rw_rc);
                lsi_session_end_resp(session);
                MAIN_CLEANUP();
                return LSI_DENY;
            }
            if (rw_rc >= 300 && rw_rc <= 399) {
                lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: rewrite redirect %d", rw_rc);
                htaccess_active_plan_pop(prev_re_ctx, prev_re_fn);
                lht_scratch_release(sc);
                return req_cache_store_plan_or_deny(session, plan);
            }
            if (fm & LHT_FEAT_BOT_CHALLENGE) {
                bc_gate_input_t late_in = {BC_PHASE_LATE, 0, 0, 0, 0};
                int late_rc = exec_bot_challenge_gate(session, directives, target_dir, &late_in);
                if (late_rc == BC_CHALLENGE || late_rc == BC_REDIRECT || late_rc == BC_DENY) {
                    MAIN_CLEANUP();
                    return LSI_DENY;
                }
            }
            lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: rewrite matched, URI changed");
            char *td_dup = strdup(target_dir);
            htaccess_active_plan_pop(prev_re_ctx, prev_re_fn);
            lht_scratch_release(sc);
            return finalize_internal_uri_change(session, rctx, doc_root, doc_root_len, client_ip,
                                                ip_len, http_method, &td_dup, &plan,
                                                follow_symlinks_state, 0, 0);
        }
    }

    /* (c1) Challenge Gate (LATE) */
    if (fm & LHT_FEAT_BOT_CHALLENGE) {
        bc_gate_input_t late_in = {BC_PHASE_LATE, 0, 0, 0, 0};
        int late_rc = exec_bot_challenge_gate(session, directives, target_dir, &late_in);
        if (late_rc == BC_CHALLENGE || late_rc == BC_REDIRECT || late_rc == BC_DENY) {
            MAIN_CLEANUP();
            return LSI_DENY;
        }
    }

    int cached_php_pi = -1;

    /* (c2) FallbackResource */
    if (fm & LHT_FEAT_FALLBACK) {
        const htaccess_directive_t *fallback = NULL;
        for (dir = directives; dir != NULL; dir = dir->next) {
            if (dir->type == DIR_FALLBACK_RESOURCE)
                fallback = dir;
        }

        if (fallback && fallback->value && strcasecmp(fallback->value, "disabled") != 0 &&
            fallback->value[0] == '/' && !strchr(fallback->value, '\r') &&
            !strchr(fallback->value, '\n') && !strstr(fallback->value, "..")) {
            int plain_len = uri_len;
            for (int i = 0; i < uri_len; i++) {
                if (uri[i] == '?') {
                    plain_len = i;
                    break;
                }
            }

            char *phys_path = (char *)malloc(4096);
            if (phys_path) {
                int n =
                    snprintf(phys_path, 4096, "%.*s%.*s", doc_root_len, doc_root, plain_len, uri);
                int exists = (n > 0 && n < 4096) ? lsi_session_file_exists(session, phys_path) : 1;
                free(phys_path);
                if (!exists && check_php_path_info_cached(session, doc_root, doc_root_len, uri,
                                                          uri_len, &cached_php_pi))
                    exists = 1;
                if (!exists) {
                    int vlen = (int)strlen(fallback->value);
                    if (lsi_session_set_uri_internal(session, fallback->value, vlen) == LSI_OK) {
                        lsi_log(session, LSI_LOG_DEBUG,
                                "mod_htaccess: FallbackResource internal redirect to %s",
                                fallback->value);
                        char *td_dup = strdup(target_dir);
                        htaccess_active_plan_pop(prev_re_ctx, prev_re_fn);
                        lht_scratch_release(sc);
                        return finalize_internal_uri_change(session, rctx, doc_root, doc_root_len,
                                                            client_ip, ip_len, http_method, &td_dup,
                                                            &plan, follow_symlinks_state, 1, 0);
                    }
                }
            }
        }
    }

    /* (h) If/ElseIf/Else conditional blocks — non-ACL request-phase children */
    if (fm & LHT_FEAT_IF) {
        const htaccess_directive_t *scan = directives;
        while (scan) {
            if (scan->type == DIR_IF) {
                int term = eval_if_chain(session, &scan, exec_if_child_request);
                if (term < 0) {
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    MAIN_CLEANUP();
                    return LSI_DENY;
                }
                if (term > 0) {
                    htaccess_active_plan_pop(prev_re_ctx, prev_re_fn);
                    lht_scratch_release(sc);
                    return req_cache_store_plan_or_deny(session, plan);
                }
            } else {
                scan = scan->next;
            }
        }
    }
    if (rctx)
        indexes_state = rctx->indexes_state;

    /* (i) DirectoryIndex & Options -Indexes */
    int is_dir_request = (tdir_is_dir >= 0) ? tdir_is_dir
                                            : uri_is_dir_on_disk(session, doc_root, doc_root_len,
                                                                 uri, uri_len, &cached_php_pi);

    int directory_index_found = 0;
    if (is_dir_request) {
        if (dir_resolves_to_disabled_php_index(session, target_dir, uri, uri_len, directives)) {
            int log_len = 0;
            const char *log_uri = lsi_session_get_uri(session, &log_len);
            lsi_log(session, LSI_LOG_INFO,
                    "mod_htaccess: blocked PHP directory index in restricted scope: %.*s",
                    log_uri ? log_len : 0, log_uri ? log_uri : "");
            req_cache_clear(session);
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            MAIN_CLEANUP();
            return LSI_DENY;
        }
        if (fm & LHT_FEAT_DIR_INDEX) {
            for (dir = find_effective_di_start(directives); dir != NULL; dir = dir->next) {
                if (dir->type == DIR_DIRECTORY_INDEX) {
                    int di_rc = exec_directory_index(session, dir, target_dir);
                    if (di_rc > 0) {
                        directory_index_found = 1;
                        break;
                    } else if (di_rc == LSI_ERROR) {
                        log_directive_fail(session, dir, directive_type_str(dir->type),
                                           "directory index error");
                        req_cache_clear(session);
                        lsi_session_set_status(session, 500);
                        lsi_session_end_resp(session);
                        MAIN_CLEANUP();
                        return LSI_DENY;
                    } else if (di_has_disabled_token(dir->value)) {
                        break;
                    }
                }
            }
        }
        if (directory_index_found) {
            char *td_dup = strdup(target_dir);
            htaccess_active_plan_pop(prev_re_ctx, prev_re_fn);
            lht_scratch_release(sc);
            return finalize_internal_uri_change(session, rctx, doc_root, doc_root_len, client_ip,
                                                ip_len, http_method, &td_dup, &plan,
                                                follow_symlinks_state, 0, 0);
        }
    }

    if (is_dir_request && indexes_state < 0 && !directory_index_found &&
        !directory_has_common_index(session, target_dir)) {
        lsi_log(session, LSI_LOG_DEBUG,
                "mod_htaccess: directory listing denied by Options -Indexes");
        req_cache_clear(session);
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        MAIN_CLEANUP();
        return LSI_DENY;
    }

    /* ErrorDocument 404 pre-check — skipped completely when feature_mask has no LHT_FEAT_ERROR_DOC
     * (eliminates malloc(4096) + stat() hot-path waste, R-08). */
    if (fm & LHT_FEAT_ERROR_DOC) {
        const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
        int plain_len = q ? (int)(q - uri) : uri_len;

        if (plain_len > 0 && uri[plain_len - 1] != '/') {
            int file_missing = 0;
            char *phys_path = (char *)malloc(4096);
            if (phys_path) {
                int pn =
                    snprintf(phys_path, 4096, "%.*s%.*s", doc_root_len, doc_root, plain_len, uri);
                if (pn > 0 && pn < 4096 && !lsi_session_file_exists(session, phys_path) &&
                    !check_php_path_info_cached(session, doc_root, doc_root_len, uri, uri_len,
                                                &cached_php_pi))
                    file_missing = 1;
                free(phys_path);
            }

            if (file_missing) {
                const htaccess_directive_t *d;
                for (d = directives; d; d = d->next) {
                    if (d->type != DIR_ERROR_DOCUMENT)
                        continue;
                    if (d->data.error_doc.error_code != 404 || !d->value)
                        continue;

                    const char *val = d->value;
                    int vlen = (int)strlen(val);

                    if (strncasecmp(val, "http://", 7) == 0 ||
                        strncasecmp(val, "https://", 8) == 0) {
                        if (!memchr(val, '\r', vlen) && !memchr(val, '\n', vlen)) {
                            lsi_session_set_status(session, 302);
                            lsi_session_set_resp_header(session, "Location", 8, val, vlen);
                            MAIN_CLEANUP();
                            lsi_session_end_resp(session);
                            return LSI_DENY;
                        }
                    }

                    if (val[0] == '/') {
                        const char *evq = strchr(val, '?');
                        size_t evplen = evq ? (size_t)(evq - val) : (size_t)vlen;
                        if (val[1] == '/' || val[1] == '\\' ||
                            memmem(val, evplen, "..", 2) != NULL || memchr(val, '\r', vlen) ||
                            memchr(val, '\n', vlen))
                            break;
                        if (errordoc_is_dynamic_or_sensitive(val)) {
                            if (uri_has_php_extension(val, vlen) &&
                                !uri_has_dot_ht_segment(val, vlen)) {
                                const char *vq = strchr(val, '?');
                                size_t vplen = vq ? (size_t)(vq - val) : (size_t)vlen;
                                if (!(vplen == (size_t)plain_len && memcmp(val, uri, vplen) == 0) &&
                                    lsi_session_set_uri_internal(session, val, vlen) == LSI_OK) {
                                    char *td_dup = strdup(target_dir);
                                    htaccess_active_plan_pop(prev_re_ctx, prev_re_fn);
                                    lht_scratch_release(sc);
                                    return finalize_internal_uri_change(
                                        session, rctx, doc_root, doc_root_len, client_ip, ip_len,
                                        http_method, &td_dup, &plan, follow_symlinks_state, 0, 1);
                                }
                            }
                            break;
                        }
                        char *fbuf = (char *)malloc(65536);
                        if (fbuf) {
                            ssize_t n = read_confined_static_errordoc(doc_root, doc_root_len, val,
                                                                      fbuf, 65536);
                            if (n > 0) {
                                lsi_session_set_status(session, 404);
                                lsi_session_set_resp_content_type(session, "text/html", 9);
                                lsi_session_set_resp_body(session, fbuf, (int)n);
                                free(fbuf);
                                MAIN_CLEANUP();
                                lsi_session_end_resp(session);
                                return LSI_DENY;
                            }
                            free(fbuf);
                        }
                    }

                    if (val[0] == '"' || val[0] == '\'') {
                        char qch = val[0];
                        const char *text = val + 1;
                        int tlen = vlen - 1;
                        if (tlen > 0 && text[tlen - 1] == qch)
                            tlen--;
                        if (tlen > 0) {
                            lsi_session_set_status(session, 404);
                            lsi_session_set_resp_body(session, text, tlen);
                            MAIN_CLEANUP();
                            lsi_session_end_resp(session);
                            return LSI_DENY;
                        }
                    }
                    break;
                }
            }
        }
    }

    if (rctx) {
        rctx->uri_map_ended_on_dir = is_dir_request ? 1 : 0;
        if (is_dir_request) {
            htaccess_req_ctx_set_uri_map_tdir(rctx, strdup(target_dir));
        } else {
            htaccess_req_ctx_set_uri_map_tdir(rctx, NULL);
        }
    }
    htaccess_active_plan_pop(prev_re_ctx, prev_re_fn);
    lht_scratch_release(sc);
#undef MAIN_CLEANUP
    return req_cache_store_plan_or_deny(session, plan);
}
