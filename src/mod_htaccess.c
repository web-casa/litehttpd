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

#include "ls.h"
#include "htaccess_cache.h"
#include "htaccess_shm.h"
#include "htaccess_dirwalker.h"
#include "htaccess_directive.h"
#include "htaccess_exec_acl.h"
#include "htaccess_exec_aipolicy.h"
#include "htaccess_exec_verified_bot.h"
#include "htaccess_exec_redirect.h"
#include "htaccess_exec_php.h"
#include "htaccess_exec_env.h"
#include "htaccess_exec_brute_force.h"
#include "htaccess_exec_ratelimit.h"
#include "htaccess_exec_modsec.h"
#include "htaccess_exec_altcha.h"
#include "htaccess_exec_botchallenge.h"
#include "htaccess_esi.h"
#include "htaccess_stream.h"
#include "htaccess_exec_cache.h"
#include "htaccess_exec_header.h"
#include "htaccess_exec_expires.h"
#include "htaccess_exec_error_doc.h"
#include "htaccess_exec_files_match.h"
#include "htaccess_exec_options.h"
#include "htaccess_exec_require.h"
#include "htaccess_exec_limit.h"
#include "htaccess_exec_rewrite.h"
#include "htaccess_rewrite_native.h"
#include "htaccess_exec_auth.h"
#include "htaccess_exec_handler.h"
#include "htaccess_exec_dirindex.h"
#include "htaccess_exec_forcetype.h"
#include "htaccess_exec_encoding.h"
#include "htaccess_expr.h"
#include "htaccess_metrics.h"
#include "htaccess_policy_integrity.h"
#include "litehttpd_rs.h"
#include "htaccess_regex.h"
#include "htaccess_req_ctx.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <stdio.h>
#include <limits.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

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

static int resolve_esi_enabled(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                               const htaccess_directive_t *directives);

static int response_is_local_lscache_hit(lsi_session_t *session)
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

static const char *dirs_top_rewrite_base(const htaccess_directive_t *dirs)
{
    const char *base = NULL;
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_REWRITE_BASE && d->value)
            base = d->value;
    }
    return base;
}

static void inspect_session_cache_env(lsi_session_t *session, int *out_esi, int *out_optout)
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

static int req_cache_store_or_deny(lsi_session_t *session, htaccess_directive_t *dirs)
{
    if (req_cache_store(session, dirs) != 0) {
        lsi_session_set_status(session, 500);
        lsi_session_end_resp(session);
        return LSI_DENY;
    }
    return LSI_OK;
}

static htaccess_directive_t *req_cache_get(lsi_session_t *session)
{
    htaccess_req_ctx_t *ctx = htaccess_req_ctx_get(session, 0);
    return ctx ? ctx->directives : NULL;
}

static void req_cache_clear(lsi_session_t *session)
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
static int on_http_auth(lsi_session_t *session);
static int on_http_begin(lsi_session_t *session);
static int on_rcvd_resp_header(lsi_session_t *session);
static int on_send_resp_header(lsi_session_t *session);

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

/* ------------------------------------------------------------------ */
/*  ESI stream filter (RECV_RESP_BODY per chunk + RCVD_RESP_BODY flush) */
/*  All per-request ESI state lives in LSI_DATA_HTTP (htaccess_req_ctx_t) */
/*  so concurrent interleaved HTTP sessions on the same OLS event-loop  */
/*  worker thread never cross-contaminate or leak on client abort.      */
/* ------------------------------------------------------------------ */

static int esi_flush_parked(lsi_param_t *param, htaccess_req_ctx_t *rctx);

/* Finish ESI stream processing for this request: release esi_ctx and latch
 * initialized+bypass so duplicate RCVD calls or stray chunks never re-emit. */
static void esi_finish_request(htaccess_req_ctx_t *rctx)
{
    if (!rctx)
        return;
    htaccess_req_ctx_reset_esi(rctx);
    rctx->esi_initialized = 1;
    rctx->esi_bypass = 1;
}

/* Abort ESI stream processing fail-closed: release esi_ctx and latch esi_failed
 * so any subsequent RECV_RESP_BODY or RCVD_RESP_BODY callbacks reject the stream
 * instead of forwarding unfiltered chunks containing <esi:remove> or secrets. */
static int esi_abort_request(htaccess_req_ctx_t *rctx)
{
    if (rctx) {
        htaccess_req_ctx_reset_esi(rctx);
        rctx->esi_initialized = 1;
        rctx->esi_bypass = 0;
        rctx->esi_failed = 1;
    }
    return -1;
}

/* One-time gate per request: the directory opted in via EsiEnable AND the
 * response is untransformed text/html (esi_should_process also rejects
 * compressed bodies). */
static int esi_gate_check(lsi_session_t *session, htaccess_req_ctx_t *rctx)
{
    if (!rctx)
        return 0;

    int esi_on = resolve_esi_enabled(session, rctx, NULL);
    if (!esi_on)
        return 0;

    int ct_len = 0;
    const char *ct = NULL;
    char ct_buf[256];
    if (g_api && g_api->get_resp_header) {
        struct iovec iov[1];
        int n = g_api->get_resp_header((const lsi_session_t *)session, LSI_RSPHDR_CONTENT_TYPE,
                                       NULL, 0, iov, 1);
        if (n < 0)
            return -1;
        if (n > 0 && iov[0].iov_len > 0) {
            ct_len = (int)iov[0].iov_len;
            if (ct_len >= (int)sizeof(ct_buf))
                ct_len = (int)sizeof(ct_buf) - 1;
            memcpy(ct_buf, iov[0].iov_base, (size_t)ct_len);
            ct_buf[ct_len] = '\0';
            ct = ct_buf;
        }
    }
    if (!ct)
        ct = lsi_session_get_resp_content_type(session, &ct_len);

    int ce_len = 0;
    const char *ce = lsi_session_get_resp_header_by_name(session, "Content-Encoding", 16, &ce_len);
    if (ct_len < 0 || ce_len < 0)
        return -1;

    if (!esi_should_process(ct, ct_len, ce, ce_len))
        return 0;

    /* Loop protection: check subrequest marker header into per-request ctx */
    rctx->esi_subrequest = 0;
    int mk_len = 0;
    const char *mk = lsi_session_get_req_header_by_name(
        session, ESI_SUBREQ_MARKER, (int)(sizeof(ESI_SUBREQ_MARKER) - 1), &mk_len);
    if (mk && mk_len > 0)
        rctx->esi_subrequest = 1;
    return 1;
}

/* Parse a bounded millisecond timeout from an environment variable. */
static long parse_esi_timeout_env(const char *env_name, long dflt, long min_ms, long max_ms)
{
    const char *e = getenv(env_name);
    if (!e || !e[0])
        return dflt;
    errno = 0;
    char *end = NULL;
    long v = strtol(e, &end, 10);
    if (errno != 0 || end == e || *end != '\0' || v <= 0)
        return dflt;
    if (v < min_ms)
        return min_ms;
    if (v > max_ms)
        return max_ms;
    return v;
}

/* Append transformed bytes into c->dyn_hold without silent truncation.
 * Returns 0 on success, -1 on ESI_MAX_BUFFER overflow or OOM (leaving
 * existing c->dyn_hold untouched). */
static int esi_dyn_hold_append(esi_ctx_t *c, const char *data, size_t len)
{
    if (len == 0)
        return 0;
    if (!c || !data || len > ESI_MAX_BUFFER || c->dyn_hold_len > ESI_MAX_BUFFER - len)
        return -1;

    size_t need = c->dyn_hold_len + len + 1;
    if (!c->dyn_hold || need > c->dyn_hold_cap) {
        size_t nc = c->dyn_hold_cap ? c->dyn_hold_cap : 65536;
        while (nc < need) {
            if (nc >= ESI_MAX_BUFFER + 1) {
                nc = ESI_MAX_BUFFER + 1;
                break;
            }
            nc *= 2;
        }
        if (nc > ESI_MAX_BUFFER + 1)
            nc = ESI_MAX_BUFFER + 1;
        if (nc < need)
            return -1;
        char *nb = (char *)realloc(c->dyn_hold, nc);
        if (!nb)
            return -1;
        c->dyn_hold = nb;
        c->dyn_hold_cap = nc;
    }
    memcpy(c->dyn_hold + c->dyn_hold_len, data, len);
    c->dyn_hold_len += len;
    return 0;
}

/* Park unwritten bytes in c->buf[0..len), growing c->buf if needed.
 * Safely handles `data` aliasing inside `c->buf`. Returns 0 on success, -1 on OOM. */
static int esi_park_bytes(esi_ctx_t *c, const char *data, size_t len)
{
    if (!c || !data || len == 0)
        return 0;
    if (len > c->buf_cap) {
        int aliases = (c->buf != NULL && data >= c->buf && data < c->buf + c->buf_cap);
        size_t off = aliases ? (size_t)(data - c->buf) : 0;
        char *nb = (char *)realloc(c->buf, len + 1);
        if (!nb)
            return -1;
        c->buf = nb;
        c->buf_cap = len + 1;
        if (aliases)
            data = c->buf + off;
    }
    memmove(c->buf, data, len);
    c->pend_len = len;
    return 0;
}

/* Park two contiguous chunks (a followed by b) into c->buf[0..a_len+b_len).
 * `b` may alias `c->buf`; `a` must not alias `c->buf`. */
static int esi_park_two(esi_ctx_t *c, const char *a, size_t a_len, const char *b, size_t b_len)
{
    if (!c)
        return -1;
    if (a_len > (size_t)-1 - b_len)
        return -1;
    size_t total = a_len + b_len;
    if (total == 0)
        return 0;
    if (total > c->buf_cap) {
        int b_aliases = (b && c->buf && b >= c->buf && b < c->buf + c->buf_cap);
        size_t b_off = b_aliases ? (size_t)(b - c->buf) : 0;
        char *nb = (char *)realloc(c->buf, total + 1);
        if (!nb)
            return -1;
        c->buf = nb;
        c->buf_cap = total + 1;
        if (b_aliases)
            b = c->buf + b_off;
    }
    if (b_len > 0 && b)
        memmove(c->buf + a_len, b, b_len);
    if (a_len > 0 && a)
        memcpy(c->buf, a, a_len);
    c->pend_len = total;
    return 0;
}

/* ── Dynamic-include EOF join ──────────────────────────────────────── */
static void esi_dyn_join(lsi_param_t *param, htaccess_req_ctx_t *rctx)
{
    esi_ctx_t *c = rctx ? rctx->esi_ctx : NULL;
    if (!c || c->dyn_count == 0)
        return;

    lsi_session_t *session = (lsi_session_t *)param->session;

    long per =
        parse_esi_timeout_env("LITEHTTPD_ESI_DYN_TIMEOUT_MS", ESI_DYN_PER_MS_DFLT, 10, 30000);
    long total =
        parse_esi_timeout_env("LITEHTTPD_ESI_DYN_TOTAL_MS", ESI_DYN_TOTAL_MS_DFLT, 10, 30000);

    /* Parent headers forwarded to the fragment (session-dependent frags) */
    int hlen = 0;
    const char *host = lsi_session_get_req_header_by_name(session, "Host", 4, &hlen);
    char host_buf[512];
    if (host && hlen > 0) {
        if (hlen > 511)
            hlen = 511;
        memcpy(host_buf, host, (size_t)hlen);
        host_buf[hlen] = '\0';
        host = host_buf;
    } else {
        host = NULL;
    }
    int clen = 0;
    const char *cookie = lsi_session_get_req_header_by_name(session, "Cookie", 6, &clen);
    char cookie_buf[2048];
    if (cookie && clen > 0) {
        if (clen > 2047)
            clen = 2047;
        memcpy(cookie_buf, cookie, (size_t)clen);
        cookie_buf[clen] = '\0';
        cookie = cookie_buf;
    } else {
        cookie = NULL;
    }

    struct timespec ts_start;
    clock_gettime(CLOCK_MONOTONIC, &ts_start);
    uint64_t start_ms = (uint64_t)ts_start.tv_sec * 1000u + (uint64_t)ts_start.tv_nsec / 1000000u;
    uint64_t deadline_ms = start_ms + (uint64_t)(total > 0 ? total : 0);

    for (int i = 0; i < c->dyn_count; i++) {
        struct timespec ts_now;
        clock_gettime(CLOCK_MONOTONIC, &ts_now);
        uint64_t now_ms = (uint64_t)ts_now.tv_sec * 1000u + (uint64_t)ts_now.tv_nsec / 1000000u;
        if (now_ms >= deadline_ms)
            break;
        uint64_t rem = deadline_ms - now_ms;
        int budget = (int)((uint64_t)per < rem ? (uint64_t)per : rem);
        if (budget <= 0)
            break;
        char *body = NULL;
        if (esi_dyn_fetch_fn)
            body = esi_dyn_fetch_fn(c->dyn_uri[i], host, cookie, budget);
        if (body)
            LHT_METRICS_INC(esi_includes_dynamic_total);
        else
            LHT_METRICS_INC(esi_includes_failed_total);
        esi_dyn_splice(c, i, body, body ? strlen(body) : 0);
        free(body);
    }
    esi_dyn_strip_remaining(c);
}

static void populate_esi_vars_from_session(esi_ctx_t *ctx, lsi_session_t *session)
{
    if (!ctx || !session)
        return;
    int len = 0;
    const char *v = lsi_session_get_req_header_by_name(session, "User-Agent", 10, &len);
    esi_ctx_set_var_slice(&ctx->var_user_agent, &ctx->var_user_agent_len, v, len);
    v = lsi_session_get_req_header_by_name(session, "Cookie", 6, &len);
    esi_ctx_set_var_slice(&ctx->var_cookie, &ctx->var_cookie_len, v, len);
    v = lsi_session_get_req_header_by_name(session, "Referer", 7, &len);
    esi_ctx_set_var_slice(&ctx->var_referer, &ctx->var_referer_len, v, len);
    v = lsi_session_get_req_header_by_name(session, "Host", 4, &len);
    esi_ctx_set_var_slice(&ctx->var_host, &ctx->var_host_len, v, len);
    v = lsi_session_get_query_string(session, &len);
    esi_ctx_set_var_slice(&ctx->var_query_string, &ctx->var_query_string_len, v, len);
    v = lsi_session_get_method(session, &len);
    esi_ctx_set_var_slice(&ctx->var_request_method, &ctx->var_request_method_len, v, len);
    v = lsi_session_get_client_ip(session, &len);
    esi_ctx_set_var_slice(&ctx->var_remote_addr, &ctx->var_remote_addr_len, v, len);
}

int on_recv_resp_body_esi_hook(lsi_param_t *param)
{
    lsi_session_t *session = (lsi_session_t *)param->session;
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
    if (!rctx)
        return ht_stream_write(param, (const char *)param->ptr1, param->len1);
    if (rctx->esi_failed)
        return -1;
    if (rctx->drop_resp_body) {
        if (param->flag_in & LSI_CBFI_EOF)
            (void)ht_stream_write(param, NULL, 0);
        return param->len1;
    }

    /* First body chunk for this session? Evaluate the gate once, then engage or bypass. */
    if (!rctx->esi_initialized) {
        rctx->esi_initialized = 1;
        int gate_rc = esi_gate_check(session, rctx);
        if (gate_rc < 0) {
            rctx->drop_resp_body = 1;
            return esi_abort_request(
                rctx); /* Fail closed on header-read error: never pass raw <esi:remove> through */
        }
        if (gate_rc > 0) {
            int dr_len = 0;
            const char *dr = lsi_session_get_doc_root(session, &dr_len);
            rctx->esi_ctx = (esi_ctx_t *)malloc(sizeof(esi_ctx_t));
            if (rctx->esi_ctx) {
                esi_ctx_init(rctx->esi_ctx, dr, (size_t)(dr_len > 0 ? dr_len : 0));
                if (!rctx->esi_ctx->buf)
                    return esi_abort_request(rctx);
                populate_esi_vars_from_session(rctx->esi_ctx, session);
                rctx->esi_ctx->subrequest = rctx->esi_subrequest;
                rctx->esi_bypass = 0;
                LHT_METRICS_INC(esi_responses_total);
            } else {
                return esi_abort_request(
                    rctx); /* Fail closed on OOM: never pass raw <esi:remove> through */
            }
        } else {
            rctx->esi_bypass = 1;
        }
    }

    if (rctx->esi_bypass)
        return ht_stream_write(param, (const char *)param->ptr1, param->len1);
    if (!rctx->esi_ctx)
        return esi_abort_request(rctx);

    {
        int fr = esi_flush_parked(param, rctx);
        if (fr == 0)
            return 0; /* parked output still blocked; ask OLS to re-deliver chunk */
        if (fr < 0)
            return esi_abort_request(rctx);
    }

    esi_ctx_t *c = rctx->esi_ctx;
    const char *in_ptr = (const char *)param->ptr1;
    size_t in_len = (param->len1 > 0 && in_ptr != NULL) ? (size_t)param->len1 : 0;
    size_t in_off = 0;

    while (in_off < in_len) {
        char *out = NULL;
        size_t out_len = 0;
        size_t prev_hold = c->hold_len;
        size_t step = esi_process(c, in_ptr + in_off, in_len - in_off, &out, &out_len);
        if (c->error)
            return esi_abort_request(rctx);
        if (step > in_len - in_off)
            step = in_len - in_off;
        in_off += step;

        if (c->dyn_holding) {
            if (out_len == 0) {
                if (step == 0 && c->hold_len == prev_hold)
                    break;
                continue;
            }
            if (esi_dyn_hold_append(c, out, out_len) == 0)
                continue;
            /* Buffer limit reached or OOM: leave hold mode, disable further dynamic
             * placeholder emission, strip any placeholders from BOTH `dyn_hold` and
             * current `out`, and flush with backpressure preservation. */
            c->dyn_holding = 0;
            c->dyn_disabled = 1;
            out_len = esi_dyn_strip_buf(c, out, out_len);
            if (c->dyn_hold && c->dyn_hold_len > 0) {
                esi_dyn_strip_remaining(c);
                if (c->dyn_hold_len > 0) {
                    int hw = ht_stream_write(param, c->dyn_hold, (int)c->dyn_hold_len);
                    if (hw < 0)
                        return esi_abort_request(rctx);
                    if ((size_t)hw < c->dyn_hold_len) {
                        if (esi_park_two(c, c->dyn_hold + hw, c->dyn_hold_len - (size_t)hw, out,
                                         out_len) != 0) {
                            c->dyn_hold_len = 0;
                            return esi_abort_request(rctx);
                        }
                        if (param->flag_out)
                            *param->flag_out |= LSI_CBFO_BUFFERED;
                        c->dyn_hold_len = 0;
                        return (int)in_off;
                    }
                }
                c->dyn_hold_len = 0;
            }
        }

        if (out_len > 0) {
            int written = ht_stream_write(param, out, (int)out_len);
            if (written < 0)
                return esi_abort_request(rctx);
            if ((size_t)written < out_len) {
                size_t rest = out_len - (size_t)written;
                if (esi_park_bytes(c, out + written, rest) != 0)
                    return esi_abort_request(rctx);
                if (param->flag_out)
                    *param->flag_out |= LSI_CBFO_BUFFERED;
                return (int)in_off;
            }
        } else if (step == 0 && c->hold_len == prev_hold) {
            break;
        }
    }

    if (!(param->flag_in & LSI_CBFI_EOF))
        return param->len1;

    if (c->dyn_holding) {
        char *fin_out = NULL;
        size_t fin_len = 0;
        esi_finish(c, &fin_out, &fin_len); /* flush held-back partial tags */
        if (c->error)
            return esi_abort_request(rctx);
        if (c->hold_len == 0 && esi_dyn_hold_append(c, fin_out, fin_len) == 0) {
            esi_dyn_join(param, rctx);
            c->dyn_holding = 0;
            if (c->dyn_hold_len > 0) {
                int hw = ht_stream_write(param, c->dyn_hold, (int)c->dyn_hold_len);
                if (hw < 0)
                    return esi_abort_request(rctx);
                if ((size_t)hw < c->dyn_hold_len) {
                    if (esi_park_bytes(c, c->dyn_hold + hw, c->dyn_hold_len - (size_t)hw) != 0) {
                        c->dyn_hold_len = 0;
                        return esi_abort_request(rctx);
                    }
                    if (param->flag_out)
                        *param->flag_out |= LSI_CBFO_BUFFERED;
                    c->dyn_hold_len = 0;
                    return (int)in_off;
                }
                c->dyn_hold_len = 0;
            }
            ht_stream_write(param, NULL, 0); /* end of stream */
            esi_finish_request(rctx);
            return param->len1;
        }
        /* Overflow/OOM appending final chunk or multi-step unclosed <esi:vars> hold:
         * join captured dynamic fragments, flush dyn_hold + fin_out, then drain any
         * remaining c->hold_len below. */
        esi_dyn_join(param, rctx);
        c->dyn_holding = 0;
        if (c->dyn_hold && c->dyn_hold_len > 0) {
            int hw = ht_stream_write(param, c->dyn_hold, (int)c->dyn_hold_len);
            if (hw < 0)
                return esi_abort_request(rctx);
            if ((size_t)hw < c->dyn_hold_len) {
                if (esi_park_two(c, c->dyn_hold + hw, c->dyn_hold_len - (size_t)hw, fin_out,
                                 fin_len) != 0) {
                    c->dyn_hold_len = 0;
                    return esi_abort_request(rctx);
                }
                if (param->flag_out)
                    *param->flag_out |= LSI_CBFO_BUFFERED;
                c->dyn_hold_len = 0;
                return (int)in_off;
            }
            c->dyn_hold_len = 0;
        }
        if (fin_len > 0) {
            int fw = ht_stream_write(param, fin_out, (int)fin_len);
            if (fw < 0)
                return esi_abort_request(rctx);
            if ((size_t)fw < fin_len) {
                if (esi_park_bytes(c, fin_out + fw, fin_len - (size_t)fw) != 0)
                    return esi_abort_request(rctx);
                if (param->flag_out)
                    *param->flag_out |= LSI_CBFO_BUFFERED;
                return (int)in_off;
            }
        }
        if (c->hold_len == 0) {
            ht_stream_write(param, NULL, 0); /* end of stream */
            esi_finish_request(rctx);
            return param->len1;
        }
    }

    do {
        char *fin_out = NULL;
        size_t fin_len = 0;
        size_t prev_hold = c->hold_len;
        esi_finish(c, &fin_out, &fin_len);
        if (c->error)
            return esi_abort_request(rctx);
        if (fin_len > 0) {
            int written = ht_stream_write(param, fin_out, (int)fin_len);
            if (written < 0)
                return esi_abort_request(rctx);
            if ((size_t)written < fin_len) {
                size_t rest = fin_len - (size_t)written;
                if (esi_park_bytes(c, fin_out + written, rest) != 0)
                    return esi_abort_request(rctx);
                if (param->flag_out)
                    *param->flag_out |= LSI_CBFO_BUFFERED;
                return (int)in_off;
            }
        }
        if (c->hold_len > 0 && c->hold_len == prev_hold && fin_len == 0)
            break;
    } while (c->hold_len > 0);

    ht_stream_write(param, NULL, 0); /* end of stream */
    esi_finish_request(rctx);
    return param->len1;
}

/* Flush parked output bytes.
 * Returns:  1 = nothing parked or fully flushed,
 *           0 = partial write (remainder re-parked, LSI_CBFO_BUFFERED set),
 *          -1 = hard downstream write error. */
static int esi_flush_parked(lsi_param_t *param, htaccess_req_ctx_t *rctx)
{
    if (!rctx || !rctx->esi_ctx || rctx->esi_ctx->pend_len == 0)
        return 1;
    int flushed = ht_stream_write(param, rctx->esi_ctx->buf, (int)rctx->esi_ctx->pend_len);
    if (flushed < 0)
        return -1;
    if ((size_t)flushed < rctx->esi_ctx->pend_len) {
        size_t rest = rctx->esi_ctx->pend_len - (size_t)flushed;
        memmove(rctx->esi_ctx->buf, rctx->esi_ctx->buf + flushed, rest);
        rctx->esi_ctx->pend_len = rest;
        if (param->flag_out)
            *param->flag_out |= LSI_CBFO_BUFFERED;
        return 0;
    }
    rctx->esi_ctx->pend_len = 0;
    return 1;
}

int on_rcvd_resp_body_esi_hook(lsi_param_t *param)
{
    lsi_session_t *session = (lsi_session_t *)param->session;
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
    if (!rctx)
        return LSI_OK;
    if (rctx->esi_failed)
        return LSI_ERROR;
    if (rctx->drop_resp_body) {
        if (param->hook_chain != NULL || ht_stream_write_test_fn != NULL)
            (void)ht_stream_write(param, NULL, 0);
        esi_finish_request(rctx);
        return LSI_OK;
    }

    if (!rctx->esi_bypass && rctx->esi_ctx &&
        (param->hook_chain != NULL || ht_stream_write_test_fn != NULL)) {
        int fr = esi_flush_parked(param, rctx);
        if (fr <= 0) {
            /* RCVD_RESP_BODY is a terminal notification hook (not re-invocable):
             * if downstream errored or rejected parked bytes, signal LSI_ERROR
             * so OLS does not treat a truncated response as successful. */
            (void)esi_abort_request(rctx);
            return LSI_ERROR;
        }
        esi_ctx_t *c = rctx->esi_ctx;
        if (c->dyn_holding) {
            char *out = NULL;
            size_t out_len = 0;
            esi_finish(c, &out, &out_len);
            if (c->error) {
                (void)esi_abort_request(rctx);
                return LSI_ERROR;
            }
            int appended = (c->hold_len == 0 && esi_dyn_hold_append(c, out, out_len) == 0);
            esi_dyn_join(param, rctx);
            c->dyn_holding = 0;
            if (c->dyn_hold_len > 0) {
                int hw = ht_stream_write(param, c->dyn_hold, (int)c->dyn_hold_len);
                size_t dh_len = c->dyn_hold_len;
                c->dyn_hold_len = 0;
                if (hw < 0 || (size_t)hw < dh_len) {
                    (void)esi_abort_request(rctx);
                    return LSI_ERROR;
                }
            }
            if (!appended && out_len > 0 && out) {
                int ow = ht_stream_write(param, out, (int)out_len);
                if (ow < 0 || (size_t)ow < out_len) {
                    (void)esi_abort_request(rctx);
                    return LSI_ERROR;
                }
            }
        }
        while (c->hold_len > 0 || c->state != ESI_STATE_PASSTHROUGH) {
            char *out = NULL;
            size_t out_len = 0;
            size_t prev_hold = c->hold_len;
            esi_finish(c, &out, &out_len);
            if (c->error) {
                (void)esi_abort_request(rctx);
                return LSI_ERROR;
            }
            if (out_len > 0 && out) {
                int ow = ht_stream_write(param, out, (int)out_len);
                if (ow < 0 || (size_t)ow < out_len) {
                    (void)esi_abort_request(rctx);
                    return LSI_ERROR;
                }
            }
            if (c->hold_len > 0 && c->hold_len == prev_hold && out_len == 0)
                break;
            if (c->hold_len == 0)
                break;
        }
        ht_stream_write(param, NULL, 0); /* end of stream */
    }
    esi_finish_request(rctx);
    return LSI_OK;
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

static int on_http_end_hook(lsi_param_t *param)
{
    if (!param || !param->session)
        return LSI_OK;
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get((lsi_session_t *)param->session, 0);
    if (rctx)
        htaccess_req_ctx_release_inflight(rctx);
    return LSI_OK;
}

static int on_send_resp_body_drop_hook(lsi_param_t *param)
{
    if (!param)
        return LSI_OK;
    if (param->flag_in & LSI_CBFI_EOF)
        (void)ht_stream_write(param, NULL, 0);
    return param->len1;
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

LSMODULE_EXPORT lsi_module_t MNAME = {
    LSI_MODULE_SIGNATURE,
    mod_htaccess_init,     /* init_pf callback */
    &g_altcha_req_handler, /* reqhandler (registered on-demand for POST ?__lha=verify) */
    NULL,                  /* config_parser */
    "ols-htaccess v1.0",   /* about */
    server_hooks,          /* serverhook array */
    {0}                    /* reserved */
};

/* ------------------------------------------------------------------ */
/*  Helper: extract target directory from URI                          */
/*  Strips the filename component, keeping only the directory path.    */
/*  Returns a malloc'd string the caller must free.                    */
/* ------------------------------------------------------------------ */

static int path_has_dotdot_segment(const char *p)
{
    while (p && *p) {
        if (*p == '/') {
            p++;
            continue;
        }
        const char *seg_end = strchr(p, '/');
        size_t seg_len = seg_end ? (size_t)(seg_end - p) : strlen(p);
        if (seg_len == 2 && p[0] == '.' && p[1] == '.')
            return 1;
        p += seg_len;
    }
    return 0;
}

static char *build_target_dir(const char *doc_root, int doc_root_len, const char *uri, int uri_len)
{
    /* Strip query string before computing directory component */
    int plain_len = uri_len;
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    if (q)
        plain_len = (int)(q - uri);

    /* Strip trailing slash from doc_root if present */
    int dr_len = doc_root_len;
    while (dr_len > 0 && doc_root[dr_len - 1] == '/')
        dr_len--;

    /* Find last '/' in plain URI to strip filename — UNLESS the full URI
     * itself resolves to an existing directory on disk (e.g. GET /subdir
     * without trailing slash), in which case keep the directory component so
     * /subdir/.htaccess (Options -Indexes, Require, Auth) is walked! */
    int dir_len = plain_len;
    if (plain_len > 0 && uri[plain_len - 1] != '/') {
        int is_existing_dir = 0;
        const char *cand_uri = uri;
        int cand_uri_len = plain_len;
        if (cand_uri_len > 0 && cand_uri[0] == '/') {
            cand_uri++;
            cand_uri_len--;
        }
        size_t cand_total = (size_t)dr_len + 1 + (size_t)cand_uri_len + 1;
        if (cand_total < PATH_MAX) {
            char cand_path[PATH_MAX];
            memcpy(cand_path, doc_root, (size_t)dr_len);
            cand_path[dr_len] = '/';
            if (cand_uri_len > 0)
                memcpy(cand_path + dr_len + 1, cand_uri, (size_t)cand_uri_len);
            cand_path[dr_len + 1 + cand_uri_len] = '\0';
            if (!path_has_dotdot_segment(cand_path)) {
                struct stat dir_st;
                if (stat(cand_path, &dir_st) == 0 && S_ISDIR(dir_st.st_mode))
                    is_existing_dir = 1;
            }
        }
        if (!is_existing_dir) {
            while (dir_len > 0 && uri[dir_len - 1] != '/')
                dir_len--;
        }
    }
    /* dir_len now covers the directory path */
    if (dir_len == 0)
        dir_len = 1; /* at least "/" */

    /* Strip leading slash from URI dir portion to avoid double slash */
    const char *uri_part = uri;
    int uri_part_len = dir_len;
    if (uri_part_len > 0 && uri_part[0] == '/') {
        uri_part++;
        uri_part_len--;
    }

    /* Fail closed if constructed path would exceed PATH_MAX */
    size_t total = (size_t)dr_len + 1 + (size_t)uri_part_len + 1;
    if (total >= PATH_MAX)
        return NULL;

    char *result = (char *)malloc(total);
    if (!result)
        return NULL;

    memcpy(result, doc_root, (size_t)dr_len);
    result[dr_len] = '/';
    if (uri_part_len > 0)
        memcpy(result + dr_len + 1, uri_part, (size_t)uri_part_len);
    result[dr_len + 1 + uri_part_len] = '\0';

    /* Reject any ".." segment up front before touching the filesystem */
    if (path_has_dotdot_segment(result)) {
        free(result);
        return NULL;
    }

    /* Path traversal protection: resolve and verify within doc_root.
     * Heap scratch obeys AGENTS.md §4.3 (avoids 4*PATH_MAX = 16 KB stack frame). */
    struct {
        char resolved_target[PATH_MAX];
        char dr_nul[PATH_MAX];
        char parent[PATH_MAX];
        char resolved_parent[PATH_MAX];
    } *psc = malloc(sizeof(*psc));
    if (!psc) {
        free(result);
        return NULL;
    }

    /* Cache resolved doc_root — it rarely changes between requests */
    static __thread char cached_doc_root[PATH_MAX];
    static __thread char cached_resolved_root[PATH_MAX];
    static __thread int cached_root_valid = 0;
    static __thread size_t cached_root_rlen = 0;

    if (doc_root_len >= (int)sizeof(psc->dr_nul)) {
        free(psc);
        free(result);
        return NULL;
    }
    memcpy(psc->dr_nul, doc_root, (size_t)doc_root_len);
    psc->dr_nul[doc_root_len] = '\0';

    /* Invalidate cache if doc_root changed */
    if (!cached_root_valid || strcmp(cached_doc_root, psc->dr_nul) != 0) {
        if (!realpath(psc->dr_nul, cached_resolved_root)) {
            cached_root_valid = 0;
            snprintf(cached_resolved_root, sizeof(cached_resolved_root), "%s", psc->dr_nul);
            cached_root_rlen = strlen(cached_resolved_root);
        } else {
            snprintf(cached_doc_root, sizeof(cached_doc_root), "%s", psc->dr_nul);
            cached_root_rlen = strlen(cached_resolved_root);
            cached_root_valid = 1;
        }
        while (cached_root_rlen > 1 && cached_resolved_root[cached_root_rlen - 1] == '/')
            cached_resolved_root[--cached_root_rlen] = '\0';
    }

    if (!realpath(result, psc->resolved_target)) {
        /* Target doesn't fully resolve — find the longest existing parent,
         * resolve it, and validate it stays within doc_root. */
        snprintf(psc->parent, sizeof(psc->parent), "%s", result);

        char *slash = psc->parent + strlen(psc->parent);
        while (slash > psc->parent) {
            *slash = '\0';
            slash--;
            while (slash > psc->parent && *slash != '/')
                slash--;
            if (slash > psc->parent) {
                if (realpath(psc->parent, psc->resolved_parent)) {
                    if (strncmp(psc->resolved_parent, cached_resolved_root, cached_root_rlen) !=
                            0 ||
                        (cached_root_rlen > 1 && psc->resolved_parent[cached_root_rlen] != '/' &&
                         psc->resolved_parent[cached_root_rlen] != '\0')) {
                        free(psc);
                        free(result);
                        return NULL;
                    }
                    free(psc);
                    return result; /* Parent verified OK and no ".." in suffix */
                }
            }
        }
        /* No existing parent resolved (virtual/mock docroot); ".." already rejected */
        free(psc);
        return result;
    }

    if (strncmp(psc->resolved_target, cached_resolved_root, cached_root_rlen) != 0 ||
        (cached_root_rlen > 1 && psc->resolved_target[cached_root_rlen] != '/' &&
         psc->resolved_target[cached_root_rlen] != '\0')) {
        free(psc);
        free(result);
        return NULL;
    }

    /* Return canonicalized path so DirWalker traverses real directories */
    char *canon = strdup(psc->resolved_target);
    free(psc);
    free(result);
    return canon;
}

static int directory_has_common_index(lsi_session_t *session, const char *target_dir)
{
    static const char *const candidates[] = {"index.php",    "index.html",  "index.htm",
                                             "default.html", "default.htm", NULL};
    size_t dir_len;
    int need_slash;

    if (!session || !target_dir)
        return 0;

    dir_len = strlen(target_dir);
    need_slash = (dir_len > 0 && target_dir[dir_len - 1] != '/') ? 1 : 0;

    for (int i = 0; candidates[i] != NULL; ++i) {
        size_t name_len = strlen(candidates[i]);
        char *path = (char *)malloc(dir_len + (size_t)need_slash + name_len + 1);
        if (!path)
            return 0;

        memcpy(path, target_dir, dir_len);
        if (need_slash)
            path[dir_len] = '/';
        memcpy(path + dir_len + (size_t)need_slash, candidates[i], name_len + 1);

        if (lsi_session_file_exists(session, path)) {
            free(path);
            return 1;
        }
        free(path);
    }

    /* Also recognize any non-.ht* regular file on disk (e.g. custom vhost
     * `indexFiles welcome.txt` or `.landing`) so URI_MAP does not reject valid
     * custom vhost index files before OLS HSPS_FILE_MAP runs; if OLS finds no
     * configured indexFiles match, on_http_auth enforces Options -Indexes (403). */
    DIR *dp = opendir(target_dir);
    if (dp) {
        char *path = (char *)malloc(PATH_MAX);
        if (path) {
            struct dirent *de;
            while ((de = readdir(dp)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 ||
                    strncasecmp(de->d_name, ".ht", 3) == 0) {
                    continue;
                }
                int pn = snprintf(path, PATH_MAX, "%s%s%s", target_dir, need_slash ? "/" : "",
                                  de->d_name);
                if (pn > 0 && pn < PATH_MAX) {
                    struct stat fst;
                    if (lsi_session_file_exists(session, path) ||
                        (stat(path, &fst) == 0 && S_ISREG(fst.st_mode))) {
                        free(path);
                        closedir(dp);
                        return 1;
                    }
                }
            }
            free(path);
        }
        closedir(dp);
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/*  Helper: length-bounded case-insensitive substring search           */
/* ------------------------------------------------------------------ */

static const char *mem_find_ci(const char *hay, int hay_len, const char *needle)
{
    if (!hay || hay_len <= 0 || !needle)
        return NULL;
    size_t nlen = strlen(needle);
    if (nlen == 0 || (int)nlen > hay_len)
        return NULL;
    for (int i = 0; i + (int)nlen <= hay_len; i++) {
        if (strncasecmp(hay + i, needle, nlen) == 0)
            return hay + i;
    }
    return NULL;
}

/**
 * Check if any path segment in a length-bounded URI (before '?') begins with
 * ".ht" (case-insensitive). Blocks /.htaccess/, /.htaccess/foo, /.htpasswd, etc.
 */
static int uri_has_dot_ht_segment(const char *uri, int uri_len)
{
    if (!uri || uri_len <= 0)
        return 0;
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    int plain_len = q ? (int)(q - uri) : uri_len;

    int i = 0;
    while (i < plain_len) {
        while (i < plain_len && uri[i] == '/')
            i++;
        int start = i;
        while (i < plain_len && uri[i] != '/')
            i++;
        int seg_len = i - start;
        if (seg_len >= 3 && strncasecmp(uri + start, ".ht", 3) == 0)
            return 1;
    }
    return 0;
}

/**
 * Check whether ANY non-empty path segment of URI (before '?') matches a
 * <FilesMatch> regex. Returns 1 on match, 0 on no match, -1 on regex error.
 */
static int uri_matches_filesmatch_pattern(const char *pattern, const char *uri, int uri_len)
{
    if (!pattern || !uri || uri_len <= 0)
        return 0;
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    int plain_len = q ? (int)(q - uri) : uri_len;

    char seg[1024];
    int saw_error = 0;
    int i = 0;
    while (i < plain_len) {
        while (i < plain_len && uri[i] == '/')
            i++;
        int start = i;
        while (i < plain_len && uri[i] != '/')
            i++;
        int seg_len = i - start;
        if (seg_len <= 0)
            continue;
        if (seg_len >= (int)sizeof(seg))
            seg_len = (int)sizeof(seg) - 1;
        memcpy(seg, uri + start, (size_t)seg_len);
        seg[seg_len] = '\0';
        int rc = fm_regex_matches(pattern, seg);
        if (rc == 1)
            return 1;
        if (rc < 0)
            saw_error = 1;
    }
    return saw_error ? -1 : 0;
}

/* ------------------------------------------------------------------ */
/*  Logging helpers (19.4)                                             */
/* ------------------------------------------------------------------ */

/**
 * Log a successful directive application at DEBUG level.
 * Format: "Applying directive <type> at <filepath>:<line>"
 */
static void log_directive_ok(lsi_session_t *session, const htaccess_directive_t *dir,
                             const char *type_str)
{
    const char *file = dir->name ? dir->name : "(unknown)";
    lsi_log(session, LSI_LOG_DEBUG, "Applying directive %s at %s:%d", type_str, file,
            dir->line_number);
}

/**
 * Log a directive failure at WARN level.
 * Format: "Directive <type> failed at <filepath>:<line>: <reason>"
 */
static void log_directive_fail(lsi_session_t *session, const htaccess_directive_t *dir,
                               const char *type_str, const char *reason)
{
    const char *file = dir->name ? dir->name : "(unknown)";
    lsi_log(session, LSI_LOG_WARN, "Directive %s failed at %s:%d: %s", type_str, file,
            dir->line_number, reason);
}

/**
 * Return a human-readable string for a directive type.
 */
static const char *directive_type_str(directive_type_t type)
{
    switch (type) {
    case DIR_HEADER_SET:
        return "Header set";
    case DIR_HEADER_UNSET:
        return "Header unset";
    case DIR_HEADER_APPEND:
        return "Header append";
    case DIR_HEADER_MERGE:
        return "Header merge";
    case DIR_HEADER_ADD:
        return "Header add";
    case DIR_REQUEST_HEADER_SET:
        return "RequestHeader set";
    case DIR_REQUEST_HEADER_UNSET:
        return "RequestHeader unset";
    case DIR_PHP_VALUE:
        return "php_value";
    case DIR_PHP_FLAG:
        return "php_flag";
    case DIR_PHP_ADMIN_VALUE:
        return "php_admin_value";
    case DIR_PHP_ADMIN_FLAG:
        return "php_admin_flag";
    case DIR_ORDER:
        return "Order";
    case DIR_ALLOW_FROM:
        return "Allow from";
    case DIR_DENY_FROM:
        return "Deny from";
    case DIR_REDIRECT:
        return "Redirect";
    case DIR_REDIRECT_MATCH:
        return "RedirectMatch";
    case DIR_ERROR_DOCUMENT:
        return "ErrorDocument";
    case DIR_FALLBACK_RESOURCE:
        return "FallbackResource";
    case DIR_FILES_MATCH:
        return "FilesMatch";
    case DIR_EXPIRES_ACTIVE:
        return "ExpiresActive";
    case DIR_EXPIRES_BY_TYPE:
        return "ExpiresByType";
    case DIR_SETENV:
        return "SetEnv";
    case DIR_SETENVIF:
        return "SetEnvIf";
    case DIR_BROWSER_MATCH:
        return "BrowserMatch";
    case DIR_BRUTE_FORCE_PROTECTION:
        return "BruteForceProtection";
    case DIR_BRUTE_FORCE_ALLOWED_ATTEMPTS:
        return "BruteForceAllowedAttempts";
    case DIR_BRUTE_FORCE_WINDOW:
        return "BruteForceWindow";
    case DIR_BRUTE_FORCE_ACTION:
        return "BruteForceAction";
    case DIR_BRUTE_FORCE_THROTTLE_DURATION:
        return "BruteForceThrottleDuration";
    /* v2 types */
    case DIR_IFMODULE:
        return "IfModule";
    case DIR_OPTIONS:
        return "Options";
    case DIR_FILES:
        return "Files";
    case DIR_HEADER_ALWAYS_SET:
        return "Header always set";
    case DIR_HEADER_ALWAYS_UNSET:
        return "Header always unset";
    case DIR_HEADER_ALWAYS_APPEND:
        return "Header always append";
    case DIR_HEADER_ALWAYS_MERGE:
        return "Header always merge";
    case DIR_HEADER_ALWAYS_ADD:
        return "Header always add";
    case DIR_EXPIRES_DEFAULT:
        return "ExpiresDefault";
    case DIR_REQUIRE_ALL_GRANTED:
        return "Require all granted";
    case DIR_REQUIRE_ALL_DENIED:
        return "Require all denied";
    case DIR_REQUIRE_IP:
        return "Require ip";
    case DIR_REQUIRE_NOT_IP:
        return "Require not ip";
    case DIR_REQUIRE_ANY_OPEN:
        return "RequireAny";
    case DIR_REQUIRE_ALL_OPEN:
        return "RequireAll";
    case DIR_REQUIRE_NONE_OPEN:
        return "RequireNone";
    case DIR_LIMIT:
        return "Limit";
    case DIR_LIMIT_EXCEPT:
        return "LimitExcept";
    case DIR_AUTH_TYPE:
        return "AuthType";
    case DIR_AUTH_NAME:
        return "AuthName";
    case DIR_AUTH_USER_FILE:
        return "AuthUserFile";
    case DIR_AUTH_GROUP_FILE:
        return "AuthGroupFile";
    case DIR_REQUIRE_VALID_USER:
        return "Require valid-user";
    case DIR_REQUIRE_USER:
        return "Require user";
    case DIR_REQUIRE_GROUP:
        return "Require group";
    case DIR_REQUIRE_EXPR:
        return "Require expr";
    case DIR_REQUIRE_INVALID:
        return "Require (invalid)";
    case DIR_REQUIRE_ENV:
        return "Require env";
    case DIR_ADD_HANDLER:
        return "AddHandler";
    case DIR_SET_HANDLER:
        return "SetHandler";
    case DIR_REMOVE_TYPE:
        return "RemoveType";
    case DIR_REMOVE_HANDLER:
        return "RemoveHandler";
    case DIR_ACTION:
        return "Action";
    case DIR_ADD_TYPE:
        return "AddType";
    case DIR_DIRECTORY_INDEX:
        return "DirectoryIndex";
    case DIR_FORCE_TYPE:
        return "ForceType";
    case DIR_ADD_ENCODING:
        return "AddEncoding";
    case DIR_ADD_CHARSET:
        return "AddCharset";
    case DIR_BRUTE_FORCE_X_FORWARDED_FOR:
        return "BruteForceXForwardedFor";
    case DIR_BRUTE_FORCE_WHITELIST:
        return "BruteForceWhitelist";
    case DIR_BRUTE_FORCE_PROTECT_PATH:
        return "BruteForceProtectPath";
    case DIR_BRUTE_FORCE_TRUSTED_PROXY:
        return "BruteForceTrustedProxy";
    case DIR_SETENVIF_NOCASE:
        return "SetEnvIfNoCase";
    case DIR_HEADER_EDIT:
        return "Header edit";
    case DIR_HEADER_EDIT_STAR:
        return "Header edit*";
    case DIR_HEADER_ALWAYS_EDIT:
        return "Header always edit";
    case DIR_HEADER_ALWAYS_EDIT_STAR:
        return "Header always edit*";
    case DIR_REWRITE_ENGINE:
        return "RewriteEngine";
    case DIR_REWRITE_BASE:
        return "RewriteBase";
    case DIR_REWRITE_COND:
        return "RewriteCond";
    case DIR_REWRITE_RULE:
        return "RewriteRule";
    case DIR_ADD_DEFAULT_CHARSET:
        return "AddDefaultCharset";
    case DIR_DEFAULT_TYPE:
        return "DefaultType";
    case DIR_SATISFY:
        return "Satisfy";
    case DIR_REWRITE_OPTIONS:
        return "RewriteOptions";
    case DIR_REWRITE_MAP:
        return "RewriteMap";
    case DIR_IF:
        return "If";
    case DIR_ELSEIF:
        return "ElseIf";
    case DIR_ELSE:
        return "Else";
    case DIR_CACHE_ENABLE:
        return "CacheEnable";
    case DIR_CACHE_DISABLE:
        return "CacheDisable";
    case DIR_CACHE_MAX_EXPIRE:
        return "CacheMaxExpire";
    case DIR_CACHE_DEFAULT_EXPIRE:
        return "CacheDefaultExpire";
    case DIR_RATE_LIMIT:
        return "RateLimit";
    case DIR_SEC_RULE_ENGINE:
        return "SecRuleEngine";
    case DIR_ESI_ENABLE:
        return "EsiEnable";
    case DIR_BOT_CHALLENGE:
        return "BotChallenge";
    case DIR_BOT_CHALLENGE_TTL:
        return "BotChallengeTTL";
    case DIR_BOT_CHALLENGE_DIFFICULTY:
        return "BotChallengeDifficulty";
    case DIR_BOT_CHALLENGE_EXEMPT:
        return "BotChallengeExempt";
    case DIR_BOT_CHALLENGE_TRUSTED_PROXY:
        return "BotChallengeTrustedProxy";
    case DIR_BOT_CHALLENGE_PAGE:
        return "BotChallengePage";
    case DIR_BOT_CHALLENGE_IF:
        return "BotChallengeIf";
    case DIR_BOT_CHALLENGE_MODE:
        return "BotChallengeMode";
    case DIR_BOT_CHALLENGE_CONN_LIMIT:
        return "BotChallengeConnLimit";
    case DIR_BOT_CHALLENGE_MAX_TRIES:
        return "BotChallengeMaxTries";
    case DIR_BOT_CHALLENGE_BLOCK_TTL:
        return "BotChallengeBlockTTL";
    case DIR_BOT_CHALLENGE_FAIL_LIMIT:
        return "BotChallengeFailLimit";
    case DIR_BOT_CHALLENGE_FAIL_WINDOW:
        return "BotChallengeFailWindow";
    case DIR_BOT_CHALLENGE_ROBOT_LIST:
        return "BotChallengeRobotList";
    case DIR_BOT_CHALLENGE_ROBOT_HITS:
        return "BotChallengeRobotHits";
    case DIR_BOT_CHALLENGE_VERIFY_CAPTCHA:
        return "BotChallengeVerifyCaptcha";
    case DIR_BOT_CHALLENGE_ACTION:
        return "BotChallengeAction";
    case DIR_BOT_CHALLENGE_ESCALATE:
        return "BotChallengeEscalate";
    case DIR_BOT_CHALLENGE_PRESET:
        return "BotChallengePreset";
    case DIR_BOT_CHALLENGE_DEBUG_HEADER:
        return "BotChallengeDebugHeader";
    case DIR_BOT_CHALLENGE_PROVIDER:
        return "BotChallengeProvider";
    case DIR_ALTCHA_MAX_NUMBER:
        return "AltchaMaxNumber";
    case DIR_ALTCHA_TTL:
        return "AltchaTTL";
    case DIR_ALTCHA_INVISIBLE:
        return "AltchaInvisible";
    case DIR_ALTCHA_IF:
        return "AltchaIf";
    case DIR_AI_POLICY:
        return "AIPolicy";
    case DIR_AI_POLICY_SIGNAL:
        return "AIPolicySignal";
    case DIR_AI_POLICY_LICENSE:
        return "AIPolicyLicense";
    case DIR_AI_POLICY_EXEMPT:
        return "AIPolicyExempt";
    case DIR_AI_POLICY_BOT:
        return "AIPolicyBot";
    case DIR_VERIFIED_BOT:
        return "VerifiedBot";
    case DIR_VERIFIED_BOT_NONCE_REPLAY:
        return "VerifiedBotNonceReplay";
    case DIR_VERIFIED_BOT_MAX_WINDOW:
        return "VerifiedBotMaxWindow";
    case DIR_VERIFIED_BOT_SIG_POLICY:
        return "VerifiedBotSigPolicy";
    case DIR_AI_POLICY_VERIFY:
        return "AIPolicyVerify";
    case DIR_CACHE_LOOKUP:
        return "CacheLookup";
    case DIR_LITEMAGE:
        return "LiteMage";
    default:
        return "Unknown";
    }
}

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
            "mod_htaccess: module initialized successfully (%d directive types)",
            (int)DIR_LITEMAGE + 1);
    return LSI_OK;
}

/**
 * Module cleanup — releases cache and shared memory.
 */
static void mod_htaccess_thread_cleanup_cb(void *arg)
{
    (void)arg;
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
    rewrite_cache_cleanup();
    fm_regex_cache_cleanup();
    htre_thread_cleanup();
    bc_reset_secret_cache();
    verified_bot_reset_cache_for_test();
    policy_integrity_reset_for_test();
    auth_cache_clear();
    auth_group_cache_clear();
    htaccess_cache_destroy();
    shm_destroy();
    lht_metrics_reset_for_test();
    lsi_log(NULL, LSI_LOG_INFO, "mod_htaccess: module cleaned up");
    return LSI_OK;
}

/* ------------------------------------------------------------------ */
/*  Unified ACL + Auth + Container Helpers                             */
/* ------------------------------------------------------------------ */

static int is_modern_require_type(directive_type_t t)
{
    return t == DIR_REQUIRE_ALL_GRANTED || t == DIR_REQUIRE_ALL_DENIED || t == DIR_REQUIRE_IP ||
           t == DIR_REQUIRE_NOT_IP || t == DIR_REQUIRE_ENV || t == DIR_REQUIRE_EXPR ||
           t == DIR_REQUIRE_INVALID || t == DIR_REQUIRE_ANY_OPEN || t == DIR_REQUIRE_ALL_OPEN ||
           t == DIR_REQUIRE_NONE_OPEN;
}

static int is_auth_require_type(directive_type_t t)
{
    return t == DIR_REQUIRE_VALID_USER || t == DIR_REQUIRE_USER || t == DIR_REQUIRE_GROUP;
}

static int container_has_acl_or_auth_depth(const htaccess_directive_t *children, int depth)
{
    if (depth > 32)
        return 1;
    for (const htaccess_directive_t *c = children; c; c = c->next) {
        if (is_modern_require_type(c->type) || is_auth_require_type(c->type) ||
            c->type == DIR_ORDER || c->type == DIR_ALLOW_FROM || c->type == DIR_DENY_FROM ||
            c->type == DIR_AUTH_TYPE)
            return 1;
        if ((c->type == DIR_LIMIT || c->type == DIR_LIMIT_EXCEPT) &&
            container_has_acl_or_auth_depth(c->data.limit.children, depth + 1))
            return 1;
        if ((c->type == DIR_IF || c->type == DIR_ELSEIF || c->type == DIR_ELSE) &&
            container_has_acl_or_auth_depth(c->data.if_block.children, depth + 1))
            return 1;
        if (c->type == DIR_FILES &&
            container_has_acl_or_auth_depth(c->data.files.children, depth + 1))
            return 1;
        if (c->type == DIR_FILES_MATCH &&
            container_has_acl_or_auth_depth(c->data.files_match.children, depth + 1))
            return 1;
        if (c->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(c->name);
            int cond = c->data.ifmodule.negated ? !present : present;
            if (cond && container_has_acl_or_auth_depth(c->data.ifmodule.children, depth + 1))
                return 1;
        }
    }
    return 0;
}

static int container_has_acl_or_auth(const htaccess_directive_t *children)
{
    return container_has_acl_or_auth_depth(children, 0);
}

/**
 * Evaluate Require + legacy Order/Allow/Deny + HTTP Basic Auth + Satisfy
 * for a single scope (top-level or container children).
 *
 * Returns 1 if access is DENIED (HTTP status 401/403/500 already set on
 * session), 0 if ALLOWED. Sets *auth_failed_out = 1 on 401 auth failures.
 */
static int eval_scope_acl_and_auth(lsi_session_t *session, const htaccess_directive_t *directives,
                                   const char *client_ip, const auth_cfg_t *parent_auth_cfg,
                                   int *auth_failed_out)
{
    if (auth_failed_out)
        *auth_failed_out = 0;
    if (!session || !directives)
        return 0;

    int has_modern_require = 0;
    int has_auth_require = 0;
    int has_legacy_acl = 0;
    int satisfy_any = 0; /* default: Satisfy All (last-wins across merged dirs) */

    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (is_modern_require_type(d->type))
            has_modern_require = 1;
        else if (is_auth_require_type(d->type))
            has_auth_require = 1;
        else if (d->type == DIR_ORDER || d->type == DIR_ALLOW_FROM || d->type == DIR_DENY_FROM)
            has_legacy_acl = 1;
        else if (d->type == DIR_SATISFY && d->value)
            satisfy_any = (strcasecmp(d->value, "Any") == 0);
    }

    if (!has_modern_require && !has_auth_require && !has_legacy_acl)
        return 0;

    /* Case 1: Modern Apache 2.4 Require directives present (or pure Require
     * valid-user/user without legacy ACL). Require takes precedence and runs
     * in a single unified 3-state pass with inherited auth_cfg_t. */
    if (has_modern_require || (has_auth_require && !has_legacy_acl)) {
        int rc = exec_require_with_auth(session, directives, client_ip, parent_auth_cfg,
                                        auth_failed_out);
        if (rc == LSI_ERROR) {
            LHT_METRICS_INC(auth_denied_total);
            return 1;
        }
        LHT_METRICS_INC(auth_passed_total);
        return 0;
    }

    /* Case 2: Legacy Order/Allow/Deny combined with Require valid-user/user
     * (classic Apache 2.2 / mod_access_compat Satisfy Any|All pattern). */
    if (has_legacy_acl && has_auth_require) {
        int acl_rc = exec_access_control(session, directives);
        if (satisfy_any) {
            if (acl_rc == LSI_OK) {
                LHT_METRICS_INC(auth_passed_total);
                return 0; /* Satisfy Any: IP/ACL passed, skip auth */
            }
            /* ACL failed (403 set); auth must pass */
            int auth_rc = exec_require_with_auth(session, directives, client_ip, parent_auth_cfg,
                                                 auth_failed_out);
            if (auth_rc == LSI_OK) {
                lsi_session_set_status(session, 200);
                LHT_METRICS_INC(auth_passed_total);
                return 0;
            }
            LHT_METRICS_INC(auth_denied_total);
            return 1;
        }
        /* Satisfy All: both ACL and Auth must pass */
        if (acl_rc == LSI_ERROR) {
            LHT_METRICS_INC(auth_denied_total);
            return 1; /* 403 already set */
        }
        int auth_rc = exec_require_with_auth(session, directives, client_ip, parent_auth_cfg,
                                             auth_failed_out);
        if (auth_rc == LSI_ERROR) {
            LHT_METRICS_INC(auth_denied_total);
            return 1;
        }
        LHT_METRICS_INC(auth_passed_total);
        return 0;
    }

    /* Case 3: Legacy Order/Allow/Deny ONLY (no Auth configured).
     * Even if "Satisfy Any" is present, unconfigured Auth MUST NOT satisfy
     * the request (fixes fail-open bypass C7). */
    int acl_rc = exec_access_control(session, directives);
    if (acl_rc == LSI_ERROR) {
        LHT_METRICS_INC(auth_denied_total);
        return 1;
    }
    LHT_METRICS_INC(auth_passed_total);
    return 0;
}

/**
 * Check ACL + Auth children of a container directive (<Files>, <FilesMatch>,
 * <Limit>, <LimitExcept>, <If>). Inherits parent_auth_cfg so containers with
 * "Require valid-user" use top-level AuthType/AuthName/AuthUserFile.
 * Returns 1 if access is DENIED (status already set), 0 otherwise.
 */
static int early_decode_uri_plain(const char *uri, int uri_len, char *out, size_t out_cap,
                                  int *out_len);

static const htaccess_directive_t *select_req_if_branch(lsi_session_t *session,
                                                        const htaccess_directive_t *chain_start,
                                                        const htaccess_directive_t **out_after,
                                                        int *out_err);

static int container_acl_denies_depth(const htaccess_directive_t *children, lsi_session_t *session,
                                      const char *client_ip, const auth_cfg_t *parent_auth_cfg,
                                      int *auth_failed_out, int depth)
{
    if (auth_failed_out)
        *auth_failed_out = 0;
    if (!children)
        return 0;
    if (depth > 32) {
        lsi_session_set_status(session, 500);
        return 1;
    }

    auth_cfg_t local_cfg;
    auth_collect_config(children, parent_auth_cfg, &local_cfg);

    /* Evaluate nested <If> chains, <Files>/<FilesMatch>, and <Limit>/<LimitExcept>
     * containers first. Adjacent <If> blocks are independent chains. */
    const htaccess_directive_t *child = children;
    while (child) {
        if (child->type == DIR_IF) {
            const htaccess_directive_t *after = NULL;
            int if_err = 0;
            const htaccess_directive_t *chosen =
                select_req_if_branch(session, child, &after, &if_err);
            if (if_err) {
                lsi_session_set_status(session, 500);
                return 1;
            }
            if (chosen &&
                container_acl_denies_depth(chosen->data.if_block.children, session, client_ip,
                                           &local_cfg, auth_failed_out, depth + 1))
                return 1;
            child = after;
            continue;
        }
        if (child->type == DIR_FILES || child->type == DIR_FILES_MATCH) {
            int uri_len = 0;
            const char *uri = lsi_session_get_uri(session, &uri_len);
            if (!uri || uri_len <= 0) {
                if (container_has_acl_or_auth(child->type == DIR_FILES
                                                  ? child->data.files.children
                                                  : child->data.files_match.children)) {
                    lsi_session_set_status(session, 500);
                    return 1;
                }
                child = child->next;
                continue;
            }
            char *dec = (char *)malloc(4096);
            if (!dec) {
                lsi_session_set_status(session, 500);
                return 1;
            }
            int di = 0;
            if (early_decode_uri_plain(uri, uri_len, dec, 4096, &di) != 0) {
                free(dec);
                lsi_session_set_status(session, 400);
                return 1;
            }
            int denied = 0;
            if (child->type == DIR_FILES && child->name) {
                if (htaccess_uri_matches_files_pattern(child->name, uri, uri_len) ||
                    htaccess_uri_matches_files_pattern(child->name, dec, di)) {
                    denied =
                        container_acl_denies_depth(child->data.files.children, session, client_ip,
                                                   &local_cfg, auth_failed_out, depth + 1);
                }
            } else if (child->type == DIR_FILES_MATCH && child->data.files_match.pattern) {
                int mr =
                    uri_matches_filesmatch_pattern(child->data.files_match.pattern, uri, uri_len);
                int md = uri_matches_filesmatch_pattern(child->data.files_match.pattern, dec, di);
                if ((mr < 0 || md < 0) &&
                    container_has_acl_or_auth(child->data.files_match.children)) {
                    lsi_session_set_status(session, 403);
                    denied = 1;
                } else if (mr == 1 || md == 1) {
                    denied = container_acl_denies_depth(child->data.files_match.children, session,
                                                        client_ip, &local_cfg, auth_failed_out,
                                                        depth + 1);
                }
            }
            free(dec);
            if (denied)
                return 1;
            child = child->next;
            continue;
        }
        if (child->type == DIR_LIMIT || child->type == DIR_LIMIT_EXCEPT) {
            int mlen = 0;
            const char *meth = lsi_session_get_method(session, &mlen);
            if (meth && limit_should_exec(child, meth)) {
                if (container_acl_denies_depth(child->data.limit.children, session, client_ip,
                                               &local_cfg, auth_failed_out, depth + 1))
                    return 1;
            }
        }
        if (child->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(child->name);
            int cond = child->data.ifmodule.negated ? !present : present;
            if (cond &&
                container_acl_denies_depth(child->data.ifmodule.children, session, client_ip,
                                           &local_cfg, auth_failed_out, depth + 1))
                return 1;
        }
        child = child->next;
    }

    return eval_scope_acl_and_auth(session, children, client_ip, &local_cfg, auth_failed_out);
}

static int container_acl_denies(const htaccess_directive_t *children, lsi_session_t *session,
                                const char *client_ip, const auth_cfg_t *parent_auth_cfg,
                                int *auth_failed_out)
{
    return container_acl_denies_depth(children, session, client_ip, parent_auth_cfg,
                                      auth_failed_out, 0);
}

/* ------------------------------------------------------------------ */
/*  If/ElseIf/Else evaluation helper                                   */
/* ------------------------------------------------------------------ */

typedef int (*if_child_exec_fn)(lsi_session_t *session, const htaccess_directive_t *child);

static int eval_if_chain(lsi_session_t *session, const htaccess_directive_t **cursor,
                         if_child_exec_fn exec_fn);

/**
 * Walk a directive list executing children via exec_fn while treating each
 * <If>/<ElseIf>/<Else> sequence as an atomic chain (never double-executing
 * <Else> and never merging adjacent <If> blocks).
 */
static int eval_directive_list_with_if(lsi_session_t *session, const htaccess_directive_t *list,
                                       if_child_exec_fn exec_fn)
{
    const htaccess_directive_t *child = list;
    while (child) {
        if (child->type == DIR_IF) {
            int rc = eval_if_chain(session, &child, exec_fn);
            if (rc != 0)
                return rc;
        } else if (child->type == DIR_ELSEIF || child->type == DIR_ELSE) {
            child = child->next;
        } else {
            int rc = exec_fn(session, child);
            if (rc != 0)
                return rc;
            child = child->next;
        }
    }
    return 0;
}

static int exec_if_child_request(lsi_session_t *session, const htaccess_directive_t *child);

static const htaccess_directive_t *select_req_if_branch(lsi_session_t *session,
                                                        const htaccess_directive_t *chain_start,
                                                        const htaccess_directive_t **out_after,
                                                        int *out_err)
{
    if (out_err)
        *out_err = 0;
    const htaccess_directive_t *chosen = NULL;
    if (chain_start && chain_start->data.if_block.req_latched != 0) {
        int had_err = (chain_start->data.if_block.req_latched == -2);
        const htaccess_directive_t *d = chain_start;
        do {
            if (!had_err && !chosen && d->data.if_block.req_latched > 0)
                chosen = d;
            if (d->data.if_block.req_latched == -2)
                had_err = 1;
            d = d->next;
        } while (d && (d->type == DIR_ELSEIF || d->type == DIR_ELSE));
        if (out_after)
            *out_after = d;
        if (had_err) {
            if (out_err)
                *out_err = 1;
            return NULL;
        }
        return chosen;
    }

    int branch_taken = 0;
    int eval_err = 0;
    const htaccess_directive_t *d = chain_start;
    if (d && d->type == DIR_IF) {
        htaccess_directive_t *mut = (htaccess_directive_t *)d;
        int er = eval_expr(session, (htaccess_expr_t *)d->data.if_block.condition);
        if (er < 0) {
            eval_err = 1;
            branch_taken = 1;
            mut->data.if_block.req_latched = -2;
        } else if (er > 0) {
            branch_taken = 1;
            mut->data.if_block.req_latched = 1;
            chosen = d;
        } else {
            mut->data.if_block.req_latched = -1;
        }
        d = d->next;
    }
    while (d && (d->type == DIR_ELSEIF || d->type == DIR_ELSE)) {
        htaccess_directive_t *mut = (htaccess_directive_t *)d;
        if (eval_err) {
            mut->data.if_block.req_latched = -2;
        } else if (!branch_taken) {
            int er = (d->type == DIR_ELSE)
                         ? 1
                         : eval_expr(session, (htaccess_expr_t *)d->data.if_block.condition);
            if (er < 0) {
                eval_err = 1;
                branch_taken = 1;
                mut->data.if_block.req_latched = -2;
            } else if (er > 0) {
                branch_taken = 1;
                mut->data.if_block.req_latched = 1;
                chosen = d;
            } else {
                mut->data.if_block.req_latched = -1;
            }
        } else {
            mut->data.if_block.req_latched = -1;
        }
        d = d->next;
    }
    if (out_after)
        *out_after = d;
    if (eval_err) {
        if (out_err)
            *out_err = 1;
        return NULL;
    }
    return chosen;
}

static void reset_if_req_latch(htaccess_directive_t *list, int depth)
{
    if (!list || depth > 32)
        return;
    for (htaccess_directive_t *d = list; d; d = d->next) {
        switch (d->type) {
        case DIR_IF:
        case DIR_ELSEIF:
        case DIR_ELSE:
            d->data.if_block.req_latched = 0;
            reset_if_req_latch(d->data.if_block.children, depth + 1);
            break;
        case DIR_FILES:
            reset_if_req_latch(d->data.files.children, depth + 1);
            break;
        case DIR_FILES_MATCH:
            reset_if_req_latch(d->data.files_match.children, depth + 1);
            break;
        case DIR_LIMIT:
        case DIR_LIMIT_EXCEPT:
            reset_if_req_latch(d->data.limit.children, depth + 1);
            break;
        default:
            break;
        }
    }
}

static int eval_if_chain(lsi_session_t *session, const htaccess_directive_t **cursor,
                         if_child_exec_fn exec_fn)
{
    if (exec_fn == exec_if_child_request) {
        const htaccess_directive_t *after = NULL;
        int if_err = 0;
        const htaccess_directive_t *chosen =
            select_req_if_branch(session, *cursor, &after, &if_err);
        *cursor = after;
        if (if_err)
            return -1;
        if (chosen)
            return eval_directive_list_with_if(session, chosen->data.if_block.children, exec_fn);
        return 0;
    }

    const htaccess_directive_t *d = *cursor;
    int branch_taken = 0;
    int terminal = 0;

    /* First element is DIR_IF */
    if (d && d->type == DIR_IF) {
        htaccess_expr_t *expr = (htaccess_expr_t *)d->data.if_block.condition;
        int er = eval_expr(session, expr);
        if (er < 0) {
            branch_taken = 1;
            terminal = -1;
        } else if (er > 0) {
            branch_taken = 1;
            terminal = eval_directive_list_with_if(session, d->data.if_block.children, exec_fn);
        }
        d = d->next;
    }

    /* Consume subsequent ElseIf/Else ONLY (next DIR_IF starts a new chain) */
    while (d && (d->type == DIR_ELSEIF || d->type == DIR_ELSE)) {
        if (!branch_taken) {
            int er = (d->type == DIR_ELSE)
                         ? 1
                         : eval_expr(session, (htaccess_expr_t *)d->data.if_block.condition);
            if (er < 0) {
                branch_taken = 1;
                terminal = -1;
            } else if (er > 0) {
                branch_taken = 1;
                terminal = eval_directive_list_with_if(session, d->data.if_block.children, exec_fn);
            }
        }
        d = d->next;
    }

    *cursor = d;
    return terminal;
}

static int container_has_cond_env(const htaccess_directive_t *list, int depth)
{
    if (depth > 32)
        return 1;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        switch (d->type) {
        case DIR_SETENVIF:
        case DIR_SETENVIF_NOCASE:
        case DIR_BROWSER_MATCH:
            return 1;
        case DIR_SETENV:
            if (depth > 0)
                return 1;
            break;
        case DIR_IF:
        case DIR_ELSEIF:
        case DIR_ELSE:
            if (container_has_cond_env(d->data.if_block.children, depth + 1))
                return 1;
            break;
        case DIR_FILES:
            if (container_has_cond_env(d->data.files.children, depth + 1))
                return 1;
            break;
        case DIR_FILES_MATCH:
            if (container_has_cond_env(d->data.files_match.children, depth + 1))
                return 1;
            break;
        case DIR_LIMIT:
        case DIR_LIMIT_EXCEPT:
            if (container_has_cond_env(d->data.limit.children, depth + 1))
                return 1;
            break;
        default:
            break;
        }
    }
    return 0;
}

static int if_chain_has_cond_env(const htaccess_directive_t *chain_start, int depth)
{
    const htaccess_directive_t *c = chain_start;
    do {
        if (container_has_cond_env(c->data.if_block.children, depth + 1))
            return 1;
        c = c->next;
    } while (c && (c->type == DIR_ELSEIF || c->type == DIR_ELSE));
    return 0;
}

/* Pass 1 (Apache mod_setenvif header_parser parity): evaluate all non-<If>
 * SetEnvIf / BrowserMatch and <Files>/<Limit> conditional SetEnv across the
 * entire scope BEFORE any <If> condition is evaluated and latched in Pass 2. */
static int eval_scope_non_if_env_depth(lsi_session_t *session, const htaccess_directive_t *list,
                                       const char *uri, int uri_len, const char *decoded, int di,
                                       int in_cond, int depth)
{
    if (depth > 32)
        return -1;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE)
            continue;
        if (d->type == DIR_FILES && d->name && uri && decoded) {
            if (container_has_cond_env(d->data.files.children, depth + 1) &&
                (htaccess_uri_matches_files_pattern(d->name, uri, uri_len) ||
                 htaccess_uri_matches_files_pattern(d->name, decoded, di))) {
                if (eval_scope_non_if_env_depth(session, d->data.files.children, uri, uri_len,
                                                decoded, di, 1, depth + 1) != 0)
                    return -1;
            }
        } else if (d->type == DIR_FILES_MATCH && d->data.files_match.pattern && uri && decoded) {
            if (container_has_cond_env(d->data.files_match.children, depth + 1)) {
                int mr = uri_matches_filesmatch_pattern(d->data.files_match.pattern, uri, uri_len);
                int md = uri_matches_filesmatch_pattern(d->data.files_match.pattern, decoded, di);
                if (mr < 0 || md < 0)
                    return -1;
                if (mr == 1 || md == 1) {
                    if (eval_scope_non_if_env_depth(session, d->data.files_match.children, uri,
                                                    uri_len, decoded, di, 1, depth + 1) != 0)
                        return -1;
                }
            }
        } else if (d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) {
            if (container_has_cond_env(d->data.limit.children, depth + 1)) {
                int mlen = 0;
                const char *meth = lsi_session_get_method(session, &mlen);
                if (meth && limit_should_exec(d, meth)) {
                    if (eval_scope_non_if_env_depth(session, d->data.limit.children, uri, uri_len,
                                                    decoded, di, 1, depth + 1) != 0)
                        return -1;
                }
            }
        } else if (d->type == DIR_SETENV && in_cond) {
            if (exec_setenv_conditional(session, d) != LSI_OK)
                return -1;
        } else if (d->type == DIR_SETENVIF || d->type == DIR_SETENVIF_NOCASE) {
            if (exec_setenvif(session, d) != LSI_OK)
                return -1;
        } else if (d->type == DIR_BROWSER_MATCH) {
            if (exec_browser_match(session, d) != LSI_OK)
                return -1;
        }
    }
    return 0;
}

/* Pass 2 (Apache ap_if_walk parity): evaluate <If>/<ElseIf>/<Else> chains,
 * latch the chosen branch for ACL + request-phase consistency, and execute
 * env directives nested inside chosen <If> branches. */
static int eval_scope_if_env_depth(lsi_session_t *session, const htaccess_directive_t *list,
                                   const char *uri, int uri_len, const char *decoded, int di,
                                   int in_if, int depth)
{
    if (depth > 32)
        return -1;
    const htaccess_directive_t *d = list;
    while (d) {
        if (d->type == DIR_IF) {
            if (if_chain_has_cond_env(d, depth)) {
                const htaccess_directive_t *after = NULL;
                int if_err = 0;
                const htaccess_directive_t *chosen =
                    select_req_if_branch(session, d, &after, &if_err);
                if (if_err)
                    return -1;
                if (chosen && eval_scope_if_env_depth(session, chosen->data.if_block.children, uri,
                                                      uri_len, decoded, di, 1, depth + 1) != 0)
                    return -1;
                d = after;
            } else {
                const htaccess_directive_t *c = d->next;
                while (c && (c->type == DIR_ELSEIF || c->type == DIR_ELSE))
                    c = c->next;
                d = c;
            }
            continue;
        }
        if (d->type == DIR_ELSEIF || d->type == DIR_ELSE) {
            d = d->next;
            continue;
        }
        if (d->type == DIR_FILES && d->name && uri && decoded) {
            if (container_has_cond_env(d->data.files.children, depth + 1) &&
                (htaccess_uri_matches_files_pattern(d->name, uri, uri_len) ||
                 htaccess_uri_matches_files_pattern(d->name, decoded, di))) {
                if (eval_scope_if_env_depth(session, d->data.files.children, uri, uri_len, decoded,
                                            di, in_if, depth + 1) != 0)
                    return -1;
            }
        } else if (d->type == DIR_FILES_MATCH && d->data.files_match.pattern && uri && decoded) {
            if (container_has_cond_env(d->data.files_match.children, depth + 1)) {
                int mr = uri_matches_filesmatch_pattern(d->data.files_match.pattern, uri, uri_len);
                int md = uri_matches_filesmatch_pattern(d->data.files_match.pattern, decoded, di);
                if (mr < 0 || md < 0)
                    return -1;
                if (mr == 1 || md == 1) {
                    if (eval_scope_if_env_depth(session, d->data.files_match.children, uri, uri_len,
                                                decoded, di, in_if, depth + 1) != 0)
                        return -1;
                }
            }
        } else if (d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) {
            if (container_has_cond_env(d->data.limit.children, depth + 1)) {
                int mlen = 0;
                const char *meth = lsi_session_get_method(session, &mlen);
                if (meth && limit_should_exec(d, meth)) {
                    if (eval_scope_if_env_depth(session, d->data.limit.children, uri, uri_len,
                                                decoded, di, in_if, depth + 1) != 0)
                        return -1;
                }
            }
        } else if (in_if && d->type == DIR_SETENV) {
            if (exec_setenv_conditional(session, d) != LSI_OK)
                return -1;
        } else if (in_if && (d->type == DIR_SETENVIF || d->type == DIR_SETENVIF_NOCASE)) {
            if (exec_setenvif(session, d) != LSI_OK)
                return -1;
        } else if (in_if && d->type == DIR_BROWSER_MATCH) {
            if (exec_browser_match(session, d) != LSI_OK)
                return -1;
        }
        d = d->next;
    }
    return 0;
}

static int eval_scope_cond_env(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                               htaccess_directive_t *directives, const char *uri, int uri_len,
                               const char *decoded, int di)
{
    if (!directives)
        return 0;
    reset_if_req_latch(directives, 0);
    if (container_has_cond_env(directives, 0) && !rctx)
        return -1;
    if (eval_scope_non_if_env_depth(session, directives, uri, uri_len, decoded, di, 0, 0) != 0)
        return -1;
    return eval_scope_if_env_depth(session, directives, uri, uri_len, decoded, di, 0, 0);
}

/**
 * Request-phase child executor for If/ElseIf/Else children.
 * Handles RequestHeader, PHP, Options, and Redirect directives within conditional blocks.
 * (Conditional SetEnv/SetEnvIf/BrowserMatch already executed before ACLs by eval_scope_cond_env.)
 */
static int exec_if_child_request(lsi_session_t *session, const htaccess_directive_t *child)
{
    int rc;
    switch (child->type) {
    case DIR_SETENV:
    case DIR_SETENVIF:
    case DIR_SETENVIF_NOCASE:
    case DIR_BROWSER_MATCH:
        return 0;
    case DIR_REQUEST_HEADER_SET:
    case DIR_REQUEST_HEADER_UNSET:
        exec_request_header(session, child);
        return 0;
    case DIR_PHP_VALUE:
        return (exec_php_value(session, child) == LSI_OK) ? 0 : -1;
    case DIR_PHP_FLAG:
        return (exec_php_flag(session, child) == LSI_OK) ? 0 : -1;
    case DIR_PHP_ADMIN_VALUE:
        exec_php_admin_value(session, child);
        return 0;
    case DIR_PHP_ADMIN_FLAG:
        exec_php_admin_flag(session, child);
        return 0;
    case DIR_REDIRECT:
        rc = exec_redirect(session, child);
        return (rc > 0) ? 1 : 0; /* Redirect succeeded → short-circuit */
    case DIR_REDIRECT_MATCH:
        rc = exec_redirect_match(session, child);
        return (rc > 0) ? 1 : 0;
    case DIR_OPTIONS: {
        exec_options(session, child);
        htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
        if (rctx && child->data.options.indexes != 0)
            rctx->indexes_state = child->data.options.indexes;
        return 0;
    }
    /* Auth/ACL directives handled by container_acl_denies */
    case DIR_AUTH_TYPE:
    case DIR_AUTH_NAME:
    case DIR_AUTH_USER_FILE:
    case DIR_AUTH_GROUP_FILE:
    case DIR_REQUIRE_VALID_USER:
    case DIR_REQUIRE_USER:
    case DIR_REQUIRE_GROUP:
    case DIR_REQUIRE_ALL_GRANTED:
    case DIR_REQUIRE_ALL_DENIED:
    case DIR_REQUIRE_IP:
    case DIR_REQUIRE_NOT_IP:
    case DIR_REQUIRE_ENV:
    case DIR_REQUIRE_EXPR:
    case DIR_REQUIRE_INVALID:
    case DIR_REQUIRE_ANY_OPEN:
    case DIR_REQUIRE_ALL_OPEN:
    case DIR_REQUIRE_NONE_OPEN:
    case DIR_ORDER:
    case DIR_ALLOW_FROM:
    case DIR_DENY_FROM:
    case DIR_SATISFY:
        return 0;
    case DIR_REWRITE_ENGINE:
    case DIR_REWRITE_BASE:
    case DIR_REWRITE_COND:
    case DIR_REWRITE_RULE:
    case DIR_REWRITE_OPTIONS:
    case DIR_REWRITE_MAP:
        lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: Rewrite inside <If> not supported, ignored");
        return 0;
    default:
        return 0;
    }
}

static int resolve_esi_enabled(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                               const htaccess_directive_t *directives)
{
    if (rctx && rctx->esi_resolved)
        return rctx->esi_enabled ? 1 : 0;
    const htaccess_directive_t *dirs = directives ? directives : (rctx ? rctx->directives : NULL);
    if (!dirs || !session)
        return rctx ? (rctx->esi_enabled ? 1 : 0) : 0;
    cache_bridge_state_t st;
    htaccess_collect_cache_state_active(session, dirs, &st);
    int enabled = st.esi_enable_on ? 1 : 0;
    if (rctx) {
        rctx->esi_enabled = enabled;
        rctx->esi_resolved = 1;
    }
    return enabled;
}

/**
 * Response-phase child executor for If/ElseIf/Else children.
 * Handles Header, ErrorDocument, and MIME directives within conditional blocks.
 */
static int exec_if_child_response(lsi_session_t *session, const htaccess_directive_t *child)
{
    if (htaccess_is_header_directive(child->type)) {
        htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
        if (rctx && cache_bridge_should_skip_send_header(rctx->rcvd_cache_headers_applied,
                                                         rctx->local_cache_hit, child->name)) {
            return 0;
        }
        exec_header(session, child);
        return 0;
    }
    switch (child->type) {
    case DIR_ERROR_DOCUMENT:
        exec_error_document(session, child);
        return 0;
    case DIR_FORCE_TYPE:
        exec_force_type(session, child);
        return 0;
    case DIR_DEFAULT_TYPE:
        if (child->value) {
            int ct_len = 0;
            const char *ct = lsi_session_get_resp_content_type(session, &ct_len);
            if (!ct || ct_len == 0)
                lsi_session_set_resp_content_type(session, child->value, (int)strlen(child->value));
        }
        return 0;
    case DIR_ADD_DEFAULT_CHARSET:
        if (child->value && strcasecmp(child->value, "Off") != 0) {
            int ct_len = 0;
            const char *ct = lsi_session_get_resp_content_type(session, &ct_len);
            if (ct && ct_len > 5 && strncasecmp(ct, "text/", 5) == 0 &&
                !strcasestr(ct, "charset=")) {
                char buf[256];
                int blen = snprintf(buf, sizeof(buf), "%.*s; charset=%s", ct_len, ct, child->value);
                if (blen > 0 && blen < (int)sizeof(buf))
                    lsi_session_set_resp_content_type(session, buf, blen);
            }
        }
        return 0;
    case DIR_ADD_TYPE: {
        int uri_len = 0;
        const char *uri = lsi_session_get_uri(session, &uri_len);
        const char *fn = htaccess_extract_filename(uri, uri_len);
        if (fn && fn[0])
            exec_add_type(session, child, fn);
        return 0;
    }
    case DIR_ADD_ENCODING: {
        int uri_len = 0;
        const char *uri = lsi_session_get_uri(session, &uri_len);
        const char *fn = htaccess_extract_filename(uri, uri_len);
        if (fn && fn[0])
            exec_add_encoding(session, child, fn);
        return 0;
    }
    case DIR_ADD_CHARSET: {
        int uri_len = 0;
        const char *uri = lsi_session_get_uri(session, &uri_len);
        const char *fn = htaccess_extract_filename(uri, uri_len);
        if (fn && fn[0])
            exec_add_charset(session, child, fn);
        return 0;
    }
    case DIR_EXPIRES_ACTIVE:
    case DIR_EXPIRES_BY_TYPE:
    case DIR_EXPIRES_DEFAULT:
        return 0;
    default:
        return 0;
    }
}

/* ------------------------------------------------------------------ */
/*  Security helpers: PHP extension, handler disable, symlinks, 404    */
/* ------------------------------------------------------------------ */

/**
 * Check if a URI slice (before '?') contains a PHP-executable extension in
 * any segment (case-insensitive): .php, .php3/.php4/.php5/.php7/.php8,
 * .phtml, .phar, .phps.
 */
static int uri_has_php_extension(const char *uri, int uri_len)
{
    if (!uri || uri_len <= 0)
        return 0;
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    int plain_len = q ? (int)(q - uri) : uri_len;

    static const char *const exts[] = {".php",   ".php2", ".php3", ".php4", ".php5",
                                       ".php6",  ".php7", ".php8", ".pht",  ".phtm",
                                       ".phtml", ".phar", ".phps", NULL};

    int i = 0;
    while (i < plain_len) {
        while (i < plain_len && uri[i] == '/')
            i++;
        int start = i;
        while (i < plain_len && uri[i] != '/')
            i++;
        int seg_len = i - start;
        for (int e = 0; exts[e]; e++) {
            size_t elen = strlen(exts[e]);
            if (seg_len > 0 && (size_t)seg_len > elen &&
                strncasecmp(uri + start + (size_t)seg_len - elen, exts[e], elen) == 0)
                return 1;
        }
    }
    return 0;
}

static int handler_val_is_php(const char *val)
{
    if (!val || !val[0])
        return 0;
    return strcasestr(val, "php") != NULL || strcasestr(val, "lsapi") != NULL ||
           strcasestr(val, "fcgi") != NULL || strcasestr(val, "fastcgi") != NULL;
}

static int php_flag_val_is_off(const char *val)
{
    if (!val)
        return 0;
    while (*val == ' ' || *val == '\t' || *val == '"' || *val == '\'')
        val++;
    return strncasecmp(val, "off", 3) == 0 || val[0] == '0' || strncasecmp(val, "false", 5) == 0 ||
           strncasecmp(val, "no", 2) == 0;
}

static void scope_disables_php_accum(const htaccess_directive_t *list, const char *uri, int uri_len,
                                     int *engine_disabled, int *handler_disabled)
{
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (d->type == DIR_SET_HANDLER && d->value) {
            *handler_disabled = handler_val_is_php(d->value) ? 0 : 1;
        } else if (d->type == DIR_ADD_HANDLER && d->name && handler_val_is_php(d->name)) {
            *handler_disabled = 0;
        } else if (d->type == DIR_REMOVE_HANDLER && d->value) {
            const char *p = d->value;
            while (*p) {
                while (*p == ' ' || *p == '\t')
                    p++;
                if (!*p)
                    break;
                const char *ts = p;
                while (*p && *p != ' ' && *p != '\t')
                    p++;
                size_t tlen = (size_t)(p - ts);
                if (tlen > 0 && ts[0] == '.') {
                    ts++;
                    tlen--;
                }
                if ((tlen >= 3 && strncasecmp(ts, "php", 3) == 0) ||
                    (tlen == 5 && strncasecmp(ts, "phtml", 5) == 0) ||
                    (tlen == 4 && strncasecmp(ts, "phar", 4) == 0) ||
                    (tlen == 3 && strncasecmp(ts, "pht", 3) == 0) ||
                    (tlen == 4 && strncasecmp(ts, "phtm", 4) == 0)) {
                    *handler_disabled = 1;
                    break;
                }
            }
        } else if ((d->type == DIR_PHP_FLAG || d->type == DIR_PHP_ADMIN_FLAG) && d->name &&
                   d->value && strcasecmp(d->name, "engine") == 0) {
            *engine_disabled = php_flag_val_is_off(d->value) ? 1 : 0;
        } else if (d->type == DIR_FILES && d->name &&
                   htaccess_uri_matches_files_pattern(d->name, uri, uri_len)) {
            scope_disables_php_accum(d->data.files.children, uri, uri_len, engine_disabled,
                                     handler_disabled);
        } else if (d->type == DIR_FILES_MATCH && d->data.files_match.pattern) {
            int fm_rc = uri_matches_filesmatch_pattern(d->data.files_match.pattern, uri, uri_len);
            if (fm_rc < 0) {
                /* Fail closed if regex match errors/hits limit on a <FilesMatch> container */
                *handler_disabled = 1;
            } else if (fm_rc == 1) {
                scope_disables_php_accum(d->data.files_match.children, uri, uri_len,
                                         engine_disabled, handler_disabled);
            }
        }
    }
}

/**
 * Check if a directive list disables PHP execution via SetHandler none /
 * SetHandler default-handler / non-PHP SetHandler (e.g. Drupal SA-2006-006
 * `SetHandler Drupal_Security_Do_Not_Remove_See_SA_2006_006`),
 * RemoveHandler .php*, or php_flag engine off/0.
 * Tracks engine restrictions independently from handler overrides so a PHP
 * SetHandler never clears an active `php_flag engine off`.
 */
static int scope_disables_php(const htaccess_directive_t *list, const char *uri, int uri_len)
{
    int engine_disabled = 0;
    int handler_disabled = 0;
    scope_disables_php_accum(list, uri, uri_len, &engine_disabled, &handler_disabled);
    return (engine_disabled || handler_disabled) ? 1 : 0;
}

/**
 * Runtime check for Options -FollowSymLinks: returns 1 if the requested path
 * (or any intermediate path component inside doc_root) is a symbolic link.
 */
static int request_path_uses_symlink(const char *doc_root, int doc_root_len, const char *uri,
                                     int uri_len)
{
    if (!doc_root || doc_root_len <= 0 || !uri || uri_len <= 0)
        return 0;

    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    int plain_len = q ? (int)(q - uri) : uri_len;

    int dr_len = doc_root_len;
    while (dr_len > 1 && doc_root[dr_len - 1] == '/')
        dr_len--;

    char probe[PATH_MAX];
    if (dr_len >= (int)sizeof(probe) - 2)
        return 1; /* fail closed on oversized doc_root */
    memcpy(probe, doc_root, (size_t)dr_len);
    size_t pos = (size_t)dr_len;
    probe[pos] = '\0';

    int i = 0;
    while (i < plain_len) {
        while (i < plain_len && uri[i] == '/')
            i++;
        int start = i;
        while (i < plain_len && uri[i] != '/')
            i++;
        int seg_len = i - start;
        if (seg_len <= 0)
            continue;
        if (pos + 1 + (size_t)seg_len >= sizeof(probe))
            return 1; /* fail closed on oversized path */
        probe[pos++] = '/';
        memcpy(probe + pos, uri + start, (size_t)seg_len);
        pos += (size_t)seg_len;
        probe[pos] = '\0';

        struct stat st;
        if (lstat(probe, &st) == 0 && S_ISLNK(st.st_mode))
            return 1;
    }
    return 0;
}

/**
 * Safely read a static local ErrorDocument inside doc_root without following
 * symlinks, blocking FIFOs/devices (O_NONBLOCK + fstat S_ISREG), and verifying
 * via /proc/self/fd that the opened descriptor stayed inside realpath(doc_root).
 * Returns number of bytes read (>0), or -1 on rejection/error.
 */
static ssize_t read_confined_static_errordoc(const char *doc_root, int doc_root_len,
                                             const char *val, char *buf, size_t cap)
{
    if (!doc_root || doc_root_len <= 0 || !val || val[0] != '/' || !buf || cap == 0)
        return -1;
    if (strchr(val, '\r') || strchr(val, '\n'))
        return -1;
    const char *vq = strchr(val, '?');
    size_t vplen = vq ? (size_t)(vq - val) : strlen(val);
    if (vplen == 0 || memmem(val, vplen, "..", 2) != NULL)
        return -1;

    struct {
        char dr_nul[PATH_MAX];
        char real_root[PATH_MAX];
        char cand[PATH_MAX];
        char opened[PATH_MAX];
    } *esc = malloc(sizeof(*esc));
    if (!esc)
        return -1;

    if (doc_root_len >= (int)sizeof(esc->dr_nul)) {
        free(esc);
        return -1;
    }
    memcpy(esc->dr_nul, doc_root, (size_t)doc_root_len);
    esc->dr_nul[doc_root_len] = '\0';

    if (!realpath(esc->dr_nul, esc->real_root)) {
        free(esc);
        return -1;
    }
    size_t rr_len = strlen(esc->real_root);
    while (rr_len > 1 && esc->real_root[rr_len - 1] == '/')
        esc->real_root[--rr_len] = '\0';

    int n = snprintf(esc->cand, sizeof(esc->cand), "%s%.*s", esc->real_root, (int)vplen, val);
    if (n <= 0 || (size_t)n >= sizeof(esc->cand)) {
        free(esc);
        return -1;
    }

    int fd = open(esc->cand, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        free(esc);
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        free(esc);
        return -1;
    }

    char fdlink[64];
    snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", fd);
    ssize_t rl = readlink(fdlink, esc->opened, sizeof(esc->opened) - 1);
    if (rl < 0) {
        close(fd);
        free(esc);
        return -1;
    }
    esc->opened[rl] = '\0';
    if (strncmp(esc->opened, esc->real_root, rr_len) != 0 ||
        (rr_len > 1 && esc->opened[rr_len] != '/' && esc->opened[rr_len] != '\0')) {
        close(fd);
        free(esc);
        return -1;
    }
    free(esc);

    ssize_t total = 0;
    while ((size_t)total < cap) {
        ssize_t r = read(fd, buf + total, cap - (size_t)total);
        if (r < 0) {
            close(fd);
            return -1;
        }
        if (r == 0)
            break;
        total += r;
    }
    close(fd);
    return total > 0 ? total : -1;
}

static int errordoc_is_dynamic_or_sensitive(const char *val)
{
    if (!val)
        return 1;
    int vlen = (int)strlen(val);
    if (uri_has_dot_ht_segment(val, vlen) || uri_has_php_extension(val, vlen))
        return 1;
    /* Also never raw-read .inc, .env, .ini, .cgi, .pl, .py, .sh */
    const char *q = strchr(val, '?');
    size_t plen = q ? (size_t)(q - val) : (size_t)vlen;
    static const char *const blocked[] = {".inc", ".env", ".ini", ".cgi", ".pl",
                                          ".py",  ".sh",  ".sql", ".bak", NULL};
    for (int i = 0; blocked[i]; i++) {
        size_t blen = strlen(blocked[i]);
        if (plen >= blen && strncasecmp(val + plen - blen, blocked[i], blen) == 0)
            return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */

/**
 * on_uri_map — called at LSI_HKPT_RECV_REQ_HEADER.
 *
 * Flow:
 * 1. Get doc_root and request URI
 * 2. Build target directory (strip filename from URI)
 * 3. Call DirWalker to collect merged directives
 * 4. Execute request-phase directives in order:
 *    a. Access control — return immediately on deny
 *    b. Redirects — return immediately on match
 *    c. PHP configuration
 *    d. Environment variables
 *    e. Brute force protection
 * 5. Free directives and return
 */
static int str_refs_rewrite_env(const char *s, const char *vname)
{
    if (!s || !vname || !vname[0])
        return 0;
    size_t vlen = strlen(vname);
    for (const char *p = s; *p; p++) {
        if (p[0] == '%' && p[1] == '{') {
            const char *end = strchr(p + 2, '}');
            if (!end)
                break;
            const char *ref = p + 2;
            size_t rlen = (size_t)(end - ref);
            if ((rlen > 4 && strncasecmp(ref, "ENV:", 4) == 0 && rlen - 4 == vlen &&
                 strncasecmp(ref + 4, vname, vlen) == 0) ||
                (rlen == vlen && strncasecmp(ref, vname, vlen) == 0)) {
                return 1;
            }
            p = end;
        }
    }
    return 0;
}

static int str_refs_rewrite_hdr(const char *s, const char *hname)
{
    if (!s || !hname || !hname[0])
        return 0;
    size_t hlen = strlen(hname);
    for (const char *p = s; *p; p++) {
        if (p[0] == '%' && p[1] == '{') {
            const char *end = strchr(p + 2, '}');
            if (!end)
                break;
            const char *ref = p + 2;
            size_t rlen = (size_t)(end - ref);
            if (rlen > 5 && strncasecmp(ref, "HTTP:", 5) == 0 && rlen - 5 == hlen &&
                strncasecmp(ref + 5, hname, hlen) == 0) {
                return 1;
            }
            if ((strcasecmp(hname, "Host") == 0 &&
                 ((rlen == 9 && strncasecmp(ref, "HTTP_HOST", 9) == 0) ||
                  (rlen == 11 && strncasecmp(ref, "SERVER_NAME", 11) == 0))) ||
                (strcasecmp(hname, "User-Agent") == 0 && rlen == 15 &&
                 strncasecmp(ref, "HTTP_USER_AGENT", 15) == 0) ||
                (strcasecmp(hname, "Referer") == 0 && rlen == 12 &&
                 strncasecmp(ref, "HTTP_REFERER", 12) == 0) ||
                (strcasecmp(hname, "Cookie") == 0 && rlen == 11 &&
                 strncasecmp(ref, "HTTP_COOKIE", 11) == 0) ||
                (strcasecmp(hname, "Accept") == 0 && rlen == 11 &&
                 strncasecmp(ref, "HTTP_ACCEPT", 11) == 0) ||
                (strcasecmp(hname, "Accept-Encoding") == 0 && rlen == 20 &&
                 strncasecmp(ref, "HTTP_ACCEPT_ENCODING", 20) == 0) ||
                (strcasecmp(hname, "Accept-Language") == 0 && rlen == 20 &&
                 strncasecmp(ref, "HTTP_ACCEPT_LANGUAGE", 20) == 0) ||
                (strcasecmp(hname, "Forwarded") == 0 && rlen == 14 &&
                 strncasecmp(ref, "HTTP_FORWARDED", 14) == 0) ||
                (strcasecmp(hname, "X-Forwarded-For") == 0 && rlen == 20 &&
                 strncasecmp(ref, "HTTP_X_FORWARDED_FOR", 20) == 0) ||
                (strcasecmp(hname, "Authorization") == 0 && rlen == 18 &&
                 strncasecmp(ref, "HTTP_AUTHORIZATION", 18) == 0)) {
                return 1;
            }
            p = end;
        }
    }
    return 0;
}

static int is_req_header_directive_type(directive_type_t t)
{
    return t == DIR_REQUEST_HEADER_SET || t == DIR_REQUEST_HEADER_UNSET;
}

static int is_cache_or_esi_policy_directive(const htaccess_directive_t *d)
{
    if (!d)
        return 0;
    switch (d->type) {
    case DIR_CACHE_ENABLE:
    case DIR_CACHE_DISABLE:
    case DIR_CACHE_MAX_EXPIRE:
    case DIR_CACHE_DEFAULT_EXPIRE:
    case DIR_CACHE_LOOKUP:
    case DIR_ESI_ENABLE:
        return 1;
    default:
        return (htaccess_is_header_directive(d->type) &&
                cache_bridge_is_cache_header_name(d->name));
    }
}

static int subtree_has_cache_or_veto_directive(const htaccess_directive_t *list, int depth)
{
    if (!list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (is_cache_or_esi_policy_directive(d))
            return 1;
        if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && subtree_has_cache_or_veto_directive(d->data.ifmodule.children, depth + 1))
                return 1;
        } else if (d->type == DIR_FILES &&
                   subtree_has_cache_or_veto_directive(d->data.files.children, depth + 1)) {
            return 1;
        } else if (d->type == DIR_FILES_MATCH &&
                   subtree_has_cache_or_veto_directive(d->data.files_match.children, depth + 1)) {
            return 1;
        } else if ((d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE) &&
                   subtree_has_cache_or_veto_directive(d->data.if_block.children, depth + 1)) {
            return 1;
        }
    }
    return 0;
}

static int subtree_has_esi_directive(const htaccess_directive_t *list, int depth)
{
    if (!list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (d->type == DIR_ESI_ENABLE && d->value && strcasecmp(d->value, "on") == 0)
            return 1;
        if (d->type == DIR_CACHE_ENABLE && d->value &&
            cache_bridge_value_has_esi_on(d->value, strlen(d->value))) {
            return 1;
        }
        if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && subtree_has_esi_directive(d->data.ifmodule.children, depth + 1))
                return 1;
        } else if (d->type == DIR_FILES &&
                   subtree_has_esi_directive(d->data.files.children, depth + 1)) {
            return 1;
        } else if (d->type == DIR_FILES_MATCH &&
                   subtree_has_esi_directive(d->data.files_match.children, depth + 1)) {
            return 1;
        } else if ((d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE) &&
                   subtree_has_esi_directive(d->data.if_block.children, depth + 1)) {
            return 1;
        }
    }
    return 0;
}

static int str_refs_uri_var(const char *s)
{
    static const char *const uri_vars[] = {"REQUEST_URI", "QUERY_STRING", "THE_REQUEST",
                                           "REQUEST_FILENAME", "SCRIPT_FILENAME"};
    for (size_t i = 0; i < sizeof(uri_vars) / sizeof(uri_vars[0]); i++) {
        if (str_refs_rewrite_env(s, uri_vars[i]))
            return 1;
    }
    return 0;
}

static int expr_refs_mutation(const expr_node_t *node, const char *name, int is_header,
                              int check_uri_vars, int depth)
{
    if (!node || depth > 64)
        return 0;
    if (node->type == NODE_VAR && node->str_val) {
        if (name && (is_header ? str_refs_rewrite_hdr(node->str_val, name)
                               : str_refs_rewrite_env(node->str_val, name))) {
            return 1;
        }
        if (check_uri_vars && str_refs_uri_var(node->str_val))
            return 1;
    }
    return expr_refs_mutation(node->left, name, is_header, check_uri_vars, depth + 1) ||
           expr_refs_mutation(node->right, name, is_header, check_uri_vars, depth + 1);
}

static int if_chain_cache_depends_on(const htaccess_directive_t *if_head, const char *name,
                                     int is_header, int check_uri_vars, int depth)
{
    int chain_affects_cache = 0;
    for (const htaccess_directive_t *b = if_head;
         b && (b == if_head || b->type == DIR_ELSEIF || b->type == DIR_ELSE); b = b->next) {
        if (subtree_has_cache_or_veto_directive(b->data.if_block.children, depth + 1)) {
            chain_affects_cache = 1;
            break;
        }
    }
    if (!chain_affects_cache)
        return 0;

    for (const htaccess_directive_t *b = if_head;
         b && (b == if_head || b->type == DIR_ELSEIF || b->type == DIR_ELSE); b = b->next) {
        if (b->type != DIR_IF && b->type != DIR_ELSEIF)
            continue;
        if (expr_refs_mutation(b->data.if_block.condition, name, is_header, check_uri_vars, 0))
            return 1;
    }
    return 0;
}

static int rw_rule_can_route_internally(const htaccess_directive_t *d)
{
    if (!d || d->type != DIR_REWRITE_RULE || !d->value)
        return 0;
    if (strcmp(d->value, "-") == 0 || strncasecmp(d->value, "http://", 7) == 0 ||
        strncasecmp(d->value, "https://", 8) == 0) {
        return 0;
    }
    return 1;
}

static int directives_depend_on_mutation(const htaccess_directive_t *list, const char *name,
                                         int is_header, int has_cache_rw, int check_uri_vars,
                                         int depth)
{
    if (!list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = list; d;) {
        if (d->type == DIR_REWRITE_RULE && (has_cache_rw || rw_rule_can_route_internally(d)) &&
            name) {
            const char *targets[2] = {d->value, d->data.rewrite_rule.flags_raw};
            for (int ti = 0; ti < 2; ti++) {
                if (is_header ? str_refs_rewrite_hdr(targets[ti], name)
                              : str_refs_rewrite_env(targets[ti], name)) {
                    return 1;
                }
            }
            for (const htaccess_directive_t *c = d->data.rewrite_rule.conditions; c; c = c->next) {
                if (is_header ? str_refs_rewrite_hdr(c->name, name)
                              : str_refs_rewrite_env(c->name, name)) {
                    return 1;
                }
            }
            d = d->next;
        } else if (d->type == DIR_IF) {
            if (if_chain_cache_depends_on(d, name, is_header, check_uri_vars, depth))
                return 1;
            const htaccess_directive_t *b = d;
            do {
                if (directives_depend_on_mutation(b->data.if_block.children, name, is_header,
                                                  has_cache_rw, check_uri_vars, depth + 1)) {
                    return 1;
                }
                b = b->next;
            } while (b && (b->type == DIR_ELSEIF || b->type == DIR_ELSE));
            d = b;
        } else if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && directives_depend_on_mutation(d->data.ifmodule.children, name, is_header,
                                                      has_cache_rw, check_uri_vars, depth + 1)) {
                return 1;
            }
            d = d->next;
        } else if (d->type == DIR_FILES) {
            if (check_uri_vars &&
                subtree_has_cache_or_veto_directive(d->data.files.children, depth + 1)) {
                return 1;
            }
            if (directives_depend_on_mutation(d->data.files.children, name, is_header, has_cache_rw,
                                              check_uri_vars, depth + 1)) {
                return 1;
            }
            d = d->next;
        } else if (d->type == DIR_FILES_MATCH) {
            if (check_uri_vars &&
                subtree_has_cache_or_veto_directive(d->data.files_match.children, depth + 1)) {
                return 1;
            }
            if (directives_depend_on_mutation(d->data.files_match.children, name, is_header,
                                              has_cache_rw, check_uri_vars, depth + 1)) {
                return 1;
            }
            d = d->next;
        } else if (d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) {
            if (directives_depend_on_mutation(d->data.limit.children, name, is_header, has_cache_rw,
                                              check_uri_vars, depth + 1)) {
                return 1;
            }
            d = d->next;
        } else {
            d = d->next;
        }
    }
    return 0;
}

/* Returns 1 when an unresolved directory scope contains any directive whose
 * security, header, env, or cache behavior depends on the vhost-selected index
 * filename resolved later in OLS HSPS_FILE_MAP (`processFileMap()`). On an
 * LSCache hit (`mod_cache` at URI_MAP -10), OLS registers `HT_MODULE` and skips
 * `processFileMap()`, so early cache lookup must be vetoed to ensure the actual
 * index filename is resolved and checked in `on_http_auth`. */
static int dirs_depend_on_index_file(const htaccess_directive_t *list, int depth)
{
    if (!list || depth > 32)
        return 0;
    if (depth == 0 && scope_disables_php(list, "/index.php", 10))
        return 1;
    for (const htaccess_directive_t *d = list; d;) {
        switch (d->type) {
        case DIR_FILES:
            if (d->data.files.children)
                return 1;
            d = d->next;
            break;
        case DIR_FILES_MATCH:
            if (d->data.files_match.children)
                return 1;
            d = d->next;
            break;
        case DIR_IF: {
            const htaccess_directive_t *b = d;
            do {
                if ((b->type == DIR_IF || b->type == DIR_ELSEIF) &&
                    expr_refs_mutation(b->data.if_block.condition, NULL, 0, 1, 0)) {
                    return 1;
                }
                if (dirs_depend_on_index_file(b->data.if_block.children, depth + 1))
                    return 1;
                b = b->next;
            } while (b && (b->type == DIR_ELSEIF || b->type == DIR_ELSE));
            d = b;
            break;
        }
        case DIR_IFMODULE: {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && dirs_depend_on_index_file(d->data.ifmodule.children, depth + 1))
                return 1;
            d = d->next;
            break;
        }
        case DIR_SETENVIF:
        case DIR_SETENVIF_NOCASE:
            if (d->name && strcasecmp(d->name, "Request_URI") == 0)
                return 1;
            d = d->next;
            break;
        case DIR_REDIRECT:
        case DIR_REDIRECT_MATCH:
        case DIR_BRUTE_FORCE_PROTECT_PATH:
        case DIR_BOT_CHALLENGE_IF:
        case DIR_BOT_CHALLENGE_PRESET:
        case DIR_ALTCHA_IF:
            return 1;
        case DIR_OPTIONS:
            if (d->data.options.follow_symlinks < 0 || d->data.options.indexes < 0)
                return 1;
            d = d->next;
            break;
        default:
            d = d->next;
            break;
        }
    }
    return 0;
}

static int rewrite_rule_sets_ambiguous_env(const htaccess_directive_t *all_root,
                                           const htaccess_directive_t *d, int has_cache_rw)
{
    const char *fr = (d && d->type == DIR_REWRITE_RULE) ? d->data.rewrite_rule.flags_raw : NULL;
    if (!fr || fr[0] != '[')
        return 0;
    size_t n = strlen(fr);
    if (n < 2 || fr[n - 1] != ']' || n - 2 >= 512)
        return 1;
    char tmp[512];
    memcpy(tmp, fr + 1, n - 2);
    tmp[n - 2] = '\0';
    char *cursor = tmp;
    for (char *tok = htaccess_rw_next_flag_token(&cursor); tok;
         tok = htaccess_rw_next_flag_token(&cursor)) {
        while (*tok == ' ' || *tok == '\t')
            tok++;
        size_t tlen = strlen(tok);
        while (tlen > 0 && (tok[tlen - 1] == ' ' || tok[tlen - 1] == '\t'))
            tok[--tlen] = '\0';
        htaccess_rw_strip_quotes_inplace(tok);
        if (strncasecmp(tok, "E=", 2) != 0 && strncasecmp(tok, "env=", 4) != 0)
            continue;
        char *spec = (tok[1] == '=') ? (tok + 2) : (tok + 4);
        htaccess_rw_strip_quotes_inplace(spec);
        if (spec[0] == '!')
            spec++;
        char *colon = strchr(spec, ':');
        if (colon)
            *colon = '\0';
        if (!spec[0])
            continue;
        if (!cache_bridge_env_is_cache_control(spec) && !cache_bridge_env_is_cache_key(spec) &&
            directives_depend_on_mutation(all_root, spec, 0, has_cache_rw, 0, 0)) {
            return 1;
        }
    }
    return 0;
}

static int scan_ambiguous_early_cache_list(const htaccess_directive_t *all_root,
                                           const htaccess_directive_t *list, int has_cache_rw,
                                           int depth)
{
    if (!list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && scan_ambiguous_early_cache_list(all_root, d->data.ifmodule.children,
                                                        has_cache_rw, depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_FILES) {
            if (scan_ambiguous_early_cache_list(all_root, d->data.files.children, has_cache_rw,
                                                depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_FILES_MATCH) {
            if (scan_ambiguous_early_cache_list(all_root, d->data.files_match.children,
                                                has_cache_rw, depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE) {
            if (scan_ambiguous_early_cache_list(all_root, d->data.if_block.children, has_cache_rw,
                                                depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) {
            if (scan_ambiguous_early_cache_list(all_root, d->data.limit.children, has_cache_rw,
                                                depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_SETENVIF || d->type == DIR_SETENVIF_NOCASE ||
                   d->type == DIR_BROWSER_MATCH || d->type == DIR_SETENV) {
            const char *vname = (d->name && d->name[0] == '!') ? (d->name + 1) : d->name;
            if (cache_bridge_env_is_cache_control(vname) || cache_bridge_env_is_cache_key(vname))
                return 1;
            if (directives_depend_on_mutation(all_root, vname, 0, has_cache_rw, 0, 0))
                return 1;
        } else if (is_req_header_directive_type(d->type) &&
                   directives_depend_on_mutation(all_root, d->name, 1, has_cache_rw, 0, 0)) {
            return 1;
        } else if (d->type == DIR_REWRITE_RULE) {
            if (rewrite_rule_sets_ambiguous_env(all_root, d, has_cache_rw))
                return 1;
            if (rw_rule_can_route_internally(d) &&
                directives_depend_on_mutation(all_root, NULL, 0, 0, 1, 0)) {
                return 1;
            }
        } else if (((d->type == DIR_FALLBACK_RESOURCE && d->value &&
                     strcasecmp(d->value, "disabled") != 0) ||
                    d->type == DIR_DIRECTORY_INDEX ||
                    (d->type == DIR_ERROR_DOCUMENT && d->data.error_doc.error_code == 404 &&
                     d->value && d->value[0] == '/')) &&
                   directives_depend_on_mutation(all_root, NULL, 0, 0, 1, 0)) {
            return 1;
        }
    }
    return 0;
}

static int dirs_have_ambiguous_early_cache(const htaccess_directive_t *directives)
{
    int has_active_rw = htaccess_dirs_have_cache_rewrite_rules(directives) ||
                        htaccess_dirs_have_active_rewrite_rules(directives);
    return scan_ambiguous_early_cache_list(directives, directives, has_active_rw, 0);
}

static int dirs_if_cache_depends_on_uri_vars(const htaccess_directive_t *list, int depth)
{
    if (!list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = list; d;) {
        if (d->type == DIR_IF) {
            if (if_chain_cache_depends_on(d, NULL, 0, 1, depth))
                return 1;
            const htaccess_directive_t *b = d;
            do {
                if (dirs_if_cache_depends_on_uri_vars(b->data.if_block.children, depth + 1))
                    return 1;
                b = b->next;
            } while (b && (b->type == DIR_ELSEIF || b->type == DIR_ELSE));
            d = b;
        } else if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && dirs_if_cache_depends_on_uri_vars(d->data.ifmodule.children, depth + 1))
                return 1;
            d = d->next;
        } else if (d->type == DIR_FILES) {
            if (dirs_if_cache_depends_on_uri_vars(d->data.files.children, depth + 1))
                return 1;
            d = d->next;
        } else if (d->type == DIR_FILES_MATCH) {
            if (dirs_if_cache_depends_on_uri_vars(d->data.files_match.children, depth + 1))
                return 1;
            d = d->next;
        } else if (d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) {
            if (dirs_if_cache_depends_on_uri_vars(d->data.limit.children, depth + 1))
                return 1;
            d = d->next;
        } else {
            d = d->next;
        }
    }
    return 0;
}

static int scan_cross_scope_mutations(const htaccess_directive_t *target_root,
                                      const htaccess_directive_t *src_list, int target_has_rw,
                                      int depth)
{
    if (!target_root || !src_list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = src_list; d; d = d->next) {
        if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && scan_cross_scope_mutations(target_root, d->data.ifmodule.children,
                                                   target_has_rw, depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_FILES) {
            if (scan_cross_scope_mutations(target_root, d->data.files.children, target_has_rw,
                                           depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_FILES_MATCH) {
            if (scan_cross_scope_mutations(target_root, d->data.files_match.children, target_has_rw,
                                           depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE) {
            if (scan_cross_scope_mutations(target_root, d->data.if_block.children, target_has_rw,
                                           depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) {
            if (scan_cross_scope_mutations(target_root, d->data.limit.children, target_has_rw,
                                           depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_SETENVIF || d->type == DIR_SETENVIF_NOCASE ||
                   d->type == DIR_BROWSER_MATCH || d->type == DIR_SETENV) {
            const char *vname = (d->name && d->name[0] == '!') ? (d->name + 1) : d->name;
            if (directives_depend_on_mutation(target_root, vname, 0, target_has_rw, 0, 0))
                return 1;
        } else if (is_req_header_directive_type(d->type) &&
                   directives_depend_on_mutation(target_root, d->name, 1, target_has_rw, 0, 0)) {
            return 1;
        } else if (d->type == DIR_REWRITE_RULE &&
                   rewrite_rule_sets_ambiguous_env(target_root, d, target_has_rw)) {
            return 1;
        }
    }
    return 0;
}

static int dirs_mutations_affect_target(const htaccess_directive_t *src_dirs,
                                        const htaccess_directive_t *target_dirs)
{
    if (!src_dirs || !target_dirs)
        return 0;
    int target_has_rw = htaccess_dirs_have_cache_rewrite_rules(target_dirs) ||
                        htaccess_dirs_have_active_rewrite_rules(target_dirs);
    return scan_cross_scope_mutations(target_dirs, src_dirs, target_has_rw, 0);
}

static int dirs_have_any_env_or_hdr_mutation(const htaccess_directive_t *list, int depth)
{
    if (!list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (d->type == DIR_SETENVIF || d->type == DIR_SETENVIF_NOCASE ||
            d->type == DIR_BROWSER_MATCH || d->type == DIR_SETENV ||
            is_req_header_directive_type(d->type)) {
            return 1;
        }
        if (d->type == DIR_REWRITE_RULE && d->data.rewrite_rule.flags_raw &&
            (strcasestr(d->data.rewrite_rule.flags_raw, "E=") != NULL ||
             strcasestr(d->data.rewrite_rule.flags_raw, "env=") != NULL)) {
            return 1;
        }
        if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && dirs_have_any_env_or_hdr_mutation(d->data.ifmodule.children, depth + 1))
                return 1;
        } else if (d->type == DIR_FILES &&
                   dirs_have_any_env_or_hdr_mutation(d->data.files.children, depth + 1)) {
            return 1;
        } else if (d->type == DIR_FILES_MATCH &&
                   dirs_have_any_env_or_hdr_mutation(d->data.files_match.children, depth + 1)) {
            return 1;
        } else if ((d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE) &&
                   dirs_have_any_env_or_hdr_mutation(d->data.if_block.children, depth + 1)) {
            return 1;
        } else if ((d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) &&
                   dirs_have_any_env_or_hdr_mutation(d->data.limit.children, depth + 1)) {
            return 1;
        }
    }
    return 0;
}

static int dirs_have_if_cache_policy(const htaccess_directive_t *list, int depth)
{
    if (!list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if ((d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE) &&
            subtree_has_cache_or_veto_directive(d->data.if_block.children, depth + 1)) {
            return 1;
        }
        if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && dirs_have_if_cache_policy(d->data.ifmodule.children, depth + 1))
                return 1;
        } else if (d->type == DIR_FILES &&
                   dirs_have_if_cache_policy(d->data.files.children, depth + 1)) {
            return 1;
        } else if (d->type == DIR_FILES_MATCH &&
                   dirs_have_if_cache_policy(d->data.files_match.children, depth + 1)) {
            return 1;
        }
    }
    return 0;
}

#define MAX_INTERNAL_URI_HOPS 10

static int decode_and_check_uri_guards(lsi_session_t *session, const char *uri, int uri_len,
                                       const char *check_uri, int check_len, char *decoded,
                                       size_t decoded_cap, int *out_di)
{
    int di = 0;
    for (int i = 0; i < check_len && (size_t)di + 1 < decoded_cap; i++) {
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
    if (out_di)
        *out_di = di;

    if (uri_has_dot_ht_segment(uri, uri_len) || uri_has_dot_ht_segment(decoded, di)) {
        lsi_log(session, LSI_LOG_INFO, "mod_htaccess: blocked access to %.*s (protected .ht* file)",
                uri_len, uri);
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        return -1;
    }

    for (int i = 0; i < di - 1; i++) {
        if (decoded[i] == '.' && decoded[i + 1] == '.') {
            int before_ok = (i == 0 || decoded[i - 1] == '/');
            int after_ok = (i + 2 >= di || decoded[i + 2] == '/' || decoded[i + 2] == '?' ||
                            decoded[i + 2] == '\0');
            if (before_ok && after_ok) {
                lsi_log(session, LSI_LOG_INFO, "mod_htaccess: blocked path traversal: %.*s",
                        check_len, check_uri);
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                return -1;
            }
        }
    }

    const char *u1 = mem_find_ci(uri, uri_len, "/wp-content/uploads/");
    const char *u2 = mem_find_ci(decoded, di, "/wp-content/uploads/");
    if ((u1 && uri_has_php_extension(u1 + 20, (int)((uri + uri_len) - (u1 + 20)))) ||
        (u2 && uri_has_php_extension(u2 + 20, (int)((decoded + di) - (u2 + 20))))) {
        lsi_log(session, LSI_LOG_INFO, "mod_htaccess: blocked PHP in uploads: %.*s", uri_len, uri);
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        return -1;
    }

    return 0;
}

static int check_php_path_info_cached(lsi_session_t *session, const char *doc_root,
                                      int doc_root_len, const char *uri, int uri_len,
                                      int *cached_php_pi)
{
    if (cached_php_pi && *cached_php_pi >= 0)
        return *cached_php_pi;
    int res =
        htaccess_uri_resolves_php_path_info(session, doc_root, doc_root_len, uri, uri_len, NULL);
    if (cached_php_pi)
        *cached_php_pi = res;
    return res;
}

static int uri_is_dir_on_disk(lsi_session_t *session, const char *doc_root, int doc_root_len,
                              const char *uri, int uri_len, int *cached_php_pi)
{
    const char *dq = (const char *)memchr(uri, '?', (size_t)uri_len);
    int dplain_len = dq ? (int)(dq - uri) : uri_len;
    if (dplain_len <= 0)
        return 0;
    /* PHP PATH_INFO URIs like /remote.php/dav/files/ end with '/' or name
     * virtual paths beyond an existing PHP script; never treat them as dirs. */
    if (check_php_path_info_cached(session, doc_root, doc_root_len, uri, uri_len, cached_php_pi))
        return 0;
    if (uri[dplain_len - 1] == '/')
        return 1;
    int dr_clean = doc_root_len;
    while (dr_clean > 0 && doc_root[dr_clean - 1] == '/')
        dr_clean--;
    char *dphys = (char *)malloc(PATH_MAX);
    if (!dphys)
        return 0;
    int dn = snprintf(dphys, PATH_MAX, "%.*s%s%.*s", dr_clean, doc_root, (uri[0] == '/') ? "" : "/",
                      dplain_len, uri);
    int is_dir = 0;
    if (dn > 0 && dn < PATH_MAX && !path_has_dotdot_segment(dphys)) {
        struct stat dst;
        if (stat(dphys, &dst) == 0 && S_ISDIR(dst.st_mode))
            is_dir = 1;
    }
    free(dphys);
    return is_dir;
}

/**
 * Prevent directory requests (e.g. GET /sites/default/files/ or GET /wp-content/uploads/)
 * from falling through to OLS `indexFiles` and executing an uploaded index.php
 * when PHP execution is disabled in that directory scope.
 */
static int idx_regular_file_exists(lsi_session_t *session, const char *fs_path)
{
    if (!fs_path || !fs_path[0])
        return 0;
    if (lsi_session_file_exists(session, fs_path))
        return 1;
    struct stat fst;
    return (stat(fs_path, &fst) == 0 && S_ISREG(fst.st_mode)) ? 1 : 0;
}

static int dir_has_any_non_php_regular_file(lsi_session_t *session, const char *target_dir,
                                            char *fs_buf, size_t fs_cap)
{
    if (!target_dir || !target_dir[0] || !fs_buf || fs_cap == 0)
        return 0;
    DIR *dp = opendir(target_dir);
    if (!dp)
        return 0;
    size_t td_len = strlen(target_dir);
    const char *tsep = (td_len > 0 && target_dir[td_len - 1] == '/') ? "" : "/";
    int found = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 ||
            strncasecmp(de->d_name, ".ht", 3) == 0) {
            continue;
        }
        int dn = (int)strlen(de->d_name);
        if (uri_has_php_extension(de->d_name, dn))
            continue;
        int pn = snprintf(fs_buf, fs_cap, "%s%s%s", target_dir, tsep, de->d_name);
        if (pn > 0 && (size_t)pn < fs_cap && idx_regular_file_exists(session, fs_buf)) {
            found = 1;
            break;
        }
    }
    closedir(dp);
    return found;
}

static int di_is_sole_disabled(const char *val)
{
    if (!val)
        return 0;
    while (*val == ' ' || *val == '\t')
        val++;
    if (strncasecmp(val, "disabled", 8) != 0)
        return 0;
    val += 8;
    while (*val == ' ' || *val == '\t')
        val++;
    return *val == '\0';
}

static int di_has_disabled_token(const char *val)
{
    if (!val)
        return 0;
    const char *p = val;
    while (*p) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        const char *ts = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        if ((size_t)(p - ts) == 8 && strncasecmp(ts, "disabled", 8) == 0)
            return 1;
    }
    return 0;
}

static const htaccess_directive_t *find_effective_di_start(const htaccess_directive_t *directives)
{
    const htaccess_directive_t *start = directives;
    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (d->type == DIR_DIRECTORY_INDEX && di_is_sole_disabled(d->value))
            start = d->next;
    }
    return start;
}

static int dir_resolves_to_disabled_php_index(lsi_session_t *session, const char *target_dir,
                                              const char *uri, int uri_len,
                                              const htaccess_directive_t *directives)
{
    if (!session || !target_dir || !uri || uri_len <= 0)
        return 0;

    static const char *const php_idx[] = {"index.php",   "index.phtml", "index.php8",
                                          "index.php7",  "index.php5",  "index.phar",
                                          "default.php", "home.php",    NULL};

    const htaccess_directive_t *di_start = find_effective_di_start(directives);
    int has_custom_list = 0;
    for (const htaccess_directive_t *d = di_start; d; d = d->next) {
        if (d->type == DIR_DIRECTORY_INDEX && d->value && d->value[0]) {
            has_custom_list = 1;
            break;
        }
    }

    int dr_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &dr_len);
    while (dr_len > 0 && doc_root && doc_root[dr_len - 1] == '/')
        dr_len--;

    struct {
        char fs_path[PATH_MAX];
        char idx_uri[PATH_MAX];
    } *isc = malloc(sizeof(*isc));
    if (!isc)
        return 1; /* Fail closed on OOM rather than risking disabled-PHP execution */

    const char *dq = (const char *)memchr(uri, '?', (size_t)uri_len);
    int ulen = dq ? (int)(dq - uri) : uri_len;
    const char *usep = (ulen > 0 && uri[ulen - 1] == '/') ? "" : "/";
    size_t td_len = strlen(target_dir);
    const char *tsep = (td_len > 0 && target_dir[td_len - 1] == '/') ? "" : "/";

    int blocked = 0;
    if (has_custom_list) {
        int done = 0;
        for (const htaccess_directive_t *d = di_start; d && !done; d = d->next) {
            if (d->type != DIR_DIRECTORY_INDEX || !d->value || !d->value[0])
                continue;
            char *copy = strdup(d->value);
            if (!copy) {
                blocked = 1; /* Fail closed on OOM rather than skipping DirectoryIndex PHP check */
                break;
            }
            char *sp = NULL;
            for (char *tok = strtok_r(copy, " \t", &sp); tok; tok = strtok_r(NULL, " \t", &sp)) {
                if (strcasecmp(tok, "disabled") == 0) {
                    done = 1;
                    break;
                }
                if (strstr(tok, "..") || strchr(tok, '\r') || strchr(tok, '\n') ||
                    (tok[0] == '/' && (tok[1] == '/' || tok[1] == '\\'))) {
                    continue;
                }
                const char *tq = strchr(tok, '?');
                int ptok_len = tq ? (int)(tq - tok) : (int)strlen(tok);
                if (ptok_len <= 0)
                    continue;
                if (tok[0] == '/') {
                    if (!doc_root || dr_len < 0)
                        continue;
                    int pn = snprintf(isc->fs_path, sizeof(isc->fs_path), "%.*s%.*s", dr_len,
                                      doc_root, ptok_len, tok);
                    if (pn > 0 && (size_t)pn < sizeof(isc->fs_path) &&
                        idx_regular_file_exists(session, isc->fs_path)) {
                        /* Root-relative DirectoryIndex is resolved and checked against its own
                         * destination directory scope by exec_directory_index + finalize hop. */
                        done = 1;
                        break;
                    }
                    continue;
                }
                int pn = snprintf(isc->fs_path, sizeof(isc->fs_path), "%s%s%.*s", target_dir, tsep,
                                  ptok_len, tok);
                if (pn > 0 && (size_t)pn < sizeof(isc->fs_path) &&
                    idx_regular_file_exists(session, isc->fs_path)) {
                    int un = snprintf(isc->idx_uri, sizeof(isc->idx_uri), "%.*s%s%.*s", ulen, uri,
                                      usep, ptok_len, tok);
                    if (un > 0 && (size_t)un < sizeof(isc->idx_uri) &&
                        uri_has_php_extension(isc->idx_uri, un)) {
                        const char *up = mem_find_ci(isc->idx_uri, un, "/wp-content/uploads/");
                        if (up || (directives && scope_disables_php(directives, isc->idx_uri, un)))
                            blocked = 1;
                    }
                    done = 1;
                    break; /* First existing DirectoryIndex candidate wins */
                }
            }
            free(copy);
        }
    } else if (!dir_has_any_non_php_regular_file(session, target_dir, isc->fs_path,
                                                 sizeof(isc->fs_path))) {
        /* Only block immediately in URI_MAP when NO permitted non-PHP regular file
         * (such as `index.html`, `welcome.txt`, or `.landing`) exists in target_dir.
         * Whenever any static file coexists in target_dir, leave the directory URI
         * untouched so OLS HSPS_FILE_MAP selects the configured vhost `indexFiles`
         * winner in its exact priority order and on_http_auth() enforces disabled-PHP
         * (403) and file-specific ACLs on the actual selected file. */
        for (int i = 0; php_idx[i]; i++) {
            int pn = snprintf(isc->fs_path, sizeof(isc->fs_path), "%s%s%s", target_dir, tsep,
                              php_idx[i]);
            if (pn > 0 && (size_t)pn < sizeof(isc->fs_path) &&
                idx_regular_file_exists(session, isc->fs_path)) {
                int un = snprintf(isc->idx_uri, sizeof(isc->idx_uri), "%.*s%s%s", ulen, uri, usep,
                                  php_idx[i]);
                if (un > 0 && (size_t)un < sizeof(isc->idx_uri) &&
                    (mem_find_ci(isc->idx_uri, un, "/wp-content/uploads/") ||
                     (directives && scope_disables_php(directives, isc->idx_uri, un)))) {
                    blocked = 1;
                }
                break;
            }
        }
    }

    free(isc);
    return blocked;
}

static int eval_files_acl_gates(lsi_session_t *session, const char *uri, int uri_len,
                                const char *decoded, int di, const char *client_ip, int ip_len,
                                const htaccess_directive_t *directives,
                                const auth_cfg_t *top_auth_cfg)
{
    for (const htaccess_directive_t *fdir = directives; fdir != NULL; fdir = fdir->next) {
        if (fdir->type == DIR_FILES && fdir->name) {
            if (htaccess_uri_matches_files_pattern(fdir->name, uri, uri_len) ||
                htaccess_uri_matches_files_pattern(fdir->name, decoded, di)) {
                int auth_failed = 0;
                if (container_acl_denies(fdir->data.files.children, session, client_ip,
                                         top_auth_cfg, &auth_failed)) {
                    if (auth_failed && client_ip && ip_len > 0)
                        exec_brute_force(session, directives, client_ip, BF_COUNT_ALWAYS);
                    lsi_session_end_resp(session);
                    return -1;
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
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                return -1;
            }
            if (matched_raw == 1 || matched_dec == 1) {
                int auth_failed = 0;
                if (container_acl_denies(fdir->data.files_match.children, session, client_ip,
                                         top_auth_cfg, &auth_failed)) {
                    if (auth_failed && client_ip && ip_len > 0)
                        exec_brute_force(session, directives, client_ip, BF_COUNT_ALWAYS);
                    lsi_session_end_resp(session);
                    return -1;
                }
            }
        }
    }
    return 0;
}

static int eval_php_and_dir_target_gates(lsi_session_t *session, const char *doc_root,
                                         int doc_root_len, const char *target_dir, const char *uri,
                                         int uri_len, const char *decoded, int di,
                                         const htaccess_directive_t *directives,
                                         int follow_symlinks_state, int check_dir_index)
{
    if ((uri_has_php_extension(uri, uri_len) || uri_has_php_extension(decoded, di)) &&
        (scope_disables_php(directives, uri, uri_len) ||
         scope_disables_php(directives, decoded, di))) {
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        return -1;
    }

    if (follow_symlinks_state < 0 &&
        (request_path_uses_symlink(doc_root, doc_root_len, uri, uri_len) ||
         request_path_uses_symlink(doc_root, doc_root_len, decoded, di))) {
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        return -1;
    }

    if (check_dir_index &&
        uri_is_dir_on_disk(session, doc_root, doc_root_len, uri, uri_len, NULL)) {
        if (dir_resolves_to_disabled_php_index(session, target_dir, uri, uri_len, directives)) {
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            return -1;
        }
    }

    return 0;
}

static int ratelimit_present_in_prev(const htaccess_directive_t *prev,
                                     const htaccess_directive_t *rl)
{
    if (!prev || !rl)
        return 0;
    for (const htaccess_directive_t *p = prev; p; p = p->next) {
        if (p->type == DIR_RATE_LIMIT && p->source_hash == rl->source_hash &&
            p->line_number == rl->line_number &&
            ((!p->name && !rl->name) || (p->name && rl->name && strcmp(p->name, rl->name) == 0))) {
            return 1;
        }
    }
    return 0;
}

static uint64_t active_bot_challenge_sig(const htaccess_directive_t *dirs)
{
    int cur_on = 0;
    uint64_t h = 14695981039346656037ULL;
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_BOT_CHALLENGE && d->value)
            cur_on = (strcasecmp(d->value, "On") == 0);
        if (d->type >= DIR_BOT_CHALLENGE && d->type <= DIR_ALTCHA_IF) {
            h ^= (uint64_t)d->type;
            h *= 1099511628211ULL;
            if (d->value) {
                for (const unsigned char *p = (const unsigned char *)d->value; *p; p++) {
                    h ^= (uint64_t)(*p);
                    h *= 1099511628211ULL;
                }
            }
            h ^= 0xffULL;
            h *= 1099511628211ULL;
        }
    }
    if (!cur_on)
        return 0;
    return h ? h : 1ULL;
}

static int bot_challenge_scope_changed(const htaccess_directive_t *prev,
                                       const htaccess_directive_t *cur)
{
    uint64_t cur_sig = active_bot_challenge_sig(cur);
    if (cur_sig == 0)
        return 0;
    uint64_t prev_sig = active_bot_challenge_sig(prev);
    return (cur_sig != prev_sig) ? 1 : 0;
}

static int scope_has_uri_bot_challenge(const htaccess_directive_t *dirs)
{
    int enabled = 0;
    int has_uri_cond = 0;
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_BOT_CHALLENGE && d->value)
            enabled = (strcasecmp(d->value, "On") == 0);
        else if (d->type == DIR_BOT_CHALLENGE_IF || d->type == DIR_BOT_CHALLENGE_PRESET ||
                 d->type == DIR_ALTCHA_IF)
            has_uri_cond = 1;
    }
    return (enabled && has_uri_cond) ? 1 : 0;
}

static uint64_t active_rewrite_ruleset_sig(const htaccess_directive_t *dirs)
{
    int engine_on = 0;
    int has_rule = 0;
    uint64_t h = 14695981039346656037ULL;
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_REWRITE_ENGINE && d->name) {
            engine_on = (strcasecmp(d->name, "On") == 0);
        } else if (d->type == DIR_REWRITE_RULE) {
            has_rule = 1;
            const char *pp =
                d->data.rewrite_rule.perdir_prefix ? d->data.rewrite_rule.perdir_prefix : "/";
            for (const unsigned char *p = (const unsigned char *)pp; *p; p++) {
                h ^= (uint64_t)(*p);
                h *= 1099511628211ULL;
            }
            h ^= 0xffULL;
            h *= 1099511628211ULL;
            uint64_t sh = d->source_hash;
            for (int b = 0; b < 8; b++) {
                h ^= (sh >> (b * 8)) & 0xffULL;
                h *= 1099511628211ULL;
            }
            uint32_t ln = (uint32_t)d->line_number;
            for (int b = 0; b < 4; b++) {
                h ^= (ln >> (b * 8)) & 0xffULL;
                h *= 1099511628211ULL;
            }
        }
    }
    if (!engine_on || !has_rule)
        return 0;
    return h ? h : 1ULL;
}

static void clear_verified_bot_session_envs(lsi_session_t *session, htaccess_req_ctx_t *rctx)
{
    if (rctx) {
        char saved_rk[LHT_VB_REPLAY_KEY_CAP];
        memcpy(saved_rk, rctx->vb_eval.recorded_replay_key, sizeof(saved_rk));
        memset(&rctx->vb_eval, 0, sizeof(rctx->vb_eval));
        memcpy(rctx->vb_eval.recorded_replay_key, saved_rk, sizeof(saved_rk));
        rctx->vb_envs_exported = 0;
    }
    if (!session)
        return;
    (void)lsi_session_set_env(session, "!VERIFIED_BOT", 13, "", 0);
    (void)lsi_session_set_env(session, "!VERIFIED_BOT_METHOD", 20, "", 0);
    (void)lsi_session_set_env(session, "!VERIFIED_BOT_ASSURANCE", 23, "", 0);
    (void)lsi_session_set_env(session, "!VERIFIED_BOT_CATEGORY", 22, "", 0);
    (void)lsi_session_set_env(session, "!VERIFIED_BOT_SPOOFED", 21, "", 0);
    (void)lsi_session_set_env(session, "!BOT_SCORE", 10, "", 0);
    (void)lsi_session_set_env(session, "!BOT_SCORE_REASONS", 18, "", 0);
}

static void clear_ai_policy_session_envs(lsi_session_t *session, htaccess_req_ctx_t *rctx)
{
    if (rctx) {
        memset(&rctx->ai_eval, 0, sizeof(rctx->ai_eval));
        rctx->ai_envs_exported = 0;
    }
    if (!session)
        return;
    (void)lsi_session_set_env(session, "!AI_BOT_CATEGORY", 16, "", 0);
    (void)lsi_session_set_env(session, "!AI_BOT_NAME", 12, "", 0);
    (void)lsi_session_set_env(session, "!AI_POLICY_ACTION", 17, "", 0);
}

static int rewrite_scope_changed(const htaccess_directive_t *prev_dirs,
                                 const htaccess_directive_t *new_dirs)
{
    uint64_t new_sig = active_rewrite_ruleset_sig(new_dirs);
    if (new_sig == 0)
        return 0;
    uint64_t prev_sig = active_rewrite_ruleset_sig(prev_dirs);
    return (new_sig != prev_sig) ? 1 : 0;
}

typedef struct {
    char cur_uri[4096];
    char cur_qs[4096];
    char next_uri[4096];
    char next_qs[4096];
    char phys_path[4096];
    char decoded[4096];
    char tok_buf[4096];
} early_hop_scratch_t;

static int early_decode_uri_plain(const char *uri, int uri_len, char *out, size_t out_cap,
                                  int *out_len)
{
    int di = 0;
    for (int i = 0; i < uri_len && uri[i] != '?'; i++) {
        if ((size_t)di + 1 >= out_cap)
            return -1;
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
                if (ch == '\0')
                    return -1;
                out[di++] = (ch == '\\') ? '/' : ch;
                i += 2;
                continue;
            }
        }
        out[di++] = (uri[i] == '\\') ? '/' : uri[i];
    }
    out[di] = '\0';
    if (out_len)
        *out_len = di;
    return 0;
}

static int early_uri_has_pct_dir_mismatch(const char *doc_root, int doc_root_len, const char *uri,
                                          int uri_len, const char *expected_tdir,
                                          early_hop_scratch_t *hb)
{
    if (!uri || uri_len <= 0 || !memchr(uri, '%', (size_t)uri_len))
        return 0;
    int dec_len = 0;
    if (early_decode_uri_plain(uri, uri_len, hb->decoded, sizeof(hb->decoded), &dec_len) != 0)
        return 1;
    char *dec_tdir = build_target_dir(doc_root, doc_root_len, hb->decoded, dec_len);
    if (!dec_tdir)
        return 1;
    int mismatch = (strcmp(dec_tdir, expected_tdir) != 0);
    free(dec_tdir);
    return mismatch;
}

static int early_split_local_target(const char *val, const char *cur_qs, int cur_qs_len,
                                    char *out_uri, size_t out_uri_cap, char *out_qs,
                                    size_t out_qs_cap, int *out_optout)
{
    const char *q = strchr(val, '?');
    size_t plen = q ? (size_t)(q - val) : strlen(val);
    if (plen == 0 || plen >= out_uri_cap) {
        if (out_optout)
            *out_optout = 1;
        return 0;
    }
    memcpy(out_uri, val, plen);
    out_uri[plen] = '\0';
    if (q) {
        size_t qlen = strlen(q + 1);
        if (qlen >= out_qs_cap) {
            if (out_optout)
                *out_optout = 1;
            return 0;
        }
        memcpy(out_qs, q + 1, qlen + 1);
    } else if (cur_qs && cur_qs_len > 0) {
        if ((size_t)cur_qs_len >= out_qs_cap) {
            if (out_optout)
                *out_optout = 1;
            return 0;
        }
        memcpy(out_qs, cur_qs, (size_t)cur_qs_len);
        out_qs[cur_qs_len] = '\0';
    } else {
        out_qs[0] = '\0';
    }
    return 1;
}

static void early_rearm_modsec_if_enabled(lsi_session_t *session,
                                          const htaccess_directive_t *dest_dirs)
{
    /* Never disable ModSecurity (`modsecurity=off`) based on a predicted hop
     * (which could be preempted by Redirect/ACL); only re-enable `modsecurity=on`
     * fail-closed when the source scope set `off` and a predicted target has `On`. */
    const htaccess_directive_t *effective = NULL;
    for (const htaccess_directive_t *d = dest_dirs; d; d = d->next) {
        if (d->type == DIR_SEC_RULE_ENGINE && d->value)
            effective = d;
    }
    if (effective && strcasecmp(effective->value, "off") != 0) {
        int cur_len = 0;
        const char *cur = lsi_session_get_env(session, "modsecurity", 11, &cur_len);
        if (cur && cur_len == 3 && strncasecmp(cur, "off", 3) == 0)
            lsi_session_set_env(session, "modsecurity", 11, "on", 2);
    }
}

static int early_predict_non_rewrite_uri(lsi_session_t *session, const char *doc_root,
                                         int doc_root_len, const char *cur_tdir,
                                         const htaccess_directive_t *directives,
                                         const char *cur_uri, int cur_uri_len, const char *cur_qs,
                                         int cur_qs_len, early_hop_scratch_t *hb,
                                         int *io_fallback_used, int *io_errdoc_used,
                                         int *out_optout)
{
    int cached_php_pi = -1;
    const char *q = (const char *)memchr(cur_uri, '?', (size_t)cur_uri_len);
    int plain_len = q ? (int)(q - cur_uri) : cur_uri_len;
    int dr_clean = doc_root_len;
    while (dr_clean > 0 && doc_root[dr_clean - 1] == '/')
        dr_clean--;

    int is_dir =
        uri_is_dir_on_disk(session, doc_root, doc_root_len, cur_uri, cur_uri_len, &cached_php_pi);

    /* 1. FallbackResource (last directive wins, non-directory missing targets only) */
    if (!is_dir && !(io_fallback_used && *io_fallback_used) &&
        !(io_errdoc_used && *io_errdoc_used)) {
        const htaccess_directive_t *fallback = NULL;
        for (const htaccess_directive_t *d = directives; d; d = d->next) {
            if (d->type == DIR_FALLBACK_RESOURCE)
                fallback = d;
        }
        if (fallback && fallback->value && strcasecmp(fallback->value, "disabled") != 0 &&
            fallback->value[0] == '/' && fallback->value[1] != '/' && fallback->value[1] != '\\' &&
            !strchr(fallback->value, '\r') && !strchr(fallback->value, '\n') &&
            !strstr(fallback->value, "..")) {
            const char *fq = strchr(fallback->value, '?');
            size_t fplen = fq ? (size_t)(fq - fallback->value) : strlen(fallback->value);
            if (!(fplen == (size_t)plain_len && memcmp(fallback->value, cur_uri, fplen) == 0)) {
                int n = snprintf(hb->phys_path, sizeof(hb->phys_path), "%.*s%.*s", dr_clean,
                                 doc_root, plain_len, cur_uri);
                int exists = (n > 0 && (size_t)n < sizeof(hb->phys_path))
                                 ? idx_regular_file_exists(session, hb->phys_path)
                                 : 1;
                if (!exists && check_php_path_info_cached(session, doc_root, doc_root_len, cur_uri,
                                                          cur_uri_len, &cached_php_pi)) {
                    exists = 1;
                }
                if (!exists) {
                    if (io_fallback_used)
                        *io_fallback_used = 1;
                    return early_split_local_target(fallback->value, cur_qs, cur_qs_len,
                                                    hb->next_uri, sizeof(hb->next_uri), hb->next_qs,
                                                    sizeof(hb->next_qs), out_optout);
                }
            }
        }
    }

    /* 2. DirectoryIndex (both relative sub/index.php and root-relative /private/index.php) */
    if (is_dir) {
        size_t tdir_len = strlen(cur_tdir);
        int found_di = 0;
        int stop_di = 0;
        for (const htaccess_directive_t *d = find_effective_di_start(directives);
             d && !found_di && !stop_di; d = d->next) {
            if (d->type != DIR_DIRECTORY_INDEX || !d->value)
                continue;
            const char *p = d->value;
            while (*p) {
                while (*p == ' ' || *p == '\t')
                    p++;
                if (!*p)
                    break;
                const char *ts = p;
                while (*p && *p != ' ' && *p != '\t')
                    p++;
                size_t tlen = (size_t)(p - ts);
                if (tlen == 8 && strncasecmp(ts, "disabled", 8) == 0) {
                    stop_di = 1;
                    break;
                }
                if (memmem(ts, tlen, "..", 2) != NULL || memchr(ts, '\r', tlen) != NULL ||
                    memchr(ts, '\n', tlen) != NULL ||
                    (ts[0] == '/' && tlen > 1 && (ts[1] == '/' || ts[1] == '\\'))) {
                    continue;
                }
                const char *tq = (const char *)memchr(ts, '?', tlen);
                size_t ptlen = tq ? (size_t)(tq - ts) : tlen;
                if (ptlen == 0)
                    continue;

                if (ts[0] == '/') {
                    int fn = snprintf(hb->phys_path, sizeof(hb->phys_path), "%.*s%.*s", dr_clean,
                                      doc_root, (int)ptlen, ts);
                    if (fn <= 0 || (size_t)fn >= sizeof(hb->phys_path)) {
                        if (out_optout)
                            *out_optout = 1;
                        return 0;
                    }
                    if (idx_regular_file_exists(session, hb->phys_path)) {
                        if (tlen >= sizeof(hb->tok_buf)) {
                            if (out_optout)
                                *out_optout = 1;
                            return 0;
                        }
                        memcpy(hb->tok_buf, ts, tlen);
                        hb->tok_buf[tlen] = '\0';
                        if (!early_split_local_target(hb->tok_buf, cur_qs, cur_qs_len, hb->next_uri,
                                                      sizeof(hb->next_uri), hb->next_qs,
                                                      sizeof(hb->next_qs), out_optout)) {
                            return 0;
                        }
                        found_di = 1;
                        break;
                    }
                    continue;
                }

                const char *sep = (tdir_len > 0 && cur_tdir[tdir_len - 1] != '/') ? "/" : "";
                int fn = snprintf(hb->phys_path, sizeof(hb->phys_path), "%s%s%.*s", cur_tdir, sep,
                                  (int)ptlen, ts);
                if (fn <= 0 || (size_t)fn >= sizeof(hb->phys_path)) {
                    if (out_optout)
                        *out_optout = 1;
                    return 0;
                }
                if (idx_regular_file_exists(session, hb->phys_path)) {
                    const char *usep = (plain_len > 0 && cur_uri[plain_len - 1] != '/') ? "/" : "";
                    int un = snprintf(hb->next_uri, sizeof(hb->next_uri), "%.*s%s%.*s", plain_len,
                                      cur_uri, usep, (int)ptlen, ts);
                    if (un <= 0 || (size_t)un >= sizeof(hb->next_uri)) {
                        if (out_optout)
                            *out_optout = 1;
                        return 0;
                    }
                    if (tq) {
                        size_t qpart = tlen - ptlen - 1;
                        if (qpart >= sizeof(hb->next_qs)) {
                            if (out_optout)
                                *out_optout = 1;
                            return 0;
                        }
                        memcpy(hb->next_qs, tq + 1, qpart);
                        hb->next_qs[qpart] = '\0';
                    } else if (cur_qs && cur_qs_len > 0) {
                        if ((size_t)cur_qs_len >= sizeof(hb->next_qs)) {
                            if (out_optout)
                                *out_optout = 1;
                            return 0;
                        }
                        memcpy(hb->next_qs, cur_qs, (size_t)cur_qs_len);
                        hb->next_qs[cur_qs_len] = '\0';
                    } else {
                        hb->next_qs[0] = '\0';
                    }
                    found_di = 1;
                    break;
                }
            }
        }
        if (found_di)
            return 1;
    }

    /* 3. ErrorDocument 404 local .php internal redirect */
    if (!is_dir && !(io_errdoc_used && *io_errdoc_used) && plain_len > 0 &&
        cur_uri[plain_len - 1] != '/') {
        int pn = snprintf(hb->phys_path, sizeof(hb->phys_path), "%.*s%.*s", dr_clean, doc_root,
                          plain_len, cur_uri);
        if (pn > 0 && (size_t)pn < sizeof(hb->phys_path) &&
            !idx_regular_file_exists(session, hb->phys_path) &&
            !check_php_path_info_cached(session, doc_root, doc_root_len, cur_uri, cur_uri_len,
                                        &cached_php_pi)) {
            for (const htaccess_directive_t *d = directives; d; d = d->next) {
                if (d->type != DIR_ERROR_DOCUMENT || d->data.error_doc.error_code != 404 ||
                    !d->value)
                    continue;
                const char *val = d->value;
                int vlen = (int)strlen(val);
                if (val[0] == '/' && val[1] != '/' && val[1] != '\\' && !strstr(val, "..") &&
                    !memchr(val, '\r', (size_t)vlen) && !memchr(val, '\n', (size_t)vlen) &&
                    uri_has_php_extension(val, vlen) && !uri_has_dot_ht_segment(val, vlen)) {
                    const char *vq = strchr(val, '?');
                    size_t vplen = vq ? (size_t)(vq - val) : (size_t)vlen;
                    if (vplen == (size_t)plain_len && memcmp(val, cur_uri, vplen) == 0)
                        break;
                    if (io_errdoc_used)
                        *io_errdoc_used = 1;
                    return early_split_local_target(val, cur_qs, cur_qs_len, hb->next_uri,
                                                    sizeof(hb->next_uri), hb->next_qs,
                                                    sizeof(hb->next_qs), out_optout);
                }
                break;
            }
        }
    }

    return 0;
}

static int scan_descendant_htaccess_rec(char *path_buf, size_t dir_len, int depth,
                                        int *subdir_budget, int *entry_budget)
{
    if (depth > 4 || !subdir_budget || *subdir_budget <= 0 || !entry_budget || *entry_budget <= 0)
        return 1; /* Fail safe: veto early cache if directory tree exceeds scan bounds */

    path_buf[dir_len] = '\0';
    DIR *dp = opendir(path_buf);
    if (!dp)
        return (errno == ENOENT || errno == ENOTDIR) ? 0 : 1;

    int found = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (--(*entry_budget) <= 0) {
            found = 1;
            break;
        }
#ifdef DT_UNKNOWN
        if (de->d_type != DT_UNKNOWN && de->d_type != DT_DIR && de->d_type != DT_LNK)
            continue;
#endif
        size_t nlen = strlen(de->d_name);
        size_t need_sep = (dir_len > 0 && path_buf[dir_len - 1] != '/') ? 1 : 0;
        if (dir_len + need_sep + nlen + 11 >= PATH_MAX) {
            found = 1;
            break;
        }
        if (need_sep)
            path_buf[dir_len] = '/';
        memcpy(path_buf + dir_len + need_sep, de->d_name, nlen + 1);
        size_t child_len = dir_len + need_sep + nlen;

        struct stat st;
        if (lstat(path_buf, &st) != 0) {
            if (errno != ENOENT && errno != ENOTDIR) {
                found = 1;
                break;
            }
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            /* Do not follow symlinks outside doc_root; veto early cache conservatively */
            found = 1;
            break;
        }
        if (!S_ISDIR(st.st_mode))
            continue;
        if (--(*subdir_budget) <= 0) {
            found = 1;
            break;
        }

        memcpy(path_buf + child_len, "/.htaccess", 11);
        struct stat hst;
        if (lstat(path_buf, &hst) == 0 || (errno != ENOENT && errno != ENOTDIR)) {
            found = 1;
            break;
        }
        if (scan_descendant_htaccess_rec(path_buf, child_len, depth + 1, subdir_budget,
                                         entry_budget)) {
            found = 1;
            break;
        }
    }
    path_buf[dir_len] = '\0';
    closedir(dp);
    return found;
}

static int dir_has_descendant_htaccess(const char *dir_path)
{
    if (!dir_path || !dir_path[0])
        return 0;
    size_t dlen = strlen(dir_path);
    if (dlen + 12 >= PATH_MAX)
        return 1;
    char *buf = (char *)malloc(PATH_MAX);
    if (!buf)
        return 1;
    memcpy(buf, dir_path, dlen + 1);
    int subdir_budget = 64;
    int entry_budget = 4096;
    int res = scan_descendant_htaccess_rec(buf, dlen, 0, &subdir_budget, &entry_budget);
    free(buf);
    return res;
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

    char *orig_tdir = build_target_dir(doc_root, doc_root_len, uri, uri_len);
    if (!orig_tdir) {
        if (cache_bridge_apply_veto_env(session, 1) != 0) {
            lsi_session_set_status(session, 500);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }
        return LSI_OK; /* main pass re-runs the checks and denies */
    }

    int dw_err = 0;
    htaccess_directive_t *directives = htaccess_dirwalk_ex(session, doc_root, orig_tdir, &dw_err);
    if (dw_err != 0) {
        free(orig_tdir);
        htaccess_directives_free(directives);
        lsi_session_set_status(session, 500);
        lsi_session_end_resp(session);
        return LSI_DENY;
    }
    if (!directives) {
        if (uri_is_dir_on_disk(session, doc_root, doc_root_len, uri, uri_len, NULL) &&
            (mem_find_ci(uri, uri_len, "/wp-content/uploads") != NULL ||
             dir_has_descendant_htaccess(orig_tdir))) {
            if (cache_bridge_apply_veto_env(session, 1) != 0) {
                free(orig_tdir);
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
        }
        free(orig_tdir);
        return LSI_OK;
    }

    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 1);
    if (rctx)
        htaccess_req_ctx_reset_for_early_uri_map(rctx);

    exec_modsec_bridge(session, directives);

    /* Read-only pre-lookup cache & ESI veto preparation before mod_cache (-10)
     * WITHOUT mutating headers, URI, or query string before modsecurity-ls (10). */
    cache_bridge_state_t st;
    htaccess_collect_cache_state_active(session, directives, &st);
    int ambiguous_early = dirs_have_ambiguous_early_cache(directives);
    int rw_optout = ambiguous_early ? 1 : 0;
    int env_esi = 0;
    int env_optout = 0;
    int esi_bypass = cache_bridge_state_has_esi(&st);
    int lookup_off = cache_bridge_state_should_disable_lookup(&st);
    int vb_or_ai = verified_bot_is_active(directives);

    early_hop_scratch_t *hb = malloc(sizeof(*hb));
    if (!hb) {
        rw_optout = 1;
    } else if (early_uri_has_pct_dir_mismatch(doc_root, doc_root_len, uri, uri_len, orig_tdir,
                                              hb)) {
        rw_optout = 1;
    } else {
        int init_qs_len = 0;
        const char *init_qs = lsi_session_get_query_string(session, &init_qs_len);
        if (!init_qs || init_qs_len < 0)
            init_qs_len = 0;

        int sim_stop = 0;
        int rw_rc = 0;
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
        if (rewrite_native_simulate_early(session, directives, dirs_top_rewrite_base(directives),
                                          &sim)) {
            rw_optout = 1;
            sim_stop = 1;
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
                    uri_is_dir_on_disk(session, doc_root, doc_root_len, uri, uri_len, NULL) &&
                    (directives_depend_on_mutation(directives, NULL, 0, 0, 1, 0) ||
                     dirs_depend_on_index_file(directives, 0) ||
                     dir_has_descendant_htaccess(orig_tdir))) {
                    rw_optout = 1;
                    if (subtree_has_esi_directive(directives, 0))
                        esi_bypass = 1;
                }
            }
        }

        htaccess_directive_t *cur_dirs = directives;
        int cur_dirs_owned = 0;
        char *cur_tdir = orig_tdir;
        int cur_tdir_owned = 0;
        int prior_hop_mutated = 0;

        for (int hop = 0; hop < MAX_INTERNAL_URI_HOPS && has_next && !sim_stop; hop++) {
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

            char *dest_tdir = build_target_dir(doc_root, doc_root_len, hb->cur_uri, cur_ulen);
            if (!dest_tdir || early_uri_has_pct_dir_mismatch(doc_root, doc_root_len, hb->cur_uri,
                                                             cur_ulen, dest_tdir, hb)) {
                free(dest_tdir);
                rw_optout = 1;
                break;
            }

            if (strcmp(dest_tdir, cur_tdir) == 0) {
                free(dest_tdir);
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
                    session, doc_root, doc_root_len, cur_tdir, cur_dirs, hb->cur_uri, cur_ulen,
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
                    (directives_depend_on_mutation(cur_dirs, NULL, 0, 0, 1, 0) ||
                     dirs_depend_on_index_file(cur_dirs, 0) ||
                     dir_has_descendant_htaccess(cur_tdir))) {
                    rw_optout = 1;
                    if (subtree_has_esi_directive(cur_dirs, 0))
                        esi_bypass = 1;
                }
                break;
            }

            int dest_dw_err = 0;
            htaccess_directive_t *dest_dirs =
                htaccess_dirwalk_ex(session, doc_root, dest_tdir, &dest_dw_err);
            if (dest_dw_err != 0) {
                htaccess_directives_free(dest_dirs);
                free(dest_tdir);
                rw_optout = 1;
                break;
            }
            if (!dest_dirs) {
                if (uri_is_dir_on_disk(session, doc_root, doc_root_len, hb->cur_uri, cur_ulen,
                                       NULL) &&
                    (mem_find_ci(hb->cur_uri, cur_ulen, "/wp-content/uploads") != NULL ||
                     dir_has_descendant_htaccess(dest_tdir))) {
                    rw_optout = 1;
                }
                free(dest_tdir);
                break;
            }

            early_rearm_modsec_if_enabled(session, dest_dirs);

            cache_bridge_state_t dest_st;
            htaccess_collect_cache_state_active_uri(session, dest_dirs, hb->cur_uri, cur_ulen,
                                                    &dest_st);
            if (cache_bridge_state_has_esi(&dest_st))
                esi_bypass = 1;
            if (cache_bridge_state_should_disable_lookup(&dest_st))
                lookup_off = 1;
            if (verified_bot_is_active(dest_dirs))
                vb_or_ai = 1;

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
                        session, doc_root, doc_root_len, dest_tdir, dest_dirs, hb->cur_uri,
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
                    if (cur_dirs_owned) {
                        if (dirs_have_any_env_or_hdr_mutation(cur_dirs, 0))
                            prior_hop_mutated = 1;
                        htaccess_directives_free(cur_dirs);
                    }
                    cur_dirs = dest_dirs;
                    cur_dirs_owned = 1;
                    if (cur_tdir_owned)
                        free(cur_tdir);
                    cur_tdir = dest_tdir;
                    cur_tdir_owned = 1;
                    continue;
                }
            } else if (uri_is_dir_on_disk(session, doc_root, doc_root_len, hb->cur_uri, cur_ulen,
                                          NULL) &&
                       (directives_depend_on_mutation(dest_dirs, NULL, 0, 0, 1, 0) ||
                        dirs_depend_on_index_file(dest_dirs, 0) ||
                        dir_has_descendant_htaccess(dest_tdir))) {
                rw_optout = 1;
                if (subtree_has_esi_directive(dest_dirs, 0))
                    esi_bypass = 1;
            }

            htaccess_directives_free(dest_dirs);
            free(dest_tdir);
            break;
        }

        if (cur_dirs_owned)
            htaccess_directives_free(cur_dirs);
        if (cur_tdir_owned)
            free(cur_tdir);
    }

    free(hb);
    inspect_session_cache_env(session, &env_esi, &env_optout);
    if (env_esi)
        esi_bypass = 1;

    if (esi_bypass || lookup_off || rw_optout || env_optout || vb_or_ai || !rctx) {
        int veto_err = (cache_bridge_apply_veto_env(session, 1) != 0);
        if (rctx) {
            if (esi_bypass)
                rctx->esi_cache_veto = 1;
            if (rw_optout || env_optout)
                rctx->rewrite_cache_veto = 1;
        }
        if (veto_err) {
            free(orig_tdir);
            htaccess_directives_free(directives);
            lsi_session_set_status(session, 500);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }
    }

    free(orig_tdir);
    htaccess_directives_free(directives);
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
                                        char **target_dir_io, htaccess_directive_t **directives_io,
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
        htaccess_directives_free(*directives_io);
        *directives_io = NULL;
        return LSI_DENY;
    }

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
            free(dec);
            free(*target_dir_io);
            *target_dir_io = NULL;
            htaccess_directives_free(*directives_io);
            *directives_io = NULL;
            return LSI_DENY;
        }

        char *new_tdir = build_target_dir(doc_root, doc_root_len, new_uri, new_len);
        if (!new_tdir) {
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            free(dec);
            free(*target_dir_io);
            *target_dir_io = NULL;
            htaccess_directives_free(*directives_io);
            *directives_io = NULL;
            return LSI_DENY;
        }

        if (*target_dir_io && strcmp(new_tdir, *target_dir_io) == 0) {
            free(new_tdir);
            if (htaccess_env_snap_restore(session, rctx) != 0) {
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                htaccess_directives_free(*directives_io);
                *directives_io = NULL;
                return LSI_DENY;
            }
            if (*directives_io) {
                /* Re-evaluate SetEnvIf/BrowserMatch/<If>-env and URI-dependent Require expr,
                 * <Limit>, and <If> ACL/Auth on same-directory hops before accepting
                 * the rewritten target URI. */
                if (eval_scope_cond_env(session, rctx, *directives_io, new_uri, new_len, dec,
                                        new_di) != 0) {
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_directives_free(*directives_io);
                    *directives_io = NULL;
                    return LSI_DENY;
                }
                auth_cfg_t same_auth_cfg;
                auth_collect_config(*directives_io, NULL, &same_auth_cfg);
                int auth_failed = 0;
                if (eval_scope_acl_and_auth(session, *directives_io, client_ip, &same_auth_cfg,
                                            &auth_failed)) {
                    if (auth_failed && client_ip && ip_len > 0)
                        exec_brute_force(session, *directives_io, client_ip, BF_COUNT_ALWAYS);
                    lsi_session_end_resp(session);
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_directives_free(*directives_io);
                    *directives_io = NULL;
                    return LSI_DENY;
                }
                if (eval_files_acl_gates(session, new_uri, new_len, dec, new_di, client_ip, ip_len,
                                         *directives_io, &same_auth_cfg) != 0) {
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_directives_free(*directives_io);
                    *directives_io = NULL;
                    return LSI_DENY;
                }
                for (const htaccess_directive_t *d = *directives_io; d; d = d->next) {
                    if ((d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) && http_method &&
                        limit_should_exec(d, http_method)) {
                        int lim_auth = 0;
                        if (container_acl_denies(d->data.limit.children, session, client_ip,
                                                 &same_auth_cfg, &lim_auth)) {
                            if (lim_auth && client_ip && ip_len > 0)
                                exec_brute_force(session, *directives_io, client_ip,
                                                 BF_COUNT_ALWAYS);
                            lsi_session_end_resp(session);
                            free(dec);
                            free(*target_dir_io);
                            *target_dir_io = NULL;
                            htaccess_directives_free(*directives_io);
                            *directives_io = NULL;
                            return LSI_DENY;
                        }
                    }
                }
                {
                    const htaccess_directive_t *scan = *directives_io;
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
                            if (!has_acl && scan->data.if_block.req_latched == 0) {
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
                                free(dec);
                                free(*target_dir_io);
                                *target_dir_io = NULL;
                                htaccess_directives_free(*directives_io);
                                *directives_io = NULL;
                                return LSI_DENY;
                            }
                            if (chosen) {
                                int if_auth = 0;
                                if (container_acl_denies(chosen->data.if_block.children, session,
                                                         client_ip, &same_auth_cfg, &if_auth)) {
                                    if (if_auth && client_ip && ip_len > 0)
                                        exec_brute_force(session, *directives_io, client_ip,
                                                         BF_COUNT_ALWAYS);
                                    lsi_session_end_resp(session);
                                    free(dec);
                                    free(*target_dir_io);
                                    *target_dir_io = NULL;
                                    htaccess_directives_free(*directives_io);
                                    *directives_io = NULL;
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
                                                  new_uri, new_len, dec, new_di, *directives_io,
                                                  follow_state, 1) != 0) {
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_directives_free(*directives_io);
                    *directives_io = NULL;
                    return LSI_DENY;
                }
                /* Enforce BruteForceProtectPath & URI-conditional BotChallenge on same-dir hops */
                int same_bf_challenge = 0;
                int same_bf_drop = 0;
                if (client_ip && ip_len > 0) {
                    int bf_rc = exec_brute_force(session, *directives_io, client_ip, BF_COUNT_POST);
                    if (bf_rc == LSI_ERROR) {
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_directives_free(*directives_io);
                        *directives_io = NULL;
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
                                          scope_has_uri_bot_challenge(*directives_io))) {
                    bc_gate_input_t bc_in = {
                        BC_PHASE_EARLY, 0, same_bf_challenge, same_bf_drop, 0,
                    };
                    int bc_rc =
                        exec_bot_challenge_gate(session, *directives_io, *target_dir_io, &bc_in);
                    if (bc_rc == BC_OFF && same_bf_challenge) {
                        lsi_session_set_status(session, 403);
                        if (same_bf_drop)
                            lsi_session_add_resp_header(session, "Connection", 10, "close", 5);
                        lsi_session_end_resp(session);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_directives_free(*directives_io);
                        *directives_io = NULL;
                        return LSI_DENY;
                    }
                    if (bc_rc == BC_CHALLENGE || bc_rc == BC_REDIRECT || bc_rc == BC_DENY) {
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_directives_free(*directives_io);
                        *directives_io = NULL;
                        return LSI_DENY;
                    }
                    if (bc_rc == BC_ALTCHA_WAIT_BODY) {
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        return req_cache_store_or_deny(session, *directives_io);
                    }
                }
                {
                    const htaccess_directive_t *scan = *directives_io;
                    while (scan) {
                        if (scan->type == DIR_IF) {
                            int term = eval_if_chain(session, &scan, exec_if_child_request);
                            if (term < 0) {
                                lsi_session_set_status(session, 500);
                                lsi_session_end_resp(session);
                                free(dec);
                                free(*target_dir_io);
                                *target_dir_io = NULL;
                                htaccess_directives_free(*directives_io);
                                *directives_io = NULL;
                                return LSI_DENY;
                            }
                            if (term > 0) {
                                free(dec);
                                free(*target_dir_io);
                                *target_dir_io = NULL;
                                req_cache_store(session, *directives_io);
                                return LSI_OK;
                            }
                        } else {
                            scan = scan->next;
                        }
                    }
                }
                int same_idx_state = rctx ? rctx->indexes_state : 0;
                int same_route_rc = exec_hop_post_rewrite_routes(
                    session, doc_root, doc_root_len, *target_dir_io, *directives_io, new_uri,
                    new_len, same_idx_state, 0, pre_di_uri, &fb_used, &ed_used);
                if (same_route_rc < 0) {
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_directives_free(*directives_io);
                    *directives_io = NULL;
                    return LSI_DENY;
                }
                if (same_route_rc > 0) {
                    if (hop + 1 >= MAX_INTERNAL_URI_HOPS) {
                        lsi_session_set_status(session, 500);
                        lsi_session_end_resp(session);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_directives_free(*directives_io);
                        *directives_io = NULL;
                        return LSI_DENY;
                    }
                    continue;
                }
            }
            break;
        }

        int dw_err = 0;
        htaccess_directive_t *new_dirs = htaccess_dirwalk_ex(session, doc_root, new_tdir, &dw_err);
        if (dw_err != 0) {
            htaccess_directives_free(new_dirs);
            htaccess_directives_free(*directives_io);
            *directives_io = NULL;
            req_cache_clear(session);
            free(new_tdir);
            free(*target_dir_io);
            *target_dir_io = NULL;
            free(dec);
            lsi_session_set_status(session, 500);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }

        htaccess_directive_t *prev_dirs = *directives_io;
        char *prev_tdir = *target_dir_io;
        *directives_io = new_dirs;
        *target_dir_io = new_tdir;

        if (htaccess_env_snap_restore(session, rctx) != 0) {
            htaccess_directives_free(prev_dirs);
            free(prev_tdir);
            htaccess_directives_free(*directives_io);
            *directives_io = NULL;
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
            htaccess_directives_free(prev_dirs);
            free(prev_tdir);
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
        if (verified_bot_is_active(new_dirs)) {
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
                htaccess_directives_free(prev_dirs);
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
                htaccess_directives_free(*directives_io);
                *directives_io = NULL;
                return LSI_DENY;
            }
            rctx->vb_envs_exported = 1;
        } else if (rctx && (rctx->vb_eval.active || rctx->vb_envs_exported)) {
            clear_verified_bot_session_envs(session, rctx);
        }

        /* (2) AIPolicy Stage 1 (classify & export AI_BOT_* / AI_POLICY_ACTION) MUST run
         * BEFORE eval_scope_cond_env so <If> chains containing SetEnv/SetEnvIf latch
         * against the target directory's classification rather than empty/stale vars. */
        int dest_ai_active = ai_policy_has_any_directive(new_dirs);
        if (dest_ai_active) {
            if (!rctx || exec_ai_policy_classify_ex(session, new_dirs, &rctx->vb_eval,
                                                    &rctx->ai_eval) != 0) {
                htaccess_directives_free(prev_dirs);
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
                htaccess_directives_free(*directives_io);
                *directives_io = NULL;
                return LSI_DENY;
            }
            rctx->ai_envs_exported = 1;
        } else if (rctx && (rctx->ai_eval.active || rctx->ai_envs_exported)) {
            clear_ai_policy_session_envs(session, rctx);
        }

        /* (3) SetEnvIf / BrowserMatch / <If>-env in target directory BEFORE ACLs */
        if (eval_scope_cond_env(session, rctx, new_dirs, new_uri, new_len, dec, new_di) != 0) {
            htaccess_directives_free(prev_dirs);
            free(prev_tdir);
            lsi_session_set_status(session, 500);
            lsi_session_end_resp(session);
            free(dec);
            free(*target_dir_io);
            *target_dir_io = NULL;
            htaccess_directives_free(*directives_io);
            *directives_io = NULL;
            return LSI_DENY;
        }

        /* (4) Destination ACLs, Auth, <Files>/<FilesMatch>, <Limit>, <If> ACL, and
         * disabled-PHP execution gate MUST run BEFORE RateLimit / BruteForce /
         * AIPolicy Stage 2 / Challenge Gate (matching on_uri_map ordering). */
        auth_cfg_t top_auth_cfg;
        auth_collect_config(new_dirs, NULL, &top_auth_cfg);
        {
            int auth_failed = 0;
            if (eval_scope_acl_and_auth(session, new_dirs, client_ip, &top_auth_cfg,
                                        &auth_failed)) {
                htaccess_directives_free(prev_dirs);
                free(prev_tdir);
                if (auth_failed && client_ip && ip_len > 0)
                    exec_brute_force(session, new_dirs, client_ip, BF_COUNT_ALWAYS);
                lsi_session_end_resp(session);
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                htaccess_directives_free(*directives_io);
                *directives_io = NULL;
                return LSI_DENY;
            }
        }

        if (eval_files_acl_gates(session, new_uri, new_len, dec, new_di, client_ip, ip_len,
                                 new_dirs, &top_auth_cfg) != 0) {
            htaccess_directives_free(prev_dirs);
            free(prev_tdir);
            free(dec);
            free(*target_dir_io);
            *target_dir_io = NULL;
            htaccess_directives_free(*directives_io);
            *directives_io = NULL;
            return LSI_DENY;
        }

        for (const htaccess_directive_t *d = new_dirs; d; d = d->next) {
            if ((d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) && http_method &&
                limit_should_exec(d, http_method)) {
                int auth_failed = 0;
                if (container_acl_denies(d->data.limit.children, session, client_ip, &top_auth_cfg,
                                         &auth_failed)) {
                    htaccess_directives_free(prev_dirs);
                    free(prev_tdir);
                    if (auth_failed && client_ip && ip_len > 0)
                        exec_brute_force(session, new_dirs, client_ip, BF_COUNT_ALWAYS);
                    lsi_session_end_resp(session);
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_directives_free(*directives_io);
                    *directives_io = NULL;
                    return LSI_DENY;
                }
            }
        }

        {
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
                    if (!has_acl && scan->data.if_block.req_latched == 0) {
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
                        htaccess_directives_free(prev_dirs);
                        free(prev_tdir);
                        lsi_session_set_status(session, 500);
                        lsi_session_end_resp(session);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_directives_free(*directives_io);
                        *directives_io = NULL;
                        return LSI_DENY;
                    }
                    if (chosen) {
                        int auth_failed = 0;
                        if (container_acl_denies(chosen->data.if_block.children, session, client_ip,
                                                 &top_auth_cfg, &auth_failed)) {
                            htaccess_directives_free(prev_dirs);
                            free(prev_tdir);
                            if (auth_failed && client_ip && ip_len > 0)
                                exec_brute_force(session, new_dirs, client_ip, BF_COUNT_ALWAYS);
                            lsi_session_end_resp(session);
                            free(dec);
                            free(*target_dir_io);
                            *target_dir_io = NULL;
                            htaccess_directives_free(*directives_io);
                            *directives_io = NULL;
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
            htaccess_directives_free(prev_dirs);
            free(prev_tdir);
            free(dec);
            free(*target_dir_io);
            *target_dir_io = NULL;
            htaccess_directives_free(*directives_io);
            *directives_io = NULL;
            return LSI_DENY;
        }

        /* (5) RateLimit -> BruteForce -> AIPolicy Stage 2 -> Challenge Gate */
        int dest_rl_challenge = 0;
        for (const htaccess_directive_t *d = new_dirs; d; d = d->next) {
            if (d->type == DIR_RATE_LIMIT && !ratelimit_present_in_prev(prev_dirs, d)) {
                int rl_rc = exec_ratelimit_scoped(session, d, new_dirs);
                if (rl_rc == RL_THROTTLED || rl_rc == RL_BANNED) {
                    htaccess_directives_free(prev_dirs);
                    free(prev_tdir);
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_directives_free(*directives_io);
                    *directives_io = NULL;
                    return LSI_DENY;
                }
                if (rl_rc == RL_CHALLENGE_REQUIRED) {
                    dest_rl_challenge = 1;
                    continue;
                }
                if (rl_rc != LSI_OK) {
                    htaccess_directives_free(prev_dirs);
                    free(prev_tdir);
                    lsi_session_set_status(session, 403);
                    lsi_session_end_resp(session);
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_directives_free(*directives_io);
                    *directives_io = NULL;
                    return LSI_DENY;
                }
            }
        }
        htaccess_directives_free(prev_dirs);
        free(prev_tdir);

        int dest_bf_challenge = 0;
        int dest_bf_drop = 0;
        if (client_ip && ip_len > 0) {
            int bf_rc = exec_brute_force(session, new_dirs, client_ip, BF_COUNT_POST);
            if (bf_rc == LSI_ERROR) {
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                htaccess_directives_free(*directives_io);
                *directives_io = NULL;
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
                lsi_session_end_resp(session);
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                htaccess_directives_free(*directives_io);
                *directives_io = NULL;
                return LSI_DENY;
            }
            if (ai_rc == AI_POLICY_RC_CHALLENGE)
                dest_ai_challenge = 1;
        }

        if (dest_new_bc || dest_rl_challenge || dest_bf_challenge || dest_ai_challenge ||
            (!(rctx && rctx->challenge_early_passed) && scope_has_uri_bot_challenge(new_dirs))) {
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
                    lsi_session_end_resp(session);
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_directives_free(*directives_io);
                    *directives_io = NULL;
                    return LSI_DENY;
                }
                if (dest_rl_challenge) {
                    lsi_session_set_status(session, 429);
                    lsi_session_end_resp(session);
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_directives_free(*directives_io);
                    *directives_io = NULL;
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
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                htaccess_directives_free(*directives_io);
                *directives_io = NULL;
                return LSI_DENY;
            }
            if (bc_rc == BC_ALTCHA_WAIT_BODY) {
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                return req_cache_store_or_deny(session, *directives_io);
            }
        }

        /* (6) Request-phase SetEnv, PHP, RequestHeader, Options in target directory */
        follow_state = 0;
        int idx_state = 0;
        for (const htaccess_directive_t *d = new_dirs; d; d = d->next) {
            if (d->type == DIR_SETENV) {
                if (exec_setenv(session, d) != LSI_OK) {
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_directives_free(*directives_io);
                    *directives_io = NULL;
                    return LSI_DENY;
                }
            } else if (d->type == DIR_PHP_VALUE) {
                if (exec_php_value(session, d) != LSI_OK) {
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_directives_free(*directives_io);
                    *directives_io = NULL;
                    return LSI_DENY;
                }
            } else if (d->type == DIR_PHP_FLAG) {
                if (exec_php_flag(session, d) != LSI_OK) {
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_directives_free(*directives_io);
                    *directives_io = NULL;
                    return LSI_DENY;
                }
            } else if (d->type == DIR_PHP_ADMIN_VALUE)
                exec_php_admin_value(session, d);
            else if (d->type == DIR_PHP_ADMIN_FLAG)
                exec_php_admin_flag(session, d);
            else if (d->type == DIR_REQUEST_HEADER_SET || d->type == DIR_REQUEST_HEADER_UNSET)
                exec_request_header(session, d);
            else if (d->type == DIR_OPTIONS) {
                exec_options(session, d);
                if (d->data.options.indexes != 0)
                    idx_state = d->data.options.indexes;
                if (d->data.options.follow_symlinks != 0)
                    follow_state = d->data.options.follow_symlinks;
            }
        }
        if (rctx)
            rctx->indexes_state = idx_state;

        if (follow_state < 0 &&
            (request_path_uses_symlink(doc_root, doc_root_len, new_uri, new_len) ||
             request_path_uses_symlink(doc_root, doc_root_len, dec, new_di))) {
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            free(dec);
            free(*target_dir_io);
            *target_dir_io = NULL;
            htaccess_directives_free(*directives_io);
            *directives_io = NULL;
            return LSI_DENY;
        }

        /* <If> non-ACL request-phase in target directory */
        {
            const htaccess_directive_t *scan = new_dirs;
            while (scan) {
                if (scan->type == DIR_IF) {
                    int term = eval_if_chain(session, &scan, exec_if_child_request);
                    if (term < 0) {
                        lsi_session_set_status(session, 500);
                        lsi_session_end_resp(session);
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        htaccess_directives_free(*directives_io);
                        *directives_io = NULL;
                        return LSI_DENY;
                    }
                    if (term > 0) {
                        free(dec);
                        free(*target_dir_io);
                        *target_dir_io = NULL;
                        req_cache_store(session, *directives_io);
                        return LSI_OK;
                    }
                } else {
                    scan = scan->next;
                }
            }
        }
        if (rctx)
            idx_state = rctx->indexes_state;

        /* Chained rewrite when the internal hop entered a new .htaccess rewrite scope
         * (e.g., /.htaccess -> /pub/static/.htaccess even for nested virtual paths
         * like /pub/static/version123/frontend/.../styles.css, or InheritDownBefore). */
        if (dest_new_rw_scope) {
            int sub_rw = exec_rewrite_rules(session, new_dirs);
            if (sub_rw >= 400 && sub_rw <= 599) {
                lsi_session_set_status(session, sub_rw);
                lsi_session_end_resp(session);
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                htaccess_directives_free(*directives_io);
                *directives_io = NULL;
                return LSI_DENY;
            }
            if (sub_rw >= 300 && sub_rw <= 399) {
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                req_cache_store(session, *directives_io);
                return LSI_OK;
            }
            /* Enforce LATE Challenge Gate if chained rewrite set [E=verifycaptcha(:deny)] */
            {
                bc_gate_input_t late_in = {BC_PHASE_LATE, 0, 0, 0, 0};
                int late_rc = exec_bot_challenge_gate(session, new_dirs, *target_dir_io, &late_in);
                if (late_rc == BC_CHALLENGE || late_rc == BC_REDIRECT || late_rc == BC_DENY) {
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_directives_free(*directives_io);
                    *directives_io = NULL;
                    return LSI_DENY;
                }
            }
            if (sub_rw == 1) {
                if (hop + 1 >= MAX_INTERNAL_URI_HOPS) {
                    lsi_log(session, LSI_LOG_WARN,
                            "mod_htaccess: exceeded maximum internal rewrite hops (%d) — failing "
                            "closed (500)",
                            MAX_INTERNAL_URI_HOPS);
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    free(dec);
                    free(*target_dir_io);
                    *target_dir_io = NULL;
                    htaccess_directives_free(*directives_io);
                    *directives_io = NULL;
                    return LSI_DENY;
                }
                continue;
            }
        }

        int cross_route_rc = exec_hop_post_rewrite_routes(
            session, doc_root, doc_root_len, *target_dir_io, new_dirs, new_uri, new_len, idx_state,
            1, pre_di_uri, &fb_used, &ed_used);
        if (cross_route_rc < 0) {
            free(dec);
            free(*target_dir_io);
            *target_dir_io = NULL;
            htaccess_directives_free(*directives_io);
            *directives_io = NULL;
            return LSI_DENY;
        }
        if (cross_route_rc > 0) {
            if (hop + 1 >= MAX_INTERNAL_URI_HOPS) {
                lsi_log(session, LSI_LOG_WARN,
                        "mod_htaccess: exceeded maximum internal rewrite hops (%d) — failing "
                        "closed (500)",
                        MAX_INTERNAL_URI_HOPS);
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                free(dec);
                free(*target_dir_io);
                *target_dir_io = NULL;
                htaccess_directives_free(*directives_io);
                *directives_io = NULL;
                return LSI_DENY;
            }
            continue;
        }

        break;
    }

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
    return req_cache_store_or_deny(session, *directives_io);
}

/* Returns 1 when OLS HSPS_FILE_MAP diverted an unresolved directory request to
 * its built-in PHP autoindex script (e.g. stock OLS 1.7/1.8 `/_autoindex/default.php`
 * setting LS_AI_PATH or rewriting into `/_autoindex/...`). */
static int uri_is_ols_autoindex(lsi_session_t *session, const char *uri, int uri_len,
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

static int uri_maps_to_docroot_regular_file(lsi_session_t *session, const char *doc_root,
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
    /* Reset this session's LSI_DATA_HTTP context (isolated from all other
     * concurrent HTTP sessions running on the same OLS event-loop thread). */
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 1);
    if (rctx) {
        /* If the prior URI_MAP pass ended on a directory with Options -Indexes
         * and OLS 1.7/1.8 internally redirected straight back to URI_MAP for
         * `/_autoindex/default.php` (or set LS_AI_PATH), deny before resetting. */
        if (rctx->uri_map_ended_on_dir && rctx->indexes_state < 0) {
            int pre_uri_len = 0;
            const char *pre_uri = lsi_session_get_uri(session, &pre_uri_len);
            if (uri_is_ols_autoindex(session, pre_uri, pre_uri_len, NULL, 0)) {
                lsi_log(session, LSI_LOG_DEBUG,
                        "mod_htaccess: autoindex redirect denied by Options -Indexes");
                htaccess_req_ctx_reset_for_uri_map(rctx);
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
        }
        htaccess_req_ctx_reset_for_uri_map(rctx);
        if (rctx->setenvif_snaps && htaccess_env_snap_restore(session, rctx) != 0) {
            lsi_session_set_status(session, 500);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }
    }

    int doc_root_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &doc_root_len);
    if (!doc_root || doc_root_len <= 0) {
        lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: no document root, skipping");
        return LSI_OK;
    }

    int uri_len = 0;
    const char *uri = lsi_session_get_uri(session, &uri_len);
    if (!uri || uri_len <= 0) {
        lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: no request URI, skipping");
        return LSI_OK;
    }

    if (!rctx) {
        lsi_log(session, LSI_LOG_ERROR,
                "mod_htaccess: failed to allocate request context, failing closed (500)");
        lsi_session_set_status(session, 500);
        lsi_session_end_resp(session);
        return LSI_DENY;
    }

    /* Decode original/current URI once for .ht*, traversal, and uploads checks. */
    char decoded[4096];
    int di = 0;
    {
        char *org_uri = NULL;
        int org_len = 0;
        if (g_api && g_api->get_req_org_uri) {
            org_uri = (char *)malloc(4096);
            if (org_uri) {
                org_len = g_api->get_req_org_uri(session, org_uri, 4095);
                if (org_len > 0)
                    org_uri[org_len] = '\0';
            }
        }
        const char *check_uri = (org_uri && org_len > 0) ? org_uri : uri;
        int check_len = (org_uri && org_len > 0) ? org_len : uri_len;

        for (int i = 0; i < check_len && di < (int)sizeof(decoded) - 1; i++) {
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
        free(org_uri);

        /* Block access to any .ht* segment (catches /.htaccess/, /.htaccess/foo,
         * /%2ehtaccess, /dir/.htpasswd/bar). */
        if (uri_has_dot_ht_segment(uri, uri_len) || uri_has_dot_ht_segment(decoded, di)) {
            lsi_log(session, LSI_LOG_INFO,
                    "mod_htaccess: blocked access to %.*s (protected .ht* file)", uri_len, uri);
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }

        /* Block path traversal patterns: /../, /..\, leading ../, trailing /.. */
        for (int i = 0; i < di - 1; i++) {
            if (decoded[i] == '.' && decoded[i + 1] == '.') {
                int before_ok = (i == 0 || decoded[i - 1] == '/');
                int after_ok = (i + 2 >= di || decoded[i + 2] == '/' || decoded[i + 2] == '?' ||
                                decoded[i + 2] == '\0');
                if (before_ok && after_ok) {
                    lsi_log(session, LSI_LOG_INFO, "mod_htaccess: blocked path traversal: %.*s",
                            check_len, check_uri);
                    lsi_session_set_status(session, 403);
                    lsi_session_end_resp(session);
                    return LSI_DENY;
                }
            }
        }
    }

    /* Block PHP execution in WordPress uploads directory (case-insensitive,
     * covering raw & percent-decoded URI and all PHP extensions). */
    {
        const char *u1 = mem_find_ci(uri, uri_len, "/wp-content/uploads/");
        const char *u2 = mem_find_ci(decoded, di, "/wp-content/uploads/");
        if ((u1 && uri_has_php_extension(u1 + 20, (int)((uri + uri_len) - (u1 + 20)))) ||
            (u2 && uri_has_php_extension(u2 + 20, (int)((decoded + di) - (u2 + 20))))) {
            lsi_log(session, LSI_LOG_INFO, "mod_htaccess: blocked PHP in uploads: %.*s", uri_len,
                    uri);
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }
    }

    /* Build canonical target directory path (fail-closed on escape/overflow). */
    char *target_dir = build_target_dir(doc_root, doc_root_len, uri, uri_len);
    if (!target_dir) {
        lsi_log(session, LSI_LOG_WARN,
                "mod_htaccess: target dir build failed (path escape or alloc), denying");
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        return LSI_DENY;
    }

    /* Collect merged directives via DirWalker (fail-closed on fatal read/security error). */
    int dw_err = 0;
    htaccess_directive_t *directives = htaccess_dirwalk_ex(session, doc_root, target_dir, &dw_err);
    if (dw_err != 0) {
        lsi_log(session, LSI_LOG_ERROR, "mod_htaccess: dirwalk failed closed (err=%d) for %s",
                dw_err, target_dir);
        htaccess_directives_free(directives);
        req_cache_clear(session);
        free(target_dir);
        lsi_session_set_status(session, 500);
        lsi_session_end_resp(session);
        return LSI_DENY;
    }

    if (!directives) {
        int empty_is_dir = uri_is_dir_on_disk(session, doc_root, doc_root_len, uri, uri_len, NULL);
        lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: no directives found for request");
        if (rctx && rctx->vb_envs_exported)
            clear_verified_bot_session_envs(session, rctx);
        if (rctx && rctx->ai_envs_exported)
            clear_ai_policy_session_envs(session, rctx);
        req_cache_clear(session);
        if (empty_is_dir &&
            dir_resolves_to_disabled_php_index(session, target_dir, uri, uri_len, NULL)) {
            lsi_log(session, LSI_LOG_INFO,
                    "mod_htaccess: blocked PHP directory index in uploads: %.*s", uri_len, uri);
            free(target_dir);
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }
        if (rctx) {
            rctx->indexes_state = 0;
            rctx->uri_map_ended_on_dir = empty_is_dir ? 1 : 0;
            if (empty_is_dir) {
                htaccess_req_ctx_set_uri_map_tdir(rctx, target_dir);
                target_dir = NULL;
            } else {
                htaccess_req_ctx_set_uri_map_tdir(rctx, NULL);
            }
        }
        free(target_dir);
        return LSI_OK;
    }

    LHT_METRICS_INC(htaccess_evals_total);
    const htaccess_directive_t *dir;

    /* (00) VerifiedBot Stage (v2.12.0): cryptographic RFC 9421 + official CIDR
     * crawler verification and deterministic BOT_SCORE (0..100) BEFORE any
     * AIPolicy / SetEnvIf / SetEnv / RequestHeader / RewriteRule / <If>.
     * Populates immutable rctx->vb_eval and exports write-protected env vars. */
    if (verified_bot_is_active(directives)) {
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
            free(target_dir);
            htaccess_directives_free(directives);
            return LSI_DENY;
        }
        rctx->vb_envs_exported = 1;
    } else if (rctx && (rctx->vb_eval.active || rctx->vb_envs_exported)) {
        clear_verified_bot_session_envs(session, rctx);
    }

    /* (0a) AIPolicy Stage 1 (v2.11.0 / v2.12.0 AIPolicyVerify): classification,
     * spoof/require-verified policy override, and env var export
     * (AI_BOT_CATEGORY, AI_BOT_NAME, AI_POLICY_ACTION) BEFORE SetEnvIf & <If>
     * so <If> blocks containing SetEnv/SetEnvIf latch against fresh AI vars. */
    if (ai_policy_has_any_directive(directives)) {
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
            free(target_dir);
            htaccess_directives_free(directives);
            return LSI_DENY;
        }
        rctx->ai_envs_exported = 1;
    } else if (rctx && (rctx->ai_eval.active || rctx->ai_envs_exported)) {
        clear_ai_policy_session_envs(session, rctx);
    }

    /* (0b) Conditional environment variables (SetEnvIf/BrowserMatch & <If>/<Files>
     * conditional env — Apache mod_setenvif + ap_if_walk phases) MUST execute
     * BEFORE Require/ACL/<If> so "Require env VAR" and <If "%{ENV:VAR}"> work
     * within the same .htaccess. Unconditional SetEnv runs after Redirect. */
    if (eval_scope_cond_env(session, rctx, directives, uri, uri_len, decoded, di) != 0) {
        lsi_session_set_status(session, 500);
        lsi_session_end_resp(session);
        free(target_dir);
        htaccess_directives_free(directives);
        return LSI_DENY;
    }

    /* Extract client IP once */
    int ip_len = 0;
    const char *raw_client_ip = lsi_session_get_client_ip(session, &ip_len);
    char client_ip_buf[64] = {0};
    const char *client_ip = NULL;
    if (raw_client_ip && ip_len > 0) {
        size_t copy_len =
            (size_t)ip_len < sizeof(client_ip_buf) - 1 ? (size_t)ip_len : sizeof(client_ip_buf) - 1;
        memcpy(client_ip_buf, raw_client_ip, copy_len);
        client_ip_buf[copy_len] = '\0';
        client_ip = client_ip_buf;
    }

    /* Collect top-level Auth config so containers (<Files>, <FilesMatch>,
     * <Limit>, <LimitExcept>, <If>) inherit AuthType/AuthName/AuthUserFile. */
    auth_cfg_t top_auth_cfg;
    auth_collect_config(directives, NULL, &top_auth_cfg);

    /* (a) Top-level Access Control + Authentication + Satisfy (unified 3-state) */
    {
        int auth_failed = 0;
        if (eval_scope_acl_and_auth(session, directives, client_ip, &top_auth_cfg, &auth_failed)) {
            if (auth_failed && client_ip && ip_len > 0)
                exec_brute_force(session, directives, client_ip, BF_COUNT_ALWAYS);
            lsi_session_end_resp(session);
            free(target_dir);
            htaccess_directives_free(directives);
            return LSI_DENY;
        }
    }

    /* (a3) <Files> and <FilesMatch> block access control (glob + PATH_INFO +
     * decoded URI anti-bypass + inherited Auth) */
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
                    free(target_dir);
                    htaccess_directives_free(directives);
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
                /* Fail closed when a security-relevant <FilesMatch> regex errors or hits limit */
                lsi_log(
                    session, LSI_LOG_WARN,
                    "mod_htaccess: <FilesMatch %s> regex error/limit hit — failing closed (403)",
                    fdir->data.files_match.pattern);
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                free(target_dir);
                htaccess_directives_free(directives);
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
                    free(target_dir);
                    htaccess_directives_free(directives);
                    return LSI_DENY;
                }
            }
        }
    }

    /* (a4) Limit/LimitExcept method restriction (GET covers HEAD, inherits top_auth_cfg) */
    int method_len = 0;
    const char *http_method = lsi_session_get_method(session, &method_len);
    for (dir = directives; dir != NULL; dir = dir->next) {
        if (dir->type == DIR_LIMIT || dir->type == DIR_LIMIT_EXCEPT) {
            if (http_method && limit_should_exec(dir, http_method)) {
                int auth_failed = 0;
                if (container_acl_denies(dir->data.limit.children, session, client_ip,
                                         &top_auth_cfg, &auth_failed)) {
                    if (auth_failed && client_ip && ip_len > 0)
                        exec_brute_force(session, directives, client_ip, BF_COUNT_ALWAYS);
                    lsi_session_end_resp(session);
                    free(target_dir);
                    htaccess_directives_free(directives);
                    return LSI_DENY;
                }
            }
        }
    }

    /* (a4b) <If>/<ElseIf>/<Else> conditional ACL/Auth MUST run BEFORE
     * Redirect/RewriteRule/FallbackResource so front-controller rewrites
     * (e.g. WordPress RewriteRule . /index.php [L]) cannot bypass <If> ACL. */
    {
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
                if (!has_acl && scan->data.if_block.req_latched == 0) {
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
                    free(target_dir);
                    htaccess_directives_free(directives);
                    return LSI_DENY;
                }
                if (chosen) {
                    int auth_failed = 0;
                    if (container_acl_denies(chosen->data.if_block.children, session, client_ip,
                                             &top_auth_cfg, &auth_failed)) {
                        if (auth_failed && client_ip && ip_len > 0)
                            exec_brute_force(session, directives, client_ip, BF_COUNT_ALWAYS);
                        lsi_session_end_resp(session);
                        free(target_dir);
                        htaccess_directives_free(directives);
                        return LSI_DENY;
                    }
                }
                scan = after;
            } else {
                scan = scan->next;
            }
        }
    }

    /* (a5) Enforce SetHandler none / RemoveHandler .php / php_flag engine off
     * blocking PHP script execution (e.g. in upload directories). */
    if ((uri_has_php_extension(uri, uri_len) || uri_has_php_extension(decoded, di)) &&
        (scope_disables_php(directives, uri, uri_len) ||
         scope_disables_php(directives, decoded, di))) {
        lsi_log(
            session, LSI_LOG_INFO,
            "mod_htaccess: PHP execution disabled by SetHandler/RemoveHandler/php_flag for %.*s",
            uri_len, uri);
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        free(target_dir);
        htaccess_directives_free(directives);
        return LSI_DENY;
    }

    /* (a-0) Rate limiting — check before any expensive processing */
    int rl_challenge_required = 0;
    for (dir = directives; dir != NULL; dir = dir->next) {
        if (dir->type == DIR_RATE_LIMIT) {
            int rl_rc = exec_ratelimit_scoped(session, dir, directives);
            if (rl_rc == RL_THROTTLED || rl_rc == RL_BANNED) {
                free(target_dir);
                htaccess_directives_free(directives);
                return LSI_DENY;
            }
            if (rl_rc == RL_CHALLENGE_REQUIRED) {
                rl_challenge_required = 1;
                continue;
            }
            if (rl_rc != LSI_OK) {
                lsi_log(session, LSI_LOG_WARN, "mod_htaccess: RateLimit exceeded for this client");
                free(target_dir);
                htaccess_directives_free(directives);
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
        }
    }

    /* (a-1) Brute force protection (POST login counting + active block check).
     * Runs BEFORE Challenge Gate so BruteForceAction challenge|challenge-drop
     * can escalate cleanly into the five-dimension Challenge Gate. */
    int bf_challenge_required = 0;
    int bf_challenge_drop = 0;
    if (client_ip && ip_len > 0) {
        int rc = exec_brute_force(session, directives, client_ip, 1);
        if (rc == LSI_ERROR) {
            lsi_log(session, LSI_LOG_DEBUG,
                    "mod_htaccess: request blocked by brute force protection");
            free(target_dir);
            htaccess_directives_free(directives);
            return LSI_DENY;
        }
        if (rc == BF_CHALLENGE_REQUIRED) {
            bf_challenge_required = 1;
        } else if (rc == BF_CHALLENGE_DROP_REQUIRED) {
            bf_challenge_required = 1;
            bf_challenge_drop = 1;
        }
    }

    /* (a-1b) AIPolicy Stage 2 (v2.11.0): enforce allow / deny (403) / payment (402) / challenge */
    int ai_challenge_required = 0;
    if (rctx && rctx->ai_eval.active) {
        int ai_rc = exec_ai_policy_enforce(session, &rctx->ai_eval);
        if (ai_rc == AI_POLICY_RC_DENY) {
            rctx->ai_self_responded = 1;
            rctx->ai_headers_applied = 1;
            lsi_session_end_resp(session);
            free(target_dir);
            htaccess_directives_free(directives);
            return LSI_DENY;
        }
        if (ai_rc == AI_POLICY_RC_CHALLENGE) {
            ai_challenge_required = 1;
        }
    }

    /* (a-2) Challenge Gate (EARLY) — five-dimension orthogonal trigger engine */
    {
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
            /* Fail closed if RateLimit, BruteForce, or AIPolicy escalated to challenge
             * when BotChallenge did not execute. */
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
                free(target_dir);
                htaccess_directives_free(directives);
                return LSI_DENY;
            }
            if (rl_challenge_required) {
                lsi_session_set_status(session, 429);
                lsi_session_end_resp(session);
                free(target_dir);
                htaccess_directives_free(directives);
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
            free(target_dir);
            htaccess_directives_free(directives);
            return LSI_DENY;
        }
        if (bc_rc == BC_ALTCHA_WAIT_BODY) {
            free(target_dir);
            return req_cache_store_or_deny(session, directives);
        }
    }

    /* (b) Redirects — execute before SetEnv/PHP/RewriteRule (Apache order) */
    for (dir = directives; dir != NULL; dir = dir->next) {
        int redir_rc = 0;
        if (dir->type == DIR_REDIRECT) {
            redir_rc = exec_redirect(session, dir);
            if (redir_rc > 0) {
                log_directive_ok(session, dir, "Redirect");
                free(target_dir);
                req_cache_store(session, directives);
                return LSI_OK;
            } else if (redir_rc < 0) {
                log_directive_fail(session, dir, "Redirect", "execution error");
            }
        } else if (dir->type == DIR_REDIRECT_MATCH) {
            redir_rc = exec_redirect_match(session, dir);
            if (redir_rc > 0) {
                log_directive_ok(session, dir, "RedirectMatch");
                free(target_dir);
                req_cache_store(session, directives);
                return LSI_OK;
            } else if (redir_rc < 0) {
                log_directive_fail(session, dir, "RedirectMatch", "execution error");
            }
        }
    }

    /* (b2) Non-terminal request directives (SetEnv, PHP config, RequestHeader, Options)
     * run AFTER Redirect short-circuit and BEFORE RewriteRule/FallbackResource so
     * internally rewritten requests still receive SetEnv, php_value, RequestHeader,
     * and Options -FollowSymLinks. */
    for (dir = directives; dir != NULL; dir = dir->next) {
        if (dir->type == DIR_SETENV) {
            int env_rc = exec_setenv(session, dir);
            if (env_rc == LSI_OK) {
                log_directive_ok(session, dir, directive_type_str(dir->type));
            } else {
                log_directive_fail(session, dir, directive_type_str(dir->type), "env var error");
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                free(target_dir);
                htaccess_directives_free(directives);
                return LSI_DENY;
            }
        }
    }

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
            free(target_dir);
            htaccess_directives_free(directives);
            return LSI_DENY;
        }
    }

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

    int indexes_state = 0;
    int follow_symlinks_state = 0;
    for (dir = directives; dir != NULL; dir = dir->next) {
        if (dir->type == DIR_OPTIONS) {
            exec_options(session, dir);
            if (dir->data.options.indexes != 0)
                indexes_state = dir->data.options.indexes;
            if (dir->data.options.follow_symlinks != 0)
                follow_symlinks_state = dir->data.options.follow_symlinks;
        }
    }
    if (rctx)
        rctx->indexes_state = indexes_state;

    /* Runtime enforcement of Options -FollowSymLinks on symlinked paths (raw + decoded) */
    if (follow_symlinks_state < 0 &&
        (request_path_uses_symlink(doc_root, doc_root_len, uri, uri_len) ||
         request_path_uses_symlink(doc_root, doc_root_len, decoded, di))) {
        lsi_log(session, LSI_LOG_INFO,
                "mod_htaccess: symlink denied by Options -FollowSymLinks: %.*s", uri_len, uri);
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        free(target_dir);
        htaccess_directives_free(directives);
        return LSI_DENY;
    }

    /* (c) Rewrite rules — execute after redirects (Apache order) */
    {
        int rw_rc = exec_rewrite_rules(session, directives);
        if (rw_rc > 0) {
            if (rw_rc >= 400 && rw_rc <= 599) {
                /* Terminal error from [F]/[G]/[R=4xx/5xx]/abort: MUST deny request (C9) */
                lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: rewrite denied request with %d",
                        rw_rc);
                lsi_session_set_status(session, rw_rc);
                lsi_session_end_resp(session);
                free(target_dir);
                htaccess_directives_free(directives);
                return LSI_DENY;
            }
            if (rw_rc >= 300 && rw_rc <= 399) {
                lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: rewrite redirect %d", rw_rc);
                free(target_dir);
                req_cache_store(session, directives);
                return LSI_OK;
            }
            /* Check LATE Challenge Gate if internal rewrite also set [E=verifycaptcha] */
            {
                bc_gate_input_t late_in = {BC_PHASE_LATE, 0, 0, 0, 0};
                int late_rc = exec_bot_challenge_gate(session, directives, target_dir, &late_in);
                if (late_rc == BC_CHALLENGE || late_rc == BC_REDIRECT || late_rc == BC_DENY) {
                    free(target_dir);
                    htaccess_directives_free(directives);
                    return LSI_DENY;
                }
            }
            lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: rewrite matched, URI changed");
            return finalize_internal_uri_change(session, rctx, doc_root, doc_root_len, client_ip,
                                                ip_len, http_method, &target_dir, &directives,
                                                follow_symlinks_state, 0, 0);
        }
    }

    /* (c1) Challenge Gate (LATE) — triggers when SetEnv/SetEnvIf/RewriteRule -
     * produced [E=verifycaptcha] or [E=verifycaptcha:deny] without changing URI. */
    {
        bc_gate_input_t late_in = {BC_PHASE_LATE, 0, 0, 0, 0};
        int late_rc = exec_bot_challenge_gate(session, directives, target_dir, &late_in);
        if (late_rc == BC_CHALLENGE || late_rc == BC_REDIRECT || late_rc == BC_DENY) {
            free(target_dir);
            htaccess_directives_free(directives);
            return LSI_DENY;
        }
    }

    /* Shared lazy PHP PATH_INFO check across FallbackResource, dir checks, and ErrorDocument 404 */
    int cached_php_pi = -1;

    /* (c2) FallbackResource — front-controller fallback */
    {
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
                        return finalize_internal_uri_change(
                            session, rctx, doc_root, doc_root_len, client_ip, ip_len, http_method,
                            &target_dir, &directives, follow_symlinks_state, 1, 0);
                    }
                }
            }
        }
    }

    /* (h) If/ElseIf/Else conditional blocks — non-ACL request-phase children
     * (ACL/Auth inside <If> already evaluated at (a4b) before Redirect/Rewrite).
     * Runs BEFORE DirectoryIndex and Options -Indexes so <If> blocks containing
     * Options -Indexes / +Indexes take effect on directory listings. */
    {
        const htaccess_directive_t *scan = directives;
        while (scan) {
            if (scan->type == DIR_IF) {
                int term = eval_if_chain(session, &scan, exec_if_child_request);
                if (term < 0) {
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    free(target_dir);
                    htaccess_directives_free(directives);
                    return LSI_DENY;
                }
                if (term > 0) {
                    free(target_dir);
                    req_cache_store(session, directives);
                    return LSI_OK;
                }
            } else {
                scan = scan->next;
            }
        }
    }
    if (rctx)
        indexes_state = rctx->indexes_state;

    /* (i) DirectoryIndex & Options -Indexes — handle both trailing-slash URIs
     * (including query strings like /dir/?x=1) and bare directory paths (/dir)
     * that exist as directories on disk, while skipping PHP PATH_INFO URIs
     * (e.g. /remote.php/dav/). */
    int is_dir_request =
        uri_is_dir_on_disk(session, doc_root, doc_root_len, uri, uri_len, &cached_php_pi);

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
            free(target_dir);
            htaccess_directives_free(directives);
            return LSI_DENY;
        }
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
                    free(target_dir);
                    htaccess_directives_free(directives);
                    return LSI_DENY;
                } else if (di_has_disabled_token(dir->value)) {
                    break;
                }
            }
        }
        if (directory_index_found) {
            return finalize_internal_uri_change(session, rctx, doc_root, doc_root_len, client_ip,
                                                ip_len, http_method, &target_dir, &directives,
                                                follow_symlinks_state, 0, 0);
        }
    }

    /* Enforce Options -Indexes in the module (stock & custom OLS identical) */
    if (is_dir_request && indexes_state < 0 && !directory_index_found &&
        !directory_has_common_index(session, target_dir)) {
        lsi_log(session, LSI_LOG_DEBUG,
                "mod_htaccess: directory listing denied by Options -Indexes");
        req_cache_clear(session);
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        free(target_dir);
        htaccess_directives_free(directives);
        return LSI_DENY;
    }

    /* ErrorDocument 404 pre-check */
    {
        const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
        int plain_len = q ? (int)(q - uri) : uri_len;

        /* Skip directory requests */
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

                    /* External URL → 302 redirect */
                    if (strncasecmp(val, "http://", 7) == 0 ||
                        strncasecmp(val, "https://", 8) == 0) {
                        if (!memchr(val, '\r', vlen) && !memchr(val, '\n', vlen)) {
                            lsi_session_set_status(session, 302);
                            lsi_session_set_resp_header(session, "Location", 8, val, vlen);
                            free(target_dir);
                            htaccess_directives_free(directives);
                            lsi_session_end_resp(session);
                            return LSI_DENY;
                        }
                    }

                    /* Local path: NEVER raw-read dynamic/sensitive scripts (.php, .inc, .ht*)!
                     * Dynamic targets use internal redirect; static HTML uses confined
                     * O_NOFOLLOW|O_NONBLOCK + fstat(S_ISREG) + /proc/self/fd check. */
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
                                    return finalize_internal_uri_change(
                                        session, rctx, doc_root, doc_root_len, client_ip, ip_len,
                                        http_method, &target_dir, &directives,
                                        follow_symlinks_state, 0, 1);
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
                                free(target_dir);
                                htaccess_directives_free(directives);
                                lsi_session_end_resp(session);
                                return LSI_DENY;
                            }
                            free(fbuf);
                        }
                    }

                    /* Quoted inline text → serve as 404 with custom body */
                    if (val[0] == '"' || val[0] == '\'') {
                        char qch = val[0];
                        const char *text = val + 1;
                        int tlen = vlen - 1;
                        if (tlen > 0 && text[tlen - 1] == qch)
                            tlen--;
                        if (tlen > 0) {
                            lsi_session_set_status(session, 404);
                            lsi_session_set_resp_body(session, text, tlen);
                            free(target_dir);
                            htaccess_directives_free(directives);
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
            htaccess_req_ctx_set_uri_map_tdir(rctx, target_dir);
            target_dir = NULL;
        } else {
            htaccess_req_ctx_set_uri_map_tdir(rctx, NULL);
        }
    }
    free(target_dir);
    return req_cache_store_or_deny(session, directives);
}

/* ------------------------------------------------------------------ */
/*  HTTP_BEGIN hook — ErrorDocument local-path (internal redirect)      */
/* ------------------------------------------------------------------ */

/**
 * on_http_begin — called at LSI_HKPT_HTTP_BEGIN.
 *
 * Checks if the current response status matches any ErrorDocument directive
 * with a local URI path. If so, performs an internal redirect to that URI.
 * This runs early enough for OLS to serve the target URI as the error page.
 *
 * Matches CyberPanel's check_error_document_begin approach.
 */
static int on_http_begin(lsi_session_t *session)
{
    int current_status = lsi_session_get_status(session);

    /* Only process error status codes (4xx, 5xx) */
    if (current_status < 400)
        return LSI_OK;

    /* Preserve machine-readable AIPolicy 402/403 JSON + RSL Link responses. */
    {
        htaccess_req_ctx_t *rctx_eb = htaccess_req_ctx_get(session, 0);
        if (rctx_eb && rctx_eb->ai_self_responded)
            return LSI_OK;
    }

    int doc_root_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &doc_root_len);
    if (!doc_root || doc_root_len <= 0)
        return LSI_OK;

    int uri_len = 0;
    const char *uri = lsi_session_get_uri(session, &uri_len);
    if (!uri || uri_len <= 0)
        return LSI_OK;

    /* Try cached directives from URI_MAP phase first */
    htaccess_directive_t *directives = req_cache_get(session);
    int owned = 0;

    if (!directives) {
        char *target_dir = build_target_dir(doc_root, doc_root_len, uri, uri_len);
        if (!target_dir)
            return LSI_OK;
        int dw_err = 0;
        directives = htaccess_dirwalk_ex(session, doc_root, target_dir, &dw_err);
        free(target_dir);
        if (dw_err) {
            htaccess_directives_free(directives);
            return LSI_OK;
        }
        owned = 1;
    }

    if (!directives)
        return LSI_OK;

    /* Scan for ErrorDocument with matching status code and safe local path.
     * On internal redirect, reset per-session LSI_DATA_HTTP context so the
     * redirected error page does not inherit the original URI's cached
     * directives, header shadow, or ESI enable flag. */
#define ERRORDOC_LOCAL_SAFE(v)                                                                     \
    ((v) && (v)[0] == '/' && (v)[1] != '/' && (v)[1] != '\\' && !strstr((v), "..") &&              \
     !strchr((v), '\r') && !strchr((v), '\n') && !uri_has_dot_ht_segment((v), (int)strlen((v))))

    const char *redirect_target = NULL;
    const htaccess_directive_t *dir = directives;
    while (dir != NULL && !redirect_target) {
        if (dir->type == DIR_ERROR_DOCUMENT) {
            if (dir->data.error_doc.error_code == current_status &&
                ERRORDOC_LOCAL_SAFE(dir->value)) {
                redirect_target = dir->value;
                break;
            }
            dir = dir->next;
            continue;
        }
        /* Check If/ElseIf/Else chains (adjacent <If> are separate chains!) */
        if (dir->type == DIR_IF) {
            const htaccess_directive_t *d = dir;
            int branch_taken = 0;
            do {
                if (!branch_taken) {
                    int er =
                        (d->type == DIR_ELSE)
                            ? 1
                            : eval_expr(session, (htaccess_expr_t *)d->data.if_block.condition);
                    if (er < 0) {
                        branch_taken = 1;
                    } else if (er > 0) {
                        branch_taken = 1;
                        const htaccess_directive_t *ic;
                        for (ic = d->data.if_block.children; ic; ic = ic->next) {
                            if (ic->type == DIR_ERROR_DOCUMENT &&
                                ic->data.error_doc.error_code == current_status &&
                                ERRORDOC_LOCAL_SAFE(ic->value)) {
                                redirect_target = ic->value;
                                break;
                            }
                        }
                    }
                }
                d = d->next;
            } while (!redirect_target && d && (d->type == DIR_ELSEIF || d->type == DIR_ELSE));
            dir = d;
            continue;
        }
        dir = dir->next;
    }

    /* Also check Files/FilesMatch children for local-path ErrorDocument */
    if (!redirect_target) {
        for (dir = directives; dir && !redirect_target; dir = dir->next) {
            if (dir->type == DIR_FILES && dir->name &&
                htaccess_uri_matches_files_pattern(dir->name, uri, uri_len)) {
                const htaccess_directive_t *fc;
                for (fc = dir->data.files.children; fc; fc = fc->next) {
                    if (fc->type == DIR_ERROR_DOCUMENT &&
                        fc->data.error_doc.error_code == current_status &&
                        ERRORDOC_LOCAL_SAFE(fc->value)) {
                        redirect_target = fc->value;
                        break;
                    }
                }
            }
            if (!redirect_target && dir->type == DIR_FILES_MATCH && dir->data.files_match.pattern) {
                if (uri_matches_filesmatch_pattern(dir->data.files_match.pattern, uri, uri_len) ==
                    1) {
                    const htaccess_directive_t *fc;
                    for (fc = dir->data.files_match.children; fc; fc = fc->next) {
                        if (fc->type == DIR_ERROR_DOCUMENT &&
                            fc->data.error_doc.error_code == current_status &&
                            ERRORDOC_LOCAL_SAFE(fc->value)) {
                            redirect_target = fc->value;
                            break;
                        }
                    }
                }
            }
        }
    }
#undef ERRORDOC_LOCAL_SAFE

    if (redirect_target) {
        htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
        if (rctx && rctx->setenvif_snaps && htaccess_env_snap_restore(session, rctx) != 0) {
            if (owned)
                htaccess_directives_free(directives);
            return LSI_OK;
        }
        int val_len = (int)strlen(redirect_target);
        if (lsi_session_set_uri_internal(session, redirect_target, val_len) != LSI_OK) {
            if (owned)
                htaccess_directives_free(directives);
            return LSI_OK;
        }
        lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: ErrorDocument %d -> %s (internal redirect)",
                current_status, redirect_target);
        if (owned) {
            htaccess_directives_free(directives);
        } else if (rctx) {
            /* Invalidate stale URI's cached directives/ESI/shadow before error page renders */
            htaccess_req_ctx_reset_for_uri_map(rctx);
        }
        return LSI_OK;
    }

    if (owned)
        htaccess_directives_free(directives);
    return LSI_OK;
}

/* ------------------------------------------------------------------ */
/*  Pre-cache response-header hook (LSI_HKPT_RCVD_RESP_HEADER)         */
/* ------------------------------------------------------------------ */

static void capture_upstream_lscache_policy(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                                            int *out_upstream_esi, int *out_pre_optout)
{
    int xcc_pre_len = 0;
    const char *xcc_pre =
        lsi_session_get_resp_header_by_name(session, "X-LiteSpeed-Cache-Control", 25, &xcc_pre_len);
    if (xcc_pre_len < 0) {
        if (out_pre_optout)
            *out_pre_optout = 1;
        if (rctx) {
            rctx->upstream_cache_veto = 1;
            rctx->upstream_private_lock = 1;
        }
        return;
    }
    if (!xcc_pre || xcc_pre_len <= 0)
        return;
    if (cache_bridge_value_has_esi_on(xcc_pre, (size_t)xcc_pre_len)) {
        if (out_upstream_esi)
            *out_upstream_esi = 1;
        if (rctx)
            rctx->esi_cache_veto = 1;
    }
    if (cache_bridge_value_is_optout(xcc_pre, (size_t)xcc_pre_len)) {
        if (out_pre_optout)
            *out_pre_optout = 1;
        if (rctx)
            rctx->upstream_cache_veto = 1;
    } else if (!cache_bridge_value_has_token(xcc_pre, (size_t)xcc_pre_len, "public") &&
               !cache_bridge_value_has_token(xcc_pre, (size_t)xcc_pre_len, "shared") &&
               cache_bridge_value_has_token(xcc_pre, (size_t)xcc_pre_len, "private") && rctx) {
        rctx->upstream_private_lock = 1;
    }
}

static int response_has_litespeed_purge(lsi_session_t *session)
{
    if (!session)
        return 0;
    int p1_len = 0, p2_len = 0;
    const char *p1 = lsi_session_get_resp_header_by_name(session, "X-LiteSpeed-Purge", 17, &p1_len);
    if (p1_len < 0)
        return 0;
    if (p1 && p1_len > 0)
        return 1;
    const char *p2 =
        lsi_session_get_resp_header_by_name(session, "X-LiteSpeed-Purge2", 18, &p2_len);
    if (p2_len < 0)
        return 0;
    return (p2 && p2_len > 0) ? 1 : 0;
}

static int enforce_lscache_esi_and_vb_guard(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                                            const htaccess_directive_t *directives,
                                            int in_rcvd_phase,
                                            const cache_bridge_state_t *active_state,
                                            int upstream_esi_veto, int extra_cache_optout)
{
    /* OLS 1.9.5 mod_cache::checkCtrlEnv() calls clearHooksOnly(session) and disables
     * LSI_HKPT_RCVD_RESP_HEADER (createEntry at priority 31) whenever cache-control=no-cache
     * env is set while myData->iHaveAddedHook == 1 (GET/HEAD). When the upstream response
     * carries X-LiteSpeed-Purge / X-LiteSpeed-Purge2, keep X-LiteSpeed-Cache-Control: no-cache
     * on the response header (so createEntry aborts storage after processPurge()) without
     * firing clearHooksOnly() before priority 31. */
    int preserve_purge_hook = in_rcvd_phase && response_has_litespeed_purge(session);

    int vb_lock = (rctx && (rctx->vb_response_lock || rctx->vb_eval.active ||
                            rctx->ai_eval.vary_sig_headers)) ||
                  (directives && verified_bot_is_active(directives));
    if (vb_lock) {
        int cc_rc =
            lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
        int xcc_rc =
            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
        int env_rc = 0;
        if (!preserve_purge_hook || cc_rc != 0 || xcc_rc != 0)
            env_rc = cache_bridge_apply_veto_env(session, in_rcvd_phase);
        return (cc_rc == 0 && xcc_rc == 0 && env_rc == 0) ? 0 : -1;
    }

    int env_esi = 0;
    int env_optout = 0;
    inspect_session_cache_env(session, &env_esi, &env_optout);

    int fallback_esi = 0;
    if (!active_state && directives) {
        if (rctx && rctx->esi_resolved) {
            fallback_esi = rctx->esi_enabled;
        } else {
            cache_bridge_state_t local_st;
            htaccess_collect_cache_state_active(session, directives, &local_st);
            fallback_esi = cache_bridge_state_has_esi(&local_st);
        }
    }

    int esi_active = (rctx && (rctx->esi_enabled || rctx->esi_cache_veto)) || upstream_esi_veto ||
                     env_esi || (active_state && cache_bridge_state_has_esi(active_state)) ||
                     fallback_esi;
    int xcc_len = 0;
    const char *xcc =
        lsi_session_get_resp_header_by_name(session, "X-LiteSpeed-Cache-Control", 25, &xcc_len);
    int has_esi_mod = (xcc && xcc_len > 0 && cache_bridge_value_has_esi_on(xcc, (size_t)xcc_len));

    /* Enforce upstream Cache-Control/X-LiteSpeed private privacy policy against
     * the FINAL X-LiteSpeed-Cache-Control header: Header set public cannot lift
     * an upstream private response into the shared public cache. */
    int priv_violation = 0;
    if (rctx && rctx->upstream_private_lock) {
        int final_private = (xcc && xcc_len > 0 &&
                             cache_bridge_value_has_bare_token(xcc, (size_t)xcc_len, "private") &&
                             !cache_bridge_value_has_token(xcc, (size_t)xcc_len, "public") &&
                             !cache_bridge_value_has_token(xcc, (size_t)xcc_len, "shared"));
        if (!final_private)
            priv_violation = 1;
    }

    int xcc_malformed =
        (xcc && xcc_len > 0 && cache_bridge_value_has_malformed_quote(xcc, (size_t)xcc_len));
    int optout_active = extra_cache_optout || env_optout || priv_violation || xcc_len < 0 ||
                        xcc_malformed ||
                        (rctx && (rctx->rewrite_cache_veto || rctx->upstream_cache_veto));

    /* Open-source OLS 1.9.5 mod_cache parses `esi=on` into a dead flag (cachectrl.cpp:115),
     * serves HITs via send_file2() bypassing RECV_RESP_BODY, and ignores ordinary
     * Cache-Control opt-outs whenever X-LiteSpeed-Cache-Control or nonzero defaultMaxAge
     * exists. Force X-LiteSpeed-Cache-Control: no-cache and cache-control env=no-cache
     * whenever ESI, rewrite cache opt-out, or response Cache-Control no-cache/no-store
     * veto is active! */
    if (has_esi_mod || optout_active || (esi_active && ((xcc && xcc_len > 0) || in_rcvd_phase))) {
        int xcc_rc =
            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
        int env_rc1 = 0, env_rc2 = 0;
        if (!preserve_purge_hook || xcc_rc != 0) {
            if (env_esi || env_optout || (in_rcvd_phase && (optout_active || xcc_rc != 0)))
                env_rc1 = lsi_session_set_env(session, "cache-control", 13, "no-cache", 8);
            if (in_rcvd_phase && htaccess_is_cache_lookup_method(session))
                env_rc2 = lsi_session_set_env(session, "modcache", 8, "0", 1);
        }
        lsi_log(session, LSI_LOG_DEBUG,
                "[htaccess] LSCache guard: forced X-LiteSpeed-Cache-Control: no-cache "
                "(esi_active=%d, esi_mod=%d, optout=%d, priv_viol=%d, preserve_purge=%d)",
                esi_active, has_esi_mod, optout_active, priv_violation, preserve_purge_hook);
        if (xcc_rc != 0 || env_rc1 != 0 || env_rc2 != 0)
            return -1;
    }
    return 0;
}

/* Commit deferred no-gzip right before OLS staticFileHandle (LSI_HKPT_HTTP_AUTH)
 * ONLY when the mapped URI is an existing non-script static regular file on disk
 * (so neither DirectoryIndex loop nor 404 ErrorDocument can re-enter URI_MAP). */
static int static_uri_ready_for_handler(lsi_session_t *session)
{
    if (!session || lsi_session_get_status(session) >= 400)
        return 0;
    int uri_len = 0;
    const char *uri = lsi_session_get_uri(session, &uri_len);
    if (!uri || uri_len <= 0)
        return 0;
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    int plain_len = q ? (int)(q - uri) : uri_len;
    if (plain_len <= 0 || plain_len >= 4096 || uri[plain_len - 1] == '/')
        return 0;
    if (uri_has_php_extension(uri, plain_len))
        return 0;
    const char *base = uri;
    for (int i = plain_len - 1; i >= 0; i--) {
        if (uri[i] == '/') {
            base = uri + i + 1;
            break;
        }
    }
    int base_len = (int)((uri + plain_len) - base);
    for (int i = base_len - 1; i >= 0; i--) {
        if (base[i] == '.') {
            char ext[32];
            int elen = base_len - i - 1;
            if (elen > 0 && elen < (int)sizeof(ext)) {
                memcpy(ext, base + i + 1, (size_t)elen);
                ext[elen] = '\0';
                if (lsi_session_suffix_is_script(session, ext))
                    return 0;
            }
            break;
        }
    }
    struct {
        char plain_uri[4096];
        char phys_path[4096];
    } *sc = calloc(1, sizeof(*sc));
    if (!sc)
        return 0;
    memcpy(sc->plain_uri, uri, (size_t)plain_len);
    sc->plain_uri[plain_len] = '\0';
    int rc = lsi_session_get_file_path_by_uri(session, sc->plain_uri, plain_len, sc->phys_path,
                                              (int)sizeof(sc->phys_path));
    if (rc == -2) {
        free(sc);
        return 0;
    }
    if (rc < 0 || !sc->phys_path[0]) {
        int dr_len = 0;
        const char *dr = lsi_session_get_doc_root(session, &dr_len);
        if (!dr || dr_len <= 0) {
            free(sc);
            return 0;
        }
        int pn =
            snprintf(sc->phys_path, sizeof(sc->phys_path), "%.*s%s", dr_len, dr, sc->plain_uri);
        if (pn <= 0 || pn >= (int)sizeof(sc->phys_path)) {
            free(sc);
            return 0;
        }
    }
    int is_reg = (lsi_session_probe_regular_file(session, sc->phys_path) == 1) ? 1 : 0;
    free(sc);
    return is_reg;
}

static int on_http_auth(lsi_session_t *session)
{
    if (!session)
        return LSI_OK;
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);

    /* When URI_MAP ended on a directory URI and OLS HSPS_FILE_MAP resolved a vhost
     * indexFiles candidate (e.g. `welcome.txt` vs `custom.php`), enforce disabled-PHP
     * and <Files>/<FilesMatch> ACL against the actual selected index file before
     * handler execution, without falsely blocking directories that contain unrelated
     * PHP files alongside a static index. */
    if (rctx && rctx->uri_map_ended_on_dir) {
        char *orig_tdir = rctx->uri_map_tdir;
        rctx->uri_map_tdir = NULL;
        rctx->uri_map_ended_on_dir = 0;

        int uri_len = 0;
        const char *uri = lsi_session_get_uri(session, &uri_len);
        const char *q =
            (uri && uri_len > 0) ? (const char *)memchr(uri, '?', (size_t)uri_len) : NULL;
        int plain_len = q ? (int)(q - uri) : uri_len;
        int doc_root_len = 0;
        const char *doc_root = lsi_session_get_doc_root(session, &doc_root_len);
        int still_dir = (!uri || plain_len <= 0 || uri[plain_len - 1] == '/' ||
                         (doc_root && doc_root_len > 0 &&
                          uri_is_dir_on_disk(session, doc_root, doc_root_len, uri, uri_len, NULL)));
        if (!still_dir) {
            char *dec = (char *)malloc(4096);
            if (!dec) {
                free(orig_tdir);
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
            int dec_len = 0;
            if (early_decode_uri_plain(uri, uri_len, dec, 4096, &dec_len) != 0) {
                free(orig_tdir);
                free(dec);
                lsi_session_set_status(session, 400);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
            if (uri_has_dot_ht_segment(uri, uri_len) || uri_has_dot_ht_segment(dec, dec_len)) {
                free(orig_tdir);
                free(dec);
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
            if (!doc_root || doc_root_len <= 0) {
                free(orig_tdir);
                free(dec);
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }

            char *tdir = build_target_dir(doc_root, doc_root_len, uri, uri_len);
            char *dec_tdir = build_target_dir(doc_root, doc_root_len, dec, dec_len);
            if (!tdir || !dec_tdir) {
                free(orig_tdir);
                free(tdir);
                free(dec_tdir);
                free(dec);
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
            if (strcmp(dec_tdir, tdir) != 0) {
                free(tdir);
                tdir = dec_tdir;
            } else {
                free(dec_tdir);
            }

            int entered_subdir = (!orig_tdir || strcmp(tdir, orig_tdir) != 0);

            /* On stock OLS 1.7/1.8 (and custom autoIndexURI aliases outside doc_root),
             * HSPS_FILE_MAP rewrites an unresolved directory request to
             * `/_autoindex/default.php` (setting LS_AI_PATH) before HTTP_AUTH runs.
             * Deny directory listing with HTTP 403 when Options -Indexes is active. */
            if (rctx->indexes_state < 0 &&
                (uri_is_ols_autoindex(session, uri, uri_len, dec, dec_len) ||
                 (entered_subdir &&
                  !uri_maps_to_docroot_regular_file(session, doc_root, doc_root_len, uri,
                                                    plain_len) &&
                  !uri_maps_to_docroot_regular_file(session, doc_root, doc_root_len, dec,
                                                    dec_len)))) {
                lsi_log(session, LSI_LOG_DEBUG,
                        "mod_htaccess: autoindex handler denied by Options -Indexes");
                free(orig_tdir);
                free(tdir);
                free(dec);
                req_cache_clear(session);
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }

            free(orig_tdir);
            orig_tdir = NULL;

            htaccess_directive_t *prev_dirs = req_cache_get(session);
            htaccess_directive_t *dirs = prev_dirs;
            int dirs_owned = 0;
            if (!dirs || entered_subdir) {
                int dw_err = 0;
                dirs = htaccess_dirwalk_ex(session, doc_root, tdir, &dw_err);
                if (dw_err != 0) {
                    htaccess_directives_free(dirs);
                    free(tdir);
                    free(dec);
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    return LSI_DENY;
                }
                dirs_owned = 1;
            }
            if (entered_subdir)
                rctx->rewrite_cache_veto = 1;

            int sub_new_bc = entered_subdir && bot_challenge_scope_changed(prev_dirs, dirs);
            int sub_new_rw = entered_subdir && rewrite_scope_changed(prev_dirs, dirs);

            if ((uri_has_php_extension(uri, uri_len) || uri_has_php_extension(dec, dec_len)) &&
                (mem_find_ci(uri, uri_len, "/wp-content/uploads/") ||
                 mem_find_ci(dec, dec_len, "/wp-content/uploads/") ||
                 (dirs && (scope_disables_php(dirs, uri, uri_len) ||
                           scope_disables_php(dirs, dec, dec_len))))) {
                lsi_log(session, LSI_LOG_INFO,
                        "mod_htaccess: blocked PHP vhost index in restricted scope: %.*s", uri_len,
                        uri);
                if (dirs_owned)
                    htaccess_directives_free(dirs);
                free(tdir);
                free(dec);
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }

            if (!dirs) {
                if (entered_subdir) {
                    if (htaccess_env_snap_restore(session, rctx) != 0 ||
                        cache_bridge_apply_veto_env(session, 1) != 0) {
                        free(tdir);
                        free(dec);
                        lsi_session_set_status(session, 500);
                        lsi_session_end_resp(session);
                        return LSI_DENY;
                    }
                    if (rctx->vb_envs_exported)
                        clear_verified_bot_session_envs(session, rctx);
                    if (rctx->ai_envs_exported)
                        clear_ai_policy_session_envs(session, rctx);
                    req_cache_clear(session);
                }
                free(tdir);
                free(dec);
            } else {
                if (htaccess_env_snap_restore(session, rctx) != 0) {
                    if (dirs_owned)
                        htaccess_directives_free(dirs);
                    free(tdir);
                    free(dec);
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    return LSI_DENY;
                }

                int dest_ai_active = 0;
                if (entered_subdir) {
                    if (verified_bot_is_active(dirs)) {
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
                        if (exec_verified_bot_evaluate(session, dirs, &vb_opts, &rctx->vb_eval) !=
                            0) {
                            rctx->ai_self_responded = 1;
                            rctx->ai_headers_applied = 1;
                            rctx->vb_eval.headers_applied = 1;
                            if (dirs_owned)
                                htaccess_directives_free(dirs);
                            free(tdir);
                            free(dec);
                            lsi_session_set_status(session, 500);
                            lsi_session_set_resp_header(session, "Cache-Control", 13,
                                                        "private, no-store", 17);
                            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25,
                                                        "no-cache", 8);
                            lsi_session_end_resp(session);
                            return LSI_DENY;
                        }
                        rctx->vb_envs_exported = 1;
                    } else if (rctx->vb_eval.active || rctx->vb_envs_exported) {
                        clear_verified_bot_session_envs(session, rctx);
                    }

                    dest_ai_active = ai_policy_has_any_directive(dirs);
                    if (dest_ai_active) {
                        if (exec_ai_policy_classify_ex(session, dirs, &rctx->vb_eval,
                                                       &rctx->ai_eval) != 0) {
                            rctx->ai_self_responded = 1;
                            rctx->ai_headers_applied = 1;
                            if (dirs_owned)
                                htaccess_directives_free(dirs);
                            free(tdir);
                            free(dec);
                            lsi_session_set_status(session, 500);
                            lsi_session_set_resp_header(session, "Cache-Control", 13,
                                                        "private, no-store", 17);
                            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25,
                                                        "no-cache", 8);
                            lsi_session_end_resp(session);
                            return LSI_DENY;
                        }
                        rctx->ai_envs_exported = 1;
                    } else if (rctx->ai_eval.active || rctx->ai_envs_exported) {
                        clear_ai_policy_session_envs(session, rctx);
                    }
                }

                if (eval_scope_cond_env(session, rctx, dirs, uri, uri_len, dec, dec_len) != 0) {
                    if (dirs_owned)
                        htaccess_directives_free(dirs);
                    free(tdir);
                    free(dec);
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    return LSI_DENY;
                }

                int ip_len = 0;
                const char *client_ip = lsi_session_get_client_ip(session, &ip_len);
                int method_len = 0;
                const char *http_method = lsi_session_get_method(session, &method_len);
                auth_cfg_t top_auth_cfg;
                auth_collect_config(dirs, NULL, &top_auth_cfg);
                int auth_failed = 0;
                if (eval_scope_acl_and_auth(session, dirs, client_ip, &top_auth_cfg,
                                            &auth_failed)) {
                    if (auth_failed && client_ip && ip_len > 0)
                        exec_brute_force(session, dirs, client_ip, BF_COUNT_ALWAYS);
                    if (dirs_owned)
                        htaccess_directives_free(dirs);
                    free(tdir);
                    free(dec);
                    lsi_session_end_resp(session);
                    return LSI_DENY;
                }
                if (eval_files_acl_gates(session, uri, uri_len, dec, dec_len, client_ip, ip_len,
                                         dirs, &top_auth_cfg) != 0) {
                    if (dirs_owned)
                        htaccess_directives_free(dirs);
                    free(tdir);
                    free(dec);
                    return LSI_DENY;
                }
                for (const htaccess_directive_t *d = dirs; d; d = d->next) {
                    if ((d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) && http_method &&
                        limit_should_exec(d, http_method)) {
                        int lim_auth = 0;
                        if (container_acl_denies(d->data.limit.children, session, client_ip,
                                                 &top_auth_cfg, &lim_auth)) {
                            if (lim_auth && client_ip && ip_len > 0)
                                exec_brute_force(session, dirs, client_ip, BF_COUNT_ALWAYS);
                            if (dirs_owned)
                                htaccess_directives_free(dirs);
                            free(tdir);
                            free(dec);
                            lsi_session_end_resp(session);
                            return LSI_DENY;
                        }
                    }
                }
                const htaccess_directive_t *scan = dirs;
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
                        if (!has_acl && scan->data.if_block.req_latched == 0) {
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
                            if (dirs_owned)
                                htaccess_directives_free(dirs);
                            free(tdir);
                            free(dec);
                            lsi_session_set_status(session, 500);
                            lsi_session_end_resp(session);
                            return LSI_DENY;
                        }
                        if (chosen) {
                            int if_auth = 0;
                            if (container_acl_denies(chosen->data.if_block.children, session,
                                                     client_ip, &top_auth_cfg, &if_auth)) {
                                if (if_auth && client_ip && ip_len > 0)
                                    exec_brute_force(session, dirs, client_ip, BF_COUNT_ALWAYS);
                                if (dirs_owned)
                                    htaccess_directives_free(dirs);
                                free(tdir);
                                free(dec);
                                lsi_session_end_resp(session);
                                return LSI_DENY;
                            }
                        }
                        scan = after;
                    } else {
                        scan = scan->next;
                    }
                }

                int auth_follow = 0;
                for (const htaccess_directive_t *d = dirs; d; d = d->next) {
                    if (d->type == DIR_OPTIONS && d->data.options.follow_symlinks != 0)
                        auth_follow = d->data.options.follow_symlinks;
                }
                if (auth_follow < 0 &&
                    (request_path_uses_symlink(doc_root, doc_root_len, uri, uri_len) ||
                     request_path_uses_symlink(doc_root, doc_root_len, dec, dec_len))) {
                    if (dirs_owned)
                        htaccess_directives_free(dirs);
                    free(tdir);
                    free(dec);
                    lsi_session_set_status(session, 403);
                    lsi_session_end_resp(session);
                    return LSI_DENY;
                }

                int auth_rl_chal = 0;
                if (entered_subdir) {
                    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
                        if (d->type == DIR_RATE_LIMIT && !ratelimit_present_in_prev(prev_dirs, d)) {
                            int rl_rc = exec_ratelimit_scoped(session, d, dirs);
                            if (rl_rc == RL_THROTTLED || rl_rc == RL_BANNED) {
                                if (dirs_owned)
                                    htaccess_directives_free(dirs);
                                free(tdir);
                                free(dec);
                                return LSI_DENY;
                            }
                            if (rl_rc == RL_CHALLENGE_REQUIRED) {
                                auth_rl_chal = 1;
                                continue;
                            }
                            if (rl_rc != LSI_OK) {
                                if (dirs_owned)
                                    htaccess_directives_free(dirs);
                                free(tdir);
                                free(dec);
                                lsi_session_set_status(session, 403);
                                lsi_session_end_resp(session);
                                return LSI_DENY;
                            }
                        }
                    }
                }

                int auth_bf_chal = 0;
                int auth_bf_drop = 0;
                if (client_ip && ip_len > 0) {
                    int bf_rc = exec_brute_force(session, dirs, client_ip, BF_COUNT_POST);
                    if (bf_rc == LSI_ERROR) {
                        if (dirs_owned)
                            htaccess_directives_free(dirs);
                        free(tdir);
                        free(dec);
                        return LSI_DENY;
                    }
                    if (bf_rc == BF_CHALLENGE_REQUIRED) {
                        auth_bf_chal = 1;
                    } else if (bf_rc == BF_CHALLENGE_DROP_REQUIRED) {
                        auth_bf_chal = 1;
                        auth_bf_drop = 1;
                    }
                }

                int auth_ai_chal = 0;
                if (dest_ai_active) {
                    int ai_rc = exec_ai_policy_enforce(session, &rctx->ai_eval);
                    if (ai_rc == AI_POLICY_RC_DENY) {
                        rctx->ai_self_responded = 1;
                        rctx->ai_headers_applied = 1;
                        if (dirs_owned)
                            htaccess_directives_free(dirs);
                        free(tdir);
                        free(dec);
                        lsi_session_end_resp(session);
                        return LSI_DENY;
                    }
                    if (ai_rc == AI_POLICY_RC_CHALLENGE)
                        auth_ai_chal = 1;
                }

                if (sub_new_bc || auth_rl_chal || auth_bf_chal || auth_ai_chal ||
                    (!rctx->challenge_early_passed && scope_has_uri_bot_challenge(dirs))) {
                    if (sub_new_bc)
                        rctx->challenge_early_passed = 0;
                    bc_gate_input_t bc_in = {
                        BC_PHASE_EARLY, auth_rl_chal, auth_bf_chal, auth_bf_drop, auth_ai_chal,
                    };
                    int bc_rc = exec_bot_challenge_gate(session, dirs, tdir, &bc_in);
                    if (bc_rc == BC_OFF) {
                        if (auth_bf_chal || auth_ai_chal) {
                            if (auth_ai_chal) {
                                if (!rctx->ai_headers_applied) {
                                    exec_ai_policy_apply_resp_headers(session, &rctx->ai_eval);
                                    rctx->ai_headers_applied = 1;
                                }
                                rctx->ai_self_responded = 1;
                                lsi_session_set_resp_header(session, "Cache-Control", 13,
                                                            "private, no-store", 17);
                                lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control",
                                                            25, "no-cache", 8);
                            }
                            if (dirs_owned)
                                htaccess_directives_free(dirs);
                            free(tdir);
                            free(dec);
                            lsi_session_set_status(session, 403);
                            if (auth_bf_drop)
                                lsi_session_add_resp_header(session, "Connection", 10, "close", 5);
                            lsi_session_end_resp(session);
                            return LSI_DENY;
                        }
                        if (auth_rl_chal) {
                            if (dirs_owned)
                                htaccess_directives_free(dirs);
                            free(tdir);
                            free(dec);
                            lsi_session_set_status(session, 429);
                            lsi_session_end_resp(session);
                            return LSI_DENY;
                        }
                    }
                    if (bc_rc == BC_ALTCHA_WAIT_BODY) {
                        if (dirs_owned)
                            htaccess_directives_free(dirs);
                        free(tdir);
                        free(dec);
                        lsi_session_set_status(session, 403);
                        lsi_session_end_resp(session);
                        return LSI_DENY;
                    }
                    if (bc_rc == BC_CHALLENGE || bc_rc == BC_REDIRECT || bc_rc == BC_DENY) {
                        if (auth_ai_chal) {
                            if (!rctx->ai_headers_applied) {
                                exec_ai_policy_apply_resp_headers(session, &rctx->ai_eval);
                                rctx->ai_headers_applied = 1;
                            }
                            if (bc_rc == BC_DENY)
                                rctx->ai_self_responded = 1;
                        }
                        if (dirs_owned)
                            htaccess_directives_free(dirs);
                        free(tdir);
                        free(dec);
                        return LSI_DENY;
                    }
                }

                for (const htaccess_directive_t *d = dirs; d; d = d->next) {
                    int redir_rc = 0;
                    if (d->type == DIR_REDIRECT)
                        redir_rc = exec_redirect(session, d);
                    else if (d->type == DIR_REDIRECT_MATCH)
                        redir_rc = exec_redirect_match(session, d);
                    if (redir_rc > 0) {
                        free(tdir);
                        free(dec);
                        return dirs_owned ? req_cache_store_or_deny(session, dirs) : LSI_OK;
                    }
                }

                int auth_idx_state = rctx->indexes_state;
                for (const htaccess_directive_t *d = dirs; d; d = d->next) {
                    if (d->type == DIR_SETENV) {
                        if (exec_setenv(session, d) != LSI_OK) {
                            if (dirs_owned)
                                htaccess_directives_free(dirs);
                            free(tdir);
                            free(dec);
                            lsi_session_set_status(session, 500);
                            lsi_session_end_resp(session);
                            return LSI_DENY;
                        }
                    } else if (entered_subdir) {
                        if (d->type == DIR_PHP_VALUE || d->type == DIR_PHP_FLAG ||
                            d->type == DIR_PHP_ADMIN_VALUE || d->type == DIR_PHP_ADMIN_FLAG) {
                            int php_rc = LSI_OK;
                            if (d->type == DIR_PHP_VALUE)
                                php_rc = exec_php_value(session, d);
                            else if (d->type == DIR_PHP_FLAG)
                                php_rc = exec_php_flag(session, d);
                            else if (d->type == DIR_PHP_ADMIN_VALUE)
                                php_rc = exec_php_admin_value(session, d);
                            else
                                php_rc = exec_php_admin_flag(session, d);
                            if (php_rc != LSI_OK) {
                                if (dirs_owned)
                                    htaccess_directives_free(dirs);
                                free(tdir);
                                free(dec);
                                lsi_session_set_status(session, 500);
                                lsi_session_end_resp(session);
                                return LSI_DENY;
                            }
                        } else if (d->type == DIR_REQUEST_HEADER_SET ||
                                   d->type == DIR_REQUEST_HEADER_UNSET) {
                            exec_request_header(session, d);
                        } else if (d->type == DIR_OPTIONS) {
                            exec_options(session, d);
                            if (d->data.options.indexes != 0)
                                auth_idx_state = d->data.options.indexes;
                        }
                    }
                }
                if (entered_subdir)
                    rctx->indexes_state = auth_idx_state;

                scan = dirs;
                while (scan) {
                    if (scan->type == DIR_IF) {
                        int term = eval_if_chain(session, &scan, exec_if_child_request);
                        if (term < 0) {
                            if (dirs_owned)
                                htaccess_directives_free(dirs);
                            free(tdir);
                            free(dec);
                            lsi_session_set_status(session, 500);
                            lsi_session_end_resp(session);
                            return LSI_DENY;
                        }
                        if (term > 0) {
                            free(tdir);
                            free(dec);
                            return dirs_owned ? req_cache_store_or_deny(session, dirs) : LSI_OK;
                        }
                    } else {
                        scan = scan->next;
                    }
                }

                if (sub_new_rw) {
                    int sub_rw = exec_rewrite_rules(session, dirs);
                    if (sub_rw >= 400 && sub_rw <= 599) {
                        if (dirs_owned)
                            htaccess_directives_free(dirs);
                        free(tdir);
                        free(dec);
                        lsi_session_set_status(session, sub_rw);
                        lsi_session_end_resp(session);
                        return LSI_DENY;
                    }
                    if (sub_rw >= 300 && sub_rw <= 399) {
                        free(tdir);
                        free(dec);
                        return dirs_owned ? req_cache_store_or_deny(session, dirs) : LSI_OK;
                    }
                    bc_gate_input_t late_in = {BC_PHASE_LATE, 0, 0, 0, 0};
                    int late_rc = exec_bot_challenge_gate(session, dirs, tdir, &late_in);
                    if (late_rc == BC_ALTCHA_WAIT_BODY) {
                        if (dirs_owned)
                            htaccess_directives_free(dirs);
                        free(tdir);
                        free(dec);
                        lsi_session_set_status(session, 403);
                        lsi_session_end_resp(session);
                        return LSI_DENY;
                    }
                    if (late_rc == BC_CHALLENGE || late_rc == BC_REDIRECT || late_rc == BC_DENY) {
                        if (dirs_owned)
                            htaccess_directives_free(dirs);
                        free(tdir);
                        free(dec);
                        return LSI_DENY;
                    }
                }

                free(tdir);
                free(dec);
                if (dirs_owned) {
                    if (req_cache_store_or_deny(session, dirs) != LSI_OK)
                        return LSI_DENY;
                } else {
                    cache_bridge_state_t auth_st;
                    htaccess_collect_cache_state_active(session, dirs, &auth_st);
                    rctx->esi_enabled = auth_st.esi_enable_on ? 1 : 0;
                    rctx->esi_resolved = 1;
                    if (cache_bridge_state_has_esi(&auth_st))
                        rctx->esi_cache_veto = 1;
                    if (auth_st.esi_enable_on || cache_bridge_state_has_esi(&auth_st) ||
                        cache_bridge_state_should_disable_lookup(&auth_st) ||
                        rctx->esi_cache_veto || rctx->rewrite_cache_veto) {
                        if (cache_bridge_apply_veto_env(session, 1) != 0) {
                            lsi_session_set_status(session, 500);
                            lsi_session_end_resp(session);
                            return LSI_DENY;
                        }
                    }
                }
            }
        } else {
            free(orig_tdir);
            /* If OLS HSPS_FILE_MAP found NO matching vhost indexFiles entry in a
             * non-empty directory with Options -Indexes, deny autoindex/404 listing
             * with HTTP 403 (early URI_MAP already vetoed LSCache for unresolved
             * Options -Indexes directories so mod_cache cannot skip processFileMap). */
            if (rctx->indexes_state < 0) {
                lsi_log(session, LSI_LOG_DEBUG,
                        "mod_htaccess: directory listing denied by Options -Indexes");
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
        }
    }

    if (rctx && !rctx->nogzip_committed && rctx->nogzip_state != 0 &&
        static_uri_ready_for_handler(session)) {
        (void)htaccess_env_commit_nogzip(session, rctx);
    }
    return LSI_OK;
}

static int on_rcvd_resp_header(lsi_session_t *session)
{
    if (!session)
        return LSI_OK;

    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
    if (rctx)
        (void)htaccess_env_commit_nogzip(session, rctx);
    int cache_hit = response_is_local_lscache_hit(session);

    /* Capture upstream ESI and rewrite/LSCache opt-outs BEFORE exec_cache_bridge or Header
     * directives can overwrite X-LiteSpeed-Cache-Control! */
    int upstream_esi = 0;
    int pre_optout = 0;
    {
        if (!cache_hit)
            capture_upstream_lscache_policy(session, rctx, &upstream_esi, &pre_optout);
        int env_esi = 0;
        int env_optout = 0;
        inspect_session_cache_env(session, &env_esi, &env_optout);
        if (env_esi)
            upstream_esi = 1;
        if (env_optout)
            pre_optout = 1;
        if (rctx) {
            if (upstream_esi)
                rctx->esi_cache_veto = 1;
            if (pre_optout)
                rctx->rewrite_cache_veto = 1;
        }
    }

    htaccess_directive_t *directives = req_cache_get(session);
    int owned = 0;

    if (!directives) {
        int doc_root_len = 0;
        const char *doc_root = lsi_session_get_doc_root(session, &doc_root_len);
        int uri_len = 0;
        const char *uri = lsi_session_get_uri(session, &uri_len);
        if (doc_root && doc_root_len > 0 && uri && uri_len > 0) {
            char *target_dir = build_target_dir(doc_root, doc_root_len, uri, uri_len);
            if (target_dir) {
                int dw_err = 0;
                directives = htaccess_dirwalk_ex(session, doc_root, target_dir, &dw_err);
                free(target_dir);
                if (dw_err) {
                    htaccess_directives_free(directives);
                    directives = NULL;
                    pre_optout = 1;
                    if (rctx)
                        rctx->upstream_cache_veto = 1;
                } else {
                    owned = 1;
                }
            } else {
                pre_optout = 1;
                if (rctx)
                    rctx->upstream_cache_veto = 1;
            }
        }
    }

    cache_bridge_state_t active_state;
    cache_bridge_state_init(&active_state);
    int upstream_cc_optout = 0;
    int upstream_private = 0;
    htaccess_cc_snapshot_t orig_cc;
    int has_orig_cc_snap = 0;

    if (directives) {
        htaccess_collect_cache_state_active(session, directives, &active_state);
        if (rctx) {
            rctx->esi_enabled = active_state.esi_enable_on ? 1 : 0;
            rctx->esi_resolved = 1;
        }
        if (!pre_optout && !(rctx && rctx->rewrite_cache_veto)) {
            if (rewrite_native_inspect_cache_optout(session, directives,
                                                    dirs_top_rewrite_base(directives))) {
                pre_optout = 1;
                if (rctx)
                    rctx->rewrite_cache_veto = 1;
            }
        }
        if (!cache_hit) {
            exec_header_reset_shadow_session(session);
            /* Snapshot upstream Cache-Control BEFORE temporary policy evaluation so
             * mod_cache::createEntry() stores unedited headers and HITs never duplicate
             * or poison per-request Cache-Control edits. */
            int snap_ok = (htaccess_cc_snapshot_capture(session, &orig_cc) == 0);
            has_orig_cc_snap = 1;

            /* Capture upstream Cache-Control vetoes and privacy restriction BEFORE
             * Header directives mutate or unset Cache-Control / X-LiteSpeed-Cache-Control. */
            upstream_private = !snap_ok || htaccess_response_cache_control_is_private(session);
            upstream_cc_optout =
                !snap_ok || htaccess_response_cache_control_vetoes_store(session, &active_state);
            if (!snap_ok)
                pre_optout = 1;
            if (rctx) {
                if (upstream_private)
                    rctx->upstream_private_lock = 1;
                if (upstream_cc_optout)
                    rctx->upstream_cache_veto = 1;
            }

            if (snap_ok) {
                /* Resolve Cache-Control edits across top-level/<Files>/<FilesMatch>/<If> BEFORE
                 * cache_bridge_exec_state evaluates post-override Cache-Control preconditions. */
                htaccess_apply_cache_headers_active(session, directives,
                                                    HTACCESS_CACHE_WALK_HDR_CACHE_CONTROL);
                if (!pre_optout && !upstream_cc_optout &&
                    !(rctx && (rctx->rewrite_cache_veto || rctx->upstream_cache_veto))) {
                    cache_bridge_exec_state(session, &active_state);
                }
                /* Apply mod_cache X-LiteSpeed-* Header overrides across
                 * top-level/<Files>/<FilesMatch>/<If> BEFORE OLS mod_cache::createEntry
                 * (LSI_HOOK_LAST + 1). X-LiteSpeed-Cache stays at send time. */
                htaccess_apply_cache_headers_active(session, directives,
                                                    HTACCESS_CACHE_WALK_HDR_LITESPEED);
            }
        }
        if (rctx) {
            rctx->cache_bridge_applied = 1;
            if (cache_hit)
                rctx->local_cache_hit = 1;
            else
                rctx->rcvd_cache_headers_applied = 1;
        }
    } else if (!cache_hit) {
        upstream_private = htaccess_response_cache_control_is_private(session);
        upstream_cc_optout = htaccess_response_cache_control_vetoes_store(session, NULL);
        if (rctx) {
            if (upstream_private)
                rctx->upstream_private_lock = 1;
            if (upstream_cc_optout)
                rctx->upstream_cache_veto = 1;
        }
    }

    int resp_cc_optout = cache_hit ? 0
                                   : htaccess_response_cache_control_vetoes_store(
                                         session, directives ? &active_state : NULL);
    int guard_rc = enforce_lscache_esi_and_vb_guard(
        session, rctx, directives, 1, directives ? &active_state : NULL, upstream_esi,
        pre_optout || upstream_cc_optout || resp_cc_optout);

    int restore_rc = 0;
    if (has_orig_cc_snap) {
        int vb_locked = (rctx && (rctx->vb_response_lock || rctx->vb_eval.active ||
                                  rctx->ai_eval.vary_sig_headers)) ||
                        (directives && verified_bot_is_active(directives));
        restore_rc =
            htaccess_cc_snapshot_restore_and_free(session, &orig_cc, guard_rc == 0 && !vb_locked);
        exec_header_reset_shadow_session(session);
    }

    if (owned && directives)
        htaccess_directives_free(directives);

    if (guard_rc != 0 || restore_rc != 0) {
        if (rctx) {
            rctx->drop_resp_body = 1;
            rctx->ai_self_responded = 1;
        }
        lsi_session_set_status(session, 500);
        lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
        (void)lsi_session_suppress_resp_body(session, &MNAME);
        return LSI_ERROR;
    }
    return LSI_OK;
}

/* ------------------------------------------------------------------ */
/*  Response-phase hook callback (19.3)                                */
/* ------------------------------------------------------------------ */

/**
 * on_send_resp_header — called at LSI_HKPT_SEND_RESP_HEADER.
 *
 * Flow:
 * 1. Get doc_root and URI, build target directory
 * 2. Call DirWalker to get merged directives
 * 3. Extract filename from URI for FilesMatch
 * 4. Execute response-phase directives:
 *    a. Header / RequestHeader directives
 *    b. FilesMatch conditional blocks
 *    c. Expires directives
 *    d. ErrorDocument directives
 * 5. Free directives and return
 */
static int on_send_resp_header(lsi_session_t *session)
{
    /* v2.6.0: Opt-in HTTP 401/403/404 response error trigger tracking +
     * X-LiteHTTPD-Challenge diagnostic header. Runs before directive lookup
     * so upstream/static 404s are always recorded and 200 OK incurs zero SHM writes. */
    {
        htaccess_req_ctx_t *rctx_resp = htaccess_req_ctx_get(session, 0);
        if (rctx_resp) {
            (void)htaccess_env_commit_nogzip(session, rctx_resp);
            if (rctx_resp->challenge_fail_limit > 0 && !rctx_resp->challenge_self_denied &&
                rctx_resp->challenge_ip_key[0]) {
                int st = lsi_session_get_status(session);
                if (st == 401 || st == 403 || st == 404) {
                    (void)shm_atomic_http_fail_inc(rctx_resp->challenge_ip_key, time(NULL),
                                                   rctx_resp->challenge_fail_window, NULL);
                }
            }
            if (rctx_resp->challenge_debug_reason[0]) {
                lsi_session_set_resp_header(session, "X-LiteHTTPD-Challenge", 21,
                                            rctx_resp->challenge_debug_reason,
                                            (int)strlen(rctx_resp->challenge_debug_reason));
            }
        }
    }

    int uri_len = 0;
    const char *uri = lsi_session_get_uri(session, &uri_len);
    if (!uri || uri_len <= 0)
        return LSI_OK;

    /* Reset per-session Header shadow table before response-phase Header pass */
    exec_header_reset_shadow_session(session);

    /* Try cached directives from URI_MAP phase first (per-session LSI_DATA_HTTP) */
    htaccess_directive_t *directives = req_cache_get(session);
    int cached = (directives != NULL);

    if (!directives) {
        int doc_root_len = 0;
        const char *doc_root = lsi_session_get_doc_root(session, &doc_root_len);
        if (!doc_root || doc_root_len <= 0)
            return LSI_OK;

        /* Cache miss — build target dir and do full dirwalk */
        char *target_dir = build_target_dir(doc_root, doc_root_len, uri, uri_len);
        if (!target_dir)
            return LSI_OK;
        int dw_err = 0;
        directives = htaccess_dirwalk_ex(session, doc_root, target_dir, &dw_err);
        free(target_dir);
        if (dw_err) {
            htaccess_directives_free(directives);
            return LSI_OK;
        }
    }

    if (!directives) {
        /* Preserve VerifiedBot & LSCache veto response guards even if an internal rewrite
         * transitioned into a directory with zero directives! */
        htaccess_req_ctx_t *rctx_vb_empty = htaccess_req_ctx_get(session, 0);
        if (rctx_vb_empty && rctx_vb_empty->vb_response_lock) {
            if (exec_verified_bot_apply_resp_headers(session, &rctx_vb_empty->vb_eval) != 0) {
                rctx_vb_empty->drop_resp_body = 1;
                rctx_vb_empty->ai_self_responded = 1;
                lsi_session_set_status(session, 500);
                lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
                lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache",
                                            8);
                int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
                return (sup_rc == 0) ? LSI_OK : LSI_ERROR;
            }
        }
        if (rctx_vb_empty && (rctx_vb_empty->rewrite_cache_veto || rctx_vb_empty->esi_cache_veto)) {
            if (enforce_lscache_esi_and_vb_guard(session, rctx_vb_empty, NULL, 0, NULL, 0, 0) !=
                0) {
                rctx_vb_empty->drop_resp_body = 1;
                rctx_vb_empty->ai_self_responded = 1;
                lsi_session_set_status(session, 500);
                int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
                return (sup_rc == 0) ? LSI_OK : LSI_ERROR;
            }
        }
        return LSI_OK;
    }

    /* Extract filename for FilesMatch */
    const char *filename = htaccess_extract_filename(uri, uri_len);

    /* (a0-vb) VerifiedBot anti-cache-poisoning response headers & fail-closed guard. */
    if (verified_bot_is_active(directives)) {
        htaccess_req_ctx_t *rctx_vb = htaccess_req_ctx_get(session, 0);
        if (!rctx_vb || !rctx_vb->vb_eval.active || rctx_vb->vb_eval.eval_error) {
            if (rctx_vb) {
                rctx_vb->drop_resp_body = 1;
                rctx_vb->ai_self_responded = 1;
                rctx_vb->vb_eval.headers_applied = 1;
            }
            lsi_session_set_status(session, 500);
            lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
            int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
            if (cached)
                req_cache_clear(session);
            else
                htaccess_directives_free(directives);
            return (sup_rc == 0) ? LSI_OK : LSI_ERROR;
        }
        (void)exec_verified_bot_apply_resp_headers(session, &rctx_vb->vb_eval);
    }

    /* (a0) AIPolicy declarative response headers (tri-state Content-Signal,
     * lossless deduplicated RSL Link, and Vary: User-Agent merge). Runs BEFORE
     * explicit Header directives so operators can still intentionally override.
     * Fails closed (HTTP 500 + body suppression) if AIPolicy directives are in scope
     * without a completed URI_MAP evaluation context or if evaluation errored. */
    if (ai_policy_has_any_directive(directives)) {
        htaccess_req_ctx_t *rctx_ai = htaccess_req_ctx_get(session, 0);
        if (!rctx_ai || !rctx_ai->ai_eval.active || rctx_ai->ai_eval.eval_error) {
            if (rctx_ai) {
                rctx_ai->drop_resp_body = 1;
                rctx_ai->ai_self_responded = 1;
                rctx_ai->ai_headers_applied = 1;
            }
            lsi_session_set_status(session, 500);
            lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
            int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
            if (cached)
                req_cache_clear(session);
            else
                htaccess_directives_free(directives);
            return (sup_rc == 0) ? LSI_OK : LSI_ERROR;
        }
        if (!rctx_ai->ai_headers_applied) {
            exec_ai_policy_apply_resp_headers(session, &rctx_ai->ai_eval);
            rctx_ai->ai_headers_applied = 1;
        }
    }

    /* (a0-cache) LSCache bridge runs BEFORE explicit Header / <Files> / <If>
     * directives so operators can intentionally override X-LiteSpeed-Cache-Control
     * via Header set/unset, while anti-cache-poisoning locks at the end still win.
     * Skip if already applied in on_rcvd_resp_header for this URI_MAP pass. */
    int send_cache_hit = response_is_local_lscache_hit(session);
    int send_upstream_esi = 0;
    int send_pre_cc_optout = 0;
    cache_bridge_state_t send_active_state;
    int has_send_active_state = 0;
    {
        htaccess_req_ctx_t *rctx_cb = htaccess_req_ctx_get(session, 1);
        if (send_cache_hit && rctx_cb) {
            rctx_cb->cache_bridge_applied = 1;
            rctx_cb->local_cache_hit = 1;
        }
        if ((!rctx_cb || !rctx_cb->cache_bridge_applied) && !send_cache_hit) {
            htaccess_collect_cache_state_active(session, directives, &send_active_state);
            has_send_active_state = 1;
            capture_upstream_lscache_policy(session, rctx_cb, &send_upstream_esi,
                                            &send_pre_cc_optout);
            if (rctx_cb && htaccess_response_cache_control_is_private(session))
                rctx_cb->upstream_private_lock = 1;
            if (htaccess_response_cache_control_vetoes_store(session, &send_active_state)) {
                send_pre_cc_optout = 1;
                if (rctx_cb)
                    rctx_cb->upstream_cache_veto = 1;
            }
            if (!send_pre_cc_optout && !(rctx_cb && rctx_cb->rewrite_cache_veto) &&
                rewrite_native_inspect_cache_optout(session, directives,
                                                    dirs_top_rewrite_base(directives))) {
                send_pre_cc_optout = 1;
                if (rctx_cb)
                    rctx_cb->rewrite_cache_veto = 1;
            }
            htaccess_cc_snapshot_t send_orig_cc;
            if (htaccess_cc_snapshot_capture(session, &send_orig_cc) == 0) {
                htaccess_apply_cache_headers_active(session, directives,
                                                    HTACCESS_CACHE_WALK_HDR_CACHE_CONTROL);
                if (!send_pre_cc_optout &&
                    !(rctx_cb && (rctx_cb->rewrite_cache_veto || rctx_cb->upstream_cache_veto))) {
                    cache_bridge_exec_state(session, &send_active_state);
                }
                htaccess_apply_cache_headers_active(session, directives,
                                                    HTACCESS_CACHE_WALK_HDR_LITESPEED);
                if (htaccess_cc_snapshot_restore_and_free(session, &send_orig_cc, 1) != 0) {
                    send_pre_cc_optout = 1;
                    if (rctx_cb) {
                        rctx_cb->upstream_cache_veto = 1;
                        rctx_cb->upstream_private_lock = 1;
                    }
                }
            } else {
                send_pre_cc_optout = 1;
                if (rctx_cb) {
                    rctx_cb->upstream_cache_veto = 1;
                    rctx_cb->upstream_private_lock = 1;
                }
                htaccess_cc_snapshot_restore_and_free(session, &send_orig_cc, 0);
            }
            exec_header_reset_shadow_session(session);
            if (rctx_cb) {
                rctx_cb->cache_bridge_applied = 1;
                rctx_cb->rcvd_cache_headers_applied = 1;
            }
        }
    }

    /* (a) Response Header directives (RequestHeader now in request-phase hook) */
    htaccess_req_ctx_t *rctx_hdr = htaccess_req_ctx_get(session, 0);
    const htaccess_directive_t *dir;
    for (dir = directives; dir != NULL; dir = dir->next) {
        int hdr_rc = LSI_OK;
        const char *type_name = directive_type_str(dir->type);
        if (!htaccess_is_header_directive(dir->type))
            continue;
        if (cache_bridge_should_skip_send_header(
                rctx_hdr ? rctx_hdr->rcvd_cache_headers_applied : 0,
                send_cache_hit || (rctx_hdr && rctx_hdr->local_cache_hit), dir->name)) {
            continue;
        }
        hdr_rc = exec_header(session, dir);
        if (hdr_rc == LSI_OK)
            log_directive_ok(session, dir, type_name);
        else
            log_directive_fail(session, dir, type_name, "header error");
    }

    /* (a2) Files blocks — glob & segment filename match */
    for (dir = directives; dir != NULL; dir = dir->next) {
        if (dir->type == DIR_FILES && dir->name) {
            if (htaccess_uri_matches_files_pattern(dir->name, uri, uri_len)) {
                eval_directive_list_with_if(session, dir->data.files.children,
                                            exec_if_child_response);
            }
        }
    }

    /* (b) FilesMatch conditional blocks */
    for (dir = directives; dir != NULL; dir = dir->next) {
        if (dir->type != DIR_FILES_MATCH)
            continue;
        int fm_rc = exec_files_match(session, dir, filename);
        if (fm_rc > 0) {
            log_directive_ok(session, dir, "FilesMatch");
            /* Nested If chains already executed inside exec_files_match
             * in original directive order via dispatch_child */
        } else if (fm_rc < 0) {
            log_directive_fail(session, dir, "FilesMatch", "pattern match error");
        }
        /* fm_rc == 0: no match, skip */
    }

    /* (c) AddType / ForceType / AddEncoding / AddCharset
     * Must run BEFORE Expires so ExpiresByType matches the correct MIME type */

    /* (c0) DefaultType — set Content-Type only if none exists yet */
    for (dir = directives; dir != NULL; dir = dir->next) {
        if (dir->type == DIR_DEFAULT_TYPE && dir->value) {
            int ct_len = 0;
            const char *ct = lsi_session_get_resp_content_type(session, &ct_len);
            if (!ct || ct_len == 0) {
                lsi_session_set_resp_content_type(session, dir->value, (int)strlen(dir->value));
                log_directive_ok(session, dir, "DefaultType");
            }
            break; /* singleton */
        }
    }

    /* (c1) RemoveType — clear Content-Type for matched extensions.
     * Runs BEFORE AddType so subdirectory RemoveType cancels parent AddType. */
    for (dir = directives; dir != NULL; dir = dir->next) {
        if (dir->type == DIR_REMOVE_TYPE && dir->value && filename) {
            const char *dot = strrchr(filename, '.');
            if (dot) {
                char *exts_copy = strdup(dir->value);
                if (exts_copy) {
                    char *saveptr = NULL;
                    char *ext = strtok_r(exts_copy, " \t", &saveptr);
                    while (ext) {
                        /* Normalize: compare with or without leading dot */
                        const char *cmp = ext;
                        if (cmp[0] == '.')
                            cmp++;
                        if (dot[1] && strcasecmp(dot + 1, cmp) == 0) {
                            lsi_session_remove_resp_header(session, "Content-Type", 12);
                            log_directive_ok(session, dir, "RemoveType");
                            break;
                        }
                        ext = strtok_r(NULL, " \t", &saveptr);
                    }
                    free(exts_copy);
                }
            }
        }
    }

    /* (c2) AddType / ForceType / AddEncoding / AddCharset */
    for (dir = directives; dir != NULL; dir = dir->next) {
        switch (dir->type) {
        case DIR_ADD_TYPE:
            exec_add_type(session, dir, filename);
            break;
        case DIR_FORCE_TYPE:
            exec_force_type(session, dir);
            break;
        case DIR_ADD_ENCODING:
            exec_add_encoding(session, dir, filename);
            break;
        case DIR_ADD_CHARSET:
            exec_add_charset(session, dir, filename);
            break;
        default:
            break;
        }
    }

    /* (c2) AddDefaultCharset — append charset to text/ responses */
    /* Case-insensitive search for "charset=" in Content-Type */
    for (dir = directives; dir != NULL; dir = dir->next) {
        if (dir->type == DIR_ADD_DEFAULT_CHARSET && dir->value) {
            if (strcasecmp(dir->value, "Off") == 0)
                break; /* explicitly disabled */
            int ct_len = 0;
            const char *ct = lsi_session_get_resp_content_type(session, &ct_len);
            /* Only apply to text/ without existing charset */
            /* Check if charset= already present (case-insensitive) */
            if (ct && ct_len > 5 && strncasecmp(ct, "text/", 5) == 0) {
                int has_charset = 0;
                for (int j = 0; j < ct_len - 7; j++) {
                    if (strncasecmp(ct + j, "charset=", 8) == 0) {
                        has_charset = 1;
                        break;
                    }
                }
                if (!has_charset) {
                    char buf[256];
                    int n = snprintf(buf, sizeof(buf), "%.*s; charset=%s", ct_len, ct, dir->value);
                    if (n > 0 && n < (int)sizeof(buf)) {
                        lsi_session_set_resp_content_type(session, buf, n);
                        log_directive_ok(session, dir, "AddDefaultCharset");
                    }
                }
            }
            break; /* singleton */
        }
    }

    /* (d) If/ElseIf/Else conditional blocks — response-phase children.
     * Must run BEFORE Expires so ForceType/DefaultType inside <If> blocks
     * take effect before ExpiresByType matches Content-Type. */
    {
        const htaccess_directive_t *scan = directives;
        while (scan) {
            if (scan->type == DIR_IF) {
                if (eval_if_chain(session, &scan, exec_if_child_response) < 0) {
                    htaccess_req_ctx_t *rctx_if_err = htaccess_req_ctx_get(session, 0);
                    if (rctx_if_err) {
                        rctx_if_err->drop_resp_body = 1;
                        rctx_if_err->ai_self_responded = 1;
                    }
                    lsi_session_set_status(session, 500);
                    lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store",
                                                17);
                    lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25,
                                                "no-cache", 8);
                    int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
                    if (cached)
                        req_cache_clear(session);
                    else
                        htaccess_directives_free(directives);
                    return (sup_rc == 0) ? LSI_OK : LSI_ERROR;
                }
            } else {
                scan = scan->next;
            }
        }
    }

    /* (e) Expires directives — Content-Type now reflects AddType/ForceType
     * AND any conditional type changes from <If> blocks above */
    int ct_iov_len = 0;
    const char *content_type = NULL;
    char ct_buf[256];
    if (g_api && g_api->get_resp_header) {
        /* Try dedicated Content-Type API first for OLS engine types */
        struct iovec ct_iov[1];
        int ct_count = g_api->get_resp_header((const lsi_session_t *)session,
                                              LSI_RSPHDR_CONTENT_TYPE, NULL, 0, ct_iov, 1);
        if (ct_count > 0 && ct_iov[0].iov_len > 0) {
            /* iov data is NOT null-terminated — copy to buffer */
            ct_iov_len = (int)ct_iov[0].iov_len;
            if (ct_iov_len >= (int)sizeof(ct_buf))
                ct_iov_len = (int)sizeof(ct_buf) - 1;
            memcpy(ct_buf, ct_iov[0].iov_base, ct_iov_len);
            ct_buf[ct_iov_len] = '\0';
            content_type = ct_buf;
        }
    }
    if (!content_type)
        content_type = lsi_session_get_resp_content_type(session, &ct_iov_len);
    if (!content_type)
        content_type = "application/octet-stream";

    /* If ESI filtering will rewrite this HTML response body, remove any
     * upstream/static Content-Length so OLS switches cleanly to chunked
     * framing instead of truncating or hanging keep-alive connections. */
    htaccess_req_ctx_t *rctx_fin = htaccess_req_ctx_get(session, 0);
    if (resolve_esi_enabled(session, rctx_fin, directives)) {
        int ce_len = 0;
        const char *ce =
            lsi_session_get_resp_header_by_name(session, "Content-Encoding", 16, &ce_len);
        if (ce_len < 0 || ct_iov_len < 0) {
            if (rctx_fin) {
                rctx_fin->drop_resp_body = 1;
                rctx_fin->ai_self_responded = 1;
            }
            lsi_session_set_status(session, 500);
            int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
            if (cached)
                req_cache_clear(session);
            else
                htaccess_directives_free(directives);
            return (sup_rc == 0) ? LSI_OK : LSI_ERROR;
        }
        int ct_len_check = ct_iov_len > 0 ? ct_iov_len : (int)strlen(content_type);
        if (esi_should_process(content_type, ct_len_check, ce, ce_len)) {
            lsi_session_remove_resp_header(session, "Content-Length", 14);
        }
    }

    exec_expires(session, directives, content_type);

    /* Post-directive & post-Expires/CacheEnable anti-cache-poisoning lock:
     * Header unset/set Vary, Header set Cache-Control, Expires*, or CacheEnable
     * MUST NOT strip required Vary tokens or make VerifiedBot / AIPolicyVerify
     * responses shared-cacheable across distinct nonces or client CIDRs. */
    {
        if (rctx_fin) {
            int fin_rc = 0;
            if (rctx_fin->vb_response_lock || rctx_fin->vb_eval.active ||
                rctx_fin->ai_eval.vary_sig_headers) {
                rctx_fin->vb_eval.active = 1;
                fin_rc = exec_verified_bot_apply_resp_headers(session, &rctx_fin->vb_eval);
            } else if (rctx_fin->ai_eval.active && !rctx_fin->ai_eval.eval_error &&
                       rctx_fin->ai_eval.has_non_allow_action) {
                static const char *const vary_ua[] = {"User-Agent"};
                fin_rc = htaccess_merge_vary_tokens(session, vary_ua, 1);
            }
            if (fin_rc != 0) {
                rctx_fin->drop_resp_body = 1;
                rctx_fin->ai_self_responded = 1;
                lsi_session_set_status(session, 500);
                lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
                lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache",
                                            8);
                int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
                if (cached)
                    req_cache_clear(session);
                else
                    htaccess_directives_free(directives);
                return (sup_rc == 0) ? LSI_OK : LSI_ERROR;
            }
        }
        int send_cc_optout = 0;
        if (!send_cache_hit) {
            if (!has_send_active_state) {
                htaccess_collect_cache_state_active(session, directives, &send_active_state);
                has_send_active_state = 1;
            }
            send_cc_optout = send_pre_cc_optout || htaccess_response_cache_control_vetoes_store(
                                                       session, &send_active_state);
        }
        if (enforce_lscache_esi_and_vb_guard(session, rctx_fin, directives, 0,
                                             has_send_active_state ? &send_active_state : NULL,
                                             send_upstream_esi, send_cc_optout) != 0) {
            if (rctx_fin) {
                rctx_fin->drop_resp_body = 1;
                rctx_fin->ai_self_responded = 1;
            }
            lsi_session_set_status(session, 500);
            int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
            if (cached)
                req_cache_clear(session);
            else
                htaccess_directives_free(directives);
            return (sup_rc == 0) ? LSI_OK : LSI_ERROR;
        }
    }

    /* (f) ErrorDocument directives.
     * Skip when AIPolicy already emitted a machine-readable 402/403 JSON + RSL
     * Link response so ErrorDocument 402/403 cannot overwrite status or body. */
    {
        htaccess_req_ctx_t *rctx_ed = htaccess_req_ctx_get(session, 0);
        if (!rctx_ed || !rctx_ed->ai_self_responded) {
            for (dir = directives; dir != NULL; dir = dir->next) {
                if (dir->type != DIR_ERROR_DOCUMENT)
                    continue;
                int ed_rc = exec_error_document(session, dir);
                if (ed_rc == 0)
                    log_directive_ok(session, dir, "ErrorDocument");
                else if (ed_rc < 0)
                    log_directive_fail(session, dir, "ErrorDocument",
                                       "error document processing failed");
            }
        }
    }

    /* (g) AddHandler / SetHandler / RemoveHandler / Action (no-op stubs) */
    for (dir = directives; dir != NULL; dir = dir->next) {
        if (dir->type == DIR_ADD_HANDLER)
            exec_add_handler(session, dir);
        else if (dir->type == DIR_SET_HANDLER)
            exec_set_handler(session, dir);
        else if (dir->type == DIR_REMOVE_HANDLER)
            lsi_log(session, LSI_LOG_DEBUG,
                    "mod_htaccess: RemoveHandler parsed but OLS uses scriptHandler config (no-op)");
        else if (dir->type == DIR_ACTION)
            lsi_log(session, LSI_LOG_DEBUG,
                    "mod_htaccess: Action directive not supported by OLS (no-op)");
    }

    /* Free directives — if from per-request ctx, clear directives (preserving
     * ctx->esi_enabled and ctx->esi_ctx for body filter hooks); else free directly */
    if (cached)
        req_cache_clear(session);
    else
        htaccess_directives_free(directives);
    return LSI_OK;
}
