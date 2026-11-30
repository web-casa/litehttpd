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
#include "htaccess_exec_auth.h"
#include "htaccess_exec_handler.h"
#include "htaccess_exec_dirindex.h"
#include "htaccess_exec_forcetype.h"
#include "htaccess_exec_encoding.h"
#include "htaccess_expr.h"
#include "htaccess_metrics.h"
#include "litehttpd_rs.h"
#include "htaccess_regex.h"
#include "htaccess_req_ctx.h"

#include <ctype.h>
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

/* ------------------------------------------------------------------ */
/*  Per-request directive & state helpers (backed by LSI_DATA_HTTP)    */
/* ------------------------------------------------------------------ */

static int dirs_have_esi_enable(const htaccess_directive_t *dirs)
{
    int esi_on = 0;
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_ESI_ENABLE && d->value)
            esi_on = (strcmp(d->value, "on") == 0);
    }
    return esi_on;
}

static void req_cache_store(lsi_session_t *session, htaccess_directive_t *dirs)
{
    htaccess_req_ctx_t *ctx = htaccess_req_ctx_get(session, 1);
    if (!ctx) {
        htaccess_directives_free(dirs);
        return;
    }
    htaccess_req_ctx_set_directives(ctx, dirs);
    ctx->esi_enabled = dirs_have_esi_enable(dirs);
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
static int on_http_begin(lsi_session_t *session);
static int on_send_resp_header(lsi_session_t *session);

/* OLS hook callbacks receive lsi_param_t*, extract session from it */
static int on_uri_map_hook(lsi_param_t *param)
{
    return on_uri_map((lsi_session_t *)param->session);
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

/* One-time gate per request: the directory opted in via EsiEnable AND the
 * response is untransformed text/html (esi_should_process also rejects
 * compressed bodies). */
static int esi_gate_check(lsi_session_t *session, htaccess_req_ctx_t *rctx)
{
    if (!rctx)
        return 0;

    int esi_on = rctx->esi_enabled;
    if (!esi_on && rctx->directives)
        esi_on = dirs_have_esi_enable(rctx->directives);
    if (!esi_on)
        return 0;

    int ct_len = 0;
    const char *ct = NULL;
    char ct_buf[256];
    if (g_api && g_api->get_resp_header) {
        struct iovec iov[1];
        int n = g_api->get_resp_header((const lsi_session_t *)session, LSI_RSPHDR_CONTENT_TYPE,
                                       NULL, 0, iov, 1);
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

int on_recv_resp_body_esi_hook(lsi_param_t *param)
{
    lsi_session_t *session = (lsi_session_t *)param->session;
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
    if (!rctx)
        return ht_stream_write(param, (const char *)param->ptr1, param->len1);

    /* First body chunk for this session? Evaluate the gate once, then engage or bypass. */
    if (!rctx->esi_initialized) {
        rctx->esi_initialized = 1;
        if (esi_gate_check(session, rctx)) {
            int dr_len = 0;
            const char *dr = lsi_session_get_doc_root(session, &dr_len);
            rctx->esi_ctx = (esi_ctx_t *)malloc(sizeof(esi_ctx_t));
            if (rctx->esi_ctx) {
                esi_ctx_init(rctx->esi_ctx, dr, (size_t)(dr_len > 0 ? dr_len : 0));
                rctx->esi_ctx->subrequest = rctx->esi_subrequest;
                rctx->esi_bypass = 0;
                LHT_METRICS_INC(esi_responses_total);
            } else {
                rctx->esi_bypass = 1; /* OOM: pass through unchanged */
            }
        } else {
            rctx->esi_bypass = 1;
        }
    }

    if (rctx->esi_bypass || !rctx->esi_ctx)
        return ht_stream_write(param, (const char *)param->ptr1, param->len1);

    if (param->flag_in & LSI_CBFI_EOF) {
        int fr = esi_flush_parked(param, rctx);
        if (fr == 0)
            return 0;
        if (fr < 0) {
            esi_finish_request(rctx);
            return -1;
        }

        char *out = NULL;
        size_t out_len = 0;
        esi_process(rctx->esi_ctx, (const char *)param->ptr1, (size_t)param->len1, &out, &out_len);

        if (rctx->esi_ctx->dyn_holding) {
            esi_ctx_t *c = rctx->esi_ctx;
            if (esi_dyn_hold_append(c, out, out_len) == 0) {
                char *fin_out = NULL;
                size_t fin_len = 0;
                esi_finish(c, &fin_out, &fin_len); /* flush held-back partial tags */
                int fin_appended = (esi_dyn_hold_append(c, fin_out, fin_len) == 0);

                esi_dyn_join(param, rctx);

                if (c->dyn_hold_len > 0)
                    (void)ht_stream_write(param, c->dyn_hold, (int)c->dyn_hold_len);
                if (!fin_appended && fin_len > 0 && fin_out)
                    (void)ht_stream_write(param, fin_out, (int)fin_len);
                ht_stream_write(param, NULL, 0); /* end of stream */
                esi_finish_request(rctx);
                return param->len1;
            }
            /* Overflow/OOM appending final chunk: exit hold mode, flush held
             * bytes (with unresolved placeholders stripped), then fall through
             * to normal EOF path for `out` + `esi_finish`. */
            c->dyn_holding = 0;
            if (c->dyn_hold && c->dyn_hold_len > 0) {
                esi_dyn_strip_remaining(c);
                if (c->dyn_hold_len > 0) {
                    int hw = ht_stream_write(param, c->dyn_hold, (int)c->dyn_hold_len);
                    if (hw < 0) {
                        esi_finish_request(rctx);
                        return -1;
                    }
                    if ((size_t)hw < c->dyn_hold_len) {
                        if (esi_park_two(c, c->dyn_hold + hw, c->dyn_hold_len - (size_t)hw, out,
                                         out_len) == 0 &&
                            param->flag_out) {
                            *param->flag_out |= LSI_CBFO_BUFFERED;
                        }
                        c->dyn_hold_len = 0;
                        return param->len1;
                    }
                }
                c->dyn_hold_len = 0;
            }
        }

        int written = 0;
        if (out_len > 0)
            written = ht_stream_write(param, out, (int)out_len);
        if (written < 0) {
            esi_finish_request(rctx);
            return -1;
        }
        if ((size_t)written == out_len) {
            esi_finish(rctx->esi_ctx, &out, &out_len);
            if (out_len > 0)
                written = ht_stream_write(param, out, (int)out_len);
            else
                written = 0;
            if (written < 0) {
                esi_finish_request(rctx);
                return -1;
            }
            if ((size_t)written == out_len) {
                ht_stream_write(param, NULL, 0); /* end of stream */
                esi_finish_request(rctx);
                return param->len1;
            }
        }
        if (out_len > (size_t)written) {
            size_t off = (size_t)written;
            size_t rest = out_len - off;
            if (esi_park_bytes(rctx->esi_ctx, out + off, rest) == 0 && param->flag_out) {
                *param->flag_out |= LSI_CBFO_BUFFERED;
            }
        }
        return param->len1;
    }

    {
        int fr = esi_flush_parked(param, rctx);
        if (fr == 0)
            return 0; /* parked output still blocked; ask OLS to re-deliver chunk */
        if (fr < 0) {
            esi_finish_request(rctx);
            return -1;
        }
    }

    char *out = NULL;
    size_t out_len = 0;
    esi_process(rctx->esi_ctx, (const char *)param->ptr1, (size_t)param->len1, &out, &out_len);

    if (rctx->esi_ctx->dyn_holding) {
        esi_ctx_t *c = rctx->esi_ctx;
        if (out_len == 0)
            return param->len1; /* chunk produced no bytes yet; stay in hold mode */
        if (esi_dyn_hold_append(c, out, out_len) == 0)
            return param->len1; /* held; joined at EOF */
        /* Buffer limit reached or OOM: leave hold mode, flush held bytes with
         * backpressure preservation, then emit current `out`. */
        c->dyn_holding = 0;
        if (c->dyn_hold && c->dyn_hold_len > 0) {
            esi_dyn_strip_remaining(c);
            if (c->dyn_hold_len > 0) {
                int hw = ht_stream_write(param, c->dyn_hold, (int)c->dyn_hold_len);
                if (hw < 0) {
                    esi_finish_request(rctx);
                    return -1;
                }
                if ((size_t)hw < c->dyn_hold_len) {
                    if (esi_park_two(c, c->dyn_hold + hw, c->dyn_hold_len - (size_t)hw, out,
                                     out_len) == 0 &&
                        param->flag_out) {
                        *param->flag_out |= LSI_CBFO_BUFFERED;
                    }
                    c->dyn_hold_len = 0;
                    return param->len1;
                }
            }
            c->dyn_hold_len = 0;
        }
    }

    if (out_len == 0)
        return param->len1; /* nothing to emit yet (held back) */

    int written = ht_stream_write(param, out, (int)out_len);
    if (written < 0) {
        esi_finish_request(rctx);
        return -1;
    }
    if ((size_t)written < out_len) {
        size_t rest = out_len - (size_t)written;
        if (esi_park_bytes(rctx->esi_ctx, out + written, rest) == 0 && param->flag_out) {
            *param->flag_out |= LSI_CBFO_BUFFERED;
        }
    }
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

    if (!rctx->esi_bypass && rctx->esi_ctx &&
        (param->hook_chain != NULL || ht_stream_write_test_fn != NULL)) {
        if (esi_flush_parked(param, rctx) < 0) {
            esi_finish_request(rctx);
            return LSI_OK;
        }
        char *out = NULL;
        size_t out_len = 0;
        esi_finish(rctx->esi_ctx, &out, &out_len);
        if (rctx->esi_ctx->dyn_holding) {
            esi_ctx_t *c = rctx->esi_ctx;
            int appended = (esi_dyn_hold_append(c, out, out_len) == 0);
            esi_dyn_join(param, rctx);
            if (c->dyn_hold_len > 0)
                (void)ht_stream_write(param, c->dyn_hold, (int)c->dyn_hold_len);
            if (!appended && out_len > 0 && out)
                (void)ht_stream_write(param, out, (int)out_len);
        } else if (out_len > 0) {
            (void)ht_stream_write(param, out, (int)out_len);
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
    if (rctx)
        htaccess_req_ctx_reset_for_uri_map(rctx);
    req_cache_store(session, dirs);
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

static lsi_serverhook_t server_hooks[] = {
    /* URI_MAP early pass: SecRuleEngine bridge — must run before
     * modsecurity-ls (LSI_HOOK_NORMAL) to win the env race */
    {LSI_HKPT_URI_MAP, on_uri_map_early_hook, LSI_HOOK_EARLY, LSI_FLAG_ENABLED},
    /* URI_MAP: ACL, redirects, PHP config, env vars, RequestHeader, brute force */
    {LSI_HKPT_URI_MAP, on_uri_map_hook, MOD_HTACCESS_HOOK_PRIORITY, LSI_FLAG_ENABLED},
    /* HTTP_BEGIN: ErrorDocument local-path (internal redirect on error status) */
    {LSI_HKPT_HTTP_BEGIN, on_http_begin_hook, MOD_HTACCESS_HOOK_PRIORITY, LSI_FLAG_ENABLED},
    /* SEND_RESP_HEADER: response headers, expires, AddType/ForceType, HTTP error telemetry */
    {LSI_HKPT_SEND_RESP_HEADER, on_send_resp_header_hook, MOD_HTACCESS_HOOK_PRIORITY,
     LSI_FLAG_ENABLED},
    /* ESI: response body stream filter — per-chunk transform + final flush */
    {LSI_HKPT_RECV_RESP_BODY, on_recv_resp_body_esi_hook, MOD_HTACCESS_HOOK_PRIORITY,
     LSI_FLAG_ENABLED},
    {LSI_HKPT_RCVD_RESP_BODY, on_rcvd_resp_body_esi_hook, MOD_HTACCESS_HOOK_PRIORITY,
     LSI_FLAG_ENABLED},
    /* HTTP_END: early idempotent inflight release (LSI_DATA_HTTP release is disconnect net) */
    {LSI_HKPT_HTTP_END, on_http_end_hook, MOD_HTACCESS_HOOK_PRIORITY, LSI_FLAG_ENABLED},
    /* MAIN_ATEXIT: cleanup cache and SHM */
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
 * <Files> pattern (using Apache-compatible fnmatch glob matching).
 * Prevents PATH_INFO (/wp-config.php/extra) and trailing-slash (/secret.txt/)
 * bypasses.
 */
static int uri_matches_files_pattern(const char *pattern, const char *uri, int uri_len)
{
    if (!pattern || !uri || uri_len <= 0)
        return 0;
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    int plain_len = q ? (int)(q - uri) : uri_len;

    char seg[1024];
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
        if (fnmatch(pattern, seg, 0) == 0)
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

static const char *extract_filename(const char *uri, int uri_len)
{
    static __thread char fnbuf[1024];
    fnbuf[0] = '\0';
    if (!uri || uri_len <= 0)
        return fnbuf;
    /* Strip query string and trailing slashes */
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    int end = q ? (int)(q - uri) : uri_len;
    while (end > 0 && uri[end - 1] == '/')
        end--;
    if (end <= 0)
        return fnbuf;
    int i = end;
    while (i > 0 && uri[i - 1] != '/')
        i--;
    int n = end - i;
    if (n < 0)
        n = 0;
    if (n > (int)sizeof(fnbuf) - 1)
        n = (int)sizeof(fnbuf) - 1;
    memcpy(fnbuf, uri + i, (size_t)n);
    fnbuf[n] = '\0';
    return fnbuf;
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
            (int)DIR_REQUIRE_INVALID + 1);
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
}

int mod_htaccess_cleanup(lsi_module_t *module)
{
    (void)module;
    rewrite_cache_cleanup();
    fm_regex_cache_cleanup();
    htre_thread_cleanup();
    bc_reset_secret_cache();
    auth_group_cache_clear();
    htaccess_cache_destroy();
    shm_destroy();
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

static int container_has_acl_or_auth(const htaccess_directive_t *children)
{
    for (const htaccess_directive_t *c = children; c; c = c->next) {
        if (is_modern_require_type(c->type) || is_auth_require_type(c->type) ||
            c->type == DIR_ORDER || c->type == DIR_ALLOW_FROM || c->type == DIR_DENY_FROM ||
            c->type == DIR_AUTH_TYPE || c->type == DIR_LIMIT || c->type == DIR_LIMIT_EXCEPT ||
            c->type == DIR_IF)
            return 1;
    }
    return 0;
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
static int container_acl_denies(const htaccess_directive_t *children, lsi_session_t *session,
                                const char *client_ip, const auth_cfg_t *parent_auth_cfg,
                                int *auth_failed_out)
{
    if (auth_failed_out)
        *auth_failed_out = 0;
    if (!children)
        return 0;

    auth_cfg_t local_cfg;
    auth_collect_config(children, parent_auth_cfg, &local_cfg);

    /* Evaluate nested <If> chains and <Limit>/<LimitExcept> containers first.
     * Note: adjacent <If> blocks are independent chains (only ElseIf/Else
     * attach to the preceding If). */
    const htaccess_directive_t *child = children;
    while (child) {
        if (child->type == DIR_IF) {
            int branch_taken = 0;
            const htaccess_directive_t *d = child;
            do {
                if (!branch_taken) {
                    int should_eval =
                        (d->type == DIR_ELSE)
                            ? 1
                            : (eval_expr(session, (htaccess_expr_t *)d->data.if_block.condition) >
                               0);
                    if (should_eval) {
                        branch_taken = 1;
                        if (container_acl_denies(d->data.if_block.children, session, client_ip,
                                                 &local_cfg, auth_failed_out))
                            return 1;
                    }
                }
                d = d->next;
            } while (d && (d->type == DIR_ELSEIF || d->type == DIR_ELSE));
            child = d;
            continue;
        }
        if (child->type == DIR_LIMIT || child->type == DIR_LIMIT_EXCEPT) {
            int mlen = 0;
            const char *meth = lsi_session_get_method(session, &mlen);
            if (meth && limit_should_exec(child, meth)) {
                if (container_acl_denies(child->data.limit.children, session, client_ip, &local_cfg,
                                         auth_failed_out))
                    return 1;
            }
        }
        child = child->next;
    }

    return eval_scope_acl_and_auth(session, children, client_ip, &local_cfg, auth_failed_out);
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

static int eval_if_chain(lsi_session_t *session, const htaccess_directive_t **cursor,
                         if_child_exec_fn exec_fn)
{
    const htaccess_directive_t *d = *cursor;
    int branch_taken = 0;
    int terminal = 0;

    /* First element is DIR_IF */
    if (d && d->type == DIR_IF) {
        htaccess_expr_t *expr = (htaccess_expr_t *)d->data.if_block.condition;
        if (eval_expr(session, expr) > 0) {
            branch_taken = 1;
            terminal = eval_directive_list_with_if(session, d->data.if_block.children, exec_fn);
        }
        d = d->next;
    }

    /* Consume subsequent ElseIf/Else ONLY (next DIR_IF starts a new chain) */
    while (d && (d->type == DIR_ELSEIF || d->type == DIR_ELSE)) {
        if (!branch_taken) {
            int should_eval =
                (d->type == DIR_ELSE)
                    ? 1
                    : (eval_expr(session, (htaccess_expr_t *)d->data.if_block.condition) > 0);
            if (should_eval) {
                branch_taken = 1;
                terminal = eval_directive_list_with_if(session, d->data.if_block.children, exec_fn);
            }
        }
        d = d->next;
    }

    *cursor = d;
    return terminal;
}

/**
 * Request-phase child executor for If/ElseIf/Else children.
 * Handles SetEnv, RequestHeader, PHP directives within conditional blocks.
 */
static int exec_if_child_request(lsi_session_t *session, const htaccess_directive_t *child)
{
    int rc;
    switch (child->type) {
    case DIR_SETENV:
        exec_setenv(session, child);
        return 0;
    case DIR_SETENVIF:
    case DIR_SETENVIF_NOCASE:
        exec_setenvif(session, child);
        return 0;
    case DIR_BROWSER_MATCH:
        exec_browser_match(session, child);
        return 0;
    case DIR_REQUEST_HEADER_SET:
    case DIR_REQUEST_HEADER_UNSET:
        exec_request_header(session, child);
        return 0;
    case DIR_PHP_VALUE:
        exec_php_value(session, child);
        return 0;
    case DIR_PHP_FLAG:
        exec_php_flag(session, child);
        return 0;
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

/**
 * Response-phase child executor for If/ElseIf/Else children.
 * Handles Header, ErrorDocument, and MIME directives within conditional blocks.
 */
static int exec_if_child_response(lsi_session_t *session, const htaccess_directive_t *child)
{
    switch (child->type) {
    case DIR_HEADER_SET:
    case DIR_HEADER_UNSET:
    case DIR_HEADER_APPEND:
    case DIR_HEADER_MERGE:
    case DIR_HEADER_ADD:
    case DIR_HEADER_ALWAYS_SET:
    case DIR_HEADER_ALWAYS_UNSET:
    case DIR_HEADER_ALWAYS_APPEND:
    case DIR_HEADER_ALWAYS_MERGE:
    case DIR_HEADER_ALWAYS_ADD:
    case DIR_HEADER_EDIT:
    case DIR_HEADER_EDIT_STAR:
    case DIR_HEADER_ALWAYS_EDIT:
    case DIR_HEADER_ALWAYS_EDIT_STAR:
        exec_header(session, child);
        return 0;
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
        const char *fn = extract_filename(uri, uri_len);
        if (fn && fn[0])
            exec_add_type(session, child, fn);
        return 0;
    }
    case DIR_ADD_ENCODING: {
        int uri_len = 0;
        const char *uri = lsi_session_get_uri(session, &uri_len);
        const char *fn = extract_filename(uri, uri_len);
        if (fn && fn[0])
            exec_add_encoding(session, child, fn);
        return 0;
    }
    case DIR_ADD_CHARSET: {
        int uri_len = 0;
        const char *uri = lsi_session_get_uri(session, &uri_len);
        const char *fn = extract_filename(uri, uri_len);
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

/**
 * Check if a directive list disables PHP execution via SetHandler none /
 * SetHandler default-handler, RemoveHandler .php*, or php_flag engine off.
 */
static int scope_disables_php(const htaccess_directive_t *list, const char *uri, int uri_len)
{
    int disabled = 0;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (d->type == DIR_SET_HANDLER && d->value) {
            if (strcasecmp(d->value, "none") == 0 || strcasecmp(d->value, "default-handler") == 0)
                disabled = 1;
        } else if (d->type == DIR_REMOVE_HANDLER && d->value) {
            char *copy = strdup(d->value);
            if (copy) {
                char *sp = NULL;
                for (char *tok = strtok_r(copy, " \t", &sp); tok;
                     tok = strtok_r(NULL, " \t", &sp)) {
                    const char *e = (tok[0] == '.') ? tok + 1 : tok;
                    if (strncasecmp(e, "php", 3) == 0 || strcasecmp(e, "phtml") == 0 ||
                        strcasecmp(e, "phar") == 0) {
                        disabled = 1;
                        break;
                    }
                }
                free(copy);
            }
        } else if ((d->type == DIR_PHP_FLAG || d->type == DIR_PHP_ADMIN_FLAG) && d->name &&
                   d->value && strcasecmp(d->name, "engine") == 0 &&
                   (strcasecmp(d->value, "off") == 0 || strcmp(d->value, "0") == 0)) {
            disabled = 1;
        } else if (d->type == DIR_FILES && d->name &&
                   uri_matches_files_pattern(d->name, uri, uri_len)) {
            if (scope_disables_php(d->data.files.children, uri, uri_len))
                disabled = 1;
        } else if (d->type == DIR_FILES_MATCH && d->data.files_match.pattern &&
                   uri_matches_filesmatch_pattern(d->data.files_match.pattern, uri, uri_len) == 1) {
            if (scope_disables_php(d->data.files_match.children, uri, uri_len))
                disabled = 1;
        }
    }
    return disabled;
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
    if (strstr(val, "..") || strchr(val, '\r') || strchr(val, '\n'))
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

    int n = snprintf(esc->cand, sizeof(esc->cand), "%s%s", esc->real_root, val);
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

    char *target_dir = build_target_dir(doc_root, doc_root_len, uri, uri_len);
    if (!target_dir)
        return LSI_OK; /* main pass re-runs the checks and denies */

    int dw_err = 0;
    htaccess_directive_t *directives = htaccess_dirwalk_ex(session, doc_root, target_dir, &dw_err);
    free(target_dir);
    if (dw_err != 0) {
        htaccess_directives_free(directives);
        lsi_session_set_status(session, 500);
        lsi_session_end_resp(session);
        return LSI_DENY;
    }
    if (!directives)
        return LSI_OK;

    exec_modsec_bridge(session, directives);
    htaccess_directives_free(directives);
    return LSI_OK;
}

static int on_uri_map(lsi_session_t *session)
{
    LHT_METRICS_INC(requests_total);
    /* Reset this session's LSI_DATA_HTTP context (isolated from all other
     * concurrent HTTP sessions running on the same OLS event-loop thread). */
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 1);
    if (rctx)
        htaccess_req_ctx_reset_for_uri_map(rctx);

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
        lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: no directives found for request");
        req_cache_clear(session);
        free(target_dir);
        return LSI_OK;
    }

    LHT_METRICS_INC(htaccess_evals_total);
    const htaccess_directive_t *dir;

    /* (0) Conditional environment variables (SetEnvIf/BrowserMatch — Apache
     * mod_setenvif header_parser phase) MUST execute BEFORE Require/ACL/<If>
     * so "Require env VAR" and <If "%{ENV:VAR}"> work within the same .htaccess.
     * Unconditional SetEnv (mod_env fixups) runs after Redirect short-circuit. */
    for (dir = directives; dir != NULL; dir = dir->next) {
        int env_rc = LSI_OK;
        const char *type_name = directive_type_str(dir->type);
        switch (dir->type) {
        case DIR_SETENVIF:
        case DIR_SETENVIF_NOCASE:
            env_rc = exec_setenvif(session, dir);
            break;
        case DIR_BROWSER_MATCH:
            env_rc = exec_browser_match(session, dir);
            break;
        default:
            continue;
        }
        if (env_rc == LSI_OK)
            log_directive_ok(session, dir, type_name);
        else
            log_directive_fail(session, dir, type_name, "env var error");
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
            if (uri_matches_files_pattern(fdir->name, uri, uri_len) ||
                uri_matches_files_pattern(fdir->name, decoded, di)) {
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
                int branch_taken = 0;
                const htaccess_directive_t *d = scan;
                do {
                    if (!branch_taken) {
                        int should_eval =
                            (d->type == DIR_ELSE)
                                ? 1
                                : (eval_expr(session,
                                             (htaccess_expr_t *)d->data.if_block.condition) > 0);
                        if (should_eval) {
                            branch_taken = 1;
                            int auth_failed = 0;
                            if (container_acl_denies(d->data.if_block.children, session, client_ip,
                                                     &top_auth_cfg, &auth_failed)) {
                                if (auth_failed && client_ip && ip_len > 0)
                                    exec_brute_force(session, directives, client_ip,
                                                     BF_COUNT_ALWAYS);
                                lsi_session_end_resp(session);
                                free(target_dir);
                                htaccess_directives_free(directives);
                                return LSI_DENY;
                            }
                        }
                    }
                    d = d->next;
                } while (d && (d->type == DIR_ELSEIF || d->type == DIR_ELSE));
                scan = d;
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

    /* (a-2) Challenge Gate (EARLY) — five-dimension orthogonal trigger engine */
    {
        static int bc_warned = 0;
        bc_gate_input_t bc_in = {
            BC_PHASE_EARLY,
            rl_challenge_required,
            bf_challenge_required,
            bf_challenge_drop,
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
            /* Fail closed if RateLimit or BruteForce escalated to challenge
             * in a directory where BotChallenge is not enabled. */
            if (bf_challenge_required) {
                lsi_session_set_status(session, 403);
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
            free(target_dir);
            htaccess_directives_free(directives);
            return LSI_DENY;
        }
        if (bc_rc == BC_ALTCHA_WAIT_BODY) {
            free(target_dir);
            req_cache_store(session, directives);
            return LSI_OK;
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
            if (env_rc == LSI_OK)
                log_directive_ok(session, dir, directive_type_str(dir->type));
            else
                log_directive_fail(session, dir, directive_type_str(dir->type), "env var error");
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
        if (php_rc == LSI_OK)
            log_directive_ok(session, dir, type_name);
        else
            log_directive_fail(session, dir, type_name, "PHP config error");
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
            if (rw_rc == 403 || rw_rc == 410 || rw_rc == 500) {
                /* Terminal error from [F]/[G]/abort: MUST deny request (C9) */
                lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: rewrite denied request with %d",
                        rw_rc);
                lsi_session_set_status(session, rw_rc);
                lsi_session_end_resp(session);
                free(target_dir);
                htaccess_directives_free(directives);
                return LSI_DENY;
            }
            if (rw_rc >= 301 && rw_rc <= 399) {
                lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: rewrite redirect %d", rw_rc);
                free(target_dir);
                req_cache_store(session, directives);
                return LSI_OK;
            }
            /* Check LATE Challenge Gate if internal rewrite also set [E=verifycaptcha] */
            {
                bc_gate_input_t late_in = {BC_PHASE_LATE, 0, 0, 0};
                int late_rc = exec_bot_challenge_gate(session, directives, target_dir, &late_in);
                if (late_rc == BC_CHALLENGE || late_rc == BC_REDIRECT || late_rc == BC_DENY) {
                    free(target_dir);
                    htaccess_directives_free(directives);
                    return LSI_DENY;
                }
            }
            lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: rewrite matched, URI changed");
            free(target_dir);
            req_cache_store(session, directives);
            return LSI_OK;
        }
    }

    /* (c1) Challenge Gate (LATE) — triggers when SetEnv/SetEnvIf/RewriteRule -
     * produced [E=verifycaptcha] or [E=verifycaptcha:deny] without changing URI. */
    {
        bc_gate_input_t late_in = {BC_PHASE_LATE, 0, 0, 0};
        int late_rc = exec_bot_challenge_gate(session, directives, target_dir, &late_in);
        if (late_rc == BC_CHALLENGE || late_rc == BC_REDIRECT || late_rc == BC_DENY) {
            free(target_dir);
            htaccess_directives_free(directives);
            return LSI_DENY;
        }
    }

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
                if (!exists) {
                    int vlen = (int)strlen(fallback->value);
                    if (lsi_session_set_uri_internal(session, fallback->value, vlen) == LSI_OK) {
                        lsi_log(session, LSI_LOG_DEBUG,
                                "mod_htaccess: FallbackResource internal redirect to %s",
                                fallback->value);
                        free(target_dir);
                        req_cache_store(session, directives);
                        return LSI_OK;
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
                if (term) {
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
     * that exist as directories on disk. Unifies stock and custom OLS behavior
     * (replaces deprecated patches/0004-autoindex-403.patch). */
    int is_dir_request = 0;
    {
        const char *dq = (const char *)memchr(uri, '?', (size_t)uri_len);
        int dplain_len = dq ? (int)(dq - uri) : uri_len;
        if (dplain_len > 0 && uri[dplain_len - 1] == '/') {
            is_dir_request = 1;
        } else if (dplain_len > 0) {
            int dr_clean = doc_root_len;
            while (dr_clean > 0 && doc_root[dr_clean - 1] == '/')
                dr_clean--;
            char *dphys = (char *)malloc(PATH_MAX);
            if (dphys) {
                int dn = snprintf(dphys, PATH_MAX, "%.*s%s%.*s", dr_clean, doc_root,
                                  (uri[0] == '/') ? "" : "/", dplain_len, uri);
                if (dn > 0 && dn < PATH_MAX && !path_has_dotdot_segment(dphys)) {
                    struct stat dst;
                    if (stat(dphys, &dst) == 0 && S_ISDIR(dst.st_mode))
                        is_dir_request = 1;
                }
                free(dphys);
            }
        }
    }

    int directory_index_found = 0;
    if (is_dir_request) {
        for (dir = directives; dir != NULL; dir = dir->next) {
            if (dir->type == DIR_DIRECTORY_INDEX) {
                int di_rc = exec_directory_index(session, dir, target_dir);
                if (di_rc > 0)
                    directory_index_found = 1;
                else if (di_rc == LSI_ERROR)
                    log_directive_fail(session, dir, directive_type_str(dir->type),
                                       "directory index error");
            }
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
                if (pn > 0 && pn < 4096 && !lsi_session_file_exists(session, phys_path))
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
                        if (strstr(val, "..") || memchr(val, '\r', vlen) || memchr(val, '\n', vlen))
                            break;
                        if (errordoc_is_dynamic_or_sensitive(val)) {
                            if (uri_has_php_extension(val, vlen) &&
                                !uri_has_dot_ht_segment(val, vlen)) {
                                lsi_session_set_uri_internal(session, val, vlen);
                                free(target_dir);
                                req_cache_store(session, directives);
                                return LSI_OK;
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
                    if (val[0] == '"') {
                        const char *text = val + 1;
                        int tlen = vlen - 1;
                        if (tlen > 0 && text[tlen - 1] == '"')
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

    free(target_dir);
    req_cache_store(session, directives);
    return LSI_OK;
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
                    int should_eval =
                        (d->type == DIR_ELSE)
                            ? 1
                            : (eval_expr(session, (htaccess_expr_t *)d->data.if_block.condition) >
                               0);
                    if (should_eval) {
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
                uri_matches_files_pattern(dir->name, uri, uri_len)) {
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
        int val_len = (int)strlen(redirect_target);
        lsi_session_set_uri_internal(session, redirect_target, val_len);
        lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: ErrorDocument %d -> %s (internal redirect)",
                current_status, redirect_target);
        if (owned) {
            htaccess_directives_free(directives);
        } else {
            /* Invalidate stale URI's cached directives/ESI/shadow before error page renders */
            htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
            if (rctx)
                htaccess_req_ctx_reset_for_uri_map(rctx);
        }
        return LSI_OK;
    }

    if (owned)
        htaccess_directives_free(directives);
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

    int doc_root_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &doc_root_len);
    if (!doc_root || doc_root_len <= 0)
        return LSI_OK;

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

    if (!directives)
        return LSI_OK;

    /* Extract filename for FilesMatch */
    const char *filename = extract_filename(uri, uri_len);

    /* (a) Response Header directives (RequestHeader now in request-phase hook) */
    const htaccess_directive_t *dir;
    for (dir = directives; dir != NULL; dir = dir->next) {
        int hdr_rc = LSI_OK;
        const char *type_name = directive_type_str(dir->type);
        switch (dir->type) {
        case DIR_HEADER_SET:
        case DIR_HEADER_UNSET:
        case DIR_HEADER_APPEND:
        case DIR_HEADER_MERGE:
        case DIR_HEADER_ADD:
        case DIR_HEADER_ALWAYS_SET:
        case DIR_HEADER_ALWAYS_UNSET:
        case DIR_HEADER_ALWAYS_APPEND:
        case DIR_HEADER_ALWAYS_MERGE:
        case DIR_HEADER_ALWAYS_ADD:
        case DIR_HEADER_EDIT:
        case DIR_HEADER_EDIT_STAR:
        case DIR_HEADER_ALWAYS_EDIT:
        case DIR_HEADER_ALWAYS_EDIT_STAR:
            hdr_rc = exec_header(session, dir);
            break;
        default:
            continue;
        }
        if (hdr_rc == LSI_OK)
            log_directive_ok(session, dir, type_name);
        else
            log_directive_fail(session, dir, type_name, "header error");
    }

    /* (a2) Files blocks — glob & segment filename match */
    for (dir = directives; dir != NULL; dir = dir->next) {
        if (dir->type == DIR_FILES && dir->name) {
            if (uri_matches_files_pattern(dir->name, uri, uri_len)) {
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
                eval_if_chain(session, &scan, exec_if_child_response);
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
    /* LSCache bridge: set X-LiteSpeed-Cache-Control from .htaccess */
    exec_cache_bridge(session, directives);

    /* If ESI filtering will rewrite this HTML response body, remove any
     * upstream/static Content-Length so OLS switches cleanly to chunked
     * framing instead of truncating or hanging keep-alive connections. */
    if (dirs_have_esi_enable(directives)) {
        int ce_len = 0;
        const char *ce =
            lsi_session_get_resp_header_by_name(session, "Content-Encoding", 16, &ce_len);
        int ct_len_check = ct_iov_len > 0 ? ct_iov_len : (int)strlen(content_type);
        if (esi_should_process(content_type, ct_len_check, ce, ce_len)) {
            lsi_session_remove_resp_header(session, "Content-Length", 14);
        }
    }

    exec_expires(session, directives, content_type);

    /* (f) ErrorDocument directives.
     * NOTE: HTTP_BEGIN always fires with status=200 (before URI_MAP sets the
     * final error status). The on_http_begin error-code check never triggers
     * for normal errors. ErrorDocument processing must happen here in
     * SEND_RESP_HEADER where the final error status is available.
     * Limitation: local URI paths cannot replace OLS's built-in error body
     * because OLS fixes Content-Length before this hook fires. */
    for (dir = directives; dir != NULL; dir = dir->next) {
        if (dir->type != DIR_ERROR_DOCUMENT)
            continue;
        int ed_rc = exec_error_document(session, dir);
        if (ed_rc == 0)
            log_directive_ok(session, dir, "ErrorDocument");
        else if (ed_rc < 0)
            log_directive_fail(session, dir, "ErrorDocument", "error document processing failed");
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
