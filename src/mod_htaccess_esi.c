/**
 * mod_htaccess_esi.c - Streaming ESI body filter & HTTP_END/body-drop hooks
 */
#include "mod_htaccess_internal.h"
#include "htaccess_client_ip.h"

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

static int resp_has_litespeed_esi_on(lsi_session_t *session)
{
    int ev_len = 0;
    const char *ev = lsi_session_get_resp_header_by_name(session, "X-LiteSpeed-ESI", 15, &ev_len);
    if (!ev || ev_len <= 0)
        return 0;
    const char *s = ev;
    const char *e = ev + ev_len;
    while (s < e && (*s == ' ' || *s == '\t'))
        s++;
    while (e > s && (e[-1] == ' ' || e[-1] == '\t'))
        e--;
    size_t n = (size_t)(e - s);
    return (n == 2u && strncasecmp(s, "on", 2) == 0) ? 1 : 0;
}

static const char *esi_resolve_allow_prefix(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                                            int *out_req_hdr)
{
    if (out_req_hdr)
        *out_req_hdr = 0;
    const htaccess_directive_t *dirs = (rctx && rctx->plan && rctx->plan->directives)
                                           ? rctx->plan->directives
                                       : (rctx && rctx->directives) ? rctx->directives
                                                                    : NULL;
    if (!dirs || !session)
        return NULL;
    cache_bridge_state_t st;
    htaccess_collect_cache_state_active(session, dirs, &st);
    if (out_req_hdr)
        *out_req_hdr = st.esi_require_resp_hdr ? 1 : 0;
    return st.esi_include_allow_prefix;
}

/* One-time gate per request: the directory opted in via EsiEnable AND the
 * response is untransformed text/html (esi_should_process also rejects
 * compressed bodies). When EsiRequireResponseHeader On is configured, the
 * upstream response MUST also carry X-LiteSpeed-ESI: on. */
static int esi_gate_check(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                          const char **out_allow_prefix)
{
    if (out_allow_prefix)
        *out_allow_prefix = NULL;
    if (!rctx)
        return 0;

    int esi_on = resolve_esi_enabled(session, rctx, NULL);
    if (!esi_on)
        return 0;

    int req_resp_hdr = 0;
    const char *allow_prefix = esi_resolve_allow_prefix(session, rctx, &req_resp_hdr);
    if (req_resp_hdr && !resp_has_litespeed_esi_on(session))
        return 0;
    if (out_allow_prefix)
        *out_allow_prefix = allow_prefix;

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

    char parent_ip[64] = {0};
    const htaccess_directive_t *pdirs = (rctx && rctx->plan && rctx->plan->directives)
                                            ? rctx->plan->directives
                                        : (rctx && rctx->directives) ? rctx->directives
                                                                     : NULL;
    char trusted_cidrs[1024];
    trusted_cidrs[0] = '\0';
    int xff_off = 0;
    if (pdirs && htaccess_merge_trusted_proxies(pdirs, 1, 1, trusted_cidrs, sizeof(trusted_cidrs),
                                                &xff_off) != 0) {
        trusted_cidrs[0] = '\0';
    }
    int p_trusted = 0;
    int pip_rc = htaccess_resolve_client_ip_ex(session, trusted_cidrs, !xff_off, parent_ip,
                                               sizeof(parent_ip), &p_trusted);
    if (pip_rc == HTACCESS_CIP_ERR_ESI_FORGED)
        return;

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
        if (esi_dyn_fetch_fn == esi_dyn_fetch_default) {
            body = esi_dyn_fetch_with_client_ip(c->dyn_uri[i], host, cookie,
                                                parent_ip[0] ? parent_ip : NULL, budget);
        } else if (esi_dyn_fetch_fn) {
            body = esi_dyn_fetch_fn(c->dyn_uri[i], host, cookie, budget);
        }
        if (body)
            LHT_METRICS_INC(esi_includes_dynamic_total);
        else
            LHT_METRICS_INC(esi_includes_failed_total);
        esi_dyn_splice(c, i, body, body ? strlen(body) : 0);
        free(body);
    }
    esi_dyn_strip_remaining(c);
}

static int populate_esi_vars_from_session(esi_ctx_t *ctx, lsi_session_t *session)
{
    if (!ctx || !session)
        return 0;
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
    char ip_buf[64];
    int esi_forged = 0;
    v = htaccess_get_effective_remote_addr(session, ip_buf, sizeof(ip_buf), &len, &esi_forged);
    if (esi_forged)
        return -1;
    esi_ctx_set_var_slice(&ctx->var_remote_addr, &ctx->var_remote_addr_len, v, len);
    return 0;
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
        const char *allow_prefix = NULL;
        int gate_rc = esi_gate_check(session, rctx, &allow_prefix);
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
                if (allow_prefix && allow_prefix[0]) {
                    rctx->esi_ctx->include_allow_prefix = strdup(allow_prefix);
                    if (!rctx->esi_ctx->include_allow_prefix)
                        return esi_abort_request(rctx);
                    rctx->esi_ctx->include_allow_prefix_len = strlen(allow_prefix);
                }
                if (populate_esi_vars_from_session(rctx->esi_ctx, session) != 0) {
                    rctx->drop_resp_body = 1;
                    return esi_abort_request(rctx);
                }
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

LHT_INTERNAL int on_http_end_hook(lsi_param_t *param)
{
    if (!param || !param->session)
        return LSI_OK;
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get((lsi_session_t *)param->session, 0);
    if (rctx)
        htaccess_req_ctx_release_inflight(rctx);
    return LSI_OK;
}

LHT_INTERNAL int on_send_resp_body_drop_hook(lsi_param_t *param)
{
    if (!param)
        return LSI_OK;
    if (param->flag_in & LSI_CBFI_EOF)
        (void)ht_stream_write(param, NULL, 0);
    return param->len1;
}
