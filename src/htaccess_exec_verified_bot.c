/**
 * htaccess_exec_verified_bot.c — RFC 9421 Web Bot Auth, Trusted Crawler CIDR
 * Bundle Loader, Multi-Hop Trusted Proxy Peeling, and `BOT_SCORE` Executor.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "htaccess_exec_verified_bot.h"
#include "htaccess_metrics.h"
#include "htaccess_policy_integrity.h"

#include <ctype.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

/* Compile-time ABI v6 layout verification (`AGENTS.md` §2). */
_Static_assert(LHT_RS_ABI_VERSION == 6u, "litehttpd_rs ABI version must be 6");
_Static_assert(sizeof(lht_vb_header_t) == 4u * sizeof(size_t), "lht_vb_header_t size mismatch");
_Static_assert(offsetof(lht_vb_header_t, name_ptr) == 0u, "vb_hdr.name_ptr offset");
_Static_assert(offsetof(lht_vb_header_t, name_len) == sizeof(void *), "vb_hdr.name_len offset");
_Static_assert(offsetof(lht_vb_header_t, val_ptr) == 2u * sizeof(void *), "vb_hdr.val_ptr offset");
_Static_assert(offsetof(lht_vb_header_t, val_len) == 3u * sizeof(void *), "vb_hdr.val_len offset");

_Static_assert(sizeof(lht_vb_req_in_t) == 10u * sizeof(size_t) + 40u,
               "lht_vb_req_in_t size mismatch");
_Static_assert(offsetof(lht_vb_req_in_t, method_ptr) == 0u, "vb_req.method_ptr offset");
_Static_assert(offsetof(lht_vb_req_in_t, scheme_ptr) == 2u * sizeof(size_t),
               "vb_req.scheme_ptr offset");
_Static_assert(offsetof(lht_vb_req_in_t, org_uri_ptr) == 4u * sizeof(size_t),
               "vb_req.org_uri_ptr offset");
_Static_assert(offsetof(lht_vb_req_in_t, client_ip_ptr) == 6u * sizeof(size_t),
               "vb_req.client_ip_ptr offset");
_Static_assert(offsetof(lht_vb_req_in_t, headers_ptr) == 8u * sizeof(size_t),
               "vb_req.headers_ptr offset");
_Static_assert(offsetof(lht_vb_req_in_t, now_unix) == 10u * sizeof(size_t),
               "vb_req.now_unix offset");
_Static_assert(offsetof(lht_vb_req_in_t, clock_skew_sec) == 10u * sizeof(size_t) + 8u,
               "vb_req.clock_skew_sec offset");
_Static_assert(offsetof(lht_vb_req_in_t, max_window_sec) == 10u * sizeof(size_t) + 16u,
               "vb_req.max_window_sec offset");
_Static_assert(offsetof(lht_vb_req_in_t, sig_policy) == 10u * sizeof(size_t) + 24u,
               "vb_req.sig_policy offset");
_Static_assert(offsetof(lht_vb_req_in_t, nonce_replay_on) == 10u * sizeof(size_t) + 25u,
               "vb_req.nonce_replay_on offset");
_Static_assert(offsetof(lht_vb_req_in_t, pow_or_altcha_cleared) == 10u * sizeof(size_t) + 26u,
               "vb_req.pow_or_altcha_cleared offset");
_Static_assert(offsetof(lht_vb_req_in_t, ip_currently_blocked) == 10u * sizeof(size_t) + 27u,
               "vb_req.ip_currently_blocked offset");
_Static_assert(offsetof(lht_vb_req_in_t, shm_http_fails) == 10u * sizeof(size_t) + 28u,
               "vb_req.shm_http_fails offset");
_Static_assert(offsetof(lht_vb_req_in_t, shm_challenge_fails) == 10u * sizeof(size_t) + 32u,
               "vb_req.shm_challenge_fails offset");

_Static_assert(sizeof(lht_vb_eval_out_t) == 528u, "lht_vb_eval_out_t size mismatch");
_Static_assert(offsetof(lht_vb_eval_out_t, result_code) == 0u, "vb_out.result_code offset");
_Static_assert(offsetof(lht_vb_eval_out_t, verified) == 4u, "vb_out.verified offset");
_Static_assert(offsetof(lht_vb_eval_out_t, spoofed) == 5u, "vb_out.spoofed offset");
_Static_assert(offsetof(lht_vb_eval_out_t, category) == 6u, "vb_out.category offset");
_Static_assert(offsetof(lht_vb_eval_out_t, assurance) == 7u, "vb_out.assurance offset");
_Static_assert(offsetof(lht_vb_eval_out_t, bot_score) == 8u, "vb_out.bot_score offset");
_Static_assert(offsetof(lht_vb_eval_out_t, replayed_bot_score) == 9u,
               "vb_out.replayed_bot_score offset");
_Static_assert(offsetof(lht_vb_eval_out_t, replay_check_needed) == 10u,
               "vb_out.replay_check_needed offset");
_Static_assert(offsetof(lht_vb_eval_out_t, replay_expires) == 16u, "vb_out.replay_expires offset");
_Static_assert(offsetof(lht_vb_eval_out_t, bot_id) == 24u, "vb_out.bot_id offset");
_Static_assert(offsetof(lht_vb_eval_out_t, replay_key) == 88u, "vb_out.replay_key offset");
_Static_assert(offsetof(lht_vb_eval_out_t, reasons) == 144u, "vb_out.reasons offset");
_Static_assert(offsetof(lht_vb_eval_out_t, replayed_reasons) == 336u,
               "vb_out.replayed_reasons offset");

typedef struct {
    int loaded;
    int is_empty_fallback;
    char path[512];
    htaccess_file_meta_t meta;
    lht_vb_bundle_t *bundle;
} active_vb_bundle_t;

static active_vb_bundle_t g_vb_cache;

static void invalidate_vb_bundle(void)
{
    if (g_vb_cache.bundle) {
        lht_vb_bundle_free(g_vb_cache.bundle);
        g_vb_cache.bundle = NULL;
    }
    g_vb_cache.loaded = 0;
    g_vb_cache.is_empty_fallback = 0;
    g_vb_cache.path[0] = '\0';
    memset(&g_vb_cache.meta, 0, sizeof(g_vb_cache.meta));
}

void verified_bot_reset_cache_for_test(void)
{
    invalidate_vb_bundle();
}

const char *verified_bot_method_str(int32_t result_code)
{
    switch (result_code) {
    case LHT_VB_RES_VERIFIED_RFC9421:
        return "rfc9421";
    case LHT_VB_RES_VERIFIED_CIDR:
        return "cidr";
    default:
        return "";
    }
}

const char *verified_bot_assurance_str(uint8_t assurance)
{
    switch (assurance) {
    case LHT_VB_ASSURANCE_REQUEST:
        return "request";
    case LHT_VB_ASSURANCE_AUTHORITY:
        return "authority";
    case LHT_VB_ASSURANCE_CIDR:
        return "cidr";
    default:
        return "";
    }
}

const char *verified_bot_category_str(uint8_t cat, int verified)
{
    if (!verified)
        return "";
    switch (cat) {
    case LHT_VB_CAT_SEARCH:
        return "search";
    case LHT_VB_CAT_AI_TRAIN:
        return "ai-train";
    case LHT_VB_CAT_AI_INPUT:
        return "ai-input";
    case LHT_VB_CAT_OTHER:
        return "other";
    default:
        return "";
    }
}

const char *verified_bot_result_str(int32_t result_code)
{
    switch (result_code) {
    case LHT_VB_RES_NO_SIG:
        return "no-sig";
    case LHT_VB_RES_VERIFIED_RFC9421:
        return "verified-rfc9421";
    case LHT_VB_RES_VERIFIED_CIDR:
        return "verified-cidr";
    case LHT_VB_RES_SIG_REPLAYED:
        return "sig-replayed";
    case LHT_VB_RES_SIG_INVALID:
        return "sig-invalid";
    default:
        return "internal-error";
    }
}

typedef struct {
    int vb_enabled;
    int nonce_replay_on;
    int32_t max_window_sec;
    uint8_t sig_policy;
    uint8_t ai_verify_mode;
} vb_merged_cfg_t;

static void collect_vb_config(const htaccess_directive_t *directives, vb_merged_cfg_t *cfg)
{
    cfg->vb_enabled = 0;
    cfg->nonce_replay_on = 0;
    cfg->max_window_sec = LHT_VB_DEFAULT_MAX_WINDOW_SEC;
    cfg->sig_policy = LHT_VB_SIG_STRICT;
    cfg->ai_verify_mode = 0;

    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        switch (d->type) {
        case DIR_VERIFIED_BOT:
            cfg->vb_enabled = d->data.verified_bot.enabled ? 1 : 0;
            break;
        case DIR_VERIFIED_BOT_NONCE_REPLAY:
            cfg->nonce_replay_on = d->data.verified_bot.enabled ? 1 : 0;
            break;
        case DIR_VERIFIED_BOT_MAX_WINDOW:
            if (d->data.verified_bot.max_window >= 1 && d->data.verified_bot.max_window <= 3600)
                cfg->max_window_sec = d->data.verified_bot.max_window;
            break;
        case DIR_VERIFIED_BOT_SIG_POLICY:
            cfg->sig_policy = (d->data.verified_bot.sig_policy == LHT_VB_SIG_COMPAT)
                                  ? LHT_VB_SIG_COMPAT
                                  : LHT_VB_SIG_STRICT;
            break;
        case DIR_AI_POLICY:
            if (d->data.ai_policy.is_off)
                cfg->ai_verify_mode = 0;
            break;
        case DIR_AI_POLICY_VERIFY:
            cfg->ai_verify_mode = d->data.ai_policy.verify_mode;
            break;
        default:
            break;
        }
    }
}

int verified_bot_has_any_directive(const htaccess_directive_t *directives)
{
    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (d->type == DIR_VERIFIED_BOT || d->type == DIR_VERIFIED_BOT_NONCE_REPLAY ||
            d->type == DIR_VERIFIED_BOT_MAX_WINDOW || d->type == DIR_VERIFIED_BOT_SIG_POLICY) {
            return 1;
        }
    }
    return 0;
}

int verified_bot_is_active(const htaccess_directive_t *directives)
{
    if (!directives)
        return 0;
    vb_merged_cfg_t cfg;
    collect_vb_config(directives, &cfg);
    return (cfg.vb_enabled || cfg.ai_verify_mode != 0) ? 1 : 0;
}

static int sync_verified_bot_bundle(lsi_session_t *session, const char *path_override,
                                    uint8_t ai_verify_mode, int64_t now_unix, int64_t skew_sec,
                                    const lht_vb_bundle_t **out_bundle)
{
    *out_bundle = NULL;
    const char *bpath = path_override;
    int explicit_path = (bpath && bpath[0]) ? 1 : 0;
    if (!explicit_path) {
        const char *env_p = getenv("LITEHTTPD_VERIFIED_BOTS_FILE");
        if (env_p && env_p[0]) {
            bpath = env_p;
            explicit_path = 1;
        } else {
            bpath = LHT_VB_DEFAULT_BUNDLE_FILE;
        }
    }

    if (bpath[0] != '/' || strlen(bpath) >= sizeof(g_vb_cache.path) || strstr(bpath, "..")) {
        invalidate_vb_bundle();
        lsi_log(session, LSI_LOG_ERROR, "[verified-bot] Invalid bundle path '%s' — failing closed",
                bpath);
        return -1;
    }

    struct stat bst;
    int is_enoent = 0;
    int fd = policy_open_trusted_file_nofollow(bpath, &bst, &is_enoent);
    if (fd < 0) {
        /* Allow empty scoring-only bundle ONLY when default path is ENOENT
         * AND AIPolicyVerify == Off AND no explicit path override was configured. */
        if (!explicit_path && ai_verify_mode == 0 && is_enoent) {
            if (g_vb_cache.loaded && g_vb_cache.is_empty_fallback && g_vb_cache.bundle) {
                *out_bundle = g_vb_cache.bundle;
                return 0;
            }
            invalidate_vb_bundle();
            lht_vb_bundle_t *empty_b = NULL;
            if (lht_vb_bundle_parse((const uint8_t *)"", 0, &empty_b, NULL, 0) != LHT_RS_OK ||
                !empty_b) {
                return -1;
            }
            g_vb_cache.bundle = empty_b;
            g_vb_cache.loaded = 1;
            g_vb_cache.is_empty_fallback = 1;
            snprintf(g_vb_cache.path, sizeof(g_vb_cache.path), "%s", bpath);
            *out_bundle = g_vb_cache.bundle;
            return 0;
        }

        invalidate_vb_bundle();
        lsi_log(session, LSI_LOG_ERROR,
                "[verified-bot] Trust bundle '%s' missing, symlinked, or insecurely owned/writable "
                "— failing closed",
                bpath);
        return -1;
    }

    htaccess_file_meta_t bmeta;
    policy_meta_from_stat(&bst, &bmeta);
    if (g_vb_cache.loaded && !g_vb_cache.is_empty_fallback && g_vb_cache.bundle &&
        strcmp(g_vb_cache.path, bpath) == 0 && policy_meta_equal(&g_vb_cache.meta, &bmeta)) {
        close(fd);
    } else {
        uint8_t *buf = NULL;
        size_t len = 0;
        htaccess_file_meta_t loaded_meta;
        if (policy_read_opened_trusted_fd(fd, &bst, LHT_VB_MAX_BUNDLE_BYTES, &buf, &len,
                                          &loaded_meta) != 0) {
            invalidate_vb_bundle();
            lsi_log(session, LSI_LOG_ERROR,
                    "[verified-bot] Trust bundle '%s' failed security/IO read — failing closed",
                    bpath);
            return -1;
        }
        char err_buf[256];
        err_buf[0] = '\0';
        lht_vb_bundle_t *parsed = NULL;
        int rc = lht_vb_bundle_parse(buf, len, &parsed, err_buf, sizeof(err_buf));
        free(buf);
        if (rc != LHT_RS_OK || !parsed) {
            if (parsed)
                lht_vb_bundle_free(parsed);
            invalidate_vb_bundle();
            lsi_log(session, LSI_LOG_ERROR,
                    "[verified-bot] Trust bundle '%s' parse rejected (%s) — failing closed", bpath,
                    err_buf[0] ? err_buf : "syntax error");
            return -1;
        }
        invalidate_vb_bundle();
        g_vb_cache.bundle = parsed;
        g_vb_cache.meta = loaded_meta;
        snprintf(g_vb_cache.path, sizeof(g_vb_cache.path), "%s", bpath);
        g_vb_cache.loaded = 1;
        g_vb_cache.is_empty_fallback = 0;
    }

    if (ai_verify_mode != 0 &&
        lht_vb_bundle_has_active_material(g_vb_cache.bundle, now_unix, skew_sec) <= 0) {
        lsi_log(session, LSI_LOG_ERROR,
                "[verified-bot] AIPolicyVerify enabled with zero active keys/CIDRs in '%s' "
                "(empty or all keys expired) — failing closed",
                bpath);
        return -1;
    }

    *out_bundle = g_vb_cache.bundle;
    return 0;
}

static int has_vary_token_ci(const char *haystack, size_t hlen, const char *token)
{
    size_t tlen = strlen(token);
    size_t pos = 0;
    while (pos < hlen) {
        while (pos < hlen &&
               (haystack[pos] == ' ' || haystack[pos] == '\t' || haystack[pos] == ','))
            pos++;
        size_t start = pos;
        while (pos < hlen && haystack[pos] != ',')
            pos++;
        size_t len = pos - start;
        while (len > 0 && (haystack[start + len - 1] == ' ' || haystack[start + len - 1] == '\t'))
            len--;
        if (len == 1 && haystack[start] == '*')
            return 1;
        if (len == tlen && strncasecmp(haystack + start, token, tlen) == 0)
            return 1;
    }
    return 0;
}

int htaccess_merge_vary_tokens(lsi_session_t *session, const char *const *tokens,
                               size_t token_count)
{
    if (!session || !tokens)
        return -1;
    if (token_count == 0)
        return 0;

    int vlen = 0;
    const char *existing = lsi_session_get_resp_header_by_name(session, "Vary", 4, &vlen);
    if (vlen < 0)
        return -1;
    if (existing && vlen > 0 && has_vary_token_ci(existing, (size_t)vlen, "*"))
        return 0;

    size_t base_len = (existing && vlen > 0) ? (size_t)vlen : 0;
    size_t cap = base_len + 128;
    char *buf = (char *)malloc(cap);
    if (!buf)
        return -1;

    size_t cur_len = 0;
    if (base_len > 0) {
        memcpy(buf, existing, base_len);
        cur_len = base_len;
    }
    buf[cur_len] = '\0';

    int changed = 0;
    for (size_t i = 0; i < token_count; i++) {
        const char *tok = tokens[i];
        if (!tok || !tok[0])
            continue;
        if (has_vary_token_ci(buf, cur_len, tok))
            continue;
        size_t tlen = strlen(tok);
        size_t add = (cur_len > 0 ? 2 : 0) + tlen;
        if (cur_len + add + 1 > cap) {
            cap = cur_len + add + 64;
            char *nb = (char *)realloc(buf, cap);
            if (!nb) {
                free(buf);
                return -1;
            }
            buf = nb;
        }
        if (cur_len > 0) {
            buf[cur_len++] = ',';
            buf[cur_len++] = ' ';
        }
        memcpy(buf + cur_len, tok, tlen);
        cur_len += tlen;
        buf[cur_len] = '\0';
        changed = 1;
    }

    int rc = 0;
    if (changed && cur_len > 0) {
        if (lsi_session_set_resp_header(session, "Vary", 4, buf, (int)cur_len) != 0)
            rc = -1;
    }
    free(buf);
    return rc;
}

int exec_verified_bot_apply_resp_headers(lsi_session_t *session, vb_eval_t *eval)
{
    if (!session || !eval)
        return -1;
    if (!eval->active || eval->eval_error)
        return 0;
    static const char *const vary_toks[] = {"User-Agent", "Signature", "Signature-Input"};
    if (htaccess_merge_vary_tokens(session, vary_toks, 3) != 0)
        return -1;
    if (lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17) != 0)
        return -1;
    if (lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8) != 0)
        return -1;
    eval->headers_applied = 1;
    return 0;
}

/* Heap-allocated per-call scratch to keep C stack usage minimal (< 1 KB). */
typedef struct {
    struct iovec iov_names[LHT_VB_MAX_WIRE_HEADERS];
    struct iovec iov_vals[LHT_VB_MAX_WIRE_HEADERS];
    lht_vb_header_t hdrs[LHT_VB_MAX_WIRE_HEADERS];
    char org_uri[8192];
} vb_req_scratch_t;

static int detect_request_scheme(lsi_session_t *session, int peer_trusted,
                                 const lht_vb_header_t *hdrs, size_t hdr_count, int *out_is_https)
{
    if (!out_is_https)
        return -1;
    *out_is_https = 0;

    /* Trusted reverse proxy: if X-Forwarded-Proto is supplied, require an
     * unambiguous single scheme ("http" or "https") with zero conflicts across
     * headers or comma lists, and use that external client-facing scheme even
     * when the proxy-to-OLS backend link uses TLS. */
    if (peer_trusted) {
        int xfp_seen = 0;
        int xfp_https = -1;
        for (size_t i = 0; i < hdr_count; i++) {
            if (hdrs[i].name_len == 17 &&
                strncasecmp((const char *)hdrs[i].name_ptr, "X-Forwarded-Proto", 17) == 0) {
                const uint8_t *v = hdrs[i].val_ptr;
                size_t vl = hdrs[i].val_len;
                while (vl > 0 && (*v == ' ' || *v == '\t')) {
                    v++;
                    vl--;
                }
                while (vl > 0 && (v[vl - 1] == ' ' || v[vl - 1] == '\t'))
                    vl--;
                int cur_https = -1;
                if (vl == 5 && strncasecmp((const char *)v, "https", 5) == 0)
                    cur_https = 1;
                else if (vl == 4 && strncasecmp((const char *)v, "http", 4) == 0)
                    cur_https = 0;
                else
                    return -1; /* Reject empty, comma-ambiguous, or non-http(s) XFP */

                if (xfp_seen > 0 && xfp_https != cur_https)
                    return -1; /* Reject conflicting X-Forwarded-Proto headers */
                xfp_https = cur_https;
                xfp_seen++;
            }
        }
        if (xfp_seen > 0) {
            *out_is_https = xfp_https;
            return 0;
        }
    }

    int hlen = 0;
    const char *https = lsi_session_get_env(session, "HTTPS", 5, &hlen);
    if (https &&
        ((hlen >= 2 && strncasecmp(https, "on", 2) == 0) || (hlen == 1 && https[0] == '1')))
        *out_is_https = 1;
    return 0;
}

int exec_verified_bot_evaluate(lsi_session_t *session, const htaccess_directive_t *directives,
                               const vb_eval_opts_t *opts, vb_eval_t *out)
{
    if (!out)
        return -1;
    char prev_replay_key[LHT_VB_REPLAY_KEY_CAP];
    memcpy(prev_replay_key, out->recorded_replay_key, sizeof(prev_replay_key));
    prev_replay_key[sizeof(prev_replay_key) - 1] = '\0';
    memset(out, 0, sizeof(*out));
    memcpy(out->recorded_replay_key, prev_replay_key, sizeof(out->recorded_replay_key));
    if (!directives)
        return 0;

    vb_merged_cfg_t cfg;
    collect_vb_config(directives, &cfg);
    if (!cfg.vb_enabled && cfg.ai_verify_mode == 0)
        return 0;

    out->active = 1;
    out->explicit_verified_bot_on = cfg.vb_enabled;
    out->sig_policy = cfg.sig_policy;
    out->nonce_replay_on = cfg.nonce_replay_on;
    out->max_window_sec = cfg.max_window_sec;

    if (!session) {
        out->eval_error = 1;
        LHT_METRICS_INC(verified_bot_sig_failed_total);
        return -1;
    }

    int64_t now_unix = (opts && opts->now_override > 0) ? opts->now_override : (int64_t)time(NULL);
    if (now_unix <= 0) {
        out->eval_error = 1;
        LHT_METRICS_INC(verified_bot_sig_failed_total);
        return -1;
    }

    int64_t skew_sec = LHT_VB_DEFAULT_CLOCK_SKEW_SEC;
    const char *skew_env = getenv("LITEHTTPD_BOT_CLOCK_SKEW_SEC");
    if (skew_env && skew_env[0]) {
        char *ep = NULL;
        errno = 0;
        long sv = strtol(skew_env, &ep, 10);
        if (errno != 0 || ep == skew_env || *ep != '\0' || sv < 0 ||
            sv > LHT_VB_MAX_CLOCK_SKEW_SEC) {
            lsi_log(session, LSI_LOG_ERROR,
                    "[verified-bot] Invalid LITEHTTPD_BOT_CLOCK_SKEW_SEC='%s' — failing closed",
                    skew_env);
            out->eval_error = 1;
            LHT_METRICS_INC(verified_bot_sig_failed_total);
            return -1;
        }
        skew_sec = (int64_t)sv;
    }

    const lht_vb_bundle_t *bundle = NULL;
    if (sync_verified_bot_bundle(session, opts ? opts->bundle_path_override : NULL,
                                 cfg.ai_verify_mode, now_unix, skew_sec, &bundle) != 0 ||
        !bundle) {
        out->eval_error = 1;
        LHT_METRICS_INC(verified_bot_sig_failed_total);
        return -1;
    }

    vb_req_scratch_t *sc = (vb_req_scratch_t *)calloc(1, sizeof(*sc));
    if (!sc) {
        out->eval_error = 1;
        LHT_METRICS_INC(verified_bot_sig_failed_total);
        return -1;
    }

    /* 1. Enumerate wire request headers (fail closed on ANY enumeration error or > 256 headers:
     *    never evaluate signatures or CIDR fallback from a partial header snapshot). */
    size_t hdr_count = 0;
    int hrc = lsi_session_get_req_headers_all(session, sc->iov_names, sc->iov_vals,
                                              LHT_VB_MAX_WIRE_HEADERS);
    if (hrc < 0) {
        free(sc);
        out->eval_error = 1;
        LHT_METRICS_INC(verified_bot_sig_failed_total);
        return -1;
    }
    hdr_count = (size_t)hrc;
    for (size_t i = 0; i < hdr_count; i++) {
        sc->hdrs[i].name_ptr = (const uint8_t *)sc->iov_names[i].iov_base;
        sc->hdrs[i].name_len = sc->iov_names[i].iov_len;
        sc->hdrs[i].val_ptr = (const uint8_t *)sc->iov_vals[i].iov_base;
        sc->hdrs[i].val_len = sc->iov_vals[i].iov_len;
    }

    /* 2. Extract trusted client IP via right-to-left XFF peeling.
     *    Defense-in-depth against OLS useClientIpInHeader: whenever OLS rewrites
     *    m_pClientInfo (get_client_ip) from X-Forwarded-For / CF-Connecting-IP
     *    (including "Trusted IP Only", which picks the LEFTMOST XFF hop), OLS saves
     *    the original TCP socket peer address into session env PROXY_REMOTE_ADDR
     *    before overwriting m_pClientInfo. Reject OS environ PROXY_REMOTE_ADDR
     *    shadowing (OLS get_req_env falls back to getenv when unset) and always
     *    recover PROXY_REMOTE_ADDR as the authoritative TCP peer! */
    if (getenv("PROXY_REMOTE_ADDR") != NULL) {
        lsi_log(session, LSI_LOG_ERROR,
                "[verified-bot] Forbidden OS environment variable PROXY_REMOTE_ADDR set — "
                "failing closed");
        free(sc);
        out->eval_error = 1;
        LHT_METRICS_INC(verified_bot_sig_failed_total);
        return -1;
    }

    char tcp_peer_buf[64];
    const char *peer_ip = NULL;
    int peer_len = 0;
    int proxy_peer_len = 0;
    const char *proxy_peer = lsi_session_get_env(session, "PROXY_REMOTE_ADDR", 17, &proxy_peer_len);
    if (proxy_peer && proxy_peer_len > 0) {
        if ((size_t)proxy_peer_len >= sizeof(tcp_peer_buf)) {
            free(sc);
            out->eval_error = 1;
            LHT_METRICS_INC(verified_bot_sig_failed_total);
            return -1;
        }
        memcpy(tcp_peer_buf, proxy_peer, (size_t)proxy_peer_len);
        tcp_peer_buf[proxy_peer_len] = '\0';
        peer_ip = tcp_peer_buf;
        peer_len = proxy_peer_len;
    } else {
        peer_ip = lsi_session_get_client_ip(session, &peer_len);
        if (!peer_ip || peer_len <= 0) {
            peer_ip = "";
            peer_len = 0;
        }
    }

    const char *tprox = (opts && opts->trusted_proxies_override)
                            ? opts->trusted_proxies_override
                            : getenv("LITEHTTPD_TRUSTED_PROXIES");
    size_t tprox_len = tprox ? strlen(tprox) : 0;
    size_t eff_ip_len = 0;
    uint8_t peer_trusted = 0;
    if (lht_vb_extract_client_ip((const uint8_t *)peer_ip, (size_t)peer_len, sc->hdrs, hdr_count,
                                 (const uint8_t *)(tprox ? tprox : ""), tprox_len,
                                 out->effective_ip, sizeof(out->effective_ip), &eff_ip_len,
                                 &peer_trusted) != LHT_RS_OK) {
        lsi_log(session, LSI_LOG_ERROR,
                "[verified-bot] Invalid LITEHTTPD_TRUSTED_PROXIES or malformed X-Forwarded-For — "
                "failing closed");
        free(sc);
        out->eval_error = 1;
        LHT_METRICS_INC(verified_bot_sig_failed_total);
        return -1;
    }
    out->peer_trusted = peer_trusted ? 1 : 0;

    /* 3. Extract authoritative original wire request-target (preserving /p vs /p? vs /p?q).
     *    Fail closed if unavailable or truncated — NEVER fall back to rewritten URI! */
    int org_len = lsi_session_get_org_uri(session, sc->org_uri, (int)sizeof(sc->org_uri));
    if (org_len <= 0) {
        free(sc);
        out->eval_error = 1;
        LHT_METRICS_INC(verified_bot_sig_failed_total);
        return -1;
    }

    int mlen = 0;
    const char *method = lsi_session_get_method(session, &mlen);
    if (!method || mlen <= 0) {
        method = "GET";
        mlen = 3;
    }
    int is_https = 0;
    if (detect_request_scheme(session, out->peer_trusted, sc->hdrs, hdr_count, &is_https) != 0) {
        lsi_log(session, LSI_LOG_ERROR,
                "[verified-bot] Malformed or conflicting X-Forwarded-Proto from trusted proxy — "
                "failing closed");
        free(sc);
        out->eval_error = 1;
        LHT_METRICS_INC(verified_bot_sig_failed_total);
        return -1;
    }
    const char *scheme = is_https ? "https" : "http";

    /* 4. Gather read-only SHM reputation & BotChallenge clearance signals. */
    uint32_t shm_http_fails = opts ? opts->sim_http_fails : 0u;
    uint32_t shm_challenge_fails = opts ? opts->sim_challenge_fails : 0u;
    uint8_t pow_cleared = opts ? opts->sim_pow_cleared : 0u;
    uint8_t ip_blocked = opts ? opts->sim_ip_blocked : 0u;
    if (opts && opts->reputation_fn) {
        opts->reputation_fn(session, directives, out->effective_ip, &shm_http_fails,
                            &shm_challenge_fails, &pow_cleared, &ip_blocked);
    }

    /* 5. Invoke pure-std Rust RFC 9421 + CIDR + BOT_SCORE evaluator. */
    lht_vb_req_in_t rin;
    memset(&rin, 0, sizeof(rin));
    rin.method_ptr = (const uint8_t *)method;
    rin.method_len = (size_t)mlen;
    rin.scheme_ptr = (const uint8_t *)scheme;
    rin.scheme_len = strlen(scheme);
    rin.org_uri_ptr = (const uint8_t *)sc->org_uri;
    rin.org_uri_len = (size_t)org_len;
    rin.client_ip_ptr = (const uint8_t *)out->effective_ip;
    rin.client_ip_len = eff_ip_len;
    rin.headers_ptr = sc->hdrs;
    rin.headers_count = hdr_count;
    rin.now_unix = now_unix;
    rin.clock_skew_sec = skew_sec;
    rin.max_window_sec = (int64_t)cfg.max_window_sec;
    rin.sig_policy = cfg.sig_policy;
    rin.nonce_replay_on = (uint8_t)cfg.nonce_replay_on;
    rin.pow_or_altcha_cleared = pow_cleared ? 1u : 0u;
    rin.ip_currently_blocked = ip_blocked ? 1u : 0u;
    rin.shm_http_fails = shm_http_fails;
    rin.shm_challenge_fails = shm_challenge_fails;

    lht_vb_eval_out_t ev;
    memset(&ev, 0, sizeof(ev));
    int eval_rc = lht_vb_evaluate(bundle, &rin, &ev);
    free(sc);
    if (eval_rc != LHT_RS_OK || ev.result_code == LHT_VB_RES_INTERNAL_ERR) {
        out->eval_error = 1;
        LHT_METRICS_INC(verified_bot_sig_failed_total);
        return -1;
    }

    /* 6. Post-signature atomic LHTvb4 nonce replay check (ONLY after crypto verify!).
     *    If on_uri_map re-runs on an internal rewrite within the SAME HTTP request,
     *    out->recorded_replay_key already matches ev.replay_key so we do NOT self-reject. */
    if (ev.replay_check_needed && opts && opts->replay_fn) {
        if (out->recorded_replay_key[0] != '\0' &&
            strcmp(out->recorded_replay_key, ev.replay_key) == 0) {
            /* Already inserted on earlier URI_MAP pass of this same request */
        } else {
            int rrc = opts->replay_fn(ev.replay_key, (time_t)now_unix, (time_t)ev.replay_expires);
            if (rrc == 0) {
                snprintf(out->recorded_replay_key, sizeof(out->recorded_replay_key), "%s",
                         ev.replay_key);
            } else if (rrc == 1) {
                /* Duplicate unexpired nonce -> downgrade to SIG_REPLAYED (NEVER fallback to CIDR!).
                 */
                ev.result_code = LHT_VB_RES_SIG_REPLAYED;
                ev.verified = 0;
                ev.assurance = LHT_VB_ASSURANCE_NONE;
                ev.category = LHT_VB_CAT_NONE;
                ev.bot_id[0] = '\0';
                ev.spoofed = (strstr(ev.replayed_reasons, "ua_spoofed_bot") != NULL) ? 1u : 0u;
                ev.bot_score = ev.replayed_bot_score;
                snprintf(ev.reasons, sizeof(ev.reasons), "%s", ev.replayed_reasons);
            } else {
                /* Replay table saturated (all 4 ways unexpired) or SHM unavailable -> fail closed
                 * 500! */
                out->eval_error = 1;
                out->result_code = LHT_VB_RES_INTERNAL_ERR;
                LHT_METRICS_INC(verified_bot_sig_failed_total);
                return -1;
            }
        }
    }

    out->result_code = ev.result_code;
    out->verified = ev.verified ? 1 : 0;
    out->spoofed = ev.spoofed ? 1 : 0;
    out->category = ev.category;
    out->assurance = ev.assurance;
    out->bot_score = ev.bot_score;
    snprintf(out->bot_id, sizeof(out->bot_id), "%s", ev.bot_id);
    snprintf(out->reasons, sizeof(out->reasons), "%s", ev.reasons);

    /* 7. Update Cacheline 8 SHM observability counters. */
    if (out->result_code == LHT_VB_RES_VERIFIED_RFC9421)
        LHT_METRICS_INC(verified_bot_rfc9421_total);
    else if (out->result_code == LHT_VB_RES_VERIFIED_CIDR)
        LHT_METRICS_INC(verified_bot_cidr_total);
    else if (out->result_code == LHT_VB_RES_SIG_INVALID)
        LHT_METRICS_INC(verified_bot_sig_failed_total);
    else if (out->result_code == LHT_VB_RES_SIG_REPLAYED)
        LHT_METRICS_INC(verified_bot_replay_blocked_total);

    if (out->spoofed)
        LHT_METRICS_INC(verified_bot_spoofed_total);
    if (out->bot_score >= 70u)
        LHT_METRICS_INC(bot_score_high_total);

    /* 8. Export 7 protected session environment variables before SetEnvIf/<If>/Require expr. */
    const char *m_str = verified_bot_method_str(out->result_code);
    const char *a_str = verified_bot_assurance_str(out->assurance);
    const char *c_str = verified_bot_category_str(out->category, out->verified);
    const char *sp_str = out->spoofed ? "1" : "0";
    char score_str[8];
    int score_len = snprintf(score_str, sizeof(score_str), "%u", (unsigned)out->bot_score);
    if (score_len < 0)
        score_len = 0;

    if (lsi_session_set_env(session, "VERIFIED_BOT", 12, out->verified ? out->bot_id : "",
                            out->verified ? (int)strlen(out->bot_id) : 0) != LSI_OK ||
        lsi_session_set_env(session, "VERIFIED_BOT_METHOD", 19, m_str, (int)strlen(m_str)) !=
            LSI_OK ||
        lsi_session_set_env(session, "VERIFIED_BOT_ASSURANCE", 22, a_str, (int)strlen(a_str)) !=
            LSI_OK ||
        lsi_session_set_env(session, "VERIFIED_BOT_CATEGORY", 21, c_str, (int)strlen(c_str)) !=
            LSI_OK ||
        lsi_session_set_env(session, "VERIFIED_BOT_SPOOFED", 20, sp_str, 1) != LSI_OK ||
        lsi_session_set_env(session, "BOT_SCORE", 9, score_str, score_len) != LSI_OK ||
        lsi_session_set_env(session, "BOT_SCORE_REASONS", 17, out->reasons,
                            (int)strlen(out->reasons)) != LSI_OK) {
        out->eval_error = 1;
        return -1;
    }

    return 0;
}
