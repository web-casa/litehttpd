/**
 * htaccess_exec_altcha.c — Same-path ALTCHA v1 provider backed by rust/litehttpd-core.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "htaccess_exec_altcha.h"
#include "htaccess_exec_botchallenge.h"
#include "htaccess_metrics.h"
#include "htaccess_shm.h"
#include "litehttpd_rs.h"

#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(((lht_altcha_verify_out_t *)0)->challenge_hash_hex) == 33,
               "challenge_hash_hex ABI mismatch with Rust LhtAltchaVerifyOut");
_Static_assert(sizeof(((lht_altcha_verify_out_t *)0)->clean_target) == 2048,
               "clean_target ABI mismatch with Rust LhtAltchaVerifyOut");
_Static_assert(offsetof(lht_altcha_verify_out_t, expires_unix) >= 33,
               "expires_unix offset ABI mismatch");
_Static_assert(ALTCHA_MAX_POST_BYTES == 8192,
               "ALTCHA_MAX_POST_BYTES must match rust/litehttpd-core MAX_BODY_BYTES");
#endif

/* Worst-case rendered HTML size for 2047B action_path + 2047B target:
 * html_escape (<=6x) + js_escape (<=4x) + ~3.5KB inline template < 40KB. */
#define ALTCHA_PAGE_BUF_CAP (48 * 1024)

extern lsi_module_t MNAME;

/* Fail-closed error response whenever an armed ALTCHA endpoint/page fails
 * internally (NEVER return BC_OFF, which mod_htaccess treats as disabled). */
static int altcha_emit_internal_error(lsi_session_t *session, const char *stage)
{
    LHT_METRICS_INC(bc_fail_closed_total);
    if (session) {
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] ALTCHA internal error during %s — failing closed (503)",
                stage ? stage : "unknown");
        lsi_session_set_status(session, 503);
        lsi_session_add_resp_header(session, "Cache-Control", 13, "no-store", 8);
        lsi_session_add_resp_header(session, "Content-Type", 12, "text/plain; charset=utf-8", 25);
        const char *msg = "Verification temporarily unavailable\n";
        lsi_session_set_resp_body(session, msg, (int)strlen(msg));
        lsi_session_end_resp(session);
    }
    return BC_DENY;
}

static int altcha_csprng(uint8_t *buf, size_t len)
{
    size_t got = 0;
#ifdef SYS_getrandom
    while (got < len) {
        long r = syscall(SYS_getrandom, buf + got, len - got, 0);
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        break;
    }
    if (got == len)
        return 0;
#endif
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    while (got < len) {
        ssize_t r = read(fd, buf + got, len - got);
        if (r <= 0) {
            close(fd);
            return -1;
        }
        got += (size_t)r;
    }
    close(fd);
    return 0;
}

int altcha_detect_action(const char *qs, int qs_len)
{
    if (!qs || qs_len <= 0)
        return ALTCHA_ACTION_NONE;
    const size_t kl = strlen(ALTCHA_QUERY_KEY);
    for (int i = 0; i + (int)kl + 1 <= qs_len; i++) {
        if ((i == 0 || qs[i - 1] == '&') && memcmp(qs + i, ALTCHA_QUERY_KEY, kl) == 0 &&
            qs[i + (int)kl] == '=') {
            const char *v = qs + i + (int)kl + 1;
            const char *end = v;
            while (end < qs + qs_len && *end != '&')
                end++;
            size_t vlen = (size_t)(end - v);
            if (vlen == 9 && memcmp(v, "challenge", 9) == 0)
                return ALTCHA_ACTION_CHALLENGE;
            if (vlen == 6 && memcmp(v, "verify", 6) == 0)
                return ALTCHA_ACTION_VERIFY;
            return ALTCHA_ACTION_NONE;
        }
    }
    return ALTCHA_ACTION_NONE;
}

int altcha_strip_lha_from_qs(const char *qs, int qs_len, char *out, size_t out_cap)
{
    if (!out || out_cap == 0)
        return 0;
    out[0] = '\0';
    if (!qs || qs_len <= 0)
        return 0;

    const size_t kl = strlen(ALTCHA_QUERY_KEY);
    size_t w = 0;
    int i = 0;
    while (i < qs_len) {
        int start = i;
        while (i < qs_len && qs[i] != '&')
            i++;
        int seg_len = i - start;
        if (i < qs_len && qs[i] == '&')
            i++;

        if (seg_len == 0)
            continue;
        if ((size_t)seg_len > kl && memcmp(qs + start, ALTCHA_QUERY_KEY, kl) == 0 &&
            qs[start + (int)kl] == '=') {
            continue;
        }
        size_t need = (w > 0 ? 1u : 0u) + (size_t)seg_len;
        if (w + need >= out_cap)
            break;
        if (w > 0)
            out[w++] = '&';
        memcpy(out + w, qs + start, (size_t)seg_len);
        w += (size_t)seg_len;
    }
    out[w] = '\0';
    return (int)w;
}

int altcha_serve_challenge_json(lsi_session_t *session, const altcha_ctx_params_t *p)
{
    if (!session || !p)
        return altcha_emit_internal_error(session, "challenge_args");

    size_t slen = 0;
    const uint8_t *secret = bc_secret(&slen);
    uint8_t rand24[24];
    if (!secret || slen == 0 || altcha_csprng(rand24, sizeof(rand24)) != 0)
        return altcha_emit_internal_error(session, "challenge_rng");

    char json[1024];
    size_t jlen = 0;
    int rc = lht_altcha_create_challenge(
        secret, slen, p->host, strlen(p->host), p->ip, strlen(p->ip), (int64_t)time(NULL),
        (int64_t)p->challenge_ttl, (uint64_t)p->max_number, rand24, json, sizeof(json), &jlen);
    if (rc != LHT_RS_OK)
        return altcha_emit_internal_error(session, "challenge_create");

    lsi_session_set_status(session, 200);
    lsi_session_add_resp_header(session, "Content-Type", 12, "application/json", 16);
    lsi_session_add_resp_header(session, "Cache-Control", 13, "no-store", 8);
    lsi_session_set_resp_body(session, json, (int)jlen);
    lsi_session_end_resp(session);
    return BC_CHALLENGE;
}

int altcha_serve_page(lsi_session_t *session, const altcha_ctx_params_t *p)
{
    if (!session || !p)
        return altcha_emit_internal_error(session, "page_args");

    int uri_len = 0;
    const char *uri = lsi_session_get_uri(session, &uri_len);
    int qs_len = 0;
    const char *qs = lsi_session_get_query_string(session, &qs_len);

    /* Combine URI scratch and rendered HTML into one heap allocation so
     * altcha_serve_page() stays < 512 B of stack (down from 6,352 B). */
    struct {
        char clean_qs[2048];
        char safe_path[2048];
        char safe_target[2048];
        char html[ALTCHA_PAGE_BUF_CAP];
    } *sc = malloc(sizeof(*sc));
    if (!sc)
        return altcha_emit_internal_error(session, "page_oom");

    int cql = altcha_strip_lha_from_qs(qs, qs_len, sc->clean_qs, sizeof(sc->clean_qs));

    bc_build_safe_target_uri_pub(uri, uri_len, NULL, 0, sc->safe_path, sizeof(sc->safe_path));
    bc_build_safe_target_uri_pub(uri, uri_len, cql > 0 ? sc->clean_qs : NULL, cql, sc->safe_target,
                                 sizeof(sc->safe_target));

    const char *err_reason = NULL;
    size_t slen = 0;
    const uint8_t *secret = bc_secret(&slen);
    if (!secret || slen == 0) {
        err_reason = "page_secret";
        goto fail;
    }

    char tsig[65];
    if (lht_altcha_sign_target(secret, slen, sc->safe_target, strlen(sc->safe_target), tsig,
                               sizeof(tsig)) != LHT_RS_OK) {
        err_reason = "page_sign_target";
        goto fail;
    }

    size_t hlen = 0;
    if (lht_altcha_render_page(sc->safe_path, strlen(sc->safe_path), sc->safe_target,
                               strlen(sc->safe_target), tsig, 64, p->invisible, sc->html,
                               sizeof(sc->html), &hlen) != LHT_RS_OK) {
        err_reason = "page_render";
        goto fail;
    }

    static const char csp[] = "default-src 'none'; script-src 'unsafe-inline'; "
                              "style-src 'unsafe-inline'; worker-src blob:; "
                              "connect-src 'self'; img-src data:";
    lsi_session_set_status(session, 200);
    lsi_session_add_resp_header(session, "Content-Type", 12, "text/html; charset=utf-8", 24);
    lsi_session_add_resp_header(session, "Cache-Control", 13, "no-store", 8);
    lsi_session_add_resp_header(session, "X-Frame-Options", 15, "DENY", 4);
    lsi_session_add_resp_header(session, "Referrer-Policy", 15, "no-referrer", 11);
    lsi_session_add_resp_header(session, "Content-Security-Policy", 23, csp, (int)strlen(csp));
    if (p->debug_header && p->debug_reason && p->debug_reason[0]) {
        lsi_session_set_resp_header(session, "X-LiteHTTPD-Challenge", 21, p->debug_reason,
                                    (int)strlen(p->debug_reason));
    }
    lsi_session_set_resp_body(session, sc->html, (int)hlen);
    free(sc);
    LHT_METRICS_INC(altcha_issued_total);
    lsi_session_end_resp(session);
    return BC_CHALLENGE;

fail:
    free(sc);
    return altcha_emit_internal_error(session, err_reason);
}

int altcha_arm_verify_body(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                           const altcha_ctx_params_t *p)
{
    if (!session || !rctx || !p)
        return BC_OFF;

    if (g_api && g_api->get_req_content_length) {
        int64_t cl = g_api->get_req_content_length((const lsi_session_t *)session);
        if (cl > (int64_t)ALTCHA_MAX_POST_BYTES) {
            lsi_session_set_status(session, 413);
            lsi_session_add_resp_header(session, "Cache-Control", 13, "no-store", 8);
            lsi_session_end_resp(session);
            return BC_DENY;
        }
    }

    rctx->altcha_pending = 1;
    rctx->altcha_difficulty = p->difficulty;
    rctx->altcha_cookie_ttl = p->cookie_ttl;
    rctx->altcha_max_number = p->max_number;
    rctx->altcha_max_tries = p->max_tries;
    rctx->altcha_block_ttl = p->block_ttl;
    rctx->altcha_fail_window = p->fail_window;
    rctx->altcha_escalate_fw = p->escalate_fw;
    rctx->altcha_deny_after_max = p->deny_after_max;
    rctx->altcha_invisible = p->invisible;
    rctx->altcha_debug_header = p->debug_header;
    rctx->altcha_is_https = p->is_https;
    snprintf(rctx->altcha_host, sizeof(rctx->altcha_host), "%s", p->host);
    snprintf(rctx->altcha_ip, sizeof(rctx->altcha_ip), "%s", p->ip);
    snprintf(rctx->altcha_docroot_hash, sizeof(rctx->altcha_docroot_hash), "%s",
             p->docroot_hash_hex);
    snprintf(rctx->altcha_ip_key, sizeof(rctx->altcha_ip_key), "%s", p->ip_key);

    if (g_api && g_api->register_req_handler) {
        if (g_api->set_req_wait_full_body)
            g_api->set_req_wait_full_body((const lsi_session_t *)session);
        if (g_api->register_req_handler((const lsi_session_t *)session, &MNAME, 0) != 0) {
            rctx->altcha_pending = 0;
            lsi_session_set_status(session, 500);
            lsi_session_add_resp_header(session, "Cache-Control", 13, "no-store", 8);
            lsi_session_end_resp(session);
            return BC_DENY;
        }
    }
    return BC_ALTCHA_WAIT_BODY;
}

static int hdr_wants_json(lsi_session_t *session)
{
    int alen = 0;
    const char *acc = lsi_session_get_req_header_by_name(session, "Accept", 6, &alen);
    if (!acc || alen <= 0)
        return 0;
    char buf[256];
    if (alen >= (int)sizeof(buf))
        alen = (int)sizeof(buf) - 1;
    memcpy(buf, acc, (size_t)alen);
    buf[alen] = '\0';
    return strcasestr(buf, "application/json") != NULL;
}

static int req_is_json_ct(lsi_session_t *session)
{
    int clen = 0;
    const char *ct = lsi_session_get_req_header_by_name(session, "Content-Type", 12, &clen);
    if (!ct || clen <= 0)
        return 0;
    /* Parse exact media type before optional '; params', stripping OWS. */
    const char *s = ct;
    const char *end = ct + clen;
    while (s < end && (*s == ' ' || *s == '\t'))
        s++;
    const char *semi = (const char *)memchr(s, ';', (size_t)(end - s));
    const char *m_end = semi ? semi : end;
    while (m_end > s && (m_end[-1] == ' ' || m_end[-1] == '\t'))
        m_end--;
    size_t mlen = (size_t)(m_end - s);
    return (mlen == 16 && strncasecmp(s, "application/json", 16) == 0);
}

static int target_is_safe_location(const char *s, size_t len)
{
    if (!s || len == 0 || s[0] != '/')
        return 0;
    if (len >= 2 && (s[1] == '/' || s[1] == '\\'))
        return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f || c == '\\')
            return 0;
    }
    return 1;
}

int altcha_verify_and_respond(lsi_session_t *session, htaccess_req_ctx_t *rctx, const char *body,
                              size_t body_len)
{
    if (!session || !rctx)
        return LSI_OK;
    if (rctx->altcha_responded)
        return LSI_DENY;

    rctx->altcha_pending = 0;
    rctx->altcha_responded = 1;

    if (!body || body_len == 0 || body_len > ALTCHA_MAX_POST_BYTES) {
        LHT_METRICS_INC(altcha_failed_total);
        lsi_session_set_status(session, body_len > ALTCHA_MAX_POST_BYTES ? 413 : 400);
        lsi_session_add_resp_header(session, "Cache-Control", 13, "no-store", 8);
        lsi_session_end_resp(session);
        return LSI_DENY;
    }

    size_t slen = 0;
    const uint8_t *secret = bc_secret(&slen);
    if (!secret || slen == 0) {
        LHT_METRICS_INC(bc_fail_closed_total);
        lsi_session_set_status(session, 500);
        lsi_session_end_resp(session);
        return LSI_DENY;
    }

    time_t now = time(NULL);
    lht_altcha_verify_out_t vout;
    memset(&vout, 0, sizeof(vout));
    int is_json = req_is_json_ct(session);
    int vrc = lht_altcha_verify_post((const uint8_t *)body, body_len, is_json, secret, slen,
                                     rctx->altcha_host, strlen(rctx->altcha_host), rctx->altcha_ip,
                                     strlen(rctx->altcha_ip), (int64_t)now,
                                     (uint64_t)rctx->altcha_max_number, &vout);

    int replay_ok = 0;
    if (vrc == LHT_RS_OK) {
        char replay_key[72];
        snprintf(replay_key, sizeof(replay_key), "a:%s:%s", rctx->altcha_docroot_hash,
                 vout.challenge_hash_hex);
        /* Fail-closed: only return value 0 (first-time insert) is accepted. */
        if (shm_atomic_replay_insert(replay_key, now, (time_t)vout.expires_unix) == 0)
            replay_ok = 1;
    }

    if (vrc == LHT_RS_OK && replay_ok) {
        LHT_METRICS_INC(altcha_passed_total);
        (void)shm_atomic_clear_challenge_state(rctx->altcha_ip_key);

        /* Mint unified BotChallenge cookie bound to directory's effective difficulty */
        char cookie_val[128];
        bc_mint_cookie_scoped(rctx->altcha_ip, rctx->altcha_host, rctx->altcha_difficulty,
                              rctx->altcha_cookie_ttl, cookie_val, sizeof(cookie_val));
        char setc[256];
        snprintf(setc, sizeof(setc), "%s=%s; Path=/; Max-Age=%ld; HttpOnly; SameSite=Lax%s",
                 BC_COOKIE_NAME, cookie_val, rctx->altcha_cookie_ttl,
                 rctx->altcha_is_https ? "; Secure" : "");
        lsi_session_add_resp_header(session, "Set-Cookie", 10, setc, (int)strlen(setc));
        lsi_session_add_resp_header(session, "Cache-Control", 13, "no-store", 8);
        if (rctx->altcha_debug_header)
            lsi_session_set_resp_header(session, "X-LiteHTTPD-Challenge", 21, "altcha-solved", 13);

        if (rctx->altcha_invisible && hdr_wants_json(session)) {
            lsi_session_set_status(session, 204);
            lsi_session_end_resp(session);
            return LSI_DENY;
        }
        lsi_session_set_status(session, 302);
        const char *loc = target_is_safe_location(vout.clean_target, vout.clean_target_len)
                              ? vout.clean_target
                              : "/";
        int loc_len = (loc == vout.clean_target) ? (int)vout.clean_target_len : 1;
        lsi_session_set_resp_header(session, "Location", 8, loc, loc_len);
        lsi_session_end_resp(session);
        return LSI_DENY;
    }

    /* Verification or replay check failed -> unified MaxTries / firewalld escalation */
    if (vrc == LHT_RS_OK && !replay_ok)
        LHT_METRICS_INC(altcha_replay_total);
    LHT_METRICS_INC(altcha_failed_total);
    int frc = bc_record_challenge_failure(
        session, rctx->altcha_ip_key, rctx->altcha_ip, rctx->altcha_max_tries,
        rctx->altcha_block_ttl, rctx->altcha_fail_window, rctx->altcha_escalate_fw,
        rctx->altcha_deny_after_max, 0, rctx->altcha_debug_header);
    if (frc == BC_DENY)
        return LSI_DENY;

    lsi_session_set_status(session, 400);
    lsi_session_add_resp_header(session, "Cache-Control", 13, "no-store", 8);
    if (hdr_wants_json(session)) {
        const char *err_json = "{\"error\":\"verification_failed\"}";
        lsi_session_add_resp_header(session, "Content-Type", 12, "application/json", 16);
        lsi_session_set_resp_body(session, err_json, (int)strlen(err_json));
    } else {
        const char *err_txt = "Verification failed\n";
        lsi_session_add_resp_header(session, "Content-Type", 12, "text/plain; charset=utf-8", 25);
        lsi_session_set_resp_body(session, err_txt, (int)strlen(err_txt));
    }
    lsi_session_end_resp(session);
    return LSI_DENY;
}

int on_altcha_rcvd_req_body_hook(lsi_param_t *param)
{
    if (!param || !param->session)
        return LSI_OK;

    lsi_session_t *session = (lsi_session_t *)param->session;
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
    if (!rctx || !rctx->altcha_pending)
        return LSI_OK; /* Zero overhead for non-ALTCHA requests */

    if (!g_api || !g_api->get_req_body_buf || !g_api->get_body_buf_size ||
        !g_api->acquire_body_buf_block) {
        rctx->altcha_pending = 0;
        return LSI_OK;
    }

    void *buf = g_api->get_req_body_buf((const lsi_session_t *)session);
    if (!buf)
        return altcha_verify_and_respond(session, rctx, "", 0);

    int64_t total = g_api->get_body_buf_size(buf);
    if (total <= 0)
        return altcha_verify_and_respond(session, rctx, "", 0);
    if (total > ALTCHA_MAX_POST_BYTES)
        return altcha_verify_and_respond(session, rctx, "x", (size_t)total);

    char *raw = (char *)malloc(ALTCHA_MAX_POST_BYTES + 1);
    if (!raw)
        return altcha_verify_and_respond(session, rctx, "", 0);
    size_t copied = 0;
    int64_t off = 0;
    while (off < total && copied < ALTCHA_MAX_POST_BYTES) {
        int64_t block_off = off;
        int blen = 0;
        const char *blk = g_api->acquire_body_buf_block(buf, block_off, &blen);
        if (!blk || blen <= 0)
            break;
        size_t take = (size_t)blen;
        if (copied + take > ALTCHA_MAX_POST_BYTES)
            take = ALTCHA_MAX_POST_BYTES - copied;
        memcpy(raw + copied, blk, take);
        copied += take;
        off += blen;
        if (g_api->release_body_buf_block)
            g_api->release_body_buf_block(buf, block_off);
    }
    raw[copied] = '\0';
    int rc = altcha_verify_and_respond(session, rctx, raw, copied);
    free(raw);
    return rc;
}

static int altcha_read_and_verify_handler(const lsi_session_t *pSession)
{
    if (!pSession)
        return 0;
    lsi_session_t *session = (lsi_session_t *)pSession;
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
    if (rctx && rctx->altcha_responded)
        return 0;
    if (!rctx || !rctx->altcha_pending) {
        if (rctx)
            rctx->altcha_responded = 1;
        lsi_session_set_status(session, 400);
        lsi_session_add_resp_header(session, "Cache-Control", 13, "no-store", 8);
        lsi_session_end_resp(session);
        return 0;
    }

    if (g_api && g_api->is_req_body_finished && !g_api->is_req_body_finished(pSession))
        return 0; /* Wait for on_read_req_body once full body arrives */

    char *raw = (char *)malloc(ALTCHA_MAX_POST_BYTES + 2);
    if (!raw) {
        (void)altcha_verify_and_respond(session, rctx, "", 0);
        return 0;
    }
    size_t copied = 0;

    if (g_api && g_api->get_req_body_buf && g_api->get_body_buf_size &&
        g_api->acquire_body_buf_block) {
        void *buf = g_api->get_req_body_buf(pSession);
        if (buf) {
            int64_t total = g_api->get_body_buf_size(buf);
            if (total > (int64_t)ALTCHA_MAX_POST_BYTES) {
                free(raw);
                (void)altcha_verify_and_respond(session, rctx, "x", (size_t)total);
                return 0;
            }
            int64_t off = 0;
            while (off < total && copied < ALTCHA_MAX_POST_BYTES) {
                int64_t block_off = off;
                int blen = 0;
                const char *blk = g_api->acquire_body_buf_block(buf, block_off, &blen);
                if (!blk || blen <= 0)
                    break;
                size_t take = (size_t)blen;
                if (copied + take > ALTCHA_MAX_POST_BYTES)
                    take = ALTCHA_MAX_POST_BYTES - copied;
                memcpy(raw + copied, blk, take);
                copied += take;
                off += blen;
                if (g_api->release_body_buf_block)
                    g_api->release_body_buf_block(buf, block_off);
            }
        }
    }

    if (copied == 0 && g_api && g_api->read_req_body) {
        while (copied <= ALTCHA_MAX_POST_BYTES) {
            int n = g_api->read_req_body(pSession, raw + copied,
                                         (int)(ALTCHA_MAX_POST_BYTES + 1 - copied));
            if (n <= 0)
                break;
            copied += (size_t)n;
        }
    }

    raw[copied] = '\0';
    (void)altcha_verify_and_respond(session, rctx, raw, copied);
    free(raw);
    return 0;
}

lsi_reqhdlr_t g_altcha_req_handler = {
    altcha_read_and_verify_handler, /* begin_process */
    altcha_read_and_verify_handler, /* on_read_req_body */
    NULL,                           /* on_write_resp */
    NULL,                           /* on_clean_up */
    NULL,                           /* ts_hdlr_ctx */
    NULL,                           /* ts_enqueue_req */
    NULL,                           /* ts_cancel_req */
};
