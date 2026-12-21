/**
 * htaccess_exec_brute_force.c - Brute force protection executor implementation
 *
 * Tracks per-IP failed login attempts via bounded atomic SHM counters and
 * triggers non-blocking block (403 + optional firewalld escalation) or
 * throttle (429 + Retry-After, never usleep in the single-threaded event loop).
 */
#include "htaccess_exec_brute_force.h"
#include "htaccess_cidr.h"
#include "htaccess_client_ip.h"
#include "htaccess_firewall_client.h"
#include "htaccess_metrics.h"
#include "htaccess_req_ctx.h"
#include "htaccess_shm.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int bf_is_v4_mapped(const uint8_t v6[16])
{
    static const uint8_t pfx[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    return memcmp(v6, pfx, 12) == 0;
}

/* Space/comma-separated IPv4 + IPv6 CIDR matcher with ::ffff: unwrap so
 * dual-stack reverse proxies match IPv4 CIDRs and are never self-banned. */
static int is_ip_whitelisted(const char *ip, const char *whitelist)
{
    if (!ip || !whitelist || !whitelist[0])
        return 0;

    uint32_t v4_ip = 0;
    int have_v4 = (ip_parse(ip, &v4_ip) == 0);
    uint8_t v6_ip[16];
    int have_v6 = 0;
    if (!have_v4 && ip_parse_v6(ip, v6_ip) == 0) {
        have_v6 = 1;
        if (bf_is_v4_mapped(v6_ip)) {
            v4_ip = ((uint32_t)v6_ip[12] << 24) | ((uint32_t)v6_ip[13] << 16) |
                    ((uint32_t)v6_ip[14] << 8) | (uint32_t)v6_ip[15];
            have_v4 = 1;
        }
    }
    if (!have_v4 && !have_v6)
        return 0;

    char *copy = strdup(whitelist);
    if (!copy)
        return 0;

    int hit = 0;
    char *saveptr = NULL;
    for (char *tok = strtok_r(copy, " ,\t", &saveptr); tok;
         tok = strtok_r(NULL, " ,\t", &saveptr)) {
        if (strchr(tok, ':')) {
            cidr_v6_t c6;
            if (have_v6 && cidr_v6_parse(tok, &c6) == 0 && cidr_v6_match(&c6, v6_ip)) {
                hit = 1;
                break;
            }
        } else {
            cidr_v4_t c4;
            if (have_v4 && cidr_parse(tok, &c4) == 0 && cidr_match(&c4, v4_ip)) {
                hit = 1;
                break;
            }
        }
    }
    free(copy);
    return hit;
}

static int bf_hex_digit(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static size_t bf_pct_decode(const char *src, size_t src_len, char *dst, size_t dst_cap)
{
    size_t w = 0;
    for (size_t i = 0; i < src_len && w + 1u < dst_cap; i++) {
        if (src[i] == '%' && i + 2u < src_len) {
            int hi = bf_hex_digit(src[i + 1u]);
            int lo = bf_hex_digit(src[i + 2u]);
            if (hi >= 0 && lo >= 0) {
                dst[w++] = (char)((hi << 4) | lo);
                i += 2u;
                continue;
            }
        }
        dst[w++] = src[i];
    }
    dst[w] = '\0';
    return w;
}

static int bf_match_protected_paths(const char *uri, int uri_len, const char **paths, int num_paths)
{
    /* Collapse redundant leading slashes (e.g. "//wp-login.php") */
    while (uri_len > 1 && uri[0] == '/' && uri[1] == '/') {
        uri++;
        uri_len--;
    }

    for (int i = 0; i < num_paths; i++) {
        if (!paths[i])
            continue;
        size_t plen = strlen(paths[i]);
        if ((size_t)uri_len >= plen && strncasecmp(uri, paths[i], plen) == 0) {
            if ((size_t)uri_len == plen)
                return 1;
            char next = uri[plen];
            if (next == '\0' || next == '/' || next == '?')
                return 1;
        }
    }
    return 0;
}

static int is_protected_path(const char *uri, int uri_len, const char **paths, int num_paths)
{
    if (!uri || uri_len <= 0 || !paths || num_paths <= 0)
        return 1;

    if (bf_match_protected_paths(uri, uri_len, paths, num_paths))
        return 1;

    /* Also check percent-decoded path so /%77p-login.php cannot evade BruteForceProtectPath. */
    char stack_dec[512];
    char *heap_dec = NULL;
    char *dec = stack_dec;
    size_t dcap = sizeof(stack_dec);
    if ((size_t)uri_len >= dcap) {
        dcap = (size_t)uri_len + 1u;
        heap_dec = (char *)malloc(dcap);
        if (!heap_dec)
            return 1; /* fail closed: treat as protected on OOM */
        dec = heap_dec;
    }
    size_t dlen = bf_pct_decode(uri, (size_t)uri_len, dec, dcap);
    int matched = (dlen > 0) ? bf_match_protected_paths(dec, (int)dlen, paths, num_paths) : 0;
    free(heap_dec);
    return matched;
}

static uint64_t bf_docroot_hash(const char *doc_root, int dr_len)
{
    /* Trim trailing slashes while preserving root "/" */
    while (dr_len > 1 && doc_root[dr_len - 1] == '/')
        dr_len--;

    uint64_t h = 14695981039346656037ULL;
    int prev_slash = 0;
    for (int i = 0; i < dr_len; i++) {
        unsigned char c = (unsigned char)doc_root[i];
        if (c == '/') {
            if (prev_slash)
                continue; /* collapse repeated slashes */
            prev_slash = 1;
        } else {
            prev_slash = 0;
        }
        h ^= (uint64_t)c;
        h *= 1099511628211ULL;
    }
    return h;
}

static void bf_normalize_ip(const char *raw, char *out, size_t out_sz)
{
    uint8_t v6[16];
    if (ip_parse_v6(raw, v6) == 0) {
        if (bf_is_v4_mapped(v6)) {
            snprintf(out, out_sz, "%u.%u.%u.%u", v6[12], v6[13], v6[14], v6[15]);
            return;
        }
        if (inet_ntop(AF_INET6, v6, out, (socklen_t)out_sz) != NULL)
            return;
    }
    snprintf(out, out_sz, "%s", raw);
}

int bf_format_shm_key(const char *doc_root, int dr_len, const char *effective_ip, char *out,
                      size_t out_sz)
{
    if (!doc_root || dr_len <= 0 || !effective_ip || !effective_ip[0] || !out || out_sz == 0)
        return -1;
    char norm_ip[64];
    bf_normalize_ip(effective_ip, norm_ip, sizeof(norm_ip));
    uint64_t vh = bf_docroot_hash(doc_root, dr_len);
    int n = snprintf(out, out_sz, "b:%016llx:%s", (unsigned long long)vh, norm_ip);
    if (n < 0 || (size_t)n >= out_sz)
        return -1;
    return 0;
}

int exec_brute_force(lsi_session_t *session, const htaccess_directive_t *directives,
                     const char *client_ip, int count_attempt)
{
    const htaccess_directive_t *dir;
    int enabled = 0;
    int allowed_attempts = BF_DEFAULT_ALLOWED_ATTEMPTS;
    int window_sec = BF_DEFAULT_WINDOW_SEC;
    bf_action_t action = BF_ACTION_BLOCK;
    int throttle_ms = BF_DEFAULT_THROTTLE_MS;
    int use_xff = 0;
    int xff_explicit_off = 0;
    const char *whitelist_cidrs = NULL;
    char trusted_proxy_buf[1024];
    trusted_proxy_buf[0] = '\0';
    int trusted_proxy_overflow = 0;
    const char *protect_paths[32];
    int num_paths = 0;

    if (!session || !directives || !client_ip)
        return LSI_OK;

    for (dir = directives; dir; dir = dir->next) {
        switch (dir->type) {
        case DIR_BRUTE_FORCE_PROTECTION:
            enabled = dir->data.brute_force.enabled;
            break;
        case DIR_BRUTE_FORCE_ALLOWED_ATTEMPTS:
            allowed_attempts = dir->data.brute_force.allowed_attempts;
            break;
        case DIR_BRUTE_FORCE_WINDOW:
            window_sec = dir->data.brute_force.window_sec;
            break;
        case DIR_BRUTE_FORCE_ACTION:
            action = dir->data.brute_force.action;
            break;
        case DIR_BRUTE_FORCE_THROTTLE_DURATION:
            throttle_ms = dir->data.brute_force.throttle_ms;
            break;
        case DIR_BRUTE_FORCE_X_FORWARDED_FOR:
            use_xff = dir->data.brute_force.enabled;
            break;
        case DIR_BRUTE_FORCE_WHITELIST:
            whitelist_cidrs = dir->value;
            break;
        case DIR_BRUTE_FORCE_TRUSTED_PROXY:
            break;
        case DIR_BRUTE_FORCE_PROTECT_PATH:
            if (num_paths < 32 && dir->value)
                protect_paths[num_paths++] = dir->value;
            break;
        default:
            break;
        }
    }

    if (!enabled)
        return LSI_OK;
    if (htaccess_merge_trusted_proxies(directives, 1, 0, trusted_proxy_buf,
                                       sizeof(trusted_proxy_buf), &xff_explicit_off) != 0) {
        trusted_proxy_overflow = 1;
        trusted_proxy_buf[0] = '\0';
    }
    if (allowed_attempts < 1)
        allowed_attempts = BF_DEFAULT_ALLOWED_ATTEMPTS;
    if (window_sec < 1)
        window_sec = BF_DEFAULT_WINDOW_SEC;

    /* Unified client IP resolution (ESI subrequest HMAC guard + PROXY_REMOTE_ADDR
     * when trusted proxies are configured or XFF is explicitly off + multi-hop XFF peeling). */
    char effective_ip[64];
    int peer_trusted = 0;
    int ip_rc = -1;
    if (use_xff && trusted_proxy_overflow) {
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] BruteForceTrustedProxy list overflow; ignoring X-Forwarded-For");
        ip_rc = htaccess_resolve_client_ip_ex(session, "", 0, effective_ip, sizeof(effective_ip),
                                              &peer_trusted);
    } else if (use_xff && !trusted_proxy_buf[0]) {
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] BruteForceXForwardedFor is On but no "
                "BruteForceTrustedProxy configured; ignoring X-Forwarded-For "
                "and using the direct peer IP");
        ip_rc = htaccess_resolve_client_ip_ex(session, "", 0, effective_ip, sizeof(effective_ip),
                                              &peer_trusted);
    } else if (use_xff) {
        ip_rc = htaccess_resolve_client_ip_ex(session, trusted_proxy_buf, 1, effective_ip,
                                              sizeof(effective_ip), &peer_trusted);
    } else {
        ip_rc = htaccess_resolve_client_ip_ex(session, "", !xff_explicit_off, effective_ip,
                                              sizeof(effective_ip), &peer_trusted);
    }

    if (ip_rc == HTACCESS_CIP_ERR_ESI_FORGED) {
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] BruteForce: forged ESI subrequest header from loopback, denying (403)");
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        return LSI_ERROR;
    }
    if (ip_rc != 0) {
        if (getenv("PROXY_REMOTE_ADDR") != NULL) {
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            return LSI_ERROR;
        }
        /* Direct-call fallback when session->client_ip is unset (e.g. unit tests);
         * still enforces the loopback ESI subrequest HMAC guard. */
        char esi_ip[64];
        int esi_rc = htaccess_esi_subreq_guard(session, client_ip, esi_ip, sizeof(esi_ip));
        if (esi_rc < 0) {
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            return LSI_ERROR;
        }
        const char *fallback_ip = (esi_rc > 0) ? esi_ip : client_ip;
        char peeled[64];
        if (esi_rc == 0 && use_xff && !trusted_proxy_overflow && trusted_proxy_buf[0] &&
            htaccess_peel_xff_headers(session, fallback_ip, trusted_proxy_buf, peeled,
                                      sizeof(peeled), &peer_trusted) == 0 &&
            peeled[0]) {
            fallback_ip = peeled;
        }
        bf_normalize_ip(fallback_ip, effective_ip, sizeof(effective_ip));
    }

    if (whitelist_cidrs && is_ip_whitelisted(effective_ip, whitelist_cidrs))
        return LSI_OK;

    if (num_paths > 0) {
        int uri_len = 0;
        const char *uri = lsi_session_get_uri(session, &uri_len);
        if (!is_protected_path(uri, uri_len, protect_paths, num_paths))
            return LSI_OK;
    }

    /* Method check:
     * - BF_COUNT_ALWAYS (2): forced count (e.g. failed HTTP Basic Auth on any method)
     * - BF_COUNT_POST (1): count POST requests (login submissions); GET still
     *   enforces existing blocks without inflating attempt_count/excess. */
    int is_post = 0;
    {
        int method_len = 0;
        const char *method = lsi_session_get_method(session, &method_len);
        if (method && method_len == 4 && (method[0] == 'P' || method[0] == 'p') &&
            (method[1] == 'O' || method[1] == 'o') && (method[2] == 'S' || method[2] == 's') &&
            (method[3] == 'T' || method[3] == 't'))
            is_post = 1;
    }
    int should_count =
        (count_attempt >= BF_COUNT_ALWAYS) || (count_attempt == BF_COUNT_POST && is_post);

    /* Namespace key by authoritative server-side doc_root (64-bit FNV-1a).
     * Never use untrusted client Host: headers, which attackers can randomize
     * on default/wildcard vhosts to bypass limits and flood SHM. If doc_root
     * is unavailable (cannot happen in mod_htaccess production pipeline),
     * fail open with a warning rather than silently merging cross-site buckets. */
    char bf_key[72];
    int dr_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &dr_len);
    if (bf_format_shm_key(doc_root, dr_len, effective_ip, bf_key, sizeof(bf_key)) != 0) {
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] BruteForce: missing server doc_root for %s, skipping counter",
                effective_ip);
        return LSI_OK;
    }

    time_t now = time(NULL);
    shm_cleanup_expired(now);

    brute_force_record_t cur = {0};
    int over_limit = 0;
    int first_crossing = 0;

    htaccess_req_ctx_t *rctx_bf = htaccess_req_ctx_get(session, 0);
    if (should_count && count_attempt == BF_COUNT_POST && rctx_bf) {
        for (uint8_t i = 0; i < rctx_bf->bf_counted_count; i++) {
            if (strcmp(rctx_bf->bf_counted_keys[i], bf_key) == 0) {
                /* Already counted this exact (doc_root, effective_ip) bucket on an earlier
                 * hop of the same URI_MAP pass; still run the read-only active-block check. */
                should_count = 0;
                break;
            }
        }
    }

    if (should_count) {
        if (shm_atomic_window_increment(bf_key, now, window_sec, &cur) != 0) {
            /* SHM unavailable — degrade gracefully without crashing */
            return LSI_OK;
        }
        if (count_attempt == BF_COUNT_POST && rctx_bf &&
            rctx_bf->bf_counted_count < HTACCESS_BF_COUNTED_SLOTS) {
            snprintf(rctx_bf->bf_counted_keys[rctx_bf->bf_counted_count],
                     sizeof(rctx_bf->bf_counted_keys[0]), "%s", bf_key);
            rctx_bf->bf_counted_count++;
        }
        LHT_METRICS_INC(bruteforce_failures_total);
        if ((cur.blocked_until > now) || cur.attempt_count > allowed_attempts) {
            over_limit = 1;
            first_crossing =
                (cur.blocked_until <= now && cur.attempt_count == allowed_attempts + 1);
            if (action != BF_ACTION_LOG && action != BF_ACTION_CHALLENGE &&
                action != BF_ACTION_CHALLENGE_DROP && cur.blocked_until <= now)
                (void)shm_set_blocked_until(bf_key, now + (time_t)window_sec);
        }
    } else {
        /* Read-only check: block already-exceeded IPs (consistent `>` threshold
         * matching the counting path, plus explicit blocked_until guard). */
        brute_force_record_t *rec = shm_get_record(bf_key);
        if (rec &&
            ((rec->blocked_until > now) || ((now - rec->first_attempt) < (time_t)window_sec &&
                                            rec->attempt_count > allowed_attempts))) {
            cur = *rec;
            over_limit = 1;
        }
    }

    if (over_limit) {
        if (action == BF_ACTION_BLOCK) {
            LHT_METRICS_INC(bruteforce_blocked_total);
            if (first_crossing &&
                fw_client_block_with_source(effective_ip, window_sec, "brute-force") == 0) {
                LHT_METRICS_INC(bruteforce_fw_escalations_total);
                lsi_log(session, LSI_LOG_INFO,
                        "[htaccess] brute force: %s escalated to "
                        "firewall daemon (ttl %ds)",
                        effective_ip, window_sec);
            }
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            return LSI_ERROR;
        } else if (action == BF_ACTION_CHALLENGE) {
            return BF_CHALLENGE_REQUIRED;
        } else if (action == BF_ACTION_CHALLENGE_DROP) {
            return BF_CHALLENGE_DROP_REQUIRED;
        } else if (action == BF_ACTION_THROTTLE) {
            LHT_METRICS_INC(bruteforce_blocked_total);
            /* Non-blocking throttle: NEVER usleep() in OLS's single-threaded
             * worker event loop (a 30s sleep freezes every vhost on the worker).
             * Return 429 + Retry-After immediately and export BF_THROTTLE_MS. */
            int excess = cur.attempt_count - allowed_attempts;
            if (excess < 1)
                excess = 1;
            long long delay = (long long)throttle_ms * excess;
            if (delay > BF_MAX_THROTTLE_MS)
                delay = BF_MAX_THROTTLE_MS;
            if (delay < 0)
                delay = 0;
            int progressive_ms = (int)delay;
            char ms_str[32];
            snprintf(ms_str, sizeof(ms_str), "%d", progressive_ms);
            lsi_session_set_env(session, "BF_THROTTLE_MS", 14, ms_str, (int)strlen(ms_str));

            int retry_sec = (progressive_ms + 999) / 1000;
            if (retry_sec < 1)
                retry_sec = 1;
            char ra_str[16];
            snprintf(ra_str, sizeof(ra_str), "%d", retry_sec);
            lsi_session_add_resp_header(session, "Retry-After", 11, ra_str, (int)strlen(ra_str));
            lsi_session_set_status(session, 429);
            lsi_session_end_resp(session);
            return LSI_ERROR;
        } else if (action == BF_ACTION_LOG) {
            char log_str[256];
            snprintf(log_str, sizeof(log_str), "BruteForce: IP=%s attempts=%d (log mode)",
                     effective_ip, cur.attempt_count);
            lsi_session_set_env(session, "BF_LOG", 6, log_str, (int)strlen(log_str));
            return LSI_OK;
        }
    }

    return LSI_OK;
}
