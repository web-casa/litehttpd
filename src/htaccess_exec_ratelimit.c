/**
 * htaccess_exec_ratelimit.c — Per-IP rate limiting via bounded SHM counters.
 * Spec: docs/specs/rule-engine.md
 */
#include "htaccess_exec_ratelimit.h"
#include "htaccess_cidr.h"
#include "htaccess_firewall_client.h"
#include "htaccess_metrics.h"
#include "htaccess_shm.h"
#include "ls.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t rl_scope_hash(const char *doc_root, int dr_len, uint64_t source_hash,
                              int line_number, const ratelimit_config_t *cfg, const char *raw_value)
{
    while (dr_len > 1 && doc_root[dr_len - 1] == '/')
        dr_len--;

    uint64_t h = 14695981039346656037ULL;
    int prev_slash = 0;
    for (int i = 0; i < dr_len; i++) {
        unsigned char c = (unsigned char)doc_root[i];
        if (c == '/') {
            if (prev_slash)
                continue;
            prev_slash = 1;
        } else {
            prev_slash = 0;
        }
        h ^= (uint64_t)c;
        h *= 1099511628211ULL;
    }
    h ^= 0x1fu;
    h *= 1099511628211ULL;

    /* Mix declaring .htaccess file hash so identical RateLimit directives in
     * distinct subdirectories under the same doc_root do not collide. */
    for (int i = 0; i < 8; i++) {
        h ^= (source_hash >> (i * 8)) & 0xFFu;
        h *= 1099511628211ULL;
    }
    h ^= 0x1du;
    h *= 1099511628211ULL;

    char canon[80];
    int cn = snprintf(canon, sizeof(canon), "%d/%d/%d/%d/%d", line_number, cfg->requests,
                      cfg->window_secs, cfg->burst, cfg->action);
    for (int i = 0; i < cn && i < (int)sizeof(canon); i++) {
        h ^= (unsigned char)canon[i];
        h *= 1099511628211ULL;
    }
    if (raw_value) {
        h ^= 0x1eu;
        h *= 1099511628211ULL;
        for (const unsigned char *p = (const unsigned char *)raw_value; *p; p++) {
            h ^= (uint64_t)(*p);
            h *= 1099511628211ULL;
        }
    }
    return h; /* full 64-bit rule + declaring-file + doc_root scope hash -> 16 hex chars */
}

static int rl_is_v4_mapped(const uint8_t v6[16])
{
    static const uint8_t pfx[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    return memcmp(v6, pfx, 12) == 0;
}

static int rl_ip_in_cidrs(const char *ip, const char *list)
{
    if (!ip || !list || !list[0])
        return 0;

    uint32_t v4_ip = 0;
    int have_v4 = (ip_parse(ip, &v4_ip) == 0);
    uint8_t v6_ip[16];
    int have_v6 = 0;
    if (!have_v4 && ip_parse_v6(ip, v6_ip) == 0) {
        have_v6 = 1;
        if (rl_is_v4_mapped(v6_ip)) {
            v4_ip = ((uint32_t)v6_ip[12] << 24) | ((uint32_t)v6_ip[13] << 16) |
                    ((uint32_t)v6_ip[14] << 8) | (uint32_t)v6_ip[15];
            have_v4 = 1;
        }
    }
    if (!have_v4 && !have_v6)
        return 0;

    char *copy = strdup(list);
    if (!copy)
        return 0;
    int hit = 0;
    char *sp = NULL;
    for (char *tok = strtok_r(copy, " ,\t", &sp); tok; tok = strtok_r(NULL, " ,\t", &sp)) {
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

static int rl_valid_ip_literal(const char *s)
{
    struct in_addr v4;
    struct in6_addr v6;
    return s && s[0] && (inet_pton(AF_INET, s, &v4) == 1 || inet_pton(AF_INET6, s, &v6) == 1);
}

static void rl_normalize_ip(const char *raw, char *out, size_t out_sz)
{
    uint8_t v6[16];
    if (ip_parse_v6(raw, v6) == 0) {
        if (rl_is_v4_mapped(v6)) {
            snprintf(out, out_sz, "%u.%u.%u.%u", v6[12], v6[13], v6[14], v6[15]);
            return;
        }
        if (inet_ntop(AF_INET6, v6, out, (socklen_t)out_sz) != NULL)
            return;
    }
    snprintf(out, out_sz, "%s", raw);
}

static void rl_extract_rightmost_xff(const char *xff, int xff_len, char *out, size_t out_sz)
{
    out[0] = '\0';
    if (!xff || xff_len <= 0)
        return;
    const char *end = xff + xff_len;
    while (end > xff && (end[-1] == ' ' || end[-1] == '\t'))
        end--;
    const char *start = end;
    while (start > xff && start[-1] != ',')
        start--;
    while (start < end && (*start == ' ' || *start == '\t'))
        start++;
    size_t len = (size_t)(end - start);
    if (len == 0 || len > 45 || len >= out_sz)
        return;
    memcpy(out, start, len);
    out[len] = '\0';
    if (!rl_valid_ip_literal(out))
        out[0] = '\0';
}

#define RL_MAX_REQUESTS 1000000
#define RL_MAX_WINDOW 86400
#define RL_MAX_BURST 1000000

static int parse_clamped_pos(const char *s, int def_val, int max_val)
{
    if (!s)
        return def_val;
    char *ep = NULL;
    long v = strtol(s, &ep, 10);
    if (ep == s || v <= 0)
        return def_val;
    if (v > max_val)
        return max_val;
    return (int)v;
}

static int parse_window_secs(const char *s)
{
    if (!s || !*s)
        return 0;
    errno = 0;
    char *ep = NULL;
    long v = strtol(s, &ep, 10);
    if (ep == s)
        return 0;
    int overflow = (errno == ERANGE && v > 0);
    int neg_or_zero = (v <= 0);

    long mult = 1;
    if (*ep == 's' || *ep == 'S') {
        mult = 1;
        ep++;
    } else if (*ep == 'm' || *ep == 'M') {
        mult = 60;
        ep++;
    } else if (*ep == 'h' || *ep == 'H') {
        mult = 3600;
        ep++;
    }
    if (*ep != '\0' && *ep != ' ' && *ep != '\t')
        return 0; /* Reject invalid suffixes instead of silently truncating. */

    if (overflow)
        return RL_MAX_WINDOW;
    if (neg_or_zero)
        return -1;
    if (v > (long)RL_MAX_WINDOW / mult)
        return RL_MAX_WINDOW;
    return (int)(v * mult);
}

ratelimit_config_t ratelimit_parse(const char *value)
{
    ratelimit_config_t cfg = {.requests = 0, .window_secs = 60, .burst = 0, .action = 0};
    if (!value)
        return cfg;

    /* Format: "N/M[s|m|h] [burst=B] [action=deny|throttle|log|challenge|ban]" */
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", value);

    char *slash = strchr(buf, '/');
    if (!slash)
        return cfg;
    *slash = '\0';
    int win = parse_window_secs(slash + 1);
    if (win == 0)
        return cfg;
    cfg.requests = parse_clamped_pos(buf, 100, RL_MAX_REQUESTS);
    cfg.window_secs = (win < 0) ? 60 : win;
    cfg.burst = 0; /* no implicit 2x multiplier when burst= is omitted */
    cfg.action = RL_ACTION_DENY;

    /* Advance past window token (e.g. "60" or "60s") before scanning key=val tokens. */
    char *rest = slash + 1;
    while (*rest && *rest != ' ' && *rest != '\t')
        rest++;

    char *saveptr = NULL;
    for (char *tok = strtok_r(rest, " \t", &saveptr); tok; tok = strtok_r(NULL, " \t", &saveptr)) {
        if (strncmp(tok, "burst=", 6) == 0) {
            char *ep = NULL;
            long b = strtol(tok + 6, &ep, 10);
            if (ep == tok + 6 || *ep != '\0' || b <= 0)
                cfg.burst = 0;
            else if (b > RL_MAX_BURST)
                cfg.burst = RL_MAX_BURST;
            else
                cfg.burst = (int)b;
        } else if (strncmp(tok, "action=", 7) == 0) {
            const char *act = tok + 7;
            if (strcmp(act, "throttle") == 0)
                cfg.action = RL_ACTION_THROTTLE;
            else if (strcmp(act, "log") == 0)
                cfg.action = RL_ACTION_LOG;
            else if (strcmp(act, "challenge") == 0)
                cfg.action = RL_ACTION_CHALLENGE;
            else if (strcmp(act, "ban") == 0)
                cfg.action = RL_ACTION_BAN;
            else
                cfg.action = RL_ACTION_DENY;
        }
    }

    return cfg;
}

int exec_ratelimit_scoped(lsi_session_t *session, const htaccess_directive_t *dir,
                          const htaccess_directive_t *all_directives)
{
    if (!session || !dir || !dir->value)
        return LSI_OK;

    ratelimit_config_t cfg = ratelimit_parse(dir->value);
    if (cfg.requests <= 0)
        return LSI_OK;

    /* Resolve direct peer IP */
    char peer[64] = {0};
    int ip_len_tmp = 0;
    const char *ip_result = lsi_session_get_client_ip(session, &ip_len_tmp);
    if (!ip_result || ip_len_tmp <= 0)
        return LSI_OK;
    size_t copy_len = (size_t)ip_len_tmp < sizeof(peer) - 1 ? (size_t)ip_len_tmp : sizeof(peer) - 1;
    memcpy(peer, ip_result, copy_len);
    peer[copy_len] = '\0';

    /* Honor trusted proxy X-Forwarded-For if configured in the same scope
     * (unless explicitly disabled via BruteForceXForwardedFor Off). */
    char effective_ip[64];
    rl_normalize_ip(peer, effective_ip, sizeof(effective_ip));
    if (all_directives) {
        const char *trusted_cidrs = NULL;
        int xff_explicit_off = 0;
        for (const htaccess_directive_t *d = all_directives; d; d = d->next) {
            if (d->type == DIR_BRUTE_FORCE_X_FORWARDED_FOR)
                xff_explicit_off = (d->data.brute_force.enabled == 0);
            if ((d->type == DIR_BRUTE_FORCE_TRUSTED_PROXY ||
                 d->type == DIR_BOT_CHALLENGE_TRUSTED_PROXY) &&
                d->value && d->value[0]) {
                trusted_cidrs = d->value;
            }
        }
        if (!xff_explicit_off && trusted_cidrs && rl_ip_in_cidrs(peer, trusted_cidrs)) {
            int xff_len = 0;
            const char *xff =
                lsi_session_get_req_header_by_name(session, "X-Forwarded-For", 15, &xff_len);
            char xff_ip[64];
            rl_extract_rightmost_xff(xff, xff_len, xff_ip, sizeof(xff_ip));
            if (xff_ip[0])
                rl_normalize_ip(xff_ip, effective_ip, sizeof(effective_ip));
        }
    }

    /* Rule+file+doc_root-scoped SHM key: "r:<16hex>:<ip>" (max 64 bytes + NUL
     * to fit brute_force_record_t.ip[72] without truncating full IPv6). Never
     * bucket by untrusted client Host: header; fail open if server doc_root is
     * absent rather than merging cross-site buckets. */
    int dr_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &dr_len);
    if (!doc_root || dr_len <= 0) {
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] RateLimit: missing server doc_root for %s, skipping counter",
                effective_ip);
        return LSI_OK;
    }
    char rl_key[72];
    uint64_t scope =
        rl_scope_hash(doc_root, dr_len, dir->source_hash, dir->line_number, &cfg, dir->value);
    int kn =
        snprintf(rl_key, sizeof(rl_key), "r:%016llx:%s", (unsigned long long)scope, effective_ip);
    if (kn < 0 || (size_t)kn >= sizeof(rl_key))
        return LSI_OK;

    time_t now = time(NULL);
    brute_force_record_t out = {0};
    if (shm_atomic_window_increment(rl_key, now, cfg.window_secs, &out) != 0) {
        /* SHM unavailable — fail-open with warning rather than reading stack garbage */
        lsi_log(session, LSI_LOG_WARN, "[htaccess] RateLimit: SHM counter unavailable for %s",
                effective_ip);
        return LSI_OK;
    }

    int current = out.attempt_count;
    if (current > cfg.requests + cfg.burst) {
        if (cfg.action == RL_ACTION_DENY) {
            LHT_METRICS_INC(ratelimit_blocked_total);
            lsi_log(session, LSI_LOG_WARN,
                    "[htaccess] RateLimit: %s exceeded %d/%ds (count=%d), denying", effective_ip,
                    cfg.requests, cfg.window_secs, current);
            return LSI_ERROR;
        } else if (cfg.action == RL_ACTION_THROTTLE) {
            LHT_METRICS_INC(ratelimit_blocked_total);
            long elapsed = (long)now - (long)out.first_attempt;
            int retry = (int)(cfg.window_secs - elapsed);
            if (retry < 1)
                retry = 1;
            char ra[16];
            snprintf(ra, sizeof(ra), "%d", retry);
            lsi_log(session, LSI_LOG_WARN,
                    "[htaccess] RateLimit: %s exceeded %d/%ds (count=%d), "
                    "429 retry-after=%d",
                    effective_ip, cfg.requests, cfg.window_secs, current, retry);
            lsi_session_set_status(session, 429);
            lsi_session_add_resp_header(session, "Retry-After", 11, ra, (int)strlen(ra));
            lsi_session_end_resp(session);
            return RL_THROTTLED;
        } else if (cfg.action == RL_ACTION_CHALLENGE) {
            lsi_log(session, LSI_LOG_INFO,
                    "[htaccess] RateLimit: %s exceeded %d/%ds (count=%d), escalating to challenge",
                    effective_ip, cfg.requests, cfg.window_secs, current);
            return RL_CHALLENGE_REQUIRED;
        } else if (cfg.action == RL_ACTION_BAN) {
            LHT_METRICS_INC(ratelimit_blocked_total);
            int ban_ttl = cfg.window_secs >= 300 ? cfg.window_secs : 300;
            int retry_secs = ban_ttl;
            if (out.blocked_until <= now) {
                if (fw_client_block_with_source(effective_ip, ban_ttl, "rate-limit") == 0) {
                    LHT_METRICS_INC(ratelimit_fw_escalations_total);
                    (void)shm_set_blocked_until(rl_key, now + (time_t)ban_ttl);
                    lsi_log(session, LSI_LOG_WARN,
                            "[htaccess] RateLimit: %s exceeded %d/%ds (count=%d), escalated to "
                            "firewalld (ttl=%ds)",
                            effective_ip, cfg.requests, cfg.window_secs, current, ban_ttl);
                } else {
                    /* Deduplicate UDS retries on the single-threaded worker when firewalld is down
                     */
                    int cooldown = ban_ttl < 30 ? ban_ttl : 30;
                    (void)shm_set_blocked_until(rl_key, now + (time_t)cooldown);
                    lsi_log(session, LSI_LOG_WARN,
                            "[htaccess] RateLimit: %s exceeded %d/%ds (count=%d), returning 429 "
                            "(firewalld unavailable)",
                            effective_ip, cfg.requests, cfg.window_secs, current);
                }
            } else {
                long rem = (long)out.blocked_until - (long)now;
                if (rem >= 1 && rem <= ban_ttl)
                    retry_secs = (int)rem;
            }
            char ra[16];
            snprintf(ra, sizeof(ra), "%d", retry_secs);
            lsi_session_set_status(session, 429);
            lsi_session_add_resp_header(session, "Retry-After", 11, ra, (int)strlen(ra));
            lsi_session_end_resp(session);
            return RL_BANNED;
        }
        /* RL_ACTION_LOG: log-only, fall through */
    }

    LHT_METRICS_INC(ratelimit_allowed_total);
    return LSI_OK;
}

int exec_ratelimit(lsi_session_t *session, const htaccess_directive_t *dir)
{
    return exec_ratelimit_scoped(session, dir, NULL);
}
