/**
 * htaccess_mod_config.c - OLS native module litehttpd_htaccess global config
 *
 * Implements the upstream OpenLiteSpeed 1.9.6 `lsi_confparser_t` ABI using a
 * writable prefix-safe `lsi_config_key_t[]` table, strict fail-closed value
 * validation, singleton deduplication, rwlock-guarded global snapshot, and
 * atomic publish that preserves the previous known-good config on any error.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "htaccess_mod_config.h"
#include "htaccess_dirwalker.h"
#include "htaccess_parser.h"
#include "htaccess_policy_integrity.h"
#include "ls.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* Compile-time verification against upstream OLS 1.9.6 include/ls.h ABI. */
_Static_assert(LSI_CFG_SERVER == 1 && LSI_CFG_LISTENER == 2 && LSI_CFG_VHOST == 4 &&
                   LSI_CFG_CONTEXT == 8,
               "LSI_CFG_LEVEL must match upstream OLS 1.9.6");
_Static_assert(offsetof(lsi_config_key_t, config_key) == 0u &&
                   offsetof(lsi_config_key_t, id) == sizeof(void *) &&
                   offsetof(lsi_config_key_t, level) == sizeof(void *) + sizeof(uint16_t) &&
                   sizeof(lsi_config_key_t) == 2u * sizeof(void *),
               "lsi_config_key_t ABI layout mismatch");
_Static_assert(offsetof(module_param_info_t, key_index) == 0u &&
                   offsetof(module_param_info_t, val_len) == sizeof(uint16_t) &&
                   offsetof(module_param_info_t, val) == sizeof(void *) &&
                   sizeof(module_param_info_t) == 2u * sizeof(void *),
               "module_param_info_t ABI layout mismatch");
_Static_assert(offsetof(lsi_confparser_t, parse_config) == 0u &&
                   offsetof(lsi_confparser_t, free_config) == sizeof(void *) &&
                   offsetof(lsi_confparser_t, config_keys) == 2u * sizeof(void *) &&
                   sizeof(lsi_confparser_t) == 3u * sizeof(void *),
               "lsi_confparser_t ABI layout mismatch");

#define LHT_MOD_CFG_STAT_CACHE_MIN_MS 0L
#define LHT_MOD_CFG_STAT_CACHE_MAX_MS 5000L
#define LHT_MOD_CFG_BC_DIFF_MIN 8L
#define LHT_MOD_CFG_BC_DIFF_MAX 24L
#define LHT_MOD_CFG_BC_TTL_MIN 0L
#define LHT_MOD_CFG_BC_TTL_MAX 2592000L
#define LHT_MOD_CFG_ALTCHA_MAX_NUM_MIN 1000L
#define LHT_MOD_CFG_ALTCHA_MAX_NUM_MAX 10000000L
#define LHT_MOD_CFG_RL_MAX_REQUESTS 1000000L
#define LHT_MOD_CFG_RL_MAX_WINDOW 86400L
#define LHT_MOD_CFG_RL_MAX_BURST 1000000L
#define LHT_MOD_CFG_MAX_PARAMS 1024

/*
 * Writable OLS 1.9.6 config key table (non-const because OLS checkConfigKeys()
 * mutates id/level if zero).
 *
 * CRITICAL PREFIX RULE: OLS `ModuleConfig::getKeyIndex` matches with
 * `strncasecmp(keys[i].config_key, key, key_len) == 0`. Sorting strictly by
 * key length ascending guarantees every shorter prefix precedes any longer key
 * sharing it (e.g., "BotChallenge" before "BotChallengeMode", "AIPolicy" before
 * "AIPolicySignal", "VerifiedBot" before "VerifiedBotSigPolicy").
 */
LHT_INTERNAL lsi_config_key_t lht_mod_config_keys[] = {
    {"ALTCHA", 1, LSI_CFG_SERVER},
    {"AIPolicy", 2, LSI_CFG_SERVER},
    {"RateLimit", 3, LSI_CFG_SERVER},
    {"VerifiedBot", 4, LSI_CFG_SERVER},
    {"BotChallenge", 5, LSI_CFG_SERVER},
    {"AIPolicySignal", 6, LSI_CFG_SERVER},
    {"AIPolicyVerify", 7, LSI_CFG_SERVER},
    {"PolicySignMode", 8, LSI_CFG_SERVER},
    {"ALTCHAMaxNumber", 9, LSI_CFG_SERVER},
    {"ALTCHAInvisible", 10, LSI_CFG_SERVER},
    {"BotChallengeTTL", 11, LSI_CFG_SERVER},
    {"BotChallengeMode", 12, LSI_CFG_SERVER},
    {"BruteForceWindow", 13, LSI_CFG_SERVER},
    {"BruteForceAction", 14, LSI_CFG_SERVER},
    {"BotChallengeAction", 15, LSI_CFG_SERVER},
    {"BotChallengePreset", 16, LSI_CFG_SERVER},
    {"BotChallengeProvider", 17, LSI_CFG_SERVER},
    {"BotChallengeEscalate", 18, LSI_CFG_SERVER},
    {"HTAccessStatCacheTTL", 19, LSI_CFG_SERVER},
    {"BruteForceProtection", 20, LSI_CFG_SERVER},
    {"VerifiedBotSigPolicy", 21, LSI_CFG_SERVER},
    {"BotChallengeDifficulty", 22, LSI_CFG_SERVER},
    {"LITEHTTPD_POLICY_SIGNING", 23, LSI_CFG_SERVER},
    {"BruteForceAllowedAttempts", 24, LSI_CFG_SERVER},
    {"HTACCESS_STAT_CACHE_TTL_MS", 25, LSI_CFG_SERVER},
    {NULL, 0, 0},
};

static const size_t k_mod_config_key_count =
    (sizeof(lht_mod_config_keys) / sizeof(lht_mod_config_keys[0])) - 1u;

static pthread_rwlock_t g_mod_cfg_rwlock = PTHREAD_RWLOCK_INITIALIZER;
static lht_mod_config_t g_global_storage;
static const void *g_global_source = NULL;
static uint64_t g_mod_config_gen = 1u;

static void mod_config_bump_gen_locked(void)
{
    uint64_t next = __atomic_add_fetch(&g_mod_config_gen, 1u, __ATOMIC_RELEASE);
    if (next == 0u)
        (void)__atomic_add_fetch(&g_mod_config_gen, 1u, __ATOMIC_RELEASE);
}

static void mod_config_clear_fields(lht_mod_config_t *cfg)
{
    if (!cfg)
        return;
    if (cfg->default_directives) {
        htaccess_directives_free(cfg->default_directives);
        cfg->default_directives = NULL;
    }
    cfg->has_stat_cache_ttl_ms = false;
    cfg->stat_cache_ttl_ms = 0;
    cfg->has_policy_sign_mode = false;
    cfg->policy_sign_mode = POLICY_SIGN_OFF;
    cfg->default_lines[0] = '\0';
    cfg->default_lines_len = 0;
}

static int mod_config_has_ctl_chars(const char *s, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == 0x7f || (c < 0x20 && c != '\t'))
            return 1;
    }
    return 0;
}

static void mod_config_trim_and_strip_comment(char *buf, size_t *len_io)
{
    size_t len = *len_io;
    while (len > 0 && (buf[len - 1] == ' ' || buf[len - 1] == '\t' || buf[len - 1] == '\r' ||
                       buf[len - 1] == '\n')) {
        buf[--len] = '\0';
    }

    size_t lead = 0;
    while (lead < len &&
           (buf[lead] == ' ' || buf[lead] == '\t' || buf[lead] == '\r' || buf[lead] == '\n')) {
        lead++;
    }
    if (lead > 0) {
        len -= lead;
        memmove(buf, buf + lead, len);
        buf[len] = '\0';
    }

    /* Strip unquoted trailing `# comment` (at start or after whitespace). */
    char quote = '\0';
    for (size_t i = 0; i < len; i++) {
        char c = buf[i];
        if (quote != '\0') {
            if (c == quote)
                quote = '\0';
            continue;
        }
        if (c == '\'' || c == '"') {
            quote = c;
            continue;
        }
        if (c == '#' && (i == 0 || buf[i - 1] == ' ' || buf[i - 1] == '\t')) {
            len = i;
            buf[len] = '\0';
            break;
        }
    }

    while (len > 0 && (buf[len - 1] == ' ' || buf[len - 1] == '\t' || buf[len - 1] == '\r' ||
                       buf[len - 1] == '\n')) {
        buf[--len] = '\0';
    }
    *len_io = len;
}

static int mod_config_append_line(lht_mod_config_t *cfg, const char *key, const char *val)
{
    if (!cfg || !key || !key[0] || !val || !val[0])
        return -1;
    size_t klen = strlen(key);
    size_t vlen = strlen(val);
    if (vlen > LHT_MOD_CFG_MAX_VALUE_LEN || mod_config_has_ctl_chars(key, klen) ||
        mod_config_has_ctl_chars(val, vlen)) {
        return -1;
    }
    size_t need = klen + 1u + vlen + 1u;
    if (need >= sizeof(cfg->default_lines) ||
        cfg->default_lines_len >= sizeof(cfg->default_lines) - need) {
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: module default directive buffer full (%zu bytes) adding '%s'",
                sizeof(cfg->default_lines), key);
        return -1;
    }
    char *dst = cfg->default_lines + cfg->default_lines_len;
    memcpy(dst, key, klen);
    dst[klen] = ' ';
    memcpy(dst + klen + 1u, val, vlen);
    dst[klen + 1u + vlen] = '\n';
    cfg->default_lines_len += need;
    cfg->default_lines[cfg->default_lines_len] = '\0';
    return 0;
}

static int mod_config_parse_int_range(const char *s, long min_v, long max_v, long *out)
{
    if (!s || !s[0] || !out)
        return -1;
    size_t i = 0;
    if (s[0] == '-') {
        if (min_v >= 0)
            return -1;
        i = 1;
    }
    if (!isdigit((unsigned char)s[i]))
        return -1;
    for (; s[i] != '\0'; i++) {
        if (!isdigit((unsigned char)s[i]))
            return -1;
    }
    char *ep = NULL;
    errno = 0;
    long v = strtol(s, &ep, 10);
    if (errno != 0 || ep == s || *ep != '\0' || v < min_v || v > max_v)
        return -1;
    *out = v;
    return 0;
}

static int mod_config_next_token(const char **p_io, char *out, size_t out_cap)
{
    const char *p = *p_io;
    while (*p == ' ' || *p == '\t')
        p++;
    if (*p == '\0') {
        *p_io = p;
        return 0;
    }
    const char *start = p;
    while (*p && *p != ' ' && *p != '\t')
        p++;
    size_t len = (size_t)(p - start);
    if (len >= out_cap)
        return -1;
    memcpy(out, start, len);
    out[len] = '\0';
    *p_io = p;
    return 1;
}

static int mod_config_is_on_off(const char *val)
{
    return (strcasecmp(val, "on") == 0 || strcasecmp(val, "off") == 0);
}

static int mod_config_validate_rl_window(const char *win_tok, long *out_secs)
{
    if (!win_tok || !win_tok[0] || !out_secs)
        return -1;
    size_t len = strlen(win_tok);
    long mult = 1;
    size_t digits = len;
    if (len > 1) {
        char last = win_tok[len - 1];
        if (last == 's' || last == 'S') {
            mult = 1;
            digits = len - 1;
        } else if (last == 'm' || last == 'M') {
            mult = 60;
            digits = len - 1;
        } else if (last == 'h' || last == 'H') {
            mult = 3600;
            digits = len - 1;
        }
    }
    if (digits == 0)
        return -1;
    char num_buf[32];
    if (digits >= sizeof(num_buf))
        return -1;
    for (size_t i = 0; i < digits; i++) {
        if (!isdigit((unsigned char)win_tok[i]))
            return -1;
    }
    memcpy(num_buf, win_tok, digits);
    num_buf[digits] = '\0';

    long base = 0;
    if (mod_config_parse_int_range(num_buf, 1L, LHT_MOD_CFG_RL_MAX_WINDOW / mult, &base) != 0)
        return -1;
    *out_secs = base * mult;
    return 0;
}

static int mod_config_normalize_ratelimit(const char *val, char *out, size_t out_cap)
{
    if (!val || !val[0] || !out || out_cap < 8)
        return -1;

    const char *p = val;
    char t1[128];
    int rc = mod_config_next_token(&p, t1, sizeof(t1));
    if (rc <= 0)
        return -1;

    char count_tok[64];
    char win_tok[64];
    char *slash = strchr(t1, '/');
    if (slash) {
        size_t clen = (size_t)(slash - t1);
        size_t wlen = strlen(slash + 1);
        if (clen == 0 || wlen == 0 || clen >= sizeof(count_tok) || wlen >= sizeof(win_tok))
            return -1;
        memcpy(count_tok, t1, clen);
        count_tok[clen] = '\0';
        memcpy(win_tok, slash + 1, wlen + 1u);
    } else {
        if (strlen(t1) >= sizeof(count_tok))
            return -1;
        memcpy(count_tok, t1, strlen(t1) + 1u);
        rc = mod_config_next_token(&p, win_tok, sizeof(win_tok));
        if (rc <= 0)
            return -1;
    }

    long reqs = 0;
    long win_secs = 0;
    if (mod_config_parse_int_range(count_tok, 1L, LHT_MOD_CFG_RL_MAX_REQUESTS, &reqs) != 0)
        return -1;
    if (mod_config_validate_rl_window(win_tok, &win_secs) != 0)
        return -1;

    int n = snprintf(out, out_cap, "%s/%s", count_tok, win_tok);
    if (n <= 0 || (size_t)n >= out_cap)
        return -1;
    size_t pos = (size_t)n;

    char opt[128];
    while ((rc = mod_config_next_token(&p, opt, sizeof(opt))) > 0) {
        if (strncmp(opt, "burst=", 6) == 0) {
            long burst = 0;
            if (mod_config_parse_int_range(opt + 6, 1L, LHT_MOD_CFG_RL_MAX_BURST, &burst) != 0)
                return -1;
        } else if (strncmp(opt, "action=", 7) == 0) {
            const char *act = opt + 7;
            if (strcmp(act, "deny") != 0 && strcmp(act, "throttle") != 0 &&
                strcmp(act, "log") != 0 && strcmp(act, "challenge") != 0 &&
                strcmp(act, "ban") != 0) {
                return -1;
            }
        } else {
            return -1;
        }
        int added = snprintf(out + pos, out_cap - pos, " %s", opt);
        if (added <= 0 || (size_t)added >= out_cap - pos)
            return -1;
        pos += (size_t)added;
    }
    return (rc < 0) ? -1 : 0;
}

static int mod_config_validate_aipolicy(const char *val)
{
    const char *p = val;
    char tok[128];
    int rc = mod_config_next_token(&p, tok, sizeof(tok));
    if (rc <= 0)
        return -1;

    if (strcasecmp(tok, "off") == 0) {
        return (mod_config_next_token(&p, tok, sizeof(tok)) == 0) ? 0 : -1;
    }

    int seen_search = 0;
    int seen_train = 0;
    int seen_input = 0;
    while (rc > 0) {
        char *eq = strchr(tok, '=');
        if (!eq || eq == tok || eq[1] == '\0')
            return -1;
        *eq = '\0';
        const char *k = tok;
        const char *v = eq + 1;
        if (strcasecmp(v, "allow") != 0 && strcasecmp(v, "deny") != 0 &&
            strcasecmp(v, "payment") != 0 && strcasecmp(v, "challenge") != 0) {
            return -1;
        }
        if (strcasecmp(k, "search") == 0) {
            if (seen_search)
                return -1;
            seen_search = 1;
        } else if (strcasecmp(k, "ai-train") == 0) {
            if (seen_train)
                return -1;
            seen_train = 1;
        } else if (strcasecmp(k, "ai-input") == 0) {
            if (seen_input)
                return -1;
            seen_input = 1;
        } else {
            return -1;
        }
        rc = mod_config_next_token(&p, tok, sizeof(tok));
    }
    if (rc < 0 || (!seen_search && !seen_train && !seen_input))
        return -1;
    return 0;
}

static int mod_config_apply_kv(lht_mod_config_t *cfg, const char *key, const char *val)
{
    if (!cfg || !key || !key[0] || !val || !val[0]) {
        lsi_log(NULL, LSI_LOG_ERROR, "mod_htaccess: empty module param key or value");
        return -1;
    }

    size_t klen = strlen(key);
    size_t vlen = strlen(val);
    if (vlen > LHT_MOD_CFG_MAX_VALUE_LEN || mod_config_has_ctl_chars(key, klen) ||
        mod_config_has_ctl_chars(val, vlen)) {
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: malformed or oversized module param '%s' (len=%zu)", key, vlen);
        return -1;
    }

    /* Scalar runtime params */
    if (strcasecmp(key, "HTAccessStatCacheTTL") == 0 ||
        strcasecmp(key, "HTACCESS_STAT_CACHE_TTL_MS") == 0) {
        long ms = 0;
        if (mod_config_parse_int_range(val, LHT_MOD_CFG_STAT_CACHE_MIN_MS,
                                       LHT_MOD_CFG_STAT_CACHE_MAX_MS, &ms) != 0) {
            lsi_log(NULL, LSI_LOG_ERROR, "mod_htaccess: invalid %s value '%s' (expected %ld..%ld)",
                    key, val, LHT_MOD_CFG_STAT_CACHE_MIN_MS, LHT_MOD_CFG_STAT_CACHE_MAX_MS);
            return -1;
        }
        cfg->has_stat_cache_ttl_ms = true;
        cfg->stat_cache_ttl_ms = (int)ms;
        return 0;
    }

    if (strcasecmp(key, "PolicySignMode") == 0 ||
        strcasecmp(key, "LITEHTTPD_POLICY_SIGNING") == 0) {
        policy_signing_mode_t mode = POLICY_SIGN_OFF;
        if (policy_integrity_parse_sign_mode(val, &mode) != 0) {
            lsi_log(NULL, LSI_LOG_ERROR, "mod_htaccess: invalid %s value '%s'", key, val);
            return -1;
        }
        cfg->has_policy_sign_mode = true;
        cfg->policy_sign_mode = (int)mode;
        return 0;
    }

    /* Synthesized 5D default .htaccess directives */
    if (strcasecmp(key, "BotChallenge") == 0) {
        if (mod_config_is_on_off(val)) {
            return mod_config_append_line(cfg, "BotChallenge", val);
        }
        if (strcasecmp(val, "on-demand") == 0 || strcasecmp(val, "always") == 0) {
            if (mod_config_append_line(cfg, "BotChallenge", "On") != 0)
                return -1;
            return mod_config_append_line(cfg, "BotChallengeMode", val);
        }
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: invalid BotChallenge value '%s' (expected On|Off|on-demand|always)",
                val);
        return -1;
    }

    if (strcasecmp(key, "BotChallengeMode") == 0) {
        if (strcasecmp(val, "always") == 0 || strcasecmp(val, "on-demand") == 0)
            return mod_config_append_line(cfg, "BotChallengeMode", val);
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: invalid BotChallengeMode value '%s' (expected always|on-demand)",
                val);
        return -1;
    }

    if (strcasecmp(key, "BotChallengeProvider") == 0) {
        if (strcasecmp(val, "builtin") == 0 || strcasecmp(val, "altcha") == 0)
            return mod_config_append_line(cfg, "BotChallengeProvider", val);
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: invalid BotChallengeProvider value '%s' (expected builtin|altcha)",
                val);
        return -1;
    }

    if (strcasecmp(key, "BotChallengeDifficulty") == 0) {
        long diff = 0;
        if (mod_config_parse_int_range(val, LHT_MOD_CFG_BC_DIFF_MIN, LHT_MOD_CFG_BC_DIFF_MAX,
                                       &diff) != 0) {
            lsi_log(NULL, LSI_LOG_ERROR,
                    "mod_htaccess: invalid BotChallengeDifficulty value '%s' (expected %ld..%ld)",
                    val, LHT_MOD_CFG_BC_DIFF_MIN, LHT_MOD_CFG_BC_DIFF_MAX);
            return -1;
        }
        return mod_config_append_line(cfg, "BotChallengeDifficulty", val);
    }

    if (strcasecmp(key, "BotChallengeTTL") == 0) {
        long ttl = 0;
        if (mod_config_parse_int_range(val, LHT_MOD_CFG_BC_TTL_MIN, LHT_MOD_CFG_BC_TTL_MAX, &ttl) !=
            0) {
            lsi_log(NULL, LSI_LOG_ERROR,
                    "mod_htaccess: invalid BotChallengeTTL value '%s' (expected %ld..%ld)", val,
                    LHT_MOD_CFG_BC_TTL_MIN, LHT_MOD_CFG_BC_TTL_MAX);
            return -1;
        }
        return mod_config_append_line(cfg, "BotChallengeTTL", val);
    }

    if (strcasecmp(key, "BotChallengeAction") == 0) {
        if (strcasecmp(val, "challenge") == 0 || strcasecmp(val, "deny") == 0)
            return mod_config_append_line(cfg, "BotChallengeAction", val);
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: invalid BotChallengeAction value '%s' (expected challenge|deny)",
                val);
        return -1;
    }

    if (strcasecmp(key, "BotChallengeEscalate") == 0) {
        if (strcasecmp(val, "none") == 0 || strcasecmp(val, "firewall") == 0)
            return mod_config_append_line(cfg, "BotChallengeEscalate", val);
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: invalid BotChallengeEscalate value '%s' (expected none|firewall)",
                val);
        return -1;
    }

    if (strcasecmp(key, "BotChallengePreset") == 0) {
        if (strcasecmp(val, "wp-login") == 0 || strcasecmp(val, "ai-bots") == 0 ||
            strcasecmp(val, "wp-dynamic") == 0)
            return mod_config_append_line(cfg, "BotChallengePreset", val);
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: invalid BotChallengePreset value '%s' "
                "(expected wp-login|ai-bots|wp-dynamic)",
                val);
        return -1;
    }

    if (strcasecmp(key, "ALTCHA") == 0) {
        if (strcasecmp(val, "on") == 0 || strcasecmp(val, "altcha") == 0)
            return mod_config_append_line(cfg, "BotChallengeProvider", "altcha");
        if (strcasecmp(val, "off") == 0 || strcasecmp(val, "builtin") == 0)
            return mod_config_append_line(cfg, "BotChallengeProvider", "builtin");
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: invalid ALTCHA value '%s' (expected On|Off|altcha|builtin)", val);
        return -1;
    }

    if (strcasecmp(key, "ALTCHAMaxNumber") == 0) {
        long mn = 0;
        if (mod_config_parse_int_range(val, LHT_MOD_CFG_ALTCHA_MAX_NUM_MIN,
                                       LHT_MOD_CFG_ALTCHA_MAX_NUM_MAX, &mn) != 0) {
            lsi_log(NULL, LSI_LOG_ERROR,
                    "mod_htaccess: invalid ALTCHAMaxNumber value '%s' (expected %ld..%ld)", val,
                    LHT_MOD_CFG_ALTCHA_MAX_NUM_MIN, LHT_MOD_CFG_ALTCHA_MAX_NUM_MAX);
            return -1;
        }
        return mod_config_append_line(cfg, "AltchaMaxNumber", val);
    }

    if (strcasecmp(key, "ALTCHAInvisible") == 0) {
        if (mod_config_is_on_off(val))
            return mod_config_append_line(cfg, "AltchaInvisible", val);
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: invalid ALTCHAInvisible value '%s' (expected On|Off)", val);
        return -1;
    }

    if (strcasecmp(key, "RateLimit") == 0) {
        char rl_buf[LHT_MOD_CFG_MAX_VALUE_LEN + 1];
        if (mod_config_normalize_ratelimit(val, rl_buf, sizeof(rl_buf)) != 0) {
            lsi_log(NULL, LSI_LOG_ERROR, "mod_htaccess: invalid RateLimit value '%s'", val);
            return -1;
        }
        return mod_config_append_line(cfg, "RateLimit", rl_buf);
    }

    if (strcasecmp(key, "BruteForceProtection") == 0) {
        if (mod_config_is_on_off(val))
            return mod_config_append_line(cfg, "BruteForceProtection", val);
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: invalid BruteForceProtection value '%s' (expected On|Off)", val);
        return -1;
    }

    if (strcasecmp(key, "BruteForceAllowedAttempts") == 0) {
        long attempts = 0;
        if (mod_config_parse_int_range(val, 1L, (long)INT_MAX, &attempts) != 0) {
            lsi_log(NULL, LSI_LOG_ERROR,
                    "mod_htaccess: invalid BruteForceAllowedAttempts value '%s' (expected 1..%d)",
                    val, INT_MAX);
            return -1;
        }
        return mod_config_append_line(cfg, "BruteForceAllowedAttempts", val);
    }

    if (strcasecmp(key, "BruteForceWindow") == 0) {
        long win = 0;
        if (mod_config_parse_int_range(val, 1L, (long)INT_MAX, &win) != 0) {
            lsi_log(NULL, LSI_LOG_ERROR,
                    "mod_htaccess: invalid BruteForceWindow value '%s' (expected 1..%d)", val,
                    INT_MAX);
            return -1;
        }
        return mod_config_append_line(cfg, "BruteForceWindow", val);
    }

    if (strcasecmp(key, "BruteForceAction") == 0) {
        if (strcasecmp(val, "block") == 0 || strcasecmp(val, "throttle") == 0 ||
            strcasecmp(val, "log") == 0 || strcasecmp(val, "challenge") == 0 ||
            strcasecmp(val, "challenge-drop") == 0) {
            return mod_config_append_line(cfg, "BruteForceAction", val);
        }
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: invalid BruteForceAction value '%s' "
                "(expected block|throttle|log|challenge|challenge-drop)",
                val);
        return -1;
    }

    if (strcasecmp(key, "AIPolicy") == 0) {
        if (mod_config_validate_aipolicy(val) != 0) {
            lsi_log(NULL, LSI_LOG_ERROR, "mod_htaccess: invalid AIPolicy value '%s'", val);
            return -1;
        }
        return mod_config_append_line(cfg, "AIPolicy", val);
    }

    if (strcasecmp(key, "AIPolicySignal") == 0) {
        if (mod_config_is_on_off(val))
            return mod_config_append_line(cfg, "AIPolicySignal", val);
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: invalid AIPolicySignal value '%s' (expected On|Off)", val);
        return -1;
    }

    if (strcasecmp(key, "AIPolicyVerify") == 0) {
        if (strcasecmp(val, "off") == 0 || strcasecmp(val, "spoof-deny") == 0 ||
            strcasecmp(val, "spoof-challenge") == 0 || strcasecmp(val, "require-verified") == 0) {
            return mod_config_append_line(cfg, "AIPolicyVerify", val);
        }
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: invalid AIPolicyVerify value '%s' "
                "(expected Off|spoof-deny|spoof-challenge|require-verified)",
                val);
        return -1;
    }

    if (strcasecmp(key, "VerifiedBot") == 0) {
        if (mod_config_is_on_off(val))
            return mod_config_append_line(cfg, "VerifiedBot", val);
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: invalid VerifiedBot value '%s' (expected On|Off)", val);
        return -1;
    }

    if (strcasecmp(key, "VerifiedBotSigPolicy") == 0) {
        if (strcasecmp(val, "strict") == 0 || strcasecmp(val, "compat") == 0)
            return mod_config_append_line(cfg, "VerifiedBotSigPolicy", val);
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: invalid VerifiedBotSigPolicy value '%s' (expected strict|compat)",
                val);
        return -1;
    }

    lsi_log(NULL, LSI_LOG_ERROR, "mod_htaccess: unknown module param '%s'", key);
    return -1;
}

static int mod_config_is_singleton(directive_type_t type)
{
    switch (type) {
    case DIR_BOT_CHALLENGE:
    case DIR_BOT_CHALLENGE_MODE:
    case DIR_BOT_CHALLENGE_PROVIDER:
    case DIR_BOT_CHALLENGE_DIFFICULTY:
    case DIR_BOT_CHALLENGE_TTL:
    case DIR_BOT_CHALLENGE_ACTION:
    case DIR_BOT_CHALLENGE_ESCALATE:
    case DIR_ALTCHA_MAX_NUMBER:
    case DIR_ALTCHA_INVISIBLE:
    case DIR_RATE_LIMIT:
    case DIR_BRUTE_FORCE_PROTECTION:
    case DIR_BRUTE_FORCE_ALLOWED_ATTEMPTS:
    case DIR_BRUTE_FORCE_WINDOW:
    case DIR_BRUTE_FORCE_ACTION:
    case DIR_AI_POLICY:
    case DIR_AI_POLICY_SIGNAL:
    case DIR_AI_POLICY_VERIFY:
    case DIR_VERIFIED_BOT:
    case DIR_VERIFIED_BOT_SIG_POLICY:
        return 1;
    default:
        return 0;
    }
}

/* Keep only the LAST occurrence of each singleton directive in compiled defaults. */
static void mod_config_dedup_singletons(htaccess_directive_t **head_io)
{
    htaccess_directive_t *prev = NULL;
    htaccess_directive_t *cur = *head_io;
    while (cur) {
        htaccess_directive_t *next = cur->next;
        int shadowed = 0;
        if (mod_config_is_singleton(cur->type)) {
            for (htaccess_directive_t *later = next; later; later = later->next) {
                if (later->type == cur->type) {
                    shadowed = 1;
                    break;
                }
            }
        }
        if (shadowed) {
            if (prev)
                prev->next = next;
            else
                *head_io = next;
            cur->next = NULL;
            htaccess_directives_free(cur);
        } else {
            prev = cur;
        }
        cur = next;
    }
}

static int mod_config_compile_defaults(lht_mod_config_t *cfg)
{
    if (!cfg)
        return -1;
    if (cfg->default_directives) {
        htaccess_directives_free(cfg->default_directives);
        cfg->default_directives = NULL;
    }
    if (cfg->default_lines_len == 0)
        return 0;

    htaccess_directive_t *parsed = NULL;
    htaccess_parse_diag_t diag;
    memset(&diag, 0, sizeof(diag));
    htaccess_parse_status_t st = htaccess_parse_ex(cfg->default_lines, cfg->default_lines_len,
                                                   "<module litehttpd_htaccess>", &parsed, &diag);
    if (st != HTACCESS_PARSE_OK || !parsed) {
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: failed to parse synthesized module default directives "
                "(status=%d, line=%d: %s)",
                (int)st, diag.first_error_line, diag.first_error_msg);
        htaccess_directives_free(parsed);
        return -1;
    }
    mod_config_dedup_singletons(&parsed);
    cfg->default_directives = parsed;
    return 0;
}

static int mod_config_set_global_copy(const lht_mod_config_t *src, const void *source_ptr)
{
    htaccess_directive_t *new_dirs = NULL;
    if (src && src->default_directives) {
        new_dirs = htaccess_directives_clone(src->default_directives);
        if (!new_dirs) {
            lsi_log(NULL, LSI_LOG_ERROR,
                    "mod_htaccess: failed to clone module default directives (OOM) — preserving "
                    "previous global config");
            return -1;
        }
    }

    pthread_rwlock_wrlock(&g_mod_cfg_rwlock);
    htaccess_directive_t *old_dirs = g_global_storage.default_directives;
    g_global_storage.default_directives = new_dirs;
    if (src) {
        g_global_storage.has_stat_cache_ttl_ms = src->has_stat_cache_ttl_ms;
        g_global_storage.stat_cache_ttl_ms = src->stat_cache_ttl_ms;
        g_global_storage.has_policy_sign_mode = src->has_policy_sign_mode;
        g_global_storage.policy_sign_mode = src->policy_sign_mode;
        if (src->default_lines_len > 0 &&
            src->default_lines_len < sizeof(g_global_storage.default_lines)) {
            memcpy(g_global_storage.default_lines, src->default_lines, src->default_lines_len + 1u);
            g_global_storage.default_lines_len = src->default_lines_len;
        } else {
            g_global_storage.default_lines[0] = '\0';
            g_global_storage.default_lines_len = 0;
        }
    } else {
        g_global_storage.has_stat_cache_ttl_ms = false;
        g_global_storage.stat_cache_ttl_ms = 0;
        g_global_storage.has_policy_sign_mode = false;
        g_global_storage.policy_sign_mode = POLICY_SIGN_OFF;
        g_global_storage.default_lines[0] = '\0';
        g_global_storage.default_lines_len = 0;
    }
    g_global_source = source_ptr;
    mod_config_bump_gen_locked();
    pthread_rwlock_unlock(&g_mod_cfg_rwlock);

    if (old_dirs)
        htaccess_directives_free(old_dirs);
    return 0;
}

LHT_INTERNAL void *lht_mod_parse_config(module_param_info_t *params, int param_count,
                                        void *initial_config, int level, const char *name)
{
    (void)name;
    if (param_count < 0 || param_count > LHT_MOD_CFG_MAX_PARAMS || (param_count > 0 && !params)) {
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: invalid module param array (params=%p, param_count=%d) — preserving "
                "previous config",
                (const void *)params, param_count);
        return NULL;
    }

    lht_mod_config_t *cfg = (lht_mod_config_t *)calloc(1, sizeof(*cfg));
    if (!cfg) {
        lsi_log(NULL, LSI_LOG_ERROR,
                "mod_htaccess: OOM allocating module config — preserving previous config");
        return NULL;
    }
    cfg->policy_sign_mode = POLICY_SIGN_OFF;

    if (initial_config) {
        const lht_mod_config_t *base = (const lht_mod_config_t *)initial_config;
        if (base->default_lines_len >= sizeof(cfg->default_lines)) {
            lsi_log(NULL, LSI_LOG_ERROR,
                    "mod_htaccess: invalid initial_config default_lines_len=%zu — preserving "
                    "previous config",
                    base->default_lines_len);
            free(cfg);
            return NULL;
        }
        cfg->has_stat_cache_ttl_ms = base->has_stat_cache_ttl_ms;
        cfg->stat_cache_ttl_ms = base->stat_cache_ttl_ms;
        cfg->has_policy_sign_mode = base->has_policy_sign_mode;
        cfg->policy_sign_mode = base->policy_sign_mode;
        if (base->default_lines_len > 0) {
            memcpy(cfg->default_lines, base->default_lines, base->default_lines_len);
            cfg->default_lines[base->default_lines_len] = '\0';
            cfg->default_lines_len = base->default_lines_len;
        }
    }

    char val_buf[LHT_MOD_CFG_MAX_VALUE_LEN + 1];
    for (int i = 0; i < param_count; i++) {
        uint16_t kidx = params[i].key_index;
        uint16_t vlen = params[i].val_len;
        const char *raw_val = params[i].val;

        if ((size_t)kidx >= k_mod_config_key_count || !lht_mod_config_keys[kidx].config_key) {
            lsi_log(NULL, LSI_LOG_ERROR,
                    "mod_htaccess: module param[%d] key_index=%u out of bounds (max=%zu) — "
                    "preserving previous config",
                    i, (unsigned)kidx, k_mod_config_key_count);
            mod_config_clear_fields(cfg);
            free(cfg);
            return NULL;
        }
        const char *key = lht_mod_config_keys[kidx].config_key;

        if (!raw_val || vlen == 0 || (size_t)vlen > LHT_MOD_CFG_MAX_VALUE_LEN) {
            lsi_log(NULL, LSI_LOG_ERROR,
                    "mod_htaccess: module param '%s' has null, empty, or oversized value "
                    "(len=%u, max=%u) — preserving previous config",
                    key, (unsigned)vlen, LHT_MOD_CFG_MAX_VALUE_LEN);
            mod_config_clear_fields(cfg);
            free(cfg);
            return NULL;
        }
        if (memchr(raw_val, '\0', (size_t)vlen) != NULL) {
            lsi_log(NULL, LSI_LOG_ERROR,
                    "mod_htaccess: module param '%s' contains embedded NUL byte — preserving "
                    "previous config",
                    key);
            mod_config_clear_fields(cfg);
            free(cfg);
            return NULL;
        }

        memcpy(val_buf, raw_val, (size_t)vlen);
        val_buf[vlen] = '\0';
        size_t clean_len = (size_t)vlen;
        mod_config_trim_and_strip_comment(val_buf, &clean_len);
        if (clean_len == 0) {
            lsi_log(NULL, LSI_LOG_ERROR,
                    "mod_htaccess: module param '%s' is empty after trimming — preserving previous "
                    "config",
                    key);
            mod_config_clear_fields(cfg);
            free(cfg);
            return NULL;
        }

        if (mod_config_apply_kv(cfg, key, val_buf) != 0) {
            mod_config_clear_fields(cfg);
            free(cfg);
            return NULL;
        }
    }

    if (mod_config_compile_defaults(cfg) != 0) {
        mod_config_clear_fields(cfg);
        free(cfg);
        return NULL;
    }

    if ((level & LSI_CFG_SERVER) != 0) {
        if (mod_config_set_global_copy(cfg, cfg) != 0) {
            mod_config_clear_fields(cfg);
            free(cfg);
            return NULL;
        }
    }

    return cfg;
}

LHT_INTERNAL void lht_mod_free_config(void *config)
{
    if (!config)
        return;

    htaccess_directive_t *old_dirs = NULL;
    pthread_rwlock_wrlock(&g_mod_cfg_rwlock);
    if (config == g_global_source) {
        old_dirs = g_global_storage.default_directives;
        g_global_storage.default_directives = NULL;
        g_global_storage.has_stat_cache_ttl_ms = false;
        g_global_storage.stat_cache_ttl_ms = 0;
        g_global_storage.has_policy_sign_mode = false;
        g_global_storage.policy_sign_mode = POLICY_SIGN_OFF;
        g_global_storage.default_lines[0] = '\0';
        g_global_storage.default_lines_len = 0;
        g_global_source = NULL;
        mod_config_bump_gen_locked();
    }
    pthread_rwlock_unlock(&g_mod_cfg_rwlock);

    if (old_dirs)
        htaccess_directives_free(old_dirs);

    lht_mod_config_t *cfg = (lht_mod_config_t *)config;
    mod_config_clear_fields(cfg);
    free(cfg);
}

LHT_INTERNAL void lht_mod_config_get_stat_cache_ttl_ms(int *has_out, int *ttl_out)
{
    pthread_rwlock_rdlock(&g_mod_cfg_rwlock);
    int has = g_global_storage.has_stat_cache_ttl_ms ? 1 : 0;
    int ttl = has ? g_global_storage.stat_cache_ttl_ms : 0;
    pthread_rwlock_unlock(&g_mod_cfg_rwlock);

    if (has_out)
        *has_out = has;
    if (ttl_out)
        *ttl_out = ttl;
}

LHT_INTERNAL void lht_mod_config_get_policy_sign_mode(int *has_out, policy_signing_mode_t *mode_out)
{
    pthread_rwlock_rdlock(&g_mod_cfg_rwlock);
    int has = g_global_storage.has_policy_sign_mode ? 1 : 0;
    policy_signing_mode_t mode =
        has ? (policy_signing_mode_t)g_global_storage.policy_sign_mode : POLICY_SIGN_OFF;
    pthread_rwlock_unlock(&g_mod_cfg_rwlock);

    if (has_out)
        *has_out = has;
    if (mode_out)
        *mode_out = mode;
}

LHT_INTERNAL uint64_t lht_mod_config_generation(void)
{
    return __atomic_load_n(&g_mod_config_gen, __ATOMIC_ACQUIRE);
}

LHT_INTERNAL int lht_mod_config_has_default_directives(void)
{
    pthread_rwlock_rdlock(&g_mod_cfg_rwlock);
    int has = (g_global_storage.default_directives != NULL) ? 1 : 0;
    pthread_rwlock_unlock(&g_mod_cfg_rwlock);
    return has;
}

LHT_INTERNAL htaccess_directive_t *lht_mod_config_clone_default_directives_ex(int *had_defaults_out)
{
    pthread_rwlock_rdlock(&g_mod_cfg_rwlock);
    int had = (g_global_storage.default_directives != NULL) ? 1 : 0;
    htaccess_directive_t *cloned =
        had ? htaccess_directives_clone(g_global_storage.default_directives) : NULL;
    pthread_rwlock_unlock(&g_mod_cfg_rwlock);

    if (had_defaults_out)
        *had_defaults_out = had;
    return cloned;
}

LHT_INTERNAL htaccess_directive_t *lht_mod_config_clone_default_directives(void)
{
    return lht_mod_config_clone_default_directives_ex(NULL);
}

LHT_INTERNAL void lht_mod_config_reset_for_test(void)
{
    (void)mod_config_set_global_copy(NULL, NULL);
}
