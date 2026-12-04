/**
 * htaccess_exec_rewrite.c - RewriteRule/RewriteCond execution via OLS engine
 *
 * Delegates rewrite processing to OLS's native RewriteEngine by:
 * 1. Checking RewriteEngine On/Off
 * 2. Rebuilding RewriteCond/Rule text from parsed directives
 * 3. Calling lsiapi_parse_rewrite_rules() to get an opaque handle
 * 4. Calling lsiapi_exec_rewrite_rules() to execute against the session
 *
 * On stock OLS (no rewrite patch), gracefully returns -1.
 */
#include "htaccess_exec_rewrite.h"
#include "htaccess_rewrite_native.h"
#include "htaccess_exec_env.h"
#include "htaccess_req_ctx.h"

#include <ctype.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/** Initial buffer size for text reconstruction. */
#define REWRITE_TEXT_INIT_SIZE 2048

/** Maximum rewrite text size to prevent abuse. */
#define REWRITE_TEXT_MAX_SIZE 65536

/* ------------------------------------------------------------------ */
/*  Rewrite handle cache — 8-slot thread-local LRU (avoids thrashing  */
/*  when parent + child .htaccess both define RewriteRules)           */
/* ------------------------------------------------------------------ */

#define RW_CACHE_SLOTS 8

static __thread struct {
    uint64_t fingerprint;
    char *text;
    int text_len;
    char *strip;
    int strip_len;
    void *handle;
    uint64_t last_used;
    int valid;
} rw_cache[RW_CACHE_SLOTS];

static __thread uint64_t rw_cache_clock = 0;

static uint64_t fnv1a_bytes(uint64_t h, const char *buf, int len)
{
    uint64_t ulen = (len > 0) ? (uint64_t)len : 0ULL;
    for (int b = 0; b < 8; b++) {
        h ^= (ulen >> (b * 8)) & 0xffULL;
        h *= 1099511628211ULL;
    }
    if (buf && len > 0) {
        for (int i = 0; i < len; i++) {
            h ^= (uint64_t)(unsigned char)buf[i];
            h *= 1099511628211ULL;
        }
    }
    h ^= 0xffULL;
    h *= 1099511628211ULL;
    return h;
}

/* ------------------------------------------------------------------ */
/*  Text buffer helper                                                 */
/* ------------------------------------------------------------------ */

typedef struct {
    char *buf;
    int len;
    int cap;
} textbuf_t;

static int textbuf_init(textbuf_t *tb, int cap)
{
    tb->buf = (char *)malloc((size_t)cap);
    if (!tb->buf)
        return -1;
    tb->len = 0;
    tb->cap = cap;
    return 0;
}

static int textbuf_append(textbuf_t *tb, const char *s, int slen)
{
    if (slen <= 0)
        return 0;
    if (slen > REWRITE_TEXT_MAX_SIZE - tb->len)
        return -1; /* overflow guard */
    if (tb->len + slen >= tb->cap) {
        int newcap = (tb->cap * 2 > tb->len + slen + 1) ? tb->cap * 2 : tb->len + slen + 256;
        if (newcap > REWRITE_TEXT_MAX_SIZE)
            return -1;
        char *nb = (char *)realloc(tb->buf, (size_t)newcap);
        if (!nb)
            return -1;
        tb->buf = nb;
        tb->cap = newcap;
    }
    memcpy(tb->buf + tb->len, s, (size_t)slen);
    tb->len += slen;
    tb->buf[tb->len] = '\0';
    return 0;
}

static int textbuf_append_str(textbuf_t *tb, const char *s)
{
    return s ? textbuf_append(tb, s, (int)strlen(s)) : 0;
}

/* ------------------------------------------------------------------ */
/*  Rebuild rewrite text from parsed directives                        */
/* ------------------------------------------------------------------ */

static int rw_token_needs_quote(const char *s, char *out_quote)
{
    int need_quote = (s[0] == '\0' || s[0] == '"' || s[0] == '\'');
    int has_unesc_dq = 0;
    int has_unesc_sq = 0;
    int trailing_bs = 0;

    for (const char *p = s; *p; p++) {
        if (*p == '\\') {
            if (p[1] == '\0') {
                need_quote = 1;
                trailing_bs = 1;
                break;
            }
            p++;
            continue;
        }
        if (isspace((unsigned char)*p))
            need_quote = 1;
        else if (*p == '"')
            has_unesc_dq = 1;
        else if (*p == '\'')
            has_unesc_sq = 1;
    }

    if (out_quote)
        *out_quote = (has_unesc_dq && !has_unesc_sq && !trailing_bs) ? '\'' : '"';
    return need_quote;
}

static int textbuf_append_rw_token(textbuf_t *tb, const char *s)
{
    if (!s)
        return 0;
    if (s[0] == '\0')
        return textbuf_append_str(tb, "\"\"");

    char q = '"';
    if (!rw_token_needs_quote(s, &q))
        return textbuf_append_str(tb, s);

    if (textbuf_append(tb, &q, 1) != 0)
        return -1;
    for (const char *p = s; *p; p++) {
        if (*p == '\\') {
            if (p[1] == '\0') {
                if (textbuf_append_str(tb, "\\\\") != 0)
                    return -1;
                break;
            }
            if (textbuf_append(tb, p, 2) != 0)
                return -1;
            p++;
            continue;
        }
        if (*p == q) {
            if (textbuf_append_str(tb, "\\") != 0 || textbuf_append(tb, &q, 1) != 0)
                return -1;
        } else if (textbuf_append(tb, p, 1) != 0) {
            return -1;
        }
    }
    return textbuf_append(tb, &q, 1);
}

/**
 * Append a single RewriteCond line to the text buffer.
 */
static int append_cond_text(textbuf_t *tb, const htaccess_directive_t *cond)
{
    if (textbuf_append_str(tb, "RewriteCond ") != 0)
        return -1;
    if (textbuf_append_rw_token(tb, cond->name) != 0)
        return -1;
    if (textbuf_append_str(tb, " ") != 0)
        return -1;
    if (textbuf_append_rw_token(tb, cond->data.rewrite_cond.cond_pattern) != 0)
        return -1;

    /* Use stored raw flags for lossless pass-through;
     * fallback to reconstructing from parsed booleans */
    if (cond->data.rewrite_cond.flags_raw) {
        if (textbuf_append_str(tb, " ") != 0)
            return -1;
        if (textbuf_append_str(tb, cond->data.rewrite_cond.flags_raw) != 0)
            return -1;
    } else if (cond->data.rewrite_cond.nocase || cond->data.rewrite_cond.or_next) {
        if (textbuf_append_str(tb, " [") != 0)
            return -1;
        int need_comma = 0;
        if (cond->data.rewrite_cond.nocase) {
            if (textbuf_append_str(tb, "NC") != 0)
                return -1;
            need_comma = 1;
        }
        if (cond->data.rewrite_cond.or_next) {
            if (need_comma && textbuf_append_str(tb, ",") != 0)
                return -1;
            if (textbuf_append_str(tb, "OR") != 0)
                return -1;
        }
        if (textbuf_append_str(tb, "]") != 0)
            return -1;
    }
    if (textbuf_append_str(tb, "\n") != 0)
        return -1;
    return 0;
}

static int env_spec_slice_unsafe(const char *spec, size_t len)
{
    if (!spec || len == 0)
        return 1;
    if (*spec == '!') {
        spec++;
        len--;
    }
    const char *colon = (const char *)memchr(spec, ':', len);
    size_t klen = colon ? (size_t)(colon - spec) : len;
    char env_name[128];
    if (klen == 0 || klen >= sizeof(env_name))
        return 1;
    memcpy(env_name, spec, klen);
    env_name[klen] = '\0';
    return htaccess_env_is_blacklisted(env_name);
}

/* Validate [flags] body against OLS RewriteRule::parseRuleFlag / parseOneFlag
 * (rewriterule.cpp:871-920, 993-1014, 1174-1194): OLS recognizes quotes ONLY
 * immediately after E=/env= via strchr (no '\' escapes), treats any 'P'/'p'
 * flag other than PT/passthrough as RULE_ACTION_PROXY, and fails on stray quotes. */
static int rewrite_flags_unsafe_ols(const char *body)
{
    const char *p = body;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            p++;
        if (*p == '\0')
            break;

        if ((strncasecmp(p, "env=", 4) == 0 || strncasecmp(p, "E=", 2) == 0)) {
            const char *spec = (p[1] == '=') ? p + 2 : p + 4;
            if (*spec == '"' || *spec == '\'') {
                const char *close = strchr(spec + 1, *spec);
                if (!close)
                    return 1;
                if (env_spec_slice_unsafe(spec + 1, (size_t)(close - (spec + 1))))
                    return 1;
                p = close + 1;
                while (*p == ' ' || *p == '\t')
                    p++;
                if (*p == ',')
                    p++;
                else if (*p != '\0')
                    return 1;
            } else {
                size_t n = strcspn(spec, ", \t\r\n");
                if (n == 0)
                    return 1;
                if (env_spec_slice_unsafe(spec, n))
                    return 1;
                p = spec + n;
                while (*p == ' ' || *p == '\t')
                    p++;
                if (*p == ',')
                    p++;
                else if (*p != '\0')
                    return 1;
            }
            continue;
        }

        size_t n = strcspn(p, ",");
        size_t tlen = n;
        while (tlen > 0 && (p[tlen - 1] == ' ' || p[tlen - 1] == '\t'))
            tlen--;
        for (size_t i = 0; i < tlen; i++) {
            if (p[i] == '"' || p[i] == '\'')
                return 1;
        }
        if (tlen > 0 && (p[0] == 'P' || p[0] == 'p') &&
            !(tlen == 2 && strncasecmp(p, "pt", 2) == 0) &&
            !(tlen == 11 && strncasecmp(p, "passthrough", 11) == 0)) {
            return 1;
        }
        p += n;
        if (*p == ',')
            p++;
    }
    return 0;
}

/**
 * Inspect RewriteRule flags_raw for directives forbidden in .htaccess:
 *  - [P] / [proxy] (SSRF proxy in untrusted .htaccess)
 *  - [E=NAME:...] / [env=NAME:...] targeting a blacklisted env var
 * Validated under BOTH OpenLiteSpeed flag grammar and Apache quote-aware grammar.
 */
static int rewrite_flags_unsafe(const char *flags_raw)
{
    if (!flags_raw || !flags_raw[0])
        return 0;
    size_t n = strlen(flags_raw);
    if (n < 2 || flags_raw[0] != '[' || flags_raw[n - 1] != ']')
        return 1; /* fail closed on malformed/unbracketed flags */
    char tmp[512];
    if (n - 2 >= sizeof(tmp))
        return 1; /* fail closed on huge flags string */
    memcpy(tmp, flags_raw + 1, n - 2);
    tmp[n - 2] = '\0';

    if (htaccess_rw_has_unclosed_quote(tmp))
        return 1;
    if (rewrite_flags_unsafe_ols(tmp))
        return 1;

    char *cursor = tmp;
    for (char *tok = htaccess_rw_next_flag_token(&cursor); tok;
         tok = htaccess_rw_next_flag_token(&cursor)) {
        while (*tok == ' ' || *tok == '\t')
            tok++;
        size_t tlen = strlen(tok);
        while (tlen > 0 && (tok[tlen - 1] == ' ' || tok[tlen - 1] == '\t'))
            tok[--tlen] = '\0';
        htaccess_rw_strip_quotes_inplace(tok);

        if (strcasecmp(tok, "P") == 0 || strcasecmp(tok, "proxy") == 0)
            return 1;
        if (strncasecmp(tok, "E=", 2) == 0 || strncasecmp(tok, "env=", 4) == 0) {
            char *spec = (tok[1] == '=') ? tok + 2 : tok + 4;
            htaccess_rw_strip_quotes_inplace(spec);
            if (env_spec_slice_unsafe(spec, strlen(spec)))
                return 1;
        }
    }
    return 0;
}

static int contains_discardpath_ci(const char *s)
{
    static const char needle[] = "discardpath";
    const size_t nlen = sizeof(needle) - 1;
    if (!s)
        return 0;
    size_t slen = strlen(s);
    if (slen < nlen)
        return 0;
    for (size_t i = 0; i <= slen - nlen; i++) {
        if (strncasecmp(s + i, needle, nlen) == 0)
            return 1;
    }
    return 0;
}

static int textbuf_append_rw_flags(textbuf_t *tb, const char *flags_raw)
{
    if (!flags_raw || !flags_raw[0])
        return 0;
    /* Preserve flags byte-for-byte unless [discardpath] / [discardpathinfo] is present,
     * which must normalize to [DPI] for OLS RewriteRule::parse() compatibility. */
    if (!contains_discardpath_ci(flags_raw))
        return textbuf_append_str(tb, flags_raw);

    size_t flen = strlen(flags_raw);
    if (flen < 2 || flags_raw[0] != '[' || flags_raw[flen - 1] != ']')
        return textbuf_append_str(tb, flags_raw);

    char *tmp = malloc(flen);
    if (!tmp)
        return -1;
    memcpy(tmp, flags_raw + 1, flen - 2);
    tmp[flen - 2] = '\0';

    if (textbuf_append_str(tb, "[") != 0) {
        free(tmp);
        return -1;
    }
    char *cursor = tmp;
    int first = 1;
    for (;;) {
        char *tok = htaccess_rw_next_flag_token(&cursor);
        if (!tok)
            break;
        while (*tok == ' ' || *tok == '\t')
            tok++;
        size_t tlen = strlen(tok);
        while (tlen > 0 && (tok[tlen - 1] == ' ' || tok[tlen - 1] == '\t'))
            tok[--tlen] = '\0';
        if (!tok[0])
            continue;
        if (!first && textbuf_append_str(tb, ",") != 0) {
            free(tmp);
            return -1;
        }
        first = 0;
        const char *emit =
            (strcasecmp(tok, "discardpath") == 0 || strcasecmp(tok, "discardpathinfo") == 0) ? "DPI"
                                                                                             : tok;
        if (textbuf_append_str(tb, emit) != 0) {
            free(tmp);
            return -1;
        }
    }
    free(tmp);
    return textbuf_append_str(tb, "]");
}

char *rebuild_rewrite_text(const htaccess_directive_t *directives, int *out_len)
{
    textbuf_t tb;
    if (textbuf_init(&tb, REWRITE_TEXT_INIT_SIZE) != 0) {
        *out_len = 0;
        return NULL;
    }

    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        /* Emit RewriteBase so OLS engine knows the base path */
        if (d->type == DIR_REWRITE_BASE && d->value) {
            if (textbuf_append_str(&tb, "RewriteBase ") != 0)
                goto fail;
            if (textbuf_append_str(&tb, d->value) != 0)
                goto fail;
            if (textbuf_append_str(&tb, "\n") != 0)
                goto fail;
        }

        /* Emit RewriteOptions only for safe allowlisted options (blocks AllowAnyURI etc.) */
        if (d->type == DIR_REWRITE_OPTIONS && d->value && !strchr(d->value, '\r') &&
            !strchr(d->value, '\n')) {
            const char *p = d->value;
            while (*p) {
                while (*p == ' ' || *p == '\t')
                    p++;
                if (!*p)
                    break;
                const char *ts = p;
                while (*p && *p != ' ' && *p != '\t')
                    p++;
                size_t n = (size_t)(p - ts);
                if ((n == 7 && strncasecmp(ts, "Inherit", 7) == 0) ||
                    (n == 13 && strncasecmp(ts, "InheritBefore", 13) == 0) ||
                    (n == 11 && strncasecmp(ts, "InheritDown", 11) == 0) ||
                    (n == 17 && strncasecmp(ts, "InheritDownBefore", 17) == 0) ||
                    (n == 13 && strncasecmp(ts, "IgnoreInherit", 13) == 0) ||
                    (n > 13 && strncasecmp(ts, "MaxRedirects=", 13) == 0)) {
                    if (textbuf_append_str(&tb, "RewriteOptions ") != 0 ||
                        textbuf_append(&tb, ts, n) != 0 || textbuf_append_str(&tb, "\n") != 0)
                        goto fail;
                }
            }
        }

        /* Security: RewriteMap is forbidden in .htaccess (Apache server/vhost
         * context only; txt:/dbm:/prg: maps would allow arbitrary file reads
         * or command execution from untrusted .htaccess). */
        if (d->type == DIR_REWRITE_MAP) {
            lsi_log(NULL, LSI_LOG_WARN,
                    "[htaccess] RewriteMap is not allowed in .htaccess, ignoring");
            continue;
        }

        if (d->type == DIR_REWRITE_RULE) {
            /* Security: reject [P] proxy rules and blacklisted [E=...] in .htaccess */
            if (rewrite_flags_unsafe(d->data.rewrite_rule.flags_raw)) {
                lsi_log(NULL, LSI_LOG_WARN,
                        "[htaccess] RewriteRule with forbidden flag ([P] or blacklisted [E=...]) "
                        "ignored");
                continue;
            }

            /* Print associated conditions first */
            for (const htaccess_directive_t *cond = d->data.rewrite_rule.conditions; cond;
                 cond = cond->next) {
                if (append_cond_text(&tb, cond) != 0)
                    goto fail;
            }

            /* Print RewriteRule */
            if (textbuf_append_str(&tb, "RewriteRule ") != 0)
                goto fail;
            if (textbuf_append_rw_token(&tb, d->data.rewrite_rule.pattern) != 0)
                goto fail;
            if (textbuf_append_str(&tb, " ") != 0)
                goto fail;
            if (textbuf_append_rw_token(&tb, d->value) != 0)
                goto fail;
            if (d->data.rewrite_rule.flags_raw) {
                if (textbuf_append_str(&tb, " ") != 0)
                    goto fail;
                if (textbuf_append_rw_flags(&tb, d->data.rewrite_rule.flags_raw) != 0)
                    goto fail;
            }
            if (textbuf_append_str(&tb, "\n") != 0)
                goto fail;
        }
    }

    if (tb.len == 0) {
        free(tb.buf);
        *out_len = 0;
        return NULL;
    }

    *out_len = tb.len;
    return tb.buf;

fail:
    free(tb.buf);
    *out_len = 0;
    return NULL;
}

static char *rebuild_rewrite_group_text(const htaccess_directive_t *all_dirs,
                                        const htaccess_directive_t *group_start,
                                        const htaccess_directive_t *group_end, const char *eff_base,
                                        int *out_len)
{
    textbuf_t tb;
    if (textbuf_init(&tb, REWRITE_TEXT_INIT_SIZE) != 0) {
        *out_len = 0;
        return NULL;
    }

    if (eff_base && eff_base[0] && !strchr(eff_base, '\r') && !strchr(eff_base, '\n')) {
        if (textbuf_append_str(&tb, "RewriteBase ") != 0 ||
            textbuf_append_str(&tb, eff_base) != 0 || textbuf_append_str(&tb, "\n") != 0)
            goto fail;
    }

    for (const htaccess_directive_t *d = all_dirs; d; d = d->next) {
        if (d->type == DIR_REWRITE_OPTIONS && d->value && !strchr(d->value, '\r') &&
            !strchr(d->value, '\n')) {
            const char *p = d->value;
            while (*p) {
                while (*p == ' ' || *p == '\t')
                    p++;
                if (!*p)
                    break;
                const char *ts = p;
                while (*p && *p != ' ' && *p != '\t')
                    p++;
                size_t n = (size_t)(p - ts);
                if (n > 13 && strncasecmp(ts, "MaxRedirects=", 13) == 0) {
                    if (textbuf_append_str(&tb, "RewriteOptions ") != 0 ||
                        textbuf_append(&tb, ts, n) != 0 || textbuf_append_str(&tb, "\n") != 0)
                        goto fail;
                }
            }
        }
    }

    for (const htaccess_directive_t *d = group_start; d && d != group_end; d = d->next) {
        if (d->type != DIR_REWRITE_RULE)
            continue;
        if (rewrite_flags_unsafe(d->data.rewrite_rule.flags_raw)) {
            lsi_log(NULL, LSI_LOG_WARN,
                    "[htaccess] RewriteRule with forbidden flag ([P] or blacklisted [E=...]) "
                    "ignored");
            continue;
        }
        for (const htaccess_directive_t *cond = d->data.rewrite_rule.conditions; cond;
             cond = cond->next) {
            if (append_cond_text(&tb, cond) != 0)
                goto fail;
        }
        if (textbuf_append_str(&tb, "RewriteRule ") != 0 ||
            textbuf_append_rw_token(&tb, d->data.rewrite_rule.pattern) != 0 ||
            textbuf_append_str(&tb, " ") != 0 || textbuf_append_rw_token(&tb, d->value) != 0)
            goto fail;
        if (d->data.rewrite_rule.flags_raw) {
            if (textbuf_append_str(&tb, " ") != 0 ||
                textbuf_append_rw_flags(&tb, d->data.rewrite_rule.flags_raw) != 0)
                goto fail;
        }
        if (textbuf_append_str(&tb, "\n") != 0)
            goto fail;
    }

    if (tb.len == 0) {
        free(tb.buf);
        *out_len = 0;
        return NULL;
    }
    *out_len = tb.len;
    return tb.buf;

fail:
    free(tb.buf);
    *out_len = 0;
    return NULL;
}

static int str_opt_eq(const char *a, const char *b)
{
    if (a == b)
        return 1;
    if (!a || !b)
        return 0;
    return strcmp(a, b) == 0;
}

static void *rw_cache_lookup_or_compile(const htaccess_directive_t *all_dirs,
                                        const htaccess_directive_t *group_start,
                                        const htaccess_directive_t *group_end, const char *eff_base,
                                        const char *strip_prefix)
{
    int text_len = 0;
    char *text = rebuild_rewrite_group_text(all_dirs, group_start, group_end, eff_base, &text_len);
    if (!text || text_len <= 0) {
        free(text);
        return NULL;
    }

    const char *s_ptr = strip_prefix ? strip_prefix : "";
    int s_len = (int)strlen(s_ptr);
    uint64_t fp = fnv1a_bytes(14695981039346656037ULL, s_ptr, s_len);
    fp = fnv1a_bytes(fp, text, text_len);

    for (int i = 0; i < RW_CACHE_SLOTS; i++) {
        if (rw_cache[i].valid && rw_cache[i].fingerprint == fp && rw_cache[i].handle &&
            rw_cache[i].text && rw_cache[i].strip && rw_cache[i].text_len == text_len &&
            rw_cache[i].strip_len == s_len &&
            memcmp(rw_cache[i].text, text, (size_t)text_len) == 0 &&
            (s_len == 0 || memcmp(rw_cache[i].strip, s_ptr, (size_t)s_len) == 0)) {
            free(text);
            rw_cache[i].last_used = ++rw_cache_clock;
            return rw_cache[i].handle;
        }
    }

    char *strip_copy = strdup(s_ptr);
    if (!strip_copy) {
        free(text);
        return NULL;
    }

    void *handle = lsiapi_parse_rewrite_rules(text, text_len);
    if (!handle) {
        free(strip_copy);
        free(text);
        return NULL;
    }

    int victim = 0;
    for (int i = 0; i < RW_CACHE_SLOTS; i++) {
        if (!rw_cache[i].valid) {
            victim = i;
            break;
        }
        if (rw_cache[i].last_used < rw_cache[victim].last_used)
            victim = i;
    }

    if (rw_cache[victim].valid) {
        if (rw_cache[victim].handle)
            lsiapi_free_rewrite_rules(rw_cache[victim].handle);
        free(rw_cache[victim].text);
        free(rw_cache[victim].strip);
    }
    rw_cache[victim].fingerprint = fp;
    rw_cache[victim].text = text;
    rw_cache[victim].text_len = text_len;
    rw_cache[victim].strip = strip_copy;
    rw_cache[victim].strip_len = s_len;
    rw_cache[victim].handle = handle;
    rw_cache[victim].last_used = ++rw_cache_clock;
    rw_cache[victim].valid = 1;
    return handle;
}

/* Resolve an in-docroot directory symlink alias URI prefix (e.g. URI "/alias/x"
 * when doc_root/alias -> doc_root/realdir and rule_strip was stamped "/realdir/").
 * Zero syscalls when request URI already starts with rule_strip. */
static const char *resolve_symlink_strip_prefix(lsi_session_t *session, const char *rule_strip,
                                                char *alias_buf, size_t alias_cap)
{
    if (!session || !rule_strip || rule_strip[0] != '/' || rule_strip[1] == '\0' || alias_cap < 4)
        return rule_strip;

    int uri_len = 0;
    const char *uri = lsi_session_get_uri(session, &uri_len);
    if (!uri || uri_len <= 0 || uri[0] != '/')
        return rule_strip;

    size_t slen = strlen(rule_strip);
    if ((size_t)uri_len >= slen && strncmp(uri, rule_strip, slen) == 0)
        return rule_strip;

    int dr_len = 0;
    const char *dr = lsi_session_get_doc_root(session, &dr_len);
    if (!dr || dr_len <= 0)
        return rule_strip;
    while (dr_len > 1 && dr[dr_len - 1] == '/')
        dr_len--;

    struct {
        char cand_a[PATH_MAX];
        char cand_b[PATH_MAX];
        char real_a[PATH_MAX];
        char real_b[PATH_MAX];
    } *sym = malloc(sizeof(*sym));
    if (!sym)
        return rule_strip;

    int nb = snprintf(sym->cand_b, sizeof(sym->cand_b), "%.*s%.*s", dr_len, dr,
                      (int)(slen > 1 ? slen - 1 : slen), rule_strip);
    if (nb <= 0 || (size_t)nb >= sizeof(sym->cand_b) || !realpath(sym->cand_b, sym->real_b)) {
        free(sym);
        return rule_strip;
    }

    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    size_t uplain = q ? (size_t)(q - uri) : (size_t)uri_len;
    const char *matched = rule_strip;
    for (size_t pos = 1; pos < uplain && pos + 1 < alias_cap; pos++) {
        if (uri[pos] != '/')
            continue;
        int na = snprintf(sym->cand_a, sizeof(sym->cand_a), "%.*s%.*s", dr_len, dr, (int)pos, uri);
        if (na > 0 && (size_t)na < sizeof(sym->cand_a) && realpath(sym->cand_a, sym->real_a) &&
            strcmp(sym->real_a, sym->real_b) == 0) {
            memcpy(alias_buf, uri, pos + 1);
            alias_buf[pos + 1] = '\0';
            matched = alias_buf;
            break;
        }
    }

    free(sym);
    return matched;
}

/* ------------------------------------------------------------------ */
/*  Main execution entry point                                         */
/* ------------------------------------------------------------------ */

int exec_rewrite_rules(lsi_session_t *session, const htaccess_directive_t *directives)
{
    /* 1. Check RewriteEngine On/Off */
    int engine_on = 0;
    const char *top_rewrite_base = NULL;

    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (d->type == DIR_REWRITE_ENGINE)
            engine_on = (d->name && strcasecmp(d->name, "On") == 0);
        else if (d->type == DIR_REWRITE_BASE)
            top_rewrite_base = d->value;
    }

    if (!engine_on)
        return 0;

    /* 2. Engine selection: patched-OLS fast path by default; on stock OLS
     * or when on_uri_map_early already pre-applied cache keys/no-autoflush
     * for a native-compatible ruleset, run rewrite_native_exec so OLS cache
     * env handlers are invoked strictly once and preview parity holds. */
    htaccess_req_ctx_t *rctx_rw = htaccess_req_ctx_get(session, 0);
    if (!lsiapi_has_rewrite_extensions() ||
        (rctx_rw && rctx_rw->early_cache_checked && rctx_rw->early_cache_key_count > 0 &&
         !htaccess_rw_directives_need_patched_engine(directives))) {
        return rewrite_native_exec(session, directives, top_rewrite_base);
    }

    /* 3. Execute contiguous rule groups sharing (perdir_prefix, rewrite_base).
     * Under RewriteOptions Inherit, child's group (/wp-content/) runs first and
     * parent's group (/) runs only if child's group did not rewrite/redirect/deny/stop. */
    char alias_strip[1024];
    const htaccess_directive_t *cur = directives;
    while (cur) {
        while (cur && cur->type != DIR_REWRITE_RULE) {
            if (cur->type == DIR_REWRITE_MAP) {
                lsi_log(NULL, LSI_LOG_WARN,
                        "[htaccess] RewriteMap is not allowed in .htaccess, ignoring");
            }
            cur = cur->next;
        }
        if (!cur)
            break;

        const char *g_perdir = cur->data.rewrite_rule.perdir_prefix;
        const char *g_rbase = cur->data.rewrite_rule.rewrite_base;
        const htaccess_directive_t *g_start = cur;
        const htaccess_directive_t *g_end = cur->next;
        while (g_end) {
            if (g_end->type == DIR_REWRITE_RULE &&
                (!str_opt_eq(g_end->data.rewrite_rule.perdir_prefix, g_perdir) ||
                 !str_opt_eq(g_end->data.rewrite_rule.rewrite_base, g_rbase))) {
                break;
            }
            if (g_end->type == DIR_REWRITE_MAP) {
                lsi_log(NULL, LSI_LOG_WARN,
                        "[htaccess] RewriteMap is not allowed in .htaccess, ignoring");
            }
            g_end = g_end->next;
        }

        const char *raw_strip = g_perdir ? g_perdir : (top_rewrite_base ? top_rewrite_base : "/");
        const char *eff_strip =
            g_perdir
                ? resolve_symlink_strip_prefix(session, raw_strip, alias_strip, sizeof(alias_strip))
                : raw_strip;
        const char *eff_base = g_rbase ? g_rbase : (g_perdir ? eff_strip : top_rewrite_base);
        int strip_len = eff_strip ? (int)strlen(eff_strip) : 0;

        void *handle = rw_cache_lookup_or_compile(directives, g_start, g_end, eff_base, eff_strip);
        if (!handle) {
            lsi_log(session, LSI_LOG_ERROR,
                    "[htaccess] failed to compile RewriteRule group — failing closed (500)");
            lsi_session_set_status(session, 500);
            return 500;
        }
        int rc = lsiapi_exec_rewrite_rules(session, handle, eff_strip, strip_len);
        if (rc < 0) {
            lsi_log(session, LSI_LOG_ERROR,
                    "[htaccess] patched rewrite execution failed (%d) — failing closed (500)", rc);
            lsi_session_set_status(session, 500);
            return 500;
        }
        if (rc == 1)
            return 1;
        if (rc == 2)
            return 0; /* Matched terminal [L]/[END] no-substitution rule — stop groups */
        if (rc >= 300 && rc <= 399)
            return rc;
        if (rc >= 400 && rc <= 599)
            return rc;

        cur = g_end;
    }

    return 0;
}

void rewrite_cache_cleanup(void)
{
    for (int i = 0; i < RW_CACHE_SLOTS; i++) {
        if (rw_cache[i].valid && rw_cache[i].handle)
            lsiapi_free_rewrite_rules(rw_cache[i].handle);
        free(rw_cache[i].text);
        free(rw_cache[i].strip);
        rw_cache[i].text = NULL;
        rw_cache[i].text_len = 0;
        rw_cache[i].strip = NULL;
        rw_cache[i].strip_len = 0;
        rw_cache[i].handle = NULL;
        rw_cache[i].valid = 0;
        rw_cache[i].fingerprint = 0;
        rw_cache[i].last_used = 0;
    }
    rw_cache_clock = 0;
}
