/**
 * htaccess_exec_cache.c — LSCache .htaccess bridge.
 * Sets X-LiteSpeed-Cache-Control header from .htaccess directives.
 * Spec: docs/specs/lscache-bridge.md
 *
 * The OLS cache module (already loaded alongside this module) reads this
 * header and handles actual caching. litehttpd only sets the header.
 */
#include "htaccess_exec_cache.h"
#include <ctype.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

int cache_bridge_parse_enable(const char *value)
{
    if (!value)
        return 0;
    /* bare word, or word followed by ",esi=on" (handled by caller) */
    if (strncasecmp(value, "public", 6) == 0 && (value[6] == '\0' || value[6] == ','))
        return 1;
    if (strncasecmp(value, "private", 7) == 0 && (value[7] == '\0' || value[7] == ','))
        return 2;
    return 0; /* off */
}

static int cache_next_token(const char **cursor, const char *lim, const char **out_s,
                            const char **out_e, int *out_malformed)
{
    const char *p = *cursor;
    while (p < lim && (*p == ',' || *p == ' ' || *p == '\t'))
        p++;
    if (p >= lim) {
        *cursor = p;
        return 0;
    }
    const char *start = p;
    char in_q = '\0';
    int seen_eq = 0;
    int after_eq_ws = 0;
    int closed_q = 0;
    while (p < lim) {
        char c = *p;
        if (in_q) {
            if (c == '\\') {
                if (p + 1 >= lim) {
                    if (out_malformed)
                        *out_malformed = 1;
                    p++;
                    break;
                }
                p += 2;
                continue;
            }
            if (c == in_q) {
                in_q = '\0';
                closed_q = 1;
            }
        } else if (c == ',') {
            break;
        } else if (!seen_eq) {
            if (c == '=') {
                seen_eq = 1;
                after_eq_ws = 1;
            } else if (c == '"' || c == '\'' || c == '\\') {
                if (out_malformed)
                    *out_malformed = 1;
            }
        } else if (after_eq_ws) {
            if (c == ' ' || c == '\t') {
                /* keep waiting for value start */
            } else if (c == '"' || c == '\'') {
                in_q = c;
                after_eq_ws = 0;
            } else {
                after_eq_ws = 0;
                if (c == '\\') {
                    if (out_malformed)
                        *out_malformed = 1;
                }
            }
        } else if (closed_q) {
            if (c != ' ' && c != '\t' && out_malformed)
                *out_malformed = 1;
        } else if (c == '"' || c == '\'' || c == '\\') {
            if (out_malformed)
                *out_malformed = 1;
        }
        p++;
    }
    if (in_q != '\0' && out_malformed)
        *out_malformed = 1;
    *out_s = start;
    *out_e = p;
    *cursor = (p < lim && *p == ',') ? (p + 1) : p;
    return 1;
}

static void cache_trim_bounds(const char **pstart, const char **pend)
{
    const char *s = *pstart;
    const char *e = *pend;
    while (e > s && (e[-1] == ' ' || e[-1] == '\t'))
        e--;
    while (s < e && (*s == ' ' || *s == '\t'))
        s++;
    if (e - s >= 2 && ((s[0] == '"' && e[-1] == '"') || (s[0] == '\'' && e[-1] == '\''))) {
        s++;
        e--;
        while (e > s && (e[-1] == ' ' || e[-1] == '\t'))
            e--;
        while (s < e && (*s == ' ' || *s == '\t'))
            s++;
    }
    *pstart = s;
    *pend = e;
}

static int cache_split_kv(const char *start, const char *end, const char **ks, const char **ke,
                          const char **vs, const char **ve)
{
    const char *eq = memchr(start, '=', (size_t)(end - start));
    if (!eq)
        return 0;
    *ks = start;
    *ke = eq;
    cache_trim_bounds(ks, ke);
    *vs = eq + 1;
    *ve = end;
    cache_trim_bounds(vs, ve);
    return 1;
}

static unsigned char cache_ascii_lower(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c - 'A' + 'a') : c;
}

static void cache_trim_ws(const char **pstart, const char **pend)
{
    const char *s = *pstart;
    const char *e = *pend;
    while (e > s && (e[-1] == ' ' || e[-1] == '\t'))
        e--;
    while (s < e && (*s == ' ' || *s == '\t'))
        s++;
    *pstart = s;
    *pend = e;
}

static int cache_split_kv_raw(const char *start, const char *end, const char **ks, const char **ke,
                              const char **vs, const char **ve)
{
    const char *eq = memchr(start, '=', (size_t)(end - start));
    if (!eq)
        return 0;
    *ks = start;
    *ke = eq;
    cache_trim_ws(ks, ke);
    *vs = eq + 1;
    *ve = end;
    cache_trim_ws(vs, ve);
    return 1;
}

/* Compare raw directive RHS `[raw_s, raw_e)` against `expect_s[0..expect_len)`,
 * decoding RFC 9110 §5.6.4 `quoted-pair` (`\X -> X`) when quoted. */
static int cache_val_eq_ci(const char *raw_s, const char *raw_e, const char *expect_s,
                           size_t expect_len)
{
    cache_trim_ws(&raw_s, &raw_e);
    int quoted = (raw_e - raw_s >= 2 && ((raw_s[0] == '"' && raw_e[-1] == '"') ||
                                         (raw_s[0] == '\'' && raw_e[-1] == '\'')));
    if (!quoted) {
        return ((size_t)(raw_e - raw_s) == expect_len &&
                (expect_len == 0 || strncasecmp(raw_s, expect_s, expect_len) == 0));
    }
    const char *p = raw_s + 1;
    const char *lim = raw_e - 1;
    while (p < lim) {
        char ch = (p[0] == '\\' && p + 1 < lim) ? p[1] : p[0];
        if (ch != ' ' && ch != '\t')
            break;
        p += (p[0] == '\\' && p + 1 < lim) ? 2 : 1;
    }
    for (size_t i = 0; i < expect_len; i++) {
        if (p >= lim)
            return 0;
        char ch = (p[0] == '\\' && p + 1 < lim) ? p[1] : p[0];
        p += (p[0] == '\\' && p + 1 < lim) ? 2 : 1;
        if (cache_ascii_lower((unsigned char)ch) != cache_ascii_lower((unsigned char)expect_s[i]))
            return 0;
    }
    while (p < lim) {
        char ch = (p[0] == '\\' && p + 1 < lim) ? p[1] : p[0];
        p += (p[0] == '\\' && p + 1 < lim) ? 2 : 1;
        if (ch != ' ' && ch != '\t')
            return 0;
    }
    return 1;
}

static int cache_token_is_zero_ttl(const char *start, const char *end)
{
    const char *ks = NULL, *ke = NULL, *vs = NULL, *ve = NULL;
    if (!cache_split_kv_raw(start, end, &ks, &ke, &vs, &ve))
        return 0;
    size_t klen = (size_t)(ke - ks);
    int is_max_age = (klen == 7 && strncasecmp(ks, "max-age", 7) == 0) ||
                     (klen == 8 && strncasecmp(ks, "s-maxage", 8) == 0);
    if (!is_max_age || vs >= ve)
        return 0;
    int quoted =
        (ve - vs >= 2 && ((vs[0] == '"' && ve[-1] == '"') || (vs[0] == '\'' && ve[-1] == '\'')));
    if (!quoted) {
        for (const char *q = vs; q < ve; q++) {
            if (*q != '0')
                return 0;
        }
        return 1;
    }
    const char *p = vs + 1;
    const char *lim = ve - 1;
    while (p < lim) {
        char ch = (p[0] == '\\' && p + 1 < lim) ? p[1] : p[0];
        if (ch != ' ' && ch != '\t')
            break;
        p += (p[0] == '\\' && p + 1 < lim) ? 2 : 1;
    }
    int seen_zero = 0;
    while (p < lim) {
        char ch = (p[0] == '\\' && p + 1 < lim) ? p[1] : p[0];
        if (ch != '0')
            break;
        seen_zero = 1;
        p += (p[0] == '\\' && p + 1 < lim) ? 2 : 1;
    }
    if (!seen_zero)
        return 0;
    while (p < lim) {
        char ch = (p[0] == '\\' && p + 1 < lim) ? p[1] : p[0];
        p += (p[0] == '\\' && p + 1 < lim) ? 2 : 1;
        if (ch != ' ' && ch != '\t')
            return 0;
    }
    return 1;
}

/* Unwrap outer quotes when an entire env/header value is enclosed in a single
 * quoted literal (e.g. RewriteRule `[E=cache-ctrl:"esi = on"]` or
 * `[E=Cache-Control:"public,esi=on"]`), without unwrapping multi-quoted strings. */
static void cache_unwrap_whole_quoted(const char **pvalue, size_t *plen)
{
    const char *v = *pvalue;
    size_t n = *plen;
    while (n > 0 && (v[0] == ' ' || v[0] == '\t')) {
        v++;
        n--;
    }
    while (n > 0 && (v[n - 1] == ' ' || v[n - 1] == '\t'))
        n--;
    if (n >= 2 && (v[0] == '"' || v[0] == '\'') && v[n - 1] == v[0]) {
        char q = v[0];
        int inner_unescaped_close = 0;
        for (size_t i = 1; i + 1 < n; i++) {
            if (v[i] == '\\') {
                if (i + 2 >= n) {
                    inner_unescaped_close = 1; /* trailing escape before closing quote */
                    break;
                }
                i++;
                continue;
            }
            if (v[i] == q) {
                inner_unescaped_close = 1;
                break;
            }
        }
        if (!inner_unescaped_close) {
            *pvalue = v + 1;
            *plen = n - 2;
        }
    }
}

/* OLS CacheCtrl::parse() (cachectrl.cpp:110-115) accepts esi=on, esi="on",
 * and whitespace around '='; detect as a comma-delimited token. */
int cache_bridge_value_has_esi_on(const char *value, size_t len)
{
    if (!value || len == 0)
        return 0;
    cache_unwrap_whole_quoted(&value, &len);
    const char *p = value;
    const char *lim = value + len;
    const char *start = NULL, *end = NULL;
    while (cache_next_token(&p, lim, &start, &end, NULL)) {
        cache_trim_ws(&start, &end);
        const char *ks = NULL, *ke = NULL, *vs = NULL, *ve = NULL;
        if (cache_split_kv_raw(start, end, &ks, &ke, &vs, &ve) && (size_t)(ke - ks) == 3 &&
            strncasecmp(ks, "esi", 3) == 0 && cache_val_eq_ci(vs, ve, "on", 2)) {
            return 1;
        }
    }
    return 0;
}

static int value_has_esi(const char *value)
{
    return value ? cache_bridge_value_has_esi_on(value, strlen(value)) : 0;
}

static int parse_lookup_scoped(const char *value, int *out_scope_mask)
{
    if (out_scope_mask)
        *out_scope_mask = HTACCESS_CACHE_SCOPE_ALL;
    if (!value)
        return -1;
    while (*value == ' ' || *value == '\t')
        value++;
    if (strncasecmp(value, "public", 6) == 0 && (value[6] == ' ' || value[6] == '\t')) {
        if (out_scope_mask)
            *out_scope_mask = HTACCESS_CACHE_SCOPE_PUBLIC;
        value += 6;
        while (*value == ' ' || *value == '\t')
            value++;
    } else if (strncasecmp(value, "private", 7) == 0 && (value[7] == ' ' || value[7] == '\t')) {
        if (out_scope_mask)
            *out_scope_mask = HTACCESS_CACHE_SCOPE_PRIVATE;
        value += 7;
        while (*value == ' ' || *value == '\t')
            value++;
    }
    size_t len = strlen(value);
    while (len > 0 && (value[len - 1] == ' ' || value[len - 1] == '\t'))
        len--;
    if (len == 2 && strncasecmp(value, "on", 2) == 0)
        return 1;
    if (len == 3 && strncasecmp(value, "off", 3) == 0)
        return 0;
    return -1;
}

int cache_bridge_parse_lookup(const char *value)
{
    return parse_lookup_scoped(value, NULL);
}

void cache_bridge_state_init(cache_bridge_state_t *st)
{
    if (!st)
        return;
    memset(st, 0, sizeof(*st));
    st->base_enabled = -1;
}

void cache_bridge_state_step(cache_bridge_state_t *st, const htaccess_directive_t *dir)
{
    if (!st || !dir)
        return;
    switch (dir->type) {
    case DIR_CACHE_ENABLE:
        if (dir->value) {
            st->base_enabled = cache_bridge_parse_enable(dir->value);
            st->base_esi = value_has_esi(dir->value);
        }
        break;
    case DIR_CACHE_DISABLE:
        st->base_enabled = 0;
        st->base_esi = 0;
        break;
    case DIR_CACHE_MAX_EXPIRE:
        if (dir->value)
            st->max_expire = atoi(dir->value);
        break;
    case DIR_CACHE_DEFAULT_EXPIRE:
        if (dir->value)
            st->default_expire = atoi(dir->value);
        break;
    case DIR_CACHE_LOOKUP:
        if (dir->value) {
            int scope_mask = HTACCESS_CACHE_SCOPE_ALL;
            int lk = parse_lookup_scoped(dir->value, &scope_mask);
            if (lk == 0)
                st->lookup_off_mask |= scope_mask;
            else if (lk > 0)
                st->lookup_off_mask &= ~scope_mask;
        }
        break;
    case DIR_ESI_ENABLE:
        if (dir->value)
            st->esi_enable_on = (strcasecmp(dir->value, "on") == 0);
        break;
    case DIR_ESI_REQUIRE_RESPONSE_HEADER:
        if (dir->value)
            st->esi_require_resp_hdr = (strcasecmp(dir->value, "on") == 0);
        break;
    case DIR_ESI_INCLUDE_ALLOW_PREFIX:
        if (dir->value && strcasecmp(dir->value, "off") != 0 && strcasecmp(dir->value, "none") != 0)
            st->esi_include_allow_prefix = dir->value;
        else
            st->esi_include_allow_prefix = NULL;
        break;
    default:
        break;
    }
}

static int state_lookup_disabled(const cache_bridge_state_t *st)
{
    if (!st)
        return 0;
    /* OLS open-source mod_cache only exposes one global modcache=0 bypass for
     * checkAssignHandler (which checks public and private caches regardless of
     * CacheEnable response policy); fail closed whenever any scope is off. */
    return (st->base_enabled == 0 || st->lookup_off_mask != 0);
}

void cache_bridge_state_resolve(const cache_bridge_state_t *st, cache_bridge_config_t *cfg)
{
    if (!cfg)
        return;
    memset(cfg, 0, sizeof(*cfg));
    if (!st) {
        cfg->enabled = -1;
        return;
    }
    cfg->max_expire = st->max_expire;
    cfg->default_expire = st->default_expire;
    int scoped_off = 0;
    if (st->base_enabled == 0)
        scoped_off = 1;
    else if (st->base_enabled == 1)
        scoped_off = (st->lookup_off_mask & HTACCESS_CACHE_SCOPE_PUBLIC) != 0;
    else if (st->base_enabled == 2)
        scoped_off = (st->lookup_off_mask & HTACCESS_CACHE_SCOPE_PRIVATE) != 0;
    else
        scoped_off = (st->lookup_off_mask != 0);

    if (scoped_off) {
        cfg->enabled = 0;
        cfg->esi = 0;
    } else {
        cfg->enabled = st->base_enabled;
        cfg->esi = st->base_esi;
    }
}

int cache_bridge_state_should_disable_lookup(const cache_bridge_state_t *st)
{
    return state_lookup_disabled(st);
}

int cache_bridge_state_has_esi(const cache_bridge_state_t *st)
{
    if (!st)
        return 0;
    if (st->esi_enable_on)
        return 1;
    cache_bridge_config_t cfg;
    cache_bridge_state_resolve(st, &cfg);
    return (cfg.enabled > 0 && cfg.esi);
}

/* Only headers consumed by OLS mod_cache::createEntry() belong in early
 * response processing; X-LiteSpeed-Cache is the output cache status header
 * and must execute at send time on both MISS and HIT. */
int cache_bridge_is_modcache_x_header_name(const char *name)
{
    if (!name)
        return 0;
    return strcasecmp(name, "X-LiteSpeed-Cache-Control") == 0 ||
           strcasecmp(name, "X-LiteSpeed-Tag") == 0 || strcasecmp(name, "X-LiteSpeed-Vary") == 0 ||
           strcasecmp(name, "X-LiteSpeed-Purge") == 0 ||
           strcasecmp(name, "X-LiteSpeed-Purge2") == 0;
}

int cache_bridge_is_cache_header_name(const char *name)
{
    return name &&
           (strcasecmp(name, "Cache-Control") == 0 || cache_bridge_is_modcache_x_header_name(name));
}

int cache_bridge_should_skip_send_header(int rcvd_cache_headers_applied, int is_local_cache_hit,
                                         const char *name)
{
    if (!name)
        return 0;
    /* Only skip mod_cache storage headers (X-LiteSpeed-{Cache-Control,Tag,Vary,Purge,Purge2})
     * after RCVD_RESP_HEADER or on local LSCache HIT; per-request Cache-Control headers execute
     * once at send time against the unedited upstream value so HITs never replay or duplicate
     * edits from the MISS that populated cache. */
    if ((rcvd_cache_headers_applied || is_local_cache_hit) &&
        cache_bridge_is_modcache_x_header_name(name)) {
        return 1;
    }
    return 0;
}

int htaccess_is_cache_lookup_method(lsi_session_t *session)
{
    int mlen = 0;
    const char *meth = lsi_session_get_method(session, &mlen);
    if (!meth || mlen <= 0)
        return 1; /* Treat unset method (unit mocks) as lookup-eligible */
    if ((mlen == 3 && strncasecmp(meth, "GET", 3) == 0) ||
        (mlen == 4 && strncasecmp(meth, "HEAD", 4) == 0)) {
        return 1;
    }
    return 0;
}

int cache_bridge_apply_veto_env(lsi_session_t *session, int allow_disable_modcache)
{
    if (!session)
        return -1;
    int rc1 = lsi_session_set_env(session, "cache-control", 13, "no-cache", 8);
    int rc2 = LSI_OK;
    /* OLS cache.cpp disables RCVD_RESP_HEADER (including X-LiteSpeed-Purge) when modcache=0
     * is set, whereas non-GET/HEAD requests already skip lookup and storage while keeping
     * invalidation hooks active. Only set modcache=0 for GET/HEAD requests. */
    if (allow_disable_modcache && htaccess_is_cache_lookup_method(session))
        rc2 = lsi_session_set_env(session, "modcache", 8, "0", 1);
    return (rc1 == LSI_OK && rc2 == LSI_OK) ? 0 : -1;
}

int cache_bridge_env_is_cache_control(const char *name)
{
    return name && (strcasecmp(name, "cache-control") == 0 || strcasecmp(name, "cache-ctrl") == 0);
}

int cache_bridge_env_is_cache_key(const char *name)
{
    return name && (strcasecmp(name, "cache-vary") == 0 || strcasecmp(name, "cache-key-mod") == 0);
}

int cache_bridge_value_has_unexpanded_var(const char *value, size_t len)
{
    if (!value || len < 2)
        return 0;
    for (size_t i = 0; i + 1 < len; i++) {
        if (value[i] == '%' && value[i + 1] == '{')
            return 1;
    }
    return 0;
}

int cache_bridge_value_has_zero_ttl(const char *value, size_t len)
{
    if (!value || len == 0)
        return 0;
    cache_unwrap_whole_quoted(&value, &len);
    const char *p = value;
    const char *lim = value + len;
    const char *start = NULL, *end = NULL;
    while (cache_next_token(&p, lim, &start, &end, NULL)) {
        cache_trim_bounds(&start, &end);
        if (cache_token_is_zero_ttl(start, end))
            return 1;
    }
    return 0;
}

int cache_bridge_value_has_malformed_quote(const char *value, size_t len)
{
    if (!value || len == 0)
        return 0;
    cache_unwrap_whole_quoted(&value, &len);
    const char *p = value;
    const char *lim = value + len;
    const char *start = NULL, *end = NULL;
    int malformed = 0;
    while (cache_next_token(&p, lim, &start, &end, &malformed)) {
        if (malformed)
            return 1;
    }
    return malformed;
}

int cache_bridge_value_has_token(const char *value, size_t len, const char *token)
{
    if (!value || len == 0 || !token || !token[0])
        return 0;
    cache_unwrap_whole_quoted(&value, &len);
    size_t tok_len = strlen(token);
    const char *tok_eq = memchr(token, '=', tok_len);
    const char *ek_s = token, *ek_e = tok_eq ? tok_eq : (token + tok_len);
    const char *ev_s = tok_eq ? (tok_eq + 1) : NULL, *ev_e = token + tok_len;
    if (tok_eq) {
        cache_trim_bounds(&ek_s, &ek_e);
        cache_trim_bounds(&ev_s, &ev_e);
    }
    int is_opt_field_query =
        (!tok_eq && ((tok_len == 8 && strncasecmp(token, "no-cache", 8) == 0) ||
                     (tok_len == 7 && strncasecmp(token, "private", 7) == 0)));

    const char *p = value;
    const char *lim = value + len;
    const char *start = NULL, *end = NULL;
    while (cache_next_token(&p, lim, &start, &end, NULL)) {
        cache_trim_bounds(&start, &end);
        const char *ks = NULL, *ke = NULL, *vs = NULL, *ve = NULL;
        if (tok_eq) {
            const char *raw_s = start, *raw_e = end;
            cache_trim_ws(&raw_s, &raw_e);
            if (cache_split_kv_raw(raw_s, raw_e, &ks, &ke, &vs, &ve) &&
                (size_t)(ke - ks) == (size_t)(ek_e - ek_s) &&
                strncasecmp(ks, ek_s, (size_t)(ek_e - ek_s)) == 0 &&
                cache_val_eq_ci(vs, ve, ev_s, (size_t)(ev_e - ev_s))) {
                return 1;
            }
        } else if ((size_t)(end - start) == tok_len && strncasecmp(start, token, tok_len) == 0) {
            return 1;
        } else if (is_opt_field_query && cache_split_kv(start, end, &ks, &ke, &vs, &ve) &&
                   (size_t)(ke - ks) == tok_len && strncasecmp(ks, token, tok_len) == 0) {
            /* RFC 9111 §5.2.2.4 / §5.2.2.7: `no-cache="field1"` / `private="field1"` */
            return 1;
        }
    }
    return 0;
}

int cache_bridge_value_has_bare_token(const char *value, size_t len, const char *token)
{
    if (!value || len == 0 || !token || !token[0])
        return 0;
    cache_unwrap_whole_quoted(&value, &len);
    if (cache_bridge_value_has_malformed_quote(value, len))
        return 0;
    size_t tok_len = strlen(token);
    const char *p = value;
    const char *lim = value + len;
    const char *start = NULL, *end = NULL;
    while (cache_next_token(&p, lim, &start, &end, NULL)) {
        cache_trim_bounds(&start, &end);
        if ((size_t)(end - start) == tok_len && strncasecmp(start, token, tok_len) == 0)
            return 1;
    }
    return 0;
}

int cache_bridge_value_is_optout(const char *value, size_t len)
{
    if (!value || len == 0)
        return 0;
    return cache_bridge_value_has_malformed_quote(value, len) ||
           cache_bridge_value_has_esi_on(value, len) ||
           cache_bridge_value_has_token(value, len, "no-cache") ||
           cache_bridge_value_has_token(value, len, "no-store") ||
           cache_bridge_value_has_token(value, len, "off") ||
           cache_bridge_value_has_zero_ttl(value, len);
}

int cache_bridge_should_disable_lookup(const htaccess_directive_t *directives)
{
    cache_bridge_state_t st;
    cache_bridge_state_init(&st);
    for (const htaccess_directive_t *d = directives; d; d = d->next)
        cache_bridge_state_step(&st, d);
    return cache_bridge_state_should_disable_lookup(&st);
}

void cache_bridge_build_header(const cache_bridge_config_t *cfg, char *buf, size_t buf_size)
{
    if (!cfg || !buf || buf_size == 0)
        return;
    buf[0] = '\0';

    if (cfg->enabled == 0) {
        snprintf(buf, buf_size, "off");
        return;
    }

    const char *visibility = (cfg->enabled == 2) ? "private" : "public";
    /* Default to 1 hour if no expire specified (max-age=0 would disable caching) */
    int max_age = 3600;
    if (cfg->max_expire > 0)
        max_age = cfg->max_expire;
    else if (cfg->default_expire > 0)
        max_age = cfg->default_expire;

    if (cfg->esi)
        snprintf(buf, buf_size, "%s,max-age=%d,esi=on", visibility, max_age);
    else
        snprintf(buf, buf_size, "%s,max-age=%d", visibility, max_age);
}

static int cache_hdr_blocks_enable(const char *val, size_t len, int enabled, int accept_off)
{
    return cache_bridge_value_has_malformed_quote(val, len) ||
           cache_bridge_value_has_token(val, len, "no-cache") ||
           cache_bridge_value_has_token(val, len, "no-store") ||
           (accept_off && cache_bridge_value_has_token(val, len, "off")) ||
           cache_bridge_value_has_zero_ttl(val, len) ||
           (enabled == 1 && cache_bridge_value_has_token(val, len, "private"));
}

int cache_bridge_exec_state(lsi_session_t *session, const cache_bridge_state_t *st)
{
    if (!session || !st)
        return LSI_OK;

    cache_bridge_config_t cfg;
    cache_bridge_state_resolve(st, &cfg);

    /* If no cache directives in .htaccess, don't set header */
    if (cfg.enabled == -1)
        return LSI_OK;

    /* Never downgrade an upstream `no-cache` / `no-store` / `off` directive,
     * error status (4xx/5xx), or `Set-Cookie` / `Cache-Control: private` response
     * (e.g. WooCommerce cart/checkout or logged-in admin) to `public` via a
     * directory-wide `CacheEnable public`; `CacheDisable` (0) always forces "no-cache". */
    if (cfg.enabled > 0) {
        int status_code = lsi_session_get_status(session);
        if (status_code >= 400) {
            return LSI_OK;
        }
        if (cfg.enabled == 1) {
            int sc_len = 0;
            const char *sc_hdr =
                lsi_session_get_resp_header_by_name(session, "Set-Cookie", 10, &sc_len);
            if (sc_len < 0 || (sc_hdr && sc_len > 0)) {
                return LSI_OK;
            }
        }
        int cc_len = 0;
        const char *cc_hdr =
            lsi_session_get_resp_header_by_name(session, "Cache-Control", 13, &cc_len);
        if (cc_len < 0 || (cc_hdr && cc_len > 0 &&
                           cache_hdr_blocks_enable(cc_hdr, (size_t)cc_len, cfg.enabled, 0))) {
            return LSI_OK;
        }
        int existing_len = 0;
        const char *existing = lsi_session_get_resp_header_by_name(
            session, "X-LiteSpeed-Cache-Control", (int)(sizeof("X-LiteSpeed-Cache-Control") - 1),
            &existing_len);
        if (existing_len < 0 ||
            (existing && existing_len > 0 &&
             cache_hdr_blocks_enable(existing, (size_t)existing_len, cfg.enabled, 1))) {
            return LSI_OK;
        }
    }

    /* Build and set the X-LiteSpeed-Cache-Control header.
     * Note: OLS 1.9.5 CacheCtrl::parse() recognizes "no-cache"/"no-store", not "off",
     * so CacheDisable / CacheLookup off must emit "no-cache" on the wire! */
    char cache_header[256];
    if (cfg.enabled == 0)
        snprintf(cache_header, sizeof(cache_header), "no-cache");
    else
        cache_bridge_build_header(&cfg, cache_header, sizeof(cache_header));

    lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control",
                                (int)(sizeof("X-LiteSpeed-Cache-Control") - 1), cache_header,
                                (int)strlen(cache_header));

    lsi_log(session, LSI_LOG_DEBUG, "[htaccess] LSCache bridge: %s", cache_header);

    return LSI_OK;
}

int exec_cache_bridge(lsi_session_t *session, const htaccess_directive_t *directives)
{
    if (!session || !directives)
        return LSI_OK;

    cache_bridge_state_t st;
    cache_bridge_state_init(&st);
    for (const htaccess_directive_t *dir = directives; dir; dir = dir->next)
        cache_bridge_state_step(&st, dir);
    return cache_bridge_exec_state(session, &st);
}

int htaccess_cc_snapshot_capture(lsi_session_t *session, htaccess_cc_snapshot_t *snap)
{
    memset(snap, 0, sizeof(*snap));
    if (!session)
        return 0;
    int len = 0;
    const char *v = lsi_session_get_resp_header_by_name(session, "Cache-Control", 13, &len);
    if (len < 0) {
        snap->failed = 1;
        return -1;
    }
    if (!v)
        return 0;
    if ((size_t)len < sizeof(snap->small)) {
        if (len > 0)
            memcpy(snap->small, v, (size_t)len);
        snap->small[len] = '\0';
        snap->has_val = 1;
        snap->len = len;
        return 0;
    }
    snap->heap = malloc((size_t)len + 1);
    if (!snap->heap) {
        snap->failed = 1;
        return -1;
    }
    memcpy(snap->heap, v, (size_t)len);
    snap->heap[len] = '\0';
    snap->has_val = 1;
    snap->len = len;
    return 0;
}

int htaccess_cc_snapshot_restore_and_free(lsi_session_t *session, htaccess_cc_snapshot_t *snap,
                                          int do_restore)
{
    int rc = 0;
    if (do_restore && session && !snap->failed) {
        if (snap->has_val) {
            const char *val = snap->heap ? snap->heap : snap->small;
            if (lsi_session_set_resp_header(session, "Cache-Control", 13, val, snap->len) != LSI_OK)
                rc = -1;
        } else {
            (void)lsi_session_remove_resp_header(session, "Cache-Control", 13);
            int check_len = 0;
            const char *still_there =
                lsi_session_get_resp_header_by_name(session, "Cache-Control", 13, &check_len);
            if (check_len < 0 || (still_there && check_len > 0))
                rc = -1;
        }
    }
    free(snap->heap);
    snap->heap = NULL;
    return rc;
}
