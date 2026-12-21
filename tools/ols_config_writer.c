/*
 * ols_config_writer.c -- OLS config generator
 *
 * Converts parsed Apache config (ap_config_t) to OpenLiteSpeed format.
 *
 * Hardened against:
 *   - Configuration block/heredoc injection (\r, \n, {, }, <<<, END_RULES)
 *   - Heap buffer underflow on empty <Directory ""> path in ctx_find_parent()
 *   - Exposing root filesystem via outside-docroot <Directory /> blocks
 *   - Site-wide 403 from mapping Options -Indexes to allowBrowse 0 (now autoIndex 0)
 *   - Duplicate vhosts / overwritten vhconf.conf when merging 80 + 443 VirtualHosts
 *   - Top-level SSL directives outside vhssl { ... } and non-443 SSLEngine listeners
 *   - Commented-out # map lines in listeners.conf (now active map entries inside listeners)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "ols_config_writer.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---- sanitization & injection guards ---- */

/* Validate single-line OLS config value: rejects CR, LF, '{', '}', "<<<",
 * and ASCII control characters (except horizontal tab). */
static int ols_is_safe_value(const char *s)
{
    if (!s || !s[0])
        return 0;
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '\r' || c == '\n' || c == '{' || c == '}' || c == 0x7f || (c < 0x20 && c != '\t'))
            return 0;
        if (p[0] == '<' && p[1] == '<' && p[2] == '<')
            return 0;
    }
    return 1;
}

/* Validate single whitespace-free OLS token (domain name, path token, user, etc.). */
static int ols_is_safe_token(const char *s)
{
    if (!ols_is_safe_value(s))
        return 0;
    for (const char *p = s; *p; p++) {
        if (isspace((unsigned char)*p))
            return 0;
    }
    return 1;
}

/* Validate multi-line rewrite heredoc content: reject CR, NUL, and any line
 * that could prematurely close <<<END_RULES. */
static int ols_is_safe_rewrite_body(const char *s)
{
    if (!s)
        return 1;
    const char *p = s;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        for (size_t i = 0; i < len; i++) {
            unsigned char c = (unsigned char)p[i];
            if (c == '\r' || c == 0x7f || (c < 0x20 && c != '\t'))
                return 0;
        }
        /* Reject any trimmed line matching END_RULES */
        size_t s0 = 0, s1 = len;
        while (s0 < s1 && (p[s0] == ' ' || p[s0] == '\t'))
            s0++;
        while (s1 > s0 && (p[s1 - 1] == ' ' || p[s1 - 1] == '\t'))
            s1--;
        if (s1 - s0 == 9 && strncasecmp(p + s0, "END_RULES", 9) == 0)
            return 0;
        if (!eol)
            break;
        p = eol + 1;
    }
    return 1;
}

/* Sanitize a server name for use as a filesystem directory component.
 * Rejects empty, absolute, control/injection chars, and replaces '/', '\', "..". */
static int sanitize_server_name(const char *name, char *out, size_t outlen)
{
    if (!name || !name[0] || outlen < 2)
        return -1;
    if (name[0] == '/')
        return -1;
    if (!ols_is_safe_token(name))
        return -1;

    size_t len = strlen(name);
    if (len >= outlen)
        len = outlen - 1;
    memcpy(out, name, len);
    out[len] = '\0';

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)out[i];
        if (c == '/' || c == '\\' || c == ';' || c == '\'' || c == '"')
            out[i] = '_';
    }
    for (size_t i = 0; i + 1 < len; i++) {
        if (out[i] == '.' && out[i + 1] == '.') {
            out[i] = '_';
            out[i + 1] = '_';
        }
    }
    if (!out[0] || (out[0] == '.' && out[1] == '\0'))
        return -1;
    return 0;
}

static int mkdirs(const char *path)
{
    if (!path || !path[0]) {
        errno = EINVAL;
        return -1;
    }
    size_t len = strlen(path);
    char buf[4096];
    if (len >= sizeof(buf)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(buf, path, len + 1);
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(buf, 0755) != 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }
    return (mkdir(buf, 0755) == 0 || errno == EEXIST) ? 0 : -1;
}

/* Evaluate Apache Options token list left-to-right (later tokens override earlier).
 * Sets *out_indexes to 1/0/-1 and *out_symlinks to 1 (FollowSymLinks),
 * 2 (SymLinksIfOwnerMatch), 0 (disabled/None), or -1 (unset). */
static void eval_apache_options(const char *opts, int *out_indexes, int *out_symlinks)
{
    if (out_indexes)
        *out_indexes = -1;
    if (out_symlinks)
        *out_symlinks = -1;
    if (!opts || !opts[0])
        return;
    char buf[AP_MAX_LINE];
    strncpy(buf, opts, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *sp = NULL;
    for (char *tok = strtok_r(buf, " \t,", &sp); tok; tok = strtok_r(NULL, " \t,", &sp)) {
        int sign = 1;
        const char *name = tok;
        if (*name == '+') {
            sign = 1;
            name++;
        } else if (*name == '-') {
            sign = 0;
            name++;
        }

        if (strcasecmp(name, "None") == 0) {
            if (out_indexes)
                *out_indexes = 0;
            if (out_symlinks)
                *out_symlinks = 0;
        } else if (strcasecmp(name, "All") == 0) {
            if (out_indexes)
                *out_indexes = sign;
            if (out_symlinks)
                *out_symlinks = sign;
        } else if (strcasecmp(name, "Indexes") == 0) {
            if (out_indexes)
                *out_indexes = sign;
        } else if (strcasecmp(name, "FollowSymLinks") == 0) {
            if (out_symlinks)
                *out_symlinks = sign;
        } else if (strcasecmp(name, "SymLinksIfOwnerMatch") == 0) {
            if (out_symlinks)
                *out_symlinks = sign ? 2 : 0;
        }
    }
}

/* Format sanitized comma-separated AllowOverrideList value suitable for OLS
 * RewriteRule [E=HTACCESS_ALLOW_OVERRIDE_LIST:...]. Rejects unsafe chars,
 * >64 tokens, or empty result. Returns 1 if non-empty and valid, 0 otherwise. */
static int format_safe_allow_override_list(const char *raw, char *out, size_t out_cap)
{
    if (!raw || !raw[0] || !out || out_cap < 2)
        return 0;
    if (!ols_is_safe_value(raw))
        return 0;
    char tmp[AP_MAX_LINE];
    size_t rlen = strlen(raw);
    if (rlen >= sizeof(tmp))
        return 0;
    memcpy(tmp, raw, rlen + 1);

    size_t pos = 0;
    int tok_count = 0;
    char *sp = NULL;
    for (char *tok = strtok_r(tmp, " \t,", &sp); tok; tok = strtok_r(NULL, " \t,", &sp)) {
        if (tok_count >= 64)
            return 0;
        size_t tlen = strlen(tok);
        if (tlen == 0 || tlen > 64)
            return 0;
        for (size_t i = 0; i < tlen; i++) {
            unsigned char c = (unsigned char)tok[i];
            if (!(isalnum(c) || c == '_' || c == '-' || c == '<' || c == '>'))
                return 0;
        }
        if (pos + (tok_count > 0 ? 1 : 0) + tlen + 1 > out_cap)
            return 0;
        if (tok_count > 0)
            out[pos++] = ',';
        memcpy(out + pos, tok, tlen);
        pos += tlen;
        tok_count++;
    }
    out[pos] = '\0';
    return tok_count > 0;
}

/* Format canonical comma-separated AllowOverride keywords for
 * RewriteRule [E=HTACCESS_ALLOW_OVERRIDE:...]. Fails closed to "None" on
 * NULL/empty/unrecognized tokens (matching Apache 2.4 default AllowOverride).
 * Returns 1 if restricted (not "All"), 0 if "All". */
static int format_safe_allow_override(const char *raw, char *out, size_t out_cap)
{
    if (!out || out_cap < 5)
        return 1;
    if (!raw || !raw[0] || !ols_is_safe_value(raw)) {
        snprintf(out, out_cap, "None");
        return 1;
    }
    char *tmp = strdup(raw);
    if (!tmp) {
        snprintf(out, out_cap, "None");
        return 1;
    }

    int has_all = 0, has_none = 0;
    int m_auth = 0, m_fi = 0, m_idx = 0, m_lim = 0, m_opt = 0;
    int any_valid = 0;
    char *sp = NULL;
    for (char *tok = strtok_r(tmp, " \t,", &sp); tok; tok = strtok_r(NULL, " \t,", &sp)) {
        if (strcasecmp(tok, "None") == 0) {
            has_none = 1;
            any_valid = 1;
        } else if (strcasecmp(tok, "All") == 0) {
            has_all = 1;
            any_valid = 1;
        } else if (strcasecmp(tok, "AuthConfig") == 0) {
            m_auth = 1;
            any_valid = 1;
        } else if (strcasecmp(tok, "FileInfo") == 0) {
            m_fi = 1;
            any_valid = 1;
        } else if (strcasecmp(tok, "Indexes") == 0) {
            m_idx = 1;
            any_valid = 1;
        } else if (strcasecmp(tok, "Limit") == 0) {
            m_lim = 1;
            any_valid = 1;
        } else if (strcasecmp(tok, "Options") == 0) {
            m_opt = 1;
            any_valid = 1;
        } else {
            if (strncasecmp(tok, "Options=", 8) == 0) {
                fprintf(stderr,
                        "litehttpd-confconv: warning: AllowOverride Options=... per-flag subset "
                        "cannot be represented safely; failing closed to None\n");
            }
            free(tmp);
            snprintf(out, out_cap, "None");
            return 1;
        }
    }
    free(tmp);
    if (!any_valid || has_none) {
        snprintf(out, out_cap, "None");
        return 1;
    }
    if (has_all) {
        snprintf(out, out_cap, "All");
        return 0;
    }
    const char *parts[5];
    int nparts = 0;
    if (m_auth)
        parts[nparts++] = "AuthConfig";
    if (m_fi)
        parts[nparts++] = "FileInfo";
    if (m_idx)
        parts[nparts++] = "Indexes";
    if (m_lim)
        parts[nparts++] = "Limit";
    if (m_opt)
        parts[nparts++] = "Options";
    size_t pos = 0;
    for (int i = 0; i < nparts; i++) {
        int n = snprintf(out + pos, out_cap - pos, "%s%s", i > 0 ? "," : "", parts[i]);
        if (n < 0 || (size_t)n >= out_cap - pos) {
            snprintf(out, out_cap, "None");
            return 1;
        }
        pos += (size_t)n;
    }
    return 1;
}

/* Emit an Apache mod_alias prefix-matching RewriteRule for Redirect,
 * RedirectPermanent, and RedirectTemp while preserving path-segment boundaries,
 * escaping literal '$'/'%' in the destination, and inserting the captured tail
 * before any '?query' or '#fragment' component. */
static void write_prefix_redirect_rule(FILE *fp, const char *src, const char *dst, int status)
{
    if (!fp || !src || !src[0] || !dst || !dst[0])
        return;
    size_t slen = strlen(src);
    size_t dlen = strlen(dst);
    char *esc_src = (char *)malloc(slen * 2 + 1);
    char *esc_dst_path = (char *)malloc(dlen * 2 + 1);
    char *esc_dst_qf = (char *)malloc(dlen * 2 + 1);
    if (!esc_src || !esc_dst_path || !esc_dst_qf) {
        free(esc_src);
        free(esc_dst_path);
        free(esc_dst_qf);
        return;
    }

    size_t spos = 0;
    for (size_t i = 0; i < slen; i++) {
        char c = src[i];
        if (strchr("^$.|*+?()[]{}\\", c))
            esc_src[spos++] = '\\';
        esc_src[spos++] = c;
    }
    esc_src[spos] = '\0';

    const char *qf = strpbrk(dst, "?#");
    size_t path_len = qf ? (size_t)(qf - dst) : dlen;
    size_t ppos = 0;
    for (size_t i = 0; i < path_len; i++) {
        char c = dst[i];
        if (c == '$' || c == '%' || c == '\\')
            esc_dst_path[ppos++] = '\\';
        esc_dst_path[ppos++] = c;
    }
    esc_dst_path[ppos] = '\0';

    size_t qpos = 0;
    if (qf) {
        for (const char *p = qf; *p; p++) {
            if (*p == '$' || *p == '%' || *p == '\\')
                esc_dst_qf[qpos++] = '\\';
            esc_dst_qf[qpos++] = *p;
        }
    }
    esc_dst_qf[qpos] = '\0';

    if (src[slen - 1] == '/') {
        fprintf(fp, "RewriteRule ^%s(.*)$ %s$1%s [R=%d,L]\n", esc_src, esc_dst_path, esc_dst_qf,
                status);
    } else {
        fprintf(fp, "RewriteRule ^%s(/.*)?$ %s$1%s [R=%d,L]\n", esc_src, esc_dst_path, esc_dst_qf,
                status);
    }
    free(esc_src);
    free(esc_dst_path);
    free(esc_dst_qf);
}

/* Map Apache AllowOverride string to OLS numeric value. */
static int map_allow_override(const char *value)
{
    if (!value)
        return 0;
    if (strcasecmp(value, "None") == 0)
        return 0;
    if (strcasecmp(value, "All") == 0)
        return 255;
    /* Per-flag Options=... subsets cannot be represented safely as an OLS
     * coarse bitmask without widening privileges — fail closed to 0. */
    if (strcasestr(value, "Options="))
        return 0;
    int result = 0;
    if (strcasestr(value, "AuthConfig"))
        result |= 1;
    if (strcasestr(value, "FileInfo"))
        result |= 2;
    if (strcasestr(value, "Indexes"))
        result |= 4;
    if (strcasestr(value, "Limit"))
        result |= 8;
    if (strcasestr(value, "Options"))
        result |= 16;
    return result;
}

/* Map Apache SSLProtocol string to OLS bitmask.
 * OLS bits: 1=SSLv3, 2=TLSv1.0, 4=TLSv1.1, 8=TLSv1.2, 16=TLSv1.3
 * Default: 24 (TLSv1.2 + TLSv1.3) */
int ols_map_ssl_protocol(const char *proto)
{
    if (!proto || !proto[0])
        return 24;

    int bits = 0;
    int had_explicit_add = 0;
    char buf[AP_MAX_LINE];
    strncpy(buf, proto, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';

    char *saveptr = NULL;
    char *tok = strtok_r(buf, " \t", &saveptr);
    while (tok) {
        int negative = 0;
        const char *name = tok;
        if (*name == '+') {
            name++;
            had_explicit_add = 1;
        } else if (*name == '-') {
            name++;
            negative = 1;
        } else {
            had_explicit_add = 1;
        }

        int bit = 0;
        if (strcasecmp(name, "all") == 0)
            bit = 2 | 4 | 8 | 16;
        else if (strcasecmp(name, "SSLv3") == 0)
            bit = 1;
        else if (strcasecmp(name, "TLSv1") == 0)
            bit = 2;
        else if (strcasecmp(name, "TLSv1.0") == 0)
            bit = 2;
        else if (strcasecmp(name, "TLSv1.1") == 0)
            bit = 4;
        else if (strcasecmp(name, "TLSv1.2") == 0)
            bit = 8;
        else if (strcasecmp(name, "TLSv1.3") == 0)
            bit = 16;

        if (negative) {
            if (!bits && !had_explicit_add)
                bits = 2 | 4 | 8 | 16;
            bits &= ~bit;
        } else {
            bits |= bit;
        }

        tok = strtok_r(NULL, " \t", &saveptr);
    }

    return bits ? bits : 24;
}

/* ---- PHP detection ---- */

const char *ols_detect_php_ex(const char *handler_hint, panel_type_t panel)
{
    static char path_buf[256];
    int versions[] = {84, 83, 82, 81, 80};
    int target_ver = 0;

    if (handler_hint) {
        const char *p = handler_hint;
        while (*p) {
            if ((*p == 'p' || *p == 'P') && (p[1] == 'h' || p[1] == 'H') &&
                (p[2] == 'p' || p[2] == 'P')) {
                p += 3;
                if (*p == '-')
                    p++;
                int major = 0, minor = 0;
                if (*p >= '0' && *p <= '9') {
                    major = *p - '0';
                    p++;
                    if (*p == '.')
                        p++;
                    if (*p >= '0' && *p <= '9') {
                        minor = *p - '0';
                    }
                    target_ver = major * 10 + minor;
                }
                break;
            }
            p++;
        }
    }

    (void)panel;

    if (target_ver > 0) {
        snprintf(path_buf, sizeof(path_buf), "/usr/local/lsws/lsphp%d/bin/lsphp", target_ver);
        if (access(path_buf, X_OK) == 0)
            return path_buf;
    }

    for (int i = 0; i < 5; i++) {
        snprintf(path_buf, sizeof(path_buf), "/usr/local/lsws/lsphp%d/bin/lsphp", versions[i]);
        if (access(path_buf, X_OK) == 0)
            return path_buf;
    }

    return NULL;
}

const char *ols_detect_php(const char *handler_hint)
{
    return ols_detect_php_ex(handler_hint, CP_NONE);
}

/* ---- context helpers ---- */

/* Find a parent context for the given context (path prefix match).
 * Guards against empty candidate paths to avoid cand->path[(size_t)-1] underflow. */
static const ap_context_t *ctx_find_parent(const ap_context_t *ctx, const ap_vhost_t *vhost)
{
    if (!ctx || !ctx->path || !ctx->type || strcasecmp(ctx->type, "directory") != 0)
        return NULL;
    const ap_context_t *best = NULL;
    size_t best_len = 0;
    size_t clen = strlen(ctx->path);
    if (clen == 0)
        return NULL;

    for (int i = 0; i < vhost->context_count; i++) {
        const ap_context_t *cand = &vhost->contexts[i];
        if (cand == ctx)
            continue;
        if (!cand->type || !cand->path || strcasecmp(cand->type, "directory") != 0)
            continue;
        size_t plen = strlen(cand->path);
        if (plen == 0 || plen >= clen)
            continue;
        if (strncmp(ctx->path, cand->path, plen) == 0 &&
            (cand->path[plen - 1] == '/' || ctx->path[plen] == '/')) {
            if (plen > best_len) {
                best = cand;
                best_len = plen;
            }
        }
    }
    return best;
}

/* Check if a Directory context path matches the vhost doc_root exactly. */
static int ctx_is_docroot(const ap_context_t *ctx, const char *doc_root)
{
    if (!ctx || !doc_root || !ctx->type || !ctx->path)
        return 0;
    if (strcasecmp(ctx->type, "directory") != 0)
        return 0;
    size_t dlen = strlen(doc_root);
    size_t plen = strlen(ctx->path);
    while (dlen > 1 && doc_root[dlen - 1] == '/')
        dlen--;
    while (plen > 1 && ctx->path[plen - 1] == '/')
        plen--;
    return (dlen == plen && strncmp(ctx->path, doc_root, dlen) == 0);
}

/* Check if a Directory path is strictly inside doc_root (with '/' boundary). */
static int ctx_is_within_docroot(const char *path, const char *doc_root)
{
    if (!path || !doc_root || !path[0] || !doc_root[0])
        return 0;
    size_t dlen = strlen(doc_root);
    while (dlen > 1 && doc_root[dlen - 1] == '/')
        dlen--;
    if (strncmp(path, doc_root, dlen) != 0)
        return 0;
    if (dlen == 1 && doc_root[0] == '/')
        return path[0] == '/';
    return path[dlen] == '\0' || path[dlen] == '/';
}

/* Walk the entire ancestor chain of a <Directory> context to determine whether
 * an enclosing `Require all denied` applies when the context itself leaves
 * require_all unset (-1). */
static int ctx_effective_deny(const ap_context_t *ctx, const ap_vhost_t *vhost)
{
    if (!ctx)
        return 0;
    if (ctx->require_all == 0)
        return 1;
    if (ctx->require_all == 1)
        return 0;
    if (!vhost)
        return 0;
    int depth = 0;
    for (const ap_context_t *anc = ctx_find_parent(ctx, vhost); anc && depth < AP_MAX_CONTEXTS;
         anc = ctx_find_parent(anc, vhost), depth++) {
        if (anc->require_all == 0)
            return 1;
        if (anc->require_all == 1)
            return 0;
    }
    return 0;
}

/* Walk Directory ancestor chain for effective AllowOverride, falling back to vhost. */
static const char *ctx_effective_allow_override(const ap_context_t *ctx, const ap_vhost_t *vhost,
                                                const char *vhost_allow_override)
{
    if (ctx && ctx->allow_override)
        return ctx->allow_override;
    if (ctx && vhost) {
        int depth = 0;
        for (const ap_context_t *anc = ctx_find_parent(ctx, vhost); anc && depth < AP_MAX_CONTEXTS;
             anc = ctx_find_parent(anc, vhost), depth++) {
            if (anc->allow_override)
                return anc->allow_override;
        }
    }
    return vhost_allow_override;
}

/* Walk Directory ancestor chain for effective AllowOverrideList, falling back to vhost. */
static const char *ctx_effective_allow_override_list(const ap_context_t *ctx,
                                                     const ap_vhost_t *vhost)
{
    if (ctx && ctx->allow_override_list)
        return ctx->allow_override_list;
    if (ctx && vhost) {
        int depth = 0;
        for (const ap_context_t *anc = ctx_find_parent(ctx, vhost); anc && depth < AP_MAX_CONTEXTS;
             anc = ctx_find_parent(anc, vhost), depth++) {
            if (anc->allow_override_list)
                return anc->allow_override_list;
        }
    }
    return vhost ? vhost->allow_override_list : NULL;
}

static void ols_write_context(FILE *fp, const ap_context_t *ctx, const char *doc_root,
                              const char *vhost_allow_override, const ap_vhost_t *vhost)
{
    if (!ctx || !ctx->type || !ctx->path || !ctx->path[0])
        return;
    if (!ols_is_safe_value(ctx->path)) {
        fprintf(stderr, "litehttpd-confconv: warning: skipping unsafe context path\n");
        return;
    }

    const char *uri = ctx->path;

    if (strcasecmp(ctx->type, "directory") == 0) {
        /* NEVER emit standalone OLS context for <Directory> outside doc_root
         * (e.g., Apache's hardening <Directory /> block would otherwise generate
         * `context / { location / allowBrowse 1 }`, exposing the host root FS!). */
        if (!ctx_is_within_docroot(ctx->path, doc_root))
            return;

        size_t dlen = strlen(doc_root);
        while (dlen > 1 && doc_root[dlen - 1] == '/')
            dlen--;
        uri = ctx->path + dlen;
        if (!uri[0])
            uri = "/";
        if (!ols_is_safe_token(uri)) {
            fprintf(stderr,
                    "litehttpd-confconv: warning: skipping whitespace/unsafe context URI\n");
            return;
        }

        fprintf(fp, "\ncontext %s {\n", uri);
        fprintf(fp, "  type                    NULL\n");
        fprintf(fp, "  location                %s\n", ctx->path);
        /* Options -Indexes controls directory listing (autoIndex), NOT file
         * serving (allowBrowse)! Setting allowBrowse 0 returns 403 on all files. */
        fprintf(fp, "  allowBrowse             1\n");
        if (ctx->allow_browse >= 0)
            fprintf(fp, "  autoIndex               %d\n", ctx->allow_browse);
    } else if (strcasecmp(ctx->type, "locationmatch") == 0) {
        if (!ols_is_safe_token(uri)) {
            fprintf(stderr,
                    "litehttpd-confconv: warning: skipping whitespace/unsafe LocationMatch URI\n");
            return;
        }
        fprintf(fp, "\ncontext exp:%s {\n", uri);
        fprintf(fp, "  type                    NULL\n");
        if (doc_root && ols_is_safe_value(doc_root))
            fprintf(fp, "  location                %s\n", doc_root);
        fprintf(fp, "  allowBrowse             1\n");
    } else {
        if (!ols_is_safe_token(uri)) {
            fprintf(stderr,
                    "litehttpd-confconv: warning: skipping whitespace/unsafe Location URI\n");
            return;
        }
        fprintf(fp, "\ncontext %s {\n", uri);
        fprintf(fp, "  type                    NULL\n");
        if (doc_root && ols_is_safe_value(doc_root))
            fprintf(fp, "  location                %s%s\n", doc_root, uri);
        fprintf(fp, "  allowBrowse             1\n");
    }

    if (ctx->dir_index && ols_is_safe_value(ctx->dir_index))
        fprintf(fp, "  indexFiles              %s\n", ctx->dir_index);
    const char *eff_ao = ctx_effective_allow_override(ctx, vhost, vhost_allow_override);
    if (eff_ao)
        fprintf(fp, "  allowOverride           %d\n", map_allow_override(eff_ao));

    const char *eff_aol = ctx_effective_allow_override_list(ctx, vhost);
    char aol_safe[1024];
    int has_aol = (eff_aol && format_safe_allow_override_list(eff_aol, aol_safe, sizeof(aol_safe)));
    char ao_safe[128];
    int ao_restricted = (eff_ao != NULL || has_aol)
                            ? format_safe_allow_override(eff_ao, ao_safe, sizeof(ao_safe))
                            : 0;
    if (ao_restricted || has_aol) {
        fprintf(fp, "  rewrite {\n");
        fprintf(fp, "    enable                1\n");
        fprintf(fp, "    rules                 <<<END_RULES\n");
        if (ao_restricted)
            fprintf(fp, "RewriteRule ^ - [E=HTACCESS_ALLOW_OVERRIDE:%s]\n", ao_safe);
        if (has_aol)
            fprintf(fp, "RewriteRule ^ - [E=HTACCESS_ALLOW_OVERRIDE_LIST:%s]\n", aol_safe);
        fprintf(fp, "END_RULES\n");
        fprintf(fp, "  }\n");
    }

    /* Access control — walk full ancestor chain if require_all is unset (-1) */
    int effective_deny = ctx_effective_deny(ctx, vhost);
    if (effective_deny) {
        fprintf(fp, "  accessControl {\n");
        fprintf(fp, "    deny                  *\n");
        fprintf(fp, "  }\n");
    } else if (ctx->access_deny || ctx->access_allow) {
        fprintf(fp, "  accessControl {\n");
        if (ctx->access_allow && ols_is_safe_value(ctx->access_allow))
            fprintf(fp, "    allow                 %s\n", ctx->access_allow);
        if (ctx->access_deny && ols_is_safe_value(ctx->access_deny))
            fprintf(fp, "    deny                  %s\n", ctx->access_deny);
        fprintf(fp, "  }\n");
    }

    fprintf(fp, "}\n");
}

/* Helper: emit sanitized Redirect/RedirectMatch lines as RewriteRules. */
static int write_redirect_rules(FILE *fp, const char *redirect_rules)
{
    char *redirs = strdup(redirect_rules);
    if (!redirs)
        return -1;
    char *saveptr = NULL;
    char *rline = strtok_r(redirs, "\n", &saveptr);
    while (rline) {
        if (ols_is_safe_value(rline)) {
            char directive[64] = {0};
            char arg1[AP_MAX_LINE] = {0};
            char arg2[AP_MAX_LINE] = {0};
            char arg3[AP_MAX_LINE] = {0};
            int nargs = sscanf(rline, "%63s %4095s %4095s %4095s", directive, arg1, arg2, arg3);
            if (nargs >= 3 && strcasecmp(directive, "Redirect") == 0) {
                int status = atoi(arg1);
                if (status >= 300 && status < 400 && nargs >= 4) {
                    write_prefix_redirect_rule(fp, arg2, arg3, status);
                } else {
                    write_prefix_redirect_rule(fp, arg1, arg2, 302);
                }
            } else if (nargs >= 3 && strcasecmp(directive, "RedirectPermanent") == 0) {
                write_prefix_redirect_rule(fp, arg1, arg2, 301);
            } else if (nargs >= 3 && strcasecmp(directive, "RedirectTemp") == 0) {
                write_prefix_redirect_rule(fp, arg1, arg2, 302);
            } else if (nargs >= 3 && strcasecmp(directive, "RedirectMatch") == 0) {
                int status = atoi(arg1);
                if (status >= 300 && status < 400 && nargs >= 4) {
                    fprintf(fp, "RewriteRule %s %s [R=%d,L]\n", arg2, arg3, status);
                } else {
                    fprintf(fp, "RewriteRule %s %s [R=302,L]\n", arg1, arg2);
                }
            }
        }
        rline = strtok_r(NULL, "\n", &saveptr);
    }
    free(redirs);
    return 0;
}

/* ---- write single vhost config ---- */

/* Open an output config file without following symlinks and with explicit
 * non-world-writable permissions (0644). */
static FILE *ols_fopen_write(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0)
        return NULL;
    FILE *fp = fdopen(fd, "w");
    if (!fp) {
        int saved = errno;
        close(fd);
        errno = saved;
        return NULL;
    }
    return fp;
}

int ols_write_vhost(const ap_vhost_t *vhost, const char *filepath)
{
    if (!vhost || !filepath)
        return -1;

    const char *doc_root = vhost->doc_root ? vhost->doc_root : "/var/www/html";
    if (!ols_is_safe_value(doc_root)) {
        fprintf(stderr, "litehttpd-confconv: rejecting unsafe DocumentRoot\n");
        return -1;
    }

    FILE *fp = ols_fopen_write(filepath);
    if (!fp) {
        fprintf(stderr, "litehttpd-confconv: cannot create %s: %s\n", filepath, strerror(errno));
        return -1;
    }

    fprintf(fp, "docRoot                   %s\n", doc_root);

    int ao = map_allow_override(vhost->allow_override);
    fprintf(fp, "enableRewrite             %d\n", vhost->rewrite_enabled ? 1 : 0);
    if (vhost->allow_override) {
        fprintf(fp, "allowOverride             %d\n", ao);
        fprintf(fp, "autoLoadHtaccess          0\n");
    } else if (vhost->allow_override_list) {
        fprintf(fp, "autoLoadHtaccess          0\n");
    }

    if (vhost->dir_index && ols_is_safe_value(vhost->dir_index))
        fprintf(fp, "indexFiles                %s\n", vhost->dir_index);

    /* Find docroot-matching Directory context (used for autoIndex & root context) */
    const ap_context_t *docroot_ctx = NULL;
    for (int i = 0; i < vhost->context_count; i++) {
        if (ctx_is_docroot(&vhost->contexts[i], doc_root)) {
            docroot_ctx = &vhost->contexts[i];
            break;
        }
    }

    /* Auto index (from vhost Options or docroot <Directory> Options; left-to-right) */
    int auto_idx = 0;
    int opt_idx = -1;
    if (vhost->options)
        eval_apache_options(vhost->options, &opt_idx, NULL);
    if (opt_idx >= 0)
        auto_idx = opt_idx;
    else if (docroot_ctx && docroot_ctx->allow_browse >= 0)
        auto_idx = docroot_ctx->allow_browse;
    fprintf(fp, "autoIndex                 %d\n", auto_idx);

    /* Rewrite rules */
    if (vhost->rewrite_enabled && vhost->rewrite_rules) {
        if (!ols_is_safe_rewrite_body(vhost->rewrite_rules)) {
            fprintf(stderr, "litehttpd-confconv: warning: rejecting unsafe rewrite rules\n");
        } else {
            fprintf(fp, "\nrewrite {\n");
            fprintf(fp, "  enable                  1\n");
            fprintf(fp, "  rules                   <<<END_RULES\n");
            fprintf(fp, "%s\n", vhost->rewrite_rules);
            if (vhost->redirect_rules) {
                if (write_redirect_rules(fp, vhost->redirect_rules) != 0) {
                    fclose(fp);
                    return -1;
                }
            }
            fprintf(fp, "END_RULES\n");
            fprintf(fp, "}\n");
        }
    } else if (vhost->redirect_rules) {
        fprintf(fp, "\nrewrite {\n");
        fprintf(fp, "  enable                  1\n");
        fprintf(fp, "  rules                   <<<END_RULES\n");
        if (write_redirect_rules(fp, vhost->redirect_rules) != 0) {
            fclose(fp);
            return -1;
        }
        fprintf(fp, "END_RULES\n");
        fprintf(fp, "}\n");
    }

    /* PHP detection and extprocessor block */
    if (vhost->php_handler) {
        const char *lsphp = ols_detect_php(vhost->php_handler);
        if (lsphp && ols_is_safe_value(lsphp)) {
            int php_ver = 0;
            const char *ver_p = strstr(lsphp, "lsphp");
            if (ver_p) {
                ver_p += 5;
                if (*ver_p >= '0' && *ver_p <= '9')
                    php_ver = atoi(ver_p);
            }
            if (php_ver > 0) {
                fprintf(fp, "\nextprocessor lsphp%d {\n", php_ver);
                fprintf(fp, "  type                    lsapi\n");
                fprintf(fp, "  address                 uds://tmp/lshttpd/lsphp%d.sock\n", php_ver);
                fprintf(fp, "  maxConns                10\n");
                fprintf(fp, "  env                     PHP_LSAPI_CHILDREN=10\n");
                fprintf(fp, "  initTimeout             60\n");
                fprintf(fp, "  retryTimeout            0\n");
                fprintf(fp, "  path                    %s\n", lsphp);
                fprintf(fp, "  backlog                 100\n");
                fprintf(fp, "  instances               1\n");
                fprintf(fp, "}\n");
                fprintf(fp, "\nscripthandler {\n");
                fprintf(fp, "  add                     lsapi:lsphp%d php\n", php_ver);
                fprintf(fp, "}\n");
            }
        }
    }

    /* VHost SSL settings inside proper OLS `vhssl { ... }` block */
    if (vhost->listen_ssl &&
        (vhost->ssl_cert || vhost->ssl_key || vhost->ssl_protocol || vhost->ssl_cipher_suite ||
         vhost->ssl_stapling || vhost->ssl_ca_cert_file || vhost->ssl_ca_cert_path ||
         vhost->ssl_ca_rev_file || vhost->ssl_ocsp_responder || vhost->ssl_verify_client > 0 ||
         vhost->ssl_session_tickets >= 0)) {
        fprintf(fp, "\nvhssl {\n");
        if (vhost->ssl_key && ols_is_safe_value(vhost->ssl_key))
            fprintf(fp, "  keyFile                 %s\n", vhost->ssl_key);
        if (vhost->ssl_cert && ols_is_safe_value(vhost->ssl_cert))
            fprintf(fp, "  certFile                %s\n", vhost->ssl_cert);
        if (vhost->ssl_chain && ols_is_safe_value(vhost->ssl_chain))
            fprintf(fp, "  certChain               1\n");
        if (vhost->ssl_protocol) {
            int proto_bits = ols_map_ssl_protocol(vhost->ssl_protocol);
            fprintf(fp, "  sslProtocol             %d\n", proto_bits);
        }
        if (vhost->ssl_cipher_suite && ols_is_safe_value(vhost->ssl_cipher_suite))
            fprintf(fp, "  sslCipherSuite          %s\n", vhost->ssl_cipher_suite);
        if (vhost->ssl_stapling)
            fprintf(fp, "  enableStapling          1\n");
        if (vhost->ssl_ca_cert_file && ols_is_safe_value(vhost->ssl_ca_cert_file))
            fprintf(fp, "  CACertFile              %s\n", vhost->ssl_ca_cert_file);
        if (vhost->ssl_ca_cert_path && ols_is_safe_value(vhost->ssl_ca_cert_path))
            fprintf(fp, "  CACertPath              %s\n", vhost->ssl_ca_cert_path);
        if (vhost->ssl_ca_rev_file && ols_is_safe_value(vhost->ssl_ca_rev_file))
            fprintf(fp, "  CRLFile                 %s\n", vhost->ssl_ca_rev_file);
        if (vhost->ssl_ocsp_responder && ols_is_safe_value(vhost->ssl_ocsp_responder))
            fprintf(fp, "  OCSPResponder           %s\n", vhost->ssl_ocsp_responder);
        if (vhost->ssl_verify_client > 0)
            fprintf(fp, "  clientVerify            %d\n", vhost->ssl_verify_client);
        if (vhost->ssl_verify_client > 0 && vhost->ssl_verify_depth != 1)
            fprintf(fp, "  verifyDepth             %d\n", vhost->ssl_verify_depth);
        if (vhost->ssl_session_tickets >= 0)
            fprintf(fp, "  enableSessionTickets    %d\n", vhost->ssl_session_tickets);
        fprintf(fp, "}\n");
    }

    /* PHP INI overrides */
    if (vhost->php_values || vhost->php_flags || vhost->php_admin_values ||
        vhost->php_admin_flags) {
        fprintf(fp, "\nphpIniOverride {\n");
        const struct {
            const char *prefix;
            const char *src;
        } php_groups[] = {
            {"php_value", vhost->php_values},
            {"php_flag", vhost->php_flags},
            {"php_admin_value", vhost->php_admin_values},
            {"php_admin_flag", vhost->php_admin_flags},
        };
        for (size_t g = 0; g < sizeof(php_groups) / sizeof(php_groups[0]); g++) {
            if (!php_groups[g].src)
                continue;
            char *vals = strdup(php_groups[g].src);
            if (!vals) {
                fclose(fp);
                return -1;
            }
            char *saveptr = NULL;
            char *line = strtok_r(vals, "\n", &saveptr);
            while (line) {
                if (ols_is_safe_value(line))
                    fprintf(fp, "  %s %s\n", php_groups[g].prefix, line);
                line = strtok_r(NULL, "\n", &saveptr);
            }
            free(vals);
        }
        fprintf(fp, "}\n");
    }

    /* Proxy backends */
    if (vhost->proxy_pass) {
        char *proxies = strdup(vhost->proxy_pass);
        if (!proxies) {
            fclose(fp);
            return -1;
        }
        char *saveptr = NULL;
        char *line = strtok_r(proxies, "\n", &saveptr);
        int proxy_idx = 0;
        while (line) {
            if (ols_is_safe_value(line)) {
                char path[AP_MAX_LINE] = {0};
                char backend[AP_MAX_LINE] = {0};
                if (sscanf(line, "%4095s %4095s", path, backend) == 2 && ols_is_safe_token(path) &&
                    ols_is_safe_token(backend)) {
                    fprintf(fp, "\nextprocessor proxy_backend_%d {\n", proxy_idx);
                    fprintf(fp, "  type                    proxy\n");
                    fprintf(fp, "  address                 %s\n", backend);
                    fprintf(fp, "  maxConns                100\n");
                    fprintf(fp, "}\n");
                    fprintf(fp, "\ncontext %s {\n", path);
                    fprintf(fp, "  type                    proxy\n");
                    fprintf(fp, "  handler                 proxy_backend_%d\n", proxy_idx);
                    fprintf(fp, "  addDefaultCharset       off\n");
                    fprintf(fp, "}\n");
                    proxy_idx++;
                }
            }
            line = strtok_r(NULL, "\n", &saveptr);
        }
        free(proxies);
    }

    /* Expires */
    if (vhost->expires_active || vhost->expires_by_type) {
        fprintf(fp, "\nexpires {\n");
        fprintf(fp, "  enableExpires           %d\n", vhost->expires_active ? 1 : 0);
        if (vhost->expires_by_type) {
            char *types = strdup(vhost->expires_by_type);
            if (!types) {
                fclose(fp);
                return -1;
            }
            char *saveptr = NULL;
            char *line = strtok_r(types, "\n", &saveptr);
            while (line) {
                if (ols_is_safe_value(line))
                    fprintf(fp, "  expiresByType           %s\n", line);
                line = strtok_r(NULL, "\n", &saveptr);
            }
            free(types);
        }
        fprintf(fp, "}\n");
    }

    /* Suexec */
    if (vhost->suexec_user || vhost->suexec_group) {
        fprintf(fp, "setUIDMode                2\n");
        fprintf(fp, "chrootMode                0\n");
        if (vhost->suexec_user && ols_is_safe_token(vhost->suexec_user))
            fprintf(fp, "user                      %s\n", vhost->suexec_user);
        if (vhost->suexec_group && ols_is_safe_token(vhost->suexec_group))
            fprintf(fp, "group                     %s\n", vhost->suexec_group);
    }

    /* ModSecurity */
    if (vhost->modsecurity_enabled > 0) {
        fprintf(fp, "\n# ModSecurity: SecRuleEngine %s\n",
                vhost->modsecurity_enabled == 2 ? "DetectionOnly" : "On");
        fprintf(fp, "# Requires mod_security module to be loaded in OLS\n");
    }

    /* LimitRequestBody */
    if (vhost->req_body_limit > 0)
        fprintf(fp, "reqBodyLimit              %ld\n", vhost->req_body_limit);

    /* Extra headers */
    if (vhost->extra_headers) {
        fprintf(fp, "\nmodule litehttpd_htaccess {\n");
        fprintf(fp, "  ls_enabled              1\n");
        fprintf(fp, "}\n");
    }

    /* Error pages */
    if (vhost->error_pages) {
        char *pages = strdup(vhost->error_pages);
        if (!pages) {
            fclose(fp);
            return -1;
        }
        char *saveptr = NULL;
        char *line = strtok_r(pages, "\n", &saveptr);
        while (line) {
            if (ols_is_safe_value(line)) {
                int code = 0;
                char url[AP_MAX_LINE] = {0};
                if (sscanf(line, "%d %4095s", &code, url) == 2 && code >= 400 &&
                    ols_is_safe_token(url)) {
                    fprintf(fp, "\nerrorPage %d {\n", code);
                    fprintf(fp, "  url                     %s\n", url);
                    fprintf(fp, "}\n");
                }
            }
            line = strtok_r(NULL, "\n", &saveptr);
        }
        free(pages);
    }

    /* Default root context (merged with docroot Directory if found) */
    fprintf(fp, "\ncontext / {\n");
    fprintf(fp, "  allowBrowse             1\n");
    if (docroot_ctx && docroot_ctx->allow_browse >= 0)
        fprintf(fp, "  autoIndex               %d\n", docroot_ctx->allow_browse);
    fprintf(fp, "  location                %s\n", doc_root);
    if (docroot_ctx && docroot_ctx->dir_index && ols_is_safe_value(docroot_ctx->dir_index))
        fprintf(fp, "  indexFiles              %s\n", docroot_ctx->dir_index);
    const char *root_ao =
        docroot_ctx ? ctx_effective_allow_override(docroot_ctx, vhost, vhost->allow_override)
                    : vhost->allow_override;
    if (root_ao)
        fprintf(fp, "  allowOverride           %d\n", map_allow_override(root_ao));
    const char *root_aol = docroot_ctx ? ctx_effective_allow_override_list(docroot_ctx, vhost)
                                       : vhost->allow_override_list;
    char root_aol_safe[1024];
    int has_root_aol = (root_aol && format_safe_allow_override_list(root_aol, root_aol_safe,
                                                                    sizeof(root_aol_safe)));
    char root_ao_safe[128];
    int root_ao_restricted =
        (root_ao != NULL || has_root_aol)
            ? format_safe_allow_override(root_ao, root_ao_safe, sizeof(root_ao_safe))
            : 0;
    if (vhost->rewrite_enabled || root_ao_restricted || has_root_aol) {
        fprintf(fp, "  rewrite {\n");
        fprintf(fp, "    enable                1\n");
        if (root_ao_restricted || has_root_aol) {
            fprintf(fp, "    rules                 <<<END_RULES\n");
            if (root_ao_restricted)
                fprintf(fp, "RewriteRule ^ - [E=HTACCESS_ALLOW_OVERRIDE:%s]\n", root_ao_safe);
            if (has_root_aol)
                fprintf(fp, "RewriteRule ^ - [E=HTACCESS_ALLOW_OVERRIDE_LIST:%s]\n", root_aol_safe);
            fprintf(fp, "END_RULES\n");
        }
        fprintf(fp, "  }\n");
    }
    if (docroot_ctx) {
        if (ctx_effective_deny(docroot_ctx, vhost)) {
            fprintf(fp, "  accessControl {\n");
            fprintf(fp, "    deny                  *\n");
            fprintf(fp, "  }\n");
        } else if (docroot_ctx->access_deny || docroot_ctx->access_allow) {
            fprintf(fp, "  accessControl {\n");
            if (docroot_ctx->access_allow && ols_is_safe_value(docroot_ctx->access_allow))
                fprintf(fp, "    allow                 %s\n", docroot_ctx->access_allow);
            if (docroot_ctx->access_deny && ols_is_safe_value(docroot_ctx->access_deny))
                fprintf(fp, "    deny                  %s\n", docroot_ctx->access_deny);
            fprintf(fp, "  }\n");
        }
    }
    fprintf(fp, "}\n");

    /* Additional contexts from <Directory>/<Location> blocks */
    for (int i = 0; i < vhost->context_count; i++) {
        if (ctx_is_docroot(&vhost->contexts[i], doc_root))
            continue;
        ols_write_context(fp, &vhost->contexts[i], doc_root, vhost->allow_override, vhost);
    }

    /* Alias contexts */
    if (vhost->aliases) {
        char *aliases = strdup(vhost->aliases);
        if (!aliases) {
            fclose(fp);
            return -1;
        }
        char *saveptr = NULL;
        char *line = strtok_r(aliases, "\n", &saveptr);
        while (line) {
            if (ols_is_safe_value(line)) {
                char uri[AP_MAX_LINE] = {0};
                char path[AP_MAX_LINE] = {0};
                if (sscanf(line, "%4095s %4095s", uri, path) == 2) {
                    size_t ulen = strlen(uri);
                    if (ulen >= 2 && uri[0] == '"' && uri[ulen - 1] == '"') {
                        uri[ulen - 1] = '\0';
                        memmove(uri, uri + 1, ulen - 1);
                    }
                    size_t plen = strlen(path);
                    if (plen >= 2 && path[0] == '"' && path[plen - 1] == '"') {
                        path[plen - 1] = '\0';
                        memmove(path, path + 1, plen - 1);
                    }
                    if (ols_is_safe_token(uri) && ols_is_safe_value(path)) {
                        fprintf(fp, "\ncontext %s {\n", uri);
                        fprintf(fp, "  type                    NULL\n");
                        fprintf(fp, "  location                %s\n", path);
                        fprintf(fp, "  allowBrowse             1\n");
                        fprintf(fp, "}\n");
                    }
                }
            }
            line = strtok_r(NULL, "\n", &saveptr);
        }
        free(aliases);
    }

    fclose(fp);
    return 0;
}

/* ---- VHost deduplication / 80+443 merging ---- */

typedef struct merged_vhost {
    ap_vhost_t vh;      /* owned deep-copied/merged fields */
    char name[256];     /* OLS virtualhost name (sanitized) */
    char safe_dir[256]; /* filesystem directory name */
    int ports[AP_MAX_LISTEN];
    int port_count;
    int explicit_server_name;
    int written;
} merged_vhost_t;

/* Compare two DocumentRoots ignoring trailing slashes. Returns 1 if either is
 * NULL (so a redirect-only HTTP vhost without DocumentRoot can still merge
 * with its HTTPS sibling) or if both resolve to the same path. */
static int same_doc_root(const char *a, const char *b)
{
    if (!a || !b)
        return 1;
    size_t alen = strlen(a);
    size_t blen = strlen(b);
    while (alen > 1 && a[alen - 1] == '/')
        alen--;
    while (blen > 1 && b[blen - 1] == '/')
        blen--;
    return (alen == blen && strncmp(a, b, alen) == 0);
}

/* Compute OLS `allowSymbolLink` (0=No, 1=Yes, 2=IfOwnerMatch) for a vhost.
 * Respects Options -FollowSymLinks / Options None / SymLinksIfOwnerMatch on
 * either the vhost or its docroot <Directory> (and fails closed if any context
 * explicitly disables symlinks while docroot leaves it unset). */
static int compute_vhost_allow_symlink(const ap_vhost_t *vh)
{
    int sym = -1;
    if (vh->options)
        eval_apache_options(vh->options, NULL, &sym);

    const char *doc_root = vh->doc_root ? vh->doc_root : "/var/www/html";
    for (int i = 0; i < vh->context_count; i++) {
        if (ctx_is_docroot(&vh->contexts[i], doc_root)) {
            if (vh->contexts[i].follow_symlinks >= 0)
                sym = vh->contexts[i].follow_symlinks;
            break;
        }
    }
    /* If neither vhost nor docroot set symlink policy, check if any <Directory>
     * explicitly disabled symlinks (e.g. <Directory /> Options None). */
    if (sym < 0) {
        for (int i = 0; i < vh->context_count; i++) {
            if (vh->contexts[i].follow_symlinks == 0) {
                sym = 0;
                break;
            }
            if (vh->contexts[i].follow_symlinks == 2 && sym < 0)
                sym = 2;
        }
    }
    /* Default to 1 (OLS/Apache typical FollowSymLinks) only when unset everywhere */
    return (sym >= 0) ? sym : 1;
}

static void mv_add_port(merged_vhost_t *mv, int port)
{
    if (port <= 0)
        port = 80;
    for (int i = 0; i < mv->port_count; i++) {
        if (mv->ports[i] == port)
            return;
    }
    if (mv->port_count < AP_MAX_LISTEN)
        mv->ports[mv->port_count++] = port;
}

static void mv_append_str(char **dst, const char *src, char sep)
{
    if (!src || !src[0])
        return;
    if (!*dst) {
        *dst = strdup(src);
        return;
    }
    size_t dlen = strlen(*dst);
    size_t slen = strlen(src);
    if (slen > SIZE_MAX - dlen - 2)
        return;
    char *nb = (char *)realloc(*dst, dlen + 1 + slen + 1);
    if (!nb)
        return;
    nb[dlen] = sep;
    memcpy(nb + dlen + 1, src, slen + 1);
    *dst = nb;
}

static void mv_set_if_null(char **dst, const char *src)
{
    if (!*dst && src)
        *dst = strdup(src);
}

static void mv_merge_from(merged_vhost_t *mv, const ap_vhost_t *src)
{
    ap_vhost_t *dst = &mv->vh;
    mv_set_if_null(&dst->server_name, src->server_name);
    mv_append_str(&dst->server_aliases, src->server_aliases, ' ');
    mv_set_if_null(&dst->server_admin, src->server_admin);
    mv_set_if_null(&dst->doc_root, src->doc_root);
    if (src->listen_port > 0 && dst->listen_port == 0)
        dst->listen_port = src->listen_port;
    if (src->listen_ssl)
        dst->listen_ssl = 1;
    mv_set_if_null(&dst->ssl_cert, src->ssl_cert);
    mv_set_if_null(&dst->ssl_key, src->ssl_key);
    mv_set_if_null(&dst->ssl_chain, src->ssl_chain);
    mv_set_if_null(&dst->php_handler, src->php_handler);
    if (src->rewrite_enabled)
        dst->rewrite_enabled = 1;
    mv_append_str(&dst->rewrite_rules, src->rewrite_rules, '\n');
    mv_append_str(&dst->extra_headers, src->extra_headers, '\n');
    mv_append_str(&dst->error_pages, src->error_pages, '\n');
    mv_append_str(&dst->redirect_rules, src->redirect_rules, '\n');
    mv_set_if_null(&dst->allow_override, src->allow_override);
    mv_set_if_null(&dst->allow_override_list, src->allow_override_list);
    mv_set_if_null(&dst->dir_index, src->dir_index);
    mv_set_if_null(&dst->options, src->options);
    mv_append_str(&dst->aliases, src->aliases, '\n');
    mv_append_str(&dst->php_values, src->php_values, '\n');
    mv_append_str(&dst->php_flags, src->php_flags, '\n');
    mv_append_str(&dst->php_admin_values, src->php_admin_values, '\n');
    mv_append_str(&dst->php_admin_flags, src->php_admin_flags, '\n');
    mv_set_if_null(&dst->ssl_protocol, src->ssl_protocol);
    mv_set_if_null(&dst->ssl_cipher_suite, src->ssl_cipher_suite);
    if (src->ssl_stapling)
        dst->ssl_stapling = 1;
    mv_append_str(&dst->proxy_pass, src->proxy_pass, '\n');
    mv_append_str(&dst->proxy_pass_reverse, src->proxy_pass_reverse, '\n');
    mv_append_str(&dst->expires_by_type, src->expires_by_type, '\n');
    if (src->expires_active)
        dst->expires_active = 1;
    mv_set_if_null(&dst->suexec_user, src->suexec_user);
    mv_set_if_null(&dst->suexec_group, src->suexec_group);
    if (src->modsecurity_enabled > dst->modsecurity_enabled)
        dst->modsecurity_enabled = src->modsecurity_enabled;
    if (src->req_body_limit > dst->req_body_limit)
        dst->req_body_limit = src->req_body_limit;
    mv_append_str(&dst->env_vars, src->env_vars, '\n');
    mv_set_if_null(&dst->ssl_ca_cert_file, src->ssl_ca_cert_file);
    mv_set_if_null(&dst->ssl_ca_cert_path, src->ssl_ca_cert_path);
    mv_set_if_null(&dst->ssl_ca_rev_file, src->ssl_ca_rev_file);
    mv_set_if_null(&dst->ssl_ocsp_responder, src->ssl_ocsp_responder);
    if (src->ssl_verify_client > dst->ssl_verify_client)
        dst->ssl_verify_client = src->ssl_verify_client;
    if (src->ssl_verify_depth != 1)
        dst->ssl_verify_depth = src->ssl_verify_depth;
    if (src->ssl_session_tickets >= 0)
        dst->ssl_session_tickets = src->ssl_session_tickets;

    for (int i = 0; i < src->context_count && dst->context_count < AP_MAX_CONTEXTS; i++) {
        const ap_context_t *sc = &src->contexts[i];
        int dup = 0;
        for (int j = 0; j < dst->context_count; j++) {
            if (dst->contexts[j].type && sc->type && dst->contexts[j].path && sc->path &&
                strcasecmp(dst->contexts[j].type, sc->type) == 0 &&
                strcmp(dst->contexts[j].path, sc->path) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup)
            continue;
        ap_context_t *dc = &dst->contexts[dst->context_count++];
        memset(dc, 0, sizeof(*dc));
        dc->type = sc->type ? strdup(sc->type) : NULL;
        dc->path = sc->path ? strdup(sc->path) : NULL;
        dc->options = sc->options ? strdup(sc->options) : NULL;
        dc->allow_override = sc->allow_override ? strdup(sc->allow_override) : NULL;
        dc->allow_override_list = sc->allow_override_list ? strdup(sc->allow_override_list) : NULL;
        dc->dir_index = sc->dir_index ? strdup(sc->dir_index) : NULL;
        dc->handler = sc->handler ? strdup(sc->handler) : NULL;
        dc->allow_browse = sc->allow_browse;
        dc->follow_symlinks = sc->follow_symlinks;
        dc->access_allow = sc->access_allow ? strdup(sc->access_allow) : NULL;
        dc->access_deny = sc->access_deny ? strdup(sc->access_deny) : NULL;
        dc->order = sc->order;
        dc->require_all = sc->require_all;
    }

    mv_add_port(mv, src->listen_port > 0 ? src->listen_port : 80);
}

static void mv_free(merged_vhost_t *mv)
{
    ap_vhost_t *vh = &mv->vh;
    free(vh->server_name);
    free(vh->server_aliases);
    free(vh->server_admin);
    free(vh->doc_root);
    free(vh->ssl_cert);
    free(vh->ssl_key);
    free(vh->ssl_chain);
    free(vh->php_handler);
    free(vh->rewrite_rules);
    free(vh->extra_headers);
    free(vh->error_pages);
    free(vh->redirect_rules);
    free(vh->allow_override);
    free(vh->allow_override_list);
    free(vh->dir_index);
    free(vh->options);
    free(vh->aliases);
    free(vh->php_values);
    free(vh->php_flags);
    free(vh->php_admin_values);
    free(vh->php_admin_flags);
    free(vh->ssl_protocol);
    free(vh->ssl_cipher_suite);
    free(vh->proxy_pass);
    free(vh->proxy_pass_reverse);
    free(vh->expires_by_type);
    free(vh->suexec_user);
    free(vh->suexec_group);
    free(vh->env_vars);
    free(vh->ssl_ca_cert_file);
    free(vh->ssl_ca_cert_path);
    free(vh->ssl_ca_rev_file);
    free(vh->ssl_ocsp_responder);
    for (int i = 0; i < vh->context_count; i++) {
        free(vh->contexts[i].type);
        free(vh->contexts[i].path);
        free(vh->contexts[i].options);
        free(vh->contexts[i].allow_override);
        free(vh->contexts[i].allow_override_list);
        free(vh->contexts[i].dir_index);
        free(vh->contexts[i].handler);
        free(vh->contexts[i].access_allow);
        free(vh->contexts[i].access_deny);
    }
}

/* Format comma-separated sanitized domain list for listener `map` line. */
static void format_domain_list(const ap_vhost_t *vh, char *out, size_t outlen)
{
    out[0] = '\0';
    size_t pos = 0;
    const char *seen[64];
    int seen_count = 0;

    if (vh->server_name && ols_is_safe_token(vh->server_name)) {
        size_t n = strlen(vh->server_name);
        if (n < outlen) {
            memcpy(out, vh->server_name, n);
            pos = n;
            out[pos] = '\0';
            seen[seen_count++] = vh->server_name;
        }
    }

    if (vh->server_aliases && vh->server_aliases[0]) {
        char *copy = strdup(vh->server_aliases);
        if (copy) {
            char *sp = NULL;
            for (char *tok = strtok_r(copy, " \t\r\n,", &sp); tok;
                 tok = strtok_r(NULL, " \t\r\n,", &sp)) {
                if (!ols_is_safe_token(tok))
                    continue;
                int dup = 0;
                for (int k = 0; k < seen_count; k++) {
                    if (strcasecmp(seen[k], tok) == 0) {
                        dup = 1;
                        break;
                    }
                }
                if (dup)
                    continue;
                size_t tlen = strlen(tok);
                if (pos > 0) {
                    if (pos + 2 + tlen >= outlen)
                        break;
                    out[pos++] = ',';
                    out[pos++] = ' ';
                } else if (tlen >= outlen) {
                    break;
                }
                memcpy(out + pos, tok, tlen);
                pos += tlen;
                out[pos] = '\0';
                if (seen_count < 64)
                    seen[seen_count++] = tok;
            }
            free(copy);
        }
    }

    if (pos == 0 && outlen >= 2) {
        out[0] = '*';
        out[1] = '\0';
    }
}

/* ---- main entry point ---- */

int ols_write_config(const ap_config_t *config, const char *output_dir)
{
    if (!config || !output_dir)
        return -1;
    if (!ols_is_safe_value(output_dir)) {
        fprintf(stderr, "litehttpd-confconv: rejecting unsafe output directory\n");
        return -1;
    }

    if (mkdirs(output_dir) != 0) {
        fprintf(stderr, "litehttpd-confconv: cannot create %s: %s\n", output_dir, strerror(errno));
        return -1;
    }

    /* Step 1: Merge duplicate-ServerName VirtualHosts (e.g. *:80 + *:443)
     * ONLY when both have explicit ServerName AND compatible DocumentRoot. */
    int max_mv = config->vhost_count > 0 ? config->vhost_count : 1;
    merged_vhost_t *mvs = (merged_vhost_t *)calloc((size_t)max_mv, sizeof(merged_vhost_t));
    if (!mvs)
        return -1;
    int mv_count = 0;

    for (int v = 0; v < config->vhost_count; v++) {
        const ap_vhost_t *src = &config->vhosts[v];
        int has_explicit_name = (src->server_name && ols_is_safe_token(src->server_name));
        int match_idx = -1;
        int name_conflict = 0;
        if (has_explicit_name) {
            for (int m = 0; m < mv_count; m++) {
                if (mvs[m].explicit_server_name && mvs[m].vh.server_name &&
                    strcasecmp(mvs[m].vh.server_name, src->server_name) == 0) {
                    if (same_doc_root(mvs[m].vh.doc_root, src->doc_root)) {
                        match_idx = m;
                        break;
                    }
                    name_conflict = 1;
                }
            }
        }
        if (match_idx >= 0) {
            mv_merge_from(&mvs[match_idx], src);
        } else {
            merged_vhost_t *mv = &mvs[mv_count];
            mv->vh.ssl_session_tickets = -1;
            mv->vh.ssl_verify_depth = 1;
            mv->explicit_server_name = has_explicit_name;
            if (has_explicit_name) {
                if (name_conflict) {
                    int port = src->listen_port > 0 ? src->listen_port : 80;
                    fprintf(stderr,
                            "litehttpd-confconv: warning: ServerName '%s' has conflicting "
                            "DocumentRoot on port %d; keeping separate vhosts\n",
                            src->server_name, port);
                    snprintf(mv->name, sizeof(mv->name), "%s_%d", src->server_name, port);
                    for (int m = 0; m < mv_count; m++) {
                        if (strcasecmp(mvs[m].name, mv->name) == 0) {
                            snprintf(mv->name, sizeof(mv->name), "%s_%d_%d", src->server_name, port,
                                     mv_count);
                            break;
                        }
                    }
                } else {
                    strncpy(mv->name, src->server_name, sizeof(mv->name) - 1);
                    mv->name[sizeof(mv->name) - 1] = '\0';
                }
            } else {
                snprintf(mv->name, sizeof(mv->name), "vhost%d", mv_count);
            }
            if (sanitize_server_name(mv->name, mv->safe_dir, sizeof(mv->safe_dir)) != 0)
                snprintf(mv->safe_dir, sizeof(mv->safe_dir), "vhost%d", mv_count);
            mv_merge_from(mv, src);
            mv_count++;
        }
    }

    /* Step 2: Collect unique listener ports & determine SSL status
     * (marks a port secure=1 if Listen had https, port==443, OR any vhost
     * bound to that port enabled SSLEngine on — covers Listen 8443!). */
    typedef struct {
        int port;
        int ssl;
        const char *cert;
        const char *key;
        const char *chain;
    } listener_info_t;

    int l_cap = AP_MAX_LISTEN + config->vhost_count + 1;
    listener_info_t *listeners = (listener_info_t *)calloc((size_t)l_cap, sizeof(listener_info_t));
    if (!listeners) {
        for (int m = 0; m < mv_count; m++)
            mv_free(&mvs[m]);
        free(mvs);
        return -1;
    }
    int l_count = 0;

    for (int i = 0; i < config->listen_count; i++) {
        int port = config->listen_ports[i];
        int found = -1;
        for (int j = 0; j < l_count; j++) {
            if (listeners[j].port == port) {
                found = j;
                break;
            }
        }
        if (found >= 0) {
            if (config->listen_ssl[i])
                listeners[found].ssl = 1;
        } else if (l_count < l_cap) {
            listeners[l_count].port = port;
            listeners[l_count].ssl = config->listen_ssl[i];
            l_count++;
        }
    }

    for (int v = 0; v < config->vhost_count; v++) {
        int port = config->vhosts[v].listen_port;
        if (port <= 0)
            port = 80;
        int ssl = config->vhosts[v].listen_ssl;
        int found = -1;
        for (int j = 0; j < l_count; j++) {
            if (listeners[j].port == port) {
                found = j;
                break;
            }
        }
        if (found >= 0) {
            if (ssl)
                listeners[found].ssl = 1;
            if (ssl && !listeners[found].cert && config->vhosts[v].ssl_cert) {
                listeners[found].cert = config->vhosts[v].ssl_cert;
                listeners[found].key = config->vhosts[v].ssl_key;
                listeners[found].chain = config->vhosts[v].ssl_chain;
            }
        } else if (l_count < l_cap) {
            listeners[l_count].port = port;
            listeners[l_count].ssl = ssl;
            if (ssl && config->vhosts[v].ssl_cert) {
                listeners[l_count].cert = config->vhosts[v].ssl_cert;
                listeners[l_count].key = config->vhosts[v].ssl_key;
                listeners[l_count].chain = config->vhosts[v].ssl_chain;
            }
            l_count++;
        }
    }

    /* Attach default SSL cert to SSL listeners that came solely from Listen */
    for (int i = 0; i < l_count; i++) {
        if (listeners[i].ssl && !listeners[i].cert) {
            for (int v = 0; v < config->vhost_count; v++) {
                if (config->vhosts[v].listen_ssl && config->vhosts[v].ssl_cert) {
                    listeners[i].cert = config->vhosts[v].ssl_cert;
                    listeners[i].key = config->vhosts[v].ssl_key;
                    listeners[i].chain = config->vhosts[v].ssl_chain;
                    break;
                }
            }
        }
    }

    /* Step 3: Write vhosts.conf and per-vhost vhconf.conf FIRST so listeners.conf
     * only emits `map` directives for vhosts that succeeded. */
    char vhosts_path[4096];
    int vplen = snprintf(vhosts_path, sizeof(vhosts_path), "%s/vhosts.conf", output_dir);
    if (vplen <= 0 || vplen >= (int)sizeof(vhosts_path)) {
        free(listeners);
        for (int m = 0; m < mv_count; m++)
            mv_free(&mvs[m]);
        free(mvs);
        return -1;
    }
    FILE *vf = ols_fopen_write(vhosts_path);
    if (!vf) {
        fprintf(stderr, "litehttpd-confconv: cannot create %s: %s\n", vhosts_path, strerror(errno));
        free(listeners);
        for (int m = 0; m < mv_count; m++)
            mv_free(&mvs[m]);
        free(mvs);
        return -1;
    }

    int vhosts_written = 0;
    for (int m = 0; m < mv_count; m++) {
        merged_vhost_t *mv = &mvs[m];
        char vhost_dir[4096];
        int dlen = snprintf(vhost_dir, sizeof(vhost_dir), "%s/vhosts/%s", output_dir, mv->safe_dir);
        if (dlen <= 0 || dlen >= (int)sizeof(vhost_dir))
            continue;
        if (mkdirs(vhost_dir) != 0)
            continue;

        char vhconf_path[4096];
        int clen = snprintf(vhconf_path, sizeof(vhconf_path), "%s/vhconf.conf", vhost_dir);
        if (clen <= 0 || clen >= (int)sizeof(vhconf_path))
            continue;
        if (ols_write_vhost(&mv->vh, vhconf_path) != 0) {
            unlink(vhconf_path);
            continue;
        }
        mv->written = 1;
        vhosts_written++;

        const char *doc_root = mv->vh.doc_root ? mv->vh.doc_root : "/var/www/html";
        if (!ols_is_safe_value(doc_root))
            doc_root = "/var/www/html";

        int allow_sym = compute_vhost_allow_symlink(&mv->vh);

        fprintf(vf, "virtualhost %s {\n", mv->name);
        fprintf(vf, "  vhRoot                  %s\n", doc_root);
        fprintf(vf, "  configFile              %s/vhosts/%s/vhconf.conf\n", output_dir,
                mv->safe_dir);
        fprintf(vf, "  allowSymbolLink         %d\n", allow_sym);
        fprintf(vf, "  enableScript            1\n");
        fprintf(vf, "  restrained              %d\n", allow_sym == 0 ? 1 : 0);
        if (mv->vh.server_admin && ols_is_safe_value(mv->vh.server_admin))
            fprintf(vf, "  adminEmails             %s\n", mv->vh.server_admin);
        fprintf(vf, "}\n\n");
    }
    fclose(vf);

    /* Step 4: Write listeners.conf with active `map` directives only for written vhosts */
    char listeners_path[4096];
    int lplen = snprintf(listeners_path, sizeof(listeners_path), "%s/listeners.conf", output_dir);
    if (lplen <= 0 || lplen >= (int)sizeof(listeners_path)) {
        free(listeners);
        for (int m = 0; m < mv_count; m++)
            mv_free(&mvs[m]);
        free(mvs);
        return -1;
    }
    FILE *lf = ols_fopen_write(listeners_path);
    if (!lf) {
        fprintf(stderr, "litehttpd-confconv: cannot create %s: %s\n", listeners_path,
                strerror(errno));
        free(listeners);
        for (int m = 0; m < mv_count; m++)
            mv_free(&mvs[m]);
        free(mvs);
        return -1;
    }

    for (int i = 0; i < l_count; i++) {
        int port = listeners[i].port;
        int ssl = listeners[i].ssl;
        int mapped = port;
        for (int j = 0; j < config->port_map_count; j++) {
            if (config->port_from[j] == port) {
                mapped = config->port_to[j];
                break;
            }
        }
        fprintf(lf, "listener %s%d {\n", ssl ? "SSL" : "Default", port);
        fprintf(lf, "  address                 *:%d\n", mapped);
        fprintf(lf, "  secure                  %d\n", ssl ? 1 : 0);
        if (ssl && listeners[i].cert && ols_is_safe_value(listeners[i].cert)) {
            if (listeners[i].key && ols_is_safe_value(listeners[i].key))
                fprintf(lf, "  keyFile                 %s\n", listeners[i].key);
            fprintf(lf, "  certFile                %s\n", listeners[i].cert);
            if (listeners[i].chain && ols_is_safe_value(listeners[i].chain))
                fprintf(lf, "  certChain               1\n");
        }

        /* Emit active `map <vhost> <domains>` entries only for written vhosts */
        for (int m = 0; m < mv_count; m++) {
            if (!mvs[m].written)
                continue;
            int bound = 0;
            for (int p = 0; p < mvs[m].port_count; p++) {
                if (mvs[m].ports[p] == port) {
                    bound = 1;
                    break;
                }
            }
            if (!bound)
                continue;
            char domains[4096];
            format_domain_list(&mvs[m].vh, domains, sizeof(domains));
            if (ols_is_safe_token(mvs[m].name) && ols_is_safe_value(domains)) {
                fprintf(lf, "  map                     %s %s\n", mvs[m].name, domains);
            }
        }
        fprintf(lf, "}\n\n");
    }
    fclose(lf);
    free(listeners);

    for (int m = 0; m < mv_count; m++)
        mv_free(&mvs[m]);
    free(mvs);

    fprintf(stdout, "litehttpd-confconv: wrote %d vhost(s), %d listener(s) to %s\n", vhosts_written,
            l_count, output_dir);
    return 0;
}
