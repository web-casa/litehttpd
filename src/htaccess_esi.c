/**
 * htaccess_esi.c — Thin C11 adapter for the pure-std Rust ESI engine
 * (rust/litehttpd-core/src/esi.rs) plus hardened POSIX file I/O for static
 * <esi:include>.
 *
 * Ownership contract (AGENTS.md §2 & v2.7.0 plan Wave 2A):
 *   - C (`esi_ctx_t`) retains sole ownership of all heap buffers (`buf`,
 *     `docroot`, `dyn_hold`, `dyn_uri[]`, `pend_len`, `hold[8192]`).
 *   - Rust (`litehttpd-core`) holds zero pointers across FFI and operates over
 *     slices + scalar `lht_esi_state_t` + thin emit/include callbacks wrapped
 *     in `catch_unwind`.
 *   - Static file I/O (`esi_include_read`) uses a single heap-allocated path
 *     scratch buffer to keep worker hook stack frames well below 8 KB.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "htaccess_esi.h"
#include "htaccess_metrics.h"
#include "litehttpd_rs.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Compile-time C/Rust ABI verification (AGENTS.md §2) */
_Static_assert(ESI_MAX_BUFFER == LHT_ESI_MAX_BUFFER, "ESI_MAX_BUFFER mismatch");
_Static_assert(ESI_HOLD_MAX == LHT_ESI_HOLD_MAX, "ESI_HOLD_MAX mismatch");
_Static_assert(ESI_PH_NONCE_LEN == LHT_ESI_PH_NONCE_LEN, "ESI_PH_NONCE_LEN mismatch");
_Static_assert(ESI_PH_LEN == LHT_ESI_PH_LEN, "ESI_PH_LEN mismatch");
_Static_assert(ESI_DYN_MAX == LHT_ESI_DYN_MAX, "ESI_DYN_MAX mismatch");
_Static_assert(ESI_STATE_PASSTHROUGH == LHT_ESI_STATE_PASSTHROUGH, "ESI_STATE_PASSTHROUGH");
_Static_assert(ESI_STATE_TAG_OPEN == LHT_ESI_STATE_TAG_OPEN, "ESI_STATE_TAG_OPEN");
_Static_assert(ESI_STATE_STRIP == LHT_ESI_STATE_STRIP, "ESI_STATE_STRIP");
_Static_assert(ESI_STATE_VARS == LHT_ESI_STATE_VARS, "ESI_STATE_VARS");
_Static_assert(sizeof(lht_esi_state_t) == 24, "lht_esi_state_t size mismatch");
_Static_assert(offsetof(lht_esi_state_t, state) == 0, "lht_esi_state_t state offset");
_Static_assert(offsetof(lht_esi_state_t, strip_depth) == 4, "lht_esi_state_t strip_depth offset");
_Static_assert(offsetof(lht_esi_state_t, strip_is_comment) == 8,
               "lht_esi_state_t strip_is_comment offset");
_Static_assert(offsetof(lht_esi_state_t, subrequest) == 9, "lht_esi_state_t subrequest offset");
_Static_assert(offsetof(lht_esi_state_t, dyn_enabled) == 10, "lht_esi_state_t dyn_enabled offset");
_Static_assert(offsetof(lht_esi_state_t, dyn_count) == 12, "lht_esi_state_t dyn_count offset");
_Static_assert(offsetof(lht_esi_state_t, dyn_nonce) == 16, "lht_esi_state_t dyn_nonce offset");

/* Fill 8-byte nonce strictly from OS CSPRNG. Returns 0 on success, -1 if OS
 * entropy is unreachable (caller disables dynamic includes rather than using a
 * predictable fallback nonce). */
static int esi_fill_nonce(uint8_t out[ESI_PH_NONCE_LEN])
{
    size_t got = 0;
#ifdef SYS_getrandom
    while (got < ESI_PH_NONCE_LEN) {
        ssize_t n = syscall(SYS_getrandom, out + got, ESI_PH_NONCE_LEN - got, 0);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        break;
    }
    if (got == ESI_PH_NONCE_LEN)
        return 0;
#endif
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        while (got < ESI_PH_NONCE_LEN) {
            ssize_t n = read(fd, out + got, ESI_PH_NONCE_LEN - got);
            if (n > 0) {
                got += (size_t)n;
                continue;
            }
            if (n < 0 && errno == EINTR)
                continue;
            break;
        }
        close(fd);
        if (got == ESI_PH_NONCE_LEN)
            return 0;
    }
    memset(out, 0, ESI_PH_NONCE_LEN);
    return -1;
}

void esi_ctx_init(esi_ctx_t *ctx, const char *docroot, size_t docroot_len)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->state = ESI_STATE_PASSTHROUGH;
    ctx->buf_cap = 16384;
    ctx->buf = (char *)malloc(ctx->buf_cap);
    if (!ctx->buf)
        ctx->buf_cap = 0;
    if (esi_fill_nonce(ctx->dyn_nonce) != 0)
        ctx->dyn_disabled = 1;

    /* Copy docroot so ctx owns its lifetime (never aliases lsiapi_shim's
     * shared TLS doc_root_buf across interleaved requests). */
    if (docroot && docroot_len > 0) {
        ctx->docroot = (char *)malloc(docroot_len + 1);
        if (ctx->docroot) {
            memcpy(ctx->docroot, docroot, docroot_len);
            ctx->docroot[docroot_len] = '\0';
            ctx->docroot_len = docroot_len;
        }
    }
}

void esi_ctx_free(esi_ctx_t *ctx)
{
    if (!ctx)
        return;
    free(ctx->buf);
    ctx->buf = NULL;
    ctx->buf_len = 0;
    ctx->buf_cap = 0;
    ctx->pend_len = 0;

    free(ctx->docroot);
    ctx->docroot = NULL;
    ctx->docroot_len = 0;

    free(ctx->dyn_hold);
    ctx->dyn_hold = NULL;
    ctx->dyn_hold_len = 0;
    ctx->dyn_hold_cap = 0;
    ctx->dyn_holding = 0;

    for (int i = 0; i < ESI_DYN_MAX; i++) {
        free(ctx->dyn_uri[i]);
        ctx->dyn_uri[i] = NULL;
    }
    ctx->dyn_count = 0;
    ctx->hold_len = 0;
}

static int buf_append(esi_ctx_t *ctx, const char *data, size_t len)
{
    if (len == 0)
        return 0;
    if (!ctx->buf || len > ESI_MAX_BUFFER || ctx->buf_len > ESI_MAX_BUFFER - len)
        return -1;
    size_t needed = ctx->buf_len + len;
    if (needed > ctx->buf_cap) {
        size_t new_cap = ctx->buf_cap ? ctx->buf_cap : 16384;
        while (new_cap < needed) {
            if (new_cap >= ESI_MAX_BUFFER) {
                new_cap = ESI_MAX_BUFFER;
                break;
            }
            new_cap *= 2;
        }
        if (new_cap > ESI_MAX_BUFFER)
            new_cap = ESI_MAX_BUFFER;
        if (new_cap < needed)
            return -1;
        char *nb = (char *)realloc(ctx->buf, new_cap);
        if (!nb)
            return -1;
        ctx->buf = nb;
        ctx->buf_cap = new_cap;
    }
    memcpy(ctx->buf + ctx->buf_len, data, len);
    ctx->buf_len += len;
    return 0;
}

int esi_content_has_tags(const char *content, size_t len)
{
    if (!content || len == 0)
        return 0;
    return lht_esi_content_has_tags((const uint8_t *)content, len);
}

int esi_dyn_match_placeholder(const esi_ctx_t *ctx, const char *at)
{
    if (!ctx || !at)
        return -1;
    return lht_esi_match_placeholder(ctx->dyn_nonce, (const uint8_t *)at, ESI_PH_LEN);
}

static int esi_src_is_handler(const char *path)
{
    static const char *exts[] = {
        ".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml", ".phar",
        ".cgi", ".pl",   ".py",   ".rb",   ".jsp",  ".asp",  ".aspx",  NULL,
    };
    size_t n = strlen(path);
    for (int i = 0; exts[i]; i++) {
        size_t el = strlen(exts[i]);
        if (n >= el && strcasecmp(path + n - el, exts[i]) == 0)
            return 1;
    }
    return 0;
}

static int esi_emit_cb(void *user, const uint8_t *data, size_t len)
{
    esi_ctx_t *ctx = (esi_ctx_t *)user;
    return (buf_append(ctx, (const char *)data, len) == 0) ? LHT_RS_OK : LHT_RS_ERR_BUF;
}

static int esi_include_cb(void *user, const uint8_t *src_bytes, size_t src_len)
{
    esi_ctx_t *ctx = (esi_ctx_t *)user;
    if (!ctx || !src_bytes || src_len == 0 || src_len >= 4096)
        return LHT_RS_OK;

    char *src = (char *)malloc(src_len + 1);
    if (!src)
        return LHT_RS_ERR_BUF;
    memcpy(src, src_bytes, src_len);
    src[src_len] = '\0';

    size_t inc_len = 0;
    char *file_part = src;
    char *q = strchr(src, '?');
    if (q)
        *q = '\0';

    char *inc_content = NULL;
    if (!esi_src_is_handler(file_part))
        inc_content = esi_include_read(file_part, ctx->docroot, ctx->docroot_len, &inc_len);
    if (q)
        *q = '?';

    int rc = LHT_RS_OK;
    if (inc_content && inc_len > 0) {
        if (buf_append(ctx, inc_content, inc_len) != 0)
            rc = LHT_RS_ERR_BUF;
        else
            LHT_METRICS_INC(esi_includes_static_total);
        free(inc_content);
    } else if (!ctx->subrequest && !ctx->dyn_disabled && ctx->dyn_count < ESI_DYN_MAX &&
               esi_dyn_uri_valid(src)) {
        char *dup = strdup(src);
        if (!dup) {
            rc = LHT_RS_ERR_BUF;
        } else {
            uint8_t ph[ESI_PH_LEN];
            if (lht_esi_format_placeholder(ctx->dyn_nonce, ctx->dyn_count, ph) == LHT_RS_OK &&
                buf_append(ctx, (const char *)ph, ESI_PH_LEN) == 0) {
                ctx->dyn_uri[ctx->dyn_count] = dup;
                ctx->dyn_count++;
                ctx->dyn_holding = 1;
            } else {
                free(dup);
                rc = LHT_RS_ERR_BUF;
            }
        }
    } else {
        LHT_METRICS_INC(esi_includes_failed_total);
    }

    free(src);
    return rc;
}

size_t esi_process(esi_ctx_t *ctx, const char *input, size_t input_len, char **out_buf,
                   size_t *out_len)
{
    if (!ctx || !input || !out_buf || !out_len)
        return 0;

    /* Check backpressure BEFORE mutating ctx->hold or ctx->buf. */
    if (ctx->pend_len > 0) {
        *out_buf = ctx->buf;
        *out_len = ctx->pend_len;
        return 0; /* caller: drain first, then re-invoke */
    }

    /* Fail-open passthrough if buffer allocation failed at init. */
    if (!ctx->buf) {
        ctx->bypassed = 1;
        *out_buf = (char *)input;
        *out_len = input_len;
        return input_len;
    }

    *out_len = 0;
    *out_buf = NULL;
    ctx->buf_len = 0;

    lht_esi_state_t st;
    st.state = (uint32_t)ctx->state;
    st.strip_depth = ctx->strip_depth;
    st.strip_is_comment = (uint8_t)(ctx->strip_is_comment ? 1 : 0);
    st.subrequest = (uint8_t)(ctx->subrequest ? 1 : 0);
    st.dyn_enabled = (uint8_t)(ctx->dyn_disabled ? 0 : 1);
    st._pad = 0;
    st.dyn_count = ctx->dyn_count;
    memcpy(st.dyn_nonce, ctx->dyn_nonce, ESI_PH_NONCE_LEN);

    size_t consumed = 0;
    int rc = lht_esi_process_chunk(&st, (uint8_t *)ctx->hold, sizeof(ctx->hold), &ctx->hold_len,
                                   (const uint8_t *)input, input_len, ESI_MAX_BUFFER, esi_emit_cb,
                                   esi_include_cb, ctx, &consumed);

    if (rc != LHT_RS_OK) {
        /* Explicit fail-open on OOM/overflow/panic: reset all ESI state cleanly
         * (never retain half-mutated state after LHT_RS_ERR_PANIC) and pass
         * through without spinning on consumed == 0. */
        ctx->state = ESI_STATE_PASSTHROUGH;
        ctx->strip_depth = 0;
        ctx->strip_is_comment = 0;
        ctx->hold_len = 0;
        ctx->dyn_disabled = 1;
        ctx->bypassed = 1;
        ctx->buf_len = 0;
        *out_buf = (char *)input;
        *out_len = input_len;
        return input_len;
    }

    ctx->state = (esi_state_t)st.state;
    ctx->strip_depth = st.strip_depth;
    ctx->strip_is_comment = (int)st.strip_is_comment;

    *out_buf = ctx->buf;
    *out_len = ctx->buf_len;
    ctx->buf_len = 0;
    if (consumed > input_len)
        consumed = input_len;
    return consumed;
}

void esi_finish(esi_ctx_t *ctx, char **out_buf, size_t *out_len)
{
    if (!ctx || !out_buf || !out_len)
        return;
    /* Preserve undrained backpressure bytes ahead of any flushed hold tail. */
    if (ctx->pend_len > 0) {
        *out_buf = ctx->buf;
        *out_len = ctx->pend_len;
        return;
    }
    /* Emit held partial markup literally on stream end, EXCEPT inside
     * ESI_STATE_STRIP where unclosed remove/comment tails must stay stripped. */
    if (ctx->hold_len > 0) {
        if (ctx->state != ESI_STATE_STRIP && ctx->buf)
            (void)buf_append(ctx, ctx->hold, ctx->hold_len);
        ctx->hold_len = 0;
    }
    ctx->state = ESI_STATE_PASSTHROUGH;
    ctx->strip_depth = 0;
    ctx->strip_is_comment = 0;
    *out_buf = ctx->buf;
    *out_len = ctx->buf_len;
    ctx->buf_len = 0;
}

void esi_substitute_vars(const char *input, size_t input_len, const esi_vars_t *vars, char *out_buf,
                         size_t out_buf_size, size_t *out_len)
{
    if (!input || !out_buf || out_buf_size == 0 || !out_len) {
        if (out_len)
            *out_len = 0;
        return;
    }

    lht_esi_vars_t rs_vars;
    memset(&rs_vars, 0, sizeof(rs_vars));
    if (vars) {
        if (vars->user_agent) {
            rs_vars.user_agent = (const uint8_t *)vars->user_agent;
            rs_vars.user_agent_len = strlen(vars->user_agent);
        }
        if (vars->cookie) {
            rs_vars.cookie = (const uint8_t *)vars->cookie;
            rs_vars.cookie_len = strlen(vars->cookie);
        }
        if (vars->referer) {
            rs_vars.referer = (const uint8_t *)vars->referer;
            rs_vars.referer_len = strlen(vars->referer);
        }
        if (vars->host) {
            rs_vars.host = (const uint8_t *)vars->host;
            rs_vars.host_len = strlen(vars->host);
        }
        if (vars->query_string) {
            rs_vars.query_string = (const uint8_t *)vars->query_string;
            rs_vars.query_string_len = strlen(vars->query_string);
        }
        if (vars->request_method) {
            rs_vars.request_method = (const uint8_t *)vars->request_method;
            rs_vars.request_method_len = strlen(vars->request_method);
        }
        if (vars->remote_addr) {
            rs_vars.remote_addr = (const uint8_t *)vars->remote_addr;
            rs_vars.remote_addr_len = strlen(vars->remote_addr);
        }
    }

    size_t written = 0;
    if (lht_esi_substitute_vars((const uint8_t *)input, input_len, vars ? &rs_vars : NULL,
                                (uint8_t *)out_buf, out_buf_size, &written) != LHT_RS_OK) {
        out_buf[0] = '\0';
        *out_len = 0;
        return;
    }
    *out_len = written;
}

int esi_should_process(const char *content_type, int content_type_len, const char *content_encoding,
                       int content_encoding_len)
{
    if (!content_type || content_type_len <= 0)
        return 0;
    size_t ce_len =
        (content_encoding && content_encoding_len > 0) ? (size_t)content_encoding_len : 0;
    return lht_esi_should_process((const uint8_t *)content_type, (size_t)content_type_len,
                                  ce_len > 0 ? (const uint8_t *)content_encoding : NULL, ce_len);
}

int esi_dyn_uri_valid(const char *uri)
{
    if (!uri)
        return 0;
    return lht_esi_dyn_uri_valid((const uint8_t *)uri, strlen(uri));
}

void esi_dyn_splice(esi_ctx_t *ctx, int idx, const char *body, size_t body_len)
{
    if (!ctx || !ctx->dyn_hold || idx < 0 || idx >= ctx->dyn_count)
        return;
    if (!body)
        body_len = 0;

    size_t matches = 0;
    size_t alloc_cap = 0;
    if (lht_esi_dyn_splice_calc(ctx->dyn_nonce, idx, (const uint8_t *)ctx->dyn_hold,
                                ctx->dyn_hold_len, body_len, &matches, &alloc_cap) != LHT_RS_OK ||
        matches == 0) {
        return;
    }

    char *out = (char *)malloc(alloc_cap + 1);
    if (!out)
        return;

    size_t written = 0;
    if (lht_esi_dyn_splice(ctx->dyn_nonce, idx, (const uint8_t *)ctx->dyn_hold, ctx->dyn_hold_len,
                           (const uint8_t *)body, body_len, (uint8_t *)out, alloc_cap,
                           &written) != LHT_RS_OK) {
        free(out);
        return;
    }
    out[written] = '\0';

    free(ctx->dyn_hold);
    ctx->dyn_hold = out;
    ctx->dyn_hold_len = written;
    ctx->dyn_hold_cap = alloc_cap + 1;
}

void esi_dyn_strip_remaining(esi_ctx_t *ctx)
{
    if (!ctx || !ctx->dyn_hold)
        return;
    size_t out_len = 0;
    if (lht_esi_dyn_strip_remaining(ctx->dyn_nonce, (uint8_t *)ctx->dyn_hold, ctx->dyn_hold_len,
                                    &out_len) == LHT_RS_OK) {
        ctx->dyn_hold_len = out_len;
    }
}

/* ------------------------------------------------------------------ */
/*  ESI <esi:include> — hardened static file include (POSIX I/O)       */
/* ------------------------------------------------------------------ */

static int esi_src_has_hidden_segment(const char *src)
{
    const char *p = src;
    while (*p) {
        while (*p == '/')
            p++;
        if (!*p)
            break;
        if (*p == '.')
            return 1;
        while (*p && *p != '/')
            p++;
    }
    return 0;
}

static int esi_path_within_root(const char *path, const char *root)
{
    size_t rl = strlen(root);
    if (rl == 0)
        return 0;
    if (rl == 1 && root[0] == '/')
        return path[0] == '/';
    return strncmp(path, root, rl) == 0 && (path[rl] == '/' || path[rl] == '\0');
}

/* Single heap-allocated scratch struct keeps worker hook stack frames < 8 KB
 * (AGENTS.md §4.3 — avoids 5 * PATH_MAX = ~20 KB on stack). */
typedef struct {
    char path[PATH_MAX];
    char resolved_docroot[PATH_MAX];
    char docroot_copy[PATH_MAX];
    char resolved_path[PATH_MAX];
    char fdpath[PATH_MAX];
} esi_path_scratch_t;

char *esi_include_read(const char *src, const char *docroot, size_t docroot_len, size_t *out_len)
{
    if (!src || !docroot || docroot_len == 0 || !out_len || src[0] != '/')
        return NULL;

    if (strstr(src, "..") != NULL || esi_src_has_hidden_segment(src))
        return NULL;

    if (docroot_len >= PATH_MAX)
        return NULL;

    esi_path_scratch_t *sc = (esi_path_scratch_t *)malloc(sizeof(*sc));
    if (!sc)
        return NULL;

    char *result = NULL;
    int fd = -1;

    int n = snprintf(sc->path, sizeof(sc->path), "%.*s%s", (int)docroot_len, docroot, src);
    if (n <= 0 || (size_t)n >= sizeof(sc->path))
        goto done;

    memcpy(sc->docroot_copy, docroot, docroot_len);
    sc->docroot_copy[docroot_len] = '\0';

    if (!realpath(sc->docroot_copy, sc->resolved_docroot))
        goto done;

    if (!realpath(sc->path, sc->resolved_path))
        goto done;
    if (!esi_path_within_root(sc->resolved_path, sc->resolved_docroot))
        goto done;

    /* Reject hidden segments even after symlink/path canonicalization */
    size_t dr_rlen = strlen(sc->resolved_docroot);
    const char *rel = (dr_rlen == 1 && sc->resolved_docroot[0] == '/')
                          ? sc->resolved_path
                          : sc->resolved_path + dr_rlen;
    if (esi_src_has_hidden_segment(rel))
        goto done;

    fd = open(sc->resolved_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        goto done;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        st.st_size > ESI_INCLUDE_MAX_SIZE)
        goto done;

#ifdef __linux__
    /* TOCTOU re-verification via /proc/self/fd */
    char fdlink[64];
    snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", fd);
    ssize_t rl = readlink(fdlink, sc->fdpath, sizeof(sc->fdpath) - 1);
    if (rl > 0) {
        sc->fdpath[rl] = '\0';
        if (!esi_path_within_root(sc->fdpath, sc->resolved_docroot))
            goto done;
    }
#endif

    size_t size = (size_t)st.st_size;
    char *content = (char *)malloc(size + 1);
    if (!content)
        goto done;

    size_t total = 0;
    while (total < size) {
        ssize_t r = read(fd, content + total, size - total);
        if (r > 0) {
            total += (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR)
            continue;
        break;
    }

    if (total == 0) {
        free(content);
        goto done;
    }

    content[total] = '\0';
    *out_len = total;
    result = content;

done:
    if (fd >= 0)
        close(fd);
    free(sc);
    return result;
}
