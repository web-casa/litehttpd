/**
 * htaccess_esi.c — ESI tag state machine (remove/comment/vars/include).
 * Spec: docs/specs/esi-v1.md
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "htaccess_esi.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define ESI_TAG_PREFIX "<esi:"
#define ESI_TAG_PREFIX_LEN 5
#define ESI_REMOVE_CLOSE "</esi:remove>"
#define ESI_COMMENT_CLOSE "</esi:comment>"
#define ESI_VARS_CLOSE "</esi:vars>"

static void esi_fill_nonce(uint8_t out[ESI_PH_NONCE_LEN])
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
        return;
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
            return;
    }
    /* Non-cryptographic fallback only if OS entropy is unreachable */
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t x = ((uint64_t)ts.tv_nsec << 32) ^ (uint64_t)ts.tv_sec ^ (uint64_t)(uintptr_t)out ^
                 (uint64_t)getpid();
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    memcpy(out, &x, ESI_PH_NONCE_LEN);
}

void esi_ctx_init(esi_ctx_t *ctx, const char *docroot, size_t docroot_len)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->state = ESI_STATE_PASSTHROUGH;
    ctx->buf_cap = 16384;
    ctx->buf = (char *)malloc(ctx->buf_cap);
    esi_fill_nonce(ctx->dyn_nonce);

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
    if (!content || len < ESI_TAG_PREFIX_LEN)
        return 0;
    for (size_t i = 0; i + ESI_TAG_PREFIX_LEN <= len; i++) {
        if (content[i] == '<' && memcmp(content + i, ESI_TAG_PREFIX, ESI_TAG_PREFIX_LEN) == 0)
            return 1;
    }
    return 0;
}

static const char *find_str(const char *hay, size_t hay_len, const char *needle)
{
    size_t nlen = strlen(needle);
    if (hay_len < nlen)
        return NULL;
    for (size_t i = 0; i + nlen <= hay_len; i++) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, nlen) == 0)
            return hay + i;
    }
    return NULL;
}

static char *esi_extract_src(const char *tag_start, size_t tag_len);
static int esi_src_is_handler(const char *path);

/* Emit a 16-byte per-context nonce-protected placeholder:
 *   0x01 'L' 'H' 'E' <8B nonce> <3B LE idx> 0x02 */
static void emit_placeholder(esi_ctx_t *ctx, int idx)
{
    unsigned char ph[ESI_PH_LEN];
    ph[0] = 0x01;
    ph[1] = 'L';
    ph[2] = 'H';
    ph[3] = 'E';
    memcpy(ph + 4, ctx->dyn_nonce, ESI_PH_NONCE_LEN);
    ph[12] = (unsigned char)(idx & 0xff);
    ph[13] = (unsigned char)((idx >> 8) & 0xff);
    ph[14] = (unsigned char)((idx >> 16) & 0xff);
    ph[15] = 0x02;
    (void)buf_append(ctx, (const char *)ph, ESI_PH_LEN);
}

int esi_dyn_match_placeholder(const esi_ctx_t *ctx, const char *at)
{
    if (!ctx || !at)
        return -1;
    if ((unsigned char)at[0] != 0x01 || at[1] != 'L' || at[2] != 'H' || at[3] != 'E' ||
        (unsigned char)at[15] != 0x02)
        return -1;
    if (memcmp(at + 4, ctx->dyn_nonce, ESI_PH_NONCE_LEN) != 0)
        return -1;
    return (int)((unsigned char)at[12] | ((unsigned char)at[13] << 8) |
                 ((unsigned char)at[14] << 16));
}

#define ESI_HOLD_MAX 8192

/* Longest k (1..pfx_len-1) such that the last k bytes of data are a proper
 * prefix of `pfx`. 0 = no partial tail. */
static size_t partial_prefix_tail(const char *data, size_t len, const char *pfx, size_t pfx_len)
{
    if (!data || len == 0 || pfx_len <= 1)
        return 0;
    size_t max_k = (len < pfx_len - 1) ? len : (pfx_len - 1);
    for (size_t k = max_k; k >= 1; k--) {
        if (memcmp(data + len - k, pfx, k) == 0)
            return k;
    }
    return 0;
}

static void hold_bytes(esi_ctx_t *ctx, const char *data, size_t len)
{
    if (len > ESI_HOLD_MAX)
        len = ESI_HOLD_MAX;
    memcpy(ctx->hold, data, len);
    ctx->hold_len = len;
}

size_t esi_process(esi_ctx_t *ctx, const char *input, size_t input_len, char **out_buf,
                   size_t *out_len)
{
    if (!ctx || !input || !out_buf || !out_len)
        return 0;

    /* Check backpressure BEFORE allocating `work` or touching `ctx->hold` so
     * we never leak `work` or drop previously held chunk bytes. */
    if (ctx->pend_len > 0) {
        *out_buf = ctx->buf;
        *out_len = ctx->pend_len;
        return 0; /* caller: drain first, then re-invoke */
    }

    size_t prev_hold = ctx->hold_len;
    char *work = NULL;
    if (prev_hold > 0) {
        if (input_len > SIZE_MAX - prev_hold) {
            ctx->hold_len = 0;
            prev_hold = 0;
        } else {
            work = (char *)malloc(prev_hold + input_len);
            if (!work) {
                ctx->hold_len = 0;
                prev_hold = 0;
            } else {
                memcpy(work, ctx->hold, prev_hold);
                if (input_len > 0)
                    memcpy(work + prev_hold, input, input_len);
                ctx->hold_len = 0;
            }
        }
    }
    const char *data = work ? work : input;
    size_t data_len = work ? prev_hold + input_len : input_len;

    *out_len = 0;
    *out_buf = NULL;
    size_t consumed = 0;
    ctx->buf_len = 0; /* clear for this chunk's output */

    while (consumed < data_len) {
        const char *chunk = data + consumed;
        size_t remaining = data_len - consumed;

        switch (ctx->state) {
        case ESI_STATE_PASSTHROUGH: {
            const char *esi_pos = find_str(chunk, remaining, ESI_TAG_PREFIX);
            if (!esi_pos) {
                size_t k =
                    partial_prefix_tail(chunk, remaining, ESI_TAG_PREFIX, ESI_TAG_PREFIX_LEN);
                size_t emit = remaining - k;
                size_t avail =
                    (ctx->buf_len < ESI_MAX_BUFFER) ? (ESI_MAX_BUFFER - ctx->buf_len) : 0;
                if (emit > avail) {
                    if (avail > 0)
                        (void)buf_append(ctx, chunk, avail);
                    consumed += avail;
                    goto done_loop;
                }
                if (emit > 0)
                    (void)buf_append(ctx, chunk, emit);
                if (k > 0)
                    hold_bytes(ctx, chunk + emit, k);
                consumed = data_len;
            } else {
                size_t before = (size_t)(esi_pos - chunk);
                size_t avail =
                    (ctx->buf_len < ESI_MAX_BUFFER) ? (ESI_MAX_BUFFER - ctx->buf_len) : 0;
                if (before > avail) {
                    if (avail > 0)
                        (void)buf_append(ctx, chunk, avail);
                    consumed += avail;
                    goto done_loop;
                }
                const char *gt = (const char *)memchr(esi_pos, '>', remaining - before);
                if (!gt) {
                    size_t tail = remaining - before;
                    if (before > 0)
                        (void)buf_append(ctx, chunk, before);
                    if (tail <= ESI_HOLD_MAX)
                        hold_bytes(ctx, esi_pos, tail);
                    else {
                        size_t rem_avail =
                            (ctx->buf_len < ESI_MAX_BUFFER) ? (ESI_MAX_BUFFER - ctx->buf_len) : 0;
                        size_t take = tail < rem_avail ? tail : rem_avail;
                        if (take > 0)
                            (void)buf_append(ctx, esi_pos, take);
                        consumed += before + take;
                        goto done_loop;
                    }
                    consumed = data_len;
                    break;
                }
                if (before > 0)
                    (void)buf_append(ctx, chunk, before);
                consumed += before;

                const char *tag = esi_pos + ESI_TAG_PREFIX_LEN;
                size_t tag_rem = remaining - before - ESI_TAG_PREFIX_LEN;
                size_t full_tag_len = (size_t)(gt - esi_pos) + 1;
                int self_closing = (gt > esi_pos && gt[-1] == '/');

                if (tag_rem >= 6 && strncasecmp(tag, "remove", 6) == 0) {
                    consumed += full_tag_len;
                    if (!self_closing) {
                        ctx->state = ESI_STATE_STRIP;
                        ctx->strip_depth = 1;
                        ctx->strip_is_comment = 0;
                    }
                } else if (tag_rem >= 7 && strncasecmp(tag, "comment", 7) == 0) {
                    /* Support both self-closing <esi:comment text="..."/> (W3C
                     * standard) and paired <esi:comment>...</esi:comment>. */
                    consumed += full_tag_len;
                    if (!self_closing) {
                        ctx->state = ESI_STATE_STRIP;
                        ctx->strip_depth = 1;
                        ctx->strip_is_comment = 1;
                    }
                } else if (tag_rem >= 7 && strncasecmp(tag, "include", 7) == 0) {
                    char *src = esi_extract_src(esi_pos, full_tag_len);
                    if (src) {
                        size_t inc_len = 0;
                        char *file_part = src;
                        char *q = strchr(src, '?');
                        if (q) {
                            *q = '\0';
                            file_part = src;
                        }
                        char *inc_content = NULL;
                        if (!esi_src_is_handler(file_part))
                            inc_content = esi_include_read(file_part, ctx->docroot,
                                                           ctx->docroot_len, &inc_len);
                        if (q)
                            *q = '?';

                        if (inc_content && inc_len > 0) {
                            (void)buf_append(ctx, inc_content, inc_len);
                            free(inc_content);
                        } else if (!ctx->subrequest && ctx->dyn_count < ESI_DYN_MAX &&
                                   esi_dyn_uri_valid(src)) {
                            ctx->dyn_uri[ctx->dyn_count] = strdup(src);
                            if (ctx->dyn_uri[ctx->dyn_count]) {
                                emit_placeholder(ctx, ctx->dyn_count);
                                ctx->dyn_count++;
                                ctx->dyn_holding = 1;
                            }
                        }
                        free(src);
                    }
                    consumed += full_tag_len;
                } else if (tag_rem >= 4 && strncasecmp(tag, "vars", 4) == 0) {
                    consumed += full_tag_len;
                    if (!self_closing)
                        ctx->state = ESI_STATE_VARS;
                } else {
                    (void)buf_append(ctx, ESI_TAG_PREFIX, ESI_TAG_PREFIX_LEN);
                    consumed += ESI_TAG_PREFIX_LEN;
                }
            }
            break;
        }
        case ESI_STATE_STRIP: {
            const char *want_close = ctx->strip_is_comment ? ESI_COMMENT_CLOSE : ESI_REMOVE_CLOSE;
            const char *want_open = ctx->strip_is_comment ? "<esi:comment" : "<esi:remove";
            size_t clen = strlen(want_close);
            size_t olen = strlen(want_open);
            const char *close = find_str(chunk, remaining, want_close);
            const char *nested = find_str(chunk, remaining, want_open);
            if (nested && (!close || nested < close)) {
                const char *gt =
                    (const char *)memchr(nested, '>', remaining - (size_t)(nested - chunk));
                if (!gt) {
                    size_t tail = remaining - (size_t)(nested - chunk);
                    if (tail <= ESI_HOLD_MAX)
                        hold_bytes(ctx, nested, tail);
                    consumed = data_len;
                    break;
                }
                if (!(gt > nested && gt[-1] == '/'))
                    ctx->strip_depth++;
                consumed += (size_t)(gt - chunk) + 1;
            } else if (close) {
                consumed += (size_t)(close - chunk) + clen;
                if (ctx->strip_depth > 1) {
                    ctx->strip_depth--;
                } else {
                    ctx->strip_depth = 0;
                    ctx->state = ESI_STATE_PASSTHROUGH;
                }
            } else {
                size_t k1 = partial_prefix_tail(chunk, remaining, want_close, clen);
                size_t k2 = partial_prefix_tail(chunk, remaining, want_open, olen);
                size_t k = k1 > k2 ? k1 : k2;
                if (k > 0)
                    hold_bytes(ctx, chunk + remaining - k, k);
                consumed = data_len;
            }
            break;
        }
        case ESI_STATE_VARS: {
            size_t clen = strlen(ESI_VARS_CLOSE);
            const char *close = find_str(chunk, remaining, ESI_VARS_CLOSE);
            if (!close) {
                size_t k = partial_prefix_tail(chunk, remaining, ESI_VARS_CLOSE, clen);
                size_t emit = remaining - k;
                size_t avail =
                    (ctx->buf_len < ESI_MAX_BUFFER) ? (ESI_MAX_BUFFER - ctx->buf_len) : 0;
                if (emit > avail) {
                    if (avail > 0)
                        (void)buf_append(ctx, chunk, avail);
                    consumed += avail;
                    goto done_loop;
                }
                if (emit > 0)
                    (void)buf_append(ctx, chunk, emit);
                if (k > 0)
                    hold_bytes(ctx, chunk + emit, k);
                consumed = data_len;
            } else {
                size_t before = (size_t)(close - chunk);
                size_t avail =
                    (ctx->buf_len < ESI_MAX_BUFFER) ? (ESI_MAX_BUFFER - ctx->buf_len) : 0;
                if (before > avail) {
                    if (avail > 0)
                        (void)buf_append(ctx, chunk, avail);
                    consumed += avail;
                    goto done_loop;
                }
                if (before > 0)
                    (void)buf_append(ctx, chunk, before);
                consumed += before + clen;
                ctx->state = ESI_STATE_PASSTHROUGH;
            }
            break;
        }
        default:
            (void)buf_append(ctx, chunk, remaining);
            consumed = data_len;
            break;
        }
    }

done_loop:
    *out_buf = ctx->buf;
    *out_len = ctx->buf_len;
    ctx->buf_len = 0;

    if (work) {
        if (consumed < prev_hold) {
            hold_bytes(ctx, work + consumed, prev_hold - consumed);
            consumed = 0;
        } else {
            consumed -= prev_hold;
        }
        free(work);
    }
    if (consumed > input_len)
        consumed = input_len;
    return consumed;
}

void esi_finish(esi_ctx_t *ctx, char **out_buf, size_t *out_len)
{
    if (!ctx || !out_buf || !out_len)
        return;
    /* Emit held partial markup literally on stream end, EXCEPT inside
     * ESI_STATE_STRIP where unclosed remove/comment tails must stay stripped. */
    if (ctx->hold_len > 0) {
        if (ctx->state != ESI_STATE_STRIP)
            (void)buf_append(ctx, ctx->hold, ctx->hold_len);
        ctx->hold_len = 0;
    }
    *out_buf = ctx->buf;
    *out_len = ctx->buf_len;
    ctx->buf_len = 0;
}

/* ------------------------------------------------------------------ */
/*  P8 v2: Variable substitution                                       */
/* ------------------------------------------------------------------ */

static const char *lookup_var(const esi_vars_t *vars, const char *name, size_t name_len)
{
    if (!vars || !name)
        return NULL;
#define VAR_EQ(str) (name_len == sizeof(str) - 1 && strncasecmp(name, str, name_len) == 0)
    if (VAR_EQ("HTTP_USER_AGENT"))
        return vars->user_agent;
    if (VAR_EQ("HTTP_COOKIE"))
        return vars->cookie;
    if (VAR_EQ("HTTP_REFERER"))
        return vars->referer;
    if (VAR_EQ("HTTP_HOST"))
        return vars->host;
    if (VAR_EQ("QUERY_STRING"))
        return vars->query_string;
    if (VAR_EQ("REQUEST_METHOD"))
        return vars->request_method;
    if (VAR_EQ("REMOTE_ADDR"))
        return vars->remote_addr;
#undef VAR_EQ
    return NULL;
}

void esi_substitute_vars(const char *input, size_t input_len, const esi_vars_t *vars, char *out_buf,
                         size_t out_buf_size, size_t *out_len)
{
    if (!input || !out_buf || out_buf_size == 0 || !out_len) {
        if (out_len)
            *out_len = 0;
        return;
    }
    size_t opos = 0;
    size_t ipos = 0;

    while (ipos < input_len && opos < out_buf_size - 1) {
        if (input[ipos] == '$' && ipos + 1 < input_len && input[ipos + 1] == '(') {
            size_t close = ipos + 2;
            while (close < input_len && input[close] != ')')
                close++;
            if (close < input_len) {
                const char *name = input + ipos + 2;
                size_t name_len = close - ipos - 2;
                const char *val = lookup_var(vars, name, name_len);
                if (val) {
                    size_t vlen = strlen(val);
                    size_t avail = (out_buf_size - 1) - opos;
                    size_t copy = vlen < avail ? vlen : avail;
                    memcpy(out_buf + opos, val, copy);
                    opos += copy;
                }
                ipos = close + 1;
            } else {
                out_buf[opos++] = input[ipos++];
            }
        } else {
            out_buf[opos++] = input[ipos++];
        }
    }
    out_buf[opos] = '\0';
    *out_len = opos;
}

int esi_should_process(const char *content_type, int content_type_len, const char *content_encoding,
                       int content_encoding_len)
{
    if (!content_type || content_type_len <= 0)
        return 0;

    /* Never scan or rewrite compressed payloads (gzip, br, zstd, deflate):
     * injecting uncompressed text into a compressed stream corrupts it. */
    if (content_encoding && content_encoding_len > 0) {
        const char *ce = content_encoding;
        int ce_len = content_encoding_len;
        while (ce_len > 0 && (*ce == ' ' || *ce == '\t')) {
            ce++;
            ce_len--;
        }
        while (ce_len > 0 && (ce[ce_len - 1] == ' ' || ce[ce_len - 1] == '\t'))
            ce_len--;
        if (ce_len > 0 && !(ce_len == 8 && strncasecmp(ce, "identity", 8) == 0))
            return 0;
    }

    if (content_type_len >= 9 && strncasecmp(content_type, "text/html", 9) == 0 &&
        (content_type_len == 9 || content_type[9] == ';' || content_type[9] == ' ' ||
         content_type[9] == '\t'))
        return 1;
    if (content_type_len >= 21 && strncasecmp(content_type, "application/xhtml+xml", 21) == 0 &&
        (content_type_len == 21 || content_type[21] == ';' || content_type[21] == ' ' ||
         content_type[21] == '\t'))
        return 1;
    return 0;
}

/* ------------------------------------------------------------------ */
/*  Dynamic includes: URI validation + bounded placeholder splice      */
/* ------------------------------------------------------------------ */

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

static int hex_val(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F')
        return 10 + (c - 'A');
    return -1;
}

int esi_dyn_uri_valid(const char *uri)
{
    if (!uri || uri[0] != '/')
        return 0;
    if (uri[1] == '/') /* scheme-relative bypass */
        return 0;

    int in_path = 1;
    int seg_start = 1;
    size_t n = 0;
    for (const char *p = uri; *p; p++, n++) {
        unsigned char c = (unsigned char)*p;
        if (n >= 2048)
            return 0;
        if (c <= 0x20 || c == 0x7f)
            return 0;
        if (in_path) {
            if (c == '?' || c == '#') {
                in_path = 0;
                continue;
            }
            /* Reject raw backslash, dotfile/hidden segments (/.env, /.git,
             * /.htaccess, /..), and encoded dot/slash/backslash/NUL in path so
             * dynamic ESI cannot bypass static hidden-file/traversal guards. */
            if (c == '\\')
                return 0;
            if (c == '/') {
                seg_start = 1;
                continue;
            }
            if (c == '.' && (seg_start || p[1] == '.'))
                return 0;
            if (c == '%') {
                int hi = p[1] ? hex_val(p[1]) : -1;
                int lo = (hi >= 0 && p[2]) ? hex_val(p[2]) : -1;
                if (hi < 0 || lo < 0)
                    return 0;
                unsigned char dec = (unsigned char)((hi << 4) | lo);
                if (dec == 0x00 || dec == '.' || dec == '/' || dec == '\\')
                    return 0;
                p += 2;
                n += 2;
            }
            seg_start = 0;
        }
    }
    return 1;
}

void esi_dyn_splice(esi_ctx_t *ctx, int idx, const char *body, size_t body_len)
{
    if (!ctx || !ctx->dyn_hold || idx < 0 || idx >= ctx->dyn_count)
        return;
    if (!body)
        body_len = 0;

    /* Pass 1: count occurrences of this context's nonce-authenticated
     * placeholder for `idx` and compute exact output capacity capped at
     * ESI_MAX_BUFFER (prevents heap overflow even on multiple matches). */
    size_t matches = 0;
    for (size_t i = 0; i + ESI_PH_LEN <= ctx->dyn_hold_len;) {
        if (esi_dyn_match_placeholder(ctx, ctx->dyn_hold + i) == idx) {
            matches++;
            i += ESI_PH_LEN;
        } else {
            i++;
        }
    }
    if (matches == 0)
        return;

    size_t base_len = ctx->dyn_hold_len - matches * ESI_PH_LEN;
    size_t alloc_cap = base_len;
    if (body_len > 0) {
        if (body_len > (ESI_MAX_BUFFER - alloc_cap) / matches)
            alloc_cap = ESI_MAX_BUFFER;
        else
            alloc_cap += matches * body_len;
    }
    if (alloc_cap > ESI_MAX_BUFFER)
        alloc_cap = ESI_MAX_BUFFER;

    char *out = (char *)malloc(alloc_cap + 1);
    if (!out)
        return;

    size_t o = 0, i = 0;
    while (i + ESI_PH_LEN <= ctx->dyn_hold_len) {
        if (esi_dyn_match_placeholder(ctx, ctx->dyn_hold + i) == idx) {
            if (body && body_len > 0 && o < alloc_cap) {
                size_t copy = body_len <= (alloc_cap - o) ? body_len : (alloc_cap - o);
                memcpy(out + o, body, copy);
                o += copy;
            }
            i += ESI_PH_LEN;
            continue;
        }
        if (o < alloc_cap)
            out[o++] = ctx->dyn_hold[i];
        i++;
    }
    while (i < ctx->dyn_hold_len && o < alloc_cap)
        out[o++] = ctx->dyn_hold[i++];
    out[o] = '\0';

    free(ctx->dyn_hold);
    ctx->dyn_hold = out;
    ctx->dyn_hold_len = o;
    ctx->dyn_hold_cap = alloc_cap + 1;
}

void esi_dyn_strip_remaining(esi_ctx_t *ctx)
{
    if (!ctx || !ctx->dyn_hold)
        return;
    size_t o = 0;
    for (size_t i = 0; i < ctx->dyn_hold_len;) {
        if (i + ESI_PH_LEN <= ctx->dyn_hold_len &&
            esi_dyn_match_placeholder(ctx, ctx->dyn_hold + i) >= 0) {
            i += ESI_PH_LEN;
            continue;
        }
        ctx->dyn_hold[o++] = ctx->dyn_hold[i++];
    }
    ctx->dyn_hold_len = o;
}

/* ------------------------------------------------------------------ */
/*  ESI <esi:include> — hardened static file include                   */
/* ------------------------------------------------------------------ */

static char *esi_extract_src(const char *tag_start, size_t tag_len)
{
    for (size_t i = 0; i + 5 < tag_len; i++) {
        if ((tag_start[i] == 's' || tag_start[i] == 'S') &&
            (tag_start[i + 1] == 'r' || tag_start[i + 1] == 'R') &&
            (tag_start[i + 2] == 'c' || tag_start[i + 2] == 'C') && tag_start[i + 3] == '=') {
            char quote = tag_start[i + 4];
            if (quote == '"' || quote == '\'') {
                size_t start = i + 5;
                size_t end = start;
                while (end < tag_len && tag_start[end] != quote)
                    end++;
                if (end > start && end - start < 4096) {
                    char *src = (char *)malloc(end - start + 1);
                    if (src) {
                        memcpy(src, tag_start + start, end - start);
                        src[end - start] = '\0';
                        return src;
                    }
                }
            }
        }
    }
    return NULL;
}

/* Reject dotfile/hidden path segments (/.htaccess, /.htpasswd, /.env, /.git)
 * and traversal segments so static ESI cannot bypass .htaccess ACLs to expose
 * sensitive configuration or secrets. */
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

char *esi_include_read(const char *src, const char *docroot, size_t docroot_len, size_t *out_len)
{
    if (!src || !docroot || docroot_len == 0 || !out_len || src[0] != '/')
        return NULL;

    if (strstr(src, "..") != NULL || esi_src_has_hidden_segment(src))
        return NULL;

    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%.*s%s", (int)docroot_len, docroot, src);
    if (n <= 0 || (size_t)n >= sizeof(path))
        return NULL;

    char resolved_docroot[PATH_MAX];
    char docroot_copy[PATH_MAX];
    if (docroot_len >= sizeof(docroot_copy))
        return NULL;
    memcpy(docroot_copy, docroot, docroot_len);
    docroot_copy[docroot_len] = '\0';

    if (!realpath(docroot_copy, resolved_docroot))
        return NULL;

    char resolved_path[PATH_MAX];
    if (!realpath(path, resolved_path))
        return NULL;
    if (!esi_path_within_root(resolved_path, resolved_docroot))
        return NULL;

    /* Reject hidden segments even after symlink/path canonicalization */
    size_t dr_rlen = strlen(resolved_docroot);
    const char *rel =
        (dr_rlen == 1 && resolved_docroot[0] == '/') ? resolved_path : resolved_path + dr_rlen;
    if (esi_src_has_hidden_segment(rel))
        return NULL;

    int fd = open(resolved_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return NULL;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        st.st_size > ESI_INCLUDE_MAX_SIZE) {
        close(fd);
        return NULL;
    }

#ifdef __linux__
    /* TOCTOU re-verification via /proc/self/fd */
    char fdlink[64], fdpath[PATH_MAX];
    snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", fd);
    ssize_t rl = readlink(fdlink, fdpath, sizeof(fdpath) - 1);
    if (rl > 0) {
        fdpath[rl] = '\0';
        if (!esi_path_within_root(fdpath, resolved_docroot)) {
            close(fd);
            return NULL;
        }
    }
#endif

    size_t size = (size_t)st.st_size;
    char *content = (char *)malloc(size + 1);
    if (!content) {
        close(fd);
        return NULL;
    }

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
    close(fd);

    if (total == 0) {
        free(content);
        return NULL;
    }

    content[total] = '\0';
    *out_len = total;
    return content;
}
