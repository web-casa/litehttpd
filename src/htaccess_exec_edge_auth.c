/**
 * htaccess_exec_edge_auth.c — Native Edge Auth executor (API Key + JWT EdDSA/HS256)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "htaccess_exec_edge_auth.h"
#include "htaccess_dirwalker.h"
#include "htaccess_exec_auth.h"
#include "htaccess_exec_cache.h"
#include "htaccess_exec_files_match.h"
#include "htaccess_exec_limit.h"
#include "htaccess_expr.h"
#include "htaccess_metrics.h"
#include "htaccess_shm.h"
#include "litehttpd_rs.h"

LHT_INTERNAL int uri_matches_filesmatch_pattern(const char *pattern, const char *uri, int uri_len);

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

/* Compile-time ABI v7 verification for Edge Auth FFI structs (AGENTS.md §2). */
_Static_assert(LHT_RS_ABI_VERSION == 7u, "litehttpd_rs ABI version must be 7");
_Static_assert(sizeof(lht_edge_jwt_req_t) == 8u * sizeof(size_t) + 24u,
               "lht_edge_jwt_req_t size mismatch");
_Static_assert(offsetof(lht_edge_jwt_req_t, token_ptr) == 0u, "jwt_req.token_ptr offset");
_Static_assert(offsetof(lht_edge_jwt_req_t, token_len) == sizeof(size_t),
               "jwt_req.token_len offset");
_Static_assert(offsetof(lht_edge_jwt_req_t, key_ptr) == 2u * sizeof(size_t),
               "jwt_req.key_ptr offset");
_Static_assert(offsetof(lht_edge_jwt_req_t, key_len) == 3u * sizeof(size_t),
               "jwt_req.key_len offset");
_Static_assert(offsetof(lht_edge_jwt_req_t, iss_ptr) == 4u * sizeof(size_t),
               "jwt_req.iss_ptr offset");
_Static_assert(offsetof(lht_edge_jwt_req_t, iss_len) == 5u * sizeof(size_t),
               "jwt_req.iss_len offset");
_Static_assert(offsetof(lht_edge_jwt_req_t, aud_ptr) == 6u * sizeof(size_t),
               "jwt_req.aud_ptr offset");
_Static_assert(offsetof(lht_edge_jwt_req_t, aud_len) == 7u * sizeof(size_t),
               "jwt_req.aud_len offset");
_Static_assert(offsetof(lht_edge_jwt_req_t, now_unix) == 8u * sizeof(size_t),
               "jwt_req.now_unix offset");
_Static_assert(offsetof(lht_edge_jwt_req_t, leeway_sec) == 8u * sizeof(size_t) + 8u,
               "jwt_req.leeway_sec offset");
_Static_assert(offsetof(lht_edge_jwt_req_t, alg_mode) == 8u * sizeof(size_t) + 16u,
               "jwt_req.alg_mode offset");
_Static_assert(offsetof(lht_edge_jwt_req_t, _pad) == 8u * sizeof(size_t) + 20u,
               "jwt_req._pad offset");

_Static_assert(sizeof(lht_edge_jwt_res_t) == 208u, "lht_edge_jwt_res_t size mismatch");
_Static_assert(offsetof(lht_edge_jwt_res_t, status) == 0u, "jwt_res.status offset");
_Static_assert(offsetof(lht_edge_jwt_res_t, _pad0) == 4u, "jwt_res._pad0 offset");
_Static_assert(offsetof(lht_edge_jwt_res_t, exp_unix) == 8u, "jwt_res.exp_unix offset");
_Static_assert(offsetof(lht_edge_jwt_res_t, sub) == 16u, "jwt_res.sub offset");
_Static_assert(offsetof(lht_edge_jwt_res_t, reason) == 144u, "jwt_res.reason offset");

#define EDGE_AUTH_MAX_DEPTH 32
#define EDGE_AUTH_MAX_REQ_HEADERS 256
#define EDGE_AUTH_DEFAULT_API_HDR "X-API-Key"
#define EDGE_AUTH_DEFAULT_JWT_HDR "Authorization"

typedef struct {
    uint8_t digest[32];
    char hex_prefix[17];
    char label[33];
    int rate_limit;
    int rate_window;
} ea_apikey_entry_t;

typedef struct {
    uint32_t alg_mode; /* LHT_JWT_ALG_EDDSA or LHT_JWT_ALG_HS256 */
    uint8_t eddsa_pub[32];
    char key_file[512];
    char iss[257];
    char aud[257];
    char header[65];
    int64_t leeway;
} ea_jwt_entry_t;

typedef struct {
    int invalid_latch;
    int overflow_latch;
    char api_header[65];
    ea_apikey_entry_t api_keys[LHT_EDGE_AUTH_MAX_API_KEYS];
    uint8_t api_hashes[LHT_EDGE_AUTH_MAX_API_KEYS * 32u];
    size_t api_count;
    ea_jwt_entry_t jwt_rules[LHT_EDGE_AUTH_MAX_JWT_RULES];
    size_t jwt_count;
} ea_policy_t;

static void ea_secure_zero(void *p, size_t n)
{
    if (!p || n == 0)
        return;
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--)
        *vp++ = 0;
}

static uint64_t ea_fnv1a64(const char *s)
{
    uint64_t h = 14695981039346656037ULL;
    if (!s)
        return h;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= (uint64_t)*p;
        h *= 1099511628211ULL;
    }
    return h;
}

static int ea_hex_val(unsigned char c)
{
    if (c >= '0' && c <= '9')
        return (int)(c - '0');
    if (c >= 'a' && c <= 'f')
        return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F')
        return (int)(c - 'A' + 10);
    return -1;
}

static int ea_b64url_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z')
        return (int)(c - 'A');
    if (c >= 'a' && c <= 'z')
        return (int)(c - 'a' + 26);
    if (c >= '0' && c <= '9')
        return (int)(c - '0' + 52);
    if (c == '-')
        return 62;
    if (c == '_')
        return 63;
    return -1;
}

static int ea_decode_b64url_strict(const char *src, size_t len, uint8_t *out, size_t out_cap,
                                   size_t *out_len)
{
    if (!src || len == 0 || !out || !out_len)
        return -1;
    *out_len = 0;
    size_t unpad = len;
    while (unpad > 0 && src[unpad - 1] == '=')
        unpad--;
    size_t pad_len = len - unpad;
    if (pad_len > 2 || (pad_len > 0 && (len & 3u) != 0))
        return -1;
    if (unpad == 0 || (unpad % 4u) == 1u)
        return -1;

    size_t full = unpad / 4u;
    size_t w = 0;
    for (size_t i = 0; i < full; i++) {
        int c0 = ea_b64url_val((unsigned char)src[i * 4u]);
        int c1 = ea_b64url_val((unsigned char)src[i * 4u + 1u]);
        int c2 = ea_b64url_val((unsigned char)src[i * 4u + 2u]);
        int c3 = ea_b64url_val((unsigned char)src[i * 4u + 3u]);
        if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0 || w + 3u > out_cap)
            return -1;
        out[w++] = (uint8_t)((c0 << 2) | (c1 >> 4));
        out[w++] = (uint8_t)(((c1 & 0x0f) << 4) | (c2 >> 2));
        out[w++] = (uint8_t)(((c2 & 0x03) << 6) | c3);
    }
    size_t rem = unpad - full * 4u;
    size_t off = full * 4u;
    if (rem == 2u) {
        int c0 = ea_b64url_val((unsigned char)src[off]);
        int c1 = ea_b64url_val((unsigned char)src[off + 1u]);
        if (c0 < 0 || c1 < 0 || (c1 & 0x0f) != 0 || w + 1u > out_cap)
            return -1;
        out[w++] = (uint8_t)((c0 << 2) | (c1 >> 4));
    } else if (rem == 3u) {
        int c0 = ea_b64url_val((unsigned char)src[off]);
        int c1 = ea_b64url_val((unsigned char)src[off + 1u]);
        int c2 = ea_b64url_val((unsigned char)src[off + 2u]);
        if (c0 < 0 || c1 < 0 || c2 < 0 || (c2 & 0x03) != 0 || w + 2u > out_cap)
            return -1;
        out[w++] = (uint8_t)((c0 << 2) | (c1 >> 4));
        out[w++] = (uint8_t)(((c1 & 0x0f) << 4) | (c2 >> 2));
    }
    *out_len = w;
    return 0;
}

static int ea_decode_hex_strict(const char *src, size_t len, uint8_t *out, size_t out_cap,
                                size_t *out_len)
{
    if (!src || len == 0 || (len % 2u) != 0 || !out || !out_len)
        return -1;
    size_t need = len / 2u;
    if (need > out_cap)
        return -1;
    for (size_t i = 0; i < need; i++) {
        int hi = ea_hex_val((unsigned char)src[i * 2u]);
        int lo = ea_hex_val((unsigned char)src[i * 2u + 1u]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = need;
    return 0;
}

static int ea_is_edge_auth_type(directive_type_t t)
{
    return t == DIR_EDGE_API_KEY || t == DIR_EDGE_API_KEY_HEADER || t == DIR_EDGE_JWT_VERIFY;
}

static int ea_tree_has_any_rec(const htaccess_directive_t *list, int depth)
{
    if (!list || depth > EDGE_AUTH_MAX_DEPTH)
        return 0;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (ea_is_edge_auth_type(d->type))
            return 1;
        switch (d->type) {
        case DIR_IFMODULE:
            if (ea_tree_has_any_rec(d->data.ifmodule.children, depth + 1))
                return 1;
            break;
        case DIR_FILES:
            if (ea_tree_has_any_rec(d->data.files.children, depth + 1))
                return 1;
            break;
        case DIR_FILES_MATCH:
            if (ea_tree_has_any_rec(d->data.files_match.children, depth + 1))
                return 1;
            break;
        case DIR_LIMIT:
        case DIR_LIMIT_EXCEPT:
            if (ea_tree_has_any_rec(d->data.limit.children, depth + 1))
                return 1;
            break;
        case DIR_IF:
        case DIR_ELSEIF:
        case DIR_ELSE:
            if (ea_tree_has_any_rec(d->data.if_block.children, depth + 1))
                return 1;
            break;
        default:
            break;
        }
    }
    return 0;
}

int edge_auth_tree_has_any(const htaccess_directive_t *directives)
{
    return ea_tree_has_any_rec(directives, 0);
}

static int ea_tree_has_if_rec(const htaccess_directive_t *list, int depth)
{
    if (!list || depth > EDGE_AUTH_MAX_DEPTH)
        return 0;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        switch (d->type) {
        case DIR_IF:
        case DIR_ELSEIF:
        case DIR_ELSE:
            if (ea_tree_has_any_rec(d->data.if_block.children, depth + 1))
                return 1;
            break;
        case DIR_IFMODULE:
            if (ea_tree_has_if_rec(d->data.ifmodule.children, depth + 1))
                return 1;
            break;
        case DIR_FILES:
            if (ea_tree_has_if_rec(d->data.files.children, depth + 1))
                return 1;
            break;
        case DIR_FILES_MATCH:
            if (ea_tree_has_if_rec(d->data.files_match.children, depth + 1))
                return 1;
            break;
        case DIR_LIMIT:
        case DIR_LIMIT_EXCEPT:
            if (ea_tree_has_if_rec(d->data.limit.children, depth + 1))
                return 1;
            break;
        default:
            break;
        }
    }
    return 0;
}

int edge_auth_tree_has_if_block(const htaccess_directive_t *directives)
{
    return ea_tree_has_if_rec(directives, 0);
}

static int ea_next_tok(const char **p_io, char *out, size_t out_cap)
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

static int ea_parse_uint_range(const char *s, long min_v, long max_v, long *out)
{
    if (!s || !s[0])
        return -1;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9')
            return -1;
    }
    char *ep = NULL;
    errno = 0;
    long v = strtol(s, &ep, 10);
    if (errno != 0 || !ep || *ep != '\0' || v < min_v || v > max_v)
        return -1;
    *out = v;
    return 0;
}

static int ea_apply_apikey(ea_policy_t *pol, const char *val)
{
    if (!val || !val[0] || strcmp(val, "__invalid__") == 0) {
        pol->invalid_latch = 1;
        return -1;
    }
    const char *p = val;
    char tok[576];
    if (ea_next_tok(&p, tok, sizeof(tok)) <= 0) {
        pol->invalid_latch = 1;
        return -1;
    }
    if (strcasecmp(tok, "off") == 0) {
        if (ea_next_tok(&p, tok, sizeof(tok)) != 0) {
            pol->invalid_latch = 1;
            return -1;
        }
        pol->api_count = 0;
        memset(pol->api_keys, 0, sizeof(pol->api_keys));
        memset(pol->api_hashes, 0, sizeof(pol->api_hashes));
        return 0;
    }
    if (strncasecmp(tok, "sha256:", 7) != 0 || strlen(tok + 7) != 64u) {
        pol->invalid_latch = 1;
        return -1;
    }
    if (pol->api_count >= LHT_EDGE_AUTH_MAX_API_KEYS) {
        pol->overflow_latch = 1;
        return -1;
    }

    ea_apikey_entry_t *ent = &pol->api_keys[pol->api_count];
    memset(ent, 0, sizeof(*ent));
    size_t dlen = 0;
    if (ea_decode_hex_strict(tok + 7, 64u, ent->digest, 32u, &dlen) != 0 || dlen != 32u) {
        pol->invalid_latch = 1;
        return -1;
    }
    for (size_t i = 0; i < 16u; i++)
        ent->hex_prefix[i] = (char)tolower((unsigned char)tok[7 + i]);
    ent->hex_prefix[16] = '\0';

    int seen_label = 0, seen_rate = 0;
    int rc;
    while ((rc = ea_next_tok(&p, tok, sizeof(tok))) > 0) {
        if (strncmp(tok, "label=", 6) == 0 && !seen_label) {
            const char *lbl = tok + 6;
            size_t llen = strlen(lbl);
            if (llen == 0 || llen > 32u) {
                pol->invalid_latch = 1;
                return -1;
            }
            memcpy(ent->label, lbl, llen + 1u);
            seen_label = 1;
        } else if (strncmp(tok, "rate=", 5) == 0 && !seen_rate) {
            const char *rs = tok + 5;
            const char *slash = strchr(rs, '/');
            size_t rlen = strlen(rs);
            if (!slash || rlen < 4u || (rs[rlen - 1u] != 's' && rs[rlen - 1u] != 'S')) {
                pol->invalid_latch = 1;
                return -1;
            }
            size_t nlen = (size_t)(slash - rs);
            size_t wlen = rlen - nlen - 2u;
            if (nlen == 0 || nlen >= 16u || wlen == 0 || wlen >= 16u) {
                pol->invalid_latch = 1;
                return -1;
            }
            char nb[16], wb[16];
            memcpy(nb, rs, nlen);
            nb[nlen] = '\0';
            memcpy(wb, slash + 1, wlen);
            wb[wlen] = '\0';
            long lim = 0, win = 0;
            if (ea_parse_uint_range(nb, 1, 1000000, &lim) != 0 ||
                ea_parse_uint_range(wb, 1, 86400, &win) != 0) {
                pol->invalid_latch = 1;
                return -1;
            }
            ent->rate_limit = (int)lim;
            ent->rate_window = (int)win;
            seen_rate = 1;
        } else {
            pol->invalid_latch = 1;
            return -1;
        }
    }
    if (rc < 0) {
        pol->invalid_latch = 1;
        return -1;
    }

    memcpy(&pol->api_hashes[pol->api_count * 32u], ent->digest, 32u);
    pol->api_count++;
    return 0;
}

static int ea_apply_apikey_header(ea_policy_t *pol, const char *val)
{
    if (!val || !val[0] || strcmp(val, "__invalid__") == 0) {
        pol->invalid_latch = 1;
        return -1;
    }
    if (strcasecmp(val, "default") == 0) {
        snprintf(pol->api_header, sizeof(pol->api_header), "%s", EDGE_AUTH_DEFAULT_API_HDR);
        return 0;
    }
    size_t len = strlen(val);
    if (len > 64u) {
        pol->invalid_latch = 1;
        return -1;
    }
    memcpy(pol->api_header, val, len + 1u);
    return 0;
}

static int ea_apply_jwt(ea_policy_t *pol, const char *val)
{
    if (!val || !val[0] || strcmp(val, "__invalid__") == 0) {
        pol->invalid_latch = 1;
        return -1;
    }
    const char *p = val;
    char tok[576];
    if (ea_next_tok(&p, tok, sizeof(tok)) <= 0) {
        pol->invalid_latch = 1;
        return -1;
    }
    if (strcasecmp(tok, "off") == 0) {
        if (ea_next_tok(&p, tok, sizeof(tok)) != 0) {
            pol->invalid_latch = 1;
            return -1;
        }
        pol->jwt_count = 0;
        memset(pol->jwt_rules, 0, sizeof(pol->jwt_rules));
        return 0;
    }
    if (pol->jwt_count >= LHT_EDGE_AUTH_MAX_JWT_RULES) {
        pol->overflow_latch = 1;
        return -1;
    }

    ea_jwt_entry_t *ent = &pol->jwt_rules[pol->jwt_count];
    memset(ent, 0, sizeof(*ent));
    snprintf(ent->header, sizeof(ent->header), "%s", EDGE_AUTH_DEFAULT_JWT_HDR);

    if (strncmp(tok, "eddsa:pub:", 10) == 0) {
        const char *pk_b64 = tok + 10;
        if (strlen(pk_b64) != 43u) {
            pol->invalid_latch = 1;
            return -1;
        }
        size_t decoded_len = 0;
        if (ea_decode_b64url_strict(pk_b64, 43u, ent->eddsa_pub, 32u, &decoded_len) != 0 ||
            decoded_len != 32u) {
            pol->invalid_latch = 1;
            return -1;
        }
        ent->alg_mode = LHT_JWT_ALG_EDDSA;
    } else if (strncmp(tok, "hs256:file:", 11) == 0) {
        const char *fpath = tok + 11;
        size_t flen = strlen(fpath);
        if (flen < 2u || flen >= sizeof(ent->key_file) || fpath[0] != '/') {
            pol->invalid_latch = 1;
            return -1;
        }
        memcpy(ent->key_file, fpath, flen + 1u);
        ent->alg_mode = LHT_JWT_ALG_HS256;
    } else {
        pol->invalid_latch = 1;
        return -1;
    }

    int seen_iss = 0, seen_aud = 0, seen_leeway = 0, seen_hdr = 0;
    int rc;
    while ((rc = ea_next_tok(&p, tok, sizeof(tok))) > 0) {
        if (strncmp(tok, "iss=", 4) == 0 && !seen_iss) {
            size_t l = strlen(tok + 4);
            if (l == 0 || l >= sizeof(ent->iss)) {
                pol->invalid_latch = 1;
                return -1;
            }
            memcpy(ent->iss, tok + 4, l + 1u);
            seen_iss = 1;
        } else if (strncmp(tok, "aud=", 4) == 0 && !seen_aud) {
            size_t l = strlen(tok + 4);
            if (l == 0 || l >= sizeof(ent->aud)) {
                pol->invalid_latch = 1;
                return -1;
            }
            memcpy(ent->aud, tok + 4, l + 1u);
            seen_aud = 1;
        } else if (strncmp(tok, "leeway=", 7) == 0 && !seen_leeway) {
            long lv = 0;
            if (ea_parse_uint_range(tok + 7, 0, LHT_EDGE_JWT_MAX_LEEWAY_SEC, &lv) != 0) {
                pol->invalid_latch = 1;
                return -1;
            }
            ent->leeway = (int64_t)lv;
            seen_leeway = 1;
        } else if (strncmp(tok, "header=", 7) == 0 && !seen_hdr) {
            size_t l = strlen(tok + 7);
            if (l == 0 || l >= sizeof(ent->header)) {
                pol->invalid_latch = 1;
                return -1;
            }
            memcpy(ent->header, tok + 7, l + 1u);
            seen_hdr = 1;
        } else {
            pol->invalid_latch = 1;
            return -1;
        }
    }
    if (rc < 0) {
        pol->invalid_latch = 1;
        return -1;
    }
    pol->jwt_count++;
    return 0;
}

static int ea_uri_matches_files(const char *pattern, const char *uri, int uri_len,
                                const char *decoded, int decoded_len)
{
    if (!pattern)
        return 0;
    if (htaccess_uri_matches_files_pattern(pattern, uri, uri_len))
        return 1;
    if (decoded && decoded_len > 0 &&
        htaccess_uri_matches_files_pattern(pattern, decoded, decoded_len))
        return 1;
    return 0;
}

static int ea_uri_matches_filesmatch(const char *pattern, const char *uri, int uri_len,
                                     const char *decoded, int decoded_len, int *err_out)
{
    if (err_out)
        *err_out = 0;
    if (!pattern)
        return 0;
    int m1 = uri_matches_filesmatch_pattern(pattern, uri, uri_len);
    int m2 = (decoded && decoded_len > 0)
                 ? uri_matches_filesmatch_pattern(pattern, decoded, decoded_len)
                 : 0;
    if (m1 < 0 || m2 < 0) {
        if (err_out)
            *err_out = 1;
        return 0;
    }
    return (m1 == 1 || m2 == 1) ? 1 : 0;
}

static void ea_collect_policy(lsi_session_t *session, const htaccess_directive_t *list,
                              const char *uri, int uri_len, const char *decoded, int decoded_len,
                              const char *http_method, int eval_if, ea_policy_t *pol, int depth)
{
    if (!list || depth > EDGE_AUTH_MAX_DEPTH)
        return;

    const htaccess_directive_t *d = list;
    while (d) {
        switch (d->type) {
        case DIR_EDGE_API_KEY:
            (void)ea_apply_apikey(pol, d->value);
            d = d->next;
            break;
        case DIR_EDGE_API_KEY_HEADER:
            (void)ea_apply_apikey_header(pol, d->value);
            d = d->next;
            break;
        case DIR_EDGE_JWT_VERIFY:
            (void)ea_apply_jwt(pol, d->value);
            d = d->next;
            break;
        case DIR_IFMODULE: {
            int present = htaccess_ifmodule_is_supported(d->name);
            int active = d->data.ifmodule.negated ? !present : present;
            if (active) {
                ea_collect_policy(session, d->data.ifmodule.children, uri, uri_len, decoded,
                                  decoded_len, http_method, eval_if, pol, depth + 1);
            }
            d = d->next;
            break;
        }
        case DIR_FILES:
            if (ea_tree_has_any_rec(d->data.files.children, depth + 1) &&
                ea_uri_matches_files(d->name, uri, uri_len, decoded, decoded_len)) {
                ea_collect_policy(session, d->data.files.children, uri, uri_len, decoded,
                                  decoded_len, http_method, eval_if, pol, depth + 1);
            }
            d = d->next;
            break;
        case DIR_FILES_MATCH:
            if (ea_tree_has_any_rec(d->data.files_match.children, depth + 1)) {
                int fm_err = 0;
                int matched = ea_uri_matches_filesmatch(d->data.files_match.pattern, uri, uri_len,
                                                        decoded, decoded_len, &fm_err);
                if (fm_err)
                    pol->invalid_latch = 1;
                else if (matched)
                    ea_collect_policy(session, d->data.files_match.children, uri, uri_len, decoded,
                                      decoded_len, http_method, eval_if, pol, depth + 1);
            }
            d = d->next;
            break;
        case DIR_LIMIT:
        case DIR_LIMIT_EXCEPT:
            if (ea_tree_has_any_rec(d->data.limit.children, depth + 1) && http_method &&
                limit_should_exec(d, http_method)) {
                ea_collect_policy(session, d->data.limit.children, uri, uri_len, decoded,
                                  decoded_len, http_method, eval_if, pol, depth + 1);
            }
            d = d->next;
            break;
        case DIR_IF: {
            const htaccess_directive_t *chosen = NULL;
            const htaccess_directive_t *cur = d;
            int has_ea = 0;
            while (cur && (cur == d || cur->type == DIR_ELSEIF || cur->type == DIR_ELSE)) {
                if (ea_tree_has_any_rec(cur->data.if_block.children, depth + 1))
                    has_ea = 1;
                if (eval_if && !chosen) {
                    if (cur->type == DIR_ELSE) {
                        chosen = cur;
                    } else if (cur->data.if_block.condition) {
                        int ev =
                            expr_eval(session, (const expr_node_t *)cur->data.if_block.condition);
                        if (ev < 0)
                            pol->invalid_latch = 1;
                        else if (ev > 0)
                            chosen = cur;
                    } else {
                        pol->invalid_latch = 1;
                    }
                }
                cur = cur->next;
            }
            if (eval_if && has_ea && chosen) {
                ea_collect_policy(session, chosen->data.if_block.children, uri, uri_len, decoded,
                                  decoded_len, http_method, eval_if, pol, depth + 1);
            }
            d = cur;
            break;
        }
        default:
            d = d->next;
            break;
        }
    }
}

int edge_auth_strip_spoofed_headers(lsi_session_t *session)
{
    if (!session)
        return -1;
    struct iovec *names = (struct iovec *)calloc(EDGE_AUTH_MAX_REQ_HEADERS, sizeof(struct iovec));
    struct iovec *vals = (struct iovec *)calloc(EDGE_AUTH_MAX_REQ_HEADERS, sizeof(struct iovec));
    if (!names || !vals) {
        free(names);
        free(vals);
        return -1;
    }
    int rc = 0;
    static const char k_prefix[] = "X-LiteHTTPD-EdgeAuth-";
    const size_t k_plen = sizeof(k_prefix) - 1u;

    for (int iter = 0; iter <= EDGE_AUTH_MAX_REQ_HEADERS; iter++) {
        int n = lsi_session_get_req_headers_all(session, names, vals, EDGE_AUTH_MAX_REQ_HEADERS);
        if (n < 0 || n >= EDGE_AUTH_MAX_REQ_HEADERS) {
            rc = -1;
            break;
        }
        int found_idx = -1;
        for (int i = 0; i < n; i++) {
            const char *hn = (const char *)names[i].iov_base;
            size_t hlen = names[i].iov_len;
            if (hn && hlen >= k_plen && strncasecmp(hn, k_prefix, k_plen) == 0) {
                found_idx = i;
                break;
            }
        }
        if (found_idx < 0)
            break; /* Zero spoofed headers remain */

        if (iter == EDGE_AUTH_MAX_REQ_HEADERS) {
            rc = -2;
            break;
        }
        if (!lsi_session_can_strip_raw_req_headers()) {
            /* Unpatched OLS cannot strip raw request headers — fail closed (403). */
            rc = -2;
            break;
        }

        const char *hn = (const char *)names[found_idx].iov_base;
        size_t hlen = names[found_idx].iov_len;
        char hcopy[512];
        if (hlen >= sizeof(hcopy) || hlen > (size_t)INT_MAX) {
            rc = -2;
            break;
        }
        memcpy(hcopy, hn, hlen);
        hcopy[hlen] = '\0';

        if (lsi_session_remove_req_header(session, hcopy, (int)hlen) != 0) {
            rc = -2;
            break;
        }
        /* Re-read verification: raw header MUST be gone after removal. */
        int verify_len = 0;
        const char *still_there =
            lsi_session_get_req_header_by_name(session, hcopy, (int)hlen, &verify_len);
        if (still_there != NULL) {
            rc = -2;
            break;
        }
    }
    free(names);
    free(vals);
    return rc;
}

static int ea_vary_contains(const char *vary, size_t vlen, const char *tok)
{
    size_t tlen = strlen(tok);
    size_t i = 0;
    while (i < vlen) {
        while (i < vlen && (vary[i] == ' ' || vary[i] == '\t' || vary[i] == ','))
            i++;
        size_t s = i;
        while (i < vlen && vary[i] != ',')
            i++;
        size_t e = i;
        while (e > s && (vary[e - 1] == ' ' || vary[e - 1] == '\t'))
            e--;
        if (e - s == tlen && strncasecmp(vary + s, tok, tlen) == 0)
            return 1;
    }
    return 0;
}

static int ea_append_vary(char *buf, size_t cap, const char *tok)
{
    if (!tok || !tok[0])
        return 0;
    size_t cur = strlen(buf);
    if (ea_vary_contains(buf, cur, tok))
        return 0;
    size_t tlen = strlen(tok);
    size_t sep = (cur > 0) ? 2u : 0u;
    if (cur + sep + tlen + 1u > cap)
        return -1;
    if (sep) {
        buf[cur++] = ',';
        buf[cur++] = ' ';
    }
    memcpy(buf + cur, tok, tlen + 1u);
    return 0;
}

static int ea_append_vary_list(char *buf, size_t cap, const char *csv)
{
    if (!csv || !csv[0])
        return 0;
    const char *p = csv;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',')
            p++;
        if (!*p)
            break;
        const char *s = p;
        while (*p && *p != ',')
            p++;
        const char *e = p;
        while (e > s && (e[-1] == ' ' || e[-1] == '\t'))
            e--;
        size_t len = (size_t)(e - s);
        if (len == 0)
            continue;
        if (len == 1u && s[0] == '*')
            return -1;
        char tok[128];
        if (len >= sizeof(tok))
            return -1;
        memcpy(tok, s, len);
        tok[len] = '\0';
        if (ea_append_vary(buf, cap, tok) != 0)
            return -1;
    }
    return 0;
}

int edge_auth_apply_resp_isolation(lsi_session_t *session, const htaccess_req_ctx_t *rctx)
{
    if (!session)
        return -1;
    int cc_rc = lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
    int xcc_rc =
        lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);

    char vary_buf[2048];
    vary_buf[0] = '\0';
    int overflow = 0;
    int cur_vlen = 0;
    const char *cur_v = lsi_session_get_resp_header_by_name(session, "Vary", 4, &cur_vlen);
    if (cur_v && cur_vlen > 0) {
        if ((size_t)cur_vlen >= sizeof(vary_buf) ||
            ea_vary_contains(cur_v, (size_t)cur_vlen, "*")) {
            overflow = 1;
        } else {
            memcpy(vary_buf, cur_v, (size_t)cur_vlen);
            size_t tlen = (size_t)cur_vlen;
            while (tlen > 0 && (vary_buf[tlen - 1u] == ' ' || vary_buf[tlen - 1u] == '\t' ||
                                vary_buf[tlen - 1u] == ',')) {
                tlen--;
            }
            vary_buf[tlen] = '\0';
        }
    }
    if (!overflow && ea_append_vary(vary_buf, sizeof(vary_buf), "Authorization") != 0)
        overflow = 1;
    if (!overflow && ea_append_vary(vary_buf, sizeof(vary_buf), "X-API-Key") != 0)
        overflow = 1;
    if (!overflow && rctx && rctx->edge_auth_vary_hdr[0] &&
        ea_append_vary(vary_buf, sizeof(vary_buf), rctx->edge_auth_vary_hdr) != 0)
        overflow = 1;
    if (!overflow && rctx && rctx->edge_auth_jwt_hdr[0] &&
        ea_append_vary_list(vary_buf, sizeof(vary_buf), rctx->edge_auth_jwt_hdr) != 0)
        overflow = 1;
    if (overflow) {
        vary_buf[0] = '*';
        vary_buf[1] = '\0';
    }

    int v_rc = lsi_session_set_resp_header(session, "Vary", 4, vary_buf, (int)strlen(vary_buf));
    return (cc_rc == 0 && xcc_rc == 0 && v_rc == 0) ? 0 : -1;
}

static void ea_fail_resp(lsi_session_t *session, const htaccess_req_ctx_t *rctx, int status,
                         const char *reason, int add_www_auth, int retry_after)
{
    if (status == 429)
        LHT_METRICS_INC(edge_auth_ratelimit);
    else
        LHT_METRICS_INC(edge_auth_deny);

    lsi_session_set_status(session, status);
    (void)edge_auth_apply_resp_isolation(session, rctx);
    (void)cache_bridge_apply_veto_env(session, 1);
    if (reason && reason[0]) {
        lsi_session_set_resp_header(session, "X-LiteHTTPD-EdgeAuth", 20, reason,
                                    (int)strlen(reason));
    }
    if (add_www_auth) {
        lsi_session_set_resp_header(session, "WWW-Authenticate", 16, "Bearer", 6);
    }
    if (retry_after > 0) {
        char ra[32];
        int n = snprintf(ra, sizeof(ra), "%d", retry_after);
        if (n > 0)
            lsi_session_set_resp_header(session, "Retry-After", 11, ra, n);
    }
}

/* Lookup a single request header strictly across all headers:
 *   0  -> absent
 *   1  -> present once (pointer & len returned)
 *  -1  -> duplicate, oversized (> 8192B), or header list truncated */
static int ea_get_unique_header(const struct iovec *names, const struct iovec *vals, int count,
                                int truncated, const char *hdr_name, const uint8_t **out_ptr,
                                size_t *out_len)
{
    if (out_ptr)
        *out_ptr = NULL;
    if (out_len)
        *out_len = 0;
    if (truncated)
        return -1;
    size_t target_len = strlen(hdr_name);
    int found = 0;
    for (int i = 0; i < count; i++) {
        const char *hn = (const char *)names[i].iov_base;
        if (!hn || names[i].iov_len != target_len)
            continue;
        if (strncasecmp(hn, hdr_name, target_len) != 0)
            continue;
        if (found)
            return -1; /* Duplicate header -> fail closed 401 */
        found = 1;
        size_t vlen = vals[i].iov_len;
        if (vlen > LHT_EDGE_AUTH_MAX_CRED_LEN)
            return -1; /* Oversized header -> fail closed 401 */
        if (out_ptr)
            *out_ptr = (const uint8_t *)vals[i].iov_base;
        if (out_len)
            *out_len = vlen;
    }
    return found;
}

static int ea_extract_token_from_header(const char *hdr_name, const uint8_t *raw, size_t raw_len,
                                        int require_bearer, const uint8_t **out_tok,
                                        size_t *out_len)
{
    *out_tok = NULL;
    *out_len = 0;
    if (!raw || raw_len == 0)
        return -1;
    while (raw_len > 0 && (raw[0] == ' ' || raw[0] == '\t')) {
        raw++;
        raw_len--;
    }
    while (raw_len > 0 && (raw[raw_len - 1] == ' ' || raw[raw_len - 1] == '\t')) {
        raw_len--;
    }
    if (raw_len == 0)
        return -1;

    int is_auth = (strcasecmp(hdr_name, "Authorization") == 0);
    if (require_bearer ||
        (is_auth && raw_len >= 7 && strncasecmp((const char *)raw, "Bearer ", 7) == 0)) {
        if (raw_len < 8 || strncasecmp((const char *)raw, "Bearer ", 7) != 0)
            return -1;
        raw += 7;
        raw_len -= 7;
        while (raw_len > 0 && (raw[0] == ' ' || raw[0] == '\t')) {
            raw++;
            raw_len--;
        }
        if (raw_len == 0)
            return -1;
    } else if (is_auth && raw_len >= 7 && strncasecmp((const char *)raw, "ApiKey ", 7) == 0) {
        raw += 7;
        raw_len -= 7;
        while (raw_len > 0 && (raw[0] == ' ' || raw[0] == '\t')) {
            raw++;
            raw_len--;
        }
        if (raw_len == 0)
            return -1;
    } else if (is_auth) {
        /* Reject unknown multi-token Authorization schemes (e.g. "Basic xxx" or "Bearer a, Bearer
         * b"). */
        for (size_t i = 0; i < raw_len; i++) {
            if (raw[i] <= 0x20 || raw[i] >= 0x7f || raw[i] == ',')
                return -1;
        }
    }

    for (size_t i = 0; i < raw_len; i++) {
        if (raw[i] <= 0x20 || raw[i] >= 0x7f || raw[i] == ',')
            return -1;
    }
    *out_tok = raw;
    *out_len = raw_len;
    return 0;
}

/* Load HS256 symmetric secret from a confined outside-webroot regular file.
 * Rejects world-readable (0004) / world-writable (0002), symlinks, >4096B,
 * and decoded keys shorter than 32 bytes. Caller MUST ea_secure_zero() out_buf. */
static int ea_load_hs256_secret(lsi_session_t *session, const char *path, uint8_t *out_buf,
                                size_t out_cap, size_t *out_len)
{
    *out_len = 0;
    struct stat st;
    int fd = auth_open_confined_secret_file(session, path, "EdgeJwtVerify",
                                            LHT_EDGE_AUTH_MAX_KEY_FILE_BYTES, &st);
    if (fd < 0)
        return -1;

    uint8_t *raw = (uint8_t *)malloc(LHT_EDGE_AUTH_MAX_KEY_FILE_BYTES + 1u);
    if (!raw) {
        close(fd);
        return -1;
    }
    size_t got = 0;
    while (got < LHT_EDGE_AUTH_MAX_KEY_FILE_BYTES + 1u) {
        ssize_t n = read(fd, raw + got, (LHT_EDGE_AUTH_MAX_KEY_FILE_BYTES + 1u) - got);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            ea_secure_zero(raw, LHT_EDGE_AUTH_MAX_KEY_FILE_BYTES + 1u);
            free(raw);
            close(fd);
            return -1;
        }
        break;
    }
    close(fd);

    if (got == 0 || got > LHT_EDGE_AUTH_MAX_KEY_FILE_BYTES) {
        ea_secure_zero(raw, LHT_EDGE_AUTH_MAX_KEY_FILE_BYTES + 1u);
        free(raw);
        return -1;
    }
    raw[got] = '\0';

    /* Strip trailing CR/LF line endings only. */
    while (got > 0 && (raw[got - 1u] == '\n' || raw[got - 1u] == '\r'))
        raw[--got] = '\0';

    int rc = -1;
    size_t dlen = 0;
    if (got > 4 && strncasecmp((const char *)raw, "hex:", 4) == 0) {
        rc = ea_decode_hex_strict((const char *)raw + 4, got - 4u, out_buf, out_cap, &dlen);
    } else if (got > 10 && strncasecmp((const char *)raw, "base64url:", 10) == 0) {
        rc = ea_decode_b64url_strict((const char *)raw + 10, got - 10u, out_buf, out_cap, &dlen);
    } else if (got <= out_cap) {
        memcpy(out_buf, raw, got);
        dlen = got;
        rc = 0;
    }

    ea_secure_zero(raw, LHT_EDGE_AUTH_MAX_KEY_FILE_BYTES + 1u);
    free(raw);

    if (rc != 0 || dlen < 32u) {
        ea_secure_zero(out_buf, out_cap);
        return -1;
    }
    *out_len = dlen;
    return 0;
}

static int ea_eval_jwt_rules(lsi_session_t *session, const ea_policy_t *pol,
                             const struct iovec *names, const struct iovec *vals, int hdr_count,
                             int truncated, int *out_any_present, int *out_config_err,
                             char out_sub[LHT_EDGE_JWT_SUB_CAP], char out_matched_hdr[65])
{
    *out_any_present = 0;
    *out_config_err = 0;
    out_sub[0] = '\0';
    out_matched_hdr[0] = '\0';

    uint8_t *secret_buf = (uint8_t *)malloc(LHT_EDGE_AUTH_MAX_KEY_FILE_BYTES);
    if (!secret_buf) {
        *out_config_err = 1;
        return -1;
    }

    int64_t now = (int64_t)time(NULL);
    int matched = 0;
    int saw_bad_header = 0;

    for (size_t i = 0; i < pol->jwt_count; i++) {
        const ea_jwt_entry_t *rule = &pol->jwt_rules[i];
        const uint8_t *raw_val = NULL;
        size_t raw_len = 0;
        int hrc = ea_get_unique_header(names, vals, hdr_count, truncated, rule->header, &raw_val,
                                       &raw_len);
        if (hrc < 0) {
            saw_bad_header = 1;
            *out_any_present = 1;
            continue;
        }
        if (hrc == 0)
            continue;

        *out_any_present = 1;
        const uint8_t *tok_ptr = NULL;
        size_t tok_len = 0;
        int req_bearer = (strcasecmp(rule->header, "Authorization") == 0);
        if (ea_extract_token_from_header(rule->header, raw_val, raw_len, req_bearer, &tok_ptr,
                                         &tok_len) != 0) {
            saw_bad_header = 1;
            continue;
        }

        const uint8_t *key_ptr = rule->eddsa_pub;
        size_t key_len = 32u;
        if (rule->alg_mode == LHT_JWT_ALG_HS256) {
            size_t loaded_len = 0;
            if (ea_load_hs256_secret(session, rule->key_file, secret_buf,
                                     LHT_EDGE_AUTH_MAX_KEY_FILE_BYTES, &loaded_len) != 0) {
                *out_config_err = 1;
                ea_secure_zero(secret_buf, LHT_EDGE_AUTH_MAX_KEY_FILE_BYTES);
                free(secret_buf);
                return -1;
            }
            key_ptr = secret_buf;
            key_len = loaded_len;
        }

        lht_edge_jwt_req_t req;
        memset(&req, 0, sizeof(req));
        req.token_ptr = tok_ptr;
        req.token_len = tok_len;
        req.key_ptr = key_ptr;
        req.key_len = key_len;
        req.iss_ptr = rule->iss[0] ? (const uint8_t *)rule->iss : NULL;
        req.iss_len = strlen(rule->iss);
        req.aud_ptr = rule->aud[0] ? (const uint8_t *)rule->aud : NULL;
        req.aud_len = strlen(rule->aud);
        req.now_unix = now;
        req.leeway_sec = rule->leeway;
        req.alg_mode = rule->alg_mode;

        lht_edge_jwt_res_t res;
        memset(&res, 0, sizeof(res));
        int vrc = lht_edge_jwt_verify(&req, &res);

        if (rule->alg_mode == LHT_JWT_ALG_HS256)
            ea_secure_zero(secret_buf, LHT_EDGE_AUTH_MAX_KEY_FILE_BYTES);

        if (vrc == LHT_RS_OK) {
            matched = 1;
            memcpy(out_sub, res.sub, LHT_EDGE_JWT_SUB_CAP);
            out_sub[LHT_EDGE_JWT_SUB_CAP - 1] = '\0';
            snprintf(out_matched_hdr, 65, "%s", rule->header);
            break;
        }
    }

    ea_secure_zero(secret_buf, LHT_EDGE_AUTH_MAX_KEY_FILE_BYTES);
    free(secret_buf);
    if (matched)
        return 1;
    if (saw_bad_header)
        return -2;
    return 0;
}

int exec_edge_auth(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                   const htaccess_directive_t *directives, const char *uri, int uri_len,
                   const char *decoded_uri, int decoded_len, const char *http_method,
                   const char *scope_path, int eval_if)
{
    if (!session || !directives)
        return LSI_OK;
    if (!edge_auth_tree_has_any(directives))
        return LSI_OK;

    int strip_rc = edge_auth_strip_spoofed_headers(session);
    if (strip_rc != 0) {
        if (rctx)
            rctx->edge_auth_cache_lock = 1;
        ea_fail_resp(session, rctx, (strip_rc == -2) ? 403 : 500,
                     (strip_rc == -2) ? "spoofed-header" : "strip-failed", 0, 0);
        return LSI_ERROR;
    }

    ea_policy_t *pol = (ea_policy_t *)calloc(1, sizeof(*pol));
    if (!pol) {
        ea_fail_resp(session, rctx, 500, "oom", 0, 0);
        return LSI_ERROR;
    }
    snprintf(pol->api_header, sizeof(pol->api_header), "%s", EDGE_AUTH_DEFAULT_API_HDR);

    ea_collect_policy(session, directives, uri ? uri : "/", uri_len, decoded_uri, decoded_len,
                      http_method, eval_if, pol, 0);

    if (pol->invalid_latch || pol->overflow_latch) {
        if (rctx)
            rctx->edge_auth_cache_lock = 1;
        ea_fail_resp(session, rctx, 500, pol->overflow_latch ? "limit-exceeded" : "config-error", 0,
                     0);
        free(pol);
        return LSI_ERROR;
    }

    if (pol->api_count == 0 && pol->jwt_count == 0) {
        free(pol);
        return LSI_OK;
    }

    /* Record Vary header names and lock shared-cache isolation immediately. */
    if (rctx) {
        rctx->edge_auth_cache_lock = 1;
        if (pol->api_count > 0)
            snprintf(rctx->edge_auth_vary_hdr, sizeof(rctx->edge_auth_vary_hdr), "%s",
                     pol->api_header);
        if (pol->jwt_count > 0) {
            rctx->edge_auth_has_jwt = 1;
            rctx->edge_auth_jwt_hdr[0] = '\0';
            int jh_overflow = 0;
            for (size_t i = 0; i < pol->jwt_count; i++) {
                if (ea_append_vary(rctx->edge_auth_jwt_hdr, sizeof(rctx->edge_auth_jwt_hdr),
                                   pol->jwt_rules[i].header) != 0) {
                    jh_overflow = 1;
                    break;
                }
            }
            if (jh_overflow) {
                rctx->edge_auth_jwt_hdr[0] = '*';
                rctx->edge_auth_jwt_hdr[1] = '\0';
            }
        }
    }
    (void)cache_bridge_apply_veto_env(session, 1);

    struct iovec *names = (struct iovec *)calloc(EDGE_AUTH_MAX_REQ_HEADERS, sizeof(struct iovec));
    struct iovec *vals = (struct iovec *)calloc(EDGE_AUTH_MAX_REQ_HEADERS, sizeof(struct iovec));
    if (!names || !vals) {
        free(names);
        free(vals);
        ea_fail_resp(session, rctx, 500, "oom", 0, 0);
        free(pol);
        return LSI_ERROR;
    }

    int hdr_count =
        lsi_session_get_req_headers_all(session, names, vals, EDGE_AUTH_MAX_REQ_HEADERS);
    int truncated = 0;
    if (hdr_count < 0) {
        /* Header table API unavailable: reject fail-closed if oversized or unreadable. */
        hdr_count = 0;
        truncated = 1;
    } else if (hdr_count >= EDGE_AUTH_MAX_REQ_HEADERS) {
        truncated = 1;
    }

    int api_present = 0, api_ok = 0, api_bad_hdr = 0;
    size_t api_matched_idx = 0;
    if (pol->api_count > 0) {
        const uint8_t *raw_val = NULL;
        size_t raw_len = 0;
        int hrc = ea_get_unique_header(names, vals, hdr_count, truncated, pol->api_header, &raw_val,
                                       &raw_len);
        if (hrc < 0) {
            api_present = 1;
            api_bad_hdr = 1;
        } else if (hrc == 1) {
            api_present = 1;
            const uint8_t *tok_ptr = NULL;
            size_t tok_len = 0;
            if (ea_extract_token_from_header(pol->api_header, raw_val, raw_len, 0, &tok_ptr,
                                             &tok_len) != 0) {
                api_bad_hdr = 1;
            } else {
                int vrc = lht_edge_apikey_verify(tok_ptr, tok_len, pol->api_hashes, pol->api_count,
                                                 &api_matched_idx);
                if (vrc == LHT_RS_OK && api_matched_idx < pol->api_count)
                    api_ok = 1;
            }
        }
    }

    int jwt_present = 0, jwt_ok = 0, jwt_cfg_err = 0;
    char jwt_sub[LHT_EDGE_JWT_SUB_CAP];
    char jwt_matched_hdr[65];
    jwt_sub[0] = '\0';
    jwt_matched_hdr[0] = '\0';
    if (pol->jwt_count > 0) {
        int jrc = ea_eval_jwt_rules(session, pol, names, vals, hdr_count, truncated, &jwt_present,
                                    &jwt_cfg_err, jwt_sub, jwt_matched_hdr);
        if (jwt_cfg_err) {
            free(names);
            free(vals);
            ea_fail_resp(session, rctx, 500, "jwt-config-error", 0, 0);
            free(pol);
            return LSI_ERROR;
        }
        if (jrc == 1)
            jwt_ok = 1;
    }

    free(names);
    free(vals);

    /* Unambiguous OR combination rule (Codex P1-7):
     * - Only one mode active -> that mode must pass.
     * - Both active on distinct headers: if BOTH headers are supplied and EITHER
     *   is invalid, fail closed (401) to prevent credential smuggling.
     * - Both active sharing the same header (e.g. Authorization): accept if
     *   either validates; otherwise fail closed (401). */
    int same_hdr = 0;
    if (pol->api_count > 0 && pol->jwt_count > 0) {
        for (size_t i = 0; i < pol->jwt_count; i++) {
            if (strcasecmp(pol->api_header, pol->jwt_rules[i].header) == 0) {
                same_hdr = 1;
                break;
            }
        }
    }

    int allow = 0;
    if (pol->api_count > 0 && pol->jwt_count == 0) {
        allow = api_ok && !api_bad_hdr;
    } else if (pol->api_count == 0 && pol->jwt_count > 0) {
        allow = jwt_ok;
    } else if (same_hdr) {
        allow = api_ok || jwt_ok;
    } else {
        if (api_present && jwt_present)
            allow = api_ok && jwt_ok && !api_bad_hdr;
        else if (api_present)
            allow = api_ok && !api_bad_hdr;
        else if (jwt_present)
            allow = jwt_ok;
        else
            allow = 0;
    }

    if (!allow) {
        ea_fail_resp(session, rctx, 401,
                     (api_bad_hdr || truncated) ? "invalid-header" : "unauthorized",
                     pol->jwt_count > 0, 0);
        free(pol);
        return LSI_ERROR;
    }

    /* Enforce SHM_TBL_AK per-key rate limit if the matched API key specifies rate=<N>/<W>s. */
    if (api_ok) {
        const ea_apikey_entry_t *ent = &pol->api_keys[api_matched_idx];
        if (ent->rate_limit > 0 && ent->rate_window > 0) {
            uint64_t sh = ea_fnv1a64(scope_path ? scope_path : "/");
            char shm_key[72];
            snprintf(shm_key, sizeof(shm_key), "k:%016llx:%s", (unsigned long long)sh,
                     ent->hex_prefix);

            int already_counted = (rctx && rctx->edge_auth_rate_counted &&
                                   strcmp(rctx->edge_auth_rate_key, shm_key) == 0);
            if (!already_counted) {
                time_t now = time(NULL);
                brute_force_record_t rec;
                memset(&rec, 0, sizeof(rec));
                int src = shm_atomic_ak_window_increment(shm_key, now, ent->rate_window, &rec);
                if (src != 0) {
                    ea_fail_resp(session, rctx, 503, "shm-unavailable", 0, 0);
                    free(pol);
                    return LSI_ERROR;
                }
                if (rec.attempt_count > ent->rate_limit) {
                    int retry = ent->rate_window;
                    if (rec.first_attempt > 0 && now >= rec.first_attempt) {
                        int elapsed = (int)(now - rec.first_attempt);
                        retry = (elapsed < ent->rate_window) ? (ent->rate_window - elapsed) : 1;
                    }
                    ea_fail_resp(session, rctx, 429, "ratelimit", 0, retry);
                    free(pol);
                    return LSI_ERROR;
                }
                if (rctx) {
                    rctx->edge_auth_rate_counted = 1;
                    snprintf(rctx->edge_auth_rate_key, sizeof(rctx->edge_auth_rate_key), "%s",
                             shm_key);
                }
            }
        }

        const char *id = ent->label[0] ? ent->label : ent->hex_prefix;
        (void)lsi_session_set_env(session, "LITEHTTPD_EDGE_AUTH_KEY", 23, id, (int)strlen(id));
    }

    if (jwt_ok && jwt_sub[0]) {
        (void)lsi_session_set_env(session, "LITEHTTPD_EDGE_AUTH_SUB", 23, jwt_sub,
                                  (int)strlen(jwt_sub));
    }

    if (rctx && !rctx->edge_auth_pass_counted) {
        LHT_METRICS_INC(edge_auth_pass);
        rctx->edge_auth_pass_counted = 1;
    }

    (void)edge_auth_apply_resp_isolation(session, rctx);
    free(pol);
    return LSI_OK;
}
