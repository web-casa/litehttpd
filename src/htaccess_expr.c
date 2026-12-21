/**
 * htaccess_expr.c - Apache ap_expr expression engine (AST-based)
 *
 * Implements a recursive-descent parser and tree-walking evaluator for
 * Apache-compatible conditional expressions used in <If>/<ElseIf> blocks.
 *
 * Grammar:
 *   expr     -> or_expr
 *   or_expr  -> and_expr ('||' and_expr)*
 *   and_expr -> not_expr ('&&' not_expr)*
 *   not_expr -> '!' not_expr | cmp_expr
 *   cmp_expr -> primary (CMP_OP primary)?
 *   primary  -> '(' expr ')'
 *             | FILE_TEST value
 *             | '-ipmatch' value | '-R' value
 *             | FUNC '(' value ')'
 *             | value
 *   value    -> STRING | VAR | REGEX | INTEGER
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "htaccess_expr.h"
#include "htaccess_cidr.h"
#include "htaccess_client_ip.h"
#include "htaccess_exec_dirindex.h"
#include "litehttpd_rs.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include "htaccess_regex.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

/* Maximum expanded variable length (matches EXPR_MAX_SUBJECT_LEN + NUL so
 * single-variable subjects never silently truncate before regex/comparison). */
#define EXPR_VAR_BUF_SIZE 8193

/* Maximum nesting depth for recursive descent */
#define EXPR_MAX_DEPTH 32

/* Maximum AST nodes allowed in a single expression (flat chain DoS guard) */
#define EXPR_MAX_NODES 256

/* Maximum regex pattern length */
#define EXPR_MAX_REGEX_LEN 512
/* Max length of untrusted subject text matched against a regex (ReDoS guard). */
#define EXPR_MAX_SUBJECT_LEN 8192

static __thread int g_expr_var_overflow = 0;

/* ================================================================== */
/*  Variable expansion: %{VAR} -> value                                */
/* ================================================================== */

/* Normalize a leading-'/' URI path (free of '\0') by rejecting any ".."
 * traversal segment and collapsing duplicate '/' and '.' segments so
 * '//admin.php/extra' and '/./admin.php/extra' resolve identically to
 * '/admin.php/extra' while valid filenames containing '..' (e.g. a..b.php)
 * remain intact. */
static int normalize_expr_uri_path(const char *uri, int plain_len, char *out, size_t out_cap)
{
    if (!uri || plain_len <= 0 || uri[0] != '/' || !out || out_cap < 2)
        return -1;
    size_t pos = 0;
    int i = 0;
    int trailing_slash = (uri[plain_len - 1] == '/');
    while (i < plain_len) {
        while (i < plain_len && uri[i] == '/')
            i++;
        if (i >= plain_len)
            break;
        int seg = i;
        while (i < plain_len && uri[i] != '/')
            i++;
        int slen = i - seg;
        if (slen == 2 && uri[seg] == '.' && uri[seg + 1] == '.')
            return -1;
        if (slen == 1 && uri[seg] == '.') {
            if (i == plain_len)
                trailing_slash = 1;
            continue;
        }
        if (pos + 1 + (size_t)slen + 1 >= out_cap)
            return -1;
        out[pos++] = '/';
        memcpy(out + pos, uri + seg, (size_t)slen);
        pos += (size_t)slen;
    }
    if (pos == 0) {
        out[0] = '/';
        out[1] = '\0';
        return 1;
    }
    if (trailing_slash) {
        if (pos + 2 > out_cap)
            return -1;
        out[pos++] = '/';
    }
    out[pos] = '\0';
    return (int)pos;
}

const char *expr_expand_var(lsi_session_t *session, const char *var_ref)
{
    static __thread char buf[EXPR_VAR_BUF_SIZE];
    g_expr_var_overflow = 0;

    if (!var_ref || !session)
        return "";

    /* Direct string (no variable reference) */
    if (var_ref[0] != '%' || var_ref[1] != '{')
        return var_ref;

    /* Extract variable name from %{NAME} */
    const char *start = var_ref + 2;
    const char *end = strchr(start, '}');
    if (!end || end == start)
        return "";

    size_t name_len = (size_t)(end - start);
    char name[256];
    if (name_len >= sizeof(name))
        return "";
    memcpy(name, start, name_len);
    name[name_len] = '\0';

    int val_len = 0;

    /* Bounded copy helper: fail closed (flag overflow) instead of silently
     * truncating attacker-controlled inputs past EXPR_VAR_BUF_SIZE - 1. */
#define EXPR_COPY_VAL(v, vlen)                                                                     \
    do {                                                                                           \
        if ((v) && (vlen) > 0) {                                                                   \
            if ((vlen) >= (int)EXPR_VAR_BUF_SIZE) {                                                \
                g_expr_var_overflow = 1;                                                           \
                return "";                                                                         \
            }                                                                                      \
            memcpy(buf, (v), (size_t)(vlen));                                                      \
            buf[(vlen)] = '\0';                                                                    \
            return buf;                                                                            \
        }                                                                                          \
        return "";                                                                                 \
    } while (0)

    /* Standard server variables */
    if (strcmp(name, "REQUEST_URI") == 0) {
        const char *v = lsi_session_get_uri(session, &val_len);
        EXPR_COPY_VAL(v, val_len);
    }
    if (strcmp(name, "QUERY_STRING") == 0) {
        const char *v = lsi_session_get_query_string(session, &val_len);
        EXPR_COPY_VAL(v, val_len);
    }
    if (strcmp(name, "REQUEST_METHOD") == 0) {
        const char *v = lsi_session_get_method(session, &val_len);
        EXPR_COPY_VAL(v, val_len);
    }
    if (strcmp(name, "REMOTE_ADDR") == 0) {
        char ip_buf[64];
        int esi_forged = 0;
        const char *v = htaccess_get_effective_remote_addr(session, ip_buf, sizeof(ip_buf),
                                                           &val_len, &esi_forged);
        if (esi_forged) {
            g_expr_var_overflow = 1;
            return "";
        }
        EXPR_COPY_VAL(v, val_len);
    }
    if (strcmp(name, "SERVER_PORT") == 0) {
        const char *v = lsi_session_get_env(session, "SERVER_PORT", 11, &val_len);
        if (v && val_len > 0)
            EXPR_COPY_VAL(v, val_len);
        const char *host = lsi_session_get_req_header_by_name(session, "Host", 4, &val_len);
        if (host && val_len > 0) {
            const char *colon = NULL;
            if (host[0] == '[') {
                const char *rb = (const char *)memchr(host, ']', (size_t)val_len);
                if (rb && (rb + 1) < (host + val_len) && rb[1] == ':')
                    colon = rb + 1;
            } else {
                colon = (const char *)memchr(host, ':', (size_t)val_len);
            }
            if (colon) {
                const char *pstr = colon + 1;
                int plen = (int)((host + val_len) - pstr);
                int all_digits = (plen > 0 && plen <= 5);
                for (int i = 0; all_digits && i < plen; i++) {
                    if (!isdigit((unsigned char)pstr[i]))
                        all_digits = 0;
                }
                if (all_digits)
                    EXPR_COPY_VAL(pstr, plen);
            }
        }
        const char *https = lsi_session_get_env(session, "HTTPS", 5, &val_len);
        if (https && val_len == 2 && strncasecmp(https, "on", 2) == 0)
            return "443";
        return "80";
    }
    if (strcmp(name, "HTTPS") == 0) {
        const char *v = lsi_session_get_env(session, "HTTPS", 5, &val_len);
        EXPR_COPY_VAL(v, val_len);
    }
    if (strcmp(name, "HTTP_HOST") == 0 || strcmp(name, "SERVER_NAME") == 0) {
        const char *v = lsi_session_get_req_header_by_name(session, "Host", 4, &val_len);
        EXPR_COPY_VAL(v, val_len);
    }
    if (strcmp(name, "HTTP_USER_AGENT") == 0) {
        const char *v = lsi_session_get_req_header_by_name(session, "User-Agent", 10, &val_len);
        EXPR_COPY_VAL(v, val_len);
    }
    if (strcmp(name, "HTTP_REFERER") == 0) {
        const char *v = lsi_session_get_req_header_by_name(session, "Referer", 7, &val_len);
        EXPR_COPY_VAL(v, val_len);
    }
    if (strcmp(name, "HTTP_COOKIE") == 0) {
        const char *v = lsi_session_get_req_header_by_name(session, "Cookie", 6, &val_len);
        EXPR_COPY_VAL(v, val_len);
    }
    if (strcmp(name, "HTTP_ACCEPT") == 0) {
        const char *v = lsi_session_get_req_header_by_name(session, "Accept", 6, &val_len);
        EXPR_COPY_VAL(v, val_len);
    }
    if (strcmp(name, "HTTP_ACCEPT_ENCODING") == 0) {
        const char *v =
            lsi_session_get_req_header_by_name(session, "Accept-Encoding", 15, &val_len);
        EXPR_COPY_VAL(v, val_len);
    }
    if (strcmp(name, "HTTP_ACCEPT_LANGUAGE") == 0) {
        const char *v =
            lsi_session_get_req_header_by_name(session, "Accept-Language", 15, &val_len);
        EXPR_COPY_VAL(v, val_len);
    }
    if (strcmp(name, "HTTP_FORWARDED") == 0) {
        const char *v = lsi_session_get_req_header_by_name(session, "Forwarded", 9, &val_len);
        EXPR_COPY_VAL(v, val_len);
    }
    if (strcmp(name, "HTTP_X_FORWARDED_FOR") == 0) {
        const char *v =
            lsi_session_get_req_header_by_name(session, "X-Forwarded-For", 15, &val_len);
        EXPR_COPY_VAL(v, val_len);
    }
    if (strcmp(name, "DOCUMENT_ROOT") == 0) {
        const char *dr = lsi_session_get_doc_root(session, &val_len);
        if (dr && val_len > 0) {
            while (val_len > 1 && dr[val_len - 1] == '/')
                val_len--;
            EXPR_COPY_VAL(dr, val_len);
        }
        return "";
    }
    if (strcmp(name, "REQUEST_SCHEME") == 0) {
        const char *https = lsi_session_get_env(session, "HTTPS", 5, &val_len);
        if (https && val_len == 2 && strncasecmp(https, "on", 2) == 0)
            return "https";
        const char *ev = lsi_session_get_env(session, "REQUEST_SCHEME", 14, &val_len);
        if (ev && val_len > 0)
            EXPR_COPY_VAL(ev, val_len);
        return "http";
    }
    if (strcmp(name, "HTTP_AUTHORIZATION") == 0) {
        const char *v = lsi_session_get_auth_header(session, &val_len);
        if (v && val_len > 0)
            EXPR_COPY_VAL(v, val_len);
        v = lsi_session_get_req_header_by_name(session, "Authorization", 13, &val_len);
        EXPR_COPY_VAL(v, val_len);
    }
    if (strcmp(name, "THE_REQUEST") == 0) {
        const char *ev = lsi_session_get_env(session, "THE_REQUEST", 11, &val_len);
        if (ev && val_len > 0)
            EXPR_COPY_VAL(ev, val_len);
        int m_len = 0, u_len = 0, q_len = 0;
        const char *m = lsi_session_get_method(session, &m_len);
        if (!m || m_len <= 0) {
            m = "GET";
            m_len = 3;
        }
        char org_tmp[2048];
        int org_n = lsi_session_get_org_uri(session, org_tmp, (int)sizeof(org_tmp) - 1);
        const char *u = NULL;
        if (org_n > 0) {
            org_tmp[org_n] = '\0';
            u = org_tmp;
            u_len = org_n;
        } else {
            u = lsi_session_get_uri(session, &u_len);
        }
        if (!u || u_len <= 0) {
            u = "/";
            u_len = 1;
        }
        const char *qs = lsi_session_get_query_string(session, &q_len);
        int has_q_in_u = (memchr(u, '?', (size_t)u_len) != NULL);
        int n = (!has_q_in_u && qs && q_len > 0)
                    ? snprintf(buf, EXPR_VAR_BUF_SIZE, "%.*s %.*s?%.*s HTTP/1.1", m_len, m, u_len,
                               u, q_len, qs)
                    : snprintf(buf, EXPR_VAR_BUF_SIZE, "%.*s %.*s HTTP/1.1", m_len, m, u_len, u);
        if (n > 0 && n < (int)EXPR_VAR_BUF_SIZE)
            return buf;
        g_expr_var_overflow = 1;
        return "";
    }
    if (strcmp(name, "REQUEST_FILENAME") == 0 || strcmp(name, "SCRIPT_FILENAME") == 0) {
        int dr_len = 0, uri_len = 0;
        const char *dr = lsi_session_get_doc_root(session, &dr_len);
        const char *uri = lsi_session_get_uri(session, &uri_len);
        if (!uri || uri_len <= 0)
            return "";
        /* Strip query string if embedded in URI */
        int plain_len = uri_len;
        const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
        if (q)
            plain_len = (int)(q - uri);
        if (plain_len <= 0 || uri[0] != '/' || memchr(uri, '\0', (size_t)plain_len) != NULL)
            return "";
        if ((size_t)plain_len >= EXPR_VAR_BUF_SIZE) {
            g_expr_var_overflow = 1;
            return "";
        }
        static __thread char uri_tmp[EXPR_VAR_BUF_SIZE];
        int norm_len = normalize_expr_uri_path(uri, plain_len, uri_tmp, sizeof(uri_tmp));
        if (norm_len <= 0) {
            g_expr_var_overflow = 1;
            return "";
        }
        int is_script_fn = (strcmp(name, "SCRIPT_FILENAME") == 0);
        if (is_script_fn && dr && dr_len > 0) {
            int script_len = 0;
            if (htaccess_uri_resolves_php_path_info(session, dr, dr_len, uri_tmp, norm_len,
                                                    &script_len) &&
                script_len > 0 && script_len <= norm_len) {
                norm_len = script_len;
                uri_tmp[norm_len] = '\0';
            }
        }
        int mlen = lsi_session_get_file_path_by_uri(session, uri_tmp, norm_len, buf,
                                                    (int)EXPR_VAR_BUF_SIZE);
        if (mlen == -2) {
            if (is_script_fn) {
                int sflen = lsi_session_get_script_filename(session, buf, (int)EXPR_VAR_BUF_SIZE);
                if (sflen > 0)
                    return buf;
                const char *ev = lsi_session_get_env(session, "SCRIPT_FILENAME", 15, &val_len);
                if (ev && val_len > 0)
                    EXPR_COPY_VAL(ev, val_len);
            }
            return "";
        }
        if (mlen >= (int)EXPR_VAR_BUF_SIZE) {
            g_expr_var_overflow = 1;
            return "";
        }
        if (mlen > 0) {
            buf[mlen] = '\0';
            return buf;
        }
        if (dr && dr_len > 0) {
            while (dr_len > 1 && dr[dr_len - 1] == '/')
                dr_len--;
            int n = snprintf(buf, EXPR_VAR_BUF_SIZE, "%.*s%s", dr_len, dr, uri_tmp);
            if (n > 0 && n < (int)EXPR_VAR_BUF_SIZE)
                return buf;
            g_expr_var_overflow = 1;
        }
        return "";
    }

    /* HTTP:header */
    if (strncmp(name, "HTTP:", 5) == 0) {
        const char *hdr_name = name + 5;
        int hdr_len = (int)strlen(hdr_name);
        if (hdr_len == 13 && strncasecmp(hdr_name, "Authorization", 13) == 0) {
            const char *av = lsi_session_get_auth_header(session, &val_len);
            if (av && val_len > 0)
                EXPR_COPY_VAL(av, val_len);
        }
        const char *v = lsi_session_get_req_header_by_name(session, hdr_name, hdr_len, &val_len);
        EXPR_COPY_VAL(v, val_len);
    }

    /* ENV:var */
    if (strncmp(name, "ENV:", 4) == 0) {
        const char *env_name = name + 4;
        int env_len = (int)strlen(env_name);
        const char *v = lsi_session_get_env(session, env_name, env_len, &val_len);
        EXPR_COPY_VAL(v, val_len);
    }

    /* Fallback: try as env var */
    const char *v = lsi_session_get_env(session, name, (int)name_len, &val_len);
    EXPR_COPY_VAL(v, val_len);

    return "";
}

#undef EXPR_COPY_VAL

/* ================================================================== */
/*  Rust ap_expr IR ABI contract & post-order AST materializer         */
/* ================================================================== */

_Static_assert(sizeof(lht_expr_ir_node_t) == 16, "lht_expr_ir_node_t ABI size mismatch");
_Static_assert(offsetof(lht_expr_ir_node_t, kind) == 0, "lht_expr_ir_node_t.kind offset");
_Static_assert(offsetof(lht_expr_ir_node_t, regex_flags) == 1,
               "lht_expr_ir_node_t.regex_flags offset");
_Static_assert(offsetof(lht_expr_ir_node_t, left) == 2, "lht_expr_ir_node_t.left offset");
_Static_assert(offsetof(lht_expr_ir_node_t, right) == 4, "lht_expr_ir_node_t.right offset");
_Static_assert(offsetof(lht_expr_ir_node_t, str_off) == 8, "lht_expr_ir_node_t.str_off offset");
_Static_assert(offsetof(lht_expr_ir_node_t, str_len) == 12, "lht_expr_ir_node_t.str_len offset");
_Static_assert(sizeof(lht_expr_ir_t) <= 16384, "lht_expr_ir_t size sanity cap");
_Static_assert(LHT_EXPR_REGEX_ICASE == HTRE_ICASE, "LHT_EXPR_REGEX_ICASE must equal HTRE_ICASE");
_Static_assert(LHT_EXPR_MAX_DEPTH == EXPR_MAX_DEPTH, "LHT_EXPR_MAX_DEPTH mismatch");
_Static_assert(LHT_EXPR_MAX_NODES == EXPR_MAX_NODES, "LHT_EXPR_MAX_NODES mismatch");

_Static_assert(NODE_STRING == 0, "NODE_STRING ordinal mismatch");
_Static_assert(NODE_VAR == 1, "NODE_VAR ordinal mismatch");
_Static_assert(NODE_REGEX == 2, "NODE_REGEX ordinal mismatch");
_Static_assert(NODE_INTEGER == 3, "NODE_INTEGER ordinal mismatch");
_Static_assert(NODE_CMP_EQ == 4, "NODE_CMP_EQ ordinal mismatch");
_Static_assert(NODE_CMP_NE == 5, "NODE_CMP_NE ordinal mismatch");
_Static_assert(NODE_CMP_LT == 6, "NODE_CMP_LT ordinal mismatch");
_Static_assert(NODE_CMP_GT == 7, "NODE_CMP_GT ordinal mismatch");
_Static_assert(NODE_CMP_LE == 8, "NODE_CMP_LE ordinal mismatch");
_Static_assert(NODE_CMP_GE == 9, "NODE_CMP_GE ordinal mismatch");
_Static_assert(NODE_REGEX_MATCH == 10, "NODE_REGEX_MATCH ordinal mismatch");
_Static_assert(NODE_REGEX_NOMATCH == 11, "NODE_REGEX_NOMATCH ordinal mismatch");
_Static_assert(NODE_INT_EQ == 12, "NODE_INT_EQ ordinal mismatch");
_Static_assert(NODE_INT_NE == 13, "NODE_INT_NE ordinal mismatch");
_Static_assert(NODE_INT_LT == 14, "NODE_INT_LT ordinal mismatch");
_Static_assert(NODE_INT_LE == 15, "NODE_INT_LE ordinal mismatch");
_Static_assert(NODE_INT_GT == 16, "NODE_INT_GT ordinal mismatch");
_Static_assert(NODE_INT_GE == 17, "NODE_INT_GE ordinal mismatch");
_Static_assert(NODE_AND == 18, "NODE_AND ordinal mismatch");
_Static_assert(NODE_OR == 19, "NODE_OR ordinal mismatch");
_Static_assert(NODE_NOT == 20, "NODE_NOT ordinal mismatch");
_Static_assert(NODE_FILE_F == 21, "NODE_FILE_F ordinal mismatch");
_Static_assert(NODE_FILE_D == 22, "NODE_FILE_D ordinal mismatch");
_Static_assert(NODE_FILE_S == 23, "NODE_FILE_S ordinal mismatch");
_Static_assert(NODE_FILE_L == 24, "NODE_FILE_L ordinal mismatch");
_Static_assert(NODE_FILE_E == 25, "NODE_FILE_E ordinal mismatch");
_Static_assert(NODE_IPMATCH == 26, "NODE_IPMATCH ordinal mismatch");
_Static_assert(NODE_FUNC_TOLOWER == 27, "NODE_FUNC_TOLOWER ordinal mismatch");
_Static_assert(NODE_FUNC_TOUPPER == 28, "NODE_FUNC_TOUPPER ordinal mismatch");

/* ================================================================== */
/*  Public parse API                                                   */
/* ================================================================== */

expr_node_t *expr_parse(const char *text)
{
    if (!text || !text[0])
        return NULL;

    size_t len = strlen(text);
    if (len > LHT_EXPR_MAX_INPUT_LEN)
        return NULL;

    /* Heap-allocate flat IR (~12.3 KiB) to stay well below the 8 KB worker stack cap. */
    lht_expr_ir_t *ir = malloc(sizeof(*ir));
    if (!ir)
        return NULL;

    int rc = lht_expr_parse((const uint8_t *)text, len, ir);
    if (rc != LHT_RS_OK || ir->node_count == 0 || ir->node_count > LHT_EXPR_MAX_NODES ||
        ir->root >= ir->node_count || ir->str_used > LHT_EXPR_STR_POOL_CAP) {
        free(ir);
        return NULL;
    }

    expr_node_t **built = calloc(ir->node_count, sizeof(expr_node_t *));
    if (!built) {
        free(ir);
        return NULL;
    }

    int ok = 1;
    for (uint16_t i = 0; i < ir->node_count; i++) {
        const lht_expr_ir_node_t *in = &ir->nodes[i];
        if (in->kind > NODE_FUNC_TOUPPER) {
            ok = 0;
            break;
        }
        /* Post-order invariant: every child index must be < i and owned once. */
        if (in->left != LHT_EXPR_NODE_NONE && (in->left >= i || !built[in->left])) {
            ok = 0;
            break;
        }
        if (in->right != LHT_EXPR_NODE_NONE &&
            (in->right >= i || !built[in->right] || in->right == in->left)) {
            ok = 0;
            break;
        }

        expr_node_t *n = calloc(1, sizeof(expr_node_t));
        if (!n) {
            ok = 0;
            break;
        }
        n->type = (expr_node_type_t)in->kind;
        n->regex_flags = (int)in->regex_flags;

        if (in->kind <= NODE_INTEGER) {
            if (in->str_off > ir->str_used || in->str_len > ir->str_used - in->str_off) {
                free(n);
                ok = 0;
                break;
            }
            n->str_val = malloc((size_t)in->str_len + 1);
            if (!n->str_val) {
                free(n);
                ok = 0;
                break;
            }
            if (in->str_len > 0)
                memcpy(n->str_val, ir->str_pool + in->str_off, in->str_len);
            n->str_val[in->str_len] = '\0';
        }

        if (in->left != LHT_EXPR_NODE_NONE) {
            n->left = built[in->left];
            built[in->left] = NULL;
        }
        if (in->right != LHT_EXPR_NODE_NONE) {
            n->right = built[in->right];
            built[in->right] = NULL;
        }
        built[i] = n;
    }

    expr_node_t *root = NULL;
    if (ok && built[ir->root]) {
        root = built[ir->root];
        built[ir->root] = NULL;
    }
    for (uint16_t i = 0; i < ir->node_count; i++) {
        if (built[i])
            expr_free(built[i]);
    }

    free(built);
    free(ir);
    return root;
}

/* ================================================================== */
/*  Evaluator                                                          */
/* ================================================================== */

/**
 * Get the string value of a leaf node, expanding variables if needed.
 */
static const char *eval_node_str(lsi_session_t *session, const expr_node_t *node)
{
    if (!node)
        return "";

    switch (node->type) {
    case NODE_STRING:
    case NODE_INTEGER:
    case NODE_REGEX:
        return node->str_val ? node->str_val : "";

    case NODE_VAR:
        return expr_expand_var(session, node->str_val);

    case NODE_FUNC_TOLOWER:
    case NODE_FUNC_TOUPPER: {
        const char *inner = eval_node_str(session, node->left);
        if (!inner || !inner[0])
            return "";
        static __thread char func_buf[EXPR_VAR_BUF_SIZE];
        size_t slen = strlen(inner);
        if (slen >= EXPR_VAR_BUF_SIZE) {
            g_expr_var_overflow = 1;
            return "";
        }
        /* Safe whether inner == func_buf (in-place transform) or disjoint:
         * avoids allocating a 4KB stack buffer per recursive frame. */
        for (size_t i = 0; i < slen; i++) {
            unsigned char ch = (unsigned char)inner[i];
            func_buf[i] = (node->type == NODE_FUNC_TOLOWER) ? (char)tolower(ch) : (char)toupper(ch);
        }
        func_buf[slen] = '\0';
        return func_buf;
    }

    default:
        return "";
    }
}

/**
 * Regex match with thread-local cache (honors HTRE_ICASE for /pattern/i).
 */
static int eval_regex_match(const char *subject, const char *pattern, int regex_flags, int negate)
{
    if (!pattern || !pattern[0])
        return -1;
    if (strlen(pattern) > EXPR_MAX_REGEX_LEN)
        return -1;

    if (subject && strlen(subject) > EXPR_MAX_SUBJECT_LEN)
        return -1;

#define EXPR_REGEX_TAG 3
    htre_regex_t *rep = htre_get_cached(EXPR_REGEX_TAG, pattern, regex_flags, NULL, 0);
    if (!rep)
        return -1;

    int rc = htre_exec(rep, subject, 0, NULL);
    if (rc == HTRE_HIT_LIMIT || rc == HTRE_ERROR)
        return -1;
    int match = (rc == HTRE_MATCH);
    return negate ? !match : match;
}

/**
 * Check whether canonical path `target` lies inside canonical `real_root`.
 */
static int expr_path_within_root(const char *target, const char *real_root, size_t rr_len)
{
    if (!target || !real_root || rr_len == 0)
        return 0;
    if (rr_len == 1 && real_root[0] == '/')
        return target[0] == '/';
    return strncmp(target, real_root, rr_len) == 0 &&
           (target[rr_len] == '\0' || target[rr_len] == '/');
}

typedef struct {
    char dr_buf[PATH_MAX];
    char real_root[PATH_MAX];
    char cand[PATH_MAX];
    char parent[PATH_MAX];
    char real_parent[PATH_MAX];
    char final_path[PATH_MAX];
    char real_target[PATH_MAX];
} expr_file_scratch_t;

/**
 * Evaluate a file test (-f/-d/-s/-l/-e) confined strictly within doc_root.
 * Fails closed when doc_root is missing or the resolved path escapes doc_root
 * (blocks arbitrary filesystem existence oracle like -f /etc/shadow).
 * Uses a single heap-allocated scratch struct to keep worker hook stack frames
 * well under 8 KB (AGENTS.md §4.3).
 */
static int eval_file_test(lsi_session_t *session, expr_node_type_t type, const expr_node_t *operand)
{
    if (!session)
        return 0;

    g_expr_var_overflow = 0;
    const char *path_raw = eval_node_str(session, operand);
    if (g_expr_var_overflow)
        return -1;
    if (!path_raw || !path_raw[0])
        return 0;

    int dr_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &dr_len);
    if (!doc_root || dr_len <= 0)
        return 0;

    expr_file_scratch_t *sc = (expr_file_scratch_t *)malloc(sizeof(*sc));
    if (!sc)
        return 0;

    int result = 0;
    if ((size_t)dr_len >= sizeof(sc->dr_buf))
        goto done;
    memcpy(sc->dr_buf, doc_root, (size_t)dr_len);
    sc->dr_buf[dr_len] = '\0';

    if (!realpath(sc->dr_buf, sc->real_root))
        goto done;
    size_t rr_len = strlen(sc->real_root);
    while (rr_len > 1 && sc->real_root[rr_len - 1] == '/')
        sc->real_root[--rr_len] = '\0';

    /* Build candidate path (relative paths resolved against real_root) */
    if (path_raw[0] == '/') {
        int n = snprintf(sc->cand, sizeof(sc->cand), "%s", path_raw);
        if (n <= 0 || (size_t)n >= sizeof(sc->cand))
            goto done;
    } else {
        int n = snprintf(sc->cand, sizeof(sc->cand), "%s/%s", sc->real_root, path_raw);
        if (n <= 0 || (size_t)n >= sizeof(sc->cand))
            goto done;
    }

    struct stat st;
    if (type == NODE_FILE_L) {
        /* For -l (symlink test), resolve parent directory without dereferencing
         * the final component, and verify the parent lies inside real_root. */
        size_t clen = strlen(sc->cand);
        while (clen > 1 && sc->cand[clen - 1] == '/')
            sc->cand[--clen] = '\0';
        char *slash = strrchr(sc->cand, '/');
        if (!slash)
            goto done;
        const char *base = slash + 1;
        if (!base[0] || strcmp(base, ".") == 0 || strcmp(base, "..") == 0)
            goto done;

        if (slash == sc->cand) {
            sc->parent[0] = '/';
            sc->parent[1] = '\0';
        } else {
            size_t plen = (size_t)(slash - sc->cand);
            if (plen >= sizeof(sc->parent))
                goto done;
            memcpy(sc->parent, sc->cand, plen);
            sc->parent[plen] = '\0';
        }
        if (!realpath(sc->parent, sc->real_parent))
            goto done;
        if (!expr_path_within_root(sc->real_parent, sc->real_root, rr_len))
            goto done;

        int fn =
            (strcmp(sc->real_parent, "/") == 0)
                ? snprintf(sc->final_path, sizeof(sc->final_path), "/%s", base)
                : snprintf(sc->final_path, sizeof(sc->final_path), "%s/%s", sc->real_parent, base);
        if (fn <= 0 || (size_t)fn >= sizeof(sc->final_path))
            goto done;
        if (lstat(sc->final_path, &st) != 0)
            goto done;
        result = S_ISLNK(st.st_mode) ? 1 : 0;
        goto done;
    }

    if (!realpath(sc->cand, sc->real_target))
        goto done;
    if (!expr_path_within_root(sc->real_target, sc->real_root, rr_len))
        goto done;

    if (stat(sc->real_target, &st) != 0)
        goto done;

    switch (type) {
    case NODE_FILE_F:
        result = S_ISREG(st.st_mode) ? 1 : 0;
        break;
    case NODE_FILE_D:
        result = S_ISDIR(st.st_mode) ? 1 : 0;
        break;
    case NODE_FILE_S:
        result = (S_ISREG(st.st_mode) && st.st_size > 0) ? 1 : 0;
        break;
    case NODE_FILE_E:
        result = 1; /* stat succeeded, file exists */
        break;
    default:
        result = 0;
        break;
    }

done:
    free(sc);
    return result;
}

/**
 * Evaluate -ipmatch / -R.
 * Unary form: -ipmatch 'cidr' (matches REMOTE_ADDR against cidr)
 * Binary form: value -ipmatch 'cidr' (matches value against cidr)
 */
static int eval_ipmatch(lsi_session_t *session, const expr_node_t *node)
{
    const char *cidr_str = NULL;
    const char *ip_str = NULL;
    char *ip_dup = NULL; /* non-NULL when we own the ip_str memory */

    if (node->right) {
        /* Binary form: left -ipmatch right */
        g_expr_var_overflow = 0;
        const char *ip_raw = eval_node_str(session, node->left);
        if (g_expr_var_overflow)
            return -1;
        ip_dup = ip_raw ? strdup(ip_raw) : NULL;
        if (ip_raw && !ip_dup)
            return -1;
        g_expr_var_overflow = 0;
        cidr_str = eval_node_str(session, node->right);
        if (g_expr_var_overflow) {
            free(ip_dup);
            return -1;
        }
        ip_str = ip_dup;
    } else {
        /* Unary form: -ipmatch cidr (use REMOTE_ADDR with bounded length) */
        g_expr_var_overflow = 0;
        cidr_str = eval_node_str(session, node->left);
        if (g_expr_var_overflow)
            return -1;
        if (session) {
            char ip_buf[64];
            int len = 0;
            int esi_forged = 0;
            const char *raw = htaccess_get_effective_remote_addr(session, ip_buf, sizeof(ip_buf),
                                                                 &len, &esi_forged);
            if (esi_forged)
                return -1;
            if (raw && len > 0) {
                ip_dup = strndup(raw, (size_t)len);
                ip_str = ip_dup;
            }
        }
    }

    if (!cidr_str || !cidr_str[0] || !ip_str || !ip_str[0]) {
        free(ip_dup);
        return 0;
    }

    /* Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:10.0.0.1 -> 10.0.0.1)
     * so IPv4 CIDR rules cannot be bypassed on dual-stack sockets. */
    char unwrapped_ip[64];
    const char *norm_ip = (cidr_normalize_ip(ip_str, unwrapped_ip, sizeof(unwrapped_ip)) == 0)
                              ? unwrapped_ip
                              : ip_str;

    int result = 0;

    /* Try IPv6 first, then IPv4 */
    cidr_v6_t cidr6;
    if (cidr_v6_parse(cidr_str, &cidr6) == 0) {
        uint8_t addr6[16];
        if (ip_parse_v6(ip_str, addr6) == 0) {
            result = cidr_v6_match(&cidr6, addr6);
            free(ip_dup);
            return result;
        }
    }

    cidr_v4_t cidr4;
    if (cidr_parse(cidr_str, &cidr4) == 0) {
        uint32_t ip;
        if (ip_parse(norm_ip, &ip) == 0) {
            result = cidr_match(&cidr4, ip);
            free(ip_dup);
            return result;
        }
    }

    free(ip_dup);
    return 0;
}

int expr_eval(lsi_session_t *session, const expr_node_t *node)
{
    if (!node)
        return 0;

    switch (node->type) {

    /* --- Boolean operators with short-circuit & error propagation --- */
    case NODE_AND: {
        int left = expr_eval(session, node->left);
        if (left < 0)
            return -1;
        if (!left)
            return 0; /* Short-circuit: left is false */
        int right = expr_eval(session, node->right);
        if (right < 0)
            return -1;
        return right ? 1 : 0;
    }
    case NODE_OR: {
        int left = expr_eval(session, node->left);
        if (left < 0)
            return -1;
        if (left > 0)
            return 1; /* Short-circuit: left is true */
        int right = expr_eval(session, node->right);
        if (right < 0)
            return -1;
        return right ? 1 : 0;
    }
    case NODE_NOT: {
        int inner = expr_eval(session, node->left);
        if (inner < 0)
            return -1;
        return inner ? 0 : 1;
    }

    /* --- File tests --- */
    case NODE_FILE_F:
    case NODE_FILE_D:
    case NODE_FILE_S:
    case NODE_FILE_L:
    case NODE_FILE_E:
        return eval_file_test(session, node->type, node->left);

    /* --- IP match --- */
    case NODE_IPMATCH:
        return eval_ipmatch(session, node);

    /* --- String comparisons --- */
    /* Note: eval_node_str() may return a static TLS buffer, so we must
       strdup the left value before evaluating the right to avoid aliasing. */
    case NODE_CMP_EQ: {
        g_expr_var_overflow = 0;
        const char *l_raw = eval_node_str(session, node->left);
        if (g_expr_var_overflow)
            return -1;
        char *l = l_raw ? strdup(l_raw) : NULL;
        if (l_raw && !l)
            return -1;
        g_expr_var_overflow = 0;
        const char *r = eval_node_str(session, node->right);
        if (g_expr_var_overflow) {
            free(l);
            return -1;
        }
        int result = (l && r) ? (strcmp(l, r) == 0) : (l == NULL && (r == NULL || r[0] == '\0'));
        free(l);
        return result ? 1 : 0;
    }
    case NODE_CMP_NE: {
        g_expr_var_overflow = 0;
        const char *l_raw = eval_node_str(session, node->left);
        if (g_expr_var_overflow)
            return -1;
        char *l = l_raw ? strdup(l_raw) : NULL;
        if (l_raw && !l)
            return -1;
        g_expr_var_overflow = 0;
        const char *r = eval_node_str(session, node->right);
        if (g_expr_var_overflow) {
            free(l);
            return -1;
        }
        int result = (l && r) ? (strcmp(l, r) != 0) : !(l == NULL && (r == NULL || r[0] == '\0'));
        free(l);
        return result ? 1 : 0;
    }
    case NODE_CMP_LT: {
        g_expr_var_overflow = 0;
        const char *l_raw = eval_node_str(session, node->left);
        if (g_expr_var_overflow)
            return -1;
        char *l = l_raw ? strdup(l_raw) : NULL;
        if (l_raw && !l)
            return -1;
        g_expr_var_overflow = 0;
        const char *r = eval_node_str(session, node->right);
        if (g_expr_var_overflow) {
            free(l);
            return -1;
        }
        int result = (l && r) ? (strcmp(l, r) < 0) : 0;
        free(l);
        return result ? 1 : 0;
    }
    case NODE_CMP_GT: {
        g_expr_var_overflow = 0;
        const char *l_raw = eval_node_str(session, node->left);
        if (g_expr_var_overflow)
            return -1;
        char *l = l_raw ? strdup(l_raw) : NULL;
        if (l_raw && !l)
            return -1;
        g_expr_var_overflow = 0;
        const char *r = eval_node_str(session, node->right);
        if (g_expr_var_overflow) {
            free(l);
            return -1;
        }
        int result = (l && r) ? (strcmp(l, r) > 0) : 0;
        free(l);
        return result ? 1 : 0;
    }
    case NODE_CMP_LE: {
        g_expr_var_overflow = 0;
        const char *l_raw = eval_node_str(session, node->left);
        if (g_expr_var_overflow)
            return -1;
        char *l = l_raw ? strdup(l_raw) : NULL;
        if (l_raw && !l)
            return -1;
        g_expr_var_overflow = 0;
        const char *r = eval_node_str(session, node->right);
        if (g_expr_var_overflow) {
            free(l);
            return -1;
        }
        int result = (l && r) ? (strcmp(l, r) <= 0) : 0;
        free(l);
        return result ? 1 : 0;
    }
    case NODE_CMP_GE: {
        g_expr_var_overflow = 0;
        const char *l_raw = eval_node_str(session, node->left);
        if (g_expr_var_overflow)
            return -1;
        char *l = l_raw ? strdup(l_raw) : NULL;
        if (l_raw && !l)
            return -1;
        g_expr_var_overflow = 0;
        const char *r = eval_node_str(session, node->right);
        if (g_expr_var_overflow) {
            free(l);
            return -1;
        }
        int result = (l && r) ? (strcmp(l, r) >= 0) : 0;
        free(l);
        return result ? 1 : 0;
    }

    /* --- Regex comparisons --- */
    case NODE_REGEX_MATCH: {
        g_expr_var_overflow = 0;
        const char *l_raw = eval_node_str(session, node->left);
        if (g_expr_var_overflow)
            return -1;
        char *l = l_raw ? strdup(l_raw) : NULL;
        if (l_raw && !l)
            return -1;
        g_expr_var_overflow = 0;
        const char *r = eval_node_str(session, node->right);
        if (g_expr_var_overflow) {
            free(l);
            return -1;
        }
        int rflags =
            (node->right && node->right->type == NODE_REGEX) ? node->right->regex_flags : 0;
        int result = (l && r) ? eval_regex_match(l, r, rflags, 0) : -1;
        free(l);
        return result;
    }
    case NODE_REGEX_NOMATCH: {
        g_expr_var_overflow = 0;
        const char *l_raw = eval_node_str(session, node->left);
        if (g_expr_var_overflow)
            return -1;
        char *l = l_raw ? strdup(l_raw) : NULL;
        if (l_raw && !l)
            return -1;
        g_expr_var_overflow = 0;
        const char *r = eval_node_str(session, node->right);
        if (g_expr_var_overflow) {
            free(l);
            return -1;
        }
        int rflags =
            (node->right && node->right->type == NODE_REGEX) ? node->right->regex_flags : 0;
        int result = (l && r) ? eval_regex_match(l, r, rflags, 1) : -1;
        free(l);
        return result;
    }

    /* --- Integer comparisons --- */
    case NODE_INT_EQ:
    case NODE_INT_NE:
    case NODE_INT_LT:
    case NODE_INT_LE:
    case NODE_INT_GT:
    case NODE_INT_GE: {
        g_expr_var_overflow = 0;
        const char *l_raw = eval_node_str(session, node->left);
        if (g_expr_var_overflow)
            return -1;
        char *ls = l_raw ? strdup(l_raw) : NULL;
        if (l_raw && !ls)
            return -1;
        g_expr_var_overflow = 0;
        const char *rs = eval_node_str(session, node->right);
        if (g_expr_var_overflow) {
            free(ls);
            return -1;
        }
        if (!ls || !ls[0] || !rs || !rs[0]) {
            free(ls);
            return 0;
        }
        char *endp = NULL;
        errno = 0;
        long lv = strtol(ls, &endp, 10);
        if (errno || endp == ls || *endp != '\0') {
            free(ls);
            return 0;
        }
        errno = 0;
        long rv = strtol(rs, &endp, 10);
        if (errno || endp == rs || *endp != '\0') {
            free(ls);
            return 0;
        }
        free(ls);
        switch (node->type) {
        case NODE_INT_EQ:
            return (lv == rv) ? 1 : 0;
        case NODE_INT_NE:
            return (lv != rv) ? 1 : 0;
        case NODE_INT_LT:
            return (lv < rv) ? 1 : 0;
        case NODE_INT_LE:
            return (lv <= rv) ? 1 : 0;
        case NODE_INT_GT:
            return (lv > rv) ? 1 : 0;
        case NODE_INT_GE:
            return (lv >= rv) ? 1 : 0;
        default:
            return 0;
        }
    }

    /* --- Leaf nodes: truthiness check --- */
    case NODE_STRING:
    case NODE_INTEGER:
        return (node->str_val && node->str_val[0] && strcmp(node->str_val, "0") != 0 &&
                strcasecmp(node->str_val, "false") != 0)
                   ? 1
                   : 0;

    case NODE_VAR: {
        g_expr_var_overflow = 0;
        const char *val = expr_expand_var(session, node->str_val);
        if (g_expr_var_overflow)
            return -1;
        return (val && val[0]) ? 1 : 0;
    }

    /* --- Function calls return truthiness of result --- */
    case NODE_FUNC_TOLOWER:
    case NODE_FUNC_TOUPPER: {
        g_expr_var_overflow = 0;
        const char *val = eval_node_str(session, node);
        if (g_expr_var_overflow)
            return -1;
        return (val && val[0]) ? 1 : 0;
    }

    default:
        return 0;
    }
}

/* ================================================================== */
/*  Deep copy                                                          */
/* ================================================================== */

expr_node_t *expr_clone(const expr_node_t *node)
{
    if (!node)
        return NULL;

    expr_node_t *n = calloc(1, sizeof(expr_node_t));
    if (!n)
        return NULL;

    n->type = node->type;
    n->regex_flags = node->regex_flags;
    if (node->str_val) {
        n->str_val = strdup(node->str_val);
        if (!n->str_val) {
            free(n);
            return NULL;
        }
    }
    if (node->left) {
        n->left = expr_clone(node->left);
        if (!n->left) {
            free(n->str_val);
            free(n);
            return NULL;
        }
    }
    if (node->right) {
        n->right = expr_clone(node->right);
        if (!n->right) {
            expr_free(n);
            return NULL;
        }
    }

    return n;
}

/* ================================================================== */
/*  AST -> text printer                                                */
/* ================================================================== */

/**
 * Internal: append AST node as text to a dynamically growing buffer.
 * Returns 0 on success, -1 on error.
 */
typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} expr_strbuf_t;

static int esb_ensure(expr_strbuf_t *sb, size_t extra)
{
    if (extra > SIZE_MAX - sb->len - 1)
        return -1;
    size_t needed = sb->len + extra + 1;
    if (needed <= sb->cap)
        return 0;
    size_t nc = (sb->cap <= SIZE_MAX / 2) ? sb->cap * 2 : needed;
    if (nc < needed)
        nc = needed;
    char *tmp = realloc(sb->buf, nc);
    if (!tmp)
        return -1;
    sb->buf = tmp;
    sb->cap = nc;
    return 0;
}

static int esb_append(expr_strbuf_t *sb, const char *s)
{
    size_t slen = strlen(s);
    if (esb_ensure(sb, slen) != 0)
        return -1;
    memcpy(sb->buf + sb->len, s, slen);
    sb->len += slen;
    sb->buf[sb->len] = '\0';
    return 0;
}

/**
 * Check if a node needs parentheses when it's a child of a parent with
 * given precedence. Returns 1 if parens needed.
 */
static int needs_parens(const expr_node_t *node, const expr_node_t *parent)
{
    if (!node || !parent)
        return 0;

    /* AND child of OR needs parens */
    if (parent->type == NODE_OR && node->type == NODE_AND)
        return 0; /* actually AND binds tighter */
    /* OR child of AND needs parens */
    if (parent->type == NODE_AND && node->type == NODE_OR)
        return 1;

    return 0;
}

static int expr_to_string_r(expr_strbuf_t *sb, const expr_node_t *node, const expr_node_t *parent)
{
    if (!node)
        return 0;

    switch (node->type) {
    case NODE_STRING:
        if (esb_append(sb, "'") != 0)
            return -1;
        if (node->str_val && esb_append(sb, node->str_val) != 0)
            return -1;
        if (esb_append(sb, "'") != 0)
            return -1;
        return 0;

    case NODE_VAR:
        if (node->str_val && esb_append(sb, node->str_val) != 0)
            return -1;
        return 0;

    case NODE_REGEX:
        if (esb_append(sb, "/") != 0)
            return -1;
        if (node->str_val && esb_append(sb, node->str_val) != 0)
            return -1;
        if (esb_append(sb, "/") != 0)
            return -1;
        if ((node->regex_flags & HTRE_ICASE) && esb_append(sb, "i") != 0)
            return -1;
        return 0;

    case NODE_INTEGER:
        if (node->str_val && esb_append(sb, node->str_val) != 0)
            return -1;
        return 0;

    case NODE_NOT:
        if (esb_append(sb, "!") != 0)
            return -1;
        /* If child is a complex expression, add parens */
        if (node->left && (node->left->type == NODE_AND || node->left->type == NODE_OR ||
                           (node->left->type >= NODE_CMP_EQ && node->left->type <= NODE_INT_GE))) {
            if (esb_append(sb, "(") != 0)
                return -1;
            if (expr_to_string_r(sb, node->left, node) != 0)
                return -1;
            if (esb_append(sb, ")") != 0)
                return -1;
        } else {
            if (expr_to_string_r(sb, node->left, node) != 0)
                return -1;
        }
        return 0;

    case NODE_AND:
    case NODE_OR: {
        int paren = needs_parens(node, parent);
        if (paren && esb_append(sb, "(") != 0)
            return -1;
        if (expr_to_string_r(sb, node->left, node) != 0)
            return -1;
        if (esb_append(sb, (node->type == NODE_AND) ? " && " : " || ") != 0)
            return -1;
        if (expr_to_string_r(sb, node->right, node) != 0)
            return -1;
        if (paren && esb_append(sb, ")") != 0)
            return -1;
        return 0;
    }

    /* Binary comparisons */
    case NODE_CMP_EQ:
    case NODE_CMP_NE:
    case NODE_CMP_LT:
    case NODE_CMP_GT:
    case NODE_CMP_LE:
    case NODE_CMP_GE:
    case NODE_REGEX_MATCH:
    case NODE_REGEX_NOMATCH:
    case NODE_INT_EQ:
    case NODE_INT_NE:
    case NODE_INT_LT:
    case NODE_INT_LE:
    case NODE_INT_GT:
    case NODE_INT_GE: {
        if (expr_to_string_r(sb, node->left, node) != 0)
            return -1;
        const char *op = "";
        switch (node->type) {
        case NODE_CMP_EQ:
            op = " == ";
            break;
        case NODE_CMP_NE:
            op = " != ";
            break;
        case NODE_CMP_LT:
            op = " < ";
            break;
        case NODE_CMP_GT:
            op = " > ";
            break;
        case NODE_CMP_LE:
            op = " <= ";
            break;
        case NODE_CMP_GE:
            op = " >= ";
            break;
        case NODE_REGEX_MATCH:
            op = " =~ ";
            break;
        case NODE_REGEX_NOMATCH:
            op = " !~ ";
            break;
        case NODE_INT_EQ:
            op = " -eq ";
            break;
        case NODE_INT_NE:
            op = " -ne ";
            break;
        case NODE_INT_LT:
            op = " -lt ";
            break;
        case NODE_INT_LE:
            op = " -le ";
            break;
        case NODE_INT_GT:
            op = " -gt ";
            break;
        case NODE_INT_GE:
            op = " -ge ";
            break;
        default:
            break;
        }
        if (esb_append(sb, op) != 0)
            return -1;
        if (expr_to_string_r(sb, node->right, node) != 0)
            return -1;
        return 0;
    }

    /* File tests */
    case NODE_FILE_F:
        if (esb_append(sb, "-f ") != 0)
            return -1;
        return expr_to_string_r(sb, node->left, node);
    case NODE_FILE_D:
        if (esb_append(sb, "-d ") != 0)
            return -1;
        return expr_to_string_r(sb, node->left, node);
    case NODE_FILE_S:
        if (esb_append(sb, "-s ") != 0)
            return -1;
        return expr_to_string_r(sb, node->left, node);
    case NODE_FILE_L:
        if (esb_append(sb, "-l ") != 0)
            return -1;
        return expr_to_string_r(sb, node->left, node);
    case NODE_FILE_E:
        if (esb_append(sb, "-e ") != 0)
            return -1;
        return expr_to_string_r(sb, node->left, node);

    /* IP match */
    case NODE_IPMATCH:
        if (node->right) {
            /* Binary: left -ipmatch right */
            if (expr_to_string_r(sb, node->left, node) != 0)
                return -1;
            if (esb_append(sb, " -ipmatch ") != 0)
                return -1;
            return expr_to_string_r(sb, node->right, node);
        }
        if (esb_append(sb, "-ipmatch ") != 0)
            return -1;
        return expr_to_string_r(sb, node->left, node);

    /* Function calls */
    case NODE_FUNC_TOLOWER:
        if (esb_append(sb, "tolower(") != 0)
            return -1;
        if (expr_to_string_r(sb, node->left, node) != 0)
            return -1;
        return esb_append(sb, ")");

    case NODE_FUNC_TOUPPER:
        if (esb_append(sb, "toupper(") != 0)
            return -1;
        if (expr_to_string_r(sb, node->left, node) != 0)
            return -1;
        return esb_append(sb, ")");

    default:
        return 0;
    }
}

char *expr_to_string(const expr_node_t *node)
{
    if (!node)
        return NULL;

    expr_strbuf_t sb;
    sb.cap = 256;
    sb.len = 0;
    sb.buf = malloc(sb.cap);
    if (!sb.buf)
        return NULL;
    sb.buf[0] = '\0';

    if (expr_to_string_r(&sb, node, NULL) != 0) {
        free(sb.buf);
        return NULL;
    }

    return sb.buf;
}

/* ================================================================== */
/*  Free                                                               */
/* ================================================================== */

void expr_free(expr_node_t *node)
{
    if (!node)
        return;
    expr_free(node->left);
    expr_free(node->right);
    free(node->str_val);
    free(node);
}
