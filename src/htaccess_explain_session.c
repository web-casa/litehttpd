/**
 * htaccess_explain_session.c - Pure-C11 in-memory LSIAPI session backend
 *
 * Linked ONLY into litehttpd-explain (and explain unit tests) to execute the
 * exact compiled C11/Rust directive executors offline without OLS, SHM, or
 * network side effects.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "htaccess_explain.h"
#include "htaccess_req_ctx.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

#define EXPLAIN_MAX_LOGS 256

struct explain_session {
    char *uri;
    char *org_uri;
    char *query_string;
    char *method;
    char *client_ip;
    char *doc_root;
    char *auth_header;
    char *www_authenticate;
    char *content_type;
    char *resp_body;
    char *req_hdr_join_buf;
    char *resp_hdr_join_buf;
    int status_code;
    int ended;
    int rewritten;
    explain_kv_t *req_headers;
    explain_kv_t *resp_headers;
    explain_kv_t *env_vars;
    explain_kv_t *php_inis;
    explain_kv_t *dir_options;
    explain_log_t *logs_head;
    explain_log_t *logs_tail;
    int log_count;
    htaccess_req_ctx_t *req_ctx;
};

/* Global fallback log collector when lsi_log is called with session == NULL */
static explain_session_t *g_active_explain_session = NULL;

static void kv_list_free(explain_kv_t *head)
{
    while (head) {
        explain_kv_t *next = head->next;
        free(head->name);
        free(head->value);
        free(head);
        head = next;
    }
}

static void log_list_free(explain_log_t *head)
{
    while (head) {
        explain_log_t *next = head->next;
        free(head->message);
        free(head);
        head = next;
    }
}

static char *dup_slice(const char *s, int len)
{
    if (!s || len < 0)
        return strdup("");
    char *out = (char *)malloc((size_t)len + 1);
    if (!out)
        return NULL;
    if (len > 0)
        memcpy(out, s, (size_t)len);
    out[len] = '\0';
    return out;
}

static int kv_set_replace(explain_kv_t **head, const char *name, const char *val, int meta,
                          int case_insensitive)
{
    if (!head || !name)
        return -1;
    explain_kv_t *prev = NULL;
    explain_kv_t *cur = *head;
    explain_kv_t *first_match = NULL;

    while (cur) {
        int match =
            case_insensitive ? (strcasecmp(cur->name, name) == 0) : (strcmp(cur->name, name) == 0);
        if (match) {
            if (!first_match) {
                char *nv = strdup(val ? val : "");
                if (!nv)
                    return -1;
                free(cur->value);
                cur->value = nv;
                cur->meta = meta;
                first_match = cur;
                prev = cur;
                cur = cur->next;
            } else {
                explain_kv_t *drop = cur;
                cur = cur->next;
                if (prev)
                    prev->next = cur;
                else
                    *head = cur;
                free(drop->name);
                free(drop->value);
                free(drop);
            }
        } else {
            prev = cur;
            cur = cur->next;
        }
    }

    if (first_match)
        return 0;

    explain_kv_t *node = (explain_kv_t *)calloc(1, sizeof(*node));
    if (!node)
        return -1;
    node->name = strdup(name);
    node->value = strdup(val ? val : "");
    node->meta = meta;
    if (!node->name || !node->value) {
        free(node->name);
        free(node->value);
        free(node);
        return -1;
    }
    if (!*head) {
        *head = node;
    } else {
        explain_kv_t *t = *head;
        while (t->next)
            t = t->next;
        t->next = node;
    }
    return 0;
}

static int kv_add_node(explain_kv_t **head, const char *name, const char *val, int meta)
{
    if (!head || !name)
        return -1;
    explain_kv_t *node = (explain_kv_t *)calloc(1, sizeof(*node));
    if (!node)
        return -1;
    node->name = strdup(name);
    node->value = strdup(val ? val : "");
    node->meta = meta;
    if (!node->name || !node->value) {
        free(node->name);
        free(node->value);
        free(node);
        return -1;
    }
    if (!*head) {
        *head = node;
    } else {
        explain_kv_t *t = *head;
        while (t->next)
            t = t->next;
        t->next = node;
    }
    return 0;
}

static void kv_remove_all(explain_kv_t **head, const char *name, int case_insensitive)
{
    if (!head || !name)
        return;
    explain_kv_t *prev = NULL;
    explain_kv_t *cur = *head;
    while (cur) {
        int match =
            case_insensitive ? (strcasecmp(cur->name, name) == 0) : (strcmp(cur->name, name) == 0);
        if (match) {
            explain_kv_t *drop = cur;
            cur = cur->next;
            if (prev)
                prev->next = cur;
            else
                *head = cur;
            free(drop->name);
            free(drop->value);
            free(drop);
        } else {
            prev = cur;
            cur = cur->next;
        }
    }
}

static explain_kv_t *kv_find(explain_kv_t *head, const char *name, int name_len,
                             int case_insensitive)
{
    if (!name || name_len <= 0)
        return NULL;
    for (explain_kv_t *cur = head; cur; cur = cur->next) {
        size_t clen = strlen(cur->name);
        if (clen != (size_t)name_len)
            continue;
        int eq = case_insensitive ? (strncasecmp(cur->name, name, clen) == 0)
                                  : (memcmp(cur->name, name, clen) == 0);
        if (eq)
            return cur;
    }
    return NULL;
}

static int replace_str(char **dst, const char *val)
{
    char *cp = strdup(val ? val : "");
    if (!cp)
        return -1;
    free(*dst);
    *dst = cp;
    return 0;
}

static int replace_str_n(char **dst, const char *val, int len)
{
    char *cp = dup_slice(val, len);
    if (!cp)
        return -1;
    free(*dst);
    *dst = cp;
    return 0;
}

/* ------------------------------------------------------------------ */
/*  Lifecycle & configuration API                                      */
/* ------------------------------------------------------------------ */

explain_session_t *explain_session_create(void)
{
    explain_session_t *es = (explain_session_t *)calloc(1, sizeof(*es));
    if (!es)
        return NULL;
    es->uri = strdup("/");
    es->query_string = strdup("");
    es->method = strdup("GET");
    es->client_ip = strdup("127.0.0.1");
    es->doc_root = strdup("");
    es->status_code = 200;
    if (!es->uri || !es->query_string || !es->method || !es->client_ip || !es->doc_root) {
        explain_session_destroy(es);
        return NULL;
    }
    g_active_explain_session = es;
    return es;
}

void explain_session_destroy(explain_session_t *es)
{
    if (!es)
        return;
    if (g_active_explain_session == es)
        g_active_explain_session = NULL;
    free(es->uri);
    free(es->org_uri);
    free(es->query_string);
    free(es->method);
    free(es->client_ip);
    free(es->doc_root);
    free(es->auth_header);
    free(es->www_authenticate);
    free(es->content_type);
    free(es->resp_body);
    free(es->req_hdr_join_buf);
    free(es->resp_hdr_join_buf);
    kv_list_free(es->req_headers);
    kv_list_free(es->resp_headers);
    kv_list_free(es->env_vars);
    kv_list_free(es->php_inis);
    kv_list_free(es->dir_options);
    log_list_free(es->logs_head);
    if (es->req_ctx) {
        htaccess_hdr_shadow_reset(&es->req_ctx->hdr_shadow);
        htaccess_env_snap_free_list(&es->req_ctx->setenvif_snaps);
        free(es->req_ctx);
        es->req_ctx = NULL;
    }
    free(es);
}

void htaccess_hdr_shadow_reset(htaccess_hdr_shadow_t *shadow)
{
    if (!shadow)
        return;
    for (int i = 0; i < shadow->count && i < HTACCESS_HDR_SHADOW_SLOTS; i++) {
        free(shadow->entries[i].name);
        free(shadow->entries[i].value);
        shadow->entries[i].name = NULL;
        shadow->entries[i].value = NULL;
        shadow->entries[i].name_len = 0;
        shadow->entries[i].val_len = 0;
    }
    shadow->count = 0;
}

htaccess_req_ctx_t *htaccess_req_ctx_get(lsi_session_t *session, int create_if_missing)
{
    explain_session_t *es = (explain_session_t *)session;
    if (!es)
        return NULL;
    if (!es->req_ctx && create_if_missing)
        es->req_ctx = (htaccess_req_ctx_t *)calloc(1, sizeof(*es->req_ctx));
    return es->req_ctx;
}

lsi_session_t *explain_session_handle(explain_session_t *es)
{
    return (lsi_session_t *)es;
}

int explain_session_set_uri(explain_session_t *es, const char *uri)
{
    return es ? replace_str(&es->uri, uri) : -1;
}

int explain_session_set_org_uri(explain_session_t *es, const char *org_uri)
{
    return es ? replace_str(&es->org_uri, org_uri) : -1;
}

int explain_session_set_query_string(explain_session_t *es, const char *qs)
{
    return es ? replace_str(&es->query_string, qs) : -1;
}

int explain_session_set_method(explain_session_t *es, const char *method)
{
    return es ? replace_str(&es->method, method) : -1;
}

int explain_session_set_client_ip(explain_session_t *es, const char *ip)
{
    return es ? replace_str(&es->client_ip, ip) : -1;
}

int explain_session_set_doc_root(explain_session_t *es, const char *doc_root)
{
    return es ? replace_str(&es->doc_root, doc_root) : -1;
}

int explain_session_set_https(explain_session_t *es, int enabled)
{
    if (!es)
        return -1;
    if (enabled) {
        if (kv_set_replace(&es->env_vars, "HTTPS", "on", 0, 0) != 0)
            return -1;
        return kv_set_replace(&es->env_vars, "SERVER_PORT", "443", 0, 0);
    }
    kv_remove_all(&es->env_vars, "HTTPS", 0);
    return 0;
}

int explain_session_set_auth_header(explain_session_t *es, const char *auth_val)
{
    if (!es)
        return -1;
    if (replace_str(&es->auth_header, auth_val) != 0)
        return -1;
    /* Keep redacted copy in req_headers so %{HTTP:Authorization} exists without leaking secret */
    return kv_set_replace(&es->req_headers, "Authorization", auth_val, 0, 1);
}

int explain_session_add_req_header(explain_session_t *es, const char *name, const char *val)
{
    if (!es || !name)
        return -1;
    if (strcasecmp(name, "Authorization") == 0) {
        if (replace_str(&es->auth_header, val) != 0)
            return -1;
    }
    return kv_set_replace(&es->req_headers, name, val, 0, 1);
}

int explain_session_append_req_header(explain_session_t *es, const char *name, const char *val)
{
    if (!es || !name)
        return -1;
    if (strcasecmp(name, "Authorization") == 0) {
        if (replace_str(&es->auth_header, val) != 0)
            return -1;
    }
    return kv_add_node(&es->req_headers, name, val, 0);
}

int explain_session_set_env_var(explain_session_t *es, const char *name, const char *val)
{
    if (!es || !name)
        return -1;
    return kv_set_replace(&es->env_vars, name, val, 0, 0);
}

int explain_session_get_status(const explain_session_t *es)
{
    return es ? es->status_code : 0;
}

int explain_session_is_ended(const explain_session_t *es)
{
    return es ? es->ended : 0;
}

const char *explain_session_get_uri(const explain_session_t *es)
{
    return (es && es->uri) ? es->uri : "";
}

const char *explain_session_get_query_string(const explain_session_t *es)
{
    return (es && es->query_string) ? es->query_string : "";
}

const char *explain_session_get_location(const explain_session_t *es)
{
    if (!es)
        return NULL;
    explain_kv_t *kv = kv_find(es->resp_headers, "Location", 8, 1);
    return kv ? kv->value : NULL;
}

const char *explain_session_get_www_authenticate(const explain_session_t *es)
{
    return es ? es->www_authenticate : NULL;
}

const char *explain_session_get_content_type(const explain_session_t *es)
{
    if (!es)
        return NULL;
    if (es->content_type)
        return es->content_type;
    explain_kv_t *kv = kv_find(es->resp_headers, "Content-Type", 12, 1);
    return kv ? kv->value : NULL;
}

int explain_session_get_rewritten(const explain_session_t *es)
{
    return es ? es->rewritten : 0;
}

const explain_kv_t *explain_session_req_headers(const explain_session_t *es)
{
    return es ? es->req_headers : NULL;
}

const explain_kv_t *explain_session_resp_headers(const explain_session_t *es)
{
    return es ? es->resp_headers : NULL;
}

const explain_kv_t *explain_session_env_vars(const explain_session_t *es)
{
    return es ? es->env_vars : NULL;
}

const explain_kv_t *explain_session_php_inis(const explain_session_t *es)
{
    return es ? es->php_inis : NULL;
}

const explain_kv_t *explain_session_dir_options(const explain_session_t *es)
{
    return es ? es->dir_options : NULL;
}

const explain_log_t *explain_session_logs(const explain_session_t *es)
{
    return es ? es->logs_head : NULL;
}

/* ------------------------------------------------------------------ */
/*  LSIAPI session contract implementation (ls.h)                      */
/* ------------------------------------------------------------------ */

static explain_session_t *as_es(lsi_session_t *session)
{
    return (explain_session_t *)session;
}

const char *lsi_session_get_req_header_by_name(lsi_session_t *session, const char *name,
                                               int name_len, int *val_len)
{
    if (val_len)
        *val_len = 0;
    explain_session_t *es = as_es(session);
    if (!es || !name || name_len <= 0)
        return NULL;

    explain_kv_t *first = NULL;
    int match_count = 0;
    size_t total_len = 0;
    for (explain_kv_t *cur = es->req_headers; cur; cur = cur->next) {
        size_t clen = strlen(cur->name);
        if (clen == (size_t)name_len && strncasecmp(cur->name, name, clen) == 0) {
            if (!first)
                first = cur;
            if (match_count > 0)
                total_len += 2;
            total_len += strlen(cur->value);
            match_count++;
        }
    }
    if (!first)
        return NULL;
    if (match_count == 1) {
        if (val_len)
            *val_len = (int)strlen(first->value);
        return first->value;
    }

    char *joined = (char *)malloc(total_len + 1);
    if (!joined) {
        if (val_len)
            *val_len = (int)strlen(first->value);
        return first->value;
    }
    size_t pos = 0;
    int idx = 0;
    for (explain_kv_t *cur = es->req_headers; cur; cur = cur->next) {
        size_t clen = strlen(cur->name);
        if (clen == (size_t)name_len && strncasecmp(cur->name, name, clen) == 0) {
            if (idx > 0) {
                joined[pos++] = ',';
                joined[pos++] = ' ';
            }
            size_t vlen = strlen(cur->value);
            memcpy(joined + pos, cur->value, vlen);
            pos += vlen;
            idx++;
        }
    }
    joined[pos] = '\0';
    free(es->req_hdr_join_buf);
    es->req_hdr_join_buf = joined;
    if (val_len)
        *val_len = (int)pos;
    return es->req_hdr_join_buf;
}

int lsi_session_get_req_headers_all(lsi_session_t *session, struct iovec *names, struct iovec *vals,
                                    int max_count)
{
    explain_session_t *es = as_es(session);
    if (!es || !names || !vals || max_count <= 0)
        return -1;
    int n = 0;
    for (explain_kv_t *cur = es->req_headers; cur; cur = cur->next) {
        if (n >= max_count)
            return -2;
        names[n].iov_base = cur->name;
        names[n].iov_len = strlen(cur->name);
        vals[n].iov_base = cur->value;
        vals[n].iov_len = strlen(cur->value);
        n++;
    }
    return n;
}

int lsi_session_set_req_header(lsi_session_t *session, const char *name, int name_len,
                               const char *val, int val_len)
{
    explain_session_t *es = as_es(session);
    if (!es || !name || name_len <= 0)
        return LSI_ERROR;
    char *nk = dup_slice(name, name_len);
    char *nv = dup_slice(val ? val : "", val ? val_len : 0);
    if (!nk || !nv) {
        free(nk);
        free(nv);
        return LSI_ERROR;
    }
    int rc = kv_set_replace(&es->req_headers, nk, nv, 0, 1);
    free(nk);
    free(nv);
    return (rc == 0) ? LSI_OK : LSI_ERROR;
}

int lsi_session_remove_req_header(lsi_session_t *session, const char *name, int name_len)
{
    explain_session_t *es = as_es(session);
    if (!es || !name || name_len <= 0)
        return LSI_ERROR;
    char *nk = dup_slice(name, name_len);
    if (!nk)
        return LSI_ERROR;
    kv_remove_all(&es->req_headers, nk, 1);
    free(nk);
    return LSI_OK;
}

int lsi_session_can_strip_raw_req_headers(void)
{
    return 1;
}

const char *lsi_session_get_resp_header_by_name(lsi_session_t *session, const char *name,
                                                int name_len, int *val_len)
{
    if (val_len)
        *val_len = 0;
    explain_session_t *es = as_es(session);
    if (!es || !name || name_len <= 0)
        return NULL;
    explain_kv_t *first = NULL;
    int match_count = 0;
    size_t total_len = 0;
    for (explain_kv_t *cur = es->resp_headers; cur; cur = cur->next) {
        size_t clen = strlen(cur->name);
        if (clen == (size_t)name_len && strncasecmp(cur->name, name, clen) == 0) {
            if (!first)
                first = cur;
            size_t vlen = strlen(cur->value);
            size_t sep = (match_count > 0) ? 2U : 0U;
            if (vlen > 1024U * 1024U || total_len + sep + vlen > 1024U * 1024U) {
                if (val_len)
                    *val_len = -1;
                return NULL;
            }
            total_len += sep + vlen;
            match_count++;
        }
    }
    if (!first)
        return NULL;
    if (match_count == 1) {
        if (val_len)
            *val_len = (int)strlen(first->value);
        return first->value;
    }

    char *joined = (char *)malloc(total_len + 1);
    if (!joined) {
        if (val_len)
            *val_len = -1;
        return NULL;
    }
    size_t pos = 0;
    int idx = 0;
    for (explain_kv_t *cur = es->resp_headers; cur; cur = cur->next) {
        size_t clen = strlen(cur->name);
        if (clen == (size_t)name_len && strncasecmp(cur->name, name, clen) == 0) {
            if (idx > 0) {
                joined[pos++] = ',';
                joined[pos++] = ' ';
            }
            size_t vlen = strlen(cur->value);
            memcpy(joined + pos, cur->value, vlen);
            pos += vlen;
            idx++;
        }
    }
    joined[pos] = '\0';
    free(es->resp_hdr_join_buf);
    es->resp_hdr_join_buf = joined;
    if (val_len)
        *val_len = (int)pos;
    return es->resp_hdr_join_buf;
}

int lsi_session_set_resp_header(lsi_session_t *session, const char *name, int name_len,
                                const char *val, int val_len)
{
    explain_session_t *es = as_es(session);
    if (!es || !name || name_len <= 0)
        return LSI_ERROR;
    char *nk = dup_slice(name, name_len);
    char *nv = dup_slice(val ? val : "", val ? val_len : 0);
    if (!nk || !nv) {
        free(nk);
        free(nv);
        return LSI_ERROR;
    }
    int rc = kv_set_replace(&es->resp_headers, nk, nv, 0, 1);
    if (rc == 0 && strcasecmp(nk, "Content-Type") == 0)
        (void)replace_str(&es->content_type, nv);
    free(nk);
    free(nv);
    return (rc == 0) ? LSI_OK : LSI_ERROR;
}

int lsi_session_set_resp_content_type(lsi_session_t *session, const char *val, int val_len)
{
    explain_session_t *es = as_es(session);
    if (!es || !val || val_len < 0)
        return LSI_ERROR;
    if (replace_str_n(&es->content_type, val, val_len) != 0)
        return LSI_ERROR;
    return lsi_session_set_resp_header(session, "Content-Type", 12, es->content_type,
                                       (int)strlen(es->content_type));
}

const char *lsi_session_get_resp_content_type(lsi_session_t *session, int *val_len)
{
    if (val_len)
        *val_len = 0;
    explain_session_t *es = as_es(session);
    if (!es)
        return NULL;
    const char *ct = explain_session_get_content_type(es);
    if (!ct)
        return NULL;
    if (val_len)
        *val_len = (int)strlen(ct);
    return ct;
}

int lsi_session_add_resp_header(lsi_session_t *session, const char *name, int name_len,
                                const char *val, int val_len)
{
    explain_session_t *es = as_es(session);
    if (!es || !name || name_len <= 0)
        return LSI_ERROR;
    char *nk = dup_slice(name, name_len);
    char *nv = dup_slice(val ? val : "", val ? val_len : 0);
    if (!nk || !nv) {
        free(nk);
        free(nv);
        return LSI_ERROR;
    }
    int rc = kv_add_node(&es->resp_headers, nk, nv, 0);
    free(nk);
    free(nv);
    return (rc == 0) ? LSI_OK : LSI_ERROR;
}

int lsi_session_append_resp_header(lsi_session_t *session, const char *name, int name_len,
                                   const char *val, int val_len)
{
    explain_session_t *es = as_es(session);
    if (!es || !name || name_len <= 0)
        return LSI_ERROR;
    explain_kv_t *existing = kv_find(es->resp_headers, name, name_len, 1);
    if (!existing)
        return lsi_session_set_resp_header(session, name, name_len, val, val_len);

    size_t olen = strlen(existing->value);
    size_t alen = (val && val_len > 0) ? (size_t)val_len : 0;
    char *joined = (char *)malloc(olen + 2 + alen + 1);
    if (!joined)
        return LSI_ERROR;
    memcpy(joined, existing->value, olen);
    joined[olen] = ',';
    joined[olen + 1] = ' ';
    if (alen > 0)
        memcpy(joined + olen + 2, val, alen);
    joined[olen + 2 + alen] = '\0';
    free(existing->value);
    existing->value = joined;
    return LSI_OK;
}

int lsi_session_remove_resp_header(lsi_session_t *session, const char *name, int name_len)
{
    explain_session_t *es = as_es(session);
    if (!es || !name || name_len <= 0)
        return LSI_ERROR;
    char *nk = dup_slice(name, name_len);
    if (!nk)
        return LSI_ERROR;
    kv_remove_all(&es->resp_headers, nk, 1);
    if (strcasecmp(nk, "Content-Type") == 0) {
        free(es->content_type);
        es->content_type = NULL;
    }
    free(nk);
    return LSI_OK;
}

int lsi_session_get_resp_header_count(lsi_session_t *session, const char *name, int name_len)
{
    explain_session_t *es = as_es(session);
    if (!es || !name || name_len <= 0)
        return 0;
    int count = 0;
    for (explain_kv_t *cur = es->resp_headers; cur; cur = cur->next) {
        if (strlen(cur->name) == (size_t)name_len &&
            strncasecmp(cur->name, name, (size_t)name_len) == 0)
            count++;
    }
    return count;
}

int lsi_session_get_resp_header_lines(lsi_session_t *session, const char *name, int name_len,
                                      struct iovec *lines, int max)
{
    explain_session_t *es = as_es(session);
    if (!es || !name || name_len <= 0 || !lines || max <= 0)
        return -1;
    int n = 0;
    for (explain_kv_t *cur = es->resp_headers; cur && n < max; cur = cur->next) {
        if (strlen(cur->name) == (size_t)name_len &&
            strncasecmp(cur->name, name, (size_t)name_len) == 0) {
            lines[n].iov_base = cur->value;
            lines[n].iov_len = strlen(cur->value);
            n++;
        }
    }
    return n;
}

const char *lsi_session_get_env(lsi_session_t *session, const char *name, int name_len,
                                int *val_len)
{
    if (val_len)
        *val_len = 0;
    explain_session_t *es = as_es(session);
    if (!es || !name || name_len <= 0)
        return NULL;
    explain_kv_t *kv = kv_find(es->env_vars, name, name_len, 0);
    if (!kv)
        return NULL;
    if (val_len)
        *val_len = (int)strlen(kv->value);
    return kv->value;
}

int lsi_session_set_env(lsi_session_t *session, const char *name, int name_len, const char *val,
                        int val_len)
{
    explain_session_t *es = as_es(session);
    if (!es || !name || name_len <= 0)
        return LSI_ERROR;
    if (name[0] == '!' && name_len > 1) {
        char *nk = dup_slice(name + 1, name_len - 1);
        if (!nk)
            return LSI_ERROR;
        kv_remove_all(&es->env_vars, nk, 0);
        free(nk);
        return LSI_OK;
    }
    char *nk = dup_slice(name, name_len);
    char *nv = dup_slice(val ? val : "", val ? val_len : 0);
    if (!nk || !nv) {
        free(nk);
        free(nv);
        return LSI_ERROR;
    }
    int rc = kv_set_replace(&es->env_vars, nk, nv, 0, 0);
    free(nk);
    free(nv);
    return (rc == 0) ? LSI_OK : LSI_ERROR;
}

int lsi_session_get_status(lsi_session_t *session)
{
    explain_session_t *es = as_es(session);
    return es ? es->status_code : 0;
}

int lsi_session_set_status(lsi_session_t *session, int code)
{
    explain_session_t *es = as_es(session);
    if (!es)
        return LSI_ERROR;
    es->status_code = code;
    return LSI_OK;
}

void lsi_session_end_resp(lsi_session_t *session)
{
    explain_session_t *es = as_es(session);
    if (es)
        es->ended = 1;
}

const char *lsi_session_get_uri(lsi_session_t *session, int *uri_len)
{
    explain_session_t *es = as_es(session);
    if (!es || !es->uri) {
        if (uri_len)
            *uri_len = 0;
        return NULL;
    }
    if (uri_len)
        *uri_len = (int)strlen(es->uri);
    return es->uri;
}

int lsi_session_get_org_uri(lsi_session_t *session, char *buf, int buf_size)
{
    explain_session_t *es = as_es(session);
    if (!es || !buf || buf_size <= 1)
        return -1;
    if (es->org_uri && es->org_uri[0]) {
        size_t l = strlen(es->org_uri);
        if ((int)l >= buf_size) {
            memcpy(buf, es->org_uri, (size_t)(buf_size - 1));
            buf[buf_size - 1] = '\0';
            return -2;
        }
        memcpy(buf, es->org_uri, l + 1);
        return (int)l;
    }
    if (!es->uri || !es->uri[0])
        return -1;
    size_t ulen = strlen(es->uri);
    size_t qlen = (es->query_string && es->query_string[0]) ? strlen(es->query_string) : 0;
    size_t need = ulen + (qlen > 0 ? 1 + qlen : 0);
    if ((int)need >= buf_size) {
        buf[0] = '\0';
        return -2;
    }
    memcpy(buf, es->uri, ulen);
    if (qlen > 0) {
        buf[ulen] = '?';
        memcpy(buf + ulen + 1, es->query_string, qlen);
    }
    buf[need] = '\0';
    return (int)need;
}

const char *lsi_session_get_doc_root(lsi_session_t *session, int *len)
{
    explain_session_t *es = as_es(session);
    if (!es || !es->doc_root) {
        if (len)
            *len = 0;
        return NULL;
    }
    if (len)
        *len = (int)strlen(es->doc_root);
    return es->doc_root;
}

const char *lsi_session_get_client_ip(lsi_session_t *session, int *len)
{
    explain_session_t *es = as_es(session);
    if (!es || !es->client_ip) {
        if (len)
            *len = 0;
        return NULL;
    }
    if (len)
        *len = (int)strlen(es->client_ip);
    return es->client_ip;
}

int lsi_session_redirect(lsi_session_t *session, int status_code, const char *url, int url_len)
{
    explain_session_t *es = as_es(session);
    if (!es)
        return LSI_ERROR;
    es->status_code = status_code;
    if (url && url_len > 0) {
        if (lsi_session_set_resp_header(session, "Location", 8, url, url_len) != LSI_OK)
            return LSI_ERROR;
    }
    es->ended = 1;
    return LSI_OK;
}

int lsi_session_set_php_ini(lsi_session_t *session, const char *name, const char *val, int type)
{
    explain_session_t *es = as_es(session);
    if (!es || !name)
        return LSI_ERROR;
    return kv_set_replace(&es->php_inis, name, val ? val : "", type, 0) == 0 ? LSI_OK : LSI_ERROR;
}

int lsi_session_set_resp_body(lsi_session_t *session, const char *buf, int len)
{
    explain_session_t *es = as_es(session);
    if (!es)
        return LSI_ERROR;
    return replace_str_n(&es->resp_body, buf ? buf : "", buf ? len : 0) == 0 ? LSI_OK : LSI_ERROR;
}

int lsi_register_hook(int hook_point, lsi_hook_cb cb, int priority)
{
    (void)hook_point;
    (void)cb;
    (void)priority;
    return LSI_OK;
}

int lsi_init_module_data(const lsi_module_t *module, lsi_datarelease_pf release_cb, int level)
{
    (void)module;
    (void)release_cb;
    (void)level;
    return LSI_OK;
}

void *lsi_session_get_module_data(lsi_session_t *session, const lsi_module_t *module, int level)
{
    (void)session;
    (void)module;
    (void)level;
    return NULL;
}

int lsi_session_set_module_data(lsi_session_t *session, const lsi_module_t *module, int level,
                                void *data)
{
    (void)session;
    (void)module;
    (void)level;
    (void)data;
    return LSI_OK;
}

void lsi_session_free_module_data(lsi_session_t *session, const lsi_module_t *module, int level,
                                  lsi_datarelease_pf release_cb)
{
    (void)session;
    (void)module;
    (void)level;
    (void)release_cb;
}

void lsi_log(lsi_session_t *session, int level, const char *fmt, ...)
{
    explain_session_t *es = as_es(session);
    if (!es)
        es = g_active_explain_session;
    if (!es || !fmt || es->log_count >= EXPLAIN_MAX_LOGS)
        return;

    char buf[512];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    explain_log_t *entry = (explain_log_t *)calloc(1, sizeof(*entry));
    if (!entry)
        return;
    entry->level = level;
    entry->message = strdup(buf);
    if (!entry->message) {
        free(entry);
        return;
    }
    if (!es->logs_head) {
        es->logs_head = entry;
        es->logs_tail = entry;
    } else {
        es->logs_tail->next = entry;
        es->logs_tail = entry;
    }
    es->log_count++;
}

int lsi_session_set_dir_option(lsi_session_t *session, const char *option, int enabled)
{
    explain_session_t *es = as_es(session);
    if (!es || !option)
        return LSI_ERROR;
    return kv_set_replace(&es->dir_options, option, enabled ? "on" : "off", enabled ? 1 : 0, 1) == 0
               ? LSI_OK
               : LSI_ERROR;
}

int lsi_session_get_dir_option(lsi_session_t *session, const char *option)
{
    explain_session_t *es = as_es(session);
    if (!es || !option)
        return -1;
    explain_kv_t *kv = kv_find(es->dir_options, option, (int)strlen(option), 1);
    return kv ? kv->meta : -1;
}

int lsi_session_set_uri_internal(lsi_session_t *session, const char *uri, int uri_len)
{
    explain_session_t *es = as_es(session);
    if (!es || !uri || uri_len <= 0)
        return LSI_ERROR;
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    if (q) {
        int plen = (int)(q - uri);
        if (plen <= 0)
            return LSI_ERROR;
        int qlen = uri_len - plen - 1;
        return lsi_session_set_uri_internal_qs(session, uri, plen, qlen > 0 ? (q + 1) : NULL, qlen,
                                               qlen == 0 ? 1 : 0);
    }
    if (replace_str_n(&es->uri, uri, uri_len) != 0)
        return LSI_ERROR;
    es->rewritten = 1;
    return LSI_OK;
}

int lsi_session_set_uri_internal_qs(lsi_session_t *session, const char *uri, int uri_len,
                                    const char *qs, int qs_len, int delete_qs)
{
    explain_session_t *es = as_es(session);
    if (!es || !uri || uri_len <= 0)
        return LSI_ERROR;
    if (replace_str_n(&es->uri, uri, uri_len) != 0)
        return LSI_ERROR;
    if (delete_qs) {
        if (replace_str(&es->query_string, "") != 0)
            return LSI_ERROR;
    } else if (qs && qs_len >= 0) {
        if (replace_str_n(&es->query_string, qs, qs_len) != 0)
            return LSI_ERROR;
    }
    es->rewritten = 1;
    return LSI_OK;
}

int lsi_session_rewrite_uri_qs(lsi_session_t *session, const char *uri, int uri_len, const char *qs,
                               int qs_len, int delete_qs)
{
    return lsi_session_set_uri_internal_qs(session, uri, uri_len, qs, qs_len, delete_qs);
}

int lsi_session_redirect_uri_qs(lsi_session_t *session, const char *uri, int uri_len,
                                const char *qs, int qs_len, int delete_qs)
{
    explain_session_t *es = as_es(session);
    if (!es || !uri || uri_len <= 0)
        return LSI_ERROR;
    size_t cap = (size_t)uri_len + ((qs && qs_len > 0 && !delete_qs) ? (size_t)qs_len + 2 : 1);
    char *loc = (char *)malloc(cap);
    if (!loc)
        return LSI_ERROR;
    memcpy(loc, uri, (size_t)uri_len);
    size_t pos = (size_t)uri_len;
    if (!delete_qs && qs && qs_len > 0) {
        loc[pos++] = '?';
        memcpy(loc + pos, qs, (size_t)qs_len);
        pos += (size_t)qs_len;
    }
    loc[pos] = '\0';
    int rc = lsi_session_redirect(session, 302, loc, (int)pos);
    free(loc);
    return rc;
}

int lsi_session_file_exists(lsi_session_t *session, const char *path)
{
    (void)session;
    if (!path || !path[0])
        return 0;
    struct stat st;
    return (stat(path, &st) == 0) ? 1 : 0;
}

int lsi_session_probe_regular_file(lsi_session_t *session, const char *path)
{
    (void)session;
    if (!path || !path[0])
        return -1;
    struct stat st;
    if (stat(path, &st) != 0)
        return -1;
    return S_ISREG(st.st_mode) ? 1 : 0;
}

int lsi_session_get_file_path_by_uri(lsi_session_t *session, const char *uri, int uri_len,
                                     char *out, int out_cap)
{
    (void)session;
    (void)uri;
    (void)uri_len;
    (void)out;
    (void)out_cap;
    return -1;
}

int lsi_session_get_script_filename(lsi_session_t *session, char *out, int out_cap)
{
    (void)session;
    if (!out || out_cap <= 1)
        return -1;
    out[0] = '\0';
    return 0;
}

int lsi_session_suffix_is_script(lsi_session_t *session, const char *suffix)
{
    (void)session;
    if (!suffix || !suffix[0])
        return 0;
    return (strcasecmp(suffix, "php") == 0 || strcasecmp(suffix, "phtml") == 0 ||
            strcasecmp(suffix, "php7") == 0 || strcasecmp(suffix, "php8") == 0 ||
            strcasecmp(suffix, "cgi") == 0 || strcasecmp(suffix, "fcgi") == 0 ||
            strcasecmp(suffix, "pl") == 0 || strcasecmp(suffix, "py") == 0 ||
            strcasecmp(suffix, "rb") == 0)
               ? 1
               : 0;
}

const char *lsi_session_get_method(lsi_session_t *session, int *len)
{
    explain_session_t *es = as_es(session);
    if (!es || !es->method) {
        if (len)
            *len = 0;
        return NULL;
    }
    if (len)
        *len = (int)strlen(es->method);
    return es->method;
}

const char *lsi_session_get_auth_header(lsi_session_t *session, int *len)
{
    explain_session_t *es = as_es(session);
    if (!es) {
        if (len)
            *len = 0;
        return NULL;
    }
    if (es->auth_header && es->auth_header[0]) {
        if (len)
            *len = (int)strlen(es->auth_header);
        return es->auth_header;
    }
    return lsi_session_get_req_header_by_name(session, "Authorization", 13, len);
}

const char *lsi_session_get_query_string(lsi_session_t *session, int *len)
{
    explain_session_t *es = as_es(session);
    if (!es || !es->query_string || !es->query_string[0]) {
        if (len)
            *len = 0;
        return NULL;
    }
    if (len)
        *len = (int)strlen(es->query_string);
    return es->query_string;
}

int lsi_session_set_www_authenticate(lsi_session_t *session, const char *realm, int realm_len)
{
    explain_session_t *es = as_es(session);
    if (!es)
        return LSI_ERROR;
    char *r = dup_slice(realm ? realm : "Restricted", realm ? realm_len : 10);
    if (!r)
        return LSI_ERROR;
    /* Strip quotes/CR/LF from realm for safe WWW-Authenticate header */
    for (char *p = r; *p; p++) {
        if (*p == '"' || *p == '\r' || *p == '\n')
            *p = '_';
    }
    size_t cap = strlen(r) + 32;
    char *hdr = (char *)malloc(cap);
    if (!hdr) {
        free(r);
        return LSI_ERROR;
    }
    int n = snprintf(hdr, cap, "Basic realm=\"%s\"", r);
    free(r);
    if (n < 0) {
        free(hdr);
        return LSI_ERROR;
    }
    free(es->www_authenticate);
    es->www_authenticate = hdr;
    return lsi_session_set_resp_header(session, "WWW-Authenticate", 16, hdr, n);
}

const char *lsi_session_get_req_handler_type(lsi_session_t *session)
{
    (void)session;
    return NULL;
}

const char *lsi_session_get_req_file_path(lsi_session_t *session, int *len)
{
    (void)session;
    if (len)
        *len = 0;
    return NULL;
}

int lsiapi_has_rewrite_extensions(void)
{
    return 0;
}
