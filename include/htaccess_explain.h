/**
 * htaccess_explain.h - In-memory offline LSIAPI session for litehttpd-explain
 *
 * Implements the complete lsi_session_* contract from ls.h purely in memory
 * with zero OpenLiteSpeed runtime, shared-memory, UDS, or network side effects.
 */
#ifndef HTACCESS_EXPLAIN_H
#define HTACCESS_EXPLAIN_H

#include "ls.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct explain_kv {
    char *name;
    char *value;
    int meta; /* optional metadata (e.g. PHP ini type or dir option enabled) */
    struct explain_kv *next;
} explain_kv_t;

typedef struct explain_log {
    int level;
    char *message;
    struct explain_log *next;
} explain_log_t;

typedef struct explain_session explain_session_t;

explain_session_t *explain_session_create(void);
void explain_session_destroy(explain_session_t *es);
lsi_session_t *explain_session_handle(explain_session_t *es);

/* Request input configuration */
int explain_session_set_uri(explain_session_t *es, const char *uri);
int explain_session_set_org_uri(explain_session_t *es, const char *org_uri);
int explain_session_set_query_string(explain_session_t *es, const char *qs);
int explain_session_set_method(explain_session_t *es, const char *method);
int explain_session_set_client_ip(explain_session_t *es, const char *ip);
int explain_session_set_doc_root(explain_session_t *es, const char *doc_root);
int explain_session_set_https(explain_session_t *es, int enabled);
int explain_session_set_auth_header(explain_session_t *es, const char *auth_val);
int explain_session_add_req_header(explain_session_t *es, const char *name, const char *val);
int explain_session_append_req_header(explain_session_t *es, const char *name, const char *val);
int explain_session_set_env_var(explain_session_t *es, const char *name, const char *val);

/* Inspection getters after execution */
int explain_session_get_status(const explain_session_t *es);
int explain_session_is_ended(const explain_session_t *es);
const char *explain_session_get_uri(const explain_session_t *es);
const char *explain_session_get_query_string(const explain_session_t *es);
const char *explain_session_get_location(const explain_session_t *es);
const char *explain_session_get_www_authenticate(const explain_session_t *es);
const char *explain_session_get_content_type(const explain_session_t *es);
int explain_session_get_rewritten(const explain_session_t *es);
const explain_kv_t *explain_session_req_headers(const explain_session_t *es);
const explain_kv_t *explain_session_resp_headers(const explain_session_t *es);
const explain_kv_t *explain_session_env_vars(const explain_session_t *es);
const explain_kv_t *explain_session_php_inis(const explain_session_t *es);
const explain_kv_t *explain_session_dir_options(const explain_session_t *es);
const explain_log_t *explain_session_logs(const explain_session_t *es);

#ifdef __cplusplus
}
#endif

#endif /* HTACCESS_EXPLAIN_H */
