#include <stdint.h>
/**
 * lsiapi_shim.c - LSIAPI Shim Layer for OLS .htaccess Module
 *
 * This file provides thin wrapper functions that forward calls from the
 * module's direct function-call API (e.g. lsi_session_get_uri()) to the
 * real OLS LSIAPI via the g_api function-pointer table.
 *
 * In OLS, all API functions are accessed through the global `g_api`
 * pointer (of type lsi_api_t*).  Our module source code calls named
 * functions like lsi_session_get_uri(); this shim bridges the two.
 *
 * This file is linked ONLY into the production .so build.
 * Tests link against mock_lsiapi.cpp instead.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "ls.h"
#include <dlfcn.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* g_api is provided by OLS at runtime via dlopen */
extern __thread const lsi_api_t *g_api;

#define LITEHTTPD_ABI_INFO_FN_SYMBOL "litehttpd_get_abi_info"
#define LITEHTTPD_LSIAPI_EXT_SYMBOL "litehttpd_lsiapi_extensions_v1"

typedef const litehttpd_abi_info_t *(*litehttpd_abi_info_fn_t)(void);
typedef int (*litehttpd_legacy_ext_fn_t)(void);

#ifdef HTACCESS_UNIT_TEST
/* Test seams allowing unit tests to exercise the real ABI handshake state
 * machine in lsiapi_shim.c without dlopen side effects. */
litehttpd_abi_info_fn_t lsiapi_test_abi_info_fn = NULL;
litehttpd_legacy_ext_fn_t lsiapi_test_legacy_ext_fn = NULL;
int lsiapi_test_disable_dlsym = 0;
#endif

/* Defensive NULL guard — all shim functions must check g_api before use.
 * In production OLS always sets g_api before hooks fire, but guard anyway. */
#define GUARD_API_PTR()                                                                            \
    do {                                                                                           \
        if (!g_api)                                                                                \
            return NULL;                                                                           \
    } while (0)
#define GUARD_API_INT()                                                                            \
    do {                                                                                           \
        if (!g_api)                                                                                \
            return -1;                                                                             \
    } while (0)
#define GUARD_API_VOID()                                                                           \
    do {                                                                                           \
        if (!g_api)                                                                                \
            return;                                                                                \
    } while (0)

/* ------------------------------------------------------------------ */
/*  CRLF injection guard for header values                             */
/* ------------------------------------------------------------------ */

/**
 * Check if a header value contains CR or LF characters.
 * Returns 1 if CRLF found (reject), 0 if safe.
 */
static int contains_crlf(const char *s, int len)
{
    if (len < 0)
        return 1; /* fail closed on negative length */
    if (!s)
        return 0;
    for (int i = 0; i < len; i++) {
        if (s[i] == '\r' || s[i] == '\n' || s[i] == '\0')
            return 1;
    }
    return 0;
}

static unsigned int response_header_id_for_name(const char *name, int len)
{
    if (!name || len <= 0)
        return LSI_RSPHDR_UNKNOWN;
    if (len == 13 && strncasecmp(name, "Cache-Control", 13) == 0)
        return LSI_RSPHDR_CACHE_CTRL;
    if (len == 7 && strncasecmp(name, "Expires", 7) == 0)
        return LSI_RSPHDR_EXPIRES;
    if (len == 12 && strncasecmp(name, "Content-Type", 12) == 0)
        return LSI_RSPHDR_CONTENT_TYPE;
    if (len == 14 && strncasecmp(name, "Content-Length", 14) == 0)
        return LSI_RSPHDR_CONTENT_LENGTH;
    if (len == 16 && strncasecmp(name, "Content-Encoding", 16) == 0)
        return LSI_RSPHDR_CONTENT_ENCODING;
    if (len == 25 && strncasecmp(name, "X-LiteSpeed-Cache-Control", 25) == 0)
        return LSI_RSPHDR_LITESPEED_CACHE_CONTROL;
    return LSI_RSPHDR_UNKNOWN;
}

/* ABI-safe extension detection: validates magic, version, and struct size
 * before allowing any extension field access. Spec: docs/specs/abi-handshake.md */
static int s_abi_resolved = 0;
static int s_abi_valid = 0;
static uint32_t s_abi_struct_size = 0;
static uint32_t s_abi_bitmap = 0;

#ifdef HTACCESS_UNIT_TEST
void lsiapi_abi_reset_for_test(void)
{
    s_abi_resolved = 0;
    s_abi_valid = 0;
    s_abi_struct_size = 0;
    s_abi_bitmap = 0;
}
#endif

static void lsiapi_resolve_abi(void)
{
    if (s_abi_resolved)
        return;

    s_abi_resolved = 1;
    s_abi_valid = 0;
    s_abi_struct_size = 0;
    s_abi_bitmap = 0;

    litehttpd_abi_info_fn_t abi_fn = NULL;
#ifdef HTACCESS_UNIT_TEST
    abi_fn = lsiapi_test_abi_info_fn;
    if (!abi_fn && !lsiapi_test_disable_dlsym)
#endif
    {
        void *sym = dlsym(RTLD_DEFAULT, LITEHTTPD_ABI_INFO_FN_SYMBOL);
        memcpy(&abi_fn, &sym, sizeof(abi_fn));
    }

    if (abi_fn) {
        /* Primary versioned handshake found: validate strictly, never fall back. */
        const litehttpd_abi_info_t *info = abi_fn();
        uint32_t min_base_size = (uint32_t)offsetof(lsi_api_t, set_php_config_value);
        if (info && info->magic == LITEHTTPD_ABI_MAGIC &&
            info->version == LITEHTTPD_ABI_VERSION_1 && info->api_struct_size >= min_base_size) {
            s_abi_valid = 1;
            s_abi_struct_size = info->api_struct_size;
            s_abi_bitmap = info->feature_bitmap;
        }
        return;
    }

    /* Deprecated legacy fallback: only when litehttpd_get_abi_info is absent.
     * Legacy patch 0001 exported litehttpd_lsiapi_extensions_v1() without
     * guaranteeing patch 0002 (rewrite) fields exist, so only expose
     * PHP_CONFIG safely (never read past the PHPConfig fields!). */
    litehttpd_legacy_ext_fn_t legacy_fn = NULL;
#ifdef HTACCESS_UNIT_TEST
    legacy_fn = lsiapi_test_legacy_ext_fn;
    if (!legacy_fn && !lsiapi_test_disable_dlsym)
#endif
    {
        void *sym = dlsym(RTLD_DEFAULT, LITEHTTPD_LSIAPI_EXT_SYMBOL);
        memcpy(&legacy_fn, &sym, sizeof(legacy_fn));
    }

    if (legacy_fn && legacy_fn() == 1) {
        lsi_log(NULL, LSI_LOG_WARN,
                "mod_htaccess: detected legacy OLS patch marker '%s'; "
                "enabling PHPConfig only (upgrade custom OLS to export '%s' "
                "for Rewrite and RequestHeader extensions)",
                LITEHTTPD_LSIAPI_EXT_SYMBOL, LITEHTTPD_ABI_INFO_FN_SYMBOL);
        s_abi_valid = 1;
        s_abi_struct_size =
            (uint32_t)(offsetof(lsi_api_t, get_php_config) + sizeof(g_api->get_php_config));
        s_abi_bitmap = LITEHTTPD_FEAT_PHP_CONFIG;
    }
}

int lsiapi_has_custom_extensions(void)
{
    lsiapi_resolve_abi();
    return s_abi_valid;
}

/* Returns the validated feature bitmap (0 on stock OLS or ABI mismatch). */
uint32_t lsiapi_feature_bitmap(void)
{
    lsiapi_resolve_abi();
    return s_abi_valid ? s_abi_bitmap : 0u;
}

int lsiapi_has_php_config_extensions(void)
{
    if (!g_api || !lsiapi_has_custom_extensions())
        return 0;
    if ((s_abi_bitmap & LITEHTTPD_FEAT_PHP_CONFIG) == 0u)
        return 0;
    uint32_t need = (uint32_t)(offsetof(lsi_api_t, get_php_config) + sizeof(g_api->get_php_config));
    if (s_abi_struct_size < need)
        return 0;
    return g_api->set_php_config_value && g_api->set_php_config_flag;
}

int lsiapi_has_req_header_extensions(void)
{
    if (!g_api || !lsiapi_has_custom_extensions())
        return 0;
    if ((s_abi_bitmap & LITEHTTPD_FEAT_REQ_HEADER) == 0u)
        return 0;
    uint32_t need = (uint32_t)(offsetof(lsi_api_t, set_req_header) + sizeof(g_api->set_req_header));
    if (s_abi_struct_size < need)
        return 0;
    return g_api->set_req_header != NULL;
}

int lsiapi_has_rewrite_extensions(void)
{
    if (!g_api || !lsiapi_has_custom_extensions())
        return 0;
    if ((s_abi_bitmap & LITEHTTPD_FEAT_REWRITE) == 0u)
        return 0;
    uint32_t need =
        (uint32_t)(offsetof(lsi_api_t, free_rewrite_rules) + sizeof(g_api->free_rewrite_rules));
    if (s_abi_struct_size < need)
        return 0;
    return g_api->parse_rewrite_rules && g_api->exec_rewrite_rules && g_api->free_rewrite_rules;
}

void *lsiapi_parse_rewrite_rules(const char *rules_text, int text_len)
{
    if (!lsiapi_has_rewrite_extensions())
        return NULL;
    return g_api->parse_rewrite_rules(rules_text, text_len);
}

int lsiapi_exec_rewrite_rules(lsi_session_t *session, void *handle, const char *base, int base_len)
{
    if (!lsiapi_has_rewrite_extensions())
        return -1;
    return g_api->exec_rewrite_rules((const lsi_session_t *)session, handle, base, base_len);
}

void lsiapi_free_rewrite_rules(void *handle)
{
    if (!handle || !lsiapi_has_rewrite_extensions())
        return;
    g_api->free_rewrite_rules(handle);
}

/* ------------------------------------------------------------------ */
/*  Request URI                                                        */
/* ------------------------------------------------------------------ */

const char *lsi_session_get_uri(lsi_session_t *session, int *uri_len)
{
    GUARD_API_PTR();
    return g_api->get_req_uri((const lsi_session_t *)session, uri_len);
}

/* ------------------------------------------------------------------ */
/*  Document root                                                      */
/* ------------------------------------------------------------------ */

const char *lsi_session_get_doc_root(lsi_session_t *session, int *len)
{
    GUARD_API_PTR();
    /* OLS provides doc root via get_req_var_by_id with LSI_VAR_DOC_ROOT */
    static __thread char doc_root_buf[4096];
    int ret = g_api->get_req_var_by_id((const lsi_session_t *)session, LSI_VAR_DOC_ROOT,
                                       doc_root_buf, (int)sizeof(doc_root_buf) - 1);
    if (ret > 0) {
        if (ret >= (int)sizeof(doc_root_buf))
            ret = (int)sizeof(doc_root_buf) - 1;
        doc_root_buf[ret] = '\0';
        if (len)
            *len = ret;
        return doc_root_buf;
    }
    if (len)
        *len = 0;
    return NULL;
}

/* ------------------------------------------------------------------ */
/*  Client IP                                                          */
/* ------------------------------------------------------------------ */

const char *lsi_session_get_client_ip(lsi_session_t *session, int *len)
{
    GUARD_API_PTR();
    return g_api->get_client_ip((const lsi_session_t *)session, len);
}

/* ------------------------------------------------------------------ */
/*  Request headers                                                    */
/* ------------------------------------------------------------------ */

const char *lsi_session_get_req_header_by_name(lsi_session_t *session, const char *name,
                                               int name_len, int *val_len)
{
    GUARD_API_PTR();
    return g_api->get_req_header((const lsi_session_t *)session, name, name_len, val_len);
}

int lsi_session_set_req_header(lsi_session_t *session, const char *name, int name_len,
                               const char *val, int val_len)
{
    /* OLS lsi_api_t does not expose a direct request header write function.
     * CyberPanel's approach: set the request header value as an environment
     * variable with the HTTP_* prefix, so the backend (lsphp) sees it via
     * $_SERVER['HTTP_*']. This is the same mechanism Apache uses to pass
     * request headers to CGI/FCGI backends.
     *
     * Example: RequestHeader set X-Forwarded-Proto https
     *   -> env var: HTTP_X_FORWARDED_PROTO = https
     */
    if (!g_api || !name || name_len <= 0 || val_len < 0 || (!val && val_len > 0))
        return -1;
    if (contains_crlf(val, val_len) || contains_crlf(name, name_len))
        return -1;

    /* Build HTTP_<NAME> env key (uppercase, hyphens → underscores) */
    char env_name[512];
    int prefix_len = 5; /* "HTTP_" */
    if (name_len + prefix_len >= (int)sizeof(env_name))
        return -1;

    memcpy(env_name, "HTTP_", 5);
    for (int i = 0; i < name_len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == '-')
            c = '_';
        else if (c >= 'a' && c <= 'z')
            c = (unsigned char)(c - ('a' - 'A'));
        else if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'))
            return -1;
        env_name[prefix_len + i] = (char)c;
    }
    env_name[prefix_len + name_len] = '\0';

    if (lsiapi_has_req_header_extensions()) {
        g_api->set_req_header((const lsi_session_t *)session, name, name_len, val, val_len,
                              LSI_HEADEROP_SET);
    }

    g_api->set_req_env((const lsi_session_t *)session, env_name, prefix_len + name_len, val,
                       val_len);
    return 0;
}

int lsi_session_remove_req_header(lsi_session_t *session, const char *name, int name_len)
{
    /* Remove by setting empty value */
    return lsi_session_set_req_header(session, name, name_len, "", 0);
}

/* ------------------------------------------------------------------ */
/*  Response headers                                                   */
/* ------------------------------------------------------------------ */

const char *lsi_session_get_resp_header_by_name(lsi_session_t *session, const char *name,
                                                int name_len, int *val_len)
{
    GUARD_API_PTR();
    if (!name || name_len <= 0) {
        if (val_len)
            *val_len = 0;
        return NULL;
    }
    static __thread struct iovec iov[8];
    static __thread char hdr_buf[4096];
    unsigned int id = response_header_id_for_name(name, name_len);
    int count = g_api->get_resp_header((const lsi_session_t *)session, id,
                                       id == LSI_RSPHDR_UNKNOWN ? name : NULL,
                                       id == LSI_RSPHDR_UNKNOWN ? name_len : 0, iov, 8);
    if (count > 0) {
        size_t pos = 0;
        if (count > 8)
            count = 8;
        for (int i = 0; i < count; i++) {
            if (!iov[i].iov_base || iov[i].iov_len == 0)
                continue;
            if (pos > 0) {
                if (pos + 2 >= sizeof(hdr_buf))
                    break;
                hdr_buf[pos++] = ',';
                hdr_buf[pos++] = ' ';
            }
            size_t avail = sizeof(hdr_buf) - 1 - pos;
            size_t copy_len = iov[i].iov_len < avail ? iov[i].iov_len : avail;
            if (copy_len > 0) {
                memcpy(hdr_buf + pos, iov[i].iov_base, copy_len);
                pos += copy_len;
            }
            if (pos >= sizeof(hdr_buf) - 1)
                break;
        }
        if (pos > 0) {
            hdr_buf[pos] = '\0';
            if (val_len)
                *val_len = (int)pos;
            return hdr_buf;
        }
    }
    if (val_len)
        *val_len = 0;
    return NULL;
}

int lsi_session_set_resp_header(lsi_session_t *session, const char *name, int name_len,
                                const char *val, int val_len)
{
    GUARD_API_INT();
    if (contains_crlf(val, val_len) || contains_crlf(name, name_len))
        return -1;
    unsigned int id = response_header_id_for_name(name, name_len);
    /* Remove any existing response header first: on OpenLiteSpeed,
     * set_resp_header(..., LSI_HEADEROP_SET) for LSI_RSPHDR_UNKNOWN (custom
     * headers) or backend-emitted headers appends a duplicate header line
     * instead of replacing the prior value. */
    if (g_api->remove_resp_header) {
        if (id != LSI_RSPHDR_UNKNOWN)
            g_api->remove_resp_header((const lsi_session_t *)session, id, NULL, 0);
        g_api->remove_resp_header((const lsi_session_t *)session, LSI_RSPHDR_UNKNOWN, name,
                                  name_len);
    }
    return g_api->set_resp_header(
        (const lsi_session_t *)session, id, id == LSI_RSPHDR_UNKNOWN ? name : NULL,
        id == LSI_RSPHDR_UNKNOWN ? name_len : 0, val, val_len, LSI_HEADEROP_SET);
}

int lsi_session_set_resp_content_type(lsi_session_t *session, const char *val, int val_len)
{
    GUARD_API_INT();
    if (contains_crlf(val, val_len))
        return -1;
    /* Remove existing Content-Type first (OLS native MIME mapping may
     * have set one via the engine, which LSI_HEADEROP_SET alone doesn't
     * replace — it adds a second header instead).
     * Ignore remove failure (header may not exist yet). */
    if (g_api->remove_resp_header)
        g_api->remove_resp_header((const lsi_session_t *)session, LSI_RSPHDR_CONTENT_TYPE, NULL, 0);
    int rc = g_api->set_resp_header((const lsi_session_t *)session, LSI_RSPHDR_CONTENT_TYPE, NULL,
                                    0, val, val_len, LSI_HEADEROP_SET);
    /* Fallback: if indexed set failed, try name-based set */
    if (rc != 0 && g_api->set_resp_header)
        rc = g_api->set_resp_header((const lsi_session_t *)session, LSI_RSPHDR_UNKNOWN,
                                    "Content-Type", 12, val, val_len, LSI_HEADEROP_SET);
    return rc;
}

const char *lsi_session_get_resp_content_type(lsi_session_t *session, int *val_len)
{
    GUARD_API_PTR();
    static __thread struct iovec ct_iov[1];
    static __thread char ct_buf[2048];
    int count = g_api->get_resp_header((const lsi_session_t *)session, LSI_RSPHDR_CONTENT_TYPE,
                                       NULL, 0, ct_iov, 1);
    if (count > 0 && ct_iov[0].iov_len > 0) {
        int len = (int)ct_iov[0].iov_len;
        if (len >= (int)sizeof(ct_buf))
            len = (int)sizeof(ct_buf) - 1;
        memcpy(ct_buf, ct_iov[0].iov_base, len);
        ct_buf[len] = '\0';
        if (val_len)
            *val_len = len;
        return ct_buf;
    }
    /* Fall back to name-based lookup (pre-engine headers) */
    return lsi_session_get_resp_header_by_name(session, "Content-Type", 12, val_len);
}

int lsi_session_add_resp_header(lsi_session_t *session, const char *name, int name_len,
                                const char *val, int val_len)
{
    GUARD_API_INT();
    if (contains_crlf(val, val_len) || contains_crlf(name, name_len))
        return -1;
    unsigned int id = response_header_id_for_name(name, name_len);
    return g_api->set_resp_header(
        (const lsi_session_t *)session, id, id == LSI_RSPHDR_UNKNOWN ? name : NULL,
        id == LSI_RSPHDR_UNKNOWN ? name_len : 0, val, val_len, LSI_HEADEROP_ADD);
}

int lsi_session_append_resp_header(lsi_session_t *session, const char *name, int name_len,
                                   const char *val, int val_len)
{
    GUARD_API_INT();
    if (contains_crlf(val, val_len) || contains_crlf(name, name_len))
        return -1;
    unsigned int id = response_header_id_for_name(name, name_len);
    return g_api->set_resp_header(
        (const lsi_session_t *)session, id, id == LSI_RSPHDR_UNKNOWN ? name : NULL,
        id == LSI_RSPHDR_UNKNOWN ? name_len : 0, val, val_len, LSI_HEADEROP_APPEND);
}

int lsi_session_remove_resp_header(lsi_session_t *session, const char *name, int name_len)
{
    GUARD_API_INT();
    unsigned int id = response_header_id_for_name(name, name_len);
    if (id != LSI_RSPHDR_UNKNOWN) {
        int rc_id = g_api->remove_resp_header((const lsi_session_t *)session, id, NULL, 0);
        int rc_name = g_api->remove_resp_header((const lsi_session_t *)session, LSI_RSPHDR_UNKNOWN,
                                                name, name_len);
        /* Succeed if either indexed or name-based storage contained/removed the header */
        return (rc_id == 0 || rc_name == 0) ? 0 : rc_name;
    }
    return g_api->remove_resp_header((const lsi_session_t *)session, LSI_RSPHDR_UNKNOWN, name,
                                     name_len);
}

int lsi_session_get_resp_header_count(lsi_session_t *session, const char *name, int name_len)
{
    GUARD_API_INT();
    struct iovec iov[16];
    return g_api->get_resp_header((const lsi_session_t *)session, LSI_RSPHDR_UNKNOWN, name,
                                  name_len, iov, 16);
}

/* ------------------------------------------------------------------ */
/*  Environment variables                                              */
/* ------------------------------------------------------------------ */

const char *lsi_session_get_env(lsi_session_t *session, const char *name, int name_len,
                                int *val_len)
{
    GUARD_API_PTR();
    if (!name || name_len <= 0) {
        if (val_len)
            *val_len = 0;
        return NULL;
    }
    static __thread char env_buf[4096];
    /* Upstream OLS get_req_env() returns 0 when an environment variable does
     * NOT exist (and > 0 with its length when present). Keep `ret > 0` so
     * Require env / Header env= checks never treat missing vars as present. */
    int ret = g_api->get_req_env((const lsi_session_t *)session, name, (unsigned int)name_len,
                                 env_buf, (int)sizeof(env_buf) - 1);
    if (ret > 0) {
        if (ret >= (int)sizeof(env_buf))
            ret = (int)sizeof(env_buf) - 1;
        env_buf[ret] = '\0';
        if (val_len)
            *val_len = ret;
        return env_buf;
    }
    if (val_len)
        *val_len = 0;
    return NULL;
}

int lsi_session_set_env(lsi_session_t *session, const char *name, int name_len, const char *val,
                        int val_len)
{
    GUARD_API_INT();
    g_api->set_req_env((const lsi_session_t *)session, name, (unsigned int)name_len, val, val_len);
    return 0;
}

/* ------------------------------------------------------------------ */
/*  Redirect (via set_uri_qs — works in URI_MAP phase)                 */
/* ------------------------------------------------------------------ */

int lsi_session_redirect(lsi_session_t *session, int status_code, const char *url, int url_len)
{
    if (!g_api || !url || url_len <= 0)
        return -1;
    if (contains_crlf(url, url_len))
        return -1;

    /* Set status code and Location header, then end response.
     * set_uri_qs with redirect codes doesn't reliably bypass OLS's
     * file mapping stage when called from URI_MAP hook. Instead,
     * directly set the response to a redirect.
     * OLS 1.9.5+ returns the real respHeaders.add() status from set_resp_header;
     * check rc before ending the response so a failed Location header does not
     * emit an empty redirect. */
    if (g_api->set_resp_header((const lsi_session_t *)session, LSI_RSPHDR_LOCATION, "Location", 8,
                               url, url_len, LSI_HEADEROP_SET) != 0)
        return -1;
    g_api->set_status_code((const lsi_session_t *)session, status_code);
    g_api->end_resp((const lsi_session_t *)session);
    return 0;
}

/* ------------------------------------------------------------------ */
/*  Response status                                                    */
/* ------------------------------------------------------------------ */

int lsi_session_get_status(lsi_session_t *session)
{
    GUARD_API_INT();
    return g_api->get_status_code((const lsi_session_t *)session);
}

int lsi_session_set_status(lsi_session_t *session, int code)
{
    GUARD_API_INT();
    g_api->set_status_code((const lsi_session_t *)session, code);
    return 0;
}

void lsi_session_end_resp(lsi_session_t *session)
{
    GUARD_API_VOID();
    g_api->end_resp((const lsi_session_t *)session);
}

/* ------------------------------------------------------------------ */
/*  Response body                                                      */
/* ------------------------------------------------------------------ */

int lsi_session_set_resp_body(lsi_session_t *session, const char *buf, int len)
{
    GUARD_API_INT();
    return g_api->append_resp_body((const lsi_session_t *)session, buf, len);
}

/* ------------------------------------------------------------------ */
/*  PHP configuration                                                  */
/* ------------------------------------------------------------------ */

int lsi_session_set_php_ini(lsi_session_t *session, const char *name, const char *val, int type)
{
    if (!g_api || !name || !name[0])
        return -1;
    if (strchr(name, '\r') || strchr(name, '\n') || strchr(name, '='))
        return -1;
    if (val && (strchr(val, '\r') || strchr(val, '\n')))
        return -1;

    /* Dual-mode PHPConfig (matches CyberPanel's custom OLS API):
     *
     * 1) If OLS has been patched (set_php_config_value != NULL), use
     *    native LSIAPI which calls HttpSession::setPhpConfigValue()
     *    -> PHPConfig::parse() -> PHPConfig::buildLsapiEnv()
     *
     * 2) Otherwise, fall back to PHP_VALUE / PHP_ADMIN_VALUE env vars
     *    which LSPHP picks up via the LSAPI protocol.
     *
     * type: 0=php_value, 1=php_flag, 2=php_admin_value, 3=php_admin_flag */

    int is_admin = (type >= PHP_INI_TYPE_ADMIN_VALUE);

    /* --- Native API path (patched OLS / CyberPanel custom OLS) --- */
    if (lsiapi_has_php_config_extensions()) {
        if (type == PHP_INI_TYPE_FLAG || type == PHP_INI_TYPE_ADMIN_FLAG) {
            /* Flags: convert to int for native API */
            int flag_val = 0;
            if (val) {
                if (strcmp(val, "on") == 0 || strcmp(val, "On") == 0 || strcmp(val, "ON") == 0 ||
                    strcmp(val, "1") == 0 || strcmp(val, "true") == 0 || strcmp(val, "True") == 0 ||
                    strcmp(val, "yes") == 0 || strcmp(val, "Yes") == 0)
                    flag_val = 1;
            }
            /* PHPConfig type mapping (from phpconfig.h):
             * PHP_VALUE=1, PHP_FLAG=2, PHP_ADMIN_VALUE=3, PHP_ADMIN_FLAG=4 */
            int api_type = is_admin ? 4 : 2;
            g_api->set_php_config_flag((const lsi_session_t *)session, name, flag_val, api_type);
        } else {
            /* Values: pass string directly */
            int api_type = is_admin ? 3 : 1;
            g_api->set_php_config_value((const lsi_session_t *)session, name, val ? val : "",
                                        api_type);
        }
        /* Fall through to ALSO set env var — belt and suspenders.
         * Native API may not propagate to lsphp in all OLS versions,
         * env-var is the reliable path via LSAPI protocol. */
    }

    /* --- Env-var fallback (stock OLS) --- */
    /* LSPHP reads PHP_VALUE as newline-separated "name=value" entries.
     * Multiple php_value directives must be accumulated, not overwritten. */
    static const char env_admin[] = "PHP_ADMIN_VALUE";
    static const char env_user[] = "PHP_VALUE";
    const char *env_key = is_admin ? env_admin : env_user;
    int env_key_len = is_admin ? (int)(sizeof(env_admin) - 1) : (int)(sizeof(env_user) - 1);

    /* Read existing value to append to it (heap scratch <=8KB stack rule). */
    struct {
        char existing_buf[4096];
        char php_val[4096];
    } *sc = calloc(1, sizeof(*sc));
    if (!sc)
        return -1;

    int existing_len =
        g_api->get_req_env((const lsi_session_t *)session, env_key, (unsigned int)env_key_len,
                           sc->existing_buf, (int)sizeof(sc->existing_buf) - 1);
    if (existing_len < 0)
        existing_len = 0;
    if (existing_len >= (int)sizeof(sc->existing_buf))
        existing_len = (int)sizeof(sc->existing_buf) - 1;
    sc->existing_buf[existing_len] = '\0';

    /* Build "existing\nname=value" or just "name=value" if first */
    int pv_len;
    if (existing_len > 0)
        pv_len = snprintf(sc->php_val, sizeof(sc->php_val), "%.*s\n%s=%s", existing_len,
                          sc->existing_buf, name, val ? val : "");
    else
        pv_len = snprintf(sc->php_val, sizeof(sc->php_val), "%s=%s", name, val ? val : "");
    if (pv_len < 0 || pv_len >= (int)sizeof(sc->php_val)) {
        free(sc);
        return -1;
    }

    g_api->set_req_env((const lsi_session_t *)session, env_key, env_key_len, sc->php_val, pv_len);
    free(sc);
    return 0;
}

/* ------------------------------------------------------------------ */
/*  Hook registration                                                  */
/* ------------------------------------------------------------------ */

/* Hook registration in OLS is done via the serverhook array in lsi_module_t,
 * not via a runtime function call. Our init_cb currently calls
 * lsi_register_hook() which doesn't exist in OLS.
 *
 * We need to switch to using the serverhook array instead.
 * For now, provide a stub that stores the hooks for later use. */

/* Hook registration is via the server_hooks[] static array in mod_htaccess.c.
 * This dynamic registration stub was a no-op and has been removed.
 * Spec: docs/specs/abi-handshake.md */

/* ------------------------------------------------------------------ */
/*  Logging                                                            */
/* ------------------------------------------------------------------ */

void lsi_log(lsi_session_t *session, int level, const char *fmt, ...)
{
    if (!g_api || !g_api->vlog)
        return;

    /* Map our simple log levels to OLS log levels */
    int ols_level;
    switch (level) {
    case 0: /* LSI_LOG_DEBUG */
        ols_level = 7000;
        break;
    case 1: /* LSI_LOG_INFO  */
        ols_level = 6000;
        break;
    case 2: /* LSI_LOG_WARN  */
        ols_level = 4000;
        break;
    case 3: /* LSI_LOG_ERROR */
        ols_level = 3000;
        break;
    default:
        ols_level = 6000;
        break;
    }

    va_list args;
    va_start(args, fmt);
    g_api->vlog((const lsi_session_t *)session, ols_level, fmt, args, 0);
    va_end(args);
}

/* ------------------------------------------------------------------ */
/*  v2 extensions                                                      */
/* ------------------------------------------------------------------ */

int lsi_session_set_dir_option(lsi_session_t *session, const char *option, int enabled)
{
    GUARD_API_INT();
    if (!option || !option[0])
        return -1;
    /* Set per-request env var hint; Options -Indexes / -FollowSymLinks are
     * enforced directly by mod_htaccess on both stock and patched OLS. */
    char env_val[2] = {enabled ? '1' : '0', '\0'};
    char env_name[256];
    int n = snprintf(env_name, sizeof(env_name), "DIR_OPT_%s", option);
    if (n > 0 && n < (int)sizeof(env_name))
        g_api->set_req_env((const lsi_session_t *)session, env_name, n, env_val, 1);
    return 0;
}

int lsi_session_get_dir_option(lsi_session_t *session, const char *option)
{
    (void)session;
    (void)option;
    return -1; /* Not available in production */
}

int lsi_session_set_uri_internal(lsi_session_t *session, const char *uri, int uri_len)
{
    GUARD_API_INT();
    if (!uri || uri_len <= 0 || contains_crlf(uri, uri_len))
        return -1;
    return g_api->set_uri_qs((const lsi_session_t *)session, 2 /* LSI_URL_REDIRECT_INTERNAL */, uri,
                             uri_len, NULL, 0);
}

/* Internal redirect with explicit query-string control (SET or DELETE).
 * Needed by native RewriteRule [QSD]/trailing-'?'/replacement queries because
 * lsi_session_set_uri_internal() leaves OLS's QS action as LSI_URL_QS_NOCHANGE. */
int lsi_session_set_uri_internal_qs(lsi_session_t *session, const char *uri, int uri_len,
                                    const char *qs, int qs_len, int delete_qs)
{
    GUARD_API_INT();
    if (!uri || uri_len <= 0 || contains_crlf(uri, uri_len))
        return -1;
    if (!delete_qs && qs && qs_len > 0 && contains_crlf(qs, qs_len))
        return -1;
    /* LSI_URL_REDIRECT_INTERNAL=2; LSI_URL_QS_SET=2<<4, LSI_URL_QS_DELETE=3<<4 */
    int op = delete_qs ? (2 | (3 << 4)) : (2 | (2 << 4));
    return g_api->set_uri_qs((const lsi_session_t *)session, op, uri, uri_len,
                             delete_qs ? NULL : qs, delete_qs ? 0 : qs_len);
}

/* Internal rewrite of path AND query. qs=NULL/qs_len=0 with delete_qs=1
 * drops the query string entirely; otherwise the query is replaced.
 * lsi_session_set_uri_internal() alone PRESERVES the existing query
 * (LSI_URL_QS_NOCHANGE) — a __lhc-cleanup that only rewrites the path
 * is a no-op on the query. */
int lsi_session_rewrite_uri_qs(lsi_session_t *session, const char *uri, int uri_len, const char *qs,
                               int qs_len, int delete_qs)
{
    GUARD_API_INT();
    if (!uri || uri_len <= 0 || contains_crlf(uri, uri_len))
        return -1;
    if (!delete_qs && qs && qs_len > 0 && contains_crlf(qs, qs_len))
        return -1;
    /* LSI_URL_REWRITE=1; LSI_URL_QS_SET=2<<4, LSI_URL_QS_DELETE=3<<4 */
    int op = delete_qs ? (1 | (3 << 4)) : (1 | (2 << 4));
    return g_api->set_uri_qs((const lsi_session_t *)session, op, uri, uri_len,
                             delete_qs ? NULL : qs, delete_qs ? 0 : qs_len);
}

/* 302 to a path+query of our choosing. Used by the BotChallenge gate
 * after minting the credential: the browser (and any CDN) lands on the
 * CLEAN URL, so a ?__lhc=<nonce> request never yields a cacheable
 * credential-free 200. */
int lsi_session_redirect_uri_qs(lsi_session_t *session, const char *uri, int uri_len,
                                const char *qs, int qs_len, int delete_qs)
{
    GUARD_API_INT();
    if (!uri || uri_len <= 0 || contains_crlf(uri, uri_len))
        return -1;
    if (!delete_qs && qs && qs_len > 0 && contains_crlf(qs, qs_len))
        return -1;
    /* LSI_URL_REDIRECT_302=4; QS_SET=2<<4, QS_DELETE=3<<4 */
    int op = delete_qs ? (4 | (3 << 4)) : (4 | (2 << 4));
    return g_api->set_uri_qs((const lsi_session_t *)session, op, uri, uri_len,
                             delete_qs ? NULL : qs, delete_qs ? 0 : qs_len);
}

int lsi_session_file_exists(lsi_session_t *session, const char *path)
{
    GUARD_API_INT();
    if (!path || !path[0])
        return 0;
    struct stat st;
    int ret = g_api->get_file_stat((const lsi_session_t *)session, path, (int)strlen(path), &st);
    return (ret == 0) ? 1 : 0;
}

const char *lsi_session_get_method(lsi_session_t *session, int *len)
{
    GUARD_API_PTR();
    static __thread char method_buf[32];
    int ret = g_api->get_req_var_by_id((const lsi_session_t *)session, LSI_VAR_REQ_METHOD,
                                       method_buf, (int)sizeof(method_buf) - 1);
    if (ret > 0) {
        if (ret >= (int)sizeof(method_buf))
            ret = (int)sizeof(method_buf) - 1;
        method_buf[ret] = '\0';
        if (len)
            *len = ret;
        return method_buf;
    }
    if (len)
        *len = 0;
    return NULL;
}

const char *lsi_session_get_auth_header(lsi_session_t *session, int *len)
{
    GUARD_API_PTR();
    return g_api->get_req_header_by_id((const lsi_session_t *)session, LSI_HDR_AUTHORIZATION, len);
}

const char *lsi_session_get_query_string(lsi_session_t *session, int *len)
{
    if (!session || !len)
        return NULL;
    GUARD_API_PTR();
    int n = 0;
    const char *qs = g_api->get_req_query_string((const lsi_session_t *)session, &n);
    *len = n;
    return qs;
}

int lsi_session_set_www_authenticate(lsi_session_t *session, const char *realm, int realm_len)
{
    GUARD_API_INT();
    if (!realm || realm_len < 0)
        return -1;
    /* Reject realm containing quotes, CR/LF, or backslash to prevent
     * header injection and malformed WWW-Authenticate values */
    for (int i = 0; i < realm_len; i++) {
        if (realm[i] == '"' || realm[i] == '\\' || realm[i] == '\r' || realm[i] == '\n')
            return -1;
    }
    char buf[512];
    int n = snprintf(buf, sizeof(buf), "Basic realm=\"%.*s\"", realm_len, realm);
    if (n <= 0 || n >= (int)sizeof(buf))
        return -1;
    return g_api->set_resp_header((const lsi_session_t *)session, LSI_RSPHDR_WWW_AUTHENTICATE,
                                  "WWW-Authenticate", 16, buf, n, LSI_HEADEROP_SET);
}

/* ------------------------------------------------------------------ */
/*  Per-session module data (LSI_DATA_HTTP, etc.)                      */
/* ------------------------------------------------------------------ */

int lsi_init_module_data(const lsi_module_t *module, lsi_datarelease_pf release_cb, int level)
{
    GUARD_API_INT();
    if (!module || !g_api->init_module_data)
        return -1;
    if (level < 0 || level >= LSI_DATA_COUNT)
        return -1;
    return g_api->init_module_data(module, release_cb, level);
}

void *lsi_session_get_module_data(lsi_session_t *session, const lsi_module_t *module, int level)
{
    GUARD_API_PTR();
    if (!session || !module || !g_api->get_module_data)
        return NULL;
    if (level < 0 || level >= LSI_DATA_COUNT)
        return NULL;
    return g_api->get_module_data((const lsi_session_t *)session, module, level);
}

int lsi_session_set_module_data(lsi_session_t *session, const lsi_module_t *module, int level,
                                void *data)
{
    GUARD_API_INT();
    if (!session || !module || !g_api->set_module_data)
        return -1;
    if (level < 0 || level >= LSI_DATA_COUNT)
        return -1;
    return g_api->set_module_data((const lsi_session_t *)session, module, level, data);
}

void lsi_session_free_module_data(lsi_session_t *session, const lsi_module_t *module, int level,
                                  lsi_datarelease_pf release_cb)
{
    if (!g_api || !session || !module || !g_api->free_module_data)
        return;
    if (level < 0 || level >= LSI_DATA_COUNT)
        return;
    g_api->free_module_data((const lsi_session_t *)session, module, level, release_cb);
}
