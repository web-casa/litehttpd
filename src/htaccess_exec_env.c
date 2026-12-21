/**
 * htaccess_exec_env.c - Environment variable directive executor
 *
 * Validates: Requirements 11.1, 11.2, 11.3, 11.4, 11.5, 11.6
 */
#include "htaccess_exec_env.h"
#include "htaccess_client_ip.h"
#include <ctype.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include "htaccess_regex.h"

/* ------------------------------------------------------------------ */
/*  Thread-local regex cache for SetEnvIf patterns                     */
/* ------------------------------------------------------------------ */

/* Regex via unified wrapper; HTRE flags: 0x1 = caseless. */
#define ENV_REGEX_TAG 1
#define LHT_EXEC_ENV_MAX_VAL 4094 /* Exact un-clamped ceiling for OLS 4096-byte get_req_env buf */

/**
 * Known OLS/Apache internal request pseudo-variables that intentionally contain
 * hyphens (checked before strict POSIX [A-Za-z_][A-Za-z0-9_]* sanitization).
 */
static int is_allowed_pseudo_env(const char *name)
{
    static const char *const k_allowed[] = {
        "cache-control", "cache-vary", "cache-key-mod", "cache-ctrl", "no-gzip", "no-brotli",
    };
    for (size_t i = 0; i < sizeof(k_allowed) / sizeof(k_allowed[0]); i++) {
        if (strcasecmp(name, k_allowed[i]) == 0)
            return 1;
    }
    return 0;
}

/**
 * Check if an environment variable name is blacklisted.
 * Blocks LD_* (dynamic linker hijack), GLIBC_* (glibc tunables),
 * and other dangerous variables. Matches Apache behavior.
 *
 * Returns 1 if blocked, 0 if allowed.
 */
int is_env_blacklisted(const char *name)
{
    if (!name || !name[0])
        return 1;

    /* Enforce strict POSIX/CGI env var identifier charset [A-Za-z_][A-Za-z0-9_]*
     * (blocks BASH_FUNC_x%%, spaces, '=', '()', control chars, oversized keys),
     * except for allowlisted OLS/Apache internal pseudo-env flags. */
    size_t nlen = strlen(name);
    if (nlen > 128)
        return 1;
    if (is_allowed_pseudo_env(name))
        return 0;
    if (!(isalpha((unsigned char)name[0]) || name[0] == '_'))
        return 1;
    for (size_t i = 1; i < nlen; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!(isalnum(c) || c == '_'))
            return 1;
    }

    /* Dynamic linker / libc / allocator / LiteSpeed engine hijack */
    if (strncasecmp(name, "LD_", 3) == 0)
        return 1;
    if (strncasecmp(name, "LS_", 3) == 0)
        return 1;
    if (strncasecmp(name, "GLIBC_", 6) == 0)
        return 1;
    if (strncasecmp(name, "MALLOC_", 7) == 0)
        return 1;
    if (strcasecmp(name, "GCONV_PATH") == 0)
        return 1;
    if (strcasecmp(name, "LOCPATH") == 0)
        return 1;
    if (strcasecmp(name, "HOSTALIASES") == 0)
        return 1;
    if (strcasecmp(name, "RESOLV_HOST_CONF") == 0)
        return 1;
    if (strcasecmp(name, "TMPDIR") == 0)
        return 1;
    if (strcasecmp(name, "TMP") == 0 || strcasecmp(name, "TEMP") == 0)
        return 1;
    if (strcasecmp(name, "HOME") == 0)
        return 1;
    if (strncasecmp(name, "XDG_", 4) == 0)
        return 1;

    /* PHP / LSPHP sandbox escape vectors (Critical #8) */
    if (strcasecmp(name, "PHP_ADMIN_VALUE") == 0)
        return 1;
    if (strcasecmp(name, "PHP_VALUE") == 0)
        return 1;
    if (strcasecmp(name, "PHPRC") == 0)
        return 1;
    if (strcasecmp(name, "PHP_INI_SCAN_DIR") == 0)
        return 1;
    if (strncasecmp(name, "PHP_LSAPI_", 10) == 0)
        return 1;

    /* Runtime / interpreter / TLS truststore hijack */
    if (strcasecmp(name, "NODE_OPTIONS") == 0)
        return 1;
    if (strcasecmp(name, "NODE_PATH") == 0)
        return 1;
    if (strcasecmp(name, "NODE_EXTRA_CA_CERTS") == 0)
        return 1;
    if (strncasecmp(name, "PYTHON", 6) == 0)
        return 1;
    if (strncasecmp(name, "PERL", 4) == 0)
        return 1;
    if (strncasecmp(name, "RUBY", 4) == 0)
        return 1;
    if (strncasecmp(name, "GEM_", 4) == 0)
        return 1;
    if (strcasecmp(name, "BUNDLE_GEMFILE") == 0)
        return 1;
    if (strncasecmp(name, "JAVA_", 5) == 0 || strcasecmp(name, "_JAVA_OPTIONS") == 0 ||
        strncasecmp(name, "JDK_", 4) == 0 || strcasecmp(name, "CLASSPATH") == 0)
        return 1;
    if (strcasecmp(name, "SSL_CERT_FILE") == 0 || strcasecmp(name, "SSL_CERT_DIR") == 0 ||
        strcasecmp(name, "CURL_CA_BUNDLE") == 0 || strcasecmp(name, "REQUESTS_CA_BUNDLE") == 0)
        return 1;

    /* Shell injection vectors */
    if (strcasecmp(name, "IFS") == 0)
        return 1;
    if (strcasecmp(name, "PATH") == 0)
        return 1;
    if (strcasecmp(name, "BASH_ENV") == 0)
        return 1;
    if (strncasecmp(name, "BASH_FUNC_", 10) == 0)
        return 1;
    if (strcasecmp(name, "ENV") == 0)
        return 1;
    if (strcasecmp(name, "CDPATH") == 0)
        return 1;

    /* Proxy / HTTPoxy hijack */
    if (strcasecmp(name, "HTTP_PROXY") == 0)
        return 1;
    if (strcasecmp(name, "HTTPS_PROXY") == 0)
        return 1;
    if (strcasecmp(name, "ALL_PROXY") == 0)
        return 1;
    if (strcasecmp(name, "FTP_PROXY") == 0)
        return 1;
    if (strcasecmp(name, "NO_PROXY") == 0)
        return 1;
    if (strcasecmp(name, "CGI_HTTP_PROXY") == 0)
        return 1;

    /* LiteHTTPD / OLS / ModSecurity internal & verified-bot / AI security variables */
    if (strcasecmp(name, "modsecurity") == 0)
        return 1;
    if (strncasecmp(name, "HTACCESS_", 9) == 0)
        return 1;
    if (strncasecmp(name, "LITEHTTPD_", 10) == 0)
        return 1;
    if (strncasecmp(name, "LITESPEED_", 10) == 0)
        return 1;
    if (strncasecmp(name, "LSAPI_", 6) == 0)
        return 1;
    if (strncasecmp(name, "LSCACHE_", 8) == 0)
        return 1;
    if (strncasecmp(name, "DIR_OPT_", 8) == 0)
        return 1;
    if (strcasecmp(name, "VERIFIED_BOT") == 0 || strncasecmp(name, "VERIFIED_BOT_", 13) == 0)
        return 1;
    if (strcasecmp(name, "BOT_SCORE") == 0 || strncasecmp(name, "BOT_SCORE_", 10) == 0)
        return 1;
    if (strncasecmp(name, "AI_BOT_", 7) == 0 || strcasecmp(name, "AI_POLICY_ACTION") == 0)
        return 1;
    if (strcasecmp(name, "PROXY_REMOTE_ADDR") == 0)
        return 1;
    /* OLS irreversible write-only session flags (cannot be unset via RequestVars::setEnv) */
    if (strcasecmp(name, "dontlog") == 0 || strcasecmp(name, "nokeepalive") == 0 ||
        strcasecmp(name, "noconntimeout") == 0 || strcasecmp(name, "noabort") == 0)
        return 1;
    /* OLS built-in server/CGI/TLS request variables (lsi_req_env: shadowed by
     * get_req_var_by_id in OLS get_req_env and must not be spoofed by .htaccess) */
    static const char *const k_ols_req_vars[] = {
        "REMOTE_ADDR",
        "REMOTE_PORT",
        "REMOTE_HOST",
        "REMOTE_USER",
        "REMOTE_IDENT",
        "REQUEST_METHOD",
        "QUERY_STRING",
        "AUTH_TYPE",
        "PATH_INFO",
        "SCRIPT_FILENAME",
        "REQUEST_FILENAME",
        "REQUEST_URI",
        "REQUEST_SCHEME",
        "DOCUMENT_ROOT",
        "SERVER_ADMIN",
        "SERVER_NAME",
        "SERVER_ADDR",
        "SERVER_PORT",
        "SERVER_PROTOCOL",
        "SERVER_SOFTWARE",
        "API_VERSION",
        "THE_REQUEST",
        "IS_SUBREQ",
        "TIME",
        "TIME_YEAR",
        "TIME_MON",
        "TIME_DAY",
        "TIME_HOUR",
        "TIME_MIN",
        "TIME_SEC",
        "TIME_WDAY",
        "SCRIPT_NAME",
        "CURRENT_URI",
        "REQUEST_BASENAME",
        "SCRIPT_UID",
        "SCRIPT_GID",
        "SCRIPT_USERNAME",
        "SCRIPT_GROUPNAME",
        "SCRIPT_MODE",
        "SCRIPT_BASENAME",
        "SCRIPT_URI",
        "ORG_REQ_URI",
        "ORG_QS",
        "HTTPS",
        "SSL_VERSION",
        "SSL_SESSION_ID",
        "SSL_CIPHER",
        "SSL_CIPHER_USEKEYSIZE",
        "SSL_CIPHER_ALGKEYSIZE",
        "SSL_CLIENT_CERT",
        "GEOIP_ADDR",
        "PATH_TRANSLATED",
    };
    for (size_t i = 0; i < sizeof(k_ols_req_vars) / sizeof(k_ols_req_vars[0]); i++) {
        if (strcasecmp(name, k_ols_req_vars[i]) == 0)
            return 1;
    }

    return 0;
}

int htaccess_env_is_blacklisted(const char *name)
{
    return is_env_blacklisted(name);
}

static const char *get_attribute_value(lsi_session_t *session, const char *attribute, char *ip_buf,
                                       size_t ip_buf_cap, int *out_len, int *out_esi_forged)
{
    if (out_esi_forged)
        *out_esi_forged = 0;
    if (!attribute || !out_len)
        return NULL;
    /* Case-insensitive built-in attributes per Apache mod_setenvif: prevents
     * SetEnvIf REMOTE_ADDR from falling back to a spoofable HTTP header. */
    if (strcasecmp(attribute, "Remote_Addr") == 0)
        return htaccess_get_effective_remote_addr(session, ip_buf, ip_buf_cap, out_len,
                                                  out_esi_forged);
    if (strcasecmp(attribute, "Request_URI") == 0)
        return lsi_session_get_uri(session, out_len);
    if (strcasecmp(attribute, "Query_String") == 0)
        return lsi_session_get_query_string(session, out_len);
    if (strcasecmp(attribute, "Request_Method") == 0)
        return lsi_session_get_method(session, out_len);
    int attr_len = (int)strlen(attribute);
    return lsi_session_get_req_header_by_name(session, attribute, attr_len, out_len);
}

static int is_nogzip_key(const char *key, int klen)
{
    return (key != NULL && klen == 7 && strncasecmp(key, "no-gzip", 7) == 0);
}

/* Canonicalize LiteSpeed LSCache handler keys (cache.cpp:3272-3274).
 * OLS EnvManager::findHandler() is case-sensitive ("cache-control", "cache-vary",
 * "cache-key-mod"); if a conditional SetEnvIf / <If> SetEnv writes one of these
 * keys and a later URI hop rolls it back, htaccess_env_snap_restore() sets
 * rctx->rewrite_cache_veto = 1 because unsetting the env var does not undo
 * mod_cache's append-only handler state. */
static const char *canonical_lscache_key(const char *key, int klen)
{
    if (!key || klen <= 0)
        return NULL;
    if ((klen == 13 && strncasecmp(key, "cache-control", 13) == 0) ||
        (klen == 10 && strncasecmp(key, "cache-ctrl", 10) == 0))
        return "cache-control";
    if (klen == 10 && strncasecmp(key, "cache-vary", 10) == 0)
        return "cache-vary";
    if (klen == 13 && strncasecmp(key, "cache-key-mod", 13) == 0)
        return "cache-key-mod";
    return NULL;
}

int htaccess_env_write_nogzip(lsi_session_t *session, htaccess_req_ctx_t *rctx, const char *name,
                              const char *val, int val_len)
{
    if (!session || !name || val_len < 0 || val_len > LHT_EXEC_ENV_MAX_VAL)
        return LSI_ERROR;
    int is_unset = (name[0] == '!' && name[1] != '\0');
    const char *key = is_unset ? (name + 1) : name;
    int klen = (int)strlen(key);
    if (!is_nogzip_key(key, klen))
        return LSI_ERROR;
    /* 1 = enabled by .htaccess; -1 = explicitly cleared by .htaccess; 0 = untouched */
    signed char next_state = (is_unset || (val && val_len > 0 && val[0] == '0')) ? -1 : 1;
    if (rctx) {
        rctx->nogzip_state = next_state;
        return LSI_OK;
    }
    return (next_state > 0) ? lsi_session_set_env(session, "no-gzip", 7, val ? val : "1", val_len)
                            : lsi_session_set_env(session, "!no-gzip", 8, "", 0);
}

int htaccess_env_commit_nogzip(lsi_session_t *session, htaccess_req_ctx_t *rctx)
{
    if (!session || !rctx || rctx->nogzip_committed)
        return 0;
    rctx->nogzip_committed = 1;
    if (rctx->nogzip_state > 0)
        return (lsi_session_set_env(session, "no-gzip", 7, "1", 1) == LSI_OK) ? 0 : -1;
    if (rctx->nogzip_state < 0)
        return (lsi_session_set_env(session, "!no-gzip", 8, "", 0) == LSI_OK) ? 0 : -1;
    return 0;
}

static int env_snap_record(lsi_session_t *session, htaccess_req_ctx_t *rctx, const char *name,
                           int name_len)
{
    if (!session || !rctx || !name || name_len <= 0)
        return 0;
    if (name[0] == '!' && name_len > 1) {
        name++;
        name_len--;
    }
    int nogzip = is_nogzip_key(name, name_len);
    for (htaccess_env_snap_t *cur = rctx->setenvif_snaps; cur; cur = cur->next) {
        if (nogzip) {
            if (cur->is_nogzip)
                return 0;
        } else if (!cur->is_nogzip && (int)strlen(cur->name) == name_len &&
                   memcmp(cur->name, name, (size_t)name_len) == 0) {
            return 0; /* Already snapshotted prior to this URI pass's conditional writes */
        }
    }
    int prev_len = 0;
    const char *prev = NULL;
    if (!nogzip) {
        prev = lsi_session_get_env(session, name, name_len, &prev_len);
        if (prev != NULL && prev_len > LHT_EXEC_ENV_MAX_VAL) {
            /* Refuse to snapshot a clamped/oversized value that would truncate on rollback */
            return -1;
        }
    }
    htaccess_env_snap_t *node = (htaccess_env_snap_t *)calloc(1, sizeof(*node));
    if (!node)
        return -1;
    const char *store_name = nogzip ? "no-gzip" : name;
    node->name = (char *)malloc((size_t)name_len + 1);
    if (!node->name) {
        free(node);
        return -1;
    }
    memcpy(node->name, store_name, (size_t)name_len);
    node->name[name_len] = '\0';
    if (nogzip) {
        node->is_nogzip = 1;
        node->prev_len = (int)rctx->nogzip_state;
    } else if (prev != NULL) {
        size_t plen = prev_len > 0 ? (size_t)prev_len : 0;
        node->prev_val = (char *)malloc(plen + 1);
        if (!node->prev_val) {
            free(node->name);
            free(node);
            return -1;
        }
        if (plen > 0)
            memcpy(node->prev_val, prev, plen);
        node->prev_val[plen] = '\0';
        node->prev_len = (int)plen;
    }
    node->next = rctx->setenvif_snaps;
    rctx->setenvif_snaps = node;
    return 0;
}

void htaccess_env_snap_drop(htaccess_req_ctx_t *rctx, const char *name)
{
    if (!rctx || !name || !name[0])
        return;
    const char *key = (name[0] == '!' && name[1] != '\0') ? (name + 1) : name;
    int klen = (int)strlen(key);
    const char *ck = canonical_lscache_key(key, klen);
    if (ck)
        key = ck;
    int nogzip = is_nogzip_key(key, (int)strlen(key));
    htaccess_env_snap_t **pp = &rctx->setenvif_snaps;
    while (*pp) {
        htaccess_env_snap_t *cur = *pp;
        int match =
            nogzip ? (cur->is_nogzip != 0) : (!cur->is_nogzip && strcmp(cur->name, key) == 0);
        if (match) {
            *pp = cur->next;
            free(cur->name);
            free(cur->prev_val);
            free(cur);
            return;
        }
        pp = &cur->next;
    }
}

int htaccess_env_snap_restore(lsi_session_t *session, htaccess_req_ctx_t *rctx)
{
    if (!session || !rctx)
        return -1;
    int err = 0;
    htaccess_env_snap_t *cur = rctx->setenvif_snaps;
    rctx->setenvif_snaps = NULL;
    while (cur) {
        htaccess_env_snap_t *next = cur->next;
        int nlen = (int)strlen(cur->name);
        if (cur->is_nogzip) {
            /* Restore in-memory tri-state (0=untouched leaves pre-existing OLS GZIP_OFF intact!) */
            rctx->nogzip_state = (signed char)cur->prev_len;
        } else {
            if (canonical_lscache_key(cur->name, nlen) != NULL)
                rctx->rewrite_cache_veto = 1;
            if (cur->prev_val != NULL) {
                if (lsi_session_set_env(session, cur->name, nlen, cur->prev_val, cur->prev_len) !=
                    LSI_OK)
                    err = -1;
            } else {
                char bang_stack[144];
                char *bang_heap = NULL;
                char *bang = bang_stack;
                if ((size_t)nlen + 2 > sizeof(bang_stack)) {
                    bang_heap = (char *)malloc((size_t)nlen + 2);
                    bang = bang_heap;
                }
                if (!bang) {
                    err = -1;
                } else {
                    bang[0] = '!';
                    memcpy(bang + 1, cur->name, (size_t)nlen + 1);
                    if (lsi_session_set_env(session, bang, nlen + 1, "", 0) != LSI_OK)
                        err = -1;
                }
                free(bang_heap);
            }
        }
        free(cur->name);
        free(cur->prev_val);
        free(cur);
        cur = next;
    }
    return err;
}

static int match_and_set(lsi_session_t *session, const htaccess_directive_t *dir,
                         const char *attr_value, int attr_len, int nocase)
{
    int rc;
    if (!dir->data.envif.pattern)
        return LSI_ERROR;
    htre_regex_t *rep =
        htre_get_cached(ENV_REGEX_TAG, dir->data.envif.pattern, nocase ? 0x1 : 0, NULL, 0);
    if (!rep)
        return LSI_ERROR;

    /* Copy slice into NUL-terminated buffer (LSIAPI header slices are not
     * guaranteed NUL-terminated; prevents cross-header out-of-bounds reads). */
    char stack_buf[512];
    char *heap_buf = NULL;
    const char *subject = "";
    if (attr_value && attr_len > 0) {
        size_t len = (size_t)attr_len;
        if (len < sizeof(stack_buf)) {
            memcpy(stack_buf, attr_value, len);
            stack_buf[len] = '\0';
            subject = stack_buf;
        } else {
            heap_buf = (char *)malloc(len + 1);
            if (!heap_buf)
                return LSI_ERROR;
            memcpy(heap_buf, attr_value, len);
            heap_buf[len] = '\0';
            subject = heap_buf;
        }
    }

    htre_match_t pmatch[HTRE_MAX_GROUPS];
    for (int gi = 0; gi < HTRE_MAX_GROUPS; gi++) {
        pmatch[gi].so = -1;
        pmatch[gi].eo = -1;
    }
    rc = htre_exec(rep, subject, HTRE_MAX_GROUPS, pmatch);

    if (rc == HTRE_HIT_LIMIT || rc == HTRE_ERROR) {
        free(heap_buf);
        /* Fail closed: a skipped SetEnvIf rule can otherwise bypass a downstream
         * Require env / <If> authorization gate. */
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] SetEnvIf: regex evaluation failed for %s — failing closed",
                dir->data.envif.pattern);
        return LSI_ERROR;
    }
    if (rc != HTRE_MATCH) {
        free(heap_buf);
        return LSI_OK;
    }
    if (!dir->name || !dir->name[0]) {
        free(heap_buf);
        return LSI_ERROR;
    }
    int is_unset = (dir->name[0] == '!' && dir->name[1] != '\0');
    const char *base_name = is_unset ? (dir->name + 1) : dir->name;
    if (is_env_blacklisted(base_name)) {
        free(heap_buf);
        lsi_log(session, LSI_LOG_WARN, "[htaccess] blocked dangerous env var in SetEnvIf: %s",
                dir->name);
        return LSI_OK;
    }
    int base_len = (int)strlen(base_name);
    const char *ck = canonical_lscache_key(base_name, base_len);
    if (ck) {
        base_name = ck;
        base_len = (int)strlen(ck);
    }
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
    if (is_unset) {
        free(heap_buf);
        if (rctx && env_snap_record(session, rctx, base_name, base_len) != 0)
            return LSI_ERROR;
        if (is_nogzip_key(base_name, base_len))
            return htaccess_env_write_nogzip(session, rctx, dir->name, "", 0);
        char bang_name[32];
        const char *unset_arg = dir->name;
        if (ck) {
            bang_name[0] = '!';
            memcpy(bang_name + 1, base_name, (size_t)base_len + 1);
            unset_arg = bang_name;
        }
        if (lsi_session_set_env(session, unset_arg, base_len + 1, "", 0) != LSI_OK)
            return LSI_ERROR;
        return LSI_OK;
    }
    /* Upstream Apache 2.4 modules/metadata/mod_setenvif.c (add_envvars) assigns
     * "1" whenever the RHS is omitted (`FLAG`) OR empty (`FLAG=`):
     *   apr_table_setn(a->vars, feature, *val ? val : "1");
     * Storing "1" also ensures OLS get_req_env() (which returns 0 on 0-length
     * values) reports FLAG as present for `<RequireNone> Require env FLAG`. */
    const char *raw_val = (dir->value && dir->value[0] != '\0') ? dir->value : "1";
    const char *val = raw_val;
    size_t val_len = 0;
    char *exp_buf = NULL;
    if (strchr(raw_val, '$') != NULL || strchr(raw_val, '\\') != NULL) {
        size_t out_cap = LHT_EXEC_ENV_MAX_VAL + 1;
        exp_buf = (char *)malloc(out_cap);
        if (!exp_buf) {
            free(heap_buf);
            return LSI_ERROR;
        }
        size_t pos = 0;
        for (const char *s = raw_val; *s; s++) {
            if (s[0] == '\\' && (s[1] == '$' || s[1] == '\\')) {
                if (pos >= LHT_EXEC_ENV_MAX_VAL) {
                    free(exp_buf);
                    free(heap_buf);
                    return LSI_ERROR;
                }
                exp_buf[pos++] = s[1];
                s++;
            } else if (s[0] == '$' && s[1] >= '0' && s[1] <= '9') {
                int gi = s[1] - '0';
                s++;
                if (pmatch[gi].so >= 0 && pmatch[gi].eo >= pmatch[gi].so) {
                    size_t glen = (size_t)(pmatch[gi].eo - pmatch[gi].so);
                    if (glen > LHT_EXEC_ENV_MAX_VAL - pos) {
                        free(exp_buf);
                        free(heap_buf);
                        return LSI_ERROR;
                    }
                    if (glen > 0) {
                        memcpy(exp_buf + pos, subject + pmatch[gi].so, glen);
                        pos += glen;
                    }
                }
            } else {
                if (pos >= LHT_EXEC_ENV_MAX_VAL) {
                    free(exp_buf);
                    free(heap_buf);
                    return LSI_ERROR;
                }
                exp_buf[pos++] = *s;
            }
        }
        exp_buf[pos] = '\0';
        val = exp_buf;
        val_len = pos;
    } else {
        val_len = strlen(raw_val);
    }
    free(heap_buf);
    heap_buf = NULL;

    if (strchr(val, '\r') || strchr(val, '\n')) {
        free(exp_buf);
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] blocked env var with CR/LF value in SetEnvIf: %s", dir->name);
        return LSI_OK;
    }
    if (rctx && env_snap_record(session, rctx, base_name, base_len) != 0) {
        free(exp_buf);
        return LSI_ERROR;
    }
    if (val_len > LHT_EXEC_ENV_MAX_VAL) {
        free(exp_buf);
        return LSI_ERROR;
    }
    int set_rc;
    if (is_nogzip_key(base_name, base_len))
        set_rc = htaccess_env_write_nogzip(session, rctx, base_name, val, (int)val_len);
    else
        set_rc = lsi_session_set_env(session, base_name, base_len, val, (int)val_len);
    free(exp_buf);
    return (set_rc == LSI_OK) ? LSI_OK : LSI_ERROR;
}

static int exec_setenv_inner(lsi_session_t *session, const htaccess_directive_t *dir,
                             int is_conditional)
{
    if (!session || !dir || !dir->name)
        return LSI_ERROR;
    if (dir->type != DIR_SETENV)
        return LSI_ERROR;
    if (is_env_blacklisted(dir->name)) {
        lsi_log(session, LSI_LOG_WARN, "[htaccess] blocked dangerous env var: %s", dir->name);
        return LSI_OK; /* silently skip, don't fail request */
    }
    const char *env_name = dir->name;
    int name_len = (int)strlen(env_name);
    const char *ck = canonical_lscache_key(env_name, name_len);
    if (ck) {
        env_name = ck;
        name_len = (int)strlen(ck);
    }
    /* Align bare `SetEnv VAR` (dir->value == NULL) with OLS RequestVars::setEnv(),
     * which sets "1" (len=1) when value is omitted so get_req_env() reports > 0. */
    const char *val = dir->value ? dir->value : "1";
    if (strchr(val, '\r') || strchr(val, '\n')) {
        lsi_log(session, LSI_LOG_WARN, "[htaccess] blocked env var with CR/LF value: %s",
                dir->name);
        return LSI_OK;
    }
    size_t raw_vlen = strlen(val);
    if (raw_vlen > LHT_EXEC_ENV_MAX_VAL)
        return LSI_ERROR;
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
    if (rctx && is_conditional && env_snap_record(session, rctx, env_name, name_len) != 0)
        return LSI_ERROR;
    if (is_nogzip_key(env_name, name_len)) {
        if (htaccess_env_write_nogzip(session, rctx, env_name, val, (int)raw_vlen) != LSI_OK)
            return LSI_ERROR;
        if (rctx && !is_conditional)
            htaccess_env_snap_drop(rctx, env_name);
        return LSI_OK;
    }
    if (lsi_session_set_env(session, env_name, name_len, val, (int)raw_vlen) != LSI_OK)
        return LSI_ERROR;
    if (rctx && !is_conditional)
        htaccess_env_snap_drop(rctx, env_name);
    return LSI_OK;
}

int exec_setenv(lsi_session_t *session, const htaccess_directive_t *dir)
{
    return exec_setenv_inner(session, dir, 0);
}

int exec_setenv_conditional(lsi_session_t *session, const htaccess_directive_t *dir)
{
    return exec_setenv_inner(session, dir, 1);
}

int exec_setenvif(lsi_session_t *session, const htaccess_directive_t *dir)
{
    int attr_len = 0;
    const char *attr_value;
    int nocase;
    if (!session || !dir)
        return LSI_ERROR;
    if (dir->type != DIR_SETENVIF && dir->type != DIR_SETENVIF_NOCASE)
        return LSI_ERROR;
    if (!dir->data.envif.attribute)
        return LSI_ERROR;
    char ip_buf[64];
    int esi_forged = 0;
    attr_value = get_attribute_value(session, dir->data.envif.attribute, ip_buf, sizeof(ip_buf),
                                     &attr_len, &esi_forged);
    if (esi_forged) {
        lsi_session_set_status(session, 403);
        return LSI_ERROR;
    }
    /* Allow empty string to match patterns like ^$ */
    if (!attr_value || attr_len < 0) {
        attr_value = "";
        attr_len = 0;
    }
    nocase = (dir->type == DIR_SETENVIF_NOCASE) ? 1 : 0;
    return match_and_set(session, dir, attr_value, attr_len, nocase);
}

int exec_browser_match(lsi_session_t *session, const htaccess_directive_t *dir)
{
    int ua_len = 0;
    const char *ua;
    if (!session || !dir)
        return LSI_ERROR;
    if (dir->type != DIR_BROWSER_MATCH)
        return LSI_ERROR;
    ua = lsi_session_get_req_header_by_name(session, "User-Agent", 10, &ua_len);
    if (!ua || ua_len <= 0)
        return LSI_OK;
    return match_and_set(session, dir, ua, ua_len, 0);
}