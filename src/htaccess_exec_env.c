/**
 * htaccess_exec_env.c - Environment variable directive executor
 *
 * Validates: Requirements 11.1, 11.2, 11.3, 11.4, 11.5, 11.6
 */
#include "htaccess_exec_env.h"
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
     * (blocks BASH_FUNC_x%%, spaces, '=', '()', control chars, oversized keys). */
    size_t nlen = strlen(name);
    if (nlen > 128)
        return 1;
    if (!(isalpha((unsigned char)name[0]) || name[0] == '_'))
        return 1;
    for (size_t i = 1; i < nlen; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!(isalnum(c) || c == '_'))
            return 1;
    }

    /* Dynamic linker / libc / allocator hijack */
    if (strncasecmp(name, "LD_", 3) == 0)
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

    /* LiteHTTPD / OLS / ModSecurity internal control variables */
    if (strcasecmp(name, "modsecurity") == 0)
        return 1;
    if (strncasecmp(name, "HTACCESS_", 9) == 0)
        return 1;
    if (strncasecmp(name, "LITESPEED_", 10) == 0)
        return 1;
    if (strncasecmp(name, "LSAPI_", 6) == 0)
        return 1;
    if (strncasecmp(name, "LSCACHE_", 8) == 0)
        return 1;
    if (strncasecmp(name, "DIR_OPT_", 8) == 0)
        return 1;

    return 0;
}

int htaccess_env_is_blacklisted(const char *name)
{
    return is_env_blacklisted(name);
}

static const char *get_attribute_value(lsi_session_t *session, const char *attribute, int *out_len)
{
    if (!attribute || !out_len)
        return NULL;
    /* Case-insensitive built-in attributes per Apache mod_setenvif: prevents
     * SetEnvIf REMOTE_ADDR from falling back to a spoofable HTTP header. */
    if (strcasecmp(attribute, "Remote_Addr") == 0)
        return lsi_session_get_client_ip(session, out_len);
    if (strcasecmp(attribute, "Request_URI") == 0)
        return lsi_session_get_uri(session, out_len);
    if (strcasecmp(attribute, "Query_String") == 0)
        return lsi_session_get_query_string(session, out_len);
    if (strcasecmp(attribute, "Request_Method") == 0)
        return lsi_session_get_method(session, out_len);
    int attr_len = (int)strlen(attribute);
    return lsi_session_get_req_header_by_name(session, attribute, attr_len, out_len);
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
                return LSI_OK;
            memcpy(heap_buf, attr_value, len);
            heap_buf[len] = '\0';
            subject = heap_buf;
        }
    }

    rc = htre_exec(rep, subject, 0, NULL);
    free(heap_buf);

    if (rc == HTRE_HIT_LIMIT || rc == HTRE_ERROR) {
        /* Enable-class rule: warn and skip (spec regex-engine.md §3). */
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] SetEnvIf: regex resource limit hit for %s, rule skipped",
                dir->data.envif.pattern);
        return LSI_OK;
    }
    if (rc != HTRE_MATCH)
        return LSI_OK;
    if (!dir->name)
        return LSI_ERROR;
    if (is_env_blacklisted(dir->name)) {
        lsi_log(session, LSI_LOG_WARN, "[htaccess] blocked dangerous env var in SetEnvIf: %s",
                dir->name);
        return LSI_OK;
    }
    int name_len = (int)strlen(dir->name);
    const char *val = dir->value ? dir->value : "";
    if (strchr(val, '\r') || strchr(val, '\n')) {
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] blocked env var with CR/LF value in SetEnvIf: %s", dir->name);
        return LSI_OK;
    }
    int val_len = (int)strlen(val);
    return lsi_session_set_env(session, dir->name, name_len, val, val_len);
}

int exec_setenv(lsi_session_t *session, const htaccess_directive_t *dir)
{
    if (!session || !dir || !dir->name)
        return LSI_ERROR;
    if (dir->type != DIR_SETENV)
        return LSI_ERROR;
    if (is_env_blacklisted(dir->name)) {
        lsi_log(session, LSI_LOG_WARN, "[htaccess] blocked dangerous env var: %s", dir->name);
        return LSI_OK; /* silently skip, don't fail request */
    }
    int name_len = (int)strlen(dir->name);
    const char *val = dir->value ? dir->value : "";
    if (strchr(val, '\r') || strchr(val, '\n')) {
        lsi_log(session, LSI_LOG_WARN, "[htaccess] blocked env var with CR/LF value: %s",
                dir->name);
        return LSI_OK;
    }
    int val_len = (int)strlen(val);
    return lsi_session_set_env(session, dir->name, name_len, val, val_len);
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
    attr_value = get_attribute_value(session, dir->data.envif.attribute, &attr_len);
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