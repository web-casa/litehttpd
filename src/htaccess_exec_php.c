/**
 * htaccess_exec_php.c - PHP configuration directive executors
 *
 * Implements execution of php_value, php_flag, php_admin_value, and
 * php_admin_flag directives via LSIAPI session calls.
 *
 * Type mapping (matches CyberPanel's custom OLS):
 *   php_value       -> PHP_INI_TYPE_VALUE (0)
 *   php_flag        -> PHP_INI_TYPE_FLAG (1)
 *   php_admin_value -> PHP_INI_TYPE_ADMIN_VALUE (2)
 *   php_admin_flag  -> PHP_INI_TYPE_ADMIN_FLAG (3)
 *
 * Validates: Requirements 5.1, 5.2, 5.3, 5.4, 5.5
 */
#include "htaccess_exec_php.h"
#include <ctype.h>
#include <string.h>
#include <strings.h>

/* ------------------------------------------------------------------ */
/*  PHP_INI_SYSTEM settings list                                       */
/*                                                                     */
/*  These settings can only be set in php.ini or httpd.conf, NOT via   */
/*  php_value/php_flag in .htaccess. If referenced by php_value or     */
/*  php_flag, we log a warning and ignore the directive.               */
/*  php_admin_value/php_admin_flag are blocked from .htaccess.         */
/* ------------------------------------------------------------------ */

static const char *php_ini_system_settings[] = {
    "allow_url_fopen", "allow_url_include", "disable_classes", "disable_functions", "engine",
    "expose_php", "open_basedir", "realpath_cache_size", "realpath_cache_ttl", "upload_tmp_dir",
    "max_file_uploads", "sys_temp_dir",
    /* Extension & preload loading — critical security risk */
    "extension", "extension_dir", "zend_extension", "opcache.preload", "opcache.preload_user",
    "ffi.enable",
    /* Command/file execution hooks */
    "sendmail_path", "mail.force_extra_parameters", "mail.log", "auto_prepend_file",
    "auto_append_file", "error_log", "doc_root", "user_dir", "cgi.force_redirect", "phar.readonly",
    "sqlite3.extension_dir", "soap.wsdl_cache_dir", NULL};

/**
 * Normalize and validate a PHP INI setting name.
 * Strips surrounding quotes/whitespace and enforces strict [A-Za-z0-9_.]
 * charset so tricks like `php_value "open_basedir "` cannot evade the
 * PHP_INI_SYSTEM blacklist (High H16).
 */
static int normalize_php_ini_name(const char *raw, char *out, size_t out_sz)
{
    if (!raw || !out || out_sz < 2)
        return -1;
    const char *s = raw;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)*s)) {
        s++;
        len--;
    }
    while (len > 0 && isspace((unsigned char)s[len - 1]))
        len--;
    if (len >= 2 && ((s[0] == '"' && s[len - 1] == '"') || (s[0] == '\'' && s[len - 1] == '\''))) {
        s++;
        len -= 2;
        while (len > 0 && isspace((unsigned char)*s)) {
            s++;
            len--;
        }
        while (len > 0 && isspace((unsigned char)s[len - 1]))
            len--;
    }
    if (len == 0 || len >= out_sz)
        return -1;
    if (s[0] == '.' || s[len - 1] == '.')
        return -1;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '.'))
            return -1;
        if (c == '.' && i + 1 < len && s[i + 1] == '.')
            return -1;
        out[i] = (char)c;
    }
    out[len] = '\0';
    return 0;
}

static int php_val_has_newline(const char *val)
{
    if (!val)
        return 0;
    for (const char *p = val; *p; p++) {
        if (*p == '\r' || *p == '\n')
            return 1;
    }
    return 0;
}

/**
 * Check if a PHP ini setting name is a PHP_INI_SYSTEM level setting.
 */
static int is_php_ini_system(const char *name)
{
    if (!name)
        return 0;

    for (int i = 0; php_ini_system_settings[i] != NULL; i++) {
        if (strcasecmp(name, php_ini_system_settings[i]) == 0)
            return 1;
    }
    return 0;
}

int exec_php_value(lsi_session_t *session, const htaccess_directive_t *dir)
{
    if (!session || !dir || !dir->name || !dir->value)
        return LSI_ERROR;

    char clean_name[128];
    if (normalize_php_ini_name(dir->name, clean_name, sizeof(clean_name)) != 0 ||
        php_val_has_newline(dir->value)) {
        lsi_log(session, LSI_LOG_WARN,
                "php_value: invalid INI name or newline-injected value ignored (line %d)",
                dir->line_number);
        return LSI_OK;
    }

    /* PHP_INI_SYSTEM settings cannot be set via php_value */
    if (is_php_ini_system(clean_name)) {
        lsi_log(session, LSI_LOG_WARN,
                "php_value: setting '%s' is PHP_INI_SYSTEM level, ignored "
                "(line %d)",
                clean_name, dir->line_number);
        return LSI_OK;
    }

    return lsi_session_set_php_ini(session, clean_name, dir->value, PHP_INI_TYPE_VALUE);
}

int exec_php_flag(lsi_session_t *session, const htaccess_directive_t *dir)
{
    if (!session || !dir || !dir->name || !dir->value)
        return LSI_ERROR;

    char clean_name[128];
    if (normalize_php_ini_name(dir->name, clean_name, sizeof(clean_name)) != 0 ||
        php_val_has_newline(dir->value)) {
        lsi_log(session, LSI_LOG_WARN,
                "php_flag: invalid INI name or newline-injected value ignored (line %d)",
                dir->line_number);
        return LSI_OK;
    }

    /* PHP_INI_SYSTEM settings cannot be set via php_flag */
    if (is_php_ini_system(clean_name)) {
        lsi_log(session, LSI_LOG_WARN,
                "php_flag: setting '%s' is PHP_INI_SYSTEM level, ignored "
                "(line %d)",
                clean_name, dir->line_number);
        return LSI_OK;
    }

    return lsi_session_set_php_ini(session, clean_name, dir->value, PHP_INI_TYPE_FLAG);
}

int exec_php_admin_value(lsi_session_t *session, const htaccess_directive_t *dir)
{
    /* H7: php_admin_value is not allowed in .htaccess for security.
     * It could override disable_functions, open_basedir, etc. */
    lsi_log(session, LSI_LOG_WARN,
            "php_admin_value '%s' is forbidden in .htaccess, ignored (line %d)",
            (dir && dir->name) ? dir->name : "<unknown>", dir ? dir->line_number : 0);
    return 0;
}

int exec_php_admin_flag(lsi_session_t *session, const htaccess_directive_t *dir)
{
    /* H7: php_admin_flag is not allowed in .htaccess for security.
     * It could override disable_functions, open_basedir, etc. */
    lsi_log(session, LSI_LOG_WARN,
            "php_admin_flag '%s' is forbidden in .htaccess, ignored (line %d)",
            (dir && dir->name) ? dir->name : "<unknown>", dir ? dir->line_number : 0);
    return 0;
}
