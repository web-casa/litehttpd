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
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "htaccess_exec_php.h"
#include <ctype.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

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
    for (const unsigned char *p = (const unsigned char *)val; *p; p++) {
        if (*p == '\r' || *p == '\n' || (*p < 0x20 && *p != '\t'))
            return 1;
    }
    return 0;
}

static void unquote_php_value(const char *raw, char *out, size_t out_sz)
{
    if (!out || out_sz == 0)
        return;
    out[0] = '\0';
    if (!raw)
        return;
    const char *s = raw;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)*s)) {
        s++;
        len--;
    }
    while (len > 0 && isspace((unsigned char)s[len - 1]))
        len--;
    if (len >= 2 && ((s[0] == '"' && s[len - 1] == '"') || (s[0] == '\'' && s[len - 1] == '\''))) {
        char q = s[0];
        int inner_q = 0;
        for (size_t i = 1; i + 1 < len; i++) {
            if (s[i] == q) {
                inner_q = 1;
                break;
            }
        }
        if (!inner_q) {
            s++;
            len -= 2;
        }
    }
    if (len >= out_sz)
        len = out_sz - 1;
    if (len > 0)
        memcpy(out, s, len);
    out[len] = '\0';
}

static int has_strict_php_basename(const char *path)
{
    if (!path)
        return 0;
    size_t n = strlen(path);
    if (n < 5)
        return 0;
    if (strcmp(path + n - 4, ".php") != 0)
        return 0;
    const char *slash = strrchr(path, '/');
    const char *base = slash ? (slash + 1) : path;
    /* Reject hidden ".php" with empty stem */
    return (base[0] != '\0' && strcmp(base, ".php") != 0);
}

static int path_has_dotdot_seg(const char *p)
{
    if (!p)
        return 1;
    for (const char *s = p; *s;) {
        while (*s == '/' || *s == '\\')
            s++;
        const char *start = s;
        while (*s && *s != '/' && *s != '\\')
            s++;
        if ((size_t)(s - start) == 2 && start[0] == '.' && start[1] == '.')
            return 1;
    }
    return 0;
}

/**
 * Confined PHP_INI_PERDIR sandbox for auto_prepend_file / auto_append_file:
 * PHP's LSAPI SAPI does not read .user.ini, so security plugins (e.g. Wordfence
 * Extended Protection) set `php_value auto_prepend_file '/docroot/wordfence-waf.php'`
 * in .htaccess. Allow ONLY:
 *   1. "none" or "" (explicit clear) when doc_root resolves cleanly, OR
 *   2. A regular, non-world-writable .php file whose canonical realpath() is
 *      strictly inside realpath(doc_root) (blocks /tmp, stream wrappers,
 *      symlinks escaping doc_root, and symlinks to uploaded .jpg/.txt polyglots).
 * Heap scratch keeps worker stack frame <= 8 KB (AGENTS.md §4.3).
 */
static int validate_confined_auto_file(lsi_session_t *session, const char *clean_val,
                                       char *resolved_out, size_t resolved_cap)
{
    if (!session || !clean_val || !resolved_out || resolved_cap < 8)
        return -1;

    int dr_len = 0;
    const char *dr = lsi_session_get_doc_root(session, &dr_len);
    if (!dr || dr_len <= 0)
        return -1;

    struct {
        char dr_nul[PATH_MAX];
        char real_root[PATH_MAX];
        char cand[PATH_MAX];
        char real_target[PATH_MAX];
    } *sc = calloc(1, sizeof(*sc));
    if (!sc)
        return -1;

    if ((size_t)dr_len >= sizeof(sc->dr_nul)) {
        free(sc);
        return -1;
    }
    memcpy(sc->dr_nul, dr, (size_t)dr_len);
    sc->dr_nul[dr_len] = '\0';

    if (!realpath(sc->dr_nul, sc->real_root)) {
        free(sc);
        return -1;
    }
    size_t rr_len = strlen(sc->real_root);
    while (rr_len > 1 && sc->real_root[rr_len - 1] == '/')
        sc->real_root[--rr_len] = '\0';

    if (clean_val[0] == '\0' || strcasecmp(clean_val, "none") == 0) {
        snprintf(resolved_out, resolved_cap, "%s", clean_val);
        free(sc);
        return 0;
    }

    /* Block stream wrappers (php://, phar://, data://, etc.), UNC, and '..' */
    if (strstr(clean_val, "://") || strchr(clean_val, '\\') || path_has_dotdot_seg(clean_val) ||
        !has_strict_php_basename(clean_val)) {
        free(sc);
        return -1;
    }

    int cn;
    if (clean_val[0] == '/')
        cn = snprintf(sc->cand, sizeof(sc->cand), "%s", clean_val);
    else
        cn = snprintf(sc->cand, sizeof(sc->cand), "%s/%s", (rr_len == 1) ? "" : sc->real_root,
                      clean_val);
    if (cn <= 0 || (size_t)cn >= sizeof(sc->cand)) {
        free(sc);
        return -1;
    }

    if (!realpath(sc->cand, sc->real_target)) {
        free(sc);
        return -1;
    }

    /* Must be strictly inside real_root (never real_root itself or sibling prefix) */
    int inside = 0;
    if (rr_len == 1 && sc->real_root[0] == '/')
        inside = (sc->real_target[0] == '/' && sc->real_target[1] != '\0');
    else
        inside = (strncmp(sc->real_target, sc->real_root, rr_len) == 0 &&
                  sc->real_target[rr_len] == '/' && sc->real_target[rr_len + 1] != '\0');

    if (!inside || !has_strict_php_basename(sc->real_target)) {
        free(sc);
        return -1;
    }

    /* Validate resolved path has zero control/INI-delimiter characters before
     * lsi_session_set_php_ini() serializes it into newline-delimited PHP_VALUE. */
    for (const unsigned char *rp = (const unsigned char *)sc->real_target; *rp; rp++) {
        if (*rp < 0x20 || *rp == 0x7f || *rp == '=' || *rp == ';') {
            free(sc);
            return -1;
        }
    }

    /* Reject world-writable ancestor directories inside real_root so an untrusted
     * local writer cannot swap directory components between validation and PHP open. */
    {
        snprintf(sc->cand, sizeof(sc->cand), "%s", sc->real_target);
        char *slash = strrchr(sc->cand, '/');
        while (slash && (size_t)(slash - sc->cand) >= rr_len) {
            if (slash == sc->cand)
                sc->cand[1] = '\0';
            else
                *slash = '\0';
            struct stat dst;
            if (stat(sc->cand, &dst) != 0 || !S_ISDIR(dst.st_mode) ||
                (dst.st_mode & S_IWOTH) != 0) {
                free(sc);
                return -1;
            }
            if ((size_t)strlen(sc->cand) <= rr_len)
                break;
            slash = strrchr(sc->cand, '/');
        }
    }

    int fd = open(sc->real_target, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        free(sc);
        return -1;
    }
    struct stat st;
    int ok = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & S_IWOTH) == 0);
    close(fd);
    if (!ok) {
        free(sc);
        return -1;
    }

    size_t rt_len = strlen(sc->real_target);
    if (rt_len >= resolved_cap) {
        free(sc);
        return -1;
    }
    memcpy(resolved_out, sc->real_target, rt_len + 1);
    free(sc);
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
    if (normalize_php_ini_name(dir->name, clean_name, sizeof(clean_name)) != 0) {
        lsi_log(session, LSI_LOG_WARN, "php_value: invalid INI name ignored (line %d)",
                dir->line_number);
        return LSI_OK;
    }

    int is_auto_file = (strcasecmp(clean_name, "auto_prepend_file") == 0 ||
                        strcasecmp(clean_name, "auto_append_file") == 0);
    if (php_val_has_newline(dir->value)) {
        lsi_log(session, LSI_LOG_WARN, "php_value: newline-injected value rejected (line %d)",
                dir->line_number);
        return is_auto_file ? LSI_ERROR : LSI_OK;
    }

    struct {
        char clean_val[PATH_MAX];
        char resolved[PATH_MAX];
    } *vsc = calloc(1, sizeof(*vsc));
    if (!vsc)
        return LSI_ERROR;

    unquote_php_value(dir->value, vsc->clean_val, sizeof(vsc->clean_val));
    if (php_val_has_newline(vsc->clean_val)) {
        free(vsc);
        return is_auto_file ? LSI_ERROR : LSI_OK;
    }

    if (is_auto_file) {
        if (validate_confined_auto_file(session, vsc->clean_val, vsc->resolved,
                                        sizeof(vsc->resolved)) != 0) {
            lsi_log(session, LSI_LOG_ERROR,
                    "php_value: '%s' rejected by doc_root .php confinement — failing closed "
                    "(line %d)",
                    clean_name, dir->line_number);
            free(vsc);
            return LSI_ERROR;
        }
        int rc = lsi_session_set_php_ini(session, clean_name, vsc->resolved, PHP_INI_TYPE_VALUE);
        free(vsc);
        return rc;
    }

    /* PHP_INI_SYSTEM settings cannot be set via php_value */
    if (is_php_ini_system(clean_name)) {
        lsi_log(session, LSI_LOG_WARN,
                "php_value: setting '%s' is PHP_INI_SYSTEM level, ignored "
                "(line %d)",
                clean_name, dir->line_number);
        free(vsc);
        return LSI_OK;
    }

    int rc = lsi_session_set_php_ini(session, clean_name, vsc->clean_val, PHP_INI_TYPE_VALUE);
    free(vsc);
    return rc;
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

    char clean_flag[32];
    unquote_php_value(dir->value, clean_flag, sizeof(clean_flag));
    if (!clean_flag[0] || php_val_has_newline(clean_flag))
        return LSI_OK;

    return lsi_session_set_php_ini(session, clean_name, clean_flag, PHP_INI_TYPE_FLAG);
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
