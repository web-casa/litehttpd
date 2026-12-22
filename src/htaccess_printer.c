/**
 * htaccess_printer.c - .htaccess directive printer implementation
 *
 * Formats a linked list of htaccess_directive_t nodes into canonical
 * .htaccess text. Output is designed to round-trip through htaccess_parse().
 *
 * Validates: Requirements 2.5
 */
#include "htaccess_printer.h"
#include "htaccess_expr.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* ------------------------------------------------------------------ */
/*  Dynamic string buffer                                              */
/* ------------------------------------------------------------------ */

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} strbuf_t;

static int strbuf_init(strbuf_t *sb, size_t initial_cap)
{
    sb->buf = (char *)malloc(initial_cap);
    if (!sb->buf)
        return -1;
    sb->buf[0] = '\0';
    sb->len = 0;
    sb->cap = initial_cap;
    return 0;
}

static int strbuf_ensure(strbuf_t *sb, size_t extra)
{
    if (extra > SIZE_MAX - sb->len - 1)
        return -1;
    size_t needed = sb->len + extra + 1;
    if (needed <= sb->cap)
        return 0;
    size_t new_cap = (sb->cap <= SIZE_MAX / 2) ? sb->cap * 2 : needed;
    if (new_cap < needed)
        new_cap = needed;
    char *tmp = (char *)realloc(sb->buf, new_cap);
    if (!tmp)
        return -1;
    sb->buf = tmp;
    sb->cap = new_cap;
    return 0;
}

static int strbuf_append_n(strbuf_t *sb, const char *s, size_t n)
{
    if (!s || n == 0)
        return 0;
    if (strbuf_ensure(sb, n) != 0)
        return -1;
    memcpy(sb->buf + sb->len, s, n);
    sb->len += n;
    sb->buf[sb->len] = '\0';
    return 0;
}

static int strbuf_append(strbuf_t *sb, const char *s)
{
    if (!s)
        return 0;
    return strbuf_append_n(sb, s, strlen(s));
}

static int strbuf_append_rw_token(strbuf_t *sb, const char *s)
{
    if (!s)
        return 0;
    if (s[0] == '\0')
        return strbuf_append(sb, "\"\"");

    int need_quote = (s[0] == '"' || s[0] == '\'');
    int has_unesc_dq = 0;
    int has_unesc_sq = 0;
    int trailing_bs = 0;

    for (const char *p = s; *p; p++) {
        if (*p == '\\') {
            if (p[1] == '\0') {
                need_quote = 1;
                trailing_bs = 1;
                break;
            }
            p++;
            continue;
        }
        if (isspace((unsigned char)*p))
            need_quote = 1;
        else if (*p == '"')
            has_unesc_dq = 1;
        else if (*p == '\'')
            has_unesc_sq = 1;
    }

    if (!need_quote)
        return strbuf_append(sb, s);

    char q = (has_unesc_dq && !has_unesc_sq && !trailing_bs) ? '\'' : '"';
    if (strbuf_append_n(sb, &q, 1) != 0)
        return -1;
    for (const char *p = s; *p; p++) {
        if (*p == '\\') {
            if (p[1] == '\0') {
                if (strbuf_append(sb, "\\\\") != 0)
                    return -1;
                break;
            }
            if (strbuf_append_n(sb, p, 2) != 0)
                return -1;
            p++;
            continue;
        }
        if (*p == q) {
            if (strbuf_append_n(sb, "\\", 1) != 0 || strbuf_append_n(sb, &q, 1) != 0)
                return -1;
        } else if (strbuf_append_n(sb, p, 1) != 0) {
            return -1;
        }
    }
    return strbuf_append_n(sb, &q, 1);
}

static int contains_ws_keyword_ci(const char *s, const char *kw)
{
    size_t kw_len = strlen(kw);
    for (const char *p = s; *p; p++) {
        if ((*p == ' ' || *p == '\t') && strncasecmp(p + 1, kw, kw_len) == 0)
            return 1;
    }
    return 0;
}

/**
 * Print a Header/RequestHeader value. It is quoted (with `"` and `\\` escaped)
 * only when the bare text would be parsed back differently.
 */
static int strbuf_append_header_value(strbuf_t *sb, const char *s, int quote_spaces)
{
    if (!s)
        return 0;
    size_t len = strlen(s);
    int need_quote = len == 0 || s[0] == '"' || s[0] == '\'' || isspace((unsigned char)s[0]) ||
                     isspace((unsigned char)s[len - 1]) || s[len - 1] == '\\' ||
                     contains_ws_keyword_ci(s, "env=") || strcasestr(s, "expr=") != NULL ||
                     (quote_spaces && (strchr(s, ' ') != NULL || strchr(s, '\t') != NULL));
    if (!need_quote)
        return strbuf_append(sb, s);
    if (strbuf_append_n(sb, "\"", 1) != 0)
        return -1;
    for (const char *p = s; *p; p++) {
        if ((*p == '"' || *p == '\\') && strbuf_append_n(sb, "\\", 1) != 0)
            return -1;
        if (strbuf_append_n(sb, p, 1) != 0)
            return -1;
    }
    return strbuf_append_n(sb, "\"", 1);
}

/* ------------------------------------------------------------------ */
/*  Per-directive printers                                             */
/* ------------------------------------------------------------------ */

/**
 * Append " env=VAR" suffix if the directive has an env condition.
 */
static int print_env_suffix(strbuf_t *sb, const htaccess_directive_t *d)
{
    if (d->env_condition) {
        if (strbuf_append(sb, " env=") != 0)
            return -1;
        if (strbuf_append(sb, d->env_condition) != 0)
            return -1;
    }
    return 0;
}

/**
 * Print a single directive into the string buffer.
 * Returns 0 on success, -1 on allocation failure.
 */
static int print_directive(strbuf_t *sb, const htaccess_directive_t *d)
{
    char tmp[64];

    switch (d->type) {

    /* --- Header directives --- */
    case DIR_HEADER_SET:
        if (strbuf_append(sb, "Header set ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (strbuf_append_header_value(sb, d->value, 0) != 0)
            return -1;
        if (print_env_suffix(sb, d) != 0)
            return -1;
        break;

    case DIR_HEADER_UNSET:
        if (strbuf_append(sb, "Header unset ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (print_env_suffix(sb, d) != 0)
            return -1;
        break;

    case DIR_HEADER_APPEND:
        if (strbuf_append(sb, "Header append ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (strbuf_append_header_value(sb, d->value, 0) != 0)
            return -1;
        if (print_env_suffix(sb, d) != 0)
            return -1;
        break;

    case DIR_HEADER_MERGE:
        if (strbuf_append(sb, "Header merge ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (strbuf_append_header_value(sb, d->value, 0) != 0)
            return -1;
        if (print_env_suffix(sb, d) != 0)
            return -1;
        break;

    case DIR_HEADER_ADD:
        if (strbuf_append(sb, "Header add ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (strbuf_append_header_value(sb, d->value, 0) != 0)
            return -1;
        if (print_env_suffix(sb, d) != 0)
            return -1;
        break;

    /* --- RequestHeader directives --- */
    case DIR_REQUEST_HEADER_SET:
        if (strbuf_append(sb, "RequestHeader set ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, " ") != 0)
                return -1;
            if (strbuf_append_header_value(sb, d->value, 1) != 0)
                return -1;
        }
        if (print_env_suffix(sb, d) != 0)
            return -1;
        break;

    case DIR_REQUEST_HEADER_UNSET:
        if (strbuf_append(sb, "RequestHeader unset ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (print_env_suffix(sb, d) != 0)
            return -1;
        break;

    /* --- PHP directives --- */
    case DIR_PHP_VALUE:
        if (strbuf_append(sb, "php_value ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    case DIR_PHP_FLAG:
        if (strbuf_append(sb, "php_flag ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    case DIR_PHP_ADMIN_VALUE:
        if (strbuf_append(sb, "php_admin_value ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    case DIR_PHP_ADMIN_FLAG:
        if (strbuf_append(sb, "php_admin_flag ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    /* --- Access control directives --- */
    case DIR_ORDER:
        if (d->data.acl.order == ORDER_ALLOW_DENY) {
            if (strbuf_append(sb, "Order Allow,Deny") != 0)
                return -1;
        } else {
            if (strbuf_append(sb, "Order Deny,Allow") != 0)
                return -1;
        }
        break;

    case DIR_ALLOW_FROM:
        if (strbuf_append(sb, "Allow from ") != 0)
            return -1;
        if (strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    case DIR_DENY_FROM:
        if (strbuf_append(sb, "Deny from ") != 0)
            return -1;
        if (strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    /* --- Redirect directives --- */
    case DIR_REDIRECT:
        if (d->directive_name && (strcasecmp(d->directive_name, "RedirectPermanent") == 0 ||
                                  strcasecmp(d->directive_name, "RedirectTemp") == 0)) {
            if (strbuf_append(sb, d->directive_name) != 0)
                return -1;
        } else {
            if (strbuf_append(sb, "Redirect") != 0)
                return -1;
            if (d->data.redirect.status_code != 302) {
                const char *kw = NULL;
                switch (d->data.redirect.status_code) {
                case 301:
                    kw = "permanent";
                    break;
                case 303:
                    kw = "seeother";
                    break;
                case 410:
                    kw = "gone";
                    break;
                }
                if (kw) {
                    if (strbuf_append(sb, " ") != 0)
                        return -1;
                    if (strbuf_append(sb, kw) != 0)
                        return -1;
                } else {
                    snprintf(tmp, sizeof(tmp), " %d", d->data.redirect.status_code);
                    if (strbuf_append(sb, tmp) != 0)
                        return -1;
                }
            }
        }
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (d->name) {
            if (strbuf_append(sb, d->name) != 0)
                return -1;
        }
        if (d->value) {
            if (strbuf_append(sb, " ") != 0)
                return -1;
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_REDIRECT_MATCH:
        if (strbuf_append(sb, "RedirectMatch") != 0)
            return -1;
        if (d->data.redirect.status_code != 302) {
            const char *kw = NULL;
            switch (d->data.redirect.status_code) {
            case 301:
                kw = "permanent";
                break;
            case 303:
                kw = "seeother";
                break;
            case 410:
                kw = "gone";
                break;
            }
            if (kw) {
                if (strbuf_append(sb, " ") != 0)
                    return -1;
                if (strbuf_append(sb, kw) != 0)
                    return -1;
            } else {
                snprintf(tmp, sizeof(tmp), " %d", d->data.redirect.status_code);
                if (strbuf_append(sb, tmp) != 0)
                    return -1;
            }
        }
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (d->data.redirect.pattern) {
            int q = (strchr(d->data.redirect.pattern, ' ') != NULL);
            if (q && strbuf_append(sb, "\"") != 0)
                return -1;
            if (strbuf_append(sb, d->data.redirect.pattern) != 0)
                return -1;
            if (q && strbuf_append(sb, "\"") != 0)
                return -1;
        }
        if (d->value) {
            int q = (strchr(d->value, ' ') != NULL);
            if (strbuf_append(sb, " ") != 0)
                return -1;
            if (q && strbuf_append(sb, "\"") != 0)
                return -1;
            if (strbuf_append(sb, d->value) != 0)
                return -1;
            if (q && strbuf_append(sb, "\"") != 0)
                return -1;
        }
        break;

    /* --- ErrorDocument --- */
    case DIR_ERROR_DOCUMENT:
        snprintf(tmp, sizeof(tmp), "ErrorDocument %d ", d->data.error_doc.error_code);
        if (strbuf_append(sb, tmp) != 0)
            return -1;
        if (d->value && d->value[0] == '"') {
            /* Value already contains quotes (text message mode) — output directly */
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        } else {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_FALLBACK_RESOURCE:
        if (strbuf_append(sb, "FallbackResource ") != 0)
            return -1;
        if (d->value && strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    /* --- FilesMatch block --- */
    case DIR_FILES_MATCH:
        if (strbuf_append(sb, "<FilesMatch \"") != 0)
            return -1;
        if (d->data.files_match.pattern) {
            if (strbuf_append(sb, d->data.files_match.pattern) != 0)
                return -1;
        }
        if (strbuf_append(sb, "\">\n") != 0)
            return -1;
        /* Print nested children */
        for (const htaccess_directive_t *child = d->data.files_match.children; child;
             child = child->next) {
            if (print_directive(sb, child) != 0)
                return -1;
            if (strbuf_append(sb, "\n") != 0)
                return -1;
        }
        if (strbuf_append(sb, "</FilesMatch>") != 0)
            return -1;
        break;

    /* --- IfModule block --- */
    case DIR_IFMODULE:
        if (strbuf_append(sb, "<IfModule ") != 0)
            return -1;
        if (d->name) {
            /* Quote if name contains spaces */
            int needs_quote = (strchr(d->name, ' ') != NULL);
            if (needs_quote && strbuf_append(sb, "\"") != 0)
                return -1;
            if (strbuf_append(sb, d->name) != 0)
                return -1;
            if (needs_quote && strbuf_append(sb, "\"") != 0)
                return -1;
        }
        if (strbuf_append(sb, ">\n") != 0)
            return -1;
        /* Print nested children */
        for (const htaccess_directive_t *child = d->data.ifmodule.children; child;
             child = child->next) {
            if (print_directive(sb, child) != 0)
                return -1;
            if (strbuf_append(sb, "\n") != 0)
                return -1;
        }
        if (strbuf_append(sb, "</IfModule>") != 0)
            return -1;
        break;

    /* --- Header always directives --- */
    case DIR_HEADER_ALWAYS_SET:
        if (strbuf_append(sb, "Header always set ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (strbuf_append_header_value(sb, d->value, 0) != 0)
            return -1;
        if (print_env_suffix(sb, d) != 0)
            return -1;
        break;

    case DIR_HEADER_ALWAYS_UNSET:
        if (strbuf_append(sb, "Header always unset ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (print_env_suffix(sb, d) != 0)
            return -1;
        break;

    case DIR_HEADER_ALWAYS_APPEND:
        if (strbuf_append(sb, "Header always append ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (strbuf_append_header_value(sb, d->value, 0) != 0)
            return -1;
        if (print_env_suffix(sb, d) != 0)
            return -1;
        break;

    case DIR_HEADER_ALWAYS_MERGE:
        if (strbuf_append(sb, "Header always merge ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (strbuf_append_header_value(sb, d->value, 0) != 0)
            return -1;
        if (print_env_suffix(sb, d) != 0)
            return -1;
        break;

    case DIR_HEADER_ALWAYS_ADD:
        if (strbuf_append(sb, "Header always add ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (strbuf_append_header_value(sb, d->value, 0) != 0)
            return -1;
        if (print_env_suffix(sb, d) != 0)
            return -1;
        break;

    /* --- Header edit directives --- */
    case DIR_HEADER_EDIT:
    case DIR_HEADER_EDIT_STAR:
    case DIR_HEADER_ALWAYS_EDIT:
    case DIR_HEADER_ALWAYS_EDIT_STAR: {
        const char *prefix = "Header ";
        if (d->type == DIR_HEADER_ALWAYS_EDIT || d->type == DIR_HEADER_ALWAYS_EDIT_STAR)
            prefix = "Header always ";
        if (strbuf_append(sb, prefix) != 0)
            return -1;
        if (d->type == DIR_HEADER_EDIT_STAR || d->type == DIR_HEADER_ALWAYS_EDIT_STAR) {
            if (strbuf_append(sb, "edit* ") != 0)
                return -1;
        } else {
            if (strbuf_append(sb, "edit ") != 0)
                return -1;
        }
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (d->data.header_ext.edit_pattern) {
            int q = (strchr(d->data.header_ext.edit_pattern, ' ') != NULL);
            if (strbuf_append(sb, " ") != 0)
                return -1;
            if (q && strbuf_append(sb, "\"") != 0)
                return -1;
            if (strbuf_append(sb, d->data.header_ext.edit_pattern) != 0)
                return -1;
            if (q && strbuf_append(sb, "\"") != 0)
                return -1;
        }
        if (d->value) {
            int q = (strchr(d->value, ' ') != NULL);
            if (strbuf_append(sb, " ") != 0)
                return -1;
            if (q && strbuf_append(sb, "\"") != 0)
                return -1;
            if (strbuf_append(sb, d->value) != 0)
                return -1;
            if (q && strbuf_append(sb, "\"") != 0)
                return -1;
        }
        if (print_env_suffix(sb, d) != 0)
            return -1;
        break;
    }

    /* --- Options directive --- */
    case DIR_OPTIONS:
        if (strbuf_append(sb, "Options ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    /* --- Files block --- */
    case DIR_FILES:
        if (strbuf_append(sb, "<Files ") != 0)
            return -1;
        if (d->name) {
            int needs_quote = (strchr(d->name, ' ') != NULL);
            if (needs_quote && strbuf_append(sb, "\"") != 0)
                return -1;
            if (strbuf_append(sb, d->name) != 0)
                return -1;
            if (needs_quote && strbuf_append(sb, "\"") != 0)
                return -1;
        }
        if (strbuf_append(sb, ">\n") != 0)
            return -1;
        /* Print nested children */
        for (const htaccess_directive_t *child = d->data.files.children; child;
             child = child->next) {
            if (print_directive(sb, child) != 0)
                return -1;
            if (strbuf_append(sb, "\n") != 0)
                return -1;
        }
        if (strbuf_append(sb, "</Files>") != 0)
            return -1;
        break;

    /* --- Expires directives --- */
    case DIR_EXPIRES_ACTIVE:
        if (strbuf_append(sb, "ExpiresActive ") != 0)
            return -1;
        if (strbuf_append(sb, d->data.expires.active ? "On" : "Off") != 0)
            return -1;
        break;

    case DIR_EXPIRES_BY_TYPE:
        if (strbuf_append(sb, "ExpiresByType ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (strbuf_append(sb, " \"") != 0)
            return -1;
        if (strbuf_append(sb, d->value) != 0)
            return -1;
        if (strbuf_append(sb, "\"") != 0)
            return -1;
        break;

    case DIR_EXPIRES_DEFAULT:
        if (strbuf_append(sb, "ExpiresDefault \"") != 0)
            return -1;
        if (strbuf_append(sb, d->value) != 0)
            return -1;
        if (strbuf_append(sb, "\"") != 0)
            return -1;
        break;

    /* --- Require directives --- */
    case DIR_REQUIRE_ALL_GRANTED:
        if (strbuf_append(sb, "Require all granted") != 0)
            return -1;
        break;

    case DIR_REQUIRE_ALL_DENIED:
        if (strbuf_append(sb, "Require all denied") != 0)
            return -1;
        break;

    case DIR_REQUIRE_IP:
        if (strbuf_append(sb, "Require ip ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_REQUIRE_NOT_IP:
        if (strbuf_append(sb, "Require not ip ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_REQUIRE_VALID_USER:
        if (strbuf_append(sb, "Require valid-user") != 0)
            return -1;
        break;

    case DIR_REQUIRE_USER:
        if (strbuf_append(sb, "Require user ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_REQUIRE_GROUP:
        if (strbuf_append(sb, "Require group ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_REQUIRE_EXPR:
        if (strbuf_append(sb, d->data.require_expr.negated ? "Require not expr "
                                                           : "Require expr ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        } else if (d->data.require_expr.condition) {
            char *expr_str = expr_to_string((const expr_node_t *)d->data.require_expr.condition);
            if (expr_str) {
                int rc = strbuf_append(sb, expr_str);
                free(expr_str);
                if (rc != 0)
                    return -1;
            }
        }
        break;

    case DIR_REQUIRE_INVALID:
        if (strbuf_append(sb, "Require ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_REQUIRE_ENV:
        if (strbuf_append(sb, "Require env ") != 0)
            return -1;
        if (d->name) {
            if (strbuf_append(sb, d->name) != 0)
                return -1;
        }
        break;

    /* --- Auth directives --- */
    case DIR_AUTH_TYPE:
        if (strbuf_append(sb, "AuthType ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_AUTH_NAME:
        if (strbuf_append(sb, "AuthName \"") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        if (strbuf_append(sb, "\"") != 0)
            return -1;
        break;

    case DIR_AUTH_USER_FILE:
        if (strbuf_append(sb, "AuthUserFile ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_AUTH_GROUP_FILE:
        if (strbuf_append(sb, "AuthGroupFile ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_REQUIRE_ANY_OPEN:
        if (strbuf_append(sb, "<RequireAny>\n") != 0)
            return -1;
        for (const htaccess_directive_t *child = d->data.require_container.children; child;
             child = child->next) {
            if (print_directive(sb, child) != 0)
                return -1;
            if (strbuf_append(sb, "\n") != 0)
                return -1;
        }
        if (strbuf_append(sb, "</RequireAny>") != 0)
            return -1;
        break;

    case DIR_REQUIRE_ALL_OPEN:
        if (strbuf_append(sb, "<RequireAll>\n") != 0)
            return -1;
        for (const htaccess_directive_t *child = d->data.require_container.children; child;
             child = child->next) {
            if (print_directive(sb, child) != 0)
                return -1;
            if (strbuf_append(sb, "\n") != 0)
                return -1;
        }
        if (strbuf_append(sb, "</RequireAll>") != 0)
            return -1;
        break;

    case DIR_REQUIRE_NONE_OPEN:
        if (strbuf_append(sb, "<RequireNone>\n") != 0)
            return -1;
        for (const htaccess_directive_t *child = d->data.require_container.children; child;
             child = child->next) {
            if (print_directive(sb, child) != 0)
                return -1;
            if (strbuf_append(sb, "\n") != 0)
                return -1;
        }
        if (strbuf_append(sb, "</RequireNone>") != 0)
            return -1;
        break;

    /* --- Limit / LimitExcept blocks --- */
    case DIR_LIMIT:
        if (strbuf_append(sb, "<Limit ") != 0)
            return -1;
        if (d->data.limit.methods) {
            if (strbuf_append(sb, d->data.limit.methods) != 0)
                return -1;
        }
        if (strbuf_append(sb, ">\n") != 0)
            return -1;
        for (const htaccess_directive_t *child = d->data.limit.children; child;
             child = child->next) {
            if (print_directive(sb, child) != 0)
                return -1;
            if (strbuf_append(sb, "\n") != 0)
                return -1;
        }
        if (strbuf_append(sb, "</Limit>") != 0)
            return -1;
        break;

    case DIR_LIMIT_EXCEPT:
        if (strbuf_append(sb, "<LimitExcept ") != 0)
            return -1;
        if (d->data.limit.methods) {
            if (strbuf_append(sb, d->data.limit.methods) != 0)
                return -1;
        }
        if (strbuf_append(sb, ">\n") != 0)
            return -1;
        for (const htaccess_directive_t *child = d->data.limit.children; child;
             child = child->next) {
            if (print_directive(sb, child) != 0)
                return -1;
            if (strbuf_append(sb, "\n") != 0)
                return -1;
        }
        if (strbuf_append(sb, "</LimitExcept>") != 0)
            return -1;
        break;

    /* --- Environment variable directives --- */
    case DIR_SETENV:
        if (strbuf_append(sb, "SetEnv ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (d->value) {
            int q = (strchr(d->value, ' ') != NULL);
            if (strbuf_append(sb, " ") != 0)
                return -1;
            if (q && strbuf_append(sb, "\"") != 0)
                return -1;
            if (strbuf_append(sb, d->value) != 0)
                return -1;
            if (q && strbuf_append(sb, "\"") != 0)
                return -1;
        }
        break;

    case DIR_SETENVIF:
    case DIR_SETENVIF_NOCASE:
        if (strbuf_append(sb, d->type == DIR_SETENVIF_NOCASE ? "SetEnvIfNoCase " : "SetEnvIf ") !=
            0)
            return -1;
        if (d->data.envif.attribute) {
            if (strbuf_append(sb, d->data.envif.attribute) != 0)
                return -1;
        }
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (d->data.envif.pattern) {
            int q = (strchr(d->data.envif.pattern, ' ') != NULL);
            if (q && strbuf_append(sb, "\"") != 0)
                return -1;
            if (strbuf_append(sb, d->data.envif.pattern) != 0)
                return -1;
            if (q && strbuf_append(sb, "\"") != 0)
                return -1;
        }
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        /* Only output =value when value is non-empty (omit '=' for unset !var) */
        if (d->value && d->value[0] != '\0') {
            int vq = (strchr(d->value, ' ') != NULL || strchr(d->value, '\t') != NULL);
            if (strbuf_append(sb, "=") != 0)
                return -1;
            if (vq && strbuf_append(sb, "\"") != 0)
                return -1;
            if (strbuf_append(sb, d->value) != 0)
                return -1;
            if (vq && strbuf_append(sb, "\"") != 0)
                return -1;
        }
        break;

    case DIR_BROWSER_MATCH:
        if (strbuf_append(sb, "BrowserMatch ") != 0)
            return -1;
        if (d->data.envif.pattern) {
            int q = (strchr(d->data.envif.pattern, ' ') != NULL);
            if (q && strbuf_append(sb, "\"") != 0)
                return -1;
            if (strbuf_append(sb, d->data.envif.pattern) != 0)
                return -1;
            if (q && strbuf_append(sb, "\"") != 0)
                return -1;
        }
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (strbuf_append(sb, d->name) != 0)
            return -1;
        if (d->value && d->value[0] != '\0') {
            int vq = (strchr(d->value, ' ') != NULL || strchr(d->value, '\t') != NULL);
            if (strbuf_append(sb, "=") != 0)
                return -1;
            if (vq && strbuf_append(sb, "\"") != 0)
                return -1;
            if (strbuf_append(sb, d->value) != 0)
                return -1;
            if (vq && strbuf_append(sb, "\"") != 0)
                return -1;
        }
        break;

    /* --- Brute force protection directives --- */
    case DIR_BRUTE_FORCE_PROTECTION:
        if (strbuf_append(sb, "BruteForceProtection ") != 0)
            return -1;
        if (strbuf_append(sb, d->data.brute_force.enabled ? "On" : "Off") != 0)
            return -1;
        break;

    case DIR_BRUTE_FORCE_ALLOWED_ATTEMPTS:
        snprintf(tmp, sizeof(tmp), "BruteForceAllowedAttempts %d",
                 d->data.brute_force.allowed_attempts);
        if (strbuf_append(sb, tmp) != 0)
            return -1;
        break;

    case DIR_BRUTE_FORCE_WINDOW:
        snprintf(tmp, sizeof(tmp), "BruteForceWindow %d", d->data.brute_force.window_sec);
        if (strbuf_append(sb, tmp) != 0)
            return -1;
        break;

    case DIR_BRUTE_FORCE_ACTION: {
        const char *action_str = "block";
        if (d->data.brute_force.action == BF_ACTION_THROTTLE)
            action_str = "throttle";
        else if (d->data.brute_force.action == BF_ACTION_LOG)
            action_str = "log";
        else if (d->data.brute_force.action == BF_ACTION_CHALLENGE)
            action_str = "challenge";
        else if (d->data.brute_force.action == BF_ACTION_CHALLENGE_DROP)
            action_str = "challenge-drop";
        if (strbuf_append(sb, "BruteForceAction ") != 0)
            return -1;
        if (strbuf_append(sb, action_str) != 0)
            return -1;
        break;
    }

    case DIR_BRUTE_FORCE_THROTTLE_DURATION:
        snprintf(tmp, sizeof(tmp), "BruteForceThrottleDuration %d",
                 d->data.brute_force.throttle_ms);
        if (strbuf_append(sb, tmp) != 0)
            return -1;
        break;

    case DIR_BRUTE_FORCE_X_FORWARDED_FOR:
        if (strbuf_append(sb, "BruteForceXForwardedFor ") != 0)
            return -1;
        if (strbuf_append(sb, d->data.brute_force.enabled ? "On" : "Off") != 0)
            return -1;
        break;

    case DIR_BRUTE_FORCE_WHITELIST:
        if (strbuf_append(sb, "BruteForceWhitelist ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_BRUTE_FORCE_PROTECT_PATH:
        if (strbuf_append(sb, "BruteForceProtectPath ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_BRUTE_FORCE_TRUSTED_PROXY:
        if (strbuf_append(sb, "BruteForceTrustedProxy ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    /* --- LSCache bridge directives (value is a plain string) --- */
    case DIR_CACHE_ENABLE:
        if (strbuf_append(sb, "CacheEnable ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_CACHE_DISABLE:
        if (strbuf_append(sb, "CacheDisable") != 0)
            return -1;
        break;

    case DIR_CACHE_MAX_EXPIRE:
        if (strbuf_append(sb, "CacheMaxExpire ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_CACHE_DEFAULT_EXPIRE:
        if (strbuf_append(sb, "CacheDefaultExpire ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    /* --- Bot challenge --- */
    case DIR_BOT_CHALLENGE:
        if (strbuf_append(sb, "BotChallenge ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_BOT_CHALLENGE_TTL:
        snprintf(tmp, sizeof(tmp), "BotChallengeTTL %s", d->value ? d->value : "");
        if (strbuf_append(sb, tmp) != 0)
            return -1;
        break;

    case DIR_BOT_CHALLENGE_DIFFICULTY:
        snprintf(tmp, sizeof(tmp), "BotChallengeDifficulty %s", d->value ? d->value : "");
        if (strbuf_append(sb, tmp) != 0)
            return -1;
        break;

    case DIR_BOT_CHALLENGE_EXEMPT:
        if (strbuf_append(sb, "BotChallengeExempt ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_BOT_CHALLENGE_TRUSTED_PROXY:
        if (strbuf_append(sb, "BotChallengeTrustedProxy ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_BOT_CHALLENGE_PAGE:
        if (strbuf_append(sb, "BotChallengePage ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_BOT_CHALLENGE_IF:
        if (strbuf_append(sb, "BotChallengeIf \"") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        if (strbuf_append(sb, "\"") != 0)
            return -1;
        break;

    case DIR_BOT_CHALLENGE_MODE:
        if (strbuf_append(sb, "BotChallengeMode ") != 0 ||
            (d->value && strbuf_append(sb, d->value) != 0))
            return -1;
        break;

    case DIR_BOT_CHALLENGE_CONN_LIMIT:
        snprintf(tmp, sizeof(tmp), "BotChallengeConnLimit %s", d->value ? d->value : "");
        if (strbuf_append(sb, tmp) != 0)
            return -1;
        break;

    case DIR_BOT_CHALLENGE_MAX_TRIES:
        snprintf(tmp, sizeof(tmp), "BotChallengeMaxTries %s", d->value ? d->value : "");
        if (strbuf_append(sb, tmp) != 0)
            return -1;
        break;

    case DIR_BOT_CHALLENGE_BLOCK_TTL:
        snprintf(tmp, sizeof(tmp), "BotChallengeBlockTTL %s", d->value ? d->value : "");
        if (strbuf_append(sb, tmp) != 0)
            return -1;
        break;

    case DIR_BOT_CHALLENGE_FAIL_LIMIT:
        snprintf(tmp, sizeof(tmp), "BotChallengeFailLimit %s", d->value ? d->value : "");
        if (strbuf_append(sb, tmp) != 0)
            return -1;
        break;

    case DIR_BOT_CHALLENGE_FAIL_WINDOW:
        snprintf(tmp, sizeof(tmp), "BotChallengeFailWindow %s", d->value ? d->value : "");
        if (strbuf_append(sb, tmp) != 0)
            return -1;
        break;

    case DIR_BOT_CHALLENGE_ROBOT_LIST:
        if (strbuf_append(sb, "BotChallengeRobotList ") != 0 ||
            (d->value && strbuf_append(sb, d->value) != 0))
            return -1;
        break;

    case DIR_BOT_CHALLENGE_ROBOT_HITS:
        snprintf(tmp, sizeof(tmp), "BotChallengeRobotHits %s", d->value ? d->value : "");
        if (strbuf_append(sb, tmp) != 0)
            return -1;
        break;

    case DIR_BOT_CHALLENGE_VERIFY_CAPTCHA:
        if (strbuf_append(sb, "BotChallengeVerifyCaptcha ") != 0 ||
            (d->value && strbuf_append(sb, d->value) != 0))
            return -1;
        break;

    case DIR_BOT_CHALLENGE_ACTION:
        if (strbuf_append(sb, "BotChallengeAction ") != 0 ||
            (d->value && strbuf_append(sb, d->value) != 0))
            return -1;
        break;

    case DIR_BOT_CHALLENGE_ESCALATE:
        if (strbuf_append(sb, "BotChallengeEscalate ") != 0 ||
            (d->value && strbuf_append(sb, d->value) != 0))
            return -1;
        break;

    case DIR_BOT_CHALLENGE_PRESET:
        if (strbuf_append(sb, "BotChallengePreset ") != 0 ||
            (d->value && strbuf_append(sb, d->value) != 0))
            return -1;
        break;

    case DIR_BOT_CHALLENGE_DEBUG_HEADER:
        if (strbuf_append(sb, "BotChallengeDebugHeader ") != 0 ||
            (d->value && strbuf_append(sb, d->value) != 0))
            return -1;
        break;

    case DIR_BOT_CHALLENGE_PROVIDER:
        if (strbuf_append(sb, "BotChallengeProvider ") != 0 ||
            (d->value && strbuf_append(sb, d->value) != 0))
            return -1;
        break;

    case DIR_ALTCHA_MAX_NUMBER:
        snprintf(tmp, sizeof(tmp), "AltchaMaxNumber %s", d->value ? d->value : "");
        if (strbuf_append(sb, tmp) != 0)
            return -1;
        break;

    case DIR_ALTCHA_TTL:
        snprintf(tmp, sizeof(tmp), "AltchaTTL %s", d->value ? d->value : "");
        if (strbuf_append(sb, tmp) != 0)
            return -1;
        break;

    case DIR_ALTCHA_INVISIBLE:
        if (strbuf_append(sb, "AltchaInvisible ") != 0 ||
            (d->value && strbuf_append(sb, d->value) != 0))
            return -1;
        break;

    case DIR_ALTCHA_IF:
        if (strbuf_append(sb, "AltchaIf \"") != 0 ||
            (d->value && strbuf_append(sb, d->value) != 0) || strbuf_append(sb, "\"") != 0)
            return -1;
        break;

    /* --- ESI body processing opt-in --- */
    case DIR_ESI_ENABLE:
        if (strbuf_append(sb, "EsiEnable ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_ESI_REQUIRE_RESPONSE_HEADER:
        if (strbuf_append(sb, "EsiRequireResponseHeader ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_ESI_INCLUDE_ALLOW_PREFIX:
        if (strbuf_append(sb, "EsiIncludeAllowPrefix ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    /* --- ModSecurity bridge --- */
    case DIR_SEC_RULE_ENGINE:
        if (strbuf_append(sb, "SecRuleEngine ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    /* --- Per-IP rate limiting --- */
    case DIR_RATE_LIMIT:
        if (strbuf_append(sb, "RateLimit ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    /* --- Handler/Type directives --- */
    case DIR_ADD_HANDLER:
        if (strbuf_append(sb, "AddHandler ") != 0)
            return -1;
        if (d->name) {
            if (strbuf_append(sb, d->name) != 0)
                return -1;
        }
        if (d->value) {
            if (strbuf_append(sb, " ") != 0)
                return -1;
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_SET_HANDLER:
        if (strbuf_append(sb, "SetHandler ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_ADD_TYPE:
        if (strbuf_append(sb, "AddType ") != 0)
            return -1;
        if (d->name) {
            if (strbuf_append(sb, d->name) != 0)
                return -1;
        }
        if (d->value) {
            if (strbuf_append(sb, " ") != 0)
                return -1;
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_DIRECTORY_INDEX:
        if (strbuf_append(sb, "DirectoryIndex ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_FORCE_TYPE:
        if (strbuf_append(sb, "ForceType ") != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_ADD_ENCODING:
        if (strbuf_append(sb, "AddEncoding ") != 0)
            return -1;
        if (d->name) {
            if (strbuf_append(sb, d->name) != 0)
                return -1;
        }
        if (d->value) {
            if (strbuf_append(sb, " ") != 0)
                return -1;
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_ADD_CHARSET:
        if (strbuf_append(sb, "AddCharset ") != 0)
            return -1;
        if (d->name) {
            if (strbuf_append(sb, d->name) != 0)
                return -1;
        }
        if (d->value) {
            if (strbuf_append(sb, " ") != 0)
                return -1;
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    /* --- Rewrite directives --- */
    case DIR_REWRITE_ENGINE:
        if (strbuf_append(sb, "RewriteEngine ") != 0)
            return -1;
        if (d->name && strbuf_append(sb, d->name) != 0)
            return -1;
        break;

    case DIR_REWRITE_BASE:
        if (strbuf_append(sb, "RewriteBase ") != 0)
            return -1;
        if (d->value && strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    case DIR_REWRITE_COND:
        if (strbuf_append(sb, "RewriteCond ") != 0)
            return -1;
        if (d->name && strbuf_append_rw_token(sb, d->name) != 0)
            return -1;
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (d->data.rewrite_cond.cond_pattern &&
            strbuf_append_rw_token(sb, d->data.rewrite_cond.cond_pattern) != 0)
            return -1;
        /* Use stored raw flags for lossless round-trip; fallback to
         * reconstructing from parsed booleans if flags_raw is NULL */
        if (d->data.rewrite_cond.flags_raw) {
            if (strbuf_append(sb, " ") != 0)
                return -1;
            if (strbuf_append(sb, d->data.rewrite_cond.flags_raw) != 0)
                return -1;
        } else if (d->data.rewrite_cond.nocase || d->data.rewrite_cond.or_next) {
            if (strbuf_append(sb, " [") != 0)
                return -1;
            int need_comma = 0;
            if (d->data.rewrite_cond.nocase) {
                if (strbuf_append(sb, "NC") != 0)
                    return -1;
                need_comma = 1;
            }
            if (d->data.rewrite_cond.or_next) {
                if (need_comma && strbuf_append(sb, ",") != 0)
                    return -1;
                if (strbuf_append(sb, "OR") != 0)
                    return -1;
            }
            if (strbuf_append(sb, "]") != 0)
                return -1;
        }
        break;

    case DIR_REWRITE_RULE:
        /* Print associated conditions first */
        for (const htaccess_directive_t *cond = d->data.rewrite_rule.conditions; cond;
             cond = cond->next) {
            if (print_directive(sb, cond) != 0)
                return -1;
            if (strbuf_append(sb, "\n") != 0)
                return -1;
        }
        if (strbuf_append(sb, "RewriteRule ") != 0)
            return -1;
        if (d->data.rewrite_rule.pattern &&
            strbuf_append_rw_token(sb, d->data.rewrite_rule.pattern) != 0)
            return -1;
        if (strbuf_append(sb, " ") != 0)
            return -1;
        if (d->value && strbuf_append_rw_token(sb, d->value) != 0)
            return -1;
        if (d->data.rewrite_rule.flags_raw) {
            if (strbuf_append(sb, " ") != 0)
                return -1;
            if (strbuf_append(sb, d->data.rewrite_rule.flags_raw) != 0)
                return -1;
        }
        break;

    /* --- Phase 1 directives --- */
    case DIR_ADD_DEFAULT_CHARSET:
        if (strbuf_append(sb, "AddDefaultCharset ") != 0)
            return -1;
        if (d->value && strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    case DIR_DEFAULT_TYPE:
        if (strbuf_append(sb, "DefaultType ") != 0)
            return -1;
        if (d->value && strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    case DIR_REMOVE_TYPE:
        if (strbuf_append(sb, "RemoveType ") != 0)
            return -1;
        if (d->value && strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    case DIR_REMOVE_HANDLER:
        if (strbuf_append(sb, "RemoveHandler ") != 0)
            return -1;
        if (d->value && strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    case DIR_ACTION:
        if (strbuf_append(sb, "Action ") != 0)
            return -1;
        if (d->name && strbuf_append(sb, d->name) != 0)
            return -1;
        if (d->value) {
            if (strbuf_append(sb, " ") != 0)
                return -1;
            if (strbuf_append(sb, d->value) != 0)
                return -1;
        }
        break;

    case DIR_SATISFY:
        if (strbuf_append(sb, "Satisfy ") != 0)
            return -1;
        if (d->value && strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    /* --- RewriteOptions --- */
    case DIR_REWRITE_OPTIONS:
        if (strbuf_append(sb, "RewriteOptions ") != 0)
            return -1;
        if (d->value && strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    /* --- RewriteMap --- */
    case DIR_REWRITE_MAP:
        if (strbuf_append(sb, "RewriteMap ") != 0)
            return -1;
        if (d->data.rewrite_map.map_name)
            if (strbuf_append(sb, d->data.rewrite_map.map_name) != 0)
                return -1;
        if (d->data.rewrite_map.map_type) {
            if (strbuf_append(sb, " ") != 0)
                return -1;
            if (strbuf_append(sb, d->data.rewrite_map.map_type) != 0)
                return -1;
            if (d->data.rewrite_map.map_source) {
                if (strbuf_append(sb, ":") != 0)
                    return -1;
                if (strbuf_append(sb, d->data.rewrite_map.map_source) != 0)
                    return -1;
            }
        }
        break;

    /* --- If/ElseIf/Else conditional blocks --- */
    case DIR_IF:
    case DIR_ELSEIF: {
        const char *tag = (d->type == DIR_IF) ? "<If" : "<ElseIf";
        if (strbuf_append(sb, tag) != 0)
            return -1;
        if (d->data.if_block.condition) {
            char *expr_str = expr_to_string((const expr_node_t *)d->data.if_block.condition);
            if (expr_str) {
                if (strbuf_append(sb, " \"") != 0) {
                    free(expr_str);
                    return -1;
                }
                if (strbuf_append(sb, expr_str) != 0) {
                    free(expr_str);
                    return -1;
                }
                if (strbuf_append(sb, "\"") != 0) {
                    free(expr_str);
                    return -1;
                }
                free(expr_str);
            }
        }
        if (strbuf_append(sb, ">\n") != 0)
            return -1;
        for (const htaccess_directive_t *child = d->data.if_block.children; child;
             child = child->next) {
            if (print_directive(sb, child) != 0)
                return -1;
            if (strbuf_append(sb, "\n") != 0)
                return -1;
        }
        if (d->type == DIR_IF) {
            if (strbuf_append(sb, "</If>") != 0)
                return -1;
        } else {
            if (strbuf_append(sb, "</ElseIf>") != 0)
                return -1;
        }
        break;
    }

    case DIR_ELSE:
        if (strbuf_append(sb, "<Else>\n") != 0)
            return -1;
        for (const htaccess_directive_t *child = d->data.if_block.children; child;
             child = child->next) {
            if (print_directive(sb, child) != 0)
                return -1;
            if (strbuf_append(sb, "\n") != 0)
                return -1;
        }
        if (strbuf_append(sb, "</Else>") != 0)
            return -1;
        break;

    case DIR_AI_POLICY: {
        static const char *const act_names[] = {"", "allow", "deny", "payment", "challenge"};
        if (strbuf_append(sb, "AIPolicy") != 0)
            return -1;
        if (d->data.ai_policy.is_off) {
            if (strbuf_append(sb, " Off") != 0)
                return -1;
        } else {
            if (d->data.ai_policy.search_act >= 1 && d->data.ai_policy.search_act <= 4) {
                if (strbuf_append(sb, " search=") != 0 ||
                    strbuf_append(sb, act_names[d->data.ai_policy.search_act]) != 0)
                    return -1;
            }
            if (d->data.ai_policy.train_act >= 1 && d->data.ai_policy.train_act <= 4) {
                if (strbuf_append(sb, " ai-train=") != 0 ||
                    strbuf_append(sb, act_names[d->data.ai_policy.train_act]) != 0)
                    return -1;
            }
            if (d->data.ai_policy.input_act >= 1 && d->data.ai_policy.input_act <= 4) {
                if (strbuf_append(sb, " ai-input=") != 0 ||
                    strbuf_append(sb, act_names[d->data.ai_policy.input_act]) != 0)
                    return -1;
            }
        }
        break;
    }

    case DIR_AI_POLICY_SIGNAL:
        if (strbuf_append(sb, d->data.ai_policy.signal_on ? "AIPolicySignal On"
                                                          : "AIPolicySignal Off") != 0)
            return -1;
        break;

    case DIR_AI_POLICY_LICENSE:
        if (strbuf_append(sb, "AIPolicyLicense ") != 0)
            return -1;
        if (strbuf_append(sb, d->value ? d->value : "Off") != 0)
            return -1;
        break;

    case DIR_AI_POLICY_EXEMPT:
        if (strbuf_append(sb, "AIPolicyExempt ") != 0)
            return -1;
        if (d->value && strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    case DIR_AI_POLICY_BOT: {
        static const char *const cat_names[] = {"none", "search", "ai-train", "ai-input"};
        const char *cat =
            (d->data.ai_policy.bot_cat <= 3) ? cat_names[d->data.ai_policy.bot_cat] : "none";
        if (strbuf_append(sb, "AIPolicyBot ") != 0 || strbuf_append(sb, cat) != 0 ||
            strbuf_append(sb, " ") != 0)
            return -1;
        if (d->value && strbuf_append(sb, d->value) != 0)
            return -1;
        break;
    }

    case DIR_VERIFIED_BOT:
        if (strbuf_append(sb,
                          d->data.verified_bot.enabled ? "VerifiedBot On" : "VerifiedBot Off") != 0)
            return -1;
        break;

    case DIR_VERIFIED_BOT_NONCE_REPLAY:
        if (strbuf_append(sb, d->data.verified_bot.enabled ? "VerifiedBotNonceReplay On"
                                                           : "VerifiedBotNonceReplay Off") != 0)
            return -1;
        break;

    case DIR_VERIFIED_BOT_MAX_WINDOW: {
        int32_t win = d->data.verified_bot.max_window > 0 ? d->data.verified_bot.max_window : 300;
        snprintf(tmp, sizeof(tmp), "VerifiedBotMaxWindow %d", (int)win);
        if (strbuf_append(sb, tmp) != 0)
            return -1;
        break;
    }

    case DIR_VERIFIED_BOT_SIG_POLICY:
        if (strbuf_append(sb, d->data.verified_bot.sig_policy ? "VerifiedBotSigPolicy compat"
                                                              : "VerifiedBotSigPolicy strict") != 0)
            return -1;
        break;

    case DIR_AI_POLICY_VERIFY: {
        static const char *const vmodes[] = {"Off", "spoof-deny", "spoof-challenge",
                                             "require-verified"};
        const char *vm =
            (d->data.ai_policy.verify_mode <= 3) ? vmodes[d->data.ai_policy.verify_mode] : "Off";
        if (strbuf_append(sb, "AIPolicyVerify ") != 0 || strbuf_append(sb, vm) != 0)
            return -1;
        break;
    }

    case DIR_CACHE_LOOKUP: {
        const char *kw = (d->directive_name && strcasecmp(d->directive_name, "CacheEngine") == 0)
                             ? "CacheEngine "
                             : "CacheLookup ";
        if (strbuf_append(sb, kw) != 0 || strbuf_append(sb, d->value ? d->value : "on") != 0)
            return -1;
        break;
    }

    case DIR_LITEMAGE:
        if (strbuf_append(sb, "LiteMage ") != 0 ||
            strbuf_append(sb, d->value ? d->value : "on") != 0)
            return -1;
        break;

    case DIR_EDGE_API_KEY:
        if (!d->value || strcmp(d->value, "__invalid__") == 0) {
            if (strbuf_append(sb, "# invalid EdgeApiKey") != 0)
                return -1;
            break;
        }
        if (strbuf_append(sb, "EdgeApiKey ") != 0 || strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    case DIR_EDGE_API_KEY_HEADER:
        if (!d->value || strcmp(d->value, "__invalid__") == 0) {
            if (strbuf_append(sb, "# invalid EdgeApiKeyHeader") != 0)
                return -1;
            break;
        }
        if (strbuf_append(sb, "EdgeApiKeyHeader ") != 0 || strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    case DIR_EDGE_JWT_VERIFY:
        if (!d->value || strcmp(d->value, "__invalid__") == 0) {
            if (strbuf_append(sb, "# invalid EdgeJwtVerify") != 0)
                return -1;
            break;
        }
        if (strbuf_append(sb, "EdgeJwtVerify ") != 0 || strbuf_append(sb, d->value) != 0)
            return -1;
        break;

    default:
        /* Unknown directive type — skip silently */
        break;
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/*  Public API                                                         */
/* ------------------------------------------------------------------ */

char *htaccess_print(const htaccess_directive_t *head)
{
    if (!head)
        return NULL;

    strbuf_t sb;
    if (strbuf_init(&sb, 256) != 0)
        return NULL;

    int first = 1;
    for (const htaccess_directive_t *d = head; d; d = d->next) {
        if (!first) {
            if (strbuf_append(&sb, "\n") != 0) {
                free(sb.buf);
                return NULL;
            }
        }
        first = 0;

        if (print_directive(&sb, d) != 0) {
            free(sb.buf);
            return NULL;
        }
    }

    /* Append trailing newline */
    if (strbuf_append(&sb, "\n") != 0) {
        free(sb.buf);
        return NULL;
    }

    return sb.buf;
}
