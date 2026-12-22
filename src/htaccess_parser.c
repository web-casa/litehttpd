/**
 * htaccess_parser.c - .htaccess file parser implementation
 *
 * Parses .htaccess content line-by-line into a linked list of
 * htaccess_directive_t nodes. Supports all 28 directive types and
 * nested FilesMatch blocks.
 *
 * Validates: Requirements 2.1, 2.2, 2.3, 9.1
 */
#include "htaccess_parser.h"
#include "htaccess_cidr.h"
#include "htaccess_expires.h"
#include "htaccess_expr.h"
#include "htaccess_regex.h"
#include "htaccess_rewrite_native.h"
#include "litehttpd_rs.h"
#include "ls.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdio.h>

/* ------------------------------------------------------------------ */
/*  Internal helpers                                                    */
/* ------------------------------------------------------------------ */

/** Skip leading whitespace. */
static const char *skip_ws(const char *p)
{
    while (*p && isspace((unsigned char)*p))
        p++;
    return p;
}

/** Skip trailing whitespace in-place and return trimmed length. */
static size_t trimmed_len(const char *s, size_t len)
{
    while (len > 0 && isspace((unsigned char)s[len - 1]))
        len--;
    return len;
}

/**
 * Case-insensitive match of a keyword at position p.
 * Returns pointer past keyword if matched (followed by space or NUL),
 * or NULL on mismatch.
 */
static const char *match_kw(const char *p, const char *kw)
{
    size_t n = strlen(kw);
    if (strncasecmp(p, kw, n) != 0)
        return NULL;
    if (p[n] != '\0' && !isspace((unsigned char)p[n]))
        return NULL;
    return p + n;
}

/**
 * Extract the next whitespace-delimited token from *pp.
 * Returns a strdup'd copy, advances *pp past the token.
 * Returns NULL if no token available.
 */
static char *next_token(const char **pp)
{
    const char *p = skip_ws(*pp);
    if (!*p)
        return NULL;

    const char *start = p;
    /* Handle double- or single-quoted token */
    if (*p == '"' || *p == '\'') {
        char q = *p;
        start = ++p;
        while (*p && *p != q)
            p++;
        char *tok = strndup(start, (size_t)(p - start));
        if (*p == q)
            p++;
        *pp = p;
        return tok;
    }

    while (*p && !isspace((unsigned char)*p))
        p++;
    char *tok = strndup(start, (size_t)(p - start));
    *pp = p;
    return tok;
}

/**
 * Get the rest of the line (trimmed) as a strdup'd string.
 * Returns NULL if nothing remains.
 */
static char *rest_of_line(const char **pp)
{
    const char *p = skip_ws(*pp);
    if (!*p)
        return NULL;

    size_t len = strlen(p);
    len = trimmed_len(p, len);
    if (len == 0)
        return NULL;

    /* Handle outer "..." or '...' when no unescaped matching quote appears inside */
    if ((*p == '"' || *p == '\'') && len >= 2 && p[len - 1] == *p) {
        char q = *p;
        int inner_quote = 0;
        for (size_t i = 1; i + 1 < len; i++) {
            if (p[i] == '\\' && i + 2 < len) {
                i++;
                continue;
            }
            if (p[i] == q) {
                inner_quote = 1;
                break;
            }
        }
        if (!inner_quote) {
            char *s = strndup(p + 1, len - 2);
            *pp = p + len;
            return s;
        }
    }

    char *s = strndup(p, len);
    *pp = p + len;
    return s;
}

/**
 * Get the rest of the line (trimmed) as a strdup'd string, preserving quotes.
 * Used for ErrorDocument values where the leading quote is semantically significant.
 */
static char *rest_of_line_raw(const char **pp)
{
    const char *p = skip_ws(*pp);
    if (!*p)
        return NULL;
    size_t len = strlen(p);
    len = trimmed_len(p, len);
    if (len == 0)
        return NULL;
    char *s = strndup(p, len);
    *pp = p + len;
    return s;
}

/**
 * Get the rest of the line (trimmed) as an ap_expr expression string.
 * Unlike rest_of_line(), only strips an outer "..." pair if the opening quote
 * closes at the VERY END of the expression (no unescaped '"' in between).
 * This preserves expressions like `"%{REQUEST_URI}" == "/admin"` intact while
 * still unwrapping `"%{REQUEST_URI} =~ /admin/"`.
 */
static char *rest_of_line_expr(const char **pp)
{
    const char *p = skip_ws(*pp);
    if (!*p)
        return NULL;
    size_t len = strlen(p);
    len = trimmed_len(p, len);
    if (len == 0)
        return NULL;

    if (*p == '"' && len >= 2 && p[len - 1] == '"') {
        int inner_quote = 0;
        for (size_t i = 1; i + 1 < len; i++) {
            if (p[i] == '\\' && i + 2 < len) {
                i++;
                continue;
            }
            if (p[i] == '"') {
                inner_quote = 1;
                break;
            }
        }
        if (!inner_quote) {
            char *s = strndup(p + 1, len - 2);
            *pp = p + len;
            return s;
        }
    }

    char *s = strndup(p, len);
    *pp = p + len;
    return s;
}

/** Allocate a zeroed directive node. */
static htaccess_directive_t *alloc_directive(directive_type_t type, int line)
{
    htaccess_directive_t *d = (htaccess_directive_t *)calloc(1, sizeof(*d));
    if (d) {
        d->type = type;
        d->line_number = line;
        d->directive_name = directive_default_name(type);
    }
    return d;
}

/** Append directive (or linked list of directives) to tail of list. */
static void append_directive(htaccess_directive_t **head, htaccess_directive_t **tail,
                             htaccess_directive_t *node)
{
    if (!node)
        return;
    htaccess_directive_t *last = node;
    while (last->next)
        last = last->next;
    if (!*head) {
        *head = node;
        *tail = last;
    } else {
        (*tail)->next = node;
        *tail = last;
    }
}

/* ------------------------------------------------------------------ */
/*  Individual directive parsers                                        */
/*  Each returns a directive node or NULL on parse failure.             */
/* ------------------------------------------------------------------ */

/**
 * Extract env=VAR or env=!VAR condition from the end of a value string.
 * Modifies the value string in-place (truncates). Returns strdup'd condition
 * name (e.g. "HTTPS" or "!NOSSL"), or NULL if no env= condition found.
 */
static char *extract_env_condition(char *value)
{
    if (!value)
        return NULL;

    /* Find the last closing quote to determine where the value ends.
     * " env=" inside a quoted value is literal, not a condition suffix.
     * Only match " env=" that appears AFTER the last closing quote. */
    char *search_start = value;
    char *last_dq = strrchr(value, '"');
    char *last_sq = strrchr(value, '\'');
    char *last_quote = last_dq;
    if (last_sq && (!last_quote || last_sq > last_quote))
        last_quote = last_sq;
    if (last_quote)
        search_start = last_quote + 1;

    /* Find the last whitespace-preceded case-insensitive "env=" in the suffix area. */
    char *env_pos = NULL;
    for (char *s = search_start; *s; s++) {
        if ((s[0] == ' ' || s[0] == '\t') && strncasecmp(s + 1, "env=", 4) == 0)
            env_pos = s;
    }
    if (!env_pos)
        return NULL;

    /* Extract the var name (everything after "env=") */
    char *var_start = env_pos + 5; /* skip " env=" */
    if (*var_start == '\0')
        return NULL;

    /* Trim trailing whitespace from var name */
    size_t var_len = strlen(var_start);
    while (var_len > 0 && isspace((unsigned char)var_start[var_len - 1]))
        var_len--;
    if (var_len == 0)
        return NULL;

    /* Reject if var name contains spaces (env= must be the final token) */
    for (size_t i = 0; i < var_len; i++) {
        if (isspace((unsigned char)var_start[i]))
            return NULL;
    }

    char *condition = strndup(var_start, var_len);

    /* Truncate value at the env= position, trimming trailing spaces */
    *env_pos = '\0';
    size_t len = strlen(value);
    while (len > 0 && isspace((unsigned char)value[len - 1]))
        value[--len] = '\0';

    /* Strip surrounding quotes if present after truncation */
    if (len >= 2 && ((value[0] == '"' && value[len - 1] == '"') ||
                     (value[0] == '\'' && value[len - 1] == '\''))) {
        memmove(value, value + 1, len - 2);
        value[len - 2] = '\0';
    }

    return condition;
}

/**
 * Parse the optional trailing condition of Header/RequestHeader: `env=[!]VAR`.
 * `expr=` conditions are not implemented; reporting them as a syntax error skips
 * the line, whereas ignoring them would apply the header unconditionally.
 *
 * @return 0 when p is empty or a valid env= condition (*out_env may be set),
 *         -1 for an unsupported expr= condition, 1 for anything else.
 */
static int parse_header_condition(const char *p, char **out_env)
{
    p = skip_ws(p);
    if (!*p)
        return 0;
    if (strncasecmp((*p == '"' || *p == '\'') ? p + 1 : p, "expr=", 5) == 0)
        return -1;
    if (strncasecmp(p, "env=", 4) != 0)
        return 1;
    const char *var = p + 4;
    size_t n = trimmed_len(var, strlen(var));
    if (n == 0)
        return 1;
    for (size_t i = 0; i < n; i++) {
        if (isspace((unsigned char)var[i]))
            return 1;
    }
    *out_env = strndup(var, n);
    return *out_env ? 0 : -1;
}

/**
 * Parse the value (and optional condition) of Header/RequestHeader set & co.
 *
 * A quoted value ends at the first unescaped matching quote; `\\"` and `\\\\`
 * inside it are unescaped like Apache's ap_getword_conf(). Lines that do not
 * have the form `value [condition]` keep the historical rest-of-line handling
 * (unquoted multi-word values).
 *
 * @return malloc'd value, or NULL on error.
 */
static char *parse_header_value(const char *p, char **out_env)
{
    p = skip_ws(p);
    if (*p == '"' || *p == '\'') {
        char q = *p;
        char *val = (char *)malloc(strlen(p));
        if (!val)
            return NULL;
        size_t n = 0;
        const char *s = p + 1;
        while (*s && *s != q) {
            if (*s == '\\' && (s[1] == '\\' || s[1] == q))
                s++;
            val[n++] = *s++;
        }
        val[n] = '\0';
        if (*s == q && (s[1] == '\0' || isspace((unsigned char)s[1]))) {
            int crc = parse_header_condition(s + 1, out_env);
            if (crc == 0)
                return val;
            if (crc < 0) {
                free(val);
                return NULL;
            }
        }
        free(val);
    } else {
        const char *s = p;
        while (*s && !isspace((unsigned char)*s))
            s++;
        while (*s) {
            s = skip_ws(s);
            if (!*s)
                break;
            char *env = NULL;
            int crc = parse_header_condition(s, &env);
            free(env); /* extract_env_condition() below handles env= */
            if (crc < 0)
                return NULL;
            while (*s && !isspace((unsigned char)*s))
                s++;
        }
    }

    char *value = rest_of_line(&p);
    if (value)
        *out_env = extract_env_condition(value);
    return value;
}

/**
 * Parse: Header [always|onsuccess] set|unset|append|merge|add|edit|edit* <name> [<value>] [env=VAR]
 */
static htaccess_directive_t *parse_header(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *action = next_token(&p);
    if (!action)
        return NULL;

    /* Check for Apache's response-table condition token. "always" maps to
     * the existing always variants; "onsuccess" is the default table. */
    int always = 0;
    if (strcasecmp(action, "always") == 0 || strcasecmp(action, "onsuccess") == 0) {
        always = (strcasecmp(action, "always") == 0);
        free(action);
        action = next_token(&p);
        if (!action)
            return NULL;
    }

    directive_type_t type;
    int needs_value = 1;
    int is_edit = 0;

    if (strcasecmp(action, "set") == 0)
        type = always ? DIR_HEADER_ALWAYS_SET : DIR_HEADER_SET;
    else if (strcasecmp(action, "unset") == 0) {
        type = always ? DIR_HEADER_ALWAYS_UNSET : DIR_HEADER_UNSET;
        needs_value = 0;
    } else if (strcasecmp(action, "append") == 0)
        type = always ? DIR_HEADER_ALWAYS_APPEND : DIR_HEADER_APPEND;
    else if (strcasecmp(action, "merge") == 0)
        type = always ? DIR_HEADER_ALWAYS_MERGE : DIR_HEADER_MERGE;
    else if (strcasecmp(action, "add") == 0)
        type = always ? DIR_HEADER_ALWAYS_ADD : DIR_HEADER_ADD;
    else if (strcasecmp(action, "edit") == 0) {
        type = always ? DIR_HEADER_ALWAYS_EDIT : DIR_HEADER_EDIT;
        is_edit = 1;
    } else if (strcasecmp(action, "edit*") == 0) {
        type = always ? DIR_HEADER_ALWAYS_EDIT_STAR : DIR_HEADER_EDIT_STAR;
        is_edit = 1;
    } else {
        free(action);
        return NULL;
    }
    free(action);

    char *name = next_token(&p);
    if (!name)
        return NULL;

    char *value = NULL;
    char *edit_pattern = NULL;
    char *env_cond = NULL;

    if (is_edit) {
        /* edit/edit*: need pattern and replacement tokens */
        edit_pattern = next_token(&p);
        if (!edit_pattern) {
            free(name);
            return NULL;
        }
        value = next_token(&p);
        if (!value) {
            free(name);
            free(edit_pattern);
            return NULL;
        }
        if (parse_header_condition(p, &env_cond) < 0) {
            free(name);
            free(edit_pattern);
            free(value);
            return NULL;
        }
    } else if (needs_value) {
        value = parse_header_value(p, &env_cond);
        if (!value) {
            free(name);
            return NULL;
        }
    } else if (parse_header_condition(p, &env_cond) < 0) {
        free(name);
        return NULL;
    }

    htaccess_directive_t *d = alloc_directive(type, line);
    if (!d) {
        free(name);
        free(value);
        free(edit_pattern);
        free(env_cond);
        return NULL;
    }
    d->name = name;
    d->value = value;
    d->env_condition = env_cond;
    if (is_edit)
        d->data.header_ext.edit_pattern = edit_pattern;
    return d;
}

/**
 * Parse: RequestHeader set|unset <name> [<value>] [env=[!]VAR]
 */
static htaccess_directive_t *parse_request_header(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *action = next_token(&p);
    if (!action)
        return NULL;

    directive_type_t type;
    int needs_value = 1;

    if (strcasecmp(action, "set") == 0)
        type = DIR_REQUEST_HEADER_SET;
    else if (strcasecmp(action, "unset") == 0) {
        type = DIR_REQUEST_HEADER_UNSET;
        needs_value = 0;
    } else {
        free(action);
        return NULL;
    }
    free(action);

    char *name = next_token(&p);
    if (!name)
        return NULL;

    char *value = NULL;
    char *env_cond = NULL;
    if (needs_value) {
        value = parse_header_value(p, &env_cond);
        if (!value) {
            free(name);
            return NULL;
        }
    } else if (parse_header_condition(p, &env_cond) < 0) {
        free(name);
        return NULL;
    }

    htaccess_directive_t *d = alloc_directive(type, line);
    if (!d) {
        free(name);
        free(value);
        free(env_cond);
        return NULL;
    }
    d->name = name;
    d->value = value;
    d->env_condition = env_cond;
    return d;
}

/**
 * Parse: php_value <name> <value>
 */
static htaccess_directive_t *parse_php_value(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *name = next_token(&p);
    if (!name)
        return NULL;
    char *value = rest_of_line(&p);
    if (!value) {
        free(name);
        return NULL;
    }
    htaccess_directive_t *d = alloc_directive(DIR_PHP_VALUE, line);
    if (!d) {
        free(name);
        free(value);
        return NULL;
    }
    d->name = name;
    d->value = value;
    return d;
}

static int is_valid_php_flag_val(const char *value)
{
    if (!value)
        return 0;
    return strcasecmp(value, "on") == 0 || strcasecmp(value, "off") == 0 ||
           strcmp(value, "1") == 0 || strcmp(value, "0") == 0 || strcasecmp(value, "true") == 0 ||
           strcasecmp(value, "false") == 0 || strcasecmp(value, "yes") == 0 ||
           strcasecmp(value, "no") == 0;
}

/**
 * Parse: php_flag <name> <on|off|1|0|true|false|yes|no>
 */
static htaccess_directive_t *parse_php_flag(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *name = next_token(&p);
    if (!name)
        return NULL;
    char *value = next_token(&p);
    if (!value) {
        free(name);
        return NULL;
    }
    if (!is_valid_php_flag_val(value)) {
        free(name);
        free(value);
        return NULL;
    }
    htaccess_directive_t *d = alloc_directive(DIR_PHP_FLAG, line);
    if (!d) {
        free(name);
        free(value);
        return NULL;
    }
    d->name = name;
    d->value = value;
    return d;
}

/**
 * Parse: php_admin_value <name> <value>
 */
static htaccess_directive_t *parse_php_admin_value(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *name = next_token(&p);
    if (!name)
        return NULL;
    char *value = rest_of_line(&p);
    if (!value) {
        free(name);
        return NULL;
    }
    htaccess_directive_t *d = alloc_directive(DIR_PHP_ADMIN_VALUE, line);
    if (!d) {
        free(name);
        free(value);
        return NULL;
    }
    d->name = name;
    d->value = value;
    return d;
}

/**
 * Parse: php_admin_flag <name> <on|off|1|0|true|false|yes|no>
 */
static htaccess_directive_t *parse_php_admin_flag(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *name = next_token(&p);
    if (!name)
        return NULL;
    char *value = next_token(&p);
    if (!value) {
        free(name);
        return NULL;
    }
    if (!is_valid_php_flag_val(value)) {
        free(name);
        free(value);
        return NULL;
    }
    htaccess_directive_t *d = alloc_directive(DIR_PHP_ADMIN_FLAG, line);
    if (!d) {
        free(name);
        free(value);
        return NULL;
    }
    d->name = name;
    d->value = value;
    return d;
}

/**
 * Parse: Order Allow,Deny | Order Deny,Allow
 */
static htaccess_directive_t *parse_order(const char *args, int line)
{
    const char *p = skip_ws(args);
    htaccess_directive_t *d = alloc_directive(DIR_ORDER, line);
    if (!d)
        return NULL;

    if ((strncasecmp(p, "Allow,Deny", 10) == 0) &&
        (p[10] == '\0' || p[10] == ' ' || p[10] == '\t')) {
        d->data.acl.order = ORDER_ALLOW_DENY;
    } else if ((strncasecmp(p, "Deny,Allow", 10) == 0) &&
               (p[10] == '\0' || p[10] == ' ' || p[10] == '\t')) {
        d->data.acl.order = ORDER_DENY_ALLOW;
    } else {
        free(d);
        return NULL;
    }
    return d;
}

/**
 * Warn once per (re)parse about Allow/Deny hosts that can never match, such as
 * host names (reverse DNS is not performed) or typos. Without this, a dropped
 * `Deny from bad.example.com` is indistinguishable from a working rule.
 */
static void warn_unmatchable_acl_host(const char *directive, const char *value, int line)
{
    cidr_v4_t v4;
    cidr_v6_t v6;
    if (strcasecmp(value, "all") == 0)
        return;
    if (strncasecmp(value, "env=", 4) == 0) {
        const char *var = value + 4;
        if (*var == '!')
            var++;
        if (*var != '\0')
            return;
    }
    if (cidr_parse_host_spec(value, &v4) == 0 || cidr_v6_parse(value, &v6) == 0)
        return;
    lsi_log(NULL, LSI_LOG_WARN,
            "[htaccess] line %d: '%s from %s' is not an address, CIDR, netmask, 'all', or env= "
            "rule and will never match (host names are not supported)",
            line, directive, value);
}

/**
 * Parse: Allow from <cidr|all> [<cidr|all> ...]
 * Emits one DIR_ALLOW_FROM node per host/CIDR token (Apache multi-host syntax).
 */
static htaccess_directive_t *parse_allow_from(const char *args, int line)
{
    const char *p = skip_ws(args);
    const char *after = match_kw(p, "from");
    if (!after)
        return NULL;
    p = skip_ws(after);

    htaccess_directive_t *list_head = NULL;
    htaccess_directive_t *list_tail = NULL;
    char *value;
    while ((value = next_token(&p)) != NULL) {
        htaccess_directive_t *d = alloc_directive(DIR_ALLOW_FROM, line);
        if (!d) {
            free(value);
            htaccess_directives_free(list_head);
            return NULL;
        }
        warn_unmatchable_acl_host("Allow", value, line);
        d->value = value;
        append_directive(&list_head, &list_tail, d);
    }
    return list_head;
}

/**
 * Parse: Deny from <cidr|all> [<cidr|all> ...]
 * Emits one DIR_DENY_FROM node per host/CIDR token (Apache multi-host syntax).
 */
static htaccess_directive_t *parse_deny_from(const char *args, int line)
{
    const char *p = skip_ws(args);
    const char *after = match_kw(p, "from");
    if (!after)
        return NULL;
    p = skip_ws(after);

    htaccess_directive_t *list_head = NULL;
    htaccess_directive_t *list_tail = NULL;
    char *value;
    while ((value = next_token(&p)) != NULL) {
        htaccess_directive_t *d = alloc_directive(DIR_DENY_FROM, line);
        if (!d) {
            free(value);
            htaccess_directives_free(list_head);
            return NULL;
        }
        warn_unmatchable_acl_host("Deny", value, line);
        d->value = value;
        append_directive(&list_head, &list_tail, d);
    }
    return list_head;
}

/**
 * Map a redirect keyword to a status code.
 * Returns the status code (301/302/303/410) or 0 if not a keyword.
 */
static int resolve_redirect_keyword(const char *token)
{
    if (strcasecmp(token, "permanent") == 0)
        return 301;
    if (strcasecmp(token, "temp") == 0)
        return 302;
    if (strcasecmp(token, "seeother") == 0)
        return 303;
    if (strcasecmp(token, "gone") == 0)
        return 410;
    return 0;
}

/**
 * Parse: Redirect [status|keyword] <path> [<url>]
 * Keywords: permanent(301), temp(302), seeother(303), gone(410)
 * "gone" does not require a target URL.
 */
static htaccess_directive_t *parse_redirect(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *tok1 = next_token(&p);
    if (!tok1)
        return NULL;

    int status_code = 302; /* default */
    char *path = NULL;
    char *url = NULL;

    /* Check if first token is a numeric status code */
    char *endp;
    long code = strtol(tok1, &endp, 10);
    if (*endp == '\0' && code >= 100 && code <= 599) {
        status_code = (int)code;
        path = next_token(&p);
        if (!path) {
            free(tok1);
            return NULL;
        }
        url = rest_of_line(&p);
        /* Only 3xx status codes require a target URL (Apache semantics:
         * 403/404/410/etc. may omit the target URL). */
        if (!url && status_code >= 300 && status_code < 400) {
            free(tok1);
            free(path);
            return NULL;
        }
        free(tok1);
    } else {
        /* Check if first token is a keyword */
        int kw_code = resolve_redirect_keyword(tok1);
        if (kw_code > 0) {
            status_code = kw_code;
            free(tok1);
            path = next_token(&p);
            if (!path)
                return NULL;
            url = rest_of_line(&p);
            if (!url && status_code >= 300 && status_code < 400) {
                free(path);
                return NULL;
            }
        } else {
            /* First token is the path */
            path = tok1;
            url = rest_of_line(&p);
            if (!url) {
                free(path);
                return NULL;
            }
        }
    }

    htaccess_directive_t *d = alloc_directive(DIR_REDIRECT, line);
    if (!d) {
        free(path);
        free(url);
        return NULL;
    }
    d->name = path;
    d->value = url;
    d->data.redirect.status_code = status_code;
    d->data.redirect.pattern = NULL;
    return d;
}

/**
 * Parse: RedirectPermanent <path> <url> (301) | RedirectTemp <path> <url> (302)
 * Preserves the exact Apache directive spelling in d->directive_name so
 * AllowOverrideList distinguishes RedirectPermanent/RedirectTemp from Redirect.
 */
static htaccess_directive_t *parse_redirect_fixed(const char *args, int line, int status_code,
                                                  const char *spelling)
{
    const char *p = skip_ws(args);
    char *path = next_token(&p);
    if (!path)
        return NULL;
    char *url = rest_of_line(&p);
    if (!url) {
        free(path);
        return NULL;
    }
    htaccess_directive_t *d = alloc_directive(DIR_REDIRECT, line);
    if (!d) {
        free(path);
        free(url);
        return NULL;
    }
    d->directive_name = spelling;
    d->name = path;
    d->value = url;
    d->data.redirect.status_code = status_code;
    d->data.redirect.pattern = NULL;
    return d;
}

/**
 * Parse: RedirectMatch [status|keyword] <pattern> [<url>]
 * Keywords: permanent(301), temp(302), seeother(303), gone(410)
 * Non-3xx status codes (403/404/410/etc.) do not require a target URL.
 */
static htaccess_directive_t *parse_redirect_match(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *tok1 = next_token(&p);
    if (!tok1)
        return NULL;

    int status_code = 302;
    char *pattern = NULL;
    char *url = NULL;

    char *endp;
    long code = strtol(tok1, &endp, 10);
    if (*endp == '\0' && code >= 100 && code <= 599) {
        status_code = (int)code;
        pattern = next_token(&p);
        if (!pattern) {
            free(tok1);
            return NULL;
        }
        url = rest_of_line(&p);
        if (!url && status_code >= 300 && status_code < 400) {
            free(tok1);
            free(pattern);
            return NULL;
        }
        free(tok1);
    } else {
        int kw_code = resolve_redirect_keyword(tok1);
        if (kw_code > 0) {
            status_code = kw_code;
            free(tok1);
            pattern = next_token(&p);
            if (!pattern)
                return NULL;
            url = rest_of_line(&p);
            if (!url && status_code >= 300 && status_code < 400) {
                free(pattern);
                return NULL;
            }
        } else {
            pattern = tok1;
            url = rest_of_line(&p);
            if (!url) {
                free(pattern);
                return NULL;
            }
        }
    }

    htaccess_directive_t *d = alloc_directive(DIR_REDIRECT_MATCH, line);
    if (!d) {
        free(pattern);
        free(url);
        return NULL;
    }
    d->value = url;
    d->data.redirect.status_code = status_code;
    d->data.redirect.pattern = pattern;
    return d;
}

/**
 * Parse: ErrorDocument <code> <path|url|"message">
 */
static htaccess_directive_t *parse_error_document(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *code_str = next_token(&p);
    if (!code_str)
        return NULL;

    char *endp;
    long code = strtol(code_str, &endp, 10);
    if (*endp != '\0' || code < 100 || code > 599) {
        free(code_str);
        return NULL;
    }
    free(code_str);

    char *value = rest_of_line_raw(&p);
    if (!value)
        return NULL;

    /* Security: block external/protocol-relative URLs for 401/407 auth error pages.
     * Prevents external auth redirect hijacking (Apache behavior). */
    if ((code == 401 || code == 407) && value[0] != '"' && value[0] != '\'' &&
        (strncasecmp(value, "http://", 7) == 0 || strncasecmp(value, "https://", 8) == 0 ||
         (value[0] == '/' && (value[1] == '/' || value[1] == '\\')) ||
         (value[0] == '\\' && value[1] == '\\'))) {
        free(value);
        return NULL;
    }

    htaccess_directive_t *d = alloc_directive(DIR_ERROR_DOCUMENT, line);
    if (!d) {
        free(value);
        return NULL;
    }
    d->value = value;
    d->data.error_doc.error_code = (int)code;

    return d;
}

/**
 * Parse: FallbackResource /local-uri | disabled
 */
static htaccess_directive_t *parse_fallback_resource(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *value = next_token(&p);
    if (!value)
        return NULL;

    if (strcasecmp(value, "disabled") != 0 && value[0] != '/') {
        free(value);
        return NULL;
    }

    htaccess_directive_t *d = alloc_directive(DIR_FALLBACK_RESOURCE, line);
    if (!d) {
        free(value);
        return NULL;
    }
    d->value = value;
    return d;
}

/**
 * Parse: CacheEnable public|private
 */
static htaccess_directive_t *parse_cache_enable(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val)
        return NULL;

    htaccess_directive_t *d = alloc_directive(DIR_CACHE_ENABLE, line);
    if (!d) {
        free(val);
        return NULL;
    }
    d->value = val;
    return d;
}

/**
 * Parse: CacheDisable (no arguments needed)
 */
static htaccess_directive_t *parse_cache_disable(const char *args, int line)
{
    (void)args;
    return alloc_directive(DIR_CACHE_DISABLE, line);
}

/**
 * Parse: CacheMaxExpire N (seconds)
 */
static htaccess_directive_t *parse_cache_max_expire(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val)
        return NULL;

    htaccess_directive_t *d = alloc_directive(DIR_CACHE_MAX_EXPIRE, line);
    if (!d) {
        free(val);
        return NULL;
    }
    d->value = val;
    return d;
}

/**
 * Parse: CacheDefaultExpire N (seconds)
 */
static htaccess_directive_t *parse_cache_default_expire(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val)
        return NULL;

    htaccess_directive_t *d = alloc_directive(DIR_CACHE_DEFAULT_EXPIRE, line);
    if (!d) {
        free(val);
        return NULL;
    }
    d->value = val;
    return d;
}

/**
 * Parse: CacheLookup [public|private] on|off (and CacheEngine on|off)
 */
static htaccess_directive_t *parse_cache_lookup(const char *args, int line, int allow_scope)
{
    const char *p = skip_ws(args);
    char *t1 = next_token(&p);
    if (!t1)
        return NULL;

    char canon[32];
    if (allow_scope && (strcasecmp(t1, "public") == 0 || strcasecmp(t1, "private") == 0)) {
        char *t2 = next_token(&p);
        if (!t2) {
            free(t1);
            return NULL;
        }
        if (strcasecmp(t2, "on") != 0 && strcasecmp(t2, "off") != 0) {
            free(t1);
            free(t2);
            return NULL;
        }
        char *extra = next_token(&p);
        if (extra) {
            free(t1);
            free(t2);
            free(extra);
            return NULL;
        }
        snprintf(canon, sizeof(canon), "%s %s",
                 (strcasecmp(t1, "public") == 0) ? "public" : "private",
                 (strcasecmp(t2, "on") == 0) ? "on" : "off");
        free(t1);
        free(t2);
    } else if (strcasecmp(t1, "on") == 0 || strcasecmp(t1, "off") == 0) {
        char *extra = next_token(&p);
        if (extra) {
            free(t1);
            free(extra);
            return NULL;
        }
        snprintf(canon, sizeof(canon), "%s", (strcasecmp(t1, "on") == 0) ? "on" : "off");
        free(t1);
    } else {
        free(t1);
        return NULL;
    }

    htaccess_directive_t *d = alloc_directive(DIR_CACHE_LOOKUP, line);
    if (!d)
        return NULL;
    d->directive_name = allow_scope ? "CacheLookup" : "CacheEngine";
    d->value = strdup(canon);
    if (!d->value) {
        free(d);
        return NULL;
    }
    return d;
}

/**
 * Parse: LiteMage on|off
 */
static htaccess_directive_t *parse_litemage(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *t1 = next_token(&p);
    if (!t1)
        return NULL;
    if (strcasecmp(t1, "on") != 0 && strcasecmp(t1, "off") != 0) {
        free(t1);
        return NULL;
    }
    char *extra = next_token(&p);
    if (extra) {
        free(t1);
        free(extra);
        return NULL;
    }
    htaccess_directive_t *d = alloc_directive(DIR_LITEMAGE, line);
    if (!d) {
        free(t1);
        return NULL;
    }
    d->value = strdup((strcasecmp(t1, "on") == 0) ? "on" : "off");
    free(t1);
    if (!d->value) {
        free(d);
        return NULL;
    }
    return d;
}

/* ── v3.4.0: Native Edge Auth directive parsers (strict, fail-closed) ── */

static int edge_auth_is_valid_header_name(const char *s, size_t len)
{
    if (!s || len == 0 || len > 64u)
        return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        int ok =
            (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
        if (!ok)
            return 0;
    }
    return 1;
}

static int edge_auth_is_valid_label(const char *s, size_t len)
{
    if (!s || len == 0 || len > 32u)
        return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                 c == '.' || c == '_' || c == '-';
        if (!ok)
            return 0;
    }
    return 1;
}

static int edge_auth_is_printable_nospace(const char *s, size_t len, size_t max_len)
{
    if (!s || len == 0 || len > max_len)
        return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c >= 0x7f)
            return 0;
    }
    return 1;
}

static int edge_auth_b64url_char_val(unsigned char c)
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

static int edge_auth_path_has_dotdot(const char *p)
{
    const char *cur = p;
    while (*cur) {
        while (*cur == '/')
            cur++;
        const char *start = cur;
        while (*cur && *cur != '/')
            cur++;
        size_t clen = (size_t)(cur - start);
        if (clen == 2 && start[0] == '.' && start[1] == '.')
            return 1;
    }
    return 0;
}

static int edge_auth_parse_uint_bound(const char *s, size_t len, long min_v, long max_v, long *out)
{
    if (!s || len == 0 || len >= 16u)
        return -1;
    char buf[16];
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9')
            return -1;
        buf[i] = s[i];
    }
    buf[len] = '\0';
    char *ep = NULL;
    errno = 0;
    long v = strtol(buf, &ep, 10);
    if (errno != 0 || !ep || *ep != '\0' || v < min_v || v > max_v)
        return -1;
    if (out)
        *out = v;
    return 0;
}

static htaccess_directive_t *alloc_edge_auth_invalid(directive_type_t type, int line)
{
    htaccess_directive_t *d = alloc_directive(type, line);
    if (!d)
        return NULL;
    d->value = strdup("__invalid__");
    if (!d->value) {
        free(d);
        return NULL;
    }
    return d;
}

static htaccess_directive_t *parse_edge_api_key(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *t1 = next_token(&p);
    if (!t1)
        return alloc_edge_auth_invalid(DIR_EDGE_API_KEY, line);

    if (strcasecmp(t1, "Off") == 0) {
        free(t1);
        char *extra = next_token(&p);
        if (extra) {
            free(extra);
            return alloc_edge_auth_invalid(DIR_EDGE_API_KEY, line);
        }
        htaccess_directive_t *d = alloc_directive(DIR_EDGE_API_KEY, line);
        if (!d)
            return NULL;
        d->value = strdup("Off");
        if (!d->value) {
            free(d);
            return NULL;
        }
        return d;
    }

    /* Strictly forbid plaintext keys: ONLY sha256:<64hex> is permitted. */
    if (strncasecmp(t1, "sha256:", 7) != 0 || strlen(t1 + 7) != 64u) {
        free(t1);
        return alloc_edge_auth_invalid(DIR_EDGE_API_KEY, line);
    }
    char canon[256];
    memcpy(canon, "sha256:", 7);
    for (size_t i = 0; i < 64u; i++) {
        unsigned char c = (unsigned char)t1[7 + i];
        int is_hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!is_hex) {
            free(t1);
            return alloc_edge_auth_invalid(DIR_EDGE_API_KEY, line);
        }
        canon[7 + i] = (char)tolower(c);
    }
    canon[71] = '\0';
    free(t1);
    size_t pos = 71u;

    int seen_label = 0, seen_rate = 0;
    char *opt;
    while ((opt = next_token(&p)) != NULL) {
        if (strncmp(opt, "label=", 6) == 0 && !seen_label) {
            size_t llen = strlen(opt + 6);
            if (!edge_auth_is_valid_label(opt + 6, llen)) {
                free(opt);
                return alloc_edge_auth_invalid(DIR_EDGE_API_KEY, line);
            }
            int added = snprintf(canon + pos, sizeof(canon) - pos, " label=%s", opt + 6);
            free(opt);
            if (added <= 0 || (size_t)added >= sizeof(canon) - pos)
                return alloc_edge_auth_invalid(DIR_EDGE_API_KEY, line);
            pos += (size_t)added;
            seen_label = 1;
        } else if (strncmp(opt, "rate=", 5) == 0 && !seen_rate) {
            const char *rs = opt + 5;
            size_t rlen = strlen(rs);
            const char *slash = strchr(rs, '/');
            if (!slash || rlen < 4u || (rs[rlen - 1u] != 's' && rs[rlen - 1u] != 'S')) {
                free(opt);
                return alloc_edge_auth_invalid(DIR_EDGE_API_KEY, line);
            }
            size_t nlen = (size_t)(slash - rs);
            size_t wlen = rlen - nlen - 2u;
            long lim = 0, win = 0;
            if (edge_auth_parse_uint_bound(rs, nlen, 1, 1000000, &lim) != 0 ||
                edge_auth_parse_uint_bound(slash + 1, wlen, 1, 86400, &win) != 0) {
                free(opt);
                return alloc_edge_auth_invalid(DIR_EDGE_API_KEY, line);
            }
            free(opt);
            int added = snprintf(canon + pos, sizeof(canon) - pos, " rate=%ld/%lds", lim, win);
            if (added <= 0 || (size_t)added >= sizeof(canon) - pos)
                return alloc_edge_auth_invalid(DIR_EDGE_API_KEY, line);
            pos += (size_t)added;
            seen_rate = 1;
        } else {
            free(opt);
            return alloc_edge_auth_invalid(DIR_EDGE_API_KEY, line);
        }
    }

    htaccess_directive_t *d = alloc_directive(DIR_EDGE_API_KEY, line);
    if (!d)
        return NULL;
    d->value = strdup(canon);
    if (!d->value) {
        free(d);
        return NULL;
    }
    return d;
}

static htaccess_directive_t *parse_edge_api_key_header(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *t1 = next_token(&p);
    char *extra = next_token(&p);
    if (!t1 || extra) {
        free(t1);
        free(extra);
        return alloc_edge_auth_invalid(DIR_EDGE_API_KEY_HEADER, line);
    }
    size_t len = strlen(t1);
    int is_def = (strcasecmp(t1, "default") == 0);
    if (!is_def && !edge_auth_is_valid_header_name(t1, len)) {
        free(t1);
        return alloc_edge_auth_invalid(DIR_EDGE_API_KEY_HEADER, line);
    }
    htaccess_directive_t *d = alloc_directive(DIR_EDGE_API_KEY_HEADER, line);
    if (!d) {
        free(t1);
        return NULL;
    }
    d->value = is_def ? strdup("default") : t1;
    if (is_def)
        free(t1);
    if (!d->value) {
        free(d);
        return NULL;
    }
    return d;
}

static htaccess_directive_t *parse_edge_jwt_verify(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *t1 = next_token(&p);
    if (!t1)
        return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);

    if (strcasecmp(t1, "Off") == 0) {
        free(t1);
        char *extra = next_token(&p);
        if (extra) {
            free(extra);
            return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);
        }
        htaccess_directive_t *d = alloc_directive(DIR_EDGE_JWT_VERIFY, line);
        if (!d)
            return NULL;
        d->value = strdup("Off");
        if (!d->value) {
            free(d);
            return NULL;
        }
        return d;
    }

    char canon[1024];
    size_t pos = 0;
    if (strncmp(t1, "eddsa:pub:", 10) == 0) {
        const char *pk = t1 + 10;
        if (strlen(pk) != 43u) {
            free(t1);
            return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);
        }
        for (size_t i = 0; i < 43u; i++) {
            int v = edge_auth_b64url_char_val((unsigned char)pk[i]);
            if (v < 0 || (i == 42u && (v & 0x03) != 0)) {
                free(t1);
                return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);
            }
        }
        int n = snprintf(canon, sizeof(canon), "eddsa:pub:%s", pk);
        free(t1);
        if (n <= 0 || (size_t)n >= sizeof(canon))
            return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);
        pos = (size_t)n;
    } else if (strncmp(t1, "hs256:file:", 11) == 0) {
        /* Strictly forbid inline HS256 secrets; only absolute outside-webroot file paths. */
        const char *fpath = t1 + 11;
        size_t flen = strlen(fpath);
        if (flen < 2u || flen > 511u || fpath[0] != '/' ||
            !edge_auth_is_printable_nospace(fpath, flen, 511u) ||
            edge_auth_path_has_dotdot(fpath)) {
            free(t1);
            return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);
        }
        int n = snprintf(canon, sizeof(canon), "hs256:file:%s", fpath);
        free(t1);
        if (n <= 0 || (size_t)n >= sizeof(canon))
            return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);
        pos = (size_t)n;
    } else {
        free(t1);
        return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);
    }

    int seen_iss = 0, seen_aud = 0, seen_leeway = 0, seen_hdr = 0;
    char *opt;
    while ((opt = next_token(&p)) != NULL) {
        if (strncmp(opt, "iss=", 4) == 0 && !seen_iss) {
            if (!edge_auth_is_printable_nospace(opt + 4, strlen(opt + 4), 256u)) {
                free(opt);
                return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);
            }
            int added = snprintf(canon + pos, sizeof(canon) - pos, " iss=%s", opt + 4);
            free(opt);
            if (added <= 0 || (size_t)added >= sizeof(canon) - pos)
                return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);
            pos += (size_t)added;
            seen_iss = 1;
        } else if (strncmp(opt, "aud=", 4) == 0 && !seen_aud) {
            if (!edge_auth_is_printable_nospace(opt + 4, strlen(opt + 4), 256u)) {
                free(opt);
                return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);
            }
            int added = snprintf(canon + pos, sizeof(canon) - pos, " aud=%s", opt + 4);
            free(opt);
            if (added <= 0 || (size_t)added >= sizeof(canon) - pos)
                return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);
            pos += (size_t)added;
            seen_aud = 1;
        } else if (strncmp(opt, "leeway=", 7) == 0 && !seen_leeway) {
            long lv = 0;
            if (edge_auth_parse_uint_bound(opt + 7, strlen(opt + 7), 0, 300, &lv) != 0) {
                free(opt);
                return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);
            }
            free(opt);
            int added = snprintf(canon + pos, sizeof(canon) - pos, " leeway=%ld", lv);
            if (added <= 0 || (size_t)added >= sizeof(canon) - pos)
                return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);
            pos += (size_t)added;
            seen_leeway = 1;
        } else if (strncmp(opt, "header=", 7) == 0 && !seen_hdr) {
            if (!edge_auth_is_valid_header_name(opt + 7, strlen(opt + 7))) {
                free(opt);
                return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);
            }
            int added = snprintf(canon + pos, sizeof(canon) - pos, " header=%s", opt + 7);
            free(opt);
            if (added <= 0 || (size_t)added >= sizeof(canon) - pos)
                return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);
            pos += (size_t)added;
            seen_hdr = 1;
        } else {
            free(opt);
            return alloc_edge_auth_invalid(DIR_EDGE_JWT_VERIFY, line);
        }
    }

    htaccess_directive_t *d = alloc_directive(DIR_EDGE_JWT_VERIFY, line);
    if (!d)
        return NULL;
    d->value = strdup(canon);
    if (!d->value) {
        free(d);
        return NULL;
    }
    return d;
}

/**
 * Parse: RateLimit N/M [burst=B] [action=deny|throttle|log]
 */
static htaccess_directive_t *parse_rate_limit(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val)
        return NULL;

    /* Reconstruct full value (may contain spaces for burst/action params) */
    char full_val[256];
    snprintf(full_val, sizeof(full_val), "%s", val);
    free(val);

    /* Look for additional parameters */
    char *extra = next_token(&p);
    while (extra) {
        size_t cur_len = strlen(full_val);
        size_t extra_len = strlen(extra);
        if (cur_len + extra_len + 1 < sizeof(full_val)) {
            snprintf(full_val + cur_len, sizeof(full_val) - cur_len, " %s", extra);
        }
        free(extra);
        extra = next_token(&p);
    }

    char *stored = strdup(full_val);
    if (!stored)
        return NULL;

    htaccess_directive_t *d = alloc_directive(DIR_RATE_LIMIT, line);
    if (!d) {
        free(stored);
        return NULL;
    }
    d->value = stored;
    return d;
}

/**
 * Parse: SecRuleEngine On|Off|DetectionOnly
 * Value is stored verbatim (lowercased) for the bridge executor; the
 * mode string is validated here so bad configs die at parse time.
 */
static htaccess_directive_t *parse_sec_rule_engine(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val)
        return NULL;

    for (char *q = val; *q; q++)
        *q = (char)tolower((unsigned char)*q);

    if (strcmp(val, "on") != 0 && strcmp(val, "off") != 0 && strcmp(val, "detectiononly") != 0) {
        free(val);
        return NULL;
    }

    htaccess_directive_t *d = alloc_directive(DIR_SEC_RULE_ENGINE, line);
    if (!d) {
        free(val);
        return NULL;
    }
    d->value = val;
    return d;
}

/**
 * Parse: EsiEnable On|Off
 * Per-directory opt-in for ESI response-body processing. Stored
 * lowercased; unknown values are rejected at parse time.
 */
static htaccess_directive_t *parse_esi_enable(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val)
        return NULL;

    for (char *q = val; *q; q++)
        *q = (char)tolower((unsigned char)*q);

    if (strcmp(val, "on") != 0 && strcmp(val, "off") != 0) {
        free(val);
        return NULL;
    }

    htaccess_directive_t *d = alloc_directive(DIR_ESI_ENABLE, line);
    if (!d) {
        free(val);
        return NULL;
    }
    d->value = val;
    return d;
}

static htaccess_directive_t *parse_esi_require_response_header(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val)
        return NULL;

    for (char *q = val; *q; q++)
        *q = (char)tolower((unsigned char)*q);

    if (strcmp(val, "on") != 0 && strcmp(val, "off") != 0) {
        free(val);
        return NULL;
    }

    htaccess_directive_t *d = alloc_directive(DIR_ESI_REQUIRE_RESPONSE_HEADER, line);
    if (!d) {
        free(val);
        return NULL;
    }
    d->value = val;
    return d;
}

static htaccess_directive_t *parse_esi_include_allow_prefix(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val)
        return NULL;

    if (strcasecmp(val, "off") != 0 && strcasecmp(val, "none") != 0) {
        if (val[0] != '/' || strstr(val, "..") != NULL) {
            free(val);
            return NULL;
        }
        for (const unsigned char *q = (const unsigned char *)val; *q; q++) {
            if (*q <= 0x20u || *q == 0x7fu || *q == '\\') {
                free(val);
                return NULL;
            }
        }
    }

    htaccess_directive_t *d = alloc_directive(DIR_ESI_INCLUDE_ALLOW_PREFIX, line);
    if (!d) {
        free(val);
        return NULL;
    }
    d->value = val;
    return d;
}

/**
 * Parse: BotChallenge On|Off
 */
static htaccess_directive_t *parse_bot_challenge(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val)
        return NULL;
    for (char *q = val; *q; q++)
        *q = (char)tolower((unsigned char)*q);
    if (strcmp(val, "on") != 0 && strcmp(val, "off") != 0) {
        free(val);
        return NULL;
    }
    htaccess_directive_t *d = alloc_directive(DIR_BOT_CHALLENGE, line);
    if (!d) {
        free(val);
        return NULL;
    }
    d->value = val;
    return d;
}

/**
 * Parse: BotChallengeTTL N / BotChallengeDifficulty N — plain ints.
 */
static htaccess_directive_t *parse_bot_challenge_int(directive_type_t t, const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val || !val[0]) {
        free(val);
        return NULL;
    }
    for (const char *q = val; *q; q++)
        if (!isdigit((unsigned char)*q)) {
            free(val);
            return NULL;
        }
    errno = 0;
    char *ep = NULL;
    long v = strtol(val, &ep, 10);
    if (errno == ERANGE || ep == val || *ep != '\0' || v < 0 || v > INT_MAX) {
        free(val);
        return NULL;
    }
    htaccess_directive_t *d = alloc_directive(t, line);
    if (!d) {
        free(val);
        return NULL;
    }
    d->value = val;
    return d;
}

/**
 * Parse: BotChallengeExempt regex — validated at exec time.
 */
/* BotChallengeIf takes an ap_expr expression — the REST of the line.
 * rest_of_line_expr() unwraps outer quotes only when they enclose the entire
 * expression, preserving `"%{REQUEST_URI}" == "/admin"` intact. */
static htaccess_directive_t *parse_bot_challenge_if(const char *args, int line)
{
    const char *p = skip_ws(args);
    if (!p || !*p)
        return NULL;
    char *val = rest_of_line_expr(&p);
    if (!val || !*val) {
        free(val);
        return NULL;
    }
    htaccess_directive_t *d = alloc_directive(DIR_BOT_CHALLENGE_IF, line);
    if (!d) {
        free(val);
        return NULL;
    }
    d->value = val;
    return d;
}

static htaccess_directive_t *parse_bot_challenge_str(int type, const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val)
        return NULL;
    htaccess_directive_t *d = alloc_directive(type, line);
    if (!d) {
        free(val);
        return NULL;
    }
    d->value = val;
    return d;
}

static htaccess_directive_t *parse_bot_challenge_int_range(directive_type_t t, const char *args,
                                                           int line, long min_v, long max_v)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val || !val[0]) {
        free(val);
        return NULL;
    }
    /* Reject trailing tokens on the same directive line */
    p = skip_ws(p);
    if (*p != '\0' && *p != '#') {
        free(val);
        return NULL;
    }
    for (const char *q = val; *q; q++) {
        if (!isdigit((unsigned char)*q)) {
            free(val);
            return NULL;
        }
    }
    errno = 0;
    char *ep = NULL;
    long v = strtol(val, &ep, 10);
    if (errno == ERANGE || ep == val || *ep != '\0' || v < min_v || v > max_v) {
        free(val);
        return NULL;
    }
    htaccess_directive_t *d = alloc_directive(t, line);
    if (!d) {
        free(val);
        return NULL;
    }
    d->value = val;
    return d;
}

static htaccess_directive_t *parse_bot_challenge_enum(directive_type_t t, const char *args,
                                                      int line, const char *const *allowed,
                                                      size_t n_allowed)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val || !val[0]) {
        free(val);
        return NULL;
    }
    p = skip_ws(p);
    if (*p != '\0' && *p != '#') {
        free(val);
        return NULL;
    }
    for (char *q = val; *q; q++)
        *q = (char)tolower((unsigned char)*q);
    int matched = 0;
    for (size_t i = 0; i < n_allowed; i++) {
        if (strcmp(val, allowed[i]) == 0) {
            matched = 1;
            break;
        }
    }
    if (!matched) {
        free(val);
        return NULL;
    }
    htaccess_directive_t *d = alloc_directive(t, line);
    if (!d) {
        free(val);
        return NULL;
    }
    d->value = val;
    return d;
}

static htaccess_directive_t *parse_altcha_if(const char *args, int line)
{
    const char *p = skip_ws(args);
    if (!p || !*p)
        return NULL;
    char *val = rest_of_line_expr(&p);
    if (!val || !*val) {
        free(val);
        return NULL;
    }
    htaccess_directive_t *d = alloc_directive(DIR_ALTCHA_IF, line);
    if (!d) {
        free(val);
        return NULL;
    }
    d->value = val;
    return d;
}

/**
 * Parse: ExpiresActive On|Off
 */
static htaccess_directive_t *parse_expires_active(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val)
        return NULL;

    int active;
    if (strcasecmp(val, "on") == 0)
        active = 1;
    else if (strcasecmp(val, "off") == 0)
        active = 0;
    else {
        free(val);
        return NULL;
    }
    free(val);

    htaccess_directive_t *d = alloc_directive(DIR_EXPIRES_ACTIVE, line);
    if (!d)
        return NULL;
    d->data.expires.active = active;
    return d;
}

/**
 * Parse: ExpiresByType <mime-type> "access plus N unit"
 */
static htaccess_directive_t *parse_expires_by_type(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *mime = next_token(&p);
    if (!mime)
        return NULL;

    char *duration_str = rest_of_line(&p);
    if (!duration_str) {
        free(mime);
        return NULL;
    }

    long secs = parse_expires_duration(duration_str);
    if (secs < 0) {
        free(mime);
        free(duration_str);
        return NULL;
    }

    htaccess_directive_t *d = alloc_directive(DIR_EXPIRES_BY_TYPE, line);
    if (!d) {
        free(mime);
        free(duration_str);
        return NULL;
    }
    d->name = mime;
    d->value = duration_str;
    d->data.expires.duration_sec = secs;
    return d;
}

/**
 * Parse: ExpiresDefault "access plus N unit"
 */
static htaccess_directive_t *parse_expires_default(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *duration_str = rest_of_line(&p);
    if (!duration_str)
        return NULL;

    long secs = parse_expires_duration(duration_str);
    if (secs < 0) {
        free(duration_str);
        return NULL;
    }

    htaccess_directive_t *d = alloc_directive(DIR_EXPIRES_DEFAULT, line);
    if (!d) {
        free(duration_str);
        return NULL;
    }
    d->value = duration_str;
    d->data.expires.duration_sec = secs;
    return d;
}

/**
 * Parse: SetEnv <name> [<value>]
 * Apache mod_env allows 1-arg `SetEnv VAR` (sets VAR to empty string "").
 */
static htaccess_directive_t *parse_setenv(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *name = next_token(&p);
    if (!name)
        return NULL;
    char *value = rest_of_line(&p);
    htaccess_directive_t *d = alloc_directive(DIR_SETENV, line);
    if (!d) {
        free(name);
        free(value);
        return NULL;
    }
    d->name = name;
    d->value = value;
    return d;
}

/**
 * Extract one SetEnvIf / BrowserMatch assignment token `[!]NAME[=VALUE]`,
 * supporting multiple whitespace-separated assignments on a single line as
 * well as quoted values (`VAR="a b"` or `"VAR=a b"`). Preserves `\$` / `\\`
 * escapes for request-time capture expansion while unescaping escaped quotes
 * (`\"` / `\'`) inside quoted strings.
 * Returns 1 when an assignment was extracted, 0 at end-of-line, -1 on OOM.
 */
static int next_setenvif_assignment(const char **pp, char **out_name, char **out_val)
{
    const char *p = skip_ws(*pp);
    if (!*p)
        return 0;

    size_t max_len = strlen(p) + 1;
    char *tok = (char *)malloc(max_len);
    if (!tok)
        return -1;

    size_t tlen = 0;
    size_t eq_pos = (size_t)-1;

    if (*p == '"' || *p == '\'') {
        char q = *p++;
        while (*p && *p != q) {
            if (*p == '\\' && p[1] == q) {
                p++;
                tok[tlen++] = *p++;
                continue;
            }
            if (*p == '=' && eq_pos == (size_t)-1)
                eq_pos = tlen;
            tok[tlen++] = *p++;
        }
        if (*p == q)
            p++;
    } else {
        while (*p && !isspace((unsigned char)*p) && *p != '=')
            tok[tlen++] = *p++;
        if (*p == '=') {
            eq_pos = tlen;
            tok[tlen++] = *p++;
            if (*p == '"' || *p == '\'') {
                char q = *p++;
                while (*p && *p != q) {
                    if (*p == '\\' && p[1] == q) {
                        p++;
                        tok[tlen++] = *p++;
                        continue;
                    }
                    tok[tlen++] = *p++;
                }
                if (*p == q)
                    p++;
            } else {
                while (*p && !isspace((unsigned char)*p))
                    tok[tlen++] = *p++;
            }
        }
    }
    tok[tlen] = '\0';
    *pp = p;

    char *name = NULL;
    char *val = NULL;
    if (eq_pos != (size_t)-1) {
        name = strndup(tok, eq_pos);
        val = strdup(tok + eq_pos + 1);
    } else {
        name = strdup(tok);
        val = strdup("");
    }
    free(tok);
    if (!name || !val) {
        free(name);
        free(val);
        return -1;
    }
    *out_name = name;
    *out_val = val;
    return 1;
}

/**
 * Parse: SetEnvIf/SetEnvIfNoCase <attribute> <pattern> [!]name[=value] [...]
 * Emits one linked directive node per assignment (Apache 2.4 multi-assignment syntax).
 */
static htaccess_directive_t *parse_setenvif_typed(const char *args, int line, directive_type_t type)
{
    const char *p = skip_ws(args);
    char *attribute = next_token(&p);
    if (!attribute)
        return NULL;
    char *pattern = next_token(&p);
    if (!pattern) {
        free(attribute);
        return NULL;
    }

    htaccess_directive_t *list_head = NULL;
    htaccess_directive_t *list_tail = NULL;
    for (;;) {
        char *name = NULL;
        char *value = NULL;
        int rc = next_setenvif_assignment(&p, &name, &value);
        if (rc < 0) {
            htaccess_directives_free(list_head);
            free(attribute);
            free(pattern);
            return NULL;
        }
        if (rc == 0)
            break;
        if (!name[0]) {
            free(name);
            free(value);
            continue;
        }

        htaccess_directive_t *d = alloc_directive(type, line);
        char *attr_dup = strdup(attribute);
        char *pat_dup = strdup(pattern);
        if (!d || !attr_dup || !pat_dup) {
            free(name);
            free(value);
            free(attr_dup);
            free(pat_dup);
            if (d)
                htaccess_directives_free(d);
            htaccess_directives_free(list_head);
            free(attribute);
            free(pattern);
            return NULL;
        }
        d->name = name;
        d->value = value;
        d->data.envif.attribute = attr_dup;
        d->data.envif.pattern = pat_dup;
        append_directive(&list_head, &list_tail, d);
    }

    free(attribute);
    free(pattern);
    return list_head;
}

/**
 * Parse: BrowserMatch <pattern> [!]name[=value] [...]
 * Emits one linked directive node per assignment (Apache 2.4 multi-assignment syntax).
 */
static htaccess_directive_t *parse_browser_match(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *pattern = next_token(&p);
    if (!pattern)
        return NULL;

    htaccess_directive_t *list_head = NULL;
    htaccess_directive_t *list_tail = NULL;
    for (;;) {
        char *name = NULL;
        char *value = NULL;
        int rc = next_setenvif_assignment(&p, &name, &value);
        if (rc < 0) {
            htaccess_directives_free(list_head);
            free(pattern);
            return NULL;
        }
        if (rc == 0)
            break;
        if (!name[0]) {
            free(name);
            free(value);
            continue;
        }

        htaccess_directive_t *d = alloc_directive(DIR_BROWSER_MATCH, line);
        char *attr_dup = strdup("User-Agent");
        char *pat_dup = strdup(pattern);
        if (!d || !attr_dup || !pat_dup) {
            free(name);
            free(value);
            free(attr_dup);
            free(pat_dup);
            if (d)
                htaccess_directives_free(d);
            htaccess_directives_free(list_head);
            free(pattern);
            return NULL;
        }
        d->name = name;
        d->value = value;
        d->data.envif.attribute = attr_dup;
        d->data.envif.pattern = pat_dup;
        append_directive(&list_head, &list_tail, d);
    }

    free(pattern);
    return list_head;
}

/**
 * Parse: BruteForceProtection On|Off
 */
static htaccess_directive_t *parse_brute_force_protection(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val)
        return NULL;

    int enabled;
    if (strcasecmp(val, "on") == 0)
        enabled = 1;
    else if (strcasecmp(val, "off") == 0)
        enabled = 0;
    else {
        free(val);
        return NULL;
    }
    free(val);

    htaccess_directive_t *d = alloc_directive(DIR_BRUTE_FORCE_PROTECTION, line);
    if (!d)
        return NULL;
    d->data.brute_force.enabled = enabled;
    return d;
}

/**
 * Parse: BruteForceAllowedAttempts <N>
 */
static htaccess_directive_t *parse_brute_force_attempts(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val)
        return NULL;

    char *endp = NULL;
    errno = 0;
    long n = strtol(val, &endp, 10);
    if (errno == ERANGE || endp == val || *endp != '\0' || n <= 0 || n > INT_MAX) {
        free(val);
        return NULL;
    }
    free(val);

    htaccess_directive_t *d = alloc_directive(DIR_BRUTE_FORCE_ALLOWED_ATTEMPTS, line);
    if (!d)
        return NULL;
    d->data.brute_force.allowed_attempts = (int)n;
    return d;
}

/**
 * Parse: BruteForceWindow <N>
 */
static htaccess_directive_t *parse_brute_force_window(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val)
        return NULL;

    char *endp = NULL;
    errno = 0;
    long n = strtol(val, &endp, 10);
    if (errno == ERANGE || endp == val || *endp != '\0' || n <= 0 || n > INT_MAX) {
        free(val);
        return NULL;
    }
    free(val);

    htaccess_directive_t *d = alloc_directive(DIR_BRUTE_FORCE_WINDOW, line);
    if (!d)
        return NULL;
    d->data.brute_force.window_sec = (int)n;
    return d;
}

/**
 * Parse: BruteForceAction block|throttle
 */
static htaccess_directive_t *parse_brute_force_action(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val)
        return NULL;

    bf_action_t action;
    if (strcasecmp(val, "block") == 0)
        action = BF_ACTION_BLOCK;
    else if (strcasecmp(val, "throttle") == 0)
        action = BF_ACTION_THROTTLE;
    else if (strcasecmp(val, "log") == 0)
        action = BF_ACTION_LOG;
    else if (strcasecmp(val, "challenge") == 0)
        action = BF_ACTION_CHALLENGE;
    else if (strcasecmp(val, "challenge-drop") == 0)
        action = BF_ACTION_CHALLENGE_DROP;
    else {
        free(val);
        return NULL;
    }
    free(val);

    htaccess_directive_t *d = alloc_directive(DIR_BRUTE_FORCE_ACTION, line);
    if (!d)
        return NULL;
    d->data.brute_force.action = action;
    return d;
}

/**
 * Parse: Options [+|-]Flag1 [+|-]Flag2 ...
 * Supported flags: None, All, Indexes, FollowSymLinks, MultiViews, ExecCGI
 * Tri-state: +1 = enable, -1 = disable, 0 = unchanged.
 * Apache semantics: if NO flag carries an explicit +/- prefix (non-incremental
 * absolute form, e.g. "Options FollowSymLinks" or "Options None"), all
 * unspecified options are explicitly disabled (-1).
 */
static htaccess_directive_t *parse_options(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *flags_str = rest_of_line(&p);
    if (!flags_str)
        return NULL;

    htaccess_directive_t *d = alloc_directive(DIR_OPTIONS, line);
    if (!d) {
        free(flags_str);
        return NULL;
    }
    d->value = flags_str;

    /* First pass: determine whether any token uses incremental (+/-) syntax */
    int has_relative = 0;
    int has_valid_flag = 0;
    {
        const char *scan = flags_str;
        while (*scan) {
            scan = skip_ws(scan);
            if (!*scan)
                break;
            if (*scan == '+' || *scan == '-')
                has_relative = 1;
            while (*scan && !isspace((unsigned char)*scan))
                scan++;
        }
    }

    /* Non-incremental absolute form resets all options to disabled first */
    if (!has_relative) {
        d->data.options.indexes = -1;
        d->data.options.follow_symlinks = -1;
        d->data.options.multiviews = -1;
        d->data.options.exec_cgi = -1;
    }

    /* Parse individual flags from the value string */
    const char *s = flags_str;
    while (*s) {
        s = skip_ws(s);
        if (!*s)
            break;

        int sign = 0;
        if (*s == '+') {
            sign = 1;
            s++;
        } else if (*s == '-') {
            sign = -1;
            s++;
        } else {
            /* No sign prefix — enable in absolute mode */
            sign = 1;
        }

        /* Extract flag name */
        const char *start = s;
        while (*s && !isspace((unsigned char)*s))
            s++;
        size_t flen = (size_t)(s - start);

        if (flen == 4 && strncasecmp(start, "None", 4) == 0) {
            d->data.options.indexes = -1;
            d->data.options.follow_symlinks = -1;
            d->data.options.multiviews = -1;
            d->data.options.exec_cgi = -1;
            has_valid_flag = 1;
        } else if (flen == 3 && strncasecmp(start, "All", 3) == 0) {
            /* Apache All = all options except MultiViews */
            d->data.options.indexes = sign;
            d->data.options.follow_symlinks = sign;
            d->data.options.exec_cgi = sign;
            has_valid_flag = 1;
        } else if (flen == 7 && strncasecmp(start, "Indexes", 7) == 0) {
            d->data.options.indexes = sign;
            has_valid_flag = 1;
        } else if (flen == 14 && strncasecmp(start, "FollowSymLinks", 14) == 0) {
            d->data.options.follow_symlinks = sign;
            has_valid_flag = 1;
        } else if (flen == 10 && strncasecmp(start, "MultiViews", 10) == 0) {
            d->data.options.multiviews = sign;
            has_valid_flag = 1;
        } else if (flen == 7 && strncasecmp(start, "ExecCGI", 7) == 0) {
            d->data.options.exec_cgi = sign;
            has_valid_flag = 1;
        } else {
            /* Unknown flag — log WARN and ignore */
            lsi_log(NULL, LSI_LOG_WARN, "[htaccess] line %d: unknown Options flag: %.*s", line,
                    (int)flen, start);
        }
    }

    if (!has_relative && !has_valid_flag) {
        /* All tokens were unknown — leave flags unchanged rather than wiping */
        d->data.options.indexes = 0;
        d->data.options.follow_symlinks = 0;
        d->data.options.multiviews = 0;
        d->data.options.exec_cgi = 0;
    }

    return d;
}

/**
 * Parse: BruteForceThrottleDuration <N>
 */
static htaccess_directive_t *parse_brute_force_throttle(const char *args, int line)
{
    const char *p = skip_ws(args);
    char *val = next_token(&p);
    if (!val)
        return NULL;

    char *endp = NULL;
    errno = 0;
    long n = strtol(val, &endp, 10);
    if (errno == ERANGE || endp == val || *endp != '\0' || n <= 0 || n > INT_MAX) {
        free(val);
        return NULL;
    }
    free(val);

    htaccess_directive_t *d = alloc_directive(DIR_BRUTE_FORCE_THROTTLE_DURATION, line);
    if (!d)
        return NULL;
    d->data.brute_force.throttle_ms = (int)n;
    return d;
}

static htaccess_directive_t *make_require_invalid(const char *raw, int line, const char *reason)
{
    lsi_log(NULL, LSI_LOG_WARN,
            "[htaccess] line %d: %s 'Require %s' — access will be denied (fail-closed)", line,
            reason ? reason : "unsupported", raw ? raw : "");
    htaccess_directive_t *d = alloc_directive(DIR_REQUIRE_INVALID, line);
    if (!d)
        return NULL;
    d->value = raw ? strdup(raw) : NULL;
    return d;
}

static htaccess_directive_t *parse_require_expr_node(const char *after_expr, int line, int negated)
{
    const char *raw_p = skip_ws(after_expr);
    char *expr_src = rest_of_line_expr(&raw_p);
    if (!expr_src || !expr_src[0]) {
        free(expr_src);
        return make_require_invalid(negated ? "not expr" : "expr", line, "empty");
    }
    expr_node_t *ast = expr_parse(expr_src);
    if (!ast) {
        htaccess_directive_t *bad = make_require_invalid(expr_src, line, "invalid expr in");
        free(expr_src);
        return bad;
    }
    htaccess_directive_t *d = alloc_directive(DIR_REQUIRE_EXPR, line);
    if (!d) {
        expr_free(ast);
        free(expr_src);
        return NULL;
    }
    d->value = expr_src; /* kept for printer / explain / diagnostics */
    d->data.require_expr.condition = ast;
    d->data.require_expr.negated = negated ? 1 : 0;
    return d;
}

/**
 * Parse: Require all granted | Require all denied | Require ip <cidr>
 *        Require not ip <cidr> | Require [not] expr <ap_expr> |
 *        Require valid-user | Require user <u...> | Require group <g...> |
 *        Require env <VAR>
 */
static htaccess_directive_t *parse_require(const char *args, int line)
{
    const char *p = skip_ws(args);
    const char *after;

    /* Require all granted / Require all denied */
    after = match_kw(p, "all");
    if (after) {
        const char *sub = skip_ws(after);
        /* match_kw already checks word boundary (next char is space or \0),
         * but "granted"/"denied" also need boundary checking */
        if (strncasecmp(sub, "granted", 7) == 0 &&
            (sub[7] == '\0' || sub[7] == ' ' || sub[7] == '\t'))
            return alloc_directive(DIR_REQUIRE_ALL_GRANTED, line);
        if (strncasecmp(sub, "denied", 6) == 0 &&
            (sub[6] == '\0' || sub[6] == ' ' || sub[6] == '\t'))
            return alloc_directive(DIR_REQUIRE_ALL_DENIED, line);
        return NULL;
    }

    /* Require not ip <cidr-list> | Require not expr <ap_expr> */
    after = match_kw(p, "not");
    if (after) {
        const char *sub = skip_ws(after);
        const char *after2 = match_kw(sub, "ip");
        if (after2) {
            char *val = rest_of_line(&after2);
            if (!val)
                return NULL;
            htaccess_directive_t *d = alloc_directive(DIR_REQUIRE_NOT_IP, line);
            if (!d) {
                free(val);
                return NULL;
            }
            d->value = val;
            return d;
        }
        after2 = match_kw(sub, "expr");
        if (after2)
            return parse_require_expr_node(after2, line, 1);

        /* Any other "Require not ..." (not host, not env, not user, not group,
         * ...) is unsupported — fall through to emit DIR_REQUIRE_INVALID
         * (fail-closed) rather than dropping the directive silently. */
    }

    /* Require expr <ap_expr> */
    after = match_kw(p, "expr");
    if (after)
        return parse_require_expr_node(after, line, 0);

    /* Require ip <cidr-list> */
    after = match_kw(p, "ip");
    if (after) {
        char *val = rest_of_line(&after);
        if (!val)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_REQUIRE_IP, line);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    /* Require valid-user */
    after = match_kw(p, "valid-user");
    if (after)
        return alloc_directive(DIR_REQUIRE_VALID_USER, line);

    /* Require user u1 u2 ... — store space-separated allowed username list */
    after = match_kw(p, "user");
    if (after) {
        char *val = rest_of_line(&after);
        if (!val)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_REQUIRE_USER, line);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    /* Require group g1 g2 ... — store space-separated allowed group names */
    after = match_kw(p, "group");
    if (after) {
        char *val = rest_of_line(&after);
        if (!val || !val[0]) {
            free(val);
            return make_require_invalid("group", line, "missing group names in");
        }
        htaccess_directive_t *d = alloc_directive(DIR_REQUIRE_GROUP, line);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    /* Require env VARNAME */
    after = match_kw(p, "env");
    if (after) {
        char *varname = next_token(&after);
        if (!varname)
            return NULL;
        /* Warn if multiple var names (only first is checked) */
        const char *rest = skip_ws(after);
        if (rest && *rest && *rest != '#')
            lsi_log(NULL, LSI_LOG_WARN,
                    "[htaccess] line %d: Require env only checks first var '%s', "
                    "trailing tokens ignored",
                    line, varname);
        htaccess_directive_t *d = alloc_directive(DIR_REQUIRE_ENV, line);
        if (!d) {
            free(varname);
            return NULL;
        }
        d->name = varname;
        return d;
    }

    /* Any other unrecognized Require form (ldap-group, host, not env, ...)
     * emits DIR_REQUIRE_INVALID that never grants, so unrecognized requirements
     * always fail CLOSED rather than silently dropping access control. */
    {
        char *val = rest_of_line(&p);
        htaccess_directive_t *d = make_require_invalid(val ? val : "", line, "unsupported");
        free(val);
        return d;
    }
}

/* ------------------------------------------------------------------ */
/*  Rewrite directive parsers                                          */
/* ------------------------------------------------------------------ */

/**
 * Parse "RewriteEngine On|Off".
 */
static htaccess_directive_t *parse_rewrite_engine(const char *args, int line)
{
    char *val = next_token(&args);
    if (!val)
        return NULL;
    htaccess_directive_t *d = alloc_directive(DIR_REWRITE_ENGINE, line);
    if (!d) {
        free(val);
        return NULL;
    }
    d->name = val;
    return d;
}

/**
 * Parse "RewriteBase /path/".
 */
static htaccess_directive_t *parse_rewrite_base(const char *args, int line)
{
    char *val = next_token(&args);
    if (!val)
        return NULL;
    htaccess_directive_t *d = alloc_directive(DIR_REWRITE_BASE, line);
    if (!d) {
        free(val);
        return NULL;
    }
    d->value = val;
    return d;
}

/**
 * Extract the next RewriteCond / RewriteRule token from *pp using
 * Apache mod_rewrite / OLS ls_parsenextarg escaping semantics:
 *   - Inside "..." or '...', \<ch> skips 2 bytes without closing the quote.
 *   - Inside unquoted tokens, \<ch> skips 2 bytes without splitting on
 *     escaped whitespace (e.g., LSCWP `Opera\ Mini|Opera\ Mobi [NC]`).
 *   - A dangling trailing backslash at EOL fails closed (returns NULL).
 */
static char *next_rewrite_token(const char **pp)
{
    const char *p = skip_ws(*pp);
    if (!*p)
        return NULL;

    if (*p == '"' || *p == '\'') {
        char q = *p++;
        const char *start = p;
        while (*p) {
            if (*p == '\\') {
                if (p[1] == '\0') {
                    *pp = p + 1;
                    return NULL;
                }
                p += 2;
                continue;
            }
            if (*p == q)
                break;
            p++;
        }
        char *tok = strndup(start, (size_t)(p - start));
        if (*p == q)
            p++;
        *pp = p;
        return tok;
    }

    const char *start = p;
    while (*p && !isspace((unsigned char)*p)) {
        if (*p == '\\') {
            if (p[1] == '\0') {
                *pp = p + 1;
                return NULL;
            }
            p += 2;
            continue;
        }
        p++;
    }
    char *tok = strndup(start, (size_t)(p - start));
    *pp = p;
    return tok;
}

/**
 * Parse "RewriteCond TestString CondPattern [flags]".
 * TestString -> name, CondPattern -> data.rewrite_cond.cond_pattern
 * Flags: [NC], [OR], [NC,OR]
 */
static htaccess_directive_t *parse_rewrite_cond(const char *args, int line)
{
    char *test_str = next_rewrite_token(&args);
    if (!test_str)
        return NULL;
    char *pattern = next_rewrite_token(&args);
    if (!pattern) {
        free(test_str);
        return NULL;
    }

    htaccess_directive_t *d = alloc_directive(DIR_REWRITE_COND, line);
    if (!d) {
        free(test_str);
        free(pattern);
        return NULL;
    }
    d->name = test_str;
    d->data.rewrite_cond.cond_pattern = pattern;
    d->data.rewrite_cond.flags_raw = NULL;
    d->data.rewrite_cond.nocase = 0;
    d->data.rewrite_cond.or_next = 0;

    /* Parse optional [flags] — store raw string for lossless rebuild */
    const char *fp = skip_ws(args);
    if (*fp == '[') {
        const char *end = strchr(fp, ']');
        if (end) {
            /* Store the complete [flags] string for rebuild_rewrite_text */
            d->data.rewrite_cond.flags_raw = strndup(fp, (size_t)(end - fp + 1));
            /* flags_raw NULL on OOM is safe — fallback reconstruction
             * from nocase/or_next booleans handles this case */
            fp++;
            /* Scan comma-separated flags between [ and ] */
            while (fp < end) {
                const char *cp = skip_ws(fp);
                if (strncasecmp(cp, "NC", 2) == 0 &&
                    (cp[2] == ',' || cp[2] == ']' || cp[2] == '\0' ||
                     isspace((unsigned char)cp[2])))
                    d->data.rewrite_cond.nocase = 1;
                else if (strncasecmp(cp, "OR", 2) == 0 &&
                         (cp[2] == ',' || cp[2] == ']' || cp[2] == '\0' ||
                          isspace((unsigned char)cp[2])))
                    d->data.rewrite_cond.or_next = 1;
                /* Advance to next comma or end */
                const char *comma = memchr(cp, ',', (size_t)(end - cp));
                fp = comma ? comma + 1 : end;
            }
        }
    }

    return d;
}

/**
 * Parse "RewriteRule Pattern Substitution [flags]".
 * Pattern -> data.rewrite_rule.pattern
 * Substitution -> value
 * Flags -> data.rewrite_rule.flags_raw (raw string including brackets)
 */
static htaccess_directive_t *parse_rewrite_rule(const char *args, int line)
{
    char *pattern = next_rewrite_token(&args);
    if (!pattern)
        return NULL;
    char *subst = next_rewrite_token(&args);
    if (!subst) {
        free(pattern);
        return NULL;
    }

    htaccess_directive_t *d = alloc_directive(DIR_REWRITE_RULE, line);
    if (!d) {
        free(pattern);
        free(subst);
        return NULL;
    }
    d->data.rewrite_rule.pattern = pattern;
    d->value = subst;
    d->data.rewrite_rule.flags_raw = NULL;
    d->data.rewrite_rule.conditions = NULL;

    /* Parse optional [flags] -- quote-aware scan for closing ']' so
     * [E=Cache-Control:max-age=360,E="cache-vary:a,b"] preserves quotes & brackets */
    const char *fp = skip_ws(args);
    if (*fp == '[') {
        const char *scan = fp + 1;
        char in_q = '\0';
        const char *end = NULL;
        while (*scan) {
            if (*scan == '\\' && scan[1] != '\0') {
                scan += 2;
                continue;
            }
            if (in_q) {
                if (*scan == in_q)
                    in_q = '\0';
            } else if ((*scan == '"' || *scan == '\'') &&
                       htaccess_rw_quote_starts_here(fp + 1, scan)) {
                in_q = *scan;
            } else if (*scan == ']') {
                end = scan;
                break;
            }
            scan++;
        }
        if (end) {
            d->data.rewrite_rule.flags_raw = strndup(fp, (size_t)(end - fp + 1));
        } else {
            lsi_log(NULL, LSI_LOG_WARN, "[htaccess] line %d: RewriteRule flags missing closing ']'",
                    line);
            free(d->data.rewrite_rule.pattern);
            free(d->value);
            free(d);
            return NULL;
        }
    }

    return d;
}

/**
 * Parse: RewriteOptions inherit|IgnoreInherit
 */
static htaccess_directive_t *parse_rewrite_options(const char *args, int line)
{
    char *first = next_token(&args);
    if (!first)
        return NULL;

    char *joined = first;
    size_t jlen = strlen(first);
    for (;;) {
        const char *probe = skip_ws(args);
        if (!*probe || *probe == '#')
            break;
        char *tok = next_token(&args);
        if (!tok)
            break;
        size_t tlen = strlen(tok);
        char *nb = (char *)realloc(joined, jlen + 1 + tlen + 1);
        if (!nb) {
            free(tok);
            free(joined);
            return NULL;
        }
        joined = nb;
        joined[jlen++] = ' ';
        memcpy(joined + jlen, tok, tlen + 1);
        jlen += tlen;
        free(tok);
    }

    htaccess_directive_t *d = alloc_directive(DIR_REWRITE_OPTIONS, line);
    if (!d) {
        free(joined);
        return NULL;
    }
    d->value = joined;
    return d;
}

/**
 * Parse: RewriteMap name type:source
 * Example: RewriteMap mymap txt:/etc/httpd/mymap.txt
 */
static htaccess_directive_t *parse_rewrite_map(const char *args, int line)
{
    char *name = next_token(&args);
    if (!name)
        return NULL;
    char *type_source = next_token(&args);
    if (!type_source) {
        free(name);
        return NULL;
    }

    /* Split type:source on ':' */
    char *colon = strchr(type_source, ':');
    if (!colon) {
        free(name);
        free(type_source);
        return NULL;
    }
    *colon = '\0';

    htaccess_directive_t *d = alloc_directive(DIR_REWRITE_MAP, line);
    if (!d) {
        free(name);
        free(type_source);
        return NULL;
    }
    d->data.rewrite_map.map_name = name;
    d->data.rewrite_map.map_type = strdup(type_source);
    d->data.rewrite_map.map_source = strdup(colon + 1);
    free(type_source);

    if (!d->data.rewrite_map.map_type || !d->data.rewrite_map.map_source) {
        /* OOM — free what we can */
        free(d->data.rewrite_map.map_name);
        free(d->data.rewrite_map.map_type);
        free(d->data.rewrite_map.map_source);
        free(d);
        return NULL;
    }
    return d;
}

/* ------------------------------------------------------------------ */
/*  Line dispatcher                                                    */
/* ------------------------------------------------------------------ */

/**
 * Try to parse a single non-empty, non-comment line into a directive.
 * Returns a directive node, or NULL if the line is not recognised.
 */
static htaccess_directive_t *parse_line(const char *line, int line_num)
{
    const char *p = skip_ws(line);
    const char *after;

    /* Header */
    after = match_kw(p, "Header");
    if (after)
        return parse_header(after, line_num);

    /* RequestHeader */
    after = match_kw(p, "RequestHeader");
    if (after)
        return parse_request_header(after, line_num);

    /* php_value */
    after = match_kw(p, "php_value");
    if (after)
        return parse_php_value(after, line_num);

    /* php_flag */
    after = match_kw(p, "php_flag");
    if (after)
        return parse_php_flag(after, line_num);

    /* php_admin_value */
    after = match_kw(p, "php_admin_value");
    if (after)
        return parse_php_admin_value(after, line_num);

    /* php_admin_flag */
    after = match_kw(p, "php_admin_flag");
    if (after)
        return parse_php_admin_flag(after, line_num);

    /* Order */
    after = match_kw(p, "Order");
    if (after)
        return parse_order(after, line_num);

    /* Allow */
    after = match_kw(p, "Allow");
    if (after)
        return parse_allow_from(after, line_num);

    /* Deny */
    after = match_kw(p, "Deny");
    if (after)
        return parse_deny_from(after, line_num);

    /* RedirectMatch / RedirectPermanent / RedirectTemp (check before Redirect) */
    after = match_kw(p, "RedirectMatch");
    if (after)
        return parse_redirect_match(after, line_num);

    after = match_kw(p, "RedirectPermanent");
    if (after)
        return parse_redirect_fixed(after, line_num, 301, "RedirectPermanent");

    after = match_kw(p, "RedirectTemp");
    if (after)
        return parse_redirect_fixed(after, line_num, 302, "RedirectTemp");

    /* Redirect */
    after = match_kw(p, "Redirect");
    if (after)
        return parse_redirect(after, line_num);

    /* ErrorDocument */
    after = match_kw(p, "ErrorDocument");
    if (after)
        return parse_error_document(after, line_num);

    /* FallbackResource */
    after = match_kw(p, "FallbackResource");
    if (after)
        return parse_fallback_resource(after, line_num);

    /* CacheEnable */
    after = match_kw(p, "CacheEnable");
    if (after)
        return parse_cache_enable(after, line_num);

    /* CacheDisable */
    after = match_kw(p, "CacheDisable");
    if (after)
        return parse_cache_disable(after, line_num);

    /* CacheMaxExpire */
    after = match_kw(p, "CacheMaxExpire");
    if (after)
        return parse_cache_max_expire(after, line_num);

    /* CacheDefaultExpire */
    after = match_kw(p, "CacheDefaultExpire");
    if (after)
        return parse_cache_default_expire(after, line_num);

    /* CacheLookup [public|private] on|off */
    after = match_kw(p, "CacheLookup");
    if (after)
        return parse_cache_lookup(after, line_num, 1);

    /* CacheEngine on|off (alias to CacheLookup on|off) */
    after = match_kw(p, "CacheEngine");
    if (after)
        return parse_cache_lookup(after, line_num, 0);

    /* LiteMage on|off */
    after = match_kw(p, "LiteMage");
    if (after)
        return parse_litemage(after, line_num);

    /* v3.4.0: Native Edge Auth (check longer EdgeApiKeyHeader before EdgeApiKey) */
    after = match_kw(p, "EdgeApiKeyHeader");
    if (after)
        return parse_edge_api_key_header(after, line_num);
    after = match_kw(p, "EdgeApiKey");
    if (after)
        return parse_edge_api_key(after, line_num);
    after = match_kw(p, "EdgeJwtVerify");
    if (after)
        return parse_edge_jwt_verify(after, line_num);

    /* RateLimit */
    after = match_kw(p, "RateLimit");
    if (after)
        return parse_rate_limit(after, line_num);

    /* SecRuleEngine */
    after = match_kw(p, "SecRuleEngine");
    if (after)
        return parse_sec_rule_engine(after, line_num);

    /* EsiEnable / EsiRequireResponseHeader / EsiIncludeAllowPrefix */
    after = match_kw(p, "EsiEnable");
    if (after)
        return parse_esi_enable(after, line_num);
    after = match_kw(p, "EsiRequireResponseHeader");
    if (after)
        return parse_esi_require_response_header(after, line_num);
    after = match_kw(p, "EsiIncludeAllowPrefix");
    if (after)
        return parse_esi_include_allow_prefix(after, line_num);

    /* BotChallenge & ALTCHA family */
    after = match_kw(p, "BotChallenge");
    if (after)
        return parse_bot_challenge(after, line_num);
    after = match_kw(p, "BotChallengeTTL");
    if (after)
        return parse_bot_challenge_int_range(DIR_BOT_CHALLENGE_TTL, after, line_num, 0, 2592000);
    after = match_kw(p, "BotChallengeDifficulty");
    if (after)
        return parse_bot_challenge_int(DIR_BOT_CHALLENGE_DIFFICULTY, after, line_num);
    after = match_kw(p, "BotChallengeExempt");
    if (after)
        return parse_bot_challenge_str(DIR_BOT_CHALLENGE_EXEMPT, after, line_num);
    after = match_kw(p, "BotChallengeTrustedProxy");
    if (after)
        return parse_bot_challenge_str(DIR_BOT_CHALLENGE_TRUSTED_PROXY, after, line_num);
    after = match_kw(p, "BotChallengePage");
    if (after)
        return parse_bot_challenge_str(DIR_BOT_CHALLENGE_PAGE, after, line_num);
    after = match_kw(p, "BotChallengeIf");
    if (after)
        return parse_bot_challenge_if(after, line_num);
    after = match_kw(p, "BotChallengeMode");
    if (after) {
        static const char *const modes[] = {"always", "on-demand"};
        return parse_bot_challenge_enum(DIR_BOT_CHALLENGE_MODE, after, line_num, modes, 2);
    }
    after = match_kw(p, "BotChallengeConnLimit");
    if (after)
        return parse_bot_challenge_int_range(DIR_BOT_CHALLENGE_CONN_LIMIT, after, line_num, 0,
                                             1000000);
    after = match_kw(p, "BotChallengeMaxTries");
    if (after)
        return parse_bot_challenge_int_range(DIR_BOT_CHALLENGE_MAX_TRIES, after, line_num, 1, 1000);
    after = match_kw(p, "BotChallengeBlockTTL");
    if (after)
        return parse_bot_challenge_int_range(DIR_BOT_CHALLENGE_BLOCK_TTL, after, line_num, 10,
                                             86400);
    after = match_kw(p, "BotChallengeFailLimit");
    if (after)
        return parse_bot_challenge_int_range(DIR_BOT_CHALLENGE_FAIL_LIMIT, after, line_num, 0,
                                             100000);
    after = match_kw(p, "BotChallengeFailWindow");
    if (after)
        return parse_bot_challenge_int_range(DIR_BOT_CHALLENGE_FAIL_WINDOW, after, line_num, 10,
                                             86400);
    after = match_kw(p, "BotChallengeRobotList");
    if (after)
        return parse_bot_challenge_str(DIR_BOT_CHALLENGE_ROBOT_LIST, after, line_num);
    after = match_kw(p, "BotChallengeRobotHits");
    if (after)
        return parse_bot_challenge_int_range(DIR_BOT_CHALLENGE_ROBOT_HITS, after, line_num, 0,
                                             65535);
    after = match_kw(p, "BotChallengeVerifyCaptcha");
    if (after) {
        static const char *const onoff[] = {"on", "off"};
        return parse_bot_challenge_enum(DIR_BOT_CHALLENGE_VERIFY_CAPTCHA, after, line_num, onoff,
                                        2);
    }
    after = match_kw(p, "BotChallengeAction");
    if (after) {
        static const char *const acts[] = {"challenge", "deny"};
        return parse_bot_challenge_enum(DIR_BOT_CHALLENGE_ACTION, after, line_num, acts, 2);
    }
    after = match_kw(p, "BotChallengeEscalate");
    if (after) {
        static const char *const esc[] = {"none", "firewall"};
        return parse_bot_challenge_enum(DIR_BOT_CHALLENGE_ESCALATE, after, line_num, esc, 2);
    }
    after = match_kw(p, "BotChallengePreset");
    if (after) {
        static const char *const presets[] = {"wp-login", "ai-bots", "wp-dynamic"};
        return parse_bot_challenge_enum(DIR_BOT_CHALLENGE_PRESET, after, line_num, presets, 3);
    }
    after = match_kw(p, "BotChallengeDebugHeader");
    if (after) {
        static const char *const onoff[] = {"on", "off"};
        return parse_bot_challenge_enum(DIR_BOT_CHALLENGE_DEBUG_HEADER, after, line_num, onoff, 2);
    }
    after = match_kw(p, "BotChallengeProvider");
    if (after) {
        static const char *const provs[] = {"builtin", "altcha"};
        return parse_bot_challenge_enum(DIR_BOT_CHALLENGE_PROVIDER, after, line_num, provs, 2);
    }
    after = match_kw(p, "AltchaMaxNumber");
    if (after)
        return parse_bot_challenge_int_range(DIR_ALTCHA_MAX_NUMBER, after, line_num, 1000,
                                             10000000);
    after = match_kw(p, "AltchaTTL");
    if (after)
        return parse_bot_challenge_int_range(DIR_ALTCHA_TTL, after, line_num, 60, 3600);
    after = match_kw(p, "AltchaInvisible");
    if (after) {
        static const char *const onoff[] = {"on", "off"};
        return parse_bot_challenge_enum(DIR_ALTCHA_INVISIBLE, after, line_num, onoff, 2);
    }
    after = match_kw(p, "AltchaIf");
    if (after)
        return parse_altcha_if(after, line_num);

    /* v2.12.0: VerifiedBot (RFC 9421 + CIDR), BOT_SCORE & AIPolicyVerify */
    after = match_kw(p, "VerifiedBotNonceReplay");
    if (after) {
        char *val = next_token(&after);
        char *extra = next_token(&after);
        if (!val || extra) {
            free(val);
            free(extra);
            return NULL;
        }
        int on = -1;
        if (strcasecmp(val, "On") == 0)
            on = 1;
        else if (strcasecmp(val, "Off") == 0)
            on = 0;
        free(val);
        if (on < 0)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_VERIFIED_BOT_NONCE_REPLAY, line_num);
        if (!d)
            return NULL;
        d->data.verified_bot.enabled = (uint8_t)on;
        return d;
    }

    after = match_kw(p, "VerifiedBotMaxWindow");
    if (after) {
        char *val = next_token(&after);
        char *extra = next_token(&after);
        if (!val || extra) {
            free(val);
            free(extra);
            return NULL;
        }
        if (val[0] < '0' || val[0] > '9') {
            free(val);
            return NULL;
        }
        char *ep = NULL;
        errno = 0;
        long win = strtol(val, &ep, 10);
        if (errno != 0 || !ep || *ep != '\0' || win < 1 || win > 3600) {
            free(val);
            return NULL;
        }
        free(val);
        htaccess_directive_t *d = alloc_directive(DIR_VERIFIED_BOT_MAX_WINDOW, line_num);
        if (!d)
            return NULL;
        d->data.verified_bot.max_window = (int32_t)win;
        return d;
    }

    after = match_kw(p, "VerifiedBotSigPolicy");
    if (after) {
        char *val = next_token(&after);
        char *extra = next_token(&after);
        if (!val || extra) {
            free(val);
            free(extra);
            return NULL;
        }
        int pol = -1;
        if (strcasecmp(val, "strict") == 0)
            pol = (int)LHT_VB_SIG_STRICT;
        else if (strcasecmp(val, "compat") == 0)
            pol = (int)LHT_VB_SIG_COMPAT;
        free(val);
        if (pol < 0)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_VERIFIED_BOT_SIG_POLICY, line_num);
        if (!d)
            return NULL;
        d->data.verified_bot.sig_policy = (uint8_t)pol;
        return d;
    }

    after = match_kw(p, "VerifiedBot");
    if (after) {
        char *val = next_token(&after);
        char *extra = next_token(&after);
        if (!val || extra) {
            free(val);
            free(extra);
            return NULL;
        }
        int on = -1;
        if (strcasecmp(val, "On") == 0)
            on = 1;
        else if (strcasecmp(val, "Off") == 0)
            on = 0;
        free(val);
        if (on < 0)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_VERIFIED_BOT, line_num);
        if (!d)
            return NULL;
        d->data.verified_bot.enabled = (uint8_t)on;
        return d;
    }

    after = match_kw(p, "AIPolicyVerify");
    if (after) {
        char *val = next_token(&after);
        char *extra = next_token(&after);
        if (!val || extra) {
            free(val);
            free(extra);
            return NULL;
        }
        int mode = -1;
        if (strcasecmp(val, "Off") == 0)
            mode = 0;
        else if (strcasecmp(val, "spoof-deny") == 0)
            mode = 1;
        else if (strcasecmp(val, "spoof-challenge") == 0)
            mode = 2;
        else if (strcasecmp(val, "require-verified") == 0)
            mode = 3;
        free(val);
        if (mode < 0)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_AI_POLICY_VERIFY, line_num);
        if (!d)
            return NULL;
        d->data.ai_policy.verify_mode = (uint8_t)mode;
        return d;
    }

    /* v2.11.0: Per-directory AIPolicy directive family */
    after = match_kw(p, "AIPolicySignal");
    if (after) {
        char *val = next_token(&after);
        if (!val)
            return NULL;
        char *extra = next_token(&after);
        if (extra) {
            free(val);
            free(extra);
            return NULL;
        }
        int on = -1;
        if (strcasecmp(val, "On") == 0)
            on = 1;
        else if (strcasecmp(val, "Off") == 0)
            on = 0;
        free(val);
        if (on < 0)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_AI_POLICY_SIGNAL, line_num);
        if (!d)
            return NULL;
        d->data.ai_policy.signal_on = (uint8_t)on;
        return d;
    }

    after = match_kw(p, "AIPolicyLicense");
    if (after) {
        char *val = next_token(&after);
        if (!val)
            return NULL;
        char *extra = next_token(&after);
        if (extra) {
            free(val);
            free(extra);
            return NULL;
        }
        if (strcasecmp(val, "Off") != 0 && strcasecmp(val, "None") != 0) {
            char tmp_link[640];
            size_t tmp_len = 0;
            if (lht_ai_format_rsl_link(val, strlen(val), tmp_link, sizeof(tmp_link), &tmp_len) !=
                LHT_RS_OK) {
                free(val);
                return NULL;
            }
        }
        htaccess_directive_t *d = alloc_directive(DIR_AI_POLICY_LICENSE, line_num);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    after = match_kw(p, "AIPolicyExempt");
    if (after) {
        char *val = rest_of_line(&after);
        if (!val || !val[0]) {
            free(val);
            return NULL;
        }
        htaccess_directive_t *d = alloc_directive(DIR_AI_POLICY_EXEMPT, line_num);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    after = match_kw(p, "AIPolicyBot");
    if (after) {
        char *cat_tok = next_token(&after);
        char *ua_tok = next_token(&after);
        char *extra = next_token(&after);
        if (!cat_tok || !ua_tok || !ua_tok[0] || extra) {
            free(cat_tok);
            free(ua_tok);
            free(extra);
            return NULL;
        }
        uint8_t cat = 255;
        if (strcasecmp(cat_tok, "none") == 0 || strcasecmp(cat_tok, "human") == 0)
            cat = LHT_AI_CAT_NONE;
        else if (strcasecmp(cat_tok, "search") == 0)
            cat = LHT_AI_CAT_SEARCH;
        else if (strcasecmp(cat_tok, "ai-train") == 0)
            cat = LHT_AI_CAT_AI_TRAIN;
        else if (strcasecmp(cat_tok, "ai-input") == 0)
            cat = LHT_AI_CAT_AI_INPUT;
        free(cat_tok);
        if (cat == 255) {
            free(ua_tok);
            return NULL;
        }
        for (const unsigned char *s = (const unsigned char *)ua_tok; *s; s++) {
            if (*s < 0x20 || *s >= 0x7f) {
                free(ua_tok);
                return NULL;
            }
        }
        htaccess_directive_t *d = alloc_directive(DIR_AI_POLICY_BOT, line_num);
        if (!d) {
            free(ua_tok);
            return NULL;
        }
        d->data.ai_policy.bot_cat = cat;
        d->value = ua_tok;
        return d;
    }

    after = match_kw(p, "AIPolicy");
    if (after) {
        char *first = next_token(&after);
        if (!first)
            return NULL;
        if (strcasecmp(first, "Off") == 0) {
            char *extra = next_token(&after);
            free(first);
            if (extra) {
                free(extra);
                return NULL;
            }
            htaccess_directive_t *d = alloc_directive(DIR_AI_POLICY, line_num);
            if (!d)
                return NULL;
            d->data.ai_policy.is_off = 1;
            return d;
        }
        uint8_t s_act = LHT_AI_ACT_UNSET;
        uint8_t t_act = LHT_AI_ACT_UNSET;
        uint8_t i_act = LHT_AI_ACT_UNSET;
        char *tok = first;
        int valid = 1;
        while (tok) {
            char *eq = strchr(tok, '=');
            if (!eq || eq == tok || eq[1] == '\0') {
                valid = 0;
            } else {
                *eq = '\0';
                const char *k = tok;
                const char *v = eq + 1;
                uint8_t act = LHT_AI_ACT_UNSET;
                if (strcasecmp(v, "allow") == 0)
                    act = LHT_AI_ACT_ALLOW;
                else if (strcasecmp(v, "deny") == 0)
                    act = LHT_AI_ACT_DENY;
                else if (strcasecmp(v, "payment") == 0)
                    act = LHT_AI_ACT_PAYMENT;
                else if (strcasecmp(v, "challenge") == 0)
                    act = LHT_AI_ACT_CHALLENGE;
                else
                    valid = 0;

                if (valid) {
                    if (strcasecmp(k, "search") == 0) {
                        if (s_act != LHT_AI_ACT_UNSET)
                            valid = 0;
                        else
                            s_act = act;
                    } else if (strcasecmp(k, "ai-train") == 0) {
                        if (t_act != LHT_AI_ACT_UNSET)
                            valid = 0;
                        else
                            t_act = act;
                    } else if (strcasecmp(k, "ai-input") == 0) {
                        if (i_act != LHT_AI_ACT_UNSET)
                            valid = 0;
                        else
                            i_act = act;
                    } else {
                        valid = 0;
                    }
                }
            }
            free(tok);
            if (!valid)
                return NULL;
            tok = next_token(&after);
        }
        if (s_act == LHT_AI_ACT_UNSET && t_act == LHT_AI_ACT_UNSET && i_act == LHT_AI_ACT_UNSET)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_AI_POLICY, line_num);
        if (!d)
            return NULL;
        d->data.ai_policy.search_act = s_act;
        d->data.ai_policy.train_act = t_act;
        d->data.ai_policy.input_act = i_act;
        return d;
    }

    /* ExpiresActive */
    after = match_kw(p, "ExpiresActive");
    if (after)
        return parse_expires_active(after, line_num);

    /* ExpiresByType */
    after = match_kw(p, "ExpiresByType");
    if (after)
        return parse_expires_by_type(after, line_num);

    /* ExpiresDefault */
    after = match_kw(p, "ExpiresDefault");
    if (after)
        return parse_expires_default(after, line_num);

    /* SetEnvIfNoCase (must check before SetEnvIf — prefix match) */
    after = match_kw(p, "SetEnvIfNoCase");
    if (after)
        return parse_setenvif_typed(after, line_num, DIR_SETENVIF_NOCASE);

    /* SetEnvIf (must check before SetEnv) */
    after = match_kw(p, "SetEnvIf");
    if (after)
        return parse_setenvif_typed(after, line_num, DIR_SETENVIF);

    /* SetEnv */
    after = match_kw(p, "SetEnv");
    if (after)
        return parse_setenv(after, line_num);

    /* BrowserMatch */
    after = match_kw(p, "BrowserMatch");
    if (after)
        return parse_browser_match(after, line_num);

    /* BruteForceProtection */
    after = match_kw(p, "BruteForceProtection");
    if (after)
        return parse_brute_force_protection(after, line_num);

    /* BruteForceAllowedAttempts */
    after = match_kw(p, "BruteForceAllowedAttempts");
    if (after)
        return parse_brute_force_attempts(after, line_num);

    /* BruteForceWindow */
    after = match_kw(p, "BruteForceWindow");
    if (after)
        return parse_brute_force_window(after, line_num);

    /* BruteForceAction */
    after = match_kw(p, "BruteForceAction");
    if (after)
        return parse_brute_force_action(after, line_num);

    /* BruteForceThrottleDuration */
    after = match_kw(p, "BruteForceThrottleDuration");
    if (after)
        return parse_brute_force_throttle(after, line_num);

    /* BruteForceXForwardedFor On|Off */
    after = match_kw(p, "BruteForceXForwardedFor");
    if (after) {
        char *val = next_token(&after);
        if (!val)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_BRUTE_FORCE_X_FORWARDED_FOR, line_num);
        if (!d) {
            free(val);
            return NULL;
        }
        d->data.brute_force.enabled = (strcasecmp(val, "On") == 0) ? 1 : 0;
        free(val);
        return d;
    }

    /* BruteForceWhitelist CIDR list */
    after = match_kw(p, "BruteForceWhitelist");
    if (after) {
        char *val = rest_of_line(&after);
        if (!val)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_BRUTE_FORCE_WHITELIST, line_num);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    /* BruteForceTrustedProxy CIDR list — only honor X-Forwarded-For when the
     * direct peer matches one of these CIDRs (prevents header spoofing). */
    after = match_kw(p, "BruteForceTrustedProxy");
    if (after) {
        char *val = rest_of_line(&after);
        if (!val)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_BRUTE_FORCE_TRUSTED_PROXY, line_num);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    /* BruteForceProtectPath URL path */
    after = match_kw(p, "BruteForceProtectPath");
    if (after) {
        char *val = next_token(&after);
        if (!val)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_BRUTE_FORCE_PROTECT_PATH, line_num);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    /* Options */
    after = match_kw(p, "Options");
    if (after)
        return parse_options(after, line_num);

    /* Require (must check before other R-keywords) */
    after = match_kw(p, "Require");
    if (after)
        return parse_require(after, line_num);

    /* AuthType */
    after = match_kw(p, "AuthType");
    if (after) {
        char *val = next_token(&after);
        if (!val)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_AUTH_TYPE, line_num);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    /* AuthName */
    after = match_kw(p, "AuthName");
    if (after) {
        char *val = rest_of_line(&after);
        if (!val)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_AUTH_NAME, line_num);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    /* AuthUserFile */
    after = match_kw(p, "AuthUserFile");
    if (after) {
        char *val = rest_of_line(&after);
        if (!val)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_AUTH_USER_FILE, line_num);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    /* AuthGroupFile */
    after = match_kw(p, "AuthGroupFile");
    if (after) {
        char *val = rest_of_line(&after);
        if (!val)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_AUTH_GROUP_FILE, line_num);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    /* AddHandler handler-name ext1 ext2 ... */
    after = match_kw(p, "AddHandler");
    if (after) {
        char *handler = next_token(&after);
        if (!handler)
            return NULL;
        char *exts = rest_of_line(&after);
        htaccess_directive_t *d = alloc_directive(DIR_ADD_HANDLER, line_num);
        if (!d) {
            free(handler);
            free(exts);
            return NULL;
        }
        d->name = handler;
        d->value = exts; /* may be NULL if no extensions */
        return d;
    }

    /* SetHandler handler-name */
    after = match_kw(p, "SetHandler");
    if (after) {
        char *val = rest_of_line(&after);
        if (!val)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_SET_HANDLER, line_num);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    /* AddType mime-type ext1 ext2 ... */
    after = match_kw(p, "AddType");
    if (after) {
        char *mime = next_token(&after);
        if (!mime)
            return NULL;
        char *exts = rest_of_line(&after);
        htaccess_directive_t *d = alloc_directive(DIR_ADD_TYPE, line_num);
        if (!d) {
            free(mime);
            free(exts);
            return NULL;
        }
        d->name = mime;
        d->value = exts; /* may be NULL if no extensions */
        return d;
    }

    /* DirectoryIndex file1 file2 ... */
    after = match_kw(p, "DirectoryIndex");
    if (after) {
        char *val = rest_of_line(&after);
        if (!val)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_DIRECTORY_INDEX, line_num);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    /* ForceType mime-type */
    after = match_kw(p, "ForceType");
    if (after) {
        char *val = next_token(&after);
        if (!val)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_FORCE_TYPE, line_num);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    /* AddEncoding encoding ext1 ext2 ... */
    after = match_kw(p, "AddEncoding");
    if (after) {
        char *enc = next_token(&after);
        if (!enc)
            return NULL;
        char *exts = rest_of_line(&after);
        htaccess_directive_t *d = alloc_directive(DIR_ADD_ENCODING, line_num);
        if (!d) {
            free(enc);
            free(exts);
            return NULL;
        }
        d->name = enc;
        d->value = exts;
        return d;
    }

    /* AddCharset charset ext1 ext2 ... */
    after = match_kw(p, "AddCharset");
    if (after) {
        char *cs = next_token(&after);
        if (!cs)
            return NULL;
        char *exts = rest_of_line(&after);
        htaccess_directive_t *d = alloc_directive(DIR_ADD_CHARSET, line_num);
        if (!d) {
            free(cs);
            free(exts);
            return NULL;
        }
        d->name = cs;
        d->value = exts;
        return d;
    }

    /* AddDefaultCharset charset|Off */
    after = match_kw(p, "AddDefaultCharset");
    if (after) {
        char *val = next_token(&after);
        if (!val)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_ADD_DEFAULT_CHARSET, line_num);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    /* DefaultType mime-type */
    after = match_kw(p, "DefaultType");
    if (after) {
        char *val = next_token(&after);
        if (!val)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_DEFAULT_TYPE, line_num);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    /* RemoveType .ext1 .ext2 ... */
    after = match_kw(p, "RemoveType");
    if (after) {
        char *exts = rest_of_line(&after);
        if (!exts)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_REMOVE_TYPE, line_num);
        if (!d) {
            free(exts);
            return NULL;
        }
        d->value = exts;
        return d;
    }

    /* RemoveHandler .ext1 .ext2 ... */
    after = match_kw(p, "RemoveHandler");
    if (after) {
        char *exts = rest_of_line(&after);
        if (!exts)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_REMOVE_HANDLER, line_num);
        if (!d) {
            free(exts);
            return NULL;
        }
        d->value = exts;
        return d;
    }

    /* Action media-type cgi-script [virtual] */
    after = match_kw(p, "Action");
    if (after) {
        char *mime = next_token(&after);
        if (!mime)
            return NULL;
        char *handler = next_token(&after);
        if (!handler) {
            free(mime);
            return NULL;
        }
        htaccess_directive_t *d = alloc_directive(DIR_ACTION, line_num);
        if (!d) {
            free(mime);
            free(handler);
            return NULL;
        }
        d->name = mime;
        d->value = handler;
        return d;
    }

    /* Satisfy Any|All */
    after = match_kw(p, "Satisfy");
    if (after) {
        char *val = next_token(&after);
        if (!val)
            return NULL;
        htaccess_directive_t *d = alloc_directive(DIR_SATISFY, line_num);
        if (!d) {
            free(val);
            return NULL;
        }
        d->value = val;
        return d;
    }

    /* RewriteEngine On|Off */
    after = match_kw(p, "RewriteEngine");
    if (after)
        return parse_rewrite_engine(after, line_num);

    /* RewriteBase /path/ */
    after = match_kw(p, "RewriteBase");
    if (after)
        return parse_rewrite_base(after, line_num);

    /* RewriteCond (must check before RewriteRule — both start with "Rewrite") */
    after = match_kw(p, "RewriteCond");
    if (after)
        return parse_rewrite_cond(after, line_num);

    /* RewriteRule */
    after = match_kw(p, "RewriteRule");
    if (after)
        return parse_rewrite_rule(after, line_num);

    /* RewriteOptions */
    after = match_kw(p, "RewriteOptions");
    if (after)
        return parse_rewrite_options(after, line_num);

    /* RewriteMap */
    after = match_kw(p, "RewriteMap");
    if (after)
        return parse_rewrite_map(after, line_num);

    return NULL; /* Unrecognised directive */
}

/* ------------------------------------------------------------------ */
/*  FilesMatch block detection helpers                                 */
/* ------------------------------------------------------------------ */

/**
 * Check if a line is a <FilesMatch "pattern"> opening tag.
 * If so, extracts the pattern into *out_pattern (caller must free).
 * Returns 1 if matched, 0 otherwise.
 */
static int is_files_match_open(const char *line, char **out_pattern)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    const char *after = match_kw(p, "FilesMatch");
    if (!after)
        return 0;
    p = skip_ws(after);

    /* Extract pattern (may be double- or single-quoted) */
    if (*p == '"' || *p == '\'') {
        char q = *p++;
        const char *end = strchr(p, q);
        if (!end)
            return 0;
        *out_pattern = strndup(p, (size_t)(end - p));
        /* Verify closing '>' follows */
        p = skip_ws(end + 1);
        if (*p != '>') {
            free(*out_pattern);
            *out_pattern = NULL;
            return 0;
        }
        return 1;
    }

    /* Unquoted pattern */
    const char *start = p;
    while (*p && *p != '>' && !isspace((unsigned char)*p))
        p++;
    if (p == start)
        return 0;
    *out_pattern = strndup(start, (size_t)(p - start));
    p = skip_ws(p);
    if (*p != '>') {
        free(*out_pattern);
        *out_pattern = NULL;
        return 0;
    }
    return 1;
}

/**
 * Check if a line is a </FilesMatch> closing tag.
 * Accepts both </FilesMatch> and </FilesMatch > (with optional space).
 */
static int is_files_match_close(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    if (*p != '/')
        return 0;
    p++;

    /* Match "FilesMatch" keyword — accept '>' immediately after */
    size_t kw_len = strlen("FilesMatch");
    if (strncasecmp(p, "FilesMatch", kw_len) != 0)
        return 0;
    p += kw_len;
    p = skip_ws(p);
    return (*p == '>');
}

/* ------------------------------------------------------------------ */
/*  IfModule block detection helpers                                   */
/* ------------------------------------------------------------------ */

/**
 * Check if a line is an <IfModule [!]module_name> opening tag.
 * If so, extracts the module name (including any "!" prefix) into *out_module
 * and sets *negated to 1 if the "!" prefix is present.
 * Caller must free *out_module.
 * Returns 1 if matched, 0 otherwise.
 */
static int is_ifmodule_open(const char *line, char **out_module, int *negated)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    const char *after = match_kw(p, "IfModule");
    if (!after)
        return 0;
    p = skip_ws(after);

    /* Check for negation prefix */
    int neg = 0;
    if (*p == '!') {
        neg = 1;
        p++;
        /* Allow optional whitespace after '!' */
        p = skip_ws(p);
    }

    /* Extract module name (may be double- or single-quoted) */
    const char *start = p;
    if (*p == '"' || *p == '\'') {
        char q = *p++;
        const char *end = strchr(p, q);
        if (!end)
            return 0;
        start = p;
        p = end;
        /* Build module name with possible "!" prefix */
        size_t name_len = (size_t)(p - start);
        if (neg) {
            *out_module = (char *)malloc(name_len + 2);
            if (!*out_module)
                return 0;
            (*out_module)[0] = '!';
            memcpy(*out_module + 1, start, name_len);
            (*out_module)[name_len + 1] = '\0';
        } else {
            *out_module = strndup(start, name_len);
        }
        p++; /* skip closing quote */
        p = skip_ws(p);
        if (*p != '>') {
            free(*out_module);
            *out_module = NULL;
            return 0;
        }
        *negated = neg;
        return 1;
    }

    /* Unquoted module name */
    while (*p && *p != '>' && !isspace((unsigned char)*p))
        p++;
    if (p == start)
        return 0;

    size_t name_len = (size_t)(p - start);
    if (neg) {
        *out_module = (char *)malloc(name_len + 2);
        if (!*out_module)
            return 0;
        (*out_module)[0] = '!';
        memcpy(*out_module + 1, start, name_len);
        (*out_module)[name_len + 1] = '\0';
    } else {
        *out_module = strndup(start, name_len);
    }

    p = skip_ws(p);
    if (*p != '>') {
        free(*out_module);
        *out_module = NULL;
        return 0;
    }
    *negated = neg;
    return 1;
}

/**
 * Check if a line is a </IfModule> closing tag.
 * Accepts both </IfModule> and </IfModule > (with optional space).
 */
static int is_ifmodule_close(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    if (*p != '/')
        return 0;
    p++;

    size_t kw_len = strlen("IfModule");
    if (strncasecmp(p, "IfModule", kw_len) != 0)
        return 0;
    p += kw_len;
    p = skip_ws(p);
    return (*p == '>');
}

/* ------------------------------------------------------------------ */
/*  IfVersion block detection & evaluation (Apache 2.4.62 emulation)   */
/* ------------------------------------------------------------------ */

#define LHT_APACHE_VER_MAJOR 2L
#define LHT_APACHE_VER_MINOR 4L
#define LHT_APACHE_VER_PATCH 62L
#define LHT_APACHE_VER_STR "2.4.62"

enum {
    IFVER_EQ = 0,
    IFVER_LT,
    IFVER_LE,
    IFVER_GT,
    IFVER_GE,
    IFVER_REGEX,
};

static int parse_ifversion_triplet(const char *s, size_t len, long *maj, long *min_v, long *pat)
{
    if (!s || len == 0 || !isdigit((unsigned char)s[0]))
        return 0;

    char buf[64];
    if (len >= sizeof(buf))
        return 0;
    memcpy(buf, s, len);
    buf[len] = '\0';

    char *ep = NULL;
    errno = 0;
    long a = strtol(buf, &ep, 10);
    if (errno == ERANGE || a < 0 || ep == buf)
        return 0;
    long b = 0;
    long c = 0;
    if (*ep == '.') {
        const char *s2 = ep + 1;
        if (!isdigit((unsigned char)*s2))
            return 0;
        b = strtol(s2, &ep, 10);
        if (errno == ERANGE || b < 0)
            return 0;
        if (*ep == '.') {
            const char *s3 = ep + 1;
            if (!isdigit((unsigned char)*s3))
                return 0;
            c = strtol(s3, &ep, 10);
            if (errno == ERANGE || c < 0)
                return 0;
        }
    }
    if (*ep != '\0')
        return 0;
    *maj = a;
    *min_v = b;
    *pat = c;
    return 1;
}

/**
 * Check if a line is `<IfVersion [[!]op] version>`.
 * Evaluates against emulated Apache 2.4.62 (`2.4.62`).
 * Returns 1 if the tag is `<IfVersion ...>`, setting `*out_active` (1/0) and
 * `*out_syntax_err` (1 on invalid syntax, 0 on valid). Returns 0 if not IfVersion.
 */
static int is_ifversion_open(const char *line, int *out_active, int *out_syntax_err)
{
    if (out_active)
        *out_active = 0;
    if (out_syntax_err)
        *out_syntax_err = 0;

    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    const char *after = match_kw(p, "IfVersion");
    if (!after)
        return 0;

    const char *end = strrchr(after, '>');
    if (!end) {
        if (out_syntax_err)
            *out_syntax_err = 1;
        return 1;
    }
    const char *trail = skip_ws(end + 1);
    if (*trail != '\0' && *trail != '#') {
        if (out_syntax_err)
            *out_syntax_err = 1;
        return 1;
    }

    const char *q = skip_ws(after);
    size_t rem = (size_t)(end - q);
    rem = trimmed_len(q, rem);
    if (rem == 0) {
        if (out_syntax_err)
            *out_syntax_err = 1;
        return 1;
    }

    char argbuf[256];
    if (rem >= sizeof(argbuf)) {
        if (out_syntax_err)
            *out_syntax_err = 1;
        return 1;
    }
    memcpy(argbuf, q, rem);
    argbuf[rem] = '\0';

    const char *cur = argbuf;
    int neg = 0;
    if (*cur == '!') {
        neg = 1;
        cur = skip_ws(cur + 1);
    }

    int op = IFVER_EQ;
    int explicit_op = 0;
    if (cur[0] == '=' && cur[1] == '=') {
        op = IFVER_EQ;
        explicit_op = 1;
        cur += 2;
    } else if (cur[0] == '!' && cur[1] == '=') {
        op = IFVER_EQ;
        neg = !neg;
        explicit_op = 1;
        cur += 2;
    } else if (cur[0] == '<' && cur[1] == '=') {
        op = IFVER_LE;
        explicit_op = 1;
        cur += 2;
    } else if (cur[0] == '>' && cur[1] == '=') {
        op = IFVER_GE;
        explicit_op = 1;
        cur += 2;
    } else if (cur[0] == '=') {
        op = IFVER_EQ;
        explicit_op = 1;
        cur += 1;
    } else if (cur[0] == '<') {
        op = IFVER_LT;
        explicit_op = 1;
        cur += 1;
    } else if (cur[0] == '>') {
        op = IFVER_GT;
        explicit_op = 1;
        cur += 1;
    } else if (cur[0] == '~') {
        op = IFVER_REGEX;
        explicit_op = 1;
        cur += 1;
    }

    cur = skip_ws(cur);
    size_t vlen = trimmed_len(cur, strlen(cur));
    if (vlen == 0) {
        if (out_syntax_err)
            *out_syntax_err = 1;
        return 1;
    }
    if (vlen >= 2 &&
        ((cur[0] == '"' && cur[vlen - 1] == '"') || (cur[0] == '\'' && cur[vlen - 1] == '\''))) {
        cur++;
        vlen -= 2;
    }
    if ((!explicit_op || op == IFVER_EQ) && vlen >= 2 && cur[0] == '/' && cur[vlen - 1] == '/') {
        op = IFVER_REGEX;
    }

    int active = 0;
    if (op == IFVER_REGEX) {
        if (vlen >= 2 && cur[0] == '/' && cur[vlen - 1] == '/') {
            cur++;
            vlen -= 2;
        }
        if (vlen == 0) {
            if (out_syntax_err)
                *out_syntax_err = 1;
            return 1;
        }
        char pat[256];
        memcpy(pat, cur, vlen);
        pat[vlen] = '\0';
        char err[128];
        htre_regex_t *re = htre_get_cached(11, pat, 0, err, sizeof(err));
        if (!re) {
            if (out_syntax_err)
                *out_syntax_err = 1;
            return 1;
        }
        htre_match_t m[1];
        int rc = htre_exec(re, LHT_APACHE_VER_STR, 1, m);
        if (rc == HTRE_HIT_LIMIT || rc == HTRE_ERROR) {
            if (out_syntax_err)
                *out_syntax_err = 1;
            return 1;
        }
        active = (rc == HTRE_MATCH);
    } else {
        long maj = 0, min_v = 0, pat_v = 0;
        if (!parse_ifversion_triplet(cur, vlen, &maj, &min_v, &pat_v)) {
            if (out_syntax_err)
                *out_syntax_err = 1;
            return 1;
        }
        int cmp = 0;
        if (LHT_APACHE_VER_MAJOR != maj)
            cmp = (LHT_APACHE_VER_MAJOR < maj) ? -1 : 1;
        else if (LHT_APACHE_VER_MINOR != min_v)
            cmp = (LHT_APACHE_VER_MINOR < min_v) ? -1 : 1;
        else if (LHT_APACHE_VER_PATCH != pat_v)
            cmp = (LHT_APACHE_VER_PATCH < pat_v) ? -1 : 1;

        switch (op) {
        case IFVER_EQ:
            active = (cmp == 0);
            break;
        case IFVER_LT:
            active = (cmp < 0);
            break;
        case IFVER_LE:
            active = (cmp <= 0);
            break;
        case IFVER_GT:
            active = (cmp > 0);
            break;
        case IFVER_GE:
            active = (cmp >= 0);
            break;
        default:
            active = 0;
            break;
        }
    }

    if (neg)
        active = !active;
    if (out_active)
        *out_active = active;
    return 1;
}

static int is_ifversion_close(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<' || p[1] != '/')
        return 0;
    p += 2;
    size_t kw_len = strlen("IfVersion");
    if (strncasecmp(p, "IfVersion", kw_len) != 0)
        return 0;
    p += kw_len;
    p = skip_ws(p);
    if (*p != '>')
        return 0;
    const char *trail = skip_ws(p + 1);
    return (*trail == '\0' || *trail == '#');
}

static int is_litespeed_open(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p = skip_ws(p + 1);
    size_t kw_len = strlen("LiteSpeed");
    if (strncasecmp(p, "LiteSpeed", kw_len) != 0)
        return 0;
    p = skip_ws(p + kw_len);
    if (*p != '>')
        return 0;
    const char *trail = skip_ws(p + 1);
    return (*trail == '\0' || *trail == '#');
}

static int is_litespeed_close(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<' || p[1] != '/')
        return 0;
    p = skip_ws(p + 2);
    size_t kw_len = strlen("LiteSpeed");
    if (strncasecmp(p, "LiteSpeed", kw_len) != 0)
        return 0;
    p = skip_ws(p + kw_len);
    if (*p != '>')
        return 0;
    const char *trail = skip_ws(p + 1);
    return (*trail == '\0' || *trail == '#');
}

/* ------------------------------------------------------------------ */
/*  If/ElseIf/Else block detection helpers                             */
/* ------------------------------------------------------------------ */

/**
 * Check if a line is <If "expression"> or <If expression>.
 * Extracts the expression string into *out_expr (caller must free).
 */
static int is_if_open(const char *line, char **out_expr)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    const char *after = match_kw(p, "If");
    if (!after)
        return 0;
    /* Avoid matching IfModule/IfDefine */
    if (after[0] && isalpha((unsigned char)after[0]))
        return 0;
    p = skip_ws(after);

    /* Find closing '>' */
    const char *end = strrchr(p, '>');
    if (!end || end <= p)
        return 0;

    /* Extract expression (strip outer quotes if present) */
    size_t len = (size_t)(end - p);
    while (len > 0 && isspace((unsigned char)p[len - 1]))
        len--;
    if (len >= 2 && p[0] == '"' && p[len - 1] == '"') {
        p++;
        len -= 2;
    }
    if (out_expr)
        *out_expr = strndup(p, len);
    return 1;
}

static int is_elseif_open(const char *line, char **out_expr)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    const char *after = match_kw(p, "ElseIf");
    if (!after)
        return 0;
    p = skip_ws(after);
    const char *end = strrchr(p, '>');
    if (!end || end <= p)
        return 0;
    size_t len = (size_t)(end - p);
    while (len > 0 && isspace((unsigned char)p[len - 1]))
        len--;
    if (len >= 2 && p[0] == '"' && p[len - 1] == '"') {
        p++;
        len -= 2;
    }
    if (out_expr)
        *out_expr = strndup(p, len);
    return 1;
}

static int is_else_open(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    /* Case-insensitive match of "Else" */
    if (strncasecmp(p, "Else", 4) != 0)
        return 0;
    p += 4;
    /* Must NOT be ElseIf */
    if (p[0] && isalpha((unsigned char)p[0]))
        return 0;
    p = skip_ws(p);
    return (*p == '>');
}

static int is_if_close(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<' || p[1] != '/')
        return 0;
    p += 2;
    size_t kw_len = 2;
    if (strncasecmp(p, "If", kw_len) != 0)
        return 0;
    p += kw_len;
    p = skip_ws(p);
    return (*p == '>');
}

static int is_elseif_close(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<' || p[1] != '/')
        return 0;
    p += 2;
    if (strncasecmp(p, "ElseIf", 6) != 0)
        return 0;
    p += 6;
    p = skip_ws(p);
    return (*p == '>');
}

static int is_else_close(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<' || p[1] != '/')
        return 0;
    p += 2;
    if (strncasecmp(p, "Else", 4) != 0)
        return 0;
    p += 4;
    /* Must NOT be ElseIf */
    if (p[0] && isalpha((unsigned char)p[0]))
        return 0;
    p = skip_ws(p);
    return (*p == '>');
}

/* ------------------------------------------------------------------ */
/*  Files block detection helpers                                      */
/* ------------------------------------------------------------------ */

/**
 * Check if a line is a <Files ~ "regex"> opening tag (Apache alias for FilesMatch).
 */
static int is_files_tilde_open(const char *line, char **out_pattern)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    const char *after = match_kw(p, "Files");
    if (!after)
        return 0;
    if (strncasecmp(p, "FilesMatch", 10) == 0)
        return 0;
    p = skip_ws(after);
    if (*p != '~')
        return 0;
    p = skip_ws(p + 1);
    if (!*p || *p == '>')
        return 0;

    if (*p == '"' || *p == '\'') {
        char q = *p++;
        const char *end = strchr(p, q);
        if (!end)
            return 0;
        *out_pattern = strndup(p, (size_t)(end - p));
        p = skip_ws(end + 1);
        if (*p != '>') {
            free(*out_pattern);
            *out_pattern = NULL;
            return 0;
        }
        return 1;
    }

    const char *start = p;
    while (*p && *p != '>' && !isspace((unsigned char)*p))
        p++;
    if (p == start)
        return 0;
    *out_pattern = strndup(start, (size_t)(p - start));
    p = skip_ws(p);
    if (*p != '>') {
        free(*out_pattern);
        *out_pattern = NULL;
        return 0;
    }
    return 1;
}

/**
 * Check if a line is a <Files filename> opening tag.
 * If so, extracts the filename into *out_filename (caller must free).
 * Returns 1 if matched, 0 otherwise.
 */
static int is_files_open(const char *line, char **out_filename)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    const char *after = match_kw(p, "Files");
    if (!after)
        return 0;

    /* Ensure we don't match "FilesMatch" or "<Files ~ regex>" */
    if (strncasecmp(p, "FilesMatch", 10) == 0)
        return 0;

    p = skip_ws(after);
    if (*p == '~')
        return 0;

    /* Extract filename (may be double- or single-quoted) */
    if (*p == '"' || *p == '\'') {
        char q = *p++;
        const char *end = strchr(p, q);
        if (!end)
            return 0;
        *out_filename = strndup(p, (size_t)(end - p));
        /* Verify closing '>' follows */
        p = skip_ws(end + 1);
        if (*p != '>') {
            free(*out_filename);
            *out_filename = NULL;
            return 0;
        }
        return 1;
    }

    /* Unquoted filename */
    const char *start = p;
    while (*p && *p != '>' && !isspace((unsigned char)*p))
        p++;
    if (p == start)
        return 0;
    *out_filename = strndup(start, (size_t)(p - start));
    p = skip_ws(p);
    if (*p != '>') {
        free(*out_filename);
        *out_filename = NULL;
        return 0;
    }
    return 1;
}

/**
 * Check if a line is a </Files> closing tag.
 * Accepts both </Files> and </Files > (with optional space).
 * Does NOT match </FilesMatch>.
 */
static int is_files_close(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    if (*p != '/')
        return 0;
    p++;

    size_t kw_len = strlen("Files");
    if (strncasecmp(p, "Files", kw_len) != 0)
        return 0;
    p += kw_len;

    /* Make sure we don't match </FilesMatch> */
    if (*p && *p != '>' && !isspace((unsigned char)*p))
        return 0;

    p = skip_ws(p);
    return (*p == '>');
}

/* ------------------------------------------------------------------ */
/*  RequireAny / RequireAll block detection helpers                     */
/* ------------------------------------------------------------------ */

static int is_require_any_open(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p = skip_ws(p + 1);
    if (strncasecmp(p, "RequireAny", 10) != 0)
        return 0;
    p += 10;
    p = skip_ws(p);
    return (*p == '>');
}

static int is_require_any_close(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    if (*p != '/')
        return 0;
    p++;
    if (strncasecmp(p, "RequireAny", 10) != 0)
        return 0;
    p += 10;
    p = skip_ws(p);
    return (*p == '>');
}

static int is_require_all_open(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p = skip_ws(p + 1);
    if (strncasecmp(p, "RequireAll", 10) != 0)
        return 0;
    p += 10;
    p = skip_ws(p);
    return (*p == '>');
}

static int is_require_all_close(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    if (*p != '/')
        return 0;
    p++;
    if (strncasecmp(p, "RequireAll", 10) != 0)
        return 0;
    p += 10;
    p = skip_ws(p);
    return (*p == '>');
}

static int is_require_none_open(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p = skip_ws(p + 1);
    if (strncasecmp(p, "RequireNone", 11) != 0)
        return 0;
    p += 11;
    p = skip_ws(p);
    return (*p == '>');
}

static int is_require_none_close(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    if (*p != '/')
        return 0;
    p++;
    if (strncasecmp(p, "RequireNone", 11) != 0)
        return 0;
    p += 11;
    p = skip_ws(p);
    return (*p == '>');
}

/* ------------------------------------------------------------------ */
/*  Limit / LimitExcept block detection helpers                        */
/* ------------------------------------------------------------------ */

static int is_limit_open(const char *line, char **out_methods)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p = skip_ws(p + 1);
    /* Must match "Limit" but NOT "LimitExcept" */
    if (strncasecmp(p, "LimitExcept", 11) == 0)
        return 0;
    if (strncasecmp(p, "Limit", 5) != 0)
        return 0;
    p += 5;
    if (!isspace((unsigned char)*p))
        return 0;
    p = skip_ws(p);
    /* Extract methods up to '>' */
    const char *start = p;
    while (*p && *p != '>')
        p++;
    if (*p != '>')
        return 0;
    /* Trim trailing whitespace from methods */
    const char *end = p;
    while (end > start && isspace((unsigned char)*(end - 1)))
        end--;
    if (end <= start)
        return 0;
    *out_methods = strndup(start, (size_t)(end - start));
    return 1;
}

static int is_limit_close(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    if (*p != '/')
        return 0;
    p++;
    /* Must match "Limit" but NOT "LimitExcept" */
    if (strncasecmp(p, "LimitExcept", 11) == 0)
        return 0;
    if (strncasecmp(p, "Limit", 5) != 0)
        return 0;
    p += 5;
    p = skip_ws(p);
    return (*p == '>');
}

static int is_limit_except_open(const char *line, char **out_methods)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p = skip_ws(p + 1);
    if (strncasecmp(p, "LimitExcept", 11) != 0)
        return 0;
    p += 11;
    if (!isspace((unsigned char)*p))
        return 0;
    p = skip_ws(p);
    const char *start = p;
    while (*p && *p != '>')
        p++;
    if (*p != '>')
        return 0;
    const char *end = p;
    while (end > start && isspace((unsigned char)*(end - 1)))
        end--;
    if (end <= start)
        return 0;
    *out_methods = strndup(start, (size_t)(end - start));
    return 1;
}

static int is_limit_except_close(const char *line)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    if (*p != '/')
        return 0;
    p++;
    if (strncasecmp(p, "LimitExcept", 11) != 0)
        return 0;
    p += 11;
    p = skip_ws(p);
    return (*p == '>');
}

/* ------------------------------------------------------------------ */
/*  Generic XML-style container tag parser & explicit container stack  */
/* ------------------------------------------------------------------ */

#define MAX_CONTAINER_DEPTH 32

typedef enum {
    CONT_IFMODULE,
    CONT_IFVERSION,
    CONT_LITESPEED,
    CONT_FILES_MATCH,
    CONT_FILES_TILDE, /* <Files ~ "regex"> closed by </Files>, emits DIR_FILES_MATCH */
    CONT_FILES,
    CONT_REQUIRE_ANY,
    CONT_REQUIRE_ALL,
    CONT_REQUIRE_NONE,
    CONT_LIMIT,
    CONT_LIMIT_EXCEPT,
    CONT_IF,
    CONT_ELSEIF,
    CONT_ELSE,
} container_kind_t;

typedef struct {
    container_kind_t kind;
    int start_line;
    char *arg;    /* mod_name / pattern / filename / methods / expr_text */
    int negated;  /* IfModule !mod */
    int inactive; /* IfVersion evaluated false */
    htaccess_directive_t *children_head;
    htaccess_directive_t *children_tail;
    htaccess_directive_t *pending_conds;
    htaccess_directive_t *pending_conds_tail;
    int pending_cond_failed;
} container_frame_t;

static const char *container_log_name(container_kind_t kind)
{
    switch (kind) {
    case CONT_IFMODULE:
        return "IfModule";
    case CONT_IFVERSION:
        return "IfVersion";
    case CONT_LITESPEED:
        return "LiteSpeed";
    case CONT_FILES_MATCH:
        return "FilesMatch";
    case CONT_FILES_TILDE:
        return "Files";
    case CONT_FILES:
        return "Files";
    case CONT_REQUIRE_ANY:
        return "RequireAny";
    case CONT_REQUIRE_ALL:
        return "RequireAll";
    case CONT_REQUIRE_NONE:
        return "RequireNone";
    case CONT_LIMIT:
        return "Limit";
    case CONT_LIMIT_EXCEPT:
        return "LimitExcept";
    case CONT_IF:
        return "If";
    case CONT_ELSEIF:
        return "If";
    case CONT_ELSE:
        return "If";
    }
    return "Unknown";
}

static int is_if_family_kind(container_kind_t kind)
{
    return kind == CONT_IF || kind == CONT_ELSEIF || kind == CONT_ELSE;
}

static int is_require_container_child(directive_type_t type)
{
    return type == DIR_REQUIRE_ALL_GRANTED || type == DIR_REQUIRE_ALL_DENIED ||
           type == DIR_REQUIRE_IP || type == DIR_REQUIRE_NOT_IP || type == DIR_REQUIRE_ENV ||
           type == DIR_REQUIRE_VALID_USER || type == DIR_REQUIRE_USER ||
           type == DIR_REQUIRE_GROUP || type == DIR_REQUIRE_EXPR || type == DIR_REQUIRE_INVALID ||
           type == DIR_REQUIRE_ANY_OPEN || type == DIR_REQUIRE_ALL_OPEN ||
           type == DIR_REQUIRE_NONE_OPEN || type == DIR_IFMODULE;
}

/**
 * Parse a generic Apache container open/close tag: <TagName ...> or </TagName>.
 * Returns 1 if matched, 0 otherwise.
 */
static int parse_xml_tag(const char *line, int *is_close, char *tag_buf, size_t tag_cap)
{
    const char *p = skip_ws(line);
    if (*p != '<')
        return 0;
    p++;
    int closing = 0;
    if (*p == '/') {
        closing = 1;
        p++;
    }
    p = skip_ws(p);
    if (!isalpha((unsigned char)*p))
        return 0;
    const char *start = p;
    while (*p && (isalnum((unsigned char)*p) || *p == '_' || *p == '-'))
        p++;
    size_t tlen = (size_t)(p - start);
    if (tlen == 0 || tlen >= tag_cap)
        return 0;
    if (*p != '>' && !isspace((unsigned char)*p))
        return 0;
    const char *gt = strrchr(p, '>');
    if (!gt)
        return 0;
    if (!closing && gt > p && gt[-1] == '/')
        return 0;
    memcpy(tag_buf, start, tlen);
    tag_buf[tlen] = '\0';
    if (is_close)
        *is_close = closing;
    return 1;
}

static void free_container_frame(container_frame_t *f)
{
    free(f->arg);
    htaccess_directives_free(f->children_head);
    htaccess_directives_free(f->pending_conds);
    memset(f, 0, sizeof(*f));
}

static int is_known_directive_kw(const char *p)
{
    static const char *const kws[] = {
        "Header",
        "RequestHeader",
        "php_value",
        "php_flag",
        "php_admin_value",
        "php_admin_flag",
        "Order",
        "Allow",
        "Deny",
        "RedirectMatch",
        "RedirectPermanent",
        "RedirectTemp",
        "Redirect",
        "ErrorDocument",
        "FallbackResource",
        "CacheEnable",
        "CacheDisable",
        "CacheMaxExpire",
        "CacheDefaultExpire",
        "CacheLookup",
        "CacheEngine",
        "LiteMage",
        "RateLimit",
        "SecRuleEngine",
        "EsiEnable",
        "EsiRequireResponseHeader",
        "EsiIncludeAllowPrefix",
        "BotChallenge",
        "BotChallengeTTL",
        "BotChallengeDifficulty",
        "BotChallengeExempt",
        "BotChallengeTrustedProxy",
        "BotChallengePage",
        "BotChallengeIf",
        "BotChallengeMode",
        "BotChallengeConnLimit",
        "BotChallengeMaxTries",
        "BotChallengeBlockTTL",
        "BotChallengeFailLimit",
        "BotChallengeFailWindow",
        "BotChallengeRobotList",
        "BotChallengeRobotHits",
        "BotChallengeVerifyCaptcha",
        "BotChallengeAction",
        "BotChallengeEscalate",
        "BotChallengePreset",
        "BotChallengeDebugHeader",
        "BotChallengeProvider",
        "AltchaMaxNumber",
        "AltchaTTL",
        "AltchaInvisible",
        "AltchaIf",
        "VerifiedBotNonceReplay",
        "VerifiedBotMaxWindow",
        "VerifiedBotSigPolicy",
        "VerifiedBot",
        "AIPolicyVerify",
        "AIPolicy",
        "AIPolicySignal",
        "AIPolicyLicense",
        "AIPolicyExempt",
        "AIPolicyBot",
        "EdgeApiKeyHeader",
        "EdgeApiKey",
        "EdgeJwtVerify",
        "ExpiresActive",
        "ExpiresByType",
        "ExpiresDefault",
        "SetEnvIfNoCase",
        "SetEnvIf",
        "SetEnv",
        "BrowserMatch",
        "BruteForceProtection",
        "BruteForceAllowedAttempts",
        "BruteForceWindow",
        "BruteForceAction",
        "BruteForceThrottleDuration",
        "BruteForceXForwardedFor",
        "BruteForceWhitelist",
        "BruteForceTrustedProxy",
        "BruteForceProtectPath",
        "Options",
        "Require",
        "AuthType",
        "AuthName",
        "AuthUserFile",
        "AuthGroupFile",
        "AddHandler",
        "SetHandler",
        "AddType",
        "DirectoryIndex",
        "ForceType",
        "AddEncoding",
        "AddCharset",
        "AddDefaultCharset",
        "DefaultType",
        "RemoveType",
        "RemoveHandler",
        "Action",
        "Satisfy",
        "RewriteEngine",
        "RewriteBase",
        "RewriteCond",
        "RewriteRule",
        "RewriteOptions",
        "RewriteMap",
        NULL,
    };
    for (int i = 0; kws[i] != NULL; i++) {
        if (match_kw(p, kws[i]) != NULL)
            return 1;
    }
    return 0;
}

static void record_parse_hard_err(htaccess_parse_diag_t *diag, int line_num, const char *msg)
{
    if (!diag)
        return;
    if (diag->hard_errors == 0) {
        diag->first_error_line = line_num;
        snprintf(diag->first_error_msg, sizeof(diag->first_error_msg), "%s", msg ? msg : "error");
    }
    diag->hard_errors++;
}

static htaccess_directive_t *finalize_container_frame(container_frame_t *f, const char *fp,
                                                      int close_line, htaccess_parse_diag_t *diag,
                                                      int *oom_out)
{
    if (f->pending_conds) {
        lsi_log(NULL, LSI_LOG_WARN,
                "[htaccess] %s:%d: orphaned RewriteCond inside <%s>, discarding", fp, close_line,
                container_log_name(f->kind));
        htaccess_directives_free(f->pending_conds);
        f->pending_conds = NULL;
        f->pending_conds_tail = NULL;
    }

    htaccess_directive_t *node = NULL;
    switch (f->kind) {
    case CONT_IFMODULE:
        node = alloc_directive(DIR_IFMODULE, f->start_line);
        if (node) {
            node->name = f->arg;
            node->data.ifmodule.negated = f->negated;
            node->data.ifmodule.children = f->children_head;
            f->arg = NULL;
            f->children_head = NULL;
        }
        break;
    case CONT_FILES_MATCH:
    case CONT_FILES_TILDE:
        node = alloc_directive(DIR_FILES_MATCH, f->start_line);
        if (node) {
            node->data.files_match.pattern = f->arg;
            node->data.files_match.children = f->children_head;
            f->arg = NULL;
            f->children_head = NULL;
        }
        break;
    case CONT_FILES:
        node = alloc_directive(DIR_FILES, f->start_line);
        if (node) {
            node->name = f->arg;
            node->data.files.children = f->children_head;
            f->arg = NULL;
            f->children_head = NULL;
        }
        break;
    case CONT_REQUIRE_ANY:
        node = alloc_directive(DIR_REQUIRE_ANY_OPEN, f->start_line);
        if (node) {
            node->data.require_container.children = f->children_head;
            f->children_head = NULL;
        }
        break;
    case CONT_REQUIRE_ALL:
        node = alloc_directive(DIR_REQUIRE_ALL_OPEN, f->start_line);
        if (node) {
            node->data.require_container.children = f->children_head;
            f->children_head = NULL;
        }
        break;
    case CONT_REQUIRE_NONE:
        node = alloc_directive(DIR_REQUIRE_NONE_OPEN, f->start_line);
        if (node) {
            node->data.require_container.children = f->children_head;
            f->children_head = NULL;
        }
        break;
    case CONT_LIMIT:
        node = alloc_directive(DIR_LIMIT, f->start_line);
        if (node) {
            node->data.limit.methods = f->arg;
            node->data.limit.children = f->children_head;
            f->arg = NULL;
            f->children_head = NULL;
        }
        break;
    case CONT_LIMIT_EXCEPT:
        node = alloc_directive(DIR_LIMIT_EXCEPT, f->start_line);
        if (node) {
            node->data.limit.methods = f->arg;
            node->data.limit.children = f->children_head;
            f->arg = NULL;
            f->children_head = NULL;
        }
        break;
    case CONT_IF:
    case CONT_ELSEIF:
    case CONT_ELSE: {
        directive_type_t dtype = (f->kind == CONT_IF)       ? DIR_IF
                                 : (f->kind == CONT_ELSEIF) ? DIR_ELSEIF
                                                            : DIR_ELSE;
        node = alloc_directive(dtype, f->start_line);
        if (node) {
            if (f->arg && dtype != DIR_ELSE) {
                node->data.if_block.condition = parse_expr(f->arg);
                if (!node->data.if_block.condition) {
                    record_parse_hard_err(diag, f->start_line,
                                          "invalid ap_expr condition in <If>/<ElseIf>");
                }
            } else {
                node->data.if_block.condition = NULL;
            }
            node->data.if_block.children = f->children_head;
            f->children_head = NULL;
        }
        break;
    }
    case CONT_IFVERSION:
    case CONT_LITESPEED:
        break;
    }

    if (!node && oom_out)
        *oom_out = 1;
    free_container_frame(f);
    return node;
}

static void append_to_current_scope(container_frame_t *stack, int sp, htaccess_directive_t **head,
                                    htaccess_directive_t **tail, htaccess_directive_t *dir,
                                    const char *fp, int line_num, htaccess_parse_diag_t *diag)
{
    if (!dir)
        return;
    if (sp == 0) {
        append_directive(head, tail, dir);
        return;
    }
    container_frame_t *top = &stack[sp - 1];
    /* AIPolicy* and VerifiedBot* directives are strictly directory top-level
     * (permitted inside compile-time <IfModule> wrappers, rejected inside runtime containers). */
    if (dir->type == DIR_AI_POLICY || dir->type == DIR_AI_POLICY_SIGNAL ||
        dir->type == DIR_AI_POLICY_LICENSE || dir->type == DIR_AI_POLICY_EXEMPT ||
        dir->type == DIR_AI_POLICY_BOT || dir->type == DIR_AI_POLICY_VERIFY ||
        dir->type == DIR_VERIFIED_BOT || dir->type == DIR_VERIFIED_BOT_NONCE_REPLAY ||
        dir->type == DIR_VERIFIED_BOT_MAX_WINDOW || dir->type == DIR_VERIFIED_BOT_SIG_POLICY) {
        int non_ifmodule_parent = 0;
        for (int i = 0; i < sp; i++) {
            if (stack[i].kind != CONT_IFMODULE && stack[i].kind != CONT_IFVERSION &&
                stack[i].kind != CONT_LITESPEED) {
                non_ifmodule_parent = 1;
                break;
            }
        }
        if (non_ifmodule_parent) {
            lsi_log(NULL, LSI_LOG_WARN,
                    "[htaccess] %s:%d: AIPolicy/VerifiedBot directives are not permitted inside "
                    "<%s>, ignoring",
                    fp, line_num, container_log_name(top->kind));
            record_parse_hard_err(
                diag, line_num,
                "AIPolicy/VerifiedBot directive not allowed inside runtime container");
            htaccess_directives_free(dir);
            return;
        }
    }
    if (top->kind == CONT_REQUIRE_ANY || top->kind == CONT_REQUIRE_ALL ||
        top->kind == CONT_REQUIRE_NONE) {
        if (!is_require_container_child(dir->type)) {
            lsi_log(NULL, LSI_LOG_WARN,
                    "[htaccess] %s:%d: non-Require directive inside <%s>, ignoring", fp, line_num,
                    container_log_name(top->kind));
            record_parse_hard_err(diag, line_num, "non-Require directive inside Require container");
            htaccess_directives_free(dir);
            return;
        }
    }
    append_directive(&top->children_head, &top->children_tail, dir);
}

static int detect_close_tag(const char *p, container_kind_t *out_kind)
{
    if (is_ifmodule_close(p)) {
        *out_kind = CONT_IFMODULE;
        return 1;
    }
    if (is_ifversion_close(p)) {
        *out_kind = CONT_IFVERSION;
        return 1;
    }
    if (is_litespeed_close(p)) {
        *out_kind = CONT_LITESPEED;
        return 1;
    }
    if (is_files_match_close(p)) {
        *out_kind = CONT_FILES_MATCH;
        return 1;
    }
    if (is_files_close(p)) {
        *out_kind = CONT_FILES;
        return 1;
    }
    if (is_require_any_close(p)) {
        *out_kind = CONT_REQUIRE_ANY;
        return 1;
    }
    if (is_require_all_close(p)) {
        *out_kind = CONT_REQUIRE_ALL;
        return 1;
    }
    if (is_require_none_close(p)) {
        *out_kind = CONT_REQUIRE_NONE;
        return 1;
    }
    if (is_limit_except_close(p)) {
        *out_kind = CONT_LIMIT_EXCEPT;
        return 1;
    }
    if (is_limit_close(p)) {
        *out_kind = CONT_LIMIT;
        return 1;
    }
    if (is_if_close(p)) {
        *out_kind = CONT_IF;
        return 1;
    }
    if (is_elseif_close(p)) {
        *out_kind = CONT_ELSEIF;
        return 1;
    }
    if (is_else_close(p)) {
        *out_kind = CONT_ELSE;
        return 1;
    }
    return 0;
}

htaccess_parse_status_t htaccess_parse_ex(const char *content, size_t len, const char *filepath,
                                          htaccess_directive_t **out_dirs,
                                          htaccess_parse_diag_t *diag)
{
    if (out_dirs)
        *out_dirs = NULL;
    if (diag)
        memset(diag, 0, sizeof(*diag));

    if (!content || len == 0)
        return HTACCESS_PARSE_OK;

    /* Tolerate a single trailing NUL terminator if caller passed sizeof(literal),
     * while still rejecting any embedded NUL bytes inside lines. */
    if (content[len - 1] == '\0') {
        len--;
        if (len == 0)
            return HTACCESS_PARSE_OK;
    }

    /* Make a NUL-terminated copy for safe string operations */
    char *buf = (char *)malloc(len + 1);
    if (!buf)
        return HTACCESS_PARSE_ERR_OOM;
    memcpy(buf, content, len);
    buf[len] = '\0';

    htaccess_directive_t *head = NULL;
    htaccess_directive_t *tail = NULL;
    int oom_hit = 0;

    const char *fp = filepath ? filepath : "<unknown>";
    int line_num = 0;

    /* Unified explicit container nesting stack */
    container_frame_t stack[MAX_CONTAINER_DEPTH];
    int sp = 0;

    /* Top-level RewriteCond pending chain (per-container chains live in stack[i]) */
    htaccess_directive_t *top_pending_conds = NULL;
    htaccess_directive_t *top_pending_conds_tail = NULL;
    int top_pending_cond_failed = 0;

    /* Generic container skip state: when > 0, discard all lines until matching
     * </skip_tag> decrements skip_depth to 0. Prevents inner directives from
     * unsupported/orphaned/over-deep containers from leaking to outer scope. */
    int skip_depth = 0;
    char skip_tag[64] = {0};

    /* Length-bounded line splitting (immune to embedded NUL truncation) */
    char *cur = buf;
    char *buf_end = buf + len;
    int next_line_num = 1;
    while (cur < buf_end && !oom_hit) {
        line_num = next_line_num;

        /* Fold Apache line continuations: a '\\' immediately before the newline
         * joins the next physical line. Segments are compacted leftwards inside
         * buf, so each byte moves at most once. line_num stays the first
         * physical line of the logical line. */
        char *eol;
        size_t raw_len = 0;
        char *next_cur = cur;
        for (;;) {
            char *seg = next_cur;
            eol = (char *)memchr(seg, '\n', (size_t)(buf_end - seg));
            size_t seg_len = eol ? (size_t)(eol - seg) : (size_t)(buf_end - seg);
            next_cur = eol ? eol + 1 : buf_end;
            next_line_num++;
            if (seg != cur + raw_len)
                memmove(cur + raw_len, seg, seg_len);
            raw_len += seg_len;

            size_t strip = (seg_len > 0 && cur[raw_len - 1] == '\r') ? 1 : 0;
            if (!eol || seg_len <= strip || cur[raw_len - 1 - strip] != '\\')
                break;
            raw_len -= strip + 1;
            if (next_cur >= buf_end)
                break;
        }

        /* Reject any line containing an embedded NUL byte (H8) */
        if (memchr(cur, '\0', raw_len) != NULL) {
            lsi_log(NULL, LSI_LOG_WARN, "[htaccess] %s:%d: embedded NUL byte in line, skipping", fp,
                    line_num);
            record_parse_hard_err(diag, line_num, "embedded NUL byte");
            cur = next_cur;
            continue;
        }

        cur[raw_len] = '\0'; /* newline, NUL terminator, or already-consumed byte */

        /* Trim trailing \r (Windows line endings) and whitespace */
        size_t llen = raw_len;
        while (llen > 0 && (cur[llen - 1] == '\r' || isspace((unsigned char)cur[llen - 1])))
            cur[--llen] = '\0';

        const char *p = skip_ws(cur);
        cur = next_cur;

        /* Skip empty lines and comments */
        if (*p == '\0' || *p == '#')
            continue;

        /* --- Skipping an unsupported / orphaned / over-deep container --- */
        if (skip_depth > 0) {
            int is_close = 0;
            char tag[64];
            if (parse_xml_tag(p, &is_close, tag, sizeof(tag)) && strcasecmp(tag, skip_tag) == 0) {
                if (is_close)
                    skip_depth--;
                else
                    skip_depth++;
            }
            continue;
        }

        /* --- Skipping lines inside an inactive <IfVersion> branch --- */
        {
            int in_inactive_ifver = 0;
            for (int i = 0; i < sp; i++) {
                if (stack[i].inactive) {
                    in_inactive_ifver = 1;
                    break;
                }
            }
            if (in_inactive_ifver) {
                if (is_ifversion_close(p)) {
                    sp--;
                    free_container_frame(&stack[sp]);
                } else if (is_ifversion_open(p, NULL, NULL)) {
                    if (sp >= MAX_CONTAINER_DEPTH) {
                        record_parse_hard_err(diag, line_num, "container nesting too deep");
                        snprintf(skip_tag, sizeof(skip_tag), "IfVersion");
                        skip_depth = 1;
                    } else {
                        container_frame_t *f = &stack[sp++];
                        memset(f, 0, sizeof(*f));
                        f->kind = CONT_IFVERSION;
                        f->start_line = line_num;
                        f->inactive = 1;
                    }
                }
                continue;
            }
        }

        /* --- Recognized container close tags --- */
        {
            container_kind_t close_kind;
            if (detect_close_tag(p, &close_kind)) {
                /* Find nearest matching open frame on stack */
                int match_idx = -1;
                for (int i = sp - 1; i >= 0; i--) {
                    if (stack[i].kind == close_kind ||
                        (close_kind == CONT_FILES && stack[i].kind == CONT_FILES_TILDE)) {
                        match_idx = i;
                        break;
                    }
                }

                if (match_idx < 0) {
                    /* Special-case mismatched If/ElseIf/Else close tag on top */
                    if (sp > 0 && is_if_family_kind(stack[sp - 1].kind) &&
                        is_if_family_kind(close_kind)) {
                        lsi_log(
                            NULL, LSI_LOG_WARN,
                            "[htaccess] %s:%d: close tag does not match open tag, discarding block",
                            fp, line_num);
                        record_parse_hard_err(diag, line_num, "mismatched container closing tag");
                        sp--;
                        free_container_frame(&stack[sp]);
                    } else {
                        lsi_log(NULL, LSI_LOG_WARN,
                                "[htaccess] %s:%d: unexpected closing tag, ignoring: %s", fp,
                                line_num, p);
                        record_parse_hard_err(diag, line_num, "unexpected closing tag");
                    }
                    continue;
                }

                /* Unwind and discard any unclosed inner containers */
                while (sp - 1 > match_idx) {
                    sp--;
                    lsi_log(NULL, LSI_LOG_WARN,
                            "[htaccess] %s:%d: unclosed <%s> block inside <%s>, discarding", fp,
                            stack[sp].start_line, container_log_name(stack[sp].kind),
                            container_log_name(close_kind));
                    record_parse_hard_err(diag, stack[sp].start_line,
                                          "unclosed inner container block");
                    free_container_frame(&stack[sp]);
                }

                /* Pop and finalize matching container */
                sp--;
                if (stack[sp].kind == CONT_IFVERSION || stack[sp].kind == CONT_LITESPEED) {
                    if (stack[sp].pending_conds) {
                        lsi_log(NULL, LSI_LOG_WARN,
                                "[htaccess] %s:%d: orphaned RewriteCond inside <%s>, "
                                "discarding",
                                fp, line_num, container_log_name(stack[sp].kind));
                        htaccess_directives_free(stack[sp].pending_conds);
                        stack[sp].pending_conds = NULL;
                        stack[sp].pending_conds_tail = NULL;
                    }
                    if (!stack[sp].inactive && stack[sp].children_head) {
                        htaccess_directive_t *cur_child = stack[sp].children_head;
                        stack[sp].children_head = NULL;
                        stack[sp].children_tail = NULL;
                        while (cur_child) {
                            htaccess_directive_t *nxt = cur_child->next;
                            cur_child->next = NULL;
                            append_to_current_scope(stack, sp, &head, &tail, cur_child, fp,
                                                    cur_child->line_number, diag);
                            cur_child = nxt;
                        }
                    }
                    free_container_frame(&stack[sp]);
                    continue;
                }

                htaccess_directive_t *node =
                    finalize_container_frame(&stack[sp], fp, line_num, diag, &oom_hit);
                if (node) {
                    append_to_current_scope(stack, sp, &head, &tail, node, fp, line_num, diag);
                }
                continue;
            }
        }

        /* --- Recognized container open tags --- */
        {
            int matched_open = 0;
            container_kind_t open_kind = CONT_IFMODULE;
            char *open_arg = NULL;
            int open_neg = 0;
            int open_inactive = 0;
            int ifver_active = 0;
            int ifver_err = 0;
            const char *open_tag_name = NULL;

            if (is_ifmodule_open(p, &open_arg, &open_neg)) {
                matched_open = 1;
                open_kind = CONT_IFMODULE;
                open_tag_name = "IfModule";
            } else if (is_ifversion_open(p, &ifver_active, &ifver_err)) {
                if (ifver_err) {
                    lsi_log(NULL, LSI_LOG_WARN,
                            "[htaccess] %s:%d: invalid <IfVersion> syntax, skipping block", fp,
                            line_num);
                    record_parse_hard_err(diag, line_num, "invalid <IfVersion> syntax");
                    snprintf(skip_tag, sizeof(skip_tag), "IfVersion");
                    skip_depth = 1;
                    continue;
                }
                matched_open = 1;
                open_kind = CONT_IFVERSION;
                open_inactive = !ifver_active;
                open_tag_name = "IfVersion";
            } else if (is_litespeed_open(p)) {
                matched_open = 1;
                open_kind = CONT_LITESPEED;
                open_tag_name = "LiteSpeed";
            } else if (is_if_open(p, &open_arg)) {
                matched_open = 1;
                open_kind = CONT_IF;
                open_tag_name = "If";
            } else if (is_elseif_open(p, &open_arg)) {
                htaccess_directive_t *prev_sib = (sp > 0) ? stack[sp - 1].children_tail : tail;
                if (!prev_sib || (prev_sib->type != DIR_IF && prev_sib->type != DIR_ELSEIF)) {
                    lsi_log(NULL, LSI_LOG_WARN,
                            "[htaccess] %s:%d: <ElseIf> without preceding <If>, skipping", fp,
                            line_num);
                    record_parse_hard_err(diag, line_num, "<ElseIf> without preceding <If>");
                    free(open_arg);
                    snprintf(skip_tag, sizeof(skip_tag), "ElseIf");
                    skip_depth = 1;
                    continue;
                }
                matched_open = 1;
                open_kind = CONT_ELSEIF;
                open_tag_name = "ElseIf";
            } else if (is_else_open(p)) {
                htaccess_directive_t *prev_sib = (sp > 0) ? stack[sp - 1].children_tail : tail;
                if (!prev_sib || (prev_sib->type != DIR_IF && prev_sib->type != DIR_ELSEIF)) {
                    lsi_log(NULL, LSI_LOG_WARN,
                            "[htaccess] %s:%d: <Else> without preceding <If>, skipping", fp,
                            line_num);
                    record_parse_hard_err(diag, line_num, "<Else> without preceding <If>");
                    snprintf(skip_tag, sizeof(skip_tag), "Else");
                    skip_depth = 1;
                    continue;
                }
                matched_open = 1;
                open_kind = CONT_ELSE;
                open_tag_name = "Else";
            } else if (is_files_match_open(p, &open_arg)) {
                matched_open = 1;
                open_kind = CONT_FILES_MATCH;
                open_tag_name = "FilesMatch";
            } else if (is_files_tilde_open(p, &open_arg)) {
                matched_open = 1;
                open_kind = CONT_FILES_TILDE;
                open_tag_name = "Files";
            } else if (is_files_open(p, &open_arg)) {
                matched_open = 1;
                open_kind = CONT_FILES;
                open_tag_name = "Files";
            } else if (is_require_any_open(p)) {
                matched_open = 1;
                open_kind = CONT_REQUIRE_ANY;
                open_tag_name = "RequireAny";
            } else if (is_require_all_open(p)) {
                matched_open = 1;
                open_kind = CONT_REQUIRE_ALL;
                open_tag_name = "RequireAll";
            } else if (is_require_none_open(p)) {
                matched_open = 1;
                open_kind = CONT_REQUIRE_NONE;
                open_tag_name = "RequireNone";
            } else if (is_limit_except_open(p, &open_arg)) {
                matched_open = 1;
                open_kind = CONT_LIMIT_EXCEPT;
                open_tag_name = "LimitExcept";
            } else if (is_limit_open(p, &open_arg)) {
                matched_open = 1;
                open_kind = CONT_LIMIT;
                open_tag_name = "Limit";
            }

            if (matched_open) {
                if (sp >= MAX_CONTAINER_DEPTH) {
                    lsi_log(NULL, LSI_LOG_WARN,
                            "[htaccess] %s:%d: <%s> nesting too deep, skipping block", fp, line_num,
                            open_tag_name);
                    record_parse_hard_err(diag, line_num, "container nesting too deep");
                    free(open_arg);
                    snprintf(skip_tag, sizeof(skip_tag), "%s", open_tag_name);
                    skip_depth = 1;
                    continue;
                }
                container_frame_t *f = &stack[sp++];
                memset(f, 0, sizeof(*f));
                f->kind = open_kind;
                f->start_line = line_num;
                f->arg = open_arg;
                f->negated = open_neg;
                f->inactive = open_inactive;
                continue;
            }
        }

        /* --- Unrecognized / unsupported XML-style container tags --- */
        if (*p == '<') {
            int is_close = 0;
            char tag[64];
            if (parse_xml_tag(p, &is_close, tag, sizeof(tag))) {
                if (!is_close) {
                    lsi_log(NULL, LSI_LOG_WARN,
                            "[htaccess] %s:%d: unsupported <%s> block, skipping", fp, line_num,
                            tag);
                    if (diag)
                        diag->unknown_directives++;
                    snprintf(skip_tag, sizeof(skip_tag), "%s", tag);
                    skip_depth = 1;
                } else {
                    lsi_log(NULL, LSI_LOG_WARN,
                            "[htaccess] %s:%d: unmatched closing tag </%s>, ignoring", fp, line_num,
                            tag);
                    record_parse_hard_err(diag, line_num, "unmatched closing tag");
                }
                continue;
            }
        }

        /* Parse the directive line */
        htaccess_directive_t *dir = parse_line(p, line_num);
        if (dir) {
            if (dir->type == DIR_REQUIRE_INVALID)
                record_parse_hard_err(diag, line_num, "invalid or unsupported Require syntax");

            htaccess_directive_t **pcond_head =
                (sp > 0) ? &stack[sp - 1].pending_conds : &top_pending_conds;
            htaccess_directive_t **pcond_tail =
                (sp > 0) ? &stack[sp - 1].pending_conds_tail : &top_pending_conds_tail;
            int *pcond_failed =
                (sp > 0) ? &stack[sp - 1].pending_cond_failed : &top_pending_cond_failed;

            /* RewriteCond → RewriteRule linking within the current container scope */
            if (dir->type == DIR_REWRITE_COND) {
                dir->next = NULL;
                if (!*pcond_head)
                    *pcond_head = dir;
                else
                    (*pcond_tail)->next = dir;
                *pcond_tail = dir;
                continue;
            }
            if (dir->type == DIR_REWRITE_RULE) {
                if (*pcond_failed) {
                    if (*pcond_head) {
                        htaccess_directives_free(*pcond_head);
                        *pcond_head = NULL;
                        *pcond_tail = NULL;
                    }
                    *pcond_failed = 0;
                    lsi_log(NULL, LSI_LOG_WARN,
                            "[htaccess] %s:%d: RewriteRule discarded because attached RewriteCond "
                            "had syntax error",
                            fp, line_num);
                    htaccess_directives_free(dir);
                    continue;
                }
                if (*pcond_head) {
                    dir->data.rewrite_rule.conditions = *pcond_head;
                    *pcond_head = NULL;
                    *pcond_tail = NULL;
                }
            }

            if ((dir->type == DIR_EDGE_API_KEY || dir->type == DIR_EDGE_API_KEY_HEADER ||
                 dir->type == DIR_EDGE_JWT_VERIFY) &&
                (!dir->value || strcmp(dir->value, "__invalid__") == 0)) {
                record_parse_hard_err(
                    diag, line_num,
                    "invalid EdgeAuth directive syntax or forbidden plaintext/inline secret");
            }
            append_to_current_scope(stack, sp, &head, &tail, dir, fp, line_num, diag);
        } else {
            const char *ckm_after = match_kw(p, "CacheKeyModify");
            if (ckm_after) {
                /* OLS native rewrite/cache engine handles CacheKeyModify directly
                 * (e.g. LiteSpeed Cache WP plugin's `CacheKeyModify -qs:fbclid`).
                 * Validate modifier syntax strictly so malformed lines and trailing
                 * inline '#' comments still fail consistently with litehttpd-audit. */
                const char *cp = skip_ws(ckm_after);
                int valid_ckm = 0;
                int ckm_tokens = 0;
                while (*cp) {
                    if (*cp == '#') {
                        valid_ckm = 0;
                        break;
                    }
                    const char *ts = cp;
                    if (*cp == '"') {
                        ts = ++cp;
                        while (*cp && *cp != '"')
                            cp++;
                        if (*cp != '"') {
                            valid_ckm = 0;
                            break;
                        }
                        size_t tlen = (size_t)(cp - ts);
                        cp++;
                        if (*cp && *cp != ' ' && *cp != '\t') {
                            valid_ckm = 0;
                            break;
                        }
                        if (tlen < 5 || (ts[0] != '-' && ts[0] != '+') ||
                            strncasecmp(ts + 1, "qs:", 3) != 0) {
                            valid_ckm = 0;
                            break;
                        }
                        ckm_tokens++;
                        valid_ckm = 1;
                    } else {
                        while (*cp && *cp != ' ' && *cp != '\t')
                            cp++;
                        size_t tlen = (size_t)(cp - ts);
                        if (tlen < 5 || (ts[0] != '-' && ts[0] != '+') ||
                            strncasecmp(ts + 1, "qs:", 3) != 0) {
                            valid_ckm = 0;
                            break;
                        }
                        ckm_tokens++;
                        valid_ckm = 1;
                    }
                    cp = skip_ws(cp);
                }
                if (valid_ckm && ckm_tokens > 0) {
                    lsi_log(NULL, LSI_LOG_DEBUG,
                            "[htaccess] %s:%d: OLS-native CacheKeyModify delegated to core: %s", fp,
                            line_num, p);
                    continue;
                }
                record_parse_hard_err(diag, line_num, "syntax error in recognized directive");
                lsi_log(NULL, LSI_LOG_WARN, "[htaccess] %s:%d: syntax error, skipping line: %s", fp,
                        line_num, p);
                continue;
            }
            htaccess_directive_t **pcond_head =
                (sp > 0) ? &stack[sp - 1].pending_conds : &top_pending_conds;
            htaccess_directive_t **pcond_tail =
                (sp > 0) ? &stack[sp - 1].pending_conds_tail : &top_pending_conds_tail;
            int *pcond_failed =
                (sp > 0) ? &stack[sp - 1].pending_cond_failed : &top_pending_cond_failed;
            if (match_kw(p, "RewriteCond")) {
                *pcond_failed = 1;
            } else if (match_kw(p, "RewriteRule")) {
                if (*pcond_head) {
                    htaccess_directives_free(*pcond_head);
                    *pcond_head = NULL;
                    *pcond_tail = NULL;
                }
                *pcond_failed = 0;
            }
            if (is_known_directive_kw(p)) {
                record_parse_hard_err(diag, line_num, "syntax error in recognized directive");
            } else if (diag) {
                diag->unknown_directives++;
            }
            lsi_log(NULL, LSI_LOG_WARN, "[htaccess] %s:%d: syntax error, skipping line: %s", fp,
                    line_num, p);
        }
    }

    /* Discard any unclosed containers remaining on stack */
    while (sp > 0) {
        sp--;
        lsi_log(NULL, LSI_LOG_WARN, "[htaccess] %s:%d: unclosed <%s> block, discarding", fp,
                stack[sp].start_line, container_log_name(stack[sp].kind));
        record_parse_hard_err(diag, stack[sp].start_line, "unclosed container block");
        free_container_frame(&stack[sp]);
    }

    /* Handle orphaned top-level RewriteCond (no following RewriteRule) */
    if (top_pending_conds) {
        lsi_log(NULL, LSI_LOG_WARN,
                "[htaccess] %s: orphaned RewriteCond without RewriteRule, discarding", fp);
        htaccess_directives_free(top_pending_conds);
    }

    free(buf);

    if (oom_hit) {
        htaccess_directives_free(head);
        return HTACCESS_PARSE_ERR_OOM;
    }

    if (out_dirs)
        *out_dirs = head;
    else
        htaccess_directives_free(head);

    if (diag && diag->hard_errors > 0)
        return HTACCESS_PARSE_ERR_SYNTAX;
    return HTACCESS_PARSE_OK;
}

htaccess_directive_t *htaccess_parse(const char *content, size_t len, const char *filepath)
{
    htaccess_directive_t *dirs = NULL;
    if (htaccess_parse_ex(content, len, filepath, &dirs, NULL) == HTACCESS_PARSE_ERR_OOM)
        return NULL;
    return dirs;
}
