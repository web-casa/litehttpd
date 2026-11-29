/**
 * htaccess_exec_require.c - Apache 2.4 Require access control executor
 *
 * Evaluates Require directives: all granted/denied, ip, not ip, env.
 * Supports RequireAny (OR) and RequireAll (AND) container blocks.
 * When Require coexists with Order/Allow/Deny, Require takes precedence.
 * Supports both IPv4 and IPv6 addresses, and Apache-style prefix matching
 * (e.g. "Require ip 10" matches 10.0.0.0/8).
 *
 * Validates: Requirements 8.1-8.8
 */
#include "htaccess_exec_require.h"
#include "htaccess_cidr.h"

#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <stdio.h>

/**
 * Count dots in a string (for Apache-style prefix length derivation).
 */
static int count_dots(const char *s)
{
    int n = 0;
    for (; *s; s++)
        if (*s == '.')
            n++;
    return n;
}

/**
 * Check if client IP (v4) matches a space-separated list of CIDR ranges.
 * Supports Apache-style prefix matching: if a token has no '/', auto-derive
 * the prefix length from the number of dots:
 *   0 dots → /8, 1 dot → /16, 2 dots → /24, 3 dots → /32
 * Returns 1 if any CIDR matches, 0 otherwise.
 */
static int ip_in_cidr_list_v4(uint32_t client_ip, const char *cidr_list)
{
    if (!cidr_list)
        return 0;

    /* Work on a copy since we tokenize */
    char *buf = strdup(cidr_list);
    if (!buf)
        return 0;

    int matched = 0;
    char *saveptr = NULL;
    char *tok = strtok_r(buf, " \t", &saveptr);
    while (tok) {
        /* If no slash, try Apache-style prefix derivation for IPv4 */
        if (!strchr(tok, '/') && !strchr(tok, ':') && strcasecmp(tok, "all") != 0) {
            int dots = count_dots(tok);
            int prefix;
            switch (dots) {
            case 0:
                prefix = 8;
                break;
            case 1:
                prefix = 16;
                break;
            case 2:
                prefix = 24;
                break;
            default:
                prefix = 32;
                break;
            }
            /* Pad incomplete address with .0 and append /prefix */
            char cidr_buf[64];
            int pad = 3 - dots; /* number of ".0" to append */
            char padded[48];
            snprintf(padded, sizeof(padded), "%s", tok);
            for (int p = 0; p < pad; p++) {
                size_t plen = strlen(padded);
                if (plen + 2 >= sizeof(padded))
                    break;
                padded[plen] = '.';
                padded[plen + 1] = '0';
                padded[plen + 2] = '\0';
            }
            snprintf(cidr_buf, sizeof(cidr_buf), "%s/%d", padded, prefix);
            cidr_v4_t cidr;
            if (cidr_parse(cidr_buf, &cidr) == 0) {
                if (cidr_match(&cidr, client_ip)) {
                    matched = 1;
                    break;
                }
            }
        } else {
            cidr_v4_t cidr;
            if (cidr_parse(tok, &cidr) == 0) {
                if (cidr_match(&cidr, client_ip)) {
                    matched = 1;
                    break;
                }
            }
        }
        tok = strtok_r(NULL, " \t", &saveptr);
    }

    free(buf);
    return matched;
}

/**
 * Check if client IPv6 matches a space-separated list of CIDR ranges.
 * Returns 1 if any CIDR matches, 0 otherwise.
 */
static int ip_in_cidr_list_v6(const uint8_t client_v6[16], const char *cidr_list)
{
    if (!cidr_list)
        return 0;

    char *buf = strdup(cidr_list);
    if (!buf)
        return 0;

    int matched = 0;
    char *saveptr = NULL;
    char *tok = strtok_r(buf, " \t", &saveptr);
    while (tok) {
        cidr_v6_t cidr;
        if (cidr_v6_parse(tok, &cidr) == 0) {
            if (cidr_v6_match(&cidr, client_v6)) {
                matched = 1;
                break;
            }
        }
        tok = strtok_r(NULL, " \t", &saveptr);
    }

    free(buf);
    return matched;
}

/**
 * Apache 2.4 3-state authorization result (mirrors mod_authz_core.c).
 */
typedef enum {
    AUTHZ_DENIED = 0,  /* Explicit deny / unmatched positive require */
    AUTHZ_GRANTED = 1, /* Explicit grant */
    AUTHZ_NEUTRAL = 2, /* Unmatched negated require (e.g. Require not ip); never grants alone */
    AUTHZ_DENIED_NO_USER = 3, /* Auth required (valid-user / user) and not yet authenticated */
    AUTHZ_SKIP = -1,          /* Non-Require directive (ignored) */
} authz_result_t;

typedef struct {
    uint32_t client_ip;
    uint8_t client_v6[16];
    int is_ipv6;
    lsi_session_t *session;
    auth_status_t auth_status;
    const char *auth_user; /* NULL when not authenticated (or legacy auth_ok mode) */
    int legacy_auth_ok;    /* 1 when called via legacy exec_require(..., auth_ok=1) */
} authz_ctx_t;

#define REQUIRE_MAX_EVAL_DEPTH 32

static int is_require_node(directive_type_t t)
{
    switch (t) {
    case DIR_REQUIRE_ALL_GRANTED:
    case DIR_REQUIRE_ALL_DENIED:
    case DIR_REQUIRE_IP:
    case DIR_REQUIRE_NOT_IP:
    case DIR_REQUIRE_ANY_OPEN:
    case DIR_REQUIRE_ALL_OPEN:
    case DIR_REQUIRE_ENV:
    case DIR_REQUIRE_VALID_USER:
    case DIR_REQUIRE_USER:
    case DIR_REQUIRE_GROUP:
        return 1;
    default:
        return 0;
    }
}

static void scan_require_tree(const htaccess_directive_t *list, int depth, int *has_req,
                              int *needs_ip, int *needs_auth)
{
    if (depth > REQUIRE_MAX_EVAL_DEPTH)
        return;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (is_require_node(d->type))
            *has_req = 1;
        if (d->type == DIR_REQUIRE_IP || d->type == DIR_REQUIRE_NOT_IP)
            *needs_ip = 1;
        if (d->type == DIR_REQUIRE_VALID_USER || d->type == DIR_REQUIRE_USER)
            *needs_auth = 1;
        if (d->type == DIR_REQUIRE_ANY_OPEN || d->type == DIR_REQUIRE_ALL_OPEN) {
            scan_require_tree(d->data.require_container.children, depth + 1, has_req, needs_ip,
                              needs_auth);
        }
    }
}

/**
 * Evaluate a single leaf Require directive with true Apache 2.4 3-state semantics.
 */
static authz_result_t eval_single_require(const htaccess_directive_t *dir, const authz_ctx_t *ctx)
{
    switch (dir->type) {
    case DIR_REQUIRE_ALL_GRANTED:
        return AUTHZ_GRANTED;
    case DIR_REQUIRE_ALL_DENIED:
        return AUTHZ_DENIED;
    case DIR_REQUIRE_IP: {
        int m = ctx->is_ipv6 ? ip_in_cidr_list_v6(ctx->client_v6, dir->value)
                             : ip_in_cidr_list_v4(ctx->client_ip, dir->value);
        return m ? AUTHZ_GRANTED : AUTHZ_DENIED;
    }
    case DIR_REQUIRE_NOT_IP: {
        int m = ctx->is_ipv6 ? ip_in_cidr_list_v6(ctx->client_v6, dir->value)
                             : ip_in_cidr_list_v4(ctx->client_ip, dir->value);
        /* Apache 2.4: negated directives return DENIED on match and NEUTRAL
         * (never GRANTED!) on non-match, so Require not ip cannot grant alone. */
        return m ? AUTHZ_DENIED : AUTHZ_NEUTRAL;
    }
    case DIR_REQUIRE_ENV:
        if (ctx->session && dir->name) {
            int len = 0;
            const char *val =
                lsi_session_get_env(ctx->session, dir->name, (int)strlen(dir->name), &len);
            return (val != NULL) ? AUTHZ_GRANTED : AUTHZ_DENIED;
        }
        return AUTHZ_DENIED;
    case DIR_REQUIRE_VALID_USER:
        if (ctx->auth_status == AUTH_STATUS_OK || ctx->legacy_auth_ok)
            return AUTHZ_GRANTED;
        return AUTHZ_DENIED_NO_USER;
    case DIR_REQUIRE_USER:
        if (ctx->auth_status == AUTH_STATUS_OK) {
            if (ctx->auth_user && auth_username_in_list(ctx->auth_user, dir->value))
                return AUTHZ_GRANTED;
            return AUTHZ_DENIED; /* Authenticated as wrong user -> 403 */
        }
        if (ctx->legacy_auth_ok)
            return AUTHZ_GRANTED;
        return AUTHZ_DENIED_NO_USER;
    case DIR_REQUIRE_GROUP:
        /* Unsupported requirement (Require group / Require not <non-ip> / RequireNone) ->
         * fail-closed */
        return AUTHZ_DENIED;
    default:
        return AUTHZ_SKIP;
    }
}

/* Forward declarations for mutual recursion */
static authz_result_t eval_require_any_list(const htaccess_directive_t *list,
                                            const authz_ctx_t *ctx, int depth);
static authz_result_t eval_require_all_list(const htaccess_directive_t *list,
                                            const authz_ctx_t *ctx, int depth);

/**
 * Evaluate OR container (<RequireAny> or top-level implicit RequireAny).
 * - If any child returns GRANTED -> GRANTED.
 * - Else if any child returns DENIED_NO_USER -> DENIED_NO_USER (401).
 * - Else if any child returns DENIED -> DENIED (403).
 * - Else (empty or only NEUTRAL) -> NEUTRAL (becomes 403 at top level).
 */
static authz_result_t eval_require_any_list(const htaccess_directive_t *list,
                                            const authz_ctx_t *ctx, int depth)
{
    if (depth > REQUIRE_MAX_EVAL_DEPTH)
        return AUTHZ_DENIED;

    int saw_no_user = 0;
    int saw_denied = 0;

    for (const htaccess_directive_t *child = list; child; child = child->next) {
        authz_result_t r;
        if (child->type == DIR_REQUIRE_ANY_OPEN) {
            r = eval_require_any_list(child->data.require_container.children, ctx, depth + 1);
        } else if (child->type == DIR_REQUIRE_ALL_OPEN) {
            r = eval_require_all_list(child->data.require_container.children, ctx, depth + 1);
        } else {
            r = eval_single_require(child, ctx);
        }

        if (r == AUTHZ_SKIP)
            continue;
        if (r == AUTHZ_GRANTED)
            return AUTHZ_GRANTED;
        if (r == AUTHZ_DENIED_NO_USER)
            saw_no_user = 1;
        else if (r == AUTHZ_DENIED)
            saw_denied = 1;
    }

    if (saw_no_user)
        return AUTHZ_DENIED_NO_USER;
    if (saw_denied)
        return AUTHZ_DENIED;
    return AUTHZ_NEUTRAL;
}

/**
 * Evaluate AND container (<RequireAll>).
 * - If ANY child returns DENIED -> immediately DENIED (403).
 * - If any child returns DENIED_NO_USER -> record (still check rest for hard DENIED).
 * - If any child returns GRANTED -> record saw_granted.
 * - NEUTRAL neither denies nor grants (requires at least one GRANTED child).
 * - After loop: if saw_no_user -> DENIED_NO_USER (401); else if saw_granted -> GRANTED; else
 * DENIED.
 */
static authz_result_t eval_require_all_list(const htaccess_directive_t *list,
                                            const authz_ctx_t *ctx, int depth)
{
    if (depth > REQUIRE_MAX_EVAL_DEPTH)
        return AUTHZ_DENIED;

    int saw_granted = 0;
    int saw_no_user = 0;

    for (const htaccess_directive_t *child = list; child; child = child->next) {
        authz_result_t r;
        if (child->type == DIR_REQUIRE_ANY_OPEN) {
            r = eval_require_any_list(child->data.require_container.children, ctx, depth + 1);
        } else if (child->type == DIR_REQUIRE_ALL_OPEN) {
            r = eval_require_all_list(child->data.require_container.children, ctx, depth + 1);
        } else {
            r = eval_single_require(child, ctx);
        }

        if (r == AUTHZ_SKIP)
            continue;
        if (r == AUTHZ_DENIED)
            return AUTHZ_DENIED;
        if (r == AUTHZ_DENIED_NO_USER)
            saw_no_user = 1;
        else if (r == AUTHZ_GRANTED)
            saw_granted = 1;
        /* AUTHZ_NEUTRAL: allowed to pass, does not satisfy saw_granted */
    }

    if (saw_no_user)
        return AUTHZ_DENIED_NO_USER;
    return saw_granted ? AUTHZ_GRANTED : AUTHZ_DENIED;
}

static int parse_client_ip_for_require(const char *client_ip, authz_ctx_t *ctx)
{
    if (!client_ip || !client_ip[0])
        return -1;

    /* Unwrap IPv4-mapped IPv6 (e.g. ::ffff:10.0.0.1 -> 10.0.0.1) so IPv4
     * Require ip / Require not ip rules cannot be bypassed on dual-stack sockets. */
    char unwrapped[64];
    const char *norm =
        (cidr_normalize_ip(client_ip, unwrapped, sizeof(unwrapped)) == 0) ? unwrapped : client_ip;

    if (strchr(norm, ':')) {
        ctx->is_ipv6 = 1;
        return ip_parse_v6(norm, ctx->client_v6);
    }
    ctx->is_ipv6 = 0;
    return ip_parse(norm, &ctx->client_ip);
}

int exec_require_with_auth(lsi_session_t *session, const htaccess_directive_t *directives,
                           const char *client_ip, const auth_cfg_t *parent_auth_cfg,
                           int *auth_failed_out)
{
    if (auth_failed_out)
        *auth_failed_out = 0;
    if (!session || !directives)
        return LSI_OK;

    int has_require = 0, needs_ip = 0, needs_auth = 0;
    scan_require_tree(directives, 0, &has_require, &needs_ip, &needs_auth);
    if (!has_require)
        return LSI_OK;

    /* Log warning if modern Require coexists with legacy Order/Allow/Deny */
    for (const htaccess_directive_t *dir = directives; dir; dir = dir->next) {
        if (dir->type == DIR_ORDER || dir->type == DIR_ALLOW_FROM || dir->type == DIR_DENY_FROM) {
            lsi_log(session, LSI_LOG_WARN,
                    "[htaccess] Require and Order/Allow/Deny coexist; "
                    "Require takes precedence");
            break;
        }
    }

    authz_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.session = session;

    if (needs_ip && parse_client_ip_for_require(client_ip, &ctx) != 0) {
        lsi_session_set_status(session, 403);
        return LSI_ERROR;
    }

    auth_cfg_t cfg;
    auth_collect_config(directives, parent_auth_cfg, &cfg);

    char user_buf[256] = {0};
    if (needs_auth && cfg.auth_type && strcasecmp(cfg.auth_type, "Basic") == 0) {
        ctx.auth_status = auth_verify_credentials(session, &cfg, user_buf, sizeof(user_buf));
        if (ctx.auth_status == AUTH_STATUS_OK)
            ctx.auth_user = user_buf;
    } else {
        ctx.auth_status = AUTH_STATUS_NONE;
    }

    authz_result_t res = eval_require_any_list(directives, &ctx, 0);

    if (res == AUTHZ_GRANTED)
        return LSI_OK;

    if (res == AUTHZ_DENIED_NO_USER) {
        if (!cfg.auth_type || strcasecmp(cfg.auth_type, "Basic") != 0) {
            /* Require valid-user/user without AuthType Basic — fail closed */
            lsi_log(session, LSI_LOG_WARN,
                    "[htaccess] Require user/valid-user without AuthType Basic — denying (403)");
            lsi_session_set_status(session, 403);
            return LSI_ERROR;
        }
        if (!cfg.auth_user_file || ctx.auth_status == AUTH_STATUS_CONFIG_ERR) {
            lsi_log(session, LSI_LOG_ERROR, "[htaccess] AuthUserFile missing or unreadable");
            lsi_session_set_status(session, 500);
            return LSI_ERROR;
        }
        auth_send_challenge(session, &cfg);
        if (auth_failed_out)
            *auth_failed_out = 1;
        return LSI_ERROR;
    }

    /* AUTHZ_DENIED or AUTHZ_NEUTRAL (no positive grant) -> 403 Forbidden */
    lsi_session_set_status(session, 403);
    return LSI_ERROR;
}

int exec_require(lsi_session_t *session, const htaccess_directive_t *directives,
                 const char *client_ip, int auth_ok)
{
    if (!session || !directives)
        return LSI_OK;

    int has_require = 0, needs_ip = 0, needs_auth = 0;
    scan_require_tree(directives, 0, &has_require, &needs_ip, &needs_auth);
    if (!has_require)
        return LSI_OK;

    for (const htaccess_directive_t *dir = directives; dir; dir = dir->next) {
        if (dir->type == DIR_ORDER || dir->type == DIR_ALLOW_FROM || dir->type == DIR_DENY_FROM) {
            lsi_log(session, LSI_LOG_WARN,
                    "[htaccess] Require and Order/Allow/Deny coexist; "
                    "Require takes precedence");
            break;
        }
    }

    authz_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.session = session;
    ctx.legacy_auth_ok = auth_ok ? 1 : 0;
    ctx.auth_status = AUTH_STATUS_NONE;

    if (needs_ip && parse_client_ip_for_require(client_ip, &ctx) != 0) {
        lsi_session_set_status(session, 403);
        return LSI_ERROR;
    }

    authz_result_t res = eval_require_any_list(directives, &ctx, 0);
    if (res == AUTHZ_GRANTED || res == AUTHZ_DENIED_NO_USER)
        return LSI_OK;

    lsi_session_set_status(session, 403);
    return LSI_ERROR;
}
