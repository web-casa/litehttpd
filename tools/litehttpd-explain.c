/**
 * litehttpd-explain.c - Offline .htaccess policy simulator & CI assertion CLI
 *
 * Links the exact compiled litehttpd_core_objs (parser, dirwalker, ap_expr,
 * Require 3-state evaluator, Basic Auth + AuthGroupFile, Redirect, native
 * RewriteRule, Header, Expires, MIME, PHPConfig) + pure-std Rust litehttpd-core
 * against the pure in-memory LSIAPI session (htaccess_explain_session.c).
 *
 * Zero OpenLiteSpeed runtime, zero SHM writes, zero UDS/network I/O.
 *
 * Exit codes:
 *   0  - Simulation completed (and all --expect-* assertions passed)
 *   1  - CLI usage, root safety refusal, path/IO error
 *   3  - One or more --expect-* assertions failed (or simulated hit without --allow-simulated)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "htaccess_cache.h"
#include "htaccess_directive.h"
#include "htaccess_dirwalker.h"
#include "htaccess_exec_acl.h"
#include "htaccess_exec_auth.h"
#include "htaccess_exec_cache.h"
#include "htaccess_exec_dirindex.h"
#include "htaccess_exec_encoding.h"
#include "htaccess_exec_env.h"
#include "htaccess_exec_error_doc.h"
#include "htaccess_exec_expires.h"
#include "htaccess_exec_files_match.h"
#include "htaccess_exec_forcetype.h"
#include "htaccess_exec_handler.h"
#include "htaccess_exec_header.h"
#include "htaccess_exec_limit.h"
#include "htaccess_exec_modsec.h"
#include "htaccess_exec_options.h"
#include "htaccess_exec_php.h"
#include "htaccess_exec_redirect.h"
#include "htaccess_exec_require.h"
#include "htaccess_explain.h"
#include "htaccess_expr.h"
#include "htaccess_regex.h"
#include "htaccess_rewrite_native.h"
#include "litehttpd_rs.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef LITEHTTPD_VERSION_STR
#define LITEHTTPD_VERSION_STR "2.10.0"
#endif

#define EXPLAIN_MAX_STAGE_EVENTS 512
#define EXPLAIN_MAX_HEADERS 64
#define EXPLAIN_MAX_ENVS 64
#define EXPLAIN_MAX_EXPECT_HEADERS 32
#define EXPLAIN_MAX_ASSERT_RESULTS 64

typedef struct {
    char stage[24];
    int line_number;
    char directive[64];
    char outcome[16];  /* HIT, MISS, SKIPPED, DENIED, SIMULATED, ERROR */
    char fidelity[16]; /* exact, simulated */
    char detail[256];
} explain_stage_event_t;

typedef struct {
    char check[128];
    int passed;
    char detail[256];
} explain_assert_result_t;

typedef struct {
    const char *root_arg;
    const char *vhroot_arg;
    const char *auth_allowed_dirs;
    const char *uri_arg;
    const char *method;
    const char *ip;
    const char *host;
    const char *allow_override;
    const char *allow_override_list;
    const char *auth_env;
    const char *auth_file;
    int https;
    int json_output;
    int allow_root;
    int allow_simulated;

    const char *headers[EXPLAIN_MAX_HEADERS];
    int header_count;
    const char *envs[EXPLAIN_MAX_ENVS];
    int env_count;

    int has_expect_status;
    int expect_status;
    const char *expect_location;
    const char *expect_uri;
    const char *expect_headers[EXPLAIN_MAX_EXPECT_HEADERS];
    int expect_header_count;
} explain_opts_t;

typedef struct {
    htaccess_walk_trace_t walk_trace;
    explain_stage_event_t events[EXPLAIN_MAX_STAGE_EVENTS];
    int event_count;
    explain_assert_result_t assertions[EXPLAIN_MAX_ASSERT_RESULTS];
    int assertion_count;
    int has_simulated_hit;
    int indexes_state;
    char real_root[PATH_MAX];
    char target_dir[PATH_MAX];
    char scratch_path[PATH_MAX];
    char auth_buf[2048];
    char initial_uri[2048];
    char initial_qs[2048];
} explain_report_t;

static void record_event(explain_report_t *rep, const char *stage, int line_number,
                         const char *directive, const char *outcome, const char *fidelity,
                         const char *detail)
{
    if (!rep || rep->event_count >= EXPLAIN_MAX_STAGE_EVENTS)
        return;
    explain_stage_event_t *ev = &rep->events[rep->event_count++];
    memset(ev, 0, sizeof(*ev));
    snprintf(ev->stage, sizeof(ev->stage), "%s", stage ? stage : "");
    ev->line_number = line_number;
    snprintf(ev->directive, sizeof(ev->directive), "%s", directive ? directive : "");
    snprintf(ev->outcome, sizeof(ev->outcome), "%s", outcome ? outcome : "");
    snprintf(ev->fidelity, sizeof(ev->fidelity), "%s", fidelity ? fidelity : "exact");
    snprintf(ev->detail, sizeof(ev->detail), "%s", detail ? detail : "");
    if (fidelity && strcmp(fidelity, "simulated") == 0 && outcome &&
        strcmp(outcome, "SIMULATED") == 0)
        rep->has_simulated_hit = 1;
}

static void record_assertion(explain_report_t *rep, const char *check, int passed,
                             const char *detail)
{
    if (!rep || rep->assertion_count >= EXPLAIN_MAX_ASSERT_RESULTS)
        return;
    explain_assert_result_t *ar = &rep->assertions[rep->assertion_count++];
    memset(ar, 0, sizeof(*ar));
    snprintf(ar->check, sizeof(ar->check), "%s", check ? check : "");
    ar->passed = passed ? 1 : 0;
    snprintf(ar->detail, sizeof(ar->detail), "%s", detail ? detail : "");
}

static void print_usage(void)
{
    fprintf(
        stderr,
        "litehttpd-explain %s\n\n"
        "Offline .htaccess policy simulator & CI assertion tool.\n\n"
        "Usage:\n"
        "  litehttpd-explain --root <dir> [options]\n\n"
        "Request options:\n"
        "  --root <dir>                Document root directory (required)\n"
        "  --vhroot <dir>              Optional vhost root (sets HTACCESS_VHROOT)\n"
        "  --auth-allowed-dirs <dirs>  Optional colon-separated auth roots\n"
        "  --uri <path[?query]>        Request URI (default: /)\n"
        "  --method <METHOD>           HTTP method (default: GET)\n"
        "  --ip <addr>                 Client IPv4/IPv6 (default: 127.0.0.1)\n"
        "  --host <hostname>           Host request header (default: localhost)\n"
        "  --https                     Simulate HTTPS (HTTPS=on, SERVER_PORT=443)\n"
        "  --header \"Name: Value\"      Add request header (repeatable)\n"
        "  --auth-env <VAR>            Read Authorization header from process env var\n"
        "  --auth-file <path>          Read single-line Authorization header from file\n"
        "  --env \"KEY=VALUE\"           Pre-set request environment variable (repeatable)\n"
        "  --allow-override <spec>     Simulate AllowOverride (e.g. None, AuthConfig)\n"
        "  --allow-override-list <sp>  Simulate AllowOverrideList (e.g. \"Header SetEnv\")\n\n"
        "Output & CI assertion options:\n"
        "  --format text|json          Output format (default: text)\n"
        "  --expect-status <code>      Assert final HTTP status code\n"
        "  --expect-header \"K[: V]\"    Assert response header presence or value (repeatable)\n"
        "  --expect-location <url>     Assert Location header exact value\n"
        "  --expect-uri <path>         Assert final URI after rewrites/dirindex/fallback\n"
        "  --allow-simulated           Permit assertions to pass when simulated defense rules\n"
        "                              (RateLimit/BotChallenge/BruteForce) are in scope\n"
        "  --allow-root                Override default refusal to run as uid 0\n"
        "  -V, --version               Print version\n"
        "  -h, --help                  Show this help message\n\n"
        "Exit codes: 0 = pass, 1 = CLI/IO/safety error, 3 = assertion failure\n",
        LITEHTTPD_VERSION_STR);
}

static void secure_zero(void *p, size_t n)
{
    if (!p || n == 0)
        return;
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--)
        *vp++ = 0;
}

static int read_auth_file(const char *path, char *out, size_t cap)
{
    if (!path || !path[0] || !out || cap < 2)
        return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    ssize_t n = read(fd, out, cap - 1);
    close(fd);
    if (n <= 0)
        return -1;
    out[n] = '\0';
    /* Keep only first line and strip trailing CR/LF */
    char *nl = strpbrk(out, "\r\n");
    if (nl)
        *nl = '\0';
    return out[0] ? 0 : -1;
}

static const char *extract_filename(const char *uri)
{
    if (!uri || !uri[0])
        return "";
    const char *slash = strrchr(uri, '/');
    return slash ? (slash + 1) : uri;
}

static int uri_has_dotdot(const char *uri)
{
    if (!uri)
        return 1;
    const char *p = uri;
    while (*p) {
        while (*p == '/')
            p++;
        const char *start = p;
        while (*p && *p != '/')
            p++;
        size_t len = (size_t)(p - start);
        if (len == 2 && start[0] == '.' && start[1] == '.')
            return 1;
    }
    return 0;
}

/* Compute target_dir under real_root for the given URI path (no query string). */
static int compute_target_dir(const char *real_root, const char *uri_path, char *out,
                              size_t out_cap, char *scratch, size_t scratch_cap)
{
    if (!real_root || !uri_path || uri_path[0] != '/' || uri_has_dotdot(uri_path))
        return -1;

    int n = snprintf(scratch, scratch_cap, "%s%s", real_root, uri_path);
    if (n < 0 || n >= (int)scratch_cap)
        return -1;

    /* Strip trailing slashes (except root) */
    while (n > 1 && scratch[n - 1] == '/')
        scratch[--n] = '\0';

    struct stat st;
    if (stat(scratch, &st) == 0 && S_ISDIR(st.st_mode)) {
        if ((size_t)n >= out_cap)
            return -1;
        memcpy(out, scratch, (size_t)n + 1);
        return 0;
    }

    /* Otherwise walk up to the directory containing the requested path */
    char *slash = strrchr(scratch, '/');
    if (slash)
        *slash = '\0';
    size_t root_len = strlen(real_root);
    if (strlen(scratch) < root_len || strncmp(scratch, real_root, root_len) != 0) {
        snprintf(out, out_cap, "%s", real_root);
        return 0;
    }
    snprintf(out, out_cap, "%s", scratch);
    return 0;
}

/* ------------------------------------------------------------------ */
/*  ACL / Auth helpers mirroring src/mod_htaccess.c                    */
/* ------------------------------------------------------------------ */

static int is_modern_require_type(directive_type_t t)
{
    return t == DIR_REQUIRE_ALL_GRANTED || t == DIR_REQUIRE_ALL_DENIED || t == DIR_REQUIRE_IP ||
           t == DIR_REQUIRE_NOT_IP || t == DIR_REQUIRE_ENV || t == DIR_REQUIRE_EXPR ||
           t == DIR_REQUIRE_INVALID || t == DIR_REQUIRE_ANY_OPEN || t == DIR_REQUIRE_ALL_OPEN ||
           t == DIR_REQUIRE_NONE_OPEN;
}

static int is_auth_require_type(directive_type_t t)
{
    return t == DIR_REQUIRE_VALID_USER || t == DIR_REQUIRE_USER || t == DIR_REQUIRE_GROUP;
}

static int eval_scope_acl_and_auth(lsi_session_t *session, const htaccess_directive_t *directives,
                                   const char *client_ip, const auth_cfg_t *parent_auth_cfg,
                                   explain_report_t *rep, const char *scope_label)
{
    if (!session || !directives)
        return 0;

    int has_modern_require = 0;
    int has_auth_require = 0;
    int has_legacy_acl = 0;
    int satisfy_any = 0;
    int first_line = 0;

    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (is_modern_require_type(d->type)) {
            has_modern_require = 1;
            if (first_line == 0)
                first_line = d->line_number;
        } else if (is_auth_require_type(d->type)) {
            has_auth_require = 1;
            if (first_line == 0)
                first_line = d->line_number;
        } else if (d->type == DIR_ORDER || d->type == DIR_ALLOW_FROM || d->type == DIR_DENY_FROM) {
            has_legacy_acl = 1;
            if (first_line == 0)
                first_line = d->line_number;
        } else if (d->type == DIR_SATISFY && d->value) {
            satisfy_any = (strcasecmp(d->value, "Any") == 0);
        }
    }

    if (!has_modern_require && !has_auth_require && !has_legacy_acl)
        return 0;

    char detail[256];
    if (has_modern_require || (has_auth_require && !has_legacy_acl)) {
        int auth_failed = 0;
        int rc =
            exec_require_with_auth(session, directives, client_ip, parent_auth_cfg, &auth_failed);
        if (rc == LSI_ERROR) {
            int st = lsi_session_get_status(session);
            snprintf(detail, sizeof(detail), "%s: Require/Auth denied (HTTP %d)", scope_label, st);
            record_event(rep, "authz", first_line, "Require", "DENIED", "exact", detail);
            return 1;
        }
        snprintf(detail, sizeof(detail), "%s: Require/Auth granted", scope_label);
        record_event(rep, "authz", first_line, "Require", "HIT", "exact", detail);
        return 0;
    }

    if (has_legacy_acl && has_auth_require) {
        int acl_rc = exec_access_control(session, directives);
        if (satisfy_any) {
            if (acl_rc == LSI_OK) {
                snprintf(detail, sizeof(detail), "%s: Satisfy Any granted via Order/Allow/Deny",
                         scope_label);
                record_event(rep, "authz", first_line, "Satisfy", "HIT", "exact", detail);
                return 0;
            }
            int auth_rc =
                exec_require_with_auth(session, directives, client_ip, parent_auth_cfg, NULL);
            if (auth_rc == LSI_OK) {
                lsi_session_set_status(session, 200);
                snprintf(detail, sizeof(detail), "%s: Satisfy Any granted via Basic Auth",
                         scope_label);
                record_event(rep, "authz", first_line, "Satisfy", "HIT", "exact", detail);
                return 0;
            }
            snprintf(detail, sizeof(detail), "%s: Satisfy Any denied (HTTP %d)", scope_label,
                     lsi_session_get_status(session));
            record_event(rep, "authz", first_line, "Satisfy", "DENIED", "exact", detail);
            return 1;
        }
        if (acl_rc == LSI_ERROR) {
            snprintf(detail, sizeof(detail), "%s: Satisfy All denied by ACL (HTTP 403)",
                     scope_label);
            record_event(rep, "authz", first_line, "Order/Allow/Deny", "DENIED", "exact", detail);
            return 1;
        }
        int auth_rc = exec_require_with_auth(session, directives, client_ip, parent_auth_cfg, NULL);
        if (auth_rc == LSI_ERROR) {
            snprintf(detail, sizeof(detail), "%s: Satisfy All denied by Auth (HTTP %d)",
                     scope_label, lsi_session_get_status(session));
            record_event(rep, "authz", first_line, "Require", "DENIED", "exact", detail);
            return 1;
        }
        snprintf(detail, sizeof(detail), "%s: Satisfy All granted", scope_label);
        record_event(rep, "authz", first_line, "Satisfy", "HIT", "exact", detail);
        return 0;
    }

    int acl_rc = exec_access_control(session, directives);
    if (acl_rc == LSI_ERROR) {
        snprintf(detail, sizeof(detail), "%s: Order/Allow/Deny denied (HTTP 403)", scope_label);
        record_event(rep, "authz", first_line, "Order/Allow/Deny", "DENIED", "exact", detail);
        return 1;
    }
    snprintf(detail, sizeof(detail), "%s: Order/Allow/Deny granted", scope_label);
    record_event(rep, "authz", first_line, "Order/Allow/Deny", "HIT", "exact", detail);
    return 0;
}

static int container_acl_denies(const htaccess_directive_t *children, lsi_session_t *session,
                                const char *client_ip, const auth_cfg_t *parent_auth_cfg,
                                explain_report_t *rep, const char *scope_label)
{
    if (!children)
        return 0;

    auth_cfg_t local_cfg;
    auth_collect_config(children, parent_auth_cfg, &local_cfg);

    const htaccess_directive_t *child = children;
    while (child) {
        if (child->type == DIR_IF) {
            int branch_taken = 0;
            const htaccess_directive_t *d = child;
            do {
                if (!branch_taken) {
                    int should_eval =
                        (d->type == DIR_ELSE)
                            ? 1
                            : (eval_expr(session, (const expr_node_t *)d->data.if_block.condition) >
                               0);
                    if (should_eval) {
                        branch_taken = 1;
                        if (container_acl_denies(d->data.if_block.children, session, client_ip,
                                                 &local_cfg, rep, "<If>"))
                            return 1;
                    }
                }
                d = d->next;
            } while (d && (d->type == DIR_ELSEIF || d->type == DIR_ELSE));
            child = d;
            continue;
        }
        if (child->type == DIR_LIMIT || child->type == DIR_LIMIT_EXCEPT) {
            int mlen = 0;
            const char *meth = lsi_session_get_method(session, &mlen);
            if (meth && limit_should_exec(child, meth)) {
                if (container_acl_denies(child->data.limit.children, session, client_ip, &local_cfg,
                                         rep,
                                         child->type == DIR_LIMIT ? "<Limit>" : "<LimitExcept>"))
                    return 1;
            }
        }
        child = child->next;
    }

    return eval_scope_acl_and_auth(session, children, client_ip, &local_cfg, rep, scope_label);
}

static int is_header_always_type(directive_type_t t)
{
    return t == DIR_HEADER_ALWAYS_SET || t == DIR_HEADER_ALWAYS_UNSET ||
           t == DIR_HEADER_ALWAYS_APPEND || t == DIR_HEADER_ALWAYS_MERGE ||
           t == DIR_HEADER_ALWAYS_ADD || t == DIR_HEADER_ALWAYS_EDIT ||
           t == DIR_HEADER_ALWAYS_EDIT_STAR;
}

static int is_header_any_type(directive_type_t t)
{
    return t == DIR_HEADER_SET || t == DIR_HEADER_UNSET || t == DIR_HEADER_APPEND ||
           t == DIR_HEADER_MERGE || t == DIR_HEADER_ADD || t == DIR_HEADER_EDIT ||
           t == DIR_HEADER_EDIT_STAR || is_header_always_type(t);
}

static void apply_error_and_always_headers(lsi_session_t *session, const htaccess_directive_t *dirs,
                                           explain_report_t *rep)
{
    int status = lsi_session_get_status(session);
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_ERROR_DOCUMENT && d->data.error_doc.error_code == status) {
            exec_error_document(session, d);
            char detail[256];
            snprintf(detail, sizeof(detail), "ErrorDocument %d %s", status,
                     d->value ? d->value : "");
            record_event(rep, "response", d->line_number, "ErrorDocument", "HIT", "exact", detail);
        } else if (is_header_always_type(d->type)) {
            exec_header(session, d);
            char detail[256];
            snprintf(detail, sizeof(detail), "Header always %s", d->name ? d->name : "");
            record_event(rep, "response", d->line_number, "Header", "HIT", "exact", detail);
        }
    }
}

static int run_if_chain_request(lsi_session_t *session, const htaccess_directive_t **cursor,
                                explain_report_t *rep)
{
    const htaccess_directive_t *d = *cursor;
    int branch_taken = 0;
    int redirected = 0;

    while (d && (d == *cursor || d->type == DIR_ELSEIF || d->type == DIR_ELSE)) {
        const char *tag =
            (d->type == DIR_IF) ? "<If>" : ((d->type == DIR_ELSEIF) ? "<ElseIf>" : "<Else>");
        if (!branch_taken) {
            int cond =
                (d->type == DIR_ELSE)
                    ? 1
                    : (eval_expr(session, (const expr_node_t *)d->data.if_block.condition) > 0);
            if (cond) {
                branch_taken = 1;
                record_event(rep, "conditionals", d->line_number, tag, "HIT", "exact",
                             d->value ? d->value : "condition matched");
                for (const htaccess_directive_t *c = d->data.if_block.children; c; c = c->next) {
                    if (c->type == DIR_IF) {
                        const htaccess_directive_t *sub = c;
                        if (run_if_chain_request(session, &sub, rep)) {
                            redirected = 1;
                            break;
                        }
                        while (c->next && c->next != sub)
                            c = c->next;
                    } else if (c->type == DIR_SETENV) {
                        exec_setenv(session, c);
                    } else if (c->type == DIR_SETENVIF || c->type == DIR_SETENVIF_NOCASE) {
                        exec_setenvif(session, c);
                    } else if (c->type == DIR_BROWSER_MATCH) {
                        exec_browser_match(session, c);
                    } else if (c->type == DIR_REQUEST_HEADER_SET ||
                               c->type == DIR_REQUEST_HEADER_UNSET) {
                        exec_request_header(session, c);
                    } else if (c->type == DIR_OPTIONS) {
                        exec_options(session, c);
                        if (c->data.options.indexes != 0)
                            rep->indexes_state = c->data.options.indexes;
                    } else if (c->type == DIR_REDIRECT) {
                        if (exec_redirect(session, c) > 0) {
                            char detail[256];
                            snprintf(detail, sizeof(detail), "%s -> HTTP %d",
                                     c->directive_name ? c->directive_name : "Redirect",
                                     lsi_session_get_status(session));
                            record_event(rep, "redirect", c->line_number,
                                         c->directive_name ? c->directive_name : "Redirect", "HIT",
                                         "exact", detail);
                            redirected = 1;
                            break;
                        }
                    } else if (c->type == DIR_REDIRECT_MATCH) {
                        if (exec_redirect_match(session, c) > 0) {
                            char detail[256];
                            snprintf(detail, sizeof(detail), "RedirectMatch -> HTTP %d",
                                     lsi_session_get_status(session));
                            record_event(rep, "redirect", c->line_number, "RedirectMatch", "HIT",
                                         "exact", detail);
                            redirected = 1;
                            break;
                        }
                    }
                }
            } else {
                record_event(rep, "conditionals", d->line_number, tag, "MISS", "exact",
                             d->value ? d->value : "condition false");
            }
        } else {
            record_event(rep, "conditionals", d->line_number, tag, "SKIPPED", "exact",
                         "prior branch taken");
        }
        d = d->next;
    }
    *cursor = d;
    return redirected;
}

static void run_if_chain_response(lsi_session_t *session, const htaccess_directive_t **cursor,
                                  const char *filename, explain_report_t *rep)
{
    const htaccess_directive_t *d = *cursor;
    int branch_taken = 0;

    while (d && (d == *cursor || d->type == DIR_ELSEIF || d->type == DIR_ELSE)) {
        if (!branch_taken) {
            int cond =
                (d->type == DIR_ELSE)
                    ? 1
                    : (eval_expr(session, (const expr_node_t *)d->data.if_block.condition) > 0);
            if (cond) {
                branch_taken = 1;
                for (const htaccess_directive_t *c = d->data.if_block.children; c; c = c->next) {
                    if (c->type == DIR_IF) {
                        const htaccess_directive_t *sub = c;
                        run_if_chain_response(session, &sub, filename, rep);
                        while (c->next && c->next != sub)
                            c = c->next;
                    } else if (is_header_any_type(c->type)) {
                        exec_header(session, c);
                        record_event(rep, "response", c->line_number, "Header", "HIT", "exact",
                                     c->name ? c->name : "");
                    } else if (c->type == DIR_FORCE_TYPE) {
                        exec_force_type(session, c);
                    } else if (c->type == DIR_ADD_TYPE) {
                        exec_add_type(session, c, filename);
                    } else if (c->type == DIR_ADD_ENCODING) {
                        exec_add_encoding(session, c, filename);
                    } else if (c->type == DIR_ADD_CHARSET) {
                        exec_add_charset(session, c, filename);
                    } else if (c->type == DIR_PHP_VALUE) {
                        exec_php_value(session, c);
                    } else if (c->type == DIR_PHP_FLAG) {
                        exec_php_flag(session, c);
                    } else if (c->type == DIR_PHP_ADMIN_VALUE) {
                        exec_php_admin_value(session, c);
                    } else if (c->type == DIR_PHP_ADMIN_FLAG) {
                        exec_php_admin_flag(session, c);
                    }
                }
            }
        }
        d = d->next;
    }
    *cursor = d;
}

static void inspect_defense_stage(lsi_session_t *session, const htaccess_directive_t *dirs,
                                  const char *uri, explain_report_t *rep)
{
    int bc_on = 0;
    int bc_line = 0;
    const char *bc_mode = "always";
    const char *bc_provider = "builtin";
    const char *bc_if = NULL;
    const char *altcha_if = NULL;
    int bc_exempt = 0;
    int bf_on = 0;
    int bf_line = 0;
    const char *bf_path = NULL;

    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        switch (d->type) {
        case DIR_RATE_LIMIT: {
            char detail[256];
            snprintf(detail, sizeof(detail),
                     "RateLimit %s active (SHM token bucket unavailable offline)",
                     d->value ? d->value : "");
            record_event(rep, "defense", d->line_number, "RateLimit", "SIMULATED", "simulated",
                         detail);
            break;
        }
        case DIR_BRUTE_FORCE_PROTECTION:
            bf_on = d->data.brute_force.enabled;
            bf_line = d->line_number;
            break;
        case DIR_BRUTE_FORCE_PROTECT_PATH:
            bf_path = d->value;
            break;
        case DIR_BOT_CHALLENGE:
            bc_on = (d->value && strcasecmp(d->value, "On") == 0);
            bc_line = d->line_number;
            break;
        case DIR_BOT_CHALLENGE_MODE:
            if (d->value)
                bc_mode = d->value;
            break;
        case DIR_BOT_CHALLENGE_PROVIDER:
            if (d->value)
                bc_provider = d->value;
            break;
        case DIR_BOT_CHALLENGE_IF:
            bc_if = d->value;
            break;
        case DIR_ALTCHA_IF:
            altcha_if = d->value;
            break;
        case DIR_BOT_CHALLENGE_EXEMPT:
            if (d->value && uri && fm_regex_matches(d->value, uri) == 1)
                bc_exempt = 1;
            break;
        default:
            break;
        }
    }

    if (bf_on) {
        int path_hit = (!bf_path || (uri && strncmp(uri, bf_path, strlen(bf_path)) == 0));
        if (path_hit) {
            char detail[256];
            snprintf(detail, sizeof(detail),
                     "BruteForceProtection On matches path '%s' (SHM failure counters simulated)",
                     bf_path ? bf_path : "*");
            record_event(rep, "defense", bf_line, "BruteForceProtection", "SIMULATED", "simulated",
                         detail);
        } else {
            record_event(rep, "defense", bf_line, "BruteForceProtection", "SKIPPED", "exact",
                         "URI does not match BruteForceProtectPath");
        }
    }

    if (bc_on) {
        if (bc_exempt) {
            record_event(rep, "defense", bc_line, "BotChallenge", "SKIPPED", "exact",
                         "URI matched BotChallengeExempt");
        } else {
            const char *cond_str =
                (strcasecmp(bc_provider, "altcha") == 0 && altcha_if) ? altcha_if : bc_if;
            int cond_ok = 1;
            if (cond_str) {
                expr_node_t *ast = expr_parse(cond_str);
                cond_ok = ast ? (expr_eval(session, ast) > 0) : 0;
                expr_free(ast);
            }
            if (!cond_ok) {
                record_event(rep, "defense", bc_line, "BotChallenge", "SKIPPED", "exact",
                             "BotChallengeIf/AltchaIf expression evaluated false");
            } else {
                char detail[256];
                snprintf(detail, sizeof(detail),
                         "BotChallenge On (mode=%s, provider=%s) in scope "
                         "(PoW cookie & SHM triggers simulated offline)",
                         bc_mode, bc_provider);
                record_event(rep, "defense", bc_line, "BotChallenge", "SIMULATED", "simulated",
                             detail);
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/*  JSON & Text formatters (with Authorization redaction)              */
/* ------------------------------------------------------------------ */

static void print_json_escaped(const char *s)
{
    putchar('"');
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            switch (*p) {
            case '"':
                fputs("\\\"", stdout);
                break;
            case '\\':
                fputs("\\\\", stdout);
                break;
            case '\n':
                fputs("\\n", stdout);
                break;
            case '\r':
                fputs("\\r", stdout);
                break;
            case '\t':
                fputs("\\t", stdout);
                break;
            default:
                if (*p < 0x20)
                    printf("\\u%04x", (unsigned)*p);
                else
                    putchar((int)*p);
                break;
            }
        }
    }
    putchar('"');
}

static const char *redact_header_value(const char *name, const char *value)
{
    if (name && strcasecmp(name, "Authorization") == 0) {
        if (value && strncasecmp(value, "Basic ", 6) == 0)
            return "Basic <redacted>";
        return "<redacted>";
    }
    return value ? value : "";
}

static void print_json_report(const explain_opts_t *opts, const explain_session_t *es,
                              const explain_report_t *rep)
{
    fputs("{\"version\":", stdout);
    print_json_escaped(LITEHTTPD_VERSION_STR);
    fputs(",\"fidelity\":", stdout);
    print_json_escaped(rep->has_simulated_hit ? "simulated" : "exact");

    /* Request */
    fputs(",\"request\":{\"root\":", stdout);
    print_json_escaped(rep->real_root);
    fputs(",\"uri\":", stdout);
    print_json_escaped(rep->initial_uri);
    fputs(",\"query_string\":", stdout);
    print_json_escaped(rep->initial_qs);
    fputs(",\"method\":", stdout);
    print_json_escaped(opts->method);
    fputs(",\"ip\":", stdout);
    print_json_escaped(opts->ip);
    fputs(",\"host\":", stdout);
    print_json_escaped(opts->host);
    printf(",\"https\":%s,\"headers\":[", opts->https ? "true" : "false");
    int first = 1;
    for (const explain_kv_t *kv = explain_session_req_headers(es); kv; kv = kv->next) {
        if (!first)
            putchar(',');
        first = 0;
        fputs("{\"name\":", stdout);
        print_json_escaped(kv->name);
        fputs(",\"value\":", stdout);
        print_json_escaped(redact_header_value(kv->name, kv->value));
        putchar('}');
    }
    fputs("]}", stdout);

    /* Walked */
    fputs(",\"walked\":[", stdout);
    for (int i = 0; i < rep->walk_trace.walked_count; i++) {
        if (i > 0)
            putchar(',');
        const htaccess_trace_walked_t *w = &rep->walk_trace.walked[i];
        fputs("{\"path\":", stdout);
        print_json_escaped(w->path);
        printf(",\"exists\":%s,\"directives\":%d}", w->exists ? "true" : "false",
               w->directive_count);
    }
    fputs("]", stdout);

    /* Blocked by AllowOverride / AllowOverrideList */
    fputs(",\"blocked_by_override\":[", stdout);
    for (int i = 0; i < rep->walk_trace.blocked_count; i++) {
        if (i > 0)
            putchar(',');
        const htaccess_trace_event_t *b = &rep->walk_trace.blocked[i];
        fputs("{\"file\":", stdout);
        print_json_escaped(b->file);
        printf(",\"line\":%d,\"directive\":", b->line_number);
        print_json_escaped(b->directive);
        fputs(",\"reason\":", stdout);
        print_json_escaped(b->reason);
        putchar('}');
    }
    fputs("]", stdout);

    /* Shadowed */
    fputs(",\"shadowed\":[", stdout);
    for (int i = 0; i < rep->walk_trace.shadowed_count; i++) {
        if (i > 0)
            putchar(',');
        const htaccess_trace_event_t *sh = &rep->walk_trace.shadowed[i];
        fputs("{\"file\":", stdout);
        print_json_escaped(sh->file);
        printf(",\"line\":%d,\"directive\":", sh->line_number);
        print_json_escaped(sh->directive);
        fputs(",\"reason\":", stdout);
        print_json_escaped(sh->reason);
        putchar('}');
    }
    fputs("]", stdout);

    /* Stages */
    fputs(",\"stages\":[", stdout);
    for (int i = 0; i < rep->event_count; i++) {
        if (i > 0)
            putchar(',');
        const explain_stage_event_t *ev = &rep->events[i];
        fputs("{\"stage\":", stdout);
        print_json_escaped(ev->stage);
        printf(",\"line\":%d,\"directive\":", ev->line_number);
        print_json_escaped(ev->directive);
        fputs(",\"outcome\":", stdout);
        print_json_escaped(ev->outcome);
        fputs(",\"fidelity\":", stdout);
        print_json_escaped(ev->fidelity);
        fputs(",\"detail\":", stdout);
        print_json_escaped(ev->detail);
        putchar('}');
    }
    fputs("]", stdout);

    /* Verdict */
    const char *loc = explain_session_get_location(es);
    const char *www = explain_session_get_www_authenticate(es);
    const char *ct = explain_session_get_content_type(es);
    printf(",\"verdict\":{\"status\":%d,\"uri\":", explain_session_get_status(es));
    print_json_escaped(explain_session_get_uri(es));
    fputs(",\"query_string\":", stdout);
    print_json_escaped(explain_session_get_query_string(es));
    printf(",\"rewritten\":%s,\"location\":", explain_session_get_rewritten(es) ? "true" : "false");
    if (loc)
        print_json_escaped(loc);
    else
        fputs("null", stdout);
    fputs(",\"www_authenticate\":", stdout);
    if (www)
        print_json_escaped(www);
    else
        fputs("null", stdout);
    fputs(",\"content_type\":", stdout);
    if (ct)
        print_json_escaped(ct);
    else
        fputs("null", stdout);
    putchar('}');

    /* Response headers */
    fputs(",\"response_headers\":[", stdout);
    first = 1;
    for (const explain_kv_t *kv = explain_session_resp_headers(es); kv; kv = kv->next) {
        if (!first)
            putchar(',');
        first = 0;
        fputs("{\"name\":", stdout);
        print_json_escaped(kv->name);
        fputs(",\"value\":", stdout);
        print_json_escaped(kv->value);
        putchar('}');
    }
    fputs("]", stdout);

    /* Env vars */
    fputs(",\"env\":[", stdout);
    first = 1;
    for (const explain_kv_t *kv = explain_session_env_vars(es); kv; kv = kv->next) {
        if (!first)
            putchar(',');
        first = 0;
        fputs("{\"name\":", stdout);
        print_json_escaped(kv->name);
        fputs(",\"value\":", stdout);
        print_json_escaped(kv->value);
        putchar('}');
    }
    fputs("]", stdout);

    /* PHP INI */
    fputs(",\"php_ini\":[", stdout);
    first = 1;
    for (const explain_kv_t *kv = explain_session_php_inis(es); kv; kv = kv->next) {
        if (!first)
            putchar(',');
        first = 0;
        fputs("{\"name\":", stdout);
        print_json_escaped(kv->name);
        fputs(",\"value\":", stdout);
        print_json_escaped(kv->value);
        printf(",\"type\":%d}", kv->meta);
    }
    fputs("]", stdout);

    /* Logs */
    fputs(",\"logs\":[", stdout);
    first = 1;
    for (const explain_log_t *lg = explain_session_logs(es); lg; lg = lg->next) {
        if (!first)
            putchar(',');
        first = 0;
        printf("{\"level\":%d,\"message\":", lg->level);
        print_json_escaped(lg->message);
        putchar('}');
    }
    fputs("]", stdout);

    /* Assertions */
    fputs(",\"assertions\":[", stdout);
    for (int i = 0; i < rep->assertion_count; i++) {
        if (i > 0)
            putchar(',');
        const explain_assert_result_t *ar = &rep->assertions[i];
        fputs("{\"check\":", stdout);
        print_json_escaped(ar->check);
        printf(",\"passed\":%s,\"detail\":", ar->passed ? "true" : "false");
        print_json_escaped(ar->detail);
        putchar('}');
    }
    fputs("]}\n", stdout);
}

static void print_text_report(const explain_opts_t *opts, const explain_session_t *es,
                              const explain_report_t *rep)
{
    printf("request  %s %s%s%s (host=%s, ip=%s, https=%s)\n", opts->method, rep->initial_uri,
           rep->initial_qs[0] ? "?" : "", rep->initial_qs, opts->host, opts->ip,
           opts->https ? "on" : "off");
    printf("fidelity %s\n", rep->has_simulated_hit ? "simulated" : "exact");

    for (int i = 0; i < rep->walk_trace.walked_count; i++) {
        const htaccess_trace_walked_t *w = &rep->walk_trace.walked[i];
        printf("%-8s %s (%s, %d directives)\n", i == 0 ? "walked" : "", w->path,
               w->exists ? "found" : "absent", w->directive_count);
    }
    for (int i = 0; i < rep->walk_trace.blocked_count; i++) {
        const htaccess_trace_event_t *b = &rep->walk_trace.blocked[i];
        printf("%-8s L%d %s (%s)\n", i == 0 ? "blocked" : "", b->line_number, b->directive,
               b->reason);
    }
    for (int i = 0; i < rep->walk_trace.shadowed_count; i++) {
        const htaccess_trace_event_t *sh = &rep->walk_trace.shadowed[i];
        printf("%-8s L%d %s (%s)\n", i == 0 ? "shadowed" : "", sh->line_number, sh->directive,
               sh->reason);
    }
    for (int i = 0; i < rep->event_count; i++) {
        const explain_stage_event_t *ev = &rep->events[i];
        printf("%-8s [%-12s] L%-4d %-20s %-9s (%s) %s\n", i == 0 ? "trace" : "", ev->stage,
               ev->line_number, ev->directive, ev->outcome, ev->fidelity, ev->detail);
    }

    const char *loc = explain_session_get_location(es);
    printf("verdict  HTTP %d", explain_session_get_status(es));
    if (loc)
        printf(" -> Location: %s", loc);
    else if (explain_session_get_rewritten(es))
        printf(" -> URI: %s%s%s", explain_session_get_uri(es),
               explain_session_get_query_string(es)[0] ? "?" : "",
               explain_session_get_query_string(es));
    putchar('\n');

    int first = 1;
    for (const explain_kv_t *kv = explain_session_resp_headers(es); kv; kv = kv->next) {
        printf("%-8s %s: %s\n", first ? "headers" : "", kv->name, kv->value);
        first = 0;
    }
    first = 1;
    for (const explain_kv_t *kv = explain_session_env_vars(es); kv; kv = kv->next) {
        printf("%-8s %s=%s\n", first ? "env" : "", kv->name, kv->value);
        first = 0;
    }
    first = 1;
    for (const explain_kv_t *kv = explain_session_php_inis(es); kv; kv = kv->next) {
        printf("%-8s %s = %s\n", first ? "php_ini" : "", kv->name, kv->value);
        first = 0;
    }
    for (int i = 0; i < rep->assertion_count; i++) {
        const explain_assert_result_t *ar = &rep->assertions[i];
        printf("%-8s [%s] %s (%s)\n", i == 0 ? "assert" : "", ar->passed ? "PASS" : "FAIL",
               ar->check, ar->detail);
    }
}

/* ------------------------------------------------------------------ */
/*  Assertion evaluator                                                */
/* ------------------------------------------------------------------ */

static int run_assertions(const explain_opts_t *opts, const explain_session_t *es,
                          explain_report_t *rep)
{
    int any_requested = opts->has_expect_status || opts->expect_location != NULL ||
                        opts->expect_uri != NULL || opts->expect_header_count > 0;
    if (!any_requested)
        return 0;

    int failed = 0;

    if (rep->has_simulated_hit && !opts->allow_simulated) {
        record_assertion(
            rep, "fidelity", 0,
            "simulated defense rule in scope (pass --allow-simulated to allow offline assertions)");
        failed = 1;
    }

    if (opts->has_expect_status) {
        int actual = explain_session_get_status(es);
        int ok = (actual == opts->expect_status);
        char check[64], detail[128];
        snprintf(check, sizeof(check), "status == %d", opts->expect_status);
        snprintf(detail, sizeof(detail), "actual=%d", actual);
        record_assertion(rep, check, ok, detail);
        if (!ok)
            failed = 1;
    }

    if (opts->expect_location) {
        const char *actual = explain_session_get_location(es);
        int ok = (actual != NULL && strcmp(actual, opts->expect_location) == 0);
        char detail[256];
        snprintf(detail, sizeof(detail), "expected='%s', actual='%s'", opts->expect_location,
                 actual ? actual : "<none>");
        record_assertion(rep, "location", ok, detail);
        if (!ok)
            failed = 1;
    }

    if (opts->expect_uri) {
        const char *actual = explain_session_get_uri(es);
        int ok = (strcmp(actual, opts->expect_uri) == 0);
        char detail[256];
        snprintf(detail, sizeof(detail), "expected='%s', actual='%s'", opts->expect_uri, actual);
        record_assertion(rep, "uri", ok, detail);
        if (!ok)
            failed = 1;
    }

    for (int i = 0; i < opts->expect_header_count; i++) {
        const char *spec = opts->expect_headers[i];
        const char *colon = strchr(spec, ':');
        char hname[128];
        const char *expected_val = NULL;
        if (colon) {
            size_t nlen = (size_t)(colon - spec);
            while (nlen > 0 && isspace((unsigned char)spec[nlen - 1]))
                nlen--;
            if (nlen >= sizeof(hname))
                nlen = sizeof(hname) - 1;
            memcpy(hname, spec, nlen);
            hname[nlen] = '\0';
            expected_val = colon + 1;
            while (*expected_val == ' ' || *expected_val == '\t')
                expected_val++;
        } else {
            snprintf(hname, sizeof(hname), "%s", spec);
        }

        int ok = 0;
        const char *seen_val = NULL;
        for (const explain_kv_t *kv = explain_session_resp_headers(es); kv; kv = kv->next) {
            if (strcasecmp(kv->name, hname) == 0) {
                seen_val = kv->value;
                if (!expected_val || strcmp(kv->value, expected_val) == 0) {
                    ok = 1;
                    break;
                }
            }
        }
        char check[128], detail[256];
        snprintf(check, sizeof(check), "header %s", spec);
        if (expected_val) {
            snprintf(detail, sizeof(detail), "expected='%s', actual='%s'", expected_val,
                     seen_val ? seen_val : "<missing>");
        } else {
            snprintf(detail, sizeof(detail), "%s", seen_val ? "present" : "missing");
        }
        record_assertion(rep, check, ok, detail);
        if (!ok)
            failed = 1;
    }

    return failed ? 3 : 0;
}

/* ------------------------------------------------------------------ */
/*  CLI parser & main simulation pipeline                              */
/* ------------------------------------------------------------------ */

static int parse_args(int argc, char **argv, explain_opts_t *opts, int *early_exit)
{
    memset(opts, 0, sizeof(*opts));
    opts->uri_arg = "/";
    opts->method = "GET";
    opts->ip = "127.0.0.1";
    opts->host = "localhost";
    *early_exit = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            print_usage();
            *early_exit = 1;
            return 0;
        }
        if (strcmp(a, "-V") == 0 || strcmp(a, "--version") == 0) {
            printf("litehttpd-explain %s\n", LITEHTTPD_VERSION_STR);
            *early_exit = 1;
            return 0;
        }
        if (strcmp(a, "--https") == 0) {
            opts->https = 1;
        } else if (strcmp(a, "--allow-root") == 0) {
            opts->allow_root = 1;
        } else if (strcmp(a, "--allow-simulated") == 0) {
            opts->allow_simulated = 1;
        } else if (strcmp(a, "--json") == 0) {
            opts->json_output = 1;
        } else if (strcmp(a, "--root") == 0 && i + 1 < argc) {
            opts->root_arg = argv[++i];
        } else if (strcmp(a, "--vhroot") == 0 && i + 1 < argc) {
            opts->vhroot_arg = argv[++i];
        } else if (strcmp(a, "--auth-allowed-dirs") == 0 && i + 1 < argc) {
            opts->auth_allowed_dirs = argv[++i];
        } else if (strcmp(a, "--uri") == 0 && i + 1 < argc) {
            opts->uri_arg = argv[++i];
        } else if (strcmp(a, "--method") == 0 && i + 1 < argc) {
            opts->method = argv[++i];
        } else if (strcmp(a, "--ip") == 0 && i + 1 < argc) {
            opts->ip = argv[++i];
        } else if (strcmp(a, "--host") == 0 && i + 1 < argc) {
            opts->host = argv[++i];
        } else if (strcmp(a, "--allow-override") == 0 && i + 1 < argc) {
            opts->allow_override = argv[++i];
        } else if (strcmp(a, "--allow-override-list") == 0 && i + 1 < argc) {
            opts->allow_override_list = argv[++i];
        } else if (strcmp(a, "--auth-env") == 0 && i + 1 < argc) {
            opts->auth_env = argv[++i];
        } else if (strcmp(a, "--auth-file") == 0 && i + 1 < argc) {
            opts->auth_file = argv[++i];
        } else if (strcmp(a, "--header") == 0 && i + 1 < argc) {
            if (opts->header_count >= EXPLAIN_MAX_HEADERS) {
                fprintf(stderr, "error: too many --header options (max %d)\n", EXPLAIN_MAX_HEADERS);
                return -1;
            }
            opts->headers[opts->header_count++] = argv[++i];
        } else if (strcmp(a, "--env") == 0 && i + 1 < argc) {
            if (opts->env_count >= EXPLAIN_MAX_ENVS) {
                fprintf(stderr, "error: too many --env options (max %d)\n", EXPLAIN_MAX_ENVS);
                return -1;
            }
            opts->envs[opts->env_count++] = argv[++i];
        } else if (strcmp(a, "--format") == 0 && i + 1 < argc) {
            const char *fmt = argv[++i];
            if (strcasecmp(fmt, "json") == 0)
                opts->json_output = 1;
            else if (strcasecmp(fmt, "text") == 0)
                opts->json_output = 0;
            else {
                fprintf(stderr, "error: unsupported --format '%s' (expected text or json)\n", fmt);
                return -1;
            }
        } else if (strncmp(a, "--format=", 9) == 0) {
            const char *fmt = a + 9;
            if (strcasecmp(fmt, "json") == 0)
                opts->json_output = 1;
            else if (strcasecmp(fmt, "text") == 0)
                opts->json_output = 0;
            else {
                fprintf(stderr, "error: unsupported --format '%s' (expected text or json)\n", fmt);
                return -1;
            }
        } else if (strcmp(a, "--expect-status") == 0 && i + 1 < argc) {
            char *ep = NULL;
            long v = strtol(argv[++i], &ep, 10);
            if (!ep || *ep != '\0' || v < 100 || v > 599) {
                fprintf(stderr, "error: invalid --expect-status value\n");
                return -1;
            }
            opts->has_expect_status = 1;
            opts->expect_status = (int)v;
        } else if (strcmp(a, "--expect-location") == 0 && i + 1 < argc) {
            opts->expect_location = argv[++i];
        } else if (strcmp(a, "--expect-uri") == 0 && i + 1 < argc) {
            opts->expect_uri = argv[++i];
        } else if (strcmp(a, "--expect-header") == 0 && i + 1 < argc) {
            if (opts->expect_header_count >= EXPLAIN_MAX_EXPECT_HEADERS) {
                fprintf(stderr, "error: too many --expect-header options (max %d)\n",
                        EXPLAIN_MAX_EXPECT_HEADERS);
                return -1;
            }
            opts->expect_headers[opts->expect_header_count++] = argv[++i];
        } else {
            fprintf(stderr, "error: unknown or incomplete option '%s'\n", a);
            return -1;
        }
    }

    if (!opts->root_arg || !opts->root_arg[0]) {
        fprintf(stderr, "error: --root <dir> is required\n");
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    explain_opts_t opts;
    int early_exit = 0;
    if (parse_args(argc, argv, &opts, &early_exit) != 0) {
        print_usage();
        return 1;
    }
    if (early_exit)
        return 0;

    /* Security gate: refuse to run as root unless explicitly overridden */
    if (!opts.allow_root && geteuid() == 0) {
        fprintf(stderr,
                "litehttpd-explain: refusing to run as root (uid 0); run as an unprivileged "
                "user or pass --allow-root\n");
        return 1;
    }

    /* Fail closed on Rust core ABI mismatch */
    if (lht_rs_abi_version() != LHT_RS_ABI_VERSION) {
        fprintf(stderr, "litehttpd-explain: Rust core ABI mismatch\n");
        return 1;
    }

    explain_report_t *rep = (explain_report_t *)calloc(1, sizeof(*rep));
    if (!rep) {
        fprintf(stderr, "litehttpd-explain: out of memory\n");
        return 1;
    }

    if (!realpath(opts.root_arg, rep->real_root)) {
        fprintf(stderr, "litehttpd-explain: invalid --root '%s': %s\n", opts.root_arg,
                strerror(errno));
        free(rep);
        return 1;
    }
    struct stat rst;
    if (stat(rep->real_root, &rst) != 0 || !S_ISDIR(rst.st_mode)) {
        fprintf(stderr, "litehttpd-explain: --root '%s' is not a directory\n", rep->real_root);
        free(rep);
        return 1;
    }

    /* Split --uri into path and query string */
    const char *qmark = strchr(opts.uri_arg, '?');
    if (qmark) {
        size_t plen = (size_t)(qmark - opts.uri_arg);
        if (plen >= sizeof(rep->initial_uri))
            plen = sizeof(rep->initial_uri) - 1;
        memcpy(rep->initial_uri, opts.uri_arg, plen);
        rep->initial_uri[plen] = '\0';
        snprintf(rep->initial_qs, sizeof(rep->initial_qs), "%s", qmark + 1);
    } else {
        snprintf(rep->initial_uri, sizeof(rep->initial_uri), "%s", opts.uri_arg);
        rep->initial_qs[0] = '\0';
    }
    if (rep->initial_uri[0] != '/') {
        fprintf(stderr, "litehttpd-explain: --uri must start with '/'\n");
        free(rep);
        return 1;
    }

    if (compute_target_dir(rep->real_root, rep->initial_uri, rep->target_dir,
                           sizeof(rep->target_dir), rep->scratch_path,
                           sizeof(rep->scratch_path)) != 0) {
        fprintf(stderr, "litehttpd-explain: invalid or unsafe --uri '%s'\n", rep->initial_uri);
        free(rep);
        return 1;
    }

    if (opts.vhroot_arg)
        setenv("HTACCESS_VHROOT", opts.vhroot_arg, 1);
    if (opts.auth_allowed_dirs)
        setenv("LITEHTTPD_AUTH_ALLOWED_DIRS", opts.auth_allowed_dirs, 1);

    explain_session_t *es = explain_session_create();
    if (!es) {
        free(rep);
        return 1;
    }
    lsi_session_t *session = explain_session_handle(es);

    explain_session_set_doc_root(es, rep->real_root);
    explain_session_set_uri(es, rep->initial_uri);
    explain_session_set_query_string(es, rep->initial_qs);
    explain_session_set_method(es, opts.method);
    explain_session_set_client_ip(es, opts.ip);
    explain_session_add_req_header(es, "Host", opts.host);
    explain_session_set_https(es, opts.https);

    for (int i = 0; i < opts.header_count; i++) {
        const char *h = opts.headers[i];
        const char *colon = strchr(h, ':');
        if (!colon || colon == h) {
            fprintf(stderr, "litehttpd-explain: invalid --header '%s' (expected 'Name: Value')\n",
                    h);
            explain_session_destroy(es);
            free(rep);
            return 1;
        }
        size_t nlen = (size_t)(colon - h);
        char hname[128];
        if (nlen >= sizeof(hname))
            nlen = sizeof(hname) - 1;
        memcpy(hname, h, nlen);
        hname[nlen] = '\0';
        const char *val = colon + 1;
        while (*val == ' ' || *val == '\t')
            val++;
        explain_session_add_req_header(es, hname, val);
    }

    if (opts.auth_env) {
        const char *av = getenv(opts.auth_env);
        if (!av || !av[0]) {
            fprintf(stderr, "litehttpd-explain: --auth-env '%s' is unset or empty\n",
                    opts.auth_env);
            explain_session_destroy(es);
            free(rep);
            return 1;
        }
        explain_session_set_auth_header(es, av);
    }

    if (opts.auth_file) {
        if (read_auth_file(opts.auth_file, rep->auth_buf, sizeof(rep->auth_buf)) != 0) {
            fprintf(stderr, "litehttpd-explain: cannot read --auth-file '%s'\n", opts.auth_file);
            secure_zero(rep->auth_buf, sizeof(rep->auth_buf));
            explain_session_destroy(es);
            free(rep);
            return 1;
        }
        explain_session_set_auth_header(es, rep->auth_buf);
        secure_zero(rep->auth_buf, sizeof(rep->auth_buf));
    }

    for (int i = 0; i < opts.env_count; i++) {
        const char *e = opts.envs[i];
        const char *eq = strchr(e, '=');
        if (!eq || eq == e) {
            fprintf(stderr, "litehttpd-explain: invalid --env '%s' (expected 'KEY=VALUE')\n", e);
            explain_session_destroy(es);
            free(rep);
            return 1;
        }
        size_t klen = (size_t)(eq - e);
        char kbuf[128];
        if (klen >= sizeof(kbuf))
            klen = sizeof(kbuf) - 1;
        memcpy(kbuf, e, klen);
        kbuf[klen] = '\0';
        explain_session_set_env_var(es, kbuf, eq + 1);
    }

    if (opts.allow_override)
        explain_session_set_env_var(es, "HTACCESS_ALLOW_OVERRIDE", opts.allow_override);
    if (opts.allow_override_list)
        explain_session_set_env_var(es, "HTACCESS_ALLOW_OVERRIDE_LIST", opts.allow_override_list);

    htaccess_cache_init(128);

    /* Stage 1: dirwalk (traced) */
    int walk_err = 0;
    htaccess_directive_t *dirs = htaccess_dirwalk_traced(session, rep->real_root, rep->target_dir,
                                                         &walk_err, &rep->walk_trace);
    if (walk_err != 0) {
        lsi_session_set_status(session, 500);
        record_event(rep, "dirwalk", 0, "htaccess_dirwalk", "ERROR", "exact",
                     "fatal dirwalk / permissions / AllowOverrideList error -> HTTP 500");
        goto emit_output;
    }

    if (!dirs) {
        record_event(rep, "dirwalk", 0, "htaccess_dirwalk", "MISS", "exact",
                     "no active directives in scope");
        goto emit_output;
    }

    /* Stage 2: options */
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_OPTIONS) {
            exec_options(session, d);
            if (d->data.options.indexes != 0)
                rep->indexes_state = d->data.options.indexes;
            char detail[128];
            snprintf(detail, sizeof(detail), "indexes=%d follow_symlinks=%d",
                     d->data.options.indexes, d->data.options.follow_symlinks);
            record_event(rep, "options", d->line_number, "Options", "HIT", "exact", detail);
        }
    }

    /* Stage 3: env + RequestHeader + SecRuleEngine */
    exec_modsec_bridge(session, dirs);
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_SETENV) {
            exec_setenv(session, d);
            char detail[256];
            snprintf(detail, sizeof(detail), "%s=%s", d->name ? d->name : "",
                     d->value ? d->value : "");
            record_event(rep, "env", d->line_number, "SetEnv", "HIT", "exact", detail);
        } else if (d->type == DIR_SETENVIF || d->type == DIR_SETENVIF_NOCASE) {
            exec_setenvif(session, d);
            record_event(rep, "env", d->line_number,
                         d->type == DIR_SETENVIF_NOCASE ? "SetEnvIfNoCase" : "SetEnvIf", "HIT",
                         "exact", d->name ? d->name : "");
        } else if (d->type == DIR_BROWSER_MATCH) {
            exec_browser_match(session, d);
            record_event(rep, "env", d->line_number, "BrowserMatch", "HIT", "exact",
                         d->name ? d->name : "");
        } else if (d->type == DIR_REQUEST_HEADER_SET || d->type == DIR_REQUEST_HEADER_UNSET) {
            exec_request_header(session, d);
            record_event(rep, "env", d->line_number, "RequestHeader", "HIT", "exact",
                         d->name ? d->name : "");
        }
    }

    /* Stage 4: conditionals (<If>/<ElseIf>/<Else> request phase) */
    for (const htaccess_directive_t *d = dirs; d;) {
        if (d->type == DIR_IF) {
            if (run_if_chain_request(session, &d, rep)) {
                apply_error_and_always_headers(session, dirs, rep);
                goto emit_output;
            }
        } else {
            d = d->next;
        }
    }

    /* Stage 5 & 6: scopes (<Files>, <FilesMatch>, <Limit>, <LimitExcept>, <If>) + authz */
    auth_cfg_t top_auth_cfg;
    auth_collect_config(dirs, NULL, &top_auth_cfg);
    const char *filename = extract_filename(explain_session_get_uri(es));
    int denied = 0;

    for (const htaccess_directive_t *d = dirs; d && !denied;) {
        if (d->type == DIR_FILES) {
            int matched = (d->name && fnmatch(d->name, filename, 0) == 0);
            record_event(rep, "scopes", d->line_number, "<Files>", matched ? "HIT" : "MISS",
                         "exact", d->name ? d->name : "");
            if (matched && container_acl_denies(d->data.files.children, session, opts.ip,
                                                &top_auth_cfg, rep, "<Files>"))
                denied = 1;
            d = d->next;
        } else if (d->type == DIR_FILES_MATCH) {
            int matched = (d->data.files_match.pattern &&
                           fm_regex_matches(d->data.files_match.pattern, filename) == 1);
            record_event(rep, "scopes", d->line_number, "<FilesMatch>", matched ? "HIT" : "MISS",
                         "exact", d->data.files_match.pattern ? d->data.files_match.pattern : "");
            if (matched && container_acl_denies(d->data.files_match.children, session, opts.ip,
                                                &top_auth_cfg, rep, "<FilesMatch>"))
                denied = 1;
            d = d->next;
        } else if (d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) {
            int matched = limit_should_exec(d, opts.method);
            const char *tag = (d->type == DIR_LIMIT) ? "<Limit>" : "<LimitExcept>";
            record_event(rep, "scopes", d->line_number, tag, matched ? "HIT" : "MISS", "exact",
                         d->data.limit.methods ? d->data.limit.methods : "");
            if (matched && container_acl_denies(d->data.limit.children, session, opts.ip,
                                                &top_auth_cfg, rep, tag))
                denied = 1;
            d = d->next;
        } else if (d->type == DIR_IF) {
            int branch_taken = 0;
            do {
                if (!branch_taken) {
                    int cond =
                        (d->type == DIR_ELSE)
                            ? 1
                            : (eval_expr(session, (const expr_node_t *)d->data.if_block.condition) >
                               0);
                    if (cond) {
                        branch_taken = 1;
                        if (container_acl_denies(d->data.if_block.children, session, opts.ip,
                                                 &top_auth_cfg, rep, "<If>"))
                            denied = 1;
                    }
                }
                d = d->next;
            } while (d && !denied && (d->type == DIR_ELSEIF || d->type == DIR_ELSE));
        } else {
            d = d->next;
        }
    }

    if (!denied && eval_scope_acl_and_auth(session, dirs, opts.ip, NULL, rep, "directory"))
        denied = 1;

    if (denied) {
        apply_error_and_always_headers(session, dirs, rep);
        goto emit_output;
    }

    /* Stage 7: redirect (Redirect / RedirectPermanent / RedirectTemp / RedirectMatch) */
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_REDIRECT) {
            if (exec_redirect(session, d) > 0) {
                char detail[256];
                snprintf(detail, sizeof(detail), "%s -> HTTP %d %s", d->name ? d->name : "",
                         lsi_session_get_status(session),
                         explain_session_get_location(es) ? explain_session_get_location(es) : "");
                record_event(rep, "redirect", d->line_number,
                             d->directive_name ? d->directive_name : "Redirect", "HIT", "exact",
                             detail);
                apply_error_and_always_headers(session, dirs, rep);
                goto emit_output;
            }
        } else if (d->type == DIR_REDIRECT_MATCH) {
            if (exec_redirect_match(session, d) > 0) {
                char detail[256];
                snprintf(detail, sizeof(detail), "%s -> HTTP %d %s",
                         d->data.redirect.pattern ? d->data.redirect.pattern : "",
                         lsi_session_get_status(session),
                         explain_session_get_location(es) ? explain_session_get_location(es) : "");
                record_event(rep, "redirect", d->line_number, "RedirectMatch", "HIT", "exact",
                             detail);
                apply_error_and_always_headers(session, dirs, rep);
                goto emit_output;
            }
        }
    }

    /* Stage 8: rewrite (real rewrite_native_exec) */
    {
        int rewrite_on = 0;
        const char *rewrite_base = NULL;
        for (const htaccess_directive_t *d = dirs; d; d = d->next) {
            if (d->type == DIR_REWRITE_ENGINE && d->name)
                rewrite_on = (strcasecmp(d->name, "On") == 0);
            else if (d->type == DIR_REWRITE_BASE && d->value)
                rewrite_base = d->value;
        }
        if (rewrite_on) {
            int rw_rc = rewrite_native_exec(session, dirs, rewrite_base);
            if (rw_rc >= 300 && rw_rc < 400) {
                char detail[256];
                snprintf(detail, sizeof(detail), "RewriteRule [R=%d] -> %s", rw_rc,
                         explain_session_get_location(es) ? explain_session_get_location(es) : "");
                record_event(rep, "rewrite", 0, "RewriteRule", "HIT", "exact", detail);
                apply_error_and_always_headers(session, dirs, rep);
                goto emit_output;
            }
            if (rw_rc == 403 || rw_rc == 410) {
                lsi_session_set_status(session, rw_rc);
                char detail[128];
                snprintf(detail, sizeof(detail), "RewriteRule [%c] -> HTTP %d",
                         rw_rc == 403 ? 'F' : 'G', rw_rc);
                record_event(rep, "rewrite", 0, "RewriteRule", "DENIED", "exact", detail);
                apply_error_and_always_headers(session, dirs, rep);
                goto emit_output;
            }
            if (rw_rc == 1) {
                char detail[256];
                snprintf(detail, sizeof(detail), "internal rewrite -> %s%s%s",
                         explain_session_get_uri(es),
                         explain_session_get_query_string(es)[0] ? "?" : "",
                         explain_session_get_query_string(es));
                record_event(rep, "rewrite", 0, "RewriteRule", "HIT", "exact", detail);
                filename = extract_filename(explain_session_get_uri(es));
            }
        }
    }

    /* Stage 9: defense (simulated — SHM counters & cookies unavailable offline) */
    inspect_defense_stage(session, dirs, explain_session_get_uri(es), rep);

    /* Stage 10: response (DirectoryIndex, FallbackResource, PHP, MIME, Expires, Cache, Header) */
    {
        /* DirectoryIndex / Options -Indexes check when URI resolves to a directory */
        int fn_len = snprintf(rep->scratch_path, sizeof(rep->scratch_path), "%s%s", rep->real_root,
                              explain_session_get_uri(es));
        struct stat fst;
        int is_dir_req = (fn_len > 0 && fn_len < (int)sizeof(rep->scratch_path) &&
                          stat(rep->scratch_path, &fst) == 0 && S_ISDIR(fst.st_mode));
        int file_exists = (fn_len > 0 && fn_len < (int)sizeof(rep->scratch_path) &&
                           stat(rep->scratch_path, &fst) == 0);

        if (is_dir_req) {
            int idx_found = 0;
            for (const htaccess_directive_t *d = dirs; d; d = d->next) {
                if (d->type == DIR_DIRECTORY_INDEX) {
                    if (exec_directory_index(session, d, rep->scratch_path) == 1) {
                        idx_found = 1;
                        record_event(rep, "response", d->line_number, "DirectoryIndex", "HIT",
                                     "exact", explain_session_get_uri(es));
                        filename = extract_filename(explain_session_get_uri(es));
                        break;
                    }
                }
            }
            if (!idx_found && rep->indexes_state == -1) {
                lsi_session_set_status(session, 403);
                record_event(rep, "options", 0, "Options -Indexes", "DENIED", "exact",
                             "directory listing disabled and no index file found -> HTTP 403");
                apply_error_and_always_headers(session, dirs, rep);
                goto emit_output;
            }
        } else if (!file_exists) {
            const htaccess_directive_t *fb = NULL;
            for (const htaccess_directive_t *d = dirs; d; d = d->next) {
                if (d->type == DIR_FALLBACK_RESOURCE)
                    fb = d;
            }
            if (fb && fb->value && strcasecmp(fb->value, "disabled") != 0 && fb->value[0] == '/') {
                lsi_session_set_uri_internal(session, fb->value, (int)strlen(fb->value));
                record_event(rep, "response", fb->line_number, "FallbackResource", "HIT", "exact",
                             fb->value);
                filename = extract_filename(explain_session_get_uri(es));
            }
        }

        for (const htaccess_directive_t *d = dirs; d;) {
            if (d->type == DIR_IF) {
                run_if_chain_response(session, &d, filename, rep);
                continue;
            }
            switch (d->type) {
            case DIR_PHP_VALUE:
                exec_php_value(session, d);
                record_event(rep, "response", d->line_number, "php_value", "HIT", "exact",
                             d->name ? d->name : "");
                break;
            case DIR_PHP_FLAG:
                exec_php_flag(session, d);
                record_event(rep, "response", d->line_number, "php_flag", "HIT", "exact",
                             d->name ? d->name : "");
                break;
            case DIR_PHP_ADMIN_VALUE:
                exec_php_admin_value(session, d);
                record_event(rep, "response", d->line_number, "php_admin_value", "HIT", "exact",
                             d->name ? d->name : "");
                break;
            case DIR_PHP_ADMIN_FLAG:
                exec_php_admin_flag(session, d);
                record_event(rep, "response", d->line_number, "php_admin_flag", "HIT", "exact",
                             d->name ? d->name : "");
                break;
            case DIR_ADD_TYPE:
                exec_add_type(session, d, filename);
                break;
            case DIR_FORCE_TYPE:
                exec_force_type(session, d);
                record_event(rep, "response", d->line_number, "ForceType", "HIT", "exact",
                             d->value ? d->value : "");
                break;
            case DIR_DEFAULT_TYPE:
                if (d->value && !explain_session_get_content_type(es))
                    lsi_session_set_resp_content_type(session, d->value, (int)strlen(d->value));
                break;
            case DIR_ADD_ENCODING:
                exec_add_encoding(session, d, filename);
                break;
            case DIR_ADD_CHARSET:
                exec_add_charset(session, d, filename);
                break;
            case DIR_ADD_DEFAULT_CHARSET:
                if (d->value && strcasecmp(d->value, "Off") != 0) {
                    const char *ct = explain_session_get_content_type(es);
                    if (ct && strncasecmp(ct, "text/", 5) == 0 && !strcasestr(ct, "charset=")) {
                        char cbuf[256];
                        int n = snprintf(cbuf, sizeof(cbuf), "%s; charset=%s", ct, d->value);
                        if (n > 0 && n < (int)sizeof(cbuf))
                            lsi_session_set_resp_content_type(session, cbuf, n);
                    }
                }
                break;
            case DIR_FILES:
                if (d->name && fnmatch(d->name, filename, 0) == 0) {
                    for (const htaccess_directive_t *c = d->data.files.children; c; c = c->next) {
                        if (is_header_any_type(c->type))
                            exec_header(session, c);
                        else if (c->type == DIR_FORCE_TYPE)
                            exec_force_type(session, c);
                        else if (c->type == DIR_ADD_TYPE)
                            exec_add_type(session, c, filename);
                    }
                }
                break;
            case DIR_FILES_MATCH:
                (void)exec_files_match(session, d, filename);
                break;
            case DIR_ESI_ENABLE:
                if (d->value && strcasecmp(d->value, "On") == 0)
                    record_event(rep, "response", d->line_number, "EsiEnable", "HIT", "exact",
                                 "ESI enabled");
                break;
            default:
                if (is_header_any_type(d->type)) {
                    exec_header(session, d);
                    record_event(rep, "response", d->line_number, "Header", "HIT", "exact",
                                 d->name ? d->name : "");
                }
                break;
            }
            d = d->next;
        }

        const char *ct = explain_session_get_content_type(es);
        exec_expires(session, dirs, ct ? ct : "text/html");
        exec_cache_bridge(session, dirs);
    }

emit_output:;
    int exit_code = run_assertions(&opts, es, rep);
    if (opts.json_output)
        print_json_report(&opts, es, rep);
    else
        print_text_report(&opts, es, rep);

    if (dirs)
        htaccess_directives_free(dirs);
    fm_regex_cache_cleanup();
    htre_thread_cleanup();
    auth_cache_clear();
    auth_group_cache_clear();
    htaccess_cache_destroy();
    explain_session_destroy(es);
    free(rep);
    return exit_code;
}
