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
#include "htaccess_exec_aipolicy.h"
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
#include "htaccess_exec_verified_bot.h"
#include "htaccess_explain.h"
#include "htaccess_expr.h"
#include "htaccess_policy_integrity.h"
#include "htaccess_regex.h"
#include "htaccess_req_ctx.h"
#include "htaccess_rewrite_native.h"
#include "litehttpd_rs.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#ifndef LITEHTTPD_VERSION_STR
#define LITEHTTPD_VERSION_STR "3.4.0"
#endif

#define EXPLAIN_MAX_STAGE_EVENTS 512
#define EXPLAIN_MAX_HEADERS 64
#define EXPLAIN_MAX_ENVS 64
#define EXPLAIN_MAX_EXPECT_HEADERS 32
#define EXPLAIN_MAX_ASSERT_RESULTS 64
#define EXPLAIN_MAX_SENSITIVE_HDRS 64
#define EXPLAIN_MAX_REDACT_SECRETS 64

typedef struct {
    char stage[24];
    int line_number;
    char directive[64];
    char outcome[16];  /* HIT, MISS, SKIPPED, DENIED, SIMULATED, ERROR */
    char fidelity[16]; /* exact, simulated, enterprise-only */
    char detail[256];
    char parity_case[24];
    char apache_equiv[96];
    char parity_note[192];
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
    const char *ua;
    const char *allow_override;
    const char *allow_override_list;
    const char *policy_signing;
    const char *policy_domain;
    const char *policy_pubkey;
    const char *policy_manifest;
    const char *on_policy_error;
    const char *bot_bundle;
    const char *trusted_proxies;
    int64_t bot_now;
    uint32_t sim_http_fails;
    uint32_t sim_challenge_fails;
    uint8_t sim_pow_cleared;
    int host_explicit;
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
    const char *expect_verified_bot;
    int has_expect_bot_score_min;
    int expect_bot_score_min;
    int has_expect_bot_score_max;
    int expect_bot_score_max;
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
    int rewrite_esi_annotated;
    vb_eval_t vb_eval;
    ai_policy_eval_t ai_eval;
    int ai_self_responded;
    char sensitive_hdrs[EXPLAIN_MAX_SENSITIVE_HDRS][65];
    int sensitive_hdr_count;
    char *redact_secrets[EXPLAIN_MAX_REDACT_SECRETS];
    int redact_secret_count;
    char edge_auth_vary_hdr[65];
    char edge_auth_jwt_hdr[65];
    char real_root[PATH_MAX];
    char target_dir[PATH_MAX];
    char scratch_path[PATH_MAX];
    char auth_buf[2048];
    char initial_uri[2048];
    char initial_qs[2048];
} explain_report_t;

static void secure_zero(void *p, size_t n);

static void add_sensitive_header(explain_report_t *rep, const char *name)
{
    if (!rep || !name || !name[0])
        return;
    size_t len = strlen(name);
    if (len == 0 || len > 64u)
        return;
    for (int i = 0; i < rep->sensitive_hdr_count; i++) {
        if (strcasecmp(rep->sensitive_hdrs[i], name) == 0)
            return;
    }
    if (rep->sensitive_hdr_count >= EXPLAIN_MAX_SENSITIVE_HDRS)
        return;
    memcpy(rep->sensitive_hdrs[rep->sensitive_hdr_count], name, len + 1u);
    rep->sensitive_hdr_count++;
}

static int is_sensitive_header(const explain_report_t *rep, const char *name)
{
    if (!name || !name[0])
        return 0;
    if (strcasecmp(name, "Authorization") == 0 || strcasecmp(name, "Proxy-Authorization") == 0 ||
        strcasecmp(name, "X-API-Key") == 0 || strcasecmp(name, "Cookie") == 0 ||
        strcasecmp(name, "Set-Cookie") == 0)
        return 1;
    if (!rep)
        return 0;
    for (int i = 0; i < rep->sensitive_hdr_count; i++) {
        if (strcasecmp(rep->sensitive_hdrs[i], name) == 0)
            return 1;
    }
    return 0;
}

static int is_sensitive_env_name(const explain_report_t *rep, const char *env_name)
{
    if (!env_name || strncasecmp(env_name, "HTTP_", 5) != 0)
        return 0;
    const char *rest = env_name + 5;
    size_t rlen = strlen(rest);
    if (rlen == 0 || rlen > 64u)
        return 0;
    char hdr[65];
    for (size_t i = 0; i < rlen; i++)
        hdr[i] = (rest[i] == '_') ? '-' : rest[i];
    hdr[rlen] = '\0';
    return is_sensitive_header(rep, hdr);
}

static void add_redact_secret(explain_report_t *rep, const char *val)
{
    if (!rep || !val)
        return;
    size_t len = strlen(val);
    if (len < 4u)
        return;
    for (int i = 0; i < rep->redact_secret_count; i++) {
        if (rep->redact_secrets[i] && strcmp(rep->redact_secrets[i], val) == 0)
            return;
    }
    if (rep->redact_secret_count >= EXPLAIN_MAX_REDACT_SECRETS)
        return;
    char *dup = (char *)malloc(len + 1u);
    if (!dup)
        return;
    memcpy(dup, val, len + 1u);
    rep->redact_secrets[rep->redact_secret_count++] = dup;
}

static void free_redact_secrets(explain_report_t *rep)
{
    if (!rep)
        return;
    for (int i = 0; i < rep->redact_secret_count; i++) {
        if (rep->redact_secrets[i]) {
            secure_zero(rep->redact_secrets[i], strlen(rep->redact_secrets[i]));
            free(rep->redact_secrets[i]);
            rep->redact_secrets[i] = NULL;
        }
    }
    rep->redact_secret_count = 0;
}

static void snapshot_redact_secrets(explain_report_t *rep, const explain_session_t *es)
{
    if (!rep || !es)
        return;
    for (const explain_kv_t *kv = explain_session_req_headers(es); kv; kv = kv->next) {
        if (!kv->name || !kv->value || !is_sensitive_header(rep, kv->name))
            continue;
        add_redact_secret(rep, kv->value);
        const char *v = kv->value;
        while (*v == ' ' || *v == '\t')
            v++;
        if (strncasecmp(v, "Basic ", 6) == 0) {
            v += 6;
            while (*v == ' ' || *v == '\t')
                v++;
            add_redact_secret(rep, v);
        } else if (strncasecmp(v, "Bearer ", 7) == 0) {
            v += 7;
            while (*v == ' ' || *v == '\t')
                v++;
            add_redact_secret(rep, v);
        } else if (strncasecmp(v, "ApiKey ", 7) == 0) {
            v += 7;
            while (*v == ' ' || *v == '\t')
                v++;
            add_redact_secret(rep, v);
        }
    }
}

static void collect_sensitive_headers_rec(explain_report_t *rep, const htaccess_directive_t *list,
                                          int depth)
{
    if (!rep || !list || depth > 32)
        return;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (d->type == DIR_EDGE_API_KEY_HEADER && d->value &&
            strcmp(d->value, "__invalid__") != 0 && strcasecmp(d->value, "default") != 0) {
            add_sensitive_header(rep, d->value);
        } else if (d->type == DIR_EDGE_JWT_VERIFY && d->value &&
                   strcmp(d->value, "__invalid__") != 0) {
            const char *p = d->value;
            while ((p = strstr(p, "header=")) != NULL) {
                if (p != d->value && p[-1] != ' ' && p[-1] != '\t') {
                    p += 7;
                    continue;
                }
                const char *s = p + 7;
                const char *e = s;
                while (*e && *e != ' ' && *e != '\t')
                    e++;
                size_t hlen = (size_t)(e - s);
                if (hlen > 0 && hlen <= 64u) {
                    char hbuf[65];
                    memcpy(hbuf, s, hlen);
                    hbuf[hlen] = '\0';
                    add_sensitive_header(rep, hbuf);
                }
                p = e;
            }
        }
        switch (d->type) {
        case DIR_IFMODULE:
            collect_sensitive_headers_rec(rep, d->data.ifmodule.children, depth + 1);
            break;
        case DIR_FILES:
            collect_sensitive_headers_rec(rep, d->data.files.children, depth + 1);
            break;
        case DIR_FILES_MATCH:
            collect_sensitive_headers_rec(rep, d->data.files_match.children, depth + 1);
            break;
        case DIR_LIMIT:
        case DIR_LIMIT_EXCEPT:
            collect_sensitive_headers_rec(rep, d->data.limit.children, depth + 1);
            break;
        case DIR_IF:
        case DIR_ELSEIF:
        case DIR_ELSE:
            collect_sensitive_headers_rec(rep, d->data.if_block.children, depth + 1);
            break;
        default:
            break;
        }
    }
}

static void set_event_parity(explain_stage_event_t *ev, const char *pcase, const char *apache_eq,
                             const char *pnote)
{
    if (!ev || !pcase || !pcase[0])
        return;
    snprintf(ev->parity_case, sizeof(ev->parity_case), "%s", pcase);
    snprintf(ev->apache_equiv, sizeof(ev->apache_equiv), "%s", apache_eq ? apache_eq : "");
    snprintf(ev->parity_note, sizeof(ev->parity_note), "%s", pnote ? pnote : "");
}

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

static void record_event_parity(explain_report_t *rep, const char *stage, int line_number,
                                const char *directive, const char *outcome, const char *fidelity,
                                const char *detail, const char *pcase, const char *apache_eq,
                                const char *pnote)
{
    int before = rep ? rep->event_count : 0;
    record_event(rep, stage, line_number, directive, outcome, fidelity, detail);
    if (rep && rep->event_count > before)
        set_event_parity(&rep->events[rep->event_count - 1], pcase, apache_eq, pnote);
}

static void maybe_annotate_authz_parity(explain_report_t *rep, int status,
                                        lht_authz_reason_t reason)
{
    if (!rep || rep->event_count <= 0 || status != 403)
        return;
    explain_stage_event_t *ev = &rep->events[rep->event_count - 1];
    if (reason == LHT_AUTHZ_REASON_GROUP_DENIED) {
        set_event_parity(ev, "AUTH-08", "Apache 2.4 returns HTTP 401 (re-prompts credentials)",
                         "Intentional divergence (RFC 9110 §15.5.4, 403 Forbidden): returns HTTP "
                         "403 after valid Basic Auth when authorization fails, preventing "
                         "credential re-prompt loops.");
    } else if (reason == LHT_AUTHZ_REASON_NOT_EXPR_NEUTRAL) {
        set_event_parity(ev, "AUTH-13",
                         "Apache 2.4 returns HTTP 500 (invalid standalone Require not)",
                         "Intentional divergence: 3-state AUTHZ_NEUTRAL evaluates to fail-closed "
                         "HTTP 403.");
    }
}

static void record_request_header_event(explain_report_t *rep, const htaccess_directive_t *d,
                                        const char *scope_label)
{
    if (!rep || !d)
        return;
    const char *hname = d->name ? d->name : "";
    char detail[256];
    if (d->type == DIR_REQUEST_HEADER_UNSET) {
        if (scope_label && scope_label[0])
            snprintf(detail, sizeof(detail), "%s: RequestHeader unset %s", scope_label, hname);
        else
            snprintf(detail, sizeof(detail), "RequestHeader unset %s", hname);
        record_event_parity(
            rep, "env", d->line_number, "RequestHeader", "HIT", "exact", detail, "HDR-05",
            "Apache 2.4 removes the request header key completely",
            "Intentional divergence: stock OLS lsi_api_t lacks remove_req_header(); OLS clears "
            "the header value to empty string so client input never leaks (offline simulator "
            "removes key).");
    } else {
        if (scope_label && scope_label[0])
            snprintf(detail, sizeof(detail), "%s: RequestHeader set %s", scope_label, hname);
        else
            snprintf(detail, sizeof(detail), "%s", hname);
        record_event(rep, "env", d->line_number, "RequestHeader", "HIT", "exact", detail);
    }
}

static void maybe_annotate_redirect_frag(explain_report_t *rep, const htaccess_directive_t *d,
                                         int had_qs)
{
    if (!rep || rep->event_count <= 0 || !d || !had_qs || !d->value)
        return;
    if (strchr(d->value, '#') != NULL && strchr(d->value, '?') == NULL) {
        set_event_parity(&rep->events[rep->event_count - 1], "REDIRECT-FRAG",
                         "Apache 2.4 mod_alias appends ?query after #fragment",
                         "Intentional RFC 3986 normalization: LiteHTTPD inserts ?query before "
                         "#fragment.");
    }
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
        "  --ua <user-agent>           User-Agent request header shorthand\n"
        "  --https                     Simulate HTTPS (HTTPS=on, SERVER_PORT=443)\n"
        "  --header \"Name: Value\"      Add request header (repeatable)\n"
        "  --auth-env <VAR>            Read Authorization header from process env var\n"
        "  --auth-file <path>          Read single-line Authorization header from file\n"
        "  --env \"KEY=VALUE\"           Pre-set request environment variable (repeatable)\n"
        "  --allow-override <spec>     Simulate AllowOverride (e.g. None, AuthConfig)\n"
        "  --allow-override-list <sp>  Simulate AllowOverrideList (e.g. \"Header SetEnv\")\n\n"
        "Policy integrity options:\n"
        "  --policy-signing <mode>     off | verify | enforce-root\n"
        "  --policy-domain <domain>    Expected LHTSIG-V1 signing domain\n"
        "  --policy-pubkey <path>      Read-only trusted Ed25519 keyring path\n"
        "  --policy-manifest <path>    Optional read-only policy manifest path\n"
        "  --on-policy-error <mode>    fail-closed | last-known-good\n\n"
        "Verified bot & BOT_SCORE options:\n"
        "  --bot-bundle <path>         Read-only verified-bots.conf trust bundle path\n"
        "  --bot-now <unix_ts>         Deterministic Unix timestamp for RFC 9421 verify\n"
        "  --trusted-proxies <cidrs>   Trusted proxy CIDRs for X-Forwarded-For peeling\n"
        "  --sim-http-fails <N>        Simulate SHM HTTP 401/403/404 burst count\n"
        "  --sim-challenge-fails <N>   Simulate SHM challenge failure count\n"
        "  --sim-pow-cleared           Simulate valid PoW/ALTCHA clearance cookie\n\n"
        "Output & CI assertion options:\n"
        "  --format text|json          Output format (default: text)\n"
        "  --expect-status <code>      Assert final HTTP status code\n"
        "  --expect-header \"K[: V]\"    Assert response header presence or value (repeatable)\n"
        "  --expect-location <url>     Assert Location header exact value\n"
        "  --expect-uri <path>         Assert final URI after rewrites/dirindex/fallback\n"
        "  --expect-verified-bot <id>  Assert verified bot id (or 'none' for unverified)\n"
        "  --expect-bot-score-min <N>  Assert BOT_SCORE >= N (0..100)\n"
        "  --expect-bot-score-max <N>  Assert BOT_SCORE <= N (0..100)\n"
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
        lht_authz_reason_t reason = exec_require_last_reason();
        if (rc == LSI_ERROR) {
            int st = lsi_session_get_status(session);
            snprintf(detail, sizeof(detail), "%s: Require/Auth denied (HTTP %d)", scope_label, st);
            record_event(rep, "authz", first_line, "Require", "DENIED", "exact", detail);
            maybe_annotate_authz_parity(rep, st, reason);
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
            lht_authz_reason_t reason = exec_require_last_reason();
            if (auth_rc == LSI_OK) {
                lsi_session_set_status(session, 200);
                snprintf(detail, sizeof(detail), "%s: Satisfy Any granted via Basic Auth",
                         scope_label);
                record_event(rep, "authz", first_line, "Satisfy", "HIT", "exact", detail);
                return 0;
            }
            int st = lsi_session_get_status(session);
            snprintf(detail, sizeof(detail), "%s: Satisfy Any denied (HTTP %d)", scope_label, st);
            record_event(rep, "authz", first_line, "Satisfy", "DENIED", "exact", detail);
            maybe_annotate_authz_parity(rep, st, reason);
            return 1;
        }
        if (acl_rc == LSI_ERROR) {
            snprintf(detail, sizeof(detail), "%s: Satisfy All denied by ACL (HTTP 403)",
                     scope_label);
            record_event(rep, "authz", first_line, "Order/Allow/Deny", "DENIED", "exact", detail);
            return 1;
        }
        int auth_rc = exec_require_with_auth(session, directives, client_ip, parent_auth_cfg, NULL);
        lht_authz_reason_t reason = exec_require_last_reason();
        if (auth_rc == LSI_ERROR) {
            int st = lsi_session_get_status(session);
            snprintf(detail, sizeof(detail), "%s: Satisfy All denied by Auth (HTTP %d)",
                     scope_label, st);
            record_event(rep, "authz", first_line, "Require", "DENIED", "exact", detail);
            maybe_annotate_authz_parity(rep, st, reason);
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

static void record_skipped_container_request_headers(lsi_session_t *session,
                                                     const htaccess_directive_t *children,
                                                     explain_report_t *rep, const char *scope_label,
                                                     int depth)
{
    if (!session || !children || depth > 32)
        return;
    for (const htaccess_directive_t *c = children; c;) {
        if (c->type == DIR_REQUEST_HEADER_SET || c->type == DIR_REQUEST_HEADER_UNSET) {
            char detail[256];
            snprintf(detail, sizeof(detail),
                     "%s: RequestHeader %s %s skipped at runtime (only top-level and <If> "
                     "execute RequestHeader)",
                     scope_label ? scope_label : "container",
                     c->type == DIR_REQUEST_HEADER_UNSET ? "unset" : "set", c->name ? c->name : "");
            record_event(rep, "scopes", c->line_number, "RequestHeader", "SKIPPED", "exact",
                         detail);
            c = c->next;
        } else if (c->type == DIR_IF) {
            int branch_taken = 0;
            do {
                if (!branch_taken) {
                    int cond =
                        (c->type == DIR_ELSE)
                            ? 1
                            : (eval_expr(session, (const expr_node_t *)c->data.if_block.condition) >
                               0);
                    if (cond) {
                        branch_taken = 1;
                        record_skipped_container_request_headers(session, c->data.if_block.children,
                                                                 rep, "<If>", depth + 1);
                    }
                }
                c = c->next;
            } while (c && (c->type == DIR_ELSEIF || c->type == DIR_ELSE));
        } else if (c->type == DIR_LIMIT || c->type == DIR_LIMIT_EXCEPT) {
            int mlen = 0;
            const char *meth = lsi_session_get_method(session, &mlen);
            if (meth && limit_should_exec(c, meth)) {
                record_skipped_container_request_headers(
                    session, c->data.limit.children, rep,
                    c->type == DIR_LIMIT ? "<Limit>" : "<LimitExcept>", depth + 1);
            }
            c = c->next;
        } else {
            c = c->next;
        }
    }
}

static int is_header_always_type(directive_type_t t)
{
    return t == DIR_HEADER_ALWAYS_SET || t == DIR_HEADER_ALWAYS_UNSET ||
           t == DIR_HEADER_ALWAYS_APPEND || t == DIR_HEADER_ALWAYS_MERGE ||
           t == DIR_HEADER_ALWAYS_ADD || t == DIR_HEADER_ALWAYS_EDIT ||
           t == DIR_HEADER_ALWAYS_EDIT_STAR;
}

static void apply_error_and_always_headers(lsi_session_t *session, const htaccess_directive_t *dirs,
                                           explain_report_t *rep)
{
    int status = lsi_session_get_status(session);
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_ERROR_DOCUMENT && d->data.error_doc.error_code == status &&
            (!rep || !rep->ai_self_responded)) {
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
                        record_request_header_event(rep, c, "<If>");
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
                        int qlen_before = 0;
                        const char *qs_before = lsi_session_get_query_string(session, &qlen_before);
                        int had_qs = (qs_before && qlen_before > 0);
                        if (exec_redirect_match(session, c) > 0) {
                            char detail[256];
                            snprintf(detail, sizeof(detail), "RedirectMatch -> HTTP %d",
                                     lsi_session_get_status(session));
                            record_event(rep, "redirect", c->line_number, "RedirectMatch", "HIT",
                                         "exact", detail);
                            maybe_annotate_redirect_frag(rep, c, had_qs);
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
                    } else if (htaccess_is_header_directive(c->type)) {
                        htaccess_req_ctx_t *rctx_if = htaccess_req_ctx_get(session, 0);
                        if (!(rctx_if && cache_bridge_should_skip_send_header(
                                             rctx_if->rcvd_cache_headers_applied,
                                             rctx_if->local_cache_hit, c->name))) {
                            exec_header(session, c);
                        }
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

static void run_files_block_response(lsi_session_t *session, const htaccess_directive_t *list,
                                     const char *filename, explain_report_t *rep,
                                     htaccess_req_ctx_t *rctx_cache)
{
    for (const htaccess_directive_t *c = list; c;) {
        if (c->type == DIR_IF) {
            run_if_chain_response(session, &c, filename, rep);
            continue;
        }
        if (htaccess_is_header_directive(c->type)) {
            if (!(rctx_cache &&
                  cache_bridge_should_skip_send_header(rctx_cache->rcvd_cache_headers_applied,
                                                       rctx_cache->local_cache_hit, c->name))) {
                exec_header(session, c);
            }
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
        }
        c = c->next;
    }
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
    const char *bc_exempt_re = NULL;
    int bf_on = 0;
    int bf_line = 0;
    const char *bf_path = NULL;

    int ua_len = 0;
    const char *ua_hdr = lsi_session_get_req_header_by_name(session, "User-Agent", 10, &ua_len);
    char ua_buf[1024];
    ua_buf[0] = '\0';
    if (ua_hdr && ua_len > 0) {
        size_t copy_n = (size_t)ua_len < sizeof(ua_buf) - 1 ? (size_t)ua_len : sizeof(ua_buf) - 1;
        memcpy(ua_buf, ua_hdr, copy_n);
        ua_buf[copy_n] = '\0';
    }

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
            if (d->value)
                bc_exempt_re = d->value;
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
            int bc_exempt = 0;
            if (bc_exempt_re && bc_exempt_re[0] && ua_buf[0]) {
                char re_err[128];
                htre_regex_t *re =
                    htre_get_cached(5, bc_exempt_re, HTRE_ICASE, re_err, sizeof(re_err));
                if (re) {
                    htre_match_t m[1];
                    bc_exempt = (htre_exec(re, ua_buf, 1, m) == HTRE_MATCH);
                }
            }
            if (bc_exempt) {
                record_event(rep, "defense", bc_line, "BotChallenge", "SKIPPED", "exact",
                             "User-Agent matched BotChallengeExempt");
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
/*  Offline Edge Auth evaluator (API Key + JWT EdDSA/HS256, no SHM)    */
/* ------------------------------------------------------------------ */

#define EXPLAIN_EA_MAX_DEPTH 32
#define EXPLAIN_EA_MAX_REQ_HEADERS 256
#define EXPLAIN_EA_MAX_API_KEYS 64u
#define EXPLAIN_EA_MAX_JWT_RULES 8u
#define EXPLAIN_EA_MAX_CRED_LEN 8192u
#define EXPLAIN_EA_MAX_KEY_FILE_BYTES 4096u
#define EXPLAIN_EA_DEFAULT_API_HDR "X-API-Key"
#define EXPLAIN_EA_DEFAULT_JWT_HDR "Authorization"

typedef struct {
    uint8_t digest[32];
    char hex_prefix[17];
    char label[33];
    int rate_limit;
    int rate_window;
} explain_ea_apikey_t;

typedef struct {
    uint32_t alg_mode;
    uint8_t eddsa_pub[32];
    char key_file[512];
    char iss[257];
    char aud[257];
    char header[65];
    int64_t leeway;
} explain_ea_jwt_t;

typedef struct {
    int invalid_latch;
    int overflow_latch;
    char api_header[65];
    explain_ea_apikey_t api_keys[EXPLAIN_EA_MAX_API_KEYS];
    uint8_t api_hashes[EXPLAIN_EA_MAX_API_KEYS * 32u];
    size_t api_count;
    explain_ea_jwt_t jwt_rules[EXPLAIN_EA_MAX_JWT_RULES];
    size_t jwt_count;
} explain_ea_policy_t;

static int explain_ea_hex_val(unsigned char c)
{
    if (c >= '0' && c <= '9')
        return (int)(c - '0');
    if (c >= 'a' && c <= 'f')
        return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F')
        return (int)(c - 'A' + 10);
    return -1;
}

static int explain_ea_b64url_val(unsigned char c)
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

static int explain_ea_decode_b64url_strict(const char *src, size_t len, uint8_t *out,
                                           size_t out_cap, size_t *out_len)
{
    if (!src || len == 0 || !out || !out_len)
        return -1;
    *out_len = 0;
    size_t unpad = len;
    while (unpad > 0 && src[unpad - 1] == '=')
        unpad--;
    size_t pad_len = len - unpad;
    if (pad_len > 2 || (pad_len > 0 && (len & 3u) != 0))
        return -1;
    if (unpad == 0 || (unpad % 4u) == 1u)
        return -1;

    size_t full = unpad / 4u;
    size_t w = 0;
    for (size_t i = 0; i < full; i++) {
        int c0 = explain_ea_b64url_val((unsigned char)src[i * 4u]);
        int c1 = explain_ea_b64url_val((unsigned char)src[i * 4u + 1u]);
        int c2 = explain_ea_b64url_val((unsigned char)src[i * 4u + 2u]);
        int c3 = explain_ea_b64url_val((unsigned char)src[i * 4u + 3u]);
        if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0 || w + 3u > out_cap)
            return -1;
        out[w++] = (uint8_t)((c0 << 2) | (c1 >> 4));
        out[w++] = (uint8_t)(((c1 & 0x0f) << 4) | (c2 >> 2));
        out[w++] = (uint8_t)(((c2 & 0x03) << 6) | c3);
    }
    size_t rem = unpad - full * 4u;
    size_t off = full * 4u;
    if (rem == 2u) {
        int c0 = explain_ea_b64url_val((unsigned char)src[off]);
        int c1 = explain_ea_b64url_val((unsigned char)src[off + 1u]);
        if (c0 < 0 || c1 < 0 || (c1 & 0x0f) != 0 || w + 1u > out_cap)
            return -1;
        out[w++] = (uint8_t)((c0 << 2) | (c1 >> 4));
    } else if (rem == 3u) {
        int c0 = explain_ea_b64url_val((unsigned char)src[off]);
        int c1 = explain_ea_b64url_val((unsigned char)src[off + 1u]);
        int c2 = explain_ea_b64url_val((unsigned char)src[off + 2u]);
        if (c0 < 0 || c1 < 0 || c2 < 0 || (c2 & 0x03) != 0 || w + 2u > out_cap)
            return -1;
        out[w++] = (uint8_t)((c0 << 2) | (c1 >> 4));
        out[w++] = (uint8_t)(((c1 & 0x0f) << 4) | (c2 >> 2));
    }
    *out_len = w;
    return 0;
}

static int explain_ea_decode_hex_strict(const char *src, size_t len, uint8_t *out, size_t out_cap,
                                        size_t *out_len)
{
    if (!src || len == 0 || (len % 2u) != 0 || !out || !out_len)
        return -1;
    size_t need = len / 2u;
    if (need > out_cap)
        return -1;
    for (size_t i = 0; i < need; i++) {
        int hi = explain_ea_hex_val((unsigned char)src[i * 2u]);
        int lo = explain_ea_hex_val((unsigned char)src[i * 2u + 1u]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = need;
    return 0;
}

static int explain_ea_is_type(directive_type_t t)
{
    return t == DIR_EDGE_API_KEY || t == DIR_EDGE_API_KEY_HEADER || t == DIR_EDGE_JWT_VERIFY;
}

static int explain_ea_tree_has_any(const htaccess_directive_t *list, int depth)
{
    if (!list || depth > EXPLAIN_EA_MAX_DEPTH)
        return 0;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (explain_ea_is_type(d->type))
            return 1;
        switch (d->type) {
        case DIR_IFMODULE:
            if (explain_ea_tree_has_any(d->data.ifmodule.children, depth + 1))
                return 1;
            break;
        case DIR_FILES:
            if (explain_ea_tree_has_any(d->data.files.children, depth + 1))
                return 1;
            break;
        case DIR_FILES_MATCH:
            if (explain_ea_tree_has_any(d->data.files_match.children, depth + 1))
                return 1;
            break;
        case DIR_LIMIT:
        case DIR_LIMIT_EXCEPT:
            if (explain_ea_tree_has_any(d->data.limit.children, depth + 1))
                return 1;
            break;
        case DIR_IF:
        case DIR_ELSEIF:
        case DIR_ELSE:
            if (explain_ea_tree_has_any(d->data.if_block.children, depth + 1))
                return 1;
            break;
        default:
            break;
        }
    }
    return 0;
}

static int explain_ea_next_tok(const char **p_io, char *out, size_t out_cap)
{
    const char *p = *p_io;
    while (*p == ' ' || *p == '\t')
        p++;
    if (*p == '\0') {
        *p_io = p;
        return 0;
    }
    const char *start = p;
    while (*p && *p != ' ' && *p != '\t')
        p++;
    size_t len = (size_t)(p - start);
    if (len >= out_cap)
        return -1;
    memcpy(out, start, len);
    out[len] = '\0';
    *p_io = p;
    return 1;
}

static int explain_ea_parse_uint_range(const char *s, long min_v, long max_v, long *out)
{
    if (!s || !s[0])
        return -1;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9')
            return -1;
    }
    char *ep = NULL;
    errno = 0;
    long v = strtol(s, &ep, 10);
    if (errno != 0 || !ep || *ep != '\0' || v < min_v || v > max_v)
        return -1;
    *out = v;
    return 0;
}

static void explain_ea_apply_apikey(explain_ea_policy_t *pol, const char *val)
{
    if (!val || !val[0] || strcmp(val, "__invalid__") == 0) {
        pol->invalid_latch = 1;
        return;
    }
    const char *p = val;
    char tok[576];
    if (explain_ea_next_tok(&p, tok, sizeof(tok)) <= 0) {
        pol->invalid_latch = 1;
        return;
    }
    if (strcasecmp(tok, "off") == 0) {
        if (explain_ea_next_tok(&p, tok, sizeof(tok)) != 0) {
            pol->invalid_latch = 1;
            return;
        }
        pol->api_count = 0;
        memset(pol->api_keys, 0, sizeof(pol->api_keys));
        memset(pol->api_hashes, 0, sizeof(pol->api_hashes));
        return;
    }
    if (strncasecmp(tok, "sha256:", 7) != 0 || strlen(tok + 7) != 64u) {
        pol->invalid_latch = 1;
        return;
    }
    if (pol->api_count >= EXPLAIN_EA_MAX_API_KEYS) {
        pol->overflow_latch = 1;
        return;
    }

    explain_ea_apikey_t *ent = &pol->api_keys[pol->api_count];
    memset(ent, 0, sizeof(*ent));
    size_t dlen = 0;
    if (explain_ea_decode_hex_strict(tok + 7, 64u, ent->digest, 32u, &dlen) != 0 || dlen != 32u) {
        pol->invalid_latch = 1;
        return;
    }
    for (size_t i = 0; i < 16u; i++)
        ent->hex_prefix[i] = (char)tolower((unsigned char)tok[7 + i]);
    ent->hex_prefix[16] = '\0';

    int seen_label = 0, seen_rate = 0;
    int rc;
    while ((rc = explain_ea_next_tok(&p, tok, sizeof(tok))) > 0) {
        if (strncmp(tok, "label=", 6) == 0 && !seen_label) {
            size_t llen = strlen(tok + 6);
            if (llen == 0 || llen > 32u) {
                pol->invalid_latch = 1;
                return;
            }
            memcpy(ent->label, tok + 6, llen + 1u);
            seen_label = 1;
        } else if (strncmp(tok, "rate=", 5) == 0 && !seen_rate) {
            const char *rs = tok + 5;
            const char *slash = strchr(rs, '/');
            size_t rlen = strlen(rs);
            if (!slash || rlen < 4u || (rs[rlen - 1u] != 's' && rs[rlen - 1u] != 'S')) {
                pol->invalid_latch = 1;
                return;
            }
            size_t nlen = (size_t)(slash - rs);
            size_t wlen = rlen - nlen - 2u;
            if (nlen == 0 || nlen >= 16u || wlen == 0 || wlen >= 16u) {
                pol->invalid_latch = 1;
                return;
            }
            char nb[16], wb[16];
            memcpy(nb, rs, nlen);
            nb[nlen] = '\0';
            memcpy(wb, slash + 1, wlen);
            wb[wlen] = '\0';
            long lim = 0, win = 0;
            if (explain_ea_parse_uint_range(nb, 1, 1000000, &lim) != 0 ||
                explain_ea_parse_uint_range(wb, 1, 86400, &win) != 0) {
                pol->invalid_latch = 1;
                return;
            }
            ent->rate_limit = (int)lim;
            ent->rate_window = (int)win;
            seen_rate = 1;
        } else {
            pol->invalid_latch = 1;
            return;
        }
    }
    if (rc < 0) {
        pol->invalid_latch = 1;
        return;
    }

    memcpy(&pol->api_hashes[pol->api_count * 32u], ent->digest, 32u);
    pol->api_count++;
}

static void explain_ea_apply_apikey_header(explain_ea_policy_t *pol, const char *val)
{
    if (!val || !val[0] || strcmp(val, "__invalid__") == 0) {
        pol->invalid_latch = 1;
        return;
    }
    if (strcasecmp(val, "default") == 0) {
        snprintf(pol->api_header, sizeof(pol->api_header), "%s", EXPLAIN_EA_DEFAULT_API_HDR);
        return;
    }
    size_t len = strlen(val);
    if (len > 64u) {
        pol->invalid_latch = 1;
        return;
    }
    memcpy(pol->api_header, val, len + 1u);
}

static void explain_ea_apply_jwt(explain_ea_policy_t *pol, const char *val)
{
    if (!val || !val[0] || strcmp(val, "__invalid__") == 0) {
        pol->invalid_latch = 1;
        return;
    }
    const char *p = val;
    char tok[576];
    if (explain_ea_next_tok(&p, tok, sizeof(tok)) <= 0) {
        pol->invalid_latch = 1;
        return;
    }
    if (strcasecmp(tok, "off") == 0) {
        if (explain_ea_next_tok(&p, tok, sizeof(tok)) != 0) {
            pol->invalid_latch = 1;
            return;
        }
        pol->jwt_count = 0;
        memset(pol->jwt_rules, 0, sizeof(pol->jwt_rules));
        return;
    }
    if (pol->jwt_count >= EXPLAIN_EA_MAX_JWT_RULES) {
        pol->overflow_latch = 1;
        return;
    }

    explain_ea_jwt_t *ent = &pol->jwt_rules[pol->jwt_count];
    memset(ent, 0, sizeof(*ent));
    snprintf(ent->header, sizeof(ent->header), "%s", EXPLAIN_EA_DEFAULT_JWT_HDR);

    if (strncmp(tok, "eddsa:pub:", 10) == 0) {
        const char *pk_b64 = tok + 10;
        size_t decoded_len = 0;
        if (strlen(pk_b64) != 43u ||
            explain_ea_decode_b64url_strict(pk_b64, 43u, ent->eddsa_pub, 32u, &decoded_len) != 0 ||
            decoded_len != 32u) {
            pol->invalid_latch = 1;
            return;
        }
        ent->alg_mode = LHT_JWT_ALG_EDDSA;
    } else if (strncmp(tok, "hs256:file:", 11) == 0) {
        const char *fpath = tok + 11;
        size_t flen = strlen(fpath);
        if (flen < 2u || flen >= sizeof(ent->key_file) || fpath[0] != '/') {
            pol->invalid_latch = 1;
            return;
        }
        memcpy(ent->key_file, fpath, flen + 1u);
        ent->alg_mode = LHT_JWT_ALG_HS256;
    } else {
        pol->invalid_latch = 1;
        return;
    }

    int seen_iss = 0, seen_aud = 0, seen_leeway = 0, seen_hdr = 0;
    int rc;
    while ((rc = explain_ea_next_tok(&p, tok, sizeof(tok))) > 0) {
        if (strncmp(tok, "iss=", 4) == 0 && !seen_iss) {
            size_t l = strlen(tok + 4);
            if (l == 0 || l >= sizeof(ent->iss)) {
                pol->invalid_latch = 1;
                return;
            }
            memcpy(ent->iss, tok + 4, l + 1u);
            seen_iss = 1;
        } else if (strncmp(tok, "aud=", 4) == 0 && !seen_aud) {
            size_t l = strlen(tok + 4);
            if (l == 0 || l >= sizeof(ent->aud)) {
                pol->invalid_latch = 1;
                return;
            }
            memcpy(ent->aud, tok + 4, l + 1u);
            seen_aud = 1;
        } else if (strncmp(tok, "leeway=", 7) == 0 && !seen_leeway) {
            long lv = 0;
            if (explain_ea_parse_uint_range(tok + 7, 0, LHT_EDGE_JWT_MAX_LEEWAY_SEC, &lv) != 0) {
                pol->invalid_latch = 1;
                return;
            }
            ent->leeway = (int64_t)lv;
            seen_leeway = 1;
        } else if (strncmp(tok, "header=", 7) == 0 && !seen_hdr) {
            size_t l = strlen(tok + 7);
            if (l == 0 || l >= sizeof(ent->header)) {
                pol->invalid_latch = 1;
                return;
            }
            memcpy(ent->header, tok + 7, l + 1u);
            seen_hdr = 1;
        } else {
            pol->invalid_latch = 1;
            return;
        }
    }
    if (rc < 0) {
        pol->invalid_latch = 1;
        return;
    }
    pol->jwt_count++;
}

static void explain_ea_collect(lsi_session_t *session, const htaccess_directive_t *list,
                               const char *uri, int uri_len, const char *filename,
                               const char *http_method, explain_ea_policy_t *pol, int depth)
{
    if (!list || depth > EXPLAIN_EA_MAX_DEPTH)
        return;
    const htaccess_directive_t *d = list;
    while (d) {
        switch (d->type) {
        case DIR_EDGE_API_KEY:
            explain_ea_apply_apikey(pol, d->value);
            d = d->next;
            break;
        case DIR_EDGE_API_KEY_HEADER:
            explain_ea_apply_apikey_header(pol, d->value);
            d = d->next;
            break;
        case DIR_EDGE_JWT_VERIFY:
            explain_ea_apply_jwt(pol, d->value);
            d = d->next;
            break;
        case DIR_IFMODULE: {
            int present = htaccess_ifmodule_is_supported(d->name);
            int active = d->data.ifmodule.negated ? !present : present;
            if (active)
                explain_ea_collect(session, d->data.ifmodule.children, uri, uri_len, filename,
                                   http_method, pol, depth + 1);
            d = d->next;
            break;
        }
        case DIR_FILES:
            if (explain_ea_tree_has_any(d->data.files.children, depth + 1) && d->name &&
                (htaccess_uri_matches_files_pattern(d->name, uri, uri_len) ||
                 (filename && fnmatch(d->name, filename, 0) == 0))) {
                explain_ea_collect(session, d->data.files.children, uri, uri_len, filename,
                                   http_method, pol, depth + 1);
            }
            d = d->next;
            break;
        case DIR_FILES_MATCH:
            if (explain_ea_tree_has_any(d->data.files_match.children, depth + 1) &&
                d->data.files_match.pattern) {
                int m = fm_regex_matches(d->data.files_match.pattern, filename ? filename : "");
                if (m < 0)
                    pol->invalid_latch = 1;
                else if (m == 1)
                    explain_ea_collect(session, d->data.files_match.children, uri, uri_len,
                                       filename, http_method, pol, depth + 1);
            }
            d = d->next;
            break;
        case DIR_LIMIT:
        case DIR_LIMIT_EXCEPT:
            if (explain_ea_tree_has_any(d->data.limit.children, depth + 1) && http_method &&
                limit_should_exec(d, http_method)) {
                explain_ea_collect(session, d->data.limit.children, uri, uri_len, filename,
                                   http_method, pol, depth + 1);
            }
            d = d->next;
            break;
        case DIR_IF: {
            const htaccess_directive_t *chosen = NULL;
            const htaccess_directive_t *cur = d;
            int has_ea = 0;
            while (cur && (cur == d || cur->type == DIR_ELSEIF || cur->type == DIR_ELSE)) {
                if (explain_ea_tree_has_any(cur->data.if_block.children, depth + 1))
                    has_ea = 1;
                if (!chosen) {
                    if (cur->type == DIR_ELSE) {
                        chosen = cur;
                    } else if (cur->data.if_block.condition) {
                        int ev =
                            eval_expr(session, (const expr_node_t *)cur->data.if_block.condition);
                        if (ev < 0)
                            pol->invalid_latch = 1;
                        else if (ev > 0)
                            chosen = cur;
                    } else {
                        pol->invalid_latch = 1;
                    }
                }
                cur = cur->next;
            }
            if (has_ea && chosen)
                explain_ea_collect(session, chosen->data.if_block.children, uri, uri_len, filename,
                                   http_method, pol, depth + 1);
            d = cur;
            break;
        }
        default:
            d = d->next;
            break;
        }
    }
}

static int explain_ea_vary_contains(const char *vary, size_t vlen, const char *tok)
{
    size_t tlen = strlen(tok);
    size_t i = 0;
    while (i < vlen) {
        while (i < vlen && (vary[i] == ' ' || vary[i] == '\t' || vary[i] == ','))
            i++;
        size_t s = i;
        while (i < vlen && vary[i] != ',')
            i++;
        size_t e = i;
        while (e > s && (vary[e - 1] == ' ' || vary[e - 1] == '\t'))
            e--;
        if (e - s == tlen && strncasecmp(vary + s, tok, tlen) == 0)
            return 1;
    }
    return 0;
}

static void explain_ea_append_vary(char *buf, size_t cap, const char *tok)
{
    if (!tok || !tok[0])
        return;
    size_t cur = strlen(buf);
    if (explain_ea_vary_contains(buf, cur, tok))
        return;
    size_t tlen = strlen(tok);
    size_t sep = (cur > 0) ? 2u : 0u;
    if (cur + sep + tlen + 1u > cap)
        return;
    if (sep) {
        buf[cur++] = ',';
        buf[cur++] = ' ';
    }
    memcpy(buf + cur, tok, tlen + 1u);
}

static void explain_ea_apply_isolation(lsi_session_t *session, const explain_report_t *rep)
{
    lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
    lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
    char vary_buf[512];
    vary_buf[0] = '\0';
    int cur_vlen = 0;
    const char *cur_v = lsi_session_get_resp_header_by_name(session, "Vary", 4, &cur_vlen);
    if (cur_v && cur_vlen > 0 && (size_t)cur_vlen < 300u) {
        memcpy(vary_buf, cur_v, (size_t)cur_vlen);
        vary_buf[cur_vlen] = '\0';
    }
    explain_ea_append_vary(vary_buf, sizeof(vary_buf), "Authorization");
    explain_ea_append_vary(vary_buf, sizeof(vary_buf), "X-API-Key");
    if (rep->edge_auth_vary_hdr[0])
        explain_ea_append_vary(vary_buf, sizeof(vary_buf), rep->edge_auth_vary_hdr);
    if (rep->edge_auth_jwt_hdr[0])
        explain_ea_append_vary(vary_buf, sizeof(vary_buf), rep->edge_auth_jwt_hdr);
    lsi_session_set_resp_header(session, "Vary", 4, vary_buf, (int)strlen(vary_buf));
}

static void explain_ea_strip_spoofed(lsi_session_t *session)
{
    struct iovec *names = (struct iovec *)calloc(EXPLAIN_EA_MAX_REQ_HEADERS, sizeof(struct iovec));
    struct iovec *vals = (struct iovec *)calloc(EXPLAIN_EA_MAX_REQ_HEADERS, sizeof(struct iovec));
    if (!names || !vals) {
        free(names);
        free(vals);
        return;
    }
    int n = lsi_session_get_req_headers_all(session, names, vals, EXPLAIN_EA_MAX_REQ_HEADERS);
    if (n > 0) {
        static const char k_prefix[] = "X-LiteHTTPD-EdgeAuth-";
        const size_t k_plen = sizeof(k_prefix) - 1u;
        for (int i = 0; i < n; i++) {
            const char *hn = (const char *)names[i].iov_base;
            size_t hlen = names[i].iov_len;
            if (hn && hlen >= k_plen && strncasecmp(hn, k_prefix, k_plen) == 0)
                (void)lsi_session_remove_req_header(session, hn, (int)hlen);
        }
    }
    free(names);
    free(vals);
}

static int explain_ea_get_unique_header(const struct iovec *names, const struct iovec *vals,
                                        int count, int truncated, const char *hdr_name,
                                        const uint8_t **out_ptr, size_t *out_len)
{
    if (out_ptr)
        *out_ptr = NULL;
    if (out_len)
        *out_len = 0;
    if (truncated)
        return -1;
    size_t target_len = strlen(hdr_name);
    int found = 0;
    for (int i = 0; i < count; i++) {
        const char *hn = (const char *)names[i].iov_base;
        if (!hn || names[i].iov_len != target_len)
            continue;
        if (strncasecmp(hn, hdr_name, target_len) != 0)
            continue;
        if (found)
            return -1;
        found = 1;
        size_t vlen = vals[i].iov_len;
        if (vlen > EXPLAIN_EA_MAX_CRED_LEN)
            return -1;
        if (out_ptr)
            *out_ptr = (const uint8_t *)vals[i].iov_base;
        if (out_len)
            *out_len = vlen;
    }
    return found;
}

static int explain_ea_extract_token(const char *hdr_name, const uint8_t *raw, size_t raw_len,
                                    int require_bearer, const uint8_t **out_tok, size_t *out_len)
{
    *out_tok = NULL;
    *out_len = 0;
    if (!raw || raw_len == 0)
        return -1;
    while (raw_len > 0 && (raw[0] == ' ' || raw[0] == '\t')) {
        raw++;
        raw_len--;
    }
    while (raw_len > 0 && (raw[raw_len - 1] == ' ' || raw[raw_len - 1] == '\t'))
        raw_len--;
    if (raw_len == 0)
        return -1;

    int is_auth = (strcasecmp(hdr_name, "Authorization") == 0);
    if (require_bearer ||
        (is_auth && raw_len >= 7 && strncasecmp((const char *)raw, "Bearer ", 7) == 0)) {
        if (raw_len < 8 || strncasecmp((const char *)raw, "Bearer ", 7) != 0)
            return -1;
        raw += 7;
        raw_len -= 7;
        while (raw_len > 0 && (raw[0] == ' ' || raw[0] == '\t')) {
            raw++;
            raw_len--;
        }
        if (raw_len == 0)
            return -1;
    } else if (is_auth && raw_len >= 7 && strncasecmp((const char *)raw, "ApiKey ", 7) == 0) {
        raw += 7;
        raw_len -= 7;
        while (raw_len > 0 && (raw[0] == ' ' || raw[0] == '\t')) {
            raw++;
            raw_len--;
        }
        if (raw_len == 0)
            return -1;
    }
    for (size_t i = 0; i < raw_len; i++) {
        if (raw[i] <= 0x20 || raw[i] >= 0x7f || raw[i] == ',')
            return -1;
    }
    *out_tok = raw;
    *out_len = raw_len;
    return 0;
}

static int explain_ea_load_hs256_secret(lsi_session_t *session, const char *path, uint8_t *out_buf,
                                        size_t out_cap, size_t *out_len)
{
    *out_len = 0;
    struct stat st;
    int fd = auth_open_confined_secret_file(session, path, "EdgeJwtVerify",
                                            EXPLAIN_EA_MAX_KEY_FILE_BYTES, &st);
    if (fd < 0)
        return -1;
    uint8_t *raw = (uint8_t *)malloc(EXPLAIN_EA_MAX_KEY_FILE_BYTES + 1u);
    if (!raw) {
        close(fd);
        return -1;
    }
    size_t got = 0;
    while (got < EXPLAIN_EA_MAX_KEY_FILE_BYTES + 1u) {
        ssize_t n = read(fd, raw + got, (EXPLAIN_EA_MAX_KEY_FILE_BYTES + 1u) - got);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            secure_zero(raw, EXPLAIN_EA_MAX_KEY_FILE_BYTES + 1u);
            free(raw);
            close(fd);
            return -1;
        }
        break;
    }
    close(fd);
    if (got == 0 || got > EXPLAIN_EA_MAX_KEY_FILE_BYTES) {
        secure_zero(raw, EXPLAIN_EA_MAX_KEY_FILE_BYTES + 1u);
        free(raw);
        return -1;
    }
    raw[got] = '\0';
    while (got > 0 && (raw[got - 1u] == '\n' || raw[got - 1u] == '\r'))
        raw[--got] = '\0';

    int rc = -1;
    size_t dlen = 0;
    if (got > 4 && strncasecmp((const char *)raw, "hex:", 4) == 0) {
        rc = explain_ea_decode_hex_strict((const char *)raw + 4, got - 4u, out_buf, out_cap, &dlen);
    } else if (got > 10 && strncasecmp((const char *)raw, "base64url:", 10) == 0) {
        rc = explain_ea_decode_b64url_strict((const char *)raw + 10, got - 10u, out_buf, out_cap,
                                             &dlen);
    } else if (got <= out_cap) {
        memcpy(out_buf, raw, got);
        dlen = got;
        rc = 0;
    }
    secure_zero(raw, EXPLAIN_EA_MAX_KEY_FILE_BYTES + 1u);
    free(raw);
    if (rc != 0 || dlen < 32u) {
        secure_zero(out_buf, out_cap);
        return -1;
    }
    *out_len = dlen;
    return 0;
}

static int eval_edge_auth_explain(lsi_session_t *session, const htaccess_directive_t *dirs,
                                  const char *uri, const char *filename, const char *http_method,
                                  int64_t now_override, explain_report_t *rep,
                                  const char *scope_label)
{
    if (!session || !dirs || !explain_ea_tree_has_any(dirs, 0))
        return 0;

    explain_ea_strip_spoofed(session);

    explain_ea_policy_t *pol = (explain_ea_policy_t *)calloc(1, sizeof(*pol));
    if (!pol) {
        lsi_session_set_status(session, 500);
        explain_ea_apply_isolation(session, rep);
        record_event(rep, "edge_auth", 0, "EdgeAuth", "ERROR", "exact", "out of memory -> 500");
        return 1;
    }
    snprintf(pol->api_header, sizeof(pol->api_header), "%s", EXPLAIN_EA_DEFAULT_API_HDR);
    explain_ea_collect(session, dirs, uri ? uri : "/", uri ? (int)strlen(uri) : 1, filename,
                       http_method, pol, 0);

    if (pol->invalid_latch || pol->overflow_latch) {
        const char *reason = pol->overflow_latch ? "limit-exceeded" : "config-error";
        lsi_session_set_status(session, 500);
        explain_ea_apply_isolation(session, rep);
        lsi_session_set_resp_header(session, "X-LiteHTTPD-EdgeAuth", 20, reason,
                                    (int)strlen(reason));
        char detail[256];
        snprintf(detail, sizeof(detail), "%s: %s -> HTTP 500", scope_label, reason);
        record_event(rep, "edge_auth", 0, "EdgeAuth", "ERROR", "exact", detail);
        free(pol);
        return 1;
    }

    if (pol->api_count == 0 && pol->jwt_count == 0) {
        free(pol);
        return 0;
    }

    if (pol->api_count > 0)
        snprintf(rep->edge_auth_vary_hdr, sizeof(rep->edge_auth_vary_hdr), "%s", pol->api_header);
    if (pol->jwt_count > 0)
        snprintf(rep->edge_auth_jwt_hdr, sizeof(rep->edge_auth_jwt_hdr), "%s",
                 pol->jwt_rules[0].header);

    struct iovec *names = (struct iovec *)calloc(EXPLAIN_EA_MAX_REQ_HEADERS, sizeof(struct iovec));
    struct iovec *vals = (struct iovec *)calloc(EXPLAIN_EA_MAX_REQ_HEADERS, sizeof(struct iovec));
    if (!names || !vals) {
        free(names);
        free(vals);
        free(pol);
        lsi_session_set_status(session, 500);
        explain_ea_apply_isolation(session, rep);
        record_event(rep, "edge_auth", 0, "EdgeAuth", "ERROR", "exact", "out of memory -> 500");
        return 1;
    }

    int hdr_count =
        lsi_session_get_req_headers_all(session, names, vals, EXPLAIN_EA_MAX_REQ_HEADERS);
    int truncated = 0;
    if (hdr_count < 0 || hdr_count >= EXPLAIN_EA_MAX_REQ_HEADERS) {
        hdr_count = (hdr_count < 0) ? 0 : hdr_count;
        truncated = 1;
    }

    int api_present = 0, api_ok = 0, api_bad_hdr = 0;
    size_t api_matched_idx = 0;
    if (pol->api_count > 0) {
        const uint8_t *raw_val = NULL;
        size_t raw_len = 0;
        int hrc = explain_ea_get_unique_header(names, vals, hdr_count, truncated, pol->api_header,
                                               &raw_val, &raw_len);
        if (hrc < 0) {
            api_present = 1;
            api_bad_hdr = 1;
        } else if (hrc == 1) {
            api_present = 1;
            const uint8_t *tok_ptr = NULL;
            size_t tok_len = 0;
            if (explain_ea_extract_token(pol->api_header, raw_val, raw_len, 0, &tok_ptr,
                                         &tok_len) != 0) {
                api_bad_hdr = 1;
            } else {
                int vrc = lht_edge_apikey_verify(tok_ptr, tok_len, pol->api_hashes, pol->api_count,
                                                 &api_matched_idx);
                if (vrc == LHT_RS_OK && api_matched_idx < pol->api_count)
                    api_ok = 1;
            }
        }
    }

    int jwt_present = 0, jwt_ok = 0, jwt_cfg_err = 0;
    char jwt_sub[LHT_EDGE_JWT_SUB_CAP];
    char jwt_fail_reason[LHT_EDGE_JWT_REASON_CAP];
    jwt_sub[0] = '\0';
    jwt_fail_reason[0] = '\0';

    if (pol->jwt_count > 0) {
        uint8_t *secret_buf = (uint8_t *)malloc(EXPLAIN_EA_MAX_KEY_FILE_BYTES);
        if (!secret_buf) {
            jwt_cfg_err = 1;
        } else {
            int64_t now_ts = (now_override > 0) ? now_override : (int64_t)time(NULL);
            for (size_t i = 0; i < pol->jwt_count; i++) {
                const explain_ea_jwt_t *rule = &pol->jwt_rules[i];
                const uint8_t *raw_val = NULL;
                size_t raw_len = 0;
                int hrc = explain_ea_get_unique_header(names, vals, hdr_count, truncated,
                                                       rule->header, &raw_val, &raw_len);
                if (hrc < 0) {
                    jwt_present = 1;
                    snprintf(jwt_fail_reason, sizeof(jwt_fail_reason), "invalid-header");
                    continue;
                }
                if (hrc == 0)
                    continue;
                jwt_present = 1;
                const uint8_t *tok_ptr = NULL;
                size_t tok_len = 0;
                int req_bearer = (strcasecmp(rule->header, "Authorization") == 0);
                if (explain_ea_extract_token(rule->header, raw_val, raw_len, req_bearer, &tok_ptr,
                                             &tok_len) != 0) {
                    snprintf(jwt_fail_reason, sizeof(jwt_fail_reason), "invalid-header");
                    continue;
                }
                const uint8_t *key_ptr = rule->eddsa_pub;
                size_t key_len = 32u;
                if (rule->alg_mode == LHT_JWT_ALG_HS256) {
                    size_t loaded_len = 0;
                    if (explain_ea_load_hs256_secret(session, rule->key_file, secret_buf,
                                                     EXPLAIN_EA_MAX_KEY_FILE_BYTES,
                                                     &loaded_len) != 0) {
                        jwt_cfg_err = 1;
                        secure_zero(secret_buf, EXPLAIN_EA_MAX_KEY_FILE_BYTES);
                        break;
                    }
                    key_ptr = secret_buf;
                    key_len = loaded_len;
                }
                lht_edge_jwt_req_t req;
                memset(&req, 0, sizeof(req));
                req.token_ptr = tok_ptr;
                req.token_len = tok_len;
                req.key_ptr = key_ptr;
                req.key_len = key_len;
                req.iss_ptr = rule->iss[0] ? (const uint8_t *)rule->iss : NULL;
                req.iss_len = strlen(rule->iss);
                req.aud_ptr = rule->aud[0] ? (const uint8_t *)rule->aud : NULL;
                req.aud_len = strlen(rule->aud);
                req.now_unix = now_ts;
                req.leeway_sec = rule->leeway;
                req.alg_mode = rule->alg_mode;

                lht_edge_jwt_res_t res;
                memset(&res, 0, sizeof(res));
                int vrc = lht_edge_jwt_verify(&req, &res);
                if (rule->alg_mode == LHT_JWT_ALG_HS256)
                    secure_zero(secret_buf, EXPLAIN_EA_MAX_KEY_FILE_BYTES);
                if (vrc == LHT_RS_OK) {
                    jwt_ok = 1;
                    memcpy(jwt_sub, res.sub, LHT_EDGE_JWT_SUB_CAP);
                    jwt_sub[LHT_EDGE_JWT_SUB_CAP - 1] = '\0';
                    break;
                }
                snprintf(jwt_fail_reason, sizeof(jwt_fail_reason), "%s",
                         res.reason[0] ? res.reason : "jwt-invalid");
            }
            secure_zero(secret_buf, EXPLAIN_EA_MAX_KEY_FILE_BYTES);
            free(secret_buf);
        }
    }

    free(names);
    free(vals);

    if (jwt_cfg_err) {
        lsi_session_set_status(session, 500);
        explain_ea_apply_isolation(session, rep);
        lsi_session_set_resp_header(session, "X-LiteHTTPD-EdgeAuth", 20, "jwt-config-error", 16);
        char detail[256];
        snprintf(detail, sizeof(detail), "%s: jwt-config-error -> HTTP 500", scope_label);
        record_event(rep, "edge_auth", 0, "EdgeJwtVerify", "ERROR", "exact", detail);
        free(pol);
        return 1;
    }

    int same_hdr = 0;
    if (pol->api_count > 0 && pol->jwt_count > 0) {
        for (size_t i = 0; i < pol->jwt_count; i++) {
            if (strcasecmp(pol->api_header, pol->jwt_rules[i].header) == 0) {
                same_hdr = 1;
                break;
            }
        }
    }

    int allow = 0;
    if (pol->api_count > 0 && pol->jwt_count == 0)
        allow = api_ok && !api_bad_hdr;
    else if (pol->api_count == 0 && pol->jwt_count > 0)
        allow = jwt_ok;
    else if (same_hdr)
        allow = api_ok || jwt_ok;
    else if (api_present && jwt_present)
        allow = api_ok && jwt_ok && !api_bad_hdr;
    else if (api_present)
        allow = api_ok && !api_bad_hdr;
    else if (jwt_present)
        allow = jwt_ok;

    if (!allow) {
        const char *reason = (api_bad_hdr || truncated) ? "invalid-header" : "unauthorized";
        lsi_session_set_status(session, 401);
        explain_ea_apply_isolation(session, rep);
        lsi_session_set_resp_header(session, "X-LiteHTTPD-EdgeAuth", 20, reason,
                                    (int)strlen(reason));
        if (pol->jwt_count > 0)
            lsi_session_set_resp_header(session, "WWW-Authenticate", 16, "Bearer", 6);
        char detail[256];
        if (jwt_fail_reason[0])
            snprintf(detail, sizeof(detail), "%s: denied (%s; jwt=%s) -> HTTP 401", scope_label,
                     reason, jwt_fail_reason);
        else
            snprintf(detail, sizeof(detail), "%s: denied (%s) -> HTTP 401", scope_label, reason);
        record_event(rep, "edge_auth", 0, pol->jwt_count > 0 ? "EdgeJwtVerify" : "EdgeApiKey",
                     "DENIED", "exact", detail);
        free(pol);
        return 1;
    }

    char detail[256];
    if (api_ok) {
        const explain_ea_apikey_t *ent = &pol->api_keys[api_matched_idx];
        const char *id = ent->label[0] ? ent->label : ent->hex_prefix;
        lsi_session_set_env(session, "LITEHTTPD_EDGE_AUTH_KEY", 23, id, (int)strlen(id));
        if (ent->rate_limit > 0 && ent->rate_window > 0) {
            snprintf(detail, sizeof(detail),
                     "%s: api_key matched (id=%s, header=%s, rate=%d/%ds SHM bucket simulated "
                     "offline)",
                     scope_label, id, pol->api_header, ent->rate_limit, ent->rate_window);
        } else {
            snprintf(detail, sizeof(detail), "%s: api_key matched (id=%s, header=%s)", scope_label,
                     id, pol->api_header);
        }
        record_event(rep, "edge_auth", 0, "EdgeApiKey", "HIT", "exact", detail);
    }
    if (jwt_ok) {
        if (jwt_sub[0])
            lsi_session_set_env(session, "LITEHTTPD_EDGE_AUTH_SUB", 23, jwt_sub,
                                (int)strlen(jwt_sub));
        snprintf(detail, sizeof(detail), "%s: jwt verified (sub=%s)", scope_label,
                 jwt_sub[0] ? jwt_sub : "<none>");
        record_event(rep, "edge_auth", 0, "EdgeJwtVerify", "HIT", "exact", detail);
    }

    explain_ea_apply_isolation(session, rep);
    free(pol);
    return 0;
}

static int explain_rewrite_flags_has_esi_on(const char *flags_raw, int *out_nocase)
{
    if (out_nocase)
        *out_nocase = 0;
    if (!flags_raw || !flags_raw[0])
        return 0;
    const char *p = flags_raw;
    while (*p == ' ' || *p == '\t' || *p == '[')
        p++;
    int found_esi = 0;
    while (*p && *p != ']') {
        char tok[512];
        size_t w = 0;
        char in_q = 0;
        while (*p && *p != ']') {
            if (*p == '\\' && p[1]) {
                if (w + 1 < sizeof(tok))
                    tok[w++] = p[1];
                p += 2;
                continue;
            }
            if (in_q) {
                if (*p == in_q)
                    in_q = 0;
                if (w + 1 < sizeof(tok))
                    tok[w++] = *p;
            } else if (*p == '"' || *p == '\'') {
                in_q = *p;
                if (w + 1 < sizeof(tok))
                    tok[w++] = *p;
            } else if (*p == ',') {
                p++;
                break;
            } else {
                if (w + 1 < sizeof(tok))
                    tok[w++] = *p;
            }
            p++;
        }
        tok[w] = '\0';
        char *t = tok;
        while (*t == ' ' || *t == '\t')
            t++;
        size_t tl = strlen(t);
        while (tl > 0 && (t[tl - 1] == ' ' || t[tl - 1] == '\t'))
            t[--tl] = '\0';
        if (strcasecmp(t, "NC") == 0 || strcasecmp(t, "nocase") == 0) {
            if (out_nocase)
                *out_nocase = 1;
            continue;
        }
        const char *spec = NULL;
        if (strncasecmp(t, "E=", 2) == 0)
            spec = t + 2;
        else if (strncasecmp(t, "env=", 4) == 0)
            spec = t + 4;
        if (!spec)
            continue;
        while (*spec == ' ' || *spec == '\t')
            spec++;
        size_t sl = strlen(spec);
        if (sl >= 2 && ((spec[0] == '"' && spec[sl - 1] == '"') ||
                        (spec[0] == '\'' && spec[sl - 1] == '\''))) {
            spec++;
            sl -= 2;
        }
        const char *colon = (const char *)memchr(spec, ':', sl);
        if (!colon)
            continue;
        size_t klen = (size_t)(colon - spec);
        while (klen > 0 && (spec[klen - 1] == ' ' || spec[klen - 1] == '\t'))
            klen--;
        int is_cc = (klen == 13 && strncasecmp(spec, "cache-control", 13) == 0) ||
                    (klen == 10 && strncasecmp(spec, "cache-ctrl", 10) == 0);
        if (!is_cc)
            continue;
        const char *val = colon + 1;
        size_t vlen = sl - (size_t)(val - spec);
        if (cache_bridge_value_has_esi_on(val, vlen))
            found_esi = 1;
    }
    return found_esi;
}

static const htaccess_directive_t *find_matching_rewrite_esi_rule(const htaccess_directive_t *list,
                                                                  const char *uri, int depth)
{
    if (!list || !uri || depth > 16)
        return NULL;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int active = d->data.ifmodule.negated ? !present : present;
            if (active) {
                const htaccess_directive_t *hit =
                    find_matching_rewrite_esi_rule(d->data.ifmodule.children, uri, depth + 1);
                if (hit)
                    return hit;
            }
            continue;
        }
        if (d->type != DIR_REWRITE_RULE || !d->data.rewrite_rule.pattern ||
            !d->data.rewrite_rule.flags_raw)
            continue;
        int nocase = 0;
        if (!explain_rewrite_flags_has_esi_on(d->data.rewrite_rule.flags_raw, &nocase))
            continue;
        const char *pp =
            d->data.rewrite_rule.perdir_prefix ? d->data.rewrite_rule.perdir_prefix : "/";
        size_t pplen = strlen(pp);
        const char *rel = uri;
        if (pplen > 0 && strncmp(uri, pp, pplen) == 0)
            rel = uri + pplen;
        else if (rel[0] == '/')
            rel++;
        char re_err[128];
        htre_regex_t *re = htre_get_cached(10, d->data.rewrite_rule.pattern,
                                           nocase ? HTRE_ICASE : 0, re_err, sizeof(re_err));
        if (re) {
            htre_match_t m[1];
            if (htre_exec(re, rel, 1, m) == HTRE_MATCH)
                return d;
        }
    }
    return NULL;
}

static void check_rewrite_esi_parity(const explain_session_t *es, const htaccess_directive_t *dirs,
                                     const htaccess_req_ctx_t *rctx, explain_report_t *rep)
{
    if (!es || !rep || rep->rewrite_esi_annotated)
        return;
    for (const explain_kv_t *kv = explain_session_env_vars(es); kv; kv = kv->next) {
        if (!kv->name || !kv->value)
            continue;
        if ((strcasecmp(kv->name, "cache-control") == 0 ||
             strcasecmp(kv->name, "cache-ctrl") == 0) &&
            cache_bridge_value_has_esi_on(kv->value, strlen(kv->value))) {
            rep->rewrite_esi_annotated = 1;
            record_event_parity(
                rep, "rewrite", 0, "RewriteRule", "HIT", "exact",
                "RewriteRule [E=Cache-Control:...esi=on...] downgraded to no-cache", "REWRITE-ESI",
                "Apache/LSWS Enterprise honors esi=on with cached fragments",
                "Open-source OLS mod_cache ignores esi=on; downgraded to no-cache to prevent "
                "cross-user bleed.");
            return;
        }
    }
    int xcc_len = 0;
    const char *xcc = lsi_session_get_resp_header_by_name(
        explain_session_handle((explain_session_t *)es), "X-LiteSpeed-Cache-Control", 25, &xcc_len);
    if (xcc && xcc_len > 0 && cache_bridge_value_has_esi_on(xcc, (size_t)xcc_len)) {
        rep->rewrite_esi_annotated = 1;
        record_event_parity(
            rep, "rewrite", 0, "RewriteRule", "HIT", "exact",
            "Cache-Control esi=on downgraded to no-cache", "REWRITE-ESI",
            "Apache/LSWS Enterprise honors esi=on with cached fragments",
            "Open-source OLS mod_cache ignores esi=on; downgraded to no-cache to prevent "
            "cross-user bleed.");
        return;
    }
    if (rctx && rctx->rewrite_cache_veto && dirs) {
        const htaccess_directive_t *rule =
            find_matching_rewrite_esi_rule(dirs, explain_session_get_uri(es), 0);
        if (rule) {
            rep->rewrite_esi_annotated = 1;
            record_event_parity(
                rep, "rewrite", rule->line_number, "RewriteRule", "HIT", "exact",
                "RewriteRule [E=Cache-Control:...esi=on...] downgraded to no-cache", "REWRITE-ESI",
                "Apache/LSWS Enterprise honors esi=on with cached fragments",
                "Open-source OLS mod_cache ignores esi=on; downgraded to no-cache to prevent "
                "cross-user bleed.");
        }
    }
}

/* ------------------------------------------------------------------ */
/*  JSON & Text formatters (with full credential redaction)            */
/* ------------------------------------------------------------------ */

static uint64_t explain_rewrite_ruleset_sig(const htaccess_directive_t *dirs)
{
    int engine_on = 0;
    int has_rule = 0;
    uint64_t h = 14695981039346656037ULL;
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_REWRITE_ENGINE && d->name) {
            engine_on = (strcasecmp(d->name, "On") == 0);
        } else if (d->type == DIR_REWRITE_RULE) {
            has_rule = 1;
            const char *pp =
                d->data.rewrite_rule.perdir_prefix ? d->data.rewrite_rule.perdir_prefix : "/";
            for (const unsigned char *p = (const unsigned char *)pp; *p; p++) {
                h ^= (uint64_t)(*p);
                h *= 1099511628211ULL;
            }
            h ^= 0xffULL;
            h *= 1099511628211ULL;
            uint64_t sh = d->source_hash;
            for (int b = 0; b < 8; b++) {
                h ^= (sh >> (b * 8)) & 0xffULL;
                h *= 1099511628211ULL;
            }
            uint32_t ln = (uint32_t)d->line_number;
            for (int b = 0; b < 4; b++) {
                h ^= (ln >> (b * 8)) & 0xffULL;
                h *= 1099511628211ULL;
            }
        }
    }
    if (!engine_on || !has_rule)
        return 0;
    return h ? h : 1ULL;
}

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

static void print_json_escaped_len(const char *s, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)s[i];
        switch (ch) {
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
            if (ch < 0x20)
                printf("\\u%04x", (unsigned)ch);
            else
                putchar((int)ch);
            break;
        }
    }
}

static size_t match_redact_secret_at(const explain_report_t *rep, const char *p)
{
    if (!rep || !p)
        return 0;
    size_t best = 0;
    for (int i = 0; i < rep->redact_secret_count; i++) {
        const char *sec = rep->redact_secrets[i];
        if (!sec)
            continue;
        size_t slen = strlen(sec);
        if (slen > best && strncmp(p, sec, slen) == 0)
            best = slen;
    }
    return best;
}

static void print_redacted_json(const explain_report_t *rep, const char *s)
{
    putchar('"');
    if (s) {
        const char *p = s;
        while (*p) {
            size_t m = match_redact_secret_at(rep, p);
            if (m > 0) {
                fputs("<redacted>", stdout);
                p += m;
            } else {
                print_json_escaped_len(p, 1);
                p++;
            }
        }
    }
    putchar('"');
}

static void print_redacted_text(const explain_report_t *rep, const char *s)
{
    if (!s)
        return;
    const char *p = s;
    while (*p) {
        size_t m = match_redact_secret_at(rep, p);
        if (m > 0) {
            fputs("<redacted>", stdout);
            p += m;
        } else {
            putchar((unsigned char)*p);
            p++;
        }
    }
}

static const char *redact_header_value(const explain_report_t *rep, const char *name,
                                       const char *value)
{
    if (name && is_sensitive_header(rep, name)) {
        if (value && strncasecmp(value, "Basic ", 6) == 0)
            return "Basic <redacted>";
        if (value && strncasecmp(value, "Bearer ", 7) == 0)
            return "Bearer <redacted>";
        if (value && strncasecmp(value, "ApiKey ", 7) == 0)
            return "ApiKey <redacted>";
        return "<redacted>";
    }
    return value ? value : "";
}

static void print_header_value_json(const explain_report_t *rep, const char *name,
                                    const char *value)
{
    if (name && is_sensitive_header(rep, name))
        print_json_escaped(redact_header_value(rep, name, value));
    else
        print_redacted_json(rep, value);
}

static void print_header_value_text(const explain_report_t *rep, const char *name,
                                    const char *value)
{
    if (name && is_sensitive_header(rep, name))
        fputs(redact_header_value(rep, name, value), stdout);
    else
        print_redacted_text(rep, value);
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
    print_redacted_json(rep, rep->initial_uri);
    fputs(",\"query_string\":", stdout);
    print_redacted_json(rep, rep->initial_qs);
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
        print_header_value_json(rep, kv->name, kv->value);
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
        printf(",\"exists\":%s,\"directives\":%d,\"sig_status\":", w->exists ? "true" : "false",
               w->directive_count);
        print_json_escaped(w->sig_status[0] ? w->sig_status : "off");
        fputs(",\"sig_kid\":", stdout);
        print_json_escaped(w->sig_kid);
        printf(",\"sig_version\":%" PRIu64 ",\"parse_errors\":%d}", w->sig_version,
               w->parse_errors);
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
        print_redacted_json(rep, ev->detail);
        if (ev->parity_case[0]) {
            fputs(",\"parity\":{\"case\":", stdout);
            print_json_escaped(ev->parity_case);
            fputs(",\"apache_equivalent\":", stdout);
            print_redacted_json(rep, ev->apache_equiv);
            fputs(",\"note\":", stdout);
            print_redacted_json(rep, ev->parity_note);
            putchar('}');
        }
        putchar('}');
    }
    fputs("]", stdout);

    /* VerifiedBot & BOT_SCORE */
    printf(",\"verified_bot\":{\"active\":%s", rep->vb_eval.active ? "true" : "false");
    if (rep->vb_eval.active) {
        printf(",\"verified\":%s,\"spoofed\":%s,\"result\":",
               rep->vb_eval.verified ? "true" : "false", rep->vb_eval.spoofed ? "true" : "false");
        print_json_escaped(verified_bot_result_str(rep->vb_eval.result_code));
        fputs(",\"bot_id\":", stdout);
        print_json_escaped(rep->vb_eval.verified ? rep->vb_eval.bot_id : "");
        fputs(",\"method\":", stdout);
        print_json_escaped(verified_bot_method_str(rep->vb_eval.result_code));
        fputs(",\"assurance\":", stdout);
        print_json_escaped(verified_bot_assurance_str(rep->vb_eval.assurance));
        fputs(",\"category\":", stdout);
        print_json_escaped(verified_bot_category_str(rep->vb_eval.category, rep->vb_eval.verified));
        fputs(",\"effective_ip\":", stdout);
        print_json_escaped(rep->vb_eval.effective_ip);
        printf(",\"bot_score\":%u,\"reasons\":", (unsigned)rep->vb_eval.bot_score);
        print_json_escaped(rep->vb_eval.reasons);
    }
    putchar('}');

    /* Verdict */
    const char *loc = explain_session_get_location(es);
    const char *www = explain_session_get_www_authenticate(es);
    const char *ct = explain_session_get_content_type(es);
    printf(",\"verdict\":{\"status\":%d,\"uri\":", explain_session_get_status(es));
    print_redacted_json(rep, explain_session_get_uri(es));
    fputs(",\"query_string\":", stdout);
    print_redacted_json(rep, explain_session_get_query_string(es));
    printf(",\"rewritten\":%s,\"location\":", explain_session_get_rewritten(es) ? "true" : "false");
    if (loc)
        print_redacted_json(rep, loc);
    else
        fputs("null", stdout);
    fputs(",\"www_authenticate\":", stdout);
    if (www)
        print_redacted_json(rep, www);
    else
        fputs("null", stdout);
    fputs(",\"content_type\":", stdout);
    if (ct)
        print_redacted_json(rep, ct);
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
        print_header_value_json(rep, kv->name, kv->value);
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
        if (is_sensitive_env_name(rep, kv->name))
            print_json_escaped("<redacted>");
        else
            print_redacted_json(rep, kv->value);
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
        print_redacted_json(rep, kv->value);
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
        print_redacted_json(rep, lg->message);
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
        print_redacted_json(rep, ar->detail);
        putchar('}');
    }
    fputs("]", stdout);

    /* Deduplicated top-level parity_divergences */
    fputs(",\"parity_divergences\":[", stdout);
    int first_pd = 1;
    for (int i = 0; i < rep->event_count; i++) {
        const explain_stage_event_t *ev = &rep->events[i];
        if (!ev->parity_case[0])
            continue;
        int dup = 0;
        for (int j = 0; j < i; j++) {
            if (rep->events[j].parity_case[0] &&
                strcmp(rep->events[j].parity_case, ev->parity_case) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup)
            continue;
        if (!first_pd)
            putchar(',');
        first_pd = 0;
        fputs("{\"case\":", stdout);
        print_json_escaped(ev->parity_case);
        fputs(",\"apache_equivalent\":", stdout);
        print_redacted_json(rep, ev->apache_equiv);
        fputs(",\"note\":", stdout);
        print_redacted_json(rep, ev->parity_note);
        putchar('}');
    }
    fputs("]}\n", stdout);
}

static void print_text_report(const explain_opts_t *opts, const explain_session_t *es,
                              const explain_report_t *rep)
{
    printf("request  %s ", opts->method);
    print_redacted_text(rep, rep->initial_uri);
    if (rep->initial_qs[0]) {
        putchar('?');
        print_redacted_text(rep, rep->initial_qs);
    }
    printf(" (host=%s, ip=%s, https=%s)\n", opts->host, opts->ip, opts->https ? "on" : "off");
    printf("fidelity %s\n", rep->has_simulated_hit ? "simulated" : "exact");

    for (int i = 0; i < rep->walk_trace.walked_count; i++) {
        const htaccess_trace_walked_t *w = &rep->walk_trace.walked[i];
        printf("%-8s %s (%s, %d directives, sig=%s", i == 0 ? "walked" : "", w->path,
               w->exists ? "found" : "absent", w->directive_count,
               w->sig_status[0] ? w->sig_status : "off");
        if (w->sig_kid[0])
            printf(" kid=%s v=%" PRIu64, w->sig_kid, w->sig_version);
        if (w->parse_errors > 0)
            printf(", parse_errors=%d", w->parse_errors);
        fputs(")\n", stdout);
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
        printf("%-8s [%-12s] L%-4d %-20s %-9s (%s) ", i == 0 ? "trace" : "", ev->stage,
               ev->line_number, ev->directive, ev->outcome, ev->fidelity);
        print_redacted_text(rep, ev->detail);
        putchar('\n');
        if (ev->parity_case[0]) {
            printf("  parity [%s] Apache: ", ev->parity_case);
            print_redacted_text(rep, ev->apache_equiv);
            fputs(" | LiteHTTPD: ", stdout);
            print_redacted_text(rep, ev->parity_note);
            putchar('\n');
        }
    }

    if (rep->vb_eval.active && !rep->vb_eval.eval_error) {
        printf("bot_auth verified=%s bot=%s method=%s assurance=%s spoofed=%d score=%u "
               "reasons=%s ip=%s\n",
               rep->vb_eval.verified ? "yes" : "no",
               rep->vb_eval.verified ? rep->vb_eval.bot_id : "<none>",
               verified_bot_method_str(rep->vb_eval.result_code)[0]
                   ? verified_bot_method_str(rep->vb_eval.result_code)
                   : "none",
               verified_bot_assurance_str(rep->vb_eval.assurance)[0]
                   ? verified_bot_assurance_str(rep->vb_eval.assurance)
                   : "none",
               rep->vb_eval.spoofed, (unsigned)rep->vb_eval.bot_score, rep->vb_eval.reasons,
               rep->vb_eval.effective_ip);
    }

    const char *loc = explain_session_get_location(es);
    printf("verdict  HTTP %d", explain_session_get_status(es));
    if (loc) {
        fputs(" -> Location: ", stdout);
        print_redacted_text(rep, loc);
    } else if (explain_session_get_rewritten(es)) {
        fputs(" -> URI: ", stdout);
        print_redacted_text(rep, explain_session_get_uri(es));
        const char *fqs = explain_session_get_query_string(es);
        if (fqs && fqs[0]) {
            putchar('?');
            print_redacted_text(rep, fqs);
        }
    }
    putchar('\n');

    int first = 1;
    for (const explain_kv_t *kv = explain_session_resp_headers(es); kv; kv = kv->next) {
        printf("%-8s %s: ", first ? "headers" : "", kv->name);
        print_header_value_text(rep, kv->name, kv->value);
        putchar('\n');
        first = 0;
    }
    first = 1;
    for (const explain_kv_t *kv = explain_session_env_vars(es); kv; kv = kv->next) {
        printf("%-8s %s=", first ? "env" : "", kv->name);
        if (is_sensitive_env_name(rep, kv->name))
            fputs("<redacted>", stdout);
        else
            print_redacted_text(rep, kv->value);
        putchar('\n');
        first = 0;
    }
    first = 1;
    for (const explain_kv_t *kv = explain_session_php_inis(es); kv; kv = kv->next) {
        printf("%-8s %s = ", first ? "php_ini" : "", kv->name);
        print_redacted_text(rep, kv->value);
        putchar('\n');
        first = 0;
    }
    for (int i = 0; i < rep->assertion_count; i++) {
        const explain_assert_result_t *ar = &rep->assertions[i];
        printf("%-8s [%s] %s (", i == 0 ? "assert" : "", ar->passed ? "PASS" : "FAIL", ar->check);
        print_redacted_text(rep, ar->detail);
        fputs(")\n", stdout);
    }
}

/* ------------------------------------------------------------------ */
/*  Assertion evaluator                                                */
/* ------------------------------------------------------------------ */

static int run_assertions(const explain_opts_t *opts, const explain_session_t *es,
                          explain_report_t *rep)
{
    int any_requested = opts->has_expect_status || opts->expect_location != NULL ||
                        opts->expect_uri != NULL || opts->expect_header_count > 0 ||
                        opts->expect_verified_bot != NULL || opts->has_expect_bot_score_min ||
                        opts->has_expect_bot_score_max;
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

    if (opts->expect_verified_bot) {
        int want_none = (opts->expect_verified_bot[0] == '\0' ||
                         strcasecmp(opts->expect_verified_bot, "none") == 0);
        int ok = 0;
        if (rep->vb_eval.active && !rep->vb_eval.eval_error) {
            if (want_none)
                ok = (!rep->vb_eval.verified);
            else
                ok = (rep->vb_eval.verified &&
                      strcmp(rep->vb_eval.bot_id, opts->expect_verified_bot) == 0);
        }
        char detail[256];
        snprintf(detail, sizeof(detail), "expected='%s', actual='%s'%s", opts->expect_verified_bot,
                 (rep->vb_eval.active && rep->vb_eval.verified) ? rep->vb_eval.bot_id : "none",
                 rep->vb_eval.active ? "" : " (VerifiedBot inactive)");
        record_assertion(rep, "verified_bot", ok, detail);
        if (!ok)
            failed = 1;
    }

    if (opts->has_expect_bot_score_min) {
        int actual = (int)rep->vb_eval.bot_score;
        int ok =
            rep->vb_eval.active && !rep->vb_eval.eval_error && actual >= opts->expect_bot_score_min;
        char check[64], detail[128];
        snprintf(check, sizeof(check), "bot_score >= %d", opts->expect_bot_score_min);
        snprintf(detail, sizeof(detail), "actual=%d%s", actual,
                 rep->vb_eval.active ? "" : " (VerifiedBot inactive)");
        record_assertion(rep, check, ok, detail);
        if (!ok)
            failed = 1;
    }

    if (opts->has_expect_bot_score_max) {
        int actual = (int)rep->vb_eval.bot_score;
        int ok =
            rep->vb_eval.active && !rep->vb_eval.eval_error && actual <= opts->expect_bot_score_max;
        char check[64], detail[128];
        snprintf(check, sizeof(check), "bot_score <= %d", opts->expect_bot_score_max);
        snprintf(detail, sizeof(detail), "actual=%d%s", actual,
                 rep->vb_eval.active ? "" : " (VerifiedBot inactive)");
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
            opts->host_explicit = 1;
        } else if (strcmp(a, "--ua") == 0 && i + 1 < argc) {
            opts->ua = argv[++i];
        } else if (strcmp(a, "--allow-override") == 0 && i + 1 < argc) {
            opts->allow_override = argv[++i];
        } else if (strcmp(a, "--allow-override-list") == 0 && i + 1 < argc) {
            opts->allow_override_list = argv[++i];
        } else if (strcmp(a, "--policy-signing") == 0 && i + 1 < argc) {
            opts->policy_signing = argv[++i];
        } else if (strcmp(a, "--policy-domain") == 0 && i + 1 < argc) {
            opts->policy_domain = argv[++i];
        } else if (strcmp(a, "--policy-pubkey") == 0 && i + 1 < argc) {
            opts->policy_pubkey = argv[++i];
        } else if (strcmp(a, "--policy-manifest") == 0 && i + 1 < argc) {
            opts->policy_manifest = argv[++i];
        } else if (strcmp(a, "--on-policy-error") == 0 && i + 1 < argc) {
            opts->on_policy_error = argv[++i];
        } else if (strcmp(a, "--bot-bundle") == 0 && i + 1 < argc) {
            opts->bot_bundle = argv[++i];
        } else if (strcmp(a, "--trusted-proxies") == 0 && i + 1 < argc) {
            opts->trusted_proxies = argv[++i];
        } else if (strcmp(a, "--bot-now") == 0 && i + 1 < argc) {
            char *ep = NULL;
            errno = 0;
            long long v = strtoll(argv[++i], &ep, 10);
            if (errno != 0 || !ep || *ep != '\0' || v <= 0) {
                fprintf(stderr, "error: invalid --bot-now Unix timestamp\n");
                return -1;
            }
            opts->bot_now = (int64_t)v;
        } else if (strcmp(a, "--sim-http-fails") == 0 && i + 1 < argc) {
            char *ep = NULL;
            errno = 0;
            unsigned long v = strtoul(argv[++i], &ep, 10);
            if (errno != 0 || !ep || *ep != '\0' || v > 1000000UL) {
                fprintf(stderr, "error: invalid --sim-http-fails value\n");
                return -1;
            }
            opts->sim_http_fails = (uint32_t)v;
        } else if (strcmp(a, "--sim-challenge-fails") == 0 && i + 1 < argc) {
            char *ep = NULL;
            errno = 0;
            unsigned long v = strtoul(argv[++i], &ep, 10);
            if (errno != 0 || !ep || *ep != '\0' || v > 1000000UL) {
                fprintf(stderr, "error: invalid --sim-challenge-fails value\n");
                return -1;
            }
            opts->sim_challenge_fails = (uint32_t)v;
        } else if (strcmp(a, "--sim-pow-cleared") == 0) {
            opts->sim_pow_cleared = 1;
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
        } else if (strcmp(a, "--expect-verified-bot") == 0 && i + 1 < argc) {
            opts->expect_verified_bot = argv[++i];
        } else if (strcmp(a, "--expect-bot-score-min") == 0 && i + 1 < argc) {
            char *ep = NULL;
            long v = strtol(argv[++i], &ep, 10);
            if (!ep || *ep != '\0' || v < 0 || v > 100) {
                fprintf(stderr, "error: --expect-bot-score-min must be 0..100\n");
                return -1;
            }
            opts->has_expect_bot_score_min = 1;
            opts->expect_bot_score_min = (int)v;
        } else if (strcmp(a, "--expect-bot-score-max") == 0 && i + 1 < argc) {
            char *ep = NULL;
            long v = strtol(argv[++i], &ep, 10);
            if (!ep || *ep != '\0' || v < 0 || v > 100) {
                fprintf(stderr, "error: --expect-bot-score-max must be 0..100\n");
                return -1;
            }
            opts->has_expect_bot_score_max = 1;
            opts->expect_bot_score_max = (int)v;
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
    if (opts.policy_signing)
        setenv("LITEHTTPD_POLICY_SIGNING", opts.policy_signing, 1);
    if (opts.policy_domain)
        setenv("LITEHTTPD_POLICY_DOMAIN", opts.policy_domain, 1);
    if (opts.policy_pubkey)
        setenv("LITEHTTPD_POLICY_PUBKEY_FILE", opts.policy_pubkey, 1);
    if (opts.policy_manifest)
        setenv("LITEHTTPD_POLICY_MANIFEST_FILE", opts.policy_manifest, 1);
    if (opts.on_policy_error)
        setenv("LITEHTTPD_ON_POLICY_ERROR", opts.on_policy_error, 1);

    explain_session_t *es = explain_session_create();
    if (!es) {
        free(rep);
        return 1;
    }
    lsi_session_t *session = explain_session_handle(es);

    explain_session_set_doc_root(es, rep->real_root);
    explain_session_set_uri(es, rep->initial_uri);
    explain_session_set_org_uri(es, opts.uri_arg);
    explain_session_set_query_string(es, rep->initial_qs);
    explain_session_set_method(es, opts.method);
    explain_session_set_client_ip(es, opts.ip);
    explain_session_set_https(es, opts.https);

    int has_custom_host_hdr = 0;
    int has_custom_ua_hdr = 0;
    for (int i = 0; i < opts.header_count; i++) {
        const char *h = opts.headers[i];
        const char *colon = strchr(h, ':');
        if (colon && colon > h) {
            size_t nl = (size_t)(colon - h);
            if (nl == 4 && strncasecmp(h, "Host", 4) == 0)
                has_custom_host_hdr = 1;
            else if (nl == 10 && strncasecmp(h, "User-Agent", 10) == 0)
                has_custom_ua_hdr = 1;
        }
    }
    if (opts.host_explicit || !has_custom_host_hdr)
        explain_session_append_req_header(es, "Host", opts.host);
    if (opts.ua && !has_custom_ua_hdr)
        explain_session_append_req_header(es, "User-Agent", opts.ua);

    for (int i = 0; i < opts.header_count; i++) {
        const char *h = opts.headers[i];
        const char *colon = strchr(h, ':');
        if (!colon || colon == h) {
            size_t bad_nlen = colon ? (size_t)(colon - h) : strcspn(h, " \t");
            fprintf(stderr, "litehttpd-explain: invalid --header '%.*s' (expected 'Name: Value')\n",
                    (int)(bad_nlen > 64u ? 64u : bad_nlen), h);
            free_redact_secrets(rep);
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
        explain_session_append_req_header(es, hname, val);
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
            fprintf(stderr, "litehttpd-explain: invalid --env entry (expected 'KEY=VALUE')\n");
            free_redact_secrets(rep);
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

    add_sensitive_header(rep, "Authorization");
    add_sensitive_header(rep, "X-API-Key");
    snapshot_redact_secrets(rep, es);

    /* CLI simulation runs as an unprivileged developer/CI user: allow user-owned
     * trust-root files while still rejecting symlinks and group/world-writable paths. */
    policy_integrity_set_cli_nonroot_ok(1);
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

    collect_sensitive_headers_rec(rep, dirs, 0);
    snapshot_redact_secrets(rep, es);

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

    /* Stage 2b: VerifiedBot & BOT_SCORE (BEFORE SetEnv/RequestHeader/AIPolicy/<If>) */
    {
        vb_eval_opts_t vb_opts = {
            .bundle_path_override = opts.bot_bundle,
            .trusted_proxies_override = opts.trusted_proxies,
            .now_override = opts.bot_now,
            .reputation_fn = NULL,
            .replay_fn = NULL,
            .sim_http_fails = opts.sim_http_fails,
            .sim_challenge_fails = opts.sim_challenge_fails,
            .sim_pow_cleared = opts.sim_pow_cleared,
            .sim_ip_blocked = 0,
        };
        if (exec_verified_bot_evaluate(session, dirs, &vb_opts, &rep->vb_eval) != 0) {
            lsi_session_set_status(session, 500);
            lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
            rep->ai_self_responded = 1;
            record_event(
                rep, "verified-bot", 0, "VerifiedBot", "ERROR", "exact",
                "Trust bundle missing/invalid or proxy config error -> fail-closed HTTP 500");
            apply_error_and_always_headers(session, dirs, rep);
            goto emit_output;
        }
        htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 1);
        if (rctx)
            rctx->vb_eval = rep->vb_eval;
        if (rep->vb_eval.active) {
            char detail[320];
            snprintf(detail, sizeof(detail),
                     "result=%.24s bot=%.48s spoofed=%d score=%u reasons=%.96s ip=%.48s",
                     verified_bot_result_str(rep->vb_eval.result_code),
                     rep->vb_eval.verified ? rep->vb_eval.bot_id : "<none>", rep->vb_eval.spoofed,
                     (unsigned)rep->vb_eval.bot_score, rep->vb_eval.reasons,
                     rep->vb_eval.effective_ip);
            record_event(rep, "verified-bot", 0, "VerifiedBot", "HIT", "exact", detail);
        }
    }

    /* Stage 3a: AIPolicy Stage 1 (classification + AIPolicyVerify + AI_BOT_* env export,
     * mirrors mod_htaccess.c (0a)) */
    if (exec_ai_policy_classify_ex(session, dirs, &rep->vb_eval, &rep->ai_eval) != 0) {
        lsi_session_set_status(session, 500);
        lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
        lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
        rep->ai_self_responded = 1;
        record_event(rep, "aipolicy", 0, "AIPolicy", "ERROR", "exact",
                     "AIPolicy classification failed (rule cap / internal error) -> HTTP 500");
        apply_error_and_always_headers(session, dirs, rep);
        goto emit_output;
    }
    if (rep->ai_eval.active) {
        char detail[256];
        snprintf(detail, sizeof(detail), "category=%s bot=%s action=%s%s",
                 ai_policy_category_str(rep->ai_eval.category),
                 rep->ai_eval.bot_name[0] ? rep->ai_eval.bot_name : "<none>",
                 ai_policy_action_str(rep->ai_eval.effective_action, rep->ai_eval.exempt_matched),
                 rep->ai_eval.exempt_matched ? " (exempt)" : "");
        record_event(rep, "aipolicy", 0, "AIPolicy", "HIT", "exact", detail);
    }

    /* Stage 3b: conditional env directives (SetEnvIf / SetEnvIfNoCase / BrowserMatch,
     * mirrors mod_htaccess.c (0b) before Edge Auth and ACLs) */
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_SETENVIF || d->type == DIR_SETENVIF_NOCASE) {
            exec_setenvif(session, d);
            record_event(rep, "env", d->line_number,
                         d->type == DIR_SETENVIF_NOCASE ? "SetEnvIfNoCase" : "SetEnvIf", "HIT",
                         "exact", d->name ? d->name : "");
        } else if (d->type == DIR_BROWSER_MATCH) {
            exec_browser_match(session, d);
            record_event(rep, "env", d->line_number, "BrowserMatch", "HIT", "exact",
                         d->name ? d->name : "");
        }
    }

    /* Stage 3c: Native Edge Auth (EdgeApiKey / EdgeApiKeyHeader / EdgeJwtVerify,
     * mirrors mod_htaccess.c (a-edge)) */
    if (eval_edge_auth_explain(session, dirs, explain_session_get_uri(es),
                               extract_filename(explain_session_get_uri(es)), opts.method,
                               opts.bot_now, rep, "directory")) {
        apply_error_and_always_headers(session, dirs, rep);
        goto emit_output;
    }

    /* Stage 4: Top-level ACL/Auth then scoped containers (<Files>, <FilesMatch>, <Limit>,
     * <LimitExcept>, <If> ACL/Auth — mirrors mod_htaccess.c (a), (a3), (a4), (a4b)) */
    auth_cfg_t top_auth_cfg;
    auth_collect_config(dirs, NULL, &top_auth_cfg);
    const char *filename = extract_filename(explain_session_get_uri(es));
    int denied = 0;

    if (eval_scope_acl_and_auth(session, dirs, opts.ip, NULL, rep, "directory"))
        denied = 1;

    for (const htaccess_directive_t *d = dirs; d && !denied;) {
        if (d->type == DIR_FILES) {
            int matched = (d->name && fnmatch(d->name, filename, 0) == 0);
            record_event(rep, "scopes", d->line_number, "<Files>", matched ? "HIT" : "MISS",
                         "exact", d->name ? d->name : "");
            if (matched) {
                record_skipped_container_request_headers(session, d->data.files.children, rep,
                                                         "<Files>", 0);
                if (container_acl_denies(d->data.files.children, session, opts.ip, &top_auth_cfg,
                                         rep, "<Files>"))
                    denied = 1;
            }
            d = d->next;
        } else if (d->type == DIR_FILES_MATCH) {
            int matched = (d->data.files_match.pattern &&
                           fm_regex_matches(d->data.files_match.pattern, filename) == 1);
            record_event(rep, "scopes", d->line_number, "<FilesMatch>", matched ? "HIT" : "MISS",
                         "exact", d->data.files_match.pattern ? d->data.files_match.pattern : "");
            if (matched) {
                record_skipped_container_request_headers(session, d->data.files_match.children, rep,
                                                         "<FilesMatch>", 0);
                if (container_acl_denies(d->data.files_match.children, session, opts.ip,
                                         &top_auth_cfg, rep, "<FilesMatch>"))
                    denied = 1;
            }
            d = d->next;
        } else if (d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) {
            int matched = limit_should_exec(d, opts.method);
            const char *tag = (d->type == DIR_LIMIT) ? "<Limit>" : "<LimitExcept>";
            record_event(rep, "scopes", d->line_number, tag, matched ? "HIT" : "MISS", "exact",
                         d->data.limit.methods ? d->data.limit.methods : "");
            if (matched) {
                record_skipped_container_request_headers(session, d->data.limit.children, rep, tag,
                                                         0);
                if (container_acl_denies(d->data.limit.children, session, opts.ip, &top_auth_cfg,
                                         rep, tag))
                    denied = 1;
            }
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

    if (denied) {
        apply_error_and_always_headers(session, dirs, rep);
        goto emit_output;
    }

    /* Stage 5: AIPolicy Stage 2 (runtime enforcement: allow / 403 / 402 / challenge,
     * mirrors mod_htaccess.c (a-1b)) */
    if (rep->ai_eval.active) {
        int ai_rc = exec_ai_policy_enforce(session, &rep->ai_eval);
        if (ai_rc == AI_POLICY_RC_DENY) {
            rep->ai_self_responded = 1;
            char detail[256];
            snprintf(detail, sizeof(detail), "AIPolicy %s for %s (%s) -> HTTP %d",
                     ai_policy_action_str(rep->ai_eval.effective_action, 0),
                     ai_policy_category_str(rep->ai_eval.category),
                     rep->ai_eval.bot_name[0] ? rep->ai_eval.bot_name : "bot",
                     lsi_session_get_status(session));
            record_event(rep, "aipolicy", 0, "AIPolicy", "DENIED", "exact", detail);
            apply_error_and_always_headers(session, dirs, rep);
            goto emit_output;
        }
        if (ai_rc == AI_POLICY_RC_CHALLENGE) {
            int bc_enable_state = 0;
            for (const htaccess_directive_t *d = dirs; d; d = d->next) {
                if (d->type == DIR_BOT_CHALLENGE && d->value)
                    bc_enable_state = (strcasecmp(d->value, "On") == 0) ? 1 : -1;
            }
            if (bc_enable_state == -1) {
                lsi_session_set_status(session, 403);
                exec_ai_policy_apply_resp_headers(session, &rep->ai_eval);
                lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
                lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache",
                                            8);
                rep->ai_self_responded = 1;
                record_event(
                    rep, "aipolicy", 0, "AIPolicy", "DENIED", "exact",
                    "AIPolicy challenge blocked by explicit BotChallenge Off -> fail-closed 403");
                apply_error_and_always_headers(session, dirs, rep);
                goto emit_output;
            }
            record_event(rep, "aipolicy", 0, "AIPolicy", "SIMULATED", "simulated",
                         "AIPolicy challenge -> isolated BotChallenge PoW (simulated offline)");
        }
    }

    /* Stage 6: redirect (Redirect / RedirectPermanent / RedirectTemp / RedirectMatch,
     * mirrors mod_htaccess.c (b)) */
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
            int qlen_before = 0;
            const char *qs_before = lsi_session_get_query_string(session, &qlen_before);
            int had_qs = (qs_before && qlen_before > 0);
            if (exec_redirect_match(session, d) > 0) {
                char detail[256];
                snprintf(detail, sizeof(detail), "%s -> HTTP %d %s",
                         d->data.redirect.pattern ? d->data.redirect.pattern : "",
                         lsi_session_get_status(session),
                         explain_session_get_location(es) ? explain_session_get_location(es) : "");
                record_event(rep, "redirect", d->line_number, "RedirectMatch", "HIT", "exact",
                             detail);
                maybe_annotate_redirect_frag(rep, d, had_qs);
                apply_error_and_always_headers(session, dirs, rep);
                goto emit_output;
            }
        }
    }

    /* Stage 7: non-terminal request directives (SecRuleEngine, top-level SetEnv,
     * top-level RequestHeader — mirrors mod_htaccess.c (b2)) */
    exec_modsec_bridge(session, dirs);
    {
        const htaccess_directive_t *sec_eff = NULL;
        for (const htaccess_directive_t *d = dirs; d; d = d->next) {
            if (d->type == DIR_SEC_RULE_ENGINE && d->value)
                sec_eff = d;
        }
        if (sec_eff && strcasecmp(sec_eff->value, "Off") == 0) {
            record_event_parity(
                rep, "env", sec_eff->line_number, "SecRuleEngine", "HIT", "exact",
                "SecRuleEngine Off bridged via modsecurity=off env", "SECRULE",
                "Apache 2.4 mod_security2 disables engine per directory",
                "Bridged via modsecurity=off env on OLS 1.9.5+; ignored if vhost sets "
                "'modsecurity always'.");
        } else if (sec_eff && strcasecmp(sec_eff->value, "DetectionOnly") == 0) {
            record_event_parity(rep, "env", sec_eff->line_number, "SecRuleEngine", "HIT", "exact",
                                "SecRuleEngine DetectionOnly bridged as On", "SECRULE",
                                "Apache 2.4 mod_security2 switches to audit-only DetectionOnly",
                                "OLS modsecurity-ls bridge treats DetectionOnly as On; use vhost "
                                "ctl:ruleEngine=DetectionOnly.");
        }
    }
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_SETENV) {
            exec_setenv(session, d);
            char detail[256];
            snprintf(detail, sizeof(detail), "%s=%s", d->name ? d->name : "",
                     d->value ? d->value : "1");
            record_event(rep, "env", d->line_number, "SetEnv", "HIT", "exact", detail);
        } else if (d->type == DIR_REQUEST_HEADER_SET || d->type == DIR_REQUEST_HEADER_UNSET) {
            exec_request_header(session, d);
            record_request_header_event(rep, d, NULL);
        }
    }

    /* Stage 8: rewrite (real rewrite_native_exec, with multi-hop re-walk when
     * an internal rewrite crosses into a new subdirectory .htaccess scope) */
    for (int rw_hop = 0; rw_hop <= 10; rw_hop++) {
        int rewrite_on = 0;
        const char *rewrite_base = NULL;
        uint64_t prev_rw_sig = explain_rewrite_ruleset_sig(dirs);
        for (const htaccess_directive_t *d = dirs; d; d = d->next) {
            if (d->type == DIR_REWRITE_ENGINE && d->name)
                rewrite_on = (strcasecmp(d->name, "On") == 0);
            else if (d->type == DIR_REWRITE_BASE && d->value)
                rewrite_base = d->value;
        }
        if (!rewrite_on)
            break;

        int rw_rc = rewrite_native_exec(session, dirs, rewrite_base);
        if (rw_rc >= 300 && rw_rc < 400) {
            char detail[256];
            snprintf(detail, sizeof(detail), "RewriteRule [R=%d] -> %s", rw_rc,
                     explain_session_get_location(es) ? explain_session_get_location(es) : "");
            record_event(rep, "rewrite", 0, "RewriteRule", "HIT", "exact", detail);
            apply_error_and_always_headers(session, dirs, rep);
            goto emit_output;
        }
        if (rw_rc >= 400 && rw_rc <= 599) {
            lsi_session_set_status(session, rw_rc);
            char detail[128];
            if (rw_rc == 403 || rw_rc == 410) {
                snprintf(detail, sizeof(detail), "RewriteRule [%c] -> HTTP %d",
                         rw_rc == 403 ? 'F' : 'G', rw_rc);
            } else {
                snprintf(detail, sizeof(detail), "RewriteRule [R=%d] -> HTTP %d", rw_rc, rw_rc);
            }
            record_event(rep, "rewrite", 0, "RewriteRule", "DENIED", "exact", detail);
            apply_error_and_always_headers(session, dirs, rep);
            goto emit_output;
        }
        if (rw_rc != 1)
            break;

        if (rw_hop >= 10) {
            lsi_session_set_status(session, 500);
            record_event(rep, "rewrite", 0, "RewriteRule", "ERROR", "exact",
                         "exceeded maximum internal rewrite hops (10) -> HTTP 500");
            apply_error_and_always_headers(session, dirs, rep);
            goto emit_output;
        }

        char detail[256];
        snprintf(detail, sizeof(detail), "internal rewrite -> %s%s%s", explain_session_get_uri(es),
                 explain_session_get_query_string(es)[0] ? "?" : "",
                 explain_session_get_query_string(es));
        record_event(rep, "rewrite", 0, "RewriteRule", "HIT", "exact", detail);
        filename = extract_filename(explain_session_get_uri(es));

        char new_target_dir[PATH_MAX];
        if (compute_target_dir(rep->real_root, explain_session_get_uri(es), new_target_dir,
                               sizeof(new_target_dir), rep->scratch_path,
                               sizeof(rep->scratch_path)) != 0 ||
            strcmp(new_target_dir, rep->target_dir) == 0) {
            break;
        }

        int sub_err = 0;
        htaccess_directive_t *sub_dirs = htaccess_dirwalk_traced(
            session, rep->real_root, new_target_dir, &sub_err, &rep->walk_trace);
        if (sub_err != 0) {
            htaccess_directives_free(sub_dirs);
            lsi_session_set_status(session, 500);
            record_event(rep, "dirwalk", 0, "htaccess_dirwalk", "ERROR", "exact",
                         "fatal target dirwalk error after internal rewrite -> HTTP 500");
            goto emit_output;
        }
        htaccess_directives_free(dirs);
        dirs = sub_dirs;
        snprintf(rep->target_dir, sizeof(rep->target_dir), "%s", new_target_dir);
        if (!dirs)
            goto emit_output;

        collect_sensitive_headers_rec(rep, dirs, 0);
        snapshot_redact_secrets(rep, es);

        if (eval_edge_auth_explain(session, dirs, explain_session_get_uri(es), filename,
                                   opts.method, opts.bot_now, rep, "rewritten-directory")) {
            apply_error_and_always_headers(session, dirs, rep);
            goto emit_output;
        }

        for (const htaccess_directive_t *sd = dirs; sd; sd = sd->next) {
            if (sd->type == DIR_SETENVIF || sd->type == DIR_SETENVIF_NOCASE)
                exec_setenvif(session, sd);
            else if (sd->type == DIR_BROWSER_MATCH)
                exec_browser_match(session, sd);
        }
        if (verified_bot_is_active(dirs)) {
            vb_eval_opts_t vb_opts = {
                .bundle_path_override = opts.bot_bundle,
                .trusted_proxies_override = opts.trusted_proxies,
                .now_override = opts.bot_now,
                .reputation_fn = NULL,
                .replay_fn = NULL,
                .sim_http_fails = opts.sim_http_fails,
                .sim_challenge_fails = opts.sim_challenge_fails,
                .sim_pow_cleared = opts.sim_pow_cleared,
                .sim_ip_blocked = 0,
            };
            if (exec_verified_bot_evaluate(session, dirs, &vb_opts, &rep->vb_eval) != 0) {
                lsi_session_set_status(session, 500);
                record_event(rep, "verifiedbot", 0, "VerifiedBot", "ERROR", "exact",
                             "destination VerifiedBot evaluation failed -> HTTP 500");
                goto emit_output;
            }
        } else if (rep->vb_eval.active) {
            memset(&rep->vb_eval, 0, sizeof(rep->vb_eval));
        }
        if (ai_policy_has_any_directive(dirs)) {
            if (exec_ai_policy_classify_ex(session, dirs, &rep->vb_eval, &rep->ai_eval) != 0) {
                lsi_session_set_status(session, 500);
                goto emit_output;
            }
            int sub_ai = exec_ai_policy_enforce(session, &rep->ai_eval);
            if (sub_ai == AI_POLICY_RC_DENY) {
                rep->ai_self_responded = 1;
                record_event(rep, "aipolicy", 0, "AIPolicy", "DENIED", "exact",
                             "destination AIPolicy denied request");
                apply_error_and_always_headers(session, dirs, rep);
                goto emit_output;
            }
            if (sub_ai == AI_POLICY_RC_CHALLENGE) {
                record_event(rep, "aipolicy", 0, "AIPolicy", "SIMULATED", "simulated",
                             "destination AIPolicy challenge (simulated offline)");
            }
        }

        auth_cfg_t sub_auth;
        auth_collect_config(dirs, NULL, &sub_auth);
        int sub_denied = 0;
        for (const htaccess_directive_t *sd = dirs; sd && !sub_denied;) {
            if (sd->type == DIR_FILES) {
                if (sd->name && fnmatch(sd->name, filename, FNM_PATHNAME | FNM_PERIOD) == 0 &&
                    container_acl_denies(sd->data.files.children, session, opts.ip, &sub_auth, rep,
                                         "<Files>"))
                    sub_denied = 1;
                sd = sd->next;
            } else if (sd->type == DIR_FILES_MATCH) {
                if (sd->data.files_match.pattern &&
                    fm_regex_matches(sd->data.files_match.pattern, filename) == 1 &&
                    container_acl_denies(sd->data.files_match.children, session, opts.ip, &sub_auth,
                                         rep, "<FilesMatch>"))
                    sub_denied = 1;
                sd = sd->next;
            } else if (sd->type == DIR_LIMIT || sd->type == DIR_LIMIT_EXCEPT) {
                if (limit_should_exec(sd, opts.method) &&
                    container_acl_denies(sd->data.limit.children, session, opts.ip, &sub_auth, rep,
                                         "<Limit>"))
                    sub_denied = 1;
                sd = sd->next;
            } else if (sd->type == DIR_IF) {
                int b_taken = 0;
                do {
                    if (!b_taken) {
                        int cnd =
                            (sd->type == DIR_ELSE)
                                ? 1
                                : (eval_expr(session,
                                             (const expr_node_t *)sd->data.if_block.condition) > 0);
                        if (cnd) {
                            b_taken = 1;
                            if (container_acl_denies(sd->data.if_block.children, session, opts.ip,
                                                     &sub_auth, rep, "<If>"))
                                sub_denied = 1;
                        }
                    }
                    sd = sd->next;
                } while (sd && !sub_denied && (sd->type == DIR_ELSEIF || sd->type == DIR_ELSE));
            } else {
                sd = sd->next;
            }
        }
        if (!sub_denied &&
            eval_scope_acl_and_auth(session, dirs, opts.ip, NULL, rep, "rewritten-directory")) {
            sub_denied = 1;
        }
        if (sub_denied) {
            apply_error_and_always_headers(session, dirs, rep);
            goto emit_output;
        }

        uint64_t new_rw_sig = explain_rewrite_ruleset_sig(dirs);
        if (new_rw_sig == 0 || new_rw_sig == prev_rw_sig) {
            break;
        }
    }

    /* Stage 8b: conditionals (<If>/<ElseIf>/<Else> non-ACL request-phase children,
     * mirrors mod_htaccess.c (h)) */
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

    /* Stage 9: defense (simulated — SHM counters & cookies unavailable offline) */
    inspect_defense_stage(session, dirs, explain_session_get_uri(es), rep);

    /* Stage 10: response (DirectoryIndex, FallbackResource, PHP, MIME, Expires, Cache, Header) */
    {
        /* DirectoryIndex / Options -Indexes check when URI resolves to a directory */
        const char *resp_uri = explain_session_get_uri(es);
        int resp_uri_len = resp_uri ? (int)strlen(resp_uri) : 0;
        int resolves_reg = htaccess_uri_resolves_php_path_info(
            session, rep->real_root, (int)strlen(rep->real_root), resp_uri, resp_uri_len, NULL);
        int fn_len = snprintf(rep->scratch_path, sizeof(rep->scratch_path), "%s%s", rep->real_root,
                              resp_uri ? resp_uri : "");
        struct stat fst;
        int is_dir_req = (!resolves_reg && fn_len > 0 && fn_len < (int)sizeof(rep->scratch_path) &&
                          stat(rep->scratch_path, &fst) == 0 && S_ISDIR(fst.st_mode));
        int file_exists = (resolves_reg || (fn_len > 0 && fn_len < (int)sizeof(rep->scratch_path) &&
                                            stat(rep->scratch_path, &fst) == 0));

        if (is_dir_req) {
            int idx_found = 0;
            const htaccess_directive_t *di_start = dirs;
            for (const htaccess_directive_t *d = dirs; d; d = d->next) {
                if (d->type == DIR_DIRECTORY_INDEX && d->value) {
                    const char *p = d->value;
                    while (*p == ' ' || *p == '\t')
                        p++;
                    if (strncasecmp(p, "disabled", 8) == 0) {
                        p += 8;
                        while (*p == ' ' || *p == '\t')
                            p++;
                        if (*p == '\0')
                            di_start = d->next;
                    }
                }
            }
            for (const htaccess_directive_t *d = di_start; d; d = d->next) {
                if (d->type == DIR_DIRECTORY_INDEX) {
                    if (exec_directory_index(session, d, rep->scratch_path) == 1) {
                        idx_found = 1;
                        record_event(rep, "response", d->line_number, "DirectoryIndex", "HIT",
                                     "exact", explain_session_get_uri(es));
                        filename = extract_filename(explain_session_get_uri(es));
                        break;
                    }
                    if (d->value) {
                        const char *p = d->value;
                        int hit_disabled = 0;
                        while (*p) {
                            while (*p == ' ' || *p == '\t')
                                p++;
                            if (!*p)
                                break;
                            const char *ts = p;
                            while (*p && *p != ' ' && *p != '\t')
                                p++;
                            if ((size_t)(p - ts) == 8 && strncasecmp(ts, "disabled", 8) == 0) {
                                hit_disabled = 1;
                                break;
                            }
                        }
                        if (hit_disabled)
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

        /* VerifiedBot, AIPolicy & LSCache bridge run BEFORE explicit Header
         * directives so operators can override if desired. */
        if (rep->vb_eval.active && !rep->ai_self_responded) {
            exec_verified_bot_apply_resp_headers(session, &rep->vb_eval);
        }
        if (rep->ai_eval.active && !rep->ai_self_responded) {
            exec_ai_policy_apply_resp_headers(session, &rep->ai_eval);
        }
        const char *explain_uri = explain_session_get_uri(es);
        int explain_uri_len = explain_uri ? (int)strlen(explain_uri) : 0;
        const char *rw_base = NULL;
        for (const htaccess_directive_t *rd = dirs; rd; rd = rd->next) {
            if (rd->type == DIR_REWRITE_BASE && rd->value)
                rw_base = rd->value;
        }

        cache_bridge_state_t active_state;
        htaccess_collect_cache_state_active(session, dirs, &active_state);

        htaccess_req_ctx_t *rctx_cache = htaccess_req_ctx_get(session, 1);
        if (rctx_cache && htaccess_response_cache_control_is_private(session))
            rctx_cache->upstream_private_lock = 1;

        int pre_cc_optout = htaccess_response_cache_control_vetoes_store(session, &active_state);
        if (pre_cc_optout && rctx_cache)
            rctx_cache->upstream_cache_veto = 1;

        int rw_optout = rewrite_native_inspect_cache_optout(session, dirs, rw_base);
        if (rw_optout && rctx_cache)
            rctx_cache->rewrite_cache_veto = 1;

        if (cache_bridge_state_should_disable_lookup(&active_state) || pre_cc_optout || rw_optout ||
            (rctx_cache && (rctx_cache->esi_cache_veto || rctx_cache->rewrite_cache_veto ||
                            rctx_cache->upstream_cache_veto || rctx_cache->vb_response_lock ||
                            rctx_cache->vb_eval.active || rctx_cache->ai_eval.vary_sig_headers))) {
            if (cache_bridge_apply_veto_env(session, 1) != 0)
                lsi_session_set_status(session, 500);
        }

        htaccess_cc_snapshot_t orig_cc;
        if (htaccess_cc_snapshot_capture(session, &orig_cc) == 0) {
            htaccess_apply_cache_headers_active(session, dirs,
                                                HTACCESS_CACHE_WALK_HDR_CACHE_CONTROL);
            if (!pre_cc_optout && !rw_optout &&
                !(rctx_cache &&
                  (rctx_cache->rewrite_cache_veto || rctx_cache->upstream_cache_veto))) {
                cache_bridge_exec_state(session, &active_state);
            }
            htaccess_apply_cache_headers_active(session, dirs, HTACCESS_CACHE_WALK_HDR_LITESPEED);
            if (htaccess_cc_snapshot_restore_and_free(session, &orig_cc, 1) != 0)
                lsi_session_set_status(session, 500);
        } else {
            pre_cc_optout = 1;
            if (rctx_cache) {
                rctx_cache->upstream_cache_veto = 1;
                rctx_cache->upstream_private_lock = 1;
            }
            if (cache_bridge_apply_veto_env(session, 1) != 0)
                lsi_session_set_status(session, 500);
            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
            (void)htaccess_cc_snapshot_restore_and_free(session, &orig_cc, 0);
        }
        exec_header_reset_shadow_session(session);
        if (rctx_cache) {
            rctx_cache->cache_bridge_applied = 1;
            rctx_cache->rcvd_cache_headers_applied = 1;
        }

        /* Match on_send_resp_header() stage order:
         * top-level Header/php/info -> <Files> -> <FilesMatch> -> MIME -> <If> -> Expires. */
        for (const htaccess_directive_t *d = dirs; d; d = d->next) {
            switch (d->type) {
            case DIR_PHP_VALUE:
                if (exec_php_value(session, d) != LSI_OK) {
                    lsi_session_set_status(session, 500);
                    record_event(rep, "response", d->line_number, "php_value", "DENIED", "exact",
                                 "failed to apply PHP directive -> HTTP 500");
                    apply_error_and_always_headers(session, dirs, rep);
                    goto emit_output;
                }
                record_event(rep, "response", d->line_number, "php_value", "HIT", "exact",
                             d->name ? d->name : "");
                break;
            case DIR_PHP_FLAG:
                if (exec_php_flag(session, d) != LSI_OK) {
                    lsi_session_set_status(session, 500);
                    record_event(rep, "response", d->line_number, "php_flag", "DENIED", "exact",
                                 "failed to apply PHP directive -> HTTP 500");
                    apply_error_and_always_headers(session, dirs, rep);
                    goto emit_output;
                }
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
            case DIR_ESI_ENABLE:
                if (d->value && strcasecmp(d->value, "On") == 0)
                    record_event(rep, "response", d->line_number, "EsiEnable", "HIT", "exact",
                                 "ESI enabled");
                break;
            case DIR_ESI_REQUIRE_RESPONSE_HEADER:
                record_event(rep, "response", d->line_number, "EsiRequireResponseHeader", "HIT",
                             "exact", d->value ? d->value : "");
                break;
            case DIR_ESI_INCLUDE_ALLOW_PREFIX:
                record_event(rep, "response", d->line_number, "EsiIncludeAllowPrefix", "HIT",
                             "exact", d->value ? d->value : "");
                break;
            case DIR_CACHE_LOOKUP:
                record_event(rep, "response", d->line_number, "CacheLookup", "HIT", "exact",
                             d->value ? d->value : "");
                break;
            case DIR_LITEMAGE:
                if (d->value && strcasecmp(d->value, "on") == 0) {
                    record_event_parity(
                        rep, "response", d->line_number, "LiteMage", "SKIPPED", "enterprise-only",
                        d->value, "LITEMAGE", "LSWS Enterprise enables LiteMage ESI hole-punching",
                        "LiteMage on is ignored as enterprise-only on open-source OLS.");
                } else {
                    record_event(rep, "response", d->line_number, "LiteMage", "SKIPPED", "exact",
                                 d->value ? d->value : "");
                }
                break;
            default:
                if (htaccess_is_header_directive(d->type)) {
                    if (!(rctx_cache && cache_bridge_should_skip_send_header(
                                            rctx_cache->rcvd_cache_headers_applied,
                                            rctx_cache->local_cache_hit, d->name))) {
                        exec_header(session, d);
                    }
                    record_event(rep, "response", d->line_number, "Header", "HIT", "exact",
                                 d->name ? d->name : "");
                }
                break;
            }
        }

        for (const htaccess_directive_t *d = dirs; d; d = d->next) {
            if (d->type == DIR_FILES && d->name &&
                htaccess_uri_matches_files_pattern(d->name, explain_uri, explain_uri_len)) {
                run_files_block_response(session, d->data.files.children, filename, rep,
                                         rctx_cache);
            }
        }

        for (const htaccess_directive_t *d = dirs; d; d = d->next) {
            if (d->type == DIR_FILES_MATCH)
                (void)exec_files_match(session, d, filename);
        }

        for (const htaccess_directive_t *d = dirs; d; d = d->next) {
            switch (d->type) {
            case DIR_DEFAULT_TYPE:
                if (d->value && !explain_session_get_content_type(es))
                    lsi_session_set_resp_content_type(session, d->value, (int)strlen(d->value));
                break;
            case DIR_ADD_TYPE:
                exec_add_type(session, d, filename);
                break;
            case DIR_FORCE_TYPE:
                exec_force_type(session, d);
                record_event(rep, "response", d->line_number, "ForceType", "HIT", "exact",
                             d->value ? d->value : "");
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
            default:
                break;
            }
        }

        for (const htaccess_directive_t *d = dirs; d;) {
            if (d->type == DIR_IF)
                run_if_chain_response(session, &d, filename, rep);
            else
                d = d->next;
        }

        const char *ct = explain_session_get_content_type(es);
        exec_expires(session, dirs, ct ? ct : "text/html");
        {
            int esi_active = cache_bridge_state_has_esi(&active_state);
            int xcc_len = 0;
            const char *xcc = lsi_session_get_resp_header_by_name(
                session, "X-LiteSpeed-Cache-Control", 25, &xcc_len);
            int resp_cc_optout =
                htaccess_response_cache_control_vetoes_store(session, &active_state);
            int optout_veto =
                pre_cc_optout || rw_optout || resp_cc_optout ||
                (rctx_cache && (rctx_cache->rewrite_cache_veto || rctx_cache->upstream_cache_veto));
            int esi_veto =
                (rctx_cache && rctx_cache->esi_cache_veto) ||
                (xcc && xcc_len > 0 && cache_bridge_value_has_esi_on(xcc, (size_t)xcc_len)) ||
                (esi_active && xcc && xcc_len > 0);
            int priv_invalid = 0;
            if (rctx_cache && rctx_cache->upstream_private_lock && xcc && xcc_len > 0 &&
                !cache_bridge_value_is_optout(xcc, (size_t)xcc_len)) {
                int has_priv = cache_bridge_value_has_token(xcc, (size_t)xcc_len, "private");
                int has_pub = cache_bridge_value_has_token(xcc, (size_t)xcc_len, "public") ||
                              cache_bridge_value_has_token(xcc, (size_t)xcc_len, "shared");
                if (!has_priv || has_pub)
                    priv_invalid = 1;
            }
            int vb_lock = (rctx_cache && rctx_cache->vb_response_lock);

            if (optout_veto || esi_veto || esi_active || priv_invalid || vb_lock) {
                check_rewrite_esi_parity(es, dirs, rctx_cache, rep);
                lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache",
                                            8);
                if (cache_bridge_apply_veto_env(session, 1) != 0)
                    lsi_session_set_status(session, 500);
            }
        }
        if (rep->edge_auth_vary_hdr[0] || rep->edge_auth_jwt_hdr[0]) {
            explain_ea_apply_isolation(session, rep);
        }
        if (rep->vb_eval.active || rep->ai_eval.vary_sig_headers) {
            rep->vb_eval.active = 1;
            if (exec_verified_bot_apply_resp_headers(session, &rep->vb_eval) != 0)
                lsi_session_set_status(session, 500);
        } else if (rep->ai_eval.active && rep->ai_eval.has_non_allow_action) {
            static const char *const vary_ua[] = {"User-Agent"};
            (void)htaccess_merge_vary_tokens(session, vary_ua, 1);
        }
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
    verified_bot_reset_cache_for_test();
    htaccess_cache_destroy();
    free_redact_secrets(rep);
    explain_session_destroy(es);
    free(rep);
    return exit_code;
}
