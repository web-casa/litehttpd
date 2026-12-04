/**
 * htaccess_exec_files_match.c - FilesMatch directive executor
 *
 * Compiles the FilesMatch PCRE pattern and matches it against the filename.
 * If matched, executes nested directives in original order by dispatching
 * to the appropriate executor (e.g., exec_header for Header directives).
 *
 * Validates: Requirements 9.1, 9.2, 9.3
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "htaccess_exec_files_match.h"
#include "htaccess_dirwalker.h"
#include "htaccess_exec_header.h"
#include "htaccess_exec_error_doc.h"
#include "htaccess_exec_encoding.h"
#include "htaccess_exec_forcetype.h"
#include "htaccess_exec_handler.h"
#include "htaccess_exec_cache.h"
#include "htaccess_expr.h"
#include "htaccess_req_ctx.h"

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

#include <fnmatch.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <stdio.h>

/** Maximum regex pattern length to prevent ReDoS. */
#define MAX_REGEX_LEN 512

/* ------------------------------------------------------------------ */
/*  Thread-local regex cache for FilesMatch patterns                   */
/* ------------------------------------------------------------------ */
#define FM_REGEX_CACHE_SLOTS 4

static __thread struct {
    unsigned long hash;
    char *pat;
    pcre2_code *re;
    int valid;
} fm_cache[FM_REGEX_CACHE_SLOTS];

static unsigned long fm_djb2(const char *str)
{
    unsigned long h = 5381;
    while (*str)
        h = ((h << 5) + h) + (unsigned char)*str++;
    return h;
}

static pcre2_code *fm_get_cached_regex(const char *pattern)
{
    unsigned long h = fm_djb2(pattern);
    for (int i = 0; i < FM_REGEX_CACHE_SLOTS; i++) {
        if (fm_cache[i].valid && fm_cache[i].hash == h && strcmp(fm_cache[i].pat, pattern) == 0)
            return fm_cache[i].re;
    }
    int slot = -1;
    for (int i = 0; i < FM_REGEX_CACHE_SLOTS; i++) {
        if (!fm_cache[i].valid) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        pcre2_code_free(fm_cache[0].re);
        free(fm_cache[0].pat);
        for (int i = 0; i < FM_REGEX_CACHE_SLOTS - 1; i++)
            fm_cache[i] = fm_cache[i + 1];
        slot = FM_REGEX_CACHE_SLOTS - 1;
        fm_cache[slot].valid = 0;
    }
    int errorcode = 0;
    PCRE2_SIZE erroroffset = 0;
    fm_cache[slot].re = pcre2_compile((PCRE2_SPTR)pattern, PCRE2_ZERO_TERMINATED, 0, &errorcode,
                                      &erroroffset, NULL);
    if (!fm_cache[slot].re)
        return NULL;
    (void)pcre2_jit_compile(fm_cache[slot].re, PCRE2_JIT_COMPLETE);
    fm_cache[slot].hash = h;
    fm_cache[slot].pat = strdup(pattern);
    if (!fm_cache[slot].pat) {
        pcre2_code_free(fm_cache[slot].re);
        fm_cache[slot].re = NULL;
        return NULL;
    }
    fm_cache[slot].valid = 1;
    return fm_cache[slot].re;
}

static int fm_regex_exec(pcre2_code *re, const char *filename)
{
    int rc;
    pcre2_match_data *match_data;
    pcre2_match_context *match_context;

    match_data = pcre2_match_data_create_from_pattern(re, NULL);
    if (!match_data)
        return -1;

    match_context = pcre2_match_context_create(NULL);
    if (!match_context) {
        pcre2_match_data_free(match_data);
        return -1;
    }
    (void)pcre2_set_match_limit(match_context, 100000);
    (void)pcre2_set_depth_limit(match_context, 1000);

    rc = pcre2_match(re, (PCRE2_SPTR)filename, PCRE2_ZERO_TERMINATED, 0, 0, match_data,
                     match_context);

    pcre2_match_context_free(match_context);
    pcre2_match_data_free(match_data);

    if (rc == PCRE2_ERROR_NOMATCH)
        return 0;
    return (rc >= 0) ? 1 : -1;
}

/**
 * Dispatch and execute a single nested directive by type.
 *
 * @param session  LSIAPI session handle.
 * @param child    The nested directive to execute.
 * @return LSI_OK on success, LSI_ERROR on failure.
 */
static void fm_dispatch_list(lsi_session_t *session, const htaccess_directive_t *list,
                             const char *filename);

static int dispatch_child(lsi_session_t *session, const htaccess_directive_t *child,
                          const char *filename)
{
    switch (child->type) {
    /* All Header variants */
    case DIR_HEADER_SET:
    case DIR_HEADER_UNSET:
    case DIR_HEADER_APPEND:
    case DIR_HEADER_MERGE:
    case DIR_HEADER_ADD:
    case DIR_HEADER_ALWAYS_SET:
    case DIR_HEADER_ALWAYS_UNSET:
    case DIR_HEADER_ALWAYS_APPEND:
    case DIR_HEADER_ALWAYS_MERGE:
    case DIR_HEADER_ALWAYS_ADD:
    case DIR_HEADER_EDIT:
    case DIR_HEADER_EDIT_STAR:
    case DIR_HEADER_ALWAYS_EDIT:
    case DIR_HEADER_ALWAYS_EDIT_STAR: {
        htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
        if (rctx && cache_bridge_should_skip_send_header(rctx->rcvd_cache_headers_applied,
                                                         rctx->local_cache_hit, child->name)) {
            return LSI_OK;
        }
        return exec_header(session, child);
    }

    case DIR_ERROR_DOCUMENT:
        return exec_error_document(session, child);

    case DIR_FORCE_TYPE:
        return exec_force_type(session, child);

    case DIR_DEFAULT_TYPE:
        if (child->value) {
            int ct_len = 0;
            const char *ct = lsi_session_get_resp_content_type(session, &ct_len);
            if (!ct || ct_len == 0)
                lsi_session_set_resp_header(session, "Content-Type", 12, child->value,
                                            (int)strlen(child->value));
        }
        return LSI_OK;

    case DIR_ADD_TYPE:
        return exec_add_type(session, child, filename);

    case DIR_ADD_ENCODING:
        return exec_add_encoding(session, child, filename);

    case DIR_ADD_CHARSET:
        return exec_add_charset(session, child, filename);

    case DIR_ADD_DEFAULT_CHARSET:
        if (child->value && strcasecmp(child->value, "Off") != 0) {
            int ct_len = 0;
            const char *ct = lsi_session_get_resp_content_type(session, &ct_len);
            if (ct && ct_len > 5 && strncasecmp(ct, "text/", 5) == 0 &&
                !strcasestr(ct, "charset=")) {
                char buf[256];
                int blen = snprintf(buf, sizeof(buf), "%.*s; charset=%s", ct_len, ct, child->value);
                if (blen > 0 && blen < (int)sizeof(buf))
                    lsi_session_set_resp_content_type(session, buf, blen);
            }
        }
        return LSI_OK;

    case DIR_REQUEST_HEADER_SET:
    case DIR_REQUEST_HEADER_UNSET:
        /* RequestHeader in FilesMatch runs in response phase — too late
         * for the backend to see it. Log and skip. */
        lsi_log(session, LSI_LOG_WARN,
                "FilesMatch: RequestHeader at line %d ignored (response phase too late)",
                child->line_number);
        return LSI_OK;

    /* ACL/Auth directives — handled in request phase, skip silently here */
    case DIR_ORDER:
    case DIR_ALLOW_FROM:
    case DIR_DENY_FROM:
    case DIR_REQUIRE_ALL_DENIED:
    case DIR_REQUIRE_ALL_GRANTED:
    case DIR_REQUIRE_IP:
    case DIR_REQUIRE_NOT_IP:
    case DIR_REQUIRE_ENV:
    case DIR_REQUIRE_VALID_USER:
    case DIR_REQUIRE_USER:
    case DIR_REQUIRE_GROUP:
    case DIR_REQUIRE_EXPR:
    case DIR_REQUIRE_INVALID:
    case DIR_REQUIRE_ANY_OPEN:
    case DIR_REQUIRE_ALL_OPEN:
    case DIR_REQUIRE_NONE_OPEN:
    case DIR_AUTH_TYPE:
    case DIR_AUTH_NAME:
    case DIR_AUTH_USER_FILE:
    case DIR_AUTH_GROUP_FILE:
    case DIR_SATISFY:
    case DIR_ELSEIF:
    case DIR_ELSE:
    /* Cache/ESI policy directives — handled during RCVD_RESP_HEADER bridge pass */
    case DIR_CACHE_ENABLE:
    case DIR_CACHE_DISABLE:
    case DIR_CACHE_MAX_EXPIRE:
    case DIR_CACHE_DEFAULT_EXPIRE:
    case DIR_CACHE_LOOKUP:
    case DIR_LITEMAGE:
    case DIR_ESI_ENABLE:
        return LSI_OK;

    default:
        lsi_log(session, LSI_LOG_WARN,
                "FilesMatch: unsupported nested directive type %d at line %d", (int)child->type,
                child->line_number);
        return LSI_OK;
    }
}

/**
 * Execute a directive list inside <FilesMatch>, properly handling adjacent
 * <If> blocks as separate chains (only ElseIf/Else belong to the preceding If).
 */
static void fm_dispatch_list(lsi_session_t *session, const htaccess_directive_t *list,
                             const char *filename)
{
    const htaccess_directive_t *child = list;
    while (child) {
        if (child->type == DIR_IF) {
            int branch_taken = 0;
            const htaccess_directive_t *d = child;
            /* First node is DIR_IF; subsequent nodes in this chain are ONLY ElseIf/Else */
            do {
                if (!branch_taken) {
                    int should_exec = 0;
                    if (d->type == DIR_ELSE) {
                        should_exec = 1;
                    } else {
                        expr_node_t *expr = (expr_node_t *)d->data.if_block.condition;
                        int er = eval_expr(session, expr);
                        if (er < 0) {
                            branch_taken = 1; /* Fail closed: never fall into Else on error */
                        } else {
                            should_exec = (er > 0);
                        }
                    }
                    if (should_exec) {
                        branch_taken = 1;
                        fm_dispatch_list(session, d->data.if_block.children, filename);
                    }
                }
                d = d->next;
            } while (d && (d->type == DIR_ELSEIF || d->type == DIR_ELSE));
            child = d;
        } else {
            dispatch_child(session, child, filename);
            child = child->next;
        }
    }
}

int exec_files_match(lsi_session_t *session, const htaccess_directive_t *dir, const char *filename)
{
    int rc;
    const char *pattern;

    if (!session || !dir || !filename)
        return LSI_ERROR;

    if (dir->type != DIR_FILES_MATCH)
        return LSI_ERROR;

    pattern = dir->data.files_match.pattern;
    if (!pattern)
        return LSI_ERROR;

    /* Reject excessively long patterns to mitigate ReDoS */
    if (strlen(pattern) > MAX_REGEX_LEN) {
        lsi_log(session, LSI_LOG_WARN, "FilesMatch: regex pattern too long (%zu > %d) at line %d",
                strlen(pattern), MAX_REGEX_LEN, dir->line_number);
        return LSI_ERROR;
    }

    /* Compile the PCRE regex pattern (cached). Apache FilesMatch uses PCRE
     * syntax; real Drupal .htaccess files rely on lookahead expressions. */
    pcre2_code *rep = fm_get_cached_regex(pattern);
    if (!rep) {
        lsi_log(session, LSI_LOG_WARN, "FilesMatch: invalid regex pattern '%s' at line %d", pattern,
                dir->line_number);
        return LSI_ERROR;
    }

    /* Match filename against the pattern */
    rc = fm_regex_exec(rep, filename);

    if (rc < 0) {
        lsi_log(session, LSI_LOG_WARN, "FilesMatch: pattern match failed for '%s' at line %d",
                pattern, dir->line_number);
        return LSI_ERROR;
    }

    if (rc == 0) {
        /* No match — skip all children */
        return 0; /* 0 = no match (not error) */
    }

    /* Match found — execute nested directives in order */
    fm_dispatch_list(session, dir->data.files_match.children, filename);

    return 1; /* 1 = matched and executed */
}

int fm_regex_matches(const char *pattern, const char *filename)
{
    if (!pattern || !filename)
        return -1;
    if (strlen(pattern) > MAX_REGEX_LEN)
        return -1;
    pcre2_code *rep = fm_get_cached_regex(pattern);
    if (!rep)
        return -1;
    return fm_regex_exec(rep, filename);
}

void fm_regex_cache_cleanup(void)
{
    for (int i = 0; i < FM_REGEX_CACHE_SLOTS; i++) {
        if (fm_cache[i].valid) {
            if (fm_cache[i].re)
                pcre2_code_free(fm_cache[i].re);
            free(fm_cache[i].pat);
            fm_cache[i].re = NULL;
            fm_cache[i].pat = NULL;
            fm_cache[i].hash = 0;
            fm_cache[i].valid = 0;
        }
    }
}

int htaccess_uri_matches_files_pattern(const char *pattern, const char *uri, int uri_len)
{
    if (!pattern || !uri || uri_len <= 0)
        return 0;
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    int plain_len = q ? (int)(q - uri) : uri_len;

    char seg[1024];
    int i = 0;
    while (i < plain_len) {
        while (i < plain_len && uri[i] == '/')
            i++;
        int start = i;
        while (i < plain_len && uri[i] != '/')
            i++;
        int seg_len = i - start;
        if (seg_len <= 0)
            continue;
        if (seg_len >= (int)sizeof(seg))
            seg_len = (int)sizeof(seg) - 1;
        memcpy(seg, uri + start, (size_t)seg_len);
        seg[seg_len] = '\0';
        if (fnmatch(pattern, seg, 0) == 0)
            return 1;
    }
    return 0;
}

const char *htaccess_extract_filename(const char *uri, int uri_len)
{
    static __thread char fnbuf[1024];
    fnbuf[0] = '\0';
    if (!uri || uri_len <= 0)
        return fnbuf;
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    int end = q ? (int)(q - uri) : uri_len;
    while (end > 0 && uri[end - 1] == '/')
        end--;
    if (end <= 0)
        return fnbuf;
    int i = end;
    while (i > 0 && uri[i - 1] != '/')
        i--;
    int n = end - i;
    if (n < 0)
        n = 0;
    if (n > (int)sizeof(fnbuf) - 1)
        n = (int)sizeof(fnbuf) - 1;
    memcpy(fnbuf, uri + i, (size_t)n);
    fnbuf[n] = '\0';
    return fnbuf;
}

static void walk_cache_phase_list(lsi_session_t *session, const htaccess_directive_t *list,
                                  const char *uri, int uri_len, const char *filename,
                                  htaccess_cache_walk_mode_t mode, cache_bridge_state_t *st,
                                  int depth);

static void walk_cache_if_chain(lsi_session_t *session, const htaccess_directive_t **cursor,
                                const char *uri, int uri_len, const char *filename,
                                htaccess_cache_walk_mode_t mode, cache_bridge_state_t *st,
                                int depth)
{
    const htaccess_directive_t *cur = *cursor;
    int branch_taken = 0;
    do {
        if (!branch_taken) {
            int er = (cur->type == DIR_ELSE)
                         ? 1
                         : eval_expr(session, (htaccess_expr_t *)cur->data.if_block.condition);
            if (er < 0) {
                branch_taken = 1;
                if (mode == HTACCESS_CACHE_WALK_STATE_ONLY && st) {
                    st->lookup_off_mask |= HTACCESS_CACHE_SCOPE_ALL;
                    st->base_enabled = 0;
                }
            } else if (er > 0) {
                branch_taken = 1;
                walk_cache_phase_list(session, cur->data.if_block.children, uri, uri_len, filename,
                                      mode, st, depth + 1);
            }
        }
        cur = cur->next;
    } while (cur && (cur->type == DIR_ELSEIF || cur->type == DIR_ELSE));
    *cursor = cur;
}

static void apply_cache_leaf(lsi_session_t *session, const htaccess_directive_t *d,
                             htaccess_cache_walk_mode_t mode, cache_bridge_state_t *st)
{
    if (mode == HTACCESS_CACHE_WALK_STATE_ONLY && st) {
        cache_bridge_state_step(st, d);
    } else if (htaccess_is_header_directive(d->type) && d->name) {
        if ((mode == HTACCESS_CACHE_WALK_HDR_CACHE_CONTROL &&
             strcasecmp(d->name, "Cache-Control") == 0) ||
            (mode == HTACCESS_CACHE_WALK_HDR_LITESPEED &&
             cache_bridge_is_modcache_x_header_name(d->name))) {
            (void)exec_header(session, d);
        }
    }
}

static void walk_cache_phase_list(lsi_session_t *session, const htaccess_directive_t *list,
                                  const char *uri, int uri_len, const char *filename,
                                  htaccess_cache_walk_mode_t mode, cache_bridge_state_t *st,
                                  int depth);

static void walk_cache_pass(lsi_session_t *session, const htaccess_directive_t *list,
                            const char *uri, int uri_len, const char *filename,
                            htaccess_cache_walk_mode_t mode, cache_bridge_state_t *st, int pass)
{
    for (const htaccess_directive_t *d = list; d;) {
        if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond) {
                walk_cache_pass(session, d->data.ifmodule.children, uri, uri_len, filename, mode,
                                st, pass);
            }
            d = d->next;
            continue;
        }
        if (pass == 1) {
            if (d->type != DIR_FILES && d->type != DIR_FILES_MATCH && d->type != DIR_IF &&
                d->type != DIR_ELSEIF && d->type != DIR_ELSE) {
                apply_cache_leaf(session, d, mode, st);
            }
            d = d->next;
        } else if (pass == 2) {
            if (d->type == DIR_FILES && d->name && uri && uri_len > 0 &&
                htaccess_uri_matches_files_pattern(d->name, uri, uri_len)) {
                walk_cache_phase_list(session, d->data.files.children, uri, uri_len, filename, mode,
                                      st, 1);
            }
            d = d->next;
        } else if (pass == 3) {
            if (d->type == DIR_FILES_MATCH && d->data.files_match.pattern && filename &&
                fm_regex_matches(d->data.files_match.pattern, filename) > 0) {
                walk_cache_phase_list(session, d->data.files_match.children, uri, uri_len, filename,
                                      mode, st, 1);
            }
            d = d->next;
        } else if (d->type == DIR_IF) {
            walk_cache_if_chain(session, &d, uri, uri_len, filename, mode, st, 0);
        } else {
            d = d->next;
        }
    }
}

static void walk_cache_phase_list(lsi_session_t *session, const htaccess_directive_t *list,
                                  const char *uri, int uri_len, const char *filename,
                                  htaccess_cache_walk_mode_t mode, cache_bridge_state_t *st,
                                  int depth)
{
    if (!list || depth > 32)
        return;

    /* Inside containers (<Files>, <FilesMatch>, <IfModule>, <If>), children
     * execute in exact source order (eval_directive_list_with_if / exec_files_match);
     * at depth 0, preserve top-level hook stage order: scalars -> <Files> -> <FilesMatch> -> <If>.
     */
    if (depth > 0) {
        for (const htaccess_directive_t *d = list; d;) {
            if (d->type == DIR_IF) {
                walk_cache_if_chain(session, &d, uri, uri_len, filename, mode, st, depth);
                continue;
            }
            if (d->type == DIR_IFMODULE) {
                int present = htaccess_ifmodule_is_supported(d->name);
                int cond = d->data.ifmodule.negated ? !present : present;
                if (cond) {
                    walk_cache_phase_list(session, d->data.ifmodule.children, uri, uri_len,
                                          filename, mode, st, depth + 1);
                }
            } else if (d->type == DIR_FILES && d->name && uri && uri_len > 0 &&
                       htaccess_uri_matches_files_pattern(d->name, uri, uri_len)) {
                walk_cache_phase_list(session, d->data.files.children, uri, uri_len, filename, mode,
                                      st, depth + 1);
            } else if (d->type == DIR_FILES_MATCH && d->data.files_match.pattern && filename &&
                       fm_regex_matches(d->data.files_match.pattern, filename) > 0) {
                walk_cache_phase_list(session, d->data.files_match.children, uri, uri_len, filename,
                                      mode, st, depth + 1);
            } else if (d->type != DIR_ELSEIF && d->type != DIR_ELSE) {
                apply_cache_leaf(session, d, mode, st);
            }
            d = d->next;
        }
        return;
    }

    for (int pass = 1; pass <= 4; pass++)
        walk_cache_pass(session, list, uri, uri_len, filename, mode, st, pass);
}

void htaccess_collect_cache_state_active_uri(lsi_session_t *session,
                                             const htaccess_directive_t *directives,
                                             const char *uri, int uri_len,
                                             cache_bridge_state_t *out_state)
{
    cache_bridge_state_init(out_state);
    if (!session || !directives)
        return;
    const char *filename = (uri && uri_len > 0) ? htaccess_extract_filename(uri, uri_len) : "";
    walk_cache_phase_list(session, directives, uri, uri_len, filename,
                          HTACCESS_CACHE_WALK_STATE_ONLY, out_state, 0);
}

void htaccess_collect_cache_state_active(lsi_session_t *session,
                                         const htaccess_directive_t *directives,
                                         cache_bridge_state_t *out_state)
{
    int uri_len = 0;
    const char *uri = session ? lsi_session_get_uri(session, &uri_len) : NULL;
    htaccess_collect_cache_state_active_uri(session, directives, uri, uri_len, out_state);
}

void htaccess_apply_cache_headers_active(lsi_session_t *session,
                                         const htaccess_directive_t *directives,
                                         htaccess_cache_walk_mode_t mode)
{
    if (!session || !directives)
        return;
    int uri_len = 0;
    const char *uri = lsi_session_get_uri(session, &uri_len);
    const char *filename = (uri && uri_len > 0) ? htaccess_extract_filename(uri, uri_len) : "";
    walk_cache_phase_list(session, directives, uri, uri_len, filename, mode, NULL, 0);
}

int htaccess_response_cache_control_is_private(lsi_session_t *session)
{
    if (!session)
        return 0;
    int cc_len = 0;
    const char *cc = lsi_session_get_resp_header_by_name(session, "Cache-Control", 13, &cc_len);
    if (cc_len < 0)
        return 1;
    if (cc && cc_len > 0 &&
        (cache_bridge_value_has_malformed_quote(cc, (size_t)cc_len) ||
         cache_bridge_value_has_token(cc, (size_t)cc_len, "private")))
        return 1;
    int xcc_len = 0;
    const char *xcc =
        lsi_session_get_resp_header_by_name(session, "X-LiteSpeed-Cache-Control", 25, &xcc_len);
    if (xcc_len < 0)
        return 1;
    if (xcc && xcc_len > 0 &&
        (cache_bridge_value_has_malformed_quote(xcc, (size_t)xcc_len) ||
         cache_bridge_value_has_token(xcc, (size_t)xcc_len, "private")))
        return 1;
    return 0;
}

int htaccess_response_cache_control_vetoes_store(lsi_session_t *session,
                                                 const cache_bridge_state_t *active_state)
{
    int cc_len = 0;
    const char *cc = lsi_session_get_resp_header_by_name(session, "Cache-Control", 13, &cc_len);
    if (cc_len < 0)
        return 1;
    if (!cc || cc_len <= 0)
        return 0;
    if (cache_bridge_value_has_malformed_quote(cc, (size_t)cc_len) ||
        cache_bridge_value_has_token(cc, (size_t)cc_len, "no-store") ||
        cache_bridge_value_has_token(cc, (size_t)cc_len, "no-cache") ||
        cache_bridge_value_has_zero_ttl(cc, (size_t)cc_len)) {
        return 1;
    }
    if (cache_bridge_value_has_token(cc, (size_t)cc_len, "private")) {
        /* Preserve private caching ONLY if CacheEnable private (2) or current
         * X-LiteSpeed-Cache-Control already keeps private without public. */
        if (active_state && active_state->base_enabled == 2)
            return 0;
        int xcc_len = 0;
        const char *xcc =
            lsi_session_get_resp_header_by_name(session, "X-LiteSpeed-Cache-Control", 25, &xcc_len);
        if (xcc_len < 0)
            return 1;
        if (xcc && xcc_len > 0 &&
            cache_bridge_value_has_bare_token(xcc, (size_t)xcc_len, "private") &&
            !cache_bridge_value_has_token(xcc, (size_t)xcc_len, "public") &&
            !cache_bridge_value_has_token(xcc, (size_t)xcc_len, "shared")) {
            return 0;
        }
        return 1;
    }
    return 0;
}
