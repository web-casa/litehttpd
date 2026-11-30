/**
 * htaccess_dirwalker.c - Directory hierarchy traversal implementation
 *
 * Walks from document root to target directory, collecting .htaccess
 * directives at each level via the cache, then merges them with
 * child-overrides-parent semantics.
 *
 * Validates: Requirements 13.1, 13.2, 13.3
 */
#include "htaccess_dirwalker.h"
#include "htaccess_cache.h"
#include "htaccess_parser.h"
#include "htaccess_expr.h"

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>

/* Maximum directory depth we support */
#define MAX_DIR_DEPTH 64

/* Maximum path length */
#define MAX_PATH_LEN 4096

/* Maximum .htaccess file size — adaptive (Apache behavior).
 * Starts at 1MB, shrinks if slow parses detected. Floor: 200KB. */
#define MAX_HTACCESS_FILE_SIZE_INIT (1024 * 1024)
#define MAX_HTACCESS_FILE_SIZE_FLOOR (200 * 1024)
static __thread int htaccess_size_limit = MAX_HTACCESS_FILE_SIZE_INIT;

/* ------------------------------------------------------------------ */
/* Internal: deep-copy a children linked list (used by copy_directive) */
/* ------------------------------------------------------------------ */
static htaccess_directive_t *copy_directive(const htaccess_directive_t *src);
static htaccess_directive_t *copy_directive_list(const htaccess_directive_t *src);

static htaccess_directive_t *copy_children(const htaccess_directive_t *src)
{
    if (!src)
        return NULL;
    htaccess_directive_t *head = NULL;
    htaccess_directive_t *tail = NULL;
    for (const htaccess_directive_t *c = src; c; c = c->next) {
        htaccess_directive_t *cc = copy_directive(c);
        if (!cc) {
            htaccess_directives_free(head);
            return NULL;
        }
        if (!head)
            head = cc;
        else
            tail->next = cc;
        tail = cc;
    }
    return head;
}

/* ------------------------------------------------------------------ */
/* Internal: deep-copy a single directive node                         */
/* ------------------------------------------------------------------ */
static htaccess_directive_t *copy_directive(const htaccess_directive_t *src)
{
    htaccess_directive_t *d = calloc(1, sizeof(htaccess_directive_t));
    if (!d)
        return NULL;

    d->type = src->type;
    d->directive_name =
        src->directive_name ? src->directive_name : directive_default_name(src->type);
    d->line_number = src->line_number;
    d->source_hash = src->source_hash;
    d->next = NULL;

    if (src->name) {
        d->name = strdup(src->name);
        if (!d->name)
            goto fail;
    }
    if (src->value) {
        d->value = strdup(src->value);
        if (!d->value)
            goto fail;
    }
    /* env_condition is a top-level heap field (Header ... env=VAR) */
    if (src->env_condition) {
        d->env_condition = strdup(src->env_condition);
        if (!d->env_condition)
            goto fail;
    }

    /* Shallow copy the union first, then deep-copy heap fields */
    d->data = src->data;

    /* Deep-copy type-specific heap fields.
     * Always clear owned pointer fields BEFORE allocating so an OOM jump to
     * `fail:` never double-frees pointers shallow-copied from `src`. */
    switch (src->type) {
    case DIR_REDIRECT:
    case DIR_REDIRECT_MATCH:
        d->data.redirect.pattern = NULL;
        if (src->data.redirect.pattern) {
            d->data.redirect.pattern = strdup(src->data.redirect.pattern);
            if (!d->data.redirect.pattern)
                goto fail;
        }
        break;
    case DIR_FILES_MATCH:
        d->data.files_match.pattern = NULL;
        d->data.files_match.children = NULL;
        if (src->data.files_match.pattern) {
            d->data.files_match.pattern = strdup(src->data.files_match.pattern);
            if (!d->data.files_match.pattern)
                goto fail;
        }
        if (src->data.files_match.children) {
            d->data.files_match.children = copy_children(src->data.files_match.children);
            if (!d->data.files_match.children)
                goto fail;
        }
        break;
    case DIR_FILES:
        d->data.files.children = NULL;
        if (src->data.files.children) {
            d->data.files.children = copy_children(src->data.files.children);
            if (!d->data.files.children)
                goto fail;
        }
        break;
    case DIR_IFMODULE:
        d->data.ifmodule.children = NULL;
        if (src->data.ifmodule.children) {
            d->data.ifmodule.children = copy_children(src->data.ifmodule.children);
            if (!d->data.ifmodule.children)
                goto fail;
        }
        break;
    case DIR_REQUIRE_ANY_OPEN:
    case DIR_REQUIRE_ALL_OPEN:
    case DIR_REQUIRE_NONE_OPEN:
        d->data.require_container.children = NULL;
        if (src->data.require_container.children) {
            d->data.require_container.children =
                copy_children(src->data.require_container.children);
            if (!d->data.require_container.children)
                goto fail;
        }
        break;
    case DIR_REQUIRE_EXPR:
        d->data.require_expr.condition = NULL;
        d->data.require_expr.negated = src->data.require_expr.negated;
        if (src->data.require_expr.condition) {
            d->data.require_expr.condition =
                expr_clone((const expr_node_t *)src->data.require_expr.condition);
            if (!d->data.require_expr.condition) {
                /* Fail closed on OOM rather than silently dropping a Require rule */
                d->type = DIR_REQUIRE_INVALID;
                d->directive_name = directive_default_name(DIR_REQUIRE_INVALID);
                d->data.require_expr.negated = 0;
            }
        }
        break;
    case DIR_LIMIT:
    case DIR_LIMIT_EXCEPT:
        d->data.limit.methods = NULL;
        d->data.limit.children = NULL;
        if (src->data.limit.methods) {
            d->data.limit.methods = strdup(src->data.limit.methods);
            if (!d->data.limit.methods)
                goto fail;
        }
        if (src->data.limit.children) {
            d->data.limit.children = copy_children(src->data.limit.children);
            if (!d->data.limit.children)
                goto fail;
        }
        break;
    case DIR_SETENVIF:
    case DIR_SETENVIF_NOCASE:
    case DIR_BROWSER_MATCH:
        d->data.envif.attribute = NULL;
        d->data.envif.pattern = NULL;
        if (src->data.envif.attribute) {
            d->data.envif.attribute = strdup(src->data.envif.attribute);
            if (!d->data.envif.attribute)
                goto fail;
        }
        if (src->data.envif.pattern) {
            d->data.envif.pattern = strdup(src->data.envif.pattern);
            if (!d->data.envif.pattern)
                goto fail;
        }
        break;
    case DIR_HEADER_EDIT:
    case DIR_HEADER_EDIT_STAR:
    case DIR_HEADER_ALWAYS_EDIT:
    case DIR_HEADER_ALWAYS_EDIT_STAR:
        d->data.header_ext.edit_pattern = NULL;
        if (src->data.header_ext.edit_pattern) {
            d->data.header_ext.edit_pattern = strdup(src->data.header_ext.edit_pattern);
            if (!d->data.header_ext.edit_pattern)
                goto fail;
        }
        break;
    case DIR_REWRITE_COND:
        /* Zero owned pointers first to prevent double-free on partial failure
         * (d->data was shallow-copied from src, borrowing src's pointers) */
        d->data.rewrite_cond.cond_pattern = NULL;
        d->data.rewrite_cond.flags_raw = NULL;
        if (src->data.rewrite_cond.cond_pattern) {
            d->data.rewrite_cond.cond_pattern = strdup(src->data.rewrite_cond.cond_pattern);
            if (!d->data.rewrite_cond.cond_pattern)
                goto fail;
        }
        if (src->data.rewrite_cond.flags_raw) {
            d->data.rewrite_cond.flags_raw = strdup(src->data.rewrite_cond.flags_raw);
            if (!d->data.rewrite_cond.flags_raw)
                goto fail;
        }
        break;
    case DIR_REWRITE_RULE:
        d->data.rewrite_rule.pattern = NULL;
        d->data.rewrite_rule.flags_raw = NULL;
        d->data.rewrite_rule.conditions = NULL;
        if (src->data.rewrite_rule.pattern) {
            d->data.rewrite_rule.pattern = strdup(src->data.rewrite_rule.pattern);
            if (!d->data.rewrite_rule.pattern)
                goto fail;
        }
        if (src->data.rewrite_rule.flags_raw) {
            d->data.rewrite_rule.flags_raw = strdup(src->data.rewrite_rule.flags_raw);
            if (!d->data.rewrite_rule.flags_raw)
                goto fail;
        }
        if (src->data.rewrite_rule.conditions) {
            d->data.rewrite_rule.conditions =
                copy_directive_list(src->data.rewrite_rule.conditions);
            if (!d->data.rewrite_rule.conditions)
                goto fail;
        }
        break;
    case DIR_REWRITE_MAP:
        d->data.rewrite_map.map_name = NULL;
        d->data.rewrite_map.map_type = NULL;
        d->data.rewrite_map.map_source = NULL;
        if (src->data.rewrite_map.map_name) {
            d->data.rewrite_map.map_name = strdup(src->data.rewrite_map.map_name);
            if (!d->data.rewrite_map.map_name)
                goto fail;
        }
        if (src->data.rewrite_map.map_type) {
            d->data.rewrite_map.map_type = strdup(src->data.rewrite_map.map_type);
            if (!d->data.rewrite_map.map_type)
                goto fail;
        }
        if (src->data.rewrite_map.map_source) {
            d->data.rewrite_map.map_source = strdup(src->data.rewrite_map.map_source);
            if (!d->data.rewrite_map.map_source)
                goto fail;
        }
        break;
    case DIR_IF:
    case DIR_ELSEIF:
        d->data.if_block.condition = NULL;
        d->data.if_block.children = NULL;
        if (src->data.if_block.condition) {
            d->data.if_block.condition =
                expr_clone((const expr_node_t *)src->data.if_block.condition);
            if (!d->data.if_block.condition)
                goto fail;
        }
        if (src->data.if_block.children) {
            d->data.if_block.children = copy_directive_list(src->data.if_block.children);
            if (!d->data.if_block.children)
                goto fail;
        }
        break;
    case DIR_ELSE:
        d->data.if_block.condition = NULL;
        d->data.if_block.children = NULL;
        if (src->data.if_block.children) {
            d->data.if_block.children = copy_directive_list(src->data.if_block.children);
            if (!d->data.if_block.children)
                goto fail;
        }
        break;
    default:
        break;
    }

    return d;

fail:
    /* Clean up partially allocated directive on failure */
    htaccess_directives_free(d);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Internal: deep-copy a directive list                                */
/* ------------------------------------------------------------------ */
static htaccess_directive_t *copy_directive_list(const htaccess_directive_t *src)
{
    htaccess_directive_t *head = NULL;
    htaccess_directive_t *tail = NULL;

    for (const htaccess_directive_t *s = src; s; s = s->next) {
        htaccess_directive_t *d = copy_directive(s);
        if (!d) {
            htaccess_directives_free(head);
            return NULL;
        }
        if (!head)
            head = d;
        else
            tail->next = d;
        tail = d;
    }
    return head;
}

/* ------------------------------------------------------------------ */
/* Internal: check if two directives match for override purposes       */
/*                                                                     */
/* "Same type" means same directive_type_t AND same identifying key.   */
/* For Header directives, the key is the header name.                  */
/* For PHP directives, the key is the ini setting name.                */
/* For most others, just the type is sufficient.                       */
/* ------------------------------------------------------------------ */
static int directives_match_for_override(const htaccess_directive_t *a,
                                         const htaccess_directive_t *b)
{
    if (a->type != b->type)
        return 0;

    switch (a->type) {
    /* Header directives: match by header name */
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
    case DIR_REQUEST_HEADER_SET:
    case DIR_REQUEST_HEADER_UNSET:
        if (a->name && b->name)
            return strcasecmp(a->name, b->name) == 0;
        return 0;

    /* PHP directives: match by ini setting name */
    case DIR_PHP_VALUE:
    case DIR_PHP_FLAG:
    case DIR_PHP_ADMIN_VALUE:
    case DIR_PHP_ADMIN_FLAG:
        if (a->name && b->name)
            return strcmp(a->name, b->name) == 0;
        return 0;

    /* SetEnv: match by variable name */
    case DIR_SETENV:
        if (a->name && b->name)
            return strcmp(a->name, b->name) == 0;
        return 0;

    /* ExpiresByType: match by MIME type */
    case DIR_EXPIRES_BY_TYPE:
        if (a->name && b->name)
            return strcmp(a->name, b->name) == 0;
        return 0;

    /* ErrorDocument: match by error code */
    case DIR_ERROR_DOCUMENT:
        return a->data.error_doc.error_code == b->data.error_doc.error_code;

    /* For these, just matching by type is enough (singleton directives) */
    case DIR_ORDER:
    case DIR_EXPIRES_ACTIVE:
    case DIR_EXPIRES_DEFAULT:
    case DIR_DIRECTORY_INDEX:
    case DIR_BRUTE_FORCE_PROTECTION:
    case DIR_BRUTE_FORCE_ALLOWED_ATTEMPTS:
    case DIR_BRUTE_FORCE_WINDOW:
    case DIR_BRUTE_FORCE_ACTION:
    case DIR_BRUTE_FORCE_THROTTLE_DURATION:
    case DIR_RATE_LIMIT:
    case DIR_SEC_RULE_ENGINE:
    case DIR_ESI_ENABLE:
    case DIR_BOT_CHALLENGE:
    case DIR_BOT_CHALLENGE_TTL:
    case DIR_BOT_CHALLENGE_DIFFICULTY:
    case DIR_BOT_CHALLENGE_EXEMPT:
    case DIR_BOT_CHALLENGE_TRUSTED_PROXY:
    case DIR_BOT_CHALLENGE_PAGE:
    case DIR_BOT_CHALLENGE_IF:
        return 1;

    /* Allow/Deny: match by value (CIDR or "all") */
    case DIR_ALLOW_FROM:
    case DIR_DENY_FROM:
        if (a->value && b->value)
            return strcmp(a->value, b->value) == 0;
        return 0;

    /* Redirect: match by source path */
    case DIR_REDIRECT:
        if (a->name && b->name)
            return strcmp(a->name, b->name) == 0;
        return 0;

    /* RedirectMatch: match by pattern */
    case DIR_REDIRECT_MATCH:
        if (a->data.redirect.pattern && b->data.redirect.pattern)
            return strcmp(a->data.redirect.pattern, b->data.redirect.pattern) == 0;
        return 0;

    /* FilesMatch: accumulate (parent + child rules both apply) */
    case DIR_FILES_MATCH:
        return 0;

    /* SetEnvIf/SetEnvIfNoCase/BrowserMatch: match by attribute + pattern + name */
    case DIR_SETENVIF:
    case DIR_SETENVIF_NOCASE:
    case DIR_BROWSER_MATCH:
        if (a->name && b->name && a->data.envif.attribute && b->data.envif.attribute &&
            a->data.envif.pattern && b->data.envif.pattern)
            return strcmp(a->name, b->name) == 0 &&
                   strcmp(a->data.envif.attribute, b->data.envif.attribute) == 0 &&
                   strcmp(a->data.envif.pattern, b->data.envif.pattern) == 0;
        return 0;

    /* RewriteEngine / RewriteBase / Auth singletons (child overrides parent) */
    case DIR_REWRITE_ENGINE:
    case DIR_REWRITE_BASE:
    case DIR_ADD_DEFAULT_CHARSET:
    case DIR_DEFAULT_TYPE:
    case DIR_SATISFY:
    case DIR_FALLBACK_RESOURCE:
    case DIR_AUTH_TYPE:
    case DIR_AUTH_NAME:
    case DIR_AUTH_USER_FILE:
    case DIR_AUTH_GROUP_FILE:
        return 1;

    /* RewriteRule / RewriteCond: accumulate (never override) */
    case DIR_REWRITE_RULE:
    case DIR_REWRITE_COND:
        return 0;

    default:
        return 0;
    }
}

static void trace_record_event(htaccess_walk_trace_t *trace, int is_blocked, const char *file,
                               int line_number, const htaccess_directive_t *d, const char *reason)
{
    if (!trace)
        return;
    htaccess_trace_event_t *slot = NULL;
    if (is_blocked) {
        if (trace->blocked_count >= HTACCESS_TRACE_MAX_EVENTS)
            return;
        slot = &trace->blocked[trace->blocked_count++];
    } else {
        if (trace->shadowed_count >= HTACCESS_TRACE_MAX_EVENTS)
            return;
        slot = &trace->shadowed[trace->shadowed_count++];
    }
    memset(slot, 0, sizeof(*slot));
    snprintf(slot->file, sizeof(slot->file), "%s", file ? file : "");
    slot->line_number = line_number;
    const char *dname = (d && d->directive_name)
                            ? d->directive_name
                            : (d ? directive_default_name(d->type) : "Unknown");
    snprintf(slot->directive, sizeof(slot->directive), "%s", dname);
    snprintf(slot->reason, sizeof(slot->reason), "%s", reason ? reason : "");
}

static int is_require_directive_type(directive_type_t t)
{
    switch (t) {
    case DIR_REQUIRE_ALL_GRANTED:
    case DIR_REQUIRE_ALL_DENIED:
    case DIR_REQUIRE_IP:
    case DIR_REQUIRE_NOT_IP:
    case DIR_REQUIRE_ANY_OPEN:
    case DIR_REQUIRE_ALL_OPEN:
    case DIR_REQUIRE_NONE_OPEN:
    case DIR_REQUIRE_ENV:
    case DIR_REQUIRE_VALID_USER:
    case DIR_REQUIRE_USER:
    case DIR_REQUIRE_GROUP:
    case DIR_REQUIRE_EXPR:
    case DIR_REQUIRE_INVALID:
        return 1;
    default:
        return 0;
    }
}

static int is_legacy_acl_directive_type(directive_type_t t)
{
    return t == DIR_ORDER || t == DIR_ALLOW_FROM || t == DIR_DENY_FROM;
}

static htaccess_directive_t *strip_directive_pred(htaccess_directive_t *head,
                                                  int (*pred)(directive_type_t),
                                                  htaccess_walk_trace_t *trace,
                                                  const char *child_file, const char *reason)
{
    htaccess_directive_t *out = NULL;
    htaccess_directive_t *tail = NULL;
    htaccess_directive_t *cur = head;
    while (cur) {
        htaccess_directive_t *next = cur->next;
        cur->next = NULL;
        if (pred(cur->type)) {
            trace_record_event(trace, 0, child_file, cur->line_number, cur, reason);
            htaccess_directives_free(cur);
        } else {
            if (!out)
                out = cur;
            else
                tail->next = cur;
            tail = cur;
        }
        cur = next;
    }
    return out;
}

/* ------------------------------------------------------------------ */
/* Internal: merge child directives into parent list                   */
/*                                                                     */
/* Apache directory-merge semantics for access control (Critical #10): */
/*   - If a child .htaccess defines any top-level Require* directive,  */
/*     it REPLACES all inherited parent Require* directives (so parent */
/*     "Require all granted" never overrides child "Require all denied"*/
/*     under implicit RequireAny OR!).                                 */
/*   - Likewise, if child defines Order/Allow/Deny, inherited parent   */
/*     Order/Allow/Deny directives are replaced by the child's set.    */
/* ------------------------------------------------------------------ */
static htaccess_directive_t *merge_directives(htaccess_directive_t *parent,
                                              const htaccess_directive_t *child,
                                              htaccess_walk_trace_t *trace, const char *child_file)
{
    if (!child)
        return parent;
    if (!parent)
        return copy_directive_list(child);

    int child_has_require = 0;
    int child_has_legacy_acl = 0;
    for (const htaccess_directive_t *c = child; c; c = c->next) {
        if (is_require_directive_type(c->type))
            child_has_require = 1;
        if (is_legacy_acl_directive_type(c->type))
            child_has_legacy_acl = 1;
    }
    if (child_has_require)
        parent = strip_directive_pred(parent, is_require_directive_type, trace, child_file,
                                      "replaced by child Require directive");
    if (child_has_legacy_acl)
        parent = strip_directive_pred(parent, is_legacy_acl_directive_type, trace, child_file,
                                      "replaced by child Order/Allow/Deny directive");
    if (!parent)
        return copy_directive_list(child);

    /* Pre-compute tail pointer to avoid O(n) scan on each append */
    htaccess_directive_t *merge_tail = parent;
    while (merge_tail->next)
        merge_tail = merge_tail->next;

    for (const htaccess_directive_t *c = child; c; c = c->next) {
        /* Check if this child directive overrides an existing parent */
        int replaced = 0;
        htaccess_directive_t *prev = NULL;
        for (htaccess_directive_t *p = parent; p; p = p->next) {
            if (directives_match_for_override(p, c)) {
                /* Replace parent directive in-place with child copy */
                htaccess_directive_t *replacement = copy_directive(c);
                if (!replacement)
                    break;
                trace_record_event(trace, 0, child_file, p->line_number, p,
                                   "overridden by child .htaccess");
                replacement->next = p->next;
                if (prev)
                    prev->next = replacement;
                else
                    parent = replacement;
                /* Update tail if we replaced the tail node */
                if (p == merge_tail)
                    merge_tail = replacement;
                /* Free the old parent node */
                p->next = NULL;
                htaccess_directives_free(p);
                replaced = 1;
                break;
            }
            prev = p;
        }

        if (!replaced) {
            /* Append child directive to end of parent list */
            htaccess_directive_t *copy = copy_directive(c);
            if (!copy)
                continue;
            merge_tail->next = copy;
            merge_tail = copy;
        }
    }

    return parent;
}

/* ------------------------------------------------------------------ */
/* Internal: unified .htaccess file mode policy & source path hash     */
/* ------------------------------------------------------------------ */
static int htaccess_strict_group_write(void)
{
    const char *env = getenv("LITEHTTPD_STRICT_GROUP_WRITE");
    return (env && (env[0] == '1' || strcasecmp(env, "on") == 0 || strcasecmp(env, "true") == 0));
}

/* Shared mode validation for BOTH pre-cache lstat() and post-open fstat().
 * Decision 1A: fail closed (HTTP 500) on non-regular/symlink and world-writable
 * (S_IWOTH); warn and allow group-writable (S_IWGRP, e.g. 0664 under umask 002)
 * unless LITEHTTPD_STRICT_GROUP_WRITE=1 is set. */
static int htaccess_check_file_mode(const char *path, mode_t mode)
{
    if (!S_ISREG(mode)) {
        lsi_log(NULL, LSI_LOG_WARN,
                "[htaccess] %s: non-regular file or symlink (mode %04o), failing closed", path,
                (unsigned)(mode & 07777));
        return -1;
    }
    if ((mode & S_IWOTH) != 0) {
        lsi_log(NULL, LSI_LOG_WARN, "[htaccess] %s: world-writable (mode %04o), failing closed",
                path, (unsigned)(mode & 0777));
        return -1;
    }
    if ((mode & S_IWGRP) != 0) {
        if (htaccess_strict_group_write()) {
            lsi_log(NULL, LSI_LOG_WARN,
                    "[htaccess] %s: group-writable (mode %04o), failing closed "
                    "(LITEHTTPD_STRICT_GROUP_WRITE=1)",
                    path, (unsigned)(mode & 0777));
            return -1;
        }
        lsi_log(NULL, LSI_LOG_WARN,
                "[htaccess] %s: group-writable (mode %04o), allowing for umask 002 "
                "compatibility (ensure group is NOT the OLS worker or shared tenant group)",
                path, (unsigned)(mode & 0777));
    }
    return 0;
}

static uint64_t htaccess_hash_source_path(const char *path)
{
    if (!path || !path[0])
        return 0;
    uint64_t h = 14695981039346656037ULL;
    int prev_slash = 0;
    for (const unsigned char *p = (const unsigned char *)path; *p; p++) {
        if (*p == '/') {
            if (prev_slash)
                continue;
            prev_slash = 1;
        } else {
            prev_slash = 0;
        }
        h ^= (uint64_t)(*p);
        h *= 1099511628211ULL;
    }
    return h;
}

static void htaccess_stamp_source_hash(htaccess_directive_t *head, uint64_t src_hash)
{
    for (htaccess_directive_t *d = head; d; d = d->next) {
        d->source_hash = src_hash;
        switch (d->type) {
        case DIR_FILES_MATCH:
            htaccess_stamp_source_hash(d->data.files_match.children, src_hash);
            break;
        case DIR_IFMODULE:
            htaccess_stamp_source_hash(d->data.ifmodule.children, src_hash);
            break;
        case DIR_FILES:
            htaccess_stamp_source_hash(d->data.files.children, src_hash);
            break;
        case DIR_REQUIRE_ANY_OPEN:
        case DIR_REQUIRE_ALL_OPEN:
        case DIR_REQUIRE_NONE_OPEN:
            htaccess_stamp_source_hash(d->data.require_container.children, src_hash);
            break;
        case DIR_LIMIT:
        case DIR_LIMIT_EXCEPT:
            htaccess_stamp_source_hash(d->data.limit.children, src_hash);
            break;
        case DIR_IF:
        case DIR_ELSEIF:
        case DIR_ELSE:
            htaccess_stamp_source_hash(d->data.if_block.children, src_hash);
            break;
        case DIR_REWRITE_RULE:
            htaccess_stamp_source_hash(d->data.rewrite_rule.conditions, src_hash);
            break;
        default:
            break;
        }
    }
}

/* ------------------------------------------------------------------ */
/* Internal: try to read and parse a file, then cache it               */
/* ------------------------------------------------------------------ */
static htaccess_directive_t *read_and_cache(const char *htaccess_path, int *owned_out,
                                            int *fatal_err_out)
{
    if (owned_out)
        *owned_out = 0;
    if (fatal_err_out)
        *fatal_err_out = 0;
    /* Hardened open: O_NOFOLLOW rejects symlinked .htaccess, O_CLOEXEC for
     * fork safety, O_NONBLOCK prevents hanging the worker if a FIFO/device is
     * swapped in between lstat() and open(); fd-based fstat verifies S_ISREG. */
    int fd = open(htaccess_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        if (errno != ENOENT && errno != ENOTDIR) {
            lsi_log(NULL, LSI_LOG_WARN, "[htaccess] %s: open failed (errno=%d), failing closed",
                    htaccess_path, errno);
            if (fatal_err_out)
                *fatal_err_out = 1;
        }
        return NULL;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        if (fatal_err_out)
            *fatal_err_out = 1;
        return NULL;
    }
    if (htaccess_check_file_mode(htaccess_path, st.st_mode) != 0) {
        close(fd);
        if (fatal_err_out)
            *fatal_err_out = 1;
        return NULL;
    }
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0 || fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) != 0) {
        close(fd);
        if (fatal_err_out)
            *fatal_err_out = 1;
        return NULL;
    }
    FILE *fp = fdopen(fd, "r");
    if (!fp) {
        close(fd);
        if (fatal_err_out)
            *fatal_err_out = 1;
        return NULL;
    }

    /* Read entire file */
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        if (fatal_err_out)
            *fatal_err_out = 1;
        return NULL;
    }
    long fsize = ftell(fp);
    if (fsize < 0 || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        if (fatal_err_out)
            *fatal_err_out = 1;
        return NULL;
    }

    if (fsize == 0) {
        fclose(fp);
        return NULL;
    }

    if (fsize > htaccess_size_limit) {
        lsi_log(NULL, LSI_LOG_WARN, "[htaccess] %s: file too large (%ld bytes, limit %d), skipping",
                htaccess_path, fsize, htaccess_size_limit);
        fclose(fp);
        if (fatal_err_out)
            *fatal_err_out = 1;
        return NULL;
    }

    char *content = malloc((size_t)fsize + 1);
    if (!content) {
        fclose(fp);
        if (fatal_err_out)
            *fatal_err_out = 1;
        return NULL;
    }

    size_t nread = fread(content, 1, (size_t)fsize, fp);
    int read_err = ferror(fp);
    fclose(fp);

    /* File grew between stat and read: refuse rather than trust partial. */
    if (nread > (size_t)st.st_size) {
        lsi_log(NULL, LSI_LOG_WARN, "[htaccess] %s: grew during read, refusing", htaccess_path);
        free(content);
        if (fatal_err_out)
            *fatal_err_out = 1;
        return NULL;
    }

    if (nread != (size_t)fsize || read_err) {
        lsi_log(NULL, LSI_LOG_WARN, "[htaccess] short read or I/O error on %s (got %zu of %ld)",
                htaccess_path, nread, (long)fsize);
        free(content);
        if (fatal_err_out)
            *fatal_err_out = 1;
        return NULL;
    }
    content[nread] = '\0';

    /* Parse with timing — adaptive size limit (Apache behavior) */
    struct timespec t_start, t_end;
    clock_gettime(CLOCK_MONOTONIC, &t_start);
    htaccess_directive_t *dirs = htaccess_parse(content, nread, htaccess_path);
    clock_gettime(CLOCK_MONOTONIC, &t_end);
    free(content);

    if (dirs)
        htaccess_stamp_source_hash(dirs, htaccess_hash_source_path(htaccess_path));

    long elapsed_ms =
        (t_end.tv_sec - t_start.tv_sec) * 1000 + (t_end.tv_nsec - t_start.tv_nsec) / 1000000;
    if (elapsed_ms > 2500 && fsize > MAX_HTACCESS_FILE_SIZE_FLOOR) {
        int new_limit = (int)(fsize / 2);
        if (new_limit < MAX_HTACCESS_FILE_SIZE_FLOOR)
            new_limit = MAX_HTACCESS_FILE_SIZE_FLOOR;
        if (new_limit < htaccess_size_limit) {
            htaccess_size_limit = new_limit;
            lsi_log(NULL, LSI_LOG_WARN,
                    "[htaccess] %s: parse took %ldms, reducing size limit to %d", htaccess_path,
                    elapsed_ms, htaccess_size_limit);
        }
    }

    /* Try to cache the result (cache takes ownership of dirs on success).
     * Use st_ino ^ st_blocks as cache key (must match dirwalk lookup). */
    ino_t cache_ino = st.st_ino ^ (ino_t)st.st_blocks;
    int put_rc = htaccess_cache_put(htaccess_path, st.st_mtime, st.st_size, cache_ino, dirs);
    if (put_rc != 0) {
        /* Cache error — caller owns dirs and MUST free after merging */
        if (owned_out)
            *owned_out = 1;
        return dirs;
    }

    /* Cache took ownership; return pointer via cache_get.
     * Fail closed if concurrent eviction removed the entry right after put. */
    htaccess_directive_t *cached = NULL;
    if (htaccess_cache_get(htaccess_path, st.st_mtime, st.st_size, cache_ino, &cached) != 0 ||
        (dirs != NULL && cached == NULL)) {
        if (fatal_err_out)
            *fatal_err_out = 1;
        return NULL;
    }
    return cached;
}

/* ------------------------------------------------------------------ */
/* Internal: AllowOverrideList parsing & AllowOverride union filter    */
/* ------------------------------------------------------------------ */

#define ALLOW_OVERRIDE_LIST_MAX_TOKENS 64
#define ALLOW_OVERRIDE_LIST_MAX_TOKEN_LEN 64
#define ALLOW_OVERRIDE_LIST_MAX_RAW_LEN 2048

typedef enum {
    AOL_STATUS_NONE = 0,
    AOL_STATUS_ACTIVE = 1,
    AOL_STATUS_INVALID = -1,
} aol_status_t;

typedef struct {
    char raw[ALLOW_OVERRIDE_LIST_MAX_RAW_LEN];
    const char *tokens[ALLOW_OVERRIDE_LIST_MAX_TOKENS];
    int count;
} allow_override_list_t;

static int aol_token_valid(const char *tok)
{
    if (!tok || !tok[0])
        return 0;
    size_t len = strlen(tok);
    if (len > ALLOW_OVERRIDE_LIST_MAX_TOKEN_LEN)
        return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)tok[i];
        if (!(isalnum(c) || c == '_' || c == '-' || c == '<' || c == '>'))
            return 0;
    }
    return 1;
}

static int aol_names_equal(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    if (*a == '<')
        a++;
    if (*b == '<')
        b++;
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la > 0 && a[la - 1] == '>')
        la--;
    if (lb > 0 && b[lb - 1] == '>')
        lb--;
    return la > 0 && la == lb && strncasecmp(a, b, la) == 0;
}

static aol_status_t parse_allow_override_list_env(const char *val, int val_len,
                                                  allow_override_list_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!val || val_len <= 0)
        return AOL_STATUS_NONE;
    if ((size_t)val_len >= sizeof(out->raw))
        return AOL_STATUS_INVALID;

    memcpy(out->raw, val, (size_t)val_len);
    out->raw[val_len] = '\0';

    char *p = out->raw;
    while (*p && isspace((unsigned char)*p))
        p++;
    if (!*p)
        return AOL_STATUS_NONE;

    int saw_none = 0;
    char *saveptr = NULL;
    for (char *tok = strtok_r(p, " \t,", &saveptr); tok; tok = strtok_r(NULL, " \t,", &saveptr)) {
        if (strcasecmp(tok, "None") == 0) {
            saw_none = 1;
            continue;
        }
        if (saw_none)
            return AOL_STATUS_INVALID; /* Mixing None with directives -> fail closed */
        if (!aol_token_valid(tok))
            return AOL_STATUS_INVALID;
        if (out->count >= ALLOW_OVERRIDE_LIST_MAX_TOKENS)
            return AOL_STATUS_INVALID;
        out->tokens[out->count++] = tok;
    }

    if (saw_none)
        return (out->count == 0) ? AOL_STATUS_NONE : AOL_STATUS_INVALID;
    return (out->count > 0) ? AOL_STATUS_ACTIVE : AOL_STATUS_NONE;
}

static int aol_contains_directive(const allow_override_list_t *aol, const htaccess_directive_t *d)
{
    if (!aol || aol->count <= 0 || !d)
        return 0;
    const char *dname = d->directive_name ? d->directive_name : directive_default_name(d->type);
    if (!dname || !dname[0])
        return 0;
    for (int i = 0; i < aol->count; i++) {
        if (aol_names_equal(aol->tokens[i], dname))
            return 1;
    }
    return 0;
}

/**
 * Filter a directive list by the Apache 2.4 union of AllowOverride bitmask
 * and optional AllowOverrideList directive names.
 *
 * Anti-fail-open invariants:
 *   - If any child of <RequireAll> or <RequireNone> is blocked, replace the
 *     container with DIR_REQUIRE_ALL_DENIED (never silently weaken AND/NONE).
 *   - If all children of a non-empty <RequireAny> are blocked, replace the
 *     container with DIR_REQUIRE_ALL_DENIED (never drop access control).
 *   - If any RewriteCond of a RewriteRule is blocked, block the RewriteRule
 *     itself so a conditional rule cannot turn unconditional.
 */
static htaccess_directive_t *
filter_by_allow_override_ex(htaccess_directive_t *head, int allow_override,
                            const allow_override_list_t *aol, const char *path,
                            htaccess_walk_trace_t *trace, int *blocked_any_out)
{
    int aol_active = (aol && aol->count > 0);
    if (allow_override == ALLOW_OVERRIDE_NONE && !aol_active) {
        for (const htaccess_directive_t *d = head; d; d = d->next) {
            trace_record_event(trace, 1, path, d->line_number, d, "blocked by AllowOverride None");
            if (blocked_any_out)
                *blocked_any_out = 1;
        }
        htaccess_directives_free(head);
        return NULL;
    }

    htaccess_directive_t *result = NULL;
    htaccess_directive_t *tail = NULL;
    htaccess_directive_t *cur = head;

    while (cur) {
        htaccess_directive_t *next = cur->next;
        cur->next = NULL;

        /* Special handling for DIR_OPTIONS: AllowOverrideList Options permits
         * all Options flags; otherwise split Indexes vs Options bitmasks. */
        if (cur->type == DIR_OPTIONS) {
            int aol_ok = aol_contains_directive(aol, cur);
            if (!aol_ok) {
                if (!(allow_override & ALLOW_OVERRIDE_INDEXES))
                    cur->data.options.indexes = 0;
                if (!(allow_override & ALLOW_OVERRIDE_OPTIONS)) {
                    cur->data.options.follow_symlinks = 0;
                    cur->data.options.multiviews = 0;
                    cur->data.options.exec_cgi = 0;
                }
            }
            if (cur->data.options.indexes == 0 && cur->data.options.follow_symlinks == 0 &&
                cur->data.options.multiviews == 0 && cur->data.options.exec_cgi == 0) {
                lsi_log(NULL, LSI_LOG_WARN, "[htaccess] %s:%d: Options blocked by AllowOverride",
                        path ? path : "<unknown>", cur->line_number);
                trace_record_event(trace, 1, path, cur->line_number, cur,
                                   "Options blocked by AllowOverride");
                if (blocked_any_out)
                    *blocked_any_out = 1;
                htaccess_directives_free(cur);
                goto next_directive;
            }
            if (!result)
                result = cur;
            else
                tail->next = cur;
            tail = cur;
            goto next_directive;
        }

        int cat = directive_category(cur->type);
        int allowed_by_mask = (cat == ALLOW_OVERRIDE_ALL) || ((allow_override & cat) == cat);
        int allowed_by_list = aol_contains_directive(aol, cur);

        if (!allowed_by_mask && !allowed_by_list) {
            lsi_log(NULL, LSI_LOG_WARN,
                    "[htaccess] %s:%d: directive '%s' blocked by AllowOverride/AllowOverrideList",
                    path ? path : "<unknown>", cur->line_number,
                    cur->directive_name ? cur->directive_name : directive_default_name(cur->type));
            trace_record_event(trace, 1, path, cur->line_number, cur,
                               "blocked by AllowOverride/AllowOverrideList");
            if (blocked_any_out)
                *blocked_any_out = 1;
            htaccess_directives_free(cur);
            goto next_directive;
        }

        /* Recursively filter container children */
        switch (cur->type) {
        case DIR_FILES_MATCH:
            cur->data.files_match.children = filter_by_allow_override_ex(
                cur->data.files_match.children, allow_override, aol, path, trace, NULL);
            break;
        case DIR_FILES:
            cur->data.files.children = filter_by_allow_override_ex(
                cur->data.files.children, allow_override, aol, path, trace, NULL);
            break;
        case DIR_IFMODULE:
            cur->data.ifmodule.children = filter_by_allow_override_ex(
                cur->data.ifmodule.children, allow_override, aol, path, trace, NULL);
            break;
        case DIR_REQUIRE_ALL_OPEN:
        case DIR_REQUIRE_NONE_OPEN: {
            int child_blocked = 0;
            cur->data.require_container.children =
                filter_by_allow_override_ex(cur->data.require_container.children, allow_override,
                                            aol, path, trace, &child_blocked);
            if (child_blocked) {
                /* Anti-fail-open: blocking any child of <RequireAll> or
                 * <RequireNone> would weaken an AND/NONE constraint -> convert
                 * entire container into DIR_REQUIRE_ALL_DENIED. */
                lsi_log(NULL, LSI_LOG_WARN,
                        "[htaccess] %s:%d: %s child blocked by AllowOverride/AllowOverrideList "
                        "— failing closed (Require all denied)",
                        path ? path : "<unknown>", cur->line_number,
                        cur->type == DIR_REQUIRE_NONE_OPEN ? "<RequireNone>" : "<RequireAll>");
                trace_record_event(
                    trace, 1, path, cur->line_number, cur,
                    "child blocked -> converted to Require all denied (fail-closed)");
                htaccess_directives_free(cur->data.require_container.children);
                cur->data.require_container.children = NULL;
                cur->type = DIR_REQUIRE_ALL_DENIED;
                cur->directive_name = directive_default_name(DIR_REQUIRE_ALL_DENIED);
                if (blocked_any_out)
                    *blocked_any_out = 1;
            }
            break;
        }
        case DIR_REQUIRE_ANY_OPEN: {
            int had_children = (cur->data.require_container.children != NULL);
            int child_blocked = 0;
            cur->data.require_container.children =
                filter_by_allow_override_ex(cur->data.require_container.children, allow_override,
                                            aol, path, trace, &child_blocked);
            if (had_children && !cur->data.require_container.children) {
                /* Anti-fail-open: all children of <RequireAny> were blocked ->
                 * fail closed instead of dropping the access control block. */
                lsi_log(NULL, LSI_LOG_WARN,
                        "[htaccess] %s:%d: all <RequireAny> children blocked by "
                        "AllowOverride/AllowOverrideList — failing closed (Require all denied)",
                        path ? path : "<unknown>", cur->line_number);
                trace_record_event(
                    trace, 1, path, cur->line_number, cur,
                    "all <RequireAny> children blocked -> Require all denied (fail-closed)");
                cur->type = DIR_REQUIRE_ALL_DENIED;
                cur->directive_name = directive_default_name(DIR_REQUIRE_ALL_DENIED);
                if (blocked_any_out)
                    *blocked_any_out = 1;
            }
            break;
        }
        case DIR_LIMIT:
        case DIR_LIMIT_EXCEPT:
            cur->data.limit.children = filter_by_allow_override_ex(
                cur->data.limit.children, allow_override, aol, path, trace, NULL);
            break;
        case DIR_REWRITE_RULE: {
            int cond_blocked = 0;
            cur->data.rewrite_rule.conditions = filter_by_allow_override_ex(
                cur->data.rewrite_rule.conditions, allow_override, aol, path, trace, &cond_blocked);
            if (cond_blocked) {
                lsi_log(NULL, LSI_LOG_WARN,
                        "[htaccess] %s:%d: RewriteRule blocked because attached RewriteCond was "
                        "blocked by AllowOverride/AllowOverrideList",
                        path ? path : "<unknown>", cur->line_number);
                trace_record_event(trace, 1, path, cur->line_number, cur,
                                   "RewriteRule blocked because RewriteCond was blocked");
                if (blocked_any_out)
                    *blocked_any_out = 1;
                htaccess_directives_free(cur);
                goto next_directive;
            }
            break;
        }
        case DIR_IF:
        case DIR_ELSEIF:
        case DIR_ELSE:
            cur->data.if_block.children = filter_by_allow_override_ex(
                cur->data.if_block.children, allow_override, aol, path, trace, NULL);
            break;
        default:
            break;
        }

        /* Append to result */
        if (!result)
            result = cur;
        else
            tail->next = cur;
        tail = cur;

    next_directive:
        cur = next;
    }

    return result;
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

/**
 * Evaluate whether an Apache/LiteSpeed module name is supported by LiteHTTPD
 * for <IfModule [!]name> evaluation.
 */
static int ifmodule_is_supported(const char *raw_name)
{
    if (!raw_name || !raw_name[0])
        return 0;
    const char *name = (raw_name[0] == '!') ? raw_name + 1 : raw_name;
    static const char *const supported[] = {"core.c",
                                            "core_module",
                                            "litehttpd_htaccess",
                                            "LiteSpeed",
                                            "litespeed.c",
                                            "mod_litespeed.c",
                                            "mod_rewrite.c",
                                            "rewrite_module",
                                            "mod_headers.c",
                                            "headers_module",
                                            "mod_expires.c",
                                            "expires_module",
                                            "mod_setenvif.c",
                                            "setenvif_module",
                                            "mod_env.c",
                                            "env_module",
                                            "mod_alias.c",
                                            "alias_module",
                                            "mod_mime.c",
                                            "mime_module",
                                            "mod_dir.c",
                                            "dir_module",
                                            "mod_deflate.c",
                                            "deflate_module",
                                            "mod_brotli.c",
                                            "brotli_module",
                                            "mod_filter.c",
                                            "filter_module",
                                            "mod_authz_core.c",
                                            "authz_core_module",
                                            "mod_authz_host.c",
                                            "authz_host_module",
                                            "mod_authz_user.c",
                                            "authz_user_module",
                                            "mod_authz_groupfile.c",
                                            "authz_groupfile_module",
                                            "mod_authn_core.c",
                                            "authn_core_module",
                                            "mod_authn_file.c",
                                            "authn_file_module",
                                            "mod_auth_basic.c",
                                            "auth_basic_module",
                                            "mod_access_compat.c",
                                            "access_compat_module",
                                            "mod_security2.c",
                                            "security2_module",
                                            "mod_security.c",
                                            "mod_php.c",
                                            "mod_php5.c",
                                            "mod_php7.c",
                                            "mod_php8.c",
                                            "php_module",
                                            "php5_module",
                                            "php7_module",
                                            "php8_module",
                                            "lsapi_module",
                                            NULL};
    for (int i = 0; supported[i] != NULL; i++) {
        if (strcasecmp(name, supported[i]) == 0)
            return 1;
    }
    return 0;
}

/**
 * Recursively flatten DIR_IFMODULE in a directive list, evaluating module
 * presence and negation (!mod_xxx.c) so e.g. <IfModule !mod_authz_core.c>
 * Apache 2.2 fallback blocks do not conflict with Apache 2.4 Require rules.
 */
static htaccess_directive_t *flatten_ifmodule(htaccess_directive_t *head)
{
    htaccess_directive_t *flat_head = NULL;
    htaccess_directive_t *flat_tail = NULL;
    htaccess_directive_t *cur = head;

    while (cur) {
        htaccess_directive_t *next = cur->next;
        if (cur->type == DIR_IFMODULE) {
            int present = ifmodule_is_supported(cur->name);
            int cond = cur->data.ifmodule.negated ? !present : present;
            if (cond) {
                /* Splice children (recursively flatten them too) */
                htaccess_directive_t *ic = flatten_ifmodule(cur->data.ifmodule.children);
                if (ic) {
                    if (!flat_head)
                        flat_head = ic;
                    else
                        flat_tail->next = ic;
                    while (ic->next)
                        ic = ic->next;
                    flat_tail = ic;
                }
                cur->data.ifmodule.children = NULL;
            }
            cur->next = NULL;
            htaccess_directives_free(cur);
        } else {
            cur->next = NULL;
            if (!flat_head)
                flat_head = cur;
            else
                flat_tail->next = cur;
            flat_tail = cur;

            /* Recurse into container children */
            htaccess_directive_t **cp = NULL;
            switch (cur->type) {
            case DIR_FILES:
                cp = &cur->data.files.children;
                break;
            case DIR_FILES_MATCH:
                cp = &cur->data.files_match.children;
                break;
            case DIR_IF:
            case DIR_ELSEIF:
            case DIR_ELSE:
                cp = &cur->data.if_block.children;
                break;
            case DIR_LIMIT:
            case DIR_LIMIT_EXCEPT:
                cp = &cur->data.limit.children;
                break;
            case DIR_REQUIRE_ANY_OPEN:
            case DIR_REQUIRE_ALL_OPEN:
            case DIR_REQUIRE_NONE_OPEN:
                cp = &cur->data.require_container.children;
                break;
            default:
                break;
            }
            if (cp && *cp)
                *cp = flatten_ifmodule(*cp);
        }
        cur = next;
    }
    return flat_head;
}

static int parse_allow_override_env(const char *ao_val, int val_len)
{
    if (!ao_val || val_len <= 0)
        return ALLOW_OVERRIDE_ALL;

    char buf[256];
    size_t n = (size_t)val_len < sizeof(buf) - 1 ? (size_t)val_len : sizeof(buf) - 1;
    memcpy(buf, ao_val, n);
    buf[n] = '\0';

    /* Trim leading/trailing whitespace */
    char *p = buf;
    while (*p && isspace((unsigned char)*p))
        p++;
    size_t plen = strlen(p);
    while (plen > 0 && isspace((unsigned char)p[plen - 1]))
        p[--plen] = '\0';
    if (plen == 0)
        return ALLOW_OVERRIDE_ALL;

    /* Numeric bitmask form ("0".."255") */
    if (isdigit((unsigned char)p[0])) {
        char *ep = NULL;
        long v = strtol(p, &ep, 10);
        if (ep != p && *ep == '\0' && v >= 0 && v <= 255)
            return (int)v;
        return ALLOW_OVERRIDE_NONE; /* fail closed on malformed value */
    }

    /* Apache keyword form (e.g. "None", "All", "AuthConfig FileInfo") */
    int mask = 0;
    int recognized = 0;
    char *saveptr = NULL;
    for (char *tok = strtok_r(p, " \t,", &saveptr); tok; tok = strtok_r(NULL, " \t,", &saveptr)) {
        if (strcasecmp(tok, "None") == 0) {
            return ALLOW_OVERRIDE_NONE;
        } else if (strcasecmp(tok, "All") == 0) {
            mask = ALLOW_OVERRIDE_ALL;
            recognized = 1;
        } else if (strcasecmp(tok, "Limit") == 0) {
            mask |= ALLOW_OVERRIDE_LIMIT;
            recognized = 1;
        } else if (strcasecmp(tok, "AuthConfig") == 0) {
            mask |= ALLOW_OVERRIDE_AUTH;
            recognized = 1;
        } else if (strcasecmp(tok, "FileInfo") == 0) {
            mask |= ALLOW_OVERRIDE_FILEINFO;
            recognized = 1;
        } else if (strcasecmp(tok, "Indexes") == 0) {
            mask |= ALLOW_OVERRIDE_INDEXES;
            recognized = 1;
        } else if (strcasecmp(tok, "Options") == 0) {
            mask |= ALLOW_OVERRIDE_OPTIONS;
            recognized = 1;
        } else {
            return ALLOW_OVERRIDE_NONE; /* unknown token -> fail closed */
        }
    }
    return recognized ? mask : ALLOW_OVERRIDE_NONE;
}

htaccess_directive_t *htaccess_dirwalk_traced(lsi_session_t *session, const char *doc_root,
                                              const char *target_dir, int *err_out,
                                              htaccess_walk_trace_t *trace)
{
    if (err_out)
        *err_out = 0;
    if (trace)
        memset(trace, 0, sizeof(*trace));

    /* Read AllowOverride and AllowOverrideList FIRST (Apache 2.4 union semantics):
     *   - AllowOverride None + AllowOverrideList unset/None -> skip .htaccess completely.
     *   - AllowOverride None + AllowOverrideList <names> -> read & permit ONLY <names>.
     *   - Invalid/overflow AllowOverrideList -> fail closed (*err_out = 1 -> HTTP 500). */
    int allow_override = ALLOW_OVERRIDE_ALL;
    allow_override_list_t *aol = NULL;
    int aol_active = 0;
    if (session) {
        int val_len = 0;
        const char *ao_val = lsi_session_get_env(session, "HTACCESS_ALLOW_OVERRIDE", 23, &val_len);
        if (ao_val && val_len > 0)
            allow_override = parse_allow_override_env(ao_val, val_len);

        int aol_len = 0;
        const char *aol_val =
            lsi_session_get_env(session, "HTACCESS_ALLOW_OVERRIDE_LIST", 28, &aol_len);
        if (aol_val && aol_len > 0) {
            aol = (allow_override_list_t *)malloc(sizeof(*aol));
            if (!aol) {
                if (err_out)
                    *err_out = 1;
                return NULL;
            }
            aol_status_t st = parse_allow_override_list_env(aol_val, aol_len, aol);
            if (st == AOL_STATUS_INVALID) {
                lsi_log(session, LSI_LOG_ERROR,
                        "[htaccess] Invalid or oversized HTACCESS_ALLOW_OVERRIDE_LIST — "
                        "failing closed");
                free(aol);
                if (err_out)
                    *err_out = 1;
                return NULL;
            }
            if (st == AOL_STATUS_ACTIVE) {
                aol_active = 1;
            } else {
                free(aol);
                aol = NULL;
            }
        }
    }

    if (trace) {
        trace->effective_allow_override = allow_override;
        trace->allow_override_list_active = aol_active;
    }

    if (allow_override == ALLOW_OVERRIDE_NONE && !aol_active) {
        free(aol);
        return NULL;
    }

    /* Configurable AccessFileName via env var (default: .htaccess).
     * OLS stores this per-vhost; we use an env var for simplicity.
     * Reject path separators and ".." to prevent traversal. */
    /* Read access filename per request (not cached — supports multi-vhost) */
    const char *access_filename = ".htaccess";
    {
        const char *env = getenv("HTACCESS_ACCESS_FILENAME");
        if (env && env[0] && !strchr(env, '/') && !strchr(env, '\\') && !strstr(env, ".."))
            access_filename = env;
    }

    /* HTACCESS_VHROOT: virtual host root for three-level merge.
     * If set and valid, the dirwalk starts from vhroot instead of doc_root,
     * enabling .htaccess files between vhroot and doc_root to be picked up.
     * Validation: must start with '/', no '..', must be a prefix of doc_root. */
    const char *vhroot = NULL;
    {
        const char *env = getenv("HTACCESS_VHROOT");
        if (env && env[0] == '/' && !strstr(env, "..")) {
            vhroot = env;
        }
    }

    if (!doc_root || !target_dir) {
        free(aol);
        return NULL;
    }

    /* Determine walk_root: use vhroot if valid and is a prefix of doc_root */
    const char *walk_root = doc_root;
    if (vhroot) {
        size_t vh_len = strlen(vhroot);
        /* Strip trailing slash from vhroot for comparison */
        while (vh_len > 1 && vhroot[vh_len - 1] == '/')
            vh_len--;
        size_t dr_len = strlen(doc_root);
        /* vhroot must be a proper prefix of doc_root at a path boundary */
        if (vh_len <= dr_len && strncmp(vhroot, doc_root, vh_len) == 0 &&
            (doc_root[vh_len] == '/' || doc_root[vh_len] == '\0')) {
            walk_root = vhroot;
        }
    }

    size_t root_len = strlen(walk_root);
    size_t target_len = strlen(target_dir);

    /* Strip trailing slashes from walk_root for comparison */
    while (root_len > 1 && walk_root[root_len - 1] == '/')
        root_len--;

    /* target_dir must start with walk_root at a path segment boundary.
     * Prevent /var/www2 matching /var/www prefix. */
    if (target_len < root_len || strncmp(walk_root, target_dir, root_len) != 0 ||
        (target_len > root_len && target_dir[root_len] != '/')) {
        free(aol);
        return NULL;
    }

    /* Heap scratch obeys AGENTS.md §4.3 (<=8 KB stack frames in OLS workers). */
#define INITIAL_DIR_DEPTH 8
    struct dirwalk_scratch {
        char current_path[MAX_PATH_LEN];
        char htaccess_path[MAX_PATH_LEN];
    };
    struct dirwalk_scratch *sc = (struct dirwalk_scratch *)malloc(sizeof(*sc));
    if (!sc) {
        free(aol);
        return NULL;
    }

    char(*paths)[MAX_PATH_LEN] = malloc((size_t)INITIAL_DIR_DEPTH * MAX_PATH_LEN);
    if (!paths) {
        free(sc);
        free(aol);
        return NULL;
    }
    int paths_cap = INITIAL_DIR_DEPTH;
    int num_paths = 0;

    /* Build all directory paths from root to target */
    if (root_len >= MAX_PATH_LEN) {
        free(paths);
        free(sc);
        free(aol);
        return NULL;
    }

    memcpy(sc->current_path, walk_root, root_len);
    sc->current_path[root_len] = '\0';

    /* Add walk_root */
    memcpy(paths[num_paths], sc->current_path, root_len + 1);
    num_paths++;

    /* Walk remaining components */
    const char *rest = target_dir + root_len;
    while (*rest && num_paths < MAX_DIR_DEPTH) {
        if (*rest == '/') {
            rest++;
            continue;
        }
        const char *slash = strchr(rest, '/');
        size_t comp_len = slash ? (size_t)(slash - rest) : strlen(rest);

        /* Reject ".." path components — defense-in-depth against traversal */
        if (comp_len == 2 && rest[0] == '.' && rest[1] == '.') {
            free(paths);
            free(sc);
            free(aol);
            return NULL;
        }

        size_t cur_len = strlen(sc->current_path);
        if (cur_len + 1 + comp_len >= MAX_PATH_LEN)
            break;

        sc->current_path[cur_len] = '/';
        memcpy(sc->current_path + cur_len + 1, rest, comp_len);
        sc->current_path[cur_len + 1 + comp_len] = '\0';

        /* Grow heap array for deep trees */
        if (num_paths >= paths_cap) {
            char(*grown)[MAX_PATH_LEN] = malloc((size_t)MAX_DIR_DEPTH * MAX_PATH_LEN);
            if (!grown) {
                free(paths);
                free(sc);
                free(aol);
                return NULL;
            }
            memcpy(grown, paths, (size_t)num_paths * MAX_PATH_LEN);
            free(paths);
            paths = grown;
            paths_cap = MAX_DIR_DEPTH;
        }

        memcpy(paths[num_paths], sc->current_path, cur_len + 1 + comp_len + 1);
        num_paths++;

        rest = slash ? slash + 1 : rest + comp_len;
    }

    /* Now process each directory level */
    htaccess_directive_t *merged = NULL;

    for (int i = 0; i < num_paths; i++) {
        /* Construct .htaccess path for this directory */
        int written = snprintf(sc->htaccess_path, MAX_PATH_LEN, "%s/%s", paths[i], access_filename);
        if (written < 0 || written >= MAX_PATH_LEN)
            continue;

        /* Stat the file for cache validation metadata */
        htaccess_directive_t *level_dirs = NULL;
        struct stat st;
        int have_stat;

        /* Always lstat the access file (catches symlinks — including dangling
         * symlinks — and unsafe mode transitions before cache lookup). */
        int lstat_rc = lstat(sc->htaccess_path, &st);
        if (lstat_rc == 0) {
            if (htaccess_check_file_mode(sc->htaccess_path, st.st_mode) != 0) {
                if (err_out)
                    *err_out = 1;
                htaccess_directives_free(merged);
                free(paths);
                free(sc);
                free(aol);
                return NULL;
            }
            have_stat = 1;
        } else {
            if (errno != ENOENT && errno != ENOTDIR) {
                lsi_log(NULL, LSI_LOG_WARN,
                        "[htaccess] %s: lstat failed (errno=%d), failing closed", sc->htaccess_path,
                        errno);
                if (err_out)
                    *err_out = 1;
                htaccess_directives_free(merged);
                free(paths);
                free(sc);
                free(aol);
                return NULL;
            }
            have_stat = 0;
        }

        time_t mtime = have_stat ? st.st_mtime : 0;
        off_t fsize = have_stat ? st.st_size : 0;
        ino_t inode = have_stat ? st.st_ino : 0;
        /* Use st_blocks as additional change indicator (improves change detection accuracy).
         * More reliable than mtime alone on NFS/containers. Encode into
         * the inode field to avoid changing cache API: inode XOR blocks. */
        if (have_stat)
            inode ^= (ino_t)st.st_blocks;

        /* Try cache first */
        int cache_hit = htaccess_cache_get(sc->htaccess_path, mtime, fsize, inode, &level_dirs);
        int level_owned = 0;
        int fatal_err = 0;

        if (cache_hit != 0 && have_stat) {
            /* Cache miss but file exists — read and parse */
            level_dirs = read_and_cache(sc->htaccess_path, &level_owned, &fatal_err);
            if (fatal_err) {
                if (err_out)
                    *err_out = 1;
                htaccess_directives_free(merged);
                free(paths);
                free(sc);
                free(aol);
                return NULL;
            }
        }

        int level_count = 0;
        if (level_dirs) {
            /* Flatten <IfModule> BEFORE merging this level into `merged` so
             * child directives inside <IfModule> properly override parent
             * headers/Require/ACL directives. Copy first when borrowed from cache. */
            htaccess_directive_t *level_flat =
                level_owned ? flatten_ifmodule(level_dirs)
                            : flatten_ifmodule(copy_directive_list(level_dirs));
            if (level_flat) {
                for (const htaccess_directive_t *cnt = level_flat; cnt; cnt = cnt->next)
                    level_count++;
                merged = merge_directives(merged, level_flat, trace, sc->htaccess_path);
                htaccess_directives_free(level_flat);
            }
        }

        if (trace && trace->walked_count < HTACCESS_TRACE_MAX_WALKED) {
            htaccess_trace_walked_t *w = &trace->walked[trace->walked_count++];
            snprintf(w->path, sizeof(w->path), "%.*s", (int)(sizeof(w->path) - 1),
                     sc->htaccess_path);
            w->exists = have_stat;
            w->directive_count = level_count;
        }
        /* If no directives at this level, skip (doesn't affect inheritance) */
    }

    free(paths);
    free(sc);

    /* Apply AllowOverride ∪ AllowOverrideList filter to the merged result.
     * merged is a freshly allocated deep copy — safe to modify in place. */
    if (merged && allow_override != ALLOW_OVERRIDE_ALL)
        merged =
            filter_by_allow_override_ex(merged, allow_override, aol, "AllowOverride", trace, NULL);

    free(aol);
    return merged;
}

htaccess_directive_t *htaccess_dirwalk_ex(lsi_session_t *session, const char *doc_root,
                                          const char *target_dir, int *err_out)
{
    return htaccess_dirwalk_traced(session, doc_root, target_dir, err_out, NULL);
}

htaccess_directive_t *htaccess_dirwalk(lsi_session_t *session, const char *doc_root,
                                       const char *target_dir)
{
    return htaccess_dirwalk_ex(session, doc_root, target_dir, NULL);
}

#ifdef HTACCESS_UNIT_TEST
htaccess_directive_t *htaccess_dirwalker_test_read_and_cache(const char *htaccess_path,
                                                             int *owned_out, int *fatal_err_out)
{
    return read_and_cache(htaccess_path, owned_out, fatal_err_out);
}
#endif
