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
#include "htaccess_dir_plan.h"
#include "htaccess_expr.h"
#include "htaccess_metrics.h"
#include "htaccess_mod_config.h"
#include "htaccess_parser.h"
#include "htaccess_policy_integrity.h"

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

/* Maximum directory depth we support (matches build_target_dir_buf()) */
#define MAX_DIR_DEPTH 128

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
        d->data.rewrite_rule.perdir_prefix = NULL;
        d->data.rewrite_rule.rewrite_base = NULL;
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
        if (src->data.rewrite_rule.perdir_prefix) {
            d->data.rewrite_rule.perdir_prefix = strdup(src->data.rewrite_rule.perdir_prefix);
            if (!d->data.rewrite_rule.perdir_prefix)
                goto fail;
        }
        if (src->data.rewrite_rule.rewrite_base) {
            d->data.rewrite_rule.rewrite_base = strdup(src->data.rewrite_rule.rewrite_base);
            if (!d->data.rewrite_rule.rewrite_base)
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
        d->data.if_block.req_latched = 0;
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
        d->data.if_block.req_latched = 0;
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

LHT_INTERNAL htaccess_directive_t *htaccess_directives_clone(const htaccess_directive_t *src)
{
    if (!src)
        return NULL;
    return copy_directive_list(src);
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
    case DIR_ESI_REQUIRE_RESPONSE_HEADER:
    case DIR_ESI_INCLUDE_ALLOW_PREFIX:
    case DIR_BOT_CHALLENGE:
    case DIR_BOT_CHALLENGE_TTL:
    case DIR_BOT_CHALLENGE_DIFFICULTY:
    case DIR_BOT_CHALLENGE_EXEMPT:
    case DIR_BOT_CHALLENGE_TRUSTED_PROXY:
    case DIR_BOT_CHALLENGE_PAGE:
    case DIR_BOT_CHALLENGE_IF:
    case DIR_BOT_CHALLENGE_MODE:
    case DIR_BOT_CHALLENGE_PROVIDER:
    case DIR_BOT_CHALLENGE_ACTION:
    case DIR_BOT_CHALLENGE_ESCALATE:
    case DIR_ALTCHA_MAX_NUMBER:
    case DIR_ALTCHA_INVISIBLE:
    case DIR_AI_POLICY_SIGNAL:
    case DIR_AI_POLICY_LICENSE:
    case DIR_AI_POLICY_VERIFY:
    case DIR_VERIFIED_BOT:
    case DIR_VERIFIED_BOT_SIG_POLICY:
    case DIR_EDGE_API_KEY_HEADER:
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
    snprintf(slot->file, sizeof(slot->file), "%.*s", (int)(sizeof(slot->file) - 1),
             file ? file : "");
    slot->line_number = line_number;
    const char *dname = (d && d->directive_name)
                            ? d->directive_name
                            : (d ? directive_default_name(d->type) : "Unknown");
    snprintf(slot->directive, sizeof(slot->directive), "%.*s", (int)(sizeof(slot->directive) - 1),
             dname ? dname : "Unknown");
    snprintf(slot->reason, sizeof(slot->reason), "%.*s", (int)(sizeof(slot->reason) - 1),
             reason ? reason : "");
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

static int is_rewrite_replace_type(directive_type_t t)
{
    return t == DIR_REWRITE_RULE || t == DIR_REWRITE_COND || t == DIR_REWRITE_BASE ||
           t == DIR_REWRITE_OPTIONS;
}

static void stamp_rewrite_scope(htaccess_directive_t *list, const char *doc_root,
                                const char *dir_path, char *perdir, size_t perdir_cap)
{
    if (!list || !doc_root || !dir_path || !perdir || perdir_cap < 4)
        return;

    size_t dr_len = strlen(doc_root);
    while (dr_len > 1 && doc_root[dr_len - 1] == '/')
        dr_len--;

    size_t dp_len = strlen(dir_path);
    while (dp_len > 1 && dir_path[dp_len - 1] == '/')
        dp_len--;

    if (dp_len <= dr_len || strncmp(dir_path, doc_root, dr_len) != 0 ||
        (dr_len > 1 && dir_path[dr_len] != '/')) {
        perdir[0] = '/';
        perdir[1] = '\0';
    } else {
        const char *rel = (dr_len == 1 && doc_root[0] == '/') ? dir_path : (dir_path + dr_len);
        size_t rlen = (size_t)((dir_path + dp_len) - rel);
        if (rlen == 0 || (rlen == 1 && rel[0] == '/')) {
            perdir[0] = '/';
            perdir[1] = '\0';
        } else if (rlen + 2 <= perdir_cap) {
            memcpy(perdir, rel, rlen);
            perdir[rlen] = '/';
            perdir[rlen + 1] = '\0';
        } else {
            perdir[0] = '/';
            perdir[1] = '\0';
        }
    }

    const char *local_base = NULL;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (d->type == DIR_REWRITE_BASE && d->value && d->value[0])
            local_base = d->value;
    }

    for (htaccess_directive_t *d = list; d; d = d->next) {
        if (d->type == DIR_REWRITE_RULE) {
            if (!d->data.rewrite_rule.perdir_prefix)
                d->data.rewrite_rule.perdir_prefix = strdup(perdir);
            if (local_base && !d->data.rewrite_rule.rewrite_base)
                d->data.rewrite_rule.rewrite_base = strdup(local_base);
        }
    }
}

static htaccess_directive_t *detach_rewrite_rules(htaccess_directive_t **head_io)
{
    htaccess_directive_t *kept_head = NULL, *kept_tail = NULL;
    htaccess_directive_t *rw_head = NULL, *rw_tail = NULL;
    htaccess_directive_t *cur = *head_io;
    while (cur) {
        htaccess_directive_t *next = cur->next;
        cur->next = NULL;
        if (cur->type == DIR_REWRITE_RULE) {
            if (!rw_head)
                rw_head = cur;
            else
                rw_tail->next = cur;
            rw_tail = cur;
        } else {
            if (!kept_head)
                kept_head = cur;
            else
                kept_tail->next = cur;
            kept_tail = cur;
        }
        cur = next;
    }
    *head_io = kept_head;
    return rw_head;
}

static int is_rewrite_base_or_opt_type(directive_type_t t)
{
    return t == DIR_REWRITE_BASE || t == DIR_REWRITE_OPTIONS || t == DIR_REWRITE_COND;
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
static void scan_rewrite_options_tokens(const char *val, int *self_inherit, int *own_down,
                                        int *ignore_inherit)
{
    if (!val)
        return;
    const char *p = val;
    while (*p) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        const char *ts = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        size_t n = (size_t)(p - ts);
        if (n == 7 && strncasecmp(ts, "Inherit", 7) == 0) {
            if (self_inherit)
                *self_inherit = 1;
        } else if (n == 13 && strncasecmp(ts, "InheritBefore", 13) == 0) {
            if (self_inherit)
                *self_inherit = 2;
        } else if (n == 11 && strncasecmp(ts, "InheritDown", 11) == 0) {
            if (own_down)
                *own_down = 1;
        } else if (n == 17 && strncasecmp(ts, "InheritDownBefore", 17) == 0) {
            if (own_down)
                *own_down = 2;
        } else if (n == 13 && strncasecmp(ts, "IgnoreInherit", 13) == 0) {
            if (ignore_inherit)
                *ignore_inherit = 1;
        }
    }
}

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
    int child_has_rewrite = 0;
    int child_rw_engine = -1;   /* -1 absent, 0 Off, 1 On */
    int child_self_inherit = 0; /* 0 none, 1 Inherit (after), 2 InheritBefore (before) */
    int child_own_down = 0;     /* 0 none, 1 InheritDown, 2 InheritDownBefore */
    int child_opt_ignore_inherit = 0;
    for (const htaccess_directive_t *c = child; c; c = c->next) {
        if (is_require_directive_type(c->type))
            child_has_require = 1;
        if (is_legacy_acl_directive_type(c->type))
            child_has_legacy_acl = 1;
        if (c->type == DIR_REWRITE_ENGINE) {
            child_has_rewrite = 1;
            child_rw_engine = (c->name && strcasecmp(c->name, "On") == 0) ? 1 : 0;
        } else if (c->type == DIR_REWRITE_RULE) {
            child_has_rewrite = 1;
        } else if (c->type == DIR_REWRITE_OPTIONS && c->value) {
            scan_rewrite_options_tokens(c->value, &child_self_inherit, &child_own_down,
                                        &child_opt_ignore_inherit);
        }
    }

    int parent_opt_down = 0; /* 0 none, 1 InheritDown (after), 2 InheritDownBefore (before) */
    for (const htaccess_directive_t *p = parent; p; p = p->next) {
        if (p->type == DIR_REWRITE_OPTIONS && p->value)
            scan_rewrite_options_tokens(p->value, NULL, &parent_opt_down, NULL);
    }
    const char *parent_down_val = (parent_opt_down == 2)   ? "InheritDownBefore"
                                  : (parent_opt_down == 1) ? "InheritDown"
                                                           : NULL;

    if (child_has_require)
        parent = strip_directive_pred(parent, is_require_directive_type, trace, child_file,
                                      "replaced by child Require directive");
    if (child_has_legacy_acl)
        parent = strip_directive_pred(parent, is_legacy_acl_directive_type, trace, child_file,
                                      "replaced by child Order/Allow/Deny directive");

    /* Apache 2.4 mod_rewrite per-directory inheritance:
     *  - `Inherit` / `InheritBefore` in child pull in parent rules (after / before child);
     *    `InheritDown` / `InheritDownBefore` in a directory apply ONLY to its descendants.
     *  - `IgnoreInherit` or `RewriteEngine Off` in child blocks parent inheritance and stops
     *    parent `InheritDown*` propagation unless child declares its own `InheritDown*`.
     *  - Unrelated child `RewriteOptions` (e.g. `MaxRedirects=10` or `Inherit`) do NOT stop
     *    an ancestor's `InheritDown` / `InheritDownBefore` from reaching grandchildren. */
    htaccess_directive_t *inherited_after_rules = NULL;
    int preserve_parent_down = 0;
    if (child_has_rewrite || child_opt_ignore_inherit) {
        int inherit_mode = 0; /* 0 replace, 1 child-then-parent, 2 parent-then-child */
        if (child_rw_engine != 0 && !child_opt_ignore_inherit) {
            if (child_self_inherit == 2)
                inherit_mode = 2;
            else if (child_self_inherit == 1)
                inherit_mode = 1;
            else if (parent_opt_down == 2)
                inherit_mode = 2;
            else if (parent_opt_down == 1)
                inherit_mode = 1;
        }
        if (parent_opt_down != 0 && child_rw_engine != 0 && !child_opt_ignore_inherit &&
            child_own_down == 0) {
            preserve_parent_down = 1;
        }
        if (inherit_mode == 0) {
            parent = strip_directive_pred(parent, is_rewrite_replace_type, trace, child_file,
                                          "replaced by child RewriteEngine/RewriteRule");
        } else if (inherit_mode == 1) {
            inherited_after_rules = detach_rewrite_rules(&parent);
            parent = strip_directive_pred(parent, is_rewrite_base_or_opt_type, trace, child_file,
                                          "re-scoped for child RewriteOptions Inherit");
        } else {
            /* inherit_mode == 2: keep parent rules before child, strip stale parent base/opt */
            parent = strip_directive_pred(parent, is_rewrite_base_or_opt_type, trace, child_file,
                                          "re-scoped for InheritBefore / InheritDownBefore");
        }
    }

    if (!parent) {
        htaccess_directive_t *res = copy_directive_list(child);
        if (inherited_after_rules) {
            if (!res) {
                res = inherited_after_rules;
            } else {
                htaccess_directive_t *t = res;
                while (t->next)
                    t = t->next;
                t->next = inherited_after_rules;
            }
        }
        if (preserve_parent_down && parent_down_val && res) {
            htaccess_directive_t *opt = calloc(1, sizeof(*opt));
            if (opt) {
                opt->type = DIR_REWRITE_OPTIONS;
                opt->directive_name = directive_default_name(DIR_REWRITE_OPTIONS);
                opt->value = strdup(parent_down_val);
                if (opt->value) {
                    htaccess_directive_t *t = res;
                    while (t->next)
                        t = t->next;
                    t->next = opt;
                } else {
                    free(opt);
                }
            }
        }
        return res;
    }

    /* Pre-compute tail pointer to avoid O(n) scan on each append.
     * Keep newly appended child siblings in a separate list and record any
     * in-place child replacements so siblings from the same child .htaccess can
     * never shadow each other (even for synthetic ASTs with source_hash == 0). */
    htaccess_directive_t *merge_tail = parent;
    while (merge_tail->next)
        merge_tail = merge_tail->next;

    htaccess_directive_t *child_append_head = NULL;
    htaccess_directive_t *child_append_tail = NULL;
    htaccess_directive_t *replaced_stack[32];
    htaccess_directive_t **replaced_nodes = replaced_stack;
    size_t replaced_count = 0;
    size_t replaced_cap = sizeof(replaced_stack) / sizeof(replaced_stack[0]);
    int replaced_oom = 0;

    for (const htaccess_directive_t *c = child; c; c = c->next) {
        /* Override ALL matching inherited parent directives (first replaced
         * in-place, any remaining duplicates removed). */
        int replaced = 0;
        htaccess_directive_t *prev = NULL;
        htaccess_directive_t *p = parent;
        while (p) {
            htaccess_directive_t *next = p->next;
            int from_this_child = 0;
            for (size_t ri = 0; ri < replaced_count; ri++) {
                if (replaced_nodes[ri] == p) {
                    from_this_child = 1;
                    break;
                }
            }
            if (!from_this_child && replaced_oom && c->source_hash != 0 &&
                p->source_hash == c->source_hash) {
                from_this_child = 1;
            }
            if (!from_this_child && directives_match_for_override(p, c)) {
                if (!replaced) {
                    htaccess_directive_t *replacement = copy_directive(c);
                    if (!replacement)
                        break;
                    trace_record_event(trace, 0, child_file, p->line_number, p,
                                       "overridden by child .htaccess");
                    replacement->next = next;
                    if (prev)
                        prev->next = replacement;
                    else
                        parent = replacement;
                    if (p == merge_tail)
                        merge_tail = replacement;
                    p->next = NULL;
                    htaccess_directives_free(p);
                    if (replaced_count == replaced_cap) {
                        size_t new_cap = replaced_cap * 2;
                        htaccess_directive_t **grown =
                            (replaced_nodes == replaced_stack)
                                ? (htaccess_directive_t **)malloc(new_cap * sizeof(*grown))
                                : (htaccess_directive_t **)realloc(replaced_nodes,
                                                                   new_cap * sizeof(*grown));
                        if (grown) {
                            if (replaced_nodes == replaced_stack)
                                memcpy(grown, replaced_stack, replaced_count * sizeof(*grown));
                            replaced_nodes = grown;
                            replaced_cap = new_cap;
                        } else {
                            replaced_oom = 1;
                        }
                    }
                    if (replaced_count < replaced_cap)
                        replaced_nodes[replaced_count++] = replacement;
                    prev = replacement;
                    replaced = 1;
                } else {
                    trace_record_event(trace, 0, child_file, p->line_number, p,
                                       "overridden by child .htaccess");
                    if (prev)
                        prev->next = next;
                    else
                        parent = next;
                    if (p == merge_tail)
                        merge_tail = prev;
                    p->next = NULL;
                    htaccess_directives_free(p);
                }
            } else {
                prev = p;
            }
            p = next;
        }

        if (!replaced) {
            /* Stage child sibling separately until inherited parent overrides finish */
            htaccess_directive_t *copy = copy_directive(c);
            if (!copy)
                continue;
            if (!child_append_head) {
                child_append_head = copy;
                child_append_tail = copy;
            } else {
                child_append_tail->next = copy;
                child_append_tail = copy;
            }
        }
    }

    if (replaced_nodes != replaced_stack)
        free(replaced_nodes);

    if (child_append_head) {
        if (merge_tail) {
            merge_tail->next = child_append_head;
            merge_tail = child_append_tail;
        } else {
            parent = child_append_head;
            merge_tail = child_append_tail;
        }
    }

    if (inherited_after_rules) {
        merge_tail->next = inherited_after_rules;
        while (merge_tail->next)
            merge_tail = merge_tail->next;
    }
    if (preserve_parent_down && parent_down_val) {
        htaccess_directive_t *opt = calloc(1, sizeof(*opt));
        if (opt) {
            opt->type = DIR_REWRITE_OPTIONS;
            opt->directive_name = directive_default_name(DIR_REWRITE_OPTIONS);
            opt->value = strdup(parent_down_val);
            if (opt->value) {
                merge_tail->next = opt;
                merge_tail = opt;
            } else {
                free(opt);
            }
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
/* Legacy read_and_cache() kept strictly as unit-test FIFO race seam   */
/* ------------------------------------------------------------------ */
#ifdef HTACCESS_UNIT_TEST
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
#endif

/* ------------------------------------------------------------------ */
/* v2.11.0: Policy-integrity + atomic LKG reader & cache path          */
/* ------------------------------------------------------------------ */

typedef enum {
    POLICY_READ_OK = 0,
    POLICY_READ_ENOENT = 1,
    POLICY_READ_ERR_IO_MODE = 2,
    POLICY_READ_ERR_SIG = 3,
    POLICY_READ_ERR_PARSE = 4,
    POLICY_READ_ERR_OOM = 5,
} policy_read_rc_t;

static policy_read_rc_t read_and_cache_policy(
    const char *dir_path, const char *access_filename, const char *sig_filename,
    const char *htaccess_path, const char *scope, const policy_integrity_cfg_t *pcfg,
    uint64_t trust_ctx_hash, uint64_t keyring_gen, uint64_t manifest_gen, int64_t now_unix,
    htaccess_directive_t **out_dirs, int *owned_out, htaccess_cache_policy_meta_t *out_pol,
    htaccess_file_meta_t *out_file_meta, int *out_parse_errors, int *out_sig_reason)
{
    if (out_dirs)
        *out_dirs = NULL;
    if (owned_out)
        *owned_out = 0;
    if (out_pol)
        memset(out_pol, 0, sizeof(*out_pol));
    if (out_file_meta)
        memset(out_file_meta, 0, sizeof(*out_file_meta));
    if (out_parse_errors)
        *out_parse_errors = 0;
    if (out_sig_reason)
        *out_sig_reason = 0;

    int dirfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        if (errno == ENOENT || errno == ENOTDIR)
            return POLICY_READ_ENOENT;
        lsi_log(NULL, LSI_LOG_WARN, "[htaccess] %s: open dir failed (errno=%d)", dir_path, errno);
        return POLICY_READ_ERR_IO_MODE;
    }

    int fd = openat(dirfd, access_filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        int err = errno;
        close(dirfd);
        if (err == ENOENT || err == ENOTDIR)
            return POLICY_READ_ENOENT;
        lsi_log(NULL, LSI_LOG_WARN, "[htaccess] %s: openat failed (errno=%d)", htaccess_path, err);
        return POLICY_READ_ERR_IO_MODE;
    }

    struct stat st_before;
    if (fstat(fd, &st_before) != 0) {
        close(fd);
        close(dirfd);
        return POLICY_READ_ERR_IO_MODE;
    }
    if (htaccess_check_file_mode(htaccess_path, st_before.st_mode) != 0) {
        close(fd);
        close(dirfd);
        return POLICY_READ_ERR_IO_MODE;
    }
    if (st_before.st_size < 0 || st_before.st_size > htaccess_size_limit) {
        lsi_log(NULL, LSI_LOG_WARN, "[htaccess] %s: file too large (%lld bytes, limit %d)",
                htaccess_path, (long long)st_before.st_size, htaccess_size_limit);
        close(fd);
        close(dirfd);
        return POLICY_READ_ERR_IO_MODE;
    }

    size_t fsize = (size_t)st_before.st_size;
    char *content = (char *)malloc(fsize + 1);
    if (!content) {
        close(fd);
        close(dirfd);
        return POLICY_READ_ERR_OOM;
    }

    size_t nread = 0;
    while (nread < fsize) {
        ssize_t n = read(fd, content + nread, fsize - nread);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(content);
            close(fd);
            close(dirfd);
            return POLICY_READ_ERR_IO_MODE;
        }
        if (n == 0)
            break;
        nread += (size_t)n;
    }
    /* Detect concurrent growth or mutation during read. */
    char extra = 0;
    ssize_t tail_rc = read(fd, &extra, 1);
    struct stat st_after;
    int af_rc = fstat(fd, &st_after);
    close(fd);

    htaccess_file_meta_t m_before, m_after;
    policy_meta_from_stat(&st_before, &m_before);
    policy_meta_from_stat(&st_after, &m_after);
    if (nread != fsize || tail_rc != 0 || af_rc != 0 || !policy_meta_equal(&m_before, &m_after)) {
        lsi_log(NULL, LSI_LOG_WARN, "[htaccess] %s: modified concurrently during read",
                htaccess_path);
        free(content);
        close(dirfd);
        return POLICY_READ_ERR_IO_MODE;
    }
    content[nread] = '\0';

    htaccess_cache_policy_meta_t pol;
    memset(&pol, 0, sizeof(pol));
    pol.trust_ctx_hash = trust_ctx_hash;
    pol.keyring_gen = keyring_gen;
    pol.manifest_gen = manifest_gen;

    /* Verify signature on the EXACT memory bytes being parsed (including 0-byte files). */
    if (pcfg->sign_mode != POLICY_SIGN_OFF) {
        htaccess_file_meta_t sig_meta;
        lht_policy_verify_out_t vout;
        if (policy_integrity_verify_in_dir(pcfg, dirfd, sig_filename, scope,
                                           (const uint8_t *)content, nread, now_unix, &sig_meta,
                                           &vout) != 0) {
            close(dirfd);
            free(content);
            LHT_METRICS_INC(policy_sig_failed_total);
            if (out_sig_reason)
                *out_sig_reason = vout.reason_code;
            lsi_log(NULL, LSI_LOG_ERROR,
                    "[policy] %s (domain=%s scope=%s): signature/manifest verification failed "
                    "(%s)",
                    htaccess_path, pcfg->domain, scope,
                    policy_integrity_reason_str(vout.reason_code));
            return POLICY_READ_ERR_SIG;
        }
        LHT_METRICS_INC(policy_sig_verified_total);
        pol.policy_flags |=
            (HTACCESS_CACHE_FLAG_SIGNED_VERIFIED | HTACCESS_CACHE_FLAG_HAS_SIG_META);
        pol.sig_meta = sig_meta;
        pol.sig_version = vout.version;
        pol.sig_expires = vout.expires;
        memcpy(pol.sig_pubkey_fp, vout.pubkey_fp, 32);
        snprintf(pol.sig_kid, sizeof(pol.sig_kid), "%s", vout.kid);
    }
    close(dirfd);

    /* Parse with structured diagnostics & adaptive size limit. */
    struct timespec t_start, t_end;
    clock_gettime(CLOCK_MONOTONIC, &t_start);
    htaccess_directive_t *dirs = NULL;
    htaccess_parse_diag_t diag;
    htaccess_parse_status_t pst = htaccess_parse_ex(content, nread, htaccess_path, &dirs, &diag);
    clock_gettime(CLOCK_MONOTONIC, &t_end);
    free(content);

    if (out_parse_errors)
        *out_parse_errors = diag.hard_errors + (pcfg->strict_unknown ? diag.unknown_directives : 0);

    if (pst == HTACCESS_PARSE_ERR_OOM) {
        htaccess_directives_free(dirs);
        return POLICY_READ_ERR_OOM;
    }

    int enforce_parse = (pcfg->error_mode == POLICY_ERR_FAIL_CLOSED ||
                         pcfg->error_mode == POLICY_ERR_LAST_KNOWN_GOOD);
    int total_parse_errs = diag.hard_errors + (pcfg->strict_unknown ? diag.unknown_directives : 0);
    if (enforce_parse && total_parse_errs > 0) {
        LHT_METRICS_INC(policy_parse_errors_total);
        lsi_log(NULL, LSI_LOG_ERROR,
                "[policy] %s: rejected with %d parse error(s) (first at line %d: %s)",
                htaccess_path, total_parse_errs, diag.first_error_line,
                diag.first_error_msg[0] ? diag.first_error_msg : "unknown directive");
        htaccess_directives_free(dirs);
        return POLICY_READ_ERR_PARSE;
    }

    if (dirs)
        htaccess_stamp_source_hash(dirs, htaccess_hash_source_path(htaccess_path));

    long elapsed_ms =
        (t_end.tv_sec - t_start.tv_sec) * 1000 + (t_end.tv_nsec - t_start.tv_nsec) / 1000000;
    if (elapsed_ms > 2500 && (long)fsize > MAX_HTACCESS_FILE_SIZE_FLOOR) {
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

    /* Atomically install into per-worker cache (even when dirs == NULL for a valid empty file). */
    int put_rc = htaccess_cache_put_ex(htaccess_path, &m_before, &pol, dirs);
    if (out_pol)
        *out_pol = pol;
    if (out_file_meta)
        *out_file_meta = m_before;
    if (put_rc != 0) {
        if (owned_out)
            *owned_out = 1;
        if (out_dirs)
            *out_dirs = dirs;
        return POLICY_READ_OK;
    }

    htaccess_directive_t *cached = NULL;
    if (htaccess_cache_lookup_ex(
            htaccess_path, &m_before,
            (pol.policy_flags & HTACCESS_CACHE_FLAG_HAS_SIG_META) ? &pol.sig_meta : NULL,
            (pol.policy_flags & HTACCESS_CACHE_FLAG_HAS_SIG_META) != 0u, trust_ctx_hash, &cached,
            NULL) != 0 ||
        (dirs != NULL && cached == NULL)) {
        return POLICY_READ_ERR_IO_MODE;
    }
    if (out_dirs)
        *out_dirs = cached;
    return POLICY_READ_OK;
}

static int try_lkg_fallback(const char *htaccess_path, const char *scope,
                            const policy_integrity_cfg_t *pcfg, uint64_t trust_ctx_hash,
                            const htaccess_file_meta_t *bad_meta,
                            const htaccess_file_meta_t *bad_sig_meta, int has_bad_sig,
                            uint64_t keyring_gen, uint64_t manifest_gen, int64_t now_unix,
                            int bad_reason, htaccess_directive_t **out_dirs,
                            htaccess_cache_policy_meta_t *out_pol)
{
    if (!pcfg || pcfg->error_mode != POLICY_ERR_LAST_KNOWN_GOOD)
        return -1;
    htaccess_directive_t *lkg_dirs = NULL;
    htaccess_cache_policy_meta_t lkg_pol;
    if (htaccess_cache_peek_lkg(htaccess_path, trust_ctx_hash, &lkg_dirs, &lkg_pol) != 0)
        return -1;
    if (!policy_integrity_entry_still_valid(pcfg, scope, &lkg_pol, now_unix))
        return -1;

    int64_t mono_now = policy_monotonic_secs();
    htaccess_cache_record_bad_snapshot(htaccess_path, trust_ctx_hash, bad_meta, bad_sig_meta,
                                       has_bad_sig, keyring_gen, manifest_gen, mono_now,
                                       bad_reason);
    LHT_METRICS_INC(policy_lkg_fallback_total);
    lsi_log(NULL, LSI_LOG_ERROR,
            "[policy] %s (scope=%s): serving Last-Known-Good policy after reload failure "
            "(reason=%d, lkg_version=%llu, lkg_kid=%s)",
            htaccess_path, scope, bad_reason, (unsigned long long)lkg_pol.sig_version,
            lkg_pol.sig_kid[0] ? lkg_pol.sig_kid : "unsigned");
    if (out_dirs)
        *out_dirs = lkg_dirs;
    if (out_pol)
        *out_pol = lkg_pol;
    return 0;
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
int htaccess_ifmodule_is_supported(const char *raw_name)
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
            int present = htaccess_ifmodule_is_supported(cur->name);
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

static uint64_t dw_fnv1a_update(uint64_t h, const void *data, size_t len)
{
    const unsigned char *p = (const unsigned char *)data;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static uint64_t dw_fnv1a_str(uint64_t h, const char *s)
{
    if (s)
        h = dw_fnv1a_update(h, s, strlen(s));
    unsigned char sep = 0xffu;
    return dw_fnv1a_update(h, &sep, 1);
}

static void dw_free_levels_partial(htaccess_dir_plan_level_t *levels, uint32_t count)
{
    if (!levels)
        return;
    for (uint32_t i = 0; i < count; i++) {
        free(levels[i].dir_path);
        free(levels[i].htaccess_path);
        free(levels[i].sig_path);
        free(levels[i].scope);
    }
    free(levels);
}

#ifndef HTACCESS_UNIT_TEST
static int g_dw_env_valid = 0;
static int g_dw_has_access_filename = 0;
static char g_dw_access_filename[256];
static int g_dw_has_vhroot = 0;
static char g_dw_vhroot_raw[4096];
static size_t g_dw_vhroot_raw_len = 0;
#endif

LHT_INTERNAL void htaccess_dirwalk_invalidate_env_cache(void)
{
#ifndef HTACCESS_UNIT_TEST
    g_dw_env_valid = 0;
#endif
}

static void dw_load_proc_env_if_needed(htaccess_dirwalk_ctx_t *out, const char **out_vhroot_raw,
                                       size_t *out_vhroot_raw_len)
{
    *out_vhroot_raw = NULL;
    *out_vhroot_raw_len = 0;
#ifdef HTACCESS_UNIT_TEST
    const char *af_env = getenv("HTACCESS_ACCESS_FILENAME");
    if (af_env && af_env[0] && !strchr(af_env, '/') && !strchr(af_env, '\\') &&
        !strstr(af_env, "..")) {
        size_t fl = strlen(af_env);
        if (fl < sizeof(out->access_filename_buf)) {
            memcpy(out->access_filename_buf, af_env, fl + 1u);
            out->access_filename = out->access_filename_buf;
        }
    }
    const char *vh_env = getenv("HTACCESS_VHROOT");
    if (vh_env && vh_env[0] == '/' && !strstr(vh_env, "..")) {
        size_t vl = strlen(vh_env);
        if (vl < sizeof(out->vhroot_buf)) {
            *out_vhroot_raw = vh_env;
            *out_vhroot_raw_len = vl;
        }
    }
#else
    if (!g_dw_env_valid) {
        g_dw_has_access_filename = 0;
        g_dw_has_vhroot = 0;
        g_dw_vhroot_raw_len = 0;
        const char *af_env = getenv("HTACCESS_ACCESS_FILENAME");
        if (af_env && af_env[0] && !strchr(af_env, '/') && !strchr(af_env, '\\') &&
            !strstr(af_env, "..")) {
            size_t fl = strlen(af_env);
            if (fl < sizeof(g_dw_access_filename)) {
                memcpy(g_dw_access_filename, af_env, fl + 1u);
                g_dw_has_access_filename = 1;
            }
        }
        const char *vh_env = getenv("HTACCESS_VHROOT");
        if (vh_env && vh_env[0] == '/' && !strstr(vh_env, "..")) {
            size_t vl = strlen(vh_env);
            if (vl < sizeof(g_dw_vhroot_raw)) {
                memcpy(g_dw_vhroot_raw, vh_env, vl + 1u);
                g_dw_vhroot_raw_len = vl;
                g_dw_has_vhroot = 1;
            }
        }
        g_dw_env_valid = 1;
    }
    if (g_dw_has_access_filename)
        out->access_filename = g_dw_access_filename;
    if (g_dw_has_vhroot) {
        *out_vhroot_raw = g_dw_vhroot_raw;
        *out_vhroot_raw_len = g_dw_vhroot_raw_len;
    }
#endif
}

LHT_INTERNAL int htaccess_dirwalk_resolve_ctx_ex(lsi_session_t *session, const char *doc_root,
                                                 const char *target_dir,
                                                 const char *pre_resolved_doc_root,
                                                 htaccess_dirwalk_ctx_t *out, int *err_out)
{
    if (err_out)
        *err_out = 0;
    if (!out) {
        if (err_out)
            *err_out = 1;
        return -1;
    }
    memset(&out->pcfg, 0, sizeof(out->pcfg));
    out->mod_cfg_gen = 0;
    out->allow_override = ALLOW_OVERRIDE_ALL;
    out->aol_active = 0;
    out->aol_raw[0] = '\0';
    out->aol_count = 0;
    out->aol_hash = 0;
    out->access_filename = ".htaccess";
    out->access_filename_buf[0] = '\0';
    out->walk_root = NULL;
    out->doc_root_buf[0] = '\0';
    out->vhroot_buf[0] = '\0';
    out->vhost_id[0] = '\0';
    out->doc_root = doc_root;
    out->target_dir = target_dir;
    out->skip_all = 0;
    out->invalid_dir = 0;
    out->keyring_gen = 0;
    out->manifest_gen = 0;
    out->trust_ctx_hash = 0;
    out->ctx_hash = 0;
    out->key_hash = 0;

    if (session) {
        int val_len = 0;
        const char *ao_val = lsi_session_get_env(session, "HTACCESS_ALLOW_OVERRIDE", 23, &val_len);
        if (ao_val && val_len > 0)
            out->allow_override = parse_allow_override_env(ao_val, val_len);

        int aol_len = 0;
        const char *aol_val =
            lsi_session_get_env(session, "HTACCESS_ALLOW_OVERRIDE_LIST", 28, &aol_len);
        if (aol_val && aol_len > 0) {
            allow_override_list_t aol_tmp;
            aol_status_t st = parse_allow_override_list_env(aol_val, aol_len, &aol_tmp);
            if (st == AOL_STATUS_INVALID) {
                lsi_log(session, LSI_LOG_ERROR,
                        "[htaccess] Invalid or oversized HTACCESS_ALLOW_OVERRIDE_LIST — "
                        "failing closed");
                if (err_out)
                    *err_out = 1;
                return -1;
            }
            if (st == AOL_STATUS_ACTIVE) {
                out->aol_active = 1;
                out->aol_count = aol_tmp.count;
                size_t raw_off = 0;
                uint64_t ah = 14695981039346656037ULL;
                for (int i = 0; i < aol_tmp.count; i++) {
                    size_t tl = strlen(aol_tmp.tokens[i]);
                    if (raw_off + tl + 1u >= sizeof(out->aol_raw)) {
                        if (err_out)
                            *err_out = 1;
                        return -1;
                    }
                    if (i > 0)
                        out->aol_raw[raw_off++] = ' ';
                    memcpy(out->aol_raw + raw_off, aol_tmp.tokens[i], tl);
                    out->aol_tokens[i] = out->aol_raw + raw_off;
                    raw_off += tl;
                    out->aol_raw[raw_off] = '\0';
                    ah = dw_fnv1a_update(ah, &tl, sizeof(tl));
                    ah = dw_fnv1a_str(ah, aol_tmp.tokens[i]);
                }
                out->aol_hash = ah;
            }
        }
    }

    if (out->allow_override == ALLOW_OVERRIDE_NONE && !out->aol_active) {
        out->skip_all = 1;
        if (!lht_mod_config_has_default_directives())
            return 0;
    }

    /* Configurable AccessFileName & HTACCESS_VHROOT (process-cached in production). */
    const char *vhroot_raw = NULL;
    size_t vhroot_raw_len = 0;
    dw_load_proc_env_if_needed(out, &vhroot_raw, &vhroot_raw_len);

    const char *vhroot = NULL;
    if (vhroot_raw && vhroot_raw_len > 0) {
        int vrc = lht_resolve_cached_vhroot(vhroot_raw, (int)vhroot_raw_len, out->vhroot_buf,
                                            sizeof(out->vhroot_buf));
        if (vrc < 0) {
            if (err_out)
                *err_out = 1;
            return -1;
        }
        vhroot = out->vhroot_buf;
    }

    if (!doc_root || !target_dir) {
        out->invalid_dir = 1;
        return 0;
    }

    /* Reuse caller's already-validated canonical doc_root when available, otherwise
     * use the shared (dev,ino)-verified TLS doc_root cache (avoids realpath()). */
    if (pre_resolved_doc_root && pre_resolved_doc_root[0]) {
        out->doc_root = pre_resolved_doc_root;
    } else {
        int drc = lht_resolve_cached_doc_root(doc_root, (int)strlen(doc_root), out->doc_root_buf,
                                              sizeof(out->doc_root_buf));
        if (drc < 0) {
            if (err_out)
                *err_out = 1;
            return -1;
        }
        out->doc_root = (drc == 1) ? out->doc_root_buf : doc_root;
    }

    out->walk_root = out->doc_root;
    if (vhroot) {
        size_t vh_len = strlen(vhroot);
        while (vh_len > 1 && vhroot[vh_len - 1] == '/')
            vh_len--;
        size_t dr_len = strlen(out->doc_root);
        if (vh_len <= dr_len && strncmp(vhroot, out->doc_root, vh_len) == 0 &&
            (out->doc_root[vh_len] == '/' || out->doc_root[vh_len] == '\0')) {
            out->walk_root = vhroot;
        }
    }

    size_t root_len = strlen(out->walk_root);
    size_t target_len = strlen(target_dir);
    while (root_len > 1 && out->walk_root[root_len - 1] == '/')
        root_len--;
    if (target_len < root_len || strncmp(out->walk_root, target_dir, root_len) != 0 ||
        (target_len > root_len && target_dir[root_len] != '/')) {
        out->invalid_dir = 1;
        return 0;
    }

    if (policy_integrity_load_cfg(session, &out->pcfg) != 0) {
        if (err_out)
            *err_out = 1;
        return -1;
    }

    out->trust_ctx_hash =
        policy_integrity_trust_ctx_hash(out->pcfg.domain, out->walk_root, out->access_filename);
    out->mod_cfg_gen = lht_mod_config_generation();

    /* Trusted vhost identity: explicit HTACCESS_VHOST_ID -> policy domain -> walk_root. */
    const char *vid = NULL;
    int vid_len = 0;
    if (session) {
        const char *env_vid = lsi_session_get_env(session, "HTACCESS_VHOST_ID", 17, &vid_len);
        if (env_vid && vid_len > 0 && (size_t)vid_len < sizeof(out->vhost_id)) {
            memcpy(out->vhost_id, env_vid, (size_t)vid_len);
            out->vhost_id[vid_len] = '\0';
            vid = out->vhost_id;
        }
    }
    if (!vid) {
        const char *fallback_vid = out->pcfg.domain[0] ? out->pcfg.domain : out->walk_root;
        snprintf(out->vhost_id, sizeof(out->vhost_id), "%s", fallback_vid ? fallback_vid : "");
    }

    uint64_t ch = 14695981039346656037ULL;
    ch = dw_fnv1a_str(ch, out->vhost_id);
    ch = dw_fnv1a_str(ch, out->walk_root);
    ch = dw_fnv1a_str(ch, out->doc_root);
    ch = dw_fnv1a_str(ch, out->access_filename);
    ch = dw_fnv1a_update(ch, &out->allow_override, sizeof(out->allow_override));
    ch = dw_fnv1a_str(ch, out->aol_active ? out->aol_raw : "");
    ch = dw_fnv1a_update(ch, &out->aol_hash, sizeof(out->aol_hash));
    int sm = (int)out->pcfg.sign_mode;
    int em = (int)out->pcfg.error_mode;
    int su = out->pcfg.strict_unknown;
    ch = dw_fnv1a_update(ch, &sm, sizeof(sm));
    ch = dw_fnv1a_update(ch, &em, sizeof(em));
    ch = dw_fnv1a_update(ch, &su, sizeof(su));
    ch = dw_fnv1a_update(ch, &out->trust_ctx_hash, sizeof(out->trust_ctx_hash));
    ch = dw_fnv1a_update(ch, &out->mod_cfg_gen, sizeof(out->mod_cfg_gen));
    out->ctx_hash = ch;

    uint64_t kh = ch;
    kh = dw_fnv1a_str(kh, target_dir);
    out->key_hash = kh;
    return 0;
}

LHT_INTERNAL int htaccess_dirwalk_resolve_ctx(lsi_session_t *session, const char *doc_root,
                                              const char *target_dir, htaccess_dirwalk_ctx_t *out,
                                              int *err_out)
{
    return htaccess_dirwalk_resolve_ctx_ex(session, doc_root, target_dir, NULL, out, err_out);
}

static void dw_ctx_to_aol(const htaccess_dirwalk_ctx_t *ctx, allow_override_list_t *aol_out)
{
    memset(aol_out, 0, sizeof(*aol_out));
    if (!ctx || !ctx->aol_active)
        return;
    memcpy(aol_out->raw, ctx->aol_raw, sizeof(aol_out->raw));
    aol_out->raw[sizeof(aol_out->raw) - 1] = '\0';
    char *saveptr = NULL;
    for (char *tok = strtok_r(aol_out->raw, " ", &saveptr);
         tok && aol_out->count < ALLOW_OVERRIDE_LIST_MAX_TOKENS;
         tok = strtok_r(NULL, " ", &saveptr)) {
        aol_out->tokens[aol_out->count++] = tok;
    }
}

LHT_INTERNAL htaccess_directive_t *
htaccess_dirwalk_build_levels(lsi_session_t *session, const htaccess_dirwalk_ctx_t *ctx,
                              int *err_out, htaccess_walk_trace_t *trace,
                              htaccess_dir_plan_level_t **out_levels, uint32_t *out_level_count,
                              uint8_t *out_is_negative, uint8_t *out_can_cache)
{
    (void)session;
    if (err_out)
        *err_out = 0;
    if (out_levels)
        *out_levels = NULL;
    if (out_level_count)
        *out_level_count = 0;
    if (out_is_negative)
        *out_is_negative = 0;
    if (out_can_cache)
        *out_can_cache = 1;

    if (!ctx || ctx->invalid_dir || !ctx->doc_root || !ctx->target_dir || !ctx->walk_root) {
        return NULL;
    }

    int had_defaults = 0;
    htaccess_directive_t *merged = lht_mod_config_clone_default_directives_ex(&had_defaults);
    if (had_defaults && !merged) {
        if (err_out)
            *err_out = 1;
        if (out_can_cache)
            *out_can_cache = 0;
        return NULL;
    }
    if (ctx->skip_all) {
        if (out_is_negative)
            *out_is_negative = 0;
        if (out_can_cache)
            *out_can_cache = 1;
        return merged;
    }

    const char *doc_root = ctx->doc_root;
    const char *target_dir = ctx->target_dir;
    const char *walk_root = ctx->walk_root;
    const char *access_filename = ctx->access_filename;
    const policy_integrity_cfg_t *pcfg = &ctx->pcfg;
    uint64_t trust_ctx_hash = ctx->trust_ctx_hash;
    uint64_t keyring_gen = ctx->keyring_gen;
    uint64_t manifest_gen = ctx->manifest_gen;

    size_t root_len = strlen(walk_root);
    while (root_len > 1 && walk_root[root_len - 1] == '/')
        root_len--;

    /* Heap scratch obeys AGENTS.md §4.3 (<=8 KB stack frames in OLS workers). */
#define INITIAL_DIR_DEPTH 8
    struct dirwalk_scratch {
        char current_path[MAX_PATH_LEN];
        char htaccess_path[MAX_PATH_LEN];
        char sig_path[MAX_PATH_LEN];
        char perdir_buf[MAX_PATH_LEN];
        char sig_filename[280];
        char scope[LHT_POLICY_SCOPE_MAX + 8];
    };
    struct dirwalk_scratch *sc = NULL;
    char(*paths)[MAX_PATH_LEN] = NULL;
    htaccess_dir_plan_level_t *levels = NULL;
    uint32_t level_count = 0;

    sc = (struct dirwalk_scratch *)malloc(sizeof(*sc));
    if (!sc)
        goto fail_closed;

    int sig_fn_n = snprintf(sc->sig_filename, sizeof(sc->sig_filename), "%s.sig", access_filename);
    if (sig_fn_n <= 0 || (size_t)sig_fn_n >= sizeof(sc->sig_filename))
        goto fail_closed;

    int64_t now_unix = (pcfg->sign_mode != POLICY_SIGN_OFF) ? (int64_t)time(NULL) : 0;

    paths = malloc((size_t)INITIAL_DIR_DEPTH * MAX_PATH_LEN);
    if (!paths)
        goto fail_closed;
    int paths_cap = INITIAL_DIR_DEPTH;
    int num_paths = 0;

    if (root_len >= MAX_PATH_LEN)
        goto fail_closed;

    memcpy(sc->current_path, walk_root, root_len);
    sc->current_path[root_len] = '\0';
    memcpy(paths[num_paths], sc->current_path, root_len + 1);
    num_paths++;

    const char *rest = target_dir + root_len;
    while (*rest && num_paths < MAX_DIR_DEPTH) {
        if (*rest == '/') {
            rest++;
            continue;
        }
        const char *slash = strchr(rest, '/');
        size_t comp_len = slash ? (size_t)(slash - rest) : strlen(rest);

        if (comp_len == 2 && rest[0] == '.' && rest[1] == '.')
            goto fail_closed;

        size_t cur_len = strlen(sc->current_path);
        if (cur_len + 1 + comp_len >= MAX_PATH_LEN)
            goto fail_closed;

        sc->current_path[cur_len] = '/';
        memcpy(sc->current_path + cur_len + 1, rest, comp_len);
        sc->current_path[cur_len + 1 + comp_len] = '\0';

        if (num_paths >= paths_cap) {
            char(*grown)[MAX_PATH_LEN] = malloc((size_t)MAX_DIR_DEPTH * MAX_PATH_LEN);
            if (!grown)
                goto fail_closed;
            memcpy(grown, paths, (size_t)num_paths * MAX_PATH_LEN);
            free(paths);
            paths = grown;
            paths_cap = MAX_DIR_DEPTH;
        }

        memcpy(paths[num_paths], sc->current_path, cur_len + 1 + comp_len + 1);
        num_paths++;

        rest = slash ? slash + 1 : rest + comp_len;
    }

    while (*rest == '/')
        rest++;
    if (*rest != '\0')
        goto fail_closed;

    if (out_levels && num_paths > 0) {
        levels = (htaccess_dir_plan_level_t *)calloc((size_t)num_paths, sizeof(*levels));
        if (!levels)
            goto fail_closed;
    }

    uint8_t all_enoent = 1;
    uint8_t can_cache = 1;

    for (int i = 0; i < num_paths; i++) {
        int written = snprintf(sc->htaccess_path, MAX_PATH_LEN, "%s/%s", paths[i], access_filename);
        if (written < 0 || written >= MAX_PATH_LEN) {
            can_cache = 0;
            continue;
        }
        int swritten = snprintf(sc->sig_path, MAX_PATH_LEN, "%s/%s", paths[i], sc->sig_filename);
        if (swritten < 0 || swritten >= MAX_PATH_LEN) {
            can_cache = 0;
            continue;
        }

        if (policy_integrity_compute_scope(walk_root, sc->htaccess_path, sc->scope,
                                           sizeof(sc->scope)) != 0) {
            if (pcfg->sign_mode != POLICY_SIGN_OFF) {
                LHT_METRICS_INC(policy_sig_failed_total);
                goto fail_closed;
            }
            snprintf(sc->scope, sizeof(sc->scope), "/%s", access_filename);
        }

        uint64_t mf_min_ver = 0;
        int mf_required = 0;
        int mf_listed = 0;
        if (pcfg->sign_mode != POLICY_SIGN_OFF && pcfg->has_manifest) {
            mf_listed = policy_integrity_manifest_lookup(pcfg->domain, sc->scope, &mf_min_ver,
                                                         &mf_required);
        }
        int path_required = (pcfg->sign_mode == POLICY_SIGN_ENFORCE_ROOT && i == 0) ||
                            (pcfg->sign_mode != POLICY_SIGN_OFF && mf_listed && mf_required);

        htaccess_directive_t *level_dirs = NULL;
        int level_owned = 0;
        int level_count_dirs = 0;
        htaccess_cache_policy_meta_t level_pol;
        memset(&level_pol, 0, sizeof(level_pol));
        const char *trace_sig_status = (pcfg->sign_mode != POLICY_SIGN_OFF) ? "missing" : "off";
        int trace_parse_errors = 0;

        struct stat st;
        htaccess_file_meta_t cur_meta;
        memset(&cur_meta, 0, sizeof(cur_meta));
        int have_stat = 0;
        int mode_bad = 0;

        int lstat_rc = lstat(sc->htaccess_path, &st);
        if (lstat_rc == 0) {
            policy_meta_from_stat(&st, &cur_meta);
            have_stat = 1;
            all_enoent = 0;
            if (htaccess_check_file_mode(sc->htaccess_path, st.st_mode) != 0)
                mode_bad = 1;
        } else if (errno == ENOENT) {
            /* Strict ENOENT — eligible for negative cache if all levels match */
        } else if (errno == ENOTDIR) {
            all_enoent = 0;
            can_cache = 0;
        } else {
            lsi_log(NULL, LSI_LOG_WARN, "[htaccess] %s: lstat failed (errno=%d)", sc->htaccess_path,
                    errno);
            mode_bad = 1;
            all_enoent = 0;
            can_cache = 0;
        }

        struct stat sst;
        htaccess_file_meta_t cur_sig_meta;
        memset(&cur_sig_meta, 0, sizeof(cur_sig_meta));
        int have_sig_stat = 0;
        if (pcfg->sign_mode != POLICY_SIGN_OFF) {
            if (lstat(sc->sig_path, &sst) == 0) {
                policy_meta_from_stat(&sst, &cur_sig_meta);
                have_sig_stat = 1;
            }
        }

        if (!have_stat && !mode_bad) {
            int stripped = 0;
            if (path_required) {
                stripped = 1;
            } else if (pcfg->sign_mode != POLICY_SIGN_OFF) {
                if (have_sig_stat) {
                    stripped = 1;
                } else {
                    htaccess_directive_t *prev_dirs = NULL;
                    htaccess_cache_policy_meta_t prev_pol;
                    if (htaccess_cache_peek_lkg(sc->htaccess_path, trust_ctx_hash, &prev_dirs,
                                                &prev_pol) == 0 &&
                        (prev_pol.policy_flags & HTACCESS_CACHE_FLAG_SIGNED_VERIFIED) != 0u) {
                        stripped = 1;
                    }
                }
            }

            if (stripped) {
                LHT_METRICS_INC(policy_sig_failed_total);
                htaccess_file_meta_t missing_meta;
                memset(&missing_meta, 0, sizeof(missing_meta));
                if (try_lkg_fallback(sc->htaccess_path, sc->scope, pcfg, trust_ctx_hash,
                                     &missing_meta, have_sig_stat ? &cur_sig_meta : NULL,
                                     have_sig_stat, keyring_gen, manifest_gen, now_unix,
                                     POLICY_READ_ENOENT, &level_dirs, &level_pol) == 0) {
                    trace_sig_status = "lkg";
                    can_cache = 0;
                    all_enoent = 0;
                    goto merge_level;
                }
                lsi_log(NULL, LSI_LOG_ERROR,
                        "[policy] %s (scope=%s): required or previously signed policy missing — "
                        "failing closed",
                        sc->htaccess_path, sc->scope);
                goto fail_closed;
            }
            if (pcfg->sign_mode == POLICY_SIGN_OFF &&
                htaccess_cache_get(sc->htaccess_path, 0, 0, 0, &level_dirs) == 0 && level_dirs) {
                can_cache = 0;
                all_enoent = 0;
                goto merge_level;
            }
            goto record_trace;
        }

        if (mode_bad) {
            can_cache = 0;
            if (try_lkg_fallback(sc->htaccess_path, sc->scope, pcfg, trust_ctx_hash, &cur_meta,
                                 have_sig_stat ? &cur_sig_meta : NULL, have_sig_stat, keyring_gen,
                                 manifest_gen, now_unix, POLICY_READ_ERR_IO_MODE, &level_dirs,
                                 &level_pol) == 0) {
                trace_sig_status = "lkg";
                goto merge_level;
            }
            goto fail_closed;
        }

        int cache_hit = htaccess_cache_lookup_ex(
            sc->htaccess_path, &cur_meta, have_sig_stat ? &cur_sig_meta : NULL,
            pcfg->sign_mode != POLICY_SIGN_OFF, trust_ctx_hash, &level_dirs, &level_pol);
        if (cache_hit == 0) {
            if (policy_integrity_entry_still_valid(pcfg, sc->scope, &level_pol, now_unix)) {
                trace_sig_status = (pcfg->sign_mode != POLICY_SIGN_OFF) ? "verified" : "off";
                goto merge_level;
            }
            cache_hit = -1;
            level_dirs = NULL;
        } else if (pcfg->sign_mode == POLICY_SIGN_OFF) {
            ino_t legacy_ino = st.st_ino ^ (ino_t)st.st_blocks;
            if (htaccess_cache_get(sc->htaccess_path, st.st_mtime, st.st_size, legacy_ino,
                                   &level_dirs) == 0) {
                trace_sig_status = "off";
                can_cache = 0;
                goto merge_level;
            }
        }

        if (pcfg->error_mode == POLICY_ERR_LAST_KNOWN_GOOD) {
            int should_warn = 0;
            int64_t mono_now = policy_monotonic_secs();
            if (htaccess_cache_match_bad_snapshot(
                    sc->htaccess_path, trust_ctx_hash, &cur_meta,
                    have_sig_stat ? &cur_sig_meta : NULL, have_sig_stat, keyring_gen, manifest_gen,
                    mono_now, LHT_POLICY_WARN_COOLDOWN_SEC, &should_warn)) {
                htaccess_directive_t *lkg_dirs = NULL;
                htaccess_cache_policy_meta_t lkg_pol;
                if (htaccess_cache_peek_lkg(sc->htaccess_path, trust_ctx_hash, &lkg_dirs,
                                            &lkg_pol) == 0 &&
                    policy_integrity_entry_still_valid(pcfg, sc->scope, &lkg_pol, now_unix)) {
                    LHT_METRICS_INC(policy_lkg_fallback_total);
                    if (should_warn) {
                        lsi_log(NULL, LSI_LOG_ERROR,
                                "[policy] %s (scope=%s): still serving Last-Known-Good policy "
                                "(bad on-disk snapshot unchanged)",
                                sc->htaccess_path, sc->scope);
                    }
                    level_dirs = lkg_dirs;
                    level_pol = lkg_pol;
                    trace_sig_status = "lkg";
                    can_cache = 0;
                    goto merge_level;
                }
            }
        }

        int sig_reason = 0;
        htaccess_file_meta_t opened_meta;
        policy_read_rc_t rrc = read_and_cache_policy(
            paths[i], access_filename, sc->sig_filename, sc->htaccess_path, sc->scope, pcfg,
            trust_ctx_hash, keyring_gen, manifest_gen, now_unix, &level_dirs, &level_owned,
            &level_pol, &opened_meta, &trace_parse_errors, &sig_reason);
        if (rrc == POLICY_READ_OK) {
            cur_meta = opened_meta;
            have_stat = 1;
            if (level_pol.policy_flags & HTACCESS_CACHE_FLAG_HAS_SIG_META) {
                cur_sig_meta = level_pol.sig_meta;
                have_sig_stat = 1;
            }
            trace_sig_status = (pcfg->sign_mode != POLICY_SIGN_OFF) ? "verified" : "off";
        } else if (rrc == POLICY_READ_ENOENT && !path_required &&
                   pcfg->sign_mode == POLICY_SIGN_OFF) {
            have_stat = 0;
            goto record_trace;
        } else if (rrc == POLICY_READ_ERR_OOM) {
            goto fail_closed;
        } else {
            trace_sig_status = "failed";
            can_cache = 0;
            if (try_lkg_fallback(sc->htaccess_path, sc->scope, pcfg, trust_ctx_hash, &cur_meta,
                                 have_sig_stat ? &cur_sig_meta : NULL, have_sig_stat, keyring_gen,
                                 manifest_gen, now_unix, (int)rrc, &level_dirs, &level_pol) == 0) {
                trace_sig_status = "lkg";
                goto merge_level;
            }
            goto fail_closed;
        }

    merge_level:
        if (level_dirs) {
            htaccess_directive_t *level_flat =
                level_owned ? flatten_ifmodule(level_dirs)
                            : flatten_ifmodule(copy_directive_list(level_dirs));
            /* Filter AllowOverride / AllowOverrideList PER LEVEL before merge_directives()
             * so a disallowed child directive (e.g. <RequireAll> under AllowOverrideList Require)
             * never strips an allowed parent directive and then disappears (fail-open). */
            if (level_flat && ctx->allow_override != ALLOW_OVERRIDE_ALL) {
                allow_override_list_t aol_copy;
                dw_ctx_to_aol(ctx, &aol_copy);
                level_flat = filter_by_allow_override_ex(level_flat, ctx->allow_override,
                                                         ctx->aol_active ? &aol_copy : NULL,
                                                         sc->htaccess_path, trace, NULL);
            }
            if (level_flat) {
                stamp_rewrite_scope(level_flat, doc_root, paths[i], sc->perdir_buf,
                                    sizeof(sc->perdir_buf));
                for (const htaccess_directive_t *cnt = level_flat; cnt; cnt = cnt->next)
                    level_count_dirs++;
                merged = merge_directives(merged, level_flat, trace, sc->htaccess_path);
                htaccess_directives_free(level_flat);
            }
        }

    record_trace:
        if (levels) {
            htaccess_dir_plan_level_t *lv = &levels[level_count];
            lv->dir_path = strdup(paths[i]);
            lv->htaccess_path = strdup(sc->htaccess_path);
            lv->scope = strdup(sc->scope);
            if (pcfg->sign_mode != POLICY_SIGN_OFF)
                lv->sig_path = strdup(sc->sig_path);
            if (!lv->dir_path || !lv->htaccess_path || !lv->scope ||
                (pcfg->sign_mode != POLICY_SIGN_OFF && !lv->sig_path)) {
                can_cache = 0;
            }
            struct stat dst;
            errno = 0;
            if (lstat(paths[i], &dst) == 0) {
                if (S_ISDIR(dst.st_mode)) {
                    lv->dir_dev = dst.st_dev;
                    lv->dir_ino = dst.st_ino;
                    lv->has_dir_stat = 1;
                } else {
                    lv->has_dir_stat = 0;
                    can_cache = 0;
                }
            } else if (errno == ENOENT) {
                lv->has_dir_stat = 0;
            } else {
                lv->has_dir_stat = 0;
                can_cache = 0;
            }
            lv->meta = cur_meta;
            lv->sig_meta = cur_sig_meta;
            lv->pol = level_pol;
            lv->exists = have_stat ? 1 : 0;
            lv->has_sig = have_sig_stat ? 1 : 0;
            lv->path_req = path_required ? 1 : 0;
            lv->was_signed =
                ((level_pol.policy_flags & HTACCESS_CACHE_FLAG_SIGNED_VERIFIED) != 0u) ? 1 : 0;
            level_count++;
        }
        if (trace && trace->walked_count < HTACCESS_TRACE_MAX_WALKED) {
            htaccess_trace_walked_t *w = &trace->walked[trace->walked_count++];
            snprintf(w->path, sizeof(w->path), "%.*s", (int)(sizeof(w->path) - 1),
                     sc->htaccess_path);
            w->exists = have_stat;
            w->directive_count = level_count_dirs;
            snprintf(w->sig_status, sizeof(w->sig_status), "%s", trace_sig_status);
            snprintf(w->sig_kid, sizeof(w->sig_kid), "%s", level_pol.sig_kid);
            w->sig_version = level_pol.sig_version;
            w->parse_errors = trace_parse_errors;
        }
    }

    free(paths);
    free(sc);

    if (out_levels)
        *out_levels = levels;
    if (out_level_count)
        *out_level_count = level_count;
    if (out_is_negative)
        *out_is_negative = (all_enoent && can_cache && !merged) ? 1 : 0;
    if (out_can_cache)
        *out_can_cache = can_cache;
    return merged;

fail_closed:
    if (err_out)
        *err_out = 1;
    if (out_can_cache)
        *out_can_cache = 0;
    htaccess_directives_free(merged);
    dw_free_levels_partial(levels, level_count);
    free(paths);
    free(sc);
    return NULL;
}

htaccess_directive_t *htaccess_dirwalk_traced(lsi_session_t *session, const char *doc_root,
                                              const char *target_dir, int *err_out,
                                              htaccess_walk_trace_t *trace)
{
    if (err_out)
        *err_out = 0;
    if (trace)
        memset(trace, 0, sizeof(*trace));

    htaccess_dirwalk_ctx_t *ctx = (htaccess_dirwalk_ctx_t *)malloc(sizeof(*ctx));
    if (!ctx) {
        if (err_out)
            *err_out = 1;
        return NULL;
    }

    int err = 0;
    if (htaccess_dirwalk_resolve_ctx(session, doc_root, target_dir, ctx, &err) != 0 || err != 0) {
        free(ctx);
        if (err_out)
            *err_out = 1;
        return NULL;
    }
    if (trace) {
        trace->effective_allow_override = ctx->allow_override;
        trace->allow_override_list_active = ctx->aol_active;
    }
    if (ctx->skip_all && !lht_mod_config_has_default_directives()) {
        free(ctx);
        return NULL;
    }
    if (ctx->invalid_dir) {
        free(ctx);
        if (err_out)
            *err_out = 1;
        return NULL;
    }
    if (ctx->pcfg.sign_mode != POLICY_SIGN_OFF) {
        if (policy_integrity_sync_trust_roots(&ctx->pcfg, &ctx->keyring_gen, &ctx->manifest_gen) !=
            0) {
            LHT_METRICS_INC(policy_sig_failed_total);
            free(ctx);
            if (err_out)
                *err_out = 1;
            return NULL;
        }
    }

    htaccess_directive_t *merged =
        htaccess_dirwalk_build_levels(session, ctx, err_out, trace, NULL, NULL, NULL, NULL);
    free(ctx);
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
