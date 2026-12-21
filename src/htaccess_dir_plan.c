/**
 * htaccess_dir_plan.c - Immutable refcounted directory policy plan & bounded LRU cache
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "htaccess_dir_plan.h"
#include "htaccess_expr.h"
#include "htaccess_metrics.h"
#include "htaccess_mod_config.h"
#include "htaccess_rewrite_native.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

_Static_assert(LHT_DIR_COUNT == LHT_DIR_COUNT_EXPECTED,
               "DIR_* enum count changed — update htaccess_directive_feature_bit()");

#define PLAN_CACHE_BUCKETS 1024u
#define PLAN_MAX_DEPTH 32

/* Regex tags matching executors (htaccess_exec_*.c / htaccess_expr.c). */
#define PLAN_REDIR_REGEX_TAG 0
#define PLAN_ENV_REGEX_TAG 1
#define PLAN_HDR_REGEX_TAG 2
#define PLAN_EXPR_REGEX_TAG 3
#define PLAN_RW_REGEX_TAG 4
#define PLAN_BC_EXEMPT_TAG 5
#define PLAN_BC_ROBOT_TAG 6
#define PLAN_AI_EXEMPT_TAG 8

/* ------------------------------------------------------------------ */
/*  Feature mask: exhaustive mapping for all 137 DIR_* types           */
/* ------------------------------------------------------------------ */

LHT_INTERNAL uint64_t htaccess_directive_feature_bit(directive_type_t type)
{
    switch (type) {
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
    case DIR_HEADER_ALWAYS_EDIT_STAR:
        return LHT_FEAT_HEADER;

    case DIR_REQUEST_HEADER_SET:
    case DIR_REQUEST_HEADER_UNSET:
        return LHT_FEAT_REQ_HEADER;

    case DIR_PHP_VALUE:
    case DIR_PHP_FLAG:
    case DIR_PHP_ADMIN_VALUE:
    case DIR_PHP_ADMIN_FLAG:
        return LHT_FEAT_PHP;

    case DIR_ORDER:
    case DIR_ALLOW_FROM:
    case DIR_DENY_FROM:
    case DIR_SATISFY:
        return LHT_FEAT_ACL;

    case DIR_REQUIRE_ALL_GRANTED:
    case DIR_REQUIRE_ALL_DENIED:
    case DIR_REQUIRE_IP:
    case DIR_REQUIRE_NOT_IP:
    case DIR_REQUIRE_ANY_OPEN:
    case DIR_REQUIRE_ALL_OPEN:
    case DIR_REQUIRE_NONE_OPEN:
    case DIR_REQUIRE_VALID_USER:
    case DIR_REQUIRE_ENV:
    case DIR_REQUIRE_USER:
    case DIR_REQUIRE_GROUP:
    case DIR_REQUIRE_EXPR:
    case DIR_REQUIRE_INVALID:
        return LHT_FEAT_REQUIRE;

    case DIR_AUTH_TYPE:
    case DIR_AUTH_NAME:
    case DIR_AUTH_USER_FILE:
    case DIR_AUTH_GROUP_FILE:
        return LHT_FEAT_AUTH;

    case DIR_REDIRECT:
    case DIR_REDIRECT_MATCH:
        return LHT_FEAT_REDIRECT;

    case DIR_ERROR_DOCUMENT:
        return LHT_FEAT_ERROR_DOC;

    case DIR_FILES:
        return LHT_FEAT_FILES;

    case DIR_FILES_MATCH:
        return LHT_FEAT_FILES_MATCH;

    case DIR_EXPIRES_ACTIVE:
    case DIR_EXPIRES_BY_TYPE:
    case DIR_EXPIRES_DEFAULT:
        return LHT_FEAT_EXPIRES;

    case DIR_SETENV:
        return LHT_FEAT_SETENV;

    case DIR_SETENVIF:
    case DIR_SETENVIF_NOCASE:
    case DIR_BROWSER_MATCH:
        return LHT_FEAT_COND_ENV;

    case DIR_BRUTE_FORCE_PROTECTION:
    case DIR_BRUTE_FORCE_ALLOWED_ATTEMPTS:
    case DIR_BRUTE_FORCE_WINDOW:
    case DIR_BRUTE_FORCE_ACTION:
    case DIR_BRUTE_FORCE_THROTTLE_DURATION:
    case DIR_BRUTE_FORCE_X_FORWARDED_FOR:
    case DIR_BRUTE_FORCE_WHITELIST:
    case DIR_BRUTE_FORCE_PROTECT_PATH:
    case DIR_BRUTE_FORCE_TRUSTED_PROXY:
        return LHT_FEAT_BRUTE_FORCE;

    case DIR_IFMODULE:
        return LHT_FEAT_IFMODULE;

    case DIR_OPTIONS:
        return LHT_FEAT_OPTIONS;

    case DIR_LIMIT:
    case DIR_LIMIT_EXCEPT:
        return LHT_FEAT_LIMIT;

    case DIR_ADD_HANDLER:
    case DIR_SET_HANDLER:
    case DIR_REMOVE_HANDLER:
    case DIR_ACTION:
        return LHT_FEAT_HANDLER;

    case DIR_ADD_TYPE:
    case DIR_FORCE_TYPE:
    case DIR_REMOVE_TYPE:
    case DIR_ADD_ENCODING:
    case DIR_ADD_CHARSET:
    case DIR_ADD_DEFAULT_CHARSET:
    case DIR_DEFAULT_TYPE:
        return LHT_FEAT_MIME;

    case DIR_DIRECTORY_INDEX:
        return LHT_FEAT_DIR_INDEX;

    case DIR_REWRITE_ENGINE:
    case DIR_REWRITE_BASE:
    case DIR_REWRITE_COND:
    case DIR_REWRITE_RULE:
    case DIR_REWRITE_OPTIONS:
    case DIR_REWRITE_MAP:
        return LHT_FEAT_REWRITE;

    case DIR_IF:
    case DIR_ELSEIF:
    case DIR_ELSE:
        return LHT_FEAT_IF;

    case DIR_FALLBACK_RESOURCE:
        return LHT_FEAT_FALLBACK;

    case DIR_CACHE_ENABLE:
    case DIR_CACHE_DISABLE:
    case DIR_CACHE_MAX_EXPIRE:
    case DIR_CACHE_DEFAULT_EXPIRE:
    case DIR_CACHE_LOOKUP:
    case DIR_LITEMAGE:
        return LHT_FEAT_CACHE;

    case DIR_RATE_LIMIT:
        return LHT_FEAT_RATE_LIMIT;

    case DIR_SEC_RULE_ENGINE:
        return LHT_FEAT_MODSEC;

    case DIR_ESI_ENABLE:
    case DIR_ESI_REQUIRE_RESPONSE_HEADER:
    case DIR_ESI_INCLUDE_ALLOW_PREFIX:
        return LHT_FEAT_ESI;

    case DIR_BOT_CHALLENGE:
    case DIR_BOT_CHALLENGE_TTL:
    case DIR_BOT_CHALLENGE_DIFFICULTY:
    case DIR_BOT_CHALLENGE_EXEMPT:
    case DIR_BOT_CHALLENGE_TRUSTED_PROXY:
    case DIR_BOT_CHALLENGE_PAGE:
    case DIR_BOT_CHALLENGE_IF:
    case DIR_BOT_CHALLENGE_MODE:
    case DIR_BOT_CHALLENGE_CONN_LIMIT:
    case DIR_BOT_CHALLENGE_MAX_TRIES:
    case DIR_BOT_CHALLENGE_BLOCK_TTL:
    case DIR_BOT_CHALLENGE_FAIL_LIMIT:
    case DIR_BOT_CHALLENGE_FAIL_WINDOW:
    case DIR_BOT_CHALLENGE_ROBOT_LIST:
    case DIR_BOT_CHALLENGE_ROBOT_HITS:
    case DIR_BOT_CHALLENGE_VERIFY_CAPTCHA:
    case DIR_BOT_CHALLENGE_ACTION:
    case DIR_BOT_CHALLENGE_ESCALATE:
    case DIR_BOT_CHALLENGE_PRESET:
    case DIR_BOT_CHALLENGE_DEBUG_HEADER:
    case DIR_BOT_CHALLENGE_PROVIDER:
    case DIR_ALTCHA_MAX_NUMBER:
    case DIR_ALTCHA_TTL:
    case DIR_ALTCHA_INVISIBLE:
    case DIR_ALTCHA_IF:
        return LHT_FEAT_BOT_CHALLENGE;

    case DIR_AI_POLICY:
    case DIR_AI_POLICY_SIGNAL:
    case DIR_AI_POLICY_LICENSE:
    case DIR_AI_POLICY_EXEMPT:
    case DIR_AI_POLICY_BOT:
        return LHT_FEAT_AI_POLICY;

    case DIR_AI_POLICY_VERIFY:
        /* AIPolicyVerify also activates verified_bot_is_active(). */
        return LHT_FEAT_AI_POLICY | LHT_FEAT_VERIFIED_BOT;

    case DIR_VERIFIED_BOT:
    case DIR_VERIFIED_BOT_NONCE_REPLAY:
    case DIR_VERIFIED_BOT_MAX_WINDOW:
    case DIR_VERIFIED_BOT_SIG_POLICY:
        return LHT_FEAT_VERIFIED_BOT;

    case DIR_EDGE_API_KEY:
    case DIR_EDGE_API_KEY_HEADER:
    case DIR_EDGE_JWT_VERIFY:
        return LHT_FEAT_EDGE_AUTH;
    }
    return 0ULL;
}

static uint64_t compute_feature_mask_rec(const htaccess_directive_t *head, int depth,
                                         uint32_t *dir_count)
{
    if (!head || depth > PLAN_MAX_DEPTH)
        return 0ULL;
    uint64_t mask = 0ULL;
    for (const htaccess_directive_t *d = head; d; d = d->next) {
        if (dir_count)
            (*dir_count)++;
        mask |= htaccess_directive_feature_bit(d->type);
        switch (d->type) {
        case DIR_IFMODULE:
            mask |= compute_feature_mask_rec(d->data.ifmodule.children, depth + 1, dir_count);
            break;
        case DIR_FILES:
            mask |= compute_feature_mask_rec(d->data.files.children, depth + 1, dir_count);
            break;
        case DIR_FILES_MATCH:
            mask |= compute_feature_mask_rec(d->data.files_match.children, depth + 1, dir_count);
            break;
        case DIR_LIMIT:
        case DIR_LIMIT_EXCEPT:
            mask |= compute_feature_mask_rec(d->data.limit.children, depth + 1, dir_count);
            break;
        case DIR_REQUIRE_ANY_OPEN:
        case DIR_REQUIRE_ALL_OPEN:
        case DIR_REQUIRE_NONE_OPEN:
            mask |=
                compute_feature_mask_rec(d->data.require_container.children, depth + 1, dir_count);
            break;
        case DIR_IF:
        case DIR_ELSEIF:
        case DIR_ELSE:
            mask |= compute_feature_mask_rec(d->data.if_block.children, depth + 1, dir_count);
            break;
        case DIR_REWRITE_RULE:
            mask |= compute_feature_mask_rec(d->data.rewrite_rule.conditions, depth + 1, dir_count);
            break;
        default:
            break;
        }
    }
    return mask;
}

LHT_INTERNAL uint64_t htaccess_compute_feature_mask(const htaccess_directive_t *head)
{
    return compute_feature_mask_rec(head, 0, NULL);
}

/* ------------------------------------------------------------------ */
/*  Freeze helpers: latch_idx assignment & memory accounting           */
/* ------------------------------------------------------------------ */

static int assign_latch_indices_rec(htaccess_directive_t *head, uint32_t *next_idx, int depth)
{
    if (!head)
        return 0;
    if (depth > PLAN_MAX_DEPTH)
        return -1;
    for (htaccess_directive_t *d = head; d; d = d->next) {
        switch (d->type) {
        case DIR_IF:
        case DIR_ELSEIF:
        case DIR_ELSE:
            if (*next_idx >= (uint32_t)UINT16_MAX)
                return -1; /* Fail closed on uint16_t latch_idx overflow */
            d->data.if_block.latch_idx = (uint16_t)(*next_idx);
            d->data.if_block.req_latched = 0;
            (*next_idx)++;
            if (assign_latch_indices_rec(d->data.if_block.children, next_idx, depth + 1) != 0)
                return -1;
            break;
        case DIR_IFMODULE:
            if (assign_latch_indices_rec(d->data.ifmodule.children, next_idx, depth + 1) != 0)
                return -1;
            break;
        case DIR_FILES:
            if (assign_latch_indices_rec(d->data.files.children, next_idx, depth + 1) != 0)
                return -1;
            break;
        case DIR_FILES_MATCH:
            if (assign_latch_indices_rec(d->data.files_match.children, next_idx, depth + 1) != 0)
                return -1;
            break;
        case DIR_LIMIT:
        case DIR_LIMIT_EXCEPT:
            if (assign_latch_indices_rec(d->data.limit.children, next_idx, depth + 1) != 0)
                return -1;
            break;
        case DIR_REQUIRE_ANY_OPEN:
        case DIR_REQUIRE_ALL_OPEN:
        case DIR_REQUIRE_NONE_OPEN:
            /* Apache syntax disallows <If> inside Require containers, but recurse
             * defensively so synthetic ASTs remain consistent with feature_mask/sidecar. */
            if (assign_latch_indices_rec(d->data.require_container.children, next_idx, depth + 1) !=
                0) {
                return -1;
            }
            break;
        default:
            break;
        }
    }
    return 0;
}

static size_t estimate_expr_bytes(const expr_node_t *node, int depth)
{
    if (!node || depth > 64)
        return 0;
    size_t total = sizeof(*node);
    if (node->str_val)
        total += strlen(node->str_val) + 1;
    total += estimate_expr_bytes(node->left, depth + 1);
    total += estimate_expr_bytes(node->right, depth + 1);
    return total;
}

static size_t estimate_ast_bytes(const htaccess_directive_t *head, int depth)
{
    if (!head || depth > PLAN_MAX_DEPTH)
        return 0;
    size_t total = 0;
    for (const htaccess_directive_t *d = head; d; d = d->next) {
        total += sizeof(*d);
        if (d->name)
            total += strlen(d->name) + 1;
        if (d->value)
            total += strlen(d->value) + 1;
        if (d->env_condition)
            total += strlen(d->env_condition) + 1;
        switch (d->type) {
        case DIR_REDIRECT:
        case DIR_REDIRECT_MATCH:
            if (d->data.redirect.pattern)
                total += strlen(d->data.redirect.pattern) + 1;
            break;
        case DIR_FILES_MATCH:
            if (d->data.files_match.pattern)
                total += strlen(d->data.files_match.pattern) + 1;
            total += estimate_ast_bytes(d->data.files_match.children, depth + 1);
            break;
        case DIR_FILES:
            total += estimate_ast_bytes(d->data.files.children, depth + 1);
            break;
        case DIR_IFMODULE:
            total += estimate_ast_bytes(d->data.ifmodule.children, depth + 1);
            break;
        case DIR_REQUIRE_ANY_OPEN:
        case DIR_REQUIRE_ALL_OPEN:
        case DIR_REQUIRE_NONE_OPEN:
            total += estimate_ast_bytes(d->data.require_container.children, depth + 1);
            break;
        case DIR_REQUIRE_EXPR:
            total += estimate_expr_bytes(d->data.require_expr.condition, 0);
            break;
        case DIR_LIMIT:
        case DIR_LIMIT_EXCEPT:
            if (d->data.limit.methods)
                total += strlen(d->data.limit.methods) + 1;
            total += estimate_ast_bytes(d->data.limit.children, depth + 1);
            break;
        case DIR_SETENVIF:
        case DIR_SETENVIF_NOCASE:
        case DIR_BROWSER_MATCH:
            if (d->data.envif.attribute)
                total += strlen(d->data.envif.attribute) + 1;
            if (d->data.envif.pattern)
                total += strlen(d->data.envif.pattern) + 1;
            break;
        case DIR_HEADER_EDIT:
        case DIR_HEADER_EDIT_STAR:
        case DIR_HEADER_ALWAYS_EDIT:
        case DIR_HEADER_ALWAYS_EDIT_STAR:
            if (d->data.header_ext.edit_pattern)
                total += strlen(d->data.header_ext.edit_pattern) + 1;
            break;
        case DIR_REWRITE_COND:
            if (d->data.rewrite_cond.cond_pattern)
                total += strlen(d->data.rewrite_cond.cond_pattern) + 1;
            if (d->data.rewrite_cond.flags_raw)
                total += strlen(d->data.rewrite_cond.flags_raw) + 1;
            break;
        case DIR_REWRITE_RULE:
            if (d->data.rewrite_rule.pattern)
                total += strlen(d->data.rewrite_rule.pattern) + 1;
            if (d->data.rewrite_rule.flags_raw)
                total += strlen(d->data.rewrite_rule.flags_raw) + 1;
            if (d->data.rewrite_rule.perdir_prefix)
                total += strlen(d->data.rewrite_rule.perdir_prefix) + 1;
            if (d->data.rewrite_rule.rewrite_base)
                total += strlen(d->data.rewrite_rule.rewrite_base) + 1;
            total += estimate_ast_bytes(d->data.rewrite_rule.conditions, depth + 1);
            break;
        case DIR_REWRITE_MAP:
            if (d->data.rewrite_map.map_name)
                total += strlen(d->data.rewrite_map.map_name) + 1;
            if (d->data.rewrite_map.map_type)
                total += strlen(d->data.rewrite_map.map_type) + 1;
            if (d->data.rewrite_map.map_source)
                total += strlen(d->data.rewrite_map.map_source) + 1;
            break;
        case DIR_IF:
        case DIR_ELSEIF:
            total += estimate_expr_bytes((const expr_node_t *)d->data.if_block.condition, 0);
            total += estimate_ast_bytes(d->data.if_block.children, depth + 1);
            break;
        case DIR_ELSE:
            total += estimate_ast_bytes(d->data.if_block.children, depth + 1);
            break;
        default:
            break;
        }
    }
    return total;
}

/* ------------------------------------------------------------------ */
/*  Sidecar precompiled htre table (zero mutation of AST nodes)        */
/* ------------------------------------------------------------------ */

static uint64_t plan_regex_key_hash(int tag, int flags, const char *pattern)
{
    uint64_t h = 14695981039346656037ULL;
    h ^= (uint64_t)(uint32_t)tag;
    h *= 1099511628211ULL;
    h ^= (uint64_t)(uint32_t)flags;
    h *= 1099511628211ULL;
    for (const unsigned char *p = (const unsigned char *)pattern; *p; p++) {
        h ^= (uint64_t)(*p);
        h *= 1099511628211ULL;
    }
    return h;
}

static int sidecar_grow(htaccess_dir_plan_t *plan, uint32_t new_cap)
{
    lht_plan_regex_entry_t *slots =
        (lht_plan_regex_entry_t *)calloc(new_cap, sizeof(lht_plan_regex_entry_t));
    if (!slots)
        return -1;
    uint32_t mask = new_cap - 1u;
    for (uint32_t i = 0; i < plan->regex_cap; i++) {
        if (!plan->regex_slots[i].occupied)
            continue;
        uint32_t pos = (uint32_t)plan->regex_slots[i].hash & mask;
        while (slots[pos].occupied)
            pos = (pos + 1u) & mask;
        slots[pos] = plan->regex_slots[i];
    }
    free(plan->regex_slots);
    plan->regex_slots = slots;
    plan->regex_cap = new_cap;
    return 0;
}

static int sidecar_add(htaccess_dir_plan_t *plan, int tag, int flags, const char *pattern)
{
    if (!plan || !pattern || !pattern[0])
        return 0;
    if (strlen(pattern) > HTRE_PAT_MAX_LEN)
        return 0;
    if (plan->regex_count >= LHT_PLAN_MAX_REGEXES)
        return 0;

    uint64_t h = plan_regex_key_hash(tag, flags, pattern);
    if (plan->regex_cap > 0) {
        uint32_t mask = plan->regex_cap - 1u;
        uint32_t pos = (uint32_t)h & mask;
        while (plan->regex_slots[pos].occupied) {
            const lht_plan_regex_entry_t *e = &plan->regex_slots[pos];
            if (e->hash == h && e->tag == tag && e->flags == flags &&
                strcmp(e->pattern, pattern) == 0) {
                return 0; /* Already compiled in sidecar */
            }
            pos = (pos + 1u) & mask;
        }
    }

    if (plan->regex_cap == 0 || (plan->regex_count + 1u) * 2u > plan->regex_cap) {
        uint32_t new_cap = (plan->regex_cap == 0) ? 16u : (plan->regex_cap * 2u);
        if (sidecar_grow(plan, new_cap) != 0)
            return -1;
    }

    char *pat_copy = strdup(pattern);
    if (!pat_copy)
        return -1;

    htre_regex_t *re = htre_compile_owned(pattern, flags, NULL, 0);
    uint32_t mask = plan->regex_cap - 1u;
    uint32_t pos = (uint32_t)h & mask;
    while (plan->regex_slots[pos].occupied)
        pos = (pos + 1u) & mask;

    plan->regex_slots[pos].hash = h;
    plan->regex_slots[pos].pattern = pat_copy;
    plan->regex_slots[pos].re = re;
    plan->regex_slots[pos].tag = tag;
    plan->regex_slots[pos].flags = flags;
    plan->regex_slots[pos].occupied = 1;
    plan->regex_slots[pos].compile_failed = (re == NULL) ? 1 : 0;
    plan->regex_count++;
    return 0;
}

static int rw_flags_has_nocase(const char *flags_raw)
{
    if (!flags_raw || !flags_raw[0])
        return 0;
    const char *p = flags_raw;
    if (*p == '[')
        p++;
    while (*p && *p != ']') {
        while (*p == ' ' || *p == '\t' || *p == ',' || *p == '"' || *p == '\'')
            p++;
        const char *ts = p;
        while (*p && *p != ',' && *p != ']' && *p != ' ' && *p != '\t' && *p != '"' && *p != '\'')
            p++;
        size_t len = (size_t)(p - ts);
        if ((len == 2 && strncasecmp(ts, "NC", 2) == 0) ||
            (len == 6 && strncasecmp(ts, "nocase", 6) == 0)) {
            return 1;
        }
        while (*p && *p != ',' && *p != ']')
            p++;
        if (*p == ',')
            p++;
    }
    return 0;
}

static void sidecar_collect_expr(htaccess_dir_plan_t *plan, const expr_node_t *node, int depth)
{
    if (!node || depth > 64)
        return;
    if (node->type == NODE_REGEX && node->str_val && node->str_val[0]) {
        (void)sidecar_add(plan, PLAN_EXPR_REGEX_TAG, node->regex_flags, node->str_val);
    }
    sidecar_collect_expr(plan, node->left, depth + 1);
    sidecar_collect_expr(plan, node->right, depth + 1);
}

static void sidecar_collect_ast(htaccess_dir_plan_t *plan, const htaccess_directive_t *head,
                                int depth)
{
    if (!head || depth > PLAN_MAX_DEPTH)
        return;
    for (const htaccess_directive_t *d = head; d; d = d->next) {
        switch (d->type) {
        case DIR_REDIRECT_MATCH:
            if (d->data.redirect.pattern)
                (void)sidecar_add(plan, PLAN_REDIR_REGEX_TAG, 0, d->data.redirect.pattern);
            break;
        case DIR_SETENVIF:
        case DIR_BROWSER_MATCH:
            if (d->data.envif.pattern)
                (void)sidecar_add(plan, PLAN_ENV_REGEX_TAG, 0, d->data.envif.pattern);
            break;
        case DIR_SETENVIF_NOCASE:
            if (d->data.envif.pattern)
                (void)sidecar_add(plan, PLAN_ENV_REGEX_TAG, HTRE_ICASE, d->data.envif.pattern);
            break;
        case DIR_HEADER_EDIT:
        case DIR_HEADER_EDIT_STAR:
        case DIR_HEADER_ALWAYS_EDIT:
        case DIR_HEADER_ALWAYS_EDIT_STAR:
            if (d->data.header_ext.edit_pattern)
                (void)sidecar_add(plan, PLAN_HDR_REGEX_TAG, 0, d->data.header_ext.edit_pattern);
            break;
        case DIR_FILES_MATCH:
            if (d->data.files_match.pattern)
                (void)sidecar_add(plan, HTRE_FM_TAG, HTRE_NO_DOTALL | HTRE_JIT,
                                  d->data.files_match.pattern);
            sidecar_collect_ast(plan, d->data.files_match.children, depth + 1);
            break;
        case DIR_FILES:
            sidecar_collect_ast(plan, d->data.files.children, depth + 1);
            break;
        case DIR_IFMODULE:
            sidecar_collect_ast(plan, d->data.ifmodule.children, depth + 1);
            break;
        case DIR_LIMIT:
        case DIR_LIMIT_EXCEPT:
            sidecar_collect_ast(plan, d->data.limit.children, depth + 1);
            break;
        case DIR_REQUIRE_ANY_OPEN:
        case DIR_REQUIRE_ALL_OPEN:
        case DIR_REQUIRE_NONE_OPEN:
            sidecar_collect_ast(plan, d->data.require_container.children, depth + 1);
            break;
        case DIR_REQUIRE_EXPR:
            sidecar_collect_expr(plan, d->data.require_expr.condition, 0);
            break;
        case DIR_IF:
        case DIR_ELSEIF:
            sidecar_collect_expr(plan, (const expr_node_t *)d->data.if_block.condition, 0);
            sidecar_collect_ast(plan, d->data.if_block.children, depth + 1);
            break;
        case DIR_ELSE:
            sidecar_collect_ast(plan, d->data.if_block.children, depth + 1);
            break;
        case DIR_REWRITE_COND: {
            const char *cp = d->data.rewrite_cond.cond_pattern;
            if (cp && cp[0] == '!')
                cp++;
            if (cp && cp[0] && strcmp(cp, "-f") != 0 && strcmp(cp, "-d") != 0 &&
                strcmp(cp, "-s") != 0 && strcmp(cp, "-l") != 0 && strcmp(cp, "-L") != 0 &&
                strcmp(cp, "-h") != 0 && cp[0] != '<' && cp[0] != '>' && cp[0] != '=') {
                int fl = d->data.rewrite_cond.nocase ? HTRE_ICASE : 0;
                (void)sidecar_add(plan, PLAN_RW_REGEX_TAG, fl, cp);
            }
            break;
        }
        case DIR_REWRITE_RULE: {
            const char *pat = d->data.rewrite_rule.pattern;
            if (pat && pat[0] == '!')
                pat++;
            if (pat && pat[0]) {
                int fl = rw_flags_has_nocase(d->data.rewrite_rule.flags_raw) ? HTRE_ICASE : 0;
                (void)sidecar_add(plan, PLAN_RW_REGEX_TAG, fl, pat);
            }
            sidecar_collect_ast(plan, d->data.rewrite_rule.conditions, depth + 1);
            break;
        }
        case DIR_BOT_CHALLENGE_EXEMPT:
            if (d->value)
                (void)sidecar_add(plan, PLAN_BC_EXEMPT_TAG, HTRE_ICASE, d->value);
            break;
        case DIR_BOT_CHALLENGE_ROBOT_LIST:
            if (d->value)
                (void)sidecar_add(plan, PLAN_BC_ROBOT_TAG, HTRE_ICASE, d->value);
            break;
        case DIR_AI_POLICY_EXEMPT:
            if (d->value)
                (void)sidecar_add(plan, PLAN_AI_EXEMPT_TAG, HTRE_ICASE, d->value);
            break;
        default:
            break;
        }
    }
}

LHT_INTERNAL const htre_regex_t *htaccess_dir_plan_lookup_regex(const void *plan_ptr, int tag,
                                                                const char *pattern, int flags,
                                                                int *out_compile_failed)
{
    if (out_compile_failed)
        *out_compile_failed = 0;
    const htaccess_dir_plan_t *plan = (const htaccess_dir_plan_t *)plan_ptr;
    if (!plan || !pattern || !plan->regex_slots || plan->regex_cap == 0)
        return NULL;
    uint64_t h = plan_regex_key_hash(tag, flags, pattern);
    uint32_t mask = plan->regex_cap - 1u;
    uint32_t pos = (uint32_t)h & mask;
    for (uint32_t probe = 0; probe < plan->regex_cap; probe++) {
        const lht_plan_regex_entry_t *e = &plan->regex_slots[pos];
        if (!e->occupied)
            return NULL;
        if (e->hash == h && e->tag == tag && e->flags == flags &&
            strcmp(e->pattern, pattern) == 0) {
            if (e->compile_failed) {
                if (out_compile_failed)
                    *out_compile_failed = 1;
                return NULL;
            }
            return e->re;
        }
        pos = (pos + 1u) & mask;
    }
    return NULL;
}

LHT_INTERNAL void htaccess_active_plan_push(const htaccess_dir_plan_t *plan,
                                            const void **out_prev_ctx,
                                            htre_sidecar_lookup_fn *out_prev_fn)
{
    htre_sidecar_push(plan, plan ? htaccess_dir_plan_lookup_regex : NULL, out_prev_ctx,
                      out_prev_fn);
}

LHT_INTERNAL void htaccess_active_plan_pop(const void *prev_ctx, htre_sidecar_lookup_fn prev_fn)
{
    htre_sidecar_pop(prev_ctx, prev_fn);
}

LHT_INTERNAL const htaccess_dir_plan_t *htaccess_active_plan_current(void)
{
    return (const htaccess_dir_plan_t *)htre_sidecar_current();
}

/* ------------------------------------------------------------------ */
/*  Config, root path cache & monotonic helpers                        */
/* ------------------------------------------------------------------ */

typedef struct {
    char raw_path[PATH_MAX];
    char resolved_path[PATH_MAX];
    size_t resolved_len;
    dev_t lstat_dev;
    ino_t lstat_ino;
    dev_t resolved_dev;
    ino_t resolved_ino;
    int fd; /* Borrowed O_PATH | O_DIRECTORY | O_CLOEXEC (or -1) */
    int valid;
} lht_cached_root_slot_t;

typedef struct {
    lht_cached_root_slot_t doc_root;
    lht_cached_root_slot_t vhroot;
    char tmp_nul[PATH_MAX];
} lht_root_cache_t;

static __thread lht_root_cache_t *g_tls_root_cache = NULL;
static __thread htaccess_dirwalk_ctx_t *g_tls_dw_ctx = NULL;
static __thread int g_tls_dw_ctx_in_use = 0;
#ifndef HTACCESS_UNIT_TEST
static __thread int g_cached_ttl_valid = 0;
static __thread int g_cached_ttl_ms = LHT_PLAN_STAT_CACHE_DEFAULT_TTL_MS;
static __thread uint64_t g_cached_ttl_gen = 0;
#endif

static lht_root_cache_t *root_cache_get(void)
{
    if (!g_tls_root_cache) {
        g_tls_root_cache = (lht_root_cache_t *)calloc(1, sizeof(*g_tls_root_cache));
        if (!g_tls_root_cache)
            return NULL;
        g_tls_root_cache->doc_root.fd = -1;
        g_tls_root_cache->vhroot.fd = -1;
    }
    return g_tls_root_cache;
}

static void root_slot_reset(lht_cached_root_slot_t *slot)
{
    if (slot->fd >= 0) {
        close(slot->fd);
        slot->fd = -1;
    }
    slot->valid = 0;
    slot->resolved_len = 0;
    slot->lstat_dev = 0;
    slot->lstat_ino = 0;
    slot->resolved_dev = 0;
    slot->resolved_ino = 0;
}

static int open_dir_fd_path(const char *path, dev_t *out_dev, ino_t *out_ino)
{
#ifdef O_PATH
    int fd = open(path, O_PATH | O_DIRECTORY | O_CLOEXEC);
#else
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
#endif
    if (fd < 0)
        return -1;
    struct stat rst;
    if (fstat(fd, &rst) != 0 || !S_ISDIR(rst.st_mode)) {
        close(fd);
        return -1;
    }
    if (out_dev)
        *out_dev = rst.st_dev;
    if (out_ino)
        *out_ino = rst.st_ino;
    return fd;
}

static int resolve_cached_root_slot(lht_cached_root_slot_t *slot, char *tmp_nul, const char *path,
                                    int path_len, int want_fd, const char **out_resolved,
                                    size_t *out_rlen)
{
    if (out_resolved)
        *out_resolved = NULL;
    if (out_rlen)
        *out_rlen = 0;
    if (!path || path_len <= 0 || (size_t)path_len >= PATH_MAX)
        return -1;

    memcpy(tmp_nul, path, (size_t)path_len);
    tmp_nul[path_len] = '\0';

    /* Always verify identity with 1 lstat() so symlink/dir swaps invalidate immediately. */
    struct stat st;
    errno = 0;
    int have_lstat = (lstat(tmp_nul, &st) == 0);
    if (!have_lstat && errno != ENOENT && errno != ENOTDIR) {
        root_slot_reset(slot);
        return -1;
    }

    if (slot->valid && have_lstat && strcmp(slot->raw_path, tmp_nul) == 0 &&
        st.st_dev == slot->lstat_dev && st.st_ino == slot->lstat_ino) {
        if (want_fd && slot->fd < 0) {
            int fd =
                open_dir_fd_path(slot->resolved_path, &slot->resolved_dev, &slot->resolved_ino);
            if (fd < 0) {
                root_slot_reset(slot);
                return -1;
            }
            slot->fd = fd;
        }
        if (out_resolved)
            *out_resolved = slot->resolved_path;
        if (out_rlen)
            *out_rlen = slot->resolved_len;
        return 1;
    }

    root_slot_reset(slot);

    errno = 0;
    if (!realpath(tmp_nul, slot->resolved_path)) {
        int saved_err = errno;
        if (saved_err != ENOENT && saved_err != ENOTDIR)
            return -1;
        /* Virtual/mock non-existent root (or dangling symlink): return raw path without fd. */
        size_t len = (size_t)path_len;
        memcpy(slot->resolved_path, tmp_nul, len + 1u);
        while (len > 1 && slot->resolved_path[len - 1] == '/')
            slot->resolved_path[--len] = '\0';
        slot->resolved_len = len;
        if (want_fd && have_lstat)
            return -1; /* Real on-disk entry (e.g. dangling symlink) failed realpath: fail closed */
        if (out_resolved)
            *out_resolved = slot->resolved_path;
        if (out_rlen)
            *out_rlen = len;
        return 0;
    }

    size_t rlen = strlen(slot->resolved_path);
    while (rlen > 1 && slot->resolved_path[rlen - 1] == '/')
        slot->resolved_path[--rlen] = '\0';
    slot->resolved_len = rlen;

    if (have_lstat) {
        if (want_fd) {
            int fd =
                open_dir_fd_path(slot->resolved_path, &slot->resolved_dev, &slot->resolved_ino);
            if (fd < 0) {
                root_slot_reset(slot);
                return -1;
            }
            slot->fd = fd;
        }
        memcpy(slot->raw_path, tmp_nul, (size_t)path_len + 1u);
        slot->lstat_dev = st.st_dev;
        slot->lstat_ino = st.st_ino;
        slot->valid = 1;
    }

    if (out_resolved)
        *out_resolved = slot->resolved_path;
    if (out_rlen)
        *out_rlen = rlen;
    return have_lstat ? 1 : 0;
}

LHT_INTERNAL int lht_resolve_cached_doc_root(const char *doc_root, int doc_root_len, char *out,
                                             size_t out_cap)
{
    if (!doc_root || doc_root_len <= 0 || !out || out_cap < 2)
        return -1;
    lht_root_cache_t *rc = root_cache_get();
    if (!rc)
        return -1;
    const char *resolved = NULL;
    size_t rlen = 0;
    int status = resolve_cached_root_slot(&rc->doc_root, rc->tmp_nul, doc_root, doc_root_len, 0,
                                          &resolved, &rlen);
    if (status < 0)
        return -1;
    if (rlen + 1u > out_cap)
        return -1;
    memcpy(out, resolved, rlen + 1u);
    return status;
}

LHT_INTERNAL int lht_resolve_cached_doc_root_fd(const char *doc_root, int doc_root_len,
                                                const char **out_resolved, size_t *out_rlen,
                                                int *out_fd, dev_t *out_res_dev, ino_t *out_res_ino)
{
    if (out_resolved)
        *out_resolved = NULL;
    if (out_rlen)
        *out_rlen = 0;
    if (out_fd)
        *out_fd = -1;
    if (out_res_dev)
        *out_res_dev = 0;
    if (out_res_ino)
        *out_res_ino = 0;
    if (!doc_root || doc_root_len <= 0)
        return -1;
    lht_root_cache_t *rc = root_cache_get();
    if (!rc)
        return -1;
    const char *resolved = NULL;
    size_t rlen = 0;
    int status = resolve_cached_root_slot(&rc->doc_root, rc->tmp_nul, doc_root, doc_root_len, 1,
                                          &resolved, &rlen);
    if (status < 0)
        return -1;
    if (out_resolved)
        *out_resolved = resolved;
    if (out_rlen)
        *out_rlen = rlen;
    if (status == 1) {
        if (out_fd)
            *out_fd = rc->doc_root.fd;
        if (out_res_dev)
            *out_res_dev = rc->doc_root.resolved_dev;
        if (out_res_ino)
            *out_res_ino = rc->doc_root.resolved_ino;
    }
    return status;
}

LHT_INTERNAL int lht_resolve_cached_vhroot(const char *vhroot, int vhroot_len, char *out,
                                           size_t out_cap)
{
    if (!vhroot || vhroot_len <= 0 || !out || out_cap < 2)
        return -1;
    lht_root_cache_t *rc = root_cache_get();
    if (!rc)
        return -1;
    const char *resolved = NULL;
    size_t rlen = 0;
    int status =
        resolve_cached_root_slot(&rc->vhroot, rc->tmp_nul, vhroot, vhroot_len, 0, &resolved, &rlen);
    if (status < 0)
        return -1;
    if (rlen + 1u > out_cap)
        return -1;
    memcpy(out, resolved, rlen + 1u);
    return status;
}

LHT_INTERNAL void lht_target_dir_cache_cleanup(void)
{
    if (g_tls_root_cache) {
        root_slot_reset(&g_tls_root_cache->doc_root);
        root_slot_reset(&g_tls_root_cache->vhroot);
        free(g_tls_root_cache);
        g_tls_root_cache = NULL;
    }
    if (!g_tls_dw_ctx_in_use && g_tls_dw_ctx) {
        free(g_tls_dw_ctx);
        g_tls_dw_ctx = NULL;
    }
}

static htaccess_dirwalk_ctx_t *dw_ctx_acquire(int *out_is_heap)
{
    if (!g_tls_dw_ctx_in_use) {
        if (!g_tls_dw_ctx) {
            g_tls_dw_ctx = (htaccess_dirwalk_ctx_t *)malloc(sizeof(*g_tls_dw_ctx));
            if (!g_tls_dw_ctx)
                return NULL;
        }
        g_tls_dw_ctx_in_use = 1;
        *out_is_heap = 0;
        return g_tls_dw_ctx;
    }
    htaccess_dirwalk_ctx_t *ctx = (htaccess_dirwalk_ctx_t *)malloc(sizeof(*ctx));
    *out_is_heap = 1;
    return ctx;
}

static void dw_ctx_release(htaccess_dirwalk_ctx_t *ctx, int is_heap)
{
    if (!ctx)
        return;
    if (is_heap) {
        free(ctx);
    } else if (ctx == g_tls_dw_ctx) {
        g_tls_dw_ctx_in_use = 0;
    }
}

static int parse_stat_cache_ttl(void)
{
    const char *env = getenv("HTACCESS_STAT_CACHE_TTL_MS");
    if (env && env[0]) {
        char *ep = NULL;
        errno = 0;
        long v = strtol(env, &ep, 10);
        if (errno != 0 || ep == env || *ep != '\0')
            return 0; /* Malformed value fails safe by disabling TTL cache */
        if (v <= 0)
            return 0;
        if (v > LHT_PLAN_STAT_CACHE_MAX_TTL_MS)
            return LHT_PLAN_STAT_CACHE_MAX_TTL_MS;
        return (int)v;
    }
    int has_ttl = 0;
    int mod_ttl = 0;
    lht_mod_config_get_stat_cache_ttl_ms(&has_ttl, &mod_ttl);
    if (has_ttl) {
        if (mod_ttl <= 0)
            return 0;
        if (mod_ttl > LHT_PLAN_STAT_CACHE_MAX_TTL_MS)
            return LHT_PLAN_STAT_CACHE_MAX_TTL_MS;
        return mod_ttl;
    }
    return LHT_PLAN_STAT_CACHE_DEFAULT_TTL_MS;
}

LHT_INTERNAL int htaccess_stat_cache_ttl_ms(void)
{
#ifdef HTACCESS_UNIT_TEST
    return parse_stat_cache_ttl();
#else
    uint64_t cur_gen = lht_mod_config_generation();
    if (!g_cached_ttl_valid || g_cached_ttl_gen != cur_gen) {
        g_cached_ttl_ms = parse_stat_cache_ttl();
        g_cached_ttl_gen = cur_gen;
        g_cached_ttl_valid = 1;
    }
    return g_cached_ttl_ms;
#endif
}

LHT_INTERNAL int64_t htaccess_plan_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

/* ------------------------------------------------------------------ */
/*  Plan lifecycle (refcount + free)                                   */
/* ------------------------------------------------------------------ */

static void plan_free_levels(htaccess_dir_plan_level_t *levels, uint32_t count)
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

static void plan_destroy(htaccess_dir_plan_t *plan)
{
    if (!plan)
        return;
    free(plan->vhost_id);
    free(plan->walk_root);
    free(plan->doc_root);
    free(plan->target_dir);
    free(plan->access_filename);
    free(plan->aol_raw);
    htaccess_directives_free(plan->directives);
    plan_free_levels(plan->levels, plan->level_count);
    if (plan->regex_slots) {
        for (uint32_t i = 0; i < plan->regex_cap; i++) {
            if (plan->regex_slots[i].occupied) {
                free(plan->regex_slots[i].pattern);
                htre_free_owned(plan->regex_slots[i].re);
            }
        }
        free(plan->regex_slots);
    }
    free(plan);
}

LHT_INTERNAL void htaccess_dir_plan_retain(const htaccess_dir_plan_t *plan)
{
    if (!plan)
        return;
    htaccess_dir_plan_t *mut = (htaccess_dir_plan_t *)plan;
    (void)__atomic_fetch_add(&mut->refcount, 1u, __ATOMIC_RELAXED);
}

LHT_INTERNAL void htaccess_dir_plan_release(const htaccess_dir_plan_t *plan)
{
    if (!plan)
        return;
    htaccess_dir_plan_t *mut = (htaccess_dir_plan_t *)plan;
    if (__atomic_fetch_sub(&mut->refcount, 1u, __ATOMIC_ACQ_REL) == 1u) {
        plan_destroy(mut);
    }
}

/* ------------------------------------------------------------------ */
/*  Bounded LRU + byte-budget plan cache (per-worker)                  */
/* ------------------------------------------------------------------ */

typedef struct {
    htaccess_dir_plan_t *buckets[PLAN_CACHE_BUCKETS];
    htaccess_dir_plan_t *lru_head; /* Most recently used */
    htaccess_dir_plan_t *lru_tail; /* Least recently used */
    size_t count;
    size_t bytes;
    size_t max_entries;
    size_t max_bytes;
} plan_cache_t;

/*
 * Threading model: OLS uses a single-threaded event loop per worker process.
 * Each worker has its own address space, so g_plan_cache is strictly per-worker
 * and never accessed concurrently by multiple threads. No mutex is required.
 * If OLS ever moves to a multi-threaded worker model, lookup/insert/evict/clear
 * operations on g_plan_cache would need a mutex or rwlock.
 */
static plan_cache_t g_plan_cache = {
    .max_entries = LHT_PLAN_CACHE_MAX_ENTRIES,
    .max_bytes = LHT_PLAN_CACHE_MAX_BYTES,
};

static int str_opt_equal(const char *a, const char *b)
{
    if (!a && !b)
        return 1;
    if (!a || !b)
        return 0;
    return strcmp(a, b) == 0;
}

static int plan_matches_ctx(const htaccess_dir_plan_t *p, const htaccess_dirwalk_ctx_t *ctx)
{
    return p->key_hash == ctx->key_hash && p->allow_override_mask == ctx->allow_override &&
           p->aol_hash == ctx->aol_hash && p->policy_sign_mode == (int)ctx->pcfg.sign_mode &&
           p->policy_error_mode == (int)ctx->pcfg.error_mode &&
           p->policy_strict_unknown == ctx->pcfg.strict_unknown &&
           p->trust_ctx_hash == ctx->trust_ctx_hash && p->mod_cfg_gen == ctx->mod_cfg_gen &&
           str_opt_equal(p->vhost_id, ctx->vhost_id) &&
           str_opt_equal(p->walk_root, ctx->walk_root) &&
           str_opt_equal(p->doc_root, ctx->doc_root) &&
           str_opt_equal(p->target_dir, ctx->target_dir) &&
           str_opt_equal(p->access_filename, ctx->access_filename) &&
           str_opt_equal(p->aol_raw, ctx->aol_active ? ctx->aol_raw : NULL);
}

static void lru_remove(htaccess_dir_plan_t *p)
{
    if (p->lru_prev)
        p->lru_prev->lru_next = p->lru_next;
    else if (g_plan_cache.lru_head == p)
        g_plan_cache.lru_head = p->lru_next;
    if (p->lru_next)
        p->lru_next->lru_prev = p->lru_prev;
    else if (g_plan_cache.lru_tail == p)
        g_plan_cache.lru_tail = p->lru_prev;
    p->lru_prev = NULL;
    p->lru_next = NULL;
}

static void lru_push_front(htaccess_dir_plan_t *p)
{
    p->lru_prev = NULL;
    p->lru_next = g_plan_cache.lru_head;
    if (g_plan_cache.lru_head)
        g_plan_cache.lru_head->lru_prev = p;
    else
        g_plan_cache.lru_tail = p;
    g_plan_cache.lru_head = p;
}

static void cache_unlink_and_release(htaccess_dir_plan_t *p)
{
    if (!p || !p->in_cache)
        return;
    size_t b = (size_t)(p->key_hash & (PLAN_CACHE_BUCKETS - 1u));
    htaccess_dir_plan_t **pp = &g_plan_cache.buckets[b];
    while (*pp) {
        if (*pp == p) {
            *pp = p->hash_next;
            break;
        }
        pp = &(*pp)->hash_next;
    }
    p->hash_next = NULL;
    lru_remove(p);
    p->in_cache = 0;
    if (g_plan_cache.count > 0)
        g_plan_cache.count--;
    if (g_plan_cache.bytes >= p->mem_bytes)
        g_plan_cache.bytes -= p->mem_bytes;
    else
        g_plan_cache.bytes = 0;
    htaccess_dir_plan_release(p);
}

static htaccess_dir_plan_t *cache_find(const htaccess_dirwalk_ctx_t *ctx)
{
    size_t b = (size_t)(ctx->key_hash & (PLAN_CACHE_BUCKETS - 1u));
    for (htaccess_dir_plan_t *p = g_plan_cache.buckets[b]; p; p = p->hash_next) {
        if (plan_matches_ctx(p, ctx))
            return p;
    }
    return NULL;
}

static void cache_insert(htaccess_dir_plan_t *plan)
{
    if (!plan || plan->in_cache)
        return;
    size_t max_entries = g_plan_cache.max_entries;
    size_t max_bytes = g_plan_cache.max_bytes;
    if (max_entries == 0 || max_bytes == 0)
        return;
    if (plan->mem_bytes > max_bytes)
        return;

    while (
        (g_plan_cache.count >= max_entries || g_plan_cache.bytes + plan->mem_bytes > max_bytes) &&
        g_plan_cache.lru_tail != NULL) {
        cache_unlink_and_release(g_plan_cache.lru_tail);
    }
    if (g_plan_cache.count >= max_entries || g_plan_cache.bytes + plan->mem_bytes > max_bytes)
        return;

    size_t b = (size_t)(plan->key_hash & (PLAN_CACHE_BUCKETS - 1u));
    plan->hash_next = g_plan_cache.buckets[b];
    g_plan_cache.buckets[b] = plan;
    lru_push_front(plan);
    plan->in_cache = 1;
    g_plan_cache.count++;
    g_plan_cache.bytes += plan->mem_bytes;
    htaccess_dir_plan_retain(plan);
}

LHT_INTERNAL void htaccess_dir_plan_cache_clear(void)
{
    while (g_plan_cache.lru_tail) {
        cache_unlink_and_release(g_plan_cache.lru_tail);
    }
    g_plan_cache.count = 0;
    g_plan_cache.bytes = 0;
#ifndef HTACCESS_UNIT_TEST
    g_cached_ttl_valid = 0;
#endif
    htaccess_dirwalk_invalidate_env_cache();
    policy_integrity_invalidate_env_cache();
    lht_target_dir_cache_cleanup();
}

LHT_INTERNAL size_t htaccess_dir_plan_cache_count(void)
{
    return g_plan_cache.count;
}

LHT_INTERNAL size_t htaccess_dir_plan_cache_bytes(void)
{
    return g_plan_cache.bytes;
}

#ifdef HTACCESS_UNIT_TEST
LHT_INTERNAL void htaccess_dir_plan_cache_set_limits_for_test(size_t max_entries, size_t max_bytes)
{
    g_plan_cache.max_entries = max_entries;
    g_plan_cache.max_bytes = max_bytes;
    while ((g_plan_cache.count > max_entries || g_plan_cache.bytes > max_bytes) &&
           g_plan_cache.lru_tail != NULL) {
        cache_unlink_and_release(g_plan_cache.lru_tail);
    }
}

LHT_INTERNAL uint32_t htaccess_dir_plan_refcount_for_test(const htaccess_dir_plan_t *plan)
{
    if (!plan)
        return 0;
    return __atomic_load_n(&plan->refcount, __ATOMIC_ACQUIRE);
}

LHT_INTERNAL int htaccess_dir_plan_regex_count_for_test(const htaccess_dir_plan_t *plan)
{
    return plan ? (int)plan->regex_count : 0;
}
#endif

/* ------------------------------------------------------------------ */
/*  Level stat & signature revalidation                                */
/* ------------------------------------------------------------------ */

static int plan_levels_still_valid(const htaccess_dir_plan_t *plan,
                                   const htaccess_dirwalk_ctx_t *ctx, int64_t now_unix,
                                   int verified_no_symlinks)
{
    int skip_dir_lstat =
        (verified_no_symlinks && ctx->pcfg.sign_mode == POLICY_SIGN_OFF && plan->doc_root &&
         plan->walk_root && strcmp(plan->walk_root, plan->doc_root) == 0);
    for (uint32_t i = 0; i < plan->level_count; i++) {
        const htaccess_dir_plan_level_t *lv = &plan->levels[i];
        if (!lv->dir_path)
            return 0;
        if (!(skip_dir_lstat && lv->has_dir_stat)) {
            struct stat dst;
            int drc = lstat(lv->dir_path, &dst);
            if (lv->has_dir_stat) {
                if (drc != 0 || !S_ISDIR(dst.st_mode) || dst.st_dev != lv->dir_dev ||
                    dst.st_ino != lv->dir_ino) {
                    return 0;
                }
            } else {
                if (drc == 0 || errno != ENOENT)
                    return 0;
            }
        }
        struct stat st;
        int rc = lstat(lv->htaccess_path, &st);
        if (lv->exists) {
            if (rc != 0)
                return 0;
            if (!S_ISREG(st.st_mode))
                return 0;
            htaccess_file_meta_t cur;
            policy_meta_from_stat(&st, &cur);
            if (!policy_meta_equal(&cur, &lv->meta))
                return 0;
            if (ctx->pcfg.sign_mode != POLICY_SIGN_OFF) {
                if (!lv->sig_path)
                    return 0;
                struct stat sst;
                if (lstat(lv->sig_path, &sst) != 0)
                    return 0;
                htaccess_file_meta_t cur_sig;
                policy_meta_from_stat(&sst, &cur_sig);
                if (!lv->has_sig || !policy_meta_equal(&cur_sig, &lv->sig_meta))
                    return 0;
                if (!policy_integrity_entry_still_valid(&ctx->pcfg, lv->scope ? lv->scope : "",
                                                        &lv->pol, now_unix)) {
                    return 0;
                }
            }
        } else {
            /* Previously strictly ENOENT: any appearance or non-ENOENT error invalidates */
            if (rc == 0 || errno != ENOENT)
                return 0;
            if (ctx->pcfg.sign_mode != POLICY_SIGN_OFF) {
                if (lv->path_req)
                    return 0;
                if (ctx->pcfg.has_manifest) {
                    uint64_t mf_min_ver = 0;
                    int mf_required = 0;
                    if (policy_integrity_manifest_lookup(ctx->pcfg.domain,
                                                         lv->scope ? lv->scope : "", &mf_min_ver,
                                                         &mf_required) &&
                        mf_required) {
                        return 0;
                    }
                }
                if (lv->sig_path) {
                    struct stat sst;
                    if (lstat(lv->sig_path, &sst) == 0 || errno != ENOENT)
                        return 0;
                }
            }
        }
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/*  Public entry points                                                */
/* ------------------------------------------------------------------ */

LHT_INTERNAL uint64_t htaccess_dir_plan_ctx_hash(lsi_session_t *session, const char *doc_root,
                                                 const char *target_dir, int *out_sign_mode,
                                                 int *err_out)
{
    if (out_sign_mode)
        *out_sign_mode = POLICY_SIGN_OFF;
    if (err_out)
        *err_out = 0;
    int ctx_heap = 0;
    htaccess_dirwalk_ctx_t *ctx = dw_ctx_acquire(&ctx_heap);
    if (!ctx) {
        if (err_out)
            *err_out = 1;
        return 0;
    }
    int err = 0;
    int rc = htaccess_dirwalk_resolve_ctx_ex(session, doc_root, target_dir, NULL, ctx, &err);
    uint64_t h = (rc == 0 && !err) ? ctx->ctx_hash : 0;
    if (out_sign_mode && rc == 0 && !err)
        *out_sign_mode = (int)ctx->pcfg.sign_mode;
    if (err_out)
        *err_out = err;
    dw_ctx_release(ctx, ctx_heap);
    return h;
}

static htaccess_dir_plan_t *plan_freeze(const htaccess_dirwalk_ctx_t *ctx,
                                        htaccess_directive_t *merged,
                                        htaccess_dir_plan_level_t *levels, uint32_t level_count,
                                        uint8_t is_negative, uint64_t policy_epoch,
                                        int64_t now_mono_ms)
{
    htaccess_dir_plan_t *plan = (htaccess_dir_plan_t *)calloc(1, sizeof(*plan));
    if (!plan) {
        htaccess_directives_free(merged);
        plan_free_levels(levels, level_count);
        return NULL;
    }

    plan->refcount = 1u;
    plan->is_negative = is_negative;
    plan->vhost_id = strdup(ctx->vhost_id);
    plan->walk_root = strdup(ctx->walk_root);
    plan->doc_root = strdup(ctx->doc_root);
    plan->target_dir = strdup(ctx->target_dir);
    plan->access_filename = strdup(ctx->access_filename);
    plan->aol_raw = ctx->aol_active ? strdup(ctx->aol_raw) : NULL;
    if (!plan->vhost_id || !plan->walk_root || !plan->doc_root || !plan->target_dir ||
        !plan->access_filename || (ctx->aol_active && !plan->aol_raw)) {
        plan_free_levels(levels, level_count);
        htaccess_directives_free(merged);
        plan_destroy(plan);
        return NULL;
    }

    plan->allow_override_mask = ctx->allow_override;
    plan->aol_hash = ctx->aol_hash;
    plan->policy_sign_mode = (int)ctx->pcfg.sign_mode;
    plan->policy_error_mode = (int)ctx->pcfg.error_mode;
    plan->policy_strict_unknown = ctx->pcfg.strict_unknown;
    plan->trust_ctx_hash = ctx->trust_ctx_hash;
    plan->mod_cfg_gen = ctx->mod_cfg_gen;
    plan->ctx_hash = ctx->ctx_hash;
    plan->key_hash = ctx->key_hash;
    plan->directives = merged;
    plan->levels = levels;
    plan->level_count = level_count;
    plan->policy_epoch = policy_epoch;
    plan->keyring_gen = ctx->keyring_gen;
    plan->manifest_gen = ctx->manifest_gen;
    plan->validated_mono_ms = now_mono_ms;

    uint32_t latch_next = 0;
    if (assign_latch_indices_rec(plan->directives, &latch_next, 0) != 0) {
        plan_destroy(plan);
        return NULL;
    }
    plan->if_node_count = latch_next;

    uint32_t dir_count = 0;
    plan->feature_mask = compute_feature_mask_rec(plan->directives, 0, &dir_count);
    plan->directive_count = dir_count;

    if (plan->directives)
        sidecar_collect_ast(plan, plan->directives, 0);

    size_t bytes = sizeof(*plan);
    bytes += strlen(plan->vhost_id) + 1 + strlen(plan->walk_root) + 1 + strlen(plan->doc_root) + 1 +
             strlen(plan->target_dir) + 1 + strlen(plan->access_filename) + 1;
    if (plan->aol_raw)
        bytes += strlen(plan->aol_raw) + 1;
    bytes += estimate_ast_bytes(plan->directives, 0);
    bytes += (size_t)plan->level_count * sizeof(htaccess_dir_plan_level_t);
    for (uint32_t i = 0; i < plan->level_count; i++) {
        if (plan->levels[i].dir_path)
            bytes += strlen(plan->levels[i].dir_path) + 1;
        if (plan->levels[i].htaccess_path)
            bytes += strlen(plan->levels[i].htaccess_path) + 1;
        if (plan->levels[i].sig_path)
            bytes += strlen(plan->levels[i].sig_path) + 1;
        if (plan->levels[i].scope)
            bytes += strlen(plan->levels[i].scope) + 1;
    }
    bytes += (size_t)plan->regex_cap * sizeof(lht_plan_regex_entry_t);
    for (uint32_t i = 0; i < plan->regex_cap; i++) {
        if (plan->regex_slots[i].occupied && plan->regex_slots[i].pattern) {
            bytes += strlen(plan->regex_slots[i].pattern) + 1;
            if (plan->regex_slots[i].re)
                bytes += 256u; /* Conservative compiled PCRE2 bytecode estimate */
        }
    }
    plan->mem_bytes = bytes;
    plan->frozen = 1;
    return plan;
}

LHT_INTERNAL const htaccess_dir_plan_t *
htaccess_dirwalk_plan_get_ex(lsi_session_t *session, const char *doc_root, const char *target_dir,
                             const char *pre_resolved_doc_root, int verified_no_symlinks,
                             int *err_out)
{
    if (err_out)
        *err_out = 0;

    int ctx_heap = 0;
    htaccess_dirwalk_ctx_t *ctx = dw_ctx_acquire(&ctx_heap);
    if (!ctx) {
        if (err_out)
            *err_out = 1;
        return NULL;
    }

    int err = 0;
    if (htaccess_dirwalk_resolve_ctx_ex(session, doc_root, target_dir, pre_resolved_doc_root, ctx,
                                        &err) != 0 ||
        err != 0) {
        dw_ctx_release(ctx, ctx_heap);
        if (err_out)
            *err_out = 1;
        return NULL;
    }

    if (ctx->skip_all && !lht_mod_config_has_default_directives()) {
        dw_ctx_release(ctx, ctx_heap);
        return NULL;
    }
    if (ctx->invalid_dir) {
        dw_ctx_release(ctx, ctx_heap);
        if (err_out)
            *err_out = 1;
        return NULL;
    }

    /* R-01: Live PolicySignMode check BEFORE consulting plan cache or TTL! */
    int effective_ttl_ms = 0;
    int64_t now_unix = 0;
    if (ctx->pcfg.sign_mode != POLICY_SIGN_OFF) {
        if (policy_integrity_sync_trust_roots(&ctx->pcfg, &ctx->keyring_gen, &ctx->manifest_gen) !=
            0) {
            LHT_METRICS_INC(policy_sig_failed_total);
            dw_ctx_release(ctx, ctx_heap);
            if (err_out)
                *err_out = 1;
            return NULL;
        }
        effective_ttl_ms = 0;
        now_unix = (int64_t)time(NULL);
    } else {
        effective_ttl_ms = htaccess_stat_cache_ttl_ms();
    }

    uint64_t cur_epoch = lht_metrics_policy_epoch_load();
    int64_t now_mono_ms = htaccess_plan_monotonic_ms();

    htaccess_dir_plan_t *cached = cache_find(ctx);
    if (cached) {
        if (cached->policy_epoch == cur_epoch && cached->keyring_gen == ctx->keyring_gen &&
            cached->manifest_gen == ctx->manifest_gen) {
            int ttl_hit = 0;
            if (ctx->pcfg.sign_mode == POLICY_SIGN_OFF && effective_ttl_ms > 0 &&
                now_mono_ms >= cached->validated_mono_ms &&
                (uint64_t)(now_mono_ms - cached->validated_mono_ms) < (uint64_t)effective_ttl_ms) {
                ttl_hit = 1;
            }
            if (ttl_hit || plan_levels_still_valid(cached, ctx, now_unix, verified_no_symlinks)) {
                if (!ttl_hit)
                    cached->validated_mono_ms = now_mono_ms;
                lru_remove(cached);
                lru_push_front(cached);
                LHT_METRICS_INC(dir_plan_hits_total);
                if (ttl_hit) {
                    if (cached->is_negative)
                        LHT_METRICS_INC(stat_cache_neg_hits_total);
                    else
                        LHT_METRICS_INC(stat_cache_hits_total);
                }
                htaccess_dir_plan_retain(cached);
                dw_ctx_release(ctx, ctx_heap);
                return cached;
            }
        }
        /* Epoch bumped, TTL expired with stat mismatch, or sig invalid -> evict (refcount--). */
        cache_unlink_and_release(cached);
    }

    htaccess_dir_plan_level_t *levels = NULL;
    uint32_t level_count = 0;
    uint8_t is_negative = 0;
    uint8_t can_cache = 1;
    htaccess_directive_t *merged = htaccess_dirwalk_build_levels(
        session, ctx, &err, NULL, &levels, &level_count, &is_negative, &can_cache);
    if (err != 0) {
        htaccess_directives_free(merged);
        plan_free_levels(levels, level_count);
        dw_ctx_release(ctx, ctx_heap);
        if (err_out)
            *err_out = 1;
        return NULL;
    }

    htaccess_dir_plan_t *plan =
        plan_freeze(ctx, merged, levels, level_count, is_negative, cur_epoch, now_mono_ms);
    dw_ctx_release(ctx, ctx_heap);
    if (!plan) {
        if (err_out)
            *err_out = 1;
        return NULL;
    }

    if (can_cache && plan->directive_count <= LHT_PLAN_MAX_DIRECTIVES &&
        plan->mem_bytes <= LHT_PLAN_CACHE_MAX_SINGLE_BYTES) {
        cache_insert(plan);
    }
    return plan;
}

LHT_INTERNAL const htaccess_dir_plan_t *htaccess_dirwalk_plan_get(lsi_session_t *session,
                                                                  const char *doc_root,
                                                                  const char *target_dir,
                                                                  int *err_out)
{
    return htaccess_dirwalk_plan_get_ex(session, doc_root, target_dir, NULL, 0, err_out);
}
