/**
 * htaccess_dir_plan.h - Immutable refcounted directory policy plan & short-TTL stat cache
 *
 * v3.0.0 architecture (R-01, R-03, R-04, R-06, R-07, R-08):
 *   - Mutable build -> freeze -> immutable execute boundary:
 *       * Merged, flattened, AllowOverride-filtered AST owned exclusively by plan.
 *       * Per-request <If> latch_idx assigned at freeze time (>= UINT16_MAX fails closed).
 *       * Recursive 64-bit feature_mask covering all 135 DIR_* directive types.
 *       * Sidecar precompiled htre regex table (never attached to copyable AST nodes).
 *   - Full composite cache key isolating vhost_id, walk_root, target_dir,
 *     access_filename, AllowOverride mask, AllowOverrideList, policy modes, and trust_ctx_hash.
 *   - Bounded LRU cache (4096 entries / 64 MiB): eviction only decrements the cache's
 *     refcount; active plans remain valid until refcount == 0.
 *   - Short-TTL stat/negative cache (HTACCESS_STAT_CACHE_TTL_MS, default 1000 ms, 0..5000;
 *     malformed values fail safe to 0, disabling the TTL cache):
 *       * Live PolicySignMode != off forces effective_ttl = 0 and always re-verifies.
 *       * Cross-process atomic policy_epoch from metrics.shm CL9 invalidates instantly.
 *       * Negative cache (is_negative=1) requires EVERY level to strictly return ENOENT.
 */
#ifndef HTACCESS_DIR_PLAN_H
#define HTACCESS_DIR_PLAN_H

#include "htaccess_cache.h"
#include "htaccess_directive.h"
#include "htaccess_dirwalker.h"
#include "htaccess_policy_integrity.h"
#include "htaccess_regex.h"
#include "ls.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef LHT_INTERNAL
#if defined(__GNUC__) || defined(__clang__)
#define LHT_INTERNAL __attribute__((visibility("hidden")))
#else
#define LHT_INTERNAL
#endif
#endif

/* Compile-time guard: update feature_mask mapping whenever DIR_* changes. */
#define LHT_DIR_COUNT_EXPECTED 135

/* 64-bit recursive directive-family feature mask bits */
#define LHT_FEAT_HEADER (1ULL << 0)
#define LHT_FEAT_REQ_HEADER (1ULL << 1)
#define LHT_FEAT_PHP (1ULL << 2)
#define LHT_FEAT_ACL (1ULL << 3)
#define LHT_FEAT_REQUIRE (1ULL << 4)
#define LHT_FEAT_AUTH (1ULL << 5)
#define LHT_FEAT_REDIRECT (1ULL << 6)
#define LHT_FEAT_ERROR_DOC (1ULL << 7)
#define LHT_FEAT_FILES (1ULL << 8)
#define LHT_FEAT_FILES_MATCH (1ULL << 9)
#define LHT_FEAT_EXPIRES (1ULL << 10)
#define LHT_FEAT_SETENV (1ULL << 11)
#define LHT_FEAT_COND_ENV (1ULL << 12)
#define LHT_FEAT_BRUTE_FORCE (1ULL << 13)
#define LHT_FEAT_IFMODULE (1ULL << 14)
#define LHT_FEAT_OPTIONS (1ULL << 15)
#define LHT_FEAT_LIMIT (1ULL << 16)
#define LHT_FEAT_HANDLER (1ULL << 17)
#define LHT_FEAT_MIME (1ULL << 18)
#define LHT_FEAT_DIR_INDEX (1ULL << 19)
#define LHT_FEAT_REWRITE (1ULL << 20)
#define LHT_FEAT_IF (1ULL << 21)
#define LHT_FEAT_FALLBACK (1ULL << 22)
#define LHT_FEAT_CACHE (1ULL << 23)
#define LHT_FEAT_RATE_LIMIT (1ULL << 24)
#define LHT_FEAT_MODSEC (1ULL << 25)
#define LHT_FEAT_ESI (1ULL << 26)
#define LHT_FEAT_BOT_CHALLENGE (1ULL << 27)
#define LHT_FEAT_AI_POLICY (1ULL << 28)
#define LHT_FEAT_VERIFIED_BOT (1ULL << 29)
#define LHT_FEAT_EDGE_AUTH (1ULL << 30)

/* Composite phase masks */
#define LHT_FEAT_COND_ENV_ANY                                                                      \
    (LHT_FEAT_COND_ENV | LHT_FEAT_IF | LHT_FEAT_FILES | LHT_FEAT_FILES_MATCH | LHT_FEAT_LIMIT)
#define LHT_FEAT_PHP_DISABLE_ANY                                                                   \
    (LHT_FEAT_HANDLER | LHT_FEAT_PHP | LHT_FEAT_FILES | LHT_FEAT_FILES_MATCH)
#define LHT_FEAT_RCVD_RESP_ANY                                                                     \
    (LHT_FEAT_HEADER | LHT_FEAT_CACHE | LHT_FEAT_ESI | LHT_FEAT_REWRITE | LHT_FEAT_VERIFIED_BOT |  \
     LHT_FEAT_EDGE_AUTH | LHT_FEAT_IF | LHT_FEAT_FILES | LHT_FEAT_FILES_MATCH)
#define LHT_FEAT_SEND_RESP_ANY                                                                     \
    (LHT_FEAT_HEADER | LHT_FEAT_FILES | LHT_FEAT_FILES_MATCH | LHT_FEAT_EXPIRES |                  \
     LHT_FEAT_ERROR_DOC | LHT_FEAT_MIME | LHT_FEAT_HANDLER | LHT_FEAT_IF | LHT_FEAT_CACHE |        \
     LHT_FEAT_ESI | LHT_FEAT_AI_POLICY | LHT_FEAT_VERIFIED_BOT | LHT_FEAT_EDGE_AUTH |              \
     LHT_FEAT_LIMIT | LHT_FEAT_REWRITE)

/* Bounded cache & per-plan hard caps */
#define LHT_PLAN_CACHE_MAX_ENTRIES 4096u
#define LHT_PLAN_CACHE_MAX_BYTES (64u * 1024u * 1024u)
#define LHT_PLAN_CACHE_MAX_SINGLE_BYTES (4u * 1024u * 1024u)
#define LHT_PLAN_MAX_DIRECTIVES 16384u
#define LHT_PLAN_MAX_REGEXES 512u
#define LHT_PLAN_STAT_CACHE_DEFAULT_TTL_MS 1000
#define LHT_PLAN_STAT_CACHE_MAX_TTL_MS 5000

typedef struct {
    char *dir_path;
    char *htaccess_path;
    char *sig_path; /* Non-NULL only in signed mode */
    char *scope;    /* Canonical scope relative to walk_root */
    htaccess_file_meta_t meta;
    htaccess_file_meta_t sig_meta;
    htaccess_cache_policy_meta_t pol;
    dev_t dir_dev;
    ino_t dir_ino;
    uint8_t has_dir_stat; /* 1 = lstat(dir_path) succeeded and S_ISDIR */
    uint8_t exists;       /* 1 = regular file existed, 0 = strictly ENOENT */
    uint8_t has_sig;      /* 1 = .sig file existed */
    uint8_t path_req;     /* 1 = signed manifest/root requires this file */
    uint8_t was_signed;   /* 1 = verified signed entry */
} htaccess_dir_plan_level_t;

typedef struct {
    uint64_t hash;
    char *pattern;
    htre_regex_t *re; /* NULL if compile_failed == 1 or empty slot */
    int tag;
    int flags;
    uint8_t occupied;
    uint8_t compile_failed;
} lht_plan_regex_entry_t;

typedef struct htaccess_dir_plan_s {
    uint32_t refcount;
    uint8_t in_cache;
    uint8_t is_negative; /* 1 iff EVERY level strictly returned ENOENT */
    uint8_t frozen;

    /* Full composite cache key (exact field equality, never pure hash) */
    char *vhost_id;
    char *walk_root;
    char *doc_root;
    char *target_dir;
    char *access_filename;
    int allow_override_mask;
    char *aol_raw; /* NULL when unset or None */
    uint64_t aol_hash;
    int policy_sign_mode;
    int policy_error_mode;
    int policy_strict_unknown;
    uint64_t trust_ctx_hash;
    uint64_t mod_cfg_gen;
    uint64_t ctx_hash; /* Context digest for Early -> Main handoff validation */
    uint64_t key_hash;

    /* Immutable merged, flattened, AO-filtered AST (exclusively owned by plan) */
    htaccess_directive_t *directives;
    uint32_t directive_count;
    uint32_t if_node_count; /* latch_idx assigned in [0..if_node_count-1], < UINT16_MAX */
    uint64_t feature_mask;

    /* Per-level stat/signature snapshots for TTL expiration revalidation */
    htaccess_dir_plan_level_t *levels;
    uint32_t level_count;

    /* Epoch, signed trust-root generations & monotonic validation timestamp */
    uint64_t policy_epoch;
    uint64_t keyring_gen;
    uint64_t manifest_gen;
    int64_t validated_mono_ms;

    /* Sidecar precompiled htre regex table */
    lht_plan_regex_entry_t *regex_slots;
    uint32_t regex_cap;
    uint32_t regex_count;

    size_t mem_bytes;

    struct htaccess_dir_plan_s *hash_next;
    struct htaccess_dir_plan_s *lru_prev;
    struct htaccess_dir_plan_s *lru_next;
} htaccess_dir_plan_t;

/* Shared context resolved before plan cache lookup or dirwalk build. */
#define LHT_DW_AOL_RAW_MAX 2048
#define LHT_DW_AOL_MAX_TOKENS 64

typedef struct {
    int allow_override;
    int aol_active;
    char aol_raw[LHT_DW_AOL_RAW_MAX];
    const char *aol_tokens[LHT_DW_AOL_MAX_TOKENS];
    int aol_count;
    uint64_t aol_hash;
    const char *access_filename; /* Points into access_filename_buf or literal ".htaccess" */
    char access_filename_buf[256];
    const char *walk_root; /* Points into doc_root or vhroot_buf */
    char doc_root_buf[4096];
    char vhroot_buf[4096];
    char vhost_id[512];
    const char *doc_root;
    const char *target_dir;
    int skip_all;    /* 1 when AllowOverride None && !aol_active */
    int invalid_dir; /* 1 when target_dir outside walk_root or malformed */
    policy_integrity_cfg_t pcfg;
    uint64_t keyring_gen;
    uint64_t manifest_gen;
    uint64_t trust_ctx_hash;
    uint64_t mod_cfg_gen;
    uint64_t ctx_hash;
    uint64_t key_hash;
} htaccess_dirwalk_ctx_t;

/* Shared dirwalk building blocks (implemented in src/htaccess_dirwalker.c). */
LHT_INTERNAL void htaccess_dirwalk_invalidate_env_cache(void);
LHT_INTERNAL int htaccess_dirwalk_resolve_ctx(lsi_session_t *session, const char *doc_root,
                                              const char *target_dir, htaccess_dirwalk_ctx_t *out,
                                              int *err_out);
LHT_INTERNAL int htaccess_dirwalk_resolve_ctx_ex(lsi_session_t *session, const char *doc_root,
                                                 const char *target_dir,
                                                 const char *pre_resolved_doc_root,
                                                 htaccess_dirwalk_ctx_t *out, int *err_out);
LHT_INTERNAL htaccess_directive_t *
htaccess_dirwalk_build_levels(lsi_session_t *session, const htaccess_dirwalk_ctx_t *ctx,
                              int *err_out, htaccess_walk_trace_t *trace,
                              htaccess_dir_plan_level_t **out_levels, uint32_t *out_level_count,
                              uint8_t *out_is_negative, uint8_t *out_can_cache);

/* Shared (dev,ino)-validated doc_root / vhroot cache + borrowed O_PATH dirfd. */
LHT_INTERNAL int lht_resolve_cached_doc_root(const char *doc_root, int doc_root_len, char *out,
                                             size_t out_cap);
LHT_INTERNAL int lht_resolve_cached_doc_root_fd(const char *doc_root, int doc_root_len,
                                                const char **out_resolved, size_t *out_rlen,
                                                int *out_fd, dev_t *out_res_dev,
                                                ino_t *out_res_ino);
LHT_INTERNAL int lht_resolve_cached_vhroot(const char *vhroot, int vhroot_len, char *out,
                                           size_t out_cap);
LHT_INTERNAL void lht_target_dir_cache_cleanup(void);

/* Public (hidden-visibility) immutable dir_plan_t API. */
LHT_INTERNAL uint64_t htaccess_directive_feature_bit(directive_type_t type);
LHT_INTERNAL uint64_t htaccess_compute_feature_mask(const htaccess_directive_t *head);
LHT_INTERNAL int htaccess_stat_cache_ttl_ms(void);
LHT_INTERNAL int64_t htaccess_plan_monotonic_ms(void);
LHT_INTERNAL uint64_t htaccess_dir_plan_ctx_hash(lsi_session_t *session, const char *doc_root,
                                                 const char *target_dir, int *out_sign_mode,
                                                 int *err_out);

LHT_INTERNAL const htaccess_dir_plan_t *htaccess_dirwalk_plan_get(lsi_session_t *session,
                                                                  const char *doc_root,
                                                                  const char *target_dir,
                                                                  int *err_out);
LHT_INTERNAL const htaccess_dir_plan_t *
htaccess_dirwalk_plan_get_ex(lsi_session_t *session, const char *doc_root, const char *target_dir,
                             const char *pre_resolved_doc_root, int verified_no_symlinks,
                             int *err_out);
LHT_INTERNAL void htaccess_dir_plan_retain(const htaccess_dir_plan_t *plan);
LHT_INTERNAL void htaccess_dir_plan_release(const htaccess_dir_plan_t *plan);

/* Sidecar regex lookup & active-plan stack guard (synchronous hook execution only). */
LHT_INTERNAL const htre_regex_t *htaccess_dir_plan_lookup_regex(const void *plan_ptr, int tag,
                                                                const char *pattern, int flags,
                                                                int *out_compile_failed);
LHT_INTERNAL void htaccess_active_plan_push(const htaccess_dir_plan_t *plan,
                                            const void **out_prev_ctx,
                                            htre_sidecar_lookup_fn *out_prev_fn);
LHT_INTERNAL void htaccess_active_plan_pop(const void *prev_ctx, htre_sidecar_lookup_fn prev_fn);
LHT_INTERNAL const htaccess_dir_plan_t *htaccess_active_plan_current(void);

/* Cache management & teardown. */
LHT_INTERNAL void htaccess_dir_plan_cache_clear(void);
LHT_INTERNAL size_t htaccess_dir_plan_cache_count(void);
LHT_INTERNAL size_t htaccess_dir_plan_cache_bytes(void);

#ifdef HTACCESS_UNIT_TEST
LHT_INTERNAL void htaccess_dir_plan_cache_set_limits_for_test(size_t max_entries, size_t max_bytes);
LHT_INTERNAL uint32_t htaccess_dir_plan_refcount_for_test(const htaccess_dir_plan_t *plan);
LHT_INTERNAL int htaccess_dir_plan_regex_count_for_test(const htaccess_dir_plan_t *plan);
#endif

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* HTACCESS_DIR_PLAN_H */
