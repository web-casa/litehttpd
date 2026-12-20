/**
 * htaccess_metrics.h — Lock-free Master-mmap shared-memory security metrics page.
 *
 * Security & Concurrency Architecture (Scheme A1 + Master-mmap):
 *  - Created/opened in OLS master init_module() BEFORE fork() with 0640
 *    root:<worker_group> permissions (disk-level read-only to workers & group).
 *  - Master establishes a 4 KB MAP_SHARED mapping and IMMEDIATELY calls
 *    close(fd) before fork(). Workers inherit the writable mapping with ZERO
 *    writable fd and ZERO disk write permission — eliminating ftruncate SIGBUS
 *    and same-group file tampering.
 *  - Hot-path increments compile to single relaxed atomic fetch-add (~2 ns) on
 *    cacheline-partitioned (_Alignas(64)) 64-bit counters.
 *  - Read externally via safe O_RDONLY|O_NOFOLLOW|O_NONBLOCK double-read in
 *    litehttpd-firewalld (firewalld/src/metrics.rs).
 */
#ifndef HTACCESS_METRICS_H
#define HTACCESS_METRICS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#define LHT_METRICS_ALIGNAS(n) alignas(n)
#else
#define LHT_METRICS_ALIGNAS(n) _Alignas(n)
#endif

#define LHT_METRICS_MAGIC 0x4C48544Du /* "LHTM" */
#define LHT_METRICS_VERSION 1u
#define LHT_METRICS_STRUCT_SIZE 4096u
#define LHT_METRICS_DEFAULT_PATH "/run/litehttpd/metrics.shm"
/* Header feature_flags bitmask (offset 24..28 in Cacheline 0).
 * v2.7.0 pages have feature_flags == 0; v2.8.0+ advertises LHT_METRICS_FEAT_CL6
 * after zero-initializing Cacheline 6 (bytes 384..448); v2.11.0+ advertises
 * LHT_METRICS_FEAT_CL7 after zero-initializing Cacheline 7 (bytes 448..512);
 * v3.0.0+ advertises LHT_METRICS_FEAT_CL9 after zero-initializing Cacheline 9
 * (bytes 576..640); v3.4.0+ advertises LHT_METRICS_FEAT_CL10 after
 * zero-initializing Cacheline 10 (bytes 640..704). */
#define LHT_METRICS_FEAT_CL6 (1u << 0)
#define LHT_METRICS_FEAT_CL7 (1u << 1)
#define LHT_METRICS_FEAT_CL8 (1u << 2)
#define LHT_METRICS_FEAT_CL9 (1u << 3)
#define LHT_METRICS_FEAT_CL10 (1u << 4)

typedef struct {
    /* Cacheline 0 (0..64): Header (written only in master init_module before fork) */
    LHT_METRICS_ALIGNAS(64) uint32_t magic;
    uint32_t version;
    uint32_t struct_size;
    uint32_t generation;
    uint64_t started_at;
    uint32_t feature_flags;
    uint8_t _pad0[36];

    /* Cacheline 1 (64..128): Hot request & .htaccess cache counters */
    LHT_METRICS_ALIGNAS(64) uint64_t requests_total;
    uint64_t htaccess_evals_total;
    uint64_t htaccess_cache_hits_total;
    uint64_t htaccess_cache_misses_total;
    uint64_t _pad1[4];

    /* Cacheline 2 (128..192): BotChallenge 5D triggers & actions */
    LHT_METRICS_ALIGNAS(64) uint64_t bc_triggered_total;
    uint64_t bc_trigger_rate_total;
    uint64_t bc_trigger_bruteforce_total;
    uint64_t bc_trigger_conn_total;
    uint64_t bc_trigger_error_total;
    uint64_t bc_trigger_preset_total;
    uint64_t bc_denied_total;
    uint64_t bc_fw_escalations_total;

    /* Cacheline 3 (192..256): Builtin PoW & ALTCHA verification outcomes */
    LHT_METRICS_ALIGNAS(64) uint64_t pow_issued_total;
    uint64_t pow_passed_total;
    uint64_t pow_failed_total;
    uint64_t altcha_issued_total;
    uint64_t altcha_passed_total;
    uint64_t altcha_failed_total;
    uint64_t altcha_replay_total;
    uint64_t bc_fail_closed_total;

    /* Cacheline 4 (256..320): RateLimit & BruteForce counters */
    LHT_METRICS_ALIGNAS(64) uint64_t ratelimit_allowed_total;
    uint64_t ratelimit_blocked_total;
    uint64_t ratelimit_fw_escalations_total;
    uint64_t bruteforce_failures_total;
    uint64_t bruteforce_blocked_total;
    uint64_t bruteforce_fw_escalations_total;
    uint64_t _pad4[2];

    /* Cacheline 5 (320..384): Auth/ACL & ESI counters */
    LHT_METRICS_ALIGNAS(64) uint64_t auth_passed_total;
    uint64_t auth_denied_total;
    uint64_t esi_responses_total;
    uint64_t esi_includes_static_total;
    uint64_t esi_includes_dynamic_total;
    uint64_t esi_includes_failed_total;
    uint64_t _pad5[2];

    /* Cacheline 6 (384..448): v2.8.0 extended operational & saturation counters
     * (valid when feature_flags & LHT_METRICS_FEAT_CL6 is set). */
    LHT_METRICS_ALIGNAS(64) uint64_t auth_cache_hits_total;
    uint64_t auth_cache_misses_total;
    uint64_t firewalld_notify_errors_total;
    uint64_t altcha_table_saturated_total;
    uint64_t esi_includes_chunked_total;
    uint64_t _pad6[3];

    /* Cacheline 7 (448..512): v2.11.0 policy integrity & AIPolicy counters
     * (valid when feature_flags & LHT_METRICS_FEAT_CL7 is set). */
    LHT_METRICS_ALIGNAS(64) uint64_t policy_sig_verified_total;
    uint64_t policy_sig_failed_total;
    uint64_t policy_parse_errors_total;
    uint64_t policy_lkg_fallback_total;
    uint64_t ai_policy_allowed_total;
    uint64_t ai_policy_denied_total;
    uint64_t ai_policy_payment_total;
    uint64_t ai_policy_challenged_total;

    /* Cacheline 8 (512..576): v2.12.0 Verified Bot Auth & BOT_SCORE counters
     * (valid when feature_flags & LHT_METRICS_FEAT_CL8 is set). */
    LHT_METRICS_ALIGNAS(64) uint64_t verified_bot_rfc9421_total;
    uint64_t verified_bot_cidr_total;
    uint64_t verified_bot_spoofed_total;
    uint64_t verified_bot_sig_failed_total;
    uint64_t verified_bot_replay_blocked_total;
    uint64_t bot_score_high_total;
    uint64_t _pad8[2];

    /* Cacheline 9 (576..640): v3.0.0 cross-process policy_epoch & dir-plan/stat cache counters
     * (valid when feature_flags & LHT_METRICS_FEAT_CL9 is set). */
    LHT_METRICS_ALIGNAS(64) uint64_t policy_epoch;
    uint64_t dir_plan_hits_total;
    uint64_t stat_cache_hits_total;
    uint64_t stat_cache_neg_hits_total;
    uint64_t _pad9[4];

    /* Cacheline 10 (640..704): v3.4.0 Edge Auth (API Key + JWT) counters
     * (valid when feature_flags & LHT_METRICS_FEAT_CL10 is set). */
    LHT_METRICS_ALIGNAS(64) uint64_t edge_auth_pass;
    uint64_t edge_auth_deny;
    uint64_t edge_auth_ratelimit;
    uint64_t _pad10[5];

    /* Reserved tail (704..4096) for backward-compatible v1 extensions */
    uint8_t _reserved[LHT_METRICS_STRUCT_SIZE - 704u];
} lht_metrics_shm_t;

/* Always non-NULL (defaults to process-local atomic page until master init_module()
 * maps the shared page BEFORE OLS forks worker processes). Exported directly so
 * LHT_METRICS_INC compiles to a 2-instruction (~2 ns) relaxed atomic add without
 * a cross-TU function call. */
extern lht_metrics_shm_t *g_lht_metrics_ptr;

static inline lht_metrics_shm_t *lht_metrics_get(void)
{
    return g_lht_metrics_ptr;
}

/* Hot-path relaxed atomic counter increment (~2 ns, zero locks/syscalls). */
#define LHT_METRICS_INC(field)                                                                     \
    ((void)__atomic_fetch_add(&lht_metrics_get()->field, (uint64_t)1, __ATOMIC_RELAXED))

#define LHT_METRICS_LOAD(field) (__atomic_load_n(&lht_metrics_get()->field, __ATOMIC_RELAXED))

/* Cross-process atomic policy epoch (Cacheline 9, ACQUIRE / ACQ_REL). */
static inline uint64_t lht_metrics_policy_epoch_load(void)
{
    return __atomic_load_n(&lht_metrics_get()->policy_epoch, __ATOMIC_ACQUIRE);
}

static inline uint64_t lht_metrics_policy_epoch_bump(void)
{
    return __atomic_fetch_add(&lht_metrics_get()->policy_epoch, (uint64_t)1, __ATOMIC_ACQ_REL) +
           (uint64_t)1;
}

/* Called once from mod_htaccess_init() in OLS root master BEFORE worker fork().
 * Returns 0 if file-backed MAP_SHARED page is active, -1 if degraded to process-local. */
int lht_metrics_init_master(void);

/* Returns 1 if file-backed shared metrics page is active, 0 if process-local fallback. */
int lht_metrics_is_shared(void);

/* Returns effective configured metrics path (env LITEHTTPD_METRICS_PATH or default). */
const char *lht_metrics_path(void);

/* Unit-test helper: munmap shared mapping (if any) and zero/reset process-local fallback. */
void lht_metrics_reset_for_test(void);

#ifdef __cplusplus
}
#endif

#endif /* HTACCESS_METRICS_H */
