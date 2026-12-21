/**
 * htaccess_shm.h - Bounded isolated shared memory storage (v4)
 *
 * Dual-mode implementation (OLS native ls_shmhash cross-process + in-memory
 * fallback for unit tests) using 6 isolated tables inside a 4 MB pool:
 *   - b: -> LHTbf4 (2048 slots) BruteForce per-IP counters
 *   - r: -> LHTrl4 (2048 slots) RateLimit per-IP counters
 *   - c: -> LHTbc4 (2048 slots) BotChallenge per-IP challenge/HTTP-fail/robot state
 *   - s: -> LHTsc4 (1024 slots) docroot scope __total inflight concurrency counters
 *   - a: -> LHTal4 (2048 slots) ALTCHA replay cache (expired-only eviction, fail-closed)
 *   - v: -> LHTvb4 (2048 slots) RFC 9421 Web Bot Auth nonce replay cache (expired-only,
 * fail-closed)
 *   - k: -> LHTak4 (1024 slots) EdgeApiKey per-key rate-limit counters (fail-closed if no native
 * SHM)
 */
#ifndef HTACCESS_SHM_H
#define HTACCESS_SHM_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Magic/version marker stamped into every record. Used to detect a shared
 * memory segment written with an incompatible record layout before trusting
 * its contents. */
#define BF_RECORD_MAGIC 0x4C485404u /* "LHT" + version 4 (5 isolated tables) */

#define SHM_INFLIGHT_STALE_SECS 120 /* Stale recovery window if a worker crashes */

/**
 * Shared tracking record for brute force, rate limit, challenge triggers,
 * concurrency scopes, and ALTCHA replay entries.
 */
typedef struct {
    unsigned magic;         /* BF_RECORD_MAGIC — layout/version guard */
    char ip[72];            /* namespaced key ("b:/r:/c:/s:/a:...") */
    int attempt_count;      /* b:/r: attempts; c: challenge_fails */
    time_t first_attempt;   /* attempt_count window start */
    time_t blocked_until;   /* b:/c: block expiry; a: replay expiry */
    int32_t http_fails;     /* c: HTTP 401/403/404 response trigger count */
    time_t http_fail_start; /* c: http_fails window start */
    int32_t inflight;       /* s: docroot scope inflight count (LHTsc4) */
    int32_t robot_hits;     /* c: good-bot window hit count */
    time_t robot_start;     /* c: robot_hits window start */
    time_t last_update;     /* s: inflight stale-recovery timestamp */
} brute_force_record_t;

int shm_init(const char *shm_path, size_t max_records);
brute_force_record_t *shm_get_record(const char *ip);
/* 3-state status-returning lookup:
 *   1  — record found and copied into *out
 *   0  — SHM healthy, record absent
 *  -1  — SHM uninitialized, lock error, or cross-worker SHM unavailable */
int shm_lookup_record(const char *ip, brute_force_record_t *out);
void shm_set_force_require_native_for_test(int require_native);
int shm_update_record(const char *ip, const brute_force_record_t *record);
int shm_atomic_increment(const char *ip, time_t now, brute_force_record_t *out);
int shm_atomic_window_increment(const char *ip, time_t now, int window_secs,
                                brute_force_record_t *out);
/* Atomically increment an EdgeApiKey rate-limit window counter in isolated LHTak4 (k: prefix).
 * Fails closed (-1 -> HTTP 503) in production if native cross-worker SHM is unavailable. */
int shm_atomic_ak_window_increment(const char *key, time_t now, int window_secs,
                                   brute_force_record_t *out);
int shm_set_blocked_until(const char *ip, time_t blocked_until);

/* Atomically read existing record or create a zeroed v4 record without incrementing. */
int shm_get_or_create(const char *key, time_t now, brute_force_record_t *out);

/* Atomically add delta (+1/-1) to docroot scope inflight counter (s: -> LHTsc4).
 * When delta < 0 and key does not exist, returns 0 without creating a negative record.
 * Clamps result >= 0; resets stale inflight if last_update > SHM_INFLIGHT_STALE_SECS. */
int shm_atomic_inflight_add(const char *key, int delta, brute_force_record_t *out);

/* Atomically increment HTTP 401/403/404 error trigger count on c: key (LHTbc4)
 * without disturbing challenge_fails, blocked_until, or robot_hits. */
int shm_atomic_http_fail_inc(const char *key, time_t now, int window_secs,
                             brute_force_record_t *out);

/* Atomically increment good-bot hit counter in a sliding window on c: key (LHTbc4).
 * Returns 1 if within limit (allow), 0 if over limit (challenge), -1 on error. */
int shm_atomic_robot_hit(const char *key, time_t now, int window_secs, int limit,
                         brute_force_record_t *out);

/* Atomically insert an ALTCHA replay entry into isolated LHTal4 (a: prefix).
 * Returns:
 *   0  — newly inserted (valid first-time use)
 *   1  — duplicate unexpired entry already exists (replay rejected)
 *  -1  — all 4 ways hold unexpired entries (fail-closed) or SHM unavailable */
int shm_atomic_replay_insert(const char *key, time_t now, time_t expires);

/* Atomically insert an RFC 9421 Web Bot Auth nonce replay entry into isolated
 * LHTvb4 (v: prefix). Same 0 / 1 / -1 expired-only fail-closed contract as
 * shm_atomic_replay_insert, completely isolated from ALTCHA LHTal4. */
int shm_atomic_vb_replay_insert(const char *key, time_t now, time_t expires);

/* Atomically reset challenge failure/block/http_fail state on c: key after a
 * successful PoW or ALTCHA solve (preserves robot_hits). */
int shm_atomic_clear_challenge_state(const char *key);

int shm_is_native(void);
int shm_cleanup_expired(time_t now);
void shm_destroy(void);

#ifndef LHT_INTERNAL
#if defined(__GNUC__) || defined(__clang__)
#define LHT_INTERNAL __attribute__((visibility("hidden")))
#else
#define LHT_INTERNAL
#endif
#endif

/* Per-boot random 32-byte HMAC key shared via SHM (or inherited across fork)
 * for authenticating loopback dynamic ESI subrequests. Returns 0 on success. */
LHT_INTERNAL int shm_get_esi_hmac_key(uint8_t out[32]);

#ifdef HTACCESS_UNIT_TEST
uint64_t shm_hash_key_for_test(const char *key);
void shm_set_hash_seed_for_test(uint64_t k0, uint64_t k1);
void shm_clear_hash_seed_override_for_test(void);
#endif

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* HTACCESS_SHM_H */
