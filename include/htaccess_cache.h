/**
 * htaccess_cache.h - Per-worker hash table cache for parsed .htaccess files
 *
 * Dual-mode implementation:
 *   1) OLS native ls_hash (when available via dlsym)
 *   2) Built-in djb2 hash table fallback
 *
 * Supports both legacy (mtime, size, inode) lookups and v2.11.0 full
 * nanosecond file identity, trust-context isolation, policy signature metadata,
 * Last-Known-Good (LKG) retrieval, and anti-DoS bad-snapshot negative caching.
 */
#ifndef HTACCESS_CACHE_H
#define HTACCESS_CACHE_H

#ifdef __cplusplus
extern "C" {
#endif

#include "htaccess_directive.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

/** Maximum memory per cache entry in bytes (advisory, not enforced). */
#define CACHE_MAX_ENTRY_BYTES 8192

/** Maximum number of cache entries. */
#define CACHE_MAX_ENTRIES 4096

/** Policy integrity cache entry flags. */
#define HTACCESS_CACHE_FLAG_SIGNED_VERIFIED (1u << 0)
#define HTACCESS_CACHE_FLAG_HAS_SIG_META (1u << 1)
#define HTACCESS_CACHE_FLAG_HAS_BAD_SNAPSHOT (1u << 2)
#define HTACCESS_CACHE_FLAG_HAS_FULL_META (1u << 3)

/** Full nanosecond-precision file identity (used as performance cache key). */
typedef struct {
    dev_t dev;
    ino_t ino;
    off_t size;
    time_t mtime_sec;
    long mtime_nsec;
    time_t ctime_sec;
    long ctime_nsec;
} htaccess_file_meta_t;

/** Trust & cryptographic verification metadata stored alongside a cached AST. */
typedef struct {
    uint64_t trust_ctx_hash;
    uint32_t policy_flags;
    uint64_t sig_version;
    int64_t sig_expires;
    uint64_t keyring_gen;
    uint64_t manifest_gen;
    htaccess_file_meta_t sig_meta;
    uint8_t sig_pubkey_fp[32];
    char sig_kid[33];
} htaccess_cache_policy_meta_t;

/**
 * Cache entry — one per cached .htaccess file.
 * Stored in a singly-linked chain for hash collision resolution.
 */
typedef struct cache_entry {
    char *filepath;                   /* Absolute path (hash key) */
    time_t mtime;                     /* Legacy modification time */
    off_t file_size;                  /* Legacy file size */
    ino_t inode;                      /* Legacy inode/blocks key */
    htaccess_file_meta_t full_meta;   /* Full nanosecond identity of .htaccess */
    htaccess_cache_policy_meta_t pol; /* Signature, trust context & LKG metadata */

    /* Anti-DoS bad-snapshot cache (populated only when LKG fallback is active). */
    htaccess_file_meta_t bad_meta;
    htaccess_file_meta_t bad_sig_meta;
    int bad_has_sig_meta;
    uint64_t bad_keyring_gen;
    uint64_t bad_manifest_gen;
    uint64_t bad_trust_ctx_hash;
    int64_t bad_last_warn_mono_sec;
    int bad_reason;

    htaccess_directive_t
        *directives;                /* Parsed directive list (owned; may be NULL for valid empty) */
    size_t memory_usage;            /* Estimated memory for this entry */
    struct cache_entry *chain_next; /* Next entry in same bucket */
} cache_entry_t;

/**
 * Hash table structure (built-in djb2 fallback mode).
 */
typedef struct {
    cache_entry_t **buckets;
    size_t num_buckets;
    size_t num_entries;
} htaccess_cache_t;

/** Initialise the global per-worker cache. Returns 0 on success, -1 on failure. */
int htaccess_cache_init(size_t initial_buckets);

/** Legacy lookup using (mtime, file_size, inode). Returns 0 on hit, -1 on miss. */
int htaccess_cache_get(const char *filepath, time_t current_mtime, off_t current_size,
                       ino_t current_inode, htaccess_directive_t **out_directives);

/** Legacy insert/replace taking ownership of `directives`. Returns 0 on success, -1 on error. */
int htaccess_cache_put(const char *filepath, time_t mtime, off_t file_size, ino_t inode,
                       htaccess_directive_t *directives);

/**
 * Extended lookup verifying full nanosecond `.htaccess` identity, optional
 * `.sig` identity, and trust-context isolation hash.
 * Returns 0 on exact hit (even when *out_directives is NULL for a verified empty file),
 * or -1 on miss.
 */
int htaccess_cache_lookup_ex(const char *filepath, const htaccess_file_meta_t *meta,
                             const htaccess_file_meta_t *sig_meta, int require_sig_meta,
                             uint64_t trust_ctx_hash, htaccess_directive_t **out_directives,
                             htaccess_cache_policy_meta_t *out_pol);

/**
 * Extended insert/replace taking ownership of `directives` (which may be NULL
 * for a verified empty `.htaccess`), clearing any stale bad-snapshot state.
 */
int htaccess_cache_put_ex(const char *filepath, const htaccess_file_meta_t *meta,
                          const htaccess_cache_policy_meta_t *pol,
                          htaccess_directive_t *directives);

/**
 * Peek the Last-Known-Good cached policy for `filepath` matching `trust_ctx_hash`,
 * ignoring current on-disk metadata mismatch.
 * Caller MUST still validate expiration, active pubkey fingerprint, and manifest
 * min_version before serving the returned directives!
 * Returns 0 if a matching LKG entry exists, -1 otherwise.
 */
int htaccess_cache_peek_lkg(const char *filepath, uint64_t trust_ctx_hash,
                            htaccess_directive_t **out_directives,
                            htaccess_cache_policy_meta_t *out_pol);

/**
 * Check whether the current failing on-disk snapshot matches a previously
 * recorded bad snapshot for this LKG entry (prevents repeated Ed25519 CPU DoS).
 * If matched, sets `*out_should_warn = 1` at most once per `warn_cooldown_sec`
 * (measured via CLOCK_MONOTONIC) and returns 1; returns 0 if re-verification is needed.
 */
int htaccess_cache_match_bad_snapshot(const char *filepath, uint64_t trust_ctx_hash,
                                      const htaccess_file_meta_t *bad_meta,
                                      const htaccess_file_meta_t *bad_sig_meta, int has_sig_meta,
                                      uint64_t keyring_gen, uint64_t manifest_gen,
                                      int64_t now_mono_sec, int64_t warn_cooldown_sec,
                                      int *out_should_warn);

/**
 * Record a bad on-disk snapshot on an existing LKG entry without disturbing
 * its verified directives or verified file metadata.
 */
void htaccess_cache_record_bad_snapshot(const char *filepath, uint64_t trust_ctx_hash,
                                        const htaccess_file_meta_t *bad_meta,
                                        const htaccess_file_meta_t *bad_sig_meta, int has_sig_meta,
                                        uint64_t keyring_gen, uint64_t manifest_gen,
                                        int64_t now_mono_sec, int bad_reason);

/** Destroy the global cache, freeing all entries and the table itself. */
void htaccess_cache_destroy(void);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* HTACCESS_CACHE_H */
