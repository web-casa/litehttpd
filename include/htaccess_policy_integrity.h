/**
 * htaccess_policy_integrity.h — Process-level Ed25519 policy signing, read-only
 * keyring/manifest hot-reloader, and trust-context helpers.
 *
 * Security invariant: all enablement, keyring, manifest, domain, and
 * OnPolicyError knobs are read from trusted server/process environment — NEVER
 * from `.htaccess` directives.
 */
#ifndef HTACCESS_POLICY_INTEGRITY_H
#define HTACCESS_POLICY_INTEGRITY_H

#include "htaccess_cache.h"
#include "litehttpd_rs.h"
#include "ls.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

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

#define LHT_POLICY_DEFAULT_PUBKEY_FILE "/etc/litehttpd/policy-pubkeys.txt"
#define LHT_POLICY_WARN_COOLDOWN_SEC 60

typedef enum {
    POLICY_SIGN_OFF = 0,
    POLICY_SIGN_VERIFY = 1,
    POLICY_SIGN_ENFORCE_ROOT = 2,
    POLICY_SIGN_INVALID = -1,
} policy_signing_mode_t;

typedef enum {
    POLICY_ERR_DEFAULT = 0, /* Unset: legacy tolerant if sign=off; fail-closed if sign!=off */
    POLICY_ERR_FAIL_CLOSED = 1,
    POLICY_ERR_LAST_KNOWN_GOOD = 2,
    POLICY_ERR_INVALID = -1,
} policy_error_mode_t;

typedef struct {
    policy_signing_mode_t sign_mode;
    policy_error_mode_t error_mode;
    int strict_unknown;
    int has_manifest;
    int64_t clock_skew_sec;
    char domain[LHT_POLICY_DOMAIN_MAX + 1];
    char pubkey_file[512];
    char manifest_file[512];
} policy_integrity_cfg_t;

/** Populate `htaccess_file_meta_t` from a `struct stat`. */
void policy_meta_from_stat(const struct stat *st, htaccess_file_meta_t *out);

/** Compare two `htaccess_file_meta_t` snapshots for exact equality. */
int policy_meta_equal(const htaccess_file_meta_t *a, const htaccess_file_meta_t *b);

/** Return monotonic clock seconds (immune to wall-clock jumps). */
int64_t policy_monotonic_secs(void);

/**
 * Traverse `path` component-by-component from "/" with `O_NOFOLLOW | O_NONBLOCK`,
 * verifying root ownership (or CLI/test owner) and forbidding group/world-writable
 * modes on every ancestor directory and on the opened regular file.
 * Sets `*out_enoent = 1` ONLY when all walked ancestor directories were valid and
 * `openat` failed with `ENOENT` (missing file/dir, NOT symlink `ELOOP` or `EPERM`).
 */
int policy_open_trusted_file_nofollow(const char *path, struct stat *out_st, int *out_enoent);

/**
 * Read an already-validated fd (`policy_open_trusted_file_nofollow`) up to
 * `max_bytes` and confirm post-read `fstat` identity + exact byte length.
 * Always consumes and closes `fd`.
 */
int policy_read_opened_trusted_fd(int fd, const struct stat *st_before, size_t max_bytes,
                                  uint8_t **out_buf, size_t *out_len,
                                  htaccess_file_meta_t *out_meta);

/**
 * Parse policy signing mode string (`off|0`, `verify|on|1|warn`,
 * `enforce|enforce-root`). Returns 0 on success, -1 on invalid value.
 */
LHT_INTERNAL int policy_integrity_parse_sign_mode(const char *val, policy_signing_mode_t *out_mode);

/**
 * Load trusted process/vhost policy integrity configuration.
 * Returns 0 on valid config, -1 on any malformed/unknown setting (caller MUST fail closed).
 */
int policy_integrity_load_cfg(lsi_session_t *session, policy_integrity_cfg_t *out);

/**
 * Synchronize trusted keyring (and optional manifest) from disk using
 * metadata change detection (`lstat` < 1us when unchanged).
 *
 * Security rule: if either trust root is missing, unreadable, symlinked,
 * insecurely writable, or fails all-or-nothing parsing, clears active state
 * and returns -1 (ALWAYS fail closed — never masks revocation with a stale ring).
 */
int policy_integrity_sync_trust_roots(const policy_integrity_cfg_t *cfg, uint64_t *out_keyring_gen,
                                      uint64_t *out_manifest_gen);

/**
 * Look up `(domain, scope)` in the active manifest.
 * Returns 1 if found (populating `*out_min_version` and `*out_required`), 0 if absent.
 */
int policy_integrity_manifest_lookup(const char *domain, const char *scope,
                                     uint64_t *out_min_version, int *out_required);

/**
 * Returns 1 iff `pubkey_fp` is present in the currently active keyring
 * (constant-time comparison across all active keys), 0 otherwise.
 */
int policy_integrity_pubkey_fp_active(const uint8_t pubkey_fp[32]);

/**
 * Verify a cached/LKG policy's ongoing validity against current time, active
 * keyring fingerprint, and active manifest min_version.
 * Returns 1 if still valid, 0 if expired/revoked/below min_version/clock-invalid.
 */
int policy_integrity_entry_still_valid(const policy_integrity_cfg_t *cfg, const char *scope,
                                       const htaccess_cache_policy_meta_t *pol, int64_t now_unix);

/**
 * Read `<sig_filename>` from `dirfd` safely (`O_NOFOLLOW | O_NONBLOCK`, fstat
 * S_ISREG, non-world-writable, post-read fstat match) and verify the Ed25519
 * signature binding `(domain, scope, version, sha256(htaccess_bytes), expires)`
 * plus manifest `min_version`.
 *
 * Returns 0 on verified success, -1 on any read/verify/manifest failure.
 */
int policy_integrity_verify_in_dir(const policy_integrity_cfg_t *cfg, int dirfd,
                                   const char *sig_filename, const char *scope,
                                   const uint8_t *htaccess_bytes, size_t htaccess_len,
                                   int64_t now_unix, htaccess_file_meta_t *out_sig_meta,
                                   lht_policy_verify_out_t *out_vout);

/**
 * Compute canonical normalized `scope` (e.g. "/.htaccess", "/admin/.htaccess")
 * relative to `walk_root`. Returns 0 on success, -1 on invalid path.
 */
int policy_integrity_compute_scope(const char *walk_root, const char *htaccess_path,
                                   char *out_scope, size_t out_cap);

/**
 * Compute 64-bit trust-context isolation hash combining
 * `(domain, walk_root, access_filename)` so multi-vhost shared paths never
 * cross-reuse cryptographic verification or LKG decisions.
 */
uint64_t policy_integrity_trust_ctx_hash(const char *domain, const char *walk_root,
                                         const char *access_filename);

/** Human-readable reason string for `LHT_PSIG_ERR_*`. */
const char *policy_integrity_reason_str(int reason_code);

/**
 * Enable unprivileged same-UID trust-root ownership ONLY inside the standalone
 * offline CLI simulator (`litehttpd-explain`). Never called by `litehttpd_htaccess.so`.
 */
void policy_integrity_set_cli_nonroot_ok(int allow);

/** Reset cached keyring & manifest state (used by unit tests). */
void policy_integrity_reset_for_test(void);

/** Invalidate cached process-level policy env configuration. */
LHT_INTERNAL void policy_integrity_invalidate_env_cache(void);

#ifdef HTACCESS_UNIT_TEST
/** Force strict production uid-0-only trust-root enforcement inside non-root unit tests. */
void policy_integrity_test_force_prod_owner_check(int force_prod);
#endif

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* HTACCESS_POLICY_INTEGRITY_H */
