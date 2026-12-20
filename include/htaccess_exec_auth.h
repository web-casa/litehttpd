/**
 * htaccess_exec_auth.h - AuthType Basic executor
 *
 * Collects AuthType, AuthName, AuthUserFile, Require valid-user from
 * the directive list and validates the Authorization header.
 *
 * Validates: Requirements 10.1-10.9
 */
#ifndef HTACCESS_EXEC_AUTH_H
#define HTACCESS_EXEC_AUTH_H

#include "htaccess_directive.h"
#include "ls.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Effective HTTP Basic auth configuration (inheritable from parent scope
 * into <Files>, <FilesMatch>, <Limit>, <LimitExcept>, <If>).
 */
typedef struct {
    const char *auth_type;       /* e.g. "Basic" */
    const char *auth_name;       /* realm for WWW-Authenticate */
    const char *auth_user_file;  /* path to htpasswd file */
    const char *auth_group_file; /* path to AuthGroupFile */
} auth_cfg_t;

/**
 * Outcome of verifying HTTP Basic credentials without emitting a response.
 */
typedef enum {
    AUTH_STATUS_NONE = 0,       /* No Authorization header or malformed Basic */
    AUTH_STATUS_OK = 1,         /* Valid credentials verified */
    AUTH_STATUS_INVALID = 2,    /* Credentials supplied, user/pass mismatch */
    AUTH_STATUS_CONFIG_ERR = 3, /* AuthType Basic but AuthUserFile missing/invalid */
} auth_status_t;

/**
 * Outcome of evaluating AuthGroupFile membership for an authenticated user.
 */
typedef enum {
    AUTH_GROUP_DENIED = 0,     /* User not in any requested group */
    AUTH_GROUP_MATCH = 1,      /* User found in at least one requested group */
    AUTH_GROUP_CONFIG_ERR = 2, /* AuthGroupFile missing/unreadable/out-of-bounds/oversized */
} auth_group_result_t;

/**
 * Collect AuthType/AuthName/AuthUserFile/AuthGroupFile from directives,
 * inheriting unset fields from parent_cfg (may be NULL).
 */
void auth_collect_config(const htaccess_directive_t *directives, const auth_cfg_t *parent_cfg,
                         auth_cfg_t *out);

/**
 * Verify HTTP Basic credentials against cfg without setting HTTP status.
 * On AUTH_STATUS_OK, copies the authenticated username into user_buf (if non-NULL).
 */
auth_status_t auth_verify_credentials(lsi_session_t *session, const auth_cfg_t *cfg, char *user_buf,
                                      size_t user_buf_cap);

/**
 * Check whether an already-authenticated user belongs to at least one group
 * listed in whitespace-separated group_list using cfg->auth_group_file.
 */
auth_group_result_t auth_user_in_groups(lsi_session_t *session, const auth_cfg_t *cfg,
                                        const char *user, const char *group_list);

/**
 * Clear the per-worker AuthGroupFile cache.
 */
void auth_group_cache_clear(void);

/**
 * Send HTTP 401 Unauthorized + WWW-Authenticate challenge header.
 */
void auth_send_challenge(lsi_session_t *session, const auth_cfg_t *cfg);

/**
 * Check whether username appears in a whitespace-separated username list.
 */
int auth_username_in_list(const char *user, const char *list);

/**
 * Execute HTTP Basic authentication.
 *
 * @param session     LSIAPI session handle.
 * @param directives  Head of the directive linked list.
 * @return LSI_OK if auth passes or not required, LSI_ERROR if 401/403/500.
 */
int exec_auth_basic(lsi_session_t *session, const htaccess_directive_t *directives);

/**
 * Pre-validate Basic auth credentials without sending 401 challenge.
 * Used to pass auth state into RequireAny/RequireAll evaluation.
 *
 * @param session     LSIAPI session handle.
 * @param directives  Head of the directive linked list.
 * @return 1 if valid credentials provided, 0 if not (no 401 sent).
 */
int check_auth_credentials(lsi_session_t *session, const htaccess_directive_t *directives);

/**
 * Check a password against an htpasswd hash.
 * Supports: crypt/SHA-256/SHA-512/bcrypt ($2y$/$2b$), Apache MD5 ($apr1$),
 * and Apache SHA-1 ({SHA}).
 *
 * @param hash      The hash string from htpasswd file.
 * @param password  The plaintext password to check.
 * @return 1 if match, 0 if no match, -1 on error.
 */
int htpasswd_check(const char *hash, const char *password);

/**
 * Return the active maximum allowed bcrypt cost factor (default 12;
 * overridden via LITEHTTPD_MAX_BCRYPT_COST clamped to [4, 16]).
 */
int auth_get_max_bcrypt_cost(void);

/**
 * Clear the per-worker positive AuthType Basic verification cache and reset
 * its hit/miss counters.
 */
void auth_cache_clear(void);

/**
 * Read per-worker positive AuthType Basic cache hit/miss counters.
 */
void auth_cache_get_stats(uint64_t *hits, uint64_t *misses);

/**
 * Open a secret file strictly outside doc_root, confined to allowed secret roots
 * (standard /usr/local/lsws/conf/vhosts, /etc/litehttpd, and process-level
 * LITEHTTPD_AUTH_ALLOWED_DIRS). Enforces O_NOFOLLOW component traversal, S_ISREG,
 * non-empty size <= max_bytes, rejects world-readable (0004) and world-writable
 * (0002) modes, and verifies /proc/self/fd containment after open.
 * Returns fd >= 0 on success (caller closes), or -1 on error/rejection.
 */
int auth_open_confined_secret_file(lsi_session_t *session, const char *path, const char *label,
                                   size_t max_bytes, struct stat *out_st);

#ifdef HTACCESS_UNIT_TEST
/** Advance the auth cache monotonic clock offset (unit tests only). */
void auth_cache_advance_clock_for_test(int64_t delta_sec);
#endif

#ifdef __cplusplus
}
#endif

#endif /* HTACCESS_EXEC_AUTH_H */
