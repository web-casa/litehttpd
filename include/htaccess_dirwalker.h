/**
 * htaccess_dirwalker.h - Directory hierarchy traversal for OLS .htaccess module
 *
 * Walks from the document root to the target directory, collecting and
 * merging .htaccess directives at each level. Child directory directives
 * of the same type override parent directory directives.
 *
 * Validates: Requirements 13.1, 13.2, 13.3
 */
#ifndef HTACCESS_DIRWALKER_H
#define HTACCESS_DIRWALKER_H

#ifdef __cplusplus
extern "C" {
#endif

#include "htaccess_directive.h"
#include "ls.h"

#ifndef LHT_INTERNAL
#if defined(__GNUC__) || defined(__clang__)
#define LHT_INTERNAL __attribute__((visibility("hidden")))
#else
#define LHT_INTERNAL
#endif
#endif

#define HTACCESS_TRACE_MAX_WALKED 64
#define HTACCESS_TRACE_MAX_EVENTS 256

/**
 * Record of one .htaccess file checked during dirwalk (for litehttpd-explain).
 */
typedef struct {
    char path[256];
    int exists;
    int directive_count;
    char sig_status[16]; /* "off", "verified", "failed", "lkg", "missing" */
    char sig_kid[33];
    uint64_t sig_version;
    int parse_errors;
} htaccess_trace_walked_t;

/**
 * Record of a directive blocked by AllowOverride/AllowOverrideList or shadowed
 * by a child .htaccess during dirwalk merge (for litehttpd-explain).
 */
typedef struct {
    char file[256];
    int line_number;
    char directive[64];
    char reason[128];
} htaccess_trace_event_t;

/**
 * Optional caller-owned trace buffer passed to htaccess_dirwalk_traced().
 * Production request paths pass NULL with zero overhead.
 */
typedef struct {
    htaccess_trace_walked_t walked[HTACCESS_TRACE_MAX_WALKED];
    int walked_count;
    htaccess_trace_event_t blocked[HTACCESS_TRACE_MAX_EVENTS];
    int blocked_count;
    htaccess_trace_event_t shadowed[HTACCESS_TRACE_MAX_EVENTS];
    int shadowed_count;
    int effective_allow_override;
    int allow_override_list_active;
} htaccess_walk_trace_t;

/**
 * Collect and merge .htaccess directives from doc_root to target_dir.
 *
 * Traverses each directory level from doc_root down to target_dir.
 * At each level, constructs the .htaccess file path and checks the cache.
 * If cached, uses the cached directives; if not, attempts to read and
 * parse the file (stat failure is silently skipped).
 *
 * Merge semantics: walk from root to target (parent first, child last).
 * For each directive type, the LAST occurrence wins (child overrides parent).
 * Non-overlapping directive types from different levels are all preserved.
 *
 * @param session     LSIAPI session handle (may be NULL in tests).
 * @param doc_root    Document root path (e.g. "/var/www/html").
 * @param target_dir  Target directory path (must start with doc_root).
 * @return Merged directive linked list (caller must free with
 *         htaccess_directives_free()), or NULL if no directives found.
 */
htaccess_directive_t *htaccess_dirwalk(lsi_session_t *session, const char *doc_root,
                                       const char *target_dir);

/**
 * Extended dirwalk distinguishing "no .htaccess files" (*err_out == 0, NULL)
 * from fatal read/security/OOM errors (*err_out != 0, NULL -> caller fails closed).
 */
htaccess_directive_t *htaccess_dirwalk_ex(lsi_session_t *session, const char *doc_root,
                                          const char *target_dir, int *err_out);

/**
 * Traced dirwalk used by litehttpd-explain; populates optional trace struct
 * (walked files, blocked directives, shadowed directives) without duplicating
 * AllowOverride/AllowOverrideList/merge logic.
 */
htaccess_directive_t *htaccess_dirwalk_traced(lsi_session_t *session, const char *doc_root,
                                              const char *target_dir, int *err_out,
                                              htaccess_walk_trace_t *trace);

/**
 * Evaluate whether an Apache/LiteSpeed module identifier is supported by LiteHTTPD
 * for <IfModule [!]name> container evaluation.
 */
int htaccess_ifmodule_is_supported(const char *raw_name);

/**
 * Deep-copy a directive linked list including nested containers and expressions.
 * Internal helper shared by module config snapshotting and dirwalk merging.
 */
LHT_INTERNAL htaccess_directive_t *htaccess_directives_clone(const htaccess_directive_t *src);

#ifdef HTACCESS_UNIT_TEST
/**
 * Test seam exposing the direct open/fstat/parse path (bypassing pre-cache
 * lstat) so unit tests can exercise post-lstat FIFO replacement races safely.
 */
htaccess_directive_t *htaccess_dirwalker_test_read_and_cache(const char *htaccess_path,
                                                             int *owned_out, int *fatal_err_out);
#endif

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* HTACCESS_DIRWALKER_H */
