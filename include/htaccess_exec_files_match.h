/**
 * htaccess_exec_files_match.h - FilesMatch directive executor
 *
 * Implements execution of FilesMatch directives. When the filename matches
 * the regex pattern, nested directives are executed in original order.
 * When the filename does not match, all nested directives are skipped.
 *
 * Validates: Requirements 9.1, 9.2, 9.3
 */
#ifndef HTACCESS_EXEC_FILES_MATCH_H
#define HTACCESS_EXEC_FILES_MATCH_H

#include "htaccess_directive.h"
#include "htaccess_exec_cache.h"
#include "ls.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    HTACCESS_CACHE_WALK_STATE_ONLY = 0,
    HTACCESS_CACHE_WALK_HDR_CACHE_CONTROL = 1,
    HTACCESS_CACHE_WALK_HDR_LITESPEED = 2,
} htaccess_cache_walk_mode_t;

int htaccess_uri_matches_files_pattern(const char *pattern, const char *uri, int uri_len);
const char *htaccess_extract_filename(const char *uri, int uri_len);
void htaccess_collect_cache_state_active(lsi_session_t *session,
                                         const htaccess_directive_t *directives,
                                         cache_bridge_state_t *out_state);
void htaccess_collect_cache_state_active_uri(lsi_session_t *session,
                                             const htaccess_directive_t *directives,
                                             const char *uri, int uri_len,
                                             cache_bridge_state_t *out_state);
void htaccess_apply_cache_headers_active(lsi_session_t *session,
                                         const htaccess_directive_t *directives,
                                         htaccess_cache_walk_mode_t mode);
int htaccess_response_cache_control_is_private(lsi_session_t *session);
int htaccess_response_cache_control_vetoes_store(lsi_session_t *session,
                                                 const cache_bridge_state_t *active_state);

/**
 * Execute a FilesMatch directive (DIR_FILES_MATCH).
 *
 * Compiles dir->data.files_match.pattern as a PCRE-compatible regex and
 * matches it against the given filename. If the filename matches, iterates
 * dir->data.files_match.children and executes each nested directive
 * (dispatching by type). If no match, skips all children.
 *
 * @param session   LSIAPI session handle.
 * @param dir       Directive with type DIR_FILES_MATCH.
 * @param filename  The filename to match against the regex pattern.
 * @return LSI_OK on success, LSI_ERROR on error (e.g., invalid regex).
 */
int exec_files_match(lsi_session_t *session, const htaccess_directive_t *dir, const char *filename);

/**
 * Check if a filename matches a FilesMatch regex pattern (using cached regex).
 *
 * @param pattern  PCRE-compatible regex pattern.
 * @param filename The filename to match.
 * @return 1 if matched, 0 if not matched, -1 on error.
 */
int fm_regex_matches(const char *pattern, const char *filename);

/**
 * Release thread-local FilesMatch PCRE2 regex cache entries.
 */
void fm_regex_cache_cleanup(void);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* HTACCESS_EXEC_FILES_MATCH_H */
