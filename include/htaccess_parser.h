/**
 * htaccess_parser.h - .htaccess file parser for OLS .htaccess module
 *
 * Parses .htaccess file content into a linked list of htaccess_directive_t
 * nodes. Provides both legacy tolerant htaccess_parse() and structured
 * diagnostic htaccess_parse_ex() for OnPolicyError / Last-Known-Good.
 */
#ifndef HTACCESS_PARSER_H
#define HTACCESS_PARSER_H

#include "htaccess_directive.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    HTACCESS_PARSE_OK = 0, /* Parsed cleanly (*out_dirs may be NULL for empty/comment file) */
    HTACCESS_PARSE_ERR_SYNTAX = 1, /* Structural or recognized-directive syntax hard error */
    HTACCESS_PARSE_ERR_OOM = 2,    /* Heap allocation failure (always fail closed) */
} htaccess_parse_status_t;

typedef struct {
    int hard_errors;
    int unknown_directives;
    int first_error_line;
    char first_error_msg[128];
} htaccess_parse_diag_t;

/**
 * Extended .htaccess parser returning explicit status and structured diagnostics.
 *
 * Distinguishes:
 *   - valid empty/comment-only files (HTACCESS_PARSE_OK, *out_dirs == NULL)
 *   - structural or known-directive syntax errors (hard_errors > 0 -> HTACCESS_PARSE_ERR_SYNTAX)
 *   - unrecognized third-party directives (unknown_directives > 0, does not fail unless strict)
 *   - out-of-memory failures (HTACCESS_PARSE_ERR_OOM, *out_dirs == NULL)
 *
 * On HTACCESS_PARSE_ERR_SYNTAX, *out_dirs still receives any partial parsed list
 * so legacy callers (htaccess_parse()) preserve 100% backward-compatible behavior;
 * strict/OnPolicyError callers MUST free *out_dirs and reject or fall back to LKG.
 */
htaccess_parse_status_t htaccess_parse_ex(const char *content, size_t len, const char *filepath,
                                          htaccess_directive_t **out_dirs,
                                          htaccess_parse_diag_t *diag);

/**
 * Legacy wrapper around htaccess_parse_ex() returning the directive linked list.
 * Caller must free with htaccess_directives_free().
 */
htaccess_directive_t *htaccess_parse(const char *content, size_t len, const char *filepath);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* HTACCESS_PARSER_H */
