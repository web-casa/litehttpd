/**
 * htaccess_exec_edge_auth.h — Native Edge Auth executor (API Key + JWT EdDSA/HS256)
 *
 * Enforces DIR_EDGE_API_KEY, DIR_EDGE_API_KEY_HEADER, and DIR_EDGE_JWT_VERIFY
 * with parent->child merge, Off reset, container scoping (<Files>, <FilesMatch>,
 * <Limit>, <LimitExcept>, <If>), fail-closed SHM_TBL_AK rate limiting, CL10
 * metrics, spoofed header stripping, and shared-cache isolation.
 */
#ifndef HTACCESS_EXEC_EDGE_AUTH_H
#define HTACCESS_EXEC_EDGE_AUTH_H

#include "htaccess_directive.h"
#include "htaccess_req_ctx.h"
#include "ls.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LHT_EDGE_AUTH_MAX_API_KEYS 64u
#define LHT_EDGE_AUTH_MAX_JWT_RULES 8u
#define LHT_EDGE_AUTH_MAX_CRED_LEN 8192u
#define LHT_EDGE_AUTH_MAX_KEY_FILE_BYTES 4096u

/**
 * Returns non-zero if any EdgeAuth directive appears anywhere in the tree.
 */
int edge_auth_tree_has_any(const htaccess_directive_t *directives);

/**
 * Returns non-zero if any <If>/<ElseIf>/<Else> block contains EdgeAuth directives.
 */
int edge_auth_tree_has_if_block(const htaccess_directive_t *directives);

/**
 * Strip any client-spoofed X-LiteHTTPD-EdgeAuth-* request headers.
 * Returns 0 on success, -1 on failure/truncation (caller MUST fail closed).
 */
int edge_auth_strip_spoofed_headers(lsi_session_t *session);

/**
 * Enforce shared-cache isolation response headers (Cache-Control: private, no-store,
 * X-LiteSpeed-Cache-Control: no-cache, Vary covering Authorization/X-API-Key and any
 * custom EdgeAuth credential headers).
 */
int edge_auth_apply_resp_isolation(lsi_session_t *session, const htaccess_req_ctx_t *rctx);

/**
 * Evaluate and enforce Edge Auth rules on `session`.
 * Returns LSI_OK (0) when allowed (or inactive), LSI_ERROR (-1) when denied/rate-limited/
 * fail-closed (status and response headers already set; caller must end_resp + LSI_DENY).
 */
int exec_edge_auth(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                   const htaccess_directive_t *directives, const char *uri, int uri_len,
                   const char *decoded_uri, int decoded_len, const char *http_method,
                   const char *scope_path, int eval_if);

#ifdef __cplusplus
}
#endif

#endif /* HTACCESS_EXEC_EDGE_AUTH_H */
