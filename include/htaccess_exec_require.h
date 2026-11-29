/**
 * htaccess_exec_require.h - Apache 2.4 Require access control executor
 *
 * Evaluates Require all granted/denied, Require ip, Require not ip,
 * RequireAny (OR), and RequireAll (AND) container blocks.
 *
 * When Require directives coexist with Order/Allow/Deny, Require takes
 * precedence (Apache 2.4 semantics).
 *
 * Validates: Requirements 8.1-8.8
 */
#ifndef HTACCESS_EXEC_REQUIRE_H
#define HTACCESS_EXEC_REQUIRE_H

#include "htaccess_directive.h"
#include "htaccess_exec_auth.h"
#include "ls.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Unified Apache 2.4 3-state Require + Basic Auth evaluator.
 *
 * Evaluates all Require* directives and nested <RequireAny>/<RequireAll>
 * containers in a single pass, inheriting AuthType/AuthName/AuthUserFile from
 * parent_auth_cfg (may be NULL) when evaluating container children (<Files>,
 * <FilesMatch>, <Limit>, <LimitExcept>, <If>).
 *
 * On denial, sets the appropriate HTTP status (401 + WWW-Authenticate, 403,
 * or 500 on AuthUserFile config error) and returns LSI_ERROR.
 * Sets *auth_failed_out = 1 when the denial was a 401 auth failure (so the
 * caller can count it toward BruteForceProtection).
 *
 * @return LSI_OK if access granted (or no Require directives present),
 *         LSI_ERROR if denied.
 */
int exec_require_with_auth(lsi_session_t *session, const htaccess_directive_t *directives,
                           const char *client_ip, const auth_cfg_t *parent_auth_cfg,
                           int *auth_failed_out);

/**
 * Evaluate Apache 2.4 Require access control directives (legacy 4-arg wrapper).
 *
 * @param session     LSIAPI session handle.
 * @param directives  Head of the directive linked list.
 * @param client_ip   Client IP address string.
 * @param auth_ok     1 if Basic auth credentials are pre-validated, 0 otherwise.
 * @return LSI_OK (0) if access allowed (or deferred to auth), LSI_ERROR (-1) if denied (403 set).
 */
int exec_require(lsi_session_t *session, const htaccess_directive_t *directives,
                 const char *client_ip, int auth_ok);

#ifdef __cplusplus
}
#endif

#endif /* HTACCESS_EXEC_REQUIRE_H */
