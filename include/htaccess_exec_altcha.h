/**
 * htaccess_exec_altcha.h — Same-path ALTCHA v1 provider backed by rust/litehttpd-core.
 *
 * Protocol (same protected URI, preserving subdirectory .htaccess inheritance):
 *   - GET  <protected-uri>?__lha=challenge -> ALTCHA v1 JSON challenge
 *   - POST <protected-uri>?__lha=verify    -> verifies payload (<=8KB via RCVD_REQ_BODY),
 *                                             records replay in LHTal4, mints BotChallenge
 *                                             cookie bound to directory difficulty, 302 redirect.
 *   - HTTPS only; HTTP requests log a warning and fall back to builtin JS PoW.
 */
#ifndef HTACCESS_EXEC_ALTCHA_H
#define HTACCESS_EXEC_ALTCHA_H

#include "htaccess_req_ctx.h"
#include "ls.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ALTCHA_QUERY_KEY "__lha"
#define ALTCHA_ACTION_NONE 0
#define ALTCHA_ACTION_CHALLENGE 1
#define ALTCHA_ACTION_VERIFY 2

#define ALTCHA_MAX_POST_BYTES 8192

typedef struct {
    int difficulty;
    long cookie_ttl;
    int max_number;
    int challenge_ttl;
    int max_tries;
    int block_ttl;
    int fail_window;
    int escalate_fw;
    int deny_after_max;
    int invisible;
    int debug_header;
    int is_https;
    const char *host;
    const char *ip;
    const char *docroot_hash_hex;
    const char *ip_key;
    const char *debug_reason;
} altcha_ctx_params_t;

/* Inspect query string for `__lha=challenge` or `__lha=verify`. */
int altcha_detect_action(const char *qs, int qs_len);

/* Strip `__lha=...` parameter from query string into `out`. Returns output len. */
int altcha_strip_lha_from_qs(const char *qs, int qs_len, char *out, size_t out_cap);

/* Handle GET ?__lha=challenge -> emits 200 application/json, returns BC_CHALLENGE. */
int altcha_serve_challenge_json(lsi_session_t *session, const altcha_ctx_params_t *p);

/* Handle POST ?__lha=verify in URI_MAP -> arms RCVD_REQ_BODY and returns BC_ALTCHA_WAIT_BODY. */
int altcha_arm_verify_body(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                           const altcha_ctx_params_t *p);

/* Serve inline zero-CDN ALTCHA challenge HTML page -> returns BC_CHALLENGE. */
int altcha_serve_page(lsi_session_t *session, const altcha_ctx_params_t *p);

/* Verify raw POST body against rust/litehttpd-core + LHTal4 replay table and emit
 * 302 (or 204 for invisible+JSON) / 400 / 403 (MaxTries). Exposed for unit tests too. */
int altcha_verify_and_respond(lsi_session_t *session, htaccess_req_ctx_t *rctx, const char *body,
                              size_t body_len);

/* OLS request handler registered on-demand for POST ?__lha=verify (never
 * falls through to static-file or PHP handlers). */
extern lsi_reqhdlr_t g_altcha_req_handler;

/* LSI_HKPT_RCVD_REQ_BODY hook callback (kept for unit tests). */
int on_altcha_rcvd_req_body_hook(lsi_param_t *param);

#ifdef __cplusplus
}
#endif

#endif /* HTACCESS_EXEC_ALTCHA_H */
