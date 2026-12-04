/**
 * htaccess_exec_verified_bot.h — RFC 9421 Web Bot Auth, Trusted Crawler CIDR
 * Bundle (`verified-bots.conf`), Multi-Hop Trusted Proxy Peeling, and
 * Deterministic `BOT_SCORE` (`0..100`) Executor.
 *
 * Security invariants:
 *  - Runs at stage (00) of `on_uri_map` BEFORE any `SetEnvIf`, `SetEnv`,
 *    `RequestHeader`, `RewriteRule`, `<If>`, or `AIPolicy` stage.
 *  - Authoritative security state lives in immutable `rctx->vb_eval`; session
 *    env vars (`VERIFIED_BOT*`, `BOT_SCORE*`) are write-protected against
 *    `.htaccess` overrides.
 *  - Root trust bundle (`/etc/litehttpd/verified-bots.conf`) uses `O_NOFOLLOW`
 *    root-to-leaf verification and fails closed (`HTTP 500`) on any permission,
 *    symlink, parse, or active-`AIPolicyVerify` empty/missing bundle error.
 */
#ifndef HTACCESS_EXEC_VERIFIED_BOT_H
#define HTACCESS_EXEC_VERIFIED_BOT_H

#include "htaccess_directive.h"
#include "litehttpd_rs.h"
#include "ls.h"

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LHT_VB_DEFAULT_BUNDLE_FILE "/etc/litehttpd/verified-bots.conf"
#define LHT_VB_DEFAULT_MAX_WINDOW_SEC 300
#define LHT_VB_DEFAULT_CLOCK_SKEW_SEC 30
#define LHT_VB_MAX_CLOCK_SKEW_SEC 300
#define LHT_VB_MAX_WIRE_HEADERS 256

typedef struct {
    int active;                   /* 1 if VerifiedBot On or AIPolicyVerify != Off */
    int explicit_verified_bot_on; /* 1 if VerifiedBot On explicitly */
    int eval_error;               /* 1 if bundle/proxy/replay/internal error -> HTTP 500 */
    int headers_applied;          /* 1 once anti-cache & Vary headers applied in resp phase */
    int32_t result_code;          /* LHT_VB_RES_* */
    int verified;                 /* 1 if RFC 9421 or official CIDR verified */
    int spoofed;                  /* 1 if UA claims known bot with active material & unverified */
    uint8_t category;             /* LHT_VB_CAT_* (0 if unverified) */
    uint8_t assurance;            /* LHT_VB_ASSURANCE_* */
    uint8_t bot_score;            /* 0..100 */
    uint8_t sig_policy;           /* LHT_VB_SIG_STRICT (0) or LHT_VB_SIG_COMPAT (1) */
    int nonce_replay_on;          /* 1 if VerifiedBotNonceReplay On */
    int32_t max_window_sec;       /* 1..3600 (default 300) */
    int peer_trusted;             /* 1 if direct peer matched LITEHTTPD_TRUSTED_PROXIES */
    char effective_ip[64];
    char bot_id[LHT_VB_BOT_ID_CAP];
    char reasons[LHT_VB_REASONS_CAP];
    char recorded_replay_key[LHT_VB_REPLAY_KEY_CAP];
} vb_eval_t;

typedef void (*vb_reputation_cb_fn)(lsi_session_t *session, const htaccess_directive_t *directives,
                                    const char *effective_ip, uint32_t *out_http_fails,
                                    uint32_t *out_challenge_fails, uint8_t *out_pow_cleared,
                                    uint8_t *out_ip_blocked);

typedef int (*vb_replay_insert_cb_fn)(const char *key, time_t now, time_t expires);

typedef struct {
    const char *bundle_path_override;     /* NULL -> LITEHTTPD_VERIFIED_BOTS_FILE or default */
    const char *trusted_proxies_override; /* NULL -> LITEHTTPD_TRUSTED_PROXIES */
    int64_t now_override;                 /* > 0 -> deterministic Unix timestamp */
    vb_reputation_cb_fn reputation_fn;    /* Optional SHM + clearance cookie callback */
    vb_replay_insert_cb_fn replay_fn;     /* Optional LHTvb4 atomic replay insert callback */
    uint32_t sim_http_fails;              /* Used when reputation_fn == NULL */
    uint32_t sim_challenge_fails;
    uint8_t sim_pow_cleared;
    uint8_t sim_ip_blocked;
} vb_eval_opts_t;

/** Returns 1 iff any DIR_VERIFIED_BOT* directive is present in `directives`. */
int verified_bot_has_any_directive(const htaccess_directive_t *directives);

/**
 * Returns 1 iff effective merged config enables `VerifiedBot On` OR
 * `AIPolicyVerify != Off` (respecting `AIPolicy Off` reset of `AIPolicyVerify`).
 */
int verified_bot_is_active(const htaccess_directive_t *directives);

/**
 * Evaluate request against `/etc/litehttpd/verified-bots.conf`, compute
 * `BOT_SCORE` (`0..100`), optionally enforce `LHTvb4` nonce replay protection,
 * increment Cacheline 8 SHM counters, and export the 7 `VERIFIED_BOT*` /
 * `BOT_SCORE*` session env vars.
 *
 * Returns 0 on success (including fast-path inactive), -1 on fail-closed error
 * (`out->eval_error = 1`; caller MUST respond HTTP 500 + `private, no-store`).
 */
int exec_verified_bot_evaluate(lsi_session_t *session, const htaccess_directive_t *directives,
                               const vb_eval_opts_t *opts, vb_eval_t *out);

/**
 * Enforce `Cache-Control: private, no-store`, `X-LiteSpeed-Cache-Control: no-cache`,
 * and merge `Vary: User-Agent, Signature, Signature-Input` when `eval->active` is set.
 * Returns 0 on success, -1 on allocation or response-header write failure.
 */
int exec_verified_bot_apply_resp_headers(lsi_session_t *session, vb_eval_t *eval);

/**
 * Losslessly merge `tokens` into the response `Vary` header (case-insensitive dedup).
 * Returns 0 on success, -1 on allocation or response-header write failure.
 */
int htaccess_merge_vary_tokens(lsi_session_t *session, const char *const *tokens,
                               size_t token_count);

/** Static string helpers for env export, logging, and `litehttpd-explain`. */
const char *verified_bot_method_str(int32_t result_code);
const char *verified_bot_assurance_str(uint8_t assurance);
const char *verified_bot_category_str(uint8_t cat, int verified);
const char *verified_bot_result_str(int32_t result_code);

/** Release cached compiled `lht_vb_bundle_t` (used by unit tests & MAIN_ATEXIT). */
void verified_bot_reset_cache_for_test(void);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* HTACCESS_EXEC_VERIFIED_BOT_H */
