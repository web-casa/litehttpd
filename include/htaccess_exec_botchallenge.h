/**
 * htaccess_exec_botchallenge.h — self-hosted JS proof-of-work bot challenge.
 *
 * Directives (per-directory, default off):
 *   BotChallenge On|Off          — gate the challenge for this tree
 *   BotChallengeTTL seconds     — signed-credential lifetime (default 3600)
 *   BotChallengeDifficulty bits — PoW leading-zero bits (default 16, cap 24)
 *   BotChallengeExempt regex    — UA allowlist (e.g. verified crawler UAs)
 *   BotChallengeTrustedProxy    — space/comma CIDR list (IPv4/IPv6) for XFF
 *   BotChallengePage path       — custom HTML template inside doc_root
 *   BotChallengeIf expr         — optional ap_expr trigger
 *
 * Secret: read from /run/litehttpd/botchallenge.secret (0640 root:<worker_grp>
 * inside a 0750 root:<worker_grp> directory provisioned by packaging or the
 * OLS master init hook; workers only need read permission). Override path
 * with LITEHTTPD_BOT_SECRET. When the file is unavailable, the module falls
 * back to an in-memory CSPRNG secret (inherited across forked workers) and
 * never degrades to an empty-key HMAC.
 */
#ifndef HTACCESS_EXEC_BOTCHALLENGE_H
#define HTACCESS_EXEC_BOTCHALLENGE_H

#include "htaccess_directive.h"
#include "ls.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BC_COOKIE_NAME "lhttpd_bot"
#define BC_QUERY_KEY "__lhc"
#define BC_DEFAULT_TTL 3600
#define BC_DEFAULT_DIFF 16
#define BC_SECRET_PATH "/run/litehttpd/botchallenge.secret"
#define BC_SALT_WINDOW 3600 /* 1-hour salt bucket (with 1-bucket grace) */

/* Result codes from the gate. */
#define BC_PASS 0      /* valid cookie / verified PoW: serve normally */
#define BC_CHALLENGE 1 /* no/invalid cookie: challenge page served */
#define BC_OFF 2       /* directive off for this tree */
#define BC_REDIRECT                                                                                \
    3 /* PoW accepted: cookie minted, 302 to the clean                                             \
         URL already queued — caller ends processing */
#define BC_DENY                                                                                    \
    4 /* 403 Forbidden already served (blocked_until, MaxTries, or                                 \
         BotChallengeAction deny) */
#define BC_ALTCHA_WAIT_BODY                                                                        \
    5 /* ALTCHA POST ?__lha=verify armed LSI_HKPT_RCVD_REQ_BODY;                                   \
         caller should return LSI_OK and skip downstream URI_MAP work */

typedef enum {
    BC_PHASE_EARLY = 0, /* Main gate in URI_MAP (before Redirect/Rewrite) */
    BC_PHASE_LATE = 1,  /* Post-Rewrite/SetEnv pass for [E=verifycaptcha] */
} bc_gate_phase_t;

typedef struct {
    bc_gate_phase_t phase;
    int rl_challenge_required;
    int bf_challenge_required;
    int bf_challenge_drop;
    int ai_challenge_required;
} bc_gate_input_t;

/**
 * Evaluate bot challenge directives for this request (legacy convenience wrapper
 * invoking exec_bot_challenge_gate() in BC_PHASE_EARLY with empty trigger flags).
 */
int exec_bot_challenge(lsi_session_t *session, const htaccess_directive_t *directives,
                       const char *base_dir);

/**
 * Full v2.6.0 five-dimension challenge gate supporting EARLY/LATE phases,
 * RateLimit/BruteForce escalation, concurrency/HTTP-error/preset/verifycaptcha
 * triggers, MaxTries blocking, firewalld escalation, and debug telemetry.
 */
int exec_bot_challenge_gate(lsi_session_t *session, const htaccess_directive_t *directives,
                            const char *base_dir, const bc_gate_input_t *in);

/* Shared helper for Phase 3 ALTCHA failure escalation and cookie/docroot scoping. */
int bc_record_challenge_failure(lsi_session_t *session, const char *ip_key, const char *client_ip,
                                int max_tries, int block_ttl, int fail_window, int escalate_fw,
                                int deny_after_max, int drop_conn, int debug_header);
uint64_t bc_docroot_fnv1a(const char *doc_root, int dr_len);
void bc_normalize_host_pub(const char *raw, int raw_len, char *out, size_t out_size);
int bc_request_is_https_pub(lsi_session_t *session, int peer_is_trusted);
void bc_build_safe_target_uri_pub(const char *uri, int uri_len, const char *qs, int qs_len,
                                  char *out, size_t out_sz);

/* Called from mod_htaccess_init (OLS master process before worker fork):
 * safely provisions/loads the 32-byte shared secret with O_NOFOLLOW + atomic
 * linkat/unlinkat, falling back to an inherited CSPRNG secret on error. */
int bc_init_secret_master(void);

/* Reset in-process cached secret (used by unit tests switching paths). */
void bc_reset_secret_cache(void);

/* Exposed for tests: build the challenge HTML into buf. */
int bc_build_challenge_page(char *buf, size_t buf_size, const char *uri, const char *salt,
                            int difficulty);

/* Exposed for tests: JS-string escape and trusted-proxy IP selection. */
int bc_js_escape(const char *in, char *out, size_t out_sz);
int bc_pick_effective_ip(const char *peer_ip, const char *xff, const char *trusted_cidrs, char *out,
                         size_t out_sz);

/* Exposed for tests: render an operator template (%{SALT} %{DIFF}
 * %{URI}); returns -1 on any problem so callers fall back to built-in. */
int bc_render_template(char *buf, size_t buf_size, const char *tpl, const char *uri,
                       const char *salt, int difficulty);

/* Context-bound PoW salt ("s<16hex>") derived via HMAC from secret,
 * IP class, normalized Host, difficulty, and hourly time bucket. */
int bc_make_salt(const char *client_ip, const char *host, int difficulty, long bucket, char *out,
                 size_t out_size);

/* Scoped credential cookie mint/verify (bound to IP class + Host + difficulty). */
int bc_mint_cookie_scoped(const char *client_ip, const char *host, int difficulty, long ttl,
                          char *cookie_out, size_t out_size);
int bc_check_cookie_scoped(const char *client_ip, const char *host, int difficulty,
                           const char *cookie_value);

/* Legacy/default-scope helpers (host="", difficulty=BC_DEFAULT_DIFF). */
int bc_mint_cookie(const char *client_ip, long ttl, char *cookie_out, size_t out_size);
int bc_check_cookie(const char *client_ip, const char *cookie_value);

/* Shared secret loader (file-backed with CSPRNG ephemeral fallback). */
const uint8_t *bc_secret(size_t *len);

/* Non-zero when the file-backed secret was unavailable and an in-memory
 * CSPRNG fallback secret is active instead. */
int bc_secret_degraded(void);

/* Read-only helper for v2.12.0 VerifiedBot BOT_SCORE: inspects per-IP LHTbc4
 * reputation (http_fails, challenge_fails, active block) and verifies any
 * scoped `lhttpd_bot` PoW/ALTCHA clearance cookie without mutating SHM. */
void bc_peek_reputation_and_clearance(lsi_session_t *session,
                                      const htaccess_directive_t *directives,
                                      const char *effective_ip, uint32_t *out_http_fails,
                                      uint32_t *out_challenge_fails, uint8_t *out_pow_cleared,
                                      uint8_t *out_ip_blocked);

#ifdef __cplusplus
}
#endif

#endif /* HTACCESS_EXEC_BOTCHALLENGE_H */
