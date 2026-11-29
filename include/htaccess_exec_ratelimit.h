#ifndef HTACCESS_EXEC_RATELIMIT_H
#define HTACCESS_EXEC_RATELIMIT_H

#include "htaccess_directive.h"
#include "ls.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Rate limit configuration parsed from directive */
typedef struct {
    int requests;    /* N requests */
    int window_secs; /* per M seconds */
    int burst;       /* burst allowance (default = 0) */
    int action;      /* 0=deny(403), 1=throttle(429), 2=log, 3=challenge, 4=ban(429+firewalld) */
} ratelimit_config_t;

#define RL_ACTION_DENY 0
#define RL_ACTION_THROTTLE 1
#define RL_ACTION_LOG 2
#define RL_ACTION_CHALLENGE 3
#define RL_ACTION_BAN 4

/* Return codes from exec_ratelimit. */
#define RL_THROTTLED                                                                               \
    2 /* action=throttle: a 429 + Retry-After response                                             \
       * has already been served — the caller must end                                           \
       * processing WITHOUT touching the status. */
#define RL_CHALLENGE_REQUIRED                                                                      \
    3 /* action=challenge: rate threshold exceeded; caller should escalate                         \
       * to BotChallenge (or fail-closed 429 if BotChallenge is inactive). */
#define RL_BANNED                                                                                  \
    4 /* action=ban: 429 served + litehttpd-firewalld notified. */

/* Execute rate limit check for this session. Called from URI_MAP.
 * Returns LSI_OK if within limit, LSI_ERROR if exceeded (caller sets
 * 403), RL_THROTTLED if a 429 was already served. */
int exec_ratelimit(lsi_session_t *session, const htaccess_directive_t *dir);

/* Trusted-proxy-aware variant: honors BruteForceTrustedProxy /
 * BotChallengeTrustedProxy in `all_directives` for X-Forwarded-For extraction. */
int exec_ratelimit_scoped(lsi_session_t *session, const htaccess_directive_t *dir,
                          const htaccess_directive_t *all_directives);

/* Parse "N/M [burst=B] [action=A]" from directive value. */
ratelimit_config_t ratelimit_parse(const char *value);

#ifdef __cplusplus
}
#endif
#endif
