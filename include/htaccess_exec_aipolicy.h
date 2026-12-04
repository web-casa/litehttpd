/**
 * htaccess_exec_aipolicy.h — Per-directory two-phase AIPolicy engine
 * (Content-Signal + RSL Link + 402/403/BotChallenge runtime enforcement).
 *
 * Phase 1 (exec_ai_policy_classify): pure classification BEFORE ACL/<If>
 *   exports AI_BOT_CATEGORY, AI_BOT_NAME, and AI_POLICY_ACTION env vars so
 *   Require expr and <If> blocks can inspect them immediately.
 * Phase 2 (exec_ai_policy_enforce): enforces allow / deny (403) / payment
 *   (402 + RSL Link + JSON) / challenge (isolated BotChallenge handoff).
 * Response phase (exec_ai_policy_apply_resp_headers): emits tri-state
 *   Content-Signal, lossless deduplicated RSL Link, and Vary: User-Agent.
 */
#ifndef HTACCESS_EXEC_AIPOLICY_H
#define HTACCESS_EXEC_AIPOLICY_H

#include "htaccess_directive.h"
#include "htaccess_exec_verified_bot.h"
#include "litehttpd_rs.h"
#include "ls.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AI_POLICY_RC_ALLOW 0
#define AI_POLICY_RC_DENY 1      /* 403/402/500 response already written (caller ends resp) */
#define AI_POLICY_RC_CHALLENGE 2 /* Escalate to isolated BotChallenge gate */

#define AI_POLICY_MAX_CUSTOM_RULES 1024

typedef struct {
    int active;               /* 1 if any DIR_AI_POLICY* directive is in scope */
    int eval_error;           /* 1 if internal/OOM/FFI/limit failure -> fail closed 500 */
    int policy_enabled;       /* 1 if at least one active category action is configured */
    int has_non_allow_action; /* 1 if any category is deny/payment/challenge -> Vary: User-Agent */
    int vary_sig_headers;     /* 1 if AIPolicyVerify != Off -> Vary Signature + LSCache no-cache */
    uint8_t verify_mode;      /* 0=Off, 1=spoof-deny, 2=spoof-challenge, 3=require-verified */
    uint8_t search_act;       /* LHT_AI_ACT_* */
    uint8_t train_act;        /* LHT_AI_ACT_* */
    uint8_t input_act;        /* LHT_AI_ACT_* */
    int signal_on;            /* 1 if AIPolicySignal On */
    char license_url[LHT_AI_MAX_LICENSE_URL + 1];

    /* Request classification & AIPolicyVerify outcome */
    uint8_t category; /* LHT_AI_CAT_* */
    int matched_custom;
    int exempt_matched;
    int vb_verified;          /* 1 if backed by RFC 9421 or official CIDR */
    int32_t vb_result;        /* LHT_VB_RES_* when VerifiedBot active */
    int spoof_denied;         /* 1 if denied due to VERIFIED_BOT_SPOOFED == 1 */
    int unverified_denied;    /* 1 if denied by require-verified on unverified bot */
    uint8_t effective_action; /* LHT_AI_ACT_* */
    char bot_name[LHT_AI_BOT_NAME_CAP];
} ai_policy_eval_t;

/** Returns 1 iff at least one DIR_AI_POLICY* directive exists in `directives`. */
int ai_policy_has_any_directive(const htaccess_directive_t *directives);

/**
 * Stage 1: Merge top-level AIPolicy directives, classify request User-Agent
 * via pure-std Rust classifier, evaluate AIPolicyExempt, and export
 * AI_BOT_CATEGORY / AI_BOT_NAME / AI_POLICY_ACTION request env vars.
 * Zero-overhead fast path when no DIR_AI_POLICY* directive is present.
 * Returns 0 on success, -1 on internal/OOM/rule-cap failure (caller MUST fail closed).
 */
int exec_ai_policy_classify(lsi_session_t *session, const htaccess_directive_t *directives,
                            ai_policy_eval_t *out);

/**
 * Extended Stage 1 classifier consuming immutable `vb_eval` from Stage (00)
 * (`VerifiedBot`) to enforce `AIPolicyVerify` (`spoof-deny`, `spoof-challenge`,
 * `require-verified`) without reading mutable session env vars.
 */
int exec_ai_policy_classify_ex(lsi_session_t *session, const htaccess_directive_t *directives,
                               const vb_eval_t *vb_eval, ai_policy_eval_t *out);

const char *ai_policy_verify_mode_str(uint8_t verify_mode);

/**
 * Stage 2: Enforce the pre-computed `eval` decision.
 * Returns AI_POLICY_RC_ALLOW, AI_POLICY_RC_DENY (402/403 written), or
 * AI_POLICY_RC_CHALLENGE (caller arms bc_in.ai_challenge_required = 1).
 */
int exec_ai_policy_enforce(lsi_session_t *session, const ai_policy_eval_t *eval);

/**
 * Response-header stage: emit tri-state Content-Signal (when AIPolicySignal On
 * and at least one category is set), lossless deduplicated RSL Link header
 * (preserving existing Link: rel="preload"), and Vary: User-Agent merge when
 * any non-allow UA-differentiated action is active.
 */
void exec_ai_policy_apply_resp_headers(lsi_session_t *session, const ai_policy_eval_t *eval);

/** Static name helpers for logging & litehttpd-explain. */
const char *ai_policy_category_str(uint8_t cat);
const char *ai_policy_action_str(uint8_t act, int exempt_matched);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* HTACCESS_EXEC_AIPOLICY_H */
