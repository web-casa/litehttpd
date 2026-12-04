/**
 * htaccess_exec_aipolicy.c — Per-directory two-phase AIPolicy executor.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "htaccess_exec_aipolicy.h"
#include "htaccess_metrics.h"
#include "htaccess_regex.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* Compile-time ABI v6 layout checks for AIPolicy FFI structs. */
_Static_assert(LHT_RS_ABI_VERSION == 6u, "litehttpd_rs ABI version must be 6");
_Static_assert(sizeof(lht_ai_custom_rule_t) == 8u + 2u * sizeof(size_t),
               "lht_ai_custom_rule_t size mismatch");
_Static_assert(offsetof(lht_ai_custom_rule_t, category) == 0u, "ai_rule.category offset");
_Static_assert(offsetof(lht_ai_custom_rule_t, _pad) == 1u, "ai_rule._pad offset");
_Static_assert(offsetof(lht_ai_custom_rule_t, token_ptr) == 8u, "ai_rule.token_ptr offset");
_Static_assert(offsetof(lht_ai_custom_rule_t, token_len) == 8u + sizeof(void *),
               "ai_rule.token_len offset");
_Static_assert(sizeof(lht_ai_classify_out_t) == 72u, "lht_ai_classify_out_t size mismatch");
_Static_assert(offsetof(lht_ai_classify_out_t, category) == 0u, "ai_out.category offset");
_Static_assert(offsetof(lht_ai_classify_out_t, matched_custom) == 1u,
               "ai_out.matched_custom offset");
_Static_assert(offsetof(lht_ai_classify_out_t, bot_name) == 8u, "ai_out.bot_name offset");

const char *ai_policy_category_str(uint8_t cat)
{
    switch (cat) {
    case LHT_AI_CAT_SEARCH:
        return "search";
    case LHT_AI_CAT_AI_TRAIN:
        return "ai-train";
    case LHT_AI_CAT_AI_INPUT:
        return "ai-input";
    default:
        return "none";
    }
}

const char *ai_policy_action_str(uint8_t act, int exempt_matched)
{
    if (exempt_matched)
        return "exempt";
    switch (act) {
    case LHT_AI_ACT_DENY:
        return "deny";
    case LHT_AI_ACT_PAYMENT:
        return "payment";
    case LHT_AI_ACT_CHALLENGE:
        return "challenge";
    default:
        return "allow";
    }
}

const char *ai_policy_verify_mode_str(uint8_t verify_mode)
{
    switch (verify_mode) {
    case 1:
        return "spoof-deny";
    case 2:
        return "spoof-challenge";
    case 3:
        return "require-verified";
    default:
        return "off";
    }
}

static int is_non_allow(uint8_t act)
{
    return act == LHT_AI_ACT_DENY || act == LHT_AI_ACT_PAYMENT || act == LHT_AI_ACT_CHALLENGE;
}

int ai_policy_has_any_directive(const htaccess_directive_t *directives)
{
    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (d->type == DIR_AI_POLICY || d->type == DIR_AI_POLICY_SIGNAL ||
            d->type == DIR_AI_POLICY_LICENSE || d->type == DIR_AI_POLICY_EXEMPT ||
            d->type == DIR_AI_POLICY_BOT || d->type == DIR_AI_POLICY_VERIFY) {
            return 1;
        }
    }
    return 0;
}

static void json_append_escaped_str(char *buf, size_t cap, size_t *pos, const char *s)
{
    if (*pos + 2 >= cap)
        return;
    buf[(*pos)++] = '"';
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            if (*pos + 7 >= cap)
                break;
            if (*p == '"' || *p == '\\') {
                buf[(*pos)++] = '\\';
                buf[(*pos)++] = (char)*p;
            } else if (*p < 0x20) {
                int n = snprintf(buf + *pos, cap - *pos, "\\u%04x", (unsigned)*p);
                if (n > 0)
                    *pos += (size_t)n;
            } else {
                buf[(*pos)++] = (char)*p;
            }
        }
    }
    if (*pos + 1 < cap)
        buf[(*pos)++] = '"';
    buf[*pos] = '\0';
}

static void json_append_raw(char *buf, size_t cap, size_t *pos, const char *raw)
{
    if (!raw)
        return;
    size_t rl = strlen(raw);
    if (*pos + rl >= cap)
        return;
    memcpy(buf + *pos, raw, rl);
    *pos += rl;
    buf[*pos] = '\0';
}

static void ai_emit_rsl_link_dedup(lsi_session_t *session, const char *license_url)
{
    if (!license_url || !license_url[0])
        return;
    char *link_val = (char *)malloc(640);
    if (!link_val)
        return;
    size_t link_len = 0;
    if (lht_ai_format_rsl_link(license_url, strlen(license_url), link_val, 640, &link_len) !=
        LHT_RS_OK) {
        free(link_val);
        return;
    }
    /* Lossless deduplication: preserve existing Link (e.g. rel="preload"),
     * only skip adding if an identical license Link value is already present. */
    int existing_len = 0;
    const char *existing = lsi_session_get_resp_header_by_name(session, "Link", 4, &existing_len);
    int dup = 0;
    if (existing && existing_len >= (int)link_len) {
        /* Safe bounded search on existing Link header. */
        size_t elen = (size_t)existing_len;
        for (size_t i = 0; i + link_len <= elen; i++) {
            if (memcmp(existing + i, link_val, link_len) == 0) {
                dup = 1;
                break;
            }
        }
    }
    if (!dup)
        lsi_session_append_resp_header(session, "Link", 4, link_val, (int)link_len);
    free(link_val);
}

int exec_ai_policy_classify_ex(lsi_session_t *session, const htaccess_directive_t *directives,
                               const vb_eval_t *vb_eval, ai_policy_eval_t *out)
{
    if (!out)
        return -1;
    memset(out, 0, sizeof(*out));
    if (!directives || !ai_policy_has_any_directive(directives))
        return 0;
    if (!session) {
        out->active = 1;
        out->eval_error = 1;
        return -1;
    }

    out->active = 1;

    /* Count custom AIPolicyBot rules up front; fail closed rather than silently
     * dropping child rules if AI_POLICY_MAX_CUSTOM_RULES is exceeded or OOM occurs. */
    size_t bot_needed = 0;
    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (d->type == DIR_AI_POLICY_BOT && d->value && d->value[0])
            bot_needed++;
    }
    if (bot_needed > AI_POLICY_MAX_CUSTOM_RULES) {
        lsi_log(session, LSI_LOG_ERROR,
                "[aipolicy] AIPolicyBot rule count (%zu) exceeds limit (%d) — failing closed",
                bot_needed, AI_POLICY_MAX_CUSTOM_RULES);
        out->eval_error = 1;
        return -1;
    }

    lht_ai_custom_rule_t *custom = NULL;
    if (bot_needed > 0) {
        custom = (lht_ai_custom_rule_t *)calloc(bot_needed, sizeof(lht_ai_custom_rule_t));
        if (!custom) {
            out->eval_error = 1;
            return -1;
        }
    }
    size_t custom_cnt = 0;

    /* 1. Merge top-level AIPolicy directives in parent->child order.
     * Note: AIPolicy Off also resets inherited AIPolicyVerify to Off. */
    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        switch (d->type) {
        case DIR_AI_POLICY:
            if (d->data.ai_policy.is_off) {
                out->search_act = LHT_AI_ACT_UNSET;
                out->train_act = LHT_AI_ACT_UNSET;
                out->input_act = LHT_AI_ACT_UNSET;
                out->policy_enabled = 0;
                out->verify_mode = 0;
            } else {
                if (d->data.ai_policy.search_act != LHT_AI_ACT_UNSET)
                    out->search_act = d->data.ai_policy.search_act;
                if (d->data.ai_policy.train_act != LHT_AI_ACT_UNSET)
                    out->train_act = d->data.ai_policy.train_act;
                if (d->data.ai_policy.input_act != LHT_AI_ACT_UNSET)
                    out->input_act = d->data.ai_policy.input_act;
                out->policy_enabled = 1;
            }
            break;
        case DIR_AI_POLICY_VERIFY:
            out->verify_mode = d->data.ai_policy.verify_mode;
            break;
        case DIR_AI_POLICY_SIGNAL:
            out->signal_on = d->data.ai_policy.signal_on ? 1 : 0;
            break;
        case DIR_AI_POLICY_LICENSE:
            if (!d->value || strcasecmp(d->value, "Off") == 0 ||
                strcasecmp(d->value, "None") == 0) {
                out->license_url[0] = '\0';
            } else {
                snprintf(out->license_url, sizeof(out->license_url), "%.*s",
                         (int)(sizeof(out->license_url) - 1), d->value);
            }
            break;
        case DIR_AI_POLICY_BOT:
            if (custom && custom_cnt < bot_needed && d->value && d->value[0]) {
                custom[custom_cnt].category = d->data.ai_policy.bot_cat;
                custom[custom_cnt].token_ptr = (const uint8_t *)d->value;
                custom[custom_cnt].token_len = strlen(d->value);
                custom_cnt++;
            }
            break;
        default:
            break;
        }
    }

    if (out->policy_enabled && (is_non_allow(out->search_act) || is_non_allow(out->train_act) ||
                                is_non_allow(out->input_act))) {
        out->has_non_allow_action = 1;
    }

    if (out->verify_mode != 0) {
        out->has_non_allow_action = 1;
        out->vary_sig_headers = 1;
        /* AIPolicyVerify requires an active, error-free VerifiedBot evaluation. */
        if (!vb_eval || !vb_eval->active || vb_eval->eval_error) {
            free(custom);
            out->eval_error = 1;
            return -1;
        }
    }
    if (vb_eval && vb_eval->active) {
        out->vary_sig_headers = 1;
        out->vb_verified = vb_eval->verified ? 1 : 0;
        out->vb_result = vb_eval->result_code;
    }

    /* Step 1: Classify User-Agent via custom AIPolicyBot -> VerifiedBot identity -> UA table. */
    int ua_len = 0;
    const char *ua = lsi_session_get_req_header_by_name(session, "User-Agent", 10, &ua_len);
    lht_ai_classify_out_t cres;
    memset(&cres, 0, sizeof(cres));
    if (ua && ua_len > 0) {
        if (lht_ai_classify_ua((const uint8_t *)ua, (size_t)ua_len, custom, custom_cnt, &cres) !=
            LHT_RS_OK) {
            free(custom);
            out->eval_error = 1;
            return -1;
        }
    }
    free(custom);

    if (!cres.matched_custom && vb_eval && vb_eval->active && vb_eval->verified &&
        (vb_eval->category == LHT_VB_CAT_SEARCH || vb_eval->category == LHT_VB_CAT_AI_TRAIN ||
         vb_eval->category == LHT_VB_CAT_AI_INPUT)) {
        out->category = vb_eval->category;
        out->matched_custom = 0;
        snprintf(out->bot_name, sizeof(out->bot_name), "%s", vb_eval->bot_id);
    } else {
        out->category = cres.category;
        out->matched_custom = cres.matched_custom ? 1 : 0;
        snprintf(out->bot_name, sizeof(out->bot_name), "%s", cres.bot_name);
    }

    /* Step 2: Determine base category action. */
    uint8_t act = LHT_AI_ACT_ALLOW;
    if (out->policy_enabled) {
        switch (out->category) {
        case LHT_AI_CAT_SEARCH:
            act = (out->search_act != LHT_AI_ACT_UNSET) ? out->search_act : LHT_AI_ACT_ALLOW;
            break;
        case LHT_AI_CAT_AI_TRAIN:
            act = (out->train_act != LHT_AI_ACT_UNSET) ? out->train_act : LHT_AI_ACT_ALLOW;
            break;
        case LHT_AI_CAT_AI_INPUT:
            act = (out->input_act != LHT_AI_ACT_UNSET) ? out->input_act : LHT_AI_ACT_ALLOW;
            break;
        default:
            act = LHT_AI_ACT_ALLOW;
            break;
        }
    }

#define AI_EXEMPT_REGEX_TAG 8

    int is_spoofed = (vb_eval && vb_eval->active && vb_eval->spoofed) ? 1 : 0;
    int is_verified = (vb_eval && vb_eval->active && vb_eval->verified) ? 1 : 0;

    /* Step 3: Evaluate AIPolicyExempt ONLY when NOT spoofed (`is_spoofed == 0`).
     * Spoofed crawlers (VERIFIED_BOT_SPOOFED == 1) can NEVER be exempted by regex. */
    int check_exempt = !is_spoofed && ua && ua_len > 0 &&
                       (is_non_allow(act) || (out->verify_mode == 3 &&
                                              out->category != LHT_AI_CAT_NONE && !is_verified));
    if (check_exempt) {
        char uabuf[1024];
        size_t ucopy = ((size_t)ua_len < sizeof(uabuf) - 1) ? (size_t)ua_len : (sizeof(uabuf) - 1);
        memcpy(uabuf, ua, ucopy);
        uabuf[ucopy] = '\0';
        for (const htaccess_directive_t *d = directives; d; d = d->next) {
            if (d->type != DIR_AI_POLICY_EXEMPT || !d->value || !d->value[0])
                continue;
            htre_regex_t *re = htre_get_cached(AI_EXEMPT_REGEX_TAG, d->value, HTRE_ICASE, NULL, 0);
            if (!re)
                continue;
            htre_match_t m[1];
            if (htre_exec(re, uabuf, 1, m) == HTRE_MATCH) {
                out->exempt_matched = 1;
                act = LHT_AI_ACT_ALLOW;
                break;
            }
        }
    }

    /* Step 4: Apply AIPolicyVerify override (`spoof-deny`, `spoof-challenge`, `require-verified`).
     */
    if (out->verify_mode == 1) {
        if (is_spoofed) {
            act = LHT_AI_ACT_DENY;
            out->spoof_denied = 1;
        }
    } else if (out->verify_mode == 2) {
        if (is_spoofed) {
            act = LHT_AI_ACT_CHALLENGE;
        }
    } else if (out->verify_mode == 3) {
        if (is_spoofed) {
            act = LHT_AI_ACT_DENY;
            out->spoof_denied = 1;
        } else if (out->category != LHT_AI_CAT_NONE && !out->exempt_matched && !is_verified &&
                   act == LHT_AI_ACT_ALLOW) {
            act = LHT_AI_ACT_DENY;
            out->unverified_denied = 1;
        }
    }

    out->effective_action = act;

    /* Export programmable request env vars BEFORE Require expr / <If> run. */
    const char *cat_s = ai_policy_category_str(out->category);
    const char *act_s = ai_policy_action_str(out->effective_action, out->exempt_matched);
    if (lsi_session_set_env(session, "AI_BOT_CATEGORY", 15, cat_s, (int)strlen(cat_s)) != LSI_OK ||
        lsi_session_set_env(session, "AI_BOT_NAME", 11, out->bot_name,
                            (int)strlen(out->bot_name)) != LSI_OK ||
        lsi_session_set_env(session, "AI_POLICY_ACTION", 16, act_s, (int)strlen(act_s)) != LSI_OK) {
        out->eval_error = 1;
        return -1;
    }
    return 0;
}

int exec_ai_policy_classify(lsi_session_t *session, const htaccess_directive_t *directives,
                            ai_policy_eval_t *out)
{
    return exec_ai_policy_classify_ex(session, directives, NULL, out);
}

void exec_ai_policy_apply_resp_headers(lsi_session_t *session, const ai_policy_eval_t *eval)
{
    if (!session || !eval || !eval->active || eval->eval_error)
        return;

    /* Tri-state Content-Signal: ONLY emit explicitly declared categories. */
    if (eval->signal_on) {
        char sig_buf[96];
        size_t sig_len = 0;
        if (lht_ai_format_content_signal(eval->search_act, eval->train_act, eval->input_act,
                                         sig_buf, sizeof(sig_buf), &sig_len) == LHT_RS_OK &&
            sig_len > 0) {
            lsi_session_set_resp_header(session, "Content-Signal", 14, sig_buf, (int)sig_len);
        }
    }

    /* RSL license discovery header (lossless append + dedup). */
    if (eval->license_url[0]) {
        ai_emit_rsl_link_dedup(session, eval->license_url);
    }

    /* Anti-cache-poisoning: vary by Signature headers + disable shared/LSCache reuse
     * whenever AIPolicyVerify or VerifiedBot is active on this directory. */
    if (eval->vary_sig_headers) {
        static const char *const vary_sig[] = {"User-Agent", "Signature", "Signature-Input"};
        (void)htaccess_merge_vary_tokens(session, vary_sig, 3);
        lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
        lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
    } else if (eval->has_non_allow_action) {
        static const char *const vary_ua[] = {"User-Agent"};
        (void)htaccess_merge_vary_tokens(session, vary_ua, 1);
    }
}

int exec_ai_policy_enforce(lsi_session_t *session, const ai_policy_eval_t *eval)
{
    if (!session || !eval || !eval->active)
        return AI_POLICY_RC_ALLOW;

    if (eval->eval_error) {
        LHT_METRICS_INC(ai_policy_denied_total);
        lsi_session_set_status(session, 500);
        lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
        lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
        return AI_POLICY_RC_DENY;
    }

    if (eval->effective_action == LHT_AI_ACT_ALLOW) {
        if (eval->category != LHT_AI_CAT_NONE)
            LHT_METRICS_INC(ai_policy_allowed_total);
        return AI_POLICY_RC_ALLOW;
    }

    if (eval->effective_action == LHT_AI_ACT_CHALLENGE) {
        LHT_METRICS_INC(ai_policy_challenged_total);
        return AI_POLICY_RC_CHALLENGE;
    }

    /* DENY (403) or PAYMENT (402 Payment Required) — emit declarative + anti-cache headers
     * and RFC 8259 escaped JSON body directly. */
    uint16_t status = (eval->effective_action == LHT_AI_ACT_PAYMENT) ? 402u : 403u;
    lsi_session_set_status(session, (int)status);

    exec_ai_policy_apply_resp_headers(session, eval);
    lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
    lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
    lsi_session_set_resp_content_type(session, "application/json; charset=utf-8", 31);

    char *jbuf = (char *)malloc(1024);
    if (jbuf) {
        if (!eval->spoof_denied && !eval->unverified_denied && !eval->vb_verified) {
            size_t jlen = 0;
            const char *lic = eval->license_url[0] ? eval->license_url : NULL;
            size_t lic_len = lic ? strlen(lic) : 0;
            if (lht_ai_format_json_response(status, eval->category, eval->bot_name,
                                            strlen(eval->bot_name), lic, lic_len, jbuf, 1024,
                                            &jlen) == LHT_RS_OK &&
                jlen > 0) {
                lsi_session_set_resp_body(session, jbuf, (int)jlen);
            }
        } else {
            const char *err_code = (status == 402u)          ? "payment_required"
                                   : eval->spoof_denied      ? "spoofed_bot_denied"
                                   : eval->unverified_denied ? "unverified_bot_denied"
                                                             : "forbidden";
            const char *ident =
                eval->spoof_denied
                    ? "spoofed"
                    : (eval->vb_verified ? verified_bot_method_str(eval->vb_result) : "unverified");
            size_t pos = 0;
            jbuf[0] = '\0';
            json_append_raw(jbuf, 1024, &pos, "{\"error\":");
            json_append_escaped_str(jbuf, 1024, &pos, err_code);
            json_append_raw(jbuf, 1024, &pos, ",\"policy\":\"ai-policy\",\"category\":");
            json_append_escaped_str(jbuf, 1024, &pos, ai_policy_category_str(eval->category));
            json_append_raw(jbuf, 1024, &pos, ",\"bot\":");
            json_append_escaped_str(jbuf, 1024, &pos, eval->bot_name);
            json_append_raw(jbuf, 1024, &pos, ",\"identity\":");
            json_append_escaped_str(jbuf, 1024, &pos, ident);
            if (eval->license_url[0]) {
                json_append_raw(jbuf, 1024, &pos, ",\"license\":");
                json_append_escaped_str(jbuf, 1024, &pos, eval->license_url);
            }
            json_append_raw(jbuf, 1024, &pos, "}");
            if (pos > 0)
                lsi_session_set_resp_body(session, jbuf, (int)pos);
        }
        free(jbuf);
    }

    if (status == 402u)
        LHT_METRICS_INC(ai_policy_payment_total);
    else
        LHT_METRICS_INC(ai_policy_denied_total);

    return AI_POLICY_RC_DENY;
}
