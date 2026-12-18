/**
 * htaccess_exec_modsec.c — ModSecurity bridge executor implementation.
 *
 * Wire contract (verified against OLS src/modules/modsecurity-ls/mod_security.cpp,
 * isBypassCheck()): modsecurity-ls reads the request env `modsecurity` at its
 * URI_MAP hook (LSI_HOOK_NORMAL) and, when it equals "off", returns without
 * creating the transaction — so no connection/URI/header/body rules run for
 * the request. The OLS cache module sets the same env when serving a cached
 * response, which makes it the supported per-request control surface.
 *
 * We only ever SET the variable (never clear it): a cache-served request that
 * already carries "off" keeps it, and directories without a SecRuleEngine
 * directive leave the engine in its configured state.
 */
#include "htaccess_exec_modsec.h"

#include <string.h>
#include <strings.h>

int exec_modsec_bridge(lsi_session_t *session, const htaccess_directive_t *directives)
{
    if (!session || !directives)
        return LSI_OK;

    /* The merged list runs root-first, so the LAST SecRuleEngine is the
     * most-specific (deepest) one — Apache per-directory merge order.
     * Acting only on the final value prevents a root-level Off from
     * overriding a leaf-level On. */
    const htaccess_directive_t *effective = NULL;
    for (const htaccess_directive_t *dir = directives; dir; dir = dir->next) {
        if (dir->type == DIR_SEC_RULE_ENGINE && dir->value)
            effective = dir;
    }
    if (!effective)
        return LSI_OK;

    if (strcasecmp(effective->value, "off") == 0) {
        lsi_session_set_env(session, "modsecurity", 11, "off", 3);
        lsi_log(session, LSI_LOG_INFO,
                "[htaccess] SecRuleEngine Off: modsecurity bypassed for "
                "this request via env contract");
    } else {
        if (strcasecmp(effective->value, "detectiononly") == 0) {
            lsi_log(session, LSI_LOG_WARN,
                    "[htaccess] SecRuleEngine DetectionOnly is not supported "
                    "by the OLS bridge; treating as On (rules enforced; note "
                    "ModSecurity 3.0.18+ runs Phase 2/4 rules even with body access Off)");
        }
        /* If an earlier hook/vhost already set modsecurity=off on this session,
         * explicitly re-enable it via modsecurity=on; otherwise leave env
         * untouched so clean/cache-served requests keep their existing state. */
        int cur_len = 0;
        const char *cur = lsi_session_get_env(session, "modsecurity", 11, &cur_len);
        if (cur && cur_len == 3 && strncasecmp(cur, "off", 3) == 0) {
            lsi_session_set_env(session, "modsecurity", 11, "on", 2);
        }
    }
    return LSI_OK;
}
