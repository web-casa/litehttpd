/**
 * mod_htaccess_resp.c - HTTP_BEGIN, HTTP_AUTH, RCVD_RESP_HEADER, SEND_RESP_HEADER hooks
 */
#include "mod_htaccess_internal.h"
#include "htaccess_client_ip.h"

/* ------------------------------------------------------------------ */
/*  HTTP_BEGIN hook — ErrorDocument local-path (internal redirect)      */
/* ------------------------------------------------------------------ */

/**
 * on_http_begin — called at LSI_HKPT_HTTP_BEGIN.
 *
 * Checks if the current response status matches any ErrorDocument directive
 * with a local URI path. If so, performs an internal redirect to that URI.
 * This runs early enough for OLS to serve the target URI as the error page.
 *
 * Matches CyberPanel's check_error_document_begin approach.
 */
LHT_INTERNAL int on_http_begin(lsi_session_t *session)
{
    int current_status = lsi_session_get_status(session);

    /* Only process error status codes (4xx, 5xx) */
    if (current_status < 400)
        return LSI_OK;

    /* Preserve machine-readable AIPolicy 402/403 JSON + RSL Link responses. */
    {
        htaccess_req_ctx_t *rctx_eb = htaccess_req_ctx_get(session, 0);
        if (rctx_eb && rctx_eb->ai_self_responded)
            return LSI_OK;
    }

    int doc_root_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &doc_root_len);
    if (!doc_root || doc_root_len <= 0)
        return LSI_OK;

    int uri_len = 0;
    const char *uri = lsi_session_get_uri(session, &uri_len);
    if (!uri || uri_len <= 0)
        return LSI_OK;

    /* Try cached plan/directives from URI_MAP phase first */
    const htaccess_dir_plan_t *plan = req_cache_get_plan(session);
    const htaccess_directive_t *directives = plan ? plan->directives : req_cache_get(session);
    int owned_plan = 0;

    if (plan && !(plan->feature_mask & LHT_FEAT_ERROR_DOC))
        return LSI_OK;

    if (!plan && !directives) {
        lht_worker_scratch_t *sc = lht_scratch_acquire();
        if (!sc)
            return LSI_OK;
        lht_tdir_info_t tdir_info;
        int tlen = build_target_dir_buf_ex(doc_root, doc_root_len, uri, uri_len, sc->target_dir,
                                           sizeof(sc->target_dir), sc, &tdir_info, 0);
        if (tlen < 0) {
            lht_scratch_release(sc);
            return LSI_OK;
        }
        int dw_err = 0;
        plan = htaccess_dirwalk_plan_get_ex(session, doc_root, sc->target_dir,
                                            tdir_info.resolved_doc_root,
                                            tdir_info.verified_no_symlinks, &dw_err);
        lht_scratch_release(sc);
        if (dw_err || !plan) {
            htaccess_dir_plan_release(plan);
            return LSI_OK;
        }
        owned_plan = 1;
        if (!(plan->feature_mask & LHT_FEAT_ERROR_DOC)) {
            htaccess_dir_plan_release(plan);
            return LSI_OK;
        }
        directives = plan->directives;
    }

    if (!directives) {
        if (owned_plan)
            htaccess_dir_plan_release(plan);
        return LSI_OK;
    }

    const void *prev_plan_ctx = NULL;
    htre_sidecar_lookup_fn prev_plan_fn = NULL;
    if (plan)
        htaccess_active_plan_push(plan, &prev_plan_ctx, &prev_plan_fn);

    /* Scan for ErrorDocument with matching status code and safe local path.
     * On internal redirect, reset per-session LSI_DATA_HTTP context so the
     * redirected error page does not inherit the original URI's cached
     * directives, header shadow, or ESI enable flag. */
#define ERRORDOC_LOCAL_SAFE(v)                                                                     \
    ((v) && (v)[0] == '/' && (v)[1] != '/' && (v)[1] != '\\' && !strstr((v), "..") &&              \
     !strchr((v), '\r') && !strchr((v), '\n') && !uri_has_dot_ht_segment((v), (int)strlen((v))))

    const char *redirect_target = NULL;
    const htaccess_directive_t *dir = directives;
    while (dir != NULL && !redirect_target) {
        if (dir->type == DIR_ERROR_DOCUMENT) {
            if (dir->data.error_doc.error_code == current_status &&
                ERRORDOC_LOCAL_SAFE(dir->value)) {
                redirect_target = dir->value;
                break;
            }
            dir = dir->next;
            continue;
        }
        /* Check If/ElseIf/Else chains (adjacent <If> are separate chains!) */
        if (dir->type == DIR_IF) {
            const htaccess_directive_t *d = dir;
            int branch_taken = 0;
            do {
                if (!branch_taken) {
                    int er =
                        (d->type == DIR_ELSE)
                            ? 1
                            : eval_expr(session, (htaccess_expr_t *)d->data.if_block.condition);
                    if (er < 0) {
                        branch_taken = 1;
                    } else if (er > 0) {
                        branch_taken = 1;
                        const htaccess_directive_t *ic;
                        for (ic = d->data.if_block.children; ic; ic = ic->next) {
                            if (ic->type == DIR_ERROR_DOCUMENT &&
                                ic->data.error_doc.error_code == current_status &&
                                ERRORDOC_LOCAL_SAFE(ic->value)) {
                                redirect_target = ic->value;
                                break;
                            }
                        }
                    }
                }
                d = d->next;
            } while (!redirect_target && d && (d->type == DIR_ELSEIF || d->type == DIR_ELSE));
            dir = d;
            continue;
        }
        dir = dir->next;
    }

    /* Also check Files/FilesMatch children for local-path ErrorDocument */
    if (!redirect_target) {
        for (dir = directives; dir && !redirect_target; dir = dir->next) {
            if (dir->type == DIR_FILES && dir->name &&
                htaccess_uri_matches_files_pattern(dir->name, uri, uri_len)) {
                const htaccess_directive_t *fc;
                for (fc = dir->data.files.children; fc; fc = fc->next) {
                    if (fc->type == DIR_ERROR_DOCUMENT &&
                        fc->data.error_doc.error_code == current_status &&
                        ERRORDOC_LOCAL_SAFE(fc->value)) {
                        redirect_target = fc->value;
                        break;
                    }
                }
            }
            if (!redirect_target && dir->type == DIR_FILES_MATCH && dir->data.files_match.pattern) {
                if (uri_matches_filesmatch_pattern(dir->data.files_match.pattern, uri, uri_len) ==
                    1) {
                    const htaccess_directive_t *fc;
                    for (fc = dir->data.files_match.children; fc; fc = fc->next) {
                        if (fc->type == DIR_ERROR_DOCUMENT &&
                            fc->data.error_doc.error_code == current_status &&
                            ERRORDOC_LOCAL_SAFE(fc->value)) {
                            redirect_target = fc->value;
                            break;
                        }
                    }
                }
            }
        }
    }
#undef ERRORDOC_LOCAL_SAFE

    if (redirect_target) {
        htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
        if (rctx && rctx->setenvif_snaps && htaccess_env_snap_restore(session, rctx) != 0) {
            if (plan)
                htaccess_active_plan_pop(prev_plan_ctx, prev_plan_fn);
            if (owned_plan)
                htaccess_dir_plan_release(plan);
            return LSI_OK;
        }
        int val_len = (int)strlen(redirect_target);
        if (lsi_session_set_uri_internal(session, redirect_target, val_len) != LSI_OK) {
            if (plan)
                htaccess_active_plan_pop(prev_plan_ctx, prev_plan_fn);
            if (owned_plan)
                htaccess_dir_plan_release(plan);
            return LSI_OK;
        }
        lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: ErrorDocument %d -> %s (internal redirect)",
                current_status, redirect_target);
        if (plan)
            htaccess_active_plan_pop(prev_plan_ctx, prev_plan_fn);
        if (owned_plan) {
            htaccess_dir_plan_release(plan);
        } else if (rctx) {
            /* Invalidate stale URI's cached directives/ESI/shadow before error page renders */
            htaccess_req_ctx_reset_for_uri_map(rctx);
        }
        return LSI_OK;
    }

    if (plan)
        htaccess_active_plan_pop(prev_plan_ctx, prev_plan_fn);
    if (owned_plan)
        htaccess_dir_plan_release(plan);
    return LSI_OK;
}

/* ------------------------------------------------------------------ */
/*  Pre-cache response-header hook (LSI_HKPT_RCVD_RESP_HEADER)         */
/* ------------------------------------------------------------------ */

static void capture_upstream_lscache_policy(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                                            int *out_upstream_esi, int *out_pre_optout)
{
    int xcc_pre_len = 0;
    const char *xcc_pre =
        lsi_session_get_resp_header_by_name(session, "X-LiteSpeed-Cache-Control", 25, &xcc_pre_len);
    if (xcc_pre_len < 0) {
        if (out_pre_optout)
            *out_pre_optout = 1;
        if (rctx) {
            rctx->upstream_cache_veto = 1;
            rctx->upstream_private_lock = 1;
        }
        return;
    }
    if (!xcc_pre || xcc_pre_len <= 0)
        return;
    if (cache_bridge_value_has_esi_on(xcc_pre, (size_t)xcc_pre_len)) {
        if (out_upstream_esi)
            *out_upstream_esi = 1;
        if (rctx)
            rctx->esi_cache_veto = 1;
    }
    if (cache_bridge_value_has_malformed_quote(xcc_pre, (size_t)xcc_pre_len) ||
        cache_bridge_value_is_optout(xcc_pre, (size_t)xcc_pre_len)) {
        if (out_pre_optout)
            *out_pre_optout = 1;
        if (rctx)
            rctx->upstream_cache_veto = 1;
    } else if (!cache_bridge_value_has_token(xcc_pre, (size_t)xcc_pre_len, "public") &&
               !cache_bridge_value_has_token(xcc_pre, (size_t)xcc_pre_len, "shared") &&
               cache_bridge_value_has_token(xcc_pre, (size_t)xcc_pre_len, "private") && rctx) {
        rctx->upstream_private_lock = 1;
    }
}

static int response_has_litespeed_purge(lsi_session_t *session)
{
    if (!session)
        return 0;
    int p1_len = 0, p2_len = 0;
    const char *p1 = lsi_session_get_resp_header_by_name(session, "X-LiteSpeed-Purge", 17, &p1_len);
    if (p1_len < 0)
        return 0;
    if (p1 && p1_len > 0)
        return 1;
    const char *p2 =
        lsi_session_get_resp_header_by_name(session, "X-LiteSpeed-Purge2", 18, &p2_len);
    if (p2_len < 0)
        return 0;
    return (p2 && p2_len > 0) ? 1 : 0;
}

static int enforce_lscache_esi_and_vb_guard(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                                            const htaccess_directive_t *directives,
                                            int in_rcvd_phase,
                                            const cache_bridge_state_t *active_state,
                                            int upstream_esi_veto, int extra_cache_optout)
{
    /* OLS 1.9.5 mod_cache::checkCtrlEnv() calls clearHooksOnly(session) and disables
     * LSI_HKPT_RCVD_RESP_HEADER (createEntry at priority 31) whenever cache-control=no-cache
     * env is set while myData->iHaveAddedHook == 1 (GET/HEAD). When the upstream response
     * carries X-LiteSpeed-Purge / X-LiteSpeed-Purge2, keep X-LiteSpeed-Cache-Control: no-cache
     * on the response header (so createEntry aborts storage after processPurge()) without
     * firing clearHooksOnly() before priority 31. */
    int preserve_purge_hook = in_rcvd_phase && response_has_litespeed_purge(session);

    int ea_lock = (rctx && rctx->edge_auth_cache_lock);
    int vb_lock = (rctx && (rctx->vb_response_lock || rctx->vb_eval.active ||
                            rctx->ai_eval.vary_sig_headers)) ||
                  (directives && verified_bot_is_active(directives));
    if (vb_lock || ea_lock) {
        int cc_rc =
            lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
        int xcc_rc =
            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
        int ea_rc = ea_lock ? edge_auth_apply_resp_isolation(session, rctx) : 0;
        int env_rc = 0;
        if (!preserve_purge_hook || cc_rc != 0 || xcc_rc != 0 || ea_rc != 0)
            env_rc = cache_bridge_apply_veto_env(session, in_rcvd_phase);
        return (cc_rc == 0 && xcc_rc == 0 && ea_rc == 0 && env_rc == 0) ? 0 : -1;
    }

    int env_esi = 0;
    int env_optout = 0;
    inspect_session_cache_env(session, &env_esi, &env_optout);

    int fallback_esi = 0;
    if (!active_state && directives) {
        if (rctx && rctx->esi_resolved) {
            fallback_esi = rctx->esi_enabled;
        } else {
            cache_bridge_state_t local_st;
            htaccess_collect_cache_state_active(session, directives, &local_st);
            fallback_esi = cache_bridge_state_has_esi(&local_st);
        }
    }

    int esi_active = (rctx && (rctx->esi_enabled || rctx->esi_cache_veto)) || upstream_esi_veto ||
                     env_esi || (active_state && cache_bridge_state_has_esi(active_state)) ||
                     fallback_esi;
    int xcc_len = 0;
    const char *xcc =
        lsi_session_get_resp_header_by_name(session, "X-LiteSpeed-Cache-Control", 25, &xcc_len);
    int has_esi_mod = (xcc && xcc_len > 0 && cache_bridge_value_has_esi_on(xcc, (size_t)xcc_len));

    /* Enforce upstream Cache-Control/X-LiteSpeed private privacy policy against
     * the FINAL X-LiteSpeed-Cache-Control header: Header set public cannot lift
     * an upstream private response into the shared public cache. */
    int priv_violation = 0;
    if (rctx && rctx->upstream_private_lock) {
        int final_private = (xcc && xcc_len > 0 &&
                             cache_bridge_value_has_bare_token(xcc, (size_t)xcc_len, "private") &&
                             !cache_bridge_value_has_token(xcc, (size_t)xcc_len, "public") &&
                             !cache_bridge_value_has_token(xcc, (size_t)xcc_len, "shared"));
        if (!final_private)
            priv_violation = 1;
    }

    int xcc_malformed =
        (xcc && xcc_len > 0 && cache_bridge_value_has_malformed_quote(xcc, (size_t)xcc_len));
    int optout_active = extra_cache_optout || env_optout || priv_violation || xcc_len < 0 ||
                        xcc_malformed ||
                        (rctx && (rctx->rewrite_cache_veto || rctx->upstream_cache_veto));

    /* Open-source OLS 1.9.5 mod_cache parses `esi=on` into a dead flag (cachectrl.cpp:115),
     * serves HITs via send_file2() bypassing RECV_RESP_BODY, and ignores ordinary
     * Cache-Control opt-outs whenever X-LiteSpeed-Cache-Control or nonzero defaultMaxAge
     * exists. Force X-LiteSpeed-Cache-Control: no-cache and cache-control env=no-cache
     * whenever ESI, rewrite cache opt-out, or response Cache-Control no-cache/no-store
     * veto is active! */
    if (has_esi_mod || optout_active || (esi_active && ((xcc && xcc_len > 0) || in_rcvd_phase))) {
        int xcc_rc =
            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
        int env_rc1 = 0, env_rc2 = 0;
        if (!preserve_purge_hook || xcc_rc != 0) {
            if (env_esi || env_optout || (in_rcvd_phase && (optout_active || xcc_rc != 0)))
                env_rc1 = lsi_session_set_env(session, "cache-control", 13, "no-cache", 8);
            if (in_rcvd_phase && htaccess_is_cache_lookup_method(session))
                env_rc2 = lsi_session_set_env(session, "modcache", 8, "0", 1);
        }
        lsi_log(session, LSI_LOG_DEBUG,
                "[htaccess] LSCache guard: forced X-LiteSpeed-Cache-Control: no-cache "
                "(esi_active=%d, esi_mod=%d, optout=%d, priv_viol=%d, preserve_purge=%d)",
                esi_active, has_esi_mod, optout_active, priv_violation, preserve_purge_hook);
        if (xcc_rc != 0 || env_rc1 != 0 || env_rc2 != 0)
            return -1;
    }
    return 0;
}

/* Commit deferred no-gzip right before OLS staticFileHandle (LSI_HKPT_HTTP_AUTH)
 * ONLY when the mapped URI is an existing non-script static regular file on disk
 * (so neither DirectoryIndex loop nor 404 ErrorDocument can re-enter URI_MAP). */
static int static_uri_ready_for_handler(lsi_session_t *session)
{
    if (!session || lsi_session_get_status(session) >= 400)
        return 0;
    int uri_len = 0;
    const char *uri = lsi_session_get_uri(session, &uri_len);
    if (!uri || uri_len <= 0)
        return 0;
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    int plain_len = q ? (int)(q - uri) : uri_len;
    if (plain_len <= 0 || plain_len >= 4096 || uri[plain_len - 1] == '/')
        return 0;
    if (uri_has_php_extension(uri, plain_len))
        return 0;
    const char *base = uri;
    for (int i = plain_len - 1; i >= 0; i--) {
        if (uri[i] == '/') {
            base = uri + i + 1;
            break;
        }
    }
    int base_len = (int)((uri + plain_len) - base);
    for (int i = base_len - 1; i >= 0; i--) {
        if (base[i] == '.') {
            char ext[32];
            int elen = base_len - i - 1;
            if (elen > 0 && elen < (int)sizeof(ext)) {
                memcpy(ext, base + i + 1, (size_t)elen);
                ext[elen] = '\0';
                if (lsi_session_suffix_is_script(session, ext))
                    return 0;
            }
            break;
        }
    }
    struct {
        char plain_uri[4096];
        char phys_path[4096];
    } *sc = calloc(1, sizeof(*sc));
    if (!sc)
        return 0;
    memcpy(sc->plain_uri, uri, (size_t)plain_len);
    sc->plain_uri[plain_len] = '\0';
    int rc = lsi_session_get_file_path_by_uri(session, sc->plain_uri, plain_len, sc->phys_path,
                                              (int)sizeof(sc->phys_path));
    if (rc == -2) {
        free(sc);
        return 0;
    }
    if (rc < 0 || !sc->phys_path[0]) {
        int dr_len = 0;
        const char *dr = lsi_session_get_doc_root(session, &dr_len);
        if (!dr || dr_len <= 0) {
            free(sc);
            return 0;
        }
        int pn =
            snprintf(sc->phys_path, sizeof(sc->phys_path), "%.*s%s", dr_len, dr, sc->plain_uri);
        if (pn <= 0 || pn >= (int)sizeof(sc->phys_path)) {
            free(sc);
            return 0;
        }
    }
    int is_reg = (lsi_session_probe_regular_file(session, sc->phys_path) == 1) ? 1 : 0;
    free(sc);
    return is_reg;
}

LHT_INTERNAL int on_http_auth(lsi_session_t *session)
{
    if (!session)
        return LSI_OK;
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);

    /* When URI_MAP ended on a directory URI and OLS HSPS_FILE_MAP resolved a vhost
     * indexFiles candidate (e.g. `welcome.txt` vs `custom.php`), enforce disabled-PHP
     * and <Files>/<FilesMatch> ACL against the actual selected index file before
     * handler execution, without falsely blocking directories that contain unrelated
     * PHP files alongside a static index. */
    if (rctx && rctx->uri_map_ended_on_dir) {
        char *orig_tdir = rctx->uri_map_tdir;
        rctx->uri_map_tdir = NULL;
        rctx->uri_map_ended_on_dir = 0;

        int uri_len = 0;
        const char *uri = lsi_session_get_uri(session, &uri_len);
        const char *q =
            (uri && uri_len > 0) ? (const char *)memchr(uri, '?', (size_t)uri_len) : NULL;
        int plain_len = q ? (int)(q - uri) : uri_len;
        int doc_root_len = 0;
        const char *doc_root = lsi_session_get_doc_root(session, &doc_root_len);
        int still_dir = (!uri || plain_len <= 0 || uri[plain_len - 1] == '/' ||
                         (doc_root && doc_root_len > 0 &&
                          uri_is_dir_on_disk(session, doc_root, doc_root_len, uri, uri_len, NULL)));
        if (!still_dir) {
            lht_worker_scratch_t *auth_sc = lht_scratch_acquire();
            if (!auth_sc) {
                free(orig_tdir);
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
            char *dec = auth_sc->decoded;
            int dec_len = 0;
            if (early_decode_uri_plain(uri, uri_len, dec, (int)sizeof(auth_sc->decoded),
                                       &dec_len) != 0) {
                free(orig_tdir);
                lht_scratch_release(auth_sc);
                lsi_session_set_status(session, 400);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
            if (uri_has_dot_ht_segment(uri, uri_len) || uri_has_dot_ht_segment(dec, dec_len)) {
                free(orig_tdir);
                lht_scratch_release(auth_sc);
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
            if (!doc_root || doc_root_len <= 0) {
                free(orig_tdir);
                lht_scratch_release(auth_sc);
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }

            char *tdir = auth_sc->target_dir;
            int tdir_len =
                build_target_dir_buf(doc_root, doc_root_len, uri, uri_len, auth_sc->target_dir,
                                     sizeof(auth_sc->target_dir), auth_sc);
            lht_worker_scratch_t *dec_sc = lht_scratch_acquire();
            if (tdir_len < 0 || !dec_sc) {
                lht_scratch_release(dec_sc);
                free(orig_tdir);
                lht_scratch_release(auth_sc);
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
            int dec_tdir_len =
                build_target_dir_buf(doc_root, doc_root_len, dec, dec_len, dec_sc->target_dir,
                                     sizeof(dec_sc->target_dir), dec_sc);
            if (dec_tdir_len < 0) {
                lht_scratch_release(dec_sc);
                free(orig_tdir);
                lht_scratch_release(auth_sc);
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
            if (strcmp(dec_sc->target_dir, tdir) != 0)
                memcpy(tdir, dec_sc->target_dir, (size_t)dec_tdir_len + 1u);
            lht_scratch_release(dec_sc);

            int entered_subdir = (!orig_tdir || strcmp(tdir, orig_tdir) != 0);

            /* On stock OLS 1.7/1.8 (and custom autoIndexURI aliases outside doc_root),
             * HSPS_FILE_MAP rewrites an unresolved directory request to
             * `/_autoindex/default.php` (setting LS_AI_PATH) before HTTP_AUTH runs.
             * Deny directory listing with HTTP 403 when Options -Indexes is active. */
            if (rctx->indexes_state < 0 &&
                (uri_is_ols_autoindex(session, uri, uri_len, dec, dec_len) ||
                 (entered_subdir &&
                  !uri_maps_to_docroot_regular_file(session, doc_root, doc_root_len, uri,
                                                    plain_len) &&
                  !uri_maps_to_docroot_regular_file(session, doc_root, doc_root_len, dec,
                                                    dec_len)))) {
                lsi_log(session, LSI_LOG_DEBUG,
                        "mod_htaccess: autoindex handler denied by Options -Indexes");
                free(orig_tdir);
                lht_scratch_release(auth_sc);
                req_cache_clear(session);
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }

            free(orig_tdir);
            orig_tdir = NULL;

            const htaccess_dir_plan_t *prev_plan = req_cache_get_plan(session);
            if (prev_plan)
                htaccess_dir_plan_retain(prev_plan);
            const htaccess_directive_t *prev_dirs =
                prev_plan ? prev_plan->directives : req_cache_get(session);
            const htaccess_dir_plan_t *dirs_plan = prev_plan;
            const htaccess_directive_t *dirs = prev_dirs;
            int dirs_plan_owned = 0;
            int auth_ret = LSI_OK;
            int auth_push_active = 0;
            const void *auth_prev_ctx = NULL;
            htre_sidecar_lookup_fn auth_prev_fn = NULL;

            if ((!prev_plan && !dirs) || entered_subdir) {
                int dw_err = 0;
                dirs_plan = htaccess_dirwalk_plan_get(session, doc_root, tdir, &dw_err);
                if (dw_err != 0) {
                    htaccess_dir_plan_release(dirs_plan);
                    dirs_plan = NULL;
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    auth_ret = LSI_DENY;
                    goto auth_subdir_done;
                }
                dirs = dirs_plan ? dirs_plan->directives : NULL;
                dirs_plan_owned = 1;
            }
            if (dirs_plan) {
                htaccess_active_plan_push(dirs_plan, &auth_prev_ctx, &auth_prev_fn);
                auth_push_active = 1;
            }
            int custom_vhost_index = !uri_filename_is_common_index(uri, uri_len) ||
                                     !uri_filename_is_common_index(dec, dec_len);
            if (entered_subdir || custom_vhost_index) {
                rctx->rewrite_cache_veto = 1;
                if (cache_bridge_apply_veto_env(session, 1) != 0) {
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    auth_ret = LSI_DENY;
                    goto auth_subdir_done;
                }
            }

            int sub_new_bc = entered_subdir && bot_challenge_scope_changed(prev_dirs, dirs);
            int sub_new_rw = entered_subdir && rewrite_scope_changed(prev_dirs, dirs);

            if ((uri_has_php_extension(uri, uri_len) || uri_has_php_extension(dec, dec_len)) &&
                (mem_find_ci(uri, uri_len, "/wp-content/uploads/") ||
                 mem_find_ci(dec, dec_len, "/wp-content/uploads/") ||
                 (dirs && (scope_disables_php(dirs, uri, uri_len) ||
                           scope_disables_php(dirs, dec, dec_len))))) {
                lsi_log(session, LSI_LOG_INFO,
                        "mod_htaccess: blocked PHP vhost index in restricted scope: %.*s", uri_len,
                        uri);
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                auth_ret = LSI_DENY;
                goto auth_subdir_done;
            }

            if (!dirs) {
                if (entered_subdir) {
                    if (htaccess_env_snap_restore(session, rctx) != 0 ||
                        cache_bridge_apply_veto_env(session, 1) != 0) {
                        lsi_session_set_status(session, 500);
                        lsi_session_end_resp(session);
                        auth_ret = LSI_DENY;
                        goto auth_subdir_done;
                    }
                    if (rctx->vb_envs_exported)
                        clear_verified_bot_session_envs(session, rctx);
                    if (rctx->ai_envs_exported)
                        clear_ai_policy_session_envs(session, rctx);
                    if (dirs_plan_owned && dirs_plan) {
                        auth_ret = req_cache_store_plan_or_deny(session, dirs_plan);
                        dirs_plan = NULL;
                        dirs_plan_owned = 0;
                        goto auth_subdir_done;
                    } else {
                        req_cache_clear(session);
                    }
                }
            } else {
                if (htaccess_env_snap_restore(session, rctx) != 0) {
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    auth_ret = LSI_DENY;
                    goto auth_subdir_done;
                }

                int dest_ai_active = 0;
                if (entered_subdir) {
                    if (verified_bot_is_active(dirs)) {
                        rctx->vb_response_lock = 1;
                        vb_eval_opts_t vb_opts = {
                            .bundle_path_override = NULL,
                            .trusted_proxies_override = NULL,
                            .now_override = 0,
                            .reputation_fn = bc_peek_reputation_and_clearance,
                            .replay_fn = shm_atomic_vb_replay_insert,
                            .sim_http_fails = 0,
                            .sim_challenge_fails = 0,
                            .sim_pow_cleared = 0,
                            .sim_ip_blocked = 0,
                        };
                        if (exec_verified_bot_evaluate(session, dirs, &vb_opts, &rctx->vb_eval) !=
                            0) {
                            rctx->ai_self_responded = 1;
                            rctx->ai_headers_applied = 1;
                            rctx->vb_eval.headers_applied = 1;
                            lsi_session_set_status(session, 500);
                            lsi_session_set_resp_header(session, "Cache-Control", 13,
                                                        "private, no-store", 17);
                            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25,
                                                        "no-cache", 8);
                            lsi_session_end_resp(session);
                            auth_ret = LSI_DENY;
                            goto auth_subdir_done;
                        }
                        rctx->vb_envs_exported = 1;
                    } else if (rctx->vb_eval.active || rctx->vb_envs_exported) {
                        clear_verified_bot_session_envs(session, rctx);
                    }

                    dest_ai_active = ai_policy_has_any_directive(dirs);
                    if (dest_ai_active) {
                        if (exec_ai_policy_classify_ex(session, dirs, &rctx->vb_eval,
                                                       &rctx->ai_eval) != 0) {
                            rctx->ai_self_responded = 1;
                            rctx->ai_headers_applied = 1;
                            lsi_session_set_status(session, 500);
                            lsi_session_set_resp_header(session, "Cache-Control", 13,
                                                        "private, no-store", 17);
                            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25,
                                                        "no-cache", 8);
                            lsi_session_end_resp(session);
                            auth_ret = LSI_DENY;
                            goto auth_subdir_done;
                        }
                        rctx->ai_envs_exported = 1;
                    } else if (rctx->ai_eval.active || rctx->ai_envs_exported) {
                        clear_ai_policy_session_envs(session, rctx);
                    }
                }

                if ((dirs_plan && htaccess_req_ctx_if_latch_reset(rctx, dirs_plan) != 0) ||
                    eval_scope_cond_env(session, rctx, dirs, uri, uri_len, dec, dec_len) != 0) {
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    auth_ret = LSI_DENY;
                    goto auth_subdir_done;
                }

                int ip_len = 0;
                int esi_forged = 0;
                char client_ip_buf[64] = {0};
                const char *client_ip = htaccess_get_effective_remote_addr(
                    session, client_ip_buf, sizeof(client_ip_buf), &ip_len, &esi_forged);
                if (esi_forged) {
                    lsi_session_set_status(session, 403);
                    lsi_session_end_resp(session);
                    auth_ret = LSI_DENY;
                    goto auth_subdir_done;
                }
                int method_len = 0;
                const char *http_method = lsi_session_get_method(session, &method_len);
                auth_cfg_t top_auth_cfg;
                auth_collect_config(dirs, NULL, &top_auth_cfg);
                int auth_failed = 0;
                if (eval_scope_acl_and_auth(session, dirs, client_ip, &top_auth_cfg,
                                            &auth_failed)) {
                    if (auth_failed && client_ip && ip_len > 0)
                        exec_brute_force(session, dirs, client_ip, BF_COUNT_ALWAYS);
                    lsi_session_end_resp(session);
                    auth_ret = LSI_DENY;
                    goto auth_subdir_done;
                }
                if (eval_files_acl_gates(session, uri, uri_len, dec, dec_len, client_ip, ip_len,
                                         dirs, &top_auth_cfg) != 0) {
                    auth_ret = LSI_DENY;
                    goto auth_subdir_done;
                }
                for (const htaccess_directive_t *d = dirs; d; d = d->next) {
                    if ((d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) && http_method &&
                        limit_should_exec(d, http_method)) {
                        int lim_auth = 0;
                        if (container_acl_denies(d->data.limit.children, session, client_ip,
                                                 &top_auth_cfg, &lim_auth)) {
                            if (lim_auth && client_ip && ip_len > 0)
                                exec_brute_force(session, dirs, client_ip, BF_COUNT_ALWAYS);
                            lsi_session_end_resp(session);
                            auth_ret = LSI_DENY;
                            goto auth_subdir_done;
                        }
                    }
                }
                const htaccess_directive_t *scan = dirs;
                while (scan) {
                    if (scan->type == DIR_IF) {
                        int has_acl = 0;
                        for (const htaccess_directive_t *c = scan;
                             c && (c == scan || c->type == DIR_ELSEIF || c->type == DIR_ELSE);
                             c = c->next) {
                            if (container_has_acl_or_auth(c->data.if_block.children)) {
                                has_acl = 1;
                                break;
                            }
                        }
                        if (!has_acl && htaccess_req_ctx_if_latch_get(rctx, scan) == 0) {
                            const htaccess_directive_t *c = scan->next;
                            while (c && (c->type == DIR_ELSEIF || c->type == DIR_ELSE))
                                c = c->next;
                            scan = c;
                            continue;
                        }
                        const htaccess_directive_t *after = NULL;
                        int if_err = 0;
                        const htaccess_directive_t *chosen =
                            select_req_if_branch(session, scan, &after, &if_err);
                        if (if_err) {
                            lsi_session_set_status(session, 500);
                            lsi_session_end_resp(session);
                            auth_ret = LSI_DENY;
                            goto auth_subdir_done;
                        }
                        if (chosen) {
                            int if_auth = 0;
                            if (container_acl_denies(chosen->data.if_block.children, session,
                                                     client_ip, &top_auth_cfg, &if_auth)) {
                                if (if_auth && client_ip && ip_len > 0)
                                    exec_brute_force(session, dirs, client_ip, BF_COUNT_ALWAYS);
                                lsi_session_end_resp(session);
                                auth_ret = LSI_DENY;
                                goto auth_subdir_done;
                            }
                        }
                        scan = after;
                    } else {
                        scan = scan->next;
                    }
                }

                int auth_follow = 0;
                for (const htaccess_directive_t *d = dirs; d; d = d->next) {
                    if (d->type == DIR_OPTIONS && d->data.options.follow_symlinks != 0)
                        auth_follow = d->data.options.follow_symlinks;
                }
                if (auth_follow < 0 &&
                    (request_path_uses_symlink(doc_root, doc_root_len, uri, uri_len) ||
                     request_path_uses_symlink(doc_root, doc_root_len, dec, dec_len))) {
                    lsi_session_set_status(session, 403);
                    lsi_session_end_resp(session);
                    auth_ret = LSI_DENY;
                    goto auth_subdir_done;
                }

                int auth_rl_chal = 0;
                if (entered_subdir) {
                    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
                        if (d->type == DIR_RATE_LIMIT && !ratelimit_present_in_prev(prev_dirs, d)) {
                            int rl_rc = exec_ratelimit_scoped(session, d, dirs);
                            if (rl_rc == RL_THROTTLED || rl_rc == RL_BANNED) {
                                auth_ret = LSI_DENY;
                                goto auth_subdir_done;
                            }
                            if (rl_rc == RL_CHALLENGE_REQUIRED) {
                                auth_rl_chal = 1;
                                continue;
                            }
                            if (rl_rc != LSI_OK) {
                                lsi_session_set_status(session, 403);
                                lsi_session_end_resp(session);
                                auth_ret = LSI_DENY;
                                goto auth_subdir_done;
                            }
                        }
                    }
                }

                int auth_bf_chal = 0;
                int auth_bf_drop = 0;
                if (client_ip && ip_len > 0) {
                    int bf_rc = exec_brute_force(session, dirs, client_ip, BF_COUNT_POST);
                    if (bf_rc == LSI_ERROR) {
                        auth_ret = LSI_DENY;
                        goto auth_subdir_done;
                    }
                    if (bf_rc == BF_CHALLENGE_REQUIRED) {
                        auth_bf_chal = 1;
                    } else if (bf_rc == BF_CHALLENGE_DROP_REQUIRED) {
                        auth_bf_chal = 1;
                        auth_bf_drop = 1;
                    }
                }

                int auth_ai_chal = 0;
                if (dest_ai_active) {
                    int ai_rc = exec_ai_policy_enforce(session, &rctx->ai_eval);
                    if (ai_rc == AI_POLICY_RC_DENY) {
                        rctx->ai_self_responded = 1;
                        rctx->ai_headers_applied = 1;
                        lsi_session_end_resp(session);
                        auth_ret = LSI_DENY;
                        goto auth_subdir_done;
                    }
                    if (ai_rc == AI_POLICY_RC_CHALLENGE)
                        auth_ai_chal = 1;
                }

                if (sub_new_bc || auth_rl_chal || auth_bf_chal || auth_ai_chal ||
                    (!rctx->challenge_early_passed && scope_has_uri_bot_challenge(dirs))) {
                    if (sub_new_bc)
                        rctx->challenge_early_passed = 0;
                    bc_gate_input_t bc_in = {
                        BC_PHASE_EARLY, auth_rl_chal, auth_bf_chal, auth_bf_drop, auth_ai_chal,
                    };
                    int bc_rc = exec_bot_challenge_gate(session, dirs, tdir, &bc_in);
                    if (bc_rc == BC_OFF) {
                        if (auth_bf_chal || auth_ai_chal) {
                            if (auth_ai_chal) {
                                if (!rctx->ai_headers_applied) {
                                    exec_ai_policy_apply_resp_headers(session, &rctx->ai_eval);
                                    rctx->ai_headers_applied = 1;
                                }
                                rctx->ai_self_responded = 1;
                                lsi_session_set_resp_header(session, "Cache-Control", 13,
                                                            "private, no-store", 17);
                                lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control",
                                                            25, "no-cache", 8);
                            }
                            lsi_session_set_status(session, 403);
                            if (auth_bf_drop)
                                lsi_session_add_resp_header(session, "Connection", 10, "close", 5);
                            lsi_session_end_resp(session);
                            auth_ret = LSI_DENY;
                            goto auth_subdir_done;
                        }
                        if (auth_rl_chal) {
                            lsi_session_set_status(session, 429);
                            lsi_session_end_resp(session);
                            auth_ret = LSI_DENY;
                            goto auth_subdir_done;
                        }
                    }
                    if (bc_rc == BC_ALTCHA_WAIT_BODY) {
                        lsi_session_set_status(session, 403);
                        lsi_session_end_resp(session);
                        auth_ret = LSI_DENY;
                        goto auth_subdir_done;
                    }
                    if (bc_rc == BC_CHALLENGE || bc_rc == BC_REDIRECT || bc_rc == BC_DENY) {
                        if (auth_ai_chal) {
                            if (!rctx->ai_headers_applied) {
                                exec_ai_policy_apply_resp_headers(session, &rctx->ai_eval);
                                rctx->ai_headers_applied = 1;
                            }
                            if (bc_rc == BC_DENY)
                                rctx->ai_self_responded = 1;
                        }
                        auth_ret = LSI_DENY;
                        goto auth_subdir_done;
                    }
                }

                for (const htaccess_directive_t *d = dirs; d; d = d->next) {
                    int redir_rc = 0;
                    if (d->type == DIR_REDIRECT)
                        redir_rc = exec_redirect(session, d);
                    else if (d->type == DIR_REDIRECT_MATCH)
                        redir_rc = exec_redirect_match(session, d);
                    if (redir_rc > 0) {
                        if (dirs_plan_owned) {
                            auth_ret = req_cache_store_plan_or_deny(session, dirs_plan);
                            dirs_plan = NULL;
                            dirs_plan_owned = 0;
                        }
                        goto auth_subdir_done;
                    }
                }

                int auth_idx_state = rctx->indexes_state;
                for (const htaccess_directive_t *d = dirs; d; d = d->next) {
                    if (d->type == DIR_SETENV) {
                        if (exec_setenv(session, d) != LSI_OK) {
                            lsi_session_set_status(session, 500);
                            lsi_session_end_resp(session);
                            auth_ret = LSI_DENY;
                            goto auth_subdir_done;
                        }
                    } else if (entered_subdir) {
                        if (d->type == DIR_PHP_VALUE || d->type == DIR_PHP_FLAG ||
                            d->type == DIR_PHP_ADMIN_VALUE || d->type == DIR_PHP_ADMIN_FLAG) {
                            int php_rc = LSI_OK;
                            if (d->type == DIR_PHP_VALUE)
                                php_rc = exec_php_value(session, d);
                            else if (d->type == DIR_PHP_FLAG)
                                php_rc = exec_php_flag(session, d);
                            else if (d->type == DIR_PHP_ADMIN_VALUE)
                                php_rc = exec_php_admin_value(session, d);
                            else
                                php_rc = exec_php_admin_flag(session, d);
                            if (php_rc != LSI_OK) {
                                lsi_session_set_status(session, 500);
                                lsi_session_end_resp(session);
                                auth_ret = LSI_DENY;
                                goto auth_subdir_done;
                            }
                        } else if (d->type == DIR_REQUEST_HEADER_SET ||
                                   d->type == DIR_REQUEST_HEADER_UNSET) {
                            exec_request_header(session, d);
                        } else if (d->type == DIR_OPTIONS) {
                            exec_options(session, d);
                            if (d->data.options.indexes != 0)
                                auth_idx_state = d->data.options.indexes;
                        }
                    }
                }
                if (entered_subdir)
                    rctx->indexes_state = auth_idx_state;

                scan = dirs;
                while (scan) {
                    if (scan->type == DIR_IF) {
                        int term = eval_if_chain(session, &scan, exec_if_child_request);
                        if (term < 0) {
                            lsi_session_set_status(session, 500);
                            lsi_session_end_resp(session);
                            auth_ret = LSI_DENY;
                            goto auth_subdir_done;
                        }
                        if (term > 0) {
                            if (dirs_plan_owned) {
                                auth_ret = req_cache_store_plan_or_deny(session, dirs_plan);
                                dirs_plan = NULL;
                                dirs_plan_owned = 0;
                            }
                            goto auth_subdir_done;
                        }
                    } else {
                        scan = scan->next;
                    }
                }

                if (sub_new_rw) {
                    int sub_rw = exec_rewrite_rules(session, dirs);
                    if (sub_rw >= 400 && sub_rw <= 599) {
                        lsi_session_set_status(session, sub_rw);
                        lsi_session_end_resp(session);
                        auth_ret = LSI_DENY;
                        goto auth_subdir_done;
                    }
                    if (sub_rw >= 300 && sub_rw <= 399) {
                        if (dirs_plan_owned) {
                            auth_ret = req_cache_store_plan_or_deny(session, dirs_plan);
                            dirs_plan = NULL;
                            dirs_plan_owned = 0;
                        }
                        goto auth_subdir_done;
                    }
                    bc_gate_input_t late_in = {BC_PHASE_LATE, 0, 0, 0, 0};
                    int late_rc = exec_bot_challenge_gate(session, dirs, tdir, &late_in);
                    if (late_rc == BC_ALTCHA_WAIT_BODY) {
                        lsi_session_set_status(session, 403);
                        lsi_session_end_resp(session);
                        auth_ret = LSI_DENY;
                        goto auth_subdir_done;
                    }
                    if (late_rc == BC_CHALLENGE || late_rc == BC_REDIRECT || late_rc == BC_DENY) {
                        auth_ret = LSI_DENY;
                        goto auth_subdir_done;
                    }
                }

                if (dirs_plan_owned) {
                    if (req_cache_store_plan_or_deny(session, dirs_plan) != LSI_OK) {
                        dirs_plan = NULL;
                        dirs_plan_owned = 0;
                        auth_ret = LSI_DENY;
                        goto auth_subdir_done;
                    }
                    dirs_plan = NULL;
                    dirs_plan_owned = 0;
                } else {
                    cache_bridge_state_t auth_st;
                    htaccess_collect_cache_state_active(session, dirs, &auth_st);
                    rctx->esi_enabled = auth_st.esi_enable_on ? 1 : 0;
                    rctx->esi_resolved = 1;
                    if (cache_bridge_state_has_esi(&auth_st))
                        rctx->esi_cache_veto = 1;
                    if (auth_st.esi_enable_on || cache_bridge_state_has_esi(&auth_st) ||
                        cache_bridge_state_should_disable_lookup(&auth_st) ||
                        rctx->esi_cache_veto || rctx->rewrite_cache_veto) {
                        if (cache_bridge_apply_veto_env(session, 1) != 0) {
                            lsi_session_set_status(session, 500);
                            lsi_session_end_resp(session);
                            auth_ret = LSI_DENY;
                            goto auth_subdir_done;
                        }
                    }
                }
            }

        auth_subdir_done:
            if (auth_push_active)
                htaccess_active_plan_pop(auth_prev_ctx, auth_prev_fn);
            if (dirs_plan_owned && dirs_plan) {
                if (rctx && rctx->if_latched_plan == dirs_plan)
                    (void)htaccess_req_ctx_if_latch_reset(rctx, NULL);
                htaccess_dir_plan_release(dirs_plan);
            }
            if (prev_plan)
                htaccess_dir_plan_release(prev_plan);
            lht_scratch_release(auth_sc);
            if (auth_ret != LSI_OK)
                return auth_ret;
        } else {
            /* When mod_cache got an LSCache HIT at URI_MAP -10, OLS assigns
             * handler type "module" and skips HSPS_FILE_MAP (leaving URI on the
             * directory path, e.g. "/"). Allow that cache HIT through ONLY when
             * early/request hooks did not veto cache, no DirectoryIndex override
             * is present, and orig_tdir contains a regular non-symlink local
             * common index file; otherwise enforce Options -Indexes with 403. */
            const char *ht = lsi_session_get_req_handler_type(session);
            int req_handler_reg =
                (g_api && g_api->is_req_handler_registered &&
                 g_api->is_req_handler_registered((const lsi_session_t *)session) > 0)
                    ? 1
                    : 0;
            const htaccess_directive_t *cached_dirs = req_cache_get(session);
            int safe_local = (orig_tdir && dir_has_safe_local_index(session, orig_tdir)) ? 1 : 0;
            int has_di = dirs_has_directory_index(cached_dirs, 0);
            int is_lscache_module_hit =
                ((req_handler_reg || (ht && strcasecmp(ht, "module") == 0)) &&
                 !rctx->rewrite_cache_veto && !rctx->esi_cache_veto && safe_local && !has_di);
            /* On warm OLS 1.9.6 StaticUrlFileCache HITs for directory URIs (e.g. GET /),
             * HttpSession::preUriMap() sets env modcache=0 before URI_MAP (-20) without
             * setting cache-control, and HttpReq::processURIEx() takes the cached
             * m_pUrlStaticFileData fast path setting m_pRealPath=NULL and leaving
             * req_uri on the directory path. By contrast, OLS 1.9.6 native AutoIndex
             * ALWAYS sets m_pRealPath=&m_sRealPathStore (non-NULL directory path) in
             * processPath(). Allow the static cache HIT through ONLY when:
             *   1. preUriMap() signalled a warm StaticUrlFileCache HIT before URI_MAP -20
             *   2. lsi_session_get_req_file_path() is NULL/empty (proving NOT native AutoIndex)
             *   3. No DirectoryIndex override exists in .htaccess
             *   4. orig_tdir contains a regular non-symlink local static index file
             *   5. No <Files>/<FilesMatch>/<If>/URI-dependent rule in .htaccess depends
             *      on the resolved index filename. */
            int rfp_len = 0;
            const char *rfp = lsi_session_get_req_file_path(session, &rfp_len);
            int has_req_file_path = (rfp != NULL && rfp_len > 0) ? 1 : 0;
            int safe_static_local =
                (orig_tdir && dir_has_safe_static_local_index(session, orig_tdir)) ? 1 : 0;
            int is_ols_static_index_hit =
                (!is_lscache_module_hit && rctx->ols_static_url_cache_pre_hit &&
                 !has_req_file_path && !has_di && safe_static_local &&
                 !dir_unresolved_index_needs_cache_veto(session, orig_tdir, uri, uri_len,
                                                        cached_dirs));
            if (rctx->indexes_state < 0 && !is_lscache_module_hit && !is_ols_static_index_hit) {
                lsi_log(session, LSI_LOG_DEBUG,
                        "mod_htaccess: directory listing denied by Options -Indexes "
                        "(reg=%d ht=%s rw_veto=%d esi_veto=%d safe_local=%d has_di=%d "
                        "pre_sfc=%d has_rfp=%d)",
                        req_handler_reg, ht ? ht : "(null)", rctx->rewrite_cache_veto,
                        rctx->esi_cache_veto, safe_local, has_di,
                        (int)rctx->ols_static_url_cache_pre_hit, has_req_file_path);
                free(orig_tdir);
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                return LSI_DENY;
            }
            free(orig_tdir);
        }
    }

    if (rctx && !rctx->nogzip_committed && rctx->nogzip_state != 0 &&
        static_uri_ready_for_handler(session)) {
        (void)htaccess_env_commit_nogzip(session, rctx);
    }
    return LSI_OK;
}

LHT_INTERNAL int on_rcvd_resp_header(lsi_session_t *session)
{
    if (!session)
        return LSI_OK;

    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
    if (rctx && rctx->nogzip_state != 0 && !rctx->nogzip_committed)
        (void)htaccess_env_commit_nogzip(session, rctx);
    int cache_hit = response_is_local_lscache_hit(session);

    /* Capture upstream ESI and rewrite/LSCache opt-outs BEFORE exec_cache_bridge or Header
     * directives can overwrite X-LiteSpeed-Cache-Control! */
    int upstream_esi = 0;
    int pre_optout = 0;
    {
        if (!cache_hit)
            capture_upstream_lscache_policy(session, rctx, &upstream_esi, &pre_optout);
        int env_esi = 0;
        int env_optout = 0;
        inspect_session_cache_env(session, &env_esi, &env_optout);
        if (env_esi)
            upstream_esi = 1;
        if (env_optout)
            pre_optout = 1;
        if (rctx) {
            if (upstream_esi)
                rctx->esi_cache_veto = 1;
            if (pre_optout)
                rctx->rewrite_cache_veto = 1;
        }
    }

    const htaccess_dir_plan_t *plan = rctx ? rctx->plan : NULL;
    const htaccess_directive_t *directives =
        plan ? plan->directives : (rctx ? rctx->directives : NULL);
    int owned_plan = 0;

    if (!plan && !directives) {
        int doc_root_len = 0;
        const char *doc_root = lsi_session_get_doc_root(session, &doc_root_len);
        int uri_len = 0;
        const char *uri = lsi_session_get_uri(session, &uri_len);
        if (doc_root && doc_root_len > 0 && uri && uri_len > 0) {
            lht_worker_scratch_t *sc = lht_scratch_acquire();
            lht_tdir_info_t tdir_info;
            int tlen =
                sc ? build_target_dir_buf_ex(doc_root, doc_root_len, uri, uri_len, sc->target_dir,
                                             sizeof(sc->target_dir), sc, &tdir_info, 0)
                   : -1;
            if (sc && tlen >= 0) {
                int dw_err = 0;
                plan = htaccess_dirwalk_plan_get_ex(session, doc_root, sc->target_dir,
                                                    tdir_info.resolved_doc_root,
                                                    tdir_info.verified_no_symlinks, &dw_err);
                if (dw_err) {
                    htaccess_dir_plan_release(plan);
                    plan = NULL;
                    pre_optout = 1;
                    if (rctx)
                        rctx->upstream_cache_veto = 1;
                } else if (plan) {
                    owned_plan = 1;
                    directives = plan->directives;
                }
            } else {
                pre_optout = 1;
                if (rctx)
                    rctx->upstream_cache_veto = 1;
            }
            lht_scratch_release(sc);
        }
    }

    uint64_t fm = plan ? plan->feature_mask : ~0ULL;
    int has_rcvd_dirs = (directives && (fm & LHT_FEAT_RCVD_RESP_ANY));
    const void *prev_plan_ctx = NULL;
    htre_sidecar_lookup_fn prev_plan_fn = NULL;
    if (plan && has_rcvd_dirs)
        htaccess_active_plan_push(plan, &prev_plan_ctx, &prev_plan_fn);

    cache_bridge_state_t active_state;
    cache_bridge_state_init(&active_state);
    int upstream_cc_optout = 0;
    int upstream_private = 0;
    htaccess_cc_snapshot_t orig_cc;
    int has_orig_cc_snap = 0;

    if (has_rcvd_dirs) {
        if (fm & (LHT_FEAT_CACHE | LHT_FEAT_ESI | LHT_FEAT_IF))
            htaccess_collect_cache_state_active(session, directives, &active_state);
        if (rctx) {
            rctx->esi_enabled = active_state.esi_enable_on ? 1 : 0;
            rctx->esi_resolved = 1;
        }
        if ((fm & LHT_FEAT_REWRITE) && !pre_optout && !(rctx && rctx->rewrite_cache_veto)) {
            if (rewrite_native_inspect_cache_optout(session, directives,
                                                    dirs_top_rewrite_base(directives))) {
                pre_optout = 1;
                if (rctx)
                    rctx->rewrite_cache_veto = 1;
            }
        }
        if (!cache_hit) {
            exec_header_reset_shadow_session(session);
            /* Snapshot upstream Cache-Control BEFORE temporary policy evaluation so
             * mod_cache::createEntry() stores unedited headers and HITs never duplicate
             * or poison per-request Cache-Control edits. */
            int snap_ok = (htaccess_cc_snapshot_capture(session, &orig_cc) == 0);
            has_orig_cc_snap = 1;

            /* Capture upstream Cache-Control vetoes and privacy restriction BEFORE
             * Header directives mutate or unset Cache-Control / X-LiteSpeed-Cache-Control. */
            upstream_private = !snap_ok || htaccess_response_cache_control_is_private(session);
            upstream_cc_optout =
                !snap_ok || htaccess_response_cache_control_vetoes_store(session, &active_state);
            if (!snap_ok)
                pre_optout = 1;
            if (rctx) {
                if (upstream_private)
                    rctx->upstream_private_lock = 1;
                if (upstream_cc_optout)
                    rctx->upstream_cache_veto = 1;
            }

            if (snap_ok) {
                /* Resolve Cache-Control edits across top-level/<Files>/<FilesMatch>/<If> BEFORE
                 * cache_bridge_exec_state evaluates post-override Cache-Control preconditions. */
                if (fm & (LHT_FEAT_HEADER | LHT_FEAT_IF | LHT_FEAT_FILES | LHT_FEAT_FILES_MATCH))
                    htaccess_apply_cache_headers_active(session, directives,
                                                        HTACCESS_CACHE_WALK_HDR_CACHE_CONTROL);
                if ((fm & (LHT_FEAT_CACHE | LHT_FEAT_ESI)) && !pre_optout && !upstream_cc_optout &&
                    !(rctx && (rctx->rewrite_cache_veto || rctx->upstream_cache_veto))) {
                    cache_bridge_exec_state(session, &active_state);
                }
                /* Apply mod_cache X-LiteSpeed-* Header overrides across
                 * top-level/<Files>/<FilesMatch>/<If> BEFORE OLS mod_cache::createEntry
                 * (LSI_HOOK_LAST + 1). X-LiteSpeed-Cache stays at send time. */
                if (fm & (LHT_FEAT_HEADER | LHT_FEAT_IF | LHT_FEAT_FILES | LHT_FEAT_FILES_MATCH))
                    htaccess_apply_cache_headers_active(session, directives,
                                                        HTACCESS_CACHE_WALK_HDR_LITESPEED);
            }
        }
        if (rctx) {
            rctx->cache_bridge_applied = 1;
            if (cache_hit)
                rctx->local_cache_hit = 1;
            else
                rctx->rcvd_cache_headers_applied = 1;
        }
    } else if (!cache_hit) {
        if (directives && rctx) {
            rctx->esi_enabled = 0;
            rctx->esi_resolved = 1;
        }
        upstream_private = htaccess_response_cache_control_is_private(session);
        upstream_cc_optout = htaccess_response_cache_control_vetoes_store(session, NULL);
        if (rctx) {
            if (upstream_private)
                rctx->upstream_private_lock = 1;
            if (upstream_cc_optout)
                rctx->upstream_cache_veto = 1;
        }
    }

    int resp_cc_optout = 0;
    if (!cache_hit) {
        resp_cc_optout = has_rcvd_dirs
                             ? htaccess_response_cache_control_vetoes_store(session, &active_state)
                             : upstream_cc_optout;
    }
    int guard_rc = 0;
    int needs_guard =
        has_rcvd_dirs || cache_hit || upstream_esi || pre_optout || upstream_cc_optout ||
        resp_cc_optout ||
        (rctx &&
         (rctx->vb_response_lock || rctx->vb_eval.active || rctx->edge_auth_cache_lock ||
          rctx->ai_eval.vary_sig_headers || rctx->esi_enabled || rctx->esi_cache_veto ||
          rctx->rewrite_cache_veto || rctx->upstream_cache_veto || rctx->upstream_private_lock));
    if (needs_guard) {
        guard_rc = enforce_lscache_esi_and_vb_guard(
            session, rctx, has_rcvd_dirs ? directives : NULL, 1, directives ? &active_state : NULL,
            upstream_esi, pre_optout || upstream_cc_optout || resp_cc_optout);
    }

    int restore_rc = 0;
    if (has_orig_cc_snap) {
        int vb_locked =
            (rctx && (rctx->vb_response_lock || rctx->vb_eval.active ||
                      rctx->edge_auth_cache_lock || rctx->ai_eval.vary_sig_headers)) ||
            (directives && (fm & LHT_FEAT_VERIFIED_BOT) && verified_bot_is_active(directives));
        restore_rc =
            htaccess_cc_snapshot_restore_and_free(session, &orig_cc, guard_rc == 0 && !vb_locked);
        exec_header_reset_shadow_session(session);
    }

    if (plan && has_rcvd_dirs)
        htaccess_active_plan_pop(prev_plan_ctx, prev_plan_fn);
    if (owned_plan && plan)
        htaccess_dir_plan_release(plan);

    if (guard_rc != 0 || restore_rc != 0) {
        if (rctx) {
            rctx->drop_resp_body = 1;
            rctx->ai_self_responded = 1;
        }
        lsi_session_set_status(session, 500);
        lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
        (void)lsi_session_suppress_resp_body(session, &MNAME);
        return LSI_ERROR;
    }
    return LSI_OK;
}

/* ------------------------------------------------------------------ */
/*  Response-phase hook callback (19.3)                                */
/* ------------------------------------------------------------------ */

/**
 * on_send_resp_header — called at LSI_HKPT_SEND_RESP_HEADER.
 *
 * Flow:
 * 1. Get doc_root and URI, build target directory
 * 2. Call DirWalker to get merged directives
 * 3. Extract filename from URI for FilesMatch
 * 4. Execute response-phase directives:
 *    a. Header / RequestHeader directives
 *    b. FilesMatch conditional blocks
 *    c. Expires directives
 *    d. ErrorDocument directives
 * 5. Free directives and return
 */
LHT_INTERNAL int on_send_resp_header(lsi_session_t *session)
{
    /* v2.6.0: Opt-in HTTP 401/403/404 response error trigger tracking +
     * X-LiteHTTPD-Challenge diagnostic header. Runs before directive lookup
     * so upstream/static 404s are always recorded and 200 OK incurs zero SHM writes. */
    htaccess_req_ctx_t *rctx_resp = htaccess_req_ctx_get(session, 0);
    if (rctx_resp) {
        if (rctx_resp->nogzip_state != 0 && !rctx_resp->nogzip_committed)
            (void)htaccess_env_commit_nogzip(session, rctx_resp);
        if (rctx_resp->challenge_fail_limit > 0 && !rctx_resp->challenge_self_denied &&
            rctx_resp->challenge_ip_key[0]) {
            int st = lsi_session_get_status(session);
            if (st == 401 || st == 403 || st == 404) {
                (void)shm_atomic_http_fail_inc(rctx_resp->challenge_ip_key, time(NULL),
                                               rctx_resp->challenge_fail_window, NULL);
            }
        }
        if (rctx_resp->challenge_debug_reason[0]) {
            lsi_session_set_resp_header(session, "X-LiteHTTPD-Challenge", 21,
                                        rctx_resp->challenge_debug_reason,
                                        (int)strlen(rctx_resp->challenge_debug_reason));
        }
        if (rctx_resp->plan && !(rctx_resp->plan->feature_mask & LHT_FEAT_SEND_RESP_ANY) &&
            !rctx_resp->vb_response_lock && !rctx_resp->vb_eval.active &&
            !rctx_resp->edge_auth_cache_lock && !rctx_resp->ai_eval.vary_sig_headers &&
            !rctx_resp->rewrite_cache_veto && !rctx_resp->esi_cache_veto &&
            !rctx_resp->upstream_cache_veto && !rctx_resp->upstream_private_lock) {
            if (rctx_resp->hdr_shadow.count > 0)
                htaccess_hdr_shadow_reset(&rctx_resp->hdr_shadow);
            htaccess_req_ctx_set_plan(rctx_resp, NULL);
            return LSI_OK;
        }
    }

    int uri_len = 0;
    const char *uri = lsi_session_get_uri(session, &uri_len);
    if (!uri || uri_len <= 0)
        return LSI_OK;

    /* Reset per-session Header shadow table before response-phase Header pass */
    if (rctx_resp && rctx_resp->hdr_shadow.count > 0)
        htaccess_hdr_shadow_reset(&rctx_resp->hdr_shadow);

    /* Try cached plan/directives from URI_MAP phase first (per-session LSI_DATA_HTTP) */
    const htaccess_dir_plan_t *plan = rctx_resp ? rctx_resp->plan : NULL;
    const htaccess_directive_t *directives =
        plan ? plan->directives : (rctx_resp ? rctx_resp->directives : NULL);
    int cached = (plan != NULL || directives != NULL);
    int owned_plan = 0;

    if (!plan && !directives) {
        int doc_root_len = 0;
        const char *doc_root = lsi_session_get_doc_root(session, &doc_root_len);
        if (!doc_root || doc_root_len <= 0)
            return LSI_OK;

        /* Cache miss — build target dir and fetch plan */
        lht_worker_scratch_t *sc = lht_scratch_acquire();
        if (!sc)
            return LSI_OK;
        lht_tdir_info_t tdir_info;
        int tlen = build_target_dir_buf_ex(doc_root, doc_root_len, uri, uri_len, sc->target_dir,
                                           sizeof(sc->target_dir), sc, &tdir_info, 0);
        if (tlen < 0) {
            lht_scratch_release(sc);
            return LSI_OK;
        }
        int dw_err = 0;
        plan = htaccess_dirwalk_plan_get_ex(session, doc_root, sc->target_dir,
                                            tdir_info.resolved_doc_root,
                                            tdir_info.verified_no_symlinks, &dw_err);
        lht_scratch_release(sc);
        if (dw_err) {
            htaccess_dir_plan_release(plan);
            return LSI_OK;
        }
        owned_plan = (plan != NULL);
        directives = plan ? plan->directives : NULL;
    }

    uint64_t fm = plan ? plan->feature_mask : ~0ULL;
    if (plan && !(fm & LHT_FEAT_SEND_RESP_ANY)) {
        int has_lock =
            rctx_resp && (rctx_resp->vb_response_lock || rctx_resp->vb_eval.active ||
                          rctx_resp->ai_eval.vary_sig_headers || rctx_resp->rewrite_cache_veto ||
                          rctx_resp->esi_cache_veto || rctx_resp->upstream_cache_veto ||
                          rctx_resp->upstream_private_lock || rctx_resp->edge_auth_cache_lock);
        if (!has_lock) {
            if (cached)
                req_cache_clear(session);
            else if (owned_plan)
                htaccess_dir_plan_release(plan);
            return LSI_OK;
        }
    }

    if (!directives) {
        /* Preserve VerifiedBot & LSCache veto response guards even if an internal rewrite
         * transitioned into a directory with zero directives! */
        htaccess_req_ctx_t *rctx_vb_empty = htaccess_req_ctx_get(session, 0);
        int empty_ret = LSI_OK;
        if (rctx_vb_empty && rctx_vb_empty->vb_response_lock) {
            if (exec_verified_bot_apply_resp_headers(session, &rctx_vb_empty->vb_eval) != 0) {
                rctx_vb_empty->drop_resp_body = 1;
                rctx_vb_empty->ai_self_responded = 1;
                lsi_session_set_status(session, 500);
                lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
                lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache",
                                            8);
                int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
                empty_ret = (sup_rc == 0) ? LSI_OK : LSI_ERROR;
                goto send_resp_empty_out;
            }
        }
        if (rctx_vb_empty &&
            (rctx_vb_empty->rewrite_cache_veto || rctx_vb_empty->esi_cache_veto ||
             rctx_vb_empty->upstream_cache_veto || rctx_vb_empty->upstream_private_lock ||
             rctx_vb_empty->edge_auth_cache_lock)) {
            if (enforce_lscache_esi_and_vb_guard(session, rctx_vb_empty, NULL, 0, NULL, 0, 0) !=
                0) {
                rctx_vb_empty->drop_resp_body = 1;
                rctx_vb_empty->ai_self_responded = 1;
                lsi_session_set_status(session, 500);
                int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
                empty_ret = (sup_rc == 0) ? LSI_OK : LSI_ERROR;
            }
        }
    send_resp_empty_out:
        if (cached)
            req_cache_clear(session);
        else if (owned_plan)
            htaccess_dir_plan_release(plan);
        return empty_ret;
    }

    int send_ret = LSI_OK;
    int latch_bound_uncached = 0;
    const void *prev_plan_ctx = NULL;
    htre_sidecar_lookup_fn prev_plan_fn = NULL;
    if (plan)
        htaccess_active_plan_push(plan, &prev_plan_ctx, &prev_plan_fn);

    /* Ensure per-request <If> latch storage is bound whenever a frozen plan contains <If>.
     * Preserve existing latches when response phase executes the same dir_plan_t already
     * evaluated in request phase (only reset if unbound or plan pointer/count changed). */
    if (plan && (fm & LHT_FEAT_IF)) {
        htaccess_req_ctx_t *rctx_if = htaccess_req_ctx_get(session, 1);
        int need_latch_bind = !rctx_if || rctx_if->if_latched_plan != plan ||
                              rctx_if->if_latched_count != plan->if_node_count;
        if (!rctx_if || (need_latch_bind && htaccess_req_ctx_if_latch_reset(rctx_if, plan) != 0)) {
            if (rctx_if) {
                rctx_if->drop_resp_body = 1;
                rctx_if->ai_self_responded = 1;
            }
            lsi_session_set_status(session, 500);
            lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
            int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
            send_ret = (sup_rc == 0) ? LSI_OK : LSI_ERROR;
            goto send_resp_out;
        }
        if (!cached && need_latch_bind)
            latch_bound_uncached = 1;
    }

    /* Extract filename for FilesMatch */
    const char *filename = htaccess_extract_filename(uri, uri_len);

    /* (a0-vb) VerifiedBot anti-cache-poisoning response headers & fail-closed guard. */
    if ((fm & LHT_FEAT_VERIFIED_BOT) && verified_bot_is_active(directives)) {
        htaccess_req_ctx_t *rctx_vb = htaccess_req_ctx_get(session, 0);
        if (!rctx_vb || !rctx_vb->vb_eval.active || rctx_vb->vb_eval.eval_error) {
            if (rctx_vb) {
                rctx_vb->drop_resp_body = 1;
                rctx_vb->ai_self_responded = 1;
                rctx_vb->vb_eval.headers_applied = 1;
            }
            lsi_session_set_status(session, 500);
            lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
            int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
            send_ret = (sup_rc == 0) ? LSI_OK : LSI_ERROR;
            goto send_resp_out;
        }
        (void)exec_verified_bot_apply_resp_headers(session, &rctx_vb->vb_eval);
    }

    /* (a0) AIPolicy declarative response headers (tri-state Content-Signal,
     * lossless deduplicated RSL Link, and Vary: User-Agent merge). Runs BEFORE
     * explicit Header directives so operators can still intentionally override.
     * Fails closed (HTTP 500 + body suppression) if AIPolicy directives are in scope
     * without a completed URI_MAP evaluation context or if evaluation errored. */
    if ((fm & LHT_FEAT_AI_POLICY) && ai_policy_has_any_directive(directives)) {
        htaccess_req_ctx_t *rctx_ai = htaccess_req_ctx_get(session, 0);
        if (!rctx_ai || !rctx_ai->ai_eval.active || rctx_ai->ai_eval.eval_error) {
            if (rctx_ai) {
                rctx_ai->drop_resp_body = 1;
                rctx_ai->ai_self_responded = 1;
                rctx_ai->ai_headers_applied = 1;
            }
            lsi_session_set_status(session, 500);
            lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
            int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
            send_ret = (sup_rc == 0) ? LSI_OK : LSI_ERROR;
            goto send_resp_out;
        }
        if (!rctx_ai->ai_headers_applied) {
            exec_ai_policy_apply_resp_headers(session, &rctx_ai->ai_eval);
            rctx_ai->ai_headers_applied = 1;
        }
    }

    /* (a0-cache) LSCache bridge runs BEFORE explicit Header / <Files> / <If>
     * directives so operators can intentionally override X-LiteSpeed-Cache-Control
     * via Header set/unset, while anti-cache-poisoning locks at the end still win.
     * Skip if already applied in on_rcvd_resp_header for this URI_MAP pass. */
    int send_cache_hit = response_is_local_lscache_hit(session);
    int send_upstream_esi = 0;
    int send_pre_cc_optout = 0;
    cache_bridge_state_t send_active_state;
    cache_bridge_state_init(&send_active_state);
    int has_send_active_state = 0;
    {
        htaccess_req_ctx_t *rctx_cb = htaccess_req_ctx_get(session, 1);
        if (send_cache_hit && rctx_cb) {
            rctx_cb->cache_bridge_applied = 1;
            rctx_cb->local_cache_hit = 1;
        }
        if ((!rctx_cb || !rctx_cb->cache_bridge_applied) && !send_cache_hit) {
            if (fm & (LHT_FEAT_CACHE | LHT_FEAT_ESI | LHT_FEAT_IF))
                htaccess_collect_cache_state_active(session, directives, &send_active_state);
            has_send_active_state = 1;
            capture_upstream_lscache_policy(session, rctx_cb, &send_upstream_esi,
                                            &send_pre_cc_optout);
            if (rctx_cb && htaccess_response_cache_control_is_private(session))
                rctx_cb->upstream_private_lock = 1;
            if (htaccess_response_cache_control_vetoes_store(session, &send_active_state)) {
                send_pre_cc_optout = 1;
                if (rctx_cb)
                    rctx_cb->upstream_cache_veto = 1;
            }
            if ((fm & LHT_FEAT_REWRITE) && !send_pre_cc_optout &&
                !(rctx_cb && rctx_cb->rewrite_cache_veto) &&
                rewrite_native_inspect_cache_optout(session, directives,
                                                    dirs_top_rewrite_base(directives))) {
                send_pre_cc_optout = 1;
                if (rctx_cb)
                    rctx_cb->rewrite_cache_veto = 1;
            }
            if (fm & (LHT_FEAT_CACHE | LHT_FEAT_ESI | LHT_FEAT_HEADER | LHT_FEAT_IF |
                      LHT_FEAT_FILES | LHT_FEAT_FILES_MATCH)) {
                htaccess_cc_snapshot_t send_orig_cc = {0};
                if (htaccess_cc_snapshot_capture(session, &send_orig_cc) == 0) {
                    if (fm &
                        (LHT_FEAT_HEADER | LHT_FEAT_IF | LHT_FEAT_FILES | LHT_FEAT_FILES_MATCH))
                        htaccess_apply_cache_headers_active(session, directives,
                                                            HTACCESS_CACHE_WALK_HDR_CACHE_CONTROL);
                    if ((fm & (LHT_FEAT_CACHE | LHT_FEAT_ESI)) && !send_pre_cc_optout &&
                        !(rctx_cb &&
                          (rctx_cb->rewrite_cache_veto || rctx_cb->upstream_cache_veto))) {
                        cache_bridge_exec_state(session, &send_active_state);
                    }
                    if (fm &
                        (LHT_FEAT_HEADER | LHT_FEAT_IF | LHT_FEAT_FILES | LHT_FEAT_FILES_MATCH))
                        htaccess_apply_cache_headers_active(session, directives,
                                                            HTACCESS_CACHE_WALK_HDR_LITESPEED);
                    if (htaccess_cc_snapshot_restore_and_free(session, &send_orig_cc, 1) != 0) {
                        send_pre_cc_optout = 1;
                        if (rctx_cb) {
                            rctx_cb->upstream_cache_veto = 1;
                            rctx_cb->upstream_private_lock = 1;
                        }
                    }
                } else {
                    send_pre_cc_optout = 1;
                    if (rctx_cb) {
                        rctx_cb->upstream_cache_veto = 1;
                        rctx_cb->upstream_private_lock = 1;
                    }
                    htaccess_cc_snapshot_restore_and_free(session, &send_orig_cc, 0);
                }
                exec_header_reset_shadow_session(session);
            }
            if (rctx_cb) {
                rctx_cb->cache_bridge_applied = 1;
                rctx_cb->rcvd_cache_headers_applied = 1;
            }
        }
    }

    /* (a) Response Header directives (RequestHeader now in request-phase hook) */
    htaccess_req_ctx_t *rctx_hdr = htaccess_req_ctx_get(session, 0);
    const htaccess_directive_t *dir;
    if (fm & LHT_FEAT_HEADER) {
        for (dir = directives; dir != NULL; dir = dir->next) {
            int hdr_rc = LSI_OK;
            const char *type_name = directive_type_str(dir->type);
            if (!htaccess_is_header_directive(dir->type))
                continue;
            if (cache_bridge_should_skip_send_header(
                    rctx_hdr ? rctx_hdr->rcvd_cache_headers_applied : 0,
                    send_cache_hit || (rctx_hdr && rctx_hdr->local_cache_hit), dir->name)) {
                continue;
            }
            hdr_rc = exec_header(session, dir);
            if (hdr_rc == LSI_OK)
                log_directive_ok(session, dir, type_name);
            else
                log_directive_fail(session, dir, type_name, "header error");
        }
    }

    /* (a2) Files blocks — glob & segment filename match */
    if (fm & LHT_FEAT_FILES) {
        for (dir = directives; dir != NULL; dir = dir->next) {
            if (dir->type == DIR_FILES && dir->name) {
                if (htaccess_uri_matches_files_pattern(dir->name, uri, uri_len)) {
                    if (eval_directive_list_with_if(session, dir->data.files.children,
                                                    exec_if_child_response) < 0) {
                        htaccess_req_ctx_t *rctx_f_err = htaccess_req_ctx_get(session, 0);
                        if (rctx_f_err) {
                            rctx_f_err->drop_resp_body = 1;
                            rctx_f_err->ai_self_responded = 1;
                        }
                        lsi_session_set_status(session, 500);
                        lsi_session_set_resp_header(session, "Cache-Control", 13,
                                                    "private, no-store", 17);
                        lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25,
                                                    "no-cache", 8);
                        int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
                        send_ret = (sup_rc == 0) ? LSI_OK : LSI_ERROR;
                        goto send_resp_out;
                    }
                }
            }
        }
    }

    /* (b) FilesMatch conditional blocks */
    if (fm & LHT_FEAT_FILES_MATCH) {
        for (dir = directives; dir != NULL; dir = dir->next) {
            if (dir->type != DIR_FILES_MATCH)
                continue;
            int fm_rc = exec_files_match(session, dir, filename);
            if (fm_rc > 0) {
                log_directive_ok(session, dir, "FilesMatch");
                /* Nested If chains already executed inside exec_files_match
                 * in original directive order via dispatch_child */
            } else if (fm_rc < 0) {
                log_directive_fail(session, dir, "FilesMatch", "pattern match error");
            }
            /* fm_rc == 0: no match, skip */
        }
    }

    /* (c) AddType / ForceType / AddEncoding / AddCharset
     * Must run BEFORE Expires so ExpiresByType matches the correct MIME type */
    if (fm & LHT_FEAT_MIME) {
        /* (c0) DefaultType — set Content-Type only if none exists yet */
        for (dir = directives; dir != NULL; dir = dir->next) {
            if (dir->type == DIR_DEFAULT_TYPE && dir->value) {
                int ct_len = 0;
                const char *ct = lsi_session_get_resp_content_type(session, &ct_len);
                if (!ct || ct_len == 0) {
                    lsi_session_set_resp_content_type(session, dir->value, (int)strlen(dir->value));
                    log_directive_ok(session, dir, "DefaultType");
                }
                break; /* singleton */
            }
        }

        /* (c1) RemoveType — clear Content-Type for matched extensions.
         * Runs BEFORE AddType so subdirectory RemoveType cancels parent AddType. */
        for (dir = directives; dir != NULL; dir = dir->next) {
            if (dir->type == DIR_REMOVE_TYPE && dir->value && filename) {
                const char *dot = strrchr(filename, '.');
                if (dot) {
                    char *exts_copy = strdup(dir->value);
                    if (exts_copy) {
                        char *saveptr = NULL;
                        char *ext = strtok_r(exts_copy, " \t", &saveptr);
                        while (ext) {
                            /* Normalize: compare with or without leading dot */
                            const char *cmp = ext;
                            if (cmp[0] == '.')
                                cmp++;
                            if (dot[1] && strcasecmp(dot + 1, cmp) == 0) {
                                lsi_session_remove_resp_header(session, "Content-Type", 12);
                                log_directive_ok(session, dir, "RemoveType");
                                break;
                            }
                            ext = strtok_r(NULL, " \t", &saveptr);
                        }
                        free(exts_copy);
                    }
                }
            }
        }

        /* (c2) AddType / ForceType / AddEncoding / AddCharset */
        for (dir = directives; dir != NULL; dir = dir->next) {
            switch (dir->type) {
            case DIR_ADD_TYPE:
                exec_add_type(session, dir, filename);
                break;
            case DIR_FORCE_TYPE:
                exec_force_type(session, dir);
                break;
            case DIR_ADD_ENCODING:
                exec_add_encoding(session, dir, filename);
                break;
            case DIR_ADD_CHARSET:
                exec_add_charset(session, dir, filename);
                break;
            default:
                break;
            }
        }
    }

    /* (d) If/ElseIf/Else conditional blocks — response-phase children.
     * Must run BEFORE AddDefaultCharset and Expires so ForceType/DefaultType
     * inside <If> blocks take effect before AddDefaultCharset & ExpiresByType. */
    if (fm & LHT_FEAT_IF) {
        const htaccess_directive_t *scan = directives;
        while (scan) {
            if (scan->type == DIR_IF) {
                if (eval_if_chain(session, &scan, exec_if_child_response) < 0) {
                    htaccess_req_ctx_t *rctx_if_err = htaccess_req_ctx_get(session, 0);
                    if (rctx_if_err) {
                        rctx_if_err->drop_resp_body = 1;
                        rctx_if_err->ai_self_responded = 1;
                    }
                    lsi_session_set_status(session, 500);
                    lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store",
                                                17);
                    lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25,
                                                "no-cache", 8);
                    int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
                    send_ret = (sup_rc == 0) ? LSI_OK : LSI_ERROR;
                    goto send_resp_out;
                }
            } else {
                scan = scan->next;
            }
        }
    }

    /* (d2) AddDefaultCharset — unified Apache scope resolution across top-level,
     * matching <Files>, <FilesMatch>, and <If>/<ElseIf>/<Else> (last matching
     * directive wins, including explicit `Off` overriding an outer charset). */
    if (fm & LHT_FEAT_MIME) {
        const htaccess_directive_t *effective_adc = NULL;
        if (resolve_effective_default_charset(session, directives, uri, uri_len, filename,
                                              &effective_adc) < 0) {
            htaccess_req_ctx_t *rctx_adc_err = htaccess_req_ctx_get(session, 0);
            if (rctx_adc_err) {
                rctx_adc_err->drop_resp_body = 1;
                rctx_adc_err->ai_self_responded = 1;
            }
            lsi_session_set_status(session, 500);
            lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
            lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache", 8);
            int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
            send_ret = (sup_rc == 0) ? LSI_OK : LSI_ERROR;
            goto send_resp_out;
        }
        if (effective_adc && apply_default_charset(session, effective_adc))
            log_directive_ok(session, effective_adc, "AddDefaultCharset");
    }

    /* (e) Expires directives — Content-Type now reflects AddType/ForceType
     * AND any conditional type changes from <If> blocks above */
    int ct_iov_len = 0;
    const char *content_type = NULL;
    char ct_buf[256];
    htaccess_req_ctx_t *rctx_fin = htaccess_req_ctx_get(session, 0);
    if ((fm & (LHT_FEAT_EXPIRES | LHT_FEAT_ESI | LHT_FEAT_CACHE)) ||
        (rctx_fin && rctx_fin->esi_enabled)) {
        if (g_api && g_api->get_resp_header) {
            /* Try dedicated Content-Type API first for OLS engine types */
            struct iovec ct_iov[1];
            int ct_count = g_api->get_resp_header((const lsi_session_t *)session,
                                                  LSI_RSPHDR_CONTENT_TYPE, NULL, 0, ct_iov, 1);
            if (ct_count > 0 && ct_iov[0].iov_len > 0) {
                /* iov data is NOT null-terminated — copy to buffer */
                ct_iov_len = (int)ct_iov[0].iov_len;
                if (ct_iov_len >= (int)sizeof(ct_buf))
                    ct_iov_len = (int)sizeof(ct_buf) - 1;
                memcpy(ct_buf, ct_iov[0].iov_base, ct_iov_len);
                ct_buf[ct_iov_len] = '\0';
                content_type = ct_buf;
            }
        }
        if (!content_type)
            content_type = lsi_session_get_resp_content_type(session, &ct_iov_len);
        if (!content_type)
            content_type = "application/octet-stream";
    }

    /* If ESI filtering will rewrite this HTML response body, remove any
     * upstream/static Content-Length so OLS switches cleanly to chunked
     * framing instead of truncating or hanging keep-alive connections. */
    if (((fm & (LHT_FEAT_ESI | LHT_FEAT_CACHE)) || (rctx_fin && rctx_fin->esi_enabled)) &&
        resolve_esi_enabled(session, rctx_fin, directives)) {
        int ce_len = 0;
        const char *ce =
            lsi_session_get_resp_header_by_name(session, "Content-Encoding", 16, &ce_len);
        if (ce_len < 0 || ct_iov_len < 0) {
            if (rctx_fin) {
                rctx_fin->drop_resp_body = 1;
                rctx_fin->ai_self_responded = 1;
            }
            lsi_session_set_status(session, 500);
            int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
            send_ret = (sup_rc == 0) ? LSI_OK : LSI_ERROR;
            goto send_resp_out;
        }
        int ct_len_check = ct_iov_len > 0 ? ct_iov_len : (int)strlen(content_type);
        if (esi_should_process(content_type, ct_len_check, ce, ce_len)) {
            lsi_session_remove_resp_header(session, "Content-Length", 14);
        }
    }

    if (fm & LHT_FEAT_EXPIRES)
        exec_expires(session, directives, content_type);

    /* Post-directive & post-Expires/CacheEnable anti-cache-poisoning lock:
     * Header unset/set Vary, Header set Cache-Control, Expires*, or CacheEnable
     * MUST NOT strip required Vary tokens or make VerifiedBot / AIPolicyVerify
     * responses shared-cacheable across distinct nonces or client CIDRs. */
    {
        if (rctx_fin) {
            int fin_rc = 0;
            if (rctx_fin->edge_auth_cache_lock) {
                fin_rc = edge_auth_apply_resp_isolation(session, rctx_fin);
            }
            if (fin_rc == 0 && (rctx_fin->vb_response_lock || rctx_fin->vb_eval.active ||
                                rctx_fin->ai_eval.vary_sig_headers)) {
                rctx_fin->vb_eval.active = 1;
                fin_rc = exec_verified_bot_apply_resp_headers(session, &rctx_fin->vb_eval);
            } else if (fin_rc == 0 && rctx_fin->ai_eval.active && !rctx_fin->ai_eval.eval_error &&
                       rctx_fin->ai_eval.has_non_allow_action) {
                static const char *const vary_ua[] = {"User-Agent"};
                fin_rc = htaccess_merge_vary_tokens(session, vary_ua, 1);
            }
            if (fin_rc != 0) {
                rctx_fin->drop_resp_body = 1;
                rctx_fin->ai_self_responded = 1;
                lsi_session_set_status(session, 500);
                lsi_session_set_resp_header(session, "Cache-Control", 13, "private, no-store", 17);
                lsi_session_set_resp_header(session, "X-LiteSpeed-Cache-Control", 25, "no-cache",
                                            8);
                int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
                send_ret = (sup_rc == 0) ? LSI_OK : LSI_ERROR;
                goto send_resp_out;
            }
        }
        int send_cc_optout = 0;
        if (!send_cache_hit) {
            if (!has_send_active_state) {
                if (fm & (LHT_FEAT_CACHE | LHT_FEAT_ESI | LHT_FEAT_IF))
                    htaccess_collect_cache_state_active(session, directives, &send_active_state);
                has_send_active_state = 1;
            }
            send_cc_optout = send_pre_cc_optout || htaccess_response_cache_control_vetoes_store(
                                                       session, &send_active_state);
        }
        if (enforce_lscache_esi_and_vb_guard(session, rctx_fin, directives, 0,
                                             has_send_active_state ? &send_active_state : NULL,
                                             send_upstream_esi, send_cc_optout) != 0) {
            if (rctx_fin) {
                rctx_fin->drop_resp_body = 1;
                rctx_fin->ai_self_responded = 1;
            }
            lsi_session_set_status(session, 500);
            int sup_rc = lsi_session_suppress_resp_body(session, &MNAME);
            send_ret = (sup_rc == 0) ? LSI_OK : LSI_ERROR;
            goto send_resp_out;
        }
    }

    /* (f) ErrorDocument directives.
     * Skip when AIPolicy already emitted a machine-readable 402/403 JSON + RSL
     * Link response so ErrorDocument 402/403 cannot overwrite status or body. */
    if (fm & LHT_FEAT_ERROR_DOC) {
        htaccess_req_ctx_t *rctx_ed = htaccess_req_ctx_get(session, 0);
        if (!rctx_ed || !rctx_ed->ai_self_responded) {
            for (dir = directives; dir != NULL; dir = dir->next) {
                if (dir->type != DIR_ERROR_DOCUMENT)
                    continue;
                int ed_rc = exec_error_document(session, dir);
                if (ed_rc == 0)
                    log_directive_ok(session, dir, "ErrorDocument");
                else if (ed_rc < 0)
                    log_directive_fail(session, dir, "ErrorDocument",
                                       "error document processing failed");
            }
        }
    }

    /* (g) AddHandler / SetHandler / RemoveHandler / Action (no-op stubs) */
    if (fm & LHT_FEAT_HANDLER) {
        for (dir = directives; dir != NULL; dir = dir->next) {
            if (dir->type == DIR_ADD_HANDLER)
                exec_add_handler(session, dir);
            else if (dir->type == DIR_SET_HANDLER)
                exec_set_handler(session, dir);
            else if (dir->type == DIR_REMOVE_HANDLER)
                lsi_log(session, LSI_LOG_DEBUG,
                        "mod_htaccess: RemoveHandler parsed but OLS uses scriptHandler config "
                        "(no-op)");
            else if (dir->type == DIR_ACTION)
                lsi_log(session, LSI_LOG_DEBUG,
                        "mod_htaccess: Action directive not supported by OLS (no-op)");
        }
    }

send_resp_out:
    if (latch_bound_uncached) {
        htaccess_req_ctx_t *rctx_clr = htaccess_req_ctx_get(session, 0);
        if (rctx_clr && rctx_clr->if_latched_plan == plan)
            (void)htaccess_req_ctx_if_latch_reset(rctx_clr, NULL);
    }
    if (plan)
        htaccess_active_plan_pop(prev_plan_ctx, prev_plan_fn);
    /* Free directives — if from per-request ctx, clear directives (preserving
     * ctx->esi_enabled and ctx->esi_ctx for body filter hooks); else release plan */
    if (cached)
        req_cache_clear(session);
    else if (owned_plan)
        htaccess_dir_plan_release(plan);
    return send_ret;
}
