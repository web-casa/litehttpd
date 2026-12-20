/**
 * mod_htaccess_internal.h - Internal cross-TU interface for mod_htaccess
 *
 * Shared includes, types, macros, and hidden-visibility declarations across
 * mod_htaccess.c, mod_htaccess_esi.c, mod_htaccess_helpers.c, and
 * mod_htaccess_resp.c. Not part of the public .so ABI.
 */
#ifndef MOD_HTACCESS_INTERNAL_H
#define MOD_HTACCESS_INTERNAL_H

#include "ls.h"
#include "htaccess_cache.h"
#include "htaccess_shm.h"
#include "htaccess_dirwalker.h"
#include "htaccess_directive.h"
#include "htaccess_dir_plan.h"
#include "htaccess_exec_acl.h"
#include "htaccess_exec_aipolicy.h"
#include "htaccess_exec_verified_bot.h"
#include "htaccess_exec_redirect.h"
#include "htaccess_exec_php.h"
#include "htaccess_exec_env.h"
#include "htaccess_exec_brute_force.h"
#include "htaccess_exec_ratelimit.h"
#include "htaccess_exec_modsec.h"
#include "htaccess_exec_altcha.h"
#include "htaccess_exec_botchallenge.h"
#include "htaccess_esi.h"
#include "htaccess_stream.h"
#include "htaccess_exec_cache.h"
#include "htaccess_exec_header.h"
#include "htaccess_exec_expires.h"
#include "htaccess_exec_error_doc.h"
#include "htaccess_exec_files_match.h"
#include "htaccess_exec_options.h"
#include "htaccess_exec_require.h"
#include "htaccess_exec_limit.h"
#include "htaccess_exec_rewrite.h"
#include "htaccess_rewrite_native.h"
#include "htaccess_exec_auth.h"
#include "htaccess_exec_edge_auth.h"
#include "htaccess_exec_handler.h"
#include "htaccess_exec_dirindex.h"
#include "htaccess_exec_forcetype.h"
#include "htaccess_exec_encoding.h"
#include "htaccess_expr.h"
#include "htaccess_metrics.h"
#include "htaccess_mod_config.h"
#include "htaccess_policy_integrity.h"
#include "litehttpd_rs.h"
#include "htaccess_regex.h"
#include "htaccess_req_ctx.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <stdio.h>
#include <limits.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#if defined(__GNUC__) || defined(__clang__)
#define LHT_INTERNAL __attribute__((visibility("hidden")))
#else
#define LHT_INTERNAL
#endif

#define MAX_INTERNAL_URI_HOPS 10

typedef int (*if_child_exec_fn)(lsi_session_t *session, const htaccess_directive_t *child);

typedef struct {
    char cur_uri[4096];
    char cur_qs[4096];
    char next_uri[4096];
    char next_qs[4096];
    char phys_path[4096];
    char decoded[4096];
    char tok_buf[4096];
} early_hop_scratch_t;

typedef struct {
    char target_dir[PATH_MAX];
    char resolved_target[PATH_MAX];
    char dr_nul[PATH_MAX];
    char parent[PATH_MAX];
    char resolved_parent[PATH_MAX];
    char decoded[4096];
    early_hop_scratch_t hop;
    unsigned char is_heap; /* 0 = TLS slot, 1 = nested heap allocation */
} lht_worker_scratch_t;

/* Reentrant stack-disciplined worker scratch arena (NEVER store on rctx). */
LHT_INTERNAL lht_worker_scratch_t *lht_scratch_acquire(void);
LHT_INTERNAL void lht_scratch_release(lht_worker_scratch_t *scratch);
LHT_INTERNAL void lht_scratch_thread_cleanup(void);

/* Module descriptor (defined in mod_htaccess.c, referenced for body suppression) */
extern lsi_module_t MNAME;

/* Exported ESI body hooks (defined in mod_htaccess_esi.c, referenced by server_hooks[] & tests) */
int on_recv_resp_body_esi_hook(lsi_param_t *param);
int on_rcvd_resp_body_esi_hook(lsi_param_t *param);

/* mod_htaccess_esi.c internal hooks */
LHT_INTERNAL int on_http_end_hook(lsi_param_t *param);
LHT_INTERNAL int on_send_resp_body_drop_hook(lsi_param_t *param);

/* mod_htaccess.c internal helpers */
LHT_INTERNAL const char *dirs_top_rewrite_base(const htaccess_directive_t *dirs);
LHT_INTERNAL void inspect_session_cache_env(lsi_session_t *session, int *out_esi, int *out_optout);
LHT_INTERNAL void req_cache_clear(lsi_session_t *session);
LHT_INTERNAL const htaccess_directive_t *req_cache_get(lsi_session_t *session);
LHT_INTERNAL const htaccess_dir_plan_t *req_cache_get_plan(lsi_session_t *session);
LHT_INTERNAL int req_cache_store_or_deny(lsi_session_t *session, htaccess_directive_t *dirs);
LHT_INTERNAL int req_cache_store_plan_or_deny(lsi_session_t *session,
                                              const htaccess_dir_plan_t *plan);
LHT_INTERNAL int response_is_local_lscache_hit(lsi_session_t *session);
LHT_INTERNAL int uri_is_ols_autoindex(lsi_session_t *session, const char *uri, int uri_len,
                                      const char *dec, int dec_len);
LHT_INTERNAL int uri_maps_to_docroot_regular_file(lsi_session_t *session, const char *doc_root,
                                                  int doc_root_len, const char *uri, int plain_len);

/* mod_htaccess_resp.c internal hooks */
LHT_INTERNAL int on_http_auth(lsi_session_t *session);
LHT_INTERNAL int on_http_begin(lsi_session_t *session);
LHT_INTERNAL int on_rcvd_resp_header(lsi_session_t *session);
LHT_INTERNAL int on_send_resp_header(lsi_session_t *session);

/* mod_htaccess_helpers.c internal helpers */
typedef struct {
    struct stat tdir_st;
    const char *resolved_doc_root; /* Borrowed from TLS root cache for current call only */
    int has_tdir_st;
    int verified_no_symlinks;
    int is_dir; /* 0=definitely non-dir, 1=definitely dir, -1=unknown */
} lht_tdir_info_t;

LHT_INTERNAL int apply_default_charset(lsi_session_t *session, const htaccess_directive_t *dir);
LHT_INTERNAL int bot_challenge_scope_changed(const htaccess_directive_t *prev,
                                             const htaccess_directive_t *cur);
LHT_INTERNAL char *build_target_dir(const char *doc_root, int doc_root_len, const char *uri,
                                    int uri_len);
LHT_INTERNAL int build_target_dir_buf(const char *doc_root, int doc_root_len, const char *uri,
                                      int uri_len, char *out_buf, size_t out_cap,
                                      lht_worker_scratch_t *scratch);
LHT_INTERNAL int build_target_dir_buf_ex(const char *doc_root, int doc_root_len, const char *uri,
                                         int uri_len, char *out_buf, size_t out_cap,
                                         lht_worker_scratch_t *scratch, lht_tdir_info_t *info_out,
                                         int want_tdir_st);
LHT_INTERNAL int check_php_path_info_cached(lsi_session_t *session, const char *doc_root,
                                            int doc_root_len, const char *uri, int uri_len,
                                            int *cached_php_pi);
LHT_INTERNAL void clear_ai_policy_session_envs(lsi_session_t *session, htaccess_req_ctx_t *rctx);
LHT_INTERNAL void clear_verified_bot_session_envs(lsi_session_t *session, htaccess_req_ctx_t *rctx);
LHT_INTERNAL int container_acl_denies(const htaccess_directive_t *children, lsi_session_t *session,
                                      const char *client_ip, const auth_cfg_t *parent_auth_cfg,
                                      int *auth_failed_out);
LHT_INTERNAL int container_has_acl_or_auth(const htaccess_directive_t *children);
LHT_INTERNAL int decode_and_check_uri_guards(lsi_session_t *session, const char *uri, int uri_len,
                                             const char *check_uri, int check_len, char *decoded,
                                             size_t decoded_cap, int *out_di);
LHT_INTERNAL int di_has_disabled_token(const char *val);
LHT_INTERNAL int dir_has_descendant_htaccess(const char *dir_path);
LHT_INTERNAL int dir_has_safe_local_index(lsi_session_t *session, const char *target_dir);
LHT_INTERNAL int dir_has_safe_static_local_index(lsi_session_t *session, const char *target_dir);
LHT_INTERNAL int dirs_has_directory_index(const htaccess_directive_t *list, int depth);
LHT_INTERNAL int uri_filename_is_common_index(const char *uri, int uri_len);
LHT_INTERNAL int dir_unresolved_index_needs_cache_veto(lsi_session_t *session,
                                                       const char *target_dir, const char *uri,
                                                       int uri_len,
                                                       const htaccess_directive_t *directives);
LHT_INTERNAL int dir_resolves_to_disabled_php_index(lsi_session_t *session, const char *target_dir,
                                                    const char *uri, int uri_len,
                                                    const htaccess_directive_t *directives);
LHT_INTERNAL const char *directive_type_str(directive_type_t type);
LHT_INTERNAL int directives_depend_on_mutation(const htaccess_directive_t *list, const char *name,
                                               int is_header, int has_cache_rw, int check_uri_vars,
                                               int depth);
LHT_INTERNAL int directory_has_common_index(lsi_session_t *session, const char *target_dir);
LHT_INTERNAL int dirs_depend_on_index_file(const htaccess_directive_t *list, int depth);
LHT_INTERNAL int dirs_have_ambiguous_early_cache(const htaccess_directive_t *directives);
LHT_INTERNAL int dirs_have_any_env_or_hdr_mutation(const htaccess_directive_t *list, int depth);
LHT_INTERNAL int dirs_have_if_cache_policy(const htaccess_directive_t *list, int depth);
LHT_INTERNAL int dirs_if_cache_depends_on_uri_vars(const htaccess_directive_t *list, int depth);
LHT_INTERNAL int dirs_mutations_affect_target(const htaccess_directive_t *src_dirs,
                                              const htaccess_directive_t *target_dirs);
LHT_INTERNAL int early_decode_uri_plain(const char *uri, int uri_len, char *out, size_t out_cap,
                                        int *out_len);
LHT_INTERNAL int early_predict_non_rewrite_uri(lsi_session_t *session, const char *doc_root,
                                               int doc_root_len, const char *cur_tdir,
                                               const htaccess_directive_t *directives,
                                               const char *cur_uri, int cur_uri_len,
                                               const char *cur_qs, int cur_qs_len,
                                               early_hop_scratch_t *hb, int *io_fallback_used,
                                               int *io_errdoc_used, int *out_optout);
LHT_INTERNAL void early_rearm_modsec_if_enabled(lsi_session_t *session,
                                                const htaccess_directive_t *dest_dirs);
LHT_INTERNAL int early_uri_has_pct_dir_mismatch(const char *doc_root, int doc_root_len,
                                                const char *uri, int uri_len,
                                                const char *expected_tdir, early_hop_scratch_t *hb);
LHT_INTERNAL int errordoc_is_dynamic_or_sensitive(const char *val);
LHT_INTERNAL int eval_directive_list_with_if(lsi_session_t *session,
                                             const htaccess_directive_t *list,
                                             if_child_exec_fn exec_fn);
LHT_INTERNAL int eval_files_acl_gates(lsi_session_t *session, const char *uri, int uri_len,
                                      const char *decoded, int di, const char *client_ip,
                                      int ip_len, const htaccess_directive_t *directives,
                                      const auth_cfg_t *top_auth_cfg);
LHT_INTERNAL int eval_if_chain(lsi_session_t *session, const htaccess_directive_t **cursor,
                               if_child_exec_fn exec_fn);
LHT_INTERNAL int eval_php_and_dir_target_gates(lsi_session_t *session, const char *doc_root,
                                               int doc_root_len, const char *target_dir,
                                               const char *uri, int uri_len, const char *decoded,
                                               int di, const htaccess_directive_t *directives,
                                               int follow_symlinks_state, int check_dir_index);
LHT_INTERNAL int eval_scope_acl_and_auth(lsi_session_t *session,
                                         const htaccess_directive_t *directives,
                                         const char *client_ip, const auth_cfg_t *parent_auth_cfg,
                                         int *auth_failed_out);
LHT_INTERNAL int eval_scope_cond_env(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                                     const htaccess_directive_t *directives, const char *uri,
                                     int uri_len, const char *decoded, int di);
LHT_INTERNAL int exec_if_child_request(lsi_session_t *session, const htaccess_directive_t *child);
LHT_INTERNAL int exec_if_child_response(lsi_session_t *session, const htaccess_directive_t *child);
LHT_INTERNAL const htaccess_directive_t *
find_effective_di_start(const htaccess_directive_t *directives);
LHT_INTERNAL int idx_regular_file_exists(lsi_session_t *session, const char *fs_path);
LHT_INTERNAL void log_directive_fail(lsi_session_t *session, const htaccess_directive_t *dir,
                                     const char *type_str, const char *reason);
LHT_INTERNAL void log_directive_ok(lsi_session_t *session, const htaccess_directive_t *dir,
                                   const char *type_str);
LHT_INTERNAL const char *mem_find_ci(const char *hay, int hay_len, const char *needle);
LHT_INTERNAL int path_has_dotdot_segment(const char *p);
LHT_INTERNAL int ratelimit_present_in_prev(const htaccess_directive_t *prev,
                                           const htaccess_directive_t *rl);
LHT_INTERNAL ssize_t read_confined_static_errordoc(const char *doc_root, int doc_root_len,
                                                   const char *val, char *buf, size_t cap);
LHT_INTERNAL int request_path_uses_symlink(const char *doc_root, int doc_root_len, const char *uri,
                                           int uri_len);
LHT_INTERNAL int resolve_effective_default_charset(lsi_session_t *session,
                                                   const htaccess_directive_t *directives,
                                                   const char *uri, int uri_len,
                                                   const char *filename,
                                                   const htaccess_directive_t **out_adc);
LHT_INTERNAL int resolve_esi_enabled(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                                     const htaccess_directive_t *directives);
LHT_INTERNAL int rewrite_scope_changed(const htaccess_directive_t *prev_dirs,
                                       const htaccess_directive_t *new_dirs);
LHT_INTERNAL int scope_disables_php(const htaccess_directive_t *list, const char *uri, int uri_len);
LHT_INTERNAL int scope_has_uri_bot_challenge(const htaccess_directive_t *dirs);
LHT_INTERNAL const htaccess_directive_t *
select_req_if_branch(lsi_session_t *session, const htaccess_directive_t *chain_start,
                     const htaccess_directive_t **out_after, int *out_err);
LHT_INTERNAL int subtree_has_esi_directive(const htaccess_directive_t *list, int depth);
LHT_INTERNAL int uri_has_dot_ht_segment(const char *uri, int uri_len);
LHT_INTERNAL int uri_has_php_extension(const char *uri, int uri_len);
LHT_INTERNAL int uri_is_dir_on_disk(lsi_session_t *session, const char *doc_root, int doc_root_len,
                                    const char *uri, int uri_len, int *cached_php_pi);
LHT_INTERNAL int uri_matches_filesmatch_pattern(const char *pattern, const char *uri, int uri_len);

#endif /* MOD_HTACCESS_INTERNAL_H */
