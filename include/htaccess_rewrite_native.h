/**
 * htaccess_rewrite_native.h — built-in RewriteRule/RewriteCond engine.
 *
 * Executes mod_rewrite semantics inside the module (no patched OLS
 * required), using the P1 PCRE2 tri-state engine. Runs when the OLS
 * binary lacks the litehttpd rewrite extension ABI; the patched-OLS
 * fast path in htaccess_exec_rewrite.c keeps precedence when present.
 *
 * Supported (Apache subset):
 *   RewriteRule pattern substitution [flags]
 *     flags: R[=301..308] L NC QSA QSD F G END NE PT(accepted,no-op)
 *     pattern: PCRE2, leading '!' negates, '-' substitution = no-op
 *     substitution: $0..$9 groups, %1..%9 last-cond groups,
 *       %{VAR} via expr_expand_var, absolute http(s):// = redirect
 *   RewriteCond teststring condpattern [flags]
 *     flags: NC OR
 *     teststring: %{VAR}, literal
 *     condpattern: PCRE2, '-f' '-d' '-s' file tests (docroot-relative),
 *       leading '!' negates, '<' '>' '=' lexicographic forms
 *   RewriteBase /path — prepended to relative substitutions
 *
 * Semantics notes (documented divergences from Apache):
 *   - Rules run in file order, one pass, [L]/[END] stop the chain; we do
 *     NOT re-scan from the top after an internal rewrite (Apache's
 *     per-directory context restarts). Covers the dominant real-world
 *     pattern (single catch-all front controller, e.g. WordPress).
 *   - $N back-references inside RewriteCond teststrings refer to the
 *     most recently matched rule's groups (approximated as empty on the
 *     first rule — Apache itself only defines them after a match).
 */
#ifndef HTACCESS_REWRITE_NATIVE_H
#define HTACCESS_REWRITE_NATIVE_H

#include "htaccess_directive.h"
#include "ls.h"

#ifdef __cplusplus
extern "C" {
#endif

/* tag for the shared PCRE2 pattern cache */
#define RW_HTRE_TAG 4 /* next free after env=1,redir=0,hdr=2,expr=3 */

/**
 * Execute rewrite rules natively.
 *
 * Returns:
 *   0                — no rule matched, request untouched
 *   1                — internal rewrite applied (URI changed)
 *   301..308         — external redirect status (Location set)
 *   403 / 410        — forbidden / gone ([F] / [G])
 */
int rewrite_native_exec(lsi_session_t *session, const htaccess_directive_t *directives,
                        const char *rewrite_base);

typedef struct {
    const char *uri_override;
    int uri_override_len;
    const char *qs_override;
    int qs_override_len;
    int apply_cache_keys;
    char *out_path;
    size_t out_path_cap;
    char *out_qs;
    size_t out_qs_cap;
    int *out_rw_rc;
} htaccess_rw_early_sim_t;

/**
 * Dry-run rewrite preview used before mod_cache::checkAssignHandler (-10) in
 * on_uri_map_early(). Applies resolved cache-key envs (`cache-vary`,
 * `cache-key-mod`, `cache-control:vary=...`) prior to lookup or returns 1 to
 * bypass cache lookup and storage whenever a rewrite cache opt-out, unexpanded
 * cache key, or indeterminate/overflowed simulation occurs.
 */
int rewrite_native_prepare_early_cache(lsi_session_t *session,
                                       const htaccess_directive_t *directives,
                                       const char *rewrite_base);

/**
 * Extended dry-run rewrite preview for on_uri_map_early() that also predicts
 * internal rewrite destination paths across directory boundaries without
 * mutating session URI, query string, or request headers.
 */
int rewrite_native_simulate_early(lsi_session_t *session, const htaccess_directive_t *directives,
                                  const char *rewrite_base, htaccess_rw_early_sim_t *sim);

/**
 * Pure read-only dry-run evaluation returning 1 if a matching RewriteRule
 * triggers an LSCache opt-out or leaves a cache-control/vary variable
 * unexpanded. Does not mutate session headers, URI, env, or query string.
 */
int rewrite_native_inspect_cache_optout(lsi_session_t *session,
                                        const htaccess_directive_t *directives,
                                        const char *rewrite_base);

/**
 * Return 1 if a quote character at `pos` inside flag buffer `[start..)` opens
 * a quoted flag/value argument (at token start or right after '='), so literal
 * apostrophes inside unquoted values like `[E=LABEL:it's-ready,L]` stay literal.
 */
int htaccess_rw_quote_starts_here(const char *start, const char *pos);

/**
 * Return 1 if `directives` has RewriteEngine On and at least one RewriteRule
 * touching a cache-* env variable.
 */
int htaccess_dirs_have_cache_rewrite_rules(const htaccess_directive_t *directives);

/**
 * Return 1 if `directives` has RewriteEngine On and at least one RewriteRule
 * capable of performing an internal URI rewrite (or carrying flags requiring
 * fail-closed inspection).
 */
int htaccess_dirs_have_internal_rewrite_rules(const htaccess_directive_t *directives);

/**
 * Return 1 if `directives` has RewriteEngine On and at least one RewriteRule
 * (including `[F]`, `[G]`, and `[R]` rules as well as internal rewrites).
 */
int htaccess_dirs_have_active_rewrite_rules(const htaccess_directive_t *directives);

/**
 * Return 1 if `directives` uses rewrite flags or lookahead variables handled
 * only by patched OLS (e.g. [C], [N], [S=], [CO=], [B], %{LA-U:...}).
 */
int htaccess_rw_directives_need_patched_engine(const htaccess_directive_t *directives);

/**
 * Split comma-delimited RewriteRule [flags] tokens without splitting inside
 * single/double quotes or backslash escapes. Mutates buffer in place.
 */
char *htaccess_rw_next_flag_token(char **cursor);

/**
 * Strip a matching pair of outer single or double quotes in place.
 */
void htaccess_rw_strip_quotes_inplace(char *s);

/**
 * Return 1 if `s` has an unclosed single or double quote (respecting '\' escapes).
 */
int htaccess_rw_has_unclosed_quote(const char *s);

#ifdef __cplusplus
}
#endif

#endif /* HTACCESS_REWRITE_NATIVE_H */
