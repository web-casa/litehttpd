/**
 * htaccess_regex.h — Unified PCRE2 regex wrapper (tri-state, resource-limited)
 *
 * Spec: docs/specs/regex-engine.md
 * Replaces POSIX regcomp/regexec across executors. Key properties:
 *  - tri-state result: MATCH / NO_MATCH / ERROR (never conflate the last two)
 *  - match_limit / depth_limit applied via pcre2_match_context
 *  - thread-local compiled-pattern cache (LRU, per tag)
 *  - match offsets use the regmatch_t shape (so/ho are byte offsets, -1=unset)
 */
#ifndef HTACCESS_REGEX_H
#define HTACCESS_REGEX_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HTRE_MATCH 1        /* pattern matched */
#define HTRE_NO_MATCH 0     /* pattern did not match */
#define HTRE_ERROR (-1)     /* internal error (bad subject, exec failure)  */
#define HTRE_HIT_LIMIT (-2) /* resource limit hit — must NOT be ignored    */

#define HTRE_MAX_GROUPS 10 /* $0..$9 */
#define HTRE_ICASE 0x1     /* case-insensitive compile flag */
#define HTRE_NO_DOTALL 0x2 /* omit PCRE2_DOTALL (e.g. FilesMatch parity) */
#define HTRE_JIT 0x4       /* best-effort PCRE2 JIT compilation */

#define HTRE_PAT_MAX_LEN 512
#define HTRE_SUBJECT_MAX 8192
#define HTRE_FM_TAG 9 /* <FilesMatch> tag in htre cache & plan sidecar */

#ifndef LHT_INTERNAL
#if defined(__GNUC__) || defined(__clang__)
#define LHT_INTERNAL __attribute__((visibility("hidden")))
#else
#define LHT_INTERNAL
#endif
#endif

typedef struct {
    int so;     /* start offset, -1 if unset */
    int eo;     /* end offset, -1 if unset   */
} htre_match_t; /* regmatch_t-compatible shape */

typedef struct htre_regex htre_regex_t; /* opaque compiled pattern */

typedef const htre_regex_t *(*htre_sidecar_lookup_fn)(const void *ctx, int tag, const char *pattern,
                                                      int flags, int *out_compile_failed);

/* Compile an owned, immutable htre_regex_t (caller frees via htre_free_owned).
 * Preserves DOTALL (unless HTRE_NO_DOTALL), HTRE_ICASE, HTRE_JIT, pattern cap,
 * and match/depth resource limits. */
LHT_INTERNAL htre_regex_t *htre_compile_owned(const char *pattern, int flags, char *errbuf,
                                              size_t errlen);

/* Free an owned htre_regex_t produced by htre_compile_owned(). */
LHT_INTERNAL void htre_free_owned(htre_regex_t *re);

/* Push/pop a synchronous stack-scoped sidecar regex lookup table (e.g. dir_plan_t). */
LHT_INTERNAL void htre_sidecar_push(const void *ctx, htre_sidecar_lookup_fn fn,
                                    const void **out_prev_ctx, htre_sidecar_lookup_fn *out_prev_fn);
LHT_INTERNAL void htre_sidecar_pop(const void *prev_ctx, htre_sidecar_lookup_fn prev_fn);
LHT_INTERNAL const void *htre_sidecar_current(void);

/* Compile (or fetch from thread-local cache). tag identifies the caller
 * (sees docs/specs/regex-engine.md §5); pattern length capped at 512.
 * flags: HTRE_ICASE for case-insensitive. Captures are always enabled.
 * Returns NULL on compile error (errbuf receives the PCRE2 message). */
htre_regex_t *htre_get_cached(int tag, const char *pattern, int flags, char *errbuf, size_t errlen);

/* Execute against subject (NUL-terminated, length capped at 8192).
 * On MATCH and nmatch>0, pmatch[0..nmatch-1] receive group offsets.
 * Returns HTRE_MATCH / HTRE_NO_MATCH / HTRE_ERROR / HTRE_HIT_LIMIT. */
int htre_exec(const htre_regex_t *re, const char *subject, size_t nmatch, htre_match_t *pmatch);

/* Release all cached patterns for this thread (worker atexit hook). */
void htre_thread_cleanup(void);

#ifdef __cplusplus
}
#endif
#endif
