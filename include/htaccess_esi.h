#ifndef HTACCESS_ESI_H
#define HTACCESS_ESI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ESI_MAX_BUFFER (1024 * 1024) /* 1 MB */

/* ── dynamic includes (v2) ──────────────────────────────────────────
 * An <esi:include> whose src does not resolve to a static file is fetched
 * via a loopback sub-request (full OLS pipeline: .htaccess, PHP, modsec).
 * Output is held from the first dynamic tag and joined at EOF under a
 * hard page-level deadline; every failure removes the tag (fail-open).
 * Loop protection: sub-requests carry X-LiteHttpd-Esi-Subrequest and the
 * module refuses dynamic fetches for marked requests. */
#define ESI_DYN_MAX 16
#define ESI_DYN_PER_MS_DFLT 3000
#define ESI_DYN_TOTAL_MS_DFLT 8000
#define ESI_DYN_BODY_MAX (64 * 1024)
#define ESI_SUBREQ_MARKER "X-LiteHttpd-Esi-Subrequest"
#define ESI_CLIENT_IP_HDR "X-LiteHttpd-Esi-Client-Ip"
#define ESI_TS_HDR "X-LiteHttpd-Esi-Ts"
#define ESI_SIG_HDR "X-LiteHttpd-Esi-Sig"
#define ESI_SIG_MAX_SKEW_SECS 15

/* Per-request collision-resistant placeholder:
 *   0x01 'L' 'H' 'E' <8-byte random nonce> <3-byte LE idx> 0x02  (16 bytes)
 * Using a per-context random nonce prevents untrusted response content from
 * forging placeholders to trigger splice amplification or arbitrary injection. */
#define ESI_PH_NONCE_LEN 8
#define ESI_PH_LEN 16

/* Test seam: the loopback fetcher is a function pointer so unit tests can
 * stub it. uri must be '/'-rooted and pre-validated. Returns a malloc'd
 * body (NULL on any failure/timeout). */
typedef char *(*esi_dyn_fetch_fn_t)(const char *uri, const char *host_hdr, const char *cookie_hdr,
                                    int deadline_ms);
extern esi_dyn_fetch_fn_t esi_dyn_fetch_fn;
char *esi_dyn_fetch_default(const char *uri, const char *host_hdr, const char *cookie_hdr,
                            int deadline_ms);
#if defined(__GNUC__) || defined(__clang__)
__attribute__((visibility("hidden")))
#endif
char *
esi_dyn_fetch_with_client_ip(const char *uri, const char *host_hdr, const char *cookie_hdr,
                             const char *parent_client_ip, int deadline_ms);

#define ESI_SCAN_WINDOW 4096 /* first-N-bytes bypass check */
#define ESI_HOLD_MAX 8192    /* split-tag reassembly hold buffer */

typedef enum {
    ESI_STATE_PASSTHROUGH, /* normal content, stream through */
    ESI_STATE_TAG_OPEN,    /* saw '<', accumulating potential '<esi:' */
    ESI_STATE_STRIP,       /* inside <esi:remove> or <esi:comment> */
    ESI_STATE_VARS,        /* inside <esi:vars> */
} esi_state_t;

typedef struct {
    esi_state_t state;
    char *buf; /* accumulation buffer */
    size_t buf_len;
    size_t buf_cap;
    int strip_depth;        /* nesting depth for remove/comment */
    int strip_is_comment;   /* 1 = waiting for </esi:comment>, 0 = </esi:remove> */
    uint8_t open_tag_flags; /* quote & slash state across >8KB <esi:remove/comment> tag headers */
    int bypassed;           /* 1 if no ESI detected in first window */
    int error;              /* 1 if processing failed closed (never emit raw <esi:remove>) */
    /* Owned copy of document root that <esi:include> resolves against.
     * NULL/0 = static includes are REFUSED (fail closed). Owned copy prevents
     * cross-request corruption when lsiapi_shim's doc_root TLS buffer rotates. */
    char *docroot;
    size_t docroot_len;
    /* Chunk-boundary hold-back for split tags (see ESI docs). */
    size_t hold_len;
    char hold[ESI_HOLD_MAX];
    /* Downstream backpressure: unwritten output parked at buf[0..pend_len].
     * Kept separate from buf_len, which esi_process clears per call. */
    size_t pend_len;

    /* ── dynamic includes ── */
    uint8_t dyn_nonce[ESI_PH_NONCE_LEN];
    char *dyn_uri[ESI_DYN_MAX]; /* owned URIs, indexed by placeholder */
    int dyn_count;
    int dyn_holding;  /* 1 once the first dynamic tag was seen */
    int dyn_disabled; /* 1 if OS CSPRNG failed -> disable dynamic includes (no predictable nonce) */
    char *dyn_hold;   /* held output (malloc'd, <= ESI_MAX_BUFFER) */
    size_t dyn_hold_len, dyn_hold_cap;
    int subrequest; /* loop guard: this request IS a fragment */
    /* Optional owned prefix restriction from EsiIncludeAllowPrefix (NULL = unrestricted). */
    char *include_allow_prefix;
    size_t include_allow_prefix_len;

    /* Owned request-variable copies for streaming <esi:vars> (isolated from TLS buffers) */
    char *var_user_agent;
    size_t var_user_agent_len;
    char *var_cookie;
    size_t var_cookie_len;
    char *var_referer;
    size_t var_referer_len;
    char *var_host;
    size_t var_host_len;
    char *var_query_string;
    size_t var_query_string_len;
    char *var_request_method;
    size_t var_request_method_len;
    char *var_remote_addr;
    size_t var_remote_addr_len;
} esi_ctx_t;

/* Variable substitution context (P8 v2) */
typedef struct {
    const char *user_agent;
    const char *cookie;
    const char *referer;
    const char *host;
    const char *query_string;
    const char *request_method;
    const char *remote_addr;
} esi_vars_t;

/* Initialize/reset context. Call once per response.
 * docroot (may be NULL) bounds <esi:include> resolution (copied into ctx). */
void esi_ctx_init(esi_ctx_t *ctx, const char *docroot, size_t docroot_len);
void esi_ctx_set_vars(esi_ctx_t *ctx, const esi_vars_t *vars);
void esi_ctx_set_var_slice(char **dst, size_t *dst_len, const char *src, int len);
void esi_ctx_free(esi_ctx_t *ctx);

/**
 * Feed a body chunk into the ESI processor.
 * Returns: number of bytes consumed from input (caller advances ptr).
 * Output: read-only transformed bytes placed in *out_buf (ctx-owned, or
 * aliasing input verbatim on fail-open bypass — callers MUST NOT mutate *out_buf).
 */
size_t esi_process(esi_ctx_t *ctx, const char *input, size_t input_len, char **out_buf,
                   size_t *out_len);

/**
 * Final flush — process any remaining buffered content.
 * Call on EOF / RCVD_RESP_BODY.
 */
void esi_finish(esi_ctx_t *ctx, char **out_buf, size_t *out_len);

/**
 * Quick check: does this content contain ESI tags?
 * Returns 1 if "<esi:" found in first scan_len bytes.
 */
int esi_content_has_tags(const char *content, size_t len);

/**
 * Substitute $(VARIABLE) references in content using the provided values.
 * Unknown variables → empty string (W3C spec).
 */
void esi_substitute_vars(const char *input, size_t input_len, const esi_vars_t *vars, char *out_buf,
                         size_t out_buf_size, size_t *out_len);

/**
 * Check if a response should be ESI-processed based on headers.
 * Rejects compressed Content-Encoding (anything other than absent/identity).
 * Returns 1 if ESI should engage, 0 to bypass.
 */
int esi_should_process(const char *content_type, int content_type_len, const char *content_encoding,
                       int content_encoding_len);

/* Splice a fragment body (or "" on failure) over placeholder idx in the
 * dynamic hold buffer. Pure function on the ctx — unit-tested. */
void esi_dyn_splice(esi_ctx_t *ctx, int idx, const char *body, size_t body_len);

/* Validate a dynamic include URI for the loopback fetch: '/'-rooted, no
 * whitespace/CR/LF (header-injection guard), no scheme-relative '//'. */
int esi_dyn_uri_valid(const char *uri);

/* Return 1 if src is permitted under EsiIncludeAllowPrefix (NULL/empty = allow all). */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((visibility("hidden")))
#endif
int esi_src_matches_allow_prefix(const char *src, const char *prefix);

/* Final fail-open pass: drop any unresolved placeholders left in the
 * hold buffer after the join deadline. */
void esi_dyn_strip_remaining(esi_ctx_t *ctx);

/* Strip any internal dynamic placeholders in-place from an arbitrary caller buffer. */
size_t esi_dyn_strip_buf(const esi_ctx_t *ctx, char *buf, size_t len);

/* Helper for tests: check whether `at` (at least ESI_PH_LEN bytes) is a valid
 * placeholder for `ctx`; returns slot index (>=0) or -1. */
int esi_dyn_match_placeholder(const esi_ctx_t *ctx, const char *at);

/* ESI include configuration */
#define ESI_INCLUDE_MAX_SIZE (64 * 1024) /* 64KB max per include */
#define ESI_INCLUDE_MAX_DEPTH 3          /* max nesting depth */

/* Resolve an ESI include src to a filesystem path and read it.
 * Rejects traversal, hidden segments (/.env, /.htaccess, /.git), symlinks,
 * and non-regular files. Returns malloc'd content (caller frees) or NULL. */
char *esi_include_read(const char *src, const char *docroot, size_t docroot_len, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* HTACCESS_ESI_H */
