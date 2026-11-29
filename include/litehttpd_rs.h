/**
 * litehttpd_rs.h — Coarse-grained zero-dependency C ABI for rust/litehttpd-core.
 *
 * Statically linked into litehttpd_htaccess.so via liblitehttpd_core.a.
 * All entrypoints wrap execution in catch_unwind and write into caller-owned
 * buffers so no Rust panic or heap allocation crosses the FFI boundary.
 */
#ifndef LITEHTTPD_RS_H
#define LITEHTTPD_RS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LHT_RS_OK 0
#define LHT_RS_ERR_ARG (-1)
#define LHT_RS_ERR_BUF (-2)
#define LHT_RS_ERR_VERIFY (-3)
#define LHT_RS_ERR_PANIC (-99)

typedef struct {
    char challenge_hash_hex[33]; /* 32 hex + NUL for LHTal4 replay key */
    int64_t expires_unix;
    char clean_target[2048]; /* validated safe relative redirect URI */
    size_t clean_target_len;
} lht_altcha_verify_out_t;

uint32_t lht_rs_abi_version(void);

int lht_altcha_create_challenge(const uint8_t *secret, size_t secret_len, const char *host,
                                size_t host_len, const char *ip, size_t ip_len, int64_t now_unix,
                                int64_t ttl_secs, uint64_t maxnumber, const uint8_t rand24[24],
                                char *out_json, size_t out_cap, size_t *out_len);

int lht_altcha_sign_target(const uint8_t *secret, size_t secret_len, const char *target,
                           size_t target_len, char *out_sig_hex, size_t out_cap);

int lht_altcha_verify_post(const uint8_t *body, size_t body_len, int is_json_ct,
                           const uint8_t *secret, size_t secret_len, const char *host,
                           size_t host_len, const char *ip, size_t ip_len, int64_t now_unix,
                           uint64_t maxnumber, lht_altcha_verify_out_t *out);

int lht_altcha_render_page(const char *action_path, size_t action_path_len, const char *target,
                           size_t target_len, const char *target_sig_hex, size_t target_sig_len,
                           int invisible, char *out_html, size_t out_cap, size_t *out_len);

/* ── Wave 2A: Pure-std Rust ESI engine (rust/litehttpd-core/src/esi.rs) ── */
#define LHT_ESI_MAX_BUFFER (1024 * 1024)
#define LHT_ESI_HOLD_MAX 8192
#define LHT_ESI_PH_NONCE_LEN 8
#define LHT_ESI_PH_LEN 16
#define LHT_ESI_DYN_MAX 16

#define LHT_ESI_STATE_PASSTHROUGH 0u
#define LHT_ESI_STATE_TAG_OPEN 1u
#define LHT_ESI_STATE_STRIP 2u
#define LHT_ESI_STATE_VARS 3u

typedef struct {
    uint32_t state;
    int32_t strip_depth;
    uint8_t strip_is_comment;
    uint8_t subrequest;
    uint8_t dyn_enabled;
    uint8_t _pad;
    int32_t dyn_count;
    uint8_t dyn_nonce[LHT_ESI_PH_NONCE_LEN];
} lht_esi_state_t;

typedef struct {
    const uint8_t *user_agent;
    size_t user_agent_len;
    const uint8_t *cookie;
    size_t cookie_len;
    const uint8_t *referer;
    size_t referer_len;
    const uint8_t *host;
    size_t host_len;
    const uint8_t *query_string;
    size_t query_string_len;
    const uint8_t *request_method;
    size_t request_method_len;
    const uint8_t *remote_addr;
    size_t remote_addr_len;
} lht_esi_vars_t;

typedef int (*lht_esi_emit_cb)(void *user, const uint8_t *data, size_t len);
typedef int (*lht_esi_include_cb)(void *user, const uint8_t *src, size_t src_len);

int lht_esi_content_has_tags(const uint8_t *data, size_t len);
int lht_esi_should_process(const uint8_t *ct, size_t ct_len, const uint8_t *ce, size_t ce_len);
int lht_esi_dyn_uri_valid(const uint8_t *uri, size_t uri_len);
int lht_esi_format_placeholder(const uint8_t nonce[LHT_ESI_PH_NONCE_LEN], int32_t idx,
                               uint8_t out_ph[LHT_ESI_PH_LEN]);
int lht_esi_match_placeholder(const uint8_t nonce[LHT_ESI_PH_NONCE_LEN], const uint8_t *at,
                              size_t at_len);
int lht_esi_substitute_vars(const uint8_t *input, size_t input_len, const lht_esi_vars_t *vars,
                            uint8_t *out_buf, size_t out_cap, size_t *out_len);
int lht_esi_process_chunk(lht_esi_state_t *st, uint8_t *hold_buf, size_t hold_cap, size_t *hold_len,
                          const uint8_t *input, size_t input_len, size_t max_emit,
                          lht_esi_emit_cb emit_cb, lht_esi_include_cb include_cb, void *user,
                          size_t *out_consumed);
int lht_esi_dyn_splice_calc(const uint8_t nonce[LHT_ESI_PH_NONCE_LEN], int32_t idx,
                            const uint8_t *hold, size_t hold_len, size_t body_len,
                            size_t *out_matches, size_t *out_cap);
int lht_esi_dyn_splice(const uint8_t nonce[LHT_ESI_PH_NONCE_LEN], int32_t idx, const uint8_t *hold,
                       size_t hold_len, const uint8_t *body, size_t body_len, uint8_t *out_buf,
                       size_t out_cap, size_t *out_len);
int lht_esi_dyn_strip_remaining(const uint8_t nonce[LHT_ESI_PH_NONCE_LEN], uint8_t *buf, size_t len,
                                size_t *out_len);

/* ── Wave 2B: Pure-std Rust ap_expr parser (rust/litehttpd-core/src/expr.rs) ── */
#define LHT_EXPR_MAX_NODES 256u
#define LHT_EXPR_MAX_DEPTH 32u
#define LHT_EXPR_STR_POOL_CAP 8192u
#define LHT_EXPR_MAX_INPUT_LEN 16384u
#define LHT_EXPR_NODE_NONE 0xFFFFu
#define LHT_EXPR_REGEX_ICASE 0x01u

typedef struct {
    uint8_t kind;        /* expr_node_type_t ordinal (0..28) */
    uint8_t regex_flags; /* LHT_EXPR_REGEX_ICASE (0x01) */
    uint16_t left;       /* child index or LHT_EXPR_NODE_NONE */
    uint16_t right;      /* child index or LHT_EXPR_NODE_NONE */
    uint16_t _pad;
    uint32_t str_off; /* byte offset into lht_expr_ir_t.str_pool */
    uint32_t str_len; /* byte length of leaf string */
} lht_expr_ir_node_t;

typedef struct {
    lht_expr_ir_node_t nodes[LHT_EXPR_MAX_NODES];
    uint8_t str_pool[LHT_EXPR_STR_POOL_CAP];
    uint16_t root;       /* root node index or LHT_EXPR_NODE_NONE */
    uint16_t node_count; /* populated entries in nodes[] */
    uint32_t str_used;   /* populated bytes in str_pool[] */
} lht_expr_ir_t;

int lht_expr_parse(const uint8_t *input, size_t input_len, lht_expr_ir_t *out);

#ifdef __cplusplus
}
#endif

#endif /* LITEHTTPD_RS_H */
