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

#define LHT_RS_ABI_VERSION 7u

#define LHT_RS_OK 0
#define LHT_RS_AGAIN 1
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
typedef int (*lht_esi_include_cb)(void *user, const uint8_t *src, size_t src_len, size_t max_avail,
                                  size_t *out_emitted);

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
int lht_esi_process_chunk_vars(lht_esi_state_t *st, uint8_t *hold_buf, size_t hold_cap,
                               size_t *hold_len, const uint8_t *input, size_t input_len,
                               size_t max_emit, const lht_esi_vars_t *vars, lht_esi_emit_cb emit_cb,
                               lht_esi_include_cb include_cb, void *user, size_t *out_consumed);
int lht_esi_flush_vars(const uint8_t *input, size_t input_len, size_t max_emit,
                       const lht_esi_vars_t *vars, lht_esi_emit_cb emit_cb, void *user,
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

/* ── Wave 3A: Unified pure-std Rust crypto & Basic Auth / htpasswd core ── */
#define LHT_AUTH_MAX_B64_LEN 1024u

/* Single-shot SHA-256 / HMAC-SHA256 / constant-time equality / FNV-1a PoW.
 * NULL input pointer is accepted ONLY when the paired length is 0.
 * Returns LHT_RS_OK (0) on success, or negative LHT_RS_ERR_*. */
int lht_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
int lht_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                    uint8_t out[32]);
/* Returns 1 if equal, 0 if unequal, negative LHT_RS_ERR_* on invalid pointers/panic. */
int lht_ct_eq(const uint8_t *a, const uint8_t *b, size_t len);
/* Returns 1 if FNV-1a("<salt>:<nonce>") has >= difficulty leading zero bits, 0 otherwise,
 * or negative LHT_RS_ERR_* on invalid pointers/panic. */
int lht_fnv1a_pow_ok(const uint8_t *salt, size_t salt_len, uint32_t nonce, int32_t difficulty);

/* Parse "Authorization: Basic <base64>" into caller-owned NUL-terminated buffers.
 * Zeroes *user_len / *pass_len on entry; on ANY error or panic, both user_out and
 * pass_out are zeroized so partial plaintext is never exposed.
 * CALLER RESPONSIBILITY: caller MUST securely wipe pass_out after use. */
int lht_auth_parse_basic(const uint8_t *hdr, size_t hdr_len, uint8_t *user_out, size_t user_cap,
                         size_t *user_len, uint8_t *pass_out, size_t pass_cap, size_t *pass_len);

/* Verify Apache $apr1$ MD5 or {SHA} SHA-1 htpasswd hash.
 * Returns 1 on match, 0 on mismatch/malformed hash of that scheme,
 * LHT_RS_ERR_ARG (-1) if hash does not start with the scheme prefix (caller falls through),
 * or LHT_RS_ERR_PANIC (-99) on panic. */
int lht_htpasswd_verify_apr1(const uint8_t *hash, size_t hash_len, const uint8_t *pass,
                             size_t pass_len);
int lht_htpasswd_verify_sha1(const uint8_t *hash, size_t hash_len, const uint8_t *pass,
                             size_t pass_len);

/* Parse bcrypt cost ($2a/2b/2x/2y$NN$) and SHA-crypt rounds ($5$/$6$rounds=N$).
 * Outputs -1 when the hash does not match that format. Returns LHT_RS_OK or negative error. */
int lht_htpasswd_parse_cost(const uint8_t *hash, size_t hash_len, int32_t *out_bcrypt_cost,
                            int64_t *out_shacrypt_rounds);

/* ── Wave 3B: Pure-std Rust BotChallenge parser, signer & safe renderer ── */
/* All string outputs are NUL-terminated when out_cap > 0; out_len (if non-NULL)
 * is zeroed on entry and receives byte length excluding NUL on LHT_RS_OK. */
int lht_bc_normalize_host(const uint8_t *raw, size_t raw_len, uint8_t *out, size_t out_cap,
                          size_t *out_len);
int lht_bc_make_salt(const uint8_t *secret, size_t secret_len, const uint8_t *ip, size_t ip_len,
                     const uint8_t *host, size_t host_len, int32_t difficulty, int64_t bucket,
                     uint8_t *out, size_t out_cap, size_t *out_len);
int lht_bc_mint_cookie(const uint8_t *secret, size_t secret_len, const uint8_t *ip, size_t ip_len,
                       const uint8_t *host, size_t host_len, int32_t difficulty, int64_t exp_unix,
                       uint8_t *out, size_t out_cap, size_t *out_len);
int lht_bc_check_cookie(const uint8_t *secret, size_t secret_len, const uint8_t *ip, size_t ip_len,
                        const uint8_t *host, size_t host_len, int32_t difficulty, int64_t now_unix,
                        const uint8_t *cookie, size_t cookie_len);
int lht_bc_js_escape(const uint8_t *input, size_t input_len, uint8_t *out, size_t out_cap,
                     size_t *out_len);
int lht_bc_build_challenge_page(const uint8_t *uri, size_t uri_len, const uint8_t *salt,
                                size_t salt_len, int32_t difficulty, uint8_t *out, size_t out_cap,
                                size_t *out_len);
int lht_bc_render_template(const uint8_t *tpl, size_t tpl_len, const uint8_t *uri, size_t uri_len,
                           const uint8_t *salt, size_t salt_len, int32_t difficulty, uint8_t *out,
                           size_t out_cap, size_t *out_len);
int lht_bc_strip_lhc_from_qs(const uint8_t *qs, size_t qs_len, uint8_t *out, size_t out_cap,
                             size_t *out_len, int *had_key_out);
int lht_bc_build_safe_target_uri(const uint8_t *uri, size_t uri_len, const uint8_t *qs,
                                 size_t qs_len, uint8_t *out, size_t out_cap, size_t *out_len);
int64_t lht_bc_find_pow_answer(const uint8_t *qs, size_t qs_len);
int lht_bc_find_cookie(const uint8_t *hdr, size_t hdr_len, const uint8_t *name, size_t name_len,
                       uint8_t *out, size_t out_cap, size_t *out_len);
int lht_bc_xff_rightmost(const uint8_t *xff, size_t xff_len, uint8_t *out, size_t out_cap,
                         size_t *out_len);

/* ── Wave 3C: Bounded incremental HTTP/1.1 + Chunked parser for dynamic ESI ── */
#define LHT_ESI_HTTP_MAX_HEADER_BYTES 8192u
#define LHT_ESI_HTTP_MAX_BODY_BYTES 65536u
#define LHT_ESI_HTTP_MAX_WIRE_BYTES 131072u
#define LHT_ESI_HTTP_MAX_CHUNKS 4096u

#define LHT_ESI_HTTP_NEED_MORE 0
#define LHT_ESI_HTTP_COMPLETE 1

#define LHT_ESI_HTTP_FLAG_CHUNKED (1u << 0)
#define LHT_ESI_HTTP_FLAG_HAS_CL (1u << 1)

typedef struct {
    uint32_t phase;
    uint32_t flags;
    uint32_t status_code;
    uint32_t chunk_count;
    uint64_t expected_cl;
    uint64_t body_received;
    uint64_t wire_received;
    uint64_t chunk_rem;
    uint32_t line_len;
    uint32_t _pad;
} lht_esi_http_state_t;

int lht_esi_http_init(lht_esi_http_state_t *st);
/* Feed one wire chunk; returns LHT_ESI_HTTP_NEED_MORE (0), LHT_ESI_HTTP_COMPLETE (1),
 * or negative LHT_RS_ERR_*. scratch must be >= LHT_ESI_HTTP_MAX_HEADER_BYTES. */
int lht_esi_http_feed(lht_esi_http_state_t *st, uint8_t *scratch, size_t scratch_cap,
                      const uint8_t *input, size_t input_len, uint8_t *body_out, size_t body_cap,
                      char *err_buf, size_t err_cap);
/* Finalize at EOF (saw_eof != 0) or timeout (saw_eof == 0). Returns LHT_RS_OK or negative error. */
int lht_esi_http_finish(lht_esi_http_state_t *st, int saw_eof, char *err_buf, size_t err_cap);

/* ── Wave 4 (ABI v4): Ed25519, PolicySig / Keyring / Manifest, AIPolicy ── */
#define LHT_POLICY_MAX_KEYS 16u
#define LHT_POLICY_MAX_MANIFEST_ENTRIES 512u
#define LHT_POLICY_MAX_SIG_BYTES 4096u
#define LHT_POLICY_MAX_KEYRING_BYTES 16384u
#define LHT_POLICY_MAX_MANIFEST_BYTES 65536u
#define LHT_POLICY_KID_MAX 32u
#define LHT_POLICY_DOMAIN_MAX 64u
#define LHT_POLICY_SCOPE_MAX 256u
#define LHT_POLICY_MAX_CLOCK_SKEW_SEC 300

#define LHT_PSIG_OK 0
#define LHT_PSIG_ERR_FORMAT 1
#define LHT_PSIG_ERR_DOMAIN_MISMATCH 2
#define LHT_PSIG_ERR_SCOPE_MISMATCH 3
#define LHT_PSIG_ERR_HASH_MISMATCH 4
#define LHT_PSIG_ERR_EXPIRED 5
#define LHT_PSIG_ERR_UNKNOWN_KID 6
#define LHT_PSIG_ERR_BAD_SIGNATURE 7
#define LHT_PSIG_ERR_CLOCK_INVALID 8

typedef struct {
    char kid[33];          /* NUL-terminated 1..=32 ASCII */
    uint8_t pubkey[32];    /* canonical non-small-order Ed25519 public key */
    uint8_t pubkey_fp[32]; /* SHA-256(pubkey) for exact fingerprint revocation */
    uint8_t _pad[7];
} lht_policy_pubkey_t;

typedef struct {
    char domain[65]; /* NUL-terminated 1..=64 */
    char scope[257]; /* NUL-terminated normalized path 1..=256 */
    uint8_t required;
    uint8_t _pad[5];
    uint64_t min_version;
} lht_policy_manifest_entry_t;

typedef struct {
    int32_t reason_code;
    uint32_t _pad0;
    uint64_t version;
    int64_t expires;
    char kid[33];
    uint8_t pubkey_fp[32];
    uint8_t _pad1[7];
} lht_policy_verify_out_t;

int lht_ed25519_pubkey_from_seed(const uint8_t seed32[32], uint8_t out_pk32[32]);
int lht_ed25519_sign(const uint8_t seed32[32], const uint8_t *msg, size_t msg_len,
                     uint8_t out_sig64[64]);
int lht_ed25519_verify(const uint8_t pk32[32], const uint8_t *msg, size_t msg_len,
                       const uint8_t sig64[64]);

int lht_policysig_parse_keyring(const uint8_t *text, size_t text_len, lht_policy_pubkey_t *out_keys,
                                size_t max_keys, size_t *out_count);
int lht_policysig_parse_manifest(const uint8_t *text, size_t text_len,
                                 lht_policy_manifest_entry_t *out_entries, size_t max_entries,
                                 size_t *out_count);
int lht_policysig_verify_bundle(const uint8_t *htaccess_bytes, size_t htaccess_len,
                                const uint8_t *sig_bytes, size_t sig_len,
                                const char *expected_domain, size_t expected_domain_len,
                                const char *expected_scope, size_t expected_scope_len,
                                const lht_policy_pubkey_t *keys, size_t key_count, int64_t now_unix,
                                int64_t clock_skew_sec, lht_policy_verify_out_t *out);

#define LHT_AI_CAT_NONE 0u
#define LHT_AI_CAT_SEARCH 1u
#define LHT_AI_CAT_AI_TRAIN 2u
#define LHT_AI_CAT_AI_INPUT 3u

#define LHT_AI_ACT_UNSET 0u
#define LHT_AI_ACT_ALLOW 1u
#define LHT_AI_ACT_DENY 2u
#define LHT_AI_ACT_PAYMENT 3u
#define LHT_AI_ACT_CHALLENGE 4u

#define LHT_AI_MAX_LICENSE_URL 512u
#define LHT_AI_BOT_NAME_CAP 64u

typedef struct {
    uint8_t category;
    uint8_t _pad[7];
    const uint8_t *token_ptr;
    size_t token_len;
} lht_ai_custom_rule_t;

typedef struct {
    uint8_t category;
    uint8_t matched_custom;
    uint8_t _pad[6];
    char bot_name[LHT_AI_BOT_NAME_CAP];
} lht_ai_classify_out_t;

int lht_ai_classify_ua(const uint8_t *ua, size_t ua_len, const lht_ai_custom_rule_t *custom_rules,
                       size_t custom_count, lht_ai_classify_out_t *out);
int lht_ai_format_content_signal(uint8_t search_act, uint8_t train_act, uint8_t input_act,
                                 char *out_buf, size_t out_cap, size_t *out_len);
int lht_ai_format_rsl_link(const char *url, size_t url_len, char *out_buf, size_t out_cap,
                           size_t *out_len);
int lht_ai_format_json_response(uint16_t status_code, uint8_t category, const char *bot_name,
                                size_t bot_name_len, const char *license_url,
                                size_t license_url_len, char *out_buf, size_t out_cap,
                                size_t *out_len);

/* ── Wave 5 (ABI v5): RFC 9421 Web Bot Auth, Trusted CIDR Bundle, BOT_SCORE ── */
#define LHT_VB_CAT_NONE 0u
#define LHT_VB_CAT_SEARCH 1u
#define LHT_VB_CAT_AI_TRAIN 2u
#define LHT_VB_CAT_AI_INPUT 3u
#define LHT_VB_CAT_OTHER 4u

#define LHT_VB_SIG_STRICT 0u
#define LHT_VB_SIG_COMPAT 1u

#define LHT_VB_RES_NO_SIG 0
#define LHT_VB_RES_VERIFIED_RFC9421 1
#define LHT_VB_RES_VERIFIED_CIDR 2
#define LHT_VB_RES_SIG_REPLAYED 3
#define LHT_VB_RES_SIG_INVALID 4
#define LHT_VB_RES_INTERNAL_ERR 5

#define LHT_VB_ASSURANCE_NONE 0u
#define LHT_VB_ASSURANCE_REQUEST 1u
#define LHT_VB_ASSURANCE_AUTHORITY 2u
#define LHT_VB_ASSURANCE_CIDR 3u

#define LHT_VB_MAX_BUNDLE_BYTES (512u * 1024u)
#define LHT_VB_BOT_ID_CAP 64u
#define LHT_VB_REASONS_CAP 192u
#define LHT_VB_REPLAY_KEY_CAP 56u

typedef struct lht_vb_bundle_s lht_vb_bundle_t;

typedef struct {
    const uint8_t *name_ptr;
    size_t name_len;
    const uint8_t *val_ptr;
    size_t val_len;
} lht_vb_header_t;

typedef struct {
    const uint8_t *method_ptr;
    size_t method_len;
    const uint8_t *scheme_ptr;
    size_t scheme_len;
    const uint8_t *org_uri_ptr;
    size_t org_uri_len;
    const uint8_t *client_ip_ptr;
    size_t client_ip_len;
    const lht_vb_header_t *headers_ptr;
    size_t headers_count;
    int64_t now_unix;
    int64_t clock_skew_sec;
    int64_t max_window_sec;
    uint8_t sig_policy;
    uint8_t nonce_replay_on;
    uint8_t pow_or_altcha_cleared;
    uint8_t ip_currently_blocked;
    uint32_t shm_http_fails;
    uint32_t shm_challenge_fails;
    uint8_t _pad[4];
} lht_vb_req_in_t;

typedef struct {
    int32_t result_code;
    uint8_t verified;
    uint8_t spoofed;
    uint8_t category;
    uint8_t assurance;
    uint8_t bot_score;
    uint8_t replayed_bot_score;
    uint8_t replay_check_needed;
    uint8_t _pad0[5];
    int64_t replay_expires;
    char bot_id[LHT_VB_BOT_ID_CAP];
    char replay_key[LHT_VB_REPLAY_KEY_CAP];
    char reasons[LHT_VB_REASONS_CAP];
    char replayed_reasons[LHT_VB_REASONS_CAP];
} lht_vb_eval_out_t;

int lht_vb_bundle_parse(const uint8_t *text, size_t text_len, lht_vb_bundle_t **out_bundle,
                        char *err_buf, size_t err_cap);
void lht_vb_bundle_free(lht_vb_bundle_t *bundle);
int lht_vb_bundle_has_material(const lht_vb_bundle_t *bundle);
int lht_vb_bundle_has_active_material(const lht_vb_bundle_t *bundle, int64_t now_unix,
                                      int64_t clock_skew_sec);
int lht_vb_extract_client_ip(const uint8_t *peer_ip, size_t peer_ip_len,
                             const lht_vb_header_t *headers, size_t headers_count,
                             const uint8_t *trusted_proxies_csv, size_t trusted_proxies_len,
                             char *out_ip, size_t out_ip_cap, size_t *out_ip_len,
                             uint8_t *out_peer_trusted);
int lht_vb_evaluate(const lht_vb_bundle_t *bundle, const lht_vb_req_in_t *req,
                    lht_vb_eval_out_t *out);

/* ── v3.4.0 (ABI v7): Pure-std Rust Edge Auth (API Key + JWT EdDSA/HS256) ── */
#define LHT_JWT_ALG_EDDSA 1u
#define LHT_JWT_ALG_HS256 2u
#define LHT_EDGE_JWT_MAX_TOKEN_LEN 8192u
#define LHT_EDGE_JWT_SUB_CAP 128u
#define LHT_EDGE_JWT_REASON_CAP 64u
#define LHT_EDGE_JWT_MAX_LEEWAY_SEC 300

typedef struct {
    const uint8_t *token_ptr;
    size_t token_len;
    const uint8_t *key_ptr; /* 32B Ed25519 pubkey (EdDSA) or >=32B HMAC secret (HS256) */
    size_t key_len;
    const uint8_t *iss_ptr; /* optional expected iss (NULL/0 = unchecked) */
    size_t iss_len;
    const uint8_t *aud_ptr; /* optional expected aud (NULL/0 = unchecked) */
    size_t aud_len;
    int64_t now_unix;
    int64_t leeway_sec; /* 0..300 */
    uint32_t alg_mode;  /* LHT_JWT_ALG_EDDSA (1) or LHT_JWT_ALG_HS256 (2) */
    uint32_t _pad;
} lht_edge_jwt_req_t;

typedef struct {
    int32_t status; /* LHT_RS_OK (0) or LHT_RS_ERR_* */
    uint32_t _pad0;
    int64_t exp_unix;
    char sub[LHT_EDGE_JWT_SUB_CAP];       /* NUL-terminated sanitized printable ASCII sub */
    char reason[LHT_EDGE_JWT_REASON_CAP]; /* NUL-terminated short failure reason */
} lht_edge_jwt_res_t;

int lht_edge_apikey_verify(const uint8_t *token, size_t token_len, const uint8_t *hashes_32,
                           size_t hash_count, size_t *out_matched_idx);

int lht_edge_jwt_verify(const lht_edge_jwt_req_t *req, lht_edge_jwt_res_t *res);

#ifdef __cplusplus
}
#endif

#endif /* LITEHTTPD_RS_H */
