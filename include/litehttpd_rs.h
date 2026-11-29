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

#ifdef __cplusplus
}
#endif

#endif /* LITEHTTPD_RS_H */
