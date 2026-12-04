/**
 * fuzz_rust_ffi.cpp — Cross-language C -> Rust FFI libFuzzer harness exercising
 * rust/litehttpd-core (`liblitehttpd_core.a`) across ap_expr, ALTCHA, Basic Auth /
 * htpasswd, dynamic ESI HTTP/1.1 chunked parser, streaming ESI processor, and
 * BotChallenge parsers/renderers.
 *
 * Invariant: NO attacker-controlled input may ever produce LHT_RS_ERR_PANIC (-99)
 * or trigger ASan/UBSan violations across the FFI boundary.
 */

extern "C" {
#include "litehttpd_rs.h"
}

#include <cstdint>
#include <cstdlib>
#include <cstring>

static void check_no_panic(int rc)
{
    if (rc == LHT_RS_ERR_PANIC)
        __builtin_trap();
}

static int dummy_emit_cb(void *user, const uint8_t * /*data*/, size_t len)
{
    size_t *total = (size_t *)user;
    *total += len;
    return (*total > 65536) ? -1 : 0;
}

static int dummy_include_cb(void *user, const uint8_t * /*src*/, size_t /*src_len*/,
                            size_t max_avail, size_t *out_emitted)
{
    size_t *total = (size_t *)user;
    if (max_avail == 0) {
        if (out_emitted)
            *out_emitted = 0;
        return (*total > 0) ? LHT_RS_AGAIN : LHT_RS_ERR_BUF;
    }
    *total += 1;
    if (out_emitted)
        *out_emitted = 1;
    return (*total > 65536) ? -1 : 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2 || size > 4096)
        return 0;

    static const uint8_t kSecret[32] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0xcc, 0xdd, 0xee, 0xff, 0x01, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
        0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x02,
    };
    static const char kHost[] = "example.com";
    static const char kIp[] = "203.0.113.5";

    uint8_t mode = data[0] % 8u;
    const uint8_t *payload = data + 1;
    size_t len = size - 1;

    switch (mode) {
    case 0: {
        /* ap_expr parser */
        lht_expr_ir_t *ir = (lht_expr_ir_t *)calloc(1, sizeof(lht_expr_ir_t));
        if (ir) {
            check_no_panic(lht_expr_parse(payload, len, ir));
            free(ir);
        }
        break;
    }
    case 1: {
        /* ALTCHA verify POST (both JSON and form-urlencoded) */
        lht_altcha_verify_out_t *out =
            (lht_altcha_verify_out_t *)calloc(1, sizeof(lht_altcha_verify_out_t));
        if (out) {
            check_no_panic(lht_altcha_verify_post(payload, len, (data[0] & 8u) ? 1 : 0, kSecret,
                                                  sizeof(kSecret), kHost, sizeof(kHost) - 1, kIp,
                                                  sizeof(kIp) - 1, 1700000100, 100000, out));
            free(out);
        }
        break;
    }
    case 2: {
        /* Basic Auth parser + htpasswd verifiers + cost parser */
        uint8_t user[256];
        uint8_t pass[256];
        size_t ulen = 0, plen = 0;
        check_no_panic(lht_auth_parse_basic(payload, len, user, sizeof(user), &ulen, pass,
                                            sizeof(pass), &plen));
        check_no_panic(lht_htpasswd_verify_apr1(payload, len, (const uint8_t *)"secret", 6));
        check_no_panic(lht_htpasswd_verify_sha1(payload, len, (const uint8_t *)"secret", 6));
        int32_t bcrypt_cost = -1;
        int64_t sha_rounds = -1;
        check_no_panic(lht_htpasswd_parse_cost(payload, len, &bcrypt_cost, &sha_rounds));
        break;
    }
    case 3: {
        /* Dynamic ESI HTTP/1.1 + chunked incremental wire parser */
        lht_esi_http_state_t st;
        check_no_panic(lht_esi_http_init(&st));
        uint8_t *scratch = (uint8_t *)malloc(LHT_ESI_HTTP_MAX_HEADER_BYTES);
        uint8_t *body = (uint8_t *)malloc(LHT_ESI_HTTP_MAX_BODY_BYTES);
        char errbuf[256];
        if (scratch && body) {
            size_t mid = len / 2;
            int rc = lht_esi_http_feed(&st, scratch, LHT_ESI_HTTP_MAX_HEADER_BYTES, payload, mid,
                                       body, LHT_ESI_HTTP_MAX_BODY_BYTES, errbuf, sizeof(errbuf));
            check_no_panic(rc);
            if (rc == LHT_ESI_HTTP_NEED_MORE) {
                rc = lht_esi_http_feed(&st, scratch, LHT_ESI_HTTP_MAX_HEADER_BYTES, payload + mid,
                                       len - mid, body, LHT_ESI_HTTP_MAX_BODY_BYTES, errbuf,
                                       sizeof(errbuf));
                check_no_panic(rc);
            }
            if (rc == LHT_ESI_HTTP_NEED_MORE) {
                check_no_panic(lht_esi_http_finish(&st, 1, errbuf, sizeof(errbuf)));
            }
        }
        free(scratch);
        free(body);
        break;
    }
    case 4: {
        /* Streaming ESI processor + variable substitution + URI check */
        check_no_panic(lht_esi_content_has_tags(payload, len));
        check_no_panic(lht_esi_dyn_uri_valid(payload, len));

        lht_esi_state_t st;
        memset(&st, 0, sizeof(st));
        st.dyn_enabled = 1;
        memcpy(st.dyn_nonce, kSecret, LHT_ESI_PH_NONCE_LEN);

        uint8_t *hold = (uint8_t *)malloc(LHT_ESI_HOLD_MAX);
        size_t hold_len = 0;
        size_t consumed = 0;
        size_t emitted = 0;
        if (hold) {
            size_t mid = len / 2;
            check_no_panic(lht_esi_process_chunk(&st, hold, LHT_ESI_HOLD_MAX, &hold_len, payload,
                                                 mid, 65536, dummy_emit_cb, dummy_include_cb,
                                                 &emitted, &consumed));
            check_no_panic(lht_esi_process_chunk(&st, hold, LHT_ESI_HOLD_MAX, &hold_len,
                                                 payload + mid, len - mid, 65536, dummy_emit_cb,
                                                 dummy_include_cb, &emitted, &consumed));
            free(hold);
        }

        lht_esi_vars_t vars;
        memset(&vars, 0, sizeof(vars));
        vars.host = (const uint8_t *)kHost;
        vars.host_len = sizeof(kHost) - 1;
        vars.cookie = payload;
        vars.cookie_len = len > 128 ? 128 : len;
        uint8_t out_vars[2048];
        size_t out_vars_len = 0;
        check_no_panic(lht_esi_substitute_vars(payload, len, &vars, out_vars, sizeof(out_vars),
                                               &out_vars_len));
        break;
    }
    case 5: {
        /* BotChallenge URL, cookie, host, XFF, and PoW query parsers */
        uint8_t out[1024];
        size_t out_len = 0;
        int had_key = 0;
        check_no_panic(lht_bc_normalize_host(payload, len, out, sizeof(out), &out_len));
        check_no_panic(
            lht_bc_strip_lhc_from_qs(payload, len, out, sizeof(out), &out_len, &had_key));
        check_no_panic(lht_bc_build_safe_target_uri(payload, len, payload, len > 64 ? 64 : len, out,
                                                    sizeof(out), &out_len));
        (void)lht_bc_find_pow_answer(payload, len);
        check_no_panic(lht_bc_find_cookie(payload, len, (const uint8_t *)"lhc_pass", 8, out,
                                          sizeof(out), &out_len));
        check_no_panic(lht_bc_xff_rightmost(payload, len, out, sizeof(out), &out_len));
        break;
    }
    case 6: {
        /* BotChallenge JS escape, template renderer, cookie verifier */
        uint8_t out[4096];
        size_t out_len = 0;
        check_no_panic(lht_bc_js_escape(payload, len, out, sizeof(out), &out_len));
        check_no_panic(lht_bc_render_template(payload, len, (const uint8_t *)"/target?a=1", 11,
                                              (const uint8_t *)"deadbeef01234567", 16, 16, out,
                                              sizeof(out), &out_len));
        check_no_panic(lht_bc_check_cookie(kSecret, sizeof(kSecret), (const uint8_t *)kIp,
                                           sizeof(kIp) - 1, (const uint8_t *)kHost,
                                           sizeof(kHost) - 1, 16, 1700000100, payload, len));
        break;
    }
    default: {
        /* ALTCHA signer, page renderer, and FNV-1a PoW check */
        char sig[128];
        memset(sig, 0, sizeof(sig));
        int sig_rc = lht_altcha_sign_target(kSecret, sizeof(kSecret), (const char *)payload, len,
                                            sig, sizeof(sig));
        check_no_panic(sig_rc);
        sig[sizeof(sig) - 1] = '\0';
        char *html = (char *)malloc(16384);
        size_t html_len = 0;
        if (html) {
            check_no_panic(lht_altcha_render_page("/.well-known/altcha", 19, (const char *)payload,
                                                  len, sig, strlen(sig), (data[0] & 8u) ? 1 : 0,
                                                  html, 16384, &html_len));
            free(html);
        }
        check_no_panic(lht_fnv1a_pow_ok(payload, len, (uint32_t)len, (int32_t)(data[0] % 33u)));
        break;
    }
    }

    return 0;
}
