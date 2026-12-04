/**
 * fuzz_webbotauth.cpp — Clang libFuzzer + ASan/UBSan harness for v2.12.0
 * RFC 9421 Web Bot Auth / RFC 8941 Structured Fields / Trusted CIDR Bundle /
 * Multi-Hop X-Forwarded-For Peeling / BOT_SCORE / AIPolicyVerify C+Rust FFI.
 */

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_directive.h"
#include "htaccess_exec_aipolicy.h"
#include "htaccess_exec_verified_bot.h"
#include "htaccess_parser.h"
#include "htaccess_regex.h"
#include "litehttpd_rs.h"
}

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>

static void check_no_panic(int rc)
{
    if (rc == LHT_RS_ERR_PANIC)
        __builtin_trap();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 4096)
        return 0;

    /* Partition input into 4 attacker-controlled slices:
     *   [0..s1)   bundle text
     *   [s1..s2)  Signature-Input
     *   [s2..s3)  Signature / Signature-Agent / XFF
     *   [s3..end) .htaccess + URI/UA */
    size_t s1 = 4 + (data[0] % (size - 4));
    size_t rem1 = size - s1;
    size_t s2 = s1 + (rem1 > 1 ? (data[1] % rem1) : 0);
    size_t rem2 = size - s2;
    size_t s3 = s2 + (rem2 > 1 ? (data[2] % rem2) : 0);

    std::string bundle_txt(reinterpret_cast<const char *>(data + 4), s1 - 4);
    std::string sig_input(reinterpret_cast<const char *>(data + s1), s2 - s1);
    std::string sig_hdr(reinterpret_cast<const char *>(data + s2), s3 - s2);
    std::string tail(reinterpret_cast<const char *>(data + s3), size - s3);

    /* 1. Bundle parser FFI */
    lht_vb_bundle_t *bundle = nullptr;
    char err_buf[256] = {};
    int brc = lht_vb_bundle_parse(reinterpret_cast<const uint8_t *>(bundle_txt.data()),
                                  bundle_txt.size(), &bundle, err_buf, sizeof(err_buf));
    check_no_panic(brc);

    /* Fallback deterministic valid bundle when fuzzed bundle fails syntax */
    static const char kFallbackBundle[] =
        "bot googlebot category=search ua=\"Googlebot\"\n"
        "cidr 66.249.64.0/19 bot=googlebot\n"
        "bot gptbot category=ai-train ua=\"GPTBot\" agent=\"https://openai.com/gptbot\"\n"
        "key k1 bot=gptbot alg=ed25519 pub=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=\n";
    if (!bundle) {
        int frc =
            lht_vb_bundle_parse(reinterpret_cast<const uint8_t *>(kFallbackBundle),
                                sizeof(kFallbackBundle) - 1, &bundle, err_buf, sizeof(err_buf));
        check_no_panic(frc);
    }

    /* 2. Multi-hop X-Forwarded-For peeling FFI */
    lht_vb_header_t hdrs[6];
    hdrs[0] = {reinterpret_cast<const uint8_t *>("Host"), 4,
               reinterpret_cast<const uint8_t *>("example.com"), 11};
    hdrs[1] = {reinterpret_cast<const uint8_t *>("User-Agent"), 10,
               reinterpret_cast<const uint8_t *>(tail.data()), tail.size()};
    hdrs[2] = {reinterpret_cast<const uint8_t *>("Signature-Input"), 15,
               reinterpret_cast<const uint8_t *>(sig_input.data()), sig_input.size()};
    hdrs[3] = {reinterpret_cast<const uint8_t *>("Signature"), 9,
               reinterpret_cast<const uint8_t *>(sig_hdr.data()), sig_hdr.size()};
    hdrs[4] = {reinterpret_cast<const uint8_t *>("Signature-Agent"), 15,
               reinterpret_cast<const uint8_t *>(bundle_txt.data()), bundle_txt.size()};
    hdrs[5] = {reinterpret_cast<const uint8_t *>("X-Forwarded-For"), 15,
               reinterpret_cast<const uint8_t *>(tail.data()), tail.size()};

    char ip_out[64] = {};
    size_t ip_len = 0;
    uint8_t peer_trusted = 0;
    const char *peer_ip = (data[3] & 1u) ? "10.0.0.1" : "66.249.66.1";
    const char *proxies = (data[3] & 2u) ? "10.0.0.0/8,172.16.0.0/12" : tail.c_str();
    check_no_panic(
        lht_vb_extract_client_ip(reinterpret_cast<const uint8_t *>(peer_ip), strlen(peer_ip), hdrs,
                                 6, reinterpret_cast<const uint8_t *>(proxies), strlen(proxies),
                                 ip_out, sizeof(ip_out), &ip_len, &peer_trusted));

    /* 3. RFC 9421 + CIDR + BOT_SCORE FFI */
    if (bundle) {
        const char *method = (data[3] & 4u) ? "GET" : "POST";
        const char *scheme = (data[3] & 8u) ? "https" : "http";
        std::string uri = "/" + tail;
        lht_vb_req_in_t req = {};
        req.method_ptr = reinterpret_cast<const uint8_t *>(method);
        req.method_len = strlen(method);
        req.scheme_ptr = reinterpret_cast<const uint8_t *>(scheme);
        req.scheme_len = strlen(scheme);
        req.org_uri_ptr = reinterpret_cast<const uint8_t *>(uri.data());
        req.org_uri_len = uri.size();
        req.client_ip_ptr = reinterpret_cast<const uint8_t *>(peer_ip);
        req.client_ip_len = strlen(peer_ip);
        req.headers_ptr = hdrs;
        req.headers_count = 6;
        req.now_unix = 1800000000;
        req.clock_skew_sec = 30;
        req.max_window_sec = 300;
        req.sig_policy = (data[3] & 16u) ? LHT_VB_SIG_COMPAT : LHT_VB_SIG_STRICT;
        req.nonce_replay_on = (data[3] & 32u) ? 1u : 0u;
        req.pow_or_altcha_cleared = (data[3] & 64u) ? 1u : 0u;
        req.ip_currently_blocked = (data[3] & 128u) ? 1u : 0u;
        req.shm_http_fails = data[0] % 12u;
        req.shm_challenge_fails = data[1] % 6u;

        lht_vb_eval_out_t out = {};
        check_no_panic(lht_vb_evaluate(bundle, &req, &out));
    }
    lht_vb_bundle_free(bundle);

    /* 4. C parser + AIPolicyVerify integration */
    htaccess_directive_t *dirs = nullptr;
    htaccess_parse_diag_t diag = {};
    (void)htaccess_parse_ex(tail.c_str(), tail.size(), "fuzz/.htaccess", &dirs, &diag);
    if (dirs) {
        MockSession s;
        s.set_doc_root("/var/www");
        s.set_request_uri("/index.html");
        s.set_client_ip(peer_ip);
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", sig_hdr);

        vb_eval_t vb = {};
        vb.active = 1;
        vb.verified = (data[0] & 1u) ? 1 : 0;
        vb.spoofed = (!vb.verified && (data[0] & 2u)) ? 1 : 0;
        vb.category = data[1] % 5u;
        vb.bot_score = data[2] % 101u;
        snprintf(vb.bot_id, sizeof(vb.bot_id), "googlebot");

        ai_policy_eval_t ai = {};
        (void)exec_ai_policy_classify_ex(s.handle(), dirs, &vb, &ai);
        (void)exec_ai_policy_enforce(s.handle(), &ai);
        (void)exec_verified_bot_apply_resp_headers(s.handle(), &vb);
        htaccess_directives_free(dirs);
    }

    htre_thread_cleanup();
    return 0;
}
