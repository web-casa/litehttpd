/**
 * fuzz_aipolicy.cpp — Clang libFuzzer + ASan/UBSan harness for v2.11.0
 * AIPolicy C parser + two-phase classifier/enforcer/header formatter + Rust FFI.
 */

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_directive.h"
#include "htaccess_exec_aipolicy.h"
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
    if (size < 3 || size > 4096)
        return 0;

    /* Split input into .htaccess content and User-Agent header */
    size_t split = data[0] % size;
    if (split == 0)
        split = 1;
    std::string ht(reinterpret_cast<const char *>(data + 1), split - 1);
    std::string ua(reinterpret_cast<const char *>(data + split), size - split);

    /* 1. Direct Rust FFI calls */
    lht_ai_classify_out_t cout;
    memset(&cout, 0, sizeof(cout));
    check_no_panic(lht_ai_classify_ua(reinterpret_cast<const uint8_t *>(ua.data()), ua.size(),
                                      nullptr, 0, &cout));

    char buf[1024];
    size_t out_len = 0;
    check_no_panic(lht_ai_format_rsl_link(ua.data(), ua.size(), buf, sizeof(buf), &out_len));
    check_no_panic(lht_ai_format_content_signal(data[0] % 6u, data[1] % 6u, data[2] % 6u, buf,
                                                sizeof(buf), &out_len));
    check_no_panic(lht_ai_format_json_response(
        (data[0] & 1u) ? 402u : 403u, data[1] % 4u, ua.data(), ua.size() > 64 ? 64 : ua.size(),
        ht.data(), ht.size() > 128 ? 128 : ht.size(), buf, sizeof(buf), &out_len));

    /* 2. Full C parser + Stage 1/2 AIPolicy execution */
    htaccess_directive_t *dirs = nullptr;
    htaccess_parse_diag_t diag = {};
    (void)htaccess_parse_ex(ht.c_str(), ht.size(), "fuzz/.htaccess", &dirs, &diag);
    if (dirs) {
        MockSession s;
        s.set_doc_root("/var/www");
        s.set_request_uri("/index.html");
        s.add_request_header("User-Agent", ua);

        ai_policy_eval_t eval;
        (void)exec_ai_policy_classify(s.handle(), dirs, &eval);
        (void)exec_ai_policy_enforce(s.handle(), &eval);
        exec_ai_policy_apply_resp_headers(s.handle(), &eval);
        htaccess_directives_free(dirs);
    }
    htre_thread_cleanup();
    return 0;
}
