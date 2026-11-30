/**
 * fuzz_rewrite_native.cpp — Fuzzing harness for rewrite_native_exec()
 * (RewriteBase + RewriteCond + RewriteRule + PCRE2 + ap_expr variable expansion).
 */

#include "../mock_lsiapi.h"

extern "C" {
#include "htaccess_directive.h"
#include "htaccess_parser.h"
#include "htaccess_rewrite_native.h"
}

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4 || size > 4096)
        return 0;

    /* Split input at first NUL or '\n---\n' into request metadata + .htaccess rules */
    size_t meta_end = 0;
    size_t rules_off = 0;
    const void *nul = memchr(data, '\0', size);
    if (nul) {
        meta_end = (size_t)((const uint8_t *)nul - data);
        rules_off = meta_end + 1;
    } else {
        std::string all((const char *)data, size);
        size_t sep = all.find("\n---\n");
        if (sep != std::string::npos) {
            meta_end = sep;
            rules_off = sep + 5;
        }
    }

    std::string uri = "/index.php";
    std::string qs;
    std::string host = "example.com";
    std::string method = "GET";
    std::string base = "/";

    if (meta_end > 0) {
        std::string meta((const char *)data, meta_end);
        size_t qpos = meta.find('?');
        if (qpos != std::string::npos) {
            uri = meta.substr(0, qpos);
            qs = meta.substr(qpos + 1);
        } else {
            uri = meta;
        }
        if (uri.empty() || uri[0] != '/')
            uri.insert(uri.begin(), '/');
        if (uri.size() > 1024)
            uri.resize(1024);
        if (qs.size() > 1024)
            qs.resize(1024);
    }

    const char *rules_ptr = (const char *)(data + rules_off);
    size_t rules_len = size - rules_off;

    /* Ensure rules buffer is NUL-terminated for htaccess_parse */
    char *rules_buf = (char *)malloc(rules_len + 1);
    if (!rules_buf)
        return 0;
    if (rules_len > 0)
        memcpy(rules_buf, rules_ptr, rules_len);
    rules_buf[rules_len] = '\0';

    htaccess_directive_t *dirs = htaccess_parse(rules_buf, rules_len, "<fuzz-rw>");
    if (dirs) {
        MockSession session;
        session.set_request_uri(uri);
        if (!qs.empty())
            session.set_query_string(qs);
        session.add_request_header("Host", host);
        session.add_request_header("User-Agent", "LiteHTTPD-Fuzz/1.0");
        session.set_method(method);
        session.set_client_ip("203.0.113.5");
        session.set_doc_root("/nonexistent/fuzz-docroot");

        (void)rewrite_native_exec(session.handle(), dirs, base.c_str());
        htaccess_directives_free(dirs);
    }

    free(rules_buf);
    mock_lsiapi::reset_global_state();
    return 0;
}
