/**
 * fuzz_header.cpp — Fuzzing harness for exec_header() & exec_request_header()
 * covering Header set/unset/append/merge/add/edit/edit* (on-success & always)
 * and RequestHeader set/unset via real htaccess_parse() + per-request shadow table.
 */

#include "../mock_lsiapi.h"

extern "C" {
#include "htaccess_directive.h"
#include "htaccess_exec_header.h"
#include "htaccess_parser.h"
}

#include <cstdint>
#include <cstdlib>
#include <cstring>

static int is_resp_header_dir(directive_type_t t)
{
    switch (t) {
    case DIR_HEADER_SET:
    case DIR_HEADER_UNSET:
    case DIR_HEADER_APPEND:
    case DIR_HEADER_MERGE:
    case DIR_HEADER_ADD:
    case DIR_HEADER_ALWAYS_SET:
    case DIR_HEADER_ALWAYS_UNSET:
    case DIR_HEADER_ALWAYS_APPEND:
    case DIR_HEADER_ALWAYS_MERGE:
    case DIR_HEADER_ALWAYS_ADD:
    case DIR_HEADER_EDIT:
    case DIR_HEADER_EDIT_STAR:
    case DIR_HEADER_ALWAYS_EDIT:
    case DIR_HEADER_ALWAYS_EDIT_STAR:
        return 1;
    default:
        return 0;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 4096)
        return 0;

    char *buf = (char *)malloc(size + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    htaccess_directive_t *dirs = htaccess_parse(buf, size, "<fuzz-hdr>");
    if (dirs) {
        MockSession session;
        session.set_request_uri("/fuzz/page");
        session.add_request_header("Host", "example.com");
        session.add_request_header("User-Agent", "Mozilla/5.0");
        session.add_request_header("X-Forwarded-For", "203.0.113.10");
        session.add_response_header("Cache-Control", "public");
        session.add_response_header("Set-Cookie", "sid=abc123; Path=/");
        session.add_response_header("X-Powered-By", "PHP/8.3");

        for (const htaccess_directive_t *d = dirs; d; d = d->next) {
            if (is_resp_header_dir(d->type)) {
                (void)exec_header(session.handle(), d);
            } else if (d->type == DIR_REQUEST_HEADER_SET || d->type == DIR_REQUEST_HEADER_UNSET) {
                (void)exec_request_header(session.handle(), d);
            }
        }
        htaccess_directives_free(dirs);
    }

    free(buf);
    mock_lsiapi::reset_global_state();
    return 0;
}
