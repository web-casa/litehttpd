/**
 * fuzz_redirect.cpp — Fuzzing harness for exec_redirect() covering both
 * Redirect (prefix match) and RedirectMatch (PCRE2 regex + $1..$9 expansion).
 */

#include "../mock_lsiapi.h"

extern "C" {
#include "htaccess_directive.h"
#include "htaccess_exec_redirect.h"
}

#include <cstdint>
#include <cstdlib>
#include <cstring>

static const int kStatuses[] = {301, 302, 303, 307, 308, 410};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 6)
        return 0;

    uint8_t selector = data[0];
    int use_regex = (selector & 1u) != 0;
    int status = kStatuses[(selector >> 1) % (sizeof(kStatuses) / sizeof(kStatuses[0]))];
    const uint8_t *rest = data + 1;
    size_t rest_len = size - 1;

    /* Split remaining input into 3 slices: URI, pattern/source, target */
    size_t s1 = rest_len / 3;
    size_t s2 = (rest_len - s1) / 2;
    size_t s3 = rest_len - s1 - s2;

    char *uri = (char *)malloc(s1 + 2);
    char *pat = (char *)malloc(s2 + 2);
    char *target = (char *)malloc(s3 + 1);
    if (!uri || !pat || !target) {
        free(uri);
        free(pat);
        free(target);
        return 0;
    }

    uri[0] = '/';
    memcpy(uri + 1, rest, s1);
    uri[s1 + 1] = '\0';

    if (use_regex) {
        memcpy(pat, rest + s1, s2);
        pat[s2] = '\0';
    } else {
        pat[0] = '/';
        memcpy(pat + 1, rest + s1, s2);
        pat[s2 + 1] = '\0';
    }

    memcpy(target, rest + s1 + s2, s3);
    target[s3] = '\0';

    {
        MockSession session;
        session.set_request_uri(uri);
        session.add_request_header("Host", "example.com");

        htaccess_directive_t *dir = (htaccess_directive_t *)calloc(1, sizeof(htaccess_directive_t));
        if (dir) {
            dir->type = use_regex ? DIR_REDIRECT_MATCH : DIR_REDIRECT;
            dir->name = strdup(pat);
            dir->value = (status == 410 && s3 == 0) ? NULL : strdup(target);
            dir->data.redirect.status_code = status;
            if (use_regex)
                dir->data.redirect.pattern = strdup(pat);
            exec_redirect(session.handle(), dir);
            htaccess_directives_free(dir);
        }
    }

    free(uri);
    free(pat);
    free(target);
    mock_lsiapi::reset_global_state();
    return 0;
}
