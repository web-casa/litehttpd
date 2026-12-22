/**
 * htaccess_exec_redirect.c - Redirect and RedirectMatch directive executors
 *
 * Implements Redirect (prefix match) and RedirectMatch (regex + $N
 * backreference substitution). Both functions return 1 on redirect
 * (short-circuit signal), 0 on no match, -1 on error.
 *
 * Validates: Requirements 7.1, 7.2, 7.3, 7.4, 7.5
 */
#include "htaccess_exec_redirect.h"

#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <stdlib.h>
#include "htaccess_regex.h"

/** Maximum number of regex capture groups supported. */
#define MAX_CAPTURES 10

/** Maximum length of the substituted Location URL. */
#define MAX_URL_LEN 4096

/** Maximum regex pattern length to prevent ReDoS. */
#define MAX_REGEX_LEN 512

/* Regex operations migrated to the unified PCRE2 wrapper.
 * Spec: docs/specs/regex-engine.md. HTRE_HIT_LIMIT is never silently
 * treated as NO_MATCH here (fail-open defect fixed). */
#define REDIR_REGEX_TAG 0

/**
 * Append request-path text to a URL buffer, percent-encoding everything that is
 * not valid in an RFC 3986 path. OLS exposes the percent-DECODED path, so a raw
 * copy would emit spaces/UTF-8 bytes in Location and let a decoded %3F or %23
 * start a query or fragment.
 *
 * Control characters and '\\' are copied verbatim on purpose: they are handled
 * by redirect_has_ctl_char() (400) and normalize_relative_redirect().
 *
 * @return 0 on success, -1 if the result (plus NUL) does not fit.
 */
static int append_escaped_path(char *out, size_t cap, size_t *pos, const char *s, size_t len)
{
    static const char hex[] = "0123456789ABCDEF";
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        int raw = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c < 0x20u || c == 0x7fu || strchr("-._~!$&'()*+,;=:@/\\", c) != NULL;
        if (*pos + (raw ? 1u : 3u) >= cap)
            return -1;
        if (raw) {
            out[(*pos)++] = (char)c;
        } else {
            out[(*pos)++] = '%';
            out[(*pos)++] = hex[c >> 4];
            out[(*pos)++] = hex[c & 0x0fu];
        }
    }
    return 0;
}

/**
 * Substitute $N backreferences in a template string with captured values.
 * Captured request text is percent-encoded (see append_escaped_path()).
 *
 * @param tmpl      Template string containing $1, $2, etc.
 * @param uri       The original URI that was matched.
 * @param matches   Array of htre_match_t from htre_exec().
 * @param nmatch    Number of valid entries in matches[].
 * @param out       Output buffer for the substituted string.
 * @param out_size  Size of the output buffer.
 * @return 0 on success, -1 if output would overflow.
 */
static int substitute_backrefs(const char *tmpl, const char *uri, const htre_match_t *matches,
                               size_t nmatch, char *out, size_t out_size, int *out_len)
{
    size_t pos = 0;
    const char *p = tmpl;

    while (*p && pos < out_size - 1) {
        if (*p == '$' && p[1] >= '0' && p[1] <= '9') {
            int idx = p[1] - '0';
            p += 2;

            if ((size_t)idx < nmatch && matches[idx].so >= 0) {
                if (matches[idx].eo < matches[idx].so) {
                    /* Invalid capture group — skip */
                    continue;
                }
                size_t cap_len = (size_t)(matches[idx].eo - matches[idx].so);
                if (append_escaped_path(out, out_size, &pos, uri + matches[idx].so, cap_len) != 0)
                    return -1;
            }
            /* If index out of range, $N is simply removed */
        } else {
            out[pos++] = *p++;
        }
    }

    if (*p != '\0' || pos >= out_size)
        return -1;

    out[pos] = '\0';
    if (out_len)
        *out_len = (int)pos;
    return 0;
}

static int redirect_has_ctl_char(const char *s, size_t len)
{
    if (!s)
        return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == 0x7fu)
            return 1;
    }
    return 0;
}

/**
 * Collapse multiple leading slashes/backslashes on relative redirect URLs to
 * prevent protocol-relative open redirects ("//evil.com", "/\evil.com").
 */
static void normalize_relative_redirect(char *url_buf, int *url_len)
{
    if (!url_buf || !url_len || *url_len < 2)
        return;
    if (strncasecmp(url_buf, "http://", 7) == 0 || strncasecmp(url_buf, "https://", 8) == 0)
        return;
    if ((url_buf[0] == '/' || url_buf[0] == '\\') && (url_buf[1] == '/' || url_buf[1] == '\\')) {
        int skip = 0;
        while (skip < *url_len && (url_buf[skip] == '/' || url_buf[skip] == '\\'))
            skip++;
        /* Collapse entire leading run of '/' and '\' into a single '/' */
        url_buf[0] = '/';
        memmove(url_buf + 1, url_buf + skip, (size_t)(*url_len - skip + 1));
        *url_len = 1 + (*url_len - skip);
    }
}

/* Preserve incoming query string (Apache mod_alias semantics) unless the
 * redirect target URL already contains '?'. Inserts '?<qs>' before any '#'
 * fragment and fails closed with HTTP 414 if the combined URL would overflow. */
static int append_redirect_query_string(lsi_session_t *session, char *url_buf, size_t buf_cap,
                                        int *url_len, const char *label)
{
    if (!url_buf || !url_len || *url_len < 0)
        return 0;
    char *hash = (char *)memchr(url_buf, '#', (size_t)*url_len);
    /* A '?' after '#' belongs to the fragment, not to a query string */
    if (memchr(url_buf, '?', hash ? (size_t)(hash - url_buf) : (size_t)*url_len))
        return 0;

    int qs_len = 0;
    const char *qs = lsi_session_get_query_string(session, &qs_len);
    if (!qs || qs_len <= 0)
        return 0;

    if ((size_t)(*url_len) + 1 + (size_t)qs_len >= buf_cap) {
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] %s target + query string exceeded buffer limit — rejecting (414)",
                label);
        lsi_session_set_status(session, 414);
        lsi_session_end_resp(session);
        return -1;
    }

    if (hash) {
        size_t frag_len = (size_t)(url_buf + *url_len - hash);
        memmove(hash + 1 + qs_len, hash, frag_len + 1);
        hash[0] = '?';
        memcpy(hash + 1, qs, (size_t)qs_len);
    } else {
        url_buf[*url_len] = '?';
        memcpy(url_buf + *url_len + 1, qs, (size_t)qs_len);
        url_buf[*url_len + 1 + qs_len] = '\0';
    }
    *url_len += 1 + qs_len;
    return 0;
}

int exec_redirect(lsi_session_t *session, const htaccess_directive_t *dir)
{
    int uri_len = 0;
    const char *uri;
    int status;
    int name_len;

    if (!session || !dir)
        return -1;

    if (dir->type != DIR_REDIRECT)
        return -1;

    if (!dir->name)
        return -1;

    status = dir->data.redirect.status_code;
    if (status == 0)
        status = 302;

    /* Only 3xx redirects require a target URL; non-3xx (e.g. 403/404/410) may omit it */
    if (status >= 300 && status < 400 && !dir->value)
        return -1;

    /* Get request URI */
    uri = lsi_session_get_uri(session, &uri_len);
    if (!uri || uri_len <= 0)
        return 0;

    name_len = (int)strlen(dir->name);

    /* Prefix match: URI must start with dir->name at a path segment boundary.
     * Apache mod_alias: when dir->name ends with '/' (e.g. "Redirect 301 / ..."),
     * the trailing slash IS the segment boundary so "/about" matches "/". */
    if (uri_len < name_len)
        return 0;
    if (memcmp(uri, dir->name, (size_t)name_len) != 0)
        return 0;
    if (uri_len > name_len && (name_len == 0 || dir->name[name_len - 1] != '/')) {
        char next = uri[name_len];
        if (next != '/' && next != '?' && next != '\0')
            return 0;
    }

    /* Non-3xx status (403, 404, 410, etc.) — set status and end response without Location */
    if (status < 300 || status >= 400) {
        lsi_session_set_status(session, status);
        lsi_session_end_resp(session);
        return 1;
    }

    /* Apache mod_alias appends the unmatched URI tail to the target.
     * Redirect /old /new with request /old/a/b → redirect to /new/a/b
     * If target has ?query or #fragment, insert tail before those. */
    {
        const char *tail = uri + name_len;
        int tail_len = uri_len - name_len;
        char url_buf[4096];
        int url_len;

        const char *target = dir->value;
        size_t target_len = strlen(target);
        size_t path_len = (tail_len > 0) ? strcspn(target, "?#") : target_len;
        size_t suffix_len = target_len - path_len;
        size_t pos = path_len;
        int overflow = path_len >= sizeof(url_buf);

        if (!overflow) {
            memcpy(url_buf, target, path_len);
            overflow = append_escaped_path(url_buf, sizeof(url_buf), &pos, tail,
                                           tail_len > 0 ? (size_t)tail_len : 0) != 0 ||
                       suffix_len >= sizeof(url_buf) - pos;
        }
        if (overflow) {
            /* Matched redirect failed URL construction — fail closed (414) so
             * an attacker cannot bypass a Redirect by sending a long tail/query. */
            lsi_log(session, LSI_LOG_WARN,
                    "[htaccess] Redirect target URL exceeded buffer limit — rejecting (414)");
            lsi_session_set_status(session, 414);
            lsi_session_end_resp(session);
            return 1;
        }
        memcpy(url_buf + pos, target + path_len, suffix_len + 1);
        url_len = (int)(pos + suffix_len);

        /* Preserve incoming query string (Apache mod_alias semantics) unless
         * the target URL already contains '?' */
        if (append_redirect_query_string(session, url_buf, sizeof(url_buf), &url_len, "Redirect") !=
            0) {
            return 1;
        }

        /* Reject URLs containing C0/DEL control characters (CR/LF/HT/NUL — header
         * injection & protocol-relative open-redirect bypass defense) — fail closed */
        if (redirect_has_ctl_char(url_buf, (size_t)url_len)) {
            lsi_log(session, LSI_LOG_WARN,
                    "[htaccess] Redirect target contained control character — rejecting (400)");
            lsi_session_set_status(session, 400);
            lsi_session_end_resp(session);
            return 1;
        }

        /* Collapse protocol-relative "//evil.com" on relative redirects */
        normalize_relative_redirect(url_buf, &url_len);

        lsi_session_redirect(session, status, url_buf, url_len);
    }

    return 1; /* Short-circuit */
}

int exec_redirect_match(lsi_session_t *session, const htaccess_directive_t *dir)
{
    int uri_len = 0;
    const char *uri;
    const char *pattern;
    htre_match_t matches[MAX_CAPTURES];
    int status;
    int url_len;
    int rc;

    if (!session || !dir)
        return -1;

    if (dir->type != DIR_REDIRECT_MATCH)
        return -1;

    status = dir->data.redirect.status_code;
    if (status == 0)
        status = 302;

    /* Only 3xx redirects require a target URL */
    if (status >= 300 && status < 400 && !dir->value)
        return -1;

    pattern = dir->data.redirect.pattern;
    if (!pattern)
        return -1;

    /* Reject excessively long patterns to mitigate ReDoS */
    if (strlen(pattern) > MAX_REGEX_LEN)
        return -1;

    /* Get request URI and copy to NUL-terminated buffer (heap scratch <=8KB stack rule).
     * Fail closed (414) if URI exceeds MAX_URL_LEN so an attacker cannot bypass
     * a RedirectMatch rule via an oversized URI. */
    uri = lsi_session_get_uri(session, &uri_len);
    if (!uri || uri_len <= 0)
        return 0;
    if ((size_t)uri_len >= MAX_URL_LEN) {
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] RedirectMatch request URI exceeded buffer limit — rejecting (414)");
        lsi_session_set_status(session, 414);
        lsi_session_end_resp(session);
        return 1;
    }

    struct {
        char uri_nul[MAX_URL_LEN];
        char url_buf[MAX_URL_LEN];
    } *sc = malloc(sizeof(*sc));
    if (!sc)
        return -1;

    memcpy(sc->uri_nul, uri, (size_t)uri_len);
    sc->uri_nul[uri_len] = '\0';

    /* Compile regex (cached, resource-limited PCRE2) */
    htre_regex_t *rep = htre_get_cached(REDIR_REGEX_TAG, pattern, 0, NULL, 0);
    if (!rep) {
        free(sc);
        return -1; /* Invalid regex */
    }

    /* Match against NUL-terminated URI copy; HIT_LIMIT/ERROR must fail closed (500)
     * so ReDoS-shaped URIs cannot bypass RedirectMatch 403/410 security rules. */
    memset(matches, -1, sizeof(matches));
    rc = htre_exec(rep, sc->uri_nul, MAX_CAPTURES, matches);
    if (rc == HTRE_HIT_LIMIT || rc == HTRE_ERROR) {
        free(sc);
        lsi_log(
            session, LSI_LOG_WARN,
            "[htaccess] RedirectMatch: regex resource limit/error for %s — failing closed (500)",
            pattern);
        lsi_session_set_status(session, 500);
        lsi_session_end_resp(session);
        return 1; /* Fail-closed short-circuit */
    }
    if (rc != HTRE_MATCH) {
        free(sc);
        return 0; /* No match */
    }

    /* Non-3xx status (403, 404, 410, etc.) — set status and end response */
    if (status < 300 || status >= 400) {
        free(sc);
        lsi_session_set_status(session, status);
        lsi_session_end_resp(session);
        return 1;
    }

    /* Substitute $N backreferences in the target URL template */
    if (substitute_backrefs(dir->value, sc->uri_nul, matches, MAX_CAPTURES, sc->url_buf,
                            sizeof(sc->url_buf), &url_len) != 0) {
        free(sc);
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] RedirectMatch target URL exceeded buffer limit — rejecting (414)");
        lsi_session_set_status(session, 414);
        lsi_session_end_resp(session);
        return 1; /* Fail-closed short-circuit */
    }

    /* Preserve incoming query string (Apache mod_alias semantics) unless
     * the target URL already contains '?' */
    if (append_redirect_query_string(session, sc->url_buf, sizeof(sc->url_buf), &url_len,
                                     "RedirectMatch") != 0) {
        free(sc);
        return 1;
    }

    /* Reject URLs containing C0/DEL control characters (CR/LF/HT/NUL — header
     * injection & protocol-relative open-redirect bypass defense) — fail closed */
    if (redirect_has_ctl_char(sc->url_buf, (size_t)url_len)) {
        free(sc);
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] RedirectMatch target contained control character — rejecting (400)");
        lsi_session_set_status(session, 400);
        lsi_session_end_resp(session);
        return 1;
    }

    /* Collapse protocol-relative "//evil.com" on relative redirects */
    normalize_relative_redirect(sc->url_buf, &url_len);

    lsi_session_redirect(session, status, sc->url_buf, url_len);
    free(sc);

    return 1; /* Short-circuit */
}
