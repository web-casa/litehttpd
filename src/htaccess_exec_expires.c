/**
 * htaccess_exec_expires.c - Expires directive executor implementation
 *
 * Validates: Requirements 10.1, 10.2, 10.3
 */
#include "htaccess_exec_expires.h"
#include "htaccess_expires.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <time.h>

/* Cap applied ONLY to the addend used to compute the Expires date, so that
 * `time(NULL) + addend` cannot overflow time_t (signed-overflow UB / garbage
 * date) on a crafted huge value such as "ExpiresDefault A9223372036854775807".
 * ~10 years is far beyond any real cache lifetime and stays within time_t
 * range regardless of its width. The Cache-Control max-age still carries the
 * full requested duration (HTTP permits large max-age values). */
#define EXPIRES_DATE_CAP (10L * 365L * 24L * 3600L)

static int cc_contains_ci(const char *hay, int hay_len, const char *needle)
{
    size_t nlen = strlen(needle);
    if (!hay || hay_len <= 0 || nlen == 0 || (int)nlen > hay_len)
        return 0;
    for (int i = 0; i + (int)nlen <= hay_len; i++) {
        if (strncasecmp(hay + i, needle, nlen) == 0)
            return 1;
    }
    return 0;
}

static void set_expires_headers(lsi_session_t *session, long duration_sec)
{
    /* Never clobber an existing Cache-Control header that marks the response
     * non-cacheable or private (prevents accidental CDN/shared-cache poisoning
     * of authenticated/dynamic responses when ExpiresDefault is active). */
    int existing_len = 0;
    const char *existing_cc =
        lsi_session_get_resp_header_by_name(session, "Cache-Control", 13, &existing_len);
    if (existing_len < 0)
        return;
    if (existing_cc && existing_len > 0 &&
        (cc_contains_ci(existing_cc, existing_len, "no-store") ||
         cc_contains_ci(existing_cc, existing_len, "private") ||
         cc_contains_ci(existing_cc, existing_len, "no-cache"))) {
        return;
    }

    char cache_control_val[64];
    int cc_len =
        snprintf(cache_control_val, sizeof(cache_control_val), "max-age=%ld", duration_sec);
    if (cc_len > 0 && (size_t)cc_len < sizeof(cache_control_val)) {
        lsi_session_remove_resp_header(session, "Cache-Control", 13);
        lsi_session_set_resp_header(session, "Cache-Control", 13, cache_control_val, cc_len);
    }

    /* Cap the addend so the time_t addition cannot overflow. */
    long expire_add = (duration_sec > EXPIRES_DATE_CAP) ? EXPIRES_DATE_CAP : duration_sec;
    time_t expire_time = time(NULL) + expire_add;
    struct tm tm_buf;
    char expires_val[64];
    if (gmtime_r(&expire_time, &tm_buf)) {
        int exp_len =
            (int)strftime(expires_val, sizeof(expires_val), "%a, %d %b %Y %H:%M:%S GMT", &tm_buf);
        if (exp_len > 0) {
            lsi_session_remove_resp_header(session, "Expires", 7);
            lsi_session_set_resp_header(session, "Expires", 7, expires_val, exp_len);
        }
    }
}

int exec_expires(lsi_session_t *session, const htaccess_directive_t *directives,
                 const char *content_type)
{
    if (!session || !directives || !content_type)
        return LSI_ERROR;

    const htaccess_directive_t *dir;
    int active = 0; /* Default: expires not active */

    /* First pass: find the last ExpiresActive directive to determine state */
    for (dir = directives; dir != NULL; dir = dir->next) {
        if (dir->type == DIR_EXPIRES_ACTIVE) {
            active = dir->data.expires.active;
        }
    }

    /* If ExpiresActive is Off, do nothing */
    if (!active)
        return LSI_OK;

    /* Second pass: find the LAST matching ExpiresByType (child .htaccess overrides parent) */
    long matched_by_type_sec = -1;
    for (dir = directives; dir != NULL; dir = dir->next) {
        if (dir->type != DIR_EXPIRES_BY_TYPE)
            continue;

        if (!dir->name)
            continue;

        /* Match MIME type (case-insensitive, prefix match).
         * Content-Type may include charset: "text/html; charset=UTF-8"
         * but ExpiresByType only specifies the base type: "text/html" */
        {
            size_t type_len = strlen(dir->name);
            if (type_len == 0)
                continue;
            if (strncasecmp(dir->name, content_type, type_len) != 0)
                continue;
            char next = content_type[type_len];
            if (next != '\0' && next != ';' && next != ' ')
                continue;
        }

        long duration_sec = dir->data.expires.duration_sec;
        if (duration_sec <= 0 && dir->value) {
            duration_sec = parse_expires_duration(dir->value);
        }
        if (duration_sec < 0)
            continue;

        matched_by_type_sec = duration_sec;
    }

    if (matched_by_type_sec >= 0) {
        set_expires_headers(session, matched_by_type_sec);
        return LSI_OK;
    }

    /* Third pass: if no ExpiresByType matched, use the LAST ExpiresDefault */
    long matched_default_sec = -1;
    for (dir = directives; dir != NULL; dir = dir->next) {
        if (dir->type != DIR_EXPIRES_DEFAULT)
            continue;

        long duration_sec = dir->data.expires.duration_sec;
        if (duration_sec <= 0 && dir->value) {
            duration_sec = parse_expires_duration(dir->value);
        }
        if (duration_sec < 0)
            continue;

        matched_default_sec = duration_sec;
    }

    if (matched_default_sec >= 0) {
        set_expires_headers(session, matched_default_sec);
    }

    return LSI_OK;
}
