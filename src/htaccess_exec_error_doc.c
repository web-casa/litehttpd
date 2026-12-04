/**
 * htaccess_exec_error_doc.c - ErrorDocument directive executor
 *
 * Supports three ErrorDocument modes:
 * 1. External URL (http:// or https://) → 302 redirect
 * 2. Quoted text message → response body
 * 3. Local file path → stub (log intent; fall back to OLS default if missing)
 *
 * Validates: Requirements 8.1, 8.2, 8.3, 8.4
 */
#include "htaccess_exec_error_doc.h"

#include <string.h>
#include <strings.h>

static int hex_val(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int error_doc_local_path_safe(const char *value, int value_len)
{
    if (!value || value_len <= 0 || value[0] != '/')
        return 0;
    /* Reject leading protocol-relative "//" or "/\" */
    if (value_len >= 2 && (value[1] == '/' || value[1] == '\\'))
        return 0;

    char decoded[1024];
    int di = 0;
    for (int i = 0; i < value_len; i++) {
        unsigned char c = (unsigned char)value[i];
        if (c < 0x20 || c == 0x7f || c == '\\')
            return 0;
        if (c == '%' && i + 2 < value_len) {
            int hi = hex_val(value[i + 1]);
            int lo = hex_val(value[i + 2]);
            if (hi < 0 || lo < 0)
                return 0;
            unsigned char dc = (unsigned char)((hi << 4) | lo);
            if (dc < 0x20 || dc == 0x7f || dc == '\\' || dc == '/')
                return 0;
            if (di >= (int)sizeof(decoded) - 1)
                return 0;
            decoded[di++] = (char)dc;
            i += 2;
        } else if (c == '%') {
            return 0;
        } else {
            if (di >= (int)sizeof(decoded) - 1)
                return 0;
            decoded[di++] = (char)c;
        }
    }
    decoded[di] = '\0';

    if (strstr(decoded, "..") != NULL)
        return 0;
    /* Reject /.ht* anywhere in path (case-insensitive) */
    for (int i = 0; i + 3 < di; i++) {
        if (decoded[i] == '/' && strncasecmp(decoded + i, "/.ht", 4) == 0)
            return 0;
    }
    return 1;
}

int exec_error_document(lsi_session_t *session, const htaccess_directive_t *dir)
{
    int current_status;
    const char *value;
    int value_len;

    if (!session || !dir)
        return -1;

    if (dir->type != DIR_ERROR_DOCUMENT)
        return -1;

    if (!dir->value)
        return -1;

    /* Check if current response status matches the error code */
    current_status = lsi_session_get_status(session);
    if (current_status != dir->data.error_doc.error_code)
        return 0; /* No match — not our error code */

    value = dir->value;
    value_len = (int)strlen(value);

    /* Mode 1: External URL → 302 redirect */
    if (strncasecmp(value, "http://", 7) == 0 || strncasecmp(value, "https://", 8) == 0) {
        /* Reject CRLF injection in redirect URL */
        if (memchr(value, '\r', value_len) || memchr(value, '\n', value_len))
            return -1;
        lsi_session_set_status(session, 302);
        lsi_session_set_resp_header(session, "Location", 8, value, value_len);
        return 0;
    }

    /* Mode 2: Quoted text message → response body */
    if (value[0] == '"' || value[0] == '\'') {
        char q = value[0];
        const char *text_start = value + 1;
        int text_len = value_len - 1;

        /* Strip trailing quote if present */
        if (text_len > 0 && text_start[text_len - 1] == q)
            text_len--;

        lsi_session_set_resp_body(session, text_start, text_len);
        return 0;
    }

    /* Mode 3: Local URI path (starts with /).
     * In Apache, this triggers an internal subrequest to serve the URI.
     * In OLS, set_uri_internal in the response phase is too late.
     * Store as env hint for OLS's native error page mechanism. */
    if (value[0] == '/') {
        /* Reject path traversal (raw or percent-encoded), CRLF/control chars,
         * protocol-relative //, backslashes, and .ht* targets */
        if (!error_doc_local_path_safe(value, value_len)) {
            lsi_log(session, LSI_LOG_WARN, "ErrorDocument: rejecting unsafe local path '%s'",
                    value);
            return -1;
        }
        lsi_session_set_env(session, "OLS_ERROR_DOC_URI", 17, value, value_len);
        return 0;
    }

    /* Unknown format — log warning */
    lsi_log(session, LSI_LOG_WARN, "ErrorDocument: unrecognized value format '%s'", value);
    return 0;
}
