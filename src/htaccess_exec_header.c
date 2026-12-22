/**
 * htaccess_exec_header.c - Header and RequestHeader directive executors
 *
 * Implements execution of Header (set/unset/append/merge/add/edit/edit*) and
 * RequestHeader (set/unset) directives via LSIAPI session calls.
 * Supports env=VAR conditional execution and Header edit regex replacement.
 *
 * Validates: Requirements 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7
 */
#include "htaccess_exec_header.h"
#include "htaccess_req_ctx.h"
#include <string.h>
#include "htaccess_regex.h"
#include <stdlib.h>
#include <stdio.h>

/* Thread-local regex cache for Header edit patterns */
#define HDR_REGEX_CACHE_SLOTS 4

/* Per-request header shadow table stored on OLS LSI_DATA_HTTP
 * (htaccess_req_ctx_t->hdr_shadow): tracks headers set during THIS HTTP
 * session so sequential append/merge can read back values set earlier in the
 * same hook without cross-session leakage under concurrent event-loop I/O. */
static const char *shadow_get(lsi_session_t *session, const char *name, int name_len, int *out_len)
{
    htaccess_req_ctx_t *ctx = htaccess_req_ctx_get(session, 0);
    if (!ctx)
        return NULL;
    htaccess_hdr_shadow_t *sh = &ctx->hdr_shadow;
    for (int i = 0; i < sh->count; i++) {
        if (sh->entries[i].name_len == name_len && sh->entries[i].name &&
            strncasecmp(sh->entries[i].name, name, (size_t)name_len) == 0) {
            if (out_len)
                *out_len = sh->entries[i].val_len;
            return sh->entries[i].value;
        }
    }
    return NULL;
}

static void shadow_remove(lsi_session_t *session, const char *name, int name_len);

static void shadow_set(lsi_session_t *session, const char *name, int name_len, const char *value,
                       int val_len)
{
    htaccess_req_ctx_t *ctx = htaccess_req_ctx_get(session, 1);
    if (!ctx || !name || name_len <= 0 || !value || val_len < 0)
        return;

    /* Never store silently truncated names/values — invalidate stale entry so
     * subsequent reads fall back to OLS directly instead of seeing stale data. */
    if (name_len > HTACCESS_HDR_SHADOW_MAX_NAME || val_len > HTACCESS_HDR_SHADOW_MAX_VAL) {
        shadow_remove(session, name, name_len);
        return;
    }

    htaccess_hdr_shadow_t *sh = &ctx->hdr_shadow;

    char *val_copy = (char *)malloc((size_t)val_len + 1);
    if (!val_copy) {
        shadow_remove(session, name, name_len);
        return;
    }
    if (val_len > 0)
        memcpy(val_copy, value, (size_t)val_len);
    val_copy[val_len] = '\0';

    /* Update existing entry */
    for (int i = 0; i < sh->count; i++) {
        if (sh->entries[i].name_len == name_len && sh->entries[i].name &&
            strncasecmp(sh->entries[i].name, name, (size_t)name_len) == 0) {
            free(sh->entries[i].value);
            sh->entries[i].value = val_copy;
            sh->entries[i].val_len = val_len;
            return;
        }
    }

    char *name_copy = (char *)malloc((size_t)name_len + 1);
    if (!name_copy) {
        free(val_copy);
        return;
    }
    memcpy(name_copy, name, (size_t)name_len);
    name_copy[name_len] = '\0';

    /* Add new entry — evict oldest (FIFO) if full */
    if (sh->count >= HTACCESS_HDR_SHADOW_SLOTS) {
        free(sh->entries[0].name);
        free(sh->entries[0].value);
        for (int k = 0; k < HTACCESS_HDR_SHADOW_SLOTS - 1; k++)
            sh->entries[k] = sh->entries[k + 1];
        sh->count = HTACCESS_HDR_SHADOW_SLOTS - 1;
    }
    int idx = sh->count++;
    sh->entries[idx].name = name_copy;
    sh->entries[idx].value = val_copy;
    sh->entries[idx].name_len = name_len;
    sh->entries[idx].val_len = val_len;
}

static void shadow_remove(lsi_session_t *session, const char *name, int name_len)
{
    htaccess_req_ctx_t *ctx = htaccess_req_ctx_get(session, 0);
    if (!ctx)
        return;
    htaccess_hdr_shadow_t *sh = &ctx->hdr_shadow;
    for (int i = 0; i < sh->count; i++) {
        if (sh->entries[i].name_len == name_len && sh->entries[i].name &&
            strncasecmp(sh->entries[i].name, name, (size_t)name_len) == 0) {
            free(sh->entries[i].name);
            free(sh->entries[i].value);
            int last = --sh->count;
            if (i < last)
                sh->entries[i] = sh->entries[last];
            sh->entries[last].name = NULL;
            sh->entries[last].value = NULL;
            sh->entries[last].name_len = 0;
            sh->entries[last].val_len = 0;
            return;
        }
    }
}

void exec_header_reset_shadow_session(lsi_session_t *session)
{
    htaccess_req_ctx_t *ctx = htaccess_req_ctx_get(session, 0);
    if (ctx)
        htaccess_hdr_shadow_reset(&ctx->hdr_shadow);
}

void exec_header_reset_shadow(void)
{
    /* No-op: shadow state is now bound to each session's LSI_DATA_HTTP context
     * and released automatically when the session resets or finishes. */
}

/* Regex via unified wrapper. */
#define HDR_REGEX_TAG 2

/**
 * Expand Apache-style %{VAR}e environment variable references in a value.
 * Returns a static thread-local buffer with expanded content.
 * If no %{...}e patterns found, returns the original pointer unchanged.
 */
static const char *expand_env_vars(lsi_session_t *session, const char *value, int *out_len)
{
    if (!value || !strchr(value, '%'))
        return value;

    static __thread char expanded[4096];
    size_t pos = 0;
    const char *p = value;

    while (*p && pos < sizeof(expanded) - 1) {
        if (p[0] == '%' && p[1] == '{') {
            /* Find closing }e */
            const char *close = strchr(p + 2, '}');
            if (close && close[1] == 'e') {
                /* Extract variable name */
                size_t name_len = (size_t)(close - p - 2);
                char var_name[256];
                if (name_len < sizeof(var_name)) {
                    memcpy(var_name, p + 2, name_len);
                    var_name[name_len] = '\0';

                    int env_len = 0;
                    const char *env_val =
                        lsi_session_get_env(session, var_name, (int)name_len, &env_len);
                    if (env_val && env_len > 0) {
                        if (pos + (size_t)env_len < sizeof(expanded) - 1) {
                            memcpy(expanded + pos, env_val, (size_t)env_len);
                            pos += (size_t)env_len;
                        }
                    }
                }
                p = close + 2; /* skip }e */
                continue;
            }
        }
        expanded[pos++] = *p++;
    }
    expanded[pos] = '\0';
    if (out_len)
        *out_len = (int)pos;
    return expanded;
}

/**
 * Check if a substring exists within a comma-separated header value.
 * Used by merge to ensure idempotency.
 *
 * @param haystack  The current header value (comma-separated).
 * @param hay_len   Length of haystack.
 * @param needle    The value to search for.
 * @param needle_len Length of needle.
 * @return 1 if needle is found as a token, 0 otherwise.
 */
static int value_exists_in_header(const char *haystack, int hay_len, const char *needle,
                                  int needle_len)
{
    if (!haystack || hay_len <= 0 || !needle || needle_len <= 0)
        return 0;

    const char *p = haystack;
    const char *end = haystack + hay_len;

    while (p < end) {
        /* Skip leading whitespace */
        while (p < end && (*p == ' ' || *p == '\t'))
            p++;

        /* Find end of current token (next comma or end) */
        const char *tok_start = p;
        while (p < end && *p != ',')
            p++;

        /* Trim trailing whitespace from token */
        const char *tok_end = p;
        while (tok_end > tok_start && (*(tok_end - 1) == ' ' || *(tok_end - 1) == '\t'))
            tok_end--;

        int tok_len = (int)(tok_end - tok_start);
        if (tok_len == needle_len && memcmp(tok_start, needle, (size_t)needle_len) == 0)
            return 1;

        /* Skip comma */
        if (p < end)
            p++;
    }
    return 0;
}

/**
 * Check if the env=VAR condition on a header directive is satisfied.
 * Returns 1 if the directive should execute, 0 if it should be skipped.
 *
 * Supports negation: env=!VAR means "execute if VAR is NOT set".
 */
static int check_env_condition(lsi_session_t *session, const htaccess_directive_t *dir)
{
    if (!dir->env_condition)
        return 1; /* No condition — always execute */

    const char *var_name = dir->env_condition;
    int negated = 0;

    if (var_name[0] == '!') {
        negated = 1;
        var_name++;
    }

    if (var_name[0] == '\0')
        return 1; /* Empty var name — always execute */

    int val_len = 0;
    const char *val = lsi_session_get_env(session, var_name, (int)strlen(var_name), &val_len);

    int is_set = (val != NULL);
    return negated ? !is_set : is_set;
}

/** Size of the per-value edit buffers (input and output, including NUL). */
#define HDR_EDIT_BUF 4096
/** Upper bound for repeated field lines handled by one `Header edit`. */
#define HDR_EDIT_MAX_LINES 64

/**
 * Apply an edit regex to one NUL-terminated header value.
 *
 * @param cur        Current value (NUL-terminated, cur_len bytes).
 * @param result     Output buffer of HDR_EDIT_BUF bytes.
 * @param result_len Receives the output length.
 * @param global     1 for edit* (replace all), 0 for edit (first only).
 * @return HTRE_MATCH when edited, HTRE_NO_MATCH when unchanged (result is then
 *         a copy of cur), HTRE_HIT_LIMIT on a regex limit, HTRE_ERROR on overflow.
 */
static int edit_one_value(htre_regex_t *rep, const char *replacement, const char *cur, int cur_len,
                          int global, char *result, size_t *result_len)
{
    size_t rlen = 0;
    int matched = 0;
    const char *src = cur;
    int src_len = cur_len;
    htre_match_t matches[10]; /* $0..$9 */

    while (src_len > 0) {
        for (int k = 0; k < 10; k++) {
            matches[k].so = -1;
            matches[k].eo = -1;
        }
        int hrc = htre_exec(rep, src, 10, matches);
        if (hrc == HTRE_HIT_LIMIT || hrc == HTRE_ERROR)
            return HTRE_HIT_LIMIT;
        if (hrc != HTRE_MATCH || matches[0].so < 0 || matches[0].eo < 0)
            break;
        matched = 1;

        /* Copy text before match */
        size_t before_len = (size_t)matches[0].so;
        if (rlen + before_len >= HDR_EDIT_BUF - 1)
            return HTRE_ERROR;
        memcpy(result + rlen, src, before_len);
        rlen += before_len;

        /* Copy replacement with $N backreference expansion */
        const char *rp = replacement;
        while (*rp && rlen < HDR_EDIT_BUF - 1) {
            if (*rp == '$' && rp[1] >= '0' && rp[1] <= '9') {
                int idx = rp[1] - '0';
                rp += 2;
                if (matches[idx].so >= 0 && matches[idx].eo > matches[idx].so) {
                    size_t cap_len = (size_t)(matches[idx].eo - matches[idx].so);
                    if (rlen + cap_len >= HDR_EDIT_BUF - 1)
                        return HTRE_ERROR;
                    memcpy(result + rlen, src + matches[idx].so, cap_len);
                    rlen += cap_len;
                }
            } else {
                result[rlen++] = *rp++;
            }
        }
        if (*rp)
            return HTRE_ERROR; /* replacement not fully consumed */

        /* Advance past match */
        src += matches[0].eo;
        src_len -= matches[0].eo;

        /* Prevent infinite loop on zero-length match */
        if (matches[0].so == matches[0].eo && src_len > 0) {
            if (rlen >= HDR_EDIT_BUF - 1)
                return HTRE_ERROR;
            result[rlen++] = *src++;
            src_len--;
        }

        if (!global)
            break; /* edit: first match only */
    }

    /* Copy remaining text */
    if (src_len > 0) {
        if (rlen + (size_t)src_len >= HDR_EDIT_BUF - 1)
            return HTRE_ERROR;
        memcpy(result + rlen, src, (size_t)src_len);
        rlen += (size_t)src_len;
    }
    result[rlen] = '\0';
    *result_len = rlen;
    return matched ? HTRE_MATCH : HTRE_NO_MATCH;
}

/**
 * Edit a header that is present on several field lines, keeping the lines
 * separate. Joining them with ", " (as for a single logical value) corrupts
 * Set-Cookie: RFC 6265 forbids folding, and browsers would only see the first
 * cookie. Nothing is written unless every line was processed successfully.
 */
static int edit_header_lines(lsi_session_t *session, const htaccess_directive_t *dir,
                             htre_regex_t *rep, const char *replacement, int global,
                             const struct iovec *lines, int count)
{
    int name_len = (int)strlen(dir->name);
    char *out[HDR_EDIT_MAX_LINES] = {NULL};
    size_t out_len[HDR_EDIT_MAX_LINES] = {0};
    int changed = 0;
    int rc = LSI_OK;
    struct {
        char cur[HDR_EDIT_BUF];
        char result[HDR_EDIT_BUF];
    } *ed = malloc(sizeof(*ed));
    if (!ed)
        return LSI_ERROR;

    for (int i = 0; i < count; i++) {
        size_t len = lines[i].iov_len;
        if (len >= sizeof(ed->cur)) {
            rc = LSI_ERROR;
            goto done;
        }
        if (len > 0)
            memcpy(ed->cur, lines[i].iov_base, len);
        ed->cur[len] = '\0';
        int erc =
            edit_one_value(rep, replacement, ed->cur, (int)len, global, ed->result, &out_len[i]);
        if (erc == HTRE_HIT_LIMIT) {
            lsi_log(session, LSI_LOG_WARN,
                    "[htaccess] Header edit: regex limit hit for %s, header left unedited",
                    dir->data.header_ext.edit_pattern);
            goto done;
        }
        if (erc == HTRE_ERROR) {
            rc = LSI_ERROR;
            goto done;
        }
        if (erc == HTRE_MATCH)
            changed = 1;
        out[i] = malloc(out_len[i] + 1);
        if (!out[i]) {
            rc = LSI_ERROR;
            goto done;
        }
        memcpy(out[i], ed->result, out_len[i] + 1);
    }

    if (changed) {
        /* The joined shadow copy is stale now; later directives re-read OLS. */
        shadow_remove(session, dir->name, name_len);
        lsi_session_remove_resp_header(session, dir->name, name_len);
        for (int i = 0; i < count; i++) {
            if (lsi_session_add_resp_header(session, dir->name, name_len, out[i],
                                            (int)out_len[i]) != LSI_OK)
                rc = LSI_ERROR;
        }
    }

done:
    for (int i = 0; i < count; i++)
        free(out[i]);
    free(ed);
    return rc;
}

/**
 * Perform regex-based header value editing.
 * For edit: replaces the first match.
 * For edit*: replaces all matches (global).
 *
 * @param session    LSIAPI session handle.
 * @param dir        Directive with edit_pattern (regex) and value (replacement).
 * @param global     1 for edit* (replace all), 0 for edit (first only).
 * @return LSI_OK on success, LSI_ERROR on failure.
 */
static int exec_header_edit(lsi_session_t *session, const htaccess_directive_t *dir, int global)
{
    if (!dir->name || !dir->data.header_ext.edit_pattern || !dir->value)
        return LSI_ERROR;

    int name_len = (int)strlen(dir->name);

    /* Compile regex (cached) */
    if (strlen(dir->data.header_ext.edit_pattern) > 512)
        return LSI_ERROR; /* ReDoS prevention */
    htre_regex_t *rep =
        htre_get_cached(HDR_REGEX_TAG, dir->data.header_ext.edit_pattern, 0, NULL, 0);
    if (!rep)
        return LSI_ERROR;

    /* Expand %{VAR}e and reject CR/LF in replacement (header injection defense). */
    int repl_len = (int)strlen(dir->value);
    const char *replacement = expand_env_vars(session, dir->value, &repl_len);
    if (memchr(replacement, '\r', (size_t)repl_len) || memchr(replacement, '\n', (size_t)repl_len))
        return LSI_ERROR;

    /* Repeated field lines (Set-Cookie, Link, ...) are edited one by one */
    struct iovec lines[HDR_EDIT_MAX_LINES + 1];
    int nlines = lsi_session_get_resp_header_lines(session, dir->name, name_len, lines,
                                                   HDR_EDIT_MAX_LINES + 1);
    if (nlines > HDR_EDIT_MAX_LINES)
        return LSI_ERROR;
    if (nlines > 1)
        return edit_header_lines(session, dir, rep, replacement, global, lines, nlines);

    /* Get current header value (prefer per-session shadow set earlier in this pass) */
    int cur_len = 0;
    const char *cur_val = shadow_get(session, dir->name, name_len, &cur_len);
    if (!cur_val || cur_len <= 0)
        cur_val = lsi_session_get_resp_header_by_name(session, dir->name, name_len, &cur_len);
    if (cur_len < 0)
        return LSI_ERROR;

    if (!cur_val || cur_len <= 0)
        return LSI_OK; /* Header not present — nothing to edit */

    /* Heap scratch keeps stack frame < 4 KB (AGENTS.md §4.3). */
    struct {
        char cur_buf[HDR_EDIT_BUF];
        char result[HDR_EDIT_BUF];
    } *ed = malloc(sizeof(*ed));
    if (!ed)
        return LSI_ERROR;
    if (cur_len >= (int)sizeof(ed->cur_buf)) {
        free(ed);
        return LSI_ERROR;
    }
    memcpy(ed->cur_buf, cur_val, (size_t)cur_len);
    ed->cur_buf[cur_len] = '\0';

    size_t result_len = 0;
    int erc =
        edit_one_value(rep, replacement, ed->cur_buf, cur_len, global, ed->result, &result_len);
    if (erc == HTRE_HIT_LIMIT) {
        /* Enable-class rule: log and leave header unedited. */
        free(ed);
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] Header edit: regex limit hit for %s, header left unedited",
                dir->data.header_ext.edit_pattern);
        return LSI_OK;
    }
    if (erc == HTRE_ERROR) {
        free(ed);
        return LSI_ERROR;
    }

    /* Replace the modified header value cleanly */
    lsi_session_remove_resp_header(session, dir->name, name_len);
    int rc = lsi_session_set_resp_header(session, dir->name, name_len, ed->result, (int)result_len);
    if (rc == LSI_OK)
        shadow_set(session, dir->name, name_len, ed->result, (int)result_len);
    free(ed);
    return rc;
}

static int is_header_always_type(directive_type_t type)
{
    switch (type) {
    case DIR_HEADER_ALWAYS_SET:
    case DIR_HEADER_ALWAYS_UNSET:
    case DIR_HEADER_ALWAYS_APPEND:
    case DIR_HEADER_ALWAYS_MERGE:
    case DIR_HEADER_ALWAYS_ADD:
    case DIR_HEADER_ALWAYS_EDIT:
    case DIR_HEADER_ALWAYS_EDIT_STAR:
        return 1;
    default:
        return 0;
    }
}

int exec_header(lsi_session_t *session, const htaccess_directive_t *dir)
{
    if (!session || !dir || !dir->name)
        return LSI_ERROR;

    /* Reject CRLF, control chars, whitespace, and ':' in HTTP field-name (RFC 9110) */
    if (dir->name[0] == '\0')
        return LSI_ERROR;
    for (const char *p = dir->name; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c <= 0x20 || c >= 0x7f || c == ':')
            return LSI_ERROR;
    }

    /* Reject non-header directive types before status filtering */
    if (!htaccess_is_header_directive(dir->type))
        return LSI_ERROR;

    /* Apache mod_headers condition semantics:
     * - `Header always ...` applies to all responses including redirects and 4xx/5xx errors.
     * - Plain `Header ...` (onsuccess) applies to 2xx success responses and 304 Not Modified;
     *   status 0 (unset in isolated unit tests) is treated as success. */
    if (!is_header_always_type(dir->type)) {
        int status = lsi_session_get_status(session);
        if (status != 0 && !(status >= 200 && status < 300) && status != 304)
            return LSI_OK;
    }

    /* Check env=VAR condition */
    if (!check_env_condition(session, dir))
        return LSI_OK; /* Condition not met — skip silently */

    int name_len = (int)strlen(dir->name);

    /* Expand %{VAR}e references in the value */
    int val_len = dir->value ? (int)strlen(dir->value) : 0;
    const char *value = dir->value;
    if (value) {
        value = expand_env_vars(session, value, &val_len);
        /* Reject values containing CR/LF (header injection defense) */
        if (memchr(value, '\r', val_len) || memchr(value, '\n', val_len))
            return LSI_ERROR;
    }

    switch (dir->type) {
    case DIR_HEADER_SET:
    case DIR_HEADER_ALWAYS_SET: {
        if (!value)
            return LSI_ERROR;
        int rc = lsi_session_set_resp_header(session, dir->name, name_len, value, val_len);
        if (rc == LSI_OK)
            shadow_set(session, dir->name, name_len, value, val_len);
        return rc;
    }

    case DIR_HEADER_UNSET:
    case DIR_HEADER_ALWAYS_UNSET: {
        int rc = lsi_session_remove_resp_header(session, dir->name, name_len);
        /* Always invalidate shadow on Header unset so a deleted header can
         * never resurrect on a subsequent append/merge even if OLS reported
         * the header absent on one storage table. */
        shadow_remove(session, dir->name, name_len);
        return rc;
    }

    case DIR_HEADER_APPEND:
    case DIR_HEADER_ALWAYS_APPEND: {
        if (!value)
            return LSI_ERROR;
        int cur_len = 0;
        const char *cur = shadow_get(session, dir->name, name_len, &cur_len);
        if (!cur || cur_len <= 0)
            cur = lsi_session_get_resp_header_by_name(session, dir->name, name_len, &cur_len);
        if (cur_len < 0)
            return LSI_ERROR;
        if (cur && cur_len > 0) {
            char buf[4096];
            int blen = snprintf(buf, sizeof(buf), "%.*s, %.*s", cur_len, cur, val_len, value);
            if (blen > 0 && blen < (int)sizeof(buf)) {
                lsi_session_remove_resp_header(session, dir->name, name_len);
                int rc = lsi_session_set_resp_header(session, dir->name, name_len, buf, blen);
                if (rc == LSI_OK)
                    shadow_set(session, dir->name, name_len, buf, blen);
                return rc;
            }
            return LSI_ERROR; /* overflow */
        }
        /* No existing value — just set */
        int rc = lsi_session_set_resp_header(session, dir->name, name_len, value, val_len);
        if (rc == LSI_OK)
            shadow_set(session, dir->name, name_len, value, val_len);
        return rc;
    }

    case DIR_HEADER_MERGE:
    case DIR_HEADER_ALWAYS_MERGE: {
        if (!value)
            return LSI_ERROR;

        int cur_len = 0;
        const char *cur_val = shadow_get(session, dir->name, name_len, &cur_len);
        if (!cur_val || cur_len <= 0)
            cur_val = lsi_session_get_resp_header_by_name(session, dir->name, name_len, &cur_len);
        if (cur_len < 0)
            return LSI_ERROR;

        if (cur_val && cur_len > 0) {
            if (value_exists_in_header(cur_val, cur_len, value, val_len))
                return LSI_OK; /* Already present, skip */
            char buf[4096];
            int blen = snprintf(buf, sizeof(buf), "%.*s, %.*s", cur_len, cur_val, val_len, value);
            if (blen > 0 && blen < (int)sizeof(buf)) {
                lsi_session_remove_resp_header(session, dir->name, name_len);
                int rc = lsi_session_set_resp_header(session, dir->name, name_len, buf, blen);
                if (rc == LSI_OK)
                    shadow_set(session, dir->name, name_len, buf, blen);
                return rc;
            }
            return LSI_ERROR;
        }

        /* No existing value — just set */
        int rc = lsi_session_set_resp_header(session, dir->name, name_len, value, val_len);
        if (rc == LSI_OK)
            shadow_set(session, dir->name, name_len, value, val_len);
        return rc;
    }

    case DIR_HEADER_ADD:
    case DIR_HEADER_ALWAYS_ADD: {
        if (!value)
            return LSI_ERROR;
        int rc = lsi_session_add_resp_header(session, dir->name, name_len, value, val_len);
        if (rc == LSI_OK) {
            /* Update shadow: track cumulative value for subsequent append/merge */
            int cur_len = 0;
            const char *cur = shadow_get(session, dir->name, name_len, &cur_len);
            if (cur && cur_len > 0) {
                char buf[4096];
                int blen = snprintf(buf, sizeof(buf), "%.*s, %.*s", cur_len, cur, val_len, value);
                if (blen > 0 && blen < (int)sizeof(buf))
                    shadow_set(session, dir->name, name_len, buf, blen);
            } else {
                shadow_set(session, dir->name, name_len, value, val_len);
            }
        }
        return rc;
    }

    case DIR_HEADER_EDIT:
    case DIR_HEADER_ALWAYS_EDIT:
        return exec_header_edit(session, dir, 0);

    case DIR_HEADER_EDIT_STAR:
    case DIR_HEADER_ALWAYS_EDIT_STAR:
        return exec_header_edit(session, dir, 1);

    default:
        return LSI_ERROR;
    }
}

int exec_request_header(lsi_session_t *session, const htaccess_directive_t *dir)
{
    if (!session || !dir || !dir->name)
        return LSI_ERROR;

    /* Reject CRLF and whitespace in HTTP header field-name (RFC 9110) */
    for (const char *p = dir->name; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c <= 0x20 || c == 0x7f || c == ':')
            return LSI_ERROR;
    }

    /* HTTPoxy defense (CVE-2016-5385): never allow RequestHeader set Proxy
     * (which becomes HTTP_PROXY in CGI/LSAPI backend environments). */
    if (dir->type == DIR_REQUEST_HEADER_SET && strcasecmp(dir->name, "Proxy") == 0) {
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] RequestHeader set Proxy blocked (HTTPoxy defense)");
        return LSI_ERROR;
    }

    /* Protect RFC 9421 Web Bot Auth cryptographic headers from .htaccess tampering
     * whenever VerifiedBot or AIPolicyVerify is active on the request. */
    {
        htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
        if (rctx && rctx->vb_eval.active &&
            (strcasecmp(dir->name, "Signature") == 0 ||
             strcasecmp(dir->name, "Signature-Input") == 0 ||
             strcasecmp(dir->name, "Signature-Agent") == 0)) {
            lsi_log(session, LSI_LOG_WARN,
                    "[htaccess] RequestHeader mutation of protected RFC 9421 header '%s' blocked",
                    dir->name);
            return LSI_ERROR;
        }
    }

    if (!check_env_condition(session, dir))
        return LSI_OK; /* env= condition not met */

    int name_len = (int)strlen(dir->name);

    switch (dir->type) {
    case DIR_REQUEST_HEADER_SET: {
        if (!dir->value)
            return LSI_ERROR;
        int val_len = (int)strlen(dir->value);
        const char *value = expand_env_vars(session, dir->value, &val_len);
        /* Reject CRLF injection in header value */
        if (memchr(value, '\r', (size_t)val_len) || memchr(value, '\n', (size_t)val_len))
            return LSI_ERROR;
        return lsi_session_set_req_header(session, dir->name, name_len, value, val_len);
    }

    case DIR_REQUEST_HEADER_UNSET:
        return lsi_session_remove_req_header(session, dir->name, name_len);

    default:
        return LSI_ERROR;
    }
}

int htaccess_is_header_directive(directive_type_t type)
{
    switch (type) {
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
