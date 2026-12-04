#include "htaccess_exec_dirindex.h"
#include <ctype.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static int uri_path_has_dotdot(const char *p, int len)
{
    int i = 0;
    while (i < len) {
        while (i < len && p[i] == '/')
            i++;
        int start = i;
        while (i < len && p[i] != '/')
            i++;
        if (i - start == 2 && p[start] == '.' && p[start + 1] == '.')
            return 1;
    }
    return 0;
}

static int segment_is_script_candidate(lsi_session_t *session, const char *seg, int seg_len)
{
    if (!seg || seg_len < 3)
        return 0;
    const char *dot = NULL;
    for (int k = seg_len - 1; k >= 1; k--) {
        if (seg[k] == '.') {
            dot = seg + k;
            break;
        }
    }
    if (!dot)
        return 0;
    int ext_len = (int)((seg + seg_len) - (dot + 1));
    if (ext_len <= 0 || ext_len >= 16)
        return 0;
    char ext[16];
    for (int j = 0; j < ext_len; j++) {
        unsigned char c = (unsigned char)dot[1 + j];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '-'))
            return 0;
        ext[j] = (char)tolower(c);
    }
    ext[ext_len] = '\0';
    return lsi_session_suffix_is_script(session, ext) > 0 ? 1 : 0;
}

static int session_is_script_handler_ctx(lsi_session_t *session)
{
    const char *ht = lsi_session_get_req_handler_type(session);
    if (!ht || !ht[0])
        return 0;
    return (strcasecmp(ht, "cgi") == 0 || strcasecmp(ht, "lsapi") == 0 ||
            strcasecmp(ht, "fcgi") == 0 || strcasecmp(ht, "scgi") == 0 ||
            strcasecmp(ht, "uwsgi") == 0)
               ? 1
               : 0;
}

static int uri_has_script_prefix_candidate(lsi_session_t *session, const char *u, int ulen,
                                           int is_script_ctx)
{
    int i = 0;
    while (i < ulen) {
        while (i < ulen && u[i] == '/')
            i++;
        if (i >= ulen)
            break;
        int seg_start = i;
        while (i < ulen && u[i] != '/')
            i++;
        if (i < ulen && u[i] == '/' &&
            (is_script_ctx || segment_is_script_candidate(session, u + seg_start, i - seg_start)))
            return 1;
    }
    return 0;
}

int htaccess_uri_resolves_php_path_info(lsi_session_t *session, const char *doc_root,
                                        int doc_root_len, const char *uri, int uri_len,
                                        int *out_prefix_len)
{
    if (!doc_root || doc_root_len <= 0 || !uri || uri_len <= 0)
        return 0;

    int plain_len = uri_len;
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    if (q)
        plain_len = (int)(q - uri);
    if (plain_len <= 0 || memchr(uri, '\0', (size_t)plain_len) != NULL)
        return 0;

    int dr_clean = doc_root_len;
    while (dr_clean > 0 && doc_root[dr_clean - 1] == '/')
        dr_clean--;

    const char *u = uri;
    int ulen = plain_len;
    while (ulen > 0 && u[0] == '/') {
        u++;
        ulen--;
    }
    if (ulen <= 0)
        return 0;

    int is_script_ctx = session_is_script_handler_ctx(session);

    /* Fast path (0 stat syscalls): normal static assets, directory requests, and
     * extensionless front-controller routes have no configured script segment before '/'. */
    if (!uri_has_script_prefix_candidate(session, u, ulen, is_script_ctx))
        return 0;

    if (uri_path_has_dotdot(uri, plain_len))
        return 0;

    char *cand = (char *)malloc(PATH_MAX);
    if (!cand)
        return 0;

    /* Prefer OLS context-aware URI->filesystem mapping so static/regex alias
     * contexts are never confused with docroot files. Return 0 immediately
     * when OLS reports a non-prefix / regex context (-2). */
    int mapped_len = lsi_session_get_file_path_by_uri(session, uri, plain_len, cand, PATH_MAX);
    if (mapped_len == -2) {
        free(cand);
        return 0;
    }
    if (mapped_len <= 0 || mapped_len >= PATH_MAX) {
        if ((size_t)dr_clean + 1 + (size_t)ulen + 1 >= PATH_MAX) {
            free(cand);
            return 0;
        }
        if (dr_clean > 0)
            memcpy(cand, doc_root, (size_t)dr_clean);
        cand[dr_clean] = '/';
        memcpy(cand + dr_clean + 1, u, (size_t)ulen);
        mapped_len = dr_clean + 1 + ulen;
        cand[mapped_len] = '\0';
    }

    int i = 0;
    while (i < ulen) {
        while (i < ulen && u[i] == '/')
            i++;
        if (i >= ulen)
            break;
        int seg_start = i;
        while (i < ulen && u[i] != '/')
            i++;
        int seg_len = i - seg_start;

        if (i < ulen && u[i] == '/' &&
            (is_script_ctx || segment_is_script_candidate(session, u + seg_start, seg_len))) {
            int rem = ulen - i;
            if (mapped_len <= rem || memcmp(cand + mapped_len - rem, u + i, (size_t)rem) != 0)
                continue;
            int cut = mapped_len - rem;
            char saved = cand[cut];
            cand[cut] = '\0';
            int pr = lsi_session_probe_regular_file(session, cand);
            cand[cut] = saved;
            if (pr == 1) {
                if (out_prefix_len)
                    *out_prefix_len = (int)((u + i) - uri);
                free(cand);
                return 1;
            }
            if (pr < 0)
                break; /* missing (ENOENT/ENOTDIR): descendants cannot exist */
        }
    }

    free(cand);
    return 0;
}

int exec_directory_index(lsi_session_t *session, const htaccess_directive_t *dir,
                         const char *target_dir)
{
    if (!session || !dir || !dir->value || !target_dir)
        return LSI_OK;

    /* Get the request URI to build the redirect target as a URI, not a path */
    int uri_len = 0;
    const char *uri = lsi_session_get_uri(session, &uri_len);
    if (!uri || uri_len <= 0)
        return LSI_OK;

    char *list = strdup(dir->value);
    if (!list)
        return LSI_ERROR;

    /* Strip query string when appending relative index filenames */
    const char *uq = (const char *)memchr(uri, '?', (size_t)uri_len);
    int plain_uri_len = uq ? (int)(uq - uri) : uri_len;

    int dr_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &dr_len);
    int has_doc_root = (doc_root && dr_len > 0);
    while (dr_len > 0 && doc_root[dr_len - 1] == '/')
        dr_len--;

    size_t dir_len = strlen(target_dir);
    char *saveptr = NULL;
    char *tok = strtok_r(list, " \t", &saveptr);

    while (tok) {
        if (strcasecmp(tok, "disabled") == 0)
            break;
        /* Reject path traversal or header/URI injection attempts */
        if (strstr(tok, "..") || strchr(tok, '\r') || strchr(tok, '\n') ||
            (tok[0] == '/' && (tok[1] == '/' || tok[1] == '\\'))) {
            tok = strtok_r(NULL, " \t", &saveptr);
            continue;
        }

        size_t tok_len = strlen(tok);
        const char *tq = strchr(tok, '?');
        size_t plain_tok_len = tq ? (size_t)(tq - tok) : tok_len;
        if (plain_tok_len == 0) {
            tok = strtok_r(NULL, " \t", &saveptr);
            continue;
        }

        if (tok[0] == '/') {
            if (!has_doc_root) {
                tok = strtok_r(NULL, " \t", &saveptr);
                continue;
            }
            char *path = (char *)malloc((size_t)dr_len + plain_tok_len + 1);
            if (!path) {
                free(list);
                return LSI_ERROR;
            }
            if (dr_len > 0)
                memcpy(path, doc_root, (size_t)dr_len);
            memcpy(path + dr_len, tok, plain_tok_len);
            path[(size_t)dr_len + plain_tok_len] = '\0';

            if (lsi_session_file_exists(session, path) ||
                lsi_session_probe_regular_file(session, path) == 1) {
                int set_rc = lsi_session_set_uri_internal(session, tok, (int)tok_len);
                free(path);
                free(list);
                return (set_rc == LSI_OK) ? 1 : LSI_ERROR;
            }
            free(path);
            tok = strtok_r(NULL, " \t", &saveptr);
            continue;
        }

        /* Build full filesystem path: target_dir + "/" + filename */
        size_t need_slash = (dir_len > 0 && target_dir[dir_len - 1] != '/') ? 1 : 0;
        char *path = (char *)malloc(dir_len + need_slash + plain_tok_len + 1);
        if (!path) {
            free(list);
            return LSI_ERROR;
        }
        memcpy(path, target_dir, dir_len);
        if (need_slash)
            path[dir_len] = '/';
        memcpy(path + dir_len + need_slash, tok, plain_tok_len);
        path[dir_len + need_slash + plain_tok_len] = '\0';

        if (lsi_session_file_exists(session, path) ||
            (has_doc_root && lsi_session_probe_regular_file(session, path) == 1)) {
            /* Build URI for internal redirect: plain_uri + "/" + tok */
            size_t uri_need_slash = (plain_uri_len > 0 && uri[plain_uri_len - 1] != '/') ? 1 : 0;
            char *redirect_uri =
                (char *)malloc((size_t)plain_uri_len + uri_need_slash + tok_len + 1);
            int set_rc = LSI_ERROR;
            if (redirect_uri) {
                memcpy(redirect_uri, uri, (size_t)plain_uri_len);
                if (uri_need_slash)
                    redirect_uri[plain_uri_len] = '/';
                memcpy(redirect_uri + plain_uri_len + uri_need_slash, tok, tok_len + 1);
                set_rc = lsi_session_set_uri_internal(
                    session, redirect_uri, (int)((size_t)plain_uri_len + uri_need_slash + tok_len));
                free(redirect_uri);
            } else {
                free(path);
                free(list);
                return LSI_ERROR;
            }
            free(path);
            free(list);
            return (set_rc == LSI_OK) ? 1 : LSI_ERROR;
        }
        free(path);
        tok = strtok_r(NULL, " \t", &saveptr);
    }

    free(list);
    /* No file found — fall back to OLS default */
    return 0;
}
