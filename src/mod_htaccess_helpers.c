/**
 * mod_htaccess_helpers.c - Path, ACL/Auth, <If>, PHP/ErrorDoc, and cache helpers
 */
#include "mod_htaccess_internal.h"

/* ------------------------------------------------------------------ */
/*  Helper: extract target directory from URI                          */
/*  Strips the filename component, keeping only the directory path.    */
/*  Returns a malloc'd string the caller must free.                    */
/* ------------------------------------------------------------------ */

LHT_INTERNAL int path_has_dotdot_segment(const char *p)
{
    while (p && *p) {
        if (*p == '/') {
            p++;
            continue;
        }
        const char *seg_end = strchr(p, '/');
        size_t seg_len = seg_end ? (size_t)(seg_end - p) : strlen(p);
        if (seg_len == 2 && p[0] == '.' && p[1] == '.')
            return 1;
        p += seg_len;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/*  Reentrant stack-disciplined worker scratch arena (R-05)            */
/* ------------------------------------------------------------------ */
static __thread lht_worker_scratch_t *g_tls_scratch = NULL;
static __thread int g_tls_scratch_in_use = 0;

LHT_INTERNAL lht_worker_scratch_t *lht_scratch_acquire(void)
{
    if (!g_tls_scratch_in_use) {
        if (!g_tls_scratch) {
            g_tls_scratch = (lht_worker_scratch_t *)calloc(1, sizeof(*g_tls_scratch));
            if (!g_tls_scratch)
                return NULL;
            g_tls_scratch->is_heap = 0;
        }
        g_tls_scratch_in_use = 1;
        return g_tls_scratch;
    }
    /* Nested/reentrant acquisition: allocate an independent heap frame so
     * callers simultaneously holding multiple directory paths never alias. */
    lht_worker_scratch_t *s = (lht_worker_scratch_t *)malloc(sizeof(*s));
    if (!s)
        return NULL;
    s->is_heap = 1;
    return s;
}

LHT_INTERNAL void lht_scratch_release(lht_worker_scratch_t *scratch)
{
    if (!scratch)
        return;
    if (scratch->is_heap) {
        free(scratch);
    } else if (scratch == g_tls_scratch) {
        g_tls_scratch_in_use = 0;
    }
}

LHT_INTERNAL void lht_scratch_thread_cleanup(void)
{
    free(g_tls_scratch);
    g_tls_scratch = NULL;
    g_tls_scratch_in_use = 0;
}

/* Fallback realpath() containment check used ONLY when openat(O_NOFOLLOW) hits
 * ELOOP (symlink encountered) or an unexpected directory error. */
static int build_target_dir_realpath_fallback(const char *cand_full, const char *resolved_root,
                                              size_t root_rlen, char *out_buf, size_t out_cap,
                                              lht_worker_scratch_t *sc)
{
    if (!realpath(cand_full, sc->resolved_target)) {
        snprintf(sc->parent, sizeof(sc->parent), "%s", cand_full);
        char *slash = sc->parent + strlen(sc->parent);
        while (slash > sc->parent) {
            *slash = '\0';
            slash--;
            while (slash > sc->parent && *slash != '/')
                slash--;
            if (slash > sc->parent && realpath(sc->parent, sc->resolved_parent)) {
                if (strncmp(sc->resolved_parent, resolved_root, root_rlen) != 0 ||
                    (root_rlen > 1 && sc->resolved_parent[root_rlen] != '/' &&
                     sc->resolved_parent[root_rlen] != '\0')) {
                    return -1;
                }
                size_t clen = strlen(cand_full);
                if (clen + 1u > out_cap)
                    return -1;
                memcpy(out_buf, cand_full, clen + 1u);
                return (int)clen;
            }
        }
        size_t clen = strlen(cand_full);
        if (clen + 1u > out_cap)
            return -1;
        memcpy(out_buf, cand_full, clen + 1u);
        return (int)clen;
    }

    if (strncmp(sc->resolved_target, resolved_root, root_rlen) != 0 ||
        (root_rlen > 1 && sc->resolved_target[root_rlen] != '/' &&
         sc->resolved_target[root_rlen] != '\0')) {
        return -1;
    }
    size_t rlen = strlen(sc->resolved_target);
    if (rlen + 1u > out_cap)
        return -1;
    memcpy(out_buf, sc->resolved_target, rlen + 1u);
    return (int)rlen;
}

LHT_INTERNAL int build_target_dir_buf_ex(const char *doc_root, int doc_root_len, const char *uri,
                                         int uri_len, char *out_buf, size_t out_cap,
                                         lht_worker_scratch_t *scratch, lht_tdir_info_t *info_out,
                                         int want_tdir_st)
{
    if (info_out) {
        info_out->resolved_doc_root = NULL;
        info_out->has_tdir_st = 0;
        info_out->verified_no_symlinks = 0;
        info_out->is_dir = -1;
    }
    if (!doc_root || doc_root_len <= 0 || !uri || uri_len < 0 || !out_buf || out_cap < 2)
        return -1;

    lht_worker_scratch_t *sc = scratch ? scratch : lht_scratch_acquire();
    if (!sc)
        return -1;
    int release_sc = (scratch == NULL);
    int res = -1;

    /* Strip query string */
    int plain_len = uri_len;
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    if (q)
        plain_len = (int)(q - uri);

    int dr_len = doc_root_len;
    while (dr_len > 1 && doc_root[dr_len - 1] == '/')
        dr_len--;

    const char *resolved_root = NULL;
    size_t root_rlen = 0;
    int root_fd = -1;
    dev_t res_dev = 0;
    ino_t res_ino = 0;
    int root_exists = lht_resolve_cached_doc_root_fd(doc_root, doc_root_len, &resolved_root,
                                                     &root_rlen, &root_fd, &res_dev, &res_ino);
    if (root_exists < 0)
        goto out;
    if (info_out && root_exists == 1)
        info_out->resolved_doc_root = resolved_root;

    /* Reject ".." segments up front before touching the filesystem */
    int trailing_slash = (plain_len == 0 || uri[plain_len - 1] == '/');
    int seg_starts[128];
    int seg_lens[128];
    int seg_count = 0;
    int i = 0;
    while (i < plain_len) {
        while (i < plain_len && uri[i] == '/')
            i++;
        int start = i;
        while (i < plain_len && uri[i] != '/')
            i++;
        int slen = i - start;
        if (slen <= 0)
            continue;
        if (slen == 2 && uri[start] == '.' && uri[start + 1] == '.')
            goto out;
        if (slen == 1 && uri[start] == '.')
            continue;
        if (seg_count >= 128)
            goto out;
        seg_starts[seg_count] = start;
        seg_lens[seg_count] = slen;
        seg_count++;
    }

    int dir_seg_count = trailing_slash ? seg_count : (seg_count > 0 ? seg_count - 1 : 0);

    if (root_exists == 1 && root_fd < 0)
        goto out; /* Real on-disk docroot failed to open: fail closed! */

    if (root_fd < 0) {
        /* Virtual/mock docroot (not on disk): construct normalized path directly */
        size_t pos = 0;
        if ((size_t)dr_len + 2u > out_cap)
            goto out;
        memcpy(out_buf, doc_root, (size_t)dr_len);
        pos = (size_t)dr_len;
        if (pos == 0 || (pos == 1 && out_buf[0] == '/')) {
            out_buf[0] = '/';
            pos = 1;
        }
        for (int s = 0; s < dir_seg_count; s++) {
            size_t need = ((pos > 1 || out_buf[0] != '/') ? 1u : 0u) + (size_t)seg_lens[s];
            if (pos + need + 1u > out_cap)
                goto out;
            if (pos > 1 || out_buf[0] != '/')
                out_buf[pos++] = '/';
            memcpy(out_buf + pos, uri + seg_starts[s], (size_t)seg_lens[s]);
            pos += (size_t)seg_lens[s];
        }
        if (dir_seg_count == 0 && (pos == 0 || (pos == 1 && out_buf[0] == '/'))) {
            out_buf[0] = '/';
            pos = 1;
        }
        out_buf[pos] = '\0';
        res = (int)pos;
        goto out;
    }

    size_t pos = 0;
    if (root_rlen + 1u > out_cap)
        goto out;
    memcpy(out_buf, resolved_root, root_rlen);
    pos = root_rlen;
    out_buf[pos] = '\0';

    /* Borrowed from TLS root cache — close cur_fd ONLY when cur_fd != root_fd. */
    int cur_fd = root_fd;
    int hit_missing = 0;
    int need_fallback = 0;
    int leaf_was_dir = 0;
    int leaf_was_nondir = 0;
    struct stat leaf_dir_st;

    for (int s = 0; s < seg_count; s++) {
        int slen = seg_lens[s];
        int is_last_nondir = (!trailing_slash && s == seg_count - 1);
        char seg_buf[NAME_MAX + 1];
        if (slen >= (int)sizeof(seg_buf)) {
            need_fallback = 1;
            break;
        }
        memcpy(seg_buf, uri + seg_starts[s], (size_t)slen);
        seg_buf[slen] = '\0';

        if (!hit_missing) {
            if (is_last_nondir) {
                /* Single syscall checks existence, symlink, and directory type for leaf segments.
                 */
                struct stat st_seg;
                if (fstatat(cur_fd, seg_buf, &st_seg, AT_SYMLINK_NOFOLLOW) != 0) {
                    if (errno == ENOENT) {
                        leaf_was_nondir = 1;
                        break; /* Last segment missing — stop at parent dir */
                    }
                    need_fallback = 1;
                    break;
                }
                if (S_ISLNK(st_seg.st_mode)) {
                    need_fallback = 1;
                    break;
                }
                if (!S_ISDIR(st_seg.st_mode)) {
                    leaf_was_nondir = 1;
                    break;
                }
                leaf_was_dir = 1;
                leaf_dir_st = st_seg;
            } else {
#ifdef O_PATH
                int next_fd =
                    openat(cur_fd, seg_buf, O_PATH | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC);
#else
                int next_fd =
                    openat(cur_fd, seg_buf, O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC);
#endif
                if (next_fd >= 0) {
                    if (cur_fd != root_fd)
                        close(cur_fd);
                    cur_fd = next_fd;
                } else if (errno == ENOENT) {
                    hit_missing = 1;
                } else if (errno == ENOTDIR) {
                    /* On Linux, openat(O_NOFOLLOW | O_DIRECTORY) returns ENOTDIR (not ELOOP)
                     * when the target is a symlink. Distinguish symlinks via AT_SYMLINK_NOFOLLOW.
                     */
                    struct stat st_seg;
                    if (fstatat(cur_fd, seg_buf, &st_seg, AT_SYMLINK_NOFOLLOW) != 0) {
                        if (errno == ENOENT) {
                            hit_missing = 1;
                        } else {
                            need_fallback = 1;
                            break;
                        }
                    } else if (S_ISLNK(st_seg.st_mode)) {
                        need_fallback = 1;
                        break;
                    } else {
                        hit_missing = 1;
                    }
                } else {
                    need_fallback = 1;
                    break;
                }
            }
        } else if (is_last_nondir) {
            break;
        }

        size_t sep = (pos == 1 && out_buf[0] == '/') ? 0u : 1u;
        if (pos + sep + (size_t)slen + 1u > out_cap) {
            if (cur_fd != root_fd)
                close(cur_fd);
            goto out;
        }
        if (sep)
            out_buf[pos++] = '/';
        memcpy(out_buf + pos, seg_buf, (size_t)slen);
        pos += (size_t)slen;
        out_buf[pos] = '\0';
    }

    if (info_out && !need_fallback) {
        if (!hit_missing) {
            info_out->verified_no_symlinks = 1;
            if (leaf_was_dir) {
                info_out->tdir_st = leaf_dir_st;
                info_out->has_tdir_st = 1;
            } else if (cur_fd == root_fd) {
                memset(&info_out->tdir_st, 0, sizeof(info_out->tdir_st));
                info_out->tdir_st.st_mode = S_IFDIR | 0755;
                info_out->tdir_st.st_dev = res_dev;
                info_out->tdir_st.st_ino = res_ino;
                info_out->has_tdir_st = 1;
            } else if (want_tdir_st) {
                if (fstat(cur_fd, &info_out->tdir_st) == 0 && S_ISDIR(info_out->tdir_st.st_mode))
                    info_out->has_tdir_st = 1;
            }
        }
        if (!trailing_slash && (leaf_was_nondir || hit_missing))
            info_out->is_dir = 0;
    }

    if (cur_fd != root_fd)
        close(cur_fd);

    if (need_fallback) {
        if (info_out) {
            info_out->verified_no_symlinks = 0;
            info_out->has_tdir_st = 0;
            info_out->is_dir = -1;
        }
        /* Build full candidate path (including last segment if non-slash so symlink-to-dir
         * is resolved properly) and verify strict doc_root containment via realpath(). */
        size_t cpos = 0;
        if ((size_t)dr_len + 2u > sizeof(sc->parent))
            goto out;
        memcpy(sc->parent, doc_root, (size_t)dr_len);
        cpos = (size_t)dr_len;
        int full_segs = seg_count;
        if (!trailing_slash && seg_count > 0) {
            /* Check if full candidate is an existing directory via realpath/stat */
            size_t tmp_pos = cpos;
            for (int s = 0; s < seg_count; s++) {
                size_t sep = (tmp_pos == 1 && sc->parent[0] == '/') ? 0u : 1u;
                if (tmp_pos + sep + (size_t)seg_lens[s] + 1u > sizeof(sc->parent))
                    goto out;
                if (sep)
                    sc->parent[tmp_pos++] = '/';
                memcpy(sc->parent + tmp_pos, uri + seg_starts[s], (size_t)seg_lens[s]);
                tmp_pos += (size_t)seg_lens[s];
            }
            sc->parent[tmp_pos] = '\0';
            struct stat last_st;
            if (stat(sc->parent, &last_st) != 0 || !S_ISDIR(last_st.st_mode))
                full_segs = seg_count - 1;
        }
        cpos = (size_t)dr_len;
        for (int s = 0; s < full_segs; s++) {
            size_t sep = (cpos == 1 && sc->parent[0] == '/') ? 0u : 1u;
            if (cpos + sep + (size_t)seg_lens[s] + 1u > sizeof(sc->parent))
                goto out;
            if (sep)
                sc->parent[cpos++] = '/';
            memcpy(sc->parent + cpos, uri + seg_starts[s], (size_t)seg_lens[s]);
            cpos += (size_t)seg_lens[s];
        }
        sc->parent[cpos] = '\0';
        /* Copy candidate into sc->decoded (distinct from sc->parent used by fallback) */
        size_t cand_len = cpos;
        if (cand_len + 1u > sizeof(sc->target_dir))
            goto out;
        char *cand_copy = (cand_len + 1u <= sizeof(sc->decoded)) ? sc->decoded : NULL;
        if (!cand_copy)
            goto out;
        memcpy(cand_copy, sc->parent, cand_len + 1u);
        res = build_target_dir_realpath_fallback(cand_copy, resolved_root, root_rlen, out_buf,
                                                 out_cap, sc);
        goto out;
    }

    res = (int)pos;

out:
    if (release_sc)
        lht_scratch_release(sc);
    return res;
}

LHT_INTERNAL int build_target_dir_buf(const char *doc_root, int doc_root_len, const char *uri,
                                      int uri_len, char *out_buf, size_t out_cap,
                                      lht_worker_scratch_t *scratch)
{
    return build_target_dir_buf_ex(doc_root, doc_root_len, uri, uri_len, out_buf, out_cap, scratch,
                                   NULL, 0);
}

LHT_INTERNAL char *build_target_dir(const char *doc_root, int doc_root_len, const char *uri,
                                    int uri_len)
{
    lht_worker_scratch_t *sc = lht_scratch_acquire();
    if (!sc)
        return NULL;
    char buf[PATH_MAX];
    int n = build_target_dir_buf(doc_root, doc_root_len, uri, uri_len, buf, sizeof(buf), sc);
    lht_scratch_release(sc);
    if (n < 0)
        return NULL;
    return strdup(buf);
}

LHT_INTERNAL int directory_has_common_index(lsi_session_t *session, const char *target_dir)
{
    static const char *const candidates[] = {"index.php",    "index.html",  "index.htm",
                                             "default.html", "default.htm", NULL};
    size_t dir_len;
    int need_slash;

    if (!session || !target_dir)
        return 0;

    dir_len = strlen(target_dir);
    need_slash = (dir_len > 0 && target_dir[dir_len - 1] != '/') ? 1 : 0;

    for (int i = 0; candidates[i] != NULL; ++i) {
        size_t name_len = strlen(candidates[i]);
        char *path = (char *)malloc(dir_len + (size_t)need_slash + name_len + 1);
        if (!path)
            return 0;

        memcpy(path, target_dir, dir_len);
        if (need_slash)
            path[dir_len] = '/';
        memcpy(path + dir_len + (size_t)need_slash, candidates[i], name_len + 1);

        if (lsi_session_file_exists(session, path)) {
            free(path);
            return 1;
        }
        free(path);
    }

    /* Also recognize any non-.ht* regular file on disk (e.g. custom vhost
     * `indexFiles welcome.txt` or `.landing`) so URI_MAP does not reject valid
     * custom vhost index files before OLS HSPS_FILE_MAP runs; if OLS finds no
     * configured indexFiles match, on_http_auth enforces Options -Indexes (403). */
    DIR *dp = opendir(target_dir);
    if (dp) {
        char *path = (char *)malloc(PATH_MAX);
        if (path) {
            struct dirent *de;
            while ((de = readdir(dp)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 ||
                    strncasecmp(de->d_name, ".ht", 3) == 0) {
                    continue;
                }
                int pn = snprintf(path, PATH_MAX, "%s%s%s", target_dir, need_slash ? "/" : "",
                                  de->d_name);
                if (pn > 0 && pn < PATH_MAX) {
                    struct stat fst;
                    if (lsi_session_file_exists(session, path) ||
                        (stat(path, &fst) == 0 && S_ISREG(fst.st_mode))) {
                        free(path);
                        closedir(dp);
                        return 1;
                    }
                }
            }
            free(path);
        }
        closedir(dp);
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/*  Helper: length-bounded case-insensitive substring search           */
/* ------------------------------------------------------------------ */

LHT_INTERNAL const char *mem_find_ci(const char *hay, int hay_len, const char *needle)
{
    if (!hay || hay_len <= 0 || !needle)
        return NULL;
    size_t nlen = strlen(needle);
    if (nlen == 0 || (int)nlen > hay_len)
        return NULL;
    for (int i = 0; i + (int)nlen <= hay_len; i++) {
        if (strncasecmp(hay + i, needle, nlen) == 0)
            return hay + i;
    }
    return NULL;
}

/**
 * Check if any path segment in a length-bounded URI (before '?') begins with
 * ".ht" (case-insensitive). Blocks /.htaccess/, /.htaccess/foo, /.htpasswd, etc.
 */
LHT_INTERNAL int uri_has_dot_ht_segment(const char *uri, int uri_len)
{
    if (!uri || uri_len <= 0)
        return 0;
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    int plain_len = q ? (int)(q - uri) : uri_len;

    int i = 0;
    while (i < plain_len) {
        while (i < plain_len && uri[i] == '/')
            i++;
        int start = i;
        while (i < plain_len && uri[i] != '/')
            i++;
        int seg_len = i - start;
        if (seg_len >= 3 && strncasecmp(uri + start, ".ht", 3) == 0)
            return 1;
    }
    return 0;
}

/**
 * Check whether ANY non-empty path segment of URI (before '?') matches a
 * <FilesMatch> regex. Returns 1 on match, 0 on no match, -1 on regex error.
 */
LHT_INTERNAL int uri_matches_filesmatch_pattern(const char *pattern, const char *uri, int uri_len)
{
    if (!pattern || !uri || uri_len <= 0)
        return 0;
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    int plain_len = q ? (int)(q - uri) : uri_len;

    char seg[1024];
    int saw_error = 0;
    int i = 0;
    while (i < plain_len) {
        while (i < plain_len && uri[i] == '/')
            i++;
        int start = i;
        while (i < plain_len && uri[i] != '/')
            i++;
        int seg_len = i - start;
        if (seg_len <= 0)
            continue;
        if (seg_len >= (int)sizeof(seg))
            seg_len = (int)sizeof(seg) - 1;
        memcpy(seg, uri + start, (size_t)seg_len);
        seg[seg_len] = '\0';
        int rc = fm_regex_matches(pattern, seg);
        if (rc == 1)
            return 1;
        if (rc < 0)
            saw_error = 1;
    }
    return saw_error ? -1 : 0;
}

/* ------------------------------------------------------------------ */
/*  Logging helpers (19.4)                                             */
/* ------------------------------------------------------------------ */

/**
 * Log a successful directive application at DEBUG level.
 * Format: "Applying directive <type> at <filepath>:<line>"
 */
LHT_INTERNAL void log_directive_ok(lsi_session_t *session, const htaccess_directive_t *dir,
                                   const char *type_str)
{
    const char *file = dir->name ? dir->name : "(unknown)";
    lsi_log(session, LSI_LOG_DEBUG, "Applying directive %s at %s:%d", type_str, file,
            dir->line_number);
}

/**
 * Log a directive failure at WARN level.
 * Format: "Directive <type> failed at <filepath>:<line>: <reason>"
 */
LHT_INTERNAL void log_directive_fail(lsi_session_t *session, const htaccess_directive_t *dir,
                                     const char *type_str, const char *reason)
{
    const char *file = dir->name ? dir->name : "(unknown)";
    lsi_log(session, LSI_LOG_WARN, "Directive %s failed at %s:%d: %s", type_str, file,
            dir->line_number, reason);
}

/**
 * Return a human-readable string for a directive type.
 */
LHT_INTERNAL const char *directive_type_str(directive_type_t type)
{
    switch (type) {
    case DIR_HEADER_SET:
        return "Header set";
    case DIR_HEADER_UNSET:
        return "Header unset";
    case DIR_HEADER_APPEND:
        return "Header append";
    case DIR_HEADER_MERGE:
        return "Header merge";
    case DIR_HEADER_ADD:
        return "Header add";
    case DIR_REQUEST_HEADER_SET:
        return "RequestHeader set";
    case DIR_REQUEST_HEADER_UNSET:
        return "RequestHeader unset";
    case DIR_PHP_VALUE:
        return "php_value";
    case DIR_PHP_FLAG:
        return "php_flag";
    case DIR_PHP_ADMIN_VALUE:
        return "php_admin_value";
    case DIR_PHP_ADMIN_FLAG:
        return "php_admin_flag";
    case DIR_ORDER:
        return "Order";
    case DIR_ALLOW_FROM:
        return "Allow from";
    case DIR_DENY_FROM:
        return "Deny from";
    case DIR_REDIRECT:
        return "Redirect";
    case DIR_REDIRECT_MATCH:
        return "RedirectMatch";
    case DIR_ERROR_DOCUMENT:
        return "ErrorDocument";
    case DIR_FALLBACK_RESOURCE:
        return "FallbackResource";
    case DIR_FILES_MATCH:
        return "FilesMatch";
    case DIR_EXPIRES_ACTIVE:
        return "ExpiresActive";
    case DIR_EXPIRES_BY_TYPE:
        return "ExpiresByType";
    case DIR_SETENV:
        return "SetEnv";
    case DIR_SETENVIF:
        return "SetEnvIf";
    case DIR_BROWSER_MATCH:
        return "BrowserMatch";
    case DIR_BRUTE_FORCE_PROTECTION:
        return "BruteForceProtection";
    case DIR_BRUTE_FORCE_ALLOWED_ATTEMPTS:
        return "BruteForceAllowedAttempts";
    case DIR_BRUTE_FORCE_WINDOW:
        return "BruteForceWindow";
    case DIR_BRUTE_FORCE_ACTION:
        return "BruteForceAction";
    case DIR_BRUTE_FORCE_THROTTLE_DURATION:
        return "BruteForceThrottleDuration";
    /* v2 types */
    case DIR_IFMODULE:
        return "IfModule";
    case DIR_OPTIONS:
        return "Options";
    case DIR_FILES:
        return "Files";
    case DIR_HEADER_ALWAYS_SET:
        return "Header always set";
    case DIR_HEADER_ALWAYS_UNSET:
        return "Header always unset";
    case DIR_HEADER_ALWAYS_APPEND:
        return "Header always append";
    case DIR_HEADER_ALWAYS_MERGE:
        return "Header always merge";
    case DIR_HEADER_ALWAYS_ADD:
        return "Header always add";
    case DIR_EXPIRES_DEFAULT:
        return "ExpiresDefault";
    case DIR_REQUIRE_ALL_GRANTED:
        return "Require all granted";
    case DIR_REQUIRE_ALL_DENIED:
        return "Require all denied";
    case DIR_REQUIRE_IP:
        return "Require ip";
    case DIR_REQUIRE_NOT_IP:
        return "Require not ip";
    case DIR_REQUIRE_ANY_OPEN:
        return "RequireAny";
    case DIR_REQUIRE_ALL_OPEN:
        return "RequireAll";
    case DIR_REQUIRE_NONE_OPEN:
        return "RequireNone";
    case DIR_LIMIT:
        return "Limit";
    case DIR_LIMIT_EXCEPT:
        return "LimitExcept";
    case DIR_AUTH_TYPE:
        return "AuthType";
    case DIR_AUTH_NAME:
        return "AuthName";
    case DIR_AUTH_USER_FILE:
        return "AuthUserFile";
    case DIR_AUTH_GROUP_FILE:
        return "AuthGroupFile";
    case DIR_REQUIRE_VALID_USER:
        return "Require valid-user";
    case DIR_REQUIRE_USER:
        return "Require user";
    case DIR_REQUIRE_GROUP:
        return "Require group";
    case DIR_REQUIRE_EXPR:
        return "Require expr";
    case DIR_REQUIRE_INVALID:
        return "Require (invalid)";
    case DIR_REQUIRE_ENV:
        return "Require env";
    case DIR_ADD_HANDLER:
        return "AddHandler";
    case DIR_SET_HANDLER:
        return "SetHandler";
    case DIR_REMOVE_TYPE:
        return "RemoveType";
    case DIR_REMOVE_HANDLER:
        return "RemoveHandler";
    case DIR_ACTION:
        return "Action";
    case DIR_ADD_TYPE:
        return "AddType";
    case DIR_DIRECTORY_INDEX:
        return "DirectoryIndex";
    case DIR_FORCE_TYPE:
        return "ForceType";
    case DIR_ADD_ENCODING:
        return "AddEncoding";
    case DIR_ADD_CHARSET:
        return "AddCharset";
    case DIR_BRUTE_FORCE_X_FORWARDED_FOR:
        return "BruteForceXForwardedFor";
    case DIR_BRUTE_FORCE_WHITELIST:
        return "BruteForceWhitelist";
    case DIR_BRUTE_FORCE_PROTECT_PATH:
        return "BruteForceProtectPath";
    case DIR_BRUTE_FORCE_TRUSTED_PROXY:
        return "BruteForceTrustedProxy";
    case DIR_SETENVIF_NOCASE:
        return "SetEnvIfNoCase";
    case DIR_HEADER_EDIT:
        return "Header edit";
    case DIR_HEADER_EDIT_STAR:
        return "Header edit*";
    case DIR_HEADER_ALWAYS_EDIT:
        return "Header always edit";
    case DIR_HEADER_ALWAYS_EDIT_STAR:
        return "Header always edit*";
    case DIR_REWRITE_ENGINE:
        return "RewriteEngine";
    case DIR_REWRITE_BASE:
        return "RewriteBase";
    case DIR_REWRITE_COND:
        return "RewriteCond";
    case DIR_REWRITE_RULE:
        return "RewriteRule";
    case DIR_ADD_DEFAULT_CHARSET:
        return "AddDefaultCharset";
    case DIR_DEFAULT_TYPE:
        return "DefaultType";
    case DIR_SATISFY:
        return "Satisfy";
    case DIR_REWRITE_OPTIONS:
        return "RewriteOptions";
    case DIR_REWRITE_MAP:
        return "RewriteMap";
    case DIR_IF:
        return "If";
    case DIR_ELSEIF:
        return "ElseIf";
    case DIR_ELSE:
        return "Else";
    case DIR_CACHE_ENABLE:
        return "CacheEnable";
    case DIR_CACHE_DISABLE:
        return "CacheDisable";
    case DIR_CACHE_MAX_EXPIRE:
        return "CacheMaxExpire";
    case DIR_CACHE_DEFAULT_EXPIRE:
        return "CacheDefaultExpire";
    case DIR_RATE_LIMIT:
        return "RateLimit";
    case DIR_SEC_RULE_ENGINE:
        return "SecRuleEngine";
    case DIR_ESI_ENABLE:
        return "EsiEnable";
    case DIR_ESI_REQUIRE_RESPONSE_HEADER:
        return "EsiRequireResponseHeader";
    case DIR_ESI_INCLUDE_ALLOW_PREFIX:
        return "EsiIncludeAllowPrefix";
    case DIR_BOT_CHALLENGE:
        return "BotChallenge";
    case DIR_BOT_CHALLENGE_TTL:
        return "BotChallengeTTL";
    case DIR_BOT_CHALLENGE_DIFFICULTY:
        return "BotChallengeDifficulty";
    case DIR_BOT_CHALLENGE_EXEMPT:
        return "BotChallengeExempt";
    case DIR_BOT_CHALLENGE_TRUSTED_PROXY:
        return "BotChallengeTrustedProxy";
    case DIR_BOT_CHALLENGE_PAGE:
        return "BotChallengePage";
    case DIR_BOT_CHALLENGE_IF:
        return "BotChallengeIf";
    case DIR_BOT_CHALLENGE_MODE:
        return "BotChallengeMode";
    case DIR_BOT_CHALLENGE_CONN_LIMIT:
        return "BotChallengeConnLimit";
    case DIR_BOT_CHALLENGE_MAX_TRIES:
        return "BotChallengeMaxTries";
    case DIR_BOT_CHALLENGE_BLOCK_TTL:
        return "BotChallengeBlockTTL";
    case DIR_BOT_CHALLENGE_FAIL_LIMIT:
        return "BotChallengeFailLimit";
    case DIR_BOT_CHALLENGE_FAIL_WINDOW:
        return "BotChallengeFailWindow";
    case DIR_BOT_CHALLENGE_ROBOT_LIST:
        return "BotChallengeRobotList";
    case DIR_BOT_CHALLENGE_ROBOT_HITS:
        return "BotChallengeRobotHits";
    case DIR_BOT_CHALLENGE_VERIFY_CAPTCHA:
        return "BotChallengeVerifyCaptcha";
    case DIR_BOT_CHALLENGE_ACTION:
        return "BotChallengeAction";
    case DIR_BOT_CHALLENGE_ESCALATE:
        return "BotChallengeEscalate";
    case DIR_BOT_CHALLENGE_PRESET:
        return "BotChallengePreset";
    case DIR_BOT_CHALLENGE_DEBUG_HEADER:
        return "BotChallengeDebugHeader";
    case DIR_BOT_CHALLENGE_PROVIDER:
        return "BotChallengeProvider";
    case DIR_ALTCHA_MAX_NUMBER:
        return "AltchaMaxNumber";
    case DIR_ALTCHA_TTL:
        return "AltchaTTL";
    case DIR_ALTCHA_INVISIBLE:
        return "AltchaInvisible";
    case DIR_ALTCHA_IF:
        return "AltchaIf";
    case DIR_AI_POLICY:
        return "AIPolicy";
    case DIR_AI_POLICY_SIGNAL:
        return "AIPolicySignal";
    case DIR_AI_POLICY_LICENSE:
        return "AIPolicyLicense";
    case DIR_AI_POLICY_EXEMPT:
        return "AIPolicyExempt";
    case DIR_AI_POLICY_BOT:
        return "AIPolicyBot";
    case DIR_VERIFIED_BOT:
        return "VerifiedBot";
    case DIR_VERIFIED_BOT_NONCE_REPLAY:
        return "VerifiedBotNonceReplay";
    case DIR_VERIFIED_BOT_MAX_WINDOW:
        return "VerifiedBotMaxWindow";
    case DIR_VERIFIED_BOT_SIG_POLICY:
        return "VerifiedBotSigPolicy";
    case DIR_AI_POLICY_VERIFY:
        return "AIPolicyVerify";
    case DIR_CACHE_LOOKUP:
        return "CacheLookup";
    case DIR_LITEMAGE:
        return "LiteMage";
    case DIR_EDGE_API_KEY:
        return "EdgeApiKey";
    case DIR_EDGE_API_KEY_HEADER:
        return "EdgeApiKeyHeader";
    case DIR_EDGE_JWT_VERIFY:
        return "EdgeJwtVerify";
    default:
        return "Unknown";
    }
}

/* ------------------------------------------------------------------ */
/*  Unified ACL + Auth + Container Helpers                             */
/* ------------------------------------------------------------------ */

static int is_modern_require_type(directive_type_t t)
{
    return t == DIR_REQUIRE_ALL_GRANTED || t == DIR_REQUIRE_ALL_DENIED || t == DIR_REQUIRE_IP ||
           t == DIR_REQUIRE_NOT_IP || t == DIR_REQUIRE_ENV || t == DIR_REQUIRE_EXPR ||
           t == DIR_REQUIRE_INVALID || t == DIR_REQUIRE_ANY_OPEN || t == DIR_REQUIRE_ALL_OPEN ||
           t == DIR_REQUIRE_NONE_OPEN;
}

static int is_auth_require_type(directive_type_t t)
{
    return t == DIR_REQUIRE_VALID_USER || t == DIR_REQUIRE_USER || t == DIR_REQUIRE_GROUP;
}

static int container_has_acl_or_auth_depth(const htaccess_directive_t *children, int depth)
{
    if (depth > 32)
        return 1;
    for (const htaccess_directive_t *c = children; c; c = c->next) {
        if (is_modern_require_type(c->type) || is_auth_require_type(c->type) ||
            c->type == DIR_ORDER || c->type == DIR_ALLOW_FROM || c->type == DIR_DENY_FROM ||
            c->type == DIR_AUTH_TYPE)
            return 1;
        if ((c->type == DIR_LIMIT || c->type == DIR_LIMIT_EXCEPT) &&
            container_has_acl_or_auth_depth(c->data.limit.children, depth + 1))
            return 1;
        if ((c->type == DIR_IF || c->type == DIR_ELSEIF || c->type == DIR_ELSE) &&
            container_has_acl_or_auth_depth(c->data.if_block.children, depth + 1))
            return 1;
        if (c->type == DIR_FILES &&
            container_has_acl_or_auth_depth(c->data.files.children, depth + 1))
            return 1;
        if (c->type == DIR_FILES_MATCH &&
            container_has_acl_or_auth_depth(c->data.files_match.children, depth + 1))
            return 1;
        if (c->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(c->name);
            int cond = c->data.ifmodule.negated ? !present : present;
            if (cond && container_has_acl_or_auth_depth(c->data.ifmodule.children, depth + 1))
                return 1;
        }
    }
    return 0;
}

LHT_INTERNAL int container_has_acl_or_auth(const htaccess_directive_t *children)
{
    return container_has_acl_or_auth_depth(children, 0);
}

/**
 * Evaluate Require + legacy Order/Allow/Deny + HTTP Basic Auth + Satisfy
 * for a single scope (top-level or container children).
 *
 * Returns 1 if access is DENIED (HTTP status 401/403/500 already set on
 * session), 0 if ALLOWED. Sets *auth_failed_out = 1 on 401 auth failures.
 */
LHT_INTERNAL int eval_scope_acl_and_auth(lsi_session_t *session,
                                         const htaccess_directive_t *directives,
                                         const char *client_ip, const auth_cfg_t *parent_auth_cfg,
                                         int *auth_failed_out)
{
    if (auth_failed_out)
        *auth_failed_out = 0;
    if (!session || !directives)
        return 0;

    int has_modern_require = 0;
    int has_auth_require = 0;
    int has_legacy_acl = 0;
    int satisfy_any = 0; /* default: Satisfy All (last-wins across merged dirs) */

    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (is_modern_require_type(d->type))
            has_modern_require = 1;
        else if (is_auth_require_type(d->type))
            has_auth_require = 1;
        else if (d->type == DIR_ORDER || d->type == DIR_ALLOW_FROM || d->type == DIR_DENY_FROM)
            has_legacy_acl = 1;
        else if (d->type == DIR_SATISFY && d->value)
            satisfy_any = (strcasecmp(d->value, "Any") == 0);
    }

    if (!has_modern_require && !has_auth_require && !has_legacy_acl)
        return 0;

    /* Case 1: Modern Apache 2.4 Require directives present (or pure Require
     * valid-user/user without legacy ACL). Require takes precedence and runs
     * in a single unified 3-state pass with inherited auth_cfg_t. */
    if (has_modern_require || (has_auth_require && !has_legacy_acl)) {
        int rc = exec_require_with_auth(session, directives, client_ip, parent_auth_cfg,
                                        auth_failed_out);
        if (rc == LSI_ERROR) {
            LHT_METRICS_INC(auth_denied_total);
            return 1;
        }
        LHT_METRICS_INC(auth_passed_total);
        return 0;
    }

    /* Case 2: Legacy Order/Allow/Deny combined with Require valid-user/user
     * (classic Apache 2.2 / mod_access_compat Satisfy Any|All pattern). */
    if (has_legacy_acl && has_auth_require) {
        int acl_rc = exec_access_control(session, directives);
        if (satisfy_any) {
            if (acl_rc == LSI_OK) {
                LHT_METRICS_INC(auth_passed_total);
                return 0; /* Satisfy Any: IP/ACL passed, skip auth */
            }
            /* ACL failed (403 set); auth must pass */
            int auth_rc = exec_require_with_auth(session, directives, client_ip, parent_auth_cfg,
                                                 auth_failed_out);
            if (auth_rc == LSI_OK) {
                lsi_session_set_status(session, 200);
                LHT_METRICS_INC(auth_passed_total);
                return 0;
            }
            LHT_METRICS_INC(auth_denied_total);
            return 1;
        }
        /* Satisfy All: both ACL and Auth must pass */
        if (acl_rc == LSI_ERROR) {
            LHT_METRICS_INC(auth_denied_total);
            return 1; /* 403 already set */
        }
        int auth_rc = exec_require_with_auth(session, directives, client_ip, parent_auth_cfg,
                                             auth_failed_out);
        if (auth_rc == LSI_ERROR) {
            LHT_METRICS_INC(auth_denied_total);
            return 1;
        }
        LHT_METRICS_INC(auth_passed_total);
        return 0;
    }

    /* Case 3: Legacy Order/Allow/Deny ONLY (no Auth configured).
     * Even if "Satisfy Any" is present, unconfigured Auth MUST NOT satisfy
     * the request (fixes fail-open bypass C7). */
    int acl_rc = exec_access_control(session, directives);
    if (acl_rc == LSI_ERROR) {
        LHT_METRICS_INC(auth_denied_total);
        return 1;
    }
    LHT_METRICS_INC(auth_passed_total);
    return 0;
}

/**
 * Check ACL + Auth children of a container directive (<Files>, <FilesMatch>,
 * <Limit>, <LimitExcept>, <If>). Inherits parent_auth_cfg so containers with
 * "Require valid-user" use top-level AuthType/AuthName/AuthUserFile.
 * Returns 1 if access is DENIED (status already set), 0 otherwise.
 */

static int container_acl_denies_depth(const htaccess_directive_t *children, lsi_session_t *session,
                                      const char *client_ip, const auth_cfg_t *parent_auth_cfg,
                                      int *auth_failed_out, int depth)
{
    if (auth_failed_out)
        *auth_failed_out = 0;
    if (!children)
        return 0;
    if (depth > 32) {
        lsi_session_set_status(session, 500);
        return 1;
    }

    auth_cfg_t local_cfg;
    auth_collect_config(children, parent_auth_cfg, &local_cfg);

    /* Evaluate nested <If> chains, <Files>/<FilesMatch>, and <Limit>/<LimitExcept>
     * containers first. Adjacent <If> blocks are independent chains. */
    const htaccess_directive_t *child = children;
    while (child) {
        if (child->type == DIR_IF) {
            const htaccess_directive_t *after = NULL;
            int if_err = 0;
            const htaccess_directive_t *chosen =
                select_req_if_branch(session, child, &after, &if_err);
            if (if_err) {
                lsi_session_set_status(session, 500);
                return 1;
            }
            if (chosen &&
                container_acl_denies_depth(chosen->data.if_block.children, session, client_ip,
                                           &local_cfg, auth_failed_out, depth + 1))
                return 1;
            child = after;
            continue;
        }
        if (child->type == DIR_FILES || child->type == DIR_FILES_MATCH) {
            int uri_len = 0;
            const char *uri = lsi_session_get_uri(session, &uri_len);
            if (!uri || uri_len <= 0) {
                if (container_has_acl_or_auth(child->type == DIR_FILES
                                                  ? child->data.files.children
                                                  : child->data.files_match.children)) {
                    lsi_session_set_status(session, 500);
                    return 1;
                }
                child = child->next;
                continue;
            }
            char *dec = (char *)malloc(4096);
            if (!dec) {
                lsi_session_set_status(session, 500);
                return 1;
            }
            int di = 0;
            if (early_decode_uri_plain(uri, uri_len, dec, 4096, &di) != 0) {
                free(dec);
                lsi_session_set_status(session, 400);
                return 1;
            }
            int denied = 0;
            if (child->type == DIR_FILES && child->name) {
                if (htaccess_uri_matches_files_pattern(child->name, uri, uri_len) ||
                    htaccess_uri_matches_files_pattern(child->name, dec, di)) {
                    denied =
                        container_acl_denies_depth(child->data.files.children, session, client_ip,
                                                   &local_cfg, auth_failed_out, depth + 1);
                }
            } else if (child->type == DIR_FILES_MATCH && child->data.files_match.pattern) {
                int mr =
                    uri_matches_filesmatch_pattern(child->data.files_match.pattern, uri, uri_len);
                int md = uri_matches_filesmatch_pattern(child->data.files_match.pattern, dec, di);
                if ((mr < 0 || md < 0) &&
                    container_has_acl_or_auth(child->data.files_match.children)) {
                    lsi_session_set_status(session, 403);
                    denied = 1;
                } else if (mr == 1 || md == 1) {
                    denied = container_acl_denies_depth(child->data.files_match.children, session,
                                                        client_ip, &local_cfg, auth_failed_out,
                                                        depth + 1);
                }
            }
            free(dec);
            if (denied)
                return 1;
            child = child->next;
            continue;
        }
        if (child->type == DIR_LIMIT || child->type == DIR_LIMIT_EXCEPT) {
            int mlen = 0;
            const char *meth = lsi_session_get_method(session, &mlen);
            if (meth && limit_should_exec(child, meth)) {
                if (container_acl_denies_depth(child->data.limit.children, session, client_ip,
                                               &local_cfg, auth_failed_out, depth + 1))
                    return 1;
            }
        }
        if (child->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(child->name);
            int cond = child->data.ifmodule.negated ? !present : present;
            if (cond &&
                container_acl_denies_depth(child->data.ifmodule.children, session, client_ip,
                                           &local_cfg, auth_failed_out, depth + 1))
                return 1;
        }
        child = child->next;
    }

    return eval_scope_acl_and_auth(session, children, client_ip, &local_cfg, auth_failed_out);
}

LHT_INTERNAL int container_acl_denies(const htaccess_directive_t *children, lsi_session_t *session,
                                      const char *client_ip, const auth_cfg_t *parent_auth_cfg,
                                      int *auth_failed_out)
{
    return container_acl_denies_depth(children, session, client_ip, parent_auth_cfg,
                                      auth_failed_out, 0);
}

/* ------------------------------------------------------------------ */
/*  If/ElseIf/Else evaluation helper                                   */
/* ------------------------------------------------------------------ */

/**
 * Walk a directive list executing children via exec_fn while treating each
 * <If>/<ElseIf>/<Else> sequence as an atomic chain (never double-executing
 * <Else> and never merging adjacent <If> blocks).
 */
LHT_INTERNAL int eval_directive_list_with_if(lsi_session_t *session,
                                             const htaccess_directive_t *list,
                                             if_child_exec_fn exec_fn)
{
    const htaccess_directive_t *child = list;
    while (child) {
        if (child->type == DIR_IF) {
            int rc = eval_if_chain(session, &child, exec_fn);
            if (rc != 0)
                return rc;
        } else if (child->type == DIR_ELSEIF || child->type == DIR_ELSE) {
            child = child->next;
        } else {
            int rc = exec_fn(session, child);
            if (rc != 0)
                return rc;
            child = child->next;
        }
    }
    return 0;
}

LHT_INTERNAL const htaccess_directive_t *
select_req_if_branch(lsi_session_t *session, const htaccess_directive_t *chain_start,
                     const htaccess_directive_t **out_after, int *out_err)
{
    if (out_err)
        *out_err = 0;
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
    int use_rctx = (rctx && rctx->if_latched_plan != NULL);
    if (!use_rctx && ((rctx && rctx->plan != NULL) || htaccess_active_plan_current() != NULL)) {
        if (out_err)
            *out_err = 1;
        return NULL;
    }
    const htaccess_directive_t *chosen = NULL;

    signed char head_latch = chain_start
                                 ? (use_rctx ? htaccess_req_ctx_if_latch_get(rctx, chain_start)
                                             : chain_start->data.if_block.req_latched)
                                 : 0;
    if (chain_start && head_latch != 0) {
        int had_err = (head_latch == -2);
        const htaccess_directive_t *d = chain_start;
        do {
            signed char lv =
                use_rctx ? htaccess_req_ctx_if_latch_get(rctx, d) : d->data.if_block.req_latched;
            if (!had_err && !chosen && lv > 0)
                chosen = d;
            if (lv == -2)
                had_err = 1;
            d = d->next;
        } while (d && (d->type == DIR_ELSEIF || d->type == DIR_ELSE));
        if (out_after)
            *out_after = d;
        if (had_err) {
            if (out_err)
                *out_err = 1;
            return NULL;
        }
        return chosen;
    }

    int branch_taken = 0;
    int eval_err = 0;
    const htaccess_directive_t *d = chain_start;
    if (d && d->type == DIR_IF) {
        int er = eval_expr(session, (htaccess_expr_t *)d->data.if_block.condition);
        signed char lv;
        if (er < 0) {
            eval_err = 1;
            branch_taken = 1;
            lv = -2;
        } else if (er > 0) {
            branch_taken = 1;
            lv = 1;
            chosen = d;
        } else {
            lv = -1;
        }
        if (use_rctx) {
            if (htaccess_req_ctx_if_latch_set(rctx, d, lv) != 0) {
                eval_err = 1;
                chosen = NULL;
            }
        } else {
            ((htaccess_directive_t *)d)->data.if_block.req_latched = lv;
        }
        d = d->next;
    }
    while (d && (d->type == DIR_ELSEIF || d->type == DIR_ELSE)) {
        signed char lv;
        if (eval_err) {
            lv = -2;
        } else if (!branch_taken) {
            int er = (d->type == DIR_ELSE)
                         ? 1
                         : eval_expr(session, (htaccess_expr_t *)d->data.if_block.condition);
            if (er < 0) {
                eval_err = 1;
                branch_taken = 1;
                lv = -2;
            } else if (er > 0) {
                branch_taken = 1;
                lv = 1;
                chosen = d;
            } else {
                lv = -1;
            }
        } else {
            lv = -1;
        }
        if (use_rctx) {
            if (htaccess_req_ctx_if_latch_set(rctx, d, lv) != 0) {
                eval_err = 1;
                chosen = NULL;
            }
        } else {
            ((htaccess_directive_t *)d)->data.if_block.req_latched = lv;
        }
        d = d->next;
    }
    if (out_after)
        *out_after = d;
    if (eval_err) {
        if (out_err)
            *out_err = 1;
        return NULL;
    }
    return chosen;
}

static void reset_if_req_latch(htaccess_directive_t *list, int depth)
{
    if (!list || depth > 32)
        return;
    for (htaccess_directive_t *d = list; d; d = d->next) {
        switch (d->type) {
        case DIR_IF:
        case DIR_ELSEIF:
        case DIR_ELSE:
            d->data.if_block.req_latched = 0;
            reset_if_req_latch(d->data.if_block.children, depth + 1);
            break;
        case DIR_FILES:
            reset_if_req_latch(d->data.files.children, depth + 1);
            break;
        case DIR_FILES_MATCH:
            reset_if_req_latch(d->data.files_match.children, depth + 1);
            break;
        case DIR_LIMIT:
        case DIR_LIMIT_EXCEPT:
            reset_if_req_latch(d->data.limit.children, depth + 1);
            break;
        default:
            break;
        }
    }
}

LHT_INTERNAL int eval_if_chain(lsi_session_t *session, const htaccess_directive_t **cursor,
                               if_child_exec_fn exec_fn)
{
    if (exec_fn == exec_if_child_request || exec_fn == exec_if_child_response) {
        const htaccess_directive_t *after = NULL;
        int if_err = 0;
        const htaccess_directive_t *chosen =
            select_req_if_branch(session, *cursor, &after, &if_err);
        *cursor = after;
        if (if_err)
            return -1;
        if (chosen)
            return eval_directive_list_with_if(session, chosen->data.if_block.children, exec_fn);
        return 0;
    }

    const htaccess_directive_t *d = *cursor;
    int branch_taken = 0;
    int terminal = 0;

    /* First element is DIR_IF */
    if (d && d->type == DIR_IF) {
        htaccess_expr_t *expr = (htaccess_expr_t *)d->data.if_block.condition;
        int er = eval_expr(session, expr);
        if (er < 0) {
            branch_taken = 1;
            terminal = -1;
        } else if (er > 0) {
            branch_taken = 1;
            terminal = eval_directive_list_with_if(session, d->data.if_block.children, exec_fn);
        }
        d = d->next;
    }

    /* Consume subsequent ElseIf/Else ONLY (next DIR_IF starts a new chain) */
    while (d && (d->type == DIR_ELSEIF || d->type == DIR_ELSE)) {
        if (!branch_taken) {
            int er = (d->type == DIR_ELSE)
                         ? 1
                         : eval_expr(session, (htaccess_expr_t *)d->data.if_block.condition);
            if (er < 0) {
                branch_taken = 1;
                terminal = -1;
            } else if (er > 0) {
                branch_taken = 1;
                terminal = eval_directive_list_with_if(session, d->data.if_block.children, exec_fn);
            }
        }
        d = d->next;
    }

    *cursor = d;
    return terminal;
}

static int container_has_cond_env(const htaccess_directive_t *list, int depth)
{
    if (depth > 32)
        return 1;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        switch (d->type) {
        case DIR_SETENVIF:
        case DIR_SETENVIF_NOCASE:
        case DIR_BROWSER_MATCH:
            return 1;
        case DIR_SETENV:
            if (depth > 0)
                return 1;
            break;
        case DIR_IF:
        case DIR_ELSEIF:
        case DIR_ELSE:
            if (container_has_cond_env(d->data.if_block.children, depth + 1))
                return 1;
            break;
        case DIR_FILES:
            if (container_has_cond_env(d->data.files.children, depth + 1))
                return 1;
            break;
        case DIR_FILES_MATCH:
            if (container_has_cond_env(d->data.files_match.children, depth + 1))
                return 1;
            break;
        case DIR_LIMIT:
        case DIR_LIMIT_EXCEPT:
            if (container_has_cond_env(d->data.limit.children, depth + 1))
                return 1;
            break;
        default:
            break;
        }
    }
    return 0;
}

static int if_chain_has_cond_env(const htaccess_directive_t *chain_start, int depth)
{
    const htaccess_directive_t *c = chain_start;
    do {
        if (container_has_cond_env(c->data.if_block.children, depth + 1))
            return 1;
        c = c->next;
    } while (c && (c->type == DIR_ELSEIF || c->type == DIR_ELSE));
    return 0;
}

/* Pass 1 (Apache mod_setenvif header_parser parity): evaluate all non-<If>
 * SetEnvIf / BrowserMatch and <Files>/<Limit> conditional SetEnv across the
 * entire scope BEFORE any <If> condition is evaluated and latched in Pass 2. */
static int eval_scope_non_if_env_depth(lsi_session_t *session, const htaccess_directive_t *list,
                                       const char *uri, int uri_len, const char *decoded, int di,
                                       int in_cond, int depth)
{
    if (depth > 32)
        return -1;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE)
            continue;
        if (d->type == DIR_FILES && d->name && uri && decoded) {
            if (container_has_cond_env(d->data.files.children, depth + 1) &&
                (htaccess_uri_matches_files_pattern(d->name, uri, uri_len) ||
                 htaccess_uri_matches_files_pattern(d->name, decoded, di))) {
                if (eval_scope_non_if_env_depth(session, d->data.files.children, uri, uri_len,
                                                decoded, di, 1, depth + 1) != 0)
                    return -1;
            }
        } else if (d->type == DIR_FILES_MATCH && d->data.files_match.pattern && uri && decoded) {
            if (container_has_cond_env(d->data.files_match.children, depth + 1)) {
                int mr = uri_matches_filesmatch_pattern(d->data.files_match.pattern, uri, uri_len);
                int md = uri_matches_filesmatch_pattern(d->data.files_match.pattern, decoded, di);
                if (mr < 0 || md < 0)
                    return -1;
                if (mr == 1 || md == 1) {
                    if (eval_scope_non_if_env_depth(session, d->data.files_match.children, uri,
                                                    uri_len, decoded, di, 1, depth + 1) != 0)
                        return -1;
                }
            }
        } else if (d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) {
            if (container_has_cond_env(d->data.limit.children, depth + 1)) {
                int mlen = 0;
                const char *meth = lsi_session_get_method(session, &mlen);
                if (meth && limit_should_exec(d, meth)) {
                    if (eval_scope_non_if_env_depth(session, d->data.limit.children, uri, uri_len,
                                                    decoded, di, 1, depth + 1) != 0)
                        return -1;
                }
            }
        } else if (d->type == DIR_SETENV && in_cond) {
            if (exec_setenv_conditional(session, d) != LSI_OK)
                return -1;
        } else if (d->type == DIR_SETENVIF || d->type == DIR_SETENVIF_NOCASE) {
            if (exec_setenvif(session, d) != LSI_OK)
                return -1;
        } else if (d->type == DIR_BROWSER_MATCH) {
            if (exec_browser_match(session, d) != LSI_OK)
                return -1;
        }
    }
    return 0;
}

/* Pass 2 (Apache ap_if_walk parity): evaluate <If>/<ElseIf>/<Else> chains,
 * latch the chosen branch for ACL + request-phase consistency, and execute
 * env directives nested inside chosen <If> branches. */
static int eval_scope_if_env_depth(lsi_session_t *session, const htaccess_directive_t *list,
                                   const char *uri, int uri_len, const char *decoded, int di,
                                   int in_if, int depth)
{
    if (depth > 32)
        return -1;
    const htaccess_directive_t *d = list;
    while (d) {
        if (d->type == DIR_IF) {
            if (if_chain_has_cond_env(d, depth)) {
                const htaccess_directive_t *after = NULL;
                int if_err = 0;
                const htaccess_directive_t *chosen =
                    select_req_if_branch(session, d, &after, &if_err);
                if (if_err)
                    return -1;
                if (chosen && eval_scope_if_env_depth(session, chosen->data.if_block.children, uri,
                                                      uri_len, decoded, di, 1, depth + 1) != 0)
                    return -1;
                d = after;
            } else {
                const htaccess_directive_t *c = d->next;
                while (c && (c->type == DIR_ELSEIF || c->type == DIR_ELSE))
                    c = c->next;
                d = c;
            }
            continue;
        }
        if (d->type == DIR_ELSEIF || d->type == DIR_ELSE) {
            d = d->next;
            continue;
        }
        if (d->type == DIR_FILES && d->name && uri && decoded) {
            if (container_has_cond_env(d->data.files.children, depth + 1) &&
                (htaccess_uri_matches_files_pattern(d->name, uri, uri_len) ||
                 htaccess_uri_matches_files_pattern(d->name, decoded, di))) {
                if (eval_scope_if_env_depth(session, d->data.files.children, uri, uri_len, decoded,
                                            di, in_if, depth + 1) != 0)
                    return -1;
            }
        } else if (d->type == DIR_FILES_MATCH && d->data.files_match.pattern && uri && decoded) {
            if (container_has_cond_env(d->data.files_match.children, depth + 1)) {
                int mr = uri_matches_filesmatch_pattern(d->data.files_match.pattern, uri, uri_len);
                int md = uri_matches_filesmatch_pattern(d->data.files_match.pattern, decoded, di);
                if (mr < 0 || md < 0)
                    return -1;
                if (mr == 1 || md == 1) {
                    if (eval_scope_if_env_depth(session, d->data.files_match.children, uri, uri_len,
                                                decoded, di, in_if, depth + 1) != 0)
                        return -1;
                }
            }
        } else if (d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) {
            if (container_has_cond_env(d->data.limit.children, depth + 1)) {
                int mlen = 0;
                const char *meth = lsi_session_get_method(session, &mlen);
                if (meth && limit_should_exec(d, meth)) {
                    if (eval_scope_if_env_depth(session, d->data.limit.children, uri, uri_len,
                                                decoded, di, in_if, depth + 1) != 0)
                        return -1;
                }
            }
        } else if (in_if && d->type == DIR_SETENV) {
            if (exec_setenv_conditional(session, d) != LSI_OK)
                return -1;
        } else if (in_if && (d->type == DIR_SETENVIF || d->type == DIR_SETENVIF_NOCASE)) {
            if (exec_setenvif(session, d) != LSI_OK)
                return -1;
        } else if (in_if && d->type == DIR_BROWSER_MATCH) {
            if (exec_browser_match(session, d) != LSI_OK)
                return -1;
        }
        d = d->next;
    }
    return 0;
}

LHT_INTERNAL int eval_scope_cond_env(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                                     const htaccess_directive_t *directives, const char *uri,
                                     int uri_len, const char *decoded, int di)
{
    if (!directives)
        return 0;
    if (rctx && rctx->plan && rctx->plan->directives == directives) {
        if (htaccess_req_ctx_if_latch_reset(rctx, rctx->plan) != 0)
            return -1;
    } else if (rctx && rctx->if_latched_plan != NULL) {
        if (htaccess_req_ctx_if_latch_reset(
                rctx, (const htaccess_dir_plan_t *)rctx->if_latched_plan) != 0) {
            return -1;
        }
    } else if ((rctx && rctx->plan != NULL) || htaccess_active_plan_current() != NULL) {
        return -1;
    } else {
        reset_if_req_latch((htaccess_directive_t *)directives, 0);
    }
    if (container_has_cond_env(directives, 0) && !rctx)
        return -1;
    if (eval_scope_non_if_env_depth(session, directives, uri, uri_len, decoded, di, 0, 0) != 0)
        return -1;
    return eval_scope_if_env_depth(session, directives, uri, uri_len, decoded, di, 0, 0);
}

/**
 * Request-phase child executor for If/ElseIf/Else children.
 * Handles RequestHeader, PHP, Options, and Redirect directives within conditional blocks.
 * (Conditional SetEnv/SetEnvIf/BrowserMatch already executed before ACLs by eval_scope_cond_env.)
 */
LHT_INTERNAL int exec_if_child_request(lsi_session_t *session, const htaccess_directive_t *child)
{
    int rc;
    switch (child->type) {
    case DIR_SETENV:
    case DIR_SETENVIF:
    case DIR_SETENVIF_NOCASE:
    case DIR_BROWSER_MATCH:
        return 0;
    case DIR_REQUEST_HEADER_SET:
    case DIR_REQUEST_HEADER_UNSET:
        exec_request_header(session, child);
        return 0;
    case DIR_PHP_VALUE:
        return (exec_php_value(session, child) == LSI_OK) ? 0 : -1;
    case DIR_PHP_FLAG:
        return (exec_php_flag(session, child) == LSI_OK) ? 0 : -1;
    case DIR_PHP_ADMIN_VALUE:
        exec_php_admin_value(session, child);
        return 0;
    case DIR_PHP_ADMIN_FLAG:
        exec_php_admin_flag(session, child);
        return 0;
    case DIR_REDIRECT:
        rc = exec_redirect(session, child);
        return (rc > 0) ? 1 : 0; /* Redirect succeeded → short-circuit */
    case DIR_REDIRECT_MATCH:
        rc = exec_redirect_match(session, child);
        return (rc > 0) ? 1 : 0;
    case DIR_OPTIONS: {
        exec_options(session, child);
        htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
        if (rctx && child->data.options.indexes != 0)
            rctx->indexes_state = child->data.options.indexes;
        return 0;
    }
    /* Auth/ACL directives handled by container_acl_denies */
    case DIR_AUTH_TYPE:
    case DIR_AUTH_NAME:
    case DIR_AUTH_USER_FILE:
    case DIR_AUTH_GROUP_FILE:
    case DIR_REQUIRE_VALID_USER:
    case DIR_REQUIRE_USER:
    case DIR_REQUIRE_GROUP:
    case DIR_REQUIRE_ALL_GRANTED:
    case DIR_REQUIRE_ALL_DENIED:
    case DIR_REQUIRE_IP:
    case DIR_REQUIRE_NOT_IP:
    case DIR_REQUIRE_ENV:
    case DIR_REQUIRE_EXPR:
    case DIR_REQUIRE_INVALID:
    case DIR_REQUIRE_ANY_OPEN:
    case DIR_REQUIRE_ALL_OPEN:
    case DIR_REQUIRE_NONE_OPEN:
    case DIR_ORDER:
    case DIR_ALLOW_FROM:
    case DIR_DENY_FROM:
    case DIR_SATISFY:
        return 0;
    case DIR_REWRITE_ENGINE:
    case DIR_REWRITE_BASE:
    case DIR_REWRITE_COND:
    case DIR_REWRITE_RULE:
    case DIR_REWRITE_OPTIONS:
    case DIR_REWRITE_MAP:
        lsi_log(session, LSI_LOG_DEBUG, "mod_htaccess: Rewrite inside <If> not supported, ignored");
        return 0;
    default:
        return 0;
    }
}

LHT_INTERNAL int resolve_esi_enabled(lsi_session_t *session, htaccess_req_ctx_t *rctx,
                                     const htaccess_directive_t *directives)
{
    if (rctx && rctx->esi_resolved)
        return rctx->esi_enabled ? 1 : 0;
    const htaccess_directive_t *dirs = directives ? directives : (rctx ? rctx->directives : NULL);
    if (!dirs || !session)
        return rctx ? (rctx->esi_enabled ? 1 : 0) : 0;
    cache_bridge_state_t st;
    htaccess_collect_cache_state_active(session, dirs, &st);
    int enabled = st.esi_enable_on ? 1 : 0;
    if (rctx) {
        rctx->esi_enabled = enabled;
        rctx->esi_resolved = 1;
    }
    return enabled;
}

/**
 * Apply Apache AddDefaultCharset semantics:
 *  - "Off": explicit no-op
 *  - "On":  "iso-8859-1"
 *  - Otherwise: literal charset token (rejecting CR/LF/control chars)
 * Applies ONLY when response Content-Type media type is strictly
 * text/plain or text/html and does not already specify a charset= parameter.
 * Returns 1 if Content-Type was updated, 0 otherwise.
 */
LHT_INTERNAL int apply_default_charset(lsi_session_t *session, const htaccess_directive_t *dir)
{
    if (!session || !dir || !dir->value || dir->value[0] == '\0')
        return 0;
    if (strcasecmp(dir->value, "Off") == 0)
        return 0;

    const char *charset = (strcasecmp(dir->value, "On") == 0) ? "iso-8859-1" : dir->value;
    for (const char *p = charset; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c <= 0x20 || c >= 0x7f || c == ';')
            return 0;
    }

    int ct_len = 0;
    const char *ct = lsi_session_get_resp_content_type(session, &ct_len);
    if (!ct || ct_len <= 0)
        return 0;

    /* Extract bare media type (before ';' or whitespace) */
    int start = 0;
    while (start < ct_len && (ct[start] == ' ' || ct[start] == '\t'))
        start++;
    int end = start;
    while (end < ct_len && ct[end] != ';' && ct[end] != ' ' && ct[end] != '\t')
        end++;
    int media_len = end - start;
    int is_eligible = ((media_len == 10 && strncasecmp(ct + start, "text/plain", 10) == 0) ||
                       (media_len == 9 && strncasecmp(ct + start, "text/html", 9) == 0));
    if (!is_eligible)
        return 0;

    /* Bounded case-insensitive scan for existing charset= parameter */
    for (int j = end; j <= ct_len - 8; j++) {
        if (strncasecmp(ct + j, "charset=", 8) == 0)
            return 0;
    }

    char buf[256];
    int blen = snprintf(buf, sizeof(buf), "%.*s; charset=%s", ct_len, ct, charset);
    if (blen > 0 && blen < (int)sizeof(buf)) {
        lsi_session_set_resp_content_type(session, buf, blen);
        return 1;
    }
    return 0;
}

#define MAX_IF_RESP_NEST_DEPTH 16

static int exec_if_child_response_depth(lsi_session_t *session, const htaccess_directive_t *child,
                                        int depth);

static int eval_resp_children_depth(lsi_session_t *session, const htaccess_directive_t *list,
                                    int depth)
{
    if (depth > MAX_IF_RESP_NEST_DEPTH)
        return -1;
    const htaccess_directive_t *cur = list;
    while (cur) {
        if (cur->type == DIR_IF) {
            const htaccess_directive_t *after = NULL;
            int eval_err = 0;
            const htaccess_directive_t *chosen =
                select_req_if_branch(session, cur, &after, &eval_err);
            if (eval_err)
                return -1;
            if (chosen && chosen->data.if_block.children) {
                int rc =
                    eval_resp_children_depth(session, chosen->data.if_block.children, depth + 1);
                if (rc != 0)
                    return rc;
            }
            cur = after;
        } else if (cur->type == DIR_ELSEIF || cur->type == DIR_ELSE) {
            cur = cur->next;
        } else {
            int rc = exec_if_child_response_depth(session, cur, depth);
            if (rc != 0)
                return rc;
            cur = cur->next;
        }
    }
    return 0;
}

static int exec_if_child_response_depth(lsi_session_t *session, const htaccess_directive_t *child,
                                        int depth)
{
    if (!child)
        return 0;
    if (depth > MAX_IF_RESP_NEST_DEPTH)
        return -1;

    if (htaccess_is_header_directive(child->type)) {
        htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
        if (rctx && cache_bridge_should_skip_send_header(rctx->rcvd_cache_headers_applied,
                                                         rctx->local_cache_hit, child->name)) {
            return 0;
        }
        exec_header(session, child);
        return 0;
    }
    switch (child->type) {
    case DIR_FILES:
        if (child->name && child->data.files.children) {
            int uri_len = 0;
            const char *uri = lsi_session_get_uri(session, &uri_len);
            if (uri && uri_len > 0 &&
                htaccess_uri_matches_files_pattern(child->name, uri, uri_len)) {
                return eval_resp_children_depth(session, child->data.files.children, depth + 1);
            }
        }
        return 0;
    case DIR_FILES_MATCH:
        if (child->data.files_match.pattern && child->data.files_match.children) {
            int uri_len = 0;
            const char *uri = lsi_session_get_uri(session, &uri_len);
            const char *fn = (uri && uri_len > 0) ? htaccess_extract_filename(uri, uri_len) : NULL;
            if (fn && fn[0]) {
                int mrc = fm_regex_matches(child->data.files_match.pattern, fn);
                if (mrc < 0)
                    return -1;
                if (mrc == 1) {
                    return eval_resp_children_depth(session, child->data.files_match.children,
                                                    depth + 1);
                }
            }
        }
        return 0;
    case DIR_LIMIT:
    case DIR_LIMIT_EXCEPT:
        if (child->data.limit.children) {
            int mlen = 0;
            const char *m = lsi_session_get_method(session, &mlen);
            char mbuf[32];
            if (m && mlen > 0 && mlen < (int)sizeof(mbuf)) {
                memcpy(mbuf, m, (size_t)mlen);
                mbuf[mlen] = '\0';
                if (limit_should_exec(child, mbuf)) {
                    return eval_resp_children_depth(session, child->data.limit.children, depth + 1);
                }
            }
        }
        return 0;
    case DIR_ERROR_DOCUMENT:
        exec_error_document(session, child);
        return 0;
    case DIR_FORCE_TYPE:
        exec_force_type(session, child);
        return 0;
    case DIR_DEFAULT_TYPE:
        if (child->value) {
            int ct_len = 0;
            const char *ct = lsi_session_get_resp_content_type(session, &ct_len);
            if (!ct || ct_len == 0)
                lsi_session_set_resp_content_type(session, child->value, (int)strlen(child->value));
        }
        return 0;
    case DIR_ADD_DEFAULT_CHARSET:
        /* Deferred to unified post-container AddDefaultCharset resolution in
         * on_send_resp_header() so inner Off/charset overrides outer scope. */
        return 0;
    case DIR_ADD_TYPE: {
        int uri_len = 0;
        const char *uri = lsi_session_get_uri(session, &uri_len);
        const char *fn = htaccess_extract_filename(uri, uri_len);
        if (fn && fn[0])
            exec_add_type(session, child, fn);
        return 0;
    }
    case DIR_ADD_ENCODING: {
        int uri_len = 0;
        const char *uri = lsi_session_get_uri(session, &uri_len);
        const char *fn = htaccess_extract_filename(uri, uri_len);
        if (fn && fn[0])
            exec_add_encoding(session, child, fn);
        return 0;
    }
    case DIR_ADD_CHARSET: {
        int uri_len = 0;
        const char *uri = lsi_session_get_uri(session, &uri_len);
        const char *fn = htaccess_extract_filename(uri, uri_len);
        if (fn && fn[0])
            exec_add_charset(session, child, fn);
        return 0;
    }
    case DIR_EXPIRES_ACTIVE:
    case DIR_EXPIRES_BY_TYPE:
    case DIR_EXPIRES_DEFAULT:
        return 0;
    default:
        return 0;
    }
}

/**
 * Response-phase child executor for If/ElseIf/Else children.
 * Handles Header, nested Files/FilesMatch/Limit containers, ErrorDocument,
 * and MIME directives within conditional blocks.
 */
LHT_INTERNAL int exec_if_child_response(lsi_session_t *session, const htaccess_directive_t *child)
{
    return exec_if_child_response_depth(session, child, 0);
}

static int subtree_has_adc(const htaccess_directive_t *list, int depth)
{
    if (!list || depth > MAX_IF_RESP_NEST_DEPTH)
        return 0;
    for (const htaccess_directive_t *cur = list; cur; cur = cur->next) {
        if (cur->type == DIR_ADD_DEFAULT_CHARSET && cur->value)
            return 1;
        if (cur->type == DIR_FILES && subtree_has_adc(cur->data.files.children, depth + 1))
            return 1;
        if (cur->type == DIR_FILES_MATCH &&
            subtree_has_adc(cur->data.files_match.children, depth + 1))
            return 1;
        if ((cur->type == DIR_LIMIT || cur->type == DIR_LIMIT_EXCEPT) &&
            subtree_has_adc(cur->data.limit.children, depth + 1))
            return 1;
        if ((cur->type == DIR_IF || cur->type == DIR_ELSEIF || cur->type == DIR_ELSE) &&
            subtree_has_adc(cur->data.if_block.children, depth + 1))
            return 1;
    }
    return 0;
}

static int resolve_adc_children_depth(lsi_session_t *session, const htaccess_directive_t *list,
                                      const char *uri, int uri_len, const char *filename, int depth,
                                      const htaccess_directive_t **out_adc)
{
    if (depth > MAX_IF_RESP_NEST_DEPTH)
        return -1;
    const htaccess_directive_t *cur = list;
    while (cur) {
        if (cur->type == DIR_ADD_DEFAULT_CHARSET && cur->value) {
            *out_adc = cur;
            cur = cur->next;
        } else if (cur->type == DIR_FILES) {
            if (cur->name && cur->data.files.children && uri && uri_len > 0 &&
                subtree_has_adc(cur->data.files.children, depth + 1) &&
                htaccess_uri_matches_files_pattern(cur->name, uri, uri_len)) {
                int rc = resolve_adc_children_depth(session, cur->data.files.children, uri, uri_len,
                                                    filename, depth + 1, out_adc);
                if (rc < 0)
                    return rc;
            }
            cur = cur->next;
        } else if (cur->type == DIR_FILES_MATCH) {
            if (cur->data.files_match.pattern && cur->data.files_match.children && filename &&
                filename[0] && subtree_has_adc(cur->data.files_match.children, depth + 1)) {
                int mrc = fm_regex_matches(cur->data.files_match.pattern, filename);
                if (mrc < 0)
                    return -1;
                if (mrc == 1) {
                    int rc = resolve_adc_children_depth(session, cur->data.files_match.children,
                                                        uri, uri_len, filename, depth + 1, out_adc);
                    if (rc < 0)
                        return rc;
                }
            }
            cur = cur->next;
        } else if (cur->type == DIR_LIMIT || cur->type == DIR_LIMIT_EXCEPT) {
            if (cur->data.limit.children && subtree_has_adc(cur->data.limit.children, depth + 1)) {
                int mlen = 0;
                const char *m = lsi_session_get_method(session, &mlen);
                char mbuf[32];
                if (m && mlen > 0 && mlen < (int)sizeof(mbuf)) {
                    memcpy(mbuf, m, (size_t)mlen);
                    mbuf[mlen] = '\0';
                    if (limit_should_exec(cur, mbuf)) {
                        int rc = resolve_adc_children_depth(session, cur->data.limit.children, uri,
                                                            uri_len, filename, depth + 1, out_adc);
                        if (rc < 0)
                            return rc;
                    }
                }
            }
            cur = cur->next;
        } else if (cur->type == DIR_IF) {
            const htaccess_directive_t *after = NULL;
            /* Check if any branch in this If/ElseIf/Else chain contains AddDefaultCharset */
            int chain_has_adc = 0;
            for (const htaccess_directive_t *b = cur; b; b = b->next) {
                if (b != cur && b->type != DIR_ELSEIF && b->type != DIR_ELSE)
                    break;
                if (subtree_has_adc(b->data.if_block.children, depth + 1)) {
                    chain_has_adc = 1;
                    break;
                }
            }
            if (chain_has_adc) {
                int eval_err = 0;
                const htaccess_directive_t *chosen =
                    select_req_if_branch(session, cur, &after, &eval_err);
                if (eval_err)
                    return -1;
                if (chosen && chosen->data.if_block.children) {
                    int rc = resolve_adc_children_depth(session, chosen->data.if_block.children,
                                                        uri, uri_len, filename, depth + 1, out_adc);
                    if (rc < 0)
                        return rc;
                }
                cur = after;
            } else {
                cur = cur->next;
                while (cur && (cur->type == DIR_ELSEIF || cur->type == DIR_ELSE))
                    cur = cur->next;
            }
        } else {
            cur = cur->next;
        }
    }
    return 0;
}

/**
 * Resolve final effective AddDefaultCharset directive across top-level,
 * matching <Files>, matching <FilesMatch>, and matching <If>/<ElseIf>/<Else>
 * containers in Apache merge order (last matching directive wins, including
 * explicit `Off` overriding an outer charset).
 */
LHT_INTERNAL int resolve_effective_default_charset(lsi_session_t *session,
                                                   const htaccess_directive_t *directives,
                                                   const char *uri, int uri_len,
                                                   const char *filename,
                                                   const htaccess_directive_t **out_adc)
{
    if (!out_adc)
        return 0;
    *out_adc = NULL;
    if (!session || !directives)
        return 0;

    /* 1. Top-level AddDefaultCharset (parent -> child, last wins) */
    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (d->type == DIR_ADD_DEFAULT_CHARSET && d->value)
            *out_adc = d;
    }

    /* Fast path: skip container walks if no container holds AddDefaultCharset */
    int has_container_adc = 0;
    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if ((d->type == DIR_FILES && subtree_has_adc(d->data.files.children, 1)) ||
            (d->type == DIR_FILES_MATCH && subtree_has_adc(d->data.files_match.children, 1)) ||
            ((d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE) &&
             subtree_has_adc(d->data.if_block.children, 1))) {
            has_container_adc = 1;
            break;
        }
    }
    if (!has_container_adc)
        return 0;

    /* 2. Matching <Files> blocks */
    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (d->type == DIR_FILES && d->name && d->data.files.children && uri && uri_len > 0 &&
            subtree_has_adc(d->data.files.children, 1) &&
            htaccess_uri_matches_files_pattern(d->name, uri, uri_len)) {
            int rc = resolve_adc_children_depth(session, d->data.files.children, uri, uri_len,
                                                filename, 1, out_adc);
            if (rc < 0)
                return rc;
        }
    }

    /* 3. Matching <FilesMatch> blocks */
    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (d->type == DIR_FILES_MATCH && d->data.files_match.pattern &&
            d->data.files_match.children && filename && filename[0] &&
            subtree_has_adc(d->data.files_match.children, 1)) {
            int mrc = fm_regex_matches(d->data.files_match.pattern, filename);
            if (mrc < 0)
                return -1;
            if (mrc == 1) {
                int rc = resolve_adc_children_depth(session, d->data.files_match.children, uri,
                                                    uri_len, filename, 1, out_adc);
                if (rc < 0)
                    return rc;
            }
        }
    }

    /* 4. Matching <If>/<ElseIf>/<Else> chains */
    const htaccess_directive_t *scan = directives;
    while (scan) {
        if (scan->type == DIR_IF) {
            int chain_has_adc = 0;
            for (const htaccess_directive_t *b = scan; b; b = b->next) {
                if (b != scan && b->type != DIR_ELSEIF && b->type != DIR_ELSE)
                    break;
                if (subtree_has_adc(b->data.if_block.children, 1)) {
                    chain_has_adc = 1;
                    break;
                }
            }
            if (chain_has_adc) {
                const htaccess_directive_t *after = NULL;
                int eval_err = 0;
                const htaccess_directive_t *chosen =
                    select_req_if_branch(session, scan, &after, &eval_err);
                if (eval_err)
                    return -1;
                if (chosen && chosen->data.if_block.children) {
                    int rc = resolve_adc_children_depth(session, chosen->data.if_block.children,
                                                        uri, uri_len, filename, 1, out_adc);
                    if (rc < 0)
                        return rc;
                }
                scan = after;
            } else {
                scan = scan->next;
                while (scan && (scan->type == DIR_ELSEIF || scan->type == DIR_ELSE))
                    scan = scan->next;
            }
        } else {
            scan = scan->next;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/*  Security helpers: PHP extension, handler disable, symlinks, 404    */
/* ------------------------------------------------------------------ */

/**
 * Check if a URI slice (before '?') contains a PHP-executable extension in
 * any segment (case-insensitive): .php, .php3/.php4/.php5/.php7/.php8,
 * .phtml, .phar, .phps.
 */
LHT_INTERNAL int uri_has_php_extension(const char *uri, int uri_len)
{
    if (!uri || uri_len <= 0)
        return 0;
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    int plain_len = q ? (int)(q - uri) : uri_len;

    static const char *const exts[] = {".php",   ".php2", ".php3", ".php4", ".php5",
                                       ".php6",  ".php7", ".php8", ".pht",  ".phtm",
                                       ".phtml", ".phar", ".phps", NULL};

    int i = 0;
    while (i < plain_len) {
        while (i < plain_len && uri[i] == '/')
            i++;
        int start = i;
        while (i < plain_len && uri[i] != '/')
            i++;
        int seg_len = i - start;
        for (int e = 0; exts[e]; e++) {
            size_t elen = strlen(exts[e]);
            if (seg_len > 0 && (size_t)seg_len > elen &&
                strncasecmp(uri + start + (size_t)seg_len - elen, exts[e], elen) == 0)
                return 1;
        }
    }
    return 0;
}

static int handler_val_is_php(const char *val)
{
    if (!val || !val[0])
        return 0;
    return strcasestr(val, "php") != NULL || strcasestr(val, "lsapi") != NULL ||
           strcasestr(val, "fcgi") != NULL || strcasestr(val, "fastcgi") != NULL;
}

static int php_flag_val_is_off(const char *val)
{
    if (!val)
        return 0;
    while (*val == ' ' || *val == '\t' || *val == '"' || *val == '\'')
        val++;
    return strncasecmp(val, "off", 3) == 0 || val[0] == '0' || strncasecmp(val, "false", 5) == 0 ||
           strncasecmp(val, "no", 2) == 0;
}

static void scope_disables_php_accum(const htaccess_directive_t *list, const char *uri, int uri_len,
                                     int *engine_disabled, int *handler_disabled)
{
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (d->type == DIR_SET_HANDLER && d->value) {
            *handler_disabled = handler_val_is_php(d->value) ? 0 : 1;
        } else if (d->type == DIR_ADD_HANDLER && d->name && handler_val_is_php(d->name)) {
            *handler_disabled = 0;
        } else if (d->type == DIR_REMOVE_HANDLER && d->value) {
            const char *p = d->value;
            while (*p) {
                while (*p == ' ' || *p == '\t')
                    p++;
                if (!*p)
                    break;
                const char *ts = p;
                while (*p && *p != ' ' && *p != '\t')
                    p++;
                size_t tlen = (size_t)(p - ts);
                if (tlen > 0 && ts[0] == '.') {
                    ts++;
                    tlen--;
                }
                if ((tlen >= 3 && strncasecmp(ts, "php", 3) == 0) ||
                    (tlen == 5 && strncasecmp(ts, "phtml", 5) == 0) ||
                    (tlen == 4 && strncasecmp(ts, "phar", 4) == 0) ||
                    (tlen == 3 && strncasecmp(ts, "pht", 3) == 0) ||
                    (tlen == 4 && strncasecmp(ts, "phtm", 4) == 0)) {
                    *handler_disabled = 1;
                    break;
                }
            }
        } else if ((d->type == DIR_PHP_FLAG || d->type == DIR_PHP_ADMIN_FLAG) && d->name &&
                   d->value && strcasecmp(d->name, "engine") == 0) {
            *engine_disabled = php_flag_val_is_off(d->value) ? 1 : 0;
        } else if (d->type == DIR_FILES && d->name &&
                   htaccess_uri_matches_files_pattern(d->name, uri, uri_len)) {
            scope_disables_php_accum(d->data.files.children, uri, uri_len, engine_disabled,
                                     handler_disabled);
        } else if (d->type == DIR_FILES_MATCH && d->data.files_match.pattern) {
            int fm_rc = uri_matches_filesmatch_pattern(d->data.files_match.pattern, uri, uri_len);
            if (fm_rc < 0) {
                /* Fail closed if regex match errors/hits limit on a <FilesMatch> container */
                *handler_disabled = 1;
            } else if (fm_rc == 1) {
                scope_disables_php_accum(d->data.files_match.children, uri, uri_len,
                                         engine_disabled, handler_disabled);
            }
        }
    }
}

/**
 * Check if a directive list disables PHP execution via SetHandler none /
 * SetHandler default-handler / non-PHP SetHandler (e.g. Drupal SA-2006-006
 * `SetHandler Drupal_Security_Do_Not_Remove_See_SA_2006_006`),
 * RemoveHandler .php*, or php_flag engine off/0.
 * Tracks engine restrictions independently from handler overrides so a PHP
 * SetHandler never clears an active `php_flag engine off`.
 */
LHT_INTERNAL int scope_disables_php(const htaccess_directive_t *list, const char *uri, int uri_len)
{
    int engine_disabled = 0;
    int handler_disabled = 0;
    scope_disables_php_accum(list, uri, uri_len, &engine_disabled, &handler_disabled);
    return (engine_disabled || handler_disabled) ? 1 : 0;
}

/**
 * Runtime check for Options -FollowSymLinks: returns 1 if the requested path
 * (or any intermediate path component inside doc_root) is a symbolic link.
 */
LHT_INTERNAL int request_path_uses_symlink(const char *doc_root, int doc_root_len, const char *uri,
                                           int uri_len)
{
    if (!doc_root || doc_root_len <= 0 || !uri || uri_len <= 0)
        return 0;

    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    int plain_len = q ? (int)(q - uri) : uri_len;

    int dr_len = doc_root_len;
    while (dr_len > 1 && doc_root[dr_len - 1] == '/')
        dr_len--;

    char probe[PATH_MAX];
    if (dr_len >= (int)sizeof(probe) - 2)
        return 1; /* fail closed on oversized doc_root */
    memcpy(probe, doc_root, (size_t)dr_len);
    size_t pos = (size_t)dr_len;
    probe[pos] = '\0';

    int i = 0;
    while (i < plain_len) {
        while (i < plain_len && uri[i] == '/')
            i++;
        int start = i;
        while (i < plain_len && uri[i] != '/')
            i++;
        int seg_len = i - start;
        if (seg_len <= 0)
            continue;
        if (pos + 1 + (size_t)seg_len >= sizeof(probe))
            return 1; /* fail closed on oversized path */
        probe[pos++] = '/';
        memcpy(probe + pos, uri + start, (size_t)seg_len);
        pos += (size_t)seg_len;
        probe[pos] = '\0';

        struct stat st;
        if (lstat(probe, &st) == 0) {
            if (S_ISLNK(st.st_mode))
                return 1;
        } else if (errno != ENOENT && errno != ENOTDIR) {
            return 1; /* Fail closed on EACCES, ELOOP, ENAMETOOLONG, etc. (R-01) */
        }
    }
    return 0;
}

/**
 * Safely read a static local ErrorDocument inside doc_root without following
 * symlinks, blocking FIFOs/devices (O_NONBLOCK + fstat S_ISREG), and verifying
 * via /proc/self/fd that the opened descriptor stayed inside realpath(doc_root).
 * Returns number of bytes read (>0), or -1 on rejection/error.
 */
LHT_INTERNAL ssize_t read_confined_static_errordoc(const char *doc_root, int doc_root_len,
                                                   const char *val, char *buf, size_t cap)
{
    if (!doc_root || doc_root_len <= 0 || !val || val[0] != '/' || !buf || cap == 0)
        return -1;
    if (strchr(val, '\r') || strchr(val, '\n'))
        return -1;
    const char *vq = strchr(val, '?');
    size_t vplen = vq ? (size_t)(vq - val) : strlen(val);
    if (vplen == 0 || memmem(val, vplen, "..", 2) != NULL)
        return -1;

    struct {
        char dr_nul[PATH_MAX];
        char real_root[PATH_MAX];
        char cand[PATH_MAX];
        char opened[PATH_MAX];
    } *esc = malloc(sizeof(*esc));
    if (!esc)
        return -1;

    if (doc_root_len >= (int)sizeof(esc->dr_nul)) {
        free(esc);
        return -1;
    }
    memcpy(esc->dr_nul, doc_root, (size_t)doc_root_len);
    esc->dr_nul[doc_root_len] = '\0';

    if (!realpath(esc->dr_nul, esc->real_root)) {
        free(esc);
        return -1;
    }
    size_t rr_len = strlen(esc->real_root);
    while (rr_len > 1 && esc->real_root[rr_len - 1] == '/')
        esc->real_root[--rr_len] = '\0';

    int n = snprintf(esc->cand, sizeof(esc->cand), "%s%.*s", esc->real_root, (int)vplen, val);
    if (n <= 0 || (size_t)n >= sizeof(esc->cand)) {
        free(esc);
        return -1;
    }

    int fd = open(esc->cand, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        free(esc);
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        free(esc);
        return -1;
    }

    char fdlink[64];
    snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", fd);
    ssize_t rl = readlink(fdlink, esc->opened, sizeof(esc->opened) - 1);
    if (rl < 0) {
        close(fd);
        free(esc);
        return -1;
    }
    esc->opened[rl] = '\0';
    if (strncmp(esc->opened, esc->real_root, rr_len) != 0 ||
        (rr_len > 1 && esc->opened[rr_len] != '/' && esc->opened[rr_len] != '\0')) {
        close(fd);
        free(esc);
        return -1;
    }
    free(esc);

    ssize_t total = 0;
    while ((size_t)total < cap) {
        ssize_t r = read(fd, buf + total, cap - (size_t)total);
        if (r < 0) {
            close(fd);
            return -1;
        }
        if (r == 0)
            break;
        total += r;
    }
    close(fd);
    return total > 0 ? total : -1;
}

LHT_INTERNAL int errordoc_is_dynamic_or_sensitive(const char *val)
{
    if (!val)
        return 1;
    int vlen = (int)strlen(val);
    if (uri_has_dot_ht_segment(val, vlen) || uri_has_php_extension(val, vlen))
        return 1;
    /* Also never raw-read .inc, .env, .ini, .cgi, .pl, .py, .sh */
    const char *q = strchr(val, '?');
    size_t plen = q ? (size_t)(q - val) : (size_t)vlen;
    static const char *const blocked[] = {".inc", ".env", ".ini", ".cgi", ".pl",
                                          ".py",  ".sh",  ".sql", ".bak", NULL};
    for (int i = 0; blocked[i]; i++) {
        size_t blen = strlen(blocked[i]);
        if (plen >= blen && strncasecmp(val + plen - blen, blocked[i], blen) == 0)
            return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */

/**
 * on_uri_map — called at LSI_HKPT_RECV_REQ_HEADER.
 *
 * Flow:
 * 1. Get doc_root and request URI
 * 2. Build target directory (strip filename from URI)
 * 3. Call DirWalker to collect merged directives
 * 4. Execute request-phase directives in order:
 *    a. Access control — return immediately on deny
 *    b. Redirects — return immediately on match
 *    c. PHP configuration
 *    d. Environment variables
 *    e. Brute force protection
 * 5. Free directives and return
 */
static int str_refs_rewrite_env(const char *s, const char *vname)
{
    if (!s || !vname || !vname[0])
        return 0;
    size_t vlen = strlen(vname);
    for (const char *p = s; *p; p++) {
        if (p[0] == '%' && p[1] == '{') {
            const char *end = strchr(p + 2, '}');
            if (!end)
                break;
            const char *ref = p + 2;
            size_t rlen = (size_t)(end - ref);
            if ((rlen > 4 && strncasecmp(ref, "ENV:", 4) == 0 && rlen - 4 == vlen &&
                 strncasecmp(ref + 4, vname, vlen) == 0) ||
                (rlen == vlen && strncasecmp(ref, vname, vlen) == 0)) {
                return 1;
            }
            p = end;
        }
    }
    return 0;
}

static int str_refs_rewrite_hdr(const char *s, const char *hname)
{
    if (!s || !hname || !hname[0])
        return 0;
    size_t hlen = strlen(hname);
    for (const char *p = s; *p; p++) {
        if (p[0] == '%' && p[1] == '{') {
            const char *end = strchr(p + 2, '}');
            if (!end)
                break;
            const char *ref = p + 2;
            size_t rlen = (size_t)(end - ref);
            if (rlen > 5 && strncasecmp(ref, "HTTP:", 5) == 0 && rlen - 5 == hlen &&
                strncasecmp(ref + 5, hname, hlen) == 0) {
                return 1;
            }
            if ((strcasecmp(hname, "Host") == 0 &&
                 ((rlen == 9 && strncasecmp(ref, "HTTP_HOST", 9) == 0) ||
                  (rlen == 11 && strncasecmp(ref, "SERVER_NAME", 11) == 0))) ||
                (strcasecmp(hname, "User-Agent") == 0 && rlen == 15 &&
                 strncasecmp(ref, "HTTP_USER_AGENT", 15) == 0) ||
                (strcasecmp(hname, "Referer") == 0 && rlen == 12 &&
                 strncasecmp(ref, "HTTP_REFERER", 12) == 0) ||
                (strcasecmp(hname, "Cookie") == 0 && rlen == 11 &&
                 strncasecmp(ref, "HTTP_COOKIE", 11) == 0) ||
                (strcasecmp(hname, "Accept") == 0 && rlen == 11 &&
                 strncasecmp(ref, "HTTP_ACCEPT", 11) == 0) ||
                (strcasecmp(hname, "Accept-Encoding") == 0 && rlen == 20 &&
                 strncasecmp(ref, "HTTP_ACCEPT_ENCODING", 20) == 0) ||
                (strcasecmp(hname, "Accept-Language") == 0 && rlen == 20 &&
                 strncasecmp(ref, "HTTP_ACCEPT_LANGUAGE", 20) == 0) ||
                (strcasecmp(hname, "Forwarded") == 0 && rlen == 14 &&
                 strncasecmp(ref, "HTTP_FORWARDED", 14) == 0) ||
                (strcasecmp(hname, "X-Forwarded-For") == 0 && rlen == 20 &&
                 strncasecmp(ref, "HTTP_X_FORWARDED_FOR", 20) == 0) ||
                (strcasecmp(hname, "Authorization") == 0 && rlen == 18 &&
                 strncasecmp(ref, "HTTP_AUTHORIZATION", 18) == 0)) {
                return 1;
            }
            p = end;
        }
    }
    return 0;
}

static int is_req_header_directive_type(directive_type_t t)
{
    return t == DIR_REQUEST_HEADER_SET || t == DIR_REQUEST_HEADER_UNSET;
}

static int is_cache_or_esi_policy_directive(const htaccess_directive_t *d)
{
    if (!d)
        return 0;
    switch (d->type) {
    case DIR_CACHE_ENABLE:
    case DIR_CACHE_DISABLE:
    case DIR_CACHE_MAX_EXPIRE:
    case DIR_CACHE_DEFAULT_EXPIRE:
    case DIR_CACHE_LOOKUP:
    case DIR_ESI_ENABLE:
    case DIR_ESI_REQUIRE_RESPONSE_HEADER:
    case DIR_ESI_INCLUDE_ALLOW_PREFIX:
        return 1;
    default:
        return (htaccess_is_header_directive(d->type) &&
                cache_bridge_is_cache_header_name(d->name));
    }
}

static int subtree_has_cache_or_veto_directive(const htaccess_directive_t *list, int depth)
{
    if (!list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (is_cache_or_esi_policy_directive(d))
            return 1;
        if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && subtree_has_cache_or_veto_directive(d->data.ifmodule.children, depth + 1))
                return 1;
        } else if (d->type == DIR_FILES &&
                   subtree_has_cache_or_veto_directive(d->data.files.children, depth + 1)) {
            return 1;
        } else if (d->type == DIR_FILES_MATCH &&
                   subtree_has_cache_or_veto_directive(d->data.files_match.children, depth + 1)) {
            return 1;
        } else if ((d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE) &&
                   subtree_has_cache_or_veto_directive(d->data.if_block.children, depth + 1)) {
            return 1;
        }
    }
    return 0;
}

LHT_INTERNAL int subtree_has_esi_directive(const htaccess_directive_t *list, int depth)
{
    if (!list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (d->type == DIR_ESI_ENABLE && d->value && strcasecmp(d->value, "on") == 0)
            return 1;
        if (d->type == DIR_CACHE_ENABLE && d->value &&
            cache_bridge_value_has_esi_on(d->value, strlen(d->value))) {
            return 1;
        }
        if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && subtree_has_esi_directive(d->data.ifmodule.children, depth + 1))
                return 1;
        } else if (d->type == DIR_FILES &&
                   subtree_has_esi_directive(d->data.files.children, depth + 1)) {
            return 1;
        } else if (d->type == DIR_FILES_MATCH &&
                   subtree_has_esi_directive(d->data.files_match.children, depth + 1)) {
            return 1;
        } else if ((d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE) &&
                   subtree_has_esi_directive(d->data.if_block.children, depth + 1)) {
            return 1;
        }
    }
    return 0;
}

static int str_refs_uri_var(const char *s)
{
    static const char *const uri_vars[] = {"REQUEST_URI", "QUERY_STRING", "THE_REQUEST",
                                           "REQUEST_FILENAME", "SCRIPT_FILENAME"};
    for (size_t i = 0; i < sizeof(uri_vars) / sizeof(uri_vars[0]); i++) {
        if (str_refs_rewrite_env(s, uri_vars[i]))
            return 1;
    }
    return 0;
}

static int expr_refs_mutation(const expr_node_t *node, const char *name, int is_header,
                              int check_uri_vars, int depth)
{
    if (!node || depth > 64)
        return 0;
    if (node->type == NODE_VAR && node->str_val) {
        if (name && (is_header ? str_refs_rewrite_hdr(node->str_val, name)
                               : str_refs_rewrite_env(node->str_val, name))) {
            return 1;
        }
        if (check_uri_vars && str_refs_uri_var(node->str_val))
            return 1;
    }
    return expr_refs_mutation(node->left, name, is_header, check_uri_vars, depth + 1) ||
           expr_refs_mutation(node->right, name, is_header, check_uri_vars, depth + 1);
}

static int if_chain_cache_depends_on(const htaccess_directive_t *if_head, const char *name,
                                     int is_header, int check_uri_vars, int depth)
{
    int chain_affects_cache = 0;
    for (const htaccess_directive_t *b = if_head;
         b && (b == if_head || b->type == DIR_ELSEIF || b->type == DIR_ELSE); b = b->next) {
        if (subtree_has_cache_or_veto_directive(b->data.if_block.children, depth + 1)) {
            chain_affects_cache = 1;
            break;
        }
    }
    if (!chain_affects_cache)
        return 0;

    for (const htaccess_directive_t *b = if_head;
         b && (b == if_head || b->type == DIR_ELSEIF || b->type == DIR_ELSE); b = b->next) {
        if (b->type != DIR_IF && b->type != DIR_ELSEIF)
            continue;
        if (expr_refs_mutation(b->data.if_block.condition, name, is_header, check_uri_vars, 0))
            return 1;
    }
    return 0;
}

static int rw_rule_can_route_internally(const htaccess_directive_t *d)
{
    if (!d || d->type != DIR_REWRITE_RULE || !d->value)
        return 0;
    if (strcmp(d->value, "-") == 0 || strncasecmp(d->value, "http://", 7) == 0 ||
        strncasecmp(d->value, "https://", 8) == 0) {
        return 0;
    }
    return 1;
}

LHT_INTERNAL int directives_depend_on_mutation(const htaccess_directive_t *list, const char *name,
                                               int is_header, int has_cache_rw, int check_uri_vars,
                                               int depth)
{
    if (!list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = list; d;) {
        if (d->type == DIR_REWRITE_RULE && (has_cache_rw || rw_rule_can_route_internally(d)) &&
            name) {
            const char *targets[2] = {d->value, d->data.rewrite_rule.flags_raw};
            for (int ti = 0; ti < 2; ti++) {
                if (is_header ? str_refs_rewrite_hdr(targets[ti], name)
                              : str_refs_rewrite_env(targets[ti], name)) {
                    return 1;
                }
            }
            for (const htaccess_directive_t *c = d->data.rewrite_rule.conditions; c; c = c->next) {
                if (is_header ? str_refs_rewrite_hdr(c->name, name)
                              : str_refs_rewrite_env(c->name, name)) {
                    return 1;
                }
            }
            d = d->next;
        } else if (d->type == DIR_IF) {
            if (if_chain_cache_depends_on(d, name, is_header, check_uri_vars, depth))
                return 1;
            const htaccess_directive_t *b = d;
            do {
                if (directives_depend_on_mutation(b->data.if_block.children, name, is_header,
                                                  has_cache_rw, check_uri_vars, depth + 1)) {
                    return 1;
                }
                b = b->next;
            } while (b && (b->type == DIR_ELSEIF || b->type == DIR_ELSE));
            d = b;
        } else if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && directives_depend_on_mutation(d->data.ifmodule.children, name, is_header,
                                                      has_cache_rw, check_uri_vars, depth + 1)) {
                return 1;
            }
            d = d->next;
        } else if (d->type == DIR_FILES) {
            if (check_uri_vars &&
                subtree_has_cache_or_veto_directive(d->data.files.children, depth + 1)) {
                return 1;
            }
            if (directives_depend_on_mutation(d->data.files.children, name, is_header, has_cache_rw,
                                              check_uri_vars, depth + 1)) {
                return 1;
            }
            d = d->next;
        } else if (d->type == DIR_FILES_MATCH) {
            if (check_uri_vars &&
                subtree_has_cache_or_veto_directive(d->data.files_match.children, depth + 1)) {
                return 1;
            }
            if (directives_depend_on_mutation(d->data.files_match.children, name, is_header,
                                              has_cache_rw, check_uri_vars, depth + 1)) {
                return 1;
            }
            d = d->next;
        } else if (d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) {
            if (directives_depend_on_mutation(d->data.limit.children, name, is_header, has_cache_rw,
                                              check_uri_vars, depth + 1)) {
                return 1;
            }
            d = d->next;
        } else {
            d = d->next;
        }
    }
    return 0;
}

static const char *const LHT_COMMON_INDEX_FILES[5] = {"index.php", "index.html", "index.htm",
                                                      "default.html", "default.htm"};

LHT_INTERNAL int uri_filename_is_common_index(const char *uri, int uri_len)
{
    if (!uri || uri_len <= 0)
        return 0;
    const char *fname = htaccess_extract_filename(uri, uri_len);
    if (!fname || !fname[0])
        return 0;
    for (int i = 0; i < 5; i++) {
        if (strcmp(fname, LHT_COMMON_INDEX_FILES[i]) == 0)
            return 1;
    }
    return 0;
}

LHT_INTERNAL int dirs_has_directory_index(const htaccess_directive_t *list, int depth)
{
    if (!list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (d->type == DIR_DIRECTORY_INDEX)
            return 1;
        if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && dirs_has_directory_index(d->data.ifmodule.children, depth + 1))
                return 1;
        } else if ((d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE) &&
                   dirs_has_directory_index(d->data.if_block.children, depth + 1)) {
            return 1;
        }
    }
    return 0;
}

/* Collect existing direct regular (non-symlink) standard index filenames inside
 * target_dir. Returns 1 when target_dir itself is not a symlink, no candidate
 * index file is a symlink or hit an unexpected lstat() error, and at least one
 * regular common index file exists directly inside target_dir; otherwise 0. */
static int dir_collect_local_common_indexes(lsi_session_t *session, const char *target_dir,
                                            const char *out_names[5], int *out_count)
{
    if (out_count)
        *out_count = 0;
    if (!session || !target_dir || !target_dir[0])
        return 0;

    struct stat dst;
    if (lstat(target_dir, &dst) == 0) {
        if (S_ISLNK(dst.st_mode) || !S_ISDIR(dst.st_mode))
            return 0;
    } else if (errno != ENOENT && errno != ENOTDIR) {
        return 0;
    }

    size_t dlen = strlen(target_dir);
    int need_slash = (dlen > 0 && target_dir[dlen - 1] != '/') ? 1 : 0;
    /* Longest candidate is "default.html" (12 bytes) + '/' + NUL = 14 bytes. */
    size_t need_cap = dlen + (size_t)need_slash + 16;
    if (need_cap > PATH_MAX)
        return 0;

    char stack_buf[512];
    char *path = stack_buf;
    if (need_cap > sizeof(stack_buf)) {
        path = (char *)malloc(need_cap);
        if (!path)
            return 0;
    }

    int count = 0;
    int safe = 1;

    for (int i = 0; i < 5; i++) {
        size_t clen = strlen(LHT_COMMON_INDEX_FILES[i]);
        memcpy(path, target_dir, dlen);
        if (need_slash)
            path[dlen] = '/';
        memcpy(path + dlen + (size_t)need_slash, LHT_COMMON_INDEX_FILES[i], clen + 1);

        struct stat st;
        if (lstat(path, &st) == 0) {
            if (S_ISLNK(st.st_mode)) {
                safe = 0; /* Fail closed when any candidate index is a symlink */
                break;
            }
            if (S_ISREG(st.st_mode)) {
                if (out_names)
                    out_names[count] = LHT_COMMON_INDEX_FILES[i];
                count++;
            }
        } else if (errno == ENOENT || errno == ENOTDIR) {
            /* Support pure-virtual mock tests where add_existing_file() is used without disk file.
             * On a real filesystem stat() also returns ENOENT so this never false-positives. */
            if (lsi_session_file_exists(session, path)) {
                if (out_names)
                    out_names[count] = LHT_COMMON_INDEX_FILES[i];
                count++;
            }
        } else {
            safe = 0; /* Unexpected lstat error (EACCES, ELOOP, etc.) -> fail closed */
            break;
        }
    }

    if (path != stack_buf)
        free(path);

    if (!safe || count == 0)
        return 0;
    if (out_count)
        *out_count = count;
    return 1;
}

LHT_INTERNAL int dir_has_safe_local_index(lsi_session_t *session, const char *target_dir)
{
    int count = 0;
    return dir_collect_local_common_indexes(session, target_dir, NULL, &count);
}

LHT_INTERNAL int dir_has_safe_static_local_index(lsi_session_t *session, const char *target_dir)
{
    const char *names[5] = {NULL};
    int count = 0;
    if (!dir_collect_local_common_indexes(session, target_dir, names, &count))
        return 0;
    for (int i = 0; i < count; i++) {
        if (names[i] && !uri_has_php_extension(names[i], (int)strlen(names[i])))
            return 1;
    }
    return 0;
}

/* Returns 1 when an unresolved directory scope contains any directive whose
 * security, header, env, or cache behavior depends on the vhost-selected index
 * filename resolved later in OLS HSPS_FILE_MAP (`processFileMap()`). On an
 * LSCache hit (`mod_cache` at URI_MAP -10), OLS registers `HT_MODULE` and skips
 * `processFileMap()`, so early cache lookup must be vetoed whenever a rule can
 * actually affect the resolved index target. When direct regular local index
 * files exist in target_dir, <Files>/<FilesMatch>, Options -Indexes, and
 * BotChallengePreset are evaluated against those actual candidate index names
 * instead of blindly vetoing unrelated rules like <FilesMatch "wp-config\.php">. */
static int dirs_depend_on_index_file_ex(const htaccess_directive_t *list,
                                        const char *const *idx_names, int idx_count,
                                        int has_safe_local_index, int depth)
{
    if (!list || depth > 32)
        return 0;
    if (depth == 0 && scope_disables_php(list, "/index.php", 10))
        return 1;
    for (const htaccess_directive_t *d = list; d;) {
        switch (d->type) {
        case DIR_FILES:
            if (d->data.files.children) {
                if (!has_safe_local_index || !d->name)
                    return 1;
                for (int i = 0; i < idx_count; i++) {
                    if (fnmatch(d->name, idx_names[i], 0) != FNM_NOMATCH)
                        return 1;
                }
            }
            d = d->next;
            break;
        case DIR_FILES_MATCH:
            if (d->data.files_match.children) {
                if (!has_safe_local_index || !d->data.files_match.pattern)
                    return 1;
                for (int i = 0; i < idx_count; i++) {
                    if (fm_regex_matches(d->data.files_match.pattern, idx_names[i]) != 0)
                        return 1;
                }
            }
            d = d->next;
            break;
        case DIR_IF: {
            const htaccess_directive_t *b = d;
            do {
                if ((b->type == DIR_IF || b->type == DIR_ELSEIF) &&
                    expr_refs_mutation(b->data.if_block.condition, NULL, 0, 1, 0)) {
                    return 1;
                }
                if (dirs_depend_on_index_file_ex(b->data.if_block.children, idx_names, idx_count,
                                                 has_safe_local_index, depth + 1)) {
                    return 1;
                }
                b = b->next;
            } while (b && (b->type == DIR_ELSEIF || b->type == DIR_ELSE));
            d = b;
            break;
        }
        case DIR_IFMODULE: {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && dirs_depend_on_index_file_ex(d->data.ifmodule.children, idx_names,
                                                     idx_count, has_safe_local_index, depth + 1)) {
                return 1;
            }
            d = d->next;
            break;
        }
        case DIR_SETENVIF:
        case DIR_SETENVIF_NOCASE:
            if (d->name && strcasecmp(d->name, "Request_URI") == 0)
                return 1;
            d = d->next;
            break;
        case DIR_BOT_CHALLENGE_PRESET:
            /* ai-bots matches User-Agent only (independent of index filename);
             * wp-login targets wp-login.php / xmlrpc.php (never standard index.*). */
            if (d->value && strcasecmp(d->value, "ai-bots") == 0) {
                d = d->next;
                break;
            }
            if (has_safe_local_index && d->value && strcasecmp(d->value, "wp-login") == 0) {
                d = d->next;
                break;
            }
            return 1;
        case DIR_REDIRECT:
        case DIR_REDIRECT_MATCH:
        case DIR_BRUTE_FORCE_PROTECT_PATH:
        case DIR_BOT_CHALLENGE_IF:
        case DIR_ALTCHA_IF:
            return 1;
        case DIR_OPTIONS:
            if (d->data.options.follow_symlinks < 0)
                return 1;
            if (d->data.options.indexes < 0 && !has_safe_local_index)
                return 1;
            d = d->next;
            break;
        default:
            d = d->next;
            break;
        }
    }
    return 0;
}

LHT_INTERNAL int dirs_depend_on_index_file(const htaccess_directive_t *list, int depth)
{
    return dirs_depend_on_index_file_ex(list, NULL, 0, 0, depth);
}

LHT_INTERNAL int dir_unresolved_index_needs_cache_veto(lsi_session_t *session,
                                                       const char *target_dir, const char *uri,
                                                       int uri_len,
                                                       const htaccess_directive_t *directives)
{
    if (uri && uri_len > 0 && mem_find_ci(uri, uri_len, "/wp-content/uploads") != NULL)
        return 1;
    if (directives_depend_on_mutation(directives, NULL, 0, 0, 1, 0))
        return 1;

    const char *idx_names[5] = {NULL};
    int idx_count = 0;
    /* If .htaccess declares any DirectoryIndex directive (e.g. `DirectoryIndex disabled`
     * or a custom index that did not match in early_predict_non_rewrite_uri), stay
     * conservative and do not assume a standard local index file will be served. */
    int has_safe_local =
        dirs_has_directory_index(directives, 0)
            ? 0
            : dir_collect_local_common_indexes(session, target_dir, idx_names, &idx_count);

    if (dirs_depend_on_index_file_ex(directives, idx_names, idx_count, has_safe_local, 0))
        return 1;
    if (!has_safe_local && dir_has_descendant_htaccess(target_dir))
        return 1;
    return 0;
}

static int rewrite_rule_sets_ambiguous_env(const htaccess_directive_t *all_root,
                                           const htaccess_directive_t *d, int has_cache_rw)
{
    const char *fr = (d && d->type == DIR_REWRITE_RULE) ? d->data.rewrite_rule.flags_raw : NULL;
    if (!fr || fr[0] != '[')
        return 0;
    size_t n = strlen(fr);
    if (n < 2 || fr[n - 1] != ']' || n - 2 >= 512)
        return 1;
    char tmp[512];
    memcpy(tmp, fr + 1, n - 2);
    tmp[n - 2] = '\0';
    char *cursor = tmp;
    for (char *tok = htaccess_rw_next_flag_token(&cursor); tok;
         tok = htaccess_rw_next_flag_token(&cursor)) {
        while (*tok == ' ' || *tok == '\t')
            tok++;
        size_t tlen = strlen(tok);
        while (tlen > 0 && (tok[tlen - 1] == ' ' || tok[tlen - 1] == '\t'))
            tok[--tlen] = '\0';
        htaccess_rw_strip_quotes_inplace(tok);
        if (strncasecmp(tok, "E=", 2) != 0 && strncasecmp(tok, "env=", 4) != 0)
            continue;
        char *spec = (tok[1] == '=') ? (tok + 2) : (tok + 4);
        htaccess_rw_strip_quotes_inplace(spec);
        if (spec[0] == '!')
            spec++;
        char *colon = strchr(spec, ':');
        if (colon)
            *colon = '\0';
        if (!spec[0])
            continue;
        if (!cache_bridge_env_is_cache_control(spec) && !cache_bridge_env_is_cache_key(spec) &&
            directives_depend_on_mutation(all_root, spec, 0, has_cache_rw, 0, 0)) {
            return 1;
        }
    }
    return 0;
}

static int scan_ambiguous_early_cache_list(const htaccess_directive_t *all_root,
                                           const htaccess_directive_t *list, int has_cache_rw,
                                           int depth)
{
    if (!list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && scan_ambiguous_early_cache_list(all_root, d->data.ifmodule.children,
                                                        has_cache_rw, depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_FILES) {
            if (scan_ambiguous_early_cache_list(all_root, d->data.files.children, has_cache_rw,
                                                depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_FILES_MATCH) {
            if (scan_ambiguous_early_cache_list(all_root, d->data.files_match.children,
                                                has_cache_rw, depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE) {
            if (scan_ambiguous_early_cache_list(all_root, d->data.if_block.children, has_cache_rw,
                                                depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) {
            if (scan_ambiguous_early_cache_list(all_root, d->data.limit.children, has_cache_rw,
                                                depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_SETENVIF || d->type == DIR_SETENVIF_NOCASE ||
                   d->type == DIR_BROWSER_MATCH || d->type == DIR_SETENV) {
            const char *vname = (d->name && d->name[0] == '!') ? (d->name + 1) : d->name;
            if (cache_bridge_env_is_cache_control(vname) || cache_bridge_env_is_cache_key(vname))
                return 1;
            if (directives_depend_on_mutation(all_root, vname, 0, has_cache_rw, 0, 0))
                return 1;
        } else if (is_req_header_directive_type(d->type) &&
                   directives_depend_on_mutation(all_root, d->name, 1, has_cache_rw, 0, 0)) {
            return 1;
        } else if (d->type == DIR_REWRITE_RULE) {
            if (rewrite_rule_sets_ambiguous_env(all_root, d, has_cache_rw))
                return 1;
            if (rw_rule_can_route_internally(d) &&
                directives_depend_on_mutation(all_root, NULL, 0, 0, 1, 0)) {
                return 1;
            }
        } else if (((d->type == DIR_FALLBACK_RESOURCE && d->value &&
                     strcasecmp(d->value, "disabled") != 0) ||
                    d->type == DIR_DIRECTORY_INDEX ||
                    (d->type == DIR_ERROR_DOCUMENT && d->data.error_doc.error_code == 404 &&
                     d->value && d->value[0] == '/')) &&
                   directives_depend_on_mutation(all_root, NULL, 0, 0, 1, 0)) {
            return 1;
        }
    }
    return 0;
}

LHT_INTERNAL int dirs_have_ambiguous_early_cache(const htaccess_directive_t *directives)
{
    int has_active_rw = htaccess_dirs_have_cache_rewrite_rules(directives) ||
                        htaccess_dirs_have_active_rewrite_rules(directives);
    return scan_ambiguous_early_cache_list(directives, directives, has_active_rw, 0);
}

LHT_INTERNAL int dirs_if_cache_depends_on_uri_vars(const htaccess_directive_t *list, int depth)
{
    if (!list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = list; d;) {
        if (d->type == DIR_IF) {
            if (if_chain_cache_depends_on(d, NULL, 0, 1, depth))
                return 1;
            const htaccess_directive_t *b = d;
            do {
                if (dirs_if_cache_depends_on_uri_vars(b->data.if_block.children, depth + 1))
                    return 1;
                b = b->next;
            } while (b && (b->type == DIR_ELSEIF || b->type == DIR_ELSE));
            d = b;
        } else if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && dirs_if_cache_depends_on_uri_vars(d->data.ifmodule.children, depth + 1))
                return 1;
            d = d->next;
        } else if (d->type == DIR_FILES) {
            if (dirs_if_cache_depends_on_uri_vars(d->data.files.children, depth + 1))
                return 1;
            d = d->next;
        } else if (d->type == DIR_FILES_MATCH) {
            if (dirs_if_cache_depends_on_uri_vars(d->data.files_match.children, depth + 1))
                return 1;
            d = d->next;
        } else if (d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) {
            if (dirs_if_cache_depends_on_uri_vars(d->data.limit.children, depth + 1))
                return 1;
            d = d->next;
        } else {
            d = d->next;
        }
    }
    return 0;
}

static int scan_cross_scope_mutations(const htaccess_directive_t *target_root,
                                      const htaccess_directive_t *src_list, int target_has_rw,
                                      int depth)
{
    if (!target_root || !src_list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = src_list; d; d = d->next) {
        if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && scan_cross_scope_mutations(target_root, d->data.ifmodule.children,
                                                   target_has_rw, depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_FILES) {
            if (scan_cross_scope_mutations(target_root, d->data.files.children, target_has_rw,
                                           depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_FILES_MATCH) {
            if (scan_cross_scope_mutations(target_root, d->data.files_match.children, target_has_rw,
                                           depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE) {
            if (scan_cross_scope_mutations(target_root, d->data.if_block.children, target_has_rw,
                                           depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) {
            if (scan_cross_scope_mutations(target_root, d->data.limit.children, target_has_rw,
                                           depth + 1)) {
                return 1;
            }
        } else if (d->type == DIR_SETENVIF || d->type == DIR_SETENVIF_NOCASE ||
                   d->type == DIR_BROWSER_MATCH || d->type == DIR_SETENV) {
            const char *vname = (d->name && d->name[0] == '!') ? (d->name + 1) : d->name;
            if (directives_depend_on_mutation(target_root, vname, 0, target_has_rw, 0, 0))
                return 1;
        } else if (is_req_header_directive_type(d->type) &&
                   directives_depend_on_mutation(target_root, d->name, 1, target_has_rw, 0, 0)) {
            return 1;
        } else if (d->type == DIR_REWRITE_RULE &&
                   rewrite_rule_sets_ambiguous_env(target_root, d, target_has_rw)) {
            return 1;
        }
    }
    return 0;
}

LHT_INTERNAL int dirs_mutations_affect_target(const htaccess_directive_t *src_dirs,
                                              const htaccess_directive_t *target_dirs)
{
    if (!src_dirs || !target_dirs)
        return 0;
    int target_has_rw = htaccess_dirs_have_cache_rewrite_rules(target_dirs) ||
                        htaccess_dirs_have_active_rewrite_rules(target_dirs);
    return scan_cross_scope_mutations(target_dirs, src_dirs, target_has_rw, 0);
}

LHT_INTERNAL int dirs_have_any_env_or_hdr_mutation(const htaccess_directive_t *list, int depth)
{
    if (!list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if (d->type == DIR_SETENVIF || d->type == DIR_SETENVIF_NOCASE ||
            d->type == DIR_BROWSER_MATCH || d->type == DIR_SETENV ||
            is_req_header_directive_type(d->type)) {
            return 1;
        }
        if (d->type == DIR_REWRITE_RULE && d->data.rewrite_rule.flags_raw &&
            (strcasestr(d->data.rewrite_rule.flags_raw, "E=") != NULL ||
             strcasestr(d->data.rewrite_rule.flags_raw, "env=") != NULL)) {
            return 1;
        }
        if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && dirs_have_any_env_or_hdr_mutation(d->data.ifmodule.children, depth + 1))
                return 1;
        } else if (d->type == DIR_FILES &&
                   dirs_have_any_env_or_hdr_mutation(d->data.files.children, depth + 1)) {
            return 1;
        } else if (d->type == DIR_FILES_MATCH &&
                   dirs_have_any_env_or_hdr_mutation(d->data.files_match.children, depth + 1)) {
            return 1;
        } else if ((d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE) &&
                   dirs_have_any_env_or_hdr_mutation(d->data.if_block.children, depth + 1)) {
            return 1;
        } else if ((d->type == DIR_LIMIT || d->type == DIR_LIMIT_EXCEPT) &&
                   dirs_have_any_env_or_hdr_mutation(d->data.limit.children, depth + 1)) {
            return 1;
        }
    }
    return 0;
}

LHT_INTERNAL int dirs_have_if_cache_policy(const htaccess_directive_t *list, int depth)
{
    if (!list || depth > 32)
        return 0;
    for (const htaccess_directive_t *d = list; d; d = d->next) {
        if ((d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE) &&
            subtree_has_cache_or_veto_directive(d->data.if_block.children, depth + 1)) {
            return 1;
        }
        if (d->type == DIR_IFMODULE) {
            int present = htaccess_ifmodule_is_supported(d->name);
            int cond = d->data.ifmodule.negated ? !present : present;
            if (cond && dirs_have_if_cache_policy(d->data.ifmodule.children, depth + 1))
                return 1;
        } else if (d->type == DIR_FILES &&
                   dirs_have_if_cache_policy(d->data.files.children, depth + 1)) {
            return 1;
        } else if (d->type == DIR_FILES_MATCH &&
                   dirs_have_if_cache_policy(d->data.files_match.children, depth + 1)) {
            return 1;
        }
    }
    return 0;
}

LHT_INTERNAL int decode_and_check_uri_guards(lsi_session_t *session, const char *uri, int uri_len,
                                             const char *check_uri, int check_len, char *decoded,
                                             size_t decoded_cap, int *out_di)
{
    int di = 0;
    for (int i = 0; i < check_len && (size_t)di + 1 < decoded_cap; i++) {
        if (check_uri[i] == '%' && i + 2 < check_len) {
            int hi = check_uri[i + 1];
            int lo = check_uri[i + 2];
            int h = (hi >= '0' && hi <= '9')   ? hi - '0'
                    : (hi >= 'a' && hi <= 'f') ? hi - 'a' + 10
                    : (hi >= 'A' && hi <= 'F') ? hi - 'A' + 10
                                               : -1;
            int l = (lo >= '0' && lo <= '9')   ? lo - '0'
                    : (lo >= 'a' && lo <= 'f') ? lo - 'a' + 10
                    : (lo >= 'A' && lo <= 'F') ? lo - 'A' + 10
                                               : -1;
            if (h >= 0 && l >= 0) {
                char ch = (char)((h << 4) | l);
                decoded[di++] = (ch == '\\') ? '/' : ch;
                i += 2;
                continue;
            }
        }
        decoded[di++] = (check_uri[i] == '\\') ? '/' : check_uri[i];
    }
    decoded[di] = '\0';
    if (out_di)
        *out_di = di;

    if (uri_has_dot_ht_segment(uri, uri_len) || uri_has_dot_ht_segment(decoded, di)) {
        lsi_log(session, LSI_LOG_INFO, "mod_htaccess: blocked access to %.*s (protected .ht* file)",
                uri_len, uri);
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        return -1;
    }

    for (int i = 0; i < di - 1; i++) {
        if (decoded[i] == '.' && decoded[i + 1] == '.') {
            int before_ok = (i == 0 || decoded[i - 1] == '/');
            int after_ok = (i + 2 >= di || decoded[i + 2] == '/' || decoded[i + 2] == '?' ||
                            decoded[i + 2] == '\0');
            if (before_ok && after_ok) {
                lsi_log(session, LSI_LOG_INFO, "mod_htaccess: blocked path traversal: %.*s",
                        check_len, check_uri);
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                return -1;
            }
        }
    }

    const char *u1 = mem_find_ci(uri, uri_len, "/wp-content/uploads/");
    const char *u2 = mem_find_ci(decoded, di, "/wp-content/uploads/");
    if ((u1 && uri_has_php_extension(u1 + 20, (int)((uri + uri_len) - (u1 + 20)))) ||
        (u2 && uri_has_php_extension(u2 + 20, (int)((decoded + di) - (u2 + 20))))) {
        lsi_log(session, LSI_LOG_INFO, "mod_htaccess: blocked PHP in uploads: %.*s", uri_len, uri);
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        return -1;
    }

    return 0;
}

LHT_INTERNAL int check_php_path_info_cached(lsi_session_t *session, const char *doc_root,
                                            int doc_root_len, const char *uri, int uri_len,
                                            int *cached_php_pi)
{
    if (cached_php_pi && *cached_php_pi >= 0)
        return *cached_php_pi;
    int res =
        htaccess_uri_resolves_php_path_info(session, doc_root, doc_root_len, uri, uri_len, NULL);
    if (cached_php_pi)
        *cached_php_pi = res;
    return res;
}

LHT_INTERNAL int uri_is_dir_on_disk(lsi_session_t *session, const char *doc_root, int doc_root_len,
                                    const char *uri, int uri_len, int *cached_php_pi)
{
    const char *dq = (const char *)memchr(uri, '?', (size_t)uri_len);
    int dplain_len = dq ? (int)(dq - uri) : uri_len;
    if (dplain_len <= 0)
        return 0;
    /* PHP PATH_INFO URIs like /remote.php/dav/files/ end with '/' or name
     * virtual paths beyond an existing PHP script; never treat them as dirs. */
    if (check_php_path_info_cached(session, doc_root, doc_root_len, uri, uri_len, cached_php_pi))
        return 0;
    if (uri[dplain_len - 1] == '/')
        return 1;
    int dr_clean = doc_root_len;
    while (dr_clean > 0 && doc_root[dr_clean - 1] == '/')
        dr_clean--;
    char *dphys = (char *)malloc(PATH_MAX);
    if (!dphys)
        return 0;
    int dn = snprintf(dphys, PATH_MAX, "%.*s%s%.*s", dr_clean, doc_root, (uri[0] == '/') ? "" : "/",
                      dplain_len, uri);
    int is_dir = 0;
    if (dn > 0 && dn < PATH_MAX && !path_has_dotdot_segment(dphys)) {
        struct stat dst;
        if (stat(dphys, &dst) == 0 && S_ISDIR(dst.st_mode))
            is_dir = 1;
    }
    free(dphys);
    return is_dir;
}

/**
 * Prevent directory requests (e.g. GET /sites/default/files/ or GET /wp-content/uploads/)
 * from falling through to OLS `indexFiles` and executing an uploaded index.php
 * when PHP execution is disabled in that directory scope.
 */
LHT_INTERNAL int idx_regular_file_exists(lsi_session_t *session, const char *fs_path)
{
    if (!fs_path || !fs_path[0])
        return 0;
    if (lsi_session_file_exists(session, fs_path))
        return 1;
    struct stat fst;
    return (stat(fs_path, &fst) == 0 && S_ISREG(fst.st_mode)) ? 1 : 0;
}

static int dir_has_any_non_php_regular_file(lsi_session_t *session, const char *target_dir,
                                            char *fs_buf, size_t fs_cap)
{
    if (!target_dir || !target_dir[0] || !fs_buf || fs_cap == 0)
        return 0;
    DIR *dp = opendir(target_dir);
    if (!dp)
        return 0;
    size_t td_len = strlen(target_dir);
    const char *tsep = (td_len > 0 && target_dir[td_len - 1] == '/') ? "" : "/";
    int found = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 ||
            strncasecmp(de->d_name, ".ht", 3) == 0) {
            continue;
        }
        int dn = (int)strlen(de->d_name);
        if (uri_has_php_extension(de->d_name, dn))
            continue;
        int pn = snprintf(fs_buf, fs_cap, "%s%s%s", target_dir, tsep, de->d_name);
        if (pn > 0 && (size_t)pn < fs_cap && idx_regular_file_exists(session, fs_buf)) {
            found = 1;
            break;
        }
    }
    closedir(dp);
    return found;
}

static int di_is_sole_disabled(const char *val)
{
    if (!val)
        return 0;
    while (*val == ' ' || *val == '\t')
        val++;
    if (strncasecmp(val, "disabled", 8) != 0)
        return 0;
    val += 8;
    while (*val == ' ' || *val == '\t')
        val++;
    return *val == '\0';
}

LHT_INTERNAL int di_has_disabled_token(const char *val)
{
    if (!val)
        return 0;
    const char *p = val;
    while (*p) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        const char *ts = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        if ((size_t)(p - ts) == 8 && strncasecmp(ts, "disabled", 8) == 0)
            return 1;
    }
    return 0;
}

LHT_INTERNAL const htaccess_directive_t *
find_effective_di_start(const htaccess_directive_t *directives)
{
    const htaccess_directive_t *start = directives;
    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (d->type == DIR_DIRECTORY_INDEX && di_is_sole_disabled(d->value))
            start = d->next;
    }
    return start;
}

LHT_INTERNAL int dir_resolves_to_disabled_php_index(lsi_session_t *session, const char *target_dir,
                                                    const char *uri, int uri_len,
                                                    const htaccess_directive_t *directives)
{
    if (!session || !target_dir || !uri || uri_len <= 0)
        return 0;

    static const char *const php_idx[] = {"index.php",   "index.phtml", "index.php8",
                                          "index.php7",  "index.php5",  "index.phar",
                                          "default.php", "home.php",    NULL};

    const htaccess_directive_t *di_start = find_effective_di_start(directives);
    int has_custom_list = 0;
    for (const htaccess_directive_t *d = di_start; d; d = d->next) {
        if (d->type == DIR_DIRECTORY_INDEX && d->value && d->value[0]) {
            has_custom_list = 1;
            break;
        }
    }

    int dr_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &dr_len);
    while (dr_len > 0 && doc_root && doc_root[dr_len - 1] == '/')
        dr_len--;

    struct {
        char fs_path[PATH_MAX];
        char idx_uri[PATH_MAX];
    } *isc = malloc(sizeof(*isc));
    if (!isc)
        return 1; /* Fail closed on OOM rather than risking disabled-PHP execution */

    const char *dq = (const char *)memchr(uri, '?', (size_t)uri_len);
    int ulen = dq ? (int)(dq - uri) : uri_len;
    const char *usep = (ulen > 0 && uri[ulen - 1] == '/') ? "" : "/";
    size_t td_len = strlen(target_dir);
    const char *tsep = (td_len > 0 && target_dir[td_len - 1] == '/') ? "" : "/";

    int blocked = 0;
    if (has_custom_list) {
        int done = 0;
        for (const htaccess_directive_t *d = di_start; d && !done; d = d->next) {
            if (d->type != DIR_DIRECTORY_INDEX || !d->value || !d->value[0])
                continue;
            char *copy = strdup(d->value);
            if (!copy) {
                blocked = 1; /* Fail closed on OOM rather than skipping DirectoryIndex PHP check */
                break;
            }
            char *sp = NULL;
            for (char *tok = strtok_r(copy, " \t", &sp); tok; tok = strtok_r(NULL, " \t", &sp)) {
                if (strcasecmp(tok, "disabled") == 0) {
                    done = 1;
                    break;
                }
                if (strstr(tok, "..") || strchr(tok, '\r') || strchr(tok, '\n') ||
                    (tok[0] == '/' && (tok[1] == '/' || tok[1] == '\\'))) {
                    continue;
                }
                const char *tq = strchr(tok, '?');
                int ptok_len = tq ? (int)(tq - tok) : (int)strlen(tok);
                if (ptok_len <= 0)
                    continue;
                if (tok[0] == '/') {
                    if (!doc_root || dr_len < 0)
                        continue;
                    int pn = snprintf(isc->fs_path, sizeof(isc->fs_path), "%.*s%.*s", dr_len,
                                      doc_root, ptok_len, tok);
                    if (pn > 0 && (size_t)pn < sizeof(isc->fs_path) &&
                        idx_regular_file_exists(session, isc->fs_path)) {
                        /* Root-relative DirectoryIndex is resolved and checked against its own
                         * destination directory scope by exec_directory_index + finalize hop. */
                        done = 1;
                        break;
                    }
                    continue;
                }
                int pn = snprintf(isc->fs_path, sizeof(isc->fs_path), "%s%s%.*s", target_dir, tsep,
                                  ptok_len, tok);
                if (pn > 0 && (size_t)pn < sizeof(isc->fs_path) &&
                    idx_regular_file_exists(session, isc->fs_path)) {
                    int un = snprintf(isc->idx_uri, sizeof(isc->idx_uri), "%.*s%s%.*s", ulen, uri,
                                      usep, ptok_len, tok);
                    if (un > 0 && (size_t)un < sizeof(isc->idx_uri) &&
                        uri_has_php_extension(isc->idx_uri, un)) {
                        const char *up = mem_find_ci(isc->idx_uri, un, "/wp-content/uploads/");
                        if (up || (directives && scope_disables_php(directives, isc->idx_uri, un)))
                            blocked = 1;
                    }
                    done = 1;
                    break; /* First existing DirectoryIndex candidate wins */
                }
            }
            free(copy);
        }
    } else if (!dir_has_any_non_php_regular_file(session, target_dir, isc->fs_path,
                                                 sizeof(isc->fs_path))) {
        /* Only block immediately in URI_MAP when NO permitted non-PHP regular file
         * (such as `index.html`, `welcome.txt`, or `.landing`) exists in target_dir.
         * Whenever any static file coexists in target_dir, leave the directory URI
         * untouched so OLS HSPS_FILE_MAP selects the configured vhost `indexFiles`
         * winner in its exact priority order and on_http_auth() enforces disabled-PHP
         * (403) and file-specific ACLs on the actual selected file. */
        for (int i = 0; php_idx[i]; i++) {
            int pn = snprintf(isc->fs_path, sizeof(isc->fs_path), "%s%s%s", target_dir, tsep,
                              php_idx[i]);
            if (pn > 0 && (size_t)pn < sizeof(isc->fs_path) &&
                idx_regular_file_exists(session, isc->fs_path)) {
                int un = snprintf(isc->idx_uri, sizeof(isc->idx_uri), "%.*s%s%s", ulen, uri, usep,
                                  php_idx[i]);
                if (un > 0 && (size_t)un < sizeof(isc->idx_uri) &&
                    (mem_find_ci(isc->idx_uri, un, "/wp-content/uploads/") ||
                     (directives && scope_disables_php(directives, isc->idx_uri, un)))) {
                    blocked = 1;
                }
                break;
            }
        }
    }

    free(isc);
    return blocked;
}

LHT_INTERNAL int eval_files_acl_gates(lsi_session_t *session, const char *uri, int uri_len,
                                      const char *decoded, int di, const char *client_ip,
                                      int ip_len, const htaccess_directive_t *directives,
                                      const auth_cfg_t *top_auth_cfg)
{
    for (const htaccess_directive_t *fdir = directives; fdir != NULL; fdir = fdir->next) {
        if (fdir->type == DIR_FILES && fdir->name) {
            if (htaccess_uri_matches_files_pattern(fdir->name, uri, uri_len) ||
                htaccess_uri_matches_files_pattern(fdir->name, decoded, di)) {
                int auth_failed = 0;
                if (container_acl_denies(fdir->data.files.children, session, client_ip,
                                         top_auth_cfg, &auth_failed)) {
                    if (auth_failed && client_ip && ip_len > 0)
                        exec_brute_force(session, directives, client_ip, BF_COUNT_ALWAYS);
                    lsi_session_end_resp(session);
                    return -1;
                }
            }
        }
        if (fdir->type == DIR_FILES_MATCH && fdir->data.files_match.pattern) {
            int matched_raw =
                uri_matches_filesmatch_pattern(fdir->data.files_match.pattern, uri, uri_len);
            int matched_dec =
                uri_matches_filesmatch_pattern(fdir->data.files_match.pattern, decoded, di);
            if ((matched_raw < 0 || matched_dec < 0) &&
                container_has_acl_or_auth(fdir->data.files_match.children)) {
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                return -1;
            }
            if (matched_raw == 1 || matched_dec == 1) {
                int auth_failed = 0;
                if (container_acl_denies(fdir->data.files_match.children, session, client_ip,
                                         top_auth_cfg, &auth_failed)) {
                    if (auth_failed && client_ip && ip_len > 0)
                        exec_brute_force(session, directives, client_ip, BF_COUNT_ALWAYS);
                    lsi_session_end_resp(session);
                    return -1;
                }
            }
        }
    }
    return 0;
}

LHT_INTERNAL int eval_php_and_dir_target_gates(lsi_session_t *session, const char *doc_root,
                                               int doc_root_len, const char *target_dir,
                                               const char *uri, int uri_len, const char *decoded,
                                               int di, const htaccess_directive_t *directives,
                                               int follow_symlinks_state, int check_dir_index)
{
    if ((uri_has_php_extension(uri, uri_len) || uri_has_php_extension(decoded, di)) &&
        (scope_disables_php(directives, uri, uri_len) ||
         scope_disables_php(directives, decoded, di))) {
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        return -1;
    }

    if (follow_symlinks_state < 0 &&
        (request_path_uses_symlink(doc_root, doc_root_len, uri, uri_len) ||
         request_path_uses_symlink(doc_root, doc_root_len, decoded, di))) {
        lsi_session_set_status(session, 403);
        lsi_session_end_resp(session);
        return -1;
    }

    if (check_dir_index &&
        uri_is_dir_on_disk(session, doc_root, doc_root_len, uri, uri_len, NULL)) {
        if (dir_resolves_to_disabled_php_index(session, target_dir, uri, uri_len, directives)) {
            lsi_session_set_status(session, 403);
            lsi_session_end_resp(session);
            return -1;
        }
    }

    return 0;
}

LHT_INTERNAL int ratelimit_present_in_prev(const htaccess_directive_t *prev,
                                           const htaccess_directive_t *rl)
{
    if (!prev || !rl)
        return 0;
    for (const htaccess_directive_t *p = prev; p; p = p->next) {
        if (p->type == DIR_RATE_LIMIT && p->source_hash == rl->source_hash &&
            p->line_number == rl->line_number &&
            ((!p->name && !rl->name) || (p->name && rl->name && strcmp(p->name, rl->name) == 0))) {
            return 1;
        }
    }
    return 0;
}

static uint64_t active_bot_challenge_sig(const htaccess_directive_t *dirs)
{
    int cur_on = 0;
    uint64_t h = 14695981039346656037ULL;
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_BOT_CHALLENGE && d->value)
            cur_on = (strcasecmp(d->value, "On") == 0);
        if (d->type >= DIR_BOT_CHALLENGE && d->type <= DIR_ALTCHA_IF) {
            h ^= (uint64_t)d->type;
            h *= 1099511628211ULL;
            if (d->value) {
                for (const unsigned char *p = (const unsigned char *)d->value; *p; p++) {
                    h ^= (uint64_t)(*p);
                    h *= 1099511628211ULL;
                }
            }
            h ^= 0xffULL;
            h *= 1099511628211ULL;
        }
    }
    if (!cur_on)
        return 0;
    return h ? h : 1ULL;
}

LHT_INTERNAL int bot_challenge_scope_changed(const htaccess_directive_t *prev,
                                             const htaccess_directive_t *cur)
{
    uint64_t cur_sig = active_bot_challenge_sig(cur);
    if (cur_sig == 0)
        return 0;
    uint64_t prev_sig = active_bot_challenge_sig(prev);
    return (cur_sig != prev_sig) ? 1 : 0;
}

LHT_INTERNAL int scope_has_uri_bot_challenge(const htaccess_directive_t *dirs)
{
    int enabled = 0;
    int has_uri_cond = 0;
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_BOT_CHALLENGE && d->value)
            enabled = (strcasecmp(d->value, "On") == 0);
        else if (d->type == DIR_BOT_CHALLENGE_IF || d->type == DIR_BOT_CHALLENGE_PRESET ||
                 d->type == DIR_ALTCHA_IF)
            has_uri_cond = 1;
    }
    return (enabled && has_uri_cond) ? 1 : 0;
}

static uint64_t active_rewrite_ruleset_sig(const htaccess_directive_t *dirs)
{
    int engine_on = 0;
    int has_rule = 0;
    uint64_t h = 14695981039346656037ULL;
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_REWRITE_ENGINE && d->name) {
            engine_on = (strcasecmp(d->name, "On") == 0);
        } else if (d->type == DIR_REWRITE_RULE) {
            has_rule = 1;
            const char *pp =
                d->data.rewrite_rule.perdir_prefix ? d->data.rewrite_rule.perdir_prefix : "/";
            for (const unsigned char *p = (const unsigned char *)pp; *p; p++) {
                h ^= (uint64_t)(*p);
                h *= 1099511628211ULL;
            }
            h ^= 0xffULL;
            h *= 1099511628211ULL;
            uint64_t sh = d->source_hash;
            for (int b = 0; b < 8; b++) {
                h ^= (sh >> (b * 8)) & 0xffULL;
                h *= 1099511628211ULL;
            }
            uint32_t ln = (uint32_t)d->line_number;
            for (int b = 0; b < 4; b++) {
                h ^= (ln >> (b * 8)) & 0xffULL;
                h *= 1099511628211ULL;
            }
        }
    }
    if (!engine_on || !has_rule)
        return 0;
    return h ? h : 1ULL;
}

LHT_INTERNAL void clear_verified_bot_session_envs(lsi_session_t *session, htaccess_req_ctx_t *rctx)
{
    if (rctx) {
        char saved_rk[LHT_VB_REPLAY_KEY_CAP];
        memcpy(saved_rk, rctx->vb_eval.recorded_replay_key, sizeof(saved_rk));
        memset(&rctx->vb_eval, 0, sizeof(rctx->vb_eval));
        memcpy(rctx->vb_eval.recorded_replay_key, saved_rk, sizeof(saved_rk));
        rctx->vb_envs_exported = 0;
    }
    if (!session)
        return;
    (void)lsi_session_set_env(session, "!VERIFIED_BOT", 13, "", 0);
    (void)lsi_session_set_env(session, "!VERIFIED_BOT_METHOD", 20, "", 0);
    (void)lsi_session_set_env(session, "!VERIFIED_BOT_ASSURANCE", 23, "", 0);
    (void)lsi_session_set_env(session, "!VERIFIED_BOT_CATEGORY", 22, "", 0);
    (void)lsi_session_set_env(session, "!VERIFIED_BOT_SPOOFED", 21, "", 0);
    (void)lsi_session_set_env(session, "!BOT_SCORE", 10, "", 0);
    (void)lsi_session_set_env(session, "!BOT_SCORE_REASONS", 18, "", 0);
}

LHT_INTERNAL void clear_ai_policy_session_envs(lsi_session_t *session, htaccess_req_ctx_t *rctx)
{
    if (rctx) {
        memset(&rctx->ai_eval, 0, sizeof(rctx->ai_eval));
        rctx->ai_envs_exported = 0;
    }
    if (!session)
        return;
    (void)lsi_session_set_env(session, "!AI_BOT_CATEGORY", 16, "", 0);
    (void)lsi_session_set_env(session, "!AI_BOT_NAME", 12, "", 0);
    (void)lsi_session_set_env(session, "!AI_POLICY_ACTION", 17, "", 0);
}

LHT_INTERNAL int rewrite_scope_changed(const htaccess_directive_t *prev_dirs,
                                       const htaccess_directive_t *new_dirs)
{
    uint64_t new_sig = active_rewrite_ruleset_sig(new_dirs);
    if (new_sig == 0)
        return 0;
    uint64_t prev_sig = active_rewrite_ruleset_sig(prev_dirs);
    return (new_sig != prev_sig) ? 1 : 0;
}

LHT_INTERNAL int early_decode_uri_plain(const char *uri, int uri_len, char *out, size_t out_cap,
                                        int *out_len)
{
    int di = 0;
    for (int i = 0; i < uri_len && uri[i] != '?'; i++) {
        if ((size_t)di + 1 >= out_cap)
            return -1;
        if (uri[i] == '%' && i + 2 < uri_len) {
            int hi = uri[i + 1];
            int lo = uri[i + 2];
            int h = (hi >= '0' && hi <= '9')   ? hi - '0'
                    : (hi >= 'a' && hi <= 'f') ? hi - 'a' + 10
                    : (hi >= 'A' && hi <= 'F') ? hi - 'A' + 10
                                               : -1;
            int l = (lo >= '0' && lo <= '9')   ? lo - '0'
                    : (lo >= 'a' && lo <= 'f') ? lo - 'a' + 10
                    : (lo >= 'A' && lo <= 'F') ? lo - 'A' + 10
                                               : -1;
            if (h >= 0 && l >= 0) {
                char ch = (char)((h << 4) | l);
                if (ch == '\0')
                    return -1;
                out[di++] = (ch == '\\') ? '/' : ch;
                i += 2;
                continue;
            }
        }
        out[di++] = (uri[i] == '\\') ? '/' : uri[i];
    }
    out[di] = '\0';
    if (out_len)
        *out_len = di;
    return 0;
}

LHT_INTERNAL int early_uri_has_pct_dir_mismatch(const char *doc_root, int doc_root_len,
                                                const char *uri, int uri_len,
                                                const char *expected_tdir, early_hop_scratch_t *hb)
{
    if (!uri || uri_len <= 0 || !memchr(uri, '%', (size_t)uri_len))
        return 0;
    int dec_len = 0;
    if (early_decode_uri_plain(uri, uri_len, hb->decoded, sizeof(hb->decoded), &dec_len) != 0)
        return 1;
    lht_worker_scratch_t *sc = lht_scratch_acquire();
    if (!sc)
        return 1;
    int dn = build_target_dir_buf(doc_root, doc_root_len, hb->decoded, dec_len, sc->target_dir,
                                  sizeof(sc->target_dir), sc);
    int mismatch = (dn < 0 || strcmp(sc->target_dir, expected_tdir) != 0);
    lht_scratch_release(sc);
    return mismatch;
}

static int early_split_local_target(const char *val, const char *cur_qs, int cur_qs_len,
                                    char *out_uri, size_t out_uri_cap, char *out_qs,
                                    size_t out_qs_cap, int *out_optout)
{
    const char *q = strchr(val, '?');
    size_t plen = q ? (size_t)(q - val) : strlen(val);
    if (plen == 0 || plen >= out_uri_cap) {
        if (out_optout)
            *out_optout = 1;
        return 0;
    }
    memcpy(out_uri, val, plen);
    out_uri[plen] = '\0';
    if (q) {
        size_t qlen = strlen(q + 1);
        if (qlen >= out_qs_cap) {
            if (out_optout)
                *out_optout = 1;
            return 0;
        }
        memcpy(out_qs, q + 1, qlen + 1);
    } else if (cur_qs && cur_qs_len > 0) {
        if ((size_t)cur_qs_len >= out_qs_cap) {
            if (out_optout)
                *out_optout = 1;
            return 0;
        }
        memcpy(out_qs, cur_qs, (size_t)cur_qs_len);
        out_qs[cur_qs_len] = '\0';
    } else {
        out_qs[0] = '\0';
    }
    return 1;
}

LHT_INTERNAL void early_rearm_modsec_if_enabled(lsi_session_t *session,
                                                const htaccess_directive_t *dest_dirs)
{
    /* Never disable ModSecurity (`modsecurity=off`) based on a predicted hop
     * (which could be preempted by Redirect/ACL); only re-enable `modsecurity=on`
     * fail-closed when the source scope set `off` and a predicted target has `On`. */
    const htaccess_directive_t *effective = NULL;
    for (const htaccess_directive_t *d = dest_dirs; d; d = d->next) {
        if (d->type == DIR_SEC_RULE_ENGINE && d->value)
            effective = d;
    }
    if (effective && strcasecmp(effective->value, "off") != 0) {
        int cur_len = 0;
        const char *cur = lsi_session_get_env(session, "modsecurity", 11, &cur_len);
        if (cur && cur_len == 3 && strncasecmp(cur, "off", 3) == 0)
            lsi_session_set_env(session, "modsecurity", 11, "on", 2);
    }
}

LHT_INTERNAL int early_predict_non_rewrite_uri(lsi_session_t *session, const char *doc_root,
                                               int doc_root_len, const char *cur_tdir,
                                               const htaccess_directive_t *directives,
                                               const char *cur_uri, int cur_uri_len,
                                               const char *cur_qs, int cur_qs_len,
                                               early_hop_scratch_t *hb, int *io_fallback_used,
                                               int *io_errdoc_used, int *out_optout)
{
    int cached_php_pi = -1;
    const char *q = (const char *)memchr(cur_uri, '?', (size_t)cur_uri_len);
    int plain_len = q ? (int)(q - cur_uri) : cur_uri_len;
    int dr_clean = doc_root_len;
    while (dr_clean > 0 && doc_root[dr_clean - 1] == '/')
        dr_clean--;

    int is_dir =
        uri_is_dir_on_disk(session, doc_root, doc_root_len, cur_uri, cur_uri_len, &cached_php_pi);

    /* 1. FallbackResource (last directive wins, non-directory missing targets only) */
    if (!is_dir && !(io_fallback_used && *io_fallback_used) &&
        !(io_errdoc_used && *io_errdoc_used)) {
        const htaccess_directive_t *fallback = NULL;
        for (const htaccess_directive_t *d = directives; d; d = d->next) {
            if (d->type == DIR_FALLBACK_RESOURCE)
                fallback = d;
        }
        if (fallback && fallback->value && strcasecmp(fallback->value, "disabled") != 0 &&
            fallback->value[0] == '/' && fallback->value[1] != '/' && fallback->value[1] != '\\' &&
            !strchr(fallback->value, '\r') && !strchr(fallback->value, '\n') &&
            !strstr(fallback->value, "..")) {
            const char *fq = strchr(fallback->value, '?');
            size_t fplen = fq ? (size_t)(fq - fallback->value) : strlen(fallback->value);
            if (!(fplen == (size_t)plain_len && memcmp(fallback->value, cur_uri, fplen) == 0)) {
                int n = snprintf(hb->phys_path, sizeof(hb->phys_path), "%.*s%.*s", dr_clean,
                                 doc_root, plain_len, cur_uri);
                int exists = (n > 0 && (size_t)n < sizeof(hb->phys_path))
                                 ? idx_regular_file_exists(session, hb->phys_path)
                                 : 1;
                if (!exists && check_php_path_info_cached(session, doc_root, doc_root_len, cur_uri,
                                                          cur_uri_len, &cached_php_pi)) {
                    exists = 1;
                }
                if (!exists) {
                    if (io_fallback_used)
                        *io_fallback_used = 1;
                    return early_split_local_target(fallback->value, cur_qs, cur_qs_len,
                                                    hb->next_uri, sizeof(hb->next_uri), hb->next_qs,
                                                    sizeof(hb->next_qs), out_optout);
                }
            }
        }
    }

    /* 2. DirectoryIndex (both relative sub/index.php and root-relative /private/index.php) */
    if (is_dir) {
        size_t tdir_len = strlen(cur_tdir);
        int found_di = 0;
        int stop_di = 0;
        for (const htaccess_directive_t *d = find_effective_di_start(directives);
             d && !found_di && !stop_di; d = d->next) {
            if (d->type != DIR_DIRECTORY_INDEX || !d->value)
                continue;
            const char *p = d->value;
            while (*p) {
                while (*p == ' ' || *p == '\t')
                    p++;
                if (!*p)
                    break;
                const char *ts = p;
                while (*p && *p != ' ' && *p != '\t')
                    p++;
                size_t tlen = (size_t)(p - ts);
                if (tlen == 8 && strncasecmp(ts, "disabled", 8) == 0) {
                    stop_di = 1;
                    break;
                }
                if (memmem(ts, tlen, "..", 2) != NULL || memchr(ts, '\r', tlen) != NULL ||
                    memchr(ts, '\n', tlen) != NULL ||
                    (ts[0] == '/' && tlen > 1 && (ts[1] == '/' || ts[1] == '\\'))) {
                    continue;
                }
                const char *tq = (const char *)memchr(ts, '?', tlen);
                size_t ptlen = tq ? (size_t)(tq - ts) : tlen;
                if (ptlen == 0)
                    continue;

                if (ts[0] == '/') {
                    int fn = snprintf(hb->phys_path, sizeof(hb->phys_path), "%.*s%.*s", dr_clean,
                                      doc_root, (int)ptlen, ts);
                    if (fn <= 0 || (size_t)fn >= sizeof(hb->phys_path)) {
                        if (out_optout)
                            *out_optout = 1;
                        return 0;
                    }
                    if (idx_regular_file_exists(session, hb->phys_path)) {
                        if (tlen >= sizeof(hb->tok_buf)) {
                            if (out_optout)
                                *out_optout = 1;
                            return 0;
                        }
                        memcpy(hb->tok_buf, ts, tlen);
                        hb->tok_buf[tlen] = '\0';
                        if (!early_split_local_target(hb->tok_buf, cur_qs, cur_qs_len, hb->next_uri,
                                                      sizeof(hb->next_uri), hb->next_qs,
                                                      sizeof(hb->next_qs), out_optout)) {
                            return 0;
                        }
                        found_di = 1;
                        break;
                    }
                    continue;
                }

                const char *sep = (tdir_len > 0 && cur_tdir[tdir_len - 1] != '/') ? "/" : "";
                int fn = snprintf(hb->phys_path, sizeof(hb->phys_path), "%s%s%.*s", cur_tdir, sep,
                                  (int)ptlen, ts);
                if (fn <= 0 || (size_t)fn >= sizeof(hb->phys_path)) {
                    if (out_optout)
                        *out_optout = 1;
                    return 0;
                }
                if (idx_regular_file_exists(session, hb->phys_path)) {
                    const char *usep = (plain_len > 0 && cur_uri[plain_len - 1] != '/') ? "/" : "";
                    int un = snprintf(hb->next_uri, sizeof(hb->next_uri), "%.*s%s%.*s", plain_len,
                                      cur_uri, usep, (int)ptlen, ts);
                    if (un <= 0 || (size_t)un >= sizeof(hb->next_uri)) {
                        if (out_optout)
                            *out_optout = 1;
                        return 0;
                    }
                    if (tq) {
                        size_t qpart = tlen - ptlen - 1;
                        if (qpart >= sizeof(hb->next_qs)) {
                            if (out_optout)
                                *out_optout = 1;
                            return 0;
                        }
                        memcpy(hb->next_qs, tq + 1, qpart);
                        hb->next_qs[qpart] = '\0';
                    } else if (cur_qs && cur_qs_len > 0) {
                        if ((size_t)cur_qs_len >= sizeof(hb->next_qs)) {
                            if (out_optout)
                                *out_optout = 1;
                            return 0;
                        }
                        memcpy(hb->next_qs, cur_qs, (size_t)cur_qs_len);
                        hb->next_qs[cur_qs_len] = '\0';
                    } else {
                        hb->next_qs[0] = '\0';
                    }
                    found_di = 1;
                    break;
                }
            }
        }
        if (found_di)
            return 1;
    }

    /* 3. ErrorDocument 404 local .php internal redirect */
    if (!is_dir && !(io_errdoc_used && *io_errdoc_used) && plain_len > 0 &&
        cur_uri[plain_len - 1] != '/') {
        int pn = snprintf(hb->phys_path, sizeof(hb->phys_path), "%.*s%.*s", dr_clean, doc_root,
                          plain_len, cur_uri);
        if (pn > 0 && (size_t)pn < sizeof(hb->phys_path) &&
            !idx_regular_file_exists(session, hb->phys_path) &&
            !check_php_path_info_cached(session, doc_root, doc_root_len, cur_uri, cur_uri_len,
                                        &cached_php_pi)) {
            for (const htaccess_directive_t *d = directives; d; d = d->next) {
                if (d->type != DIR_ERROR_DOCUMENT || d->data.error_doc.error_code != 404 ||
                    !d->value)
                    continue;
                const char *val = d->value;
                int vlen = (int)strlen(val);
                if (val[0] == '/' && val[1] != '/' && val[1] != '\\' && !strstr(val, "..") &&
                    !memchr(val, '\r', (size_t)vlen) && !memchr(val, '\n', (size_t)vlen) &&
                    uri_has_php_extension(val, vlen) && !uri_has_dot_ht_segment(val, vlen)) {
                    const char *vq = strchr(val, '?');
                    size_t vplen = vq ? (size_t)(vq - val) : (size_t)vlen;
                    if (vplen == (size_t)plain_len && memcmp(val, cur_uri, vplen) == 0)
                        break;
                    if (io_errdoc_used)
                        *io_errdoc_used = 1;
                    return early_split_local_target(val, cur_qs, cur_qs_len, hb->next_uri,
                                                    sizeof(hb->next_uri), hb->next_qs,
                                                    sizeof(hb->next_qs), out_optout);
                }
                break;
            }
        }
    }

    return 0;
}

static int scan_descendant_htaccess_rec(char *path_buf, size_t dir_len, int depth,
                                        int *subdir_budget, int *entry_budget)
{
    if (depth > 4 || !subdir_budget || *subdir_budget <= 0 || !entry_budget || *entry_budget <= 0)
        return 1; /* Fail safe: veto early cache if directory tree exceeds scan bounds */

    path_buf[dir_len] = '\0';
    DIR *dp = opendir(path_buf);
    if (!dp)
        return (errno == ENOENT || errno == ENOTDIR) ? 0 : 1;

    int found = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (--(*entry_budget) <= 0) {
            found = 1;
            break;
        }
#ifdef DT_UNKNOWN
        if (de->d_type != DT_UNKNOWN && de->d_type != DT_DIR && de->d_type != DT_LNK)
            continue;
#endif
        size_t nlen = strlen(de->d_name);
        size_t need_sep = (dir_len > 0 && path_buf[dir_len - 1] != '/') ? 1 : 0;
        if (dir_len + need_sep + nlen + 11 >= PATH_MAX) {
            found = 1;
            break;
        }
        if (need_sep)
            path_buf[dir_len] = '/';
        memcpy(path_buf + dir_len + need_sep, de->d_name, nlen + 1);
        size_t child_len = dir_len + need_sep + nlen;

        struct stat st;
        if (lstat(path_buf, &st) != 0) {
            if (errno != ENOENT && errno != ENOTDIR) {
                found = 1;
                break;
            }
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            /* Do not follow symlinks outside doc_root; veto early cache conservatively */
            found = 1;
            break;
        }
        if (!S_ISDIR(st.st_mode))
            continue;
        if (--(*subdir_budget) <= 0) {
            found = 1;
            break;
        }

        memcpy(path_buf + child_len, "/.htaccess", 11);
        struct stat hst;
        if (lstat(path_buf, &hst) == 0 || (errno != ENOENT && errno != ENOTDIR)) {
            found = 1;
            break;
        }
        if (scan_descendant_htaccess_rec(path_buf, child_len, depth + 1, subdir_budget,
                                         entry_budget)) {
            found = 1;
            break;
        }
    }
    path_buf[dir_len] = '\0';
    closedir(dp);
    return found;
}

LHT_INTERNAL int dir_has_descendant_htaccess(const char *dir_path)
{
    if (!dir_path || !dir_path[0])
        return 0;
    size_t dlen = strlen(dir_path);
    if (dlen + 12 >= PATH_MAX)
        return 1;
    char *buf = (char *)malloc(PATH_MAX);
    if (!buf)
        return 1;
    memcpy(buf, dir_path, dlen + 1);
    int subdir_budget = 64;
    int entry_budget = 4096;
    int res = scan_descendant_htaccess_rec(buf, dlen, 0, &subdir_budget, &entry_budget);
    free(buf);
    return res;
}
