/**
 * htaccess_policy_integrity.c — Trusted Ed25519 keyring/manifest loader and
 * `.htaccess.sig` verifier for LiteHTTPD v2.11.0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "htaccess_policy_integrity.h"
#include "htaccess_mod_config.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Compile-time ABI v7 layout verification (`AGENTS.md` §2). */
_Static_assert(LHT_RS_ABI_VERSION == 7u, "litehttpd_rs ABI version must be 7");
_Static_assert(sizeof(lht_policy_pubkey_t) == 104u, "lht_policy_pubkey_t size mismatch");
_Static_assert(offsetof(lht_policy_pubkey_t, kid) == 0u, "pubkey.kid offset");
_Static_assert(offsetof(lht_policy_pubkey_t, pubkey) == 33u, "pubkey.pubkey offset");
_Static_assert(offsetof(lht_policy_pubkey_t, pubkey_fp) == 65u, "pubkey.pubkey_fp offset");
_Static_assert(sizeof(lht_policy_manifest_entry_t) == 336u,
               "lht_policy_manifest_entry_t size mismatch");
_Static_assert(offsetof(lht_policy_manifest_entry_t, domain) == 0u, "manifest.domain offset");
_Static_assert(offsetof(lht_policy_manifest_entry_t, scope) == 65u, "manifest.scope offset");
_Static_assert(offsetof(lht_policy_manifest_entry_t, required) == 322u, "manifest.required offset");
_Static_assert(offsetof(lht_policy_manifest_entry_t, min_version) == 328u,
               "manifest.min_version offset");
_Static_assert(sizeof(lht_policy_verify_out_t) == 96u, "lht_policy_verify_out_t size mismatch");
_Static_assert(offsetof(lht_policy_verify_out_t, reason_code) == 0u, "vout.reason_code offset");
_Static_assert(offsetof(lht_policy_verify_out_t, version) == 8u, "vout.version offset");
_Static_assert(offsetof(lht_policy_verify_out_t, expires) == 16u, "vout.expires offset");
_Static_assert(offsetof(lht_policy_verify_out_t, kid) == 24u, "vout.kid offset");
_Static_assert(offsetof(lht_policy_verify_out_t, pubkey_fp) == 57u, "vout.pubkey_fp offset");

/* Module-local active trust roots (per-worker single-threaded event loop). */
typedef struct {
    int loaded;
    uint64_t generation;
    char path[512];
    htaccess_file_meta_t meta;
    lht_policy_pubkey_t keys[LHT_POLICY_MAX_KEYS];
    size_t key_count;
} active_keyring_t;

typedef struct {
    int loaded;
    uint64_t generation;
    char path[512];
    htaccess_file_meta_t meta;
    lht_policy_manifest_entry_t *entries; /* heap allocated when active (keeps BSS/stack lean) */
    size_t entry_count;
} active_manifest_t;

static active_keyring_t g_keyring;
static active_manifest_t g_manifest;
#ifndef HTACCESS_UNIT_TEST
typedef struct {
    int loaded;
    uint64_t mod_cfg_gen;
    policy_integrity_cfg_t cfg;
} proc_policy_cfg_cache_t;
static __thread proc_policy_cfg_cache_t g_proc_policy_cfg_cache;
#endif

void policy_meta_from_stat(const struct stat *st, htaccess_file_meta_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!st)
        return;
    out->dev = st->st_dev;
    out->ino = st->st_ino;
    out->size = st->st_size;
#if defined(__APPLE__)
    out->mtime_sec = st->st_mtimespec.tv_sec;
    out->mtime_nsec = st->st_mtimespec.tv_nsec;
    out->ctime_sec = st->st_ctimespec.tv_sec;
    out->ctime_nsec = st->st_ctimespec.tv_nsec;
#else
    out->mtime_sec = st->st_mtim.tv_sec;
    out->mtime_nsec = st->st_mtim.tv_nsec;
    out->ctime_sec = st->st_ctim.tv_sec;
    out->ctime_nsec = st->st_ctim.tv_nsec;
#endif
}

int policy_meta_equal(const htaccess_file_meta_t *a, const htaccess_file_meta_t *b)
{
    if (!a || !b)
        return 0;
    return a->dev == b->dev && a->ino == b->ino && a->size == b->size &&
           a->mtime_sec == b->mtime_sec && a->mtime_nsec == b->mtime_nsec &&
           a->ctime_sec == b->ctime_sec && a->ctime_nsec == b->ctime_nsec;
}

int64_t policy_monotonic_secs(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (int64_t)ts.tv_sec;
}

static int valid_ident_str(const char *s, size_t max_len)
{
    if (!s || !s[0])
        return 0;
    size_t len = strlen(s);
    if (len > max_len)
        return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

static int policy_apply_session_domain(lsi_session_t *session, policy_integrity_cfg_t *out)
{
    if (!session)
        return 0;
    int dlen = 0;
    const char *sdom = lsi_session_get_env(session, "LITEHTTPD_POLICY_DOMAIN", 23, &dlen);
    if (!sdom || dlen <= 0)
        return 0;
    if ((size_t)dlen > LHT_POLICY_DOMAIN_MAX) {
        lsi_log(session, LSI_LOG_ERROR,
                "[policy] Oversized LITEHTTPD_POLICY_DOMAIN — failing closed");
        return -1;
    }
    char dom_tmp[LHT_POLICY_DOMAIN_MAX + 1];
    memcpy(dom_tmp, sdom, (size_t)dlen);
    dom_tmp[dlen] = '\0';
    if (!valid_ident_str(dom_tmp, LHT_POLICY_DOMAIN_MAX)) {
        lsi_log(session, LSI_LOG_ERROR,
                "[policy] Invalid LITEHTTPD_POLICY_DOMAIN='%s' — failing closed", dom_tmp);
        return -1;
    }
    memcpy(out->domain, dom_tmp, (size_t)dlen + 1u);
    return 0;
}

LHT_INTERNAL int policy_integrity_parse_sign_mode(const char *val, policy_signing_mode_t *out_mode)
{
    if (!val || !val[0] || !out_mode)
        return -1;
    if (strcasecmp(val, "off") == 0 || strcmp(val, "0") == 0) {
        *out_mode = POLICY_SIGN_OFF;
        return 0;
    }
    if (strcasecmp(val, "verify") == 0 || strcasecmp(val, "on") == 0 || strcmp(val, "1") == 0 ||
        strcasecmp(val, "warn") == 0) {
        if (strcasecmp(val, "warn") == 0) {
            lsi_log(NULL, LSI_LOG_INFO,
                    "[policy] signing mode 'warn' mapped to 'verify' (fail-closed)");
        }
        *out_mode = POLICY_SIGN_VERIFY;
        return 0;
    }
    if (strcasecmp(val, "enforce-root") == 0 || strcasecmp(val, "enforce") == 0) {
        *out_mode = POLICY_SIGN_ENFORCE_ROOT;
        return 0;
    }
    return -1;
}

static int policy_integrity_load_proc_cfg(lsi_session_t *session, policy_integrity_cfg_t *out)
{
    out->sign_mode = POLICY_SIGN_OFF;
    out->error_mode = POLICY_ERR_DEFAULT;
    out->strict_unknown = 0;
    out->has_manifest = 0;
    out->clock_skew_sec = 0;
    memcpy(out->domain, "default", 8);
    memcpy(out->pubkey_file, LHT_POLICY_DEFAULT_PUBKEY_FILE,
           sizeof(LHT_POLICY_DEFAULT_PUBKEY_FILE));
    out->manifest_file[0] = '\0';

    const char *sign_env = getenv("LITEHTTPD_POLICY_SIGNING");
    if (sign_env && sign_env[0]) {
        policy_signing_mode_t parsed_mode = POLICY_SIGN_OFF;
        if (policy_integrity_parse_sign_mode(sign_env, &parsed_mode) != 0) {
            out->sign_mode = POLICY_SIGN_INVALID;
            lsi_log(session, LSI_LOG_ERROR,
                    "[policy] Invalid LITEHTTPD_POLICY_SIGNING='%s' — failing closed", sign_env);
            return -1;
        }
        out->sign_mode = parsed_mode;
    } else {
        int has_mode = 0;
        policy_signing_mode_t mod_mode = POLICY_SIGN_OFF;
        lht_mod_config_get_policy_sign_mode(&has_mode, &mod_mode);
        if (has_mode) {
            if (mod_mode == POLICY_SIGN_OFF || mod_mode == POLICY_SIGN_VERIFY ||
                mod_mode == POLICY_SIGN_ENFORCE_ROOT) {
                out->sign_mode = mod_mode;
            } else {
                out->sign_mode = POLICY_SIGN_INVALID;
                lsi_log(session, LSI_LOG_ERROR,
                        "[policy] Invalid module PolicySignMode — failing closed");
                return -1;
            }
        }
    }

    const char *err_env = getenv("LITEHTTPD_ON_POLICY_ERROR");
    if (err_env && err_env[0]) {
        if (strcasecmp(err_env, "fail-closed") == 0) {
            out->error_mode = POLICY_ERR_FAIL_CLOSED;
        } else if (strcasecmp(err_env, "last-known-good") == 0) {
            out->error_mode = POLICY_ERR_LAST_KNOWN_GOOD;
        } else {
            out->error_mode = POLICY_ERR_INVALID;
            lsi_log(session, LSI_LOG_ERROR,
                    "[policy] Invalid LITEHTTPD_ON_POLICY_ERROR='%s' — failing closed", err_env);
            return -1;
        }
    } else if (out->sign_mode != POLICY_SIGN_OFF) {
        out->error_mode = POLICY_ERR_FAIL_CLOSED;
    }

    const char *strict_env = getenv("LITEHTTPD_POLICY_STRICT_UNKNOWN");
    if (strict_env && strict_env[0]) {
        if (strcmp(strict_env, "1") == 0 || strcasecmp(strict_env, "on") == 0 ||
            strcasecmp(strict_env, "true") == 0) {
            out->strict_unknown = 1;
        } else if (strcmp(strict_env, "0") == 0 || strcasecmp(strict_env, "off") == 0 ||
                   strcasecmp(strict_env, "false") == 0) {
            out->strict_unknown = 0;
        } else {
            lsi_log(session, LSI_LOG_ERROR,
                    "[policy] Invalid LITEHTTPD_POLICY_STRICT_UNKNOWN='%s' — failing closed",
                    strict_env);
            return -1;
        }
    }

    const char *skew_env = getenv("LITEHTTPD_POLICY_CLOCK_SKEW_SEC");
    if (skew_env && skew_env[0]) {
        char *ep = NULL;
        errno = 0;
        long v = strtol(skew_env, &ep, 10);
        if (errno != 0 || ep == skew_env || *ep != '\0' || v < 0 ||
            v > LHT_POLICY_MAX_CLOCK_SKEW_SEC) {
            lsi_log(session, LSI_LOG_ERROR,
                    "[policy] Invalid LITEHTTPD_POLICY_CLOCK_SKEW_SEC='%s' — failing closed",
                    skew_env);
            return -1;
        }
        out->clock_skew_sec = (int64_t)v;
    }

    const char *dom_env = getenv("LITEHTTPD_POLICY_DOMAIN");
    if (dom_env && dom_env[0]) {
        if (!valid_ident_str(dom_env, LHT_POLICY_DOMAIN_MAX)) {
            lsi_log(session, LSI_LOG_ERROR,
                    "[policy] Invalid LITEHTTPD_POLICY_DOMAIN='%s' — failing closed", dom_env);
            return -1;
        }
        size_t dl = strlen(dom_env);
        memcpy(out->domain, dom_env, dl + 1);
    }

    const char *pk_env = getenv("LITEHTTPD_POLICY_PUBKEY_FILE");
    if (pk_env && pk_env[0]) {
        if (pk_env[0] != '/' || strlen(pk_env) >= sizeof(out->pubkey_file) ||
            strstr(pk_env, "..")) {
            lsi_log(session, LSI_LOG_ERROR,
                    "[policy] Invalid LITEHTTPD_POLICY_PUBKEY_FILE — failing closed");
            return -1;
        }
        snprintf(out->pubkey_file, sizeof(out->pubkey_file), "%s", pk_env);
    }

    const char *mf_env = getenv("LITEHTTPD_POLICY_MANIFEST_FILE");
    if (mf_env && mf_env[0]) {
        if (mf_env[0] != '/' || strlen(mf_env) >= sizeof(out->manifest_file) ||
            strstr(mf_env, "..")) {
            lsi_log(session, LSI_LOG_ERROR,
                    "[policy] Invalid LITEHTTPD_POLICY_MANIFEST_FILE — failing closed");
            return -1;
        }
        snprintf(out->manifest_file, sizeof(out->manifest_file), "%s", mf_env);
        out->has_manifest = 1;
    }

    return 0;
}

int policy_integrity_load_cfg(lsi_session_t *session, policy_integrity_cfg_t *out)
{
    if (!out)
        return -1;
#ifdef HTACCESS_UNIT_TEST
    if (policy_integrity_load_proc_cfg(session, out) != 0)
        return -1;
    return policy_apply_session_domain(session, out);
#else
    uint64_t cur_gen = lht_mod_config_generation();
    if (!g_proc_policy_cfg_cache.loaded || g_proc_policy_cfg_cache.mod_cfg_gen != cur_gen) {
        policy_integrity_cfg_t tmp;
        memset(&tmp, 0, sizeof(tmp));
        if (policy_integrity_load_proc_cfg(session, &tmp) != 0)
            return -1;
        g_proc_policy_cfg_cache.cfg = tmp;
        g_proc_policy_cfg_cache.mod_cfg_gen = cur_gen;
        g_proc_policy_cfg_cache.loaded = 1;
    }
    const policy_integrity_cfg_t *src = &g_proc_policy_cfg_cache.cfg;
    if (src->sign_mode == POLICY_SIGN_OFF) {
        out->sign_mode = src->sign_mode;
        out->error_mode = src->error_mode;
        out->strict_unknown = src->strict_unknown;
        out->has_manifest = src->has_manifest;
        out->clock_skew_sec = src->clock_skew_sec;
        memcpy(out->domain, src->domain, strlen(src->domain) + 1u);
        out->pubkey_file[0] = '\0';
        out->manifest_file[0] = '\0';
    } else {
        *out = *src;
    }
    /* Domain may come from vhost server env (session); dirwalk runs before .htaccess SetEnv. */
    return policy_apply_session_domain(session, out);
#endif
}

static int g_cli_nonroot_ok = 0;
#ifdef HTACCESS_UNIT_TEST
static int g_force_prod_owner_check = 0;
#endif

static int allow_self_owned_trust_root(void)
{
    if (g_cli_nonroot_ok)
        return 1;
#ifdef HTACCESS_UNIT_TEST
    if (!g_force_prod_owner_check)
        return 1;
#endif
    return 0;
}

static int owner_acceptable(uid_t st_uid, uid_t euid, int allow_self)
{
    if (st_uid == 0)
        return 1;
    if (allow_self && st_uid == euid)
        return 1;
    return 0;
}

/* Traverse `path` component-by-component from "/" using `O_NOFOLLOW | O_NONBLOCK`
 * without following symlinks, verifying root ownership and non-group/world-writable
 * permissions on every directory and on the opened regular file, independently
 * of whether the worker process dropped privileges (`nobody`). */
int policy_open_trusted_file_nofollow(const char *path, struct stat *out_st, int *out_enoent)
{
    if (out_enoent)
        *out_enoent = 0;
    if (!path || path[0] != '/' || !out_st)
        return -1;

    int allow_self = allow_self_owned_trust_root();
    uid_t euid = geteuid();

    int dirfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0)
        return -1;

    struct stat dst;
    if (fstat(dirfd, &dst) != 0 || !S_ISDIR(dst.st_mode) || dst.st_uid != 0 ||
        (dst.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        close(dirfd);
        return -1;
    }

    const char *p = path;
    while (*p == '/')
        p++;
    if (*p == '\0') {
        close(dirfd);
        return -1;
    }

    while (*p != '\0') {
        const char *seg = p;
        while (*p != '\0' && *p != '/')
            p++;
        size_t slen = (size_t)(p - seg);
        if (slen == 0 || slen >= 256 || (slen == 1 && seg[0] == '.') ||
            (slen == 2 && seg[0] == '.' && seg[1] == '.')) {
            close(dirfd);
            return -1;
        }
        char comp[256];
        memcpy(comp, seg, slen);
        comp[slen] = '\0';

        while (*p == '/')
            p++;
        int is_last_file = (*p == '\0');

        if (!is_last_file) {
            const char *q = p;
            while (*q != '\0' && *q != '/')
                q++;
            while (*q == '/')
                q++;
            int is_immediate_parent = (*q == '\0');

            int next_dfd =
                openat(dirfd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
            int saved_err = errno;
            close(dirfd);
            if (next_dfd < 0) {
                if (out_enoent && saved_err == ENOENT)
                    *out_enoent = 1;
                return -1;
            }
            dirfd = next_dfd;

            if (fstat(dirfd, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
                close(dirfd);
                return -1;
            }
            if (!owner_acceptable(dst.st_uid, euid, allow_self)) {
                close(dirfd);
                return -1;
            }
            if (is_immediate_parent || !allow_self) {
                if ((dst.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
                    close(dirfd);
                    return -1;
                }
            } else {
                if ((dst.st_mode & (S_IWGRP | S_IWOTH)) != 0 &&
                    !(dst.st_uid == 0 && (dst.st_mode & S_ISVTX) != 0)) {
                    close(dirfd);
                    return -1;
                }
            }
        } else {
            int fd = openat(dirfd, comp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
            int saved_err = errno;
            close(dirfd);
            if (fd < 0) {
                if (out_enoent && saved_err == ENOENT)
                    *out_enoent = 1;
                return -1;
            }
            if (fstat(fd, out_st) != 0 || !S_ISREG(out_st->st_mode)) {
                close(fd);
                return -1;
            }
            if (!owner_acceptable(out_st->st_uid, euid, allow_self) ||
                (out_st->st_mode & (S_IWGRP | S_IWOTH)) != 0) {
                close(fd);
                return -1;
            }
            return fd;
        }
    }

    close(dirfd);
    return -1;
}

static int open_trusted_file_nofollow(const char *path, struct stat *out_st)
{
    return policy_open_trusted_file_nofollow(path, out_st, NULL);
}

/* Read an already-validated fd (`open_trusted_file_nofollow`) and confirm post-read
 * fstat identity + exact byte length. Consumes and closes `fd`. */
int policy_read_opened_trusted_fd(int fd, const struct stat *st_before, size_t max_bytes,
                                  uint8_t **out_buf, size_t *out_len,
                                  htaccess_file_meta_t *out_meta)
{
    *out_buf = NULL;
    *out_len = 0;

    if (st_before->st_size < 0 || (size_t)st_before->st_size > max_bytes) {
        close(fd);
        return -1;
    }

    size_t fsize = (size_t)st_before->st_size;
    uint8_t *buf = (uint8_t *)malloc(fsize + 1);
    if (!buf) {
        close(fd);
        return -1;
    }

    size_t got = 0;
    while (got < fsize) {
        ssize_t n = read(fd, buf + got, fsize - got);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        got += (size_t)n;
    }
    /* Ensure file did not grow past fsize and identity matches post-read. */
    uint8_t extra = 0;
    ssize_t tail = read(fd, &extra, 1);
    struct stat st_after;
    int fstat_rc = fstat(fd, &st_after);
    close(fd);

    if (got != fsize || tail != 0 || fstat_rc != 0) {
        free(buf);
        return -1;
    }
    htaccess_file_meta_t m_before, m_after;
    policy_meta_from_stat(st_before, &m_before);
    policy_meta_from_stat(&st_after, &m_after);
    if (!policy_meta_equal(&m_before, &m_after)) {
        free(buf);
        return -1;
    }
    buf[got] = 0;
    *out_buf = buf;
    *out_len = got;
    if (out_meta)
        *out_meta = m_before;
    return 0;
}

static int read_opened_trusted_fd(int fd, const struct stat *st_before, size_t max_bytes,
                                  uint8_t **out_buf, size_t *out_len,
                                  htaccess_file_meta_t *out_meta)
{
    return policy_read_opened_trusted_fd(fd, st_before, max_bytes, out_buf, out_len, out_meta);
}

static void invalidate_keyring(void)
{
    g_keyring.loaded = 0;
    g_keyring.key_count = 0;
    g_keyring.path[0] = '\0';
    memset(&g_keyring.meta, 0, sizeof(g_keyring.meta));
    g_keyring.generation++;
}

static void invalidate_manifest(void)
{
    g_manifest.loaded = 0;
    g_manifest.entry_count = 0;
    g_manifest.path[0] = '\0';
    memset(&g_manifest.meta, 0, sizeof(g_manifest.meta));
    free(g_manifest.entries);
    g_manifest.entries = NULL;
    g_manifest.generation++;
}

int policy_integrity_sync_trust_roots(const policy_integrity_cfg_t *cfg, uint64_t *out_keyring_gen,
                                      uint64_t *out_manifest_gen)
{
    if (out_keyring_gen)
        *out_keyring_gen = 0;
    if (out_manifest_gen)
        *out_manifest_gen = 0;
    if (!cfg || cfg->sign_mode == POLICY_SIGN_OFF)
        return 0;

    /* 1. Sync public keyring (required when PolicySigning != off).
     * Re-validates full O_NOFOLLOW root-to-leaf directory & file ownership/mode on every sync. */
    struct stat kst;
    int kfd = open_trusted_file_nofollow(cfg->pubkey_file, &kst);
    if (kfd < 0) {
        invalidate_keyring();
        lsi_log(NULL, LSI_LOG_ERROR,
                "[policy] Keyring '%s' missing, symlinked, or insecurely owned/writable — failing "
                "closed",
                cfg->pubkey_file);
        return -1;
    }
    htaccess_file_meta_t kmeta;
    policy_meta_from_stat(&kst, &kmeta);
    if (g_keyring.loaded && strcmp(g_keyring.path, cfg->pubkey_file) == 0 &&
        policy_meta_equal(&g_keyring.meta, &kmeta)) {
        close(kfd);
    } else {
        uint8_t *kbuf = NULL;
        size_t klen = 0;
        htaccess_file_meta_t loaded_meta;
        if (read_opened_trusted_fd(kfd, &kst, LHT_POLICY_MAX_KEYRING_BYTES, &kbuf, &klen,
                                   &loaded_meta) != 0) {
            invalidate_keyring();
            lsi_log(NULL, LSI_LOG_ERROR,
                    "[policy] Keyring '%s' failed security/IO read — failing closed",
                    cfg->pubkey_file);
            return -1;
        }
        lht_policy_pubkey_t *parsed =
            (lht_policy_pubkey_t *)calloc(LHT_POLICY_MAX_KEYS, sizeof(lht_policy_pubkey_t));
        if (!parsed) {
            free(kbuf);
            invalidate_keyring();
            return -1;
        }
        size_t cnt = 0;
        int rc = lht_policysig_parse_keyring(kbuf, klen, parsed, LHT_POLICY_MAX_KEYS, &cnt);
        free(kbuf);
        if (rc != LHT_RS_OK || cnt == 0) {
            free(parsed);
            invalidate_keyring();
            lsi_log(NULL, LSI_LOG_ERROR,
                    "[policy] Keyring '%s' parse rejected (rc=%d) — failing closed",
                    cfg->pubkey_file, rc);
            return -1;
        }
        memcpy(g_keyring.keys, parsed, cnt * sizeof(lht_policy_pubkey_t));
        free(parsed);
        g_keyring.key_count = cnt;
        g_keyring.meta = loaded_meta;
        snprintf(g_keyring.path, sizeof(g_keyring.path), "%s", cfg->pubkey_file);
        g_keyring.loaded = 1;
        g_keyring.generation++;
        if (g_keyring.generation == 0)
            g_keyring.generation = 1;
    }

    /* 2. Sync optional read-only manifest (same full path & ownership re-validation). */
    if (cfg->has_manifest) {
        struct stat mst;
        int mfd = open_trusted_file_nofollow(cfg->manifest_file, &mst);
        if (mfd < 0) {
            invalidate_manifest();
            lsi_log(NULL, LSI_LOG_ERROR,
                    "[policy] Manifest '%s' missing, symlinked, or insecurely owned/writable — "
                    "failing closed",
                    cfg->manifest_file);
            return -1;
        }
        htaccess_file_meta_t mmeta;
        policy_meta_from_stat(&mst, &mmeta);
        if (g_manifest.loaded && strcmp(g_manifest.path, cfg->manifest_file) == 0 &&
            policy_meta_equal(&g_manifest.meta, &mmeta)) {
            close(mfd);
        } else {
            uint8_t *mbuf = NULL;
            size_t mlen = 0;
            htaccess_file_meta_t loaded_mmeta;
            if (read_opened_trusted_fd(mfd, &mst, LHT_POLICY_MAX_MANIFEST_BYTES, &mbuf, &mlen,
                                       &loaded_mmeta) != 0) {
                invalidate_manifest();
                lsi_log(NULL, LSI_LOG_ERROR,
                        "[policy] Manifest '%s' failed security/IO read — failing closed",
                        cfg->manifest_file);
                return -1;
            }
            lht_policy_manifest_entry_t *entries = (lht_policy_manifest_entry_t *)calloc(
                LHT_POLICY_MAX_MANIFEST_ENTRIES, sizeof(lht_policy_manifest_entry_t));
            if (!entries) {
                free(mbuf);
                invalidate_manifest();
                return -1;
            }
            size_t mcnt = 0;
            int mrc = lht_policysig_parse_manifest(mbuf, mlen, entries,
                                                   LHT_POLICY_MAX_MANIFEST_ENTRIES, &mcnt);
            free(mbuf);
            if (mrc != LHT_RS_OK) {
                free(entries);
                invalidate_manifest();
                lsi_log(NULL, LSI_LOG_ERROR,
                        "[policy] Manifest '%s' parse rejected (rc=%d) — failing closed",
                        cfg->manifest_file, mrc);
                return -1;
            }
            free(g_manifest.entries);
            g_manifest.entries = entries;
            g_manifest.entry_count = mcnt;
            g_manifest.meta = loaded_mmeta;
            snprintf(g_manifest.path, sizeof(g_manifest.path), "%s", cfg->manifest_file);
            g_manifest.loaded = 1;
            g_manifest.generation++;
            if (g_manifest.generation == 0)
                g_manifest.generation = 1;
        }
    } else if (g_manifest.loaded) {
        invalidate_manifest();
    }

    if (out_keyring_gen)
        *out_keyring_gen = g_keyring.generation;
    if (out_manifest_gen)
        *out_manifest_gen = g_manifest.loaded ? g_manifest.generation : 0;
    return 0;
}

int policy_integrity_manifest_lookup(const char *domain, const char *scope,
                                     uint64_t *out_min_version, int *out_required)
{
    if (out_min_version)
        *out_min_version = 0;
    if (out_required)
        *out_required = 0;
    if (!g_manifest.loaded || !g_manifest.entries || !domain || !scope)
        return 0;

    for (size_t i = 0; i < g_manifest.entry_count; i++) {
        if (strcmp(g_manifest.entries[i].domain, domain) == 0 &&
            strcmp(g_manifest.entries[i].scope, scope) == 0) {
            if (out_min_version)
                *out_min_version = g_manifest.entries[i].min_version;
            if (out_required)
                *out_required = (int)g_manifest.entries[i].required;
            return 1;
        }
    }
    return 0;
}

int policy_integrity_pubkey_fp_active(const uint8_t pubkey_fp[32])
{
    if (!g_keyring.loaded || !pubkey_fp)
        return 0;
    for (size_t i = 0; i < g_keyring.key_count; i++) {
        if (lht_ct_eq(g_keyring.keys[i].pubkey_fp, pubkey_fp, 32) == 1)
            return 1;
    }
    return 0;
}

int policy_integrity_entry_still_valid(const policy_integrity_cfg_t *cfg, const char *scope,
                                       const htaccess_cache_policy_meta_t *pol, int64_t now_unix)
{
    if (!cfg || !pol)
        return 0;
    if (cfg->sign_mode == POLICY_SIGN_OFF)
        return 1;
    if ((pol->policy_flags & HTACCESS_CACHE_FLAG_SIGNED_VERIFIED) == 0u)
        return 0;
    /* Must still be backed by an exact active public key fingerprint. */
    if (!policy_integrity_pubkey_fp_active(pol->sig_pubkey_fp))
        return 0;
    /* Expiration check on every cache hit and every LKG fallback. */
    if (pol->sig_expires > 0) {
        if (now_unix <= 0)
            return 0;
        int64_t deadline = pol->sig_expires;
        if (cfg->clock_skew_sec > 0 && deadline <= INT64_MAX - cfg->clock_skew_sec)
            deadline += cfg->clock_skew_sec;
        if (now_unix > deadline)
            return 0;
    }
    /* Manifest min_version rollback protection even on cached/LKG entries. */
    if (cfg->has_manifest) {
        uint64_t min_ver = 0;
        int req = 0;
        if (policy_integrity_manifest_lookup(cfg->domain, scope, &min_ver, &req)) {
            if (pol->sig_version < min_ver)
                return 0;
        }
    }
    return 1;
}

int policy_integrity_verify_in_dir(const policy_integrity_cfg_t *cfg, int dirfd,
                                   const char *sig_filename, const char *scope,
                                   const uint8_t *htaccess_bytes, size_t htaccess_len,
                                   int64_t now_unix, htaccess_file_meta_t *out_sig_meta,
                                   lht_policy_verify_out_t *out_vout)
{
    if (out_sig_meta)
        memset(out_sig_meta, 0, sizeof(*out_sig_meta));
    if (out_vout)
        memset(out_vout, 0, sizeof(*out_vout));
    if (!cfg || !g_keyring.loaded || dirfd < 0 || !sig_filename || !scope)
        return -1;

    int sfd = openat(dirfd, sig_filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (sfd < 0)
        return -1;

    struct stat sst_before;
    if (fstat(sfd, &sst_before) != 0 || !S_ISREG(sst_before.st_mode) ||
        (sst_before.st_mode & S_IWOTH) != 0 || sst_before.st_size <= 0 ||
        (size_t)sst_before.st_size > LHT_POLICY_MAX_SIG_BYTES) {
        close(sfd);
        return -1;
    }

    size_t slen = (size_t)sst_before.st_size;
    uint8_t *sbuf = (uint8_t *)malloc(slen + 1);
    if (!sbuf) {
        close(sfd);
        return -1;
    }

    size_t got = 0;
    while (got < slen) {
        ssize_t n = read(sfd, sbuf + got, slen - got);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(sbuf);
            close(sfd);
            return -1;
        }
        if (n == 0)
            break;
        got += (size_t)n;
    }
    uint8_t extra = 0;
    ssize_t tail = read(sfd, &extra, 1);
    struct stat sst_after;
    int af_rc = fstat(sfd, &sst_after);
    close(sfd);

    htaccess_file_meta_t sm_before, sm_after;
    policy_meta_from_stat(&sst_before, &sm_before);
    policy_meta_from_stat(&sst_after, &sm_after);
    if (got != slen || tail != 0 || af_rc != 0 || !policy_meta_equal(&sm_before, &sm_after)) {
        free(sbuf);
        return -1;
    }
    sbuf[got] = 0;
    if (out_sig_meta)
        *out_sig_meta = sm_before;

    lht_policy_verify_out_t vout;
    memset(&vout, 0, sizeof(vout));
    int vrc = lht_policysig_verify_bundle(
        htaccess_bytes, htaccess_len, sbuf, got, cfg->domain, strlen(cfg->domain), scope,
        strlen(scope), g_keyring.keys, g_keyring.key_count, now_unix, cfg->clock_skew_sec, &vout);
    free(sbuf);
    if (out_vout)
        *out_vout = vout;
    if (vrc != LHT_RS_OK || vout.reason_code != LHT_PSIG_OK)
        return -1;

    if (cfg->has_manifest) {
        uint64_t min_ver = 0;
        int req = 0;
        if (policy_integrity_manifest_lookup(cfg->domain, scope, &min_ver, &req)) {
            if (vout.version < min_ver)
                return -1;
        }
    }
    return 0;
}

int policy_integrity_compute_scope(const char *walk_root, const char *htaccess_path,
                                   char *out_scope, size_t out_cap)
{
    if (!walk_root || !htaccess_path || !out_scope || out_cap < 4)
        return -1;
    size_t rlen = strlen(walk_root);
    while (rlen > 1 && walk_root[rlen - 1] == '/')
        rlen--;
    size_t hlen = strlen(htaccess_path);
    if (hlen <= rlen || strncmp(walk_root, htaccess_path, rlen) != 0)
        return -1;
    const char *rel = htaccess_path + rlen;
    if (rlen == 1 && walk_root[0] == '/')
        rel = htaccess_path;
    if (*rel != '/')
        return -1;

    /* Collapse duplicate slashes and reject any "." or ".." segment. */
    size_t o = 0;
    const char *p = rel;
    while (*p) {
        while (*p == '/')
            p++;
        if (!*p)
            break;
        const char *slash = strchr(p, '/');
        size_t slen = slash ? (size_t)(slash - p) : strlen(p);
        if ((slen == 1 && p[0] == '.') || (slen == 2 && p[0] == '.' && p[1] == '.'))
            return -1;
        if (o + 1 + slen >= out_cap || o + 1 + slen > LHT_POLICY_SCOPE_MAX)
            return -1;
        out_scope[o++] = '/';
        for (size_t i = 0; i < slen; i++) {
            unsigned char c = (unsigned char)p[i];
            if (c <= 0x20 || c >= 0x7f || c == '\\')
                return -1;
            out_scope[o++] = (char)c;
        }
        p = slash ? slash : p + slen;
    }
    if (o < 2)
        return -1;
    out_scope[o] = '\0';
    return 0;
}

static uint64_t fnv1a_update(uint64_t h, const char *s)
{
    if (!s)
        return h;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= (uint64_t)(*p);
        h *= 1099511628211ULL;
    }
    h ^= 0xffULL;
    h *= 1099511628211ULL;
    return h;
}

uint64_t policy_integrity_trust_ctx_hash(const char *domain, const char *walk_root,
                                         const char *access_filename)
{
    uint64_t h = 14695981039346656037ULL;
    h = fnv1a_update(h, domain ? domain : "default");
    h = fnv1a_update(h, walk_root ? walk_root : "");
    h = fnv1a_update(h, access_filename ? access_filename : ".htaccess");
    return h;
}

const char *policy_integrity_reason_str(int reason_code)
{
    switch (reason_code) {
    case LHT_PSIG_OK:
        return "ok";
    case LHT_PSIG_ERR_FORMAT:
        return "malformed signature file";
    case LHT_PSIG_ERR_DOMAIN_MISMATCH:
        return "domain mismatch";
    case LHT_PSIG_ERR_SCOPE_MISMATCH:
        return "scope mismatch (cross-directory copy rejected)";
    case LHT_PSIG_ERR_HASH_MISMATCH:
        return "SHA-256 content digest mismatch";
    case LHT_PSIG_ERR_EXPIRED:
        return "signature expired";
    case LHT_PSIG_ERR_UNKNOWN_KID:
        return "unknown or revoked kid";
    case LHT_PSIG_ERR_BAD_SIGNATURE:
        return "Ed25519 signature invalid";
    case LHT_PSIG_ERR_CLOCK_INVALID:
        return "system clock invalid for expiring signature";
    default:
        return "signature/manifest verification failed";
    }
}

void policy_integrity_set_cli_nonroot_ok(int allow)
{
    g_cli_nonroot_ok = allow ? 1 : 0;
}

#ifdef HTACCESS_UNIT_TEST
void policy_integrity_test_force_prod_owner_check(int force_prod)
{
    g_force_prod_owner_check = force_prod ? 1 : 0;
}
#endif

LHT_INTERNAL void policy_integrity_invalidate_env_cache(void)
{
#ifndef HTACCESS_UNIT_TEST
    g_proc_policy_cfg_cache.loaded = 0;
#endif
}

void policy_integrity_reset_for_test(void)
{
    policy_integrity_invalidate_env_cache();
    invalidate_keyring();
    invalidate_manifest();
    g_keyring.generation = 0;
    g_manifest.generation = 0;
#ifdef HTACCESS_UNIT_TEST
    g_force_prod_owner_check = 0;
#endif
}
