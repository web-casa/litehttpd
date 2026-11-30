/**
 * htaccess_exec_auth.c - AuthType Basic executor
 *
 * Collects auth config from directive list, validates Authorization header
 * against htpasswd file entries. Supports crypt hash format.
 *
 * Validates: Requirements 10.1-10.9
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "htaccess_exec_auth.h"
#include "htaccess_botcrypto.h"
#include "htaccess_metrics.h"
#include "litehttpd_rs.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <crypt.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <time.h>

/** Maximum base64-encoded credential length we accept (user:pass). */
#define MAX_AUTH_B64_LEN 1024
_Static_assert(LHT_RS_ABI_VERSION == 3u, "litehttpd_rs ABI version mismatch");
_Static_assert(LHT_AUTH_MAX_B64_LEN == MAX_AUTH_B64_LEN, "auth b64 cap mismatch");

/** Default and clamp bounds for bcrypt cost factor protection against CPU DoS. */
#define AUTH_BCRYPT_COST_DEFAULT 12
#define AUTH_BCRYPT_COST_MIN 4
#define AUTH_BCRYPT_COST_MAX 16
/** Upper cap for glibc SHA-256 ($5$) / SHA-512 ($6$) explicit rounds=N CPU DoS guard. */
#define AUTH_SHA_CRYPT_ROUNDS_MAX 100000L

/** Bounded per-worker positive credential cache (HMAC-SHA256 keyed, zero plaintext). */
#define AUTH_CACHE_SLOTS 256
#define AUTH_CACHE_TTL_SEC 60

static void secure_zero(void *p, size_t n)
{
    if (!p || n == 0)
        return;
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--)
        *vp++ = 0;
}

typedef struct {
    uint8_t digest[32];
    int64_t expires_at;
    uint64_t last_used;
    uint8_t valid;
} auth_cache_entry_t;

static struct {
    uint8_t key[32];
    pid_t key_pid;
    uint64_t seq;
    uint64_t hits;
    uint64_t misses;
    int64_t clock_offset_sec;
    auth_cache_entry_t slots[AUTH_CACHE_SLOTS];
} g_auth_cache;

static int64_t auth_now_sec(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
        return (int64_t)ts.tv_sec + g_auth_cache.clock_offset_sec;
    return (int64_t)time(NULL) + g_auth_cache.clock_offset_sec;
}

static void auth_cache_ensure_key(void)
{
    pid_t pid = getpid();
    if (g_auth_cache.key_pid == pid)
        return;

    /* Fork-safe re-key: drop inherited slots and draw fresh CSPRNG key. */
    memset(g_auth_cache.slots, 0, sizeof(g_auth_cache.slots));
    g_auth_cache.seq = 0;

    int got_rand = 0;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        size_t off = 0;
        while (off < sizeof(g_auth_cache.key)) {
            ssize_t r = read(fd, g_auth_cache.key + off, sizeof(g_auth_cache.key) - off);
            if (r <= 0)
                break;
            off += (size_t)r;
        }
        close(fd);
        if (off == sizeof(g_auth_cache.key))
            got_rand = 1;
    }
    if (!got_rand) {
        struct timespec rt = {0, 0}, mt = {0, 0};
        (void)clock_gettime(CLOCK_REALTIME, &rt);
        (void)clock_gettime(CLOCK_MONOTONIC, &mt);
        uint64_t seed[6];
        seed[0] = (uint64_t)pid;
        seed[1] = (uint64_t)rt.tv_sec;
        seed[2] = (uint64_t)rt.tv_nsec;
        seed[3] = (uint64_t)mt.tv_sec;
        seed[4] = (uint64_t)mt.tv_nsec;
        seed[5] = (uint64_t)(uintptr_t)&g_auth_cache;
        bc_sha256((const uint8_t *)seed, sizeof(seed), g_auth_cache.key);
    }
    g_auth_cache.key_pid = pid;
}

static void auth_put_u64_le(uint8_t *dst, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        dst[i] = (uint8_t)((v >> (8 * i)) & 0xffU);
}

static void auth_put_u32_le(uint8_t *dst, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        dst[i] = (uint8_t)((v >> (8 * i)) & 0xffU);
}

static int auth_cache_compute_digest(const struct stat *st, int max_cost, const char *user,
                                     const char *pass, uint8_t out[32])
{
    if (!st || !user || !pass)
        return 0;
    size_t ulen = strlen(user);
    size_t plen = strlen(pass);
    /* Fixed 68-byte header (dev|ino|mtim|ctim|size|max_cost|ulen|plen) + user + NUL + pass */
    uint8_t msg[1280];
    if (ulen > 1024 || plen > 1024 || 68 + ulen + 1 + plen > sizeof(msg))
        return 0;

    auth_cache_ensure_key();
    auth_put_u64_le(msg + 0, (uint64_t)st->st_dev);
    auth_put_u64_le(msg + 8, (uint64_t)st->st_ino);
    auth_put_u64_le(msg + 16, (uint64_t)st->st_mtim.tv_sec);
    auth_put_u64_le(msg + 24, (uint64_t)st->st_mtim.tv_nsec);
    auth_put_u64_le(msg + 32, (uint64_t)st->st_ctim.tv_sec);
    auth_put_u64_le(msg + 40, (uint64_t)st->st_ctim.tv_nsec);
    auth_put_u64_le(msg + 48, (uint64_t)st->st_size);
    auth_put_u32_le(msg + 56, (uint32_t)max_cost);
    auth_put_u32_le(msg + 60, (uint32_t)ulen);
    auth_put_u32_le(msg + 64, (uint32_t)plen);
    memcpy(msg + 68, user, ulen);
    msg[68 + ulen] = 0;
    memcpy(msg + 68 + ulen + 1, pass, plen);

    bc_hmac_sha256(g_auth_cache.key, sizeof(g_auth_cache.key), msg, 68 + ulen + 1 + plen, out);
    secure_zero(msg, 68 + ulen + 1 + plen);
    return 1;
}

static int auth_cache_lookup(const uint8_t digest[32], int64_t now)
{
    for (int i = 0; i < AUTH_CACHE_SLOTS; i++) {
        auth_cache_entry_t *e = &g_auth_cache.slots[i];
        if (!e->valid)
            continue;
        if (now >= e->expires_at) {
            e->valid = 0;
            continue;
        }
        if (bc_cteq(e->digest, digest, 32) == 1) {
            e->last_used = ++g_auth_cache.seq;
            g_auth_cache.hits++;
            LHT_METRICS_INC(auth_cache_hits_total);
            return 1;
        }
    }
    g_auth_cache.misses++;
    LHT_METRICS_INC(auth_cache_misses_total);
    return 0;
}

static void auth_cache_insert(const uint8_t digest[32], int64_t now)
{
    int victim = -1;
    uint64_t oldest_seq = UINT64_MAX;

    for (int i = 0; i < AUTH_CACHE_SLOTS; i++) {
        auth_cache_entry_t *e = &g_auth_cache.slots[i];
        if (e->valid && now >= e->expires_at)
            e->valid = 0;

        if (e->valid && bc_cteq(e->digest, digest, 32) == 1) {
            e->expires_at = now + AUTH_CACHE_TTL_SEC;
            e->last_used = ++g_auth_cache.seq;
            return;
        }
        if (!e->valid) {
            if (victim < 0 || g_auth_cache.slots[victim].valid)
                victim = i;
        } else if (victim < 0 || (g_auth_cache.slots[victim].valid && e->last_used < oldest_seq)) {
            oldest_seq = e->last_used;
            victim = i;
        }
    }

    if (victim >= 0) {
        auth_cache_entry_t *slot = &g_auth_cache.slots[victim];
        memcpy(slot->digest, digest, 32);
        slot->expires_at = now + AUTH_CACHE_TTL_SEC;
        slot->last_used = ++g_auth_cache.seq;
        slot->valid = 1;
    }
}

void auth_cache_clear(void)
{
    secure_zero(g_auth_cache.slots, sizeof(g_auth_cache.slots));
    secure_zero(g_auth_cache.key, sizeof(g_auth_cache.key));
    g_auth_cache.key_pid = 0;
    g_auth_cache.seq = 0;
    g_auth_cache.hits = 0;
    g_auth_cache.misses = 0;
    g_auth_cache.clock_offset_sec = 0;
}

void auth_cache_get_stats(uint64_t *hits, uint64_t *misses)
{
    if (hits)
        *hits = g_auth_cache.hits;
    if (misses)
        *misses = g_auth_cache.misses;
}

#ifdef HTACCESS_UNIT_TEST
void auth_cache_advance_clock_for_test(int64_t delta_sec)
{
    g_auth_cache.clock_offset_sec += delta_sec;
}
#endif

/**
 * Parse bcrypt cost from "$2a$NN$", "$2b$NN$", "$2x$NN$", or "$2y$NN$" via
 * pure-std Rust litehttpd-core. Returns cost (0..99) or -1.
 */
static int parse_bcrypt_cost(const char *hash)
{
    if (!hash)
        return -1;
    int32_t bcost = -1;
    if (lht_htpasswd_parse_cost((const uint8_t *)hash, strlen(hash), &bcost, NULL) != LHT_RS_OK)
        return -1;
    return (int)bcost;
}

/**
 * Parse explicit rounds from glibc SHA-256/512 crypt ("$5$rounds=N$..." or "$6$rounds=N$...")
 * via pure-std Rust litehttpd-core. Returns parsed rounds (>= 0, saturated) or -1.
 */
static long parse_shacrypt_rounds(const char *hash)
{
    if (!hash)
        return -1;
    int64_t rounds = -1;
    if (lht_htpasswd_parse_cost((const uint8_t *)hash, strlen(hash), NULL, &rounds) != LHT_RS_OK)
        return -1;
    if (rounds < 0)
        return -1;
    return (rounds > (int64_t)LONG_MAX) ? LONG_MAX : (long)rounds;
}

int auth_get_max_bcrypt_cost(void)
{
    const char *env = getenv("LITEHTTPD_MAX_BCRYPT_COST");
    if (!env || !env[0])
        return AUTH_BCRYPT_COST_DEFAULT;
    char *end = NULL;
    long v = strtol(env, &end, 10);
    if (!end || *end != '\0')
        return AUTH_BCRYPT_COST_DEFAULT;
    if (v < AUTH_BCRYPT_COST_MIN)
        return AUTH_BCRYPT_COST_MIN;
    if (v > AUTH_BCRYPT_COST_MAX)
        return AUTH_BCRYPT_COST_MAX;
    return (int)v;
}

static int ct_streq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la != lb)
        return 0;
    return (lht_ct_eq((const uint8_t *)a, (const uint8_t *)b, la) == 1) ? 1 : 0;
}

int htpasswd_check(const char *hash, const char *password)
{
    if (!hash || !password)
        return -1;

    size_t hlen = strlen(hash);
    size_t plen = strlen(password);

    /* Apache APR1-MD5 ($apr1$...) — verified in pure-std Rust litehttpd-core */
    if (strncmp(hash, "$apr1$", 6) == 0) {
        int rc =
            lht_htpasswd_verify_apr1((const uint8_t *)hash, hlen, (const uint8_t *)password, plen);
        return (rc == 1 || rc == 0) ? rc : -1;
    }

    /* Apache SHA-1 ({SHA}...) — verified in pure-std Rust litehttpd-core */
    if (strncmp(hash, "{SHA}", 5) == 0) {
        int rc =
            lht_htpasswd_verify_sha1((const uint8_t *)hash, hlen, (const uint8_t *)password, plen);
        return (rc == 1 || rc == 0) ? rc : -1;
    }

    /* Guard single-threaded OLS workers against high-cost bcrypt & SHA-crypt CPU DoS. */
    int32_t bcost = -1;
    int64_t srounds = -1;
    if (lht_htpasswd_parse_cost((const uint8_t *)hash, hlen, &bcost, &srounds) != LHT_RS_OK)
        return -1;
    if (bcost >= 0 && bcost > auth_get_max_bcrypt_cost())
        return -1;
    if (srounds > (int64_t)AUTH_SHA_CRYPT_ROUNDS_MAX)
        return -1;

    /* Standard crypt_r() handles DES, $1$, $5$, $6$, and libxcrypt $2y$/$2b$ */
    static __thread struct crypt_data cdata;
    static __thread int cdata_ready = 0;
    if (!cdata_ready) {
        memset(&cdata, 0, sizeof(cdata));
        cdata_ready = 1;
    }
    cdata.initialized = 0;
    char *result = crypt_r(password, hash, &cdata);
    int matched = result ? ct_streq(result, hash) : -1;
    secure_zero(&cdata, sizeof(cdata));
    return matched;
}

int auth_username_in_list(const char *user, const char *list)
{
    if (!user || !list)
        return 0;
    size_t ulen = strlen(user);
    const char *p = list;
    while (*p) {
        while (*p == ' ' || *p == '\t')
            p++;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        size_t tlen = (size_t)(p - start);
        if (tlen == ulen && memcmp(start, user, ulen) == 0)
            return 1;
    }
    return 0;
}

static int username_in_list(const char *user, const char *list)
{
    return auth_username_in_list(user, list);
}

/**
 * Evaluate whether `user` satisfies the "Require user" username constraints in
 * one level of the Require tree, honouring container boolean semantics:
 *   - mode 0 (OR: top level / RequireAny): satisfied if ANY user constraint at
 *     this level matches (or any nested container is satisfied).
 *   - mode 1 (AND: RequireAll): satisfied only if EVERY user constraint matches
 *     and every nested container is satisfied — so "<RequireAll> Require user
 *     alice; Require user bob </RequireAll>" requires BOTH (i.e. denies alice),
 *     instead of the previous flat-OR which would have let alice through.
 *
 * Non-user directives (ip/env/valid-user/...) are NOT evaluated here — they are
 * handled by exec_require against the request. In OR mode we therefore do NOT
 * credit a non-user branch as satisfying the username (we can't tell here if it
 * matched), keeping the decision fail-closed.
 *
 * `*seen` is set if any DIR_REQUIRE_USER constraint exists in this subtree.
 * Recurses through the two levels of nesting the parser permits.
 */
static int eval_user_tree(const htaccess_directive_t *list, int mode, const char *user, int depth,
                          int *seen)
{
    const htaccess_directive_t *dir;
    int or_match = 0; /* OR mode: did some user branch match? */
    int and_ok = 1;   /* AND mode: have all user constraints matched? */

    for (dir = list; dir; dir = dir->next) {
        if (dir->type == DIR_REQUIRE_USER) {
            *seen = 1;
            int m = username_in_list(user, dir->value);
            if (mode == 1) {
                if (!m)
                    and_ok = 0;
            } else {
                if (m)
                    or_match = 1;
            }
        } else if ((dir->type == DIR_REQUIRE_ANY_OPEN || dir->type == DIR_REQUIRE_ALL_OPEN) &&
                   depth < 2) {
            int sub_mode = (dir->type == DIR_REQUIRE_ALL_OPEN) ? 1 : 0;
            int sub_seen = 0;
            int r = eval_user_tree(dir->data.require_container.children, sub_mode, user, depth + 1,
                                   &sub_seen);
            if (sub_seen) {
                *seen = 1;
                if (mode == 1) {
                    if (!r)
                        and_ok = 0;
                } else {
                    if (r)
                        or_match = 1;
                }
            }
            /* A nested container with no user constraint does not affect the
             * username decision at this level. */
        }
    }
    return (mode == 1) ? and_ok : or_match;
}

/**
 * After successful authentication, enforce any "Require user" username lists.
 * Returns 1 if access is permitted. A bare top-level "Require valid-user"
 * widens acceptance to any valid user (require_any_valid_user); otherwise the
 * username must satisfy the Require tree's user constraints (see eval_user_tree).
 */
static int user_satisfies_require(const char *user, const htaccess_directive_t *directives,
                                  int require_any_valid_user)
{
    if (require_any_valid_user)
        return 1;

    int has_user_constraint = 0;
    /* Top-level Require list is an implicit OR (mode 0). */
    int ok = eval_user_tree(directives, 0, user, 0, &has_user_constraint);

    /* No "Require user" constraint at all → any valid user is fine. */
    if (!has_user_constraint)
        return 1;
    return ok;
}

/**
 * Open an AuthUserFile safely. Performs ALL security checks in one place:
 *   - reject relative paths and ".." traversal,
 *   - confine the resolved path to the document-root subtree (prevents using
 *     the Basic-Auth endpoint as an oracle against /etc/shadow or other
 *     tenants' files); fail closed if the docroot can't be determined,
 *   - open the canonical path with O_NOFOLLOW + fstat() to close the
 *     realpath()->open() TOCTOU window (a final-component symlink swap) and
 *     ensure a regular file.
 * Returns an open FILE* (caller fclose) or NULL on any rejection/error.
 */
typedef struct {
    char real_auth[PATH_MAX];
    char real_root[PATH_MAX];
    char opened[PATH_MAX];
} auth_path_scratch_t;

static FILE *open_confined_htpasswd(lsi_session_t *session, const char *path, struct stat *out_st)
{
    if (!path || !path[0] || path[0] != '/' || strstr(path, ".."))
        return NULL;

    int dr_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &dr_len);
    if (!doc_root || dr_len <= 0)
        return NULL;

    auth_path_scratch_t *sc = (auth_path_scratch_t *)malloc(sizeof(*sc));
    if (!sc)
        return NULL;

    if (!realpath(path, sc->real_auth) || !realpath(doc_root, sc->real_root)) {
        free(sc);
        return NULL;
    }

    size_t rr_len = strlen(sc->real_root);
    while (rr_len > 1 && sc->real_root[rr_len - 1] == '/')
        sc->real_root[--rr_len] = '\0';
    if (strncmp(sc->real_auth, sc->real_root, rr_len) != 0 ||
        (sc->real_auth[rr_len] != '\0' && sc->real_auth[rr_len] != '/')) {
        free(sc);
        return NULL;
    }

    /* O_NONBLOCK avoids hanging the single-threaded worker if real_auth is a
     * FIFO/device (including a post-realpath swap); cleared after S_ISREG.
     * Note: does not protect against hung NFS/FUSE mounts or all parent-dir
     * TOCTOU (engine-level openat2/restrained handles the latter). */
    int fd = open(sc->real_auth, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        free(sc);
        return NULL;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        free(sc);
        return NULL;
    }

    int fl = fcntl(fd, F_GETFL);
    if (fl < 0 || fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) != 0) {
        close(fd);
        free(sc);
        return NULL;
    }

    /* TOCTOU defence: O_NOFOLLOW only guards the final component. An attacker
     * who controls the docroot could swap an *intermediate* directory for a
     * symlink between realpath() and open(), making the opened file escape the
     * docroot. Re-resolve the path actually opened (via /proc/self/fd) and
     * re-confirm it is still beneath the document root. */
    {
        char fdlink[64];
        snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", fd);
        ssize_t rl = readlink(fdlink, sc->opened, sizeof(sc->opened) - 1);
        if (rl < 0) {
            close(fd);
            free(sc);
            return NULL;
        }
        sc->opened[rl] = '\0';
        if (strncmp(sc->opened, sc->real_root, rr_len) != 0 ||
            (sc->opened[rr_len] != '\0' && sc->opened[rr_len] != '/')) {
            lsi_log(session, LSI_LOG_ERROR,
                    "[htaccess] AuthUserFile resolved outside document root "
                    "after open ('%s') — rejected",
                    sc->opened);
            close(fd);
            free(sc);
            return NULL;
        }
    }

    if (st.st_mode & 0004)
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] AuthUserFile '%s' is world-readable (mode %o), "
                "consider restricting permissions",
                sc->real_auth, (unsigned)(st.st_mode & 0777));

    free(sc);
    FILE *fp = fdopen(fd, "r");
    if (!fp) {
        close(fd);
        return NULL;
    }
    if (out_st)
        *out_st = st;
    return fp;
}

/**
 * Parse "Basic <base64>" from Authorization header via pure-std Rust litehttpd-core.
 * Returns 1 on success, fills user/pass (caller frees & securely wipes pass).
 */
static int parse_basic_auth(const char *auth_header, int auth_len, char **out_user, char **out_pass)
{
    if (!auth_header || auth_len < 7 || !out_user || !out_pass)
        return 0;

    size_t b64_len = (size_t)(auth_len - 6);
    if (b64_len > MAX_AUTH_B64_LEN)
        return 0;

    size_t buf_cap = (b64_len / 4) * 3 + 4;
    char *user_buf = (char *)malloc(buf_cap);
    char *pass_buf = (char *)malloc(buf_cap);
    if (!user_buf || !pass_buf) {
        free(user_buf);
        free(pass_buf);
        return 0;
    }

    size_t ulen = 0;
    size_t plen = 0;
    int rc =
        lht_auth_parse_basic((const uint8_t *)auth_header, (size_t)auth_len, (uint8_t *)user_buf,
                             buf_cap, &ulen, (uint8_t *)pass_buf, buf_cap, &plen);
    if (rc != LHT_RS_OK) {
        secure_zero(user_buf, buf_cap);
        secure_zero(pass_buf, buf_cap);
        free(user_buf);
        free(pass_buf);
        return 0;
    }

    *out_user = user_buf;
    *out_pass = pass_buf;
    return 1;
}

void auth_collect_config(const htaccess_directive_t *directives, const auth_cfg_t *parent_cfg,
                         auth_cfg_t *out)
{
    if (!out)
        return;
    if (parent_cfg) {
        *out = *parent_cfg;
    } else {
        out->auth_type = NULL;
        out->auth_name = NULL;
        out->auth_user_file = NULL;
    }
    for (const htaccess_directive_t *dir = directives; dir; dir = dir->next) {
        switch (dir->type) {
        case DIR_AUTH_TYPE:
            out->auth_type = dir->value;
            break;
        case DIR_AUTH_NAME:
            out->auth_name = dir->value;
            break;
        case DIR_AUTH_USER_FILE:
            out->auth_user_file = dir->value;
            break;
        default:
            break;
        }
    }
}

void auth_send_challenge(lsi_session_t *session, const auth_cfg_t *cfg)
{
    if (!session)
        return;
    const char *realm =
        (cfg && cfg->auth_name && cfg->auth_name[0]) ? cfg->auth_name : "Restricted";
    lsi_session_set_www_authenticate(session, realm, (int)strlen(realm));
    lsi_session_set_status(session, 401);
}

/**
 * Scan htpasswd file for user:hash, ALWAYS executing a representative
 * htpasswd_check() even when the username does not exist to eliminate
 * user-enumeration timing side-channels.
 */
static int hash_cost_rank(const char *hash)
{
    if (!hash || !hash[0])
        return 0;
    if (strncmp(hash, "$2", 2) == 0)
        return 4; /* bcrypt */
    if (strncmp(hash, "$6$", 3) == 0 || strncmp(hash, "$5$", 3) == 0)
        return 3; /* SHA-512 / SHA-256 crypt */
    if (strncmp(hash, "$apr1$", 6) == 0 || strncmp(hash, "$1$", 3) == 0)
        return 2; /* MD5-crypt / APR1 (1000 rounds) */
    return 1;     /* {SHA} / DES */
}

static int verify_user_in_htpasswd(lsi_session_t *session, FILE *fp, const char *user,
                                   const char *pass, int max_cost)
{
    static const char dummy_fallback[] = "$apr1$00000000$0000000000000000000000";
    char line[512];
    char dummy_hash[256] = {0};
    int dummy_rank = 0;
    int user_found = 0;
    int authenticated = 0;

    while (fgets(line, sizeof(line), fp)) {
        size_t len = strlen(line);
        /* If line did not end with '\n' and we are not at EOF, it exceeded
         * sizeof(line)-1: drain remainder and skip to prevent line-splitting
         * into a synthetic second user:hash entry. */
        if (len > 0 && line[len - 1] != '\n' && !feof(fp)) {
            int ch;
            while ((ch = fgetc(fp)) != EOF && ch != '\n')
                ;
            continue;
        }
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';

        char *colon = strchr(line, ':');
        if (!colon)
            continue;
        *colon = '\0';
        const char *hash = colon + 1;
        int bcost = parse_bcrypt_cost(hash);
        long srounds = parse_shacrypt_rounds(hash);
        int cost_exceeded =
            (bcost >= 0 && bcost > max_cost) || (srounds > AUTH_SHA_CRYPT_ROUNDS_MAX);
        int rank = hash_cost_rank(hash);
        if (hash[0] && !cost_exceeded && rank > dummy_rank && strlen(hash) < sizeof(dummy_hash)) {
            memcpy(dummy_hash, hash, strlen(hash) + 1);
            dummy_rank = rank;
        }

        if (!user_found && strcmp(line, user) == 0) {
            user_found = 1;
            if (bcost >= 0 && bcost > max_cost) {
                lsi_log(session, LSI_LOG_WARN,
                        "[htaccess] AuthType Basic: bcrypt cost %d exceeds max_bcrypt_cost (%d) "
                        "for user '%s' — rejected",
                        bcost, max_cost, user);
            } else if (srounds > AUTH_SHA_CRYPT_ROUNDS_MAX) {
                lsi_log(session, LSI_LOG_WARN,
                        "[htaccess] AuthType Basic: SHA-crypt rounds %ld exceeds limit (%ld) "
                        "for user '%s' — rejected",
                        srounds, AUTH_SHA_CRYPT_ROUNDS_MAX, user);
            } else if (htpasswd_check(hash, pass) == 1) {
                authenticated = 1;
            }
        }
    }

    if (!user_found) {
        /* Perform a dummy hash check of at least $apr1$ (or highest valid seen) cost */
        const char *use_hash = (dummy_rank >= 2) ? dummy_hash : dummy_fallback;
        (void)htpasswd_check(use_hash, pass);
    }

    return authenticated;
}

auth_status_t auth_verify_credentials(lsi_session_t *session, const auth_cfg_t *cfg, char *user_buf,
                                      size_t user_buf_cap)
{
    if (user_buf && user_buf_cap > 0)
        user_buf[0] = '\0';

    if (!session || !cfg || !cfg->auth_type || strcasecmp(cfg->auth_type, "Basic") != 0)
        return AUTH_STATUS_NONE;

    if (!cfg->auth_user_file || !cfg->auth_user_file[0])
        return AUTH_STATUS_CONFIG_ERR;

    int auth_len = 0;
    const char *auth_header = lsi_session_get_auth_header(session, &auth_len);

    char *user = NULL;
    char *pass = NULL;
    if (!auth_header || auth_len <= 0 || !parse_basic_auth(auth_header, auth_len, &user, &pass))
        return AUTH_STATUS_NONE;

    struct stat st;
    memset(&st, 0, sizeof(st));
    FILE *fp = open_confined_htpasswd(session, cfg->auth_user_file, &st);
    if (!fp) {
        lsi_log(session, LSI_LOG_ERROR, "[htaccess] AuthUserFile rejected or unreadable: %s",
                cfg->auth_user_file);
        secure_zero(pass, strlen(pass));
        free(user);
        free(pass);
        return AUTH_STATUS_CONFIG_ERR;
    }

    int max_cost = auth_get_max_bcrypt_cost();
    uint8_t cache_digest[32];
    int cacheable = auth_cache_compute_digest(&st, max_cost, user, pass, cache_digest);
    int64_t now = auth_now_sec();

    if (cacheable && auth_cache_lookup(cache_digest, now)) {
        fclose(fp);
        if (user_buf && user_buf_cap > 0)
            snprintf(user_buf, user_buf_cap, "%s", user);
        secure_zero(pass, strlen(pass));
        free(user);
        free(pass);
        return AUTH_STATUS_OK;
    }

    int ok = verify_user_in_htpasswd(session, fp, user, pass, max_cost);
    fclose(fp);

    if (ok) {
        if (cacheable)
            auth_cache_insert(cache_digest, now);
        if (user_buf && user_buf_cap > 0)
            snprintf(user_buf, user_buf_cap, "%s", user);
        secure_zero(pass, strlen(pass));
        free(user);
        free(pass);
        return AUTH_STATUS_OK;
    }

    secure_zero(pass, strlen(pass));
    free(user);
    free(pass);
    return AUTH_STATUS_INVALID;
}

int exec_auth_basic(lsi_session_t *session, const htaccess_directive_t *directives)
{
    if (!session || !directives)
        return LSI_OK;

    auth_cfg_t cfg;
    auth_collect_config(directives, NULL, &cfg);

    int require_valid_user = 0;     /* auth required (valid-user OR user list) */
    int require_any_valid_user = 0; /* a bare "Require valid-user" is present */

    const htaccess_directive_t *dir;
    for (dir = directives; dir; dir = dir->next) {
        switch (dir->type) {
        case DIR_REQUIRE_VALID_USER:
            require_valid_user = 1;
            require_any_valid_user = 1;
            break;
        case DIR_REQUIRE_USER:
            require_valid_user = 1;
            break;
        case DIR_REQUIRE_ANY_OPEN:
        case DIR_REQUIRE_ALL_OPEN: {
            const htaccess_directive_t *child;
            for (child = dir->data.require_container.children; child; child = child->next) {
                if (child->type == DIR_REQUIRE_VALID_USER || child->type == DIR_REQUIRE_USER)
                    require_valid_user = 1;
                if ((child->type == DIR_REQUIRE_ANY_OPEN || child->type == DIR_REQUIRE_ALL_OPEN)) {
                    const htaccess_directive_t *gc;
                    for (gc = child->data.require_container.children; gc; gc = gc->next) {
                        if (gc->type == DIR_REQUIRE_VALID_USER || gc->type == DIR_REQUIRE_USER)
                            require_valid_user = 1;
                    }
                }
            }
            break;
        }
        default:
            break;
        }
    }

    if (!cfg.auth_type || strcasecmp(cfg.auth_type, "Basic") != 0)
        return LSI_OK;
    if (!require_valid_user)
        return LSI_OK;

    if (!cfg.auth_user_file) {
        lsi_log(session, LSI_LOG_ERROR, "[htaccess] AuthUserFile not specified");
        lsi_session_set_status(session, 500);
        return LSI_ERROR;
    }

    char user[256] = {0};
    auth_status_t st = auth_verify_credentials(session, &cfg, user, sizeof(user));
    if (st == AUTH_STATUS_CONFIG_ERR) {
        lsi_session_set_status(session, 500);
        return LSI_ERROR;
    }
    if (st != AUTH_STATUS_OK) {
        auth_send_challenge(session, &cfg);
        return LSI_ERROR;
    }

    if (!user_satisfies_require(user, directives, require_any_valid_user)) {
        lsi_log(session, LSI_LOG_DEBUG,
                "[htaccess] user '%s' authenticated but not in Require user list", user);
        lsi_session_set_status(session, 403);
        return LSI_ERROR;
    }

    return LSI_OK;
}

int check_auth_credentials(lsi_session_t *session, const htaccess_directive_t *directives)
{
    if (!session || !directives)
        return 0;

    auth_cfg_t cfg;
    auth_collect_config(directives, NULL, &cfg);
    return (auth_verify_credentials(session, &cfg, NULL, 0) == AUTH_STATUS_OK) ? 1 : 0;
}
