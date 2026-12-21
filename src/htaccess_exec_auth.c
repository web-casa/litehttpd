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
_Static_assert(LHT_RS_ABI_VERSION == 7u, "litehttpd_rs ABI version mismatch");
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
static int eval_user_tree(lsi_session_t *session, const auth_cfg_t *cfg,
                          const htaccess_directive_t *list, int mode, const char *user, int depth,
                          int *seen, int *config_err)
{
    const htaccess_directive_t *dir;
    int or_match = 0; /* OR mode: did some user/group branch match? */
    int and_ok = 1;   /* AND mode: have all user/group constraints matched? */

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
        } else if (dir->type == DIR_REQUIRE_GROUP) {
            *seen = 1;
            auth_group_result_t gr = auth_user_in_groups(session, cfg, user, dir->value);
            if (gr == AUTH_GROUP_CONFIG_ERR) {
                if (config_err)
                    *config_err = 1;
                return 0;
            }
            int m = (gr == AUTH_GROUP_MATCH);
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
            int r = eval_user_tree(session, cfg, dir->data.require_container.children, sub_mode,
                                   user, depth + 1, &sub_seen, config_err);
            if (config_err && *config_err)
                return 0;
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
            /* A nested container with no user/group constraint does not affect the
             * username decision at this level. */
        }
    }
    return (mode == 1) ? and_ok : or_match;
}

/**
 * After successful authentication, enforce any "Require user" / "Require group"
 * constraints. Returns 1 if access is permitted. A bare top-level
 * "Require valid-user" widens acceptance to any valid user; otherwise the
 * username must satisfy the Require tree's user/group constraints.
 */
static int user_satisfies_require(lsi_session_t *session, const auth_cfg_t *cfg, const char *user,
                                  const htaccess_directive_t *directives,
                                  int require_any_valid_user, int *config_err)
{
    if (config_err)
        *config_err = 0;
    if (require_any_valid_user)
        return 1;

    int has_user_constraint = 0;
    /* Top-level Require list is an implicit OR (mode 0). */
    int ok = eval_user_tree(session, cfg, directives, 0, user, 0, &has_user_constraint, config_err);
    if (config_err && *config_err)
        return 0;

    /* No "Require user/group" constraint at all → any valid user is fine. */
    if (!has_user_constraint)
        return 1;
    return ok;
}

/**
 * Confined auth file opener shared by AuthUserFile and AuthGroupFile.
 *
 * Allowed canonical roots (strictly process-level getenv(), NEVER session env):
 *   1. Session document root (`doc_root`)
 *   2. Optional `HTACCESS_VHROOT` if canonical depth >= 2, not in sensitive
 *      shared-parent denylist, and strict ancestor of `doc_root` within depth
 *      diff <= 2 (supports standard `<vhroot>/conf/.htpasswd` outside
 *      `<vhroot>/public_html` without widening to `/var/www` or `/home`).
 *   3. Optional `LITEHTTPD_AUTH_ALLOWED_DIRS` (colon-separated absolute dirs,
 *      up to 16 entries, no `..`, each must exist as a non-root directory; any
 *      invalid entry rejects the ENTIRE allowlist fail-closed).
 *
 * Confinement enforcement (EL8 Linux 4.18 compatible, no openat2):
 *   - Reject relative paths or any `..` segment.
 *   - Resolve canonical path via `realpath()` and match a canonical root at
 *     a strict `'/'` directory boundary.
 *   - Descend component-by-component from the matched root using
 *     `openat(dirfd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`
 *     and open the final leaf with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`.
 *   - Verify `fstat(fd)` is `S_ISREG`, clear `O_NONBLOCK`, and re-verify via
 *     `/proc/self/fd/<fd>` that the opened path stays beneath the matched root.
 */
#define AUTH_MAX_ALLOWED_EXTRA_DIRS 16
#define AUTH_MAX_ALLOWED_ROOTS (2 + AUTH_MAX_ALLOWED_EXTRA_DIRS)

typedef struct {
    char allowed_roots[AUTH_MAX_ALLOWED_ROOTS][PATH_MAX];
    char real_auth[PATH_MAX];
    char tmp_path[PATH_MAX];
    char opened[PATH_MAX];
    char env_copy[4096];
    char comp[NAME_MAX + 1];
} auth_path_scratch_t;

static size_t strip_trailing_slashes(char *p)
{
    size_t len = strlen(p);
    while (len > 1 && p[len - 1] == '/')
        p[--len] = '\0';
    return len;
}

static int count_path_depth(const char *canon)
{
    if (!canon || canon[0] != '/')
        return 0;
    int depth = 0;
    const char *p = canon;
    while (*p) {
        while (*p == '/')
            p++;
        if (!*p)
            break;
        depth++;
        while (*p && *p != '/')
            p++;
    }
    return depth;
}

static int is_strict_path_under(const char *child, const char *root, size_t root_len)
{
    if (!child || !root || root_len == 0)
        return 0;
    if (root_len == 1 && root[0] == '/')
        return 0; /* Never allow filesystem root '/' as confinement root */
    return strncmp(child, root, root_len) == 0 && child[root_len] == '/';
}

static int is_disallowed_vhroot(const char *canon)
{
    static const char *const deny[] = {"/",    "/var", "/home", "/srv",     "/tmp", "/etc",
                                       "/usr", "/run", "/opt",  "/var/www", NULL};
    for (int i = 0; deny[i] != NULL; i++) {
        if (strcmp(canon, deny[i]) == 0)
            return 1;
    }
    return 0;
}

static int path_has_dotdot_component(const char *p)
{
    if (!p)
        return 1;
    const char *cur = p;
    while (*cur) {
        while (*cur == '/')
            cur++;
        const char *start = cur;
        while (*cur && *cur != '/')
            cur++;
        size_t clen = (size_t)(cur - start);
        if (clen == 2 && start[0] == '.' && start[1] == '.')
            return 1;
    }
    return 0;
}

static int collect_allowed_auth_roots(lsi_session_t *session, const char *doc_root,
                                      auth_path_scratch_t *sc)
{
    int count = 0;

    if (!realpath(doc_root, sc->allowed_roots[0]))
        return 0;
    strip_trailing_slashes(sc->allowed_roots[0]);
    if (strcmp(sc->allowed_roots[0], "/") == 0)
        return 0;
    int dr_depth = count_path_depth(sc->allowed_roots[0]);
    count = 1;

    /* 2. Process-level HTACCESS_VHROOT (NEVER read from session env) */
    const char *vh_env = getenv("HTACCESS_VHROOT");
    if (vh_env && vh_env[0]) {
        if (vh_env[0] == '/' && !path_has_dotdot_component(vh_env) &&
            realpath(vh_env, sc->tmp_path) != NULL) {
            size_t vh_len = strip_trailing_slashes(sc->tmp_path);
            int vh_depth = count_path_depth(sc->tmp_path);
            int depth_diff = dr_depth - vh_depth;
            if (vh_depth >= 2 && !is_disallowed_vhroot(sc->tmp_path) && depth_diff >= 1 &&
                depth_diff <= 2 &&
                is_strict_path_under(sc->allowed_roots[0], sc->tmp_path, vh_len)) {
                memcpy(sc->allowed_roots[count], sc->tmp_path, vh_len + 1);
                count++;
            } else if (strcmp(sc->tmp_path, sc->allowed_roots[0]) != 0) {
                lsi_log(session, LSI_LOG_WARN,
                        "[htaccess] Ignoring HTACCESS_VHROOT='%s' for auth confinement "
                        "(must be depth>=2 strict ancestor of docroot within 2 levels)",
                        sc->tmp_path);
            }
        } else {
            lsi_log(session, LSI_LOG_WARN,
                    "[htaccess] Ignoring invalid HTACCESS_VHROOT for auth confinement");
        }
    }

    /* 3. Process-level LITEHTTPD_AUTH_ALLOWED_DIRS (NEVER read from session env).
     * Fail-closed: if ANY entry is malformed, non-existent, relative, contains '..',
     * resolves to '/', is not a directory, or exceeds 16 entries, reject the entire
     * allowlist. */
    const char *allow_env = getenv("LITEHTTPD_AUTH_ALLOWED_DIRS");
    if (allow_env && allow_env[0]) {
        size_t alen = strlen(allow_env);
        if (alen >= sizeof(sc->env_copy)) {
            lsi_log(session, LSI_LOG_ERROR,
                    "[htaccess] LITEHTTPD_AUTH_ALLOWED_DIRS too long — rejecting entire allowlist");
            return count;
        }
        memcpy(sc->env_copy, allow_env, alen + 1);

        int extra_start = count;
        int valid = 1;
        char *p = sc->env_copy;
        for (;;) {
            char *colon = strchr(p, ':');
            if (colon)
                *colon = '\0';

            if (!p[0] || p[0] != '/' || path_has_dotdot_component(p)) {
                valid = 0;
                break;
            }
            if (count >= AUTH_MAX_ALLOWED_ROOTS) {
                valid = 0;
                break;
            }
            if (!realpath(p, sc->tmp_path)) {
                valid = 0;
                break;
            }
            size_t rlen = strip_trailing_slashes(sc->tmp_path);
            struct stat dst;
            if (strcmp(sc->tmp_path, "/") == 0 || stat(sc->tmp_path, &dst) != 0 ||
                !S_ISDIR(dst.st_mode)) {
                valid = 0;
                break;
            }
            memcpy(sc->allowed_roots[count], sc->tmp_path, rlen + 1);
            count++;

            if (!colon)
                break;
            p = colon + 1;
        }

        if (!valid) {
            lsi_log(session, LSI_LOG_ERROR,
                    "[htaccess] Invalid entry in LITEHTTPD_AUTH_ALLOWED_DIRS — "
                    "rejecting entire allowlist (fail-closed)");
            count = extra_start;
        }
    }

    return count;
}

static int open_under_confined_root(const char *root, size_t root_len, const char *canon_file,
                                    char comp_buf[NAME_MAX + 1])
{
    int dirfd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0)
        return -1;

    const char *rel = canon_file + root_len + 1;
    while (*rel) {
        const char *slash = strchr(rel, '/');
        if (!slash) {
            size_t flen = strlen(rel);
            if (flen == 0 || flen > NAME_MAX || (flen == 2 && rel[0] == '.' && rel[1] == '.') ||
                (flen == 1 && rel[0] == '.')) {
                close(dirfd);
                return -1;
            }
            int fd = openat(dirfd, rel, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
            close(dirfd);
            return fd;
        }

        size_t clen = (size_t)(slash - rel);
        if (clen == 0 || clen > NAME_MAX || (clen == 2 && rel[0] == '.' && rel[1] == '.') ||
            (clen == 1 && rel[0] == '.')) {
            close(dirfd);
            return -1;
        }
        memcpy(comp_buf, rel, clen);
        comp_buf[clen] = '\0';

        int next_fd = openat(dirfd, comp_buf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(dirfd);
        if (next_fd < 0)
            return -1;
        dirfd = next_fd;
        rel = slash + 1;
    }

    close(dirfd);
    return -1;
}

static FILE *open_confined_auth_file(lsi_session_t *session, const char *path, const char *label,
                                     struct stat *out_st)
{
    if (!path || !path[0] || path[0] != '/' || path_has_dotdot_component(path))
        return NULL;

    int dr_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &dr_len);
    if (!doc_root || dr_len <= 0)
        return NULL;

    auth_path_scratch_t *sc = (auth_path_scratch_t *)malloc(sizeof(*sc));
    if (!sc)
        return NULL;

    int root_count = collect_allowed_auth_roots(session, doc_root, sc);
    if (root_count <= 0 || !realpath(path, sc->real_auth)) {
        free(sc);
        return NULL;
    }

    const char *matched_root = NULL;
    size_t matched_len = 0;
    for (int i = 0; i < root_count; i++) {
        size_t rlen = strlen(sc->allowed_roots[i]);
        if (is_strict_path_under(sc->real_auth, sc->allowed_roots[i], rlen)) {
            matched_root = sc->allowed_roots[i];
            matched_len = rlen;
            break;
        }
    }
    if (!matched_root) {
        free(sc);
        return NULL;
    }

    int fd = open_under_confined_root(matched_root, matched_len, sc->real_auth, sc->comp);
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

    /* Defense-in-depth TOCTOU check: confirm the opened fd path via /proc/self/fd
     * still lies beneath matched_root at a strict '/' boundary. */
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
        if (!is_strict_path_under(sc->opened, matched_root, matched_len)) {
            lsi_log(session, LSI_LOG_ERROR,
                    "[htaccess] %s resolved outside confined root after open ('%s') — rejected",
                    label ? label : "AuthFile", sc->opened);
            close(fd);
            free(sc);
            return NULL;
        }
    }

    if (st.st_mode & 0004)
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] %s '%s' is world-readable (mode %o), "
                "consider restricting permissions",
                label ? label : "AuthFile", sc->real_auth, (unsigned)(st.st_mode & 0777));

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

int auth_open_confined_secret_file(lsi_session_t *session, const char *path, const char *label,
                                   size_t max_bytes, struct stat *out_st)
{
    if (!session || !path || path[0] != '/' || path_has_dotdot_component(path) || max_bytes == 0)
        return -1;

    int dr_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &dr_len);
    if (!doc_root || dr_len <= 0)
        return -1;

    auth_path_scratch_t *sc = (auth_path_scratch_t *)malloc(sizeof(*sc));
    if (!sc)
        return -1;

    /* Canonicalize doc_root so we can guarantee the secret is strictly OUTSIDE webroot. */
    if (!realpath(doc_root, sc->allowed_roots[0])) {
        free(sc);
        return -1;
    }
    size_t doc_root_len = strip_trailing_slashes(sc->allowed_roots[0]);
    if (strcmp(sc->allowed_roots[0], "/") == 0) {
        free(sc);
        return -1;
    }
    /* Copy real doc_root aside into tmp_path? No, keep allowed_roots[0] as doc_root
     * and start allowed secret roots at index 1. */
    int secret_start = 1;
    int count = secret_start;

    /* 1. Standard outside-webroot secret directories (if present on disk).
     * Never include broad multi-tenant directories (/usr/local/lsws/conf or
     * /usr/local/lsws/conf/vhosts) by default; operators opt in explicitly
     * via LITEHTTPD_AUTH_ALLOWED_DIRS. */
    static const char *const default_secret_roots[] = {
        "/etc/litehttpd",
        NULL,
    };
    const char *raw_roots[AUTH_MAX_ALLOWED_ROOTS] = {0};
    for (int i = 0; default_secret_roots[i] != NULL && count < AUTH_MAX_ALLOWED_ROOTS; i++) {
        if (realpath(default_secret_roots[i], sc->tmp_path) != NULL) {
            size_t rlen = strip_trailing_slashes(sc->tmp_path);
            struct stat dst;
            if (strcmp(sc->tmp_path, "/") != 0 && stat(sc->tmp_path, &dst) == 0 &&
                S_ISDIR(dst.st_mode)) {
                raw_roots[count] = default_secret_roots[i];
                memcpy(sc->allowed_roots[count], sc->tmp_path, rlen + 1);
                count++;
            }
        }
    }

    /* 2. Process-level LITEHTTPD_AUTH_ALLOWED_DIRS (fail-closed if any entry invalid). */
    const char *allow_env = getenv("LITEHTTPD_AUTH_ALLOWED_DIRS");
    if (allow_env && allow_env[0]) {
        size_t alen = strlen(allow_env);
        if (alen >= sizeof(sc->env_copy)) {
            lsi_log(session, LSI_LOG_ERROR,
                    "[htaccess] LITEHTTPD_AUTH_ALLOWED_DIRS too long for %s — rejecting",
                    label ? label : "SecretFile");
            free(sc);
            return -1;
        }
        memcpy(sc->env_copy, allow_env, alen + 1);
        int extra_start = count;
        int valid = 1;
        char *p = sc->env_copy;
        for (;;) {
            char *colon = strchr(p, ':');
            if (colon)
                *colon = '\0';
            if (!p[0] || p[0] != '/' || path_has_dotdot_component(p) ||
                count >= AUTH_MAX_ALLOWED_ROOTS || !realpath(p, sc->tmp_path)) {
                valid = 0;
                break;
            }
            size_t rlen = strip_trailing_slashes(sc->tmp_path);
            struct stat dst;
            if (strcmp(sc->tmp_path, "/") == 0 || stat(sc->tmp_path, &dst) != 0 ||
                !S_ISDIR(dst.st_mode)) {
                valid = 0;
                break;
            }
            strip_trailing_slashes(p);
            raw_roots[count] = p;
            memcpy(sc->allowed_roots[count], sc->tmp_path, rlen + 1);
            count++;
            if (!colon)
                break;
            p = colon + 1;
        }
        if (!valid) {
            lsi_log(session, LSI_LOG_ERROR,
                    "[htaccess] Invalid LITEHTTPD_AUTH_ALLOWED_DIRS — rejecting allowlist for %s",
                    label ? label : "SecretFile");
            count = extra_start;
        }
    }

    if (count <= secret_start) {
        free(sc);
        return -1;
    }

    /* Reject symlink leaf or non-regular file BEFORE matching/opening. Do NOT call
     * realpath(path) because that would silently dereference symlinks inside the
     * secret root instead of failing closed under O_NOFOLLOW. */
    struct stat lst;
    if (lstat(path, &lst) != 0 || S_ISLNK(lst.st_mode) || !S_ISREG(lst.st_mode)) {
        free(sc);
        return -1;
    }

    const char *matched_root = NULL;
    size_t matched_len = 0;
    for (int i = secret_start; i < count; i++) {
        size_t canon_len = strlen(sc->allowed_roots[i]);
        if (is_strict_path_under(path, sc->allowed_roots[i], canon_len)) {
            if (strlen(path) >= sizeof(sc->real_auth)) {
                free(sc);
                return -1;
            }
            snprintf(sc->real_auth, sizeof(sc->real_auth), "%s", path);
            matched_root = sc->allowed_roots[i];
            matched_len = canon_len;
            break;
        }
        if (raw_roots[i]) {
            size_t raw_len = strlen(raw_roots[i]);
            if (is_strict_path_under(path, raw_roots[i], raw_len)) {
                const char *suffix = path + raw_len;
                size_t suffix_len = strlen(suffix);
                if (canon_len + suffix_len >= sizeof(sc->real_auth)) {
                    free(sc);
                    return -1;
                }
                memcpy(sc->real_auth, sc->allowed_roots[i], canon_len);
                memcpy(sc->real_auth + canon_len, suffix, suffix_len + 1u);
                matched_root = sc->allowed_roots[i];
                matched_len = canon_len;
                break;
            }
        }
    }
    if (!matched_root) {
        free(sc);
        return -1;
    }

    /* Strictly forbid any secret file inside or equal to doc_root. */
    if (strcmp(sc->real_auth, sc->allowed_roots[0]) == 0 ||
        is_strict_path_under(sc->real_auth, sc->allowed_roots[0], doc_root_len)) {
        lsi_log(session, LSI_LOG_ERROR,
                "[htaccess] %s '%s' is inside webroot '%s' — rejected (must be outside docroot)",
                label ? label : "SecretFile", sc->real_auth, sc->allowed_roots[0]);
        free(sc);
        return -1;
    }

    int fd = open_under_confined_root(matched_root, matched_len, sc->real_auth, sc->comp);
    if (fd < 0) {
        free(sc);
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (size_t)st.st_size > max_bytes) {
        close(fd);
        free(sc);
        return -1;
    }

    /* Hard security gate: reject world-readable (0004) or world-writable (0002) key files. */
    if ((st.st_mode & 0006) != 0) {
        lsi_log(session, LSI_LOG_ERROR,
                "[htaccess] %s '%s' has insecure permissions (mode %o) — rejecting "
                "(must not be world-readable or world-writable)",
                label ? label : "SecretFile", sc->real_auth, (unsigned)(st.st_mode & 0777));
        close(fd);
        free(sc);
        return -1;
    }

    /* TOCTOU defense-in-depth: confirm opened fd still lies under matched_root and outside
     * doc_root. */
    {
        char fdlink[64];
        snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", fd);
        ssize_t rl = readlink(fdlink, sc->opened, sizeof(sc->opened) - 1);
        if (rl < 0) {
            close(fd);
            free(sc);
            return -1;
        }
        sc->opened[rl] = '\0';
        if (!is_strict_path_under(sc->opened, matched_root, matched_len) ||
            strcmp(sc->opened, sc->allowed_roots[0]) == 0 ||
            is_strict_path_under(sc->opened, sc->allowed_roots[0], doc_root_len)) {
            close(fd);
            free(sc);
            return -1;
        }
    }

    int fl = fcntl(fd, F_GETFL);
    if (fl < 0 || fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) != 0) {
        close(fd);
        free(sc);
        return -1;
    }

    free(sc);
    if (out_st)
        *out_st = st;
    return fd;
}

/* ------------------------------------------------------------------ */
/*  AuthGroupFile parser & 32-slot per-worker cache                    */
/* ------------------------------------------------------------------ */

#define AUTH_GROUP_CACHE_SLOTS 32
#define AUTH_GROUP_MAX_FILE_SIZE (256 * 1024)

typedef struct {
    dev_t dev;
    ino_t ino;
    time_t mtime_sec;
    long mtime_nsec;
    time_t ctime_sec;
    long ctime_nsec;
    off_t size;
    uint64_t last_used;
    char *data; /* Normalized logical lines (continuations folded), NUL-terminated */
    uint8_t valid;
} auth_group_cache_entry_t;

static struct {
    pid_t pid;
    uint64_t seq;
    auth_group_cache_entry_t slots[AUTH_GROUP_CACHE_SLOTS];
} g_group_cache;

void auth_group_cache_clear(void)
{
    for (int i = 0; i < AUTH_GROUP_CACHE_SLOTS; i++) {
        free(g_group_cache.slots[i].data);
        memset(&g_group_cache.slots[i], 0, sizeof(g_group_cache.slots[i]));
    }
    g_group_cache.pid = 0;
    g_group_cache.seq = 0;
}

static void auth_group_cache_ensure_pid(void)
{
    pid_t pid = getpid();
    if (g_group_cache.pid == pid)
        return;
    auth_group_cache_clear();
    g_group_cache.pid = pid;
}

static const char *auth_group_cache_lookup(const struct stat *st)
{
    auth_group_cache_ensure_pid();
    for (int i = 0; i < AUTH_GROUP_CACHE_SLOTS; i++) {
        auth_group_cache_entry_t *e = &g_group_cache.slots[i];
        if (!e->valid)
            continue;
        if (e->dev == st->st_dev && e->ino == st->st_ino && e->size == st->st_size &&
            e->mtime_sec == st->st_mtim.tv_sec && e->mtime_nsec == st->st_mtim.tv_nsec &&
            e->ctime_sec == st->st_ctim.tv_sec && e->ctime_nsec == st->st_ctim.tv_nsec) {
            e->last_used = ++g_group_cache.seq;
            return e->data;
        }
    }
    return NULL;
}

static void auth_group_cache_insert(const struct stat *st, char *owned_data)
{
    auth_group_cache_ensure_pid();
    int victim = -1;
    uint64_t oldest_seq = UINT64_MAX;
    for (int i = 0; i < AUTH_GROUP_CACHE_SLOTS; i++) {
        auth_group_cache_entry_t *e = &g_group_cache.slots[i];
        if (!e->valid) {
            victim = i;
            break;
        }
        if (e->last_used < oldest_seq) {
            oldest_seq = e->last_used;
            victim = i;
        }
    }
    if (victim < 0) {
        free(owned_data);
        return;
    }
    auth_group_cache_entry_t *slot = &g_group_cache.slots[victim];
    free(slot->data);
    slot->dev = st->st_dev;
    slot->ino = st->st_ino;
    slot->mtime_sec = st->st_mtim.tv_sec;
    slot->mtime_nsec = st->st_mtim.tv_nsec;
    slot->ctime_sec = st->st_ctim.tv_sec;
    slot->ctime_nsec = st->st_ctim.tv_nsec;
    slot->size = st->st_size;
    slot->last_used = ++g_group_cache.seq;
    slot->data = owned_data;
    slot->valid = 1;
}

/**
 * Fold Apache backslash line continuations ('\' followed by '\n' or '\r\n')
 * in-place into spaces and normalize '\r' to '\n' or space.
 */
static void normalize_group_file_buf(char *buf, size_t len)
{
    size_t r = 0, w = 0;
    while (r < len) {
        if (buf[r] == '\\' && r + 1 < len) {
            if (buf[r + 1] == '\n') {
                buf[w++] = ' ';
                r += 2;
                continue;
            }
            if (buf[r + 1] == '\r' && r + 2 < len && buf[r + 2] == '\n') {
                buf[w++] = ' ';
                r += 3;
                continue;
            }
        }
        if (buf[r] == '\r') {
            r++;
            continue;
        }
        buf[w++] = buf[r++];
    }
    buf[w] = '\0';
}

static int token_matches_slice(const char *slice, size_t slice_len, const char *list)
{
    if (!slice || slice_len == 0 || !list)
        return 0;
    const char *p = list;
    while (*p) {
        while (*p == ' ' || *p == '\t')
            p++;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        size_t tlen = (size_t)(p - start);
        if (tlen == slice_len && memcmp(start, slice, slice_len) == 0)
            return 1;
    }
    return 0;
}

static int scan_group_data_for_user(const char *data, const char *user, const char *group_list)
{
    if (!data || !user || !user[0] || !group_list || !group_list[0])
        return 0;

    size_t ulen = strlen(user);
    const char *p = data;
    while (*p) {
        const char *eol = strchr(p, '\n');
        const char *line_end = eol ? eol : (p + strlen(p));

        /* Trim leading whitespace */
        const char *s = p;
        while (s < line_end && (*s == ' ' || *s == '\t'))
            s++;

        if (s < line_end && *s != '#') {
            const char *colon = (const char *)memchr(s, ':', (size_t)(line_end - s));
            if (colon && colon > s) {
                const char *g_end = colon;
                while (g_end > s && (g_end[-1] == ' ' || g_end[-1] == '\t'))
                    g_end--;
                size_t glen = (size_t)(g_end - s);
                if (glen > 0 && token_matches_slice(s, glen, group_list)) {
                    /* Scan whitespace-separated member usernames after ':' */
                    const char *m = colon + 1;
                    while (m < line_end) {
                        while (m < line_end && (*m == ' ' || *m == '\t'))
                            m++;
                        const char *m_start = m;
                        while (m < line_end && *m != ' ' && *m != '\t')
                            m++;
                        size_t mlen = (size_t)(m - m_start);
                        if (mlen == ulen && memcmp(m_start, user, ulen) == 0)
                            return 1;
                    }
                }
            }
        }

        if (!eol)
            break;
        p = eol + 1;
    }
    return 0;
}

auth_group_result_t auth_user_in_groups(lsi_session_t *session, const auth_cfg_t *cfg,
                                        const char *user, const char *group_list)
{
    if (!session || !cfg || !user || !user[0] || !group_list || !group_list[0])
        return AUTH_GROUP_DENIED;

    if (!cfg->auth_group_file || !cfg->auth_group_file[0]) {
        lsi_log(session, LSI_LOG_ERROR, "[htaccess] AuthGroupFile not specified for Require group");
        return AUTH_GROUP_CONFIG_ERR;
    }

    struct stat st;
    memset(&st, 0, sizeof(st));
    FILE *fp = open_confined_auth_file(session, cfg->auth_group_file, "AuthGroupFile", &st);
    if (!fp) {
        lsi_log(session, LSI_LOG_ERROR, "[htaccess] AuthGroupFile rejected or unreadable: %s",
                cfg->auth_group_file);
        return AUTH_GROUP_CONFIG_ERR;
    }

    if (st.st_size < 0 || st.st_size > AUTH_GROUP_MAX_FILE_SIZE) {
        lsi_log(session, LSI_LOG_ERROR,
                "[htaccess] AuthGroupFile '%s' exceeds size cap (%d bytes) — rejected",
                cfg->auth_group_file, AUTH_GROUP_MAX_FILE_SIZE);
        fclose(fp);
        return AUTH_GROUP_CONFIG_ERR;
    }

    const char *cached = auth_group_cache_lookup(&st);
    if (cached) {
        fclose(fp);
        return scan_group_data_for_user(cached, user, group_list) ? AUTH_GROUP_MATCH
                                                                  : AUTH_GROUP_DENIED;
    }

    size_t fsize = (size_t)st.st_size;
    char *buf = (char *)malloc(fsize + 1);
    if (!buf) {
        fclose(fp);
        return AUTH_GROUP_CONFIG_ERR;
    }
    size_t nread = fsize > 0 ? fread(buf, 1, fsize, fp) : 0;
    int read_err = ferror(fp);
    int extra = fgetc(fp);
    fclose(fp);

    if (read_err || nread != fsize || extra != EOF || memchr(buf, '\0', nread) != NULL) {
        lsi_log(session, LSI_LOG_ERROR, "[htaccess] AuthGroupFile '%s' unreadable or corrupt",
                cfg->auth_group_file);
        free(buf);
        return AUTH_GROUP_CONFIG_ERR;
    }
    buf[nread] = '\0';
    normalize_group_file_buf(buf, nread);

    int matched = scan_group_data_for_user(buf, user, group_list);
    auth_group_cache_insert(&st, buf); /* cache takes ownership of buf */
    return matched ? AUTH_GROUP_MATCH : AUTH_GROUP_DENIED;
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
        out->auth_group_file = NULL;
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
        case DIR_AUTH_GROUP_FILE:
            out->auth_group_file = dir->value;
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
    FILE *fp = open_confined_auth_file(session, cfg->auth_user_file, "AuthUserFile", &st);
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
        case DIR_REQUIRE_GROUP:
            require_valid_user = 1;
            break;
        case DIR_REQUIRE_ANY_OPEN:
        case DIR_REQUIRE_ALL_OPEN: {
            const htaccess_directive_t *child;
            for (child = dir->data.require_container.children; child; child = child->next) {
                if (child->type == DIR_REQUIRE_VALID_USER || child->type == DIR_REQUIRE_USER ||
                    child->type == DIR_REQUIRE_GROUP)
                    require_valid_user = 1;
                if ((child->type == DIR_REQUIRE_ANY_OPEN || child->type == DIR_REQUIRE_ALL_OPEN)) {
                    const htaccess_directive_t *gc;
                    for (gc = child->data.require_container.children; gc; gc = gc->next) {
                        if (gc->type == DIR_REQUIRE_VALID_USER || gc->type == DIR_REQUIRE_USER ||
                            gc->type == DIR_REQUIRE_GROUP)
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

    int group_config_err = 0;
    if (!user_satisfies_require(session, &cfg, user, directives, require_any_valid_user,
                                &group_config_err)) {
        if (group_config_err) {
            lsi_session_set_status(session, 500);
            return LSI_ERROR;
        }
        lsi_log(session, LSI_LOG_DEBUG,
                "[htaccess] user '%s' authenticated but not in Require user/group list", user);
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
