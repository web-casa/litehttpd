/**
 * htaccess_metrics.c — Lock-free Master-mmap 0640 SHM security metrics page.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "htaccess_metrics.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/random.h>
#endif

/* Compile-time ABI contract (mirrored in firewalld/src/metrics.rs). */
_Static_assert(sizeof(lht_metrics_shm_t) == LHT_METRICS_STRUCT_SIZE,
               "lht_metrics_shm_t must be exactly 4096 bytes");
_Static_assert(_Alignof(lht_metrics_shm_t) == 64, "lht_metrics_shm_t must be 64-byte aligned");
_Static_assert(offsetof(lht_metrics_shm_t, magic) == 0, "header cacheline offset");
_Static_assert(offsetof(lht_metrics_shm_t, feature_flags) == 24, "feature_flags header offset");
_Static_assert(offsetof(lht_metrics_shm_t, requests_total) == 64, "requests cacheline offset");
_Static_assert(offsetof(lht_metrics_shm_t, bc_triggered_total) == 128,
               "botchallenge cacheline offset");
_Static_assert(offsetof(lht_metrics_shm_t, pow_issued_total) == 192, "pow/altcha cacheline offset");
_Static_assert(offsetof(lht_metrics_shm_t, ratelimit_allowed_total) == 256,
               "ratelimit/bruteforce cacheline offset");
_Static_assert(offsetof(lht_metrics_shm_t, auth_passed_total) == 320, "auth/esi cacheline offset");
_Static_assert(offsetof(lht_metrics_shm_t, auth_cache_hits_total) == 384,
               "v2.8 extended cacheline 6 offset");
_Static_assert(offsetof(lht_metrics_shm_t, policy_sig_verified_total) == 448,
               "v2.11 policy_sig_verified_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, policy_sig_failed_total) == 456,
               "v2.11 policy_sig_failed_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, policy_parse_errors_total) == 464,
               "v2.11 policy_parse_errors_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, policy_lkg_fallback_total) == 472,
               "v2.11 policy_lkg_fallback_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, ai_policy_allowed_total) == 480,
               "v2.11 ai_policy_allowed_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, ai_policy_denied_total) == 488,
               "v2.11 ai_policy_denied_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, ai_policy_payment_total) == 496,
               "v2.11 ai_policy_payment_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, ai_policy_challenged_total) == 504,
               "v2.11 ai_policy_challenged_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, verified_bot_rfc9421_total) == 512,
               "v2.12 verified_bot_rfc9421_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, verified_bot_cidr_total) == 520,
               "v2.12 verified_bot_cidr_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, verified_bot_spoofed_total) == 528,
               "v2.12 verified_bot_spoofed_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, verified_bot_sig_failed_total) == 536,
               "v2.12 verified_bot_sig_failed_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, verified_bot_replay_blocked_total) == 544,
               "v2.12 verified_bot_replay_blocked_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, bot_score_high_total) == 552,
               "v2.12 bot_score_high_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, policy_epoch) == 576, "v3.0.0 policy_epoch offset");
_Static_assert(offsetof(lht_metrics_shm_t, dir_plan_hits_total) == 584,
               "v3.0.0 dir_plan_hits_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, stat_cache_hits_total) == 592,
               "v3.0.0 stat_cache_hits_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, stat_cache_neg_hits_total) == 600,
               "v3.0.0 stat_cache_neg_hits_total offset");
_Static_assert(offsetof(lht_metrics_shm_t, edge_auth_pass) == 640, "v3.4.0 edge_auth_pass offset");
_Static_assert(offsetof(lht_metrics_shm_t, edge_auth_deny) == 648, "v3.4.0 edge_auth_deny offset");
_Static_assert(offsetof(lht_metrics_shm_t, edge_auth_ratelimit) == 656,
               "v3.4.0 edge_auth_ratelimit offset");
_Static_assert(offsetof(lht_metrics_shm_t, _reserved) == 704, "reserved tail offset");

static lht_metrics_shm_t g_local_metrics = {
    .magic = LHT_METRICS_MAGIC,
    .version = LHT_METRICS_VERSION,
    .struct_size = LHT_METRICS_STRUCT_SIZE,
    .generation = 1u,
    .started_at = 0u,
    .feature_flags = LHT_METRICS_FEAT_CL6 | LHT_METRICS_FEAT_CL7 | LHT_METRICS_FEAT_CL8 |
                     LHT_METRICS_FEAT_CL9 | LHT_METRICS_FEAT_CL10,
};

lht_metrics_shm_t *g_lht_metrics_ptr = &g_local_metrics;
static int g_metrics_is_shared = 0;

int lht_metrics_is_shared(void)
{
    return g_metrics_is_shared;
}

const char *lht_metrics_path(void)
{
    const char *env = getenv("LITEHTTPD_METRICS_PATH");
    if (env && env[0])
        return env;
    return LHT_METRICS_DEFAULT_PATH;
}

static int metrics_random_bytes(uint8_t *out, size_t len)
{
    size_t got = 0;
#ifdef __linux__
    while (got < len) {
        ssize_t n = getrandom(out + got, len - got, 0);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        break;
    }
    if (got == len)
        return 0;
#endif
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    while (got < len) {
        ssize_t n = read(fd, out + got, len - got);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

static int metrics_is_dedicated_runtime_dir(const char *dir)
{
    return dir && (strcmp(dir, "/run/litehttpd") == 0 || strcmp(dir, "/var/run/litehttpd") == 0);
}

static gid_t metrics_resolve_worker_gid(gid_t existing_gid)
{
    if (existing_gid != 0)
        return existing_gid;
    const char *candidates[] = {"nogroup", "nobody", NULL};
    for (int i = 0; candidates[i]; i++) {
        struct group *gr = getgrnam(candidates[i]);
        if (gr)
            return gr->gr_gid;
    }
    return 0;
}

static int metrics_split_path(const char *path, char *dir_out, size_t dir_sz,
                              const char **fname_out)
{
    if (!path || path[0] != '/')
        return -1;
    /* Reject parent-directory traversal components in path */
    if (strstr(path, "/../") != NULL)
        return -1;
    size_t plen = strlen(path);
    if (plen >= 3 && strcmp(path + plen - 3, "/..") == 0)
        return -1;

    const char *slash = strrchr(path, '/');
    if (!slash || slash == path || !slash[1])
        return -1;
    if (strcmp(slash + 1, ".") == 0 || strcmp(slash + 1, "..") == 0)
        return -1;
    size_t dlen = (size_t)(slash - path);
    while (dlen > 1 && path[dlen - 1] == '/')
        dlen--;
    if (dlen >= dir_sz)
        return -1;
    memcpy(dir_out, path, dlen);
    dir_out[dlen] = '\0';
    *fname_out = slash + 1;
    return 0;
}

static int metrics_header_valid(const uint8_t hdr[24])
{
    uint32_t magic = 0, version = 0, struct_size = 0;
    memcpy(&magic, hdr + 0, sizeof(magic));
    memcpy(&version, hdr + 4, sizeof(version));
    memcpy(&struct_size, hdr + 8, sizeof(struct_size));
    return (magic == LHT_METRICS_MAGIC && version == LHT_METRICS_VERSION &&
            struct_size == LHT_METRICS_STRUCT_SIZE);
}

static void metrics_activate_mapping(lht_metrics_shm_t *mapped)
{
    if (g_metrics_is_shared && g_lht_metrics_ptr && g_lht_metrics_ptr != &g_local_metrics) {
        munmap(g_lht_metrics_ptr, LHT_METRICS_STRUCT_SIZE);
    }
    g_lht_metrics_ptr = mapped;
    g_metrics_is_shared = 1;
}

/* Try opening and reusing an existing valid metrics.shm WITHOUT O_TRUNC.
 * Returns:
 *   0  -> mapped, fd closed, generation incremented, activated
 *   1  -> missing (ENOENT) -> caller should create atomically
 *   2  -> invalid/corrupt regular file (safe to atomically replace via renameat)
 *  -1  -> hard security/type refusal (symlink, FIFO, wrong mount, unsafe perms)
 */
static int metrics_try_reuse_existing(int dirfd, const struct stat *dst, const char *fname,
                                      int is_root, int root_manage_dir, gid_t worker_gid,
                                      uid_t euid)
{
    int fd = openat(dirfd, fname, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT)
            return 1;
        return -1;
    }

    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_dev != dst->st_dev) {
        close(fd);
        return -1;
    }

    /* Security gate for custom paths as root: never trust non-root or writable files. */
    if (is_root && !root_manage_dir) {
        if (fst.st_uid != 0 || (fst.st_mode & 0022) != 0) {
            close(fd);
            return -1;
        }
    }

    int can_replace_corrupt =
        root_manage_dir || (!is_root && fst.st_uid == euid && (fst.st_mode & 0022) == 0);

    if (fst.st_size != (off_t)LHT_METRICS_STRUCT_SIZE) {
        close(fd);
        return can_replace_corrupt ? 2 : -1;
    }

    uint8_t hdr[24];
    ssize_t r = pread(fd, hdr, sizeof(hdr), 0);
    if (r != (ssize_t)sizeof(hdr) || !metrics_header_valid(hdr)) {
        close(fd);
        return can_replace_corrupt ? 2 : -1;
    }

    if (root_manage_dir) {
        mode_t want_mode = (worker_gid != 0) ? 0640 : 0600;
        if (fst.st_uid != 0 || (worker_gid != 0 && fst.st_gid != worker_gid) ||
            (fst.st_mode & 0777) != want_mode) {
            if (fchown(fd, 0, worker_gid) != 0 || fchmod(fd, want_mode) != 0) {
                close(fd);
                return -1;
            }
        }
    }

    void *mem = mmap(NULL, LHT_METRICS_STRUCT_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    /* Close fd IMMEDIATELY after mmap() so workers inherit zero writable file descriptors. */
    close(fd);
    if (mem == MAP_FAILED)
        return -1;

    lht_metrics_shm_t *m = (lht_metrics_shm_t *)mem;
    /* Rolling upgrade in place before fork(): explicitly zero newly adopted
     * cachelines (CL6 / CL7) BEFORE publishing their feature_flags bits with
     * RELEASE ordering so readers never observe uninitialized bytes from an
     * older SHM inode. Existing active cachelines are never cleared. */
    uint32_t feats = __atomic_load_n(&m->feature_flags, __ATOMIC_ACQUIRE);
    uint32_t new_feats = feats;
    if ((feats & LHT_METRICS_FEAT_CL6) == 0u) {
        __atomic_store_n(&m->auth_cache_hits_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->auth_cache_misses_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->firewalld_notify_errors_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->altcha_table_saturated_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->esi_includes_chunked_total, (uint64_t)0, __ATOMIC_RELAXED);
        new_feats |= LHT_METRICS_FEAT_CL6;
    }
    if ((feats & LHT_METRICS_FEAT_CL7) == 0u) {
        __atomic_store_n(&m->policy_sig_verified_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->policy_sig_failed_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->policy_parse_errors_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->policy_lkg_fallback_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->ai_policy_allowed_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->ai_policy_denied_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->ai_policy_payment_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->ai_policy_challenged_total, (uint64_t)0, __ATOMIC_RELAXED);
        new_feats |= LHT_METRICS_FEAT_CL7;
    }
    if ((feats & LHT_METRICS_FEAT_CL8) == 0u) {
        __atomic_store_n(&m->verified_bot_rfc9421_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->verified_bot_cidr_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->verified_bot_spoofed_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->verified_bot_sig_failed_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->verified_bot_replay_blocked_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->bot_score_high_total, (uint64_t)0, __ATOMIC_RELAXED);
        new_feats |= LHT_METRICS_FEAT_CL8;
    }
    if ((feats & LHT_METRICS_FEAT_CL9) == 0u) {
        __atomic_store_n(&m->policy_epoch, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->dir_plan_hits_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->stat_cache_hits_total, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->stat_cache_neg_hits_total, (uint64_t)0, __ATOMIC_RELAXED);
        for (size_t i = 0; i < 4; i++)
            __atomic_store_n(&m->_pad9[i], (uint64_t)0, __ATOMIC_RELAXED);
        new_feats |= LHT_METRICS_FEAT_CL9;
    }
    if ((feats & LHT_METRICS_FEAT_CL10) == 0u) {
        __atomic_store_n(&m->edge_auth_pass, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->edge_auth_deny, (uint64_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&m->edge_auth_ratelimit, (uint64_t)0, __ATOMIC_RELAXED);
        for (size_t i = 0; i < 5; i++)
            __atomic_store_n(&m->_pad10[i], (uint64_t)0, __ATOMIC_RELAXED);
        new_feats |= LHT_METRICS_FEAT_CL10;
    }
    if (new_feats != feats) {
        __atomic_store_n(&m->feature_flags, new_feats, __ATOMIC_RELEASE);
    }

    uint32_t next_gen = __atomic_load_n(&m->generation, __ATOMIC_RELAXED) + 1u;
    if (next_gen == 0u)
        next_gen = 1u;
    uint64_t now = (uint64_t)time(NULL);
    __atomic_store_n(&m->started_at, now, __ATOMIC_RELEASE);
    __atomic_store_n(&m->generation, next_gen, __ATOMIC_RELEASE);

    metrics_activate_mapping(m);
    return 0;
}

/* Atomically create a fresh 4096-byte 0640 metrics.shm via O_CREAT|O_EXCL|O_NOFOLLOW,
 * mmap(MAP_SHARED), publish via linkat (or renameat when replacing a corrupt regular file),
 * and IMMEDIATELY close(fd) before returning. */
static int metrics_create_atomic(int dirfd, const char *fname, int allow_replace, int is_root,
                                 gid_t worker_gid)
{
    char tmpname[96];
    int fd = -1;
    for (unsigned attempt = 0; attempt < 16; attempt++) {
        uint8_t tag[4];
        if (metrics_random_bytes(tag, sizeof(tag)) != 0) {
            /* Non-cryptographic uniqueness fallback for temp filename only */
            uint32_t mix = (uint32_t)getpid() ^ ((uint32_t)time(NULL) << 8) ^ attempt;
            memcpy(tag, &mix, sizeof(tag));
        }
        snprintf(tmpname, sizeof(tmpname), ".metrics.%ld.%02x%02x%02x%02x", (long)getpid(), tag[0],
                 tag[1], tag[2], tag[3]);
        fd = openat(dirfd, tmpname, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0)
            break;
        if (errno != EEXIST)
            return -1;
    }
    if (fd < 0)
        return -1;

    if (ftruncate(fd, (off_t)LHT_METRICS_STRUCT_SIZE) != 0) {
        close(fd);
        unlinkat(dirfd, tmpname, 0);
        return -1;
    }

    if (is_root) {
        mode_t want_mode = (worker_gid != 0) ? 0640 : 0600;
        if (fchown(fd, 0, worker_gid) != 0 || fchmod(fd, want_mode) != 0) {
            close(fd);
            unlinkat(dirfd, tmpname, 0);
            return -1;
        }
    } else {
        if (fchmod(fd, 0600) != 0) {
            close(fd);
            unlinkat(dirfd, tmpname, 0);
            return -1;
        }
    }

    void *mem = mmap(NULL, LHT_METRICS_STRUCT_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    /* Close fd IMMEDIATELY after mmap() before publishing or returning. */
    close(fd);
    if (mem == MAP_FAILED) {
        unlinkat(dirfd, tmpname, 0);
        return -1;
    }

    lht_metrics_shm_t *m = (lht_metrics_shm_t *)mem;
    memset(m, 0, LHT_METRICS_STRUCT_SIZE);
    m->magic = LHT_METRICS_MAGIC;
    m->version = LHT_METRICS_VERSION;
    m->struct_size = LHT_METRICS_STRUCT_SIZE;
    m->generation = 1u;
    m->started_at = (uint64_t)time(NULL);
    m->feature_flags = LHT_METRICS_FEAT_CL6 | LHT_METRICS_FEAT_CL7 | LHT_METRICS_FEAT_CL8 |
                       LHT_METRICS_FEAT_CL9 | LHT_METRICS_FEAT_CL10;
    __atomic_thread_fence(__ATOMIC_RELEASE);

    int pub_rc;
    if (allow_replace) {
        pub_rc = renameat(dirfd, tmpname, dirfd, fname);
    } else {
        pub_rc = linkat(dirfd, tmpname, dirfd, fname, 0);
        unlinkat(dirfd, tmpname, 0);
    }

    if (pub_rc != 0) {
        int saved = errno;
        if (allow_replace)
            unlinkat(dirfd, tmpname, 0);
        munmap(m, LHT_METRICS_STRUCT_SIZE);
        errno = saved;
        return (saved == EEXIST) ? 1 : -1;
    }

    metrics_activate_mapping(m);
    return 0;
}

int lht_metrics_init_master(void)
{
    const char *path = lht_metrics_path();
    char dir[256];
    const char *fname = NULL;
    if (metrics_split_path(path, dir, sizeof(dir), &fname) != 0)
        return -1;

    uid_t euid = geteuid();
    int is_root = (euid == 0);
    int explicit_env = (getenv("LITEHTTPD_METRICS_PATH") != NULL);
    int dedicated_dir = metrics_is_dedicated_runtime_dir(dir);
    int root_manage_dir = (is_root && dedicated_dir);

    if (root_manage_dir) {
        struct stat lst;
        if (lstat(dir, &lst) != 0 && errno == ENOENT) {
            (void)mkdir(dir, 0750);
        }
    }

    int dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0 && !is_root && explicit_env) {
        (void)mkdir(dir, 0700);
        dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    }
    if (dirfd < 0)
        return -1;

    struct stat dst;
    if (fstat(dirfd, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        close(dirfd);
        return -1;
    }

    gid_t worker_gid = metrics_resolve_worker_gid(dst.st_gid);
    if (root_manage_dir) {
        if (dst.st_uid != 0 || (dst.st_mode & 0027) != 0 ||
            (worker_gid != 0 && dst.st_gid != worker_gid)) {
            if (fchown(dirfd, 0, worker_gid) != 0 || fchmod(dirfd, 0750) != 0) {
                close(dirfd);
                return -1;
            }
        }
    }

    /* Security gate: as root on a custom path, only operate inside a root-owned,
     * non-group/world-writable directory (never mutate arbitrary paths). */
    int can_use = 0;
    if (is_root) {
        can_use = root_manage_dir || (explicit_env && dst.st_uid == 0 && (dst.st_mode & 0022) == 0);
    } else {
        can_use = (dst.st_uid == euid) || (explicit_env && (dst.st_mode & S_ISVTX) != 0);
    }
    if (!can_use) {
        close(dirfd);
        return -1;
    }

    int rrc =
        metrics_try_reuse_existing(dirfd, &dst, fname, is_root, root_manage_dir, worker_gid, euid);
    if (rrc == 0) {
        close(dirfd);
        return 0;
    }
    if (rrc < 0) {
        close(dirfd);
        return -1;
    }

    /* Missing (1) or corrupt regular file (2): create atomically. */
    int crc = metrics_create_atomic(dirfd, fname, (rrc == 2), is_root, worker_gid);
    if (crc == 0) {
        close(dirfd);
        return 0;
    }
    if (crc == 1) {
        /* Concurrent creator won linkat race: reuse the newly published file. */
        int retry_rc = metrics_try_reuse_existing(dirfd, &dst, fname, is_root, root_manage_dir,
                                                  worker_gid, euid);
        close(dirfd);
        return (retry_rc == 0) ? 0 : -1;
    }

    close(dirfd);
    return -1;
}

void lht_metrics_reset_for_test(void)
{
    if (g_metrics_is_shared && g_lht_metrics_ptr && g_lht_metrics_ptr != &g_local_metrics) {
        munmap(g_lht_metrics_ptr, LHT_METRICS_STRUCT_SIZE);
    }
    memset(&g_local_metrics, 0, sizeof(g_local_metrics));
    g_local_metrics.magic = LHT_METRICS_MAGIC;
    g_local_metrics.version = LHT_METRICS_VERSION;
    g_local_metrics.struct_size = LHT_METRICS_STRUCT_SIZE;
    g_local_metrics.generation = 1u;
    g_local_metrics.started_at = (uint64_t)time(NULL);
    g_local_metrics.feature_flags = LHT_METRICS_FEAT_CL6 | LHT_METRICS_FEAT_CL7 |
                                    LHT_METRICS_FEAT_CL8 | LHT_METRICS_FEAT_CL9 |
                                    LHT_METRICS_FEAT_CL10;
    g_lht_metrics_ptr = &g_local_metrics;
    g_metrics_is_shared = 0;
}
