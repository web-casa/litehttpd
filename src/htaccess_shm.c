/**
 * htaccess_shm.c - Bounded isolated shared memory storage (v4)
 *
 * Dual-mode implementation:
 * 1) OLS native ls_shmhash (cross-process) with 5 isolated 4-way
 *    set-associative rings inside a 4 MB pool:
 *      - LHTbf4 (b:): 512 x 4 = 2048 slots (BruteForce)
 *      - LHTrl4 (r:): 512 x 4 = 2048 slots (RateLimit)
 *      - LHTbc4 (c:): 512 x 4 = 2048 slots (Challenge per-IP state)
 *      - LHTsc4 (s:): 256 x 4 = 1024 slots (docroot __total inflight)
 *      - LHTal4 (a:): 512 x 4 = 2048 slots (ALTCHA replay, expired-only eviction)
 * 2) Built-in in-memory fallback (unit tests) mirroring the same 5-table
 *    isolation and 4-way fail-closed replay semantics.
 */
#include "htaccess_shm.h"
#include "htaccess_metrics.h"
#include "ols_native_api.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* ================================================================== */
/*  Shared helpers                                                     */
/* ================================================================== */

#define SHM_POOL_NAME "LHTbf4"
#define SHM_BF_HASH_NAME "LHTbf4"
#define SHM_RL_HASH_NAME "LHTrl4"
#define SHM_BC_HASH_NAME "LHTbc4"
#define SHM_SC_HASH_NAME "LHTsc4"
#define SHM_AL_HASH_NAME "LHTal4"
#define SHM_VB_HASH_NAME "LHTvb4"
#define SHM_AK_HASH_NAME "LHTak4"

#define SHM_POOL_SIZE (4 * 1024 * 1024)
#define SHM_RING_GROUPS 512u
#define SHM_SC_RING_GROUPS 256u
#define SHM_AK_RING_GROUPS 256u
#define SHM_RING_WAYS 4u
#define SHM_SLOT_KEY_LEN 6 /* "_sXXXX" */
#define SHM_DEFAULT_EXPIRE 3600

#define SHM_SEED_KEY "__seed"
#define SHM_SEED_KEY_LEN 6
#define SHM_SEED_MAGIC 0x4C485344u /* "LHSD" */
#define SHM_ESI_KEY_KEY "__esik"
#define SHM_ESI_KEY_LEN 6
#define SHM_ESI_KEY_MAGIC 0x4C48454Bu /* "LHEK" */

static uint64_t g_shm_hash_k0 = 0;
static uint64_t g_shm_hash_k1 = 0;
static int g_shm_hash_seeded = 0;
static uint8_t g_shm_esi_key[32];
static int g_shm_esi_key_ready = 0;

#ifdef HTACCESS_UNIT_TEST
static int g_shm_seed_override = 0;
static uint64_t g_shm_seed_override_k0 = 0;
static uint64_t g_shm_seed_override_k1 = 0;
#endif

static void shm_fill_random(uint8_t *out, size_t len)
{
    size_t got = 0;
#ifdef SYS_getrandom
    while (got < len) {
        ssize_t n = syscall(SYS_getrandom, out + got, len - got, 0);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        break;
    }
    if (got == len)
        return;
#endif
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        while (got < len) {
            ssize_t n = read(fd, out + got, len - got);
            if (n > 0) {
                got += (size_t)n;
                continue;
            }
            if (n < 0 && errno == EINTR)
                continue;
            break;
        }
        close(fd);
        if (got == len)
            return;
    }
    /* Last-resort kernel-unavailable mixer (never all-zero deterministic seed). */
    struct timespec rt = {0, 0}, mt = {0, 0};
    (void)clock_gettime(CLOCK_REALTIME, &rt);
    (void)clock_gettime(CLOCK_MONOTONIC, &mt);
    uint64_t s = (uint64_t)getpid() ^ ((uint64_t)rt.tv_sec * 0x9e3779b97f4a7c15ULL) ^
                 ((uint64_t)mt.tv_nsec * 0xbf58476d1ce4e5b9ULL) ^ (uint64_t)(uintptr_t)out;
    for (size_t i = got; i < len; i++) {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        uint64_t z = s * 0x2545f4914f6cdd1dULL;
        out[i] = (uint8_t)(z >> ((i & 7u) * 8u));
    }
}

static uint64_t shm_load_le64(const uint8_t *p)
{
    return ((uint64_t)p[0]) | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static uint64_t shm_rotl64(uint64_t x, int b)
{
    return (x << b) | (x >> (64 - b));
}

#define SHM_SIPROUND()                                                                             \
    do {                                                                                           \
        v0 += v1;                                                                                  \
        v1 = shm_rotl64(v1, 13);                                                                   \
        v1 ^= v0;                                                                                  \
        v0 = shm_rotl64(v0, 32);                                                                   \
        v2 += v3;                                                                                  \
        v3 = shm_rotl64(v3, 16);                                                                   \
        v3 ^= v2;                                                                                  \
        v0 += v3;                                                                                  \
        v3 = shm_rotl64(v3, 21);                                                                   \
        v3 ^= v0;                                                                                  \
        v2 += v1;                                                                                  \
        v1 = shm_rotl64(v1, 17);                                                                   \
        v1 ^= v2;                                                                                  \
        v2 = shm_rotl64(v2, 32);                                                                   \
    } while (0)

static void shm_ensure_seed_lazy(void)
{
#ifdef HTACCESS_UNIT_TEST
    if (g_shm_seed_override) {
        g_shm_hash_k0 = g_shm_seed_override_k0;
        g_shm_hash_k1 = g_shm_seed_override_k1;
        g_shm_hash_seeded = 1;
        return;
    }
#endif
    if (!g_shm_hash_seeded) {
        uint8_t rnd[16];
        shm_fill_random(rnd, sizeof(rnd));
        g_shm_hash_k0 = shm_load_le64(rnd);
        g_shm_hash_k1 = shm_load_le64(rnd + 8);
        g_shm_hash_seeded = 1;
    }
}

static uint64_t shm_siphash24_with_key(uint64_t k0, uint64_t k1, const char *s)
{
    const uint8_t *in = (const uint8_t *)(s ? s : "");
    size_t len = s ? strlen(s) : 0;

    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    size_t blocks = len / 8u;
    for (size_t i = 0; i < blocks; i++) {
        uint64_t m = shm_load_le64(in + i * 8u);
        v3 ^= m;
        SHM_SIPROUND();
        SHM_SIPROUND();
        v0 ^= m;
    }

    uint64_t tail = ((uint64_t)len) << 56;
    const uint8_t *rem = in + blocks * 8u;
    switch (len & 7u) {
    case 7:
        tail |= (uint64_t)rem[6] << 48;
        /* fall through */
    case 6:
        tail |= (uint64_t)rem[5] << 40;
        /* fall through */
    case 5:
        tail |= (uint64_t)rem[4] << 32;
        /* fall through */
    case 4:
        tail |= (uint64_t)rem[3] << 24;
        /* fall through */
    case 3:
        tail |= (uint64_t)rem[2] << 16;
        /* fall through */
    case 2:
        tail |= (uint64_t)rem[1] << 8;
        /* fall through */
    case 1:
        tail |= (uint64_t)rem[0];
        /* fall through */
    default:
        break;
    }

    v3 ^= tail;
    SHM_SIPROUND();
    SHM_SIPROUND();
    v0 ^= tail;
    v2 ^= 0xffULL;
    SHM_SIPROUND();
    SHM_SIPROUND();
    SHM_SIPROUND();
    SHM_SIPROUND();
    return v0 ^ v1 ^ v2 ^ v3;
}

static uint64_t shm_key_hash64(const char *s)
{
    shm_ensure_seed_lazy();
    return shm_siphash24_with_key(g_shm_hash_k0, g_shm_hash_k1, s);
}

static uint32_t shm_key_hash32(const char *s)
{
    return (uint32_t)(shm_key_hash64(s) & 0xFFFFFFFFu);
}

static void shm_init_local_secrets(void)
{
#ifdef HTACCESS_UNIT_TEST
    if (g_shm_seed_override) {
        g_shm_hash_k0 = g_shm_seed_override_k0;
        g_shm_hash_k1 = g_shm_seed_override_k1;
        g_shm_hash_seeded = 1;
    } else
#endif
    {
        uint8_t rnd[16];
        shm_fill_random(rnd, sizeof(rnd));
        g_shm_hash_k0 = shm_load_le64(rnd);
        g_shm_hash_k1 = shm_load_le64(rnd + 8);
        g_shm_hash_seeded = 1;
    }
    shm_fill_random(g_shm_esi_key, sizeof(g_shm_esi_key));
    g_shm_esi_key_ready = 1;
}

typedef enum {
    SHM_TBL_BF = 0,
    SHM_TBL_RL = 1,
    SHM_TBL_BC = 2,
    SHM_TBL_SC = 3,
    SHM_TBL_AL = 4,
    SHM_TBL_VB = 5,
    SHM_TBL_AK = 6,
    SHM_TBL_COUNT = 7
} shm_table_id_t;

static shm_table_id_t table_id_for_key(const char *key)
{
    if (key && key[0] && key[1] == ':') {
        switch (key[0]) {
        case 'b':
            return SHM_TBL_BF;
        case 'r':
            return SHM_TBL_RL;
        case 'c':
            return SHM_TBL_BC;
        case 's':
            return SHM_TBL_SC;
        case 'a':
            return SHM_TBL_AL;
        case 'v':
            return SHM_TBL_VB;
        case 'k':
            return SHM_TBL_AK;
        default:
            break;
        }
    }
    /* Legacy/unprefixed keys (e.g. unit tests) route to RL/general table */
    return SHM_TBL_RL;
}

/* ================================================================== */
/*  MODE 1: OLS native ls_shmhash (5 isolated 4-way rings)             */
/* ================================================================== */

static ls_shmpool_t g_shm_pool = NULL;
static ls_shmhash_t g_native_hts[SHM_TBL_COUNT] = {0};
static int g_use_native_shm = 0;

static uint32_t native_groups_for_tbl(shm_table_id_t tid)
{
    if (tid == SHM_TBL_SC)
        return SHM_SC_RING_GROUPS;
    if (tid == SHM_TBL_AK)
        return SHM_AK_RING_GROUPS;
    return SHM_RING_GROUPS;
}

static ls_shmhash_t native_ht_for_key(const char *key, uint32_t *groups_out)
{
    shm_table_id_t tid = table_id_for_key(key);
    if (groups_out)
        *groups_out = native_groups_for_tbl(tid);
    return g_native_hts[tid];
}

static void format_slot_key(uint32_t slot, char out[8])
{
    static const char hex[] = "0123456789abcdef";
    out[0] = '_';
    out[1] = 's';
    out[2] = hex[(slot >> 12) & 0xF];
    out[3] = hex[(slot >> 8) & 0xF];
    out[4] = hex[(slot >> 4) & 0xF];
    out[5] = hex[slot & 0xF];
    out[6] = '\0';
}

static brute_force_record_t *native_slot_ptr(const ols_native_api_t *api, ls_shmhash_t ht,
                                             uint32_t slot, int create)
{
    char skey[8];
    format_slot_key(slot, skey);
    int val_len = (int)sizeof(brute_force_record_t);
    ls_shmoff_t val_off = 0;
    if (!create && api->shmhash_find) {
        val_off = api->shmhash_find(ht, skey, SHM_SLOT_KEY_LEN, &val_len);
    } else {
        int flags = create ? (int)OLS_LSI_SHM_INIT : 0;
        val_off = api->shmhash_get(ht, skey, SHM_SLOT_KEY_LEN, &val_len, &flags);
    }
    if (val_off == 0 || val_len < (int)sizeof(brute_force_record_t))
        return NULL;
    return (brute_force_record_t *)api->shmhash_off2ptr(ht, val_off);
}

static int native_shm_init(size_t max_records)
{
    const ols_native_api_t *api = ols_native_api_get();
    if (!api || !ols_native_shm_available())
        return -1;
    (void)max_records;

    g_shm_pool = api->shm_opengpool(SHM_POOL_NAME, SHM_POOL_SIZE);
    if (!g_shm_pool)
        return -1;

    static const char *const names[SHM_TBL_COUNT] = {
        SHM_BF_HASH_NAME, SHM_RL_HASH_NAME, SHM_BC_HASH_NAME, SHM_SC_HASH_NAME,
        SHM_AL_HASH_NAME, SHM_VB_HASH_NAME, SHM_AK_HASH_NAME,
    };

    for (int i = 0; i < SHM_TBL_COUNT; i++) {
        uint32_t groups = native_groups_for_tbl((shm_table_id_t)i);
        size_t table_bytes = (size_t)groups * SHM_RING_WAYS * sizeof(brute_force_record_t);
        g_native_hts[i] = api->shmhash_open(g_shm_pool, names[i], table_bytes, NULL, NULL);
        if (!g_native_hts[i]) {
            memset(g_native_hts, 0, sizeof(g_native_hts));
            g_shm_pool = NULL;
            return -1;
        }
    }

    /* Persist/load shared SipHash bucket seed and ESI subrequest HMAC key in
     * dedicated SHM meta keys ("__seed", "__esik") inside LHTbf4 so every
     * forked or independently-initialized worker shares the exact same secrets. */
    shm_init_local_secrets();
    ls_shmhash_t meta_ht = g_native_hts[SHM_TBL_BF];
    if (meta_ht && api->shmhash_lock && api->shmhash_unlock && api->shmhash_get &&
        api->shmhash_off2ptr && api->shmhash_lock(meta_ht) == 0) {
        int val_len = (int)sizeof(brute_force_record_t);
        int flags = (int)OLS_LSI_SHM_INIT;
        ls_shmoff_t soff =
            api->shmhash_get(meta_ht, SHM_SEED_KEY, SHM_SEED_KEY_LEN, &val_len, &flags);
        if (soff != 0 && val_len >= (int)sizeof(brute_force_record_t)) {
            brute_force_record_t *srec =
                (brute_force_record_t *)api->shmhash_off2ptr(meta_ht, soff);
            if (srec) {
                if (srec->magic == SHM_SEED_MAGIC) {
#ifdef HTACCESS_UNIT_TEST
                    if (!g_shm_seed_override)
#endif
                    {
                        g_shm_hash_k0 = shm_load_le64((const uint8_t *)srec->ip);
                        g_shm_hash_k1 = shm_load_le64((const uint8_t *)srec->ip + 8);
                        g_shm_hash_seeded = 1;
                    }
                } else {
                    memcpy(srec->ip, &g_shm_hash_k0, 8);
                    memcpy(srec->ip + 8, &g_shm_hash_k1, 8);
                    srec->magic = SHM_SEED_MAGIC;
                }
            }
        }
        val_len = (int)sizeof(brute_force_record_t);
        flags = (int)OLS_LSI_SHM_INIT;
        ls_shmoff_t eoff =
            api->shmhash_get(meta_ht, SHM_ESI_KEY_KEY, SHM_ESI_KEY_LEN, &val_len, &flags);
        if (eoff != 0 && val_len >= (int)sizeof(brute_force_record_t)) {
            brute_force_record_t *erec =
                (brute_force_record_t *)api->shmhash_off2ptr(meta_ht, eoff);
            if (erec) {
                if (erec->magic == SHM_ESI_KEY_MAGIC) {
                    memcpy(g_shm_esi_key, erec->ip, sizeof(g_shm_esi_key));
                    g_shm_esi_key_ready = 1;
                } else {
                    memcpy(erec->ip, g_shm_esi_key, sizeof(g_shm_esi_key));
                    erec->magic = SHM_ESI_KEY_MAGIC;
                }
            }
        }
        api->shmhash_unlock(meta_ht);
    }
    return 0;
}

static __thread brute_force_record_t g_shm_get_buf;

/* Read-only slot lookup distinguishing:
 *   0  — slot key has never been allocated yet (*out_ptr = NULL)
 *   1  — slot mapped and valid size (*out_ptr != NULL)
 *  -1  — SHM API missing, truncated value size, or off2ptr mapping failure */
static int native_slot_lookup(const ols_native_api_t *api, ls_shmhash_t ht, uint32_t slot,
                              brute_force_record_t **out_ptr)
{
    if (!api || !ht || !out_ptr || !api->shmhash_off2ptr)
        return -1;
    *out_ptr = NULL;
    char skey[8];
    format_slot_key(slot, skey);
    int val_len = (int)sizeof(brute_force_record_t);
    ls_shmoff_t val_off = 0;
    if (api->shmhash_find) {
        val_off = api->shmhash_find(ht, skey, SHM_SLOT_KEY_LEN, &val_len);
    } else if (api->shmhash_get) {
        int flags = 0;
        val_off = api->shmhash_get(ht, skey, SHM_SLOT_KEY_LEN, &val_len, &flags);
    } else {
        return -1;
    }
    if (val_off == 0)
        return 0; /* genuinely unallocated slot */
    if (val_len < (int)sizeof(brute_force_record_t))
        return -1; /* truncated/incompatible SHM slot */
    brute_force_record_t *ptr = (brute_force_record_t *)api->shmhash_off2ptr(ht, val_off);
    if (!ptr)
        return -1; /* failed to map existing SHM offset */
    *out_ptr = ptr;
    return 1;
}

static int native_shm_lookup(const char *key, brute_force_record_t *out)
{
    const ols_native_api_t *api = ols_native_api_get();
    uint32_t groups = SHM_RING_GROUPS;
    ls_shmhash_t ht = native_ht_for_key(key, &groups);
    if (!ht || !api || !key || !out || !api->shmhash_lock || !api->shmhash_unlock)
        return -1;

    uint32_t base = (shm_key_hash32(key) & (groups - 1u)) * SHM_RING_WAYS;
    int found = 0;

    if (api->shmhash_lock(ht) != 0)
        return -1;
    for (uint32_t w = 0; w < SHM_RING_WAYS; w++) {
        brute_force_record_t *rec = NULL;
        int slrc = native_slot_lookup(api, ht, base + w, &rec);
        if (slrc < 0) {
            api->shmhash_unlock(ht);
            return -1;
        }
        if (slrc == 0 || !rec || rec->magic == 0)
            continue; /* empty or zero-initialized unused way */
        if (rec->magic != BF_RECORD_MAGIC) {
            api->shmhash_unlock(ht);
            return -1; /* foreign/corrupted magic in allocated slot */
        }
        if (strncmp(rec->ip, key, sizeof(rec->ip)) == 0) {
            memcpy(out, rec, sizeof(brute_force_record_t));
            found = 1;
            break;
        }
    }
    api->shmhash_unlock(ht);
    return found;
}

static brute_force_record_t *native_shm_get(const char *key)
{
    return (native_shm_lookup(key, &g_shm_get_buf) == 1) ? &g_shm_get_buf : NULL;
}

static int shm_is_ak_key(const char *key)
{
    return (key && key[0] == 'k' && key[1] == ':');
}

static time_t shm_ak_expiry_ts(time_t now, int window_secs)
{
    if (window_secs <= 0 || now <= 0)
        return 0;
    return (now > (time_t)(INT64_MAX - (int64_t)window_secs)) ? (time_t)INT64_MAX
                                                              : (now + (time_t)window_secs);
}

static brute_force_record_t *native_select_slot(const ols_native_api_t *api, ls_shmhash_t ht,
                                                uint32_t groups, const char *key, time_t now,
                                                int window_secs, int no_evict_active,
                                                int *matched_out)
{
    uint32_t base = (shm_key_hash32(key) & (groups - 1u)) * SHM_RING_WAYS;
    brute_force_record_t *empty_slot = NULL;
    brute_force_record_t *expired_slot = NULL;
    brute_force_record_t *oldest_unblocked = NULL;
    time_t oldest_unblocked_ts = 0;
    brute_force_record_t *oldest_blocked = NULL;
    time_t oldest_blocked_ts = 0;
    int exp_window = window_secs > 0 ? window_secs : SHM_DEFAULT_EXPIRE;

    *matched_out = 0;
    for (uint32_t w = 0; w < SHM_RING_WAYS; w++) {
        brute_force_record_t *rec = native_slot_ptr(api, ht, base + w, 1);
        if (!rec)
            continue;
        if (rec->magic != BF_RECORD_MAGIC) {
            if (!empty_slot)
                empty_slot = rec;
            continue;
        }
        if (strncmp(rec->ip, key, sizeof(rec->ip)) == 0) {
            *matched_out = 1;
            return rec;
        }
        if (no_evict_active) {
            int is_expired = 0;
            if (now > 0) {
                if (rec->last_update > 0)
                    is_expired = (now >= rec->last_update);
                else
                    is_expired = ((now - rec->first_attempt) >= (time_t)exp_window);
            }
            if (!expired_slot && is_expired)
                expired_slot = rec;
            continue;
        }
        int actively_blocked = (rec->blocked_until > 0 && now > 0 && rec->blocked_until > now);
        if (!actively_blocked) {
            time_t ref_ts = rec->first_attempt;
            if (rec->http_fail_start > ref_ts)
                ref_ts = rec->http_fail_start;
            if (rec->last_update > ref_ts)
                ref_ts = rec->last_update;
            if (!expired_slot && now > 0 && (now - ref_ts) >= (time_t)exp_window) {
                expired_slot = rec;
            }
            if (!oldest_unblocked || ref_ts < oldest_unblocked_ts) {
                oldest_unblocked = rec;
                oldest_unblocked_ts = ref_ts;
            }
        } else {
            if (!oldest_blocked || rec->blocked_until < oldest_blocked_ts) {
                oldest_blocked = rec;
                oldest_blocked_ts = rec->blocked_until;
            }
        }
    }
    if (empty_slot)
        return empty_slot;
    if (expired_slot)
        return expired_slot;
    if (no_evict_active)
        return NULL;
    if (oldest_unblocked)
        return oldest_unblocked;
    return oldest_blocked;
}

static int native_shm_update(const char *key, const brute_force_record_t *record)
{
    const ols_native_api_t *api = ols_native_api_get();
    uint32_t groups = SHM_RING_GROUPS;
    ls_shmhash_t ht = native_ht_for_key(key, &groups);
    if (!ht || !api || !key || !record)
        return -1;

    time_t now = time(NULL);
    if (now <= 0)
        now = record->first_attempt;
    int matched = 0;
    int rc = -1;

    if (api->shmhash_lock(ht) != 0)
        return -1;
    brute_force_record_t *slot =
        native_select_slot(api, ht, groups, key, now, SHM_DEFAULT_EXPIRE, 0, &matched);
    if (slot) {
        memcpy(slot, record, sizeof(brute_force_record_t));
        slot->magic = BF_RECORD_MAGIC;
        snprintf(slot->ip, sizeof(slot->ip), "%s", key);
        rc = 0;
    }
    api->shmhash_unlock(ht);
    return rc;
}

static int native_shm_atomic_window_increment(const char *key, time_t now, int window_secs,
                                              brute_force_record_t *out)
{
    const ols_native_api_t *api = ols_native_api_get();
    uint32_t groups = SHM_RING_GROUPS;
    ls_shmhash_t ht = native_ht_for_key(key, &groups);
    if (!ht || !api || !key)
        return -1;

    int is_ak = shm_is_ak_key(key);
    int matched = 0;
    int rc = -1;

    if (api->shmhash_lock(ht) != 0)
        return -1;
    brute_force_record_t *slot =
        native_select_slot(api, ht, groups, key, now, window_secs, is_ak, &matched);
    if (slot) {
        if (!matched) {
            memset(slot, 0, sizeof(*slot));
            slot->magic = BF_RECORD_MAGIC;
            snprintf(slot->ip, sizeof(slot->ip), "%s", key);
            slot->attempt_count = 1;
            slot->first_attempt = now;
            if (is_ak)
                slot->last_update = shm_ak_expiry_ts(now, window_secs);
        } else {
            int actively_blocked = (slot->blocked_until > 0 && now < slot->blocked_until);
            int within_window =
                (window_secs <= 0 || (slot->first_attempt > 0 && slot->first_attempt <= now &&
                                      (now - slot->first_attempt) < (time_t)window_secs));
            if (within_window || actively_blocked) {
                if (slot->attempt_count < INT_MAX)
                    slot->attempt_count++;
            } else {
                slot->attempt_count = 1;
                slot->first_attempt = now;
                slot->blocked_until = 0;
                if (is_ak)
                    slot->last_update = shm_ak_expiry_ts(now, window_secs);
            }
        }
        if (out)
            memcpy(out, slot, sizeof(*out));
        rc = 0;
    }
    api->shmhash_unlock(ht);
    return rc;
}

static int native_shm_set_blocked_until(const char *key, time_t blocked_until)
{
    const ols_native_api_t *api = ols_native_api_get();
    uint32_t groups = SHM_RING_GROUPS;
    ls_shmhash_t ht = native_ht_for_key(key, &groups);
    if (!ht || !api || !key)
        return -1;

    uint32_t base = (shm_key_hash32(key) & (groups - 1u)) * SHM_RING_WAYS;
    int rc = -1;

    if (api->shmhash_lock(ht) != 0)
        return -1;
    for (uint32_t w = 0; w < SHM_RING_WAYS; w++) {
        brute_force_record_t *rec = native_slot_ptr(api, ht, base + w, 0);
        if (rec && rec->magic == BF_RECORD_MAGIC && strncmp(rec->ip, key, sizeof(rec->ip)) == 0) {
            if (blocked_until > rec->blocked_until)
                rec->blocked_until = blocked_until;
            rc = 0;
            break;
        }
    }
    api->shmhash_unlock(ht);
    return rc;
}

static int native_shm_get_or_create(const char *key, time_t now, brute_force_record_t *out)
{
    const ols_native_api_t *api = ols_native_api_get();
    uint32_t groups = SHM_RING_GROUPS;
    ls_shmhash_t ht = native_ht_for_key(key, &groups);
    if (!ht || !api || !key)
        return -1;

    int matched = 0;
    int rc = -1;
    if (api->shmhash_lock(ht) != 0)
        return -1;
    brute_force_record_t *slot =
        native_select_slot(api, ht, groups, key, now, SHM_DEFAULT_EXPIRE, 0, &matched);
    if (slot) {
        if (!matched) {
            memset(slot, 0, sizeof(*slot));
            slot->magic = BF_RECORD_MAGIC;
            snprintf(slot->ip, sizeof(slot->ip), "%s", key);
            slot->first_attempt = now;
            slot->last_update = now;
        }
        if (out)
            memcpy(out, slot, sizeof(*out));
        rc = 0;
    }
    api->shmhash_unlock(ht);
    return rc;
}

static int native_shm_atomic_inflight_add(const char *key, int delta, brute_force_record_t *out)
{
    const ols_native_api_t *api = ols_native_api_get();
    uint32_t groups = SHM_SC_RING_GROUPS;
    ls_shmhash_t ht = native_ht_for_key(key, &groups);
    if (!ht || !api || !key)
        return -1;

    time_t now = time(NULL);
    uint32_t base = (shm_key_hash32(key) & (groups - 1u)) * SHM_RING_WAYS;
    int rc = -1;

    if (api->shmhash_lock(ht) != 0)
        return -1;

    if (delta < 0) {
        /* Never create a negative record when decrementing an absent key. */
        rc = 0;
        for (uint32_t w = 0; w < SHM_RING_WAYS; w++) {
            brute_force_record_t *rec = native_slot_ptr(api, ht, base + w, 0);
            if (rec && rec->magic == BF_RECORD_MAGIC &&
                strncmp(rec->ip, key, sizeof(rec->ip)) == 0) {
                int64_t next = (int64_t)rec->inflight + (int64_t)delta;
                rec->inflight = (next < 0) ? 0 : (int32_t)next;
                rec->last_update = now;
                if (out)
                    memcpy(out, rec, sizeof(*out));
                break;
            }
        }
        api->shmhash_unlock(ht);
        return rc;
    }

    int matched = 0;
    brute_force_record_t *slot =
        native_select_slot(api, ht, groups, key, now, SHM_DEFAULT_EXPIRE, 0, &matched);
    if (slot) {
        if (!matched) {
            memset(slot, 0, sizeof(*slot));
            slot->magic = BF_RECORD_MAGIC;
            snprintf(slot->ip, sizeof(slot->ip), "%s", key);
            slot->first_attempt = now;
            slot->inflight = (delta > 0) ? (int32_t)delta : 0;
            slot->last_update = now;
        } else {
            if (slot->last_update > 0 &&
                (slot->last_update > now || (now - slot->last_update) > SHM_INFLIGHT_STALE_SECS))
                slot->inflight = 0;
            int64_t next = (int64_t)slot->inflight + (int64_t)delta;
            if (next < 0)
                next = 0;
            if (next > INT32_MAX)
                next = INT32_MAX;
            slot->inflight = (int32_t)next;
            slot->last_update = now;
        }
        if (out)
            memcpy(out, slot, sizeof(*out));
        rc = 0;
    }
    api->shmhash_unlock(ht);
    return rc;
}

static int native_shm_atomic_http_fail_inc(const char *key, time_t now, int window_secs,
                                           brute_force_record_t *out)
{
    const ols_native_api_t *api = ols_native_api_get();
    uint32_t groups = SHM_RING_GROUPS;
    ls_shmhash_t ht = native_ht_for_key(key, &groups);
    if (!ht || !api || !key)
        return -1;

    int matched = 0;
    int rc = -1;
    if (api->shmhash_lock(ht) != 0)
        return -1;
    brute_force_record_t *slot =
        native_select_slot(api, ht, groups, key, now, window_secs, 0, &matched);
    if (slot) {
        if (!matched) {
            memset(slot, 0, sizeof(*slot));
            slot->magic = BF_RECORD_MAGIC;
            snprintf(slot->ip, sizeof(slot->ip), "%s", key);
            slot->first_attempt = now;
            slot->http_fails = 1;
            slot->http_fail_start = now;
        } else {
            int within =
                (window_secs <= 0 || (slot->http_fail_start > 0 && slot->http_fail_start <= now &&
                                      (now - slot->http_fail_start) < (time_t)window_secs));
            if (within) {
                if (slot->http_fails < INT32_MAX)
                    slot->http_fails++;
            } else {
                slot->http_fails = 1;
                slot->http_fail_start = now;
            }
        }
        if (out)
            memcpy(out, slot, sizeof(*out));
        rc = 0;
    }
    api->shmhash_unlock(ht);
    return rc;
}

static int native_shm_atomic_robot_hit(const char *key, time_t now, int window_secs, int limit,
                                       brute_force_record_t *out)
{
    if (limit <= 0)
        return 0;
    const ols_native_api_t *api = ols_native_api_get();
    uint32_t groups = SHM_RING_GROUPS;
    ls_shmhash_t ht = native_ht_for_key(key, &groups);
    if (!ht || !api || !key)
        return -1;

    int matched = 0;
    int rc = -1;
    if (api->shmhash_lock(ht) != 0)
        return -1;
    brute_force_record_t *slot =
        native_select_slot(api, ht, groups, key, now, window_secs, 0, &matched);
    if (slot) {
        if (!matched) {
            memset(slot, 0, sizeof(*slot));
            slot->magic = BF_RECORD_MAGIC;
            snprintf(slot->ip, sizeof(slot->ip), "%s", key);
            slot->first_attempt = now;
            slot->robot_hits = 1;
            slot->robot_start = now;
        } else {
            int within = (window_secs <= 0 || (slot->robot_start > 0 && slot->robot_start <= now &&
                                               (now - slot->robot_start) < (time_t)window_secs));
            if (within) {
                if (slot->robot_hits < INT32_MAX)
                    slot->robot_hits++;
            } else {
                slot->robot_hits = 1;
                slot->robot_start = now;
            }
        }
        if (out)
            memcpy(out, slot, sizeof(*out));
        rc = (slot->robot_hits <= limit) ? 1 : 0;
    }
    api->shmhash_unlock(ht);
    return rc;
}

static int native_shm_atomic_replay_insert_tbl(shm_table_id_t tid, const char *key, time_t now,
                                               time_t expires)
{
    const ols_native_api_t *api = ols_native_api_get();
    uint32_t groups = SHM_RING_GROUPS;
    ls_shmhash_t ht = g_native_hts[tid];
    if (!ht || !api || !key)
        return -1;

    uint32_t base = (shm_key_hash32(key) & (groups - 1u)) * SHM_RING_WAYS;
    brute_force_record_t *reusable = NULL;
    int rc = -1;

    if (api->shmhash_lock(ht) != 0)
        return -1;
    for (uint32_t w = 0; w < SHM_RING_WAYS; w++) {
        brute_force_record_t *rec = native_slot_ptr(api, ht, base + w, 1);
        if (!rec)
            continue;
        if (rec->magic != BF_RECORD_MAGIC) {
            if (!reusable)
                reusable = rec;
            continue;
        }
        if (strncmp(rec->ip, key, sizeof(rec->ip)) == 0) {
            if (rec->blocked_until > now) {
                api->shmhash_unlock(ht);
                return 1; /* Unexpired duplicate replay! */
            }
            reusable = rec;
            break;
        }
        /* Expired-only eviction: NEVER evict an unexpired replay entry */
        if (rec->blocked_until <= now && !reusable)
            reusable = rec;
    }
    if (reusable) {
        memset(reusable, 0, sizeof(*reusable));
        reusable->magic = BF_RECORD_MAGIC;
        snprintf(reusable->ip, sizeof(reusable->ip), "%s", key);
        reusable->first_attempt = now;
        reusable->blocked_until = expires;
        rc = 0;
    } else {
        /* All 4 ways hold unexpired replay records -> fail closed */
        if (tid == SHM_TBL_AL)
            LHT_METRICS_INC(altcha_table_saturated_total);
        rc = -1;
    }
    api->shmhash_unlock(ht);
    return rc;
}

static int native_shm_atomic_replay_insert(const char *key, time_t now, time_t expires)
{
    return native_shm_atomic_replay_insert_tbl(SHM_TBL_AL, key, now, expires);
}

static int native_shm_atomic_vb_replay_insert(const char *key, time_t now, time_t expires)
{
    return native_shm_atomic_replay_insert_tbl(SHM_TBL_VB, key, now, expires);
}

static int native_shm_atomic_clear_challenge_state(const char *key)
{
    const ols_native_api_t *api = ols_native_api_get();
    uint32_t groups = SHM_RING_GROUPS;
    ls_shmhash_t ht = native_ht_for_key(key, &groups);
    if (!ht || !api || !key)
        return -1;

    uint32_t base = (shm_key_hash32(key) & (groups - 1u)) * SHM_RING_WAYS;
    if (api->shmhash_lock(ht) != 0)
        return -1;
    for (uint32_t w = 0; w < SHM_RING_WAYS; w++) {
        brute_force_record_t *rec = native_slot_ptr(api, ht, base + w, 0);
        if (rec && rec->magic == BF_RECORD_MAGIC && strncmp(rec->ip, key, sizeof(rec->ip)) == 0) {
            rec->attempt_count = 0;
            rec->first_attempt = 0;
            rec->blocked_until = 0;
            rec->http_fails = 0;
            rec->http_fail_start = 0;
            break;
        }
    }
    api->shmhash_unlock(ht);
    return 0;
}

static void native_shm_destroy(void)
{
    memset(g_native_hts, 0, sizeof(g_native_hts));
    g_shm_pool = NULL;
}

/* ================================================================== */
/*  MODE 2: Built-in in-memory fallback (5 isolated stores)            */
/* ================================================================== */

#define SHM_SLOT_EMPTY 0
#define SHM_SLOT_OCCUPIED 1
#define SHM_SLOT_TOMBSTONE 2

typedef struct {
    brute_force_record_t *records;
    int *occupied;
    size_t capacity;
    size_t count;
} shm_store_t;

static shm_store_t *g_stores[SHM_TBL_COUNT] = {0};
/* Dedicated 4-way rings for ALTCHA (LHTal4), VerifiedBot (LHTvb4), and API Key (LHTak4) */
static brute_force_record_t *g_al_ring = NULL;
static uint32_t g_al_groups = 0;
static brute_force_record_t *g_vb_ring = NULL;
static uint32_t g_vb_groups = 0;
static brute_force_record_t *g_ak_ring = NULL;
static uint32_t g_ak_groups = 0;

static size_t shm_hash(const char *key, size_t capacity)
{
    return (size_t)(shm_key_hash64(key) % (uint64_t)capacity);
}

static shm_store_t *builtin_store_alloc(size_t cap)
{
    shm_store_t *st = (shm_store_t *)calloc(1, sizeof(shm_store_t));
    if (!st)
        return NULL;
    st->records = (brute_force_record_t *)calloc(cap, sizeof(brute_force_record_t));
    st->occupied = (int *)calloc(cap, sizeof(int));
    if (!st->records || !st->occupied) {
        free(st->records);
        free(st->occupied);
        free(st);
        return NULL;
    }
    st->capacity = cap;
    return st;
}

static void builtin_shm_destroy(void)
{
    for (int i = 0; i < SHM_TBL_COUNT; i++) {
        if (g_stores[i]) {
            free(g_stores[i]->records);
            free(g_stores[i]->occupied);
            free(g_stores[i]);
            g_stores[i] = NULL;
        }
    }
    free(g_al_ring);
    g_al_ring = NULL;
    g_al_groups = 0;
    free(g_vb_ring);
    g_vb_ring = NULL;
    g_vb_groups = 0;
    free(g_ak_ring);
    g_ak_ring = NULL;
    g_ak_groups = 0;
}

static int builtin_shm_init(size_t max_records)
{
    builtin_shm_destroy();
    if (max_records == 0)
        return -1;
    shm_init_local_secrets();

    for (int i = 0; i < SHM_TBL_COUNT; i++) {
        if (i == SHM_TBL_AL || i == SHM_TBL_VB || i == SHM_TBL_AK)
            continue;
        size_t cap = max_records;
        if (i == SHM_TBL_SC && cap < 64)
            cap = 64;
        g_stores[i] = builtin_store_alloc(cap);
        if (!g_stores[i]) {
            builtin_shm_destroy();
            return -1;
        }
    }
    /* Power-of-two group count for ALTCHA, VerifiedBot & API Key 4-way fail-closed rings.
     * Respect small max_records (e.g. 4..16) so unit tests can easily exercise
     * 4-way saturation fail-closed semantics. */
    uint32_t groups = (uint32_t)(max_records / SHM_RING_WAYS);
    if (groups == 0)
        groups = 1;
    uint32_t p2 = 1;
    while ((p2 << 1) <= groups && p2 < SHM_RING_GROUPS)
        p2 <<= 1;
    g_al_groups = p2;
    g_al_ring = (brute_force_record_t *)calloc((size_t)g_al_groups * SHM_RING_WAYS,
                                               sizeof(brute_force_record_t));
    g_vb_groups = p2;
    g_vb_ring = (brute_force_record_t *)calloc((size_t)g_vb_groups * SHM_RING_WAYS,
                                               sizeof(brute_force_record_t));
    uint32_t ak_p2 = (p2 > SHM_AK_RING_GROUPS) ? SHM_AK_RING_GROUPS : p2;
    g_ak_groups = ak_p2;
    g_ak_ring = (brute_force_record_t *)calloc((size_t)g_ak_groups * SHM_RING_WAYS,
                                               sizeof(brute_force_record_t));
    if (!g_al_ring || !g_vb_ring || !g_ak_ring) {
        builtin_shm_destroy();
        return -1;
    }
    return 0;
}

static shm_store_t *builtin_store_for_key(const char *key)
{
    shm_table_id_t tid = table_id_for_key(key);
    if (tid == SHM_TBL_AL || tid == SHM_TBL_VB || tid == SHM_TBL_AK)
        return NULL;
    return g_stores[tid];
}

static brute_force_record_t *builtin_store_get(shm_store_t *st, const char *key)
{
    if (!st || !key)
        return NULL;
    size_t idx = shm_hash(key, st->capacity);
    for (size_t i = 0; i < st->capacity; i++) {
        size_t pos = (idx + i) % st->capacity;
        if (st->occupied[pos] == SHM_SLOT_EMPTY)
            return NULL;
        if (st->occupied[pos] == SHM_SLOT_OCCUPIED &&
            strncmp(st->records[pos].ip, key, sizeof(st->records[pos].ip)) == 0)
            return &st->records[pos];
    }
    return NULL;
}

static brute_force_record_t *builtin_shm_get(const char *key)
{
    if (!key)
        return NULL;
    shm_table_id_t tid = table_id_for_key(key);
    if (tid == SHM_TBL_AL || tid == SHM_TBL_VB || tid == SHM_TBL_AK) {
        brute_force_record_t *ring = (tid == SHM_TBL_VB)   ? g_vb_ring
                                     : (tid == SHM_TBL_AK) ? g_ak_ring
                                                           : g_al_ring;
        uint32_t groups = (tid == SHM_TBL_VB)   ? g_vb_groups
                          : (tid == SHM_TBL_AK) ? g_ak_groups
                                                : g_al_groups;
        if (!ring || groups == 0)
            return NULL;
        uint32_t base = (shm_key_hash32(key) & (groups - 1u)) * SHM_RING_WAYS;
        for (uint32_t w = 0; w < SHM_RING_WAYS; w++) {
            brute_force_record_t *rec = &ring[base + w];
            if (rec->magic == BF_RECORD_MAGIC && strncmp(rec->ip, key, sizeof(rec->ip)) == 0)
                return rec;
        }
        return NULL;
    }
    return builtin_store_get(builtin_store_for_key(key), key);
}

static int builtin_shm_cleanup(time_t now)
{
    int cleaned = 0;
    for (int t = 0; t < SHM_TBL_COUNT; t++) {
        shm_store_t *st = g_stores[t];
        if (!st || t == SHM_TBL_SC)
            continue;
        for (size_t i = 0; i < st->capacity; i++) {
            if (st->occupied[i] != SHM_SLOT_OCCUPIED)
                continue;
            brute_force_record_t *rec = &st->records[i];
            int block_expired = (rec->blocked_until > 0 && rec->blocked_until < now);
            int window_stale = (rec->blocked_until == 0 && rec->http_fails == 0 &&
                                (now - rec->first_attempt) > SHM_DEFAULT_EXPIRE);
            if (block_expired || window_stale) {
                st->occupied[i] = SHM_SLOT_TOMBSTONE;
                st->count--;
                cleaned++;
            }
        }
    }
    return cleaned;
}

static void builtin_evict_oldest(shm_store_t *st, time_t now, int window_secs)
{
    if (!st || st->count == 0)
        return;

    int exp_win = window_secs > 0 ? window_secs : SHM_DEFAULT_EXPIRE;
    size_t victim = st->capacity;
    time_t oldest_unblocked_ts = 0;
    size_t blocked_victim = st->capacity;
    time_t oldest_blocked_ts = 0;

    for (size_t i = 0; i < st->capacity; i++) {
        if (st->occupied[i] != SHM_SLOT_OCCUPIED)
            continue;
        brute_force_record_t *rec = &st->records[i];
        int actively_blocked = (rec->blocked_until > 0 && now > 0 && rec->blocked_until > now);
        if (!actively_blocked) {
            if (now > 0 && (now - rec->first_attempt) >= (time_t)exp_win) {
                victim = i;
                break;
            }
            if (victim == st->capacity || rec->first_attempt < oldest_unblocked_ts) {
                victim = i;
                oldest_unblocked_ts = rec->first_attempt;
            }
        } else {
            if (blocked_victim == st->capacity || rec->blocked_until < oldest_blocked_ts) {
                blocked_victim = i;
                oldest_blocked_ts = rec->blocked_until;
            }
        }
    }
    if (victim == st->capacity)
        victim = blocked_victim;
    if (victim < st->capacity) {
        st->occupied[victim] = SHM_SLOT_TOMBSTONE;
        st->count--;
    }
}

static int builtin_store_update(shm_store_t *st, const char *key,
                                const brute_force_record_t *record)
{
    if (!st || !key || !record)
        return -1;

    size_t idx = shm_hash(key, st->capacity);
    size_t first_tombstone = st->capacity;

    for (size_t i = 0; i < st->capacity; i++) {
        size_t pos = (idx + i) % st->capacity;
        if (st->occupied[pos] == SHM_SLOT_EMPTY) {
            size_t target = (first_tombstone < st->capacity) ? first_tombstone : pos;
            memcpy(&st->records[target], record, sizeof(brute_force_record_t));
            st->records[target].magic = BF_RECORD_MAGIC;
            snprintf(st->records[target].ip, sizeof(st->records[target].ip), "%s", key);
            st->occupied[target] = SHM_SLOT_OCCUPIED;
            st->count++;
            return 0;
        }
        if (st->occupied[pos] == SHM_SLOT_TOMBSTONE) {
            if (first_tombstone == st->capacity)
                first_tombstone = pos;
        } else if (strncmp(st->records[pos].ip, key, sizeof(st->records[pos].ip)) == 0) {
            memcpy(&st->records[pos], record, sizeof(brute_force_record_t));
            st->records[pos].magic = BF_RECORD_MAGIC;
            snprintf(st->records[pos].ip, sizeof(st->records[pos].ip), "%s", key);
            return 0;
        }
    }

    if (first_tombstone < st->capacity) {
        memcpy(&st->records[first_tombstone], record, sizeof(brute_force_record_t));
        st->records[first_tombstone].magic = BF_RECORD_MAGIC;
        snprintf(st->records[first_tombstone].ip, sizeof(st->records[first_tombstone].ip), "%s",
                 key);
        st->occupied[first_tombstone] = SHM_SLOT_OCCUPIED;
        st->count++;
        return 0;
    }

    time_t now = time(NULL);
    if (now <= 0)
        now = record->first_attempt;
    builtin_evict_oldest(st, now, SHM_DEFAULT_EXPIRE);
    for (size_t i = 0; i < st->capacity; i++) {
        size_t pos = (idx + i) % st->capacity;
        if (st->occupied[pos] != SHM_SLOT_OCCUPIED) {
            memcpy(&st->records[pos], record, sizeof(brute_force_record_t));
            st->records[pos].magic = BF_RECORD_MAGIC;
            snprintf(st->records[pos].ip, sizeof(st->records[pos].ip), "%s", key);
            st->occupied[pos] = SHM_SLOT_OCCUPIED;
            st->count++;
            return 0;
        }
    }
    return -1;
}

static int builtin_shm_update(const char *key, const brute_force_record_t *record)
{
    return builtin_store_update(builtin_store_for_key(key), key, record);
}

static int builtin_shm_atomic_ak_ring_inc(const char *key, time_t now, int window_secs,
                                          brute_force_record_t *out)
{
    if (!g_ak_ring || g_ak_groups == 0 || !key)
        return -1;
    uint32_t base = (shm_key_hash32(key) & (g_ak_groups - 1u)) * SHM_RING_WAYS;
    int exp_window = window_secs > 0 ? window_secs : SHM_DEFAULT_EXPIRE;
    brute_force_record_t *empty_slot = NULL;
    brute_force_record_t *expired_slot = NULL;
    brute_force_record_t *slot = NULL;
    int matched = 0;

    for (uint32_t w = 0; w < SHM_RING_WAYS; w++) {
        brute_force_record_t *rec = &g_ak_ring[base + w];
        if (rec->magic != BF_RECORD_MAGIC) {
            if (!empty_slot)
                empty_slot = rec;
            continue;
        }
        if (strncmp(rec->ip, key, sizeof(rec->ip)) == 0) {
            slot = rec;
            matched = 1;
            break;
        }
        int is_expired = 0;
        if (now > 0) {
            if (rec->last_update > 0)
                is_expired = (now >= rec->last_update);
            else
                is_expired = ((now - rec->first_attempt) >= (time_t)exp_window);
        }
        if (!expired_slot && is_expired)
            expired_slot = rec;
    }
    if (!slot)
        slot = empty_slot ? empty_slot : expired_slot;
    if (!slot)
        return -1; /* All 4 ways actively unexpired -> fail closed */

    if (!matched) {
        memset(slot, 0, sizeof(*slot));
        slot->magic = BF_RECORD_MAGIC;
        snprintf(slot->ip, sizeof(slot->ip), "%s", key);
        slot->attempt_count = 1;
        slot->first_attempt = now;
        slot->last_update = shm_ak_expiry_ts(now, window_secs);
    } else {
        int actively_blocked = (slot->blocked_until > 0 && now < slot->blocked_until);
        int within_window =
            (window_secs <= 0 || (slot->first_attempt > 0 && slot->first_attempt <= now &&
                                  (now - slot->first_attempt) < (time_t)window_secs));
        if (within_window || actively_blocked) {
            if (slot->attempt_count < INT_MAX)
                slot->attempt_count++;
        } else {
            slot->attempt_count = 1;
            slot->first_attempt = now;
            slot->blocked_until = 0;
            slot->last_update = shm_ak_expiry_ts(now, window_secs);
        }
    }
    if (out)
        memcpy(out, slot, sizeof(*out));
    return 0;
}

static int builtin_shm_atomic_window_increment(const char *key, time_t now, int window_secs,
                                               brute_force_record_t *out)
{
    if (shm_is_ak_key(key))
        return builtin_shm_atomic_ak_ring_inc(key, now, window_secs, out);
    shm_store_t *st = builtin_store_for_key(key);
    if (!st || !key)
        return -1;

    brute_force_record_t *rec = builtin_store_get(st, key);
    if (rec) {
        int actively_blocked = (rec->blocked_until > 0 && now < rec->blocked_until);
        int within_window =
            (window_secs <= 0 || (rec->first_attempt > 0 && rec->first_attempt <= now &&
                                  (now - rec->first_attempt) < (time_t)window_secs));
        if (within_window || actively_blocked) {
            if (rec->attempt_count < INT_MAX)
                rec->attempt_count++;
        } else {
            rec->attempt_count = 1;
            rec->first_attempt = now;
            rec->blocked_until = 0;
        }
        if (out)
            memcpy(out, rec, sizeof(*out));
        return 0;
    }

    if (st->count >= st->capacity)
        builtin_evict_oldest(st, now, window_secs);

    brute_force_record_t new_rec;
    memset(&new_rec, 0, sizeof(new_rec));
    new_rec.magic = BF_RECORD_MAGIC;
    snprintf(new_rec.ip, sizeof(new_rec.ip), "%s", key);
    new_rec.attempt_count = 1;
    new_rec.first_attempt = now;
    if (builtin_store_update(st, key, &new_rec) != 0)
        return -1;
    if (out)
        memcpy(out, &new_rec, sizeof(*out));
    return 0;
}

static int builtin_shm_set_blocked_until(const char *key, time_t blocked_until)
{
    brute_force_record_t *rec = builtin_shm_get(key);
    if (!rec)
        return -1;
    if (blocked_until > rec->blocked_until)
        rec->blocked_until = blocked_until;
    return 0;
}

static int builtin_shm_get_or_create(const char *key, time_t now, brute_force_record_t *out)
{
    shm_store_t *st = builtin_store_for_key(key);
    if (!st || !key)
        return -1;
    brute_force_record_t *rec = builtin_store_get(st, key);
    if (rec) {
        if (out)
            memcpy(out, rec, sizeof(*out));
        return 0;
    }
    if (st->count >= st->capacity)
        builtin_evict_oldest(st, now, SHM_DEFAULT_EXPIRE);
    brute_force_record_t nr;
    memset(&nr, 0, sizeof(nr));
    nr.magic = BF_RECORD_MAGIC;
    snprintf(nr.ip, sizeof(nr.ip), "%s", key);
    nr.first_attempt = now;
    nr.last_update = now;
    if (builtin_store_update(st, key, &nr) != 0)
        return -1;
    if (out)
        memcpy(out, &nr, sizeof(*out));
    return 0;
}

static int builtin_shm_atomic_inflight_add(const char *key, int delta, brute_force_record_t *out)
{
    shm_store_t *st = builtin_store_for_key(key);
    if (!st || !key)
        return -1;

    time_t now = time(NULL);
    brute_force_record_t *rec = builtin_store_get(st, key);
    if (delta < 0) {
        if (!rec)
            return 0;
        int64_t next = (int64_t)rec->inflight + (int64_t)delta;
        rec->inflight = (next < 0) ? 0 : (int32_t)next;
        rec->last_update = now;
        if (out)
            memcpy(out, rec, sizeof(*out));
        return 0;
    }
    if (rec) {
        if (rec->last_update > 0 &&
            (rec->last_update > now || (now - rec->last_update) > SHM_INFLIGHT_STALE_SECS))
            rec->inflight = 0;
        int64_t next = (int64_t)rec->inflight + (int64_t)delta;
        if (next < 0)
            next = 0;
        if (next > INT32_MAX)
            next = INT32_MAX;
        rec->inflight = (int32_t)next;
        rec->last_update = now;
        if (out)
            memcpy(out, rec, sizeof(*out));
        return 0;
    }
    if (st->count >= st->capacity)
        builtin_evict_oldest(st, now, SHM_DEFAULT_EXPIRE);
    brute_force_record_t nr;
    memset(&nr, 0, sizeof(nr));
    nr.magic = BF_RECORD_MAGIC;
    snprintf(nr.ip, sizeof(nr.ip), "%s", key);
    nr.first_attempt = now;
    nr.inflight = (delta > 0) ? (int32_t)delta : 0;
    nr.last_update = now;
    if (builtin_store_update(st, key, &nr) != 0)
        return -1;
    if (out)
        memcpy(out, &nr, sizeof(*out));
    return 0;
}

static int builtin_shm_atomic_http_fail_inc(const char *key, time_t now, int window_secs,
                                            brute_force_record_t *out)
{
    shm_store_t *st = builtin_store_for_key(key);
    if (!st || !key)
        return -1;
    brute_force_record_t *rec = builtin_store_get(st, key);
    if (rec) {
        int within =
            (window_secs <= 0 || (rec->http_fail_start > 0 && rec->http_fail_start <= now &&
                                  (now - rec->http_fail_start) < (time_t)window_secs));
        if (within) {
            if (rec->http_fails < INT32_MAX)
                rec->http_fails++;
        } else {
            rec->http_fails = 1;
            rec->http_fail_start = now;
        }
        if (out)
            memcpy(out, rec, sizeof(*out));
        return 0;
    }
    if (st->count >= st->capacity)
        builtin_evict_oldest(st, now, window_secs);
    brute_force_record_t nr;
    memset(&nr, 0, sizeof(nr));
    nr.magic = BF_RECORD_MAGIC;
    snprintf(nr.ip, sizeof(nr.ip), "%s", key);
    nr.first_attempt = now;
    nr.http_fails = 1;
    nr.http_fail_start = now;
    if (builtin_store_update(st, key, &nr) != 0)
        return -1;
    if (out)
        memcpy(out, &nr, sizeof(*out));
    return 0;
}

static int builtin_shm_atomic_robot_hit(const char *key, time_t now, int window_secs, int limit,
                                        brute_force_record_t *out)
{
    if (limit <= 0)
        return 0;
    shm_store_t *st = builtin_store_for_key(key);
    if (!st || !key)
        return -1;
    brute_force_record_t *rec = builtin_store_get(st, key);
    if (rec) {
        int within = (window_secs <= 0 || (rec->robot_start > 0 && rec->robot_start <= now &&
                                           (now - rec->robot_start) < (time_t)window_secs));
        if (within) {
            if (rec->robot_hits < INT32_MAX)
                rec->robot_hits++;
        } else {
            rec->robot_hits = 1;
            rec->robot_start = now;
        }
        if (out)
            memcpy(out, rec, sizeof(*out));
        return (rec->robot_hits <= limit) ? 1 : 0;
    }
    if (st->count >= st->capacity)
        builtin_evict_oldest(st, now, window_secs);
    brute_force_record_t nr;
    memset(&nr, 0, sizeof(nr));
    nr.magic = BF_RECORD_MAGIC;
    snprintf(nr.ip, sizeof(nr.ip), "%s", key);
    nr.first_attempt = now;
    nr.robot_hits = 1;
    nr.robot_start = now;
    if (builtin_store_update(st, key, &nr) != 0)
        return -1;
    if (out)
        memcpy(out, &nr, sizeof(*out));
    return (nr.robot_hits <= limit) ? 1 : 0;
}

static int builtin_shm_atomic_replay_insert_ring(brute_force_record_t *ring, uint32_t groups,
                                                 int is_altcha, const char *key, time_t now,
                                                 time_t expires)
{
    if (!ring || groups == 0 || !key)
        return -1;
    uint32_t base = (shm_key_hash32(key) & (groups - 1u)) * SHM_RING_WAYS;
    brute_force_record_t *reusable = NULL;
    for (uint32_t w = 0; w < SHM_RING_WAYS; w++) {
        brute_force_record_t *rec = &ring[base + w];
        if (rec->magic != BF_RECORD_MAGIC) {
            if (!reusable)
                reusable = rec;
            continue;
        }
        if (strncmp(rec->ip, key, sizeof(rec->ip)) == 0) {
            if (rec->blocked_until > now)
                return 1; /* duplicate unexpired replay */
            reusable = rec;
            break;
        }
        if (rec->blocked_until <= now && !reusable)
            reusable = rec;
    }
    if (!reusable) {
        if (is_altcha)
            LHT_METRICS_INC(altcha_table_saturated_total);
        return -1; /* fail-closed: all 4 ways unexpired */
    }
    memset(reusable, 0, sizeof(*reusable));
    reusable->magic = BF_RECORD_MAGIC;
    snprintf(reusable->ip, sizeof(reusable->ip), "%s", key);
    reusable->first_attempt = now;
    reusable->blocked_until = expires;
    return 0;
}

static int builtin_shm_atomic_replay_insert(const char *key, time_t now, time_t expires)
{
    return builtin_shm_atomic_replay_insert_ring(g_al_ring, g_al_groups, 1, key, now, expires);
}

static int builtin_shm_atomic_vb_replay_insert(const char *key, time_t now, time_t expires)
{
    return builtin_shm_atomic_replay_insert_ring(g_vb_ring, g_vb_groups, 0, key, now, expires);
}

static int builtin_shm_atomic_clear_challenge_state(const char *key)
{
    brute_force_record_t *rec = builtin_shm_get(key);
    if (!rec)
        return 0;
    rec->attempt_count = 0;
    rec->first_attempt = 0;
    rec->blocked_until = 0;
    rec->http_fails = 0;
    rec->http_fail_start = 0;
    return 0;
}

/* ================================================================== */
/*  Public API — dispatches to native or built-in                      */
/* ================================================================== */

int shm_init(const char *shm_path, size_t max_records)
{
    (void)shm_path;
    if (max_records == 0)
        return -1;

    shm_destroy();
    ols_native_api_init();
    if (ols_native_shm_available()) {
        if (native_shm_init(max_records) == 0) {
            g_use_native_shm = 1;
            return 0;
        }
    }
    g_use_native_shm = 0;
    return builtin_shm_init(max_records);
}

int shm_is_native(void)
{
    return g_use_native_shm;
}

static int g_force_require_native_for_test = 0;

void shm_set_force_require_native_for_test(int require_native)
{
    g_force_require_native_for_test = require_native ? 1 : 0;
}

static int shm_cross_worker_required_but_missing(void)
{
#ifdef HTACCESS_UNIT_TEST
    return g_force_require_native_for_test && !g_use_native_shm;
#else
    return !g_use_native_shm;
#endif
}

brute_force_record_t *shm_get_record(const char *ip)
{
    if (g_use_native_shm)
        return native_shm_get(ip);
    return builtin_shm_get(ip);
}

int shm_lookup_record(const char *ip, brute_force_record_t *out)
{
    if (!ip || !out)
        return -1;
    if (shm_cross_worker_required_but_missing())
        return -1;
    if (g_use_native_shm)
        return native_shm_lookup(ip, out);

    shm_table_id_t tid = table_id_for_key(ip);
    if (tid == SHM_TBL_AL || tid == SHM_TBL_VB || tid == SHM_TBL_AK) {
        brute_force_record_t *ring = (tid == SHM_TBL_VB)   ? g_vb_ring
                                     : (tid == SHM_TBL_AK) ? g_ak_ring
                                                           : g_al_ring;
        uint32_t groups = (tid == SHM_TBL_VB)   ? g_vb_groups
                          : (tid == SHM_TBL_AK) ? g_ak_groups
                                                : g_al_groups;
        if (!ring || groups == 0)
            return -1;
        brute_force_record_t *rec = builtin_shm_get(ip);
        if (!rec)
            return 0;
        memcpy(out, rec, sizeof(*out));
        return 1;
    }
    shm_store_t *st = builtin_store_for_key(ip);
    if (!st)
        return -1;
    brute_force_record_t *rec = builtin_store_get(st, ip);
    if (!rec)
        return 0;
    memcpy(out, rec, sizeof(*out));
    return 1;
}

int shm_update_record(const char *ip, const brute_force_record_t *record)
{
    if (g_use_native_shm)
        return native_shm_update(ip, record);
    return builtin_shm_update(ip, record);
}

int shm_atomic_increment(const char *ip, time_t now, brute_force_record_t *out)
{
    return shm_atomic_window_increment(ip, now, 0, out);
}

int shm_atomic_window_increment(const char *ip, time_t now, int window_secs,
                                brute_force_record_t *out)
{
    if (g_use_native_shm)
        return native_shm_atomic_window_increment(ip, now, window_secs, out);
    return builtin_shm_atomic_window_increment(ip, now, window_secs, out);
}

int shm_atomic_ak_window_increment(const char *key, time_t now, int window_secs,
                                   brute_force_record_t *out)
{
    /* EdgeApiKey rate limiting enforces cross-worker budgets: fail closed
     * (-1 -> HTTP 503) if native OLS SHM is unavailable in production. */
    if (!key || key[0] != 'k' || key[1] != ':')
        return -1;
    if (shm_cross_worker_required_but_missing())
        return -1;
    if (g_use_native_shm)
        return native_shm_atomic_window_increment(key, now, window_secs, out);
    return builtin_shm_atomic_window_increment(key, now, window_secs, out);
}

int shm_set_blocked_until(const char *ip, time_t blocked_until)
{
    if (g_use_native_shm)
        return native_shm_set_blocked_until(ip, blocked_until);
    return builtin_shm_set_blocked_until(ip, blocked_until);
}

int shm_get_or_create(const char *key, time_t now, brute_force_record_t *out)
{
    if (g_use_native_shm)
        return native_shm_get_or_create(key, now, out);
    return builtin_shm_get_or_create(key, now, out);
}

int shm_atomic_inflight_add(const char *key, int delta, brute_force_record_t *out)
{
    if (g_use_native_shm)
        return native_shm_atomic_inflight_add(key, delta, out);
    return builtin_shm_atomic_inflight_add(key, delta, out);
}

int shm_atomic_http_fail_inc(const char *key, time_t now, int window_secs,
                             brute_force_record_t *out)
{
    if (g_use_native_shm)
        return native_shm_atomic_http_fail_inc(key, now, window_secs, out);
    return builtin_shm_atomic_http_fail_inc(key, now, window_secs, out);
}

int shm_atomic_robot_hit(const char *key, time_t now, int window_secs, int limit,
                         brute_force_record_t *out)
{
    if (g_use_native_shm)
        return native_shm_atomic_robot_hit(key, now, window_secs, limit, out);
    return builtin_shm_atomic_robot_hit(key, now, window_secs, limit, out);
}

int shm_atomic_replay_insert(const char *key, time_t now, time_t expires)
{
    if (g_use_native_shm)
        return native_shm_atomic_replay_insert(key, now, expires);
    return builtin_shm_atomic_replay_insert(key, now, expires);
}

int shm_atomic_vb_replay_insert(const char *key, time_t now, time_t expires)
{
    /* VerifiedBotNonceReplay On guarantees host-wide cross-worker replay
     * protection: fail closed (-1 -> HTTP 500) if native OLS SHM is unavailable
     * in production rather than silently degrading to per-worker rings. */
    if (shm_cross_worker_required_but_missing())
        return -1;
    if (g_use_native_shm)
        return native_shm_atomic_vb_replay_insert(key, now, expires);
    return builtin_shm_atomic_vb_replay_insert(key, now, expires);
}

int shm_atomic_clear_challenge_state(const char *key)
{
    if (g_use_native_shm)
        return native_shm_atomic_clear_challenge_state(key);
    return builtin_shm_atomic_clear_challenge_state(key);
}

int shm_cleanup_expired(time_t now)
{
    if (g_use_native_shm)
        return 0;
    return builtin_shm_cleanup(now);
}

void shm_destroy(void)
{
    if (g_use_native_shm)
        native_shm_destroy();
    else
        builtin_shm_destroy();
    g_use_native_shm = 0;
}

LHT_INTERNAL int shm_get_esi_hmac_key(uint8_t out[32])
{
    if (!out)
        return -1;
    if (!g_shm_esi_key_ready) {
        shm_fill_random(g_shm_esi_key, sizeof(g_shm_esi_key));
        g_shm_esi_key_ready = 1;
    }
    memcpy(out, g_shm_esi_key, sizeof(g_shm_esi_key));
    return 0;
}

#ifdef HTACCESS_UNIT_TEST
uint64_t shm_hash_key_for_test(const char *key)
{
    return shm_key_hash64(key);
}

void shm_set_hash_seed_for_test(uint64_t k0, uint64_t k1)
{
    g_shm_seed_override = 1;
    g_shm_seed_override_k0 = k0;
    g_shm_seed_override_k1 = k1;
    g_shm_hash_k0 = k0;
    g_shm_hash_k1 = k1;
    g_shm_hash_seeded = 1;
}

void shm_clear_hash_seed_override_for_test(void)
{
    g_shm_seed_override = 0;
    g_shm_seed_override_k0 = 0;
    g_shm_seed_override_k1 = 0;
    g_shm_hash_seeded = 0;
}
#endif
