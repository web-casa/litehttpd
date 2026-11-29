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
            return 1;
        }
    }
    g_auth_cache.misses++;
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
 * Parse bcrypt cost from "$2a$NN$", "$2b$NN$", "$2x$NN$", or "$2y$NN$".
 * Returns cost (0..99) or -1 if `hash` is not a bcrypt hash.
 */
static int parse_bcrypt_cost(const char *hash)
{
    if (!hash)
        return -1;
    if (hash[0] != '$' || hash[1] != '2')
        return -1;
    if (hash[2] != 'a' && hash[2] != 'b' && hash[2] != 'x' && hash[2] != 'y')
        return -1;
    if (hash[3] != '$')
        return -1;
    if (hash[4] < '0' || hash[4] > '9' || hash[5] < '0' || hash[5] > '9' || hash[6] != '$')
        return -1;
    return (hash[4] - '0') * 10 + (hash[5] - '0');
}

/**
 * Parse explicit rounds from glibc SHA-256/512 crypt ("$5$rounds=N$..." or "$6$rounds=N$...").
 * Returns parsed rounds (>= 0, saturated at LONG_MAX) or -1 if no explicit rounds= prefix.
 */
static long parse_shacrypt_rounds(const char *hash)
{
    if (!hash)
        return -1;
    if (!(strncmp(hash, "$5$rounds=", 10) == 0 || strncmp(hash, "$6$rounds=", 10) == 0))
        return -1;
    const char *p = hash + 10;
    if (*p < '0' || *p > '9')
        return -1;
    long v = 0;
    while (*p >= '0' && *p <= '9') {
        if (v > (LONG_MAX - 9) / 10) {
            v = LONG_MAX;
        } else {
            v = v * 10 + (*p - '0');
        }
        p++;
    }
    if (*p != '$')
        return -1;
    return v;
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

/* Base64 decode table */
static const unsigned char b64_table[256] = {
    ['A'] = 0,  ['B'] = 1,  ['C'] = 2,  ['D'] = 3,  ['E'] = 4,  ['F'] = 5,  ['G'] = 6,  ['H'] = 7,
    ['I'] = 8,  ['J'] = 9,  ['K'] = 10, ['L'] = 11, ['M'] = 12, ['N'] = 13, ['O'] = 14, ['P'] = 15,
    ['Q'] = 16, ['R'] = 17, ['S'] = 18, ['T'] = 19, ['U'] = 20, ['V'] = 21, ['W'] = 22, ['X'] = 23,
    ['Y'] = 24, ['Z'] = 25, ['a'] = 26, ['b'] = 27, ['c'] = 28, ['d'] = 29, ['e'] = 30, ['f'] = 31,
    ['g'] = 32, ['h'] = 33, ['i'] = 34, ['j'] = 35, ['k'] = 36, ['l'] = 37, ['m'] = 38, ['n'] = 39,
    ['o'] = 40, ['p'] = 41, ['q'] = 42, ['r'] = 43, ['s'] = 44, ['t'] = 45, ['u'] = 46, ['v'] = 47,
    ['w'] = 48, ['x'] = 49, ['y'] = 50, ['z'] = 51, ['0'] = 52, ['1'] = 53, ['2'] = 54, ['3'] = 55,
    ['4'] = 56, ['5'] = 57, ['6'] = 58, ['7'] = 59, ['8'] = 60, ['9'] = 61, ['+'] = 62, ['/'] = 63,
};

/**
 * Simple base64 decode. Returns decoded length, or -1 on error.
 */
/* Validate that a character is valid base64 */
static int is_b64_char(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' ||
           c == '/' || c == '=';
}

static int base64_decode(const char *in, size_t in_len, unsigned char *out, size_t out_cap)
{
    size_t i, j = 0;
    unsigned char buf[4];
    int pad;

    if (in_len == 0 || (in_len % 4) != 0)
        return -1;

    for (i = 0; i < in_len; i += 4) {
        int k;
        pad = 0;
        int seen_pad = 0;
        memset(buf, 0, sizeof(buf));
        for (k = 0; k < 4; k++) {
            unsigned char c = (unsigned char)in[i + k];
            if (!is_b64_char(c))
                return -1; /* reject invalid characters */
            if (c == '=') {
                /* Padding only allowed at the end of the final quantum, max 2 */
                if (i + 4 < in_len || k < 2)
                    return -1;
                seen_pad = 1;
                pad++;
                buf[k] = 0;
            } else {
                if (seen_pad)
                    return -1; /* non-pad char after '=' */
                buf[k] = b64_table[c];
            }
        }
        if (pad > 2)
            return -1;
        size_t emit = (size_t)(3 - pad);
        if (j + emit > out_cap)
            return -1;
        out[j++] = (buf[0] << 2) | (buf[1] >> 4);
        if (pad < 2)
            out[j++] = (buf[1] << 4) | (buf[2] >> 2);
        if (pad < 1)
            out[j++] = (buf[2] << 6) | buf[3];
    }
    return (int)j;
}

/* ================================================================== */
/*  Self-contained RFC 1321 MD5 (for $apr1$) & FIPS 180-4 SHA-1 ({SHA}) */
/* ================================================================== */

static int ct_streq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la != lb)
        return 0;
    volatile unsigned char diff = 0;
    for (size_t i = 0; i < la; i++)
        diff |= (unsigned char)a[i] ^ (unsigned char)b[i];
    return (diff == 0) ? 1 : 0;
}

typedef struct {
    uint32_t state[4];
    uint64_t count;
    uint8_t buf[64];
} md5_ctx_t;

static void md5_transform(uint32_t st[4], const uint8_t block[64])
{
    static const uint32_t k[64] = {
        0xd76aa478U, 0xe8c7b756U, 0x242070dbU, 0xc1bdceeeU, 0xf57c0fafU, 0x4787c62aU, 0xa8304613U,
        0xfd469501U, 0x698098d8U, 0x8b44f7afU, 0xffff5bb1U, 0x895cd7beU, 0x6b901122U, 0xfd987193U,
        0xa679438eU, 0x49b40821U, 0xf61e2562U, 0xc040b340U, 0x265e5a51U, 0xe9b6c7aaU, 0xd62f105dU,
        0x02441453U, 0xd8a1e681U, 0xe7d3fbc8U, 0x21e1cde6U, 0xc33707d6U, 0xf4d50d87U, 0x455a14edU,
        0xa9e3e905U, 0xfcefa3f8U, 0x676f02d9U, 0x8d2a4c8aU, 0xfffa3942U, 0x8771f681U, 0x6d9d6122U,
        0xfde5380cU, 0xa4beea44U, 0x4bdecfa9U, 0xf6bb4b60U, 0xbebfbc70U, 0x289b7ec6U, 0xeaa127faU,
        0xd4ef3085U, 0x04881d05U, 0xd9d4d039U, 0xe6db99e5U, 0x1fa27cf8U, 0xc4ac5665U, 0xf4292244U,
        0x432aff97U, 0xab9423a7U, 0xfc93a039U, 0x655b59c3U, 0x8f0ccc92U, 0xffeff47dU, 0x85845dd1U,
        0x6fa87e4fU, 0xfe2ce6e0U, 0xa3014314U, 0x4e0811a1U, 0xf7537e82U, 0xbd3af235U, 0x2ad7d2bbU,
        0xeb86d391U};
    static const uint8_t s[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
                                  5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20,
                                  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                                  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};
    uint32_t m[16];
    for (int i = 0; i < 16; i++) {
        m[i] = (uint32_t)block[i * 4] | ((uint32_t)block[i * 4 + 1] << 8) |
               ((uint32_t)block[i * 4 + 2] << 16) | ((uint32_t)block[i * 4 + 3] << 24);
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    for (int i = 0; i < 64; i++) {
        uint32_t f, g;
        if (i < 16) {
            f = (b & c) | ((~b) & d);
            g = (uint32_t)i;
        } else if (i < 32) {
            f = (d & b) | ((~d) & c);
            g = (uint32_t)((5 * i + 1) & 15);
        } else if (i < 48) {
            f = b ^ c ^ d;
            g = (uint32_t)((3 * i + 5) & 15);
        } else {
            f = c ^ (b | (~d));
            g = (uint32_t)((7 * i) & 15);
        }
        uint32_t tmp = d;
        d = c;
        c = b;
        uint32_t x = a + f + k[i] + m[g];
        b = b + ((x << s[i]) | (x >> (32 - s[i])));
        a = tmp;
    }
    st[0] += a;
    st[1] += b;
    st[2] += c;
    st[3] += d;
}

static void md5_init(md5_ctx_t *ctx)
{
    ctx->state[0] = 0x67452301U;
    ctx->state[1] = 0xefcdab89U;
    ctx->state[2] = 0x98badcfeU;
    ctx->state[3] = 0x10325476U;
    ctx->count = 0;
}

static void md5_update(md5_ctx_t *ctx, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    size_t idx = (size_t)(ctx->count & 63U);
    ctx->count += len;
    if (idx > 0 && idx + len >= 64) {
        size_t take = 64 - idx;
        memcpy(ctx->buf + idx, p, take);
        md5_transform(ctx->state, ctx->buf);
        p += take;
        len -= take;
        idx = 0;
    }
    while (len >= 64) {
        md5_transform(ctx->state, p);
        p += 64;
        len -= 64;
    }
    if (len > 0)
        memcpy(ctx->buf + idx, p, len);
}

static void md5_final(md5_ctx_t *ctx, uint8_t digest[16])
{
    uint64_t bit_len = ctx->count << 3;
    uint8_t pad = 0x80;
    md5_update(ctx, &pad, 1);
    uint8_t zero = 0;
    while ((ctx->count & 63U) != 56U)
        md5_update(ctx, &zero, 1);
    uint8_t len_le[8];
    for (int i = 0; i < 8; i++)
        len_le[i] = (uint8_t)((bit_len >> (8 * i)) & 0xffU);
    md5_update(ctx, len_le, 8);
    for (int i = 0; i < 4; i++) {
        digest[i * 4] = (uint8_t)(ctx->state[i] & 0xffU);
        digest[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 8) & 0xffU);
        digest[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 16) & 0xffU);
        digest[i * 4 + 3] = (uint8_t)((ctx->state[i] >> 24) & 0xffU);
    }
}

static void apr1_to64(char *out, uint32_t v, int n)
{
    static const char itoa64[] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    while (--n >= 0) {
        *out++ = itoa64[v & 0x3fU];
        v >>= 6;
    }
}

static int htpasswd_check_apr1(const char *hash, const char *password)
{
    /* Format: $apr1$<salt(1..8)>$<22-char-hash> */
    if (strncmp(hash, "$apr1$", 6) != 0)
        return -1;
    const char *salt = hash + 6;
    const char *dollar = strchr(salt, '$');
    if (!dollar)
        return 0;
    size_t salt_len = (size_t)(dollar - salt);
    if (salt_len == 0 || salt_len > 8)
        return 0;
    const char *expected = dollar + 1;
    if (strlen(expected) != 22)
        return 0;

    size_t pw_len = strlen(password);
    md5_ctx_t ctx, ctx1;
    uint8_t final[16];

    md5_init(&ctx);
    md5_update(&ctx, password, pw_len);
    md5_update(&ctx, "$apr1$", 6);
    md5_update(&ctx, salt, salt_len);

    md5_init(&ctx1);
    md5_update(&ctx1, password, pw_len);
    md5_update(&ctx1, salt, salt_len);
    md5_update(&ctx1, password, pw_len);
    md5_final(&ctx1, final);

    for (size_t pl = pw_len; pl > 0; pl = (pl > 16) ? pl - 16 : 0)
        md5_update(&ctx, final, pl > 16 ? 16 : pl);

    for (size_t i = pw_len; i != 0; i >>= 1) {
        uint8_t b = (i & 1U) ? 0U : (uint8_t)password[0];
        md5_update(&ctx, &b, 1);
    }
    md5_final(&ctx, final);

    for (int i = 0; i < 1000; i++) {
        md5_init(&ctx1);
        if (i & 1)
            md5_update(&ctx1, password, pw_len);
        else
            md5_update(&ctx1, final, 16);
        if (i % 3)
            md5_update(&ctx1, salt, salt_len);
        if (i % 7)
            md5_update(&ctx1, password, pw_len);
        if (i & 1)
            md5_update(&ctx1, final, 16);
        else
            md5_update(&ctx1, password, pw_len);
        md5_final(&ctx1, final);
    }

    char encoded[23];
    apr1_to64(encoded + 0, ((uint32_t) final[0] << 16) | ((uint32_t) final[6] << 8) | final[12], 4);
    apr1_to64(encoded + 4, ((uint32_t) final[1] << 16) | ((uint32_t) final[7] << 8) | final[13], 4);
    apr1_to64(encoded + 8, ((uint32_t) final[2] << 16) | ((uint32_t) final[8] << 8) | final[14], 4);
    apr1_to64(encoded + 12, ((uint32_t) final[3] << 16) | ((uint32_t) final[9] << 8) | final[15],
              4);
    apr1_to64(encoded + 16, ((uint32_t) final[4] << 16) | ((uint32_t) final[10] << 8) | final[5],
              4);
    apr1_to64(encoded + 20, (uint32_t) final[11], 2);
    encoded[22] = '\0';

    return ct_streq(encoded, expected);
}

static void sha1_compute(const uint8_t *data, size_t len, uint8_t out[20])
{
    uint32_t h[5] = {0x67452301U, 0xefcdab89U, 0x98badcfeU, 0x10325476U, 0xc3d2e1f0U};
    uint64_t bit_len = (uint64_t)len << 3;
    /* Total padded length is a multiple of 64 with >= 9 trailing bytes (0x80 + 8B len) */
    size_t padded_len = ((len + 9 + 63) / 64) * 64;
    size_t nblocks = padded_len / 64;

    for (size_t blk = 0; blk < nblocks; blk++) {
        uint8_t block[64];
        memset(block, 0, sizeof(block));
        size_t base = blk * 64;
        for (size_t j = 0; j < 64; j++) {
            size_t pos = base + j;
            if (pos < len)
                block[j] = data[pos];
            else if (pos == len)
                block[j] = 0x80U;
        }
        if (blk == nblocks - 1) {
            for (int j = 0; j < 8; j++)
                block[56 + j] = (uint8_t)((bit_len >> (56 - 8 * j)) & 0xffU);
        }

        uint32_t w[80];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
                   ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
        }
        for (int i = 16; i < 80; i++) {
            uint32_t x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
            w[i] = (x << 1) | (x >> 31);
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20) {
                f = (b & c) | ((~b) & d);
                k = 0x5a827999U;
            } else if (i < 40) {
                f = b ^ c ^ d;
                k = 0x6ed9eba1U;
            } else if (i < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8f1bbcdcU;
            } else {
                f = b ^ c ^ d;
                k = 0xca62c1d6U;
            }
            uint32_t temp = ((a << 5) | (a >> 27)) + f + e + k + w[i];
            e = d;
            d = c;
            c = (b << 30) | (b >> 2);
            b = a;
            a = temp;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
    }

    for (int i = 0; i < 5; i++) {
        out[i * 4] = (uint8_t)((h[i] >> 24) & 0xffU);
        out[i * 4 + 1] = (uint8_t)((h[i] >> 16) & 0xffU);
        out[i * 4 + 2] = (uint8_t)((h[i] >> 8) & 0xffU);
        out[i * 4 + 3] = (uint8_t)(h[i] & 0xffU);
    }
}

static int htpasswd_check_sha1(const char *hash, const char *password)
{
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (strncmp(hash, "{SHA}", 5) != 0)
        return -1;
    uint8_t digest[20];
    sha1_compute((const uint8_t *)password, strlen(password), digest);

    char encoded[29];
    size_t out_i = 0;
    for (size_t i = 0; i < 20; i += 3) {
        uint32_t v = ((uint32_t)digest[i] << 16) |
                     ((i + 1 < 20 ? (uint32_t)digest[i + 1] : 0U) << 8) |
                     (i + 2 < 20 ? (uint32_t)digest[i + 2] : 0U);
        encoded[out_i++] = b64[(v >> 18) & 0x3fU];
        encoded[out_i++] = b64[(v >> 12) & 0x3fU];
        encoded[out_i++] = (i + 1 < 20) ? b64[(v >> 6) & 0x3fU] : '=';
        encoded[out_i++] = (i + 2 < 20) ? b64[v & 0x3fU] : '=';
    }
    encoded[out_i] = '\0';
    return ct_streq(encoded, hash + 5);
}

int htpasswd_check(const char *hash, const char *password)
{
    if (!hash || !password)
        return -1;

    /* Apache APR1-MD5 ($apr1$...) — not supported by glibc crypt_r */
    if (strncmp(hash, "$apr1$", 6) == 0)
        return htpasswd_check_apr1(hash, password);

    /* Apache SHA-1 ({SHA}...) — not supported by glibc crypt_r */
    if (strncmp(hash, "{SHA}", 5) == 0)
        return htpasswd_check_sha1(hash, password);

    /* Guard single-threaded OLS workers against high-cost bcrypt & SHA-crypt CPU DoS. */
    int bcost = parse_bcrypt_cost(hash);
    if (bcost >= 0 && bcost > auth_get_max_bcrypt_cost())
        return -1;
    long srounds = parse_shacrypt_rounds(hash);
    if (srounds > AUTH_SHA_CRYPT_ROUNDS_MAX)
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
static FILE *open_confined_htpasswd(lsi_session_t *session, const char *path, struct stat *out_st)
{
    if (!path || !path[0] || path[0] != '/' || strstr(path, ".."))
        return NULL;

    int dr_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &dr_len);
    char real_auth[PATH_MAX];
    char real_root[PATH_MAX];
    if (!doc_root || dr_len <= 0 || !realpath(path, real_auth) || !realpath(doc_root, real_root))
        return NULL;

    size_t rr_len = strlen(real_root);
    while (rr_len > 1 && real_root[rr_len - 1] == '/')
        real_root[--rr_len] = '\0';
    if (strncmp(real_auth, real_root, rr_len) != 0 ||
        (real_auth[rr_len] != '\0' && real_auth[rr_len] != '/'))
        return NULL;

    /* O_NONBLOCK avoids hanging the single-threaded worker if real_auth is a
     * FIFO/device (including a post-realpath swap); cleared after S_ISREG.
     * Note: does not protect against hung NFS/FUSE mounts or all parent-dir
     * TOCTOU (engine-level openat2/restrained handles the latter). */
    int fd = open(real_auth, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return NULL;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return NULL;
    }

    int fl = fcntl(fd, F_GETFL);
    if (fl < 0 || fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) != 0) {
        close(fd);
        return NULL;
    }

    /* TOCTOU defence: O_NOFOLLOW only guards the final component. An attacker
     * who controls the docroot could swap an *intermediate* directory for a
     * symlink between realpath() and open(), making the opened file escape the
     * docroot. Re-resolve the path actually opened (via /proc/self/fd) and
     * re-confirm it is still beneath the document root. */
    {
        char fdlink[64];
        char opened[PATH_MAX];
        snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", fd);
        ssize_t rl = readlink(fdlink, opened, sizeof(opened) - 1);
        if (rl < 0) {
            close(fd);
            return NULL;
        }
        opened[rl] = '\0';
        if (strncmp(opened, real_root, rr_len) != 0 ||
            (opened[rr_len] != '\0' && opened[rr_len] != '/')) {
            lsi_log(session, LSI_LOG_ERROR,
                    "[htaccess] AuthUserFile resolved outside document root "
                    "after open ('%s') — rejected",
                    opened);
            close(fd);
            return NULL;
        }
    }

    if (st.st_mode & 0004)
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] AuthUserFile '%s' is world-readable (mode %o), "
                "consider restricting permissions",
                real_auth, (unsigned)(st.st_mode & 0777));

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
 * Parse "Basic <base64>" from Authorization header.
 * Returns 1 on success, fills user/pass (caller frees).
 */
static int parse_basic_auth(const char *auth_header, int auth_len, char **out_user, char **out_pass)
{
    if (!auth_header || auth_len < 7)
        return 0;

    /* Must start with "Basic " */
    if (strncasecmp(auth_header, "Basic ", 6) != 0)
        return 0;

    const char *b64 = auth_header + 6;
    size_t b64_len = (size_t)(auth_len - 6);

    /* Reject excessively long credentials */
    if (b64_len > MAX_AUTH_B64_LEN)
        return 0;

    /* Dynamically allocate decode buffer based on input size */
    size_t decode_cap = (b64_len / 4) * 3 + 4;
    unsigned char *decoded = malloc(decode_cap);
    if (!decoded)
        return 0;

    int dec_len = base64_decode(b64, b64_len, decoded, decode_cap - 1);
    if (dec_len <= 0) {
        secure_zero(decoded, decode_cap);
        free(decoded);
        return 0;
    }
    decoded[dec_len] = '\0';

    /* Split on ':' */
    char *colon = strchr((char *)decoded, ':');
    if (!colon) {
        secure_zero(decoded, decode_cap);
        free(decoded);
        return 0;
    }

    *colon = '\0';
    *out_user = strdup((char *)decoded);
    *out_pass = strdup(colon + 1);
    secure_zero(decoded, decode_cap);
    free(decoded);
    if (!*out_user || !*out_pass) {
        free(*out_user);
        if (*out_pass) {
            secure_zero(*out_pass, strlen(*out_pass));
            free(*out_pass);
        }
        *out_user = NULL;
        *out_pass = NULL;
        return 0;
    }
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
