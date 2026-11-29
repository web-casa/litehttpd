/**
 * htaccess_exec_botchallenge.c — self-hosted JS PoW bot challenge.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "htaccess_exec_botchallenge.h"
#include "htaccess_botcrypto.h"
#include "htaccess_cidr.h"
#include "htaccess_exec_altcha.h"
#include "htaccess_expr.h"
#include "htaccess_firewall_client.h"
#include "htaccess_metrics.h"
#include "htaccess_regex.h"
#include "htaccess_req_ctx.h"
#include "htaccess_shm.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* ── CSPRNG & shared secret ──────────────────────────────────────── */

static uint8_t g_secret[32];
static int g_secret_loaded = 0;
static int g_secret_degraded = 0;
static char g_secret_path_cache[256] = {0};

static const char *bc_secret_path(void)
{
    const char *path = getenv("LITEHTTPD_BOT_SECRET");
    if (!path || !path[0])
        path = BC_SECRET_PATH;
    return path;
}

static int bc_random_bytes(uint8_t *out, size_t len)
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
        if (n < 0 && errno == ENOSYS)
            break;
        break;
    }
    if (got == len)
        return 0;
#endif
    int ur = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (ur < 0)
        return -1;
    while (got < len) {
        ssize_t n = read(ur, out + got, len - got);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        close(ur);
        return -1;
    }
    close(ur);
    return 0;
}

static gid_t bc_resolve_worker_gid(gid_t existing_gid)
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

static int bc_read_secret_at(int dirfd, const char *fname, uint8_t out[32])
{
    int fd = openat(dirfd, fname, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != 32) {
        close(fd);
        return -1;
    }
    size_t got = 0;
    while (got < 32) {
        ssize_t r = read(fd, out + got, 32 - got);
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR)
            continue;
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

static int bc_create_secret_atomic(int dirfd, const char *fname, int as_root, gid_t worker_gid,
                                   uint8_t out[32])
{
    uint8_t rnd[32];
    if (bc_random_bytes(rnd, sizeof(rnd)) != 0)
        return -1;

    char tmpname[96];
    int fd = -1;
    for (unsigned attempt = 0; attempt < 16; attempt++) {
        uint8_t tag[4];
        if (bc_random_bytes(tag, sizeof(tag)) != 0)
            return -1;
        snprintf(tmpname, sizeof(tmpname), ".botsecret.%ld.%02x%02x%02x%02x", (long)getpid(),
                 tag[0], tag[1], tag[2], tag[3]);
        fd = openat(dirfd, tmpname, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0)
            break;
        if (errno != EEXIST)
            return -1;
    }
    if (fd < 0)
        return -1;

    size_t written = 0;
    while (written < sizeof(rnd)) {
        ssize_t w = write(fd, rnd + written, sizeof(rnd) - written);
        if (w > 0) {
            written += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR)
            continue;
        close(fd);
        unlinkat(dirfd, tmpname, 0);
        return -1;
    }

    if (as_root) {
        if (fchown(fd, 0, worker_gid) != 0) {
            close(fd);
            unlinkat(dirfd, tmpname, 0);
            return -1;
        }
        if (fchmod(fd, worker_gid != 0 ? 0640 : 0600) != 0) {
            close(fd);
            unlinkat(dirfd, tmpname, 0);
            return -1;
        }
    } else {
        (void)fchmod(fd, 0600);
    }
    close(fd);

    /* Atomically publish without clobbering a concurrent creator. */
    if (linkat(dirfd, tmpname, dirfd, fname, 0) == 0) {
        unlinkat(dirfd, tmpname, 0);
        memcpy(out, rnd, sizeof(rnd));
        return 0;
    }
    int saved_err = errno;
    unlinkat(dirfd, tmpname, 0);
    if (saved_err == EEXIST)
        return bc_read_secret_at(dirfd, fname, out);
    return -1;
}

static int bc_split_path(const char *path, char *dir_out, size_t dir_sz, const char **fname_out)
{
    if (!path || !path[0])
        return -1;
    const char *slash = strrchr(path, '/');
    if (!slash || slash == path || !slash[1])
        return -1;
    size_t dlen = (size_t)(slash - path);
    if (dlen >= dir_sz)
        return -1;
    memcpy(dir_out, path, dlen);
    dir_out[dlen] = '\0';
    *fname_out = slash + 1;
    return 0;
}

static void bc_activate_ephemeral_secret(void)
{
    if (bc_random_bytes(g_secret, sizeof(g_secret)) != 0) {
        /* Last-resort kernel-unavailable fallback: mix high-res clock + stack
         * ASLR + pid through SHA-256 so the key is still non-empty and
         * unguessable compared to an empty key. */
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uintptr_t addr = (uintptr_t)&ts ^ (uintptr_t)g_secret;
        uint8_t seed[64];
        int n = snprintf((char *)seed, sizeof(seed), "%ld:%ld:%ld:%lx", (long)ts.tv_sec,
                         (long)ts.tv_nsec, (long)getpid(), (unsigned long)addr);
        size_t slen = (n > 0 && (size_t)n < sizeof(seed)) ? (size_t)n : sizeof(seed) - 1;
        bc_sha256(seed, slen, g_secret);
    }
    g_secret_loaded = 1;
    g_secret_degraded = 1;
}

static int bc_is_dedicated_runtime_dir(const char *dir)
{
    return dir && (strcmp(dir, "/run/litehttpd") == 0 || strcmp(dir, "/var/run/litehttpd") == 0);
}

static int bc_load_or_init_secret(int allow_root_provision)
{
    const char *path = bc_secret_path();
    if (g_secret_loaded && strcmp(g_secret_path_cache, path) == 0)
        return g_secret_degraded ? -1 : 0;

    g_secret_loaded = 0;
    g_secret_degraded = 0;
    snprintf(g_secret_path_cache, sizeof(g_secret_path_cache), "%s", path);

    char dir[256];
    const char *fname = NULL;
    if (bc_split_path(path, dir, sizeof(dir), &fname) != 0) {
        bc_activate_ephemeral_secret();
        return -1;
    }

    uid_t euid = geteuid();
    int is_root = (euid == 0);
    /* Only auto-create and chown/chmod the dedicated runtime dir; never
     * mutate ownership or permissions of an arbitrary parent directory if
     * LITEHTTPD_BOT_SECRET was misconfigured to e.g. /etc or /tmp. */
    int dedicated_dir = bc_is_dedicated_runtime_dir(dir);
    int root_manage_dir = (is_root && allow_root_provision && dedicated_dir);

    if (root_manage_dir) {
        struct stat lst;
        if (lstat(dir, &lst) != 0 && errno == ENOENT) {
            (void)mkdir(dir, 0750);
        }
    }

    int dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0 && !is_root && getenv("LITEHTTPD_BOT_SECRET") != NULL) {
        /* Allow non-root tests with an explicit LITEHTTPD_BOT_SECRET path to
         * create their own private temp dir. */
        (void)mkdir(dir, 0700);
        dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    }
    if (dirfd < 0) {
        bc_activate_ephemeral_secret();
        return -1;
    }

    struct stat dst;
    if (fstat(dirfd, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        close(dirfd);
        bc_activate_ephemeral_secret();
        return -1;
    }

    gid_t worker_gid = bc_resolve_worker_gid(dst.st_gid);
    if (root_manage_dir) {
        /* Enforce Scheme A1 on /run/litehttpd: root:<worker_group> 0750. */
        if (dst.st_uid != 0 || (dst.st_mode & 0027) != 0 ||
            (worker_gid != 0 && dst.st_gid != worker_gid)) {
            if (fchown(dirfd, 0, worker_gid) != 0 || fchmod(dirfd, 0750) != 0) {
                close(dirfd);
                bc_activate_ephemeral_secret();
                return -1;
            }
        }
    }

    /* Try reading an existing secret file (O_NOFOLLOW + S_ISREG + 32B). */
    if (bc_read_secret_at(dirfd, fname, g_secret) == 0) {
        if (root_manage_dir) {
            /* Tighten legacy 0600 nobody-owned secret to 0640 root:<grp>. */
            int fd = openat(dirfd, fname, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (fd >= 0) {
                struct stat fst;
                if (fstat(fd, &fst) == 0 && S_ISREG(fst.st_mode)) {
                    if (fst.st_uid != 0 || (fst.st_mode & 0027) != 0) {
                        (void)fchown(fd, 0, worker_gid);
                        (void)fchmod(fd, worker_gid != 0 ? 0640 : 0600);
                    }
                }
                close(fd);
            }
        }
        close(dirfd);
        g_secret_loaded = 1;
        g_secret_degraded = 0;
        return 0;
    }

    /* Missing secret: create atomically when permitted.
     * - As root on dedicated /run/litehttpd: directory is locked to 0750 root:<grp>.
     * - As root on custom LITEHTTPD_BOT_SECRET: only if directory is ALREADY
     *   root-owned and not group/other writable (never chown/chmod arbitrary dirs).
     * - As non-root: when directory is owned by our euid, or sticky temp dir
     *   with an explicit LITEHTTPD_BOT_SECRET override. */
    int explicit_env = (getenv("LITEHTTPD_BOT_SECRET") != NULL);
    int can_create = 0;
    if (is_root) {
        can_create =
            root_manage_dir || (explicit_env && dst.st_uid == 0 && (dst.st_mode & 0022) == 0);
    } else {
        can_create = (dst.st_uid == euid) || (explicit_env && (dst.st_mode & S_ISVTX) != 0);
    }
    if (can_create && bc_create_secret_atomic(dirfd, fname, is_root, worker_gid, g_secret) == 0) {
        close(dirfd);
        g_secret_loaded = 1;
        g_secret_degraded = 0;
        return 0;
    }

    close(dirfd);
    bc_activate_ephemeral_secret();
    return -1;
}

int bc_init_secret_master(void)
{
    return bc_load_or_init_secret(1);
}

static void bc_clear_tpl_cache(void);

void bc_reset_secret_cache(void)
{
    g_secret_loaded = 0;
    g_secret_degraded = 0;
    g_secret_path_cache[0] = '\0';
    bc_clear_tpl_cache();
}

int bc_secret_degraded(void)
{
    return g_secret_degraded;
}

const uint8_t *bc_secret(size_t *len)
{
    (void)bc_load_or_init_secret(0);
    /* g_secret is ALWAYS 32 CSPRNG bytes (either persisted or ephemeral),
     * never an empty key. */
    if (len)
        *len = sizeof(g_secret);
    return g_secret;
}

/* ── client-IP classing (/24 for v4, canonical /64 for v6) ───────── */

static int bc_is_v4_mapped(const uint8_t v6[16])
{
    static const uint8_t prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    return memcmp(v6, prefix, 12) == 0;
}

static void ip_class(const char *ip, char *out, size_t out_size)
{
    if (!ip || !ip[0]) {
        snprintf(out, out_size, "unknown");
        return;
    }

    struct in_addr v4;
    if (inet_pton(AF_INET, ip, &v4) == 1) {
        const uint8_t *b = (const uint8_t *)&v4.s_addr;
        snprintf(out, out_size, "%u.%u.%u", b[0], b[1], b[2]);
        return;
    }

    struct in6_addr v6;
    if (inet_pton(AF_INET6, ip, &v6) == 1) {
        if (bc_is_v4_mapped(v6.s6_addr)) {
            snprintf(out, out_size, "%u.%u.%u", v6.s6_addr[12], v6.s6_addr[13], v6.s6_addr[14]);
            return;
        }
        /* Canonical /64 hex prefix so compressed/expanded IPv6 spellings match */
        snprintf(out, out_size, "v6:%02x%02x:%02x%02x:%02x%02x:%02x%02x", v6.s6_addr[0],
                 v6.s6_addr[1], v6.s6_addr[2], v6.s6_addr[3], v6.s6_addr[4], v6.s6_addr[5],
                 v6.s6_addr[6], v6.s6_addr[7]);
        return;
    }

    snprintf(out, out_size, "%s", ip);
}

/* Normalize Host header: lowercase, strip optional :port (preserving [v6]). */
static void bc_normalize_host(const char *raw, int raw_len, char *out, size_t out_size)
{
    if (!out || out_size == 0)
        return;
    out[0] = '\0';
    if (!raw || raw_len <= 0)
        return;

    int len = raw_len;
    while (len > 0 && (raw[0] == ' ' || raw[0] == '\t')) {
        raw++;
        len--;
    }
    while (len > 0 && (raw[len - 1] == ' ' || raw[len - 1] == '\t'))
        len--;
    if (len <= 0)
        return;

    /* Strip :port */
    int end = len;
    if (raw[0] == '[') {
        const char *rb = (const char *)memchr(raw, ']', (size_t)len);
        if (rb)
            end = (int)(rb - raw) + 1;
    } else {
        const char *colon = (const char *)memchr(raw, ':', (size_t)len);
        if (colon)
            end = (int)(colon - raw);
    }

    size_t o = 0;
    for (int i = 0; i < end && o + 1 < out_size; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (c < 0x20 || c == '|' || c == '\r' || c == '\n')
            continue;
        out[o++] = (char)tolower(c);
    }
    out[o] = '\0';
}

/* ── dynamic context-bound PoW salt ──────────────────────────────── */

int bc_make_salt(const char *client_ip, const char *host, int difficulty, long bucket, char *out,
                 size_t out_size)
{
    if (!out || out_size < 18)
        return -1;
    char cls[64];
    ip_class(client_ip, cls, sizeof(cls));

    size_t slen = 0;
    const uint8_t *sec = bc_secret(&slen);
    char msg[320];
    int n =
        snprintf(msg, sizeof(msg), "salt1|%s|%s|%d|%ld", cls, host ? host : "", difficulty, bucket);
    if (n <= 0 || (size_t)n >= sizeof(msg))
        return -1;

    uint8_t mac[32];
    bc_hmac_sha256(sec, slen, (const uint8_t *)msg, (size_t)n, mac);

    out[0] = 's';
    for (int i = 0; i < 8; i++)
        sprintf(out + 1 + i * 2, "%02x", mac[i]);
    out[17] = '\0';
    return 17;
}

/* ── credential cookie ────────────────────────────────────────────── */

static void mac_for_scoped(const char *ip_class_str, const char *host, int difficulty, long exp,
                           uint8_t out[32])
{
    size_t slen = 0;
    const uint8_t *sec = bc_secret(&slen);
    char msg[320];
    int n = snprintf(msg, sizeof(msg), "lhc2|%s|%s|%d|%ld", ip_class_str, host ? host : "",
                     difficulty, exp);
    if (n <= 0)
        n = 0;
    else if ((size_t)n >= sizeof(msg))
        n = (int)sizeof(msg) - 1;
    bc_hmac_sha256(sec, slen, (const uint8_t *)msg, (size_t)n, out);
}

int bc_mint_cookie_scoped(const char *client_ip, const char *host, int difficulty, long ttl,
                          char *cookie_out, size_t out_size)
{
    long exp = (long)time(NULL) + ttl;
    char cls[64];
    ip_class(client_ip, cls, sizeof(cls));
    uint8_t mac[32];
    mac_for_scoped(cls, host, difficulty, exp, mac);
    char hex[65];
    for (int i = 0; i < 32; i++)
        sprintf(hex + i * 2, "%02x", mac[i]);
    return snprintf(cookie_out, out_size, "%ld|%s", exp, hex);
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F')
        return 10 + (c - 'A');
    return -1;
}

int bc_check_cookie_scoped(const char *client_ip, const char *host, int difficulty,
                           const char *cookie_value)
{
    if (!cookie_value)
        return -1;
    const char *bar = strchr(cookie_value, '|');
    if (!bar || bar == cookie_value)
        return -1;

    char *ep = NULL;
    errno = 0;
    long exp = strtol(cookie_value, &ep, 10);
    if (errno != 0 || ep != bar)
        return -1;
    if (exp < (long)time(NULL))
        return -1; /* expired */

    const char *hex = bar + 1;
    if (strlen(hex) != 64)
        return -1; /* exact 64 hex chars, no trailing garbage */

    uint8_t want[32];
    for (int i = 0; i < 32; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        want[i] = (uint8_t)((hi << 4) | lo);
    }

    char cls[64];
    ip_class(client_ip, cls, sizeof(cls));
    uint8_t mac[32];
    mac_for_scoped(cls, host, difficulty, exp, mac);

    /* constant-time compare over the FULL 32 bytes */
    if (!bc_cteq(mac, want, 32))
        return -1;
    return 0;
}

int bc_mint_cookie(const char *client_ip, long ttl, char *cookie_out, size_t out_size)
{
    return bc_mint_cookie_scoped(client_ip, "", BC_DEFAULT_DIFF, ttl, cookie_out, out_size);
}

int bc_check_cookie(const char *client_ip, const char *cookie_value)
{
    return bc_check_cookie_scoped(client_ip, "", BC_DEFAULT_DIFF, cookie_value);
}

/* ── effective client IP (trusted-proxy aware, IPv4 + IPv6) ──────── */

static int bc_looks_like_ip(const char *s)
{
    if (!s || !*s)
        return 0;
    struct in_addr v4;
    if (inet_pton(AF_INET, s, &v4) == 1)
        return 1;
    struct in6_addr v6;
    if (inet_pton(AF_INET6, s, &v6) == 1)
        return 1;
    return 0;
}

/* rightmost XFF token from an arbitrary-length slice (never truncates at 512B). */
static char *bc_xff_rightmost_slice(const char *xff, size_t xff_len)
{
    if (!xff || xff_len == 0)
        return NULL;
    const char *end = xff + xff_len;
    while (end > xff && (end[-1] == ' ' || end[-1] == '\t'))
        end--;
    const char *start = end;
    while (start > xff && start[-1] != ',')
        start--;
    while (start < end && (*start == ' ' || *start == '\t'))
        start++;
    if (start >= end || (size_t)(end - start) > 45)
        return NULL;
    char *ip = strndup(start, (size_t)(end - start));
    if (ip && !bc_looks_like_ip(ip)) {
        free(ip);
        return NULL;
    }
    return ip;
}

/* space/comma separated IPv4 & IPv6 CIDR list membership (with ::ffff: unwrap) */
static int bc_ip_in_cidrs(const char *ip, const char *list)
{
    if (!ip || !list)
        return 0;

    uint32_t v4_ip = 0;
    int have_v4 = (ip_parse(ip, &v4_ip) == 0);
    uint8_t v6_ip[16];
    int have_v6 = 0;
    if (!have_v4 && ip_parse_v6(ip, v6_ip) == 0) {
        have_v6 = 1;
        if (bc_is_v4_mapped(v6_ip)) {
            v4_ip = ((uint32_t)v6_ip[12] << 24) | ((uint32_t)v6_ip[13] << 16) |
                    ((uint32_t)v6_ip[14] << 8) | (uint32_t)v6_ip[15];
            have_v4 = 1;
        }
    }
    if (!have_v4 && !have_v6)
        return 0;

    char *copy = strdup(list);
    if (!copy)
        return 0;
    int hit = 0;
    char *sp = NULL;
    for (char *tok = strtok_r(copy, " ,\t", &sp); tok; tok = strtok_r(NULL, " ,\t", &sp)) {
        if (strchr(tok, ':')) {
            cidr_v6_t c6;
            if (have_v6 && cidr_v6_parse(tok, &c6) == 0 && cidr_v6_match(&c6, v6_ip)) {
                hit = 1;
                break;
            }
        } else {
            cidr_v4_t c4;
            if (have_v4 && cidr_parse(tok, &c4) == 0 && cidr_match(&c4, v4_ip)) {
                hit = 1;
                break;
            }
        }
    }
    free(copy);
    return hit;
}

static int bc_pick_effective_ip_slice(const char *peer_ip, const char *xff, size_t xff_len,
                                      const char *trusted_cidrs, char *out, size_t out_sz,
                                      int *peer_is_trusted_out)
{
    const char *chosen = peer_ip ? peer_ip : "unknown";
    int trusted = 0;
    if (trusted_cidrs && trusted_cidrs[0] && peer_ip && peer_ip[0] &&
        bc_ip_in_cidrs(peer_ip, trusted_cidrs)) {
        trusted = 1;
        if (xff && xff_len > 0) {
            char *xff_ip = bc_xff_rightmost_slice(xff, xff_len);
            if (xff_ip) {
                snprintf(out, out_sz, "%s", xff_ip);
                free(xff_ip);
                if (peer_is_trusted_out)
                    *peer_is_trusted_out = 1;
                return 0;
            }
        }
    }
    if (peer_is_trusted_out)
        *peer_is_trusted_out = trusted;
    snprintf(out, out_sz, "%s", chosen);
    return 0;
}

int bc_pick_effective_ip(const char *peer_ip, const char *xff, const char *trusted_cidrs, char *out,
                         size_t out_sz)
{
    return bc_pick_effective_ip_slice(peer_ip, xff, xff ? strlen(xff) : 0, trusted_cidrs, out,
                                      out_sz, NULL);
}

/* ── challenge page ──────────────────────────────────────────────── */

/* Escape a string for embedding inside a single-quoted JS string in
 * inline HTML: kills quote/backslash breakouts and </script> sequences. */
int bc_js_escape(const char *in, char *out, size_t out_sz)
{
    if (!in || !out || out_sz == 0)
        return -1;
    static const char hex[] = "0123456789ABCDEF";
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
        unsigned char c = *p;
        int safe = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                   c == '/' || c == '_' || c == '?' || c == '.' || c == '=' || c == '&' ||
                   c == '%' || c == '-' || c == '~';
        if (safe) {
            if (o + 1 >= out_sz)
                return -1;
            out[o++] = (char)c;
        } else {
            if (o + 4 >= out_sz)
                return -1;
            out[o++] = '\\';
            out[o++] = 'x';
            out[o++] = hex[c >> 4];
            out[o++] = hex[c & 0xF];
        }
    }
    out[o] = '\0';
    return (int)o;
}

int bc_build_challenge_page(char *buf, size_t buf_size, const char *uri, const char *salt,
                            int difficulty)
{
    if (!buf || buf_size == 0 || !uri || !salt)
        return -1;
    char euri[8192]; /* worst case: uribuf cap 2047 * \xHH(4) + NUL */
    if (bc_js_escape(uri, euri, sizeof(euri)) < 0)
        return -1;
    /* Math.imul is REQUIRED in JavaScript: plain 64-bit float multiplication
     * (h * 16777619) exceeds IEEE-754's 53-bit significand and loses low bits
     * on the very first byte, diverging from C's 32-bit FNV-1a and trapping
     * real browsers in an infinite challenge loop. */
    int n = snprintf(buf, buf_size,
                     "<!DOCTYPE html><html><head><meta charset='utf-8'>"
                     "<title>Verifying…</title></head><body>"
                     "<noscript>JavaScript is required.</noscript>"
                     "<script>\n"
                     "function fnv(s){var h=2166136261;for(var i=0;i<s.length;i++)"
                     "{h^=s.charCodeAt(i);h=Math.imul(h,16777619)>>>0;}return h;}\n"
                     "var SALT='%s',DIFF=%d,URI='%s';\n"
                     "for(var n=0;;n++){var h=fnv(SALT+':'+n);var z=0;"
                     "for(var b=31;b>=0;b--){if((h>>>b)&1)break;z++;}"
                     "if(z>=DIFF){location.replace(URI+(URI.indexOf('?')<0?'?':'&')"
                     "+'__lhc='+n);break;}}\n"
                     "</script></body></html>",
                     salt, difficulty, euri);
    return (n > 0 && (size_t)n < buf_size) ? n : -1;
}

int bc_render_template(char *buf, size_t buf_size, const char *tpl, const char *uri,
                       const char *salt, int difficulty)
{
    if (!buf || buf_size == 0 || !tpl || !uri || !salt)
        return -1;
    char euri[8192];
    if (bc_js_escape(uri, euri, sizeof(euri)) < 0)
        return -1;
    char diffs[16];
    snprintf(diffs, sizeof(diffs), "%d", difficulty);
    size_t o = 0;
    for (const char *p = tpl; *p; p++) {
        if (p[0] == '%' && p[1] == '{') {
            const char *end = strchr(p + 2, '}');
            if (end) {
                size_t len = (size_t)(end - (p + 2));
                const char *rep = NULL;
                size_t rlen = 0;
                if (len == 4 && strncmp(p + 2, "SALT", 4) == 0) {
                    rep = salt;
                    rlen = strlen(salt);
                } else if (len == 4 && strncmp(p + 2, "DIFF", 4) == 0) {
                    rep = diffs;
                    rlen = strlen(diffs);
                } else if (len == 3 && strncmp(p + 2, "URI", 3) == 0) {
                    rep = euri;
                    rlen = strlen(euri);
                }
                if (rep) {
                    if (o + rlen >= buf_size)
                        return -1;
                    memcpy(buf + o, rep, rlen);
                    o += rlen;
                    p = end;
                    continue;
                }
            }
        }
        if (o + 1 >= buf_size)
            return -1;
        buf[o++] = *p;
    }
    buf[o] = '\0';
    return (int)o;
}

/* Simple per-thread template cache keyed by resolved path + (mtime, size, ino)
 * to avoid synchronous disk I/O on every unauthenticated request. */
static __thread struct {
    char path[PATH_MAX];
    time_t mtime;
    off_t size;
    ino_t ino;
    char *body;
} g_tpl_cache = {{0}, 0, 0, 0, NULL};

static void bc_clear_tpl_cache(void)
{
    free(g_tpl_cache.body);
    g_tpl_cache.body = NULL;
    g_tpl_cache.path[0] = '\0';
    g_tpl_cache.mtime = 0;
    g_tpl_cache.size = 0;
    g_tpl_cache.ino = 0;
}

static int bc_path_within_root(const char *path, const char *root)
{
    size_t rl = strlen(root);
    if (rl == 0)
        return 0;
    if (rl == 1 && root[0] == '/')
        return path[0] == '/';
    return strncmp(path, root, rl) == 0 && (path[rl] == '/' || path[rl] == '\0');
}

/**
 * Load an operator template by path, strictly confined to confine_root
 * (doc_root when available, else base_dir). Relative paths resolve against
 * base_dir first. Uses O_NOFOLLOW | O_NONBLOCK + fstat(S_ISREG) +
 * /proc/self/fd verification to eliminate FIFO hangs and TOCTOU escapes.
 */
static char *bc_load_template(const char *page_val, const char *base_dir, const char *doc_root)
{
    const char *confine = (doc_root && doc_root[0]) ? doc_root : base_dir;
    if (!page_val || !page_val[0] || !confine || !confine[0])
        return NULL;

    char full[PATH_MAX];
    int fn;
    if (page_val[0] == '/') {
        fn = snprintf(full, sizeof(full), "%s", page_val);
    } else if (base_dir && base_dir[0]) {
        fn = snprintf(full, sizeof(full), "%s/%s", base_dir, page_val);
    } else {
        fn = snprintf(full, sizeof(full), "%s/%s", confine, page_val);
    }
    if (fn <= 0 || (size_t)fn >= sizeof(full))
        return NULL;

    char resolved[PATH_MAX], root_r[PATH_MAX];
    if (!realpath(full, resolved) || !realpath(confine, root_r))
        return NULL;
    if (!bc_path_within_root(resolved, root_r))
        return NULL;

    /* Fast path: stat check against cached template. */
    struct stat st;
    if (g_tpl_cache.body && strcmp(g_tpl_cache.path, resolved) == 0 && lstat(resolved, &st) == 0 &&
        S_ISREG(st.st_mode) && st.st_mtime == g_tpl_cache.mtime && st.st_size == g_tpl_cache.size &&
        st.st_ino == g_tpl_cache.ino) {
        return strdup(g_tpl_cache.body);
    }

    int fd = open(resolved, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return NULL;

    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 16 * 1024) {
        close(fd);
        return NULL;
    }

#ifdef __linux__
    /* Re-verify opened fd's canonical path stays within confine root (TOCTOU). */
    char fdlink[64], fdpath[PATH_MAX];
    snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", fd);
    ssize_t rl = readlink(fdlink, fdpath, sizeof(fdpath) - 1);
    if (rl > 0) {
        fdpath[rl] = '\0';
        if (!bc_path_within_root(fdpath, root_r)) {
            close(fd);
            return NULL;
        }
    }
#endif

    char *body = (char *)malloc((size_t)st.st_size + 1);
    if (!body) {
        close(fd);
        return NULL;
    }
    size_t got = 0;
    while (got < (size_t)st.st_size) {
        ssize_t r = read(fd, body + got, (size_t)st.st_size - got);
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR)
            continue;
        free(body);
        close(fd);
        return NULL;
    }
    close(fd);
    body[got] = '\0';

    /* Refresh cache */
    char *cached_copy = strdup(body);
    if (cached_copy) {
        free(g_tpl_cache.body);
        g_tpl_cache.body = cached_copy;
        snprintf(g_tpl_cache.path, sizeof(g_tpl_cache.path), "%s", resolved);
        g_tpl_cache.mtime = st.st_mtime;
        g_tpl_cache.size = st.st_size;
        g_tpl_cache.ino = st.st_ino;
    }
    return body;
}

/* ── executor helpers ────────────────────────────────────────────── */

/* Strip any BC_QUERY_KEY=... parameter from qs into out; sets *had_key_out. */
static int bc_strip_lhc_from_qs(const char *qs, int qs_len, char *out, size_t out_sz,
                                int *had_key_out)
{
    int qn = 0;
    int i = 0;
    int had = 0;
    const size_t key_eq_len = sizeof(BC_QUERY_KEY "=") - 1;

    if (out_sz > 0)
        out[0] = '\0';
    if (!qs || qs_len <= 0) {
        if (had_key_out)
            *had_key_out = 0;
        return 0;
    }

    while (i < qs_len) {
        int seg_end = i;
        while (seg_end < qs_len && qs[seg_end] != '&')
            seg_end++;
        int seg_len = seg_end - i;
        int is_ans =
            (seg_len >= (int)key_eq_len && memcmp(qs + i, BC_QUERY_KEY "=", key_eq_len) == 0);
        if (is_ans) {
            had = 1;
        } else if (seg_len > 0) {
            if (qn > 0 && (size_t)qn + 1 < out_sz)
                out[qn++] = '&';
            if ((size_t)(qn + seg_len) < out_sz) {
                memcpy(out + qn, qs + i, (size_t)seg_len);
                qn += seg_len;
            }
        }
        i = seg_end + 1;
    }
    if (out_sz > 0)
        out[qn] = '\0';
    if (had_key_out)
        *had_key_out = had;
    return qn;
}

/* Validate RFC 3629 UTF-8 sequence length at s[0..rem). Returns 1..4 or 0 if invalid. */
static size_t bc_utf8_seq_len(const unsigned char *s, size_t rem)
{
    if (rem == 0)
        return 0;
    unsigned char c = s[0];
    if (c < 0x80)
        return 1;
    if ((c & 0xE0) == 0xC0) {
        if (rem >= 2 && c >= 0xC2 && (s[1] & 0xC0) == 0x80)
            return 2;
        return 0;
    }
    if ((c & 0xF0) == 0xE0) {
        if (rem >= 3 && (s[1] & 0xC0) == 0x80 && (s[2] & 0xC0) == 0x80 &&
            !(c == 0xE0 && s[1] < 0xA0) && !(c == 0xED && s[1] >= 0xA0))
            return 3;
        return 0;
    }
    if ((c & 0xF8) == 0xF0) {
        if (rem >= 4 && c <= 0xF4 && (s[1] & 0xC0) == 0x80 && (s[2] & 0xC0) == 0x80 &&
            (s[3] & 0xC0) == 0x80 && !(c == 0xF0 && s[1] < 0x90) && !(c == 0xF4 && s[1] >= 0x90))
            return 4;
        return 0;
    }
    return 0;
}

/* Build a safe relative-path target URI (collapsing leading "//" to "/" so
 * location.replace() can never perform a protocol-relative open redirect),
 * stripping C0/DEL control chars, backslashes, and malformed UTF-8 in BOTH
 * path and query string, while preserving non-__lhc query parameters. */
static void bc_build_safe_target_uri(const char *uri, int uri_len, const char *qs, int qs_len,
                                     char *out, size_t out_sz)
{
    if (!out || out_sz == 0)
        return;

    size_t o = 0;
    if (!uri || uri_len <= 0) {
        snprintf(out, out_sz, "/");
        o = 1;
    } else {
        int start = 0;
        /* Collapse leading slashes, backslashes, and control chars so "/\t/evil"
         * or "/\\evil" can never collapse into protocol-relative "//evil". */
        while (start < uri_len) {
            unsigned char c = (unsigned char)uri[start];
            if (c == '/' || c == '\\' || c < 0x20 || c == 0x7f) {
                start++;
                continue;
            }
            break;
        }
        out[o++] = '/';
        for (int i = start; i < uri_len && o + 1 < out_sz;) {
            unsigned char c = (unsigned char)uri[i];
            /* Stop before any raw '?' embedded in uri (query handled below) */
            if (c == '?')
                break;
            /* Strip C0 control chars and DEL */
            if (c < 0x20 || c == 0x7f) {
                i++;
                continue;
            }
            if (c >= 0x80) {
                size_t slen =
                    bc_utf8_seq_len((const unsigned char *)(uri + i), (size_t)(uri_len - i));
                if (slen == 0) {
                    i++;
                    continue;
                }
                if (o + slen >= out_sz)
                    break;
                memcpy(out + o, uri + i, slen);
                o += slen;
                i += (int)slen;
                continue;
            }
            /* Normalize backslash to '/' without introducing leading "//" */
            if (c == '\\')
                c = '/';
            if (c == '/' && o == 1) {
                i++;
                continue;
            }
            out[o++] = (char)c;
            i++;
        }
        out[o] = '\0';
    }

    if (qs && qs_len > 0 && o + 2 < out_sz) {
        char clean_qs[2048];
        int had = 0;
        int qn = bc_strip_lhc_from_qs(qs, qs_len, clean_qs, sizeof(clean_qs), &had);
        (void)had;
        if (qn > 0) {
            size_t qmark_pos = o;
            out[o++] = '?';
            for (int i = 0; i < qn && o + 1 < out_sz;) {
                unsigned char c = (unsigned char)clean_qs[i];
                if (c < 0x20 || c == 0x7f) {
                    i++;
                    continue;
                }
                if (c == '\\') {
                    if (o + 3 < out_sz) {
                        out[o++] = '%';
                        out[o++] = '5';
                        out[o++] = 'C';
                    }
                    i++;
                    continue;
                }
                if (c >= 0x80) {
                    size_t slen =
                        bc_utf8_seq_len((const unsigned char *)(clean_qs + i), (size_t)(qn - i));
                    if (slen == 0) {
                        i++;
                        continue;
                    }
                    if (o + slen >= out_sz)
                        break;
                    memcpy(out + o, clean_qs + i, slen);
                    o += slen;
                    i += (int)slen;
                    continue;
                }
                out[o++] = (char)c;
                i++;
            }
            if (o == qmark_pos + 1)
                o = qmark_pos; /* all query bytes stripped */
            out[o] = '\0';
        }
    }
}

static int bc_request_is_https(lsi_session_t *session, int peer_is_trusted)
{
    int vlen = 0;
    const char *https = lsi_session_get_env(session, "HTTPS", 5, &vlen);
    if (https && vlen >= 2 && strncasecmp(https, "on", 2) == 0)
        return 1;
    if (https && vlen == 1 && https[0] == '1')
        return 1;

    if (peer_is_trusted) {
        int plen = 0;
        const char *xfp =
            lsi_session_get_req_header_by_name(session, "X-Forwarded-Proto", 17, &plen);
        if (xfp && plen >= 5 && strncasecmp(xfp, "https", 5) == 0)
            return 1;
    }
    return 0;
}

/* find __lhc=<nonce> in the query string; return -1 when absent */
static long find_pow_answer(const char *qs, int qs_len)
{
    if (!qs || qs_len <= 0)
        return -1;
    const char *needle = BC_QUERY_KEY "=";
    size_t nl = strlen(needle);
    for (int i = 0; i + (int)nl <= qs_len; i++) {
        if ((i == 0 || qs[i - 1] == '&') && memcmp(qs + i, needle, nl) == 0) {
            long v = 0;
            int used = 0;
            const char *p = qs + i + (int)nl;
            const char *end = qs + qs_len;
            for (; p < end && *p >= '0' && *p <= '9'; p++) {
                if (v > 999999999L)
                    return -1;
                v = v * 10 + (*p - '0');
                used = 1;
            }
            /* Reject trailing non-digit garbage inside __lhc value */
            if (p < end && *p != '&')
                return -1;
            return used ? v : -1;
        }
    }
    return -1;
}

/* extract cookie value from a Cookie header (name=value; ...) */
static int find_cookie(const char *hdr, int hdr_len, const char *name, char *out, size_t out_size)
{
    if (!hdr || hdr_len <= 0)
        return -1;
    size_t nl = strlen(name);
    for (int i = 0; i + (int)nl < hdr_len; i++) {
        if ((i == 0 || hdr[i - 1] == ';' || hdr[i - 1] == ' ') && hdr[i + (int)nl] == '=' &&
            strncasecmp(hdr + i, name, nl) == 0) {
            const char *v = hdr + i + (int)nl + 1;
            const char *end = v;
            while (end < hdr + hdr_len && *end != ';' && *end != ' ')
                end++;
            size_t n = (size_t)(end - v);
            if (n >= out_size)
                n = out_size - 1;
            memcpy(out, v, n);
            out[n] = '\0';
            return 0;
        }
    }
    return -1;
}

/* ── v2.6.0 five-dimension trigger helpers ─────────────────────────── */

#define BC_MODE_ALWAYS 0
#define BC_MODE_ON_DEMAND 1
#define BC_ACTION_CHALLENGE 0
#define BC_ACTION_DENY 1
#define BC_PROVIDER_BUILTIN 0
#define BC_PROVIDER_ALTCHA 1

#define BC_DEFAULT_MAX_TRIES 3
#define BC_DEFAULT_BLOCK_TTL 300
#define BC_DEFAULT_FAIL_WINDOW 300
#define BC_DEFAULT_ROBOT_HITS 3
#define BC_DEFAULT_ALTCHA_MAX_NUM 100000
#define BC_DEFAULT_ALTCHA_TTL 600

#define BC_AI_BOTS_REGEX                                                                           \
    "(?:GPTBot|ChatGPT-User|OAI-SearchBot|ClaudeBot|Claude-Web|anthropic-ai|"                      \
    "Bytespider|CCBot|Amazonbot|PerplexityBot|Google-Extended|meta-externalagent|"                 \
    "Applebot-Extended|Diffbot)"

typedef struct {
    int enabled;
    int mode;
    long ttl;
    int difficulty;
    int conn_limit;
    int max_tries;
    int block_ttl;
    int fail_limit;
    int fail_window;
    const char *robot_list;
    int robot_hits;
    int verify_captcha;
    int action;
    int escalate_fw;
    int preset_wp_login;
    int preset_ai_bots;
    int debug_header;
    int provider;
    int altcha_max_number;
    int altcha_ttl;
    int altcha_invisible;
    const char *altcha_if;
    const char *exempt_re;
    const char *trusted_proxies;
    const char *page_path;
    const char *cond_expr;
} bc_cfg_t;

uint64_t bc_docroot_fnv1a(const char *doc_root, int dr_len)
{
    if (!doc_root || dr_len <= 0)
        return 0;
    while (dr_len > 1 && doc_root[dr_len - 1] == '/')
        dr_len--;
    uint64_t h = 14695981039346656037ULL;
    int prev_slash = 0;
    for (int i = 0; i < dr_len; i++) {
        unsigned char c = (unsigned char)doc_root[i];
        if (c == '/') {
            if (prev_slash)
                continue;
            prev_slash = 1;
        } else {
            prev_slash = 0;
        }
        h ^= (uint64_t)c;
        h *= 1099511628211ULL;
    }
    return h;
}

void bc_normalize_host_pub(const char *raw, int raw_len, char *out, size_t out_size)
{
    bc_normalize_host(raw, raw_len, out, out_size);
}

int bc_request_is_https_pub(lsi_session_t *session, int peer_is_trusted)
{
    return bc_request_is_https(session, peer_is_trusted);
}

void bc_build_safe_target_uri_pub(const char *uri, int uri_len, const char *qs, int qs_len,
                                  char *out, size_t out_sz)
{
    bc_build_safe_target_uri(uri, uri_len, qs, qs_len, out, out_sz);
}

static void bc_normalize_ip_key(const char *raw, char *out, size_t out_sz)
{
    uint8_t v6[16];
    if (raw && ip_parse_v6(raw, v6) == 0) {
        static const uint8_t pfx[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (memcmp(v6, pfx, 12) == 0) {
            snprintf(out, out_sz, "%u.%u.%u.%u", v6[12], v6[13], v6[14], v6[15]);
            return;
        }
        if (inet_ntop(AF_INET6, v6, out, (socklen_t)out_sz) != NULL)
            return;
    }
    snprintf(out, out_sz, "%s", (raw && raw[0]) ? raw : "unknown");
}

static int has_lhc_param(const char *qs, int qs_len)
{
    if (!qs || qs_len <= 0)
        return 0;
    size_t kl = strlen(BC_QUERY_KEY);
    for (int i = 0; i + (int)kl < qs_len; i++) {
        if ((i == 0 || qs[i - 1] == '&') && memcmp(qs + i, BC_QUERY_KEY, kl) == 0 &&
            qs[i + (int)kl] == '=')
            return 1;
    }
    return 0;
}

static int bc_uri_matches_wp_login(const char *uri, int uri_len)
{
    if (!uri || uri_len <= 0)
        return 0;
    /* Strip query string if embedded in URI */
    int plen = uri_len;
    for (int i = 0; i < uri_len; i++) {
        if (uri[i] == '?') {
            plen = i;
            break;
        }
    }
    static const char *const targets[] = {"/wp-login.php", "/xmlrpc.php"};
    for (size_t t = 0; t < 2; t++) {
        size_t tl = strlen(targets[t]);
        if ((size_t)plen >= tl && strncasecmp(uri + plen - (int)tl, targets[t], tl) == 0)
            return 1;
    }
    return 0;
}

static int bc_ua_matches_regex(lsi_session_t *session, int cache_tag, const char *pattern)
{
    if (!session || !pattern || !pattern[0])
        return 0;
    int ua_len = 0;
    const char *ua = lsi_session_get_req_header_by_name(session, "User-Agent", 10, &ua_len);
    if (!ua || ua_len <= 0)
        return 0;
    char err[128];
    htre_regex_t *re = htre_get_cached(cache_tag, pattern, HTRE_ICASE, err, sizeof(err));
    if (!re)
        return 0;
    char uabuf[512];
    if (ua_len > 511)
        ua_len = 511;
    memcpy(uabuf, ua, (size_t)ua_len);
    uabuf[ua_len] = '\0';
    htre_match_t m[1];
    return (htre_exec(re, uabuf, 1, m) == HTRE_MATCH) ? 1 : 0;
}

/* Returns 0=absent, 1=present(no deny), 2=present(with deny) */
static int bc_check_verifycaptcha_env(lsi_session_t *session)
{
    int vlen = 0;
    const char *val = lsi_session_get_env(session, "verifycaptcha", 13, &vlen);
    if (!val)
        return 0;
    /* Trim leading/trailing whitespace */
    const char *s = val;
    const char *e = val + (vlen >= 0 ? vlen : (int)strlen(val));
    while (s < e && (*s == ' ' || *s == '\t'))
        s++;
    while (e > s && (e[-1] == ' ' || e[-1] == '\t'))
        e--;
    size_t n = (size_t)(e - s);
    if (n == 0)
        return 1; /* empty value env still counts as set */
    if (n >= 4) {
        for (size_t i = 0; i + 4 <= n; i++) {
            if (strncasecmp(s + i, "deny", 4) == 0)
                return 2;
        }
    }
    return 1;
}

static void bc_set_debug_reason(lsi_session_t *session, htaccess_req_ctx_t *rctx, int debug_header,
                                const char *reason, int immediate_header)
{
    if (!debug_header || !reason || !reason[0])
        return;
    if (rctx)
        snprintf(rctx->challenge_debug_reason, sizeof(rctx->challenge_debug_reason), "%s", reason);
    if (immediate_header && session)
        lsi_session_set_resp_header(session, "X-LiteHTTPD-Challenge", 21, reason,
                                    (int)strlen(reason));
}

static void bc_emit_deny(lsi_session_t *session, htaccess_req_ctx_t *rctx, int drop_conn,
                         int debug_header, const char *reason)
{
    LHT_METRICS_INC(bc_denied_total);
    if (rctx)
        rctx->challenge_self_denied = 1;
    lsi_session_set_status(session, 403);
    lsi_session_add_resp_header(session, "Cache-Control", 13, "no-store", 8);
    if (drop_conn)
        lsi_session_add_resp_header(session, "Connection", 10, "close", 5);
    bc_set_debug_reason(session, rctx, debug_header, reason, 1);
    const char *ct = "text/plain; charset=utf-8";
    lsi_session_add_resp_header(session, "Content-Type", 12, ct, (int)strlen(ct));
    const char *body = "Forbidden\n";
    lsi_session_set_resp_body(session, body, (int)strlen(body));
    lsi_session_end_resp(session);
}

int bc_record_challenge_failure(lsi_session_t *session, const char *ip_key, const char *client_ip,
                                int max_tries, int block_ttl, int fail_window, int escalate_fw,
                                int deny_after_max, int drop_conn, int debug_header)
{
    if (!ip_key || !ip_key[0])
        return BC_CHALLENGE;
    time_t now = time(NULL);
    brute_force_record_t rec = {0};
    if (shm_atomic_window_increment(ip_key, now, fail_window, &rec) != 0)
        return BC_CHALLENGE;

    if (deny_after_max && max_tries > 0 && rec.attempt_count >= max_tries) {
        (void)shm_set_blocked_until(ip_key, now + (time_t)block_ttl);
        if ((escalate_fw || drop_conn) && client_ip && client_ip[0]) {
            if (fw_client_block_with_source(client_ip, block_ttl, "bot-challenge") == 0) {
                LHT_METRICS_INC(bc_fw_escalations_total);
                lsi_log(session, LSI_LOG_INFO,
                        "[htaccess] BotChallenge: %s exceeded max_tries=%d, escalated to "
                        "firewalld (ttl=%ds)",
                        client_ip, max_tries, block_ttl);
            }
        }
        lsi_log(session, LSI_LOG_INFO,
                "[htaccess] BotChallenge: denying %s (attempts=%d/%d, block_ttl=%ds)",
                client_ip ? client_ip : "unknown", rec.attempt_count, max_tries, block_ttl);
        htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 0);
        bc_emit_deny(session, rctx, drop_conn, debug_header, "max-tries");
        return BC_DENY;
    }
    return BC_CHALLENGE;
}

static void bc_collect_cfg(const htaccess_directive_t *directives, bc_cfg_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->mode = BC_MODE_ALWAYS;
    cfg->ttl = BC_DEFAULT_TTL;
    cfg->difficulty = BC_DEFAULT_DIFF;
    cfg->max_tries = BC_DEFAULT_MAX_TRIES;
    cfg->block_ttl = BC_DEFAULT_BLOCK_TTL;
    cfg->fail_window = BC_DEFAULT_FAIL_WINDOW;
    cfg->robot_hits = BC_DEFAULT_ROBOT_HITS;
    cfg->verify_captcha = 1;
    cfg->action = BC_ACTION_CHALLENGE;
    cfg->provider = BC_PROVIDER_BUILTIN;
    cfg->altcha_max_number = BC_DEFAULT_ALTCHA_MAX_NUM;
    cfg->altcha_ttl = BC_DEFAULT_ALTCHA_TTL;

    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        switch (d->type) {
        case DIR_BOT_CHALLENGE:
            cfg->enabled = d->value && strcasecmp(d->value, "on") == 0;
            break;
        case DIR_BOT_CHALLENGE_TTL:
            if (d->value)
                cfg->ttl = atol(d->value);
            break;
        case DIR_BOT_CHALLENGE_DIFFICULTY:
            if (d->value)
                cfg->difficulty = atoi(d->value);
            break;
        case DIR_BOT_CHALLENGE_EXEMPT:
            cfg->exempt_re = d->value;
            break;
        case DIR_BOT_CHALLENGE_TRUSTED_PROXY:
            cfg->trusted_proxies = d->value;
            break;
        case DIR_BOT_CHALLENGE_PAGE:
            cfg->page_path = d->value;
            break;
        case DIR_BOT_CHALLENGE_IF:
            cfg->cond_expr = d->value;
            break;
        case DIR_BOT_CHALLENGE_MODE:
            if (d->value && strcasecmp(d->value, "on-demand") == 0)
                cfg->mode = BC_MODE_ON_DEMAND;
            else
                cfg->mode = BC_MODE_ALWAYS;
            break;
        case DIR_BOT_CHALLENGE_CONN_LIMIT:
            if (d->value)
                cfg->conn_limit = atoi(d->value);
            break;
        case DIR_BOT_CHALLENGE_MAX_TRIES:
            if (d->value)
                cfg->max_tries = atoi(d->value);
            break;
        case DIR_BOT_CHALLENGE_BLOCK_TTL:
            if (d->value)
                cfg->block_ttl = atoi(d->value);
            break;
        case DIR_BOT_CHALLENGE_FAIL_LIMIT:
            if (d->value)
                cfg->fail_limit = atoi(d->value);
            break;
        case DIR_BOT_CHALLENGE_FAIL_WINDOW:
            if (d->value)
                cfg->fail_window = atoi(d->value);
            break;
        case DIR_BOT_CHALLENGE_ROBOT_LIST:
            cfg->robot_list = d->value;
            break;
        case DIR_BOT_CHALLENGE_ROBOT_HITS:
            if (d->value)
                cfg->robot_hits = atoi(d->value);
            break;
        case DIR_BOT_CHALLENGE_VERIFY_CAPTCHA:
            cfg->verify_captcha = !(d->value && strcasecmp(d->value, "off") == 0);
            break;
        case DIR_BOT_CHALLENGE_ACTION:
            cfg->action = (d->value && strcasecmp(d->value, "deny") == 0) ? BC_ACTION_DENY
                                                                          : BC_ACTION_CHALLENGE;
            break;
        case DIR_BOT_CHALLENGE_ESCALATE:
            cfg->escalate_fw = (d->value && strcasecmp(d->value, "firewall") == 0) ? 1 : 0;
            break;
        case DIR_BOT_CHALLENGE_PRESET:
            if (d->value && strcasecmp(d->value, "wp-login") == 0)
                cfg->preset_wp_login = 1;
            else if (d->value && strcasecmp(d->value, "ai-bots") == 0)
                cfg->preset_ai_bots = 1;
            break;
        case DIR_BOT_CHALLENGE_DEBUG_HEADER:
            cfg->debug_header = (d->value && strcasecmp(d->value, "on") == 0) ? 1 : 0;
            break;
        case DIR_BOT_CHALLENGE_PROVIDER:
            cfg->provider = (d->value && strcasecmp(d->value, "altcha") == 0) ? BC_PROVIDER_ALTCHA
                                                                              : BC_PROVIDER_BUILTIN;
            break;
        case DIR_ALTCHA_MAX_NUMBER:
            if (d->value)
                cfg->altcha_max_number = atoi(d->value);
            break;
        case DIR_ALTCHA_TTL:
            if (d->value)
                cfg->altcha_ttl = atoi(d->value);
            break;
        case DIR_ALTCHA_INVISIBLE:
            cfg->altcha_invisible = (d->value && strcasecmp(d->value, "on") == 0) ? 1 : 0;
            break;
        case DIR_ALTCHA_IF:
            cfg->altcha_if = d->value;
            break;
        default:
            break;
        }
    }

    if (cfg->ttl < 60)
        cfg->ttl = 60;
    if (cfg->ttl > 2592000L)
        cfg->ttl = 2592000L;
    if (cfg->difficulty < 8)
        cfg->difficulty = 8;
    if (cfg->difficulty > 24)
        cfg->difficulty = 24;
    if (cfg->max_tries < 1)
        cfg->max_tries = 1;
    if (cfg->block_ttl < 10)
        cfg->block_ttl = 10;
    if (cfg->fail_window < 10)
        cfg->fail_window = 10;
    if (cfg->altcha_max_number < 1000)
        cfg->altcha_max_number = 1000;
    if (cfg->altcha_max_number > 10000000)
        cfg->altcha_max_number = 10000000;
    if (cfg->altcha_ttl < 60)
        cfg->altcha_ttl = 60;
    if (cfg->altcha_ttl > 3600)
        cfg->altcha_ttl = 3600;
}

int exec_bot_challenge_gate(lsi_session_t *session, const htaccess_directive_t *directives,
                            const char *base_dir, const bc_gate_input_t *in)
{
    if (!session || !directives)
        return BC_OFF;

    bc_gate_input_t def_in = {BC_PHASE_EARLY, 0, 0, 0};
    if (!in)
        in = &def_in;

    bc_cfg_t cfg;
    bc_collect_cfg(directives, &cfg);
    if (!cfg.enabled)
        return BC_OFF;

    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session, 1);
    if (in->phase == BC_PHASE_LATE && rctx && rctx->challenge_early_passed)
        return BC_PASS;

    int ip_len = 0;
    const char *peer = lsi_session_get_client_ip(session, &ip_len);
    char peerbuf[64];
    if (peer && ip_len > 0) {
        if (ip_len > 63)
            ip_len = 63;
        memcpy(peerbuf, peer, (size_t)ip_len);
        peerbuf[ip_len] = '\0';
        peer = peerbuf;
    } else {
        peer = NULL;
    }

    int xff_len = 0;
    const char *xff = lsi_session_get_req_header_by_name(session, "X-Forwarded-For", 15, &xff_len);
    char ipbuf[64];
    int peer_is_trusted = 0;
    bc_pick_effective_ip_slice(peer, xff, xff_len > 0 ? (size_t)xff_len : 0, cfg.trusted_proxies,
                               ipbuf, sizeof(ipbuf), &peer_is_trusted);
    const char *ip = ipbuf;

    char norm_ip[48];
    bc_normalize_ip_key(ip, norm_ip, sizeof(norm_ip));

    int host_len = 0;
    const char *raw_host = lsi_session_get_req_header_by_name(session, "Host", 4, &host_len);
    char host[128];
    bc_normalize_host(raw_host, host_len, host, sizeof(host));

    int dr_len = 0;
    const char *doc_root = lsi_session_get_doc_root(session, &dr_len);
    uint64_t dr_hash = (doc_root && dr_len > 0) ? bc_docroot_fnv1a(doc_root, dr_len)
                                                : bc_docroot_fnv1a(host, (int)strlen(host));

    char scope_key[72] = {0};
    char ip_key[72] = {0};
    snprintf(scope_key, sizeof(scope_key), "s:%016llx:__total", (unsigned long long)dr_hash);
    snprintf(ip_key, sizeof(ip_key), "c:%016llx:%s", (unsigned long long)dr_hash, norm_ip);

    time_t now = time(NULL);
    int32_t cur_inflight = 0;

    /* Latch per-request SHM telemetry on EARLY pass only. */
    if (in->phase == BC_PHASE_EARLY && rctx) {
        if (cfg.conn_limit > 0) {
            if (!rctx->inflight_counted) {
                brute_force_record_t sc_rec = {0};
                if (shm_atomic_inflight_add(scope_key, +1, &sc_rec) == 0) {
                    rctx->inflight_counted = 1;
                    snprintf(rctx->challenge_scope_key, sizeof(rctx->challenge_scope_key), "%s",
                             scope_key);
                    cur_inflight = sc_rec.inflight;
                }
            } else {
                brute_force_record_t *sc_rec = shm_get_record(scope_key);
                if (sc_rec)
                    cur_inflight = sc_rec->inflight;
            }
        }
        if (cfg.fail_limit > 0) {
            snprintf(rctx->challenge_ip_key, sizeof(rctx->challenge_ip_key), "%s", ip_key);
            rctx->challenge_fail_limit = cfg.fail_limit;
            rctx->challenge_fail_window = cfg.fail_window;
        }
    }

    /* 0. Active block check (before cookie so blocked IPs cannot bypass). */
    int32_t cur_http_fails = 0;
    {
        brute_force_record_t *existing = shm_get_record(ip_key);
        if (existing) {
            if (existing->blocked_until > now) {
                bc_emit_deny(session, rctx, in->bf_challenge_drop, cfg.debug_header, "blocked");
                return BC_DENY;
            }
            if (existing->http_fail_start > 0 && existing->http_fail_start <= now &&
                (now - existing->http_fail_start) < (time_t)cfg.fail_window) {
                cur_http_fails = existing->http_fails;
            }
        }
    }

    /* 1. Valid cookie (bound to IP class + Host + difficulty) -> pass. */
    int ck_len = 0;
    const char *ck = lsi_session_get_req_header_by_name(session, "Cookie", 6, &ck_len);
    char cookie[160];
    if (ck && find_cookie(ck, ck_len, BC_COOKIE_NAME, cookie, sizeof(cookie)) == 0 &&
        bc_check_cookie_scoped(ip, host, cfg.difficulty, cookie) == 0) {
        if (rctx)
            rctx->challenge_early_passed = 1;
        bc_set_debug_reason(session, rctx, cfg.debug_header, "cookie-pass", 0);
        return BC_PASS;
    }

    int vc_state = cfg.verify_captcha ? bc_check_verifycaptcha_env(session) : 0;
    int is_https = bc_request_is_https(session, peer_is_trusted);
    int qs_len = 0;
    const char *qs = lsi_session_get_query_string(session, &qs_len);

    char dr_hex[20];
    snprintf(dr_hex, sizeof(dr_hex), "%016llx", (unsigned long long)dr_hash);

    /* 1b. Same-path ALTCHA endpoint dispatch (?__lha=challenge | ?__lha=verify)
     *     Runs BEFORE trigger check so a client who already received the ALTCHA
     *     page can always fetch/submit even if concurrency dips mid-solve.
     *     Strictly HTTPS-only; HTTP requests fall through to builtin PoW. */
    if (in->phase == BC_PHASE_EARLY && cfg.provider == BC_PROVIDER_ALTCHA) {
        int lha_act = altcha_detect_action(qs, qs_len);
        if (lha_act != ALTCHA_ACTION_NONE && is_https) {
            int mlen = 0;
            const char *meth = lsi_session_get_method(session, &mlen);
            int is_post = (meth && mlen == 4 && strncasecmp(meth, "POST", 4) == 0);
            int pure_nodeny_vc = (cfg.mode == BC_MODE_ON_DEMAND && vc_state == 1 &&
                                  !in->rl_challenge_required && !in->bf_challenge_required &&
                                  !(cfg.conn_limit > 0 && cur_inflight >= cfg.conn_limit) &&
                                  !(cfg.fail_limit > 0 && cur_http_fails >= cfg.fail_limit));
            altcha_ctx_params_t ap = {
                .difficulty = cfg.difficulty,
                .cookie_ttl = cfg.ttl,
                .max_number = cfg.altcha_max_number,
                .challenge_ttl = cfg.altcha_ttl,
                .max_tries = cfg.max_tries,
                .block_ttl = cfg.block_ttl,
                .fail_window = cfg.fail_window,
                .escalate_fw = cfg.escalate_fw,
                .deny_after_max = !pure_nodeny_vc,
                .invisible = cfg.altcha_invisible,
                .debug_header = cfg.debug_header,
                .is_https = is_https,
                .host = host,
                .ip = norm_ip,
                .docroot_hash_hex = dr_hex,
                .ip_key = ip_key,
                .debug_reason = "altcha",
            };
            if (lha_act == ALTCHA_ACTION_CHALLENGE && !is_post)
                return altcha_serve_challenge_json(session, &ap);
            if (lha_act == ALTCHA_ACTION_VERIFY && is_post)
                return altcha_arm_verify_body(session, rctx, &ap);
        }
    }

    /* 2. Builtin PoW answer in query (?__lhc=...) — evaluated on EARLY phase. */
    long now_bucket = (long)now / BC_SALT_WINDOW;
    int submitted_lhc = has_lhc_param(qs, qs_len);
    long nonce = submitted_lhc ? find_pow_answer(qs, qs_len) : -1;

    if (submitted_lhc && in->phase == BC_PHASE_EARLY) {
        int ok = 0;
        if (nonce >= 0) {
            char salt_cur[32], salt_prev[32];
            if (bc_make_salt(ip, host, cfg.difficulty, now_bucket, salt_cur, sizeof(salt_cur)) >
                    0 &&
                bc_pow_ok(salt_cur, (uint32_t)nonce, cfg.difficulty) == 1) {
                ok = 1;
            } else if (bc_make_salt(ip, host, cfg.difficulty, now_bucket - 1, salt_prev,
                                    sizeof(salt_prev)) > 0 &&
                       bc_pow_ok(salt_prev, (uint32_t)nonce, cfg.difficulty) == 1) {
                ok = 1;
            }
        }

        if (ok) {
            LHT_METRICS_INC(pow_passed_total);
            (void)shm_atomic_clear_challenge_state(ip_key);
            char cookie_val[128];
            bc_mint_cookie_scoped(ip, host, cfg.difficulty, cfg.ttl, cookie_val,
                                  sizeof(cookie_val));
            char setc[256];
            snprintf(setc, sizeof(setc), "%s=%s; Path=/; Max-Age=%ld; HttpOnly; SameSite=Lax%s",
                     BC_COOKIE_NAME, cookie_val, cfg.ttl, is_https ? "; Secure" : "");
            lsi_session_add_resp_header(session, "Set-Cookie", 10, setc, (int)strlen(setc));
            bc_set_debug_reason(session, rctx, cfg.debug_header, "pow-solved", 1);

            int uri_len = 0;
            const char *uri = lsi_session_get_uri(session, &uri_len);
            if (uri && uri_len > 0) {
                char clean_uri[2048];
                bc_build_safe_target_uri(uri, uri_len, NULL, 0, clean_uri, sizeof(clean_uri));
                char newq[2048];
                int had_answer = 0;
                int qn = bc_strip_lhc_from_qs(qs, qs_len, newq, sizeof(newq), &had_answer);
                if (had_answer) {
                    lsi_session_redirect_uri_qs(session, clean_uri, (int)strlen(clean_uri), newq,
                                                qn, qn == 0);
                    return BC_REDIRECT;
                }
            }
            return BC_PASS;
        }
        /* Wrong/malformed __lhc nonce: record failure (unless pure non-deny verifycaptcha). */
        LHT_METRICS_INC(pow_failed_total);
        int pure_nodeny_vc = (cfg.mode == BC_MODE_ON_DEMAND && vc_state == 1 &&
                              !in->rl_challenge_required && !in->bf_challenge_required &&
                              !(cfg.conn_limit > 0 && cur_inflight >= cfg.conn_limit) &&
                              !(cfg.fail_limit > 0 && cur_http_fails >= cfg.fail_limit));
        int fail_rc = bc_record_challenge_failure(
            session, ip_key, norm_ip, cfg.max_tries, cfg.block_ttl, cfg.fail_window,
            cfg.escalate_fw, !pure_nodeny_vc, in->bf_challenge_drop, cfg.debug_header);
        if (fail_rc == BC_DENY)
            return BC_DENY;
        /* Fall through to issue a fresh challenge page */
    }

    /* 3. Five-dimension orthogonal trigger evaluation. */
    int uri_len = 0;
    const char *uri = lsi_session_get_uri(session, &uri_len);

    int trigger = 0;
    const char *reason = "";

    if (in->phase == BC_PHASE_LATE) {
        if (vc_state > 0) {
            trigger = 1;
            reason = (vc_state == 2) ? "verifycaptcha:deny" : "verifycaptcha";
        } else {
            return BC_PASS;
        }
    } else {
        if (cfg.mode == BC_MODE_ALWAYS) {
            trigger = 1;
            reason = "always";
        } else {
            if (in->rl_challenge_required) {
                trigger = 1;
                reason = "rate-limit";
            } else if (in->bf_challenge_required) {
                trigger = 1;
                reason = "brute-force";
            } else if (cfg.conn_limit > 0 && cur_inflight >= cfg.conn_limit) {
                trigger = 1;
                reason = "conn-limit";
            } else if (cfg.fail_limit > 0 && cur_http_fails >= cfg.fail_limit) {
                trigger = 1;
                reason = "fail-limit";
            } else if (cfg.preset_wp_login && bc_uri_matches_wp_login(uri, uri_len)) {
                trigger = 1;
                reason = "preset:wp-login";
            } else if (cfg.preset_ai_bots && bc_ua_matches_regex(session, 7, BC_AI_BOTS_REGEX)) {
                trigger = 1;
                reason = "preset:ai-bots";
            } else if (vc_state > 0) {
                trigger = 1;
                reason = (vc_state == 2) ? "verifycaptcha:deny" : "verifycaptcha";
            }
        }
    }

    if (!trigger)
        return BC_PASS;

    /* 4. Optional BotChallengeIf expression (AND filter, fail-open on syntax error). */
    if (cfg.cond_expr && cfg.cond_expr[0]) {
        expr_node_t *e = expr_parse(cfg.cond_expr);
        if (!e) {
            lsi_log(session, LSI_LOG_WARN,
                    "mod_htaccess: BotChallengeIf expression unparsable "
                    "(gate disabled): %s",
                    cfg.cond_expr);
            return BC_OFF;
        }
        int hit = expr_eval(session, e);
        expr_free(e);
        if (!hit)
            return BC_OFF;
    }

    /* 5. UA permanent allowlist (BotChallengeExempt). */
    if (cfg.exempt_re && cfg.exempt_re[0] && bc_ua_matches_regex(session, 5, cfg.exempt_re)) {
        if (rctx)
            rctx->challenge_early_passed = 1;
        bc_set_debug_reason(session, rctx, cfg.debug_header, "exempt", 0);
        return BC_PASS;
    }

    /* 6. Good-bot rate-bounded allowlist (BotChallengeRobotList + RobotHits / 10s). */
    if (cfg.robot_list && cfg.robot_list[0] && bc_ua_matches_regex(session, 6, cfg.robot_list)) {
        int rhit = shm_atomic_robot_hit(ip_key, now, 10, cfg.robot_hits, NULL);
        if (rhit == 1) {
            if (rctx)
                rctx->challenge_early_passed = 1;
            bc_set_debug_reason(session, rctx, cfg.debug_header, "robot-pass", 0);
            return BC_PASS;
        }
        reason = "robot-limit";
    }

    /* Record effective trigger & orthogonal dimension in lock-free metrics. */
    LHT_METRICS_INC(bc_triggered_total);
    if (strcmp(reason, "rate-limit") == 0)
        LHT_METRICS_INC(bc_trigger_rate_total);
    else if (strcmp(reason, "brute-force") == 0)
        LHT_METRICS_INC(bc_trigger_bruteforce_total);
    else if (strcmp(reason, "conn-limit") == 0)
        LHT_METRICS_INC(bc_trigger_conn_total);
    else if (strcmp(reason, "fail-limit") == 0)
        LHT_METRICS_INC(bc_trigger_error_total);
    else
        LHT_METRICS_INC(bc_trigger_preset_total);

    /* 7. BotChallengeAction deny -> immediate 403 (+ optional deduplicated firewalld ban). */
    if (cfg.action == BC_ACTION_DENY) {
        if (cfg.escalate_fw) {
            brute_force_record_t cur_rec = {0};
            int already_blocked =
                (shm_get_or_create(ip_key, now, &cur_rec) == 0 && cur_rec.blocked_until > now);
            if (!already_blocked) {
                if (fw_client_block_with_source(norm_ip, cfg.block_ttl, "bot-challenge") == 0) {
                    LHT_METRICS_INC(bc_fw_escalations_total);
                    (void)shm_set_blocked_until(ip_key, now + (time_t)cfg.block_ttl);
                } else {
                    int cooldown = cfg.block_ttl < 30 ? cfg.block_ttl : 30;
                    (void)shm_set_blocked_until(ip_key, now + (time_t)cooldown);
                    lsi_log(session, LSI_LOG_WARN,
                            "[htaccess] BotChallenge: firewalld escalation failed for %s", norm_ip);
                }
            }
        }
        lsi_log(session, LSI_LOG_INFO,
                "[htaccess] BotChallenge: action=deny blocking %s (reason=%s)", norm_ip, reason);
        bc_emit_deny(session, rctx, in->bf_challenge_drop, cfg.debug_header, reason);
        return BC_DENY;
    }

    /* 8. Challenge frontend selection: ALTCHA (HTTPS-only) vs Builtin JS PoW. */
    if (cfg.provider == BC_PROVIDER_ALTCHA) {
        int altcha_ok = 1;
        if (cfg.altcha_if && cfg.altcha_if[0]) {
            expr_node_t *ae = expr_parse(cfg.altcha_if);
            if (!ae) {
                lsi_log(session, LSI_LOG_WARN,
                        "mod_htaccess: AltchaIf expression unparsable (fail-open): %s",
                        cfg.altcha_if);
                return BC_PASS;
            }
            int ahit = expr_eval(session, ae);
            expr_free(ae);
            if (!ahit)
                return BC_PASS;
        }
        if (!is_https) {
            static time_t last_http_warn = 0;
            if (last_http_warn == 0 || now < last_http_warn || (now - last_http_warn) >= 60) {
                last_http_warn = now;
                lsi_log(session, LSI_LOG_WARN,
                        "[htaccess] ALTCHA requires HTTPS; falling back to builtin PoW");
            }
            altcha_ok = 0;
        }
        if (altcha_ok) {
            altcha_ctx_params_t ap = {
                .difficulty = cfg.difficulty,
                .cookie_ttl = cfg.ttl,
                .max_number = cfg.altcha_max_number,
                .challenge_ttl = cfg.altcha_ttl,
                .max_tries = cfg.max_tries,
                .block_ttl = cfg.block_ttl,
                .fail_window = cfg.fail_window,
                .escalate_fw = cfg.escalate_fw,
                .deny_after_max = 1,
                .invisible = cfg.altcha_invisible,
                .debug_header = cfg.debug_header,
                .is_https = is_https,
                .host = host,
                .ip = norm_ip,
                .docroot_hash_hex = dr_hex,
                .ip_key = ip_key,
                .debug_reason = reason,
            };
            return altcha_serve_page(session, &ap);
        }
    }

    /* 8b. Serve the builtin JS-PoW challenge page. */
    char uribuf[2048];
    bc_build_safe_target_uri(uri, uri_len, qs, qs_len, uribuf, sizeof(uribuf));

    char salt[32];
    if (bc_make_salt(ip, host, cfg.difficulty, now_bucket, salt, sizeof(salt)) < 0) {
        LHT_METRICS_INC(bc_fail_closed_total);
        lsi_log(session, LSI_LOG_WARN,
                "[htaccess] BotChallenge: failed to derive salt — failing closed (503)");
        lsi_session_set_status(session, 503);
        lsi_session_add_resp_header(session, "Cache-Control", 13, "no-store", 8);
        lsi_session_end_resp(session);
        return BC_DENY;
    }

    char dr_buf[PATH_MAX];
    const char *confine_root = NULL;
    if (doc_root && dr_len > 0 && (size_t)dr_len < sizeof(dr_buf)) {
        memcpy(dr_buf, doc_root, (size_t)dr_len);
        dr_buf[dr_len] = '\0';
        confine_root = dr_buf;
    }

    char page[20 * 1024];
    int page_len = -1;
    char *tpl = bc_load_template(cfg.page_path, base_dir, confine_root);
    if (tpl) {
        page_len = bc_render_template(page, sizeof(page), tpl, uribuf, salt, cfg.difficulty);
        free(tpl);
    }
    if (page_len < 0) {
        if (bc_build_challenge_page(page, sizeof(page), uribuf, salt, cfg.difficulty) < 0) {
            LHT_METRICS_INC(bc_fail_closed_total);
            lsi_log(
                session, LSI_LOG_WARN,
                "[htaccess] BotChallenge: challenge page render overflow — failing closed (503)");
            lsi_session_set_status(session, 503);
            lsi_session_add_resp_header(session, "Cache-Control", 13, "no-store", 8);
            lsi_session_end_resp(session);
            return BC_DENY;
        }
    }

    LHT_METRICS_INC(pow_issued_total);
    lsi_session_set_status(session, 200);
    lsi_session_add_resp_header(session, "Cache-Control", 13, "no-store", 8);
    bc_set_debug_reason(session, rctx, cfg.debug_header, reason, 1);
    const char *ct = "text/html; charset=utf-8";
    lsi_session_add_resp_header(session, "Content-Type", 12, ct, (int)strlen(ct));
    lsi_session_set_resp_body(session, page, (int)strlen(page));
    lsi_session_end_resp(session);
    return BC_CHALLENGE;
}

int exec_bot_challenge(lsi_session_t *session, const htaccess_directive_t *directives,
                       const char *base_dir)
{
    bc_gate_input_t in = {BC_PHASE_EARLY, 0, 0, 0};
    return exec_bot_challenge_gate(session, directives, base_dir, &in);
}
