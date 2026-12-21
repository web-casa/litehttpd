/**
 * htaccess_esi_fetch.c — loopback sub-request fetcher for dynamic ESI.
 *
 * A dynamic <esi:include> (src without a matching static file) is resolved
 * by an ordinary HTTP GET against the local OLS listener — the fragment
 * then runs the full pipeline (.htaccess, PHP/LSAPI, modsec) as its own
 * request.
 *
 * SO_REUSEPORT self-landing mitigation (staggered hedging):
 * OLS workers each bind their own SO_REUSEPORT listener socket. When a worker
 * blocks in the EOF join, each loopback connect() has probability ~1/N of
 * hashing back onto this same blocked worker (queued in its listen backlog,
 * producing 0 bytes). On 2-worker hosts a fixed 2-attempt cap fails ~25% per
 * fragment (~94% across a 10-request soak).
 *
 * Instead, we stagger up to ESI_FETCH_MAX_ATTEMPTS concurrent hedged attempts
 * spaced by ESI_FETCH_HEDGE_INTERVAL_MS while keeping earlier sockets open:
 *   - Fast non-self-landed fragments (~2ms) finish on attempt 1 (1 connection).
 *   - Legitimate slow PHP fragments (>120ms TTFB) stay alive and win without
 *     being aborted and re-executed.
 *   - As soon as ANY attempt produces its first byte, all other 0-byte sockets
 *     are closed with SO_LINGER(1, 0) TCP RST so self-landed requests are
 *     purged from our own listen backlog before our event loop resumes.
 *   - Deterministic errors (ECONNREFUSED, HTTP != 200, header injection,
 *     chunked/compressed body, truncation) abort immediately with zero extra
 *     retries once a real worker responds.
 */
#include "htaccess_esi.h"
#include "htaccess_botcrypto.h"
#include "htaccess_client_ip.h"
#include "htaccess_metrics.h"
#include "htaccess_shm.h"
#include "litehttpd_rs.h"
#include "ls.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

_Static_assert(LHT_ESI_HTTP_MAX_BODY_BYTES == ESI_DYN_BODY_MAX,
               "ESI HTTP body cap must match ESI_DYN_BODY_MAX (64 KiB)");
_Static_assert(sizeof(lht_esi_http_state_t) == 56u, "lht_esi_http_state_t size mismatch");
_Static_assert(offsetof(lht_esi_http_state_t, phase) == 0u, "phase offset mismatch");
_Static_assert(offsetof(lht_esi_http_state_t, flags) == 4u, "flags offset mismatch");
_Static_assert(offsetof(lht_esi_http_state_t, status_code) == 8u, "status_code offset mismatch");
_Static_assert(offsetof(lht_esi_http_state_t, chunk_count) == 12u, "chunk_count offset mismatch");
_Static_assert(offsetof(lht_esi_http_state_t, expected_cl) == 16u, "expected_cl offset mismatch");
_Static_assert(offsetof(lht_esi_http_state_t, body_received) == 24u,
               "body_received offset mismatch");
_Static_assert(offsetof(lht_esi_http_state_t, wire_received) == 32u,
               "wire_received offset mismatch");
_Static_assert(offsetof(lht_esi_http_state_t, chunk_rem) == 40u, "chunk_rem offset mismatch");
_Static_assert(offsetof(lht_esi_http_state_t, line_len) == 48u, "line_len offset mismatch");

esi_dyn_fetch_fn_t esi_dyn_fetch_fn = NULL; /* test seam; real impl below */

#define ESI_FETCH_MAX_ATTEMPTS 12
#define ESI_FETCH_HEDGE_INTERVAL_MS 120

typedef enum {
    FETCH_OK = 0,
    FETCH_RETRYABLE, /* zero-byte timeout / transient reset (possible SO_REUSEPORT self-land) */
    FETCH_FATAL      /* deterministic error (4xx/5xx, ECONNREFUSED, bad header, truncated) */
} fetch_status_t;

typedef enum {
    SLOT_UNUSED = 0,
    SLOT_CONNECTING, /* non-blocking connect() in progress -> poll POLLOUT */
    SLOT_SENDING,    /* sending HTTP GET request -> poll POLLOUT */
    SLOT_WAITING     /* request sent, waiting for first response byte -> poll POLLIN */
} hedge_state_t;

typedef struct {
    int fd;
    hedge_state_t state;
    size_t sent;
} hedge_slot_t;

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static void close_fd_rst(int fd)
{
    if (fd < 0)
        return;
    struct linger lg = {.l_onoff = 1, .l_linger = 0};
    (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
    close(fd);
}

static int has_crlf_or_ctl(const char *s)
{
    if (!s)
        return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '\r' || *p == '\n' || (*p < 0x20 && *p != '\t') || *p == 0x7f)
            return 1;
    }
    return 0;
}

static int valid_host_hdr(const char *h)
{
    if (!h || !h[0])
        return 1; /* defaults to localhost */
    size_t len = strlen(h);
    if (len > 255)
        return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)h[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '-' || c == ':' || c == '[' || c == ']'))
            return 0;
    }
    return 1;
}

/* "host:port" or "[::1]:port" from LITEHTTPD_ESI_LOOPBACK (default 127.0.0.1:80).
 * Strictly enforces loopback-only addresses (127.0.0.0/8 or ::1) to prevent SSRF. */
static int loopback_addr(struct sockaddr_storage *ss, socklen_t *ss_len)
{
    const char *env = getenv("LITEHTTPD_ESI_LOOPBACK");
    char host[128] = "127.0.0.1";
    int port = 80;
    if (env && env[0]) {
        char buf[128];
        snprintf(buf, sizeof(buf), "%s", env);
        if (buf[0] == '[') {
            char *rb = strchr(buf, ']');
            if (!rb)
                return -1;
            *rb = '\0';
            snprintf(host, sizeof(host), "%s", buf + 1);
            if (rb[1] == ':') {
                char *ep = NULL;
                long p = strtol(rb + 2, &ep, 10);
                if (!ep || *ep != '\0' || p <= 0 || p >= 65536)
                    return -1;
                port = (int)p;
            }
        } else {
            char *colon = strrchr(buf, ':');
            if (colon && colon > buf) {
                *colon = '\0';
                char *ep = NULL;
                long p = strtol(colon + 1, &ep, 10);
                if (!ep || *ep != '\0' || p <= 0 || p >= 65536)
                    return -1;
                port = (int)p;
                snprintf(host, sizeof(host), "%s", buf);
            }
        }
    }
    memset(ss, 0, sizeof(*ss));
    if (strchr(host, ':')) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)ss;
        a6->sin6_family = AF_INET6;
        a6->sin6_port = htons((uint16_t)port);
        if (inet_pton(AF_INET6, host, &a6->sin6_addr) != 1 || !IN6_IS_ADDR_LOOPBACK(&a6->sin6_addr))
            return -1;
        *ss_len = sizeof(*a6);
        return 0;
    }
    struct sockaddr_in *a4 = (struct sockaddr_in *)ss;
    a4->sin_family = AF_INET;
    a4->sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &a4->sin_addr) != 1)
        return -1;
    if ((ntohl(a4->sin_addr.s_addr) >> 24) != 127u)
        return -1;
    *ss_len = sizeof(*a4);
    return 0;
}

static int wait_fd(int fd, short events, uint64_t deadline_ms)
{
    uint64_t now = now_ms();
    if (now >= deadline_ms)
        return 0;
    struct pollfd pfd = {.fd = fd, .events = events, .revents = 0};
    int rc = poll(&pfd, 1, (int)(deadline_ms - now));
    return rc > 0 && (pfd.revents & (events | POLLHUP | POLLERR));
}

static __thread char esi_fail_why[128];

static fetch_status_t hedge_try_send(hedge_slot_t *s, const char *req, size_t req_len)
{
    while (s->sent < req_len) {
        ssize_t w = send(s->fd, req + s->sent, req_len - s->sent, MSG_NOSIGNAL);
        if (w > 0) {
            s->sent += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR)
            continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return FETCH_OK; /* wait for next POLLOUT */
        int e = (w < 0) ? errno : EPIPE;
        snprintf(esi_fail_why, sizeof(esi_fail_why), "send errno=%d", e);
        close_fd_rst(s->fd);
        s->fd = -1;
        s->state = SLOT_UNUSED;
        return (e == ECONNRESET || e == EPIPE) ? FETCH_RETRYABLE : FETCH_FATAL;
    }
    s->state = SLOT_WAITING;
    return FETCH_OK;
}

static fetch_status_t hedge_open_slot(hedge_slot_t *s, const struct sockaddr_storage *addr,
                                      socklen_t addr_len, const char *req, size_t req_len)
{
    s->fd = -1;
    s->state = SLOT_UNUSED;
    s->sent = 0;

    int fd = socket(addr->ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        snprintf(esi_fail_why, sizeof(esi_fail_why), "socket errno=%d", errno);
        return FETCH_FATAL;
    }

    int rc = connect(fd, (const struct sockaddr *)addr, addr_len);
    if (rc == 0) {
        s->fd = fd;
        s->state = SLOT_SENDING;
        return hedge_try_send(s, req, req_len);
    }
    if (errno == EINPROGRESS) {
        s->fd = fd;
        s->state = SLOT_CONNECTING;
        return FETCH_OK;
    }

    int e = errno;
    snprintf(esi_fail_why, sizeof(esi_fail_why), "connect errno=%d", e);
    close(fd);
    return (e == ECONNREFUSED || e == ENETUNREACH || e == EHOSTUNREACH) ? FETCH_FATAL
                                                                        : FETCH_RETRYABLE;
}

static char *esi_read_and_parse_winner(int fd, const char *first_buf, size_t first_len,
                                       uint64_t total_deadline)
{
    char *body = (char *)malloc(ESI_DYN_BODY_MAX + 1);
    struct {
        uint8_t scratch[LHT_ESI_HTTP_MAX_HEADER_BYTES];
        uint8_t io_buf[4096];
    } *psc = malloc(sizeof(*psc));
    if (!body || !psc) {
        free(body);
        free(psc);
        close_fd_rst(fd);
        snprintf(esi_fail_why, sizeof(esi_fail_why), "oom");
        return NULL;
    }

    lht_esi_http_state_t st;
    if (lht_esi_http_init(&st) != LHT_RS_OK) {
        free(psc);
        free(body);
        close_fd_rst(fd);
        snprintf(esi_fail_why, sizeof(esi_fail_why), "parser init failed");
        return NULL;
    }

    /* Incremental bounded feed: stops immediately upon COMPLETE (exact CL or
     * terminating chunk 0\r\n...trailer...\r\n), never truncating valid 64 KiB
     * chunked payloads behind a fixed wire-margin buffer. */
    int rc = lht_esi_http_feed(&st, psc->scratch, sizeof(psc->scratch), (const uint8_t *)first_buf,
                               first_len, (uint8_t *)body, ESI_DYN_BODY_MAX, esi_fail_why,
                               sizeof(esi_fail_why));
    int saw_eof = 0;

    while (rc == LHT_ESI_HTTP_NEED_MORE) {
        if (!wait_fd(fd, POLLIN, total_deadline))
            break;
        ssize_t r = recv(fd, psc->io_buf, sizeof(psc->io_buf), 0);
        if (r == 0) {
            saw_eof = 1;
            break;
        }
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            snprintf(esi_fail_why, sizeof(esi_fail_why), "recv errno=%d", errno);
            rc = LHT_RS_ERR_VERIFY;
            break;
        }
        rc = lht_esi_http_feed(&st, psc->scratch, sizeof(psc->scratch), psc->io_buf, (size_t)r,
                               (uint8_t *)body, ESI_DYN_BODY_MAX, esi_fail_why,
                               sizeof(esi_fail_why));
    }

    if (rc == LHT_ESI_HTTP_COMPLETE || saw_eof)
        close(fd);
    else
        close_fd_rst(fd);

    free(psc);

    if (rc < 0) {
        free(body);
        return NULL;
    }

    if (lht_esi_http_finish(&st, saw_eof, esi_fail_why, sizeof(esi_fail_why)) != LHT_RS_OK) {
        free(body);
        return NULL;
    }

    if ((st.flags & LHT_ESI_HTTP_FLAG_CHUNKED) != 0u)
        LHT_METRICS_INC(esi_includes_chunked_total);

    body[st.body_received] = '\0';
    return body;
}

static void esi_hex_encode(const uint8_t *in, size_t len, char *out)
{
    static const char k_hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2u] = k_hex[(in[i] >> 4) & 0xFu];
        out[i * 2u + 1u] = k_hex[in[i] & 0xFu];
    }
    out[len * 2u] = '\0';
}

static void esi_normalize_host(const char *raw, size_t raw_len, char *out, size_t out_cap)
{
    if (!out || out_cap == 0)
        return;
    out[0] = '\0';
    if (!raw || raw_len == 0)
        return;
    size_t n = raw_len < out_cap - 1u ? raw_len : out_cap - 1u;
    for (size_t i = 0; i < n; i++)
        out[i] = (char)tolower((unsigned char)raw[i]);
    out[n] = '\0';
}

static int esi_parse_ts_header(const char *raw, int len, int64_t *out_ts)
{
    if (!raw || len <= 0 || len > 20 || !out_ts)
        return -1;
    char buf[24];
    for (int i = 0; i < len; i++) {
        if (raw[i] < '0' || raw[i] > '9')
            return -1;
        buf[i] = raw[i];
    }
    buf[len] = '\0';
    errno = 0;
    char *ep = NULL;
    long long v = strtoll(buf, &ep, 10);
    if (errno != 0 || ep != buf + len || v <= 0)
        return -1;
    *out_ts = (int64_t)v;
    return 0;
}

static int esi_compute_subreq_sig(const char *client_ip, const char *host_norm, const char *path,
                                  size_t path_len, const char *qs, size_t qs_len,
                                  const char *ts_str, char out_hex[65])
{
    if (!client_ip || !client_ip[0] || !host_norm || !path || path_len == 0 || path[0] != '/' ||
        !ts_str || !ts_str[0] || !out_hex)
        return -1;
    if (!qs)
        qs_len = 0;
    uint8_t key[32];
    if (shm_get_esi_hmac_key(key) != 0)
        return -1;

    static const char k_dom[] = "esi-subreq-v2\n";
    const size_t dom_len = sizeof(k_dom) - 1u;
    size_t ip_len = strlen(client_ip);
    size_t ts_len = strlen(ts_str);
    size_t host_len = strlen(host_norm);

    size_t msg_len = dom_len + ip_len + 1u + ts_len + 1u + host_len + 1u + path_len + 1u + qs_len;
    uint8_t *msg = (uint8_t *)malloc(msg_len);
    if (!msg) {
        memset(key, 0, sizeof(key));
        return -1;
    }
    size_t pos = 0;
    memcpy(msg + pos, k_dom, dom_len);
    pos += dom_len;
    memcpy(msg + pos, client_ip, ip_len);
    pos += ip_len;
    msg[pos++] = '\n';
    memcpy(msg + pos, ts_str, ts_len);
    pos += ts_len;
    msg[pos++] = '\n';
    memcpy(msg + pos, host_norm, host_len);
    pos += host_len;
    msg[pos++] = '\n';
    memcpy(msg + pos, path, path_len);
    pos += path_len;
    msg[pos++] = '\n';
    if (qs_len > 0)
        memcpy(msg + pos, qs, qs_len);

    uint8_t mac[32];
    bc_hmac_sha256(key, sizeof(key), msg, msg_len, mac);
    memset(key, 0, sizeof(key));
    free(msg);
    esi_hex_encode(mac, sizeof(mac), out_hex);
    memset(mac, 0, sizeof(mac));
    return 0;
}

static int esi_subreq_verify_cb(lsi_session_t *session, char *out_ip, size_t out_cap)
{
    if (!session || !out_ip || out_cap < 2)
        return -1;
    out_ip[0] = '\0';

    int ip_len = 0;
    const char *raw_ip = lsi_session_get_req_header_by_name(
        session, ESI_CLIENT_IP_HDR, (int)(sizeof(ESI_CLIENT_IP_HDR) - 1), &ip_len);
    int ts_len = 0;
    const char *raw_ts = lsi_session_get_req_header_by_name(session, ESI_TS_HDR,
                                                            (int)(sizeof(ESI_TS_HDR) - 1), &ts_len);
    int sig_len = 0;
    const char *raw_sig = lsi_session_get_req_header_by_name(
        session, ESI_SIG_HDR, (int)(sizeof(ESI_SIG_HDR) - 1), &sig_len);
    if (!raw_ip || ip_len <= 0 || ip_len >= 64 || !raw_ts || ts_len <= 0 || ts_len > 20 ||
        !raw_sig || sig_len != 64)
        return -1;

    int64_t ts = 0;
    if (esi_parse_ts_header(raw_ts, ts_len, &ts) != 0)
        return -1;
    int64_t now = (int64_t)time(NULL);
    if (ts > now) {
        if (ts - now > ESI_SIG_MAX_SKEW_SECS)
            return -1;
    } else {
        if (now - ts > ESI_SIG_MAX_SKEW_SECS)
            return -1;
    }
    char ts_copy[24];
    memcpy(ts_copy, raw_ts, (size_t)ts_len);
    ts_copy[ts_len] = '\0';

    char ip_copy[64];
    memcpy(ip_copy, raw_ip, (size_t)ip_len);
    ip_copy[ip_len] = '\0';
    char norm_ip[64];
    if (htaccess_ip_normalize(ip_copy, norm_ip, sizeof(norm_ip)) != 0)
        return -1;

    int host_len = 0;
    const char *raw_host = lsi_session_get_req_header_by_name(session, "Host", 4, &host_len);
    if (!raw_host || host_len <= 0 || host_len >= 256)
        return -1;
    char host_raw[256];
    memcpy(host_raw, raw_host, (size_t)host_len);
    host_raw[host_len] = '\0';
    if (!valid_host_hdr(host_raw))
        return -1;
    char host_norm[256];
    esi_normalize_host(host_raw, (size_t)host_len, host_norm, sizeof(host_norm));

    /* Prefer raw original request-target (includes query string and survives
     * internal rewrites); fall back to uri + query_string if unavailable. */
    char full_uri[4096];
    const char *path = NULL;
    size_t path_len = 0;
    const char *qs = "";
    size_t qs_len = 0;
    int org_n = lsi_session_get_org_uri(session, full_uri, (int)sizeof(full_uri));
    if (org_n == -2)
        return -1;
    if (org_n > 0) {
        const char *q = (const char *)memchr(full_uri, '?', (size_t)org_n);
        if (q) {
            path = full_uri;
            path_len = (size_t)(q - full_uri);
            qs = q + 1;
            qs_len = (size_t)((full_uri + org_n) - qs);
        } else {
            path = full_uri;
            path_len = (size_t)org_n;
        }
    } else {
        int uri_len = 0;
        const char *uri = lsi_session_get_uri(session, &uri_len);
        if (!uri || uri_len <= 0 || uri_len >= (int)sizeof(full_uri))
            return -1;
        memcpy(full_uri, uri, (size_t)uri_len);
        full_uri[uri_len] = '\0';
        const char *q = (const char *)memchr(full_uri, '?', (size_t)uri_len);
        if (q) {
            path = full_uri;
            path_len = (size_t)(q - full_uri);
            qs = q + 1;
            qs_len = (size_t)((full_uri + uri_len) - qs);
            int s_qlen = 0;
            const char *s_qs = lsi_session_get_query_string(session, &s_qlen);
            if (s_qs && s_qlen > 0 && ((size_t)s_qlen != qs_len || memcmp(s_qs, qs, qs_len) != 0))
                return -1;
        } else {
            path = full_uri;
            path_len = (size_t)uri_len;
            int s_qlen = 0;
            const char *s_qs = lsi_session_get_query_string(session, &s_qlen);
            if (s_qs && s_qlen > 0) {
                qs = s_qs;
                qs_len = (size_t)s_qlen;
            }
        }
    }
    if (!path || path_len == 0 || path[0] != '/')
        return -1;

    char expected_hex[65];
    if (esi_compute_subreq_sig(norm_ip, host_norm, path, path_len, qs, qs_len, ts_copy,
                               expected_hex) != 0)
        return -1;
    if (bc_cteq((const uint8_t *)raw_sig, (const uint8_t *)expected_hex, 64) != 1)
        return -1;

    size_t nlen = strlen(norm_ip);
    if (nlen >= out_cap)
        return -1;
    memcpy(out_ip, norm_ip, nlen + 1u);
    return 0;
}

char *esi_dyn_fetch_with_client_ip(const char *uri, const char *host_hdr, const char *cookie_hdr,
                                   const char *parent_client_ip, int deadline_ms)
{
    if (!uri || uri[0] != '/')
        return NULL;
    if (deadline_ms <= 0)
        deadline_ms = 1;

    esi_fail_why[0] = '\0';
    int attempts = 0;

    if (!esi_dyn_uri_valid(uri)) {
        snprintf(esi_fail_why, sizeof(esi_fail_why), "invalid uri");
        goto fail_log;
    }
    if (!valid_host_hdr(host_hdr) || has_crlf_or_ctl(cookie_hdr)) {
        snprintf(esi_fail_why, sizeof(esi_fail_why), "header injection rejected");
        goto fail_log;
    }

    const char *effective_host = (host_hdr && host_hdr[0]) ? host_hdr : "localhost";
    char sig_hdr_buf[256];
    sig_hdr_buf[0] = '\0';
    if (parent_client_ip && parent_client_ip[0]) {
        char norm_ip[64];
        char host_norm[256];
        char ts_str[24];
        char sig_hex[65];
        int64_t now_ts = (int64_t)time(NULL);
        snprintf(ts_str, sizeof(ts_str), "%lld", (long long)now_ts);
        esi_normalize_host(effective_host, strlen(effective_host), host_norm, sizeof(host_norm));
        const char *q = strchr(uri, '?');
        size_t path_len = q ? (size_t)(q - uri) : strlen(uri);
        const char *qs = q ? (q + 1) : "";
        size_t qs_len = q ? strlen(qs) : 0;
        if (htaccess_ip_normalize(parent_client_ip, norm_ip, sizeof(norm_ip)) != 0 ||
            esi_compute_subreq_sig(norm_ip, host_norm, uri, path_len, qs, qs_len, ts_str,
                                   sig_hex) != 0) {
            snprintf(esi_fail_why, sizeof(esi_fail_why), "subreq sign failed");
            goto fail_log;
        }
        int sn = snprintf(sig_hdr_buf, sizeof(sig_hdr_buf), "%s: %s\r\n%s: %s\r\n%s: %s\r\n",
                          ESI_CLIENT_IP_HDR, norm_ip, ESI_TS_HDR, ts_str, ESI_SIG_HDR, sig_hex);
        if (sn <= 0 || (size_t)sn >= sizeof(sig_hdr_buf)) {
            snprintf(esi_fail_why, sizeof(esi_fail_why), "subreq sig hdr overflow");
            goto fail_log;
        }
    }

    struct sockaddr_storage addr;
    socklen_t addr_len = 0;
    if (loopback_addr(&addr, &addr_len) != 0) {
        snprintf(esi_fail_why, sizeof(esi_fail_why), "bad loopback addr");
        goto fail_log;
    }

    struct {
        char req[4096];
        char first_buf[4096];
    } *fsc = malloc(sizeof(*fsc));
    if (!fsc) {
        snprintf(esi_fail_why, sizeof(esi_fail_why), "oom");
        goto fail_log;
    }

    int req_n =
        snprintf(fsc->req, sizeof(fsc->req),
                 "GET %s HTTP/1.1\r\n"
                 "Host: %s\r\n"
                 "Accept-Encoding: identity\r\n"
                 "X-LiteHttpd-Esi-Subrequest: 1\r\n"
                 "%s"
                 "Connection: close\r\n"
                 "%s%s%s"
                 "\r\n",
                 uri, effective_host, sig_hdr_buf, (cookie_hdr && cookie_hdr[0]) ? "Cookie: " : "",
                 (cookie_hdr && cookie_hdr[0]) ? cookie_hdr : "",
                 (cookie_hdr && cookie_hdr[0]) ? "\r\n" : "");
    if (req_n <= 0 || req_n >= (int)sizeof(fsc->req)) {
        free(fsc);
        snprintf(esi_fail_why, sizeof(esi_fail_why), "request build overflow");
        goto fail_log;
    }
    size_t req_len = (size_t)req_n;

    uint64_t started = now_ms();
    uint64_t total_deadline = started + (uint64_t)deadline_ms;
    uint64_t next_hedge_at = started;

    hedge_slot_t slots[ESI_FETCH_MAX_ATTEMPTS];
    for (int i = 0; i < ESI_FETCH_MAX_ATTEMPTS; i++) {
        slots[i].fd = -1;
        slots[i].state = SLOT_UNUSED;
        slots[i].sent = 0;
    }

    int active = 0;
    int fatal = 0;
    int winner_fd = -1;
    size_t first_len = 0;

    while (winner_fd < 0 && !fatal) {
        uint64_t now = now_ms();
        if (now >= total_deadline)
            break;

        if (attempts < ESI_FETCH_MAX_ATTEMPTS && now >= next_hedge_at) {
            fetch_status_t st =
                hedge_open_slot(&slots[attempts], &addr, addr_len, fsc->req, req_len);
            attempts++;
            next_hedge_at = now_ms() + ESI_FETCH_HEDGE_INTERVAL_MS;
            if (st == FETCH_FATAL) {
                fatal = 1;
                break;
            }
            if (st == FETCH_OK)
                active++;
        }

        if (active == 0 && attempts >= ESI_FETCH_MAX_ATTEMPTS)
            break;

        now = now_ms();
        if (now >= total_deadline)
            break;

        uint64_t wait_until = total_deadline;
        if (attempts < ESI_FETCH_MAX_ATTEMPTS && next_hedge_at < wait_until)
            wait_until = next_hedge_at;

        int timeout_ms = (wait_until > now) ? (int)(wait_until - now) : 0;

        struct pollfd pfds[ESI_FETCH_MAX_ATTEMPTS];
        int slot_map[ESI_FETCH_MAX_ATTEMPTS];
        int nfds = 0;
        for (int i = 0; i < attempts; i++) {
            if (slots[i].state == SLOT_UNUSED || slots[i].fd < 0)
                continue;
            pfds[nfds].fd = slots[i].fd;
            pfds[nfds].events = (slots[i].state == SLOT_WAITING) ? POLLIN : POLLOUT;
            pfds[nfds].revents = 0;
            slot_map[nfds] = i;
            nfds++;
        }

        int prc = poll(nfds > 0 ? pfds : NULL, (nfds_t)nfds, timeout_ms);
        if (prc < 0 && errno == EINTR)
            continue;
        if (prc <= 0)
            continue;

        for (int k = 0; k < nfds; k++) {
            if (pfds[k].revents == 0)
                continue;
            hedge_slot_t *s = &slots[slot_map[k]];
            if (s->state == SLOT_CONNECTING) {
                int soerr = 0;
                socklen_t slen = sizeof(soerr);
                if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) < 0 || soerr != 0) {
                    snprintf(esi_fail_why, sizeof(esi_fail_why), "connect so_error=%d", soerr);
                    close_fd_rst(s->fd);
                    s->fd = -1;
                    s->state = SLOT_UNUSED;
                    active--;
                    if (soerr == ECONNREFUSED || soerr == ENETUNREACH || soerr == EHOSTUNREACH) {
                        fatal = 1;
                        break;
                    }
                    continue;
                }
                s->state = SLOT_SENDING;
                /* Fall through to send immediately while socket is writable */
            }
            if (s->state == SLOT_SENDING) {
                fetch_status_t st = hedge_try_send(s, fsc->req, req_len);
                if (st == FETCH_FATAL) {
                    active--;
                    fatal = 1;
                    break;
                }
                if (st == FETCH_RETRYABLE) {
                    active--;
                    continue;
                }
                continue;
            }
            if (s->state == SLOT_WAITING) {
                ssize_t r = recv(s->fd, fsc->first_buf, sizeof(fsc->first_buf), 0);
                if (r > 0) {
                    winner_fd = s->fd;
                    first_len = (size_t)r;
                    s->fd = -1;
                    s->state = SLOT_UNUSED;
                    active--;
                    break;
                }
                if (r < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
                    continue;
                if (r == 0)
                    snprintf(esi_fail_why, sizeof(esi_fail_why), "empty/timeout response");
                else
                    snprintf(esi_fail_why, sizeof(esi_fail_why), "recv errno=%d", errno);
                close_fd_rst(s->fd);
                s->fd = -1;
                s->state = SLOT_UNUSED;
                active--;
            }
        }
    }

    /* RST-close all losing / unaccepted sockets immediately so self-landed
     * connections in our own listen backlog are discarded before we return. */
    for (int i = 0; i < ESI_FETCH_MAX_ATTEMPTS; i++) {
        if (slots[i].fd >= 0) {
            close_fd_rst(slots[i].fd);
            slots[i].fd = -1;
        }
    }

    if (winner_fd >= 0) {
        char *body =
            esi_read_and_parse_winner(winner_fd, fsc->first_buf, first_len, total_deadline);
        free(fsc);
        if (body)
            return body;
    } else {
        free(fsc);
        if (!esi_fail_why[0])
            snprintf(esi_fail_why, sizeof(esi_fail_why), "empty/timeout response");
    }

fail_log:
    lsi_log(NULL, LSI_LOG_WARN,
            "mod_htaccess: dynamic ESI include failed after %d attempts "
            "in %dms (uri=%s why=%s) — fragment spliced empty (fail-open)",
            attempts, deadline_ms, uri, esi_fail_why[0] ? esi_fail_why : "unknown");
    return NULL;
}

char *esi_dyn_fetch_default(const char *uri, const char *host_hdr, const char *cookie_hdr,
                            int deadline_ms)
{
    return esi_dyn_fetch_with_client_ip(uri, host_hdr, cookie_hdr, NULL, deadline_ms);
}

__attribute__((constructor)) static void esi_fetch_init(void)
{
    if (!esi_dyn_fetch_fn)
        esi_dyn_fetch_fn = esi_dyn_fetch_default;
    htaccess_esi_subreq_set_verifier(esi_subreq_verify_cb);
}
