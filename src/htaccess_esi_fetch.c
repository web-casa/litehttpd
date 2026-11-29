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
#include "ls.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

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
    size_t cap = ESI_DYN_BODY_MAX + 8192;
    char *resp = (char *)malloc(cap + 1);
    if (!resp) {
        close_fd_rst(fd);
        snprintf(esi_fail_why, sizeof(esi_fail_why), "oom");
        return NULL;
    }

    size_t len = (first_len <= cap) ? first_len : cap;
    memcpy(resp, first_buf, len);
    int saw_eof = 0;
    int hit_cap = (len >= cap) ? 1 : 0;

    while (!hit_cap) {
        if (!wait_fd(fd, POLLIN, total_deadline))
            break;
        ssize_t r = recv(fd, resp + len, cap - len, 0);
        if (r == 0) {
            saw_eof = 1;
            break;
        }
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            break;
        }
        len += (size_t)r;
        if (len >= cap) {
            hit_cap = 1;
            break;
        }
    }
    if (saw_eof)
        close(fd);
    else
        close_fd_rst(fd);
    resp[len] = '\0';

    /* Once bytes arrived, this attempt hit a real worker — never amplify via retries. */
    if (len < 12 || memcmp(resp, "HTTP/1.", 7) != 0) {
        snprintf(esi_fail_why, sizeof(esi_fail_why), "short/non-http response len=%zu", len);
        free(resp);
        return NULL;
    }
    int status = atoi(resp + 9);
    if (status != 200) {
        snprintf(esi_fail_why, sizeof(esi_fail_why), "status=%d len=%zu", status, len);
        free(resp);
        return NULL;
    }

    char *body = strstr(resp, "\r\n\r\n");
    if (!body) {
        snprintf(esi_fail_why, sizeof(esi_fail_why), "no header terminator len=%zu", len);
        free(resp);
        return NULL;
    }
    const char *hdr_end = body;
    body += 4;
    size_t body_len = len - (size_t)(body - resp);
    if (body_len > ESI_DYN_BODY_MAX) {
        snprintf(esi_fail_why, sizeof(esi_fail_why), "body exceeds limit (%zu > %d)", body_len,
                 ESI_DYN_BODY_MAX);
        free(resp);
        return NULL;
    }

    long long expected_cl = -1;
    for (const char *h = resp; h && h < hdr_end;) {
        const char *eol = strstr(h, "\r\n");
        if (!eol || eol > hdr_end)
            eol = hdr_end;
        if (strncasecmp(h, "Transfer-Encoding:", 18) == 0) {
            snprintf(esi_fail_why, sizeof(esi_fail_why), "chunked response rejected");
            free(resp);
            return NULL;
        }
        if (strncasecmp(h, "Content-Encoding:", 17) == 0) {
            const char *v = h + 17;
            while (v < eol && (*v == ' ' || *v == '\t'))
                v++;
            size_t vlen = (size_t)(eol - v);
            while (vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t'))
                vlen--;
            if (vlen > 0 && !(vlen == 8 && strncasecmp(v, "identity", 8) == 0)) {
                snprintf(esi_fail_why, sizeof(esi_fail_why), "compressed fragment rejected");
                free(resp);
                return NULL;
            }
        }
        if (strncasecmp(h, "Content-Length:", 15) == 0) {
            if (expected_cl >= 0) {
                snprintf(esi_fail_why, sizeof(esi_fail_why), "duplicate content-length");
                free(resp);
                return NULL;
            }
            const char *v = h + 15;
            while (v < eol && (*v == ' ' || *v == '\t'))
                v++;
            const char *vend = eol;
            while (vend > v && (vend[-1] == ' ' || vend[-1] == '\t'))
                vend--;
            char *ep = NULL;
            long long cl = strtoll(v, &ep, 10);
            if (ep == v || ep != vend || cl < 0 || cl > ESI_DYN_BODY_MAX) {
                snprintf(esi_fail_why, sizeof(esi_fail_why), "invalid content-length");
                free(resp);
                return NULL;
            }
            expected_cl = cl;
        }
        if (eol == hdr_end)
            break;
        h = eol + 2;
    }

    if (expected_cl >= 0) {
        if ((size_t)expected_cl > body_len) {
            snprintf(esi_fail_why, sizeof(esi_fail_why), "truncated body (%zu < %lld)", body_len,
                     expected_cl);
            free(resp);
            return NULL;
        }
        body_len = (size_t)expected_cl;
    } else if (!saw_eof && !hit_cap) {
        snprintf(esi_fail_why, sizeof(esi_fail_why), "timeout before eof");
        free(resp);
        return NULL;
    }

    memmove(resp, body, body_len);
    resp[body_len] = '\0';
    return resp;
}

char *esi_dyn_fetch_default(const char *uri, const char *host_hdr, const char *cookie_hdr,
                            int deadline_ms)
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

    struct sockaddr_storage addr;
    socklen_t addr_len = 0;
    if (loopback_addr(&addr, &addr_len) != 0) {
        snprintf(esi_fail_why, sizeof(esi_fail_why), "bad loopback addr");
        goto fail_log;
    }

    char req[4096];
    int req_n = snprintf(req, sizeof(req),
                         "GET %s HTTP/1.1\r\n"
                         "Host: %s\r\n"
                         "Accept-Encoding: identity\r\n"
                         "X-LiteHttpd-Esi-Subrequest: 1\r\n"
                         "Connection: close\r\n"
                         "%s%s%s"
                         "\r\n",
                         uri, (host_hdr && host_hdr[0]) ? host_hdr : "localhost",
                         (cookie_hdr && cookie_hdr[0]) ? "Cookie: " : "",
                         (cookie_hdr && cookie_hdr[0]) ? cookie_hdr : "",
                         (cookie_hdr && cookie_hdr[0]) ? "\r\n" : "");
    if (req_n <= 0 || req_n >= (int)sizeof(req)) {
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
    char first_buf[4096];
    size_t first_len = 0;

    while (winner_fd < 0 && !fatal) {
        uint64_t now = now_ms();
        if (now >= total_deadline)
            break;

        if (attempts < ESI_FETCH_MAX_ATTEMPTS && now >= next_hedge_at) {
            fetch_status_t st = hedge_open_slot(&slots[attempts], &addr, addr_len, req, req_len);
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
                fetch_status_t st = hedge_try_send(s, req, req_len);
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
                ssize_t r = recv(s->fd, first_buf, sizeof(first_buf), 0);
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
        char *body = esi_read_and_parse_winner(winner_fd, first_buf, first_len, total_deadline);
        if (body)
            return body;
    } else if (!esi_fail_why[0]) {
        snprintf(esi_fail_why, sizeof(esi_fail_why), "empty/timeout response");
    }

fail_log:
    lsi_log(NULL, LSI_LOG_WARN,
            "mod_htaccess: dynamic ESI include failed after %d attempts "
            "in %dms (uri=%s why=%s) — fragment spliced empty (fail-open)",
            attempts, deadline_ms, uri, esi_fail_why[0] ? esi_fail_why : "unknown");
    return NULL;
}

__attribute__((constructor)) static void esi_fetch_init(void)
{
    if (!esi_dyn_fetch_fn)
        esi_dyn_fetch_fn = esi_dyn_fetch_default;
}
