/**
 * htaccess_firewall_client.c — UDS client for litehttpd-firewalld daemon.
 *
 * Sends block/unblock commands to the Rust firewall daemon over a Unix
 * domain socket. The protocol is line-based: "b,<ip>[,ttl]\n" to block,
 * "u,<ip>\n" to unblock; the daemon answers "ok\n" or "err,<reason>\n".
 *
 * Design constraints:
 *  - This runs on the request path (brute-force/rate-limit threshold
 *    escalation), so a wedged daemon must never wedge the server: every
 *    command opens a fresh connection with a 100ms connect/send timeout and a
 *    200ms reply timeout. On any failure the caller falls back to the ordinary
 *    application-level block.
 *  - A fresh connection per command also survives daemon restarts without
 *    stale-fd bookkeeping; UDS connect cost is negligible for an event that
 *    fires once per blocked attacker, not per request.
 */
#include "htaccess_firewall_client.h"
#include "htaccess_metrics.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
#include <poll.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>

static int fw_v4_is_reserved(uint32_t h)
{
    /* Reject unspecified (0.0.0.0/8), loopback (127.0.0.0/8), link-local
     * (169.254.0.0/16), multicast (224.0.0.0/4), broadcast/reserved (240/4). */
    uint8_t first = (uint8_t)(h >> 24);
    uint8_t second = (uint8_t)((h >> 16) & 0xFFu);
    if (first == 0 || first == 127 || first >= 224)
        return 1;
    if (first == 169 && second == 254)
        return 1;
    return 0;
}

static int fw_ip_is_valid_target(const char *ip, int reject_reserved)
{
    if (!ip || !ip[0])
        return 0;
    struct in_addr a4;
    if (inet_pton(AF_INET, ip, &a4) == 1) {
        if (reject_reserved && fw_v4_is_reserved(ntohl(a4.s_addr)))
            return 0;
        return 1;
    }
    struct in6_addr a6;
    if (inet_pton(AF_INET6, ip, &a6) == 1) {
        if (reject_reserved) {
            if (IN6_IS_ADDR_UNSPECIFIED(&a6) || IN6_IS_ADDR_LOOPBACK(&a6) ||
                IN6_IS_ADDR_LINKLOCAL(&a6) || IN6_IS_ADDR_MULTICAST(&a6))
                return 0;
            if (IN6_IS_ADDR_V4MAPPED(&a6)) {
                uint32_t v4 = ((uint32_t)a6.s6_addr[12] << 24) | ((uint32_t)a6.s6_addr[13] << 16) |
                              ((uint32_t)a6.s6_addr[14] << 8) | (uint32_t)a6.s6_addr[15];
                if (fw_v4_is_reserved(v4))
                    return 0;
            }
        }
        return 1;
    }
    return 0;
}

#define FW_CONNECT_TIMEOUT_MS 100
#define FW_REPLY_TIMEOUT_MS 200

static const char *fw_sock_path(void)
{
    /* Same override the Rust daemon honours (LITEHTTPD_FW_SOCK); lets tests
     * point both sides at a temp path without root privileges. */
    const char *env = getenv("LITEHTTPD_FW_SOCK");
    return (env && env[0]) ? env : FW_SOCK_PATH;
}

static int fw_connect_once(void)
{
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    const char *path = fw_sock_path();
    int pn = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (pn <= 0 || (size_t)pn >= sizeof(addr.sun_path))
        return -1;

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;

    /* SO_SNDTIMEO/SO_RCVTIMEO do NOT bound connect() on AF_UNIX — a full
     * listen backlog would stall the worker forever. Connect non-blocking
     * under a poll deadline, then restore blocking mode for the send and
     * receive phases (which the socket timeouts below do bound). */
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(fd);
        return -1;
    }

    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    if (rc < 0) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        if (poll(&pfd, 1, FW_CONNECT_TIMEOUT_MS) != 1) {
            close(fd);
            return -1;
        }
        int soerr = 0;
        socklen_t slen = sizeof(soerr);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) < 0 || soerr != 0) {
            close(fd);
            return -1;
        }
    }

    if (fcntl(fd, F_SETFL, flags) < 0) {
        close(fd);
        return -1;
    }

    struct timeval snd_tv = {
        .tv_sec = FW_CONNECT_TIMEOUT_MS / 1000,
        .tv_usec = (FW_CONNECT_TIMEOUT_MS % 1000) * 1000,
    };
    struct timeval rcv_tv = {
        .tv_sec = FW_REPLY_TIMEOUT_MS / 1000,
        .tv_usec = (FW_REPLY_TIMEOUT_MS % 1000) * 1000,
    };
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd_tv, sizeof(snd_tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcv_tv, sizeof(rcv_tv));
    return fd;
}

/**
 * Probe whether the firewall daemon socket is present and accepting
 * connections. Cheap enough for an init-time capability check.
 */
int fw_client_init(void)
{
    int fd = fw_connect_once();
    if (fd < 0)
        return -1;
    close(fd);
    return 0;
}

int fw_client_is_available(void)
{
    return fw_client_init() == 0;
}

/* Returns 0 on "ok", -2 on legacy 3-arg syntax rejection, -1 on runtime/transport failure. */
static int fw_send(const char *cmd, size_t cmd_len)
{
    int fd = fw_connect_once();
    if (fd < 0)
        return -1;

    int rc = -1;
#ifdef MSG_NOSIGNAL
    ssize_t sent = send(fd, cmd, cmd_len, MSG_NOSIGNAL);
#else
    ssize_t sent = write(fd, cmd, cmd_len);
#endif
    if (sent == (ssize_t)cmd_len) {
        char resp[128];
        ssize_t r = read(fd, resp, sizeof(resp) - 1);
        if (r > 0) {
            resp[r] = '\0';
            if (strncmp(resp, "ok", 2) == 0)
                rc = 0;
            else if (strncmp(resp, "err unknown:", 12) == 0 ||
                     strstr(resp, "too many arguments") != NULL)
                rc = -2;
        }
    }
    close(fd);
    return rc;
}

static int fw_valid_source(const char *source)
{
    if (!source || !source[0])
        return 0;
    return strcmp(source, "brute-force") == 0 || strcmp(source, "rate-limit") == 0 ||
           strcmp(source, "bot-challenge") == 0 || strcmp(source, "manual") == 0;
}

int fw_client_block(const char *ip, int ttl_seconds)
{
    if (!fw_ip_is_valid_target(ip, 1))
        return -1;

    char cmd[FW_CMD_MAX];
    int n;
    if (ttl_seconds > 0)
        n = snprintf(cmd, sizeof(cmd), "b,%s,%d\n", ip, ttl_seconds);
    else
        n = snprintf(cmd, sizeof(cmd), "b,%s\n", ip);

    if (n <= 0 || n >= (int)sizeof(cmd))
        return -1;

    int rc = fw_send(cmd, (size_t)n);
    if (rc != 0) {
        LHT_METRICS_INC(firewalld_notify_errors_total);
        return -1;
    }
    return 0;
}

int fw_client_block_with_source(const char *ip, int ttl_seconds, const char *source)
{
    if (!fw_ip_is_valid_target(ip, 1))
        return -1;

    if (fw_valid_source(source)) {
        char cmd[FW_CMD_MAX];
        int n;
        if (ttl_seconds > 0)
            n = snprintf(cmd, sizeof(cmd), "b,%s,%d,%s\n", ip, ttl_seconds, source);
        else
            n = snprintf(cmd, sizeof(cmd), "b,%s,0,%s\n", ip, source);
        if (n > 0 && n < (int)sizeof(cmd)) {
            int rc = fw_send(cmd, (size_t)n);
            if (rc == 0)
                return 0;
            if (rc == -1) {
                /* Runtime rejection ("err busy", "err b ...: protected", etc.) or
                 * transport/timeout failure — do not double-send a 3-arg command. */
                LHT_METRICS_INC(firewalld_notify_errors_total);
                return -1;
            }
        }
    }
    /* Graceful fallback to 3-arg protocol only when legacy daemon rejected 4-arg syntax (-2) */
    return fw_client_block(ip, ttl_seconds);
}

int fw_client_unblock(const char *ip)
{
    if (!fw_ip_is_valid_target(ip, 0))
        return -1;

    char cmd[FW_CMD_MAX];
    int n = snprintf(cmd, sizeof(cmd), "u,%s\n", ip);
    if (n <= 0 || n >= (int)sizeof(cmd))
        return -1;

    int rc = fw_send(cmd, (size_t)n);
    if (rc != 0) {
        LHT_METRICS_INC(firewalld_notify_errors_total);
        return -1;
    }
    return 0;
}

void fw_client_shutdown(void)
{
    /* Stateless since 1.1: connections are per-command, nothing to close. */
}
