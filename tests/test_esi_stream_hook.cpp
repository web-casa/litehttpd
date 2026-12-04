/**
 * test_esi_stream_hook.cpp — unit tests for the ESI body-filter hooks.
 *
 * These pin the stream-filter contract learned from OLS's modgzip:
 *   - a filter must FORWARD bytes via stream_write (returning len1 alone
 *     drops the body — the exact regression fixed in 2c9654c)
 *   - EOF arrives as flag_in & LSI_CBFI_EOF in the RECV hook
 *   - backpressure (write accepted < offered) parks the remainder and
 *     reports LSI_CBFO_BUFFERED + zero consumption
 *
 * The hooks are exercised through the ht_stream_write test seam; the
 * gate is primed via mod_htaccess_test_prime with real directive lists.
 */
#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_metrics.h"
}

extern "C" {
#include "htaccess_directive.h"
#include "htaccess_parser.h"
#include "htaccess_stream.h"
#include "htaccess_esi.h"

extern lsi_module_t litehttpd_htaccess;
int mod_htaccess_cleanup(lsi_module_t *pModule);
int on_recv_resp_body_esi_hook(lsi_param_t *param);
int on_rcvd_resp_body_esi_hook(lsi_param_t *param);
void mod_htaccess_test_prime(lsi_session_t *session, htaccess_directive_t *dirs);
}

namespace {

struct RecordedWrite {
    std::string data; /* includes "" for the NULL end-of-stream marker */
    bool is_eof_marker;
};

std::vector<RecordedWrite> g_writes;
int g_accept_limit = -1; /* -2: return -1 error; -1: accept all; >=0: cap per write */

static int record_write(lsi_param_t *, const char *buf, int len)
{
    if (g_accept_limit == -2)
        return -1;
    if (buf == NULL && len == 0) {
        g_writes.push_back({"", true});
        return 0;
    }
    if (g_accept_limit >= 0 && len > g_accept_limit)
        len = g_accept_limit;
    g_writes.push_back({std::string(buf, (size_t)len), false});
    return len;
}

static std::string all_data()
{
    std::string s;
    for (auto &w : g_writes)
        if (!w.is_eof_marker)
            s += w.data;
    return s;
}

htaccess_directive_t *make_esi_enable(const char *v)
{
    auto *d = static_cast<htaccess_directive_t *>(calloc(1, sizeof(htaccess_directive_t)));
    d->type = DIR_ESI_ENABLE;
    d->value = strdup(v);
    d->line_number = 1;
    return d;
}

void free_dirs(htaccess_directive_t *h)
{
    while (h) {
        htaccess_directive_t *n = h->next;
        free(h->name);
        free(h->value);
        free(h);
        h = n;
    }
}

class EsiStreamHookTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        session_.reset();
        g_writes.clear();
        g_accept_limit = -1;
        ht_stream_write_test_fn = record_write;
        /* the gate needs a docroot for includes (fail-closed without one) */
        session_.set_doc_root("/tmp");
    }
    void TearDown() override
    {
        esi_dyn_fetch_fn = esi_dyn_fetch_default;
        ht_stream_write_test_fn = NULL;
        /* release any context the hooks created */
        lsi_param_t fin{};
        fin.session = session_.handle();
        on_rcvd_resp_body_esi_hook(&fin);
    }

    lsi_param_t make_param(const char *data, int len, int flag_in = 0)
    {
        lsi_param_t p{};
        p.session = session_.handle();
        p.ptr1 = data;
        p.len1 = len;
        p.flag_in = flag_in;
        int *fout = &flag_out_;
        p.flag_out = fout;
        flag_out_ = 0;
        return p;
    }

    MockSession session_;
    int flag_out_ = 0;
};

} // namespace

/* ------------------------------------------------------------------ */
/*  The critical regression: bypass must FORWARD, not just consume.    */
/* ------------------------------------------------------------------ */

TEST_F(EsiStreamHookTest, BypassForwardsChunkDownstream)
{
    /* No EsiEnable directive: the gate must fail, and the chunk must
     * still be forwarded byte-for-byte. Returning len1 without a write
     * drops the body (modgzip contract). */
    mod_htaccess_test_prime(session_.handle(), make_esi_enable("off"));

    const char body[] = "plain content, no esi";
    auto p = make_param(body, (int)strlen(body));
    int rc = on_recv_resp_body_esi_hook(&p);

    EXPECT_EQ(rc, (int)strlen(body));
    ASSERT_GE(g_writes.size(), 1u);
    EXPECT_EQ(all_data(), std::string(body));
}

TEST_F(EsiStreamHookTest, NoDirectivesAtAllStillForwards)
{
    /* Gate never evaluated a list (NULL directives): forward unchanged. */
    lsi_param_t p{};
    p.session = session_.handle();
    p.ptr1 = "x";
    p.len1 = 1;
    int rc = on_recv_resp_body_esi_hook(&p);
    EXPECT_EQ(rc, 1);
    EXPECT_EQ(all_data(), "x");
}

/* ------------------------------------------------------------------ */
/*  Active filter: comment stripped, EOF finishes the stream.          */
/* ------------------------------------------------------------------ */

TEST_F(EsiStreamHookTest, ActiveStripsCommentAndEndsStreamAtEof)
{
    mod_htaccess_test_prime(session_.handle(), make_esi_enable("on"));
    lsi_session_set_resp_content_type(session_.handle(), "text/html", 9);

    const char part1[] = "A<esi:comment>hidden</esi:comment>B";
    auto p1 = make_param(part1, (int)strlen(part1));
    int rc1 = on_recv_resp_body_esi_hook(&p1);
    EXPECT_EQ(rc1, (int)strlen(part1));

    const char part2[] = "tail";
    auto p2 = make_param(part2, (int)strlen(part2), LSI_CBFI_EOF);
    int rc2 = on_recv_resp_body_esi_hook(&p2);
    EXPECT_EQ(rc2, (int)strlen(part2));

    EXPECT_EQ(all_data(), "ABtail");
    /* end-of-stream marker was sent exactly once */
    int markers = 0;
    for (auto &w : g_writes)
        if (w.is_eof_marker)
            markers++;
    EXPECT_EQ(markers, 1);
}

/* ------------------------------------------------------------------ */
/*  Backpressure: partial accept parks remainder and signals BUFFERED. */
/* ------------------------------------------------------------------ */

TEST_F(EsiStreamHookTest, BackpressureParksRemainderAndRequestsReinvocation)
{
    mod_htaccess_test_prime(session_.handle(), make_esi_enable("on"));
    lsi_session_set_resp_content_type(session_.handle(), "text/html", 9);

    const char body[] = "hello world body";
    auto p1 = make_param(body, (int)strlen(body));
    g_accept_limit = 5; /* downstream accepts only 5 bytes per write */
    int rc1 = on_recv_resp_body_esi_hook(&p1);
    /* Input IS consumed (transformed once); only its output is parked.
     * Returning 0 here would make OLS re-deliver the chunk and double
     * the output. */
    EXPECT_EQ(rc1, (int)strlen(body));
    EXPECT_NE(p1.flag_out && (*p1.flag_out & LSI_CBFO_BUFFERED), 0);
    ASSERT_EQ(g_writes.size(), 1u);
    EXPECT_EQ(g_writes[0].data, "hello");

    /* OLS delivers the NEXT chunk (previous one was consumed): flush-first
     * must deliver the parked remainder before the new output. */
    g_accept_limit = -1; /* pressure released */
    const char next[] = "!";
    auto p2 = make_param(next, 1);
    int rc2 = on_recv_resp_body_esi_hook(&p2);
    EXPECT_EQ(rc2, 1);
    EXPECT_EQ(all_data(), "hello world body!");
}

/* ------------------------------------------------------------------ */
/*  Abort safety: RCVD hook releases the context without writing twice. */
/* ------------------------------------------------------------------ */

TEST_F(EsiStreamHookTest, AbortedResponseFlushesOnceViaSafetyNet)
{
    mod_htaccess_test_prime(session_.handle(), make_esi_enable("on"));
    lsi_session_set_resp_content_type(session_.handle(), "text/html", 9);

    const char body[] = "kept<esi:inc"; /* partial tag held at abort */
    auto p1 = make_param(body, (int)strlen(body));
    on_recv_resp_body_esi_hook(&p1);
    EXPECT_EQ(all_data(), "kept"); /* partial tag must not leak yet */

    /* No EOF chunk; RCVD fires as the safety net. */
    lsi_param_t fin{};
    fin.session = session_.handle();
    on_rcvd_resp_body_esi_hook(&fin);

    /* Fail-open flush: the never-completed tag is preserved literally. */
    EXPECT_EQ(all_data(), "kept<esi:inc");

    /* A second RCVD must not re-emit anything (context released). */
    size_t before = g_writes.size();
    on_rcvd_resp_body_esi_hook(&fin);
    EXPECT_EQ(g_writes.size(), before);
}

/* ------------------------------------------------------------------ */
/*  Dynamic includes: EOF join through the real hook (stub fetcher)    */
/* ------------------------------------------------------------------ */

static int g_dyn_calls;
static char *stub_fetch(const char *uri, const char *host, const char *cookie, int deadline_ms)
{
    (void)host;
    (void)cookie;
    (void)deadline_ms;
    g_dyn_calls++;
    if (strcmp(uri, "/frag.php?n=7") == 0)
        return strdup("DYNAMIC-7");
    return nullptr; /* everything else fails -> fail-open */
}

TEST_F(EsiStreamHookTest, DynamicIncludeJoinedAtEof)
{
    mod_htaccess_test_prime(session_.handle(), make_esi_enable("on"));
    lsi_session_set_resp_content_type(session_.handle(), "text/html", 9);

    esi_dyn_fetch_fn = stub_fetch;
    g_dyn_calls = 0;

    /* body chunk with a dynamic include + tail */
    const char body[] = "A<esi:include src=\"/frag.php?n=7\"/>B";
    auto p1 = make_param(body, (int)strlen(body));
    int rc1 = on_recv_resp_body_esi_hook(&p1);
    EXPECT_EQ(rc1, (int)strlen(body));
    /* held — nothing written downstream yet */
    EXPECT_EQ(all_data(), "");

    /* EOF chunk: join runs, fragment spliced, whole buffer emitted */
    const char tail[] = "";
    auto p2 = make_param(tail, 0, LSI_CBFI_EOF);
    on_recv_resp_body_esi_hook(&p2);

    EXPECT_EQ(g_dyn_calls, 1);
    EXPECT_EQ(all_data(), "ADYNAMIC-7B");
    int markers = 0;
    for (auto &w : g_writes)
        if (!w.is_eof_marker)
            markers++;
    EXPECT_EQ(markers, 1); /* single write of the joined buffer */
}

TEST_F(EsiStreamHookTest, DynamicIncludeFetchFailureFailsOpen)
{
    mod_htaccess_test_prime(session_.handle(), make_esi_enable("on"));
    lsi_session_set_resp_content_type(session_.handle(), "text/html", 9);

    esi_dyn_fetch_fn = stub_fetch; /* /missing.php -> nullptr */
    g_dyn_calls = 0;

    const char body[] = "A<esi:include src=\"/missing.php\"/>B";
    auto p1 = make_param(body, (int)strlen(body));
    on_recv_resp_body_esi_hook(&p1);
    const char tail[] = "";
    auto p2 = make_param(tail, 0, LSI_CBFI_EOF);
    on_recv_resp_body_esi_hook(&p2);

    EXPECT_EQ(g_dyn_calls, 1);
    EXPECT_EQ(all_data(), "AB"); /* tag removed, page completes */
}

TEST_F(EsiStreamHookTest, SubrequestMarker26BytesBlocksLoopAndResetsNextRequest)
{
    /* Request 1: carries X-LiteHttpd-Esi-Subrequest (26 bytes) -> dynamic tag dropped */
    mod_htaccess_test_prime(session_.handle(), make_esi_enable("on"));
    lsi_session_set_resp_content_type(session_.handle(), "text/html", 9);
    session_.add_request_header(ESI_SUBREQ_MARKER, "1");
    esi_dyn_fetch_fn = stub_fetch;
    g_dyn_calls = 0;

    const char body[] = "A<esi:include src=\"/frag.php?n=7\"/>B";
    auto p1 = make_param(body, (int)strlen(body), LSI_CBFI_EOF);
    on_recv_resp_body_esi_hook(&p1);
    EXPECT_EQ(g_dyn_calls, 0);
    EXPECT_EQ(all_data(), "AB");

    /* Request 2: fresh request WITHOUT marker -> subrequest flag MUST have reset */
    g_writes.clear();
    session_.reset();
    session_.set_doc_root("/tmp");
    mod_htaccess_test_prime(session_.handle(), make_esi_enable("on"));
    lsi_session_set_resp_content_type(session_.handle(), "text/html", 9);
    auto p2 = make_param(body, (int)strlen(body), LSI_CBFI_EOF);
    on_recv_resp_body_esi_hook(&p2);
    EXPECT_EQ(g_dyn_calls, 1);
    EXPECT_EQ(all_data(), "ADYNAMIC-7B");
}

TEST_F(EsiStreamHookTest, DynHoldingEmptyMiddleChunkDoesNotDropBody)
{
    mod_htaccess_test_prime(session_.handle(), make_esi_enable("on"));
    lsi_session_set_resp_content_type(session_.handle(), "text/html", 9);
    esi_dyn_fetch_fn = stub_fetch;
    g_dyn_calls = 0;

    const char c1[] = "A<esi:include src=\"/frag.php?n=7\"/>";
    auto p1 = make_param(c1, (int)strlen(c1));
    on_recv_resp_body_esi_hook(&p1);

    /* Middle chunk produces 0 output bytes (pure comment) — must stay held */
    const char c2[] = "<esi:comment>invisible</esi:comment>";
    auto p2 = make_param(c2, (int)strlen(c2));
    on_recv_resp_body_esi_hook(&p2);

    const char c3[] = "Z";
    auto p3 = make_param(c3, (int)strlen(c3), LSI_CBFI_EOF);
    on_recv_resp_body_esi_hook(&p3);

    EXPECT_EQ(g_dyn_calls, 1);
    EXPECT_EQ(all_data(), "ADYNAMIC-7Z");
}

/* ------------------------------------------------------------------ */
/*  Real loopback hedged fetcher (SO_REUSEPORT self-land + anti-DoS)   */
/* ------------------------------------------------------------------ */

namespace {

struct ScopedLoopbackEnv {
    explicit ScopedLoopbackEnv(uint16_t port)
    {
        char buf[64];
        snprintf(buf, sizeof(buf), "127.0.0.1:%u", (unsigned)port);
        setenv("LITEHTTPD_ESI_LOOPBACK", buf, 1);
    }
    ~ScopedLoopbackEnv()
    {
        unsetenv("LITEHTTPD_ESI_LOOPBACK");
    }
};

static int bind_ephemeral_loopback(uint16_t *port_out)
{
    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0)
        return -1;
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    if (bind(lfd, reinterpret_cast<struct sockaddr *>(&sin), sizeof(sin)) != 0 ||
        listen(lfd, 32) != 0) {
        close(lfd);
        return -1;
    }
    socklen_t slen = sizeof(sin);
    if (getsockname(lfd, reinterpret_cast<struct sockaddr *>(&sin), &slen) != 0) {
        close(lfd);
        return -1;
    }
    *port_out = ntohs(sin.sin_port);
    return lfd;
}

} // namespace

TEST(EsiDynFetchRealTest, HedgedFetchSurvivesFourSelfLandBlackholes)
{
    uint16_t port = 0;
    int lfd = bind_ephemeral_loopback(&port);
    ASSERT_GE(lfd, 0);
    ScopedLoopbackEnv env(port);

    std::atomic<bool> stop{false};
    std::atomic<int> accepted{0};
    std::thread srv([&]() {
        std::vector<int> held;
        while (!stop.load()) {
            struct pollfd pfd = {lfd, POLLIN, 0};
            if (poll(&pfd, 1, 50) <= 0)
                continue;
            int cfd = accept(lfd, nullptr, nullptr);
            if (cfd < 0)
                continue;
            int idx = accepted.fetch_add(1) + 1;
            if (idx <= 4) {
                /* Simulate SO_REUSEPORT self-landing: never send bytes */
                held.push_back(cfd);
            } else {
                char req[1024];
                (void)recv(cfd, req, sizeof(req), 0);
                const char resp[] = "HTTP/1.1 200 OK\r\n"
                                    "Content-Length: 9\r\n"
                                    "Connection: close\r\n"
                                    "\r\n"
                                    "HEDGED-OK";
                (void)send(cfd, resp, sizeof(resp) - 1, MSG_NOSIGNAL);
                close(cfd);
            }
        }
        for (int fd : held)
            close(fd);
    });

    char *body = esi_dyn_fetch_default("/frag.php?n=5", "localhost", nullptr, 3000);
    stop.store(true);
    srv.join();
    close(lfd);

    ASSERT_NE(body, nullptr);
    EXPECT_STREQ(body, "HEDGED-OK");
    EXPECT_GE(accepted.load(), 5);
    free(body);
}

TEST(EsiDynFetchRealTest, Deterministic404DoesNotAmplify)
{
    uint16_t port = 0;
    int lfd = bind_ephemeral_loopback(&port);
    ASSERT_GE(lfd, 0);
    ScopedLoopbackEnv env(port);

    std::atomic<bool> stop{false};
    std::atomic<int> accepted{0};
    std::thread srv([&]() {
        while (!stop.load()) {
            struct pollfd pfd = {lfd, POLLIN, 0};
            if (poll(&pfd, 1, 50) <= 0)
                continue;
            int cfd = accept(lfd, nullptr, nullptr);
            if (cfd < 0)
                continue;
            accepted.fetch_add(1);
            char req[1024];
            (void)recv(cfd, req, sizeof(req), 0);
            const char resp[] = "HTTP/1.1 404 Not Found\r\n"
                                "Content-Length: 4\r\n"
                                "Connection: close\r\n"
                                "\r\n"
                                "nope";
            (void)send(cfd, resp, sizeof(resp) - 1, MSG_NOSIGNAL);
            close(cfd);
        }
    });

    char *body = esi_dyn_fetch_default("/missing.php", "localhost", nullptr, 3000);
    stop.store(true);
    srv.join();
    close(lfd);

    EXPECT_EQ(body, nullptr);
    EXPECT_EQ(accepted.load(), 1);
}

TEST(EsiDynFetchRealTest, SlowFirstAttemptPreservedWhileHedgesBlackhole)
{
    uint16_t port = 0;
    int lfd = bind_ephemeral_loopback(&port);
    ASSERT_GE(lfd, 0);
    ScopedLoopbackEnv env(port);

    std::atomic<bool> stop{false};
    std::atomic<int> accepted{0};
    std::thread srv([&]() {
        std::vector<int> held;
        std::thread slow_worker;
        while (!stop.load()) {
            struct pollfd pfd = {lfd, POLLIN, 0};
            if (poll(&pfd, 1, 50) <= 0)
                continue;
            int cfd = accept(lfd, nullptr, nullptr);
            if (cfd < 0)
                continue;
            int idx = accepted.fetch_add(1) + 1;
            if (idx == 1) {
                /* First attempt is a slow 320ms PHP page (> 120ms hedge interval) */
                slow_worker = std::thread([cfd]() {
                    char req[1024];
                    (void)recv(cfd, req, sizeof(req), 0);
                    std::this_thread::sleep_for(std::chrono::milliseconds(320));
                    const char resp[] = "HTTP/1.1 200 OK\r\n"
                                        "Content-Length: 7\r\n"
                                        "Connection: close\r\n"
                                        "\r\n"
                                        "SLOW-OK";
                    (void)send(cfd, resp, sizeof(resp) - 1, MSG_NOSIGNAL);
                    close(cfd);
                });
            } else {
                /* All hedge attempts simulate self-landing blackholes */
                held.push_back(cfd);
            }
        }
        if (slow_worker.joinable())
            slow_worker.join();
        for (int fd : held)
            close(fd);
    });

    auto t0 = std::chrono::steady_clock::now();
    char *body = esi_dyn_fetch_default("/slow.php", "localhost", nullptr, 3000);
    auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0)
            .count();
    stop.store(true);
    srv.join();
    close(lfd);

    ASSERT_NE(body, nullptr);
    EXPECT_STREQ(body, "SLOW-OK");
    EXPECT_LT(elapsed_ms, 1500);
    EXPECT_GE(accepted.load(), 2);
    free(body);
}

/* Helper to serve a fixed raw HTTP response over a real loopback socket. */
static char *run_single_loopback_response(const std::string &raw, bool split_small = false)
{
    uint16_t port = 0;
    int lfd = bind_ephemeral_loopback(&port);
    if (lfd < 0)
        return nullptr;
    ScopedLoopbackEnv env(port);

    std::atomic<bool> stop{false};
    std::thread srv([&]() {
        while (!stop.load()) {
            struct pollfd pfd = {lfd, POLLIN, 0};
            if (poll(&pfd, 1, 50) <= 0)
                continue;
            int cfd = accept(lfd, nullptr, nullptr);
            if (cfd < 0)
                continue;
            char req[1024];
            (void)recv(cfd, req, sizeof(req), 0);
            if (split_small) {
                for (size_t off = 0; off < raw.size(); off += 13) {
                    size_t n = std::min<size_t>(13, raw.size() - off);
                    (void)send(cfd, raw.data() + off, n, MSG_NOSIGNAL);
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
            } else {
                size_t sent = 0;
                while (sent < raw.size()) {
                    ssize_t w = send(cfd, raw.data() + sent, raw.size() - sent, MSG_NOSIGNAL);
                    if (w <= 0)
                        break;
                    sent += (size_t)w;
                }
            }
            close(cfd);
        }
    });

    char *body = esi_dyn_fetch_default("/chunked.php", "localhost", nullptr, 3000);
    stop.store(true);
    srv.join();
    close(lfd);
    return body;
}

TEST(EsiDynFetchRealTest, ChunkedResponseWithExtensionsAndTrailersDecoded)
{
    uint64_t before_chunked = LHT_METRICS_LOAD(esi_includes_chunked_total);
    std::string raw = "HTTP/1.1 200 OK\r\n"
                      "Transfer-Encoding: chunked\r\n"
                      "Content-Type: text/html\r\n"
                      "\r\n"
                      "6;ext=1\r\n<span>\r\n"
                      "7\r\nDYNAMIC\r\n"
                      "7\r\n</span>\r\n"
                      "0;done=1\r\n"
                      "X-Trailer: ok\r\n"
                      "\r\n";
    char *body = run_single_loopback_response(raw, true);
    ASSERT_NE(body, nullptr);
    EXPECT_STREQ(body, "<span>DYNAMIC</span>");
    EXPECT_EQ(LHT_METRICS_LOAD(esi_includes_chunked_total), before_chunked + 1u);
    free(body);
}

TEST(EsiDynFetchRealTest, ChunkedExact64KiBBodySucceeds)
{
    std::string raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    std::string block(1024, 'Z');
    for (int i = 0; i < 64; i++) {
        raw += "400\r\n";
        raw += block;
        raw += "\r\n";
    }
    raw += "0\r\n\r\n";

    char *body = run_single_loopback_response(raw, false);
    ASSERT_NE(body, nullptr);
    EXPECT_EQ(strlen(body), (size_t)ESI_DYN_BODY_MAX);
    free(body);
}

TEST(EsiDynFetchRealTest, ChunkedSmugglingTruncationAndOverflowRejected)
{
    /* CL + TE smuggling conflict must be rejected */
    std::string cl_te = "HTTP/1.1 200 OK\r\n"
                        "Content-Length: 5\r\n"
                        "Transfer-Encoding: chunked\r\n\r\n"
                        "5\r\nhello\r\n0\r\n\r\n";
    EXPECT_EQ(run_single_loopback_response(cl_te), nullptr);

    /* Truncated chunked response (no 0\r\n\r\n terminator) must be rejected */
    std::string trunc = "HTTP/1.1 200 OK\r\n"
                        "Transfer-Encoding: chunked\r\n\r\n"
                        "5\r\nhello\r\n";
    EXPECT_EQ(run_single_loopback_response(trunc), nullptr);

    /* Chunked body exceeding 64 KiB must be rejected */
    std::string over = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000\r\n";
    over.append(65536, 'A');
    over += "\r\n1\r\nB\r\n0\r\n\r\n";
    EXPECT_EQ(run_single_loopback_response(over), nullptr);

    /* Non-identity Content-Encoding must remain rejected */
    std::string gz = "HTTP/1.1 200 OK\r\n"
                     "Content-Encoding: gzip\r\n"
                     "Transfer-Encoding: chunked\r\n\r\n"
                     "2\r\nhi\r\n0\r\n\r\n";
    EXPECT_EQ(run_single_loopback_response(gz), nullptr);
}

TEST_F(EsiStreamHookTest, ResolvedConditionalEsiMatchesFramingAndBodyGate)
{
    mock_lsiapi::reset_global_state();
    ht_stream_write_test_fn = record_write;
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    lsi_callback_pf rcvd_hdr_cb = nullptr;
    lsi_callback_pf send_hdr_cb = nullptr;
    for (const lsi_serverhook_t *h = litehttpd_htaccess.serverhook; h && h->cb; ++h) {
        if (h->index == LSI_HKPT_RCVD_RESP_HEADER)
            rcvd_hdr_cb = h->cb;
        else if (h->index == LSI_HKPT_SEND_RESP_HEADER)
            send_hdr_cb = h->cb;
    }
    ASSERT_NE(rcvd_hdr_cb, nullptr);
    ASSERT_NE(send_hdr_cb, nullptr);

    const char *ht_cond = "EsiEnable On\n"
                          "<If \"%{REQUEST_URI} == '/raw'\">\n"
                          "  EsiEnable Off\n"
                          "</If>\n"
                          "<FilesMatch \"\\.esi\\.html$\">\n"
                          "  EsiEnable On\n"
                          "</FilesMatch>\n";

    /* Case A: /raw matches <If> EsiEnable Off overriding top-level EsiEnable On:
     * Content-Length stays intact AND body filter forwards ESI tag literal. */
    {
        MockSession s_raw;
        s_raw.set_doc_root("/tmp");
        s_raw.set_request_uri("/raw");
        lsi_session_set_status(s_raw.handle(), 200);
        lsi_session_set_resp_content_type(s_raw.handle(), "text/html", 9);
        s_raw.add_response_header("Content-Length", "33");
        htaccess_directive_t *dirs_raw = htaccess_parse(ht_cond, strlen(ht_cond), "/.htaccess");
        ASSERT_NE(dirs_raw, nullptr);
        mod_htaccess_test_prime(s_raw.handle(), dirs_raw);

        lsi_param_t hp = {};
        hp.session = s_raw.handle();
        EXPECT_EQ(rcvd_hdr_cb(&hp), LSI_OK);
        EXPECT_EQ(send_hdr_cb(&hp), LSI_OK);
        EXPECT_EQ(s_raw.get_response_header("Content-Length"), "33");

        g_writes.clear();
        const char raw_body[] = "<esi:remove>keep-lit</esi:remove>";
        int fout = 0;
        lsi_param_t bp = {};
        bp.session = s_raw.handle();
        bp.ptr1 = raw_body;
        bp.len1 = (int)strlen(raw_body);
        bp.flag_in = LSI_CBFI_EOF;
        bp.flag_out = &fout;
        on_recv_resp_body_esi_hook(&bp);
        on_rcvd_resp_body_esi_hook(&bp);
        EXPECT_EQ(all_data(), raw_body);
    }

    /* Case B: FilesMatch enables EsiEnable On (no top-level EsiEnable On):
     * Content-Length MUST be removed AND ESI tag MUST execute. */
    {
        const char *ht_fm = "<FilesMatch \"\\.esi\\.html$\">\n  EsiEnable On\n</FilesMatch>\n";
        MockSession s_fm;
        s_fm.set_doc_root("/tmp");
        s_fm.set_request_uri("/page.esi.html");
        lsi_session_set_status(s_fm.handle(), 200);
        lsi_session_set_resp_content_type(s_fm.handle(), "text/html", 9);
        s_fm.add_response_header("Content-Length", "31");
        htaccess_directive_t *dirs_fm = htaccess_parse(ht_fm, strlen(ht_fm), "/.htaccess");
        ASSERT_NE(dirs_fm, nullptr);
        mod_htaccess_test_prime(s_fm.handle(), dirs_fm);

        lsi_param_t hp = {};
        hp.session = s_fm.handle();
        EXPECT_EQ(rcvd_hdr_cb(&hp), LSI_OK);
        EXPECT_EQ(send_hdr_cb(&hp), LSI_OK);
        EXPECT_FALSE(s_fm.has_response_header("Content-Length"));

        g_writes.clear();
        const char esi_body[] = "A<esi:remove>secret</esi:remove>B";
        int fout = 0;
        lsi_param_t bp = {};
        bp.session = s_fm.handle();
        bp.ptr1 = esi_body;
        bp.len1 = (int)strlen(esi_body);
        bp.flag_in = LSI_CBFI_EOF;
        bp.flag_out = &fout;
        on_recv_resp_body_esi_hook(&bp);
        on_rcvd_resp_body_esi_hook(&bp);
        EXPECT_EQ(all_data(), "AB");
    }

    mod_htaccess_cleanup(&litehttpd_htaccess);
}

TEST_F(EsiStreamHookTest, MultiMegabyteVarExpansionDrainsUnderBackpressureAndUnclosedEof)
{
    std::string cookie_val(4092, 'K');
    std::string cookie_hdr = "tok=" + cookie_val; /* 4096 bytes == ESI_VAR_FIELD_MAX */

    /* Part A: Closed <esi:vars> in a single chunk expanding > 2.29 MiB (> 2 * ESI_MAX_BUFFER)
     * with downstream accepting at most 200 KiB per write (exercises partial input consumption
     * + LSI_CBFO_BUFFERED re-delivery of unconsumed input tail). */
    {
        session_.reset();
        session_.set_doc_root("/tmp");
        session_.add_request_header("Cookie", cookie_hdr);
        mod_htaccess_test_prime(session_.handle(), make_esi_enable("on"));
        lsi_session_set_resp_content_type(session_.handle(), "text/html", 9);

        std::string chunk = "HEAD:<esi:vars>";
        for (int i = 0; i < 560; i++)
            chunk += "$(HTTP_COOKIE{tok})";
        chunk += "</esi:vars>:END";

        g_writes.clear();
        g_accept_limit = 200 * 1024;
        size_t off = 0;
        int guard = 0;
        while (true) {
            auto p = make_param(chunk.data() + off, (int)(chunk.size() - off), LSI_CBFI_EOF);
            int rc = on_recv_resp_body_esi_hook(&p);
            ASSERT_GE(rc, 0);
            off += (size_t)rc;
            ASSERT_LE(off, chunk.size());
            guard++;
            ASSERT_LT(guard, 64);
            if (off == chunk.size() && (flag_out_ & LSI_CBFO_BUFFERED) == 0)
                break;
        }
        std::string got = all_data();
        ASSERT_EQ(got.size(), 5u + 560u * cookie_val.size() + 4u);
        EXPECT_EQ(got.substr(0, 5), "HEAD:");
        EXPECT_EQ(got.substr(got.size() - 4), ":END");
    }

    /* Part B: Unclosed <esi:vars> at EOF (< 8192B hold) expanding > 2.25 MiB under backpressure. */
    {
        session_.reset();
        session_.set_doc_root("/tmp");
        session_.add_request_header("Cookie", cookie_hdr);
        mod_htaccess_test_prime(session_.handle(), make_esi_enable("on"));
        lsi_session_set_resp_content_type(session_.handle(), "text/html", 9);

        std::string chunk = "<esi:vars>";
        for (int i = 0; i < 550; i++)
            chunk += "$(HTTP_COOKIE)";
        chunk += ":UNCLOSED_EOF";

        g_writes.clear();
        g_accept_limit = 300 * 1024;
        size_t off = 0;
        int guard = 0;
        while (true) {
            auto p = make_param(chunk.data() + off, (int)(chunk.size() - off), LSI_CBFI_EOF);
            int rc = on_recv_resp_body_esi_hook(&p);
            ASSERT_GE(rc, 0);
            off += (size_t)rc;
            ASSERT_LE(off, chunk.size());
            guard++;
            ASSERT_LT(guard, 64);
            if (off == chunk.size() && (flag_out_ & LSI_CBFO_BUFFERED) == 0)
                break;
        }
        std::string got = all_data();
        ASSERT_EQ(got.size(), 550u * cookie_hdr.size() + 13u);
        EXPECT_EQ(got.substr(got.size() - 13), ":UNCLOSED_EOF");
    }

    /* Part C: If RCVD_RESP_BODY safety net fires while downstream is still blocked
     * (accepting 0 bytes), parked data must NOT be duplicated or followed by a clean EOF marker. */
    {
        session_.reset();
        session_.set_doc_root("/tmp");
        mod_htaccess_test_prime(session_.handle(), make_esi_enable("on"));
        lsi_session_set_resp_content_type(session_.handle(), "text/html", 9);

        g_writes.clear();
        g_accept_limit = 4;
        const char body[] = "abcdefgh<esi:inc";
        auto p1 = make_param(body, (int)strlen(body));
        EXPECT_EQ(on_recv_resp_body_esi_hook(&p1), (int)strlen(body));
        EXPECT_EQ(all_data(), "abcd");

        g_accept_limit = 0; /* downstream completely stalled at abort */
        lsi_param_t fin{};
        fin.session = session_.handle();
        EXPECT_EQ(on_rcvd_resp_body_esi_hook(&fin), LSI_ERROR);
        EXPECT_EQ(all_data(), "abcd");
        for (const auto &w : g_writes)
            EXPECT_FALSE(w.is_eof_marker);
    }

    /* Part D: When accumulated dynamic-hold output exceeds ESI_MAX_BUFFER, neither the
     * overflowing chunk nor any subsequent chunk may leak internal \x01LHE placeholders. */
    {
        session_.reset();
        session_.set_doc_root("/tmp");
        mod_htaccess_test_prime(session_.handle(), make_esi_enable("on"));
        lsi_session_set_resp_content_type(session_.handle(), "text/html", 9);

        g_writes.clear();
        g_accept_limit = -1;
        std::string c1 = "HEAD|<esi:include src=\"/frag1.php\"/>|" + std::string(900000, 'A');
        std::string c2 = std::string(200000, 'B') + "|<esi:include src=\"/frag2.php\"/>|MID";
        std::string c3 = "|<esi:include src=\"/frag3.php\"/>|TAIL";

        auto p1 = make_param(c1.data(), (int)c1.size());
        EXPECT_EQ(on_recv_resp_body_esi_hook(&p1), (int)c1.size());
        auto p2 = make_param(c2.data(), (int)c2.size());
        EXPECT_EQ(on_recv_resp_body_esi_hook(&p2), (int)c2.size());
        auto p3 = make_param(c3.data(), (int)c3.size(), LSI_CBFI_EOF);
        EXPECT_EQ(on_recv_resp_body_esi_hook(&p3), (int)c3.size());

        std::string got = all_data();
        EXPECT_EQ(got.find('\x01'), std::string::npos);
        EXPECT_EQ(got.find("LHE"), std::string::npos);
        EXPECT_EQ(got.substr(0, 6), "HEAD||");
        EXPECT_EQ(got.substr(got.size() - 11), "||MID||TAIL");
    }

    /* Part E: Response header read failure (ct_len < 0 / ce_len < 0) when ESI is enabled
     * fails closed (-1) instead of falling through to esi_bypass and leaking <esi:remove>,
     * and any subsequent body callback also fails closed instead of forwarding unfiltered chunks.
     */
    {
        session_.reset();
        session_.set_doc_root("/tmp");
        mod_htaccess_test_prime(session_.handle(), make_esi_enable("on"));
        lsi_session_set_resp_content_type(session_.handle(), "text/html", 9);
        session_.set_fail_resp_header_read(true);

        g_writes.clear();
        g_accept_limit = -1;
        const char secret_body[] = "PUB<esi:remove>SECRET_TOKEN</esi:remove>END";
        auto p = make_param(secret_body, (int)strlen(secret_body));
        EXPECT_EQ(on_recv_resp_body_esi_hook(&p), -1);
        session_.set_fail_resp_header_read(false);
        auto p2 = make_param(secret_body, (int)strlen(secret_body), LSI_CBFI_EOF);
        EXPECT_EQ(on_recv_resp_body_esi_hook(&p2), -1);
        lsi_param_t fin{};
        fin.session = session_.handle();
        EXPECT_EQ(on_rcvd_resp_body_esi_hook(&fin), LSI_ERROR);
        EXPECT_TRUE(all_data().empty());
    }

    /* Part F: Downstream write error mid-ESI latches esi_failed so a subsequent body chunk
     * containing <esi:remove> is rejected (-1) rather than forwarded unfiltered via esi_bypass. */
    {
        session_.reset();
        session_.set_doc_root("/tmp");
        mod_htaccess_test_prime(session_.handle(), make_esi_enable("on"));
        lsi_session_set_resp_content_type(session_.handle(), "text/html", 9);

        g_writes.clear();
        g_accept_limit = -2; /* force ht_stream_write() -> -1 error */
        const char c1[] = "HELLO";
        auto p1 = make_param(c1, (int)strlen(c1));
        EXPECT_EQ(on_recv_resp_body_esi_hook(&p1), -1);

        g_accept_limit = -1; /* downstream recovers, but stream is permanently failed */
        const char c2[] = "LEAK<esi:remove>TOP_SECRET</esi:remove>";
        auto p2 = make_param(c2, (int)strlen(c2), LSI_CBFI_EOF);
        EXPECT_EQ(on_recv_resp_body_esi_hook(&p2), -1);
        lsi_param_t fin{};
        fin.session = session_.handle();
        EXPECT_EQ(on_rcvd_resp_body_esi_hook(&fin), LSI_ERROR);
        EXPECT_TRUE(all_data().empty());
    }
}
