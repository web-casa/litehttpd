/**
 * test_exec_brute_force.cpp - Unit tests for brute force protection executor
 *
 * Tests block and throttle actions, default values, window expiry,
 * and graceful degradation when SHM is unavailable.
 *
 * Validates: Requirements 12.1, 12.2, 12.3, 12.4, 12.5, 12.6, 12.7, 12.8
 */
#include <gtest/gtest.h>
#include <atomic>
#include <chrono>
#include <cstring>
#include <cstdlib>
#include <mutex>
#include <string>
#include <thread>

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_exec_brute_force.h"
#include "htaccess_directive.h"
#include "htaccess_firewall_client.h"
#include "htaccess_shm.h"
}

/* ------------------------------------------------------------------ */
/*  Helpers                                                            */
/* ------------------------------------------------------------------ */

static htaccess_directive_t *make_bf_dir(directive_type_t type)
{
    auto *d = (htaccess_directive_t *)calloc(1, sizeof(htaccess_directive_t));
    d->type = type;
    d->line_number = 1;
    d->next = nullptr;
    return d;
}

static void free_dir_list(htaccess_directive_t *head)
{
    while (head) {
        htaccess_directive_t *next = head->next;
        free(head->name);
        free(head->value);
        free(head);
        head = next;
    }
}

/**
 * Build a brute force directive chain with given parameters.
 */
static htaccess_directive_t *build_bf_directives(int enabled, int allowed_attempts, int window_sec,
                                                 bf_action_t action, int throttle_ms)
{
    auto *d1 = make_bf_dir(DIR_BRUTE_FORCE_PROTECTION);
    d1->data.brute_force.enabled = enabled;

    auto *d2 = make_bf_dir(DIR_BRUTE_FORCE_ALLOWED_ATTEMPTS);
    d2->data.brute_force.allowed_attempts = allowed_attempts;

    auto *d3 = make_bf_dir(DIR_BRUTE_FORCE_WINDOW);
    d3->data.brute_force.window_sec = window_sec;

    auto *d4 = make_bf_dir(DIR_BRUTE_FORCE_ACTION);
    d4->data.brute_force.action = action;

    auto *d5 = make_bf_dir(DIR_BRUTE_FORCE_THROTTLE_DURATION);
    d5->data.brute_force.throttle_ms = throttle_ms;

    d1->next = d2;
    d2->next = d3;
    d3->next = d4;
    d4->next = d5;

    return d1;
}

/* ------------------------------------------------------------------ */
/*  Test fixture                                                       */
/* ------------------------------------------------------------------ */

class ExecBruteForceTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        session_.reset();
        session_.set_method("POST"); /* BF only counts POST requests */
        session_.set_doc_root("/var/www/site-a");
        shm_destroy();
        shm_init(nullptr, 1024);
    }

    void TearDown() override
    {
        shm_destroy();
    }

    MockSession session_;
};

/* ------------------------------------------------------------------ */
/*  BruteForceProtection On/Off (Req 12.1)                             */
/* ------------------------------------------------------------------ */

TEST_F(ExecBruteForceTest, DisabledReturnsOk)
{
    auto *dirs = build_bf_directives(0, 3, 300, BF_ACTION_BLOCK, 1000);
    session_.set_client_ip("10.0.0.1");

    /* Even with many attempts, disabled protection should always return OK */
    for (int i = 0; i < 10; i++) {
        EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "10.0.0.1", 1), LSI_OK);
    }

    free_dir_list(dirs);
}

TEST_F(ExecBruteForceTest, EnabledTracksAttempts)
{
    auto *dirs = build_bf_directives(1, 3, 300, BF_ACTION_BLOCK, 1000);
    session_.set_client_ip("10.0.0.1");

    /* First 3 attempts should pass */
    for (int i = 0; i < 3; i++) {
        session_.set_status_code(200);
        EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "10.0.0.1", 1), LSI_OK);
    }

    /* 4th attempt should be blocked */
    session_.set_status_code(200);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "10.0.0.1", 1), LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 403);

    free_dir_list(dirs);
}

/* ------------------------------------------------------------------ */
/*  Block action (Req 12.5)                                            */
/* ------------------------------------------------------------------ */

TEST_F(ExecBruteForceTest, BlockActionReturns403)
{
    auto *dirs = build_bf_directives(1, 2, 300, BF_ACTION_BLOCK, 1000);
    session_.set_client_ip("192.168.1.1");

    /* 2 attempts pass */
    exec_brute_force(session_.handle(), dirs, "192.168.1.1", 1);
    exec_brute_force(session_.handle(), dirs, "192.168.1.1", 1);

    /* 3rd triggers block */
    session_.set_status_code(200);
    int result = exec_brute_force(session_.handle(), dirs, "192.168.1.1", 1);
    EXPECT_EQ(result, LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 403);

    free_dir_list(dirs);
}

/* ------------------------------------------------------------------ */
/*  Throttle action (Req 12.6)                                         */
/* ------------------------------------------------------------------ */

TEST_F(ExecBruteForceTest, ThrottleActionSetsEnvVar)
{
    auto *dirs = build_bf_directives(1, 2, 300, BF_ACTION_THROTTLE, 1);
    session_.set_client_ip("192.168.1.1");

    /* 2 attempts pass */
    exec_brute_force(session_.handle(), dirs, "192.168.1.1", 1);
    exec_brute_force(session_.handle(), dirs, "192.168.1.1", 1);

    /* 3rd triggers throttle — returns LSI_ERROR with 429 and sets env var */
    /* Progressive: excess=1, so 1*1=1 ms */
    session_.set_status_code(200);
    int result = exec_brute_force(session_.handle(), dirs, "192.168.1.1", 1);
    EXPECT_EQ(result, LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 429);
    EXPECT_TRUE(session_.has_env_var("BF_THROTTLE_MS"));
    EXPECT_EQ(session_.get_env_var("BF_THROTTLE_MS"), "1");

    free_dir_list(dirs);
}

TEST_F(ExecBruteForceTest, ThrottleProgressiveDelay)
{
    /* allowed=2, throttle_ms=100 */
    auto *dirs = build_bf_directives(1, 2, 300, BF_ACTION_THROTTLE, 100);
    session_.set_client_ip("10.0.0.60");

    /* 2 attempts pass (count goes to 2) */
    exec_brute_force(session_.handle(), dirs, "10.0.0.60", 1);
    exec_brute_force(session_.handle(), dirs, "10.0.0.60", 1);

    /* 3rd attempt: excess=1, delay=100*1=100 */
    session_.set_status_code(200);
    exec_brute_force(session_.handle(), dirs, "10.0.0.60", 1);
    EXPECT_EQ(session_.get_env_var("BF_THROTTLE_MS"), "100");

    /* 4th attempt: excess=2, delay=100*2=200 */
    session_.set_status_code(200);
    exec_brute_force(session_.handle(), dirs, "10.0.0.60", 1);
    EXPECT_EQ(session_.get_env_var("BF_THROTTLE_MS"), "200");

    /* 5th attempt: excess=3, delay=100*3=300 */
    session_.set_status_code(200);
    exec_brute_force(session_.handle(), dirs, "10.0.0.60", 1);
    EXPECT_EQ(session_.get_env_var("BF_THROTTLE_MS"), "300");

    free_dir_list(dirs);
}

TEST_F(ExecBruteForceTest, ThrottleCapsAtMaxMs)
{
    /* Use throttle_ms=10000 with allowed=1 */
    auto *dirs = build_bf_directives(1, 1, 300, BF_ACTION_THROTTLE, 10000);
    session_.set_client_ip("10.0.0.50");

    /* 1 attempt passes */
    exec_brute_force(session_.handle(), dirs, "10.0.0.50", 1);

    /* 2nd: excess=1, delay=10000*1=10000 (under cap) */
    session_.set_status_code(200);
    exec_brute_force(session_.handle(), dirs, "10.0.0.50", 1);
    EXPECT_EQ(session_.get_env_var("BF_THROTTLE_MS"), "10000");

    /* 3rd: excess=2, delay=10000*2=20000 (under cap) */
    session_.set_status_code(200);
    exec_brute_force(session_.handle(), dirs, "10.0.0.50", 1);
    EXPECT_EQ(session_.get_env_var("BF_THROTTLE_MS"), "20000");

    /* 4th: excess=3, delay=10000*3=30000 (at cap) */
    session_.set_status_code(200);
    exec_brute_force(session_.handle(), dirs, "10.0.0.50", 1);
    EXPECT_EQ(session_.get_env_var("BF_THROTTLE_MS"), "30000");

    /* 5th: excess=4, delay=10000*4=40000 (capped to 30000) */
    session_.set_status_code(200);
    exec_brute_force(session_.handle(), dirs, "10.0.0.50", 1);
    EXPECT_EQ(session_.get_env_var("BF_THROTTLE_MS"), "30000");

    free_dir_list(dirs);
}

/* ------------------------------------------------------------------ */
/*  Log action — log only, do not block or delay                       */
/* ------------------------------------------------------------------ */

TEST_F(ExecBruteForceTest, LogActionSetsEnvVarButAllows)
{
    auto *dirs = build_bf_directives(1, 2, 300, BF_ACTION_LOG, 1000);
    session_.set_client_ip("10.0.0.99");

    /* 2 attempts pass */
    exec_brute_force(session_.handle(), dirs, "10.0.0.99", 1);
    exec_brute_force(session_.handle(), dirs, "10.0.0.99", 1);

    /* 3rd triggers log — returns OK (not blocked), sets BF_LOG env var */
    session_.set_status_code(200);
    int result = exec_brute_force(session_.handle(), dirs, "10.0.0.99", 1);
    EXPECT_EQ(result, LSI_OK);
    EXPECT_EQ(session_.get_status_code(), 200);
    EXPECT_TRUE(session_.has_env_var("BF_LOG"));
    /* BF_LOG value contains the IP and attempt count */
    std::string log_val = session_.get_env_var("BF_LOG");
    EXPECT_NE(log_val.find("10.0.0.99"), std::string::npos);
    EXPECT_NE(log_val.find("log mode"), std::string::npos);

    free_dir_list(dirs);
}

/* ------------------------------------------------------------------ */
/*  Default values (Req 12.7, 12.8)                                    */
/* ------------------------------------------------------------------ */

TEST_F(ExecBruteForceTest, DefaultAllowedAttempts10)
{
    /* Only set enabled, no attempts/window directives → defaults apply */
    auto *d1 = make_bf_dir(DIR_BRUTE_FORCE_PROTECTION);
    d1->data.brute_force.enabled = 1;

    session_.set_client_ip("10.0.0.1");

    /* 10 attempts should pass (default allowed = 10) */
    for (int i = 0; i < 10; i++) {
        session_.set_status_code(200);
        EXPECT_EQ(exec_brute_force(session_.handle(), d1, "10.0.0.1", 1), LSI_OK);
    }

    /* 11th should be blocked */
    session_.set_status_code(200);
    EXPECT_EQ(exec_brute_force(session_.handle(), d1, "10.0.0.1", 1), LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 403);

    free_dir_list(d1);
}

/* ------------------------------------------------------------------ */
/*  Window expiry resets count (Req 12.3)                              */
/* ------------------------------------------------------------------ */

TEST_F(ExecBruteForceTest, WindowExpiryResetsCount)
{
    auto *dirs = build_bf_directives(1, 3, 60, BF_ACTION_BLOCK, 1000);
    session_.set_client_ip("10.0.0.1");

    /* 2 attempts */
    exec_brute_force(session_.handle(), dirs, "10.0.0.1", 1);
    exec_brute_force(session_.handle(), dirs, "10.0.0.1", 1);

    /* Expire the window by manipulating the record */
    char key[72];
    ASSERT_EQ(bf_format_shm_key("/var/www/site-a", 15, "10.0.0.1", key, sizeof(key)), 0);
    brute_force_record_t *rec = shm_get_record(key);
    ASSERT_NE(rec, nullptr);
    rec->first_attempt = time(nullptr) - 61; /* Past the 60s window */

    /* Next attempt should reset count to 1, not trigger block */
    session_.set_status_code(200);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "10.0.0.1", 1), LSI_OK);
    EXPECT_EQ(session_.get_status_code(), 200);

    /* Verify count was reset */
    rec = shm_get_record(key);
    ASSERT_NE(rec, nullptr);
    EXPECT_EQ(rec->attempt_count, 1);

    free_dir_list(dirs);
}

/* ------------------------------------------------------------------ */
/*  SHM not initialized — graceful degradation (Req 12.8 implied)     */
/* ------------------------------------------------------------------ */

TEST_F(ExecBruteForceTest, ShmNotInitializedReturnsOk)
{
    shm_destroy(); /* Ensure SHM is not available */

    auto *dirs = build_bf_directives(1, 2, 300, BF_ACTION_BLOCK, 1000);
    session_.set_client_ip("10.0.0.1");

    /* Should return OK even with many attempts — protection disabled */
    for (int i = 0; i < 10; i++) {
        session_.set_status_code(200);
        EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "10.0.0.1", 1), LSI_OK);
    }

    free_dir_list(dirs);
}

/* ------------------------------------------------------------------ */
/*  Different IPs tracked independently (Req 12.2)                     */
/* ------------------------------------------------------------------ */

TEST_F(ExecBruteForceTest, DifferentIpsTrackedIndependently)
{
    auto *dirs = build_bf_directives(1, 2, 300, BF_ACTION_BLOCK, 1000);

    /* IP A: 2 attempts */
    exec_brute_force(session_.handle(), dirs, "10.0.0.1", 1);
    exec_brute_force(session_.handle(), dirs, "10.0.0.1", 1);

    /* IP B: 1 attempt — should not be affected by IP A */
    session_.set_status_code(200);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "10.0.0.2", 1), LSI_OK);
    EXPECT_EQ(session_.get_status_code(), 200);

    /* IP A: 3rd attempt should be blocked */
    session_.set_status_code(200);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "10.0.0.1", 1), LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 403);

    /* IP B: 2nd attempt should still pass */
    session_.set_status_code(200);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "10.0.0.2", 1), LSI_OK);

    free_dir_list(dirs);
}

/* ------------------------------------------------------------------ */
/*  Edge cases                                                         */
/* ------------------------------------------------------------------ */

TEST_F(ExecBruteForceTest, NullSessionReturnsOk)
{
    auto *dirs = build_bf_directives(1, 2, 300, BF_ACTION_BLOCK, 1000);
    EXPECT_EQ(exec_brute_force(nullptr, dirs, "10.0.0.1", 1), LSI_OK);
    free_dir_list(dirs);
}

TEST_F(ExecBruteForceTest, NullDirectivesReturnsOk)
{
    EXPECT_EQ(exec_brute_force(session_.handle(), nullptr, "10.0.0.1", 1), LSI_OK);
}

TEST_F(ExecBruteForceTest, NullClientIpReturnsOk)
{
    auto *dirs = build_bf_directives(1, 2, 300, BF_ACTION_BLOCK, 1000);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, nullptr, 1), LSI_OK);
    free_dir_list(dirs);
}

TEST_F(ExecBruteForceTest, NoBruteForceDirectivesReturnsOk)
{
    /* Directive list with no brute force directives */
    auto *d = (htaccess_directive_t *)calloc(1, sizeof(htaccess_directive_t));
    d->type = DIR_HEADER_SET;
    d->name = strdup("X-Test");
    d->value = strdup("val");
    d->next = nullptr;

    session_.set_client_ip("10.0.0.1");
    EXPECT_EQ(exec_brute_force(session_.handle(), d, "10.0.0.1", 1), LSI_OK);

    free_dir_list(d);
}

/* ------------------------------------------------------------------ */
/*  Firewall escalation: exactly one UDS send per attacker per window  */
/* ------------------------------------------------------------------ */

namespace {

class CountingStubDaemon {
  public:
    ~CountingStubDaemon()
    {
        stop();
    }

    bool start(const std::string &path)
    {
        path_ = path;
        ::unlink(path_.c_str());
        listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (listen_fd_ < 0)
            return false;
        struct sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path_.c_str());
        if (::bind(listen_fd_, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) < 0 ||
            ::listen(listen_fd_, 8) < 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            return false;
        }
        running_ = true;
        th_ = std::thread([this] { loop(); });
        return true;
    }

    void stop()
    {
        if (!running_.exchange(false))
            return;
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        if (th_.joinable())
            th_.join();
        if (!path_.empty())
            ::unlink(path_.c_str());
    }

    int connections() const
    {
        return conns_.load();
    }

  private:
    void loop()
    {
        while (running_) {
            int c = ::accept(listen_fd_, nullptr, nullptr);
            if (c < 0)
                break;
            conns_++;
            char buf[256];
            (void)::read(c, buf, sizeof(buf) - 1);
            (void)::write(c, "ok\n", 3);
            ::close(c);
        }
    }

    std::string path_;
    int listen_fd_ = -1;
    std::atomic<bool> running_{false};
    std::atomic<int> conns_{0};
    std::thread th_;
};

} // namespace

TEST_F(ExecBruteForceTest, FirewallEscalationSentOncePerWindow)
{
    char templ[] = "/tmp/litehttpd-bf-esc-XXXXXX";
    ASSERT_NE(mkdtemp(templ), nullptr);
    std::string sock = std::string(templ) + "/fw.sock";
    const char *saved = getenv("LITEHTTPD_FW_SOCK");
    setenv("LITEHTTPD_FW_SOCK", sock.c_str(), 1);

    CountingStubDaemon daemon;
    ASSERT_TRUE(daemon.start(sock));

    auto *dirs = build_bf_directives(1, 3, 300, BF_ACTION_BLOCK, 1000);
    session_.set_client_ip("203.0.113.77");

    /* Cross the threshold, then keep hammering well past it. */
    for (int i = 0; i < 10; i++) {
        session_.set_status_code(200);
        exec_brute_force(session_.handle(), dirs, "203.0.113.77", 1);
    }
    /* Every over-threshold request must still be blocked at the app level. */
    EXPECT_EQ(session_.get_status_code(), 403);

    /* But the daemon saw exactly ONE connection — the first crossing. */
    EXPECT_EQ(daemon.connections(), 1);

    free_dir_list(dirs);
    daemon.stop();
    if (saved)
        setenv("LITEHTTPD_FW_SOCK", saved, 1);
    else
        unsetenv("LITEHTTPD_FW_SOCK");
    rmdir(templ);
}

TEST_F(ExecBruteForceTest, ThrottleSetsRetryAfterWithoutBlockingEventLoop)
{
    auto *dirs = build_bf_directives(1, 1, 300, BF_ACTION_THROTTLE, 30000);
    session_.set_client_ip("10.1.2.3");

    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "10.1.2.3", 1), LSI_OK);
    auto t0 = std::chrono::steady_clock::now();
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "10.1.2.3", 1), LSI_ERROR);
    auto ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0)
            .count();
    EXPECT_LT(ms, 500);
    EXPECT_EQ(session_.get_status_code(), 429);
    EXPECT_EQ(session_.get_response_header("Retry-After"), "30");
    EXPECT_EQ(session_.get_env_var("BF_THROTTLE_MS"), "30000");

    free_dir_list(dirs);
}

TEST_F(ExecBruteForceTest, AuthFailureCountsEvenOnGetMethod)
{
    auto *dirs = build_bf_directives(1, 2, 300, BF_ACTION_BLOCK, 1000);
    session_.set_method("GET");
    session_.set_client_ip("10.9.8.7");

    /* count_attempt == 2 (failed HTTP Basic Auth) must count even for GET */
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "10.9.8.7", 2), LSI_OK);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "10.9.8.7", 2), LSI_OK);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "10.9.8.7", 2), LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 403);

    free_dir_list(dirs);
}

TEST_F(ExecBruteForceTest, Ipv6AndMappedIpv4TrustedProxyAndWhitelist)
{
    auto *dirs = build_bf_directives(1, 1, 300, BF_ACTION_BLOCK, 1000);
    auto *xff = make_bf_dir(DIR_BRUTE_FORCE_X_FORWARDED_FOR);
    xff->data.brute_force.enabled = 1;
    auto *tp = make_bf_dir(DIR_BRUTE_FORCE_TRUSTED_PROXY);
    tp->value = strdup("10.0.0.0/8 fd00::/8");
    auto *wl = make_bf_dir(DIR_BRUTE_FORCE_WHITELIST);
    wl->value = strdup("2001:db8:abcd::/48");
    auto *tail = dirs;
    while (tail->next)
        tail = tail->next;
    tail->next = xff;
    xff->next = tp;
    tp->next = wl;

    /* Dual-stack ::ffff:10.0.0.2 trusted proxy carrying whitelisted IPv6 client */
    session_.add_request_header("X-Forwarded-For", "2001:db8:abcd::42");
    for (int i = 0; i < 5; i++) {
        EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "::ffff:10.0.0.2", 1), LSI_OK);
    }

    /* Non-whitelisted IPv6 client behind IPv6 proxy fd00::1 IS tracked and blocked */
    session_.add_request_header("X-Forwarded-For", "2001:db8:9999::1");
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "fd00::1", 1), LSI_OK);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "fd00::1", 1), LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 403);

    free_dir_list(dirs);
}

TEST_F(ExecBruteForceTest, ReadOnlyCheckMatchesThresholdAndDocRootScopeIsolates)
{
    auto *dirs = build_bf_directives(1, 2, 300, BF_ACTION_BLOCK, 1000);
    session_.set_doc_root("/var/www/site-a");
    session_.add_request_header("Host", "site-a.example");
    session_.set_client_ip("198.51.100.10");

    /* Exactly allowed_attempts (2) POSTs pass; read-only GET must NOT 403 early */
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "198.51.100.10", BF_COUNT_POST), LSI_OK);
    /* Trailing slash normalizes to the same doc_root bucket */
    session_.set_doc_root("/var/www/site-a/");
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "198.51.100.10", BF_COUNT_POST), LSI_OK);
    session_.set_method("GET");
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "198.51.100.10", BF_COUNT_POST), LSI_OK);

    /* 3rd POST with a spoofed random Host header STILL hits site-a's bucket -> blocked */
    session_.reset();
    session_.set_doc_root("/var/www/site-a");
    session_.set_method("POST");
    session_.add_request_header("Host", "spoofed-random-host-1.invalid");
    session_.set_client_ip("198.51.100.10");
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "198.51.100.10", BF_COUNT_POST), LSI_ERROR);

    /* Read-only GET with another spoofed Host header is also blocked */
    session_.reset();
    session_.set_doc_root("/var/www/site-a");
    session_.set_method("GET");
    session_.add_request_header("Host", "spoofed-random-host-2.invalid");
    session_.set_client_ip("198.51.100.10");
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "198.51.100.10", BF_COUNT_POST), LSI_ERROR);

    /* Different server-side doc_root (site-b) for the same IP is isolated even with same Host */
    session_.reset();
    session_.set_doc_root("/var/www/site-b");
    session_.set_method("POST");
    session_.add_request_header("Host", "site-a.example");
    session_.set_client_ip("198.51.100.10");
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "198.51.100.10", BF_COUNT_POST), LSI_OK);

    /* Missing doc_root fails open rather than falling back to a shared global bucket */
    session_.reset();
    session_.set_method("POST");
    session_.set_client_ip("198.51.100.10");
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "198.51.100.10", BF_COUNT_POST), LSI_OK);

    free_dir_list(dirs);
}

TEST_F(ExecBruteForceTest, FullLengthIpv6KeysDoNotTruncateOrCollide)
{
    auto *dirs = build_bf_directives(1, 1, 300, BF_ACTION_BLOCK, 1000);
    /* Maximum canonical 39-char RFC 5952 IPv6 literals differing only in the last nibble */
    const char *ip_a = "2001:db8:85a3:1234:5678:8a2e:3701:7334";
    const char *ip_b = "2001:db8:85a3:1234:5678:8a2e:3701:7335";

    char key_a[72], key_b[72];
    ASSERT_EQ(bf_format_shm_key("/var/www/site-a", 15, ip_a, key_a, sizeof(key_a)), 0);
    ASSERT_EQ(bf_format_shm_key("/var/www/site-a", 15, ip_b, key_b, sizeof(key_b)), 0);
    EXPECT_STRNE(key_a, key_b);
    EXPECT_NE(strstr(key_a, ip_a), nullptr);
    EXPECT_NE(strstr(key_b, ip_b), nullptr);

    session_.set_doc_root("/var/www/site-a");
    session_.set_client_ip(ip_a);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, ip_a, BF_COUNT_POST), LSI_OK);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, ip_a, BF_COUNT_POST), LSI_ERROR);

    /* Adjacent last-digit full IPv6 address must remain unaffected */
    session_.set_status_code(200);
    session_.set_client_ip(ip_b);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, ip_b, BF_COUNT_POST), LSI_OK);

    /* Equivalent IPv6 textual forms must canonicalize to the SAME bucket */
    char k1[72], k2[72], k3[72];
    ASSERT_EQ(bf_format_shm_key("/var/www/site-a", 15, "2001:db8::1", k1, sizeof(k1)), 0);
    ASSERT_EQ(bf_format_shm_key("/var/www/site-a", 15, "2001:0db8:0:0:0:0:0:1", k2, sizeof(k2)), 0);
    ASSERT_EQ(bf_format_shm_key("/var/www/site-a", 15, "2001:DB8::1", k3, sizeof(k3)), 0);
    EXPECT_STREQ(k1, k2);
    EXPECT_STREQ(k1, k3);

    session_.set_status_code(200);
    session_.set_client_ip("2001:db8::1");
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "2001:db8::1", BF_COUNT_POST), LSI_OK);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "2001:0db8:0:0:0:0:0:1", BF_COUNT_POST),
              LSI_ERROR);

    free_dir_list(dirs);
}

TEST_F(ExecBruteForceTest, ActiveBanSurvivesWindowBoundaryOnPost)
{
    auto *dirs = build_bf_directives(1, 2, 60, BF_ACTION_BLOCK, 1000);
    session_.set_doc_root("/var/www/site-a");
    session_.set_client_ip("198.51.100.42");

    /* Trigger ban on 3rd POST -> sets blocked_until = now + 60 */
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "198.51.100.42", BF_COUNT_POST), LSI_OK);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "198.51.100.42", BF_COUNT_POST), LSI_OK);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "198.51.100.42", BF_COUNT_POST), LSI_ERROR);

    /* Simulate first_attempt aging past the 60s window while blocked_until is still active */
    char key[72];
    ASSERT_EQ(bf_format_shm_key("/var/www/site-a", 15, "198.51.100.42", key, sizeof(key)), 0);
    brute_force_record_t *rec = shm_get_record(key);
    ASSERT_NE(rec, nullptr);
    ASSERT_GT(rec->blocked_until, time(nullptr));
    rec->first_attempt = time(nullptr) - 61;

    /* Next POST MUST stay blocked and must NOT clear blocked_until */
    session_.set_status_code(200);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "198.51.100.42", BF_COUNT_POST), LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 403);
    rec = shm_get_record(key);
    ASSERT_NE(rec, nullptr);
    EXPECT_GT(rec->blocked_until, time(nullptr));

    /* Once blocked_until actually expires, window resets cleanly */
    rec->blocked_until = time(nullptr) - 1;
    session_.set_status_code(200);
    EXPECT_EQ(exec_brute_force(session_.handle(), dirs, "198.51.100.42", BF_COUNT_POST), LSI_OK);
    EXPECT_EQ(session_.get_status_code(), 200);

    free_dir_list(dirs);
}
