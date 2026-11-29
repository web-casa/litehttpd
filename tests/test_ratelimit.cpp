#include <gtest/gtest.h>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_directive.h"
#include "htaccess_exec_ratelimit.h"
#include "htaccess_shm.h"
}

namespace {

htaccess_directive_t *mk_dir(directive_type_t type, const char *val)
{
    auto *d = static_cast<htaccess_directive_t *>(calloc(1, sizeof(htaccess_directive_t)));
    d->type = type;
    d->line_number = 1;
    if (val)
        d->value = strdup(val);
    return d;
}

void free_dirs(htaccess_directive_t *h)
{
    while (h) {
        auto *n = h->next;
        free(h->name);
        free(h->value);
        free(h);
        h = n;
    }
}

class RateLimitExecTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        session_.reset();
        session_.set_doc_root("/var/www/rl-site");
        shm_destroy();
        ASSERT_EQ(shm_init(nullptr, 64), 0);
    }
    void TearDown() override
    {
        shm_destroy();
    }
    MockSession session_;
};

} // namespace

TEST(RateLimitParse, BasicHasZeroDefaultBurst)
{
    auto cfg = ratelimit_parse("100/60");
    EXPECT_EQ(cfg.requests, 100);
    EXPECT_EQ(cfg.window_secs, 60);
    EXPECT_EQ(cfg.burst, 0);
    EXPECT_EQ(cfg.action, 0);
}

TEST(RateLimitParse, WithBurst)
{
    auto cfg = ratelimit_parse("1000/3600 burst=200 action=throttle");
    EXPECT_EQ(cfg.requests, 1000);
    EXPECT_EQ(cfg.window_secs, 3600);
    EXPECT_EQ(cfg.burst, 200);
    EXPECT_EQ(cfg.action, 1);
}

TEST(RateLimitParse, LogOnly)
{
    auto cfg = ratelimit_parse("50/30 action=log");
    EXPECT_EQ(cfg.action, 2);
}

TEST(RateLimitParse, Invalid)
{
    auto cfg = ratelimit_parse("10");
    EXPECT_EQ(cfg.requests, 0);
}

TEST(RateLimitParse, NegativeClamped)
{
    auto cfg = ratelimit_parse("-1/-1");
    EXPECT_EQ(cfg.requests, 100);
    EXPECT_EQ(cfg.window_secs, 60);
}

TEST_F(RateLimitExecTest, EnforcesExactLimitAndIsolatesMultipleRules)
{
    session_.set_client_ip("203.0.113.10");
    auto *r1 = mk_dir(DIR_RATE_LIMIT, "2/60");
    auto *r2 = mk_dir(DIR_RATE_LIMIT, "3/60 burst=1 action=throttle");

    /* Rule 1 allows exactly 2 (default burst=0), 3rd denied */
    EXPECT_EQ(exec_ratelimit(session_.handle(), r1), LSI_OK);
    EXPECT_EQ(exec_ratelimit(session_.handle(), r1), LSI_OK);
    EXPECT_EQ(exec_ratelimit(session_.handle(), r1), LSI_ERROR);

    /* Rule 2 has an independent scoped SHM key and allows 3+1=4, 5th -> 429 */
    for (int i = 0; i < 4; i++)
        EXPECT_EQ(exec_ratelimit(session_.handle(), r2), LSI_OK);
    EXPECT_EQ(exec_ratelimit(session_.handle(), r2), RL_THROTTLED);
    EXPECT_EQ(session_.get_status_code(), 429);
    EXPECT_TRUE(session_.has_response_header("Retry-After"));

    free_dirs(r1);
    free_dirs(r2);
}

TEST_F(RateLimitExecTest, UninitializedShmDegradesSafelyWithoutUB)
{
    shm_destroy();
    session_.set_client_ip("203.0.113.11");
    auto *r = mk_dir(DIR_RATE_LIMIT, "1/60");
    EXPECT_EQ(exec_ratelimit(session_.handle(), r), LSI_OK);
    EXPECT_EQ(exec_ratelimit(session_.handle(), r), LSI_OK);
    free_dirs(r);
}

TEST_F(RateLimitExecTest, ScopedHonorsTrustedProxyIpv6AndMappedIpv4)
{
    auto *tp = mk_dir(DIR_BRUTE_FORCE_TRUSTED_PROXY, "10.0.0.0/8 fd00::/8");
    auto *r = mk_dir(DIR_RATE_LIMIT, "1/60");
    tp->next = r;

    /* Two distinct clients behind a dual-stack ::ffff:10.0.0.5 proxy */
    session_.set_client_ip("::ffff:10.0.0.5");
    session_.add_request_header("X-Forwarded-For", "198.51.100.1");
    EXPECT_EQ(exec_ratelimit_scoped(session_.handle(), r, tp), LSI_OK);
    EXPECT_EQ(exec_ratelimit_scoped(session_.handle(), r, tp), LSI_ERROR);

    /* Another client behind the same proxy gets its own bucket */
    session_.add_request_header("X-Forwarded-For", "2001:db8:cafe::1");
    EXPECT_EQ(exec_ratelimit_scoped(session_.handle(), r, tp), LSI_OK);
    EXPECT_EQ(exec_ratelimit_scoped(session_.handle(), r, tp), LSI_ERROR);

    free_dirs(tp);
}

TEST_F(RateLimitExecTest, FloodEvictsOldSlotsAndNeverFailsOpen)
{
    auto *r = mk_dir(DIR_RATE_LIMIT, "2/60");
    /* Flood a 64-slot store with 300 distinct IPs */
    for (int i = 0; i < 300; i++) {
        char ip[32];
        snprintf(ip, sizeof(ip), "198.51.%d.%d", (i / 250) + 1, (i % 250) + 1);
        session_.set_client_ip(ip);
        EXPECT_EQ(exec_ratelimit(session_.handle(), r), LSI_OK);
    }
    /* New IP after flood must still be tracked and blocked on 3rd hit */
    session_.set_client_ip("203.0.113.250");
    EXPECT_EQ(exec_ratelimit(session_.handle(), r), LSI_OK);
    EXPECT_EQ(exec_ratelimit(session_.handle(), r), LSI_OK);
    EXPECT_EQ(exec_ratelimit(session_.handle(), r), LSI_ERROR);
    free_dirs(r);
}

TEST(RateLimitParse, OverflowValuesClampedSafely)
{
    ratelimit_config_t cfg = ratelimit_parse("2147483647/999999 burst=2147483647");
    EXPECT_EQ(cfg.requests, 1000000);
    EXPECT_EQ(cfg.window_secs, 86400);
    EXPECT_EQ(cfg.burst, 1000000);
    EXPECT_GT(cfg.requests + cfg.burst, 0);
}

TEST_F(RateLimitExecTest, IgnoresSpoofedHostAndIsolatesByDocRootAndSourceHash)
{
    auto *r_api = mk_dir(DIR_RATE_LIMIT, "2/60");
    auto *r_admin = mk_dir(DIR_RATE_LIMIT, "2/60");
    r_api->source_hash = 0x1111222233334444ULL;
    r_admin->source_hash = 0x5555666677778888ULL;

    /* Same doc_root with randomized Host headers must hit the SAME counter */
    session_.set_client_ip("198.51.100.77");
    session_.set_doc_root("/var/www/site-a");
    session_.add_request_header("Host", "random-1.invalid");
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_api), LSI_OK);

    session_.reset();
    session_.set_client_ip("198.51.100.77");
    session_.set_doc_root("/var/www/site-a/"); /* trailing slash normalizes */
    session_.add_request_header("Host", "random-2.invalid");
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_api), LSI_OK);

    session_.reset();
    session_.set_client_ip("198.51.100.77");
    session_.set_doc_root("/var/www/site-a");
    session_.add_request_header("Host", "random-3.invalid");
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_api), LSI_ERROR);

    /* Identical rule text in a different subdirectory (.htaccess source_hash) is isolated */
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_admin), LSI_OK);
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_admin), LSI_OK);
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_admin), LSI_ERROR);

    /* Different doc_root is isolated even with the same rule & Host */
    session_.set_doc_root("/var/www/site-b");
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_api), LSI_OK);

    /* Missing doc_root fails open rather than sharing a global cross-site bucket */
    session_.reset();
    session_.set_client_ip("198.51.100.77");
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_api), LSI_OK);

    /* Full-length IPv6 keys do not truncate or collide, and equivalent IPv6 forms share a bucket */
    session_.set_doc_root("/var/www/site-c");
    session_.set_client_ip("2001:db8:85a3:1234:5678:8a2e:3701:7334");
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_api), LSI_OK);
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_api), LSI_OK);
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_api), LSI_ERROR);
    session_.set_client_ip("2001:db8:85a3:1234:5678:8a2e:3701:7335");
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_api), LSI_OK);

    session_.set_client_ip("2001:db8::42");
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_api), LSI_OK);
    session_.set_client_ip("2001:0db8:0000:0000:0000:0000:0000:0042");
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_api), LSI_OK);
    session_.set_client_ip("2001:DB8::42");
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_api), LSI_ERROR);

    free_dirs(r_api);
    free_dirs(r_admin);
}

TEST_F(RateLimitExecTest, ActionChallengeAndBanReturnEscalationCodes)
{
    session_.set_client_ip("203.0.113.90");
    auto *r_chal = mk_dir(DIR_RATE_LIMIT, "2/60 action=challenge");
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_chal), LSI_OK);
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_chal), LSI_OK);
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_chal), RL_CHALLENGE_REQUIRED);

    session_.reset();
    session_.set_doc_root("/var/www/rl-site");
    session_.set_client_ip("203.0.113.91");
    auto *r_ban = mk_dir(DIR_RATE_LIMIT, "1/60 action=ban");
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_ban), LSI_OK);
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_ban), RL_BANNED);
    EXPECT_EQ(session_.get_status_code(), 429);
    EXPECT_TRUE(session_.has_response_header("Retry-After"));

    free_dirs(r_chal);
    free_dirs(r_ban);
}

TEST(RateLimitParse, EnforcesExactActionTokenBoundaries)
{
    auto c1 = ratelimit_parse("10/60 action=banner");
    EXPECT_EQ(c1.action, RL_ACTION_DENY);

    auto c2 = ratelimit_parse("10/60 myaction=challenge");
    EXPECT_EQ(c2.action, RL_ACTION_DENY);

    auto c3 = ratelimit_parse("10/60s burst=5 action=ban");
    EXPECT_EQ(c3.requests, 10);
    EXPECT_EQ(c3.window_secs, 60);
    EXPECT_EQ(c3.burst, 5);
    EXPECT_EQ(c3.action, RL_ACTION_BAN);
}

TEST_F(RateLimitExecTest, ActionBanDeduplicatesFirewallEscalation)
{
    char tmpl[] = "/tmp/litehttpd-rl-fw-XXXXXX";
    char *dir = ::mkdtemp(tmpl);
    ASSERT_NE(dir, nullptr);
    std::string sock_path = std::string(dir) + "/fw.sock";

    int srv = ::socket(AF_UNIX, SOCK_STREAM, 0);
    ASSERT_GE(srv, 0);
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path.c_str());
    ASSERT_EQ(::bind(srv, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);
    ASSERT_EQ(::listen(srv, 8), 0);

    struct timeval tv{0, 300000};
    ::setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    std::atomic<int> fw_calls{0};
    std::atomic<bool> stop{false};
    std::thread srv_thread([srv, &fw_calls, &stop]() {
        while (!stop.load()) {
            int cfd = ::accept(srv, nullptr, nullptr);
            if (cfd < 0)
                continue;
            char buf[256] = {0};
            (void)::read(cfd, buf, sizeof(buf) - 1);
            fw_calls.fetch_add(1);
            const char *ok = "ok b\n";
            (void)::write(cfd, ok, strlen(ok));
            ::close(cfd);
        }
        ::close(srv);
    });
    ::setenv("LITEHTTPD_FW_SOCK", sock_path.c_str(), 1);

    auto *r_ban = mk_dir(DIR_RATE_LIMIT, "1/60 action=ban");
    session_.set_client_ip("203.0.113.99");
    EXPECT_EQ(exec_ratelimit(session_.handle(), r_ban), LSI_OK);
    for (int i = 0; i < 5; i++) {
        EXPECT_EQ(exec_ratelimit(session_.handle(), r_ban), RL_BANNED);
        EXPECT_EQ(session_.get_status_code(), 429);
    }

    stop.store(true);
    srv_thread.join();
    ::unsetenv("LITEHTTPD_FW_SOCK");
    ::unlink(sock_path.c_str());
    ::rmdir(dir);

    EXPECT_EQ(fw_calls.load(), 1);
    free_dirs(r_ban);
}
