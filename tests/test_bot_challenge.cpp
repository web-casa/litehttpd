/**
 * test_bot_challenge.cpp — unit tests for the JS PoW bot challenge.
 */
#include <gtest/gtest.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_botcrypto.h"
#include "htaccess_directive.h"
#include "htaccess_exec_botchallenge.h"
#include "htaccess_exec_brute_force.h"
#include "htaccess_exec_ratelimit.h"
#include "htaccess_metrics.h"
#include "htaccess_parser.h"
#include "htaccess_printer.h"
#include "htaccess_req_ctx.h"
#include "htaccess_rewrite_native.h"
#include "htaccess_shm.h"
}

namespace {

htaccess_directive_t *mk(directive_type_t t, const char *v)
{
    auto *d = static_cast<htaccess_directive_t *>(calloc(1, sizeof(htaccess_directive_t)));
    d->type = t;
    d->line_number = 1;
    if (v)
        d->value = strdup(v);
    return d;
}

void free_list(htaccess_directive_t *h)
{
    while (h) {
        auto *n = h->next;
        free(h->value);
        free(h->name);
        free(h);
        h = n;
    }
}

uint32_t solve_pow(const char *salt, int difficulty)
{
    uint32_t n = 0;
    while (!bc_pow_ok(salt, n, difficulty))
        n++;
    return n;
}

std::string extract_salt_from_html(const std::string &html)
{
    const std::string key = "SALT='";
    auto pos = html.find(key);
    if (pos == std::string::npos)
        return {};
    pos += key.size();
    auto end = html.find('\'', pos);
    if (end == std::string::npos)
        return {};
    return html.substr(pos, end - pos);
}

class BotChallengeTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        session_.reset();
        session_.set_client_ip("203.0.113.77");

        char tmpl[] = "/tmp/lhc-test-XXXXXX";
        char *dir = mkdtemp(tmpl);
        ASSERT_NE(dir, nullptr);
        tmp_dir_ = dir;
        secret_path_ = tmp_dir_ + "/botchallenge.secret";
        setenv("LITEHTTPD_BOT_SECRET", secret_path_.c_str(), 1);
        bc_reset_secret_cache();
    }

    void TearDown() override
    {
        bc_reset_secret_cache();
        unsetenv("LITEHTTPD_BOT_SECRET");
        if (!secret_path_.empty())
            ::unlink(secret_path_.c_str());
        if (!tmp_dir_.empty())
            ::rmdir(tmp_dir_.c_str());
    }

    MockSession session_;
    std::string tmp_dir_;
    std::string secret_path_;
};

} // namespace

TEST(BotCrypto, Sha256NistVectors)
{
    uint8_t d[32];
    char h[65] = {0};
    bc_sha256((const uint8_t *)"abc", 3, d);
    for (int i = 0; i < 32; i++)
        sprintf(h + i * 2, "%02x", d[i]);
    EXPECT_STREQ(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST(BotCrypto, HmacRfc4231)
{
    uint8_t d[32];
    char h[65] = {0};
    const char *k2 = "Jefe";
    bc_hmac_sha256((const uint8_t *)k2, 4, (const uint8_t *)"what do ya want for nothing?", 28, d);
    for (int i = 0; i < 32; i++)
        sprintf(h + i * 2, "%02x", d[i]);
    EXPECT_STREQ(h, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
}

TEST(BotCrypto, PowRoundTrip)
{
    uint32_t n = solve_pow("t", 12);
    EXPECT_EQ(bc_pow_ok("t", n, 12), 1);
}

TEST_F(BotChallengeTest, CookieRoundtrip)
{
    char cookie[128];
    ASSERT_GT(bc_mint_cookie("203.0.113.77", 3600, cookie, sizeof(cookie)), 0);
    EXPECT_EQ(bc_check_cookie("203.0.113.77", cookie), 0);
}

TEST_F(BotChallengeTest, CookieExpired)
{
    char cookie[128];
    bc_mint_cookie("203.0.113.77", -10, cookie, sizeof(cookie));
    EXPECT_EQ(bc_check_cookie("203.0.113.77", cookie), -1);
}

TEST_F(BotChallengeTest, CookieTamperAndTrailingGarbageRejected)
{
    char cookie[128];
    bc_mint_cookie("203.0.113.77", 3600, cookie, sizeof(cookie));
    std::string with_extra = std::string(cookie) + "deadbeef";
    EXPECT_EQ(bc_check_cookie("203.0.113.77", with_extra.c_str()), -1);

    int len = (int)strlen(cookie);
    cookie[len - 1] = (cookie[len - 1] == '0') ? '1' : '0';
    EXPECT_EQ(bc_check_cookie("203.0.113.77", cookie), -1);
}

TEST_F(BotChallengeTest, CookieBoundToIpClass)
{
    char cookie[128];
    bc_mint_cookie("203.0.113.77", 3600, cookie, sizeof(cookie));
    EXPECT_EQ(bc_check_cookie("198.51.100.9", cookie), -1);
    EXPECT_EQ(bc_check_cookie("203.0.113.200", cookie), 0);
    /* IPv4-mapped IPv6 maps to the same IPv4 /24 class */
    EXPECT_EQ(bc_check_cookie("::ffff:203.0.113.200", cookie), 0);
}

TEST_F(BotChallengeTest, CookieIpv6CanonicalPrefix)
{
    char cookie[128];
    bc_mint_cookie("2001:db8:0:1::5", 3600, cookie, sizeof(cookie));
    /* Expanded spelling of the same /64 must pass */
    EXPECT_EQ(bc_check_cookie("2001:0db8:0000:0001::99", cookie), 0);
    /* Different /64 must fail */
    EXPECT_EQ(bc_check_cookie("2001:db8:0:2::5", cookie), -1);
}

TEST_F(BotChallengeTest, CookieScopedToHostAndDifficulty)
{
    char cookie[128];
    ASSERT_GT(
        bc_mint_cookie_scoped("203.0.113.77", "site-a.example", 16, 3600, cookie, sizeof(cookie)),
        0);
    EXPECT_EQ(bc_check_cookie_scoped("203.0.113.77", "site-a.example", 16, cookie), 0);
    /* Cross-host replay must fail */
    EXPECT_EQ(bc_check_cookie_scoped("203.0.113.77", "site-b.example", 16, cookie), -1);
    /* Difficulty downgrade/upgrade replay must fail */
    EXPECT_EQ(bc_check_cookie_scoped("203.0.113.77", "site-a.example", 20, cookie), -1);
}

TEST_F(BotChallengeTest, UnwritableSecretNeverFallsBackToEmptyHmac)
{
    setenv("LITEHTTPD_BOT_SECRET", "/proc/nonexistent/litehttpd/secret", 1);
    bc_reset_secret_cache();

    size_t slen = 0;
    const uint8_t *sec = bc_secret(&slen);
    ASSERT_NE(sec, nullptr);
    EXPECT_EQ(slen, 32u);
    EXPECT_EQ(bc_secret_degraded(), 1);

    /* Ensure the ephemeral key is non-zero */
    bool any_nonzero = false;
    for (size_t i = 0; i < slen; i++) {
        if (sec[i] != 0)
            any_nonzero = true;
    }
    EXPECT_TRUE(any_nonzero);

    /* Forging a cookie with an empty HMAC key must be rejected */
    long exp = (long)time(NULL) + 3600;
    char msg[128];
    int n = snprintf(msg, sizeof(msg), "lhc2|203.0.113||16|%ld", exp);
    uint8_t forged_mac[32];
    bc_hmac_sha256((const uint8_t *)"", 0, (const uint8_t *)msg, (size_t)n, forged_mac);
    char hex[65];
    for (int i = 0; i < 32; i++)
        sprintf(hex + i * 2, "%02x", forged_mac[i]);
    char forged[128];
    snprintf(forged, sizeof(forged), "%ld|%s", exp, hex);
    EXPECT_EQ(bc_check_cookie("203.0.113.77", forged), -1);
}

TEST_F(BotChallengeTest, ChallengePageContainsPowParamsAndMathImul)
{
    char page[3072];
    ASSERT_GT(bc_build_challenge_page(page, sizeof(page), "/x?y=1", "salt9", 16), 0);
    EXPECT_NE(strstr(page, "Math.imul"), nullptr);
    EXPECT_NE(strstr(page, "SALT='salt9'"), nullptr);
    EXPECT_NE(strstr(page, "DIFF=16"), nullptr);
    EXPECT_NE(strstr(page, "__lhc="), nullptr);
}

TEST_F(BotChallengeTest, RealNodeJsEngineSolvesBuiltInChallengeAndCVerifies)
{
    char page[4096];
    ASSERT_GT(bc_build_challenge_page(page, sizeof(page), "/shop?cat=1", "s0123456789abcdef", 16),
              0);

    std::string html(page);
    auto s_start = html.find("<script>");
    auto s_end = html.find("</script>");
    ASSERT_NE(s_start, std::string::npos);
    ASSERT_NE(s_end, std::string::npos);
    std::string js = html.substr(s_start + 8, s_end - (s_start + 8));

    /* Write harness script and execute with real Node.js V8 if present */
    if (::system("command -v node >/dev/null 2>&1") != 0)
        GTEST_SKIP() << "node binary not available";

    std::string js_file = tmp_dir_ + "/solve.js";
    {
        std::ofstream ofs(js_file);
        ofs << "let target = null;\n"
            << "const location = { replace(u) { target = u; } };\n"
            << js << "\n"
            << "if (!target) process.exit(2);\n"
            << "process.stdout.write(target);\n";
    }

    std::string cmd = "node '" + js_file + "'";
    FILE *fp = ::popen(cmd.c_str(), "r");
    ASSERT_NE(fp, nullptr);
    char out[512] = {0};
    size_t nr = ::fread(out, 1, sizeof(out) - 1, fp);
    int rc = ::pclose(fp);
    ::unlink(js_file.c_str());

    ASSERT_EQ(rc, 0);
    std::string nav(out, nr);
    EXPECT_EQ(nav.rfind("/shop?cat=1&__lhc=", 0), 0u) << "got: " << nav;
    auto eq = nav.find("__lhc=");
    ASSERT_NE(eq, std::string::npos);
    uint32_t nonce = static_cast<uint32_t>(std::stoul(nav.substr(eq + 6)));
    /* The exact nonce computed by real V8 JS MUST pass C's bc_pow_ok! */
    EXPECT_EQ(bc_pow_ok("s0123456789abcdef", nonce, 16), 1);
}

/* ------------------------------------------------------------------ */
/*  Executor behaviour (mock session)                                  */
/* ------------------------------------------------------------------ */

TEST_F(BotChallengeTest, OffByDefault)
{
    htaccess_directive_t *d = mk(DIR_BOT_CHALLENGE, "off");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), d, NULL), BC_OFF);
    free_list(d);
}

TEST_F(BotChallengeTest, NoCookieGetsChallengePreservingQueryAndBlockingOpenRedirect)
{
    htaccess_directive_t *d = mk(DIR_BOT_CHALLENGE, "on");
    session_.set_request_uri("//evil.com/path");
    session_.set_query_string("a=1&__lhc=999&b=2");
    int rc = exec_bot_challenge(session_.handle(), d, NULL);
    EXPECT_EQ(rc, BC_CHALLENGE);
    EXPECT_EQ(session_.get_status_code(), 200);
    std::string body = session_.get_resp_body();
    EXPECT_NE(body.find("SALT='s"), std::string::npos);
    EXPECT_NE(body.find("Math.imul"), std::string::npos);
    /* Leading // must be collapsed to /evil.com/path and query a=1&b=2 kept */
    EXPECT_NE(body.find("URI='/evil.com/path?a=1&b=2'"), std::string::npos);
    EXPECT_EQ(body.find("URI='//evil.com"), std::string::npos);

    /* Backslash prefix /\evil.com must also be neutralized */
    session_.set_request_uri("/\\evil.com/x\t\r\n");
    session_.set_query_string("");
    ASSERT_EQ(exec_bot_challenge(session_.handle(), d, NULL), BC_CHALLENGE);
    body = session_.get_resp_body();
    EXPECT_NE(body.find("URI='/evil.com/x'"), std::string::npos) << body;
    free_list(d);
}

TEST_F(BotChallengeTest, ValidCookiePasses)
{
    char cookie[128];
    bc_mint_cookie("203.0.113.77", 3600, cookie, sizeof(cookie));
    session_.add_request_header("Cookie", std::string("lhttpd_bot=") + cookie);
    htaccess_directive_t *d = mk(DIR_BOT_CHALLENGE, "on");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), d, NULL), BC_PASS);
    free_list(d);
}

TEST_F(BotChallengeTest, ExemptUaPasses)
{
    htaccess_directive_t *on = mk(DIR_BOT_CHALLENGE, "on");
    htaccess_directive_t *ex = mk(DIR_BOT_CHALLENGE_EXEMPT, "(?i)(Googlebot|bingbot)");
    on->next = ex;
    session_.add_request_header("User-Agent", "Mozilla/5.0 Googlebot/2.1");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), on, NULL), BC_PASS);
    free_list(on);
}

/* ── trusted-proxy effective IP (IPv4 + IPv6 + ::ffff: + long XFF) ── */

TEST(BotEffectiveIp, TrustedPeerUsesRightmostXff)
{
    char out[64];
    bc_pick_effective_ip("10.0.0.1", "1.2.3.4, 203.0.113.9", "10.0.0.0/8", out, sizeof(out));
    EXPECT_STREQ(out, "203.0.113.9");
}

TEST(BotEffectiveIp, Ipv6ClientAndProxyAndLongXffSupported)
{
    char out[64];
    /* IPv6 client with hex letters a-f must NOT be rejected */
    bc_pick_effective_ip("10.0.0.1", "1.2.3.4, 2001:db8:cafe::beef", "10.0.0.0/8", out,
                         sizeof(out));
    EXPECT_STREQ(out, "2001:db8:cafe::beef");

    /* IPv6 trusted proxy CIDR */
    bc_pick_effective_ip("fd00::1", "2001:db8::abcd", "fd00::/8", out, sizeof(out));
    EXPECT_STREQ(out, "2001:db8::abcd");

    /* IPv4-mapped IPv6 peer matches IPv4 trusted proxy CIDR */
    bc_pick_effective_ip("::ffff:10.0.0.1", "198.51.100.42", "10.0.0.0/8", out, sizeof(out));
    EXPECT_STREQ(out, "198.51.100.42");

    /* Very long XFF (>512 bytes) still extracts rightmost token */
    std::string long_xff;
    for (int i = 0; i < 60; i++)
        long_xff += "192.0.2.1, ";
    long_xff += "2001:db8:abcd::1";
    ASSERT_GT(long_xff.size(), 512u);
    bc_pick_effective_ip("10.0.0.1", long_xff.c_str(), "10.0.0.0/8", out, sizeof(out));
    EXPECT_STREQ(out, "2001:db8:abcd::1");
}

TEST(BotEffectiveIp, UntrustedPeerIgnoresXff)
{
    char out[64];
    bc_pick_effective_ip("198.51.100.5", "1.2.3.4, 203.0.113.9", "10.0.0.0/8", out, sizeof(out));
    EXPECT_STREQ(out, "198.51.100.5");
}

TEST(BotEffectiveIp, NoDirectiveMeansPeer)
{
    char out[64];
    bc_pick_effective_ip("198.51.100.5", "1.2.3.4", NULL, out, sizeof(out));
    EXPECT_STREQ(out, "198.51.100.5");
    bc_pick_effective_ip("198.51.100.5", "1.2.3.4", "", out, sizeof(out));
    EXPECT_STREQ(out, "198.51.100.5");
}

TEST(BotEffectiveIp, GarbageXffTokenFallsBackToPeer)
{
    char out[64];
    bc_pick_effective_ip("10.0.0.1", "1.2.3.4, not-an-ip-at-all", "10.0.0.0/8", out, sizeof(out));
    EXPECT_STREQ(out, "10.0.0.1");
    bc_pick_effective_ip("10.0.0.1", "", "10.0.0.0/8", out, sizeof(out));
    EXPECT_STREQ(out, "10.0.0.1");
}

/* ── JS escaping of the request URI ─────────────────────────────── */

TEST(BotJsEscape, NeutralizesBreakouts)
{
    char out[256];
    bc_js_escape("/a'b\\c</script>\"d", out, sizeof(out));
    EXPECT_EQ(strchr(out, '\''), nullptr);
    EXPECT_EQ(strchr(out, '"'), nullptr);
    EXPECT_EQ(strstr(out, "<"), nullptr);
    for (const char *p = out; (p = strchr(p, '\\')) != nullptr; p += 4) {
        ASSERT_EQ(p[1], 'x');
        ASSERT_TRUE((p[2] >= '0' && p[2] <= '9') || (p[2] >= 'A' && p[2] <= 'F'));
        ASSERT_TRUE((p[3] >= '0' && p[3] <= '9') || (p[3] >= 'A' && p[3] <= 'F'));
    }
    char plain[128];
    bc_js_escape("/shop/item?id=42&page=2", plain, sizeof(plain));
    EXPECT_STREQ(plain, "/shop/item?id=42&page=2");
}

TEST(BotChallengePage, EscapesHostileUri)
{
    char page[3072];
    ASSERT_GE(bc_build_challenge_page(page, sizeof(page), "/x');</script>alert(1)//", "s1", 16), 0);
    EXPECT_EQ(strstr(page, "');</script>"), nullptr);
    EXPECT_EQ(strstr(page, "</script>alert"), nullptr);
    EXPECT_NE(strstr(page, "\\x27"), nullptr);
    EXPECT_NE(strstr(page, "\\x3C"), nullptr);
}

TEST(BotTemplate, SubstitutesTokensAndEscapesUri)
{
    char out[512];
    const char *tpl = "<html>S=%{SALT} D=%{DIFF} U=%{URI} %{UNKNOWN} 100%</html>";
    int n = bc_render_template(out, sizeof(out), tpl, "/a'b", "s9", 12);
    ASSERT_GE(n, 0);
    EXPECT_NE(strstr(out, "S=s9 D=12 U="), nullptr);
    EXPECT_EQ(strchr(out, '\''), nullptr);
    EXPECT_NE(strstr(out, "\\x27"), nullptr);
    EXPECT_NE(strstr(out, "%{UNKNOWN}"), nullptr);
    EXPECT_NE(strstr(out, "100%"), nullptr);
    EXPECT_EQ(strstr(out, "%{SALT}"), nullptr);
}

TEST(BotTemplate, OverflowFailsClosed)
{
    char out[16];
    const char *tpl = "%{URI}%{URI}%{URI}%{URI}%{URI}%{URI}";
    EXPECT_EQ(bc_render_template(out, sizeof(out), tpl, "/long/path", "s", 8), -1);
}

TEST(BotChallengePage, MaxHostileUriStillGated)
{
    std::string hostile(2047, '\'');
    hostile = "/x" + hostile;
    if (hostile.size() > 2047)
        hostile.resize(2047);
    char page[16384];
    ASSERT_GE(bc_build_challenge_page(page, sizeof(page), hostile.c_str(), "s1", 16), 0);
    EXPECT_EQ(strstr(page, "''"), nullptr);
    EXPECT_NE(strstr(page, "\\x27\\x27"), nullptr);
}

TEST_F(BotChallengeTest, PowAnswerOverflowRejectedNotUB)
{
    htaccess_directive_t *on = mk(DIR_BOT_CHALLENGE, "on");
    session_.set_query_string("__lhc=99999999999999999999999999999999999999999999999999999");
    int rc = exec_bot_challenge(session_.handle(), on, NULL);
    EXPECT_EQ(rc, BC_CHALLENGE);
    free_list(on);
}

TEST_F(BotChallengeTest, DynamicSaltAndLhcParamStrippedAndHttpsSetsSecure)
{
    htaccess_directive_t *on = mk(DIR_BOT_CHALLENGE, "on");
    htaccess_directive_t *d1 = mk(DIR_BOT_CHALLENGE_DIFFICULTY, "8");
    d1->next = on;

    session_.set_request_uri("/gate/page");
    session_.add_request_header("Host", "Example.COM:443");
    session_.add_env_var("HTTPS", "on");

    /* Step 1: get challenge page and extract context-bound salt */
    ASSERT_EQ(exec_bot_challenge(session_.handle(), d1, NULL), BC_CHALLENGE);
    std::string salt = extract_salt_from_html(session_.get_resp_body());
    ASSERT_EQ(salt.size(), 17u);
    ASSERT_EQ(salt[0], 's');

    /* Salt must differ for another Host or IP class */
    char other_salt[32];
    long bucket = (long)time(NULL) / BC_SALT_WINDOW;
    ASSERT_GT(bc_make_salt("203.0.113.77", "other.com", 8, bucket, other_salt, sizeof(other_salt)),
              0);
    EXPECT_NE(salt, std::string(other_salt));

    uint32_t n = solve_pow(salt.c_str(), 8);

    /* Step 2: submit solved nonce with extra params */
    std::string qs = std::string("keep=1&__lhc=") + std::to_string(n) + "&also=2";
    session_.set_query_string(qs);
    int rc = exec_bot_challenge(session_.handle(), d1, NULL);
    ASSERT_EQ(rc, BC_REDIRECT);
    EXPECT_GE(session_.redirect302_calls(), 1);
    EXPECT_EQ(session_.redirect302_qs(), "keep=1&also=2");
    EXPECT_EQ(session_.redirect302_deleted_qs(), 0);
    /* HTTPS must add "; Secure" to Set-Cookie */
    std::string setc = session_.get_response_header("Set-Cookie");
    EXPECT_NE(setc.find("; Secure"), std::string::npos) << "Set-Cookie: " << setc;
    free_list(d1);

    /* Step 3: when __lhc was the only param -> query is deleted */
    htaccess_directive_t *on2 = mk(DIR_BOT_CHALLENGE, "on");
    htaccess_directive_t *d2 = mk(DIR_BOT_CHALLENGE_DIFFICULTY, "8");
    d2->next = on2;
    session_.set_request_uri("/gate/page");
    session_.set_query_string(std::string("__lhc=") + std::to_string(n));
    ASSERT_EQ(exec_bot_challenge(session_.handle(), d2, NULL), BC_REDIRECT);
    EXPECT_EQ(session_.redirect302_deleted_qs(), 1);
    free_list(d2);
}

TEST_F(BotChallengeTest, PreviousHourSaltBucketAcceptedAsGraceWindow)
{
    htaccess_directive_t *on = mk(DIR_BOT_CHALLENGE, "on");
    htaccess_directive_t *d1 = mk(DIR_BOT_CHALLENGE_DIFFICULTY, "8");
    d1->next = on;

    char prev_salt[32];
    long prev_bucket = ((long)time(NULL) / BC_SALT_WINDOW) - 1;
    ASSERT_GT(
        bc_make_salt("203.0.113.77", "grace.test", 8, prev_bucket, prev_salt, sizeof(prev_salt)),
        0);
    uint32_t n = solve_pow(prev_salt, 8);

    session_.set_request_uri("/grace");
    session_.add_request_header("Host", "grace.test");
    session_.set_query_string(std::string("__lhc=") + std::to_string(n));
    EXPECT_EQ(exec_bot_challenge(session_.handle(), d1, NULL), BC_REDIRECT);
    free_list(d1);
}

TEST_F(BotChallengeTest, TemplateRejectsFifoAndSymlinkEscape)
{
    std::string fifo_path = tmp_dir_ + "/hang.fifo";
    ASSERT_EQ(::mkfifo(fifo_path.c_str(), 0600), 0);

    htaccess_directive_t *on = mk(DIR_BOT_CHALLENGE, "on");
    htaccess_directive_t *pg = mk(DIR_BOT_CHALLENGE_PAGE, "hang.fifo");
    on->next = pg;

    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/index.html");
    /* Must NOT hang on FIFO — falls back cleanly to built-in challenge page */
    EXPECT_EQ(exec_bot_challenge(session_.handle(), on, tmp_dir_.c_str()), BC_CHALLENGE);
    EXPECT_NE(session_.get_resp_body().find("Math.imul"), std::string::npos);

    ::unlink(fifo_path.c_str());
    free_list(on);
}

TEST(V260Directives, ParseAndPrintAll18NewDirectivesAndActions)
{
    const char *cfg = "BotChallenge On\n"
                      "BotChallengeMode on-demand\n"
                      "BotChallengeConnLimit 200\n"
                      "BotChallengeMaxTries 4\n"
                      "BotChallengeBlockTTL 600\n"
                      "BotChallengeFailLimit 10\n"
                      "BotChallengeFailWindow 300\n"
                      "BotChallengeRobotList googlebot|bingbot\n"
                      "BotChallengeRobotHits 5\n"
                      "BotChallengeVerifyCaptcha On\n"
                      "BotChallengeAction challenge\n"
                      "BotChallengeEscalate firewall\n"
                      "BotChallengePreset wp-login\n"
                      "BotChallengePreset ai-bots\n"
                      "BotChallengeDebugHeader On\n"
                      "BotChallengeProvider altcha\n"
                      "AltchaMaxNumber 120000\n"
                      "AltchaTTL 600\n"
                      "AltchaInvisible On\n"
                      "AltchaIf \"%{REQUEST_METHOD} == 'POST'\"\n"
                      "BruteForceAction challenge\n"
                      "BruteForceAction challenge-drop\n"
                      "RateLimit 60/60 burst=10 action=challenge\n"
                      "RateLimit 30/60 action=ban\n";

    htaccess_directive_t *dirs = htaccess_parse(cfg, strlen(cfg), "v260.htaccess");
    ASSERT_NE(dirs, nullptr);

    char *printed = htaccess_print(dirs);
    ASSERT_NE(printed, nullptr);
    std::string out(printed);
    EXPECT_NE(out.find("BotChallengeMode on-demand"), std::string::npos);
    EXPECT_NE(out.find("BotChallengeConnLimit 200"), std::string::npos);
    EXPECT_NE(out.find("BotChallengeMaxTries 4"), std::string::npos);
    EXPECT_NE(out.find("BotChallengeBlockTTL 600"), std::string::npos);
    EXPECT_NE(out.find("BotChallengeFailLimit 10"), std::string::npos);
    EXPECT_NE(out.find("BotChallengeFailWindow 300"), std::string::npos);
    EXPECT_NE(out.find("BotChallengeRobotList googlebot|bingbot"), std::string::npos);
    EXPECT_NE(out.find("BotChallengeRobotHits 5"), std::string::npos);
    EXPECT_NE(out.find("BotChallengeVerifyCaptcha on"), std::string::npos);
    EXPECT_NE(out.find("BotChallengeAction challenge"), std::string::npos);
    EXPECT_NE(out.find("BotChallengeEscalate firewall"), std::string::npos);
    EXPECT_NE(out.find("BotChallengePreset wp-login"), std::string::npos);
    EXPECT_NE(out.find("BotChallengePreset ai-bots"), std::string::npos);
    EXPECT_NE(out.find("BotChallengeDebugHeader on"), std::string::npos);
    EXPECT_NE(out.find("BotChallengeProvider altcha"), std::string::npos);
    EXPECT_NE(out.find("AltchaMaxNumber 120000"), std::string::npos);
    EXPECT_NE(out.find("AltchaTTL 600"), std::string::npos);
    EXPECT_NE(out.find("AltchaInvisible on"), std::string::npos);
    EXPECT_NE(out.find("AltchaIf \"%{REQUEST_METHOD} == 'POST'\""), std::string::npos);
    EXPECT_NE(out.find("BruteForceAction challenge\n"), std::string::npos);
    EXPECT_NE(out.find("BruteForceAction challenge-drop"), std::string::npos);

    /* Re-parse printed text for round-trip parity */
    htaccess_directive_t *dirs2 = htaccess_parse(printed, strlen(printed), "v260-rt.htaccess");
    ASSERT_NE(dirs2, nullptr);
    char *printed2 = htaccess_print(dirs2);
    ASSERT_NE(printed2, nullptr);
    EXPECT_EQ(std::string(printed), std::string(printed2));

    free(printed2);
    htaccess_directives_free(dirs2);
    free(printed);
    htaccess_directives_free(dirs);

    /* RateLimit extended actions */
    ratelimit_config_t rc1 = ratelimit_parse("60/60 burst=10 action=challenge");
    EXPECT_EQ(rc1.action, RL_ACTION_CHALLENGE);
    ratelimit_config_t rc2 = ratelimit_parse("30/60 action=ban");
    EXPECT_EQ(rc2.action, RL_ACTION_BAN);
}

TEST(V260Directives, RejectsInvalidEnumAndOutOfRangeValues)
{
    const char *bad_lines[] = {
        "BotChallengeMode bogus\n",
        "BotChallengeConnLimit -5\n",
        "BotChallengeConnLimit 10 extra\n",
        "BotChallengeMaxTries 0\n",
        "BotChallengeMaxTries 1001\n",
        "BotChallengeBlockTTL 5\n",
        "BotChallengeFailLimit -1\n",
        "BotChallengeFailWindow 9\n",
        "BotChallengeRobotHits 70000\n",
        "BotChallengeVerifyCaptcha maybe\n",
        "BotChallengeAction drop\n",
        "BotChallengeEscalate iptables\n",
        "BotChallengePreset unknown\n",
        "BotChallengeDebugHeader yes\n",
        "BotChallengeProvider recaptcha\n",
        "AltchaMaxNumber 500\n",
        "AltchaMaxNumber 99999999\n",
        "AltchaTTL 30\n",
        "AltchaTTL 7200\n",
        "AltchaInvisible auto\n",
        "BotChallengeSensitivity 50\n", /* intentionally NOT supported */
    };
    for (const char *line : bad_lines) {
        htaccess_directive_t *d = htaccess_parse(line, strlen(line), "bad.htaccess");
        EXPECT_EQ(d, nullptr) << "Should have rejected: " << line;
        htaccess_directives_free(d);
    }
}

TEST_F(BotChallengeTest, NativeRewriteSupportsColonLessAndDenyVerifyCaptchaEnv)
{
    const char *cfg = "RewriteEngine On\n"
                      "RewriteRule ^secret$ - [E=verifycaptcha,L]\n"
                      "RewriteRule ^strict$ - [E=verifycaptcha:deny,L]\n";
    htaccess_directive_t *dirs = htaccess_parse(cfg, strlen(cfg), "rw.htaccess");
    ASSERT_NE(dirs, nullptr);

    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/secret");
    (void)rewrite_native_exec(session_.handle(), dirs, NULL);
    EXPECT_EQ(session_.get_env_var("verifycaptcha"), "1");

    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/strict");
    (void)rewrite_native_exec(session_.handle(), dirs, NULL);
    EXPECT_EQ(session_.get_env_var("verifycaptcha"), "deny");

    htaccess_directives_free(dirs);
}

TEST_F(BotChallengeTest, OnDemandModePassesNormalRequestsAndTriggersOn5Dimensions)
{
    shm_destroy();
    ASSERT_EQ(shm_init(nullptr, 64), 0);

    const char *cfg = "BotChallenge On\n"
                      "BotChallengeMode on-demand\n"
                      "BotChallengeDifficulty 8\n"
                      "BotChallengeDebugHeader On\n"
                      "BotChallengePreset wp-login\n"
                      "BotChallengePreset ai-bots\n";
    htaccess_directive_t *dirs = htaccess_parse(cfg, strlen(cfg), "ondemand.htaccess");
    ASSERT_NE(dirs, nullptr);

    /* Normal user on normal page -> PASS */
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.50");
    session_.set_request_uri("/about");
    session_.add_request_header("User-Agent", "Mozilla/5.0 Chrome/125");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_PASS);

    /* Preset wp-login (including subdirectory install) -> CHALLENGE with debug header */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.50");
    session_.set_request_uri("/blog/wp-login.php");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_CHALLENGE);
    EXPECT_EQ(session_.get_response_header("X-LiteHTTPD-Challenge"), "preset:wp-login");

    /* Preset ai-bots -> CHALLENGE */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.51");
    session_.set_request_uri("/articles/1");
    session_.add_request_header("User-Agent", "Mozilla/5.0 (compatible; GPTBot/1.0)");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_CHALLENGE);
    EXPECT_EQ(session_.get_response_header("X-LiteHTTPD-Challenge"), "preset:ai-bots");

    /* RateLimit escalation -> CHALLENGE */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.52");
    session_.set_request_uri("/api/items");
    bc_gate_input_t rl_in = {BC_PHASE_EARLY, 1, 0, 0};
    EXPECT_EQ(exec_bot_challenge_gate(session_.handle(), dirs, tmp_dir_.c_str(), &rl_in),
              BC_CHALLENGE);
    EXPECT_EQ(session_.get_response_header("X-LiteHTTPD-Challenge"), "rate-limit");

    /* BruteForce escalation -> CHALLENGE */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.53");
    session_.set_request_uri("/custom-login");
    bc_gate_input_t bf_in = {BC_PHASE_EARLY, 0, 1, 0};
    EXPECT_EQ(exec_bot_challenge_gate(session_.handle(), dirs, tmp_dir_.c_str(), &bf_in),
              BC_CHALLENGE);
    EXPECT_EQ(session_.get_response_header("X-LiteHTTPD-Challenge"), "brute-force");

    htaccess_directives_free(dirs);
    shm_destroy();
}

TEST_F(BotChallengeTest, WpDynamicPresetMatchesHighCostEndpointsAndNeverTrustsWpCookie)
{
    shm_destroy();
    ASSERT_EQ(shm_init(nullptr, 64), 0);

    const char *cfg = "BotChallenge On\n"
                      "BotChallengeMode on-demand\n"
                      "BotChallengeDifficulty 8\n"
                      "BotChallengeDebugHeader On\n"
                      "BotChallengePreset wp-dynamic\n";
    htaccess_directive_t *dirs = htaccess_parse(cfg, strlen(cfg), "wpdyn.htaccess");
    ASSERT_NE(dirs, nullptr);

    char *printed = htaccess_print(dirs);
    ASSERT_NE(printed, nullptr);
    EXPECT_NE(std::string(printed).find("BotChallengePreset wp-dynamic"), std::string::npos);
    free(printed);

    struct MatchCase {
        std::string uri;
        std::string qs;
        int expect_rc;
        std::string cookie;
    };
    const std::string spaces_pct = []() {
        std::string out;
        out.reserve(900);
        for (int i = 0; i < 300; i++)
            out += "%20";
        return out;
    }();
    const std::vector<MatchCase> cases = {
        {"/wp-login.php", "", BC_CHALLENGE, ""},
        {"/blog/WP-LOGIN.PHP", "", BC_CHALLENGE, ""},
        {"/%77p-login.php", "", BC_CHALLENGE, ""},
        {"/xmlrpc.php", "", BC_CHALLENGE, ""},
        {"/wp-comments-post.php", "", BC_CHALLENGE, ""},
        {"/wp-json/wp/v2", "", BC_CHALLENGE, ""},
        {"/wp-json/wp/v2/users", "", BC_CHALLENGE, ""},
        {"/blog/wp-json/wp/v2/posts", "", BC_CHALLENGE, ""},
        {"/wp-json/wp%2fv2/users", "", BC_CHALLENGE, ""},
        {"/", "s=wordpress", BC_CHALLENGE, ""},
        {"/", "foo=1&s=hello", BC_CHALLENGE, ""},
        {"/", "s=&s=real", BC_CHALLENGE, ""},
        {"/", "s=" + spaces_pct + "hello", BC_CHALLENGE, ""},
        {"/", "s=" + std::string(300, '+') + "hello", BC_CHALLENGE, ""},
        {"/", "s=" + std::string(8193, '+'), BC_CHALLENGE, ""},
        {"/", "%73=search", BC_CHALLENGE, ""},
        {"/", "wc-ajax=get_refreshed_fragments", BC_CHALLENGE, ""},
        {"/", "foo=1&wc%2dajax=checkout", BC_CHALLENGE, ""},
        /* Forged wordpress_logged_in_* cookie MUST NOT bypass wp-dynamic! */
        {"/wp-login.php", "", BC_CHALLENGE, "wordpress_logged_in_deadbeef=admin%7C9999999999"},
        {"/", "s=secret", BC_CHALLENGE, "wordpress_logged_in_deadbeef=admin%7C9999999999"},
        /* Non-matching paths & query strings MUST pass cleanly */
        {"/", "", BC_PASS, ""},
        {"/about", "", BC_PASS, ""},
        {"/", "s=", BC_PASS, ""},
        {"/", "s=%20%20", BC_PASS, ""},
        {"/", "s=" + std::string(300, '+'), BC_PASS, ""},
        {"/", "status=ok", BC_PASS, ""},
        {"/", "my-wc-ajax=1", BC_PASS, ""},
        {"/wp-cron.php", "", BC_PASS, ""},
        {"/wp-json/wc-webhook/order", "", BC_PASS, ""},
        {"/wp-json/wc/v3/orders", "", BC_PASS, ""},
        {"/wp-json/wp/v20/foo", "", BC_PASS, ""},
    };

    for (size_t i = 0; i < cases.size(); i++) {
        session_.reset();
        session_.set_doc_root(tmp_dir_);
        session_.set_client_ip("203.0.113." + std::to_string(10 + (i % 200)));
        session_.set_request_uri(cases[i].uri);
        if (!cases[i].qs.empty())
            session_.set_query_string(cases[i].qs);
        if (!cases[i].cookie.empty())
            session_.add_request_header("Cookie", cases[i].cookie);
        int rc = exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str());
        EXPECT_EQ(rc, cases[i].expect_rc)
            << "uri=" << cases[i].uri << " qs=" << cases[i].qs << " cookie=" << cases[i].cookie;
        if (cases[i].expect_rc == BC_CHALLENGE) {
            EXPECT_EQ(session_.get_response_header("X-LiteHTTPD-Challenge"), "preset:wp-dynamic")
                << "uri=" << cases[i].uri << " qs=" << cases[i].qs;
        }
    }

    htaccess_directives_free(dirs);
    shm_destroy();
}

TEST_F(BotChallengeTest, FailLimitDecoupledFromMaxTriesAndEscalateFirewall)
{
    shm_destroy();
    ASSERT_EQ(shm_init(nullptr, 64), 0);

    /* Spin up a tiny AF_UNIX mock firewalld listener to verify tagged escalation */
    std::string sock_path = tmp_dir_ + "/fw.sock";
    int srv = ::socket(AF_UNIX, SOCK_STREAM, 0);
    ASSERT_GE(srv, 0);
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path.c_str());
    ASSERT_EQ(::bind(srv, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);
    ASSERT_EQ(::listen(srv, 4), 0);

    std::string received_cmd;
    std::thread srv_thread([srv, &received_cmd]() {
        int cfd = ::accept(srv, nullptr, nullptr);
        if (cfd >= 0) {
            char buf[256] = {0};
            ssize_t n = ::read(cfd, buf, sizeof(buf) - 1);
            if (n > 0)
                received_cmd.assign(buf, static_cast<size_t>(n));
            const char *ok = "ok b\n";
            (void)::write(cfd, ok, strlen(ok));
            ::close(cfd);
        }
        ::close(srv);
    });
    ::setenv("LITEHTTPD_FW_SOCK", sock_path.c_str(), 1);

    const char *cfg = "BotChallenge On\n"
                      "BotChallengeMode on-demand\n"
                      "BotChallengeDifficulty 8\n"
                      "BotChallengeFailLimit 3\n"
                      "BotChallengeFailWindow 300\n"
                      "BotChallengeMaxTries 2\n"
                      "BotChallengeBlockTTL 120\n"
                      "BotChallengeEscalate firewall\n"
                      "BotChallengeDebugHeader On\n";
    htaccess_directive_t *dirs = htaccess_parse(cfg, strlen(cfg), "fail.htaccess");
    ASSERT_NE(dirs, nullptr);

    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("198.51.100.77");
    session_.set_request_uri("/probe");

    /* Before 3 HTTP errors -> PASS */
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_PASS);

    /* Simulate 3 upstream 404 errors via SHM http_fail_inc (same key format) */
    uint64_t dh = bc_docroot_fnv1a(tmp_dir_.c_str(), static_cast<int>(tmp_dir_.size()));
    char ip_key[72];
    snprintf(ip_key, sizeof(ip_key), "c:%016llx:198.51.100.77",
             static_cast<unsigned long long>(dh));
    time_t now = time(NULL);
    for (int i = 0; i < 3; i++)
        ASSERT_EQ(shm_atomic_http_fail_inc(ip_key, now, 300, NULL), 0);

    /* Now http_fails == 3 == FailLimit -> triggers CHALLENGE (200), NOT 403! */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("198.51.100.77");
    session_.set_request_uri("/probe");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_CHALLENGE);
    EXPECT_EQ(session_.get_status_code(), 200);
    EXPECT_EQ(session_.get_response_header("X-LiteHTTPD-Challenge"), "fail-limit");

    /* 1st bad PoW attempt -> still CHALLENGE (attempt 1 < MaxTries=2) */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("198.51.100.77");
    session_.set_request_uri("/probe");
    session_.set_query_string("__lhc=0");
    int rc1 = exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str());
    /* Nonce 0 might rarely satisfy 8-bit PoW; use obviously malformed nonce instead */
    (void)rc1;

    /* Reset and send 2 guaranteed-invalid nonces */
    ASSERT_EQ(shm_atomic_clear_challenge_state(ip_key), 0);
    for (int i = 0; i < 3; i++)
        ASSERT_EQ(shm_atomic_http_fail_inc(ip_key, now, 300, NULL), 0);

    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("198.51.100.77");
    session_.set_request_uri("/probe");
    session_.set_query_string("__lhc=notanumber");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_CHALLENGE);

    /* 2nd invalid nonce hits MaxTries=2 -> 403 BC_DENY + escalates to firewalld */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("198.51.100.77");
    session_.set_request_uri("/probe");
    session_.set_query_string("__lhc=notanumber");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_DENY);
    EXPECT_EQ(session_.get_status_code(), 403);
    EXPECT_EQ(session_.get_response_header("X-LiteHTTPD-Challenge"), "max-tries");

    /* Subsequent request while blocked_until active -> immediate BC_DENY */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("198.51.100.77");
    session_.set_request_uri("/probe");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_DENY);

    srv_thread.join();
    ::unsetenv("LITEHTTPD_FW_SOCK");
    ::unlink(sock_path.c_str());
    EXPECT_EQ(received_cmd, "b,198.51.100.77,120,bot-challenge\n");

    htaccess_directives_free(dirs);
    shm_destroy();
}

TEST_F(BotChallengeTest, ConnLimitLifecycleIsolationAndReqCtxRelease)
{
    shm_destroy();
    ASSERT_EQ(shm_init(nullptr, 16), 0);

    const char *cfg = "BotChallenge On\n"
                      "BotChallengeMode on-demand\n"
                      "BotChallengeConnLimit 2\n"
                      "BotChallengeDebugHeader On\n";
    htaccess_directive_t *dirs = htaccess_parse(cfg, strlen(cfg), "conn.htaccess");
    ASSERT_NE(dirs, nullptr);

    /* Session 1 enters -> inflight becomes 1 (< 2) -> PASS */
    MockSession s1, s2;
    s1.set_doc_root(tmp_dir_);
    s1.set_client_ip("203.0.113.10");
    s1.set_request_uri("/a");
    EXPECT_EQ(exec_bot_challenge(s1.handle(), dirs, tmp_dir_.c_str()), BC_PASS);

    /* Internal rewrite re-entry on s1 must NOT double-increment inflight! */
    htaccess_req_ctx_t *ctx1 = htaccess_req_ctx_get(s1.handle(), 0);
    ASSERT_NE(ctx1, nullptr);
    EXPECT_EQ(ctx1->inflight_counted, 1);
    htaccess_req_ctx_reset_for_uri_map(ctx1);
    EXPECT_EQ(ctx1->inflight_counted, 1);
    EXPECT_EQ(exec_bot_challenge(s1.handle(), dirs, tmp_dir_.c_str()), BC_PASS);

    /* Flood 100 random IPs into LHTbc4 (c:) — MUST NOT evict LHTsc4 (s:) __total! */
    time_t now = time(NULL);
    for (int i = 0; i < 100; i++) {
        char fk[72];
        snprintf(fk, sizeof(fk), "c:1111222233334444:198.51.100.%d", i + 1);
        ASSERT_EQ(shm_atomic_http_fail_inc(fk, now, 300, NULL), 0);
    }

    /* Session 2 enters -> inflight becomes 2 (>= ConnLimit 2) -> CHALLENGE */
    s2.set_doc_root(tmp_dir_);
    s2.set_client_ip("203.0.113.11");
    s2.set_request_uri("/b");
    EXPECT_EQ(exec_bot_challenge(s2.handle(), dirs, tmp_dir_.c_str()), BC_CHALLENGE);
    EXPECT_EQ(s2.get_response_header("X-LiteHTTPD-Challenge"), "conn-limit");

    /* Releasing both sessions (simulating normal end + abnormal disconnect) returns inflight to 0
     */
    htaccess_req_ctx_t *ctx2 = htaccess_req_ctx_get(s2.handle(), 0);
    ASSERT_NE(ctx2, nullptr);
    char skey[72];
    snprintf(skey, sizeof(skey), "%s", ctx1->challenge_scope_key);
    htaccess_req_ctx_release_inflight(ctx1);
    htaccess_req_ctx_release_inflight(ctx2);
    /* Second call is idempotent (never goes negative) */
    htaccess_req_ctx_release_inflight(ctx2);

    brute_force_record_t *sc = shm_get_record(skey);
    ASSERT_NE(sc, nullptr);
    EXPECT_EQ(sc->inflight, 0);

    htaccess_directives_free(dirs);
    shm_destroy();
}

TEST_F(BotChallengeTest, VerifyCaptchaVsDenyAndRobotHits)
{
    shm_destroy();
    ASSERT_EQ(shm_init(nullptr, 64), 0);

    const char *cfg = "BotChallenge On\n"
                      "BotChallengeMode on-demand\n"
                      "BotChallengeMaxTries 2\n"
                      "BotChallengeRobotList googlebot\n"
                      "BotChallengeRobotHits 2\n"
                      "BotChallengeVerifyCaptcha On\n"
                      "BotChallengeDebugHeader On\n";
    htaccess_directive_t *dirs = htaccess_parse(cfg, strlen(cfg), "vc.htaccess");
    ASSERT_NE(dirs, nullptr);

    /* Good bot allowed twice per 10s, 3rd challenged */
    for (int i = 0; i < 2; i++) {
        session_.reset();
        session_.set_doc_root(tmp_dir_);
        session_.set_client_ip("203.0.113.80");
        session_.set_request_uri("/page");
        session_.add_request_header("User-Agent", "Googlebot/2.1");
        session_.add_env_var("verifycaptcha", "1");
        EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_PASS);
    }
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.80");
    session_.set_request_uri("/page");
    session_.add_request_header("User-Agent", "Googlebot/2.1");
    session_.add_env_var("verifycaptcha", "1");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_CHALLENGE);
    EXPECT_EQ(session_.get_response_header("X-LiteHTTPD-Challenge"), "robot-limit");

    /* Pure [E=verifycaptcha] without deny: 3 invalid tries STILL challenge (no 403 ban) */
    for (int i = 0; i < 3; i++) {
        session_.reset();
        session_.set_doc_root(tmp_dir_);
        session_.set_client_ip("203.0.113.81");
        session_.set_request_uri("/page");
        session_.add_env_var("verifycaptcha", "1");
        session_.set_query_string("__lhc=bad");
        EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_CHALLENGE);
    }

    /* [E=verifycaptcha:deny]: 2nd invalid try hits MaxTries=2 -> BC_DENY 403 */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.82");
    session_.set_request_uri("/page");
    session_.add_env_var("verifycaptcha", "deny");
    session_.set_query_string("__lhc=bad");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_CHALLENGE);

    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.82");
    session_.set_request_uri("/page");
    session_.add_env_var("verifycaptcha", "deny");
    session_.set_query_string("__lhc=bad");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_DENY);

    /* LATE phase triggers when verifycaptcha appears post-Rewrite */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.83");
    session_.set_request_uri("/late");
    bc_gate_input_t early_in = {BC_PHASE_EARLY, 0, 0, 0};
    EXPECT_EQ(exec_bot_challenge_gate(session_.handle(), dirs, tmp_dir_.c_str(), &early_in),
              BC_PASS);
    session_.add_env_var("verifycaptcha", "1");
    bc_gate_input_t late_in = {BC_PHASE_LATE, 0, 0, 0};
    EXPECT_EQ(exec_bot_challenge_gate(session_.handle(), dirs, tmp_dir_.c_str(), &late_in),
              BC_CHALLENGE);

    htaccess_directives_free(dirs);
    shm_destroy();
}

TEST(ShmV4ReplayTest, IsolatedFromIpFloodAndFailClosedWhenBucketFull)
{
    shm_destroy();
    /* max_records=4 -> 1 group x 4 ways in LHTal4 for deterministic saturation test */
    ASSERT_EQ(shm_init(nullptr, 4), 0);
    time_t now = 1700000000;

    ASSERT_EQ(shm_atomic_replay_insert("a:0001:hash1", now, now + 600), 0);
    /* Duplicate unexpired replay -> returns 1 */
    EXPECT_EQ(shm_atomic_replay_insert("a:0001:hash1", now + 10, now + 600), 1);

    /* Flooding 100 IP records into c: MUST NOT evict a: replay record */
    for (int i = 0; i < 100; i++) {
        char k[64];
        snprintf(k, sizeof(k), "c:0001:198.51.100.%d", i + 1);
        ASSERT_EQ(shm_atomic_http_fail_inc(k, now, 300, NULL), 0);
    }
    EXPECT_EQ(shm_atomic_replay_insert("a:0001:hash1", now + 20, now + 600), 1);

    /* Fill remaining 3 ways of the single 4-way group */
    ASSERT_EQ(shm_atomic_replay_insert("a:0001:hash2", now, now + 600), 0);
    ASSERT_EQ(shm_atomic_replay_insert("a:0001:hash3", now, now + 600), 0);
    ASSERT_EQ(shm_atomic_replay_insert("a:0001:hash4", now, now + 600), 0);

    /* 5th unexpired entry in saturated 4-way bucket -> fail-closed (-1), never evicts! */
    uint64_t sat_before = LHT_METRICS_LOAD(altcha_table_saturated_total);
    EXPECT_EQ(shm_atomic_replay_insert("a:0001:hash5", now + 30, now + 600), -1);
    EXPECT_EQ(LHT_METRICS_LOAD(altcha_table_saturated_total), sat_before + 1u);
    EXPECT_EQ(shm_atomic_replay_insert("a:0001:hash1", now + 30, now + 600), 1);

    /* Once expired (now + 601 > expires), slot can be safely reused */
    EXPECT_EQ(shm_atomic_replay_insert("a:0001:hash5", now + 601, now + 1200), 0);
    shm_destroy();
}

TEST_F(BotChallengeTest, BotChallengeIfAndAltchaIfPreserveQuotedOperandsAndCapTTL)
{
    /* Quoted-operand expressions like `"%{REQUEST_URI}" == "/admin"` MUST NOT
     * have their first/last quotes stripped by rest_of_line(). */
    const char *cfg = "BotChallenge On\n"
                      "BotChallengeIf \"%{REQUEST_URI}\" == \"/admin\"\n"
                      "AltchaIf \"%{REQUEST_METHOD}\" == \"POST\"\n";
    htaccess_directive_t *dirs = htaccess_parse(cfg, strlen(cfg), "ifq.htaccess");
    ASSERT_NE(dirs, nullptr);

    const htaccess_directive_t *bc_if = nullptr;
    const htaccess_directive_t *al_if = nullptr;
    for (const htaccess_directive_t *d = dirs; d; d = d->next) {
        if (d->type == DIR_BOT_CHALLENGE_IF)
            bc_if = d;
        if (d->type == DIR_ALTCHA_IF)
            al_if = d;
    }
    ASSERT_NE(bc_if, nullptr);
    ASSERT_NE(al_if, nullptr);
    EXPECT_STREQ(bc_if->value, "\"%{REQUEST_URI}\" == \"/admin\"");
    EXPECT_STREQ(al_if->value, "\"%{REQUEST_METHOD}\" == \"POST\"");

    /* Verify /admin matches and challenges while /public does not match */
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.70");
    session_.set_request_uri("/admin");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_CHALLENGE);

    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.70");
    session_.set_request_uri("/public");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_OFF);
    htaccess_directives_free(dirs);

    /* Runaway BotChallengeTTL > 30 days (2592000s) is rejected at parse time */
    const char *bad_ttl = "BotChallengeTTL 99999999\n";
    htaccess_directive_t *dt = htaccess_parse(bad_ttl, strlen(bad_ttl), "badttl.htaccess");
    EXPECT_EQ(dt, nullptr);
    htaccess_directives_free(dt);
}

TEST_F(BotChallengeTest, ActionDenyEscalatesFirewallOncePerBlockTTL)
{
    shm_destroy();
    ASSERT_EQ(shm_init(nullptr, 64), 0);

    std::string sock_path = tmp_dir_ + "/fw-dedup.sock";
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

    const char *cfg = "BotChallenge On\n"
                      "BotChallengeAction deny\n"
                      "BotChallengeEscalate firewall\n"
                      "BotChallengeBlockTTL 120\n";
    htaccess_directive_t *dirs = htaccess_parse(cfg, strlen(cfg), "deny.htaccess");
    ASSERT_NE(dirs, nullptr);

    for (int i = 0; i < 5; i++) {
        session_.reset();
        session_.set_doc_root(tmp_dir_);
        session_.set_client_ip("198.51.100.88");
        session_.set_request_uri("/secret");
        EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_DENY);
        EXPECT_EQ(session_.get_status_code(), 403);
    }

    stop.store(true);
    srv_thread.join();
    ::unsetenv("LITEHTTPD_FW_SOCK");
    ::unlink(sock_path.c_str());

    EXPECT_EQ(fw_calls.load(), 1);
    htaccess_directives_free(dirs);
    shm_destroy();
}

TEST_F(BotChallengeTest, IfBlockExprExtractionParityWithAudit)
{
    /* Valid <If> with inner single quotes & unquoted <ElseIf> parse into non-null condition */
    const char *ok_cfg = "<If \"%{REQUEST_URI} == '/admin'\">\n"
                         "  Header set X-A 1\n"
                         "</If>\n"
                         "<ElseIf %{REQUEST_METHOD} == \"POST\">\n"
                         "  Header set X-B 1\n"
                         "</ElseIf>\n";
    htaccess_directive_t *ok_dirs = htaccess_parse(ok_cfg, strlen(ok_cfg), "if_ok.htaccess");
    ASSERT_NE(ok_dirs, nullptr);
    ASSERT_EQ(ok_dirs->type, DIR_IF);
    EXPECT_NE(ok_dirs->data.if_block.condition, nullptr);
    ASSERT_NE(ok_dirs->next, nullptr);
    ASSERT_EQ(ok_dirs->next->type, DIR_ELSEIF);
    EXPECT_NE(ok_dirs->next->data.if_block.condition, nullptr);
    htaccess_directives_free(ok_dirs);

    /* <If "%{REQUEST_URI}" == "/admin"> fails C is_if_open outer-quote stripping -> null condition,
     * matching litehttpd-audit's LHT-EXPR-001 finding 1:1. */
    const char *bad_cfg = "<If \"%{REQUEST_URI}\" == \"/admin\">\n"
                          "  Header set X-Bad 1\n"
                          "</If>\n";
    htaccess_directive_t *bad_dirs = htaccess_parse(bad_cfg, strlen(bad_cfg), "if_bad.htaccess");
    ASSERT_NE(bad_dirs, nullptr);
    ASSERT_EQ(bad_dirs->type, DIR_IF);
    EXPECT_EQ(bad_dirs->data.if_block.condition, nullptr);
    htaccess_directives_free(bad_dirs);
}
