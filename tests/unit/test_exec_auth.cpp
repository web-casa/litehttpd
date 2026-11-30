/**
 * test_exec_auth.cpp - Unit tests for AuthType Basic executor
 *
 * Tests auth flow: no credentials → 401, wrong credentials → 401,
 * correct credentials → pass, missing AuthUserFile → 500.
 *
 * Validates: Requirements 10.1-10.8
 */
#include <gtest/gtest.h>
#include <crypt.h>
#include <cstring>
#include <unistd.h>
#include <cstdlib>
#include <cstdio>
#include <string>

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_exec_auth.h"
#include "htaccess_botcrypto.h"
#include "htaccess_directive.h"
#include "htaccess_metrics.h"
#include "htaccess_parser.h"
#include "htaccess_printer.h"
#include "litehttpd_rs.h"
}

static htaccess_directive_t *parse(const char *input)
{
    return htaccess_parse(input, strlen(input), "test");
}

/* Base64 encode helper for "user:pass" */
static std::string base64_encode(const std::string &input)
{
    static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    unsigned int val = 0;
    int valb = -6;
    for (unsigned char c : input) {
        val = (val << 8) + c;
        valb += 8;
        while (valb >= 0) {
            out.push_back(table[(val >> valb) & 0x3F]);
            valb -= 6;
        }
    }
    if (valb > -6)
        out.push_back(table[((val << 8) >> (valb + 8)) & 0x3F]);
    while (out.size() % 4)
        out.push_back('=');
    return out;
}

class AuthBasicTest : public ::testing::Test {
  public:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        auth_cache_clear();
        unsetenv("LITEHTTPD_MAX_BCRYPT_COST");
        session_.reset();
        /* Create a temp document root and place the htpasswd inside it.
         * exec_auth_basic() confines AuthUserFile to the document-root
         * subtree, so the test mirrors a realistic, allowed layout. */
        char dirbuf[] = "/tmp/authroot_XXXXXX";
        char *dir = mkdtemp(dirbuf);
        if (dir) {
            docroot_ = dir;
            session_.set_doc_root(docroot_);
            tmpfile_ = docroot_ + "/.htpasswd";
            FILE *f = fopen(tmpfile_.c_str(), "w");
            if (f) {
                /* testuser:testpass — generate crypt hash */
                const char *hash = crypt("testpass", "ab");
                fprintf(f, "testuser:%s\n", hash);
                fclose(f);
            }
        }
    }
    void TearDown() override
    {
        unsetenv("LITEHTTPD_MAX_BCRYPT_COST");
        auth_cache_clear();
        if (!tmpfile_.empty())
            remove(tmpfile_.c_str());
        if (!docroot_.empty())
            rmdir(docroot_.c_str());
    }

  protected:
    MockSession session_;
    std::string tmpfile_;
    std::string docroot_;
};

/* No credentials → 401 */
TEST_F(AuthBasicTest, NoCredentials401)
{
    std::string input = "AuthType Basic\n"
                        "AuthName \"Restricted\"\n"
                        "AuthUserFile " +
                        tmpfile_ +
                        "\n"
                        "Require valid-user\n";
    auto *dirs = parse(input.c_str());
    ASSERT_NE(dirs, nullptr);

    /* No auth header set */
    int rc = exec_auth_basic(session_.handle(), dirs);
    EXPECT_EQ(rc, LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 401);
    EXPECT_FALSE(session_.get_www_authenticate().empty());

    htaccess_directives_free(dirs);
}

/* Wrong credentials → 401 */
TEST_F(AuthBasicTest, WrongCredentials401)
{
    std::string input = "AuthType Basic\n"
                        "AuthName \"Restricted\"\n"
                        "AuthUserFile " +
                        tmpfile_ +
                        "\n"
                        "Require valid-user\n";
    auto *dirs = parse(input.c_str());
    ASSERT_NE(dirs, nullptr);

    std::string auth = "Basic " + base64_encode("testuser:wrongpass");
    session_.set_auth_header(auth);

    int rc = exec_auth_basic(session_.handle(), dirs);
    EXPECT_EQ(rc, LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 401);

    htaccess_directives_free(dirs);
}

/* Correct credentials → pass */
TEST_F(AuthBasicTest, CorrectCredentialsPass)
{
    std::string input = "AuthType Basic\n"
                        "AuthName \"Restricted\"\n"
                        "AuthUserFile " +
                        tmpfile_ +
                        "\n"
                        "Require valid-user\n";
    auto *dirs = parse(input.c_str());
    ASSERT_NE(dirs, nullptr);

    std::string auth = "Basic " + base64_encode("testuser:testpass");
    session_.set_auth_header(auth);

    int rc = exec_auth_basic(session_.handle(), dirs);
    EXPECT_EQ(rc, LSI_OK);

    htaccess_directives_free(dirs);
}

/* Require user with matching username + correct password → pass */
TEST_F(AuthBasicTest, RequireUserMatchPasses)
{
    std::string input = "AuthType Basic\n"
                        "AuthName \"Restricted\"\n"
                        "AuthUserFile " +
                        tmpfile_ +
                        "\n"
                        "Require user testuser alice\n";
    auto *dirs = parse(input.c_str());
    ASSERT_NE(dirs, nullptr);

    std::string auth = "Basic " + base64_encode("testuser:testpass");
    session_.set_auth_header(auth);

    int rc = exec_auth_basic(session_.handle(), dirs);
    EXPECT_EQ(rc, LSI_OK);

    htaccess_directives_free(dirs);
}

/* Require user where the authenticated user is NOT listed → 403
 * (valid credentials, but not an allowed user). */
TEST_F(AuthBasicTest, RequireUserMismatch403)
{
    std::string input = "AuthType Basic\n"
                        "AuthName \"Restricted\"\n"
                        "AuthUserFile " +
                        tmpfile_ +
                        "\n"
                        "Require user alice bob\n";
    auto *dirs = parse(input.c_str());
    ASSERT_NE(dirs, nullptr);

    std::string auth = "Basic " + base64_encode("testuser:testpass");
    session_.set_auth_header(auth);

    int rc = exec_auth_basic(session_.handle(), dirs);
    EXPECT_EQ(rc, LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 403);

    htaccess_directives_free(dirs);
}

/* Require user without credentials → 401 (must NOT fail open). */
TEST_F(AuthBasicTest, RequireUserNoCredentials401)
{
    std::string input = "AuthType Basic\n"
                        "AuthName \"Restricted\"\n"
                        "AuthUserFile " +
                        tmpfile_ +
                        "\n"
                        "Require user testuser\n";
    auto *dirs = parse(input.c_str());
    ASSERT_NE(dirs, nullptr);

    int rc = exec_auth_basic(session_.handle(), dirs);
    EXPECT_EQ(rc, LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 401);

    htaccess_directives_free(dirs);
}

/* Unsupported "Require group" must parse to a fail-closed directive,
 * never be silently dropped (which would leave the dir unprotected). */
TEST_F(AuthBasicTest, RequireGroupParsesToFailClosed)
{
    auto *dirs = parse("Require group admins\n");
    ASSERT_NE(dirs, nullptr);
    EXPECT_EQ(dirs->type, DIR_REQUIRE_GROUP);

    /* And it must round-trip cleanly (not duplicate the "group" keyword). */
    char *printed = htaccess_print(dirs);
    ASSERT_NE(printed, nullptr);
    EXPECT_NE(strstr(printed, "Require group admins"), nullptr);
    EXPECT_EQ(strstr(printed, "group group"), nullptr);
    free(printed);

    htaccess_directives_free(dirs);
}

/* Require user inside <RequireAll> must be preserved (not dropped by the
 * container allowlist) AND enforced — a valid-user inside RequireAll must
 * NOT widen acceptance to any authenticated user. testuser is valid but
 * not "alice", so access must be denied (403). */
TEST_F(AuthBasicTest, RequireUserInRequireAllEnforced)
{
    std::string input = "AuthType Basic\n"
                        "AuthName \"Restricted\"\n"
                        "AuthUserFile " +
                        tmpfile_ +
                        "\n"
                        "<RequireAll>\n"
                        "Require valid-user\n"
                        "Require user alice\n"
                        "</RequireAll>\n";
    auto *dirs = parse(input.c_str());
    ASSERT_NE(dirs, nullptr);

    std::string auth = "Basic " + base64_encode("testuser:testpass");
    session_.set_auth_header(auth);

    int rc = exec_auth_basic(session_.handle(), dirs);
    EXPECT_EQ(rc, LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 403);

    htaccess_directives_free(dirs);
}

/* Two distinct "Require user" lists inside <RequireAll> mean the user must
 * be in BOTH (AND). testuser is in the first list but not the second (alice),
 * so access must be denied. Regression: a flat-OR of the lists would have let
 * testuser through (fail-open). */
TEST_F(AuthBasicTest, RequireAllMultipleUserListsAreAnded)
{
    std::string input = "AuthType Basic\n"
                        "AuthName \"Restricted\"\n"
                        "AuthUserFile " +
                        tmpfile_ +
                        "\n"
                        "<RequireAll>\n"
                        "Require user testuser\n"
                        "Require user alice\n"
                        "</RequireAll>\n";
    auto *dirs = parse(input.c_str());
    ASSERT_NE(dirs, nullptr);

    std::string auth = "Basic " + base64_encode("testuser:testpass");
    session_.set_auth_header(auth);

    int rc = exec_auth_basic(session_.handle(), dirs);
    EXPECT_EQ(rc, LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 403);

    htaccess_directives_free(dirs);
}

/* Same container, but the listed user (testuser) authenticates → pass. */
TEST_F(AuthBasicTest, RequireUserInRequireAllMatchPasses)
{
    std::string input = "AuthType Basic\n"
                        "AuthName \"Restricted\"\n"
                        "AuthUserFile " +
                        tmpfile_ +
                        "\n"
                        "<RequireAll>\n"
                        "Require valid-user\n"
                        "Require user testuser\n"
                        "</RequireAll>\n";
    auto *dirs = parse(input.c_str());
    ASSERT_NE(dirs, nullptr);

    std::string auth = "Basic " + base64_encode("testuser:testpass");
    session_.set_auth_header(auth);

    int rc = exec_auth_basic(session_.handle(), dirs);
    EXPECT_EQ(rc, LSI_OK);

    htaccess_directives_free(dirs);
}

/* Missing AuthUserFile → 500 */
TEST_F(AuthBasicTest, MissingAuthUserFile500)
{
    const char *input = "AuthType Basic\n"
                        "AuthName \"Restricted\"\n"
                        "AuthUserFile /nonexistent/path/htpasswd\n"
                        "Require valid-user\n";
    auto *dirs = parse(input);
    ASSERT_NE(dirs, nullptr);

    std::string auth = "Basic " + base64_encode("testuser:testpass");
    session_.set_auth_header(auth);

    int rc = exec_auth_basic(session_.handle(), dirs);
    EXPECT_EQ(rc, LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 500);

    htaccess_directives_free(dirs);
}

/* No AuthType → no auth required */
TEST_F(AuthBasicTest, NoAuthTypeNoAuthRequired)
{
    const char *input = "Header set X-Test value\n";
    auto *dirs = parse(input);
    ASSERT_NE(dirs, nullptr);

    int rc = exec_auth_basic(session_.handle(), dirs);
    EXPECT_EQ(rc, LSI_OK);

    htaccess_directives_free(dirs);
}

/* htpasswd_check with crypt hash */
TEST_F(AuthBasicTest, HtpasswdCheckCrypt)
{
    const char *raw = crypt("hello", "ab");
    ASSERT_NE(raw, nullptr);
    /* Must copy — crypt() uses a static buffer */
    std::string hash(raw);
    EXPECT_EQ(htpasswd_check(hash.c_str(), "hello"), 1);
    EXPECT_EQ(htpasswd_check(hash.c_str(), "wrong"), 0);
}

/* Parsing round-trip for auth directives */
TEST_F(AuthBasicTest, ParseRoundTrip)
{
    const char *input = "AuthType Basic\n"
                        "AuthName \"My Realm\"\n"
                        "AuthUserFile /etc/htpasswd\n"
                        "Require valid-user\n";
    auto *dirs = parse(input);
    ASSERT_NE(dirs, nullptr);

    /* Verify types */
    EXPECT_EQ(dirs->type, DIR_AUTH_TYPE);
    EXPECT_STREQ(dirs->value, "Basic");
    ASSERT_NE(dirs->next, nullptr);
    EXPECT_EQ(dirs->next->type, DIR_AUTH_NAME);
    EXPECT_STREQ(dirs->next->value, "My Realm");
    ASSERT_NE(dirs->next->next, nullptr);
    EXPECT_EQ(dirs->next->next->type, DIR_AUTH_USER_FILE);
    EXPECT_STREQ(dirs->next->next->value, "/etc/htpasswd");
    ASSERT_NE(dirs->next->next->next, nullptr);
    EXPECT_EQ(dirs->next->next->next->type, DIR_REQUIRE_VALID_USER);

    htaccess_directives_free(dirs);
}

/* v2.6.0: bcrypt cost cap default (12) + env clamping [4..16] + high-cost rejection */
TEST_F(AuthBasicTest, BcryptCostCapRejectsHighCostAndRespectsEnv)
{
    EXPECT_EQ(auth_get_max_bcrypt_cost(), 12);

    setenv("LITEHTTPD_MAX_BCRYPT_COST", "2", 1);
    EXPECT_EQ(auth_get_max_bcrypt_cost(), 4);
    setenv("LITEHTTPD_MAX_BCRYPT_COST", "99", 1);
    EXPECT_EQ(auth_get_max_bcrypt_cost(), 16);
    setenv("LITEHTTPD_MAX_BCRYPT_COST", "bad", 1);
    EXPECT_EQ(auth_get_max_bcrypt_cost(), 12);
    unsetenv("LITEHTTPD_MAX_BCRYPT_COST");

    /* Cost 13+ must be rejected immediately before calling crypt_r(). */
    const char *cost13_y = "$2y$13$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234";
    const char *cost14_b = "$2b$14$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234";
    const char *cost15_a = "$2a$15$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234";
    EXPECT_EQ(htpasswd_check(cost13_y, "secret"), -1);
    EXPECT_EQ(htpasswd_check(cost14_b, "secret"), -1);
    EXPECT_EQ(htpasswd_check(cost15_a, "secret"), -1);

    /* Write a cost-13 bcrypt entry into .htpasswd and verify exec_auth_basic returns 401 */
    FILE *f = fopen(tmpfile_.c_str(), "w");
    ASSERT_NE(f, nullptr);
    fprintf(f, "highcost:%s\n", cost13_y);
    fclose(f);

    std::string input = "AuthType Basic\n"
                        "AuthName \"Restricted\"\n"
                        "AuthUserFile " +
                        tmpfile_ +
                        "\n"
                        "Require valid-user\n";
    auto *dirs = parse(input.c_str());
    ASSERT_NE(dirs, nullptr);

    session_.set_auth_header("Basic " + base64_encode("highcost:secret"));
    EXPECT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 401);

    /* If libxcrypt supports bcrypt on this host, verify cost <= cap passes and cost > cap fails */
    struct crypt_data cd;
    memset(&cd, 0, sizeof(cd));
    char *b05 = crypt_r("pw123", "$2b$05$abcdefghijklmnopqrstuu", &cd);
    if (b05 && strncmp(b05, "$2b$05$", 7) == 0) {
        std::string hash05(b05);
        EXPECT_EQ(htpasswd_check(hash05.c_str(), "pw123"), 1);
        setenv("LITEHTTPD_MAX_BCRYPT_COST", "4", 1);
        EXPECT_EQ(htpasswd_check(hash05.c_str(), "pw123"), -1);
        unsetenv("LITEHTTPD_MAX_BCRYPT_COST");
        EXPECT_EQ(htpasswd_check(hash05.c_str(), "pw123"), 1);
    }

    htaccess_directives_free(dirs);
}

/* v2.6.0: Positive verification cache hit, negative non-caching, mtime invalidation, 60s expiry */
TEST_F(AuthBasicTest, PositiveCacheHitInvalidationAndTtlExpiry)
{
    std::string input = "AuthType Basic\n"
                        "AuthName \"Restricted\"\n"
                        "AuthUserFile " +
                        tmpfile_ +
                        "\n"
                        "Require valid-user\n";
    auto *dirs = parse(input.c_str());
    ASSERT_NE(dirs, nullptr);

    std::string good = "Basic " + base64_encode("testuser:testpass");
    std::string bad = "Basic " + base64_encode("testuser:wrongpass");

    /* 1st good request: cache miss -> verified & inserted */
    session_.set_auth_header(good);
    EXPECT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_OK);
    uint64_t hits = 0, misses = 0;
    auth_cache_get_stats(&hits, &misses);
    EXPECT_EQ(hits, 0u);
    EXPECT_EQ(misses, 1u);

    /* 2nd good request: cache hit */
    session_.reset();
    session_.set_doc_root(docroot_);
    session_.set_auth_header(good);
    EXPECT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_OK);
    auth_cache_get_stats(&hits, &misses);
    EXPECT_EQ(hits, 1u);
    EXPECT_EQ(misses, 1u);

    /* Wrong password must NEVER hit cache and must NOT be cached */
    session_.reset();
    session_.set_doc_root(docroot_);
    session_.set_auth_header(bad);
    EXPECT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 401);
    auth_cache_get_stats(&hits, &misses);
    EXPECT_EQ(hits, 1u);
    EXPECT_EQ(misses, 2u);

    /* Mutate .htpasswd (changes size/inode/password) -> old credential immediately invalidated */
    std::string tmp2 = docroot_ + "/.htpasswd.new";
    FILE *f = fopen(tmp2.c_str(), "w");
    ASSERT_NE(f, nullptr);
    const char *newhash = crypt("newpass", "cd");
    ASSERT_NE(newhash, nullptr);
    fprintf(f, "testuser:%s\n# changed\n", newhash);
    fclose(f);
    ASSERT_EQ(rename(tmp2.c_str(), tmpfile_.c_str()), 0);

    session_.reset();
    session_.set_doc_root(docroot_);
    session_.set_auth_header(good);
    EXPECT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 401);

    /* New password works (miss), then repeats (hit), then expires after 60s */
    std::string good2 = "Basic " + base64_encode("testuser:newpass");
    session_.reset();
    session_.set_doc_root(docroot_);
    session_.set_auth_header(good2);
    EXPECT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_OK);
    uint64_t hits_before = 0, misses_before = 0;
    auth_cache_get_stats(&hits_before, &misses_before);

    session_.reset();
    session_.set_doc_root(docroot_);
    session_.set_auth_header(good2);
    EXPECT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_OK);
    auth_cache_get_stats(&hits, &misses);
    EXPECT_EQ(hits, hits_before + 1);

    /* Advance monotonic clock past 60s TTL -> must miss */
    auth_cache_advance_clock_for_test(61);
    session_.reset();
    session_.set_doc_root(docroot_);
    session_.set_auth_header(good2);
    EXPECT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_OK);
    auth_cache_get_stats(&hits, &misses);
    EXPECT_EQ(hits, hits_before + 1);
    EXPECT_EQ(misses, misses_before + 1);

    htaccess_directives_free(dirs);
}

/* v2.6.0: Bounded 256-slot cache evicts LRU entry when full */
TEST_F(AuthBasicTest, PositiveCacheBounded256LruEviction)
{
    const char *h = crypt("pw", "ab");
    ASSERT_NE(h, nullptr);
    std::string hash(h);

    FILE *f = fopen(tmpfile_.c_str(), "w");
    ASSERT_NE(f, nullptr);
    for (int i = 0; i < 257; i++)
        fprintf(f, "user%d:%s\n", i, hash.c_str());
    fclose(f);

    std::string input = "AuthType Basic\n"
                        "AuthName \"Restricted\"\n"
                        "AuthUserFile " +
                        tmpfile_ +
                        "\n"
                        "Require valid-user\n";
    auto *dirs = parse(input.c_str());
    ASSERT_NE(dirs, nullptr);

    /* Fill all 256 slots: user0 .. user255 */
    for (int i = 0; i < 256; i++) {
        session_.reset();
        session_.set_doc_root(docroot_);
        session_.set_auth_header("Basic " + base64_encode("user" + std::to_string(i) + ":pw"));
        ASSERT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_OK);
    }

    /* Touch user0 so user1 becomes the least-recently-used slot */
    session_.reset();
    session_.set_doc_root(docroot_);
    session_.set_auth_header("Basic " + base64_encode("user0:pw"));
    ASSERT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_OK);
    uint64_t hits = 0, misses = 0;
    auth_cache_get_stats(&hits, &misses);
    EXPECT_EQ(hits, 1u);
    EXPECT_EQ(misses, 256u);

    /* Insert user256 -> evicts LRU (user1), keeping user0 */
    session_.reset();
    session_.set_doc_root(docroot_);
    session_.set_auth_header("Basic " + base64_encode("user256:pw"));
    ASSERT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_OK);

    /* user0 should still be a cache hit */
    session_.reset();
    session_.set_doc_root(docroot_);
    session_.set_auth_header("Basic " + base64_encode("user0:pw"));
    ASSERT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_OK);
    auth_cache_get_stats(&hits, &misses);
    EXPECT_EQ(hits, 2u);

    /* user1 should have been evicted (miss) */
    uint64_t misses_before = misses;
    session_.reset();
    session_.set_doc_root(docroot_);
    session_.set_auth_header("Basic " + base64_encode("user1:pw"));
    ASSERT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_OK);
    auth_cache_get_stats(&hits, &misses);
    EXPECT_EQ(misses, misses_before + 1);

    htaccess_directives_free(dirs);
}

/* v2.6.0 review fix: guard single-threaded workers against $5$/$6$ excessive rounds=N CPU DoS */
TEST_F(AuthBasicTest, ShaCryptExcessiveRoundsRejected)
{
    /* Excessive rounds=999999999 must be rejected immediately without invoking crypt_r() */
    const char *evil_sha512 =
        "$6$rounds=999999999$saltsaltsaltsalt$"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    EXPECT_EQ(htpasswd_check(evil_sha512, "pw"), -1);

    /* Normal $6$rounds=5000$ generated by crypt() continues to verify cleanly */
    const char *ok_sha512 = crypt("pw", "$6$rounds=5000$testsalt12345678$");
    ASSERT_NE(ok_sha512, nullptr);
    EXPECT_EQ(htpasswd_check(ok_sha512, "pw"), 1);
    EXPECT_EQ(htpasswd_check(ok_sha512, "wrong"), 0);
}

/* v2.8.0 Wave 3A: Apache $apr1$ MD5, {SHA} SHA-1, malformed Basic headers & Rust crypto parity */
TEST_F(AuthBasicTest, Wave3ARustApr1Sha1AndBasicEdgeCases)
{
    EXPECT_EQ(lht_rs_abi_version(), LHT_RS_ABI_VERSION);

    /* Authoritative Apache $apr1$ (openssl passwd -apr1) & {SHA} vectors */
    const char *apr1 = "$apr1$12345678$4GdAkRFE4EJOZKwlclo3v1";
    const char *sha1 = "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=";
    EXPECT_EQ(htpasswd_check(apr1, "myPassword"), 1);
    EXPECT_EQ(htpasswd_check(apr1, "wrongPassword"), 0);
    EXPECT_EQ(htpasswd_check("$apr1$bad$short", "myPassword"), 0);
    EXPECT_EQ(htpasswd_check(sha1, "password"), 1);
    EXPECT_EQ(htpasswd_check(sha1, "Password"), 0);

    /* Write $apr1$, {SHA}, and colon-in-password entries to htpasswd */
    FILE *f = fopen(tmpfile_.c_str(), "w");
    ASSERT_NE(f, nullptr);
    fprintf(f, "apruser:%s\n", apr1);
    fprintf(f, "shauser:%s\n", sha1);
    const char *colon_h = crypt("p:a:s:s", "ab");
    ASSERT_NE(colon_h, nullptr);
    fprintf(f, "colonuser:%s\n", colon_h);
    fclose(f);

    std::string input = "AuthType Basic\n"
                        "AuthName \"Restricted\"\n"
                        "AuthUserFile " +
                        tmpfile_ +
                        "\n"
                        "Require valid-user\n";
    auto *dirs = parse(input.c_str());
    ASSERT_NE(dirs, nullptr);

    /* $apr1$ passes — first lookup misses auth cache, second lookup hits auth cache */
    uint64_t misses_before = LHT_METRICS_LOAD(auth_cache_misses_total);
    uint64_t hits_before = LHT_METRICS_LOAD(auth_cache_hits_total);
    session_.set_auth_header("Basic " + base64_encode("apruser:myPassword"));
    EXPECT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_OK);
    EXPECT_EQ(LHT_METRICS_LOAD(auth_cache_misses_total), misses_before + 1u);
    EXPECT_EQ(LHT_METRICS_LOAD(auth_cache_hits_total), hits_before);

    session_.reset();
    session_.set_doc_root(docroot_);
    session_.set_auth_header("Basic " + base64_encode("apruser:myPassword"));
    EXPECT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_OK);
    EXPECT_EQ(LHT_METRICS_LOAD(auth_cache_misses_total), misses_before + 1u);
    EXPECT_EQ(LHT_METRICS_LOAD(auth_cache_hits_total), hits_before + 1u);

    /* {SHA} passes (case-insensitive scheme prefix "basic ") */
    session_.reset();
    session_.set_doc_root(docroot_);
    session_.set_auth_header("basic " + base64_encode("shauser:password"));
    EXPECT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_OK);

    /* First colon splits user:pass, preserving colons in password */
    session_.reset();
    session_.set_doc_root(docroot_);
    session_.set_auth_header("Basic " + base64_encode("colonuser:p:a:s:s"));
    EXPECT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_OK);

    /* Embedded NUL byte inside decoded credentials ("apruser\0x:myPassword") MUST be rejected */
    std::string nul_cred("apruser");
    nul_cred.push_back('\0');
    nul_cred += "x:myPassword";
    session_.reset();
    session_.set_doc_root(docroot_);
    session_.set_auth_header("Basic " + base64_encode(nul_cred));
    EXPECT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 401);

    /* Non-canonical Base64 padding bits ("YR==") and bad padding rejected */
    session_.reset();
    session_.set_doc_root(docroot_);
    session_.set_auth_header("Basic YR==");
    EXPECT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 401);

    /* Non-existent user goes through dummy-work path cleanly and returns 401 */
    session_.reset();
    session_.set_doc_root(docroot_);
    session_.set_auth_header("Basic " + base64_encode("ghostuser:myPassword"));
    EXPECT_EQ(exec_auth_basic(session_.handle(), dirs), LSI_ERROR);
    EXPECT_EQ(session_.get_status_code(), 401);

    /* Cross-language parity: C streaming bc_sha256_init/update/final == Rust bc_sha256 */
    const uint8_t msg[] = "litehttpd-wave3a-parity-check";
    uint8_t d_stream[32], d_rust[32];
    bc_sha256_ctx ctx;
    bc_sha256_init(&ctx);
    bc_sha256_update(&ctx, msg, 10);
    bc_sha256_update(&ctx, msg + 10, sizeof(msg) - 1 - 10);
    bc_sha256_final(&ctx, d_stream);
    bc_sha256(msg, sizeof(msg) - 1, d_rust);
    EXPECT_EQ(bc_cteq(d_stream, d_rust, 32), 1);

    htaccess_directives_free(dirs);
}
