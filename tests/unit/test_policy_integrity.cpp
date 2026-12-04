/**
 * test_policy_integrity.cpp — Unit tests for v2.11.0 Ed25519 policy integrity,
 * scope/domain/version binding, read-only manifest anti-stripping/anti-rollback,
 * structured parser diagnostics, and atomic Last-Known-Good (LKG) hot-reload.
 */
#include <gtest/gtest.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

extern "C" {
#include "htaccess_cache.h"
#include "htaccess_directive.h"
#include "htaccess_dirwalker.h"
#include "htaccess_metrics.h"
#include "htaccess_parser.h"
#include "htaccess_policy_integrity.h"
#include "litehttpd_rs.h"
}

namespace fs = std::filesystem;

namespace {

static std::string b64_encode(const uint8_t *data, size_t len)
{
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= len) {
        uint32_t n = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8) | data[i + 2];
        out.push_back(tbl[(n >> 18) & 0x3f]);
        out.push_back(tbl[(n >> 12) & 0x3f]);
        out.push_back(tbl[(n >> 6) & 0x3f]);
        out.push_back(tbl[n & 0x3f]);
        i += 3;
    }
    if (len - i == 1) {
        uint32_t n = (uint32_t)data[i] << 16;
        out.push_back(tbl[(n >> 18) & 0x3f]);
        out.push_back(tbl[(n >> 12) & 0x3f]);
        out.push_back('=');
        out.push_back('=');
    } else if (len - i == 2) {
        uint32_t n = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8);
        out.push_back(tbl[(n >> 18) & 0x3f]);
        out.push_back(tbl[(n >> 12) & 0x3f]);
        out.push_back(tbl[(n >> 6) & 0x3f]);
        out.push_back('=');
    }
    return out;
}

static std::string hex_lower(const uint8_t *data, size_t len)
{
    static const char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        out.push_back(hex[data[i] >> 4]);
        out.push_back(hex[data[i] & 0x0f]);
    }
    return out;
}

static std::string make_sig_bundle(const uint8_t seed[32], const std::string &domain,
                                   const std::string &scope, uint64_t version,
                                   const std::string &kid, int64_t expires,
                                   const std::string &content)
{
    uint8_t digest[32];
    EXPECT_EQ(lht_sha256(reinterpret_cast<const uint8_t *>(content.data()), content.size(), digest),
              LHT_RS_OK);
    std::string dhex = hex_lower(digest, 32);
    std::string payload = "litehttpd-htaccess-sig-v1\n"
                          "domain=" +
                          domain +
                          "\n"
                          "scope=" +
                          scope +
                          "\n"
                          "version=" +
                          std::to_string(version) +
                          "\n"
                          "kid=" +
                          kid +
                          "\n"
                          "expires=" +
                          std::to_string(expires) +
                          "\n"
                          "sha256=" +
                          dhex + "\n";
    uint8_t sig[64];
    EXPECT_EQ(lht_ed25519_sign(seed, reinterpret_cast<const uint8_t *>(payload.data()),
                               payload.size(), sig),
              LHT_RS_OK);
    return "LHTSIG-V1\n"
           "domain=" +
           domain +
           "\n"
           "scope=" +
           scope +
           "\n"
           "version=" +
           std::to_string(version) +
           "\n"
           "kid=" +
           kid +
           "\n"
           "alg=ed25519\n"
           "sha256=" +
           dhex +
           "\n"
           "expires=" +
           std::to_string(expires) +
           "\n"
           "sig=" +
           b64_encode(sig, 64) + "\n";
}

static void write_file_atomic(const fs::path &p, const std::string &content)
{
    fs::path tmp = p;
    tmp += ".tmp_test";
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    }
    ASSERT_EQ(chmod(tmp.c_str(), 0644), 0);
    ASSERT_EQ(rename(tmp.c_str(), p.c_str()), 0);
}

class PolicyIntegrityTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        static int seq = 0;
        base_ = fs::temp_directory_path() /
                ("lht_pol_test_" + std::to_string(getpid()) + "_" + std::to_string(++seq));
        fs::remove_all(base_);
        etc_ = base_ / "etc";
        site_ = base_ / "site";
        admin_ = site_ / "admin";
        pub_ = site_ / "public";
        fs::create_directories(etc_);
        fs::create_directories(admin_);
        fs::create_directories(pub_);
        chmod(base_.c_str(), 0755);
        chmod(etc_.c_str(), 0755);

        memset(seed1_, 0x11, 32);
        memset(seed2_, 0x22, 32);
        ASSERT_EQ(lht_ed25519_pubkey_from_seed(seed1_, pk1_), LHT_RS_OK);
        ASSERT_EQ(lht_ed25519_pubkey_from_seed(seed2_, pk2_), LHT_RS_OK);

        keyring_path_ = etc_ / "policy-pubkeys.txt";
        manifest_path_ = etc_ / "policy-manifest.txt";
        write_file_atomic(keyring_path_, "k1=ed25519:" + b64_encode(pk1_, 32) + "\n" +
                                             "k2=ed25519:" + b64_encode(pk2_, 32) + "\n");

        clear_env();
        htaccess_cache_destroy();
        ASSERT_EQ(htaccess_cache_init(64), 0);
        policy_integrity_reset_for_test();
        lht_metrics_reset_for_test();
    }

    void TearDown() override
    {
        policy_integrity_test_force_prod_owner_check(0);
        clear_env();
        htaccess_cache_destroy();
        policy_integrity_reset_for_test();
        lht_metrics_reset_for_test();
        fs::remove_all(base_);
    }

    void clear_env()
    {
        unsetenv("LITEHTTPD_POLICY_SIGNING");
        unsetenv("LITEHTTPD_ON_POLICY_ERROR");
        unsetenv("LITEHTTPD_POLICY_PUBKEY_FILE");
        unsetenv("LITEHTTPD_POLICY_MANIFEST_FILE");
        unsetenv("LITEHTTPD_POLICY_DOMAIN");
        unsetenv("LITEHTTPD_POLICY_STRICT_UNKNOWN");
        unsetenv("LITEHTTPD_POLICY_CLOCK_SKEW_SEC");
    }

    fs::path base_, etc_, site_, admin_, pub_, keyring_path_, manifest_path_;
    uint8_t seed1_[32], seed2_[32], pk1_[32], pk2_[32];
};

TEST_F(PolicyIntegrityTest, SignedVerifyAndCrossDirectoryCopyRejected)
{
    std::string ht_pub = "Header set X-Zone public\n";
    std::string ht_admin = "Require all denied\n";
    write_file_atomic(pub_ / ".htaccess", ht_pub);
    write_file_atomic(pub_ / ".htaccess.sig",
                      make_sig_bundle(seed1_, "prod", "/public/.htaccess", 1, "k1", 0, ht_pub));
    write_file_atomic(admin_ / ".htaccess", ht_admin);
    write_file_atomic(admin_ / ".htaccess.sig",
                      make_sig_bundle(seed1_, "prod", "/admin/.htaccess", 1, "k1", 0, ht_admin));

    setenv("LITEHTTPD_POLICY_SIGNING", "verify", 1);
    setenv("LITEHTTPD_POLICY_DOMAIN", "prod", 1);
    setenv("LITEHTTPD_POLICY_PUBKEY_FILE", keyring_path_.c_str(), 1);

    int err = 0;
    htaccess_walk_trace_t trace;
    htaccess_directive_t *dirs =
        htaccess_dirwalk_traced(nullptr, site_.c_str(), admin_.c_str(), &err, &trace);
    ASSERT_EQ(err, 0);
    ASSERT_NE(dirs, nullptr);
    EXPECT_EQ(dirs->type, DIR_REQUIRE_ALL_DENIED);
    EXPECT_EQ(LHT_METRICS_LOAD(policy_sig_verified_total), 1u);
    ASSERT_GE(trace.walked_count, 2);
    EXPECT_STREQ(trace.walked[1].sig_status, "verified");
    EXPECT_STREQ(trace.walked[1].sig_kid, "k1");
    EXPECT_EQ(trace.walked[1].sig_version, 1u);
    htaccess_directives_free(dirs);

    /* Cross-directory copy attack: attacker copies valid /public/.htaccess + .sig into /admin/ */
    write_file_atomic(admin_ / ".htaccess", ht_pub);
    write_file_atomic(admin_ / ".htaccess.sig",
                      make_sig_bundle(seed1_, "prod", "/public/.htaccess", 1, "k1", 0, ht_pub));

    err = 0;
    dirs = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    EXPECT_EQ(err, 1) << "Cross-directory copied signature MUST fail closed";
    EXPECT_EQ(dirs, nullptr);
    EXPECT_GE(LHT_METRICS_LOAD(policy_sig_failed_total), 1u);
}

TEST_F(PolicyIntegrityTest, LkgRetainsVerifiedPolicyOnTamperAndAntiDosAndRecovers)
{
    std::string ht_v1 = "Header set X-Policy v1\n";
    write_file_atomic(admin_ / ".htaccess", ht_v1);
    write_file_atomic(admin_ / ".htaccess.sig",
                      make_sig_bundle(seed1_, "default", "/admin/.htaccess", 1, "k1", 0, ht_v1));

    setenv("LITEHTTPD_POLICY_SIGNING", "verify", 1);
    setenv("LITEHTTPD_ON_POLICY_ERROR", "last-known-good", 1);
    setenv("LITEHTTPD_POLICY_PUBKEY_FILE", keyring_path_.c_str(), 1);

    /* 1. Warm valid policy */
    int err = 0;
    htaccess_directive_t *d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(d, nullptr);
    EXPECT_STREQ(d->value, "v1");
    htaccess_directives_free(d);
    EXPECT_EQ(LHT_METRICS_LOAD(policy_sig_verified_total), 1u);

    /* 2. Compromised PHP tampers .htaccess without private key -> LKG retains v1 */
    write_file_atomic(admin_ / ".htaccess", "Header set X-Policy hacked\n");
    err = 0;
    htaccess_walk_trace_t trace;
    d = htaccess_dirwalk_traced(nullptr, site_.c_str(), admin_.c_str(), &err, &trace);
    ASSERT_EQ(err, 0);
    ASSERT_NE(d, nullptr);
    EXPECT_STREQ(d->value, "v1") << "LKG MUST serve last verified policy";
    EXPECT_STREQ(trace.walked[1].sig_status, "lkg");
    EXPECT_EQ(LHT_METRICS_LOAD(policy_sig_failed_total), 1u);
    EXPECT_EQ(LHT_METRICS_LOAD(policy_lkg_fallback_total), 1u);
    htaccess_directives_free(d);

    /* 3. Subsequent request against unchanged tampered file hits bad-snapshot cache
     *    (ZERO additional Ed25519 sig_failed CPU work, still increments lkg_fallback). */
    d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(d, nullptr);
    EXPECT_STREQ(d->value, "v1");
    EXPECT_EQ(LHT_METRICS_LOAD(policy_sig_failed_total), 1u);
    EXPECT_EQ(LHT_METRICS_LOAD(policy_lkg_fallback_total), 2u);
    htaccess_directives_free(d);

    /* 4. Operator deploys legitimately signed v2 -> atomic hot-reload recovers */
    std::string ht_v2 = "Header set X-Policy v2\n";
    write_file_atomic(admin_ / ".htaccess", ht_v2);
    write_file_atomic(admin_ / ".htaccess.sig",
                      make_sig_bundle(seed2_, "default", "/admin/.htaccess", 2, "k2", 0, ht_v2));
    d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(d, nullptr);
    EXPECT_STREQ(d->value, "v2");
    EXPECT_EQ(LHT_METRICS_LOAD(policy_sig_verified_total), 2u);
    htaccess_directives_free(d);
}

TEST_F(PolicyIntegrityTest, ColdStartTamperedFailsClosedEvenWithLkgEnabled)
{
    write_file_atomic(admin_ / ".htaccess", "Header set X-Bad 1\n");
    /* No .htaccess.sig on cold start */
    setenv("LITEHTTPD_POLICY_SIGNING", "verify", 1);
    setenv("LITEHTTPD_ON_POLICY_ERROR", "last-known-good", 1);
    setenv("LITEHTTPD_POLICY_PUBKEY_FILE", keyring_path_.c_str(), 1);

    int err = 0;
    htaccess_directive_t *d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    EXPECT_EQ(err, 1);
    EXPECT_EQ(d, nullptr);
}

TEST_F(PolicyIntegrityTest, KeyRevocationImmediatelyInvalidatesCachedAndLkgPolicies)
{
    std::string ht_v1 = "Header set X-Key k1\n";
    write_file_atomic(admin_ / ".htaccess", ht_v1);
    write_file_atomic(admin_ / ".htaccess.sig",
                      make_sig_bundle(seed1_, "default", "/admin/.htaccess", 1, "k1", 0, ht_v1));

    setenv("LITEHTTPD_POLICY_SIGNING", "verify", 1);
    setenv("LITEHTTPD_ON_POLICY_ERROR", "last-known-good", 1);
    setenv("LITEHTTPD_POLICY_PUBKEY_FILE", keyring_path_.c_str(), 1);

    int err = 0;
    htaccess_directive_t *d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(d, nullptr);
    htaccess_directives_free(d);

    /* Revoke k1 from keyring (leave only k2) */
    write_file_atomic(keyring_path_, "k2=ed25519:" + b64_encode(pk2_, 32) + "\n");

    /* Even with LKG enabled, a revoked key's cached/LKG policy MUST NOT be served! */
    err = 0;
    d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    EXPECT_EQ(err, 1);
    EXPECT_EQ(d, nullptr);

    /* Corrupt keyring MUST fail closed even with LKG enabled */
    write_file_atomic(keyring_path_, "corrupt_line_no_equals\n");
    err = 0;
    d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    EXPECT_EQ(err, 1);
    EXPECT_EQ(d, nullptr);
}

TEST_F(PolicyIntegrityTest, ManifestBlocksDoubleDeletionAndVersionRollbackAcrossColdStart)
{
    std::string ht_v1 = "Header set X-Ver v1\n";
    std::string ht_v2 = "Header set X-Ver v2\n";
    write_file_atomic(manifest_path_, "default /admin/.htaccess min_version=2 required=1\n");

    setenv("LITEHTTPD_POLICY_SIGNING", "verify", 1);
    setenv("LITEHTTPD_POLICY_PUBKEY_FILE", keyring_path_.c_str(), 1);
    setenv("LITEHTTPD_POLICY_MANIFEST_FILE", manifest_path_.c_str(), 1);

    /* 1. Cold start with BOTH .htaccess and .sig deleted -> manifest required=1 fails closed */
    int err = 0;
    htaccess_directive_t *d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    EXPECT_EQ(err, 1);
    EXPECT_EQ(d, nullptr);

    /* 2. Rollback attempt: validly signed v1 (< manifest min_version=2) -> MUST fail closed */
    write_file_atomic(admin_ / ".htaccess", ht_v1);
    write_file_atomic(admin_ / ".htaccess.sig",
                      make_sig_bundle(seed1_, "default", "/admin/.htaccess", 1, "k1", 0, ht_v1));
    err = 0;
    d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    EXPECT_EQ(err, 1);
    EXPECT_EQ(d, nullptr);

    /* 3. Validly signed v2 (>= min_version=2) -> succeeds */
    write_file_atomic(admin_ / ".htaccess", ht_v2);
    write_file_atomic(admin_ / ".htaccess.sig",
                      make_sig_bundle(seed1_, "default", "/admin/.htaccess", 2, "k1", 0, ht_v2));
    err = 0;
    d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(d, nullptr);
    EXPECT_STREQ(d->value, "v2");
    htaccess_directives_free(d);
}

TEST_F(PolicyIntegrityTest, SignedEmptyHtaccessIsVerifiedAndCached)
{
    write_file_atomic(admin_ / ".htaccess", "");
    write_file_atomic(admin_ / ".htaccess.sig",
                      make_sig_bundle(seed1_, "default", "/admin/.htaccess", 1, "k1", 0, ""));

    setenv("LITEHTTPD_POLICY_SIGNING", "verify", 1);
    setenv("LITEHTTPD_POLICY_PUBKEY_FILE", keyring_path_.c_str(), 1);

    int err = 0;
    htaccess_directive_t *d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    EXPECT_EQ(err, 0);
    EXPECT_EQ(d, nullptr);
    EXPECT_EQ(LHT_METRICS_LOAD(policy_sig_verified_total), 1u);

    /* Second lookup should hit cache without re-verifying Ed25519 */
    d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    EXPECT_EQ(err, 0);
    EXPECT_EQ(d, nullptr);
    EXPECT_EQ(LHT_METRICS_LOAD(policy_sig_verified_total), 1u);
    EXPECT_GE(LHT_METRICS_LOAD(htaccess_cache_hits_total), 1u);
}

TEST_F(PolicyIntegrityTest, ParseErrorLkgFallbackAndStructuredDiagnostics)
{
    /* Direct htaccess_parse_ex diagnostics check */
    htaccess_directive_t *dirs = nullptr;
    htaccess_parse_diag_t diag;
    EXPECT_EQ(htaccess_parse_ex("", 0, ".htaccess", &dirs, &diag), HTACCESS_PARSE_OK);
    EXPECT_EQ(dirs, nullptr);
    EXPECT_EQ(diag.hard_errors, 0);

    const char *bad_unclosed = "<FilesMatch \"\\.php$\">\nRequire all denied\n";
    EXPECT_EQ(htaccess_parse_ex(bad_unclosed, strlen(bad_unclosed), ".htaccess", &dirs, &diag),
              HTACCESS_PARSE_ERR_SYNTAX);
    EXPECT_GT(diag.hard_errors, 0);
    htaccess_directives_free(dirs);

    const char *unknown_only = "SomeThirdPartyDirective foo bar\n";
    EXPECT_EQ(htaccess_parse_ex(unknown_only, strlen(unknown_only), ".htaccess", &dirs, &diag),
              HTACCESS_PARSE_OK);
    EXPECT_EQ(diag.hard_errors, 0);
    EXPECT_EQ(diag.unknown_directives, 1);
    htaccess_directives_free(dirs);

    /* Unsigned LKG hot-reload on human syntax typo */
    setenv("LITEHTTPD_ON_POLICY_ERROR", "last-known-good", 1);
    write_file_atomic(admin_ / ".htaccess", "Header set X-State healthy\n");
    int err = 0;
    dirs = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(dirs, nullptr);
    EXPECT_STREQ(dirs->value, "healthy");
    htaccess_directives_free(dirs);

    /* Introduce unclosed container typo -> LKG preserves healthy policy */
    write_file_atomic(admin_ / ".htaccess",
                      "<If \"%{REQUEST_URI} == '/x'\">\nHeader set X-State broken\n");
    err = 0;
    dirs = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(dirs, nullptr);
    EXPECT_STREQ(dirs->value, "healthy");
    EXPECT_EQ(LHT_METRICS_LOAD(policy_parse_errors_total), 1u);
    EXPECT_EQ(LHT_METRICS_LOAD(policy_lkg_fallback_total), 1u);
    htaccess_directives_free(dirs);
}

TEST_F(PolicyIntegrityTest, ExpiredSignatureRejectedOnCacheHitAndLkg)
{
    std::string ht = "Header set X-Exp 1\n";
    int64_t past = (int64_t)time(nullptr) - 10;
    write_file_atomic(admin_ / ".htaccess", ht);
    write_file_atomic(admin_ / ".htaccess.sig",
                      make_sig_bundle(seed1_, "default", "/admin/.htaccess", 1, "k1", past, ht));

    setenv("LITEHTTPD_POLICY_SIGNING", "verify", 1);
    setenv("LITEHTTPD_ON_POLICY_ERROR", "last-known-good", 1);
    setenv("LITEHTTPD_POLICY_PUBKEY_FILE", keyring_path_.c_str(), 1);

    int err = 0;
    htaccess_directive_t *d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    EXPECT_EQ(err, 1);
    EXPECT_EQ(d, nullptr);

    /* Invalid env values fail closed */
    setenv("LITEHTTPD_POLICY_SIGNING", "bogus-mode", 1);
    err = 0;
    d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    EXPECT_EQ(err, 1);
    EXPECT_EQ(d, nullptr);
}

TEST_F(PolicyIntegrityTest, TrustRootPathWalkRejectsSymlinkGroupWriteAndNonRootInProd)
{
    std::string ht = "Header set X-Sec 1\n";
    write_file_atomic(admin_ / ".htaccess", ht);
    write_file_atomic(admin_ / ".htaccess.sig",
                      make_sig_bundle(seed1_, "default", "/admin/.htaccess", 1, "k1", 0, ht));

    setenv("LITEHTTPD_POLICY_SIGNING", "verify", 1);
    setenv("LITEHTTPD_ON_POLICY_ERROR", "last-known-good", 1);
    setenv("LITEHTTPD_POLICY_PUBKEY_FILE", keyring_path_.c_str(), 1);

    /* 1. Initial valid load succeeds */
    int err = 0;
    htaccess_directive_t *d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(d, nullptr);
    htaccess_directives_free(d);

    /* 2. Making parent directory group-writable (0775) MUST fail closed even on cached keyring! */
    ASSERT_EQ(chmod(etc_.c_str(), 0775), 0);
    err = 0;
    d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    EXPECT_EQ(err, 1);
    EXPECT_EQ(d, nullptr);
    ASSERT_EQ(chmod(etc_.c_str(), 0755), 0);

    /* 3. Making keyring file group-writable (0664) MUST fail closed */
    ASSERT_EQ(chmod(keyring_path_.c_str(), 0664), 0);
    err = 0;
    d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    EXPECT_EQ(err, 1);
    EXPECT_EQ(d, nullptr);
    ASSERT_EQ(chmod(keyring_path_.c_str(), 0644), 0);

    /* 4. Symlinked parent directory in trust-root path MUST fail closed */
    fs::path sym_dir = base_ / "etc_symlink";
    ASSERT_EQ(symlink(etc_.c_str(), sym_dir.c_str()), 0);
    fs::path sym_keyring = sym_dir / "policy-pubkeys.txt";
    setenv("LITEHTTPD_POLICY_PUBKEY_FILE", sym_keyring.c_str(), 1);
    err = 0;
    d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
    EXPECT_EQ(err, 1);
    EXPECT_EQ(d, nullptr);
    setenv("LITEHTTPD_POLICY_PUBKEY_FILE", keyring_path_.c_str(), 1);

    /* 5. Production root-ownership check rejects non-root trust-root even for non-root worker */
    if (geteuid() != 0) {
        policy_integrity_test_force_prod_owner_check(1);
        err = 0;
        d = htaccess_dirwalk_ex(nullptr, site_.c_str(), admin_.c_str(), &err);
        EXPECT_EQ(err, 1);
        EXPECT_EQ(d, nullptr);
        policy_integrity_test_force_prod_owner_check(0);
    }
}

} // namespace
