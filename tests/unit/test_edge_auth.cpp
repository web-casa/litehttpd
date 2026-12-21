/**
 * test_edge_auth.cpp — Comprehensive unit & hook integration tests for v3.4.0
 * native Edge Auth (API Key SHA-256 + JWT EdDSA/HS256), SHM_TBL_AK rate limiting,
 * CL10 metrics, ABI v7, strict outside-webroot secret file confinement, and
 * structured Require authz reason reporting.
 */
#include <gtest/gtest.h>
#include "mock_lsiapi.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

extern "C" {
#include "htaccess_botcrypto.h"
#include "htaccess_cache.h"
#include "htaccess_dir_plan.h"
#include "htaccess_directive.h"
#include "htaccess_dirwalker.h"
#include "htaccess_exec_edge_auth.h"
#include "htaccess_exec_require.h"
#include "htaccess_metrics.h"
#include "htaccess_parser.h"
#include "htaccess_printer.h"
#include "htaccess_req_ctx.h"
#include "htaccess_shm.h"
#include "litehttpd_rs.h"
#include "ols_native_api.h"
extern lsi_module_t MNAME;
int mod_htaccess_cleanup(lsi_module_t *module);
}

namespace fs = std::filesystem;

namespace {

std::string hex_encode(const uint8_t *data, size_t len)
{
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        out.push_back(kHex[(data[i] >> 4) & 0xf]);
        out.push_back(kHex[data[i] & 0xf]);
    }
    return out;
}

std::string sha256_hex(const std::string &s)
{
    uint8_t digest[32];
    bc_sha256(reinterpret_cast<const uint8_t *>(s.data()), s.size(), digest);
    return hex_encode(digest, 32);
}

std::string b64url_nopad(const uint8_t *data, size_t len)
{
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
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
    } else if (len - i == 2) {
        uint32_t n = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8);
        out.push_back(tbl[(n >> 18) & 0x3f]);
        out.push_back(tbl[(n >> 12) & 0x3f]);
        out.push_back(tbl[(n >> 6) & 0x3f]);
    }
    return out;
}

std::string make_eddsa_jwt(const uint8_t seed[32], const std::string &hdr, const std::string &pay)
{
    std::string si = b64url_nopad(reinterpret_cast<const uint8_t *>(hdr.data()), hdr.size()) + "." +
                     b64url_nopad(reinterpret_cast<const uint8_t *>(pay.data()), pay.size());
    uint8_t sig[64];
    EXPECT_EQ(lht_ed25519_sign(seed, reinterpret_cast<const uint8_t *>(si.data()), si.size(), sig),
              LHT_RS_OK);
    return si + "." + b64url_nopad(sig, 64);
}

std::string make_hs256_jwt(const uint8_t *secret, size_t secret_len, const std::string &hdr,
                           const std::string &pay)
{
    std::string si = b64url_nopad(reinterpret_cast<const uint8_t *>(hdr.data()), hdr.size()) + "." +
                     b64url_nopad(reinterpret_cast<const uint8_t *>(pay.data()), pay.size());
    uint8_t mac[32];
    bc_hmac_sha256(secret, secret_len, reinterpret_cast<const uint8_t *>(si.data()), si.size(),
                   mac);
    return si + "." + b64url_nopad(mac, 32);
}

void write_file_mode(const std::string &path, const std::string &content, mode_t mode)
{
    fs::create_directories(fs::path(path).parent_path());
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.close();
    ASSERT_EQ(chmod(path.c_str(), mode), 0);
}

class EdgeAuthTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        char tmpl[] = "/tmp/lht-edge-auth-XXXXXX";
        char *created = mkdtemp(tmpl);
        ASSERT_NE(created, nullptr);
        root_ = created;
        doc_root_ = root_ + "/www";
        secret_dir_ = root_ + "/secrets";
        fs::create_directories(doc_root_);
        fs::create_directories(secret_dir_);

        mock_lsiapi::reset_global_state();
        lht_metrics_reset_for_test();
        htaccess_dir_plan_cache_clear();
        htaccess_cache_destroy();
        ASSERT_EQ(htaccess_cache_init(64), 0);
        shm_destroy();
        ASSERT_EQ(shm_init(nullptr, 128), 0);
        shm_set_force_require_native_for_test(0);

        setenv("LITEHTTPD_AUTH_ALLOWED_DIRS", secret_dir_.c_str(), 1);
        ASSERT_EQ(htaccess_req_ctx_init_module(&MNAME), 0);

        early_cb_ = nullptr;
        uri_cb_ = nullptr;
        rcvd_cb_ = nullptr;
        send_cb_ = nullptr;
        for (int i = 0; MNAME.serverhook[i].cb != nullptr; i++) {
            const auto &h = MNAME.serverhook[i];
            if (h.index == LSI_HKPT_URI_MAP && h.priority < 0)
                early_cb_ = h.cb;
            else if (h.index == LSI_HKPT_URI_MAP && h.priority >= 0)
                uri_cb_ = h.cb;
            else if (h.index == LSI_HKPT_RCVD_RESP_HEADER)
                rcvd_cb_ = h.cb;
            else if (h.index == LSI_HKPT_SEND_RESP_HEADER)
                send_cb_ = h.cb;
        }
        ASSERT_NE(early_cb_, nullptr);
        ASSERT_NE(uri_cb_, nullptr);
        ASSERT_NE(rcvd_cb_, nullptr);
        ASSERT_NE(send_cb_, nullptr);
    }

    void TearDown() override
    {
        shm_set_force_require_native_for_test(0);
        unsetenv("LITEHTTPD_AUTH_ALLOWED_DIRS");
        (void)mod_htaccess_cleanup(&MNAME);
        std::error_code ec;
        fs::remove_all(root_, ec);
    }

    int run_cb(lsi_callback_pf cb, lsi_session_t *s)
    {
        lsi_param_t p = {};
        p.session = s;
        return cb(&p);
    }

    std::string root_;
    std::string doc_root_;
    std::string secret_dir_;
    lsi_callback_pf early_cb_ = nullptr;
    lsi_callback_pf uri_cb_ = nullptr;
    lsi_callback_pf rcvd_cb_ = nullptr;
    lsi_callback_pf send_cb_ = nullptr;
};

} // namespace

TEST_F(EdgeAuthTest, AbiV7AndParserRejectsPlaintextAndInlineSecrets)
{
    EXPECT_EQ(lht_rs_abi_version(), 7u);
    EXPECT_EQ(LHT_DIR_COUNT, 137);
    EXPECT_EQ(directive_category(DIR_EDGE_API_KEY), ALLOW_OVERRIDE_AUTH);
    EXPECT_EQ(directive_category(DIR_EDGE_API_KEY_HEADER), ALLOW_OVERRIDE_AUTH);
    EXPECT_EQ(directive_category(DIR_EDGE_JWT_VERIFY), ALLOW_OVERRIDE_AUTH);

    uint8_t seed[32];
    memset(seed, 0x2a, sizeof(seed));
    uint8_t pk[32];
    ASSERT_EQ(lht_ed25519_pubkey_from_seed(seed, pk), LHT_RS_OK);
    std::string pk_b64 = b64url_nopad(pk, 32);
    ASSERT_EQ(pk_b64.size(), 43u);

    std::string valid = "EdgeApiKeyHeader X-Service-Key\n"
                        "EdgeApiKey sha256:" +
                        sha256_hex("secret-1") +
                        " label=app_1 rate=5/60s\n"
                        "EdgeApiKey Off\n"
                        "EdgeJwtVerify eddsa:pub:" +
                        pk_b64 +
                        " iss=https://issuer aud=api leeway=30 header=X-JWT\n"
                        "EdgeJwtVerify hs256:file:/etc/litehttpd/jwt.key iss=svc leeway=0\n"
                        "EdgeJwtVerify Off\n";

    htaccess_directive_t *dirs = nullptr;
    htaccess_parse_diag_t diag = {};
    ASSERT_EQ(htaccess_parse_ex(valid.c_str(), valid.size(), "valid.htaccess", &dirs, &diag),
              HTACCESS_PARSE_OK);
    EXPECT_EQ(diag.hard_errors, 0);
    char *printed = htaccess_print(dirs);
    ASSERT_NE(printed, nullptr);

    htaccess_directive_t *dirs2 = nullptr;
    htaccess_parse_diag_t diag2 = {};
    ASSERT_EQ(htaccess_parse_ex(printed, strlen(printed), "rt.htaccess", &dirs2, &diag2),
              HTACCESS_PARSE_OK);
    char *printed2 = htaccess_print(dirs2);
    ASSERT_NE(printed2, nullptr);
    EXPECT_STREQ(printed, printed2);
    free(printed2);
    htaccess_directives_free(dirs2);
    free(printed);
    htaccess_directives_free(dirs);

    const std::vector<std::string> bad_lines = {
        "EdgeApiKey plaintext-secret-forbidden\n",
        "EdgeApiKey sha256:1234\n",
        "EdgeApiKey sha256:" + std::string(64, 'g') + "\n",
        "EdgeApiKey sha256:" + std::string(64, 'a') + " label=bad/name\n",
        "EdgeApiKey sha256:" + std::string(64, 'a') + " rate=0/60s\n",
        "EdgeApiKey sha256:" + std::string(64, 'a') + " rate=10/0s\n",
        "EdgeApiKey sha256:" + std::string(64, 'a') + " rate=10/90000s\n",
        "EdgeApiKey sha256:" + std::string(64, 'a') + " unknown=1\n",
        "EdgeApiKeyHeader bad header\n",
        "EdgeJwtVerify hs256:secret:my-inline-secret\n",
        "EdgeJwtVerify hs256:file:relative/jwt.key\n",
        "EdgeJwtVerify hs256:file:/etc/litehttpd/../passwd\n",
        "EdgeJwtVerify eddsa:pub:short\n",
        "EdgeJwtVerify none:allow\n",
        "EdgeJwtVerify eddsa:pub:" + pk_b64 + " leeway=301\n",
        "EdgeJwtVerify eddsa:pub:" + pk_b64 + " iss=a iss=b\n",
    };

    for (const auto &line : bad_lines) {
        htaccess_directive_t *bd = nullptr;
        htaccess_parse_diag_t bdiag = {};
        EXPECT_EQ(htaccess_parse_ex(line.c_str(), line.size(), "bad.htaccess", &bd, &bdiag),
                  HTACCESS_PARSE_ERR_SYNTAX)
            << "Should reject: " << line;
        EXPECT_GT(bdiag.hard_errors, 0) << "Expected hard_error for: " << line;
        ASSERT_NE(bd, nullptr) << "Expected fail-closed sentinel for: " << line;
        EXPECT_STREQ(bd->value, "__invalid__") << "Must not retain rejected secret for: " << line;
        htaccess_directives_free(bd);
    }
}

TEST_F(EdgeAuthTest, InvalidSentinelFailsClosedHttp500EvenInDefaultMode)
{
    write_file_mode(doc_root_ + "/.htaccess", "EdgeApiKey my-plaintext-key\n", 0644);
    write_file_mode(doc_root_ + "/data.json", "{}", 0644);

    MockSession s;
    s.set_doc_root(doc_root_);
    s.set_request_uri("/data.json");
    s.set_method("GET");
    EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_DENY);
    EXPECT_EQ(s.get_status_code(), 500);
    EXPECT_EQ(s.get_response_header("Cache-Control"), "private, no-store");
    EXPECT_EQ(LHT_METRICS_LOAD(edge_auth_deny), 1u);
}

TEST_F(EdgeAuthTest, ApiKeyDualHookCacheIsolationSpoofStripAndRateLimit)
{
    std::string key1 = "tok-prod-key-alpha";
    std::string ht = "EdgeApiKey sha256:" + sha256_hex(key1) + " label=alpha rate=2/60s\n";
    write_file_mode(doc_root_ + "/.htaccess", ht, 0644);
    write_file_mode(doc_root_ + "/api.json", "{\"ok\":true}", 0644);

    /* Missing key -> 401 before mod_cache */
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/api.json");
        s.set_method("GET");
        s.add_request_header("X-LiteHTTPD-EdgeAuth-Key", "spoofed");
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 401);
        EXPECT_EQ(s.get_response_header("Cache-Control"), "private, no-store");
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s.get_env_var("LITEHTTPD_EDGE_AUTH_KEY"), "");
        EXPECT_EQ(s.get_request_header("X-LiteHTTPD-EdgeAuth-Key"), "");
        EXPECT_EQ(LHT_METRICS_LOAD(edge_auth_deny), 1u);
    }

    /* Duplicate API key header -> 401 */
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/api.json");
        s.set_method("GET");
        s.append_request_header("X-API-Key", key1);
        s.append_request_header("X-API-Key", key1);
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 401);
        EXPECT_EQ(s.get_response_header("X-LiteHTTPD-EdgeAuth"), "invalid-header");
    }

    /* Requests 1 & 2 succeed across BOTH early + main + response hooks (no double counting!) */
    for (int i = 1; i <= 2; i++) {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/api.json");
        s.set_method("GET");
        s.add_request_header("X-API-Key", key1);
        s.add_request_header("X-LiteHTTPD-EdgeAuth-Sub", "evil");
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(run_cb(uri_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(s.get_env_var("LITEHTTPD_EDGE_AUTH_KEY"), "alpha");
        EXPECT_EQ(s.get_request_header("X-LiteHTTPD-EdgeAuth-Sub"), "");
        /* Upstream attempts to mark response public cacheable; guard must override! */
        s.add_response_header("Cache-Control", "public, max-age=3600");
        s.add_response_header("X-LiteSpeed-Cache-Control", "public, max-age=3600");
        EXPECT_EQ(run_cb(rcvd_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(run_cb(send_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(s.get_response_header("Cache-Control"), "private, no-store");
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_NE(s.get_response_header("Vary").find("Authorization"), std::string::npos);
        EXPECT_NE(s.get_response_header("Vary").find("X-API-Key"), std::string::npos);
    }
    EXPECT_EQ(LHT_METRICS_LOAD(edge_auth_pass), 2u);

    /* Request 3 exceeds rate=2/60s -> 429 + Retry-After + CL10 edge_auth_ratelimit */
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/api.json");
        s.set_method("GET");
        s.add_request_header("X-API-Key", key1);
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 429);
        EXPECT_EQ(s.get_response_header("X-LiteHTTPD-EdgeAuth"), "ratelimit");
        EXPECT_FALSE(s.get_response_header("Retry-After").empty());
        EXPECT_EQ(LHT_METRICS_LOAD(edge_auth_ratelimit), 1u);
    }

    /* Native SHM unavailable -> fail-closed 503 */
    shm_set_force_require_native_for_test(1);
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/api.json");
        s.set_method("GET");
        s.add_request_header("X-API-Key", key1);
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 503);
        EXPECT_EQ(s.get_response_header("X-LiteHTTPD-EdgeAuth"), "shm-unavailable");
    }
}

TEST_F(EdgeAuthTest, CustomHeaderContainersOffOverrideAndRewriteTarget)
{
    std::string key_root = "root-key-123";
    std::string key_sub = "sub-key-456";
    write_file_mode(doc_root_ + "/.htaccess",
                    "EdgeApiKeyHeader X-Custom-Key\n"
                    "EdgeApiKey sha256:" +
                        sha256_hex(key_root) +
                        " label=root\n"
                        "<Files \"public.txt\">\n"
                        "EdgeApiKey Off\n"
                        "</Files>\n"
                        "RewriteEngine On\n"
                        "RewriteRule ^alias$ /sub/secret.txt [L]\n",
                    0644);
    write_file_mode(doc_root_ + "/public.txt", "open", 0644);
    write_file_mode(doc_root_ + "/private.txt", "locked", 0644);
    write_file_mode(doc_root_ + "/sub/.htaccess",
                    "EdgeApiKey Off\n"
                    "EdgeApiKeyHeader default\n"
                    "EdgeApiKey sha256:" +
                        sha256_hex(key_sub) + " label=sub\n",
                    0644);
    write_file_mode(doc_root_ + "/sub/secret.txt", "top-secret", 0644);

    /* <Files "public.txt"> EdgeApiKey Off exempts even in early hook! */
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/public.txt");
        s.set_method("GET");
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(run_cb(uri_cb_, s.handle()), LSI_OK);
    }

    /* Custom header works on /private.txt and appears in Vary */
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/private.txt");
        s.set_method("GET");
        s.add_request_header("X-Custom-Key", key_root);
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(run_cb(uri_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(s.get_env_var("LITEHTTPD_EDGE_AUTH_KEY"), "root");
        EXPECT_NE(s.get_response_header("Vary").find("X-Custom-Key"), std::string::npos);
    }

    /* Child EdgeApiKey Off clears parent key; root key rejected in /sub */
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/sub/secret.txt");
        s.set_method("GET");
        s.add_request_header("X-API-Key", key_root);
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 401);
    }

    /* Child key accepted in /sub */
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/sub/secret.txt");
        s.set_method("GET");
        s.add_request_header("X-API-Key", key_sub);
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(run_cb(uri_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(s.get_env_var("LITEHTTPD_EDGE_AUTH_KEY"), "sub");
    }

    /* Internal rewrite from /alias (root key OK) into /sub/secret.txt (requires sub key) -> 401 */
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/alias");
        s.set_method("GET");
        s.add_request_header("X-Custom-Key", key_root);
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(run_cb(uri_cb_, s.handle()), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 401);
    }
}

TEST_F(EdgeAuthTest, JwtEddsaHs256ConfinementAndOrSmugglingRule)
{
    int64_t now = static_cast<int64_t>(time(nullptr));
    std::string exp_s = std::to_string(now + 300);

    uint8_t seed[32];
    memset(seed, 0x55, sizeof(seed));
    uint8_t pk[32];
    ASSERT_EQ(lht_ed25519_pubkey_from_seed(seed, pk), LHT_RS_OK);
    std::string pk_b64 = b64url_nopad(pk, 32);

    std::string secret_raw = "0123456789abcdef0123456789abcdef0123";
    std::string key_ok = secret_raw;
    std::string ok_path = secret_dir_ + "/hs256_ok.key";
    std::string hex_path = secret_dir_ + "/hs256_hex.key";
    std::string b64_path = secret_dir_ + "/hs256_b64.key";
    std::string bad_perm_path = secret_dir_ + "/hs256_644.key";
    std::string bad_write_path = secret_dir_ + "/hs256_602.key";
    std::string short_path = secret_dir_ + "/hs256_short.key";
    std::string link_path = secret_dir_ + "/hs256_link.key";
    std::string web_key_path = doc_root_ + "/jwt.key";

    write_file_mode(ok_path, key_ok + "\n", 0600);
    write_file_mode(
        hex_path, "hex:" + hex_encode(reinterpret_cast<const uint8_t *>(key_ok.data()), 32) + "\n",
        0600);
    write_file_mode(
        b64_path,
        "base64url:" + b64url_nopad(reinterpret_cast<const uint8_t *>(key_ok.data()), 32) + "\n",
        0600);
    write_file_mode(bad_perm_path, key_ok, 0644);
    write_file_mode(bad_write_path, key_ok, 0602);
    write_file_mode(short_path, "too-short", 0600);
    write_file_mode(web_key_path, key_ok, 0600);
    ASSERT_EQ(symlink(ok_path.c_str(), link_path.c_str()), 0);

    std::string api_tok = "combo-api-key";
    write_file_mode(doc_root_ + "/.htaccess",
                    "EdgeApiKey sha256:" + sha256_hex(api_tok) +
                        " label=combo\n"
                        "EdgeJwtVerify eddsa:pub:" +
                        pk_b64 + " iss=issuer1 aud=api leeway=30\n",
                    0644);
    write_file_mode(doc_root_ + "/res", "ok", 0644);

    std::string good_ed =
        make_eddsa_jwt(seed, R"({"alg":"EdDSA","typ":"JWT"})",
                       R"({"iss":"issuer1","aud":["api"],"exp":)" + exp_s + R"(,"sub":"user-1"})");

    /* Valid EdDSA JWT alone -> 200 */
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/res");
        s.set_method("GET");
        s.add_request_header("Authorization", "Bearer " + good_ed);
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(run_cb(uri_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(s.get_env_var("LITEHTTPD_EDGE_AUTH_SUB"), "user-1");
    }

    /* Valid API key alone -> 200 */
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/res");
        s.set_method("GET");
        s.add_request_header("X-API-Key", api_tok);
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(run_cb(uri_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(s.get_env_var("LITEHTTPD_EDGE_AUTH_KEY"), "combo");
    }

    /* BOTH supplied and one invalid -> 401 fail-closed! */
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/res");
        s.set_method("GET");
        s.add_request_header("X-API-Key", api_tok);
        s.add_request_header("Authorization", "Bearer bad.token.here");
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 401);
    }

    /* HS256 raw, hex:, and base64url: secret files succeed */
    std::string good_hs_32 =
        make_hs256_jwt(reinterpret_cast<const uint8_t *>(key_ok.data()), 32, R"({"alg":"HS256"})",
                       R"({"exp":)" + exp_s + R"(,"sub":"hs-user"})");
    std::string good_hs_raw =
        make_hs256_jwt(reinterpret_cast<const uint8_t *>(key_ok.data()), key_ok.size(),
                       R"({"alg":"HS256"})", R"({"exp":)" + exp_s + R"(,"sub":"hs-raw"})");

    struct HsCase {
        std::string path;
        std::string jwt;
        int expect_status;
    };
    const std::vector<HsCase> cases = {
        {ok_path, good_hs_raw, 200},        {hex_path, good_hs_32, 200},
        {b64_path, good_hs_32, 200},        {bad_perm_path, good_hs_raw, 500},
        {bad_write_path, good_hs_raw, 500}, {short_path, good_hs_raw, 500},
        {link_path, good_hs_raw, 500},      {web_key_path, good_hs_raw, 500},
    };
    for (size_t i = 0; i < cases.size(); i++) {
        std::string sub = doc_root_ + "/hs" + std::to_string(i);
        write_file_mode(sub + "/.htaccess", "EdgeJwtVerify hs256:file:" + cases[i].path + "\n",
                        0644);
        write_file_mode(sub + "/r", "ok", 0644);
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/hs" + std::to_string(i) + "/r");
        s.set_method("GET");
        s.add_request_header("Authorization", "Bearer " + cases[i].jwt);
        int rc = run_cb(early_cb_, s.handle());
        if (cases[i].expect_status == 200) {
            EXPECT_EQ(rc, LSI_OK) << "path=" << cases[i].path;
            EXPECT_EQ(run_cb(uri_cb_, s.handle()), LSI_OK) << "path=" << cases[i].path;
        } else {
            EXPECT_EQ(rc, LSI_DENY) << "path=" << cases[i].path;
            EXPECT_EQ(s.get_status_code(), cases[i].expect_status) << "path=" << cases[i].path;
        }
    }
}

TEST_F(EdgeAuthTest, RequireLastReasonDistinguishesAuth08AndAuth13)
{
    /* AUTH-13: standalone Require not ip -> neutral -> 403 */
    const char *not_cfg = "Require not ip 192.0.2.1\n";
    htaccess_directive_t *d_not = htaccess_parse(not_cfg, strlen(not_cfg), "not.htaccess");
    ASSERT_NE(d_not, nullptr);
    MockSession s1;
    s1.set_doc_root(doc_root_);
    int af = 0;
    EXPECT_EQ(exec_require_with_auth(s1.handle(), d_not, "198.51.100.1", nullptr, &af), LSI_ERROR);
    EXPECT_EQ(s1.get_status_code(), 403);
    EXPECT_EQ(exec_require_last_reason(), LHT_AUTHZ_REASON_NOT_EXPR_NEUTRAL);
    EXPECT_STREQ(exec_require_reason_str(exec_require_last_reason()), "not_expr_neutral");
    htaccess_directives_free(d_not);

    /* AUTH-08: authenticated user denied by Require group -> 403 */
    std::string htpasswd = doc_root_ + "/.htpasswd";
    std::string htgroup = doc_root_ + "/.htgroup";
    /* {SHA} of "secret" = 5en6G6MezRroT3XKqkdPOmY/BfQ= */
    write_file_mode(htpasswd, "alice:{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=\n", 0644);
    write_file_mode(htgroup, "admins: bob\n", 0644);
    std::string grp_cfg = "AuthType Basic\n"
                          "AuthName Test\n"
                          "AuthUserFile " +
                          htpasswd +
                          "\n"
                          "AuthGroupFile " +
                          htgroup +
                          "\n"
                          "Require group admins\n";
    htaccess_directive_t *d_grp = htaccess_parse(grp_cfg.c_str(), grp_cfg.size(), "grp.htaccess");
    ASSERT_NE(d_grp, nullptr);
    MockSession s2;
    s2.set_doc_root(doc_root_);
    /* base64("alice:secret") = "YWxpY2U6c2VjcmV0" */
    s2.set_auth_header("Basic YWxpY2U6c2VjcmV0");
    EXPECT_EQ(exec_require_with_auth(s2.handle(), d_grp, "198.51.100.1", nullptr, &af), LSI_ERROR);
    EXPECT_EQ(s2.get_status_code(), 403);
    EXPECT_EQ(exec_require_last_reason(), LHT_AUTHZ_REASON_GROUP_DENIED);
    EXPECT_STREQ(exec_require_reason_str(exec_require_last_reason()), "group_denied");
    htaccess_directives_free(d_grp);
}

TEST_F(EdgeAuthTest, StrictAudUnconfiguredAndInvalidRejected)
{
    int64_t now = static_cast<int64_t>(time(nullptr));
    std::string exp_s = std::to_string(now + 300);

    uint8_t seed[32];
    memset(seed, 0x77, sizeof(seed));
    uint8_t pk[32];
    ASSERT_EQ(lht_ed25519_pubkey_from_seed(seed, pk), LHT_RS_OK);
    std::string pk_b64 = b64url_nopad(pk, 32);

    /* Rule WITHOUT aud= */
    write_file_mode(doc_root_ + "/noaud/.htaccess", "EdgeJwtVerify eddsa:pub:" + pk_b64 + "\n",
                    0644);
    write_file_mode(doc_root_ + "/noaud/r", "ok", 0644);

    /* Rule WITH aud=api */
    write_file_mode(doc_root_ + "/withaud/.htaccess",
                    "EdgeJwtVerify eddsa:pub:" + pk_b64 + " aud=api\n", 0644);
    write_file_mode(doc_root_ + "/withaud/r", "ok", 0644);

    auto call_jwt = [&](const std::string &uri, const std::string &pay) -> int {
        std::string tok = make_eddsa_jwt(seed, R"({"alg":"EdDSA"})", pay);
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri(uri);
        s.set_method("GET");
        s.add_request_header("Authorization", "Bearer " + tok);
        int rc = run_cb(early_cb_, s.handle());
        if (rc == LSI_OK)
            return 200;
        return s.get_status_code();
    };

    /* (a) Absent aud + no configured aud= -> 200 */
    EXPECT_EQ(call_jwt("/noaud/r", R"({"exp":)" + exp_s + "}"), 200);
    /* (b) Present aud + no configured aud= -> 401 */
    EXPECT_EQ(call_jwt("/noaud/r", R"({"exp":)" + exp_s + R"(,"aud":"other"})"), 401);
    EXPECT_EQ(call_jwt("/noaud/r", R"({"exp":)" + exp_s + R"(,"aud":["api"]})"), 401);
    /* (c) Invalid aud type (123, [123]) + no configured aud= -> 401 */
    EXPECT_EQ(call_jwt("/noaud/r", R"({"exp":)" + exp_s + R"(,"aud":123})"), 401);
    EXPECT_EQ(call_jwt("/noaud/r", R"({"exp":)" + exp_s + R"(,"aud":[123]})"), 401);
    /* (d) Configured aud=api: match passes, mismatch fails */
    EXPECT_EQ(call_jwt("/withaud/r", R"({"exp":)" + exp_s + R"(,"aud":"api"})"), 200);
    EXPECT_EQ(call_jwt("/withaud/r", R"({"exp":)" + exp_s + R"(,"aud":"other"})"), 401);
}

TEST_F(EdgeAuthTest, AkShmNoEvictActiveNativeAndBuiltin)
{
    const time_t now = 1700000000;
    brute_force_record_t out = {};

    /* 1. Built-in 4-way ring: 4 active keys with different windows; 5th fails closed (-1). */
    shm_destroy();
    ASSERT_EQ(shm_init(nullptr, 4), 0);
    ASSERT_EQ(shm_is_native(), 0);
    ASSERT_EQ(shm_atomic_ak_window_increment("k:0001:aa", now, 300, &out), 0);
    ASSERT_EQ(shm_atomic_ak_window_increment("k:0001:bb", now, 60, &out), 0);
    ASSERT_EQ(shm_atomic_ak_window_increment("k:0001:cc", now, 120, &out), 0);
    ASSERT_EQ(shm_atomic_ak_window_increment("k:0001:dd", now, 600, &out), 0);
    /* Even with short window=10s at now+30, NONE of the 4 active entries may be evicted! */
    EXPECT_EQ(shm_atomic_ak_window_increment("k:0001:ee", now + 30, 10, &out), -1);
    ASSERT_EQ(shm_lookup_record("k:0001:aa", &out), 1);
    EXPECT_EQ(out.attempt_count, 1);
    ASSERT_EQ(shm_lookup_record("k:0001:bb", &out), 1);
    EXPECT_EQ(out.attempt_count, 1);
    ASSERT_EQ(shm_lookup_record("k:0001:cc", &out), 1);
    EXPECT_EQ(out.attempt_count, 1);
    ASSERT_EQ(shm_lookup_record("k:0001:dd", &out), 1);
    EXPECT_EQ(out.attempt_count, 1);
    /* At now+60, only k:0001:bb (window=60s) has expired; 5th key reclaims it safely. */
    ASSERT_EQ(shm_atomic_ak_window_increment("k:0001:ee", now + 60, 10, &out), 0);
    EXPECT_EQ(shm_lookup_record("k:0001:bb", &out), 0);
    EXPECT_EQ(shm_lookup_record("k:0001:aa", &out), 1);
    EXPECT_EQ(shm_lookup_record("k:0001:cc", &out), 1);
    EXPECT_EQ(shm_lookup_record("k:0001:dd", &out), 1);
    EXPECT_EQ(shm_lookup_record("k:0001:ee", &out), 1);

    /* 2. Native SHM path: 5 colliding k: keys in the same 4-way bucket of LHTak4 (256 groups). */
    static std::vector<brute_force_record_t> fake_slots;
    fake_slots.assign(1024, {});
    static brute_force_record_t fake_seed_slot{};
    static brute_force_record_t fake_esik_slot{};
    fake_seed_slot = {};
    fake_esik_slot = {};
    auto parse_slot = [](const void *key, int klen) -> int {
        if (!key || klen != 6)
            return -1;
        const char *s = static_cast<const char *>(key);
        if (memcmp(s, "__seed", 6) == 0)
            return 2000;
        if (memcmp(s, "__esik", 6) == 0)
            return 2001;
        if (s[0] != '_' || s[1] != 's')
            return -1;
        unsigned int idx = 0;
        if (sscanf(s + 2, "%4x", &idx) != 1 || idx >= fake_slots.size())
            return -1;
        return static_cast<int>(idx);
    };
    static int (*g_parse_slot)(const void *, int);
    g_parse_slot = parse_slot;

    ols_native_api_t fake_api = {};
    fake_api.shm_opengpool = [](const char *, size_t) -> ls_shmpool_t {
        return reinterpret_cast<ls_shmpool_t>(0x1);
    };
    fake_api.shmhash_open = [](ls_shmpool_t, const char *, size_t, void *, void *) -> ls_shmhash_t {
        return reinterpret_cast<ls_shmhash_t>(0x2);
    };
    fake_api.shmhash_lock = [](ls_shmhash_t) -> int { return 0; };
    fake_api.shmhash_unlock = [](ls_shmhash_t) -> int { return 0; };
    fake_api.shmhash_get = [](ls_shmhash_t, const void *key, int klen, int *val_len,
                              int *flags) -> ls_shmoff_t {
        if (flags)
            *flags = 0;
        int idx = g_parse_slot(key, klen);
        if (idx < 0)
            return 0;
        *val_len = static_cast<int>(sizeof(brute_force_record_t));
        return static_cast<ls_shmoff_t>(idx + 1);
    };
    fake_api.shmhash_find = [](ls_shmhash_t, const void *key, int klen,
                               int *val_len) -> ls_shmoff_t {
        int idx = g_parse_slot(key, klen);
        if (idx < 0)
            return 0;
        *val_len = static_cast<int>(sizeof(brute_force_record_t));
        return static_cast<ls_shmoff_t>(idx + 1);
    };
    fake_api.shmhash_off2ptr = [](ls_shmhash_t, ls_shmoff_t off) -> void * {
        if (off == 2001)
            return &fake_seed_slot;
        if (off == 2002)
            return &fake_esik_slot;
        if (off == 0 || static_cast<size_t>(off - 1) >= fake_slots.size())
            return nullptr;
        return &fake_slots[static_cast<size_t>(off - 1)];
    };

    ols_native_api_set_for_test(&fake_api);
    ASSERT_EQ(shm_init(nullptr, 64), 0);
    ASSERT_EQ(shm_is_native(), 1);

    std::vector<std::string> colliding;
    uint32_t target_bucket = static_cast<uint32_t>(shm_hash_key_for_test("k:0001:seed")) & 255u;
    for (int i = 0; i < 20000 && colliding.size() < 5; i++) {
        char k[32];
        snprintf(k, sizeof(k), "k:0001:%04x", i);
        if ((static_cast<uint32_t>(shm_hash_key_for_test(k)) & 255u) == target_bucket)
            colliding.emplace_back(k);
    }
    ASSERT_EQ(colliding.size(), 5u);

    ASSERT_EQ(shm_atomic_ak_window_increment(colliding[0].c_str(), now, 300, &out), 0);
    ASSERT_EQ(shm_atomic_ak_window_increment(colliding[1].c_str(), now, 60, &out), 0);
    ASSERT_EQ(shm_atomic_ak_window_increment(colliding[2].c_str(), now, 120, &out), 0);
    ASSERT_EQ(shm_atomic_ak_window_increment(colliding[3].c_str(), now, 600, &out), 0);
    EXPECT_EQ(shm_atomic_ak_window_increment(colliding[4].c_str(), now + 30, 10, &out), -1);
    for (int i = 0; i < 4; i++) {
        ASSERT_EQ(shm_lookup_record(colliding[i].c_str(), &out), 1);
        EXPECT_EQ(out.attempt_count, 1);
    }
    EXPECT_EQ(shm_lookup_record(colliding[4].c_str(), &out), 0);
    /* At now+60, only colliding[1] (window=60s) expired; colliding[4] reclaims it. */
    ASSERT_EQ(shm_atomic_ak_window_increment(colliding[4].c_str(), now + 60, 10, &out), 0);
    EXPECT_EQ(shm_lookup_record(colliding[1].c_str(), &out), 0);
    EXPECT_EQ(shm_lookup_record(colliding[0].c_str(), &out), 1);
    EXPECT_EQ(shm_lookup_record(colliding[2].c_str(), &out), 1);
    EXPECT_EQ(shm_lookup_record(colliding[3].c_str(), &out), 1);
    EXPECT_EQ(shm_lookup_record(colliding[4].c_str(), &out), 1);

    ols_native_api_set_for_test(nullptr);
    ASSERT_EQ(shm_init(nullptr, 128), 0);
    ASSERT_EQ(shm_is_native(), 0);
}

TEST_F(EdgeAuthTest, StripSpoofedHeadersFailClosedOnTruncation)
{
    EXPECT_EQ(edge_auth_strip_spoofed_headers(nullptr), -1);

    std::string key1 = "strip-test-key";
    write_file_mode(doc_root_ + "/.htaccess",
                    "EdgeApiKey sha256:" + sha256_hex(key1) + " label=st\n", 0644);
    write_file_mode(doc_root_ + "/ok.json", "{}", 0644);

    for (int hdr_total : {256, 257}) {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/ok.json");
        s.set_method("GET");
        s.add_request_header("X-API-Key", key1);
        for (int i = 1; i < hdr_total; i++) {
            s.append_request_header("X-Pad-" + std::to_string(i), "v");
        }
        EXPECT_EQ(edge_auth_strip_spoofed_headers(s.handle()), -1) << "hdr_total=" << hdr_total;
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_DENY) << "hdr_total=" << hdr_total;
        EXPECT_EQ(s.get_status_code(), 500) << "hdr_total=" << hdr_total;
        EXPECT_EQ(s.get_response_header("X-LiteHTTPD-EdgeAuth"), "strip-failed")
            << "hdr_total=" << hdr_total;
        EXPECT_EQ(s.get_response_header("Cache-Control"), "private, no-store")
            << "hdr_total=" << hdr_total;
    }
}

TEST_F(EdgeAuthTest, PreservesLongUpstreamVaryAndMultiRuleJwtHeaders)
{
    int64_t now = static_cast<int64_t>(time(nullptr));
    std::string exp_s = std::to_string(now + 300);

    uint8_t seed_a[32], seed_b[32], pk_a[32], pk_b[32];
    memset(seed_a, 0x31, sizeof(seed_a));
    memset(seed_b, 0x32, sizeof(seed_b));
    ASSERT_EQ(lht_ed25519_pubkey_from_seed(seed_a, pk_a), LHT_RS_OK);
    ASSERT_EQ(lht_ed25519_pubkey_from_seed(seed_b, pk_b), LHT_RS_OK);

    write_file_mode(doc_root_ + "/.htaccess",
                    "EdgeJwtVerify eddsa:pub:" + b64url_nopad(pk_a, 32) +
                        " header=X-JWT-Alpha\n"
                        "EdgeJwtVerify eddsa:pub:" +
                        b64url_nopad(pk_b, 32) + " header=X-JWT-Beta\n",
                    0644);
    write_file_mode(doc_root_ + "/multi.json", "{}", 0644);

    std::string jwt_b = make_eddsa_jwt(seed_b, R"({"alg":"EdDSA"})", R"({"exp":)" + exp_s + "}");

    /* (a) Upstream Vary > 350 bytes preserved + both custom JWT rule headers appended */
    std::string long_vary;
    for (int i = 0; i < 20; i++) {
        if (!long_vary.empty())
            long_vary += ", ";
        long_vary += "X-Upstream-Header-" + std::to_string(i);
    }
    ASSERT_GT(long_vary.size(), 350u);

    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/multi.json");
        s.set_method("GET");
        s.add_request_header("X-JWT-Beta", jwt_b);
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(run_cb(uri_cb_, s.handle()), LSI_OK);
        s.add_response_header("Vary", long_vary);
        EXPECT_EQ(run_cb(rcvd_cb_, s.handle()), LSI_OK);
        std::string vary = s.get_response_header("Vary");
        EXPECT_NE(vary.find("X-Upstream-Header-0"), std::string::npos);
        EXPECT_NE(vary.find("X-Upstream-Header-19"), std::string::npos);
        EXPECT_NE(vary.find("Authorization"), std::string::npos);
        EXPECT_NE(vary.find("X-API-Key"), std::string::npos);
        EXPECT_NE(vary.find("X-JWT-Alpha"), std::string::npos);
        EXPECT_NE(vary.find("X-JWT-Beta"), std::string::npos);
    }

    /* (b) Upstream Vary exceeding buffer cap (>= 2048B) falls back cleanly to Vary: * */
    {
        std::string huge_vary(2100, 'a');
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/multi.json");
        s.set_method("GET");
        s.add_request_header("X-JWT-Beta", jwt_b);
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(run_cb(uri_cb_, s.handle()), LSI_OK);
        s.add_response_header("Vary", huge_vary);
        EXPECT_EQ(run_cb(rcvd_cb_, s.handle()), LSI_OK);
        EXPECT_EQ(s.get_response_header("Vary"), "*");
    }
}
