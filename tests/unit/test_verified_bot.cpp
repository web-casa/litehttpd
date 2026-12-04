/**
 * test_verified_bot.cpp — Comprehensive unit & full-hook integration tests for
 * v2.12.0 RFC 9421 Web Bot Auth, Trusted Crawler CIDR Bundle, Multi-Hop
 * Trusted Proxy Peeling, LHTvb4 Nonce Replay Cache, Programmable BOT_SCORE,
 * Reserved Security Env/Header Write Protection, AIPolicyVerify, Anti-Cache-
 * Poisoning, and tools/update-verified-bots.sh supply-chain guards.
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
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern "C" {
#include "htaccess_botcrypto.h"
#include "htaccess_cache.h"
#include "htaccess_directive.h"
#include "htaccess_dirwalker.h"
#include "htaccess_exec_aipolicy.h"
#include "htaccess_exec_botchallenge.h"
#include "htaccess_exec_verified_bot.h"
#include "htaccess_metrics.h"
#include "htaccess_parser.h"
#include "htaccess_policy_integrity.h"
#include "htaccess_printer.h"
#include "htaccess_regex.h"
#include "htaccess_req_ctx.h"
#include "htaccess_shm.h"
#include "litehttpd_rs.h"
#include "ols_native_api.h"
extern lsi_module_t MNAME;
int mod_htaccess_cleanup(lsi_module_t *module);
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
        out.append("==");
    } else if (len - i == 2) {
        uint32_t n = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8);
        out.push_back(tbl[(n >> 18) & 0x3f]);
        out.push_back(tbl[(n >> 12) & 0x3f]);
        out.push_back(tbl[(n >> 6) & 0x3f]);
        out.push_back('=');
    }
    return out;
}

static std::string b64url_nopad(const uint8_t *data, size_t len)
{
    std::string s = b64_encode(data, len);
    for (char &c : s) {
        if (c == '+')
            c = '-';
        else if (c == '/')
            c = '_';
    }
    while (!s.empty() && s.back() == '=')
        s.pop_back();
    return s;
}

struct SignedHeaders {
    std::string sig_input;
    std::string sig;
};

static SignedHeaders sign_rfc9421(const uint8_t seed[32], const std::string &label,
                                  const std::string &kid,
                                  const std::vector<std::pair<std::string, std::string>> &comps,
                                  int64_t created, int64_t expires, const std::string &nonce,
                                  const std::string &tag = "web-bot-auth")
{
    auto quote_comp = [](const std::string &c) -> std::string {
        if (!c.empty() && c.front() == '"')
            return c;
        return "\"" + c + "\"";
    };
    std::string params = "(";
    for (size_t i = 0; i < comps.size(); i++) {
        if (i > 0)
            params += ' ';
        params += quote_comp(comps[i].first);
    }
    params += ");created=" + std::to_string(created) + ";expires=" + std::to_string(expires) +
              ";keyid=\"" + kid + "\";alg=\"ed25519\"";
    if (!nonce.empty())
        params += ";nonce=\"" + nonce + "\"";
    if (!tag.empty())
        params += ";tag=\"" + tag + "\"";

    std::string base;
    for (const auto &kv : comps)
        base += quote_comp(kv.first) + ": " + kv.second + "\n";
    base += "\"@signature-params\": " + params;

    uint8_t raw_sig[64];
    EXPECT_EQ(lht_ed25519_sign(seed, reinterpret_cast<const uint8_t *>(base.data()), base.size(),
                               raw_sig),
              LHT_RS_OK);
    return {label + "=" + params, label + "=:" + b64_encode(raw_sig, 64) + ":"};
}

static void write_file_mode(const fs::path &p, const std::string &content, mode_t mode)
{
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ASSERT_TRUE(ofs.is_open());
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    ofs.close();
    ASSERT_EQ(chmod(p.c_str(), mode), 0);
}

class VerifiedBotTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        static int seq = 0;
        mock_lsiapi::reset_global_state();
        htaccess_cache_destroy();
        shm_destroy();
        htre_thread_cleanup();
        verified_bot_reset_cache_for_test();
        policy_integrity_reset_for_test();
        lht_metrics_reset_for_test();
        shm_set_force_require_native_for_test(0);

        unsetenv("LITEHTTPD_POLICY_SIGNING");
        unsetenv("LITEHTTPD_ON_POLICY_ERROR");
        unsetenv("LITEHTTPD_POLICY_PUBKEY_FILE");
        unsetenv("LITEHTTPD_POLICY_MANIFEST_FILE");
        unsetenv("LITEHTTPD_VERIFIED_BOTS_FILE");
        unsetenv("LITEHTTPD_TRUSTED_PROXIES");
        unsetenv("LITEHTTPD_BOT_CLOCK_SKEW_SEC");
        unsetenv("LITEHTTPD_BOT_SECRET");
        bc_reset_secret_cache();

        base_ = fs::temp_directory_path() /
                ("lht_vb_test_" + std::to_string(getpid()) + "_" + std::to_string(++seq));
        fs::remove_all(base_);
        etc_ = base_ / "etc";
        root_ = base_ / "site";
        fs::create_directories(etc_);
        fs::create_directories(root_);
        ASSERT_EQ(chmod(base_.c_str(), 0755), 0);
        ASSERT_EQ(chmod(etc_.c_str(), 0755), 0);
        ASSERT_EQ(chmod(root_.c_str(), 0755), 0);

        for (size_t i = 0; i < 32; i++) {
            seed1_[i] = static_cast<uint8_t>(0x21 + i);
            seed2_[i] = static_cast<uint8_t>(0x61 + i);
        }
        ASSERT_EQ(lht_ed25519_pubkey_from_seed(seed1_, pk1_), LHT_RS_OK);
        ASSERT_EQ(lht_ed25519_pubkey_from_seed(seed2_, pk2_), LHT_RS_OK);
        kid1_ = b64url_nopad(pk1_, 32).substr(0, 24);

        bundle_path_ = etc_ / "verified-bots.conf";
        std::string bundle = "bot googlebot category=search ua=\"Googlebot\"\n"
                             "cidr 66.249.64.0/19 bot=googlebot\n"
                             "cidr 2001:4860:4801::/48 bot=googlebot\n"
                             "bot gptbot category=ai-train ua=\"GPTBot\"\n"
                             "key " +
                             kid1_ + " bot=gptbot alg=ed25519 pub=" + b64_encode(pk1_, 32) +
                             " agent=\"https://openai.com/gptbot\" expires=4102444800\n"
                             "cidr 20.171.206.0/24 bot=gptbot\n"
                             "bot claudebot category=ai-input ua=\"Claude-SearchBot\"\n"
                             "key claude-k1 bot=claudebot alg=ed25519 pub=" +
                             b64_encode(pk2_, 32) + "\n";
        write_file_mode(bundle_path_, bundle, 0644);
        ASSERT_EQ(setenv("LITEHTTPD_VERIFIED_BOTS_FILE", bundle_path_.c_str(), 1), 0);

        /* Provision deterministic BotChallenge secret for clearance cookie tests */
        fs::path bc_sec = etc_ / "bc.secret";
        write_file_mode(bc_sec,
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n", 0640);
        ASSERT_EQ(setenv("LITEHTTPD_BOT_SECRET", bc_sec.c_str(), 1), 0);
        bc_reset_secret_cache();

        ASSERT_EQ(MNAME.init_pf(&MNAME), LSI_OK);
        lsi_serverhook_t *hooks = MNAME.serverhook;
        ASSERT_NE(hooks, nullptr);
        for (int i = 0; hooks[i].cb != nullptr; i++) {
            if (hooks[i].index == LSI_HKPT_HTTP_BEGIN)
                begin_cb_ = hooks[i].cb;
            else if (hooks[i].index == LSI_HKPT_URI_MAP)
                uri_cb_ = hooks[i].cb;
            else if (hooks[i].index == LSI_HKPT_SEND_RESP_HEADER)
                resp_cb_ = hooks[i].cb;
            else if (hooks[i].index == LSI_HKPT_HTTP_END)
                end_cb_ = hooks[i].cb;
        }
        ASSERT_NE(begin_cb_, nullptr);
        ASSERT_NE(uri_cb_, nullptr);
        ASSERT_NE(resp_cb_, nullptr);
        ASSERT_NE(end_cb_, nullptr);
    }

    void TearDown() override
    {
        mod_htaccess_cleanup(&MNAME);
        shm_set_force_require_native_for_test(0);
        verified_bot_reset_cache_for_test();
        htaccess_cache_destroy();
        shm_destroy();
        htre_thread_cleanup();
        unsetenv("LITEHTTPD_VERIFIED_BOTS_FILE");
        unsetenv("LITEHTTPD_TRUSTED_PROXIES");
        unsetenv("LITEHTTPD_BOT_CLOCK_SKEW_SEC");
        unsetenv("LITEHTTPD_BOT_SECRET");
        bc_reset_secret_cache();
        std::error_code ec;
        fs::remove_all(base_, ec);
    }

    void write_ht(const std::string &rel, const std::string &content)
    {
        write_file_mode(root_ / rel, content, 0644);
    }

    int call_hook(lsi_callback_pf cb, MockSession &s)
    {
        lsi_param_t p = {};
        p.session = s.handle();
        return cb(&p);
    }

    fs::path base_;
    fs::path etc_;
    fs::path root_;
    fs::path bundle_path_;
    uint8_t seed1_[32]{};
    uint8_t pk1_[32]{};
    uint8_t seed2_[32]{};
    uint8_t pk2_[32]{};
    std::string kid1_;
    lsi_callback_pf begin_cb_ = nullptr;
    lsi_callback_pf uri_cb_ = nullptr;
    lsi_callback_pf resp_cb_ = nullptr;
    lsi_callback_pf end_cb_ = nullptr;
};

} // namespace

TEST_F(VerifiedBotTest, ParsePrintRoundtripContainersAndAllowOverrideGuards)
{
    EXPECT_EQ(lht_rs_abi_version(), 6u);

    const char *valid = "<IfModule mod_verified_bot.c>\n"
                        "VerifiedBot On\n"
                        "VerifiedBotNonceReplay On\n"
                        "VerifiedBotMaxWindow 180\n"
                        "VerifiedBotSigPolicy compat\n"
                        "AIPolicyVerify spoof-deny\n"
                        "</IfModule>\n";
    htaccess_directive_t *dirs = nullptr;
    htaccess_parse_diag_t diag = {};
    ASSERT_EQ(htaccess_parse_ex(valid, strlen(valid), "valid/.htaccess", &dirs, &diag),
              HTACCESS_PARSE_OK);
    EXPECT_EQ(diag.hard_errors, 0);
    ASSERT_NE(dirs, nullptr);

    char *printed = htaccess_print(dirs);
    ASSERT_NE(printed, nullptr);
    htaccess_directive_t *reparsed = nullptr;
    ASSERT_EQ(htaccess_parse_ex(printed, strlen(printed), "reparse/.htaccess", &reparsed, &diag),
              HTACCESS_PARSE_OK);
    EXPECT_EQ(diag.hard_errors, 0);
    free(printed);
    htaccess_directives_free(dirs);
    htaccess_directives_free(reparsed);

    const char *bad_cases[] = {
        "<If \"%{REQUEST_URI} =~ m#^/bot#\">\n  VerifiedBot On\n</If>\n",
        "<Files index.html>\n  VerifiedBotNonceReplay On\n</Files>\n",
        "<FilesMatch \"\\.html$\">\n  AIPolicyVerify require-verified\n</FilesMatch>\n",
        "<Limit GET>\n  VerifiedBotSigPolicy strict\n</Limit>\n",
        "VerifiedBot Maybe\n",
        "VerifiedBotMaxWindow 0\n",
        "VerifiedBotMaxWindow 3601\n",
        "VerifiedBotSigPolicy relaxed\n",
        "AIPolicyVerify invalid-mode\n",
    };
    for (const char *bad : bad_cases) {
        htaccess_directive_t *bdirs = nullptr;
        htaccess_parse_diag_t bdiag = {};
        EXPECT_EQ(htaccess_parse_ex(bad, strlen(bad), "bad/.htaccess", &bdirs, &bdiag),
                  HTACCESS_PARSE_ERR_SYNTAX)
            << "for: " << bad;
        EXPECT_GE(bdiag.hard_errors, 1) << "for: " << bad;
        htaccess_directives_free(bdirs);
    }

    /* AllowOverride AuthConfig (lacking Limit) must block VerifiedBot & AIPolicyVerify */
    write_ht("ao/.htaccess", "VerifiedBot On\nAIPolicyVerify spoof-deny\n");
    {
        MockSession s;
        s.set_doc_root((root_ / "ao").string());
        s.set_request_uri("/index.html");
        s.set_client_ip("198.51.100.25");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)");
        s.add_env_var("HTACCESS_ALLOW_OVERRIDE", "AuthConfig");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_status_code(), 200);
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT_SPOOFED"), "");
        call_hook(end_cb_, s);
    }
}

TEST_F(VerifiedBotTest, Rfc9421StrictVsCompatSignatureAgentAndNoCidrFallbackInvariant)
{
    write_ht(".htaccess", "VerifiedBot On\n"
                          "VerifiedBotMaxWindow 300\n");

    const int64_t now = static_cast<int64_t>(time(nullptr));

    /* 1. Valid strict RFC 9421 GET with @method + @target-uri + signature-agent;key="sig1" */
    {
        auto sh =
            sign_rfc9421(seed1_, "sig1", kid1_,
                         {{"@method", "GET"},
                          {"@target-uri", "http://example.com/feed?p=1"},
                          {"\"signature-agent\";key=\"sig1\"", "\"https://openai.com/gptbot\""}},
                         now - 10, now + 120, "nonce-strict-1");

        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/feed");
        s.set_query_string("p=1");
        s.set_org_uri("/feed?p=1");
        s.set_client_ip("198.51.100.99"); /* NOT in gptbot CIDR — proves cryptographic auth */
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Mozilla/5.0 (compatible; GPTBot/1.2)");
        s.add_request_header("Signature-Agent", "sig1=\"https://openai.com/gptbot\"");
        s.add_request_header("Signature-Input", sh.sig_input);
        s.add_request_header("Signature", sh.sig);

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(resp_cb_, s), LSI_OK);

        EXPECT_EQ(s.get_status_code(), 200);
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT"), "gptbot");
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT_METHOD"), "rfc9421");
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT_ASSURANCE"), "request");
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT_CATEGORY"), "ai-train");
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT_SPOOFED"), "0");
        EXPECT_EQ(s.get_env_var("BOT_SCORE"), "0");
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s.get_response_header("Vary"), "User-Agent, Signature, Signature-Input");
        call_hook(end_cb_, s);
    }

    /* 2. Six-state invariant: broken RFC 9421 signature FROM OFFICIAL GPTBOT CIDR IP
     *    (20.171.206.12) MUST return SIG_INVALID and NEVER fall back to CIDR! */
    {
        auto sh = sign_rfc9421(seed2_, /* WRONG key for gptbot! */ "sig1", kid1_,
                               {{"@method", "GET"},
                                {"@target-uri", "http://example.com/feed"},
                                {"\"signature-agent\"", "\"https://openai.com/gptbot\""}},
                               now - 5, now + 60, "nonce-bad-1");

        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/feed");
        s.set_org_uri("/feed");
        s.set_client_ip("20.171.206.12"); /* Official gptbot CIDR IP! */
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Mozilla/5.0 (compatible; GPTBot/1.2)");
        s.add_request_header("Signature-Agent", "\"https://openai.com/gptbot\"");
        s.add_request_header("Signature-Input", sh.sig_input);
        s.add_request_header("Signature", sh.sig);

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);

        EXPECT_EQ(s.get_env_var("VERIFIED_BOT"), "");
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT_METHOD"), "");
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT_SPOOFED"), "1");
        EXPECT_GE(std::stoi(s.get_env_var("BOT_SCORE")), 90);
        EXPECT_NE(s.get_env_var("BOT_SCORE_REASONS").find("invalid_bot_signature"),
                  std::string::npos);
        call_hook(end_cb_, s);
    }

    /* 3. Empty query '/p?' vs '/p' binding + POST rejection + duplicate Host smuggling rejection */
    {
        /* Signed for '/p' (no '?') but sent to '/p?' -> must fail strict @query check */
        auto sh = sign_rfc9421(seed1_, "sig1", kid1_,
                               {{"@method", "GET"},
                                {"@scheme", "http"},
                                {"@authority", "example.com"},
                                {"@path", "/p"},
                                {"\"signature-agent\"", "\"https://openai.com/gptbot\""}},
                               now - 5, now + 60, "nonce-q1");

        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/p");
        s.set_org_uri("/p?");
        s.set_client_ip("198.51.100.88");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "GPTBot/1.2");
        s.add_request_header("Signature-Agent", "\"https://openai.com/gptbot\"");
        s.add_request_header("Signature-Input", sh.sig_input);
        s.add_request_header("Signature", sh.sig);

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT"), "");
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT_SPOOFED"), "1");
        call_hook(end_cb_, s);
    }
    {
        /* POST with otherwise valid signature -> rejected (GET/HEAD only) */
        auto sh = sign_rfc9421(seed1_, "sig1", kid1_,
                               {{"@method", "POST"},
                                {"@target-uri", "http://example.com/p"},
                                {"\"signature-agent\"", "\"https://openai.com/gptbot\""}},
                               now - 5, now + 60, "nonce-post");

        MockSession s;
        s.set_doc_root(root_.string());
        s.set_method("POST");
        s.set_request_uri("/p");
        s.set_org_uri("/p");
        s.set_client_ip("198.51.100.88");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "GPTBot/1.2");
        s.add_request_header("Signature-Agent", "\"https://openai.com/gptbot\"");
        s.add_request_header("Signature-Input", sh.sig_input);
        s.add_request_header("Signature", sh.sig);

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT"), "");
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT_SPOOFED"), "1");
        call_hook(end_cb_, s);
    }
    {
        /* Duplicate Host header -> rejected */
        auto sh = sign_rfc9421(seed1_, "sig1", kid1_,
                               {{"@method", "GET"},
                                {"@target-uri", "http://example.com/p"},
                                {"\"signature-agent\"", "\"https://openai.com/gptbot\""}},
                               now - 5, now + 60, "nonce-duphost");

        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/p");
        s.set_org_uri("/p");
        s.set_client_ip("198.51.100.88");
        s.append_request_header("Host", "example.com");
        s.append_request_header("Host", "evil.example.org");
        s.add_request_header("User-Agent", "GPTBot/1.2");
        s.add_request_header("Signature-Agent", "\"https://openai.com/gptbot\"");
        s.add_request_header("Signature-Input", sh.sig_input);
        s.add_request_header("Signature", sh.sig);

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT"), "");
        call_hook(end_cb_, s);
    }

    /* 4. VerifiedBotSigPolicy compat allows @authority-only and sets BOT_SCORE=10 without replay */
    write_ht("compat/.htaccess", "VerifiedBot On\nVerifiedBotSigPolicy compat\n");
    {
        auto sh = sign_rfc9421(seed2_, "sig1", "claude-k1", {{"@authority", "example.com"}},
                               now - 5, now + 60, "");

        MockSession s;
        s.set_doc_root((root_ / "compat").string());
        s.set_request_uri("/doc");
        s.set_org_uri("/doc");
        s.set_client_ip("198.51.100.77");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Claude-SearchBot/1.0");
        s.add_request_header("Signature-Input", sh.sig_input);
        s.add_request_header("Signature", sh.sig);

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT"), "claudebot");
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT_ASSURANCE"), "authority");
        EXPECT_EQ(s.get_env_var("BOT_SCORE"), "10");
        EXPECT_EQ(s.get_env_var("BOT_SCORE_REASONS"), "verified_bot,authority_only_sig");
        call_hook(end_cb_, s);
    }
}

TEST_F(VerifiedBotTest, NonceReplayCacheIsolationAndNoCidrFallback)
{
    write_ht(".htaccess", "VerifiedBot On\n"
                          "VerifiedBotNonceReplay On\n"
                          "AIPolicyVerify spoof-deny\n");

    const int64_t now = static_cast<int64_t>(time(nullptr));
    auto sh = sign_rfc9421(seed1_, "sig1", kid1_,
                           {{"@method", "GET"},
                            {"@target-uri", "http://example.com/once"},
                            {"\"signature-agent\"", "\"https://openai.com/gptbot\""}},
                           now - 5, now + 120, "unique-nonce-42");

    /* 1. Pre-populate ALTCHA LHTal4 with identical suffix to prove 'v:' vs 'a:' table isolation */
    ASSERT_EQ(shm_atomic_replay_insert("a:testcollision", now, now + 300), 0);

    /* 2. First signed request from official GPTBot CIDR IP passes 200 */
    {
        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/once");
        s.set_org_uri("/once");
        s.set_client_ip("20.171.206.5"); /* Official CIDR IP */
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "GPTBot/1.2");
        s.add_request_header("Signature-Agent", "\"https://openai.com/gptbot\"");
        s.add_request_header("Signature-Input", sh.sig_input);
        s.add_request_header("Signature", sh.sig);

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_status_code(), 200);
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT"), "gptbot");
        call_hook(end_cb_, s);
    }

    /* 3. Replay of identical signed request EVEN FROM OFFICIAL CIDR IP -> 403 spoofed_bot_denied!
     */
    {
        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/once");
        s.set_org_uri("/once");
        s.set_client_ip("20.171.206.5"); /* Official CIDR IP must NOT rescue replay! */
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "GPTBot/1.2");
        s.add_request_header("Signature-Agent", "\"https://openai.com/gptbot\"");
        s.add_request_header("Signature-Input", sh.sig_input);
        s.add_request_header("Signature", sh.sig);

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        EXPECT_NE(s.get_resp_body().find("\"error\":\"spoofed_bot_denied\""), std::string::npos);
        call_hook(end_cb_, s);
    }

    const lht_metrics_shm_t *m = lht_metrics_get();
    ASSERT_NE(m, nullptr);
    EXPECT_GE(m->verified_bot_rfc9421_total, 1u);
    EXPECT_GE(m->verified_bot_replay_blocked_total, 1u);
}

TEST_F(VerifiedBotTest, MultiHopTrustedProxiesRightToLeftPeelingAndFailClosedErrors)
{
    write_ht(".htaccess", "VerifiedBot On\nAIPolicyVerify spoof-deny\n");

    /* 1. Direct peer untrusted -> X-Forwarded-For ignored -> spoofed Googlebot denied */
    ASSERT_EQ(setenv("LITEHTTPD_TRUSTED_PROXIES", "10.0.0.0/8, 172.16.0.0/12", 1), 0);
    {
        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/a");
        s.set_client_ip("198.51.100.50"); /* Untrusted direct peer */
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Googlebot/2.1");
        s.add_request_header("X-Forwarded-For", "66.249.66.1");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        call_hook(end_cb_, s);
    }

    /* 2. Trusted edge + internal LB: attacker injects fake left hop "1.2.3.4", real client is
     *    66.249.66.1, internal hop is 172.16.1.9 -> peels right-to-left to 66.249.66.1 -> 200! */
    {
        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/a");
        s.set_client_ip("10.1.2.3"); /* Trusted edge */
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Googlebot/2.1");
        s.append_request_header("X-Forwarded-For", "203.0.113.99, 66.249.66.1");
        s.append_request_header("X-Forwarded-For", "172.16.1.9");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_status_code(), 200);
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT"), "googlebot");
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT_METHOD"), "cidr");
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT_ASSURANCE"), "cidr");
        call_hook(end_cb_, s);
    }

    /* 3. Malformed XFF hop on right ("not-an-ip") from a trusted proxy -> fail-closed HTTP 500
     *    (NEVER skips garbage to trust attacker's 66.249.66.1 on the left!) */
    {
        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/a");
        s.set_client_ip("10.1.2.3");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Googlebot/2.1");
        s.add_request_header("X-Forwarded-For", "66.249.66.1, not-an-ip");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 500);
        EXPECT_EQ(s.get_response_header("Cache-Control"), "private, no-store");
        call_hook(end_cb_, s);
    }

    /* 4. Malformed LITEHTTPD_TRUSTED_PROXIES -> fail-closed HTTP 500 */
    ASSERT_EQ(setenv("LITEHTTPD_TRUSTED_PROXIES", "10.0.0.0/99", 1), 0);
    {
        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/a");
        s.set_client_ip("66.249.66.1");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Googlebot/2.1");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 500);
        EXPECT_EQ(s.get_response_header("Cache-Control"), "private, no-store");
        call_hook(end_cb_, s);
    }
}

TEST_F(VerifiedBotTest, ReservedEnvAndSignatureHeaderWriteProtection)
{
    write_ht(".htaccess", "VerifiedBot On\n"
                          "SetEnv VERIFIED_BOT fakebot\n"
                          "SetEnv BOT_SCORE 0\n"
                          "SetEnv AI_BOT_CATEGORY search\n"
                          "SetEnvIf Request_URI \".*\" VERIFIED_BOT_SPOOFED=0\n"
                          "BrowserMatch \".*\" BOT_SCORE_REASONS=clean\n"
                          "RewriteEngine On\n"
                          "RewriteRule ^ - [E=VERIFIED_BOT:hijack,E=CUSTOM_OK:yes]\n"
                          "RequestHeader set Signature \"forged\"\n"
                          "RequestHeader unset Signature-Input\n");

    MockSession s;
    s.set_doc_root(root_.string());
    s.set_request_uri("/test");
    s.set_client_ip("198.51.100.44"); /* Spoofing Googlebot */
    s.add_request_header("Host", "example.com");
    s.add_request_header("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)");
    s.add_request_header("Signature-Input", "other=();tag=\"not-bot\"");

    ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
    ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);

    /* Reserved env vars remain untouched; normal CUSTOM_OK env var succeeds */
    EXPECT_EQ(s.get_env_var("VERIFIED_BOT"), "");
    EXPECT_EQ(s.get_env_var("VERIFIED_BOT_SPOOFED"), "1");
    EXPECT_NE(s.get_env_var("BOT_SCORE"), "0");
    EXPECT_NE(s.get_env_var("BOT_SCORE_REASONS"), "clean");
    EXPECT_EQ(s.get_env_var("CUSTOM_OK"), "yes");

    /* Protected RFC 9421 headers were NOT forged or deleted by RequestHeader */
    EXPECT_EQ(s.get_request_header("Signature"), "");
    EXPECT_EQ(s.get_request_header("Signature-Input"), "other=();tag=\"not-bot\"");
    call_hook(end_cb_, s);
}

TEST_F(VerifiedBotTest, BotScoreShmSignalsAndClearanceCookieBlockGuard)
{
    write_ht(".htaccess", "VerifiedBot On\nBotChallengeDifficulty 16\n");

    const char *ip = "198.51.100.200";
    const time_t now = time(nullptr);

    /* Mint valid BotChallenge clearance cookie for (ip, "example.com", difficulty=16) */
    char cookie_val[256] = {};
    ASSERT_GT(bc_mint_cookie_scoped(ip, "example.com", 16, 3600, cookie_val, sizeof(cookie_val)),
              0);
    std::string cookie_hdr = std::string(BC_COOKIE_NAME) + "=" + std::string(cookie_val);

    /* 1. Unblocked client with missing browser headers (+35) + valid PoW cookie (-35) -> score 0 */
    {
        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/score");
        s.set_client_ip(ip);
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Mozilla/5.0 (Linux)");
        s.add_request_header("Cookie", cookie_hdr);

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_env_var("BOT_SCORE"), "0");
        EXPECT_NE(s.get_env_var("BOT_SCORE_REASONS").find("challenge_cleared"), std::string::npos);
        call_hook(end_cb_, s);
    }

    /* 2. Record >= 5 HTTP fails and >= 2 challenge fails WITH active block (blocked_until > now):
     *    active block MUST deny -35 cookie discount and add +25 (http_error_burst) + +35
     *    (challenge_failures)! */
    std::string dr_str = root_.string();
    uint64_t dr_hash = bc_docroot_fnv1a(dr_str.c_str(), static_cast<int>(dr_str.size()));
    char bc_key[96];
    snprintf(bc_key, sizeof(bc_key), "c:%016llx:%s", static_cast<unsigned long long>(dr_hash), ip);
    brute_force_record_t rec = {};
    for (int i = 0; i < 5; i++)
        ASSERT_EQ(shm_atomic_http_fail_inc(bc_key, now, 60, &rec), 0);
    ASSERT_EQ(shm_atomic_increment(bc_key, now, &rec), 0);
    ASSERT_EQ(shm_atomic_increment(bc_key, now, &rec), 0);
    ASSERT_EQ(shm_set_blocked_until(bc_key, now + 300), 0);

    {
        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/score");
        s.set_client_ip(ip);
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Mozilla/5.0 (Linux)");
        s.add_request_header("Cookie", cookie_hdr);

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_GE(std::stoi(s.get_env_var("BOT_SCORE")), 75);
        EXPECT_EQ(s.get_env_var("BOT_SCORE_REASONS").find("challenge_cleared"), std::string::npos);
        EXPECT_NE(s.get_env_var("BOT_SCORE_REASONS").find("http_error_burst"), std::string::npos);
        EXPECT_NE(s.get_env_var("BOT_SCORE_REASONS").find("challenge_failures"), std::string::npos);
        call_hook(end_cb_, s);
    }
}

TEST_F(VerifiedBotTest, AiPolicyVerifyModesAntiCachePoisoningAndFailClosedGuards)
{
    /* 1. spoof-deny: immune to AIPolicyExempt AND ErrorDocument 403; overrides CacheEnable public
     */
    write_ht("sdeny/.htaccess", "ErrorDocument 403 /pretty403.html\n"
                                "CacheEnable public /\n"
                                "AIPolicy search=allow\n"
                                "AIPolicyExempt Googlebot\n"
                                "AIPolicyVerify spoof-deny\n");
    {
        /* Spoofed Googlebot -> 403 JSON "spoofed_bot_denied" despite AIPolicyExempt! */
        MockSession s;
        s.set_doc_root((root_ / "sdeny").string());
        s.set_request_uri("/index.html");
        s.set_client_ip("198.51.100.12");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(resp_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_status_code(), 403);
        EXPECT_EQ(s.get_internal_uri(), "");
        EXPECT_NE(s.get_resp_body().find("\"error\":\"spoofed_bot_denied\""), std::string::npos);
        EXPECT_EQ(s.get_response_header("Cache-Control"), "private, no-store");
        call_hook(end_cb_, s);
    }
    {
        /* Genuine Googlebot -> 200, AND CacheEnable public is overridden by no-cache + Vary! */
        MockSession s;
        s.set_doc_root((root_ / "sdeny").string());
        s.set_request_uri("/index.html");
        s.set_client_ip("66.249.66.1");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(resp_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_status_code(), 200);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s.get_response_header("Vary"), "User-Agent, Signature, Signature-Input");
        call_hook(end_cb_, s);
    }

    /* 2. spoof-challenge: serves isolated PoW HTML even when BotChallengeExempt matches IP */
    write_ht("schal/.htaccess", "BotChallengeExempt 198.51.100.0/24\n"
                                "AIPolicyVerify spoof-challenge\n");
    {
        MockSession s;
        s.set_doc_root((root_ / "schal").string());
        s.set_request_uri("/page");
        s.set_client_ip("198.51.100.55");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Googlebot/2.1");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_NE(s.get_resp_body().find("__lhc="), std::string::npos);
        call_hook(end_cb_, s);
    }

    /* 3. require-verified + child 'AIPolicy Off' reset:
     *    - Verified Googlebot -> 200
     *    - Unverified PartnerBot matched by AIPolicyExempt -> 200
     *    - Unverified PerplexityBot (no material in bundle -> not spoofed, but unverified) -> 403
     *      "unverified_bot_denied"
     *    - Human Mozilla browser -> 200
     *    - Child /open with 'AIPolicy Off' -> PerplexityBot 200 */
    write_ht("reqv/.htaccess", "AIPolicy search=allow\n"
                               "AIPolicyBot search PartnerBot\n"
                               "AIPolicyExempt ^PartnerBot/1\\.0$\n"
                               "AIPolicyVerify require-verified\n");
    write_ht("reqv/open/.htaccess", "AIPolicy Off\n");

    auto run_reqv = [&](const std::string &uri, const std::string &ip, const std::string &ua,
                        std::string *body_out = nullptr) -> int {
        MockSession s;
        s.set_doc_root((root_ / "reqv").string());
        s.set_request_uri(uri);
        s.set_client_ip(ip);
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", ua);
        EXPECT_EQ(call_hook(begin_cb_, s), LSI_OK);
        (void)call_hook(uri_cb_, s);
        int st = s.get_status_code();
        if (body_out)
            *body_out = s.get_resp_body();
        call_hook(end_cb_, s);
        return st;
    };

    EXPECT_EQ(run_reqv("/x", "66.249.66.9", "Googlebot/2.1"), 200);
    EXPECT_EQ(run_reqv("/x", "198.51.100.7", "PartnerBot/1.0"), 200);
    EXPECT_EQ(run_reqv("/x", "198.51.100.7", "Mozilla/5.0 (Macintosh; Intel Mac OS X)"), 200);
    std::string unv_body;
    EXPECT_EQ(run_reqv("/x", "198.51.100.7", "PerplexityBot/1.0", &unv_body), 403);
    EXPECT_NE(unv_body.find("\"error\":\"unverified_bot_denied\""), std::string::npos);
    EXPECT_EQ(run_reqv("/open/x", "198.51.100.7", "PerplexityBot/1.0"), 200);

    /* 4. Missing/empty verified-bots.conf when AIPolicyVerify != Off -> fail-closed HTTP 500 */
    fs::path empty_bundle = etc_ / "empty-bots.conf";
    write_file_mode(empty_bundle, "# comments only\n", 0644);
    ASSERT_EQ(setenv("LITEHTTPD_VERIFIED_BOTS_FILE", empty_bundle.c_str(), 1), 0);
    verified_bot_reset_cache_for_test();
    EXPECT_EQ(run_reqv("/x", "66.249.66.9", "Googlebot/2.1"), 500);

    /* 5. Missing rctx at on_send_resp_header when VerifiedBot On -> fail-closed HTTP 500 + suppress
     */
    ASSERT_EQ(setenv("LITEHTTPD_VERIFIED_BOTS_FILE", bundle_path_.c_str(), 1), 0);
    verified_bot_reset_cache_for_test();
    write_ht("rctx_guard/.htaccess", "VerifiedBot On\n");
    {
        MockSession s;
        s.set_doc_root((root_ / "rctx_guard").string());
        s.set_request_uri("/index.html");
        s.set_client_ip("66.249.66.1");
        /* Skip begin_cb_ & uri_cb_ so rctx is absent when resp_cb_ fires */
        ASSERT_EQ(call_hook(resp_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_status_code(), 500);
        EXPECT_EQ(s.get_response_header("Cache-Control"), "private, no-store");
    }
}

TEST_F(VerifiedBotTest, UpdateVerifiedBotsScriptValidatesFeedsAndRejectsPrivateCidrs)
{
    fs::path feed_dir = base_ / "feeds";
    fs::path out_dir = base_ / "out_etc";
    fs::create_directories(feed_dir);
    fs::create_directories(out_dir);
    ASSERT_EQ(chmod(out_dir.c_str(), 0755), 0);

    write_file_mode(feed_dir / "googlebot.json",
                    "{\"prefixes\":[{\"ipv4Prefix\":\"66.249.64.0/19\"},"
                    "{\"ipv6Prefix\":\"2001:4860:4801::/48\"}]}",
                    0644);
    write_file_mode(feed_dir / "bingbot.json",
                    "{\"prefixes\":[{\"ipv4Prefix\":\"40.77.167.0/24\"}]}", 0644);
    write_file_mode(feed_dir / "gptbot.json",
                    "{\"prefixes\":[{\"ipv4Prefix\":\"20.171.206.0/24\"}]}", 0644);
    write_file_mode(feed_dir / "oai-searchbot.json",
                    "{\"prefixes\":[{\"ipv4Prefix\":\"20.171.207.0/24\"}]}", 0644);
    write_file_mode(feed_dir / "chatgpt-user.json",
                    "{\"prefixes\":[{\"ipv4Prefix\":\"23.98.142.176/28\"}]}", 0644);
    write_file_mode(feed_dir / "applebot.json",
                    "{\"prefixes\":[{\"ipv4Prefix\":\"17.241.219.0/24\"}]}", 0644);
    write_file_mode(feed_dir / "perplexitybot.json",
                    "{\"prefixes\":[{\"ipv4Prefix\":\"44.221.181.0/24\"}]}", 0644);

    fs::path local_conf = out_dir / "verified-bots.local.conf";
    fs::path out_conf = out_dir / "verified-bots.conf";
    fs::path policy_stub = base_ / "policy-stub.sh";

    write_file_mode(local_conf,
                    "key " + kid1_ + " bot=gptbot alg=ed25519 pub=" + b64_encode(pk1_, 32) + "\n",
                    0644);
    /* Lightweight CLI stub so unit_tests work before cargo builds litehttpd-policy;
     * the compiled output is ALSO verified directly through lht_vb_bundle_parse below! */
    write_file_mode(policy_stub,
                    "#!/bin/sh\n"
                    "[ \"$1\" = \"bot-verify-bundle\" ] && [ -s \"$2\" ]\n",
                    0755);

    std::string script = std::string(LITEHTTPD_SOURCE_DIR) + "/tools/update-verified-bots.sh";
    auto run_updater = [&]() -> int {
        std::string cmd = "bash '" + script + "' --allow-nonroot --offline-fixture-dir '" +
                          feed_dir.string() + "' --policy-bin '" + policy_stub.string() +
                          "' --out '" + out_conf.string() + "' --local '" + local_conf.string() +
                          "' >/dev/null 2>&1";
        int st = system(cmd.c_str());
        return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    };

    ASSERT_EQ(run_updater(), 0);
    ASSERT_TRUE(fs::exists(out_conf));
    struct stat st = {};
    ASSERT_EQ(stat(out_conf.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 0777, 0644);

    std::ifstream ifs(out_conf);
    std::string body((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    EXPECT_NE(body.find("cidr 66.249.64.0/19 bot=googlebot"), std::string::npos);

    /* Verify compiled output directly against real pure-std Rust lht_vb_bundle_parse! */
    lht_vb_bundle_t *compiled = nullptr;
    char err_buf[256] = {};
    ASSERT_EQ(lht_vb_bundle_parse(reinterpret_cast<const uint8_t *>(body.data()), body.size(),
                                  &compiled, err_buf, sizeof(err_buf)),
              LHT_RS_OK)
        << err_buf;
    EXPECT_EQ(lht_vb_bundle_has_material(compiled), 1);
    lht_vb_bundle_free(compiled);

    /* Poisoned feed containing RFC 1918 10.0.0.0/8 MUST fail and keep previous out_conf intact! */
    write_file_mode(feed_dir / "bingbot.json", "{\"prefixes\":[{\"ipv4Prefix\":\"10.0.0.0/8\"}]}",
                    0644);
    EXPECT_NE(run_updater(), 0);

    std::ifstream ifs2(out_conf);
    std::string body2((std::istreambuf_iterator<char>(ifs2)), std::istreambuf_iterator<char>());
    EXPECT_EQ(body, body2);

    /* Overly broad /4 IPv4 feed MUST ALSO fail */
    write_file_mode(feed_dir / "bingbot.json", "{\"prefixes\":[{\"ipv4Prefix\":\"32.0.0.0/4\"}]}",
                    0644);
    EXPECT_NE(run_updater(), 0);

    /* Mixed supernets overlapping RFC 1918 / link-local / CGNAT / doc IPv6 MUST fail! */
    for (const char *mixed : {"172.0.0.0/8", "169.0.0.0/8", "100.0.0.0/8", "192.0.0.0/8"}) {
        write_file_mode(feed_dir / "bingbot.json",
                        std::string("{\"prefixes\":[{\"ipv4Prefix\":\"") + mixed + "\"}]}", 0644);
        EXPECT_NE(run_updater(), 0) << "expected rejection for mixed supernet " << mixed;
    }
    write_file_mode(feed_dir / "bingbot.json",
                    "{\"prefixes\":[{\"ipv6Prefix\":\"2001:db8::/24\"}]}", 0644);
    EXPECT_NE(run_updater(), 0);
}

TEST_F(VerifiedBotTest, CodexRegressionsReplayBoundaryCacheVaryXfpExpiredBundleAndNativeShm)
{
    /* 1. Exact inclusive boundary now == expires + skew MUST still block replay,
     *    and non-native SHM when host-wide replay is required MUST fail closed 500! */
    write_ht("rep_edge/.htaccess", "VerifiedBot On\n"
                                   "VerifiedBotNonceReplay On\n"
                                   "AIPolicyVerify spoof-deny\n");
    ASSERT_EQ(setenv("LITEHTTPD_BOT_CLOCK_SKEW_SEC", "30", 1), 0);
    const int64_t now = static_cast<int64_t>(time(nullptr));
    /* expires = now - 30 -> now == expires + skew (exact last valid second!) */
    auto edge_sig = sign_rfc9421(seed1_, "sig1", kid1_,
                                 {{"@method", "GET"},
                                  {"@target-uri", "http://example.com/edge"},
                                  {"\"signature-agent\"", "\"https://openai.com/gptbot\""}},
                                 now - 90, now - 30, "edge-nonce-1");
    {
        MockSession s1;
        s1.set_doc_root((root_ / "rep_edge").string());
        s1.set_request_uri("/edge");
        s1.set_org_uri("/edge");
        s1.set_client_ip("198.51.100.10");
        s1.add_request_header("Host", "example.com");
        s1.add_request_header("User-Agent", "GPTBot/1.2");
        s1.add_request_header("Signature-Agent", "\"https://openai.com/gptbot\"");
        s1.add_request_header("Signature-Input", edge_sig.sig_input);
        s1.add_request_header("Signature", edge_sig.sig);
        ASSERT_EQ(call_hook(begin_cb_, s1), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s1), LSI_OK);
        EXPECT_EQ(s1.get_status_code(), 200);
        call_hook(end_cb_, s1);

        /* Replay within the exact same boundary second -> MUST be rejected (403)! */
        MockSession s2;
        s2.set_doc_root((root_ / "rep_edge").string());
        s2.set_request_uri("/edge");
        s2.set_org_uri("/edge");
        s2.set_client_ip("198.51.100.10");
        s2.add_request_header("Host", "example.com");
        s2.add_request_header("User-Agent", "GPTBot/1.2");
        s2.add_request_header("Signature-Agent", "\"https://openai.com/gptbot\"");
        s2.add_request_header("Signature-Input", edge_sig.sig_input);
        s2.add_request_header("Signature", edge_sig.sig);
        ASSERT_EQ(call_hook(begin_cb_, s2), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s2), LSI_DENY);
        EXPECT_EQ(s2.get_status_code(), 403);
        call_hook(end_cb_, s2);
    }

    /* Require cross-worker native SHM when unavailable -> fail-closed HTTP 500 */
    shm_set_force_require_native_for_test(1);
    {
        auto sig2 = sign_rfc9421(seed1_, "sig1", kid1_,
                                 {{"@method", "GET"},
                                  {"@target-uri", "http://example.com/edge"},
                                  {"\"signature-agent\"", "\"https://openai.com/gptbot\""}},
                                 now - 5, now + 60, "edge-nonce-native-req");
        MockSession s;
        s.set_doc_root((root_ / "rep_edge").string());
        s.set_request_uri("/edge");
        s.set_org_uri("/edge");
        s.set_client_ip("198.51.100.10");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "GPTBot/1.2");
        s.add_request_header("Signature-Agent", "\"https://openai.com/gptbot\"");
        s.add_request_header("Signature-Input", sig2.sig_input);
        s.add_request_header("Signature", sig2.sig);
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 500);
        call_hook(end_cb_, s);
    }

    /* Also verify unavailable SHM withholds -35 clearance cookie discount */
    write_ht("shm_down/.htaccess", "VerifiedBot On\nBotChallengeDifficulty 16\n");
    {
        char cookie_val[256] = {};
        ASSERT_GT(bc_mint_cookie_scoped("198.51.100.201", "example.com", 16, 3600, cookie_val,
                                        sizeof(cookie_val)),
                  0);
        MockSession s;
        s.set_doc_root((root_ / "shm_down").string());
        s.set_request_uri("/x");
        s.set_client_ip("198.51.100.201");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Mozilla/5.0 (Linux)");
        s.add_request_header("Cookie", std::string(BC_COOKIE_NAME) + "=" + cookie_val);
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_env_var("BOT_SCORE_REASONS").find("challenge_cleared"), std::string::npos);
        EXPECT_EQ(s.get_env_var("BOT_SCORE"), "15");
        call_hook(end_cb_, s);
    }
    shm_set_force_require_native_for_test(0);

    /* 2. Header unset/set Vary + ExpiresDefault + CacheEnable MUST NOT strip Vary or make public */
    write_ht("cache_lock/.htaccess", "VerifiedBot On\n"
                                     "Header unset Vary\n"
                                     "Header set Vary Accept-Encoding\n"
                                     "Header set Cache-Control \"public, max-age=3600\"\n"
                                     "ExpiresActive On\n"
                                     "ExpiresDefault \"access plus 1 day\"\n"
                                     "CacheEnable public /\n");
    {
        MockSession s;
        s.set_doc_root((root_ / "cache_lock").string());
        s.set_request_uri("/doc.html");
        s.set_client_ip("66.249.66.1");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Googlebot/2.1");
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(resp_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_response_header("Cache-Control"), "private, no-store");
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s.get_response_header("Vary"),
                  "Accept-Encoding, User-Agent, Signature, Signature-Input");
        call_hook(end_cb_, s);
    }

    /* 3. Trusted proxy over TLS (HTTPS=on) sending X-Forwarded-Proto: http uses external http,
     *    while conflicting/comma X-Forwarded-Proto fails closed HTTP 500! */
    ASSERT_EQ(setenv("LITEHTTPD_TRUSTED_PROXIES", "10.0.0.0/8", 1), 0);
    write_ht("xfp/.htaccess", "VerifiedBot On\n");
    {
        auto http_sig = sign_rfc9421(seed1_, "sig1", kid1_,
                                     {{"@method", "GET"},
                                      {"@target-uri", "http://example.com/ext"},
                                      {"\"signature-agent\"", "\"https://openai.com/gptbot\""}},
                                     now - 5, now + 60, "xfp-http-1");
        MockSession s;
        s.set_doc_root((root_ / "xfp").string());
        s.set_request_uri("/ext");
        s.set_org_uri("/ext");
        s.set_client_ip("10.2.3.4");
        s.add_env_var("HTTPS", "on"); /* Backend proxy->OLS link is TLS */
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "GPTBot/1.2");
        s.add_request_header("X-Forwarded-For", "198.51.100.77");
        s.add_request_header("X-Forwarded-Proto", "http"); /* External client link is HTTP! */
        s.add_request_header("Signature-Agent", "\"https://openai.com/gptbot\"");
        s.add_request_header("Signature-Input", http_sig.sig_input);
        s.add_request_header("Signature", http_sig.sig);
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_status_code(), 200);
        EXPECT_EQ(s.get_env_var("VERIFIED_BOT"), "gptbot");
        call_hook(end_cb_, s);

        /* Conflicting X-Forwarded-Proto headers -> fail-closed HTTP 500 */
        MockSession bad_xfp;
        bad_xfp.set_doc_root((root_ / "xfp").string());
        bad_xfp.set_request_uri("/ext");
        bad_xfp.set_org_uri("/ext");
        bad_xfp.set_client_ip("10.2.3.4");
        bad_xfp.add_request_header("Host", "example.com");
        bad_xfp.add_request_header("User-Agent", "Googlebot/2.1");
        bad_xfp.append_request_header("X-Forwarded-Proto", "http");
        bad_xfp.append_request_header("X-Forwarded-Proto", "https");
        ASSERT_EQ(call_hook(begin_cb_, bad_xfp), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, bad_xfp), LSI_DENY);
        EXPECT_EQ(bad_xfp.get_status_code(), 500);
        call_hook(end_cb_, bad_xfp);
    }

    /* 4. Expired-only trust bundle (0 CIDRs, all keys expired) under AIPolicyVerify -> HTTP 500 */
    fs::path exp_bundle = etc_ / "expired-only.conf";
    write_file_mode(exp_bundle,
                    "bot gptbot category=ai-train ua=\"GPTBot\"\n"
                    "key kexp bot=gptbot alg=ed25519 pub=" +
                        b64_encode(pk1_, 32) + " expires=1000\n",
                    0644);
    ASSERT_EQ(setenv("LITEHTTPD_VERIFIED_BOTS_FILE", exp_bundle.c_str(), 1), 0);
    verified_bot_reset_cache_for_test();
    write_ht("exp_b/.htaccess", "AIPolicyVerify spoof-deny\n");
    {
        for (int attempt = 0; attempt < 2; attempt++) {
            MockSession s;
            s.set_doc_root((root_ / "exp_b").string());
            s.set_request_uri("/x");
            s.set_client_ip("198.51.100.9");
            s.add_request_header("Host", "example.com");
            s.add_request_header("User-Agent", "GPTBot/1.2");
            ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
            ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
            EXPECT_EQ(s.get_status_code(), 500);
            call_hook(end_cb_, s);
        }
    }

    /* 5. Oversized User-Agent (> 8 KiB) starting or ending with GPTBot MUST still be caught as
     *    spoofed (403 spoofed_bot_denied) and NEVER bypass spoof detection! */
    ASSERT_EQ(setenv("LITEHTTPD_VERIFIED_BOTS_FILE", bundle_path_.c_str(), 1), 0);
    verified_bot_reset_cache_for_test();
    write_ht("big_ua/.htaccess", "AIPolicy ai-train=allow\nAIPolicyVerify spoof-deny\n");
    for (const std::string &huge_ua : {
             std::string("Mozilla/5.0 (compatible; GPTBot/1.2) ") + std::string(9000, 'A'),
             std::string(9000, 'A') + " GPTBot/1.2",
         }) {
        MockSession s;
        s.set_doc_root((root_ / "big_ua").string());
        s.set_request_uri("/x");
        s.set_client_ip("20.171.206.10"); /* Even from official GPTBot CIDR IP! */
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", huge_ua);
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        EXPECT_NE(s.get_resp_body().find("\"error\":\"spoofed_bot_denied\""), std::string::npos);
        call_hook(end_cb_, s);
    }

    /* 6. Native SHM slot read failures (truncated val_len, NULL off2ptr, corrupted magic)
     *    MUST return -1 from shm_lookup_record (not 0), withholding clearance discount! */
    {
        static int fake_mode = 0;
        static brute_force_record_t fake_slot = {};
        ols_native_api_t fake_api = {};
        fake_api.shm_opengpool = [](const char *, size_t) -> ls_shmpool_t {
            return reinterpret_cast<ls_shmpool_t>(0x1);
        };
        fake_api.shmhash_open = [](ls_shmpool_t, const char *, size_t, void *,
                                   void *) -> ls_shmhash_t {
            return reinterpret_cast<ls_shmhash_t>(0x2);
        };
        fake_api.shmhash_lock = [](ls_shmhash_t) -> int { return 0; };
        fake_api.shmhash_unlock = [](ls_shmhash_t) -> int { return 0; };
        fake_api.shmhash_get = [](ls_shmhash_t, const void *, int, int *val_len,
                                  int *flags) -> ls_shmoff_t {
            if (flags)
                *flags = 0;
            if (fake_mode == 0)
                return 0; /* genuinely unallocated */
            if (fake_mode == 1) {
                *val_len = 8; /* truncated value size */
                return 64;
            }
            *val_len = static_cast<int>(sizeof(brute_force_record_t));
            return 64;
        };
        fake_api.shmhash_find = [](ls_shmhash_t, const void *, int, int *val_len) -> ls_shmoff_t {
            if (fake_mode == 0)
                return 0;
            if (fake_mode == 1) {
                *val_len = 8;
                return 64;
            }
            *val_len = static_cast<int>(sizeof(brute_force_record_t));
            return 64;
        };
        fake_api.shmhash_off2ptr = [](ls_shmhash_t, ls_shmoff_t) -> void * {
            if (fake_mode == 2)
                return nullptr; /* mapping failure */
            return &fake_slot;
        };

        ols_native_api_set_for_test(&fake_api);
        ASSERT_EQ(shm_init(nullptr, 64), 0);
        ASSERT_EQ(shm_is_native(), 1);

        brute_force_record_t out = {};
        fake_mode = 0; /* unallocated -> absent (0) */
        EXPECT_EQ(shm_lookup_record("198.51.100.201", &out), 0);

        fake_mode = 1; /* truncated val_len -> error (-1) */
        EXPECT_EQ(shm_lookup_record("198.51.100.201", &out), -1);

        fake_mode = 2; /* off2ptr NULL -> error (-1) */
        EXPECT_EQ(shm_lookup_record("198.51.100.201", &out), -1);

        fake_mode = 3; /* corrupted non-zero magic -> error (-1) */
        std::memset(&fake_slot, 0, sizeof(fake_slot));
        fake_slot.magic = 0xDEADBEEFu;
        EXPECT_EQ(shm_lookup_record("198.51.100.201", &out), -1);

        ols_native_api_set_for_test(nullptr);
        ASSERT_EQ(shm_init(nullptr, 128), 0);
        ASSERT_EQ(shm_is_native(), 0);
    }

    /* 7. OLS useClientIpInHeader ("Trusted IP Only") PROXY_REMOTE_ADDR defense-in-depth:
     *    OLS overwrote get_client_ip() with attacker's leftmost XFF hop (66.249.66.1) while
     *    storing real TCP peer (10.1.2.3) in PROXY_REMOTE_ADDR. LiteHTTPD MUST recover
     *    PROXY_REMOTE_ADDR and peel XFF right-to-left to 203.0.113.55 -> 403 spoofed_bot_denied! */
    ASSERT_EQ(setenv("LITEHTTPD_TRUSTED_PROXIES", "10.0.0.0/8", 1), 0);
    write_ht("proxy_rewritten/.htaccess", "SetEnv PROXY_REMOTE_ADDR 66.249.66.1\n"
                                          "AIPolicy search=allow\n"
                                          "AIPolicyVerify spoof-deny\n");
    {
        MockSession s;
        s.set_doc_root((root_ / "proxy_rewritten").string());
        s.set_request_uri("/index.html");
        s.set_client_ip("66.249.66.1");                 /* Overwritten by OLS from leftmost XFF! */
        s.add_env_var("PROXY_REMOTE_ADDR", "10.1.2.3"); /* Original TCP peer saved by OLS */
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Googlebot/2.1");
        s.add_request_header("X-Forwarded-For", "66.249.66.1, 203.0.113.55");
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        EXPECT_NE(s.get_resp_body().find("\"error\":\"spoofed_bot_denied\""), std::string::npos);
        EXPECT_EQ(s.get_env_var("PROXY_REMOTE_ADDR"), "10.1.2.3"); /* SetEnv blocked too! */
        call_hook(end_cb_, s);
    }
}

TEST_F(VerifiedBotTest, Phase2RealWorldRegressionsAndSiblingAudit)
{
    /* 1. Subdirectory RewriteOptions Inherit + implicit perdir_prefix + [T=image/webp]
     *    vs child default replace (Combo A Converter for Media + Magento pub/static) */
    write_ht(".htaccess", "RewriteEngine On\n"
                          "RewriteBase /\n"
                          "RewriteCond %{REQUEST_FILENAME} !-f\n"
                          "RewriteCond %{REQUEST_FILENAME} !-d\n"
                          "RewriteRule . /index.php [L]\n");
    write_ht("index.php", "<?php // front\n");
    write_ht(
        "wp-content/.htaccess",
        "RewriteEngine On\n"
        "RewriteOptions Inherit\n"
        "RewriteCond %{HTTP_ACCEPT} image/webp\n"
        "RewriteCond %{DOCUMENT_ROOT}/wp-content/uploads-webpc/$1.jpg.webp -f\n"
        "RewriteRule ^(.+)\\.jpg$ /wp-content/uploads-webpc/$1.jpg.webp [NC,T=image/webp,L]\n");
    write_ht("wp-content/uploads/2026/banner.jpg", "jpeg");
    write_ht("wp-content/uploads-webpc/uploads/2026/banner.jpg.webp", "webp");
    write_ht("wp-content/uploads-webpc/.htaccess", "Header set Vary Accept\n");

    /* 1a. Accept: image/webp hits child rule ($1 = uploads/2026/banner, NOT
     * wp-content/uploads/...), sets Content-Type: image/webp, and re-walks
     * wp-content/uploads-webpc/.htaccess for Vary */
    {
        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/wp-content/uploads/2026/banner.jpg");
        s.add_request_header("Host", "wp.lab.internal");
        s.add_request_header("Accept", "image/webp,*/*");
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_internal_uri(), "/wp-content/uploads-webpc/uploads/2026/banner.jpg.webp");
        EXPECT_EQ(s.get_response_header("Content-Type"), "image/webp");
        ASSERT_EQ(call_hook(resp_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_response_header("Vary"), "Accept");
        call_hook(end_cb_, s);
    }

    /* 1b. Non-existent URL under /wp-content/ falls through via RewriteOptions Inherit to parent
     * /index.php */
    {
        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/wp-content/missing-page");
        s.add_request_header("Host", "wp.lab.internal");
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_internal_uri(), "/index.php");
        call_hook(end_cb_, s);
    }

    /* 1c. Child WITHOUT RewriteOptions Inherit replaces parent catch-all rule (Magento pub/static)
     */
    write_ht("pub_static/.htaccess", "RewriteEngine On\n"
                                     "RewriteRule ^version.+?/(.+)$ $1 [L]\n");
    write_ht("pub_static/app.js", "console.log(1);");
    {
        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/pub_static/version123/app.js");
        s.add_request_header("Host", "wp.lab.internal");
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_internal_uri(), "/pub_static/app.js");
        call_hook(end_cb_, s);
    }

    /* 2. Internal RewriteRule into cache subdir applies ForceType + AddEncoding + Header,
     *    while internal RewriteRule into Require-denied subdir fails closed with 403 */
    write_ht(".htaccess",
             "RewriteEngine On\n"
             "RewriteRule ^hello-world/?$ /wp-content/cache/supercache/index-https.html.gz [L]\n"
             "RewriteRule ^secret-hop/?$ /private-vault/data.txt [L]\n");
    write_ht("wp-content/cache/supercache/.htaccess", "ForceType text/html\n"
                                                      "AddEncoding gzip .gz\n"
                                                      "Header set X-Super-Cache HIT\n");
    write_ht("wp-content/cache/supercache/index-https.html.gz", "gz");
    write_ht("private-vault/.htaccess", "Require all denied\n");
    write_ht("private-vault/data.txt", "secret");

    {
        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/hello-world/");
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(resp_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_response_header("Content-Type"), "text/html");
        EXPECT_EQ(s.get_response_header("Content-Encoding"), "gzip");
        EXPECT_EQ(s.get_response_header("X-Super-Cache"), "HIT");
        call_hook(end_cb_, s);
    }
    {
        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri("/secret-hop/");
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        EXPECT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        call_hook(end_cb_, s);
    }

    /* 3. Directory-request trailing-slash PHP index execution blocked in Drupal files & WP uploads
     */
    write_ht("sites/default/files/.htaccess",
             "SetHandler Drupal_Security_Do_Not_Remove_See_SA_2006_006\n"
             "<IfModule mod_php.c>\n"
             "  php_flag engine 0\n"
             "</IfModule>\n");
    write_ht("sites/default/files/index.php", "<?php echo 'pwn';\n");
    write_ht("wp-content/uploads/index.php", "<?php echo 'pwn';\n");

    for (const char *u :
         {"/sites/default/files/", "/sites/default/files", "/wp-content/uploads/"}) {
        MockSession s;
        s.set_doc_root(root_.string());
        s.set_request_uri(u);
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        EXPECT_EQ(call_hook(uri_cb_, s), LSI_DENY) << u;
        EXPECT_EQ(s.get_status_code(), 403) << u;
        call_hook(end_cb_, s);
    }

    /* 4. Single-quoted containers & CacheEnable precedence vs upstream no-cache & Header set */
    write_ht("sq/.htaccess", "<Files '.user.ini'>\n"
                             "  Require all denied\n"
                             "</Files>\n"
                             "<IfModule 'mod_headers.c'>\n"
                             "  Header set X-SQ 'hello world'\n"
                             "</IfModule>\n"
                             "CacheEnable public /\n"
                             "<Files 'override.html'>\n"
                             "  Header set X-LiteSpeed-Cache-Control 'private,max-age=30'\n"
                             "</Files>\n");
    write_ht("sq/.user.ini", "auto_prepend_file=waf.php\n");
    write_ht("sq/cart.php", "<?php\n");
    write_ht("sq/override.html", "ok\n");

    {
        MockSession s;
        s.set_doc_root((root_ / "sq").string());
        s.set_request_uri("/.user.ini");
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        EXPECT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        call_hook(end_cb_, s);
    }
    {
        /* Upstream WooCommerce cart emitted X-LiteSpeed-Cache-Control: no-cache -> MUST NOT become
         * public */
        MockSession s;
        s.set_doc_root((root_ / "sq").string());
        s.set_request_uri("/cart.php");
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        s.add_response_header("X-LiteSpeed-Cache-Control", "no-cache");
        ASSERT_EQ(call_hook(resp_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s.get_response_header("X-SQ"), "hello world");
        call_hook(end_cb_, s);
    }
    {
        /* Explicit Header set X-LiteSpeed-Cache-Control in <Files> wins over CacheEnable public */
        MockSession s;
        s.set_doc_root((root_ / "sq").string());
        s.set_request_uri("/override.html");
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(resp_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "private,max-age=30");
        call_hook(end_cb_, s);
    }

    /* 5. Codex review regressions:
     *    (a) php_flag engine off is NOT cleared by later PHP SetHandler
     *    (b) same-directory internal rewrite re-checks URI-dependent Require expr / <If>
     *    (c) permitted in-docroot directory symlink preserves relative RewriteRule matching */
    write_ht("codex_reg/.htaccess", "php_flag engine off\n"
                                    "SetHandler application/x-httpd-php\n"
                                    "RewriteEngine On\n"
                                    "RewriteRule ^public-alias$ /internal-secret.txt [L]\n"
                                    "<If \"%{REQUEST_URI} == '/internal-secret.txt'\">\n"
                                    "  Require all denied\n"
                                    "</If>\n");
    write_ht("codex_reg/shell.php", "<?php echo 1;\n");
    write_ht("codex_reg/internal-secret.txt", "secret\n");
    write_ht("codex_reg/realdir/.htaccess", "RewriteEngine On\n"
                                            "RewriteRule ^old\\.html$ new.html [L]\n");
    write_ht("codex_reg/realdir/new.html", "ok\n");
    std::filesystem::create_directory_symlink("realdir", root_ / "codex_reg" / "symdir");

    {
        MockSession s;
        s.set_doc_root((root_ / "codex_reg").string());
        s.set_request_uri("/shell.php");
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        EXPECT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        call_hook(end_cb_, s);
    }
    {
        MockSession s;
        s.set_doc_root((root_ / "codex_reg").string());
        s.set_request_uri("/public-alias");
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        EXPECT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        call_hook(end_cb_, s);
    }
    {
        MockSession s;
        s.set_doc_root((root_ / "codex_reg").string());
        s.set_request_uri("/symdir/old.html");
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_internal_uri(), "/symdir/new.html");
        call_hook(end_cb_, s);
    }
}
