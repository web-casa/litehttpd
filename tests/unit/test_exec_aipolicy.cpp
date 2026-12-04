/**
 * test_exec_aipolicy.cpp — Comprehensive unit & full-hook tests for v2.11.0
 * per-directory AIPolicy (Content-Signal, RSL Link, 402/403 JSON, two-phase
 * env export, ErrorDocument immunity, Vary: User-Agent merge, and isolated
 * 3-state BotChallenge handoff).
 */
#include <gtest/gtest.h>
#include "mock_lsiapi.h"

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

extern "C" {
#include "htaccess_cache.h"
#include "htaccess_directive.h"
#include "htaccess_dirwalker.h"
#include "htaccess_exec_aipolicy.h"
#include "htaccess_exec_botchallenge.h"
#include "htaccess_metrics.h"
#include "htaccess_parser.h"
#include "htaccess_printer.h"
#include "htaccess_regex.h"
#include "htaccess_shm.h"
extern lsi_module_t MNAME;
int mod_htaccess_cleanup(lsi_module_t *module);
}

namespace fs = std::filesystem;

namespace {

class AiPolicyTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        htaccess_cache_destroy();
        shm_destroy();
        htre_thread_cleanup();
        unsetenv("LITEHTTPD_POLICY_SIGNING");
        unsetenv("LITEHTTPD_ON_POLICY_ERROR");
        unsetenv("LITEHTTPD_POLICY_PUBKEY_FILE");
        unsetenv("LITEHTTPD_POLICY_MANIFEST_FILE");

        char tmpl[] = "/tmp/lht_aipolicy_XXXXXX";
        char *d = mkdtemp(tmpl);
        ASSERT_NE(d, nullptr);
        root_ = d;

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
        htaccess_cache_destroy();
        shm_destroy();
        htre_thread_cleanup();
        if (!root_.empty()) {
            std::error_code ec;
            fs::remove_all(root_, ec);
        }
    }

    void write_ht(const std::string &rel, const std::string &content)
    {
        fs::path p = fs::path(root_) / rel;
        fs::create_directories(p.parent_path());
        std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(ofs.is_open());
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        ofs.close();
        ASSERT_EQ(chmod(p.c_str(), 0644), 0);
    }

    int call_hook(lsi_callback_pf cb, MockSession &s)
    {
        lsi_param_t p = {};
        p.session = s.handle();
        return cb(&p);
    }

    std::string root_;
    lsi_callback_pf begin_cb_ = nullptr;
    lsi_callback_pf uri_cb_ = nullptr;
    lsi_callback_pf resp_cb_ = nullptr;
    lsi_callback_pf end_cb_ = nullptr;
};

} // namespace

TEST_F(AiPolicyTest, ParsePrintRoundtripAndTopLevelContainerGuard)
{
    const char *valid = "<IfModule mod_aipolicy.c>\n"
                        "AIPolicy search=allow ai-train=payment ai-input=challenge\n"
                        "AIPolicySignal On\n"
                        "AIPolicyLicense /licenses/rsl.xml\n"
                        "AIPolicyExempt ^PartnerBot/1\\.0\n"
                        "AIPolicyBot ai-train ResearchSpider\n"
                        "</IfModule>\n";
    htaccess_directive_t *dirs = nullptr;
    htaccess_parse_diag_t diag = {};
    ASSERT_EQ(htaccess_parse_ex(valid, strlen(valid), "test/.htaccess", &dirs, &diag),
              HTACCESS_PARSE_OK);
    EXPECT_EQ(diag.hard_errors, 0);
    ASSERT_NE(dirs, nullptr);

    char *printed = htaccess_print(dirs);
    ASSERT_NE(printed, nullptr);
    htaccess_directive_t *reparsed = nullptr;
    ASSERT_EQ(htaccess_parse_ex(printed, strlen(printed), "reparse", &reparsed, &diag),
              HTACCESS_PARSE_OK);
    EXPECT_EQ(diag.hard_errors, 0);

    free(printed);
    htaccess_directives_free(dirs);
    htaccess_directives_free(reparsed);

    /* Runtime containers (<If>, <Files>, <Limit>) MUST reject AIPolicy* with hard syntax error */
    const char *bad_cases[] = {
        "<If \"%{REQUEST_URI} =~ m#^/api#\">\n  AIPolicy ai-train=deny\n</If>\n",
        "<Files secret.html>\n  AIPolicySignal On\n</Files>\n",
        "<Limit GET>\n  AIPolicyLicense /rsl.xml\n</Limit>\n",
        "AIPolicyLicense //evil.example/rsl.xml\n",
        "AIPolicyLicense javascript:alert(1)\n",
        "AIPolicyLicense /../etc/passwd\n",
        "AIPolicy unknown=allow\n",
        "AIPolicy search=invalid\n",
    };
    for (const char *bad : bad_cases) {
        htaccess_directive_t *bdirs = nullptr;
        htaccess_parse_diag_t bdiag = {};
        int prc = htaccess_parse_ex(bad, strlen(bad), "bad/.htaccess", &bdirs, &bdiag);
        EXPECT_EQ(prc, HTACCESS_PARSE_ERR_SYNTAX) << "expected syntax error for: " << bad;
        EXPECT_GE(bdiag.hard_errors, 1) << "for: " << bad;
        htaccess_directives_free(bdirs);
    }
}

TEST_F(AiPolicyTest, TriStateSignalLosslessRslLinkAndVaryMerge)
{
    /* Only ai-train=deny is configured -> Content-Signal MUST be 'ai-train=no' ONLY
     * (never fabricating 'search=yes' or 'ai-input=yes'!). */
    write_ht(".htaccess", "AIPolicy ai-train=deny\n"
                          "AIPolicySignal On\n"
                          "AIPolicyLicense https://example.com/licenses/rsl.xml\n");

    MockSession s;
    s.set_doc_root(root_);
    s.set_request_uri("/article.html");
    s.set_client_ip("203.0.113.10");
    s.add_request_header("Host", "example.com");
    s.add_request_header("User-Agent", "Mozilla/5.0 (X11; Linux x86_64)");
    /* Pre-existing preload Link & Vary: Accept-Encoding from upstream/PHP */
    s.add_response_header("Link", "</app.css>; rel=\"preload\"; as=\"style\"");
    s.add_response_header("Vary", "Accept-Encoding");

    ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
    ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
    ASSERT_EQ(call_hook(resp_cb_, s), LSI_OK);

    EXPECT_EQ(s.get_status_code(), 200);
    EXPECT_EQ(s.get_response_header("Content-Signal"), "ai-train=no");

    /* Existing preload Link preserved AND RSL Link appended without duplication */
    std::string link = s.get_response_header("Link");
    EXPECT_NE(link.find("</app.css>; rel=\"preload\"; as=\"style\""), std::string::npos);
    EXPECT_NE(link.find("<https://example.com/licenses/rsl.xml>; rel=\"license\"; "
                        "type=\"application/rsl+xml\""),
              std::string::npos);

    /* Vary merged cleanly */
    EXPECT_EQ(s.get_response_header("Vary"), "Accept-Encoding, User-Agent");

    call_hook(end_cb_, s);
}

TEST_F(AiPolicyTest, Stage1EnvVarsDriveIfAndRequireExprAnd402IsImmuneToErrorDocument)
{
    write_ht(".htaccess", "ErrorDocument 402 /402-pretty.html\n"
                          "ErrorDocument 403 /403-pretty.html\n"
                          "AIPolicy search=allow ai-train=payment ai-input=deny\n"
                          "AIPolicySignal On\n"
                          "AIPolicyLicense /licenses/rsl.xml\n"
                          "<If \"%{ENV:AI_BOT_CATEGORY} == 'search'\">\n"
                          "  Header always set X-Search-Verified 1\n"
                          "</If>\n");
    write_ht("open/.htaccess", "AIPolicy Off\n");

    /* 1. Googlebot -> search=allow -> 200 + X-Search-Verified: 1 from <If> */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/news");
        s.set_client_ip("66.249.66.1");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(resp_cb_, s), LSI_OK);

        EXPECT_EQ(s.get_status_code(), 200);
        EXPECT_EQ(s.get_env_var("AI_BOT_CATEGORY"), "search");
        EXPECT_EQ(s.get_env_var("AI_BOT_NAME"), "Googlebot");
        EXPECT_EQ(s.get_env_var("AI_POLICY_ACTION"), "allow");
        EXPECT_EQ(s.get_response_header("X-Search-Verified"), "1");
        EXPECT_EQ(s.get_response_header("Content-Signal"), "search=yes, ai-train=no, ai-input=no");
        call_hook(end_cb_, s);
    }

    /* 2. GPTBot -> ai-train=payment -> HTTP 402 + JSON + RSL Link + ErrorDocument 402 immunity! */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/news");
        s.set_client_ip("203.0.113.55");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Mozilla/5.0 (compatible; GPTBot/1.2)");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        /* Simulate OLS subrequest / send_resp_header after LSI_DENY */
        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(resp_cb_, s), LSI_OK);

        EXPECT_EQ(s.get_status_code(), 402);
        EXPECT_EQ(s.get_internal_uri(), "") << "ErrorDocument 402 must NOT hijack AIPolicy 402";
        EXPECT_NE(s.get_resp_body().find("\"error\":\"payment_required\""), std::string::npos);
        EXPECT_NE(s.get_resp_body().find("\"bot\":\"GPTBot\""), std::string::npos);
        EXPECT_NE(s.get_resp_body().find("\"license\":\"/licenses/rsl.xml\""), std::string::npos);
        EXPECT_NE(s.get_response_header("Link").find("rel=\"license\""), std::string::npos);
        EXPECT_EQ(s.get_response_header("Cache-Control"), "private, no-store");
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s.get_response_header("Vary"), "User-Agent");
        call_hook(end_cb_, s);
    }

    /* 3. Child directory /open with 'AIPolicy Off' overrides parent -> GPTBot gets 200 */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/open/doc.html");
        s.set_client_ip("203.0.113.55");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Mozilla/5.0 (compatible; GPTBot/1.2)");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_status_code(), 200);
        call_hook(end_cb_, s);
    }
}

TEST_F(AiPolicyTest, ChallengeThreeStateIsolationExemptAndCustomBot)
{
    /* Subdir 1: BotChallenge unset -> auto-arms builtin PoW even with no BotChallenge directive */
    write_ht("auto/.htaccess", "AIPolicy ai-input=challenge\n"
                               "AIPolicyExempt ^TrustedPartner/\n"
                               "AIPolicyBot ai-input CustomRagBot\n");

    /* Subdir 2: BotChallenge On with restrictive BotChallengeIf + BotChallengeExempt + RobotList
     * -> AIPolicy challenge MUST bypass all three and still challenge Claude-User! */
    write_ht("isolated/.htaccess", "AIPolicy ai-input=challenge\n"
                                   "BotChallenge On\n"
                                   "BotChallengeIf \"%{REQUEST_METHOD} == 'DELETE'\"\n"
                                   "BotChallengeExempt .*\n"
                                   "BotChallengeRobotList .*\n");

    /* Subdir 3: Explicit BotChallenge Off -> MUST fail closed with HTTP 403 */
    write_ht("off/.htaccess", "ErrorDocument 403 /custom403.html\n"
                              "AIPolicy ai-input=challenge\n"
                              "BotChallenge Off\n");

    /* 1a. CustomRagBot on /auto -> auto-armed PoW challenge (HTTP 200 challenge HTML + LSI_DENY) */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/auto/data");
        s.set_client_ip("198.51.100.7");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "CustomRagBot/2.0");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 200);
        EXPECT_NE(s.get_resp_body().find("__lhc="), std::string::npos);
        EXPECT_EQ(s.get_response_header("Cache-Control"), "private, no-store");
        EXPECT_EQ(s.get_response_header("Vary"), "User-Agent");
        call_hook(end_cb_, s);
    }

    /* 1b. Exempt UA matching AIPolicyExempt -> allowed 200 with AI_POLICY_ACTION=exempt */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/auto/data");
        s.set_client_ip("198.51.100.8");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "TrustedPartner/1.0 CustomRagBot/2.0");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_status_code(), 200);
        EXPECT_EQ(s.get_env_var("AI_POLICY_ACTION"), "exempt");
        call_hook(end_cb_, s);
    }

    /* 2. Claude-User on /isolated -> bypasses BotChallengeIf/Exempt/RobotList -> 200 PoW HTML */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/isolated/page");
        s.set_client_ip("198.51.100.9");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Mozilla/5.0 Claude-User/1.0");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 200);
        EXPECT_NE(s.get_resp_body().find("__lhc="), std::string::npos);
        call_hook(end_cb_, s);
    }

    /* 3. PerplexityBot on /off -> explicit BotChallenge Off -> fail-closed 403 (immune to
     * ErrorDocument) */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/off/page");
        s.set_client_ip("198.51.100.10");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "PerplexityBot/1.0");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        ASSERT_EQ(call_hook(resp_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_status_code(), 403);
        EXPECT_EQ(s.get_internal_uri(), "");
        EXPECT_EQ(s.get_response_header("Cache-Control"), "private, no-store");
        call_hook(end_cb_, s);
    }
}

TEST_F(AiPolicyTest, HighRuleCountPreservesLastWinsAndCapOverflowFailsClosed)
{
    /* 1. 150 parent AIPolicyBot rules + child override (>128 rules): child last-wins MUST hold */
    std::string parent_ht = "AIPolicy search=allow ai-train=deny\n";
    for (int i = 0; i < 150; i++) {
        parent_ht += "AIPolicyBot search DummyBot" + std::to_string(i) + "\n";
    }
    parent_ht += "AIPolicyBot search TargetBot\n";
    write_ht(".htaccess", parent_ht);
    write_ht("strict/.htaccess", "AIPolicyBot ai-train TargetBot\n");

    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/strict/item.html");
        s.set_client_ip("198.51.100.21");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "TargetBot/1.0");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        call_hook(end_cb_, s);
    }

    /* 2. >1024 AIPolicyBot rules MUST fail closed (HTTP 500) rather than dropping child rules */
    std::string overflow_ht;
    for (int i = 0; i < 900; i++) {
        overflow_ht += "AIPolicyBot search OverflowBot" + std::to_string(i) + "\n";
    }
    write_ht("overflow/.htaccess", overflow_ht);

    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/overflow/item.html");
        s.set_client_ip("198.51.100.22");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "TargetBot/1.0");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 500);
        EXPECT_EQ(s.get_response_header("Cache-Control"), "private, no-store");
        call_hook(end_cb_, s);
    }

    /* 3. Response-phase invoked without completed URI_MAP context (missing rctx) MUST fail closed
     * with HTTP 500, suppress any buffered body, and block Header/ErrorDocument overrides! */
    write_ht("resp_guard/.htaccess", "ErrorDocument 500 /leak500.html\n"
                                     "AIPolicy ai-train=deny\n"
                                     "Header always set Cache-Control \"public, max-age=3600\"\n");
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/resp_guard/secret.html");
        s.set_client_ip("198.51.100.23");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "GPTBot/1.2");
        s.add_response_header("Content-Encoding", "gzip");
        lsi_session_set_resp_body(s.handle(), "PROTECTED_SECRET_BODY", 21);

        /* Deliberately skip uri_cb_ so rctx is NULL at SEND_RESP_HEADER */
        ASSERT_EQ(call_hook(resp_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_status_code(), 500);
        EXPECT_EQ(s.get_resp_body(), "") << "response-phase fail-closed MUST suppress body";
        EXPECT_EQ(s.get_response_header("Content-Length"), "0");
        EXPECT_EQ(s.get_response_header("Content-Encoding"), "");
        EXPECT_EQ(s.get_response_header("Cache-Control"), "private, no-store");
        EXPECT_EQ(s.get_internal_uri(), "");
        call_hook(end_cb_, s);
    }
}

TEST_F(AiPolicyTest, IfChainWithSetEnvReadsAiPolicyVarsAndCrossHopClearsStaleAiVars)
{
    write_ht("if_ai/.htaccess", "AIPolicy search=allow\n"
                                "<If \"%{ENV:AI_BOT_CATEGORY} == 'search'\">\n"
                                "  SetEnv AI_SEARCH_MARK 1\n"
                                "  Require all denied\n"
                                "</If>\n");
    write_ht("src_ai/.htaccess", "AIPolicy search=allow\n"
                                 "RewriteEngine On\n"
                                 "RewriteRule ^hop-deny$ /if_ai/doc.html [L]\n"
                                 "RewriteRule ^hop-plain$ /dst_plain/doc.html [L]\n");
    write_ht("dst_plain/.htaccess", "<If \"%{ENV:AI_BOT_CATEGORY} == 'search'\">\n"
                                    "  SetEnv LEAKED_AI_VAR 1\n"
                                    "  Require all denied\n"
                                    "</If>\n");

    /* 1. Direct request: <If> with SetEnv + Require all denied sees AI_BOT_CATEGORY=='search' */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/if_ai/doc.html");
        s.set_client_ip("66.249.66.1");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        call_hook(end_cb_, s);
    }

    /* 2. Cross-dir hop into /if_ai: destination <If> with SetEnv + Require all denied denies */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/src_ai/hop-deny");
        s.set_client_ip("66.249.66.1");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        call_hook(end_cb_, s);
    }

    /* 3. Cross-dir hop from AIPolicy directory into plain directory clears stale AI_BOT_* */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/src_ai/hop-plain");
        s.set_client_ip("66.249.66.1");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_OK);
        EXPECT_EQ(s.get_status_code(), 200);
        EXPECT_FALSE(s.has_env_var("AI_BOT_CATEGORY"));
        EXPECT_FALSE(s.has_env_var("AI_POLICY_ACTION"));
        EXPECT_FALSE(s.has_env_var("LEAKED_AI_VAR"));
        call_hook(end_cb_, s);
    }

    /* 4. Cross-dir hop into directory with BOTH Require all denied (403) AND AIPolicy payment (402)
     *    enforces destination ACL (403) BEFORE AIPolicy Stage 2 (matching direct URI_MAP) */
    write_ht("acl_first/.htaccess", "AIPolicy ai-train=payment\n"
                                    "Require all denied\n");
    write_ht("src_ai/.htaccess", "RewriteEngine On\n"
                                 "RewriteRule ^hop-acl-first$ /acl_first/secret.html [L]\n");
    mod_htaccess_cleanup(&MNAME);
    ASSERT_EQ(MNAME.init_pf(&MNAME), LSI_OK);
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/src_ai/hop-acl-first");
        s.set_client_ip("203.0.113.55");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", "Mozilla/5.0 (compatible; GPTBot/1.2)");

        ASSERT_EQ(call_hook(begin_cb_, s), LSI_OK);
        ASSERT_EQ(call_hook(uri_cb_, s), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        EXPECT_EQ(s.get_resp_body(), "");
        call_hook(end_cb_, s);
    }
}
