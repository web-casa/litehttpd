/**
 * test_explain.cpp - Unit + CLI integration tests for litehttpd-explain
 *
 * Covers:
 *   - Pure-C11 in-memory session contract (htaccess_explain_session.c)
 *   - Multi-directory dirwalk, shadowing, AllowOverrideList blocking
 *   - Require expr, <RequireNone>, AuthGroupFile + Require group via --auth-env
 *     & --auth-file with strict Authorization redaction
 *   - RedirectPermanent/RedirectTemp + RewriteRule internal rewrite
 *   - Header edit + php_value + Options -Indexes / DirectoryIndex
 *   - Simulated defense fidelity gating (--allow-simulated vs exit 3)
 *   - CI assertions (--expect-status/header/location/uri -> exit 0 vs 3)
 *   - litehttpd-audit explain passthrough forwarding args & exit code
 */
#include <gtest/gtest.h>

#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern "C" {
#include "htaccess_explain.h"
#include "litehttpd_rs.h"
}

#ifndef LITEHTTPD_EXPLAIN_BIN
#define LITEHTTPD_EXPLAIN_BIN "./litehttpd-explain"
#endif

namespace {

static const char *kAliceHash = "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="; /* password */
static const char *kAliceAuth = "Basic YWxpY2U6cGFzc3dvcmQ=";
static const char *kBobAuth = "Basic Ym9iOnBhc3N3b3Jk";

class TmpSite {
  public:
    TmpSite()
    {
        char tmpl[] = "/tmp/lht_explain_XXXXXX";
        char *d = mkdtemp(tmpl);
        EXPECT_NE(d, nullptr);
        root_ = d ? d : "";
    }

    ~TmpSite()
    {
        if (!root_.empty()) {
            std::string cmd = "rm -rf '" + root_ + "'";
            (void)system(cmd.c_str());
        }
    }

    const std::string &root() const
    {
        return root_;
    }

    std::string mkdir_rel(const std::string &rel) const
    {
        std::string full = root_ + "/" + rel;
        EXPECT_EQ(mkdir(full.c_str(), 0755), 0);
        return full;
    }

    std::string write_file(const std::string &rel, const std::string &content) const
    {
        std::string full = root_ + "/" + rel;
        std::ofstream f(full, std::ios::binary | std::ios::trunc);
        EXPECT_TRUE(f.is_open());
        f.write(content.data(), static_cast<std::streamsize>(content.size()));
        f.close();
        chmod(full.c_str(), 0640);
        return full;
    }

  private:
    std::string root_;
};

struct CmdResult {
    int exit_code = -1;
    std::string output;
};

static CmdResult run_cmd(const std::string &bin, const std::vector<std::string> &args,
                         const std::vector<std::pair<std::string, std::string>> &extra_env = {})
{
    int pipefd[2];
    EXPECT_EQ(pipe(pipefd), 0);

    pid_t pid = fork();
    EXPECT_GE(pid, 0);
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);

        for (const auto &kv : extra_env)
            setenv(kv.first.c_str(), kv.second.c_str(), 1);

        std::vector<char *> argv;
        argv.push_back(const_cast<char *>(bin.c_str()));
        for (const auto &a : args)
            argv.push_back(const_cast<char *>(a.c_str()));
        argv.push_back(nullptr);

        execvp(bin.c_str(), argv.data());
        _exit(127);
    }

    close(pipefd[1]);
    CmdResult res;
    char buf[4096];
    ssize_t n;
    while ((n = read(pipefd[0], buf, sizeof(buf))) > 0)
        res.output.append(buf, static_cast<size_t>(n));
    close(pipefd[0]);

    int status = 0;
    waitpid(pid, &status, 0);
    if (WIFEXITED(status))
        res.exit_code = WEXITSTATUS(status);
    return res;
}

} /* namespace */

TEST(ExplainSessionUnit, InMemoryLsiContractRoundtrip)
{
    explain_session_t *es = explain_session_create();
    ASSERT_NE(es, nullptr);
    lsi_session_t *s = explain_session_handle(es);

    EXPECT_EQ(explain_session_set_uri(es, "/api/orders"), 0);
    EXPECT_EQ(explain_session_set_query_string(es, "a=1"), 0);
    EXPECT_EQ(explain_session_set_method(es, "POST"), 0);
    EXPECT_EQ(explain_session_set_client_ip(es, "203.0.113.5"), 0);
    EXPECT_EQ(explain_session_set_https(es, 1), 0);

    int len = 0;
    EXPECT_STREQ(lsi_session_get_env(s, "HTTPS", 5, &len), "on");
    EXPECT_EQ(lsi_session_set_resp_header(s, "X-Test", 6, "one", 3), LSI_OK);
    EXPECT_EQ(lsi_session_append_resp_header(s, "X-Test", 6, "two", 3), LSI_OK);
    EXPECT_STREQ(lsi_session_get_resp_header_by_name(s, "x-test", 6, &len), "one, two");
    EXPECT_EQ(lsi_session_get_resp_header_count(s, "X-Test", 6), 1);

    EXPECT_EQ(lsi_session_set_uri_internal_qs(s, "/index.php", 10, "x=9", 3, 0), LSI_OK);
    EXPECT_STREQ(explain_session_get_uri(es), "/index.php");
    EXPECT_STREQ(explain_session_get_query_string(es), "x=9");
    EXPECT_EQ(explain_session_get_rewritten(es), 1);

    EXPECT_EQ(lsi_session_set_www_authenticate(s, "Admin\"Area", 10), LSI_OK);
    EXPECT_STREQ(explain_session_get_www_authenticate(es), "Basic realm=\"Admin_Area\"");

    lsi_log(s, LSI_LOG_INFO, "hello %d", 42);
    ASSERT_NE(explain_session_logs(es), nullptr);
    EXPECT_STREQ(explain_session_logs(es)->message, "hello 42");

    explain_session_destroy(es);
}

TEST(ExplainCli, MultiDirAllowOverrideListShadowingAndAssertions)
{
    TmpSite site;
    site.mkdir_rel("api");
    site.write_file(".htaccess", "Header always set X-Env root\n"
                                 "SetEnv BLOCKED_VAR 1\n"
                                 "RedirectPermanent /old /new\n");
    site.write_file("api/.htaccess", "Header always set X-Env api\n"
                                     "Header edit X-Env ^api$ api-v3\n");

    auto ok = run_cmd(LITEHTTPD_EXPLAIN_BIN,
                      {"--root", site.root(), "--uri", "/api/users", "--allow-override", "None",
                       "--allow-override-list", "Header", "--format", "json", "--expect-status",
                       "200", "--expect-header", "X-Env: api-v3"});
    EXPECT_EQ(ok.exit_code, 0) << ok.output;
    EXPECT_NE(ok.output.find("\"fidelity\":\"exact\""), std::string::npos);
    EXPECT_NE(ok.output.find("\"blocked_by_override\":[{\"file\":"), std::string::npos);
    EXPECT_NE(ok.output.find("\"shadowed\":[{\"file\":"), std::string::npos);
    EXPECT_NE(ok.output.find("\"value\":\"api-v3\""), std::string::npos);

    /* RedirectPermanent + query preservation + --expect-location pass & fail (exit 3) */
    auto redir_ok = run_cmd(LITEHTTPD_EXPLAIN_BIN,
                            {"--root", site.root(), "--uri", "/old/item?k=1", "--expect-status",
                             "301", "--expect-location", "/new/item?k=1"});
    EXPECT_EQ(redir_ok.exit_code, 0) << redir_ok.output;

    auto redir_fail = run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", site.root(), "--uri",
                                                      "/old/item?k=1", "--expect-status", "200"});
    EXPECT_EQ(redir_fail.exit_code, 3) << redir_fail.output;
}

TEST(ExplainCli, AuthGroupFileRedactsCredentialsAndEnforcesRequireNone)
{
    TmpSite site;
    std::string doc = site.mkdir_rel("public_html");
    site.mkdir_rel("conf");
    std::string pw = site.write_file("conf/.htpasswd", std::string("alice:") + kAliceHash +
                                                           "\nbob:" + kAliceHash + "\n");
    std::string gf = site.write_file("conf/.htgroups", "staff: alice bob\n");
    std::string auth_file = site.write_file("conf/alice.auth", std::string(kAliceAuth) + "\n");

    site.write_file("public_html/.htaccess", "AuthType Basic\n"
                                             "AuthName \"Staff\"\n"
                                             "AuthUserFile " +
                                                 pw +
                                                 "\n"
                                                 "AuthGroupFile " +
                                                 gf +
                                                 "\n"
                                                 "<RequireAll>\n"
                                                 "  Require group staff\n"
                                                 "  <RequireNone>\n"
                                                 "    Require user bob\n"
                                                 "  </RequireNone>\n"
                                                 "</RequireAll>\n");

    /* Anonymous -> 401 */
    auto r_anon = run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", doc, "--vhroot", site.root(), "--uri",
                                                  "/", "--expect-status", "401"});
    EXPECT_EQ(r_anon.exit_code, 0) << r_anon.output;

    /* alice via --auth-file -> 200 AND raw Base64 credential MUST be redacted in JSON & text */
    auto r_alice = run_cmd(LITEHTTPD_EXPLAIN_BIN,
                           {"--root", doc, "--vhroot", site.root(), "--uri", "/", "--auth-file",
                            auth_file, "--format", "json", "--expect-status", "200"});
    EXPECT_EQ(r_alice.exit_code, 0) << r_alice.output;
    EXPECT_EQ(r_alice.output.find("YWxpY2U6cGFzc3dvcmQ="), std::string::npos)
        << "Raw Authorization token must NEVER appear in explain output";
    EXPECT_NE(r_alice.output.find("Basic <redacted>"), std::string::npos);

    /* bob via --auth-env -> 403 (excluded by <RequireNone>) */
    auto r_bob = run_cmd(LITEHTTPD_EXPLAIN_BIN,
                         {"--root", doc, "--vhroot", site.root(), "--uri", "/", "--auth-env",
                          "TEST_BOB_AUTH", "--expect-status", "403"},
                         {{"TEST_BOB_AUTH", kBobAuth}});
    EXPECT_EQ(r_bob.exit_code, 0) << r_bob.output;
    EXPECT_EQ(r_bob.output.find("Ym9iOnBhc3N3b3Jk"), std::string::npos);
}

TEST(ExplainCli, RewriteRuleOptionsIndexesAndSimulatedFidelityGate)
{
    TmpSite site;
    site.mkdir_rel("empty_dir");
    site.write_file("index.php", "<?php echo 'ok';");
    site.write_file(".htaccess", "Options -Indexes\n"
                                 "RewriteEngine On\n"
                                 "RewriteCond %{REQUEST_FILENAME} !-f\n"
                                 "RewriteCond %{REQUEST_FILENAME} !-d\n"
                                 "RewriteRule ^(.*)$ /index.php?route=$1 [QSA,L]\n");

    /* Rewrite non-existent path -> /index.php */
    auto rw =
        run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", site.root(), "--uri", "/blog/post?page=2",
                                        "--expect-status", "200", "--expect-uri", "/index.php"});
    EXPECT_EQ(rw.exit_code, 0) << rw.output;

    /* Existing empty directory with Options -Indexes -> 403 */
    auto idx = run_cmd(LITEHTTPD_EXPLAIN_BIN,
                       {"--root", site.root(), "--uri", "/empty_dir", "--expect-status", "403"});
    EXPECT_EQ(idx.exit_code, 0) << idx.output;

    /* Simulated defense rule: without --allow-simulated assertions exit 3; with it -> exit 0 */
    TmpSite def_site;
    def_site.write_file(".htaccess", "RateLimit 30/60s action=deny\n"
                                     "BotChallenge On\n"
                                     "BotChallengeIf %{REQUEST_METHOD} == 'POST'\n");
    auto sim_deny =
        run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", def_site.root(), "--uri", "/api", "--method",
                                        "POST", "--format", "json", "--expect-status", "200"});
    EXPECT_EQ(sim_deny.exit_code, 3) << sim_deny.output;
    EXPECT_NE(sim_deny.output.find("\"fidelity\":\"simulated\""), std::string::npos);

    auto sim_ok =
        run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", def_site.root(), "--uri", "/api", "--method",
                                        "POST", "--allow-simulated", "--expect-status", "200"});
    EXPECT_EQ(sim_ok.exit_code, 0) << sim_ok.output;
}

TEST(ExplainCli, AiPolicyAndPolicySigningEndToEnd)
{
    TmpSite site;
    std::string ht = "ErrorDocument 402 /402-pretty.html\n"
                     "AIPolicy search=allow ai-train=payment ai-input=challenge\n"
                     "AIPolicySignal On\n"
                     "AIPolicyLicense /licenses/rsl.xml\n";
    site.write_file(".htaccess", ht);

    /* 1. GPTBot -> exact HTTP 402 + Content-Signal + RSL Link (immune to ErrorDocument 402) */
    auto pay = run_cmd(
        LITEHTTPD_EXPLAIN_BIN,
        {"--root", site.root(), "--uri", "/article", "--ua", "Mozilla/5.0 (compatible; GPTBot/1.2)",
         "--format", "json", "--expect-status", "402", "--expect-header",
         "Content-Signal: search=yes, ai-train=no, ai-input=no", "--expect-header",
         "Link: </licenses/rsl.xml>; rel=\"license\"; type=\"application/rsl+xml\""});
    EXPECT_EQ(pay.exit_code, 0) << pay.output;
    EXPECT_NE(pay.output.find("\"fidelity\":\"exact\""), std::string::npos);

    /* 2. Claude-User -> simulated challenge (requires --allow-simulated) */
    auto chal_gate =
        run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", site.root(), "--uri", "/article", "--ua",
                                        "Claude-User/1.0", "--expect-status", "200"});
    EXPECT_EQ(chal_gate.exit_code, 3) << chal_gate.output;

    auto chal_ok = run_cmd(LITEHTTPD_EXPLAIN_BIN,
                           {"--root", site.root(), "--uri", "/article", "--ua", "Claude-User/1.0",
                            "--allow-simulated", "--expect-status", "200"});
    EXPECT_EQ(chal_ok.exit_code, 0) << chal_ok.output;

    /* 3. Signed .htaccess verification via --policy-signing verify */
    uint8_t seed[32];
    for (size_t i = 0; i < 32; i++)
        seed[i] = static_cast<uint8_t>(0x41 + i);
    uint8_t pub[32];
    ASSERT_EQ(lht_ed25519_pubkey_from_seed(seed, pub), LHT_RS_OK);

    auto b64 = [](const uint8_t *d, size_t n) -> std::string {
        static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string o;
        size_t i = 0;
        while (i + 3 <= n) {
            uint32_t v = ((uint32_t)d[i] << 16) | ((uint32_t)d[i + 1] << 8) | d[i + 2];
            o.push_back(t[(v >> 18) & 0x3f]);
            o.push_back(t[(v >> 12) & 0x3f]);
            o.push_back(t[(v >> 6) & 0x3f]);
            o.push_back(t[v & 0x3f]);
            i += 3;
        }
        if (n - i == 1) {
            uint32_t v = (uint32_t)d[i] << 16;
            o.push_back(t[(v >> 18) & 0x3f]);
            o.push_back(t[(v >> 12) & 0x3f]);
            o.append("==");
        } else if (n - i == 2) {
            uint32_t v = ((uint32_t)d[i] << 16) | ((uint32_t)d[i + 1] << 8);
            o.push_back(t[(v >> 18) & 0x3f]);
            o.push_back(t[(v >> 12) & 0x3f]);
            o.push_back(t[(v >> 6) & 0x3f]);
            o.push_back('=');
        }
        return o;
    };

    uint8_t sha[32];
    ASSERT_EQ(lht_sha256(reinterpret_cast<const uint8_t *>(ht.data()), ht.size(), sha), LHT_RS_OK);
    char sha_hex[65];
    for (int i = 0; i < 32; i++)
        snprintf(sha_hex + i * 2, 3, "%02x", sha[i]);

    int64_t exp_ts = static_cast<int64_t>(time(nullptr)) + 86400;
    std::string payload = "litehttpd-htaccess-sig-v1\n"
                          "domain=explain-dom\n"
                          "scope=/.htaccess\n"
                          "version=7\n"
                          "kid=k2026\n"
                          "expires=" +
                          std::to_string(exp_ts) + "\nsha256=" + std::string(sha_hex) + "\n";
    uint8_t sig[64];
    ASSERT_EQ(lht_ed25519_sign(seed, reinterpret_cast<const uint8_t *>(payload.data()),
                               payload.size(), sig),
              LHT_RS_OK);

    std::string sig_bundle = "LHTSIG-V1\n"
                             "domain=explain-dom\n"
                             "scope=/.htaccess\n"
                             "version=7\n"
                             "kid=k2026\n"
                             "alg=ed25519\n"
                             "sha256=" +
                             std::string(sha_hex) + "\nexpires=" + std::to_string(exp_ts) +
                             "\nsig=" + b64(sig, 64) + "\n";
    site.write_file(".htaccess.sig", sig_bundle);

    TmpSite trust_dir;
    std::string pub_file =
        trust_dir.write_file("pubkeys.txt", "k2026=ed25519:" + b64(pub, 32) + "\n");

    auto signed_ok =
        run_cmd(LITEHTTPD_EXPLAIN_BIN,
                {"--root", site.root(), "--uri", "/article", "--ua", "Googlebot/2.1",
                 "--policy-signing", "verify", "--policy-domain", "explain-dom", "--policy-pubkey",
                 pub_file, "--format", "json", "--expect-status", "200"});
    EXPECT_EQ(signed_ok.exit_code, 0) << signed_ok.output;
    EXPECT_NE(signed_ok.output.find("\"sig_status\":\"verified\""), std::string::npos);
    EXPECT_NE(signed_ok.output.find("\"sig_kid\":\"k2026\""), std::string::npos);
    EXPECT_NE(signed_ok.output.find("\"sig_version\":7"), std::string::npos);

    /* Tamper .htaccess -> fail closed HTTP 500 */
    site.write_file(".htaccess", ht + "Header set X-Tampered 1\n");
    auto tampered = run_cmd(LITEHTTPD_EXPLAIN_BIN,
                            {"--root", site.root(), "--uri", "/article", "--policy-signing",
                             "verify", "--policy-domain", "explain-dom", "--policy-pubkey",
                             pub_file, "--expect-status", "500"});
    EXPECT_EQ(tampered.exit_code, 0) << tampered.output;
}

TEST(ExplainCli, VerifiedBotRfc9421CidrProxiesAndBotScoreAssertions)
{
    TmpSite site;
    site.write_file(".htaccess", "VerifiedBot On\n"
                                 "AIPolicy search=allow ai-train=allow\n"
                                 "AIPolicyVerify spoof-deny\n"
                                 "<If \"%{ENV:BOT_SCORE} -ge 60\">\n"
                                 "  Header always set X-High-Bot-Score 1\n"
                                 "</If>\n");
    ASSERT_EQ(chmod(site.root().c_str(), 0755), 0);

    uint8_t seed[32];
    for (size_t i = 0; i < 32; i++)
        seed[i] = static_cast<uint8_t>(0x15 + i);
    uint8_t pub[32];
    ASSERT_EQ(lht_ed25519_pubkey_from_seed(seed, pub), LHT_RS_OK);

    auto b64 = [](const uint8_t *d, size_t n) -> std::string {
        static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string o;
        size_t i = 0;
        while (i + 3 <= n) {
            uint32_t v = ((uint32_t)d[i] << 16) | ((uint32_t)d[i + 1] << 8) | d[i + 2];
            o.push_back(t[(v >> 18) & 0x3f]);
            o.push_back(t[(v >> 12) & 0x3f]);
            o.push_back(t[(v >> 6) & 0x3f]);
            o.push_back(t[v & 0x3f]);
            i += 3;
        }
        if (n - i == 1) {
            uint32_t v = (uint32_t)d[i] << 16;
            o.push_back(t[(v >> 18) & 0x3f]);
            o.push_back(t[(v >> 12) & 0x3f]);
            o.append("==");
        } else if (n - i == 2) {
            uint32_t v = ((uint32_t)d[i] << 16) | ((uint32_t)d[i + 1] << 8);
            o.push_back(t[(v >> 18) & 0x3f]);
            o.push_back(t[(v >> 12) & 0x3f]);
            o.push_back(t[(v >> 6) & 0x3f]);
            o.push_back('=');
        }
        return o;
    };

    TmpSite trust;
    ASSERT_EQ(chmod(trust.root().c_str(), 0755), 0);
    std::string bundle = trust.write_file(
        "verified-bots.conf",
        "bot googlebot category=search ua=\"Googlebot\"\n"
        "cidr 66.249.64.0/19 bot=googlebot\n"
        "bot gptbot category=ai-train ua=\"GPTBot\" agent=\"https://openai.com/gptbot\"\n"
        "key gpt-k1 bot=gptbot alg=ed25519 pub=" +
            b64(pub, 32) + " expires=1900000000\n");
    ASSERT_EQ(chmod(bundle.c_str(), 0644), 0);

    /* 1. Multi-hop X-Forwarded-For peeling -> official Googlebot CIDR -> 200 */
    auto cidr_ok = run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root",
                                                   site.root(),
                                                   "--uri",
                                                   "/index.html",
                                                   "--ip",
                                                   "10.0.1.5",
                                                   "--trusted-proxies",
                                                   "10.0.0.0/8,172.16.0.0/12",
                                                   "--header",
                                                   "X-Forwarded-For: 203.0.113.9, 66.249.66.1",
                                                   "--header",
                                                   "X-Forwarded-For: 172.16.0.2",
                                                   "--ua",
                                                   "Googlebot/2.1",
                                                   "--bot-bundle",
                                                   bundle,
                                                   "--bot-now",
                                                   "1800000000",
                                                   "--expect-status",
                                                   "200",
                                                   "--expect-verified-bot",
                                                   "googlebot",
                                                   "--expect-bot-score-max",
                                                   "0"});
    EXPECT_EQ(cidr_ok.exit_code, 0) << cidr_ok.output;

    /* 2. Spoofed Googlebot from untrusted IP -> 403 + spoofed_bot_denied */
    auto spoof = run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root",
                                                 site.root(),
                                                 "--uri",
                                                 "/index.html",
                                                 "--ip",
                                                 "198.51.100.20",
                                                 "--ua",
                                                 "Googlebot/2.1",
                                                 "--bot-bundle",
                                                 bundle,
                                                 "--bot-now",
                                                 "1800000000",
                                                 "--format",
                                                 "json",
                                                 "--expect-status",
                                                 "403",
                                                 "--expect-verified-bot",
                                                 "none",
                                                 "--expect-bot-score-min",
                                                 "75"});
    EXPECT_EQ(spoof.exit_code, 0) << spoof.output;
    EXPECT_NE(spoof.output.find("\"spoofed\":true"), std::string::npos);

    /* 3. RFC 9421 signed GPTBot on empty-query URI '/p?' -> 200 + method rfc9421,
     *    while replaying the '/p?' signature against '/p' MUST fail (403)! */
    std::string params = "(\"@method\" \"@scheme\" \"@authority\" \"@request-target\" "
                         "\"signature-agent\");created=1799999990;expires=1800000060;"
                         "keyid=\"gpt-k1\";alg=\"ed25519\";nonce=\"n1\";tag=\"web-bot-auth\"";
    std::string sig_base = "\"@method\": GET\n"
                           "\"@scheme\": http\n"
                           "\"@authority\": crawl.example.com\n"
                           "\"@request-target\": /p?\n"
                           "\"signature-agent\": \"https://openai.com/gptbot\"\n"
                           "\"@signature-params\": " +
                           params;
    uint8_t sig64[64];
    ASSERT_EQ(lht_ed25519_sign(seed, reinterpret_cast<const uint8_t *>(sig_base.data()),
                               sig_base.size(), sig64),
              LHT_RS_OK);

    auto rfc_ok = run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root",
                                                  site.root(),
                                                  "--uri",
                                                  "/p?",
                                                  "--host",
                                                  "crawl.example.com",
                                                  "--ip",
                                                  "198.51.100.88",
                                                  "--ua",
                                                  "GPTBot/1.2",
                                                  "--header",
                                                  "Signature-Agent: \"https://openai.com/gptbot\"",
                                                  "--header",
                                                  "Signature-Input: sig1=" + params,
                                                  "--header",
                                                  "Signature: sig1=:" + b64(sig64, 64) + ":",
                                                  "--bot-bundle",
                                                  bundle,
                                                  "--bot-now",
                                                  "1800000000",
                                                  "--format",
                                                  "json",
                                                  "--expect-status",
                                                  "200",
                                                  "--expect-verified-bot",
                                                  "gptbot",
                                                  "--expect-bot-score-max",
                                                  "0"});
    EXPECT_EQ(rfc_ok.exit_code, 0) << rfc_ok.output;
    EXPECT_NE(rfc_ok.output.find("\"method\":\"rfc9421\""), std::string::npos);

    /* 4. Simulated SHM burst (--sim-http-fails 6 --sim-challenge-fails 2) drives <If> BOT_SCORE */
    auto sim_score = run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root",
                                                     site.root(),
                                                     "--uri",
                                                     "/index.html",
                                                     "--ip",
                                                     "198.51.100.90",
                                                     "--ua",
                                                     "Mozilla/5.0",
                                                     "--bot-bundle",
                                                     bundle,
                                                     "--bot-now",
                                                     "1800000000",
                                                     "--sim-http-fails",
                                                     "6",
                                                     "--sim-challenge-fails",
                                                     "2",
                                                     "--expect-status",
                                                     "200",
                                                     "--expect-bot-score-min",
                                                     "75",
                                                     "--expect-header",
                                                     "X-High-Bot-Score: 1"});
    EXPECT_EQ(sim_score.exit_code, 0) << sim_score.output;
}

TEST(ExplainCli, BotChallengeExemptMatchesUaAndInternalRewriteRewalksSubdir)
{
    TmpSite site;
    site.mkdir_rel("wp-content");
    site.mkdir_rel("wp-content/cache");
    site.mkdir_rel("private");
    site.write_file(".htaccess", "BotChallenge On\n"
                                 "BotChallengeExempt ^FriendlyMonitor/1\\.0$\n"
                                 "RewriteEngine On\n"
                                 "RewriteRule ^cached-post/?$ /wp-content/cache/post.html.gz [L]\n"
                                 "RewriteRule ^leak/?$ /private/secret.txt [L]\n");
    site.write_file("wp-content/cache/.htaccess", "ForceType text/html\n"
                                                  "AddEncoding gzip .gz\n"
                                                  "Header set X-Cache-Subdir 1\n");
    site.write_file("wp-content/cache/post.html.gz", "gzbody");
    site.write_file("private/.htaccess", "Require all denied\n");
    site.write_file("private/secret.txt", "top-secret");

    /* 1. BotChallengeExempt matches User-Agent (SKIPPED), NOT URI */
    auto ua_exempt =
        run_cmd(LITEHTTPD_EXPLAIN_BIN,
                {"--root", site.root(), "--uri", "/cached-post/", "--ua", "FriendlyMonitor/1.0",
                 "--format", "json", "--expect-status", "200", "--expect-header",
                 "X-Cache-Subdir: 1", "--expect-header", "Content-Encoding: gzip"});
    EXPECT_EQ(ua_exempt.exit_code, 0) << ua_exempt.output;
    EXPECT_NE(ua_exempt.output.find("User-Agent matched BotChallengeExempt"), std::string::npos);

    /* 2. Internal rewrite into /private/ enforces /private/.htaccess Require all denied (403) */
    auto priv_denied =
        run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", site.root(), "--uri", "/leak/", "--ua",
                                        "FriendlyMonitor/1.0", "--expect-status", "403"});
    EXPECT_EQ(priv_denied.exit_code, 0) << priv_denied.output;
}

TEST(ExplainCli, RealWorldNextcloudR404JoomlaGzipAndMagentoParentRewrite)
{
    TmpSite site;
    site.mkdir_rel("config");
    site.mkdir_rel("media");
    site.mkdir_rel("pub");
    site.mkdir_rel("pub/static");

    site.write_file(".htaccess", "BotChallenge On\n"
                                 "BotChallengeIf \"%{REQUEST_URI} !~ /^\\/webhook\\//\"\n"
                                 "BotChallengeExempt \"^Stripe-Webhook/1\\.0$\"\n"
                                 "RewriteEngine On\n"
                                 "RewriteRule ^(?:build|tests|config)/.* - [R=404,L]\n"
                                 "RewriteCond \"%{HTTP:Accept-encoding}\" \"gzip\"\n"
                                 "RewriteCond \"%{REQUEST_FILENAME}\\.gz\" -s\n"
                                 "RewriteRule \"^(.*)\\.css\" \"$1\\.css\\.gz\" [QSA]\n"
                                 "RewriteRule \"\\.css\\.gz$\" \"-\" [T=text/css,E=no-gzip:1]\n"
                                 "<FilesMatch \"(\\.js\\.gz|\\.css\\.gz)$\">\n"
                                 "  Header set Content-Encoding gzip\n"
                                 "  Header append Vary Accept-Encoding\n"
                                 "</FilesMatch>\n");
    site.write_file("config/config.php", "<?php return [];\n");
    site.write_file("media/app.css", "body{color:red}");
    site.write_file("media/app.css.gz", "gzipped-css-bytes");
    site.write_file("pub/static.php", "<?php echo 'static';\n");
    site.write_file("pub/static/.htaccess", "RewriteEngine On\n"
                                            "RewriteRule ^escape$ ../../../etc/passwd [L]\n"
                                            "RewriteRule ^badcode$ - [R=511,L]\n"
                                            "RewriteRule ^version.+?/(.+)$ $1 [L]\n"
                                            "RewriteCond %{REQUEST_FILENAME} !-f\n"
                                            "RewriteCond %{REQUEST_FILENAME} !-l\n"
                                            "RewriteRule .* ../static.php?resource=$0 [L]\n");

    /* 1. Nextcloud [R=404,L] returns HTTP 404 */
    auto nc404 =
        run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", site.root(), "--uri", "/config/config.php",
                                        "--ua", "stripe-webhook/1.0", "--expect-status", "404"});
    EXPECT_EQ(nc404.exit_code, 0) << nc404.output;

    /* 2. Joomla/Drupal precompressed .css -> .css.gz with \. unescape + Content-Encoding: gzip */
    auto joomla_gz =
        run_cmd(LITEHTTPD_EXPLAIN_BIN,
                {"--root", site.root(), "--uri", "/media/app.css", "--ua", "stripe-webhook/1.0",
                 "--header", "Accept-Encoding: gzip, deflate", "--expect-status", "200",
                 "--expect-header", "Content-Encoding: gzip"});
    EXPECT_EQ(joomla_gz.exit_code, 0) << joomla_gz.output;

    /* 3. Magento pub/static missing non-symlink -> ../static.php normalized to /pub/static.php */
    auto mag_static =
        run_cmd(LITEHTTPD_EXPLAIN_BIN,
                {"--root", site.root(), "--uri", "/pub/static/frontend/theme.js", "--ua",
                 "Stripe-Webhook/1.0", "--format", "json", "--expect-status", "200"});
    EXPECT_EQ(mag_static.exit_code, 0) << mag_static.output;
    EXPECT_NE(mag_static.output.find("/pub/static.php?resource=frontend/theme.js"),
              std::string::npos)
        << mag_static.output;

    /* 4. Traversal above '/' (../../../etc/passwd from /pub/static/) is rejected and falls through
     */
    auto mag_esc = run_cmd(LITEHTTPD_EXPLAIN_BIN,
                           {"--root", site.root(), "--uri", "/pub/static/escape", "--ua",
                            "Stripe-Webhook/1.0", "--format", "json", "--expect-status", "200"});
    EXPECT_EQ(mag_esc.exit_code, 0) << mag_esc.output;
    EXPECT_EQ(mag_esc.output.find("/etc/passwd"), std::string::npos) << mag_esc.output;
    EXPECT_NE(mag_esc.output.find("/pub/static.php?resource=escape"), std::string::npos)
        << mag_esc.output;

    /* 5. Unencodable 5xx ([R=511,L]) fails closed to HTTP 500 */
    auto mag_511 =
        run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", site.root(), "--uri", "/pub/static/badcode",
                                        "--ua", "Stripe-Webhook/1.0", "--expect-status", "500"});
    EXPECT_EQ(mag_511.exit_code, 0) << mag_511.output;
}

TEST(ExplainCli, FourthPassCodexConditionalCacheLookupFilesMatchAndEsiParity)
{
    TmpSite site;
    site.write_file(".htaccess", "CacheEnable public\n"
                                 "<FilesMatch \"\\.php$\">\n"
                                 "    CacheLookup off\n"
                                 "</FilesMatch>\n"
                                 "<If \"%{REQUEST_URI} == '/secret.html'\">\n"
                                 "    EsiEnable On\n"
                                 "</If>\n"
                                 "RewriteEngine On\n"
                                 "RewriteRule ^item$ - [E=LABEL:it's-ready,L]\n");

    auto php_res =
        run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", site.root(), "--uri", "/wp-login.php",
                                        "--expect-header", "X-LiteSpeed-Cache-Control: no-cache"});
    EXPECT_EQ(php_res.exit_code, 0) << php_res.output;
    EXPECT_NE(php_res.output.find("modcache=0"), std::string::npos) << php_res.output;

    auto css_res = run_cmd(LITEHTTPD_EXPLAIN_BIN,
                           {"--root", site.root(), "--uri", "/style.css", "--expect-header",
                            "X-LiteSpeed-Cache-Control: public,max-age=3600"});
    EXPECT_EQ(css_res.exit_code, 0) << css_res.output;
    EXPECT_EQ(css_res.output.find("modcache=0"), std::string::npos) << css_res.output;

    auto esi_res =
        run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", site.root(), "--uri", "/secret.html",
                                        "--expect-header", "X-LiteSpeed-Cache-Control: no-cache"});
    EXPECT_EQ(esi_res.exit_code, 0) << esi_res.output;
    EXPECT_NE(esi_res.output.find("modcache=0"), std::string::npos) << esi_res.output;

    auto apos_res = run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", site.root(), "--uri", "/item"});
    EXPECT_EQ(apos_res.exit_code, 0) << apos_res.output;
    EXPECT_NE(apos_res.output.find("LABEL=it's-ready"), std::string::npos) << apos_res.output;
}

TEST(ExplainCli, SixthPassCodexPostPurgeAndCacheControlSnapshot)
{
    TmpSite post_site;
    post_site.write_file(".htaccess", "RewriteEngine On\n"
                                      "RewriteRule .* - [E=Cache-Control:no-cache]\n");
    auto post_res = run_cmd(LITEHTTPD_EXPLAIN_BIN,
                            {"--root", post_site.root(), "--uri", "/purge-target", "--method",
                             "POST", "--expect-header", "X-LiteSpeed-Cache-Control: no-cache"});
    EXPECT_EQ(post_res.exit_code, 0) << post_res.output;
    EXPECT_EQ(post_res.output.find("modcache=0"), std::string::npos) << post_res.output;

    TmpSite cc_site;
    cc_site.write_file(".htaccess", "CacheEnable public\n"
                                    "Header set Cache-Control \"public\"\n"
                                    "Header append Cache-Control \"max-age=60\"\n");
    auto cc_res =
        run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", cc_site.root(), "--uri", "/page",
                                        "--expect-header", "Cache-Control: public, max-age=60"});
    EXPECT_EQ(cc_res.exit_code, 0) << cc_res.output;
    EXPECT_EQ(cc_res.output.find("max-age=60, max-age=60"), std::string::npos) << cc_res.output;

    /* Pass 7: Stage 9 matches on_send_resp_header() stage ordering (<FilesMatch> after scalar) */
    TmpSite order_site;
    order_site.write_file(".htaccess", "CacheEnable public\n"
                                       "<FilesMatch \"\\.php$\">\n"
                                       "    Header set Cache-Control \"no-store\"\n"
                                       "</FilesMatch>\n"
                                       "Header set Cache-Control \"public, max-age=60\"\n");
    auto order_res =
        run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", order_site.root(), "--uri", "/a.php",
                                        "--expect-header", "Cache-Control: no-store",
                                        "--expect-header", "X-LiteSpeed-Cache-Control: no-cache"});
    EXPECT_EQ(order_res.exit_code, 0) << order_res.output;
    EXPECT_NE(order_res.output.find("modcache=0"), std::string::npos) << order_res.output;
}

TEST(ExplainCli, PathInfoPrefixDoesNotTriggerFallbackResourceOrIndexes)
{
    TmpSite site;
    site.write_file("remote.php", "<?php\n");
    site.write_file("index.php", "<?php\n");
    site.write_file("logo.png", "PNG\n");
    site.write_file("source.phps", "<?php\n");
    site.write_file(".htaccess", "Options -Indexes\n"
                                 "DirectoryIndex index.php\n"
                                 "FallbackResource /index.php\n"
                                 "SetEnv ap_trust_cgilike_cl\n");

    auto res_dir = run_cmd(LITEHTTPD_EXPLAIN_BIN,
                           {"--root", site.root(), "--uri", "/remote.php/dav/files/labadmin/"});
    EXPECT_EQ(res_dir.exit_code, 0) << res_dir.output;
    EXPECT_EQ(res_dir.output.find("FallbackResource"), std::string::npos) << res_dir.output;
    EXPECT_EQ(res_dir.output.find("Options -Indexes"), std::string::npos) << res_dir.output;

    auto res_file = run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", site.root(), "--uri",
                                                    "/remote.php/dav/files/labadmin/labdir"});
    EXPECT_EQ(res_file.exit_code, 0) << res_file.output;
    EXPECT_EQ(res_file.output.find("FallbackResource"), std::string::npos) << res_file.output;

    auto res_static =
        run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", site.root(), "--uri", "/logo.png/foo"});
    EXPECT_EQ(res_static.exit_code, 0) << res_static.output;
    EXPECT_NE(res_static.output.find("FallbackResource"), std::string::npos) << res_static.output;

    auto res_phps =
        run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", site.root(), "--uri", "/source.phps/foo"});
    EXPECT_EQ(res_phps.exit_code, 0) << res_phps.output;
    EXPECT_NE(res_phps.output.find("FallbackResource"), std::string::npos) << res_phps.output;

    /* Explicit SetEnv VAR "" must still clear an earlier SetEnv VAR on in rewrite dry-run */
    TmpSite clear_site;
    clear_site.write_file("page.txt", "ok\n");
    clear_site.write_file(".htaccess", "SetEnv CACHE_TEST on\n"
                                       "SetEnv CACHE_TEST \"\"\n"
                                       "RewriteEngine On\n"
                                       "RewriteCond %{ENV:CACHE_TEST} ^on$\n"
                                       "RewriteRule ^ - [E=cache-control:no-cache]\n");
    auto res_clear =
        run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", clear_site.root(), "--uri", "/page.txt"});
    EXPECT_EQ(res_clear.exit_code, 0) << res_clear.output;
    EXPECT_EQ(res_clear.output.find("X-LiteSpeed-Cache-Control: no-cache"), std::string::npos)
        << res_clear.output;
}

TEST(ExplainCli, NextcloudPathInfoLoginReferrerPolicyAndDpi)
{
    TmpSite site;
    site.write_file("index.php", "<?php echo 'ok';\n");
    site.write_file(".htaccess", "<IfModule mod_rewrite.c>\n"
                                 "  RewriteEngine on\n"
                                 "  RewriteCond %{REQUEST_FILENAME} !-f\n"
                                 "  RewriteCond %{REQUEST_FILENAME} !-d\n"
                                 "  RewriteRule . index.php [PT,E=PATH_INFO:$1]\n"
                                 "</IfModule>\n"
                                 "<If \"%{REQUEST_URI} =~ m#/login$#\">\n"
                                 "  Header always set Referrer-Policy \"same-origin\"\n"
                                 "</If>\n"
                                 "<Else>\n"
                                 "  Header always set Referrer-Policy \"no-referrer\"\n"
                                 "</Else>\n");

    auto pi_login = run_cmd(LITEHTTPD_EXPLAIN_BIN,
                            {"--root", site.root(), "--uri", "/index.php/login", "--expect-status",
                             "200", "--expect-uri", "/index.php/login", "--expect-header",
                             "Referrer-Policy: same-origin"});
    EXPECT_EQ(pi_login.exit_code, 0) << pi_login.output;

    auto pretty_login =
        run_cmd(LITEHTTPD_EXPLAIN_BIN,
                {"--root", site.root(), "--uri", "/login", "--expect-status", "200", "--expect-uri",
                 "/index.php", "--expect-header", "Referrer-Policy: no-referrer"});
    EXPECT_EQ(pretty_login.exit_code, 0) << pretty_login.output;

    /* Explicit [DPI] discards /login PATH_INFO -> evaluates <Else> no-referrer */
    site.write_file(".htaccess", "RewriteEngine on\n"
                                 "RewriteRule . index.php [DPI,L]\n"
                                 "<If \"%{REQUEST_URI} =~ m#/login$#\">\n"
                                 "  Header always set Referrer-Policy \"same-origin\"\n"
                                 "</If>\n"
                                 "<Else>\n"
                                 "  Header always set Referrer-Policy \"no-referrer\"\n"
                                 "</Else>\n");
    auto dpi_login =
        run_cmd(LITEHTTPD_EXPLAIN_BIN,
                {"--root", site.root(), "--uri", "/index.php/login", "--expect-status", "200",
                 "--expect-uri", "/index.php", "--expect-header", "Referrer-Policy: no-referrer"});
    EXPECT_EQ(dpi_login.exit_code, 0) << dpi_login.output;

    /* Apache documented long spelling [discardpath] also discards PATH_INFO */
    site.write_file(".htaccess", "RewriteEngine on\n"
                                 "RewriteRule . index.php [discardpath,L]\n"
                                 "<If \"%{REQUEST_URI} =~ m#/login$#\">\n"
                                 "  Header always set Referrer-Policy \"same-origin\"\n"
                                 "</If>\n"
                                 "<Else>\n"
                                 "  Header always set Referrer-Policy \"no-referrer\"\n"
                                 "</Else>\n");
    auto discardpath_login =
        run_cmd(LITEHTTPD_EXPLAIN_BIN,
                {"--root", site.root(), "--uri", "/index.php/login", "--expect-status", "200",
                 "--expect-uri", "/index.php", "--expect-header", "Referrer-Policy: no-referrer"});
    EXPECT_EQ(discardpath_login.exit_code, 0) << discardpath_login.output;
}

TEST(ExplainCli, MultiHopSubdirectoryRewriteForNestedPaths)
{
    TmpSite site;
    site.mkdir_rel("pub");
    site.mkdir_rel("pub/static");
    site.mkdir_rel("pub/static/frontend");
    site.mkdir_rel("pub/static/frontend/Magento");
    site.mkdir_rel("pub/static/frontend/Magento/blank");
    site.mkdir_rel("pub/static/frontend/Magento/blank/en_US");
    site.mkdir_rel("pub/static/frontend/Magento/blank/en_US/css");
    site.write_file(".htaccess", "RewriteEngine on\n"
                                 "RewriteCond %{REQUEST_URI} !^/pub/\n"
                                 "RewriteRule .* /pub/$0 [L]\n");
    site.write_file("pub/.htaccess",
                    "RewriteEngine on\n"
                    "RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]\n"
                    "RewriteCond %{REQUEST_FILENAME} !-f\n"
                    "RewriteCond %{REQUEST_FILENAME} !-d\n"
                    "RewriteRule .* index.php [L]\n");
    site.write_file("pub/index.php", "<?php echo 'OK';\n");
    site.write_file("pub/static/.htaccess", "RewriteEngine On\n"
                                            "RewriteRule ^version.+?/(.+)$ $1 [L]\n");
    site.write_file("pub/static/frontend/Magento/blank/en_US/css/styles-m.css", "body{margin:0}\n");

    auto ver_static = run_cmd(LITEHTTPD_EXPLAIN_BIN,
                              {"--root", site.root(), "--uri",
                               "/static/version12345/frontend/Magento/blank/en_US/css/styles-m.css",
                               "--expect-status", "200", "--expect-uri",
                               "/pub/static/frontend/Magento/blank/en_US/css/styles-m.css"});
    EXPECT_EQ(ver_static.exit_code, 0) << ver_static.output;

    auto rest_tok = run_cmd(LITEHTTPD_EXPLAIN_BIN,
                            {"--root", site.root(), "--uri", "/rest/V1/integration/admin/token",
                             "--header", "Authorization: Bearer tok123", "--expect-status", "200",
                             "--expect-uri", "/pub/index.php"});
    EXPECT_EQ(rest_tok.exit_code, 0) << rest_tok.output;

    /* Mutual ping-pong rewrite loop across subdirectories fails closed with HTTP 500 */
    site.mkdir_rel("loop_a");
    site.mkdir_rel("loop_b");
    site.write_file("loop_a/.htaccess", "RewriteEngine On\nRewriteRule ^x$ /loop_b/x [L]\n");
    site.write_file("loop_b/.htaccess", "RewriteEngine On\nRewriteRule ^x$ /loop_a/x [L]\n");
    auto loop_res = run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", site.root(), "--uri", "/loop_a/x",
                                                    "--expect-status", "500"});
    EXPECT_EQ(loop_res.exit_code, 0) << loop_res.output;

    /* InheritDownBefore in parent across nested directory triggers second-hop rewrite */
    site.mkdir_rel("inh");
    site.mkdir_rel("inh/deep");
    site.write_file("inh/.htaccess", "RewriteEngine On\n"
                                     "RewriteOptions InheritDownBefore\n"
                                     "RewriteCond %{REQUEST_URI} !^/inh/deep/\n"
                                     "RewriteRule ^v1/(.+)$ /inh/deep/$1 [L]\n");
    site.write_file("inh/deep/.htaccess", "RewriteEngine On\n"
                                          "RewriteRule ^asset\\.css$ final.css [L]\n");
    site.write_file("inh/deep/final.css", "a{color:#000}\n");
    auto inh_res = run_cmd(LITEHTTPD_EXPLAIN_BIN,
                           {"--root", site.root(), "--uri", "/inh/v1/asset.css", "--expect-status",
                            "200", "--expect-uri", "/inh/deep/final.css"});
    EXPECT_EQ(inh_res.exit_code, 0) << inh_res.output;

    /* Exact 10-hop chain landing in non-matching ruleset -> 200; 11-hop chain -> 500 */
    for (int i = 0; i <= 11; i++) {
        site.mkdir_rel("c" + std::to_string(i));
    }
    for (int i = 0; i < 10; i++) {
        site.write_file("c" + std::to_string(i) + "/.htaccess",
                        "RewriteEngine On\nRewriteRule ^item$ /c" + std::to_string(i + 1) +
                            "/item [L]\n");
    }
    site.write_file("c10/.htaccess", "RewriteEngine On\nRewriteRule ^extra$ /c11/extra [L]\n");
    site.write_file("c10/item", "ok10\n");
    auto ten_res =
        run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", site.root(), "--uri", "/c0/item",
                                        "--expect-status", "200", "--expect-uri", "/c10/item"});
    EXPECT_EQ(ten_res.exit_code, 0) << ten_res.output;

    site.write_file("c10/.htaccess", "RewriteEngine On\nRewriteRule ^item$ /c11/item [L]\n");
    site.write_file("c11/item", "ok11\n");
    auto eleven_res = run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", site.root(), "--uri", "/c0/item",
                                                      "--expect-status", "500"});
    EXPECT_EQ(eleven_res.exit_code, 0) << eleven_res.output;
}

TEST(ExplainCli, LscwpEscapedSpaceRewriteCondAndVaryRouting)
{
    TmpSite site;
    site.write_file(".htaccess",
                    "<IfModule LiteSpeed>\n"
                    "RewriteEngine on\n"
                    "CacheLookup on\n"
                    "RewriteRule .* - [E=Cache-Control:no-autoflush]\n"
                    "RewriteRule litespeed/debug/.*\\.log$ - [F,L]\n"
                    "RewriteCond %{HTTP_USER_AGENT} "
                    "Mobile|Android|Silk/|Kindle|BlackBerry|Opera\\ Mini|Opera\\ Mobi [NC]\n"
                    "RewriteRule .* - [E=Cache-Control:vary=%{ENV:LSCACHE_VARY_VALUE}+ismobile]\n"
                    "RewriteCond %{HTTP_COOKIE} lscache_vary_curr=([A-Z]{3})\n"
                    "RewriteRule .* - [E=Cache-Control:vary=%{ENV:LSCACHE_VARY_VALUE}+curr_%1]\n"
                    "RewriteCond %{HTTP:X-Exact-Mode} \"=VIP Gold\"\n"
                    "RewriteRule .* - [E=VIP_TIER:gold]\n"
                    "</IfModule>\n"
                    "<IfModule mod_rewrite.c>\n"
                    "RewriteEngine On\n"
                    "RewriteBase /\n"
                    "RewriteRule ^index\\.php$ - [L]\n"
                    "RewriteCond %{REQUEST_FILENAME} !-f\n"
                    "RewriteCond %{REQUEST_FILENAME} !-d\n"
                    "RewriteRule . /index.php [L]\n"
                    "</IfModule>\n");
    site.write_file("index.php", "<?php\n");

    auto desk =
        run_cmd(LITEHTTPD_EXPLAIN_BIN, {"--root", site.root(), "--uri", "/product/turbo-gateway/",
                                        "--expect-status", "200", "--expect-uri", "/index.php"});
    EXPECT_EQ(desk.exit_code, 0) << desk.output;
    EXPECT_NE(desk.output.find("cache-control=no-autoflush"), std::string::npos) << desk.output;

    auto mob = run_cmd(LITEHTTPD_EXPLAIN_BIN,
                       {"--root", site.root(), "--uri", "/product/turbo-gateway/", "--ua",
                        "Opera/9.80 (Android; Opera Mini/36.2)", "--header",
                        "Cookie: lscache_vary_curr=EUR", "--header", "X-Exact-Mode: VIP Gold",
                        "--expect-status", "200", "--expect-uri", "/index.php"});
    EXPECT_EQ(mob.exit_code, 0) << mob.output;
    EXPECT_NE(mob.output.find("cache-control=vary=+ismobile+curr_EUR"), std::string::npos)
        << mob.output;
    EXPECT_NE(mob.output.find("VIP_TIER=gold"), std::string::npos) << mob.output;
}
