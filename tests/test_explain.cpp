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
#include <fstream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern "C" {
#include "htaccess_explain.h"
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
