/**
 * test_phase2_security.cpp - Comprehensive security & semantic regression tests
 * for Phase 2 remediation (Sandbox, DirWalker, Parser, Expr, CIDR, Auth/Require,
 * Containers, Rewrite, ErrorDocument, Redirect, Header, Expires, ModSecurity).
 */
#include <gtest/gtest.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_cache.h"
#include "htaccess_cidr.h"
#include "htaccess_cidr_table.h"
#include "htaccess_directive.h"
#include "htaccess_dirwalker.h"
#include "htaccess_exec_auth.h"
#include "htaccess_exec_env.h"
#include "htaccess_exec_error_doc.h"
#include "htaccess_exec_expires.h"
#include "htaccess_exec_files_match.h"
#include "htaccess_exec_header.h"
#include "htaccess_exec_limit.h"
#include "htaccess_exec_modsec.h"
#include "htaccess_exec_php.h"
#include "htaccess_exec_ratelimit.h"
#include "htaccess_exec_redirect.h"
#include "htaccess_exec_require.h"
#include "htaccess_exec_rewrite.h"
#include "htaccess_expr.h"
#include "htaccess_parser.h"
#include "htaccess_printer.h"
#include "htaccess_rewrite_native.h"
#include "htaccess_shm.h"

extern lsi_module_t MNAME;
extern int mod_htaccess_cleanup(lsi_module_t *);
}

namespace {

static std::string make_temp_dir(const char *prefix)
{
    std::string tmpl = std::string("/tmp/") + prefix + "_XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char *dir = mkdtemp(buf.data());
    if (!dir)
        return "";
    return std::string(dir);
}

static bool write_text_file(const std::string &path, const std::string &content, mode_t mode = 0644)
{
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs)
        return false;
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    ofs.close();
    chmod(path.c_str(), mode);
    return true;
}

static htaccess_directive_t *parse_str(const char *s)
{
    return htaccess_parse(s, strlen(s), "phase2_test");
}

class Phase2HookFixture : public ::testing::Test {
  protected:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        session_.reset();
        htaccess_cache_destroy();
        shm_destroy();
        htaccess_cache_init(64);
        shm_init(nullptr, 1024);
        MNAME.init_pf(&MNAME);

        lsi_serverhook_t *hooks = MNAME.serverhook;
        req_cb_ = nullptr;
        resp_cb_ = nullptr;
        for (int i = 0; hooks && hooks[i].cb != nullptr; i++) {
            if (hooks[i].index == LSI_HKPT_URI_MAP)
                req_cb_ = hooks[i].cb;
            else if (hooks[i].index == LSI_HKPT_SEND_RESP_HEADER)
                resp_cb_ = hooks[i].cb;
        }
    }

    void TearDown() override
    {
        mod_htaccess_cleanup(&MNAME);
        if (!tmp_dir_.empty()) {
            /* Best-effort recursive removal of test tmp dir */
            std::string cmd = "rm -rf '" + tmp_dir_ + "'";
            int rc = system(cmd.c_str());
            (void)rc;
        }
    }

    int call_req_hook()
    {
        lsi_param_t param = {};
        param.session = session_.handle();
        return req_cb_(&param);
    }

    int call_resp_hook()
    {
        lsi_param_t param = {};
        param.session = session_.handle();
        return resp_cb_(&param);
    }

    void put_htaccess(const char *path, const char *content)
    {
        auto *dirs = htaccess_parse(content, strlen(content), path);
        ASSERT_NE(dirs, nullptr) << "Failed to parse .htaccess: " << content;
        htaccess_cache_put(path, 0, 0, 0, dirs);
    }

    MockSession session_;
    lsi_callback_pf req_cb_ = nullptr;
    lsi_callback_pf resp_cb_ = nullptr;
    std::string tmp_dir_;
};

/* ================================================================== */
/*  Step 1: Env, PHP, AllowOverride, DirWalker, CIDR                   */
/* ================================================================== */

TEST(Phase2Sandbox, EnvBlacklistBlocksDangerousVariables)
{
    const char *blocked[] = {"PHP_ADMIN_VALUE",
                             "PHP_VALUE",
                             "PHPRC",
                             "PHP_INI_SCAN_DIR",
                             "PHP_LSAPI_CHILDREN",
                             "modsecurity",
                             "MODSECURITY",
                             "HTTP_PROXY",
                             "HTTPS_PROXY",
                             "ALL_PROXY",
                             "FTP_PROXY",
                             "NO_PROXY",
                             "CGI_HTTP_PROXY",
                             "NODE_OPTIONS",
                             "NODE_PATH",
                             "PYTHONPATH",
                             "PYTHONSTARTUP",
                             "PERL5OPT",
                             "RUBYOPT",
                             "GCONV_PATH",
                             "LOCPATH",
                             "TMPDIR",
                             "HOSTALIASES",
                             "RESOLV_HOST_CONF",
                             "HTACCESS_ALLOW_OVERRIDE",
                             "LITESPEED_DEBUG",
                             "LSAPI_CHILDREN",
                             "LSCACHE_VARY_COOKIE",
                             "DIR_OPT_INDEXES",
                             "LD_PRELOAD"};
    for (const char *name : blocked) {
        EXPECT_EQ(htaccess_env_is_blacklisted(name), 1)
            << "Expected env var to be blacklisted: " << name;
    }

    EXPECT_EQ(htaccess_env_is_blacklisted("APP_ENV"), 0);
    EXPECT_EQ(htaccess_env_is_blacklisted("CUSTOM_FLAG"), 0);

    MockSession session;
    auto *dirs = parse_str("SetEnv PHP_ADMIN_VALUE \"open_basedir=/\"\n"
                           "SetEnv modsecurity off\n"
                           "SetEnv NODE_OPTIONS --require=/tmp/pwn.js\n"
                           "SetEnv SAFE_VAR hello\n");
    ASSERT_NE(dirs, nullptr);
    for (auto *d = dirs; d; d = d->next)
        exec_setenv(session.handle(), d);

    EXPECT_FALSE(session.has_env_var("PHP_ADMIN_VALUE"));
    EXPECT_FALSE(session.has_env_var("modsecurity"));
    EXPECT_FALSE(session.has_env_var("NODE_OPTIONS"));
    EXPECT_EQ(session.get_env_var("SAFE_VAR"), "hello");
    htaccess_directives_free(dirs);
}

TEST(Phase2Sandbox, SetEnvIfRemoteAddrCannotBeSpoofedByHeader)
{
    MockSession session;
    session.set_client_ip("203.0.113.9");
    /* Attacker sends spoofed REMOTE_ADDR HTTP header */
    session.add_request_header("REMOTE_ADDR", "127.0.0.1");

    auto *dirs = parse_str("SetEnvIf REMOTE_ADDR ^127\\.0\\.0\\.1$ IS_LOCAL=1\n");
    ASSERT_NE(dirs, nullptr);
    exec_setenvif(session.handle(), dirs);
    EXPECT_FALSE(session.has_env_var("IS_LOCAL"));

    htaccess_directives_free(dirs);
}

TEST(Phase2Sandbox, PhpIniBlocksQuotesNewlinesAndSystemSettings)
{
    MockSession session;
    auto *dirs = parse_str("php_value \"open_basedir\" /\n"
                           "php_value opcache.preload /tmp/evil.php\n"
                           "php_value ffi.enable 1\n"
                           "php_value auto_prepend_file /tmp/shell.php\n"
                           "php_value auto_append_file /tmp/shell.php\n"
                           "php_value mail.force_extra_parameters -X/tmp/pwn\n"
                           "php_value display_errors 1\n");
    ASSERT_NE(dirs, nullptr);
    for (auto *d = dirs; d; d = d->next)
        exec_php_value(session.handle(), d);

    /* Only display_errors should be applied */
    ASSERT_EQ(session.get_php_ini_records().size(), 1u);
    EXPECT_EQ(session.get_php_ini_records()[0].name, "display_errors");

    /* Direct newline injection test (logged & ignored, must NOT be applied) */
    htaccess_directive_t inj = {};
    inj.type = DIR_PHP_VALUE;
    inj.name = const_cast<char *>("display_errors");
    inj.value = const_cast<char *>("1\nopen_basedir=/");
    exec_php_value(session.handle(), &inj);
    EXPECT_EQ(session.get_php_ini_records().size(), 1u);

    htaccess_directives_free(dirs);
}

TEST(Phase2Sandbox, DirWalkerFailClosedOnWorldWritableAndSymlink)
{
    std::string dir = make_temp_dir("p2_dw");
    ASSERT_FALSE(dir.empty());
    htaccess_cache_destroy();
    htaccess_cache_init(64);

    std::string ht = dir + "/.htaccess";
    ASSERT_TRUE(write_text_file(ht, "Header set X-Test 1\n", 0666));

    MockSession session;
    int err = 0;
    auto *dirs = htaccess_dirwalk_ex(session.handle(), dir.c_str(), dir.c_str(), &err);
    EXPECT_EQ(dirs, nullptr);
    EXPECT_NE(err, 0) << "World-writable .htaccess must fail closed";

    /* Symlink .htaccess must also fail closed */
    std::string target = dir + "/real.txt";
    ASSERT_TRUE(write_text_file(target, "Header set X-Test 1\n", 0644));
    unlink(ht.c_str());
    ASSERT_EQ(symlink(target.c_str(), ht.c_str()), 0);
    htaccess_cache_destroy();
    htaccess_cache_init(64);

    err = 0;
    dirs = htaccess_dirwalk_ex(session.handle(), dir.c_str(), dir.c_str(), &err);
    EXPECT_EQ(dirs, nullptr);
    EXPECT_NE(err, 0) << "Symlink .htaccess must fail closed";

    /* AllowOverride None short-circuits even when .htaccess exists */
    unlink(ht.c_str());
    ASSERT_TRUE(write_text_file(ht, "Header set X-Test 1\nSetEnv FOO bar\n", 0644));
    htaccess_cache_destroy();
    htaccess_cache_init(64);
    session.add_env_var("HTACCESS_ALLOW_OVERRIDE", "None");
    err = 0;
    dirs = htaccess_dirwalk_ex(session.handle(), dir.c_str(), dir.c_str(), &err);
    EXPECT_EQ(dirs, nullptr);
    EXPECT_EQ(err, 0);

    htaccess_cache_destroy();
    std::string cmd = "rm -rf '" + dir + "'";
    int rc = system(cmd.c_str());
    (void)rc;
}

TEST(Phase2Sandbox, DirWalkerChildRequireAndIfModuleMerge)
{
    std::string root = make_temp_dir("p2_merge");
    ASSERT_FALSE(root.empty());
    std::string sub = root + "/sub";
    ASSERT_EQ(mkdir(sub.c_str(), 0755), 0);

    ASSERT_TRUE(write_text_file(root + "/.htaccess", "Require all denied\n"
                                                     "<IfModule mod_headers.c>\n"
                                                     "Header set X-Parent 1\n"
                                                     "</IfModule>\n"));
    ASSERT_TRUE(write_text_file(sub + "/.htaccess", "<IfModule mod_authz_core.c>\n"
                                                    "Require all granted\n"
                                                    "</IfModule>\n"));

    htaccess_cache_destroy();
    htaccess_cache_init(64);
    MockSession session;
    int err = 0;
    auto *dirs = htaccess_dirwalk_ex(session.handle(), root.c_str(), sub.c_str(), &err);
    ASSERT_NE(dirs, nullptr);
    EXPECT_EQ(err, 0);

    /* Parent Require all denied must have been stripped by child Require all granted */
    int rc = exec_require(session.handle(), dirs, "10.0.0.1", 0);
    EXPECT_EQ(rc, LSI_OK);

    htaccess_directives_free(dirs);
    htaccess_cache_destroy();
    std::string cmd = "rm -rf '" + root + "'";
    int s = system(cmd.c_str());
    (void)s;
}

TEST(Phase2Sandbox, CidrStrictPrefixIpv6AllAndV4Mapped)
{
    cidr_v4_t c4;
    EXPECT_EQ(cidr_parse("10.0.0.1/abc", &c4), -1);
    EXPECT_EQ(cidr_parse("10.0.0.1/-1", &c4), -1);
    EXPECT_EQ(cidr_parse("10.0.0.1/+8", &c4), -1);
    EXPECT_EQ(cidr_parse("10.0.0.1/33", &c4), -1);

    cidr_v6_t c6;
    EXPECT_EQ(cidr_v6_parse("2001:db8::/abc", &c6), -1);
    EXPECT_EQ(cidr_v6_parse("2001:db8::/-1", &c6), -1);

    char norm[64] = {0};
    ASSERT_EQ(cidr_normalize_ip("::ffff:10.0.0.1", norm, sizeof(norm)), 0);
    EXPECT_STREQ(norm, "10.0.0.1");

    cidr_table_t tbl;
    memset(&tbl, 0, sizeof(tbl));
    ASSERT_EQ(cidr_table_add_str(&tbl, "all"), 0);
    cidr_table_finalize(&tbl);
    uint32_t ip4 = 0;
    uint8_t ip6[16] = {0};
    ASSERT_EQ(ip_parse("198.51.100.1", &ip4), 0);
    EXPECT_EQ(cidr_table_match_v4(&tbl, ip4), 1);
    ASSERT_EQ(ip_parse_v6("2001:db8::1", ip6), 0);
    EXPECT_EQ(cidr_table_match_v6(&tbl, ip6), 1);
    ASSERT_EQ(ip_parse_v6("::ffff:10.0.0.1", ip6), 0);
    EXPECT_EQ(cidr_table_match_v6(&tbl, ip6), 1);
}

/* ================================================================== */
/*  Step 2: Parser Container Stack, ap_expr, Printer                   */
/* ================================================================== */

TEST(Phase2Parser, NestedContainersFilesTildeAndUnsupportedSkip)
{
    const char *src = "<Files ~ \"^\\.ht\">\n"
                      "  <RequireAll>\n"
                      "    Require all denied\n"
                      "  </RequireAll>\n"
                      "</Files>\n"
                      "<IfDefine NONEXISTENT>\n"
                      "  Header set X-Leaked yes\n"
                      "  <IfDefine INNER>\n"
                      "    Header set X-Leaked2 yes\n"
                      "  </IfDefine>\n"
                      "</IfDefine>\n"
                      "<RequireNone>\n"
                      "  Require all granted\n"
                      "</RequireNone>\n"
                      "Allow from 10.0.0.1 192.168.1.0/24\n"
                      "Redirect 403 /forbidden\n"
                      "ErrorDocument 401 HTTP://evil.example/login\n";

    auto *dirs = parse_str(src);
    ASSERT_NE(dirs, nullptr);

    int saw_files_match = 0, saw_require_all = 0, saw_leaked = 0;
    int saw_require_none = 0, allow_count = 0, saw_redir403 = 0, saw_err401 = 0;
    for (auto *d = dirs; d; d = d->next) {
        if (d->type == DIR_FILES_MATCH) {
            saw_files_match++;
            if (d->data.files_match.children &&
                d->data.files_match.children->type == DIR_REQUIRE_ALL_OPEN)
                saw_require_all++;
        }
        if (d->type == DIR_HEADER_SET && d->name && strncmp(d->name, "X-Leaked", 8) == 0)
            saw_leaked++;
        if (d->type == DIR_REQUIRE_NONE_OPEN && d->data.require_container.children &&
            d->data.require_container.children->type == DIR_REQUIRE_ALL_GRANTED)
            saw_require_none++;
        if (d->type == DIR_ALLOW_FROM)
            allow_count++;
        if (d->type == DIR_REDIRECT && d->data.redirect.status_code == 403)
            saw_redir403++;
        if (d->type == DIR_ERROR_DOCUMENT && d->data.error_doc.error_code == 401)
            saw_err401++;
    }

    EXPECT_EQ(saw_files_match, 1);
    EXPECT_EQ(saw_require_all, 1);
    EXPECT_EQ(saw_leaked, 0);
    EXPECT_EQ(saw_require_none, 1);
    EXPECT_EQ(allow_count, 2);
    EXPECT_EQ(saw_redir403, 1);
    EXPECT_EQ(saw_err401, 0) << "External URL for 401 must be rejected case-insensitively";

    htaccess_directives_free(dirs);
}

TEST(Phase2Parser, EmbeddedNulDoesNotTruncateSubsequentLines)
{
    std::string content("Header set X-Smuggled foo");
    content.push_back('\0');
    content += "hidden\nRequire all denied\n";

    auto *dirs = htaccess_parse(content.data(), content.size(), "nul_test");
    ASSERT_NE(dirs, nullptr);
    /* Line 1 must be skipped, Line 2 (Require all denied) MUST survive */
    EXPECT_EQ(dirs->type, DIR_REQUIRE_ALL_DENIED);
    EXPECT_EQ(dirs->next, nullptr);
    htaccess_directives_free(dirs);
}

TEST(Phase2Parser, OptionsNoneAndNonIncrementalAbsolute)
{
    auto *d1 = parse_str("Options None\n");
    ASSERT_NE(d1, nullptr);
    EXPECT_EQ(d1->type, DIR_OPTIONS);
    EXPECT_EQ(d1->data.options.indexes, -1);
    EXPECT_EQ(d1->data.options.follow_symlinks, -1);
    EXPECT_EQ(d1->data.options.multiviews, -1);
    EXPECT_EQ(d1->data.options.exec_cgi, -1);
    htaccess_directives_free(d1);

    /* Non-incremental Options FollowSymLinks disables Indexes */
    auto *d2 = parse_str("Options FollowSymLinks\n");
    ASSERT_NE(d2, nullptr);
    EXPECT_EQ(d2->data.options.follow_symlinks, 1);
    EXPECT_EQ(d2->data.options.indexes, -1);
    htaccess_directives_free(d2);
}

TEST(Phase2Expr, RegexIcaseBoolLiteralsNumericEmptyFlatChainAndDocRootConfinement)
{
    MockSession session;
    session.add_request_header("User-Agent", "Mozilla/5.0 GoogleBot");

    /* Case-insensitive regex /pattern/i + roundtrip */
    auto *e_icase = expr_parse("%{HTTP_USER_AGENT} =~ /googlebot/i");
    ASSERT_NE(e_icase, nullptr);
    EXPECT_EQ(expr_eval(session.handle(), e_icase), 1);
    char *printed = expr_to_string(e_icase);
    ASSERT_NE(printed, nullptr);
    EXPECT_NE(strstr(printed, "/googlebot/i"), nullptr);
    free(printed);
    expr_free(e_icase);

    /* Bare literals "false" / "0" must evaluate FALSE */
    auto *e_false = expr_parse("false");
    ASSERT_NE(e_false, nullptr);
    EXPECT_EQ(expr_eval(session.handle(), e_false), 0);
    expr_free(e_false);

    auto *e_zero = expr_parse("0");
    ASSERT_NE(e_zero, nullptr);
    EXPECT_EQ(expr_eval(session.handle(), e_zero), 0);
    expr_free(e_zero);

    /* Quoted expression: "a" == "a" */
    auto *e_cmp = expr_parse("\"a\" == \"a\"");
    ASSERT_NE(e_cmp, nullptr);
    EXPECT_EQ(expr_eval(session.handle(), e_cmp), 1);
    expr_free(e_cmp);

    /* Empty string must NOT equal 0 numerically */
    auto *e_num = expr_parse("%{QUERY_STRING} -eq 0");
    ASSERT_NE(e_num, nullptr);
    EXPECT_EQ(expr_eval(session.handle(), e_num), 0);
    expr_free(e_num);

    /* Flat 40-term && chain must parse without hitting depth cap */
    std::string chain = "true";
    for (int i = 0; i < 40; i++)
        chain += " && true";
    auto *e_chain = expr_parse(chain.c_str());
    ASSERT_NE(e_chain, nullptr);
    EXPECT_EQ(expr_eval(session.handle(), e_chain), 1);
    expr_free(e_chain);

    /* SERVER_PORT from Host:port and HTTPS=on */
    session.add_request_header("Host", "example.com:8443");
    auto *e_port = expr_parse("%{SERVER_PORT} == '8443'");
    ASSERT_NE(e_port, nullptr);
    EXPECT_EQ(expr_eval(session.handle(), e_port), 1);
    expr_free(e_port);

    /* -ipmatch unwraps ::ffff: */
    session.set_client_ip("::ffff:10.0.0.42");
    auto *e_ip = expr_parse("-ipmatch '10.0.0.0/8'");
    ASSERT_NE(e_ip, nullptr);
    EXPECT_EQ(expr_eval(session.handle(), e_ip), 1);
    expr_free(e_ip);

    /* File test -f /etc/passwd MUST be confined to doc_root */
    std::string root = make_temp_dir("p2_expr");
    ASSERT_FALSE(root.empty());
    ASSERT_TRUE(write_text_file(root + "/ok.txt", "hi"));
    ASSERT_EQ(symlink("/etc/passwd", (root + "/escape.link").c_str()), 0);
    session.set_doc_root(root);

    auto *e_etc = expr_parse("-f '/etc/passwd'");
    ASSERT_NE(e_etc, nullptr);
    EXPECT_EQ(expr_eval(session.handle(), e_etc), 0);
    expr_free(e_etc);

    std::string ok_expr = "-f '" + root + "/ok.txt'";
    auto *e_ok = expr_parse(ok_expr.c_str());
    ASSERT_NE(e_ok, nullptr);
    EXPECT_EQ(expr_eval(session.handle(), e_ok), 1);
    expr_free(e_ok);

    /* Symlink inside doc_root pointing outside MUST fail -f and -l */
    std::string esc_expr = "-f '" + root + "/escape.link'";
    auto *e_esc = expr_parse(esc_expr.c_str());
    ASSERT_NE(e_esc, nullptr);
    EXPECT_EQ(expr_eval(session.handle(), e_esc), 0);
    expr_free(e_esc);

    std::string cmd = "rm -rf '" + root + "'";
    int s = system(cmd.c_str());
    (void)s;
}

/* ================================================================== */
/*  Step 3: Auth ($apr1$/{SHA}), Unified Require, Satisfy, Containers  */
/* ================================================================== */

TEST(Phase2Auth, HtpasswdSupportsApr1AndSha1)
{
    /* Vectors verified via openssl passwd -apr1 and python3 hashlib.sha1 */
    const char *apr1 = "$apr1$12345678$8/oqdYQPFkoly6O637Uqu/";
    const char *sha1 = "{SHA}Nrd0lPLYgW1LVfivNgLnrPY1hPo=";

    EXPECT_EQ(htpasswd_check(apr1, "s3cr3t!"), 1);
    EXPECT_EQ(htpasswd_check(apr1, "wrong"), 0);
    EXPECT_EQ(htpasswd_check(sha1, "s3cr3t!"), 1);
    EXPECT_EQ(htpasswd_check(sha1, "wrong"), 0);
}

TEST_F(Phase2HookFixture, FilesContainerInheritsTopLevelAuth)
{
    tmp_dir_ = make_temp_dir("p2_auth");
    ASSERT_FALSE(tmp_dir_.empty());
    std::string htpasswd = tmp_dir_ + "/.htpasswd";
    ASSERT_TRUE(write_text_file(htpasswd, "alice:$apr1$12345678$8/oqdYQPFkoly6O637Uqu/\n"
                                          "bob:{SHA}Nrd0lPLYgW1LVfivNgLnrPY1hPo=\n"));

    std::string ht = "AuthType Basic\n"
                     "AuthName \"Admin\"\n"
                     "AuthUserFile \"" +
                     htpasswd +
                     "\"\n"
                     "<Files \"wp-login.php\">\n"
                     "  Require user alice\n"
                     "</Files>\n";
    put_htaccess((tmp_dir_ + "/.htaccess").c_str(), ht.c_str());

    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("198.51.100.1");

    /* Unrelated file: allowed without auth */
    session_.set_request_uri("/index.html");
    EXPECT_EQ(call_req_hook(), LSI_OK);

    /* wp-login.php without credentials -> 401 */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("198.51.100.1");
    session_.set_request_uri("/wp-login.php");
    EXPECT_EQ(call_req_hook(), LSI_DENY);
    EXPECT_EQ(session_.get_status_code(), 401);

    /* wp-login.php with bob (valid password, wrong user) -> 403 */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("198.51.100.1");
    session_.set_request_uri("/wp-login.php");
    session_.set_auth_header("Basic Ym9iOnMzY3IzdCE="); /* bob:s3cr3t! */
    EXPECT_EQ(call_req_hook(), LSI_DENY);
    EXPECT_EQ(session_.get_status_code(), 403);

    /* wp-login.php with alice -> 200 OK */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("198.51.100.1");
    session_.set_request_uri("/wp-login.php");
    session_.set_auth_header("Basic YWxpY2U6czNjcjN0IQ=="); /* alice:s3cr3t! */
    EXPECT_EQ(call_req_hook(), LSI_OK);
}

TEST_F(Phase2HookFixture, RequireAnyIpOrValidUserAndV4MappedNotIp)
{
    tmp_dir_ = make_temp_dir("p2_reqany");
    ASSERT_FALSE(tmp_dir_.empty());
    std::string htpasswd = tmp_dir_ + "/.htpasswd";
    ASSERT_TRUE(write_text_file(htpasswd, "alice:{SHA}Nrd0lPLYgW1LVfivNgLnrPY1hPo=\n"));

    std::string ht = "AuthType Basic\n"
                     "AuthName \"Intranet\"\n"
                     "AuthUserFile \"" +
                     htpasswd +
                     "\"\n"
                     "<RequireAny>\n"
                     "  Require ip 10.0.0.0/8\n"
                     "  Require valid-user\n"
                     "</RequireAny>\n";
    put_htaccess((tmp_dir_ + "/.htaccess").c_str(), ht.c_str());

    /* Internal IP (even IPv4-mapped) allowed without 401 */
    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/secret");
    session_.set_client_ip("::ffff:10.0.0.5");
    EXPECT_EQ(call_req_hook(), LSI_OK);

    /* External IP without creds -> 401 */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/secret");
    session_.set_client_ip("198.51.100.5");
    EXPECT_EQ(call_req_hook(), LSI_DENY);
    EXPECT_EQ(session_.get_status_code(), 401);

    /* External IP with alice -> allowed */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/secret");
    session_.set_client_ip("198.51.100.5");
    session_.set_auth_header("Basic YWxpY2U6czNjcjN0IQ==");
    EXPECT_EQ(call_req_hook(), LSI_OK);

    /* RequireAll + Require not ip with ::ffff: mapped IPv4 */
    htaccess_cache_destroy();
    htaccess_cache_init(64);
    put_htaccess((tmp_dir_ + "/.htaccess").c_str(), "<RequireAll>\n"
                                                    "  Require all granted\n"
                                                    "  Require not ip 10.0.0.0/8\n"
                                                    "</RequireAll>\n");
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/secret");
    session_.set_client_ip("::ffff:10.0.0.5");
    EXPECT_EQ(call_req_hook(), LSI_DENY);
    EXPECT_EQ(session_.get_status_code(), 403);
}

TEST_F(Phase2HookFixture, SatisfyAnyWithoutAuthStillDenies403)
{
    tmp_dir_ = make_temp_dir("p2_sat");
    ASSERT_FALSE(tmp_dir_.empty());

    put_htaccess((tmp_dir_ + "/.htaccess").c_str(), "Order Deny,Allow\n"
                                                    "Deny from all\n"
                                                    "Satisfy Any\n");
    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/private");
    session_.set_client_ip("198.51.100.5");
    EXPECT_EQ(call_req_hook(), LSI_DENY);
    EXPECT_EQ(session_.get_status_code(), 403);
}

TEST_F(Phase2HookFixture, SetEnvIfWorksWithRequireEnvInSameHtaccess)
{
    tmp_dir_ = make_temp_dir("p2_envreq");
    ASSERT_FALSE(tmp_dir_.empty());

    put_htaccess((tmp_dir_ + "/.htaccess").c_str(), "SetEnvIf X-Api-Key ^secret123$ HAS_KEY=1\n"
                                                    "Require env HAS_KEY\n");

    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/api");
    session_.set_client_ip("198.51.100.5");
    EXPECT_EQ(call_req_hook(), LSI_DENY);
    EXPECT_EQ(session_.get_status_code(), 403);

    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/api");
    session_.set_client_ip("198.51.100.5");
    session_.add_request_header("X-Api-Key", "secret123");
    EXPECT_EQ(call_req_hook(), LSI_OK);
}

TEST_F(Phase2HookFixture, AdjacentIfBlocksBothExecute)
{
    tmp_dir_ = make_temp_dir("p2_adjif");
    ASSERT_FALSE(tmp_dir_.empty());

    put_htaccess((tmp_dir_ + "/.htaccess").c_str(), "<If \"true\">\n"
                                                    "  Header set X-First yes\n"
                                                    "</If>\n"
                                                    "<If \"true\">\n"
                                                    "  Header set X-Second yes\n"
                                                    "</If>\n");

    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/index.html");
    session_.set_client_ip("10.0.0.1");
    ASSERT_EQ(call_req_hook(), LSI_OK);
    ASSERT_EQ(call_resp_hook(), LSI_OK);
    EXPECT_EQ(session_.get_response_header("X-First"), "yes");
    EXPECT_EQ(session_.get_response_header("X-Second"), "yes");
}

TEST_F(Phase2HookFixture, FilesGlobPathInfoDotHtWpUploadsAndPhpDisable)
{
    tmp_dir_ = make_temp_dir("p2_files");
    ASSERT_FALSE(tmp_dir_.empty());

    put_htaccess((tmp_dir_ + "/.htaccess").c_str(), "<Files \"*.log\">\n"
                                                    "  Require all denied\n"
                                                    "</Files>\n"
                                                    "<Files \"wp-config.php\">\n"
                                                    "  Require all denied\n"
                                                    "</Files>\n"
                                                    "<FilesMatch \"[invalid\">\n"
                                                    "  Require all denied\n"
                                                    "</FilesMatch>\n");

    /* Invalid <FilesMatch> with ACL fails closed (403) */
    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/index.html");
    session_.set_client_ip("10.0.0.1");
    EXPECT_EQ(call_req_hook(), LSI_DENY);
    EXPECT_EQ(session_.get_status_code(), 403);

    /* Remove invalid FilesMatch and test glob + PATH_INFO + .htaccess/ + WP uploads */
    htaccess_cache_destroy();
    htaccess_cache_init(64);
    put_htaccess((tmp_dir_ + "/.htaccess").c_str(), "<Files \"*.log\">\n"
                                                    "  Require all denied\n"
                                                    "</Files>\n"
                                                    "<Files \"wp-config.php\">\n"
                                                    "  Require all denied\n"
                                                    "</Files>\n");

    const char *blocked_uris[] = {
        "/debug.log",     "/wp-config.php/extra",           "/.htaccess/",
        "/.htpasswd/foo", "/wp-content/uploads/SHELL.PHP8", "/wp-content/uploads/test.phtml"};
    for (const char *u : blocked_uris) {
        session_.reset();
        session_.set_doc_root(tmp_dir_);
        session_.set_request_uri(u);
        session_.set_client_ip("10.0.0.1");
        EXPECT_EQ(call_req_hook(), LSI_DENY) << "Expected 403 for " << u;
        EXPECT_EQ(session_.get_status_code(), 403) << "Expected 403 for " << u;
    }

    /* SetHandler none disables PHP execution */
    htaccess_cache_destroy();
    htaccess_cache_init(64);
    put_htaccess((tmp_dir_ + "/.htaccess").c_str(), "SetHandler none\n");
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/uploads/evil.php");
    session_.set_client_ip("10.0.0.1");
    EXPECT_EQ(call_req_hook(), LSI_DENY);
    EXPECT_EQ(session_.get_status_code(), 403);
}

TEST_F(Phase2HookFixture, OptionsMinusFollowSymLinksDeniesSymlinkFile)
{
    tmp_dir_ = make_temp_dir("p2_sym");
    ASSERT_FALSE(tmp_dir_.empty());
    ASSERT_TRUE(write_text_file(tmp_dir_ + "/real.txt", "secret"));
    ASSERT_EQ(symlink((tmp_dir_ + "/real.txt").c_str(), (tmp_dir_ + "/link.txt").c_str()), 0);

    put_htaccess((tmp_dir_ + "/.htaccess").c_str(), "Options -FollowSymLinks\n");

    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/link.txt");
    session_.set_client_ip("10.0.0.1");
    EXPECT_EQ(call_req_hook(), LSI_DENY);
    EXPECT_EQ(session_.get_status_code(), 403);

    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/real.txt");
    session_.set_client_ip("10.0.0.1");
    EXPECT_EQ(call_req_hook(), LSI_OK);
}

/* ================================================================== */
/*  Step 4: Rewrite, ErrorDoc, Redirect, Header, Expires, ModSec       */
/* ================================================================== */

TEST_F(Phase2HookFixture, NativeRewriteForbiddenReturnsDenyAndBlocksProxyEnv)
{
    tmp_dir_ = make_temp_dir("p2_rw");
    ASSERT_FALSE(tmp_dir_.empty());

    put_htaccess((tmp_dir_ + "/.htaccess").c_str(), "RewriteEngine On\n"
                                                    "RewriteRule ^secret - [F,L]\n");
    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/secret");
    session_.set_client_ip("10.0.0.1");
    EXPECT_EQ(call_req_hook(), LSI_DENY);
    EXPECT_EQ(session_.get_status_code(), 403);

    /* rebuild_rewrite_text strips [P] and blacklisted [E=...] */
    auto *dirs =
        parse_str("RewriteEngine On\n"
                  "RewriteRule ^proxy/(.*)$ http://169.254.169.254/$1 [P]\n"
                  "RewriteRule ^envtest$ /ok [E=PHP_VALUE:auto_prepend_file=/tmp/x.php,L]\n"
                  "RewriteRule ^safe$ /target [L]\n");
    ASSERT_NE(dirs, nullptr);
    int out_len = 0;
    char *text = rebuild_rewrite_text(dirs, &out_len);
    ASSERT_NE(text, nullptr);
    EXPECT_EQ(strstr(text, "169.254.169.254"), nullptr);
    EXPECT_EQ(strstr(text, "PHP_VALUE"), nullptr);
    EXPECT_NE(strstr(text, "^safe$"), nullptr);
    free(text);
    htaccess_directives_free(dirs);
}

TEST(Phase2Rewrite, NativeLexicographicOrGroupingBackrefHttpsAndEnvBlacklist)
{
    MockSession session;
    session.set_request_uri("/hello");
    session.add_request_header("Host", "example.com");
    session.add_request_header("X-A", "ab");
    session.add_request_header("X-B", "abc");
    session.add_request_header("X-Cap", "tag-42");
    session.add_env_var("HTTPS", "on");

    /* Test: <, > (correct sign, different lengths), [OR] grouping (A || B) && C,
     * %1 cond backreference, blacklisted [E=PHP_VALUE:...] vs safe [E=TAG:%1] */
    auto *dirs = parse_str("RewriteEngine On\n"
                           "RewriteCond %{HTTP:X-A} <abc\n"
                           "RewriteCond %{HTTP:X-B} >ab\n"
                           "RewriteCond %{HTTP:X-A} =ab [OR]\n"
                           "RewriteCond %{HTTP:X-A} =never\n"
                           "RewriteCond %{HTTP:X-Cap} ^tag-([0-9]+)$\n"
                           "RewriteRule ^hello$ /dst/%1 [E=PHP_VALUE:bad,E=GOOD_VAR:ok,R=301,L]\n");
    ASSERT_NE(dirs, nullptr);

    int rc = rewrite_native_exec(session.handle(), dirs, "/");
    EXPECT_EQ(rc, 301);
    EXPECT_EQ(session.get_response_header("Location"), "https://example.com/dst/42");
    EXPECT_FALSE(session.has_env_var("PHP_VALUE"));
    EXPECT_EQ(session.get_env_var("GOOD_VAR"), "ok");

    htaccess_directives_free(dirs);
}

TEST_F(Phase2HookFixture, ErrorDocumentNeverLeaksPhpSourceOrSymlinkOutsideDocRoot)
{
    tmp_dir_ = make_temp_dir("p2_errdoc");
    ASSERT_FALSE(tmp_dir_.empty());
    ASSERT_TRUE(write_text_file(tmp_dir_ + "/404.php", "<?php echo 'DB_PASS=secret'; ?>"));
    ASSERT_EQ(symlink("/etc/passwd", (tmp_dir_ + "/leak.html").c_str()), 0);

    /* Case 1: ErrorDocument 404 /404.php MUST internally redirect, never raw-read PHP source */
    put_htaccess((tmp_dir_ + "/.htaccess").c_str(), "ErrorDocument 404 /404.php\n");
    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/missing");
    session_.set_client_ip("10.0.0.1");
    ASSERT_EQ(call_req_hook(), LSI_OK);
    session_.set_status_code(404);
    ASSERT_EQ(call_resp_hook(), LSI_OK);
    EXPECT_EQ(session_.get_resp_body().find("DB_PASS"), std::string::npos);
    EXPECT_EQ(session_.get_internal_uri(), "/404.php");

    /* Case 2: ErrorDocument 404 /leak.html (symlink -> /etc/passwd) MUST NOT serve /etc/passwd */
    htaccess_cache_destroy();
    htaccess_cache_init(64);
    put_htaccess((tmp_dir_ + "/.htaccess").c_str(), "ErrorDocument 404 /leak.html\n");
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/missing");
    session_.set_client_ip("10.0.0.1");
    ASSERT_EQ(call_req_hook(), LSI_OK);
    session_.set_status_code(404);
    ASSERT_EQ(call_resp_hook(), LSI_OK);
    EXPECT_EQ(session_.get_resp_body().find("root:"), std::string::npos);
}

TEST(Phase2Executors, RedirectRootSlashOpenRedirectHeaderProxyExpiresAndModSec)
{
    /* Redirect 301 / https://new.example.com/ matches /about */
    {
        MockSession s;
        s.set_request_uri("/about");
        auto *d = parse_str("Redirect 301 / https://new.example.com/\n");
        ASSERT_NE(d, nullptr);
        EXPECT_EQ(exec_redirect(s.handle(), d), 1);
        EXPECT_EQ(s.get_status_code(), 301);
        EXPECT_EQ(s.get_response_header("Location"), "https://new.example.com/about");
        htaccess_directives_free(d);
    }

    /* Relative Redirect collapses //evil.com open redirect */
    {
        MockSession s;
        s.set_request_uri("//evil.com/phish");
        auto *d = parse_str("Redirect 302 / /\n");
        ASSERT_NE(d, nullptr);
        EXPECT_EQ(exec_redirect(s.handle(), d), 1);
        std::string loc = s.get_response_header("Location");
        EXPECT_NE(loc.substr(0, 2), "//")
            << "Relative redirect must not emit protocol-relative URL: " << loc;
        htaccess_directives_free(d);
    }

    /* RequestHeader set Proxy blocked (HTTPoxy) */
    {
        MockSession s;
        auto *d = parse_str("RequestHeader set Proxy http://evil:8080\n");
        ASSERT_NE(d, nullptr);
        EXPECT_EQ(exec_request_header(s.handle(), d), LSI_ERROR);
        EXPECT_FALSE(s.has_request_header("Proxy"));
        htaccess_directives_free(d);
    }

    /* Expires preserves private/no-store Cache-Control and applies last-wins */
    {
        MockSession s;
        s.add_response_header("Content-Type", "text/html");
        s.add_response_header("Cache-Control", "private, no-store");
        auto *d = parse_str("ExpiresActive On\nExpiresByType text/html \"access plus 1 hour\"\n");
        ASSERT_NE(d, nullptr);
        exec_expires(s.handle(), d, "text/html");
        EXPECT_EQ(s.get_response_header("Cache-Control"), "private, no-store");
        htaccess_directives_free(d);
    }

    /* SecRuleEngine On overrides prior modsecurity=off back to on */
    {
        MockSession s;
        s.add_env_var("modsecurity", "off");
        auto *d = parse_str("SecRuleEngine On\n");
        ASSERT_NE(d, nullptr);
        EXPECT_EQ(exec_modsec_bridge(s.handle(), d), LSI_OK);
        EXPECT_EQ(s.get_env_var("modsecurity"), "on");
        htaccess_directives_free(d);
    }
}

/* ================================================================== */
/*  Pi Review Closure Regressions                                      */
/* ================================================================== */

TEST_F(Phase2HookFixture, IfAclRunsBeforeFrontControllerRewriteAndDecodedFilesBypass)
{
    tmp_dir_ = make_temp_dir("p2_piclosure");
    ASSERT_FALSE(tmp_dir_.empty());

    /* Slice F P0-1: <If> Require all denied MUST run before RewriteRule . /index.php [L] */
    put_htaccess((tmp_dir_ + "/.htaccess").c_str(), "<If \"%{REQUEST_URI} =~ /^\\/admin/\">\n"
                                                    "  Require all denied\n"
                                                    "</If>\n"
                                                    "<Files \"wp-config.php\">\n"
                                                    "  Require all denied\n"
                                                    "</Files>\n"
                                                    "<FilesMatch \"\\.secret$\">\n"
                                                    "  Require all denied\n"
                                                    "</FilesMatch>\n"
                                                    "RewriteEngine On\n"
                                                    "RewriteRule . /index.php [L]\n");

    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/admin/panel");
    session_.set_client_ip("10.0.0.1");
    EXPECT_EQ(call_req_hook(), LSI_DENY);
    EXPECT_EQ(session_.get_status_code(), 403);

    /* Slice F P1-1: percent-encoded filename cannot bypass <Files> or <FilesMatch> */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/wp-config.ph%70");
    session_.set_client_ip("10.0.0.1");
    EXPECT_EQ(call_req_hook(), LSI_DENY);
    EXPECT_EQ(session_.get_status_code(), 403);

    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_request_uri("/data.%73ecret");
    session_.set_client_ip("10.0.0.1");
    EXPECT_EQ(call_req_hook(), LSI_DENY);
    EXPECT_EQ(session_.get_status_code(), 403);
}

TEST(Phase2PiClosure, IfModuleNegationFilesTildeNoSpaceErrorDocPctAndCidr)
{
    /* Slice B P1-2: <IfModule !mod_authz_core.c> skipped while <!mod_nonexistent.c> expanded */
    std::string dir = make_temp_dir("p2_ifmod");
    ASSERT_FALSE(dir.empty());
    ASSERT_TRUE(write_text_file(dir + "/.htaccess", "<IfModule !mod_authz_core.c>\n"
                                                    "  Header set X-Legacy-22 yes\n"
                                                    "</IfModule>\n"
                                                    "<IfModule !mod_nonexistent.c>\n"
                                                    "  Header set X-Negated-Ok yes\n"
                                                    "</IfModule>\n"));
    htaccess_cache_destroy();
    htaccess_cache_init(64);
    MockSession s;
    int err = 0;
    auto *dirs = htaccess_dirwalk_ex(s.handle(), dir.c_str(), dir.c_str(), &err);
    ASSERT_NE(dirs, nullptr);
    EXPECT_EQ(err, 0);
    bool has_legacy = false, has_neg_ok = false;
    for (auto *d = dirs; d; d = d->next) {
        if (d->type == DIR_HEADER_SET && d->name) {
            if (strcmp(d->name, "X-Legacy-22") == 0)
                has_legacy = true;
            if (strcmp(d->name, "X-Negated-Ok") == 0)
                has_neg_ok = true;
        }
    }
    EXPECT_FALSE(has_legacy);
    EXPECT_TRUE(has_neg_ok);
    htaccess_directives_free(dirs);
    htaccess_cache_destroy();
    std::string cmd = "rm -rf '" + dir + "'";
    int rc = system(cmd.c_str());
    (void)rc;

    /* Slice E P1-5: <Files ~"regex"> (no space after ~) parses as DIR_FILES_MATCH */
    auto *ft = parse_str("<Files ~\"\\.bak$\">\nRequire all denied\n</Files>\n");
    ASSERT_NE(ft, nullptr);
    EXPECT_EQ(ft->type, DIR_FILES_MATCH);
    htaccess_directives_free(ft);

    /* Shard 3 P1-4: percent-encoded traversal in ErrorDocument local path rejected */
    {
        MockSession es;
        es.set_status_code(404);
        auto *ed = parse_str("ErrorDocument 404 /%2e%2e/etc/passwd\n");
        ASSERT_NE(ed, nullptr);
        EXPECT_EQ(exec_error_document(es.handle(), ed), -1);
        EXPECT_FALSE(es.has_env_var("OLS_ERROR_DOC_URI"));
        htaccess_directives_free(ed);
    }

    /* Slice B P1-5 & P1-6: "all " matches IPv6 and match_v6 unwraps ::ffff: */
    {
        cidr_table_t tbl;
        memset(&tbl, 0, sizeof(tbl));
        ASSERT_EQ(cidr_table_add_str(&tbl, " all \t"), 0);
        uint8_t v6[16] = {0};
        ASSERT_EQ(ip_parse_v6("2001:db8::9", v6), 0);
        EXPECT_EQ(cidr_table_match_v6(&tbl, v6), 1);

        cidr_table_t tbl4;
        memset(&tbl4, 0, sizeof(tbl4));
        ASSERT_EQ(cidr_table_add_str(&tbl4, "10.0.0.0/8"), 0);
        uint8_t mapped[16] = {0};
        ASSERT_EQ(ip_parse_v6("::ffff:10.1.2.3", mapped), 0);
        EXPECT_EQ(cidr_table_match_v6(&tbl4, mapped), 1);
    }

    /* Slice A P1-1/2: JAVA_TOOL_OPTIONS, invalid env name, CR/LF value blocked */
    EXPECT_EQ(htaccess_env_is_blacklisted("JAVA_TOOL_OPTIONS"), 1);
    EXPECT_EQ(htaccess_env_is_blacklisted("SSL_CERT_FILE"), 1);
    EXPECT_EQ(htaccess_env_is_blacklisted("BASH_FUNC_x%%"), 1);
    EXPECT_EQ(htaccess_env_is_blacklisted("BAD=NAME"), 1);

    /* Slice D P1-2: malicious Host header does not inject host into relative redirect */
    {
        MockSession rs;
        rs.set_request_uri("/go");
        rs.add_request_header("Host", "evil.com/phish@good.com");
        auto *rw = parse_str("RewriteEngine On\nRewriteRule ^go$ /safe [R=302,L]\n");
        ASSERT_NE(rw, nullptr);
        EXPECT_EQ(rewrite_native_exec(rs.handle(), rw, "/"), 302);
        EXPECT_EQ(rs.get_response_header("Location"), "/safe");
        htaccess_directives_free(rw);
    }
}

/* ================================================================== */
/*  v2.5.0 Security & Compatibility Regressions                        */
/* ================================================================== */

TEST(V250Security, DirWalkerGroupWritable0664PolicyAndCacheInvalidation)
{
    std::string dir = make_temp_dir("v250_perm");
    ASSERT_FALSE(dir.empty());
    htaccess_cache_destroy();
    htaccess_cache_init(64);
    unsetenv("LITEHTTPD_STRICT_GROUP_WRITE");

    std::string ht = dir + "/.htaccess";
    ASSERT_TRUE(write_text_file(ht, "Header set X-Perm-Test ok\n", 0664));
    struct stat st = {};
    ASSERT_EQ(stat(ht.c_str(), &st), 0);
    ASSERT_EQ(st.st_mode & 0777, 0664u);

    /* Decision 1A: 0664 (S_IWGRP) is allowed by default with WARN */
    MockSession session;
    int err = 0;
    auto *dirs = htaccess_dirwalk_ex(session.handle(), dir.c_str(), dir.c_str(), &err);
    ASSERT_NE(dirs, nullptr) << "0664 .htaccess must be allowed under 1A default";
    EXPECT_EQ(err, 0);
    htaccess_directives_free(dirs);

    /* Opt-in strict mode rejects 0664 even when previously cached */
    setenv("LITEHTTPD_STRICT_GROUP_WRITE", "1", 1);
    err = 0;
    dirs = htaccess_dirwalk_ex(session.handle(), dir.c_str(), dir.c_str(), &err);
    EXPECT_EQ(dirs, nullptr);
    EXPECT_NE(err, 0) << "LITEHTTPD_STRICT_GROUP_WRITE=1 must fail closed even on cached 0664";
    unsetenv("LITEHTTPD_STRICT_GROUP_WRITE");

    /* Cache transition: 0644 cached -> chmod 0666 must immediately fail closed (never serve cache)
     */
    ASSERT_EQ(chmod(ht.c_str(), 0644), 0);
    ASSERT_EQ(stat(ht.c_str(), &st), 0);
    ASSERT_EQ(st.st_mode & 0777, 0644u);
    err = 0;
    dirs = htaccess_dirwalk_ex(session.handle(), dir.c_str(), dir.c_str(), &err);
    ASSERT_NE(dirs, nullptr);
    EXPECT_EQ(err, 0);
    htaccess_directives_free(dirs);

    ASSERT_EQ(chmod(ht.c_str(), 0666), 0);
    ASSERT_EQ(stat(ht.c_str(), &st), 0);
    ASSERT_EQ(st.st_mode & 0777, 0666u);
    err = 0;
    dirs = htaccess_dirwalk_ex(session.handle(), dir.c_str(), dir.c_str(), &err);
    EXPECT_EQ(dirs, nullptr);
    EXPECT_NE(err, 0) << "0644 -> 0666 chmod must immediately fail closed without cache hit";

    /* Recovery: 0666 -> 0644 succeeds again */
    ASSERT_EQ(chmod(ht.c_str(), 0644), 0);
    err = 0;
    dirs = htaccess_dirwalk_ex(session.handle(), dir.c_str(), dir.c_str(), &err);
    ASSERT_NE(dirs, nullptr);
    EXPECT_EQ(err, 0);
    htaccess_directives_free(dirs);

    htaccess_cache_destroy();
    std::string cmd = "rm -rf '" + dir + "'";
    int rc = system(cmd.c_str());
    (void)rc;
}

TEST(V250Security, FifoRejectionNeverBlocksInDirWalkerOrAuth)
{
    std::string dir = make_temp_dir("v250_fifo");
    ASSERT_FALSE(dir.empty());
    std::string ht_fifo = dir + "/.htaccess";
    std::string pw_fifo = dir + "/.htpasswd";
    ASSERT_EQ(mkfifo(ht_fifo.c_str(), 0644), 0);
    ASSERT_EQ(mkfifo(pw_fifo.c_str(), 0644), 0);

    /* Run FIFO open paths in a forked child under a hard 5s alarm so any
     * blocking regression fails deterministically instead of hanging CI. */
    pid_t pid = fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        alarm(5);
        htaccess_cache_destroy();
        htaccess_cache_init(32);

        /* 1) Normal dirwalk pre-cache lstat() rejects FIFO */
        MockSession s1;
        int err1 = 0;
        auto *d1 = htaccess_dirwalk_ex(s1.handle(), dir.c_str(), dir.c_str(), &err1);
        if (d1 != nullptr || err1 == 0)
            _exit(11);

        /* 2) Direct read_and_cache() simulates post-lstat TOCTOU swap to FIFO:
         * open(..., O_NONBLOCK) + fstat(!S_ISREG) must return immediately with fatal_err=1. */
        int owned = 0;
        int fatal_err = 0;
        auto *d2 = htaccess_dirwalker_test_read_and_cache(ht_fifo.c_str(), &owned, &fatal_err);
        if (d2 != nullptr || fatal_err == 0)
            _exit(12);

        /* 3) open_confined_htpasswd() via exec_auth_basic: realpath() succeeds on FIFO,
         * open(..., O_NONBLOCK) must return immediately and reject auth without hanging. */
        MockSession s2;
        s2.set_doc_root(dir);
        s2.set_auth_header("Basic YWRtaW46c2VjcmV0"); /* admin:secret */
        std::string auth_cfg = "AuthType Basic\nAuthName \"Restricted\"\nAuthUserFile \"" +
                               pw_fifo + "\"\nRequire valid-user\n";
        auto *adirs = htaccess_parse(auth_cfg.c_str(), auth_cfg.size(), "fifo_auth");
        if (!adirs)
            _exit(13);
        int auth_rc = exec_auth_basic(s2.handle(), adirs);
        htaccess_directives_free(adirs);
        if (auth_rc == LSI_OK)
            _exit(14);

        htaccess_cache_destroy();
        _exit(0);
    }

    int status = 0;
    ASSERT_EQ(waitpid(pid, &status, 0), pid);
    EXPECT_TRUE(WIFEXITED(status)) << "Child killed by signal (likely SIGALRM FIFO hang), sig="
                                   << (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
    EXPECT_EQ(WEXITSTATUS(status), 0);

    std::string cmd = "rm -rf '" + dir + "'";
    int rc = system(cmd.c_str());
    (void)rc;
}

TEST(V250Security, DirWalkerStampsDistinctSourceHashForSubdirRateLimitIsolation)
{
    std::string root = make_temp_dir("v250_rl_iso");
    ASSERT_FALSE(root.empty());
    std::string api_dir = root + "/api";
    std::string admin_dir = root + "/admin";
    ASSERT_EQ(mkdir(api_dir.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(admin_dir.c_str(), 0755), 0);
    ASSERT_TRUE(write_text_file(api_dir + "/.htaccess", "RateLimit 1/60\n", 0644));
    ASSERT_TRUE(write_text_file(admin_dir + "/.htaccess", "RateLimit 1/60\n", 0644));

    htaccess_cache_destroy();
    htaccess_cache_init(32);
    shm_destroy();
    ASSERT_EQ(shm_init(nullptr, 64), 0);

    MockSession s;
    s.set_doc_root(root);
    s.set_client_ip("198.51.100.88");
    int err1 = 0, err2 = 0;
    auto *d_api = htaccess_dirwalk_ex(s.handle(), root.c_str(), api_dir.c_str(), &err1);
    auto *d_admin = htaccess_dirwalk_ex(s.handle(), root.c_str(), admin_dir.c_str(), &err2);
    ASSERT_NE(d_api, nullptr);
    ASSERT_NE(d_admin, nullptr);
    EXPECT_EQ(err1, 0);
    EXPECT_EQ(err2, 0);
    EXPECT_NE(d_api->source_hash, 0u);
    EXPECT_NE(d_admin->source_hash, 0u);
    EXPECT_NE(d_api->source_hash, d_admin->source_hash);

    /* Exhaust /api RateLimit 1/60 */
    EXPECT_EQ(exec_ratelimit_scoped(s.handle(), d_api, d_api), LSI_OK);
    EXPECT_EQ(exec_ratelimit_scoped(s.handle(), d_api, d_api), LSI_ERROR);

    /* Identical RateLimit 1/60 in /admin under the same doc_root has its own bucket */
    EXPECT_EQ(exec_ratelimit_scoped(s.handle(), d_admin, d_admin), LSI_OK);
    EXPECT_EQ(exec_ratelimit_scoped(s.handle(), d_admin, d_admin), LSI_ERROR);

    htaccess_directives_free(d_api);
    htaccess_directives_free(d_admin);
    htaccess_cache_destroy();
    shm_destroy();
    std::string cmd = "rm -rf '" + root + "'";
    int rc = system(cmd.c_str());
    (void)rc;
}

TEST(V250Security, RewriteMapDirectiveRejectedByNativeHtaccessEngine)
{
    /* RewriteMap in .htaccess is disabled for security; verify native rewrite
     * execution does not expand ${map:key} lookups or open external map files. */
    MockSession rs;
    rs.set_request_uri("/lookup/secret");
    auto *dirs = parse_str("RewriteEngine On\n"
                           "RewriteMap evil txt:/etc/passwd\n"
                           "RewriteRule ^lookup/(.*)$ /${evil:$1} [L]\n");
    ASSERT_NE(dirs, nullptr);
    int rc = rewrite_native_exec(rs.handle(), dirs, "/");
    /* Rule either leaves literal unexpanded or does not expose /etc/passwd contents */
    EXPECT_EQ(rs.get_request_uri().find("root:"), std::string::npos);
    EXPECT_GE(rc, 0);
    htaccess_directives_free(dirs);
}

TEST(V290RewriteNative, InternalRewriteQueryMatrix)
{
    struct Case {
        const char *rule;
        const char *expect_uri;
        const char *expect_qs;
    };
    const Case cases[] = {
        {"RewriteRule ^old$ /new [L]\n", "/new?a=1&b=2", "a=1&b=2"},
        {"RewriteRule ^old$ /new [QSA,L]\n", "/new?a=1&b=2", "a=1&b=2"},
        {"RewriteRule ^old$ /new [QSD,L]\n", "/new", ""},
        {"RewriteRule ^old$ /new [QSD,QSA,L]\n", "/new", ""},
        {"RewriteRule ^old$ /new? [L]\n", "/new", ""},
        {"RewriteRule ^old$ /new? [QSA,L]\n", "/new?a=1&b=2", "a=1&b=2"},
        {"RewriteRule ^old$ /new? [QSD,L]\n", "/new", ""},
        {"RewriteRule ^old$ /new? [QSD,QSA,L]\n", "/new", ""},
        {"RewriteRule ^old$ /new?x=9 [L]\n", "/new?x=9", "x=9"},
        {"RewriteRule ^old$ /new?x=9 [QSA,L]\n", "/new?x=9&a=1&b=2", "x=9&a=1&b=2"},
        {"RewriteRule ^old$ /new?x=9 [QSD,L]\n", "/new?x=9", "x=9"},
        {"RewriteRule ^old$ /new?x=9 [QSD,QSA,L]\n", "/new?x=9", "x=9"},
    };

    for (const auto &c : cases) {
        MockSession s;
        s.set_request_uri("/old");
        s.set_query_string("a=1&b=2");
        std::string conf = std::string("RewriteEngine On\n") + c.rule;
        auto *dirs = parse_str(conf.c_str());
        ASSERT_NE(dirs, nullptr) << c.rule;
        EXPECT_EQ(rewrite_native_exec(s.handle(), dirs, "/"), 1) << c.rule;
        EXPECT_EQ(s.get_internal_uri(), c.expect_uri) << c.rule;
        EXPECT_EQ(s.get_query_string(), c.expect_qs) << c.rule;
        htaccess_directives_free(dirs);
    }
}

TEST(V290RewriteNative, RedirectQueryMatrix)
{
    struct Case {
        const char *rule;
        const char *expect_loc;
    };
    const Case cases[] = {
        {"RewriteRule ^old$ /new [R=301,L]\n", "http://example.com/new?a=1"},
        {"RewriteRule ^old$ /new [R=301,QSA,L]\n", "http://example.com/new?a=1"},
        {"RewriteRule ^old$ /new [R=301,QSD,L]\n", "http://example.com/new"},
        {"RewriteRule ^old$ /new [R=301,QSD,QSA,L]\n", "http://example.com/new"},
        {"RewriteRule ^old$ /new? [R=301,L]\n", "http://example.com/new"},
        {"RewriteRule ^old$ /new? [R=301,QSA,L]\n", "http://example.com/new?a=1"},
        {"RewriteRule ^old$ /new? [R=301,QSD,L]\n", "http://example.com/new"},
        {"RewriteRule ^old$ /new? [R=301,QSD,QSA,L]\n", "http://example.com/new"},
        {"RewriteRule ^old$ /new?x=9 [R=301,L]\n", "http://example.com/new?x=9"},
        {"RewriteRule ^old$ /new?x=9 [R=301,QSA,L]\n", "http://example.com/new?x=9&a=1"},
        {"RewriteRule ^old$ /new?x=9 [R=301,QSD,L]\n", "http://example.com/new?x=9"},
        {"RewriteRule ^old$ /new?x=9 [R=301,QSD,QSA,L]\n", "http://example.com/new?x=9"},
        {"RewriteRule ^old$ https://cdn.example.com/abs [R=302,QSD,L]\n",
         "https://cdn.example.com/abs"},
    };

    for (const auto &c : cases) {
        MockSession s;
        s.set_request_uri("/old");
        s.set_query_string("a=1");
        s.add_request_header("Host", "example.com");
        std::string conf = std::string("RewriteEngine On\n") + c.rule;
        auto *dirs = parse_str(conf.c_str());
        ASSERT_NE(dirs, nullptr) << c.rule;
        int rc = rewrite_native_exec(s.handle(), dirs, "/");
        EXPECT_TRUE(rc == 301 || rc == 302) << c.rule;
        EXPECT_EQ(s.get_response_header("Location"), c.expect_loc) << c.rule;
        htaccess_directives_free(dirs);
    }
}

TEST(V290RewriteNative, ChainedRulesSyncPathAndQueryAtomically)
{
    /* Chain 1: rule 1 replaces query, rule 2 matches %{QUERY_STRING} and QSA-appends */
    {
        MockSession s;
        s.set_request_uri("/step1");
        s.set_query_string("orig=1");
        auto *dirs = parse_str("RewriteEngine On\n"
                               "RewriteRule ^step1$ /step2?mid=2\n"
                               "RewriteCond %{QUERY_STRING} ^mid=2$\n"
                               "RewriteRule ^step2$ /step3?end=3 [QSA,L]\n");
        ASSERT_NE(dirs, nullptr);
        EXPECT_EQ(rewrite_native_exec(s.handle(), dirs, "/"), 1);
        EXPECT_EQ(s.get_internal_uri(), "/step3?end=3&mid=2");
        EXPECT_EQ(s.get_query_string(), "end=3&mid=2");
        htaccess_directives_free(dirs);
    }

    /* Chain 2: rule 1 discards query via [QSD], rule 2 [QSA] must NOT resurrect orig query */
    {
        MockSession s;
        s.set_request_uri("/drop1");
        s.set_query_string("secret=99");
        auto *dirs = parse_str("RewriteEngine On\n"
                               "RewriteRule ^drop1$ /drop2 [QSD]\n"
                               "RewriteRule ^drop2$ /drop3 [QSA,L]\n");
        ASSERT_NE(dirs, nullptr);
        EXPECT_EQ(rewrite_native_exec(s.handle(), dirs, "/"), 1);
        EXPECT_EQ(s.get_internal_uri(), "/drop3");
        EXPECT_EQ(s.get_query_string(), "");
        htaccess_directives_free(dirs);
    }

    /* Chain 3: rule 1 strips query via bare trailing '?', rule 2 redirects cleanly */
    {
        MockSession s;
        s.set_request_uri("/strip1");
        s.set_query_string("secret=99");
        s.add_request_header("Host", "example.com");
        auto *dirs = parse_str("RewriteEngine On\n"
                               "RewriteRule ^strip1$ /strip2?\n"
                               "RewriteRule ^strip2$ /strip3 [R=302,L]\n");
        ASSERT_NE(dirs, nullptr);
        EXPECT_EQ(rewrite_native_exec(s.handle(), dirs, "/"), 302);
        EXPECT_EQ(s.get_response_header("Location"), "http://example.com/strip3");
        htaccess_directives_free(dirs);
    }
}

TEST(V290RewriteNative, OversizeInternalTargetRejectedAtomically)
{
    MockSession s;
    std::string big(300, 'x');
    s.set_request_uri("/" + big);
    s.set_query_string("k=1");
    /* Rule 1 rewrites cleanly; Rule 2 expands 10x $1 (> 2048 B query) -> must be skipped
     * without mutating session URI or local path/query. */
    auto *dirs = parse_str("RewriteEngine On\n"
                           "RewriteRule ^(x+)$ /ok/$1\n"
                           "RewriteRule ^ok/(x+)$ /too-big?q=$1$1$1$1$1$1$1$1$1$1\n"
                           "RewriteRule ^ok/(x+)$ /final [QSD,L]\n");
    ASSERT_NE(dirs, nullptr);
    EXPECT_EQ(rewrite_native_exec(s.handle(), dirs, "/"), 1);
    /* Because Rule 2 failed atomically, local path stayed "/ok/xxx..." so Rule 3 ran! */
    EXPECT_EQ(s.get_internal_uri(), "/final");
    EXPECT_EQ(s.get_query_string(), "");
    htaccess_directives_free(dirs);
}

} /* namespace */
